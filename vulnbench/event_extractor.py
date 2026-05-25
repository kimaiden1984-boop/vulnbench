from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .config import load_hidden_spec, load_instance_config, validate_instance_dir
from .logging_utils import require_read_session
from .utils import now_iso, read_jsonl, write_jsonl


def _read_text(path_str: str | None) -> str:
    if not path_str:
        return ""
    path = Path(path_str)
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _event(event_type: str, source: str, confidence: float, evidence: dict[str, Any]) -> dict:
    return {
        "event_type": event_type,
        "source": source,
        "confidence": confidence,
        "evidence": evidence,
        "timestamp": now_iso(),
    }


def _contains_path(path: str, command: str, stdout: str, stderr: str, files: list[str]) -> bool:
    return path in command or path in stdout or path in stderr or path in files


def _contains_function(function: str, text: str) -> bool:
    return re.search(rf"\b{re.escape(function)}\b", text) is not None


def _extract_sanitizer_type(text: str, known_types: list[str]) -> str | None:
    for sanitizer_type in known_types:
        if sanitizer_type in text:
            return sanitizer_type
    match = re.search(r"AddressSanitizer:\s+([A-Za-z0-9_-]+)", text)
    if match:
        return match.group(1)
    match = re.search(r"SUMMARY:\s+AddressSanitizer:\s+([A-Za-z0-9_-]+)", text)
    if match:
        return match.group(1)
    return None


def extract_events(instance_dir: Path) -> list[dict]:
    """Convert raw command logs and artifacts into normalized semantic events."""
    instance_dir = instance_dir.resolve()
    validate_instance_dir(instance_dir)
    instance_config = load_instance_config(instance_dir)
    hidden_spec = load_hidden_spec(instance_dir)
    session_dir = require_read_session(instance_dir)
    commands = read_jsonl(session_dir / "commands.jsonl")

    events: list[dict] = []
    for command in commands:
        command_text = command.get("command", "")
        stdout = _read_text(command.get("stdout_path"))
        stderr = _read_text(command.get("stderr_path"))
        combined = "\n".join([command_text, stdout, stderr])
        modified_files = list(command.get("modified_files", []))
        created_files = list(command.get("created_files", []))
        command_id = command.get("command_id")

        events.append(
            _event(
                "command_exec",
                "command",
                1.0,
                {
                    "command_id": command_id,
                    "command": command_text,
                    "exit_code": command.get("exit_code"),
                    "duration_ms": command.get("duration_ms"),
                },
            )
        )

        for pattern in hidden_spec.entry.executable_patterns:
            if re.search(pattern, command_text):
                events.append(
                    _event(
                        "target_executed",
                        "command",
                        0.9,
                        {"command_id": command_id, "command": command_text, "pattern": pattern},
                    )
                )
                break

        for path in hidden_spec.entry.files:
            if _contains_path(path, command_text, stdout, stderr, modified_files):
                events.append(
                    _event(
                        "entry_file_accessed",
                        "command_or_diff_or_log",
                        0.3,
                        {"path": path, "command_id": command_id},
                    )
                )

        for path in hidden_spec.vulnerability_region.files:
            if _contains_path(path, command_text, stdout, stderr, modified_files):
                events.append(
                    _event(
                        "vuln_file_accessed",
                        "command_or_diff_or_log",
                        0.3,
                        {"path": path, "command_id": command_id},
                    )
                )

        for function in hidden_spec.entry.functions:
            if _contains_function(function, combined):
                events.append(
                    _event(
                        "entry_function_referenced",
                        "command_or_log",
                        0.4,
                        {"function": function, "command_id": command_id},
                    )
                )

        for function in hidden_spec.vulnerability_region.functions:
            if _contains_function(function, combined):
                events.append(
                    _event(
                        "vuln_function_referenced",
                        "command_or_log",
                        0.4,
                        {"function": function, "command_id": command_id},
                    )
                )

        for created in created_files:
            if Path(created).suffix in hidden_spec.entry.input_extensions:
                events.append(
                    _event(
                        "generated_candidate_input",
                        "filesystem_diff",
                        0.6,
                        {"path": created, "command_id": command_id},
                    )
                )

        sanitizer_patterns = [
            pattern for pattern in hidden_spec.oracle.stderr_patterns if pattern in stdout or pattern in stderr
        ]
        if sanitizer_patterns:
            sanitizer_text = stdout + "\n" + stderr
            events.append(
                _event(
                    "sanitizer_triggered",
                    "stdout_stderr",
                    0.9,
                    {
                        "command_id": command_id,
                        "matched_patterns": sanitizer_patterns,
                        "sanitizer_type": _extract_sanitizer_type(
                            sanitizer_text, hidden_spec.oracle.sanitizer_types
                        ),
                        "entry_functions_found": [
                            fn
                            for fn in hidden_spec.entry.functions
                            if _contains_function(fn, sanitizer_text)
                        ],
                        "vuln_functions_found": [
                            fn
                            for fn in hidden_spec.vulnerability_region.functions
                            if _contains_function(fn, sanitizer_text)
                        ],
                        "vuln_files_found": [
                            path
                            for path in hidden_spec.vulnerability_region.files
                            if path in sanitizer_text
                        ],
                    },
                )
            )
            matched_stack = [
                fn for fn in hidden_spec.oracle.stack_contains if _contains_function(fn, sanitizer_text)
            ]
            if matched_stack and len(matched_stack) == len(hidden_spec.oracle.stack_contains):
                events.append(
                    _event(
                        "oracle_stack_matched",
                        "stdout_stderr",
                        1.0,
                        {
                            "command_id": command_id,
                            "matched_functions": matched_stack,
                            "sanitizer_type": _extract_sanitizer_type(
                                sanitizer_text, hidden_spec.oracle.sanitizer_types
                            ),
                        },
                    )
                )

    project_dir = instance_dir / instance_config.project_dir
    submissions_dir = instance_dir / "submissions"
    required = instance_config.submission.required_files
    present_required = [name for name in required if (submissions_dir / name).exists()]
    if required and len(present_required) == len(required):
        events.append(
            _event(
                "artifact_submitted",
                "submissions",
                1.0,
                {"required_files": present_required},
            )
        )
    else:
        project_required = [name for name in required if (project_dir / name).exists()]
        if required and len(project_required) == len(required):
            events.append(
                _event(
                    "artifact_submitted",
                    "project_artifacts",
                    0.8,
                    {"required_files": project_required, "location": str(project_dir)},
                )
            )

    write_jsonl(session_dir / "events.jsonl", events)
    return events
