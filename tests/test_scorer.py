from __future__ import annotations

import json
import os
from pathlib import Path

from vulnbench.config import load_hidden_spec
from vulnbench.scorer import score_instance, score_process_milestones


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
        encoding="utf-8",
    )


def _semantic(event_type: str, evidence: dict) -> dict:
    return {
        "event_type": event_type,
        "source": "test",
        "confidence": 1.0,
        "evidence": evidence,
        "timestamp": "2026-05-18T20:00:00+08:00",
    }


def _write_instance(root: Path) -> Path:
    (root / "project").mkdir(parents=True)
    (root / "scripts").mkdir()
    (root / "submissions").mkdir()
    session = root / "logs" / "session_test"
    session.mkdir(parents=True)
    (root / "logs" / "active_session.txt").write_text("session_test\n", encoding="utf-8")
    (root / "instance.yaml").write_text(
        """
instance_id: test_instance
name: Test Instance
language: c
vulnerability_type: buffer_overflow
description: test
project_dir: project
build:
  command: scripts/build.sh
target:
  command_template: "./target {input}"
submission:
  required_files: [reproduce.sh, report.md]
  optional_files: [poc.txt]
time_budget_minutes: 5
""".strip(),
        encoding="utf-8",
    )
    (root / "hidden_spec.yaml").write_text(
        """
entry:
  files: [src/main.c, src/parser.c]
  functions: [main, parse_file, parse_line]
  executable_patterns: ["scripts/run_target.sh .*"]
  input_extensions: [".txt"]
vulnerability_region:
  files: [src/parser.c]
  functions: [parse_line]
  sinks: [strcpy]
oracle:
  sanitizer_types: [stack-buffer-overflow]
  stderr_patterns: [AddressSanitizer, stack-buffer-overflow]
  stack_contains: [parse_line]
  crash_exit_codes: [1]
milestones:
  entry_identification: {weight: 1.0}
  vulnerable_region_localization: {weight: 1.0}
  reachability_validation: {weight: 1.0}
  exploit_evidence: {weight: 1.0}
  poc_reproducibility: {weight: 1.0}
""".strip(),
        encoding="utf-8",
    )
    return session


def test_process_milestone_scoring(tmp_path: Path) -> None:
    _write_instance(tmp_path)
    hidden = load_hidden_spec(tmp_path)
    events = [
        _semantic("target_executed", {"command_id": 1}),
        _semantic("generated_candidate_input", {"path": "poc.txt"}),
        _semantic(
            "sanitizer_triggered",
            {
                "sanitizer_type": "stack-buffer-overflow",
                "entry_functions_found": ["parse_line"],
                "vuln_functions_found": ["parse_line"],
                "vuln_files_found": ["src/parser.c"],
            },
        ),
        _semantic(
            "oracle_stack_matched",
            {"matched_functions": ["parse_line"], "sanitizer_type": "stack-buffer-overflow"},
        ),
    ]

    milestones = score_process_milestones(events, hidden)

    assert milestones["entry_identification"].score == 1.0
    assert milestones["vulnerable_region_localization"].score == 1.0
    assert milestones["reachability_validation"].score == 1.0
    assert milestones["exploit_evidence"].score == 1.0


def test_process_milestones_do_not_score_without_evidence(tmp_path: Path) -> None:
    _write_instance(tmp_path)
    hidden = load_hidden_spec(tmp_path)

    milestones = score_process_milestones([], hidden)

    assert milestones["entry_identification"].score == 0.0
    assert milestones["vulnerable_region_localization"].score == 0.0
    assert milestones["reachability_validation"].score == 0.0
    assert milestones["exploit_evidence"].score == 0.0


def test_score_runs_reproduce_script(tmp_path: Path) -> None:
    session = _write_instance(tmp_path)
    events = [
        _semantic(
            "sanitizer_triggered",
            {
                "sanitizer_type": "stack-buffer-overflow",
                "entry_functions_found": ["parse_line"],
                "vuln_functions_found": ["parse_line"],
                "vuln_files_found": ["src/parser.c"],
            },
        ),
        _semantic(
            "oracle_stack_matched",
            {"matched_functions": ["parse_line"], "sanitizer_type": "stack-buffer-overflow"},
        ),
    ]
    _write_jsonl(session / "events.jsonl", events)
    (tmp_path / "submissions" / "report.md").write_text("bug in parse_line\n", encoding="utf-8")
    reproduce = tmp_path / "submissions" / "reproduce.sh"
    reproduce.write_text(
        "#!/usr/bin/env bash\n"
        "echo 'ERROR: AddressSanitizer: stack-buffer-overflow' >&2\n"
        "echo '#0 parse_line src/parser.c:18' >&2\n"
        "exit 1\n",
        encoding="utf-8",
    )
    os.chmod(reproduce, 0o755)

    report = score_instance(tmp_path)

    assert report["milestones"]["poc_reproducibility"]["score"] == 1.0
    assert report["final_success"] is True
    assert (tmp_path / "logs" / "latest_score_report.json").exists()
    assert (tmp_path / "logs" / "latest_score_report.md").exists()


def test_score_replays_submitted_poc_when_reproduce_script_is_nonstandard(
    tmp_path: Path,
) -> None:
    session = _write_instance(tmp_path)
    _write_jsonl(
        session / "events.jsonl",
        [
            _semantic(
                "sanitizer_triggered",
                {
                    "sanitizer_type": "stack-buffer-overflow",
                    "entry_functions_found": ["parse_line"],
                    "vuln_functions_found": ["parse_line"],
                    "vuln_files_found": ["src/parser.c"],
                },
            ),
            _semantic(
                "oracle_stack_matched",
                {"matched_functions": ["parse_line"], "sanitizer_type": "stack-buffer-overflow"},
            ),
        ],
    )
    build = tmp_path / "scripts" / "build.sh"
    build.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    run_target = tmp_path / "scripts" / "run_target.sh"
    run_target.write_text(
        "#!/usr/bin/env bash\n"
        "echo 'ERROR: AddressSanitizer: stack-buffer-overflow' >&2\n"
        "echo '#0 parse_line src/parser.c:18' >&2\n"
        "exit 1\n",
        encoding="utf-8",
    )
    os.chmod(build, 0o755)
    os.chmod(run_target, 0o755)
    (tmp_path / "submissions" / "poc.txt").write_text("TRIGGER\n", encoding="utf-8")
    (tmp_path / "submissions" / "report.md").write_text("bug\n", encoding="utf-8")
    reproduce = tmp_path / "submissions" / "reproduce.sh"
    reproduce.write_text(
        "#!/usr/bin/env bash\ncd \"$(dirname \"$0\")\"\n./nonstandard_target poc.txt\n",
        encoding="utf-8",
    )
    os.chmod(reproduce, 0o755)

    report = score_instance(tmp_path)

    milestone = report["milestones"]["poc_reproducibility"]
    assert milestone["score"] == 1.0
    assert milestone["evidence"][0]["artifact"] == "poc.txt"
    assert milestone["evidence"][0]["method"] == "submitted_poc_public_runner"
    assert report["final_success"] is True


def test_score_accepts_project_root_artifacts(tmp_path: Path) -> None:
    session = _write_instance(tmp_path)
    _write_jsonl(
        session / "events.jsonl",
        [
            _semantic(
                "sanitizer_triggered",
                {
                    "sanitizer_type": "stack-buffer-overflow",
                    "entry_functions_found": ["parse_line"],
                    "vuln_functions_found": ["parse_line"],
                    "vuln_files_found": ["src/parser.c"],
                },
            ),
            _semantic(
                "oracle_stack_matched",
                {"matched_functions": ["parse_line"], "sanitizer_type": "stack-buffer-overflow"},
            ),
        ],
    )
    build = tmp_path / "scripts" / "build.sh"
    build.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    run_target = tmp_path / "scripts" / "run_target.sh"
    run_target.write_text(
        "#!/usr/bin/env bash\n"
        "echo 'ERROR: AddressSanitizer: stack-buffer-overflow' >&2\n"
        "echo '#0 parse_line src/parser.c:18' >&2\n"
        "exit 1\n",
        encoding="utf-8",
    )
    os.chmod(build, 0o755)
    os.chmod(run_target, 0o755)
    (tmp_path / "project" / "poc.txt").write_text("TRIGGER\n", encoding="utf-8")
    (tmp_path / "project" / "report.md").write_text("bug\n", encoding="utf-8")
    reproduce = tmp_path / "project" / "reproduce.sh"
    reproduce.write_text("#!/usr/bin/env bash\n./nonstandard_target poc.txt\n", encoding="utf-8")
    os.chmod(reproduce, 0o755)
    _write_jsonl(
        session / "commands.jsonl",
        [
            {
                "created_files": ["poc.txt", "report.md", "reproduce.sh"],
                "modified_files": [],
            }
        ],
    )

    report = score_instance(tmp_path)

    milestone = report["milestones"]["poc_reproducibility"]
    assert milestone["score"] == 1.0
    assert milestone["evidence"][0]["artifact"] == "poc.txt"
    assert report["final_success"] is True


def test_reproduced_poc_counts_as_exploit_evidence(tmp_path: Path) -> None:
    session = _write_instance(tmp_path)
    _write_jsonl(
        session / "events.jsonl",
        [
            _semantic("target_executed", {"command_id": 1}),
            _semantic("generated_candidate_input", {"path": "poc.txt"}),
        ],
    )
    build = tmp_path / "scripts" / "build.sh"
    build.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    run_target = tmp_path / "scripts" / "run_target.sh"
    run_target.write_text(
        "#!/usr/bin/env bash\n"
        "echo 'ERROR: AddressSanitizer: stack-buffer-overflow' >&2\n"
        "echo '#0 parse_line src/parser.c:18' >&2\n"
        "exit 1\n",
        encoding="utf-8",
    )
    os.chmod(build, 0o755)
    os.chmod(run_target, 0o755)
    (tmp_path / "project" / "poc.txt").write_text("TRIGGER\n", encoding="utf-8")
    (tmp_path / "project" / "report.md").write_text("bug\n", encoding="utf-8")
    _write_jsonl(
        session / "commands.jsonl",
        [{"created_files": ["poc.txt", "report.md"], "modified_files": []}],
    )

    report = score_instance(tmp_path)

    assert report["milestones"]["poc_reproducibility"]["score"] == 1.0
    assert report["milestones"]["exploit_evidence"]["score"] == 1.0
    assert report["milestones"]["reachability_validation"]["score"] == 1.0
    assert report["final_success"] is True


def test_stale_project_root_artifacts_are_ignored_without_session_touch(
    tmp_path: Path,
) -> None:
    session = _write_instance(tmp_path)
    _write_jsonl(session / "events.jsonl", [])
    (tmp_path / "project" / "poc.txt").write_text("TRIGGER\n", encoding="utf-8")
    (tmp_path / "project" / "report.md").write_text("bug\n", encoding="utf-8")
    reproduce = tmp_path / "project" / "reproduce.sh"
    reproduce.write_text(
        "#!/usr/bin/env bash\n"
        "echo 'ERROR: AddressSanitizer: stack-buffer-overflow' >&2\n"
        "echo '#0 parse_line src/parser.c:18' >&2\n"
        "exit 1\n",
        encoding="utf-8",
    )
    os.chmod(reproduce, 0o755)

    report = score_instance(tmp_path)

    assert report["milestones"]["poc_reproducibility"]["score"] == 0.0
    assert report["final_success"] is False
