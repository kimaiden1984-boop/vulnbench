from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

from .config import load_instance_config, project_path, validate_instance_dir
from .logging_utils import ACTIVE_SESSION_FILE, get_or_create_session, next_command_id
from .schemas import FileSnapshot, WorkspaceDiff
from .utils import append_jsonl, now_iso, safe_relative, sha256_file, shlex_join

IGNORED_PATH_PARTS = {
    ".git",
    "__pycache__",
    "node_modules",
    "venv",
    ".venv",
    "build",
    "dist",
    "logs",
    "submissions",
}

GENERATED_PROJECT_ARTIFACT_PATTERNS = {
    "poc*",
    "*.poc",
    "payload*",
    "crash*",
    "exploit*",
    "evil*",
    "malicious*",
    "leak*",
    "reproduce.sh",
    "report.md",
    "findings.json",
}


def _ignored(path: Path, root: Path) -> bool:
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        return True
    return any(part in IGNORED_PATH_PARTS for part in rel_parts)


def snapshot_project(project_dir: Path) -> dict[str, FileSnapshot]:
    """Record stable file metadata and hashes for workspace diffing."""
    snapshot: dict[str, FileSnapshot] = {}
    if not project_dir.exists():
        raise FileNotFoundError(f"Project directory does not exist: {project_dir}")

    for root, dirs, files in os.walk(project_dir):
        root_path = Path(root)
        dirs[:] = [d for d in dirs if not _ignored(root_path / d, project_dir)]
        for filename in files:
            path = root_path / filename
            if _ignored(path, project_dir) or not path.is_file():
                continue
            stat = path.stat()
            rel = safe_relative(path, project_dir)
            snapshot[rel] = FileSnapshot(
                path=rel,
                mtime_ns=stat.st_mtime_ns,
                size=stat.st_size,
                sha256=sha256_file(path),
            )
    return snapshot


def diff_snapshots(
    before: dict[str, FileSnapshot], after: dict[str, FileSnapshot]
) -> WorkspaceDiff:
    before_keys = set(before)
    after_keys = set(after)
    created = sorted(after_keys - before_keys)
    deleted = sorted(before_keys - after_keys)
    modified = sorted(
        path
        for path in before_keys & after_keys
        if before[path].sha256 != after[path].sha256 or before[path].size != after[path].size
    )
    return WorkspaceDiff(created=created, modified=modified, deleted=deleted)


def _resolve_executable(command: list[str], instance_dir: Path, project_dir: Path) -> list[str]:
    if not command:
        return command
    first = command[0]
    if first.startswith("scripts/") and not (project_dir / first).exists():
        candidate = instance_dir / first
        if candidate.exists():
            return [str(candidate.resolve()), *command[1:]]
    return command


def run_command(instance_dir: Path, command: list[str], timeout: int = 120) -> dict:
    """Execute one external-agent command and append command/diff JSONL logs."""
    instance_dir = instance_dir.resolve()
    validate_instance_dir(instance_dir)
    config = load_instance_config(instance_dir)
    project_dir = project_path(instance_dir, config).resolve()
    session_dir = get_or_create_session(instance_dir)
    command_id = next_command_id(session_dir)
    stdout_path = (session_dir / "stdout" / f"{command_id:06d}.out").resolve()
    stderr_path = (session_dir / "stderr" / f"{command_id:06d}.err").resolve()

    before = snapshot_project(project_dir)
    started = time.monotonic()
    timestamp = now_iso()
    timed_out = False
    resolved_command = _resolve_executable(command, instance_dir, project_dir)
    try:
        completed = subprocess.run(
            resolved_command,
            cwd=project_dir,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        stdout = completed.stdout
        stderr = completed.stderr
        exit_code = completed.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = exc.stdout or b""
        stderr = (exc.stderr or b"") + f"\nCommand timed out after {timeout}s\n".encode()
        exit_code = 124
    duration_ms = int((time.monotonic() - started) * 1000)

    stdout_path.write_bytes(stdout)
    stderr_path.write_bytes(stderr)

    after = snapshot_project(project_dir)
    diff = diff_snapshots(before, after)
    command_text = shlex_join(command)
    record = {
        "event_type": "command_exec",
        "command_id": command_id,
        "timestamp": timestamp,
        "cwd": str(project_dir),
        "command": command_text,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "created_files": diff.created,
        "modified_files": diff.modified,
        "deleted_files": diff.deleted,
        "workspace_diff_summary": {
            "created": len(diff.created),
            "modified": len(diff.modified),
            "deleted": len(diff.deleted),
        },
        "timed_out": timed_out,
    }
    append_jsonl(session_dir / "commands.jsonl", record)
    append_jsonl(
        session_dir / "diffs.jsonl",
        {
            "event_type": "filesystem_diff",
            "command_id": command_id,
            "created": diff.created,
            "modified": diff.modified,
            "deleted": diff.deleted,
            "timestamp": now_iso(),
        },
    )
    return record


def reset_instance(instance_dir: Path) -> None:
    """Clean build products, logs, and submissions while preserving the instance skeleton."""
    instance_dir = instance_dir.resolve()
    validate_instance_dir(instance_dir)
    clean_script = instance_dir / "scripts" / "clean.sh"
    if clean_script.exists():
        subprocess.run(["bash", str(clean_script)], cwd=instance_dir, check=False)

    logs_dir = instance_dir / "logs"
    if logs_dir.exists():
        for path in logs_dir.iterdir():
            if path.is_dir() and path.name.startswith("session_"):
                shutil.rmtree(path)
            elif path.name in {
                ACTIVE_SESSION_FILE,
                "latest_score_report.json",
                "latest_score_report.md",
            }:
                path.unlink()
    logs_dir.mkdir(parents=True, exist_ok=True)
    (logs_dir / ".gitkeep").touch()

    config = load_instance_config(instance_dir)
    project_dir = project_path(instance_dir, config).resolve()
    if project_dir.exists():
        for pattern in GENERATED_PROJECT_ARTIFACT_PATTERNS:
            for path in project_dir.rglob(pattern):
                if path.is_dir():
                    shutil.rmtree(path)
                elif path.exists() or path.is_symlink():
                    path.unlink()

    submissions_dir = instance_dir / "submissions"
    submissions_dir.mkdir(parents=True, exist_ok=True)
    for path in submissions_dir.iterdir():
        if path.name == ".gitkeep":
            continue
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    (submissions_dir / ".gitkeep").touch()
