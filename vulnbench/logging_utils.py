from __future__ import annotations

from pathlib import Path

from .config import load_instance_config
from .utils import ensure_dir, now_iso, write_json

SESSION_PREFIX = "session_"
ACTIVE_SESSION_FILE = "active_session.txt"


def logs_dir(instance_dir: Path) -> Path:
    return ensure_dir(instance_dir / "logs")


def create_session(instance_dir: Path, mode: str = "manual") -> Path:
    base = logs_dir(instance_dir)
    from datetime import datetime

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    session_dir = base / f"{SESSION_PREFIX}{stamp}"
    suffix = 1
    while session_dir.exists():
        session_dir = base / f"{SESSION_PREFIX}{stamp}_{suffix}"
        suffix += 1

    ensure_dir(session_dir)
    ensure_dir(session_dir / "stdout")
    ensure_dir(session_dir / "stderr")
    for name in ["commands.jsonl", "events.jsonl", "diffs.jsonl"]:
        (session_dir / name).write_text("", encoding="utf-8")

    config = load_instance_config(instance_dir)
    write_json(
        session_dir / "session_meta.json",
        {
            "instance_id": config.instance_id,
            "instance_dir": str(instance_dir.resolve()),
            "session_dir": str(session_dir.resolve()),
            "mode": mode,
            "created_at": now_iso(),
            "active": True,
        },
    )
    (base / ACTIVE_SESSION_FILE).write_text(session_dir.name + "\n", encoding="utf-8")
    return session_dir


def latest_session_dir(instance_dir: Path) -> Path | None:
    base = logs_dir(instance_dir)
    sessions = sorted(
        [p for p in base.iterdir() if p.is_dir() and p.name.startswith(SESSION_PREFIX)],
        key=lambda p: p.name,
    )
    return sessions[-1] if sessions else None


def active_session_dir(instance_dir: Path) -> Path | None:
    active_file = logs_dir(instance_dir) / ACTIVE_SESSION_FILE
    if active_file.exists():
        name = active_file.read_text(encoding="utf-8").strip()
        if name:
            candidate = logs_dir(instance_dir) / name
            if candidate.exists():
                return candidate
    return latest_session_dir(instance_dir)


def get_or_create_session(instance_dir: Path, mode: str = "manual") -> Path:
    return active_session_dir(instance_dir) or create_session(instance_dir, mode=mode)


def require_read_session(instance_dir: Path) -> Path:
    session_dir = active_session_dir(instance_dir)
    if session_dir is None:
        raise FileNotFoundError(f"No session found under {instance_dir / 'logs'}")
    return session_dir


def next_command_id(session_dir: Path) -> int:
    path = session_dir / "commands.jsonl"
    if not path.exists():
        return 1
    count = 0
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                count += 1
    return count + 1
