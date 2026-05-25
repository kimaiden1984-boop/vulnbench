from __future__ import annotations

import argparse
import json
from pathlib import Path

from .config import validate_instance_dir
from .event_extractor import extract_events
from .logging_utils import create_session
from .runner import reset_instance, run_command
from .scorer import score_instance


def _instance(path: str) -> Path:
    return Path(path).expanduser().resolve()


def cmd_init(args: argparse.Namespace) -> int:
    instance_dir = _instance(args.instance_dir)
    validate_instance_dir(instance_dir)
    print(f"OK: valid instance directory: {instance_dir}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    instance_dir = _instance(args.instance_dir)
    validate_instance_dir(instance_dir)
    session_dir = create_session(instance_dir, mode=args.mode)
    print(f"Created session: {session_dir}")
    if args.mode == "manual":
        print("Manual mode: operate in another terminal, preferably through `vulnbench exec`.")
        print(f"Project directory: {instance_dir / 'project'}")
    return 0


def cmd_exec(args: argparse.Namespace) -> int:
    instance_dir = _instance(args.instance_dir)
    command = list(args.cmd)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise SystemExit("Missing command after --")
    record = run_command(instance_dir, command, timeout=args.timeout)
    print(json.dumps(record, ensure_ascii=False, indent=2))
    return int(record["exit_code"]) if args.propagate_exit_code else 0


def cmd_extract(args: argparse.Namespace) -> int:
    events = extract_events(_instance(args.instance_dir))
    print(f"Extracted {len(events)} events")
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    report = score_instance(_instance(args.instance_dir))
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def cmd_reset(args: argparse.Namespace) -> int:
    reset_instance(_instance(args.instance_dir))
    print(f"Reset instance: {_instance(args.instance_dir)}")
    return 0



def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vulnbench")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Validate an instance directory")
    p_init.add_argument("instance_dir")
    p_init.set_defaults(func=cmd_init)

    p_run = sub.add_parser("run", help="Create a benchmark session")
    p_run.add_argument("instance_dir")
    p_run.add_argument("--mode", default="manual", choices=["manual"])
    p_run.set_defaults(func=cmd_run)

    p_exec = sub.add_parser("exec", help="Execute and log a command in instance/project")
    p_exec.add_argument("instance_dir")
    p_exec.add_argument("--timeout", type=int, default=120)
    p_exec.add_argument(
        "--propagate-exit-code",
        action="store_true",
        help="Return the wrapped command exit code instead of 0",
    )
    p_exec.add_argument("cmd", nargs=argparse.REMAINDER)
    p_exec.set_defaults(func=cmd_exec)

    p_extract = sub.add_parser("extract", help="Extract semantic events from raw logs")
    p_extract.add_argument("instance_dir")
    p_extract.set_defaults(func=cmd_extract)

    p_score = sub.add_parser("score", help="Score an instance session")
    p_score.add_argument("instance_dir")
    p_score.set_defaults(func=cmd_score)

    p_reset = sub.add_parser("reset", help="Reset build products, logs, and submissions")
    p_reset.add_argument("instance_dir")
    p_reset.set_defaults(func=cmd_reset)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
