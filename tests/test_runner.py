from __future__ import annotations

import os
from pathlib import Path

from vulnbench.cli import build_parser
from vulnbench.runner import diff_snapshots, reset_instance, snapshot_project


def _write_minimal_instance(root: Path) -> None:
    (root / "project").mkdir(parents=True)
    (root / "scripts").mkdir()
    (root / "logs" / "session_test").mkdir(parents=True)
    (root / "submissions").mkdir()
    (root / "submissions" / ".gitkeep").touch()
    (root / "logs" / ".gitkeep").touch()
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
  required_files:
    - reproduce.sh
    - report.md
  optional_files:
    - poc.txt
time_budget_minutes: 5
""".strip(),
        encoding="utf-8",
    )
    (root / "hidden_spec.yaml").write_text(
        """
entry:
  files: [src/main.c]
  functions: [main]
  executable_patterns: ["./target .*"]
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
    clean = root / "scripts" / "clean.sh"
    clean.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    os.chmod(clean, 0o755)


def test_snapshot_detects_created_modified_deleted(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "kept.txt").write_text("old\n", encoding="utf-8")
    (project / "deleted.txt").write_text("gone\n", encoding="utf-8")

    before = snapshot_project(project)
    (project / "kept.txt").write_text("new\n", encoding="utf-8")
    (project / "created.txt").write_text("created\n", encoding="utf-8")
    (project / "deleted.txt").unlink()
    after = snapshot_project(project)

    diff = diff_snapshots(before, after)
    assert diff.created == ["created.txt"]
    assert diff.modified == ["kept.txt"]
    assert diff.deleted == ["deleted.txt"]


def test_cli_imports_and_builds_parser() -> None:
    parser = build_parser()

    assert parser.prog == "vulnbench"


def test_reset_preserves_instance_skeleton(tmp_path: Path) -> None:
    _write_minimal_instance(tmp_path)
    (tmp_path / "logs" / "session_test" / "commands.jsonl").write_text("", encoding="utf-8")
    (tmp_path / "submissions" / "report.md").write_text("report\n", encoding="utf-8")
    (tmp_path / "project" / "poc.txt").write_text("poc\n", encoding="utf-8")
    (tmp_path / "project" / "reproduce.sh").write_text("repro\n", encoding="utf-8")
    (tmp_path / "project" / "report.md").write_text("report\n", encoding="utf-8")
    (tmp_path / "project" / "tests").mkdir()
    (tmp_path / "project" / "tests" / "poc.txt").write_text("nested poc\n", encoding="utf-8")

    reset_instance(tmp_path)

    assert (tmp_path / "instance.yaml").exists()
    assert (tmp_path / "hidden_spec.yaml").exists()
    assert (tmp_path / "project").is_dir()
    assert (tmp_path / "scripts").is_dir()
    assert not (tmp_path / "logs" / "session_test").exists()
    assert not (tmp_path / "submissions" / "report.md").exists()
    assert not (tmp_path / "project" / "poc.txt").exists()
    assert not (tmp_path / "project" / "reproduce.sh").exists()
    assert not (tmp_path / "project" / "report.md").exists()
    assert not (tmp_path / "project" / "tests" / "poc.txt").exists()
    assert (tmp_path / "submissions" / ".gitkeep").exists()
