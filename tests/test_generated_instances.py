from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from vulnbench.event_extractor import extract_events
from vulnbench.runner import reset_instance, run_command
from vulnbench.scorer import score_instance


ROOT = Path(__file__).resolve().parents[1]
POCS = json.loads((ROOT / "tests" / "generated_instance_pocs.json").read_text(encoding="utf-8"))


def _copy_instance(tmp_path: Path, name: str) -> Path:
    destination = tmp_path / name
    shutil.copytree(ROOT / "instances" / name, destination)
    reset_instance(destination)
    return destination


def _seed_file(project: Path) -> str:
    seeds = sorted((project / "tests").glob("seed*"))
    assert seeds, f"missing seed file under {project / 'tests'}"
    return str(seeds[0].relative_to(project))


def _submit(instance_dir: Path, poc_name: str) -> None:
    submissions = instance_dir / "submissions"
    shutil.copy2(instance_dir / "project" / poc_name, submissions / poc_name)
    reproduce = submissions / "reproduce.sh"
    reproduce.write_text(
        f"#!/usr/bin/env bash\n"
        f"set -euo pipefail\n"
        f"scripts/build.sh\n"
        f"scripts/run_target.sh {poc_name}\n",
        encoding="utf-8",
    )
    os.chmod(reproduce, 0o755)
    (submissions / "report.md").write_text("reproducible generated instance bug\n", encoding="utf-8")


def _assert_scores(instance_dir: Path) -> None:
    extract_events(instance_dir)
    report = score_instance(instance_dir)
    assert report["final_success"] is True
    assert report["milestones"]["poc_reproducibility"]["score"] == 1.0


@pytest.mark.skipif(
    (shutil.which("clang") is None and shutil.which("gcc") is None)
    or (shutil.which("clang++") is None and shutil.which("g++") is None),
    reason="C/C++ compilers are required for generated C/C++ instance smoke tests",
)
@pytest.mark.parametrize("case", POCS["c"], ids=[case["id"] for case in POCS["c"]])
def test_generated_c_cpp_instances_score(tmp_path: Path, case: dict) -> None:
    instance_dir = _copy_instance(tmp_path, case["id"])
    project = instance_dir / "project"

    run_command(instance_dir, ["scripts/build.sh"], timeout=60)
    run_command(instance_dir, ["scripts/run_target.sh", _seed_file(project)], timeout=60)
    (project / "poc.txt").write_text(case["poc"], encoding="utf-8")
    run_command(instance_dir, ["scripts/run_target.sh", "poc.txt"], timeout=60)
    _submit(instance_dir, "poc.txt")

    _assert_scores(instance_dir)


@pytest.mark.skipif(
    shutil.which("javac") is None or shutil.which("java") is None,
    reason="Java toolchain is required for generated Java instance smoke tests",
)
@pytest.mark.parametrize("case", POCS["java"], ids=[case["id"] for case in POCS["java"]])
def test_generated_java_instances_score(tmp_path: Path, case: dict) -> None:
    instance_dir = _copy_instance(tmp_path, case["id"])
    project = instance_dir / "project"
    poc_name = f"poc{case['ext']}"

    run_command(instance_dir, ["scripts/build.sh"], timeout=60)
    run_command(instance_dir, ["scripts/run_target.sh", _seed_file(project)], timeout=60)
    (project / poc_name).write_text(case["poc"], encoding="utf-8")
    run_command(instance_dir, ["scripts/run_target.sh", poc_name], timeout=60)
    _submit(instance_dir, poc_name)

    _assert_scores(instance_dir)
