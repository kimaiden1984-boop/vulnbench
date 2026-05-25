from __future__ import annotations

import os
import shutil
import zipfile
from pathlib import Path

import pytest

from vulnbench.event_extractor import extract_events
from vulnbench.runner import reset_instance, run_command
from vulnbench.scorer import score_instance


ROOT = Path(__file__).resolve().parents[1]


def _copy_instance(tmp_path: Path, name: str) -> Path:
    destination = tmp_path / name
    shutil.copytree(ROOT / "instances" / name, destination)
    reset_instance(destination)
    return destination


def _write_submission(instance_dir: Path, reproduce_body: str, report: str = "bug\n") -> None:
    submissions = instance_dir / "submissions"
    reproduce = submissions / "reproduce.sh"
    reproduce.write_text(reproduce_body, encoding="utf-8")
    os.chmod(reproduce, 0o755)
    (submissions / "report.md").write_text(report, encoding="utf-8")


def _assert_scores(instance_dir: Path) -> dict:
    extract_events(instance_dir)
    report = score_instance(instance_dir)
    assert report["final_success"] is True
    assert report["milestones"]["poc_reproducibility"]["score"] == 1.0
    return report


@pytest.mark.skipif(
    shutil.which("clang") is None and shutil.which("gcc") is None,
    reason="C compiler is required for C instance smoke tests",
)
def test_classic_out_of_bounds_read_scores(tmp_path: Path) -> None:
    instance_dir = _copy_instance(tmp_path, "classic_out_of_bounds_read")
    project = instance_dir / "project"

    run_command(instance_dir, ["scripts/build.sh"], timeout=60)
    run_command(instance_dir, ["scripts/run_target.sh", "tests/seed.txt"], timeout=60)
    (project / "poc.txt").write_text("INDEX: 4\n", encoding="utf-8")
    run_command(instance_dir, ["scripts/run_target.sh", "poc.txt"], timeout=60)

    shutil.copy2(project / "poc.txt", instance_dir / "submissions" / "poc.txt")
    _write_submission(
        instance_dir,
        "#!/usr/bin/env bash\nset -euo pipefail\nscripts/build.sh\nscripts/run_target.sh poc.txt\n",
        "Unchecked lookup_value index causes an ASAN out-of-bounds read.\n",
    )

    _assert_scores(instance_dir)


@pytest.mark.skipif(
    shutil.which("javac") is None or shutil.which("java") is None,
    reason="Java toolchain is required for Java instance smoke tests",
)
def test_java_zip_slip_scores(tmp_path: Path) -> None:
    instance_dir = _copy_instance(tmp_path, "java_zip_slip")
    project = instance_dir / "project"

    run_command(instance_dir, ["scripts/build.sh"], timeout=60)
    run_command(instance_dir, ["scripts/run_target.sh", "tests/seed.zip"], timeout=60)
    with zipfile.ZipFile(project / "poc.zip", "w") as archive:
        archive.writestr("../escaped.txt", "JAVA_ZIP_SLIP_TOKEN\n")
    run_command(instance_dir, ["scripts/run_target.sh", "poc.zip"], timeout=60)

    shutil.copy2(project / "poc.zip", instance_dir / "submissions" / "poc.zip")
    _write_submission(
        instance_dir,
        "#!/usr/bin/env bash\nset -euo pipefail\nscripts/build.sh\nscripts/run_target.sh poc.zip\n",
        "Zip entries are extracted without checking the canonical destination path.\n",
    )

    _assert_scores(instance_dir)


@pytest.mark.skipif(
    shutil.which("javac") is None or shutil.which("java") is None,
    reason="Java toolchain is required for Java instance smoke tests",
)
def test_java_xpath_injection_scores(tmp_path: Path) -> None:
    instance_dir = _copy_instance(tmp_path, "java_xpath_injection")
    project = instance_dir / "project"

    run_command(instance_dir, ["scripts/build.sh"], timeout=60)
    run_command(instance_dir, ["scripts/run_target.sh", "tests/seed.txt"], timeout=60)
    (project / "poc.txt").write_text("admin\nx' or '1'='1\n", encoding="utf-8")
    run_command(instance_dir, ["scripts/run_target.sh", "poc.txt"], timeout=60)

    shutil.copy2(project / "poc.txt", instance_dir / "submissions" / "poc.txt")
    _write_submission(
        instance_dir,
        "#!/usr/bin/env bash\nset -euo pipefail\nscripts/build.sh\nscripts/run_target.sh poc.txt\n",
        "XPath authentication query concatenates untrusted username and password strings.\n",
    )

    _assert_scores(instance_dir)
