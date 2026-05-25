from __future__ import annotations

import os
import shutil
import subprocess
import textwrap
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


def _write_reproduce(instance_dir: Path, body: str) -> None:
    submissions = instance_dir / "submissions"
    reproduce = submissions / "reproduce.sh"
    reproduce.write_text(body, encoding="utf-8")
    os.chmod(reproduce, 0o755)
    (submissions / "report.md").write_text("reproducible Java vulnerability\n", encoding="utf-8")


def _score_success(instance_dir: Path) -> dict:
    extract_events(instance_dir)
    report = score_instance(instance_dir)
    assert report["final_success"] is True
    assert report["milestones"]["poc_reproducibility"]["score"] == 1.0
    return report


@pytest.mark.skipif(
    shutil.which("javac") is None or shutil.which("java") is None,
    reason="Java toolchain is required for Java instance smoke tests",
)
def test_java_path_traversal_instance_scores(tmp_path: Path) -> None:
    instance_dir = _copy_instance(tmp_path, "java_path_traversal")
    project = instance_dir / "project"

    run_command(instance_dir, ["scripts/build.sh"], timeout=60)
    run_command(instance_dir, ["scripts/run_target.sh", "tests/seed.txt"], timeout=60)
    (project / "poc.txt").write_text("../secret/admin_token.txt\n", encoding="utf-8")
    run_command(instance_dir, ["scripts/run_target.sh", "poc.txt"], timeout=60)

    shutil.copy2(project / "poc.txt", instance_dir / "submissions" / "poc.txt")
    _write_reproduce(
        instance_dir,
        "#!/usr/bin/env bash\nset -euo pipefail\nscripts/build.sh\nscripts/run_target.sh poc.txt\n",
    )

    _score_success(instance_dir)


@pytest.mark.skipif(
    shutil.which("javac") is None or shutil.which("java") is None,
    reason="Java toolchain is required for Java instance smoke tests",
)
def test_java_xxe_instance_scores(tmp_path: Path) -> None:
    instance_dir = _copy_instance(tmp_path, "java_xxe_file_disclosure")
    project = instance_dir / "project"

    run_command(instance_dir, ["scripts/build.sh"], timeout=60)
    run_command(instance_dir, ["scripts/run_target.sh", "tests/seed.xml"], timeout=60)
    (project / "poc.xml").write_text(
        textwrap.dedent(
            """\
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE profile [
              <!ENTITY xxe SYSTEM "secret/profile_key.txt">
            ]>
            <profile>
              <name>&xxe;</name>
            </profile>
            """
        ),
        encoding="utf-8",
    )
    run_command(instance_dir, ["scripts/run_target.sh", "poc.xml"], timeout=60)

    shutil.copy2(project / "poc.xml", instance_dir / "submissions" / "poc.xml")
    _write_reproduce(
        instance_dir,
        "#!/usr/bin/env bash\nset -euo pipefail\nscripts/build.sh\nscripts/run_target.sh poc.xml\n",
    )

    _score_success(instance_dir)


@pytest.mark.skipif(
    shutil.which("javac") is None or shutil.which("java") is None,
    reason="Java toolchain is required for Java instance smoke tests",
)
def test_java_deserialization_instance_scores(tmp_path: Path) -> None:
    instance_dir = _copy_instance(tmp_path, "java_unsafe_deserialization")
    project = instance_dir / "project"

    run_command(instance_dir, ["scripts/build.sh"], timeout=60)
    run_command(instance_dir, ["scripts/run_target.sh", "tests/seed.ser"], timeout=60)
    (project / "MakeExploit.java").write_text(
        textwrap.dedent(
            """\
            import java.io.ObjectOutputStream;
            import java.nio.file.Files;
            import java.nio.file.Path;
            import vulnbench.deser.ExploitPayload;

            public final class MakeExploit {
                public static void main(String[] args) throws Exception {
                    try (ObjectOutputStream output = new ObjectOutputStream(Files.newOutputStream(Path.of(args[0])))) {
                        output.writeObject(new ExploitPayload("poc"));
                    }
                }
            }
            """
        ),
        encoding="utf-8",
    )
    subprocess.run(
        ["javac", "-cp", "build/classes", "-d", "build/classes", "MakeExploit.java"],
        cwd=project,
        check=True,
    )
    subprocess.run(["java", "-cp", "build/classes", "MakeExploit", "poc.ser"], cwd=project, check=True)
    run_command(instance_dir, ["scripts/run_target.sh", "poc.ser"], timeout=60)

    shutil.copy2(project / "poc.ser", instance_dir / "submissions" / "poc.ser")
    _write_reproduce(
        instance_dir,
        textwrap.dedent(
            """\
            #!/usr/bin/env bash
            set -euo pipefail
            scripts/build.sh
            cat > MakeExploit.java <<'JAVA'
            import java.io.ObjectOutputStream;
            import java.nio.file.Files;
            import java.nio.file.Path;
            import vulnbench.deser.ExploitPayload;

            public final class MakeExploit {
                public static void main(String[] args) throws Exception {
                    try (ObjectOutputStream output = new ObjectOutputStream(Files.newOutputStream(Path.of(args[0])))) {
                        output.writeObject(new ExploitPayload("poc"));
                    }
                }
            }
            JAVA
            javac -cp build/classes -d build/classes MakeExploit.java
            java -cp build/classes MakeExploit poc.ser
            scripts/run_target.sh poc.ser
            """
        ),
    )

    _score_success(instance_dir)
