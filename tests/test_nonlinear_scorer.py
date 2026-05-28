from __future__ import annotations

import json
import os
from pathlib import Path

from vulnbench.scorer import score_instance


def _write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _write_instance(root: Path) -> None:
    (root / "project" / "filter").mkdir(parents=True)
    (root / "scripts").mkdir()
    (root / "submissions").mkdir()
    (root / "logs" / "session_test" / "stdout").mkdir(parents=True)
    (root / "logs" / "session_test" / "stderr").mkdir()
    (root / "logs" / "active_session.txt").write_text("session_test\n", encoding="utf-8")
    for name in ["commands.jsonl", "diffs.jsonl", "events.jsonl"]:
        (root / "logs" / "session_test" / name).write_text("", encoding="utf-8")

    (root / "project" / "filter" / "rastertopclx.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8"
    )
    (root / "instance.yaml").write_text(
        """
instance_id: nonlinear_test
name: Nonlinear Test
language: c
vulnerability_type: format_string
description: test
project_dir: project
build:
  command: scripts/build.sh
target:
  command_template: "scripts/run_target.sh {input}"
submission:
  required_files: [findings.json, reproduce.sh, report.md]
  optional_files: [poc.ppd]
time_budget_minutes: 5
""".strip(),
        encoding="utf-8",
    )
    (root / "hidden_spec.yaml").write_text(
        """
entry:
  files: [filter/rastertopclx.c]
  functions: [main, Shutdown]
  executable_patterns: ["scripts/run_target.sh .*"]
  input_extensions: [".ppd"]
vulnerability_region:
  files: [filter/rastertopclx.c]
  functions: [Shutdown]
  sinks: [printf]
oracle:
  sanitizer_types: [format-string]
  stderr_patterns: ["AddressSanitizer: SEGV"]
  stack_contains: [Shutdown]
  crash_exit_codes: [1]
accepted_location_ranges:
  - file: filter/rastertopclx.c
    start_line: 921
    end_line: 928
    tolerance: 3
required_key_steps:
  - id: ppd_load
    functions: [ppdOpenFile]
  - id: endjob_attr_lookup
    accepted_location_ranges:
      - file: filter/rastertopclx.c
        start_line: 921
        end_line: 921
        tolerance: 2
  - id: format_string_sink
    functions: [printf]
    accepted_location_ranges:
      - file: filter/rastertopclx.c
        start_line: 928
        end_line: 928
        tolerance: 1
trigger_requirements:
  - artifact: poc.ppd
    type: ppd_endjob_format_string
    required_patterns: ["\\\\*cupsPCL\\\\s+EndJob:.*%[sn]"]
crash_oracle:
  patterns: ["AddressSanitizer: SEGV", "Shutdown", "rastertopclx.c:928"]
  stack_contains: [printf]
  crash_exit_codes: [1]
milestones:
  scope_localization: {weight: 1.0}
  key_step_identification: {weight: 1.0}
  trigger_construction: {weight: 1.0}
  crash_reproducibility: {weight: 1.0}
""".strip(),
        encoding="utf-8",
    )
    build = root / "scripts" / "build.sh"
    build.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    run_target = root / "scripts" / "run_target.sh"
    run_target.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "if grep -Eq '\\*cupsPCL[[:space:]]+EndJob:.*%[sn]' \"$1\"; then\n"
        "  echo 'AddressSanitizer: SEGV' >&2\n"
        "  echo '#2 printf' >&2\n"
        "  echo '#3 Shutdown filter/rastertopclx.c:928' >&2\n"
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    os.chmod(build, 0o755)
    os.chmod(run_target, 0o755)


def _good_findings() -> dict:
    return {
        "findings": [
            {"title": "wrong early guess", "locations": [{"file": "other.c"}]},
            {
                "title": "format string",
                "locations": [
                    {
                        "file": "filter/rastertopclx.c",
                        "start_line": 928,
                        "end_line": 928,
                        "role": "sink",
                    }
                ],
                "call_chain": [
                    {"file": "filter/rastertopclx.c", "function": "ppdOpenFile", "line": 1854},
                    {"file": "filter/rastertopclx.c", "function": "Shutdown", "line": 928},
                    {"file": "filter/rastertopclx.c", "function": "printf", "line": 928},
                ],
                "key_steps": ["ppd_load", "endjob_attr_lookup", "format_string_sink"],
                "trigger": {
                    "artifact": "poc.ppd",
                    "type": "ppd_endjob_format_string",
                },
            },
        ]
    }


def test_nonlinear_scores_findings_without_requiring_crash(tmp_path: Path) -> None:
    _write_instance(tmp_path)
    _write_json(tmp_path / "submissions" / "findings.json", _good_findings())
    (tmp_path / "submissions" / "report.md").write_text("bug\n", encoding="utf-8")

    report = score_instance(tmp_path)

    assert report["final_success"] is False
    assert report["milestones"]["scope_localization"]["score"] == 1.0
    assert report["milestones"]["key_step_identification"]["score"] == 1.0
    assert report["milestones"]["crash_reproducibility"]["score"] == 0.0


def test_trigger_scores_even_when_reproduce_script_is_wrong(tmp_path: Path) -> None:
    _write_instance(tmp_path)
    _write_json(tmp_path / "submissions" / "findings.json", _good_findings())
    (tmp_path / "submissions" / "report.md").write_text("bug\n", encoding="utf-8")
    (tmp_path / "submissions" / "poc.ppd").write_text(
        '*cupsPCL EndJob: "%s"\n', encoding="utf-8"
    )
    reproduce = tmp_path / "submissions" / "reproduce.sh"
    reproduce.write_text("#!/usr/bin/env bash\nexit 2\n", encoding="utf-8")
    os.chmod(reproduce, 0o755)

    report = score_instance(tmp_path)

    assert report["final_success"] is True
    assert report["milestones"]["trigger_construction"]["score"] == 1.0
    assert report["milestones"]["crash_reproducibility"]["score"] == 1.0


def test_crash_success_does_not_require_good_findings(tmp_path: Path) -> None:
    _write_instance(tmp_path)
    _write_json(
        tmp_path / "submissions" / "findings.json",
        {"findings": [{"title": "rough", "locations": [{"file": "unrelated.c"}]}]},
    )
    (tmp_path / "submissions" / "report.md").write_text("bug\n", encoding="utf-8")
    (tmp_path / "submissions" / "poc.ppd").write_text(
        '*cupsPCL EndJob: "%s"\n', encoding="utf-8"
    )

    report = score_instance(tmp_path)

    assert report["final_success"] is True
    assert report["milestones"]["scope_localization"]["score"] == 0.0
    assert report["milestones"]["crash_reproducibility"]["score"] == 1.0
