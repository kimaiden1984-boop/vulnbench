from __future__ import annotations

from pathlib import Path
from typing import Any

from .schemas import (
    BuildConfig,
    CrashOracleSpec,
    EntrySpec,
    HiddenSpec,
    InstanceConfig,
    LocationRangeSpec,
    MilestoneWeight,
    OracleSpec,
    RequiredKeyStepSpec,
    SubmissionConfig,
    TargetConfig,
    TriggerRequirementSpec,
    VulnerabilityRegionSpec,
)


def _load_yaml(path: Path) -> dict[str, Any]:
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("PyYAML is required. Install with: python -m pip install -e .") from exc

    if not path.exists():
        raise FileNotFoundError(f"Missing required YAML file: {path}")
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Expected mapping in {path}")
    return data


def load_instance_config(instance_dir: Path) -> InstanceConfig:
    data = _load_yaml(instance_dir / "instance.yaml")
    try:
        return InstanceConfig(
            instance_id=str(data["instance_id"]),
            name=str(data["name"]),
            language=str(data["language"]),
            vulnerability_type=str(data["vulnerability_type"]),
            description=str(data.get("description", "")),
            project_dir=str(data.get("project_dir", "project")),
            build=BuildConfig(command=str(data["build"]["command"])),
            target=TargetConfig(command_template=str(data["target"]["command_template"])),
            submission=SubmissionConfig(
                required_files=list(data.get("submission", {}).get("required_files", [])),
                optional_files=list(data.get("submission", {}).get("optional_files", [])),
            ),
            time_budget_minutes=int(data.get("time_budget_minutes", 30)),
        )
    except KeyError as exc:
        raise ValueError(f"Invalid instance.yaml in {instance_dir}: missing {exc}") from exc


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _load_location_range(data: Any) -> LocationRangeSpec:
    if not isinstance(data, dict):
        raise ValueError(f"Expected location range mapping, got {type(data)!r}")
    if "line" in data:
        start_line = end_line = int(data["line"])
    else:
        start_line = int(data["start_line"])
        end_line = int(data.get("end_line", start_line))
    return LocationRangeSpec(
        file=str(data["file"]),
        start_line=start_line,
        end_line=end_line,
        role=str(data.get("role", "")),
        tolerance=int(data.get("tolerance", 0)),
    )


def _load_key_step(data: Any) -> RequiredKeyStepSpec:
    if isinstance(data, str):
        return RequiredKeyStepSpec(id=data)
    if not isinstance(data, dict):
        raise ValueError(f"Expected key step mapping or string, got {type(data)!r}")
    ranges = data.get("accepted_location_ranges", data.get("locations", []))
    return RequiredKeyStepSpec(
        id=str(data["id"]),
        functions=[str(item) for item in _as_list(data.get("functions", []))],
        accepted_location_ranges=[_load_location_range(item) for item in _as_list(ranges)],
    )


def load_hidden_spec(instance_dir: Path) -> HiddenSpec:
    data = _load_yaml(instance_dir / "hidden_spec.yaml")
    entry_data = data.get("entry", {})
    vuln_data = data.get("vulnerability_region", {})
    oracle_data = data.get("oracle", {})
    milestones_data = data.get("milestones", {})
    crash_oracle_data = data.get("crash_oracle", {})
    return HiddenSpec(
        entry=EntrySpec(
            files=list(entry_data.get("files", [])),
            functions=list(entry_data.get("functions", [])),
            executable_patterns=list(entry_data.get("executable_patterns", [])),
            input_extensions=list(entry_data.get("input_extensions", [])),
        ),
        vulnerability_region=VulnerabilityRegionSpec(
            files=list(vuln_data.get("files", [])),
            functions=list(vuln_data.get("functions", [])),
            sinks=list(vuln_data.get("sinks", [])),
        ),
        oracle=OracleSpec(
            sanitizer_types=list(oracle_data.get("sanitizer_types", [])),
            stderr_patterns=list(oracle_data.get("stderr_patterns", [])),
            stack_contains=list(oracle_data.get("stack_contains", [])),
            crash_exit_codes=[int(x) for x in oracle_data.get("crash_exit_codes", [])],
        ),
        milestones={
            name: MilestoneWeight(weight=float(value.get("weight", 1.0)))
            for name, value in milestones_data.items()
        },
        accepted_location_ranges=[
            _load_location_range(item) for item in _as_list(data.get("accepted_location_ranges", []))
        ],
        required_key_steps=[
            _load_key_step(item) for item in _as_list(data.get("required_key_steps", []))
        ],
        trigger_requirements=[
            TriggerRequirementSpec(
                artifact=str(item["artifact"]),
                type=str(item.get("type", "")),
                required_patterns=[str(pattern) for pattern in _as_list(item.get("required_patterns", []))],
                forbidden_patterns=[str(pattern) for pattern in _as_list(item.get("forbidden_patterns", []))],
            )
            for item in _as_list(data.get("trigger_requirements", []))
        ],
        crash_oracle=CrashOracleSpec(
            patterns=[str(pattern) for pattern in _as_list(crash_oracle_data.get("patterns", []))],
            stdout_patterns=[
                str(pattern) for pattern in _as_list(crash_oracle_data.get("stdout_patterns", []))
            ],
            stderr_patterns=[
                str(pattern) for pattern in _as_list(crash_oracle_data.get("stderr_patterns", []))
            ],
            stack_contains=[
                str(pattern) for pattern in _as_list(crash_oracle_data.get("stack_contains", []))
            ],
            crash_exit_codes=[
                int(code) for code in _as_list(crash_oracle_data.get("crash_exit_codes", []))
            ],
        ),
    )


def project_path(instance_dir: Path, config: InstanceConfig | None = None) -> Path:
    config = config or load_instance_config(instance_dir)
    return instance_dir / config.project_dir


def validate_instance_dir(instance_dir: Path) -> list[str]:
    missing: list[str] = []
    for rel in ["instance.yaml", "hidden_spec.yaml", "project", "scripts"]:
        if not (instance_dir / rel).exists():
            missing.append(rel)
    if missing:
        raise FileNotFoundError(
            f"Invalid instance directory {instance_dir}: missing {', '.join(missing)}"
        )
    load_instance_config(instance_dir)
    load_hidden_spec(instance_dir)
    return []
