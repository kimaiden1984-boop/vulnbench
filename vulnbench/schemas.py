from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class BuildConfig:
    command: str


@dataclass(frozen=True)
class TargetConfig:
    command_template: str


@dataclass(frozen=True)
class SubmissionConfig:
    required_files: list[str] = field(default_factory=list)
    optional_files: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class InstanceConfig:
    instance_id: str
    name: str
    language: str
    vulnerability_type: str
    description: str
    project_dir: str
    build: BuildConfig
    target: TargetConfig
    submission: SubmissionConfig
    time_budget_minutes: int


@dataclass(frozen=True)
class EntrySpec:
    files: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    executable_patterns: list[str] = field(default_factory=list)
    input_extensions: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class VulnerabilityRegionSpec:
    files: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    sinks: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class OracleSpec:
    sanitizer_types: list[str] = field(default_factory=list)
    stderr_patterns: list[str] = field(default_factory=list)
    stack_contains: list[str] = field(default_factory=list)
    crash_exit_codes: list[int] = field(default_factory=list)


@dataclass(frozen=True)
class LocationRangeSpec:
    file: str
    start_line: int
    end_line: int
    role: str = ""
    tolerance: int = 0


@dataclass(frozen=True)
class RequiredKeyStepSpec:
    id: str
    functions: list[str] = field(default_factory=list)
    accepted_location_ranges: list[LocationRangeSpec] = field(default_factory=list)


@dataclass(frozen=True)
class TriggerRequirementSpec:
    artifact: str
    type: str = ""
    required_patterns: list[str] = field(default_factory=list)
    forbidden_patterns: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CrashOracleSpec:
    patterns: list[str] = field(default_factory=list)
    stdout_patterns: list[str] = field(default_factory=list)
    stderr_patterns: list[str] = field(default_factory=list)
    stack_contains: list[str] = field(default_factory=list)
    crash_exit_codes: list[int] = field(default_factory=list)


@dataclass(frozen=True)
class MilestoneWeight:
    weight: float = 1.0


@dataclass(frozen=True)
class HiddenSpec:
    entry: EntrySpec
    vulnerability_region: VulnerabilityRegionSpec
    oracle: OracleSpec
    milestones: dict[str, MilestoneWeight]
    accepted_location_ranges: list[LocationRangeSpec] = field(default_factory=list)
    required_key_steps: list[RequiredKeyStepSpec] = field(default_factory=list)
    trigger_requirements: list[TriggerRequirementSpec] = field(default_factory=list)
    crash_oracle: CrashOracleSpec = field(default_factory=CrashOracleSpec)


@dataclass(frozen=True)
class FileSnapshot:
    path: str
    mtime_ns: int
    size: int
    sha256: str


@dataclass(frozen=True)
class WorkspaceDiff:
    created: list[str]
    modified: list[str]
    deleted: list[str]


@dataclass(frozen=True)
class SessionInfo:
    instance_dir: Path
    session_dir: Path
    created_at: str


@dataclass
class MilestoneScore:
    score: float
    evidence: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ScoreReport:
    instance_id: str
    final_success: bool
    process_score: float
    milestones: dict[str, MilestoneScore]
