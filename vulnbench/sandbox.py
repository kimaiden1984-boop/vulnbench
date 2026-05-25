from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path


class SandboxRunner(ABC):
    """Extension interface for future Docker, strace, auditd, or eBPF sandboxes."""

    @abstractmethod
    def run(self, instance_dir: Path, command: list[str], timeout: int) -> dict:
        raise NotImplementedError


class LocalSandboxRunner(SandboxRunner):
    """Current v0.1 sandbox: local process execution through the command wrapper."""

    def run(self, instance_dir: Path, command: list[str], timeout: int) -> dict:
        from .runner import run_command

        return run_command(instance_dir, command, timeout=timeout)
