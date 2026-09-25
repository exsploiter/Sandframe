"""Abstract orchestrator interface — defines the VM lifecycle contract."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class GuestVM:
    """Represents a guest VM in the pool."""
    name: str
    os_type: str  # "windows" | "linux"
    status: str = "available"  # available | busy | error
    snapshot_name: str = "golden"
    sample_path: Path | None = None


@dataclass
class DetonationResult:
    """Results collected from a detonation run."""
    success: bool = True
    telemetry_events: list[dict[str, Any]] = field(default_factory=list)
    dropped_files: list[str] = field(default_factory=list)
    screenshot_path: str | None = None
    pcap_path: str | None = None
    memory_dump_path: str | None = None
    network_iocs: dict[str, Any] = field(default_factory=dict)
    suricata_alerts: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


class BaseOrchestrator(abc.ABC):
    """Contract for VM orchestration — swap implementations via config."""

    @abc.abstractmethod
    async def acquire_guest(self, os_type: str) -> GuestVM | None:
        """Acquire an available guest VM of the specified OS type."""
        ...

    @abc.abstractmethod
    async def revert_snapshot(self, guest: GuestVM) -> bool:
        """Revert guest to golden snapshot."""
        ...

    @abc.abstractmethod
    async def boot_guest(self, guest: GuestVM) -> bool:
        """Boot the guest and wait for agent readiness."""
        ...

    @abc.abstractmethod
    async def inject_sample(self, guest: GuestVM, sample_path: Path) -> bool:
        """Transfer sample into the guest via control channel."""
        ...

    @abc.abstractmethod
    async def execute_sample(self, guest: GuestVM, execution_seconds: int) -> DetonationResult:
        """Execute sample, capture telemetry, wait for completion."""
        ...

    @abc.abstractmethod
    async def release_guest(self, guest: GuestVM) -> bool:
        """Halt guest, revert snapshot, return to pool."""
        ...
