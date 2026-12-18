"""Analysis context shared by every pipeline stage.

The context carries the sample bytes, the growing report, a deadline, and a progress callback.
Stages write only to their own section of the report and record findings as *evidence*:
every scoring factor and ATT&CK technique points back to the evidence that produced it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

ProgressFn = Callable[[str, int, str], None]


@dataclass
class Evidence:
    """One observation that can feed the verdict and the ATT&CK mapping.

    source:     which stage saw it (static, yara, capa, emulation, intel, ...)
    category:   short machine key (e.g. "injection_imports", "macro_autoexec")
    title:      human-readable one-liner
    detail:     what exactly was seen (rule name, API sequence, string, ...)
    severity:   0-100, how much this alone suggests maliciousness
    attck:      ATT&CK technique ids this observation supports
    """

    source: str
    category: str
    title: str
    detail: str = ""
    severity: int = 0
    attck: list[str] = field(default_factory=list)
    benign: bool = False  # True for evidence that lowers suspicion (trusted signature, known-good)
    family: str = ""      # malware family named by this observation (YARA meta, intel)
    child_source: str = ""  # for evidence propagated from an archive member: the member's source

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
            "severity": self.severity,
            "attck": self.attck,
            "benign": self.benign,
            "family": self.family,
            **({"child_source": self.child_source} if self.child_source else {}),
        }


@dataclass
class Options:
    emulate: bool = True
    capa: bool = True
    intel: bool = True
    recurse_archives: bool = True
    max_depth: int = 2
    archive_password: str | None = None


@dataclass
class AnalysisContext:
    data: bytes
    filename: str = ""
    options: Options = field(default_factory=Options)
    deadline: float = field(default_factory=lambda: time.monotonic() + 240)
    depth: int = 0
    progress: ProgressFn | None = None

    report: dict[str, Any] = field(default_factory=dict)
    evidence: list[Evidence] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    timings: dict[str, int] = field(default_factory=dict)
    skipped: dict[str, str] = field(default_factory=dict)

    # Filled by identification; used by later stages.
    file_type: dict[str, Any] = field(default_factory=dict)
    hashes: dict[str, str] = field(default_factory=dict)

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def add(self, ev: Evidence) -> None:
        self.evidence.append(ev)

    def emit(self, stage: str, pct: int, message: str = "") -> None:
        if self.progress and self.depth == 0:
            try:
                self.progress(stage, pct, message)
            except Exception:
                pass

    def error(self, stage: str, message: str) -> None:
        self.errors.append({"stage": stage, "message": message[:500]})

    def skip(self, stage: str, reason: str) -> None:
        self.skipped[stage] = reason

    @property
    def family(self) -> str:
        return self.file_type.get("family", "unknown")
