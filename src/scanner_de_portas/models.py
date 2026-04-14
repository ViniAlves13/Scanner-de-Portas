from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class ScanState(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED_OR_TIMEOUT = "filtered_or_timeout"
    UNREACHABLE = "unreachable"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class TargetInfo:
    target: str
    original: str
    resolved_ip: str | None = None


@dataclass(frozen=True, slots=True)
class ScanResult:
    target: str
    resolved_ip: str | None
    port: int
    state: ScanState
    latency_ms: float | None
    banner: str | None
    service_guess: str | None
    error: str | None
    scanned_at: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "port": self.port,
            "state": self.state.value,
            "latency_ms": self.latency_ms,
            "banner": self.banner,
            "service_guess": self.service_guess,
            "error": self.error,
            "scanned_at": self.scanned_at,
        }
