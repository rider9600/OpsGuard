from dataclasses import dataclass
from typing import Any, Literal

Status = Literal["healthy", "finding", "unavailable", "error"]
Severity = Literal["info", "warning", "high", "critical"]


@dataclass(frozen=True)
class Check:
    check_id: str
    status: Status
    severity: Severity
    summary: str
    evidence: dict[str, Any]
    hypothesis: str | None = None
    confidence: str | None = None
    recovery: str | None = None


def problem(check_id, summary, evidence, hypothesis, recovery,
            *, status="finding", severity="warning", confidence="possible"):
    return Check(check_id, status, severity, summary, evidence, hypothesis, confidence, recovery)
