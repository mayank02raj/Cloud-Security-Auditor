# cloud_auditor/models.py

"""Data models for audit findings and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def __lt__(self, other: Severity) -> bool:
        order = list(Severity)
        return order.index(self) < order.index(other)


@dataclass
class Finding:
    """A single security finding."""

    check_id: str
    title: str
    severity: Severity
    service: str
    resource: str
    description: str
    remediation: str
    region: str = "global"
    details: dict[str, Any] = field(default_factory=dict)
    cis_benchmark: str | None = None
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.value,
            "service": self.service,
            "resource": self.resource,
            "description": self.description,
            "remediation": self.remediation,
            "region": self.region,
            "details": self.details,
            "cis_benchmark": self.cis_benchmark,
            "timestamp": self.timestamp,
        }


@dataclass
class AuditReport:
    """Container for all findings."""

    findings: list[Finding] = field(default_factory=list)
    account_id: str = ""
    regions_scanned: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    checks_run: list[str] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def add_error(self, check_name: str, error: str) -> None:
        self.errors.append({"check": check_name, "error": error})

    def merge(self, other: AuditReport) -> None:
        """Merge another report into this one."""
        self.findings.extend(other.findings)
        self.errors.extend(other.errors)
        for c in other.checks_run:
            if c not in self.checks_run:
                self.checks_run.append(c)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    def by_severity(self) -> dict[str, list[Finding]]:
        result: dict[str, list[Finding]] = {}
        for sev in Severity:
            matches = [f for f in self.findings if f.severity == sev]
            if matches:
                result[sev.value] = matches
        return result

    def by_service(self) -> dict[str, list[Finding]]:
        result: dict[str, list[Finding]] = {}
        for f in self.findings:
            result.setdefault(f.service, []).append(f)
        return result

    def summary(self) -> dict[str, Any]:
        by_sev = {
            sev.value: sum(1 for f in self.findings if f.severity == sev)
            for sev in Severity
            if any(f.severity == sev for f in self.findings)
        }
        return {
            "account_id": self.account_id,
            "regions_scanned": self.regions_scanned,
            "timestamp": self.timestamp,
            "total_findings": len(self.findings),
            "by_severity": by_sev,
            "checks_run": self.checks_run,
            "errors": len(self.errors),
        }
