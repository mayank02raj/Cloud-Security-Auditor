# cloud_auditor/checks/rds.py

"""RDS database security checks."""

from __future__ import annotations

import logging

from cloud_auditor.checks import BaseChecker
from cloud_auditor.models import AuditReport, Finding, Severity
from cloud_auditor.retry import with_retry

logger = logging.getLogger(__name__)


class RDSChecker(BaseChecker):
    name = "rds"
    service = "RDS"

    def run(self) -> AuditReport:
        logger.info("Running RDS checks...")
        rds = self._client("rds")

        instances = self._paginate(rds, "describe_db_instances", "DBInstances")
        logger.info(f"Found {len(instances)} RDS instances")

        for db in instances:
            self._safe_run(lambda d=db: self._check_instance(d), f"rds:{db['DBInstanceIdentifier']}")

        self._report.checks_run.append("rds")
        return self._report

    def _check_instance(self, db: dict) -> None:
        db_id = db["DBInstanceIdentifier"]
        arn = db.get("DBInstanceArn", db_id)
        engine = db.get("Engine", "unknown")

        if db.get("PubliclyAccessible", False):
            self._report.add_finding(Finding(
                check_id="RDS-001", title=f"RDS '{db_id}' publicly accessible",
                severity=Severity.CRITICAL, service="RDS", resource=arn, region=self._region,
                description=f"'{db_id}' ({engine}) is publicly accessible.",
                remediation="Set PubliclyAccessible to false. Use VPN or bastion.",
                cis_benchmark="CIS 2.3.2",
            ))

        if not db.get("StorageEncrypted", False):
            self._report.add_finding(Finding(
                check_id="RDS-002", title=f"RDS '{db_id}' not encrypted",
                severity=Severity.HIGH, service="RDS", resource=arn, region=self._region,
                description=f"'{db_id}' lacks encryption at rest.",
                remediation="Create encrypted snapshot, restore to new instance.",
                cis_benchmark="CIS 2.3.1",
            ))

        backup = db.get("BackupRetentionPeriod", 0)
        if backup < 7:
            self._report.add_finding(Finding(
                check_id="RDS-003", title=f"RDS '{db_id}' short backup retention ({backup}d)",
                severity=Severity.MEDIUM if backup > 0 else Severity.HIGH,
                service="RDS", resource=arn, region=self._region,
                description=f"Backup retention is {backup} days.",
                remediation="Increase to at least 7 days (35 for production).",
            ))

        if not db.get("MultiAZ", False):
            self._report.add_finding(Finding(
                check_id="RDS-004", title=f"RDS '{db_id}' not Multi-AZ",
                severity=Severity.LOW, service="RDS", resource=arn, region=self._region,
                description=f"No automatic failover configured.",
                remediation="Enable Multi-AZ for production workloads.",
            ))
