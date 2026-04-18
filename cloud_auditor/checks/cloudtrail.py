# cloud_auditor/checks/cloudtrail.py

"""CloudTrail logging checks."""

from __future__ import annotations

import logging

from cloud_auditor.checks import BaseChecker
from cloud_auditor.models import AuditReport, Finding, Severity
from cloud_auditor.retry import with_retry

logger = logging.getLogger(__name__)


class CloudTrailChecker(BaseChecker):
    name = "cloudtrail"
    service = "CloudTrail"

    def run(self) -> AuditReport:
        logger.info("Running CloudTrail checks...")
        ct = self._client("cloudtrail")

        try:
            trails = ct.describe_trails().get("trailList", [])
        except Exception as e:
            self._report.add_error("cloudtrail_list", str(e))
            return self._report

        if not trails:
            self._report.add_finding(Finding(
                check_id="CT-001", title="No CloudTrail trails configured",
                severity=Severity.CRITICAL, service="CloudTrail", resource="N/A",
                description="No CloudTrail trails found. API activity is not being logged.",
                remediation="Create a trail with multi-region logging and log file validation.",
                cis_benchmark="CIS 3.1",
            ))
            self._report.checks_run.append("cloudtrail")
            return self._report

        logger.info(f"Found {len(trails)} trails")

        if not any(t.get("IsMultiRegionTrail", False) for t in trails):
            self._report.add_finding(Finding(
                check_id="CT-002", title="No multi-region CloudTrail trail",
                severity=Severity.HIGH, service="CloudTrail", resource="CloudTrail",
                description="No trail covers all regions.",
                remediation="Enable multi-region logging on at least one trail.",
                cis_benchmark="CIS 3.1",
            ))

        for trail in trails:
            self._safe_run(lambda t=trail: self._check_trail(ct, t), f"trail:{trail.get('Name')}")

        self._report.checks_run.append("cloudtrail")
        return self._report

    @with_retry()
    def _check_trail(self, ct, trail: dict) -> None:
        name = trail.get("Name", "unknown")
        arn = trail.get("TrailARN", name)

        # is logging active?
        try:
            status = ct.get_trail_status(Name=name)
            if not status.get("IsLogging", False):
                self._report.add_finding(Finding(
                    check_id="CT-003", title=f"Trail '{name}' not logging",
                    severity=Severity.CRITICAL, service="CloudTrail", resource=arn,
                    description=f"Trail '{name}' exists but logging is disabled.",
                    remediation=f"aws cloudtrail start-logging --name {name}",
                    cis_benchmark="CIS 3.1",
                ))
        except Exception as e:
            logger.warning(f"Could not get status for {name}: {e}")

        if not trail.get("LogFileValidationEnabled", False):
            self._report.add_finding(Finding(
                check_id="CT-004", title=f"No log validation on '{name}'",
                severity=Severity.MEDIUM, service="CloudTrail", resource=arn,
                description=f"Cannot verify log file integrity without validation.",
                remediation=f"aws cloudtrail update-trail --name {name} --enable-log-file-validation",
                cis_benchmark="CIS 3.2",
            ))

        if not trail.get("KmsKeyId"):
            self._report.add_finding(Finding(
                check_id="CT-005", title=f"Trail '{name}' not KMS encrypted",
                severity=Severity.LOW, service="CloudTrail", resource=arn,
                description="Using default S3 encryption instead of KMS CMK.",
                remediation="Configure a KMS CMK for better key management.",
                cis_benchmark="CIS 3.7",
            ))

        if not trail.get("CloudWatchLogsLogGroupArn"):
            self._report.add_finding(Finding(
                check_id="CT-006", title=f"Trail '{name}' not sending to CloudWatch",
                severity=Severity.MEDIUM, service="CloudTrail", resource=arn,
                description="Cannot set up real-time alerts without CloudWatch integration.",
                remediation="Configure CloudWatch Logs delivery and create metric filters.",
                cis_benchmark="CIS 3.4",
            ))
