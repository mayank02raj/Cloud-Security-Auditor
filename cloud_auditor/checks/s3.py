# cloud_auditor/checks/s3.py

"""S3 bucket security checks."""

from __future__ import annotations

import json
import logging

from cloud_auditor.checks import BaseChecker
from cloud_auditor.models import AuditReport, Finding, Severity
from cloud_auditor.retry import with_retry

logger = logging.getLogger(__name__)


class S3Checker(BaseChecker):
    name = "s3"
    service = "S3"

    def run(self) -> AuditReport:
        logger.info("Running S3 checks...")
        s3 = self._client("s3")

        try:
            buckets = s3.list_buckets().get("Buckets", [])
        except Exception as e:
            self._report.add_error("s3_list", str(e))
            return self._report

        logger.info(f"Found {len(buckets)} buckets")

        for bucket in buckets:
            name = bucket["Name"]
            self._safe_run(lambda n=name: self._check_public_access(s3, n), f"public:{name}")
            self._safe_run(lambda n=name: self._check_encryption(s3, n), f"encrypt:{name}")
            self._safe_run(lambda n=name: self._check_versioning(s3, n), f"version:{name}")
            self._safe_run(lambda n=name: self._check_policy(s3, n), f"policy:{name}")

        self._report.checks_run.append("s3")
        return self._report

    @with_retry()
    def _check_public_access(self, s3, bucket_name: str) -> None:
        try:
            resp = s3.get_public_access_block(Bucket=bucket_name)
            cfg = resp["PublicAccessBlockConfiguration"]
            if not all([
                cfg.get("BlockPublicAcls", False),
                cfg.get("IgnorePublicAcls", False),
                cfg.get("BlockPublicPolicy", False),
                cfg.get("RestrictPublicBuckets", False),
            ]):
                self._report.add_finding(Finding(
                    check_id="S3-001", title="S3 bucket missing full public access block",
                    severity=Severity.HIGH, service="S3", resource=bucket_name,
                    description=f"Bucket '{bucket_name}' does not have all public access block settings enabled.",
                    remediation="Enable all four public access block settings.",
                    details={"config": cfg}, cis_benchmark="CIS 2.1.5",
                ))
        except s3.exceptions.ClientError as e:
            if "NoSuchPublicAccessBlockConfiguration" in str(e):
                self._report.add_finding(Finding(
                    check_id="S3-001", title="S3 bucket has no public access block",
                    severity=Severity.CRITICAL, service="S3", resource=bucket_name,
                    description=f"Bucket '{bucket_name}' has no public access block configuration.",
                    remediation="Add a public access block configuration with all settings enabled.",
                    cis_benchmark="CIS 2.1.5",
                ))
            else:
                raise

    @with_retry()
    def _check_encryption(self, s3, bucket_name: str) -> None:
        try:
            s3.get_bucket_encryption(Bucket=bucket_name)
        except s3.exceptions.ClientError as e:
            if "ServerSideEncryptionConfigurationNotFoundError" in str(e):
                self._report.add_finding(Finding(
                    check_id="S3-002", title="S3 bucket lacks default encryption",
                    severity=Severity.MEDIUM, service="S3", resource=bucket_name,
                    description=f"Bucket '{bucket_name}' has no default encryption.",
                    remediation="Enable default encryption using SSE-S3 or SSE-KMS.",
                    cis_benchmark="CIS 2.1.1",
                ))
            else:
                raise

    @with_retry()
    def _check_versioning(self, s3, bucket_name: str) -> None:
        resp = s3.get_bucket_versioning(Bucket=bucket_name)
        if resp.get("Status") != "Enabled":
            self._report.add_finding(Finding(
                check_id="S3-003", title="S3 bucket versioning not enabled",
                severity=Severity.LOW, service="S3", resource=bucket_name,
                description=f"Bucket '{bucket_name}' does not have versioning enabled.",
                remediation="Enable versioning. Consider lifecycle rules to manage costs.",
            ))

    @with_retry()
    def _check_policy(self, s3, bucket_name: str) -> None:
        try:
            policy = json.loads(s3.get_bucket_policy(Bucket=bucket_name)["Policy"])
            for stmt in policy.get("Statement", []):
                principal = stmt.get("Principal", "")
                is_public = principal in ("*", {"AWS": "*"})
                if not is_public and isinstance(principal, dict):
                    is_public = principal.get("AWS") == "*"

                if stmt.get("Effect") == "Allow" and is_public:
                    self._report.add_finding(Finding(
                        check_id="S3-004", title="S3 bucket policy allows public access",
                        severity=Severity.CRITICAL, service="S3", resource=bucket_name,
                        description=f"Bucket '{bucket_name}' policy allows access to Principal: *.",
                        remediation="Remove or scope down statements with Principal: '*'.",
                        details={"statement": stmt}, cis_benchmark="CIS 2.1.5",
                    ))
        except s3.exceptions.ClientError as e:
            if "NoSuchBucketPolicy" not in str(e):
                raise
