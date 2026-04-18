# cloud_auditor/checks/ec2.py

"""EC2 instance and volume security checks."""

from __future__ import annotations

import logging

from cloud_auditor.checks import BaseChecker
from cloud_auditor.models import AuditReport, Finding, Severity
from cloud_auditor.retry import with_retry

logger = logging.getLogger(__name__)


class EC2Checker(BaseChecker):
    name = "ec2"
    service = "EC2"

    def run(self) -> AuditReport:
        logger.info("Running EC2 checks...")
        ec2 = self._client("ec2")

        self._safe_run(lambda: self._check_instances(ec2), "instances")
        self._safe_run(lambda: self._check_volumes(ec2), "volumes")

        self._report.checks_run.append("ec2")
        return self._report

    def _check_instances(self, ec2) -> None:
        count = 0
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate():
            for res in page["Reservations"]:
                for inst in res["Instances"]:
                    if inst.get("State", {}).get("Name") == "terminated":
                        continue
                    count += 1
                    self._check_instance(inst)
        logger.info(f"Checked {count} instances")

    def _check_instance(self, inst: dict) -> None:
        iid = inst["InstanceId"]
        name = ""
        for tag in inst.get("Tags", []):
            if tag["Key"] == "Name":
                name = tag["Value"]
                break
        display = f"{name} ({iid})" if name else iid

        # IMDSv2
        tokens = inst.get("MetadataOptions", {}).get("HttpTokens", "optional")
        if tokens != "required":
            self._report.add_finding(Finding(
                check_id="EC2-002", title=f"IMDSv2 not enforced on {display}",
                severity=Severity.HIGH, service="EC2", resource=iid, region=self._region,
                description=f"Instance {display} allows IMDSv1, vulnerable to SSRF credential theft.",
                remediation=f"aws ec2 modify-instance-metadata-options --instance-id {iid} --http-tokens required",
                cis_benchmark="CIS 5.6",
            ))

        # public IP
        if inst.get("PublicIpAddress"):
            self._report.add_finding(Finding(
                check_id="EC2-001", title=f"Instance {display} has public IP",
                severity=Severity.INFO, service="EC2", resource=iid, region=self._region,
                description=f"Instance has public IP {inst['PublicIpAddress']}. Verify this is intentional.",
                remediation="Remove public IP if not needed. Use NAT gateway or load balancer.",
            ))

    def _check_volumes(self, ec2) -> None:
        unencrypted = 0
        paginator = ec2.get_paginator("describe_volumes")
        for page in paginator.paginate():
            for vol in page["Volumes"]:
                if not vol.get("Encrypted", False):
                    unencrypted += 1
                    attachments = vol.get("Attachments", [])
                    attached = attachments[0]["InstanceId"] if attachments else "unattached"
                    self._report.add_finding(Finding(
                        check_id="EC2-004", title=f"EBS volume {vol['VolumeId']} unencrypted",
                        severity=Severity.MEDIUM, service="EC2",
                        resource=vol["VolumeId"], region=self._region,
                        description=f"Volume attached to {attached} is not encrypted.",
                        remediation="Create encrypted snapshot, restore, swap. Enable default EBS encryption.",
                        cis_benchmark="CIS 2.2.1",
                    ))
        if unencrypted:
            logger.info(f"Found {unencrypted} unencrypted volumes")
