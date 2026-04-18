# cloud_auditor/checks/security_groups.py

"""Security Group checks with pagination."""

from __future__ import annotations

import logging

from cloud_auditor.checks import BaseChecker
from cloud_auditor.models import AuditReport, Finding, Severity
from cloud_auditor.retry import with_retry

logger = logging.getLogger(__name__)

DANGEROUS_PORTS: dict[int, tuple[str, Severity]] = {
    22: ("SSH", Severity.CRITICAL), 3389: ("RDP", Severity.CRITICAL),
    3306: ("MySQL", Severity.CRITICAL), 5432: ("PostgreSQL", Severity.CRITICAL),
    1433: ("MSSQL", Severity.CRITICAL), 27017: ("MongoDB", Severity.CRITICAL),
    6379: ("Redis", Severity.CRITICAL), 9200: ("Elasticsearch", Severity.HIGH),
    23: ("Telnet", Severity.CRITICAL), 445: ("SMB", Severity.CRITICAL),
    21: ("FTP", Severity.HIGH), 11211: ("Memcached", Severity.HIGH),
}


class SecurityGroupChecker(BaseChecker):
    name = "security_groups"
    service = "SecurityGroups"

    def run(self) -> AuditReport:
        logger.info("Running Security Group checks...")
        ec2 = self._client("ec2")

        sgs = self._paginate(ec2, "describe_security_groups", "SecurityGroups")
        logger.info(f"Found {len(sgs)} security groups")

        for sg in sgs:
            self._check_ingress(sg)

        self._report.checks_run.append("security_groups")
        return self._report

    def _check_ingress(self, sg: dict) -> None:
        sg_id = sg["GroupId"]
        sg_name = sg.get("GroupName", sg_id)

        for rule in sg.get("IpPermissions", []):
            from_port = rule.get("FromPort", 0)
            to_port = rule.get("ToPort", 65535)
            protocol = rule.get("IpProtocol", "-1")

            cidrs = [r.get("CidrIp", "") for r in rule.get("IpRanges", [])]
            cidrs += [r.get("CidrIpv6", "") for r in rule.get("Ipv6Ranges", [])]

            for cidr in cidrs:
                if cidr not in ("0.0.0.0/0", "::/0"):
                    continue

                if protocol == "-1":
                    self._report.add_finding(Finding(
                        check_id="SG-001",
                        title="Security group allows ALL inbound from internet",
                        severity=Severity.CRITICAL, service="SecurityGroups",
                        resource=sg_id, region=self._region,
                        description=f"'{sg_name}' ({sg_id}) allows all traffic from {cidr}.",
                        remediation=f"Restrict rules in {sg_id} to specific ports and sources.",
                        cis_benchmark="CIS 5.2",
                    ))
                    continue

                for port in range(from_port, min(to_port + 1, from_port + 200)):
                    if port in DANGEROUS_PORTS:
                        svc, sev = DANGEROUS_PORTS[port]
                        self._report.add_finding(Finding(
                            check_id="SG-002",
                            title=f"{svc} (port {port}) open to internet",
                            severity=sev, service="SecurityGroups",
                            resource=sg_id, region=self._region,
                            description=f"'{sg_name}' allows {svc} from {cidr}.",
                            remediation=f"Restrict port {port} to specific IPs or use a bastion/VPN.",
                            cis_benchmark="CIS 5.2" if port == 22 else "CIS 5.3",
                        ))

                if to_port - from_port > 100 and protocol != "-1":
                    self._report.add_finding(Finding(
                        check_id="SG-003",
                        title=f"Wide port range ({from_port}-{to_port}) open",
                        severity=Severity.HIGH, service="SecurityGroups",
                        resource=sg_id, region=self._region,
                        description=f"'{sg_name}' opens {to_port - from_port} ports from {cidr}.",
                        remediation="Narrow to only the specific ports needed.",
                    ))
