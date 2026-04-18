# cloud_auditor/checks/iam.py

"""IAM security checks with proper pagination."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from cloud_auditor.checks import BaseChecker
from cloud_auditor.models import AuditReport, Finding, Severity
from cloud_auditor.retry import with_retry

logger = logging.getLogger(__name__)


class IAMChecker(BaseChecker):
    name = "iam"
    service = "IAM"

    def run(self) -> AuditReport:
        logger.info("Running IAM checks...")
        iam = self._client("iam")

        self._safe_run(lambda: self._check_password_policy(iam), "password_policy")
        self._safe_run(lambda: self._check_root_mfa(iam), "root_mfa")
        self._safe_run(lambda: self._check_users(iam), "users")

        self._report.checks_run.append("iam")
        return self._report

    @with_retry()
    def _check_password_policy(self, iam) -> None:
        try:
            policy = iam.get_account_password_policy()["PasswordPolicy"]
            issues: list[str] = []

            if policy.get("MinimumPasswordLength", 0) < 14:
                issues.append(f"Min length: {policy.get('MinimumPasswordLength', 0)} (need >= 14)")
            for req, label in [
                ("RequireSymbols", "symbols"), ("RequireNumbers", "numbers"),
                ("RequireUppercaseCharacters", "uppercase"), ("RequireLowercaseCharacters", "lowercase"),
            ]:
                if not policy.get(req, False):
                    issues.append(f"Missing: {label}")

            max_age = policy.get("MaxPasswordAge", 0)
            if max_age == 0 or max_age > 90:
                issues.append(f"Max age: {max_age}d (need <= 90)")

            if policy.get("PasswordReusePrevention", 0) < 24:
                issues.append(f"Reuse prevention: {policy.get('PasswordReusePrevention', 0)} (need >= 24)")

            if issues:
                self._report.add_finding(Finding(
                    check_id="IAM-001", title="Password policy gaps",
                    severity=Severity.MEDIUM, service="IAM", resource="PasswordPolicy",
                    description="IAM password policy issues: " + "; ".join(issues),
                    remediation="Set min length 14+, require all char types, max age 90d, prevent reuse of 24.",
                    cis_benchmark="CIS 1.8",
                ))
        except iam.exceptions.NoSuchEntityException:
            self._report.add_finding(Finding(
                check_id="IAM-001", title="No password policy configured",
                severity=Severity.HIGH, service="IAM", resource="PasswordPolicy",
                description="No custom IAM password policy. Default is very weak.",
                remediation="Create an IAM password policy with strong requirements.",
                cis_benchmark="CIS 1.8",
            ))

    @with_retry()
    def _check_root_mfa(self, iam) -> None:
        summary = iam.get_account_summary()["SummaryMap"]
        if summary.get("AccountMFAEnabled", 0) == 0:
            self._report.add_finding(Finding(
                check_id="IAM-002", title="Root account missing MFA",
                severity=Severity.CRITICAL, service="IAM", resource="root",
                description="Root account does not have MFA enabled.",
                remediation="Enable MFA on root immediately. Use a hardware key.",
                cis_benchmark="CIS 1.5",
            ))

    def _check_users(self, iam) -> None:
        # use paginator for large accounts
        users = self._paginate(iam, "list_users", "Users")
        logger.info(f"Checking {len(users)} IAM users")
        now = datetime.now(timezone.utc)

        for user in users:
            username = user["UserName"]
            arn = user.get("Arn", username)

            # MFA check for console users
            try:
                iam.get_login_profile(UserName=username)
                has_console = True
            except iam.exceptions.NoSuchEntityException:
                has_console = False

            if has_console:
                mfa = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
                if not mfa:
                    self._report.add_finding(Finding(
                        check_id="IAM-003", title=f"User '{username}' missing MFA",
                        severity=Severity.HIGH, service="IAM", resource=arn,
                        description=f"User '{username}' has console access without MFA.",
                        remediation=f"Enable MFA for '{username}'.",
                        cis_benchmark="CIS 1.10",
                    ))

            # stale access keys
            keys = iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
            for key in keys:
                age = (now - key["CreateDate"]).days
                if age > 90:
                    last = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
                    last_date = last.get("AccessKeyLastUsed", {}).get("LastUsedDate")
                    idle = (now - last_date).days if last_date else age

                    self._report.add_finding(Finding(
                        check_id="IAM-004", title=f"Stale access key for '{username}'",
                        severity=Severity.HIGH if idle > 180 else Severity.MEDIUM,
                        service="IAM", resource=f"{username}/{key['AccessKeyId']}",
                        description=f"Key {key['AccessKeyId']} is {age}d old, idle {idle}d.",
                        remediation=f"Rotate or delete the access key.",
                        details={"age_days": age, "idle_days": idle},
                        cis_benchmark="CIS 1.14",
                    ))

            # admin policy check
            attached = iam.list_attached_user_policies(UserName=username).get("AttachedPolicies", [])
            for pol in attached:
                if "AdministratorAccess" in pol.get("PolicyName", ""):
                    self._report.add_finding(Finding(
                        check_id="IAM-005", title=f"User '{username}' has AdministratorAccess",
                        severity=Severity.HIGH, service="IAM", resource=arn,
                        description=f"'{username}' has full admin access.",
                        remediation="Apply least privilege. Use roles instead of user policies.",
                        cis_benchmark="CIS 1.16",
                    ))
