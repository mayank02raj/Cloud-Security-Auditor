# cloud_auditor/exceptions.py

"""Custom exceptions.

AuditError
├── AuthenticationError
├── CheckError
├── RegionError
└── ReportError
"""

from __future__ import annotations


class AuditError(Exception):
    """Base exception."""


class AuthenticationError(AuditError):
    """AWS authentication failed."""

    def __init__(self, reason: str = "") -> None:
        msg = "AWS authentication failed"
        if reason:
            msg += f": {reason}"
        msg += (
            "\nConfigure credentials via:\n"
            "  - AWS CLI: aws configure\n"
            "  - Environment: AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY\n"
            "  - IAM role (EC2/Lambda)"
        )
        super().__init__(msg)


class CheckError(AuditError):
    """A security check failed to execute."""

    def __init__(self, check_name: str, reason: str) -> None:
        self.check_name = check_name
        super().__init__(f"Check '{check_name}' failed: {reason}")


class RegionError(AuditError):
    """Invalid or inaccessible region."""


class ReportError(AuditError):
    """Report generation failed."""
