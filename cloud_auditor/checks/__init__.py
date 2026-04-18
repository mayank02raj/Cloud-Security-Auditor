# cloud_auditor/checks/__init__.py

"""Security check modules."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any

import boto3

from cloud_auditor.models import AuditReport

logger = logging.getLogger(__name__)


class BaseChecker(ABC):
    """Base class for all service-specific checkers."""

    name: str = "base"
    service: str = "Unknown"

    def __init__(self, session: boto3.Session, region: str = "us-east-1") -> None:
        self._session = session
        self._region = region
        self._report = AuditReport()

    @abstractmethod
    def run(self) -> AuditReport:
        """Run all checks for this service."""
        ...

    def _client(self, service_name: str) -> Any:
        """Get a boto3 client with correct regional handling."""
        if service_name in ("iam", "s3"):
            return self._session.client(service_name)
        return self._session.client(service_name, region_name=self._region)

    def _safe_run(self, check_func: Any, check_name: str) -> None:
        """Wrap individual checks so one failure doesn't kill the audit."""
        try:
            check_func()
        except Exception as e:
            logger.error(f"[{self.name}] {check_name} failed: {e}")
            self._report.add_error(check_name, str(e))

    def _paginate(self, client: Any, method: str, key: str, **kwargs: Any) -> list[Any]:
        """Generic paginator wrapper.

        Handles services that support pagination and those that don't.
        """
        try:
            paginator = client.get_paginator(method)
            results: list[Any] = []
            for page in paginator.paginate(**kwargs):
                results.extend(page.get(key, []))
            return results
        except client.exceptions.ClientError:
            raise
        except Exception:
            # fallback for non-paginated methods
            response = getattr(client, method)(**kwargs)
            return response.get(key, [])
