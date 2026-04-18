# cloud_auditor/retry.py

"""Retry decorator with exponential backoff for AWS API calls.

AWS APIs throttle aggressively under load. This decorator handles
ThrottlingException and RequestLimitExceeded automatically.
"""

from __future__ import annotations

import functools
import logging
import time
from typing import Any, Callable, TypeVar

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

F = TypeVar("F", bound=Callable[..., Any])

RETRYABLE_ERRORS = {
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
    "TooManyRequestsException",
    "ServiceUnavailable",
}


def with_retry(
    max_attempts: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 30.0,
) -> Callable[[F], F]:
    """Decorator that retries on AWS throttling errors.

    Uses exponential backoff with jitter.
    """

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            last_exception: Exception | None = None

            for attempt in range(max_attempts):
                try:
                    return func(*args, **kwargs)
                except ClientError as e:
                    error_code = e.response.get("Error", {}).get("Code", "")
                    if error_code not in RETRYABLE_ERRORS:
                        raise

                    last_exception = e
                    delay = min(base_delay * (2 ** attempt), max_delay)
                    # add some jitter
                    import random
                    delay *= 0.5 + random.random()

                    logger.warning(
                        f"Throttled on {func.__name__} (attempt {attempt + 1}/{max_attempts}), "
                        f"retrying in {delay:.1f}s"
                    )
                    time.sleep(delay)

            raise last_exception  # type: ignore[misc]

        return wrapper  # type: ignore[return-value]

    return decorator
