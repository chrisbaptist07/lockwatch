"""
Detection logic for rate-limiting and account-lockout behavior.

These detectors are intentionally simple and transparent (no magic
heuristics) so that a student can read the code, understand exactly
what triggers a detection, and explain it in a write-up.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from statistics import mean, pstdev
from typing import Optional


@dataclass
class AttemptResult:
    index: int
    username: str
    password: str
    status_code: int
    elapsed_ms: float
    response_len: int
    retry_after: Optional[str] = None
    success: bool = False
    lockout_suspected: bool = False
    rate_limited: bool = False


@dataclass
class RateLimitDetector:
    """
    Flags a response as rate-limited when:
      - HTTP status is 429, OR
      - a Retry-After header is present, OR
      - response latency is a statistical outlier vs. the rolling baseline
        (mean + `latency_stddev_factor` * stddev), once enough samples exist.
    """

    latency_stddev_factor: float = 3.0
    min_samples_for_latency_check: int = 8
    _latencies: list = field(default_factory=list)

    def check(self, status_code: int, elapsed_ms: float, retry_after: Optional[str]) -> bool:
        flagged = status_code == 429 or retry_after is not None

        if not flagged and len(self._latencies) >= self.min_samples_for_latency_check:
            baseline_mean = mean(self._latencies)
            baseline_std = pstdev(self._latencies) or 1.0
            threshold = baseline_mean + self.latency_stddev_factor * baseline_std
            if elapsed_ms > threshold:
                flagged = True

        self._latencies.append(elapsed_ms)
        return flagged


@dataclass
class LockoutDetector:
    """
    Flags a response as a suspected lockout when the response body contains
    any of the configured lockout phrases, OR the status code changes to one
    of `lockout_status_codes` after previously seeing a different status for
    the same username (e.g. 200 -> 403 after N failures).
    """

    lockout_phrases: tuple = (
        "account locked",
        "account is locked",
        "too many attempts",
        "too many failed",
        "temporarily locked",
        "temporarily disabled",
        "try again later",
    )
    lockout_status_codes: tuple = (403, 423)
    _first_status_by_user: dict = field(default_factory=dict)

    def check(self, username: str, status_code: int, body_text: str) -> bool:
        lowered = body_text.lower()
        if any(phrase in lowered for phrase in self.lockout_phrases):
            return True

        first_status = self._first_status_by_user.setdefault(username, status_code)
        if status_code in self.lockout_status_codes and status_code != first_status:
            return True

        return False
