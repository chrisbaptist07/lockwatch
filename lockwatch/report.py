"""
Report generation: structured JSON + CSV output, plus a plain-English
policy-observation summary (the part a mentor/awareness-report reader
actually cares about).
"""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from .detectors import AttemptResult


def summarize(attempts: List[AttemptResult], target_url: str) -> dict:
    total = len(attempts)
    first_rate_limit = next((a.index for a in attempts if a.rate_limited), None)
    first_lockout = next((a.index for a in attempts if a.lockout_suspected), None)
    success = next((a for a in attempts if a.success), None)

    return {
        "target": target_url,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_attempts": total,
        "credential_found": bool(success),
        "credential": (
            {"username": success.username, "password": success.password}
            if success
            else None
        ),
        "attempts_before_first_rate_limit_signal": first_rate_limit,
        "attempts_before_first_lockout_signal": first_lockout,
        "rate_limit_signal_count": sum(1 for a in attempts if a.rate_limited),
        "lockout_signal_count": sum(1 for a in attempts if a.lockout_suspected),
        "observations": _plain_english(total, first_rate_limit, first_lockout, success),
    }


def _plain_english(total, first_rate_limit, first_lockout, success) -> List[str]:
    notes = []
    if first_rate_limit is None:
        notes.append(
            "No rate-limiting was observed across the attempted requests. "
            "This is a weak-policy indicator: the endpoint did not appear to "
            "slow down or reject rapid repeated login attempts."
        )
    else:
        notes.append(
            f"Rate-limiting signals began around attempt #{first_rate_limit}, "
            "suggesting the endpoint throttles repeated attempts."
        )

    if first_lockout is None:
        notes.append(
            "No account-lockout behavior was observed within the attempted "
            f"range ({total} attempts). This is a weak-policy indicator if the "
            "target is expected to lock accounts after repeated failures."
        )
    else:
        notes.append(
            f"Lockout behavior was first suspected around attempt #{first_lockout}."
        )

    if success:
        notes.append(
            "A credential pair in the supplied wordlists satisfied the "
            "configured success condition - treat this as evidence the "
            "password policy allows a weak/listed password, not as a "
            "'solved' target."
        )

    return notes


def write_json(attempts: List[AttemptResult], target_url: str, path: Path) -> dict:
    summary = summarize(attempts, target_url)
    payload = {
        "summary": summary,
        "attempts": [asdict(a) for a in attempts],
    }
    path.write_text(json.dumps(payload, indent=2))
    return summary


def write_csv(attempts: List[AttemptResult], path: Path) -> None:
    fieldnames = [
        "index",
        "username",
        "password",
        "status_code",
        "elapsed_ms",
        "response_len",
        "retry_after",
        "success",
        "lockout_suspected",
        "rate_limited",
    ]
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for a in attempts:
            writer.writerow(asdict(a))
