import json
from pathlib import Path

from lockwatch.detectors import AttemptResult
from lockwatch.report import summarize, write_csv, write_json


def _sample_attempts():
    return [
        AttemptResult(1, "admin", "password", 200, 50.0, 120, None, False, False, False),
        AttemptResult(2, "admin", "letmein", 200, 51.0, 120, None, False, False, False),
        AttemptResult(3, "admin", "admin123", 403, 52.0, 90, None, False, True, False),
        AttemptResult(4, "admin", "qwerty", 200, 4000.0, 120, "5", False, False, True),
    ]


def test_summarize_reports_signals():
    attempts = _sample_attempts()
    summary = summarize(attempts, "http://127.0.0.1/login")
    assert summary["attempts_before_first_lockout_signal"] == 3
    assert summary["attempts_before_first_rate_limit_signal"] == 4
    assert summary["credential_found"] is False
    assert summary["rate_limit_signal_count"] == 1
    assert summary["lockout_signal_count"] == 1


def test_write_json_and_csv(tmp_path: Path):
    attempts = _sample_attempts()
    json_path = tmp_path / "report.json"
    csv_path = tmp_path / "report.csv"

    summary = write_json(attempts, "http://127.0.0.1/login", json_path)
    write_csv(attempts, csv_path)

    assert json_path.exists()
    assert csv_path.exists()

    loaded = json.loads(json_path.read_text())
    assert loaded["summary"]["total_attempts"] == summary["total_attempts"] == 4
    assert len(loaded["attempts"]) == 4

    csv_lines = csv_path.read_text().splitlines()
    assert csv_lines[0].startswith("index,username,password")
    assert len(csv_lines) == 5  # header + 4 rows
