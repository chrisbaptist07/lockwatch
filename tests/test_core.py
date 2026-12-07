from unittest.mock import patch

import pytest

from lockwatch.core import LockwatchSession, PacingConfig, TargetConfig


class _FakeResponse:
    def __init__(self, status_code, text, headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


def _make_session(responses):
    target = TargetConfig(url="http://127.0.0.1/login.php", failure_indicator="Login failed")
    pacing = PacingConfig(delay_s=0, jitter_s=0, max_attempts=10)
    session = LockwatchSession(target, pacing)

    it = iter(responses)

    def fake_submit(username, password):
        resp = next(it)
        return resp, 1.0

    session._submit = fake_submit
    return session


def test_lockout_response_is_never_classified_as_success():
    """
    Regression test: a 403 'Account locked' response contains neither the
    failure_indicator text nor any success text, but must NOT be reported
    as a successful login just because the failure string is absent.
    """
    responses = [
        _FakeResponse(200, "Login failed: incorrect password."),
        _FakeResponse(200, "Login failed: incorrect password."),
        _FakeResponse(403, "Account locked due to too many failed attempts."),
    ]
    session = _make_session(responses)
    results = list(session.run(["admin"], ["a", "b", "c"]))

    assert results[-1].lockout_suspected is True
    assert results[-1].success is False


def test_genuine_success_is_still_detected():
    responses = [
        _FakeResponse(200, "Login failed: incorrect password."),
        _FakeResponse(200, "Welcome, login successful!"),
    ]
    session = _make_session(responses)
    results = list(session.run(["admin"], ["wrong", "S3cur3P@ss!"]))

    assert results[-1].success is True
    assert results[-1].lockout_suspected is False
