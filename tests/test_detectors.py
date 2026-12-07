from lockwatch.detectors import LockoutDetector, RateLimitDetector


def test_rate_limit_detector_flags_429():
    d = RateLimitDetector()
    assert d.check(status_code=429, elapsed_ms=50, retry_after=None) is True


def test_rate_limit_detector_flags_retry_after_header():
    d = RateLimitDetector()
    assert d.check(status_code=200, elapsed_ms=50, retry_after="5") is True


def test_rate_limit_detector_ignores_normal_latency_variation():
    d = RateLimitDetector(min_samples_for_latency_check=5)
    for ms in [100, 105, 98, 102, 101, 99, 103]:
        flagged = d.check(status_code=200, elapsed_ms=ms, retry_after=None)
        assert flagged is False


def test_rate_limit_detector_flags_latency_outlier():
    d = RateLimitDetector(min_samples_for_latency_check=5, latency_stddev_factor=2.0)
    for ms in [100, 105, 98, 102, 101]:
        d.check(status_code=200, elapsed_ms=ms, retry_after=None)
    assert d.check(status_code=200, elapsed_ms=5000, retry_after=None) is True


def test_lockout_detector_flags_phrase_in_body():
    d = LockoutDetector()
    assert d.check("admin", 200, "Error: Account locked, try again later") is True


def test_lockout_detector_ignores_plain_failure():
    d = LockoutDetector()
    assert d.check("admin", 200, "Login failed: incorrect password") is False


def test_lockout_detector_flags_status_change_for_same_user():
    d = LockoutDetector()
    assert d.check("admin", 200, "incorrect password") is False
    assert d.check("admin", 403, "forbidden") is True


def test_lockout_detector_does_not_flag_consistent_status():
    d = LockoutDetector()
    assert d.check("admin", 403, "nope") is False
    assert d.check("admin", 403, "nope") is False
