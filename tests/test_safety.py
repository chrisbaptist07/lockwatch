import pytest

from lockwatch.safety import (
    AuthorizationError,
    UnsafeTargetError,
    enforce_authorization,
    enforce_lab_like_target,
    is_private_or_loopback,
)


def test_is_private_or_loopback():
    assert is_private_or_loopback("127.0.0.1") is True
    assert is_private_or_loopback("192.168.1.10") is True
    assert is_private_or_loopback("10.0.0.5") is True
    assert is_private_or_loopback("8.8.8.8") is False


def test_enforce_authorization_raises_without_confirmation():
    with pytest.raises(AuthorizationError):
        enforce_authorization(False)
    enforce_authorization(True)  # should not raise


def test_enforce_lab_like_target_allows_loopback():
    result = enforce_lab_like_target("http://127.0.0.1:8080/login.php", allow_public=False)
    assert result.is_private_or_loopback is True


def test_enforce_lab_like_target_blocks_public_without_override():
    with pytest.raises(UnsafeTargetError):
        enforce_lab_like_target("http://93.184.216.34/login", allow_public=False)


def test_enforce_lab_like_target_allows_public_with_override():
    result = enforce_lab_like_target("http://93.184.216.34/login", allow_public=True)
    assert result.is_private_or_loopback is False
