"""Unit tests for password hashing, rate limiting, session tokens, and TOTP 2FA."""

import time

import pytest

from app.auth import AuthManager, _totp_at, hash_password, verify_password, verify_totp


def test_password_hashing_and_verification():
    hashed = hash_password("StrongPass123!")
    assert hashed.startswith("scrypt$")
    assert verify_password("StrongPass123!", hashed) is True
    assert verify_password("WrongPass", hashed) is False

    with pytest.raises(ValueError, match="mindestens 8"):
        hash_password("short")


def test_totp_generation_and_verification():
    secret = "JBSWY3DPEHPK3PXP"
    now = 1700000000
    code = _totp_at(secret, now // 30)
    assert len(code) == 6
    assert verify_totp(secret, code, now=now) is True
    assert verify_totp(secret, "000000", now=now) is False


def test_auth_manager_setup_login_rate_limit_and_2fa(tmp_path):
    auth = AuthManager(config_dir=tmp_path)
    assert auth.is_configured() is False

    auth.setup_initial_password("BridgeSecret123!")
    assert auth.is_configured() is True

    token = auth.create_session_token()
    assert auth.verify_session_token(token) is True
    assert auth.verify_session_token(token + "tampered") is False

    # Setup and enable 2FA
    setup_data = auth.begin_totp_setup()
    assert "<svg" in setup_data["qr_svg"]
    valid_code = _totp_at(setup_data["secret"], int(time.time()) // 30)
    auth.enable_totp(valid_code)
    assert auth.is_totp_enabled() is True

    # Login without TOTP asks for 2nd factor
    step1 = auth.verify_login("BridgeSecret123!", client_ip="10.0.0.5")
    assert step1 == {"authenticated": False, "requires_totp": True}

    # Login with valid TOTP succeeds
    step2 = auth.verify_login("BridgeSecret123!", totp_code=valid_code, client_ip="10.0.0.5")
    assert step2 == {"authenticated": True, "requires_totp": False}

    # Brute-force protection locks after 5 failures
    for _ in range(5):
        with pytest.raises(PermissionError):
            auth.verify_login("WrongPassword!", client_ip="10.0.0.99")
    with pytest.raises(TimeoutError, match="Fehlversuche"):
        auth.verify_login("BridgeSecret123!", client_ip="10.0.0.99")
