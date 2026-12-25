"""Shared HTTPS client helpers for SecureVault attack simulations."""

from __future__ import annotations

import httpx
import pyotp

from app.database import DEMO_TOTP_SECRETS

BASE_URL = "https://127.0.0.1:8443"


def make_client() -> httpx.Client:
    return httpx.Client(base_url=BASE_URL, verify=False, timeout=10.0, trust_env=False)


def login_as(client: httpx.Client, username: str, password: str) -> str:
    """Authenticate as a user (automatically supplying TOTP if MFA-enabled) and return CSRF token."""
    secret = DEMO_TOTP_SECRETS.get(username)
    totp_code = pyotp.TOTP(secret).now() if secret else None
    r = client.post(
        "/api/auth/login",
        json={"username": username, "password": password, "totp_code": totp_code},
    )
    r.raise_for_status()
    data = r.json()
    assert not data.get("mfa_required"), f"Unexpected MFA step for {username}"
    return data["csrf_token"]
