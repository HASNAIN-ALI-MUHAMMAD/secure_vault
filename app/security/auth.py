"""
SecureVault Micro-Finance — Authentication, MFA, Signed Sessions & Rate Limiting.

Implements:
- Argon2id password hashing (tuned 64 MiB, t=3, p=1)
- TOTP (RFC 6238) MFA with QR code generation for staff & optional customer MFA
- 256-bit CSPRNG opaque session tokens wrapped in HMAC-SHA256 signed cookies
- Synchronizer CSRF token validation
- Progressive per-(username, IP) login rate limiter & IDOR probe detector
"""

from __future__ import annotations

import base64
import hashlib
import io
import secrets
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple

import pyotp
import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from app.config import (
    ARGON2_HASH_LEN,
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_SALT_LEN,
    ARGON2_TIME_COST,
    IDOR_PROBE_WINDOW_SECONDS,
    IDOR_WARN_THRESHOLD,
    LOGIN_COOLDOWN_SECONDS,
    LOGIN_CRITICAL_THRESHOLD,
    LOGIN_FAIL_WINDOW_SECONDS,
    LOGIN_WARN_THRESHOLD,
)
from app.security.crypto import crypto

# Tuned Argon2id hasher for modest office hardware
_ph = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LEN,
    salt_len=ARGON2_SALT_LEN,
)


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id with a unique 128-bit salt."""
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against its Argon2id hash in constant time."""
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


# --- TOTP Multi-Factor Authentication (RFC 6238) ---

def generate_totp_secret() -> str:
    """Generate a Base32 TOTP secret for authenticator apps."""
    return pyotp.random_base32()


def get_totp_uri(secret: str, username: str) -> str:
    """Return an otpauth:// provisioning URI for Google Authenticator / Authy."""
    return pyotp.TOTP(secret).provisioning_uri(
        name=f"{username}@securevault.local",
        issuer_name="SecureVault Micro-Finance",
    )


def generate_totp_qr_base64(secret: str, username: str) -> str:
    """Generate a data:image/png;base64 QR code for TOTP enrollment."""
    uri = get_totp_uri(secret, username)
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def verify_totp(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code (allows ±30s clock skew)."""
    if not secret or not code:
        return False
    clean = code.strip().replace(" ", "")
    if not clean.isdigit() or len(clean) != 6:
        return False
    return pyotp.TOTP(secret).verify(clean, valid_window=1)


# --- Signed Opaque Session Tokens & CSRF ---

def generate_session_token() -> str:
    """Generate a 256-bit cryptographically secure opaque session token."""
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    """Hash session token with SHA-256 before storing in SQLite."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_signed_cookie(session_token: str) -> str:
    """Wrap session token with HMAC-SHA256 tag: `<token>.<hmac>`."""
    sig = crypto.sign_hmac(session_token)
    return f"{session_token}.{sig}"


def verify_signed_cookie(cookie_value: str) -> tuple[str | None, bool]:
    """
    Verify an HMAC-signed session cookie.
    Returns `(session_token, tampered_flag)`.
    If cookie is malformed or HMAC fails, returns `(None, True)` so the caller
    can immediately log `COOKIE_TAMPER_DETECTED`.
    """
    if not cookie_value or "." not in cookie_value:
        return None, bool(cookie_value)
    parts = cookie_value.rsplit(".", 1)
    if len(parts) != 2:
        return None, True
    token, sig = parts
    if not crypto.verify_hmac(token, sig):
        return None, True
    return token, False


def generate_csrf_token() -> str:
    """Generate a 256-bit synchronizer CSRF token bound to the session."""
    return secrets.token_urlsafe(32)


# --- Progressive Rate Limiter & Anomaly Window Tracker ---

class SecurityRateLimiter:
    """
    Sliding-window rate limiter implementing our Detection vs. False Alarms policy:
    - Failed logins per (username, ip):
      >= 5 in 5 min  -> 15-min cooldown + WARN alert
      >= 15 in 5 min -> IP temporary block + CRITICAL alert
    - 403 / IDOR probes per ip:
      >= 5 in 2 min  -> WARN alert
    """

    def __init__(self) -> None:
        self._login_fails: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)
        self._ip_fails: Dict[str, Deque[float]] = defaultdict(deque)
        self._cooldowns: Dict[Tuple[str, str], float] = {}
        self._blocked_ips: Dict[str, float] = {}
        self._idor_probes: Dict[str, Deque[float]] = defaultdict(deque)

    def _prune(self, dq: Deque[float], window: int, now: float) -> None:
        cutoff = now - window
        while dq and dq[0] < cutoff:
            dq.popleft()

    def check_login_allowed(self, username: str, ip: str) -> tuple[bool, int, str]:
        """Return `(allowed, retry_after_seconds, reason)`."""
        now = time.time()
        ip_until = self._blocked_ips.get(ip, 0)
        if ip_until > now:
            return False, int(ip_until - now), "IP temporarily blocked due to excessive failed logins"
        pair_until = self._cooldowns.get((username.lower(), ip), 0)
        if pair_until > now:
            return False, int(pair_until - now), "Account/IP in cooldown after repeated failed logins"
        return True, 0, ""

    def record_login_failure(self, username: str, ip: str) -> str | None:
        """
        Record a failed login and return alert severity ('WARN' or 'CRITICAL')
        if a threshold was just crossed.
        """
        now = time.time()
        key = (username.lower(), ip)
        pair_dq = self._login_fails[key]
        ip_dq = self._ip_fails[ip]

        self._prune(pair_dq, LOGIN_FAIL_WINDOW_SECONDS, now)
        self._prune(ip_dq, LOGIN_FAIL_WINDOW_SECONDS, now)

        pair_dq.append(now)
        ip_dq.append(now)

        if len(ip_dq) >= LOGIN_CRITICAL_THRESHOLD:
            self._blocked_ips[ip] = now + LOGIN_COOLDOWN_SECONDS
            return "CRITICAL"
        if len(pair_dq) >= LOGIN_WARN_THRESHOLD:
            self._cooldowns[key] = now + LOGIN_COOLDOWN_SECONDS
            return "WARN"
        return None

    def clear_login_failures(self, username: str, ip: str) -> None:
        key = (username.lower(), ip)
        self._login_fails.pop(key, None)
        self._cooldowns.pop(key, None)

    def record_idor_probe(self, ip: str) -> bool:
        """Return True if IP crossed the 403/IDOR probing threshold."""
        now = time.time()
        dq = self._idor_probes[ip]
        self._prune(dq, IDOR_PROBE_WINDOW_SECONDS, now)
        dq.append(now)
        return len(dq) >= IDOR_WARN_THRESHOLD

    def unblock_ip(self, ip: str) -> None:
        """Allow IT Operations to manually lift a temporary IP block."""
        self._blocked_ips.pop(ip, None)
        self._ip_fails.pop(ip, None)
        for k in [k for k in self._cooldowns if k[1] == ip]:
            self._cooldowns.pop(k, None)

    def active_blocks(self) -> list[dict]:
        now = time.time()
        out = []
        for ip, until in list(self._blocked_ips.items()):
            if until > now:
                out.append({"type": "IP_BLOCK", "ip": ip, "remaining_seconds": int(until - now)})
        for (user, ip), until in list(self._cooldowns.items()):
            if until > now:
                out.append({
                    "type": "ACCOUNT_COOLDOWN",
                    "username": user,
                    "ip": ip,
                    "remaining_seconds": int(until - now),
                })
        return out


rate_limiter = SecurityRateLimiter()
