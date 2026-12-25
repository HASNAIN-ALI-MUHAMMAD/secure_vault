"""
SecureVault Micro-Finance — Hybrid RBAC + ABAC Session & Authorization Layer.

Enforces:
- HMAC-SHA256 signed session cookie verification (logs COOKIE_TAMPER_DETECTED on 1-byte edit)
- Server-side session lookup (idle timeout + 8-hour shift expiration + instant revocation)
- Synchronizer CSRF token validation on state-changing requests
- Role-Based Access Control (RBAC) strictly from server-side session (ignores client role params)
- Attribute-Based Access Control (ABAC) ownership checks (eliminates IDOR/BOLA)
- Automatic 403/IDOR probe tracking feeding IT Operations security alerts
"""

from __future__ import annotations

import hmac
import time
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request, status

from app.config import SESSION_COOKIE_NAME, SESSION_IDLE_TIMEOUT_SECONDS
from app.database import get_db
from app.security.audit import append_audit_log, create_security_alert
from app.security.auth import (
    hash_session_token,
    rate_limiter,
    verify_signed_cookie,
)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


def get_current_session(request: Request) -> dict[str, Any]:
    """
    Validate the signed session cookie against SQLite.
    If the cookie HMAC is invalid, immediately raise a CRITICAL/WARN security
    event (`COOKIE_TAMPER_DETECTED`) and reject with 401 Unauthorized.
    """
    ip = client_ip(request)
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_cookie:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    token, tampered = verify_signed_cookie(raw_cookie)
    conn = get_db()
    try:
        if tampered or not token:
            create_security_alert(
                conn,
                severity="CRITICAL",
                category="COOKIE_TAMPER_DETECTED",
                message="Session cookie failed HMAC-SHA256 verification (possible forgery/tampering).",
                source_ip=ip,
                details={"path": request.url.path},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or tampered session cookie.",
            )

        session_hash = hash_session_token(token)
        row = conn.execute(
            """
            SELECT s.id AS session_id, s.user_id, s.role, s.csrf_token,
                   s.created_at, s.last_active_at, s.expires_at, s.revoked,
                   u.username, u.full_name, u.totp_secret, u.mfa_enabled
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.session_hash = ?
            """,
            (session_hash,),
        ).fetchone()

        if not row or row["revoked"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired or revoked.",
            )

        now = time.time()
        if now > row["expires_at"] or (now - row["last_active_at"]) > SESSION_IDLE_TIMEOUT_SECONDS:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (row["session_id"],))
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session timed out. Please sign in again.",
            )

        # Slide idle timestamp
        conn.execute("UPDATE sessions SET last_active_at = ? WHERE id = ?", (now, row["session_id"]))
        conn.commit()

        # Verify CSRF token on state-changing HTTP methods
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            sent_csrf = request.headers.get("X-CSRF-Token", "")
            if not sent_csrf or not hmac.compare_digest(sent_csrf, row["csrf_token"]):
                append_audit_log(
                    conn,
                    actor_id=row["user_id"],
                    actor_username=row["username"],
                    actor_role=row["role"],
                    action="CSRF_VALIDATION_FAILED",
                    target_type="endpoint",
                    target_id=request.url.path,
                    details={"method": request.method},
                    ip_address=ip,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Missing or invalid CSRF token.",
                )

        return dict(row)
    finally:
        conn.close()


def require_roles(*allowed_roles: str) -> Callable:
    """
    RBAC dependency factory.
    Rejects unauthorized roles with 403 Forbidden, logs UNAUTHORIZED_ACCESS_ATTEMPT,
    and feeds the IDOR/403 sliding-window alert detector.
    """
    def _checker(
        request: Request,
        session: dict[str, Any] = Depends(get_current_session),
    ) -> dict[str, Any]:
        if session["role"] not in allowed_roles:
            ip = client_ip(request)
            conn = get_db()
            try:
                append_audit_log(
                    conn,
                    actor_id=session["user_id"],
                    actor_username=session["username"],
                    actor_role=session["role"],
                    action="UNAUTHORIZED_ACCESS_ATTEMPT",
                    target_type="endpoint",
                    target_id=request.url.path,
                    details={"required_roles": list(allowed_roles)},
                    ip_address=ip,
                )
                if rate_limiter.record_idor_probe(ip):
                    create_security_alert(
                        conn,
                        severity="WARN",
                        category="RBAC_IDOR_PROBING",
                        message=f"Repeated unauthorized access attempts from {ip} by {session['username']}.",
                        source_ip=ip,
                        details={"path": request.url.path, "role": session["role"]},
                    )
            finally:
                conn.close()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied for role '{session['role']}'.",
            )
        return session

    return _checker
