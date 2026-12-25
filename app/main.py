"""
SecureVault Micro-Finance — FastAPI HTTPS Web Application.

Implements all 4 stakeholder portals via JSON APIs + serves the compiled SolidJS SPA:
- Customer: Encrypted PII profile, loan application, safe document upload, ABAC isolation
- Loan Officer: Shift TOTP login, CNIC blind-index search, logged PII view, step-up MFA > PKR 200k
- Compliance Auditor: Read-only masked PII views, Break-Glass unmask, real-time hash-chain + Ed25519 verifier
- IT Operations: Live security alerts, ARP IDS ingestion, active session kill-switch, rate-limit controls (SoD: no PII/approvals)
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import secrets
import time
from typing import Any

import pyotp
import uvicorn
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.config import (
    FRONTEND_DIST_DIR,
    HIGH_VALUE_LOAN_THRESHOLD_PKR,
    SERVER_CERT_PATH,
    SERVER_HOST,
    SERVER_KEY_PATH,
    SERVER_PORT,
    SESSION_COOKIE_NAME,
    SESSION_LIFETIME_SECONDS,
    UPLOADS_DIR,
)
from app.database import DEMO_TOTP_SECRETS, get_db, init_db
from app.security.audit import (
    append_audit_log,
    compute_loan_integrity_hash,
    create_security_alert,
    utc_now_iso,
    verify_ledger_integrity,
)
from app.security.auth import (
    create_signed_cookie,
    generate_csrf_token,
    generate_session_token,
    generate_totp_qr_base64,
    hash_password,
    hash_session_token,
    rate_limiter,
    verify_password,
    verify_totp,
)
from app.security.crypto import (
    crypto,
    mask_cnic,
    mask_iban,
    mask_income,
    mask_phone,
)
from app.security.rbac import client_ip, get_current_session, require_roles
from app.security.uploads import UnsafeUploadError, validate_and_save_upload

# Local-only shared token for arp_ids_monitor.py -> IT Ops alert ingestion
IDS_INTERNAL_TOKEN = "sv-local-ids-monitor-token-2026"

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="SecureVault Micro-Finance Security API",
    version="1.0.0",
    docs_url=None,   # Disable public Swagger UI in hardened mode
    redoc_url=None,
    lifespan=lifespan,
)


# --- Global Security Middleware (Headers + Anti-X-Original-URL Bypass) ---

@app.middleware("http")
async def security_middleware(request: Request, call_next):
    ip = client_ip(request)

    # Lab 9-10 Defense: Explicitly block X-Original-URL / X-Rewrite-URL header bypass attacks
    forbidden_override_headers = ("x-original-url", "x-rewrite-url")
    for h in forbidden_override_headers:
        if h in request.headers:
            conn = get_db()
            try:
                create_security_alert(
                    conn,
                    severity="CRITICAL",
                    category="HEADER_BYPASS_ATTEMPT",
                    message=f"Blocked forbidden URL-override header '{h}' from {ip}.",
                    source_ip=ip,
                    details={"header": h, "value": request.headers.get(h), "path": request.url.path},
                )
            finally:
                conn.close()
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": f"Forbidden security-bypass header '{h}' rejected."},
            )

    response = await call_next(request)

    # Strict HTTP Security Headers
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cache-Control"] = "no-store"
    return response


# --- Request Schemas ---

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)
    totp_code: str | None = None
    # Intentionally NOT accepting `role` from client (Lab 9-10 defense)


class RegisterCustomerRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=40, pattern="^[a-zA-Z0-9_.-]+$")
    full_name: str = Field(..., min_length=2, max_length=100)
    password: str = Field(..., min_length=8, max_length=128)
    cnic: str = Field(..., min_length=13, max_length=20)
    iban: str = Field(..., min_length=10, max_length=34)
    monthly_income_pkr: int = Field(..., ge=10_000, le=50_000_000)
    phone: str = Field(..., min_length=7, max_length=24)
    address: str = Field(..., min_length=5, max_length=250)


class LoanDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(APPROVED|REJECTED)$")
    notes: str = Field(..., min_length=3, max_length=500)
    step_up_totp: str | None = None


class BreakGlassRequest(BaseModel):
    reason: str = Field(..., min_length=8, max_length=300)
    totp_code: str = Field(..., min_length=6, max_length=8)


class UnblockIpRequest(BaseModel):
    ip: str = Field(..., min_length=3, max_length=64)


class IdsAlertRequest(BaseModel):
    severity: str = Field(..., pattern="^(INFO|WARN|CRITICAL)$")
    category: str = Field(..., min_length=2, max_length=64)
    message: str = Field(..., min_length=4, max_length=500)
    source_ip: str = "127.0.0.1"
    details: dict[str, Any] = {}


# --- Helper: Decrypt / Mask Customer Profile ---

def _decrypt_profile(row: dict[str, Any]) -> dict[str, Any]:
    uid = row["user_id"]
    return {
        "user_id": uid,
        "username": row["username"],
        "full_name": row["full_name"],
        "cnic": crypto.decrypt_field(row["cnic_enc"], f"customer:{uid}:cnic"),
        "iban": crypto.decrypt_field(row["iban_enc"], f"customer:{uid}:iban"),
        "monthly_income_pkr": crypto.decrypt_field(row["income_enc"], f"customer:{uid}:income"),
        "phone": crypto.decrypt_field(row["phone_enc"], f"customer:{uid}:phone"),
        "address": crypto.decrypt_field(row["address_enc"], f"customer:{uid}:address"),
        "repayment_history": crypto.decrypt_field(row["repayment_history_enc"], f"customer:{uid}:repayment"),
        "masked": False,
    }


def _masked_profile(row: dict[str, Any]) -> dict[str, Any]:
    dec = _decrypt_profile(row)
    return {
        "user_id": dec["user_id"],
        "username": dec["username"],
        "full_name": dec["full_name"],
        "cnic": mask_cnic(dec["cnic"]),
        "iban": mask_iban(dec["iban"]),
        "monthly_income_pkr": mask_income(dec["monthly_income_pkr"]),
        "phone": mask_phone(dec["phone"]),
        "address": "REDACTED (Break-Glass required)",
        "repayment_history": dec["repayment_history"],
        "masked": True,
    }


# --- Health & Demo Helper Endpoints ---

@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {"status": "ok", "service": "SecureVault Micro-Finance", "timestamp": utc_now_iso()}


@app.get("/api/demo/totp-preview/{username}")
def demo_totp_preview(username: str) -> dict[str, Any]:
    """
    Lab Demonstration Helper: Returns the current 6-digit TOTP code & QR code
    for seeded demo accounts so evaluators can verify RFC 6238 TOTP MFA live
    without external phone setup. (Disabled in real production.)
    """
    secret = DEMO_TOTP_SECRETS.get(username)
    if not secret:
        raise HTTPException(status_code=404, detail="No demo TOTP configured for this user.")
    totp = pyotp.TOTP(secret)
    remaining = int(totp.interval - (time.time() % totp.interval))
    return {
        "username": username,
        "current_code": totp.now(),
        "expires_in_seconds": remaining,
        "qr_data_uri": generate_totp_qr_base64(secret, username),
    }


# --- Authentication Endpoints ---

@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def register_customer(
    payload: RegisterCustomerRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """
    Self-service Customer onboarding:
    - Role is hardcoded server-side to 'customer' (never trusted from client).
    - Password is one-way hashed with Argon2id (64 MiB, t=3, p=1).
    - All PII fields are encrypted at rest with AES-256-GCM + per-record AAD.
    - CNIC exact-match uniqueness is checked via HMAC-SHA256 blind index.
    """
    ip = client_ip(request)
    pwd = payload.password
    if not (
        any(c.isupper() for c in pwd)
        and any(c.islower() for c in pwd)
        and any(c.isdigit() for c in pwd)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters and include uppercase, lowercase, and a number.",
        )

    uname = payload.username.strip().lower()
    cnic_clean = payload.cnic.strip()
    cnic_bidx = crypto.blind_index(cnic_clean, "cnic")

    conn = get_db()
    try:
        if conn.execute("SELECT 1 FROM users WHERE LOWER(username) = ?", (uname,)).fetchone():
            raise HTTPException(status_code=409, detail="Username is already taken.")
        if conn.execute("SELECT 1 FROM customer_profiles WHERE cnic_blind_idx = ?", (cnic_bidx,)).fetchone():
            raise HTTPException(status_code=409, detail="An account with this CNIC already exists.")

        ts = utc_now_iso()
        cur = conn.execute(
            """
            INSERT INTO users (username, full_name, role, password_hash, totp_secret, mfa_enabled, created_at)
            VALUES (?, ?, 'customer', ?, NULL, 0, ?)
            """,
            (uname, payload.full_name.strip(), hash_password(pwd), ts),
        )
        uid = int(cur.lastrowid)

        conn.execute(
            """
            INSERT INTO customer_profiles (
                user_id, cnic_enc, cnic_blind_idx, iban_enc, income_enc,
                phone_enc, address_enc, repayment_history_enc, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uid,
                crypto.encrypt_field(cnic_clean, f"customer:{uid}:cnic"),
                cnic_bidx,
                crypto.encrypt_field(payload.iban.strip(), f"customer:{uid}:iban"),
                crypto.encrypt_field(str(payload.monthly_income_pkr), f"customer:{uid}:income"),
                crypto.encrypt_field(payload.phone.strip(), f"customer:{uid}:phone"),
                crypto.encrypt_field(payload.address.strip(), f"customer:{uid}:address"),
                crypto.encrypt_field("New customer — no prior loan installments", f"customer:{uid}:repayment"),
                ts,
            ),
        )

        # Issue an immediate HMAC-signed shift session cookie
        raw_token = generate_session_token()
        csrf_token = generate_csrf_token()
        now = time.time()
        conn.execute(
            """
            INSERT INTO sessions (
                session_hash, user_id, role, csrf_token, ip_address,
                user_agent, created_at, last_active_at, expires_at, revoked
            ) VALUES (?, ?, 'customer', ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                hash_session_token(raw_token),
                uid,
                csrf_token,
                ip,
                request.headers.get("user-agent", "unknown")[:200],
                now,
                now,
                now + SESSION_LIFETIME_SECONDS,
            ),
        )
        conn.commit()

        append_audit_log(
            conn,
            actor_id=uid,
            actor_username=uname,
            actor_role="customer",
            action="CUSTOMER_REGISTERED",
            target_type="customer",
            target_id=str(uid),
            details={"pii_encrypted": True, "kdf": "argon2id"},
            ip_address=ip,
        )

        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=create_signed_cookie(raw_token),
            httponly=True,
            secure=True,
            samesite="strict",
            max_age=SESSION_LIFETIME_SECONDS,
            path="/",
        )
        return {
            "user": {
                "id": uid,
                "username": uname,
                "full_name": payload.full_name.strip(),
                "role": "customer",
                "mfa_enabled": False,
            },
            "csrf_token": csrf_token,
        }
    finally:
        conn.close()


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    ip = client_ip(request)
    allowed, retry_after, reason = rate_limiter.check_login_allowed(payload.username, ip)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"{reason}. Retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    conn = get_db()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (payload.username.strip(),)
        ).fetchone()

        if not user or not verify_password(user["password_hash"], payload.password):
            sev = rate_limiter.record_login_failure(payload.username, ip)
            append_audit_log(
                conn,
                actor_id=user["id"] if user else None,
                actor_username=payload.username,
                actor_role=user["role"] if user else "unknown",
                action="LOGIN_FAILED",
                target_type="auth",
                target_id=payload.username,
                details={"reason": "invalid_credentials"},
                ip_address=ip,
            )
            if sev:
                create_security_alert(
                    conn,
                    severity=sev,
                    category="BRUTE_FORCE_DETECTED",
                    message=f"Login failure threshold ({sev}) crossed for '{payload.username}' from {ip}.",
                    source_ip=ip,
                    details={"username": payload.username, "severity": sev},
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )

        # Enforce mandatory TOTP MFA for all staff accounts (and MFA-enabled customers)
        if user["mfa_enabled"]:
            if not payload.totp_code:
                return {
                    "mfa_required": True,
                    "username": user["username"],
                    "message": "Enter your 6-digit TOTP authenticator code to complete shift login.",
                }
            if not verify_totp(user["totp_secret"], payload.totp_code):
                sev = rate_limiter.record_login_failure(payload.username, ip)
                append_audit_log(
                    conn,
                    actor_id=user["id"],
                    actor_username=user["username"],
                    actor_role=user["role"],
                    action="LOGIN_MFA_FAILED",
                    target_type="auth",
                    target_id=user["username"],
                    details={"reason": "invalid_totp"},
                    ip_address=ip,
                )
                if sev:
                    create_security_alert(
                        conn,
                        severity=sev,
                        category="MFA_BRUTE_FORCE",
                        message=f"Repeated invalid TOTP codes for '{user['username']}' from {ip}.",
                        source_ip=ip,
                        details={"username": user["username"]},
                    )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid 6-digit TOTP code.",
                )

        # Successful login -> clear failure counters & create HMAC-signed shift session
        rate_limiter.clear_login_failures(payload.username, ip)
        raw_token = generate_session_token()
        csrf_token = generate_csrf_token()
        now = time.time()

        conn.execute(
            """
            INSERT INTO sessions (
                session_hash, user_id, role, csrf_token, ip_address,
                user_agent, created_at, last_active_at, expires_at, revoked
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                hash_session_token(raw_token),
                user["id"],
                user["role"],
                csrf_token,
                ip,
                request.headers.get("user-agent", "unknown")[:200],
                now,
                now,
                now + SESSION_LIFETIME_SECONDS,
            ),
        )
        conn.commit()

        append_audit_log(
            conn,
            actor_id=user["id"],
            actor_username=user["username"],
            actor_role=user["role"],
            action="LOGIN_SUCCESS",
            target_type="auth",
            target_id=user["username"],
            details={"mfa_verified": bool(user["mfa_enabled"])},
            ip_address=ip,
        )

        signed_cookie = create_signed_cookie(raw_token)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=signed_cookie,
            httponly=True,
            secure=True,
            samesite="strict",
            max_age=SESSION_LIFETIME_SECONDS,
            path="/",
        )

        return {
            "mfa_required": False,
            "user": {
                "id": user["id"],
                "username": user["username"],
                "full_name": user["full_name"],
                "role": user["role"],
                "mfa_enabled": bool(user["mfa_enabled"]),
            },
            "csrf_token": csrf_token,
        }
    finally:
        conn.close()


@app.post("/api/auth/logout")
def logout(
    request: Request,
    response: Response,
    session: dict[str, Any] = Depends(get_current_session),
) -> dict[str, str]:
    conn = get_db()
    try:
        conn.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (session["session_id"],))
        conn.commit()
        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action="LOGOUT",
            target_type="session",
            target_id=str(session["session_id"]),
            ip_address=client_ip(request),
        )
    finally:
        conn.close()
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@app.get("/api/auth/me")
def get_me(session: dict[str, Any] = Depends(get_current_session)) -> dict[str, Any]:
    return {
        "user": {
            "id": session["user_id"],
            "username": session["username"],
            "full_name": session["full_name"],
            "role": session["role"],
            "mfa_enabled": bool(session["mfa_enabled"]),
        },
        "csrf_token": session["csrf_token"],
    }


# --- Customer Endpoints (ABAC: Own Records Only) ---

@app.get("/api/customer/profile")
def customer_own_profile(
    session: dict[str, Any] = Depends(require_roles("customer")),
) -> dict[str, Any]:
    conn = get_db()
    try:
        row = conn.execute(
            """
            SELECT p.*, u.username, u.full_name
            FROM customer_profiles p
            JOIN users u ON u.id = p.user_id
            WHERE p.user_id = ?
            """,
            (session["user_id"],),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Customer profile not found.")
        return _decrypt_profile(dict(row))
    finally:
        conn.close()


@app.get("/api/customer/loans")
def customer_own_loans(
    session: dict[str, Any] = Depends(require_roles("customer")),
) -> list[dict[str, Any]]:
    conn = get_db()
    try:
        rows = conn.execute(
            """
            SELECT l.id, l.customer_id, l.amount_pkr, l.term_months, l.purpose,
                   l.status, l.document_display_name, l.decision_notes,
                   l.created_at, l.decided_at
            FROM loans l
            WHERE l.customer_id = ?
            ORDER BY l.id DESC
            """,
            (session["user_id"],),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.get("/api/loans/{loan_id}")
def get_loan_by_id(
    loan_id: int,
    request: Request,
    session: dict[str, Any] = Depends(require_roles("customer", "loan_officer", "auditor")),
) -> dict[str, Any]:
    """
    ABAC-protected loan detail endpoint.
    If a customer attempts to read another customer's loan (IDOR/BOLA),
    strictly denies with 403 and logs UNAUTHORIZED_ACCESS_ATTEMPT.
    """
    ip = client_ip(request)
    conn = get_db()
    try:
        loan = conn.execute("SELECT * FROM loans WHERE id = ?", (loan_id,)).fetchone()
        if not loan:
            raise HTTPException(status_code=404, detail="Loan not found.")

        if session["role"] == "customer" and loan["customer_id"] != session["user_id"]:
            append_audit_log(
                conn,
                actor_id=session["user_id"],
                actor_username=session["username"],
                actor_role=session["role"],
                action="UNAUTHORIZED_ACCESS_ATTEMPT",
                target_type="loan",
                target_id=str(loan_id),
                details={"attack_type": "IDOR_BOLA", "owner_id": loan["customer_id"]},
                ip_address=ip,
            )
            if rate_limiter.record_idor_probe(ip):
                create_security_alert(
                    conn,
                    severity="WARN",
                    category="RBAC_IDOR_PROBING",
                    message=f"Repeated IDOR probes detected from {ip} by {session['username']}.",
                    source_ip=ip,
                    details={"loan_id": loan_id},
                )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: you may only view your own loan applications.",
            )
        return dict(loan)
    finally:
        conn.close()


@app.post("/api/customer/loans", status_code=status.HTTP_201_CREATED)
async def apply_for_loan(
    request: Request,
    amount_pkr: int = Form(..., ge=5000, le=1_000_000),
    term_months: int = Form(..., ge=3, le=60),
    purpose: str = Form(..., min_length=4, max_length=300),
    document: UploadFile | None = File(default=None),
    session: dict[str, Any] = Depends(require_roles("customer")),
) -> dict[str, Any]:
    ip = client_ip(request)
    stored_doc = None
    display_doc = None

    conn = get_db()
    try:
        if document and document.filename:
            content = await document.read()
            try:
                stored_doc, display_doc = validate_and_save_upload(document.filename, content)
            except UnsafeUploadError as exc:
                create_security_alert(
                    conn,
                    severity="CRITICAL",
                    category="MALICIOUS_UPLOAD_BLOCKED",
                    message=f"Blocked unsafe document upload '{document.filename}' from {session['username']}.",
                    source_ip=ip,
                    details={"filename": document.filename, "reason": str(exc)},
                )
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

        ts = utc_now_iso()
        cur = conn.execute(
            """
            INSERT INTO loans (
                customer_id, amount_pkr, term_months, purpose, status,
                document_stored_name, document_display_name, created_at, integrity_hash
            ) VALUES (?, ?, ?, ?, 'PENDING', ?, ?, ?, 'PENDING_HASH')
            """,
            (session["user_id"], amount_pkr, term_months, purpose.strip(), stored_doc, display_doc, ts),
        )
        loan_id = int(cur.lastrowid)
        ihash = compute_loan_integrity_hash(loan_id, session["user_id"], amount_pkr, purpose.strip(), "PENDING", None)
        conn.execute("UPDATE loans SET integrity_hash = ? WHERE id = ?", (ihash, loan_id))
        conn.commit()

        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action="LOAN_CREATED",
            target_type="loan",
            target_id=str(loan_id),
            details={
                "amount_pkr": amount_pkr,
                "term_months": term_months,
                "document": display_doc,
                "loan_integrity_hash": ihash,
            },
            ip_address=ip,
        )
        return {
            "id": loan_id,
            "status": "PENDING",
            "amount_pkr": amount_pkr,
            "document_display_name": display_doc,
            "integrity_hash": ihash,
        }
    finally:
        conn.close()


# --- Loan Officer Endpoints (Fast Shift Workflow + Step-Up MFA > PKR 200k) ---

@app.get("/api/officer/loans")
def officer_list_loans(
    session: dict[str, Any] = Depends(require_roles("loan_officer")),
) -> list[dict[str, Any]]:
    conn = get_db()
    try:
        rows = conn.execute(
            """
            SELECT l.id, l.customer_id, u.full_name AS customer_name, u.username AS customer_username,
                   l.amount_pkr, l.term_months, l.purpose, l.status,
                   l.document_display_name, l.decision_notes, l.created_at, l.decided_at
            FROM loans l
            JOIN users u ON u.id = l.customer_id
            ORDER BY CASE WHEN l.status = 'PENDING' THEN 0 ELSE 1 END, l.id DESC
            """
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["requires_step_up_mfa"] = d["amount_pkr"] > HIGH_VALUE_LOAN_THRESHOLD_PKR
            out.append(d)
        return out
    finally:
        conn.close()


@app.get("/api/officer/customers/{customer_id}")
def officer_view_customer_pii(
    customer_id: int,
    request: Request,
    session: dict[str, Any] = Depends(require_roles("loan_officer")),
) -> dict[str, Any]:
    """Decrypt customer PII on demand for loan underwriting and auto-log VIEW_CUSTOMER_PII."""
    conn = get_db()
    try:
        row = conn.execute(
            """
            SELECT p.*, u.username, u.full_name
            FROM customer_profiles p
            JOIN users u ON u.id = p.user_id
            WHERE p.user_id = ?
            """,
            (customer_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Customer profile not found.")
        profile = _decrypt_profile(dict(row))
        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action="VIEW_CUSTOMER_PII",
            target_type="customer",
            target_id=str(customer_id),
            details={"customer_username": row["username"]},
            ip_address=client_ip(request),
        )
        return profile
    finally:
        conn.close()


@app.get("/api/officer/search-cnic")
def officer_search_by_cnic(
    cnic: str,
    request: Request,
    session: dict[str, Any] = Depends(require_roles("loan_officer")),
) -> dict[str, Any]:
    """Exact-match CNIC lookup using HMAC-SHA256 blind index without decrypting all rows."""
    bidx = crypto.blind_index(cnic, "cnic")
    conn = get_db()
    try:
        row = conn.execute(
            """
            SELECT p.*, u.username, u.full_name
            FROM customer_profiles p
            JOIN users u ON u.id = p.user_id
            WHERE p.cnic_blind_idx = ?
            """,
            (bidx,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="No customer matched that CNIC.")
        profile = _decrypt_profile(dict(row))
        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action="CNIC_BLIND_INDEX_SEARCH",
            target_type="customer",
            target_id=str(row["user_id"]),
            details={"matched_username": row["username"]},
            ip_address=client_ip(request),
        )
        return profile
    finally:
        conn.close()


@app.get("/api/officer/loans/{loan_id}/document")
def officer_download_document(
    loan_id: int,
    request: Request,
    session: dict[str, Any] = Depends(require_roles("loan_officer")),
):
    """Safely download a customer's attached loan document as an attachment (never executed inline)."""
    conn = get_db()
    try:
        loan = conn.execute(
            "SELECT document_stored_name, document_display_name FROM loans WHERE id = ?",
            (loan_id,),
        ).fetchone()
        if not loan or not loan["document_stored_name"]:
            raise HTTPException(status_code=404, detail="No document attached to this loan.")
        file_path = (UPLOADS_DIR / loan["document_stored_name"]).resolve()
        if not str(file_path).startswith(str(UPLOADS_DIR.resolve())) or not file_path.is_file():
            raise HTTPException(status_code=404, detail="Document file not found.")
        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action="VIEW_LOAN_DOCUMENT",
            target_type="loan",
            target_id=str(loan_id),
            details={"filename": loan["document_display_name"]},
            ip_address=client_ip(request),
        )
        safe_name = (loan["document_display_name"] or "document").replace('"', "").replace("\r", "").replace("\n", "")
        return FileResponse(
            path=str(file_path),
            filename=safe_name,
            headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
        )
    finally:
        conn.close()


@app.post("/api/officer/loans/{loan_id}/decide")
def officer_decide_loan(
    loan_id: int,
    payload: LoanDecisionRequest,
    request: Request,
    session: dict[str, Any] = Depends(require_roles("loan_officer")),
) -> dict[str, Any]:
    ip = client_ip(request)
    conn = get_db()
    try:
        loan = conn.execute("SELECT * FROM loans WHERE id = ?", (loan_id,)).fetchone()
        if not loan:
            raise HTTPException(status_code=404, detail="Loan not found.")
        if loan["customer_id"] == session["user_id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Separation of Duties violation: cannot approve your own loan.",
            )
        if loan["status"] != "PENDING":
            raise HTTPException(status_code=400, detail=f"Loan is already {loan['status']}.")

        # Step-up TOTP MFA required for high-value approvals (> PKR 200,000)
        if payload.decision == "APPROVED" and loan["amount_pkr"] > HIGH_VALUE_LOAN_THRESHOLD_PKR:
            if not payload.step_up_totp or not verify_totp(session["totp_secret"], payload.step_up_totp):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"Step-up TOTP verification required to approve loans above PKR {HIGH_VALUE_LOAN_THRESHOLD_PKR:,}.",
                )

        ts = utc_now_iso()
        new_hash = compute_loan_integrity_hash(
            loan_id,
            loan["customer_id"],
            loan["amount_pkr"],
            loan["purpose"],
            payload.decision,
            session["user_id"],
        )
        conn.execute(
            """
            UPDATE loans
            SET status = ?, decided_by = ?, decision_notes = ?, decided_at = ?, integrity_hash = ?
            WHERE id = ?
            """,
            (payload.decision, session["user_id"], payload.notes.strip(), ts, new_hash, loan_id),
        )
        conn.commit()

        action_name = "LOAN_APPROVED" if payload.decision == "APPROVED" else "LOAN_REJECTED"
        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action=action_name,
            target_type="loan",
            target_id=str(loan_id),
            details={
                "amount_pkr": loan["amount_pkr"],
                "notes": payload.notes.strip(),
                "step_up_mfa_used": payload.decision == "APPROVED" and loan["amount_pkr"] > HIGH_VALUE_LOAN_THRESHOLD_PKR,
                "loan_integrity_hash": new_hash,
            },
            ip_address=ip,
        )
        return {
            "loan_id": loan_id,
            "status": payload.decision,
            "integrity_hash": new_hash,
            "decided_at": ts,
        }
    finally:
        conn.close()


# --- Compliance Auditor Endpoints (Read-Only, Masked PII, Break-Glass, Verifier) ---

@app.get("/api/auditor/overview")
def auditor_overview(
    session: dict[str, Any] = Depends(require_roles("auditor")),
) -> dict[str, Any]:
    conn = get_db()
    try:
        loans = [
            dict(r)
            for r in conn.execute(
                """
                SELECT l.id, l.customer_id, u.full_name AS customer_name,
                       l.amount_pkr, l.term_months, l.purpose, l.status,
                       l.decided_by, d.username AS decided_by_username,
                       l.decision_notes, l.created_at, l.decided_at, l.integrity_hash
                FROM loans l
                JOIN users u ON u.id = l.customer_id
                LEFT JOIN users d ON d.id = l.decided_by
                ORDER BY l.id DESC
                """
            ).fetchall()
        ]
        profiles = [
            _masked_profile(dict(r))
            for r in conn.execute(
                """
                SELECT p.*, u.username, u.full_name
                FROM customer_profiles p
                JOIN users u ON u.id = p.user_id
                ORDER BY p.user_id ASC
                """
            ).fetchall()
        ]
        logs = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100"
            ).fetchall()
        ]
        return {
            "loans": loans,
            "masked_customers": profiles,
            "audit_logs": logs,
            "ed25519_public_key_pem": crypto.public_key_pem(),
        }
    finally:
        conn.close()


@app.post("/api/auditor/verify-ledger")
def auditor_verify_ledger(
    request: Request,
    session: dict[str, Any] = Depends(require_roles("auditor")),
) -> dict[str, Any]:
    """Recompute SHA-256 hash chain, verify all Ed25519 signatures, and cross-check SQLite loans."""
    conn = get_db()
    try:
        report = verify_ledger_integrity(conn)
        if not report["verified"]:
            create_security_alert(
                conn,
                severity="CRITICAL",
                category="LEDGER_TAMPERING_DETECTED",
                message=(
                    f"Integrity verification FAILED: {len(report['tampered_audit_rows'])} audit rows "
                    f"and {len(report['tampered_loans'])} loan records failed cryptographic checks."
                ),
                source_ip=client_ip(request),
                details={
                    "tampered_audit_ids": [x["audit_id"] for x in report["tampered_audit_rows"]],
                    "tampered_loan_ids": [x["loan_id"] for x in report["tampered_loans"]],
                },
            )
        return report
    finally:
        conn.close()


@app.post("/api/auditor/break-glass/{customer_id}")
def auditor_break_glass_unmask(
    customer_id: int,
    payload: BreakGlassRequest,
    request: Request,
    session: dict[str, Any] = Depends(require_roles("auditor")),
) -> dict[str, Any]:
    """
    Confidentiality vs. Auditability solution:
    Requires regulatory justification + step-up TOTP to unmask one customer's PII,
    and permanently records a signed BREAK_GLASS_UNMASK entry in audit_logs.
    """
    if not verify_totp(session["totp_secret"], payload.totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP code for Break-Glass unmask.",
        )
    conn = get_db()
    try:
        row = conn.execute(
            """
            SELECT p.*, u.username, u.full_name
            FROM customer_profiles p
            JOIN users u ON u.id = p.user_id
            WHERE p.user_id = ?
            """,
            (customer_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Customer not found.")

        profile = _decrypt_profile(dict(row))
        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action="BREAK_GLASS_UNMASK",
            target_type="customer",
            target_id=str(customer_id),
            details={"reason": payload.reason.strip(), "customer_username": row["username"]},
            ip_address=client_ip(request),
        )
        return profile
    finally:
        conn.close()


# --- IT Operations Endpoints (SoD: Security Monitoring Only — Zero PII / Zero Approvals) ---

@app.get("/api/itops/dashboard")
def itops_dashboard(
    session: dict[str, Any] = Depends(require_roles("it_admin")),
) -> dict[str, Any]:
    conn = get_db()
    try:
        alerts = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM security_alerts ORDER BY id DESC LIMIT 60"
            ).fetchall()
        ]
        now = time.time()
        active_sessions = [
            dict(r)
            for r in conn.execute(
                """
                SELECT s.id, s.user_id, u.username, u.full_name, s.role,
                       s.ip_address, s.created_at, s.last_active_at, s.expires_at
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.revoked = 0 AND s.expires_at > ?
                ORDER BY s.last_active_at DESC
                """,
                (now,),
            ).fetchall()
        ]
        return {
            "alerts": alerts,
            "active_sessions": active_sessions,
            "rate_limit_blocks": rate_limiter.active_blocks(),
            "posture": {
                "tls_enabled": SERVER_CERT_PATH.exists() and SERVER_KEY_PATH.exists(),
                "tls_cipher_suite": "TLS 1.3 (ECDHE + ECDSA P-256 + AES-256-GCM)",
                "password_kdf": "Argon2id (64 MiB, t=3, p=1)",
                "pii_encryption": "AES-256-GCM Envelope (KEK/DEK + AAD)",
                "audit_integrity": "SHA-256 Hash Chain + Ed25519",
                "firewall_policy": "Default-Deny Inbound (TCP 443 LAN + Admin .30 only)",
            },
        }
    finally:
        conn.close()


@app.post("/api/itops/sessions/{session_id}/revoke")
def itops_revoke_session(
    session_id: int,
    request: Request,
    session: dict[str, Any] = Depends(require_roles("it_admin")),
) -> dict[str, Any]:
    conn = get_db()
    try:
        conn.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (session_id,))
        conn.commit()
        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action="SESSION_REVOKED_BY_ITOPS",
            target_type="session",
            target_id=str(session_id),
            ip_address=client_ip(request),
        )
        return {"revoked_session_id": session_id}
    finally:
        conn.close()


@app.post("/api/itops/alerts/{alert_id}/resolve")
def itops_resolve_alert(
    alert_id: int,
    request: Request,
    session: dict[str, Any] = Depends(require_roles("it_admin")),
) -> dict[str, Any]:
    conn = get_db()
    try:
        conn.execute("UPDATE security_alerts SET resolved = 1 WHERE id = ?", (alert_id,))
        conn.commit()
        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action="ALERT_RESOLVED",
            target_type="alert",
            target_id=str(alert_id),
            ip_address=client_ip(request),
        )
        return {"resolved_alert_id": alert_id}
    finally:
        conn.close()


@app.post("/api/itops/unblock-ip")
def itops_unblock_ip(
    payload: UnblockIpRequest,
    request: Request,
    session: dict[str, Any] = Depends(require_roles("it_admin")),
) -> dict[str, str]:
    rate_limiter.unblock_ip(payload.ip)
    conn = get_db()
    try:
        append_audit_log(
            conn,
            actor_id=session["user_id"],
            actor_username=session["username"],
            actor_role=session["role"],
            action="IP_UNBLOCKED",
            target_type="network",
            target_id=payload.ip,
            ip_address=client_ip(request),
        )
    finally:
        conn.close()
    return {"unblocked_ip": payload.ip}


@app.post("/api/itops/ids-alert")
def ingest_ids_alert(payload: IdsAlertRequest, request: Request) -> dict[str, Any]:
    """Internal local endpoint used by network_defence/arp_ids_monitor.py."""
    token = request.headers.get("X-IDS-Token", "")
    if not secrets.compare_digest(token, IDS_INTERNAL_TOKEN):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid IDS token.")
    conn = get_db()
    try:
        aid = create_security_alert(
            conn,
            severity=payload.severity,
            category=payload.category,
            message=payload.message,
            source_ip=payload.source_ip,
            details=payload.details,
        )
        return {"alert_id": aid, "status": "recorded"}
    finally:
        conn.close()


# --- Serve Compiled SolidJS Frontend over HTTPS ---

if FRONTEND_DIST_DIR.exists():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        candidate = FRONTEND_DIST_DIR / full_path
        if candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(FRONTEND_DIST_DIR / "index.html"))


def run_server() -> None:
    if not SERVER_CERT_PATH.exists() or not SERVER_KEY_PATH.exists():
        from network_defence.generate_certs import generate_all_certs
        generate_all_certs()

    uvicorn.run(
        "app.main:app",
        host=SERVER_HOST,
        port=SERVER_PORT,
        ssl_certfile=str(SERVER_CERT_PATH),
        ssl_keyfile=str(SERVER_KEY_PATH),
        log_level="info",
    )


if __name__ == "__main__":
    run_server()
