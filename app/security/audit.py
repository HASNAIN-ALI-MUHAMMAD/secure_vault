"""
SecureVault Micro-Finance — Tamper-Evident Audit Ledger & Integrity Verifier.

Every security event and loan decision is appended to `audit_logs` with:
- `prev_hash`: SHA-256 of the preceding audit row (`GENESIS` for row 1)
- `entry_hash`: SHA-256(prev_hash || canonical_json(event_fields))
- `signature`: Ed25519 digital signature over `entry_hash`

In addition, every loan record stores a `record_integrity_hash` signed in the
audit ledger so that direct SQLite tampering of `loans.amount` or `loans.status`
(Simulation 2) is immediately detected and pinpointed to the exact row ID.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from app.security.crypto import crypto


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_loan_integrity_hash(
    loan_id: int,
    customer_id: int,
    amount_pkr: int,
    purpose: str,
    status: str,
    decided_by: int | None,
) -> str:
    """Deterministic SHA-256 fingerprint of a loan's critical business fields."""
    payload = json.dumps(
        {
            "loan_id": loan_id,
            "customer_id": customer_id,
            "amount_pkr": int(amount_pkr),
            "purpose": purpose,
            "status": status,
            "decided_by": decided_by,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _canonical_audit_payload(
    timestamp: str,
    actor_id: int | None,
    actor_username: str,
    actor_role: str,
    action: str,
    target_type: str,
    target_id: str,
    details_json: str,
    ip_address: str,
) -> str:
    return json.dumps(
        {
            "timestamp": timestamp,
            "actor_id": actor_id,
            "actor_username": actor_username,
            "actor_role": actor_role,
            "action": action,
            "target_type": target_type,
            "target_id": str(target_id),
            "details": details_json,
            "ip_address": ip_address,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def append_audit_log(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    actor_role: str,
    action: str,
    target_type: str = "",
    target_id: str = "",
    details: dict[str, Any] | None = None,
    ip_address: str = "127.0.0.1",
) -> int:
    """Append a hash-chained, Ed25519-signed entry to `audit_logs`."""
    cur = conn.cursor()
    row = cur.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = row["entry_hash"] if row else "GENESIS"

    ts = utc_now_iso()
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
    canonical = _canonical_audit_payload(
        ts, actor_id, actor_username, actor_role, action, target_type, str(target_id), details_json, ip_address
    )
    entry_hash = hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()
    signature = crypto.sign_ed25519(entry_hash)

    cur.execute(
        """
        INSERT INTO audit_logs (
            timestamp, actor_id, actor_username, actor_role, action,
            target_type, target_id, details_json, ip_address,
            prev_hash, entry_hash, signature
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ts, actor_id, actor_username, actor_role, action,
            target_type, str(target_id), details_json, ip_address,
            prev_hash, entry_hash, signature,
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def create_security_alert(
    conn: sqlite3.Connection,
    *,
    severity: str,
    category: str,
    message: str,
    source_ip: str = "127.0.0.1",
    details: dict[str, Any] | None = None,
) -> int:
    """Record a live security alert for IT Operations and also chain it into audit_logs."""
    cur = conn.cursor()
    ts = utc_now_iso()
    details_json = json.dumps(details or {}, sort_keys=True)
    cur.execute(
        """
        INSERT INTO security_alerts (timestamp, severity, category, message, source_ip, details_json, resolved)
        VALUES (?, ?, ?, ?, ?, ?, 0)
        """,
        (ts, severity, category, message, source_ip, details_json),
    )
    alert_id = int(cur.lastrowid)
    conn.commit()

    append_audit_log(
        conn,
        actor_id=None,
        actor_username="system_ids",
        actor_role="system",
        action=f"SECURITY_ALERT:{category}",
        target_type="alert",
        target_id=str(alert_id),
        details={"severity": severity, "message": message, **(details or {})},
        ip_address=source_ip,
    )
    return alert_id


def verify_ledger_integrity(conn: sqlite3.Connection) -> dict[str, Any]:
    """
    Recompute every SHA-256 hash link, verify every Ed25519 signature in `audit_logs`,
    AND cross-verify every loan record's cryptographic fingerprint against its latest
    signed audit entry.

    Returns a structured verification report pinpointing any tampered rows.
    """
    cur = conn.cursor()
    logs = cur.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()

    tampered_audit_rows: list[dict[str, Any]] = []
    expected_prev = "GENESIS"
    latest_signed_loan_hash: dict[int, str] = {}

    for row in logs:
        row_id = row["id"]
        issues = []

        if row["prev_hash"] != expected_prev:
            issues.append(f"prev_hash mismatch (expected {expected_prev[:12]}..., found {row['prev_hash'][:12]}...)")

        canonical = _canonical_audit_payload(
            row["timestamp"],
            row["actor_id"],
            row["actor_username"],
            row["actor_role"],
            row["action"],
            row["target_type"],
            row["target_id"],
            row["details_json"],
            row["ip_address"],
        )
        recomputed = hashlib.sha256(f"{row['prev_hash']}|{canonical}".encode("utf-8")).hexdigest()
        if recomputed != row["entry_hash"]:
            issues.append("entry_hash mismatch (row content was modified)")

        if not crypto.verify_ed25519(row["entry_hash"], row["signature"]):
            issues.append("Ed25519 digital signature INVALID")

        if issues:
            tampered_audit_rows.append({
                "audit_id": row_id,
                "action": row["action"],
                "timestamp": row["timestamp"],
                "issues": issues,
            })

        # Track latest cryptographically signed loan state hash
        if row["action"] in ("LOAN_CREATED", "LOAN_APPROVED", "LOAN_REJECTED") and not issues:
            try:
                det = json.loads(row["details_json"])
                if "loan_integrity_hash" in det and row["target_id"].isdigit():
                    latest_signed_loan_hash[int(row["target_id"])] = det["loan_integrity_hash"]
            except Exception:
                pass

        expected_prev = row["entry_hash"]

    # Cross-check loans table against signed fingerprints
    tampered_loans: list[dict[str, Any]] = []
    loans = cur.execute("SELECT * FROM loans ORDER BY id ASC").fetchall()
    for loan in loans:
        lid = loan["id"]
        current_hash = compute_loan_integrity_hash(
            lid,
            loan["customer_id"],
            loan["amount_pkr"],
            loan["purpose"],
            loan["status"],
            loan["decided_by"],
        )
        signed_hash = latest_signed_loan_hash.get(lid)
        if loan["integrity_hash"] != current_hash or (signed_hash and signed_hash != current_hash):
            tampered_loans.append({
                "loan_id": lid,
                "customer_id": loan["customer_id"],
                "current_amount_pkr": loan["amount_pkr"],
                "current_status": loan["status"],
                "issue": "Loan record in SQLite does not match its signed cryptographic fingerprint!",
            })

    verified = (len(tampered_audit_rows) == 0) and (len(tampered_loans) == 0)
    return {
        "verified": verified,
        "checked_audit_entries": len(logs),
        "checked_loans": len(loans),
        "tampered_audit_rows": tampered_audit_rows,
        "tampered_loans": tampered_loans,
        "verified_at": utc_now_iso(),
    }
