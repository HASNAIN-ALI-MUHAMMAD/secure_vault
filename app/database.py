"""
SecureVault Micro-Finance — SQLite WAL Database Schema & Seed Data.

All queries use parameterized SQL (preventing SQL injection).
Customer PII columns (cnic, iban, monthly_income, phone, address) are stored
strictly as AES-256-GCM ciphertexts with AAD bound to `customer:<id>:<field>`.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from app.config import DB_PATH
from app.security.audit import (
    append_audit_log,
    compute_loan_integrity_hash,
    utc_now_iso,
)
from app.security.auth import hash_password
from app.security.crypto import crypto


def get_db(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection configured with WAL mode and foreign keys."""
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    """Create all tables if they do not exist and seed demo users/records."""
    conn = get_db(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('customer', 'loan_officer', 'auditor', 'it_admin')),
                password_hash TEXT NOT NULL,
                totp_secret TEXT,
                mfa_enabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS customer_profiles (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                cnic_enc TEXT NOT NULL,
                cnic_blind_idx TEXT UNIQUE NOT NULL,
                iban_enc TEXT NOT NULL,
                income_enc TEXT NOT NULL,
                phone_enc TEXT NOT NULL,
                address_enc TEXT NOT NULL,
                repayment_history_enc TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS loans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                amount_pkr INTEGER NOT NULL,
                term_months INTEGER NOT NULL,
                purpose TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('PENDING', 'APPROVED', 'REJECTED')),
                document_stored_name TEXT,
                document_display_name TEXT,
                decided_by INTEGER REFERENCES users(id),
                decision_notes TEXT,
                created_at TEXT NOT NULL,
                decided_at TEXT,
                integrity_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_hash TEXT UNIQUE NOT NULL,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                role TEXT NOT NULL,
                csrf_token TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                created_at REAL NOT NULL,
                last_active_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor_id INTEGER,
                actor_username TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                details_json TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                signature TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL CHECK(severity IN ('INFO', 'WARN', 'CRITICAL')),
                category TEXT NOT NULL,
                message TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                details_json TEXT NOT NULL,
                resolved INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        conn.commit()
        _seed_demo_data(conn)
    finally:
        conn.close()


# Deterministic demo TOTP secrets so the live demo and simulations can generate valid OTPs
DEMO_TOTP_SECRETS = {
    "sara_officer": "JBSWY3DPEHPK3PXP",
    "bilal_auditor": "KRSXG5CTMVRXEZLU",
    "admin_itops": "MFRGGZDFMZTWQ2LK",
    "ali_customer": "NBSWY3DPEB3W64TM",
}


def _seed_demo_data(conn: sqlite3.Connection) -> None:
    """Seed realistic SecureVault accounts & sample loans if database is empty."""
    count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count > 0:
        return

    ts = utc_now_iso()
    users_to_create = [
        ("ali_customer", "Ali Raza", "customer", "Customer#2026!", DEMO_TOTP_SECRETS["ali_customer"], 0),
        ("fatima_customer", "Fatima Noor", "customer", "Customer#2026!", None, 0),
        ("sara_officer", "Sara Khan (Loan Officer)", "loan_officer", "Officer#2026!", DEMO_TOTP_SECRETS["sara_officer"], 1),
        ("bilal_auditor", "Bilal Ahmed (Compliance Auditor)", "auditor", "Auditor#2026!", DEMO_TOTP_SECRETS["bilal_auditor"], 1),
        ("admin_itops", "Usman Tariq (IT Operations)", "it_admin", "ItAdmin#2026!", DEMO_TOTP_SECRETS["admin_itops"], 1),
    ]

    user_ids: dict[str, int] = {}
    for uname, full_name, role, pwd, totp_sec, mfa_on in users_to_create:
        cur = conn.execute(
            """
            INSERT INTO users (username, full_name, role, password_hash, totp_secret, mfa_enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (uname, full_name, role, hash_password(pwd), totp_sec, mfa_on, ts),
        )
        user_ids[uname] = int(cur.lastrowid)

    # Encrypt customer PII fields with AES-256-GCM + per-record AAD
    profiles = [
        (
            user_ids["ali_customer"],
            "35202-4819203-7",
            "PK36SCBL0000001123456702",
            "125000",
            "+92-300-5550192",
            "House 14, Street 7, G-11/3, Islamabad",
            "On-time: 12/12 previous micro-installments",
        ),
        (
            user_ids["fatima_customer"],
            "61101-7391042-4",
            "PK82MEZN0002140104829110",
            "210000",
            "+92-321-5550844",
            "Flat 4B, Sector F-10/2, Islamabad",
            "On-time: 8/8 previous micro-installments",
        ),
    ]

    for uid, cnic, iban, income, phone, address, repay in profiles:
        conn.execute(
            """
            INSERT INTO customer_profiles (
                user_id, cnic_enc, cnic_blind_idx, iban_enc, income_enc,
                phone_enc, address_enc, repayment_history_enc, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uid,
                crypto.encrypt_field(cnic, f"customer:{uid}:cnic"),
                crypto.blind_index(cnic, "cnic"),
                crypto.encrypt_field(iban, f"customer:{uid}:iban"),
                crypto.encrypt_field(income, f"customer:{uid}:income"),
                crypto.encrypt_field(phone, f"customer:{uid}:phone"),
                crypto.encrypt_field(address, f"customer:{uid}:address"),
                crypto.encrypt_field(repay, f"customer:{uid}:repayment"),
                ts,
            ),
        )

    # Seed two initial loans (one APPROVED, one PENDING above PKR 200k for step-up MFA demo)
    seed_loans = [
        (user_ids["ali_customer"], 120_000, 12, "Small retail inventory restock", "APPROVED", user_ids["sara_officer"], "Verified income & clean repayment history."),
        (user_ids["fatima_customer"], 250_000, 18, "Solar inverter & workshop equipment", "PENDING", None, None),
    ]

    for cid, amt, term, purpose, status, dec_by, notes in seed_loans:
        cur = conn.execute(
            """
            INSERT INTO loans (
                customer_id, amount_pkr, term_months, purpose, status,
                decided_by, decision_notes, created_at, decided_at, integrity_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (cid, amt, term, purpose, status, dec_by, notes, ts, ts if dec_by else None, "PENDING_HASH"),
        )
        lid = int(cur.lastrowid)
        ihash = compute_loan_integrity_hash(lid, cid, amt, purpose, status, dec_by)
        conn.execute("UPDATE loans SET integrity_hash = ? WHERE id = ?", (ihash, lid))
        conn.commit()

        append_audit_log(
            conn,
            actor_id=cid,
            actor_username="ali_customer" if cid == user_ids["ali_customer"] else "fatima_customer",
            actor_role="customer",
            action="LOAN_CREATED",
            target_type="loan",
            target_id=str(lid),
            details={"amount_pkr": amt, "purpose": purpose, "loan_integrity_hash": ihash},
            ip_address="192.168.10.20",
        )
        if status == "APPROVED" and dec_by:
            append_audit_log(
                conn,
                actor_id=dec_by,
                actor_username="sara_officer",
                actor_role="loan_officer",
                action="LOAN_APPROVED",
                target_type="loan",
                target_id=str(lid),
                details={"amount_pkr": amt, "notes": notes, "loan_integrity_hash": ihash},
                ip_address="192.168.10.20",
            )
