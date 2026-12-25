"""
Simulation 2 — Direct SQLite Database Tampering (Insider Integrity Attack).

1. Logs in as Compliance Auditor `bilal_auditor` and verifies ledger is initially 100% clean.
2. Directly modifies Loan #1's `amount_pkr` inside `data/securevault.db` (bypassing FastAPI).
3. Auditor runs `/api/auditor/verify-ledger` -> immediately detects tampering and pinpoints Loan #1.
4. Restores original value cleanly so the demo database remains intact.
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.config import DB_PATH  # noqa: E402
from simulations._helpers import login_as, make_client  # noqa: E402


def run() -> bool:
    print("\n--- [SIM 2] Direct SQLite Database Tampering (Hash Chain + Ed25519) ---")
    auditor = make_client()
    conn = sqlite3.connect(str(DB_PATH))
    orig_amount = None
    try:
        csrf = login_as(auditor, "bilal_auditor", "Auditor#2026!")

        r_before = auditor.post("/api/auditor/verify-ledger", headers={"X-CSRF-Token": csrf})
        assert r_before.status_code == 200 and r_before.json()["verified"], "Ledger should be clean before attack"
        print(f"  Before attack: VERIFIED ({r_before.json()['checked_audit_entries']} audit entries, {r_before.json()['checked_loans']} loans)")

        # Insider directly alters Loan #1 amount in SQLite from 120,000 -> 999,999
        orig_amount = conn.execute("SELECT amount_pkr FROM loans WHERE id = 1").fetchone()[0]
        conn.execute("UPDATE loans SET amount_pkr = 999999 WHERE id = 1")
        conn.commit()
        print(f"  Insider modified SQLite directly: Loan #1 amount_pkr {orig_amount} -> 999999")

        r_after = auditor.post("/api/auditor/verify-ledger", headers={"X-CSRF-Token": csrf})
        data = r_after.json()
        print(f"  After attack: verified={data['verified']}, tampered_loans={len(data['tampered_loans'])}")
        assert not data["verified"], "Expected integrity verification to FAIL!"
        assert any(t["loan_id"] == 1 for t in data["tampered_loans"]), "Expected Loan #1 to be pinpointed!"
        print("  [PASS] Cryptographic verifier pinpointed tampered Loan #1 and raised CRITICAL alert.")
        return True
    finally:
        if orig_amount is not None:
            conn.execute("UPDATE loans SET amount_pkr = ? WHERE id = 1", (orig_amount,))
            conn.commit()
        conn.close()
        auditor.close()


if __name__ == "__main__":
    run()
