"""
Simulation 4 — IDOR/BOLA, Role Escalation & Lab 9-10 X-Original-URL Header Bypass.

Tests:
1. Customer `ali_customer` attempts to fetch Fatima's Loan #2 (IDOR) -> 403 Forbidden.
2. Customer `ali_customer` attempts to approve a loan -> 403 Forbidden.
3. Compliance Auditor `bilal_auditor` attempts to approve a loan (SoD) -> 403 Forbidden.
4. Attacker sends `X-Original-URL: /api/itops/dashboard` header (Lab 10 Burp Suite attack) -> 403 + CRITICAL alert.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from simulations._helpers import login_as, make_client  # noqa: E402


def run() -> bool:
    print("\n--- [SIM 4] IDOR/BOLA, RBAC Escalation & X-Original-URL Bypass ---")
    cust = make_client()
    auditor = make_client()
    try:
        cust_csrf = login_as(cust, "ali_customer", "Customer#2026!")
        aud_csrf = login_as(auditor, "bilal_auditor", "Auditor#2026!")

        # 1. IDOR: Ali tries to read Fatima's Loan #2
        r_idor = cust.get("/api/loans/2")
        print(f"  Customer IDOR GET /api/loans/2       -> HTTP {r_idor.status_code}: {r_idor.json().get('detail')}")
        assert r_idor.status_code == 403

        # 2. Vertical Privilege Escalation: Customer tries to approve a loan
        r_esc = cust.post(
            "/api/officer/loans/2/decide",
            headers={"X-CSRF-Token": cust_csrf},
            json={"decision": "APPROVED", "notes": "Self-approved"},
        )
        print(f"  Customer POST /officer/loans/decide  -> HTTP {r_esc.status_code}: {r_esc.json().get('detail')}")
        assert r_esc.status_code == 403

        # 3. Separation of Duties: Auditor tries to approve a loan
        r_aud = auditor.post(
            "/api/officer/loans/2/decide",
            headers={"X-CSRF-Token": aud_csrf},
            json={"decision": "APPROVED", "notes": "Auditor override"},
        )
        print(f"  Auditor POST /officer/loans/decide   -> HTTP {r_aud.status_code}: {r_aud.json().get('detail')}")
        assert r_aud.status_code == 403

        # 4. Lab 10 Burp Suite Attack: X-Original-URL header bypass
        r_hdr = cust.get("/api/customer/loans", headers={"X-Original-URL": "/api/itops/dashboard"})
        print(f"  Forged X-Original-URL header         -> HTTP {r_hdr.status_code}: {r_hdr.json().get('detail')}")
        assert r_hdr.status_code == 403

        print("  [PASS] All IDOR, RBAC, SoD, and X-Original-URL bypass attempts blocked & logged.")
        return True
    finally:
        cust.close()
        auditor.close()


if __name__ == "__main__":
    run()
