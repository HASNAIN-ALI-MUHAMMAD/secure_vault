"""
Simulation 3 — Cracked Password Without TOTP & Brute-Force Rate Limiting.

1. Attacker uses the REAL cracked password for `sara_officer` without TOTP -> blocked at MFA stage.
2. Attacker fires 6 rapid failed logins against `fatima_customer` -> 6th attempt returns 429 Too Many Requests.
3. Legitimate user `ali_customer` logs in normally -> 200 OK (proves no global lockout / DoS).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from simulations._helpers import login_as, make_client  # noqa: E402


def run() -> bool:
    print("\n--- [SIM 3] Cracked Password (MFA Block) & Brute-Force Rate Limiting ---")
    atk = make_client()
    legit = make_client()
    try:
        # 1. Valid password for Loan Officer without TOTP -> blocked by MFA challenge
        r_mfa = atk.post("/api/auth/login", json={"username": "sara_officer", "password": "Officer#2026!"})
        assert r_mfa.status_code == 200 and r_mfa.json().get("mfa_required") is True
        assert "sv_session" not in r_mfa.cookies
        print("  Cracked staff password without TOTP -> Blocked at MFA stage (no session issued)")

        # 2. Rapid invalid password stuffing against fatima_customer
        got_429 = False
        for i in range(1, 7):
            r = atk.post("/api/auth/login", json={"username": "fatima_customer", "password": f"WrongPass{i}"})
            if r.status_code == 429:
                got_429 = True
                print(f"  Brute-force attempt #{i} -> HTTP 429 Rate Limited: {r.json().get('detail')}")
                break
        assert got_429, "Expected HTTP 429 after 5 failed attempts"

        # 3. Legitimate user ali_customer still logs in seamlessly
        csrf = login_as(legit, "ali_customer", "Customer#2026!")
        assert csrf
        print("  Legitimate customer ali_customer    -> HTTP 200 OK (unaffected by cooldown on fatima_customer)")
        print("  [PASS] MFA blocked cracked password; rate limiter stopped brute-force without global DoS.")
        return True
    finally:
        atk.close()
        legit.close()


if __name__ == "__main__":
    run()
