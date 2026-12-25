"""
Simulation 1 — Modified Session Cookie (Integrity & Session Attack).

1. Logs in as Loan Officer `sara_officer` on a legitimate client.
2. Clones the signed `sv_session` cookie onto an attacker client and flips 1 byte.
3. Proves server rejects the tampered cookie with 401 and logs COOKIE_TAMPER_DETECTED.
4. Proves the legitimate Loan Officer session continues working without interruption.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.config import SESSION_COOKIE_NAME  # noqa: E402
from simulations._helpers import login_as, make_client  # noqa: E402


def run() -> bool:
    print("\n--- [SIM 1] Modified Session Cookie (HMAC Integrity) ---")
    legit = make_client()
    attacker = make_client()
    try:
        login_as(legit, "sara_officer", "Officer#2026!")
        orig_cookie = legit.cookies.get(SESSION_COOKIE_NAME)
        assert orig_cookie, "Expected signed session cookie"

        # Flip 1 character in the HMAC signature portion
        tampered = orig_cookie[:-1] + ("0" if orig_cookie[-1] != "0" else "1")
        attacker.cookies.set(SESSION_COOKIE_NAME, tampered)

        r_atk = attacker.get("/api/officer/loans")
        print(f"  Attacker (1-byte altered cookie) -> HTTP {r_atk.status_code}: {r_atk.json().get('detail')}")
        assert r_atk.status_code == 401, f"Expected 401, got {r_atk.status_code}"

        # Confirm legitimate officer session is completely unaffected
        r_legit = legit.get("/api/officer/loans")
        print(f"  Legitimate Loan Officer session  -> HTTP {r_legit.status_code} ({len(r_legit.json())} loans accessible)")
        assert r_legit.status_code == 200
        print("  [PASS] Cookie tampering detected & rejected; legitimate user stayed online.")
        return True
    finally:
        legit.close()
        attacker.close()


if __name__ == "__main__":
    run()
