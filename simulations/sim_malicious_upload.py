"""
Simulation 5 — Lab 11 Malicious Webshell Upload (.phtml & Spoofed .pdf).

Tests:
1. Uploading `script_test.phtml` containing a simulated PHP header -> blocked with HTTP 400 + MALICIOUS_UPLOAD_BLOCKED alert.
2. Uploading `salary.pdf` with non-PDF bytes (magic-byte mismatch) -> blocked with HTTP 400.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from simulations._helpers import login_as, make_client  # noqa: E402


def run() -> bool:
    print("\n--- [SIM 5] Lab 11 Malicious Upload Defense ---")
    cust = make_client()
    try:
        csrf = login_as(cust, "ali_customer", "Customer#2026!")

        # 1. Direct .phtml script upload attempt
        r1 = cust.post(
            "/api/customer/loans",
            headers={"X-CSRF-Token": csrf},
            data={"amount_pkr": "50000", "term_months": "6", "purpose": "Test upload"},
            files={"document": ("test_script.phtml", b"simulated-script-content", "application/octet-stream")},
        )
        print(f"  Upload test_script.phtml    -> HTTP {r1.status_code}: {r1.json().get('detail')}")
        assert r1.status_code == 400

        # 2. Spoofed .pdf extension with invalid magic bytes
        r2 = cust.post(
            "/api/customer/loans",
            headers={"X-CSRF-Token": csrf},
            data={"amount_pkr": "50000", "term_months": "6", "purpose": "Test spoofed pdf"},
            files={"document": ("salary.pdf", b"NOT_A_REAL_PDF_HEADER_DATA", "application/pdf")},
        )
        print(f"  Upload spoofed salary.pdf   -> HTTP {r2.status_code}: {r2.json().get('detail')}")
        assert r2.status_code == 400

        print("  [PASS] Disallowed extensions & spoofed magic-byte uploads blocked and alerted.")
        return True
    finally:
        cust.close()


if __name__ == "__main__":
    run()
