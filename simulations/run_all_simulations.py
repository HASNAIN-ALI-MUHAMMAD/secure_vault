"""
SecureVault Micro-Finance — Master Simulation & Crypto Benchmark Runner.

Executes:
1. Cryptographic performance benchmarks on this exact hardware (Argon2id, AES-256-GCM, Ed25519).
2. All 6 live adverse-condition & attack simulations against the running HTTPS server.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.security.auth import hash_password, verify_password  # noqa: E402
from app.security.crypto import crypto  # noqa: E402
from simulations import (  # noqa: E402
    sim_arp_spoof,
    sim_bruteforce,
    sim_cookie_tamper,
    sim_db_tamper,
    sim_idor_rbac_bypass,
    sim_malicious_upload,
)


def run_crypto_benchmarks() -> None:
    print("=== Cryptographic Performance Benchmarks (Local Hardware) ===")
    t0 = time.perf_counter()
    h = hash_password("Benchmark#2026!")
    t1 = time.perf_counter()
    assert verify_password(h, "Benchmark#2026!")
    t2 = time.perf_counter()

    t3 = time.perf_counter()
    for _ in range(100):
        ct = crypto.encrypt_field("35202-4819203-7", "customer:1:cnic")
        pt = crypto.decrypt_field(ct, "customer:1:cnic")
        assert pt == "35202-4819203-7"
    t4 = time.perf_counter()

    t5 = time.perf_counter()
    for _ in range(100):
        sig = crypto.sign_ed25519("sample_sha256_digest_0123456789abcdef")
        assert crypto.verify_ed25519("sample_sha256_digest_0123456789abcdef", sig)
    t6 = time.perf_counter()

    print(f"  Argon2id (64 MiB, t=3, p=1): hash={(t1 - t0)*1000:.1f} ms | verify={(t2 - t1)*1000:.1f} ms")
    print(f"  AES-256-GCM (enc+dec avg):   {((t4 - t3)/100)*1000:.3f} ms per field")
    print(f"  Ed25519 (sign+verify avg):   {((t6 - t5)/100)*1000:.3f} ms per audit entry")


def main() -> None:
    run_crypto_benchmarks()
    sims = [
        sim_cookie_tamper,
        sim_db_tamper,
        sim_bruteforce,
        sim_idor_rbac_bypass,
        sim_malicious_upload,
        sim_arp_spoof,
    ]
    passed = 0
    for s in sims:
        if s.run():
            passed += 1
    print(f"\n=== SUMMARY: {passed}/{len(sims)} LIVE SECURITY SIMULATIONS PASSED ===")
    if passed != len(sims):
        sys.exit(1)


if __name__ == "__main__":
    main()
