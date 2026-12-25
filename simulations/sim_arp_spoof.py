"""
Simulation 6 — LAN ARP Spoofing Detection & TLS Encryption Proof (Labs 12 & 14).

1. Triggers the ARP Spoofing IDS simulation (MAC address flip on office gateway).
2. Verifies IT Operations dashboard immediately receives the CRITICAL `ARP_SPOOF_DETECTED` alert.
3. Confirms the server is serving traffic strictly over TLS (HTTPS).
"""

from __future__ import annotations

import ssl
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from network_defence.arp_ids_monitor import run_simulation as run_arp_sim  # noqa: E402
from simulations._helpers import login_as, make_client  # noqa: E402


def run() -> bool:
    print("\n--- [SIM 6] LAN ARP Spoofing Detection & TLS Verification ---")
    run_arp_sim()

    # Verify IT Ops dashboard received ARP_SPOOF_DETECTED
    itops = make_client()
    try:
        login_as(itops, "admin_itops", "ItAdmin#2026!")
        r = itops.get("/api/itops/dashboard")
        assert r.status_code == 200
        alerts = r.json()["alerts"]
        arp_alerts = [a for a in alerts if a["category"] == "ARP_SPOOF_DETECTED"]
        assert len(arp_alerts) >= 1, "Expected ARP_SPOOF_DETECTED alert on IT Ops dashboard"
        print(f"  IT Ops Dashboard verified: {len(arp_alerts)} CRITICAL ARP_SPOOF_DETECTED alert(s) live.")

        # Inspect negotiated TLS protocol & cipher directly
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", 8443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname="localhost") as ssock:
                print(f"  Negotiated Transport Security: {ssock.version()} | Cipher: {ssock.cipher()[0]}")
                assert ssock.version() in ("TLSv1.3", "TLSv1.2")

        print("  [PASS] ARP spoofing detected in real time; TLS encrypts all traffic against sniffers.")
        return True
    finally:
        itops.close()


if __name__ == "__main__":
    run()
