"""
SecureVault Micro-Finance — Lightweight ARP Spoofing & LAN Anomaly IDS Monitor.

Monitors the host's ARP table (`arp -a`) every 5 seconds for:
1. IP-to-MAC address flips (e.g., gateway or server IP suddenly mapping to a new MAC).
2. Duplicate MAC addresses claiming multiple unicast IP addresses (classic ARP MITM).

Zero-tolerance threshold policy:
- Any confirmed ARP MAC flip triggers an immediate CRITICAL `ARP_SPOOF_DETECTED`
  alert sent to SecureVault's IT Operations API (`/api/itops/ids-alert`).

Usage:
    python network_defence/arp_ids_monitor.py                # Continuous live monitor
    python network_defence/arp_ids_monitor.py --simulate     # Controlled local spoof test
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from typing import Dict

import httpx

SERVER_URL = "https://127.0.0.1:8443/api/itops/ids-alert"
IDS_TOKEN = "sv-local-ids-monitor-token-2026"

# Matches Windows & Linux `arp -a` lines
ARP_LINE_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})"
)


def parse_arp_table() -> Dict[str, str]:
    """Read current OS ARP cache and return {ip: normalized_mac}."""
    proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, check=False)
    mapping: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        m = ARP_LINE_RE.search(line)
        if not m:
            continue
        ip, mac = m.group(1), m.group(2).lower().replace("-", ":")
        # Ignore broadcast / multicast entries
        if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("01:00:5e") or ip.startswith("224.") or ip.endswith(".255"):
            continue
        mapping[ip] = mac
    return mapping


def send_alert(category: str, message: str, source_ip: str, details: dict) -> bool:
    """Push a CRITICAL network alert to SecureVault's IT Ops dashboard over HTTPS."""
    try:
        with httpx.Client(verify=False, timeout=5.0, trust_env=False) as client:
            resp = client.post(
                SERVER_URL,
                headers={"X-IDS-Token": IDS_TOKEN},
                json={
                    "severity": "CRITICAL",
                    "category": category,
                    "message": message,
                    "source_ip": source_ip,
                    "details": details,
                },
            )
            return resp.status_code == 200
    except Exception as exc:
        print(f"[ARP-IDS] Could not reach IT Ops API: {exc}")
        return False


def detect_anomalies(baseline: Dict[str, str], current: Dict[str, str]) -> list[dict]:
    """Compare current ARP snapshot against baseline and detect MAC flips or spoofing."""
    anomalies = []
    for ip, new_mac in current.items():
        old_mac = baseline.get(ip)
        if old_mac and old_mac != new_mac:
            anomalies.append({
                "type": "MAC_FLIP",
                "ip": ip,
                "old_mac": old_mac,
                "new_mac": new_mac,
            })

    # Detect single MAC claiming multiple distinct unicast IPs (ARP cache poisoning)
    mac_to_ips: Dict[str, list[str]] = {}
    for ip, mac in current.items():
        mac_to_ips.setdefault(mac, []).append(ip)
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            anomalies.append({
                "type": "DUPLICATE_MAC_CLAIM",
                "mac": mac,
                "ips": ips,
            })
    return anomalies


def run_simulation() -> None:
    """Controlled local simulation of an ARP MAC-flip attack against the gateway."""
    print("[ARP-IDS] Running controlled ARP-spoofing detection simulation...")
    baseline = {
        "192.168.10.1": "aa:bb:cc:11:22:01",   # Office Gateway
        "192.168.10.10": "aa:bb:cc:11:22:10",  # SecureVault Server
        "192.168.10.20": "aa:bb:cc:11:22:20",  # Loan Officer Workstation
    }
    spoofed_snapshot = dict(baseline)
    # Attacker at 192.168.10.99 poisons gateway IP with attacker MAC
    spoofed_snapshot["192.168.10.1"] = "de:ad:be:ef:99:99"
    spoofed_snapshot["192.168.10.99"] = "de:ad:be:ef:99:99"

    anomalies = detect_anomalies(baseline, spoofed_snapshot)
    for a in anomalies:
        msg = (
            f"ARP Spoofing detected ({a['type']}): Gateway 192.168.10.1 MAC flipped "
            f"from {a.get('old_mac')} to {a.get('new_mac')}!"
            if a["type"] == "MAC_FLIP"
            else f"ARP Spoofing detected: MAC {a['mac']} is claiming multiple IPs {a['ips']}!"
        )
        ok = send_alert("ARP_SPOOF_DETECTED", msg, "192.168.10.99", a)
        print(f"[ARP-IDS] ALERT -> {msg} (IT Ops API notified: {ok})")


def main() -> None:
    if "--simulate" in sys.argv:
        run_simulation()
        return

    print("[ARP-IDS] Starting live ARP spoofing monitor (interval=5s, Ctrl+C to stop)...")
    baseline = parse_arp_table()
    print(f"[ARP-IDS] Learned {len(baseline)} baseline LAN ARP entries.")
    try:
        while True:
            time.sleep(5)
            current = parse_arp_table()
            anomalies = detect_anomalies(baseline, current)
            for a in anomalies:
                msg = f"ARP anomaly detected on LAN: {a}"
                print(f"[ARP-IDS] CRITICAL: {msg}")
                send_alert("ARP_SPOOF_DETECTED", msg, a.get("ip", "127.0.0.1"), a)
            # Add newly seen benign hosts to baseline
            for ip, mac in current.items():
                baseline.setdefault(ip, mac)
    except KeyboardInterrupt:
        print("\n[ARP-IDS] Monitor stopped.")


if __name__ == "__main__":
    main()
