"""
SecureVault Micro-Finance — Controlled, Zero-Credential-Harvesting Phishing Awareness Server.

Aligned with Lab 2 (GoPhish) and strict institutional ethics:
- Runs ONLY on localhost (127.0.0.1:8085) for consenting teammates.
- NEVER stores, prints, or logs any submitted password/username text.
- Records ONLY `{participant_id, clicked_at, submitted_boolean}` to
  `data/phishing_metrics.json` and immediately displays an educational debrief.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
METRICS_PATH = BASE_DIR / "data" / "phishing_metrics.json"

LANDING_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>SecureVault Staff Verification</title>
<style>
  body{font-family:Segoe UI,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
  .box{background:#1e293b;padding:28px;border-radius:10px;width:360px;border:1px solid #334155}
  input{width:100%;padding:9px;margin:8px 0 14px;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#fff;box-sizing:border-box}
  button{width:100%;padding:10px;background:#2563eb;color:#fff;border:0;border-radius:6px;font-weight:600;cursor:pointer}
</style></head>
<body>
  <div class="box">
    <h2 style="margin-top:0">SecureVault Certificate Verification</h2>
    <p style="font-size:13px;color:#94a3b8">Re-enter your staff credentials to prevent 5:00 PM shift lockout.</p>
    <form method="POST" action="/verify-cert?uid={uid}">
      <label>Staff Username</label><input name="u" required />
      <label>Password</label><input type="password" name="p" required />
      <button type="submit">Verify Now</button>
    </form>
  </div>
</body></html>"""

DEBRIEF_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Security Awareness Debrief</title>
<style>
  body{font-family:Segoe UI,sans-serif;background:#0b1120;color:#f1f5f9;padding:40px}
  .box{max-width:640px;margin:0 auto;background:#111827;border:2px solid #f59e0b;border-radius:10px;padding:26px}
  li{margin-bottom:8px}
</style></head>
<body>
  <div class="box">
    <h2 style="color:#fbbf24;margin-top:0">Controlled Phishing-Awareness Exercise — Debrief</h2>
    <p><strong>No credentials were stored or logged.</strong> Any text you entered was immediately discarded in memory.</p>
    <h3>5 Red Flags to Spot Next Time:</h3>
    <ul>
      <li><strong>Lookalike Sender Domain:</strong> <code>securevault-portal-verify.local</code> is NOT SecureVault's official domain.</li>
      <li><strong>Plaintext HTTP Link:</strong> The link used <code>http://</code> instead of HTTPS/TLS 1.3.</li>
      <li><strong>Artificial Urgency:</strong> "5:00 PM shift suspension" is a classic social-engineering pressure tactic.</li>
      <li><strong>Generic Greeting:</strong> Addressed to "Dear Staff Member" rather than your name.</li>
      <li><strong>Policy Violation:</strong> IT Operations never asks staff to re-enter passwords to renew a server TLS certificate.</li>
    </ul>
    <p style="color:#34d399"><strong>Defense-in-Depth Reminder:</strong> Even if a password is entered on a fake page, SecureVault's mandatory TOTP MFA and future FIDO2 hardware keys block unauthorized takeover.</p>
  </div>
</body></html>"""


def _record_event(uid: str, event_type: str) -> None:
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads(METRICS_PATH.read_text(encoding="utf-8")) if METRICS_PATH.exists() else []
    data.append({
        "participant_id": uid,
        "event": event_type,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "credentials_stored": False,
    })
    METRICS_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")


class AwarenessHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        uid = parse_qs(parsed.query).get("uid", ["anonymous_teammate"])[0]
        _record_event(uid, "LINK_CLICKED")
        html = LANDING_HTML.format(uid=uid).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(html)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        uid = parse_qs(parsed.query).get("uid", ["anonymous_teammate"])[0]
        # Read and immediately discard POST body — ZERO credential logging!
        length = int(self.headers.get("Content-Length", "0"))
        if length > 0:
            _ = self.rfile.read(length)
        _record_event(uid, "FORM_SUBMITTED_ZERO_CREDS_STORED")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(DEBRIEF_HTML.encode("utf-8"))


if __name__ == "__main__":
    print("[PHISHING-EXERCISE] Local zero-credential awareness server listening on http://127.0.0.1:8085/verify-cert?uid=teammate_01")
    HTTPServer(("127.0.0.1", 8085), AwarenessHandler).serve_forever()
