# SecureVault Micro-Finance — Loan Approval & Security Monitoring System

**Course:** CSC232 – Information Security (4th Semester), COMSATS University Islamabad  
**Stack:** Python 3.12 (FastAPI + SQLite WAL) · SolidJS + Vite (TypeScript) · TLS 1.3 (ECDSA P-256)

SecureVault Micro-Finance is an end-to-end hardened loan approval and security monitoring web application designed for a 3-machine office network serving four stakeholder groups: **Customers**, **Loan Officers**, **Compliance Auditors**, and **IT Operations**.

---

## Key Security Architecture

- **Authentication & Sessions:** Argon2id password hashing (`64 MiB, t=3, p=1`), mandatory RFC 6238 TOTP MFA for staff (8-hour shift sessions + step-up MFA for approvals > PKR 200,000), HMAC-SHA256 signed `HttpOnly; Secure; SameSite=Strict` cookies, synchronizer CSRF tokens, and progressive per-`(user, IP)` rate limiting.
- **Data Protection:** Field-level **AES-256-GCM** envelope encryption (external KEK wrapping DEK, unique 96-bit nonces, `AAD = customer:<id>:<field>`), **HMAC-SHA256** blind indexing for CNIC lookup, and **TLS 1.3** transport encryption via an internal ECDSA P-256 Root CA.
- **Integrity & Auditability:** Append-only **SHA-256 hash-chained** + **Ed25519-signed** audit ledger with real-time SQLite loan fingerprint cross-checking, masked Auditor PII views, and logged Break-Glass unmasking.
- **Access Control & Hardening:** Hybrid **RBAC + ABAC** with Separation of Duties (SoD), `X-Original-URL`/`X-Rewrite-URL` header blocking, magic-byte validated document uploads outside the webroot, Windows/Linux default-deny firewall scripts, and a lightweight ARP-spoofing IDS monitor.

---

## Team Setup Guide (Windows PowerShell)

> **Security Note:** Cryptographic keys (`data/secrets/`), TLS private keys (`data/certs/`), and local databases (`data/securevault.db`) are intentionally excluded from Git via `.gitignore`. They are generated automatically on first run.

### 1. Prerequisites
Install **Python 3.12+** and **Node.js 20+ (LTS)**:
```powershell
winget install --id Python.Python.3.12 -e --accept-package-agreements --accept-source-agreements
winget install --id OpenJS.NodeJS.LTS -e --accept-package-agreements --accept-source-agreements
```
*(Close and reopen your terminal after installing so `python` and `node` are available in `PATH`.)*

### 2. Clone the Repository & Create Python Virtual Environment
```powershell
git clone <YOUR_GITHUB_REPO_URL>
cd lab_final

python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```

### 3. Build the SolidJS Frontend
```powershell
npm.cmd --prefix frontend install
npm.cmd --prefix frontend run build
```

### 4. Generate Local TLS Certificates & Start the HTTPS Server
```powershell
.\.venv\Scripts\python.exe network_defence\generate_certs.py
.\.venv\Scripts\python.exe -m app.main
```
Open **`https://127.0.0.1:8443`** in your browser and accept the local Internal CA certificate warning (or import `data/certs/securevault_root_ca.pem` into Trusted Root CAs).

---

## Seeded Demo Accounts

| Role | Username | Password | MFA Required |
| :--- | :--- | :--- | :---: |
| **Customer** | `ali_customer` | `Customer#2026!` | No (or register a new account) |
| **Customer** | `fatima_customer` | `Customer#2026!` | No |
| **Loan Officer** | `sara_officer` | `Officer#2026!` | Yes (TOTP) |
| **Compliance Auditor** | `bilal_auditor` | `Auditor#2026!` | Yes (TOTP) |
| **IT Operations** | `admin_itops` | `ItAdmin#2026!` | Yes (TOTP) |

*(A collapsible **Lab Demo Accounts & Authenticator Helper** is included below the login card for quick evaluation and QR scanning with Google Authenticator / Authy.)*

---

## Running Attack Simulations & Exercises

With the HTTPS server running in one terminal, open a second PowerShell terminal in the project root:

1. **Run All 6 Live Attack Simulations & Crypto Benchmarks:**
   ```powershell
   .\.venv\Scripts\python.exe simulations\run_all_simulations.py
   ```
   Or run individually: `sim_cookie_tamper.py`, `sim_db_tamper.py`, `sim_bruteforce.py`, `sim_idor_rbac_bypass.py`, `sim_malicious_upload.py`, `sim_arp_spoof.py`.

2. **Run the Live ARP Spoofing IDS Monitor:**
   ```powershell
   .\.venv\Scripts\python.exe network_defence\arp_ids_monitor.py
   ```

3. **Run the Controlled Local Phishing Awareness Server (Consented Teammates Only):**
   ```powershell
   .\.venv\Scripts\python.exe phishing_exercise\awareness_server.py
   ```
   *(Zero credentials stored — records only anonymized click/submit flags to `data/phishing_metrics.json`.)*

---

## Project Deliverables & Documentation (`docs/`)

- `docs/PROJECT_ARCHITECTURE_AND_PLAN.md` — Master blueprint & Labs 01–14 alignment
- `docs/DESIGN_NOTE.md` — Formal 2–4 page Security Design Note
- `docs/THREAT_MITIGATION_TABLE.md` — Top 3 Threats, Mitigations & Deferred Risks
- `docs/PHISHING_EXERCISE_REPORT.md` — Consented Phishing Exercise Report & Countermeasures
- `docs/DEMO_RUNBOOK.md` — Step-by-step Live Demonstration Script
- `docs/PRESENTATION_OUTLINE.md` — 9-Slide Presentation Outline
- `docs/VIVA_QA_GUIDE.md` — Complete Technical Q&A & Viva Preparation Guide
