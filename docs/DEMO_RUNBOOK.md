# SecureVault Micro-Finance — Live Demonstration Runbook

**Course:** CSC232 – Information Security (4th Semester), COMSATS University Islamabad  
**Deliverable:** Step-by-Step Live Demonstration Script Covering All Required Operations & Graceful Failure/Attack Handling  
**Estimated Demo Time:** 8–10 Minutes

---

## 1. Pre-Demo Checklist (3-Machine or Local Test Setup)

1. Generate Internal Root CA & ECDSA P-256 TLS certificate: `python network_defence/generate_certs.py`
2. Start SecureVault HTTPS Server (TLS 1.3 on port `8443`/`443`): `python -m app.main`
3. Start the ARP Spoofing & Anomaly IDS Monitor in a second terminal: `python network_defence/arp_ids_monitor.py`
4. Open browser tabs (or 3 profiles) ready for:
   - **Customer** (`ali_customer`)
   - **Loan Officer** (`sara_officer`)
   - **Compliance Auditor** (`bilal_auditor`)
   - **IT Operations** (`admin_itops`)

---

## 2. Part A — Normal Operations End-to-End (3–4 Minutes)

| Step | Actor | Action to Demonstrate | Security Mechanism Shown Live |
| :---: | :--- | :--- | :--- |
| **1** | **Customer** | Log in with password → submit a new loan application (CNIC, monthly income, IBAN, amount PKR 150,000, upload valid `.pdf` salary slip). | **Argon2id** verification, **TLS 1.3** padlock, **CSRF token**, **AES-256-GCM** field encryption + **HMAC-SHA256** CNIC blind index, safe document upload. |
| **2** | **DB Inspection** | Run quick SQLite query on `customers` table. | Proves CNIC, income, and IBAN are stored as **unreadable ciphertext + nonce**, never plaintext. |
| **3** | **Loan Officer** | Log in with Password + **TOTP MFA** (once per shift) → open customer record (decrypted on-the-fly) → approve the PKR 150,000 loan (no extra MFA prompt = usability). Then approve a PKR 250,000 loan → triggers **Step-Up TOTP**. | **Security vs. Usability** balance (shift session vs. high-value step-up), automatic `VIEW_CUSTOMER_PII` & `LOAN_APPROVED` audit logging. |
| **4** | **Compliance Auditor** | Log in → view Audit Ledger → note CNIC/IBAN are **masked** (`*****-*******-7`). Click **"Verify Ledger Integrity"** → green `VERIFIED (100% Hash Chain + Ed25519 Signatures Valid)`. Then demonstrate **Break-Glass Unmask** (enter regulatory case reason + TOTP) → unmasks 1 record and logs `BREAK_GLASS_UNMASK`. | **Confidentiality vs. Auditability** balance, **SHA-256** hash chaining, **Ed25519** digital signatures (plus optional `openssl` CLI verification). |
| **5** | **IT Operations** | Open IT Ops Dashboard → show live Security Alerts panel, Active Sessions (with revoke button), and Firewall/Hardening status. Show that IT Ops **cannot** view customer PII or approve loans. | **Separation of Duties (SoD)** and operational visibility. |

---

## 3. Part B — Live Attack & Adverse-Condition Simulations (4–5 Minutes)

Run the master script (`python simulations/run_all_simulations.py`) or trigger each simulation individually while keeping the Loan Officer tab active to prove **zero downtime for legitimate users**:

| Sim # | Adverse Condition Simulated | Command / Trigger | Expected System Reaction (Detection + Mitigation + Availability) |
| :---: | :--- | :--- | :--- |
| **1** | **Modified Session Cookie** (Integrity & Session Attack) | `python simulations/sim_cookie_tamper.py` (flips 1 byte in cookie) | Server immediately returns `401 Unauthorized`, logs `COOKIE_TAMPER_DETECTED`, IT Ops alert fires. Legitimate Loan Officer continues working uninterrupted. |
| **2** | **Direct SQLite Tampering** (Insider Attack bypassing app) | `python simulations/sim_db_tamper.py` (alters approved loan amount directly in `securevault.db`) | Auditor clicks **"Verify Ledger Integrity"** → red `TAMPERING DETECTED` banner pinpointing the exact modified row ID (hash-chain & Ed25519 mismatch). App stays online and preserves read-only evidence. *(Script restores backup cleanly afterward.)* |
| **3** | **Cracked Password & Brute-Force Stuffing** (Auth Attack) | `python simulations/sim_bruteforce.py` (valid password without TOTP + 6 rapid invalid logins) | Valid password without TOTP is blocked at MFA challenge. Rapid failures trigger `429 Too Many Requests` (15-min IP/user cooldown) + IT Ops `WARN/CRITICAL` alert. Other legitimate users log in normally. |
| **4** | **IDOR, Role-Param & `X-Original-URL` Bypass** (Burp Suite Lab 9–10 Attacks) | `python simulations/sim_idor_rbac_bypass.py` | Customer A requesting Customer B's loan → `403 Forbidden`. Forged `role=admin` parameter → ignored. Forged `X-Original-URL: /admin` header → rejected & logged `HEADER_BYPASS_ATTEMPT`. |
| **5** | **Malicious `.phtml` Webshell Upload** (Lab 11 Attack) | `python simulations/sim_malicious_upload.py` | Uploads fake `reverseshell.phtml` (and `.pdf` with PHP magic bytes) → rejected with `400 Bad Request`, logged `MALICIOUS_UPLOAD_BLOCKED`, file never saved. |
| **6** | **ARP Spoofing & Packet Sniffing** (Labs 12 & 14 Network Attacks) | `python simulations/sim_arp_spoof.py` + optional **Wireshark** (`tcp.port == 8443`) & **Nmap** (`nmap -sV 127.0.0.1`) | ARP IDS detects simulated IP→MAC flip and pushes `CRITICAL: ARP_SPOOF_DETECTED` to IT Ops dashboard. Wireshark confirms all payloads are encrypted TLS 1.3; Nmap confirms default-deny firewall exposes only HTTPS. |

---

## 4. Part C — Controlled Phishing Exercise Walkthrough (1 Minute)

- Briefly display the signed `CONSENT_FORM.md`, the local phishing email pretext (`phishing_template.html`), and the zero-credential-harvesting educational debrief page from `phishing_exercise/awareness_server.py`, plus the summarized countermeasures.
