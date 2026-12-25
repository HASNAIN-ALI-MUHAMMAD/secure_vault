# SecureVault Micro-Finance — Technical Q&A & Viva Preparation Guide

This document compiles all technical questions discussed during the design, implementation, and review of SecureVault Micro-Finance, along with concise, accurate answers for team members preparing for the project demonstration and viva.

---

### Q1. From a Customer's perspective, how and what data is encrypted during sign-in and when creating a loan application?

**During Sign-In (`POST /api/auth/login`):**
- **In Transit:** The entire HTTP POST payload (`username`, `password`, optional `totp_code`) is encrypted over **TLS 1.3** (`TLS_AES_256_GCM_SHA384` with ECDHE Perfect Forward Secrecy and an ECDSA P-256 certificate). Network sniffers (e.g., Wireshark) see only ciphertext.
- **At Rest:** Passwords are **never encrypted** and never stored in plaintext—they are **one-way hashed with Argon2id** (`64 MiB` memory, `time_cost=3`, `parallelism=1`, unique 128-bit random salt per user). During login, FastAPI verifies the submitted password against the stored Argon2id hash in constant time.

**During Customer Registration (`POST /api/auth/register`) & Loan Application (`POST /api/customer/loans`):**
- **In Transit:** All form fields and attached document bytes travel inside the **TLS 1.3** channel.
- **At Rest (Customer PII — `customer_profiles` table):** `cnic`, `iban`, `monthly_income`, `phone`, `address`, and `repayment_history` are each encrypted individually using **AES-256-GCM** envelope encryption (256-bit DEK wrapped by an external KEK in `data/secrets/kek.key`, fresh 96-bit random nonce per field, and **Additional Authenticated Data `AAD = customer:<user_id>:<field>`** preventing row-swapping attacks). `cnic_blind_idx` stores an **HMAC-SHA256** blind index for exact-match CNIC searches without decrypting the table.
- **At Rest (Loan Applications — `loans` & `audit_logs`):** Operational metadata (`amount_pkr`, `term_months`, `purpose`, `status`, timestamps) remains queryable for underwriting and regulatory reporting, while a **SHA-256 `integrity_hash`** is computed over the loan fields and recorded inside an **Ed25519-signed, SHA-256 hash-chained `audit_logs` entry**. Supporting documents are validated by extension and magic bytes, renamed to random UUIDs, and stored outside the webroot (`data/uploads/`).

---

### Q2. How is session management handled?

1. **Issuance:** On successful authentication, the server generates a **256-bit CSPRNG opaque session token** (`secrets.token_urlsafe(32)`) and a **256-bit synchronizer CSRF token**.
2. **Server-Side Storage:** Only `SHA-256(session_token)` is stored in SQLite (`sessions` table)—never the raw token—alongside `user_id`, server-enforced `role`, `csrf_token`, `ip_address`, **8-hour shift expiry**, and **30-minute idle timeout**.
3. **Signed Cookie Flags:** The browser receives `sv_session=<token>.<hmac_sha256_tag>` with `HttpOnly` (blocks XSS/JS access), `Secure` (HTTPS only), and `SameSite=Strict` (blocks cross-site cookie attachment).
4. **Per-Request Checks:** Every request verifies the HMAC-SHA256 tag in constant time (a 1-byte edit triggers `401 Unauthorized` + `CRITICAL: COOKIE_TAMPER_DETECTED`), checks revocation and timeouts in SQLite, and validates `X-CSRF-Token` on all `POST/PUT/PATCH/DELETE` requests. Logout or IT Ops revocation flips `revoked = 1` immediately.

---

### Q3. Why did we add Customer Self-Registration and strict Client + Server File Upload Filtering?

- **Self-Registration:** New customers can onboard directly via `POST /api/auth/register` (where `role` is hardcoded server-side to `'customer'`, password complexity is enforced, CNIC uniqueness is checked via `cnic_blind_idx`, and all PII is encrypted before hitting SQLite).
- **Defense-in-Depth File Uploads:** The browser UI validates selected files immediately on `onChange` (restricting to `.pdf`, `.png`, `.jpg`, `.jpeg`, max 5 MB, and immediately clearing invalid selections), while the backend (`app/security/uploads.py`) independently enforces extension allowlists, blocks executable patterns (`.php`, `.phtml`, etc.), verifies **file magic bytes** (`%PDF-`, PNG, JPEG headers), scans for embedded script tags, and saves files under randomized UUID names outside the webroot.

---

### Q4. How do Loan Officer authentication, PII inspection, and loan decisions work?

- **Authentication (Security vs. Usability):** Loan Officers sign in with Password (**Argon2id**) + mandatory 6-digit **TOTP MFA** once per **8-hour shift** (30-min idle timeout), keeping routine approvals fast while rendering stolen passwords useless.
- **PII Inspection & Blind-Index Search:**
  - Viewing a customer profile (`GET /api/officer/customers/{id}`) decrypts PII on-the-fly with AES-256-GCM + AAD and automatically appends a signed `VIEW_CUSTOMER_PII` event to `audit_logs`.
  - Searching by CNIC (`GET /api/officer/search-cnic`) computes `HMAC-SHA256(hmac_key, "cnic:" + input)` and matches `cnic_blind_idx` directly without decrypting other customers' rows.
- **Loan Decision Mechanism (`POST /api/officer/loans/{id}/decide`):**
  - Enforces `role == 'loan_officer'`, CSRF verification, and Separation of Duties (`loan.customer_id != session.user_id`).
  - Routine loans (≤ PKR 200,000) or rejections require no extra prompt. **High-value approvals (> PKR 200,000)** require fresh **Step-Up TOTP MFA**.
  - Recomputes `loans.integrity_hash` and chains an Ed25519-signed `LOAN_APPROVED` / `LOAN_REJECTED` entry into `audit_logs`.

---

### Q5. What is RFC 6238 TOTP, how does it work, and what is the QR code for?

- **What it is:** **Time-Based One-Time Password (RFC 6238)**—the exact standard used by Google Authenticator, Microsoft Authenticator, and Authy.
- **How it works:** Both the server and the user's phone share a Base32 secret key (`users.totp_secret`). Both divide current Unix time into 30-second steps ($T = \lfloor \text{unix\_time} / 30 \rfloor$), compute $\text{HMAC-SHA1}(\text{secret}, T)$, and truncate the result into a 6-digit code that rotates every 30 seconds completely offline (no SMS or carrier dependency).
- **What the QR code does:** It encodes an `otpauth://totp/...` provisioning URI containing the issuer, username, and Base32 secret. Scanning it with Google Authenticator or Authy pairs the phone so it generates the exact same 6-digit code in sync with the server.
- **Production vs. Lab Demo:** In production, the QR code is shown **once** during onboarding and `/api/demo/totp-preview` is removed. It is included in our collapsible Demo Helper strictly so instructors/evaluators can test MFA immediately.

---

### Q6. How do the Compliance Auditor and IT Operations flows work?

- **Compliance Auditor (`auditor`):**
  - **Read-Only + Masked PII:** Sees 100% of loan decisions and audit logs, while customer CNIC/IBAN/income/address are masked by default (solving **Confidentiality vs. Auditability**).
  - **Break-Glass Unmask:** Unmasking a single customer requires a written regulatory case reason + step-up TOTP, permanently logging `BREAK_GLASS_UNMASK`.
  - **Integrity Verifier:** Checks (1) `prev_hash` chain continuity from `GENESIS`, (2) recomputed SHA-256 `entry_hash`, (3) Ed25519 digital signatures, and (4) SQLite `loans` integrity fingerprints—pinpointing any tampered row ID.
- **IT Operations (`it_admin`):**
  - **Strict Separation of Duties:** Zero access to customer PII or loan approval endpoints.
  - **Detection vs. False Alarms:** Zero-tolerance `CRITICAL` alerts for `COOKIE_TAMPER_DETECTED`, `LEDGER_TAMPERING_DETECTED`, `HEADER_BYPASS_ATTEMPT`, `MALICIOUS_UPLOAD_BLOCKED`, and `ARP_SPOOF_DETECTED`; sliding-window thresholds for `BRUTE_FORCE_DETECTED` (≥5 failures in 5m → cooldown + `WARN`; ≥15 → IP block + `CRITICAL`) and `RBAC_IDOR_PROBING` (≥5 `403`s in 2m → `WARN`).
  - **Incident Response:** Instant session kill-switch (`sessions.revoked = 1`), alert resolution, and IP unblock controls.

---

### Q7. Does the project require only 1 attack simulation or all of them, and HOW do our simulations work?

- **Lab Requirement:** `Terminal Lab Project.pdf` requires **at least 1** adverse-condition simulation handled gracefully, **at least 1** network-level attack detection (e.g., ARP spoofing/sniffing), and **1** controlled, consented team phishing exercise.
- **Our 6 Automated Simulations (`simulations/run_all_simulations.py`):**
  1. **Modified Session Cookie (`sim_cookie_tamper.py`):** Copies a valid `sv_session` cookie, flips 1 character of its HMAC tag → `401` + `COOKIE_TAMPER_DETECTED`, while the legitimate officer stays online (`200 OK`).
  2. **Direct SQLite Tampering (`sim_db_tamper.py`):** Modifies `loans.amount_pkr` directly via `sqlite3` bypassing FastAPI → Auditor verifier catches and pinpoints Loan `#1` + raises `CRITICAL` alert, then restores cleanly.
  3. **Cracked Password & Brute-Force (`sim_bruteforce.py`):** Tests real officer password without TOTP (blocked at MFA) + 6 rapid failed logins on `fatima_customer` (`429 Too Many Requests`), while `ali_customer` logs in normally (`200 OK`).
  4. **IDOR, RBAC & `X-Original-URL` Bypass (`sim_idor_rbac_bypass.py`):** Tests cross-customer loan access, customer/auditor approval attempts, and forged `X-Original-URL` header → all rejected with `403` and logged.
  5. **Malicious Webshell / Spoofed Upload (`sim_malicious_upload.py`):** Direct multipart POST of `test_script.phtml` and spoofed `salary.pdf` → blocked with `400` + `MALICIOUS_UPLOAD_BLOCKED`.
  6. **ARP Spoofing IDS & TLS Check (`sim_arp_spoof.py`):** Simulates a gateway IP→MAC flip & duplicate MAC claim → pushes `CRITICAL: ARP_SPOOF_DETECTED` to IT Ops API; verifies `TLSv1.3` (`TLS_AES_256_GCM_SHA384`) on raw socket.
