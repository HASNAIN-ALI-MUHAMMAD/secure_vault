# SecureVault Micro-Finance — Security Design Note

**Course:** CSC232 – Information Security (4th Semester), COMSATS University Islamabad  
**Project:** Final Lab Project (Capstone across Labs 01–14)  
**Target Length:** 2–4 Pages  
**System Scope:** Internal Loan Approval & Monitoring Web Application on a 3-Machine Office Network (500 Customers, Small Staff)

---

## 1. System Context & Stakeholder Priorities

**SecureVault Micro-Finance** operates an internal HTTPS web application on a modest 3-machine LAN (`192.168.10.10` Application/DB Server, `192.168.10.20` Loan Officer Workstation, `192.168.10.30` Auditor/IT Ops Workstation) serving 500 mobile-first customers and four stakeholder groups with competing priorities:

- **Loan Officers:** Fast access to customer records and low-friction loan approvals/rejections.
- **Customers:** Confidentiality of national ID (CNIC), income, bank account, and repayment history, plus protection against account takeover and mobile smishing.
- **Compliance / Audit:** A complete, tamper-evident trail of every loan decision and every access to customer PII for regulatory reporting.
- **IT Operations:** High availability and resilience against credential theft, phishing, network interception, and malware without unsustainable administrative overhead.

Every control below traces explicitly to these stakeholders, documents rejected alternatives, and justifies the trade-off accepted.

---

## 2. Core Security Architecture Across the 7 Required Areas

### 2.1 Authentication & Credential Security
- **Chosen Approach:**
  - **Password Hashing:** **Argon2id** (`argon2-cffi`) with a unique 128-bit cryptographic salt per user, tuned for modest office hardware: `time_cost = 3`, `memory_cost = 65536` (64 MiB), `parallelism = 1` (~150–250 ms per verification).
  - **Multi-Factor Authentication (MFA):** Mandatory **TOTP (RFC 6238, 6-digit, 30s window)** for all staff; optional/recommended TOTP (or simulated mobile OTP) for customers, enforced on sensitive account changes.
  - **Progressive Rate Limiting:** 5 failed logins within 5 minutes per `(username, source_IP)` triggers a 15-minute cooldown and an IT Operations alert, without globally locking out legitimate users.
- **Alternatives Considered & Rejected:**
  - *SHA-256 / SHA-512 (even salted):* General-purpose hashes run at billions of guesses/second on commodity GPUs; unsuitable for password storage.
  - *bcrypt:* Truncates passwords at 72 bytes and lacks Argon2id's configurable memory-hardness against GPU/ASIC cracking.
  - *SMS OTP for staff:* Vulnerable to SIM swapping and external carrier cost/latency on an internal office app.
- **Stakeholder & Trade-off (Security vs. Usability):**
  - *Serves:* Customers (account protection) and Loan Officers (speed).
  - *Line Drawn:* Staff complete Password + TOTP **once per 8-hour shift** (30-minute idle timeout) so routine loan approvals incur zero extra prompts. **Step-up TOTP** is required *only* for high-risk actions: approving loans above PKR 200,000, Auditor Break-Glass PII unmasking, or changing security settings.

### 2.2 Data Protection (At Rest & In Transit)
- **Why One Algorithm Is Not Used Everywhere:**
  - *Passwords* need **slow, memory-hard one-way hashing** (Argon2id) so stolen hashes resist brute-force cracking.
  - *Stored customer PII* needs **fast, reversible, authenticated symmetric encryption** (AES-256-GCM) so staff can view records in milliseconds while detecting ciphertext modification.
  - *Data in transit* needs **asymmetric authentication + ephemeral key exchange + symmetric bulk encryption** (TLS 1.3) to protect traffic over an untrusted LAN with Perfect Forward Secrecy.
- **Data at Rest — Field-Level Envelope Encryption (AES-256-GCM):**
  - *Encrypted Fields:* CNIC, bank IBAN, monthly income, home address, phone number, repayment details.
  - *Unencrypted Operational Metadata:* `customer_id`, `loan_id`, loan amount, loan status, timestamps, plus an **HMAC-SHA256 blind index** of the CNIC enabling exact-match lookup without decrypting the database.
  - *Key Hierarchy:* A 256-bit **Key Encryption Key (KEK)** resides outside the database in an OS-ACL-restricted file (`0600` / Windows service-account-only ACL). The KEK wraps a 256-bit **Data Encryption Key (DEK)** used with unique 96-bit random nonces per field and **Additional Authenticated Data (AAD)** set to `customer_id:field_name` (preventing an attacker with DB access from swapping encrypted fields between rows).
  - *Rejected Alternatives:* AES-CBC (no built-in integrity, padding-oracle risk); RSA for database records (orders of magnitude slower and block-size limited); Full-Disk Encryption alone (protects stolen drives, not SQL injection or leaked DB backups).
- **Data in Transit — TLS 1.3:**
  - An internal **SecureVault Root CA** issues an **ECDSA P-256** server certificate trusted by the three office machines. The server enforces **TLS 1.3** (ECDHE for Perfect Forward Secrecy + AES-256-GCM), `HSTS`, and disables plaintext HTTP (port 80).
- **Trade-off (Performance vs. Cryptographic Strength — Measured on Actual Hardware):**
  - Measured directly on our lab Windows workstation (`simulations/run_all_simulations.py`):
    - **Argon2id (`64 MiB, t=3, p=1`):** `129.1 ms` hash / `130.1 ms` verify — strong GPU/ASIC resistance while keeping staff shift login instantaneous.
    - **AES-256-GCM (encrypt + decrypt):** `0.014 ms` per PII field — negligible overhead for Loan Officer record views.
    - **Ed25519 (sign + verify):** `0.160 ms` per audit entry — instant real-time ledger verification.
    - **TLS 1.3 (`TLS_AES_256_GCM_SHA384` + ECDSA P-256):** Fast handshakes with full Perfect Forward Secrecy.

### 2.3 Symmetric vs. Asymmetric Cryptography Summary

| Function | Category | Algorithm & Key Size | Justification |
| :--- | :--- | :--- | :--- |
| Customer PII at rest | Symmetric (AEAD) | **AES-256-GCM** (256-bit key, 96-bit nonce) | Fast, hardware-accelerated, provides both confidentiality and tamper-detecting authentication tag. |
| Audit trail & loan decision signing | Asymmetric (Signature) | **Ed25519** (256-bit curve) | Deterministic, ~0.05 ms sign/verify, compact 64-byte signatures, strong non-repudiation for regulators. |
| TLS 1.3 transport security | Asymmetric + Symmetric | **ECDHE + ECDSA P-256 + AES-256-GCM** | Mutual channel secrecy (PFS), compact certs, fast handshakes over the office LAN. |
| Password verification | One-Way KDF | **Argon2id** (64 MiB, t=3, p=1) | Memory-hard resistance against GPU/ASIC password cracking. |
| Session cookies & CNIC lookup | Keyed Hash (MAC) | **HMAC-SHA256** (256-bit key) | Fast server-side integrity check for cookies and privacy-preserving exact-match blind index. |
| Sequential audit chaining | Cryptographic Hash | **SHA-256** (256-bit digest) | Collision-resistant linking of sequential audit records (avalanche effect exposes any edit/deletion). |

### 2.4 Integrity & Session Security
- **Preventing Unauthorised Access vs. Detecting Tampering (Why Both Are Necessary):**
  - *Prevention* (RBAC, TLS, firewall) blocks unauthorized requests through the web interface, but cannot stop a compromised insider with local disk access, a rogue DB edit, or an undiscovered endpoint bug.
  - *Detection* (cryptographic hash chains + digital signatures) ensures that any post-hoc modification to a loan decision or audit entry—even directly inside `securevault.db`—is **mathematically provable and immediately localized to the exact row**.
- **Tamper-Evident Audit & Decision Ledger:**
  - Every critical event (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `VIEW_CUSTOMER_PII`, `LOAN_CREATED`, `LOAN_APPROVED`, `LOAN_REJECTED`, `BREAK_GLASS_UNMASK`, `SECURITY_ALERT`) appends a row to `audit_logs` containing:
    - `prev_hash`: SHA-256 of the prior entry (`GENESIS` for row 1).
    - `entry_hash`: `SHA-256(prev_hash || canonical_json(event_data))`.
    - `signature`: **Ed25519** digital signature over `entry_hash` (with OpenSSL-compatible verification export for independent audit checks).
- **Session Security:**
  - Sessions use a 256-bit CSPRNG opaque token wrapped in an **HMAC-SHA256 signed cookie** (`session_id.hmac_tag`), stored server-side as a SHA-256 hash. Cookie flags: `HttpOnly`, `Secure`, `SameSite=Strict`.
  - All state-changing POST requests require a synchronizer **CSRF token**. Any 1-byte cookie modification fails HMAC verification immediately (`401 Unauthorized`) and logs `COOKIE_TAMPER_DETECTED`.
  - *Rejected Alternative:* Stateless JWTs in `localStorage` (vulnerable to XSS theft and cannot be revoked instantly when an employee's workstation is compromised).

### 2.5 Access Control (Hybrid RBAC + ABAC)
- **Chosen Model:** **Role-Based Access Control (RBAC)** combined with **Attribute-Based Access Control (ABAC)** ownership checks and **Separation of Duties (SoD)**.
  - *Rejected Alternatives:* Pure **DAC** (lets users share financial records arbitrarily—violates fintech compliance); Pure **MAC** (high administrative overhead managing clearance labels for a 3-machine startup).
- **Stakeholder Mapping:**
  - `customer`: Apply for loans, view/upload documents for **own loans only** (`ABAC: loan.customer_id == current_user.id`, preventing IDOR/BOLA).
  - `loan_officer`: View decrypted customer PII (auto-logged) and approve/reject loans (SoD: cannot approve own loan; step-up TOTP above PKR 200,000).
  - `auditor`: **Read-only** access to all loan decisions, full audit ledger, and real-time integrity verifier. Cannot approve loans.
  - `it_admin`: Manages firewall status, active sessions, and security alerts. **SoD:** Cannot decrypt customer PII or approve loans.
- **Web Access-Control Hardening (Lab 9–11 Defenses):**
  - Roles are resolved strictly from the server-side session table—client-supplied role parameters or cookies are ignored.
  - Non-standard URL override headers (`X-Original-URL`, `X-Rewrite-URL`) are explicitly rejected with `400/403` and logged.
  - Supporting document uploads enforce a strict allowlist (`.pdf`, `.png`, `.jpg`), magic-byte inspection, randomized UUID filenames, and storage outside the webroot (blocking `.php`/`.phtml` reverse-shell uploads).
- **Trade-off (Confidentiality vs. Auditability):**
  - Auditors verify 100% of loan decisions, officer IDs, amounts, timestamps, hash chains, and Ed25519 signatures while sensitive PII remains **masked** (`*****-*******-7`). If a regulator legally requires raw PII for a specific investigation, the Auditor uses a **Justified Break-Glass Unmask** (case reason + step-up TOTP), which decrypts that single record and appends a signed `BREAK_GLASS_UNMASK` audit record.

### 2.6 Network & Endpoint Defence
- **Endpoint Hardening (Aligned with Lab 1):** Windows Updates enabled, unnecessary services disabled, Microsoft Defender active, UAC at high level, AutoPlay disabled, strong OS account policies, least-privilege non-admin staff accounts, and strict file ACLs on the KEK and SQLite database.
- **Host Firewall Policy (Verified via Nmap — Lab 14):** Default-deny inbound policy (`New-NetFirewallRule` / `ufw`) permitting **only** TCP `443` from the authorized LAN subnet and admin/SSH management exclusively from the IT Ops workstation (`192.168.10.30`). HTTP (`80`) and legacy protocols (SMBv1, Telnet, FTP) are blocked.
- **Network Attack Detection & Threshold Tuning (Detection vs. False Alarms):**
  - A lightweight Python **ARP Spoofing & Anomaly Monitor** inspects the local ARP table/traffic and reports to the IT Ops dashboard, complemented by Wireshark verification showing only TLS 1.3 ciphertext on the wire.
  - *Threshold Policy:*
    - **Zero-tolerance (`CRITICAL` immediate alert):** ARP IP→MAC flip for gateway/server, audit hash-chain or Ed25519 signature failure, tampered session cookie HMAC, or `X-Original-URL` bypass header. These events have near-zero benign false positives.
    - **Sliding-window thresholds (`WARN` → `CRITICAL`):** Failed logins (`>= 5` in 5 min → rate-limit + `WARN`; `>= 15` in 5 min → temporary IP block + `CRITICAL`); repeated `403` IDOR probes (`>= 5` in 2 min → `WARN`). This avoids alert fatigue from occasional user typos while reliably catching automated attacks.

### 2.7 Human-Layer Defence (Phishing & Smishing Awareness)
- **Controlled Exercise:** A consented, local-only phishing simulation targeting **only our own team members** (zero real customers or external third parties). Informed consent is signed beforehand, and the local awareness server discards all entered form input (logging only `{participant_id, clicked, submitted_bool}`) before showing an educational debrief.
- **Trade-off (Realism vs. Safety):** An urgent internal *"SSL Certificate Renewal — Verify Staff Login"* pretext with subtle red flags (`securevault-portal-verify.local`, deadline pressure) provides realistic behavioral telemetry without risking real credential exposure or reputational harm.
- **Rollout Countermeasures:** SPF/DKIM/DMARC (`p=reject`), mandatory TOTP (FIDO2 roadmap), external-sender banners, one-click phish reporting, and customer **smishing** (SMS phishing) advisories warning mobile borrowers that SecureVault never requests OTPs or passwords via SMS.

---

## 3. Deliberately Deferred Risks (Acceptable for This Iteration)

1. **Dedicated Hardware Security Module (HSM) / Cloud KMS:** Using an OS-ACL-protected local KEK file avoids hardware/cloud costs disproportionate to a 500-customer, 3-machine seed-stage office network. *Trigger to revisit:* Scaling beyond 5,000 customers or migrating to cloud infrastructure.
2. **Volumetric Distributed DDoS Scrubbing (CDN/BGP):** SecureVault is an internal office web application; default-deny host firewalling and application-layer rate limiting provide proportional availability protection.
3. **Nation-State Supply-Chain / Firmware Attacks:** Out of scope for a small micro-finance start-up's realistic threat model; reasonably mitigated via pinned dependencies, OS patching, and least-privilege execution.

---

## 4. Resilience Under Adverse Conditions

The design is validated against six live simulated attacks (cookie tampering, direct SQLite tampering, credential stuffing/cracked password without TOTP, IDOR + `X-Original-URL` header bypass, malicious `.phtml` file upload, and ARP spoofing). In every case, the malicious action is detected, mitigated, and logged while legitimate Loan Officers, Customers, and Auditors continue operating without downtime.
