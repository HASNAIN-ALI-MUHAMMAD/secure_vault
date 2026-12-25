# SecureVault Micro-Finance — Master Security Architecture, Lab Alignment & Implementation Plan

**Course:** CSC232 – Information Security (4th Semester), COMSATS University Islamabad  
**Project:** Final Lab Project (Capstone across Labs 01–14)  
**Target System:** SecureVault Micro-Finance Loan Approval & Monitoring Web Application  
**Document Purpose:** Master architectural blueprint aligning all 7 required security areas, 6 mandatory trade-offs, 5 justification questions, and Labs 01–14 course tools/topics into a cohesive, implementation-ready plan.

---

## 1. Executive Summary & Scenario Alignment

**SecureVault Micro-Finance** is a seed-stage fintech start-up onboarding its first 500 customers who apply for and manage small loans from their phones, supported by an internal web application running on a **modest 3-machine office network** (1 Application/Database Server + 2 Staff Workstations).

Every design decision traces directly back to the four stakeholder groups:

| Stakeholder Group | Core Operational Needs | Primary Security Priorities |
| :--- | :--- | :--- |
| **Loan Officers** | Fast, convenient access to customer records; quick loan approvals/rejections | Low-friction shift sessions (TOTP MFA once per shift), fast AES-GCM decryption, responsive UI |
| **Customers** | Confidential personal/financial data (CNIC/ID, income, repayment history); account takeover protection | Field-level AES-256-GCM encryption, Argon2id passwords, MFA/OTP, strict ABAC data isolation (no IDOR), smishing awareness |
| **Compliance / Audit** | Complete, tamper-evident trail of every decision and every access to customer PII for regulatory reporting | Append-only SHA-256 hash-chained + Ed25519-signed audit ledger, masked PII views with logged "Break-Glass" unmasking |
| **IT Operations** | High availability and resilience against credential theft, phishing, interception, and malware with low maintenance | Windows/OS hardening, default-deny host firewall verified via Nmap, TLS 1.3 verified via Wireshark, lightweight ARP/brute-force IDS, graceful degradation under attack |

---

## 2. Course Lab Manual (Labs 01–14) Alignment Map

Every mechanism in SecureVault builds directly on the concepts and tools from the course lab manual (`lab_manual.pdf`), upgraded where appropriate to modern production-grade cryptographic standards:

| Course Lab Topic & Tools (`lab_manual.pdf`) | How It Is Applied in SecureVault |
| :--- | :--- |
| **Windows Hardening & Browser/Email Security** (Windows Updates, Services, Defender, UAC, Account Policies, Firewall, AutoPlay, 3rd-party cookie blocking) | Endpoint hardening checklist & PowerShell scripts for the 3 office machines; strict `SameSite=Strict`, `HttpOnly`, `Secure` cookies and CSP headers. |
| **Phishing & Smishing Awareness** (GoPhish templates/landing pages, SMS phishing ethics & simulation) | Controlled, consented internal phishing exercise targeting only consenting teammates (zero credential storage) + customer smishing countermeasures for mobile loan users. |
| **Symmetric Cryptography** (AES, key strength & brute-force resistance) | **AES-256-GCM** (authenticated symmetric encryption) with KEK/DEK envelope hierarchy and 96-bit unique nonces for customer PII at rest. |
| **Asymmetric Cryptography & Digital Signatures** (RSA, GPG, OpenSSL signing/verification) | **Ed25519** digital signatures on loan decisions & audit logs + **OpenSSL** (`openssl genpkey`, `openssl dgst -sha256 -sign/-verify`) CLI verification support + **ECDSA P-256** TLS certificates. |
| **Hashing & Integrity Verification** (SHA-256 checksums, avalanche effect, tamper detection) | **SHA-256** hash-chained audit ledger (`entry_hash = SHA-256(prev_hash \|\| payload)`) + **Argon2id** for passwords + **HMAC-SHA256** for signed session cookies & CNIC blind indexes. |
| **Diffie-Hellman Key Exchange & OpenSSL Session Security** | **ECDHE** (Elliptic Curve Diffie-Hellman Ephemeral) inside **TLS 1.3** for Perfect Forward Secrecy over the office LAN; cryptographically signed session tokens. |
| **Access Control Models (DAC/MAC/RBAC) & Burp Suite Web Attacks** (role parameter tampering, `X-Original-URL` header bypass) | **Hybrid RBAC + ABAC** with Separation of Duties (SoD); server-side session role enforcement (ignoring client role params/cookies) and explicit rejection of `X-Original-URL` / `X-Rewrite-URL` header overrides. |
| **Malware / Malicious File Upload & Privilege Escalation** (`.php`/`.phtml` reverse-shell upload, SUID escalation) | Hardened loan document upload (strict allowlist `.pdf/.png/.jpg`, magic-byte check, randomized UUID filenames, stored outside webroot, non-executable); least-privilege non-admin service account. |
| **Network Traffic Analysis & Sniffing** (Wireshark, HTTP vs HTTPS port 80 vs 443, ARP spoofing) | Mandatory HTTPS/TLS 1.3 (port 443 only, port 80 disabled/redirected); Wireshark proof showing zero plaintext PII/credentials; lightweight ARP-spoofing IDS monitor. |
| **Network Scanning & Firewall Configuration** (Nmap `-sV`/`-O`/port scan, inbound/outbound firewall rules) | Default-deny Windows (`New-NetFirewallRule`) & Linux (`ufw`) firewall scripts verified with before/after **Nmap** port/service scans. |

---

## 3. Summary of Security Decisions Across All 7 Required Areas

1. **Authentication & Credential Security:**
   - **Argon2id** (`time_cost=3`, `memory_cost=65536` [64 MiB], `parallelism=1`, 128-bit random salt) — ~150–250 ms on modest office hardware.
   - **Mandatory TOTP MFA (RFC 6238)** for all staff (once per 8-hour shift, 30-min idle timeout); step-up TOTP for high-value loan approvals (> PKR 200,000) and Break-Glass PII unmasking.
   - **Progressive per-`(username, IP)` rate limiting** (5 failures / 5 min → 15-min cooldown + IT Ops alert) so brute-force attacks never lock out legitimate users globally.

2. **Data Protection (At Rest & In Transit):**
   - **At Rest:** Field-level **AES-256-GCM** envelope encryption (KEK stored in OS-ACL-restricted file outside SQLite; wrapped DEK; 96-bit random nonces; AAD bound to `customer_id:field_name` to prevent ciphertext row-swapping). Encrypted fields: CNIC, bank IBAN, monthly income, address, phone, repayment details. Exact-match search via **HMAC-SHA256 blind index** on CNIC.
   - **In Transit:** Internal **SecureVault Root CA** issuing an **ECDSA P-256** server certificate enforcing **TLS 1.3** (ECDHE PFS + AES-256-GCM) + `HSTS`.

3. **Integrity & Session Security:**
   - **Tamper-Evident Audit Ledger:** Append-only `audit_logs` table where every security event and loan decision is chained via `SHA-256(prev_hash || canonical_json)` and signed with **Ed25519** (plus optional OpenSSL-compatible verification export).
   - **Session Security:** 256-bit CSPRNG opaque token wrapped in an **HMAC-SHA256 signed cookie** (`HttpOnly; Secure; SameSite=Strict`), stored server-side as a SHA-256 hash, paired with synchronizer **CSRF tokens** and instant revocation.

4. **Access Control (Hybrid RBAC + ABAC):**
   - Four roles (`customer`, `loan_officer`, `auditor`, `it_admin`) with strict Separation of Duties (SoD): IT Ops cannot approve loans or decrypt PII; Auditors are read-only with masked PII (`****-7`) and logged Break-Glass unmasking; Customers see only their own records (`ABAC: loan.customer_id == user.id`).
   - Explicitly blocks **Burp Suite** lab attacks: ignores client-supplied role parameters, strips/rejects `X-Original-URL` and `X-Rewrite-URL` headers, and validates uploaded supporting documents by magic bytes & allowlist.

5. **Network & Endpoint Defence:**
   - 3-machine LAN topology (`192.168.10.10` Server, `192.168.10.20` Loan Officer, `192.168.10.30` Auditor/IT Ops).
   - Windows Hardening (Lab 1) + Default-deny inbound firewall (allow TCP `443` from LAN, admin port only from `192.168.10.30`, block all else) verified with **Nmap** (Lab 14).
   - Lightweight **ARP Spoofing & Anomaly IDS** pushing alerts to IT Ops with tuned thresholds (zero-tolerance on ARP MAC flips, signature breaks, and cookie tampering; sliding windows on failed logins and 403 probing to avoid false alarms).

6. **Human-Layer Defence:**
   - Controlled, consented internal phishing exercise targeting **only consenting team members** on a local awareness server (or local GoPhish instance with credential capture disabled) — zero passwords ever stored.
   - Rollout countermeasures: SPF/DKIM/DMARC (`p=reject`), TOTP → FIDO2 roadmap, external-sender warning banners, one-click report button, and customer smishing guidance.

7. **Threat & Vulnerability Review:**
   - Top 3 Threats: (1) Staff Credential Theft & Account Takeover, (2) Insider Tampering & Unauthorized PII Exposure, (3) LAN Network Interception (ARP Spoofing / Packet Sniffing).
   - Explicitly justified Deferred Risks: Dedicated HSM/Cloud KMS, Volumetric CDN/BGP DDoS scrubbing, and Nation-State supply-chain/firmware threats.

---

## 4. Planned Repository & Deliverable Structure

```text
lab_final/
├── docs/
│   ├── PROJECT_ARCHITECTURE_AND_PLAN.md   # Master blueprint & Lab 01-14 alignment (this file)
│   ├── DESIGN_NOTE.md                     # Deliverable 2: 2–4 page formal Design Note
│   ├── THREAT_MITIGATION_TABLE.md         # Deliverable 3: Top 3 threats & deferred risks
│   ├── PHISHING_EXERCISE_REPORT.md        # Deliverable 4: Consent, pretext, results, countermeasures
│   ├── DEMO_RUNBOOK.md                    # Deliverable 5: Live demo script & 6 simulations
│   └── PRESENTATION_OUTLINE.md            # Deliverable 6: Slide deck for class & focal person
├── app/                                   # Deliverable 1: FastAPI HTTPS Backend & SPA Server
│   ├── main.py                            # App entry, security headers, X-Original-URL block, routes
│   ├── config.py                          # Thresholds, key paths, TLS settings
│   ├── database.py                        # SQLite WAL setup & schema
│   └── security/
│       ├── crypto.py                      # KEK/DEK AES-256-GCM, HMAC blind index, Ed25519
│       ├── auth.py                        # Argon2id, TOTP MFA, signed sessions, CSRF, rate limiter
│       ├── rbac.py                        # Hybrid RBAC+ABAC decorators & SoD checks
│       ├── audit.py                       # Hash-chained + Ed25519 signed audit logger & verifier
│       └── uploads.py                     # Safe document upload validation (anti-webshell)
├── frontend/                              # Deliverable 1: SolidJS + Vite TypeScript Frontend
│   ├── src/App.tsx                        # Secure 2-step Shift Login + Live TOTP Demo Helper
│   ├── src/api.ts                         # Fetch wrapper with automatic CSRF header injection
│   └── src/components/                    # Customer, Loan Officer, Compliance Auditor & IT Ops Dashboards
├── network_defence/                       # Deliverable 1: Network & Endpoint Hardening
│   ├── generate_certs.py                  # Internal Root CA + ECDSA P-256 TLS cert generator
│   ├── firewall_windows.ps1               # Default-deny Windows Firewall + Lab 1 hardening script
│   ├── firewall_linux.sh                  # Equivalent Linux UFW/iptables hardening script
│   └── arp_ids_monitor.py                 # ARP spoofing & network anomaly detector -> IT Ops API
├── simulations/                           # Deliverable 5: Automated Live Attack Simulations
│   ├── run_all_simulations.py             # Master runner showing detection + continued uptime
│   ├── sim_cookie_tamper.py               # Sim 1: Modified session cookie (HMAC rejection)
│   ├── sim_db_tamper.py                   # Sim 2: Direct SQLite tampering (hash-chain + Ed25519)
│   ├── sim_bruteforce.py                  # Sim 3: Cracked password / brute-force (TOTP + rate limit)
│   ├── sim_idor_rbac_bypass.py            # Sim 4: IDOR + X-Original-URL + role param tampering
│   ├── sim_malicious_upload.py            # Sim 5: Fake .phtml/.php webshell upload blocked
│   └── sim_arp_spoof.py                   # Sim 6: ARP spoofing detection + TLS capture check
└── phishing_exercise/                     # Deliverable 4: Controlled Awareness Kit
    ├── CONSENT_FORM.md                    # Printable informed consent form for teammates
    ├── phishing_template.html             # Controlled internal IT pretext email
    └── awareness_server.py                # Local zero-credential-harvesting awareness server
```

---

## 5. Phased Implementation Roadmap (After Documentation Approval)

1. **Phase 1 — Documentation Package (Current):** Complete all 5 documentation deliverables (`DESIGN_NOTE.md`, `THREAT_MITIGATION_TABLE.md`, `PHISHING_EXERCISE_REPORT.md`, `DEMO_RUNBOOK.md`, `PRESENTATION_OUTLINE.md`) for review before writing code.
2. **Phase 2 — Core Security Primitives & TLS:** Implement `crypto.py`, `auth.py`, `audit.py`, `uploads.py`, and `generate_certs.py` (with unit tests & crypto latency benchmarks).
3. **Phase 3 — SecureVault Web App & Role Dashboards:** Build FastAPI + SQLite WAL backend, Hybrid RBAC+ABAC middleware, and 4 role-specific dashboards (Customer, Loan Officer, Compliance Auditor, IT Operations).
4. **Phase 4 — Network Defence, Phishing Awareness Kit & Attack Simulations:** Implement firewall/hardening scripts, ARP IDS monitor, controlled local awareness server, and all 6 live attack simulations.
5. **Phase 5 — Verification & Final Polish:** Execute all 6 simulations against the live HTTPS server, record real benchmark timings and consented team phishing metrics, and finalize the Design Note and Presentation with verified evidence.
