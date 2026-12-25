# SecureVault Micro-Finance — Presentation Outline

**Audience:** Class, Lab Instructor & Cluster Head / Focal Person  
**Duration:** 7–10 Minutes (9 Concise Slides)  
**Goal:** Summarize architecture, defend trade-offs with clear reasoning, present the Top 3 Threats & Mitigations, and report the controlled phishing exercise.

---

### Slide 1 — Title & Project Scope
- **Title:** SecureVault Micro-Finance: End-to-End Security Architecture & Resilience Demo
- **Course:** CSC232 – Information Security (Fall 2026) | Team Members & Roll Numbers
- **Scope:** Small internal loan approval & monitoring web app for 500 mobile customers on a 3-machine office network (Server + Loan Officer PC + Auditor/IT Ops PC).

### Slide 2 — The Four Stakeholders & Core Tensions
- Visual 2×2 grid of the 4 stakeholders:
  1. **Loan Officers** (speed & low friction)
  2. **Customers** (PII confidentiality & account protection)
  3. **Compliance / Audit** (complete, tamper-evident trail)
  4. **IT Operations** (availability, resilience, low maintenance)
- Highlight the two central design tensions: **Security vs. Usability** and **Confidentiality vs. Auditability**.

### Slide 3 — Authentication & Cryptography Choices (Why Not One Algorithm Everywhere?)
- **Passwords:** Argon2id (64 MiB, t=3, p=1; ~200 ms) — why SHA-256 & bcrypt were rejected.
- **Data at Rest:** Field-level AES-256-GCM envelope encryption (KEK outside DB + DEK + AAD=`customer_id:field` + HMAC-SHA256 blind index for CNIC search).
- **Data in Transit:** TLS 1.3 (ECDHE PFS + ECDSA P-256 cert from Internal CA + HSTS).
- **Integrity / Signing:** SHA-256 hash-chained audit ledger + Ed25519 digital signatures.
- **Symmetric vs. Asymmetric Split:** Fast AEAD for bulk PII; compact asymmetric signatures/handshakes for non-repudiation & key exchange.

### Slide 4 — Access Control & Solving Confidentiality vs. Auditability
- **Model:** Hybrid **RBAC + ABAC** + Separation of Duties (why pure DAC and pure MAC were rejected).
- Compact 4-role permission matrix (`customer`, `loan_officer`, `auditor`, `it_admin`).
- **Confidentiality vs. Auditability Solution:** Auditors verify 100% of decisions & signatures with **masked PII** (`*****-*******-7`); regulatory unmasking uses **Break-Glass** (reason + step-up TOTP + signed audit log).
- **Lab 9–11 Web Hardening:** Server-side role enforcement, `X-Original-URL` header blocking, and magic-byte upload filtering.

### Slide 5 — Network & Endpoint Defence (Detection vs. False Alarms)
- 3-machine LAN diagram (`192.168.10.10` / `.20` / `.30`).
- **Endpoint Hardening (Lab 1):** Updates, Defender, UAC, disabled AutoPlay/SMBv1, least-privilege accounts, strict KEK/DB ACLs.
- **Firewall Policy (Lab 14):** Default-deny inbound; only TCP 443 to LAN + admin port restricted to `.30` (verified with **Nmap**).
- **IDS Thresholds:** Zero-tolerance `CRITICAL` alerts on ARP MAC flips, cookie tampering, and signature breaks; sliding windows on failed logins (`>=5` in 5m) and 403 probes to prevent alert fatigue.

### Slide 6 — Top 3 Threats & Mitigations
- Present the clean 3-row **Threat & Mitigation Table**:
  1. **Staff Credential Theft & Account Takeover** *(High / Critical)* → Argon2id + TOTP + Step-up MFA + Rate Limiting + Phishing Awareness.
  2. **Insider Tampering & Unauthorized PII Exposure** *(Medium / Critical)* → AES-256-GCM (KEK+AAD) + Hybrid RBAC/ABAC/SoD + Hash-Chained Ed25519 Ledger.
  3. **LAN Interception (ARP Spoofing / Sniffing)** *(Medium / High)* → TLS 1.3 + HSTS + Default-Deny Firewall + ARP IDS Monitor.

### Slide 7 — Deliberately Deferred Risks (Scope & Proportionality)
- What we intentionally deferred for this 500-customer seed-stage iteration and **why it is acceptable**:
  1. Dedicated HSM / Cloud KMS (OS-ACL local KEK is proportional now; migrate >5,000 customers).
  2. Volumetric CDN/BGP DDoS scrubbing (internal office app; firewall + rate limiter suffice).
  3. Nation-state firmware/supply-chain attacks (mitigated proportionally via patching & pinned deps).

### Slide 8 — Controlled Human-Layer Phishing Exercise & Ethics
- **Ethics First:** Written consent from teammates only; local-only awareness server; **zero credentials stored**.
- **Pretext & Results:** Internal TLS certificate renewal lure → summary of team metrics & key lesson (urgency + lookalike domain).
- **Countermeasures Rollout:** SPF/DKIM/DMARC (`p=reject`), TOTP → FIDO2 roadmap, external banners, report button, and customer **smishing** warnings (Lab 13).

### Slide 9 — Live Demo & Graceful Degradation Summary
- Recap the 6 live attack simulations (cookie tamper, direct SQLite tamper, cracked password/brute-force, IDOR + `X-Original-URL`, malicious `.phtml` upload, ARP spoof).
- Closing message: **Prevention stops unauthorized access; Detection proves integrity; Graceful Degradation keeps SecureVault alive for legitimate users.**
- Transition to Live Demo / Q&A.
