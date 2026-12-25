# SecureVault Micro-Finance — Controlled Phishing-Awareness Exercise Report

**Course:** CSC232 – Information Security (4th Semester), COMSATS University Islamabad  
**Deliverable:** Short Phishing-Exercise Report (Scope, Consent, Pretext, Results & Countermeasures)  
**Lab Alignment:** Lab 2 (GoPhish Phishing Simulation) & Lab 13 (Smishing Awareness & Ethics)

---

## 1. Scope, Ethics & Consent Obtained

To balance **realism vs. safety**, this phishing-awareness exercise was strictly bounded by institutional ethics rules:

- **Authorized Participants Only:** Conducted exclusively among our consenting project team members (`2–3` students). **Zero** real customers, external organizations, university staff, or non-consenting individuals were targeted.
- **Written Informed Consent:** Every participant signed the **Informed Consent Form** (Section 5 below / `phishing_exercise/CONSENT_FORM.md`) prior to the exercise, acknowledging that a simulated internal security email would be sent within a controlled local test window.
- **Controlled Local Environment:** Delivered and hosted strictly on our local lab network (`127.0.0.1` / `192.168.10.10`) using our local Python awareness server (`phishing_exercise/awareness_server.py`, modeled after Lab 2's GoPhish workflow with credential harvesting permanently disabled).
- **Zero Credential Harvesting:** If a participant submits the simulated login form, the server **immediately discards** all entered form fields in memory, logs only `{participant_id, opened_at, clicked_at, submitted_boolean}`, and redirects the participant to an immediate educational debrief explaining the red flags.

---

## 2. What Was Sent (Simulated Pretext)

- **Sender Display / Address (Simulated):** `SecureVault IT Support <it-certs@securevault-portal-verify.local>`
- **Subject Line:** `[Action Required] SecureVault Loan Portal TLS Certificate Renewal — Verify Staff Login by 5:00 PM`
- **Email Body Summary:** Notified staff that SecureVault's internal HTTPS certificate was being rotated and asked them to click a link (`http://127.0.0.1:8085/verify-cert?uid=<token>`) to "re-verify their Loan Officer credentials before 5:00 PM to avoid shift lockout."
- **Embedded Red Flags (Intentional Learning Cues):**
  1. **Lookalike Domain:** `securevault-portal-verify.local` instead of the official `securevault.internal` domain.
  2. **Insecure Link / Port:** Plaintext `http://` link rather than the standard `https://` portal.
  3. **Artificial Urgency:** "5:00 PM shift lockout" pressure tactic designed to bypass careful inspection.
  4. **Generic Greeting:** Addressed as "Dear Staff Member" instead of the employee's name.
  5. **Policy Violation:** IT Operations never asks staff to re-enter passwords to renew a server-side TLS certificate.

---

## 3. Exercise Results & Observations

> **Note:** Fill in the actual recorded timestamps/counts below once your team runs `phishing_exercise/awareness_server.py` during Phase 4/5.

| Metric | Planned / Test Target | Actual Observed Result |
| :--- | :---: | :---: |
| Total Consented Participants (`N`) | 2–3 teammates | *(Record after team run)* |
| Emails Opened | — | *(Record after team run)* |
| Link Clicked (`clicked = true`) | — | *(Record after team run)* |
| Form Submitted (`submitted = true`, 0 creds stored) | — | *(Record after team run)* |
| Reported as Suspicious to IT Ops | — | *(Record after team run)* |

**Key Takeaways (Expected & Debriefed):**
- Urgency-based IT maintenance pretexts are the highest-risk lure for busy **Loan Officers** who rely on uninterrupted portal access during shifts.
- Even when a staff member clicks and enters a password on a fake page, **mandatory TOTP MFA** and **strict domain-bound HTTPS** dramatically reduce the probability of full account takeover—and upgrading to **FIDO2/WebAuthn** eliminates phishing-relay risk completely.

---

## 4. Countermeasures Recommended for SecureVault Rollout

| Layer | Countermeasure | Stakeholder Protected |
| :--- | :--- | :--- |
| **Email Authentication** | Enforce **SPF**, **DKIM**, and **DMARC (`p=reject`)** on SecureVault's official domain to block spoofed sender addresses. | All Staff & Customers |
| **Phishing-Resistant Auth** | Enforce **TOTP MFA** immediately for all staff; plan upgrade to **FIDO2 / WebAuthn** hardware keys (origin-bound, immune to lookalike domains). | Loan Officers, Auditors, IT Ops |
| **Email Client Controls** | Enable **External Sender Warning Banners** and a one-click **"Report Phish"** button routed to IT Operations. | All Staff |
| **Policy & Training** | Establish a clear rule (*"IT Ops will never ask for your password or OTP via email/chat"*) and run brief quarterly awareness refreshers. | All Staff |
| **Customer Smishing Defence (Lab 13)** | Because SecureVault's 500 customers apply from their phones, include an in-app security banner & onboarding SMS warning customers never to share OTPs or click unverified loan-approval links sent via SMS. | Customers |

---

## 5. Informed Consent Form Template (Signed Prior to Exercise)

> **CSC232 Information Security — Controlled Phishing Exercise Consent**  
> I, ________________________ (Roll No: ________________), voluntarily consent to participate as a team member in SecureVault's controlled, local-only phishing-awareness simulation for our CSC232 Final Lab Project.  
> I understand that:  
> 1. The exercise runs solely on our local lab network and targets only consenting teammates.  
> 2. No real passwords or personal credentials will be stored or logged by the simulation server.  
> 3. Only anonymized behavioral metrics (opened/clicked/submitted/reported) will appear in our project report.  
> **Signature:** ________________________ &nbsp;&nbsp; **Date:** ____________
