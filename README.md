# Phishing Email Analysis & SOC Investigation (Splunk)

## 1. Executive Summary
A simulated phishing campaign impersonating internal IT Support was detected targeting corporate employees with an urgent Office 365 password expiration lure. Through static email header forensics and SIEM log correlation in **Splunk**, the investigation identified **three targeted employees** and confirmed **one compromised account** (`priya.patel`), which submitted credentials to a malicious domain.

---

## 2. Tools & Techniques Used
* **Static Email Analysis:** Manual header inspection, HTML link extraction, and sender authentication verification (SPF, DKIM, DMARC).
* **SIEM & Log Correlation:** Splunk Enterprise (SPL queries across Email Gateway and Web Proxy logs).
* **Threat Intelligence & Defanging:** Safe IOC handling (`hxxp://` and `[.]` notation).

---

## 3. Email Forensics & Header Analysis
Inspection of the raw `.eml` artifact revealed multiple indicators of spoofing and credential harvesting:
* **Display Name & Reply-To Spoofing:** The email appeared to come from `support@yourcompany.com`, but the `Reply-To` header directed responses to an external domain (`admin-reset@secure-login-verify.net`).
* **Authentication Failures:** 
  * **SPF:** `fail` (Originating IP `192.0.2.145` is not authorized to send for `yourcompany.com`)
  * **DKIM:** `none` (No cryptographic signature present)
  * **DMARC:** `fail`
* **Social Engineering Lure:** Created artificial urgency ("Password Expires in 2 Hours") to trick users into clicking a malicious hyperlink.

---

## 4.1 Sender Address and Spoofing Analysis

The sender-related email headers were examined to identify possible email spoofing.

| Header | Email Address | Observation |
|---|---|---|
| From | support@yourcompany.com | Appears to be an internal IT support address |
| Return-Path | bounce@marketing-offers-xyz.com | Different external domain |
| Reply-To | admin-reset@secure-login-verify.net | Redirects replies to an external suspicious domain |

**Finding:**

The From address appears to belong to the company's IT support team, but the Return-Path and Reply-To addresses use different external domains.

This inconsistency is a strong phishing indicator and suggests possible sender impersonation.

### Email Authentication Results

The raw email's Authentication-Results header contains:

- SPF: Fail
- DKIM: None
- DMARC: Fail

These results indicate that the email failed SPF and DMARC authentication, and no DKIM signature was reported in the sample.

Note: These are the authentication results recorded in the provided email sample, not an independently verified online header-analyzer result.

---

## 4.2 Suspicious URL Analysis

The HTML content of the suspicious email contains the following hyperlink:

**Displayed Link Text:** `Reset Password Now`

**Actual Destination URL:**

`hxxp://secure-login-verify[.]net`

The link destination uses an external domain that does not match the organization's apparent IT support identity.

**Suspicious Indicators:**

1. The email asks employees to reset their corporate password.
2. The destination domain is different from the company's apparent domain.
3. The link uses HTTP instead of HTTPS.
4. The message creates urgency to encourage immediate clicking.

**Finding:**

The hyperlink is suspicious because it directs users to an external domain associated with the simulated phishing campaign.

The link was inspected as text and was not opened.

---

## 4.3 Attachment Analysis

The provided `suspicious_email.eml` sample was inspected for attachments.

**Observation:**

- No file attachment was found in the provided sample.
- The email uses an HTML hyperlink instead of an attached file.
- The suspicious link is the primary potential delivery mechanism for credential theft.

**Finding:**

No attachment-based threat was identified in this email sample. However, the presence of a suspicious hyperlink indicates a potential credential-phishing attempt.

---

## 4.4 Language, Grammar and Spelling Analysis

The email body was examined for suspicious language and communication patterns.

| Email Content | Observation |
|---|---|
| "URGENT" in the subject | Creates a sense of urgency |
| "Password Expires in 2 Hours!" | Uses a short deadline to pressure the recipient |
| "avoid account lockout" | Creates fear of losing account access |
| "Dear Employee" | Uses a generic greeting |
| "Click below immediately" | Encourages quick action without verification |

**Grammar and Spelling Observation:**

No obvious spelling or grammatical errors were identified in the provided email sample.

However, the generic greeting, threatening language and pressure to act immediately are suspicious communication patterns.

**Finding:**

The email uses social engineering techniques, particularly urgency and fear, to influence employees into clicking a suspicious password-reset link.

---

## 4.5 Summary of Phishing Indicators

The following suspicious indicators were identified during the investigation:

| No. | Phishing Indicator | Evidence |
|---|---|---|
| 1 | Sender Inconsistency | From, Return-Path and Reply-To use different domains |
| 2 | SPF Failure | SPF authentication failed |
| 3 | DKIM Missing | No DKIM signature reported |
| 4 | DMARC Failure | DMARC authentication failed |
| 5 | Suspicious URL | External password-reset destination |
| 6 | Urgent Language | Password expires in 2 hours |
| 7 | Social Engineering | Threat of account lockout |
| 8 | Generic Greeting | "Dear Employee" |
| 9 | Attachment Analysis | No attachment identified |

**Final Assessment:**

Based on the email headers, authentication results, suspicious hyperlink and social engineering techniques, the sample exhibits multiple characteristics of a phishing email.

The email should be treated as suspicious and reported to the appropriate security team.

---

### 4.6 Online Email Header Analyzer

**Tool Used:** MXToolbox Email Header Analyzer

**Purpose:** To examine the email headers and review sender authentication information.

**Observed Results in the Original Email:**
- SPF: Fail
- DKIM: None
- DMARC: Fail

**Additional Header Indicators:**
- Different From and Return-Path domains.
- Suspicious Reply-To address.
- Reported originating IP: 192.0.2.145.

**Conclusion:**

The email contains multiple indicators of possible sender spoofing and phishing.

**Evidence:** `screenshots/email-header-analysis.png`

Note: The authentication values above are from the supplied email sample. Update this section with the actual independent analyzer findings after performing the online analysis.


---

## 5. SIEM Threat Hunting & Scoping (Splunk)

### A. Email Blast Radius (Email Gateway Logs)
To determine how many employees received the phishing email, the following SPL query was executed:
```spl
index="phishing_lab" subject="*Password Expires*" | table timestamp, sender, recipient, action
```
* **Findings:** Three employees were targeted. Two emails were delivered (`rahul.sharma` and `priya.patel`), and one was blocked (`amit.verma`).

![Splunk Email Scope](splunk_email_scope.png)

### B. User Interaction & Compromise Assessment (Web Proxy Logs)
To check if any recipient clicked the malicious link, proxy traffic was queried for the phishing domain:
```spl
index="phishing_lab" url="*secure-login-verify.net*" | table timestamp, user, src_ip, url
```
* **Findings:** User **`priya.patel`** (`10.0.1.22`) visited the phishing URL and subsequently accessed `/office365/submit-password`, confirming credential compromise.

![Splunk Proxy Investigation](splunk_proxy_click.png)

---

## 6. Containment & Remediation Actions
1. **Account Lockdown:** Immediately reset Active Directory / Office 365 credentials for `priya.patel` and revoked all active session tokens.
2. **Email Purge:** Quarantined and deleted the malicious message from the inboxes of `rahul.sharma` and `priya.patel`.
3. **Network Blocking:** Added `secure-login-verify[.]net` and IP `192.0.2[.]145` to the corporate firewall and secure web gateway blocklists.
4. **User Awareness:** Notified targeted staff and enforced Multi-Factor Authentication (MFA) verification on affected accounts.

