# bankshield-ai v0.6.0 — Phase 3 Upgrade: Enterprise Security Layers

Demo hai, lekin architecture real bank level ki. This release adds the
security layers around the fraud engine — because one language/tool
alone never secures a whole bank.

## What's new
- **WAF middleware** — blocks SQLi, XSS, path-traversal,
  command-injection and SSRF-metadata patterns in path/query/headers/
  body (block or log mode), every block audited + streamed to live feed
- **Security headers** — CSP, X-Content-Type-Options, X-Frame-Options,
  Referrer-Policy, Permissions-Policy, HSTS on HTTPS, API no-store,
  X-Request-Id
- **Field-level encryption vault** — sensitive synthetic fields stored
  encrypted (Fernet/AES when `cryptography` is installed, otherwise
  stdlib HMAC authenticated encryption), env-only key, masked listing,
  audited admin reveal; transaction `sensitive_reference` encrypted
- **MFA simulation + device binding** — 6-digit OTP stored as salted
  HMAC hash, 5-minute expiry, 3 attempts then lockout, single use;
  successful verify binds the device and issues a signed, expiring,
  revocable session token; transactions validate presented sessions
- **Audit hash chain** — every audit entry hash-linked to the previous;
  editing/deleting a row breaks verification (`broken_at_id` reported)
- **Backup/restore** — SHA-256 checksummed JSON export/import; a
  tampered backup is refused; vault values stay encrypted in backups
- **Dashboard security panel** — WAF/encryption/MFA/audit-chain status,
  verify-chain + backup-export buttons
- **Pentest checklist** — `docs/pentest-checklist.md`, authorized
  own-deployment testing only, automated in the test suite

## Verification
- 84 tests passing (67 previous + 17 new v0.6 security tests)
- Demo unchanged: 1,113 attempted, detection at transaction #1,
  100% synthetic amount protected

## Honest limits
Synthetic data only, defensive prototype — not production banking
software, no compliance claims. Pattern WAF ≠ managed WAF; stdlib
encryption ≠ KMS/HSM; OTP delivery is simulated (no SMS/email sent;
OTP shown only with `BANKSHIELD_MFA_DEMO_MODE=true`).
