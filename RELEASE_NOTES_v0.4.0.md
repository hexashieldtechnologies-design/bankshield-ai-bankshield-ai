# bankshield-ai v0.4.0 — Phase 2 Upgrade

Phase 2 (live feed / webhooks / incident export) hardened and upgraded.
Defensive prototype, synthetic data only — not production banking software.

## What's new
- **Analyst RBAC** — viewer / analyst / admin roles via env API keys
  (`BANKSHIELD_VIEWER_API_KEY`, `BANKSHIELD_ANALYST_API_KEY`,
  `BANKSHIELD_ADMIN_API_KEY`); legacy `BANKSHIELD_API_KEY` = admin.
  No hardcoded secrets; no keys = local demo mode, reported honestly.
- **Case management** — create cases, link alerts, assign/escalate/
  close/reopen, full audit trail, dashboard case panel.
- **Threat-intel blocklist** — import a local IP/CIDR list, check IPs,
  blocklisted-IP signal in login + transaction scoring (auto-hold).
  Synthetic sample in `data/threat_intel_sample.txt`.
- **Geo-velocity** — haversine impossible-travel speed check on login
  (caller-supplied coordinates, no external geolocation calls).
- **Customer notifications** — hold/block/step-up templates in English
  + Hinglish with OTP-safety warning and 1930 helpline. Preview only;
  the prototype never sends SMS/email.
- **Feedback loop** — analyst confirm_fraud/freeze/release adjusts the
  alert's signal weights by ±1, clamped to ±5, every change audited;
  admin can reset. Learned weights shown in dashboard + API.
- **Phase 2 hardening** — SSE live feed accepts any valid role key and
  streams case/threat-intel/feedback events; incident report now
  includes cases, threat intel and feedback weights.
- **Benchmark** — `python benchmark.py` (synthetic): see
  `benchmark_results.json` for throughput/latency percentiles.
- **Postgres-ready DB abstraction** — `BANKSHIELD_DATABASE_URL`
  parsing + placeholder translation; SQLite remains the verified
  default, Postgres needs optional `psycopg` + integration test.

## Verification
- 55 tests passing
- Demo: 1,113 attempted, detection at transaction #1, 100% synthetic
  amount protected, normal traffic 0 held/blocked
