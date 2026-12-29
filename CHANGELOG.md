# Changelog

## v0.9.0 — 2026-12-29 (Phase 4: Adaptive AI Defence)
- Attacker behaviour profiling: hashed actor fingerprints, tactic
  classification (credential stuffing, account takeover, mule operator,
  deepfake social engineering, chatbot manipulation, adaptive splitter,
  insider collusion), tenant-scoped, no raw identifiers stored
- Adaptive thresholds per tenant+channel: analyst confirm/release moves
  step-up/hold bands 1 point per 3 same outcomes inside hard bounds;
  block band fixed; engine decisions use adapted bands
- Deepfake/voice-approval risk simulation: voice-clone probability,
  voice/video liveness, lip-sync mismatch signals with auto-hold +
  call-back guidance (detector inputs simulated, no real model)
- Banking-chatbot prompt-injection guard: instruction override, system
  prompt extraction, OTP extraction, transfer/limit bypass, fake
  authority, obfuscation patterns incl. Hinglish; raw input hashed,
  never echoed/stored
- Federated-learning simulation across tenants: aggregate clipped
  weight deltas only, raw-data fields rejected, minimum cohort 3,
  Laplace noise (differential-privacy simulation), poisoning contained
- Graph risk propagation: mule risk decays across neighbours, engine
  signal for payees near mule shapes, propagation endpoint
- Automated response playbooks (6) with mandatory analyst approval;
  execution simulated, audited, webhook on approval
- Red-team simulation scenarios: threshold probing, deepfake voice,
  chatbot injection, federated poisoning, graph layering (defensive,
  synthetic only)
- Dashboard Phase 4 panel, rule version 5.0.0, 115 tests

## v0.8.0 — 2026-12-29 (Phase 1+2 Final)
- Phase 1 Final: rule version 4.0.0 accuracy tuning, false-positive
  guardrails (trusted-pattern + weak-signals-only caps, critical signals
  never dampened), per-decision explainability report, GET /api/v1/rules
  rule versioning + changelog
- Phase 2 Final: SSE reconnect/resume (Last-Event-ID replay, gap event,
  dedupe), webhook retry queue with exponential backoff + dead-letter log,
  incident export completeness (percent/sections/counts/dead letters/
  audit chain), dashboard backoff reconnect with resume
- 100 tests

## v0.7.0 — 2026-12-29 (Phase 3 Final)
- API v1 stability freeze notes (additive changes only; breaking = /api/v2)
- pyproject.toml package-ready + `bankshield` CLI (serve/demo/scenarios/config-check/version); not published to PyPI
- Config validation endpoint + CLI check (issues/warnings, no secret values)
- Health/readiness endpoints, graceful error format, X-Request-Id tracing + process time
- Docs pages: quickstart, architecture, security, API, API stability
- Load test script; velocity SQLite snapshot thread-safety fix
- 92 tests

## v0.6.0 — 2026-12-29 (Phase 3 Upgrade)
- WAF middleware: SQLi/XSS/path-traversal/command-injection/SSRF pattern
  blocking (block/log modes) with audit + live-feed events
- Security headers: CSP, nosniff, frame-deny, referrer/permissions
  policy, HSTS on HTTPS, API no-store, request IDs
- Field-level encryption vault: Fernet when cryptography installed,
  else stdlib HMAC authenticated encryption; env key, masked listing,
  audited admin reveal; transaction sensitive_reference stored encrypted
- MFA simulation: hashed OTP, 5-min expiry, 3 attempts + lockout,
  device binding/revoke, signed expiring revocable session tokens,
  session check on transactions
- Audit hash chain: tamper/delete detection + verify endpoint
- Backup/restore: SHA-256 checksummed export/import, tamper refused
- Dashboard enterprise security panel, pentest checklist docs
- 84 tests

## v0.5.0 — 2026-12-29 (Phase 3)
- Multi-tenant bank isolation via X-Tenant-Id (decisions/alerts/cases/
  profiles/velocity/graph tenant-scoped, cross-tenant = not found)
- Payment channel risk profiles: UPI/IMPS/NEFT/RTGS/card/net+mobile banking
  (limits, velocity norms, RTGS high-value call-back signal)
- SIM-swap + device-change signals, SIM+device combo, high-value auto-hold
- Beneficiary cooling-period enforcement per channel (window + cap -> HOLD)
- Customer risk profile (rating/KYC/account age/dormancy + recommendation)
- Mule graph JSON export + dashboard SVG network visualization
- PDF incident report export (stdlib PDF generator, draft only)
- Python SDK client (stdlib) + example, OpenAPI schema examples + docs
- 67 tests

## v0.4.0 — 2026-12-29 (Phase 2 Upgrade)
- Analyst RBAC: viewer/analyst/admin env API keys (legacy key = admin)
- Case management linking alerts (create/link/assign/escalate/close, audit)
- Threat-intel IP/CIDR blocklist import + check (local file, synthetic sample)
- Geo-velocity impossible-travel check (haversine speed)
- Customer notification templates hold/block/step-up EN+Hinglish (preview only)
- Feedback loop: analyst decisions adjust signal weights, clamped ±5, audited
- Phase 2 hardening: SSE auth accepts any valid role key, incident report
  includes cases/threat-intel/feedback, case/threat-intel events on live feed
- Performance benchmark script + results (5770.0 txn/s synthetic)
- Postgres-ready database URL abstraction (SQLite default verified)
- 55 tests

## v0.3.0 — 2026-12-29 (Phase 2)
- SSE real-time event stream + dashboard live feed
- Persistent velocity counters (SQLite default, Redis-ready interface)
- Signed webhook alert notifications (HMAC-SHA256, env-configured)
- Analyst alert actions wired in dashboard UI
- Incident report export (JSON + Markdown draft)
- Render deployment config (render.yaml, health check, secret prompts)
- 42 tests

## v0.2.0 — 2026-12-29
- Isolation-forest anomaly assist (pure stdlib, capped + explained)
- Mule graph: fan-in/out, chains, rapid pass-through, shared infra
- Behaviour profiles learned from ALLOWed transactions only
- Alert workflow: priority, SLA, assign, escalate, notes, audit log
- Admin API-key auth (env based) + per-IP rate limiting
- Docker + docker-compose (non-root, healthcheck)
- Dashboard charts + live auto-refresh + mule suspects panel
- 5 AI-attack scenarios endpoint; 28 tests

## v0.1.0 — 2026-12-29
- Phase 1 MVP: login + transaction risk engine, maker-checker integrity,
  bot/AI-attack signals, decisions, SOC dashboard, 1,113-txn demo, 14 tests
