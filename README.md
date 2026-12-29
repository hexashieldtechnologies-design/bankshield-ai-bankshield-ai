# bankshield-ai — Real-Time Bank Fraud Firewall

**Paisa jaane se pehle transaction roko.** A defensive prototype that scores
bank logins and transactions in real time, explains every score, and responds
— allow, step-up, hold, or block — before money leaves.

> ⚠️ **Honest status:** This is a **prototype built on synthetic data only**.
> No real bank system is connected, scanned, or touched. It demonstrates the
> defence pattern end-to-end; it is not production banking software and makes
> no compliance claims.

## Why

In December 2026, Indian banks reported back-to-back cyber incidents:
compromised customer credentials, automated bot traffic flooding internet
banking, suspicious cloud activity, and — in the largest disclosed case —
about **₹92.54 crore moved through 1,113 unauthorised transactions**, with
questions raised about maker-checker and OTP controls.

The lesson: attackers often don't break the wall — they **log in like a real
user, approve like a real officer, and transfer like a real customer**, only
faster, in bulk, and to mule accounts. The fraud is visible in *behaviour*.
bankshield-ai watches that behaviour.

## What it detects

| Layer | Signals |
|---|---|
| **Login & device** | New device, foreign login, impossible travel, failed-login bursts, OTP fatigue |
| **AI-bot attacks** | Credential stuffing (one IP, many accounts), bot/API request rate, headless-browser fingerprint |
| **Transaction** | Velocity (count + amount), amount anomaly vs account baseline, new-beneficiary-immediate-large, structuring (just-below-threshold splitting), dormant-account wake-up, time anomaly |
| **Maker-checker integrity** | Same device/IP for maker + checker → **auto-hold**, instant approvals |
| **Adaptive AI fraud** | Many payees + varying amounts in minutes, mule fan-in graph |
| **AI-attack flags** | Deepfake-approval suspicion → auto-hold + call-back, prompt-injection attempts |
| **ML anomaly (v0.2)** | Pure-stdlib isolation forest vs account baseline, capped assist signal with unusual-feature explanation |
| **Mule graph (v0.2)** | Fan-in/fan-out, forwarding chains, rapid pass-through, shared device/IP infrastructure |
| **Behaviour profiles (v0.2)** | Baselines learned only from ALLOWed transactions (attack cannot poison them quickly) |
| **Live feed (Phase 2)** | SSE event stream: scores, alert actions, demo runs in real time |
| **Velocity counters (Phase 2)** | Persistent account/payee/IP windows, SQLite default, Redis-ready |
| **Signed webhooks (Phase 2)** | HMAC-SHA256 alert notifications, env-configured, delivery log |
| **Incident export (Phase 2)** | JSON + Markdown draft report for analyst review |
| **RBAC (Phase 2 Upgrade v0.4)** | viewer / analyst / admin API keys from env, legacy key = admin |
| **Case management (v0.4)** | Link alerts into cases, assign/escalate/close with audit |
| **Threat intel (v0.4)** | Local IP/CIDR blocklist import + check, blocklisted-IP signal |
| **Geo-velocity (v0.4)** | Haversine impossible-travel speed check on login |
| **Customer notifications (v0.4)** | Hold/block/step-up templates (EN + Hinglish), preview only |
| **Feedback loop (v0.4)** | Analyst confirm/release adjusts signal weights ±1, clamped ±5, audited |
| **Multi-tenant isolation (Phase 3 v0.5)** | `X-Tenant-Id` scoping: decisions/alerts/cases/profiles/velocity/graph never cross banks |
| **Channel risk profiles (v0.5)** | UPI / IMPS / NEFT / RTGS / card limits, velocity norms, RTGS call-back signal |
| **SIM-swap + device change (v0.5)** | Recent SIM/device change, SIM+device combo (account-takeover pattern), auto-hold on high value |
| **Beneficiary cooling (v0.5)** | Per-channel new-payee cooling window + cap, enforced HOLD above cap |
| **Customer risk profile (v0.5)** | Risk rating + KYC + account age + dormancy score with recommendation |
| **Graph export + PDF (v0.5)** | Mule network JSON export + dashboard SVG visualization, stdlib PDF incident report |
| **SDK + OpenAPI examples (v0.5)** | Stdlib Python client (`sdk/`), schema examples in `/docs`, `docs/openapi-examples.md` |
| **WAF + security headers (Phase 3 Upgrade v0.6)** | SQLi/XSS/traversal/command/SSRF pattern blocking with audit, CSP/nosniff/frame-deny/HSTS headers, request IDs |
| **Field encryption vault (v0.6)** | Sensitive synthetic fields encrypted at rest (Fernet when `cryptography` installed, else stdlib HMAC authenticated encryption), env key, masked listing, audited reveal |
| **MFA + device binding (v0.6)** | OTP simulation (hashed, 5-min expiry, 3 attempts, lockout), device binding/revoke, signed expiring revocable session tokens |
| **Audit hash chain (v0.6)** | Every audit entry hash-linked to the previous; tamper/delete detection via verify endpoint |
| **Backup/restore (v0.6)** | Checksummed JSON export/import, tampered backup refused, vault stays encrypted |
| **Pentest checklist (v0.6)** | `docs/pentest-checklist.md` — authorized own-deployment testing only, automated in tests |
| **Adaptive AI defence (Phase 4 v0.9)** | Attacker behaviour profiling (hashed fingerprints, tactic classification), adaptive per-tenant/channel thresholds, deepfake/voice-approval risk simulation, banking-chatbot prompt-injection guard, privacy-preserving federated-learning simulation, graph risk propagation, response playbooks with analyst approval, red-team simulation scenarios |
| **Phase 1+2 Final (v0.8)** | Rule v4.0.0 tuning, false-positive guardrails, explainability report, rule versioning endpoint, SSE resume/replay, webhook retry + dead-letter, incident completeness, dashboard reconnect |
| **Phase 3 Final (v0.7)** | API v1 stability freeze, `pyproject.toml` package-ready (not PyPI-published), `bankshield` CLI, config validation, `/ready`, graceful errors, request tracing, docs pages, load test |

## Response engine

| Score | Decision |
|---|---|
| 0–39 | ✅ Allow |
| 40–64 | 🔐 Step-up (extra OTP / biometric / call-back) |
| 65–84 | ⏸️ Hold for analyst review |
| 85–100 | 🛑 Block + SOC alert |

Every decision returns the exact signals that fired — **explainable first,
no black-box blocks**.

## Demo: the 1,113-transaction replay

```bash
python demo.py
```

Replays the December-2026 pattern on synthetic data: compromised session →
fresh beneficiaries → maker+checker on the same device → 1,113 rapid split
transfers. Current result: **detection at transaction #1** (same-device
maker-checker is a critical signal), **100% of the attempted ₹83.57 crore
(synthetic) held/blocked**, and 0 blocks on normal vendor traffic.

## Screenshots

Dashboard, demo-result, AI-attack scenarios and test-result screenshots
are shared with the release notes. Run the demo and open the dashboard
locally to see the live black-gold SOC view with score-distribution and
top-signal charts (auto-refresh, no external assets).

## Quickstart

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --reload
# Dashboard: http://localhost:8000/   API docs: http://localhost:8000/docs
```

Run tests (115 tests):

```bash
.venv/bin/python -m pytest -q
```

Docker:

```bash
BANKSHIELD_API_KEY=<your-own-key> docker compose up --build
# Dashboard: http://localhost:8000/
```

Deploy on Render: `render.yaml` is included (health check
`/api/v1/health`); set `BANKSHIELD_API_KEY`, `BANKSHIELD_WEBHOOK_URL`
and `BANKSHIELD_WEBHOOK_SECRET` in the Render dashboard — secrets are
never committed. Note: SQLite on the free tier is ephemeral.

**RBAC (v0.4):** set `BANKSHIELD_VIEWER_API_KEY` (read-only),
`BANKSHIELD_ANALYST_API_KEY` (alert/case actions, threat-intel import,
incident export) and/or `BANKSHIELD_ADMIN_API_KEY` (demo, scenarios,
webhook test, feedback reset). Legacy `BANKSHIELD_API_KEY` still works
as admin. Keys live only in env — never hardcode or share them. No keys
= local demo mode, and `/api/v1/health` reports `rbac_enabled: false`
honestly. Every endpoint is rate-limited per IP
(`BANKSHIELD_RATE_LIMIT_PER_MIN`, default 300).

Database: SQLite by default (`BANKSHIELD_DB` or
`BANKSHIELD_DATABASE_URL=sqlite:///...`). A `postgresql://` URL is
parsed by the database abstraction (Postgres-ready: placeholder
translation included), but the optional `psycopg` driver and a live
Postgres integration test are **not** bundled/claimed yet — health
reports `verified: false` for Postgres until that test exists.

Benchmark (synthetic, single process, 200-account warm-up):
`python benchmark.py` → 2000 transactions, 5770.0 txn/s, avg 0.169 ms, p95 0.21 ms. First score per account also fits its anomaly model (cold cost excluded by warm-up).

## API

```
GET  /                              SOC dashboard (black-gold)
GET  /api/v1/health
POST /api/v1/events/login           score a login attempt
POST /api/v1/transactions/score     score + decision, with reasons
POST /api/v1/beneficiaries/check    new-payee cooling / mule check
POST /api/v1/maker-checker/verify   approval-pair integrity check
GET  /api/v1/alerts                 SOC alert queue (admin)
GET  /api/v1/alerts/{id}            alert detail + notes + SLA (admin)
POST /api/v1/alerts/{id}/action     release/confirm_fraud/freeze/assign/escalate/note (admin)
GET  /api/v1/accounts/{id}/risk     learned behaviour profile + recent decisions
GET  /api/v1/graph/mule-suspects    mule-graph suspects with reasons
GET  /api/v1/graph/summary          graph size + suspect count
GET  /api/v1/stats/series           chart data (histogram, top signals)
GET  /api/v1/audit                  analyst audit log (admin)
POST /api/v1/demo/run               1,113-transaction simulation (admin)
GET  /api/v1/scenarios              list AI-attack scenarios
POST /api/v1/scenarios/run          run all scenarios (admin)
POST /api/v1/scenarios/{name}/run   credential_stuffing / deepfake_approval /
                                    prompt_injection / adaptive_fraud / mule_network
GET  /api/v1/events/stream          SSE live feed (?once=1 = snapshot)
GET  /api/v1/events/history         buffered recent events
GET  /api/v1/velocity/{account}     persistent velocity counters
GET  /api/v1/webhooks/status        webhook config + delivery log (admin)
POST /api/v1/webhooks/test          send signed test webhook (admin)
GET  /api/v1/incident/report.json   incident report draft (admin)
GET  /api/v1/incident/report.md     incident report Markdown (analyst)
GET  /api/v1/auth/whoami            current RBAC role for X-API-Key
GET  /api/v1/cases                  case list (viewer)
POST /api/v1/cases                  create case + link alerts (analyst)
GET  /api/v1/cases/{id}             case detail + linked alerts (viewer)
POST /api/v1/cases/{id}/alerts/{alert_id}  link alert (analyst)
POST /api/v1/cases/{id}/action      close/reopen/assign/escalate/note (analyst)
GET  /api/v1/threat-intel           blocklist entries (viewer)
POST /api/v1/threat-intel/import    import local IP/CIDR list (analyst)
GET  /api/v1/threat-intel/check/{ip}  blocklist check (viewer)
GET  /api/v1/notifications/templates  customer templates (preview only)
POST /api/v1/notifications/preview  render hold/block/step-up message
GET  /api/v1/feedback/weights       learned signal adjustments (viewer)
POST /api/v1/feedback/reset         reset feedback weights (admin)
GET  /api/v1/security/status        WAF/encryption/MFA/audit-chain status (viewer)
GET  /api/v1/security/waf/events    WAF block log + summary (analyst)
GET  /api/v1/security/audit-chain/verify  audit tamper check (analyst)
POST /api/v1/security/vault         store synthetic secret encrypted (analyst)
GET  /api/v1/security/vault         masked vault listing (viewer)
GET  /api/v1/security/vault/{id}/reveal  decrypt synthetic value (admin, audited)
POST /api/v1/mfa/challenge          OTP challenge simulation (device binding)
POST /api/v1/mfa/verify             verify OTP -> bind device + session token
GET  /api/v1/mfa/devices            bound devices (viewer)
POST /api/v1/mfa/devices/revoke     revoke device binding (admin)
POST /api/v1/sessions/verify        verify signed session token
POST /api/v1/sessions/revoke        revoke session (admin)
GET  /api/v1/security/backup/export checksummed backup JSON (admin)
POST /api/v1/security/backup/import restore backup, checksum verified (admin)
GET  /api/v1/adaptive/status        Phase 4 adaptive defence status (viewer)
GET  /api/v1/adaptive/attackers     attacker behaviour profiles (viewer)
GET  /api/v1/adaptive/thresholds    per-tenant/channel decision bands
POST /api/v1/adaptive/thresholds/feedback  analyst outcome adapts bands (analyst)
POST /api/v1/adaptive/deepfake/assess  voice/video approval risk simulation
POST /api/v1/chatbot/guard          prompt-injection guard for chatbot input
GET  /api/v1/federated/status       federated simulation status (viewer)
POST /api/v1/federated/updates      submit aggregate deltas only (analyst)
POST /api/v1/federated/aggregate    aggregate cohort with noise (admin)
POST /api/v1/federated/simulate     synthetic federated round (admin)
GET  /api/v1/graph/risk-propagation mule risk propagated to neighbours
GET  /api/v1/playbooks              response playbooks (viewer)
POST /api/v1/playbooks/runs         create run, pending approval (analyst)
POST /api/v1/playbooks/runs/{id}/approve  approve + simulated execution (analyst)
POST /api/v1/playbooks/runs/{id}/reject   reject run (analyst)
```

Example response:

```json
{
  "transaction_id": "ATK-0001",
  "score": 100,
  "decision": "BLOCK",
  "signals": [
    {"rule": "maker_checker_same_device", "weight": 35,
     "detail": "Maker and checker approved from the same device fingerprint"},
    {"rule": "new_beneficiary_immediate_large", "weight": 20,
     "detail": "Payee added 3 minutes ago, first transfer Rs.835,243"}
  ]
}
```

## Architecture

WAF + security-headers middleware → FastAPI core → explainable rule engine + pure-stdlib isolation-forest
anomaly assist (capped, explained, never the sole blocker) + mule-graph
analysis + persistent velocity counters (SQLite, Redis-ready interface)
+ SSE event bus + signed webhooks → black-gold SOC dashboard with charts,
live feed and wired analyst actions. Decisions/alerts/audit/webhook log
in SQLite. API-key admin auth + per-IP rate limiting. Docker + Render
config included.

## Roadmap

- [x] Phase 1 (v0.1.0) — Core engine: login + transaction scoring, decisions, dashboard, tests
- [x] v0.2.0 — Isolation-forest anomaly assist, mule graph, learned behaviour
      profiles, alert workflow (assign/escalate/notes/SLA), admin API-key auth,
      rate limiting, Docker, charts dashboard, 5 AI-attack scenarios, 28 tests
- [x] Phase 2 (v0.3.0) — SSE live feed, persistent velocity counters
      (Redis-ready), signed webhooks, dashboard analyst actions, incident
      export, Render config, 42 tests
- [x] Phase 2 Upgrade (v0.4.0) — RBAC roles, case management, threat-intel
      blocklist, geo-velocity, customer notification templates, feedback
      loop, benchmark, Postgres-ready DB abstraction, 55 tests
- [x] Phase 3 (v0.5.0) — Multi-tenant bank isolation, channel risk profiles
      (UPI/IMPS/NEFT/RTGS/card), SIM-swap/device-change signals, beneficiary
      cooling enforcement, customer risk profile, mule graph export +
      dashboard visualization, PDF incident export, Python SDK, OpenAPI
      examples, 67 tests
- [x] Phase 3 Upgrade (v0.6.0) — Enterprise security layers: WAF +
      security headers, field-encryption vault, MFA simulation + device
      binding, signed sessions, audit hash chain, backup/restore,
      pentest checklist, 84 tests
- [x] Phase 3 Final (v0.7.0) — API freeze, package-ready pyproject + CLI,
      config validation, readiness, tracing/errors, docs, load test, 92 tests
- [x] Phase 1+2 Final (v0.8.0) — guardrails + explainability + rule
      versioning, SSE resume, webhook retry/dead-letter, incident
      completeness, 100 tests
- [x] Phase 4 (v0.9.0) — Adaptive AI defence: attacker profiling,
      adaptive thresholds, deepfake/voice guard, chatbot prompt-injection
      guard, federated-learning simulation, graph risk propagation,
      analyst-approved playbooks, red-team scenarios, 115 tests
- [ ] Phase 5 — Live demo deploy verification + hardening

## Limitations (honest list)

- Synthetic data ≠ real fraud. Real attackers adapt; real bank data is noisier.
- AI-attack flags (deepfake, prompt injection) are *inputs* in this prototype —
  a real deployment needs detector services feeding them. Phase 4 voice/
  video and federated learning are transparent simulations, not trained
  models; playbook actions are simulated and need analyst approval.
- False positives hurt real customers, hence hold/step-up before block.
- No real bank integration is attempted without authorisation.

## Author

**Akash Kumar** — BCA Cybersecurity, JAIN College.
Mission: *"Hume India hi nahi, Indians ko bhi protection dena hai."*

If you are a customer and see a transaction you didn't make: call your bank
immediately and report on the national helpline **1930** / cybercrime.gov.in.

## License

MIT — see [LICENSE](LICENSE). Defensive use only — see [SECURITY.md](SECURITY.md).
