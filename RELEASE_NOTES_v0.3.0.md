# bankshield-ai v0.3.0 — Phase 2: Live Feed + Webhooks + Incident Export

Phase 2 upgrade of the defensive bank fraud firewall prototype.
**Synthetic data only — prototype, not production banking software.**

## What's new
- **Real-time SSE live feed** (`GET /api/v1/events/stream`): login/transaction
  scores, alert actions and demo runs stream to the dashboard instantly
  (EventSource, heartbeat, history snapshot; `?once=1` for tests).
- **Persistent velocity counters** with a Redis-ready interface
  (`BANKSHIELD_VELOCITY_BACKEND=sqlite|memory|redis`): account/payee/IP
  10-minute and 1-hour count+amount windows, returned with every score.
- **Signed webhook alerts** (`BANKSHIELD_WEBHOOK_URL` +
  `BANKSHIELD_WEBHOOK_SECRET`): HMAC-SHA256 `X-BankShield-Signature`,
  best-effort delivery, every attempt logged. No hardcoded URL/secret.
- **Analyst dashboard actions wired**: assign / escalate / release /
  confirm fraud / freeze directly from the alert queue UI, plus live
  feed panel, webhook status and incident export buttons.
- **Incident report export**: `GET /api/v1/incident/report.json` and
  `.md` (draft, human review required, no compliance claims).
- **Render deployment config** (`render.yaml`): health check, env vars,
  secrets prompted via dashboard (`sync: false`), never committed.
- **42 tests passing** (14 new Phase 2 tests).

## Demo (unchanged, verified)
1,113 attempted · detection at transaction #1 · 100% of ₹83.57 crore
(synthetic) protected · normal traffic 0 blocked / 0 held.

## Honest limitations
Synthetic data only; no real bank integration; SQLite on Render free tier
is ephemeral; Redis backend needs the optional `redis` package.
