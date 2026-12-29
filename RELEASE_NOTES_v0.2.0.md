# bankshield-ai v0.2.0 — ML Anomaly + Mule Graph + Alert Workflow

Defensive bank fraud firewall prototype. **Synthetic data only** — no real
bank system is connected, scanned or touched. Not production banking
software, no compliance claims.

## What's new

- **ML-style anomaly scoring** — pure-stdlib isolation forest trained on
  each account's behaviour baseline. Capped assist signal, always
  explained with the most unusual features; never the sole blocker.
- **Stronger mule graph** — fan-in/fan-out, forwarding chains, rapid
  pass-through detection, shared device/IP infrastructure. Suspects come
  with reasons; victims (pure sources) are not flagged.
- **Learned behaviour profiles** — baselines update only from ALLOWed
  transactions, so an attack in progress cannot poison them quickly.
- **Alert workflow** — priority (P1/P2), SLA due times, assign, escalate,
  analyst notes, terminal-state protection, full audit log.
- **Admin API-key auth** — `BANKSHIELD_API_KEY` env var, `X-API-Key`
  header, constant-time compare, nothing hardcoded. Health endpoint
  reports honestly when auth is disabled (local demo).
- **Rate limiting** — per-IP token bucket on every endpoint.
- **Docker support** — Dockerfile + docker-compose, non-root user,
  healthcheck, persistent volume.
- **Dashboard charts** — score distribution, top signals, mule suspects,
  open/P1 alert cards, 10-second live auto-refresh, no external assets.
- **5 AI-attack scenarios** — credential stuffing (BLOCK 100), deepfake
  approval (HOLD 82, auto-hold), prompt injection (BLOCK 100), adaptive
  fraud (hold/block from transaction #8), mule network (4 suspects).

## Verification

- **28 tests passing** (engine, anomaly ML, mule graph, profiles, auth,
  rate limit, alert workflow, scenarios, API, demo).
- 1,113-transaction synthetic replay: **detection at transaction #1,
  100% of Rs.83.57 crore (synthetic) held/blocked**, 0 blocks on normal
  vendor traffic.
- Live server verified: health, 401 without API key, demo, scenarios,
  stats/series, dashboard.

## Author

Akash Kumar — BCA Cybersecurity, JAIN College.
Mission: *"Hume India hi nahi, Indians ko bhi protection dena hai."*
