# bankshield-ai v0.8.0 — Phase 1+2 Final

Phase 1 and Phase 2 get their final upgrade. Synthetic data only —
defensive prototype, not production banking software.

## Phase 1 Final — detection quality
- **Accuracy tuning (rule version 4.0.0):** weak signals re-weighted
  (time anomaly, new-payee-recent, low velocity, mild amount anomaly)
  so everyday behaviour escalates less.
- **False-positive guardrails:** trusted pattern (known device + known
  payee + usual hours + near-median amount) capped at ALLOW band;
  weak-signals-only capped at STEP_UP, never HOLD. Critical signals
  (maker-checker same device, deepfake, blocklisted IP, cooling,
  channel limit, SIM-swap, credential stuffing) are never dampened.
- **Explainability report per decision:** summary, top reasons, score
  breakdown with critical flags, decision bands, recommended action,
  guardrails applied, rule version.
- **Rule versioning:** `GET /api/v1/rules` — current rule version,
  changelog back to 1.0.0, decision bands, guardrail list. Every
  decision carries its `rule_version`.

## Phase 2 Final — reliability
- **SSE reconnect/resume:** `Last-Event-ID` header or
  `?last_event_id=` replays missed events, `replay_gap` event when the
  client fell behind retained history, replay/live dedupe. Dashboard
  auto-reconnects with exponential backoff and resumes from last id.
- **Webhook retry queue:** exponential backoff
  (`BANKSHIELD_WEBHOOK_MAX_ATTEMPTS`, `BANKSHIELD_WEBHOOK_BASE_DELAY`),
  dead-letter log (`webhook_dead_letters`) + audit entry on exhaustion,
  visible in webhook status.
- **Incident export completeness:** completeness percent, sections
  present/missing, counts, webhook dead letters, audit-chain validity,
  rule version/changelog, event-bus state — in JSON, Markdown and PDF.
- **Dashboard reliability:** resume-aware live feed, backoff reconnect,
  gap-triggered refresh.

## Verification
- 100 tests passing (92 previous + 8 new v0.8)
- Demo: 1,113 attempted · detection at transaction #1 ·
  100% synthetic amount protected · normal traffic 0 held/blocked
