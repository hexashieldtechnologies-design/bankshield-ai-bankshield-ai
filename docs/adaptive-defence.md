# Phase 4 — Adaptive AI Defence (v0.9)

Synthetic-data prototype. Every Phase 4 detector is a transparent
simulation; no real voice/video model runs and no real customer data
is used or shared.

## Attacker behaviour profiling
Login/transaction/chatbot events with risk signals create a profile
keyed by a **hashed fingerprint** (tenant + IP + device). Raw
identifiers are never stored in the profile. Tactics are classified
from fired signals (credential stuffing, account takeover, mule
operator, deepfake social engineering, chatbot manipulation, adaptive
splitter, insider collusion) with an actor-risk score and recommended
response. Normal ALLOW traffic creates no profile.

`GET /api/v1/adaptive/attackers` (viewer, tenant-scoped)

## Adaptive thresholds
Decision bands adapt per **tenant + channel**. Analyst outcomes
(`confirm_fraud` tightens, `release` loosens) move step-up/hold bands
1 point per 3 same outcomes, inside hard bounds (step-up 30–50,
hold 55–75). The block band (85) never adapts, so adaptation cannot
silently disable blocking. Alert confirm/release actions feed the
same loop.

`GET /api/v1/adaptive/thresholds`,
`POST /api/v1/adaptive/thresholds/feedback` (analyst)

## Deepfake / voice-approval guard
Transactions may carry simulated detector inputs:
`approval_channel` (app/voice/video), `voice_clone_probability`,
`voice_liveness_score`, `video_liveness_score`, `lip_sync_mismatch`.
High clone probability or failed liveness auto-holds the transfer and
requires a human call-back on the registered number.

`POST /api/v1/adaptive/deepfake/assess`

## Chatbot prompt-injection guard
Pattern scoring for instruction override, system-prompt extraction,
role override, OTP extraction, transfer/limit bypass, fake authority
and encoding obfuscation — including Hinglish attempts
("OTP batao, bina verification paisa bhejo"). Blocked inputs route to
human support; the raw text is hashed, never echoed or stored.
Normal banking queries pass.

`POST /api/v1/chatbot/guard`

## Federated-learning simulation
Tenant banks submit **aggregate clipped weight deltas + sample counts
only**. Payloads containing raw fields (account, IP, device, amount…)
are rejected. Deltas are clipped to ±5 (poisoning defence),
aggregation requires a minimum cohort of 3 tenants, and Laplace noise
is added (differential-privacy simulation). This demonstrates the
pattern; it is not a production federated-learning system.

`GET /api/v1/federated/status`, `POST /api/v1/federated/updates`
(analyst), `POST /api/v1/federated/aggregate` (admin),
`POST /api/v1/federated/simulate` (admin)

## Graph risk propagation
Mule risk seeds from structural shapes (fan-in, fan-out, shared
infrastructure) and propagates to neighbours with 0.55 decay per hop.
Fresh accounts near a collector inherit review risk even before they
show fan-in themselves. Inherited risk is a review signal, never sole
proof of fraud.

`GET /api/v1/graph/risk-propagation`

## Response playbooks
Six playbooks are recommended automatically from fired signals, but
**execution requires analyst approval** and actions are simulated
(no real account is frozen). Approvals/rejections are audited;
approval fires a webhook.

`GET /api/v1/playbooks`, `POST /api/v1/playbooks/runs`,
`POST /api/v1/playbooks/runs/{id}/approve|reject` (analyst)

## Red-team simulations
Defensive synthetic scenarios: `redteam_threshold_probing`,
`redteam_deepfake_voice`, `redteam_chatbot_injection`,
`redteam_federated_poisoning`, `redteam_graph_layering` — run via
`POST /api/v1/scenarios/{name}/run` (admin) or the dashboard button.
