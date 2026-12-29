# bankshield-ai v0.9.0 — Phase 4: Adaptive AI Defence

Defensive bank fraud firewall **prototype — synthetic data only**. No
real bank system is connected, scanned, or touched. Detector inputs
(voice clone, liveness, federated updates) are transparent simulations,
not trained models or real customer data.

## What's new

- **Attacker behaviour profiling** — hashed actor fingerprints (no raw
  IP/device/account stored), tactic classification: credential
  stuffing, account takeover, mule operator, deepfake social
  engineering, chatbot manipulation, adaptive splitter, insider
  collusion. Tenant-scoped profiles with recommended response.
- **Adaptive thresholds** per tenant + channel — analyst
  confirm-fraud/release outcomes move step-up/hold bands slowly
  (1 point per 3 same outcomes) inside hard bounds; block band fixed.
  Engine decisions use the adapted bands and report them.
- **Deepfake / voice-approval risk simulation** — voice-clone
  probability, voice/video liveness and lip-sync mismatch signals;
  high risk auto-holds with human call-back guidance. Never approve
  high-value transfers on voice alone.
- **Banking-chatbot prompt-injection guard** — instruction override,
  system-prompt extraction, OTP extraction, transfer/limit bypass,
  fake authority and obfuscation patterns, including Hinglish attempts.
  Raw input is hashed, never echoed or stored; normal queries pass.
- **Federated-learning simulation** across tenant banks — aggregate
  clipped weight deltas only, raw-data fields rejected, minimum cohort
  of 3 tenants, Laplace noise (differential-privacy simulation).
  A poisoning tenant submitting extreme deltas is contained by clipping.
- **Graph risk propagation** — mule-network risk decays across
  neighbours, so fresh accounts near a collector inherit review risk;
  engine signal + propagation endpoint.
- **Automated response playbooks** (6: credential stuffing, account
  takeover, deepfake approval, mule network, chatbot manipulation,
  insider collusion) — recommendation is automatic, **execution
  requires analyst approval** and is simulated + audited.
- **Red-team simulation scenarios** (defensive, synthetic only):
  threshold probing, deepfake voice, chatbot injection, federated
  poisoning, graph layering.
- Dashboard Phase 4 panel, rule version **5.0.0**.

## Verification

- **115 tests passing** (100 previous + 15 new Phase 4 tests)
- Demo replay unchanged: 1,113 attempted, detection at transaction
  **#1**, **100% protected** (₹83.57 crore synthetic), normal traffic
  0 held / 0 blocked

## Honest limitations

- Voice/video detection and federated learning are simulations over
  synthetic inputs — a real deployment needs trained detector services,
  real privacy engineering review, and regulatory approval.
- Playbook actions are simulated; no real account is frozen.
- Synthetic data only; not production banking software, no compliance
  claims.
