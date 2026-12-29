# bankshield-ai v0.1.0 — Phase 1 MVP

First working release of the defensive bank fraud firewall prototype.
**Synthetic data only — no real bank system is connected.**

## Highlights
- FastAPI core with explainable risk scoring (every decision lists its signals)
- Login/device guard: new device, impossible travel, OTP fatigue
- AI-attack signals: credential-stuffing bot detection, bot/API rate,
  headless-browser fingerprint, adaptive fraud pattern, deepfake-approval
  auto-hold, prompt-injection flag
- Transaction rules: velocity, amount anomaly, new-beneficiary cooling,
  structuring, dormant-account wake-up, mule fan-in
- Maker-checker integrity: same device/IP approval → auto-hold
- Response engine: Allow / Step-up / Hold / Block with SOC alerts + audit
- Black-gold SOC dashboard with one-click 1,113-transaction simulation
- Demo result: detection at transaction #1, 100% of synthetic attempted
  amount held/blocked, 0 blocks on normal vendor traffic
- 14 tests passing (engine rules, API, demo scenario)

## Run it
```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --reload   # dashboard at http://localhost:8000/
python demo.py                            # 1,113-transaction replay
```

Built by Akash Kumar (BCA Cybersecurity, JAIN College) after the December
2026 Indian bank cyber incidents. Defensive prototype — paisa jaane se
pehle transaction roko.
