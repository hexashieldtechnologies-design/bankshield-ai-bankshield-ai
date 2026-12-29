# Contributing

Thanks for helping protect people from bank fraud.

## Rules
- **Synthetic data only.** Never commit real account numbers, customer data,
  live scam links, or credentials. Use generated examples like `CORP-SYNTH-001`.
- **Defensive only.** No offensive features, no scanning of external systems.
- **Explainable decisions.** Every new rule must emit a named signal with a
  human-readable detail — no black-box scoring.
- **Hold before block.** Prefer step-up/hold paths that protect customers
  without locking out legitimate users.
- Add a test for every rule: it fires on the attack pattern and stays silent
  on normal behaviour (`tests/test_engine.py`).
- Keep the honest prototype/synthetic labelling in README and dashboard.

## Setup
```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q
.venv/bin/uvicorn app.main:app --reload
```
