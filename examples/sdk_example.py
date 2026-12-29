"""Run: uvicorn app.main:app --port 8000, then python examples/sdk_example.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdk.bankshield_client import BankShieldClient  # noqa: E402

client = BankShieldClient(
    os.environ.get("BANKSHIELD_URL", "http://localhost:8000"),
    tenant_id="demo-bank",
    api_key=os.environ.get("BANKSHIELD_API_KEY") or None)

print(client.health())
decision = client.score_transaction(
    transaction_id="SDK-TXN-1", from_account="ACC-DEMO-1",
    to_account="ACC-DEMO-2", amount=75000, channel="upi",
    beneficiary_added_minutes_ago=20, sim_changed_hours_ago=5)
print(decision["decision"], decision["score"],
      [s["rule"] for s in decision["signals"]])
print(client.customer_risk_profile("ACC-DEMO-1"))
print(client.graph_export()["summary"])
