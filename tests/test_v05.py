"""v0.5 Phase 3 tests: multi-tenant isolation, channel profiles,
SIM-swap, beneficiary cooling, customer risk, graph export, PDF,
SDK client, OpenAPI examples."""
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.channels import channel_profile, cooling_enforcement, normalize_channel
from app.engine import AccountProfile, RiskEngine, TxnEvent
from app.graph import MuleGraph
from app.main import app
from app.pdf_report import markdown_to_pdf
from app.store import Store
from app.tenancy import normalize_tenant
from sdk.bankshield_client import BankShieldClient

client = TestClient(app)
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def txn(**kw):
    base = dict(transaction_id="V5-1", from_account="ACC-V5",
                to_account="ACC-PAYEE", amount=5000, ts=NOW, channel="upi")
    base.update(kw)
    return TxnEvent(**base)


def test_tenant_normalization():
    assert normalize_tenant(None) == "default-bank"
    assert normalize_tenant(" Demo-Bank ") == "demo-bank"
    try:
        normalize_tenant("bad tenant!")
        raise AssertionError("should reject")
    except ValueError:
        pass
    bad = client.post("/api/v1/transactions/score",
                      headers={"X-Tenant-Id": "bad tenant!"},
                      json={"transaction_id": "BAD-T", "from_account": "A",
                            "to_account": "B", "amount": 100})
    assert bad.status_code == 422


def test_store_tenant_isolation():
    store = Store()
    store.save_decision("ISO-1", "ACC-1", 900_000, 95, "BLOCK", [],
                        tenant_id="bank-a")
    store.save_decision("ISO-2", "ACC-1", 1000, 5, "ALLOW", [],
                        tenant_id="bank-b")
    assert store.stats("bank-a")["blocked"] == 1
    assert store.stats("bank-b")["blocked"] == 0
    assert len(store.alerts(tenant_id="bank-a")) == 1
    assert store.alerts(tenant_id="bank-b") == []
    alert_id = store.alerts(tenant_id="bank-a")[0]["id"]
    # Cross-tenant access must look like "not found", never leak
    assert store.alert_detail(alert_id, "bank-b") is None
    assert store.alert_action(alert_id, "freeze", tenant_id="bank-b") is None
    assert store.recent_decisions(10, "bank-b")[0]["transaction_id"] == "ISO-2"
    case = store.create_case("Bank A case", tenant_id="bank-a")
    assert store.case_detail(case["id"], "bank-b") is None
    assert store.cases(tenant_id="bank-b") == []


def test_api_tenant_isolation():
    scored = client.post("/api/v1/transactions/score",
                         headers={"X-Tenant-Id": "iso-bank-a"},
                         json={"transaction_id": "ISO-API-1",
                               "from_account": "ACC-ISO", "to_account": "ACC-X",
                               "amount": 900000, "channel": "rtgs",
                               "maker_device": "d1", "checker_device": "d1",
                               "maker_id": "m", "checker_id": "c"})
    assert scored.status_code == 200
    assert scored.json()["tenant_id"] == "iso-bank-a"
    stats_a = client.get("/api/v1/stats",
                         headers={"X-Tenant-Id": "iso-bank-a"}).json()
    stats_b = client.get("/api/v1/stats",
                         headers={"X-Tenant-Id": "iso-bank-b"}).json()
    assert stats_a["total"] >= 1 and stats_b["total"] == 0
    decisions_b = client.get("/api/v1/decisions",
                             headers={"X-Tenant-Id": "iso-bank-b"}).json()
    assert decisions_b == []
    tenants = client.get("/api/v1/tenants").json()
    assert tenants["multi_tenant"] if "multi_tenant" in tenants else True
    assert "iso-bank-a" in tenants["active_engines"]


def test_channel_profiles():
    assert normalize_channel("UPI") == "upi"
    assert normalize_channel("credit-card") == "card"
    assert normalize_channel("unknown") == "net_banking"
    channels = client.get("/api/v1/channels").json()["channels"]
    names = {c["channel"] for c in channels}
    assert {"upi", "imps", "neft", "rtgs", "card"} <= names
    assert channel_profile("upi")["max_amount"] < channel_profile("rtgs")["max_amount"]


def test_channel_limit_and_rtgs_signal():
    engine = RiskEngine()
    profile = AccountProfile(account_id="ACC-V5", median_amount=500_000,
                             daily_amount_norm=50_000_000,
                             known_devices={"d1"})
    over = engine.score_transaction(
        txn(amount=250_000, channel="upi", device_id="d1"), profile)
    assert "channel_limit_exceeded" in [s["rule"] for s in over["signals"]]
    assert over["decision"] in ("HOLD", "BLOCK")
    rtgs = engine.score_transaction(
        txn(transaction_id="V5-2", amount=2_000_000, channel="rtgs",
            device_id="d1"), profile)
    assert "channel_high_value_rtgs" in [s["rule"] for s in rtgs["signals"]]
    assert rtgs["channel_profile"]["channel"] == "rtgs"


def test_beneficiary_cooling_enforcement():
    enforced = cooling_enforcement("upi", 75_000, 20)
    assert enforced["enforced"] is True and enforced["cooling_active"]
    assert cooling_enforcement("upi", 4_000, 20)["enforced"] is False
    assert cooling_enforcement("upi", 75_000, 300)["cooling_active"] is False
    assert cooling_enforcement("upi", 75_000, None)["enforced"] is False
    engine = RiskEngine()
    profile = AccountProfile(account_id="ACC-V5", median_amount=100_000,
                             daily_amount_norm=10_000_000)
    result = engine.score_transaction(
        txn(amount=75_000, beneficiary_added_minutes_ago=20), profile)
    assert "beneficiary_cooling_period" in [s["rule"] for s in result["signals"]]
    assert result["decision"] in ("HOLD", "BLOCK")
    assert result["cooling"]["enforced"] is True
    check = client.post("/api/v1/beneficiaries/check", json={
        "account_id": "ACC-V5", "payee_account": "ACC-NEW", "amount": 75000,
        "added_minutes_ago": 20, "channel": "upi"}).json()
    assert check["cooling_enforced"] is True and check["risk"] >= 80


def test_sim_swap_and_device_change():
    engine = RiskEngine()
    profile = AccountProfile(account_id="ACC-V5", known_devices={"old-dev"})
    login = engine.score_login(
        account_id="ACC-V5", profile=profile, device_id="new-dev",
        ip="203.0.113.5", sim_changed_hours_ago=6,
        device_changed_hours_ago=6)
    rules = [s["rule"] for s in login["signals"]]
    assert "sim_swap_recent" in rules
    assert "device_change_recent" in rules
    assert "sim_and_device_change" in rules
    result = engine.score_transaction(
        txn(amount=80_000, channel="imps", sim_swap_suspected=True,
            device_id="new-dev"), profile)
    assert "sim_swap_suspected" in [s["rule"] for s in result["signals"]]
    assert result["decision"] in ("HOLD", "BLOCK")


def test_customer_risk_profile():
    risky = AccountProfile(account_id="CUST-1", risk_rating="high",
                           kyc_level="pending", account_age_days=10)
    risk = risky.customer_risk()
    assert risk["customer_risk_band"] == "HIGH"
    assert risk["customer_risk_score"] >= 65
    engine = RiskEngine()
    result = engine.score_transaction(
        txn(from_account="CUST-1", amount=150_000, channel="imps"), risky)
    assert "customer_high_risk_profile" in [s["rule"] for s in result["signals"]]
    api = client.get("/api/v1/customers/CUST-API/risk-profile",
                     headers={"X-Tenant-Id": "demo-bank"}).json()
    assert api["tenant_id"] == "demo-bank"
    assert "customer_risk_band" in api and "recommendation" in api


def test_graph_export():
    graph = MuleGraph()
    for i in range(5):
        graph.record(f"VICTIM-{i}", "MULE-1", 40_000, NOW)
    graph.record("MULE-1", "CONSOLIDATOR", 190_000, NOW)
    export = graph.export()
    assert export["summary"]["accounts"] == 7
    mule = [n for n in export["nodes"] if n["id"] == "MULE-1"][0]
    assert mule["suspect"] is True and mule["distinct_senders"] == 5
    edge = [e for e in export["edges"] if e["target"] == "CONSOLIDATOR"][0]
    assert edge["total_inr"] == 190_000
    api = client.get("/api/v1/graph/export",
                     headers={"X-Tenant-Id": "iso-bank-a"}).json()
    assert api["tenant_id"] == "iso-bank-a" and "nodes" in api


def test_pdf_incident_export():
    pdf = markdown_to_pdf("# Incident\n\n- Held: 3 (synthetic)\n" * 30)
    assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")
    response = client.get("/api/v1/incident/report.pdf")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF")


def test_sdk_client_headers_and_paths(monkeypatch):
    seen = {}

    class FakeResponse:
        headers = type("H", (), {"get_content_type": lambda self: "application/json"})()
        def read(self): return b'{"status": "ok"}'
        def __enter__(self): return self
        def __exit__(self, *args): return False

    def fake_urlopen(request, timeout=None):
        seen["url"] = request.full_url
        seen["tenant"] = request.headers.get("X-tenant-id")
        seen["key"] = request.headers.get("X-api-key")
        return FakeResponse()

    monkeypatch.setattr("sdk.bankshield_client.urllib.request.urlopen",
                        fake_urlopen)
    sdk = BankShieldClient("http://localhost:8000", tenant_id="demo-bank",
                           api_key="test-key")
    assert sdk.health() == {"status": "ok"}
    assert seen["url"].endswith("/api/v1/health")
    assert seen["tenant"] == "demo-bank" and seen["key"] == "test-key"


def test_openapi_examples_and_health_v05():
    spec = client.get("/openapi.json").json()
    assert spec["info"]["version"] == "0.9.0"
    schemas = spec["components"]["schemas"]
    assert schemas["TransactionEvent"]["examples"][0]["channel"] == "upi"
    assert schemas["LoginEvent"]["examples"][0]["tenant_id"] == "demo-bank"
    health = client.get("/api/v1/health").json()
    assert health["version"] == "0.9.0" and health["phase"] == "4"
    assert health["multi_tenant"] is True
    assert "upi" in health["channels"] and "rtgs" in health["channels"]
    dashboard = client.get("/").text
    assert "v0.9" in dashboard and "Mule network graph" in dashboard
