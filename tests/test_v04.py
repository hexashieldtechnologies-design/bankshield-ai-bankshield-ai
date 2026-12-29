"""v0.4 Phase 2 Upgrade tests: RBAC, cases, threat intel, geo,
notifications, feedback loop, database abstraction, benchmark."""
import os

import pytest
from fastapi.testclient import TestClient

from app.database import database_config, translate_placeholders
from app.engine import AccountProfile, RiskEngine, TxnEvent
from app.geo import CITIES, geo_velocity, haversine_km
from app.main import app
from app.notifications import render_notification
from app.store import Store
from app.threat_intel import ThreatIntel, parse_blocklist
from datetime import datetime, timezone

client = TestClient(app)


@pytest.fixture()
def rbac_env(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_VIEWER_API_KEY", "viewer-key-test")
    monkeypatch.setenv("BANKSHIELD_ANALYST_API_KEY", "analyst-key-test")
    monkeypatch.setenv("BANKSHIELD_ADMIN_API_KEY", "admin-key-test")
    monkeypatch.delenv("BANKSHIELD_API_KEY", raising=False)


def test_rbac_viewer_can_read_not_act(rbac_env):
    assert client.get("/api/v1/alerts",
                      headers={"X-API-Key": "viewer-key-test"}).status_code == 200
    assert client.post("/api/v1/alerts/1/action",
                       json={"action": "note", "note": "x"},
                       headers={"X-API-Key": "viewer-key-test"}).status_code == 403
    assert client.post("/api/v1/demo/run",
                       headers={"X-API-Key": "analyst-key-test"}).status_code == 403
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.get("/api/v1/alerts",
                      headers={"X-API-Key": "wrong"}).status_code == 401
    who = client.get("/api/v1/auth/whoami",
                     headers={"X-API-Key": "analyst-key-test"}).json()
    assert who["role"] == "analyst" and who["rbac_enabled"] is True


def test_rbac_legacy_key_is_admin(monkeypatch):
    monkeypatch.delenv("BANKSHIELD_VIEWER_API_KEY", raising=False)
    monkeypatch.delenv("BANKSHIELD_ANALYST_API_KEY", raising=False)
    monkeypatch.delenv("BANKSHIELD_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("BANKSHIELD_API_KEY", "legacy-key-test")
    who = client.get("/api/v1/auth/whoami",
                     headers={"X-API-Key": "legacy-key-test"}).json()
    assert who["role"] == "admin"


def test_cases_link_alerts():
    store = Store()
    store.save_decision("CASE-T1", "ACC-CASE", 900_000, 95, "BLOCK",
                        [{"rule": "velocity_count_10m", "weight": 20,
                          "detail": "x"}])
    alert_id = store.alerts()[0]["id"]
    case = store.create_case("Mule drain investigation", "ACC-CASE",
                             "P1", alert_ids=[alert_id])
    assert case["alert_count"] == 1 and case["status"] == "OPEN"
    closed = store.case_action(case["id"], "close")
    assert closed["status"] == "CLOSED"
    with pytest.raises(ValueError):
        store.link_alert_to_case(case["id"], 99999)


def test_cases_api():
    created = client.post("/api/v1/cases", json={
        "title": "API case test", "account_id": "ACC-API", "alert_ids": []})
    assert created.status_code == 200
    case_id = created.json()["id"]
    detail = client.get(f"/api/v1/cases/{case_id}").json()
    assert detail["title"] == "API case test"
    assert client.get("/api/v1/cases/999999").status_code == 404


def test_threat_intel_parse_and_check():
    entries, errors = parse_blocklist(
        "203.0.113.7 # synthetic\n198.51.100.0/24\nnot-an-ip\n# comment\n")
    assert len(entries) == 2 and len(errors) == 1
    intel = ThreatIntel()
    intel.load(entries)
    assert intel.check("203.0.113.7")["blocklisted"] is True
    assert intel.check("198.51.100.99")["blocklisted"] is True  # CIDR
    assert intel.check("192.0.2.1")["blocklisted"] is False
    assert intel.check("garbage")["blocklisted"] is False


def test_threat_intel_import_and_txn_signal():
    imported = client.post("/api/v1/threat-intel/import", json={
        "content": "203.0.113.200\n", "source": "test"})
    assert imported.status_code == 200 and imported.json()["added"] >= 0
    check = client.get("/api/v1/threat-intel/check/203.0.113.200").json()
    assert check["blocklisted"] is True
    scored = client.post("/api/v1/transactions/score", json={
        "transaction_id": "TI-1", "from_account": "ACC-TI",
        "to_account": "ACC-X", "amount": 5000, "ip": "203.0.113.200"}).json()
    rules = [s["rule"] for s in scored["signals"]]
    assert "threat_intel_blocklisted_ip" in rules
    assert scored["decision"] in ("HOLD", "BLOCK")


def test_geo_impossible_travel():
    jamshedpur, london = CITIES["jamshedpur"], CITIES["london"]
    assert haversine_km(*jamshedpur, *london) > 7000
    travel = geo_velocity(*london, *jamshedpur, minutes_since=30)
    assert travel["impossible_travel"] is True
    slow = geo_velocity(*CITIES["mumbai"], *jamshedpur, minutes_since=600)
    assert slow["impossible_travel"] is False
    engine = RiskEngine()
    profile = AccountProfile(account_id="GEO-1", known_devices={"d1"})
    result = engine.score_login(
        account_id="GEO-1", profile=profile, device_id="d1",
        ip="203.0.113.9", lat=london[0], lon=london[1],
        last_lat=jamshedpur[0], last_lon=jamshedpur[1],
        minutes_since_last_login=30)
    assert "geo_impossible_travel" in [s["rule"] for s in result["signals"]]


def test_notification_templates_safe():
    for decision in ("STEP_UP", "HOLD", "BLOCK"):
        note = render_notification(decision, 50000, "REF-1")
        assert note["sent"] is False
        assert "1930" in note["message"]
        assert "OTP" in note["message"]  # warns never to share
    assert render_notification("ALLOW", 100, "R") is None
    preview = client.post("/api/v1/notifications/preview", json={
        "decision": "HOLD", "amount": 75000, "reference": "TXN-9"}).json()
    assert preview["sent"] is False and "TXN-9" in preview["message"]


def test_feedback_loop_bounded_and_audited():
    store = Store()
    for i in range(8):  # more confirmations than the +5 bound
        store.save_decision(f"FB-{i}", "ACC-FB", 1000, 90, "BLOCK",
                            [{"rule": "velocity_count_10m", "weight": 20,
                              "detail": "x"}])
        alert_id = store.alerts()[0]["id"]
        changes = store.apply_feedback(alert_id, "confirm_fraud", "tester")
    assert changes[0]["new"] == 5  # clamped
    assert store.signal_adjustments()["velocity_count_10m"] == 5
    weights = store.feedback_weights()
    assert weights[0]["confirmations"] == 8
    assert store.reset_feedback() == 1
    assert store.signal_adjustments() == {}


def test_feedback_adjusts_engine_weight():
    engine = RiskEngine()
    engine.weight_adjustments = {"new_device": 5}
    profile = AccountProfile(account_id="FB-ENG")
    result = engine.score_login(account_id="FB-ENG", profile=profile,
                                device_id="new-dev", ip="203.0.113.3")
    signal = [s for s in result["signals"] if s["rule"] == "new_device"][0]
    assert signal["weight"] == 20  # 15 + 5 feedback
    assert "feedback adjustment" in signal["detail"]


def test_database_abstraction(monkeypatch):
    monkeypatch.delenv("BANKSHIELD_DATABASE_URL", raising=False)
    monkeypatch.setenv("BANKSHIELD_DB", ":memory:")
    assert database_config()["backend"] == "sqlite"
    monkeypatch.setenv("BANKSHIELD_DATABASE_URL",
                       "postgresql://user:pass@db.example/bankshield")
    config = database_config()
    assert config["backend"] == "postgresql" and config["verified"] is False
    assert translate_placeholders("SELECT ?", "postgresql") == "SELECT %s"
    assert translate_placeholders("SELECT ?", "sqlite") == "SELECT ?"


def test_benchmark_runs():
    from benchmark import run
    result = run(200)
    assert result["transactions_scored"] == 200
    assert result["throughput_tps"] > 0
    assert result["txn_latency_ms"]["p95"] >= result["txn_latency_ms"]["p50"]


def test_health_v04():
    health = client.get("/api/v1/health").json()
    assert health["version"] == "0.9.0"
    assert health["phase"] == "4"
    assert "threat_intel" in health and "database" in health
