"""v0.2 tests: anomaly ML, mule graph, profiles, auth, rate limit,
alert workflow, expanded AI-attack scenarios."""
import os
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.anomaly import IsolationForestLite, baseline_samples, txn_features
from app.engine import RiskEngine, TxnEvent
from app.generator import (corporate_profile, retail_profile,
                           run_all_scenarios, scenario_adaptive_fraud,
                           scenario_credential_stuffing,
                           scenario_deepfake_approval, scenario_mule_network,
                           scenario_prompt_injection)
from app.graph import MuleGraph
from app.main import app
from app.security import TokenBucketLimiter
from app.store import Store

NOW = datetime(2026, 12, 29, 11, 0, tzinfo=timezone.utc)
client = TestClient(app)


# ---------------------------------------------------------------- anomaly
def test_isolation_forest_flags_outlier_not_normal():
    model = IsolationForestLite().fit(baseline_samples(250_000, 2_100_000, 9, 19))
    normal = txn_features(amount=250_000, median_amount=250_000,
                          daily_norm=2_100_000, hour=11, hour_start=9,
                          hour_end=19, count_10m=1, payees_10m=1,
                          beneficiary_added_minutes_ago=None, session_risk=0)
    attack = txn_features(amount=990_000, median_amount=250_000,
                          daily_norm=2_100_000, hour=2, hour_start=9,
                          hour_end=19, count_10m=25, payees_10m=18,
                          beneficiary_added_minutes_ago=3, session_risk=25)
    assert model.score(normal)["anomaly_score"] < 60
    result = model.score(attack)
    assert result["anomaly_score"] >= 60
    assert result["top_features"], "anomaly must explain unusual features"


def test_anomaly_signal_in_engine_decision():
    engine = RiskEngine()
    profile = corporate_profile()
    result = None
    for i in range(12):
        txn = TxnEvent(f"ML{i}", "CORP-SYNTH-001", f"PAYEE-{i}", 900_000,
                       NOW + timedelta(seconds=20 * i),
                       beneficiary_added_minutes_ago=2, session_risk=20)
        result = engine.score_transaction(txn, profile)
    assert "anomaly" in result
    assert result["anomaly"]["anomaly_score"] >= 55
    assert "ml_anomaly" in {s["rule"] for s in result["signals"]}


# ------------------------------------------------------------------- graph
def test_mule_graph_fan_in_chain_and_passthrough():
    graph = MuleGraph()
    for i in range(10):
        graph.record(f"VICTIM-{i}", "COLLECTOR", 49_000, NOW + timedelta(minutes=i),
                     device="shared-dev", ip="198.51.100.1")
    graph.record("COLLECTOR", "CONSOLIDATOR", 480_000, NOW + timedelta(minutes=15))
    graph.record("CONSOLIDATOR", "EXIT", 470_000, NOW + timedelta(minutes=20))
    suspects = {s["account"]: s for s in graph.suspects()}
    assert "COLLECTOR" in suspects
    assert suspects["COLLECTOR"]["distinct_senders"] == 10
    assert not any(a.startswith("VICTIM") for a in suspects)
    pt = graph.rapid_pass_through("CONSOLIDATOR", 470_000,
                                  NOW + timedelta(minutes=20))
    assert pt is not None and pt["received_inr"] == 480_000


def test_engine_rapid_pass_through_signal():
    engine = RiskEngine()
    profile = retail_profile()
    engine.score_transaction(
        TxnEvent("IN1", "SENDER-X", "RETAIL-SYNTH-001", 200_000, NOW), profile)
    result = engine.score_transaction(
        TxnEvent("OUT1", "RETAIL-SYNTH-001", "EXIT-Y", 195_000,
                 NOW + timedelta(minutes=10)), profile)
    assert "mule_rapid_pass_through" in {s["rule"] for s in result["signals"]}


# ---------------------------------------------------------------- profiles
def test_profile_learns_from_allowed_behaviour():
    profile = retail_profile()
    for i in range(20):
        profile.learn(3_000 + i * 100, hour=12, device_id="device-retail-01",
                      beneficiary="FAMILY-01")
    summary = profile.summary()
    assert summary["learned_transactions"] == 20
    assert 3_000 <= summary["median_amount"] <= 4_000


# --------------------------------------------------------------- scenarios
def test_ai_attack_scenarios():
    assert scenario_credential_stuffing()["decision"] in ("HOLD", "BLOCK")
    deepfake = scenario_deepfake_approval()
    assert deepfake["decision"] in ("HOLD", "BLOCK") and deepfake["auto_hold"]
    assert scenario_prompt_injection()["decision"] in ("HOLD", "BLOCK")
    adaptive = scenario_adaptive_fraud()
    assert adaptive["first_hold_or_block_at"] is not None
    assert adaptive["decisions"]["BLOCK"] + adaptive["decisions"]["HOLD"] >= 10
    mule = scenario_mule_network()
    accounts = {s["account"] for s in mule["top_suspects"]}
    assert any(a.startswith("COLLECTOR") for a in accounts)
    assert not any(a.startswith("VICTIM") for a in accounts)


def test_scenarios_endpoint():
    listing = client.get("/api/v1/scenarios").json()
    assert "deepfake_approval" in listing["scenarios"]
    resp = client.post("/api/v1/scenarios/run")
    assert resp.status_code == 200
    assert set(resp.json()["scenarios"]) == set(listing["scenarios"])
    assert client.post("/api/v1/scenarios/nope/run").status_code == 404


# ------------------------------------------------------------ alert workflow
def test_alert_workflow_assign_escalate_note_terminal():
    store = Store()
    store.save_decision("T1", "ACC-1", 500_000, 90, "BLOCK", [])
    alert_id = store.alerts()[0]["id"]
    assert store.alerts()[0]["priority"] == "P1"
    assert store.alerts()[0]["sla_due"]
    updated = store.alert_action(alert_id, "assign", assignee="akash")
    assert updated["assignee"] == "akash"
    updated = store.alert_action(alert_id, "escalate")
    assert updated["escalations"] == 1 and updated["priority"] == "P1"
    updated = store.alert_action(alert_id, "note", actor="akash",
                                 note="called customer, confirmed fraud")
    assert updated["notes"][0]["note"].startswith("called customer")
    updated = store.alert_action(alert_id, "confirm_fraud")
    assert updated["status"] == "CONFIRMED_FRAUD"
    with pytest.raises(ValueError):
        store.alert_action(alert_id, "release")  # terminal: no re-open
    # notes still allowed after terminal state
    assert store.alert_action(alert_id, "note", note="case closed")["notes"]


def test_alert_workflow_via_api():
    client.post("/api/v1/demo/run")
    alerts = client.get("/api/v1/alerts").json()
    assert alerts
    aid = alerts[0]["id"]
    resp = client.post(f"/api/v1/alerts/{aid}/action",
                       json={"action": "assign", "assignee": "akash"})
    assert resp.json()["assignee"] == "akash"
    detail = client.get(f"/api/v1/alerts/{aid}").json()
    assert detail["id"] == aid and "notes" in detail
    bad = client.post(f"/api/v1/alerts/{aid}/action", json={"action": "hack"})
    assert bad.status_code == 422


# ---------------------------------------------------------------- security
def test_admin_api_key_auth(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_API_KEY", "test-key-not-real")
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.get("/api/v1/alerts",
                      headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/api/v1/alerts",
                      headers={"X-API-Key": "test-key-not-real"}).status_code == 200
    # public endpoints stay public
    assert client.get("/api/v1/health").json()["admin_auth_enabled"] is True
    monkeypatch.delenv("BANKSHIELD_API_KEY")
    assert client.get("/api/v1/health").json()["admin_auth_enabled"] is False


def test_rate_limiter_token_bucket():
    limiter = TokenBucketLimiter(limit_per_minute=3)
    assert [limiter.allow("1.2.3.4", now=100.0) for _ in range(4)] == \
        [True, True, True, False]
    assert limiter.allow("5.6.7.8", now=100.0) is True  # other IP unaffected
    assert limiter.allow("1.2.3.4", now=160.0) is True  # refilled after 60s


def test_rate_limit_middleware_429():
    from app.security import TokenBucketLimiter as Limiter
    original = app.state.rate_limiter
    app.state.rate_limiter = Limiter(limit_per_minute=2)
    try:
        codes = [client.get("/api/v1/health").status_code for _ in range(4)]
        assert 429 in codes
    finally:
        app.state.rate_limiter = original


def test_stats_series_for_charts():
    client.post("/api/v1/demo/run")
    series = client.get("/api/v1/stats/series").json()
    assert len(series["score_histogram"]) == 10
    assert sum(series["score_histogram"]) > 0
    assert series["top_signals"], "demo must produce signal frequency data"
    stats = client.get("/api/v1/stats").json()
    assert stats["open_alerts"] >= 0 and "p1_alerts" in stats


def test_dashboard_v02_charts():
    page = client.get("/").text
    assert "v0.9" in page and "Score distribution" in page
    assert "Mule-graph suspects" in page and "AI-attack scenarios" in page
