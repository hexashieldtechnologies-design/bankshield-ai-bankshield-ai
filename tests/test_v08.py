"""v0.8 Phase 1+2 Final tests (version assertions updated for v0.9): guardrails, explainability, rule
versioning, SSE resume, webhook retry/dead-letter, incident completeness."""
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.engine import RULE_CHANGELOG, RULE_VERSION, AccountProfile, RiskEngine, TxnEvent
from app.events import EventBus
from app.main import app
from app.store import Store
from app.webhooks import WebhookNotifier

client = TestClient(app)
TS = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def test_version_and_rules_endpoint():
    h = client.get("/api/v1/health").json()
    assert h["version"] == "0.9.0" and h["phase"] == "4"
    r = client.get("/api/v1/rules").json()
    assert r["rule_version"] == RULE_VERSION == "5.0.0"
    assert "5.0.0" in RULE_CHANGELOG and "4.0.0" in RULE_CHANGELOG and r["guardrails"]


def test_explainability_report():
    eng, prof = RiskEngine(), AccountProfile("A1", median_amount=5000)
    txn = TxnEvent("T1", "A1", "B1", 6000, TS, beneficiary_added_minutes_ago=None)
    r = eng.score_transaction(txn, prof)
    ex = r["explanation"]
    assert ex["rule_version"] == "5.0.0" and ex["decision_bands"]["BLOCK"] == "85-100"
    assert ex["recommended_action"] and "summary" in ex


def test_trusted_pattern_guardrail_caps_false_positive():
    eng = RiskEngine()
    prof = AccountProfile("A2", median_amount=5000, daily_amount_norm=50000)
    prof.known_devices.add("dev-1"); prof.known_beneficiaries.add("B2")
    # session risk alone would push STEP_UP; trusted pattern caps to ALLOW
    txn = TxnEvent("T2", "A2", "B2", 8000, TS, device_id="dev-1",
                   session_risk=30, api_requests_per_minute=120)
    r = eng.score_transaction(txn, prof)
    assert r["decision"] == "ALLOW" and r["score"] <= 39
    assert any("trusted_pattern" in g for g in r["guardrails_applied"])


def test_critical_signal_never_guardrailed():
    eng = RiskEngine()
    prof = AccountProfile("A3", median_amount=5000)
    prof.known_devices.add("dev-1"); prof.known_beneficiaries.add("B3")
    txn = TxnEvent("T3", "A3", "B3", 8000, TS, device_id="dev-1",
                   maker_device="same", checker_device="same",
                   maker_id="m", checker_id="c")
    r = eng.score_transaction(txn, prof)
    assert r["decision"] in ("HOLD", "BLOCK") and not r["guardrails_applied"]


def test_sse_resume_replay_and_gap():
    bus = EventBus(history=3)
    for i in range(5):
        bus.publish("t", {"i": i})
    replay = bus.since(3)
    assert [e["id"] for e in replay["events"]] == [4, 5] and not replay["gap"]
    assert bus.since(0)["gap"] is True  # fell behind retained history
    r = client.get("/api/v1/events/stream?once=1&last_event_id=0")
    assert r.status_code == 200 and "text/event-stream" in r.headers["content-type"]


def test_webhook_retry_backoff_and_dead_letter():
    calls, sleeps = [], []
    def flaky(url, body, headers):
        calls.append(1)
        return 200 if len(calls) == 3 else 500
    n = WebhookNotifier(url="http://x.test/hook", secret="s", transport=flaky,
                        max_attempts=3, base_delay=0.5, sleep=sleeps.append)
    r = n.send_with_retry("alert", {"a": 1})
    assert r["delivered"] and r["attempts"] == 3 and sleeps == [0.5, 1.0]

    dead = WebhookNotifier(url="http://x.test/hook",
                           transport=lambda u, b, h: 500,
                           max_attempts=2, base_delay=0, sleep=lambda s: None)
    r2 = dead.send_with_retry("alert", {})
    assert r2["dead_letter"] and r2["attempts"] == 2
    store = Store()
    store.record_dead_letter("alert", r2)
    assert store.webhook_dead_letters()[0]["attempts"] == 2


def test_incident_completeness():
    r = client.get("/api/v1/incident/report.json")
    assert r.status_code == 200
    body = r.json()
    assert body["completeness"]["completeness_percent"] == 100
    assert body["rule_version"] == "5.0.0"
    assert "webhook_dead_letters" in body and "event_bus" in body
    md = client.get("/api/v1/incident/report.md").text
    assert "Export completeness" in md


def test_dashboard_resume_wiring():
    html = client.get("/").text
    assert "v0.9" in html and "last_event_id" in html and "replay_gap" in html
