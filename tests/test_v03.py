"""Phase 2 (v0.3) tests: SSE events, velocity counters, signed webhooks,
dashboard alert actions, incident export, Render config. Synthetic only."""
import json
import os

from fastapi.testclient import TestClient

from app.events import EventBus, sse_format
from app.incident import build_incident_report, incident_markdown
from app.main import app, bus, store, webhooks
from app.store import Store
from app.velocity import (MemoryVelocityCounters, SQLiteVelocityCounters,
                          make_velocity_counters)
from app.webhooks import WebhookNotifier, sign_payload, verify_signature

client = TestClient(app)


def _attack_txn(tid="V03-ATK-1"):
    return {"transaction_id": tid, "from_account": "CORP-SYNTH-001",
            "to_account": "MULE-V03", "amount": 900_000,
            "beneficiary_added_minutes_ago": 2,
            "maker_id": "maker-01", "checker_id": "checker-01",
            "maker_device": "dev-x", "checker_device": "dev-x",
            "maker_ip": "203.0.113.9", "checker_ip": "203.0.113.9",
            "approval_seconds": 5, "ip": "203.0.113.9",
            "device_id": "dev-x"}


# --- event bus / SSE -------------------------------------------------------
def test_event_bus_publish_history_and_sse_format():
    b = EventBus()
    e = b.publish("transaction_scored", {"score": 99, "decision": "BLOCK"})
    assert e["id"] == 1 and b.history()[0]["type"] == "transaction_scored"
    frame = sse_format(e)
    assert frame.startswith("id: 1\nevent: transaction_scored\ndata: ")
    assert json.loads(frame.split("data: ", 1)[1])["data"]["score"] == 99


def test_sse_stream_once_returns_history_snapshot():
    client.post("/api/v1/transactions/score", json=_attack_txn("V03-SSE-1"))
    r = client.get("/api/v1/events/stream?once=1")
    assert r.status_code == 200
    assert "text/event-stream" in r.headers["content-type"]
    assert "event: transaction_scored" in r.text
    hist = client.get("/api/v1/events/history").json()
    assert any(e["type"] == "transaction_scored" for e in hist)


def test_health_reports_phase2():
    h = client.get("/api/v1/health").json()
    assert h["version"] == "0.9.0" and h["phase"] == "4"
    assert h["velocity_backend"] in ("sqlite", "memory", "redis")
    assert "webhook" in h


# --- velocity counters -----------------------------------------------------
def test_sqlite_velocity_persists_and_counts():
    c = SQLiteVelocityCounters(":memory:")
    c.incr("account:A", 100, 3600)
    snap = c.incr("account:A", 250, 3600)
    assert snap["count"] == 2 and snap["amount"] == 350
    assert c.snapshot("account:A", 3600)["count"] == 2
    assert c.snapshot("account:OTHER", 3600)["count"] == 0
    c.reset("account:A")
    assert c.snapshot("account:A", 3600)["count"] == 0


def test_memory_velocity_and_factory(monkeypatch):
    c = MemoryVelocityCounters()
    assert c.incr("ip:1.2.3.4", 0, 600)["count"] == 1
    monkeypatch.setenv("BANKSHIELD_VELOCITY_BACKEND", "memory")
    assert make_velocity_counters().backend == "memory"
    monkeypatch.setenv("BANKSHIELD_VELOCITY_BACKEND", "sqlite")
    assert make_velocity_counters(":memory:").backend == "sqlite"


def test_redis_backend_interface_without_package(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_VELOCITY_BACKEND", "redis")
    monkeypatch.delenv("BANKSHIELD_REDIS_URL", raising=False)
    try:
        make_velocity_counters()
        raise AssertionError("expected RuntimeError")
    except RuntimeError as exc:
        assert "BANKSHIELD_REDIS_URL" in str(exc)


def test_transaction_response_includes_velocity():
    r = client.post("/api/v1/transactions/score", json=_attack_txn("V03-VEL-1"))
    assert r.status_code == 200
    v = r.json()["velocity"]
    assert v["account_1h"]["count"] >= 1 and v["account_1h"]["amount"] >= 900_000
    snap = client.get("/api/v1/velocity/CORP-SYNTH-001").json()
    assert snap["account_1h"]["count"] >= 1


# --- webhooks --------------------------------------------------------------
def test_webhook_signing_and_delivery():
    sent = {}

    def transport(url, body, headers):
        sent.update(url=url, body=body, headers=headers)
        return 200

    n = WebhookNotifier(url="https://example.invalid/hook",
                        secret="test-secret", transport=transport)
    result = n.send("alert", {"id": 1})
    assert result["delivered"] and result["signed"]
    sig = sent["headers"]["X-BankShield-Signature"]
    assert verify_signature(sent["body"], "test-secret", sig)
    assert not verify_signature(sent["body"], "wrong", sig)
    assert sign_payload(b"x", "k").startswith("sha256=")


def test_webhook_disabled_is_honest_and_logged():
    n = WebhookNotifier(url="", secret="")
    st = n.status()
    assert st["enabled"] is False and st["signed"] is False
    assert st["url_configured"] is False and st["max_attempts"] == 3
    assert n.send("x", {})["delivered"] is False
    s = Store(":memory:")
    s.record_webhook("x", {"delivered": False, "reason": "not configured"})
    assert s.webhook_deliveries(5)[0]["event_type"] == "x"


def test_webhook_status_and_test_endpoints():
    r = client.get("/api/v1/webhooks/status")
    assert r.status_code == 200 and "deliveries" in r.json()
    r = client.post("/api/v1/webhooks/test")
    assert r.status_code == 200 and "delivered" in r.json()


# --- dashboard analyst actions ---------------------------------------------
def test_dashboard_has_live_feed_and_alert_actions():
    html = client.get("/").text
    assert "v0.9" in html and "EventSource" in html
    assert "alertAction" in html and "confirm_fraud" in html
    assert "exportIncident" in html and "Live event feed" in html


def test_alert_action_flow_from_dashboard_api():
    client.post("/api/v1/transactions/score", json=_attack_txn("V03-ALERT-1"))
    alerts = client.get("/api/v1/alerts").json()
    assert alerts, "attack txn must create an alert"
    aid = alerts[0]["id"]
    r = client.post(f"/api/v1/alerts/{aid}/action",
                    json={"action": "assign", "actor": "dashboard-analyst",
                          "assignee": "dashboard-analyst"})
    assert r.json()["assignee"] == "dashboard-analyst"
    r = client.post(f"/api/v1/alerts/{aid}/action",
                    json={"action": "escalate", "actor": "dashboard-analyst"})
    assert r.json()["priority"] == "P1"
    r = client.post(f"/api/v1/alerts/{aid}/action",
                    json={"action": "freeze", "actor": "dashboard-analyst"})
    assert r.json()["status"] == "FROZEN"
    # terminal protection still holds
    r = client.post(f"/api/v1/alerts/{aid}/action",
                    json={"action": "release", "actor": "dashboard-analyst"})
    assert r.status_code == 409


# --- incident export -------------------------------------------------------
def test_incident_report_json_and_markdown():
    client.post("/api/v1/transactions/score", json=_attack_txn("V03-INC-1"))
    r = client.get("/api/v1/incident/report.json")
    assert r.status_code == 200
    report = r.json()
    assert report["version"] == "0.9.0"
    assert "synthetic" in report["data"]
    assert "summary" in report and "recommended_actions" in report
    md = client.get("/api/v1/incident/report.md")
    assert md.status_code == 200 and "Incident Report (Draft)" in md.text
    assert "attachment" in md.headers.get("content-disposition", "")
    # unit-level builders
    from app.engine import RiskEngine
    rep = build_incident_report(Store(":memory:"), RiskEngine())
    assert "## Summary" in incident_markdown(rep)


# --- deployment config -----------------------------------------------------
def test_render_yaml_present_and_secret_free():
    path = os.path.join(os.path.dirname(__file__), "..", "render.yaml")
    text = open(path).read()
    assert "bankshield-ai" in text and "/api/v1/health" in text
    assert "uvicorn app.main:app" in text and "$PORT" in text
    assert "sync: false" in text  # secrets prompted, never committed
