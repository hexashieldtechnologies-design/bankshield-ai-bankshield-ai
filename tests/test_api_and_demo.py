from fastapi.testclient import TestClient

from app.generator import run_demo
from app.main import app

client = TestClient(app)


def test_health_and_dashboard():
    assert client.get("/api/v1/health").json()["status"] == "ok"
    page = client.get("/")
    assert page.status_code == 200
    assert "bankshield-ai" in page.text
    assert "synthetic data only" in page.text


def test_score_endpoint_blocks_attack_pattern():
    resp = client.post("/api/v1/transactions/score", json={
        "transaction_id": "API-ATK-1", "from_account": "CORP-SYNTH-001",
        "to_account": "MULE-SYNTH-01", "amount": 990000,
        "beneficiary_added_minutes_ago": 3, "session_risk": 25,
        "maker_id": "m1", "checker_id": "c1",
        "maker_device": "device-attacker-99", "checker_device": "device-attacker-99",
        "maker_ip": "198.51.100.77", "checker_ip": "198.51.100.77",
        "approval_seconds": 5, "api_requests_per_minute": 150,
    })
    body = resp.json()
    assert resp.status_code == 200
    assert body["decision"] in ("HOLD", "BLOCK")
    assert body["signals"]


def test_login_endpoint_and_maker_checker_verify():
    login = client.post("/api/v1/events/login", json={
        "account_id": "RETAIL-SYNTH-001", "device_id": "unknown",
        "ip": "198.51.100.9", "country": "RU",
        "distinct_accounts_from_ip_10m": 25, "failed_attempts_10m": 8})
    assert login.json()["score"] >= 40
    verify = client.post("/api/v1/maker-checker/verify", json={
        "maker_id": "m1", "checker_id": "c1",
        "maker_device": "d1", "checker_device": "d1"})
    assert verify.json()["action"] == "AUTO_HOLD"


def test_demo_1113_early_detection():
    result = run_demo()
    assert result["attempted_transactions"] == 1113
    assert result["detection_at_transaction"] is not None
    assert result["detection_at_transaction"] <= 25
    assert result["protected_percent"] >= 95
    assert result["normal_traffic"]["blocked"] == 0


def test_demo_endpoint_and_alerts():
    resp = client.post("/api/v1/demo/run")
    assert resp.status_code == 200
    assert resp.json()["protected_percent"] >= 95
    alerts = client.get("/api/v1/alerts").json()
    assert alerts, "held/blocked demo transactions must raise alerts"
    action = client.post(f"/api/v1/alerts/{alerts[0]['id']}/action",
                         json={"action": "confirm_fraud"})
    assert action.json()["status"] == "CONFIRMED_FRAUD"
    assert client.get("/api/v1/stats").json()["total"] > 0
