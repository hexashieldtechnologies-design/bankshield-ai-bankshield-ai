"""v0.7 Phase 3 Final: config, CLI, tracing, errors, readiness, packaging."""
import os, subprocess, sys
os.environ.setdefault("BANKSHIELD_DB", "/tmp/bankshield-test-v07.db")
from fastapi.testclient import TestClient
from app.config import validate_config
from app.cli import main as cli_main
from app.main import app
client = TestClient(app)

def test_health_ready_config():
    h=client.get("/api/v1/health").json()
    assert h["version"]=="0.9.0" and h["phase"]=="4"
    assert "v1 frozen" in h["api_stability"] and "config" in h
    r=client.get("/api/v1/ready"); assert r.status_code==200 and "checks" in r.json()
    c=client.get("/api/v1/config/validate").json(); assert "valid" in c and "secrets_configured" in c

def test_request_tracing_headers():
    r=client.get("/api/v1/health",headers={"X-Request-Id":"trace-test-1"})
    assert r.headers["X-Request-Id"]=="trace-test-1"
    assert float(r.headers["X-Process-Time-Ms"])>=0

def test_graceful_error_format():
    r=client.get("/api/v1/cases/999999")
    assert r.status_code==404
    body=r.json(); assert body["error"]["code"]==404 and body["error"]["request_id"]
    assert "detail" in body
    bad=client.post("/api/v1/transactions/score",json={"amount":-1})
    assert bad.status_code==422 and bad.json()["error"]["details"]

def test_config_validation_catches_bad_values():
    result=validate_config({"BANKSHIELD_RATE_LIMIT_PER_MIN":"abc","BANKSHIELD_WAF_MODE":"nope",
                            "BANKSHIELD_WEBHOOK_URL":"ftp://x"})
    assert not result["valid"] and len(result["issues"])>=3
    assert validate_config({})["valid"]

def test_cli_version_and_config(capsys):
    assert cli_main(["version"])==0
    assert "0.9.0" in capsys.readouterr().out
    assert cli_main(["config-check"])==0

def test_pyproject_package_ready():
    text=open("pyproject.toml").read()
    assert 'name = "bankshield-ai"' in text and 'version = "0.9.0"' in text
    assert 'bankshield = "app.cli:main"' in text

def test_docs_pages_exist():
    for name in ("quickstart","architecture","security","api","api-stability"):
        assert os.path.exists(f"docs/{name}.md")

def test_dashboard_v07():
    page=client.get("/").text
    assert "v0.9" in page and "Phase 4 Adaptive AI Defence" in page
