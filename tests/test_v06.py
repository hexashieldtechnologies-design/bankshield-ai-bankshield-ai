"""v0.6 Phase 3 Upgrade tests: WAF, security headers, field encryption
vault, MFA + device binding, session tokens, audit hash chain,
backup/restore integrity, dashboard security panel."""
import os

from fastapi.testclient import TestClient

from app.crypto import FieldCipher, mask
from app.main import app
from app.mfa import MfaService
from app.store import Store
from app.waf import inspect

client = TestClient(app)


# --- WAF unit rules ---
def test_waf_inspect_categories():
    assert inspect("1 UNION SELECT password FROM users")["category"] == "sqli"
    assert inspect("x' OR 1=1 --")["category"] == "sqli"
    assert inspect("<script>alert(1)</script>")["category"] == "xss"
    assert inspect("<img src=x onerror=alert(1)>")["category"] == "xss"
    assert inspect("../../etc/passwd")["category"] == "traversal"
    assert inspect("%2e%2e%2f%2e%2e%2fetc%2fpasswd")["category"] == "traversal"
    assert inspect("test; whoami")["category"] == "command"
    assert inspect("http://169.254.169.254/latest/meta-data")["category"] == "ssrf"
    assert inspect("normal payment to ACC-2002 amount 5000") is None


def test_waf_blocks_sqli_query_and_audits():
    r = client.get("/api/v1/stats?q=1%20UNION%20SELECT%20password")
    assert r.status_code == 403
    assert r.json()["category"] == "sqli"
    events = client.get("/api/v1/security/waf/events").json()
    assert events["summary"]["blocked"] >= 1
    assert any(e["rule"] == "union_select" for e in events["events"])


def test_waf_blocks_xss_body_but_allows_normal_txn():
    bad = client.post("/api/v1/transactions/score", json={
        "transaction_id": "<script>alert(1)</script>",
        "from_account": "ACC-1", "to_account": "ACC-2", "amount": 100})
    assert bad.status_code == 403 and bad.json()["category"] == "xss"
    ok = client.post("/api/v1/transactions/score", json={
        "transaction_id": "V6-OK-1", "from_account": "ACC-V6",
        "to_account": "ACC-PAYEE", "amount": 1000, "channel": "upi"})
    assert ok.status_code == 200


def test_waf_log_mode_passes_but_audits(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_WAF_MODE", "log")
    r = client.get("/api/v1/stats?q=%3Cscript%3E")
    assert r.status_code == 200
    events = client.get("/api/v1/security/waf/events").json()["events"]
    assert any(e["action"] == "logged" for e in events)


def test_security_headers_present():
    r = client.get("/api/v1/health")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-request-id"]
    https = client.get("/api/v1/health",
                       headers={"x-forwarded-proto": "https"})
    assert "max-age=31536000" in https.headers["strict-transport-security"]


# --- Field encryption ---
def test_field_cipher_roundtrip_and_tamper():
    cipher = FieldCipher("test-key-material-not-a-real-secret")
    token = cipher.encrypt("SYNTHETIC-ACCOUNT-1234")
    assert token.startswith("bs1.") and "SYNTHETIC" not in token
    assert cipher.decrypt(token) == "SYNTHETIC-ACCOUNT-1234"
    flipped = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    try:
        cipher.decrypt(flipped)
        raise AssertionError("tampered ciphertext must fail")
    except ValueError:
        pass
    wrong_key = FieldCipher("different-key-material")
    try:
        wrong_key.decrypt(token)
        raise AssertionError("wrong key must fail")
    except ValueError:
        pass
    assert mask("123456789") == "*****6789"


def test_vault_store_list_reveal_masked():
    stored = client.post("/api/v1/security/vault", json={
        "label": "synthetic-pan", "value": "SYNTH-PAN-9999"}).json()
    assert stored["stored"] == "encrypted"
    assert stored["masked"].endswith("9999")
    listing = client.get("/api/v1/security/vault").json()
    assert all("SYNTH-PAN" not in str(row) for row in listing)
    revealed = client.get(
        f"/api/v1/security/vault/{stored['id']}/reveal").json()
    assert revealed["value"] == "SYNTH-PAN-9999"


def test_transaction_sensitive_reference_encrypted():
    r = client.post("/api/v1/transactions/score", json={
        "transaction_id": "V6-REF-1", "from_account": "ACC-V6",
        "to_account": "ACC-PAYEE", "amount": 500, "channel": "upi",
        "sensitive_reference": "SYNTH-REF-7777"})
    assert r.status_code == 200
    assert r.json()["sensitive_reference"]["stored"] == "encrypted"
    assert "SYNTH-REF" not in r.text
    decisions = client.get("/api/v1/decisions?limit=5").json()
    mine = [d for d in decisions if d["transaction_id"] == "V6-REF-1"]
    assert mine and mine[0]["reference_encrypted"] is True
    assert "encrypted_reference" not in mine[0]


# --- MFA + sessions ---
def test_mfa_flow_device_binding_and_session(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_MFA_DEMO_MODE", "true")
    challenge = client.post("/api/v1/mfa/challenge", json={
        "account_id": "ACC-MFA", "device_id": "dev-mfa-1"}).json()
    assert challenge["demo_otp"] and len(challenge["demo_otp"]) == 6
    wrong = client.post("/api/v1/mfa/verify", json={
        "challenge_id": challenge["challenge_id"], "otp": "000000"
        if challenge["demo_otp"] != "000000" else "111111"})
    assert wrong.status_code == 401
    verified = client.post("/api/v1/mfa/verify", json={
        "challenge_id": challenge["challenge_id"],
        "otp": challenge["demo_otp"]}).json()
    assert verified["verified"] and verified["device_bound"]
    token = verified["session"]["token"]
    ok = client.post("/api/v1/sessions/verify", json={"token": token})
    assert ok.json()["valid"] and ok.json()["account_id"] == "ACC-MFA"
    # OTP is single-use
    reuse = client.post("/api/v1/mfa/verify", json={
        "challenge_id": challenge["challenge_id"],
        "otp": challenge["demo_otp"]})
    assert reuse.status_code == 409
    # Session protects transactions: matching account ok, other 403
    good = client.post("/api/v1/transactions/score",
                       headers={"X-Session-Token": token}, json={
                           "transaction_id": "V6-SESS-1",
                           "from_account": "ACC-MFA",
                           "to_account": "ACC-PAYEE", "amount": 100})
    assert good.status_code == 200
    assert good.json()["session"]["verified"] is True
    other = client.post("/api/v1/transactions/score",
                        headers={"X-Session-Token": token}, json={
                            "transaction_id": "V6-SESS-2",
                            "from_account": "ACC-OTHER",
                            "to_account": "ACC-PAYEE", "amount": 100})
    assert other.status_code == 403
    # Tampered + revoked sessions rejected
    tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    assert client.post("/api/v1/sessions/verify",
                       json={"token": tampered}).status_code == 401
    assert client.post("/api/v1/sessions/revoke",
                       json={"token": token}).json()["revoked"]
    assert client.post("/api/v1/sessions/verify",
                       json={"token": token}).status_code == 401
    devices = client.get("/api/v1/mfa/devices?account_id=ACC-MFA").json()
    assert any(d["device_id"] == "dev-mfa-1" and d["status"] == "BOUND"
               for d in devices)


def test_mfa_lockout_after_max_attempts(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_MFA_DEMO_MODE", "true")
    challenge = client.post("/api/v1/mfa/challenge", json={
        "account_id": "ACC-LOCK", "device_id": "dev-lock"}).json()
    wrong_otp = "000000" if challenge["demo_otp"] != "000000" else "111111"
    for _ in range(3):
        r = client.post("/api/v1/mfa/verify", json={
            "challenge_id": challenge["challenge_id"], "otp": wrong_otp})
        assert r.status_code == 401
    locked = client.post("/api/v1/mfa/verify", json={
        "challenge_id": challenge["challenge_id"],
        "otp": challenge["demo_otp"]})
    assert locked.status_code == 409  # LOCKED even with correct OTP


def test_mfa_otp_not_returned_without_demo_mode(monkeypatch):
    monkeypatch.delenv("BANKSHIELD_MFA_DEMO_MODE", raising=False)
    challenge = client.post("/api/v1/mfa/challenge", json={
        "account_id": "ACC-NODEMO", "device_id": "dev-x"}).json()
    assert "demo_otp" not in challenge
    assert "simulated" in challenge["delivery"]


def test_session_token_unit():
    svc = MfaService()
    issued = svc.issue_session("ACC-1", "dev-1", "default-bank")
    payload = svc.verify_session(issued["token"])
    assert payload["sub"] == "ACC-1"
    try:
        svc.verify_session(issued["token"] + "x")
        raise AssertionError("tampered token must fail")
    except ValueError:
        pass


# --- Audit hash chain ---
def test_audit_chain_verifies_and_detects_tamper():
    store = Store()
    store.audit_entry("analyst", "alert_action", "alert:1", "freeze")
    store.audit_entry("admin", "case_close", "case:2", "done")
    result = store.verify_audit_chain()
    assert result["verified"] and result["checked"] == 2
    store.db.execute("UPDATE audit_log SET detail='edited' WHERE id=1")
    store.db.commit()
    broken = store.verify_audit_chain()
    assert broken["verified"] is False and broken["broken_at_id"] == 1


def test_audit_chain_endpoint():
    client.post("/api/v1/security/vault", json={
        "label": "chain-check", "value": "SYNTH-1"})
    result = client.get("/api/v1/security/audit-chain/verify").json()
    assert result["verified"] is True and result["checked"] >= 1


# --- Backup / restore ---
def test_backup_roundtrip_and_checksum_tamper():
    store = Store()
    store.save_decision("BK-1", "ACC-1", 900_000, 95, "BLOCK", [])
    store.audit_entry("admin", "test", "backup", "seed")
    backup = store.export_backup()
    assert backup["checksum_sha256"]
    restored = Store()
    result = restored.import_backup(backup)
    assert result["checksum_verified"] and result["restored"]["decisions"] == 1
    assert restored.stats()["blocked"] == 1
    assert result["audit_chain"]["verified"] is True
    tampered = {**backup, "tables": {**backup["tables"],
                "decisions": [{**backup["tables"]["decisions"][0],
                               "amount": 1}]}}
    try:
        Store().import_backup(tampered)
        raise AssertionError("tampered backup must be refused")
    except ValueError:
        pass


def test_backup_api_export_import():
    backup = client.get("/api/v1/security/backup/export").json()
    assert backup["format"] == "bankshield-backup-v1"
    result = client.post("/api/v1/security/backup/import",
                         json={"backup": backup}).json()
    assert result["checksum_verified"] is True
    bad = client.post("/api/v1/security/backup/import", json={
        "backup": {**backup, "checksum_sha256": "0" * 64}})
    assert bad.status_code == 422


# --- Health / dashboard ---
def test_health_security_section_and_dashboard_panel():
    health = client.get("/api/v1/health").json()
    assert health["version"] == "0.9.0" and health["phase"] == "4"
    sec = health["security"]
    assert sec["waf_enabled"] is True
    assert sec["field_encryption"]["mode"]
    assert sec["audit_chain"]["verified"] is True
    page = client.get("/").text
    assert "v0.9" in page and "Enterprise security layers" in page
    assert "Verify audit chain" in page
