from datetime import datetime, timedelta, timezone

from app.engine import RiskEngine, TxnEvent
from app.generator import corporate_profile, retail_profile

NOW = datetime(2026, 12, 29, 11, 0, tzinfo=timezone.utc)


def rules(result):
    return {s["rule"] for s in result["signals"]}


def test_normal_corporate_payment_allows():
    engine = RiskEngine()
    txn = TxnEvent("T1", "CORP-SYNTH-001", "VENDOR-01", 250_000, NOW,
                   maker_id="m1", checker_id="c1",
                   maker_device="device-maker-01", checker_device="device-checker-01",
                   maker_ip="203.0.113.10", checker_ip="203.0.113.11",
                   approval_seconds=1800)
    result = engine.score_transaction(txn, corporate_profile())
    assert result["decision"] == "ALLOW"
    assert result["score"] < 40


def test_maker_checker_same_device_auto_hold():
    engine = RiskEngine()
    txn = TxnEvent("T2", "CORP-SYNTH-001", "VENDOR-01", 250_000, NOW,
                   maker_id="m1", checker_id="c1",
                   maker_device="device-x", checker_device="device-x")
    result = engine.score_transaction(txn, corporate_profile())
    assert "maker_checker_same_device" in rules(result)
    assert result["decision"] in ("HOLD", "BLOCK")
    assert result["auto_hold"] is True


def test_new_beneficiary_large_immediate():
    engine = RiskEngine()
    txn = TxnEvent("T3", "RETAIL-SYNTH-001", "NEW-PAYEE", 500_000, NOW,
                   beneficiary_added_minutes_ago=4)
    result = engine.score_transaction(txn, retail_profile())
    assert "new_beneficiary_immediate_large" in rules(result)
    assert "amount_anomaly" in rules(result)
    assert result["decision"] in ("STEP_UP", "HOLD", "BLOCK")


def test_velocity_and_adaptive_pattern():
    engine = RiskEngine()
    profile = corporate_profile()
    result = None
    for i in range(8):
        txn = TxnEvent(f"V{i}", "CORP-SYNTH-001", f"PAYEE-{i}", 600_000 + i * 37_000,
                       NOW + timedelta(seconds=30 * i),
                       beneficiary_added_minutes_ago=5)
        result = engine.score_transaction(txn, profile)
    assert "velocity_count_10m" in rules(result)
    assert "adaptive_fraud_pattern" in rules(result)
    assert result["decision"] in ("HOLD", "BLOCK")


def test_structuring_pattern():
    engine = RiskEngine()
    profile = retail_profile()
    result = None
    for i in range(4):
        txn = TxnEvent(f"S{i}", "RETAIL-SYNTH-001", "PAYEE-X", 49_999,
                       NOW + timedelta(minutes=5 * i))
        result = engine.score_transaction(txn, profile)
    assert "structuring_pattern" in rules(result)


def test_ai_attack_flags():
    engine = RiskEngine()
    txn = TxnEvent("AI1", "CORP-SYNTH-001", "VENDOR-01", 250_000, NOW,
                   deepfake_approval_suspected=True, prompt_injection_attempt=True,
                   api_requests_per_minute=400, headless_browser=True)
    result = engine.score_transaction(txn, corporate_profile())
    assert {"deepfake_approval_suspected", "prompt_injection_attempt",
            "bot_api_rate", "headless_browser"} <= rules(result)
    assert result["decision"] in ("HOLD", "BLOCK")


def test_login_credential_stuffing_bot():
    engine = RiskEngine()
    result = engine.score_login(
        account_id="RETAIL-SYNTH-001", profile=retail_profile(),
        device_id="unknown-device", ip="198.51.100.9", country="RU",
        failed_attempts_10m=9, distinct_accounts_from_ip_10m=40,
        otp_requests_10m=6, api_requests_per_minute=500, headless_browser=True)
    assert "credential_stuffing_bot" in rules(result)
    assert "impossible_travel" not in rules(result)  # no last-login data given
    assert result["decision"] in ("HOLD", "BLOCK")


def test_login_impossible_travel():
    engine = RiskEngine()
    result = engine.score_login(
        account_id="RETAIL-SYNTH-001", profile=retail_profile(),
        device_id="device-retail-01", ip="198.51.100.9", country="US",
        minutes_since_last_login=45, last_login_country="IN")
    assert "impossible_travel" in rules(result)


def test_every_decision_explained():
    engine = RiskEngine()
    txn = TxnEvent("E1", "CORP-SYNTH-001", "MULE-1", 990_000, NOW,
                   beneficiary_added_minutes_ago=3, session_risk=25,
                   maker_device="d", checker_device="d")
    result = engine.score_transaction(txn, corporate_profile())
    assert result["signals"], "decision must carry reasons"
    assert all(s["detail"] and s["weight"] > 0 for s in result["signals"])
