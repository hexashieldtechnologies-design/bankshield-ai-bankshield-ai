"""bankshield-ai — FastAPI core (v0.9, Phase 4 adaptive AI defence).

Defensive prototype. Synthetic data only. No real bank system is
connected, scanned or touched.
"""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import timedelta
import secrets as _secrets
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.responses import HTMLResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from .dashboard import DASHBOARD_HTML
from .engine import (RULE_CHANGELOG, RULE_VERSION, AccountProfile,
                     RiskEngine, TxnEvent)
from .generator import (SCENARIOS, corporate_profile, retail_profile,
                        run_all_scenarios, run_demo)
from .database import database_config, sqlite_path
from .notifications import TEMPLATES, render_notification
from .rbac import rbac_enabled, require_role, role_for_key
from .security import (TokenBucketLimiter, api_key_configured,
                       rate_limit_middleware, require_api_key)
from .threat_intel import ThreatIntel, parse_blocklist
from .events import EventBus, sse_format
from .incident import build_incident_report, incident_markdown
from .store import Store
from .channels import CHANNEL_PROFILES, channel_profile, cooling_enforcement, normalize_channel
from .pdf_report import markdown_to_pdf
from .tenancy import DEFAULT_TENANT, normalize_tenant, tenant_key
from .velocity import make_velocity_counters
from .webhooks import WebhookNotifier
from .crypto import FieldCipher, mask
from .mfa import (OTP_MAX_ATTEMPTS, OTP_TTL_SECONDS, MfaService,
                  mfa_demo_mode)
from .waf import waf_enabled, waf_middleware, waf_mode
from .config import validate_config
from .adaptive import (PLAYBOOKS, AdaptiveThresholds, AttackerProfiler,
                       FederatedSimulation, PlaybookEngine,
                       assess_voice_approval, guard_chatbot_input)

app = FastAPI(title="bankshield-ai", version="0.9.0",
              description="Real-time bank fraud firewall prototype — synthetic data only.")
app.state.rate_limiter = TokenBucketLimiter(
    int(os.environ.get("BANKSHIELD_RATE_LIMIT_PER_MIN", "300")))
rate_limit_middleware(app, app.state.rate_limiter)

import time as _time
@app.middleware("http")
async def request_tracing(request: Request, call_next):
    request_id = request.headers.get("X-Request-Id") or uuid.uuid4().hex
    request.state.request_id = request_id
    start = _time.perf_counter()
    response = await call_next(request)
    response.headers["X-Request-Id"] = request_id
    response.headers["X-Process-Time-Ms"] = f"{(_time.perf_counter()-start)*1000:.2f}"
    return response

def _error(request: Request, status: int, message, details=None):
    rid = getattr(request.state, "request_id", None) or request.headers.get("X-Request-Id") or uuid.uuid4().hex
    body = {"detail": message,
            "error": {"code": status, "message": str(message),
                      "request_id": rid, "details": details}}
    return JSONResponse(body, status_code=status, headers={"X-Request-Id": rid})

@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    return _error(request, exc.status_code, exc.detail)

@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    return _error(request, 422, "validation error", exc.errors())

@app.exception_handler(Exception)
async def unhandled_error(request: Request, exc: Exception):
    return _error(request, 500, "internal error")

engine = RiskEngine()
_DB_PATH = sqlite_path()
store = Store(_DB_PATH)
bus = EventBus()
velocity = make_velocity_counters(_DB_PATH)
webhooks = WebhookNotifier()
threat_intel = ThreatIntel()
threat_intel.load(store.threat_intel_entries())
engine.weight_adjustments = store.signal_adjustments()
app.state.threat_intel = threat_intel
app.state.bus = bus
app.state.velocity = velocity
app.state.webhooks = webhooks


def _publish(event_type: str, payload: dict, webhook: bool = False) -> dict:
    event = bus.publish(event_type, payload)
    if webhook:
        result = webhooks.send_with_retry(event_type, payload)
        store.record_webhook(event_type, result)
        if result.get("dead_letter"):
            store.record_dead_letter(event_type, result)
    return event


# Phase 4 adaptive defence state (shared across tenant engines)
adaptive_thresholds = AdaptiveThresholds()
engine.adaptive = adaptive_thresholds
attacker_profiler = AttackerProfiler()
federated = FederatedSimulation()
playbook_engine = PlaybookEngine()
app.state.adaptive_thresholds = adaptive_thresholds
app.state.attacker_profiler = attacker_profiler
app.state.federated = federated
app.state.playbooks = playbook_engine

cipher = FieldCipher()
mfa = MfaService()
app.state.cipher = cipher
app.state.mfa = mfa


def _on_waf_block(event: dict) -> None:
    store.record_waf_event(event)
    _publish("waf_block", event, webhook=event.get("action") == "blocked")


waf_middleware(app, on_block=_on_waf_block)

# Synthetic account registry, scoped per tenant (v0.5 isolation):
# same account_id in two banks = two separate profiles/engines/graphs.
PROFILES: dict[tuple[str, str], AccountProfile] = {}
ENGINES: dict[str, RiskEngine] = {DEFAULT_TENANT: engine}


def engine_for(tenant_id: str = DEFAULT_TENANT) -> RiskEngine:
    tenant = normalize_tenant(tenant_id)
    if tenant not in ENGINES:
        fresh = RiskEngine()
        fresh.weight_adjustments = store.signal_adjustments()
        fresh.adaptive = adaptive_thresholds
        ENGINES[tenant] = fresh
    return ENGINES[tenant]


def profile_for(account_id: str, tenant_id: str = DEFAULT_TENANT) -> AccountProfile:
    tenant = normalize_tenant(tenant_id)
    key = (tenant, account_id)
    if key not in PROFILES:
        if tenant == DEFAULT_TENANT and account_id == corporate_profile().account_id:
            profile = corporate_profile()
        elif tenant == DEFAULT_TENANT and account_id == retail_profile().account_id:
            profile = retail_profile()
        else:
            profile = AccountProfile(account_id=account_id)
        profile.tenant_id = tenant
        PROFILES[key] = profile
    return PROFILES[key]


def tenant_of(header_value: str | None, body_value: str | None = None) -> str:
    try:
        return normalize_tenant(body_value or header_value)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


class LoginEvent(BaseModel):
    model_config = {"json_schema_extra": {"examples": [{
        "tenant_id": "demo-bank", "account_id": "ACC-1001",
        "device_id": "dev-1", "ip": "203.0.113.10", "country": "IN",
        "sim_changed_hours_ago": 6, "failed_attempts_10m": 7}]}}
    tenant_id: str | None = None
    account_id: str
    device_id: str
    ip: str
    country: str = "IN"
    home_country: str = "IN"
    failed_attempts_10m: int = 0
    distinct_accounts_from_ip_10m: int = 0
    minutes_since_last_login: float | None = None
    last_login_country: str | None = None
    otp_requests_10m: int = 0
    api_requests_per_minute: int = 0
    headless_browser: bool = False
    lat: float | None = None
    lon: float | None = None
    last_lat: float | None = None
    last_lon: float | None = None
    sim_changed_hours_ago: float | None = None
    device_changed_hours_ago: float | None = None
    sim_swap_suspected: bool = False


class TransactionEvent(BaseModel):
    model_config = {"json_schema_extra": {"examples": [{
        "tenant_id": "demo-bank", "transaction_id": "TXN-9001",
        "from_account": "ACC-1001", "to_account": "ACC-2002",
        "amount": 75000, "channel": "upi",
        "beneficiary_added_minutes_ago": 20,
        "sim_changed_hours_ago": 5}]}}
    tenant_id: str | None = None
    transaction_id: str
    from_account: str
    to_account: str
    amount: float = Field(gt=0)
    channel: str = "net_banking"
    device_id: str | None = None
    ip: str | None = None
    beneficiary_added_minutes_ago: float | None = None
    maker_id: str | None = None
    checker_id: str | None = None
    maker_device: str | None = None
    checker_device: str | None = None
    maker_ip: str | None = None
    checker_ip: str | None = None
    approval_seconds: float | None = None
    session_risk: int = 0
    deepfake_approval_suspected: bool = False
    prompt_injection_attempt: bool = False
    api_requests_per_minute: int = 0
    headless_browser: bool = False
    sim_changed_hours_ago: float | None = None
    device_changed_hours_ago: float | None = None
    sim_swap_suspected: bool = False
    sensitive_reference: str | None = None  # stored encrypted only (v0.6)
    # Deepfake / voice-approval detector inputs (v0.9 simulation)
    approval_channel: str = "app"  # app | voice | video
    voice_clone_probability: float | None = None
    voice_liveness_score: float | None = None
    video_liveness_score: float | None = None
    lip_sync_mismatch: bool = False


class BeneficiaryCheck(BaseModel):
    tenant_id: str | None = None
    account_id: str
    payee_account: str
    amount: float = Field(gt=0)
    added_minutes_ago: float
    channel: str = "net_banking"


class MakerCheckerCheck(BaseModel):
    maker_id: str
    checker_id: str
    maker_device: str | None = None
    checker_device: str | None = None
    maker_ip: str | None = None
    checker_ip: str | None = None
    approval_seconds: float | None = None


class AlertAction(BaseModel):
    action: str  # release | confirm_fraud | freeze | assign | escalate | note
    actor: str = "analyst"
    assignee: str | None = None
    note: str | None = None


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return DASHBOARD_HTML


def security_status() -> dict:
    return {"waf_enabled": waf_enabled(), "waf_mode": waf_mode(),
            "waf_events": store.waf_summary(),
            "security_headers": ["CSP", "X-Content-Type-Options",
                                 "X-Frame-Options", "Referrer-Policy",
                                 "Permissions-Policy", "HSTS on HTTPS"],
            "field_encryption": cipher.status(),
            "mfa": mfa.status(),
            "audit_chain": store.verify_audit_chain(),
            "rbac_enabled": rbac_enabled(),
            "rate_limit_per_min": app.state.rate_limiter.limit}


@app.get("/api/v1/health")
def health() -> dict:
    return {"status": "ok", "service": "bankshield-ai", "version": "0.9.0",
            "phase": "4",
            "api_stability": "v1 frozen; additive changes only",
            "config": validate_config(),
            "multi_tenant": True, "default_tenant": DEFAULT_TENANT,
            "channels": sorted(CHANNEL_PROFILES),
            "data": "synthetic only", "prototype": True,
            "admin_auth_enabled": api_key_configured(),
            "rate_limit_per_min": app.state.rate_limiter.limit,
            "velocity_backend": velocity.backend,
            "webhook": webhooks.status(),
            "event_subscribers": bus.subscriber_count,
            "rbac_enabled": rbac_enabled(),
            "roles": ["viewer", "analyst", "admin"],
            "threat_intel": threat_intel.summary(),
            "database": {k: v for k, v in database_config().items()
                         if k != "url"},
            "feedback_adjusted_rules": len(engine.weight_adjustments),
            "security": security_status(),
            "adaptive": {"attackers": attacker_profiler.summary(),
                         "thresholds_adapted": sum(
                             1 for t in adaptive_thresholds.all_thresholds()
                             if t["adapted"]),
                         "federated_round": federated.status()["round"],
                         "playbooks": playbook_engine.summary()}}


@app.get("/api/v1/ready")
def ready() -> dict:
    config = validate_config()
    checks = {"config_valid": config["valid"],
              "database": bool(database_config()),
              "audit_chain": store.verify_audit_chain().get("valid", True)}
    return {"ready": all(checks.values()), "checks": checks,
            "version": "0.9.0", "phase": "4", "data": "synthetic only"}


@app.get("/api/v1/config/validate")
def config_validate() -> dict:
    return validate_config()


@app.get("/api/v1/rules")
def rules_info() -> dict:
    """Phase 1 Final rule versioning — which rules scored a decision."""
    return {"rule_version": RULE_VERSION, "changelog": RULE_CHANGELOG,
            "decision_bands": {"ALLOW": "0-39", "STEP_UP": "40-64",
                               "HOLD": "65-84", "BLOCK": "85-100"},
            "guardrails": ["trusted_pattern_cap", "weak_signals_only_cap"],
            "data": "synthetic only"}


@app.post("/api/v1/events/login")
def score_login(event: LoginEvent,
                x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, event.tenant_id)
    result = engine_for(tenant).score_login(
        account_id=event.account_id, profile=profile_for(event.account_id, tenant),
        device_id=event.device_id, ip=event.ip, country=event.country,
        home_country=event.home_country,
        failed_attempts_10m=event.failed_attempts_10m,
        distinct_accounts_from_ip_10m=event.distinct_accounts_from_ip_10m,
        minutes_since_last_login=event.minutes_since_last_login,
        last_login_country=event.last_login_country,
        otp_requests_10m=event.otp_requests_10m,
        api_requests_per_minute=event.api_requests_per_minute,
        headless_browser=event.headless_browser,
        ip_blocklisted=threat_intel.check(event.ip)["blocklisted"],
        lat=event.lat, lon=event.lon,
        last_lat=event.last_lat, last_lon=event.last_lon,
        sim_changed_hours_ago=event.sim_changed_hours_ago,
        device_changed_hours_ago=event.device_changed_hours_ago,
        sim_swap_suspected=event.sim_swap_suspected)
    actor = attacker_profiler.observe(
        tenant_id=tenant, ip=event.ip, device_id=event.device_id,
        account_id=event.account_id, signals=result.get("signals"),
        decision=result.get("decision"), score=result.get("score", 0))
    _publish("login_scored", {"tenant_id": tenant, "account_id": event.account_id,
                              "score": result.get("score"),
                              "decision": result.get("decision")},
             webhook=result.get("decision") in ("HOLD", "BLOCK"))
    return {"tenant_id": tenant, "account_id": event.account_id, **result,
            "attacker_profile": actor,
            "recommended_playbooks": playbook_engine.recommend(
                result.get("signals", []), result.get("decision", "ALLOW"))}


@app.post("/api/v1/transactions/score")
def score_transaction(event: TransactionEvent,
                      x_tenant_id: str | None = Header(default=None),
                      x_session_token: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, event.tenant_id)
    session_info = None
    if x_session_token:  # session protection: validate when presented
        try:
            payload = mfa.verify_session(x_session_token)
        except ValueError as exc:
            raise HTTPException(401, str(exc))
        if store.session_revoked(payload["jti"]):
            raise HTTPException(401, "session revoked")
        if payload["sub"] != event.from_account or payload["tenant_id"] != tenant:
            raise HTTPException(403, "session does not match account/tenant")
        session_info = {"verified": True, "device_id": payload["device_id"]}
    data = event.model_dump()
    data.pop("sensitive_reference", None)  # encrypted separately, not scored
    data["tenant_id"] = tenant
    data["channel"] = normalize_channel(event.channel)
    txn = TxnEvent(ts=datetime.now(timezone.utc),
                   ip_blocklisted=threat_intel.check(event.ip)["blocklisted"],
                   **data)
    result = engine_for(tenant).score_transaction(
        txn, profile_for(event.from_account, tenant))
    encrypted_ref = (cipher.encrypt(event.sensitive_reference)
                      if event.sensitive_reference else None)
    store.save_decision(event.transaction_id, event.from_account, event.amount,
                        result["score"], result["decision"], result["signals"],
                        tenant_id=tenant, encrypted_reference=encrypted_ref)
    if result["decision"] == "ALLOW":
        profile_for(event.from_account, tenant).learn(
            event.amount, txn.ts.hour, event.device_id, event.to_account)
    counters = {
        "account_1h": velocity.incr(tenant_key(tenant, "account", event.from_account), event.amount, 3600),
        "account_10m": velocity.incr(tenant_key(tenant, "account", event.from_account), event.amount, 600),
        "payee_1h": velocity.incr(tenant_key(tenant, "payee", event.to_account), event.amount, 3600),
    }
    if event.ip:
        counters["ip_10m"] = velocity.incr(tenant_key(tenant, "ip", event.ip), 0, 600)
    _publish("transaction_scored",
             {"tenant_id": tenant, "transaction_id": event.transaction_id,
              "account_id": event.from_account, "amount": event.amount,
              "score": result["score"], "decision": result["decision"],
              "signals": [sig["rule"] for sig in result["signals"]]},
             webhook=result["decision"] in ("HOLD", "BLOCK"))
    actor = attacker_profiler.observe(
        tenant_id=tenant, ip=event.ip, device_id=event.device_id,
        account_id=event.from_account, signals=result["signals"],
        decision=result["decision"], score=result["score"],
        channel=data["channel"])
    recommended = playbook_engine.recommend(result["signals"],
                                            result["decision"])
    notification = render_notification(result["decision"], event.amount,
                                       event.transaction_id)
    return {"tenant_id": tenant, "transaction_id": event.transaction_id, **result,
            "velocity": counters, "session": session_info,
            "sensitive_reference": (
                {"stored": "encrypted", "masked": mask(event.sensitive_reference)}
                if event.sensitive_reference else None),
            "customer_notification_preview": notification,
            "attacker_profile": actor,
            "recommended_playbooks": recommended}


@app.post("/api/v1/beneficiaries/check")
def check_beneficiary(check: BeneficiaryCheck,
                      x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, check.tenant_id)
    enforcement = cooling_enforcement(check.channel, check.amount,
                                      check.added_minutes_ago)
    risk, reasons = 0, []
    if enforcement["enforced"]:
        risk, reasons = 80, [enforcement["reason"] + " — HOLD enforced"]
    elif enforcement["cooling_active"]:
        risk, reasons = 35, ["New beneficiary inside cooling period — step-up recommended"]
    senders = engine_for(tenant).payee_senders.get(check.payee_account, set())
    if len(senders) >= 5:
        risk = min(100, risk + 25)
        reasons.append(f"Payee received from {len(senders)} unrelated senders (mule fan-in)")
    return {"tenant_id": tenant, "payee_account": check.payee_account,
            "risk": risk, "cooling_active": enforcement["cooling_active"],
            "cooling_enforced": enforcement["enforced"],
            "cooling": enforcement, "reasons": reasons}


@app.post("/api/v1/maker-checker/verify")
def verify_maker_checker(check: MakerCheckerCheck) -> dict:
    violations = []
    if check.maker_device and check.maker_device == check.checker_device:
        violations.append("maker_checker_same_device")
    if check.maker_ip and check.maker_ip == check.checker_ip and check.maker_id != check.checker_id:
        violations.append("maker_checker_same_ip")
    if check.approval_seconds is not None and check.approval_seconds < 30:
        violations.append("instant_checker_approval")
    return {"integrity_ok": not violations, "violations": violations,
            "action": "AUTO_HOLD" if violations else "ALLOW"}


@app.get("/api/v1/alerts", dependencies=[Depends(require_role("viewer"))])
def list_alerts(status: str | None = None,
                x_tenant_id: str | None = Header(default=None)) -> list:
    return store.alerts(status, tenant_of(x_tenant_id) if x_tenant_id else None)


@app.get("/api/v1/alerts/{alert_id}", dependencies=[Depends(require_role("viewer"))])
def alert_detail(alert_id: int,
                 x_tenant_id: str | None = Header(default=None)) -> dict:
    alert = store.alert_detail(
        alert_id, tenant_of(x_tenant_id) if x_tenant_id else None)
    if alert is None:
        raise HTTPException(404, "alert not found")
    return alert


@app.post("/api/v1/alerts/{alert_id}/action",
          dependencies=[Depends(require_role("analyst"))])
def alert_action(alert_id: int, body: AlertAction,
                 x_tenant_id: str | None = Header(default=None)) -> dict:
    if body.action not in ("release", "confirm_fraud", "freeze",
                           "assign", "escalate", "note"):
        raise HTTPException(422, "unknown alert action")
    try:
        updated = store.alert_action(
            alert_id, body.action, body.actor, assignee=body.assignee,
            note=body.note,
            tenant_id=tenant_of(x_tenant_id) if x_tenant_id else None)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    if updated is None:
        raise HTTPException(404, "alert not found")
    feedback = store.apply_feedback(alert_id, body.action, body.actor)
    if body.action in ("confirm_fraud", "release"):
        adaptive_thresholds.feedback(
            tenant_id=updated.get("tenant_id") or DEFAULT_TENANT,
            channel="net_banking", outcome=body.action, actor=body.actor)
    if feedback:
        for tenant_engine in ENGINES.values():
            tenant_engine.weight_adjustments = store.signal_adjustments()
        updated["feedback_adjustments"] = feedback
    _publish("alert_action", {"alert_id": alert_id, "action": body.action,
                              "actor": body.actor, "status": updated["status"]},
             webhook=body.action in ("confirm_fraud", "freeze", "escalate"))
    return updated


@app.get("/api/v1/audit", dependencies=[Depends(require_role("analyst"))])
def audit_log(limit: int = 50) -> list:
    return store.audit(min(limit, 200))


@app.get("/api/v1/accounts/{account_id}/risk")
def account_risk(account_id: str,
                 x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id)
    profile = profile_for(account_id, tenant)
    recent = [d for d in store.recent_decisions(100, tenant)
              if d["account_id"] == account_id][:10]
    return {**profile.summary(), **profile.customer_risk(),
            "recent_decisions": recent}


@app.get("/api/v1/customers/{account_id}/risk-profile")
def customer_risk_profile(account_id: str,
                          x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id)
    profile = profile_for(account_id, tenant)
    decisions = [d for d in store.recent_decisions(200, tenant)
                 if d["account_id"] == account_id]
    held = sum(1 for d in decisions if d["decision"] in ("HOLD", "BLOCK"))
    return {"tenant_id": tenant, **profile.summary(),
            **profile.customer_risk(),
            "scored_transactions": len(decisions),
            "held_or_blocked": held,
            "recommendation": ("enhanced monitoring + call-back for high value"
                               if profile.customer_risk()["customer_risk_band"] == "HIGH"
                               else "standard monitoring")}


@app.get("/api/v1/graph/mule-suspects")
def mule_suspects(x_tenant_id: str | None = Header(default=None)) -> list:
    return engine_for(tenant_of(x_tenant_id)).graph.suspects()


@app.get("/api/v1/graph/summary")
def graph_summary(x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id)
    return {"tenant_id": tenant, **engine_for(tenant).graph.summary()}


@app.get("/api/v1/graph/export")
def graph_export(x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id)
    return {"tenant_id": tenant, **engine_for(tenant).graph.export()}


@app.get("/api/v1/stats")
def stats(x_tenant_id: str | None = Header(default=None)) -> dict:
    return store.stats(tenant_of(x_tenant_id) if x_tenant_id else None)


@app.get("/api/v1/stats/series")
def stats_series(x_tenant_id: str | None = Header(default=None)) -> dict:
    return store.series(tenant_of(x_tenant_id) if x_tenant_id else None)


@app.get("/api/v1/decisions")
def decisions(limit: int = 20,
              x_tenant_id: str | None = Header(default=None)) -> list:
    return store.recent_decisions(
        min(limit, 100), tenant_of(x_tenant_id) if x_tenant_id else None)


@app.get("/api/v1/tenants")
def list_tenants() -> dict:
    return {"default_tenant": DEFAULT_TENANT,
            "active_engines": sorted(ENGINES),
            "tenants_with_decisions": store.tenants(),
            "isolation": "decisions/alerts/cases/profiles/velocity/graph "
                         "are tenant-scoped (X-Tenant-Id header)"}


@app.get("/api/v1/channels")
def list_channels() -> dict:
    return {"channels": [channel_profile(name) for name in CHANNEL_PROFILES],
            "note": "prototype scoring defaults, not any bank's real limits"}


@app.post("/api/v1/demo/run", dependencies=[Depends(require_role("admin"))])
def demo_run() -> dict:
    """Run the 1,113-transaction synthetic attack replay on a fresh engine
    and record a sample of decisions for the dashboard."""
    fresh = RiskEngine()
    result = run_demo(fresh)
    # Seed dashboard with the first attack decisions (full set stays in stats
    # of the demo result; storing 1,113 rows is fine too, but keep it light)
    from .generator import attack_transactions, corporate_profile as cp
    sample_engine = RiskEngine()
    for txn in attack_transactions()[:30]:
        r = sample_engine.score_transaction(txn, cp())
        store.save_decision(txn.transaction_id, txn.from_account, txn.amount,
                            r["score"], r["decision"], r["signals"])
    _publish("demo_run", {"attempted": result.get("attempted_transactions"),
                          "detection_at": result.get("detection_at_transaction"),
                          "protected_percent": result.get("protected_percent")})
    return result


@app.get("/api/v1/events/history")
def events_history(limit: int = 50) -> list:
    return bus.history(min(limit, 200))


@app.get("/api/v1/events/stream")
async def events_stream(request: Request, once: int = 0,
                        api_key: str | None = None,
                        last_event_id: int | None = None):
    """Server-Sent Events live feed. EventSource cannot send headers, so
    when admin auth is configured the dashboard passes ?api_key=.
    ?once=1 returns the buffered history snapshot and closes (tests)."""
    if rbac_enabled() and role_for_key(api_key) is None:
        raise HTTPException(401, "valid api_key query parameter required")
    # Phase 2 Final reconnect/resume: EventSource sends Last-Event-ID
    # automatically; ?last_event_id= works for other clients/tests.
    resume_from = last_event_id
    if resume_from is None:
        hdr = request.headers.get("last-event-id")
        resume_from = int(hdr) if hdr and hdr.isdigit() else None
    async def gen():
        last_sent = 0
        if resume_from is not None:
            replay = bus.since(resume_from)
            if replay["gap"]:
                yield sse_format({"id": replay["latest_id"],
                                  "type": "replay_gap",
                                  "data": {"missed_before_id":
                                           replay["oldest_id"],
                                           "action": "refetch history/stats"}})
            for event in replay["events"]:
                last_sent = event["id"]; yield sse_format(event)
        else:
            for event in bus.history(50):
                last_sent = event["id"]; yield sse_format(event)
        if once:
            return
        queue = bus.subscribe()
        try:
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15)
                    if event["id"] <= last_sent:
                        continue  # dedupe replay/live overlap
                    last_sent = event["id"]
                    yield sse_format(event)
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            bus.unsubscribe(queue)
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


@app.get("/api/v1/velocity/{account_id}")
def velocity_snapshot(account_id: str,
                      x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id)
    key = tenant_key(tenant, "account", account_id)
    return {"tenant_id": tenant, "account_id": account_id,
            "backend": velocity.backend,
            "account_10m": velocity.snapshot(key, 600),
            "account_1h": velocity.snapshot(key, 3600)}


@app.get("/api/v1/webhooks/status", dependencies=[Depends(require_role("viewer"))])
def webhook_status() -> dict:
    return {**webhooks.status(), "deliveries": store.webhook_deliveries(20),
            "dead_letters": store.webhook_dead_letters(20)}


@app.post("/api/v1/webhooks/test", dependencies=[Depends(require_role("admin"))])
def webhook_test() -> dict:
    result = webhooks.send_with_retry("webhook_test",
                           {"service": "bankshield-ai", "version": "0.9.0",
                            "data": "synthetic only"})
    store.record_webhook("webhook_test", result)
    if result.get("dead_letter"):
        store.record_dead_letter("webhook_test", result)
    _publish("webhook_test", result)
    return result


@app.get("/api/v1/incident/report.json",
         dependencies=[Depends(require_role("analyst"))])
def incident_json() -> dict:
    report = build_incident_report(store, engine)
    report["cases"] = store.cases()
    report["threat_intel"] = threat_intel.summary()
    report["feedback_weights"] = store.feedback_weights()
    report["security"] = security_status()
    report["rule_version"] = RULE_VERSION
    report["rule_changelog"] = RULE_CHANGELOG
    report["event_bus"] = {"latest_id": bus.latest_id,
                           "subscribers": bus.subscriber_count}
    return report


@app.get("/api/v1/incident/report.md",
         dependencies=[Depends(require_role("analyst"))])
def incident_md() -> PlainTextResponse:
    report = incident_json()
    return PlainTextResponse(
        incident_markdown(report), media_type="text/markdown",
        headers={"Content-Disposition":
                 "attachment; filename=bankshield-incident-report.md"})


@app.get("/api/v1/incident/report.pdf",
         dependencies=[Depends(require_role("analyst"))])
def incident_pdf() -> Response:
    report = incident_json()
    pdf = markdown_to_pdf(incident_markdown(report))
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition":
                             "attachment; filename=bankshield-incident-report.pdf"})


@app.get("/api/v1/scenarios")
def list_scenarios() -> dict:
    return {"scenarios": sorted(SCENARIOS), "data": "synthetic only"}


@app.post("/api/v1/scenarios/run", dependencies=[Depends(require_role("admin"))])
def scenarios_run() -> dict:
    return run_all_scenarios()


@app.post("/api/v1/scenarios/{name}/run",
          dependencies=[Depends(require_role("admin"))])
def scenario_run(name: str) -> dict:
    fn = SCENARIOS.get(name)
    if fn is None:
        raise HTTPException(404, f"unknown scenario; choose from {sorted(SCENARIOS)}")
    return fn(RiskEngine())


# --- v0.4 Phase 2 Upgrade: cases, threat intel, notifications, feedback ---
class CaseCreate(BaseModel):
    tenant_id: str | None = None
    title: str
    account_id: str | None = None
    priority: str = "P2"
    assignee: str | None = None
    summary: str | None = None
    alert_ids: list[int] = []
    actor: str = "analyst"


class CaseAction(BaseModel):
    action: str  # close | reopen | assign | escalate | note
    actor: str = "analyst"
    assignee: str | None = None
    summary: str | None = None


class ThreatIntelImport(BaseModel):
    content: str  # local file content pasted/uploaded by analyst
    source: str = "local-file"
    actor: str = "analyst"


class NotificationPreview(BaseModel):
    decision: str  # STEP_UP | HOLD | BLOCK
    amount: float = Field(gt=0)
    reference: str
    language: str = "hinglish"


@app.get("/api/v1/auth/whoami")
def whoami(x_api_key: str | None = Header(default=None)) -> dict:
    return {"role": role_for_key(x_api_key),
            "rbac_enabled": rbac_enabled(),
            "roles": ["viewer", "analyst", "admin"],
            "note": "send X-API-Key header; viewer=read, analyst=actions, "
                    "admin=demo/scenarios/webhook-test/feedback-reset"}


@app.get("/api/v1/cases", dependencies=[Depends(require_role("viewer"))])
def list_cases(status: str | None = None,
               x_tenant_id: str | None = Header(default=None)) -> list:
    return store.cases(status, tenant_of(x_tenant_id) if x_tenant_id else None)


@app.post("/api/v1/cases", dependencies=[Depends(require_role("analyst"))])
def create_case(body: CaseCreate,
                x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, body.tenant_id)
    case = store.create_case(body.title, body.account_id, body.priority,
                             body.assignee, body.summary, body.alert_ids,
                             body.actor, tenant_id=tenant)
    _publish("case_created", {"case_id": case["id"], "title": body.title,
                              "alerts": case["alert_count"]})
    return case


@app.get("/api/v1/cases/{case_id}",
         dependencies=[Depends(require_role("viewer"))])
def case_detail(case_id: int,
                x_tenant_id: str | None = Header(default=None)) -> dict:
    case = store.case_detail(
        case_id, tenant_of(x_tenant_id) if x_tenant_id else None)
    if case is None:
        raise HTTPException(404, "case not found")
    return case


@app.post("/api/v1/cases/{case_id}/alerts/{alert_id}",
          dependencies=[Depends(require_role("analyst"))])
def link_alert(case_id: int, alert_id: int) -> dict:
    try:
        case = store.link_alert_to_case(case_id, alert_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    if case is None:
        raise HTTPException(404, "case not found")
    _publish("case_alert_linked", {"case_id": case_id, "alert_id": alert_id})
    return case


@app.post("/api/v1/cases/{case_id}/action",
          dependencies=[Depends(require_role("analyst"))])
def case_action(case_id: int, body: CaseAction) -> dict:
    try:
        case = store.case_action(case_id, body.action, body.actor,
                                 assignee=body.assignee,
                                 summary=body.summary)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    if case is None:
        raise HTTPException(404, "case not found")
    _publish("case_action", {"case_id": case_id, "action": body.action,
                             "status": case["status"]},
             webhook=body.action in ("escalate", "close"))
    return case


@app.get("/api/v1/threat-intel",
         dependencies=[Depends(require_role("viewer"))])
def threat_intel_list() -> dict:
    return {**threat_intel.summary(),
            "entries_detail": store.threat_intel_entries()}


@app.post("/api/v1/threat-intel/import",
          dependencies=[Depends(require_role("analyst"))])
def threat_intel_import(body: ThreatIntelImport) -> dict:
    entries, errors = parse_blocklist(body.content, body.source)
    added = store.import_threat_intel(entries, body.actor)
    threat_intel.load(store.threat_intel_entries())
    _publish("threat_intel_imported", {"added": added,
                                       "total": threat_intel.summary()["entries"]})
    return {"parsed": len(entries), "added": added, "errors": errors,
            "total_entries": threat_intel.summary()["entries"]}


@app.get("/api/v1/threat-intel/check/{ip}",
         dependencies=[Depends(require_role("viewer"))])
def threat_intel_check(ip: str) -> dict:
    return threat_intel.check(ip)


@app.get("/api/v1/notifications/templates")
def notification_templates() -> dict:
    return {"templates": TEMPLATES, "sent": False,
            "note": "preview only — prototype never sends SMS/email"}


@app.post("/api/v1/notifications/preview")
def notification_preview(body: NotificationPreview) -> dict:
    rendered = render_notification(body.decision, body.amount,
                                   body.reference, body.language)
    if rendered is None:
        raise HTTPException(422, "decision must be STEP_UP, HOLD or BLOCK")
    return rendered


@app.get("/api/v1/feedback/weights",
         dependencies=[Depends(require_role("viewer"))])
def feedback_weights() -> dict:
    return {"weights": store.feedback_weights(),
            "bounds": f"adjustment clamped to +/-{store.MAX_ADJUSTMENT}",
            "audit": "every change in feedback_log + audit_log"}


@app.post("/api/v1/feedback/reset",
          dependencies=[Depends(require_role("admin"))])
def feedback_reset() -> dict:
    removed = store.reset_feedback()
    for tenant_engine in ENGINES.values():
        tenant_engine.weight_adjustments = {}
    _publish("feedback_reset", {"rules_reset": removed})
    return {"rules_reset": removed}


# --- v0.6 Phase 3 Upgrade: enterprise security layers ---
class VaultStore(BaseModel):
    tenant_id: str | None = None
    label: str
    value: str  # synthetic sensitive value; stored encrypted only
    actor: str = "analyst"


class MfaChallenge(BaseModel):
    tenant_id: str | None = None
    account_id: str
    device_id: str


class MfaVerify(BaseModel):
    challenge_id: str
    otp: str


class SessionVerify(BaseModel):
    token: str


class BackupImport(BaseModel):
    backup: dict
    actor: str = "admin"


@app.get("/api/v1/security/status", dependencies=[Depends(require_role("viewer"))])
def security_status_endpoint() -> dict:
    return security_status()


@app.get("/api/v1/security/waf/events",
         dependencies=[Depends(require_role("analyst"))])
def waf_events(limit: int = 50) -> dict:
    return {"summary": store.waf_summary(),
            "events": store.waf_events(min(limit, 200))}


@app.get("/api/v1/security/audit-chain/verify",
         dependencies=[Depends(require_role("analyst"))])
def audit_chain_verify() -> dict:
    return store.verify_audit_chain()


@app.post("/api/v1/security/vault", dependencies=[Depends(require_role("analyst"))])
def vault_store(body: VaultStore,
                x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, body.tenant_id)
    stored = store.vault_store(tenant, body.label, cipher.encrypt(body.value),
                               mask(body.value), body.actor)
    _publish("vault_store", {"id": stored["id"], "label": body.label})
    return {**stored, "stored": "encrypted", "encryption": cipher.status()}


@app.get("/api/v1/security/vault", dependencies=[Depends(require_role("viewer"))])
def vault_list(x_tenant_id: str | None = Header(default=None)) -> list:
    return store.vault_list(tenant_of(x_tenant_id) if x_tenant_id else None)


@app.get("/api/v1/security/vault/{vault_id}/reveal",
         dependencies=[Depends(require_role("admin"))])
def vault_reveal(vault_id: int) -> dict:
    row = store.vault_ciphertext(vault_id)
    if row is None:
        raise HTTPException(404, "vault entry not found")
    try:
        value = cipher.decrypt(row["ciphertext"])
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    store.audit_entry("admin", "vault_reveal", f"vault:{vault_id}",
                      "synthetic value revealed to admin role")
    return {"id": vault_id, "label": row["label"], "value": value,
            "note": "synthetic demo value; reveal is audited"}


@app.post("/api/v1/mfa/challenge")
def mfa_challenge(body: MfaChallenge,
                  x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, body.tenant_id)
    otp, salt, otp_hash = mfa.new_otp()
    challenge_id = uuid.uuid4().hex
    expires = datetime.now(timezone.utc) + timedelta(seconds=OTP_TTL_SECONDS)
    store.mfa_create(challenge_id, tenant, body.account_id, body.device_id,
                     salt, otp_hash, expires.isoformat())
    _publish("mfa_challenge", {"account_id": body.account_id,
                               "device_id": body.device_id})
    out = {"challenge_id": challenge_id, "account_id": body.account_id,
           "device_id": body.device_id, "tenant_id": tenant,
           "expires_in_seconds": OTP_TTL_SECONDS,
           "delivery": "simulated — no SMS/email sent",
           "device_already_bound": any(
               b["device_id"] == body.device_id and b["status"] == "BOUND"
               for b in store.device_bindings(tenant, body.account_id))}
    if mfa_demo_mode():
        out["demo_otp"] = otp
        out["demo_warning"] = ("BANKSHIELD_MFA_DEMO_MODE=true — OTP shown "
                               "for simulation only, never in production")
    return out


@app.post("/api/v1/mfa/verify")
def mfa_verify(body: MfaVerify) -> dict:
    challenge = store.mfa_get(body.challenge_id)
    if challenge is None:
        raise HTTPException(404, "challenge not found")
    if challenge["status"] != "PENDING":
        raise HTTPException(409, f"challenge already {challenge['status']}")
    if challenge["expires_ts"] < datetime.now(timezone.utc).isoformat():
        store.mfa_update(body.challenge_id, "EXPIRED")
        raise HTTPException(410, "OTP expired — request a new challenge")
    attempts = challenge["attempts"] + 1
    if not mfa.check_otp(body.otp, challenge["otp_salt"],
                         challenge["otp_hash"]):
        status = "LOCKED" if attempts >= OTP_MAX_ATTEMPTS else "PENDING"
        store.mfa_update(body.challenge_id, status, attempts)
        store.audit_entry(challenge["account_id"], "mfa_verify_failed",
                          f"account:{challenge['account_id']}",
                          f"attempt {attempts}/{OTP_MAX_ATTEMPTS}")
        raise HTTPException(401, f"invalid OTP (attempt {attempts}/"
                                 f"{OTP_MAX_ATTEMPTS})")
    store.mfa_update(body.challenge_id, "VERIFIED", attempts)
    store.bind_device(challenge["tenant_id"], challenge["account_id"],
                      challenge["device_id"])
    session = mfa.issue_session(challenge["account_id"],
                                challenge["device_id"],
                                challenge["tenant_id"])
    _publish("mfa_verified", {"account_id": challenge["account_id"],
                              "device_id": challenge["device_id"]})
    return {"verified": True, "account_id": challenge["account_id"],
            "device_id": challenge["device_id"], "device_bound": True,
            "session": session}


@app.get("/api/v1/mfa/devices", dependencies=[Depends(require_role("viewer"))])
def mfa_devices(account_id: str | None = None,
                x_tenant_id: str | None = Header(default=None)) -> list:
    return store.device_bindings(
        tenant_of(x_tenant_id) if x_tenant_id else None, account_id)


@app.post("/api/v1/mfa/devices/revoke",
          dependencies=[Depends(require_role("admin"))])
def mfa_device_revoke(body: MfaChallenge,
                      x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, body.tenant_id)
    revoked = store.revoke_device(tenant, body.account_id, body.device_id)
    if not revoked:
        raise HTTPException(404, "device binding not found")
    return {"revoked": True, "account_id": body.account_id,
            "device_id": body.device_id, "tenant_id": tenant}


@app.post("/api/v1/sessions/verify")
def session_verify(body: SessionVerify) -> dict:
    try:
        payload = mfa.verify_session(body.token)
    except ValueError as exc:
        raise HTTPException(401, str(exc))
    if store.session_revoked(payload["jti"]):
        raise HTTPException(401, "session revoked")
    return {"valid": True, "account_id": payload["sub"],
            "device_id": payload["device_id"],
            "tenant_id": payload["tenant_id"], "exp": payload["exp"]}


@app.post("/api/v1/sessions/revoke",
          dependencies=[Depends(require_role("admin"))])
def session_revoke(body: SessionVerify) -> dict:
    try:
        payload = mfa.verify_session(body.token)
    except ValueError as exc:
        raise HTTPException(401, str(exc))
    store.revoke_session(payload["jti"])
    return {"revoked": True, "account_id": payload["sub"]}


@app.get("/api/v1/security/backup/export",
         dependencies=[Depends(require_role("admin"))])
def backup_export() -> dict:
    backup = store.export_backup()
    store.audit_entry("admin", "backup_exported", "backup",
                      f"checksum {backup['checksum_sha256'][:12]}…")
    return backup


@app.post("/api/v1/security/backup/import",
          dependencies=[Depends(require_role("admin"))])
def backup_import(body: BackupImport) -> dict:
    try:
        result = store.import_backup(body.backup, body.actor)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    threat_intel.load(store.threat_intel_entries())
    for tenant_engine in ENGINES.values():
        tenant_engine.weight_adjustments = store.signal_adjustments()
    _publish("backup_imported", {"total_rows": result["total_rows"]})
    return result


# --- v0.9 Phase 4: adaptive AI defence ---
class ThresholdFeedback(BaseModel):
    tenant_id: str | None = None
    channel: str = "net_banking"
    outcome: str  # confirm_fraud | release
    actor: str = "analyst"


class VoiceApprovalCheck(BaseModel):
    approval_channel: str = "voice"  # voice | video | app
    voice_clone_probability: float | None = None
    voice_liveness_score: float | None = None
    video_liveness_score: float | None = None
    lip_sync_mismatch: bool = False
    amount: float = 0


class ChatbotGuardCheck(BaseModel):
    tenant_id: str | None = None
    text: str
    session_risk: int = 0
    account_id: str | None = None
    ip: str | None = None
    device_id: str | None = None


class FederatedUpdate(BaseModel):
    tenant_id: str
    weight_deltas: dict[str, float]
    sample_count: int
    epsilon: float = 1.0


class PlaybookRunCreate(BaseModel):
    tenant_id: str | None = None
    playbook: str
    account_id: str | None = None
    signals: list[dict] = []
    requested_by: str = "system"


class PlaybookDecision(BaseModel):
    actor: str = "analyst"


@app.get("/api/v1/adaptive/status", dependencies=[Depends(require_role("viewer"))])
def adaptive_status() -> dict:
    return {"phase": "4", "version": "0.9.0",
            "attackers": attacker_profiler.summary(),
            "thresholds": adaptive_thresholds.all_thresholds(),
            "federated": federated.status(),
            "playbooks": playbook_engine.summary(),
            "data": "synthetic only",
            "honest_scope": "detector inputs simulated; no real voice/video "
                            "model, no real bank data"}


@app.get("/api/v1/adaptive/attackers", dependencies=[Depends(require_role("viewer"))])
def adaptive_attackers(x_tenant_id: str | None = Header(default=None)) -> list:
    return attacker_profiler.profiles(
        tenant_of(x_tenant_id) if x_tenant_id else None)


@app.get("/api/v1/adaptive/thresholds")
def adaptive_thresholds_list(channel: str = "net_banking",
                             x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id)
    return {"current": adaptive_thresholds.thresholds(
                tenant, normalize_channel(channel)),
            "all": adaptive_thresholds.all_thresholds()}


@app.post("/api/v1/adaptive/thresholds/feedback",
          dependencies=[Depends(require_role("analyst"))])
def adaptive_threshold_feedback(body: ThresholdFeedback,
                                x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, body.tenant_id)
    try:
        result = adaptive_thresholds.feedback(
            tenant_id=tenant, channel=normalize_channel(body.channel),
            outcome=body.outcome, actor=body.actor)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    store.audit_entry(body.actor, "adaptive_threshold_feedback",
                      f"tenant:{tenant}", f"{body.channel} {body.outcome}")
    _publish("adaptive_threshold_feedback",
             {"tenant_id": tenant, "channel": body.channel,
              "outcome": body.outcome, "moved": result["moved"]})
    return result


@app.post("/api/v1/adaptive/deepfake/assess")
def deepfake_assess(body: VoiceApprovalCheck) -> dict:
    return assess_voice_approval(**body.model_dump())


@app.post("/api/v1/chatbot/guard")
def chatbot_guard(body: ChatbotGuardCheck,
                  x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, body.tenant_id)
    result = guard_chatbot_input(body.text, session_risk=body.session_risk)
    actor = None
    if not result["chatbot_action_allowed"]:
        actor = attacker_profiler.observe(
            tenant_id=tenant, ip=body.ip, device_id=body.device_id,
            account_id=body.account_id,
            signals=[{"rule": "prompt_injection_guard_block"}],
            decision="BLOCK", score=result["risk_score"], channel="chatbot")
        _publish("chatbot_guard_block",
                 {"tenant_id": tenant, "risk_score": result["risk_score"],
                  "categories": [c["category"] for c in result["categories"]]},
                 webhook=True)
    return {"tenant_id": tenant, **result, "attacker_profile": actor,
            "recommended_playbooks": playbook_engine.recommend(
                [{"rule": "prompt_injection_guard_block"}])
            if not result["chatbot_action_allowed"] else []}


@app.get("/api/v1/federated/status", dependencies=[Depends(require_role("viewer"))])
def federated_status() -> dict:
    return federated.status()


@app.post("/api/v1/federated/updates",
          dependencies=[Depends(require_role("analyst"))])
def federated_submit(body: FederatedUpdate) -> dict:
    tenant = tenant_of(None, body.tenant_id)
    try:
        return federated.submit(tenant_id=tenant,
                                weight_deltas=body.weight_deltas,
                                sample_count=body.sample_count,
                                epsilon=body.epsilon)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.post("/api/v1/federated/aggregate",
          dependencies=[Depends(require_role("admin"))])
def federated_aggregate() -> dict:
    result = federated.aggregate()
    _publish("federated_aggregate",
             {"aggregated": result.get("aggregated"),
              "round": result.get("round")})
    return result


@app.post("/api/v1/federated/simulate",
          dependencies=[Depends(require_role("admin"))])
def federated_simulate(tenants: int = 4) -> dict:
    result = federated.simulate(tenants)
    _publish("federated_simulate", {"round": result.get("round"),
                                    "tenants": result.get("tenants")})
    return result


@app.get("/api/v1/graph/risk-propagation")
def graph_risk_propagation(
        x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id)
    return {"tenant_id": tenant,
            **engine_for(tenant).graph.risk_propagation()}


@app.get("/api/v1/playbooks", dependencies=[Depends(require_role("viewer"))])
def list_playbooks() -> dict:
    return {"playbooks": [{"name": name, **book}
                          for name, book in PLAYBOOKS.items()],
            "approval_required": True,
            "note": "recommendation automatic, execution needs analyst "
                    "approval; actions simulated"}


@app.get("/api/v1/playbooks/runs", dependencies=[Depends(require_role("viewer"))])
def list_playbook_runs(x_tenant_id: str | None = Header(default=None)) -> list:
    return playbook_engine.runs(
        tenant_of(x_tenant_id) if x_tenant_id else None)


@app.post("/api/v1/playbooks/runs",
          dependencies=[Depends(require_role("analyst"))])
def create_playbook_run(body: PlaybookRunCreate,
                        x_tenant_id: str | None = Header(default=None)) -> dict:
    tenant = tenant_of(x_tenant_id, body.tenant_id)
    try:
        run = playbook_engine.create_run(
            playbook=body.playbook, tenant_id=tenant,
            account_id=body.account_id, signals=body.signals,
            requested_by=body.requested_by)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    store.audit_entry(body.requested_by, "playbook_run_created",
                      f"playbook:{run['run_id']}", body.playbook)
    _publish("playbook_run_created",
             {"run_id": run["run_id"], "playbook": body.playbook,
              "tenant_id": tenant})
    return run


@app.post("/api/v1/playbooks/runs/{run_id}/approve",
          dependencies=[Depends(require_role("analyst"))])
def approve_playbook_run(run_id: str, body: PlaybookDecision) -> dict:
    try:
        run = playbook_engine.decide(run_id, approve=True, actor=body.actor)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    if run is None:
        raise HTTPException(404, "playbook run not found")
    store.audit_entry(body.actor, "playbook_run_approved",
                      f"playbook:{run_id}", run["playbook"])
    _publish("playbook_run_approved", {"run_id": run_id,
                                       "playbook": run["playbook"]},
             webhook=True)
    return run


@app.post("/api/v1/playbooks/runs/{run_id}/reject",
          dependencies=[Depends(require_role("analyst"))])
def reject_playbook_run(run_id: str, body: PlaybookDecision) -> dict:
    try:
        run = playbook_engine.decide(run_id, approve=False, actor=body.actor)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    if run is None:
        raise HTTPException(404, "playbook run not found")
    store.audit_entry(body.actor, "playbook_run_rejected",
                      f"playbook:{run_id}", run["playbook"])
    _publish("playbook_run_rejected", {"run_id": run_id,
                                       "playbook": run["playbook"]})
    return run
