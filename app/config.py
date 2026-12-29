"""Configuration validation (v0.7). Reports issues/warnings, never secret values."""
from __future__ import annotations
import os
from urllib.parse import urlparse

BOOLS={"true","false","1","0","yes","no"}
def _bool(name, issues):
    v=os.environ.get(name)
    if v is not None and v.lower() not in BOOLS: issues.append(f"{name} must be true/false")
def validate_config(env=None):
    env=os.environ if env is None else env
    issues=[]; warnings=[]
    def get(k): return env.get(k,"")
    try:
        rate=int(get("BANKSHIELD_RATE_LIMIT_PER_MIN") or "300")
        if rate<1 or rate>100000: issues.append("BANKSHIELD_RATE_LIMIT_PER_MIN must be 1..100000")
    except ValueError: issues.append("BANKSHIELD_RATE_LIMIT_PER_MIN must be an integer")
    if (get("BANKSHIELD_VELOCITY_BACKEND") or "sqlite").lower() not in {"sqlite","memory","redis"}:
        issues.append("BANKSHIELD_VELOCITY_BACKEND must be sqlite, memory or redis")
    if (get("BANKSHIELD_WAF_MODE") or "block").lower() not in {"block","log"}:
        issues.append("BANKSHIELD_WAF_MODE must be block or log")
    for n in ("BANKSHIELD_WAF_ENABLED","BANKSHIELD_FORCE_HSTS","BANKSHIELD_MFA_DEMO_MODE"):
        v=get(n)
        if v and v.lower() not in BOOLS: issues.append(f"{n} must be true/false")
    url=get("BANKSHIELD_WEBHOOK_URL")
    if url and urlparse(url).scheme not in {"http","https"}: issues.append("BANKSHIELD_WEBHOOK_URL must be http(s)")
    if url and not get("BANKSHIELD_WEBHOOK_SECRET"): warnings.append("webhook URL set without secret; deliveries unsigned")
    if not any(get(k) for k in ("BANKSHIELD_API_KEY","BANKSHIELD_ADMIN_API_KEY")):
        warnings.append("no admin API key set; local demo auth mode")
    if not get("BANKSHIELD_ENCRYPTION_KEY"): warnings.append("no encryption key set; ephemeral demo key")
    if get("BANKSHIELD_MFA_DEMO_MODE").lower() in {"true","1","yes"}:
        warnings.append("MFA demo mode returns OTP in response; never use in production")
    return {"valid":not issues,"issues":issues,"warnings":warnings,
            "secrets_configured":{k:bool(get(k)) for k in (
              "BANKSHIELD_API_KEY","BANKSHIELD_VIEWER_API_KEY","BANKSHIELD_ANALYST_API_KEY",
              "BANKSHIELD_ADMIN_API_KEY","BANKSHIELD_ENCRYPTION_KEY","BANKSHIELD_WEBHOOK_SECRET")}}
