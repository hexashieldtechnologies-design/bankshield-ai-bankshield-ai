"""Signed webhook alert notifications (v0.3).

Config via environment only — no hardcoded URL or secret:
- BANKSHIELD_WEBHOOK_URL    receiver endpoint (unset = disabled, honest status)
- BANKSHIELD_WEBHOOK_SECRET HMAC-SHA256 signing secret (optional but recommended)

Payload is JSON; signature header ``X-BankShield-Signature: sha256=<hex>``
lets the receiver verify authenticity. Delivery is best-effort with a
short timeout and every attempt is logged (store.webhook_deliveries).
"""
from __future__ import annotations
import hashlib, hmac, json, os, time, urllib.request

def sign_payload(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

def verify_signature(body: bytes, secret: str, signature: str) -> bool:
    return hmac.compare_digest(sign_payload(body, secret), signature or "")

class WebhookNotifier:
    def __init__(self, url: str | None = None, secret: str | None = None,
                 transport=None, timeout: float = 3.0,
                 max_attempts: int | None = None,
                 base_delay: float | None = None, sleep=None):
        self.max_attempts = max_attempts or int(
            os.environ.get("BANKSHIELD_WEBHOOK_MAX_ATTEMPTS", "3"))
        self.base_delay = (base_delay if base_delay is not None else float(
            os.environ.get("BANKSHIELD_WEBHOOK_BASE_DELAY", "0.5")))
        self._sleep = sleep or time.sleep
        self.url = url if url is not None else os.environ.get("BANKSHIELD_WEBHOOK_URL", "")
        self.secret = secret if secret is not None else os.environ.get("BANKSHIELD_WEBHOOK_SECRET", "")
        self.transport = transport  # callable(url, body, headers) -> status int (tests)
        self.timeout = timeout
    @property
    def enabled(self) -> bool: return bool(self.url)
    def status(self) -> dict:
        return {"enabled": self.enabled,
                "signed": bool(self.secret),
                "url_configured": bool(self.url),
                "max_attempts": self.max_attempts,
                "retry_backoff": "exponential",
                "dead_letter_on_exhaustion": True}
    def send(self, event_type: str, payload: dict) -> dict:
        if not self.enabled:
            return {"delivered": False, "reason": "webhook not configured", "status": None}
        body = json.dumps({"event": event_type, "data": payload},
                          default=str).encode()
        headers = {"Content-Type": "application/json",
                   "X-BankShield-Event": event_type}
        if self.secret:
            headers["X-BankShield-Signature"] = sign_payload(body, self.secret)
        try:
            if self.transport is not None:
                status = int(self.transport(self.url, body, headers))
            else:
                req = urllib.request.Request(self.url, data=body, headers=headers,
                                             method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    status = resp.status
            return {"delivered": 200 <= status < 300, "status": status,
                    "signed": bool(self.secret)}
        except Exception as exc:  # best-effort: never break scoring
            return {"delivered": False, "status": None, "error": type(exc).__name__}


    def send_with_retry(self, event_type: str, payload: dict) -> dict:
        """Phase 2 Final: retry queue semantics — exponential backoff,
        dead-letter flag when attempts are exhausted. Never raises."""
        if not self.enabled:
            return {"delivered": False, "reason": "webhook not configured",
                    "status": None, "attempts": 0, "dead_letter": False}
        result = {}
        for attempt in range(1, self.max_attempts + 1):
            result = self.send(event_type, payload)
            result["attempts"] = attempt
            if result.get("delivered"):
                result["dead_letter"] = False
                return result
            if attempt < self.max_attempts:
                self._sleep(self.base_delay * (2 ** (attempt - 1)))
        result["dead_letter"] = True
        result["reason"] = f"exhausted {self.max_attempts} attempts"
        return result
