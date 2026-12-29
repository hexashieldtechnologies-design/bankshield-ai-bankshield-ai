"""MFA simulation + session tokens (Phase 3 Upgrade v0.6).

- OTP challenge: 6-digit code, stored only as salted HMAC hash,
  5-minute expiry, max 3 attempts, single use. Delivery is simulated
  (no SMS/email is ever sent); the code is returned in the response
  ONLY when BANKSHIELD_MFA_DEMO_MODE=true, labelled as demo.
- Device binding: a successful OTP verify binds the device to the
  account (tenant-scoped); bound devices are listed/revocable.
- Session tokens: HMAC-signed, expiring, revocable (jti denylist in
  the store). Secret from BANKSHIELD_SESSION_SECRET env, else an
  ephemeral per-process demo secret (labelled in status()).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid

OTP_TTL_SECONDS = 300
OTP_MAX_ATTEMPTS = 3
SESSION_TTL_SECONDS = 900


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def mfa_demo_mode() -> bool:
    return os.environ.get("BANKSHIELD_MFA_DEMO_MODE", "").lower() == "true"


class MfaService:
    def __init__(self) -> None:
        pepper = os.environ.get("BANKSHIELD_MFA_PEPPER")
        self.demo_ephemeral_pepper = not pepper
        self._pepper = (pepper or secrets.token_hex(32)).encode()
        secret = os.environ.get("BANKSHIELD_SESSION_SECRET")
        self.demo_ephemeral_session = not secret
        self._session_secret = (secret or secrets.token_hex(32)).encode()

    def status(self) -> dict:
        return {"otp_ttl_seconds": OTP_TTL_SECONDS,
                "otp_max_attempts": OTP_MAX_ATTEMPTS,
                "session_ttl_seconds": SESSION_TTL_SECONDS,
                "demo_mode_returns_otp": mfa_demo_mode(),
                "pepper_source": ("ephemeral-demo" if self.demo_ephemeral_pepper
                                  else "environment"),
                "session_secret_source": (
                    "ephemeral-demo" if self.demo_ephemeral_session
                    else "environment"),
                "delivery": "simulated only — no SMS/email is sent"}

    # --- OTP ---
    def new_otp(self) -> tuple[str, str, str]:
        """Return (otp, salt, hash). Only salt+hash are stored."""
        otp = f"{secrets.randbelow(1_000_000):06d}"
        salt = secrets.token_hex(16)
        return otp, salt, self._hash_otp(otp, salt)

    def _hash_otp(self, otp: str, salt: str) -> str:
        return hmac.new(self._pepper, f"{salt}:{otp}".encode(),
                        hashlib.sha256).hexdigest()

    def check_otp(self, otp: str, salt: str, expected_hash: str) -> bool:
        return hmac.compare_digest(self._hash_otp(otp, salt), expected_hash)

    # --- Session tokens ---
    def issue_session(self, account_id: str, device_id: str,
                      tenant_id: str) -> dict:
        now = int(time.time())
        payload = {"sub": account_id, "device_id": device_id,
                   "tenant_id": tenant_id, "iat": now,
                   "exp": now + SESSION_TTL_SECONDS,
                   "jti": uuid.uuid4().hex}
        body = _b64e(json.dumps(payload, separators=(",", ":")).encode())
        sig = hmac.new(self._session_secret, body.encode(),
                       hashlib.sha256).digest()
        return {"token": f"bsess.{body}.{_b64e(sig)}",
                "expires_in_seconds": SESSION_TTL_SECONDS,
                "jti": payload["jti"]}

    def verify_session(self, token: str) -> dict:
        """Return payload or raise ValueError with a safe reason."""
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "bsess":
            raise ValueError("malformed session token")
        expected = hmac.new(self._session_secret, parts[1].encode(),
                            hashlib.sha256).digest()
        try:
            given = _b64d(parts[2])
            payload = json.loads(_b64d(parts[1]))
        except Exception as exc:
            raise ValueError("malformed session token") from exc
        if not hmac.compare_digest(given, expected):
            raise ValueError("session signature invalid")
        if payload.get("exp", 0) < int(time.time()):
            raise ValueError("session expired")
        return payload
