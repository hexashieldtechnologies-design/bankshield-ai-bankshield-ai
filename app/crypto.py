"""Field-level encryption for sensitive synthetic fields (v0.6).

Key comes only from env ``BANKSHIELD_ENCRYPTION_KEY`` — never hardcoded.
- If the optional ``cryptography`` package is installed and the env key
  is a valid Fernet key, real Fernet (AES-128-CBC + HMAC) is used.
- Otherwise a stdlib authenticated-encryption construction is used:
  HMAC-SHA256 counter-mode keystream (encrypt) + encrypt-then-MAC
  (HMAC-SHA256 over version|nonce|ciphertext, constant-time verify).
  Keys are separated (enc/mac) via HMAC derivation from the env key.
- No env key = ephemeral per-process demo key, labelled honestly in
  status(): ciphertexts will NOT survive a restart. Set the env key
  for anything persistent. A real bank would use KMS/HSM-backed keys
  with rotation — this module is the prototype pattern, not an HSM.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets

try:  # optional, preferred when present
    from cryptography.fernet import Fernet, InvalidToken
except Exception:  # pragma: no cover - environment dependent
    Fernet = None
    InvalidToken = Exception

_PREFIX = "bs1"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class FieldCipher:
    def __init__(self, key_material: str | None = None) -> None:
        env_key = key_material if key_material is not None else os.environ.get(
            "BANKSHIELD_ENCRYPTION_KEY")
        self.demo_ephemeral = not env_key
        material = (env_key or secrets.token_hex(32)).encode()
        self._fernet = None
        self.mode = "stdlib-hmac-ae"
        if Fernet is not None and env_key:
            try:
                self._fernet = Fernet(env_key.encode())
                self.mode = "fernet-aes128-hmac"
            except Exception:
                self._fernet = None  # passphrase-style key -> stdlib path
        # Key separation: independent enc/mac keys from the material.
        self._enc_key = hmac.new(material, b"bankshield-enc-v1",
                                 hashlib.sha256).digest()
        self._mac_key = hmac.new(material, b"bankshield-mac-v1",
                                 hashlib.sha256).digest()

    def status(self) -> dict:
        return {"mode": self.mode,
                "key_source": ("ephemeral-demo (set BANKSHIELD_ENCRYPTION_KEY "
                               "for persistence)" if self.demo_ephemeral
                               else "environment"),
                "demo_ephemeral": self.demo_ephemeral,
                "note": "prototype field encryption; production needs "
                        "KMS/HSM-backed keys with rotation"}

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        out = b""
        counter = 0
        while len(out) < length:
            out += hmac.new(self._enc_key, nonce + counter.to_bytes(4, "big"),
                            hashlib.sha256).digest()
            counter += 1
        return out[:length]

    def encrypt(self, plaintext: str) -> str:
        raw = plaintext.encode()
        if self._fernet is not None:
            return f"{_PREFIX}.fernet.{self._fernet.encrypt(raw).decode()}"
        nonce = secrets.token_bytes(16)
        stream = self._keystream(nonce, len(raw))
        ct = bytes(a ^ b for a, b in zip(raw, stream))
        tag = hmac.new(self._mac_key, b"bs1" + nonce + ct,
                       hashlib.sha256).digest()
        return f"{_PREFIX}.hmac.{_b64e(nonce)}.{_b64e(ct)}.{_b64e(tag)}"

    def decrypt(self, token: str) -> str:
        parts = token.split(".")
        if len(parts) < 3 or parts[0] != _PREFIX:
            raise ValueError("not a BankShield ciphertext")
        if parts[1] == "fernet":
            if self._fernet is None:
                raise ValueError("fernet ciphertext but no valid Fernet key")
            try:
                return self._fernet.decrypt(parts[2].encode()).decode()
            except InvalidToken as exc:
                raise ValueError("ciphertext authentication failed") from exc
        if parts[1] != "hmac" or len(parts) != 5:
            raise ValueError("malformed ciphertext")
        nonce, ct, tag = _b64d(parts[2]), _b64d(parts[3]), _b64d(parts[4])
        expected = hmac.new(self._mac_key, b"bs1" + nonce + ct,
                            hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("ciphertext authentication failed (tampered?)")
        stream = self._keystream(nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, stream)).decode()


def mask(value: str, visible: int = 4) -> str:
    if len(value) <= visible:
        return "*" * len(value)
    return "*" * (len(value) - visible) + value[-visible:]
