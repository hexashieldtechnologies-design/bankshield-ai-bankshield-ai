"""Analyst RBAC via env API keys (Phase 2 Upgrade v0.4).

Roles: viewer < analyst < admin.
Keys come only from environment variables — never hardcoded:
  BANKSHIELD_VIEWER_API_KEY, BANKSHIELD_ANALYST_API_KEY,
  BANKSHIELD_ADMIN_API_KEY, and legacy BANKSHIELD_API_KEY (= admin,
  kept for backward compatibility with v0.2/v0.3 deployments).
No keys configured = local demo mode (role 'admin', health reports
rbac_enabled: false honestly).
"""
from __future__ import annotations

import os
import secrets

from fastapi import Header, HTTPException

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}
_ENV = {"viewer": "BANKSHIELD_VIEWER_API_KEY",
        "analyst": "BANKSHIELD_ANALYST_API_KEY",
        "admin": "BANKSHIELD_ADMIN_API_KEY"}


def configured_roles() -> dict[str, str]:
    roles = {}
    for role, env in _ENV.items():
        value = os.environ.get(env)
        if value:
            roles[role] = value
    legacy = os.environ.get("BANKSHIELD_API_KEY")
    if legacy and "admin" not in roles:
        roles["admin"] = legacy
    return roles


def rbac_enabled() -> bool:
    return bool(configured_roles())


def role_for_key(key: str | None) -> str | None:
    roles = configured_roles()
    if not roles:
        return "admin"  # local demo mode
    if not key:
        return None
    # Highest matching role wins (same key reused across roles is allowed
    # but discouraged; admin match is checked first).
    for role in ("admin", "analyst", "viewer"):
        expected = roles.get(role)
        if expected and secrets.compare_digest(key, expected):
            return role
    return None


def require_role(minimum: str):
    async def dependency(x_api_key: str | None = Header(default=None)) -> str:
        role = role_for_key(x_api_key)
        if role is None:
            raise HTTPException(401, "valid X-API-Key header required")
        if ROLE_RANK[role] < ROLE_RANK[minimum]:
            raise HTTPException(
                403, f"role '{role}' cannot do this; '{minimum}' or higher required")
        return role
    return dependency
