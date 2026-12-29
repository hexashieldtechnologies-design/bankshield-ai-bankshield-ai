"""Multi-tenant bank isolation helpers (Phase 3 v0.5).

One BankShield deployment can serve several banks (tenants). Every
decision, alert, case, profile, velocity counter and graph is scoped
by tenant_id so Bank A can never see or influence Bank B's data.
Tenant comes from the X-Tenant-Id header (or tenant_id field);
absent = the default demo tenant, keeping v0.4 clients working.
"""
from __future__ import annotations

import re

DEFAULT_TENANT = "default-bank"
_TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{1,62}$")


def normalize_tenant(tenant_id: str | None) -> str:
    value = (tenant_id or DEFAULT_TENANT).strip().lower()
    if not _TENANT_RE.match(value):
        raise ValueError(
            "tenant_id must be 2-63 chars: lowercase letters, digits, hyphens")
    return value


def tenant_key(tenant_id: str, *parts: str) -> str:
    """Namespaced key so counters/profiles never collide across tenants."""
    return ":".join([normalize_tenant(tenant_id), *parts])
