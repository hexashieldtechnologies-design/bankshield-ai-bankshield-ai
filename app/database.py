"""Database URL abstraction (v0.4) — SQLite default, Postgres-ready.

``BANKSHIELD_DATABASE_URL`` examples:
  sqlite:///data/bankshield.db      (default behaviour, fully verified)
  sqlite:///:memory:
  postgresql://user:pass@host/db    (Postgres-ready: config parsed and
                                     placeholder translation provided;
                                     requires optional ``psycopg`` and
                                     its own integration test — not
                                     claimed as verified without one)

Legacy ``BANKSHIELD_DB`` (plain SQLite path) still works.
"""
from __future__ import annotations

import os
from urllib.parse import urlparse


def database_config() -> dict:
    url = os.environ.get("BANKSHIELD_DATABASE_URL", "").strip()
    if url:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme in ("postgres", "postgresql"):
            return {"backend": "postgresql", "url": url,
                    "host": parsed.hostname, "database": parsed.path.lstrip("/"),
                    "driver_required": "psycopg (optional, not bundled)",
                    "verified": False}
        if scheme == "sqlite":
            path = url[len("sqlite:///"):] if url.startswith("sqlite:///") else ":memory:"
            return {"backend": "sqlite", "path": path or ":memory:",
                    "verified": True}
        return {"backend": "unknown", "scheme": scheme, "verified": False}
    return {"backend": "sqlite",
            "path": os.environ.get("BANKSHIELD_DB", ":memory:"),
            "verified": True}


def sqlite_path() -> str:
    config = database_config()
    if config["backend"] == "sqlite":
        return config["path"]
    # Postgres configured but driver/integration not bundled: fall back to
    # SQLite honestly rather than crashing the prototype, and health
    # reports the mismatch.
    return os.environ.get("BANKSHIELD_DB", ":memory:")


def translate_placeholders(sql: str, backend: str) -> str:
    """SQLite uses ?, Postgres (psycopg) uses %s."""
    return sql.replace("?", "%s") if backend == "postgresql" else sql
