"""WAF middleware + security headers (Phase 3 Upgrade v0.6).

Defensive layer for the prototype's own API: blocks obvious SQLi, XSS,
path-traversal, command-injection and SSRF-metadata payloads in the
path, query string, selected headers and request body. Every block is
audited (callback into the store + event bus). This is a pattern-based
demo WAF — a real bank would run a managed WAF (e.g. cloud WAF /
ModSecurity CRS) in front, tuned and monitored by a SOC.

Env:
  BANKSHIELD_WAF_ENABLED=true|false   (default true)
  BANKSHIELD_WAF_MODE=block|log       (default block; log = audit only)
  BANKSHIELD_FORCE_HSTS=true          (send HSTS even on plain HTTP)
"""
from __future__ import annotations

import os
import re
import uuid
from urllib.parse import unquote_plus

from fastapi import Request
from fastapi.responses import JSONResponse

# (category, rule, regex) — matched case-insensitively on decoded text.
RULES: list[tuple[str, str, re.Pattern]] = [
    ("sqli", "union_select", re.compile(r"\bunion\s+(all\s+)?select\b", re.I)),
    ("sqli", "tautology", re.compile(r"\b(or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.I)),
    ("sqli", "drop_table", re.compile(r"\b(drop|truncate)\s+table\b", re.I)),
    ("sqli", "sql_comment", re.compile(r"(--\s|/\*|;\s*--)", re.I)),
    ("sqli", "time_based", re.compile(r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(", re.I)),
    ("sqli", "information_schema", re.compile(r"information_schema", re.I)),
    ("sqli", "xp_cmdshell", re.compile(r"xp_cmdshell", re.I)),
    ("xss", "script_tag", re.compile(r"<\s*script\b", re.I)),
    ("xss", "event_handler", re.compile(r"<[^>]+\bon\w+\s*=", re.I)),
    ("xss", "javascript_uri", re.compile(r"javascript\s*:", re.I)),
    ("xss", "svg_img_tag", re.compile(r"<\s*(svg|img|iframe|object|embed)\b", re.I)),
    ("xss", "document_cookie", re.compile(r"document\s*\.\s*cookie", re.I)),
    ("traversal", "dot_dot_slash", re.compile(r"(\.\./|\.\.\\)")),
    ("traversal", "etc_passwd", re.compile(r"/etc/(passwd|shadow)", re.I)),
    ("traversal", "null_byte", re.compile(r"\x00")),
    ("command", "shell_chain", re.compile(r"(;|\|\||&&|\|)\s*(cat|ls|id|whoami|nc|ncat|curl|wget|bash|sh|powershell)\b", re.I)),
    ("command", "command_substitution", re.compile(r"\$\([^)]*\)|`[^`]+`")),
    ("ssrf", "cloud_metadata", re.compile(r"169\.254\.169\.254|metadata\.google\.internal", re.I)),
]

MAX_BODY_SCAN = 64 * 1024  # scan first 64 KiB; larger bodies still pass


def waf_enabled() -> bool:
    return os.environ.get("BANKSHIELD_WAF_ENABLED", "true").lower() != "false"


def waf_mode() -> str:
    mode = os.environ.get("BANKSHIELD_WAF_MODE", "block").lower()
    return mode if mode in ("block", "log") else "block"


def _decode(text: str) -> str:
    """Repeatedly URL-decode (bounded) so %252e%252e%252f is caught."""
    out = text
    for _ in range(3):
        decoded = unquote_plus(out)
        if decoded == out:
            break
        out = decoded
    return out


def inspect(text: str) -> dict | None:
    """Return {category, rule} for the first matching pattern, else None."""
    if not text:
        return None
    decoded = _decode(text)
    for category, rule, pattern in RULES:
        if pattern.search(decoded):
            return {"category": category, "rule": rule}
    return None


def security_headers(request: Request) -> dict[str, str]:
    headers = {
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'"),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "X-Request-Id": uuid.uuid4().hex[:16],
    }
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    if proto == "https" or os.environ.get(
            "BANKSHIELD_FORCE_HSTS", "").lower() == "true":
        headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains")
    if request.url.path.startswith("/api/"):
        headers["Cache-Control"] = "no-store"
    return headers


def waf_middleware(app, on_block=None):
    """Register WAF + security-headers middleware.

    ``on_block(event_dict)`` is called for every match (blocked or
    log-only) so the app can audit + publish it. Audit failures must
    never break request handling.
    """
    @app.middleware("http")
    async def _waf(request: Request, call_next):
        match = None
        where = None
        if waf_enabled():
            targets = [("path", request.url.path),
                       ("query", request.url.query)]
            for name in ("user-agent", "referer", "x-forwarded-for"):
                value = request.headers.get(name)
                if value:
                    targets.append((f"header:{name}", value))
            for label, text in targets:
                match = inspect(text)
                if match:
                    where = label
                    break
            if match is None and request.method in ("POST", "PUT", "PATCH"):
                body = await request.body()
                if body:
                    match = inspect(body[:MAX_BODY_SCAN].decode(
                        "utf-8", "ignore"))
                    where = "body" if match else None
        if match:
            event = {**match, "where": where, "path": request.url.path,
                     "method": request.method,
                     "client_ip": request.client.host if request.client else None,
                     "mode": waf_mode(),
                     "action": "blocked" if waf_mode() == "block" else "logged"}
            if on_block is not None:
                try:
                    on_block(event)
                except Exception:
                    pass  # audit must never break the request path
            if waf_mode() == "block":
                response = JSONResponse(
                    {"detail": "request blocked by WAF",
                     "category": match["category"], "rule": match["rule"]},
                    status_code=403)
                for k, v in security_headers(request).items():
                    response.headers[k] = v
                return response
        response = await call_next(request)
        for k, v in security_headers(request).items():
            response.headers.setdefault(k, v)
        return response
    return _waf
