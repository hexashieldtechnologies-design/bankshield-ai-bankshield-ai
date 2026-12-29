"""Threat-intel IP blocklist: local file import + check (v0.4).

Synthetic/local only — no external feed is fetched. Format: one entry
per line, IP or CIDR, optional ``# comment`` / ``,source`` suffix.
Example lines: ``203.0.113.7``, ``198.51.100.0/24 # synthetic botnet``.
"""
from __future__ import annotations

import ipaddress


def parse_blocklist(text: str, source: str = "local-file") -> tuple[list[dict], list[str]]:
    entries, errors = [], []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        value = line.split("#")[0].split(",")[0].strip()
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            errors.append(f"line {lineno}: invalid IP/CIDR {value!r}")
            continue
        entries.append({"network": str(network), "source": source,
                        "is_cidr": network.num_addresses > 1})
    return entries, errors


class ThreatIntel:
    def __init__(self) -> None:
        self._networks: list[tuple[ipaddress._BaseNetwork, str]] = []

    def load(self, entries: list[dict]) -> int:
        self._networks = [(ipaddress.ip_network(e["network"]), e.get("source", "local"))
                          for e in entries]
        return len(self._networks)

    def check(self, ip: str | None) -> dict:
        if not ip:
            return {"ip": ip, "blocklisted": False, "matched": None}
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {"ip": ip, "blocklisted": False, "matched": None,
                    "error": "invalid IP"}
        for network, source in self._networks:
            if addr.version == network.version and addr in network:
                return {"ip": ip, "blocklisted": True,
                        "matched": str(network), "source": source}
        return {"ip": ip, "blocklisted": False, "matched": None}

    def summary(self) -> dict:
        return {"entries": len(self._networks),
                "networks": [str(n) for n, _ in self._networks][:50]}
