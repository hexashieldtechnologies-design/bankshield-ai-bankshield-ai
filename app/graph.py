"""Mule-account graph analysis (synthetic data only).

Tracks sender -> payee edges and flags the shapes mule networks make:
fan-in (many senders, one payee), fan-out (one sender, many payees),
chains (A -> B -> C ...), rapid pass-through (money in, ~same money
out within the hour) and shared infrastructure (same device/IP behind
many accounts).
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta


class MuleGraph:
    def __init__(self) -> None:
        self.edges: list[dict] = []  # {src,dst,amount,ts,device,ip}
        self.in_senders: dict[str, set] = defaultdict(set)
        self.out_payees: dict[str, set] = defaultdict(set)
        self.in_total: dict[str, float] = defaultdict(float)
        self.out_total: dict[str, float] = defaultdict(float)
        self.device_accounts: dict[str, set] = defaultdict(set)
        self.ip_accounts: dict[str, set] = defaultdict(set)

    def record(self, src: str, dst: str, amount: float, ts: datetime,
               device: str | None = None, ip: str | None = None) -> None:
        self.edges.append({"src": src, "dst": dst, "amount": amount,
                           "ts": ts, "device": device, "ip": ip})
        self.in_senders[dst].add(src)
        self.out_payees[src].add(dst)
        self.in_total[dst] += amount
        self.out_total[src] += amount
        if device:
            self.device_accounts[device].add(src)
        if ip:
            self.ip_accounts[ip].add(src)

    # ------------------------------------------------------------- signals
    def fan_in(self, account: str) -> int:
        return len(self.in_senders.get(account, set()))

    def fan_out(self, account: str) -> int:
        return len(self.out_payees.get(account, set()))

    def chain_depth(self, account: str, max_depth: int = 6) -> int:
        """Longest forwarding chain starting at account (cycle-safe)."""
        best = 0
        stack = [(account, 0, frozenset({account}))]
        while stack:
            node, depth, seen = stack.pop()
            best = max(best, depth)
            if depth >= max_depth:
                continue
            for nxt in self.out_payees.get(node, set()):
                if nxt not in seen:
                    stack.append((nxt, depth + 1, seen | {nxt}))
        return best

    def rapid_pass_through(self, account: str, amount: float,
                           ts: datetime, window_minutes: int = 60) -> dict | None:
        """Money arrived recently and ~the same amount is leaving now."""
        start = ts - timedelta(minutes=window_minutes)
        recent_in = [e for e in self.edges
                     if e["dst"] == account and start <= e["ts"] <= ts]
        if not recent_in:
            return None
        total_in = sum(e["amount"] for e in recent_in)
        if total_in > 0 and amount >= 0.8 * total_in:
            return {"received_inr": round(total_in),
                    "sending_inr": round(amount),
                    "window_minutes": window_minutes,
                    "senders": len({e['src'] for e in recent_in})}
        return None

    def shared_infra(self, account: str) -> dict:
        devices = [d for d, accs in self.device_accounts.items()
                   if account in accs and len(accs) >= 3]
        ips = [i for i, accs in self.ip_accounts.items()
               if account in accs and len(accs) >= 3]
        return {"shared_devices": devices, "shared_ips": ips}

    # -------------------------------------------------------------- report
    def suspects(self, min_senders: int = 3) -> list[dict]:
        out = []
        accounts = set(self.in_senders) | set(self.out_payees)
        for acc in accounts:
            reasons, score = [], 0
            fi, fo = self.fan_in(acc), self.fan_out(acc)
            if fi >= min_senders:
                reasons.append(f"fan-in: received from {fi} distinct senders")
                score += min(40, fi * 3)
            if fo >= 10:
                reasons.append(f"fan-out: sent to {fo} distinct payees")
                score += min(30, fo * 2)
            depth = self.chain_depth(acc)
            # A chain suspect forwards money it received — pure sources
            # (victims) and pure sinks are not chain nodes.
            if depth >= 2 and fi >= 1 and fo >= 1:
                reasons.append(f"forwarding chain depth {depth}")
                score += depth * 5
            infra = self.shared_infra(acc)
            if infra["shared_devices"] or infra["shared_ips"]:
                reasons.append("shares device/IP with 3+ accounts")
                score += 15
            # Shared infra alone is weak evidence — a suspect needs a
            # structural pattern (fan-in / fan-out / chain) too.
            if reasons and (fi >= min_senders or fo >= 10 or (depth >= 2 and fi >= 1 and fo >= 1)):
                out.append({
                    "account": acc, "risk_score": min(100, score),
                    "distinct_senders": fi, "distinct_payees": fo,
                    "received_inr": round(self.in_total.get(acc, 0)),
                    "sent_inr": round(self.out_total.get(acc, 0)),
                    "chain_depth": depth, "reasons": reasons,
                })
        return sorted(out, key=lambda s: -s["risk_score"])

    def export(self) -> dict:
        """JSON graph export (v0.5): nodes + aggregated edges for
        dashboard visualization / external graph tools."""
        suspect_accounts = {s["account"]: s for s in self.suspects()}
        accounts = sorted(set(self.in_senders) | set(self.out_payees))
        nodes = [{
            "id": acc,
            "received_inr": round(self.in_total.get(acc, 0)),
            "sent_inr": round(self.out_total.get(acc, 0)),
            "distinct_senders": self.fan_in(acc),
            "distinct_payees": self.fan_out(acc),
            "suspect": acc in suspect_accounts,
            "risk_score": suspect_accounts.get(acc, {}).get("risk_score", 0),
        } for acc in accounts]
        aggregated: dict[tuple, dict] = {}
        for e in self.edges:
            key = (e["src"], e["dst"])
            edge = aggregated.setdefault(key, {
                "source": e["src"], "target": e["dst"],
                "transactions": 0, "total_inr": 0.0})
            edge["transactions"] += 1
            edge["total_inr"] += e["amount"]
        edges = [{**e, "total_inr": round(e["total_inr"])}
                 for e in aggregated.values()]
        return {"nodes": nodes, "edges": edges,
                "suspects": list(suspect_accounts.values()),
                "summary": self.summary(),
                "data": "synthetic only"}

    # ------------------------------------------- risk propagation (v0.9)
    def _seed_risks(self) -> dict[str, float]:
        """Cheap structural seeds (no chain search): fan-in/fan-out/
        shared-infra shapes. Used by propagation and engine checks."""
        seeds: dict[str, float] = {}
        for acc in set(self.in_senders) | set(self.out_payees):
            fi, fo = self.fan_in(acc), self.fan_out(acc)
            score = 0.0
            if fi >= 5:
                score += min(60, fi * 5)
            if fo >= 10:
                score += min(45, fo * 3)
            infra = self.shared_infra(acc)
            if infra["shared_devices"] or infra["shared_ips"]:
                score += 15
            if score:
                seeds[acc] = min(100.0, score)
        return seeds

    def risk_propagation(self, decay: float = 0.55,
                         iterations: int = 4) -> dict:
        """Propagate mule risk across neighbours with decay (v0.9).

        A clean-looking account one hop from a collector inherits part
        of its risk; risk fades with distance. Synthetic graph only."""
        seeds = self._seed_risks()
        risk = dict(seeds)
        neighbours: dict[str, set] = defaultdict(set)
        for e in self.edges:
            neighbours[e["src"]].add(e["dst"])
            neighbours[e["dst"]].add(e["src"])
        for _ in range(iterations):
            updated = dict(risk)
            for node, nbrs in neighbours.items():
                inherited = max((risk.get(n, 0.0) * decay for n in nbrs),
                                default=0.0)
                updated[node] = max(risk.get(node, 0.0), inherited)
            if updated == risk:
                break
            risk = updated
        nodes = [{"account": acc, "propagated_risk": round(score, 1),
                  "seed_risk": round(seeds.get(acc, 0.0), 1),
                  "inherited": round(score - seeds.get(acc, 0.0), 1),
                  "distinct_senders": self.fan_in(acc),
                  "distinct_payees": self.fan_out(acc)}
                 for acc, score in sorted(risk.items(),
                                          key=lambda kv: -kv[1])
                 if score >= 10]
        return {"decay": decay, "iterations": iterations,
                "seed_accounts": len(seeds), "nodes": nodes[:50],
                "data": "synthetic only",
                "note": "risk decays per hop; inherited risk alone is a "
                        "review signal, never sole proof of fraud"}

    def propagated_risk(self, account: str) -> float:
        """Single-account propagated risk for engine scoring."""
        if not self.edges:
            return 0.0
        for node in self.risk_propagation()["nodes"]:
            if node["account"] == account:
                return node["propagated_risk"]
        return 0.0

    def summary(self) -> dict:
        return {"edges": len(self.edges),
                "accounts": len(set(self.in_senders) | set(self.out_payees)),
                "suspects": len(self.suspects())}
