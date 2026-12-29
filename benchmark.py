"""bankshield-ai performance benchmark (synthetic data only).

Scores N synthetic transactions + logins through the risk engine and
reports latency percentiles + throughput. Writes benchmark_results.json
and prints a summary. Usage: python benchmark.py [n]
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone

from app.engine import AccountProfile, RiskEngine
from app.generator import corporate_profile, normal_transactions


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(pct / 100 * len(ordered)))
    return ordered[idx]


def run(n: int = 2000) -> dict:
    engine = RiskEngine()
    profile = corporate_profile()
    base = normal_transactions()
    latencies_ms: list[float] = []
    decisions: dict[str, int] = {}
    # Warm-up: first score per account fits its anomaly model (cold cost
    # reported separately in README); benchmark measures steady state.
    for i in range(200):
        txn = base[i % len(base)]
        txn.from_account = f"BENCH-ACCT-{i:03d}"
        warm = AccountProfile(account_id=txn.from_account,
                              median_amount=50_000,
                              daily_amount_norm=5_000_000)
        engine.score_transaction(txn, warm)
    start = time.perf_counter()
    for i in range(n):
        txn = base[i % len(base)]
        # Vary sender account so velocity rules measure scoring cost,
        # not one account hammering (that case is the demo's job).
        txn.from_account = f"BENCH-ACCT-{i % 200:03d}"
        profile = AccountProfile(account_id=txn.from_account,
                                 median_amount=50_000,
                                 daily_amount_norm=5_000_000,
                                 known_devices={txn.device_id} if txn.device_id else set(),
                                 known_beneficiaries={txn.to_account})
        txn.transaction_id = f"BENCH-{i:05d}"
        txn.ts = datetime.now(timezone.utc) + timedelta(seconds=i)
        t0 = time.perf_counter()
        result = engine.score_transaction(txn, profile)
        latencies_ms.append((time.perf_counter() - t0) * 1000)
        decisions[result["decision"]] = decisions.get(result["decision"], 0) + 1
    elapsed = time.perf_counter() - start
    login_lat: list[float] = []
    for i in range(min(n, 500)):
        t0 = time.perf_counter()
        engine.score_login(account_id=profile.account_id, profile=profile,
                           device_id="bench-device", ip="203.0.113.1")
        login_lat.append((time.perf_counter() - t0) * 1000)
    return {
        "transactions_scored": n,
        "elapsed_seconds": round(elapsed, 3),
        "throughput_tps": round(n / elapsed, 1),
        "txn_latency_ms": {
            "avg": round(statistics.mean(latencies_ms), 3),
            "p50": round(percentile(latencies_ms, 50), 3),
            "p95": round(percentile(latencies_ms, 95), 3),
            "p99": round(percentile(latencies_ms, 99), 3),
            "max": round(max(latencies_ms), 3)},
        "login_latency_ms_avg": round(statistics.mean(login_lat), 3),
        "decisions": decisions,
        "data": "synthetic only",
        "warmup": "200 accounts pre-warmed (anomaly model fit excluded)",
        "note": "Single-process prototype benchmark; production needs "
                "load testing on target infrastructure.",
    }


if __name__ == "__main__":
    result = run(int(sys.argv[1]) if len(sys.argv) > 1 else 2000)
    with open("benchmark_results.json", "w") as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps(result, indent=2))
