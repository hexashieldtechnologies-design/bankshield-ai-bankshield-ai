"""ML-style anomaly scoring — pure-stdlib isolation forest.

A small, deterministic isolation forest (Liu et al. style) implemented
with only the standard library, so the prototype needs no heavy ML
dependency. It is an *assist* signal: capped contribution, always
reported with the features that look most unusual, never the sole
reason for a block.

Features (all relative to the account's own baseline):
  0 log amount ratio vs median
  1 hour deviation from usual window (0 = inside)
  2 transactions in last 10 minutes
  3 distinct payees in last 10 minutes
  4 beneficiary freshness (1 = just added, 0 = long-known)
  5 session risk (0..1)
  6 amount vs daily norm ratio
"""
from __future__ import annotations

import math
import random
import statistics

FEATURE_NAMES = [
    "amount_vs_median", "hour_deviation", "velocity_count_10m",
    "distinct_payees_10m", "beneficiary_freshness", "session_risk",
    "amount_vs_daily_norm",
]


def _avg_path_length(n: int) -> float:
    if n <= 1:
        return 0.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n


class _Node:
    __slots__ = ("feature", "split", "left", "right", "size")

    def __init__(self, size: int):
        self.feature = -1
        self.split = 0.0
        self.left = None
        self.right = None
        self.size = size


class IsolationForestLite:
    """Deterministic isolation forest over small feature vectors."""

    def __init__(self, n_trees: int = 60, subsample: int = 64, seed: int = 42):
        self.n_trees = n_trees
        self.subsample = subsample
        self.seed = seed
        self.trees: list[_Node] = []
        self._medians: list[float] = []
        self._mads: list[float] = []

    def fit(self, samples: list[list[float]]) -> "IsolationForestLite":
        if not samples:
            raise ValueError("need training samples")
        rng = random.Random(self.seed)
        dims = len(samples[0])
        self._medians = [statistics.median(s[d] for s in samples) for d in range(dims)]
        self._mads = []
        for d in range(dims):
            mad = statistics.median(abs(s[d] - self._medians[d]) for s in samples)
            self._mads.append(mad if mad > 1e-9 else 1.0)
        max_depth = max(1, math.ceil(math.log2(max(2, self.subsample))))
        self.trees = []
        for _ in range(self.n_trees):
            subset = [samples[rng.randrange(len(samples))]
                      for _ in range(min(self.subsample, len(samples)))]
            self.trees.append(self._build(subset, 0, max_depth, rng))
        return self

    def _build(self, samples, depth, max_depth, rng) -> _Node:
        node = _Node(len(samples))
        if len(samples) <= 1 or depth >= max_depth:
            return node
        dims = len(samples[0])
        candidates = [d for d in range(dims)
                      if min(s[d] for s in samples) < max(s[d] for s in samples)]
        if not candidates:
            return node
        d = rng.choice(candidates)
        lo = min(s[d] for s in samples)
        hi = max(s[d] for s in samples)
        split = rng.uniform(lo, hi)
        left = [s for s in samples if s[d] < split]
        right = [s for s in samples if s[d] >= split]
        if not left or not right:
            return node
        node.feature, node.split = d, split
        node.left = self._build(left, depth + 1, max_depth, rng)
        node.right = self._build(right, depth + 1, max_depth, rng)
        return node

    def _path_length(self, node: _Node, x: list[float], depth: int = 0) -> float:
        if node.feature < 0 or node.left is None:
            return depth + _avg_path_length(node.size)
        branch = node.left if x[node.feature] < node.split else node.right
        return self._path_length(branch, x, depth + 1)

    def score(self, x: list[float]) -> dict:
        """Return anomaly 0..100 plus the most unusual features (robust z)."""
        if not self.trees:
            return {"anomaly_score": 0, "top_features": []}
        avg = statistics.fmean(self._path_length(t, x) for t in self.trees)
        c = _avg_path_length(min(self.subsample, 256))
        raw = 2.0 ** (-avg / c) if c > 0 else 0.5  # ~0.5 normal, ->1 anomalous
        anomaly = int(round(max(0.0, min(1.0, (raw - 0.35) / 0.65)) * 100))
        zscores = []
        for d, value in enumerate(x):
            z = abs(value - self._medians[d]) / (1.4826 * self._mads[d])
            zscores.append((FEATURE_NAMES[d], round(z, 2)))
        top = [{"feature": name, "robust_z": z}
               for name, z in sorted(zscores, key=lambda t: -t[1])[:3] if z >= 2.0]
        return {"anomaly_score": anomaly, "top_features": top}


def baseline_samples(median_amount: float, daily_norm: float,
                     hour_start: int, hour_end: int,
                     n: int = 256, seed: int = 7) -> list[list[float]]:
    """Synthetic 'normal behaviour' training set derived from a profile."""
    rng = random.Random(seed)
    samples = []
    for _ in range(n):
        ratio = max(0.05, rng.lognormvariate(0.0, 0.45))  # around 1x median
        samples.append([
            math.log(ratio),
            0.0 if rng.random() < 0.92 else rng.choice([1.0, 2.0]),
            float(rng.choice([1, 1, 1, 2, 2, 3])),
            float(rng.choice([1, 1, 1, 2])),
            0.0 if rng.random() < 0.9 else 0.3,
            rng.choice([0.0, 0.0, 0.0, 0.1]),
            min(1.5, ratio * median_amount / daily_norm) if daily_norm else 0.1,
        ])
    return samples


def txn_features(*, amount: float, median_amount: float, daily_norm: float,
                 hour: int, hour_start: int, hour_end: int,
                 count_10m: int, payees_10m: int,
                 beneficiary_added_minutes_ago: float | None,
                 session_risk: int) -> list[float]:
    if hour_start <= hour <= hour_end:
        hour_dev = 0.0
    else:
        hour_dev = float(min(abs(hour - hour_start), abs(hour - hour_end)))
    freshness = 0.0
    if beneficiary_added_minutes_ago is not None:
        freshness = max(0.0, 1.0 - beneficiary_added_minutes_ago / 1440.0)
    return [
        math.log(max(amount, 1.0) / max(median_amount, 1.0)),
        hour_dev,
        float(count_10m),
        float(payees_10m),
        freshness,
        min(session_risk, 100) / 100.0,
        amount / daily_norm if daily_norm else 0.0,
    ]
