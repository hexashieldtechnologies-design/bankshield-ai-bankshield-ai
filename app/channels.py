"""Payment-channel risk profiles (Phase 3 v0.5, synthetic prototype).

Each Indian payment channel behaves differently: UPI is instant and
small-ticket, RTGS is high-value, NEFT is batched, cards have their own
fraud shape. Limits here are prototype defaults for scoring, not any
bank's real limits.
"""
from __future__ import annotations

CHANNEL_PROFILES: dict[str, dict] = {
    "upi": {"label": "UPI", "max_amount": 100_000, "cooling_minutes": 240,
            "cooling_cap": 5_000, "instant": True,
            "velocity_count_10m": 8,
            "note": "Instant, small-ticket; new-payee cooling cap applies"},
    "imps": {"label": "IMPS", "max_amount": 500_000, "cooling_minutes": 120,
             "cooling_cap": 25_000, "instant": True,
             "velocity_count_10m": 6,
             "note": "Instant interbank; medium ticket"},
    "neft": {"label": "NEFT", "max_amount": 10_000_000, "cooling_minutes": 60,
             "cooling_cap": 100_000, "instant": False,
             "velocity_count_10m": 5,
             "note": "Batched settlement; hold window exists"},
    "rtgs": {"label": "RTGS", "max_amount": 100_000_000, "cooling_minutes": 60,
             "cooling_cap": 200_000, "instant": True,
             "velocity_count_10m": 4,
             "note": "High-value real-time; call-back verification expected"},
    "card": {"label": "Card", "max_amount": 200_000, "cooling_minutes": 0,
             "cooling_cap": 200_000, "instant": True,
             "velocity_count_10m": 10,
             "note": "Card-present / e-commerce; merchant payees"},
    "net_banking": {"label": "Net Banking", "max_amount": 10_000_000,
                    "cooling_minutes": 60, "cooling_cap": 100_000,
                    "instant": True, "velocity_count_10m": 5,
                    "note": "Corporate/retail internet banking"},
    "mobile_banking": {"label": "Mobile Banking", "max_amount": 1_000_000,
                       "cooling_minutes": 120, "cooling_cap": 25_000,
                       "instant": True, "velocity_count_10m": 6,
                       "note": "App channel; device binding expected"},
}

_ALIASES = {"upi": "upi", "imps": "imps", "neft": "neft", "rtgs": "rtgs",
            "card": "card", "credit_card": "card", "debit_card": "card",
            "netbanking": "net_banking", "net_banking": "net_banking",
            "internet_banking": "net_banking",
            "mobile": "mobile_banking", "mobile_banking": "mobile_banking",
            "app": "mobile_banking"}


def normalize_channel(channel: str | None) -> str:
    key = (channel or "net_banking").strip().lower().replace("-", "_").replace(" ", "_")
    return _ALIASES.get(key, "net_banking")


def channel_profile(channel: str | None) -> dict:
    name = normalize_channel(channel)
    return {"channel": name, **CHANNEL_PROFILES[name]}


def cooling_enforcement(channel: str | None, amount: float,
                        beneficiary_added_minutes_ago: float | None) -> dict:
    """New-beneficiary cooling period: inside the window, transfers
    above the channel cap must be held (not just scored)."""
    profile = channel_profile(channel)
    if beneficiary_added_minutes_ago is None:
        return {"cooling_active": False, "enforced": False,
                "channel": profile["channel"],
                "reason": "long-known beneficiary"}
    active = beneficiary_added_minutes_ago < profile["cooling_minutes"]
    enforced = active and amount > profile["cooling_cap"]
    remaining = max(0.0, profile["cooling_minutes"] - beneficiary_added_minutes_ago)
    return {"cooling_active": active, "enforced": enforced,
            "channel": profile["channel"],
            "cooling_minutes": profile["cooling_minutes"],
            "cooling_cap": profile["cooling_cap"],
            "minutes_remaining": round(remaining, 1),
            "reason": (f"{profile['label']} new-payee cooling: "
                       f"Rs.{amount:,.0f} exceeds cap Rs.{profile['cooling_cap']:,} "
                       f"for {remaining:.0f} more minutes" if enforced else
                       "inside cooling window, within cap" if active else
                       "cooling period over")}
