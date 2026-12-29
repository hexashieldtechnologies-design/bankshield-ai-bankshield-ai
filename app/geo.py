"""Geo-velocity / impossible-travel checks (v0.4, stronger than v0.1).

Uses caller-supplied coordinates only (synthetic in this prototype);
no external geolocation service is called.
"""
from __future__ import annotations

import math

# Synthetic reference points for demo/tests (city centres, approx).
CITIES = {
    "jamshedpur": (22.8046, 86.2029),
    "mumbai": (19.0760, 72.8777),
    "delhi": (28.6139, 77.2090),
    "bengaluru": (12.9716, 77.5946),
    "dubai": (25.2048, 55.2708),
    "singapore": (1.3521, 103.8198),
    "london": (51.5074, -0.1278),
    "new_york": (40.7128, -74.0060),
}

MAX_PLAUSIBLE_KMH = 900.0  # faster than a commercial flight


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def geo_velocity(lat: float | None, lon: float | None,
                 last_lat: float | None, last_lon: float | None,
                 minutes_since: float | None) -> dict | None:
    """Return travel analysis, or None when inputs are incomplete."""
    if None in (lat, lon, last_lat, last_lon, minutes_since):
        return None
    distance = haversine_km(last_lat, last_lon, lat, lon)
    hours = max(minutes_since, 1.0) / 60.0
    speed = distance / hours
    impossible = distance > 100 and speed > MAX_PLAUSIBLE_KMH
    suspicious = distance > 500 and speed > 500
    return {"distance_km": round(distance, 1),
            "minutes_since_last": minutes_since,
            "implied_speed_kmh": round(speed, 1),
            "impossible_travel": impossible,
            "suspicious_velocity": bool(suspicious and not impossible)}
