"""bankshield-ai risk engine — explainable, rules-first, synthetic data only.

Every score is a sum of named signals with weights and human-readable
details. No black-box decisions: an analyst can always see *why*.
"""
from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .anomaly import IsolationForestLite, baseline_samples, txn_features
from .geo import geo_velocity
from .channels import channel_profile, cooling_enforcement, normalize_channel
from .graph import MuleGraph
from .adaptive import AdaptiveThresholds, assess_voice_approval

RULE_VERSION = "5.0.0"  # v0.9 Phase 4 adaptive AI defence
RULE_CHANGELOG = {
    "5.0.0": "Phase 4: adaptive thresholds, attacker profiling, deepfake/voice "
             "signals, prompt-injection guard, graph risk propagation, playbooks",
    "4.0.0": "Phase 1 Final: weak-signal tuning (time/new-payee/velocity/amount), "
             "false-positive guardrails, per-decision explainability report",
    "3.0.0": "Phase 3: channels, SIM-swap, customer risk, multi-tenant",
    "2.0.0": "Phase 2 Upgrade: threat intel, feedback loop, geo-velocity",
    "1.0.0": "Phase 1: maker-checker, velocity, structuring, bot/AI signals",
}
CRITICAL_RULES = {"maker_checker_same_device","maker_checker_same_ip",
    "deepfake_approval_suspected","voice_clone_suspected",
    "voice_liveness_failed","threat_intel_blocklisted_ip",
    "channel_limit_exceeded","beneficiary_cooling_period",
    "sim_swap_suspected","credential_stuffing_bot"}

# Decision bands (blueprint section 4.6)
BANDS = [(85, "BLOCK"), (65, "HOLD"), (40, "STEP_UP"), (0, "ALLOW")]


def decision_for(score: int) -> str:
    for floor, name in BANDS:
        if score >= floor:
            return name
    return "ALLOW"


@dataclass
class Signal:
    rule: str
    weight: int
    detail: str

    def as_dict(self) -> dict:
        return {"rule": self.rule, "weight": self.weight, "detail": self.detail}


@dataclass
class AccountProfile:
    """Behaviour baseline for one (synthetic) account."""

    account_id: str
    account_type: str = "retail"  # retail | corporate
    median_amount: float = 5_000.0
    daily_amount_norm: float = 50_000.0
    usual_hour_start: int = 8
    usual_hour_end: int = 22
    known_devices: set = field(default_factory=set)
    known_beneficiaries: set = field(default_factory=set)
    dormant_days: int = 0
    # Customer risk profile (v0.5)
    tenant_id: str = "default-bank"
    customer_segment: str = "retail"  # retail | corporate | senior | student
    kyc_level: str = "full"  # full | minimum | pending
    account_age_days: int = 365
    risk_rating: str = "low"  # low | medium | high
    # Learned behaviour (v0.2): updated only from ALLOWed transactions,
    # so an attack in progress cannot poison the baseline quickly.
    observed_amounts: list = field(default_factory=list)
    observed_hours: list = field(default_factory=list)
    learned_transactions: int = 0

    def learn(self, amount: float, hour: int, device_id: str | None = None,
              beneficiary: str | None = None) -> None:
        self.observed_amounts.append(amount)
        self.observed_amounts = self.observed_amounts[-500:]
        self.observed_hours.append(hour)
        self.observed_hours = self.observed_hours[-500:]
        self.learned_transactions += 1
        if len(self.observed_amounts) >= 10:
            self.median_amount = float(statistics.median(self.observed_amounts))
            daily = sorted(self.observed_amounts)[int(0.95 * (len(self.observed_amounts) - 1))]
            self.daily_amount_norm = max(self.daily_amount_norm, daily * 3)
        if device_id:
            self.known_devices.add(device_id)
        if beneficiary:
            self.known_beneficiaries.add(beneficiary)

    def summary(self) -> dict:
        return {
            "account_id": self.account_id, "type": self.account_type,
            "median_amount": round(self.median_amount, 2),
            "daily_amount_norm": round(self.daily_amount_norm, 2),
            "usual_hours": [self.usual_hour_start, self.usual_hour_end],
            "known_devices": len(self.known_devices),
            "known_beneficiaries": len(self.known_beneficiaries),
            "learned_transactions": self.learned_transactions,
            "dormant_days": self.dormant_days,
            "tenant_id": self.tenant_id,
            "customer_segment": self.customer_segment,
            "kyc_level": self.kyc_level,
            "account_age_days": self.account_age_days,
            "risk_rating": self.risk_rating,
        }

    def customer_risk(self) -> dict:
        score = {"low": 10, "medium": 35, "high": 65}.get(self.risk_rating, 10)
        reasons = [f"bank risk rating: {self.risk_rating}"]
        if self.kyc_level == "pending":
            score += 25; reasons.append("KYC pending")
        elif self.kyc_level == "minimum":
            score += 12; reasons.append("minimum KYC only")
        if self.account_age_days < 30:
            score += 15; reasons.append(f"new account ({self.account_age_days} days)")
        if self.dormant_days >= 90:
            score += 10; reasons.append(f"dormant {self.dormant_days} days")
        score = min(100, score)
        band = "HIGH" if score >= 65 else "MEDIUM" if score >= 35 else "LOW"
        return {"customer_risk_score": score, "customer_risk_band": band,
                "reasons": reasons}


@dataclass
class TxnEvent:
    transaction_id: str
    from_account: str
    to_account: str
    amount: float
    ts: datetime
    channel: str = "net_banking"
    device_id: str | None = None
    ip: str | None = None
    beneficiary_added_minutes_ago: float | None = None  # None = long-known payee
    maker_id: str | None = None
    checker_id: str | None = None
    maker_device: str | None = None
    checker_device: str | None = None
    maker_ip: str | None = None
    checker_ip: str | None = None
    approval_seconds: float | None = None
    session_risk: int = 0  # carried from login guard
    # AI-attack / bot signals (flags supplied by edge detectors in a real bank;
    # in this prototype they are inputs so the response logic can be tested)
    deepfake_approval_suspected: bool = False
    prompt_injection_attempt: bool = False
    api_requests_per_minute: int = 0
    headless_browser: bool = False
    ip_blocklisted: bool = False  # threat-intel match (v0.4)
    tenant_id: str = "default-bank"  # multi-tenant isolation (v0.5)
    sim_changed_hours_ago: float | None = None  # SIM-swap signal (v0.5)
    device_changed_hours_ago: float | None = None
    sim_swap_suspected: bool = False
    # Deepfake / voice-approval detector inputs (v0.9 simulation)
    approval_channel: str = "app"  # app | voice | video
    voice_clone_probability: float | None = None
    voice_liveness_score: float | None = None
    video_liveness_score: float | None = None
    lip_sync_mismatch: bool = False


class VelocityTracker:
    """In-memory sliding-window counters per account (Redis in production)."""

    def __init__(self) -> None:
        self._events: dict[str, list[tuple[datetime, float, str]]] = {}

    def record(self, account_id: str, ts: datetime, amount: float, payee: str) -> None:
        self._events.setdefault(account_id, []).append((ts, amount, payee))

    def window(self, account_id: str, ts: datetime, minutes: int) -> list[tuple[datetime, float, str]]:
        start = ts - timedelta(minutes=minutes)
        return [e for e in self._events.get(account_id, []) if start <= e[0] <= ts]

    def reset(self) -> None:
        self._events.clear()


class RiskEngine:
    def __init__(self) -> None:
        self.velocity = VelocityTracker()
        self.payee_senders: dict[str, set] = {}  # mule fan-in tracking
        self.payee_first_seen: dict[str, datetime] = {}
        self.graph = MuleGraph()
        # Feedback-loop adjustments (bounded +-5, set from analyst decisions)
        self.weight_adjustments: dict[str, int] = {}
        self._anomaly_models: dict[str, IsolationForestLite] = {}
        # Adaptive per-tenant/channel thresholds (v0.9); main shares one
        # instance across tenant engines. Defaults = classic bands.
        self.adaptive = AdaptiveThresholds()

    def _anomaly(self, txn, profile, count10, payees10) -> dict:
        model = self._anomaly_models.get(profile.account_id)
        if model is None:
            model = IsolationForestLite().fit(baseline_samples(
                profile.median_amount, profile.daily_amount_norm,
                profile.usual_hour_start, profile.usual_hour_end))
            self._anomaly_models[profile.account_id] = model
        features = txn_features(
            amount=txn.amount, median_amount=profile.median_amount,
            daily_norm=profile.daily_amount_norm, hour=txn.ts.hour,
            hour_start=profile.usual_hour_start, hour_end=profile.usual_hour_end,
            count_10m=count10, payees_10m=payees10,
            beneficiary_added_minutes_ago=txn.beneficiary_added_minutes_ago,
            session_risk=txn.session_risk)
        return model.score(features)

    # ------------------------------------------------------------------ login
    def score_login(self, *, account_id: str, profile: AccountProfile, device_id: str,
                    ip: str, country: str = "IN", home_country: str = "IN",
                    failed_attempts_10m: int = 0, distinct_accounts_from_ip_10m: int = 0,
                    minutes_since_last_login: float | None = None,
                    last_login_country: str | None = None,
                    otp_requests_10m: int = 0,
                    api_requests_per_minute: int = 0,
                    headless_browser: bool = False,
                    ip_blocklisted: bool = False,
                    lat: float | None = None, lon: float | None = None,
                    last_lat: float | None = None,
                    last_lon: float | None = None,
                    sim_changed_hours_ago: float | None = None,
                    device_changed_hours_ago: float | None = None,
                    sim_swap_suspected: bool = False) -> dict:
        signals: list[Signal] = []
        if device_id not in profile.known_devices:
            signals.append(Signal("new_device", 15, "Login from a device never seen for this account"))
        if country != home_country:
            signals.append(Signal("foreign_login", 15, f"Login country {country} differs from home country {home_country}"))
        if (last_login_country and last_login_country != country
                and minutes_since_last_login is not None and minutes_since_last_login < 180):
            signals.append(Signal("impossible_travel", 25,
                                  f"Country changed {last_login_country} -> {country} within {minutes_since_last_login:.0f} minutes"))
        if failed_attempts_10m >= 5:
            signals.append(Signal("failed_login_burst", 20, f"{failed_attempts_10m} failed logins in 10 minutes"))
        # AI-bot credential stuffing: one IP trying many accounts
        if distinct_accounts_from_ip_10m >= 10:
            signals.append(Signal("credential_stuffing_bot", 30,
                                  f"Same IP tried {distinct_accounts_from_ip_10m} different accounts in 10 minutes (AI-bot pattern)"))
        if otp_requests_10m >= 4:
            signals.append(Signal("otp_fatigue", 15, f"{otp_requests_10m} OTP requests in 10 minutes"))
        if ip_blocklisted:
            signals.append(Signal("threat_intel_blocklisted_ip", 35,
                                  "Login IP is on the threat-intel blocklist"))
        travel = geo_velocity(lat, lon, last_lat, last_lon,
                              minutes_since_last_login)
        if travel and travel["impossible_travel"]:
            signals.append(Signal(
                "geo_impossible_travel", 30,
                f"{travel['distance_km']:.0f} km in "
                f"{travel['minutes_since_last']:.0f} min "
                f"({travel['implied_speed_kmh']:.0f} km/h — impossible)"))
        elif travel and travel["suspicious_velocity"]:
            signals.append(Signal(
                "geo_velocity_suspicious", 15,
                f"{travel['distance_km']:.0f} km in "
                f"{travel['minutes_since_last']:.0f} min "
                f"({travel['implied_speed_kmh']:.0f} km/h)"))
        signals += self._sim_device_signals(
            sim_changed_hours_ago, device_changed_hours_ago,
            sim_swap_suspected, new_device=device_id not in profile.known_devices)
        signals += self._bot_signals(api_requests_per_minute, headless_browser)
        result = self._result(signals)
        if travel:
            result["geo"] = travel
        return result

    # ------------------------------------------------------------ transaction
    def score_transaction(self, txn: TxnEvent, profile: AccountProfile) -> dict:
        signals: list[Signal] = []
        auto_hold = False

        if txn.session_risk:
            signals.append(Signal("session_risk", min(txn.session_risk, 30),
                                  "Risk carried from login/device guard for this session"))

        # Maker-checker integrity — the Dec 2026 lesson
        if txn.maker_device and txn.checker_device and txn.maker_device == txn.checker_device:
            signals.append(Signal("maker_checker_same_device", 35,
                                  "Maker and checker approved from the same device fingerprint"))
            auto_hold = True
        if txn.maker_ip and txn.checker_ip and txn.maker_ip == txn.checker_ip and txn.maker_id != txn.checker_id:
            signals.append(Signal("maker_checker_same_ip", 20,
                                  "Maker and checker share the same IP address"))
            auto_hold = True
        if txn.approval_seconds is not None and txn.approval_seconds < 30:
            signals.append(Signal("instant_checker_approval", 10,
                                  f"Checker approved {txn.approval_seconds:.0f}s after maker created the payment"))

        # New beneficiary, large + immediate (no cooling period)
        if txn.beneficiary_added_minutes_ago is not None and txn.beneficiary_added_minutes_ago < 60:
            if txn.amount >= 100_000:
                signals.append(Signal("new_beneficiary_immediate_large", 20,
                                      f"Payee added {txn.beneficiary_added_minutes_ago:.0f} minutes ago, first transfer Rs.{txn.amount:,.0f}"))
            else:
                signals.append(Signal("new_beneficiary_recent", 6,
                                      f"Payee added {txn.beneficiary_added_minutes_ago:.0f} minutes ago"))

        # Amount anomaly vs the account's own baseline
        if profile.median_amount > 0:
            ratio = txn.amount / profile.median_amount
            if ratio >= 20:
                signals.append(Signal("amount_anomaly", 20,
                                      f"Rs.{txn.amount:,.0f} is {ratio:.0f}x this account's median transaction"))
            elif ratio >= 8:
                signals.append(Signal("amount_anomaly", 12,
                                      f"Rs.{txn.amount:,.0f} is {ratio:.0f}x this account's median transaction"))
            elif ratio >= 4:
                signals.append(Signal("amount_anomaly", 5,
                                      f"Rs.{txn.amount:,.0f} is {ratio:.0f}x this account's median transaction"))

        # Velocity (including this transaction)
        last10 = self.velocity.window(txn.from_account, txn.ts, 10)
        count10 = len(last10) + 1
        amount10 = sum(a for _, a, _ in last10) + txn.amount
        if count10 >= 10:
            signals.append(Signal("velocity_count_10m", 20, f"{count10} transactions in 10 minutes"))
        elif count10 >= 5:
            signals.append(Signal("velocity_count_10m", 12, f"{count10} transactions in 10 minutes"))
        elif count10 >= 3:
            signals.append(Signal("velocity_count_10m", 4, f"{count10} transactions in 10 minutes"))
        if profile.daily_amount_norm > 0 and amount10 > profile.daily_amount_norm:
            signals.append(Signal("velocity_amount_10m", 20,
                                  f"Rs.{amount10:,.0f} in 10 minutes vs Rs.{profile.daily_amount_norm:,.0f} daily norm"))

        # Structuring: repeated just-below-threshold amounts
        recent_amounts = [a for _, a, _ in self.velocity.window(txn.from_account, txn.ts, 60)]
        just_below = sum(1 for a in recent_amounts + [txn.amount] if 45_000 <= a < 50_000)
        if just_below >= 3:
            signals.append(Signal("structuring_pattern", 18,
                                  f"{just_below} transfers just below Rs.50,000 in 1 hour (splitting pattern)"))

        # Adaptive AI fraud: many different payees + varying amounts, fast
        payees_10m = {p for _, _, p in last10} | {txn.to_account}
        amounts_10m = [a for _, a, _ in last10] + [txn.amount]
        if len(payees_10m) >= 5 and len(set(amounts_10m)) >= 4:
            signals.append(Signal("adaptive_fraud_pattern", 15,
                                  f"{len(payees_10m)} different payees with varying amounts in 10 minutes (adaptive/AI-driven pattern)"))

        # Mule fan-in: payee receiving from many unrelated senders
        senders = self.payee_senders.get(txn.to_account, set())
        if len(senders) >= 10:
            signals.append(Signal("mule_fan_in", 15,
                                  f"Payee already received from {len(senders)} unrelated senders"))
        elif len(senders) >= 5:
            signals.append(Signal("mule_fan_in", 8,
                                  f"Payee already received from {len(senders)} unrelated senders"))

        # Time + dormancy anomalies
        hour = txn.ts.hour
        if not (profile.usual_hour_start <= hour <= profile.usual_hour_end):
            signals.append(Signal("time_anomaly", 6,
                                  f"Transaction at {hour:02d}:00, outside this account's usual hours"))
        if profile.dormant_days >= 90:
            signals.append(Signal("dormant_account_wakeup", 15,
                                  f"Account dormant {profile.dormant_days} days, suddenly sending money out"))

        # ML-style anomaly assist (isolation forest, capped contribution)
        anomaly = self._anomaly(txn, profile, count10, len(payees_10m))
        if anomaly["anomaly_score"] >= 55:
            weight = min(18, round((anomaly["anomaly_score"] - 45) / 55 * 18))
            top = ", ".join(f["feature"] for f in anomaly["top_features"]) or "behaviour pattern"
            signals.append(Signal("ml_anomaly", weight,
                                  f"Isolation-forest anomaly {anomaly['anomaly_score']}/100 vs account baseline (unusual: {top})"))

        # Mule graph: rapid pass-through + fan-out burst
        passthrough = self.graph.rapid_pass_through(txn.from_account, txn.amount, txn.ts)
        if passthrough:
            signals.append(Signal("mule_rapid_pass_through", 18,
                                  f"Received Rs.{passthrough['received_inr']:,} and sending Rs.{passthrough['sending_inr']:,} within {passthrough['window_minutes']} minutes (pass-through mule pattern)"))
        if self.graph.fan_out(txn.from_account) >= 10:
            signals.append(Signal("mule_fan_out", 12,
                                  f"Sender already paid {self.graph.fan_out(txn.from_account)} distinct payees (fan-out)"))

        # AI-attack flags
        if txn.deepfake_approval_suspected:
            signals.append(Signal("deepfake_approval_suspected", 30,
                                  "Voice/video approval flagged as possible deepfake — human call-back required"))
            auto_hold = True
        voice = assess_voice_approval(
            approval_channel=txn.approval_channel,
            voice_clone_probability=txn.voice_clone_probability,
            voice_liveness_score=txn.voice_liveness_score,
            video_liveness_score=txn.video_liveness_score,
            lip_sync_mismatch=txn.lip_sync_mismatch, amount=txn.amount)
        for vs in voice["signals"]:
            signals.append(Signal(vs["rule"], vs["weight"], vs["detail"]))
        if voice["auto_hold"]:
            auto_hold = True
        # Graph risk propagation (v0.9): payee near known mule shapes
        propagated = self.graph.propagated_risk(txn.to_account)
        if propagated >= 45:
            signals.append(Signal("graph_risk_propagation", 18,
                                  f"Payee carries propagated mule-network risk {propagated:.0f}/100"))
        elif propagated >= 20:
            signals.append(Signal("graph_risk_propagation", 10,
                                  f"Payee is near mule-network shapes (propagated risk {propagated:.0f}/100)"))
        if txn.prompt_injection_attempt:
            signals.append(Signal("prompt_injection_attempt", 20,
                                  "Chatbot/API input contained a prompt-injection attempt in this session"))
        if txn.ip_blocklisted:
            signals.append(Signal("threat_intel_blocklisted_ip", 35,
                                  "Transaction IP is on the threat-intel blocklist"))
            auto_hold = True
        # Payment-channel risk profile + cooling enforcement (v0.5)
        channel = channel_profile(txn.channel)
        if txn.amount > channel["max_amount"]:
            signals.append(Signal(
                "channel_limit_exceeded", 30,
                f"Rs.{txn.amount:,.0f} exceeds {channel['label']} prototype "
                f"limit Rs.{channel['max_amount']:,}"))
            auto_hold = True
        if channel["channel"] == "rtgs" and txn.amount >= 1_000_000:
            signals.append(Signal(
                "channel_high_value_rtgs", 10,
                "High-value RTGS — call-back verification expected"))
        if count10 > channel["velocity_count_10m"]:
            signals.append(Signal(
                "channel_velocity", 12,
                f"{count10} {channel['label']} transactions in 10 minutes "
                f"(channel norm {channel['velocity_count_10m']})"))
        cooling = cooling_enforcement(txn.channel, txn.amount,
                                      txn.beneficiary_added_minutes_ago)
        if cooling["enforced"]:
            signals.append(Signal("beneficiary_cooling_period", 25,
                                  cooling["reason"] + " — held until cooling ends"))
            auto_hold = True
        # SIM-swap / device-change (v0.5)
        sim_signals = self._sim_device_signals(
            txn.sim_changed_hours_ago, txn.device_changed_hours_ago,
            txn.sim_swap_suspected,
            new_device=bool(txn.device_id and txn.device_id not in profile.known_devices))
        signals += sim_signals
        if any(s.rule in ("sim_swap_suspected", "sim_swap_recent")
               for s in sim_signals) and txn.amount >= 50_000:
            auto_hold = True
        # Customer risk profile (v0.5)
        customer = profile.customer_risk()
        if customer["customer_risk_band"] == "HIGH" and txn.amount >= 100_000:
            signals.append(Signal(
                "customer_high_risk_profile", 15,
                "High-risk customer profile: " + "; ".join(customer["reasons"])))
        elif profile.kyc_level == "pending" and txn.amount >= 50_000:
            signals.append(Signal(
                "customer_kyc_pending", 12,
                "KYC pending customer sending Rs.50,000+"))
        signals += self._bot_signals(txn.api_requests_per_minute, txn.headless_browser)

        result = self._result(signals)
        thresholds = self.adaptive.thresholds(txn.tenant_id, txn.channel)
        result["decision"] = self.adaptive.decision(
            result["score"], txn.tenant_id, txn.channel)
        result["adaptive_thresholds"] = thresholds
        result["explanation"]["summary"] = (
            f"{result['decision']} at {result['score']}/100 "
            f"(adaptive bands step-up {thresholds['step_up']}, "
            f"hold {thresholds['hold']}, block {thresholds['block']})")
        result["voice_approval"] = voice
        result["graph_propagated_risk"] = round(propagated, 1)
        # Phase 1 Final false-positive guardrails: never punish a clearly
        # trusted pattern, and never escalate on one weak signal alone.
        # Critical/auto-hold signals are never dampened.
        guardrails = []
        critical = any(s.rule in CRITICAL_RULES for s in signals)
        trusted = (not critical and not auto_hold
                   and (txn.device_id is None or txn.device_id in profile.known_devices)
                   and (txn.beneficiary_added_minutes_ago is None
                        or txn.to_account in profile.known_beneficiaries)
                   and profile.usual_hour_start <= hour <= profile.usual_hour_end
                   and txn.amount <= max(2 * profile.median_amount, 10_000))
        if trusted and result["score"] > thresholds["step_up"] - 1:
            guardrails.append("trusted_pattern_cap: known device/payee, usual "
                              "hours, near-median amount — capped at ALLOW band")
            result["score"] = thresholds["step_up"] - 1; result["decision"] = "ALLOW"
        elif (not critical and signals
              and all(s.weight <= 15 for s in signals)
              and result["score"] > thresholds["hold"] - 1):
            guardrails.append("weak_signals_only_cap: only weak signals, no "
                              "critical signal — capped at STEP_UP, never HOLD")
            result["score"] = thresholds["hold"] - 1; result["decision"] = "STEP_UP"
        result["guardrails_applied"] = guardrails
        result["explanation"]["guardrails_applied"] = guardrails
        if guardrails:
            result["explanation"]["summary"] += " (guardrail-capped)"
            result["explanation"]["recommended_action"] = \
                "Allow — false-positive guardrail applied, keep monitoring"
        result["channel_profile"] = channel
        result["cooling"] = cooling
        result["customer_risk"] = customer
        result["tenant_id"] = txn.tenant_id
        result["anomaly"] = anomaly
        if auto_hold and result["decision"] in ("ALLOW", "STEP_UP"):
            result["decision"] = "HOLD"
            result["auto_hold"] = True
            result["score"] = max(result["score"], thresholds["hold"])
        else:
            result["auto_hold"] = auto_hold

        # Record for future velocity / mule checks
        self.velocity.record(txn.from_account, txn.ts, txn.amount, txn.to_account)
        self.payee_senders.setdefault(txn.to_account, set()).add(txn.from_account)
        self.payee_first_seen.setdefault(txn.to_account, txn.ts)
        self.graph.record(txn.from_account, txn.to_account, txn.amount, txn.ts,
                          device=txn.device_id or txn.maker_device, ip=txn.ip)
        return result

    def _sim_device_signals(self, sim_hours, device_hours,
                            sim_swap_suspected: bool,
                            new_device: bool = False) -> list[Signal]:
        out = []
        if sim_swap_suspected:
            out.append(Signal("sim_swap_suspected", 35,
                              "Telecom/edge detector flagged possible SIM swap — "
                              "OTP channel may be compromised"))
        elif sim_hours is not None and sim_hours <= 24:
            out.append(Signal("sim_swap_recent", 25,
                              f"SIM changed {sim_hours:.0f} hours ago (SIM-swap window)"))
        elif sim_hours is not None and sim_hours <= 72:
            out.append(Signal("sim_changed_recently", 12,
                              f"SIM changed {sim_hours:.0f} hours ago"))
        if device_hours is not None and device_hours <= 24:
            out.append(Signal("device_change_recent", 15,
                              f"Device changed {device_hours:.0f} hours ago"))
        if new_device and (sim_swap_suspected or
                           (sim_hours is not None and sim_hours <= 72)):
            out.append(Signal("sim_and_device_change", 20,
                              "New device + recent SIM change together "
                              "(classic account-takeover pattern)"))
        return out

    def _bot_signals(self, rpm: int, headless: bool) -> list[Signal]:
        out = []
        if rpm >= 300:
            out.append(Signal("bot_api_rate", 25, f"{rpm} API requests/minute — automated bot traffic"))
        elif rpm >= 120:
            out.append(Signal("bot_api_rate", 15, f"{rpm} API requests/minute — unusually high"))
        elif rpm >= 60:
            out.append(Signal("bot_api_rate", 8, f"{rpm} API requests/minute — above human pace"))
        if headless:
            out.append(Signal("headless_browser", 15, "Headless/automated browser fingerprint"))
        return out

    def _result(self, signals: list[Signal]) -> dict:
        for sig in signals:
            adj = self.weight_adjustments.get(sig.rule, 0)
            if adj:
                sig.weight = max(0, sig.weight + adj)
                sig.detail += f" [feedback adjustment {adj:+d}]"
        raw = sum(s.weight for s in signals)
        score = min(100, raw)
        ordered = sorted(signals, key=lambda s: -s.weight)
        decision = decision_for(score)
        return {
            "score": score,
            "decision": decision,
            "signals": [s.as_dict() for s in ordered],
            "rule_version": RULE_VERSION,
            "explanation": {
                "summary": (f"{decision} at {score}/100 from {len(ordered)} signal(s)"
                            if ordered else f"{decision} at 0/100 — no risk signals"),
                "top_reasons": [s.detail for s in ordered[:3]],
                "score_breakdown": [{"rule": s.rule, "weight": s.weight,
                                     "critical": s.rule in CRITICAL_RULES}
                                    for s in ordered],
                "raw_score_before_cap": raw,
                "decision_bands": {"ALLOW": "0-39", "STEP_UP": "40-64",
                                   "HOLD": "65-84", "BLOCK": "85-100"},
                "recommended_action": {
                    "ALLOW": "Allow and learn behaviour baseline",
                    "STEP_UP": "Extra verification (OTP/device) before allowing",
                    "HOLD": "Hold for analyst review / call-back",
                    "BLOCK": "Block and open P1 alert"}[decision],
                "rule_version": RULE_VERSION,
                "guardrails_applied": [],
            },
        }
