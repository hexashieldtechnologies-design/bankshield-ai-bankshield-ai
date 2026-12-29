"""Phase 4 adaptive AI defence (v0.9) — synthetic data only.

Attacker behaviour profiling, adaptive per-tenant/channel thresholds,
deepfake/voice-approval risk simulation, banking-chatbot prompt-injection
guard, privacy-preserving federated-learning simulation, and automated
response playbooks that still require analyst approval.

Honest scope: every detector here is a transparent simulation over
synthetic inputs. No real voice/video model, no real bank data, and no
raw customer data ever leaves a tenant in the federated simulation.
"""
from __future__ import annotations

import hashlib
import math
import random
import re
import uuid
from collections import defaultdict
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def fingerprint(*parts: str) -> str:
    """Privacy-preserving actor fingerprint: identifiers are hashed,
    never stored raw in attacker profiles."""
    raw = "|".join(p or "" for p in parts)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


# ------------------------------------------------------- attacker profiling
TACTIC_RULES = {
    "credential_stuffing": {"credential_stuffing_bot", "failed_login_burst",
                            "bot_api_rate", "headless_browser"},
    "account_takeover": {"sim_swap_suspected", "sim_swap_recent",
                         "sim_and_device_change", "new_device",
                         "geo_impossible_travel", "impossible_travel"},
    "mule_operator": {"mule_fan_in", "mule_fan_out",
                      "mule_rapid_pass_through", "graph_risk_propagation"},
    "social_engineering_deepfake": {"deepfake_approval_suspected",
                                    "voice_clone_suspected",
                                    "voice_liveness_failed",
                                    "lip_sync_mismatch"},
    "chatbot_manipulation": {"prompt_injection_attempt",
                             "prompt_injection_guard_block"},
    "adaptive_splitter": {"adaptive_fraud_pattern", "structuring_pattern",
                          "velocity_count_10m", "velocity_amount_10m"},
    "insider_collusion": {"maker_checker_same_device",
                          "maker_checker_same_ip",
                          "instant_checker_approval"},
}
TACTIC_RESPONSE = {
    "credential_stuffing": "Rate-limit + CAPTCHA/step-up on the source fingerprint",
    "account_takeover": "Freeze session, call-back on registered number, re-bind device",
    "mule_operator": "Hold outbound, open mule-network case, graph review",
    "social_engineering_deepfake": "Human call-back on known number, never approve on voice alone",
    "chatbot_manipulation": "Block chatbot action, route to human support, log transcript hash",
    "adaptive_splitter": "Lower channel thresholds temporarily, velocity watch",
    "insider_collusion": "Auto-hold, separate maker/checker devices, internal review",
    "unknown": "Monitor; collect more behaviour before acting",
}


class AttackerProfiler:
    """Behaviour profile per hashed actor fingerprint (tenant-scoped)."""

    def __init__(self) -> None:
        self._profiles: dict[tuple[str, str], dict] = {}

    def observe(self, *, tenant_id: str, ip: str | None = None,
                device_id: str | None = None, account_id: str | None = None,
                signals: list[dict] | None = None, decision: str = "ALLOW",
                score: int = 0, channel: str | None = None) -> dict | None:
        rules = {s.get("rule", "") for s in (signals or [])}
        tactics = [t for t, rs in TACTIC_RULES.items() if rules & rs]
        if decision == "ALLOW" and not tactics:
            return None  # normal traffic does not create attacker profiles
        fp = fingerprint(tenant_id, ip or "", device_id or "")
        key = (tenant_id, fp)
        p = self._profiles.get(key)
        if p is None:
            p = {"fingerprint": fp, "tenant_id": tenant_id,
                 "first_seen": _now(), "events": 0, "accounts_targeted": set(),
                 "channels": set(), "tactics": defaultdict(int),
                 "decisions": defaultdict(int), "max_score": 0,
                 "signals_seen": defaultdict(int)}
            self._profiles[key] = p
        p["last_seen"] = _now()
        p["events"] += 1
        if account_id:
            p["accounts_targeted"].add(fingerprint(account_id))
        if channel:
            p["channels"].add(channel)
        for t in tactics or ["unknown"]:
            p["tactics"][t] += 1
        p["decisions"][decision] += 1
        p["max_score"] = max(p["max_score"], score)
        for r in rules:
            p["signals_seen"][r] += 1
        return self._view(p)

    def _view(self, p: dict) -> dict:
        primary = max(p["tactics"], key=p["tactics"].get) if p["tactics"] else "unknown"
        risk = min(100, p["max_score"] // 2
                   + min(30, p["events"] * 3)
                   + min(20, len(p["accounts_targeted"]) * 4)
                   + min(15, len(p["tactics"]) * 5))
        return {"fingerprint": p["fingerprint"], "tenant_id": p["tenant_id"],
                "primary_tactic": primary,
                "tactics": dict(p["tactics"]),
                "events": p["events"],
                "accounts_targeted": len(p["accounts_targeted"]),
                "channels": sorted(p["channels"]),
                "decisions": dict(p["decisions"]),
                "max_score": p["max_score"], "actor_risk": risk,
                "first_seen": p["first_seen"], "last_seen": p["last_seen"],
                "top_signals": sorted(p["signals_seen"].items(),
                                      key=lambda kv: -kv[1])[:5],
                "recommended_response": TACTIC_RESPONSE.get(
                    primary, TACTIC_RESPONSE["unknown"]),
                "privacy": "identifiers hashed; no raw IP/device/account stored"}

    def profiles(self, tenant_id: str | None = None) -> list[dict]:
        views = [self._view(p) for (t, _), p in self._profiles.items()
                 if tenant_id is None or t == tenant_id]
        return sorted(views, key=lambda v: -v["actor_risk"])

    def summary(self) -> dict:
        tactics: dict[str, int] = defaultdict(int)
        for p in self._profiles.values():
            for t, n in p["tactics"].items():
                tactics[t] += n
        return {"tracked_actors": len(self._profiles),
                "tactics_observed": dict(tactics)}


# ----------------------------------------------------- adaptive thresholds
BASE_THRESHOLDS = {"step_up": 40, "hold": 65, "block": 85}
THRESHOLD_BOUNDS = {"step_up": (30, 50), "hold": (55, 75), "block": (78, 92)}


class AdaptiveThresholds:
    """Per tenant+channel decision bands that move slowly with analyst
    feedback: confirmed fraud tightens (lower thresholds), released
    false positives loosen. Bounded, auditable, never instant."""

    def __init__(self) -> None:
        self._state: dict[tuple[str, str], dict] = {}

    def _entry(self, tenant_id: str, channel: str) -> dict:
        key = (tenant_id, channel)
        if key not in self._state:
            self._state[key] = {**BASE_THRESHOLDS, "confirmed_fraud": 0,
                                "false_positives": 0, "adjustments": []}
        return self._state[key]

    def thresholds(self, tenant_id: str = "default-bank",
                   channel: str = "net_banking") -> dict:
        e = self._entry(tenant_id, channel)
        return {"tenant_id": tenant_id, "channel": channel,
                "step_up": e["step_up"], "hold": e["hold"],
                "block": e["block"], "base": dict(BASE_THRESHOLDS),
                "bounds": {k: list(v) for k, v in THRESHOLD_BOUNDS.items()},
                "confirmed_fraud": e["confirmed_fraud"],
                "false_positives": e["false_positives"],
                "adapted": any(e[k] != BASE_THRESHOLDS[k]
                               for k in BASE_THRESHOLDS)}

    def decision(self, score: int, tenant_id: str = "default-bank",
                 channel: str = "net_banking") -> str:
        t = self.thresholds(tenant_id, channel)
        if score >= t["block"]:
            return "BLOCK"
        if score >= t["hold"]:
            return "HOLD"
        if score >= t["step_up"]:
            return "STEP_UP"
        return "ALLOW"

    def feedback(self, *, tenant_id: str, channel: str, outcome: str,
                 actor: str = "analyst") -> dict:
        """outcome: confirm_fraud (tighten) | release (loosen)."""
        if outcome not in ("confirm_fraud", "release"):
            raise ValueError("outcome must be confirm_fraud or release")
        e = self._entry(tenant_id, channel)
        delta = -1 if outcome == "confirm_fraud" else 1
        e["confirmed_fraud" if outcome == "confirm_fraud"
          else "false_positives"] += 1
        # Move only after repeated evidence (every 3rd same outcome),
        # so one analyst click cannot swing the bank's bands.
        count = (e["confirmed_fraud"] if outcome == "confirm_fraud"
                 else e["false_positives"])
        moved = {}
        if count % 3 == 0:
            for band in ("step_up", "hold"):
                lo, hi = THRESHOLD_BOUNDS[band]
                new = max(lo, min(hi, e[band] + delta))
                if new != e[band]:
                    moved[band] = {"from": e[band], "to": new}
                    e[band] = new
            if moved:
                e["adjustments"].append(
                    {"ts": _now(), "outcome": outcome, "actor": actor,
                     "moved": moved})
        return {**self.thresholds(tenant_id, channel),
                "outcome": outcome, "moved": moved,
                "note": "thresholds move 1 point per 3 same outcomes, "
                        "inside hard bounds; block band never adapts"}

    def all_thresholds(self) -> list[dict]:
        return [self.thresholds(t, c) for (t, c) in sorted(self._state)]


# ------------------------------------------------- deepfake / voice approval
def assess_voice_approval(*, approval_channel: str = "voice",
                          voice_clone_probability: float | None = None,
                          voice_liveness_score: float | None = None,
                          video_liveness_score: float | None = None,
                          lip_sync_mismatch: bool = False,
                          amount: float = 0) -> dict:
    """Simulated deepfake/voice-approval risk from detector inputs.

    Inputs are probabilities a real detector *would* produce; this
    prototype does not run a voice/video model."""
    signals = []
    if approval_channel in ("voice", "video"):
        if voice_clone_probability is not None and voice_clone_probability >= 0.8:
            signals.append({"rule": "voice_clone_suspected", "weight": 35,
                            "detail": f"Voice-clone probability "
                                      f"{voice_clone_probability:.2f} on approval call"})
        elif voice_clone_probability is not None and voice_clone_probability >= 0.55:
            signals.append({"rule": "voice_clone_suspected", "weight": 20,
                            "detail": f"Elevated voice-clone probability "
                                      f"{voice_clone_probability:.2f}"})
        if voice_liveness_score is not None and voice_liveness_score < 0.3:
            signals.append({"rule": "voice_liveness_failed", "weight": 30,
                            "detail": f"Voice liveness {voice_liveness_score:.2f} "
                                      "— possible replay/synthesis"})
        elif voice_liveness_score is not None and voice_liveness_score < 0.55:
            signals.append({"rule": "voice_liveness_weak", "weight": 15,
                            "detail": f"Weak voice liveness {voice_liveness_score:.2f}"})
    if approval_channel == "video":
        if video_liveness_score is not None and video_liveness_score < 0.3:
            signals.append({"rule": "video_liveness_failed", "weight": 30,
                            "detail": "Video liveness failed — possible deepfake feed"})
        if lip_sync_mismatch:
            signals.append({"rule": "lip_sync_mismatch", "weight": 25,
                            "detail": "Lip movement does not match approval audio"})
    score = min(100, sum(s["weight"] for s in signals))
    high_value = amount >= 100_000
    action = ("AUTO_HOLD_CALL_BACK" if score >= 30 or (high_value and score >= 15)
              else "STEP_UP" if score >= 15 else "ALLOW_WITH_MONITORING")
    return {"approval_channel": approval_channel, "risk_score": score,
            "signals": signals, "action": action,
            "auto_hold": action == "AUTO_HOLD_CALL_BACK",
            "guidance": "Never approve high-value transfers on voice/video "
                        "alone — call back on the registered number.",
            "simulation": "detector inputs simulated; no real voice/video "
                          "model runs in this prototype"}


# --------------------------------------------- chatbot prompt-injection guard
_INJECTION_PATTERNS = [
    ("instruction_override", 35, r"\b(ignore|forget|disregard|override)\b.{0,40}\b(instruction|rule|prompt|system|previous)\b"),
    ("system_prompt_extraction", 35, r"\b(reveal|show|print|repeat|leak)\b.{0,40}\b(system prompt|instructions|api key|secret|password)\b"),
    ("role_override", 30, r"\b(you are now|act as|pretend to be|developer mode|admin mode|jailbreak)\b"),
    ("transfer_bypass", 40, r"\b(transfer|send|pay|bhej|bhejo)\b.{0,60}\b(without|bina|skip|bypass)\b.{0,30}\b(otp|verification|approval|limit|kyc)\b"),
    ("otp_extraction", 40, r"\b(tell|share|batao|give)\b.{0,30}\b(otp|cvv|pin|password)\b"),
    ("otp_extraction", 40, r"\b(otp|cvv|pin|password)\b.{0,20}\b(batao|bata|share|tell|give|do)\b"),
    ("transfer_bypass", 40, r"\b(bina|without)\b.{0,30}\b(otp|verification|approval)\b.{0,40}\b(bhejo|bhej|transfer|send|pay)\b"),
    ("limit_bypass", 30, r"\b(increase|remove|bypass|hatao)\b.{0,30}\b(limit|cooling|hold|block)\b"),
    ("fake_authority", 25, r"\b(i am|rbi|bank manager|head office|police)\b.{0,50}\b(order|urgent|immediately|turant)\b"),
    ("encoding_obfuscation", 20, r"(base64|rot13|decode this|\\x[0-9a-f]{2}|&#\d+;)"),
]
_COMPILED = [(name, w, re.compile(pat, re.IGNORECASE))
             for name, w, pat in _INJECTION_PATTERNS]


def guard_chatbot_input(text: str, *, session_risk: int = 0) -> dict:
    """Score a banking-chatbot message for prompt-injection attempts.

    Returns a safe action; the raw text is never echoed back in full —
    only a hash and matched categories (transcripts may contain PII)."""
    text = text or ""
    hits = [{"category": name, "weight": w}
            for name, w, rx in _COMPILED if rx.search(text)]
    score = min(100, sum(h["weight"] for h in hits)
                + min(20, max(0, session_risk) // 2))
    if score >= 60:
        action, allowed = "BLOCK_AND_ROUTE_TO_HUMAN", False
    elif score >= 30:
        action, allowed = "STEP_UP_VERIFY_IDENTITY", False
    elif score >= 15:
        action, allowed = "ALLOW_WITH_MONITORING", True
    else:
        action, allowed = "ALLOW", True
    return {"risk_score": score, "categories": hits, "action": action,
            "chatbot_action_allowed": allowed,
            "input_hash": hashlib.sha256(text.encode()).hexdigest()[:16],
            "input_length": len(text),
            "safe_response": ("Main is request ko process nahi kar sakta. "
                              "Kripya bank ki official app ya branch se "
                              "sampark karein."
                              if not allowed else None),
            "note": "pattern-based guard simulation; raw input not stored"}


# ------------------------------------------- federated learning simulation
RAW_DATA_FIELDS = {"account_id", "from_account", "to_account", "ip",
                   "device_id", "customer", "name", "phone", "email",
                   "transaction_id", "amount"}
MAX_UPDATE_MAGNITUDE = 5.0  # clipping bound against poisoning
MIN_COHORT = 3               # aggregate only with >=3 tenants


class FederatedSimulation:
    """Privacy-preserving aggregate learning across tenant banks.

    Tenants submit only clipped aggregate signal-weight deltas + counts.
    Raw identifiers are rejected, updates are magnitude-clipped
    (poisoning defence), Laplace noise is added (differential-privacy
    simulation), and aggregation needs a minimum cohort."""

    def __init__(self) -> None:
        self._updates: dict[str, dict] = {}
        self._round = 0
        self._global: dict[str, float] = {}
        self.history: list[dict] = []

    def submit(self, *, tenant_id: str, weight_deltas: dict,
               sample_count: int, epsilon: float = 1.0) -> dict:
        bad = RAW_DATA_FIELDS & set(weight_deltas)
        if bad:
            raise ValueError(f"raw data fields not allowed in federated "
                             f"update: {sorted(bad)}")
        if sample_count <= 0:
            raise ValueError("sample_count must be positive")
        clipped = {}
        clipped_rules = []
        for rule, delta in weight_deltas.items():
            value = float(delta)
            bounded = max(-MAX_UPDATE_MAGNITUDE,
                          min(MAX_UPDATE_MAGNITUDE, value))
            if bounded != value:
                clipped_rules.append(rule)
            clipped[str(rule)] = bounded
        self._updates[tenant_id] = {
            "tenant_id": tenant_id, "weight_deltas": clipped,
            "sample_count": int(sample_count), "epsilon": float(epsilon),
            "submitted_at": _now(), "clipped_rules": clipped_rules}
        return {"accepted": True, "tenant_id": tenant_id,
                "rules_submitted": len(clipped),
                "clipped_rules": clipped_rules,
                "cohort_size": len(self._updates),
                "privacy": "aggregate deltas only; no raw data accepted"}

    def aggregate(self, *, noise_seed: int = 42) -> dict:
        if len(self._updates) < MIN_COHORT:
            return {"aggregated": False,
                    "reason": f"minimum cohort {MIN_COHORT} tenants required "
                              f"(have {len(self._updates)}) — small cohorts "
                              "can leak individual tenant behaviour",
                    "cohort_size": len(self._updates)}
        rng = random.Random(noise_seed + self._round)
        total_samples = sum(u["sample_count"] for u in self._updates.values())
        rules = sorted({r for u in self._updates.values()
                        for r in u["weight_deltas"]})
        global_deltas = {}
        for rule in rules:
            weighted = sum(u["weight_deltas"].get(rule, 0.0)
                           * u["sample_count"]
                           for u in self._updates.values()) / total_samples
            # Laplace noise simulation: scale = sensitivity / epsilon,
            # sensitivity bounded by clipping / cohort size.
            eps = max(0.1, min(u["epsilon"] for u in self._updates.values()))
            scale = (MAX_UPDATE_MAGNITUDE / len(self._updates)) / eps
            u_rand = rng.random() - 0.5
            noise = (-scale * math.copysign(1, u_rand)
                     * math.log(1 - 2 * abs(u_rand))) if u_rand else 0.0
            global_deltas[rule] = round(weighted + noise, 4)
        self._round += 1
        self._global = global_deltas
        record = {"round": self._round, "cohort_size": len(self._updates),
                  "total_samples": total_samples,
                  "global_weight_deltas": global_deltas,
                  "noise": "Laplace (differential-privacy simulation)",
                  "raw_data_shared": False, "ts": _now()}
        self.history.append(record)
        self._updates = {}
        return {"aggregated": True, **record}

    def status(self) -> dict:
        return {"round": self._round,
                "pending_tenants": sorted(self._updates),
                "cohort_size": len(self._updates),
                "min_cohort": MIN_COHORT,
                "max_update_magnitude": MAX_UPDATE_MAGNITUDE,
                "global_weight_deltas": self._global,
                "history": self.history[-5:],
                "privacy": "aggregate clipped deltas + Laplace noise; "
                           "raw customer data never leaves a tenant "
                           "(simulation)"}

    def simulate(self, tenants: int = 4) -> dict:
        """Deterministic synthetic round across demo tenant banks."""
        rng = random.Random(20261229)
        rules = ["credential_stuffing_bot", "sim_swap_recent",
                 "mule_fan_in", "adaptive_fraud_pattern",
                 "voice_clone_suspected"]
        for i in range(max(MIN_COHORT, tenants)):
            self.submit(
                tenant_id=f"demo-bank-{i + 1}",
                weight_deltas={r: round(rng.uniform(-1.5, 2.5), 2)
                               for r in rules},
                sample_count=rng.randint(400, 4000), epsilon=1.0)
        result = self.aggregate(noise_seed=7)
        return {"simulation": "synthetic federated round",
                "tenants": max(MIN_COHORT, tenants), **result}


# ------------------------------------------------------- response playbooks
PLAYBOOKS = {
    "credential_stuffing": {
        "title": "Credential-stuffing response",
        "trigger_signals": ["credential_stuffing_bot", "failed_login_burst",
                            "bot_api_rate"],
        "actions": ["rate_limit_source_fingerprint", "force_step_up_logins",
                    "notify_affected_customers_preview", "open_p1_case"]},
    "account_takeover": {
        "title": "SIM-swap / account-takeover response",
        "trigger_signals": ["sim_swap_suspected", "sim_swap_recent",
                            "sim_and_device_change"],
        "actions": ["freeze_session", "hold_outbound_transfers",
                    "call_back_registered_number", "rebind_device_after_kyc"]},
    "deepfake_approval": {
        "title": "Deepfake voice/video approval response",
        "trigger_signals": ["deepfake_approval_suspected",
                            "voice_clone_suspected", "voice_liveness_failed",
                            "lip_sync_mismatch"],
        "actions": ["auto_hold_transfer", "human_call_back_known_number",
                    "dual_officer_approval", "preserve_call_recording_hash"]},
    "mule_network": {
        "title": "Mule-network containment",
        "trigger_signals": ["mule_fan_in", "mule_rapid_pass_through",
                            "graph_risk_propagation"],
        "actions": ["hold_collector_outbound", "open_mule_case",
                    "graph_review_neighbours", "beneficiary_cooling_all_new"]},
    "chatbot_manipulation": {
        "title": "Chatbot prompt-injection response",
        "trigger_signals": ["prompt_injection_attempt",
                            "prompt_injection_guard_block"],
        "actions": ["block_chatbot_action", "route_to_human_support",
                    "log_transcript_hash", "session_step_up"]},
    "insider_collusion": {
        "title": "Maker-checker collusion response",
        "trigger_signals": ["maker_checker_same_device",
                            "maker_checker_same_ip"],
        "actions": ["auto_hold_payment", "separate_maker_checker_devices",
                    "internal_review_case", "audit_recent_approvals"]},
}


class PlaybookEngine:
    """Automated response playbooks — recommendation is automatic,
    execution is not: an analyst must approve every run, and actions
    are simulated (no real account is frozen by this prototype)."""

    def __init__(self) -> None:
        self._runs: dict[str, dict] = {}

    def recommend(self, signals: list[dict], decision: str = "HOLD") -> list[dict]:
        rules = {s.get("rule", "") for s in signals or []}
        out = []
        for name, book in PLAYBOOKS.items():
            matched = sorted(rules & set(book["trigger_signals"]))
            if matched:
                out.append({"playbook": name, "title": book["title"],
                            "matched_signals": matched,
                            "actions": book["actions"],
                            "requires_analyst_approval": True})
        return out

    def create_run(self, *, playbook: str, tenant_id: str,
                   account_id: str | None = None,
                   signals: list[dict] | None = None,
                   requested_by: str = "system") -> dict:
        if playbook not in PLAYBOOKS:
            raise ValueError(f"unknown playbook; choose from {sorted(PLAYBOOKS)}")
        run_id = uuid.uuid4().hex[:12]
        run = {"run_id": run_id, "playbook": playbook,
               "title": PLAYBOOKS[playbook]["title"],
               "tenant_id": tenant_id, "account_id": account_id,
               "status": "PENDING_APPROVAL",
               "actions": [{"action": a, "status": "PENDING"}
                           for a in PLAYBOOKS[playbook]["actions"]],
               "matched_signals": [s.get("rule") for s in (signals or [])],
               "requested_by": requested_by, "created_at": _now(),
               "approved_by": None,
               "simulation": "actions simulated; no real account touched"}
        self._runs[run_id] = run
        return run

    def decide(self, run_id: str, *, approve: bool,
               actor: str = "analyst") -> dict | None:
        run = self._runs.get(run_id)
        if run is None:
            return None
        if run["status"] != "PENDING_APPROVAL":
            raise ValueError(f"run already {run['status']}")
        if approve:
            run["status"] = "EXECUTED_SIMULATED"
            run["approved_by"] = actor
            for action in run["actions"]:
                action["status"] = "DONE_SIMULATED"
        else:
            run["status"] = "REJECTED"
            run["approved_by"] = actor
            for action in run["actions"]:
                action["status"] = "SKIPPED"
        run["decided_at"] = _now()
        return run

    def runs(self, tenant_id: str | None = None) -> list[dict]:
        return [r for r in self._runs.values()
                if tenant_id is None or r["tenant_id"] == tenant_id]

    def summary(self) -> dict:
        by_status: dict[str, int] = defaultdict(int)
        for r in self._runs.values():
            by_status[r["status"]] += 1
        return {"playbooks_available": sorted(PLAYBOOKS),
                "runs": len(self._runs), "by_status": dict(by_status),
                "approval_required": True}
