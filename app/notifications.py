"""Customer notification templates (v0.4) — preview only, never sent.

Templates for hold/block/step-up decisions in English + Hinglish.
Safety rule baked into every template: bank kabhi OTP/PIN nahi maangta,
and the 1930 helpline is included. No real SMS/email is sent anywhere.
"""
from __future__ import annotations

TEMPLATES = {
    "STEP_UP": {
        "en": ("BankShield alert: Extra verification is needed for your "
               "transaction of Rs.{amount} (ref {reference}). Please verify "
               "only inside your official bank app. The bank will never ask "
               "for your OTP or PIN on call/message. Fraud? Call 1930."),
        "hinglish": ("BankShield alert: Aapke Rs.{amount} transaction "
                     "(ref {reference}) ke liye extra verification chahiye. "
                     "Sirf official bank app me verify karein. Bank kabhi "
                     "call/message par OTP ya PIN nahi maangta. Fraud ho to 1930 par call karein."),
    },
    "HOLD": {
        "en": ("BankShield alert: Your transaction of Rs.{amount} "
               "(ref {reference}) is on hold for a safety review. No money "
               "has left your account yet. The bank will never ask for your "
               "OTP or PIN. If you did not start this, call your bank and 1930."),
        "hinglish": ("BankShield alert: Aapka Rs.{amount} transaction "
                     "(ref {reference}) safety review ke liye hold par hai. "
                     "Abhi paisa account se nahi gaya. Bank kabhi OTP/PIN "
                     "nahi maangta. Agar ye aapne nahi kiya, bank aur 1930 par call karein."),
    },
    "BLOCK": {
        "en": ("BankShield alert: A suspicious transaction of Rs.{amount} "
               "(ref {reference}) was blocked to protect your account. "
               "If this was not you, call your bank immediately and report "
               "on 1930 / cybercrime.gov.in. Never share OTP or PIN."),
        "hinglish": ("BankShield alert: Rs.{amount} ka suspicious transaction "
                     "(ref {reference}) aapke account ki suraksha ke liye "
                     "block kar diya gaya. Agar ye aap nahi the, turant bank "
                     "ko call karein aur 1930 / cybercrime.gov.in par report "
                     "karein. OTP/PIN kabhi share na karein."),
    },
}


def render_notification(decision: str, amount: float, reference: str,
                        language: str = "hinglish") -> dict | None:
    template = TEMPLATES.get(decision)
    if template is None:
        return None
    lang = language if language in template else "en"
    return {"decision": decision, "language": lang, "sent": False,
            "channel": "preview-only (no real sending in prototype)",
            "message": template[lang].format(
                amount=f"{amount:,.0f}", reference=reference)}
