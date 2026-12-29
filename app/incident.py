"""Incident report export — JSON + Markdown draft (v0.3).

A draft for analyst/regulator-style reporting, generated from synthetic
prototype data. It is NOT a legal/compliance filing and makes no
compliance claims; a human must review before any real use.
"""
from __future__ import annotations
from datetime import datetime, timezone

def build_incident_report(store, engine, version: str = "0.9.0") -> dict:
    stats = store.stats()
    alerts = store.alerts()[:50]
    decisions = store.recent_decisions(50)
    report = {
        "report": "bankshield-ai incident report (draft)",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "version": version,
        "data": "synthetic only — prototype, no real bank data",
        "disclaimer": "Draft only. Not a legal or compliance filing. Human review required.",
        "summary": stats,
        "top_signals": store.series()["top_signals"],
        "alerts": alerts,
        "recent_decisions": decisions,
        "mule_suspects": engine.graph.suspects(),
        "audit": store.audit(50),
        "webhook_deliveries": store.webhook_deliveries(20),
        "webhook_dead_letters": (store.webhook_dead_letters(20)
                                 if hasattr(store, "webhook_dead_letters") else []),
        "audit_chain": (store.verify_audit_chain()
                        if hasattr(store, "verify_audit_chain") else {}),
        "recommended_actions": [
            "Freeze beneficiary accounts linked to P1 alerts pending review",
            "Force password reset + session revocation for compromised accounts",
            "Call-back verification for held corporate transactions",
            "Preserve logs/evidence; report via official channels (1930 / cybercrime.gov.in for customers)",
        ],
    }
    sections = ["summary", "top_signals", "alerts", "recent_decisions",
                "mule_suspects", "audit", "webhook_deliveries",
                "webhook_dead_letters", "audit_chain",
                "recommended_actions"]
    present = [k for k in sections if report.get(k) not in (None,)]
    report["completeness"] = {
        "sections_expected": sections,
        "sections_present": present,
        "sections_missing": [k for k in sections if k not in present],
        "completeness_percent": round(100 * len(present) / len(sections)),
        "counts": {"alerts": len(report["alerts"]),
                   "decisions": len(report["recent_decisions"]),
                   "mule_suspects": len(report["mule_suspects"]),
                   "audit_entries": len(report["audit"]),
                   "webhook_deliveries": len(report["webhook_deliveries"]),
                   "webhook_dead_letters": len(report["webhook_dead_letters"])},
    }
    return report

def incident_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# bankshield-ai — Incident Report (Draft)", "",
        f"- Generated: {report['generated_at']}",
        f"- Version: {report['version']}",
        f"- Data: {report['data']}",
        f"- Disclaimer: {report['disclaimer']}", "",
        "## Summary", "",
        f"- Scored: {s.get('total',0)} · Allowed: {s.get('allowed',0)} · "
        f"Step-up: {s.get('step_up',0)} · Held: {s.get('held',0)} · Blocked: {s.get('blocked',0)}",
        f"- Open alerts: {s.get('open_alerts',0)} (P1: {s.get('p1_alerts',0)})",
        f"- Protected amount (synthetic): Rs.{float(s.get('protected',0)):,.0f}", "",
        "## Top signals", "",
    ]
    lines += [f"- `{t['rule']}` × {t['count']}" for t in report["top_signals"]] or ["- none"]
    lines += ["", "## Alerts", ""]
    lines += [f"- #{a['id']} {a['severity']}/{a.get('priority','P2')} {a['status']} "
              f"account={a['account_id']} txn={a['transaction_id']}"
              for a in report["alerts"]] or ["- none"]
    lines += ["", "## Mule suspects", ""]
    lines += [f"- {m['account']} risk={m['risk_score']} reasons={'; '.join(m.get('reasons',[]))}"
              for m in report["mule_suspects"]] or ["- none"]
    comp = report.get("completeness", {})
    lines += ["", "## Export completeness", "",
              f"- {comp.get('completeness_percent', 0)}% "
              f"({len(comp.get('sections_present', []))}/"
              f"{len(comp.get('sections_expected', []))} sections)",
              f"- Webhook dead letters: "
              f"{len(report.get('webhook_dead_letters', []))}",
              f"- Audit chain valid: "
              f"{report.get('audit_chain', {}).get('valid')}"]
    lines += ["", "## Recommended actions", ""]
    lines += [f"- {a}" for a in report["recommended_actions"]]
    lines += ["", "_Synthetic prototype data only. No real bank system was touched._", ""]
    return "\n".join(lines)
