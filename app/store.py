"""SQLite persistence for decisions, alerts and audit (stdlib only)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS decisions(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                transaction_id TEXT, account_id TEXT, amount REAL,
                score INTEGER, decision TEXT, signals_json TEXT, ts TEXT);
            CREATE TABLE IF NOT EXISTS alerts(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT, severity TEXT, account_id TEXT, transaction_id TEXT,
                status TEXT DEFAULT 'OPEN', analyst_action TEXT, ts TEXT);
            CREATE TABLE IF NOT EXISTS audit_log(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT, action TEXT, entity TEXT, detail TEXT, ts TEXT);
            CREATE TABLE IF NOT EXISTS alert_notes(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER, actor TEXT, note TEXT, ts TEXT);
            CREATE TABLE IF NOT EXISTS cases(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT, status TEXT DEFAULT 'OPEN', priority TEXT DEFAULT 'P2',
                assignee TEXT, account_id TEXT, summary TEXT,
                created_ts TEXT, updated_ts TEXT);
            CREATE TABLE IF NOT EXISTS case_alerts(
                case_id INTEGER, alert_id INTEGER,
                PRIMARY KEY(case_id, alert_id));
            CREATE TABLE IF NOT EXISTS threat_intel_entries(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network TEXT UNIQUE, source TEXT, ts TEXT);
            CREATE TABLE IF NOT EXISTS signal_weights(
                rule TEXT PRIMARY KEY, adjustment INTEGER DEFAULT 0,
                confirmations INTEGER DEFAULT 0, releases INTEGER DEFAULT 0,
                updated_ts TEXT);
            CREATE TABLE IF NOT EXISTS feedback_log(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER, action TEXT, rule TEXT,
                old_adjustment INTEGER, new_adjustment INTEGER,
                actor TEXT, ts TEXT);
            CREATE TABLE IF NOT EXISTS waf_events(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT, rule TEXT, where_seen TEXT, path TEXT,
                method TEXT, client_ip TEXT, mode TEXT, action TEXT, ts TEXT);
            CREATE TABLE IF NOT EXISTS encrypted_vault(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT, label TEXT, ciphertext TEXT,
                masked TEXT, created_ts TEXT);
            CREATE TABLE IF NOT EXISTS mfa_challenges(
                id TEXT PRIMARY KEY,
                tenant_id TEXT, account_id TEXT, device_id TEXT,
                otp_salt TEXT, otp_hash TEXT, attempts INTEGER DEFAULT 0,
                status TEXT DEFAULT 'PENDING', expires_ts TEXT, created_ts TEXT);
            CREATE TABLE IF NOT EXISTS device_bindings(
                tenant_id TEXT, account_id TEXT, device_id TEXT,
                bound_ts TEXT, status TEXT DEFAULT 'BOUND',
                PRIMARY KEY(tenant_id, account_id, device_id));
            CREATE TABLE IF NOT EXISTS revoked_sessions(
                jti TEXT PRIMARY KEY, revoked_ts TEXT);
            CREATE TABLE IF NOT EXISTS webhook_deliveries(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT, delivered INTEGER, status INTEGER,
                signed INTEGER, error TEXT, ts TEXT);
            CREATE TABLE IF NOT EXISTS webhook_dead_letters(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT, attempts INTEGER, status INTEGER,
                error TEXT, ts TEXT);
            """
        )
        # v0.2 alert-workflow columns (migration-safe for existing DBs)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(alerts)")}
        for col, ddl in [("assignee", "TEXT"), ("priority", "TEXT DEFAULT 'P2'"),
                         ("sla_due", "TEXT"), ("updated_ts", "TEXT"),
                         ("escalations", "INTEGER DEFAULT 0")]:
            if col not in cols:
                self.db.execute(f"ALTER TABLE alerts ADD COLUMN {col} {ddl}")
        # v0.5 multi-tenant isolation columns (migration-safe)
        for table in ("decisions", "alerts", "cases"):
            cols = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            if "tenant_id" not in cols:
                self.db.execute(
                    f"ALTER TABLE {table} ADD COLUMN tenant_id TEXT DEFAULT 'default-bank'")
        # v0.6 audit hash chain + encrypted decision reference
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(audit_log)")}
        for col in ("prev_hash", "entry_hash"):
            if col not in cols:
                self.db.execute(f"ALTER TABLE audit_log ADD COLUMN {col} TEXT")
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(decisions)")}
        if "encrypted_reference" not in cols:
            self.db.execute(
                "ALTER TABLE decisions ADD COLUMN encrypted_reference TEXT")
        self.db.commit()

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    GENESIS_HASH = "0" * 64

    def _audit(self, actor: str, action: str, entity: str,
               detail: str = "") -> None:
        """Append a hash-chained audit entry. Caller holds the lock
        (or accepts single-writer demo semantics). Tampering with any
        earlier row breaks every later hash — see verify_audit_chain."""
        row = self.db.execute(
            "SELECT entry_hash FROM audit_log WHERE entry_hash IS NOT NULL "
            "ORDER BY id DESC LIMIT 1").fetchone()
        prev = row[0] if row else self.GENESIS_HASH
        ts = self._now()
        canonical = "|".join([prev, actor, action, entity, detail, ts])
        entry = hashlib.sha256(canonical.encode()).hexdigest()
        self.db.execute(
            "INSERT INTO audit_log(actor,action,entity,detail,ts,prev_hash,"
            "entry_hash) VALUES(?,?,?,?,?,?,?)",
            (actor, action, entity, detail, ts, prev, entry))

    def audit_entry(self, actor: str, action: str, entity: str,
                    detail: str = "") -> None:
        with self._lock:
            self._audit(actor, action, entity, detail)
            self.db.commit()

    def verify_audit_chain(self) -> dict:
        rows = [dict(r) for r in self.db.execute(
            "SELECT * FROM audit_log ORDER BY id")]
        legacy = sum(1 for r in rows if not r.get("entry_hash"))
        prev = self.GENESIS_HASH
        checked = 0
        for r in rows:
            if not r.get("entry_hash"):
                continue  # pre-v0.6 row, honestly counted as legacy
            canonical = "|".join([r["prev_hash"] or "", r["actor"] or "",
                                  r["action"] or "", r["entity"] or "",
                                  r["detail"] or "", r["ts"] or ""])
            expected = hashlib.sha256(canonical.encode()).hexdigest()
            if r["prev_hash"] != prev or expected != r["entry_hash"]:
                return {"verified": False, "entries": len(rows),
                        "checked": checked, "legacy_unhashed": legacy,
                        "broken_at_id": r["id"],
                        "note": "hash mismatch — audit row was modified "
                                "or deleted after writing"}
            prev = r["entry_hash"]
            checked += 1
        return {"verified": True, "entries": len(rows), "checked": checked,
                "legacy_unhashed": legacy, "head_hash": prev}

    def save_decision(self, txn_id: str, account_id: str, amount: float,
                      score: int, decision: str, signals: list,
                      tenant_id: str = "default-bank",
                      encrypted_reference: str | None = None) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO decisions(transaction_id,account_id,amount,score,decision,signals_json,ts,tenant_id,encrypted_reference)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (txn_id, account_id, amount, score, decision, json.dumps(signals), self._now(), tenant_id, encrypted_reference))
            if decision in ("HOLD", "BLOCK"):
                severity = "CRITICAL" if decision == "BLOCK" else "HIGH"
                sla = (datetime.now(timezone.utc)
                       + timedelta(minutes=15 if severity == "CRITICAL" else 60)).isoformat()
                self.db.execute(
                    "INSERT INTO alerts(type,severity,account_id,transaction_id,ts,priority,sla_due,updated_ts,tenant_id)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    ("TRANSACTION_RISK", severity, account_id, txn_id, self._now(),
                     "P1" if severity == "CRITICAL" else "P2", sla, self._now(), tenant_id))
            self.db.commit()

    def alerts(self, status: str | None = None,
               tenant_id: str | None = None) -> list[dict]:
        q = "SELECT * FROM alerts WHERE 1=1"
        args_list: list = []
        if status:
            q += " AND status=?"; args_list.append(status)
        if tenant_id:
            q += " AND tenant_id=?"; args_list.append(tenant_id)
        args = tuple(args_list)
        q += " ORDER BY id DESC LIMIT 100"
        return [dict(r) for r in self.db.execute(q, args)]

    TERMINAL = {"RELEASED", "CONFIRMED_FRAUD", "FROZEN"}

    def alert_detail(self, alert_id: int,
                     tenant_id: str | None = None) -> dict | None:
        if tenant_id:
            row = self.db.execute(
                "SELECT * FROM alerts WHERE id=? AND tenant_id=?",
                (alert_id, tenant_id)).fetchone()
        else:
            row = self.db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            return None
        alert = dict(row)
        alert["notes"] = [dict(r) for r in self.db.execute(
            "SELECT actor,note,ts FROM alert_notes WHERE alert_id=? ORDER BY id",
            (alert_id,))]
        alert["sla_breached"] = bool(
            alert.get("sla_due") and alert["status"] == "OPEN"
            and alert["sla_due"] < self._now())
        return alert

    def alert_action(self, alert_id: int, action: str, actor: str = "analyst",
                     assignee: str | None = None, note: str | None = None,
                     tenant_id: str | None = None) -> dict | None:
        """Workflow: release/confirm_fraud/freeze (terminal), assign,
        escalate (priority up + SLA halved), note. Terminal alerts only
        accept notes — no silent re-opening."""
        with self._lock:
            if tenant_id:
                row = self.db.execute(
                    "SELECT * FROM alerts WHERE id=? AND tenant_id=?",
                    (alert_id, tenant_id)).fetchone()
            else:
                row = self.db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if row is None:
                return None
            status = row["status"]
            if status in self.TERMINAL and action != "note":
                raise ValueError(f"alert already {status}; only notes allowed")
            if action in ("release", "confirm_fraud", "freeze"):
                status = {"release": "RELEASED", "confirm_fraud": "CONFIRMED_FRAUD",
                          "freeze": "FROZEN"}[action]
                self.db.execute(
                    "UPDATE alerts SET status=?, analyst_action=?, updated_ts=? WHERE id=?",
                    (status, action, self._now(), alert_id))
            elif action == "assign":
                self.db.execute(
                    "UPDATE alerts SET assignee=?, analyst_action=?, updated_ts=? WHERE id=?",
                    (assignee or actor, action, self._now(), alert_id))
            elif action == "escalate":
                sla = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
                self.db.execute(
                    "UPDATE alerts SET priority='P1', sla_due=?, escalations=escalations+1,"
                    " analyst_action=?, updated_ts=? WHERE id=?",
                    (sla, action, self._now(), alert_id))
            elif action == "note":
                if not note:
                    raise ValueError("note text required")
                self.db.execute(
                    "INSERT INTO alert_notes(alert_id,actor,note,ts) VALUES(?,?,?,?)",
                    (alert_id, actor, note, self._now()))
            else:
                raise ValueError(f"unknown action {action}")
            self._audit(actor, action, f"alert:{alert_id}", status)
            self.db.commit()
            return self.alert_detail(alert_id, tenant_id)

    def audit(self, limit: int = 50) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]

    def stats(self, tenant_id: str | None = None) -> dict:
        where = "WHERE tenant_id=?" if tenant_id else ""
        args = (tenant_id,) if tenant_id else ()
        row = self.db.execute(
            f"""SELECT COUNT(*) total,
                      SUM(decision='ALLOW') allowed,
                      SUM(decision='STEP_UP') step_up,
                      SUM(decision='HOLD') held,
                      SUM(decision='BLOCK') blocked,
                      COALESCE(SUM(CASE WHEN decision IN ('HOLD','BLOCK') THEN amount END),0) protected
               FROM decisions {where}""", args).fetchone()
        out = {k: (row[k] or 0) for k in row.keys()}
        awhere = " AND tenant_id=?" if tenant_id else ""
        out["open_alerts"] = self.db.execute(
            f"SELECT COUNT(*) FROM alerts WHERE status='OPEN'{awhere}", args).fetchone()[0]
        out["p1_alerts"] = self.db.execute(
            f"SELECT COUNT(*) FROM alerts WHERE status='OPEN' AND priority='P1'{awhere}", args).fetchone()[0]
        out["tenant_id"] = tenant_id or "all"
        return out

    def series(self, tenant_id: str | None = None) -> dict:
        """Chart data: score histogram, decision mix, top signals."""
        where = "WHERE tenant_id=?" if tenant_id else ""
        args = (tenant_id,) if tenant_id else ()
        hist = [0] * 10
        for (score,) in self.db.execute(f"SELECT score FROM decisions {where}", args):
            hist[min(9, (score or 0) // 10)] += 1
        signal_counts: dict[str, int] = {}
        for (raw,) in self.db.execute(f"SELECT signals_json FROM decisions {where}", args):
            for sig in json.loads(raw or "[]"):
                signal_counts[sig["rule"]] = signal_counts.get(sig["rule"], 0) + 1
        top = sorted(signal_counts.items(), key=lambda kv: -kv[1])[:8]
        return {"score_histogram": hist,
                "top_signals": [{"rule": r, "count": c} for r, c in top]}

    def recent_decisions(self, limit: int = 20,
                         tenant_id: str | None = None) -> list[dict]:
        if tenant_id:
            rows = self.db.execute(
                "SELECT * FROM decisions WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
                (tenant_id, limit))
        else:
            rows = self.db.execute(
                "SELECT * FROM decisions ORDER BY id DESC LIMIT ?", (limit,))
        out = []
        for r in rows:
            d = dict(r)
            d["signals"] = json.loads(d.pop("signals_json") or "[]")
            d["reference_encrypted"] = bool(d.pop("encrypted_reference", None))
            out.append(d)
        return out


    # --- v0.3 webhook delivery log ---
    def record_webhook(self, event_type: str, result: dict) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO webhook_deliveries(event_type,delivered,status,signed,error,ts)"
                " VALUES(?,?,?,?,?,?)",
                (event_type, 1 if result.get("delivered") else 0,
                 result.get("status"), 1 if result.get("signed") else 0,
                 result.get("error") or result.get("reason"), self._now()))
            self.db.commit()

    def webhook_deliveries(self, limit: int = 20) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM webhook_deliveries ORDER BY id DESC LIMIT ?", (limit,))]

    def record_dead_letter(self, event_type: str, result: dict) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO webhook_dead_letters(event_type,attempts,status,error,ts)"
                " VALUES(?,?,?,?,?)",
                (event_type, result.get("attempts"), result.get("status"),
                 result.get("error") or result.get("reason"), self._now()))
            self._audit("system", "webhook_dead_letter", event_type,
                        f"attempts={result.get('attempts')}")
            self.db.commit()

    def webhook_dead_letters(self, limit: int = 20) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM webhook_dead_letters ORDER BY id DESC LIMIT ?",
            (limit,))]


    # --- v0.4 Phase 2 Upgrade: cases, threat intel, feedback weights ---
    def create_case(self, title: str, account_id: str | None = None,
                    priority: str = "P2", assignee: str | None = None,
                    summary: str | None = None,
                    alert_ids: list[int] | None = None,
                    actor: str = "analyst",
                    tenant_id: str = "default-bank") -> dict:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO cases(title,priority,assignee,account_id,summary,created_ts,updated_ts,tenant_id)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (title, priority, assignee, account_id, summary,
                 self._now(), self._now(), tenant_id))
            case_id = cur.lastrowid
            linked = self._link_alerts(case_id, alert_ids or [])
            self._audit(actor, "case_create", f"case:{case_id}", title)
            self.db.commit()
            case = self.case_detail(case_id, tenant_id)
            case["linked_alerts"] = linked
            return case

    def _link_alerts(self, case_id: int, alert_ids: list[int]) -> int:
        linked = 0
        for alert_id in alert_ids:
            if self.db.execute("SELECT 1 FROM alerts WHERE id=?",
                               (alert_id,)).fetchone():
                cur = self.db.execute(
                    "INSERT OR IGNORE INTO case_alerts(case_id,alert_id) VALUES(?,?)",
                    (case_id, alert_id))
                linked += cur.rowcount
        return linked

    def link_alert_to_case(self, case_id: int, alert_id: int,
                           actor: str = "analyst") -> dict | None:
        with self._lock:
            if not self.db.execute("SELECT 1 FROM cases WHERE id=?",
                                   (case_id,)).fetchone():
                return None
            if not self.db.execute("SELECT 1 FROM alerts WHERE id=?",
                                   (alert_id,)).fetchone():
                raise ValueError("alert not found")
            self._link_alerts(case_id, [alert_id])
            self.db.execute(
                "UPDATE cases SET updated_ts=? WHERE id=?", (self._now(), case_id))
            self._audit(actor, "case_link_alert", f"case:{case_id}",
                 f"alert:{alert_id}")
            self.db.commit()
            return self.case_detail(case_id)

    def cases(self, status: str | None = None,
              tenant_id: str | None = None) -> list[dict]:
        q = ("SELECT c.*, COUNT(ca.alert_id) AS alert_count FROM cases c "
             "LEFT JOIN case_alerts ca ON ca.case_id=c.id WHERE 1=1")
        args_list: list = []
        if status:
            q += " AND c.status=?"; args_list.append(status)
        if tenant_id:
            q += " AND c.tenant_id=?"; args_list.append(tenant_id)
        args = tuple(args_list)
        q += " GROUP BY c.id ORDER BY c.id DESC LIMIT 100"
        return [dict(r) for r in self.db.execute(q, args)]

    def case_detail(self, case_id: int,
                    tenant_id: str | None = None) -> dict | None:
        if tenant_id:
            row = self.db.execute(
                "SELECT * FROM cases WHERE id=? AND tenant_id=?",
                (case_id, tenant_id)).fetchone()
        else:
            row = self.db.execute("SELECT * FROM cases WHERE id=?",
                                  (case_id,)).fetchone()
        if row is None:
            return None
        case = dict(row)
        case["alerts"] = [dict(r) for r in self.db.execute(
            "SELECT a.* FROM alerts a JOIN case_alerts ca ON ca.alert_id=a.id "
            "WHERE ca.case_id=? ORDER BY a.id", (case_id,))]
        case["alert_count"] = len(case["alerts"])
        return case

    def case_action(self, case_id: int, action: str, actor: str = "analyst",
                    assignee: str | None = None,
                    summary: str | None = None) -> dict | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM cases WHERE id=?",
                                  (case_id,)).fetchone()
            if row is None:
                return None
            if action == "close":
                self.db.execute(
                    "UPDATE cases SET status='CLOSED', updated_ts=? WHERE id=?",
                    (self._now(), case_id))
            elif action == "reopen":
                self.db.execute(
                    "UPDATE cases SET status='OPEN', updated_ts=? WHERE id=?",
                    (self._now(), case_id))
            elif action == "assign":
                self.db.execute(
                    "UPDATE cases SET assignee=?, updated_ts=? WHERE id=?",
                    (assignee or actor, self._now(), case_id))
            elif action == "escalate":
                self.db.execute(
                    "UPDATE cases SET priority='P1', updated_ts=? WHERE id=?",
                    (self._now(), case_id))
            elif action == "note":
                if not summary:
                    raise ValueError("summary/note text required")
                self.db.execute(
                    "UPDATE cases SET summary=?, updated_ts=? WHERE id=?",
                    (summary, self._now(), case_id))
            else:
                raise ValueError(f"unknown case action {action}")
            self._audit(actor, f"case_{action}", f"case:{case_id}", "")
            self.db.commit()
            return self.case_detail(case_id)

    def import_threat_intel(self, entries: list[dict],
                            actor: str = "analyst") -> int:
        with self._lock:
            added = 0
            for e in entries:
                cur = self.db.execute(
                    "INSERT OR IGNORE INTO threat_intel_entries(network,source,ts)"
                    " VALUES(?,?,?)",
                    (e["network"], e.get("source", "local-file"), self._now()))
                added += cur.rowcount
            self._audit(actor, "threat_intel_import", "threat_intel",
                 f"{added} new entries")
            self.db.commit()
            return added

    def threat_intel_entries(self) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT network,source,ts FROM threat_intel_entries ORDER BY id")]

    # Feedback loop: bounded +-5 adjustment per signal, fully audited.
    MAX_ADJUSTMENT = 5

    def signal_adjustments(self) -> dict[str, int]:
        return {r["rule"]: r["adjustment"] for r in self.db.execute(
            "SELECT rule,adjustment FROM signal_weights")}

    def apply_feedback(self, alert_id: int, action: str,
                       actor: str = "analyst") -> list[dict]:
        """confirm_fraud/freeze => +1 to the alert's signals;
        release => -1. Bounded, audited, never silent."""
        if action not in ("confirm_fraud", "freeze", "release"):
            return []
        delta = -1 if action == "release" else 1
        with self._lock:
            alert = self.db.execute(
                "SELECT transaction_id FROM alerts WHERE id=?",
                (alert_id,)).fetchone()
            if alert is None:
                return []
            decision = self.db.execute(
                "SELECT signals_json FROM decisions WHERE transaction_id=? "
                "ORDER BY id DESC LIMIT 1",
                (alert["transaction_id"],)).fetchone()
            if decision is None:
                return []
            changes = []
            for sig in json.loads(decision["signals_json"] or "[]"):
                rule = sig["rule"]
                row = self.db.execute(
                    "SELECT adjustment FROM signal_weights WHERE rule=?",
                    (rule,)).fetchone()
                old = row["adjustment"] if row else 0
                new = max(-self.MAX_ADJUSTMENT,
                          min(self.MAX_ADJUSTMENT, old + delta))
                self.db.execute(
                    "INSERT INTO signal_weights(rule,adjustment,confirmations,releases,updated_ts)"
                    " VALUES(?,?,?,?,?) ON CONFLICT(rule) DO UPDATE SET"
                    " adjustment=excluded.adjustment,"
                    " confirmations=confirmations+excluded.confirmations,"
                    " releases=releases+excluded.releases,"
                    " updated_ts=excluded.updated_ts",
                    (rule, new, 1 if delta > 0 else 0,
                     1 if delta < 0 else 0, self._now()))
                self.db.execute(
                    "INSERT INTO feedback_log(alert_id,action,rule,old_adjustment,"
                    "new_adjustment,actor,ts) VALUES(?,?,?,?,?,?,?)",
                    (alert_id, action, rule, old, new, actor, self._now()))
                changes.append({"rule": rule, "old": old, "new": new})
            self._audit(actor, "feedback_apply", f"alert:{alert_id}",
                        f"{action}: {len(changes)} signals adjusted")
            self.db.commit()
            return changes

    def feedback_weights(self) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT rule,adjustment,confirmations,releases,updated_ts "
            "FROM signal_weights ORDER BY rule")]

    def reset_feedback(self, actor: str = "admin") -> int:
        with self._lock:
            cur = self.db.execute("DELETE FROM signal_weights")
            self._audit(actor, "feedback_reset", "signal_weights",
                 f"{cur.rowcount} rules reset")
            self.db.commit()
            return cur.rowcount


    def tenants(self) -> list[dict]:
        rows = self.db.execute(
            "SELECT tenant_id, COUNT(*) decisions FROM decisions "
            "GROUP BY tenant_id ORDER BY tenant_id")
        return [dict(r) for r in rows]

    # --- v0.6 enterprise layers: WAF events, vault, MFA, sessions, backup ---
    def record_waf_event(self, event: dict) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO waf_events(category,rule,where_seen,path,method,"
                "client_ip,mode,action,ts) VALUES(?,?,?,?,?,?,?,?,?)",
                (event.get("category"), event.get("rule"), event.get("where"),
                 event.get("path"), event.get("method"),
                 event.get("client_ip"), event.get("mode"),
                 event.get("action"), self._now()))
            self._audit("waf", f"waf_{event.get('action')}",
                        f"{event.get('method')} {event.get('path')}",
                        f"{event.get('category')}/{event.get('rule')} "
                        f"at {event.get('where')} from {event.get('client_ip')}")
            self.db.commit()

    def waf_events(self, limit: int = 50) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM waf_events ORDER BY id DESC LIMIT ?", (limit,))]

    def waf_summary(self) -> dict:
        rows = self.db.execute(
            "SELECT category, action, COUNT(*) n FROM waf_events "
            "GROUP BY category, action").fetchall()
        return {"total": sum(r["n"] for r in rows),
                "blocked": sum(r["n"] for r in rows if r["action"] == "blocked"),
                "by_category": {r["category"]: r["n"] for r in rows}}

    def vault_store(self, tenant_id: str, label: str, ciphertext: str,
                    masked: str, actor: str = "analyst") -> dict:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO encrypted_vault(tenant_id,label,ciphertext,"
                "masked,created_ts) VALUES(?,?,?,?,?)",
                (tenant_id, label, ciphertext, masked, self._now()))
            self._audit(actor, "vault_store", f"vault:{cur.lastrowid}",
                        f"label={label} tenant={tenant_id} (value encrypted)")
            self.db.commit()
            return {"id": cur.lastrowid, "tenant_id": tenant_id,
                    "label": label, "masked": masked}

    def vault_list(self, tenant_id: str | None = None) -> list[dict]:
        q = ("SELECT id,tenant_id,label,masked,created_ts "
             "FROM encrypted_vault")
        args: tuple = ()
        if tenant_id:
            q += " WHERE tenant_id=?"; args = (tenant_id,)
        return [dict(r) for r in self.db.execute(q + " ORDER BY id DESC", args)]

    def vault_ciphertext(self, vault_id: int) -> dict | None:
        row = self.db.execute(
            "SELECT * FROM encrypted_vault WHERE id=?", (vault_id,)).fetchone()
        return dict(row) if row else None

    def mfa_create(self, challenge_id: str, tenant_id: str, account_id: str,
                   device_id: str, salt: str, otp_hash: str,
                   expires_ts: str) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO mfa_challenges(id,tenant_id,account_id,device_id,"
                "otp_salt,otp_hash,expires_ts,created_ts) VALUES(?,?,?,?,?,?,?,?)",
                (challenge_id, tenant_id, account_id, device_id, salt,
                 otp_hash, expires_ts, self._now()))
            self._audit(account_id, "mfa_challenge_issued",
                        f"account:{account_id}",
                        f"device={device_id} tenant={tenant_id}")
            self.db.commit()

    def mfa_get(self, challenge_id: str) -> dict | None:
        row = self.db.execute(
            "SELECT * FROM mfa_challenges WHERE id=?",
            (challenge_id,)).fetchone()
        return dict(row) if row else None

    def mfa_update(self, challenge_id: str, status: str,
                   attempts: int | None = None) -> None:
        with self._lock:
            if attempts is None:
                self.db.execute(
                    "UPDATE mfa_challenges SET status=? WHERE id=?",
                    (status, challenge_id))
            else:
                self.db.execute(
                    "UPDATE mfa_challenges SET status=?, attempts=? WHERE id=?",
                    (status, attempts, challenge_id))
            self.db.commit()

    def bind_device(self, tenant_id: str, account_id: str,
                    device_id: str) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO device_bindings(tenant_id,account_id,device_id,"
                "bound_ts,status) VALUES(?,?,?,?,'BOUND') "
                "ON CONFLICT(tenant_id,account_id,device_id) DO UPDATE SET "
                "bound_ts=excluded.bound_ts, status='BOUND'",
                (tenant_id, account_id, device_id, self._now()))
            self._audit(account_id, "device_bound", f"account:{account_id}",
                        f"device={device_id} tenant={tenant_id}")
            self.db.commit()

    def device_bindings(self, tenant_id: str | None = None,
                        account_id: str | None = None) -> list[dict]:
        q = "SELECT * FROM device_bindings WHERE 1=1"
        args_list: list = []
        if tenant_id:
            q += " AND tenant_id=?"; args_list.append(tenant_id)
        if account_id:
            q += " AND account_id=?"; args_list.append(account_id)
        return [dict(r) for r in self.db.execute(
            q + " ORDER BY bound_ts DESC", tuple(args_list))]

    def revoke_device(self, tenant_id: str, account_id: str,
                      device_id: str, actor: str = "admin") -> bool:
        with self._lock:
            cur = self.db.execute(
                "UPDATE device_bindings SET status='REVOKED' WHERE tenant_id=? "
                "AND account_id=? AND device_id=?",
                (tenant_id, account_id, device_id))
            if cur.rowcount:
                self._audit(actor, "device_revoked", f"account:{account_id}",
                            f"device={device_id} tenant={tenant_id}")
            self.db.commit()
            return bool(cur.rowcount)

    def revoke_session(self, jti: str, actor: str = "admin") -> None:
        with self._lock:
            self.db.execute(
                "INSERT OR IGNORE INTO revoked_sessions(jti,revoked_ts) "
                "VALUES(?,?)", (jti, self._now()))
            self._audit(actor, "session_revoked", f"session:{jti[:8]}", "")
            self.db.commit()

    def session_revoked(self, jti: str) -> bool:
        return self.db.execute(
            "SELECT 1 FROM revoked_sessions WHERE jti=?",
            (jti,)).fetchone() is not None

    BACKUP_TABLES = ["decisions", "alerts", "alert_notes", "cases",
                     "case_alerts", "threat_intel_entries", "signal_weights",
                     "feedback_log", "webhook_deliveries", "audit_log",
                     "waf_events", "encrypted_vault", "device_bindings"]

    @staticmethod
    def _backup_checksum(payload: dict) -> str:
        canonical = json.dumps(payload, sort_keys=True,
                               separators=(",", ":")).encode()
        return hashlib.sha256(canonical).hexdigest()

    def export_backup(self) -> dict:
        tables = {}
        for table in self.BACKUP_TABLES:
            tables[table] = [dict(r) for r in self.db.execute(
                f"SELECT * FROM {table} ORDER BY rowid")]
        payload = {"format": "bankshield-backup-v1",
                   "exported_at": self._now(), "tables": tables,
                   "note": "synthetic prototype data; vault values stay "
                           "encrypted; MFA challenges/sessions excluded"}
        return {**payload, "checksum_sha256": self._backup_checksum(payload)}

    def import_backup(self, backup: dict, actor: str = "admin") -> dict:
        checksum = backup.get("checksum_sha256")
        payload = {k: backup.get(k) for k in
                   ("format", "exported_at", "tables", "note")}
        if backup.get("format") != "bankshield-backup-v1" or not checksum:
            raise ValueError("not a bankshield-backup-v1 file")
        if self._backup_checksum(payload) != checksum:
            raise ValueError("backup checksum mismatch — file corrupted "
                             "or tampered, import refused")
        tables = payload["tables"] or {}
        counts = {}
        with self._lock:
            try:
                for table in self.BACKUP_TABLES:
                    self.db.execute(f"DELETE FROM {table}")
                for table in self.BACKUP_TABLES:
                    rows = tables.get(table, [])
                    for row in rows:
                        cols = [c for c in row.keys()]
                        self.db.execute(
                            f"INSERT INTO {table}({','.join(cols)}) "
                            f"VALUES({','.join('?' * len(cols))})",
                            tuple(row[c] for c in cols))
                    counts[table] = len(rows)
                self._audit(actor, "backup_imported", "backup",
                            f"restored {sum(counts.values())} rows, "
                            f"checksum verified")
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise
        return {"restored": counts, "total_rows": sum(counts.values()),
                "checksum_verified": True,
                "audit_chain": self.verify_audit_chain()}
