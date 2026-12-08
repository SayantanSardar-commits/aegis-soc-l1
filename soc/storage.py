"""SQLite storage, triage state management, SOC metrics, and incident report export."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


VALID_STATUSES = ("New", "Investigating", "Escalated to L2", "Closed - True Positive", "Closed - False Positive")
VALID_VERDICTS = ("Pending", "True Positive", "False Positive")


class SOCStorage:
    """Persistent SQLite store for events, alerts, audit trail, and shift metrics."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    logsource TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    host TEXT,
                    src_ip TEXT,
                    user TEXT,
                    raw_log TEXT NOT NULL,
                    event_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_uid TEXT UNIQUE NOT NULL,
                    fingerprint TEXT UNIQUE NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    logsource TEXT NOT NULL,
                    mitre_tactic TEXT NOT NULL,
                    mitre_technique_id TEXT NOT NULL,
                    mitre_technique_name TEXT NOT NULL,
                    host TEXT,
                    src_ip TEXT,
                    user TEXT,
                    timestamp TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'New',
                    verdict TEXT NOT NULL DEFAULT 'Pending',
                    assignee TEXT NOT NULL DEFAULT 'L1-Analyst',
                    analyst_notes TEXT NOT NULL DEFAULT '',
                    checklist_json TEXT NOT NULL,
                    falsepositives_json TEXT NOT NULL,
                    triage_steps_json TEXT NOT NULL,
                    enrichment_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    suppressed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def reset_all(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                DELETE FROM events;
                DELETE FROM alerts;
                DELETE FROM audit_log;
                DELETE FROM meta;
                """
            )

    def ingest_events(self, events: list[dict[str, Any]], replace: bool = False) -> int:
        with self._connect() as conn:
            if replace:
                conn.execute("DELETE FROM events")
            # De-duplicate: an identical (timestamp, raw_log) pair is the same event.
            # Without this, re-pasting logs inflates threshold rules (false alerts).
            seen: set[tuple[str, str]] = set()
            fresh_events = []
            for ev in events:
                key = (str(ev.get("timestamp", "")), str(ev.get("raw_log", json.dumps(ev, sort_keys=True))))
                if key in seen:
                    continue
                if not replace and conn.execute(
                    "SELECT 1 FROM events WHERE timestamp = ? AND raw_log = ? LIMIT 1", key
                ).fetchone():
                    continue
                seen.add(key)
                fresh_events.append(ev)
            events = fresh_events
            rows = [
                (
                    ev.get("timestamp", _utc_now()),
                    ev.get("logsource", "generic"),
                    ev.get("event_type", "unknown"),
                    ev.get("host", ""),
                    ev.get("src_ip", ""),
                    ev.get("user", "") or ev.get("recipient", ""),
                    ev.get("raw_log", json.dumps(ev)),
                    json.dumps(ev),
                )
                for ev in events
            ]
            conn.executemany(
                """
                INSERT INTO events (timestamp, logsource, event_type, host, src_ip, user, raw_log, event_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            return len(rows)

    def get_all_events(self, limit: int = 500, search: str = "", logsource: str = "") -> list[dict[str, Any]]:
        query = "SELECT id, timestamp, logsource, event_type, host, src_ip, user, raw_log, event_json FROM events WHERE 1=1"
        params: list[Any] = []
        if logsource:
            query += " AND logsource = ?"
            params.append(logsource)
        if search:
            like = f"%{search}%"
            query += " AND (raw_log LIKE ? OR host LIKE ? OR src_ip LIKE ? OR user LIKE ? OR event_type LIKE ?)"
            params.extend([like, like, like, like, like])
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        results = []
        for r in rows:
            ev = json.loads(r["event_json"])
            ev["_db_id"] = r["id"]
            results.append(ev)
        return results

    def sync_alerts(self, evaluation_result: dict[str, Any]) -> dict[str, int]:
        """Upsert active alerts and mark allowlist-suppressed alerts without wiping analyst triage state."""
        alerts = evaluation_result["alerts"]
        active_fps = {a["fingerprint"] for a in alerts}
        now = _utc_now()
        inserted = 0

        with self._connect() as conn:
            # Mark existing alerts that are now suppressed by active allowlists
            existing_rows = conn.execute("SELECT id, fingerprint, suppressed FROM alerts").fetchall()
            for row in existing_rows:
                should_suppress = 1 if row["fingerprint"] not in active_fps else 0
                if row["suppressed"] != should_suppress:
                    conn.execute(
                        "UPDATE alerts SET suppressed = ?, updated_at = ? WHERE id = ?",
                        (should_suppress, now, row["id"]),
                    )

            next_num_row = conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()
            counter = (next_num_row["c"] if next_num_row else 0) + 1

            for a in alerts:
                existing = conn.execute(
                    "SELECT id FROM alerts WHERE fingerprint = ?", (a["fingerprint"],)
                ).fetchone()
                if existing:
                    conn.execute(
                        """
                        UPDATE alerts
                        SET enrichment_json = ?, evidence_json = ?, event_count = ?, suppressed = 0, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            json.dumps(a["enrichment"]),
                            json.dumps(a["evidence"]),
                            a["event_count"],
                            now,
                            existing["id"],
                        ),
                    )
                else:
                    alert_uid = f"INC-{counter:04d}"
                    counter += 1
                    checklist = [False] * len(a["triage_steps"])
                    conn.execute(
                        """
                        INSERT INTO alerts (
                            alert_uid, fingerprint, rule_id, title, description, severity, logsource,
                            mitre_tactic, mitre_technique_id, mitre_technique_name, host, src_ip, user,
                            timestamp, event_count, status, verdict, assignee, analyst_notes,
                            checklist_json, falsepositives_json, triage_steps_json,
                            enrichment_json, evidence_json, suppressed, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New', 'Pending', 'L1-Analyst', '', ?, ?, ?, ?, ?, 0, ?, ?)
                        """,
                        (
                            alert_uid,
                            a["fingerprint"],
                            a["rule_id"],
                            a["title"],
                            a["description"],
                            a["severity"],
                            a["logsource"],
                            a["mitre_tactic"],
                            a["mitre_technique_id"],
                            a["mitre_technique_name"],
                            a["host"],
                            a["src_ip"],
                            a["user"],
                            a["timestamp"],
                            a["event_count"],
                            json.dumps(checklist),
                            json.dumps(a["falsepositives"]),
                            json.dumps(a["triage_steps"]),
                            json.dumps(a["enrichment"]),
                            json.dumps(a["evidence"]),
                            now,
                            now,
                        ),
                    )
                    inserted += 1

            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('last_suppressed_count', ?)",
                (str(evaluation_result.get("suppressed_count", 0)),),
            )

        return {"inserted": inserted, "active": len(alerts), "suppressed": evaluation_result.get("suppressed_count", 0)}

    def _row_to_alert(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": r["id"],
            "alert_uid": r["alert_uid"],
            "fingerprint": r["fingerprint"],
            "rule_id": r["rule_id"],
            "title": r["title"],
            "description": r["description"],
            "severity": r["severity"],
            "logsource": r["logsource"],
            "mitre_tactic": r["mitre_tactic"],
            "mitre_technique_id": r["mitre_technique_id"],
            "mitre_technique_name": r["mitre_technique_name"],
            "host": r["host"],
            "src_ip": r["src_ip"],
            "user": r["user"],
            "timestamp": r["timestamp"],
            "event_count": r["event_count"],
            "status": r["status"],
            "verdict": r["verdict"],
            "assignee": r["assignee"],
            "analyst_notes": r["analyst_notes"],
            "checklist": json.loads(r["checklist_json"]),
            "falsepositives": json.loads(r["falsepositives_json"]),
            "triage_steps": json.loads(r["triage_steps_json"]),
            "enrichment": json.loads(r["enrichment_json"]),
            "evidence": json.loads(r["evidence_json"]),
            "suppressed": bool(r["suppressed"]),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
            "resolved_at": r["resolved_at"],
        }

    def list_alerts(self, include_suppressed: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM alerts"
        if not include_suppressed:
            query += " WHERE suppressed = 0"
        query += " ORDER BY timestamp DESC"
        with self._connect() as conn:
            rows = conn.execute(query).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def get_alert(self, alert_uid: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE alert_uid = ?", (alert_uid,)).fetchone()
        return self._row_to_alert(row) if row else None

    def update_alert_triage(self, alert_uid: str, updates: dict[str, Any], actor: str = "L1-Analyst") -> dict[str, Any] | None:
        existing = self.get_alert(alert_uid)
        if not existing:
            return None

        if not isinstance(updates, dict):
            raise ValueError("Request body must be a JSON object")
        status = updates.get("status", existing["status"])
        verdict = updates.get("verdict", existing["verdict"])
        analyst_notes = updates.get("analyst_notes", existing["analyst_notes"])
        checklist = updates.get("checklist", existing["checklist"])
        assignee = updates.get("assignee", existing["assignee"])
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status. Allowed: {', '.join(VALID_STATUSES)}")
        if verdict not in VALID_VERDICTS:
            raise ValueError(f"Invalid verdict. Allowed: {', '.join(VALID_VERDICTS)}")
        if not isinstance(checklist, list) or not all(isinstance(c, bool) for c in checklist):
            raise ValueError("checklist must be a list of booleans")
        if not isinstance(analyst_notes, str) or not isinstance(assignee, str):
            raise ValueError("analyst_notes and assignee must be strings")
        now = _utc_now()
        resolved_at = existing["resolved_at"]
        if status in ("Closed - True Positive", "Closed - False Positive", "Escalated to L2") and not resolved_at:
            resolved_at = now
        elif status in ("New", "Investigating"):
            resolved_at = None

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE alerts
                SET status = ?, verdict = ?, analyst_notes = ?, checklist_json = ?,
                    assignee = ?, updated_at = ?, resolved_at = ?
                WHERE alert_uid = ?
                """,
                (status, verdict, analyst_notes, json.dumps(checklist), assignee, now, resolved_at, alert_uid),
            )
            conn.execute(
                """
                INSERT INTO audit_log (timestamp, actor, action, target, details)
                VALUES (?, ?, ?, ?, ?)
                """,
                (now, actor, "TRIAGE_UPDATE", alert_uid, f"status={status}, verdict={verdict}"),
            )
        return self.get_alert(alert_uid)

    def add_audit(self, actor: str, action: str, target: str, details: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_log (timestamp, actor, action, target, details) VALUES (?, ?, ?, ?, ?)",
                (_utc_now(), actor, action, target, details),
            )

    def list_audit_log(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, timestamp, actor, action, target, details FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_metrics(self) -> dict[str, Any]:
        with self._connect() as conn:
            total_events = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
            alerts = [self._row_to_alert(r) for r in conn.execute("SELECT * FROM alerts WHERE suppressed = 0").fetchall()]
            suppressed_row = conn.execute("SELECT value FROM meta WHERE key = 'last_suppressed_count'").fetchone()
            suppressed_count = int(suppressed_row["value"]) if suppressed_row else 0

        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        by_status: dict[str, int] = {}
        by_tactic: dict[str, int] = {}
        by_source: dict[str, int] = {}
        verdicts = {"True Positive": 0, "False Positive": 0, "Pending": 0}

        for a in alerts:
            sev = a["severity"].lower()
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_status[a["status"]] = by_status.get(a["status"], 0) + 1
            by_tactic[a["mitre_tactic"]] = by_tactic.get(a["mitre_tactic"], 0) + 1
            by_source[a["logsource"]] = by_source.get(a["logsource"], 0) + 1
            verdicts[a["verdict"]] = verdicts.get(a["verdict"], 0) + 1

        total_before_tuning = len(alerts) + suppressed_count
        tuning_reduction_pct = round((suppressed_count / total_before_tuning) * 100, 1) if total_before_tuning else 0.0

        return {
            "total_events": total_events,
            "active_alerts": len(alerts),
            "suppressed_alerts": suppressed_count,
            "tuning_reduction_pct": tuning_reduction_pct,
            "open_alerts": sum(1 for a in alerts if a["status"] in ("New", "Investigating")),
            "escalated_alerts": sum(1 for a in alerts if a["status"] == "Escalated to L2"),
            "by_severity": by_severity,
            "by_status": by_status,
            "by_tactic": by_tactic,
            "by_source": by_source,
            "verdicts": verdicts,
        }

    def export_incident_markdown(self, alert_uid: str) -> str | None:
        alert = self.get_alert(alert_uid)
        if not alert:
            return None

        enr = alert["enrichment"]
        checklist_lines = []
        for idx, step in enumerate(alert["triage_steps"]):
            done = alert["checklist"][idx] if idx < len(alert["checklist"]) else False
            mark = "x" if done else " "
            checklist_lines.append(f"- [{mark}] {step}")

        ip_lines = [
            f"- `{ip['indicator']}` — **{ip.get('reputation', 'unknown')}** ({ip.get('category', '')}; source: {ip.get('source', '')})"
            for ip in enr.get("ips", [])
        ] or ["- None extracted"]

        dom_lines = [
            f"- `{d['indicator']}` — **{d.get('reputation', 'unknown')}** ({d.get('category', '')})"
            for d in enr.get("domains", [])
        ] or ["- None extracted"]

        hash_lines = [
            f"- `{h['indicator']}` — **{h.get('reputation', 'unknown')}** ({h.get('malware_family', '')}, VT: {h.get('vt_detections', 'N/A')})"
            for h in enr.get("hashes", [])
        ] or ["- None extracted"]

        decoded_block = ""
        if enr.get("decoded_powershell"):
            decoded_block = "\n### Decoded PowerShell Payload\n```powershell\n" + "\n".join(enr["decoded_powershell"]) + "\n```\n"

        evidence_logs = "\n".join(ev.get("raw_log", json.dumps(ev)) for ev in alert["evidence"][:10])

        return f"""# SOC L1 Incident Investigation Report — {alert['alert_uid']}

## 1. Alert Summary
| Field | Value |
| :--- | :--- |
| **Incident ID** | `{alert['alert_uid']}` |
| **Detection Rule** | `{alert['rule_id']}` — {alert['title']} |
| **Severity / Risk Score** | **{alert['severity'].upper()}** (Enriched Risk Score: `{enr.get('risk_score', 0)}/100`) |
| **MITRE ATT&CK** | {alert['mitre_tactic']} — `{alert['mitre_technique_id']}` ({alert['mitre_technique_name']}) |
| **Affected Host / User** | `{alert['host']}` / `{alert['user'] or 'N/A'}` |
| **Source IP** | `{alert['src_ip'] or 'N/A'}` |
| **Alert Timestamp** | `{alert['timestamp']}` |
| **Status / Verdict** | `{alert['status']}` / **{alert['verdict']}** |

## 2. Detection Context
{alert['description']}

**Automated SOAR Recommendation:** {enr.get('recommendation', '')}
{decoded_block}
## 3. Enriched Indicators of Compromise (IOCs)
### IP Addresses
{chr(10).join(ip_lines)}

### Domains
{chr(10).join(dom_lines)}

### File Hashes
{chr(10).join(hash_lines)}

## 4. L1 Triage Checklist
{chr(10).join(checklist_lines)}

## 5. Analyst Investigation Notes
{alert['analyst_notes'] or '_No analyst notes recorded yet._'}

## 6. Raw Log Evidence ({alert['event_count']} correlated event(s))
```text
{evidence_logs}
```
"""
