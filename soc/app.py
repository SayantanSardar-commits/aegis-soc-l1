"""High-level application controller coordinating simulation, ingestion, detection, and tuning."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from soc.engine import DetectionEngine
from soc.parsers import parse_log_blob
from soc.simulator import generate_simulation_logs
from soc.storage import SOCStorage


class AegisSOCApp:
    """Facade combining DetectionEngine, SOCStorage, and config management."""

    def __init__(self, base_dir: Path):
        self.base_dir = base_dir
        self.rules_path = base_dir / "rules" / "detections.json"
        self.threat_intel_path = base_dir / "data" / "threat_intel.json"
        self.allowlists_path = base_dir / "config" / "allowlists.json"
        self.db_path = base_dir / "data" / "soc.db"

        self.storage = SOCStorage(self.db_path)
        self.engine = DetectionEngine(self.rules_path, self.threat_intel_path, self.allowlists_path)

    def ensure_seeded(self) -> None:
        if self.storage.get_metrics()["total_events"] == 0:
            self.run_simulation(reset=True)

    def run_simulation(self, reset: bool = True) -> dict[str, Any]:
        if reset:
            self.storage.reset_all()
        events = generate_simulation_logs()
        ingested = self.storage.ingest_events(events, replace=reset)
        sync_stats = self.re_evaluate()
        self.storage.add_audit("SYSTEM", "SIMULATION_RUN", "all_sources", f"ingested={ingested}, alerts={sync_stats['active']}")
        return {"ingested_events": ingested, **sync_stats}

    def ingest_raw_logs(self, raw_blob: str) -> dict[str, Any]:
        events = parse_log_blob(raw_blob)
        if not events:
            return {"ingested_events": 0, "inserted": 0, "active": 0, "suppressed": 0}
        ingested = self.storage.ingest_events(events, replace=False)
        duplicates = len(events) - ingested
        sync_stats = self.re_evaluate()
        self.storage.add_audit("L1-Analyst", "LOG_INGEST", "custom_upload", f"ingested={ingested}, duplicates_skipped={duplicates}")
        return {"ingested_events": ingested, "duplicates_skipped": duplicates, **sync_stats}

    def re_evaluate(self) -> dict[str, int]:
        all_events = self.storage.get_all_events(limit=5000)
        eval_res = self.engine.evaluate(all_events)
        return self.storage.sync_alerts(eval_res)

    def get_rules(self) -> list[dict[str, Any]]:
        self.engine.reload_configs()
        return self.engine.rules

    def get_allowlists(self) -> list[dict[str, Any]]:
        doc = json.loads(self.allowlists_path.read_text(encoding="utf-8"))
        return doc.get("allowlists", [])

    def toggle_allowlist(self, allowlist_id: str, enabled: bool) -> dict[str, Any] | None:
        doc = json.loads(self.allowlists_path.read_text(encoding="utf-8"))
        updated_item = None
        for al in doc.get("allowlists", []):
            if al["id"] == allowlist_id:
                al["enabled"] = bool(enabled)
                updated_item = al
                break
        if not updated_item:
            return None
        self.allowlists_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        sync_stats = self.re_evaluate()
        self.storage.add_audit(
            "L1-Analyst",
            "TUNING_TOGGLE",
            allowlist_id,
            f"enabled={enabled}, suppressed_alerts={sync_stats['suppressed']}",
        )
        return {"allowlist": updated_item, "sync": sync_stats}

    ALLOWLIST_FIELDS = ("src_ip", "user", "host", "dest_ip")

    def add_allowlist(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object")
        rule_id = str(payload.get("rule_id", "*")).strip()
        field = str(payload.get("field", "src_ip")).strip()
        value = str(payload.get("value", "")).strip()
        reason = str(payload.get("reason", "")).strip()
        if field not in self.ALLOWLIST_FIELDS:
            raise ValueError(f"field must be one of: {', '.join(self.ALLOWLIST_FIELDS)}")
        if rule_id != "*" and rule_id not in {r["id"] for r in self.get_rules()}:
            raise ValueError(f"Unknown rule_id '{rule_id}'")
        if not value:
            raise ValueError("value is required")
        if not reason:
            raise ValueError("A business justification / ticket reference is required")
        doc = json.loads(self.allowlists_path.read_text(encoding="utf-8"))
        items = doc.setdefault("allowlists", [])
        used = {i["id"] for i in items}
        n = len(items) + 1
        while f"AL-{n:03d}" in used:
            n += 1
        new_id = f"AL-{n:03d}"
        entry = {
            "id": new_id,
            "name": str(payload.get("name", "Custom Tuning Rule")).strip(),
            "enabled": True,
            "rule_id": rule_id,
            "field": field,
            "value": value,
            "reason": reason,
        }
        items.append(entry)
        self.allowlists_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        sync_stats = self.re_evaluate()
        self.storage.add_audit("L1-Analyst", "TUNING_ADD", new_id, f"{entry['rule_id']} {entry['field']}={entry['value']}")
        return {"allowlist": entry, "sync": sync_stats}
