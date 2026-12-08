"""Sigma-style detection, correlation, and allowlist tuning engine."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from soc.enrichment import decode_encoded_powershell, enrich_alert_context


def _parse_ts(ts_str: str) -> float:
    return datetime.fromisoformat(ts_str).timestamp()


def _normalize_event(ev: dict[str, Any]) -> dict[str, Any]:
    """Add derived fields rules can match on (so encoding tricks don't hide payloads).

    uri_decoded:          URL-decoded twice (defeats %27, %2e%2e%2f and double-encoding).
    decoded_command_line: the Base64 PowerShell payload, if any.
    """
    uri = ev.get("uri")
    if uri and "uri_decoded" not in ev:
        ev["uri_decoded"] = unquote_plus(unquote_plus(str(uri)))
    cmd = ev.get("command_line")
    if cmd and "decoded_command_line" not in ev:
        ev["decoded_command_line"] = decode_encoded_powershell(str(cmd)) or ""
    return ev


def _pattern_matches(event: dict[str, Any], pattern: dict[str, Any]) -> bool:
    field = pattern["field"]
    val = event.get(field)
    if val is None:
        return False
    if "equals" in pattern:
        return val == pattern["equals"]
    if "in" in pattern:
        return val in pattern["in"]
    if "regex" in pattern:
        return bool(re.search(pattern["regex"], str(val)))
    return False


def _rule_matches_event(event: dict[str, Any], rule: dict[str, Any]) -> bool:
    if rule.get("logsource") and event.get("logsource") != rule["logsource"]:
        return False
    match_cfg = rule.get("match")
    if not match_cfg:
        return False
    if "event_type" in match_cfg and event.get("event_type") != match_cfg["event_type"]:
        return False
    for p in match_cfg.get("all_patterns", []):
        if not _pattern_matches(event, p):
            return False
    any_patterns = match_cfg.get("any_patterns", [])
    if any_patterns and not any(_pattern_matches(event, p) for p in any_patterns):
        return False
    return True


def _is_suppressed(
    rule_id: str,
    evidence_events: list[dict[str, Any]],
    allowlists: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Return the enabled allowlist entry that covers this alert, else None.

    An alert is suppressed only if EVERY evidence event satisfies the entry's
    field/value AND its optional `conditions` (extra field=value pairs), and NO
    event trips an `unless` pattern (e.g. a download cradle). Matching on "any"
    event would let one benign event hide a whole attack chain.
    """
    if not evidence_events:
        return None
    for al in allowlists:
        if not al.get("enabled"):
            continue
        if al.get("rule_id") not in (rule_id, "*"):
            continue
        required = {al.get("field", ""): str(al.get("value", ""))}
        for k, v in (al.get("conditions") or {}).items():
            required[k] = str(v)
        ok = True
        for ev in evidence_events:
            for fld, want in required.items():
                got = ev.get(fld)
                if got is None or str(got).lower() != want.lower():
                    ok = False
                    break
            if not ok:
                break
            if any(_pattern_matches(ev, pat) for pat in al.get("unless", [])):
                ok = False
                break
        if ok:
            return al
    return None


def _build_fingerprint(rule_id: str, events: list[dict[str, Any]]) -> str:
    anchor = events[-1]
    key = f"{rule_id}|{anchor.get('host', '')}|{anchor.get('src_ip', '')}|{anchor.get('user', '')}|{anchor.get('timestamp', '')}"
    if len(events) == 1:
        # Single-event alerts: include the raw event so two different attacks from the
        # same IP in the same second don't collapse into one alert.
        key += f"|{anchor.get('raw_log', '')}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


class DetectionEngine:
    """Evaluates normalized events against Sigma-style rules and allowlists."""

    def __init__(self, rules_path: Path, threat_intel_path: Path, allowlists_path: Path):
        self.rules_path = rules_path
        self.threat_intel_path = threat_intel_path
        self.allowlists_path = allowlists_path
        self.reload_configs()

    def reload_configs(self) -> None:
        self.rules: list[dict[str, Any]] = json.loads(self.rules_path.read_text(encoding="utf-8"))
        self.threat_intel: dict[str, Any] = json.loads(self.threat_intel_path.read_text(encoding="utf-8"))
        al_doc = json.loads(self.allowlists_path.read_text(encoding="utf-8"))
        self.allowlists: list[dict[str, Any]] = al_doc.get("allowlists", [])

    def evaluate(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Run detection + correlation rules across sorted events."""
        self.reload_configs()
        ordered = sorted((_normalize_event(e) for e in events), key=lambda e: e.get("timestamp", ""))

        alerts: list[dict[str, Any]] = []
        suppressed: list[dict[str, Any]] = []

        # 1. Single-event rules
        for rule in self.rules:
            if "correlation" in rule:
                continue
            for ev in ordered:
                if _rule_matches_event(ev, rule):
                    evidence = [ev]
                    al_hit = _is_suppressed(rule["id"], evidence, self.allowlists)
                    if al_hit:
                        suppressed.append({"rule_id": rule["id"], "allowlist_id": al_hit["id"], "event": ev})
                        continue
                    alerts.append(self._make_alert(rule, evidence))

        # 2. Correlation rules (threshold & sequence)
        for rule in self.rules:
            corr = rule.get("correlation")
            if not corr:
                continue
            ctype = corr["type"]
            group_field = corr["group_by"]
            window = corr["window_seconds"]
            grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)

            for ev in ordered:
                if rule.get("logsource") and ev.get("logsource") != rule["logsource"]:
                    continue
                gval = ev.get(group_field)
                if gval:
                    grouped[str(gval)].append(ev)

            if ctype == "threshold":
                min_count = corr["min_count"]
                for _, group_events in grouped.items():
                    matching = [e for e in group_events if _pattern_matches(e, corr["match"])]
                    if len(matching) < min_count:
                        continue
                    # Sliding window check; emit one alert per burst
                    i = 0
                    emitted_until = -1.0
                    for j, ev in enumerate(matching):
                        t_j = _parse_ts(ev["timestamp"])
                        while t_j - _parse_ts(matching[i]["timestamp"]) > window:
                            i += 1
                        if j - i + 1 >= min_count and _parse_ts(matching[i]["timestamp"]) > emitted_until:
                            evidence = matching[i : j + 1]
                            al_hit = _is_suppressed(rule["id"], evidence, self.allowlists)
                            if al_hit:
                                suppressed.append({"rule_id": rule["id"], "allowlist_id": al_hit["id"], "event": evidence[-1]})
                            else:
                                alerts.append(self._make_alert(rule, evidence))
                            emitted_until = t_j

            elif ctype == "sequence":
                min_prior = corr["min_prior_count"]
                for _, group_events in grouped.items():
                    priors: list[dict[str, Any]] = []
                    for ev in group_events:
                        t_ev = _parse_ts(ev["timestamp"])
                        if _pattern_matches(ev, corr["prior_match"]):
                            priors.append(ev)
                        elif _pattern_matches(ev, corr["trigger_match"]):
                            recent_priors = [p for p in priors if 0 <= t_ev - _parse_ts(p["timestamp"]) <= window]
                            if len(recent_priors) >= min_prior:
                                evidence = recent_priors + [ev]
                                al_hit = _is_suppressed(rule["id"], evidence, self.allowlists)
                                if al_hit:
                                    suppressed.append({"rule_id": rule["id"], "allowlist_id": al_hit["id"], "event": ev})
                                else:
                                    alerts.append(self._make_alert(rule, evidence))
                                priors.clear()

        alerts.sort(key=lambda a: a["timestamp"], reverse=True)
        return {
            "alerts": alerts,
            "suppressed": suppressed,
            "total_events": len(ordered),
            "total_alerts": len(alerts),
            "suppressed_count": len(suppressed),
        }

    def _make_alert(self, rule: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
        anchor = evidence[-1]
        enrichment = enrich_alert_context(evidence, self.threat_intel, severity=rule["severity"])
        mitre = rule["mitre"]
        return {
            "fingerprint": _build_fingerprint(rule["id"], evidence),
            "rule_id": rule["id"],
            "title": rule["title"],
            "description": rule["description"],
            "severity": rule["severity"],
            "logsource": rule["logsource"],
            "mitre_tactic": mitre["tactic"],
            "mitre_technique_id": mitre["technique_id"],
            "mitre_technique_name": mitre["technique_name"],
            "host": anchor.get("host") or "unknown",
            "src_ip": anchor.get("src_ip") or "",
            "user": anchor.get("user") or anchor.get("recipient") or "",
            "timestamp": anchor["timestamp"],
            "event_count": len(evidence),
            "falsepositives": rule.get("falsepositives", []),
            "triage_steps": rule.get("triage_steps", []),
            "enrichment": enrichment,
            "evidence": evidence,
        }
