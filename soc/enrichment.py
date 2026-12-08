"""SOAR-style IOC extraction, PowerShell de-obfuscation, and Threat Intel enrichment."""

from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

# PowerShell accepts any prefix of -EncodedCommand (-e, -en, -enc, -EncodedCom ...) plus the alias -ec.
ENC_FLAG = "-(?:" + "|".join(["ec"] + ["encodedcommand"[:i] for i in range(14, 0, -1)]) + ")"
B64_PS_RE = re.compile(r"(?i)(?:^|\s)" + ENC_FLAG + r"\s+([A-Za-z0-9+/=]{16,})")

# RFC1918 only. ipaddress.is_private is too broad: it also covers documentation
# ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), loopback, link-local...
_RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
SEVERITY_BONUS = {"critical": 25, "high": 15, "medium": 5, "low": 0}


def _is_rfc1918(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _RFC1918)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")


def decode_encoded_powershell(command_line: str | None) -> str | None:
    """Decode Base64 UTF-16LE (or UTF-8) PowerShell -EncodedCommand payloads."""
    if not command_line:
        return None
    m = B64_PS_RE.search(command_line)
    if not m:
        return None
    token = m.group(1)
    # Pad base64 if needed
    padding = (-len(token)) % 4
    token += "=" * padding
    try:
        raw = base64.b64decode(token, validate=True)
    except Exception:
        return None
    for encoding in ("utf-16-le", "utf-8"):
        try:
            decoded = raw.decode(encoding).strip("\x00\r\n\t ")
            if decoded and all(ch.isprintable() or ch in "\r\n\t" for ch in decoded):
                return decoded
        except UnicodeDecodeError:
            continue
    return None


def _looks_like_typosquat(domain: str, protected_brands: list[str]) -> str | None:
    """Detect simple homoglyph/leetspeak lookalike domains targeting protected brands."""
    normalized = (
        domain.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("@", "a")
    )
    for brand in protected_brands:
        if brand in normalized and brand not in domain.lower():
            return f"Possible typosquatting targeting '{brand}'"
    return None


def enrich_alert_context(
    events: list[dict[str, Any]],
    threat_intel: dict[str, Any],
    severity: str | None = None,
) -> dict[str, Any]:
    """Extract and enrich IOCs across one or more correlated events.

    `severity` is the detection rule's severity; it feeds the risk score so a
    critical rule (e.g. LSASS dumping) cannot end up scored as low-risk.
    """
    decoded_payloads: list[str] = []
    ip_set: set[str] = set()
    url_set: set[str] = set()
    domain_set: set[str] = set()
    hash_set: set[str] = set()

    for ev in events:
        cmd = ev.get("command_line") or ""
        decoded = decode_encoded_powershell(cmd)
        if decoded and decoded not in decoded_payloads:
            decoded_payloads.append(decoded)

        search_texts = [
            cmd,
            decoded or "",
            ev.get("raw_log") or "",
            ev.get("uri") or "",
            ev.get("sender") or "",
            ev.get("attachment_hash") or "",
            ev.get("file_hash") or "",
        ]
        for u in ev.get("urls") or []:
            search_texts.append(u)

        combined = " ".join(str(x) for x in search_texts if x)

        for field_ip in (ev.get("src_ip"), ev.get("dest_ip")):
            if field_ip:
                ip_set.add(str(field_ip))
        for ip in IP_RE.findall(combined):
            try:
                ipaddress.ip_address(ip)
                ip_set.add(ip)
            except ValueError:
                pass

        for u in URL_RE.findall(combined):
            clean_u = u.rstrip(").,;'\"")
            url_set.add(clean_u)
            host = urlparse(clean_u).hostname
            if host:
                domain_set.add(host.lower())

        sender = ev.get("sender") or ""
        if "@" in sender:
            domain_set.add(sender.split("@", 1)[1].lower())

        for h in HASH_RE.findall(combined):
            hash_set.add(h.lower())

    mal_ips = threat_intel.get("malicious_ips", {})
    mal_domains = threat_intel.get("malicious_domains", {})
    mal_hashes = threat_intel.get("malicious_hashes", {})
    internal_assets = threat_intel.get("internal_assets", {})
    brands = threat_intel.get("protected_brands", [])

    enriched_ips: list[dict[str, Any]] = []
    enriched_domains: list[dict[str, Any]] = []
    enriched_hashes: list[dict[str, Any]] = []
    risk_score = 20

    for ip in sorted(ip_set):
        if ip in mal_ips:
            info = dict(mal_ips[ip])
            info["indicator"] = ip
            enriched_ips.append(info)
            risk_score += 35 if info["reputation"] == "malicious" else 20
        elif ip in internal_assets:
            asset = internal_assets[ip]
            enriched_ips.append(
                {
                    "indicator": ip,
                    "reputation": "internal_asset",
                    "hostname": asset["hostname"],
                    "owner": asset["owner"],
                    "criticality": asset["criticality"],
                    "category": asset["role"],
                    "source": "CMDB-Asset-Inventory",
                }
            )
            if asset["criticality"] == "critical":
                risk_score += 15
            elif asset["criticality"] == "high":
                risk_score += 10
        else:
            is_priv = _is_rfc1918(ip)
            enriched_ips.append(
                {
                    "indicator": ip,
                    "reputation": "internal" if is_priv else "unknown_external",
                    "category": "RFC1918 Private IP" if is_priv else "Unclassified External IP",
                    "source": "Local-Classifier",
                }
            )

    for dom in sorted(domain_set):
        if dom in mal_domains:
            info = dict(mal_domains[dom])
            info["indicator"] = dom
            enriched_domains.append(info)
            risk_score += 35 if info["reputation"] == "malicious" else 20
        else:
            typo_note = _looks_like_typosquat(dom, brands)
            enriched_domains.append(
                {
                    "indicator": dom,
                    "reputation": "suspicious" if typo_note else "unclassified",
                    "category": typo_note or "No TI Hit",
                    "source": "Typosquat-Heuristic" if typo_note else "Local-TI",
                }
            )
            if typo_note:
                risk_score += 25

    for h in sorted(hash_set):
        if h in mal_hashes:
            info = dict(mal_hashes[h])
            info["indicator"] = h
            enriched_hashes.append(info)
            if info["reputation"] == "malicious":
                risk_score += 35
            elif info["reputation"] == "suspicious":
                risk_score += 15
        else:
            enriched_hashes.append(
                {
                    "indicator": h,
                    "reputation": "unknown",
                    "malware_family": "Not in Local TI",
                    "vt_detections": "N/A",
                }
            )

    # Rule severity contributes to the score.
    risk_score += SEVERITY_BONUS.get((severity or "").lower(), 0)

    # Behavioral risk boosters
    for ev in events:
        parent = (ev.get("parent_process") or "").lower()
        if parent in ("winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe"):
            risk_score += 20

    cradle_seen = False
    for payload in decoded_payloads:
        lower_p = payload.lower()
        if any(k in lower_p for k in ("downloadstring", "downloadfile", "iex", "invoke-expression", "invoke-webrequest")):
            risk_score += 15
            cradle_seen = True

    # Known-authorized activity is read from threat_intel.json ("authorized_activity"),
    # not hardcoded. A hint is NEVER applied when the evidence also contains a
    # TI hit or a download cradle, so a hijacked service account can't borrow trust.
    ti_hit = any(
        x.get("reputation") in ("malicious", "suspicious")
        for x in (*enriched_ips, *enriched_domains, *enriched_hashes)
    )
    fp_hints: list[str] = []
    if not ti_hit and not cradle_seen:
        for auth in threat_intel.get("authorized_activity", []):
            crit = auth.get("match", {})
            if crit and any(
                all(str(ev.get(k, "")).lower() == str(v).lower() for k, v in crit.items())
                for ev in events
            ):
                fp_hints.append(auth["hint"])
                risk_score = max(10, risk_score - 25)

    risk_score = min(100, risk_score)
    if fp_hints:
        recommendation = "Likely False Positive / Authorized Activity — Verify change window and consider tuning."
    elif risk_score >= 75:
        recommendation = "High-Confidence True Positive — Immediate L1 containment verification & L2 escalation recommended."
    elif risk_score >= 45:
        recommendation = "Suspicious Activity — Complete guided L1 triage checklist before closing or escalating."
    else:
        recommendation = "Low Risk / Informational — Verify context and close if benign."

    return {
        "risk_score": risk_score,
        "decoded_powershell": decoded_payloads,
        "ips": enriched_ips,
        "domains": enriched_domains,
        "urls": sorted(url_set),
        "hashes": enriched_hashes,
        "fp_hints": fp_hints,
        "recommendation": recommendation,
    }
