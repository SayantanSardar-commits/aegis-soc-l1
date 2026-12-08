"""Log parsers normalizing multi-source raw logs into a unified event schema."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

# ISO-8601 (what the simulator writes) OR classic syslog "Dec  8 12:00:00" (real /var/log/auth.log)
SYSLOG_TS = r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\S+)"

NGINX_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<uri>\S+)\s+\S+"\s+(?P<status_code>\d{3})\s+'
    r'(?P<bytes>\d+)\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)"'
)

SSH_FAILED_RE = re.compile(
    r'^(?P<ts>' + SYSLOG_TS + r')\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed\s+(?P<auth_method>\S+)\s+for\s+'
    r'(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)'
)

SSH_SUCCESS_RE = re.compile(
    r'^(?P<ts>' + SYSLOG_TS + r')\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+Accepted\s+(?P<auth_method>\S+)\s+for\s+'
    r'(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)'
)

SUDO_RE = re.compile(
    r'^(?P<ts>' + SYSLOG_TS + r')\s+(?P<host>\S+)\s+sudo:\s+(?P<user>\S+)\s*:\s+(?P<detail>.+)$'
)

AUDIT_CMD_RE = re.compile(
    r'^(?P<ts>' + SYSLOG_TS + r')\s+(?P<host>\S+)\s+auditd\[\d+\]:\s+USER=(?P<user>\S+)\s+'
    r'SRC=(?P<src_ip>\S+)\s+CMD=(?P<command_line>.+)$'
)


def parse_timestamp(ts_str: str) -> str:
    """Normalize supported timestamps into ISO-8601 UTC format."""
    if not ts_str:
        return datetime.now(timezone.utc).isoformat()
    if ts_str.endswith("Z"):
        return ts_str.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except ValueError:
        pass
    try:
        dt = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        pass
    try:
        # Classic syslog has no year or timezone: assume current year, UTC.
        dt = datetime.strptime(" ".join(ts_str.split()), "%b %d %H:%M:%S")
        now = datetime.now(timezone.utc)
        dt = dt.replace(year=now.year, tzinfo=timezone.utc)
        if dt > now + timedelta(days=1):  # e.g. a Dec log read in January
            dt = dt.replace(year=now.year - 1)
        return dt.isoformat()
    except ValueError:
        return datetime.now(timezone.utc).isoformat()


def parse_raw_line(line: str, default_host: str = "WEB-PROD-01") -> dict[str, Any] | None:
    """Parse a single JSONL or raw syslog/nginx/auditd line into a normalized event."""
    text = line.strip()
    if not text:
        return None

    # JSON / JSONL structured events (Sysmon, Email Gateway, or normalized events)
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            obj = None
        if not isinstance(obj, dict):
            return {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "logsource": "generic",
                "event_type": "unparsed",
                "host": default_host,
                "raw_log": text,
            }
        obj.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        obj["timestamp"] = parse_timestamp(str(obj["timestamp"]))
        obj.setdefault("raw_log", text)
        return obj

    if m := NGINX_RE.match(text):
        d = m.groupdict()
        return {
            "timestamp": parse_timestamp(d["ts"]),
            "logsource": "nginx_access",
            "event_type": "http_request",
            "host": default_host,
            "src_ip": d["src_ip"],
            "dest_ip": "10.10.3.5",
            "user": None if d["user"] == "-" else d["user"],
            "method": d["method"],
            "uri": d["uri"],
            "status_code": int(d["status_code"]),
            "bytes": int(d["bytes"]),
            "user_agent": d["user_agent"],
            "raw_log": text,
        }

    if m := SSH_FAILED_RE.match(text):
        d = m.groupdict()
        return {
            "timestamp": parse_timestamp(d["ts"]),
            "logsource": "linux_auth",
            "event_type": "ssh_login_failed",
            "host": d["host"],
            "src_ip": d["src_ip"],
            "dest_ip": "10.10.3.8",
            "user": d["user"],
            "auth_method": d["auth_method"],
            "raw_log": text,
        }

    if m := SSH_SUCCESS_RE.match(text):
        d = m.groupdict()
        return {
            "timestamp": parse_timestamp(d["ts"]),
            "logsource": "linux_auth",
            "event_type": "ssh_login_success",
            "host": d["host"],
            "src_ip": d["src_ip"],
            "dest_ip": "10.10.3.8",
            "user": d["user"],
            "auth_method": d["auth_method"],
            "raw_log": text,
        }

    if m := SUDO_RE.match(text):
        d = m.groupdict()
        return {
            "timestamp": parse_timestamp(d["ts"]),
            "logsource": "linux_auth",
            "event_type": "sudo_event",
            "host": d["host"],
            "user": d["user"],
            "command_line": d["detail"],
            "raw_log": text,
        }

    if m := AUDIT_CMD_RE.match(text):
        d = m.groupdict()
        return {
            "timestamp": parse_timestamp(d["ts"]),
            "logsource": "linux_auth",
            "event_type": "process_exec",
            "host": d["host"],
            "src_ip": d["src_ip"],
            "user": d["user"],
            "command_line": d["command_line"],
            "raw_log": text,
        }

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "logsource": "generic",
        "event_type": "unparsed",
        "host": default_host,
        "raw_log": text,
    }


def parse_log_blob(blob: str) -> list[dict[str, Any]]:
    """Parse multi-line raw logs (JSONL, Nginx, SSH/auditd) into normalized events."""
    events: list[dict[str, Any]] = []
    for line in blob.splitlines():
        parsed = parse_raw_line(line)
        if parsed:
            events.append(parsed)
    return events
