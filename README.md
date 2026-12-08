# AegisSOC-L1 — Mini-SIEM, SOAR Enrichment & SOC L1 Triage Workbench

**AegisSOC-L1** is a self-contained, zero-dependency Python + SQLite Security Operations Center (SOC) Level 1 workbench built to demonstrate end-to-end Tier-1 analyst workflows: **multi-source log ingestion, Sigma-style detection & correlation mapped to MITRE ATT&CK, automated IOC enrichment & PowerShell de-obfuscation, guided alert triage, false-positive rule tuning, and incident report generation.**

---

## Architecture

```mermaid
flowchart LR
    A["Telemetry Sources<br/>Sysmon • Linux Auth • Nginx • Email"] --> B["Log Parsers & Normalizer<br/>(soc/parsers.py)"]
    B --> C["SQLite Event Store<br/>(data/soc.db)"]
    C --> D["Detection & Correlation Engine<br/>(rules/detections.json)"]
    E["Allowlist Tuning Engine<br/>(config/allowlists.json)"] --> D
    D --> F["SOAR IOC Enrichment<br/>Base64 Decode • TI • Typosquatting"]
    F --> G["SOC L1 Web Workbench<br/>Triage • Playbooks • Markdown Reports"]
```

---

## Key Capabilities

1. **Multi-Source Log Parsing & Normalization (`soc/parsers.py`)**
   - Ingests structured JSONL (Windows Sysmon Process Creation/Access, Email Gateway) and raw unstructured logs (Nginx access logs, Linux `sshd` / `sudo` / `auditd`), with both ISO-8601 and classic syslog (`Dec  8 12:00:00`) timestamps.
   - Duplicate events (same timestamp + raw line) are skipped on ingest.
2. **MITRE ATT&CK Detection & Correlation (`rules/detections.json`, `soc/engine.py`)**
   - **9 Sigma-style rules** covering single-event detections and stateful time-window correlations (e.g., **5+ failed SSH logins within 180s followed by a successful login**; **8+ HTTP 403/404 bursts within 120s**).
3. **Automated SOAR Enrichment (`soc/enrichment.py`, `data/threat_intel.json`)**
   - Automatically decodes UTF-16LE Base64 PowerShell `-EncodedCommand` payloads.
   - Extracts IPs, URLs, domains, and SHA-256/MD5 hashes and enriches them against local Threat Intelligence, CMDB asset criticality, RFC1918 classification, and brand-typosquatting heuristics.
   - Assigns an automated risk score (`0–100`) from IOC reputation, asset criticality, parent-process behaviour **and rule severity**, plus a triage recommendation.
   - "Known authorized activity" hints (SCCM, Nessus) are read from `data/threat_intel.json` and are never applied when the evidence also contains a TI hit or a download cradle.
4. **Realistic Attack Chains + False Positives (`soc/simulator.py`)**
   - **Attack Chain 1 (Endpoint Compromise):** Phishing email (`micr0soft-login-verify.com` + `.xlsm` AsyncRAT loader) → `WINWORD.EXE` spawning encoded PowerShell → Scheduled Task persistence → `procdump64.exe` dumping `lsass.exe`.
   - **Attack Chain 2 (Linux Bastion Intrusion):** Tor exit node (`185.220.101.42`) SSH brute force → successful login as `deploy` → failed `sudo` → `/dev/tcp` reverse shell to C2 `45.155.205.91`.
   - **Attack Chain 3 (Web Exploitation):** `gobuster` directory scan → `sqlmap` SQL injection (`200 OK`) + path traversal (`../../etc/passwd`).
   - **Built-in False Positives:** Authorized SCCM PowerShell inventory (`svc_sccm`), authorized internal Nessus scanner (`10.20.5.50`), and a marketing newsletter failing DMARC.
5. **False-Positive Tuning & Incident Reporting (`soc/storage.py`)**
   - Toggle or add allowlists in the UI to suppress verified benign noise and quantify alert volume reduction.
   - An allowlist suppresses an alert only if **every** evidence event matches it (plus optional `conditions`), and never if an `unless` pattern (e.g. a download cradle in the decoded PowerShell) fires.
   - Export structured Markdown Incident Investigation Reports (`/api/alerts/<id>/report`) for L2 escalation or ticketing.

---

## Quickstart (Zero Dependencies)

Requires **Python 3.10+** (standard library only — no `pip install` or Docker required):

```bash
cd aegis-soc-l1
python3 server.py
```

Then open **http://127.0.0.1:8440** in your browser.

### Run Automated Tests

```bash
python3 -m unittest discover -s tests -v   # 16 tests, incl. regression tests for every audit fix
```

---

## MITRE ATT&CK Detection Coverage

| Rule ID | Title | Tactic | Technique | Source |
| :--- | :--- | :--- | :--- | :--- |
| `SIG-WIN-001` | Suspicious Encoded PowerShell Execution | Execution | `T1059.001` | Windows Sysmon |
| `SIG-WIN-002` | Potential LSASS Credential Dumping | Credential Access | `T1003.001` | Windows Sysmon |
| `SIG-WIN-003` | Persistence via Scheduled Task / Run Key | Persistence | `T1053.005` | Windows Sysmon |
| `SIG-LIN-001` | SSH Brute Force + Success (Correlation) | Credential Access | `T1110.001` | Linux Auth |
| `SIG-LIN-002` | Linux Interactive Reverse Shell | Execution | `T1059.004` | Linux Auth/Audit |
| `SIG-LIN-003` | Unauthorized Sudo Attempt | Privilege Escalation | `T1548.003` | Linux Auth |
| `SIG-WEB-001` | Web SQL Injection / Path Traversal | Initial Access | `T1190` | Nginx Access |
| `SIG-WEB-002` | High-Rate Web Scan Burst (Correlation) | Reconnaissance | `T1595.003` | Nginx Access |
| `SIG-EML-001` | Suspected Phishing Email | Initial Access | `T1566.001` | Email Gateway |

---

## Additional Documentation

- [SOC L1 Triage Playbooks & Escalation Matrix](docs/PLAYBOOKS.md)

---

## Known Limitations (by design — this is a learning/demo project)

- Telemetry is **simulated**; nothing here has been run against production logs.
- Alerts are independent: the engine does not (yet) group alerts into one incident per host/user, so the "attack chains" are narrative, not automatically linked.
- Rules are regex-based; heavy obfuscation (e.g. string-concatenated `IEX`) will evade them.
- The workbench has no login. It binds to `127.0.0.1`, rejects cross-origin writes and non-localhost `Host` headers, and should never be exposed to a network.
