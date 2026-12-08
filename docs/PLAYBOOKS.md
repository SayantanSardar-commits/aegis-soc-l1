# SOC Level 1 Triage Playbooks & Escalation SOP

## 1. L1 → L2 Escalation Criteria
Escalate immediately to **SOC L2 / Incident Response** when any of the following conditions are confirmed:
- **Confirmed Credential Access** (`SIG-WIN-002` LSASS dump, or `SIG-LIN-001` external SSH brute force ending in successful authentication).
- **Active Post-Exploitation / C2** (`SIG-LIN-002` reverse shell, or decoded PowerShell downloading a second-stage payload from an untrusted external domain).
- **Successful Web Exploitation** (`SIG-WEB-001` returning HTTP `200` with anomalously large response bytes or follow-on outbound shell activity).
- **User Interaction with Phishing** (`SIG-EML-001` confirmed malicious attachment/URL followed by endpoint process execution on the recipient's host).

---

## 2. Playbook: Encoded PowerShell (`SIG-WIN-001`)
1. **De-obfuscate:** Review the auto-decoded UTF-16LE Base64 payload in the AegisSOC-L1 workbench.
2. **Inspect Process Lineage:** Check `parent_process` (`WINWORD.EXE` / `outlook.exe` = high suspicion; `CcmExec.exe` = potential IT automation).
3. **Validate Account & Asset:** Check CMDB enrichment for host role and executing account (`svc_sccm` on `IT-ADMIN-01` vs. standard user workstation `WS-FINANCE-04`).
4. **Decision:**
   - **False Positive:** Confirmed signed SCCM inventory script → Close as FP & enable allowlist `AL-001` (it only suppresses `svc_sccm` runs from `CcmExec.exe` on `IT-ADMIN-01`, and never when the decoded payload contains a download cradle or URL).
   - **True Positive:** Download cradle (`DownloadString` / `IEX`) pointing to `cdn-update-telemetry.xyz` → Escalate to L2 and export Incident Report.

---

## 3. Playbook: SSH Brute Force + Success (`SIG-LIN-001`)
1. **Verify Source IP:** Check Threat Intel enrichment (Tor exit node / GeoIP / ASN).
2. **Confirm Auth Method & Account:** `Accepted password` after repeated failures on `root` or service accounts (`deploy`) is critical; internal `publickey` from corporate subnet is expected.
3. **Pivot in SIEM Log Explorer:** Search `BASTION-01` and `deploy` around the login timestamp for `sudo` failures or reverse-shell commands (`SIG-LIN-002`, `SIG-LIN-003`).
4. **Decision:** Escalate to L2 immediately with compromised account name, source IP, and post-login commands.

---

## 4. Playbook: Web Reconnaissance & Exploitation (`SIG-WEB-001` / `SIG-WEB-002`)
1. **Identify Scanner Ownership:** Check if `src_ip` matches authorized internal scanner `10.20.5.50` (`SCANNER-NESSUS-01`).
2. **Assess Exploitation Impact:** Check HTTP status code and response byte size on SQLi/traversal requests (`200 OK` with `18492` bytes indicates potential data leakage; `403` indicates blocked).
3. **Decision:**
   - Authorized scanner `10.20.5.50` → Close as FP & enable allowlist `AL-002`.
   - External scanner + SQLi `200 OK` → Escalate to L2/AppSec immediately.
