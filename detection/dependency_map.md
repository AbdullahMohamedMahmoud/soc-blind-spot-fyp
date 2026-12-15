# Telemetry Dependency Map (Locked 8-Rule Specification)

This document links each of the **eight locked Wazuh detection rules (`100101` to `100108`)** in the **SOC Detection Blind Spot Identification** FYP to its exact operating system channel, Wazuh parent rule SID, required Event ID or log type, required parsed fields, MITRE ATT&CK technique, and safe local benign canary trigger.

## 1. How Telemetry Blind Spots Impair Specific Rules

A detection blind spot occurs when the Wazuh agent remains reported as `active` on the manager API (`:55000`), yet one of four failure modes disrupts the exact telemetry stream a rule depends on:

1. **Mode 1 (Full Stoppage):** A required local channel stops emitting events (for example `Sysmon64`, `auditd`, or `rsyslog` is stopped or cleared) while the Wazuh agent remains online.
2. **Mode 2 (Partial Field Loss):** Events still arrive, but a required parsed field disappears (authentically tested by disabling Windows Security Event ID 4688 command-line logging via `ProcessCreationIncludeCmdLine_Enabled=0` on Rule `100106`, and excluding `EXECVE` records in Linux `auditd` on Rule `100107`).
3. **Mode 3 (Delayed Delivery):** Endpoint events experience ingestion lag (`manager timestamp - source event time`) exceeding the operational latency threshold due to queue throttling or transport delay.
4. **Mode 4 (Gradual Volume Decline):** Progressive over-broad exclusion misconfigurations in Sysmon XML or Linux `auditd`/`rsyslog` silently drop monitored categories over consecutive windows, verified by live canary alerts dropping to zero.

## 2. Locked 8-Rule Telemetry Dependency Table

| Rule ID | OS and Log Channel | Wazuh Base SID | Event ID / Type | Required Parsed Fields | MITRE ATT&CK | Safe Benign Local Canary (Auto-Cleaned) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `100101` | Windows `Microsoft-Windows-Sysmon/Operational` | `61603` | Sysmon EID `1` (Process Creation) | `data.win.eventdata.image`, `data.win.eventdata.commandLine` | `T1059.001` | `powershell.exe -NoProfile -EncodedCommand <Base64("Write-Output FYP_CANARY_<UUID>")>` |
| `100102` | Windows `Microsoft-Windows-Sysmon/Operational` | `61605` | Sysmon EID `3` (Network Connection) | `data.win.eventdata.image` (`certutil.exe`), `data.win.eventdata.initiated`, `data.win.eventdata.destinationIp` | `T1105` | Local `python -m http.server 18080 --bind 127.0.0.1` + `certutil -urlcache -f http://127.0.0.1:18080/canary_<UUID>.txt` (cleaned via `delete`). |
| `100103` | Windows `Microsoft-Windows-Sysmon/Operational` | `61613` | Sysmon EID `11` (File Create) | `data.win.eventdata.targetFilename` (Startup folder path) | `T1547.001` | Create harmless `fyp_<UUID>.txt` inside Startup folder, immediately remove with `Remove-Item`. |
| `100104` | Windows `Microsoft-Windows-Sysmon/Operational` | `61615` | Sysmon EID `13` (Registry Value Set) | `data.win.eventdata.targetObject` (`HKCU\...\Run`) | `T1547.001` | `reg add` temp `FYP_<UUID>` Run value (`cmd.exe /c exit 0`), immediately remove via `reg delete`. |
| `100105` | Windows `Microsoft-Windows-Sysmon/Operational` | `61650` | Sysmon EID `22` (DNS Query) | `data.win.eventdata.queryName` (`.fyp-canary.invalid`), `data.win.eventdata.image` | `T1071.004` | `Resolve-DnsName -Name "c-<UUID>.fyp-canary.invalid" -Server 127.0.0.1` (RFC 2606 non-routable; replaces Defender-blocked EID 8). |
| `100106` | Windows `Security` | `60103` | Security EID `4688` (Process Creation) | `data.win.eventdata.newProcessName` (`cmd.exe`), `data.win.eventdata.commandLine` | `T1059.003` | `cmd.exe /c echo FYP_4688_<UUID>` (primary Windows Mode 2 partial field-loss test rule). |
| `100107` | Linux `/var/log/audit/audit.log` | `80700` | `auditd` `EXECVE` | `data.audit.key` (`fyp_exec`), `data.audit.exe`, `data.audit.execve.a0` | `T1059.004` | `/bin/echo FYP_AUDIT_<UUID>` (Linux Mode 1 and Mode 2 partial field-loss test rule). |
| `100108` | Linux `/var/log/auth.log` | `5710` / `5712` | `sshd` Authentication | `decoder.name` (`sshd`), `data.srcip`, `data.dstuser` | `T1110.001` | `ssh -o BatchMode=yes -o ConnectTimeout=2 fyp_canary_<UUID>@127.0.0.1` (loopback only). |

## 3. Why Rule 100105 Was Upgraded From Sysmon EID 8 to EID 22

In early planning, Rule 05 targeted Sysmon Event ID 8 (`CreateRemoteThread`). Feasibility testing showed two problems with EID 8: (1) benign `CreateRemoteThread` events occur near zero times per day, making volumetric ML unstable, and (2) running live `CreateRemoteThread` canary code triggers Windows Defender and AMSI quarantine during lab testing or viva demos. Swapping `100105` to **Sysmon Event ID 22 (`DnsQuery`, Wazuh base SID `61650`)** over the RFC 2606 non-routable `.fyp-canary.invalid` domain keeps every canary 100% benign, repeatable, and Defender-safe while preserving strict one-Event-ID-to-one-rule clarity.

## 4. Authentic Mode 2 Partial Field-Loss Mapping

Rather than editing log files artificially after ingestion, Mode 2 partial field loss targets genuine OS-level field omission:

- **Windows (`100106`):** Disabling `ProcessCreationIncludeCmdLine_Enabled` removes `data.win.eventdata.commandLine` immediately from Security Event ID 4688 while EID 4688 records continue arriving. The telemetry health check detects `field_completeness_ratio` dropping to zero on `commandLine` and flags `100106` as impaired.
- **Linux (`100107`):** Adding `auditctl -a exclude,always -F msgtype=EXECVE` strips `data.audit.execve.a*` arguments while `SYSCALL` audit events keep flowing. The telemetry health check flags `100107` as impaired.
- **Recovery Evidence:** Firing the rule's benign canary under the active fault confirms `0` alerts in `wazuh-alerts-4.x-*`; reversing the fault and firing a fresh UUID canary confirms `>= 1` alert, logging verified recovery evidence.
