# Telemetry Dependency Map (Draft)

> Core artefact of the **SOC Detection Blind Spot Identification** FYP.
> It links each detection rule to the one Sysmon telemetry source it needs, so
> the system can say: *"if this telemetry stops, these specific rules go blind."*
> Status: **draft, not yet tested** (no rule engine installed). Date: 2026-12-06.

## How to read this

Each rule depends on exactly one Sysmon Event ID. Sysmon writes all of these
events to a single Windows event channel, **`Microsoft-Windows-Sysmon/Operational`**,
and the Wazuh agent forwards that channel to the Wazuh manager. A "blind spot"
appears when a required Event ID stops arriving (full stoppage), arrives without
a required field (partial field loss), arrives late (delay), or declines in
volume (gradual decline). When that happens, the rule that depends on it can no
longer fire — it is blind.

## Rule → telemetry dependency table

| Rule file | Rule title | Needs Sysmon Event ID | Sysmon event name | Log source / channel | Key field(s) the rule reads | Blind spot if this telemetry stops |
|---|---|---|---|---|---|---|
| `rules/01_process_creation_encoded_powershell.yml` | Encoded PowerShell Command Execution | **1** | Process Creation | `Microsoft-Windows-Sysmon/Operational` (via Wazuh agent) | `Image`, `CommandLine` | Rule 01 goes blind: encoded-PowerShell execution is no longer detected. |
| `rules/02_network_connection_certutil_download.yml` | Certutil Initiated Outbound Network Connection | **3** | Network Connection | `Microsoft-Windows-Sysmon/Operational` (via Wazuh agent) | `Image`, `Initiated` | Rule 02 goes blind: certutil download attempts are no longer detected. |
| `rules/03_file_event_startup_folder_write.yml` | File Written To Startup Folder | **11** | File Create | `Microsoft-Windows-Sysmon/Operational` (via Wazuh agent) | `TargetFilename` | Rule 03 goes blind: Startup-folder persistence writes are no longer detected. |
| `rules/04_registry_set_run_key_persistence.yml` | Registry Run Key Persistence Set | **13** | Registry Value Set | `Microsoft-Windows-Sysmon/Operational` (via Wazuh agent) | `TargetObject` | Rule 04 goes blind: Run-key persistence changes are no longer detected. |
| `rules/05_create_remote_thread_injection.yml` | Remote Thread Created In Another Process | **8** | CreateRemoteThread | `Microsoft-Windows-Sysmon/Operational` (via Wazuh agent) | `SourceImage` | Rule 05 goes blind: process-injection remote threads are no longer detected. |

## Field-level (partial) blind spots

The map is not only about a whole Event ID stopping. A source can still send
events while a **required field** is dropped by a misconfiguration. Because each
rule above names the field(s) it reads, the system can also map a partial gap:

- If Event ID 1 arrives but `CommandLine` is empty/stripped → Rule 01 is impaired
  even though process-creation events still flow.
- If Event ID 3 arrives but `Initiated` is missing → Rule 02 cannot tell inbound
  from outbound and is impaired.
- If Event ID 13 arrives but `TargetObject` is missing → Rule 04 cannot match the
  Run-key path and is impaired.

This field-level view is what separates this project from a simple "agent is
offline" check: a source can look alive and still leave a rule blind.

## Summary: one Event ID, one rule (by design)

| Sysmon Event ID | Rules impaired if it stops |
|---|---|
| 1 (Process Creation) | Rule 01 |
| 3 (Network Connection) | Rule 02 |
| 8 (CreateRemoteThread) | Rule 05 |
| 11 (File Create) | Rule 03 |
| 13 (Registry Value Set) | Rule 04 |

Each rule deliberately depends on a **different** Event ID so the blind-spot
story is one-to-one and easy to demonstrate in the lab.
