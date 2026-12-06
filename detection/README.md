# Detection Rules & Telemetry Dependency Map (Draft)

> Part of the Final Year Project **"SOC Detection Blind Spot Identification"**.
> **Status: DRAFTS. Not yet tested** — no rule engine is installed on this PC
> yet (that step needs the user). These files are a reviewable starting set.
> Date: 2026-12-06. Scope: **defensive lab only** (Wazuh SIEM + Windows Sysmon).

## What is in this folder

```
detection/
├── README.md             <- this file
├── dependency_map.md     <- rule -> telemetry -> blind-spot map (the core artefact)
└── rules/
    ├── 01_process_creation_encoded_powershell.yml
    ├── 02_network_connection_certutil_download.yml
    ├── 03_file_event_startup_folder_write.yml
    ├── 04_registry_set_run_key_persistence.yml
    └── 05_create_remote_thread_injection.yml
```

## The five starter rules

Each rule is a real [Sigma](https://sigmahq.io) rule and depends on a **different**
Sysmon Event ID, so the FYP can show a clean one-to-one "this telemetry stops →
this rule goes blind" story.

| # | Rule title | Sysmon Event ID | Sigma logsource category |
|---|---|---|---|
| 01 | Encoded PowerShell Command Execution | 1 (Process Creation) | `process_creation` |
| 02 | Certutil Initiated Outbound Network Connection | 3 (Network Connection) | `network_connection` |
| 03 | File Written To Startup Folder | 11 (File Create) | `file_event` |
| 04 | Registry Run Key Persistence Set | 13 (Registry Value Set) | `registry_set` |
| 05 | Remote Thread Created In Another Process | 8 (CreateRemoteThread) | `create_remote_thread` |

These are well-known, documented detection ideas (LOLBin downloads, autostart
persistence, process injection) chosen because they are simple, lab-safe and
each maps cleanly to one telemetry source. The rules contain **detection logic
only** — no exploit or attack instructions.

## Why these rules are written this way

- **Sigma format** was confirmed against the official Sigma specification: each
  rule has `title`, `id` (a UUID), `status`, `description`, `references`,
  `logsource` (`product: windows` + a `category`), `detection` (a `selection`
  plus a `condition`), `level` and `tags`. YAML uses 4-space indentation,
  lowercase keys and single-quoted strings, as the spec requires.
- **Sysmon field names** (`Image`, `CommandLine`, `Initiated`, `TargetFilename`,
  `TargetObject`, `SourceImage`) and the **logsource category** that maps to each
  Sysmon Event ID were taken from live SigmaHQ rules and Microsoft's Sysmon docs
  (see "Verification" below), not from memory.

## How these will be tested later (not done yet)

No engine is installed, so nothing here has been run. Planned verification, in
order of preference:

1. **Syntax / schema check** — install `sigma-cli` (pySigma) and run
   `sigma check detection/rules/` to confirm every rule parses and matches the
   Sigma schema.
2. **Convert to the target SIEM** — use pySigma with the Wazuh/OpenSearch
   backend (`sigma convert -t ...`) to turn each rule into a Wazuh query, then
   load it into the lab Wazuh manager.
3. **Fire a controlled test** — in the isolated lab, trigger each behaviour with
   a benign, authorised action (e.g. run `powershell -EncodedCommand`, write a
   dummy file to the Startup folder) and confirm the matching rule alerts.
4. **Blind-spot test** — stop/alter the relevant Sysmon Event ID (per
   `dependency_map.md`) and confirm the dependent rule stops firing. This is the
   actual FYP experiment.

Until step 1 is run, treat these as **drafts that still need engine validation.**

## Verification — what was confirmed vs. not yet verified

**Confirmed against documentation (quoted, not recalled):**

- Sigma rule structure, required/optional sections and YAML conventions —
  [Sigma Rules Specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html).
- Sysmon logs to the Windows event log and covers process creation, network
  connections and file/registry changes; Event ID 1 = Process Create, Event ID 3
  = Network Connect —
  [Microsoft Sysmon docs](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
- Field names and the logsource category per Sysmon Event ID were taken from
  live SigmaHQ rules: `create_remote_thread` uses `SourceImage`/`TargetImage`;
  `file_event` uses `TargetFilename`/`Image`; `registry_set` uses
  `TargetObject`/`Details`; `network_connection` uses `Image`/`Initiated`
  (SigmaHQ `rules/windows/...` on GitHub).
- ATT&CK technique IDs used: **T1059.001** (PowerShell), **T1105** (Ingress Tool
  Transfer), **T1547.001** (Registry Run Keys / Startup Folder), **T1055**
  (Process Injection) — all are real, published ATT&CK techniques and each is
  linked in its rule's `references`.

**NOT yet verified (honest gaps):**

- **No rule has been run through any engine.** Syntax, field mapping and whether
  each rule actually fires are all unconfirmed until `sigma-cli` / pySigma and
  the Wazuh lab are set up.
- **The exact Wazuh conversion** (field mapping, channel name in the Wazuh
  ruleset, decoder behaviour) is not verified; the `Microsoft-Windows-Sysmon/Operational`
  channel name is standard but the Wazuh-side mapping must be checked at build.
- **UUIDs in each rule's `id`** are freshly generated placeholders. They are
  syntactically valid but are not registered anywhere; regenerate if a rule is
  later contributed upstream.
- **ATT&CK tactic tags** (e.g. `attack.execution`, `attack.persistence`) follow
  the SigmaHQ convention but the tactic-to-technique pairing should be
  re-checked against the current ATT&CK matrix before the final report.
- **No sub-technique precision claimed beyond the four IDs above.** Where a more
  specific sub-technique was uncertain, the broader technique was used or the tag
  was left off rather than guessed (e.g. Rule 05 uses `attack.t1055` rather than
  asserting a specific injection sub-technique).

Nothing in these files should be cited as a tested result until the steps above
are run and their output is saved as evidence.
