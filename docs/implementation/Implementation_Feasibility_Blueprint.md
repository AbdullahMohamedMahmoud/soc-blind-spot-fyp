# Semester 2 Technical Feasibility and Implementation Blueprint


## 1. Honest Feasibility Verdict

**Can one student realistically build and evaluate this system on a 16 GB RAM laptop in 10 weeks? Yes, cleanly and safely, as long as five real technical traps caught in this audit are fixed up front.**

Your hardest infrastructure hurdle (`Wazuh-FYP` running `4.14.11` with `wazuh-archives-4.x-*`, 3-day ISM cleanup, and initial custom rules) is already working. Before documenting the architecture in Chapters 2 and 3, however, our engineering audit caught five traps that would have caused memory crashes, Windows Defender locks, or viva problems in Semester 2:

1. **16 GB RAM Crash Risk:** Running a Windows endpoint VM, an Ubuntu VM, and `Wazuh-FYP` all at the same time uses 15.25 to 17.25 GB of RAM and freezes the laptop. **Fix:** Run the Windows and Linux endpoint VMs **sequentially** (never simultaneously) and use Windows 10 Enterprise Eval/LTSC (3.5 GB) instead of a heavier Windows 11 guest.
2. **OpenSearch Heap Oversizing:** The default Wazuh OVA sets OpenSearch JVM heap to `-Xms4g -Xmx4g` inside a 6 GB VM, violating OpenSearch's 50% RAM rule. **Fix:** Pin heap to `-Xms2g -Xmx2g`, keep Hyper-V Dynamic Memory OFF, and stop `wazuh-dashboard` during headless benchmark runs.
3. **Windows Defender Blocking Rule 100105 (Sysmon EID 8):** Running a live `CreateRemoteThread` canary from PowerShell or a custom binary triggers Windows Defender/AMSI quarantine during testing or viva demos. **Fix:** Swap Rule `100105` to **Sysmon EID 22 (`DnsQuery`, base SID `61650`)** matching `.fyp-canary.invalid` (RFC 2606 non-routable).
4. **Mode 2 Partial Field Loss Mismatch:** Windows `ProcessCreationIncludeCmdLine_Enabled=0` removes `CommandLine` from **Windows Security Event ID 4688**, not Sysmon EID 1. **Fix:** Assign Mode 2 cleanly to Rule `100106` (Windows Security 4688) and Rule `100107` (Linux `auditd`).
5. **Fake Gradual Decay in Mode 4:** Filtering noisy benign background folders does not actually blind security rules. **Fix:** Use staged over-broad Sysmon and `auditd` exclusion misconfigurations that progressively silence real monitored categories, proven by live canary alerts dropping to zero.

## 2. Exact 16 GB RAM and Hyper-V Lab Topology

**Mandatory Rule:** Never run the Windows endpoint VM and Ubuntu endpoint VM at the same time. Turn **Hyper-V Dynamic Memory OFF** on all VMs so OpenSearch garbage collection stays stable.

**Table 2.1:** *16 GB RAM Budget and Sequential VM Lab Topology*

| Component | OS / Configuration | Static RAM | Operational Notes and Safety Controls |
| :--- | :--- | :--- | :--- |
| **Host Laptop** | Windows 11 Pro + Python app + browser | 5.5 to 6.0 GB | Runs collector, FastAPI, SQLite, ML scripts, and local web UI. |
| **`Wazuh-FYP` VM** | Wazuh 4.14.11 OVA (`172.19.212.39`) | 4.5 to 5.0 GB | Pin `/etc/wazuh-indexer/jvm.options` to `-Xms2g -Xmx2g`. Stop UI during headless benchmarks (`sudo systemctl stop wazuh-dashboard`); start only for live viva demo. 3-day ISM cleanup already active. |
| **Windows Endpoint VM (Run A)** | Windows 10 Enterprise Eval / LTSC (or stripped Win 10 22H2) | 3.5 GB | Lighter and more stable than a Windows 11 guest. Isolated Hyper-V switch; scoped Defender exclusion strictly on `C:\FYP-Canary`. |
| **Ubuntu Endpoint VM (Run B)** | Ubuntu Server headless (`auditd` + `rsyslog`) | 1.25 GB | Runs only while Windows Endpoint VM is saved or powered off. |

- **Peak RAM (Windows Test Run):** 13.5 to 14.5 GB (safe headroom, no swap thrashing).
- **Peak RAM (Linux Test Run):** 11.25 to 12.25 GB (generous headroom).
- **Why Use Dedicated VMs Instead of Your Daily Host OS:** Toggling Sysmon, Event 4688 auditing, registry Run keys, and event channels on your daily Windows 11 host risks instability or Defender lockouts. Dedicated VMs with Hyper-V Checkpoints give clean 1-click rollback.
- **Viva Demo Switching and Clock-Sync Gate:** Switch between Windows and Ubuntu during your physical viva using Hyper-V `Save-VM` (~5 seconds) and Resume (~8 seconds). Because saving a VM pauses its guest clock (which would trigger false Mode 3 latency alerts on resume), always run a quick time sync after resuming followed by a 120-second collector warm-up discard:
  - Windows: set `MaxPosPhaseCorrection` and `MaxNegPhaseCorrection` to `86400` in `W32Time\Config`, then run `w32tm /config /update` and `w32tm /resync /rediscover`.
  - Linux: run `sudo chronyc makestep`.

## 3. Minimal, Buildable Software Architecture and Python Stack

**Zero-Bloat Stack:** Drop PostgreSQL, React, Docker, Kafka, and NetworkX. Build one lean local Python application using `sqlite3` (built into Python), `FastAPI`, a plain HTML/JS polling dashboard, `requests`, `pandas`, `scikit-learn`, `scipy`, `uvicorn`, and `pytest`.

**Python 3.14.5 Compatibility (Live PyPI Verified):** Official `cp314-win_amd64` binary wheels already exist for `numpy==2.5.5`, `pandas==3.1.2`, `scikit-learn==1.10.0`, `scipy==1.18.1`, and `pydantic-core==2.50.5`, plus pure-Python wheels for `fastapi`, `uvicorn`, `requests`, and `pytest`. Use a dedicated `.venv`, install plain `uvicorn` (skip compiled extras), and run `pip install --only-binary=:all:` for zero compiler errors.

**Table 3.1:** *Six-Module Local Python Project Structure*

| Folder | Key Files | Responsibility |
| :--- | :--- | :--- |
| `src/collector/` | `wazuh_api.py`, `wazuh_indexer.py` | Polls Wazuh Manager API (`:55000`) for agent status and OpenSearch (`:9200`) for 5-minute archive aggregations and canary alerts. |
| `src/adapters/` | `schema.py`, `wazuh.py`, `splunk_elastic.py` | Normalizes live Wazuh telemetry and unit-tested offline Splunk/Elastic JSON exports into one canonical event schema. |
| `src/engine/` | `health_checks.py`, `anomaly_engine.py`, `dependency_risk.py` | Runs deterministic Telemetry Health Checks (Modes 1 to 3), B2 seasonal stats and Hybrid Isolation Forest (Mode 4), rule-dependency mapping, and `[0, 100]` risk scoring. |
| `src/validation/` | `canary_runner.py` | Fires safe UUID-tagged local canaries, polls `wazuh-alerts-4.x-*`, records before/after recovery evidence, and cleans up temp artifacts. |
| `src/storage/` & `src/api/` | `sqlite_db.py`, `app.py`, `static/index.html` | Persists window metrics, blind-spot alerts, risk queue, and recovery logs in `blindspots.db`; serves a clean FastAPI + HTML/JS dashboard. |
| `configs/`, `scripts/`, `tests/` | `rules_map.json`, `assets.json`, `workload_sim.py`, `fault_injector.py`, `benchmark.py`, `test_*.py` | Stores rule-to-telemetry dependencies, asset tiers, reproducible diurnal workload and fault scripts, 3-tier benchmark evaluation, and `pytest` verification. |

### Verified Wazuh 4.14.11 Queries and Latency Calculation

- **Wazuh Manager API (`https://172.19.212.39:55000`):** Authenticate via `POST /security/user/authenticate` for a JWT token, then query `GET /agents?select=id,name,status,lastKeepAlive,os.platform` to confirm the endpoint stays `active` during silent blind spots.
- **OpenSearch REST (`https://172.19.212.39:9200` with VM `root-ca.pem`):** Query bounded 5-minute windows with `size: 0` aggregations on `POST /wazuh-archives-4.x-*/_search` (for Level-0 telemetry health without straining the 2 GB heap) and `POST /wazuh-alerts-4.x-*/_search` (for canary recovery verification).
- **Verified Delivery Latency Formula (Mode 3):** Compute `ingest_delay_sec` as manager index `timestamp` minus endpoint generation time:
  - Windows: `parse(timestamp) - parse(data.win.system.systemTime)` (both UTC ISO-8601).
  - Linux `auditd`: `parse(timestamp) - float(regex(full_log, "msg=audit\\((\\d+\\.\\d+):"))`.
  - Linux `auth.log`: keep Ubuntu's default `rsyslog` RFC-3339 timestamp format so UTC offsets remain explicit.
- **Offline Splunk and Elastic JSON Adapter (No Extra Live VMs):** `src/adapters/splunk_elastic.py` maps exported Splunk JSON (`_time`, `_indextime`, `host`, `EventCode`, `CommandLine`) and Elastic JSON (`@timestamp`, `event.ingested`, `host.name`, `event.code`, `process.command_line`) into the exact same canonical schema used by Wazuh. Unit tests in `pytest` verify identical missing-field detection, delay math, and impaired-rule alerts across all three SIEM formats.

## 4. Locked 8 Detection Rules, Dependencies and Safe Benign Canaries

Aligned directly with your existing repository rules `100101` to `100104`, swapping fragile Sysmon EID 8 (`100105`) to Sysmon EID 22, and adding `100106` to `100108` for Windows Security 4688 and Linux (`auditd` and `auth.log`). All 8 canaries use zero malware and zero external URLs.

**Table 4.1:** *Locked 8 Wazuh Detection Rules, Required Telemetry and Safe Local Canaries*

| Rule ID | OS and Channel (Base SID) | Required Event ID and Fields | ATT&CK | Safe Benign Local Canary Command (With Auto-Cleanup) |
| :--- | :--- | :--- | :--- | :--- |
| `100101` | Win Sysmon (`61603`) | EID 1: `image`, `commandLine` | `T1059.001` | `powershell.exe -NoProfile -EncodedCommand <Base64("Write-Output FYP_CANARY_<UUID>")>` |
| `100102` | Win Sysmon (`61605`) | EID 3: `image` (`certutil.exe`), `initiated`, `destinationIp` | `T1105` | Local `python -m http.server 18080 --bind 127.0.0.1` plus `certutil -urlcache -f http://127.0.0.1:18080/canary_<UUID>.txt` (cleanup via `certutil -urlcache -f ... delete`). |
| `100103` | Win Sysmon (`61613`) | EID 11: `targetFilename` (Startup folder) | `T1547.001` | Create harmless `fyp_<UUID>.txt` in Startup folder, immediately delete via `Remove-Item`. |
| `100104` | Win Sysmon (`61615`) | EID 13: `targetObject` (`HKCU\...\Run`) | `T1547.001` | Add temp `FYP_<UUID>` value (`cmd.exe /c exit 0`) under HKCU Run via `reg add`, immediately delete via `reg delete`. |
| `100105` *(Swapped)* | Win Sysmon (`61650`) | EID 22 (`DnsQuery`): `queryName` (`.fyp-canary.invalid`), `image` | `T1071.004` | `Resolve-DnsName -Name "c-<UUID>.fyp-canary.invalid" -Server 127.0.0.1 -ErrorAction SilentlyContinue` (replaces Defender-blocked EID 8). |
| `100106` *(New)* | Win Security (`60103`) | EID 4688: `newProcessName` (`cmd.exe`), `commandLine` | `T1059.003` | `cmd.exe /c echo FYP_4688_<UUID>` (primary Windows Mode 2 partial field-loss rule). |
| `100107` *(New)* | Linux `auditd` (`80700`) | `EXECVE`: `data.audit.key` (`fyp_exec`), `exe`, `execve.a0` | `T1059.004` | `/bin/echo FYP_AUDIT_<UUID>` (Linux Mode 1 and Mode 2 target). |
| `100108` *(New)* | Linux `auth.log` (`5710`/`5712`) | `sshd`: `data.srcip`, `data.dstuser` | `T1110.001` | `ssh -o BatchMode=yes -o ConnectTimeout=2 fyp_canary_<UUID>@127.0.0.1` (loopback only). |

**Canary Safety and Recovery-Evidence Loop:** On the isolated Windows 10 VM only, exclude `C:\FYP-Canary` in Defender (`Add-MpPreference`) and ensure Sysmon XML logs `127.0.0.1` for `certutil.exe` and `.fyp-canary.invalid` for EID 22. For each recovery check: (1) trigger a UUID-tagged canary during the active fault and poll `wazuh-alerts-4.x-*` for 20s to confirm `hits == 0`; (2) restore telemetry, wait 10s, trigger a fresh UUID canary, and confirm `hits >= 1` to store structured **recovery evidence** in SQLite; (3) delete temp artifacts.

## 5. Exact Reversible Fault Injections and Diurnal Baseline Plan

### Reversible Fault Commands (Wazuh Agent Stays `active` Throughout)

- **Mode 1 (Full Stoppage):** Windows `wevtutil sl Microsoft-Windows-Sysmon/Operational /e:false` (or `Stop-Service Sysmon64`) while `WazuhSvc` stays running; Linux `sudo auditctl -D` or `sudo systemctl stop rsyslog` while `wazuh-agent` stays `active`. Reversed with `/e:true`, `Start-Service Sysmon64`, `sudo augenrules --load`, or `start rsyslog`.
- **Mode 2 (Authentic Partial Field Loss):** Windows (`100106` EID 4688) toggles `ProcessCreationIncludeCmdLine_Enabled` to `0` via `reg add` (takes effect immediately with no reboot; EID 4688 still arrives but `commandLine` vanishes); Linux (`100107` `auditd`) runs `sudo auditctl -a exclude,always -F msgtype=EXECVE` (drops command arguments while `SYSCALL` continues). Reversed by setting `/d 1` or `auditctl -d`.
- **Mode 3 (Delayed Delivery Without Agent Disconnects):** Pre-set `<client_buffer><events_per_second>5</events_per_second><queue_size>10000</queue_size></client_buffer>` and restart the agent before starting the experiment so there is no restart blip. Fire a controlled benign burst (600 local `cmd.exe /c exit 0` or Linux `logger` events over 10s) to build repeatable 60 to 120s real ingest lag while polling `GET /agents` to confirm `status == "active"`.
- **Mode 4 (Gradual Detection-Impacting Decay):** Windows applies staged over-broad misconfigured Sysmon configs (`sysmon64.exe -c sysmon_stage{1,2,3}.xml`): Stage 1 (~30% drop) excludes EID 22 and 13 (blinding `100105`, `100104`), Stage 2 (~60% drop) adds EID 11 and 3 excludes (blinding `100103`, `100102`), and Stage 3 (~85% drop) adds an over-broad `\Windows\System32\` EID 1 exclude (blinding `100101`). Linux progressively removes active `auditctl` watch/syscall rules and lowers `rsyslog` `imuxsock` `RateLimit.Burst` (`50` to `10` to `2`). Firing all 8 canaries at Stages 1 to 3 proves genuine progressive detection loss.
- **Benign Control Shifts (Must Not Alert):** (1) Quiet idle hours (pause workload generator while field completeness stays 100% and delay stays under 2s); (2) Scheduled backup/patch burst (`robocopy` or `tar`); (3) Planned maintenance window registered in SQLite.

### Anti-Circular Compressed Diurnal Baseline and Leakage-Free Splits

- **Windowing and Noisy Diurnal Workload:** Use 5-minute tumbling windows per `(host, channel)`. To avoid circular sine-wave simplicity, `workload_sim.py` runs 2-hour virtual days (24 five-minute slots representing hours `00` to `23`) with non-stationary rate multipliers, Poisson arrival jitter, and random benign admin bursts. One unattended 24-hour weekend capture per OS yields **12 virtual days** (288 windows per channel).
- **Uncompressed Real-Time Sanity Check:** Run one uncompressed 8 to 12 hour clean stability capture to confirm benign false-positive rates hold without time compression, and document time compression honestly as a controlled lab limitation.
- **Run-Disjoint Chronological Splits:** Train strictly on Virtual Days 1 to 7 (168 clean windows/channel); tune B2 Z-score and Isolation Forest thresholds on Virtual Days 8 to 9 plus validation faults targeting benign `FPR <= 5%`; evaluate on held-out Virtual Days 10 to 12 plus **3 independent live VM fault captures per mode**, running **5 ML random seeds (`42` to `46`) offline in Python** over those saved captures.

## 6. Three-Tier Benchmark and Risk-Scoring Validation Plan

### Decoupled Architecture and Fair Three-Tier Baselines

- **Baseline 1 (Native SOC Baseline):** Native Wazuh agent heartbeat rules (Rule `504` disconnected / Rule `506` stopped) plus a static global volume threshold (`< 20%` of baseline mean).
- **Baseline 2 (Statistical Baseline):** Deterministic **Telemetry Health Checks** (Modes 1, 2, 3) plus a seasonal rolling Z-score / EWMA volume detector.
- **Proposed Hybrid System:** The exact same deterministic **Telemetry Health Checks** (Modes 1, 2, 3) plus Unsupervised **Isolation Forest** (`n_estimators=100`, 2-window confirmation) trained on **5 volume and composition features**: `log1p(count)`, `ratio_to_slot_median`, `ewma_drop_ratio`, `slope_6w`, and `event_id_entropy`. Keeping field completeness and ingest latency inside deterministic health checks prevents double-counting, avoids overfitting on 168 windows, and cleanly isolates where ML improves on B2 during Mode 4 gradual decay and benign shifts.

### Core Evaluation Metrics and Transparent Risk Formula

Evaluation covers all seven contributions: (1) Precision, Recall, and F1 (macro and per-mode); (2) Benign-Shift FPR (target `<= 5%`) plus uncompressed 8 to 12h FPR; (3) Mean Time to Detect (minutes); (4) Impaired-rule identification exact-match rate plus rule-level Precision and Recall; (5) Risk-rank alignment (Spearman's rho, Kendall's tau, and weight sensitivity check); (6) Canary recovery-evidence success rate (%); and (7) Host CPU % and RAM MB overhead.

The asset-aware risk score is bounded strictly in `[0, 100]`:
`Risk = 100 * (0.30 * S + 0.30 * R + 0.25 * A + 0.15 * P)`
where `S` is impairment severity (`1.0` full stoppage, `0.8` missing field, `0.6` >50% drop or latency breach, `0.4` moderate drift), `R` is affected rule criticality (`0.7 * max(wazuh_level / 15) + 0.3 * (impaired_rules / total_host_rules)`), `A` is asset tier (`1.0` Tier 1 Core Server, `0.7` Tier 2 App/Auth, `0.4` Tier 3 Workstation, modeled via asset metadata), and `P` is persistence (`min(1.0, active_impaired_minutes / 60)`). Risk bands are `0-39` Low, `40-59` Medium, `60-79` High, and `80-100` Critical.

**Chapter 3 External Risk Validation (Aligned to APU IR Rubric):** Include 8 to 10 blind-spot priority vignettes inside your mandatory Chapter 3 questionnaire (`n >= 30` respondents across cybersecurity practitioners, academics, and final-year security specialists, reporting active SOC practitioners as a dedicated subgroup) plus `n >= 3` SOC practitioner/supervisor interviews. Compare formula outputs empirically against respondent median rankings using Spearman's rho, Kendall's tau, and weight sensitivity testing (without promising a fixed rho number in advance).

## 7. Thin-Slice-First 10-Week Semester 2 Build Plan (May to Mid-July 2027)

**Table 7.1:** *Week-by-Week Semester 2 Build and Evaluation Schedule*

| Week | Focus | Concrete Deliverable |
| :--- | :--- | :--- |
| **Week 1** | Lab and Rules Lock | Tune `Wazuh-FYP` OpenSearch heap to `2g`; verify `100101-100104`, swap `100105` to Sysmon EID 22, add `100106-100108`; update `dependency_map.md`; provision Win 10 Eval (3.5 GB) and Ubuntu (1.25 GB) with Checkpoints; lock SQLite schema. |
| **Week 2** | **Thin Vertical Slice** | Complete end-to-end loop on one slice: Security EID 4688 (`100106`) -> Mode 2 `commandLine` fault -> Health Check -> Risk Score -> Canary verify -> SQLite -> Dashboard row. |
| **Week 3** | Health Engine, Adapter and Win Capture | Finish Modes 1 to 3 checks across all 4 channels plus unit-tested offline Splunk/Elastic JSON Adapter. Run unattended 24h Windows diurnal capture over Weekend 3. |
| **Week 4** | Linux Capture and ML Engine | Run unattended 24h Linux diurnal capture over Weekend 4 plus one 8 to 12h uncompressed stability run. Train and calibrate leakage-free B2 and 5-feature Isolation Forest. |
| **Week 5** | Dependency Mapper, Risk and Canaries | Finish 8-rule dependency map, `[0, 100]` risk scorer, and automated benign canary runner (`100101-100108`) with recovery-evidence logging. |
| **Week 6** | Dashboard and Code Freeze | Finish FastAPI + plain HTML/JS dashboard (alerts, impaired rules, risk queue, manual remediation guide, recovery log) and freeze codebase. |
| **Week 7** | Full Benchmark Runs | Run 3 live VM captures per mode (Windows first, then Linux); run B1 vs. B2 vs. Hybrid across 5 offline ML seeds (`42-46`); archive raw CSVs. |
| **Week 8** | Statistical Analysis | Compute all 7 metrics, Spearman/Kendall risk validation, failure analysis, and monochrome dissertation tables/charts. |
| **Week 9** | Thesis and Repo Finalization | Complete Semester 2 chapters, verify reproduction scripts and README, push final code and docs to GitHub. |
| **Week 10** | Submission and Physical Viva | Submit final report and source code (~21 July 2027); record backup demo video; rehearse live viva + VM switch (~26 July 2027). |

## 8. Scope Simplifications to Lock BEFORE Writing Chapters 2 and 3

Locking these eight decisions right now ensures your Investigation Report matches 100% what you actually build in Semester 2:

1. **Use "telemetry health checks" and "recovery evidence":** Replace "rule-based checks" (so it never blurs with SIEM detection rules) and replace "proof of recovery" with "recovery evidence" in Chapter 1 and FYPBank.
2. **State sequential endpoint testing openly:** Describe the 16 GB lab honestly as sequential Windows and Linux campaigns sharing one `Wazuh-FYP` manager rather than claiming simultaneous multi-VM clusters.
3. **Swap Sysmon EID 8 to Sysmon EID 22 (`DnsQuery`):** Update Rule `100105` and `detection/dependency_map.md` now so you never promise a Defender-blocked `CreateRemoteThread` canary.
4. **Trim unused tools from the tech stack:** Remove PostgreSQL, React, Docker, Kafka, NetworkX, and deep learning from `FYP_BRIEF.md` and Chapters 2 to 3; commit cleanly to Python, SQLite, FastAPI, plain HTML/JS, and scikit-learn Isolation Forest.
5. **Keep Splunk and Elastic strictly as an offline unit-tested JSON Adapter:** Clearly document that live evaluation runs on Wazuh 4.14.11 while cross-SIEM portability is demonstrated through unit-tested Splunk/Elastic export fixtures.
6. **Keep sparse events out of volumetric ML:** Assign Isolation Forest strictly to high-frequency channels for Mode 4 gradual decay; sparse channels rely on deterministic health checks and canaries.
7. **Exclude automated SOAR self-healing and production rollout:** Deliver prioritized manual remediation steps plus benign canary recovery verification only.
8. **Frame Chapter 3 survey and diurnal replay honestly:** Target `n >= 30` cybersecurity survey respondents (with an explicit active SOC subgroup) plus `n >= 3` SOC interviews per APU IR Guidelines, and describe time-compressed noisy diurnal simulation plus an 8 to 12h uncompressed check transparently.

## 9. Supervisor Feasibility QA Summary

- **Team Dispatched:** `method-architect` (`inherit`), `lab-engineer` (`inherit`), and `academic-critic` (`inherit`), plus 1 parallel delta revision round -> Final Verdict: **`PASS`**.
- **Top Live-Verified Engineering Catches:** Caught simultaneous-VM OOM (15.25 to 17.25 GB) and OpenSearch `4g` heap violation; added live-verified Windows `w32tm` + Linux `chronyc` post-resume clock-sync gate; caught Defender/AMSI block on Sysmon EID 8 and live-verified `certutil -urlcache -f` syntax; fixed Mode 2 EID 4688 vs. Sysmon EID 1 mapping; redesigned Mode 4 to genuinely blind live canaries; decoupled 5-feature Isolation Forest from Modes 2 and 3; and verified all Python 3.14.5 `cp314-win_amd64` PyPI binary wheels.
