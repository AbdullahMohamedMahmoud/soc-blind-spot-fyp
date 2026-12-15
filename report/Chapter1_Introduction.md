# Chapter 1: Introduction


## 1.1 Introduction

Organizations rely on Security Operations Centers (SOCs) to monitor their computers, servers, and network devices for cyberattacks and to respond quickly when an incident occurs (Vielberth et al., 2020). At the center of most SOC operations is a Security Information and Event Management (SIEM) platform. A SIEM collects security logs, also known as telemetry, from endpoints across the network, organizes those records into structured fields, and runs detection rules to alert analysts when suspicious activity takes place (Kent & Souppaya, 2006; Vielberth et al., 2020). Because detection rules depend directly on incoming logs, a SOC can only detect attacks if the required telemetry arrives reliably, on time, and with all expected fields intact (Skopik et al., 2022).

In practice, security teams face a quiet and dangerous issue known as a detection blind spot. A detection blind spot occurs when a SOC appears healthy and shows endpoints as online, yet specific security logs have stopped arriving or become incomplete, causing detection rules to fail silently (Skopik et al., 2022). These failures can result from ordinary operational problems, such as system updates, broken logging policies, parser changes, or overloaded log pipelines. They can also be caused deliberately by attackers who disable or tamper with host logging to hide their tracks, which reduces visibility across MITRE ATT&CK techniques (Al-Sada et al., 2024; Skopik et al., 2022). Because SOC analysts already deal with heavy alert fatigue from high numbers of false alarms (Alahmadi et al., 2022), a lack of alerts is often mistaken for normal, safe network activity rather than a broken monitoring pipeline.

Solving silent monitoring failures supports United Nations Sustainable Development Goal 9 (SDG 9): *Industry, Innovation and Infrastructure*, which focuses on building resilient infrastructure and promoting practical innovation (United Nations General Assembly, 2015). Digital systems and security monitoring platforms are a core part of modern organizational infrastructure. When a SOC has hidden blind spots, that infrastructure becomes fragile because security controls can fail without warning. In line with the project title, *A Resilient Security Monitoring System for Identifying Detection Blind Spots in SOC Infrastructure*, this study strengthens security infrastructure by building a resilient monitoring system that detects telemetry failures early, maps which detection rules are impaired, scores the risk, and produces verified recovery evidence after a fix.

## 1.2 Problem Background

Current SIEM health monitoring tools mostly check simple technical signals, such as whether an endpoint agent is still connected, whether a service is running, or whether total log volume drops below a fixed threshold (Kent & Souppaya, 2006; Skopik et al., 2022; Vielberth et al., 2020). While these checks are useful for spotting a completely offline machine, they underperform in real SOC environments where workloads change throughout the day, logs pass through multiple processing stages, and attackers actively try to avoid detection. Based on existing research and operational practice, five clear problem statements motivate this project.

**Problem Statement 1: A SOC can appear healthy while it is actually blind.** Security log pipelines involve several separate steps, from generating events on an endpoint to collecting, forwarding, and indexing them in the SIEM (Kent & Souppaya, 2006). Because these stages are loosely connected, an endpoint agent can stay online and keep sending normal heartbeat signals even after a key local log channel stops working (Skopik et al., 2022). In environments monitored by platforms such as Wazuh, an agent may remain marked as active while critical sources such as Windows Sysmon, Windows Security Event ID 4688, or Linux `auditd` stop producing security records (Vielberth et al., 2020; Winkler & Sharma, 2025). As a result, analysts trust a dashboard that looks green even though visibility has been lost.

**Problem Statement 2: Detection rules fail silently when their required telemetry goes missing or loses key fields.** Detection rules do not work simply because a host is connected. Research on Wazuh shows that effective threat detection relies directly on the endpoint logging channels configured on each host (Winkler & Sharma, 2025), as well as healthy parsing pipelines that extract fields like command-line arguments, process chains, and user accounts (Kent & Souppaya, 2006). If a policy change drops a required field or a parser fails, the detection rule stays enabled in the SIEM but quietly stops catching attacks without raising any error (Skopik et al., 2022). Studies of signature-based intrusion detection rulesets also show that routine rule updates and alert suppression can gradually weaken actual coverage while rules still appear active on paper (Vermeer et al., 2022).

**Problem Statement 3: Existing agent heartbeats and fixed volume thresholds miss partial and gradual telemetry decay or create excessive false alarms.** Basic heartbeat checks and static volume cutoffs struggle to detect missing fields, delayed log delivery, or a slow drop in event volume over time (Skopik et al., 2022). Attackers can exploit this weakness using MITRE ATT&CK Defense Evasion techniques such as *Impair Defenses* (`T1562`) and *Indicator Removal* (`T1070`), or the Impact technique *Service Stop* (`T1489`), to quiet specific logs while keeping the machine online; tracking which techniques remain detectable requires structured telemetry-to-technique mapping (Al-Sada et al., 2024). On the other hand, setting static thresholds too strictly causes frequent false alarms during normal quiet periods such as nights and weekends, adding to analyst alert fatigue (Alahmadi et al., 2022; Vielberth et al., 2020). Although deep-learning log anomaly models such as DeepLog (Du et al., 2017) have been studied, empirical evaluations show that deep models require heavy computing resources and lose accuracy easily under data contamination, window changes, 1–5% log noise, and imbalanced data (Le & Zhang, 2022). A more practical solution is a hybrid design that combines deterministic telemetry health checks for explicit failures with a lightweight unsupervised machine learning algorithm, specifically Isolation Forest (Liu et al., 2008, 2012), to spot gradual or time-dependent drops without excessive false alarms.

**Problem Statement 4: The SOC cannot easily see which detection rules a telemetry gap breaks, or how high the security risk is.** When standard SIEM health alerts do trigger, they usually only report a host name, agent ID, or general drop in log volume. They rarely identify the exact detection rules and MITRE ATT&CK techniques that have gone blind (Al-Sada et al., 2024; Skopik et al., 2022). They also rarely rank the gap based on how important the affected machine is, leaving security engineers without a clear order for what to fix first (Vielberth et al., 2020). Losing security logs on a critical server carries far greater risk than a temporary drop on a low-priority workstation.

**Problem Statement 5: After a fix is applied, administrators lack reliable recovery evidence confirming that detection truly returned.** When an administrator restarts a log agent or repairs a policy, teams normally assume monitoring is working again as soon as raw logs begin flowing. However, evaluations of Wazuh using structured adversary emulation show that confirming whether detection rules actually fire requires active end-to-end testing across the logging and rule pipeline, rather than relying on raw log counts alone (Winkler & Sharma, 2025). Without safe before-and-after recovery checks, hidden parsing or rule issues can remain unresolved after a ticket is closed.

## 1.3 Project Aim

To develop a resilient Wazuh-based security monitoring system, supported by a portable telemetry adapter, that combines deterministic telemetry health checks and unsupervised Isolation Forest machine learning to identify detection blind spots, map impaired detection rules, score asset-based risk, and produce verified recovery evidence in SOC infrastructure.

## 1.4 Objectives

Each objective below is designed as a direct, measurable solution to the five problem statements outlined in Section 1.2:

1. **Objective 1 (Addresses Problem Statements 1 and 2):** To investigate and categorize the main causes of SOC detection blind spots (full stoppage, partial field loss, delayed delivery, and gradual telemetry decline) and build a structured rule-dependency map linking Windows (Sysmon Event IDs 1, 3, 11, 13, and 22 plus Security Event ID 4688) and Linux (`auditd` and `auth.log`) telemetry sources and required fields to eight representative Wazuh detection rules and their MITRE ATT&CK techniques.
2. **Objective 2 (Addresses Problem Statements 2 and 3):** To design and build a hybrid monitoring engine on Wazuh, backed by a portable telemetry adapter for cross-SIEM schema compatibility, that combines deterministic telemetry health checks (for full stoppages, missing required fields, and ingestion delays) with an unsupervised Isolation Forest model (using diurnal volume and composition features for gradual decline) to detect degraded telemetry and automatically pinpoint the exact detection rules that are impaired.
3. **Objective 3 (Addresses Problem Statement 4):** To design and implement an asset-aware risk-scoring method that calculates and ranks the security impact of each detected blind spot on a 0 to 100 scale using impairment severity, affected rule criticality, asset tier, and persistence, and validate the resulting rankings against priority rankings gathered from cybersecurity practitioners and supervisors.
4. **Objective 4 (Addresses Problem Statement 5):** To develop a before-and-after recovery validation module using safe, benign local canary triggers that confirms whether the tested ingestion, parsing, and rule-firing pipeline returns to its baseline after remediation and logs structured recovery evidence.
5. **Objective 5 (Validates Solutions Across Problem Statements 1 to 5):** To evaluate the system in an isolated virtualized Wazuh lab across controlled fault-injection and normal workload-change scenarios using a three-tier benchmark comparing native Wazuh heartbeats with fixed thresholds (Baseline 1), telemetry health checks with seasonal rolling statistics (Baseline 2), and the hybrid Isolation Forest system, measuring Precision, Recall, F1-score, benign False Positive Rate (targeting ≤ 5%), Mean Time to Detect (MTTD), exact impaired-rule identification rate (with rule-level Precision and Recall), risk-ranking alignment (Spearman's rho and Kendall's tau), and canary recovery-evidence pass rate (%).

Table 1.1 shows the direct relationship between the five problem statements and the five project objectives.

**Table 1.1:** *Alignment Between Problem Statements and Project Objectives*

| Problem Statement | Core Issue in Current SOC Monitoring | Corresponding Objective (Solution) | Measurable Outcome |
| :--- | :--- | :--- | :--- |
| **PS 1** | A SOC can look healthy while specific security logs silently stop arriving. | **Objective 1** | Structured 4-class blind-spot taxonomy and rule-dependency map covering 8 Wazuh rules across Windows and Linux. |
| **PS 2** | Detection rules stay enabled but fail silently when logs or required fields drop. | **Objectives 1 and 2** | Automated mapping from missing or degraded channels and fields to exact impaired detection rules and ATT&CK techniques. |
| **PS 3** | Native heartbeats and fixed volume thresholds miss partial or gradual decay or trigger high false alarms. | **Objective 2** | Working hybrid engine (deterministic telemetry health checks + Isolation Forest + portable adapter) catching gradual decay with low false positives. |
| **PS 4** | SOC teams cannot see which rules are impaired or prioritize gaps by asset risk. | **Objective 3** | Asset-aware 0 to 100 risk scorer validated empirically against practitioner and supervisor scenario rankings. |
| **PS 5** | After fixing a log source, administrators lack reliable recovery evidence that detection truly returned. | **Objective 4** | Before-and-after benign canary validation module producing structured recovery evidence against baseline. |
| **PS 1–PS 5** | Need transparent empirical proof that the hybrid system beats existing baselines reliably. | **Objective 5** | Controlled 3-tier lab benchmark (Heartbeat+Threshold vs. Health Checks+Seasonal Stats vs. Hybrid Isolation Forest) across all 7 evaluation metrics. |

## 1.5 Scope

Setting clear project boundaries keeps the system practical to build, test, and defend within a single-student Honours Final Year Project (FYP) timeline. The scope is organized into the planned tasks, technical and ethical constraints, and explicit inclusion and exclusion boundaries.

### Tasks to Be Executed

This project is carried out across two stages under the Asia Pacific University of Technology and Innovation (APU) FYP structure. During Part 1 (`CT052-3-3`, Investigation Report), the work covers reviewing relevant cybersecurity literature, comparing three existing live monitoring systems, analyzing technical hardware and software requirements, obtaining ethics approval for data collection, gathering feedback and blind-spot risk priority rankings from target cybersecurity practitioners through questionnaires, interviews, and document analysis, and finalizing the user and system requirements. During Part 2 (Implementation and Evaluation), the work covers building a working vertical thin slice first (one log source, one detection rule, one injected fault, and one benign canary end-to-end) before scaling to all eight Wazuh rules, sequential Windows and Linux VM captures, the deterministic telemetry health engine, the portable telemetry adapter, the 5-feature Isolation Forest detector, the asset-aware risk scorer, the benign canary validator, the local web dashboard, and the three-tier benchmark evaluation.

### System and Development Constraints

- **16 GB RAM Hardware and Sequential VM Testing:** The Wazuh server VM (`Wazuh-FYP` 4.14.11, 4.5 to 5.0 GB RAM with OpenSearch JVM heap tuned to 2 GB), the Windows 10 Evaluation/LTSC endpoint VM (3.5 GB RAM), and the Ubuntu Server endpoint VM (1.25 GB RAM) run on a single student laptop with 16 GB of RAM using Hyper-V. To prevent memory exhaustion, the Windows and Linux endpoint VMs are tested sequentially rather than simultaneously, keeping peak laptop RAM within 11.25 to 14.5 GB.
- **Lean Zero-Cost Local Software Stack:** To keep the prototype lightweight and maintainable by one student, the system uses Python, built-in SQLite storage, FastAPI with a plain HTML/JS dashboard, `pandas`, `scikit-learn`, and `pytest`, avoiding heavy database clusters, React frontends, Docker orchestration, or deep-learning frameworks.
- **Wazuh Archive Telemetry and Portable Adapter Design:** The live lab uses open-source Wazuh 4.14.11 reading from `wazuh-archives-4.x-*` indices under a 3-day cleanup policy so raw Level-0 Sysmon and operating system telemetry can be inspected before alert filtering, alongside `wazuh-alerts-4.x-*` for canary verification and the Wazuh REST API (`:55000`) for agent status. Cross-SIEM portability is demonstrated through a unit-tested offline JSON adapter normalizing exported Splunk and Elastic telemetry records into the exact same schema without running additional live SIEM VMs.
- **Safe Rules and Authentic Fault Modes:** Detection rules are locked to eight representative Wazuh rules (`100101` to `100108`), using Sysmon Event ID 22 (`DnsQuery` on non-routable `.fyp-canary.invalid`) instead of `CreateRemoteThread` (Event ID 8) so benign recovery tests are never blocked by Windows Defender. Mode 2 partial field loss is tested authentically by toggling Windows Security Event ID 4688 command-line auditing and excluding Linux `auditd` `EXECVE` records, while Mode 4 gradual decay uses staged misconfigured exclusions that genuinely silence live canary detections.
- **Ethical and Safe Testing Rules:** All fault simulations, diurnal workload captures, and canary triggers use harmless local test events inside an isolated Hyper-V virtual network. No live malware, real exploits, external URLs, or production networks are used at any point. Benign canaries establish operational recovery evidence for the tested pipeline path and are not claimed to guarantee immunity against adaptive attackers who selectively allow predictable canaries through.

### In-Scope vs. Out-of-Scope Boundaries

Table 1.2 clearly lists what will and will not be built as part of this project.

**Table 1.2:** *In-Scope ("What Will Be Done") vs. Out-of-Scope ("What Will Not Be Done") Boundaries*

| Area | In-Scope (What Will Be Done) | Out-of-Scope (What Will Not Be Done) |
| :--- | :--- | :--- |
| **SIEM Platform** | Live evaluation on open-source Wazuh 4.14.11 (`wazuh-archives-*` and `wazuh-alerts-*`), plus a unit-tested offline portable JSON adapter for Splunk and Elastic log exports. | Deploying or benchmarking live commercial SIEM clusters (Splunk Enterprise, Microsoft Sentinel, IBM QRadar, or Elastic SIEM VMs). |
| **Endpoints and Logs** | Sequential virtualized lab testing on Windows 10 (Sysmon EIDs 1, 3, 11, 13, 22 and Security EID 4688) and Ubuntu Linux (`auditd` and `auth.log`). | Simultaneous multi-OS server clusters, macOS hosts, cloud control-plane logs, or physical network appliances. |
| **Detection Rules** | Eight locked Wazuh detection rules (`100101–100108`) mapped to exact channels, required fields, and MITRE ATT&CK techniques. | Full coverage of the entire MITRE ATT&CK matrix or hundreds of enterprise rules. |
| **Detection and Risk Engine** | Four blind-spot modes (full stoppage, partial field loss, delayed delivery, gradual decline), deterministic telemetry health checks, 5-feature Isolation Forest for Mode 4, impaired-rule mapping, and practitioner-validated 0 to 100 asset-aware risk scoring. | Deep-learning sequential log models (LSTM/Transformers), supervised malware classifiers, or volumetric ML on near-zero sparse channels. |
| **Recovery Validation** | Safe local before-and-after benign canary checks confirming the tested pipeline path fires again after manual remediation (recovery evidence). | Automated SOAR self-healing scripts modifying live endpoints, or claims of absolute security proof against adaptive adversaries. |
| **Testing and Evaluation** | Isolated Hyper-V lab running a 3-tier benchmark (Heartbeat+Threshold vs. Health Checks+Seasonal Stats vs. Hybrid Isolation Forest) with chronological splits and an uncompressed 8 to 12 hour stability check. | Live production SOC rollout, multi-company scaling, or red-team testing against external networks. |
| **Excluded Project Areas** | Strictly focused on SOC telemetry integrity, blind-spot identification, risk prioritization, and recovery verification. | Phishing tools, CTF or cybersecurity training platforms, vulnerability scanning, malware analysis, or standalone API wrapper projects. |

## 1.6 Potential Benefit

By showing SOC teams when security logs quietly fail and generating clear recovery evidence after remediation, this project provides practical operational benefits and serves well-defined cybersecurity users.

### 1.6.1 Tangible Benefits

- **Faster Detection of Hidden Blind Spots:** Automated telemetry health checks and gradual-decay monitoring across all four failure modes reduce the Mean Time to Detect (MTTD) silent failures before an attacker can exploit them.
- **Lower False-Alarm Workload:** Separating deterministic health checks (Modes 1 to 3) from a diurnal 5-feature Isolation Forest model (Mode 4) and targeting a benign False Positive Rate of ≤ 5% prevents analysts from being flooded with nuisance alerts during quiet hours or routine backups (Alahmadi et al., 2022).
- **Clear Remediation Priorities:** Ranking blind spots with a practitioner-validated, asset-aware 0 to 100 risk score lets security teams fix high-impact gaps on critical systems first instead of guessing from generic agent alerts.
- **Verified Recovery Evidence After Fixes:** Before-and-after benign canary tests provide repeatable, logged recovery evidence that fixing a log source or policy actually restored end-to-end rule execution rather than merely resuming raw event flow.
- **Zero-Cost, Reproducible Open-Source Prototype:** Building on Wazuh 4.14.11, Python, SQLite, and FastAPI yields a reproducible open-source reference prototype and three-tier benchmark that smaller organizations and university labs can run without commercial SIEM add-on licenses.

### 1.6.2 Intangible Benefits

- **Greater Confidence in SOC Dashboards:** Analysts and managers gain stronger trust that a "healthy" monitoring dashboard reflects active detection rules rather than merely online agent connections.
- **Stronger Audit and Compliance Readiness:** Clear records linking log channels, required fields, detection rules, MITRE ATT&CK coverage, and canary recovery outcomes provide dependable supporting evidence during internal reviews and audits.
- **Reduced Analyst Stress:** Removing uncertainty about whether quiet alert queues indicate normal activity or a broken log channel lowers cognitive strain and helps analysts stay focused on genuine threats (Vielberth et al., 2020).
- **Support for Resilient Infrastructure (UN SDG 9):** Demonstrating accessible, resilient security monitoring design aligns academic cybersecurity work with broader goals for reliable digital infrastructure (United Nations General Assembly, 2015).

### 1.6.3 Potential Target Audience (Target Users)

Identifying the potential target audience early ensures that the monitoring checks, risk rankings, and recovery logs address real day-to-day SOC workflows rather than purely theoretical problems. The primary and secondary target users of this system are:

- **SOC Analysts and SOC Managers (Primary Users):** Analysts monitor alerts during shifts and managers oversee overall security visibility. They need clear, timely information showing when an online endpoint has quietly lost critical security logs, which detection rules are impaired, and how severe the exposure is.
- **Detection Engineers and SIEM Administrators (Primary Technical Users):** These engineers write and maintain Wazuh rules, Sysmon and `auditd` configurations, and log parsers. They directly use the rule-dependency map, impaired-rule alerts, and before-and-after benign canary checks to troubleshoot broken telemetry and confirm recovery evidence.
- **Internal Blue Teams Using Wazuh or Open-Source SIEMs (Primary Organizational Audience):** Small-to-medium organizations running Wazuh currently lack native equivalents to commercial posture or telemetry-health apps. This lightweight, zero-cost prototype offers a practical way to monitor pipeline reliability on modest hardware.
- **Managed Security Service Providers (MSSPs) (Prospective Secondary Audience):** MSSPs monitor environments for multiple clients and must demonstrate active coverage. While this FYP builds a single-organization lab prototype, its portable telemetry adapter and recovery-verification workflow can be extended in future work to support multi-client coverage assurance.
- **Cybersecurity Researchers and University Students (Academic Audience):** Researchers and students studying SOC reliability, detection engineering, and telemetry anomaly detection can reuse the four-mode blind-spot taxonomy, benign fault-injection scripts, and three-tier empirical benchmark as an open research baseline.

## 1.7 Overview of the Investigation Report

Following the 2026 APU and De Montfort University (DMU) Investigation Report (IR) Guidelines, this report is divided into four chapters that establish the full foundation for FYP Part 2 implementation:

- **Chapter 1: Introduction** introduces SOC telemetry blind spots and UN SDG 9 alignment, explains the five core problem statements in detail, states the single-sentence project aim and five matching measurable objectives, defines the project scope and 16 GB lab constraints, highlights tangible benefits, intangible benefits, and the potential target audience, and presents the project plan.
- **Chapter 2: Literature Review** is organized into three parts: *Domain Research*, which reviews at least three core areas including SOC monitoring pipelines, silent detection blind spots, MITRE ATT&CK coverage mapping, and lightweight unsupervised anomaly detection; *Similar Systems and Works*, which compares three live monitoring platforms (Splunk TrackMe v2, CardinalOps/Cribl, and `deadair`) to identify their strengths, weaknesses, and open gaps; and *Technical Research*, which specifies and justifies the Wazuh, Python, SQLite, FastAPI, and virtualized lab stack.
- **Chapter 3: Methodology** selects and justifies a suitable *System Development Methodology*, outlines the ethics-approved *Data Gathering Design* involving target cybersecurity respondents through questionnaires (minimum 30 respondents, including blind-spot priority vignettes for risk-formula validation), interviews (minimum 3 practitioners), and document analysis (5 technical documents), and summarizes the *Requirements Analysis* into final user and system requirements.
- **Chapter 4: Conclusion** reviews how well the Part 1 investigation met its research goals, summarizes key technical findings and validated requirements, and outlines the open implementation and benchmarking tasks carried into FYP Part 2.

## 1.8 Project Plan

The work schedule follows the official APU `CT052-3-3` semester calendar coordinated by Project Manager Ts Umapathy Eaganathan, progressing from Investigation Report research through FYP Part 2 thin-slice construction, full benchmarking, and final viva defense. Three formal controls govern progress: (1) getting the APU Ethics Form approved before starting any questionnaires or interviews with target respondents, (2) holding at least three scheduled consultations with the assigned academic supervisor documented on signed log sheets, and (3) tracking weekly milestones against the detailed Appendix D Gantt Chart. Table 1.3 summarizes the planned milestones and deliverables.

**Table 1.3:** *Project Plan Schedule for FYP Part 1 (`CT052-3-3`) and FYP Part 2 Transition*

| Work Package | Target Schedule | Planned Activities and Checkpoints | Key Deliverables |
| :--- | :--- | :--- | :--- |
| **WP1: Briefing and Proposal Setup** | 4 December 2026 *(1st Class)* | Attend `CT052-3-3` briefing; confirm 13-word title and UN SDG 9 link; review 2026 APU/DMU IR Guidelines. | Confirmed topic scope and IR outline. |
| **WP2: Chapter 1 and Feasibility Lock** | 4–15 December 2026 *(2nd Class)* | Finalize 5 problem statements, aim, 5 aligned objectives, 8-rule scope, 16 GB lab feasibility blueprint, and prior-art audit; hold **Supervisor Meeting #1 (Log Sheet 1)**. | Complete Chapter 1; Prior Art Audit; Implementation Blueprint; Consultation Log #1. |
| **WP3: Literature Review and Ethics Form** | Mid-Dec 2026 – 15 Jan 2027 *(3rd Class)* | Complete Chapter 2 (Domain Research, 3 Similar Systems: TrackMe v2, CardinalOps/Cribl, `deadair`, Technical Research); prepare survey (with risk vignettes) and interview questions; **submit APU Ethics Form in early January before 15 January 2027**. | Complete Chapter 2 draft; submitted Ethics Form and instruments. |
| **WP4: Methodology and Data Collection** | Late Jan – Feb 2027 *(4th–5th Classes)* | After ethics approval, collect target cybersecurity surveys (n ≥ 30, with SOC practitioner subgroup), practitioner interviews (n ≥ 3), and document analysis (5 sources); draft Chapter 3 Methodology; hold **Supervisor Meeting #2 (Log Sheet 2)**. | Anonymized dataset and risk vignettes; Chapter 3 draft; Consultation Log #2. |
| **WP5: Requirements and Chapter 4** | March 2027 | Analyze gathered data into final user requirements; draft Chapter 4 Conclusion; finalize **Appendix D Gantt Chart**; hold **Supervisor Meeting #3 (Log Sheet 3)**. | Final requirements list; Chapter 4 draft; Gantt Chart; Consultation Log #3. |
| **WP6: Final IR Polish and Submission** | April 2027 | Proofread full IR; verify all APA 7th citations and monochrome formatting; run similarity check; submit final `CT052-3-3` Investigation Report. | Final submitted Investigation Report. |
| **WP7: Thin-Slice and Prototype Build *(FYP Part 2)*** | May – June 2027 *(Weeks 1–6)* | Tune Wazuh 4.14.11 heap (`2g`); build Week 2 vertical thin slice (EID 4688 end-to-end); scale to 8 rules, offline Splunk/Elastic JSON adapter, sequential Win 10 and Ubuntu captures, 5-feature Isolation Forest, risk scorer, benign canaries, and FastAPI dashboard. | Working SOC Detection Blind Spot Identification prototype. |
| **WP8: 3-Tier Benchmark, Thesis and Viva *(FYP Part 2)*** | Late June – July 2027 *(Weeks 7–10; ~21 Jul Submission; ~26 Jul Viva)* | Run 3-tier benchmark (B1 vs. B2 vs. Hybrid across 5 offline ML seeds) and practitioner risk-rank comparison; finalize dissertation and GitHub repo (~21 July 2027); complete physical viva defense (~26 July 2027). | Final dissertation, benchmark results, and live demo. |


## References

Alahmadi, B. A., Axon, L., & Martinovic, I. (2022). 99% false positives: A qualitative study of SOC analysts' perspectives on security alarms. In *31st USENIX Security Symposium (USENIX Security 22)* (pp. 2783–2800). USENIX Association. https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi

Al-Sada, B., Sadighian, A., & Oligeri, G. (2024). MITRE ATT&CK: State of the art and way forward. *ACM Computing Surveys*, *57*(1), Article 12. https://doi.org/10.1145/3687300

Du, M., Li, F., Zheng, G., & Srikumar, V. (2017). DeepLog: Anomaly detection and diagnosis from system logs through deep learning. In *Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security* (pp. 1285–1298). Association for Computing Machinery. https://doi.org/10.1145/3133956.3134015

Kent, K., & Souppaya, M. (2006). *Guide to computer security log management* (NIST Special Publication 800-92). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-92

Le, V.-H., & Zhang, H. (2022). Log-based anomaly detection with deep learning: How far are we? In *Proceedings of the 44th International Conference on Software Engineering* (pp. 1356–1367). Association for Computing Machinery. https://doi.org/10.1145/3510003.3510155

Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). Isolation forest. In *2008 Eighth IEEE International Conference on Data Mining* (pp. 413–422). IEEE. https://doi.org/10.1109/ICDM.2008.17

Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2012). Isolation-based anomaly detection. *ACM Transactions on Knowledge Discovery from Data*, *6*(1), Article 3. https://doi.org/10.1145/2133360.2133363

Skopik, F., Landauer, M., & Wurzenberger, M. (2022). Blind spots of security monitoring in enterprise infrastructures: A survey. *IEEE Security & Privacy*, *20*(6), 18–26. https://doi.org/10.1109/MSEC.2021.3133764

United Nations General Assembly. (2015). *Transforming our world: The 2030 Agenda for Sustainable Development* (A/RES/70/1). https://undocs.org/A/RES/70/1

Vermeer, M., van Eeten, M., & Gañán, C. (2022). Ruling the rules: Quantifying the evolution of rulesets, alerts and incidents in network intrusion detection. In *Proceedings of the 2022 ACM on Asia Conference on Computer and Communications Security* (pp. 799–814). Association for Computing Machinery. https://doi.org/10.1145/3488932.3517412

Vielberth, M., Böhm, F., Fichtinger, I., & Pernul, G. (2020). Security operations center: A systematic study and open challenges. *IEEE Access*, *8*, 227756–227779. https://doi.org/10.1109/ACCESS.2020.3045514

Winkler, A. M., & Sharma, P. (2025). Proactive threat detection in enterprise systems using Wazuh: A MITRE ATT&CK evaluation. *Computers & Security*, *159*, Article 104702. https://doi.org/10.1016/j.cose.2025.104702
