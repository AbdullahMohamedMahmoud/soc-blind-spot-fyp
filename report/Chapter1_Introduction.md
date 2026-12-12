# Chapter 1: Introduction


## 1.1 Introduction

Organizations rely on Security Operations Centers (SOCs) to monitor their computers, servers, and network devices for cyberattacks and to respond quickly when an incident occurs (Vielberth et al., 2020). At the center of most SOC operations is a Security Information and Event Management (SIEM) platform. A SIEM collects security logs, also known as telemetry, from endpoints across the network, organizes those records into structured fields, and runs detection rules to alert analysts when suspicious activity takes place (Kent & Souppaya, 2006; Vielberth et al., 2020). Because detection rules depend directly on incoming logs, a SOC can only detect attacks if the required telemetry arrives reliably, on time, and with all expected fields intact (Skopik et al., 2022).

In practice, security teams face a quiet and dangerous issue known as a detection blind spot. A detection blind spot occurs when a SOC appears healthy and shows endpoints as online, yet specific security logs have stopped arriving or become incomplete, causing detection rules to fail silently (Skopik et al., 2022). These failures can result from ordinary operational problems, such as system updates, broken logging policies, parser changes, or overloaded log pipelines. They can also be caused deliberately by attackers who disable or tamper with host logging to hide their tracks, which reduces visibility across MITRE ATT&CK techniques (Al-Sada et al., 2024; Skopik et al., 2022). Because SOC analysts already deal with heavy alert fatigue from high numbers of false alarms (Alahmadi et al., 2022), a lack of alerts is often mistaken for normal, safe network activity rather than a broken monitoring pipeline.

Solving silent monitoring failures supports United Nations Sustainable Development Goal 9 (SDG 9): *Industry, Innovation and Infrastructure*, which focuses on building resilient infrastructure and promoting practical innovation (United Nations General Assembly, 2015). Digital systems and security monitoring platforms are a core part of modern organizational infrastructure. When a SOC has hidden blind spots, that infrastructure becomes fragile because security controls can fail without warning. In line with the project title, *A Resilient Security Monitoring System for Identifying Detection Blind Spots in SOC Infrastructure*, this study strengthens security infrastructure by building a resilient monitoring system that detects telemetry failures early, identifies which detection rules are affected, scores the risk, and confirms that detection truly recovers after a fix.

## 1.2 Problem Background

Current SIEM health monitoring tools mostly check simple technical signals, such as whether an endpoint agent is still connected, whether a service is running, or whether total log volume drops below a fixed threshold (Kent & Souppaya, 2006; Skopik et al., 2022; Vielberth et al., 2020). While these checks are useful for spotting a completely offline machine, they underperform in real SOC environments where workloads change throughout the day, logs pass through multiple processing stages, and attackers actively try to avoid detection. Based on existing research and operational practice, five clear problem statements motivate this project.

**Problem Statement 1: A SOC can appear healthy while it is actually blind.** Security log pipelines involve several separate steps, from generating events on an endpoint to collecting, forwarding, and indexing them in the SIEM (Kent & Souppaya, 2006). Because these stages are loosely connected, an endpoint agent can stay online and keep sending normal heartbeat signals even after a key local log channel stops working (Skopik et al., 2022). In environments monitored by platforms such as Wazuh, an agent may remain marked as active while critical sources such as Windows Sysmon, Windows Security Event ID 4688, or Linux `auditd` stop producing security records (Vielberth et al., 2020; Winkler & Sharma, 2025). As a result, analysts trust a dashboard that looks green even though visibility has been lost.

**Problem Statement 2: Detection rules fail silently when their required telemetry goes missing or loses key fields.** Detection rules do not work simply because a host is connected. Research on Wazuh shows that effective threat detection relies directly on the endpoint logging channels configured on each host (Winkler & Sharma, 2025), as well as healthy parsing pipelines that extract fields like command-line arguments, process chains, and user accounts (Kent & Souppaya, 2006). If a policy change drops a required field or a parser fails, the detection rule stays enabled in the SIEM but quietly stops catching attacks without raising any error (Skopik et al., 2022). Studies of signature-based intrusion detection rulesets also show that routine rule updates and alert suppression can gradually weaken actual coverage while rules still appear active on paper (Vermeer et al., 2022).

**Problem Statement 3: Existing health checks catch fully disconnected agents, but miss partial and gradual telemetry decay.** Basic heartbeat checks and fixed volume thresholds struggle to detect missing fields, delayed log delivery, or a slow drop in event volume over time (Skopik et al., 2022). Attackers can exploit this weakness using MITRE ATT&CK Defense Evasion techniques such as *Impair Defenses* (`T1562`) and *Indicator Removal* (`T1070`), or the Impact technique *Service Stop* (`T1489`), to quiet specific logs while keeping the machine online; tracking which techniques remain detectable requires structured telemetry-to-technique mapping (Al-Sada et al., 2024). On the other hand, setting static thresholds too strictly causes frequent false alarms during normal quiet periods such as nights and weekends, adding to analyst alert fatigue (Alahmadi et al., 2022; Vielberth et al., 2020). Although deep-learning log anomaly models such as DeepLog (Du et al., 2017) have been studied, empirical evaluations show that deep models require heavy computing resources and lose accuracy easily under data contamination, window changes, 1–5% log noise, and imbalanced data (Le & Zhang, 2022). A more practical solution is a hybrid design that combines clear rule-based checks for sudden failures with a lightweight unsupervised machine learning algorithm, specifically Isolation Forest (Liu et al., 2008, 2012), to spot gradual abnormal drops without high false alarms.

**Problem Statement 4: The SOC cannot easily see which detection rules a telemetry gap breaks, or how high the security risk is.** When standard SIEM health alerts do trigger, they usually only report a host name, agent ID, or general drop in log volume. They rarely identify the exact detection rules and MITRE ATT&CK techniques that have gone blind (Al-Sada et al., 2024; Skopik et al., 2022). They also rarely rank the gap based on how important the affected machine is, leaving security engineers without a clear order for what to fix first (Vielberth et al., 2020). Losing security logs on a critical server carries far greater risk than a temporary drop on a low-priority workstation.

**Problem Statement 5: After a fix is applied, there is no reliable proof that detection truly recovered.** When an administrator restarts a log agent or repairs a policy, teams normally assume monitoring is working again as soon as raw logs begin flowing. However, evaluations of Wazuh using structured adversary emulation show that confirming whether detection rules actually fire requires active end-to-end testing across the logging and rule pipeline, rather than relying on raw log counts alone (Winkler & Sharma, 2025). Without a safe recovery check before and after remediation, hidden parsing or rule issues can remain unresolved.

## 1.3 Project Aim

To develop a resilient security monitoring system using a hybrid rule-based and unsupervised Isolation Forest approach to identify detection blind spots, map impaired rules, assess asset-based risk, and validate detection recovery in Wazuh-based SOC infrastructure.

## 1.4 Objectives

Each objective below is designed as a direct, measurable solution to the five problem statements outlined in Section 1.2:

1. **Objective 1 (Addresses Problem Statements 1 and 2):** To investigate and categorize the main causes of SOC detection blind spots (full stoppage, partial field loss, delayed delivery, and gradual telemetry decline) and build a structured rule-dependency map linking Windows (Sysmon and Security Event ID 4688) and Linux (`auditd` and `auth.log`) telemetry sources and required fields to five to eight representative Wazuh detection rules and their MITRE ATT&CK techniques.
2. **Objective 2 (Addresses Problem Statements 2 and 3):** To design and build a hybrid detection system on Wazuh that combines rule-based checks (for sudden log stoppages, missing required fields, and ingestion delays) with an unsupervised Isolation Forest model (using time-of-day and scale-invariant telemetry features for gradual decline) to detect degraded telemetry and automatically name the exact detection rules that are impaired.
3. **Objective 3 (Addresses Problem Statement 4):** To design and implement an asset-aware risk-scoring method that calculates and ranks the security impact of each detected blind spot using impaired rule severity, MITRE ATT&CK tactic importance, asset tier, and the degree of telemetry loss.
4. **Objective 4 (Addresses Problem Statement 5):** To develop a before-and-after recovery validation module using safe, benign canary test events that confirms whether detection capability for the impaired rules genuinely returns to its known-good baseline after remediation.
5. **Objective 5 (Validates Solutions Across Problem Statements 1 to 5):** To evaluate the system in an isolated Wazuh lab by comparing rule-only detection against the hybrid machine learning approach across controlled fault-injection and normal workload-change scenarios, measuring Precision, Recall, F1-score, benign False Positive Rate (targeting ≤ 5%), Mean Time to Detect (MTTD), exact impaired-rule identification rate (with rule-level Precision and Recall), risk-scoring consistency against a defined rubric (%), and benign recovery validation pass rate (%).

Table 1.1 shows the direct relationship between the five problem statements and the five project objectives.

**Table 1.1:** *Alignment Between Problem Statements and Project Objectives*

| Problem Statement | Core Issue in Current SOC Monitoring | Corresponding Objective (Solution) | Measurable Outcome |
| :--- | :--- | :--- | :--- |
| **PS 1** | A SOC can look healthy while specific security logs silently stop arriving. | **Objective 1** | Structured 4-class blind-spot taxonomy and rule-dependency map covering 5–8 Wazuh rules. |
| **PS 2** | Detection rules stay enabled but fail silently when logs or required fields drop. | **Objectives 1 and 2** | Automated mapping from missing/degraded fields and channels to exact impaired detection rules. |
| **PS 3** | Heartbeat checks and static thresholds miss partial or gradual decay or trigger high false alarms. | **Objective 2** | Working hybrid engine (deterministic rules + Isolation Forest) catching gradual decay with low false positives. |
| **PS 4** | SOC teams cannot see which rules are broken or prioritize gaps by asset risk. | **Objective 3** | Asset-aware risk-scoring rubric ranking blind spots by rule severity, tactic impact, asset value, and loss level. |
| **PS 5** | After fixing a log source, there is no proof that detection rules actually work again. | **Objective 4** | Before-and-after benign canary validation module verifying end-to-end rule firing against baseline. |
| **PS 1–PS 5** | Need transparent proof that the hybrid system outperforms rule-only checks reliably. | **Objective 5** | Controlled lab benchmark comparing rule-only vs. hybrid ML across Precision, Recall, F1, FPR (≤ 5%), MTTD, and recovery pass rate. |

## 1.5 Scope

Setting clear project boundaries keeps the system practical to build, test, and measure within a single-student Honours Final Year Project (FYP) timeline. The scope is organized into the planned tasks, technical and ethical constraints, and explicit inclusion and exclusion boundaries.

### Tasks to Be Executed

This project is carried out across two stages under the Asia Pacific University of Technology and Innovation (APU) FYP structure. During Part 1 (`CT052-3-3`, Investigation Report), the work covers reviewing relevant cybersecurity literature, comparing three similar monitoring tools, analyzing technical hardware and software requirements, obtaining ethics approval for data collection, gathering feedback from target cybersecurity practitioners through questionnaires, interviews, and document analysis, and finalizing the user and system requirements. During Part 2 (Implementation and Evaluation), the work covers setting up the isolated virtualized Wazuh lab, finalizing the four-class blind-spot taxonomy and rule-dependency map, building the archive telemetry collector, hybrid rule-based and Isolation Forest detector, asset-aware risk scorer, and benign recovery validator, and running controlled benchmark tests comparing rule-only versus hybrid detection.

### System and Development Constraints

- **Lab Hardware Limits:** The Wazuh server, monitored virtual machines, and Python analysis engine run on a single student laptop with 16 GB of RAM using Hyper-V or local virtual machines. Because memory and CPU are bounded, the machine learning component uses a lightweight Isolation Forest model rather than heavy deep-learning networks.
- **Wazuh Archive Telemetry Access:** The system uses open-source Wazuh 4.14.11 and reads from `wazuh-archives-*` indices with short bounded retention (such as a 3-day cleanup policy). Reading raw archive indices instead of alert-only indices is necessary because routine Windows Sysmon events are logged at Level 0 and do not appear in standard alert indices.
- **Handling Sparse Security Events:** Some events, such as Windows Sysmon Event ID 8 (`CreateRemoteThread`), happen very rarely during normal computer use. Because volume-based machine learning cannot reliably track near-zero event rates, sparse channels are handled through configuration checks and active benign canary validation rather than Isolation Forest volume modeling.
- **Realistic Partial Field Loss Testing:** Partial field loss is tested authentically by toggling Windows Security Event ID 4688 command-line logging policies and checking parsed field completeness at the archive layer, rather than artificially editing log files afterwards.
- **Ethical and Safe Testing Rules:** All fault simulations, workload changes, and recovery tests use safe, harmless test triggers inside an isolated virtual network. No live malware, real exploits, or external production systems are used at any point.

### In-Scope vs. Out-of-Scope Boundaries

Table 1.2 clearly lists what will and will not be built as part of this project.

**Table 1.2:** *In-Scope ("What Will Be Done") vs. Out-of-Scope ("What Will Not Be Done") Boundaries*

| Area | In-Scope (What Will Be Done) | Out-of-Scope (What Will Not Be Done) |
| :--- | :--- | :--- |
| **SIEM Platform** | Open-source Wazuh 4.14.11 reading `wazuh-archives-*` indices with bounded disk retention. | Commercial or other SIEM platforms such as Splunk, Microsoft Sentinel, IBM QRadar, or Elastic SIEM. |
| **Endpoints and Logs** | Bounded Windows endpoints (Sysmon and Security Event ID 4688) and a small Linux endpoint set (`auditd` and `auth.log`). | macOS hosts, cloud control-plane logs, and physical network appliances such as firewalls or hardware IDS. |
| **Detection Rules** | Five to eight selected SOC detection rules mapped to exact log sources, required fields, and MITRE ATT&CK techniques. | Full coverage of the entire MITRE ATT&CK framework or hundreds of enterprise rules. |
| **Detection and Risk Engine** | Four blind-spot types (full stoppage, partial field loss, delayed delivery, gradual decline), hybrid rules + Isolation Forest, impaired-rule mapping, and asset-aware risk scoring. | Deep-learning sequential log models (such as LSTM or Transformers) and supervised malware or attack-payload classification. |
| **Recovery Validation** | Safe before-and-after benign canary checks to verify that affected rules fire again after a manual fix. | Automated SOAR self-healing scripts that automatically modify production endpoints. |
| **Testing Environment** | Controlled, isolated virtual lab comparing rule-only checks against hybrid ML detection. | Live production SOC rollout, multi-company scaling, or testing against external networks. |
| **Excluded Project Areas** | Strictly focused on SOC telemetry health, blind-spot detection, risk scoring, and recovery checks. | Phishing tools, CTF or cybersecurity training platforms, vulnerability scanning, malware analysis, or standalone API wrapper projects. |

## 1.6 Potential Benefit

By showing SOC teams when security logs quietly fail and proving when monitoring truly recovers, this project provides clear practical benefits and serves well-defined cybersecurity users.

### 1.6.1 Tangible Benefits

- **Faster Detection of Hidden Blind Spots:** Automated checks for log stoppages, missing fields, delays, and gradual decline reduce the Mean Time to Detect (MTTD) silent failures before an attacker can take advantage of them.
- **Lower False-Alarm Workload:** Pairing clear rule-based checks with an Isolation Forest model that accounts for normal daily workload changes (targeting a benign False Positive Rate of ≤ 5%) prevents analysts from being flooded with unnecessary health alerts (Alahmadi et al., 2022).
- **Clear Remediation Priorities:** Ranking blind spots with an asset-aware risk score lets security teams fix high-risk gaps on critical systems first instead of guessing from generic agent warnings.
- **Verified Recovery After Fixes:** Before-and-after benign canary tests give clear proof that fixing a log source actually restored rule detection, preventing unresolved parser or configuration mistakes.
- **Free, Reproducible Open-Source Prototype:** Building on Wazuh 4.14.11 produces a working prototype and test benchmark that smaller organizations and university labs can reproduce without expensive commercial licenses.

### 1.6.2 Intangible Benefits

- **Greater Confidence in SOC Dashboards:** Analysts and managers can trust that a "healthy" monitoring dashboard truly reflects working detection rules rather than just active network connections.
- **Stronger Audit and Compliance Readiness:** Clear records linking log sources, detection rules, MITRE ATT&CK coverage, and recovery test results make internal security reviews and compliance audits easier to support.
- **Reduced Analyst Stress:** Knowing whether quiet alert queues mean normal activity or a broken log channel lowers uncertainty and helps analysts focus on real threats (Vielberth et al., 2020).
- **Support for Resilient Infrastructure (UN SDG 9):** Improving the reliability of open-source security monitoring contributes practical ideas toward more dependable digital infrastructure (United Nations General Assembly, 2015).

### 1.6.3 Potential Target Audience (Target Users)

Identifying the potential target audience early ensures that the system outputs, risk rankings, and recovery checks solve real day-to-day operational needs rather than purely theoretical problems. The primary and secondary target users of this system are:

- **SOC Analysts and SOC Managers (Primary Users):** Analysts monitor alerts during shifts and managers oversee overall security coverage. They need clear, plain visibility into whether an online endpoint has silently lost critical security logs, which detections are down, and how severe the exposure is.
- **Detection Engineers and SIEM Administrators (Primary Technical Users):** These engineers write and maintain Wazuh rules, Sysmon and `auditd` configurations, and log parsers. They directly use the rule-dependency map, impaired-rule alerts, and before-and-after recovery validator to troubleshoot broken telemetry and confirm their fixes worked.
- **Internal Blue Teams Using Wazuh or Open-Source SIEMs (Primary Organizational Audience):** Small-to-medium organizations running Wazuh often lack expensive commercial telemetry-assurance tools. This lightweight prototype offers a practical, zero-licensing approach to monitoring pipeline reliability.
- **Managed Security Service Providers (MSSPs) (Prospective Secondary Audience):** MSSPs monitor environments for multiple clients and must prove that detection coverage stays active. While this FYP builds a single-organization lab prototype, the same detection and recovery-verification workflow can be extended in future work to support multi-client coverage assurance.
- **Cybersecurity Researchers and University Students (Academic Audience):** Researchers and students studying SOC reliability, detection engineering, and machine learning anomaly detection can use the blind-spot taxonomy, benign test scenarios, and rule-only versus hybrid ML benchmark as a reference for further study.

## 1.7 Overview of the Investigation Report

Following the 2026 APU and De Montfort University (DMU) Investigation Report (IR) Guidelines, this report is divided into four chapters that prepare the full groundwork for FYP Part 2 implementation:

- **Chapter 1: Introduction** introduces SOC telemetry blind spots and UN SDG 9 alignment, explains the five core problem statements in detail, states the single-sentence project aim and five matching measurable objectives, defines the project scope and lab constraints, highlights tangible benefits, intangible benefits, and the potential target audience, and lays out the project plan.
- **Chapter 2: Literature Review** is organized into three parts: *Domain Research*, which reviews at least three core areas including SOC monitoring pipelines, detection blind spots, MITRE ATT&CK coverage mapping, and lightweight unsupervised anomaly detection; *Similar Systems and Works*, which compares three existing monitoring or telemetry-health tools to identify their strengths, weaknesses, and open gaps; and *Technical Research*, which identifies and justifies the hardware and software stack chosen for the system.
- **Chapter 3: Methodology** selects and justifies a suitable *System Development Methodology*, outlines the ethics-approved *Data Gathering Design* involving target cybersecurity practitioners through questionnaires (minimum 30 respondents), interviews (minimum 3 participants), and document analysis (5 technical documents), and summarizes the *Requirements Analysis* into a clear list of final user and system requirements.
- **Chapter 4: Conclusion** reviews how well the Part 1 investigation met its research goals, summarizes key technical findings and requirements, and explains the open implementation and design areas that will be built and tested in FYP Part 2.

## 1.8 Project Plan

The work schedule follows the official APU `CT052-3-3` semester calendar coordinated by Project Manager Ts Umapathy Eaganathan, progressing from Investigation Report research through FYP Part 2 lab construction, testing, and final viva defense. Three formal checkpoints keep the project on track: (1) getting the APU Ethics Form approved before starting any surveys or interviews with target cybersecurity practitioners, (2) holding at least three scheduled consultations with the assigned academic supervisor documented on signed log sheets, and (3) tracking weekly progress against the detailed Appendix D Gantt Chart. Table 1.3 summarizes the planned milestones and deliverables.

**Table 1.3:** *Project Plan Schedule for FYP Part 1 (`CT052-3-3`) and FYP Part 2 Transition*

| Work Package | Target Schedule | Planned Activities and Checkpoints | Key Deliverables |
| :--- | :--- | :--- | :--- |
| **WP1: Briefing and Proposal Setup** | 4 December 2026 *(1st Class)* | Attend `CT052-3-3` briefing; confirm 13-word title and UN SDG 9 link; review 2026 APU/DMU IR Guidelines. | Confirmed topic scope and IR outline. |
| **WP2: Chapter 1 Drafting** | 4–11 December 2026 *(2nd Class)* | Write problem background (5 problem statements), aim, 5 aligned objectives, scope, benefits, target audience, and project plan; hold **Supervisor Meeting #1 (Log Sheet 1)**. | Complete Chapter 1 draft; Consultation Log #1. |
| **WP3: Literature Review and Ethics Form** | Mid-Dec 2026 – 15 Jan 2027 *(3rd Class)* | Complete Chapter 2 (Domain Research, 3 Similar Systems, Technical Research); prepare survey and interview questions; **submit APU Ethics Form in early January for supervisor review before 15 January 2027**. | Complete Chapter 2 draft; submitted Ethics Form and instruments. |
| **WP4: Methodology and Data Collection** | Late Jan – Feb 2027 *(4th–5th Classes)* | After ethics approval, collect target practitioner surveys (n ≥ 30), interviews (n ≥ 3), and document analysis (5 sources); draft Chapter 3 Methodology; hold **Supervisor Meeting #2 (Log Sheet 2)**. | Anonymized dataset; Chapter 3 draft; Consultation Log #2. |
| **WP5: Requirements and Chapter 4** | March 2027 | Analyze gathered data into final user requirements; draft Chapter 4 Conclusion; finalize **Appendix D Gantt Chart**; hold **Supervisor Meeting #3 (Log Sheet 3)**. | Final requirements list; Chapter 4 draft; Gantt Chart; Consultation Log #3. |
| **WP6: Final IR Polish and Submission** | April 2027 | Proofread full IR; verify all APA 7th citations and formatting; run similarity check; submit final `CT052-3-3` Investigation Report. | Final submitted Investigation Report. |
| **WP7: Prototype Build *(FYP Part 2)*** | May – June 2027 | Build isolated Wazuh 4.14.11 lab on 16 GB host; implement rule-dependency map, hybrid rules + Isolation Forest engine, risk scorer, and benign canary validator. | Working SOC Detection Blind Spot Identification prototype. |
| **WP8: Testing, Final Report, and Viva *(FYP Part 2)*** | Late June – July 2027 *(~21 Jul Submission; ~26 Jul Viva)* | Run controlled fault-injection and workload-shift benchmarks (rule-only vs. hybrid ML); write final dissertation (~21 July 2027); complete physical viva defense (~26 July 2027). | Final dissertation, evaluation results, and live demo. |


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
