# FYP Proposal Submission Sheet (Synced Final Version)

## Project Title

A Resilient Security Monitoring System for Identifying Detection Blind Spots in SOC Infrastructure

- **Word Count:** 13 words (within APU 15-word maximum).
- **Short Working Name:** SOC Detection Blind Spot Identification.
- **SDG Alignment:** SDG 9: Industry, Innovation and Infrastructure (keywords "Resilient" and "Infrastructure" included in title).

## FYPBank Description (Single Paragraph, Ready to Paste)

Security Operations Centers (SOCs) depend on Security Information and Event Management (SIEM) platforms to collect endpoint logs and run detection rules that catch cyberattacks. However, a SOC can appear healthy while silently going blind when an endpoint stays online yet specific security logs stop arriving, drop required fields, arrive late, or decline gradually due to misconfigurations or attacker evasion. When this happens, detection rules remain enabled but quietly stop working, native agent heartbeats and fixed volume thresholds miss partial decay or create excessive false alarms during normal quiet periods, security teams cannot see which rules are impaired or how serious the risk is for critical assets, and administrators lack reliable recovery evidence after applying a fix. This project aims to develop a resilient Wazuh-based monitoring system, supported by a portable telemetry adapter, that combines deterministic telemetry health checks and Isolation Forest machine learning to identify detection blind spots, map impaired detection rules, score asset-based risk, and produce verified recovery evidence. Its five objectives are to classify blind-spot causes and map Windows and Linux telemetry dependencies to eight Wazuh detection rules, build the hybrid telemetry health checks and Isolation Forest engine to detect degraded logs and pinpoint impaired rules, design an asset-aware risk-scoring method validated against practitioner priority rankings, create safe before-and-after benign canary checks to confirm detection recovery, and evaluate the system in an isolated lab across three baselines (native heartbeats with fixed thresholds, telemetry health checks with seasonal statistics, and the hybrid Isolation Forest model) using precision, recall, F1-score, benign false-positive rate, detection latency, rule-mapping accuracy, and recovery pass rate. The potential target audience includes SOC analysts and managers who need trustworthy monitoring visibility, detection engineers and SIEM administrators who maintain logging pipelines, internal blue teams running open-source SIEMs, managed security service providers (MSSPs), and cybersecurity researchers studying SOC reliability.

## Keywords (6 Domain Keywords)

Security Operations Center (SOC), Detection Blind Spots, SIEM Telemetry Monitoring, Wazuh, Isolation Forest, Resilient Infrastructure

## Problem Statements (5 Statements Aligned 1-to-1 With Objectives)

1. **A SOC can appear healthy while it is actually blind.** An endpoint agent stays active and sends normal heartbeats to the SIEM, yet specific security log channels (such as Sysmon, Windows Security Event ID 4688, or Linux `auditd`) silently stop arriving.
2. **Detection rules fail silently when their required telemetry goes missing or loses key fields.** Enabled rules keep appearing active in the SIEM while quietly stopping threat detection whenever upstream logging policies or parsers drop required fields.
3. **Existing agent heartbeats and fixed volume thresholds miss partial and gradual telemetry decay or create excessive false alarms.** Simple liveness checks miss field loss, delivery delays, and slow volume erosion, while overly strict static thresholds flood analysts with false positives during normal quiet periods.
4. **The SOC cannot easily see which detection rules a telemetry gap breaks, or how high the security risk is.** Standard SIEM health alerts report generic host status or raw volume drops rather than mapping blind spots to exact impaired detection rules, MITRE ATT&CK techniques, and asset criticality.
5. **After a fix is applied, administrators lack reliable recovery evidence confirming that detection truly returned.** Teams commonly assume monitoring works again once raw logs resume, without safe before-and-after testing to confirm impaired rules fire again against baseline.

## Project Aim

To develop a resilient Wazuh-based security monitoring system, supported by a portable telemetry adapter, that combines deterministic telemetry health checks and unsupervised Isolation Forest machine learning to identify detection blind spots, map impaired detection rules, score asset-based risk, and produce verified recovery evidence in SOC infrastructure.

## Project Objectives (5 Measurable Objectives Solving PS 1 to PS 5)

| # | Measurable Objective | Solves PS |
| :--- | :--- | :--- |
| 1 | To investigate and categorize the main causes of SOC detection blind spots (full stoppage, partial field loss, delayed delivery, and gradual telemetry decline) and build a structured rule-dependency map linking Windows (Sysmon Event IDs 1, 3, 11, 13, 22 and Security Event ID 4688) and Linux (`auditd` and `auth.log`) telemetry sources and required fields to eight representative Wazuh detection rules and their MITRE ATT&CK techniques. | PS 1, PS 2 |
| 2 | To design and build a hybrid monitoring engine on Wazuh, backed by a portable telemetry adapter for cross-SIEM schema compatibility, that combines deterministic telemetry health checks (Modes 1 to 3) with an unsupervised Isolation Forest model (Mode 4 gradual decline) to detect degraded telemetry and automatically pinpoint exact impaired detection rules. | PS 2, PS 3 |
| 3 | To design and implement a 0 to 100 asset-aware risk-scoring method combining impairment severity, affected rule criticality, asset tier, and persistence, validated empirically against priority rankings from cybersecurity practitioners and supervisors. | PS 4 |
| 4 | To develop a before-and-after recovery validation module using safe, benign local canary triggers that confirms whether the tested ingestion, parsing, and rule-firing pipeline returns to baseline after remediation and records structured recovery evidence. | PS 5 |
| 5 | To evaluate the system in an isolated virtualized Wazuh lab across a three-tier benchmark (Baseline 1: native heartbeats + fixed thresholds; Baseline 2: telemetry health checks + seasonal rolling statistics; Proposed: hybrid Isolation Forest) measuring Precision, Recall, F1-score, benign False Positive Rate (≤ 5%), Mean Time to Detect (MTTD), impaired-rule identification rate, risk-ranking alignment (Spearman's rho and Kendall's tau), and canary recovery-evidence pass rate. | PS 1–PS 5 |

## Hybrid Detection Architecture Summary

- **Deterministic Telemetry Health Checks (Modes 1 to 3):** Directly catch explicit failures (Mode 1 full stoppage while agent stays active, Mode 2 partial field loss on Windows Security 4688 and Linux `auditd`, Mode 3 ingestion delivery lag).
- **Unsupervised Isolation Forest Layer (Mode 4):** Trained chronologically on normal diurnal baselines using five volume and composition features (`log1p(count)`, `ratio_to_slot_median`, `ewma_drop_ratio`, `slope_6w`, `event_id_entropy`) to flag gradual or time-dependent telemetry decline while keeping benign False Positive Rate ≤ 5%.
- **Portable Telemetry Adapter:** Lightweight local Python normalizer (~50 lines per adapter) translating live Wazuh telemetry and unit-tested offline Splunk/Elastic JSON exports into one canonical schema so core detection logic remains SIEM-agnostic.

## Potential Target Audience

- **SOC Analysts and SOC Managers (Primary):** Require trustworthy visibility into silent telemetry blind spots, impaired detections, and prioritized exposure levels.
- **Detection Engineers and SIEM Administrators (Primary Technical):** Use rule-dependency mapping, impaired-rule alerts, and benign canary recovery checks to diagnose and verify telemetry repairs.
- **Internal Blue Teams Using Wazuh or Open-Source SIEMs (Primary Organizational):** Gain a lightweight, zero-cost telemetry assurance system suited for modest hardware.
- **Managed Security Service Providers (MSSPs) (Prospective Secondary):** Can extend the portable adapter and recovery-verification workflow in future work for multi-client coverage assurance.
- **Cybersecurity Researchers and Students (Academic):** Can reuse the four-mode blind-spot taxonomy, benign fault scripts, and three-tier empirical benchmark.
