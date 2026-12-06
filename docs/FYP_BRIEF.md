# FYP Brief — SOC Detection Blind Spot Identification

> Single source of truth for this Final Year Project. Distilled from the user's
> ChatGPT master-context file and the APU IR briefing slides. Direction is chosen;
> most details are **provisional** pending research and supervisor approval.

## 1. Title

- **Working title (exact, do not change):** `SOC Detection Blind Spot Identification`
- **Never** rename it "BlindSOC" (rejected by the user).
- Formal/longer wording, scope and objectives remain **open**.
- APU title rules: short, memorable, **≤ 15 words**, and **must include an SDG keyword**
  (mandatory from the 2308 intake onward).

## 2. The idea (plain language)

A SOC watches endpoints, servers and network gear to catch attacks. It can *look*
healthy while its ability to detect certain attacks has quietly degraded — e.g. an
endpoint is still "online" in the SIEM, but specific security logs stop arriving, so
detection rules that rely on those logs silently stop working.

> "Instead of detecting cyberattacks, the system detects *why* a SOC might fail to
> detect cyberattacks."

Central question: *"How can a SOC know it is missing attacks it doesn't even know it
is missing?"*

### Example scenario
Wazuh SIEM, 50 endpoints. One Windows host stays online but its process-execution
logs stop. Analyst assumes monitoring is fine. Rules needing process events are now
impaired. The system spots the missing/degraded telemetry, maps affected rules (and
possibly ATT&CK techniques *where evidence supports it*), raises a blind-spot alert,
recommends restoring telemetry, and can validate recovery afterwards.

## 3. Hard constraints (lecturer)

**Prohibited as the project:** phishing · cybersecurity learning/awareness/CTF/training
platform · vulnerability scanning · malware analysis.

**Also avoid as the whole contribution:** generic AI-SIEM · generic ML IDS · generic ML
alert classification · plain Wazuh+SOAR integration · an ATT&CK visualization dashboard
alone · generic prompt-injection detector · threat-intel dashboard/API wrapper.

**API integration is never an objective** — APIs may be an implementation detail only.

Wazuh, ATT&CK, ML and threat intel may be *components*; the student's own custom logic
and evaluation must be the contribution (more than "install Wazuh / connect an API").

## 4. Candidate system functions (scope to be bounded)

1. Check security-log availability and collection health.
2. Identify missing / incomplete / delayed / degraded telemetry.
3. Map log sources & event fields to selected detection rules.
4. Determine which rules are affected by telemetry gaps.
5. Map affected capabilities to MITRE ATT&CK **only where evidence supports it**.
6. Assess risk of blind spots.
7. Dashboard of blind-spot alerts and findings.
8. Recommend remediation (investigate/restore log collection).
9. (Optional) Validate detection capability after remediation.
10. (Optional) ML for unusual/gradual telemetry behaviour.

Bound the scope: pick specific log sources, rules, platforms and scenarios that can be
validated. Do **not** claim to detect every unknown blind spot.

## 5. Provisional objectives (drafts, not approved)

1. Investigate the causes of detection blind spots in SOC environments.
2. Develop a system that identifies missing security logs and affected detection rules.
3. Assess the security risks associated with identified blind spots.
4. Evaluate the system's accuracy and effectiveness in a simulated SOC environment.

(ML variant exists if ML is shown to measurably beat rule-only baselines.)

## 6. Possible tech stack (not mandatory)

Wazuh · Sysmon · Windows Event Logs + selected Linux logs · Python · FastAPI (optional)
· PostgreSQL · Pandas · React · Docker · VMware/lab VMs · MITRE ATT&CK · Sigma/Wazuh
rules · NetworkX (optional dependency graphs) · Isolation Forest (optional ML).
Prefer a focused prototype over claiming support for every OS/SIEM/technique.

## 7. Evaluation ideas

Accuracy of blind-spot identification vs controlled scenarios · precision/recall/F1 on
labelled conditions · false-alarm rate on normal variation · gradual degradation vs full
stoppage · correct identification of affected rules · risk-assessment correctness vs a
rubric · latency/resource use · rule-only vs hybrid ML comparison · before/after
remediation validation.

Controlled scenarios: full log-source stoppage · partial event-category loss · missing
required fields · delayed delivery · agent online but one channel missing · gradual
event-volume decline · benign activity changes that should NOT be flagged.

## 8. Originality / competition (verify before claiming novelty)

The generic idea (telemetry health, detection coverage, blind-spot analysis) already
exists. Named for verification — **not yet independently confirmed**:
- Elastic SIEM Readiness (maps missing data sources to rules/ATT&CK coverage).
- Open-source `deadair` — https://github.com/alephnull-sh/deadair
- "DetectTrace" (scope needs verification).
- Commercial SIEM rule-health / suppression / coverage / backtesting features.

Possible differentiators: endpoint/source-specific dependency mapping · partial gaps
(not just disconnected agents) · controlled event-based validation of real detection
capability · precise rule/technique impairment identification · asset-aware risk
prioritisation · post-remediation verification · ML for gradual deterioration vs fixed
thresholds.

**Rule:** do current literature/product/repo research first. Never say "nobody has done
this" from limited searches. Distinguish facts, examples, assumptions and unverified
claims.

### APU seniors' prior FYPs — open item
User specifically wants a careful check of public APU/LinkedIn SOC FYPs, papers, GitHub
and commercial systems. Prior effort was **not** a verified catalogue; absence of a
match does not prove none exists. Verify author, ownership and year; compare scope,
architecture, algorithm and evaluation, not just titles.

## 9. Alternative ideas on record (NOT selected)
ReTrace (retrospective intel correlation) · VerifiSOC (evidence/contradiction-aware
verdict verification) · RuleGuard (detection-rule regression testing) · ShadowSOC
(alert-suppression risk auditing) · ThreatWeaver (low-severity multi-stage attack
reconstruction) · SOC-Guard (prompt-injection protection for AI SOC) · ContainIQ
(business-impact-aware containment). Kept only as fallbacks.

## 10. APU admin & logistics (from IR briefing slides)

- Module: **CT052-3-3** (Investigation Report / FYP Part-1).
- Supervisor / project manager: **Ts Umapathy Eaganathan**, Senior Lecturer (DF, ISS, CYB).
- System: **FYPBank / FYPPGBank** via **APSpace** — used for proposal, meeting
  scheduling, meeting logs and the ethics form.
- Proposal fields: title, description (**≤ 1000 chars**), introduction, aim, objectives,
  problem statement, target audience, **SDG mapping (mandatory keyword in title)**,
  keywords, and **3–5 proposed supervisors** (may not get first choice).
- FYP is **output/product-based**, not research-only — must ship an end product/solution.
- Minimum **3 supervisor meetings per semester** (F2F or Teams), each with a meeting log
  (Part 1 discussion items · Part 2 record of discussion · Part 3 action list).
  Book consultations ≥ 4 days ahead.
- Assessment weighting shown: 100% (semester 1) / 200% (semester 2).

### Key dates
| Milestone | Date |
|---|---|
| 1st class | 4 Dec 2026 |
| 2nd class | 11 Dec 2026 |
| 3rd class | 15 Jan 2027 |
| 4th class | 3rd week Feb 2027 |
| 5th class | 4th week Feb 2027 |
| FYP prep | Apr 2027 |
| FYP document + source code submission | 21 Jul 2027 |
| FYP presentation (physical only) | 26 Jul 2027 |
| Immediate next: prepare **Chapter 1 + Chapter 2** contents for next week | — |

## 11. Current status / still open
Formal title wording · problem statement · research gap & originality proof · exact
scope/platforms/log sources · whether ML is genuinely needed + which algorithm · final
objectives · architecture · dataset/test scenarios · evaluation metrics · dashboard
design · tech stack · APU duplication check · **supervisor approval**.

---
*Sources: user's ChatGPT master-context txt + APU IR Briefing Session slides (30 slides).
All example dashboard numbers in the source are illustrative, not real results.*
