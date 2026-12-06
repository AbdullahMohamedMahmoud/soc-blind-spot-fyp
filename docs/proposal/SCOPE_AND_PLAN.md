# FYP Scope & Plan — A Resilient Security Monitoring System for Identifying Detection Blind Spots in SOC Infrastructure

> **Draft for your review and supervisor approval — nothing here is final.**
> Short name / core idea: "SOC Detection Blind Spot Identification". SDG 9.
> This plan deliberately bounds the work so it can be built and measured in one
> FYP cycle. Where something is assumed or not yet verified, it says so.
> Sources: `docs/FYP_BRIEF.md`, `docs/proposal/PROPOSAL_DRAFT_v1.md`,
> `docs/research/ORIGINALITY_AND_PRIOR_WORK.md`. Date: 2026-12-06.

---

## 1. Project summary

A Security Operations Center (SOC) can look healthy while it has quietly gone
blind: an endpoint still reports as "online", but specific security logs stop
arriving, so the detection rules that depend on those logs silently stop
working. This project builds a system that watches the health of security
telemetry, detects when it is missing or degraded, maps the gap to the specific
detection rules it impairs, scores the risk, recommends a fix, and checks
whether detection recovers afterwards. It combines a **rule-based layer** (for
known, explicit failures) with a **machine-learning layer** (Isolation Forest,
for gradual or abnormal decline the fixed rules miss), and the evaluation
compares rule-only versus hybrid performance so the ML has to earn its place.
Everything is built and tested in a controlled lab on the open-source SIEM
**Wazuh**; this is a focused prototype, not a product for every SOC.

---

## 2. In scope — what this FYP will actually build and test

This is the bounded set. It is chosen so each piece can be validated against
controlled scenarios.

- **Operating systems (bounded):**
  - **Windows** endpoint telemetry via **Sysmon**, collected by the Wazuh agent.
  - A **small selected set of Linux logs** (for example authentication and
    system logs) from one Linux endpoint, to show the method is not
    Windows-only.
  - *Assumption:* exactly which Sysmon event IDs and which Linux log files are
    used will be fixed during lab build and written down then — not invented
    here.
- **SIEM (one only):** **Wazuh** (manager + agents). No other SIEM is targeted.
- **Detection rules (small, defined set):** a **small fixed set of detection
  rules** (planned: roughly 5–10), each tied to a known telemetry source, so
  that "this source is degraded → these specific rules are impaired" can be
  demonstrated and measured. The exact rules are selected and listed during lab
  build.
- **Blind-spot types handled (the four the brief names):**
  1. **Full stoppage** — a log source stops completely.
  2. **Partial field loss** — the source still sends events, but a required
     field is missing.
  3. **Delayed delivery** — events still arrive but late.
  4. **Gradual decline** — event volume slowly falls while the endpoint still
     reports online (this is the case the ML layer targets).
- **Machine-learning component:** **Isolation Forest** (unsupervised anomaly
  detection) trained on **telemetry features** (for example event volume per
  source over time windows, inter-arrival timing, field-completeness ratios).
  The exact feature list is finalised during build and justified against benign
  variation. ML is included **only** if the evaluation shows it measurably beats
  rule-only detection.
- **Risk scoring:** a method that scores each blind spot using **(a) which rules
  are impaired** and **(b) the value of the affected asset**, against a written
  rubric. The rubric is defined by the student; it is not claimed to be an
  industry standard.
- **Before/after validation:** a step that checks whether detection capability
  for the affected rules has actually recovered after a fix, compared to a
  known-good baseline.

---

## 3. Out of scope — what this FYP will NOT do

Stated plainly so expectations stay honest:

- **Not every operating system.** Only the bounded Windows + small Linux set
  above. Not macOS, not network appliances, not cloud-native log sources.
- **Not every SIEM.** Wazuh only. Not Elastic, Splunk, Sentinel, QRadar, etc.
- **Not every MITRE ATT&CK technique.** ATT&CK may be referenced **only where
  the evidence supports it** for the small rule set; the project does **not**
  claim full ATT&CK coverage mapping. No ATT&CK technique IDs are asserted in
  this plan (they are chosen and verified during build, if used at all).
- **Not detection of all unknown blind spots.** The system detects the defined
  degradation types against controlled scenarios. It does **not** claim to find
  every possible blind spot a real SOC could have.
- **Not production deployment.** Lab prototype only. No hardening, scale,
  multi-tenant, or live-SOC rollout.
- **No offensive actions.** No attacks against real or external systems. Any
  attack-style activity is limited to controlled, authorized lab tests used to
  check whether a rule fires.

**Lecturer-prohibited project types — confirmed NONE apply:**

| Prohibited | Does this FYP do it? |
|---|---|
| Phishing | No. |
| Cybersecurity learning / awareness / CTF / training platform | No. |
| Vulnerability scanning | No. |
| Malware analysis | No. |

The contribution is the student's own impairment-mapping, risk-scoring, ML-drift
and validation logic plus its measured accuracy — not "install Wazuh" or "connect
an API". API use, if any, is an implementation detail, never an objective.

---

## 4. Lab setup (planned — not yet built)

> **Status: PLANNED. Nothing in this section has been built or verified yet.**
> Exact versions, host counts and resource sizes are fixed at build time and
> recorded then.

- **Virtual machines (planned):**
  - 1× **Wazuh manager** VM (the SIEM server).
  - 1–2× **Windows** endpoint VMs with the **Wazuh agent** and **Sysmon**
    installed.
  - 1× **Linux** endpoint VM with the Wazuh agent and the selected logs.
  - An isolated lab network (for example VMware or equivalent); no connection to
    any production or external target.
- **Telemetry (planned):** Sysmon on Windows feeding the Wazuh agent; selected
  Linux logs on the Linux host.
- **How controlled degradation is injected (planned, non-destructive, reversible):**
  - **Full stoppage:** stop the log channel or the agent service feeding one
    source.
  - **Partial field loss:** alter the collection config so a required field is
    dropped from forwarded events.
  - **Delayed delivery:** throttle or buffer the feed so events arrive late.
  - **Gradual decline:** reduce event volume in steps over time (the ML target
    case).
  - **Benign control:** normal workload variation that should **NOT** be flagged,
    used to measure false alarms.
  - *Assumption:* the exact mechanism for each injection (which service, config
    key or tool) is confirmed against Wazuh/Sysmon documentation during build and
    written down — not assumed here. Each injection must be cleanly reversible so
    the "after-fix" recovery check is valid.

---

## 5. Methodology — build each objective, then evaluate it

Objectives are taken from `PROPOSAL_DRAFT_v1.md`. Each is built and then measured.

| Objective | How it is built | How it is evaluated |
|---|---|---|
| **1. Investigate blind-spot causes** | Desk study + lab observation of the four degradation types on real Wazuh telemetry. | A written, evidenced classification of the causes actually reproduced in the lab. |
| **2. Build the hybrid detection system (rules + ML)** | Rule-based checks for full stoppage / missing field / delay; Isolation Forest on telemetry features for gradual decline; map each detected gap to the specific impaired rules. | Detection accuracy on each controlled scenario (below), plus correct identification of which rules are impaired. |
| **3. Risk scoring** | Scoring method combining impaired rules + asset value, against a written rubric. | Scores compared to the rubric's expected outcome on each scenario. |
| **4. Before/after recovery validation** | A step that re-checks detection capability for affected rules after the injected fault is reversed. | Confirms detection returns to the known-good baseline after remediation. |
| **5. Evaluate accuracy & rule-only vs hybrid** | Run the full pipeline across all scenarios in the lab. | The metrics below, including the **rule-only vs hybrid** comparison. |

**Controlled degradation scenarios (the test set):**

1. Full log-source stoppage.
2. Partial field loss (required field missing).
3. Delayed delivery.
4. Gradual event-volume decline (ML target).
5. Benign workload change that must **NOT** be flagged (false-alarm control).

**Metrics:**

- **Accuracy** of blind-spot identification vs the known (labelled) scenario.
- **Precision / Recall / F1** on the labelled conditions.
- **False-alarm rate** on benign variation (scenario 5).
- **Rule-only vs hybrid (rules + ML)** comparison — ML is kept only if it
  measurably improves results, especially on gradual decline.
- **Correct identification of affected rules** per scenario.
- **Risk-score correctness** vs the rubric.
- **Before/after recovery check** — did detection actually return after the fix.

Because the lab scenarios are injected by the student, each test case is
**labelled** (we know the true answer), which is what makes these metrics
meaningful.

---

## 6. Risks & assumptions (honest)

- **Event count alone is not proof of failure.** Volume varies with workload,
  time of day and device role. Features and baseline windows must be designed
  carefully and tested against benign variation that should **not** be flagged
  (scenario 5). This is the main validity risk for the ML layer.
- **ML needs labelled / controlled data.** Isolation Forest is unsupervised, but
  the *evaluation* still needs known-true scenarios. These come only from the
  controlled lab injections — real production labels are not available.
- **Scope must stay bounded.** The temptation to add more OSes, more rules, or
  full ATT&CK coverage would make nothing finishable or measurable. The small
  fixed rule set and the five scenarios are the guardrail.
- **Lab setup is not built yet.** Section 4 is a plan. Exact tool versions,
  config keys and the degradation mechanisms must be confirmed against real
  Wazuh/Sysmon behaviour during build — not assumed.
- **Originality is not proven, only argued.** Prior work exists (`deadair`,
  Elastic SIEM Readiness, DeTT&CT, Atomic Red Team). The defensible gap is the
  *combination* (partial degradation → impaired rules → asset-aware risk → fix →
  before/after validation, measured on controlled Wazuh scenarios). A proper
  academic database search (IEEE/ACM/Scopus) and an APU internal duplication
  check with the supervisor are still outstanding. Absence of a match is **not**
  proof of originality.
- **No fabricated specifics.** No CVEs, ATT&CK technique IDs, log field names or
  tool flags are asserted in this plan. Any such specific is verified against
  documentation or live output before it goes into the build or report.
- **Supervisor approval is pending.** Title, objectives, SDG fit and scope are
  all subject to supervisor sign-off.

---

## 7. Timeline (mapped to known APU dates)

> Dates from `docs/FYP_BRIEF.md`. FYP is output/product-based and spans two
> semesters (100% / 200% weighting).

| APU milestone | Date | Planned work for this FYP |
|---|---|---|
| 2nd class | **11 Dec 2026** | **Immediate next task: prepare Chapter 1 & Chapter 2 content** — introduction, problem statement, aim/objectives, and the literature/prior-work review (building on the originality note). Finalise title, SDG and objectives for supervisor. |
| 3rd class | **15 Jan 2027** | Lock scope (this document), start lab build: Wazuh manager + agents, Sysmon, select the small rule set. Draft methodology chapter. |
| 4th class | **3rd week Feb 2027** | Lab running; implement rule-based detection layer and the degradation-injection scenarios. Begin collecting telemetry features. |
| 5th class | **4th week Feb 2027** | Implement the Isolation Forest ML layer and risk scoring. Start rule-only vs hybrid testing. |
| FYP prep | **Apr 2027** | Full evaluation across all five scenarios; before/after recovery validation; write up results. Fix gaps found in testing. |
| FYP document + source code submission | **~21 Jul 2027** | Final report and working source code delivered. |
| FYP presentation (physical) | **~26 Jul 2027** | Demo and defence. |

**Immediate next task (restated):** prepare **Chapter 1 + Chapter 2** content for
the week of the 2nd class (11 Dec 2026).

---

## 8. What could not be verified in this draft

- Exact Wazuh/Sysmon config keys and the precise mechanism for each degradation
  injection — **planned, confirmed against docs at build time.**
- The exact detection rules and their telemetry dependencies — **chosen at lab
  build.**
- The exact ML feature list and baseline-window sizes — **finalised and
  justified at build.**
- Originality / no-duplication — **argued, not proven**; needs an academic
  database search and an APU internal check with the supervisor.
- Supervisor approval of title, scope and objectives — **pending.**
