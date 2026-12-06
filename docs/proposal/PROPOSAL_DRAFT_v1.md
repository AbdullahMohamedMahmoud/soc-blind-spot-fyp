# FYP Proposal Draft v1 — SOC Detection Blind Spot Identification

> Draft for FYPBank. All of this is editable. SDG keyword is built into the title
> as APU requires. Objectives are written as solutions to the problem statements.
> Status: **draft for your review and supervisor approval** — nothing is final.

---

## Project Title (CHOSEN)

> **A Resilient Security Monitoring System for Identifying Detection Blind Spots in SOC Infrastructure**

(13 words. Chosen by the user on 2026-12-06.)

Short name / core idea kept: "SOC Detection Blind Spot Identification".

<details><summary>Other options considered (not chosen)</summary>

- B (15 words): A Resilient Monitoring System for Identifying Security Detection Blind Spots to Strengthen SOC Infrastructure Reliability
- C (12 words): Building Resilient SOC Infrastructure by Identifying Security Detection Blind Spots and Risks
</details>

### SDG keyword
- SDG chosen: **SDG 9 — Industry, Innovation and Infrastructure.**
- Keyword in title: **"Resilient" + "Infrastructure"** (SDG 9 is about resilient infrastructure).
- Why it fits: a SOC is the security infrastructure of an organisation. A SOC with
  blind spots is fragile infrastructure. Making it reliable = resilient infrastructure.

> Your old working title "SOC Detection Blind Spot Identification" is kept as the
> short name / core idea; these are the formal 12–15 word versions with the SDG word.

---

## Problem Statements (3–5)

1. **A SOC can look healthy while it is actually blind.** An endpoint stays "online"
   in the SIEM, but specific security logs stop arriving, so the analyst assumes
   monitoring works when it no longer does.

2. **Detection rules fail silently when their telemetry is missing.** A rule that
   needs process-execution events keeps "existing" but stops catching anything once
   those events stop — and nothing tells the SOC the rule went dead.

3. **Existing checks only catch a fully disconnected agent, not partial decay.** An
   agent can stay connected while one log channel or one required field quietly drops,
   and gradual decline is missed until an attack is already undetected.

4. **The SOC cannot see which detections a gap actually breaks, or how risky it is.**
   A missing log source may affect one low-value rule or many critical ones; without
   mapping gaps to affected rules and asset value, teams cannot prioritise a fix.

5. **After a fix, there is no easy proof that detection truly recovered.** Restoring a
   log source is assumed to restore detection, but this is rarely validated against a
   known-good baseline.

---

## Project Aim

To develop a resilient, hybrid SOC monitoring system that uses rule-based checks and
machine learning to identify detection blind spots caused by missing or degraded
security telemetry, determine which detection rules are affected, assess the risk, and
validate recovery after a fix — in a controlled lab environment.

---

## Machine Learning in this project (required by preferred supervisor)

ML is a genuine part of the system, not an add-on. It splits cleanly from the rules:

- **Rule-based layer** — catches explicit, known failures (a log source fully stops, a
  required field is missing, delivery is delayed).
- **ML layer** — learns each endpoint's *normal* telemetry pattern and flags **gradual
  or abnormal decline** the fixed rules miss (e.g. events falling 1000 → 500 → 80/hour
  while the endpoint still reports as online).
- **Algorithm:** **Isolation Forest** (unsupervised anomaly detection) — suits "this
  telemetry looks abnormal" with little or no labelled data, and is light to train in a
  lab. Autoencoder is a possible alternative to note.
- **How it earns its place:** the evaluation **compares rule-only vs hybrid (rules+ML)**
  accuracy on controlled scenarios, so ML is included only if it measurably improves
  detection of blind spots — not "to sound advanced".

> Caveat to keep honest: event count alone is not proof of failure (workload, time of
> day and device role vary it). Features and baseline windows must be designed carefully
> and tested against benign variation that should NOT be flagged.

---

## Project Objectives (5; each solves a problem statement)

| # | Objective | Solves PS |
|---|---|---|
| 1 | To investigate the causes of detection blind spots in SOC environments, including full stoppage, partial field loss, delay, and gradual telemetry decline. | PS 1, PS 3 |
| 2 | To develop a hybrid system that detects missing and degraded security telemetry using rule-based checks and a machine learning model, and identifies the specific detection rules whose function is impaired. | PS 2, PS 3 |
| 3 | To design a risk-assessment method that scores each blind spot using the affected rules and the value of the affected asset. | PS 4 |
| 4 | To develop a validation step that checks, before and after remediation, whether detection capability for the affected rules has actually recovered. | PS 5 |
| 5 | To evaluate the accuracy and effectiveness of the system against controlled SOC degradation scenarios, comparing rule-only versus hybrid machine-learning performance in a simulated lab. | all |

> Objectives are in plain language. Complexity comes from the system (rule-impairment
> mapping, ML telemetry-drift detection, risk scoring, before/after validation), not the
> wording. ML lives in Objective 2 (build) and Objective 5 (prove it beats rules alone).

---

## Potential Target Audience

- **SOC analysts and SOC managers** — who need to trust that "green" means truly monitored.
- **Detection engineers** — who build and maintain detection rules and need to know when a rule has gone blind.
- **Blue teams / internal security teams** in organisations running a SIEM (e.g. Wazuh).
- **MSSPs (managed security service providers)** — who monitor many clients and must prove coverage.
- **(Academic)** researchers and students in detection engineering and SOC reliability.

---

## Description (for FYPBank's Description box — paste this; ~980 chars)

> This project develops a resilient SOC monitoring system that identifies blind spots in
> a Security Operations Center, points where security logs are missing or degraded so
> detection rules silently stop working, even while endpoints appear online. It combines
> rule-based checks with a machine learning model (Isolation Forest) that learns each
> endpoint's normal telemetry and flags gradual or abnormal decline the rules miss. The
> system maps gaps to the specific detection rules they impair, scores the risk using
> affected rules and asset value, recommends remediation, and validates whether detection
> recovers afterwards. It is built on an open-source SIEM (Wazuh) in a controlled lab and
> evaluated against defined degradation scenarios, comparing rule-only versus hybrid ML
> accuracy. The aim is a system that identifies detection blind spots; its objectives are
> to investigate their causes, build the hybrid detection system, assess blind-spot risk,
> validate recovery, and evaluate accuracy. Target users are SOC analysts, detection
> engineers and blue teams running a SIEM. It aligns with SDG 9 (resilient infrastructure).

---

## Old one-line description (superseded by the ML version above)

> This project develops a resilient SOC monitoring system that identifies "blind spots"
> in a Security Operations Center — points where security logs are missing or degraded
> so that detection rules silently stop working, even while endpoints appear online. The
> system detects missing or incomplete telemetry, maps it to the specific detection rules
> it impairs, scores the risk using affected rules and asset value, recommends
> remediation, and validates whether detection recovers afterwards. It is built on an
> open-source SIEM (Wazuh) in a controlled lab and evaluated against defined degradation
> scenarios. The contribution is the custom impairment-mapping, risk-scoring and
> validation logic, aligned to SDG 9 (resilient infrastructure).

---

## Open items before this is final
- Pick Title A, B or C (or tweak).
- Confirm SDG 9 is the right fit (SDG 9 is the natural one; SDG 16 is a weaker fallback).
- Confirm 4 vs 5 objectives with the supervisor.
- Supervisor approval + APU duplication check (see originality note).
- Propose 3–5 supervisor names in FYPBank (admin step, your choice).
