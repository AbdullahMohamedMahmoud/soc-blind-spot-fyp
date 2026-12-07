# Chapter 1 — Introduction

> **Draft for student review and supervisor approval. Nothing here is final.**
> Project: *A Resilient Security Monitoring System for Identifying Detection Blind
> Spots in SOC Infrastructure* (short name: SOC Detection Blind Spot Identification).
> Module CT052-3-3, Asia Pacific University. Supervisor: Ts Umapathy Eaganathan.
> SDG 9 — Industry, Innovation and Infrastructure.
> Sources: `docs/FYP_BRIEF.md`, `docs/proposal/PROPOSAL_DRAFT_v1.md`,
> `docs/proposal/SCOPE_AND_PLAN.md`, `docs/research/ORIGINALITY_AND_PRIOR_WORK.md`.

---

## 1.1 Background

A Security Operations Center (SOC) is the part of an organisation that watches its
computers, servers and network devices to catch cyberattacks. Analysts in a SOC do
not watch the machines directly. Instead, the machines send records of what they are
doing — these records are called logs, or more generally *telemetry*. Examples are a
record of a program starting on a Windows computer, a user logging in, or a network
connection being made.

These logs are collected by a central system. In this project that system is **Wazuh**,
an open-source Security Information and Event Management (SIEM) tool. A SIEM gathers
telemetry from many endpoints, stores it, and runs **detection rules** over it. A
detection rule is a saved condition: when certain events appear in the logs, the rule
fires and raises an alert for an analyst to investigate.

The important point for this project is that detection depends completely on the
telemetry. A rule can only catch an attack if the logs it needs are actually arriving.
If the right logs stop coming in, the rule keeps existing in the system but quietly
stops catching anything. The SIEM may still show the endpoint as "online", so the
analyst assumes everything is being monitored, when in fact part of the monitoring has
gone dead. A SOC can therefore *look* healthy while its real ability to detect certain
attacks has silently degraded.

The central question this project addresses is: *how can a SOC know it is missing
attacks it does not even know it is missing?*

## 1.2 Problem Statement

Five specific problems motivate this project.

First, **a SOC can look healthy while it is actually blind.** An endpoint stays shown
as "online" in the SIEM, but specific security logs stop arriving. The analyst assumes
monitoring is working when it no longer is.

Second, **detection rules fail silently when their telemetry is missing.** A rule that
needs process-execution events keeps existing, but once those events stop arriving the
rule stops catching anything. Nothing tells the SOC that the rule has gone dead.

Third, **existing checks tend to catch only a fully disconnected agent, not partial
decay.** An agent can stay connected while one log channel, or one required field
inside the events, quietly drops out. Gradual decline is missed until an attack has
already gone undetected.

Fourth, **the SOC cannot easily see which detections a gap actually breaks, or how
risky that is.** A missing log source might affect one low-value rule, or many critical
ones. Without mapping each gap to the rules it impairs and to the value of the affected
asset, teams cannot judge which gaps to fix first.

Fifth, **after a fix, there is no easy proof that detection truly recovered.** Restoring
a log source is assumed to restore detection, but this is rarely checked against a
known-good baseline.

## 1.3 Project Aim

To develop a resilient, hybrid SOC monitoring system that uses rule-based checks and
machine learning to identify detection blind spots caused by missing or degraded
security telemetry, determine which detection rules are affected, assess the risk, and
validate recovery after a fix — in a controlled lab environment.

## 1.4 Project Objectives

1. To investigate the causes of detection blind spots in SOC environments, including
   full stoppage, partial field loss, delay, and gradual telemetry decline.
2. To develop a hybrid system that detects missing and degraded security telemetry
   using rule-based checks and a **machine learning model**, and identifies the
   specific detection rules whose function is impaired.
3. To design a risk-assessment method that scores each blind spot using the affected
   rules and the value of the affected asset.
4. To develop a validation step that checks, before and after remediation, whether
   detection capability for the affected rules has actually recovered.
5. To evaluate the accuracy and effectiveness of the system against controlled SOC
   degradation scenarios, comparing rule-only versus hybrid machine-learning
   performance in a simulated lab.

The machine learning element lives in Objective 2 (it is built as part of the system)
and Objective 5 (it must be shown to beat the rule-only baseline, or it is not kept).
The chosen algorithm is **Isolation Forest**, an unsupervised anomaly-detection method
that suits "this telemetry looks abnormal" when there is little or no labelled data and
is light to train in a lab. Its job is to flag gradual or abnormal decline — for
example event volume slowly falling while the endpoint still reports as online — that
the fixed rules miss. A caveat is kept honest throughout: event count on its own is not
proof of failure, because workload, time of day and device role change it, so the
features and baseline must be tested against benign variation that should *not* be
flagged.

## 1.5 Project Scope

The scope is deliberately bounded so each part can be built and measured in one FYP
cycle. The system is built and tested only in a **controlled lab**, never against real
or external targets.

**In scope:**

- **SIEM:** Wazuh only (manager plus agents). No other SIEM is targeted.
- **Endpoints:** Windows telemetry via **Sysmon**, collected by the Wazuh agent, plus a
  **small selected set of Linux logs** from one Linux endpoint to show the method is not
  Windows-only. The exact Sysmon event IDs and Linux log files are fixed during lab
  build, not invented in advance.
- **Detection rules:** a small fixed set, planned at roughly **5–10 rules**, each tied to
  a known telemetry source so that "this source is degraded → these specific rules are
  impaired" can be shown and measured.
- **Blind-spot types (four):** full stoppage, partial field loss, delayed delivery, and
  gradual decline. Gradual decline is the case the machine learning layer targets.
- **Machine learning:** **Isolation Forest** on telemetry features (such as event volume
  per source over time, inter-arrival timing, and field-completeness ratios), kept only
  if it measurably beats the rule-only baseline.
- **Risk scoring:** a method combining which rules are impaired and the value of the
  affected asset, against a rubric defined by the student (not claimed to be an industry
  standard).
- **Before/after validation:** a check that detection for the affected rules actually
  recovers after a fix, compared to a known-good baseline.

**Out of scope:** not every operating system (no macOS, network appliances or
cloud-native sources beyond the bounded set); not every SIEM (Wazuh only); not full
MITRE ATT&CK coverage (ATT&CK is referenced only where evidence supports it for the
small rule set); not detection of every possible unknown blind spot; not production
deployment; and no offensive actions against real or external systems.

## 1.6 Significance and Target Audience

The significance of the project is that it addresses a gap that is easy to miss: a SOC
that believes it is monitoring something it is no longer monitoring. By making silent
telemetry loss visible, mapping it to the exact rules it breaks, and proving recovery
after a fix, the system helps a security team trust that "green" really means monitored.

The intended audiences are:

- **SOC analysts and SOC managers**, who need to trust that an endpoint shown as healthy
  is truly being watched.
- **Detection engineers**, who build and maintain detection rules and need to know when
  a rule has gone blind.
- **Blue teams and internal security teams** in organisations running a SIEM such as
  Wazuh.
- **Managed security service providers (MSSPs)**, who monitor many clients and must be
  able to prove coverage.
- **Academic researchers and students** working on detection engineering and SOC
  reliability.

## 1.7 SDG Alignment

This project aligns with **United Nations Sustainable Development Goal 9 — Industry,
Innovation and Infrastructure**, which concerns building resilient infrastructure.

A SOC is the security infrastructure of an organisation. A SOC with hidden blind spots
is fragile infrastructure: it can fail without anyone noticing. Making that monitoring
reliable — so that failures in detection are surfaced, understood and fixed — makes the
infrastructure resilient. The SDG keyword is carried in the project title through the
words "Resilient" and "Infrastructure", as APU requires.

## 1.8 Chapter Summary

This chapter introduced the problem that a SOC depends entirely on its telemetry to
detect attacks, and that this telemetry can quietly fail while the SOC still appears
healthy. It set out five problem statements covering silent blindness, silent rule
failure, partial decay, unassessed impact, and unverified recovery. From these it stated
the project aim, five objectives (including a machine learning objective using Isolation
Forest), and a deliberately bounded scope built on Wazuh in a controlled lab. It
described who benefits from the work and how the project aligns with SDG 9. The next
chapter reviews the existing concepts, tools and research relevant to this problem and
sets out the research gap this project targets.
