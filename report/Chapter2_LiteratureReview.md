# Chapter 2 — Literature Review

> **Draft for student review and supervisor approval. Nothing here is final.**
> Project: *A Resilient Security Monitoring System for Identifying Detection Blind
> Spots in SOC Infrastructure* (short name: SOC Detection Blind Spot Identification).
> Module CT052-3-3, Asia Pacific University. Supervisor: Ts Umapathy Eaganathan.
> Sources used for related work are limited to those already verified in
> `docs/research/ORIGINALITY_AND_PRIOR_WORK.md`. Verified/unverified labels are
> carried over from that document unchanged. No new sources are added here.

---

## 2.1 Introduction to the Review

This chapter reviews the concepts, tools and research that surround the problem of
detection blind spots in a Security Operations Center (SOC). It has three purposes.
First, to explain the background ideas the project builds on: how SOC detection works
and why it depends on telemetry. Second, to describe the problem domain itself —
detection coverage gaps and blind spots — and the terms used to talk about it. Third,
to review existing systems and research that already address parts of the problem, so
that the project can state honestly what is already done and where its own contribution
lies.

The review is deliberately careful about evidence. Where a source was opened and read,
it is marked **verified**. Where a figure comes from a vendor's own marketing or
assessment, it is flagged as **vendor-reported** and treated as a claim rather than an
independent fact. Where something could not be confirmed, it is excluded from the
related-work comparison. This honesty is carried over directly from the project's
originality note and is a requirement of the graded work.

## 2.2 SOC Detection and the Role of Telemetry

A SOC detects attacks indirectly. The monitored machines — endpoints, servers and
network devices — generate records of their activity, and the SOC reasons over those
records rather than over the machines themselves. These records are the **telemetry**,
often simply called logs.

**Log sources** are the origins of this telemetry. On a Windows endpoint, a particularly
useful source is **Sysmon** (System Monitor), a Windows system service that records
detailed events such as process creation, network connections and file changes, in a
more detailed and consistent form than the default Windows logs. On a Linux endpoint,
authentication and system logs provide comparable records. In this project, telemetry
from both is collected by a Wazuh agent installed on each endpoint.

A **SIEM** (Security Information and Event Management system) is the central platform
that collects telemetry from many sources, stores it, and analyses it. **Wazuh** is the
open-source SIEM used in this project. It has a manager (the server) and agents
(installed on each monitored endpoint) that forward the telemetry.

A **detection rule** is the logic that turns telemetry into an alert. It is a saved
condition describing a pattern of events that is suspicious; when matching events appear
in the collected telemetry, the rule fires and an analyst is alerted. The essential
dependency, which the whole project rests on, is this: a detection rule can only work if
the telemetry it relies on is actually arriving. A rule that needs process-execution
events is useless the moment those events stop, even though the rule itself is still
present and enabled in the SIEM.

## 2.3 Detection Coverage Gaps and Blind Spots

A **detection blind spot** is a situation where the SOC cannot detect something it
believes it can. The useful distinction for this project comes from the Conifers
"white-space detection" glossary (verified), which separates two kinds of gap: a
**telemetry gap**, where the data never arrives in the first place, and a **detection
gap**, where the data does arrive but no rule reads it. This project focuses mainly on
the telemetry-gap side — telemetry that used to arrive and has stopped or degraded — and
on the consequence that detection rules depending on that telemetry silently stop
working.

The problem is widely recognised in practice. A SANS practitioner article, "You Can't
Detect What You Can't See" (verified; industry/practitioner source, not academic),
describes teams writing rules against log sources that lack the right fields and having
blind spots they are unaware of. This is a direct, named statement of the exact problem
this project targets.

The scale of the problem is harder to state with confidence. A Kaspersky SOC-assessment
press release (verified that the source exists) reports a mean correlation-rule coverage
of around 43% across the organisations it assessed — implying that over half of the
ingested data has no active detection logic over it. This figure is **vendor-reported**
and must be cited as a vendor claim, not an independent fact.

Finally, the premise that detection rules are not static is supported by an arXiv
preprint, "Evolution of Log-Based Detection Rules in Public Repositories"
(arxiv.org/abs/2605.05383, verified by reading the abstract/HTML). It studies how
log-based detection rules change over time and finds that many rules keep alternating
between widening coverage and cutting false positives rather than settling. As a
**preprint**, it is treated as supporting context, not peer-reviewed proof. Together
these sources establish that coverage gaps are real, acknowledged by practitioners, and
driven in part by rules and telemetry that shift over time.

## 2.4 Review of Existing Systems and Related Work

The general idea of watching whether a SOC's telemetry and detection coverage has
quietly broken is **not new**. Several tools and products already do parts of it. Each
system below is one that was verified in the project's originality research; for each,
this section states what it does and how this FYP differs. No unverified tool is cited
as prior work.

### 2.4.1 deadair (open-source, Go)

*(github.com/alephnull-sh/deadair — verified, README read.)*

`deadair` is the closest existing tool to this project's core idea. It reads the live,
enabled detection rules in a SIEM, works out which input sources each rule declares, and
then checks the real sources behind those rules for missing or stale data, ingest delay,
schema mismatch and missing fields. It supports Elastic, OpenSearch and Microsoft
Sentinel, runs locally and is read-only.

**How this FYP differs:** `deadair` does not support Wazuh. According to its README it
checks telemetry presence and health only — it does not validate the rule logic or prove
that an attack would actually fire. It has no asset-aware risk scoring, no
post-remediation validation that detection has recovered, and no controlled-scenario
evaluation study. This project adds exactly those missing pieces on a Wazuh-based lab.

### 2.4.2 Elastic Security — SIEM Readiness

*(elastic.co/blog/siem-readiness — verified, vendor page plus search snippet.)*

Elastic describes SIEM Readiness (a technical preview at the version noted in the source)
as a capability giving a centralised, continuously updated, actionable view of the SIEM's
operational health. It overlaps the goal of asking "is my SIEM healthy and are my data
sources present".

**How this FYP differs:** it is an Elastic-only commercial feature, tied to Elastic's
stack rather than Wazuh. It is a vendor feature rather than an independent, evaluable
research method, and there is no published accuracy study against controlled degradation
scenarios of the kind this project runs.

### 2.4.3 Elastic — MITRE ATT&CK coverage page

*(elastic.co/guide/en/security/8.19/rules-coverage.html — verified, docs read.)*

This Elastic feature shows which MITRE ATT&CK tactics and techniques are covered by the
installed and enabled detection rules, both prebuilt and custom. It overlaps the idea of
mapping rules to ATT&CK coverage.

**How this FYP differs:** it shows whether a rule *exists* for a technique, not whether
the telemetry that rule needs is still arriving. In other words it answers "do I have a
rule?" and not "is the rule blind?" — which is the question this project is built around.

### 2.4.4 DeTT&CT (Rabobank CDC, open-source)

*(github.com/rabobank-cdc/DeTTECT — verified, wiki read.)*

DeTT&CT helps blue teams score and compare data-source quality, visibility coverage and
detection coverage, and map these to MITRE ATT&CK through Navigator layers. It overlaps
the idea of mapping log sources and fields to ATT&CK and scoring visibility.

**How this FYP differs:** DeTT&CT is a manual, administrative, offline framework — the
analyst scores YAML files by hand. It is a planning and assessment aid, not a live
monitor of telemetry that has just stopped. It offers no real-time blind-spot alerting
and no automated detection of rule impairment from live data, both of which this project
provides.

### 2.4.5 Atomic Red Team (Red Canary, open-source)

*(github.com/redcanaryco/atomic-red-team — verified, summarised from multiple source
descriptions.)*

Atomic Red Team is a library of small tests, each mapped to an ATT&CK technique, that a
team runs on its own schedule to check whether its detections still fire. It overlaps the
optional "validate detection capability" and before/after function of this project.

**How this FYP differs:** Atomic Red Team triggers attacks to test rules, but it does not
diagnose *why* a rule is blind — whether the cause is a missing field, a stale source or
a delay. It is complementary rather than a blind-spot identifier, and it requires the
team to actively run tests; it does not passively watch telemetry health, which is this
project's starting point.

### 2.4.6 Commercial detection-engineering and coverage tooling (category)

*(cyberpress.org/detection-engineering-tools-review — partially verified: the category is
confirmed, individual products are not.)*

An industry review groups this market into content marketplaces, **coverage analyzers**,
detection-as-code platforms, and multi-SIEM translation layers. The existence of a
"coverage analyzer" category confirms that commercial tools overlap the coverage-mapping
goal.

**How this FYP differs:** these tools analyse rule coverage and quality, whereas this
project's focus is the live sequence of *telemetry degradation → rule impairment → risk*.
The specific vendor claims in this category were not individually verified, so no single
commercial product is cited here as a direct competitor.

### 2.4.7 Sources named but not usable as prior work

For honesty, two names that appear around this topic are **excluded** from the comparison
above because they could not be verified:

- **"DetectTrace"** — named in the project brief for verification. No matching product,
  repository or paper was found in the detection-coverage / telemetry-health space.
  **Unverified — do not cite as prior work.**
- **huntReady-compagnon** (github.com/Yeni-raamia/huntReady-compagnon) — appeared in a
  search as a Windows "detection telemetry checker", but its scope was not independently
  confirmed. **Unverified — flagged for a possible follow-up check only.**

## 2.5 Machine Learning for Anomaly and Telemetry-Drift Detection

The rule-based layer of this project handles explicit, known failures well: a source
stops completely, a required field is missing, or delivery is delayed. These are clear,
threshold-style conditions. What fixed rules handle poorly is **gradual decline** — for
example event volume slowly falling from roughly 1000 to 500 to 80 events per hour while
the endpoint still reports as online. A fixed threshold is either too loose (and misses
the slow drop) or too tight (and fires on normal variation).

This is why the project adds a **machine learning layer**. The chosen algorithm is
**Isolation Forest**, an unsupervised anomaly-detection method. Unsupervised learning
suits this problem because there is little or no labelled data in a real SOC that says
"this telemetry pattern is a failure" — the system has to learn each endpoint's *normal*
telemetry pattern and flag what departs from it, rather than being trained on labelled
examples of failure. Isolation Forest is also light to train, which fits a lab prototype.
An autoencoder is noted as a possible alternative approach.

The machine learning is not treated as automatically beneficial. The project's own
caveat, kept deliberately honest, is that **event count alone is not proof of failure**:
telemetry volume varies naturally with workload, time of day and the role of the device.
Because of this, the features (such as event volume per source over time windows,
inter-arrival timing, and field-completeness ratios) and the baseline windows must be
designed carefully and tested against benign variation that should *not* be flagged. For
the same reason, the machine learning layer has to earn its place: the evaluation
compares rule-only performance against hybrid (rules plus machine learning) performance,
and the machine learning is kept only if it measurably improves blind-spot detection,
particularly on the gradual-decline case.

> *Note on sourcing:* the Isolation Forest design choices above are taken from the
> project's own proposal and scope documents. This draft does **not** cite a specific
> peer-reviewed paper for Isolation Forest or for unsupervised anomaly detection; a
> primary reference for the algorithm should be added here before submission.
> **[citation needed]** — Isolation Forest algorithm and the general use of unsupervised
> anomaly detection for telemetry/log data.

## 2.6 Research Gap

The review shows that no single verified system delivers the whole chain this project
targets in one focused, Wazuh-centred, evaluable prototype. The defensible gap, stated
as differentiators worth validating rather than a claim that "nobody has done this", is:

> Existing tools either check telemetry presence (for example `deadair`), map rule or
> ATT&CK coverage (Elastic, DeTT&CT), or trigger attacks to test rules (Atomic Red Team)
> — but typically as separate steps, often tied to a specific commercial stack, and
> without a published, lab-tested accuracy study for a Wazuh-based SOC. This project's
> differentiator is to combine, in one focused and evaluable prototype: detection of
> **partial or degraded** telemetry (not just a dead agent), explicit mapping to **which
> specific rules are impaired**, an **asset-aware risk score**, and **before/after
> validation** that detection recovers — all measured against **controlled degradation
> scenarios** (full stoppage, partial field loss, delay, gradual decline, and benign
> changes that must NOT be flagged). The contribution is the custom impairment-mapping
> and risk-scoring logic plus its measured accuracy, not the use of Wazuh or ATT&CK
> themselves.

Each clause of this gap maps to a verified limitation found in Section 2.4: `deadair` has
no Wazuh support, no validation and no risk scoring; DeTT&CT is manual and offline;
Elastic's features are stack-locked and commercial; and Atomic Red Team tests rules but
does not diagnose why one is blind. The novelty is therefore the **integration plus
evaluation on controlled scenarios**, which matches what APU asks for — custom logic and
measured evaluation in an output/product-based project.

Two honesty caveats apply to this gap and must not be dropped:

1. **The literature search is not complete.** A proper academic database search (IEEE
   Xplore, ACM Digital Library, Scopus) has not yet been done; web searching is not
   enough. A peer-reviewed paper that builds and evaluates a live
   telemetry-degradation-to-rule-impairment system may exist and simply was not found.
   **Absence of a match is not proof of originality.**
2. **The APU internal check is outstanding.** APU's internal FYP repository (FYPBank /
   FYPPGBank via APSpace) is not publicly searchable, so a web search cannot see prior
   APU student work. A direct duplication check with the supervisor, comparing scope,
   architecture, algorithm and evaluation rather than just titles, is still required.

## 2.7 Chapter Summary

This chapter explained how SOC detection depends on telemetry, defined detection blind
spots and the distinction between telemetry gaps and detection gaps, and reviewed the
verified existing systems that address parts of the problem — `deadair`, Elastic SIEM
Readiness, Elastic's ATT&CK coverage page, DeTT&CT, Atomic Red Team, and the commercial
coverage-analyzer category — noting for each how this project differs. It explained why
an unsupervised machine learning layer (Isolation Forest) is added to handle gradual
decline that fixed rules miss, while keeping the honest caveat that event count alone is
not proof of failure. Finally it stated the defensible research gap — the integrated,
Wazuh-based, evaluated combination of partial-degradation detection, rule-impairment
mapping, asset-aware risk scoring and before/after validation — together with the
caveats that the academic and APU-internal searches are not yet complete. The next
chapter sets out the methodology for building and evaluating the system.
