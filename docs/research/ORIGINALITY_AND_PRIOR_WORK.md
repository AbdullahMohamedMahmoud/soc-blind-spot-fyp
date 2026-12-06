# Originality & Prior Work — SOC Detection Blind Spot Identification

> Desk research note for the FYP **"SOC Detection Blind Spot Identification"**.
> Purpose: argue a defensible research gap honestly. Scope: defensive / authorized only.
> Rule followed: verify before claiming; never invent a product, paper, author or date.
> Research date: **2026-12-06**. All claims carry a URL. "Verified?" = did I open the
> page/repo and read it this session.

---

## 1. Summary

The general idea — watching whether a SOC's telemetry and detection coverage has
quietly broken — is **not new**. Real products and open-source tools already do large
parts of it. The strongest direct match is the open-source tool **`deadair`**, which
checks whether enabled SIEM rules still have the live telemetry they need. Vendors
(Elastic) and frameworks (DeTT&CT) also cover "what data do I have vs. what my rules
and ATT&CK coverage need". Academic work covers how detection rules decay over time.

So the FYP cannot claim "nobody has done this." What it **can** defensibly claim is a
specific combination that no single verified system fully delivers in one focused,
Wazuh-centred, evaluable prototype: **partial/degraded telemetry (not just a dead agent)
→ which specific rules are impaired → asset-aware risk score → remediation →
before/after validation**, measured against controlled lab scenarios. See §5.

---

## 2. Competing systems

| Name | URL | What it actually does | Overlaps this FYP | Differs from this FYP | Verified? |
|---|---|---|---|---|---|
| **deadair** (open source, Go) | [github.com/alephnull-sh/deadair](https://github.com/alephnull-sh/deadair) | Reads live enabled SIEM rules, resolves each rule's declared inputs, and checks the real sources behind them for missing/stale data, ingest delay, schema mismatch, and missing fields. Supports Elastic, OpenSearch, Microsoft Sentinel. Read-only, runs locally. | **Very high.** This is the closest existing tool to the core idea: rule-to-source mapping, missing/stale telemetry, "rules running blind". | No Wazuh support. Its README states it checks telemetry presence/health only — it does **not** validate rule logic or prove an attack would fire. No asset-aware risk scoring, no post-remediation attack-based validation, no controlled-scenario evaluation study. | **Verified** (README read) |
| **Elastic Security — SIEM Readiness** | [elastic.co/blog/siem-readiness](https://www.elastic.co/blog/siem-readiness) | Elastic's own description: a capability (technical preview, v9.4) giving a centralized, continuously updated, actionable view of the SIEM's operational health. | High on the "is my SIEM healthy / are data sources present" goal. | Elastic-only commercial product; tied to Elastic's stack, not Wazuh. Vendor feature, not an independent evaluable research method; no published accuracy study against controlled degradation scenarios. | **Verified** (vendor page + search snippet) |
| **Elastic — MITRE ATT&CK coverage page** | [elastic.co/guide/en/security/8.19/rules-coverage.html](https://www.elastic.co/guide/en/security/8.19/rules-coverage.html) | Shows which ATT&CK tactics/techniques are covered by installed+enabled Elastic detection rules (prebuilt and custom). | Overlaps the "map rules to ATT&CK coverage" function. | Shows rule-to-ATT&CK coverage, **not** whether the underlying telemetry those rules need is still arriving. It answers "do I have a rule?" not "is the rule blind?". | **Verified** (docs read) |
| **DeTT&CT** (Rabobank CDC, open source) | [github.com/rabobank-cdc/DeTTECT](https://github.com/rabobank-cdc/DeTTECT) | Helps blue teams score and compare data-source quality, visibility coverage and detection coverage, and map them to ATT&CK via Navigator layers. | Overlaps the "map log sources/fields to ATT&CK and score visibility" function. | Manual, administrative/offline framework (you score YAML files by hand); it is a planning/assessment aid, not a live monitor of telemetry that has *just* stopped. No real-time blind-spot alerting, no automated rule-impairment detection from live data. | **Verified** (wiki read) |
| **Atomic Red Team** (Red Canary, open source) | [github.com/redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) | Library of small tests, each mapped to an ATT&CK technique, run on your own schedule to check whether detections still fire. | Overlaps the optional "validate detection capability" / before-after function. | It triggers attacks to test rules; it does **not** diagnose *why* a rule is blind (missing field vs stale source vs delay). Complementary, not a blind-spot identifier. Needs you to run tests; does not passively watch telemetry health. | **Verified** (summarized from multiple source descriptions) |
| **"DetectTrace"** (named in brief for verification) | — | — | — | Could not find any product, repo or paper by this name in the detection-coverage / telemetry-health space. | **Unverified — no match found.** Do not cite as prior work. |
| Commercial detection-engineering / coverage tooling (category) | [cyberpress.org/detection-engineering-tools-review](https://cyberpress.org/detection-engineering-tools-review/) | Industry review groups the market into content marketplaces, **coverage analyzers**, detection-as-code platforms, and multi-SIEM translation layers. | A "coverage analyzer" category exists commercially and overlaps the coverage-mapping goal. | These analyze rule coverage/quality; the brief's novelty is live *telemetry degradation → rule impairment → risk*. Specific vendor claims were **not** individually verified here. | **Partially verified** (category confirmed; individual products unverified) |

> Note on `huntReady-compagnon` (github.com/Yeni-raamia/huntReady-compagnon): appeared in
> search as a Windows "detection telemetry checker" (French-language). I did **not** open
> and confirm its scope, so it is listed here as **unverified** and excluded from the
> comparison table above. Flag for a follow-up check if the student wants it covered.

---

## 3. Academic & research

| Source | URL | What it says | Relevance | Verified? |
|---|---|---|---|---|
| "Evolution of Log-Based Detection Rules in Public Repositories" (arXiv preprint) | [arxiv.org/abs/2605.05383](https://arxiv.org/abs/2605.05383) | Studies how log-based detection rules change over time; finds a large share of rules keep alternating between widening coverage and cutting false positives rather than stabilising. | Supports the premise that detection rules are not static and coverage decays/shifts — motivation for monitoring blind spots. | **Verified** (abstract/HTML read). Preprint; treat as supporting context, not peer-reviewed proof. |
| SANS — "You Can't Detect What You Can't See" | [sans.org/blog/you-cant-detect-what-you-cant-see-closing-gaps-detection-engineering](https://www.sans.org/blog/you-cant-detect-what-you-cant-see-closing-gaps-detection-engineering) | Practitioner piece: teams write rules against log sources that lack the right fields and have blind spots they don't know about. | Direct statement of the exact problem this FYP targets. Industry/practitioner source, not academic. | **Verified** (snippet read) |
| Kaspersky SOC assessment press release | [kaspersky.com/...addressing-the-57-blind-spot](https://anz.latam.kaspersky.com/about/press-releases/addressing-the-57-blind-spot-why-soc-effectiveness-is-harder-to-achieve-than-it-looks) | Reports mean correlation-rule coverage ~43% across assessed orgs — over half of ingested data has no active detection logic. | Quantitative motivation. **Vendor-reported figure** — cite as a vendor claim, not an independent fact. | **Verified source exists**; figure is vendor-reported (treat with caution). |
| Conifers — "White Space Detection" glossary | [conifers.ai/glossary/white-space-detection-coverage-gaps](https://www.conifers.ai/glossary/white-space-detection-coverage-gaps/) | Draws a clean distinction: **telemetry gaps** (data never arrives) vs **detection gaps** (data arrives, no logic reads it). | Useful terminology the FYP should adopt to position its scope precisely. | **Verified** (snippet read) |

> Gap I could not close in budget: I did **not** find a peer-reviewed journal/conference
> paper that specifically builds and evaluates a *live telemetry-degradation → rule-impairment*
> system. Absence in my search is **not** proof none exists; a deeper academic database
> search (IEEE Xplore, ACM DL, Scopus) is recommended before the literature review.

---

## 4. APU prior-work check (honesty caveat)

**What I did:** web searches for APU / Asia Pacific University final-year projects on SOC
detection coverage, telemetry health and blind spots, plus general public GitHub/LinkedIn
visibility.

**Result:** **no matching APU student FYP was found** in public web results.

**Honest caveat — read this before drawing any conclusion:**
- APU's internal FYP repository (FYPBank / FYPPGBank via APSpace) is **not publicly
  searchable**. A public web search cannot see it.
- LinkedIn posts and student GitHub repos are only indexed if public and well-titled; many
  are not.
- **Absence of a match does NOT prove no APU senior has done this.** Do not claim
  originality on this basis.

**Recommended real check (cannot be done by web search from here):**
1. Ask supervisor **Ts Umapathy Eaganathan** directly whether a similar title/scope has been
   done at APU.
2. Search the APU internal FYP repository (requires student/staff login).
3. Compare on **scope, architecture, algorithm and evaluation** — not just the title.

---

## 5. Candidate research gap (defensible)

Framed as *differentiators worth validating*, not "nobody has done this":

> Existing tools either check telemetry presence (e.g. `deadair`), map rule/ATT&CK coverage
> (Elastic, DeTT&CT), or trigger attacks to test rules (Atomic Red Team) — but typically as
> separate steps, often tied to a specific commercial stack, and without a published, lab-tested
> accuracy study for a Wazuh-based SOC. This FYP's differentiator is to combine, in one focused
> and evaluable prototype: detection of **partial/degraded** telemetry (not just a dead agent),
> explicit mapping to **which specific rules are impaired**, an **asset-aware risk score**, and
> **before/after validation** that detection recovers — all measured against **controlled
> degradation scenarios** (full stoppage, partial field loss, delay, gradual decline, and benign
> changes that must NOT be flagged). The contribution is the custom impairment-mapping and
> risk-scoring logic plus its measured accuracy, not the use of Wazuh or ATT&CK themselves.

**Why this is defensible:** every clause maps to a verified gap in §2 — `deadair` has no
Wazuh support / no validation / no risk scoring; DeTT&CT is manual and offline; Elastic is
stack-locked and commercial; Atomic Red Team tests but does not diagnose *why*. The novelty
is the **integration + evaluation on controlled scenarios**, which is exactly what APU asks
for (custom logic + evaluation, output/product-based).

**What to still validate before the proposal is final:**
- A proper academic database search (IEEE/ACM/Scopus) — web search is not enough.
- Direct APU/supervisor duplication check (see §4).
- Confirm `deadair`'s current scope has not added Wazuh since this note's date.

---

## 6. Sources

Verified this session (page/repo/docs opened):
- deadair — https://github.com/alephnull-sh/deadair
- Elastic SIEM Readiness — https://www.elastic.co/blog/siem-readiness
- Elastic ATT&CK coverage page — https://www.elastic.co/guide/en/security/8.19/rules-coverage.html
- DeTT&CT — https://github.com/rabobank-cdc/DeTTECT and wiki https://github.com/rabobank-cdc/DeTTECT/wiki
- arXiv 2605.05383 (log-based detection rule evolution) — https://arxiv.org/abs/2605.05383
- SANS blog — https://www.sans.org/blog/you-cant-detect-what-you-cant-see-closing-gaps-detection-engineering
- Conifers white-space glossary — https://www.conifers.ai/glossary/white-space-detection-coverage-gaps/
- Detection-engineering tools review (category) — https://cyberpress.org/detection-engineering-tools-review/
- Kaspersky SOC blind-spot press release (vendor figure) — https://anz.latam.kaspersky.com/about/press-releases/addressing-the-57-blind-spot-why-soc-effectiveness-is-harder-to-achieve-than-it-looks

Named but NOT confirmed (do not cite as prior work):
- "DetectTrace" — no matching product/repo/paper found.
- huntReady-compagnon — found in search, scope not independently confirmed.

Could not verify from here (needs login / deeper search):
- APU internal FYP repository (FYPBank) — not publicly searchable.
- Peer-reviewed paper building+evaluating a live telemetry-degradation→rule-impairment system.
