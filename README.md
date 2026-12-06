# SOC Detection Blind Spot Identification (FYP)

**Formal title:** A Resilient Security Monitoring System for Identifying Detection Blind Spots in SOC Infrastructure

Final Year Project (APU, module CT052-3-3). A hybrid rule-based + machine-learning
system that finds "blind spots" in a Security Operations Center: points where security
logs go missing or degrade so detection rules silently stop working, even while
endpoints still look online. It maps gaps to the detection rules they impair, scores the
risk, recommends a fix, and validates that detection recovers.

- **SDG:** 9 — Industry, Innovation and Infrastructure (resilient infrastructure).
- **Core stack (planned):** Wazuh (SIEM), Sysmon/Windows + Linux logs, Python, Isolation
  Forest (ML anomaly detection), controlled lab.

## Repository layout

| Path | What it holds |
|---|---|
| `docs/FYP_BRIEF.md` | Single source of truth: idea, constraints, scope, admin/dates. |
| `docs/proposal/PROPOSAL_DRAFT_v1.md` | Title, problem statements, objectives, description for FYPBank. |
| `docs/research/ORIGINALITY_AND_PRIOR_WORK.md` | Verified competitor/prior-work research and the research gap. |

## Status

Proposal stage. Title and objectives drafted; originality research done; awaiting
supervisor approval. All details remain provisional until the supervisor signs off.
