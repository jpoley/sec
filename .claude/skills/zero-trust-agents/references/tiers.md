# Tier model, profile flags & mechanism vocabulary

## Capability tiers (cumulative)

The paper presents every Part III control across three tiers. They are
**cumulative**: assessing at a tier includes every lower-tier control. Each tier
builds on the one before — advancing means *strengthening* existing controls, not
replacing them.

| Tier | Who it's for | The paper's framing |
|------|--------------|---------------------|
| **foundation** | Small teams / initial deployments | Minimum viable — but the **floor has been raised**. Short-lived tokens, cryptographically-rooted identity, identity-based isolation, and automated first-pass triage are now **entry requirements**, not aspirations. Friction-only controls no longer qualify. |
| **enterprise** | Most orgs at any real scale | Foundation + the depth for larger teams, multiple deployments, and meaningful business impact from a single compromise. **The target maturity for most.** |
| **advanced** | Regulated / national-security / severe-consequence | Enterprise + hardware-rooted identity, JIT/JEA, confidential computing, ML-based detection. Baseline for high-risk deployments; aspirational for everyone else. |

> "Expect the Advanced tier to become Enterprise standard as the space evolves,
> and Enterprise to become Foundation."

`zta scaffold --tier {foundation|enterprise|advanced}` selects the cumulative set.

## The design test — impossible, not tedious

For every control ask: **does this make the attack impossible, or just tedious?**
Friction — extra pivot hops, rate limits, non-standard ports, SMS-based MFA —
degrades against an adversary with unlimited patience and near-zero per-attempt
cost. Prefer a control that **removes a capability** over one that **throttles it**.

This test is why the engine ships **disqualifiers** (see
`zta_verify/data/anti-patterns.json`). When one is present, the affected controls are
FAIL regardless of any compensating capability:

| Anti-pattern | Why it fails, even at Foundation |
|--------------|----------------------------------|
| `AP-STATIC-KEY` | Static API keys / shared service-account passwords are the first thing model-assisted analysis finds. Not a legitimate entry point. |
| `AP-EMBEDDED-CRED` | Credentials in code or config files are exfiltratable from a compromised host. |
| `AP-SHARED-CRED` | Same credential across agents = failure to compartmentalize; one theft grants combined access. |
| `AP-FRICTION` | Containment that relies on friction (rate limits, extra hops) will fail against an agentic attacker. |
| `AP-KEYROTATION` | API keys with rotation are a *known gap*, not a Foundation posture. Move to short-lived tokens. |

## Profile flags (drive N/A vs NEEDS-EVIDENCE)

Characterize the target first. A control that does not apply to the target's shape
is **N/A** (with justification); one that applies but you couldn't verify is
**NEEDS-EVIDENCE**. The `--profile` flag is **tri-state**:

- **assert TRUE** — list the flag: `--profile uses_tools,multi_agent`
- **assert FALSE** — negate with `!`: `--profile '!untrusted_input'` (this is the
  *only* thing that marks a gated control N/A — with an honest "assessor asserted
  the target is not X" justification)
- **unknown** — omit the flag: its gated controls stay **in scope** as
  NEEDS-EVIDENCE, flagged "applicability unconfirmed". Never guess N/A.

`--profile all` asserts every flag true. Only negate a flag when you have positive
evidence the target lacks that shape.

| Flag | Set it when the target… | Gates (examples) |
|------|-------------------------|------------------|
| `uses_tools` | calls tools / MCP servers / external APIs | ZT-TOOL-* |
| `multi_agent` | spawns sub-agents or coordinates multiple agents | ZT-CRED-2, ZT-OBS-2E |
| `persistent_memory` | persists context/memory or uses a vector store / RAG | ZT-MEM-* |
| `untrusted_input` | processes web content, documents, or user-supplied text | ZT-PIJ-1, ZT-PIJ-2 |
| `internet_reachable` | is reachable from the public internet | ZT-PIJ-1, ZT-PIJ-2 |
| `regulated_data` | handles financial / health / personal data | advisory (see below) |
| `defensive_agent` | is itself a security/SOAR automation agent | ZT-DEF-5 |

Controls marked `applies_when: ["always"]` are always in scope.

`regulated_data` is an **advisory** flag: it does not add or remove controls
(explainability `ZT-MEA-3` and the data-protection controls are always in scope).
Instead, when it is set, the assessor should treat those controls as **mandatory,
not aspirational**, and raise the severity of any related FAIL — the paper states
explainability "is not optional" for regulated data.

## Mechanism vocabulary

Each control carries a `mechanism` telling you how its evidence is produced:

| Mechanism | Evidence comes from | Verdict basis |
|-----------|---------------------|---------------|
| `tool` | a deterministic scanner / the bundled probe | the tool output *is* the proof |
| `hybrid` | a probe/tool **and** reading what it can't see | signal + confirmed `file:line` |
| `code-inspection` | reading source | cited `file:line` |
| `inspection` | design/config review no scanner reaches (authz intent, business logic) | cited config/design fact |
| `governance-doc` | a policy / process / runbook document | the doc (or its absence = gap) |

Prefer a probe/tool signal wherever the control has one; fall back to inspection
only where no deterministic signal can produce the proof. A probe hit is a *lead*
you must confirm — never a verdict on its own.
