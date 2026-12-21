---
name: "Zero Trust for AI Agents — Review & Attest"
description: "Review any codebase or solution against Anthropic's 'Zero Trust for AI Agents' framework and produce a complete, evidence-backed gap analysis: a PASS/FAIL/N-A/NEEDS-EVIDENCE verdict per control across a chosen tier (foundation/enterprise/advanced), with the paper's disqualifiers flagged as auto-FAIL, Mermaid trust-boundary/coverage diagrams, and optional GitHub issues per gap. Use when an engineer asks to assess, review, audit, or harden an AI agent / agentic system / LLM app for Zero Trust, agent security, prompt injection, tool/MCP access, agent identity/credentials, memory poisoning, or multi-agent trust boundaries — or to find what to fix to secure an autonomous/agentic deployment."
---

# Zero Trust for AI Agents — Review & Attest

Turn "is this agentic system secured the right way?" into a **complete,
evidence-backed gap analysis** against Anthropic's *Zero Trust for AI Agents*
framework — every control given a verdict, every gap given a remediation, and
every "we don't actually know" surfaced honestly rather than papered over.

This skill runs against a **target repo / solution the engineer names**, not the
`sec` toolkit repo itself. Never hardcode paths; ask for or infer the target.

## The `zta` command (prerequisite: `uv`)

The deterministic engine is packaged as a single named command — **`zta`** — so
you never invoke raw Python. It needs [`uv`](https://docs.astral.sh/uv/); if `uv`
is missing, tell the engineer to install it rather than falling back to `python3`.

`zta` is stdlib-only and bundles both the control catalogue **and a verbatim copy
of the source paper**, so every command works from **any** working directory —
including inside the engineer's target repo.

```bash
SKILL="<absolute path to this skill directory>"   # the dir holding this SKILL.md
uv tool install --from "$SKILL" zta-verify         # puts `zta` on PATH, cwd-independent
zta verify-dataset                                 # prove the catalogue matches the paper
```

Prefer that. Zero-install alternative: `uvx --from "$SKILL" zta <cmd>`. Commands
below are written as bare `zta …`.

## Core principle: provable, not plausible

An analysis is only worth the evidence behind it. Four rules are absolute:

1. **Scope is derived, never recalled.** The applicable control set comes from
   `zta` reading the bundled catalogue — 77 controls across 16 domains, drawn
   from the paper's Part III tier tables and the distinct Part IV/V practices.
   `zta verify-dataset` mechanically proves every tiered control's capability +
   implementation, every practice control's requirement text, and every
   threat/anti-pattern quote trace to **verbatim text in the bundled paper**
   (practice-control `capability` labels are editorial one-line summaries). Do
   not hand-type control text.
2. **Every PASS/FAIL/N-A carries evidence.** A `file:line`, a config value, a
   probe hit, a scan output. "I read it and it looks fine" is not evidence. N/A
   requires a justification for *why the control cannot apply* to this target.
3. **NEEDS-EVIDENCE is a valid, honest answer.** If a control needs a runtime
   test or a design fact you couldn't confirm, mark it NEEDS-EVIDENCE. This is the
   "identify all unknown / unverified things" requirement. `zta report` treats any
   remaining NEEDS-EVIDENCE as **INCOMPLETE**.
4. **Impossible, not tedious.** The paper's raised floor rejects friction-only
   controls. `zta` ships the disqualifiers (`AP-STATIC-KEY`, `AP-SHARED-CRED`,
   `AP-FRICTION`, …) as **auto-FAIL** anti-patterns. A control whose disqualifier
   is present is FAIL — even if a compensating capability exists. This is what
   makes the review harsh rather than a checkbox exercise.

## What makes this agent-specific (not generic AppSec)

The catalogue centers on what the paper says makes agentic systems different, so
the review must too: **per-agent cryptographic identity** (not shared service
accounts), **MCP / tool allow-listing with tool-side auth**, **memory & RAG
poisoning + TTL/isolation**, **multi-agent trust boundaries / confused-deputy**,
**direct & indirect prompt injection**, **sub-agent credential inheritance**, and
**resource-exhaustion / loop amplification**. If your findings read like a
generic web-app audit, you have missed the point of the framework.

## Workflow

### 1. Characterize the target (drives applicability)
Before scoping, establish *what kind of agentic system this is* — this decides
which controls are **N/A** vs genuinely **NEEDS-EVIDENCE**. Determine the profile
flags: `uses_tools`, `multi_agent`, `persistent_memory`, `untrusted_input`,
`internet_reachable`, `regulated_data`, `defensive_agent`. Read the repo (agent
definitions, tool/MCP config, memory stores, entrypoints) to answer these; state
your evidence for each.

The profile is **tri-state**, so N/A is never fabricated: assert a flag TRUE by
listing it (`--profile uses_tools`), assert it FALSE only by negating it
(`--profile !untrusted_input`), and leave it off when you don't know. A control
gated on a flag is marked **N/A only when every gating flag is explicitly negated**
— a merely-omitted flag keeps the control in scope as NEEDS-EVIDENCE (flagged
"applicability unconfirmed"). Only negate a flag when you have positive evidence
the target does not have that shape.

### 2. Pick the tier & scope (deterministic)
Default **enterprise** (the paper's target for most orgs); **foundation** for a
fast baseline; **advanced** for regulated/high-assurance. See `references/tiers.md`.
```bash
zta tiers                                              # tier model + impossible-vs-tedious test
zta stats --tier enterprise --profile uses_tools,multi_agent,persistent_memory
zta scaffold --tier enterprise --profile <flags> --target "acme-agent" --out zta.json
```
`zta.json` has one row per in-scope control, pre-seeded `NEEDS-EVIDENCE` (or `N/A`
for controls the profile excludes), each with its `mechanism`, `suggested_probe`,
`disqualified_by`, mapped `threats`, and `paper_anchor`.

### 3. Gather deterministic signals
```bash
zta probe --target <repo-path> --checklist zta.json --out zta.json
```
Probes are read-only and **report facts, never verdicts**: a `capability` hit is
candidate PASS evidence; an `antipattern` hit (e.g. `secrets_in_code`) is
candidate FAIL evidence and may trip a disqualifier. Signals attach to each
control's `probe_signals`.

### 4. Verify each control
Work domain by domain. For each control:
- If a probe/tool signal exists: weigh it, then confirm by reading the cited
  `file:line`. A probe hit is a lead, not proof — an `otel` import isn't
  distributed tracing until you've seen it wired across agents.
- If mechanism is `inspection`/`code-inspection`: locate the code/config, decide,
  cite `file:line`.
- If `governance-doc`: the evidence is a policy/process doc; absent one, it is a
  gap (FAIL or NEEDS-EVIDENCE), not an assumed PASS.
- Check `disqualified_by`: if any listed anti-pattern is present, the verdict is
  **FAIL** regardless of compensating controls.
- Set `verdict` (PASS / FAIL / N/A / NEEDS-EVIDENCE), fill `evidence`, and for any
  FAIL write a concrete `remediation` naming the tier control it closes.

### 5. Roll up, diagram & attest
```bash
zta report --checklist zta.json                 # coverage/conformance + integrity check
zta report --checklist zta.json --format md     # + Mermaid verdict & trust-boundary diagrams
```
`report` **fails the integrity check** if any PASS/FAIL/N-A lacks evidence, any
FAIL lacks a remediation, or a PASS sits on a **probe-detected** disqualifier.
Two disqualifiers (`AP-SHARED-CRED`, `AP-FRICTION`) cannot be probed
deterministically, so `report` cannot auto-catch them — instead it lists every
PASS that rests on one as a **manual-confirmation advisory** you must resolve by
inspection. Conformance is measured over *applicable* controls and counts only
PASS, so marking controls N/A can never raise the score; an all-N/A or zero-PASS
scope is reported INCONCLUSIVE, never CONFORMANT. Fix the integrity problems,
then render the human report from `templates/assessment.md` into the target repo's
`docs/security/zero-trust-agents-assessment.md` (per that repo's conventions).
Refer back to the official document by section anchor for every finding.

### 6. Map threats & (optionally) file issues
```bash
zta threats --map                               # Part II threats -> mitigating controls
zta issues --checklist zta.json                       # one issue body per open control
zta issues --checklist zta.json --collective --out ISSUE.md   # one umbrella issue + task list
```
`issues` **emits** GitHub-ready markdown and the `gh issue create` command; it
never creates issues itself. Ask the engineer whether they want per-item or
collective issues, and let them run `gh` — this is a checker, not an enforcer.

## Commands reference (`zta`)

| Command | Purpose |
|---------|---------|
| `zta domains` | List the 16 control domains. |
| `zta tiers` | Tier model + the impossible-vs-tedious design test. |
| `zta stats --tier T [--profile F] [--domain D]` | In-scope / applicable counts. |
| `zta list --tier T [--profile F] [--domain D]` | Print applicable control text. |
| `zta scaffold --tier T --profile F --target N --out f.json` | Emit the checklist to fill. |
| `zta probe --target PATH --checklist f.json --out f.json` | Attach deterministic repo signals. |
| `zta report --checklist f.json [--format md]` | Roll up + integrity-check (+ Mermaid). |
| `zta threats [--map]` | Part II threats and the controls that mitigate them. |
| `zta issues --checklist f.json [--collective] [--fails-only] [--out f]` | GitHub issue bodies. |
| `zta verify-dataset` | Prove the catalogue is faithful to the bundled paper. |

## Files

- `pyproject.toml` — packages the engine as the `zta` command (stdlib-only, no deps).
- `zta_verify/__init__.py` — deterministic scope/scaffold/report engine + CLI.
- `zta_verify/probes.py` — read-only repo probes (facts, never verdicts).
- `zta_verify/render.py` — Mermaid diagrams + GitHub issue rendering.
- `zta_verify/data/controls.json` — authoritative control catalogue (verbatim from the paper).
- `zta_verify/data/threats.json` — Part II threats + control mapping.
- `zta_verify/data/anti-patterns.json` — the paper's auto-FAIL disqualifiers.
- `zta_verify/data/zero-trust-for-ai-agents.md` — bundled verbatim source paper (provenance root).
- `references/tiers.md` — tier model, profile flags, mechanism vocabulary.
- `references/paper-map.md` — control ID → paper section index.
- `templates/assessment.md` — the human-readable assessment report (with Mermaid).

## Updating the catalogue

The bundled paper (`zta_verify/data/zero-trust-for-ai-agents.md`) is the single
source of truth. If the paper is revised: replace that file, update the affected
`capability`/`implementation` strings in `controls.json` to match **verbatim**,
then run `zta verify-dataset` — it must report zero provenance failures (verbatim
text, resolvable anchors, and reverse-index consistency) before you trust the
catalogue.

> **Maintainer note:** `uv` caches the built wheel by package version, so after
> editing bundled data, either bump `version` in `pyproject.toml` or reinstall
> with `uv tool install --reinstall --from "$SKILL" zta-verify` — otherwise a
> plain `uvx --from "$SKILL"` may serve a stale build. Verify with
> `python3 -m zta_verify verify-dataset` (reads source directly) when in doubt. A
> fresh machine's first install always builds the current version correctly.
