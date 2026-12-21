# zero-trust-agents skill — improvement plan

Deep-review of `.claude/skills/zero-trust-agents/` against its reference
(`docs/zero-trust-for-ai-agents.md`) and its own design goals (CLAUDE.md
non-negotiables: provable-not-plausible, authoritative data, honest
NEEDS-EVIDENCE, target-named, checker-not-enforcer).

**Status:** implemented in zta 1.1.0 (issues #2 to #10). The analysis below describes 1.0.0.

**Review date:** 2026-07-12 · **Reviewer:** Claude Code (planning session, no implementation)

## What is already strong (keep, don't churn)

- **Provenance chain is real.** `zta verify-dataset` mechanically proves all 77
  controls, 14 threats, and 5 anti-patterns trace to verbatim paper text, with
  anchor resolution and disqualifier reverse-index checks. Verified passing.
- **Honesty machinery is well designed.** Tri-state `--profile` (assert / `!negate`
  / unknown) makes fabricated N/A impossible; conformance counts PASS-only over
  applicable; un-probeable disqualifiers surface as manual-confirmation advisories
  instead of silently passing.
- **Checker-not-enforcer is respected end to end** — probes are read-only facts,
  `issues` emits text and `gh` commands but never executes them.
- **Packaging follows the house pattern** (`uv`-named `zta` command, stdlib-only,
  cwd-independent via `importlib.resources`).

The gaps below are about the **assessment loop around the engine**, not the
engine's core logic.

## Gap analysis

### P1 — Workflow integrity (the manual steps are the weakest links)

**G1. Verdict recording is hand-edited JSON.**
The scaffold is a ~64 KB JSON with 62–77 rows. The workflow expects the assessing
session to edit `verdict` / `evidence` / `remediation` fields in place. Risks:
JSON corruption, schema drift, clobbering `probe_signals`, and large context
burn re-reading the file every pass. Integrity problems are only caught later at
`zta report`.
*Requirements:*
- `zta set --checklist f.json --id ZT-IDN-1F --verdict PASS --evidence "…" [--remediation "…"] [--notes "…"]`
  updates exactly one control, atomically (write temp + rename), touching no other field.
- `zta set --checklist f.json --batch verdicts.json` applies many at once (list of
  `{id, verdict, evidence, remediation?, notes?}` objects).
- Write-time validation mirrors report's integrity gates: reject unknown ID,
  invalid verdict, PASS/FAIL/N-A without evidence, FAIL without remediation; warn
  (not reject) when setting PASS on a control whose anti-pattern probe fired.
- `zta status --checklist f.json [--open] [--domain D]` lists remaining
  NEEDS-EVIDENCE / integrity problems grouped by domain + mechanism, so the
  session can chunk work without re-reading the checklist.
- SKILL.md workflow step 4 rewritten to use `set`/`status` instead of hand-editing.

**G2. Final assessment document is manual transcription.**
Step 5 says "render the human report from `templates/assessment.md`" — i.e.
hand-copy ~62 findings blocks into markdown. Toil, drift risk, and the largest
token cost in the whole workflow. `report --format md` already emits fragments
but only to stdout.
*Requirements:*
- `zta render --checklist f.json --out <path>` deterministically produces the full
  assessment doc from the template: metadata header, result table, verdict
  vocabulary, per-control findings blocks, FAIL and NEEDS-EVIDENCE summary tables,
  Mermaid verdict charts, and the threat-coverage table (see G3).
- Only genuinely narrative sections stay for the assessor: system-characterization
  evidence and the target-specific trust-boundary Mermaid (pre-seeded skeleton).
- `--format md` report and `render` share one code path (no divergent outputs).
- Refuses to render (or renders with a prominent INCOMPLETE banner) while
  integrity problems exist.

**G3. Threat coverage is mapped but never computed against verdicts.**
`zta threats --map` shows threat→control statically, and the template has a
"Threat coverage" table — but nothing computes, per Part II threat, whether its
mitigating in-scope controls actually PASSed. That linkage is the paper's whole
point (Part II threats → Part III/IV controls) and is purely deterministic.
*Requirements:*
- `zta report` / `zta render` include a computed table: threat → mitigating
  in-scope controls → covered (≥1 PASS) / exposed (all FAIL/NEEDS-EVIDENCE) /
  out-of-scope-at-tier.
- Exposed threats listed prominently next to the verdict roll-up.

**G4. The assessment itself has no provenance.**
The checklist JSON records no target path, git commit, probe timestamp, or engine
version; the template asks for "Commit / build under test" but nothing fills it.
For a skill whose pitch is provability, its own artifact is unattributable.
*Requirements:*
- `zta scaffold` stamps engine version + creation UTC timestamp.
- `zta probe` stamps resolved target path, target git SHA (if a repo) + dirty
  flag, and probe run timestamp into the checklist.
- `zta set` appends nothing silently; `zta render`/`report` surface all provenance
  fields in the header.
- Timestamps sourced from the environment (documented), so runs stay reproducible.

### P2 — Signal quality (probes must generate fewer false leads)

**G5. Capability probes treat prose as implementation evidence.**
Observed against this very repo: `agent_identity` "found" in a SKILL.md sentence;
`memory_store_refs` matched "redis" inside a bundled JSON dataset. Only
`secrets_in_code` has a path filter. A probe hit in a README is a *claim*, not an
implementation — the assessor should see the difference without opening the file.
*Requirements:*
- Classify every hit as `code` / `config` / `doc` by extension+path; keep doc hits
  but tag them (`[doc]`) in the table and in `probe_signals`.
- Exclude bundled/vendored datasets (e.g. `**/data/*.json` above a size threshold,
  and the skill's own directories when the target contains skills).
- Dedupe hits per file per probe so MAX_HITS isn't consumed by one file.
- SKILL.md step 4 guidance: doc-classified hits can never be sole PASS evidence.

**G6. 47 of 77 controls have no probe; several are cheaply probeable.**
Missing deterministic signals with obvious value:
- `.github/workflows/` presence + workflow contents → ZT-SUP-2 (Scorecard in CI),
  ZT-INT-1E (deployment verification), ZT-GOV-1A (policy checks in pipeline).
- Tracked `.env` file (file-existence, not content) → strong AP-EMBEDDED-CRED lead.
- OAuth/OIDC/token-refresh/STS references → ZT-IDN-2F (short-lived tokens).
- Policy-as-code (OPA/rego, cedar, casbin) → ZT-ACC-1E, ZT-GOV-1A.
- Append-only / object-lock / WORM references → ZT-OBS-1E (immutable audit).
- Container/isolation configs (Dockerfile, compose, seccomp profiles as files) →
  ZT-ACC-3E beyond the current keyword grep.
*Requirements:* add the probes, map them in `controls.json`, keep the "facts not
verdicts" contract, and re-run `verify-dataset` (catalogue text untouched).
Document explicitly which controls remain inspection-only and why.

**G7. Characterization (workflow step 1) is entirely freeform.**
The profile flags decide every N/A, yet Claude derives them unaided. Existing
probes already detect most flag signals (mcp_config → uses_tools, subagent_refs →
multi_agent, memory_store_refs → persistent_memory…).
*Requirements:*
- `zta profile-suggest --target PATH` emits, per flag: suggested value
  (true/unknown — never auto-negate), the evidence hits, and the caveat that
  negation requires positive human/LLM confirmation.
- Output is copy-pasteable into `--profile`; SKILL.md step 1 uses it as the lead
  generator, with the assessor confirming each flag against cited evidence.
- Must never suggest `!flag` (absence of evidence ≠ evidence of absence) — keeps
  the tri-state honesty guarantee intact.

### P3 — Claude-skill ergonomics (easy to invoke, cheap to run)

**G8. SKILL.md serves two audiences and frontmatter breaks convention.**
- Frontmatter `name: "Zero Trust for AI Agents — Review & Attest"` violates the
  skill spec (name should match the directory: lowercase-hyphen
  `zero-trust-agents`, ≤64 chars). Works today because the loader uses the dir
  name; brittle against validators/marketplaces. (Same defect exists in
  `asvs-verify` — fix both.)
- Maintainer content (catalogue-update procedure, uv cache footgun, files list)
  sits in the operational playbook. Progressive disclosure says move it to
  `references/maintenance.md`.
- No at-a-glance runbook: a session should see the 6 commands in order without
  reading 190 lines.
*Requirements:*
- `name: zero-trust-agents` (and `asvs-verify` for the sibling); description kept.
- "Quick start" block near the top: install line + the six workflow commands.
- Maintainer/update/cache content → `references/maintenance.md`; SKILL.md links.
- `references/paper-map.md` anchors link to the actual paper file, not to
  themselves.
- Keep SKILL.md the single operational source; target ≤120 lines.

### P4 — Engine trust & polish

**G9. Zero tests for the integrity machinery.**
`parse_profile` tri-state, `applicability` truth table, `_verdict` states,
report integrity gates, verify-dataset failure injection, probe path filters,
render determinism — none covered. For the "provable" flagship, the prover
itself is unproven.
*Requirements:*
- `tests/` inside the skill package, runnable via `uv run --with pytest pytest`.
- Must include mutation tests: alter a control's text / anchor / reverse-index →
  `verify-dataset` must fail; craft a checklist with each integrity violation →
  `report` must flag it; PASS-on-fired-disqualifier → flagged.
- Wire into repo CI if/when CI exists (do not add CI as part of this item).

**G10. Report polish — verdict vocabulary, precedence, truncation, gh usability.**
- Code emits `NO APPLICABLE CONTROLS` where SKILL.md/template promise
  `INCONCLUSIVE` — unify the vocabulary across code, SKILL.md, template.
- INCOMPLETE currently masks known FAILs; an engineer wants "already
  NON-CONFORMANT, N still unverified". Make the result composite:
  `NON-CONFORMANT (INCOMPLETE — 12 unverified)`.
- Problem lists truncate at 60/40 silently → print "showing first N of M".
- `zta issues` gh commands fail on repos lacking the suggested labels → emit a
  one-time `gh label create` preamble (commented) and support `--repo`.

## Sequencing & effort

| Order | Item | Size | Rationale |
|-------|------|------|-----------|
| 1 | G1 `set`/`status` | M | Biggest reliability + token win; everything else writes through it |
| 2 | G4 provenance stamping | S | Small, and `set`/`render` should carry it from day one |
| 3 | G2+G3 `render` + computed threat coverage | M | Kills the transcription step; depends on G4 fields |
| 4 | G9 test suite | M | Lock in G1–G4 behavior before probe churn |
| 5 | G5 probe hit classification | S/M | Immediate false-lead reduction |
| 6 | G6 new probes | M | Coverage; safe after G5 classification exists |
| 7 | G7 `profile-suggest` | S | Builds on existing probes |
| 8 | G8 SKILL.md restructure + frontmatter | S | Doc-only; do alongside G1–G3 landing |
| 9 | G10 report polish | S | Low risk, batched last |

Non-goals for this round: runtime/dynamic evidence collection, multi-target
monorepo scoping, auto-generated trust-boundary diagrams from probe data
(revisit after the above land).
