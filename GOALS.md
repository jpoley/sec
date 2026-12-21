# GOALS — `sec/` Security Enablement Toolkit

## North star

Engineers should be able to ask Claude Code *"prove this app meets a security bar,
and tell me exactly what to fix if it doesn't"* — and get a **reproducible,
evidence-backed attestation** in return. Provable security, not security theater.

The unit of value is an **attestation**: for a named standard and scope, a verdict
per requirement, each backed by concrete evidence (`file:line`, config, scan output,
test result), with an honest NEEDS-EVIDENCE state and a concrete remediation for
every gap.

## Priority #1 — OWASP ASVS (hardening)

The Application Security Verification Standard is the flagship because it is the
best practical, level-based, requirement-by-requirement AppSec bar.

**Hardening comes first.** A review on 2026-12-21 found that the engine certified
forged and unevidenced checklists. The work is tracked in
[#46](https://github.com/jpoley/sec/issues/46). Priorities #2 to #4 wait until these P0
issues are closed:
<!-- p0 -->
[#14](https://github.com/jpoley/sec/issues/14),
[#15](https://github.com/jpoley/sec/issues/15),
[#16](https://github.com/jpoley/sec/issues/16),
[#17](https://github.com/jpoley/sec/issues/17),
[#18](https://github.com/jpoley/sec/issues/18),
[#19](https://github.com/jpoley/sec/issues/19),
[#22](https://github.com/jpoley/sec/issues/22),
[#23](https://github.com/jpoley/sec/issues/23).
<!-- /p0 -->
Any shared "attest against standard X" engine is extracted only after that.

**Done**
- [x] `asvs-verify` skill against authoritative **ASVS 5.0.0** data (345 reqs / 17
      chapters), with deterministic scoping, per-requirement evidence, honest
      NEEDS-EVIDENCE state, integrity-checked roll-up, and generated remediation.
- [x] Hybrid mechanism: chapter → deterministic tool mapping (`tool-map.json`) so
      provable requirements are verified by scanners, not opinion.

**Next**
- [ ] Ready-to-run check commands (opt-in, never automatic): for each `tool`
      chapter, have `scaffold` emit the *exact* command a developer can choose to
      run (`testssl.sh` for V12, `checkov`/`trivy` for V13, SCA/SBOM for V15, header
      scan for V3) plus where to paste the output into `evidence`. The developer
      runs it; the tool never executes scanners on its own, gates a build, or
      forces anything. This is a checker, not an enforcer.
- [ ] ASVS → CWE and ASVS → tool mappings from the OWASP `mappings/` directory, so
      each finding links to root-cause taxonomy and detection tooling.
- [x] A worked example attestation with real tool evidence in `docs/security/`
      (`example-asvs-attestation-v12-L1.md` — V12 against a local TLS server).
- [ ] Diff mode: re-attest only what changed since the last commit-under-test.

## Priority #1b — Zero Trust for AI Agents (shipped)

Agentic systems fall outside ASVS's web-app frame, so the second flagship attests
an AI-agent deployment against Anthropic's *Zero Trust for AI Agents* framework —
the same provable pattern (authoritative data → deterministic scope → evidenced
verdict → remediation), pointed at agent-specific risk.

**Done**
- [x] `zero-trust-agents` skill + `zta` command against a bundled **verbatim copy
      of the source paper** as the provenance root. 77 controls (45 Part III
      tiered + 32 Part IV/V practice), 14 threats, 5 auto-FAIL disqualifiers.
- [x] `verify-dataset` proves every control/threat/anti-pattern traces to verbatim
      paper text, every `paper_anchor` resolves to a real heading, and the
      disqualifier reverse-index is consistent (96 items, 0 failures).
- [x] Tri-state system profile (assert / negate `!flag` / unknown) drives honest
      N/A vs NEEDS-EVIDENCE; PASS-based conformance, with
      every N/A set by hand listed for review.
- [x] Deterministic repo probes (facts, never verdicts) + the paper's
      "impossible-vs-tedious" disqualifiers as auto-FAIL, with manual-confirmation
      advisories for the two disqualifiers no probe can detect.
- [x] Mermaid diagrams-as-code (verdict pie/xychart + trust-boundary flowchart)
      and opt-in GitHub issue emission (`gh` command shown, never auto-run).
- [x] Assessment loop: `zta set` and `zta status` record verdicts safely, `zta render`
      writes the whole document, and threat coverage is computed from the verdicts.
      Checklists record the target's path, commit and probe time. Scope is recomputed, so
      a checklist with rows removed cannot pass.
- [x] Probe hits are marked code, config or doc, and `zta profile-suggest` proposes
      profile flags. 33 of 77 controls have probes; the rest state why not.
- [x] A test suite, and a mutation run that proves the tests can fail.
- [x] Hardened by 3 rounds of independent harsh review (logged to
      `.logs/zero-trust-agents-skill-build.jsonl`).

## Priority #2 — Make evidence collection turnkey

Turn `types.md` from a catalogue into runnable capability. Each is a candidate
**skill wrapping a deterministic binary** (mechanism = the tool's output as proof):

- [ ] `sca-scan` — dependencies/SBOM → CVE evidence (feeds ASVS V15).
- [ ] `secret-scan` — gitleaks over history (feeds V11/V13).
- [ ] `tls-scan` — testssl.sh attestation (feeds V12).
- [ ] `iac-scan` — checkov/trivy config (feeds V13).
- [ ] `headers-scan` — HTTP security header posture (feeds V3).

These should share a common evidence format so `asvs-verify` can consume them.

## Priority #3 — Broaden the standards, reuse the pattern

Apply the same skill pattern (authoritative data → deterministic scope → evidenced
verdict → remediation) to the next-highest-value standards in `standards.md`:

- [ ] **NIST SSDF (800-218)** — secure SDLC practice attestation (supplier evidence).
- [ ] **CIS Benchmarks** — cloud/k8s/OS config attestation via existing scanners.
- [ ] **SLSA** — build provenance level attestation for a pipeline.
- [ ] **OWASP API Security Top 10 / MASVS** — for API- and mobile-shaped targets.

Prefer a shared "attest against standard X" engine over N bespoke skills where the
data model allows.

## Priority #4 — Program-level & serving surface

- [ ] **OWASP SAMM** maturity self-assessment skill (program vs. per-app).
- [ ] Evaluate an **MCP server** as the serving surface once ≥3 scanners and ≥2
      standards exist and multiple projects want to query attestations/controls
      live — the point at which MCP beats per-repo skills.
- [x] Distribution (engine): the ASVS engine ships as a `uv`-packaged named command
      (`asvs`) — `python3 -I <skill>/asvs.py …` for zero-install, `uv tool install` to
      put it on PATH. No more raw `python3 scripts/asvs.py`. (spec-kit-style UX.)
- [x] Install/distribution (skill): make the *skill* available beyond this repo
      (self-contained directory; `scripts/install-skills` copies it for each harness).

## Guardrails (apply to everything above)

1. **Provable, not plausible** — no evidence, no verdict.
2. **Fetch authoritative data; never recall requirement text.**
3. **Always allow an honest "not verified."**
4. **Skill-first, but pick the mechanism that maximizes provability** (binary for
   deterministic checks, MCP for shared stateful services).
5. **Run against the engineer's target**, never this repo's own paths.
