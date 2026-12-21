# Zero Trust for AI Agents — Assessment — {{target}}

- **Framework:** Anthropic — *Zero Trust for AI Agents* (`Claude-eBook-Zero-Trust-for-AI-Agents-05182026.pdf`)
- **Target tier:** {{tier}}  ({{total}} controls in scope)
- **System profile:** {{profile flags: uses_tools, multi_agent, persistent_memory, untrusted_input, internet_reachable, regulated_data, defensive_agent}}
- **Scope of assessment:** <components / repos / agents / tools assessed; what was OUT of scope>
- **Assessor:** <name / "Claude Code zero-trust-agents skill, reviewed by <engineer>">
- **Date:** <YYYY-MM-DD>
- **Commit / build under test:** <git sha, image digest>

## Result

| Metric | Value |
|--------|-------|
| Applicable controls (total − N/A) | {{applicable}} / {{total}} |
| Conformance (PASS of applicable) | {{conformance_pct}} |
| Coverage (PASS+FAIL of applicable) | {{coverage_pct}} |
| PASS / FAIL / N/A / NEEDS-EVIDENCE | {{p}} / {{f}} / {{na}} / {{ne}} |
| **Verdict** | **{{CONFORMANT / NON-CONFORMANT / INCOMPLETE / INCONCLUSIVE}}** |

> Conformance counts **only PASS over applicable** controls — marking a control
> N/A can never raise the score.
> **INCOMPLETE** while any control is NEEDS-EVIDENCE (unknown / unverified).
> **NON-CONFORMANT** if any in-scope control is FAIL. **INCONCLUSIVE** if nothing
> was verified as PASS. Only a run with zero NEEDS-EVIDENCE, zero FAIL, and at
> least one PASS is CONFORMANT at the target tier. Skip one capability and
> attackers exploit the gap.

## Verdict vocabulary

| Verdict | Meaning | Evidence required? |
|---------|---------|--------------------|
| **PASS** | Control met, demonstrated by concrete evidence. | **Yes** — `file:line`, config, probe hit, scan output. |
| **FAIL** | Control not met, or a disqualifier is present. | **Yes** — evidence of the gap **and** a remediation. |
| **N/A** | Control cannot apply to this target's shape. | **Yes** — justification tied to the system profile. |
| **NEEDS-EVIDENCE** | Not yet verifiable by what was performed (unknown / unverified). | Honest default; never guess a PASS. |

## System characterization

Establish what kind of agentic system this is — it drives every N/A verdict.

| Profile flag | Value | Evidence |
|--------------|-------|----------|
| uses_tools | yes/no | `file:line` |
| multi_agent | yes/no | `file:line` |
| persistent_memory | yes/no | `file:line` |
| untrusted_input | yes/no | `file:line` |
| internet_reachable | yes/no | `file:line` |
| regulated_data | yes/no | `file:line` |
| defensive_agent | yes/no | `file:line` |

## Trust boundary & blast radius (diagram-as-code)

<!-- Replace the skeleton from `zta report --format md` with the target's real
     agents, tools, memory stores, credentials, and trust boundaries. -->

```mermaid
flowchart LR
    %% fill in with the actual system
```

## Verdict summary (diagram-as-code)

<!-- Paste the Mermaid pie + xychart from `zta report --checklist f.json --format md`. -->

## Findings (per control)

<!-- One block per control. Generated from `zta scaffold`, then filled in.
     Cite the paper section anchor (references/paper-map.md) for every finding. -->

### {{id}} — {{capability}} ({{min_tier}}, {{domain_name}})
- **Requirement:** {{requirement}}
- **Framework reference:** [{{paper_anchor}}]({{paper_anchor}})
- **Mechanism:** {{mechanism}} — probe: {{suggested_probe}}
- **Threats mitigated:** {{threats}}
- **Verdict:** {{PASS|FAIL|N/A|NEEDS-EVIDENCE}}
- **Evidence:** {{file:line / config / probe hit / scan output}}
- **Disqualifiers checked:** {{disqualified_by — confirm none present}}
- **Remediation (if FAIL):** {{concrete fix; name the tier control it closes}}
- **Notes:** {{}}

## Open remediations (FAIL summary)

| ID | Capability | Tier | Disqualifier? | Remediation |
|----|-----------|------|---------------|-------------|
| | | | | |

## Unknown / unverified (NEEDS-EVIDENCE summary)

| ID | Capability | What would verify it |
|----|-----------|----------------------|
| | | |

## Threat coverage (Part II)

<!-- From `zta threats --map`: which threats your PASS controls actually cover,
     and which remain exposed because their mitigating controls are FAIL/unknown. -->

| Threat | Mitigating controls | Covered? |
|--------|---------------------|----------|
| | | |
