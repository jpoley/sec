#!/usr/bin/env python3
"""Deterministic renderers for zta_verify: diagrams-as-code (Mermaid) and
GitHub issue bodies. Kept separate from the engine so both stay well under the
500-line limit. Everything here is a pure function of a filled checklist —
deterministic output, no model reasoning, no side effects beyond returning text.
"""
from __future__ import annotations

from collections import Counter, OrderedDict

VERDICTS = ("PASS", "FAIL", "N/A", "NEEDS-EVIDENCE")
_SEV = {"foundation": "high", "enterprise": "medium", "advanced": "low"}


def _by_domain(reqs):
    d = OrderedDict()
    for r in reqs:
        d.setdefault((r["domain"], r.get("domain_name", r["domain"])), []).append(r)
    return d


def mermaid_summary(checklist):
    """A stacked bar-ish pie per verdict + a domain coverage table as Mermaid."""
    reqs = checklist["requirements"]
    counts = Counter(r.get("verdict", "NEEDS-EVIDENCE") for r in reqs)
    out = ["```mermaid", "pie showData title Zero Trust for AI Agents — verdicts"]
    for v in VERDICTS:
        if counts[v]:
            out.append(f'    "{v}" : {counts[v]}')
    out.append("```")
    # Per-domain stacked view via a Mermaid xychart (bar) of PASS vs gaps.
    dom = _by_domain(reqs)
    labels, passed, gaps = [], [], []
    for (code, _name), rs in dom.items():
        labels.append(code)
        passed.append(sum(1 for r in rs if r.get("verdict") == "PASS"))
        gaps.append(sum(1 for r in rs if r.get("verdict") in ("FAIL", "NEEDS-EVIDENCE")))
    out += ["", "```mermaid", "xychart-beta",
            f'    title "PASS vs open (FAIL+NEEDS-EVIDENCE) by domain"',
            f'    x-axis [{", ".join(labels)}]',
            f'    y-axis "Controls" 0 --> {max([1] + passed + gaps)}',
            f'    bar [{", ".join(map(str, passed))}]',
            f'    line [{", ".join(map(str, gaps))}]',
            "```"]
    return "\n".join(out)


def mermaid_trust_boundary():
    """A reusable trust-boundary / blast-radius diagram skeleton the assessor
    fills with the target's real agents, tools, memory, and credentials."""
    return "\n".join([
        "```mermaid",
        "flowchart LR",
        "    subgraph untrusted[Untrusted inputs]",
        "        U[User input]",
        "        W[Web / documents / RAG sources]",
        "    end",
        "    subgraph boundary[Agent trust boundary]",
        "        A[Agent — unique crypto identity]",
        "        M[(Persistent memory)]",
        "    end",
        "    subgraph tools[Tools — deny-by-default allow-list]",
        "        T1[Tool: read-only DB]",
        "        T2[Tool: email send — HITL gated]",
        "    end",
        "    U -->|spotlight / validate| A",
        "    W -->|input isolation| A",
        "    A -->|short-lived, per-agent creds| T1",
        "    A -->|escalation trigger| T2",
        "    A <-->|TTL + integrity check| M",
        "    classDef danger fill:#fee,stroke:#c00;",
        "    classDef safe fill:#efe,stroke:#0a0;",
        "    class U,W danger;",
        "    class A,M,T1,T2 safe;",
        "```",
    ])


def report_md(cl, counts, total, applicable, problems, unenforceable, result):
    """Markdown assessment with Mermaid diagrams-as-code."""
    verified = counts["PASS"] + counts["FAIL"]
    print(f"# Zero Trust for AI Agents — Assessment — {cl.get('target','?')}\n")
    print(f"- **Framework:** {cl.get('source','Zero Trust for AI Agents')}")
    print(f"- **Target tier:** {cl.get('target_tier')}  |  **Profile:** {cl.get('profile')}")
    print(f"- **Result:** **{result}**  "
          f"(conformance {counts['PASS']}/{applicable} applicable, coverage {verified}/{applicable})\n")
    print("## Verdicts\n")
    print(mermaid_summary(cl))
    print("\n## Trust boundary (fill in with the target's real components)\n")
    print(mermaid_trust_boundary())
    if unenforceable:
        print("\n## Un-probeable disqualifiers (confirm by inspection)\n")
        for u in unenforceable:
            print(f"- {u}")
    if problems:
        print("\n## Integrity problems\n")
        for p in problems:
            print(f"- {p}")


def _issue_labels(r):
    labels = ["zero-trust-agents", f"tier:{r.get('min_tier','?')}", f"domain:{r['domain']}"]
    if r.get("verdict") == "FAIL":
        labels.append(f"severity:{_SEV.get(r.get('min_tier'), 'medium')}")
    else:
        labels.append("needs-evidence")
    return labels


def issue_body(r, checklist):
    """Markdown body for a single control's GitHub issue."""
    target = checklist.get("target", "?")
    section = r.get("section", "")
    anchor = r.get("paper_anchor", "")
    lines = [
        f"**Control:** `{r['id']}` — {r.get('capability', '')}",
        f"**Domain:** {r.get('domain_name', r['domain'])}  |  **Tier:** {r.get('min_tier','?')}  |  **Type:** {r.get('type','?')}",
        f"**Target:** {target}",
        f"**Framework reference:** Anthropic — *Zero Trust for AI Agents*, "
        f"section “{section}” (anchor `{anchor}` in the source paper)",
        f"**Verdict:** {r.get('verdict','NEEDS-EVIDENCE')}",
        "",
        "### Requirement",
        r.get("requirement", ""),
        "",
        "### Evidence / current state",
        (r.get("evidence") or "_none recorded — this item is unverified_"),
        "",
        "### Remediation",
        (r.get("remediation") or "_TODO: define the concrete fix that closes this control._"),
    ]
    if r.get("disqualified_by"):
        lines += ["", "### Disqualifiers to check",
                  "The paper explicitly rejects these postures (auto-FAIL): "
                  + ", ".join(f"`{d}`" for d in r["disqualified_by"])]
    if r.get("mechanism"):
        lines += ["", f"_Mechanism: {r['mechanism']}"
                  + (f"  |  probe: `{r['suggested_probe']}`_" if r.get("suggested_probe") else "_")]
    lines += ["", f"**Suggested labels:** {', '.join(_issue_labels(r))}"]
    return "\n".join(lines)


def issues_markdown(checklist, include_needs_evidence=False):
    """Emit one titled issue block per open control (FAIL always; NEEDS-EVIDENCE
    if requested). Returns a single markdown doc; the developer runs `gh issue
    create` themselves — this tool never creates issues on its own."""
    reqs = checklist["requirements"]
    open_states = {"FAIL"} | ({"NEEDS-EVIDENCE"} if include_needs_evidence else set())
    rows = [r for r in reqs if r.get("verdict") in open_states]
    out = [f"# Zero Trust for AI Agents — {len(rows)} issue(s) for {checklist.get('target','?')}", ""]
    if not rows:
        out.append("_No open controls to file. (Nothing FAIL"
                    + ("/NEEDS-EVIDENCE" if include_needs_evidence else "") + ".)_")
        return "\n".join(out)
    out += ["> Copy each block into a new issue, or use the `gh` command shown. "
            "This skill emits issue text; it does not create issues for you.", ""]
    for r in rows:
        title = f"[ZT] {r['id']}: {r.get('capability','')[:80]}"
        out += [f"## {title}", "", issue_body(r, checklist), "",
                "<details><summary>gh command</summary>", "", "```bash",
                f"gh issue create \\", f"  --title {_sh(title)} \\",
                f"  --label {_sh(','.join(_issue_labels(r)))} \\",
                "  --body-file - <<'EOF'", issue_body(r, checklist), "EOF", "```", "</details>", "", "---", ""]
    return "\n".join(out)


def collective_issue(checklist, include_needs_evidence=True):
    """One umbrella issue with a task list of every open control."""
    reqs = checklist["requirements"]
    open_states = {"FAIL"} | ({"NEEDS-EVIDENCE"} if include_needs_evidence else set())
    rows = [r for r in reqs if r.get("verdict") in open_states]
    counts = Counter(r.get("verdict", "NEEDS-EVIDENCE") for r in reqs)
    title = (f"[Zero Trust for AI Agents] Harden {checklist.get('target','?')} "
             f"to {checklist.get('target_tier','?')} — {len(rows)} open control(s)")
    body = [f"Assessment of **{checklist.get('target','?')}** against Anthropic's "
            "Zero Trust for AI Agents framework "
            f"(target tier: **{checklist.get('target_tier','?')}**).", "",
            f"PASS {counts['PASS']} · FAIL {counts['FAIL']} · N/A {counts['N/A']} · "
            f"NEEDS-EVIDENCE {counts['NEEDS-EVIDENCE']}", "",
            "## Open controls", ""]
    for (code, name), rs in _by_domain([r for r in rows]).items():
        body.append(f"### {code} — {name}")
        for r in rs:
            mark = "🔴" if r.get("verdict") == "FAIL" else "⚪"
            sect = f" — §“{r.get('section','')}”" if r.get("section") else ""
            body.append(f"- [ ] {mark} `{r['id']}` ({r.get('min_tier','?')}) — {r.get('capability','')}{sect}")
        body.append("")
    out = [f"# {title}", "", "\n".join(body),
           "<details><summary>gh command</summary>", "", "```bash",
           f"gh issue create --title {_sh(title)} --label zero-trust-agents --body-file ISSUE.md",
           "```", "</details>"]
    return "\n".join(out)


def _sh(s):
    """Single-quote a string for a POSIX shell."""
    return "'" + str(s).replace("'", "'\\''") + "'"
