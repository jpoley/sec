"""Render an assessment as Markdown.

Output depends only on the checklist and the bundled data. Text from the checklist is
encoded so it cannot add links, HTML or table rows.
"""
from __future__ import annotations

import re

from . import catalog as cat
from .textsafe import md, one_line

BOUNDARY = """```mermaid
flowchart LR
    subgraph untrusted[Untrusted inputs]
        U[User input]
        W[Web / documents / RAG sources]
    end
    subgraph boundary[Agent trust boundary]
        A[Agent with its own identity]
        M[(Persistent memory)]
    end
    subgraph tools[Tools, deny by default]
        T1[Read-only database]
        T2[Send email, needs approval]
    end
    U -->|validate| A
    W -->|isolate| A
    A -->|short-lived credential| T1
    A -->|escalation| T2
    A <-->|TTL and integrity check| M
```"""


def table(head, rows):
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    return "\n".join(lines + ["| " + " | ".join(r) + " |" for r in rows])


def _cat(text):
    """Catalogue text is trusted, but a pipe would still split a table cell."""
    return text.replace("|", "\\|")


def _cell(value):
    return md(value) if str(value).strip() else "–"


def ratio(n, of):
    return f"{n}/{of} = {n / of:.1%}" if of else "0/0"


def provenance(cl):
    """[(label, value)] shared by the text report and the document."""
    p = cl["provenance"]
    get = lambda k: one_line(p[k], 400) if isinstance(p.get(k), (str, int)) else None
    if p.get("probed_at") is None:
        commit = "not recorded (run `zta probe`)"
    elif p.get("target_commit"):
        dirty = p.get("target_dirty")
        commit = get("target_commit") + (" with uncommitted changes" if dirty else "")
    else:
        commit = "none (not a git repository, or no commits)"
    return [("Target path", get("target_path") or "not recorded"), ("Commit", commit),
            ("Probed at", get("probed_at") or "never"), ("Created at", get("created_at") or "not recorded"),
            ("Engine", f"zta {get('engine_version') or '(unknown version)'}")]


def scope_text(e):
    return "ALL" if e["domains"] is None else ", ".join(e["domains"]) + " only (PARTIAL SCOPE)"


def _charts(e):
    pie = ["```mermaid", "pie showData title Verdicts"]
    pie += [f'    "{v}" : {e["counts"][v]}' for v in cat.VERDICTS if e["counts"][v]]
    domains = list(dict.fromkeys(r["domain"] for r in e["rows"]))
    passed = [sum(r["domain"] == d and r["verdict"] == "PASS" for r in e["rows"]) for d in domains]
    still = [sum(r["domain"] == d and r["verdict"] in ("FAIL", "NEEDS-EVIDENCE") for r in e["rows"]) for d in domains]
    bars = ["```mermaid", "xychart-beta", '    title "PASS (bar) and open (line) by domain"',
            f"    x-axis [{', '.join(domains)}]", f'    y-axis "Controls" 0 --> {max([1, *passed, *still])}',
            f"    bar [{', '.join(map(str, passed))}]", f"    line [{', '.join(map(str, still))}]", "```"]
    return "\n".join(pie + ["```", ""] + bars)


def _flags(profile):
    yes, no = cat.parse_profile(profile)
    return table(["Flag", "Value", "Evidence"],
                 [[f"`{f}`", "yes" if f in yes else "no" if f in no else "unknown", ""] for f in cat.PROFILE_FLAGS])


def _threats(e):
    ids = lambda xs: ", ".join(f"`{x}`" for x in xs) or "–"
    return table(["Threat", "State", "Passed", "Open"],
                 [[_cat(t["threat"]["name"]), t["state"], ids(t["passed"]), ids(t["open"])] for t in e["threats"]])


def hit_text(h):
    more = f" (+{h['matches'] - 1})" if isinstance(h.get("matches"), int) and h["matches"] > 1 else ""
    return f"{one_line(h['at'], 300)}{more} [{one_line(h['kind'], 10)}]"


def _finding(r):
    lines = [f"### {r['id']} — {r['capability']}", "",
             f"- **Verdict:** {r['verdict']}",
             f"- **Tier:** {r['min_tier']}",
             f"- **Requirement:** {r['requirement']}",
             f"- **Paper section:** {r['section']} (`{r['paper_anchor']}`)"]
    if r["threats"]:
        lines.append(f"- **Threats:** {', '.join(r['threats'])}")
    if r["disqualified_by"]:
        lines.append(f"- **Ruled-out postures to check:** {', '.join(r['disqualified_by'])}")
    lines.append(f"- **Evidence:** {_cell(r['evidence'])}")
    for s in r["probe_signals"]:
        hits = "; ".join(md(hit_text(h)) for h in s["hits"][:3]) or "no hits"
        lines.append(f"- **Probe {md(s.get('probe', '?'))}:** {hits}")
    if r["verdict"] == "FAIL" or r["remediation"].strip():
        lines.append(f"- **Remediation:** {_cell(r['remediation'])}")
    if r["notes"].strip():
        lines.append(f"- **Notes:** {md(r['notes'])}")
    return "\n".join(lines)


def _findings(e):
    out, domain = [], None
    for r in e["rows"]:
        if r["domain"] != domain:
            domain = r["domain"]
            out.append(f"## {domain}: {r['domain_name']}")
        out.append(_finding(r))
    return "\n\n".join(out)


def document(cl, e):
    pick = lambda v: [r for r in e["rows"] if r["verdict"] == v]
    c = e["counts"]
    exposed = [t["threat"]["name"] for t in e["threats"] if t["state"] == "exposed"]
    problems = [f"- `{md(i)}`: {md(p)}" for i, p in e["problems"]]
    advice = [f"- `{i}`: {p}" for i, p in e["advisories"]]
    values = {
        "target": md(cl["target"]),
        "banner": f"> **INCOMPLETE.** {md(e['result'])}. Do not use this as an attestation.\n\n"
                  if "INCOMPLETE" in e["result"] else "",
        "result": md(e["result"]),
        "source": cat.controls()["source"],
        "tier": cl["target_tier"],
        "domains": scope_text(e),
        "profile": md(cl["profile"]) or "(no flags set)",
        "conformance": ratio(c["PASS"], e["applicable"]),
        "coverage": ratio(c["PASS"] + c["FAIL"], e["applicable"]),
        "provenance": "\n".join(f"| {k} | {md(v)} |" for k, v in provenance(cl)),
        "exposed": f"**Exposed threats ({len(exposed)}):** {', '.join(exposed)}\n" if exposed else "",
        "counts": table(["Verdict", "Count"], [[v, str(c[v])] for v in cat.VERDICTS] + [["Total", str(e["total"])]]),
        "charts": _charts(e),
        "flags": _flags(cl["profile"]),
        "boundary": BOUNDARY,
        "threats": _threats(e),
        "problems": "".join(f"## {head}\n\n" + "\n".join(items) + "\n\n" for head, items in
                            (("Integrity problems", problems), ("Confirm by inspection", advice)) if items),
        "failed": table(["Control", "Capability", "Tier", "Remediation"],
                        [[f"`{r['id']}`", _cat(r["capability"]), r["min_tier"], _cell(r["remediation"])]
                         for r in pick("FAIL")]) if c["FAIL"] else "None.",
        "unverified": table(["Control", "Capability", "Tier", "Mechanism"],
                            [[f"`{r['id']}`", _cat(r["capability"]), r["min_tier"], r["mechanism"]]
                             for r in pick("NEEDS-EVIDENCE")]) if c["NEEDS-EVIDENCE"] else "None.",
        "findings": _findings(e),
    }
    template = cat.DATA.joinpath("assessment.md").read_text(encoding="utf-8")
    return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m[1]], template)     # one pass: values are not re-expanded
