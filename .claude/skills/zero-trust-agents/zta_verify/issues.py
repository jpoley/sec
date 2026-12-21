"""GitHub issue text for open controls. This prints text and commands; it runs nothing."""
from __future__ import annotations

import hashlib
import re
import shlex

from .errors import ZtaError
from .render import hit_text
from .textsafe import md, one_line

_SEVERITY = {"foundation": "high", "enterprise": "medium", "advanced": "low"}


def check_repo(repo):
    if repo is not None and not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+", repo):
        raise ZtaError("--repo must look like owner/name")
    return repo


def _labels(r):
    last = f"severity:{_SEVERITY[r['min_tier']]}" if r["verdict"] == "FAIL" else "needs-evidence"
    return ["zero-trust-agents", f"tier:{r['min_tier']}", f"domain:{r['domain']}", last]


def _body(r, target):
    lines = [f"**Control:** `{r['id']}` — {r['capability']}",
             f"**Tier:** {r['min_tier']}  |  **Domain:** {r['domain_name']}",
             f"**Target:** {md(target)}",
             f"**Verdict:** {r['verdict']}",
             f"**Source:** Anthropic, *Zero Trust for AI Agents*, section “{r['section']}” (`{r['paper_anchor']}`)",
             "", "### Requirement", "", r["requirement"],
             "", "### Evidence", "", md(r["evidence"]) or "None recorded. This control is unverified."]
    lines += [f"- Probe {md(s.get('probe', '?'))}: {md(hit_text(s['hits'][0]))}"
              for s in r["probe_signals"] if s["hits"]]
    lines += ["", "### Remediation", "", md(r["remediation"]) or "To be decided."]
    if r["disqualified_by"]:
        lines += ["", f"The paper rules out these postures: {', '.join(r['disqualified_by'])}."]
    return "\n".join(lines)


def _gh(title, labels, body, repo):
    """A shell command whose body cannot end the heredoc early, whatever it contains."""
    end = "ZTA_" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
    where = f" --repo {shlex.quote(repo)}" if repo else ""
    return "\n".join([f"gh issue create{where} \\", f"  --title {shlex.quote(title)} \\",
                      f"  --label {shlex.quote(','.join(labels))} \\",
                      f"  --body-file - <<'{end}'", body, end])


def _preamble(labels, repo):
    where = f" --repo {shlex.quote(repo)}" if repo else ""
    return ["`gh issue create` fails if a label does not exist. Remove the `#` to create them first:", "",
            "```bash", *[f"# gh label create {shlex.quote(name)}{where} --force" for name in labels], "```", ""]


def _fence(text):
    ticks = max([2, *(len(m) for m in re.findall(r"`+", text))]) + 1
    return ["`" * ticks + "bash", text, "`" * ticks]


def render(cl, e, collective=False, fails_only=False, repo=None):
    states = {"FAIL"} if fails_only else {"FAIL", "NEEDS-EVIDENCE"}
    rows = [r for r in e["rows"] if r["verdict"] in states]
    target = one_line(cl["target"], 80)
    if not rows:
        return "No open controls.\n"
    if collective:
        title = f"[Zero Trust] {target}: {len(rows)} open controls at {cl['target_tier']} tier"
        body = [f"Assessment of {md(target)} against Anthropic's *Zero Trust for AI Agents*.", "",
                f"Result: {e['result']}", ""]
        domain = None
        for r in rows:
            if r["domain"] != domain:
                domain = r["domain"]
                body += ["", f"### {r['domain_name']}", ""]
            body.append(f"- [ ] `{r['id']}` {r['verdict']} ({r['min_tier']}): {r['capability']}")
        labels = ["zero-trust-agents"]
        return "\n".join([*_preamble(labels, repo), *_fence(_gh(title, labels, "\n".join(body), repo))]) + "\n"
    out = [f"# {len(rows)} open control(s) for {md(target)}", ""]
    out += _preamble(sorted({x for r in rows for x in _labels(r)}), repo)
    for r in rows:
        title = f"[Zero Trust] {r['id']}: {r['capability']}"
        out += [f"## {title}", "", *_fence(_gh(title, _labels(r), _body(r, cl["target"]), repo)), ""]
    return "\n".join(out)
