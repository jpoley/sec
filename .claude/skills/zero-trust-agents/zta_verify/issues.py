"""GitHub issue text for open controls. It never runs anything itself."""
from __future__ import annotations

import os
import re
from pathlib import Path

from . import store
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


def _quote(text):
    """Single-quoted, for bash, zsh and PowerShell alike.

    PowerShell also ends a string at a curly quote, and its older versions mishandle double
    quotes and backslashes, so those characters are replaced rather than escaped.
    """
    return "'" + re.sub("['\"\\\\\u2018-\u201f]", "-", one_line(text, 1000)) + "'"


def _gh(title, labels, name, folder, repo):
    """One line that works in every shell. The body, which may be hostile, stays in its file."""
    where = f" --repo {repo}" if repo else ""
    body = (folder / name).as_posix()
    if _quote(body) != f"'{body}'":
        raise ZtaError("--out-dir must not contain quotes or control characters, or be very long")
    return (f"gh issue create{where} --title {_quote(title)} --label {_quote(','.join(labels))} "
            f"--body-file {_quote(body)}")


def _fence(lines):
    return ["```bash", *lines, "```", ""]


def _issues(cl, e, collective, fails_only):
    """[(title, labels, file name, body)]"""
    states = {"FAIL"} if fails_only else {"FAIL", "NEEDS-EVIDENCE"}
    rows = [r for r in e["rows"] if r["verdict"] in states]
    target = one_line(cl["target"], 80)
    if not rows:
        return []
    if not collective:
        return [(f"[Zero Trust] {r['id']}: {r['capability']}", _labels(r), f"{r['id']}.md",
                 _body(r, cl["target"])) for r in rows]
    body = [f"Assessment of {md(target)} against Anthropic's *Zero Trust for AI Agents*.", "",
            f"Result: {e['result']}", ""]
    domain = None
    for r in rows:
        if r["domain"] != domain:
            domain = r["domain"]
            body += ["", f"### {r['domain_name']}", ""]
        body.append(f"- [ ] `{r['id']}` {r['verdict']} ({r['min_tier']}): {r['capability']}")
    title = f"[Zero Trust] {target}: {len(rows)} open controls at {cl['target_tier']} tier"
    return [(title, ["zero-trust-agents"], "all-open-controls.md", "\n".join(body))]


def render(cl, e, collective=False, fails_only=False, repo=None, folder=None, force=False):
    """The issues as text. With `folder`, write each body there and add the commands to file them."""
    found = _issues(cl, e, collective, fails_only)
    if not found:
        return "No open controls.\n"
    out = [f"# {len(found)} issue(s) for {md(one_line(cl['target'], 80))}", ""]
    if folder is None:
        for title, labels, _name, body in found:
            out += [f"## {title}", "", f"Labels: {', '.join(labels)}", "", body, ""]
        out.append("Add `--out-dir DIR` to write each body to a file and get the commands that file them.")
        return "\n".join(out) + "\n"
    try:
        folder = Path(folder).resolve()
    except (OSError, RuntimeError):
        raise ZtaError(f"cannot use {one_line(folder)} for --out-dir") from None
    commands = [_gh(title, labels, name, folder, repo) for title, labels, name, _body_text in found]
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError as err:
        raise ZtaError(f"cannot create {one_line(folder)}: {err.strerror}") from None
    clash = [name for _t, _l, name, _b in found if os.path.lexists(folder / name)]
    if clash and not force:
        raise ZtaError(f"{one_line(folder)} already has {clash[0]}; use --force to replace it")
    for _title, _names, name, body in found:
        if (folder / name).is_symlink():
            (folder / name).unlink()            # replace a link; never write through it
        store.write(folder / name, body + "\n", force=force)
    where = f" --repo {repo}" if repo else ""
    out += ["`gh issue create` fails if a label does not exist. Remove the `#` to create them first:", ""]
    out += _fence(f"# gh label create {_quote(x)}{where} --force" for x in sorted({x for f in found for x in f[1]}))
    out += [f"The text of each issue is in {md(folder.as_posix())}. Read it before running these:", ""]
    out += _fence(commands)
    return "\n".join(out)
