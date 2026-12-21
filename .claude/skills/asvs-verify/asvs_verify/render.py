"""Render an evaluated checklist as text, JSON or Markdown.

Requirement text always comes from the dataset. Checklist text is encoded so it
cannot change the document's structure, and secrets are redacted.
"""
from __future__ import annotations

import json
import re

from .checklist import CONFORMANT, NA_WARN_RATIO, VERDICTS, result_line
from .dataset import DATA
from .errors import AsvsError
from .textsafe import md, one_line

PROBLEM_LIMIT = 50


def metrics(e):
    """Conformance = PASS / (total - N/A). Coverage = decided / total."""
    c, total = e["counts"], e["in_scope"]
    applicable = total - c["N/A"]
    decided = total - c["NEEDS-EVIDENCE"]
    pct = lambda a, b: f"{a}/{b} = {a / b * 100:.1f}%" if b else "n/a"
    return pct(c["PASS"], applicable), pct(decided, total)


def warnings(e, cl):
    c, out = e["counts"], []
    if not c["PASS"]:
        out.append("0 requirements verified as PASS")
    if c["N/A"] > e["in_scope"] * NA_WARN_RATIO:
        out.append(f"N/A is used for {c['N/A']} of {e['in_scope']} requirements "
                   f"(more than {NA_WARN_RATIO:.0%}); review each justification")
    if cl.get("target_dirty") is True:
        out.append("the target had uncommitted changes when it was assessed")
    if cl.get("target_dirty") == "unknown":
        out.append("whether the target had uncommitted changes is unknown")
    if e["dirty_now"]:
        out.append("the target has uncommitted changes now, so cited lines may differ from the commit")
    if not e["refs_verified"]:
        out.append("evidence refs NOT verified against target (pass --target-dir to check them)")
    return out


def provenance(cl):
    rows = [("Target", "target"), ("Commit", "target_commit"), ("Uncommitted changes", "target_dirty"),
            ("Build digest", "build_digest"), ("Assessor", "assessor"), ("Created", "created_at"),
            ("Engine", "engine_version"), ("Dataset sha256", "dataset_sha256")]
    return [(label, cl[key]) for label, key in rows if cl.get(key) is not None]


def report_text(e, cl, ds):
    c = e["counts"]
    conformance, coverage = metrics(e)
    out = [f"# ASVS {ds.version} attestation summary"]
    out += [f"{label}: {one_line(v)}" for label, v in provenance(cl)]
    out += ["", f"{'VERDICT':<16}{'COUNT':>6}"]
    out += [f"{v:<16}{c[v]:>6}" for v in VERDICTS]
    out += ["-" * 22, f"{'TOTAL':<16}{e['in_scope']:>6}", "",
            f"Conformance, PASS / (total - N/A): {conformance}",
            f"Coverage, decided / total: {coverage}", f"N/A: {c['N/A']}"]
    out += [f"!! {w}" for w in warnings(e, cl)]
    if c["NEEDS-EVIDENCE"]:
        out.append(f"!! {c['NEEDS-EVIDENCE']} requirement(s) not verified")
    n = len(e["problems"])
    if n:
        out.append(f"\n!! {n} integrity problem(s):")
        out += [f"   - {one_line(rid, 40)}: {p}" for rid, p in e["problems"][:PROBLEM_LIMIT]]
        if n > PROBLEM_LIMIT:
            out.append(f"   ... and {n - PROBLEM_LIMIT} more (use --json for all)")
    out += ["", f"RESULT: {result_line(e)}"]
    return "\n".join(out)


def report_json(e, cl, ds):
    conformance, coverage = metrics(e)
    return json.dumps({
        "result": e["result"], "result_line": result_line(e), "standard": "OWASP ASVS",
        "version": ds.version, "target_level": e["level"], "chapters": e["chapters"],
        "partial_scope": e["partial_scope"], "in_scope": e["in_scope"], "level_total": e["level_total"],
        "counts": e["counts"], "conformance": conformance, "coverage": coverage,
        "missing_ids": e["missing_ids"],
        "problems": [{"id": one_line(rid, 40), "problem": p} for rid, p in e["problems"]],
        "warnings": warnings(e, cl), "refs_verified": e["refs_verified"],
        "provenance": {k: one_line(v) if isinstance(v, str) else v for k, v in provenance(cl)},
    }, indent=2, ensure_ascii=False)


def _evidence_block(rec):
    head = f"- {md(rec['kind'])}: {md(rec['ref'])}"
    if rec.get("tool"):
        head += f" ({md(rec['tool'])} {md(rec.get('tool_version', ''))})"
    head += f", collected {md(rec['collected_at'])}, sha256 {rec['sha256']}"
    if rec.get("artifact"):
        head += f", raw output {md(rec['artifact'])}"
    return [head, "", "<pre>" + md(rec["excerpt"].strip("\n"), keep_newlines=True) + "</pre>", ""]


def _findings_full(e, toolmap):
    out = []
    for rid, req in e["expected"].items():
        row, entry = e["rows"][rid], toolmap.lookup(req)
        tools = ", ".join(entry["tools"]) or "manual review"
        out += [f"### {rid} ({req['min_level']}): {e['verdicts'][rid]}", "",
                f"- Requirement: {md(req['requirement'])}", f"- Mechanism: {entry['mechanism']} ({md(tools)})"]
        if row.get("remediation"):
            out.append(f"- Remediation: {md(row['remediation'])}")
        if row.get("notes"):
            out.append(f"- Notes: {md(row['notes'])}")
        out.append("")
        for rec in row.get("evidence") or []:
            out += _evidence_block(rec)
    return "\n".join(out).rstrip()


def _findings_summary(e):
    out = ["| ID | Level | Verdict | Requirement |", "|---|---|---|---|"]
    out += [f"| {rid} | {r['min_level']} | {e['verdicts'][rid]} | {md(r['requirement'])} |"
            for rid, r in e["expected"].items()]
    return "\n".join(out)


def render_markdown(e, cl, ds, toolmap, full=False):
    if e["problems"]:
        raise AsvsError(f"refusing to render: {len(e['problems'])} integrity problem(s); "
                        "run `asvs report` to list them")
    conformance, coverage = metrics(e)
    ids = lambda v: ", ".join(r for r, x in e["verdicts"].items() if x == v) or "none"
    notice = ("> **CONFIDENTIAL.** This report contains evidence and the location of unfixed gaps."
              if full else
              "> Summary report. Evidence, locations and remediations are left out; "
              "render with `--full` to include them.")
    if e["result"] != CONFORMANT:
        notice += f"\n>\n> **{e['result']}**: this is not a statement of conformance."
    values = {
        "version": ds.version, "target": md(cl["target"]), "result": result_line(e), "notice": notice,
        "provenance": "\n".join(f"| {k} | {md(v)} |" for k, v in provenance(cl)),
        "conformance": conformance, "coverage": coverage,
        "counts": " / ".join(str(e["counts"][v]) for v in VERDICTS),
        "warnings": "\n".join(f"- {md(w)}" for w in warnings(e, cl)) or "- none",
        "findings": _findings_full(e, toolmap) if full else _findings_summary(e),
        "failed": ids("FAIL"), "unverified": ids("NEEDS-EVIDENCE"),
    }
    template = DATA.joinpath("attestation.md").read_text(encoding="utf-8")
    return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m[1]], template)     # single pass
