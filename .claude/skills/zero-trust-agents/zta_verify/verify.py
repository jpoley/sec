"""Prove the catalogue matches the bundled paper."""
from __future__ import annotations

import re

from . import catalog as cat
from .probe_defs import PROBES


def slugs(markdown):
    out = set()
    for line in markdown.splitlines():
        m = re.match(r"^#{1,6}\s+(.*?)\s*$", line)
        if m:
            out.add(re.sub(r"\s+", "-", re.sub(r"[^\w\s-]", "", m[1].lower())))
    return out


def failures():
    """Every way the catalogue disagrees with the paper, or with itself."""
    raw = cat.paper()
    paper, anchors = cat.norm(raw), slugs(raw)
    data, threats, antis = cat.controls(), cat.threats(), cat.anti_patterns()
    present = lambda s: cat.norm(s) in paper
    out = []
    for c in data["controls"]:
        if c["type"] == "tiered":
            out += [f"{c['id']}: {f} is not verbatim" for f in ("capability", "implementation") if not present(c[f])]
        else:
            long = [s for s in re.split(r"(?<=[.:])\s+", c["implementation"]) if len(s.strip()) >= 40]
            if not any(map(present, long)):
                out.append(f"{c['id']}: no sentence of 40 or more characters is verbatim")
        probes = c.get("probes", [])
        out += [f"{c['id']}: unknown probe '{p}'" for p in probes if p not in PROBES]
        if bool(probes) == bool(c.get("no_probe")) or c.get("no_probe", "document") not in data["no_probe_reasons"]:
            out.append(f"{c['id']}: needs either probes or a known no_probe reason")
        out += [f"{c['id']}: unknown threat '{t}'" for t in c["threats"] if t not in {x["id"] for x in threats}]
    out += [f"{x['id']}: quote is not verbatim" for x in threats + antis if not present(x["quote"])]
    out += [f"{x['id']}: paper_anchor '{x['paper_anchor']}' matches no heading"
            for x in data["controls"] + threats + antis if x["paper_anchor"].lstrip("#") not in anchors]
    ids = [c["id"] for c in data["controls"]]
    out += [f"{i}: duplicate control id" for i in sorted({i for i in ids if ids.count(i) > 1})]
    forward = {(c["id"], a) for c in data["controls"] for a in c["disqualified_by"]}
    reverse = {(c, a["id"]) for a in antis for c in a["fails"]}
    out += [f"{c}: '{a}' is listed only on the control or only on the anti-pattern"
            for c, a in sorted(forward ^ reverse)]
    out += [f"{a['id']}: unknown probe '{p}'" for a in antis for p in a["probes"] if p not in PROBES]
    return out
