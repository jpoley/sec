#!/usr/bin/env python3
"""Auxiliary `zta` subcommands (threats, issues, verify-dataset), split out of
__init__.py to keep every module under the 500-line limit. These call back into
the engine via in-function imports (no circular import at module load)."""
from __future__ import annotations

import json
import re
import sys


def cmd_threats(args):
    from zta_verify import load_threats, load_controls, TIERS
    tdata = load_threats()
    cdata = load_controls()
    tier_cap = TIERS.get(args.tier) if getattr(args, "tier", None) else None
    ctier = {c["id"]: c["min_tier"] for c in cdata["controls"]}
    mit = {}
    for c in cdata["controls"]:
        for t in c.get("threats", []):
            mit.setdefault(t, []).append(c["id"])
    for t in tdata["threats"]:
        print(f"{t['id']:<20} {t['name']}  [{t['category']}]")
        if args.map:
            ids = mit.get(t["id"], [])
            if tier_cap is not None:
                # Mark controls that are above the selected tier: they do NOT
                # provide coverage in a foundation/enterprise assessment.
                ids = [(i if TIERS[ctier[i]] <= tier_cap else f"{i} (out of scope @ {args.tier})")
                       for i in ids]
                in_scope = [i for i in mit.get(t["id"], []) if TIERS[ctier[i]] <= tier_cap]
                if mit.get(t["id"]) and not in_scope:
                    print(f"    mitigated by: {', '.join(ids)}  << NO in-scope control at {args.tier}!")
                    continue
            print(f"    mitigated by: {', '.join(ids) if ids else '(no mapped control — coverage gap!)'}")
    if args.map:
        uncovered = [t["id"] for t in tdata["threats"] if not mit.get(t["id"])]
        if uncovered:
            print(f"\n!! Threats with no mapped control: {', '.join(uncovered)}")


def cmd_issues(args):
    from zta_verify import render as _render
    with open(args.checklist, encoding="utf-8") as fh:
        cl = json.load(fh)
    if args.collective:
        text = _render.collective_issue(cl, include_needs_evidence=not args.fails_only)
    else:
        text = _render.issues_markdown(cl, include_needs_evidence=not args.fails_only)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"wrote issue text -> {args.out}")
    else:
        print(text)


def cmd_verify_dataset(args):
    """Prove the catalogue was fetched from the source, not recalled: every item
    must trace to verbatim text in the bundled paper. Tiered controls: both the
    capability AND implementation columns must appear verbatim. Practice controls:
    at least one substantial (>=40-char) implementation sentence must appear
    (their `capability` is an editorial summary). threat/anti-pattern quotes: verbatim."""
    from zta_verify import PAPER, _norm, load_controls, load_threats, load_antipatterns
    if not PAPER.is_file():
        sys.exit(f"error: bundled paper not found at {PAPER}")
    paper = _norm(PAPER.read_text(encoding="utf-8"))
    cdata = load_controls()
    fails, checked = [], 0

    def present(s):
        return _norm(s) in paper

    for c in cdata["controls"]:
        checked += 1
        if c.get("type") == "tiered":
            if not present(c["capability"]):
                fails.append(f"{c['id']}: tiered capability not verbatim in paper")
            if not present(c["implementation"]):
                fails.append(f"{c['id']}: tiered implementation not verbatim in paper")
        else:
            sents = [s for s in re.split(r"(?<=[.:])\s+", c["implementation"]) if len(s.strip()) >= 40]
            if not any(present(s) for s in sents):
                fails.append(f"{c['id']}: no verbatim sentence (>=40 chars) found in paper")
    tdata = load_threats()
    adata = load_antipatterns()
    for t in tdata["threats"]:
        checked += 1
        if not present(t["quote"]):
            fails.append(f"{t['id']}: threat quote not verbatim in paper")
    for a in adata["anti_patterns"]:
        checked += 1
        if not present(a["quote"]):
            fails.append(f"{a['id']}: anti-pattern quote not verbatim in paper")

    # Anchor resolution: every cited paper_anchor must map to a real heading, so
    # "refer to the official document by section anchor" never yields a dead link.
    raw = PAPER.read_text(encoding="utf-8")
    slugs = set()
    for line in raw.splitlines():
        m = re.match(r"^#{1,6}\s+(.*?)\s*$", line)
        if m:
            s = re.sub(r"[^\w\s-]", "", m.group(1).lower())
            slugs.add(re.sub(r"\s+", "-", s))
    for obj, key in ([(c, "controls") for c in cdata["controls"]]
                     + [(a, "anti_patterns") for a in adata["anti_patterns"]]):
        anc = obj.get("paper_anchor", "")
        if anc and anc.lstrip("#") not in slugs:
            fails.append(f"{obj['id']}: paper_anchor '{anc}' resolves to no heading")

    # Reverse-index consistency: control.disqualified_by <-> anti_pattern.fails.
    cids = {c["id"] for c in cdata["controls"]}
    ap_fails = {a["id"]: set(a.get("fails", [])) for a in adata["anti_patterns"]}
    for c in cdata["controls"]:
        for d in c.get("disqualified_by", []):
            if d not in ap_fails:
                fails.append(f"{c['id']}: disqualified_by '{d}' is not a known anti-pattern")
            elif c["id"] not in ap_fails[d]:
                fails.append(f"{c['id']}: lists '{d}' but {d}.fails omits it (reverse-index mismatch)")
    for a in adata["anti_patterns"]:
        for cid in a.get("fails", []):
            if cid not in cids:
                fails.append(f"{a['id']}: fails '{cid}' is not a known control")

    tiered = sum(1 for c in cdata["controls"] if c.get("type") == "tiered")
    practice = sum(1 for c in cdata["controls"] if c.get("type") == "practice")
    print(f"Provenance check against {PAPER.name}")
    print(f"  controls: {len(cdata['controls'])}  (tiered {tiered}, practice {practice})")
    print(f"  items checked (controls + threats + anti-patterns): {checked}")
    if fails:
        print(f"\n!! {len(fails)} provenance failure(s) — catalogue is NOT faithful to source:")
        for f in fails:
            print(f"   - {f}")
        sys.exit(1)
    print("\nOK — every control, threat, and anti-pattern traces to verbatim text in the source paper.")
