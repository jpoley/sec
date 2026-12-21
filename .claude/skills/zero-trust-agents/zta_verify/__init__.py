#!/usr/bin/env python3
"""zta_verify — deterministic 'Zero Trust for AI Agents' control engine.

The *provable* backbone of the zero-trust-agents skill. It derives the applicable
control set for a target tier + system profile from an authoritative catalogue
(bundled data/controls.json), which is itself provenance-checked against a
verbatim copy of the source paper (data/zero-trust-for-ai-agents.md) via
`zta verify-dataset`. Scope is therefore reproducible and auditable, not recalled.

Ships as a named command — `zta` — so nobody invokes raw Python
(`uvx --from <skill> zta <cmd>` zero-install, or `uv tool install` for PATH).
Data is resolved via importlib.resources, so every command works from any
working directory (e.g. inside a target repo). Run `zta -h` for the commands.

Tier model (cumulative): foundation (raised-floor entry reqs) < enterprise
(target for most orgs) < advanced (high-assurance / regulated baseline).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, OrderedDict
from importlib.resources import files

from zta_verify import probes as _probes
from zta_verify import render as _render
from zta_verify import commands as _commands

__version__ = "1.0.0"

DATA = files(__name__).joinpath("data")
CONTROLS = DATA.joinpath("controls.json")
THREATS = DATA.joinpath("threats.json")
ANTIPATTERNS = DATA.joinpath("anti-patterns.json")
PAPER = DATA.joinpath("zero-trust-for-ai-agents.md")

VERDICTS = ("PASS", "FAIL", "N/A", "NEEDS-EVIDENCE")
TIERS = {"foundation": 1, "enterprise": 2, "advanced": 3}
PROFILE_FLAGS = ("uses_tools", "multi_agent", "persistent_memory", "untrusted_input",
                 "internet_reachable", "regulated_data", "defensive_agent")


# ----------------------------------------------------------------------------- loaders
def _load(resource):
    if not resource.is_file():
        sys.exit(f"error: data file not found at {resource}")
    return json.loads(resource.read_text(encoding="utf-8"))


def load_controls():
    return _load(CONTROLS)


def load_threats():
    return _load(THREATS)


def load_antipatterns():
    return _load(ANTIPATTERNS)


def _norm(text):
    """Collapse all whitespace to single spaces so verbatim substring checks are
    robust to line-wrapping / indentation differences."""
    return re.sub(r"\s+", " ", text).strip()


# ----------------------------------------------------------------------------- scope
def parse_tier(arg):
    return TIERS[arg]


def parse_profile(arg):
    """Tri-state profile. `--profile uses_tools,!untrusted_input` asserts
    uses_tools TRUE and untrusted_input FALSE; every other flag is UNKNOWN. A flag
    is only ever auto-N/A when EXPLICITLY negated (`!flag`) — an omitted flag stays
    in scope (the honest conservative default). 'all' asserts every flag true.
    Returns (true_set, false_set, provided_bool)."""
    if arg is None:
        return set(), set(), False
    if arg.strip().lower() == "all":
        return set(PROFILE_FLAGS), set(), True
    true_set, false_set = set(), set()
    for tok in (t.strip() for t in arg.split(",") if t.strip()):
        if tok.startswith("!"):
            false_set.add(tok[1:])
        else:
            true_set.add(tok)
    bad = (true_set | false_set) - set(PROFILE_FLAGS)
    if bad:
        sys.exit(f"error: unknown profile flag(s): {', '.join(sorted(bad))}\n"
                 f"valid flags: {', '.join(PROFILE_FLAGS)} (prefix with ! to assert FALSE)")
    overlap = true_set & false_set
    if overlap:
        sys.exit(f"error: flag(s) asserted both true and false: {', '.join(sorted(overlap))}")
    return true_set, false_set, True


def applicability(control, true_set, false_set):
    """Tri-state: 'applies' | 'na' | 'unknown'. Only returns 'na' when EVERY
    gating flag has been explicitly negated — never on a merely-omitted flag."""
    aw = control.get("applies_when", ["always"])
    if "always" in aw:
        return "applies"
    if set(aw) & true_set:
        return "applies"
    if aw and set(aw) <= false_set:
        return "na"
    return "unknown"  # some gating flag neither asserted nor negated -> keep in scope


def iter_controls(data, tier_level, chapters=None):
    domset = set(chapters) if chapters else None
    for c in data["controls"]:
        if TIERS[c["min_tier"]] > tier_level:
            continue
        if domset and c["domain"] not in domset:
            continue
        yield c


def parse_domains(arg):
    if not arg:
        return None
    codes = [c.strip().upper() for c in arg.split(",") if c.strip()]
    valid = set(load_controls()["domains"])
    bad = [c for c in codes if c not in valid]
    if bad:
        sys.exit(f"error: unknown domain code(s): {', '.join(bad)}\n"
                 f"valid codes: {', '.join(sorted(valid))}")
    return codes


# ----------------------------------------------------------------------------- commands
def cmd_domains(args):
    data = load_controls()
    print("Zero Trust for AI Agents — control domains\n")
    total = Counter()
    for c in data["controls"]:
        total[c["domain"]] += 1
    for code, name in data["domains"].items():
        kind = "Part III (tiered)" if code in ("IDN", "ACC", "OBS", "MON", "IOC", "INT", "GOV") else "Part IV/V (practice)"
        print(f"  {code:<5} {name:<48} {total.get(code,0):>2} controls  [{kind}]")


def cmd_tiers(args):
    print(
        "Zero Trust for AI Agents — tier model (cumulative)\n"
        "\n"
        "  foundation  Minimum viable, RAISED FLOOR for AI-accelerated offense.\n"
        "              Short-lived tokens, cryptographically-rooted identity,\n"
        "              identity-based isolation, and automated first-pass triage\n"
        "              are ENTRY requirements — friction-only controls no longer qualify.\n"
        "  enterprise  foundation + depth for real-world scale (target for most orgs).\n"
        "  advanced    enterprise + hardware-rooted / JIT / confidential-computing\n"
        "              baseline for high-risk or regulated deployments.\n"
        "\n"
        "The design test — impossible, not tedious:\n"
        "  For every control ask: does this make the attack IMPOSSIBLE, or just\n"
        "  TEDIOUS? Friction (rate limits, extra hops, non-standard ports, SMS MFA)\n"
        "  degrades against an adversary with unlimited patience and near-zero\n"
        "  per-attempt cost. Prefer a control that REMOVES a capability over one\n"
        "  that throttles it. See `zta` anti-patterns (data/anti-patterns.json).\n")


def _scope_rows(data, tier_level, true_set, false_set, domains=None):
    rows = []
    for c in iter_controls(data, tier_level, domains):
        rows.append((c, applicability(c, true_set, false_set)))
    return rows


def _profile_label(true_set, false_set, provided):
    if not provided:
        return "(unset — all conditional controls kept in scope)"
    parts = sorted(true_set) + [f"!{f}" for f in sorted(false_set)]
    return ", ".join(parts) if parts else "(none asserted)"


def cmd_stats(args):
    data = load_controls()
    lvl = parse_tier(args.tier)
    true_set, false_set, provided = parse_profile(args.profile)
    rows = _scope_rows(data, lvl, true_set, false_set, parse_domains(args.domain))
    per = OrderedDict()
    na = unknown = 0
    for c, state in rows:
        per.setdefault(c["domain"], [data["domains"][c["domain"]], 0, 0])
        per[c["domain"]][1] += 1
        if state != "na":
            per[c["domain"]][2] += 1   # in scope = applies + unknown
        if state == "na":
            na += 1
        elif state == "unknown":
            unknown += 1
    total = sum(v[1] for v in per.values())
    appl = sum(v[2] for v in per.values())
    print(f"Zero Trust for AI Agents — target tier {args.tier} (cumulative)")
    print(f"Profile: {_profile_label(true_set, false_set, provided)}\n")
    print(f"{'DOM':<5} {'DOMAIN':<48} {'TOTAL':>6} {'INSCOPE':>7}")
    print("-" * 70)
    for code, (name, n, a) in per.items():
        print(f"{code:<5} {name[:48]:<48} {n:>6} {a:>7}")
    print("-" * 70)
    print(f"{'':<5} {'TOTAL':<48} {total:>6} {appl:>7}")
    if na:
        print(f"\n{na} control(s) N/A (a gating flag was explicitly negated with !).")
    if unknown:
        print(f"{unknown} control(s) kept in scope pending applicability confirmation "
              f"(gating flag neither asserted nor negated).")
    print(f"\nRun `zta scaffold --tier {args.tier}"
          + (f" --profile {args.profile}" if provided else "") + " --out assessment.json` to begin.")


def cmd_list(args):
    data = load_controls()
    lvl = parse_tier(args.tier)
    true_set, false_set, _ = parse_profile(args.profile)
    tags = {"na": "  [N/A — flag negated]", "unknown": "  [applicability unconfirmed]", "applies": ""}
    for c, state in _scope_rows(data, lvl, true_set, false_set, parse_domains(args.domain)):
        print(f"[{c['id']:<10} {c['min_tier']:<10}] {c['capability']}{tags[state]}")


def _row(c, state):
    na = state == "na"
    verdict = "N/A" if na else "NEEDS-EVIDENCE"
    aw = c.get("applies_when", ["always"])
    if na:
        evidence = f"N/A: assessor asserted the target is not [{', '.join(aw)}] (profile opt-out)."
        notes = "auto N/A (gating flag explicitly negated)"
    elif state == "unknown":
        evidence = ""
        notes = (f"applicability unconfirmed — confirm the target is [{', '.join(aw)}]; "
                 f"assert the flag or negate it with ! to mark N/A")
    else:
        evidence = ""
        notes = ""
    return OrderedDict([
        ("id", c["id"]),
        ("domain", c["domain"]),
        ("domain_name", None),  # filled below
        ("section", c.get("section", "")),
        ("type", c.get("type", "")),
        ("min_tier", c["min_tier"]),
        ("capability", c["capability"]),
        ("requirement", c["implementation"]),
        ("applies_when", aw),
        ("applicability", state),
        ("mechanism", c.get("mechanism", "inspection")),
        ("suggested_probe", c.get("probe")),
        ("disqualified_by", c.get("disqualified_by", [])),
        ("threats", c.get("threats", [])),
        ("paper_anchor", c.get("paper_anchor", "")),
        ("verdict", verdict),
        ("evidence", evidence),     # REQUIRED for PASS/FAIL/N/A
        ("remediation", ""),        # REQUIRED for FAIL
        ("probe_signals", []),      # filled by `zta probe --checklist`
        ("notes", notes),
    ])


def cmd_scaffold(args):
    data = load_controls()
    lvl = parse_tier(args.tier)
    true_set, false_set, provided = parse_profile(args.profile)
    rows = []
    for c, state in _scope_rows(data, lvl, true_set, false_set, parse_domains(args.domain)):
        r = _row(c, state)
        r["domain_name"] = data["domains"][c["domain"]]
        rows.append(r)
    out = OrderedDict([
        ("framework", "Zero Trust for AI Agents"),
        ("source", data["source"]),
        ("target_tier", args.tier),
        ("profile", _profile_label(true_set, false_set, provided)),
        ("domains", parse_domains(args.domain) or "ALL"),
        ("target", args.target or "<describe the agentic system / repo under test>"),
        ("total_controls", len(rows)),
        ("verdict_vocabulary", list(VERDICTS)),
        ("requirements", rows),
    ])
    text = json.dumps(out, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"wrote {len(rows)} controls -> {args.out}")
        if not provided:
            print("note: --profile unset; all conditional controls kept in scope. Assert flags "
                  "(e.g. --profile uses_tools,multi_agent) and negate with ! (e.g. !untrusted_input) "
                  "to mark controls N/A honestly.")
    else:
        print(text)


def cmd_probe(args):
    keys = None
    checklist = None
    ap_probe = {}
    if args.checklist:
        with open(args.checklist, encoding="utf-8") as fh:
            checklist = json.load(fh)
        # Resolve each disqualifier to its detecting probe so a control's auto-FAIL
        # anti-patterns are actually gathered (they use probes OTHER than the
        # control's own suggested_probe — e.g. AP-STATIC-KEY -> secrets_in_code).
        ap_probe = {a["id"]: a.get("probe") for a in load_antipatterns()["anti_patterns"]}
        keyset = {r["suggested_probe"] for r in checklist["requirements"] if r.get("suggested_probe")}
        for r in checklist["requirements"]:
            for d in r.get("disqualified_by", []):
                if ap_probe.get(d):
                    keyset.add(ap_probe[d])
        keys = sorted(keyset) + ["vcs_present", "config_in_vcs"]
    results = _probes.run_probes(args.target, keys)
    if "_error" in results:
        sys.exit(f"error: {results['_error']}")
    # Print a compact table.
    print(f"Deterministic probes against: {args.target}\n")
    print(f"{'PROBE':<22}{'POLARITY':<12}{'SIGNAL':<12}HITS")
    print("-" * 70)
    for k in sorted(results):
        r = results[k]
        first = r["hits"][0] if r["hits"] else (r["note"] or "-")
        print(f"{k:<22}{r['polarity']:<12}{r['signal']:<12}{first}")
    print("\nA probe reports FACTS, never a verdict. 'capability found' is candidate")
    print("PASS evidence; 'antipattern found' is candidate FAIL evidence. You decide.")
    if checklist is not None:
        for r in checklist["requirements"]:
            sigs = []
            pk = r.get("suggested_probe")
            if pk and pk in results:
                res = results[pk]
                sigs.append({"probe": pk, "signal": res["signal"],
                             "polarity": res["polarity"], "hits": res["hits"]})
            # Attach any disqualifier probe that fired, so `report` can catch a
            # dishonest PASS on a control whose auto-FAIL anti-pattern is present.
            for d in r.get("disqualified_by", []):
                dp = ap_probe.get(d)
                if dp and dp in results and results[dp]["signal"] == "found" and dp != pk:
                    res = results[dp]
                    sigs.append({"probe": dp, "signal": "found", "polarity": res["polarity"],
                                 "hits": res["hits"], "disqualifier": d})
            r["probe_signals"] = sigs
        out = args.out or args.checklist
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(checklist, indent=2, ensure_ascii=False) + "\n")
        print(f"\nattached probe signals -> {out}")


def cmd_report(args):
    with open(args.checklist, encoding="utf-8") as fh:
        cl = json.load(fh)
    reqs = cl["requirements"]
    counts = Counter(r.get("verdict", "NEEDS-EVIDENCE") for r in reqs)
    total = len(reqs)
    ap_probe_map = {a["id"]: a.get("probe") for a in load_antipatterns()["anti_patterns"]}
    problems = []
    unenforceable = []
    for r in reqs:
        v = r.get("verdict")
        if v in ("PASS", "FAIL", "N/A") and not str(r.get("evidence", "")).strip():
            problems.append(f"{r['id']}: verdict {v} with no evidence/justification")
        if v == "FAIL" and not str(r.get("remediation", "")).strip():
            problems.append(f"{r['id']}: FAIL with no remediation")
        if v not in VERDICTS:
            problems.append(f"{r['id']}: invalid verdict '{v}'")
        # Honesty: a control with a null-probe disqualifier (AP-SHARED-CRED,
        # AP-FRICTION) can NEVER be auto-caught. If it is PASS, force a manual
        # confirmation so the "harsh" guarantee is not silently hollow.
        if v == "PASS":
            for d in r.get("disqualified_by", []):
                if not ap_probe_map.get(d):
                    unenforceable.append(f"{r['id']}: PASS relies on manual confirmation that "
                                         f"disqualifier '{d}' is absent (no probe can detect it).")
        # Harsh check: a PASS on a control whose disqualifier probe fired is
        # suspect. Cite the file:line so a human can confirm it is a real
        # credential (not a placeholder); if real, the paper requires FAIL.
        if v == "PASS" and r.get("disqualified_by"):
            for sig in r.get("probe_signals", []):
                if sig.get("polarity") == "antipattern" and sig.get("signal") == "found":
                    hit = (sig.get("hits") or ["?"])[0]
                    problems.append(
                        f"{r['id']}: PASS but disqualifier probe '{sig['probe']}' "
                        f"({sig.get('disqualifier','?')}) found a hit at {hit} — confirm it is a "
                        f"real credential, not a placeholder; if real this MUST be FAIL per the paper.")
    # Applicable = everything except N/A. Conformance is measured over what
    # actually applies, and counts only PASS — marking controls N/A can never
    # raise the conformance score (that was the all-N/A "CONFORMANT" trap).
    applicable = total - counts["N/A"]
    verified = counts["PASS"] + counts["FAIL"]
    result = _verdict(counts, applicable, problems)
    if args.format == "md":
        _render.report_md(cl, counts, total, applicable, problems, unenforceable, result)
        return
    print(f"# Zero Trust for AI Agents — Assessment Summary — {cl.get('target','?')}")
    print(f"Target tier: {cl.get('target_tier')}  Profile: {cl.get('profile')}")
    print(f"Domains: {cl.get('domains')}\n")
    print(f"{'VERDICT':<16}{'COUNT':>6}{'PERCENT':>9}")
    for v in VERDICTS:
        pct = (counts[v] / total * 100) if total else 0
        print(f"{v:<16}{counts[v]:>6}{pct:>8.1f}%")
    print("-" * 31)
    print(f"{'TOTAL':<16}{total:>6}")
    cov = (verified / applicable * 100) if applicable else 0
    conf = (counts["PASS"] / applicable * 100) if applicable else 0
    print(f"\nApplicable controls (total − N/A):        {applicable}/{total}")
    print(f"Coverage (PASS+FAIL of applicable):       {verified}/{applicable} = {cov:.1f}%")
    print(f"Conformance (PASS of applicable):         {counts['PASS']}/{applicable} = {conf:.1f}%")
    if counts["NEEDS-EVIDENCE"]:
        print(f"\n!! {counts['NEEDS-EVIDENCE']} control(s) NOT yet verified — "
              f"assessment is INCOMPLETE until these are resolved or marked N/A.")
    if unenforceable:
        print(f"\n!! {len(unenforceable)} PASS(es) rest on a disqualifier NO probe can detect — "
              f"confirm each by manual inspection (the paper still requires it):")
        for u in unenforceable[:40]:
            print(f"   - {u}")
    if problems:
        print(f"\n!! {len(problems)} integrity problem(s) — an honest assessment must fix these:")
        for p in problems[:60]:
            print(f"   - {p}")
    print(f"\nRESULT: {_verdict(counts, applicable, problems)} @ {cl.get('target_tier')}")


def _verdict(counts, applicable, problems):
    if counts["NEEDS-EVIDENCE"] or problems:
        return "INCOMPLETE"
    if counts["FAIL"]:
        return "NON-CONFORMANT"
    if applicable == 0:
        return "NO APPLICABLE CONTROLS (nothing in scope)"
    if counts["PASS"] == 0:
        return "INCONCLUSIVE (no control verified as PASS)"
    return "CONFORMANT"


# ----------------------------------------------------------------------------- CLI
def main(argv=None):
    p = argparse.ArgumentParser(prog="zta",
                                description="Zero Trust for AI Agents — deterministic control engine")
    p.add_argument("--version", action="version", version=f"zta {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("domains", help="list control domains").set_defaults(func=cmd_domains)
    sub.add_parser("tiers", help="explain the tier model + impossible-vs-tedious test").set_defaults(func=cmd_tiers)

    sp = sub.add_parser("stats", help="control counts per domain")
    sp.add_argument("--tier", choices=TIERS, default="enterprise")
    sp.add_argument("--profile", help=f"comma-separated: {', '.join(PROFILE_FLAGS)} (or 'all')")
    sp.add_argument("--domain", help="comma-separated domain codes, e.g. IDN,TOOL")
    sp.set_defaults(func=cmd_stats)

    sp = sub.add_parser("list", help="list applicable controls")
    sp.add_argument("--tier", choices=TIERS, default="enterprise")
    sp.add_argument("--profile", help="comma-separated profile flags (or 'all')")
    sp.add_argument("--domain", help="comma-separated domain codes")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("scaffold", help="emit an assessment checklist (JSON)")
    sp.add_argument("--tier", choices=TIERS, default="enterprise")
    sp.add_argument("--profile", help="comma-separated profile flags (or 'all')")
    sp.add_argument("--domain", help="comma-separated domain codes")
    sp.add_argument("--target", help="name/description of the system under test")
    sp.add_argument("--out", help="output file (default: stdout)")
    sp.set_defaults(func=cmd_scaffold)

    sp = sub.add_parser("probe", help="run deterministic repo probes against a target")
    sp.add_argument("--target", required=True, help="path to the target repo")
    sp.add_argument("--checklist", help="attach probe signals to this scaffold JSON")
    sp.add_argument("--out", help="write attached checklist here (default: in place)")
    sp.set_defaults(func=cmd_probe)

    sp = sub.add_parser("report", help="roll a filled checklist into an assessment")
    sp.add_argument("--checklist", required=True, help="filled scaffold JSON")
    sp.add_argument("--format", choices=("text", "md"), default="text",
                    help="md emits Mermaid diagrams-as-code")
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("threats", help="list Part II threats")
    sp.add_argument("--map", action="store_true", help="map each threat to mitigating controls")
    sp.add_argument("--tier", choices=TIERS, help="mark mitigating controls that are out of scope at this tier")
    sp.set_defaults(func=_commands.cmd_threats)

    sp = sub.add_parser("issues", help="emit GitHub issue bodies for open controls")
    sp.add_argument("--checklist", required=True, help="filled scaffold JSON")
    sp.add_argument("--collective", action="store_true", help="one umbrella issue with a task list")
    sp.add_argument("--fails-only", action="store_true", help="only FAIL (exclude NEEDS-EVIDENCE)")
    sp.add_argument("--out", help="output file (default: stdout)")
    sp.set_defaults(func=_commands.cmd_issues)

    sub.add_parser("verify-dataset",
                   help="prove the catalogue is faithful to the bundled source paper"
                   ).set_defaults(func=_commands.cmd_verify_dataset)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
