"""The `zta` command line."""
from __future__ import annotations

import argparse
import sys
from collections import OrderedDict
from pathlib import Path

from . import __version__, assess, hostos, issues, probes, render, store, verify
from . import catalog as cat
from .errors import ZtaError
from .gitstate import git_state
from .textsafe import one_line

LIST_LIMIT = 40


def _print_list(items):
    for i, text in items[:LIST_LIMIT]:
        print(f"   - {i}: {text}")
    if len(items) > LIST_LIMIT:
        print(f"   showing first {LIST_LIMIT} of {len(items)}; `zta render` lists them all")


# --- scope ---------------------------------------------------------------

def cmd_domains(_args):
    per = OrderedDict((d, 0) for d in cat.controls()["domains"])
    for c in cat.controls()["controls"]:
        per[c["domain"]] += 1
    for code, n in per.items():
        print(f"{code:<5} {cat.controls()['domains'][code]:<46} {n:>3} controls")


def cmd_tiers(_args):
    print("Tiers are cumulative.\n\n"
          "  foundation  The entry level: short-lived tokens, cryptographic identity,\n"
          "              identity-based isolation and automated first-pass triage.\n"
          "  enterprise  foundation plus depth for real-world scale. The default.\n"
          "  advanced    enterprise plus hardware-rooted and just-in-time controls.\n\n"
          "For each control ask whether it makes an attack impossible or only tedious.\n"
          "Rate limits, extra hops and SMS codes only slow down an automated attacker.")


def _scope(args):
    yes, no = cat.parse_profile(args.profile)
    return cat.in_scope(args.tier, yes, no, cat.parse_domains(args.domain))


def cmd_stats(args):
    rows = _scope(args)
    per = OrderedDict()
    for c, state in rows:
        n = per.setdefault(c["domain"], [0, 0])
        n[0] += 1
        n[1] += state != "na"
    print(f"{'DOM':<5} {'DOMAIN':<46} {'TOTAL':>5} {'IN SCOPE':>8}")
    for code, (total, live) in per.items():
        print(f"{code:<5} {cat.controls()['domains'][code]:<46} {total:>5} {live:>8}")
    print(f"{'':<5} {'TOTAL':<46} {len(rows):>5} {sum(v[1] for v in per.values()):>8}")
    unknown = sum(s == "unknown" for _, s in rows)
    if unknown:
        print(f"\n{unknown} control(s) stay in scope because a profile flag is unknown.")


def cmd_list(args):
    tag = {"na": "  [N/A: flag negated]", "unknown": "  [applicability unconfirmed]", "applies": ""}
    for c, state in _scope(args):
        print(f"{c['id']:<11} {c['min_tier']:<10} {c['capability']}{tag[state]}")


def cmd_threats(args):
    for t in cat.threats():
        print(f"{t['id']:<20} {t['name']}")
        if args.map:
            ids = [c["id"] + ("" if not args.tier or cat.TIERS[c["min_tier"]] <= cat.TIERS[args.tier]
                              else f" (above {args.tier})")
                   for c in cat.controls()["controls"] if t["id"] in c["threats"]]
            print(f"    controls: {', '.join(ids) or 'none'}")


def cmd_scaffold(args):
    cl = assess.new_checklist(args.tier, args.profile, cat.parse_domains(args.domain), args.target, store.SCHEMA)
    if not args.out:
        print(store.dump(cl), end="")
        return
    store.write(args.out, store.dump(cl), force=args.force)
    print(f"wrote {len(cl['requirements'])} controls -> {one_line(args.out)}")


# --- evidence ------------------------------------------------------------

def _print_notes(notes):
    for n in notes:
        print(f"note: {n}")


def cmd_probe(args):
    def scan(rows=None):
        dis = cat.disqualifier_probes()
        keys = None
        if rows is not None:
            keys = {p for r in rows for p in r["suggested_probes"]}
            keys |= {p for r in rows for d in r["disqualified_by"] for p in dis[d]}
        results, notes = probes.run_probes(args.target, keys)
        print(f"{'PROBE':<22}{'POLARITY':<13}{'SIGNAL':<11}{'FILES':>5}  FIRST HIT")
        for k, r in results.items():
            print(f"{k:<22}{r['polarity']:<13}{r['signal']:<11}{r['files']:>5}  "
                  f"{render.hit_text(r['hits'][0]) if r['hits'] else '-'}")
        print("\nHits are leads, not verdicts. Read the cited line. A [doc] hit alone never supports a PASS.")
        _print_notes(notes)
        return results, dis

    if not args.checklist:
        if args.out:
            raise ZtaError("--out needs --checklist")
        scan()
        return
    with store.locked(args.checklist):
        cl = store.load(args.checklist)
        fresh = assess.evaluate(cl)["rows"]             # probe lists come from the catalogue
        results, dis = scan(fresh)
        probes.attach(fresh, results, dis)
        signals = {r["id"]: r["probe_signals"] for r in fresh}
        for r in cl["requirements"]:
            if r["id"] in signals:
                r["probe_signals"] = signals[r["id"]]
        state = git_state(args.target)
        old = cl["provenance"]
        commit = state[0] if state else None
        if old.get("probed_at") and old.get("target_commit") != commit:
            print("note: the target's commit changed since the last probe; recheck verdicts recorded before it")
        old.update(target_path=str(Path(args.target).resolve()), target_commit=commit,
                   target_dirty=state[1] if state else None, probed_at=assess.utc_now(),
                   engine_version=__version__)
        store.write(args.out or args.checklist, store.dump(cl))
    print(f"attached probe signals -> {one_line(args.out or args.checklist)}")


def cmd_profile_suggest(args):
    found, notes = probes.suggest_profile(args.target)
    for flag, value, hits in found:
        print(f"{flag:<20} {value}")
        for h in hits[:3]:
            print(f"    {render.hit_text(h)}")
    likely = [f for f, v, _ in found if v == "true"]
    print(f"\n--profile {','.join(likely)}" if likely else "\nNo flag is suggested.")
    print("\nConfirm each suggestion at the cited line. Unknown does not mean false: assert that a flag\n"
          "is false only when you have positive evidence.")
    _print_notes(notes)


def cmd_set(args):
    single = {f: getattr(args, f) for f in ("id", "verdict", "evidence", "remediation", "notes")
              if getattr(args, f) is not None}
    if args.batch:
        if single:
            raise ZtaError("use either --batch or --id with its fields, not both")
        updates = store.read_json(args.batch, "batch file")
        if not isinstance(updates, list) or not updates:
            raise ZtaError("the batch file must hold a non-empty list of updates")
    elif "id" not in single or "verdict" not in single:
        raise ZtaError("give --id and --verdict, or --batch")
    else:
        updates = [single]
    with store.locked(args.checklist):
        cl = store.load(args.checklist)
        warnings = assess.apply_updates(cl, updates)
        store.write(args.checklist, store.dump(cl))
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    print(f"updated {len(updates)} control(s)")


# --- results -------------------------------------------------------------

def cmd_status(args):
    e = assess.evaluate(store.load(args.checklist))
    wanted = cat.parse_domains(args.domain)
    show = lambda r: wanted is None or r["domain"] in wanted
    rows = [r for r in e["rows"] if show(r)]
    known = {r["id"] for r in rows}
    problems = [(i, p) for i, p in e["problems"] if i in known or wanted is None]
    if not args.open:
        for d in dict.fromkeys(r["domain"] for r in rows):
            mine = [r for r in rows if r["domain"] == d]
            print(f"{d:<5} {sum(r['verdict'] != 'NEEDS-EVIDENCE' for r in mine)}/{len(mine)} recorded")
        print()
    groups = OrderedDict()
    for r in rows:
        if r["verdict"] == "NEEDS-EVIDENCE":
            groups.setdefault((r["domain"], r["mechanism"]), []).append(r)
    for (domain, mechanism), items in groups.items():
        print(f"{domain} / {mechanism}")
        for r in items:
            leads = [s for s in r["probe_signals"] if s["hits"]]
            lead = f"  <- {render.hit_text(leads[0]['hits'][0])}" if leads else ""
            print(f"   {r['id']:<11} {r['capability']}{lead}")
    if problems:
        print(f"{len(problems)} integrity problem(s):")
        _print_list(problems)
    print(f"{sum(map(len, groups.values()))} control(s) need evidence")


def cmd_report(args):
    cl = store.load(args.checklist)
    e = assess.evaluate(cl)
    if args.format == "md":
        print(render.document(cl, e), end="")
        return
    c = e["counts"]
    print(f"Zero Trust for AI Agents: {one_line(cl['target'])}")
    print(f"Tier: {cl['target_tier']}   Profile: {one_line(cl['profile']) or '(no flags set)'}   "
          f"Domains: {render.scope_text(e)}")
    for label, value in render.provenance(cl):
        print(f"{label}: {value}")
    print()
    for v in cat.VERDICTS:
        print(f"{v:<16}{c[v]:>4}")
    print(f"{'TOTAL':<16}{e['total']:>4}\n")
    print(f"Coverage    (PASS + FAIL / applicable): {render.ratio(c['PASS'] + c['FAIL'], e['applicable'])}")
    print(f"Conformance (PASS / applicable):        {render.ratio(c['PASS'], e['applicable'])}\n")
    print("Threat coverage:")
    for t in e["threats"]:
        print(f"   {t['threat']['name']:<44} {t['state']}"
              + (f" ({len(t['passed'])} passed, {len(t['open'])} open)" if t["passed"] or t["open"] else ""))
    if e["advisories"]:
        print(f"\n{len(e['advisories'])} item(s) to confirm by inspection:")
        _print_list(e["advisories"])
    if e["problems"]:
        print(f"\n{len(e['problems'])} integrity problem(s):")
        _print_list(e["problems"])
    exposed = [t["threat"]["name"] for t in e["threats"] if t["state"] == "exposed"]
    print(f"\nEXPOSED THREATS: {', '.join(exposed) or 'none'}")
    partial = "" if e["domains"] is None else ", PARTIAL SCOPE"
    print(f"RESULT: {e['result']} @ {cl['target_tier']}{partial}")


def cmd_render(args):
    cl = store.load(args.checklist)
    e = assess.evaluate(cl)
    store.write(args.out, render.document(cl, e), force=args.force)
    print(f"wrote {one_line(args.out)}: {e['result']}")


def cmd_issues(args):
    cl = store.load(args.checklist)
    text = issues.render(cl, assess.evaluate(cl), args.collective, args.fails_only,
                         issues.check_repo(args.repo), args.out_dir, args.force)
    if args.out:
        store.write(args.out, text, force=args.force)
        print(f"wrote {one_line(args.out)}")
    else:
        print(text, end="")


def cmd_verify_dataset(_args):
    bad = verify.failures()
    n = len(cat.controls()["controls"]) + len(cat.threats()) + len(cat.anti_patterns())
    if bad:
        raise ZtaError(f"the catalogue does not match the paper ({len(bad)} failure(s)): " + "; ".join(bad[:10]))
    print(f"OK: {n} controls, threats and anti-patterns match the bundled paper")


# --- parser --------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ZtaError(f"{one_line(message)} (see `{self.prog} --help`)")


def _parser():
    p = _Parser(prog="zta", description="Check an agentic system against 'Zero Trust for AI Agents'")
    p.add_argument("--version", action="version", version=f"zta {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, func, about):
        sp = sub.add_parser(name, help=about, description=about)
        sp.set_defaults(func=func)
        return sp

    def scope(sp):
        sp.add_argument("--tier", choices=cat.TIERS, default="enterprise")
        sp.add_argument("--profile", help=f"flags, or 'all'; prefix with ! for false: {', '.join(cat.PROFILE_FLAGS)}")
        sp.add_argument("--domain", help="domain codes, for example IDN,TOOL")

    def checklist(sp):
        sp.add_argument("--checklist", required=True)

    add("domains", cmd_domains, "list control domains")
    add("tiers", cmd_tiers, "explain the tiers")
    scope(add("stats", cmd_stats, "count controls per domain"))
    scope(add("list", cmd_list, "list controls in scope"))
    sp = add("threats", cmd_threats, "list threats")
    sp.add_argument("--map", action="store_true", help="show the controls that mitigate each")
    sp.add_argument("--tier", choices=cat.TIERS)
    sp = add("profile-suggest", cmd_profile_suggest, "suggest profile flags from what the target contains")
    sp.add_argument("--target", required=True)
    sp = add("scaffold", cmd_scaffold, "create a checklist")
    scope(sp)
    sp.add_argument("--target", required=True, help="name of the system under test")
    sp.add_argument("--out")
    sp.add_argument("--force", action="store_true", help="replace an existing file")
    sp = add("probe", cmd_probe, "scan the target and attach the hits to a checklist")
    sp.add_argument("--target", required=True, help="path to the target")
    sp.add_argument("--checklist")
    sp.add_argument("--out", help="write here instead of updating the checklist")
    sp = add("set", cmd_set, "record verdicts")
    checklist(sp)
    for f in ("id", "evidence", "remediation", "notes"):
        sp.add_argument(f"--{f}")
    sp.add_argument("--verdict", choices=cat.VERDICTS)
    sp.add_argument("--batch", help="JSON list of {id, verdict, evidence, remediation, notes}")
    sp = add("status", cmd_status, "show what still needs evidence")
    checklist(sp)
    sp.add_argument("--open", action="store_true", help="only open controls, without the summary")
    sp.add_argument("--domain")
    sp = add("report", cmd_report, "decide and print the result")
    checklist(sp)
    sp.add_argument("--format", choices=("text", "md"), default="text")
    sp = add("render", cmd_render, "write the assessment document")
    checklist(sp)
    sp.add_argument("--out", required=True)
    sp.add_argument("--force", action="store_true", help="replace an existing file, including your edits to it")
    sp = add("issues", cmd_issues, "print GitHub issue text for open controls")
    checklist(sp)
    sp.add_argument("--collective", action="store_true", help="one issue with a task list")
    sp.add_argument("--fails-only", action="store_true")
    sp.add_argument("--repo", help="owner/name for the gh commands")
    sp.add_argument("--out", help="write the text to a file instead of printing it")
    sp.add_argument("--out-dir", help="write each issue body here, and print the gh commands that use them")
    sp.add_argument("--force", action="store_true", help="replace an existing file")
    add("verify-dataset", cmd_verify_dataset, "prove the catalogue matches the bundled paper")
    return p


def main(argv=None):
    hostos.utf8_output(sys.stdout, sys.stderr)
    try:
        args = _parser().parse_args(argv)
        args.func(args)
    except ZtaError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        sys.stderr.close()
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception as e:      # never let a bug look like a result
        print(f"error: internal error ({type(e).__name__})", file=sys.stderr)
        return 2
    return 0
