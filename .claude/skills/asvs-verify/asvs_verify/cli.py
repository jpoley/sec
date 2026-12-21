"""The `asvs` command. Exit codes: see EXIT_HELP."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from . import __version__
from . import checklist as cl_mod
from . import evidence as ev
from . import hostos, render
from .dataset import LEVELS, Dataset, ToolMap
from .errors import AsvsError
from .gitstate import SHA, git_state
from .textsafe import one_line

EXIT_HELP = """exit codes of `report`:
  0  CONFORMANT
  1  NON-CONFORMANT (everything decided, at least one FAIL)
  2  INCOMPLETE, integrity problem, bad input or usage error
other commands: 0 on success, 2 on any error"""


def cmd_chapters(args):
    ds = Dataset()
    if args.mechanisms:
        tm = ToolMap(ds)
        print("| Chapter | Name | Mechanism | Section and requirement overrides |\n|---|---|---|---|")
        for code, name in ds.chapters.items():
            groups = {}
            for r in ds.scope("L3", [code]):
                key = r["id"] if r["id"] in tm.overrides else r["section_id"]
                mech = tm.lookup(r)["mechanism"]
                if mech != tm.chapters[code]["mechanism"] and key not in groups.setdefault(mech, []):
                    groups[mech].append(key)
            text = "; ".join(f"{m}: {', '.join(k)}" for m, k in groups.items()) or "none"
            print(f"| {code} | {name} | {tm.chapters[code]['mechanism']} | {text} |")
        return 0
    for code, name in ds.chapters.items():
        print(f"{code:<4} {name:<40} {len(ds.scope('L3', [code])):>3} reqs")
    return 0


def cmd_stats(args):
    ds = Dataset()
    reqs = ds.scope(args.level, ds.parse_chapters(args.chapter))
    print(f"ASVS {ds.version}, target {args.level} (levels are cumulative)")
    print(f"Dataset sha256: {ds.sha256}\n")
    for code, name in ds.chapters.items():
        n = sum(r["chapter"] == code for r in reqs)
        if n:
            print(f"{code:<4} {name:<40} {n:>5}")
    print("-" * 51)
    print(f"{'':<4} {'TOTAL APPLICABLE':<40} {len(reqs):>5}")
    return 0


def cmd_list(args):
    ds = Dataset()
    for r in ds.scope(args.level, ds.parse_chapters(args.chapter)):
        print(f"[{r['id']:<9} {r['min_level']}] {r['requirement']}")
    return 0


def _required_text(value, flag):
    if not value or not value.strip():
        raise AsvsError(f"{flag} must not be blank")
    return value


def cmd_scaffold(args):
    ds = Dataset()
    tm = ToolMap(ds)
    chapters = ds.parse_chapters(args.chapter)
    reqs = ds.scope(args.level, chapters)
    if not reqs:
        raise AsvsError(f"no {args.level} requirements exist in the chosen chapters")
    commit, dirty = args.commit, "unknown"
    if commit and not SHA.fullmatch(commit):
        raise AsvsError("--commit must be a full lowercase hex commit id")
    if args.target_dir:
        state = git_state(args.target_dir)
        if state and commit and state[0] != commit:
            raise AsvsError("--commit differs from the HEAD of --target-dir")
        if state:
            commit, dirty = state
    if not commit and not args.build_digest:
        raise AsvsError("say what is being assessed: --target-dir (a git repo), --commit or --build-digest")
    out = {
        "standard": "OWASP ASVS", "version": ds.version, "target_level": args.level,
        "chapters": chapters or "ALL", "target": _required_text(args.target, "--target"),
        "assessor": _required_text(args.assessor, "--assessor"), "created_at": ev.utc_now(),
    }
    if commit:
        out.update(target_commit=commit, target_dirty=dirty)
    if args.build_digest:
        out["build_digest"] = args.build_digest
    out.update(engine_version=__version__, dataset_sha256=ds.sha256)
    bad = cl_mod.check_provenance(out, ds)
    if bad:
        raise AsvsError(bad[0])
    out["requirements"] = []
    for r in reqs:
        entry = tm.lookup(r)
        out["requirements"].append({
            **{k: r[k] for k in ("id", "chapter", "chapter_name", "section", "min_level", "requirement")},
            "mechanism": entry["mechanism"], "suggested_tools": entry["tools"],
            "consent_required": tm.needs_consent(entry),
            "verdict": "NEEDS-EVIDENCE", "evidence": [], "remediation": "", "notes": "",
        })
    text = cl_mod.dump(out)
    if args.out:
        cl_mod.write_new(args.out, text, args.force)
        print(f"wrote {len(reqs)} requirements -> {one_line(args.out)}")
    else:
        sys.stdout.write(text)
    return 0


def _evaluate(args, ds):
    cl = cl_mod.load(args.checklist)
    base = Path(os.path.realpath(args.checklist)).parent
    return cl, cl_mod.evaluate(cl, ds, base, args.target_dir)


def cmd_report(args):
    ds = Dataset()
    cl, e = _evaluate(args, ds)
    print((render.report_json if args.json else render.report_text)(e, cl, ds))
    return cl_mod.EXIT[e["result"]]


def cmd_render(args):
    ds = Dataset()
    cl, e = _evaluate(args, ds)
    text = render.render_markdown(e, cl, ds, ToolMap(ds), args.full)
    if args.out:
        cl_mod.write_new(args.out, text, args.force)
        print(f"wrote {'full' if args.full else 'summary'} report ({cl_mod.result_line(e)}) "
              f"-> {one_line(args.out)}")
    else:
        sys.stdout.write(text)
    return 0


def _file_or_value(value, path, flag):
    if path is None:
        return value
    if value is not None:
        raise AsvsError(f"use only one of {flag} and {flag}-file")
    try:
        return Path(path).read_bytes().decode("utf-8")
    except (OSError, ValueError):
        raise AsvsError(f"cannot read {flag}-file as UTF-8 text") from None


def _new_record(args, base):
    excerpt = _file_or_value(args.excerpt, args.excerpt_file, "--excerpt")
    given = [v for v in (args.ref, excerpt, args.tool, args.tool_version, args.artifact, args.collected_at) if v]
    if args.kind is None:
        if given:
            raise AsvsError("--kind is required when recording evidence")
        return None
    ref = args.ref or ""
    if args.kind in ("file_line", "config"):
        ref = ev.portable_path(ref)
    rec = {"kind": args.kind, "ref": ref, "excerpt": excerpt or "",
           "sha256": ev.sha256_text(excerpt or ""), "collected_at": args.collected_at or ev.utc_now()}
    if args.tool:
        rec["tool"] = args.tool
    if args.tool_version:
        rec["tool_version"] = args.tool_version
    if args.artifact:
        rec["artifact"] = ev.portable_path(args.artifact)
        path = ev._inside(base, args.artifact)
        if path is None:
            raise AsvsError("--artifact must be a file below the checklist's directory")
        rec["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return rec


def cmd_set(args):
    ds = Dataset()
    remediation = _file_or_value(args.remediation, args.remediation_file, "--remediation")
    with cl_mod.locked(args.checklist) as (real, raw, mode):
        cl = cl_mod.parse(raw, f"checklist {one_line(args.checklist)}")
        expected = cl_mod.declared_scope(cl, ds)[2]
        rows = [r for r in cl["requirements"] if r["id"] == args.id]
        if args.id not in expected or len(rows) != 1:
            raise AsvsError(f"{one_line(args.id, 40)} is not exactly one in-scope row of this checklist")
        row, base = rows[0], Path(real).parent
        rec = _new_record(args, base)
        old = row.get("evidence") if args.append and isinstance(row.get("evidence"), list) else []
        row.update(verdict=args.verdict, evidence=old + ([rec] if rec else []),
                   remediation=remediation or "", notes=args.notes or "")
        problems = cl_mod.check_row(row, base, args.target_dir)
        if problems:
            raise AsvsError(f"{args.id} not changed: " + "; ".join(problems))
        cl_mod.write_atomic(real, cl_mod.dump(cl), mode)
    print(f"{args.id} = {args.verdict}")
    return 0


def cmd_progress(args):
    ds = Dataset()
    _cl, e = _evaluate(args, ds)
    if args.json:
        print(json.dumps({"counts": e["counts"], "problems": len(e["problems"])}, indent=2))
        return 0
    for code, name in ds.chapters.items():
        ids = [r["id"] for r in e["expected"].values() if r["chapter"] == code]
        if ids:
            done = sum(e["verdicts"][i] != "NEEDS-EVIDENCE" for i in ids)
            print(f"{code:<4} {name:<40} {done:>3}/{len(ids)}")
    print("  ".join(f"{k}={v}" for k, v in e["counts"].items()) + f"  problems={len(e['problems'])}")
    return 0


def cmd_next(args):
    ds = Dataset()
    tm = ToolMap(ds)
    chapters = ds.parse_chapters(args.chapter)
    _cl, e = _evaluate(args, ds)
    todo = [r for r in e["expected"].values() if e["verdicts"][r["id"]] == "NEEDS-EVIDENCE"
            and (chapters is None or r["chapter"] in chapters)]
    for r in todo[:args.limit]:
        entry = tm.lookup(r)
        ask = " [ask before running]" if tm.needs_consent(entry) else ""
        print(f"[{r['id']} {r['min_level']}] {r['requirement']}\n"
              f"    {entry['mechanism']}: {', '.join(entry['tools']) or 'read the code or design'}{ask}")
    print(f"{len(todo)} left" + (f", showing {args.limit}" if len(todo) > args.limit else ""))
    return 0


def cmd_verify_data(args):
    ds = Dataset()
    print(f"OK: bundled ASVS {ds.version} matches its pinned sha256 {ds.sha256}")
    if args.upstream:
        import urllib.request
        url = ds.source["url"]
        try:
            with urllib.request.urlopen(url, timeout=30) as r:      # pinned https URL
                got = hashlib.sha256(r.read()).hexdigest()
        except OSError as e:
            raise AsvsError(f"cannot download the pinned upstream file: {one_line(e)}") from None
        if got != ds.sha256:
            raise AsvsError(f"upstream file at the pinned commit has sha256 {got}")
        print(f"OK: identical to upstream commit {ds.source['commit']}")
    return 0


class _Version(argparse.Action):
    def __init__(self, option_strings, dest, **kw):
        super().__init__(option_strings, dest, nargs=0, help="print engine and dataset versions")

    def __call__(self, parser, *_):
        ds = Dataset()
        print(f"asvs {__version__} (ASVS {ds.version}, sha256:{ds.sha256})")
        parser.exit(0)


def _positive(value):
    n = int(value)
    if n < 1:
        raise ValueError
    return n


def build_parser():
    p = argparse.ArgumentParser(prog="asvs", description="OWASP ASVS 5.0 scoping and attestation checker",
                                epilog=EXIT_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action=_Version)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, func, help_, *groups):
        sp = sub.add_parser(name, help=help_)
        sp.set_defaults(func=func)
        if "scope" in groups:
            sp.add_argument("--level", choices=list(LEVELS), default="L2")
        if "scope" in groups or "chapter" in groups:
            sp.add_argument("--chapter", help="comma-separated chapter codes, e.g. V6,V7")
        if "checklist" in groups:
            sp.add_argument("--checklist", required=True)
            sp.add_argument("--target-dir", help="check evidence refs and HEAD against this directory")
        if "out" in groups:
            sp.add_argument("--out", help="output file (default: stdout)")
            sp.add_argument("--force", action="store_true", help="replace an existing output file")
        return sp

    sp = add("chapters", cmd_chapters, "list the chapters")
    sp.add_argument("--mechanisms", action="store_true", help="show how each chapter is verified")
    add("stats", cmd_stats, "requirement counts for a level", "scope")
    add("list", cmd_list, "print requirement text", "scope")

    sp = add("scaffold", cmd_scaffold, "create a checklist", "scope", "out")
    sp.add_argument("--target", required=True, help="name of the app under assessment")
    sp.add_argument("--assessor", required=True, help="who is accountable for the verdicts")
    sp.add_argument("--target-dir", help="git repository under assessment")
    sp.add_argument("--commit", help="full commit id, when there is no local repository")
    sp.add_argument("--build-digest", help="sha256:<64 hex> of the build, for black-box targets")

    sp = add("set", cmd_set, "record one verdict", "checklist")
    sp.add_argument("id")
    sp.add_argument("--verdict", required=True, choices=cl_mod.VERDICTS)
    sp.add_argument("--kind", choices=ev.KINDS)
    sp.add_argument("--ref", help="path:line, command line, test id or document")
    sp.add_argument("--excerpt")
    sp.add_argument("--excerpt-file")
    sp.add_argument("--artifact", help="raw output file, relative to the checklist")
    sp.add_argument("--tool")
    sp.add_argument("--tool-version")
    sp.add_argument("--collected-at", help="UTC YYYY-MM-DDTHH:MM:SSZ (default: now)")
    sp.add_argument("--remediation")
    sp.add_argument("--remediation-file")
    sp.add_argument("--notes", help="required for N/A: why the requirement cannot apply")
    sp.add_argument("--append", action="store_true", help="keep the evidence already recorded")

    sp = add("progress", cmd_progress, "count decided requirements", "checklist")
    sp.add_argument("--json", action="store_true")
    sp = add("next", cmd_next, "show requirements still to verify", "checklist", "chapter")
    sp.add_argument("--limit", type=_positive, default=10)
    sp = add("report", cmd_report, "check a checklist and print the result", "checklist")
    sp.add_argument("--json", action="store_true")
    sp = add("render", cmd_render, "write the Markdown attestation", "checklist", "out")
    sp.add_argument("--full", action="store_true", help="include evidence and remediations (confidential)")
    sp = add("verify-data", cmd_verify_data, "check the bundled dataset")
    sp.add_argument("--upstream", action="store_true", help="also compare with OWASP (uses the network)")
    return p


def main(argv=None):
    hostos.utf8_output(sys.stdout, sys.stderr)
    try:
        args = build_parser().parse_args(argv)
        code = args.func(args)
        sys.stdout.flush()
    except AsvsError as e:
        print(f"error: {one_line(e, 1000)}", file=sys.stderr)
        code = 2
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        code = 2
    except KeyboardInterrupt:
        code = 130
    except Exception as e:      # never let a bug look like a verdict
        print(f"error: internal error ({type(e).__name__})", file=sys.stderr)
        code = 2
    sys.exit(code)
