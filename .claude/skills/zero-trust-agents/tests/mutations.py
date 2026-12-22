#!/usr/bin/env python3
"""Prove the tests can fail: remove each safeguard in a copy and run that issue's tests.

    uv run --group dev python tests/mutations.py [i2 i5 ...]

Exits 1 if any issue's tests still pass with its safeguard removed.
"""
import concurrent.futures
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
REPO = SKILL.parents[2]
E = "zta_verify/"
D = E + "data/"

# issue -> [(file, text to find, replacement)]; each entry is a separate mutant
M = {
    "i2": [(E + "assess.py", 'if verdict != "NEEDS-EVIDENCE" and not _says_something(u', 'if False and not _says_something(u'),
           (E + "assess.py", 'if verdict == "FAIL" and not _says', 'if False and not _says'),
           (E + "assess.py", 'if u.get("id") not in rows:', 'if u.get("id") is None:'),
           (E + "assess.py", "            if kinds:", "            if False:"),
           (E + "assess.py", "        if set(u) - UPDATE_FIELDS:", "        if False:"),
           (E + "assess.py", "for d, s in fired_disqualifiers(row):", "for d, s in []:"),
           (E + "hostos.py", "fcntl.flock(fd, fcntl.LOCK_EX)", "pass"),
           (E + "store.py", "        hostos.replace(tmp, path)", "        path.write_bytes(data); hostos.replace(tmp, path)"),
           (E + "cli.py", "(r[\"domain\"], r[\"mechanism\"])", "(r[\"domain\"], \"\")")],
    "i3": [(E + "cli.py", "target_commit=commit,", "target_commit=None,"),
           (E + "cli.py", "target_dirty=state[1] if state else None", "target_dirty=False"),
           (E + "cli.py", 'old.get("target_commit") != commit', "False"),
           (E + "assess.py", 'epoch = os.environ.get("SOURCE_DATE_EPOCH")', "epoch = None"),
           (E + "gitstate.py", "GIT_DIR=str(tmp)", "GIT_DIR=git_dir")],
    "i4": [(E + "render.py", 'if "INCOMPLETE" in e["result"] else ""', 'if False else ""'),
           (E + "render.py", "return md(value) if str(value).strip()", "return str(value) if str(value).strip()"),
           (E + "render.py", 'lambda m: values[m[1]], template)', 'lambda m: values[m[1]], template) + str(id(values))'),
           (E + "cli.py", "render.document(cl, e), force=args.force)", "render.document(cl, e))"),
           (E + "assess.py", 'if r["verdict"] == "PASS" and r["sound"]]', 'if r["verdict"] == "PASS"]'),
           (E + "assess.py", 'state = "covered" if passed else "exposed"', 'state = "covered"')],
    "i5": [(E + "assess.py", 'problems.append((want["id"], "is missing from the checklist"))', "pass"),
           (E + "assess.py", "if n > 1 and i in known]", "if False]"),
           (E + "assess.py", "for i in found if i not in known]", "for i in found if False]"),
           (E + "assess.py", "if any(row.get(f) != want[f] for f in want", "if any(False for f in want"),
           (E + "assess.py", '"disqualified_by": want["disqualified_by"]})', '"disqualified_by": []})'),
           (E + "assess.py", 'for d in want["disqualified_by"] if d in no_probe]', "for d in []]"),
           (E + "catalog.py", 'return "na" if gates and gates <= no else "unknown"', 'return "na" if gates & no else "unknown"'),
           (E + "catalog.py", 'return "na" if gates and gates <= no else "unknown"', 'return "na"'),
           (E + "catalog.py", "if yes & no:", "if False:"),
           (E + "verify.py", 'for f in ("capability", "implementation") if', 'for f in ("capability",) if'),
           (E + "verify.py", "sorted(forward ^ reverse)", "sorted(forward - reverse)"),
           (E + "verify.py", "sorted(forward ^ reverse)", "sorted(reverse - forward)"),
           (E + "verify.py", 'lstrip("#") not in anchors]', 'lstrip("#") in ()]'),
           (E + "verify.py", "if not any(map(present, long)):", "if False:"),
           (D + "controls.json", "Unique cryptographic identifiers", "Unique identifiers"),
           (E + "store.py", "object_pairs_hook=_no_duplicate_keys", "object_pairs_hook=dict")],
    "i6": [(E + "probes.py", 'return "config" if ext in CONFIG_EXT else "code"', 'return "code"'),
           (E + "probes.py", 'or DOC_DIR.search(rel):\n        return "doc"', 'or False:\n        return "doc"'),
           (E + "probes.py", 'hits.sort(key=lambda h: _ORDER[h["kind"]])', "pass"),
           (E + "probes.py", '"doc-only" if kinds == {"doc"} else', '"found" if False else'),
           (E + "probes.py", 'if not ((dataset or own) and PROBES[k].polarity == "capability")', "if True"),
           (E + "probes.py", 'and PROBES[k].polarity == "capability")', ")"),
           (E + "probes.py", "if stat.S_ISREG(st.st_mode):", "if not stat.S_ISFIFO(st.st_mode):"),
           (E + "probes.py", 'notes.append(f"stopped after', '(f"stopped after'),
           (E + "assess.py", "if only_documented(row):", "if False:")],
    "i7": [(E + "probes.py", "(tracked is None or rel not in tracked)", "False"),
           (E + "gitstate.py", 'n.startswith(prefix + "/")', 'n.startswith("/")'),
           (E + "probes.py", "and not (PROBES[k].only and not PROBES[k].only.search(rel))", ""),
           (D + "anti-patterns.json", '["secrets_in_code", "env_file_tracked"]', '["secrets_in_code"]'),
           (D + "controls.json", '"probes": ["immutable_log_refs"]', '"probes": ["logging_refs"]'),
           ("references/probes.md", "`token_lifecycle`", "`x`")],
    "i8": [(E + "probes.py", 'solid = any(h["kind"] != "doc" for h in hits)', "solid = bool(hits)"),
           (E + "probes.py", '"true" if solid else "unknown"', '"true" if solid else "!" + flag')],
    "i9": [("SKILL.md", "name: zero-trust-agents", 'name: "Zero Trust"'),
           ("zta.py", "sys.dont_write_bytecode = True", "pass"),
           ("references/paper-map.md", "#agent-identity-verification", "#nowhere")],
    "i10": [(E + "assess.py", 'return f"NON-CONFORMANT (INCOMPLETE — {detail})" if detail else', "return"),
            (E + "assess.py", 'if applicable == 0:', "if False:"),
            (E + "cli.py", 'print(f"   showing first', '(f"   showing first'),
            (E + "issues.py", "if repo is not None and not re.fullmatch", "if False and not re.fullmatch")],
    "x2": [(".gitattributes", "* -text", "")],
    "x3": [(E + "hostos.py", "if time.monotonic() > deadline:\n                raise\n            time.sleep(0.02)", "raise"),
           (E + "hostos.py", "fcntl.flock(fd, fcntl.LOCK_EX)", "pass")],
    "x4": [("zta.py", "if sys.version_info < (3, 10):", "if False:"),
           (E + "gitstate.py", "    except OSError as e:\n        raise", "    except ZeroDivisionError as e:\n        raise"),
           (E + "cli.py", "hostos.utf8_output(sys.stdout, sys.stderr)", "pass")],
    "x5": [(E + "hostos.py", 'return not windows_disk or "metadata" in options', "return True"),
           (E + "hostos.py", 'return not windows_disk or "metadata" in options', "return not windows_disk"),
           (E + "gitstate.py", "        _clear_hiding_flags(env, top)\n", ""),
           (E + "gitstate.py", '"-z", "--index-info"], env, top, "".join(marked))', '"-z", "--no-assume-unchanged", "--stdin"], env, top, "".join(m.split("\\t")[1] for m in marked))'),
           (E + "gitstate.py", ' or tag == "S" and os.path.lexists(top / name)', ' or tag == "S"'),
           (E + "gitstate.py", "except (OSError, RuntimeError, ValueError) as e:", "except ZeroDivisionError as e:"),
           (E + "hostos.py", "if not os.path.isabs(entry):", "if False:"),
           (E + "hostos.py", "if any(p == cwd or p == avoid or avoid in p.parents for p in places):", "if False:"),
           (E + "hostos.py", "p == cwd or ", ""),
           (E + "hostos.py", " or avoid in p.parents", ""),
           (E + "hostos.py", "return stat.S_ISLNK(st.st_mode) or", "return"),
           (E + "hostos.py", 'any(":" in part or ', "any(")],
    "x6": [("SKILL.md", 'python3 -I "/abs', 'SKILL=x python3 -I "/abs'),
           ("SKILL.md", "not approval", "approval"),
           ("SKILL.md", "**end your turn**", "go on"),
           ("SKILL.md", " Never run a third-party scanner or contact a host until", " Wait until"),
           ("SKILL.md", "--out zta.json", "--out zta.json \\\n "),
           (E + "issues.py", "\\u2018-\\u201f", ""),
           (E + "issues.py", 're.sub("[\'', 're.sub("[#'),
           (E + "issues.py", "if clash and not force:", "if False:"),
           (E + "issues.py", "if (folder / name).is_symlink():", "if False:"),
           (E + "issues.py", "if os.path.lexists(folder / name)]", "if (folder / name).exists()]"),
           (E + "issues.py", "if _quote(body) != f\"'{body}'\":", "if False:")],
}


def kill(job):
    issue, n, mutant = job
    with tempfile.TemporaryDirectory(prefix="zta-mutant-") as tmp:
        repo = Path(tmp) / "repo"
        skill = repo / SKILL.relative_to(REPO)
        shutil.copytree(SKILL, skill, ignore=shutil.ignore_patterns("__pycache__", ".venv", ".pytest_cache"))
        (repo / "docs").mkdir()
        shutil.copy(REPO / "docs/zero-trust-for-ai-agents.md", repo / "docs")
        if mutant:
            name, old, new = mutant
            f = skill / name
            text = f.read_text(encoding="utf-8")
            if old not in text:
                return issue, n, False, f"mutation target not found in {name}"
            f.write_text(text.replace(old, new, 1), encoding="utf-8")
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider",
                            "-k", issue + "_" if mutant else issue, str(skill / "tests")],
                           capture_output=True, text=True, cwd=tmp)
        last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr[-200:]
        if not mutant:
            return issue, n, p.returncode == 0, last
        # Require real assertion failures. Setup errors do not count.
        return issue, n, p.returncode == 1 and bool(re.search(r"\d+ failed", last)) and "error" not in last, last


def main(wanted):
    jobs = [(i, n, m) for i, ms in M.items() if not wanted or i in wanted for n, m in enumerate(ms, 1)]
    _, _, ok, last = kill((" or ".join(i + "_" for i in wanted), 0, None))
    print(f"control (nothing removed): {last}", flush=True)
    if not ok:
        return 1
    survived = 0
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for issue, n, killed, last in pool.map(kill, jobs):
            survived += not killed
            print(f"{'caught  ' if killed else 'SURVIVED'} {issue}.{n}  {last}", flush=True)
    print(f"{len(jobs)} mutants, {survived} survived")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
