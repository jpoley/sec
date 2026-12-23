#!/usr/bin/env python3
"""Prove the tests can fail: remove each fix in a copy of the repo and run its tests.

    uv run --with pytest python .claude/skills/asvs-verify/tests/mutations.py [f1 f2 ...]

Exits 1 if any issue's tests still pass with its fix removed.
"""
import concurrent.futures
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
S = ".claude/skills/asvs-verify/"
P = S + "asvs_verify/"

# issue -> [(file, text to find, replacement)]; each entry is a separate mutant
M = {
    "f1": [(P + "checklist.py", "for rid in expected if rid not in seen]", "for rid in expected if False]"),
           (P + "checklist.py", 'raise AsvsError(f"checklist version', 'str(f"checklist version')],
    "f2": [(P + "checklist.py", 'problems += [(rid, "missing from the checklist") for rid in expected if rid not in seen]',
            "expected = {i: r for i, r in expected.items() if i in seen}")],
    "f3": [(P + "checklist.py", "if rid not in expected:\n            why", "if False:\n            why"),
           (P + "checklist.py", "elif n > 1:", "elif False:")],
    "f4": [(P + "checklist.py", "if row.get(f) != expected[rid][f]:", "if False:")],
    "f5": [(P + "checklist.py", 'if verdict == "N/A" and not', "if False and not"),
           (P + "checklist.py", 'if verdict in ("PASS", "FAIL", "N/A") or recorded:', 'if verdict in ("PASS", "FAIL"):'),
           (P + "checklist.py", ' or not counts["PASS"] and not counts["FAIL"]:', ":")],
    "f6": [(P + "evidence.py", "and any(c.isalnum() for c in value)", "and bool(value)"),
           (P + "evidence.py", 'elif sha256_text(rec["excerpt"]) != rec["sha256"]:', "elif False:"),
           (P + "evidence.py", "path.relative_to(base)\n", "\n"),
           (P + "evidence.py", 'return ["evidence excerpt not found at the cited location"]', "return []"),
           (P + "evidence.py", 'return ["evidence artifact does not match its sha256"]', "pass")],
    "f7": [(P + "checklist.py", "INCOMPLETE: 2}", "INCOMPLETE: 0}"),
           (P + "checklist.py", "NON_CONFORMANT: 1", "NON_CONFORMANT: 0"),
           (P + "textsafe.py", 'text = "".join(c if c.isprintable() else " " for c in text)', "pass")],
    "f8": [(P + "checklist.py", "except (ValueError, RecursionError):", "except ZeroDivisionError:"),
           (P + "checklist.py", 'for f in ("id", "verdict"):', "for f in ():")],
    "f9": [(P + "dataset.py", "if bad or not codes:", "if False:")],
    "f10": [(P + "render.py", "if n > PROBLEM_LIMIT:", "if False:")],
    "f11": [(P + "checklist.py", 'if e["partial_scope"]:', "if False:"),
            (P + "dataset.py", "return None if len(chosen) == len(self.chapters) else chosen", "return chosen")],
    "f12": [("docs/security/example-v12/raw/testssl.txt", "TLS 1.1    not offered", "TLS 1.1    offered (deprecated)"),
            ("docs/security/example-asvs-attestation-v12-L1.md", "NON-CONFORMANT", "CONFORMANT")],
    "f13": [("README.md", "NEEDS-EVIDENCE      60", "NEEDS-EVIDENCE       3"),
            ("README.md", "L2 has 253", "L2 has 254")],
    "f14": [(S + "SKILL.md", "**Ask before running any scanner.**", "**Run the scanner.**"),
            (P + "data/tool-map.json", '"testssl.sh": {\n   "consent_required": true', '"testssl.sh": {\n   "consent_required": false')],
    "f15": [(S + "SKILL.md", 'python3 -I "/absolute/path/to/asvs-verify/asvs.py"', 'uvx --from "/absolute/path/to/asvs-verify" asvs'),
            (S + "SKILL.md", 'python3 -I "/abs', 'python3 "/abs'),
            (S + "asvs.py", "sys.dont_write_bytecode = True", "pass"),
            (S + "SKILL.md", "Do not install anything", "Run `uv tool install`")],
    "f16": [(P + "__init__.py", '__version__ = "0.2.0"', '__version__ = "5.0.0"'),
            (P + "cli.py", 'p.add_argument("--version", action=_Version)', "")],
    "f17": [(P + "dataset.py", 'if self.sha256 != self.source["sha256"]:', "if False:"),
            (P + "checklist.py", 'if cl.get("dataset_sha256") != ds.sha256:', "if False:"),
            (P + "dataset.py", 'and str(src.get("commit")) in str(src.get("url", ""))', "")],
    "f18": [(P + "checklist.py", 'elif cl.get("target_commit") and state[0] != cl["target_commit"]:', "elif False:"),
            (P + "gitstate.py", "GIT_DIR=str(tmp)", "GIT_DIR=git_dir"),
            (P + "gitstate.py", 'shutil.copy2(Path(git_dir) / "index"', 'shutil.copyfile(Path(git_dir) / "index"'),
            (P + "checklist.py", "if not ok(cl.get(field)):", "if False:")],
    "f19": [(P + "render.py", 'if e["problems"]:\n        raise', "if False:\n        raise"),
            (P + "textsafe.py", 'out.append(f"&#{ord(c)};")', "out.append(c)")],
    "f20": [(P + "hostos.py", "fcntl.flock(fd, fcntl.LOCK_EX)", "pass"),
            (P + "cli.py", "        if problems:\n            raise AsvsError(f\"{args.id} not changed", "        if False:\n            raise AsvsError(f\"{args.id} not changed"),
            (P + "checklist.py", "hostos.replace(tmp, path)", "path.write_bytes(data); hostos.replace(tmp, path)")],
    "f21": [(P + "dataset.py", 'if "Documentation" in req["section"]:', "if False:"),
            (P + "dataset.py", 'for key in (req["id"], req["section_id"]):', "for key in ():")],
    "f22": [(S + "SKILL.md", "`references/types.md`", "`references/gone.md`"),
            ("types.md", "| Semgrep |", "| Bandit |")],
    "f23": [(P + "dataset.py", "<= LEVELS[level]", "< LEVELS[level]"),
            (S + "pyproject.toml", 'packages = ["asvs_verify"]', 'packages = ["asvs_verify"]\nexclude = ["*.json"]')],
    "f24": [(S + "pyproject.toml", '"hatchling==1.33.0"', '"hatchling"')],
    "f25": [(S + "SKILL.md", "name: asvs-verify", 'name: "ASVS Verify & Attest"')],
    "f26": [(S + "references/levels.md", "| V12 | Secure Communication | hybrid |", "| V12 | Secure Communication | tool |"),
            ("README.md", "## More", "- V6 is inspection\n\n## More")],
    "f27": [("GOALS.md", "OWASP ASVS (hardening)", "OWASP ASVS (shipped, iterating)"),
            ("GOALS.md", "[#17](https://github.com/jpoley/sec/issues/17),\n", "")],
    "f28": [("CHANGELOG.md", "## [0.2.0]", "## [Unreleased]")],
    "f29": [("types.md", "| Gitleaks |", "|  |"),
            ("scripts/check-links", "return 1 if broken else 0", "return 0")],
    "f30": [(P + "render.py", 'applicable = total - c["N/A"]', "applicable = total")],
    "f31": [(P + "checklist.py", "if force:\n", "if True:\n")],
    "f33": [(P + "dataset.py", "if missing or stray:", "if False:"),
            (P + "dataset.py", 'if e["mechanism"] not in MECHANISMS:', "if False:")],
    "f34": [(P + "textsafe.py", "return [kind for kind, rx in _SECRETS if rx.search(text)]", "return []"),
            (P + "textsafe.py", "text = rx.sub(REDACTED, text)", "pass")],
    "f35": [(P + "render.py", "_findings_full(e, toolmap) if full else _findings_summary(e)", "_findings_full(e, toolmap)")],
    "x2": [(S + ".gitattributes", "* -text", ""),
           (".gitattributes", "* -text", ""),
           (P + "checklist.py", "data = Path(path), _encode(text)", "data = Path(path), _encode(text).replace(b'\\n', b'\\r\\n')")],
    "x3": [(P + "hostos.py", "if time.monotonic() > deadline:\n                raise\n            time.sleep(0.02)", "raise"),
           (P + "hostos.py", "fcntl.flock(fd, fcntl.LOCK_EX)", "pass")],
    "x4": [(S + "asvs.py", "if sys.version_info < (3, 10):", "if False:"),
           (P + "gitstate.py", "    except OSError as e:\n        raise", "    except ZeroDivisionError as e:\n        raise")],
    "x5": [(P + "hostos.py", 'return not windows_disk or "metadata" in options', "return True"),
           (P + "hostos.py", 'return not windows_disk or "metadata" in options', "return not windows_disk"),
           (P + "gitstate.py", "        _clear_hiding_flags(env, top)\n", ""),
           (P + "gitstate.py", '"-z", "--index-info"], env, top, "".join(marked))', '"-z", "--no-assume-unchanged", "--stdin"], env, top, "".join(m.split("\\t")[1] for m in marked))'),
           (P + "gitstate.py", ' or tag == "S" and os.path.lexists(top / name)', ' or tag == "S"'),
           (P + "gitstate.py", "except (OSError, RuntimeError, ValueError) as e:", "except ZeroDivisionError as e:"),
           (P + "hostos.py", "if not os.path.isabs(entry):", "if False:"),
           (P + "hostos.py", "if any(p == cwd or p == avoid or avoid in p.parents for p in places):", "if False:"),
           (P + "hostos.py", "p == cwd or ", ""),
           (P + "hostos.py", " or avoid in p.parents", ""),
           (P + "hostos.py", "return stat.S_ISLNK(st.st_mode) or", "return"),
           (P + "hostos.py", 'any(":" in part or ', "any(")],
    "x6": [(S + "SKILL.md", 'python3 -I "/abs', 'SKILL=x python3 -I "/abs'),
           (S + "SKILL.md", "is not approval", "is approval"),
           (S + "SKILL.md", "**end your turn**", "go on"),
           (S + "SKILL.md", " Never run a third-party scanner or contact a host until", " Wait until"),
           (S + "SKILL.md", "--out report.md", "--out report.md \\\n ")],
}


def kill(job):
    issue, n, mutant = job
    with tempfile.TemporaryDirectory(prefix="asvs-mutant-") as tmp:
        repo = Path(tmp) / "repo"
        shutil.copytree(REPO, repo, ignore=shutil.ignore_patterns(".logs", "__pycache__", ".venv", ".pytest_cache"))
        if mutant:
            path, old, new = mutant
            f = repo / path
            text = f.read_text(encoding="utf-8")
            if old not in text:
                return issue, n, False, f"mutation target not found in {path}"
            f.write_text(text.replace(old, new, 1), encoding="utf-8")
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider", "-k", issue + "_" if mutant else issue,
                            str(repo / S / "tests")], capture_output=True, text=True, cwd=tmp)
        last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr[-200:]
        if not mutant:
            return issue, n, p.returncode == 0, last
        # Require real assertion failures. Setup errors do not count.
        return issue, n, p.returncode == 1 and bool(re.search(r"\d+ failed", last)) and "error" not in last, last


def control(wanted):
    """The unmutated copy must pass, or a caught mutant would prove nothing."""
    return kill(("" if not wanted else " or ".join(i + "_" for i in wanted), 0, None))


def main(wanted):
    jobs = [(i, n, m) for i, ms in M.items() if not wanted or i in wanted for n, m in enumerate(ms, 1)]
    _, _, ok, last = control(wanted)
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
