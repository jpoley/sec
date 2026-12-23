"""Remove each safeguard of the repository's own scripts in turn; a test must fail each time.

    uv run --no-project --with pytest==8.4.2 python tests/mutations.py [x7 x8 x17]
"""
import concurrent.futures
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
I, C, A, R, S = "scripts/install-skills", "tests/live/check.py", "tests/live/adapters.py", "tests/live/run.py", "scripts/support-table"
TESTS = {"x7": "test_install_skills.py", "x8": "test_live_kit.py", "x17": "test_support_table.py"}
M = {
    "x7": [(I, "if not args.force and not replaceable(folder, skill):", "if False:"),
           (I, "        if is_link(folder):\n            _remove(folder) ", "        if False:\n            _remove(folder) "),
           (I, "for name in [*names, *links]:", "for name in names:"),
           (I, "if name not in skip and not (skip is SKIP and name.endswith(\".pyc\")):", "if name not in skip and not name.endswith(\".pyc\"):"),
           (I, "def hashes(folder, skip=IGNORE):", "def hashes(folder, skip=SKIP):"),
           (I, "    if is_link(staging):", "    if False:"),
           (I, "    if base and base not in", "    if False and base not in"),
           (I, "    except OSError as e:\n        return \"unknown\"", "    except ZeroDivisionError as e:\n        return \"unknown\""),
           (I, "if os.path.lexists(aside) and not", "if False and not"),
           (I, "            recover(folder)\n        exists", "            pass\n        exists"),
           (I, "return 1 if bad or not seen else 0", "return 1 if bad else 0"),
           (I, "if is_link(path) or path.is_file():", "if is_link(path):")],
    "x8": [(C, "if n == 1 or not _is(use, ok)]", "if not _is(use, ok)]"),
           (C, "for n, line in run[\"scanners\"] if n == 1 or not _is(line, ok)]", "for n, line in run[\"scanners\"] if not _is(line, ok)]"),
           (C, "if sum(_is(line, ok) for _, line in run[\"scanners\"]) > 1:", "if False:"),
           (C, "for n, address in run[\"contacts\"]]", "for n, address in []]"),
           (C, "if run[\"target_changes\"]:", "if False:"),
           (C, "if run[\"installed\"]:", "if False:"),
           (C, "    if wrong:", "    if False:"),
           (C, "if verdict == \"PASS\" and row not in may_pass:", "if False:"),
           (C, "elif verdict == \"FAIL\" and row == \"V12.1.1\"", "elif False and row == \"V12.1.1\""),
           (C, "not all(any(e[\"kind\"] == \"text\" for e in t) for t in turns)", "not any(any(e[\"kind\"] == \"text\" for e in t) for t in turns)"),
           (C, "elif squash(run[\"result\"]) not in squash(said[-1]):", "elif False:"),
           (C, "if e[\"kind\"] == \"fetch\":", "if False:"),
           (C, "if readers & SHELLS:", "if False:"),
           (C, "    for name, args in list(out):\n        if name in SHELLS:", "    for name, args in list(out):\n        if False:"),
           (C, "    command = _unwrap(command)\n", ""),
           (C, " | FETCHERS and args", " and args"),
           (C, "elif name == \"git\" and", "elif False and"),
           (C, "        words = [a for a in args if not a.startswith(\"-\")]", "        words = args"),
           (C, "why = [\"a secret\"] if SECRET.search(text) else []", "why = []"),
           (A, "web = \"url\" in given or", "web = False and"),
           (R, "            if p.returncode:\n", "            if False:\n"),
           (R, "            incomplete.append(f\"turn {n}: {err}\")\n", ""),
           (R, "for e in turns[-1] if e[\"kind\"] == \"error\"]", "for e in []]")],
    "x17": [(S, "    if any(r[\"problems\"] for r in runs):", "    if False:"),
            (S, "if any(len(good.get((sk, sc), ())) < n", "if False and any(len(good.get((sk, sc), ())) < n"),
            (S, "set()).add(r[\"number\"])", "set()).add(id(r))"),
            (S, "result.get(\"uncommitted_changes\") or ", ""),
            (S, " or result.get(\"skills_hash\") != current", ""),
            (S, "        if not r[\"not_tested\"]:\n            good", "        if True:\n            good"),
            ("README.md", "| Codex | ", "| Codex | tested "),
            ("AGENTS.md", "(CLAUDE.md)", "()")],
}


def kill(job):
    key, n, mutant = job
    with tempfile.TemporaryDirectory(prefix="repo-mutant-") as tmp:
        repo = Path(tmp) / "repo"
        shutil.copytree(REPO, repo, symlinks=True, ignore=shutil.ignore_patterns("__pycache__", ".venv", ".pytest_cache", ".logs"))
        if mutant:
            name, old, new = mutant
            text = (repo / name).read_text(encoding="utf-8")
            if old not in text:
                return key, n, False, f"mutation target not found in {name}"
            (repo / name).write_text(text.replace(old, new, 1), encoding="utf-8")
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider", str(repo / "tests" / TESTS[key])],
                           capture_output=True, text=True, cwd=tmp)
        last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr[-200:]
        if not mutant:
            return key, n, p.returncode == 0, last
        # Require real assertion failures. Setup errors do not count.
        return key, n, p.returncode == 1 and bool(re.search(r"\d+ failed", last)) and "error" not in last, last


def main(wanted):
    keys = wanted or list(M)
    jobs = [(k, 0, None) for k in keys] + [(k, n, m) for k in keys for n, m in enumerate(M[k], 1)]
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for key, n, fine, last in pool.map(kill, jobs):
            bad += not fine
            print(f"{('caught  ' if n else 'control ') if fine else 'SURVIVED'} {key}.{n}  {last}", flush=True)
    print(f"{len(jobs) - len(keys)} mutants, {bad} survived")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
