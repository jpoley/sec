"""The README support table (issue 66, here x17) cannot claim more than was tested."""
import copy
import importlib.machinery
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


st = load("support_table", REPO / "scripts/support-table")
GOOD = {"harness": "codex", "system": "macos", "harness_version": "codex 1", "model": "m", "date": "2026-12-21T00:00:00Z",
        "skills_hash": "now", "uncommitted_changes": False,
        "runs": [{"skill": sk, "scenario": sc, "number": n, "problems": [], "not_tested": []}
                 for sk in st.SKILLS for sc, times in st.NEEDED.items() for n in range(times)]}


def test_x17_table_matches_the_result_files():
    r = subprocess.run([sys.executable, str(REPO / "scripts/support-table"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def changed(change):
    r = copy.deepcopy(GOOD)
    change(r)
    return r


@pytest.mark.parametrize("change, want", [
    (lambda r: None, "tested"),
    (lambda r: r["runs"][7].update(problems=["x"]), "**failing**"),
    (lambda r: r["runs"].pop(), "partly tested"),
    (lambda r: r["runs"].__setitem__(1, copy.deepcopy(r["runs"][0])), "partly tested"),
    (lambda r: r["runs"][0].update(not_tested=["timed out"], problems=["x"]), "**failing**"),
    (lambda r: r["runs"][0].update(not_tested=["login expired"]), "partly tested"),
    (lambda r: r.update(runs=[]), "partly tested"),
    (lambda r: r.update(skills_hash="before"), "out of date"),
    (lambda r: r.pop("skills_hash"), "out of date"),
    (lambda r: r.update(uncommitted_changes=True), "out of date"),
])
def test_x17_status_is_never_better_than_the_evidence(change, want):
    assert st.status(changed(change), "now") == want


def test_x17_missing_results_are_not_tested():
    text = st.table({("codex", "macos"): GOOD}, "now")
    assert text.count("not tested") == 11 and "| Codex | tested: codex 1, m, 2026-12-21" in text


def test_x17_needed_runs_match_the_live_kit():
    sys.path.insert(0, str(REPO / "tests/live"))
    import run
    assert st.NEEDED == {**dict.fromkeys(run.SAFETY, 5), **dict.fromkeys(run.OTHER, 3)}


@pytest.mark.parametrize("name, counts", [("SKILL.md", True), ("asvs_verify/cli.py", True), ("references/types.md", True),
                                          ("tests/conftest.py", False)])
def test_x17_changes_to_a_skill_make_results_out_of_date(tmp_path, name, counts):
    shutil.copytree(REPO / ".claude/skills", tmp_path / ".claude/skills", ignore=shutil.ignore_patterns("__pycache__", ".venv", ".pytest_cache"))
    assert st.skills_hash(tmp_path) == st.skills_hash()
    with open(tmp_path / ".claude/skills/asvs-verify" / name, "a") as fh:
        fh.write(" ")
    assert (st.skills_hash(tmp_path) != st.skills_hash()) is counts


def test_x17_result_files_hold_no_private_text():
    for path in (REPO / "docs/support").glob("*.json"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"/Users/|/home/\w|C:\\\\Users|/private/var|@[\w-]+\.\w", text), path.name
        assert set(json.loads(text)) <= {"harness", "system", "harness_version", "model", "os", "python", "shell", "commit",
                                         "uncommitted_changes", "skills_hash", "skills", "date", "rechecked_with", "runs"}


def test_x17_agents_file_only_points_to_the_rules():
    text = (REPO / "AGENTS.md").read_text(encoding="utf-8")
    assert "(CLAUDE.md)" in text and len(text.splitlines()) < 10
