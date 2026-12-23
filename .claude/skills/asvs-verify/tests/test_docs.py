"""Docs, packaging and repository files. Repo-level tests skip nothing: they need a checkout."""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import BASH, REPO, SKILL, run

read = lambda p: p.read_text(encoding="utf-8")
README, SKILL_MD = read(REPO / "README.md"), read(SKILL / "SKILL.md")
MAP = json.loads(read(SKILL / "asvs_verify/data/tool-map.json"))
PYTHON = Path(sys.executable).as_posix()
P0 = [14, 15, 16, 17, 18, 19, 22, 23]


def flat(text):
    return " ".join(re.sub(r"^> ?", "", text, flags=re.M).split())


def rows(text):
    return [[c.strip() for c in ln.strip().strip("|").split("|")] for ln in text.splitlines() if ln.startswith("|")]


# F12: worked example
EX = REPO / "docs/security/example-v12"
EX_MD = REPO / "docs/security/example-asvs-attestation-v12-L1.md"


def test_f12_example_is_rendered_from_its_checklist(asvs):
    r = asvs("render", "--full", "--checklist", EX / "checklist.json")
    assert r.code == 0 and r.out == read(EX_MD)
    r = asvs("report", "--checklist", EX / "checklist.json")
    assert r.code == 1 and "PARTIAL SCOPE" in r.out     # report also re-hashes the raw files


def test_f12_tls_verdict_follows_the_raw_scan():
    row = json.loads(read(EX / "checklist.json"))["requirements"][0]
    raw = read(EX / "raw/testssl.txt")
    old = ["SSLv2", "SSLv3", "TLS 1", "TLS 1.1"]
    assert row["id"] == "V12.1.1" and row["verdict"] == "PASS" and row["evidence"][0]["artifact"] == "raw/testssl.txt"
    assert all(re.search(rf"^ {re.escape(v)}\s+not offered", raw, re.M) for v in old)
    weak = read(EX / "raw-weak/testssl.txt")
    assert re.search(r"^ TLS 1\.1\s+offered \(deprecated\)", weak, re.M)


def test_f12_example_states_versions_and_provenance():
    text, versions = read(EX_MD), read(EX / "raw/versions.txt")
    assert "PARTIAL SCOPE" in text and re.search(r"\| Commit \| [0-9a-f]{40} \|", text)
    assert re.search(r"testssl\.sh \d+\.\d+\.\d+", versions) and "Dataset sha256" in text


# F13: README sample
def test_f13_readme_quickstart_output_is_real(tmp_path):
    code = re.search(r"<!-- test: quickstart -->\n```bash\n(.*?)```", README, re.S)[1]
    want = re.search(r"<!-- test: quickstart output -->\n```text\n(.*?)```", README, re.S)[1]
    code = code.replace("/tmp/asvs.json", (tmp_path / "asvs.json").as_posix())
    r = run([BASH, "-c", code.replace("python3", f"'{PYTHON}'")], REPO)
    norm = lambda t: re.sub(r"(Uncommitted changes: )\w+|!! the target had uncommitted.*\n", r"\1", re.sub(
        r"[0-9a-f]{40,64}|\d{4}-\d\d-\d\dT[\d:]+Z", "#", re.sub(r"-> \S+", "-> F", t)))
    assert r.code == 2 and norm(r.out) == norm(want), r.out + r.err


def test_f13_readme_counts(asvs):
    total = lambda *a: re.search(r"TOTAL APPLICABLE\s+(\d+)", asvs("stats", *a).out)[1]
    counts = [total("--level", lv) for lv in ("L1", "L2", "L3")]
    assert "L1 has {} requirements, L2 has {}, and L3 has {}".format(*counts) in flat(README)
    assert f"{'TOTAL':<16}{total('--level', 'L2', '--chapter', 'V6,V7,V8'):>6}" in README


# F14: consent
def test_f14_skill_needs_approval_and_authorization():
    text = flat(SKILL_MD)
    assert "**run the tool**" not in text and "run the scanner" not in text.lower()
    for want in ("Ask before running any scanner", "wait for the engineer to approve that command",
                 "confirm they are authorized to test it", "Never contact a host they have not named",
                 "If they decline, leave the requirement NEEDS-EVIDENCE"):
        assert want in text, want
    assert "runs it only after you approve it" in flat(README)
    assert "runs it only after the developer approves that command" in flat(read(REPO / "CLAUDE.md"))


def test_f14_active_tools_require_consent(make, asvs):
    active = {"DAST", "API security scanning", "TLS scanning", "HTTP security header scanning", "CSPM", "Attack surface scanning"}
    for name, t in MAP["tools"].items():
        assert t["consent_required"] is (t["type"] in active), name
    c = make("L3", None)
    for r in c.rows:
        assert r["consent_required"] is any(MAP["tools"][t]["consent_required"] for t in r["suggested_tools"])
    assert {True, False} == {r["consent_required"] for r in c.rows}
    assert "[ask before running]" in asvs("next", "--checklist", c.path, "--chapter", "V12").out


# F15: no global install, no stale engine
def test_f15_skill_installs_nothing():
    assert "uv tool install" not in SKILL_MD and "Do not install anything" in flat(SKILL_MD)
    for doc in (SKILL_MD, README, read(REPO / "CLAUDE.md")):
        assert "uvx" not in doc                         # it runs a stale build on recent uv


def documented(skill):
    """The command in SKILL.md, with the real Python and directory filled in."""
    command = re.search(r"^python3 .*--version$", SKILL_MD, re.M)[0]
    return command.replace("python3", f"'{PYTHON}'").replace("/absolute/path/to/asvs-verify", skill.as_posix())


def test_f15_source_edits_take_effect(tmp_path):
    skill = tmp_path / "my skills/asvs-verify"
    shutil.copytree(SKILL, skill, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    before = sorted(p.relative_to(skill) for p in skill.rglob("*"))
    version = lambda: run([BASH, "-c", documented(skill)], tmp_path).out
    cli = skill / "asvs_verify/cli.py"
    assert version().startswith("asvs ")
    for name in ("one", "two", "six"):      # same length, so size-based caching would miss it
        cli.write_text(re.sub(r'f"\w+ \{__version__\}', f'f"{name} {{__version__}}', read(cli)), encoding="utf-8")
        assert version().startswith(name + " ")
    assert sorted(p.relative_to(skill) for p in skill.rglob("*")) == before     # leaves nothing behind


def test_f15_target_directory_cannot_hijack_the_engine(tmp_path):
    """The command is run from inside the repository under test, which is untrusted."""
    target, mark = tmp_path / "target", tmp_path / "hijacked"
    target.mkdir()
    for name in ("json", "argparse", "asvs_verify", "sitecustomize", "usercustomize"):
        (target / f"{name}.py").write_text(f"open({str(mark)!r}, 'w')\n")
    (target / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "1"\ndependencies = ["no-such-package-x"]\n')
    for path in ("", ".", str(target)):         # PYTHONPATH=. is common in development shells
        r = run([BASH, "-c", documented(SKILL)], target, PYTHONPATH=path)
        assert r.code == 0 and r.out.startswith("asvs ") and not mark.exists(), r.err


def test_f15_uv_fallback_ignores_the_target_project(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "1"\ndependencies = ["no-such-package-x"]\n')
    assert "use `uv run --script` in place of `python3 -I`" in flat(SKILL_MD)
    assert run(["uv", "run", "--script", SKILL / "asvs.py", "--version"], tmp_path).out.startswith("asvs ")


# F22: self-contained skill
def test_f22_copied_skill_has_no_dangling_references(tmp_path):
    skill = tmp_path / "asvs-verify"
    shutil.copytree(SKILL, skill, ignore=shutil.ignore_patterns("__pycache__"))
    up = "../" * 3
    seen = 0
    for f in [p for p in skill.rglob("*") if p.suffix in (".md", ".py", ".json", ".toml")]:
        text = read(f)
        assert up not in text, f
        if f.suffix != ".md":
            continue
        for ref in re.findall(r"\]\((?!https?:|#)([^)]+)\)|`((?:references|scripts|tests|asvs_verify)/[\w./-]+)`", text):
            ref = ref[0] or ref[1]
            seen += 1
            assert (skill / ref).exists() or (f.parent / ref).exists(), (f.name, ref)
    assert seen >= 8


def test_f22_generated_references_are_current(tmp_path):
    r = run([sys.executable, SKILL / "scripts/sync_docs.py", "--check"], tmp_path)
    assert r.code == 0, r.out


# F24: build
def test_f24_build_is_pinned():
    text = read(SKILL / "pyproject.toml")
    pin = re.search(r'^requires = \["(hatchling==[\d.]+)"\]$', text, re.M)
    assert pin and pin[1] in read(SKILL / "build-constraints.txt")
    assert re.search(r"^dependencies = \[\]$", text, re.M)
    assert "needs network access" in flat(README)
    assert run(["uv", "lock", "--check", "--offline"], SKILL).code == 0


def test_f23_ci_is_least_privilege():
    text = read(REPO / ".github/workflows/asvs-tests.yml")
    assert "permissions:\n  contents: read\n" in text and "secrets." not in text and "write" not in text
    uses = re.findall(r"uses: (\S+)", text)
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses)
    assert "uv lock --check" in text and "--frozen" in text


# F25
def test_f25_frontmatter():
    head = SKILL_MD.split("---")[1]
    name = re.search(r"^name: (.+)$", head, re.M)[1]
    assert re.fullmatch(r"[a-z0-9-]{1,64}", name) and name == "asvs-verify"
    assert 0 < len(re.search(r'^description: "(.+)"$', head, re.M)[1]) <= 1024


# F26: one source for mechanisms
def test_f26_levels_table_is_generated(asvs):
    text = read(SKILL / "references/levels.md")
    assert re.search(r"<!-- generated: mechanisms -->\n(.*?)<!-- /generated -->", text, re.S)[1] == asvs("chapters", "--mechanisms").out


def test_f26_no_handwritten_mechanism_tables():
    for f in (REPO / "README.md", SKILL / "SKILL.md", SKILL / "references/levels.md", REPO / "CLAUDE.md"):
        text = re.sub(r"<!-- generated.*?/generated -->", "", read(f), flags=re.S)
        for line in text.splitlines():
            assert not (re.search(r"\bV\d+\b", line) and re.search(r"\b(hybrid|inspection)\b", line)), (f.name, line)


def test_f26_map_changes_show_up_as_drift(tmp_path):
    skill = tmp_path / "s"
    shutil.copytree(SKILL, skill, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    p = skill / "asvs_verify/data/tool-map.json"
    m = json.loads(read(p))
    m["chapters"]["V1"]["mechanism"] = "inspection"
    p.write_text(json.dumps(m))
    r = run([sys.executable, skill / "scripts/sync_docs.py", "--check"], tmp_path)
    assert r.code == 1 and "references/levels.md" in r.out


# F28
def test_f28_changelog_and_pr_template():
    from asvs_verify import __version__
    log = read(REPO / "CHANGELOG.md")
    assert f"## [{__version__}] - " in log
    entry = log.split("## [0.2.0]")[1].split("## [0.1.0]")[0]
    assert {int(n) for n in re.findall(r"#(\d+)", entry)} >= set(range(12, 46))
    pr = read(REPO / ".github/pull_request_template.md")
    assert all(h in pr for h in ("## Linked issues", "Command:", "Output:"))


# F29
def test_f29_types_table_names_a_tool_per_row():
    head, _, *body = rows(read(REPO / "types.md"))
    assert head == ["Area", "Name", "Type", "Description", "Benefit", "Concrete tool", "Docs"]
    assert len(body) == 47 and all(len(r) == 7 and r[5] for r in body)
    named = {(r[1], r[5]) for r in body}
    for tool, t in MAP["tools"].items():
        assert (t["type"], tool) in named, tool


def test_f29_link_checker_reports_broken_links(tmp_path):
    md = tmp_path / "x.md"
    md.write_text("[x](http://127.0.0.1:9/none)\n")
    r = run([sys.executable, REPO / "scripts/check-links", md], tmp_path)
    assert r.code == 1 and "BROKEN" in r.out and "1 broken" in r.out


# F27
def test_f27_goals_put_hardening_first():
    text = read(REPO / "GOALS.md")
    assert "OWASP ASVS (shipped" not in text and "/issues/46)" in text
    block = re.search(r"Priorities #2 to #4 wait until these P0\nissues are closed:\n<!-- p0 -->\n(.*?)<!-- /p0 -->", text, re.S)[1]
    assert sorted({int(n) for n in re.findall(r"/issues/(\d+)", block)}) == P0


def test_f23_wsl_jobs_cover_every_test_file():
    text = read(REPO / ".github/workflows/repo-tests.yml")
    assert set(re.findall(r"tests/(test_\w+\.py)", text)) == {p.name for p in (SKILL / "tests").glob("test_*.py")}
