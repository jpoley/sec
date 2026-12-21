"""Issue 9 (SKILL.md), packaging, and files that must agree with each other."""
import re
import shutil
import subprocess
import sys
import zipfile

from conftest import REPO, SKILL, run

read = lambda p: p.read_text(encoding="utf-8")
SKILL_MD = read(SKILL / "SKILL.md")


def test_i9_frontmatter_and_length():
    head = SKILL_MD.split("---")[1]
    assert re.search(r"^name: (.+)$", head, re.M)[1] == "zero-trust-agents"
    assert 0 < len(re.search(r'^description: "(.+)"$', head, re.M)[1]) <= 1024
    assert len(SKILL_MD.splitlines()) <= 120


def test_i9_quick_start_runs_as_written(tree, tmp_path):
    code = re.search(r"## Quick start.*?```bash\n(.*?)```", SKILL_MD, re.S)[1]
    code = code.replace("/absolute/path/to/zero-trust-agents", str(SKILL))
    work = tree({"repo/src/agent.py": "x = 1\n"})
    r = run(["bash", "-ec", code], work).ok()
    order = re.findall(r"^zta ([a-z-]+)", code, re.M)
    assert order == ["profile-suggest", "scaffold", "probe", "set", "report", "render"]
    assert "RESULT: NON-CONFORMANT (INCOMPLETE" in r.out and (work / "assessment.md").exists()


def test_i9_maintainer_content_moved_out():
    assert "references/maintenance.md" in SKILL_MD
    for word in ("verify-dataset", "uv cache", "wheel", "pyproject"):
        assert word not in SKILL_MD
    assert "verify-dataset" in read(SKILL / "references/maintenance.md")
    assert "SOURCE_DATE_EPOCH" in read(SKILL / "references/maintenance.md")


def test_i9_paper_map_links_resolve():
    from zta_verify.verify import slugs
    links = re.findall(r"\]\(([^)#]+)(?:#([^)]+))?\)", read(SKILL / "references/paper-map.md"))
    assert len(links) == 78
    anchors = slugs(read(SKILL / "zta_verify/data/zero-trust-for-ai-agents.md"))
    for path, anchor in links:
        assert (SKILL / "references" / path).is_file() and (not anchor or anchor in anchors), (path, anchor)


def test_i9_references_exist():
    for f in [SKILL / "SKILL.md", *(SKILL / "references").glob("*.md")]:
        for ref in re.findall(r"`((?:references|scripts|tests|zta_verify)/[\w./-]+)`", read(f)):
            assert (SKILL / ref).exists(), (f.name, ref)
        assert "uvx --from" not in read(f) or f.name == "maintenance.md"


def test_i9_guidance_matches_the_engine():
    assert "It can never be the only evidence" in SKILL_MD and "zta set" in SKILL_MD and "zta status" in SKILL_MD


def test_i7_generated_references_are_current(tmp_path):
    r = run([sys.executable, SKILL / "scripts/sync_docs.py", "--check"], tmp_path)
    assert r.code == 0, r.out


def test_i9_launcher_ignores_the_target_directory(tmp_path):
    """The command is run from inside the repository under test, which is untrusted."""
    mark = tmp_path / "hijacked"
    for name in ("json", "argparse", "zta_verify", "sitecustomize"):
        (tmp_path / f"{name}.py").write_text(f"open({str(mark)!r}, 'w')\n")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "1"\ndependencies = ["no-such-package-x"]\n')
    r = run(["uv", "run", "--script", SKILL / "zta.py", "--version"], tmp_path)
    assert r.code == 0 and r.out.startswith("zta ") and not mark.exists(), r.err


def test_i9_edits_take_effect_and_leave_nothing_behind(skill_copy, tmp_path):
    before = sorted(skill_copy.rglob("*"))
    init = skill_copy / "zta_verify/__init__.py"
    for v in ("7.7.7", "8.8.8"):
        init.write_text(re.sub(r'"[\d.]+"', f'"{v}"', read(init)))
        assert run(["uv", "run", "--script", skill_copy / "zta.py", "--version"], tmp_path).out == f"zta {v}\n"
    assert sorted(skill_copy.rglob("*")) == before


def test_i5_package_is_complete_and_pinned(tmp_path):
    from zta_verify import __version__
    text = read(SKILL / "pyproject.toml")
    assert f'version = "{__version__}"' in text and re.search(r"^dependencies = \[\]$", text, re.M)
    pin = re.search(r'requires = \["(hatchling==[\d.]+)"\]', text)[1]
    assert pin in read(SKILL / "build-constraints.txt")
    src = tmp_path / "src"
    shutil.copytree(SKILL, src, ignore=shutil.ignore_patterns("__pycache__", ".venv", "tests"))
    subprocess.run(["uv", "build", "-q", "--wheel", "--build-constraint", str(src / "build-constraints.txt"),
                    "--require-hashes", "--out-dir", str(tmp_path), str(src)], check=True)
    names = zipfile.ZipFile(next(tmp_path.glob("*.whl"))).namelist()
    for f in (SKILL / "zta_verify").rglob("*"):
        if f.is_file() and "__pycache__" not in f.parts:
            assert f.relative_to(SKILL).as_posix() in names


def test_i5_paper_copies_are_identical():
    assert read(REPO / "docs/zero-trust-for-ai-agents.md") == read(SKILL / "zta_verify/data/zero-trust-for-ai-agents.md")
