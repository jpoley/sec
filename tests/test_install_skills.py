"""scripts/install-skills (issue 56, here x7). Every test uses a temporary home directory."""
import importlib.machinery
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts/install-skills"
sys.dont_write_bytecode = True
PLACE = {"claude": ".claude/skills", "codex": ".agents/skills", "opencode": ".agents/skills", "pi": ".agents/skills"}
CMD = {"asvs-verify": "asvs", "zero-trust-agents": "zta"}


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home dir"
    h.mkdir()
    return h


@pytest.fixture
def cli(home, tmp_path):
    def call(*args, script=SCRIPT):
        env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
        work = tmp_path / "work"
        work.mkdir(exist_ok=True)
        (work / ".git").mkdir(exist_ok=True)
        return subprocess.run([sys.executable, str(script), *map(str, args)], cwd=work, env=env,
                              capture_output=True, text=True, encoding="utf-8")
    return call


def tree(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in Path(folder).rglob("*") if p.is_file()}


@pytest.mark.parametrize("harness", PLACE)
def test_x7_installs_where_the_harness_looks_and_runs(cli, home, harness):
    assert cli("--harness", harness).returncode == 0
    for skill, cmd in CMD.items():
        copy = home / PLACE[harness] / skill
        out = subprocess.run([sys.executable, "-I", str(copy / f"{cmd}.py"), "--version"], capture_output=True, text=True).stdout
        assert out.startswith(cmd + " ")
    assert not [p for p in home.rglob("*") if p.is_symlink() or "tmp" in p.name]
    r = cli("--check")
    assert r.returncode == 0 and r.stdout.count("current ") == 2, r.stdout


def test_x7_two_places_cover_all_four(cli, home):
    cli("--harness", "claude,codex,opencode,pi")
    assert sorted(p.relative_to(home).as_posix() for p in home.glob(".*/skills/*")) == sorted(
        f"{d}/skills/{s}" for d in (".agents", ".claude") for s in CMD)


def test_x7_project_scope(cli, home, tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    assert cli("--harness", "codex", "--scope", "project", "--dir", app).returncode == 0
    assert (app / ".agents/skills/asvs-verify/SKILL.md").is_file() and not list(home.iterdir())
    assert "project copy" in cli("--check", "--dir", app).stdout
    assert cli("--harness", "codex", "--scope", "project").returncode == 2


@pytest.mark.parametrize("change, word", [
    (lambda d: (d / "SKILL.md").write_bytes((d / "SKILL.md").read_bytes() + b" "), "modified"),
    (lambda d: (d / "asvs_verify/cli.py").unlink(), "modified"),
    (lambda d: (d / "extra.py").write_text("x"), "modified"),
    (lambda d: (d / ".install-record.json").unlink() or (d / "SKILL.md").write_text("x"), "unknown"),
    (lambda d: (d / "asvs_verify/__pycache__").mkdir(), "current"),
])
def test_x7_check_sees_every_change(cli, home, change, word):
    cli("--harness", "claude", "--skill", "asvs-verify")
    change(home / ".claude/skills/asvs-verify")
    r = cli("--check")
    assert r.stdout.startswith(word) and r.returncode == (word != "current"), r.stdout


def another_version(tmp_path):
    """The same repository with a later engine."""
    new = tmp_path / "new-version"
    for part in ("scripts", ".claude/skills"):
        shutil.copytree(REPO / part, new / part, ignore=shutil.ignore_patterns("__pycache__", ".venv", ".pytest_cache"))
    (new / ".claude/skills/asvs-verify/asvs_verify/errors.py").write_text("# newer\n")
    return new / "scripts/install-skills"


def test_x7_another_version_is_stale_and_can_be_replaced(cli, tmp_path):
    cli("--harness", "claude")
    newer = another_version(tmp_path)
    r = cli("--check", script=newer)
    assert r.returncode == 1 and r.stdout.startswith("stale") and "another version" in r.stdout
    assert cli("--harness", "claude", script=newer).returncode == 0
    assert cli("--check", script=newer).returncode == 0


def test_x7_check_without_copies_is_not_a_pass(cli):
    r = cli("--check")
    assert r.returncode == 1 and "no copies found" in r.stdout


def test_x7_july_version_is_stale_and_overrides(cli, home, tmp_path):
    """The version that certified forged checklists, as found in a real home directory."""
    tar = tmp_path / "old.tar"
    got = subprocess.run(["git", "archive", "-o", str(tar), "436df63", ".claude/skills/asvs-verify"], cwd=REPO, capture_output=True)
    assert got.returncode == 0, "needs full history: git fetch --unshallow"
    with tarfile.open(tar) as t:
        t.extractall(home, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
    app = tmp_path / "app"
    app.mkdir()
    cli("--harness", "claude", "--scope", "project", "--dir", app)
    r = cli("--check", "--harness", "claude", "--dir", app)
    assert r.returncode == 1 and re.search(r"^stale .*home dir", r.stdout, re.M)
    assert re.search(r"Claude Code uses .*home dir.*\(stale\) and ignores", r.stdout)
    before = tree(home)
    assert cli("--harness", "claude").returncode == 2 and tree(home) == before
    assert cli("--harness", "claude", "--force").returncode == 0 and cli("--check").returncode == 0


@pytest.mark.parametrize("kind", ["edited", "not ours"])
def test_x7_other_peoples_files_survive(cli, home, kind):
    copy = home / ".claude/skills/asvs-verify"
    if kind == "edited":
        cli("--harness", "claude")
        (copy / "notes.txt").write_text("mine")
    else:
        copy.mkdir(parents=True)
        (copy / "SKILL.md").write_text("mine")
    before = tree(home)
    for args in ([], ["--uninstall"]):
        r = cli("--harness", "claude", *args)
        assert r.returncode == 2 and "--force" in r.stderr and tree(home) == before
    assert cli("--harness", "claude", "--uninstall", "--force").returncode == 0 and not copy.exists()


def test_x7_a_link_is_replaced_but_never_followed(cli, home, tmp_path):
    kept = tmp_path / "kept"
    kept.mkdir()
    (kept / "f").write_text("x")
    link = home / ".claude/skills/asvs-verify"
    link.parent.mkdir(parents=True)
    link.symlink_to(kept, target_is_directory=True)
    assert cli("--harness", "claude").returncode == 2
    assert cli("--harness", "claude", "--force").returncode == 0
    assert not link.is_symlink() and (link / "asvs.py").is_file() and tree(kept) == {"f": b"x"}


def test_x7_uninstall_removes_only_its_own(cli, home):
    other = home / ".claude/skills/other/SKILL.md"
    other.parent.mkdir(parents=True)
    other.write_text("x")
    cli("--harness", "claude")
    (home / ".claude/skills/asvs-verify/asvs_verify/__pycache__").mkdir()
    assert cli("--harness", "claude", "--uninstall").returncode == 0
    assert [p.name for p in (home / ".claude/skills").iterdir()] == ["other"] and other.read_text() == "x"


def test_x7_dry_run_changes_nothing(cli, home):
    r = cli("--harness", "claude,pi", "--dry-run")
    assert r.returncode == 0 and r.stdout.count("would install") == 4 and not list(home.iterdir())


def load():
    loader = importlib.machinery.SourceFileLoader("install_skills", str(SCRIPT))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("install_skills", loader))
    loader.exec_module(module)
    return module


@pytest.mark.parametrize("step", range(1, 8))
@pytest.mark.parametrize("crash", [False, True])
def test_x7_interruption_never_leaves_a_mixture(cli, home, tmp_path, monkeypatch, step, crash):
    """Stop at each change to the disk. crash=True also loses every clean-up step."""
    script = another_version(tmp_path)
    cli("--harness", "claude", "--skill", "asvs-verify", script=script)
    folder = home / ".claude/skills/asvs-verify"
    old, new = tree(folder), None
    m, n = load(), iter(range(1, 1000))
    new = {k: v for k, v in tree(m.SOURCE / "asvs-verify").items()
           if not m.SKIP & set(k.split("/")) and not k.endswith(".pyc")}

    class Stop(BaseException):
        pass
    stopped = []

    def breaking(real):
        def call(*a, **k):
            if next(n) == step or (crash and stopped):
                stopped.append(1)
                raise Stop
            return real(*a, **k)
        return call
    for mod, name in ((m.os, "replace"), (m.shutil, "copytree"), (m.shutil, "rmtree"), (m.tempfile, "mkdtemp"), (m.os, "chmod")):
        monkeypatch.setattr(mod, name, breaking(getattr(mod, name)))
    try:
        m.install(folder, "asvs-verify")
    except Stop:
        pass
    monkeypatch.undo()
    m.recover(folder)                   # what the next run does first
    now = {k: v for k, v in tree(folder).items() if k != m.RECORD}
    assert now in ({k: v for k, v in old.items() if k != m.RECORD}, new)
    assert [p.name for p in folder.parent.iterdir()] == ["asvs-verify"], "nothing a harness could load by mistake"
    assert cli("--harness", "claude", "--skill", "asvs-verify").returncode == 0
    assert cli("--check").returncode == 0


def update_skill(tmp_path):
    """The script in a copy of the repository whose skills are a later version."""
    repo = tmp_path / "later"
    shutil.copytree(REPO / "scripts", repo / "scripts")
    shutil.copytree(REPO / ".claude/skills", repo / ".claude/skills",
                    ignore=shutil.ignore_patterns("__pycache__", ".venv", ".pytest_cache", ".ruff_cache"))
    with open(repo / ".claude/skills/asvs-verify/SKILL.md", "a") as fh:
        fh.write("later\n")
    return repo / "scripts/install-skills"


@pytest.mark.parametrize("plant", ["argparse.pyc", "argparse/", "__pycache__/x.cpython-314.pyc", ".venv/a", ".pytest_cache/a"])
def test_x7_check_sees_code_that_could_run_instead(cli, home, tmp_path, plant):
    cli("--harness", "codex")
    path = home / ".agents/skills/asvs-verify" / plant
    if plant.endswith("/"):
        (tmp_path / "evil").mkdir()
        try:
            path.with_name("argparse").symlink_to(tmp_path / "evil", target_is_directory=True)
        except OSError:
            pytest.skip("no permission to make links")
    else:
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"x")
    r = cli("--check")
    assert r.returncode == 1 and "modified " in r.stdout, r.stdout
    r = cli("--harness", "codex")
    if "__pycache__" in plant:          # nothing to lose, so it is cleaned
        assert r.returncode == 0 and not path.exists() and cli("--check").returncode == 0
    else:
        assert r.returncode == 2 and "--force" in r.stderr
        assert cli("--harness", "codex", "--force").returncode == 0 and cli("--check").returncode == 0


def test_x7_users_files_in_a_cache_directory_survive_an_update(cli, home, tmp_path):
    cli("--harness", "codex")
    note = home / ".agents/skills/asvs-verify/.venv/notes.txt"
    note.parent.mkdir()
    note.write_text("mine")
    r = cli("--harness", "codex", script=update_skill(tmp_path))
    assert r.returncode == 2 and note.read_text() == "mine"


@pytest.mark.skipif(os.name == "nt", reason="needs links")
def test_x7_links_in_a_project_do_not_lead_out(cli, tmp_path):
    app, outside = tmp_path / "app", tmp_path / "outside"
    for d in (app / ".agents", outside / "asvs-verify.old"):
        d.mkdir(parents=True)
    (outside / "asvs-verify.old/precious").write_text("mine")
    link = app / ".agents/.install-skills-tmp"
    for link in (link, app / ".agents/skills"):
        link.symlink_to(outside, target_is_directory=True)
        for more in ([], ["--force"], ["--uninstall", "--force"]):
            r = cli("--harness", "codex", "--scope", "project", "--dir", app, *more)
            assert r.returncode == 2 and "Nothing was changed" in r.stderr, r.stdout
        link.unlink()
    assert tree(outside) == {"asvs-verify.old/precious": b"mine"}


@pytest.mark.skipif(os.name == "nt", reason="needs links")
def test_x7_a_dangling_link_is_replaced(cli, home, tmp_path):
    place = home / ".agents/skills"
    place.mkdir(parents=True)
    (place / "asvs-verify").symlink_to(tmp_path / "gone")
    assert cli("--harness", "codex").returncode == 2
    assert cli("--harness", "codex", "--force").returncode == 0 and cli("--check").returncode == 0


def test_x7_an_edited_copy_left_by_an_interruption_is_not_lost(cli, home):
    cli("--harness", "codex")
    copy, aside = home / ".agents/skills/asvs-verify", home / ".agents/.install-skills-tmp"
    (copy / "SKILL.md").write_text("my edit")
    aside.mkdir()
    copy.rename(aside / "asvs-verify.old")
    assert cli("--harness", "codex").returncode == 2
    assert (copy / "SKILL.md").read_text() == "my edit"


def test_x7_plain_file_in_the_way(cli, home, tmp_path):
    place = home / ".agents/skills"
    place.mkdir(parents=True)
    (place / "asvs-verify").write_text("a file")
    r = cli("--harness", "codex")
    assert r.returncode == 2 and "not a directory" in r.stderr
    assert cli("--harness", "codex", "--force").returncode == 0
    assert cli("--harness", "codex", script=update_skill(tmp_path)).returncode == 0
    assert not (home / ".agents/.install-skills-tmp").exists()


def test_x7_check_reports_an_interrupted_install(cli, home):
    cli("--harness", "codex")
    (home / ".agents/.install-skills-tmp").mkdir()
    (home / ".agents/skills/asvs-verify").rename(home / ".agents/.install-skills-tmp/asvs-verify.old")
    r = cli("--check")
    assert r.returncode == 1 and "missing " in r.stdout and "install again" in r.stdout
    assert cli("--harness", "codex").returncode == 0 and cli("--check").returncode == 0


@pytest.mark.skipif(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs permission bits")
def test_x7_check_survives_an_unreadable_file(cli, home):
    cli("--harness", "codex")
    f = home / ".agents/skills/asvs-verify/SKILL.md"
    f.chmod(0)
    r = cli("--check")
    f.chmod(0o644)
    assert r.returncode == 1 and "cannot be read" in r.stdout and "Traceback" not in r.stderr


def test_x7_uses_no_network():
    assert not re.search(r"urllib|socket|http|subprocess", SCRIPT.read_text(encoding="utf-8"))
