"""Cross-platform behaviour (issues 51 to 55, here x2 to x6): Windows, macOS and Linux alike."""
import ast
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import REPO, SKILL, SKIPS, in_shell, only, run, shell_script
from asvs_verify import hostos

SKILL_MD = (SKILL / "SKILL.md").read_text(encoding="utf-8")
LAUNCHER = SKILL / "asvs.py"
WINDOWS = os.name == "nt"


def git(cwd, *args):
    r = run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args], cwd)
    assert r.code == 0, r.err
    return r.out.strip()


def cli(*args, cwd, **env):
    """The documented command: isolated Python, run from a directory of our choice."""
    return run([sys.executable, "-I", LAUNCHER, *args], cwd, **env)


# --- x2: line endings ----------------------------------------------------

def windows_checkout(src, tmp_path):
    """Commit a directory, then clone it the way Git for Windows does by default."""
    git(src, "init", "-q")
    git(src, "add", "-A", "-f")
    git(src, "commit", "-q", "-m", "x")
    git(tmp_path, "clone", "-q", "-c", "core.autocrlf=true", str(src), "clone")
    return tmp_path / "clone"


def test_x2_vendored_skill_survives_a_windows_checkout(tmp_path):
    src = tmp_path / "other-project"
    shutil.copytree(SKILL, src / "tools/skill", ignore=shutil.ignore_patterns("__pycache__", ".venv", ".pytest_cache"))
    (src / "plain.txt").write_bytes(b"a\nb\n")
    clone = windows_checkout(src, tmp_path)
    assert (clone / "plain.txt").read_bytes() == b"a\r\nb\r\n", "control: this clone does convert line endings"
    r = run([sys.executable, "-I", clone / "tools/skill/asvs.py", "stats"], tmp_path)
    assert r.code == 0, r.err
    changed = [p for p in (src / "tools").rglob("*") if p.is_file() and p.read_bytes() != (clone / p.relative_to(src)).read_bytes()]
    assert not changed


# --- x3: locking ---------------------------------------------------------

HOLD = """
import sys
sys.path.insert(0, sys.argv[1])
from asvs_verify import hostos
with hostos.exclusive(sys.argv[2]):
    print("held", flush=True)
    sys.stdin.read()
"""


def holder(path):
    p = subprocess.Popen([sys.executable, "-c", HOLD, str(SKILL), str(path)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline() == "held\n"
    return p


def start_set(path):
    return subprocess.Popen([sys.executable, "-I", str(LAUNCHER), *set_args(path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def test_x3_set_waits_for_the_lock(make):
    c = make()
    with holder(c.path) as other:
        p = start_set(c.path)
        with pytest.raises(subprocess.TimeoutExpired):
            p.wait(timeout=2)
        assert verdict(c.path) == "NEEDS-EVIDENCE"
        other.communicate()
    assert p.wait(timeout=30) == 0 and verdict(c.path) == "PASS"


def test_x3_a_killed_holder_does_not_block(make):
    c = make()
    with holder(c.path) as other:
        other.kill()
    assert start_set(c.path).wait(timeout=30) == 0 and verdict(c.path) == "PASS"


def test_x3_a_file_being_replaced_is_waited_for(make):
    """Imitates a Windows disk seen from WSL, where a replaced file is briefly missing."""
    c = make()
    aside = c.path.with_suffix(".aside")
    c.path.rename(aside)
    p = start_set(c.path)
    time.sleep(0.3)
    aside.rename(c.path)
    assert p.wait(timeout=30) == 0 and verdict(c.path) == "PASS"


def test_x3_missing_checklist_is_an_error(tmp_path):
    cli(*set_args(tmp_path / "none.json"), cwd=tmp_path).fails("cannot update checklist")
    assert list(tmp_path.iterdir()) == []


def test_x3_leaves_no_files_beside_the_checklist(make):
    c = make()
    before = sorted(p.name for p in c.path.parent.iterdir())
    assert start_set(c.path).wait(timeout=30) == 0
    assert sorted(p.name for p in c.path.parent.iterdir()) == before


@only(WINDOWS, "test_x3_open_file_on_windows")
def test_x3_open_file_on_windows(make, tmp_path):
    c = make()
    before = c.path.read_bytes()
    with open(c.path, "rb"):
        r = cli(*set_args(c.path), cwd=tmp_path).fails("cannot")
    assert c.path.read_bytes() == before, r.err
    assert start_set(c.path).wait(timeout=30) == 0


def test_x3_unusual_paths(make, tmp_path):
    folder = tmp_path / "a b \u00e9\u4e2d"
    folder.mkdir()
    path = folder / "my list.json"
    shutil.copy(make().path, path)
    assert start_set(path).wait(timeout=30) == 0 and verdict(path) == "PASS"


# --- x4: plain Python ----------------------------------------------------

def test_x4_old_python_is_refused_in_one_line(tmp_path):
    ast.parse(LAUNCHER.read_text(encoding="utf-8"), feature_version=(3, 7))
    fake = "import runpy, sys; sys.version_info = (3, 9, 6); runpy.run_path(sys.argv[1], run_name='__main__')"
    r = run([sys.executable, "-c", fake, LAUNCHER, "--version"], tmp_path)
    r.fails("needs Python 3.10 or later; this is 3.9")


def test_x4_no_temporary_directory_is_explained(repo, tmp_path):
    fake = ("import runpy, sys, tempfile; tempfile.tempdir = sys.argv.pop(1); sys.argv.pop(0);"
            "runpy.run_path(sys.argv[0], run_name='__main__')")
    r = run([sys.executable, "-c", fake, tmp_path / "missing", LAUNCHER, *read_git_args(repo)], tmp_path)
    r.fails("temporary directory", "TMPDIR")


# --- x5: untrusted repositories ------------------------------------------

@pytest.fixture
def repo(tmp_path):
    d = tmp_path / "app"
    d.mkdir()
    git(d, "init", "-q")
    (d / "a.py").write_bytes(b"x = 1\ny = 2\n")
    git(d, "add", ".")
    git(d, "commit", "-q", "-m", "one")
    return d


def plant_git(folder):
    """A program called git that is not git."""
    if WINDOWS:
        shutil.copy(shutil.which("whoami"), folder / "git.exe")
        (folder / "git.cmd").write_text("@echo planted\n")
    else:
        (folder / "git").write_text("#!/bin/sh\necho planted\n")
        (folder / "git").chmod(0o755)


@pytest.mark.parametrize("where", ["target", "subdirectory", "current directory", "relative entry"])
def test_x5_planted_git_never_runs(repo, tmp_path, where):
    cwd = repo
    if where == "relative entry":
        cwd = tmp_path / "elsewhere"
        (cwd / "tools").mkdir(parents=True)
        plant_git(cwd / "tools")
        extra = ["tools"]
    elif where == "subdirectory":
        (repo / "bin").mkdir()
        plant_git(repo / "bin")
        extra = [str(repo / "bin")]
    elif where == "target":
        plant_git(repo)
        extra = [".", "", str(repo)]
    else:
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()
        plant_git(cwd)
        extra = [".", str(cwd)]
    path = os.pathsep.join([*extra, os.environ["PATH"]])
    # Control: started by name with this PATH, the planted program is what runs.
    control = run([shutil.which("git", path=str({"subdirectory": repo / "bin", "relative entry": cwd / "tools"}.get(where, cwd))), "--version"], cwd)
    assert "git version" not in control.out
    r = cli(*read_git_args(repo), cwd=cwd, PATH=path)
    assert r.code == 0 and git(repo, "rev-parse", "HEAD") in commit_seen(r, tmp_path), (r.out, r.err)


def test_x5_no_git_is_an_error_not_a_guess(repo, tmp_path):
    cli(*read_git_args(repo), cwd=tmp_path, PATH=str(tmp_path)).fails("git is not installed")


def test_x5_foreign_owner_is_explained(repo):
    from asvs_verify.errors import AsvsError
    from asvs_verify.gitstate import _git
    env = {**os.environ, "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    with pytest.raises(AsvsError, match="safe.directory"):
        _git(["rev-parse", "HEAD"], env, repo)


def test_x5_link_detection(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real", target_is_directory=True)
    assert hostos.is_link(tmp_path / "link") and not hostos.is_link(tmp_path / "real")


MOUNTS = r"""/dev/sdc / ext4 rw,relatime 0 0
C:\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\134;uid=0;gid=0;symlinkroot=/mnt/ 0 0
D:\134 /mnt/d 9p rw,noatime,aname=drvfs;path=D:\134;metadata;uid=0 0 0
host /vm 9p rw,trans=virtio 0 0
E:\134 /mnt/my\040disk drvfs rw 0 0
"""


@pytest.mark.parametrize("folder, keeps", [("/home/x", True), ("/mnt/c/app", False), ("/mnt/c", False), ("/mnt/cd", True),
                                           ("/mnt/d/app", True), ("/vm/app", True), ("/mnt/my disk/a", False)])
def test_x5_disks_without_file_modes(tmp_path, folder, keeps):
    if not WINDOWS:
        (tmp_path / "mounts").write_text(MOUNTS)
        assert hostos.keeps_file_modes(folder, tmp_path / "mounts") is keeps
    assert hostos.keeps_file_modes(tmp_path, tmp_path / "no such file") is not WINDOWS


def test_x5_target_cannot_hide_a_mode_change(repo):
    from asvs_verify.gitstate import git_state
    assert git_state(repo)[1] is False
    if hostos.keeps_file_modes(repo):
        (repo / ".git/HEAD").chmod(0o755)
        (repo / "a.py").chmod(0o755)
        assert git_state(repo)[1] is True


@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
def test_x5_target_cannot_hide_a_change_with_index_flags(repo, flag):
    from asvs_verify.gitstate import git_state
    git(repo, "update-index", flag, "a.py")
    assert git_state(repo)[1] is False
    before = (repo / ".git/index").read_bytes()
    (repo / "a.py").write_bytes(b"x = 9\ny = 2\n")
    assert git(repo, "status", "--porcelain") == "", "control: git itself is fooled"
    assert git_state(repo)[1] is True and (repo / ".git/index").read_bytes() == before


@only(not WINDOWS, "test_x5_target_cannot_hide_a_change_with_forged_times")
def test_x5_target_cannot_hide_a_change_with_forged_times(repo):
    """Git's cached times can match a changed file: by forgery, or if it changed within the same second."""
    from asvs_verify.gitstate import git_state
    git(repo, "update-index", "--assume-unchanged", "a.py")
    (repo / "a.py").write_bytes(b"x = 9\ny = 2\n")
    st, index = (repo / "a.py").stat(), repo / ".git/index"
    raw = bytearray(index.read_bytes()[:-20])
    raw[12:28] = struct.pack(">4I", *divmod(st.st_ctime_ns, 10**9), *divmod(st.st_mtime_ns, 10**9))
    index.write_bytes(raw + hashlib.sha1(raw).digest())
    os.utime(index, (st.st_mtime + 5, st.st_mtime + 5))
    git(repo, "update-index", "--no-assume-unchanged", "a.py")
    os.utime(index, (st.st_mtime + 5, st.st_mtime + 5))
    assert git(repo, "diff-files", "--name-only") == "", "control: without the mark, git is still fooled"
    git(repo, "update-index", "--assume-unchanged", "a.py")
    assert git_state(repo)[1] is True


def test_x5_files_left_out_by_a_sparse_checkout_are_not_changes(repo):
    from asvs_verify.gitstate import git_state
    git(repo, "update-index", "--skip-worktree", "a.py")
    (repo / "a.py").unlink()
    assert git_state(repo)[1] is False


@pytest.mark.parametrize("damage", ["shared index", "index", "head"])
def test_x5_damaged_git_directory_is_one_error(repo, tmp_path, damage):
    if damage == "shared index":
        (repo / ".git/sharedindex.x").mkdir()
    elif damage == "index":
        (repo / ".git/index").unlink()
        (repo / ".git/index").mkdir()
    else:
        (repo / ".git/HEAD").write_text("garbage\n")
    # The error names the target, not the user's own checklist.
    cli(*read_git_args(repo), cwd=tmp_path).fails(*([] if damage == "head" else ["target's git directory"]))


@pytest.mark.parametrize("name", ["NUL", "nul.txt", "a/CON", "com1.log", "a.py:secret", "C:x.py", "LPT9", "aux ", "COM\u00b9"])
def test_x5_special_names_are_recognised(name):
    assert hostos.is_special_windows_path(name)


@pytest.mark.parametrize("name", ["a.py", "src/null.py", "console/x", "com10.txt", "auxiliary.md", ".env"])
def test_x5_ordinary_names_are_not_special(name):
    assert not hostos.is_special_windows_path(name)


def test_x5_os_module_is_the_same_in_both_skills():
    ours, other = SKILL / "asvs_verify/hostos.py", SKILL.parent / "zero-trust-agents/zta_verify/hostos.py"
    assert not other.exists() or ours.read_bytes() == other.read_bytes()


# --- x6: SKILL.md in any harness and shell -------------------------------

SHELLS = ["bash", "pwsh", "powershell"]


def examples():
    """Every documented command line except the one that defines the short name."""
    blocks = re.findall(r"```bash\n(.*?)```", SKILL_MD, re.S)
    return [ln for b in blocks for ln in b.splitlines() if ln.startswith("asvs ")]


def test_x6_portable_text():
    blocks = re.findall(r"```(\w*)\n(.*?)```", SKILL_MD, re.S)
    assert blocks and {lang for lang, _ in blocks} == {"bash"}
    for _, code in blocks:
        for line in code.splitlines():
            assert not line or re.match(r"(asvs |python3 -I )", line), line
            assert not re.search(r"\\$|`|\$|<<|&&|\|\||\s>", line), f"not the same in every shell: {line}"
    assert not re.search(r"(?i)claude code|codex|opencode|CLAUDE_|\.claude/|\.agents/|AskUserQuestion", SKILL_MD)
    head = SKILL_MD.split("---")[1]
    assert re.findall(r"^(\w[\w-]*):", head, re.M) == ["name", "description"]
    name = re.search(r"^name: (.+)$", head, re.M)[1]
    assert name == SKILL.name or SKILL.name in ("s", "skill")
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name)


def test_x6_consent_does_not_rely_on_the_harness():
    text = " ".join(SKILL_MD.split())
    for want in ("wait for the engineer to approve that command", "**end your turn**", "checking whether a port is open", "If no checklist can be saved, give no result", "in a message sent after you asked", "is not approval", "If nobody can answer, the answer is no"):
        assert want in text, want
    # The description is in context even if the rest of the skill cannot be read.
    head = next(ln for ln in SKILL_MD.splitlines() if ln.startswith("description:"))
    assert "Never run a third-party scanner or contact a host until the engineer has approved the exact command." in head

def test_x6_only_the_named_command_uses_the_network():
    """The approval rule says so, so it must stay true."""
    found = [(p.name, ln.strip()) for p in (SKILL / "asvs_verify").glob("*.py") for ln in p.read_text(encoding="utf-8").splitlines()
             if re.search(r"import .*(urllib|http|socket|ssl|ftplib|asyncio)|(from|import) (urllib|http|socket)|urlopen\(", ln)]
    assert found == [("cli.py", "import urllib.request"), ("cli.py", "with urllib.request.urlopen(url, timeout=30) as r:      # pinned https URL")]
    assert "except `verify-data --upstream`, its only command that uses the network" in " ".join(SKILL_MD.split())


# --- specific to asvs ----------------------------------------------------

def set_args(path):
    return ["set", "V12.1.1", "--checklist", str(path), "--verdict", "PASS", "--kind", "command", "--ref", "check",
            "--excerpt", "ok 1", "--tool", "t", "--tool-version", "1"]


def verdict(path):
    return json.loads(path.read_bytes())["requirements"][0]["verdict"]


def read_git_args(target):
    return ["scaffold", "--level", "L1", "--chapter", "V12", "--target", "t", "--assessor", "a", "--target-dir", str(target)]


def commit_seen(result, _tmp_path):
    return result.out


def test_x2_worked_example_survives_a_windows_checkout(tmp_path):
    src = tmp_path / "repo"
    shutil.copytree(REPO / "docs/security", src / "docs/security")
    shutil.copy(REPO / ".gitattributes", src)
    clone = windows_checkout(src, tmp_path)
    r = cli("report", "--checklist", clone / "docs/security/example-v12/checklist.json", cwd=tmp_path)
    assert r.code == 1 and "RESULT: NON-CONFORMANT" in r.out, r.out


def test_x2_converted_dataset_is_still_refused(tmp_path):
    skill = tmp_path / "s"
    shutil.copytree(SKILL, skill, ignore=shutil.ignore_patterns("__pycache__", ".venv", "tests"))
    data = skill / "asvs_verify/data/asvs-5.0.0.json"
    data.write_bytes(data.read_bytes().replace(b"\n", b"\r\n"))
    run([sys.executable, "-I", skill / "asvs.py", "stats"], tmp_path).fails("integrity failure")


def test_x2_output_has_no_carriage_returns(passing, tmp_path):
    passing.report()
    cli("render", "--full", "--checklist", passing.path, "--out", tmp_path / "r.md", cwd=tmp_path)
    cli(*set_args(passing.path), cwd=tmp_path)
    cli("scaffold", "--level", "L1", "--target", "t", "--assessor", "a", "--commit", "a" * 40, "--out", tmp_path / "s.json",
        cwd=tmp_path)
    for f in ("r.md", "s.json", passing.path.name):
        data = (tmp_path / f).read_bytes()
        assert data and b"\r" not in data, f
    out = subprocess.run([sys.executable, "-I", LAUNCHER, "report", "--checklist", passing.path], capture_output=True).stdout
    assert b"RESULT" in out and b"\r" not in out


def test_x4_whole_workflow_without_uv(repo, tmp_path):
    env, c = {"PATH": str(Path(shutil.which("git")).parent)}, tmp_path / "c.json"
    assert shutil.which("uv", path=env["PATH"]) is None or not WINDOWS and env["PATH"] == "/opt/homebrew/bin"
    assert cli(*read_git_args(repo), "--out", c, cwd=repo, **env).code == 0
    assert cli("set", "V12.1.1", "--checklist", c, "--target-dir", repo, "--verdict", "PASS", "--kind", "file_line",
               "--ref", "a.py:1", "--excerpt", "x = 1", cwd=repo, **env).code == 0
    assert "RESULT: INCOMPLETE" in cli("report", "--checklist", c, "--target-dir", repo, cwd=repo, **env).out
    assert cli("render", "--checklist", c, cwd=repo, **env).code == 0
    assert git(repo, "status", "--porcelain", "--ignored") == ""


def cite(repo, c, ref):
    return cli("set", "V12.1.1", "--checklist", c.path, "--target-dir", repo, "--verdict", "PASS", "--kind", "file_line",
               "--ref", ref, "--excerpt", "x = 1", cwd=repo)


@pytest.mark.parametrize("ref", ["C:\\a.py:1", "C:a.py:1", "\\\\host\\share\\a.py:1", "//host/share/a.py:1", "..\\a.py:1",
                                 "\\a.py:1"])
def test_x5_paths_outside_the_target_are_refused(repo, make, ref):
    cite(repo, make(), ref).fails("ref")


@only(WINDOWS, "test_x5_windows_paths")
def test_x5_windows_paths(repo, make):
    (repo / "sub").mkdir()
    shutil.copy(repo / "a.py", repo / "sub/b.py")
    c = make()
    assert cite(repo, c, "sub\\b.py:1").code == 0
    assert json.loads(c.path.read_bytes())["requirements"][0]["evidence"][0]["ref"] == "sub/b.py:1"
    for ref in ("NUL:1", "a.py::$DATA:1", "a.py:hidden:1", "sub/CON:1"):
        cite(repo, c, ref).fails("ref")


@only(WINDOWS, "test_x5_junction")
def test_x5_junction(repo, make, tmp_path):
    (tmp_path / "outside").mkdir()
    shutil.copy(repo / "a.py", tmp_path / "outside/a.py")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(repo / "j"), str(tmp_path / "outside")], check=True, capture_output=True)
    assert (repo / "j/a.py").is_file() and hostos.is_link(repo / "j")
    cite(repo, make(), "j/a.py:1").fails("inside the target")


def test_x5_long_paths_are_handled_or_explained(repo, make):
    deep = "/".join(["d" * 50] * 6)
    try:
        (repo / deep).mkdir(parents=True)
        shutil.copy(repo / "a.py", repo / deep / "a.py")
    except OSError:
        cite(repo, make(), f"{deep}/a.py:1").fails()
    else:
        assert cite(repo, make(), f"{deep}/a.py:1").code == 0


@pytest.mark.parametrize("shell", SHELLS)
def test_x6_documented_commands_run_in_every_shell(shell, repo, tmp_path):
    if not shutil.which(shell):
        pytest.skip(SKIPS["test_x6_documented_commands_run_in_every_shell"])
    (repo / "src").mkdir()
    (repo / "src/auth.py").write_text("#\n" * 41 + "MIN_PASSWORD_LENGTH = 12\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "auth")
    repo.rename(tmp_path / "acme-api")
    (tmp_path / "out.txt").write_text('no "breached" check found\n')
    lines = [in_shell(shell, ln.split("  #")[0], SKILL, "asvs.py").replace("/path/asvs.json", "asvs.json") for ln in examples()]
    assert len(lines) == 9
    r = run(shell_script(shell, lines), tmp_path)
    assert "error" not in r.err.lower(), r.err
    rows = {x["id"]: x for x in json.loads((tmp_path / "asvs.json").read_bytes())["requirements"]}
    assert {i.split(".")[0] for i in rows} == {"V6", "V7"}
    assert rows["V6.2.1"]["evidence"][0]["excerpt"] == "MIN_PASSWORD_LENGTH = 12"
    assert rows["V6.2.4"]["verdict"] == "FAIL" and '"breached"' in rows["V6.2.4"]["evidence"][0]["excerpt"]
    assert "RESULT: NON-CONFORMANT" in r.out or "RESULT: INCOMPLETE" in r.out
    assert (tmp_path / "report.md").is_file() and (tmp_path / "report-full.md").is_file()
