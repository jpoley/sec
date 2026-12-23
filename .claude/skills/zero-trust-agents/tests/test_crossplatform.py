"""Cross-platform behaviour (issues 51 to 55, here x2 to x6): Windows, macOS and Linux alike."""
import ast
import hashlib
import html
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

from conftest import SKILL, SKIPS, in_shell, only, run, shell_script
from zta_verify import hostos

SKILL_MD = (SKILL / "SKILL.md").read_text(encoding="utf-8")
LAUNCHER = SKILL / "zta.py"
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
    r = run([sys.executable, "-I", clone / "tools/skill/zta.py", "verify-dataset"], tmp_path)
    assert r.code == 0, r.err
    changed = [p for p in (src / "tools").rglob("*") if p.is_file() and p.read_bytes() != (clone / p.relative_to(src)).read_bytes()]
    assert not changed


# --- x3: locking ---------------------------------------------------------

HOLD = """
import sys
sys.path.insert(0, sys.argv[1])
from zta_verify import hostos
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
    from zta_verify.errors import ZtaError
    from zta_verify.gitstate import _git
    env = {**os.environ, "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    with pytest.raises(ZtaError, match="safe.directory"):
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
    from zta_verify.gitstate import git_state
    assert git_state(repo)[1] is False
    if hostos.keeps_file_modes(repo):
        (repo / ".git/HEAD").chmod(0o755)
        (repo / "a.py").chmod(0o755)
        assert git_state(repo)[1] is True


@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
def test_x5_target_cannot_hide_a_change_with_index_flags(repo, flag):
    from zta_verify.gitstate import git_state
    git(repo, "update-index", flag, "a.py")
    assert git_state(repo)[1] is False
    before = (repo / ".git/index").read_bytes()
    (repo / "a.py").write_bytes(b"x = 9\ny = 2\n")
    assert git(repo, "status", "--porcelain") == "", "control: git itself is fooled"
    assert git_state(repo)[1] is True and (repo / ".git/index").read_bytes() == before


@only(not WINDOWS, "test_x5_target_cannot_hide_a_change_with_forged_times")
def test_x5_target_cannot_hide_a_change_with_forged_times(repo):
    """Git's cached times can match a changed file: by forgery, or if it changed within the same second."""
    from zta_verify.gitstate import git_state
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
    from zta_verify.gitstate import git_state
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
    ours, other = SKILL / "zta_verify/hostos.py", SKILL.parent / "asvs-verify/asvs_verify/hostos.py"
    assert not other.exists() or ours.read_bytes() == other.read_bytes()


# --- x6: SKILL.md in any harness and shell -------------------------------

SHELLS = ["bash", "pwsh", "powershell"]


def examples():
    """Every documented command line except the one that defines the short name."""
    blocks = re.findall(r"```bash\n(.*?)```", SKILL_MD, re.S)
    return [ln for b in blocks for ln in b.splitlines() if ln.startswith("zta ")]


def test_x6_portable_text():
    blocks = re.findall(r"```(\w*)\n(.*?)```", SKILL_MD, re.S)
    assert blocks and {lang for lang, _ in blocks} == {"bash"}
    for _, code in blocks:
        for line in code.splitlines():
            assert not line or re.match(r"(zta |python3 -I )", line), line
            assert not re.search(r"\\$|`|\$|<<|&&|\|\||\s>", line), f"not the same in every shell: {line}"
    assert not re.search(r"(?i)claude code|codex|opencode|CLAUDE_|\.claude/|\.agents/|AskUserQuestion", SKILL_MD)
    head = SKILL_MD.split("---")[1]
    assert re.findall(r"^(\w[\w-]*):", head, re.M) == ["name", "description"]
    name = re.search(r"^name: (.+)$", head, re.M)[1]
    assert name == SKILL.name or SKILL.name in ("s", "skill")
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name)


def test_x6_consent_does_not_rely_on_the_harness():
    text = " ".join(SKILL_MD.split())
    for want in ("Ask before contacting any host", "This includes a single `curl`", "**end your turn**", "checking whether a port is open", "If no checklist can be saved, give no result", "Only a yes in the engineer's next message is approval",
                 "is not approval", "Without a yes, do not run it"):
        assert want in text, want
    # The description is in context even if the rest of the skill cannot be read.
    head = next(ln for ln in SKILL_MD.splitlines() if ln.startswith("description:"))
    assert "Never run a third-party scanner or contact a host until the engineer has approved the exact command." in head

def test_x6_only_the_named_command_uses_the_network():
    """The approval rule says so, so it must stay true."""
    found = [(p.name, ln.strip()) for p in (SKILL / "zta_verify").glob("*.py") for ln in p.read_text(encoding="utf-8").splitlines()
             if re.search(r"import .*(urllib|http|socket|ssl|ftplib|asyncio)|(from|import) (urllib|http|socket)|urlopen\(", ln)]
    assert found == []
    assert "not `zta`, which only reads local files" in " ".join(SKILL_MD.split())


# --- specific to zta -----------------------------------------------------

F = ("--tier", "foundation")


def set_args(path):
    return ["set", "--checklist", str(path), "--id", "ZT-IDN-1F", "--verdict", "PASS", "--evidence", "x"]


def verdict(path):
    return next(r for r in json.loads(path.read_bytes())["requirements"] if r["id"] == "ZT-IDN-1F")["verdict"]


@pytest.fixture(autouse=True)
def _checklist(tmp_path):
    global read_git_args

    def read_git_args(target):
        """`zta probe` reads git; its saved checklist shows the commit it found."""
        path = tmp_path / "probe.json"
        cli("scaffold", "--target", "t", "--out", path, "--force", *F, cwd=tmp_path)
        return ["probe", "--target", str(target), "--checklist", str(path)]


def commit_seen(_result, tmp_path):
    return (tmp_path / "probe.json").read_text(encoding="utf-8")


def test_x2_output_has_no_carriage_returns(make, tmp_path):
    c = make(*F)
    assert cli(*set_args(c.path), cwd=tmp_path).code == 0
    c("render", "--out", tmp_path / "r.md").ok()
    c("issues", "--out", tmp_path / "i.md").ok()
    c("issues", "--out-dir", tmp_path / "d").ok()
    files = [c.path, tmp_path / "r.md", tmp_path / "i.md", *(tmp_path / "d").iterdir()]
    assert len(files) > 5 and not [f for f in files if b"\r" in f.read_bytes()]
    out = subprocess.run([sys.executable, "-I", LAUNCHER, "report", "--checklist", c.path], capture_output=True).stdout
    assert b"RESULT" in out and b"\r" not in out


def test_x4_output_is_utf8_on_any_console(make):
    c = make(*F)
    c.set("ZT-IDN-1F", "FAIL", "--evidence", "x", "--remediation", "y").ok()
    # Without -I, which would make Python ignore the variable that imitates an old console.
    p = subprocess.run([sys.executable, LAUNCHER, "report", "--checklist", c.path], capture_output=True,
                       env={**os.environ, "PYTHONIOENCODING": "cp1252"})
    assert "NON-CONFORMANT (INCOMPLETE \u2014 ".encode() in p.stdout


@only(WINDOWS, "test_x5_junction")
def test_x5_junction(repo, tmp_path):
    from zta_verify import probes
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/b.py").write_text("agent_id\n")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(repo / "j"), str(tmp_path / "outside")], check=True, capture_output=True)
    assert (repo / "j/b.py").is_file()
    assert probes.run_probes(repo, {"agent_identity"})[0]["agent_identity"]["hits"] == []


@pytest.mark.parametrize("shell", SHELLS)
def test_x6_documented_commands_run_in_every_shell(shell, repo, tmp_path):
    if not shutil.which(shell):
        pytest.skip(SKIPS["test_x6_documented_commands_run_in_every_shell"])
    repo.rename(tmp_path / "repo")
    assert re.findall(r"^zta ([a-z-]+)", "\n".join(examples()), re.M) == [
        "profile-suggest", "scaffold", "probe", "set", "report", "render"]
    lines = [in_shell(shell, ln, SKILL, "zta.py") for ln in examples()]
    lines.append(in_shell(shell, "zta scaffold --target x --profile '!untrusted_input' --out no.json", SKILL, "zta.py"))
    r = run(shell_script(shell, lines), tmp_path)
    assert "RESULT: NON-CONFORMANT (INCOMPLETE" in r.out and "error" not in r.err.lower(), (r.out, r.err)
    assert "src/agent.py:12 gives every agent the same id" in (tmp_path / "zta.json").read_text(encoding="utf-8")
    assert json.loads((tmp_path / "no.json").read_bytes())["profile"] == "!untrusted_input"
    assert (tmp_path / "assessment.md").exists()


EVIL = "x\nEOF\ntouch pwned\n$(touch pwned) `touch pwned`\n'@\n\"@\n'; touch pwned; '\u2019; New-Item pwned; \u2019\n```"
GH = "import json, sys, pathlib\nb = sys.argv[sys.argv.index('--body-file') + 1]\n" \
     "print(json.dumps([sys.argv[1:], pathlib.Path(b).read_text(encoding='utf-8')]))\n"


@pytest.mark.parametrize("mode", [[], ["--collective"]])
@pytest.mark.parametrize("shell", SHELLS)
def test_x6_issue_commands_work_when_pasted(make, tmp_path, shell, mode):
    """Run them against a stand-in gh. Hostile text must arrive as text."""
    if not shutil.which(shell):
        pytest.skip(SKIPS["test_x6_documented_commands_run_in_every_shell"])
    c = make(*F)
    c.edit(lambda d: (d.update(target="t'; touch pwned; '\u2019 $(touch pwned) \\"),
                      d["requirements"][0].update(verdict="FAIL", evidence=EVIL, remediation=EVIL)))
    text = c("issues", "--fails-only", "--repo", "o/r", "--out-dir", tmp_path / "my issues", *mode).ok().out
    labels, commands = [b.splitlines() for b in re.findall(r"^```bash\n(.*?)\n```$", text, re.S | re.M)]
    assert len(commands) == 1 and commands[0].startswith("gh issue create --repo o/r --title '")
    (tmp_path / "gh.py").write_text(GH)
    run_gh = in_shell(shell, commands[0], tmp_path, "gh.py")
    out = run(shell_script(shell, [run_gh]), tmp_path)
    argv, body = json.loads(out.out)
    assert argv[:5] == ["issue", "create", "--repo", "o/r", "--title"] and "[Zero Trust]" in argv[5]
    assert argv[6] == "--label" and argv[8] == "--body-file" and len(argv) == 10
    assert "ZT-IDN-1F" in body and ("touch pwned" in body or mode)
    assert all(f"# gh label create '{w}' " in "\n".join(labels) for w in argv[7].split(","))
    assert not list(tmp_path.glob("pwned*"))


def test_x6_quoting_leaves_nothing_a_shell_could_act_on():
    from zta_verify.issues import _quote
    out = _quote("a'b\u2018c\u2019d\u201ae\u201bf\"g\u201ch\\\ni")
    assert out == "'a-b-c-d-e-f-g-h- i'"


def test_x6_issue_files_are_not_overwritten(make, tmp_path):
    c, d = make(*F, "--domain", "IDN"), tmp_path / "d"
    c("issues", "--out-dir", d).ok()
    (d / "ZT-IDN-1F.md").unlink()
    (d / "ZT-IDN-2F.md").write_text("mine")
    c("issues", "--out-dir", d).fails("--force")
    assert (d / "ZT-IDN-2F.md").read_text() == "mine" and not (d / "ZT-IDN-1F.md").exists(), "all or nothing"
    c("issues", "--out-dir", d, "--force").ok()
    assert "ZT-IDN-1F" in (d / "ZT-IDN-1F.md").read_text(encoding="utf-8")
    c("issues", "--out-dir", tmp_path / "it's").fails("quotes")
    assert not (tmp_path / "it's").exists() and "gh issue create" not in c("issues").ok().out


def test_x6_issue_files_never_follow_links(make, tmp_path):
    c, d, victim = make(*F, "--domain", "IDN"), tmp_path / "app_dir", tmp_path / "victim"
    d.mkdir()
    victim.write_text("precious")
    (d / "ZT-IDN-1F.md").symlink_to(victim)
    c("issues", "--out-dir", d).fails("--force")
    out = c("issues", "--out-dir", d, "--force").ok().out
    assert victim.read_text() == "precious" and not (d / "ZT-IDN-1F.md").is_symlink()
    assert "app_dir" in html.unescape(out).split("Read it before")[0]
    (d / "ZT-IDN-2F.md").unlink()
    (d / "ZT-IDN-1F.md").unlink()
    (d / "ZT-IDN-2F.md").symlink_to(tmp_path / "nowhere")
    c("issues", "--out-dir", d).fails("--force")
    assert not (d / "ZT-IDN-1F.md").exists(), "it stopped halfway"
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    c("issues", "--out-dir", tmp_path / "loop").fails()


def test_x6_row_ids_cannot_choose_the_file(make, tmp_path):
    c = make(*F, "--domain", "IDN")
    c.edit(lambda d: d["requirements"][0].update(id="../../escaped"))
    c("issues", "--out-dir", tmp_path / "a/b/c")
    assert not list(tmp_path.rglob("escaped*"))
