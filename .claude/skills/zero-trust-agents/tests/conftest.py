"""Shared fixtures. Tests run the documented launcher, not the package internals."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.dont_write_bytecode = True
SKILL = Path(__file__).resolve().parent.parent
REPO = SKILL.parents[2]
sys.path.insert(0, str(SKILL))

# Tests that cannot run somewhere, and why. Any other skip fails the run.
SKIPS = {
    "test_x6_documented_commands_run_in_every_shell": "that shell is not installed here",
    "test_x6_issue_commands_work_when_pasted": "that shell is not installed here",
    "test_x3_open_file_on_windows": "only Windows refuses to replace an open file",
    "test_x5_target_cannot_hide_a_change_with_forged_times": "git caches other fields on Windows, and the code is the same",
    "test_x5_junction": "only Windows has junctions",
    "test_i6_named_pipes_are_not_opened": "no named pipes on Windows or its disks",
    "test_i6_file_names_cannot_forge_output": "Windows does not allow such file names",
}
BASH = shutil.which("bash")         # by path: on Windows the bare name starts WSL


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    rep = (yield).get_result()
    if rep.skipped and item.originalname not in SKIPS:
        rep.outcome, rep.longrepr = "failed", f"unlisted skip of {item.name}: add it to SKIPS with a reason"


def only(condition, name):
    return pytest.mark.skipif(not condition, reason=SKIPS[name])


def shell_script(shell, lines):
    """argv that runs simple one-line commands in a shell and stops if one cannot start."""
    if shell == "bash":
        return [BASH, "-c", "\n".join(lines)]
    return [shutil.which(shell), "-NoProfile", "-NonInteractive", "-Command", "\n".join(lines) + "\nexit 0"]


def in_shell(shell, line, skill, launcher):
    """A documented command with its short name replaced by the real one for this machine."""
    python, script = Path(sys.executable).as_posix(), (skill / launcher).as_posix()
    call = f'"{python}" -I "{script}" '
    return ("& " if shell != "bash" else "") + call + line.split(" ", 1)[1]




class Result:
    def __init__(self, p):
        self.code, self.out, self.err = p.returncode, p.stdout, p.stderr

    def ok(self):
        assert self.code == 0, (self.out, self.err)
        return self

    def fails(self, *needles):
        """A clean refusal: exit 2 and one `error:` line."""
        assert self.code == 2 and self.err.startswith("error:") and self.err.count("\n") == 1, (self.out, self.err)
        assert "internal error" not in self.err
        for n in needles:
            assert n in self.err, self.err
        return self

    @property
    def result(self):
        return [ln for ln in self.out.splitlines() if ln.startswith("RESULT: ")][-1][8:]


def run(argv, cwd, **env):
    return Result(subprocess.run([str(a) for a in argv], cwd=str(cwd), capture_output=True, text=True,
                                 encoding="utf-8", stdin=subprocess.DEVNULL, env={**os.environ, **env}))


@pytest.fixture
def zta(tmp_path):
    return lambda *args, skill=SKILL, **env: run([sys.executable, "-I", skill / "zta.py", *args], tmp_path, **env)


@pytest.fixture
def skill_copy(tmp_path):
    dst = tmp_path / "skill"
    shutil.copytree(SKILL, dst, ignore=shutil.ignore_patterns("__pycache__", ".venv", "tests"))
    return dst


class Checklist:
    def __init__(self, zta, path, *args):
        self.zta, self.path = zta, path
        zta("scaffold", "--target", "t", "--out", path, *args).ok()

    @property
    def data(self):
        return json.loads(self.path.read_text(encoding="utf-8"))

    def edit(self, change):
        d = self.data
        change(d)
        self.path.write_text(json.dumps(d), encoding="utf-8")

    def row(self, rid):
        return next(r for r in self.data["requirements"] if r["id"] == rid)

    def set(self, rid, verdict, *args):
        return self.zta("set", "--checklist", self.path, "--id", rid, "--verdict", verdict, *args)

    def fill(self, verdict="PASS", **fields):
        self.edit(lambda d: [r.update({"verdict": verdict, "evidence": "a.py:1", **fields})
                             for r in d["requirements"]])
        return self

    def __call__(self, cmd, *args):
        return self.zta(cmd, "--checklist", self.path, *args)


@pytest.fixture
def make(zta, tmp_path):
    n = iter(range(1000))
    return lambda *args: Checklist(zta, tmp_path / f"c{next(n)}.json", *args)


def git(repo, *args):
    env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    return run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], repo, **env).ok().out.strip()


@pytest.fixture
def tree(tmp_path):
    """tree({path: text}) writes a target; tree(..., commit=True) also commits it."""
    n = iter(range(1000))

    def build(files, commit=False):
        top = tmp_path / f"target{next(n)}"
        for rel, text in files.items():
            (top / rel).parent.mkdir(parents=True, exist_ok=True)
            (top / rel).write_text(text, encoding="utf-8")
        if commit:
            git(top, "init", "-q")
            git(top, "add", "-A", "-f")
            git(top, "commit", "-q", "-m", "x")
        return top
    return build
