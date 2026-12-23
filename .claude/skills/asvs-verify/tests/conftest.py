"""Shared fixtures. Tests run the command installed from the built wheel."""
import hashlib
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
COMMIT = "a" * 40
NOW = "2026-01-02T03:04:05Z"

# Tests that cannot run somewhere, and why. Any other skip fails the run.
SKIPS = {
    "test_x6_documented_commands_run_in_every_shell": "that shell is not installed here",
    "test_x3_open_file_on_windows": "only Windows refuses to replace an open file",
    "test_x5_target_cannot_hide_a_change_with_forged_times": "git caches other fields on Windows, and the code is the same",
    "test_x5_junction": "only Windows has junctions",
    "test_x5_windows_paths": "only Windows gives these names a special meaning",
    "test_f20_mode_survives": "no permission bits on Windows or its disks",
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

    def fails(self, *needles):
        """A clean refusal: exit 2, one `error:` line, no traceback."""
        assert self.code == 2, (self.code, self.out, self.err)
        assert self.err.startswith("error:") and self.err.count("\n") == 1, self.err
        assert "Traceback" not in self.err and "internal error" not in self.err
        for n in needles:
            assert n in self.err, self.err
        return self

    def rejects(self, *needles):
        """`report` ran and refused to certify."""
        assert self.code == 2, (self.code, self.out, self.err)
        assert "RESULT: INCOMPLETE" in self.out
        for n in needles:
            assert n in self.out, self.out
        return self


def run(argv, cwd, **env):
    p = subprocess.run([str(a) for a in argv], cwd=str(cwd), capture_output=True, text=True,
                       encoding="utf-8", stdin=subprocess.DEVNULL, env={**os.environ, **env})
    return Result(p)


@pytest.fixture(scope="session")
def wheel(tmp_path_factory):
    out = tmp_path_factory.mktemp("wheel")
    subprocess.run(["uv", "build", "-q", "--wheel", "--build-constraint", str(SKILL / "build-constraints.txt"),
                    "--require-hashes", "--out-dir", str(out), str(SKILL)], check=True)
    return next(out.glob("*.whl"))


@pytest.fixture(scope="session")
def python(wheel, tmp_path_factory):
    venv = tmp_path_factory.mktemp("venv") / "v"
    subprocess.run(["uv", "venv", "-q", "--python", sys.executable, str(venv)], check=True)
    py = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    subprocess.run(["uv", "pip", "install", "-q", "--offline", "--no-deps", "--python", str(py), str(wheel)],
                   check=True)
    return py


@pytest.fixture
def asvs(python, tmp_path):
    def call(*args, cwd=tmp_path, **env):
        return run([python.parent / "asvs", *args], cwd, **env)
    return call


def record(excerpt="PASS: observed output 1", **over):
    rec = {"kind": "command", "ref": "check --all", "excerpt": excerpt,
           "sha256": hashlib.sha256(excerpt.encode()).hexdigest(),
           "tool": "check", "tool_version": "1.0", "collected_at": NOW}
    rec.update(over)
    return {k: v for k, v in rec.items() if v is not None}


def fill(cl, verdict="PASS"):
    for r in cl["requirements"]:
        r.update(verdict=verdict, evidence=[record()])
    return cl


class Checklist:
    """A scaffolded checklist on disk that tests can tamper with."""

    def __init__(self, asvs, path, level, chapter):
        self.asvs, self.path = asvs, path
        args = ["--chapter", chapter] if chapter else []
        r = asvs("scaffold", "--level", level, *args, "--target", "t", "--assessor", "a",
                 "--commit", COMMIT, "--out", path)
        assert r.code == 0, r.err
        self.data = json.loads(path.read_text(encoding="utf-8"))

    @property
    def rows(self):
        return self.data["requirements"]

    def report(self, *args):
        self.path.write_text(json.dumps(self.data), encoding="utf-8")
        return self.asvs("report", "--checklist", self.path, *args)


@pytest.fixture
def make(asvs, tmp_path):
    n = iter(range(10_000))
    return lambda level="L1", chapter="V12": Checklist(asvs, tmp_path / f"c{next(n)}.json", level, chapter)


@pytest.fixture
def passing(make):
    """A valid, fully evidenced V12 L1 checklist (3 rows, CONFORMANT, partial scope)."""
    c = make()
    fill(c.data)
    return c
