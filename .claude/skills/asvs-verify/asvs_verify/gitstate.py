"""Read HEAD and dirtiness of a target repo without trusting its configuration.

`git status` in a hostile repo can run programs named in its own .git/config
(fsmonitor, clean filters) or .git/hooks. We therefore run it through a throwaway
git directory that shares only the target's objects and a copy of its index.
Side effect: a filter configured only in the repo's own config is not applied, so
such a tree may be reported dirty. That errs on the safe side.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import hostos
from .errors import AsvsError

SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def _git(args, env, cwd):
    git = hostos.find_program("git", avoid=cwd)
    if git is None:
        raise AsvsError("git is not installed; use --commit or --build-digest")
    try:
        p = subprocess.run([git, *args], cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    except FileNotFoundError:
        raise AsvsError("git is not installed; use --commit or --build-digest") from None
    except subprocess.TimeoutExpired:
        raise AsvsError("git timed out reading the target repository") from None
    if "dubious ownership" in p.stderr:         # common for a Windows checkout opened from WSL
        raise AsvsError("git will not read this repository because another user owns it; if you trust that "
                    "user, add it with `git config --global --add safe.directory <path>`")
    if p.returncode != 0:
        raise AsvsError("cannot read git state of the target; use --commit or --build-digest")
    return p.stdout


def _scratch():
    try:
        return tempfile.TemporaryDirectory(prefix="asvs-git-")
    except OSError as e:
        raise AsvsError(f"--target-dir needs a writable temporary directory: {e.strerror}; "
                        "set TMPDIR (TEMP on Windows), or use --commit") from None


def git_state(target_dir):
    """Return (commit, dirty) for the repo containing target_dir, or None if not a repo."""
    top = Path(target_dir).resolve()
    if not top.is_dir():
        raise AsvsError("--target-dir is not a directory")
    while not (top / ".git").exists():
        if top == top.parent:
            return None
        top = top.parent
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["NoDefaultCurrentDirectoryInExePath"] = "1"       # Windows: never search the target for programs
    out = _git(["rev-parse", "--absolute-git-dir", "--git-common-dir", "HEAD"], env, top)
    git_dir, common, head = out.split("\n")[:3]
    common = (top / common).resolve()
    if not SHA.fullmatch(head):
        raise AsvsError("the target repository has no commit to attest")
    with _scratch() as tmp:
        tmp = Path(tmp)
        (tmp / "refs").mkdir()
        (tmp / "HEAD").write_text(head + "\n", newline="\n")
        fmt = "\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = sha256\n" \
            if len(head) == 64 else "\trepositoryformatversion = 0\n"
        modes = str(hostos.keeps_file_modes(git_dir)).lower()
        (tmp / "config").write_text(f"[core]\n\tbare = false\n\tfilemode = {modes}\n" + fmt, newline="\n")
        for shared in Path(git_dir).glob("sharedindex.*"):
            shutil.copy2(shared, tmp / shared.name)
        if (Path(git_dir) / "index").exists():
            # Keep the timestamps: git uses them to catch edits made in the same instant.
            shutil.copy2(Path(git_dir) / "index", tmp / "index")
        if (common / "info" / "exclude").exists():
            (tmp / "info").mkdir()
            shutil.copyfile(common / "info" / "exclude", tmp / "info" / "exclude")
        env.update(GIT_DIR=str(tmp), GIT_WORK_TREE=str(top),
                   GIT_OBJECT_DIRECTORY=str(common / "objects"))
        status = _git(["-c", "core.fsmonitor=false", "-c", f"core.hooksPath={tmp / 'no-hooks'}",
                       "status", "--porcelain", "--ignore-submodules=all"], env, top)
    return head, bool(status.strip())
