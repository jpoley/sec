"""Read HEAD and dirtiness of a target repo without trusting its configuration.

`git status` in a hostile repo can run programs named in its own .git/config
(fsmonitor, clean filters) or .git/hooks. We therefore run it through a throwaway
git directory that shares only the target's objects and a copy of its index.
Side effect: a filter configured only in the repo's own config is not applied, so
such a tree may be reported dirty. That errs on the safe side.
"""
from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .errors import ZtaError


def _git(args, env, cwd):
    try:
        p = subprocess.run(["git", *args], cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, errors="replace", timeout=120)
    except FileNotFoundError:
        raise ZtaError("git is not installed") from None
    except subprocess.TimeoutExpired:
        raise ZtaError("git timed out reading the target repository") from None
    if p.returncode != 0:
        raise ZtaError("cannot read git state of the target")
    return p.stdout


def _top(target_dir):
    top = Path(target_dir).resolve()
    if not top.is_dir():
        raise ZtaError("the target is not a directory")
    while not (top / ".git").exists():
        if top == top.parent:
            return None
        top = top.parent
    return top


@contextlib.contextmanager
def _sandbox(top):
    """Yield (HEAD, env) where env points git at a throwaway directory without the repo's config."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    out = _git(["rev-parse", "--absolute-git-dir", "--git-common-dir"], env, top)
    git_dir, common = out.split("\n")[:2]
    common = (top / common).resolve()
    try:
        head = _git(["rev-parse", "--verify", "HEAD"], env, top).strip()
    except ZtaError:
        head = ""                   # a repository without commits
    with tempfile.TemporaryDirectory(prefix="zta-git-") as tmp:
        tmp = Path(tmp)
        (tmp / "refs").mkdir()
        (tmp / "HEAD").write_text((head or "ref: refs/heads/none") + "\n")
        fmt = "\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = sha256\n" \
            if len(head) == 64 else "\trepositoryformatversion = 0\n"
        (tmp / "config").write_text("[core]\n\tbare = false\n" + fmt)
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
        yield head, env


_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]


def git_state(target_dir):
    """Return (commit, dirty) for the repo containing target_dir, or None if not a repo.

    `commit` is None for a repository that has no commits yet.
    """
    top = _top(target_dir)
    if top is None:
        return None
    with _sandbox(top) as (head, env):
        status = _git([*_SAFE, "status", "--porcelain", "--ignore-submodules=all"], env, top)
    return head or None, bool(status.strip())


def tracked_files(target_dir):
    """Paths under target_dir in the git index, relative to it, or None if not a repo."""
    top = _top(target_dir)
    if top is None:
        return None
    prefix = Path(target_dir).resolve().relative_to(top).as_posix()
    with _sandbox(top) as (_head, env):
        names = _git([*_SAFE, "ls-files", "-z"], env, top).split("\0")
    if prefix == ".":
        return {n for n in names if n}
    return {n[len(prefix) + 1:] for n in names if n.startswith(prefix + "/")}
