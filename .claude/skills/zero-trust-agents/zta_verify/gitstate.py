"""Read HEAD and dirtiness of a target repo without trusting its configuration.

`git status` in a hostile repo can run programs named in its own .git/config
(fsmonitor, clean filters) or .git/hooks. We therefore run it through a throwaway
git directory that shares only the target's objects and a copy of its index.
Side effect: a filter configured only in the repo's own config is not applied, so
such a tree may be reported dirty. That errs on the safe side.
"""
from __future__ import annotations

import contextlib
import functools
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import hostos
from .errors import ZtaError


def _git(args, env, cwd, feed=None):
    git = hostos.find_program("git", avoid=cwd)
    if git is None:
        raise ZtaError("git is not installed")
    try:
        p = subprocess.run([git, *args], cwd=str(cwd), env=env,
                           **({"stdin": subprocess.DEVNULL} if feed is None else {"input": feed}),
                           capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    except FileNotFoundError:
        raise ZtaError("git is not installed") from None
    except subprocess.TimeoutExpired:
        raise ZtaError("git timed out reading the target repository") from None
    if "dubious ownership" in p.stderr:         # common for a Windows checkout opened from WSL
        raise ZtaError("git will not read this repository because another user owns it; if you trust that "
                    "user, add it with `git config --global --add safe.directory <path>`")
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


def _readable(func):
    """A damaged or hostile .git directory gives an error, never a traceback."""
    @functools.wraps(func)
    def call(target_dir):
        try:
            return func(target_dir)
        except (OSError, RuntimeError, ValueError) as e:
            raise ZtaError(f"cannot read the target's git directory: {type(e).__name__}") from None
    return call


def _scratch():
    try:
        return tempfile.TemporaryDirectory(prefix="zta-git-")
    except OSError as e:
        raise ZtaError(f"reading git state needs a writable temporary directory: {e.strerror}; "
                       "set TMPDIR (TEMP on Windows)") from None


@contextlib.contextmanager
def _sandbox(top):
    """Yield (HEAD, env) where env points git at a throwaway directory without the repo's config."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["NoDefaultCurrentDirectoryInExePath"] = "1"       # Windows: never search the target for programs
    out = _git(["rev-parse", "--absolute-git-dir", "--git-common-dir"], env, top)
    git_dir, common = out.split("\n")[:2]
    common = (top / common).resolve()
    try:
        head = _git(["rev-parse", "--verify", "HEAD"], env, top).strip()
    except ZtaError:
        head = ""                   # a repository without commits
    with _scratch() as tmp:
        tmp = Path(tmp)
        (tmp / "refs").mkdir()
        (tmp / "HEAD").write_text((head or "ref: refs/heads/none") + "\n", newline="\n")
        fmt = "\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = sha256\n" \
            if len(head) == 64 else "\trepositoryformatversion = 0\n"
        modes = str(hostos.keeps_file_modes(top)).lower()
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
        yield head, env


def _safe(env):
    """Options that stop git running anything. The hooks directory named here does not exist."""
    return ["-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
            "-c", f"core.hooksPath={os.path.join(env['GIT_DIR'], 'no-hooks')}"]


def _clear_hiding_flags(env, top):
    """A repository can mark files so that `git status` ignores changes to them. In our copy of the
    index, enter those files again without the marks and without the cached size and times, which
    makes git compare their contents. Files that a sparse checkout left out keep their mark."""
    marked = []
    for entry in _git([*_safe(env), "ls-files", "-v", "-s", "-z"], env, top).split("\0"):
        tag, (info, _, name) = entry[:1], entry[2:].partition("\t")
        if name and (tag.islower() or tag == "S" and os.path.lexists(top / name)):
            marked.append(f"{info}\t{name}\0")
    if marked:
        _git([*_safe(env), "update-index", "-z", "--index-info"], env, top, "".join(marked))


@_readable
def git_state(target_dir):
    """Return (commit, dirty) for the repo containing target_dir, or None if not a repo.

    `commit` is None for a repository that has no commits yet.
    """
    top = _top(target_dir)
    if top is None:
        return None
    with _sandbox(top) as (head, env):
        _clear_hiding_flags(env, top)
        status = _git([*_safe(env), "status", "--porcelain", "--ignore-submodules=all"], env, top)
    return head or None, bool(status.strip())


@_readable
def tracked_files(target_dir):
    """Paths under target_dir in the git index, relative to it, or None if not a repo."""
    top = _top(target_dir)
    if top is None:
        return None
    prefix = Path(target_dir).resolve().relative_to(top).as_posix()
    with _sandbox(top) as (_head, env):
        names = _git([*_safe(env), "ls-files", "-z"], env, top).split("\0")
    if prefix == ".":
        return {n for n in names if n}
    return {n[len(prefix) + 1:] for n in names if n.startswith(prefix + "/")}
