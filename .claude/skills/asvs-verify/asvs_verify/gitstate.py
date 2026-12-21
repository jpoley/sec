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

from .errors import AsvsError

SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def _git(args, env, cwd):
    try:
        p = subprocess.run(["git", *args], cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, errors="replace", timeout=120)
    except FileNotFoundError:
        raise AsvsError("git is not installed; use --commit or --build-digest") from None
    except subprocess.TimeoutExpired:
        raise AsvsError("git timed out reading the target repository") from None
    if p.returncode != 0:
        raise AsvsError("cannot read git state of the target; use --commit or --build-digest")
    return p.stdout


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
    out = _git(["rev-parse", "--absolute-git-dir", "--git-common-dir", "HEAD"], env, top)
    git_dir, common, head = out.split("\n")[:3]
    common = (top / common).resolve()
    if not SHA.fullmatch(head):
        raise AsvsError("the target repository has no commit to attest")
    with tempfile.TemporaryDirectory(prefix="asvs-git-") as tmp:
        tmp = Path(tmp)
        (tmp / "refs").mkdir()
        (tmp / "HEAD").write_text(head + "\n")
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
        status = _git(["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                       "status", "--porcelain", "--ignore-submodules=all"], env, top)
    return head, bool(status.strip())
