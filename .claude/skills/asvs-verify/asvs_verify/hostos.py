"""Everything that differs between Windows and POSIX. Raises OSError; callers word the message.

This file is identical in both skills, because each must work when copied on its own.
"""
from __future__ import annotations

import contextlib
import errno
import os
import stat
import time
from pathlib import Path, PureWindowsPath

WINDOWS = os.name == "nt"
RETRY_SECONDS = 2.0         # how long to wait for another program to close a file
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
             *(f"{p}{n}" for p in ("COM", "LPT") for n in "123456789\u00b9\u00b2\u00b3")}


def utf8_output(*streams):
    """Same bytes on every platform, whatever the console's code page."""
    for s in streams:
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="replace", newline="\n")


def replace(tmp, path):
    """os.replace, but patient on Windows, where an open destination cannot be replaced."""
    deadline = time.monotonic() + RETRY_SECONDS
    while True:
        try:
            return os.replace(tmp, path)
        except PermissionError:
            if not WINDOWS or time.monotonic() > deadline:
                raise
            time.sleep(0.05)


def patiently(action, seconds=1.0):
    """Retry while a file is missing: on a Windows disk seen from WSL, a file being
    replaced does not exist for a moment."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            return action()
        except FileNotFoundError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.02)


@contextlib.contextmanager
def exclusive(path):
    """Hold an exclusive lock for changing `path`. The system drops it if the process dies."""
    path = os.path.realpath(path)
    with (_windows_lock if WINDOWS else _posix_lock)(path):
        yield


@contextlib.contextmanager
def _posix_lock(path):
    import fcntl
    # Lock the directory: the file itself is replaced by each write.
    fd = os.open(os.path.dirname(path), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def _windows_lock(path):
    import msvcrt
    head, name = os.path.split(path)
    side = os.path.join(head, f".{name}.lock")
    denied = time.monotonic() + RETRY_SECONDS
    while True:
        try:
            fd = os.open(side, os.O_RDWR | os.O_CREAT)
            break
        except PermissionError:         # being deleted by its last user, or not ours to write
            if time.monotonic() > denied:
                raise
            time.sleep(0.02)
    try:
        while True:
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                break
            except OSError as e:
                if e.errno not in (errno.EACCES, errno.EDEADLK):
                    raise               # this disk cannot lock
                time.sleep(0.02)
        yield
    finally:
        os.close(fd)                    # also releases the lock
        with contextlib.suppress(OSError):
            os.unlink(side)             # Windows refuses while anyone else has it open


def find_program(name, avoid):
    """Absolute path of a program on PATH, or None.

    Never looks in the current directory or below `avoid`, the untrusted target. Windows
    would otherwise run a git.exe planted in the directory the command is started from.
    """
    cwd, avoid = Path.cwd().resolve(), Path(avoid).resolve()
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = entry.strip('"')
        if not os.path.isabs(entry):
            continue
        try:
            found = Path(entry, name + ".exe" if WINDOWS else name)
            places = {found.parent.resolve(), found.resolve().parent}
            if any(p == cwd or p == avoid or avoid in p.parents for p in places):
                continue
            if found.is_file() and os.access(found, os.X_OK):
                return str(found)
        except (OSError, RuntimeError):
            continue
    return None


def keeps_file_modes(folder, mounts="/proc/mounts"):
    """False where every file looks executable: Windows, and a Windows disk seen from WSL.

    The system's mount table says so. The target cannot be asked, because it is untrusted
    and could hide a change by claiming that modes mean nothing.
    """
    if WINDOWS:
        return False
    try:
        with open(mounts, encoding="utf-8", errors="replace") as fh:
            rows = [ln.split() for ln in fh]
    except OSError:
        return True                     # not Linux
    folder, best = os.path.realpath(folder), ("", "", "")
    for row in rows:
        if len(row) < 4:
            continue
        point = row[1].replace("\\040", " ")
        if (folder + "/").startswith(point.rstrip("/") + "/") and len(point) >= len(best[0]):
            best = (point, row[2], row[3])
    _point, kind, options = best
    windows_disk = kind == "drvfs" or kind in ("9p", "virtiofs") and "drvfs" in options
    return not windows_disk or "metadata" in options


def is_link(path):
    """True for a symlink or a Windows junction. Python before 3.12 walks into junctions."""
    st = os.lstat(path)
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) == 0xA0000003


def is_special_windows_path(rel):
    """Device names, alternate data streams and drive letters: not ordinary files on Windows."""
    return any(":" in part or part.split(".")[0].rstrip(" ").upper() in _RESERVED
               for part in PureWindowsPath(rel).parts)
