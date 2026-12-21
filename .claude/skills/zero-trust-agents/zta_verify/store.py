"""Read and write checklist files safely."""
from __future__ import annotations

import contextlib
import json
import os
import stat
import tempfile
from pathlib import Path

from .errors import ZtaError
from .textsafe import one_line

SCHEMA = 2


def _no_duplicate_keys(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate object key")
    return out


def read_json(path, what):
    name = f"{what} {one_line(path)}"
    try:
        return json.loads(Path(path).read_bytes().decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except OSError as e:
        raise ZtaError(f"cannot read {name}: {e.strerror}") from None
    except (ValueError, RecursionError):
        raise ZtaError(f"{name} is not valid UTF-8 JSON") from None


def load(path):
    cl = read_json(path, "checklist")
    if not isinstance(cl, dict) or not isinstance(cl.get("requirements"), list):
        raise ZtaError("not a zta checklist: no 'requirements' list")
    if cl.get("schema") != SCHEMA:
        raise ZtaError("this checklist was made by another version of zta; run `zta scaffold` again")
    for f in ("target", "target_tier", "profile"):
        if not isinstance(cl.get(f), str):
            raise ZtaError(f"checklist field '{f}' must be a string")
    if not isinstance(cl.get("provenance"), dict):
        raise ZtaError("checklist field 'provenance' must be an object")
    for n, row in enumerate(cl["requirements"], 1):
        if not isinstance(row, dict):
            raise ZtaError(f"row {n} is not an object")
        for f in ("id", "verdict", "evidence", "remediation", "notes"):
            if not isinstance(row.get(f), str):
                raise ZtaError(f"row {n}: '{f}' must be a string")
        signals = row.get("probe_signals")
        if not isinstance(signals, list) or not all(isinstance(s, dict) and _hits_ok(s) for s in signals):
            raise ZtaError(f"row {n}: 'probe_signals' is malformed; run `zta probe` again")
    return cl


def _hits_ok(signal):
    hits = signal.get("hits")
    return isinstance(hits, list) and all(
        isinstance(h, dict) and isinstance(h.get("at"), str) and isinstance(h.get("kind"), str) for h in hits)


def dump(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def write(path, text, force=True):
    """Write a temporary file next to `path`, then rename it into place."""
    path = Path(path)
    if not force and (path.exists() or path.is_symlink()):
        raise ZtaError(f"{one_line(path)} already exists; use --force to replace it")
    path = path.resolve()                # keep a symlinked checklist a symlink
    tmp = None
    try:
        data = text.encode("utf-8")
        mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        tmp = None
    except UnicodeEncodeError:
        raise ZtaError("text contains characters that cannot be stored as UTF-8") from None
    except OSError as e:
        raise ZtaError(f"cannot write {one_line(path)}: {e.strerror}") from None
    finally:
        if tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


@contextlib.contextmanager
def locked(path):
    """Hold an exclusive lock for a read-modify-write, so parallel `zta set` calls all land."""
    import fcntl                         # POSIX only, like the rest of `zta set`
    path = Path(path).resolve()
    if not path.exists():
        raise ZtaError(f"cannot read checklist {one_line(path)}: no such file")
    # Lock the directory: the file itself is replaced by each write.
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)
