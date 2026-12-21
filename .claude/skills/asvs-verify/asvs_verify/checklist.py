"""Load, save and evaluate checklists.

`evaluate` is the only place a result is decided. Nothing in the checklist is
trusted: scope, text and levels are recomputed from the bundled dataset.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import tempfile
from collections import Counter
from pathlib import Path

from . import evidence as ev
from .dataset import LEVELS
from .errors import AsvsError
from .gitstate import SHA, git_state
from .textsafe import find_secrets, one_line

VERDICTS = ("PASS", "FAIL", "N/A", "NEEDS-EVIDENCE")
CONFORMANT, NON_CONFORMANT, INCOMPLETE = "CONFORMANT", "NON-CONFORMANT", "INCOMPLETE"
EXIT = {CONFORMANT: 0, NON_CONFORMANT: 1, INCOMPLETE: 2}
NA_WARN_RATIO = 0.5
TEXT_FIELDS = ("requirement", "chapter", "chapter_name", "section", "min_level")
ROW_STRINGS = ("id", "verdict", "remediation", "notes")


# --- reading and writing -------------------------------------------------

def _no_duplicate_keys(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate object key")
    return out


def _bad_constant(name):
    raise ValueError(f"{name} is not valid JSON")


def parse(raw, name):
    try:
        cl = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                        parse_constant=_bad_constant)
    except UnicodeDecodeError:
        raise AsvsError(f"{name} is not UTF-8 text") from None
    except (ValueError, RecursionError):
        raise AsvsError(f"{name} is not valid JSON") from None
    if not isinstance(cl, dict):
        raise AsvsError(f"{name} must be a JSON object")
    if not isinstance(cl.get("requirements"), list):
        raise AsvsError(f"{name} has no 'requirements' list")
    for n, row in enumerate(cl["requirements"], 1):
        if not isinstance(row, dict):
            raise AsvsError(f"requirement row {n} is not an object")
        for f in ("id", "verdict"):
            if f not in row:
                raise AsvsError(f"requirement row {n} has no '{f}'")
        for f in ROW_STRINGS:
            if not isinstance(row.get(f, ""), str):
                raise AsvsError(f"requirement row {n}: '{f}' must be a string")
        if not isinstance(row.get("evidence", []), (list, str)):
            raise AsvsError(f"requirement row {n}: 'evidence' must be a list")
    return cl


def load(path):
    name = f"checklist {one_line(path)}"
    try:
        with open(path, "rb") as fh:
            return parse(fh.read(), name)
    except (OSError, ValueError) as e:
        if isinstance(e, AsvsError):
            raise
        raise AsvsError(f"cannot read {name}: {getattr(e, 'strerror', None) or 'invalid path'}") from None


def dump(cl):
    return json.dumps(cl, indent=2, ensure_ascii=False) + "\n"


def _encode(text):
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        raise AsvsError("text contains characters that cannot be stored as UTF-8") from None


def write_atomic(path, text, mode=None):
    """Write next to the destination, then rename over it."""
    path, data = Path(path), _encode(text)
    try:
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o644 if mode is None else mode)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    except OSError as e:
        raise AsvsError(f"cannot write {one_line(path)}: {e.strerror}") from None


def write_new(path, text, force=False):
    """Create a file. Never replaces anything, or follows a symlink, unless forced."""
    path, data = Path(path), _encode(text)
    if path.is_dir() and not path.is_symlink():
        raise AsvsError(f"{one_line(path)} is a directory")
    if force:
        return write_atomic(path, text)      # rename replaces a symlink, not its target
    try:
        with open(path, "xb") as fh:
            fh.write(data)
    except FileExistsError:
        raise AsvsError(f"{one_line(path)} already exists; use --force to replace it") from None
    except OSError as e:
        raise AsvsError(f"cannot write {one_line(path)}: {e.strerror}") from None


@contextlib.contextmanager
def locked(path):
    """Hold an exclusive lock on the checklist across a read-modify-rename."""
    try:
        import fcntl
    except ImportError:
        raise AsvsError("`asvs set` needs POSIX file locking (use WSL on Windows)") from None
    real = os.path.realpath(path)
    while True:
        try:
            fh = open(real, "rb")
        except OSError as e:
            raise AsvsError(f"cannot read checklist {one_line(path)}: {e.strerror}") from None
        try:
            fcntl.flock(fh, fcntl.LOCK_EX)
            held = os.fstat(fh.fileno())
            try:
                now = os.stat(real)
            except FileNotFoundError:
                continue
            if (held.st_ino, held.st_dev) != (now.st_ino, now.st_dev):
                continue                     # replaced while we waited; lock the new file
            yield real, fh.read(), stat.S_IMODE(held.st_mode)
            return
        finally:
            fh.close()


# --- evaluation ----------------------------------------------------------

def strings_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from strings_in(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings_in(v)


def check_row(row, base_dir=None, target_dir=None):
    """Verdict rules for one row. Used by both `set` and `report`."""
    verdict, out = row["verdict"], []
    if verdict not in VERDICTS:
        out.append(f"invalid verdict {one_line(verdict, 40)!r}")
    recorded = row.get("evidence", [])
    if verdict in ("PASS", "FAIL", "N/A") or recorded:
        out += ev.check_evidence(recorded)
        if not out:
            for rec in recorded:
                if base_dir is not None:
                    out += ev.check_artifact(rec, base_dir)
                if target_dir is not None:
                    out += ev.check_target_ref(rec, target_dir)
    if verdict == "FAIL" and not row.get("remediation", "").strip():
        out.append("FAIL with no remediation")
    if verdict == "N/A" and not row.get("notes", "").strip():
        out.append("N/A with no justification in notes")
    for kind in sorted({k for s in strings_in(row) for k in find_secrets(s)}):
        out.append(f"contains what looks like a secret ({kind}); redact it and rotate the credential")
    return out


def check_provenance(cl, ds):
    out = []

    def need(field, ok):
        if not ok(cl.get(field)):
            out.append(f"provenance field '{field}' is missing or invalid")

    text = lambda v: isinstance(v, str) and bool(v.strip())
    need("target", text)
    need("assessor", text)
    need("engine_version", lambda v: isinstance(v, str) and re.fullmatch(r"\d+\.\d+\.\d+", v))
    need("created_at", ev.is_timestamp)
    commit, digest = cl.get("target_commit"), cl.get("build_digest")
    if commit is None and digest is None:
        out.append("provenance field 'target_commit' or 'build_digest' is required")
    if commit is not None:
        need("target_commit", lambda v: isinstance(v, str) and SHA.fullmatch(v))
        need("target_dirty", lambda v: isinstance(v, bool) or v == "unknown")
    if digest is not None:
        need("build_digest", lambda v: isinstance(v, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", v))
    if cl.get("dataset_sha256") != ds.sha256:
        out.append("provenance field 'dataset_sha256' is missing or differs from the bundled dataset")
    return out


def declared_scope(cl, ds):
    """The requirements this checklist claims to cover, from the dataset."""
    if cl.get("version") != ds.version:
        raise AsvsError(f"checklist version {one_line(cl.get('version'), 40)!r} is not ASVS {ds.version}")
    level = cl.get("target_level")
    if not isinstance(level, str) or level not in LEVELS:
        raise AsvsError(f"checklist target_level {one_line(level, 40)!r} is not one of L1, L2, L3")
    chapters = cl.get("chapters")
    if chapters == "ALL":
        chosen = None
    elif isinstance(chapters, list) and all(isinstance(c, str) for c in chapters):
        chosen = ds.check_chapters(chapters)
    else:
        raise AsvsError("checklist 'chapters' must be \"ALL\" or a list of chapter codes")
    return level, chosen, {r["id"]: r for r in ds.scope(level, chosen)}


def validate_against_dataset(rows, expected, ds):
    """Join rows to the dataset by ID. Returns (trusted rows by id, problems)."""
    problems, seen = [], Counter(r["id"] for r in rows)
    for rid, n in seen.items():
        if rid not in expected:
            why = "out of the declared scope" if rid in ds.requirements else "unknown requirement ID"
            problems.append((rid, why))
        elif n > 1:
            problems.append((rid, f"duplicate requirement ID ({n} rows)"))
    joined = {}
    for row in rows:
        rid = row["id"]
        if rid not in expected or seen[rid] > 1:
            continue
        joined[rid] = row
        for f in TEXT_FIELDS:
            if row.get(f) != expected[rid][f]:
                problems.append((rid, f"'{f}' differs from the ASVS dataset"))
    problems += [(rid, "missing from the checklist") for rid in expected if rid not in seen]
    return joined, problems


def evaluate(cl, ds, base_dir=None, target_dir=None):
    level, chapters, expected = declared_scope(cl, ds)
    rows = cl["requirements"]
    joined, problems = validate_against_dataset(rows, expected, ds)
    missing = [rid for rid in expected if rid not in {r["id"] for r in rows}]
    if missing:
        problems.insert(0, ("checklist", f"{len(missing)} of {len(expected)} required IDs are missing"))
    problems += [("checklist", p) for p in check_provenance(cl, ds)]
    top = {k: v for k, v in cl.items() if k != "requirements"}
    for kind in sorted({k for s in strings_in(top) for k in find_secrets(s)}):
        problems.append(("checklist", f"contains what looks like a secret ({kind})"))
    state = None
    if target_dir is not None:
        state = git_state(target_dir)
        if cl.get("target_commit") and state is None:
            problems.append(("checklist", "--target-dir is not the git repository that was assessed"))
        elif cl.get("target_commit") and state[0] != cl["target_commit"]:
            problems.append(("checklist", "stale attestation: the target's HEAD has moved since it was assessed"))
    bad = set()
    for rid, row in joined.items():
        found = check_row(row, base_dir, target_dir)
        problems += [(rid, p) for p in found]
        if found:
            bad.add(rid)
    counts = Counter({v: 0 for v in VERDICTS})
    verdicts = {}
    for rid in expected:
        v = joined[rid]["verdict"] if rid in joined and rid not in bad else "NEEDS-EVIDENCE"
        verdicts[rid] = v
        counts[v] += 1
    if problems or counts["NEEDS-EVIDENCE"] or not counts["PASS"] and not counts["FAIL"]:
        result = INCOMPLETE
    else:
        result = NON_CONFORMANT if counts["FAIL"] else CONFORMANT
    full = len(ds.scope(level))
    return {
        "result": result, "level": level, "chapters": chapters or "ALL",
        "partial_scope": len(expected) != full, "in_scope": len(expected), "level_total": full,
        "counts": dict(counts), "problems": problems, "missing_ids": missing,
        "expected": expected, "rows": joined, "verdicts": verdicts,
        "refs_verified": target_dir is not None, "dirty_now": bool(state and state[1]),
    }


def result_line(e):
    """`CONFORMANT @ L1`, always qualified when the scope is partial."""
    line = f"{e['result']} @ {e['level']}"
    if e["partial_scope"]:
        ch = "none" if e["chapters"] == "ALL" else ", ".join(e["chapters"])
        line += f" - PARTIAL SCOPE ({ch}: {e['in_scope']}/{e['level_total']} {e['level']} requirements)"
    return line
