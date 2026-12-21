"""Evidence records: what they must contain and how they are checked.

A valid record shows that evidence exists, is attributable and matches its hash.
It does not show that the assessor's judgment is right.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath

from . import hostos

KINDS = ("file_line", "command", "config", "test", "doc")
FIELDS = ("kind", "ref", "excerpt", "sha256", "tool", "tool_version", "collected_at", "artifact")
TIMESTAMP = "%Y-%m-%dT%H:%M:%SZ"
MIGRATE = ("evidence must be a list of records (kind, ref, excerpt, sha256, collected_at); "
           "plain text is no longer accepted, re-record it with `asvs set`")
_LINE_REF = re.compile(r"(?P<path>.+?):(?P<start>[1-9]\d{0,8})(?:-(?P<end>[1-9]\d{0,8}))?")


def utc_now():
    return datetime.now(timezone.utc).strftime(TIMESTAMP)


def is_timestamp(value):
    try:
        datetime.strptime(value, TIMESTAMP)
        return isinstance(value, str) and len(value) == 20
    except (TypeError, ValueError):
        return False


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _has_content(value):
    return isinstance(value, str) and any(c.isalnum() for c in value)


def _bad_path(path):
    """True for anything but a plain relative path that stays below its root."""
    win = PureWindowsPath(path)
    return ("\x00" in path or PurePosixPath(path).is_absolute() or bool(win.drive or win.root)
            or ".." in PurePosixPath(path).parts or ".." in win.parts)


def _split_ref(record):
    """(path, start, end); start is None for a whole-file config ref."""
    m = _LINE_REF.fullmatch(record["ref"])
    if m:
        start = int(m["start"])
        return m["path"], start, int(m["end"] or start)
    return record["ref"], None, None


def check_record(rec):
    """Problems with one record's shape. Reads nothing from disk."""
    if not isinstance(rec, dict):
        return [MIGRATE]
    kind = rec.get("kind")
    if kind not in KINDS:
        return [f"evidence kind must be one of {', '.join(KINDS)}"]
    out = []
    unknown = sorted(str(k) for k in set(rec) - set(FIELDS))
    if unknown:
        out.append(f"evidence has {len(unknown)} unknown field(s)")
    need = ["ref", "excerpt"] + (["tool", "tool_version"] if kind in ("command", "test") else [])
    out += [f"{kind} evidence needs a non-empty {f}" for f in need if not _has_content(rec.get(f))]
    if not is_timestamp(rec.get("collected_at")):
        out.append(f"{kind} evidence needs collected_at as UTC YYYY-MM-DDTHH:MM:SSZ")
    if not re.fullmatch(r"[0-9a-f]{64}", str(rec.get("sha256", ""))):
        out.append(f"{kind} evidence needs a sha256")
    if out:
        return out
    if "artifact" in rec:
        if not _has_content(rec["artifact"]) or _bad_path(rec["artifact"]):
            out.append("evidence artifact must be a relative path below the checklist's directory")
    elif sha256_text(rec["excerpt"]) != rec["sha256"]:
        out.append("evidence sha256 does not match its excerpt")
    if kind in ("file_line", "config"):
        path, start, end = _split_ref(rec)
        if _bad_path(path):
            out.append(f"{kind} ref must be a relative path inside the target")
        elif kind == "file_line" and start is None:
            out.append("file_line ref must look like path:line or path:start-end")
        elif start is not None and end < start:
            out.append(f"{kind} ref has a reversed line range")
    return out


def check_evidence(evidence):
    if not isinstance(evidence, list) or not evidence:
        return [MIGRATE] if evidence else ["no evidence"]
    return [p for rec in evidence for p in check_record(rec)]


def portable_path(path):
    """Store `/` on every platform, so a checklist made on Windows verifies elsewhere."""
    return path.replace("\\", "/") if hostos.WINDOWS else path


def _inside(root, rel):
    """Resolve rel below root, following links. None if it escapes or is no ordinary file."""
    if hostos.WINDOWS and hostos.is_special_windows_path(rel):
        return None
    try:
        base = Path(root).resolve()
        path = (base / rel).resolve()
        path.relative_to(base)
        return path if path.is_file() else None
    except (OSError, ValueError, RuntimeError):
        return None


def _lines(text):
    return [ln.rstrip() for ln in text.replace("\r\n", "\n").split("\n")]


def check_target_ref(rec, target_dir):
    """Does a well-formed file_line/config record match the file in the target?"""
    if rec["kind"] not in ("file_line", "config"):
        return []
    rel, start, end = _split_ref(rec)
    path = _inside(target_dir, rel)
    if path is None:
        return ["evidence ref does not resolve to a file inside the target"]
    lines = _lines(path.read_bytes().decode("utf-8", "replace"))
    if lines and not lines[-1]:
        lines.pop()
    if start is not None:
        if end > len(lines):
            return ["evidence ref points past the end of the file"]
        lines = lines[start - 1:end]
    if "\n".join(_lines(rec["excerpt"].strip())) not in "\n".join(lines):
        return ["evidence excerpt not found at the cited location"]
    return []


def check_artifact(rec, base_dir):
    """Does a record's raw artifact exist, match its hash and contain the excerpt?"""
    if "artifact" not in rec:
        return []
    path = _inside(base_dir, rec["artifact"])
    if path is None:
        return ["evidence artifact is missing or outside the checklist's directory"]
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != rec["sha256"]:
        return ["evidence artifact does not match its sha256"]
    if "\n".join(_lines(rec["excerpt"].strip())) not in "\n".join(_lines(raw.decode("utf-8", "replace"))):
        return ["evidence excerpt not found in its artifact"]
    return []
