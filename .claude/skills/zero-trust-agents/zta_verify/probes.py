"""Read-only scan of a target directory.

Probes report facts, never verdicts: which lines or files match, and whether each is
code, configuration or documentation. The target is untrusted, so nothing in it is
executed and only regular files are opened.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from . import hostos
from .errors import ZtaError
from .gitstate import tracked_files
from .probe_defs import FLAG_PROBES, PROBES
from .textsafe import one_line

IGNORE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".nuxt", "target",
    "vendor", ".terraform", ".mypy_cache", ".pytest_cache", ".idea", ".gradle", "site-packages", ".tox",
}
DOC_EXT = {".md", ".mdx", ".txt", ".rst", ".adoc"}
CONFIG_EXT = {
    ".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".tf", ".hcl", ".xml", ".properties",
    ".conf", ".rego", ".cedar", ".bicep", ".lock", ".apparmor",
}
CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".cs",
    ".sh", ".gradle", ".swift", ".scala", ".c", ".cc", ".cpp", ".h", ".vue", ".svelte", ".ps1", ".ipynb",
}
CONFIG_NAME = re.compile(r"(?i)^(requirements.*\.txt|go\.sum|jenkinsfile|(.*\.)?dockerfile(\..+)?|containerfile|\.env(\..+)?)$")
DOC_NAME = re.compile(r"(?i)^(readme|changelog|license|notice|contributing|authors)$")
DOC_DIR = re.compile(r"(?i)(^|/)(docs?|documentation)/")
DATASET = re.compile(r"(?i)(^|/)data/(.*/)?[^/]+\.(json|jsonl|xml|csv)$")
DATASET_BYTES = 20_000
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 60_000
MAX_HITS = 12
_ORDER = {"code": 0, "config": 1, "doc": 2}


def classify(rel):
    """'code', 'config' or 'doc'. Documentation is a claim, not an implementation."""
    name = rel.rsplit("/", 1)[-1]
    ext = os.path.splitext(name)[1].lower()
    if CONFIG_NAME.match(name) and not DOC_DIR.search(rel):
        return "config"
    if ext in DOC_EXT or DOC_NAME.match(name) or DOC_DIR.search(rel):
        return "doc"
    return "config" if ext in CONFIG_EXT else "code"


def _is_text(name):
    ext = os.path.splitext(name)[1].lower()
    return not ext or ext in DOC_EXT | CONFIG_EXT | CODE_EXT or bool(CONFIG_NAME.match(name))


def _is_own_skill(path):
    """This skill, copied into the target: its patterns and paper would match everything."""
    return (path / "SKILL.md").is_file() and (path / "zta_verify").is_dir()


def _leads_elsewhere(path):
    try:
        return hostos.is_link(path)
    except OSError:
        return True


def _walk(top):
    """Yield (relative path, absolute path, size, own) for regular files, in a fixed order."""
    own = []
    for root, dirs, names in os.walk(top):
        here = Path(root)
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIRS and not _leads_elsewhere(here / d))
        if here != top and _is_own_skill(here):
            own.append(here)
        inside = any(o == here or o in here.parents for o in own)
        for name in sorted(names):
            path = here / name
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):            # not links, pipes or devices
                yield path.relative_to(top).as_posix(), path, st.st_size, inside


def run_probes(target, keys=None):
    """Return ({probe: result}, [notes about anything not scanned])."""
    top = Path(target)
    if not top.is_dir():
        raise ZtaError(f"target is not a directory: {one_line(target)}")
    top = top.resolve()
    keys = sorted(PROBES if keys is None else keys)
    tracked = tracked_files(top)
    # probe -> {relative path: (line or None, matching lines)}
    hits = {k: {} for k in keys}
    untracked_env = seen = large = unreadable = datasets = 0
    truncated = False
    for rel, path, size, own in _walk(top):
        if seen == MAX_FILES:
            truncated = True
            break
        seen += 1
        name = path.name
        dataset = bool(DATASET.search(rel)) and size > DATASET_BYTES
        datasets += dataset or own
        # Datasets and this skill cannot hold evidence of a capability, but they can hold a secret.
        active = [(k, PROBES[k]) for k in keys
                  if not ((dataset or own) and PROBES[k].polarity == "capability")
                  and not (PROBES[k].only and not PROBES[k].only.search(rel))
                  and not (PROBES[k].skip and PROBES[k].skip.search(rel))]
        for k, p in active:
            if any(rx.search(name) for rx in p.names):
                if k in ("env_file_tracked", "config_in_vcs") and (tracked is None or rel not in tracked):
                    untracked_env += k == "env_file_tracked"
                    continue
                hits[k][rel] = (None, 1)
        by_line = [(k, p) for k, p in active if p.lines]
        if not by_line or not _is_text(name):
            continue
        if size > MAX_FILE_BYTES:
            large += 1
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            unreadable += 1
            continue
        for i, line in enumerate(text.split("\n"), 1):
            for k, p in by_line:
                if any(rx.search(line) for rx in p.lines):
                    first, n = hits[k].get(rel, (None, 0))
                    hits[k][rel] = (first or i, n + 1)
    notes = []
    if truncated:
        notes.append(f"stopped after {MAX_FILES} files; the rest was not scanned")
    if large:
        notes.append(f"{large} file(s) over {MAX_FILE_BYTES // 1_000_000} MB not scanned")
    if unreadable:
        notes.append(f"{unreadable} file(s) could not be read")
    if datasets:
        notes.append(f"{datasets} bundled dataset or zta file(s) checked for secrets only")
    if tracked is None:
        notes.append("not a git repository, so no file counts as version-controlled")
    if untracked_env:
        notes.append(f"{untracked_env} .env file(s) present but not tracked by git")
    return {k: _result(k, hits[k]) for k in keys}, notes


def _result(key, found):
    """One hit per file, implementation before documentation, at most MAX_HITS."""
    def kind(rel, line):
        # A file found by name, such as CLAUDE.md, is the evidence itself rather than a mention of it.
        return "config" if line is None and not DOC_DIR.search(rel) else classify(rel)

    hits = [{"at": one_line(rel if line is None else f"{rel}:{line}", 300), "kind": kind(rel, line), "matches": n}
            for rel, (line, n) in found.items()]
    hits.sort(key=lambda h: _ORDER[h["kind"]])      # stable: keeps path order within a kind
    kinds = {h["kind"] for h in hits}
    signal = "not-found" if not hits else "doc-only" if kinds == {"doc"} else "found"
    return {"probe": key, "polarity": PROBES[key].polarity, "signal": signal,
            "files": len(hits), "hits": hits[:MAX_HITS]}


def attach(rows, results, disqualifiers):
    """Store on each row the probes it suggests, plus any disqualifier probe that fired."""
    for r in rows:
        signals = [results[p] for p in r["suggested_probes"]]
        done = set(r["suggested_probes"])
        for d in r["disqualified_by"]:
            for p in disqualifiers.get(d, []):
                if p not in done and results[p]["hits"]:
                    signals.append(results[p])
                    done.add(p)
        r["probe_signals"] = signals


def suggest_profile(target):
    """[(flag, "true" or "unknown", hits)]. Never "false": no hit proves nothing."""
    results, notes = run_probes(target, {p for ps in FLAG_PROBES.values() for p in ps})
    out = []
    for flag, probes in FLAG_PROBES.items():
        hits = [h for p in probes for h in results[p]["hits"]]
        solid = any(h["kind"] != "doc" for h in hits)
        out.append((flag, "true" if solid else "unknown", hits))
    return out, notes
