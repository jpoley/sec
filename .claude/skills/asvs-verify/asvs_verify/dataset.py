"""Bundled authoritative data: the ASVS dataset, its provenance, the tool map."""
from __future__ import annotations

import hashlib
import json
import re
from importlib.resources import files

from .errors import AsvsError

DATA = files(__package__).joinpath("data")
DATASET = "asvs-5.0.0.json"
LEVELS = {"L1": 1, "L2": 2, "L3": 3}
MECHANISMS = ("tool", "hybrid", "inspection")


def _read(name):
    try:
        return DATA.joinpath(name).read_bytes()
    except OSError:
        raise AsvsError(f"bundled file {name} is missing; reinstall asvs-verify") from None


def _json(name):
    try:
        return json.loads(_read(name).decode("utf-8"))
    except ValueError:
        raise AsvsError(f"bundled file {name} is not valid JSON; reinstall asvs-verify") from None


def load_source():
    src = _json("SOURCE.json")
    ok = (isinstance(src, dict)
          and re.fullmatch(r"[0-9a-f]{64}", str(src.get("sha256", "")))
          and re.fullmatch(r"[0-9a-f]{40}", str(src.get("commit", "")))
          and str(src.get("commit")) in str(src.get("url", ""))
          and src.get("version"))
    if not ok:
        raise AsvsError("bundled SOURCE.json is malformed; dataset provenance cannot be checked")
    return src


class Dataset:
    """The ASVS requirements, loaded only if their hash matches SOURCE.json."""

    def __init__(self):
        self.source = load_source()
        raw = _read(DATASET)
        self.sha256 = hashlib.sha256(raw).hexdigest()
        if self.sha256 != self.source["sha256"]:
            raise AsvsError(
                f"dataset integrity failure: sha256 {self.sha256} does not match "
                f"the pinned {self.source['sha256']}")
        data = json.loads(raw.decode("utf-8"))
        self.version = data["Version"]
        self.chapters = {}      # code -> name, in order
        self.sections = {}      # code -> name, in order
        self.requirements = {}  # id -> row, in order
        for chap in data["Requirements"]:
            self.chapters[chap["Shortcode"]] = chap["Name"]
            for sec in chap["Items"]:
                self.sections[sec["Shortcode"]] = sec["Name"]
                for item in sec["Items"]:
                    self.requirements[item["Shortcode"]] = {
                        "id": item["Shortcode"],
                        "chapter": chap["Shortcode"],
                        "chapter_name": chap["Name"],
                        "section": sec["Name"],
                        "section_id": sec["Shortcode"],
                        "min_level": f"L{item['L']}",
                        "requirement": item["Description"],
                    }

    def scope(self, level, chapters=None):
        """Requirements that apply at `level`, optionally limited to chapters."""
        return [r for r in self.requirements.values()
                if int(r["min_level"][1:]) <= LEVELS[level]
                and (chapters is None or r["chapter"] in chapters)]

    def parse_chapters(self, arg):
        """'v6, V7' -> ['V6', 'V7']. None means all. Unknown codes are errors."""
        if arg is None:
            return None
        tokens = [t.strip().upper() for t in arg.split(",")]
        return self.check_chapters(tokens)

    def check_chapters(self, codes):
        bad = [c for c in codes if c not in self.chapters]
        if bad or not codes:
            named = ", ".join(repr(c) for c in bad) or "(none given)"
            raise AsvsError(f"unknown chapter {named}; valid codes: {', '.join(self.chapters)}")
        chosen = [c for c in self.chapters if c in codes]
        return None if len(chosen) == len(self.chapters) else chosen


class ToolMap:
    """Requirement -> mechanism and tools. Most specific entry wins."""

    def __init__(self, dataset):
        raw = _json("tool-map.json")
        try:
            self.tools = raw["tools"]
            self.chapters = raw["chapters"]
            self.overrides = {**raw["sections"], **raw["requirements"]}
            entries = {**self.chapters, **self.overrides}
            for key, e in entries.items():
                if e["mechanism"] not in MECHANISMS:
                    raise AsvsError(f"tool-map.json: {key} has an invalid mechanism")
                if e["mechanism"] == "tool" and not e.get("rationale"):
                    raise AsvsError(f"tool-map.json: {key} is 'tool' without a rationale")
                for t in e["tools"]:
                    if t not in self.tools:
                        raise AsvsError(f"tool-map.json: {key} names unknown tool {t!r}")
            for t in self.tools.values():
                if not isinstance(t["consent_required"], bool):
                    raise AsvsError("tool-map.json: consent_required must be true or false")
        except (KeyError, TypeError, AttributeError):
            raise AsvsError("bundled tool-map.json is malformed; reinstall asvs-verify") from None
        missing = [c for c in dataset.chapters if c not in self.chapters]
        known = set(dataset.sections) | set(dataset.requirements)
        stray = [k for k in self.overrides if k not in known]
        if missing or stray:
            raise AsvsError(f"tool-map.json: missing chapters {missing}, unknown keys {stray}")

    def lookup(self, req):
        for key in (req["id"], req["section_id"]):
            if key in self.overrides:
                return self.overrides[key]
        if "Documentation" in req["section"]:
            return {"mechanism": "inspection", "tools": []}
        return self.chapters[req["chapter"]]

    def needs_consent(self, entry):
        return any(self.tools[t]["consent_required"] for t in entry["tools"])
