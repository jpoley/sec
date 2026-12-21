"""The bundled control catalogue, and the scope derived from it.

Scope is a pure function of tier, profile and domains, so two people always get the
same control set.
"""
from __future__ import annotations

import functools
import json
import re
from collections import OrderedDict
from importlib.resources import files

from .errors import ZtaError

DATA = files("zta_verify").joinpath("data")
VERDICTS = ("PASS", "FAIL", "N/A", "NEEDS-EVIDENCE")
TIERS = {"foundation": 1, "enterprise": 2, "advanced": 3}
PROFILE_FLAGS = ("uses_tools", "multi_agent", "persistent_memory", "untrusted_input",
                 "internet_reachable", "regulated_data", "defensive_agent")
# The only row fields an assessment may change. Everything else is catalogue text.
ASSESSED = ("verdict", "evidence", "remediation", "probe_signals", "notes")


@functools.lru_cache(maxsize=None)
def _json(name):
    try:
        return json.loads(DATA.joinpath(name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ZtaError(f"bundled data file {name} is missing or damaged; reinstall the skill") from None


def controls():
    return _json("controls.json")


def threats():
    return _json("threats.json")["threats"]


def anti_patterns():
    return _json("anti-patterns.json")["anti_patterns"]


def paper():
    try:
        return DATA.joinpath("zero-trust-for-ai-agents.md").read_text(encoding="utf-8")
    except OSError:
        raise ZtaError("the bundled paper is missing; reinstall the skill") from None


def disqualifier_probes():
    """Anti-pattern id -> the probes that can detect it (empty if none can)."""
    return {a["id"]: a.get("probes", []) for a in anti_patterns()}


def norm(text):
    """Collapse whitespace, so verbatim checks ignore line wrapping."""
    return re.sub(r"\s+", " ", text).strip()


# --- profile and applicability -------------------------------------------

def parse_profile(arg):
    """`uses_tools,!untrusted_input` -> ({"uses_tools"}, {"untrusted_input"}).

    A flag that is not mentioned is unknown. Only an explicit `!flag` can make a
    control N/A.
    """
    if arg is None:
        return set(), set()
    if arg.strip().lower() == "all":
        return set(PROFILE_FLAGS), set()
    yes, no = set(), set()
    for tok in (t.strip() for t in arg.split(",")):
        if tok:
            (no if tok.startswith("!") else yes).add(tok.lstrip("!"))
    bad = (yes | no) - set(PROFILE_FLAGS)
    if bad:
        raise ZtaError(f"unknown profile flag(s): {', '.join(sorted(bad))}; "
                       f"valid flags: {', '.join(PROFILE_FLAGS)} (prefix with ! to assert false)")
    if yes & no:
        raise ZtaError(f"flag(s) asserted both true and false: {', '.join(sorted(yes & no))}")
    return yes, no


def profile_text(yes, no):
    """The canonical form, which parse_profile accepts."""
    return ",".join([f for f in PROFILE_FLAGS if f in yes] + [f"!{f}" for f in PROFILE_FLAGS if f in no])


def applicability(control, yes, no):
    """'applies', 'na' or 'unknown'. 'na' only if every gating flag is negated."""
    gates = set(control["applies_when"])
    if "always" in gates or gates & yes:
        return "applies"
    return "na" if gates and gates <= no else "unknown"


def parse_domains(arg):
    """Comma-separated domain codes, in catalogue order, or None for all."""
    if arg is None:
        return None
    codes = {c.strip().upper() for c in arg.split(",") if c.strip()}
    valid = controls()["domains"]
    if not codes or codes - set(valid):
        bad = ", ".join(sorted(codes - set(valid))) or "(none given)"
        raise ZtaError(f"unknown domain code(s): {bad}; valid codes: {', '.join(valid)}")
    return None if codes == set(valid) else [c for c in valid if c in codes]


def in_scope(tier, yes, no, domains=None):
    """[(control, applicability)] for a cumulative tier."""
    return [(c, applicability(c, yes, no)) for c in controls()["controls"]
            if TIERS[c["min_tier"]] <= TIERS[tier] and (domains is None or c["domain"] in domains)]


# --- checklist rows ------------------------------------------------------

def new_row(c, state):
    gates = ", ".join(c["applies_when"])
    evidence = notes = ""
    if state == "na":
        evidence = f"N/A: assessor asserted the target is not [{gates}] (profile opt-out)."
        notes = "auto N/A (gating flag explicitly negated)"
    elif state == "unknown":
        notes = (f"applicability unconfirmed: confirm the target is [{gates}], or negate the flag "
                 "with ! to mark this N/A")
    return OrderedDict([
        ("id", c["id"]),
        ("domain", c["domain"]),
        ("domain_name", controls()["domains"][c["domain"]]),
        ("section", c["section"]),
        ("type", c["type"]),
        ("min_tier", c["min_tier"]),
        ("capability", c["capability"]),
        ("requirement", c["implementation"]),
        ("applies_when", c["applies_when"]),
        ("applicability", state),
        ("mechanism", c["mechanism"]),
        ("suggested_probes", c.get("probes", [])),
        ("disqualified_by", c.get("disqualified_by", [])),
        ("threats", c.get("threats", [])),
        ("paper_anchor", c["paper_anchor"]),
        ("verdict", "N/A" if state == "na" else "NEEDS-EVIDENCE"),
        ("evidence", evidence),
        ("remediation", ""),
        ("probe_signals", []),
        ("notes", notes),
    ])
