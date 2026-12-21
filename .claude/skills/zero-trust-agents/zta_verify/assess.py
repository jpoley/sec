"""Record verdicts and decide the result.

`evaluate` is the only place a result is decided. It recomputes the scope from the
catalogue, so a checklist with rows removed, added or reworded cannot pass.
"""
from __future__ import annotations

import os
import time
from collections import Counter

from . import __version__
from . import catalog as cat
from .errors import ZtaError
from .textsafe import find_secrets, one_line


def utc_now():
    """SOURCE_DATE_EPOCH if set, so a run can be reproduced; otherwise the system clock."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch is not None and not (epoch.isascii() and epoch.isdigit() and len(epoch) < 12):
        raise ZtaError("SOURCE_DATE_EPOCH must be a whole number of seconds")
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch) if epoch else None))


def new_checklist(tier, profile, domains, target, schema):
    yes, no = cat.parse_profile(profile)
    rows = [cat.new_row(c, state) for c, state in cat.in_scope(tier, yes, no, domains)]
    return {
        "schema": schema,
        "framework": "Zero Trust for AI Agents",
        "source": cat.controls()["source"],
        "target": target,
        "target_tier": tier,
        "profile": cat.profile_text(yes, no),
        "domains": domains or "ALL",
        "provenance": {"engine_version": __version__, "created_at": utc_now()},
        "requirements": rows,
    }


# --- recording -----------------------------------------------------------

UPDATE_FIELDS = {"id", "verdict", "evidence", "remediation", "notes"}


def _says_something(text):
    return any(c.isalnum() for c in text)


def fired_disqualifiers(row):
    """Probe hits showing that an anti-pattern which fails this control may be present."""
    probes = cat.disqualifier_probes()
    watched = {p: d for d in row["disqualified_by"] for p in probes.get(d, [])}
    return [(watched[s["probe"]], s) for s in row["probe_signals"]
            if s.get("probe") in watched and s["hits"]]


def only_documented(row):
    """True if every capability hit for this row is documentation, which is a claim, not proof."""
    kinds = {h["kind"] for s in row["probe_signals"] if s.get("polarity") == "capability" for h in s["hits"]}
    return kinds == {"doc"}


def apply_updates(cl, updates):
    """Validate every update, then apply them all. Returns warnings."""
    rows = {r["id"]: r for r in cl["requirements"]}
    seen = set()
    for n, u in enumerate(updates, 1):
        if not isinstance(u, dict):
            raise ZtaError(f"update {n} is not an object")
        rid = one_line(u.get("id", f"update {n}"))
        if set(u) - UPDATE_FIELDS:
            raise ZtaError(f"{rid}: unknown field(s): {one_line(', '.join(sorted(set(u) - UPDATE_FIELDS)))}")
        if not all(isinstance(v, str) for v in u.values()):
            raise ZtaError(f"{rid}: every field must be a string")
        if u.get("id") not in rows:
            raise ZtaError(f"{rid} is not in this checklist")
        if rid in seen:
            raise ZtaError(f"{rid} appears twice in the batch")
        seen.add(rid)
        verdict = u.get("verdict")
        if verdict not in cat.VERDICTS:
            raise ZtaError(f"{rid}: verdict must be one of {', '.join(cat.VERDICTS)}")
        if verdict != "NEEDS-EVIDENCE" and not _says_something(u.get("evidence", "")):
            raise ZtaError(f"{rid}: {verdict} needs evidence")
        if verdict == "FAIL" and not _says_something(u.get("remediation", rows[rid]["remediation"])):
            raise ZtaError(f"{rid}: FAIL needs a remediation")
        for f, v in u.items():
            kinds = find_secrets(v)
            if kinds:
                raise ZtaError(f"{rid}: {f} seems to contain a secret ({kinds[0]}); cite its location instead")
    warnings = []
    for u in updates:
        row = rows[u["id"]]
        row.update(u)
        if u["verdict"] != "PASS":
            continue
        for d, s in fired_disqualifiers(row):
            warnings.append(f"{row['id']}: PASS, but probe {s['probe']} ({d}) has a hit at "
                            f"{one_line(s['hits'][0]['at'])}. If it is real, this must be FAIL.")
        if only_documented(row):
            warnings.append(f"{row['id']}: PASS, but every probe hit is documentation. "
                            "Cite the code or configuration that implements it.")
    return warnings


# --- deciding ------------------------------------------------------------

def _scope(cl):
    if cl["target_tier"] not in cat.TIERS:
        raise ZtaError("checklist has an unknown target_tier")
    domains = cl.get("domains")
    if domains == "ALL":
        domains = None
    elif isinstance(domains, list) and domains and all(isinstance(d, str) for d in domains):
        domains = cat.parse_domains(",".join(domains))
    else:
        raise ZtaError("checklist field 'domains' is malformed")
    yes, no = cat.parse_profile(cl["profile"])
    return domains, [cat.new_row(c, s) for c, s in cat.in_scope(cl["target_tier"], yes, no, domains)]


def _row_problems(row, want):
    v = row["verdict"]
    if v not in cat.VERDICTS:
        yield f"invalid verdict '{one_line(v, 40)}'"
        return
    if any(row.get(f) != want[f] for f in want if f not in cat.ASSESSED):
        yield "differs from the bundled catalogue"
    if v != "NEEDS-EVIDENCE" and not _says_something(row["evidence"]):
        yield f"verdict {v} with no evidence"
    if v == "FAIL" and not _says_something(row["remediation"]):
        yield "FAIL with no remediation"
    if v == "PASS":
        for d, s in fired_disqualifiers({**row, "disqualified_by": want["disqualified_by"]}):
            yield (f"PASS, but probe {s['probe']} ({d}) has a hit at {one_line(s['hits'][0]['at'])}. "
                   "Confirm whether it is a real credential; if it is, this must be FAIL")


def evaluate(cl):
    """Everything the reports need. Rows are returned with catalogue text, never the file's."""
    domains, expected = _scope(cl)
    found = Counter(r["id"] for r in cl["requirements"])
    known = {w["id"] for w in expected}
    given = {r["id"]: r for r in cl["requirements"]}
    problems = [(one_line(i, 40), "is not in scope for this tier, profile and domains")
                for i in found if i not in known]
    problems += [(i, f"appears {n} times") for i, n in found.items() if n > 1 and i in known]
    rows, advisories, no_probe = [], [], {d for d, p in cat.disqualifier_probes().items() if not p}
    for want in expected:
        row = given.get(want["id"])
        if row is None:
            problems.append((want["id"], "is missing from the checklist"))
            rows.append({**want, "verdict": "NEEDS-EVIDENCE", "evidence": "", "sound": False})
            continue
        bad = list(_row_problems(row, want))
        problems += [(want["id"], b) for b in bad]
        merged = {**want, **{f: row[f] for f in cat.ASSESSED}, "sound": not bad}
        if merged["verdict"] not in cat.VERDICTS:
            merged["verdict"] = "NEEDS-EVIDENCE"
        rows.append(merged)
        if merged["verdict"] == "N/A" and want["applicability"] != "na":
            advisories.append((want["id"], "marked N/A by the assessor, not by the profile; check the reason"))
        if merged["verdict"] == "PASS":
            advisories += [(want["id"], f"confirm by inspection that {d} is absent; no probe can detect it")
                           for d in want["disqualified_by"] if d in no_probe]
    counts = Counter({v: 0 for v in cat.VERDICTS})
    counts.update(r["verdict"] for r in rows)
    applicable = len(rows) - counts["N/A"]
    return {"rows": rows, "counts": counts, "total": len(rows), "applicable": applicable,
            "problems": problems, "advisories": advisories, "domains": domains,
            "result": result(counts, applicable, len(problems)),
            "threats": threat_coverage(rows, cl["target_tier"])}


def result(counts, applicable, n_problems):
    """The verdict vocabulary: CONFORMANT, NON-CONFORMANT, INCOMPLETE or INCONCLUSIVE."""
    unfinished = [f"{counts['NEEDS-EVIDENCE']} unverified"] if counts["NEEDS-EVIDENCE"] else []
    if n_problems:
        unfinished.append(f"{n_problems} integrity problem{'s' if n_problems > 1 else ''}")
    detail = ", ".join(unfinished)
    if counts["FAIL"]:
        return f"NON-CONFORMANT (INCOMPLETE — {detail})" if detail else "NON-CONFORMANT"
    if detail:
        return f"INCOMPLETE ({detail})"
    if applicable == 0:
        return "INCONCLUSIVE (no applicable controls)"
    return "CONFORMANT"


def threat_coverage(rows, tier):
    """[(threat, state, detail)]. A PASS with an integrity problem covers nothing."""
    by_id = {r["id"]: r for r in rows}
    out = []
    for t in cat.threats():
        mapped = [c for c in cat.controls()["controls"] if t["id"] in c.get("threats", [])]
        at_tier = [c["id"] for c in mapped if cat.TIERS[c["min_tier"]] <= cat.TIERS[tier]]
        rated = [by_id[i] for i in at_tier if i in by_id]
        live = [r for r in rated if r["verdict"] != "N/A"]
        passed = [r["id"] for r in live if r["verdict"] == "PASS" and r["sound"]]
        still_open = [r["id"] for r in live if r["id"] not in passed]
        if not at_tier:
            state = "out of scope at this tier"
        elif not rated:
            state = "not assessed (domain not selected)"
        elif not live:
            state = "not applicable"
        else:
            state = "covered" if passed else "exposed"
        out.append({"threat": t, "state": state, "passed": passed, "open": still_open})
    return out
