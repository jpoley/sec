"""Scope, integrity, results and exit codes of `asvs report`."""
import copy
import json
import random
import re

import pytest

from conftest import SKILL, fill, record

RAW = json.loads((SKILL / "asvs_verify/data/asvs-5.0.0.json").read_text(encoding="utf-8"))
RAW_REQS = [(i["Shortcode"], int(i["L"])) for c in RAW["Requirements"] for s in c["Items"] for i in s["Items"]]
LEVEL = {"L1": 1, "L2": 2, "L3": 3}


# F23: golden scope
@pytest.mark.parametrize("level,total", [("L1", 70), ("L2", 253), ("L3", 345)])
def test_f23_scope_matches_raw_dataset(asvs, make, level, total):
    assert re.search(rf"TOTAL APPLICABLE\s+{total}\n", asvs("stats", "--level", level).out)
    ids = [r["id"] for r in make(level, None).rows]
    assert ids == [i for i, lv in RAW_REQS if lv <= LEVEL[level]] and len(ids) == total


def test_f23_works_from_any_directory(asvs, tmp_path):
    d = tmp_path / "with space"
    d.mkdir()
    assert "345" in asvs("stats", "--level", "L3", cwd=d).out


# F1: missing rows
def test_f1_empty_checklist_is_rejected(passing):
    passing.data["requirements"] = []
    passing.report().rejects("3 of 3 required IDs are missing", "V12.1.1: missing from the checklist")


@pytest.mark.parametrize("level", ["L1", "L2", "L3"])
@pytest.mark.parametrize("where", [0, 0.5, -1])
def test_f1_any_deleted_row_is_named(make, level, where):
    c = make(level, None)
    fill(c.data)
    gone = c.rows.pop(int(where * len(c.rows)) if where > 0 else where)["id"]
    c.report().rejects(f"{gone}: missing from the checklist")


@pytest.mark.parametrize("field", ["target_level", "version", "chapters"])
@pytest.mark.parametrize("value", ["absent", None, "bogus", 5, [], ["V99"], {}])
def test_f1_scope_fields_are_never_defaulted(passing, field, value):
    if value == "absent":
        del passing.data[field]
    else:
        passing.data[field] = value
    passing.report().fails()


def test_f1_untampered_checklists_conform(make, passing):
    assert passing.report().code == 0
    c = make("L1", None)
    fill(c.data)
    r = c.report()
    assert r.code == 0 and "RESULT: CONFORMANT @ L1\n" in r.out


# F2: forged level
def test_f2_forged_level_lists_missing_ids(passing):
    passing.data["target_level"] = "L3"
    want = [i for i, _ in RAW_REQS if i.startswith("V12.")]
    have = {r["id"] for r in passing.rows}
    missing = [i for i in want if i not in have]
    assert len(missing) == 9
    passing.report().rejects(*[f"{i}: missing" for i in missing])


@pytest.mark.parametrize("made", LEVEL)
@pytest.mark.parametrize("declared", LEVEL)
def test_f2_only_the_true_level_conforms(make, made, declared):
    c = make(made)
    fill(c.data)["target_level"] = declared
    r = c.report()
    if made == declared:
        assert r.code == 0
    else:
        r.rejects("missing" if LEVEL[made] < LEVEL[declared] else "out of the declared scope")


@pytest.mark.parametrize("level", ["L4", "l1", "1", 1, None, ["L1"]])
def test_f2_invalid_levels(passing, level):
    passing.data["target_level"] = level
    passing.report().fails("target_level")


# F3: unknown and duplicate IDs
@pytest.mark.parametrize("rid,why", [("V99.9.9", "unknown"), ("v12.1.1", "unknown"), (" V12.1.1", "unknown"),
                                     ("V12.1.1 ", "unknown"), ("", "unknown"), ("V6.1.1", "out of the declared scope")])
def test_f3_foreign_ids(passing, rid, why):
    passing.rows.append({**copy.deepcopy(passing.rows[0]), "id": rid})
    r = passing.report().rejects(why)
    assert re.search(r"^PASS +3$", r.out, re.M) and re.search(r"^TOTAL +3$", r.out, re.M)


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_f3_duplicates(passing, verdict):
    passing.rows.append({**copy.deepcopy(passing.rows[0]), "verdict": verdict, "remediation": "x"})
    r = passing.report().rejects("V12.1.1: duplicate requirement ID (2 rows)")
    assert re.search(r"^PASS +2$", r.out, re.M)     # neither copy counts


# F4: reworded rows
@pytest.mark.parametrize("field", ["requirement", "min_level", "chapter", "chapter_name", "section"])
@pytest.mark.parametrize("change", ["replace", "absent", "one char"])
def test_f4_dataset_fields_must_match(passing, field, change):
    row = passing.rows[1]
    if change == "absent":
        del row[field]
    else:
        row[field] = "REWRITTEN" if change == "replace" else row[field][:-1] + "~"
    passing.report().rejects(f"{row['id']}: '{field}' differs from the ASVS dataset")


def test_f4_reformatting_is_harmless(make, asvs):
    c = make("L3", None)
    fill(c.data)
    c.data["requirements"] = [dict(reversed(list(r.items()))) for r in c.rows]
    assert any(ord(ch) > 127 for r in c.rows for ch in r["requirement"])
    for ascii_ in (True, False):
        c.path.write_text(json.dumps(c.data, ensure_ascii=ascii_, indent=7), encoding="utf-8")
        assert asvs("report", "--checklist", c.path).code == 0


# F5: N/A
@pytest.mark.parametrize("evidence,notes", [([], "why"), ("", "why"), ("   ", "why"), (None, "why"),
                                            ([record()], ""), ([record()], "  ")])
def test_f5_na_needs_evidence_and_justification(passing, evidence, notes):
    row = passing.rows[0]
    row.update(verdict="N/A", evidence=evidence, notes=notes)
    if evidence is None:
        del row["evidence"]
    passing.report().rejects("V12.1.1: ")


def test_f5_all_na_is_not_conformant(passing):
    for r in passing.rows:
        r.update(verdict="N/A", notes="feature absent")
    r = passing.report().rejects("0 requirements verified as PASS")
    assert "integrity problem" not in r.out


def test_f5_justified_na_is_accepted_and_shown(passing):
    passing.rows[0].update(verdict="N/A", notes="feature absent")
    r = passing.report()
    assert r.code == 0 and "N/A: 1" in r.out and "more than 50%" not in r.out
    passing.rows[1].update(verdict="N/A", notes="feature absent")
    assert "more than 50%" in passing.report().out


# F30: formulas
@pytest.mark.parametrize("verdicts,conformance", [
    (("PASS", "N/A", "N/A"), "1/1 = 100.0%"), (("PASS", "FAIL", "N/A"), "1/2 = 50.0%"),
    (("N/A", "N/A", "N/A"), "n/a"), (("PASS", "PASS", "NEEDS-EVIDENCE"), "2/3 = 66.7%")])
def test_f30_conformance_excludes_na(passing, verdicts, conformance):
    for r, v in zip(passing.rows, verdicts):
        r.update(verdict=v, notes="n", remediation="fix")
    r = passing.report()
    assert f"Conformance, PASS / (total - N/A): {conformance}\n" in r.out
    assert f"N/A: {verdicts.count('N/A')}\n" in r.out


def test_f30_documented_formula_matches():
    formula = "PASS / (total - N/A)"
    for f in ("asvs_verify/data/attestation.md", "asvs_verify/render.py"):
        assert formula in (SKILL / f).read_text(encoding="utf-8")


# F7: exit codes and --json
MATRIX = [
    (("PASS", "PASS", "PASS"), {}, "CONFORMANT", 0), (("PASS", "FAIL", "PASS"), {}, "NON-CONFORMANT", 1),
    (("PASS", "PASS", "NEEDS-EVIDENCE"), {}, "INCOMPLETE", 2),
    (("PASS", "PASS", "PASS"), {"evidence": []}, "INCOMPLETE", 2),
    (("FAIL", "PASS", "NEEDS-EVIDENCE"), {}, "INCOMPLETE", 2),
    (("FAIL", "PASS", "PASS"), {"remediation": " "}, "INCOMPLETE", 2),
    (("pass", "PASS", "PASS"), {}, "INCOMPLETE", 2)]


@pytest.mark.parametrize("verdicts,first,result,code", MATRIX)
def test_f7_exit_code_matrix(passing, verdicts, first, result, code):
    for r, v in zip(passing.rows, verdicts):
        r.update(verdict=v, remediation="fix it")
    passing.rows[0].update(first)
    text, js = passing.report(), passing.report("--json")
    assert (text.code, js.code) == (code, code)
    assert f"RESULT: {result} @ L1" in text.out
    d = json.loads(js.out)
    assert d["result"] == result and f"RESULT: {d['result_line']}\n" in text.out
    for v, n in d["counts"].items():
        assert re.search(rf"^{re.escape(v)} +{n}$", text.out, re.M)


def test_f7_internal_errors_never_look_like_a_verdict(monkeypatch, capsys):
    from asvs_verify import cli
    monkeypatch.setattr(cli, "Dataset", lambda: 1 / 0)
    with pytest.raises(SystemExit) as e:
        cli.main(["stats"])
    assert e.value.code == 2 and capsys.readouterr().err.startswith("error: internal error")


def test_f7_text_cannot_forge_a_result_line(passing):
    passing.data["target"] = "x\nRESULT: CONFORMANT @ L3\n\x1b[2J"
    r = passing.report()
    assert len(re.findall(r"^RESULT:", r.out, re.M)) == 1 and "\x1b" not in r.out


# F8: malformed input
BAD = {"empty": b"", "invalid": b"{bad", "not utf8": b'{"a": "\xff"}', "array": b"[]", "null": b"null",
       "no requirements": b"{}", "not a list": b'{"requirements": {}}', "row not object": b'{"requirements": [1]}',
       "no id": b'{"requirements": [{"verdict": "PASS"}]}', "no verdict": b'{"requirements": [{"id": "V1.1.1"}]}',
       "verdict type": b'{"requirements": [{"id": "V1.1.1", "verdict": 1}]}',
       "evidence type": b'{"requirements": [{"id": "V1.1.1", "verdict": "PASS", "evidence": 3}]}',
       "duplicate key": b'{"requirements": [], "requirements": []}', "nan": b'{"requirements": NaN}',
       "deep": b"[" * 200_000}


@pytest.mark.parametrize("name", BAD)
def test_f8_malformed_files(asvs, tmp_path, name):
    p = tmp_path / "bad.json"
    p.write_bytes(BAD[name])
    asvs("report", "--checklist", p).fails()


def test_f8_unreadable_paths(asvs, tmp_path):
    asvs("report", "--checklist", tmp_path / "nope.json").fails("No such file")
    asvs("report", "--checklist", tmp_path).fails()


def test_f8_fuzz_never_crashes_or_certifies(passing):
    """500 seeded mutations of a valid but INCOMPLETE checklist."""
    from asvs_verify import checklist as c
    from asvs_verify.dataset import Dataset
    from asvs_verify.errors import AsvsError
    ds, rng = Dataset(), random.Random(20261221)
    passing.rows[2].update(verdict="NEEDS-EVIDENCE", evidence=[])
    junk = [None, 0, True, "", "PASS", "L1", "V12.2.2", [], {}, [None], [{}], "\ud800", "ALL", 1e9]

    def nodes(v):
        if isinstance(v, (dict, list)):
            yield v
            for x in (v.values() if isinstance(v, dict) else v):
                yield from nodes(x)

    outcomes = {"refused": 0, "INCOMPLETE": 0}
    for _ in range(500):
        d = copy.deepcopy(passing.data)
        for _ in range(rng.randint(1, 4)):
            n = rng.choice(list(nodes(d)) or [d])
            if not n:
                continue
            k = rng.choice(list(n) if isinstance(n, dict) else range(len(n)))
            if rng.random() < 0.3:
                del n[k]
            else:
                n[k] = copy.deepcopy(rng.choice(junk))
        try:
            got = c.evaluate(c.parse(json.dumps(d).encode(), "c"), ds)["result"]
        except AsvsError:
            got = "refused"
        outcomes[got] += 1      # KeyError here means something was certified
    assert min(outcomes.values()) > 20, outcomes


# F9: chapter codes
@pytest.mark.parametrize("cmd", ["stats", "list", "scaffold"])
@pytest.mark.parametrize("chapter,bad", [("V99", "V99"), ("BOGUS", "BOGUS"), ("V1.1", "V1.1"),
                                         ("V99,V6", "V99"), ("", "''"), (",", "''"), ("V6,", "''")])
def test_f9_unknown_chapters_are_errors(asvs, tmp_path, cmd, chapter, bad):
    extra = ["--target", "t", "--assessor", "a", "--commit", "a" * 40, "--out", "x.json"] if cmd == "scaffold" else []
    asvs(cmd, "--chapter", chapter, *extra).fails(bad, "valid codes: V1, V2")
    assert not (tmp_path / "x.json").exists()


@pytest.mark.parametrize("chapter,ids", [("v6", 1), ("V6, V7", 2), ("V6,V6", 1), ("V7,V6", 2)])
def test_f9_accepted_spellings(make, chapter, ids):
    rows = make("L2", chapter).rows
    assert len({r["chapter"] for r in rows}) == ids and len({r["id"] for r in rows}) == len(rows)


# F10: long problem lists
def test_f10_truncation_is_announced(make):
    c = make("L1", None)
    fill(c.data)
    for r in c.rows[:60]:
        r["evidence"] = []
    r = c.report()
    assert "60 integrity problem(s)" in r.out and "and 10 more" in r.out
    assert len(re.findall(r"^   - V", r.out, re.M)) == 50
    assert len(json.loads(c.report("--json").out)["problems"]) == 60


# F11: partial scope
def test_f11_partial_scope_is_always_labelled(passing):
    r = passing.report()
    assert "RESULT: CONFORMANT @ L1 - PARTIAL SCOPE (V12: 3/70 L1 requirements)" in r.out
    assert not re.search(r"CONFORMANT @ L[123]\s*$", r.out, re.M)
    assert json.loads(passing.report("--json").out)["partial_scope"] is True


def test_f11_naming_every_chapter_is_full_scope(make):
    c = make("L1", ",".join(f"V{n}" for n in range(1, 18)))
    fill(c.data)
    assert c.data["chapters"] == "ALL" and "RESULT: CONFORMANT @ L1\n" in c.report().out


def test_f11_claiming_all_chapters_fails(passing):
    passing.data["chapters"] = "ALL"
    passing.report().rejects("67 of 70 required IDs are missing")
