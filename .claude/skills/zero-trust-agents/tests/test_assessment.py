"""Issues 2 (set, status), 3 (provenance), 4 (render, threats), 5 (integrity), 10 (results, issues)."""
import json
import re
import subprocess
import sys
from collections import Counter

import pytest

from conftest import REPO, SKILL, git, run
from zta_verify import assess
from zta_verify import catalog as cat

F = ("--tier", "foundation")


# --- issue 2: set and status ---------------------------------------------

def test_i2_set_changes_one_control_only(make):
    c = make(*F)
    c.edit(lambda d: d["requirements"][0].update(probe_signals=[
        {"probe": "agent_identity", "polarity": "capability", "hits": [{"at": "a.py:1", "kind": "code"}]}]))
    before = c.data
    c.set("ZT-IDN-1F", "FAIL", "--evidence", "a.py:1 é", "--remediation", "add ids", "--notes", "n").ok()
    before["requirements"][0].update(verdict="FAIL", evidence="a.py:1 é", remediation="add ids", notes="n")
    assert c.data == before


@pytest.mark.parametrize("args, why", [
    (["--id", "ZT-NOPE-1", "--verdict", "PASS", "--evidence", "x"], "not in this checklist"),
    (["--id", "ZT-IDN-1F", "--verdict", "MAYBE", "--evidence", "x"], "invalid choice"),
    (["--id", "ZT-IDN-1F", "--verdict", "PASS"], "needs evidence"),
    (["--id", "ZT-IDN-1F", "--verdict", "PASS", "--evidence", " -- "], "needs evidence"),
    (["--id", "ZT-IDN-1F", "--verdict", "N/A"], "needs evidence"),
    (["--id", "ZT-IDN-1F", "--verdict", "FAIL", "--remediation", "x"], "needs evidence"),
    (["--id", "ZT-IDN-1F", "--verdict", "FAIL", "--evidence", "x"], "needs a remediation"),
    (["--id", "ZT-IDN-1F", "--verdict", "PASS", "--evidence", "key AKIA" + "ABCDEFGHIJKLMNOP"], "secret"),
    (["--id", "ZT-IDN-1F"], "--verdict"),
])
def test_i2_set_rejects_what_report_would(make, args, why):
    c = make(*F)
    before = c.path.read_bytes()
    r = c("set", *args).fails(why)
    assert c.path.read_bytes() == before and "ABCDEFGHIJKLMNOP" not in r.err


def test_i2_batch_is_all_or_nothing(make, tmp_path):
    c, batch = make(*F), tmp_path / "b.json"
    good = {"id": "ZT-IDN-1F", "verdict": "PASS", "evidence": "a.py:1"}
    before = c.path.read_bytes()
    for bad, why in [({"id": "ZT-IDN-2F", "verdict": "PASS"}, "needs evidence"), (good, "twice"),
                     ({**good, "id": "ZT-IDN-2F", "capability": "x"}, "unknown field"), ("x", "not an object"),
                     ({**good, "id": "ZT-IDN-2F", "evidence": 1}, "string")]:
        batch.write_text(json.dumps([good, bad]))
        c("set", "--batch", batch).fails(why)
        assert c.path.read_bytes() == before
    batch.write_text(json.dumps([good, {**good, "id": "ZT-IDN-2F"}]))
    c("set", "--batch", batch).ok()
    assert [c.row(i)["verdict"] for i in ("ZT-IDN-1F", "ZT-IDN-2F")] == ["PASS", "PASS"]


def test_i2_set_warns_when_a_disqualifier_fired(make, tree):
    c = make(*F)
    c("probe", "--target", tree({"a.py": f'password = "{"x" * 20}"\n'})).ok()
    r = c.set("ZT-CRED-1", "PASS", "--evidence", "a.py:1").ok()
    assert "warning: ZT-CRED-1" in r.err and "a.py:1" in r.err and c.row("ZT-CRED-1")["verdict"] == "PASS"
    assert c.set("ZT-OBS-1F", "PASS", "--evidence", "a.py:1").ok().err == ""


def test_i2_parallel_sets_all_land(make):
    c = make(*F)
    ids = [r["id"] for r in c.data["requirements"]][:12]
    ps = [subprocess.Popen([sys.executable, str(SKILL / "zta.py"), "set", "--checklist", str(c.path), "--id", i,
                            "--verdict", "PASS", "--evidence", "x"], stdout=subprocess.DEVNULL) for i in ids]
    assert [p.wait() for p in ps] == [0] * len(ids)
    assert sum(r["verdict"] == "PASS" for r in c.data["requirements"]) == len(ids)


def test_i2_set_waits_for_the_lock(make):
    import fcntl
    import os
    c = make(*F)
    fd = os.open(c.path.parent, os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    p = subprocess.Popen([sys.executable, str(SKILL / "zta.py"), "set", "--checklist", str(c.path), "--id", "ZT-IDN-1F",
                          "--verdict", "PASS", "--evidence", "x"], stdout=subprocess.DEVNULL)
    with pytest.raises(subprocess.TimeoutExpired):
        p.wait(timeout=2)
    assert c.row("ZT-IDN-1F")["verdict"] == "NEEDS-EVIDENCE"
    os.close(fd)
    assert p.wait(timeout=30) == 0 and c.row("ZT-IDN-1F")["verdict"] == "PASS"


def test_i2_failed_write_keeps_the_checklist(make, monkeypatch):
    from zta_verify import store
    c = make(*F)
    before = c.path.read_bytes()
    monkeypatch.setattr(store.os, "replace", lambda *_: (_ for _ in ()).throw(OSError(28, "No space left")))
    with pytest.raises(cat.ZtaError, match="No space left"):
        store.write(c.path, "{}")
    assert c.path.read_bytes() == before and [p.name for p in c.path.parent.glob(".c*")] == []


def test_i2_status_groups_open_work(make):
    c = make(*F)
    c.set("ZT-IDN-1F", "PASS", "--evidence", "x").ok()
    r = c("status", "--domain", "IDN").ok()
    assert "IDN   1/2 recorded" in r.out and "IDN / hybrid" in r.out and "ZT-IDN-2F" in r.out
    assert "ZT-IDN-1F" not in r.out and "ZT-ACC" not in r.out and r.out.endswith("1 control(s) need evidence\n")
    assert "recorded" not in c("status", "--open").ok().out
    c.edit(lambda d: d["requirements"][0].update(evidence=""))
    assert "ZT-IDN-1F: verdict PASS with no evidence" in c("status", "--open").ok().out


# --- issue 3: provenance -------------------------------------------------

def test_i3_scaffold_and_probe_stamp_provenance(make, tree):
    from zta_verify import __version__
    c = make(*F)
    assert c.data["provenance"]["engine_version"] == __version__
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", c.data["provenance"]["created_at"])
    assert "Commit: not recorded" in c("report").ok().out
    t = tree({"a.py": "x\n"}, commit=True)
    c("probe", "--target", t).ok()
    p = c.data["provenance"]
    head = git(t, "rev-parse", "HEAD")
    assert (p["target_path"], p["target_commit"], p["target_dirty"]) == (str(t.resolve()), head, False)
    (t / "a.py").write_text("y\n")
    c("probe", "--target", t).ok()
    assert c.data["provenance"]["target_dirty"] is True
    for text in (c("report").ok().out, c("report", "--format", "md").ok().out):
        for want in (head, "uncommitted changes", p["probed_at"][:10], f"zta {__version__}"):
            assert want in text
        assert str(t.resolve()) in text.replace("&#95;", "_")


def test_i3_new_commit_is_called_out(make, tree):
    c, t = make(*F), tree({"a.py": "x\n"}, commit=True)
    assert "commit changed" not in c("probe", "--target", t).ok().out
    assert "commit changed" not in c("probe", "--target", t).ok().out
    git(t, "commit", "-q", "--allow-empty", "-m", "y")
    assert "commit changed" in c("probe", "--target", t).ok().out


def test_i3_target_without_git(make, tree):
    c = make(*F)
    c("probe", "--target", tree({"a.py": "x\n"})).ok()
    assert c.data["provenance"]["target_commit"] is None and "not a git repository" in c("report").ok().out


def test_i3_source_date_epoch(zta):
    out = zta("scaffold", "--target", "t", *F, SOURCE_DATE_EPOCH="0").ok().out
    assert json.loads(out)["provenance"]["created_at"] == "1970-01-01T00:00:00Z"
    zta("scaffold", "--target", "t", SOURCE_DATE_EPOCH="soon").fails("SOURCE_DATE_EPOCH")


def test_i3_hostile_git_config_is_not_run(make, tree, tmp_path):
    t, mark = tree({"a.py": "x\n", ".gitattributes": "* filter=x\n"}, commit=True), tmp_path / "ran"
    git(t, "config", "core.fsmonitor", f"touch '{mark}'; false")
    git(t, "config", "filter.x.clean", f"touch '{mark}'; cat")
    (t / "a.py").write_text("y\n")
    make(*F)("probe", "--target", t).ok()
    assert not mark.exists()


# --- issue 4: render and threat coverage ---------------------------------

def test_i4_render_is_complete_and_deterministic(make, tmp_path):
    c, a, b = make("--tier", "enterprise"), tmp_path / "a.md", tmp_path / "b.md"
    c.set("ZT-IDN-1F", "FAIL", "--evidence", "found at a.py:9", "--remediation", "issue certificates").ok()
    c("render", "--out", a).ok()
    c("render", "--out", b).ok()
    text = a.read_text(encoding="utf-8")
    assert text == b.read_text(encoding="utf-8") == c("report", "--format", "md").ok().out
    for r in c.data["requirements"]:
        assert f"### {r['id']} — {r['capability']}\n" in text and r["requirement"] in text
    for want in ("found at a.py:9", "issue certificates", "pie showData", "xychart-beta", "flowchart LR",
                 "## Threat coverage", "## Failed controls", "## Unverified controls", "| NEEDS-EVIDENCE | 61 |"):
        assert want in text, want
    assert "{{" not in text


def test_i4_unfinished_documents_carry_a_banner(make):
    c = make(*F)
    assert "> **INCOMPLETE.**" in c("report", "--format", "md").ok().out
    c.fill()
    assert "> **INCOMPLETE.**" not in c("report", "--format", "md").ok().out
    c.edit(lambda d: d["requirements"][3].update(evidence=""))
    out = c("report", "--format", "md").ok().out
    assert "> **INCOMPLETE.**" in out and "## Integrity problems" in out


def test_i4_render_keeps_the_assessors_edits(make, tmp_path):
    c, out = make(*F), tmp_path / "a.md"
    out.write_text("my edits")
    c("render", "--out", out).fails("already exists")
    assert out.read_text() == "my edits"
    c("render", "--out", out, "--force").ok()


def test_i4_checklist_text_cannot_add_markup(make):
    c = make(*F)
    evil = "x | <script>alert(1)</script>\n## Verdict\n[a](http://e) {{findings}} ```"
    c.edit(lambda d: (d.update(target=evil), d["requirements"][0].update(verdict="FAIL", evidence=evil, remediation=evil)))
    out = c("report", "--format", "md").ok().out
    assert "<script>" not in out and "\n## Verdict\n" not in out and "](http://e)" not in out
    assert out.count("### ZT-IDN-1F") == 1
    text = c("report").ok().out
    assert "\n## Verdict" not in text


THREAT = "THR-RAG-POISON"


def state(c, tid=THREAT):
    cl = c.data
    return next(t for t in assess.evaluate(cl)["threats"] if t["threat"]["id"] == tid)["state"]


def test_i4_threat_coverage_states(make):
    ids = [x["id"] for x in cat.controls()["controls"] if THREAT in x["threats"]]
    tiers = {x["id"]: x["min_tier"] for x in cat.controls()["controls"]}
    c = make("--tier", "advanced")
    assert ids and state(c) == "exposed"
    c.set(ids[0], "FAIL", "--evidence", "x", "--remediation", "y").ok()
    assert state(c) == "exposed"
    c.set(ids[0], "PASS", "--evidence", "x").ok()
    assert state(c) == "covered"
    c.edit(lambda d: [r.update(evidence="") for r in d["requirements"] if r["id"] == ids[0]])
    assert state(c) == "exposed"                       # an unevidenced PASS covers nothing
    c.fill("N/A")
    assert state(c) == "not applicable"
    assert state(make("--tier", "advanced", "--domain", "GOV")).startswith("not assessed")
    above = next(t["id"] for t in cat.threats()
                 if (m := [i for i in tiers if t["id"] in next(x for x in cat.controls()["controls"] if x["id"] == i)["threats"]])
                 and all(tiers[i] != "foundation" for i in m))
    assert state(make(*F), above) == "out of scope at this tier"


def test_i4_exposed_threats_sit_next_to_the_result(make):
    c = make(*F)
    lines = c("report").ok().out.splitlines()
    assert lines[-2].startswith("EXPOSED THREATS: ") and "Direct prompt injection" in lines[-2]
    assert lines[-1].startswith("RESULT: ")
    md = c("report", "--format", "md").ok().out
    assert md.index("**Exposed threats") < md.index("## Verdicts")


# --- issue 5: integrity machinery ----------------------------------------

@pytest.mark.parametrize("change, why", [
    (lambda d: d["requirements"].pop(), "is missing from the checklist"),
    (lambda d: d.update(requirements=d["requirements"][:1]), "is missing from the checklist"),
    (lambda d: d["requirements"].append(d["requirements"][0]), "appears 2 times"),
    (lambda d: d["requirements"].append({**d["requirements"][0], "id": "ZT-FAKE-1"}), "is not in scope"),
    (lambda d: d["requirements"][0].update(requirement="Do nothing."), "differs from the bundled catalogue"),
    (lambda d: d["requirements"][0].update(applicability="na"), "differs from the bundled catalogue"),
    (lambda d: d["requirements"][3].update(disqualified_by=[]) or d["requirements"][1].update(disqualified_by=[]),
     "differs from the bundled catalogue"),
    (lambda d: d["requirements"][0].update(evidence="  "), "PASS with no evidence"),
    (lambda d: d["requirements"][0].update(verdict="N/A", evidence=""), "N/A with no evidence"),
    (lambda d: d["requirements"][0].update(verdict="FAIL"), "FAIL with no remediation"),
    (lambda d: d["requirements"][0].update(verdict="YES"), "invalid verdict 'YES'"),
    (lambda d: d.update(target_tier="enterprise"), "is missing from the checklist"),
])
def test_i5_report_flags_each_violation(make, change, why):
    c = make(*F).fill()
    assert c("report").ok().result == "CONFORMANT @ foundation"
    c.edit(change)
    r = c("report").ok()
    assert why in r.out and "INCOMPLETE" in r.result, r.out


def test_i5_pass_over_a_fired_disqualifier_is_flagged(make, tree):
    c = make(*F).fill()
    c("probe", "--target", tree({"a.py": f'api_key = "{"k" * 20}"\n'})).ok()
    r = c("report").ok()
    assert "ZT-IDN-2F: PASS, but probe secrets_in_code" in r.out and "a.py:1" in r.out and "INCOMPLETE" in r.result
    c.edit(lambda d: [x.update(disqualified_by=[]) for x in d["requirements"]])
    assert "ZT-IDN-2F: PASS, but probe secrets_in_code" in c("report").ok().out


def test_i5_undetectable_disqualifiers_need_confirmation(make):
    out = make(*F).fill()("report").ok().out
    assert "ZT-CRED-1: confirm by inspection that AP-SHARED-CRED is absent" in out
    c = make(*F).fill()
    c.set("ZT-IDN-1F", "N/A", "--evidence", "none").ok()
    assert "ZT-IDN-1F: marked N/A by the assessor" in c("report").ok().out


@pytest.mark.parametrize("raw", ["", "[]", "{}", "nope", '{"requirements": 3}', '{"a": 1, "a": 2}', "\udcff"])
def test_i5_malformed_checklists_are_clean_errors(zta, tmp_path, raw):
    p = tmp_path / "x.json"
    p.write_bytes(raw.encode("utf-8", "surrogateescape"))
    for cmd in ("report", "status", "issues"):
        zta(cmd, "--checklist", p).fails()
    zta("report", "--checklist", tmp_path / "missing").fails("cannot read")


def test_i5_duplicate_keys_are_rejected(make):
    """JSON parsers disagree about which value wins, so a reader could see another verdict."""
    c = make(*F)
    text = c.path.read_text(encoding="utf-8")
    c.path.write_text(text.replace('"verdict": ', '"verdict": "PASS", "verdict": ', 1), encoding="utf-8")
    c("report").fails("not valid")


def test_i5_malformed_rows_are_clean_errors(make):
    for change in (lambda r: r.update(evidence=None), lambda r: r.pop("verdict"),
                   lambda r: r.update(probe_signals=[{"hits": [3]}]), lambda r: r.update(probe_signals="x")):
        c = make(*F)
        c.edit(lambda d: change(d["requirements"][0]))
        c("report").fails("row 1")


def test_i5_profile_is_three_state():
    assert cat.parse_profile(None) == (set(), set())
    assert cat.parse_profile("uses_tools, !multi_agent") == ({"uses_tools"}, {"multi_agent"})
    assert cat.parse_profile("all") == (set(cat.PROFILE_FLAGS), set())
    for bad in ("nope", "!nope", "uses_tools,!uses_tools"):
        with pytest.raises(cat.ZtaError):
            cat.parse_profile(bad)
    for text in ("", "uses_tools,!multi_agent"):
        assert cat.profile_text(*cat.parse_profile(text)) == text


@pytest.mark.parametrize("gates, yes, no, want", [
    (["always"], (), (), "applies"), (["always"], (), ("a",), "applies"),
    (["a"], ("a",), (), "applies"), (["a"], (), (), "unknown"), (["a"], (), ("a",), "na"),
    (["a", "b"], (), ("a",), "unknown"), (["a", "b"], (), ("a", "b"), "na"),
    (["a", "b"], ("b",), ("a",), "applies"), (["a"], ("b",), (), "unknown"),
])
def test_i5_applicability_truth_table(gates, yes, no, want):
    assert cat.applicability({"applies_when": gates}, set(yes), set(no)) == want


def test_i5_only_negation_gives_na(make):
    na = lambda *a: {r["id"] for r in make(*a).data["requirements"] if r["verdict"] == "N/A"}
    assert na("--tier", "enterprise") == na("--tier", "enterprise", "--profile", "uses_tools") == set()
    got = na("--tier", "enterprise", "--profile", "!uses_tools")
    assert got and all(i.startswith("ZT-TOOL-") for i in got)


def test_i5_tiers_are_cumulative():
    ids = [{c["id"] for c, _ in cat.in_scope(t, set(), set())} for t in cat.TIERS]
    assert ids[0] < ids[1] < ids[2] and len(ids[2]) == 77


@pytest.mark.parametrize("name, change, why", [
    ("controls.json", lambda d: d["controls"][0].update(capability="Unique labels"), "ZT-IDN-1F: capability"),
    ("controls.json", lambda d: d["controls"][0].update(implementation="Do nothing."), "ZT-IDN-1F: implementation"),
    ("controls.json", lambda d: d["controls"][-1].update(implementation="Reworded text that is long enough to count."),
     "ZT-DEF-5: no sentence"),
    ("controls.json", lambda d: d["controls"][0].update(paper_anchor="#nowhere"), "matches no heading"),
    ("controls.json", lambda d: d["controls"][3].update(disqualified_by=[]), "listed only"),
    ("controls.json", lambda d: d["controls"][0].update(disqualified_by=["AP-FRICTION"]), "listed only"),
    ("controls.json", lambda d: d["controls"][0].update(probes=["nope"]), "unknown probe"),
    ("controls.json", lambda d: d["controls"][0].update(probes=[]), "needs either probes"),
    ("controls.json", lambda d: d["controls"].append(d["controls"][0]), "duplicate control id"),
    ("anti-patterns.json", lambda d: d["anti_patterns"][0]["fails"].append("ZT-IDN-1F"), "listed only"),
    ("anti-patterns.json", lambda d: d["anti_patterns"][0].update(quote="Keys are fine."), "quote is not verbatim"),
    ("threats.json", lambda d: d["threats"][0].update(quote="Harmless."), "quote is not verbatim"),
])
def test_i5_verify_dataset_catches_edits(zta, skill_copy, name, change, why):
    zta("verify-dataset", skill=skill_copy).ok()
    p = skill_copy / "zta_verify/data" / name
    d = json.loads(p.read_text(encoding="utf-8"))
    change(d)
    p.write_text(json.dumps(d), encoding="utf-8")
    zta("verify-dataset", skill=skill_copy).fails(why)


# --- issue 10: results and issues ----------------------------------------

@pytest.mark.parametrize("p, f, na, ne, problems, want", [
    (3, 0, 0, 0, 0, "CONFORMANT"), (3, 0, 9, 0, 0, "CONFORMANT"),
    (2, 1, 0, 0, 0, "NON-CONFORMANT"),
    (0, 1, 0, 12, 0, "NON-CONFORMANT (INCOMPLETE — 12 unverified)"),
    (0, 1, 0, 0, 1, "NON-CONFORMANT (INCOMPLETE — 1 integrity problem)"),
    (1, 0, 0, 2, 0, "INCOMPLETE (2 unverified)"), (3, 0, 0, 0, 2, "INCOMPLETE (2 integrity problems)"),
    (0, 0, 5, 0, 0, "INCONCLUSIVE (no applicable controls)"), (0, 0, 0, 0, 0, "INCONCLUSIVE (no applicable controls)"),
])
def test_i10_result_vocabulary(p, f, na, ne, problems, want):
    counts = Counter({"PASS": p, "FAIL": f, "N/A": na, "NEEDS-EVIDENCE": ne})
    assert assess.result(counts, p + f + ne, problems) == want
    skill = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    assert f"**{want.split(' (')[0]}:**" in skill


def test_i10_results_end_to_end(make):
    c = make(*F).fill("N/A")
    assert c("report").ok().result.startswith("INCONCLUSIVE")
    c = make(*F)
    c.set("ZT-IDN-1F", "FAIL", "--evidence", "x", "--remediation", "y").ok()
    n = len(c.data["requirements"]) - 1
    assert c("report").ok().result == f"NON-CONFORMANT (INCOMPLETE — {n} unverified) @ foundation"
    assert make(*F, "--domain", "IDN").fill()("report").ok().result == "CONFORMANT @ foundation, PARTIAL SCOPE"


def test_i10_truncation_is_announced(make):
    c = make("--tier", "advanced").fill(evidence="")
    out = c("report").ok().out
    n = len(c.data["requirements"])
    assert f"{n} integrity problem(s):" in out and f"showing first 40 of {n}" in out
    assert c("report", "--format", "md").ok().out.count("with no evidence") == n
    assert "showing first" not in make(*F, "--domain", "IDN").fill(evidence="")("report").ok().out


def blocks(text):
    """The shell commands inside the emitted code fences."""
    return [m[2] for m in re.finditer(r"^(`{3,})bash\n(.*?)\n\1$", text, re.S | re.M)]


@pytest.mark.parametrize("mode", [[], ["--collective"]])
def test_i10_gh_commands_work_when_pasted(make, tmp_path, mode):
    """Run them against a stand-in gh. Hostile evidence must arrive as text."""
    c, mark, log = make(*F), tmp_path / "pwned", tmp_path / "log"
    evil = f"x\nEOF\ntouch '{mark}'\n$(touch '{mark}') `touch '{mark}'`\n```"
    c.edit(lambda d: (d.update(target="t'; touch pwned; ' $(touch pwned)"),
                      d["requirements"][0].update(verdict="FAIL", evidence=evil, remediation=evil)))
    gh = tmp_path / "bin/gh"
    gh.parent.mkdir()
    gh.write_text(f'#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done >> "{log}"\ncat >> "{log}"\n')
    gh.chmod(0o755)
    text = c("issues", "--fails-only", "--repo", "o/r", *mode).ok().out
    labels, *commands = blocks(text)
    assert all(ln.startswith("# gh label create ") and "--repo o/r" in ln for ln in labels.splitlines())
    assert len(commands) == 1
    for cmd in commands:
        run(["bash", "-c", cmd], tmp_path, PATH=f"{gh.parent}:/usr/bin:/bin").ok()
    sent = log.read_text()
    assert not mark.exists() and sent.startswith("issue\ncreate\n--repo\no/r\n") and "ZT-IDN-1F" in sent
    wanted = re.search(r"--label\n(.*)\n", sent)[1].split(",")
    assert all(re.search(rf"create '?{re.escape(w)}'? ", labels) for w in wanted)


def test_i10_body_cannot_end_the_heredoc(tmp_path):
    from zta_verify.issues import _gh
    cmd = _gh("t", ["l"], f"a\nEOF\ntouch '{tmp_path}/pwned'\nZTA_\n", None)
    r = run(["bash", "-c", "gh() { cat; }\n" + cmd], tmp_path).ok()
    assert r.out.startswith("a\nEOF\ntouch ") and not (tmp_path / "pwned").exists()


def test_i10_repo_is_validated(make):
    c = make(*F)
    c("issues", "--repo", "x; rm").fails("owner/name")
    assert "--repo" not in c("issues").ok().out
    assert make(*F).fill()("issues").ok().out == "No open controls.\n"
