"""Evidence records, `asvs set`, `next`, `progress`, and secret handling."""
import copy
import hashlib
import json
import os
import secrets
import string
import subprocess

import pytest

from conftest import NOW, SKIPS, fill, only, record


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


# F6: record shape
@pytest.mark.parametrize("bad", ["looks fine", " . ", [], [{}], ["looks fine"], [None]])
def test_f6_non_records_are_rejected(passing, bad):
    passing.rows[0]["evidence"] = bad
    r = passing.report().rejects("V12.1.1: ")
    if bad and bad != [{}]:
        assert "re-record it with `asvs set`" in r.out


REQUIRED = {"file_line": ["ref", "excerpt", "sha256", "collected_at"], "config": ["ref", "excerpt", "sha256", "collected_at"],
            "doc": ["ref", "excerpt", "sha256", "collected_at"],
            "command": ["ref", "excerpt", "sha256", "collected_at", "tool", "tool_version"],
            "test": ["ref", "excerpt", "sha256", "collected_at", "tool", "tool_version"]}


@pytest.mark.parametrize("kind,field", [(k, f) for k, fs in REQUIRED.items() for f in ["kind", *fs]])
@pytest.mark.parametrize("value", [None, "", " . ", 7])
def test_f6_every_required_field(passing, kind, field, value):
    good = record(kind=kind, ref="a.py:1")
    passing.rows[0]["evidence"] = [good]
    assert passing.report().code == 0
    passing.rows[0]["evidence"] = [good, {**good, field: value}]
    why = {"kind": "kind must be", "sha256": "needs a sha256", "collected_at": "needs collected_at"}
    passing.report().rejects(why.get(field, f"non-empty {field}"))


@pytest.mark.parametrize("over", [{"sha256": "0" * 64}, {"collected_at": "yesterday"}, {"collected_at": "2026-13-01T00:00:00Z"},
                                  {"surprise": "x"}, {"excerpt": "changed after hashing", "sha256": sha("original")}])
def test_f6_hash_time_and_unknown_fields(passing, over):
    passing.rows[0]["evidence"] = [record(**over)]
    passing.report().rejects("V12.1.1: ")


# F6: checks against the target
@pytest.fixture
def target(tmp_path):
    d = tmp_path / "app"
    (d / "src").mkdir(parents=True)
    (d / "src/auth.py").write_text("import x\nMIN = 12\n\ndef f():\n    return MIN\n")
    (tmp_path / "outside.txt").write_text("MIN = 12\n")
    os.symlink(tmp_path / "outside.txt", d / "link.txt")
    return d


def cite(ref, excerpt="MIN = 12", kind="file_line"):
    return record(kind=kind, ref=ref, excerpt=excerpt, tool=None, tool_version=None)


@pytest.fixture
def report_on(passing, target):
    def call(rec, *args):
        passing.data["build_digest"] = "sha256:" + "0" * 64
        del passing.data["target_commit"], passing.data["target_dirty"]
        passing.rows[0]["evidence"] = [rec]
        try:
            return passing.report(*(args or ["--target-dir", target]))
        finally:
            passing.data["target_commit"] = passing.data["target_dirty"] = None
    return call


@pytest.mark.parametrize("ref,excerpt,why", [
    ("src/nope.py:2", "MIN = 12", "does not resolve"), ("src:1", "MIN = 12", "does not resolve"),
    ("src/auth.py:99", "MIN = 12", "past the end"), ("src/auth.py:4-99", "def f():", "past the end"),
    ("src/auth.py:1", "MIN = 12", "excerpt not found"), ("src/auth.py:2", "MIN = 13", "excerpt not found"),
    ("src/auth.py:2", "MIN = 12\n\ndef f():", "excerpt not found"),
    ("link.txt:1", "MIN = 12", "does not resolve"), ("../outside.txt:1", "MIN = 12", "relative path"),
    ("src/../../outside.txt:1", "MIN = 12", "relative path"), ("/etc/hosts:1", "localhost", "relative path"),
    ("src/auth.py", "MIN = 12", "path:line"), ("src/auth.py:0", "MIN = 12", "path:line"),
    ("src/auth.py:3-2", "MIN = 12", "reversed")])
def test_f6_refs_that_do_not_hold(report_on, ref, excerpt, why):
    report_on(cite(ref, excerpt)).rejects(why)


@pytest.mark.parametrize("rec", [cite("src/auth.py:2"), cite("src/auth.py:4-5", "def f():\n    return MIN"),
                                 cite("src/auth.py", "return MIN", "config"), cite("src/auth.py:2", kind="config")])
def test_f6_refs_that_hold(report_on, rec):
    r = report_on(rec)
    assert r.code == 0 and "NOT verified" not in r.out


def test_f6_unchecked_refs_are_declared(report_on, asvs):
    r = report_on(cite("src/auth.py:2"), "--json")
    assert r.code == 0 and json.loads(r.out)["refs_verified"] is False
    assert "evidence refs NOT verified against target" in json.loads(r.out)["warnings"][-1]


def test_f6_commands_in_a_checklist_never_run(passing, tmp_path):
    flag = tmp_path / "ran"
    passing.rows[0]["evidence"] = [record(ref=f"touch {flag}; $(touch {flag}) `touch {flag}`", tool=f"touch {flag}")]
    passing.report("--target-dir", tmp_path)
    passing.report()
    assert not flag.exists()


def test_f6_artifacts_are_checked(passing, tmp_path):
    raw = tmp_path / "scan.txt"
    raw.write_bytes(b"line one\nTLS 1.1 not offered\n")
    rec = record("TLS 1.1 not offered", artifact="scan.txt", sha256=sha(raw.read_text()))
    passing.rows[0]["evidence"] = [rec]
    assert passing.report().code == 0
    for over, why in [({"excerpt": "TLS 1.0 not offered"}, "not found in its artifact"), ({"artifact": "gone.txt"}, "missing"),
                      ({"artifact": "../scan.txt"}, "relative path"), ({"artifact": str(raw)}, "relative path")]:
        passing.rows[0]["evidence"] = [{**rec, **over}]
        passing.report().rejects(why)
    passing.rows[0]["evidence"] = [rec]
    raw.write_text("TLS 1.1 not offered (edited)\n")
    passing.report().rejects("artifact does not match its sha256")


# F20: set, next, progress
GOOD = ["--verdict", "PASS", "--kind", "command", "--ref", "check", "--excerpt", "ok 1", "--tool", "t", "--tool-version", "1"]


def test_f20_set_changes_only_its_row(asvs, make):
    c = make()
    before = json.loads(c.path.read_text())
    assert asvs("set", "V12.2.1", "--checklist", c.path, *GOOD).code == 0
    after = json.loads(c.path.read_text())
    assert after["requirements"][1]["verdict"] == "PASS"
    assert after["requirements"][1]["evidence"][0]["sha256"] == sha("ok 1")
    after["requirements"][1] = before["requirements"][1]
    assert after == before


@pytest.mark.parametrize("args", [
    ["V99.9.9", *GOOD], ["V6.1.1", *GOOD], ["V12.1.1", "--verdict", "PASS"], ["V12.1.1", "--verdict", "N/A"],
    ["V12.1.1", *GOOD, "--verdict", "N/A"], ["V12.1.1", *GOOD, "--verdict", "FAIL"],
    ["V12.1.1", *GOOD, "--excerpt", ""], ["V12.1.1", *GOOD, "--kind", "file_line", "--ref", "../x:1"],
    ["V12.1.1", *GOOD, "--tool", ""], ["V12.1.1", *GOOD, "--collected-at", "now"],
    ["V12.1.1", *GOOD, "--artifact", "nope.txt"], ["V12.1.1", "--verdict", "PASS", "--excerpt", "no kind"]])
def test_f20_invalid_set_leaves_the_file_alone(asvs, make, args):
    c = make()
    before = c.path.read_bytes()
    asvs("set", args[0], "--checklist", c.path, *args[1:]).fails()
    assert c.path.read_bytes() == before


def test_f20_append_and_reset(asvs, make):
    c = make()
    for extra in ([], ["--append"]):
        assert asvs("set", "V12.1.1", "--checklist", c.path, *GOOD, *extra).code == 0
    row = lambda: json.loads(c.path.read_text())["requirements"][0]
    assert len(row()["evidence"]) == 2
    assert asvs("set", "V12.1.1", "--checklist", c.path, "--verdict", "NEEDS-EVIDENCE").code == 0
    assert row()["evidence"] == []


def test_f20_interrupted_write_keeps_the_original(passing, monkeypatch, tmp_path):
    from asvs_verify import checklist
    before = passing.path.read_bytes()

    def crash(*_):
        raise KeyboardInterrupt
    monkeypatch.setattr(checklist.os, "replace", crash)
    with pytest.raises(KeyboardInterrupt):
        checklist.write_atomic(passing.path, "new")
    assert passing.path.read_bytes() == before
    assert [p.name for p in tmp_path.iterdir()] == [passing.path.name]


def test_f20_parallel_updates_all_land(python, make):
    c = make("L2", "V6")
    ids = [r["id"] for r in c.rows[:20]]
    procs = [subprocess.Popen([python.parent / "asvs", "set", i, "--checklist", c.path, *GOOD],
                              stdout=subprocess.DEVNULL) for i in ids]
    assert [p.wait() for p in procs] == [0] * 20
    rows = json.loads(c.path.read_text())["requirements"]
    assert [r["id"] for r in rows if r["verdict"] == "PASS"] == ids


def test_f20_full_l2_using_only_set(asvs, make):
    c = make("L2", None)
    for r in c.rows:
        assert asvs("set", r["id"], "--checklist", c.path, *GOOD).code == 0
    r = asvs("report", "--checklist", c.path)
    assert r.code == 0 and "RESULT: CONFORMANT @ L2\n" in r.out and "TOTAL              253" in r.out


def test_f20_progress_and_next(asvs, make):
    c = make("L1", "V6,V12")
    asvs("set", "V12.1.1", "--checklist", c.path, *GOOD)
    p, r = (json.loads(asvs(cmd, "--checklist", c.path, "--json").out) for cmd in ("progress", "report"))
    assert p["counts"] == r["counts"] and p["counts"]["PASS"] == 1
    n = asvs("next", "--checklist", c.path, "--chapter", "V12", "--limit", "1").out
    assert "[V12.2.1 L1]" in n and "V12.1.1" not in n and "V6." not in n and "2 left, showing 1" in n


def test_f20_symlink_survives(asvs, make, tmp_path):
    c, link = make(), tmp_path / "link.json"
    link.symlink_to(c.path)
    assert asvs("set", "V12.1.1", "--checklist", link, *GOOD).code == 0
    assert link.is_symlink() and json.loads(c.path.read_bytes())["requirements"][0]["verdict"] == "PASS"


@only(os.name != "nt", "test_f20_mode_survives")
def test_f20_mode_survives(asvs, make):
    c = make()
    c.path.chmod(0o600)
    if c.path.stat().st_mode & 0o777 != 0o600:
        pytest.skip(SKIPS["test_f20_mode_survives"])
    assert asvs("set", "V12.1.1", "--checklist", c.path, *GOOD).code == 0
    assert c.path.stat().st_mode & 0o777 == 0o600


# F34: secrets. Generated at run time so that none are committed.
def rnd(n, alphabet=string.ascii_letters + string.digits):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def make_secrets():
    up = string.ascii_uppercase + string.digits
    return {"aws": "AKIA" + rnd(16, up), "github": "ghp_" + rnd(36), "github pat": "github_pat_" + rnd(60),
            "jwt": ".".join(["eyJ" + rnd(20), "eyJ" + rnd(30), rnd(40)]), "url": f"postgres://app:{rnd(12)}@db/x",
            "pem": "-----BEGIN RSA PRIVATE " + f"KEY-----\n{rnd(64)}\n-----END RSA PRIVATE " + "KEY-----"}


@pytest.mark.parametrize("name", make_secrets())
def test_f34_secrets_are_refused_and_never_echoed(asvs, make, passing, name):
    secret = make_secrets()[name]
    core = secret.split("\n")[1] if "\n" in secret else secret
    c = make()
    before = c.path.read_bytes()
    for flag in ("--excerpt", "--ref", "--notes"):
        r = asvs("set", "V12.1.1", "--checklist", c.path, *GOOD, flag, f"found {secret} here").fails("secret")
        assert core not in r.out + r.err and c.path.read_bytes() == before
    text = f"found {secret} here"
    for where in ("excerpt", "notes", "target"):
        d = copy.deepcopy(passing.data)
        if where == "excerpt":
            passing.rows[0]["evidence"] = [record(text)]
        elif where == "notes":
            passing.rows[0]["notes"] = text
        else:
            passing.data["target"] = text
        r = passing.report().rejects("secret")
        out = asvs("render", "--full", "--checklist", passing.path)
        assert out.code == 2 and core not in r.out + r.err + out.out + out.err
        passing.data = d


@pytest.mark.parametrize("name", make_secrets())
def test_f34_render_layer_redacts_too(name):
    from asvs_verify.textsafe import md
    secret = make_secrets()[name]
    out = md(f"a {secret} b", keep_newlines=True)
    assert (secret.split("\n")[1] if "\n" in secret else secret) not in out and "REDACTED" in out


@pytest.mark.parametrize("ok", ["src/a.py:42", "a" * 40, sha("x"), "https://example.org/docs?id=1", "AKIA", "user@example.org"])
def test_f34_ordinary_evidence_is_not_flagged(asvs, make, ok):
    assert asvs("set", "V12.1.1", "--checklist", make().path, *GOOD, "--excerpt", ok).code == 0
