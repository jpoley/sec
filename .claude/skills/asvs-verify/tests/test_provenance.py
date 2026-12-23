"""Versions, dataset pinning, git provenance, tool map and output files."""
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import subprocess

import pytest

from conftest import SKILL, fill, run

DATA = SKILL / "asvs_verify/data"
WHO = ["--target", "t", "--assessor", "a"]


@pytest.fixture
def broken(tmp_path, python):
    """A private copy of the package whose data files can be damaged."""
    shutil.copytree(SKILL / "asvs_verify", tmp_path / "pkg/asvs_verify", ignore=shutil.ignore_patterns("__pycache__"))
    data = tmp_path / "pkg/asvs_verify/data"
    return data, lambda *a: run([python, "-m", "asvs_verify", *a], tmp_path / "pkg")


# F16
def test_f16_version(asvs, python):
    r = asvs("--version")
    m = re.fullmatch(r"asvs (\d+\.\d+\.\d+) \(ASVS 5\.0\.0, sha256:([0-9a-f]{64})\)\n", r.out)
    assert r.code == 0 and m
    meta = run([python, "-c", "import importlib.metadata as m; print(m.version('asvs-verify'))"], SKILL.parent).out
    assert meta.strip() == m[1] != "5.0.0"
    assert m[2] == hashlib.sha256((DATA / "asvs-5.0.0.json").read_bytes()).hexdigest()


# F17
@pytest.mark.parametrize("cmd", [["stats"], ["verify-data"], ["scaffold", *WHO, "--commit", "a" * 40], ["report"]])
@pytest.mark.parametrize("damage", ["dataset", "source missing", "source malformed", "source unpinned"])
def test_f17_damaged_data_stops_everything(broken, passing, cmd, damage):
    data, call = broken
    cmd = [*cmd, "--checklist", passing.path] if cmd == ["report"] else cmd
    passing.report()
    assert call(*cmd).code == 0
    src = data / "SOURCE.json"
    if damage == "dataset":
        p = data / "asvs-5.0.0.json"
        p.write_bytes(p.read_bytes().replace(b"TLS 1.2", b"TLS 1.1", 1))
    elif damage == "source missing":
        src.unlink()
    elif damage == "source malformed":
        src.write_text("[]")
    else:
        src.write_text(re.sub(r"ASVS/[0-9a-f]{40}/", "ASVS/master/", src.read_text()))
    call(*cmd).fails()


def test_f17_source_is_pinned_to_a_commit():
    src = json.loads((DATA / "SOURCE.json").read_text())
    assert re.search(r"/OWASP/ASVS/[0-9a-f]{40}/", src["url"]) and "/master/" not in src["url"]


def test_f17_checklist_from_other_data_is_rejected(asvs, passing):
    sha = asvs("--version").out.split("sha256:")[1][:64]
    assert passing.data["dataset_sha256"] == sha and sha in passing.report().out
    passing.data["dataset_sha256"] = "0" * 64
    passing.report().rejects("dataset_sha256")


def test_f17_offline_check(asvs):
    assert asvs("verify-data").code == 0


# F18
def git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false",
                           *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    d = tmp_path / "app repo"
    d.mkdir()
    git(d, "init", "-q")
    (d / "a.py").write_text("x = 1\n")
    git(d, "add", ".")
    git(d, "commit", "-qm", "one")
    return d


@pytest.fixture
def scaffold(asvs, tmp_path):
    def call(target_dir):
        r = asvs("scaffold", "--level", "L1", "--chapter", "V12", *WHO, "--target-dir", target_dir)
        assert r.code == 0, r.err
        return json.loads(r.out)
    return call


@pytest.mark.parametrize("change", ["none", "modified", "staged", "untracked", "deleted"])
def test_f18_records_head_and_dirtiness(repo, scaffold, change):
    if change in ("modified", "staged"):
        (repo / "a.py").write_text("x = 2\n")
    if change == "staged":
        git(repo, "add", ".")
    if change == "untracked":
        (repo / "b.py").write_text("")
    if change == "deleted":
        (repo / "a.py").unlink()
    index = (repo / ".git/index").read_bytes()
    d = scaffold(repo)
    assert d["target_commit"] == git(repo, "rev-parse", "HEAD") and d["target_dirty"] is (change != "none")
    assert (repo / ".git/index").read_bytes() == index      # the target is not modified


def test_f18_same_size_edit_at_the_same_instant(repo, scaffold):
    """An edit that leaves size and mtime unchanged must still count (git's racy-entry rule)."""
    stamp = (1_700_000_000, 1_700_000_000)
    os.utime(repo / "a.py", stamp)
    git(repo, "update-index", "--refresh")
    os.utime(repo / ".git/index", stamp)
    (repo / "a.py").write_text("x = 2\n")
    os.utime(repo / "a.py", stamp)
    assert scaffold(repo)["target_dirty"] is True


def test_f18_subdirectory_and_worktree(repo, scaffold, tmp_path):
    (repo / "sub").mkdir()
    git(repo, "worktree", "add", "-q", str(tmp_path / "wt"), "-b", "w")
    head = git(repo, "rev-parse", "HEAD")
    for d in (repo / "sub", tmp_path / "wt"):
        got = scaffold(d)
        assert (got["target_commit"], got["target_dirty"]) == (head, False)


def test_f18_dirty_target_is_reported(repo, scaffold, tmp_path, asvs):
    (repo / "a.py").write_text("x = 2\n")
    p = tmp_path / "c.json"
    p.write_text(json.dumps(fill(scaffold(repo))))
    assert "uncommitted changes when it was assessed" in asvs("report", "--checklist", p).out


@pytest.mark.parametrize("field", ["target", "assessor", "created_at", "target_commit", "target_dirty",
                                   "engine_version", "dataset_sha256"])
@pytest.mark.parametrize("value", ["absent", None, "", " ", 7])
def test_f18_every_provenance_field_is_required(passing, field, value):
    if value == "absent":
        del passing.data[field]
    else:
        passing.data[field] = value
    passing.report().rejects(field)


def test_f18_scaffold_needs_something_to_bind_to(asvs, tmp_path):
    asvs("scaffold", *WHO).fails("--build-digest")
    plain = tmp_path / "plain"
    plain.mkdir()
    asvs("scaffold", *WHO, "--target-dir", plain).fails("--commit")
    for bad in (["--commit", "abc123"], ["--commit", "HEAD"], ["--build-digest", "latest"], ["--target-dir", "nope"]):
        asvs("scaffold", *WHO, *bad).fails()
    assert asvs("scaffold", *WHO, "--target-dir", plain, "--build-digest", "sha256:" + "0" * 64).code == 0


def test_f18_moved_head_is_stale(repo, scaffold, tmp_path, asvs):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(fill(scaffold(repo))))
    assert asvs("report", "--checklist", p, "--target-dir", repo).code == 0
    (repo / "a.py").write_text("x = 1  # edited later\n")
    assert "uncommitted changes now" in asvs("report", "--checklist", p, "--target-dir", repo).out
    git(repo, "commit", "-q", "--allow-empty", "-m", "two")
    asvs("report", "--checklist", p, "--target-dir", repo).rejects("stale attestation")


def test_f18_hostile_repo_runs_nothing(repo, scaffold, tmp_path):
    flag = tmp_path / "ran"
    evil = tmp_path / "evil.sh"
    evil.write_text(f"#!/bin/sh\necho x >> '{flag.as_posix()}'\ncat\n", newline="\n")
    evil.chmod(0o755)
    (repo / ".gitattributes").write_text("* filter=evil diff=evil\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "attrs")
    for key in ("core.fsmonitor", "filter.evil.clean", "filter.evil.smudge", "filter.evil.process", "core.sshCommand",
                "diff.evil.textconv", "alias.status", "alias.rev-parse", "core.pager"):
        git(repo, "config", key, ("!" if key.startswith("alias") else "") + f"'{evil.as_posix()}'")
    for hook in ("post-index-change", "fsmonitor-watchman", "query-watchman"):
        shutil.copy(evil, repo / ".git/hooks" / hook)
    (repo / "a.py").write_text("x = 3\n")
    subprocess.run(["git", "status"], cwd=repo, capture_output=True)
    assert flag.exists(), "control: plain git status should trigger the trap"
    flag.unlink()
    assert scaffold(repo)["target_dirty"] is True
    assert not flag.exists()


# F33 and F21
MAP = json.loads((DATA / "tool-map.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("damage", ["missing", "invalid", "no chapter", "bad mechanism", "bad key", "no rationale", "bad tool"])
def test_f33_damaged_tool_map_stops_scaffold(broken, tmp_path, damage):
    data, call = broken
    p, m = data / "tool-map.json", json.loads(json.dumps(MAP))
    args = ["scaffold", *WHO, "--commit", "a" * 40, "--out", tmp_path / "o.json"]
    if damage == "no chapter":
        del m["chapters"]["V7"]
    elif damage == "bad mechanism":
        m["chapters"]["V7"]["mechanism"] = "vibes"
    elif damage == "bad key":
        m["sections"]["V15.9"] = m["sections"]["V15.2"]
    elif damage == "no rationale":
        del m["requirements"]["V12.1.1"]["rationale"]
    elif damage == "bad tool":
        m["chapters"]["V7"]["tools"] = ["nope"]
    p.write_text("{" if damage == "invalid" else json.dumps(m))
    if damage == "missing":
        p.unlink()
    call(*args).fails("tool-map.json")
    assert not (tmp_path / "o.json").exists()


def test_f33_shipped_map_is_complete():
    assert list(MAP["chapters"]) == [f"V{n}" for n in range(1, 18)]


def test_f21_mechanisms_fit_the_requirements(make):
    rows = {r["id"]: r for r in make("L3", None).rows}
    of = lambda prefix: {r["mechanism"] for i, r in rows.items() if i.startswith(prefix + ".")}
    for sec in ("V15.1", "V15.3", "V15.4", "V3.1", "V13.1"):
        assert of(sec) == {"inspection"}, sec
    docs = [r for r in rows.values() if "Documentation" in r["section"]]
    assert len(docs) > 25 and {r["mechanism"] for r in docs} == {"inspection"}
    assert "tool" not in of("V12.3")
    assert {i for i, r in rows.items() if r["mechanism"] == "tool"} == {"V3.4.1", "V3.4.4", "V12.1.1", "V12.1.2"}


# F31
def test_f31_scaffold_does_not_overwrite(asvs, tmp_path):
    p, keep = tmp_path / "c.json", tmp_path / "keep.txt"
    args = ["scaffold", *WHO, "--commit", "a" * 40, "--out"]
    assert asvs(*args, p).code == 0
    p.write_text("my evidence")
    asvs(*args, p).fails("--force")
    assert p.read_text() == "my evidence"
    assert asvs(*args, p, "--force").code == 0 and p.read_text().startswith("{")
    keep.write_text("keep")
    link = tmp_path / "link.json"
    link.symlink_to(keep)
    asvs(*args, link).fails("--force")
    assert asvs(*args, link, "--force").code == 0
    assert keep.read_text() == "keep" and not link.is_symlink()
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "new.json")
    asvs(*args, dangling).fails()
    assert not (tmp_path / "new.json").exists()
    asvs(*args, tmp_path).fails("directory")
    asvs(*args, tmp_path, "--force").fails("directory")
