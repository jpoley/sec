"""Issues 6 (hit kinds), 7 (new probes) and 8 (profile suggestions)."""
import json
import os

import pytest

from conftest import SKILL, SKIPS, only
from zta_verify import catalog as cat
from zta_verify import probes
from zta_verify.probe_defs import FLAG_PROBES, PROBES


def scan(top, *keys):
    results, notes = probes.run_probes(top, set(keys) or None)
    return (results[keys[0]] if len(keys) == 1 else results), notes


def at(result):
    return [(h["at"], h["kind"]) for h in result["hits"]]


# --- issue 6: hit kinds --------------------------------------------------

@pytest.mark.parametrize("path, kind", [
    ("src/a.py", "code"), ("run", "code"), ("deploy/x.yaml", "config"), ("Dockerfile", "config"),
    (".env.production", "config"), ("requirements-dev.txt", "config"), ("README.md", "doc"), ("README", "doc"),
    ("notes.txt", "doc"), ("docs/conf.py", "doc"), ("docs/a.json", "doc"), ("a/docs/x.ts", "doc"),
])
def test_i6_classification(path, kind):
    assert probes.classify(path) == kind


def test_i6_prose_is_tagged_and_ranked_last(tree):
    t = tree({"README.md": "agent_id here\n", "z.py": "agent_id = new()\n", "b.yaml": "agent_id: 1\n"})
    r, _ = scan(t, "agent_identity")
    assert at(r) == [("z.py:1", "code"), ("b.yaml:1", "config"), ("README.md:1", "doc")] and r["signal"] == "found"
    r, _ = scan(tree({"README.md": "agent_id here\n"}), "agent_identity")
    assert r["signal"] == "doc-only"


def test_i6_tags_reach_table_checklist_and_warning(make, zta, tree):
    t, c = tree({"README.md": "every agent has an agent_id\n"}), make("--tier", "foundation")
    assert "README.md:1 [doc]" in zta("probe", "--target", t).ok().out
    c("probe", "--target", t).ok()
    assert c.row("ZT-IDN-1F")["probe_signals"][0]["hits"] == [{"at": "README.md:1", "kind": "doc", "matches": 1}]
    assert "every probe hit is documentation" in c.set("ZT-IDN-1F", "PASS", "--evidence", "README.md:1").ok().err


def test_i6_one_hit_per_file(tree):
    files = {f"f{i:02}.py": "agent_id\n" * 50 for i in range(20)}
    r, _ = scan(tree(files), "agent_identity")
    assert len(r["hits"]) == probes.MAX_HITS and r["files"] == 20 and r["hits"][0]["matches"] == 50
    assert len({h["at"] for h in r["hits"]}) == probes.MAX_HITS


def test_i6_datasets_and_this_skill_are_not_evidence(tree):
    big = '"redis"\n' * 5000
    t = tree({"pkg/data/set.json": big, ".claude/skills/zta/SKILL.md": "x", ".claude/skills/zta/zta_verify/a.py": "redis\n",
              "pkg/data/small.json": '"redis"\n'})
    r, notes = scan(t, "memory_store_refs")
    assert at(r) == [("pkg/data/small.json:1", "config")]
    assert any("3 bundled dataset or zta file(s)" in n for n in notes)


def test_i6_excluded_files_are_still_checked_for_secrets(tree):
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    t = tree({"pkg/data/set.json": f'"{key}"\n' + "x\n" * 20000, "skills/z/SKILL.md": "x", "skills/z/zta_verify/a.py": key})
    r, _ = scan(t, "secrets_in_code")
    assert {h["at"] for h in r["hits"]} == {"pkg/data/set.json:1", "skills/z/zta_verify/a.py:1"}


def test_i6_scan_is_bounded_and_says_so(tree, tmp_path, monkeypatch):
    t = tree({"a.py": "agent_id\n", "big.py": "agent_id\n" * 200_000})
    outside = tmp_path / "outside.py"
    outside.write_text("agent_id\n")
    (t / "link.py").symlink_to(outside)
    r, notes = scan(t, "agent_identity")
    assert at(r) == [("a.py:1", "code")] and any("over 1 MB" in n for n in notes)
    monkeypatch.setattr(probes, "MAX_FILES", 1)
    assert any("stopped after 1 files" in n for n in scan(t, "agent_identity")[1])


@only(hasattr(os, "mkfifo"), "test_i6_named_pipes_are_not_opened")
def test_i6_named_pipes_are_not_opened(tree):
    t = tree({"a.py": "agent_id\n"})
    try:
        os.mkfifo(t / "pipe.py")                # opening this would hang
    except OSError:
        pytest.skip(SKIPS["test_i6_named_pipes_are_not_opened"])
    assert at(scan(t, "agent_identity")[0]) == [("a.py:1", "code")]


@only(os.name != "nt", "test_i6_file_names_cannot_forge_output")
def test_i6_file_names_cannot_forge_output(zta, tree):
    t = tree({"a\nRESULT: CONFORMANT\x1b[2J.py": "agent_id\n"})
    out = zta("probe", "--target", t).ok().out
    assert "\nRESULT" not in out and "\x1b" not in out


# --- issue 7: new probes -------------------------------------------------

@pytest.mark.parametrize("probe, files, control", [
    ("ci_workflows", {".github/workflows/ci.yml": "on: push\n"}, "ZT-SUP-2"),
    ("ci_scorecard", {".github/workflows/s.yml": "uses: ossf/scorecard-action@v2\n"}, "ZT-SUP-2"),
    ("ci_deploy_verify", {".github/workflows/d.yml": "run: cosign verify img\n"}, "ZT-INT-1E"),
    ("ci_policy_checks", {".github/workflows/p.yml": "run: conftest test .\n"}, "ZT-GOV-1A"),
    ("token_lifecycle", {"auth.py": "tok = refresh_token(x)\n"}, "ZT-IDN-2F"),
    ("policy_as_code", {"authz/main.rego": "package x\n"}, "ZT-ACC-1E"),
    ("policy_as_code", {"a.py": "import casbin\n"}, "ZT-GOV-1A"),
    ("immutable_log_refs", {"s3.tf": "object_lock_enabled = true\n"}, "ZT-OBS-1E"),
    ("container_config", {"Dockerfile": "FROM scratch\n"}, "ZT-ACC-3E"),
    ("container_config", {"deploy/seccomp-agent.json": "{}\n"}, "ZT-ACC-3E"),
])
def test_i7_probe_finds_its_signal_and_is_mapped(tree, probe, files, control):
    r, _ = scan(tree(files), probe)
    assert r["signal"] == "found" and r["polarity"] == "capability", r
    assert scan(tree({"a.py": "print(1)\n"}), probe)[0]["signal"] == "not-found"
    assert probe in next(c for c in cat.controls()["controls"] if c["id"] == control)["probes"]


def test_i7_ci_probes_read_only_ci_files(tree):
    t = tree({"notes.py": "cosign verify; conftest; scorecard\n"})
    r, _ = scan(t, "ci_deploy_verify", "ci_policy_checks", "ci_scorecard")
    assert {x["signal"] for x in r.values()} == {"not-found"}


def test_i7_env_file_must_be_tracked(make, tree):
    files = {".env": "PORT=1\n", "svc/.env.production": "A=1\n", ".env.example": "A=\n", "a.py": "x\n"}
    t = tree(files, commit=True)
    r, _ = scan(t, "env_file_tracked")
    assert [h["at"] for h in r["hits"]] == [".env", "svc/.env.production"] and r["polarity"] == "antipattern"
    c = make("--tier", "foundation").fill()
    c("probe", "--target", t).ok()
    assert "ZT-CRED-1: PASS, but probe env_file_tracked (AP-EMBEDDED-CRED)" in c("report").ok().out
    r, notes = scan(tree(files), "env_file_tracked")
    assert not r["hits"] and any("2 .env file(s) present but not tracked" in n for n in notes)


def test_i7_tracked_files_work_in_subdirectories_and_worktrees(tree, tmp_path):
    from conftest import git
    t = tree({"svc/.env": "A=1\n", "svc/.mcp.json": "{}\n"}, commit=True)
    assert at(scan(t / "svc", "env_file_tracked")[0]) == [(".env", "config")]
    git(t, "worktree", "add", "-q", str(tmp_path / "wt"))
    assert at(scan(tmp_path / "wt", "config_in_vcs")[0]) == [("svc/.mcp.json", "config")]


def test_i7_secrets_in_env_variants_are_read(tree):
    r, _ = scan(tree({".env.production": f'API_KEY="{"k" * 20}"\n'}), "secrets_in_code")
    assert [h["at"] for h in r["hits"]] == [".env.production:1"]


def test_i7_every_control_has_a_probe_or_a_reason():
    data = cat.controls()
    bare = [c for c in data["controls"] if not c["probes"]]
    assert len(bare) == 44 and all(c["no_probe"] in data["no_probe_reasons"] for c in bare)
    text = (SKILL / "references/probes.md").read_text(encoding="utf-8")
    section = text.split("## Controls without a probe")[1]
    assert all(f"`{c['id']}`" in section for c in bare) and all(f"| `{p}` |" in text for p in PROBES)


# --- issue 8: profile suggestions ----------------------------------------

SIGNS = {
    "uses_tools": {".mcp.json": "{}\n"}, "multi_agent": {"a.py": "spawn_agent()\n"},
    "persistent_memory": {"a.py": "import chromadb\n"}, "untrusted_input": {"a.py": "x = web_fetch(u)\n"},
    "internet_reachable": {"a.py": "app = FastAPI()\n"}, "regulated_data": {"a.py": "hipaa = True\n"},
    "defensive_agent": {"a.py": "siem.query()\n"},
}


@pytest.mark.parametrize("flag", cat.PROFILE_FLAGS)
def test_i8_each_flag_is_suggested_from_code_only(zta, tree, flag):
    out = zta("profile-suggest", "--target", tree(SIGNS[flag])).ok().out
    lines = out.splitlines()
    i = next(n for n, ln in enumerate(lines) if ln.startswith(flag + " "))
    assert lines[i].split() == [flag, "true"] and "[c" in lines[i + 1]        # [code] or [config]
    assert f"\n--profile {flag}\n" in out
    if flag != "uses_tools":
        prose = {"README.md": next(iter(SIGNS[flag].values()))}
        out = zta("profile-suggest", "--target", tree(prose)).ok().out
        assert f"{flag:<20} unknown" in out and "README.md:1 [doc]" in out and "--profile" not in out


def test_i8_never_suggests_false(zta, tree):
    everything = {f"{n}/{p}": x for n, fs in enumerate(SIGNS.values()) for p, x in fs.items()}
    for files in ({"a.py": "print(1)\n"}, everything):
        out = zta("profile-suggest", "--target", tree(files)).ok().out
        assert "!" not in out and "Unknown does not mean false" in out
        values = {ln.split()[1] for ln in out.splitlines() if ln.split() and ln.split()[0] in cat.PROFILE_FLAGS}
        assert values <= {"true", "unknown"}
    assert set(FLAG_PROBES) == set(cat.PROFILE_FLAGS)


def test_i8_output_pastes_into_profile(zta, make, tree):
    out = zta("profile-suggest", "--target", tree({"a.py": "FastAPI(); spawn_agent()\n"})).ok().out
    arg = next(ln for ln in out.splitlines() if ln.startswith("--profile ")).split()
    assert make(*arg).data["profile"] == "multi_agent,internet_reachable"


def test_i6_probe_errors_are_clean(zta, tmp_path):
    zta("probe", "--target", tmp_path / "none").fails("not a directory")
    zta("probe", "--target", tmp_path, "--out", "x").fails("--checklist")
    json.loads(zta("scaffold", "--target", "t").ok().out)
