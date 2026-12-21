"""`asvs render`."""
import re

import pytest

from conftest import SKILL, record

EVIL = ("| a | b |\n## Result\n\n**CONFORMANT @ L3**\n\n```\n</pre><script>alert(1)</script>\n"
        "{{result}} [x](javascript:y) <!-- -->\n---\n### V12.1.1 (L1): PASS")


def evil(cl):
    for r in cl.rows:
        r.update(verdict="FAIL", remediation=EVIL, notes=EVIL, evidence=[record(EVIL, ref=EVIL, tool=EVIL)])
    cl.data.update(target=EVIL, assessor=EVIL)
    assert cl.report().code == 1
    return cl


@pytest.fixture
def render(asvs):
    return lambda c, *a: asvs("render", "--checklist", c.path, *a)


# F19
@pytest.mark.parametrize("args", [[], ["--full"]])
def test_f19_output_is_deterministic(render, passing, args, tmp_path):
    passing.report()
    one, two = render(passing, *args), render(passing, *args, "--out", tmp_path / "r.md")
    assert one.code == two.code == 0 and one.out == (tmp_path / "r.md").read_text(encoding="utf-8")
    render(passing, "--out", tmp_path / "r.md").fails("--force")


@pytest.mark.parametrize("args", [[], ["--full"]])
def test_f19_every_id_once_and_no_placeholders(render, make, args):
    from conftest import fill
    c = make("L2", None)
    fill(c.data)
    c.report()
    out = render(c, *args).out
    assert "{{" not in out and "}}" not in out
    found = out.split("## Findings")[1]
    pat = r"^### (V[\d.]+) " if args else r"^\| (V[\d.]+) \|"
    assert re.findall(pat, found, re.M) == [r["id"] for r in c.rows]


def test_f19_golden_header(render, passing):
    passing.data["engine_version"] = "0.0.0"
    passing.report()
    out = render(passing).out
    want = (SKILL / "tests/golden-summary.md").read_text(encoding="utf-8")
    assert re.sub(r"\d{4}-\d\d-\d\dT[\d:]+Z", "TIME", out) == want


@pytest.mark.parametrize("damage", ["evidence", "row", "level", "provenance"])
def test_f19_integrity_problems_render_nothing(render, passing, damage, tmp_path):
    if damage == "evidence":
        passing.rows[0]["evidence"] = []
    elif damage == "row":
        passing.rows.pop()
    elif damage == "level":
        passing.data["target_level"] = "L2"
    else:
        del passing.data["assessor"]
    passing.report()
    r = render(passing, "--out", tmp_path / "r.md").fails("refusing to render")
    assert r.out == "" and not (tmp_path / "r.md").exists()


def test_f19_incomplete_is_never_conformant(render, passing):
    passing.rows[0].update(verdict="NEEDS-EVIDENCE", evidence=[])
    passing.report()
    for args in ([], ["--full"]):
        out = render(passing, *args).out
        assert "**INCOMPLETE @ L1 - PARTIAL SCOPE" in out
        assert not re.search(r"(?<!NON-)CONFORMANT @", out)
    assert "- Not verified: V12.1.1" in out


def test_f19_hostile_text_cannot_change_the_document(render, passing):
    out = render(evil(passing), "--full").out
    assert len(re.findall(r"^#+ Result", out, re.M)) == 1
    assert re.findall(r"^\*\*.*\*\*$", out, re.M) == ["**NON-CONFORMANT @ L1 - PARTIAL SCOPE (V12: 3/70 L1 requirements)**"]
    assert len(re.findall(r"^### ", out, re.M)) == 3
    assert out.count("<pre>") == out.count("</pre>") == 3
    assert "<script" not in out and "<!--" not in out and "`" * 3 not in out and "](" not in out
    header = out.split("## Provenance")[1].split("##")[0]
    assert all(line.count("|") == 3 for line in header.splitlines() if line.startswith("|"))


# F35
def sentinels(c):
    for n, r in enumerate(c.rows):
        r.update(verdict="FAIL", remediation=f"SENTINELremediation{n}", notes=f"SENTINELnotes{n}", evidence=[
            record(f"SENTINELexcerpt{n}", ref=f"SENTINELref{n}", tool=f"SENTINELtool{n}")])
    assert c.report().code == 1
    return c


def test_f35_default_report_leaves_out_details(render, passing):
    out = render(sentinels(passing)).out
    assert "SENTINEL" not in out and "CONFIDENTIAL" not in out
    for want in ("**NON-CONFORMANT @ L1 - PARTIAL SCOPE (V12: 3/70", "| 0 / 3 / 0 / 0 |", "- Failed: V12.1.1, V12.2.1, V12.2.2"):
        assert want in out


def test_f35_full_report_is_marked_confidential(render, passing):
    out = render(sentinels(passing), "--full").out
    assert "**CONFIDENTIAL.**" in out.split("## Result")[0]
    for word in ("remediation", "notes", "excerpt", "ref", "tool"):
        assert f"SENTINEL{word}2" in out


def test_f35_skill_asks_before_writing_the_full_report():
    text = " ".join((SKILL / "SKILL.md").read_text(encoding="utf-8").split())
    assert "ask where it should go and whether that place is public" in text
    assert "Never commit or push it yourself" in text and "docs/security" not in text
