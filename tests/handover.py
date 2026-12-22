"""A checklist made on one system must verify and render the same on another (issues 51 and 54).

    python3 tests/handover.py make DIR          # write a target and a checklist
    python3 tests/handover.py verify DIR...     # check those made elsewhere, and compare them
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

SKILLS = Path(__file__).resolve().parent.parent / ".claude/skills"
SOURCE = {"app/server.py": "import ssl\n\nMINIMUM = 'TLSv1.2'\n", "app/caf\u00e9.py": "SECRET = 'x'\n"}


def run(skill, *args, code=(0,)):
    launcher = SKILLS / skill / ("asvs.py" if skill == "asvs-verify" else "zta.py")
    p = subprocess.run([sys.executable, "-I", str(launcher), *map(str, args)], capture_output=True, text=True, encoding="utf-8")
    if p.returncode not in code:
        sys.exit(f"{' '.join(map(str, args))}: exit {p.returncode}\n{p.stdout}{p.stderr}")
    return p.stdout


def git(folder, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false", *args],
                   cwd=folder, check=True, capture_output=True)


def target(folder):
    for name, text in SOURCE.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(text.encode())
    return folder


def rendered(folder):
    """Hashes of both reports, to compare what two systems make of the same checklist."""
    texts = [run("asvs-verify", "render", "--checklist", folder / "asvs.json", code=(0, 2)),
             run("zero-trust-agents", "report", "--checklist", folder / "zta.json", code=(0, 1, 2))]
    assert all(len(t) > 500 for t in texts)
    return [hashlib.sha256(t.encode()).hexdigest() for t in texts]


def make(out):
    out.mkdir(parents=True)
    app = target(out.resolve().parent / "handover-target")
    git(app, "init", "-q")
    git(app, "add", ".")
    git(app, "commit", "-q", "-m", "app")
    a, z = out / "asvs.json", out / "zta.json"
    run("asvs-verify", "scaffold", "--level", "L1", "--chapter", "V12", "--target", "app", "--assessor", "Dana Lee",
        "--target-dir", app, "--out", a)
    for row, ref in (("V12.1.1", Path("app") / "server.py"), ("V12.2.1", Path("app") / "caf\u00e9.py")):
        run("asvs-verify", "set", row, "--checklist", a, "--target-dir", app, "--verdict", "FAIL", "--kind", "file_line",
            "--ref", f"{ref}:1", "--excerpt", SOURCE[ref.as_posix()].splitlines()[0], "--remediation", "Fix it \u2013 now")
    run("zero-trust-agents", "scaffold", "--tier", "foundation", "--domain", "IDN", "--target", "app", "--out", z)
    run("zero-trust-agents", "set", "--checklist", z, "--id", "ZT-IDN-1F", "--verdict", "FAIL",
        "--evidence", "app/caf\u00e9.py:1", "--remediation", "Fix it")
    (out / "rendered.json").write_text(json.dumps(rendered(out)))


def verify(folders):
    app = target(Path(folders[0]).resolve().parent / "handover-check")
    for folder in map(Path, folders):
        a, z = folder / "asvs.json", folder / "zta.json"
        for path in (a, z):
            if b"\r" in path.read_bytes():
                sys.exit(f"{path} has Windows line endings")
        # Not git: the commit differs, so only the evidence itself is compared with the files.
        report = run("asvs-verify", "report", "--checklist", a, "--target-dir", app, code=(0, 2))
        if "RESULT: INCOMPLETE" not in report or "RECORD PROBLEM" in report.upper():
            sys.exit(f"{a} does not verify here:\n{report}")
        (app / "app/server.py").write_bytes(b"changed\n")
        changed = run("asvs-verify", "report", "--checklist", a, "--target-dir", app, code=(0, 2))
        target(app)
        if changed == report:
            sys.exit("control failed: changed evidence was not noticed")
        if rendered(folder) != json.loads((folder / "rendered.json").read_text()):
            sys.exit(f"{folder.name}: the same checklist renders differently here")
        print(f"{folder.name}: verified, and renders to the same bytes. {report.strip().splitlines()[-1]}")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    make(Path(sys.argv[2])) if sys.argv[1] == "make" else verify(sys.argv[2:])
