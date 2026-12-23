#!/usr/bin/env python3
"""Regenerate the parts of this skill's docs that are copied from a source.

    python3 scripts/sync_docs.py            # write
    python3 scripts/sync_docs.py --check    # exit 1 if anything is out of date

Sources: the tool map (for the mechanism table in references/levels.md) and the
repository's root types.md and standards.md (copied into references/ so the skill
works when only its own directory is installed).
"""
import contextlib
import io
import re
import sys
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SKILL))
sys.dont_write_bytecode = True

HEADER = "<!-- Generated from the repository's {name} by scripts/sync_docs.py. Do not edit here. -->\n\n"
BLOCK = re.compile(r"(<!-- generated: mechanisms -->\n).*?(<!-- /generated -->)", re.S)


def mechanisms():
    from asvs_verify.cli import main
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
        main(["chapters", "--mechanisms"])
    return out.getvalue()


def expected():
    levels = SKILL / "references" / "levels.md"
    table = mechanisms()
    yield levels, BLOCK.sub(lambda m: m[1] + table + m[2], levels.read_text(encoding="utf-8"))
    root = SKILL.parents[2]
    for name in ("types.md", "standards.md"):
        if (root / name).is_file():
            text = (root / name).read_text(encoding="utf-8")
            yield SKILL / "references" / name, HEADER.format(name=name) + text


def main(argv):
    stale = 0
    for path, text in expected():
        if path.is_file() and path.read_text(encoding="utf-8") == text:
            continue
        stale += 1
        if "--check" in argv:
            print(f"out of date: {path.relative_to(SKILL).as_posix()}")
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"updated {path.relative_to(SKILL).as_posix()}")
    return 1 if stale and "--check" in argv else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
