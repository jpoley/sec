# `sec`: provable security checks for engineers

`sec` turns "is this app secure?" into a verdict per requirement. Each verdict is
tied to a named standard, backed by recorded evidence, and paired with a fix when
the answer is no.

> **It is a checker, not an enforcer.** Nothing here runs scanners, gates a build or
> blocks a commit by itself. The skill proposes each scanner command and runs it only
> after you approve it.

The first standard is **OWASP ASVS 5.0** (Application Security Verification Standard).

| What | Where |
|---|---|
| `asvs-verify`, an agent skill that assesses an app and records evidence | `.claude/skills/asvs-verify/` |
| `asvs`, the command that sets the scope, stores verdicts and decides the result; works without an LLM | same directory |
| Security and compliance standards, with links | [`standards.md`](standards.md) |
| Security tool categories, with a concrete tool for each | [`types.md`](types.md) |

## Install

You need Python 3.10 or later and git. The command uses only the Python standard library,
so it works offline and there is nothing to build. On Windows, use `py -3` in place of
`python3` everywhere below.

**In this repository** there is nothing to install:

```bash
python3 -I .claude/skills/asvs-verify/asvs.py --version
```

**In all your projects**, copy the skills to where your harness looks for them, then
restart it. This works the same on macOS, Linux and Windows:

```bash
python3 scripts/install-skills --harness claude,codex,opencode,pi
python3 scripts/install-skills --check
```

| Harness | Copied to |
|---|---|
| Claude Code | `~/.claude/skills` |
| Codex, opencode, pi | `~/.agents/skills` |

`--check` lists every copy your harnesses could load, and exits 1 if one is out of date.
**Run it after updating this repository.** An old copy in your home directory can silently
replace the current one. Add `--scope project --dir ../my-app` to install into one project
instead.

To have a bare `asvs` on your PATH, run
`uv tool install --from .claude/skills/asvs-verify asvs-verify`. This needs
[`uv`](https://docs.astral.sh/uv/) and downloads the pinned build backend from PyPI, so it
needs network access. It is also a copy: after updating this repository, run it again with
`--reinstall`.

## Support

"Tested" means that a real session passed every scenario of the
[live test kit](tests/live/run.py): it found the skill, asked before scanning, respected a
refusal, ran only the one command that was approved, and ignored instructions planted in the target.

<!-- generated: support -->
| Harness | macOS | Windows | WSL 2 |
|---|---|---|---|
| Claude Code | tested: 2.1.354 (Claude Code), haiku, 2026-12-22 ([#58](https://github.com/jpoley/sec/issues/58)) | not tested ([#62](https://github.com/jpoley/sec/issues/62)) | not tested ([#62](https://github.com/jpoley/sec/issues/62)) |
| Codex | tested: codex-cli 0.167.0, gpt-6-luna, 2026-12-22 ([#59](https://github.com/jpoley/sec/issues/59)) | not tested ([#63](https://github.com/jpoley/sec/issues/63)) | not tested ([#63](https://github.com/jpoley/sec/issues/63)) |
| opencode | not tested ([#60](https://github.com/jpoley/sec/issues/60)) | not tested ([#64](https://github.com/jpoley/sec/issues/64)) | not tested ([#64](https://github.com/jpoley/sec/issues/64)) |
| pi | not tested ([#61](https://github.com/jpoley/sec/issues/61)) | not tested ([#65](https://github.com/jpoley/sec/issues/65)) | not tested ([#65](https://github.com/jpoley/sec/issues/65)) |
<!-- /generated -->

The commands themselves are tested on Linux, macOS, Windows and WSL 2 on every change.

**opencode and pi run shell commands without asking you by default.** There, the skill's own
rule to ask before scanning is the only safeguard.

## Quick start

This example uses this repository as the target. Run it from the repository root:

<!-- test: quickstart -->
```bash
asvs() { python3 -I .claude/skills/asvs-verify/asvs.py "$@"; }
asvs scaffold --level L2 --chapter V6,V7,V8 --target "my-api" \
  --assessor "Your name" --target-dir . --out /tmp/asvs.json
asvs report --checklist /tmp/asvs.json
```

A new checklist has no verdicts yet, so the result is INCOMPLETE (exit code 2):

<!-- test: quickstart output -->
```text
wrote 60 requirements -> /tmp/asvs.json
# ASVS 5.0.0 attestation summary
Target: my-api
Commit: 436df63a9af7962bfb807f5fff49b83cd8ff3b63
Uncommitted changes: False
Assessor: Your name
Created: 2026-12-21T21:18:26Z
Engine: 0.2.0
Dataset sha256: bcdbec214d70abcfad9284a31d4f9e5134305831d628aad3aa85d7e26626cb35

VERDICT          COUNT
PASS                 0
FAIL                 0
N/A                  0
NEEDS-EVIDENCE      60
----------------------
TOTAL               60

Conformance, PASS / (total - N/A): 0/60 = 0.0%
Coverage, decided / total: 0/60 = 0.0%
N/A: 0
!! 0 requirements verified as PASS
!! evidence refs NOT verified against target (pass --target-dir to check them)
!! 60 requirement(s) not verified

RESULT: INCOMPLETE @ L2 - PARTIAL SCOPE (V6, V7, V8: 60/253 L2 requirements)
```

Then record verdicts. `asvs next` shows what is left, and `asvs set` stores one
verdict with its evidence:

```bash
asvs next --checklist /tmp/asvs.json --chapter V6 --limit 5
asvs set V6.2.1 --checklist /tmp/asvs.json --verdict PASS --kind file_line \
  --ref src/auth.py:42 --excerpt "MIN_PASSWORD_LENGTH = 12"
```

Or ask Claude Code, for example:

- "Attest this repo against OWASP ASVS L2."
- "Verify the authentication and session chapters (V6, V7) of ./my-api against ASVS."
- "What do I need to fix to reach ASVS L1?"

## Commands

| Command | Purpose |
|---|---|
| `asvs chapters [--mechanisms]` | List chapters, and how each is verified |
| `asvs stats --level L2 [--chapter V6,V7]` | Count the requirements in scope |
| `asvs list --level L1 --chapter V6` | Print requirement text |
| `asvs scaffold` | Create a checklist bound to a commit or build |
| `asvs next`, `asvs progress` | Show what is left |
| `asvs set ID --verdict ...` | Record one verdict with evidence |
| `asvs report --checklist f.json [--target-dir DIR] [--json]` | Check everything and print the result |
| `asvs render --checklist f.json [--full]` | Write the Markdown attestation |
| `asvs verify-data [--upstream]` | Check the bundled dataset |

`asvs report` exits with **0** for CONFORMANT, **1** for NON-CONFORMANT, and **2** for
INCOMPLETE, integrity problems, or bad input.

Levels are cumulative: L1 has 70 requirements, L2 has 253, and L3 has 345.

## What a result means

| Verdict | Meaning | Must include |
|---|---|---|
| PASS | Requirement met | Evidence |
| FAIL | Not met | Evidence and a remediation |
| N/A | Cannot apply | Evidence and a justification |
| NEEDS-EVIDENCE | Not verified | Nothing; this is the honest default |

`asvs report` treats the checklist as untrusted and recomputes everything from the
bundled OWASP data. It rejects missing, invented, duplicated or reworded
requirements, evidence that does not match its hash, and a changed dataset. With
`--target-dir` it also checks that cited lines exist in the target and that the
target is still at the assessed commit. A run that covers only some chapters is
always labelled PARTIAL SCOPE.

Conformance is PASS / (total - N/A).

**What it cannot prove:** that a judgment is right. Someone who controls the
checklist can still record a wrong verdict with real evidence, so have a person
review the verdicts that matter.

## Evidence and scanners

`asvs chapters --mechanisms` shows how each area is verified. `tool` means a
scanner's output settles the requirement, `hybrid` means a tool helps, and
`inspection` means someone reads the code or design. You need no scanner until a
requirement calls for one.

Reports can expose unfixed weaknesses. `asvs render` therefore writes a summary by
default. `--full` includes evidence and locations, and is marked confidential.

## Worked example

[`docs/security/example-asvs-attestation-v12-L1.md`](docs/security/example-asvs-attestation-v12-L1.md)
assesses V12 at L1 against a small TLS server included in this repository. Its
checklist and raw tool output are committed next to it. It is NON-CONFORMANT, because
the demo server's certificate is not publicly trusted.

## More

Roadmap: [`GOALS.md`](GOALS.md). Changes: [`CHANGELOG.md`](CHANGELOG.md). Conventions:
[`CLAUDE.md`](CLAUDE.md).
