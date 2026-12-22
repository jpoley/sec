# Changelog

Engine versions of `asvs-verify`. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security

- `git` is found by absolute path, never in the current directory or the target. On
  Windows, a `git.exe` planted in the target used to run (#54).
- The documented command is `python3 -I`. Without `-I`, `PYTHONPATH=.` let files in the
  target run as part of the engine (#53).
- The target can no longer hide uncommitted changes with index flags or file modes (#54).
- `zta issues --out-dir --force` replaces a link instead of writing through it (#55).

### Added

- Windows support for `asvs` and `zta`: locking (#52), untrusted paths and junctions
  (#54), and unchanged line endings on checkout (#51).
- `scripts/install-skills` copies both skills for Claude Code, Codex, opencode and pi, and
  finds outdated copies (#56).
- A live test kit for all four harnesses (#57), and a support table made from its results (#66).
- `zta issues --out-dir` writes each issue body to a file (#55).

### Changed

- uv is optional. Python 3.10 or later is enough, and older versions are refused (#53).
- Both `SKILL.md` files work in bash, zsh and PowerShell, and do not depend on one harness
  (#55).
- `zta issues` prints `gh` commands only with `--out-dir` (#55).
- Both skills ask for approval last and then end the turn, name `curl` and port checks, and
  state the rule in their description. Without a saved checklist they give no result (#55).

## [0.2.0] - 2026-12-21

Checklists created before this version are not accepted. Create a new one with
`asvs scaffold` and record evidence with `asvs set`.

### Security

- `report` recomputes scope from the dataset and rejects missing (#15), mislabelled
  (#16), invented or duplicated (#17) and reworded (#18) requirements.
- N/A needs evidence and a justification, and an all-N/A run is INCOMPLETE (#19).
- Evidence is a list of structured, hashed records that can be checked against the
  target (#23).
- The dataset is pinned by hash and upstream commit, and checked on every load (#25).
- Common secret formats are rejected in checklists and redacted in output (#36).
- Reports leave out evidence and locations unless `--full` is given (#37).
- The skill asks before each scanner command and confirms authorization for network
  targets (#34).

### Added

- `set`, `next` and `progress` (#27), `render` (#28), `verify-data` (#25), `--version`
  (#24), `chapters --mechanisms` (#42), and `report --json` (#14).
- Checklists record the commit or build, assessor, time, engine and dataset (#26).
- Test suite, mutation checks and CI (#12), a changelog and a pull request template
  (#43), and `scripts/check-links` with a concrete tool per row in `types.md` (#44).

### Changed

- `report` exits 0, 1 or 2 depending on the result (#14).
- Partial runs are labelled PARTIAL SCOPE (#22).
- Conformance is PASS / (total - N/A) (#20).
- Mechanisms are assigned per section and requirement (#32).
- The skill directory is self-contained (#33) and its name is `asvs-verify` (#41).
- The skill no longer installs a global tool, and runs the engine from source, so it is never
  outdated (#35).
- The build backend is pinned and test tools are locked. Python 3.10 or later is
  required (#40).
- The README sample (#38) and the worked example (#39) come from real runs.
- The roadmap puts hardening before new standards (#45).

### Fixed

- Malformed checklists give a one-line error (#13).
- Unknown chapter codes are errors (#21).
- A missing or invalid tool map is an error (#29).
- `scaffold` does not overwrite a file without `--force` (#30).
- Long problem lists say how many entries are hidden (#31).

## [0.1.0] - 2026-07-08

- First version of the skill and the `asvs` command (published as `5.0.0`).
