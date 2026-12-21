# Maintaining this skill

## Files

| Path | Purpose |
|---|---|
| `zta.py` | Runs the engine from source |
| `zta_verify/catalog.py`, `zta_verify/assess.py` | Scope, verdict rules and the result |
| `zta_verify/probe_defs.py`, `zta_verify/probes.py` | Probe patterns, and the scanner |
| `zta_verify/render.py`, `zta_verify/issues.py` | Assessment document and issue text |
| `zta_verify/data/controls.json` | Control catalogue, quoted from the paper |
| `zta_verify/data/threats.json`, `zta_verify/data/anti-patterns.json` | Threats and disqualifiers |
| `zta_verify/data/zero-trust-for-ai-agents.md` | The paper that `verify-dataset` checks against |
| `zta_verify/data/assessment.md` | Template for `zta render` |

## Tests

```bash
uv run --group dev pytest tests
uv run --group dev python tests/mutations.py    # removes each safeguard and expects a failure
```

## Updating the catalogue

Replace the bundled paper, copy the new text into `zta_verify/data/controls.json` word for word,
then run `zta verify-dataset`. Each control needs either `probes` or a `no_probe`
reason. Afterwards run `python3 scripts/sync_docs.py` to regenerate
`references/paper-map.md` and `references/probes.md`.

`docs/zero-trust-for-ai-agents.md` in the repository is a copy of the bundled paper. A
test keeps them identical.

## Running from source

`zta.py` needs no build. Do not document `uvx --from <directory>` instead: recent uv
versions keep running the copy they built first, even with `--refresh-package`.

## Timestamps

`created_at` and `probed_at` come from the system clock in UTC. Set `SOURCE_DATE_EPOCH`
(whole seconds) to fix them when a run has to be reproduced exactly. `zta render` adds
no timestamp of its own, so the same checklist always gives the same document.

## Versioning

Set the same version in `zta_verify/__init__.py` and `pyproject.toml`, then run `uv lock`.
If the checklist format changes, raise `SCHEMA` in `zta_verify/store.py`.
