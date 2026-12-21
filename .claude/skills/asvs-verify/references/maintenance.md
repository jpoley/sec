# Maintaining asvs-verify

## Tests

```bash
uv run --with pytest pytest .claude/skills/asvs-verify/tests    # from the repository root
```

The tests build the wheel and run the installed command. `tests/mutations.py`
removes each fix in turn and checks that its tests notice. Run it with
`uv run --with pytest python .claude/skills/asvs-verify/tests/mutations.py`.

## Updating the dataset

1. Find the export in the OWASP/ASVS repository and the commit that last changed it.
2. Download it from `raw.githubusercontent.com/OWASP/ASVS/<40-character commit>/...`,
   never from a branch.
3. Replace `asvs_verify/data/asvs-<version>.json` (update `DATASET` in `dataset.py` if
   the name changes) and update `asvs_verify/data/SOURCE.json`: `version`, `url`,
   `commit`, `sha256`, `fetched_at`.
4. Check that each requirement still has a single `L` field, then update the golden
   counts in the tests and review `tool-map.json`.
5. Run `asvs verify-data --upstream` and the tests.

## Updating the docs

`references/levels.md` (table), `references/types.md` and `references/standards.md`
are generated. After changing the tool map or the root `types.md` or `standards.md`:

```bash
python3 scripts/sync_docs.py
```

## Build and network use

The engine has no runtime dependencies, and `asvs.py` runs it without a build. Do not
document `uvx --from <directory>` instead: recent uv versions keep running the copy
they built first, even with `--refresh-package` or `--reinstall-package`.

A build is only needed for `uv tool install` and the tests. The build backend is pinned in
`pyproject.toml`, its hashes are in `build-constraints.txt`, and test tools are locked
in `uv.lock`. The first build downloads the backend from PyPI.

## Versioning

`__version__` in `asvs_verify/__init__.py` is the engine's own version. Set the same
value in `pyproject.toml`, run `uv lock`, and add a `CHANGELOG.md` entry.
