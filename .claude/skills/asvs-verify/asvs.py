# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Run the `asvs` command from this directory's source: uv run --script asvs.py --version

Nothing is built or installed, so an edited or updated engine always takes effect.
"""
import sys

sys.dont_write_bytecode = True      # leave no __pycache__ in the skill directory

from asvs_verify.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
