# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Run the `asvs` command from this directory's source: python3 -I asvs.py --version

Nothing is built or installed, so an edited or updated engine always takes effect.
`-I` keeps PYTHONPATH and the current directory, often an untrusted repository, out of the
import path. This file must stay readable by old Pythons, so that they can say they are old.
"""
import sys

if sys.version_info < (3, 10):
    sys.stderr.write("error: asvs needs Python 3.10 or later; this is %d.%d (%s)\n"
                     % (sys.version_info[0], sys.version_info[1], sys.executable))
    sys.exit(2)

sys.dont_write_bytecode = True      # leave no __pycache__ in the skill directory
import os.path  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))      # -I leaves this out
from asvs_verify.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
