"""Errors that end a command with one `error:` line and exit code 2."""


class AsvsError(Exception):
    """Bad input, bad usage, or a broken installation. Never a verdict."""
