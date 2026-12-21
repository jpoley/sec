"""Make untrusted checklist text safe to print, store and render.

Secret detection is best effort: it knows common formats and will miss others.
"""
from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_SECRETS = [
    ("private key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S)),
    ("AWS access key", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("AWS secret key", re.compile(
        r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+]{40}")),
    ("GitHub token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("Slack token", re.compile(r"xox[abeoprs]-[A-Za-z0-9-]{10,}")),
    ("API key", re.compile(r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{35}|sk_live_[A-Za-z0-9]{16,})")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("password in URL", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@]*:[^\s/@]+@")),
]


def find_secrets(text):
    """Return the kinds of secret found. Never returns the secret itself."""
    return [kind for kind, rx in _SECRETS if rx.search(text)]


def redact(text):
    for _kind, rx in _SECRETS:
        text = rx.sub(REDACTED, text)
    return text


def one_line(value, limit=200):
    """Printable single line: no control characters, no secrets.

    Stops a checklist value from faking a RESULT line or sending terminal escapes.
    """
    text = redact(str(value))
    text = "".join(c if c.isprintable() else " " for c in text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


# Characters that cannot alter Markdown or HTML structure within a line of text.
_SAFE_PUNCT = set(" .,:;/()'\"+=%?@-")


def md(value, keep_newlines=False):
    """Encode text as Markdown that renders literally.

    Everything except letters, digits and inert punctuation becomes a numeric
    entity, which CommonMark never treats as syntax.
    """
    out = []
    for c in redact(str(value)):
        if c == "\n":
            out.append("\n" if keep_newlines else " ")
        elif c.isalnum() or c in _SAFE_PUNCT:
            out.append(c)
        elif c.isprintable():
            out.append(f"&#{ord(c)};")
        else:
            out.append(" ")
    return "".join(out)
