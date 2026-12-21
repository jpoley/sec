"""asvs_verify: OWASP ASVS 5.0 scoping and attestation checker (the `asvs` command).

Scope and requirement text come from the bundled, hash-pinned OWASP dataset. A
checklist is untrusted input: `asvs report` recomputes everything it claims.
"""
__version__ = "0.2.0"       # engine version; the ASVS version lives in data/SOURCE.json
