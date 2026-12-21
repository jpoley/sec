# OWASP ASVS 5.0.0 attestation: t

> Summary report. Evidence, locations and remediations are left out; render with `--full` to include them.

## Result

**CONFORMANT @ L1 - PARTIAL SCOPE (V12: 3/70 L1 requirements)**

| Metric | Value |
|---|---|
| Conformance, PASS / (total - N/A) | 3/3 = 100.0% |
| Coverage, decided / total | 3/3 = 100.0% |
| PASS / FAIL / N/A / NEEDS-EVIDENCE | 3 / 0 / 0 / 0 |

INCOMPLETE means at least one requirement is unverified. NON-CONFORMANT means
every requirement was decided and at least one failed.

## Provenance

| Field | Value |
|---|---|
| Target | t |
| Commit | aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa |
| Uncommitted changes | unknown |
| Assessor | a |
| Created | TIME |
| Engine | 0.0.0 |
| Dataset sha256 | bcdbec214d70abcfad9284a31d4f9e5134305831d628aad3aa85d7e26626cb35 |

## Limits of this report

- whether the target had uncommitted changes is unknown
- evidence refs NOT verified against target (pass --target-dir to check them)
- Checks show that evidence exists and is unaltered, not that the assessor's judgment is right.

## Open items

- Failed: none
- Not verified: none

## Findings

| ID | Level | Verdict | Requirement |
|---|---|---|---|
| V12.1.1 | L1 | PASS | Verify that only the latest recommended versions of the TLS protocol are enabled, such as TLS 1.2 and TLS 1.3. The latest version of the TLS protocol must be the preferred option. |
| V12.2.1 | L1 | PASS | Verify that TLS is used for all connectivity between a client and external facing, HTTP-based services, and does not fall back to insecure or unencrypted communications. |
| V12.2.2 | L1 | PASS | Verify that external facing services use publicly trusted TLS certificates. |
