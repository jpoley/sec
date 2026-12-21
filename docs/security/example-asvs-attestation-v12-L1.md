# OWASP ASVS 5.0.0 attestation: example-v12 demo server (localhost only)

> **CONFIDENTIAL.** This report contains evidence and the location of unfixed gaps.
>
> **NON-CONFORMANT**: this is not a statement of conformance.

## Result

**NON-CONFORMANT @ L1 - PARTIAL SCOPE (V12: 3/70 L1 requirements)**

| Metric | Value |
|---|---|
| Conformance, PASS / (total - N/A) | 2/3 = 66.7% |
| Coverage, decided / total | 3/3 = 100.0% |
| PASS / FAIL / N/A / NEEDS-EVIDENCE | 2 / 1 / 0 / 0 |

INCOMPLETE means at least one requirement is unverified. NON-CONFORMANT means
every requirement was decided and at least one failed.

## Provenance

| Field | Value |
|---|---|
| Target | example-v12 demo server (localhost only) |
| Commit | 0413733fc8701fc36d6b422ec30426a938d5013b |
| Uncommitted changes | False |
| Assessor | asvs-verify maintainers |
| Created | 2026-12-21T21:23:08Z |
| Engine | 0.2.0 |
| Dataset sha256 | bcdbec214d70abcfad9284a31d4f9e5134305831d628aad3aa85d7e26626cb35 |

## Limits of this report

- evidence refs NOT verified against target (pass --target-dir to check them)
- Checks show that evidence exists and is unaltered, not that the assessor's judgment is right.

## Open items

- Failed: V12.2.2
- Not verified: none

## Findings

### V12.1.1 (L1): PASS

- Requirement: Verify that only the latest recommended versions of the TLS protocol are enabled, such as TLS 1.2 and TLS 1.3. The latest version of the TLS protocol must be the preferred option.
- Mechanism: tool (testssl.sh)
- Notes: TLS 1.1 and older are not offered, and TLS 1.3 is chosen when both sides support it.

- command: testssl.sh --protocols --server-preference localhost:28443 (testssl.sh 3.2.5), collected 2026-12-21T21:22:40Z, sha256 267942cc34c3fa537bf5432d5c555da02ba1ede968669d2ea15f3b0ded8eea2b, raw output raw/testssl.txt

<pre> SSLv2      not offered (OK)
 SSLv3      not offered (OK)
 TLS 1      not offered
 TLS 1.1    not offered
 TLS 1.2    offered (OK)
 TLS 1.3    offered (OK): final</pre>

- command: openssl s&#95;client -connect localhost:28443 (openssl 4.1.0), collected 2026-12-21T21:22:40Z, sha256 7ba6064eaf889a8d2de6603dacd6eeea3cb65edfe7f84c2f65e48ce0da439cc4, raw output raw/handshake.txt

<pre>New, TLSv1.3, Cipher is TLS&#95;AES&#95;256&#95;GCM&#95;SHA384</pre>

### V12.2.1 (L1): PASS

- Requirement: Verify that TLS is used for all connectivity between a client and external facing, HTTP-based services, and does not fall back to insecure or unencrypted communications.
- Mechanism: hybrid (testssl.sh)
- Notes: The only plain HTTP listener redirects to HTTPS and serves no content.

- command: curl -sSi http://localhost:28080/ (curl 8.7.1), collected 2026-12-21T21:22:40Z, sha256 8f86857265e52715e6652ec90757962914ec8da32826004b752397d5d1afcd22, raw output raw/http.txt

<pre>HTTP/1.0 301 Moved Permanently</pre>

### V12.2.2 (L1): FAIL

- Requirement: Verify that external facing services use publicly trusted TLS certificates.
- Mechanism: hybrid (testssl.sh)
- Remediation: Use a certificate from a publicly trusted CA, then repeat the command and expect 'Verify return code: 0 (ok)'.

- command: openssl s&#95;client -connect localhost:28443 (openssl 4.1.0), collected 2026-12-21T21:22:40Z, sha256 7ba6064eaf889a8d2de6603dacd6eeea3cb65edfe7f84c2f65e48ce0da439cc4, raw output raw/handshake.txt

<pre>Verify return code: 18 (self-signed certificate)</pre>
