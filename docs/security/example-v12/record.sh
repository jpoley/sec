#!/usr/bin/env bash
# Build checklist.json and the rendered report from the files in raw/.
# Run from a clean checkout, after collect.sh, so the recorded commit is accurate.
set -euo pipefail
cd "$(dirname "$0")"
repo=$(git rev-parse --show-toplevel)
asvs() { uvx -q --reinstall-package asvs-verify --from "$repo/.claude/skills/asvs-verify" asvs "$@"; }
version() { grep -oE "^$1 [0-9.]+" raw/versions.txt | grep -oE '[0-9.]+$'; }
when=$(date -u -r raw/handshake.txt +%Y-%m-%dT%H:%M:%SZ)
common=(--checklist checklist.json --kind command --collected-at "$when")

asvs scaffold --level L1 --chapter V12 --target "example-v12 demo server (localhost only)" \
  --assessor "asvs-verify maintainers" --target-dir "$repo" --out checklist.json --force

asvs set V12.1.1 "${common[@]}" --verdict PASS --tool testssl.sh --tool-version "$(version testssl.sh)" \
  --ref "testssl.sh --protocols --server-preference localhost:28443" --artifact raw/testssl.txt \
  --excerpt "$(grep -E '^ (SSLv[23]|TLS 1)' raw/testssl.txt)" \
  --notes "TLS 1.1 and older are not offered."
asvs set V12.1.1 "${common[@]}" --append --verdict PASS --tool openssl --tool-version "$(version OpenSSL)" \
  --ref "openssl s_client -connect localhost:28443" --artifact raw/handshake.txt \
  --excerpt "$(grep -E '^New, ' raw/handshake.txt)" \
  --notes "TLS 1.1 and older are not offered, and TLS 1.3 is chosen when both sides support it."
asvs set V12.2.1 "${common[@]}" --verdict PASS --tool curl --tool-version "$(version curl)" \
  --ref "curl -sSi http://localhost:28080/" --artifact raw/http.txt \
  --excerpt "$(grep -E '^(HTTP|Location)' raw/http.txt | tr -d '\r' | head -1)" \
  --notes "The only plain HTTP listener redirects to HTTPS and serves no content."
asvs set V12.2.2 "${common[@]}" --verdict FAIL --tool openssl --tool-version "$(version OpenSSL)" \
  --ref "openssl s_client -connect localhost:28443" --artifact raw/handshake.txt \
  --excerpt "$(grep -E '^Verify return code' raw/handshake.txt)" \
  --remediation "Use a certificate from a publicly trusted CA, then repeat the command and expect 'Verify return code: 0 (ok)'."

asvs render --full --checklist checklist.json --out ../example-asvs-attestation-v12-L1.md --force
