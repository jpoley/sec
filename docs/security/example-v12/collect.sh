#!/usr/bin/env bash
# Collect the raw V12 output from the local demo server.
#   collect.sh PATH_TO_TESTSSL OUTDIR [--allow-tls11]
# Set PYTHON to a Python whose OpenSSL still has TLS 1.1 when using --allow-tls11.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); testssl=$1; out=$2; shift 2
python=${PYTHON:-python3}; tmp=$(mktemp -d); mkdir -p "$out"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
"$python" "$here/demo_server.py" "$tmp/cert.pem" "$tmp/key.pem" "$@" > "$tmp/log" & pid=$!
trap 'kill $pid 2>/dev/null; rm -rf "$tmp"' EXIT
until grep -q ready "$tmp/log"; do kill -0 $pid; sleep 0.2; done
echo "testssl.sh $("$testssl" --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)" > "$out/versions.txt"
openssl version >> "$out/versions.txt"; curl --version | head -1 >> "$out/versions.txt"
"$testssl" --quiet --color 0 --warnings off --ip 127.0.0.1 --protocols --server-preference localhost:28443 \
  > "$out/testssl.txt" 2>&1 || true
curl -sSi http://localhost:28080/ > "$out/http.txt" 2>&1
openssl s_client -connect localhost:28443 -servername localhost < /dev/null 2>&1 \
  | grep -E 'Verif|^New, |^(subject|issuer)=' > "$out/handshake.txt"
