#!/usr/bin/env bash
# Run both suites inside WSL: `bash tests/wsl.sh linux|windows` from the checkout.
# "windows" keeps the checkout and all test data on /mnt/c, the Windows disk.
set -euo pipefail

sha=5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9
curl -fsSL -o /tmp/uv.tar.gz https://github.com/astral-sh/uv/releases/download/0.14.0/uv-x86_64-unknown-linux-gnu.tar.gz
echo "$sha  /tmp/uv.tar.gz" | sha256sum -c -
tar -xzf /tmp/uv.tar.gz -C /usr/local/bin --strip-components=1

case "$1" in
  linux) src=$HOME/sec tmp=$HOME/tmp ;;
  windows) src=/mnt/c/sec-wsl tmp=/mnt/c/sec-wsl-tmp ;;
esac
export UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/root/venv
mkdir -p "$src" "$tmp"
cp -r .git .claude .github .gitattributes docs scripts tests .gitignore ./*.md "$src"
uname -r; stat -f -c 'disk type: %T' "$src"
git config --global --add safe.directory "*"      # the checkout belongs to another user
cd "$src"
fail=0
for skill in asvs-verify zero-trust-agents; do
  (cd ".claude/skills/$skill" && uv run --frozen --group dev pytest tests -q -rs --basetemp "$tmp/$skill") || fail=1
done
exit $fail
