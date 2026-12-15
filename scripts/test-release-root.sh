#!/bin/sh
# Runs the TestReleaseRoot handler tests against the release anchor (no
# keeper_e2e tag) with a throwaway root public key linked in through the same
# -ldflags slot a release build uses. The root key pair is generated for this
# run in a temporary directory, removed on exit, and never committed.
# KEEPER_TEST_REQUIRE_THROWAWAY_ROOT=1 makes a test fail instead of skip when
# the root is not linked in, so a broken -ldflags cannot pass as a skip.
#
#   usage: scripts/test-release-root.sh   (or: make test-release-root)
set -eu

dir="$(mktemp -d "${TMPDIR:-/tmp}/keeper-release-root.XXXXXX")"
trap 'rm -rf "$dir"' EXIT INT TERM

key="$dir/root-private.pem"
pub="$(go run ./internal/keystore/anchor/internal/throwawayroot -out "$key")"

status=0
KEEPER_TEST_THROWAWAY_ROOT_KEY_FILE="$key" KEEPER_TEST_REQUIRE_THROWAWAY_ROOT=1 \
  go test ./internal/keystore/handlers/ -count=1 -v -run '^TestReleaseRoot' \
  -ldflags "-X github.com/dragpass/keeper/internal/keystore/anchor.rootPublicKeyPEMBase64=$pub" \
  >"$dir/out.txt" 2>&1 || status=$?
cat "$dir/out.txt"
[ "$status" -eq 0 ] || exit "$status"

# A -run pattern that matches nothing, or a skipped case, also exits 0.
if ! grep -q -- '--- PASS: TestReleaseRoot' "$dir/out.txt"; then
  echo "test-release-root: no TestReleaseRoot test passed" >&2
  exit 1
fi
if grep -q -- '--- SKIP' "$dir/out.txt"; then
  echo "test-release-root: a TestReleaseRoot case was skipped" >&2
  exit 1
fi
