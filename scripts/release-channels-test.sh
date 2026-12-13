#!/bin/sh
# Tests for scripts/release-channels.sh. Each case builds a throwaway channel
# file and fixture directories of empty files with real artifact names.
#
#   usage: scripts/release-channels-test.sh
#
# RC_SHELL picks the shell that runs the script under test (default sh), so
# the script can be checked under sh, bash 3.2 (macOS) and bash 5 (ubuntu).
set -u

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/release-channels.sh"
repo="$(cd "$here/.." && pwd)"
rc_shell="${RC_SHELL:-sh}"

tmp="$(mktemp -d)"
trap 'chmod -R u+rwx "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT

passed=0
failed=0

# rc ARGS... runs the script; sets out, err and status.
rc() {
  out="$("$rc_shell" "$script" "$@" 2>"$tmp/stderr")"
  status=$?
  err="$(cat "$tmp/stderr")"
}

# rc_in DIR ARGS... runs the script from DIR, so file paths stay relative.
rc_in() {
  dir="$1"
  shift
  out="$(cd "$dir" && "$rc_shell" "$script" "$@" 2>"$tmp/stderr")"
  status=$?
  err="$(cat "$tmp/stderr")"
}

pass() {
  passed=$((passed + 1))
  echo "ok   $1"
}

fail() {
  failed=$((failed + 1))
  echo "FAIL $1" >&2
  echo "     status=$status" >&2
  echo "     stdout: $out" >&2
  echo "     stderr: $err" >&2
}

# expect_ok NAME WANT_STDOUT ARGS...
expect_ok() {
  name="$1"
  want="$2"
  shift 2
  rc "$@"
  if [ "$status" -eq 0 ] && [ "$out" = "$want" ]; then
    pass "$name"
  else
    fail "$name (want exit 0 and stdout: $want)"
  fi
}

# expect_fail NAME ARGS... wants exit 1 and the script's own message on
# stderr, so a shell error (a failed redirect, say) does not count as a pass.
expect_fail() {
  name="$1"
  shift
  rc "$@"
  if [ "$status" -eq 1 ] && [ "${err#release-channels: }" != "$err" ]; then
    pass "$name"
  else
    fail "$name (want exit 1 and a message on stderr)"
  fi
}

# channels FILE LINUX MACOS WINDOWS writes a channel file.
channels() {
  printf 'linux %s\nmacos %s\nwindows %s\n' "$2" "$3" "$4" >"$1"
}

nl='
'

# fixture DIR fills DIR/pkgs and DIR/bins with empty files named like the
# release-build.yml artifacts.
fixture() {
  mkdir -p "$1/pkgs" "$1/bins"
  for f in dragpass-keeper-macos-x86_64.pkg dragpass-keeper-macos-arm64.pkg \
    dragpass-keeper-linux-x86_64.deb dragpass-keeper-linux-arm64.deb \
    dragpass-keeper.exe; do
    : >"$1/pkgs/$f"
  done
  for f in dragpass-keeper-macos-x86_64 dragpass-keeper-macos-arm64 \
    dragpass-keeper-linux-x86_64 dragpass-keeper-linux-arm64 \
    dragpass-keeper.exe; do
    : >"$1/bins/$f"
  done
}

# remaining DIR prints the files left under DIR, one relative path a line.
remaining() {
  (cd "$1" && find . -type f | LC_ALL=C sort | tr '\n' ' ')
}

# expect_remaining NAME DIR WANT compares the files left under DIR.
expect_remaining() {
  got="$(remaining "$2")"
  if [ "$status" -eq 0 ] && [ "$got" = "$3" ]; then
    pass "$1"
  else
    fail "$1 (want exit 0 and remaining: $3; got: $got)"
  fi
}

full="./bins/dragpass-keeper-linux-arm64 ./bins/dragpass-keeper-linux-x86_64 ./bins/dragpass-keeper-macos-arm64 ./bins/dragpass-keeper-macos-x86_64 ./bins/dragpass-keeper.exe ./pkgs/dragpass-keeper-linux-arm64.deb ./pkgs/dragpass-keeper-linux-x86_64.deb ./pkgs/dragpass-keeper-macos-arm64.pkg ./pkgs/dragpass-keeper-macos-x86_64.pkg ./pkgs/dragpass-keeper.exe "
linux_files="./bins/dragpass-keeper-linux-arm64 ./bins/dragpass-keeper-linux-x86_64 ./pkgs/dragpass-keeper-linux-arm64.deb ./pkgs/dragpass-keeper-linux-x86_64.deb "

# Case 1: linux-only file.
channels "$tmp/linux-only.txt" on off off
expect_ok "check linux only" \
  "linux=true${nl}macos=false${nl}windows=false" \
  check "$tmp/linux-only.txt"

# Case 2: all three on.
channels "$tmp/all-on.txt" on on on
expect_ok "check all on" \
  "linux=true${nl}macos=true${nl}windows=true" \
  check "$tmp/all-on.txt"

# Case 3: no channel on.
channels "$tmp/all-off.txt" off off off
expect_fail "check all off fails" check "$tmp/all-off.txt"

# Case 4: missing and unreadable files.
expect_fail "check missing file fails" check "$tmp/no-such-file.txt"
channels "$tmp/unreadable.txt" on off off
chmod 000 "$tmp/unreadable.txt"
if [ -r "$tmp/unreadable.txt" ]; then
  echo "skip check unreadable file fails (running user can read mode 000)"
else
  expect_fail "check unreadable file fails" check "$tmp/unreadable.txt"
fi
expect_fail "check directory fails" check "$tmp"

# Case 5: unknown channel name.
channels "$tmp/unknown.txt" on off off
echo "freebsd on" >>"$tmp/unknown.txt"
expect_fail "check unknown name fails" check "$tmp/unknown.txt"

# Case 6: a known channel is missing.
printf 'linux on\nmacos off\n' >"$tmp/missing-windows.txt"
expect_fail "check missing known name fails" check "$tmp/missing-windows.txt"

# Case 7: a channel appears twice.
channels "$tmp/duplicate.txt" on off off
echo "linux on" >>"$tmp/duplicate.txt"
expect_fail "check duplicate name fails" check "$tmp/duplicate.txt"

# Case 8: a line that is not "<name> <on|off>". macos stays on so only the
# line format can fail the file.
for bad in "linux yes" "linux" "linux on extra" "linux ON"; do
  printf '%s\nmacos on\nwindows off\n' "$bad" >"$tmp/bad-state.txt"
  expect_fail "check bad line '$bad' fails" check "$tmp/bad-state.txt"
done

# Case 9: comments, blank lines and surrounding spaces are accepted. CRLF line
# endings fail closed: a carriage return is never read as part of "on".
printf '# header comment\n\n  linux on   \n\t\nmacos off # trailing comment\n#windows on\nwindows\toff\n\n' \
  >"$tmp/comments.txt"
expect_ok "check comments, blank lines and spaces are accepted" \
  "linux=true${nl}macos=false${nl}windows=false" \
  check "$tmp/comments.txt"
printf 'linux on\r\nmacos off\r\nwindows off\r\n' >"$tmp/crlf.txt"
expect_fail "check CRLF line endings fail" check "$tmp/crlf.txt"

# Case 10: prune with only linux on keeps the Linux packages and binaries.
fixture "$tmp/p10"
rc_in "$tmp/p10" prune "$tmp/linux-only.txt" pkgs bins
expect_remaining "prune linux only" "$tmp/p10" "$linux_files"

# Case 11: prune with every channel on removes nothing.
fixture "$tmp/p11"
rc_in "$tmp/p11" prune "$tmp/all-on.txt" pkgs bins
expect_remaining "prune all on removes nothing" "$tmp/p11" "$full"

# Case 12: an unrecognized file fails prune, and prune deletes nothing.
fixture "$tmp/p12"
: >"$tmp/p12/pkgs/dragpass-keeper-freebsd.tar"
before="$(remaining "$tmp/p12")"
expect_fail "prune unrecognized file fails" \
  prune "$tmp/linux-only.txt" "$tmp/p12/pkgs" "$tmp/p12/bins"
status=0
expect_remaining "prune unrecognized file deletes nothing" "$tmp/p12" "$before"

# Case 13: a channel that is on but has no file fails prune, and prune
# deletes nothing.
fixture "$tmp/p13"
rm "$tmp/p13/pkgs/dragpass-keeper.exe" "$tmp/p13/bins/dragpass-keeper.exe"
before="$(remaining "$tmp/p13")"
expect_fail "prune enabled channel without files fails" \
  prune "$tmp/all-on.txt" "$tmp/p13/pkgs" "$tmp/p13/bins"
status=0
expect_remaining "prune enabled channel without files deletes nothing" \
  "$tmp/p13" "$before"

# Case 14: files lists only the paths of channels that are on and selected.
fixture "$tmp/p14"
linux_paths="bins/dragpass-keeper-linux-arm64${nl}bins/dragpass-keeper-linux-x86_64${nl}pkgs/dragpass-keeper-linux-arm64.deb${nl}pkgs/dragpass-keeper-linux-x86_64.deb"
rc_in "$tmp/p14" files "$tmp/linux-only.txt" --channel linux --channel windows pkgs bins
if [ "$status" -eq 0 ] && [ "$out" = "$linux_paths" ]; then
  pass "files linux and windows set, linux on"
else
  fail "files linux and windows set, linux on (want: $linux_paths)"
fi
channels "$tmp/linux-macos.txt" on on off
rc_in "$tmp/p14" files "$tmp/linux-macos.txt" --channel linux --channel windows pkgs bins
if [ "$status" -eq 0 ] && [ "$out" = "$linux_paths" ]; then
  pass "files linux and windows set, linux and macos on"
else
  fail "files linux and windows set, linux and macos on (want: $linux_paths)"
fi
want="bins/dragpass-keeper-linux-arm64${nl}bins/dragpass-keeper-linux-x86_64${nl}bins/dragpass-keeper.exe${nl}pkgs/dragpass-keeper-linux-arm64.deb${nl}pkgs/dragpass-keeper-linux-x86_64.deb${nl}pkgs/dragpass-keeper.exe"
rc_in "$tmp/p14" files "$tmp/all-on.txt" --channel linux --channel windows pkgs bins
if [ "$status" -eq 0 ] && [ "$out" = "$want" ]; then
  pass "files linux and windows set, all on"
else
  fail "files linux and windows set, all on (want: $want)"
fi
expect_fail "files unknown --channel fails" \
  files "$tmp/all-on.txt" --channel freebsd "$tmp/p14/pkgs"
if [ "$(remaining "$tmp/p14")" = "$full" ]; then
  pass "files deletes nothing"
else
  fail "files deletes nothing"
fi

# Case 15: names prints the enabled channels in a fixed order, whatever the
# order of the lines.
printf 'windows on\nlinux on\nmacos off\n' >"$tmp/reordered.txt"
expect_ok "names fixed order" "linux windows" names "$tmp/reordered.txt"
expect_ok "names linux only" "linux" names "$tmp/linux-only.txt"
expect_ok "names all on" "linux macos windows" names "$tmp/all-on.txt"

# Case 13b: every enabled channel needs its full set of files. A missing
# Linux package fails prune and deletes nothing; a missing Windows bare
# binary fails files, although the installer of the same name is present.
fixture "$tmp/p13b"
rm "$tmp/p13b/pkgs/dragpass-keeper-linux-arm64.deb"
before="$(remaining "$tmp/p13b")"
expect_fail "prune enabled channel missing one file fails" \
  prune "$tmp/linux-only.txt" "$tmp/p13b/pkgs" "$tmp/p13b/bins"
status=0
expect_remaining "prune enabled channel missing one file deletes nothing" \
  "$tmp/p13b" "$before"
fixture "$tmp/p13c"
rm "$tmp/p13c/bins/dragpass-keeper.exe"
expect_fail "files enabled channel missing one file fails" \
  files "$tmp/all-on.txt" --channel linux --channel windows \
  "$tmp/p13c/pkgs" "$tmp/p13c/bins"

# Case 13c: a symbolic link among the release files fails instead of being
# skipped, and prune deletes nothing.
fixture "$tmp/p13d"
ln -s dragpass-keeper-linux-x86_64.deb "$tmp/p13d/pkgs/dragpass-keeper-linux-link.deb"
before="$(remaining "$tmp/p13d")"
expect_fail "prune symbolic link fails" \
  prune "$tmp/linux-only.txt" "$tmp/p13d/pkgs" "$tmp/p13d/bins"
status=0
expect_remaining "prune symbolic link deletes nothing" "$tmp/p13d" "$before"

# Case 16: the checked-in channel file passes check. It does not pin which
# channels are on, so opening a channel stays a one-line change to that file.
rc check "$repo/release-channels.txt"
if [ "$status" -eq 0 ] &&
  printf '%s\n' "$out" | grep -Eq '^linux=(true|false)$' &&
  printf '%s\n' "$out" | grep -Eq '^macos=(true|false)$' &&
  printf '%s\n' "$out" | grep -Eq '^windows=(true|false)$' &&
  [ "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" = 3 ]; then
  pass "checked-in release-channels.txt passes check"
else
  fail "checked-in release-channels.txt passes check"
fi

echo "passed=$passed failed=$failed"
[ "$failed" -eq 0 ]
