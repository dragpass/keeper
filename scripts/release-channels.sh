#!/bin/sh
# Reads release-channels.txt and selects the release files of the channels it
# turns on, so a v* tag publishes, signs and attests only those channels.
# release.yml and release-check.yml call it; scripts/release-channels-test.sh
# tests it.
#
#   usage: scripts/release-channels.sh check FILE
#          scripts/release-channels.sh names FILE
#          scripts/release-channels.sh files FILE [--channel NAME]... DIR...
#          scripts/release-channels.sh prune FILE DIR...
#
# check  prints linux=, macos= and windows= with true or false, for
#        $GITHUB_OUTPUT.
# names  prints the channels that are on, space separated, in the fixed order
#        linux macos windows.
# files  prints the path of every file under the DIRs whose channel is on
#        and, when --channel is given, in that set.
# prune  deletes every file under the DIRs whose channel is off and prints
#        what it kept and removed.
#
# FILE holds one "<name> <on|off>" line per known channel (linux, macos,
# windows), each exactly once, with at least one on; "#" starts a comment.
# Anything else fails, CRLF line endings included, so a broken file stops the
# release instead of publishing a guess.
#
# files and prune classify every file by its basename. An entry that is not a
# regular file, a file that belongs to no channel, or a selected channel that
# is on but does not have exactly its expected files fails the command before
# anything is printed or deleted.
set -eu

usage() {
  echo "usage: $0 check|names FILE | files FILE [--channel NAME]... DIR... | prune FILE DIR..." >&2
  exit 1
}

die() {
  echo "release-channels: $*" >&2
  exit 1
}

# parse FILE sets ch_linux, ch_macos and ch_windows to on or off, or fails.
parse() {
  if [ ! -f "$1" ] || [ ! -r "$1" ]; then
    die "$1: missing, not a regular file, or unreadable"
  fi
  ch_linux=
  ch_macos=
  ch_windows=
  cr="$(printf '\r')"
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      *"$cr"*) die "$1: carriage return found; CRLF line endings are not accepted" ;;
    esac
    line="${line%%#*}"
    read -r name state extra <<EOF
$line
EOF
    [ -n "$name" ] || continue
    case "$state" in
      on | off) ;;
      *) die "$1: line is not \"<name> <on|off>\": $line" ;;
    esac
    [ -z "$extra" ] || die "$1: line is not \"<name> <on|off>\": $line"
    case "$name" in
      linux | macos | windows) ;;
      *) die "$1: unknown channel: $name" ;;
    esac
    eval "seen=\$ch_$name"
    [ -z "$seen" ] || die "$1: channel $name appears more than once"
    eval "ch_$name=\$state"
  done <"$1"
  for name in linux macos windows; do
    eval "state=\$ch_$name"
    [ -n "$state" ] || die "$1: channel $name is missing"
  done
  case "$ch_linux$ch_macos$ch_windows" in
    *on*) ;;
    *) die "$1: no channel is on" ;;
  esac
}

bool() {
  if [ "$1" = on ]; then echo true; else echo false; fi
}

# channel_of BASENAME prints the channel that owns a release file, or nothing
# when the name is not a known release file.
channel_of() {
  case "$1" in
    dragpass-keeper-linux-x86_64 | dragpass-keeper-linux-arm64 | \
      dragpass-keeper-linux-x86_64.deb | dragpass-keeper-linux-arm64.deb)
      echo linux
      ;;
    dragpass-keeper-macos-x86_64 | dragpass-keeper-macos-arm64 | \
      dragpass-keeper-macos-x86_64.pkg | dragpass-keeper-macos-arm64.pkg)
      echo macos
      ;;
    dragpass-keeper.exe)
      echo windows
      ;;
  esac
}

# expected_files CHANNEL prints the basename of every file a complete channel
# has, one line per file. The Windows installer and the bare Windows binary
# share one name, so that name appears twice.
expected_files() {
  case "$1" in
    linux)
      printf '%s\n' dragpass-keeper-linux-x86_64 dragpass-keeper-linux-arm64 \
        dragpass-keeper-linux-x86_64.deb dragpass-keeper-linux-arm64.deb
      ;;
    macos)
      printf '%s\n' dragpass-keeper-macos-x86_64 dragpass-keeper-macos-arm64 \
        dragpass-keeper-macos-x86_64.pkg dragpass-keeper-macos-arm64.pkg
      ;;
    windows)
      printf '%s\n' dragpass-keeper.exe dragpass-keeper.exe
      ;;
  esac
}

# classify DIR... writes "<channel> <path>" for every regular file under the
# dirs to $work/classified. It fails, before anything is deleted, when an entry
# is neither a directory nor a regular file (a symbolic link, say), when a file
# belongs to no channel, or when a channel that is on and selected does not
# have exactly its expected files.
classify() {
  [ "$#" -gt 0 ] || die "no directory given"
  for dir in "$@"; do
    [ -d "$dir" ] || die "$dir: not a directory"
  done
  find "$@" ! -type d ! -type f >"$work/other"
  if [ -s "$work/other" ]; then
    sed 's/^/release-channels: not a regular file: /' "$work/other" >&2
    die "release directories hold entries that are not regular files; nothing was changed"
  fi
  find "$@" -type f >"$work/found"
  LC_ALL=C sort "$work/found" >"$work/sorted"
  : >"$work/classified"
  unknown=0
  while IFS= read -r path; do
    channel="$(channel_of "${path##*/}")"
    if [ -z "$channel" ]; then
      echo "release-channels: $path belongs to no channel" >&2
      unknown=1
      continue
    fi
    printf '%s %s\n' "$channel" "$path" >>"$work/classified"
  done <"$work/sorted"
  [ "$unknown" -eq 0 ] || die "unrecognized release files; nothing was changed"
  for channel in linux macos windows; do
    selected "$channel" || continue
    expected_files "$channel" | LC_ALL=C sort >"$work/want"
    : >"$work/have"
    while read -r owner path; do
      if [ "$owner" = "$channel" ]; then
        echo "${path##*/}" >>"$work/have"
      fi
    done <"$work/classified"
    LC_ALL=C sort "$work/have" >"$work/have.sorted"
    if ! cmp -s "$work/want" "$work/have.sorted"; then
      die "channel $channel is on but its files under $* are not exactly: $(tr '\n' ' ' <"$work/want")(found: $(tr '\n' ' ' <"$work/have.sorted"))"
    fi
  done
}

# selected NAME succeeds when the channel is on and in the --channel set.
selected() {
  eval "state=\$ch_$1"
  [ "$state" = on ] || return 1
  case "$wanted" in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
  esac
}

# The --channel set of files, space delimited; every channel by default.
wanted=" linux macos windows "

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

[ "$#" -ge 2 ] || usage
cmd="$1"
case "$cmd" in
  check)
    parse "$2"
    echo "linux=$(bool "$ch_linux")"
    echo "macos=$(bool "$ch_macos")"
    echo "windows=$(bool "$ch_windows")"
    ;;
  names)
    parse "$2"
    enabled=
    for channel in linux macos windows; do
      eval "state=\$ch_$channel"
      if [ "$state" = on ]; then
        enabled="$enabled${enabled:+ }$channel"
      fi
    done
    echo "$enabled"
    ;;
  files)
    parse "$2"
    shift 2
    if [ "${1:-}" = --channel ]; then
      wanted=" "
      while [ "${1:-}" = --channel ]; do
        case "${2:-}" in
          linux | macos | windows) wanted="$wanted$2 " ;;
          *) die "unknown --channel: ${2:-}" ;;
        esac
        shift 2
      done
    fi
    classify "$@"
    while read -r channel path; do
      if selected "$channel"; then
        echo "$path"
      fi
    done <"$work/classified"
    ;;
  prune)
    parse "$2"
    shift 2
    classify "$@"
    while read -r channel path; do
      eval "state=\$ch_$channel"
      if [ "$state" = on ]; then
        echo "keep $path"
      else
        rm -f "$path"
        echo "remove $path"
      fi
    done <"$work/classified"
    ;;
  *) usage ;;
esac
