#!/usr/bin/env bash
# Moves the release-note fragments into docs/release-notes.md for a release.
#
#   ci/collect-release-notes.sh <version> <release date>
#
# Under `## After <previous> (not released yet)`, which keeps its paragraph and
# becomes `## After <version> (not released yet)`, it writes
# `## <version> (<release date>)` and each docs/release-notes.d/*.md in name
# order, with "the first release after <previous>" read as <version>. Then it
# deletes the fragments. Run it in the release commit.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <version> <release date>" >&2
  exit 2
fi
version=$1
date=$2
root=$(cd "$(dirname "$0")/.." && pwd)
notes=$root/docs/release-notes.md
dir=$root/docs/release-notes.d

shopt -s nullglob
fragments=("$dir"/*.md)
if [ ${#fragments[@]} -eq 0 ]; then
  echo "no fragments in $dir" >&2
  exit 1
fi
previous=$(sed -n 's/^## After \(.*\) (not released yet)$/\1/p' "$notes" | head -n 1)
if [ -z "$previous" ]; then
  echo "no unreleased heading in $notes" >&2
  exit 1
fi

body=$(mktemp)
out=$(mktemp)
trap 'rm -f "$body" "$out"' EXIT
for f in "${fragments[@]}"; do
  cat "$f"
  echo
done | awk -v from="the first release after $previous" -v to="$version" '
  {
    line = ""
    while ((i = index($0, from)) > 0) {
      line = line substr($0, 1, i - 1) to
      $0 = substr($0, i + length(from))
    }
    print line $0
  }' >"$body"

awk -v version="$version" -v date="$date" -v body="$body" '
  /^## After .* \(not released yet\)$/ && !done {
    print "## After " version " (not released yet)"
    unreleased = 1
    done = 1
    next
  }
  unreleased && /^## / {
    print "## " version " (" date ")"
    print ""
    while ((getline line < body) > 0) print line
    unreleased = 0
  }
  { print }
' "$notes" >"$out"
mv "$out" "$notes"
rm -f "${fragments[@]}"
