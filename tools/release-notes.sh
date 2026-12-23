#!/bin/sh
# Prints the body of the `## [X.Y.Z]` section of CHANGELOG.md (up to the next
# `## [` heading), for use as GitHub release notes. A section longer than
# GitHub takes as a release body is replaced by two short paragraphs that
# link to it in CHANGELOG.md at the tag; stderr says so. Usage:
#
#   tools/release-notes.sh <X.Y.Z> [CHANGELOG]
#
# Fails when the section is missing or empty, so a release can never be
# published with an empty body, and when even the link would not fit. What
# it prints always fits. POSIX sh, dash-safe; used by the release workflow
# and runnable locally to preview the notes.
set -eu

# The longest release body GitHub takes, in Unicode characters, a final line
# feed included. GitHub does not document it; its API answers a longer body
# with this number (ADR-123; how to ask again: docs/release.md, "Release
# notes"). The rehearsal of release.yml reads this line.
limit=125000
repository=https://github.com/Replikanti/boneli

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 <X.Y.Z> [CHANGELOG]" >&2
  exit 2
fi
version=$1
changelog=${2:-"$(dirname "$0")/../CHANGELOG.md"}

if [ ! -f "$changelog" ]; then
  echo "release-notes: $changelog not found" >&2
  exit 1
fi

notes=$(awk -v want="## [$version]" '
  index($0, "## [") == 1 {
    if (on) exit
    on = (index($0, want) == 1)
    next
  }
  on { print }
' "$changelog")

# Reject a section that holds nothing but whitespace.
if [ -z "$(printf '%s' "$notes" | tr -d ' \t\n\r')" ]; then
  echo "release-notes: no non-empty '## [$version]' section in $changelog" >&2
  exit 1
fi

# Without the blank lines around it.
notes=$(printf '%s\n' "$notes" | awk '
  NF { started = 1 }
  started { lines[++n] = $0 }
  END {
    while (n > 0 && lines[n] !~ /[^ \t]/) n--
    for (i = 1; i <= n; i++) print lines[i]
  }
')

# The characters of $1 and a line feed, as it is printed: its bytes without
# the UTF-8 continuation bytes. `wc -m` depends on the locale, and awk's
# length counts bytes in mawk.
characters() {
  printf '%s\n' "$1" | LC_ALL=C tr -d '\200-\277' | wc -c
}

section=$(characters "$notes")
if [ "$section" -gt "$limit" ]; then
  # The anchor GitHub gives the section's heading.
  anchor=$(awk -v want="## [$version]" 'index($0, want) == 1 { print substr($0, 4); exit }' "$changelog" \
    | sed 's/[[:space:]]*$//' | LC_ALL=C tr '[:upper:]' '[:lower:]' | LC_ALL=C tr -cd 'a-z0-9 _-' | tr ' ' '-')
  notes="The changelog of this version is longer than GitHub allows in a release body ($limit characters).

[Read it in full in CHANGELOG.md at v$version]($repository/blob/v$version/CHANGELOG.md#$anchor)"
fi

length=$(characters "$notes")
if [ "$length" -gt "$limit" ]; then
  echo "release-notes: the notes of $version have $length characters, GitHub's limit is $limit" >&2
  exit 1
fi
if [ "$section" -gt "$limit" ]; then
  echo "release-notes: section [$version] has $section characters, GitHub's limit is $limit: printing a link to it" >&2
fi
printf '%s\n' "$notes"
