#!/bin/sh
# The changelog as one entry file per pull request (#439, ADR-122; the rule
# for authors: docs/release.md, "Changelog entries"). Usage:
#
#   tools/changelog.sh check <base> [<pr-body-file>]
#   tools/changelog.sh release <X.Y.Z> <YYYY-MM-DD>
#
# `check` compares the commit HEAD with its merge base with <base>, never
# the working tree. Every file in changelog.d/ must be a valid entry. When
# the workspace version is unchanged, CHANGELOG.md must be too, and with a
# body file the change must add or modify an entry file or the body must
# have a `No-Changelog: <reason>` line. When the version changed, this is
# a release: no entry file may be left, and CHANGELOG.md must have an empty
# [Unreleased] and below it a new, non-empty, dated section of the version.
#
# `release` works on the working tree: it moves the text under
# [Unreleased], followed by the entry files, into the section of the
# version Cargo.toml is at, and deletes the files. A refusal changes
# nothing.
#
# Exits 1 when a rule is broken or something cannot be read, 2 on a usage
# error. POSIX sh and awk (dash, mawk); needs git for `check` only. Acts on
# the repository this script lives in.
set -eu
export LC_ALL=C

usage() {
  echo "usage: $0 check <base> [<pr-body-file>] | release <X.Y.Z> <YYYY-MM-DD>" >&2
  exit 2
}

fail() {
  # Not echo: dash's expands a backslash, and git quotes a newline in a
  # file name as one, which would start a line of its own in the CI log.
  printf 'changelog: %s\n' "$*" >&2
  exit 1
}

# The headings of a version's section, in their order.
kinds="added changed fixed removed"

# --- shared rules ------------------------------------------------------------

is_version() {
  printf '%s\n' "$1" | grep -qxE '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?'
}

is_date() {
  printf '%s\n' "$1" | grep -qxE '[0-9][0-9][0-9][0-9]-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])'
}

# Prints [workspace.package] version of the Cargo.toml $1. Reads one form
# only, `version = "X.Y.Z"` on a line of its own, once in that table;
# anything else is no version.
workspace_version() {
  found=$(awk '
    /^[ \t]*\[/ { on = /^[ \t]*\[workspace\.package\][ \t]*(#.*)?$/; next }
    on && /^[ \t]*version[ \t]*=/ {
      n++
      if (!sub(/^[ \t]*version[ \t]*=[ \t]*"/, "")) next
      if (!sub(/"[ \t]*(#.*)?$/, "")) next
      v = $0
    }
    END { if (n == 1) print v }
  ' "$1") && is_version "$found" && printf '%s\n' "$found"
}

# Whether the changelog $2 has a section of version $1.
has_section() {
  awk -v want="## [$1]" 'index($0, want) == 1 { found = 1 } END { exit !found }' "$2"
}

# Fails unless $1, a path below changelog.d/, is a valid entry name. Sets
# $name and $kind.
check_name() {
  name=${1#changelog.d/}
  rule="the name must be <number>-<slug>.<kind>.md (docs/release.md, \"Changelog entries\")"
  # The characters first: a name can hold a newline, and grep reads lines.
  case $name in
    *[!A-Za-z0-9.-]*) fail "$1: $rule" ;;
  esac
  printf '%s\n' "$name" | grep -qxE '[1-9][0-9]*-[a-z0-9]+(-[a-z0-9]+)*\.[a-z0-9-]+\.md' \
    || fail "$1: $rule"
  kind=${name%.md}
  kind=${kind##*.}
  case " $kinds " in
    *" $kind "*) ;;
    *) fail "$1: unknown kind '$kind' (one of: $kinds)" ;;
  esac
}

# Fails unless the file $2 holds the text of the entry $1: Markdown bullets
# that can be joined below a heading as they are.
check_text() {
  [ -s "$2" ] || fail "$1: the file is empty"
  # Before awk reads it: awks differ on a NUL byte.
  tr -d '\012\040-\176\200-\377' < "$2" > "$tmp/control"
  [ ! -s "$tmp/control" ] || fail "$1: a tab, CR or other control character"
  why=$(awk '
    function no(what) { if (!bad) print what; bad = 1 }
    function close_bullet() {
      if (!start) return
      if (text !~ /[A-Za-z0-9]/) no("no letter or digit in the bullet at line " start)
      if (text ~ /^ *</) no("the bullet at line " start " starts with \047<\047")
    }
    /^ *$/ { no("line " NR " is blank"); next }
    /^- / { close_bullet(); start = NR; text = substr($0, 3); next }
    start && /^  / { text = text $0; next }
    { no("line " NR " is not a bullet (\047- \047) or its continuation (two spaces)") }
    END { close_bullet() }
  ' "$2") || fail "$1: cannot read the text"
  [ -z "$why" ] || fail "$1: $why"
}

# --- check ---------------------------------------------------------------------

in_repo() {
  git -C "$root" "$@"
}

# Writes the file $2 of commit $1 to $3.
blob() {
  in_repo cat-file blob "$1:$2" > "$3" 2> /dev/null || fail "cannot read $2 of commit $1"
}

check() {
  base=$(in_repo rev-parse --verify --quiet "$1^{commit}") \
    || fail "$1 is not a commit here (a shallow clone needs a depth of 2)"
  head=$(in_repo rev-parse --verify --quiet 'HEAD^{commit}') || fail "HEAD is not a commit"
  old=$(in_repo merge-base "$base" "$head") || fail "no common ancestor of $1 and HEAD"

  # git quotes a path with a newline, so every line is one path; a quote is
  # no valid character of a name.
  in_repo ls-tree -r "$head" -- changelog.d > "$tmp/entries" \
    || fail "cannot list changelog.d"
  tab=$(printf '\t')
  while IFS= read -r line; do
    path=${line#*"$tab"}
    mode=${line%% *}
    [ "$path" != changelog.d ] || fail "changelog.d is not a directory"
    check_name "$path"
    [ "$mode" = 100644 ] || fail "$path: not a plain file (mode $mode)"
    blob "$head" "$path" "$tmp/text"
    check_text "$path" "$tmp/text"
  done < "$tmp/entries"

  blob "$old" Cargo.toml "$tmp/old.toml"
  blob "$head" Cargo.toml "$tmp/new.toml"
  old_version=$(workspace_version "$tmp/old.toml") \
    || fail "no readable [workspace.package] version in Cargo.toml of $old"
  version=$(workspace_version "$tmp/new.toml") \
    || fail "no readable [workspace.package] version in Cargo.toml"
  if [ "$version" = "$old_version" ]; then
    check_ordinary "${2-}"
  else
    check_release
  fi
}

# Not a release: CHANGELOG.md stays, and the change brings an entry file or
# the reason why it has none. $1: the body file, or empty.
check_ordinary() {
  # Mode and blob, so a symlink or a deletion counts as an edit.
  was=$(in_repo ls-tree "$old" -- CHANGELOG.md) || fail "cannot list CHANGELOG.md"
  is=$(in_repo ls-tree "$head" -- CHANGELOG.md) || fail "cannot list CHANGELOG.md"
  [ "$is" = "$was" ] || fail "CHANGELOG.md changes only in a release PR; write the entry to changelog.d/<number>-<slug>.<kind>.md (docs/release.md, \"Changelog entries\")"

  if [ -z "$1" ]; then
    echo "OK: changelog: CHANGELOG.md unchanged, entry files valid"
    return
  fi
  [ -r "$1" ] || fail "cannot read $1"
  written=$(in_repo diff-tree -r --diff-filter=AM --name-only "$old" "$head" -- changelog.d) \
    || fail "cannot compare changelog.d"
  if [ -n "$written" ]; then
    printf 'OK: changelog: %s\n' "$(printf '%s' "$written" | tr '\n' ' ')"
  elif grep -qE '^No-Changelog:[[:space:]]*[^[:space:]]' "$1"; then
    echo "OK: changelog: explicit No-Changelog exception"
  else
    fail "no entry file in changelog.d/ and no 'No-Changelog: <reason>' line in the PR body (docs/release.md, \"Changelog entries\")"
  fi
}

# A release: the version changed.
check_release() {
  while IFS= read -r line; do
    fail "${line#*"$tab"} is not in the release; cut it again (docs/release.md, Recipe)"
  done < "$tmp/entries"

  blob "$old" CHANGELOG.md "$tmp/old.md"
  blob "$head" CHANGELOG.md "$tmp/new.md"
  # Prints the heading after an empty [Unreleased], or `!` and what is wrong.
  heading=$(awk '
    index($0, "## [") == 1 {
      if (n++) { print; exit }
      if ($0 != "## [Unreleased]") { print "!the first section is not \047## [Unreleased]\047"; exit }
      next
    }
    n && /[^ \t]/ { print "!text is left under \047## [Unreleased]\047"; exit }
  ' "$tmp/new.md") || fail "cannot read CHANGELOG.md"
  case $heading in
    !*) fail "CHANGELOG.md: ${heading#!}" ;;
  esac
  is_date "${heading#"## [$version] - "}" \
    || fail "CHANGELOG.md: the heading after [Unreleased], '$heading', is not '## [$version] - YYYY-MM-DD'"
  ! has_section "$version" "$tmp/old.md" \
    || fail "CHANGELOG.md already had a section [$version]"
  sh "$root/tools/release-notes.sh" "$version" "$tmp/new.md" > /dev/null \
    || fail "CHANGELOG.md: the section [$version] gives no release notes (the reason is above)"
  echo "OK: changelog: release $version"
}

# --- release -------------------------------------------------------------------

release() {
  changelog="$root/CHANGELOG.md"
  dir="$root/changelog.d"
  [ -f "$changelog" ] || fail "CHANGELOG.md not found"
  at=$(workspace_version "$root/Cargo.toml") \
    || fail "no readable [workspace.package] version in Cargo.toml"
  [ "$at" = "$1" ] || fail "Cargo.toml is at version $at, not $1"
  ! has_section "$1" "$changelog" || fail "CHANGELOG.md already has a section [$1]"

  # The entries, by number and slug.
  : > "$tmp/list"
  if [ -e "$dir" ] || [ -L "$dir" ]; then
    { [ -d "$dir" ] && [ ! -L "$dir" ]; } || fail "changelog.d is not a directory"
    for file in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
      # A pattern without a match stays as it is.
      [ -e "$file" ] || [ -L "$file" ] || continue
      path="changelog.d/${file##*/}"
      check_name "$path"
      { [ -f "$file" ] && [ ! -L "$file" ]; } || fail "$path: not a plain file"
      check_text "$path" "$file"
      slug=${name#*-}
      printf '%s %s %s %s\n' "${name%%-*}" "${slug%%.*}" "$kind" "$name" >> "$tmp/list"
    done
  fi
  sort -k1,1n -k2,2 "$tmp/list" > "$tmp/sorted"

  # What stands in CHANGELOG.md: the part above [Unreleased], the text
  # below it by kind, without the blank lines around it, and the rest.
  for part in head tail; do
    : > "$tmp/$part"
  done
  for kind in $kinds; do
    : > "$tmp/text.$kind"
  done
  why=$(awk -v dir="$tmp" -v kinds="$kinds" '
    function no(what) { print what; bad = 1; exit }
    BEGIN {
      part = "head"
      n = split(kinds, k, " ")
      for (i = 1; i <= n; i++)
        heading["### " toupper(substr(k[i], 1, 1)) substr(k[i], 2)] = k[i]
    }
    index($0, "## [") == 1 {
      if (part == "head") {
        if ($0 != "## [Unreleased]") no("the first section is not \047## [Unreleased]\047")
        part = "unreleased"
        next
      }
      part = "tail"
    }
    part != "unreleased" { print > (dir "/" part); next }
    /^#/ {
      if (!($0 in heading)) no("unknown heading \047" $0 "\047 under [Unreleased]")
      kind = heading[$0]
      if (seen[kind]++) no("repeated heading \047" $0 "\047 under [Unreleased]")
      blank = ""
      started = 0
      next
    }
    /^[ \t]*$/ { if (started) blank = blank $0 "\n"; next }
    {
      if (kind == "") no("text before a heading under [Unreleased]")
      printf "%s%s\n", blank, $0 > (dir "/text." kind)
      blank = ""
      started = 1
    }
    END { if (!bad && part == "head") print "the first section is not \047## [Unreleased]\047" }
  ' "$changelog") || fail "cannot read CHANGELOG.md"
  [ -z "$why" ] || fail "CHANGELOG.md: $why"

  # `awk 1` ends a last line that has no newline.
  while read -r _ _ kind name; do
    awk 1 "$dir/$name" >> "$tmp/text.$kind" || fail "cannot read changelog.d/$name"
  done < "$tmp/sorted"

  {
    cat "$tmp/head"
    printf '## [Unreleased]\n\n## [%s] - %s\n' "$1" "$2"
    for kind in $kinds; do
      [ -s "$tmp/text.$kind" ] || continue
      rest=${kind#?}
      printf '\n### %s%s\n\n' "$(printf '%s' "${kind%"$rest"}" | tr '[:lower:]' '[:upper:]')" "$rest"
      cat "$tmp/text.$kind"
    done
    if [ -s "$tmp/tail" ]; then
      echo
      cat "$tmp/tail"
    fi
  } > "$tmp/CHANGELOG.md"
  sh "$root/tools/release-notes.sh" "$1" "$tmp/CHANGELOG.md" > /dev/null \
    || fail "no release notes for $1 (the reason is above; an empty section means no text under [Unreleased] and no entry file)"

  # Every rule passed; only now the tree changes.
  cat "$tmp/CHANGELOG.md" > "$changelog"
  while read -r _ _ _ name; do
    rm "${dir:?}/${name:?}"
  done < "$tmp/sorted"
  [ ! -d "$dir" ] || rmdir "$dir"
  echo "OK: changelog: section [$1] - $2, $(awk 'END { print NR }' "$tmp/sorted") entry files"
}

# -----------------------------------------------------------------------------

root=$(cd "$(dirname "$0")/.." && pwd)
mode=${1-}
case $mode in
  check) { [ "$#" -ge 2 ] && [ "$#" -le 3 ]; } || usage ;;
  release)
    [ "$#" -eq 3 ] || usage
    { is_version "$2" && is_date "$3"; } || usage
    ;;
  *) usage ;;
esac
shift
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM
"$mode" "$@"
