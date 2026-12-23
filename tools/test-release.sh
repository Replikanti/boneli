#!/bin/sh
# Tests of the release tooling (#22, ADR-019): tools/release-notes.sh with
# GitHub's limit on a release body (#441, ADR-123), tools/changelog.sh
# (#439, ADR-122) and how ci.yml calls it, tools/release-check.sh,
# tools/third-party-notices.sh, tools/release-package.sh and the rules of
# .github/workflows/release.yml, whose rehearsal steps run against a fake
# `gh`. Fixtures go to a temporary directory that is removed on exit. The
# real-graph cases read the cargo registry, so run this after `cargo test
# --workspace` (CI: step "Release tooling" of the `check` job). POSIX sh,
# dash-safe. Usage:
#
#   sh tools/test-release.sh
#
# Prints one line per case and ends with `OK: test-release: N cases
# passed`; exits 1 when a case fails.
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
tools="$root/tools"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM
out="$tmp/out"
err="$tmp/err"
passed=0
failed=0

# --- helpers ---------------------------------------------------------------

fail_msg() {
  printf '    %s\n' "$*" >&2
  return 1
}

# Runs a command with stdout in $out and stderr in $err; its exit status in
# $rc.
run() {
  rc=0
  "$@" > "$out" 2> "$err" || rc=$?
}

want_rc() {
  [ "$rc" = "$1" ] || fail_msg "exit $rc, want $1; stderr: $(cat "$err")"
}

has() {
  grep -qF -- "$2" "$1" || fail_msg "$(basename "$1") lacks: $2"
}

hasnt() {
  if grep -qF -- "$2" "$1"; then
    fail_msg "$(basename "$1") has: $2"
  fi
}

# A line of the file equal to the whole argument.
has_line() {
  grep -qxF -- "$2" "$1" || fail_msg "$(basename "$1") lacks the line: $2"
}

hasnt_line() {
  if grep -qxF -- "$2" "$1"; then
    fail_msg "$(basename "$1") has the line: $2"
  fi
}

check() {
  name=$1
  if ( "$name" ) > "$tmp/case.log" 2>&1; then
    passed=$((passed + 1))
    printf 'ok   %s\n' "$name"
  else
    failed=$((failed + 1))
    printf 'FAIL %s\n' "$name"
    sed 's/^/    /' "$tmp/case.log"
  fi
}

# --- release-notes.sh --------------------------------------------------------

changelog="$tmp/CHANGELOG.md"
{
  printf '# Changelog\n\n## [Unreleased]\n\n### Added\n\n- Pending.\n\n'
  printf '## [0x1x1] - 2026-03-02\n\n- Regex trap.\n\n'
  printf '## [0.1.10] - 2026-03-01\n\n- Ten.\n\n'
  printf '## [0.1.1] - 2026-02-01\n\n- One.\n\n'
  printf '## [0.1.0-rc.1] - 2026-01-15\n\n- Candidate.\n\n'
  printf '## [0.0.9] - 2026-01-10\n'
  printf '## [0.0.8] - 2026-01-05\n   \n\t\n \t \n\n'
  printf '## [0.0.1] - 2026-01-01\n\n### Added\n\n- Last section.\n\n  continued\n'
} > "$changelog"

notes() {
  run sh "$tools/release-notes.sh" "$1" "$changelog"
}

release_notes_missing_section() {
  notes 0.2.0 || true
  want_rc 1 || return 1
  test ! -s "$out" || fail_msg "printed notes for a missing section"
}

release_notes_empty_section() {
  notes 0.0.9 || true
  want_rc 1 || return 1
  test ! -s "$out" || fail_msg "printed notes for an empty section"
}

release_notes_blank_only_section() {
  notes 0.0.8 || true
  want_rc 1 || return 1
  test ! -s "$out" || fail_msg "printed notes for a blank-only section"
}

release_notes_exact_heading_match() {
  notes 0.1.1 || true
  want_rc 0 || return 1
  printf -- '- One.\n' > "$tmp/want"
  cmp -s "$out" "$tmp/want" || fail_msg "0.1.1 notes: $(cat "$out")" || return 1
  notes 0.1.10 || true
  want_rc 0 || return 1
  printf -- '- Ten.\n' > "$tmp/want"
  cmp -s "$out" "$tmp/want" || fail_msg "0.1.10 notes: $(cat "$out")"
}

release_notes_prerelease_heading() {
  notes 0.1.0-rc.1 || true
  want_rc 0 || return 1
  printf -- '- Candidate.\n' > "$tmp/want"
  cmp -s "$out" "$tmp/want" || fail_msg "rc notes: $(cat "$out")"
}

release_notes_last_section() {
  notes 0.0.1 || true
  want_rc 0 || return 1
  printf '### Added\n\n- Last section.\n\n  continued\n' > "$tmp/want"
  cmp -s "$out" "$tmp/want" || fail_msg "last section notes: $(cat "$out")"
}

check release_notes_missing_section
check release_notes_empty_section
check release_notes_blank_only_section
check release_notes_exact_heading_match
check release_notes_prerelease_heading
check release_notes_last_section

# --- release-notes.sh: GitHub's limit on a release body (ADR-123) ------------

# The limit counts characters, so the cases run with letters of one, two and
# four UTF-8 bytes (x, U+00E9, U+1F600), each in two locales.
letters="x $(printf '\303\251') $(printf '\360\237\230\200')"
long="$tmp/LONG.md"

# Prints 1,250 bullets of `- ` + 97 x the letter $1 + a line feed: 125,000
# characters. $2 is added to the last line.
bullets() {
  awk -v c="$1" -v more="${2-}" 'BEGIN {
    line = "- "
    for (i = 0; i < 97; i++) line = line c
    for (i = 1; i < 1250; i++) print line
    print line more
  }'
}

# Makes $long a changelog whose section 0.1.0 is the file $1, between two
# short ones.
long_changelog() {
  {
    printf '# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2026-03-01\n\n- After.\n\n## [0.1.0] - 2026-02-01\n\n'
    cat "$1"
    printf '\n## [0.0.1] - 2026-01-01\n\n- Before.\n'
  } > "$long"
}

# Prints the notes that stand for an overlong section of version $1 whose
# heading has the anchor $2.
link_notes() {
  printf 'The changelog of this version is longer than GitHub allows in a release body (125000 characters).\n\n'
  printf '[Read it in full in CHANGELOG.md at v%s](https://github.com/Replikanti/boneli/blob/v%s/CHANGELOG.md#%s)\n' "$1" "$1" "$2"
}

release_notes_at_the_limit_unchanged() {
  for letter in $letters; do
    bullets "$letter" > "$tmp/want"
    long_changelog "$tmp/want"
    for locale in C C.UTF-8; do
      run env LC_ALL="$locale" sh "$tools/release-notes.sh" 0.1.0 "$long"
      want_rc 0 || return 1
      cmp "$out" "$tmp/want" || fail_msg "letter $letter in $locale" || return 1
      test ! -s "$err" || fail_msg "a message: $(cat "$err")" || return 1
    done
  done
  # The fixture is what it says: 125,000 letters x are 125,000 bytes.
  bullets x > "$tmp/want"
  [ "$(wc -c < "$tmp/want")" -eq 125000 ] || fail_msg "the fixture has another length"
}

release_notes_over_the_limit_link() {
  link_notes 0.1.0 010---2026-02-01 > "$tmp/want"
  for letter in $letters; do
    bullets "$letter" "$letter" > "$tmp/section"
    long_changelog "$tmp/section"
    for locale in C C.UTF-8; do
      run env LC_ALL="$locale" sh "$tools/release-notes.sh" 0.1.0 "$long"
      want_rc 0 || return 1
      cmp "$out" "$tmp/want" || fail_msg "letter $letter in $locale" || return 1
      has "$err" 125001 || return 1
      has "$err" 125000 || return 1
    done
  done
}

release_notes_limit_ignores_outer_blank_lines() {
  bullets x > "$tmp/want"
  { printf '\n \t\n\n'; cat "$tmp/want"; printf '\n\n  \n'; } > "$tmp/section"
  long_changelog "$tmp/section"
  run sh "$tools/release-notes.sh" 0.1.0 "$long"
  want_rc 0 || return 1
  cmp "$out" "$tmp/want"
}

release_notes_limit_is_per_section() {
  bullets x x > "$tmp/section"
  long_changelog "$tmp/section"
  for case in 0.2.0:After 0.0.1:Before; do
    run sh "$tools/release-notes.sh" "${case%%:*}" "$long"
    want_rc 0 || return 1
    printf -- '- %s.\n' "${case#*:}" > "$tmp/want"
    cmp "$out" "$tmp/want" || return 1
    test ! -s "$err" || fail_msg "a message: $(cat "$err")" || return 1
  done
}

# The anchors GitHub gives these headings.
release_notes_link_anchor() {
  bullets x x > "$tmp/section"
  for case in \
    '0.1.0|[0.1.0] - 2026-12-23|010---2026-12-23' \
    '0.1.0-rc.1|[0.1.0-rc.1] - 2026-12-23|010-rc1---2026-12-23' \
    '12.0.3|[12.0.3]|1203' \
    '0.1.0|[0.1.0] - 2026-12-23 (Yanked_X)  |010---2026-12-23-yanked_x'; do
    version=${case%%|*}
    heading=${case#*|}
    { printf '# Changelog\n\n## %s\n\n' "${heading%|*}"; cat "$tmp/section"; } > "$long"
    run sh "$tools/release-notes.sh" "$version" "$long"
    want_rc 0 || return 1
    link_notes "$version" "${heading##*|}" > "$tmp/want"
    cmp "$out" "$tmp/want" || fail_msg "$(tail -n 1 "$out")" || return 1
  done
}

release_notes_link_names_this_repository() {
  url=$(sed -n 's/^repository = "\(.*\)"$/\1/p' "$root/Cargo.toml")
  test -n "$url" || fail_msg "no repository in Cargo.toml" || return 1
  bullets x x > "$tmp/section"
  long_changelog "$tmp/section"
  run sh "$tools/release-notes.sh" 0.1.0 "$long"
  want_rc 0 || return 1
  has "$out" "]($url/blob/v0.1.0/CHANGELOG.md#"
}

# Lowers the limit of the script $1 to 50, less than the link text needs.
lower_limit() {
  sed 's/^limit=.*/limit=50/' "$1" > "$tmp/lowered"
  if cmp -s "$tmp/lowered" "$1"; then
    fail_msg "no line 'limit=' in $1"
    return 1
  fi
  cp "$tmp/lowered" "$1"
}

release_notes_fail_when_nothing_fits() {
  cp "$tools/release-notes.sh" "$tmp/notes-50.sh"
  lower_limit "$tmp/notes-50.sh" || return 1
  bullets x > "$tmp/section"
  long_changelog "$tmp/section"
  run sh "$tmp/notes-50.sh" 0.1.0 "$long"
  want_rc 1 || return 1
  test ! -s "$out" || fail_msg "printed notes over the limit" || return 1
  has "$err" "limit is 50" || return 1
  # What fits is still printed.
  run sh "$tmp/notes-50.sh" 0.0.1 "$long"
  want_rc 0
}

check release_notes_at_the_limit_unchanged
check release_notes_over_the_limit_link
check release_notes_limit_ignores_outer_blank_lines
check release_notes_limit_is_per_section
check release_notes_link_anchor
check release_notes_link_names_this_repository
check release_notes_fail_when_nothing_fits

# --- release-check.sh ------------------------------------------------------

# A throwaway git repository with a cargo workspace of six members: two
# binaries, a library and the three test and tool roots by name, all at
# workspace version $1, and a release list of the remaining arguments (one
# line each). The musl list holds the lines of $musl_list (default: the
# binary `shim`). Copies of the release scripts live in its tools/, so they act
# on this workspace. Committed; origin/main points at that commit.
ws="$tmp/ws"
g() {
  git -C "$ws" -c user.name=test -c user.email=test@example.invalid \
    -c commit.gpgsign=false "$@"
}
member() {
  mkdir -p "$ws/crates/$1/src"
  printf '[package]\nname = "%s"\nversion.workspace = true\nedition.workspace = true\npublish.workspace = true\n' \
    "$1" > "$ws/crates/$1/Cargo.toml"
  if [ "$2" = bin ]; then
    printf 'fn main() {}\n' > "$ws/crates/$1/src/main.rs"
  else
    printf '//! A library.\n' > "$ws/crates/$1/src/lib.rs"
  fi
}
mkws() {
  version=$1
  shift
  rm -rf "$ws"
  mkdir -p "$ws/tools"
  printf '[workspace]\nresolver = "2"\nmembers = ["crates/*"]\n\n[workspace.package]\nversion = "%s"\nedition = "2021"\npublish = false\n' \
    "$version" > "$ws/Cargo.toml"
  member app bin
  member shim bin
  member lib-only lib
  member boneli-replay-check bin
  member boneli-arch-check bin
  member boneli-acceptance bin
  printf '# Changelog\n\n## [Unreleased]\n\n## [%s] - 2026-01-01\n\n### Added\n\n- First.\n' \
    "$version" > "$ws/CHANGELOG.md"
  printf '# Packages a release ships, one per line.\n' > "$ws/tools/release-packages"
  for p in "$@"; do
    printf '%s\n' "$p" >> "$ws/tools/release-packages"
  done
  printf '# Packages a release ships as static musl binaries.\n%s\n' "${musl_list-shim}" \
    > "$ws/tools/release-packages-musl"
  cp "$tools/release-check.sh" "$tools/release-notes.sh" "$ws/tools/"
  g init -q -b main
  g add -A
  g commit -q -m fixture
  g update-ref refs/remotes/origin/main HEAD
}

release_check() {
  run sh "$ws/tools/release-check.sh" "$@"
}

release_check_passes() {
  mkws 0.1.0 app
  release_check v0.1.0 || true
  want_rc 0 || return 1
  has "$out" "v0.1.0"
}

release_check_rejects_version_mismatch() {
  mkws 0.1.0 app
  release_check v0.1.1 || true
  want_rc 1 || return 1
  has "$err" "v0.1.1" || return 1
  has "$err" "0.1.0"
}

release_check_rejects_malformed_tag() {
  mkws 0.1.0 app
  for tag in 0.1.0 V0.1.0 v0.1 'v0.1.0 ' v0.1.0.0 ''; do
    release_check "$tag" || true
    want_rc 1 || fail_msg "tag '$tag' passed" || return 1
  done
}

release_check_accepts_prerelease() {
  mkws 0.1.0-rc.1 app
  release_check v0.1.0-rc.1 || true
  want_rc 0
}

release_check_prerelease_not_equal_to_release() {
  mkws 0.1.0-rc.1 app
  release_check v0.1.0 || true
  want_rc 1 || return 1
  mkws 0.1.0 app
  release_check v0.1.0-rc.1 || true
  want_rc 1
}

release_check_rejects_commit_off_main() {
  mkws 0.1.0 app
  g checkout -q -b side
  printf '\n' >> "$ws/CHANGELOG.md"
  g commit -q -am side
  side=$(g rev-parse HEAD)
  release_check v0.1.0 "$side" || true
  want_rc 1 || return 1
  has "$err" "$side" || return 1
  # HEAD defaults to the side commit as well.
  release_check v0.1.0 || true
  want_rc 1 || return 1
  # The commit on main passes when named explicitly.
  release_check v0.1.0 "$(g rev-parse main)" || true
  want_rc 0
}

release_check_rejects_missing_changelog_section() {
  mkws 0.1.0 app
  printf '# Changelog\n\n## [Unreleased]\n\n- Pending.\n' > "$ws/CHANGELOG.md"
  g commit -q -am "no section"
  g update-ref refs/remotes/origin/main HEAD
  release_check v0.1.0 || true
  want_rc 1
}

release_check_package_list_guard() {
  # Empty list (comments only).
  mkws 0.1.0
  release_check v0.1.0 || true
  want_rc 1 || fail_msg "empty list passed" || return 1
  release_check --packages || true
  want_rc 1 || fail_msg "empty list passed --packages" || return 1
  # A package that is not a member, a library, each test or tool root,
  # and a name that is not a crate name.
  for p in boneli-nope lib-only boneli-replay-check boneli-arch-check boneli-acceptance '-p' 'app extra'; do
    mkws 0.1.0 app "$p"
    release_check v0.1.0 || true
    want_rc 1 || fail_msg "package '$p' passed" || return 1
    release_check --packages || true
    want_rc 1 || fail_msg "package '$p' passed --packages" || return 1
  done
  # A valid list prints its packages and their binaries.
  mkws 0.1.0 app
  release_check --packages || true
  want_rc 0 || return 1
  printf 'app\n' > "$tmp/want"
  cmp -s "$out" "$tmp/want" || fail_msg "--packages printed: $(cat "$out")" || return 1
  release_check --bins || true
  want_rc 0 || return 1
  cmp -s "$out" "$tmp/want" || fail_msg "--bins printed: $(cat "$out")"
}

# The musl list takes the rules of the glibc list, and every mode checks
# both (ADR-111, D2): a bad musl entry fails --packages and a tag too.
release_check_musl_list_rules() {
  # Missing, and empty (comments and blanks only).
  mkws 0.1.0 app
  g rm -q tools/release-packages-musl
  for m in v0.1.0 --packages --bins --musl-packages --musl-bins; do
    release_check "$m" || true
    want_rc 1 || fail_msg "no musl list passed $m" || return 1
    has "$err" "release-packages-musl" || return 1
  done
  musl_list='
# nothing'
  mkws 0.1.0 app
  for m in v0.1.0 --packages --bins --musl-packages --musl-bins; do
    release_check "$m" || true
    want_rc 1 || fail_msg "empty musl list passed $m" || return 1
  done
  # Not a member, a library, each test or tool root, not a crate name.
  for p in boneli-nope lib-only boneli-replay-check boneli-arch-check boneli-acceptance '-p' 'shim extra'; do
    musl_list="shim
$p"
    mkws 0.1.0 app
    for m in v0.1.0 --packages --bins --musl-packages --musl-bins; do
      release_check "$m" || true
      want_rc 1 || fail_msg "musl entry '$p' passed $m" || return 1
      has "$err" "release-packages-musl" || return 1
    done
  done
  unset musl_list
  # A valid pair: each mode prints its own list.
  mkws 0.1.0 app
  release_check --musl-packages || true
  want_rc 0 || return 1
  printf 'shim\n' > "$tmp/want"
  cmp -s "$out" "$tmp/want" || fail_msg "--musl-packages printed: $(cat "$out")" || return 1
  release_check --musl-bins || true
  want_rc 0 || return 1
  cmp -s "$out" "$tmp/want" || fail_msg "--musl-bins printed: $(cat "$out")" || return 1
  release_check --packages || true
  want_rc 0 || return 1
  printf 'app\n' > "$tmp/want"
  cmp -s "$out" "$tmp/want" || fail_msg "--packages printed: $(cat "$out")" || return 1
  release_check v0.1.0 || true
  want_rc 0 || return 1
  has "$out" "musl: shim"
}

# Commits a changelog whose section 0.1.0 is one character over the limit.
overlong_ws() {
  mkws 0.1.0 app
  bullets x x > "$tmp/section"
  long_changelog "$tmp/section"
  cp "$long" "$ws/CHANGELOG.md"
  g commit -q -am overlong
  g update-ref refs/remotes/origin/main HEAD
}

release_check_accepts_an_overlong_section() {
  overlong_ws
  release_check v0.1.0
  want_rc 0 || return 1
  has "$err" 125001
}

# Notes that cannot fit stop the tag before anything is built, and the log
# says why.
release_check_names_the_limit() {
  overlong_ws
  lower_limit "$ws/tools/release-notes.sh" || return 1
  release_check v0.1.0
  want_rc 1 || return 1
  has "$err" "limit is 50" || return 1
  hasnt "$err" "non-empty"
}

check release_check_passes
check release_check_rejects_version_mismatch
check release_check_rejects_malformed_tag
check release_check_accepts_prerelease
check release_check_prerelease_not_equal_to_release
check release_check_rejects_commit_off_main
check release_check_rejects_missing_changelog_section
check release_check_package_list_guard
check release_check_musl_list_rules
check release_check_names_the_limit
check release_check_accepts_an_overlong_section

# --- changelog.sh --------------------------------------------------------------

# A throwaway git repository at workspace version 0.1.0 whose changelog has
# text under [Unreleased] and a released section, with one entry file of an
# earlier PR on `main`. Copies of the scripts live in its tools/, so they
# act on it. `changelog_pr` adds a branch `pr` with one valid entry file;
# the tag `good` marks the state a negative case starts from.
cl="$tmp/cl"
c() {
  git -C "$cl" -c user.name=test -c user.email=test@example.invalid \
    -c commit.gpgsign=false -c core.symlinks=true -c core.fileMode=true "$@"
}
# Commits everything in the working tree.
save() {
  c add -A && c commit -q --allow-empty -m "${1:-change}"
}
# Writes the entry file $1; $2 is a printf format.
entry() {
  mkdir -p "$cl/changelog.d"
  # shellcheck disable=SC2059 # the cases pass escapes on purpose
  printf -- "$2" > "$cl/changelog.d/$1"
}
set_version() {
  printf '[workspace]\nmembers = ["crates/*"]\n\n[workspace.package]\nversion = "%s" # the one version\nedition = "2024"\n\n[workspace.dependencies]\nversion = "9.9.9"\n' \
    "$1" > "$cl/Cargo.toml"
}
mkcl() {
  rm -rf "$cl"
  mkdir -p "$cl/tools"
  cp "$tools/changelog.sh" "$tools/release-notes.sh" "$cl/tools/"
  set_version 0.1.0
  printf '# Changelog\n\nAbout.\n\n## [Unreleased]\n\n### Added\n\n- Pending.\n\n## [0.1.0] - 2026-01-01\n\n### Added\n\n- First.\n' \
    > "$cl/CHANGELOG.md"
  c init -q -b main
  entry 3-earlier.fixed.md '- Earlier.\n'
  save base
}
changelog_pr() {
  mkcl
  c checkout -q -b pr
  entry 7-new-thing.added.md '- New thing.\n'
  save entry
  c tag -f good > /dev/null
  printf 'Text.\n\nCloses #7\n' > "$tmp/body"
}
# A release PR for 0.2.0, cut by the script.
changelog_release_pr() {
  mkcl
  c checkout -q -b pr
  set_version 0.2.0
  cut_release 0.2.0 || return 1
  save release
  c tag -f good > /dev/null
}
cut_release() {
  sh "$cl/tools/changelog.sh" release "$1" 2026-02-01 > /dev/null
}
again() {
  c reset -q --hard good && c clean -q -fdx
}
changelog_check() {
  run sh "$cl/tools/changelog.sh" check "$@"
}
passes() {
  changelog_check main "$@" || true
  want_rc 0
}
# $1: the message; the rest: arguments after the base.
fails() {
  want=$1
  shift
  changelog_check main "$@" || true
  want_rc 1 || return 1
  has "$err" "$want"
}

# Merges branch $2 onto commit $1 the way a squash merge does and prints
# the new commit; fails with the conflicting files in $err.
squash() {
  if merged=$(c merge-tree --write-tree --name-only "$1" "$2" 2> "$tmp/merge.err"); then
    c commit-tree "$merged" -p "$1" -m "squash $2"
  else
    printf '%s\n' "$merged" > "$err"
    return 1
  fi
}

changelog_two_entries_merge_cleanly() {
  mkcl
  for b in one two; do
    c checkout -q -b "$b" main
    entry "8-$b.added.md" "- Entry $b.\n"
    save "$b" || return 1
  done
  first=$(squash main one) || fail_msg "one: $(cat "$err")" || return 1
  second=$(squash "$first" two) || fail_msg "two: $(cat "$err")" || return 1
  c ls-tree -r --name-only "$second" -- changelog.d > "$out"
  has_line "$out" changelog.d/8-one.added.md || return 1
  has_line "$out" changelog.d/8-two.added.md || return 1
  # Control: the same two entries at the end of one list of CHANGELOG.md.
  for b in one two; do
    c checkout -q -b "old-$b" main
    sed "s/^- Pending\\.\$/&\\
- Entry $b./" "$cl/CHANGELOG.md" > "$tmp/edited"
    cp "$tmp/edited" "$cl/CHANGELOG.md"
    save "old-$b" || return 1
  done
  first=$(squash main old-one) || fail_msg "old-one: $(cat "$err")" || return 1
  if squash "$first" old-two > /dev/null; then
    fail_msg "two edits of CHANGELOG.md merged"
    return 1
  fi
  has_line "$err" CHANGELOG.md
}

changelog_entry_survives_a_release() {
  changelog_release_pr || return 1
  c checkout -q -b open main
  entry 9-open.added.md '- Open.\n'
  save open
  released=$(squash main pr) || fail_msg "release: $(cat "$err")" || return 1
  after=$(squash "$released" open) || fail_msg "open: $(cat "$err")" || return 1
  c ls-tree -r --name-only "$after" -- changelog.d > "$out"
  printf 'changelog.d/9-open.added.md\n' > "$tmp/want"
  cmp -s "$out" "$tmp/want" || fail_msg "entries after the release: $(cat "$out")" || return 1
  # The open PR's own check, on its merge with the released main.
  c checkout -q --detach "$after"
  printf 'Closes #9\n' > "$tmp/body"
  changelog_check "$released" "$tmp/body" || true
  want_rc 0
}

changelog_check_rejects_stale_cut() {
  changelog_release_pr || return 1
  passes || return 1
  c checkout -q main
  entry 9-late.added.md '- Late.\n'
  save late
  late=$(squash main pr) || fail_msg "$(cat "$err")" || return 1
  c checkout -q --detach "$late"
  fails "changelog.d/9-late.added.md is not in the release" || return 1
}

# The commands of docs/release.md that cut again, with main moved by $1
# (gained, changed or removed) after the cut; and the undo of an
# interrupted release.
changelog_recut_follows_main() {
  for what in gained changed removed; do
    changelog_release_pr || return 1
    c checkout -q main
    case $what in
      gained) entry 9-late.added.md '- Late.\n' ;;
      changed) entry 3-earlier.fixed.md '- Earlier, corrected.\n' ;;
      removed) c rm -q -r changelog.d ;;
    esac
    save "$what"
    c checkout -q pr
    c log --oneline HEAD..main -- changelog.d > "$out"
    has "$out" "$what" || return 1
    if c merge -q -m update main > "$tmp/merge.out" 2>&1; then conflict=no; else conflict=yes; fi
    [ "$what-$conflict" != changed-no ] || fail_msg "a changed entry merged" || return 1
    [ "$what" = changed ] || [ "$conflict" = no ] || fail_msg "$what: $(cat "$tmp/merge.out")" || return 1
    c restore --source=main --staged --worktree -- ':(top,icase)changelog*' || return 1
    cut_release 0.2.0 || return 1
    c commit -q -a -m recut || return 1
    [ -z "$(c status --porcelain)" ] || fail_msg "$what: $(c status --porcelain)" || return 1
    passes || return 1
    run sh "$cl/tools/release-notes.sh" 0.2.0
    case $what in
      gained) printf '### Added\n\n- Pending.\n- Late.\n\n### Fixed\n\n- Earlier.\n' ;;
      changed) printf '### Added\n\n- Pending.\n\n### Fixed\n\n- Earlier, corrected.\n' ;;
      removed) printf '### Added\n\n- Pending.\n' ;;
    esac > "$tmp/want"
    diff "$tmp/want" "$out" || fail_msg "$what" || return 1
  done
  # An interrupted release: the changelog written, an entry deleted.
  mkcl
  entry 4-second.fixed.md '- Second.\n'
  save second
  printf 'half\n' > "$cl/CHANGELOG.md"
  rm "$cl/changelog.d/3-earlier.fixed.md"
  c checkout -q HEAD -- ':(top,icase)changelog*' || return 1
  [ -z "$(c status --porcelain)" ] || fail_msg "the undo left: $(c status --porcelain)"
}

# Names and text of the pull request reach the log as they are, on the one
# line of the message: git quotes a newline as \n, which dash's echo would
# turn back into one (a line like `::error::` is a workflow command).
changelog_check_prints_names_as_text() {
  changelog_pr
  nl='
'
  esc=$(printf '\033')
  mkdir -p "$cl/changelog.d"
  printf -- '- X.\n' > "$cl/changelog.d/8-x${nl}::error title=t::hello${esc}[2K.added.md"
  save
  fails 'changelog.d/8-x\n::error title=t::hello\033[2K.added.md' "$tmp/body" || return 1
  one_line || return 1
  # The heading of a release section holds the two characters themselves.
  changelog_release_pr || return 1
  bad_release 's/^## \[0\.2\.0\].*/## [0.2.0] - \\n::error::hello/' '## [0.2.0] - \n::error::hello' || return 1
  one_line
}

one_line() {
  [ "$(awk 'END { print NR }' "$err")" = 1 ] || fail_msg "more than one line: $(cat "$err")"
}

changelog_check_rejects_changelog_edit() {
  changelog_pr
  passes "$tmp/body" || return 1
  want="CHANGELOG.md changes only in a release PR"
  printf -- '- More.\n' >> "$cl/CHANGELOG.md"
  save
  fails "$want" "$tmp/body" || return 1
  has "$err" "changelog.d/<number>-<slug>.<kind>.md" || return 1
  # Without a body as well (the push to main).
  fails "$want" || return 1
  again
  rm "$cl/CHANGELOG.md"
  save
  fails "$want" "$tmp/body" || return 1
  again
  mv "$cl/CHANGELOG.md" "$cl/elsewhere.md"
  ln -s elsewhere.md "$cl/CHANGELOG.md"
  save
  fails "$want" "$tmp/body" || return 1
  again
  chmod +x "$cl/CHANGELOG.md"
  save
  fails "$want" "$tmp/body" || return 1
  # An edit that is not committed is not part of the pull request.
  again
  printf -- '- More.\n' >> "$cl/CHANGELOG.md"
  passes "$tmp/body"
}

changelog_check_rejects_bad_name() {
  changelog_pr
  nl='
'
  for name in 7-New.added.md 07-new.added.md 0-new.added.md new.added.md \
    7.added.md 7-.added.md 7-a--b.added.md 7-a_b.added.md 7-a.b.added.md \
    7-new.md 7-new.added 7-new.added.txt 7-new.Added.md 7-new..md \
    .gitkeep README.md sub/8-new.added.md "8-a.added.md${nl}x" \
    "x${nl}8-a.added.md" '8-é.added.md' '8-a b.added.md'; do
    again
    mkdir -p "$cl/changelog.d/sub"
    printf -- '- Text.\n' > "$cl/changelog.d/$name"
    save
    fails "the name must be <number>-<slug>.<kind>.md" "$tmp/body" ||
      fail_msg "name '$name'" || return 1
  done
}

changelog_check_rejects_unknown_kind() {
  changelog_pr
  for kind in security add deprecated; do
    again
    entry "8-new.$kind.md" '- Text.\n'
    save
    fails "8-new.$kind.md: unknown kind '$kind'" "$tmp/body" || return 1
  done
}

# Writes the text $1 (a printf format) as an entry; the check must fail
# with $2.
bad_text() {
  again
  entry 8-new.added.md "$1"
  save
  fails "changelog.d/8-new.added.md: $2" "$tmp/body" || fail_msg "text '$1'"
}

changelog_check_rejects_bad_text() {
  changelog_pr
  control="a tab, CR or other control character"
  form="is not a bullet"
  bad_text '' "the file is empty" || return 1
  bad_text '\n' "line 1 is blank" || return 1
  bad_text '- One.\n\n- Two.\n' "line 2 is blank" || return 1
  bad_text '- One.\n   \n  more\n' "line 2 is blank" || return 1
  bad_text '- One.\n\n' "line 2 is blank" || return 1
  bad_text '- One.\n## [0.1.0]\n' "line 2 $form" || return 1
  bad_text '### Added\n- One.\n' "line 1 $form" || return 1
  bad_text '  One.\n' "line 1 $form" || return 1
  bad_text '- One\n more.\n' "line 2 $form" || return 1
  bad_text '- One\nmore.\n' "line 2 $form" || return 1
  bad_text '* One.\n' "line 1 $form" || return 1
  bad_text '-One.\n' "line 1 $form" || return 1
  bad_text '\357\273\277- One.\n' "line 1 $form" || return 1
  bad_text '- One.\n  \tmore\n' "$control" || return 1
  bad_text '- One.\r\n' "$control" || return 1
  bad_text '- One.\000\n' "$control" || return 1
  bad_text '- One.\033[2K\n' "$control" || return 1
  # Zero-width spaces only, alone and before a good bullet.
  bad_text '- \342\200\213\342\200\213\n' "no letter or digit in the bullet at line 1" || return 1
  bad_text '- \342\200\213\n- Two.\n' "no letter or digit in the bullet at line 1" || return 1
  bad_text '- One.\n- ...\n' "no letter or digit in the bullet at line 2" || return 1
  bad_text '- <!-- hidden -->\n' "the bullet at line 1 starts with '<'" || return 1
  bad_text '-  <!-- hidden -->\n- Two.\n' "the bullet at line 1 starts with '<'" || return 1
  bad_text '- One.\n- \n  <!-- hidden -->\n' "the bullet at line 2 starts with '<'"
}

changelog_check_rejects_special_files() {
  changelog_pr
  ln -s 7-new-thing.added.md "$cl/changelog.d/8-new.added.md"
  save
  fails "changelog.d/8-new.added.md: not a plain file (mode 120000)" "$tmp/body" || return 1
  again
  entry 8-new.added.md '- Text.\n'
  chmod +x "$cl/changelog.d/8-new.added.md"
  save
  fails "changelog.d/8-new.added.md: not a plain file (mode 100755)" "$tmp/body" || return 1
  again
  rm -r "$cl/changelog.d"
  printf -- '- Text.\n' > "$cl/changelog.d"
  save
  fails "changelog.d is not a directory" "$tmp/body" || return 1
  again
  mv "$cl/changelog.d" "$cl/elsewhere.d"
  ln -s elsewhere.d "$cl/changelog.d"
  save
  fails "changelog.d is not a directory" "$tmp/body"
}

changelog_check_accepts_valid_entries() {
  changelog_pr
  # Every kind, one character, several bullets with continuation and
  # nested lines, other alphabets next to ASCII, no final newline, and the
  # same number and slug under two kinds.
  entry 8-a.added.md '- x'
  entry 8-a.changed.md '- **Breaking:** one\n  two.\n- Three.\n  - Nested.\n    ~~~\n    ## [0.1.0]\n    ~~~\n'
  entry 10-two-words-3.fixed.md '- P\305\231\303\255li\305\241 \342\200\223 ok <b>.\n'
  entry 123456789012345678901234567890-b.removed.md '- Gone.\n'
  save
  passes "$tmp/body" || return 1
  passes || return 1
  # A later PR may correct an entry that is not released; that counts.
  again
  c reset -q --hard main
  entry 3-earlier.fixed.md '- Earlier, corrected.\n'
  save
  passes "$tmp/body"
}

changelog_check_requires_entry_or_reason() {
  want="no entry file in changelog.d/ and no 'No-Changelog: <reason>' line"
  changelog_pr
  c reset -q --hard main
  save empty
  c tag -f good > /dev/null
  fails "$want" "$tmp/body" || return 1
  # Removing an entry is not writing one.
  c rm -q changelog.d/3-earlier.fixed.md
  save
  fails "$want" "$tmp/body" || return 1
  # The directory is gone now, which is no error of its own.
  printf 'Closes #7\r\nNo-Changelog: tests only\r\n' > "$tmp/body"
  passes "$tmp/body" || return 1
  again
  passes "$tmp/body" || return 1
  printf 'No-Changelog:x' > "$tmp/body"
  passes "$tmp/body" || return 1
  # shellcheck disable=SC2059 # the formats are the cases
  for body in '' 'No-Changelog:\n' 'No-Changelog:  \r\n' 'No-Changelog:\nreason\n' \
    'no-changelog: x\n' 'See No-Changelog: x\n'; do
    printf "$body" > "$tmp/body"
    fails "$want" "$tmp/body" || fail_msg "body '$body'" || return 1
  done
  # A body file that is not there is not an empty one.
  fails "cannot read $tmp/no-body" "$tmp/no-body" || return 1
  # Without a body file (the push to main) the rule does not apply.
  passes
}

changelog_check_needs_the_base_commit() {
  changelog_pr
  # What the runner checks out: the merge commit of the PR with main.
  c checkout -q main
  printf 'x\n' > "$cl/other"
  save other
  c merge -q --no-ff -m merge pr
  for depth in 1 2; do
    rm -rf "$tmp/shallow"
    git clone -q --depth "$depth" -b main "file://$cl" "$tmp/shallow"
    run sh "$tmp/shallow/tools/changelog.sh" check HEAD^1 "$tmp/body"
    if [ "$depth" = 1 ]; then
      want_rc 1 || return 1
      has "$err" "HEAD^1 is not a commit here" || return 1
    else
      want_rc 0 || return 1
    fi
  done
  # A base without a common ancestor.
  c checkout -q --orphan alone
  save alone
  changelog_check pr || true
  want_rc 1 || return 1
  has "$err" "no common ancestor" || return 1
  # Usage errors are exit 2.
  changelog_check || true
  want_rc 2 || return 1
  changelog_check main "$tmp/body" more || true
  want_rc 2 || return 1
  run sh "$cl/tools/changelog.sh"
  want_rc 2 || return 1
  run sh "$cl/tools/changelog.sh" list
  want_rc 2
}

changelog_check_needs_a_version() {
  changelog_pr
  want="no readable [workspace.package] version"
  for line in '' 'version = 0.1.0' "version = '0.1.0'" 'version = "0.1"' \
    'version = "0.1.0+x"' 'version = ""'; do
    again
    printf '[workspace.package]\n%s\n\n[other]\nversion = "0.1.0"\n' "$line" > "$cl/Cargo.toml"
    save
    fails "$want" "$tmp/body" || fail_msg "line '$line'" || return 1
  done
  again
  printf '[workspace.package]\nversion = "0.1.0"\nversion = "0.1.0"\n' > "$cl/Cargo.toml"
  save
  fails "$want" "$tmp/body" || return 1
  again
  c rm -q Cargo.toml
  save
  fails "cannot read Cargo.toml" "$tmp/body" || return 1
  # The base's version, which this pull request repairs.
  mkcl
  printf '[workspace.package]\n' > "$cl/Cargo.toml"
  save broken
  c checkout -q -b pr
  set_version 0.1.0
  entry 7-new-thing.added.md '- New thing.\n'
  save repair
  fails "version in Cargo.toml of $(c rev-parse main)" "$tmp/body"
}

changelog_check_accepts_a_release() {
  changelog_release_pr || return 1
  passes || return 1
  has "$out" "release 0.2.0" || return 1
  # A release PR needs no entry line in its body.
  printf 'No-Issue: release\n' > "$tmp/body"
  passes "$tmp/body" || return 1
  # Its wording may be edited after the cut.
  sed 's/^- Earlier\.$/- Earlier, reworded./' "$cl/CHANGELOG.md" > "$tmp/edited"
  cp "$tmp/edited" "$cl/CHANGELOG.md"
  save reword
  passes || return 1
  # A prerelease version.
  changelog_pr
  c reset -q --hard main
  set_version 0.2.0-rc.1
  cut_release 0.2.0-rc.1 || return 1
  save rc
  passes
}

# Applies the sed script $1 to the changelog of a correct release PR; the
# check must fail with $2.
bad_release() {
  again
  sed "$1" "$cl/CHANGELOG.md" > "$tmp/edited"
  if cmp -s "$tmp/edited" "$cl/CHANGELOG.md"; then
    fail_msg "the edit '$1' changes nothing"
    return 1
  fi
  cp "$tmp/edited" "$cl/CHANGELOG.md"
  save
  fails "$2" || fail_msg "edit '$1'"
}

changelog_check_rejects_incomplete_release() {
  changelog_release_pr || return 1
  passes || return 1
  want="is not '## [0.2.0] - YYYY-MM-DD'"
  # No section, another version, a longer version, a bad date.
  bad_release '/^## \[0\.2\.0\]/,/^- Earlier/d' "$want" || return 1
  bad_release 's/^## \[0\.2\.0\]/## [0.3.0]/' "$want" || return 1
  bad_release 's/^## \[0\.2\.0\]/## [0.2.0-rc.1]/' "$want" || return 1
  bad_release 's/^\(## \[0\.2\.0\]\).*/\1/' "$want" || return 1
  bad_release 's/^\(## \[0\.2\.0\] - 2026-\)02/\113/' "$want" || return 1
  bad_release 's/^\(## \[0\.2\.0\] - 2026-02-\)01/\132/' "$want" || return 1
  bad_release 's/^\(## \[0\.2\.0\] - 2026-02-01\)/\1 (yanked)/' "$want" || return 1
  # Text left under [Unreleased], and no [Unreleased] at all.
  bad_release 's/^## \[Unreleased\]$/&\
\
- Left./' "text is left under '## [Unreleased]'" || return 1
  bad_release '/^## \[Unreleased\]$/d' "the first section is not '## [Unreleased]'" || return 1
  # A section with nothing in it.
  bad_release '/^## \[0\.2\.0\]/,/^## \[0\.1\.0\]/{
/^## /!d
}' "the section [0.2.0] gives no release notes" || return 1
  has "$err" "no non-empty '## [0.2.0]' section" || return 1
  # An entry file left over.
  again
  entry 9-left.added.md '- Left.\n'
  save
  fails "changelog.d/9-left.added.md is not in the release" || return 1
  # The section was there before this PR, which only bumps the version.
  mkcl
  rm -r "$cl/changelog.d"
  printf '# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2026-02-01\n\n- Old.\n' > "$cl/CHANGELOG.md"
  save old
  c checkout -q -b pr
  set_version 0.2.0
  save bump
  fails "CHANGELOG.md already had a section [0.2.0]" || return 1
  # The bump alone.
  mkcl
  c checkout -q -b pr
  c rm -q -r changelog.d
  set_version 0.2.0
  save bump
  fails "text is left under '## [Unreleased]'"
}

changelog_release() {
  run sh "$cl/tools/changelog.sh" release "$@"
}

changelog_release_assembles_in_order() {
  mkcl
  printf '# Changelog\n\nAbout.\n\n## [Unreleased]\n\n## [0.1.0] - 2026-01-01\n\n### Added\n\n- First.\n' \
    > "$cl/CHANGELOG.md"
  rm "$cl/changelog.d/3-earlier.fixed.md"
  entry 10-a.added.md '- Ten.\n'
  entry 9-b.added.md '- Nine b.\n  More.\n'
  entry 9-a.added.md '- Nine a.\n- Nine a, second.\n'
  entry 9-a-c.added.md '- Nine a-c.\n'
  entry 7-z.removed.md '- Seven, removed.\n'
  entry 7-z.fixed.md '- Seven, fixed.\n'
  entry 7-z.changed.md '- Seven, changed.\n'
  set_version 0.2.0
  changelog_release 0.2.0 2026-02-01
  want_rc 0 || return 1
  {
    printf '### Added\n\n- Nine a.\n- Nine a, second.\n- Nine a-c.\n- Nine b.\n  More.\n- Ten.\n\n'
    printf '### Changed\n\n- Seven, changed.\n\n'
    printf '### Fixed\n\n- Seven, fixed.\n\n'
    printf '### Removed\n\n- Seven, removed.\n'
  } > "$tmp/section"
  {
    printf '# Changelog\n\nAbout.\n\n## [Unreleased]\n\n## [0.2.0] - 2026-02-01\n\n'
    cat "$tmp/section"
    printf '\n## [0.1.0] - 2026-01-01\n\n### Added\n\n- First.\n'
  } > "$tmp/want"
  diff "$tmp/want" "$cl/CHANGELOG.md" || return 1
  test ! -e "$cl/changelog.d" || fail_msg "changelog.d is still there" || return 1
  run sh "$cl/tools/release-notes.sh" 0.2.0
  want_rc 0 || return 1
  diff "$tmp/section" "$out"
}

changelog_release_keeps_unreleased_text() {
  mkcl
  # Headings out of order, a blank line inside a list, an empty heading,
  # and no released section after it.
  printf '# Changelog\n\n## [Unreleased]\n\n### Fixed\n\n- F1.\n\n- F2.\n  ## [x]\n\n\n### Removed\n\n### Added\n- A1.\n' \
    > "$cl/CHANGELOG.md"
  entry 1-first.added.md '- A2.\n'
  set_version 0.2.0
  changelog_release 0.2.0 2026-02-01
  want_rc 0 || return 1
  printf '# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2026-02-01\n\n### Added\n\n- A1.\n- A2.\n\n### Fixed\n\n- F1.\n\n- F2.\n  ## [x]\n- Earlier.\n' \
    > "$tmp/want"
  diff "$tmp/want" "$cl/CHANGELOG.md" || return 1
  # The changelog of this repository: a cut only adds lines.
  cp "$root/CHANGELOG.md" "$cl/CHANGELOG.md"
  entry 5-n.added.md '- N.\n'
  set_version 99.0.0
  changelog_release 99.0.0 2026-02-01
  want_rc 0 || return 1
  diff "$root/CHANGELOG.md" "$cl/CHANGELOG.md" > "$tmp/diff" || true
  has_line "$tmp/diff" "> - N." || return 1
  if grep '^<' "$tmp/diff"; then
    fail_msg "the cut removed lines"
    return 1
  fi
}

changelog_release_ends_each_entry() {
  mkcl
  entry 4-a.fixed.md '- No newline.'
  entry 5-b.fixed.md '- Next.'
  set_version 0.2.0
  changelog_release 0.2.0 2026-02-01
  want_rc 0 || return 1
  run sh "$cl/tools/release-notes.sh" 0.2.0
  printf '### Added\n\n- Pending.\n\n### Fixed\n\n- Earlier.\n- No newline.\n- Next.\n' > "$tmp/want"
  diff "$tmp/want" "$out"
}

changelog_release_without_entries() {
  mkcl
  rm -r "$cl/changelog.d"
  set_version 0.2.0
  changelog_release 0.2.0 2026-02-01
  want_rc 0 || return 1
  run sh "$cl/tools/release-notes.sh" 0.2.0
  printf '### Added\n\n- Pending.\n' > "$tmp/want"
  diff "$tmp/want" "$out" || return 1
  # Nothing under [Unreleased] either, now that it was cut.
  set_version 0.3.0
  refuses "no release notes for 0.3.0" 0.3.0 2026-02-02 || return 1
  has "$err" "no non-empty '## [0.3.0]' section"
}

# The release must refuse with $1 and leave the tree as it is.
refuses() {
  want=$1
  shift
  rm -rf "$tmp/before"
  cp -R "$cl" "$tmp/before"
  changelog_release "$@"
  want_rc "${want_refusal:-1}" || return 1
  has "$err" "$want" || return 1
  diff -r "$tmp/before" "$cl" || fail_msg "the refusal changed the tree"
}

changelog_release_refuses_and_changes_nothing() {
  nl='
'
  mkcl
  set_version 0.2.0
  save bump
  c tag -f good > /dev/null
  refuses "Cargo.toml is at version 0.2.0, not 0.3.0" 0.3.0 2026-02-01 || return 1
  set_version 0.1.0
  refuses "CHANGELOG.md already has a section [0.1.0]" 0.1.0 2026-02-01 || return 1
  again
  entry 4-bad.added.md 'No bullet.\n'
  refuses "changelog.d/4-bad.added.md: line 1 is not a bullet" 0.2.0 2026-02-01 || return 1
  for stray in notes.txt .hidden ..hidden; do
    again
    entry "$stray" 'x\n'
    refuses "changelog.d/$stray: the name must be" 0.2.0 2026-02-01 || return 1
  done
  # grep alone would find a valid second line.
  again
  entry "x${nl}4-a.added.md" '- X.\n'
  refuses "the name must be <number>" 0.2.0 2026-02-01 || return 1
  again
  entry 4-bad.security.md '- X.\n'
  refuses "unknown kind 'security'" 0.2.0 2026-02-01 || return 1
  again
  ln -s 3-earlier.fixed.md "$cl/changelog.d/4-link.added.md"
  refuses "changelog.d/4-link.added.md: not a plain file" 0.2.0 2026-02-01 || return 1
  again
  mkdir "$cl/changelog.d/4-dir.added.md"
  refuses "changelog.d/4-dir.added.md: not a plain file" 0.2.0 2026-02-01 || return 1
  again
  rm -r "$cl/changelog.d"
  printf 'x\n' > "$cl/changelog.d"
  refuses "changelog.d is not a directory" 0.2.0 2026-02-01 || return 1
  # What stands under [Unreleased] and cannot be placed.
  for case in \
    "text before a heading|Loose.\\n\\n### Added\\n\\n- A.\\n" \
    "unknown heading '### Security'|### Security\\n\\n- A.\\n" \
    "unknown heading '#### Added'|#### Added\\n\\n- A.\\n" \
    "repeated heading '### Added'|### Added\\n\\n- A.\\n\\n### Added\\n\\n- B.\\n"; do
    again
    # shellcheck disable=SC2059 # the formats are the cases
    printf "# Changelog\\n\\n## [Unreleased]\\n\\n${case#*|}" > "$cl/CHANGELOG.md"
    refuses "${case%%|*}" 0.2.0 2026-02-01 || return 1
  done
  again
  printf '# Changelog\n\n## [0.1.0] - 2026-01-01\n\n- A.\n' > "$cl/CHANGELOG.md"
  refuses "the first section is not '## [Unreleased]'" 0.2.0 2026-02-01 || return 1
  again
  printf '# Changelog\n' > "$cl/CHANGELOG.md"
  refuses "the first section is not '## [Unreleased]'" 0.2.0 2026-02-01 || return 1
  # Arguments that are no version and date are usage errors.
  again
  want_refusal=2
  refuses "usage:" 0.2.0 || return 1
  refuses "usage:" v0.2.0 2026-02-01 || return 1
  refuses "usage:" 0.2.0 2026-2-1 || return 1
  refuses "usage:" 0.2.0 2026-13-01 || return 1
  refuses "usage:" 0.2.0 01.02.2026
}

release_check_rejects_leftover_entries() {
  mkws 0.1.0 app
  release_check v0.1.0
  want_rc 0 || return 1
  mkdir "$ws/changelog.d"
  printf -- '- Left.\n' > "$ws/changelog.d/9-left.added.md"
  g add -A
  g commit -q -m left
  g update-ref refs/remotes/origin/main HEAD
  release_check v0.1.0
  want_rc 1 || return 1
  has "$err" "changelog.d/9-left.added.md"
}

# The link is for the release body only: CHANGELOG.md gets the whole text.
changelog_release_keeps_an_overlong_section() {
  mkcl
  bullets x x > "$tmp/section"
  { printf '# Changelog\n\n## [Unreleased]\n\n### Added\n\n'; cat "$tmp/section"; } > "$cl/CHANGELOG.md"
  save overlong
  c checkout -q -b pr
  set_version 0.2.0
  cut_release 0.2.0 || return 1
  {
    printf '# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2026-02-01\n\n### Added\n\n'
    cat "$tmp/section"
    printf '\n### Fixed\n\n- Earlier.\n'
  } > "$tmp/want"
  cmp "$tmp/want" "$cl/CHANGELOG.md" || return 1
  save release
  passes || return 1
  run sh "$cl/tools/release-notes.sh" 0.2.0
  link_notes 0.2.0 020---2026-02-01 > "$tmp/want"
  cmp "$tmp/want" "$out"
}

# When not even the link text fits, the cut and the check of the release PR
# name the limit; neither calls the section empty.
changelog_names_the_limit() {
  long_entry="- $(printf '%0200d' 0)\n"
  mkcl
  c checkout -q -b pr
  entry 5-long.added.md "$long_entry"
  set_version 0.2.0
  cut_release 0.2.0 || return 1
  lower_limit "$cl/tools/release-notes.sh" || return 1
  save lowered
  fails "the section [0.2.0] gives no release notes" || return 1
  has "$err" "limit is 50" || return 1
  hasnt "$err" "non-empty" || return 1
  mkcl
  entry 5-long.added.md "$long_entry"
  lower_limit "$cl/tools/release-notes.sh" || return 1
  set_version 0.2.0
  refuses "no release notes for 0.2.0" 0.2.0 2026-02-01 || return 1
  has "$err" "limit is 50" || return 1
  hasnt "$err" "non-empty"
}

# Checks how the `check` job of workflow $1 runs the changelog check: two
# commits of history, the step with exactly this text directly below the
# architecture gate, no call of the script above the gate (ADR-015, D2), and
# nothing that lets the job or the step be skipped or fail without a red
# check. Prints what is wrong; exits 1 then.
changelog_wiring() {
  awk '/^  check:$/ { on = 1; next } on && /^  [^ ]/ { exit } on' "$1" > "$tmp/check-job"
  cat > "$tmp/want-step" <<'YAML'
      - name: Changelog entries
        env:
          EVENT: ${{ github.event_name }}
          PR_BODY: ${{ github.event.pull_request.body }}
        run: |
          if [ "$EVENT" = pull_request ]; then
            printf '%s\n' "$PR_BODY" > "$RUNNER_TEMP/pr-body.md"
            tools/changelog.sh check HEAD^1 "$RUNNER_TEMP/pr-body.md"
          else
            tools/changelog.sh check HEAD^1
          fi
YAML
  printf '      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 2\n' > "$tmp/want-checkout"
  # The steps of the job without comments: the first, those above the gate
  # and the one after it.
  : > "$tmp/got-step"
  grep -v '^ *#' "$tmp/check-job" | awk -v dir="$tmp" '
    /^    steps:$/ { steps = 1; next }
    !steps { print > (dir "/job-head"); next }
    /^      - / { n++ }
    n == 1 { print > (dir "/got-checkout") }
    /^      - name: Architecture rules$/ { gate = n }
    !gate { print > (dir "/above-gate") }
    gate && n == gate + 1 { print > (dir "/got-step") }
  '
  diff "$tmp/want-checkout" "$tmp/got-checkout" || return 1
  if grep -F 'tools/changelog.sh' "$tmp/above-gate"; then
    return 1
  fi
  diff "$tmp/want-step" "$tmp/got-step" || return 1
  if grep -E '^    (if|continue-on-error):' "$tmp/job-head"; then
    return 1
  fi
}

changelog_check_is_wired() {
  wf="$root/.github/workflows/ci.yml"
  changelog_wiring "$wf" || fail_msg "ci.yml" || return 1
  step='      - name: Changelog entries'
  sed 's/^          fetch-depth: 2$/          fetch-depth: 1/' "$wf" > "$tmp/ci-1.yml"
  sed "s/^$step\$/&\\
        if: github.event_name == 'push'/" "$wf" > "$tmp/ci-2.yml"
  sed "s/^$step\$/&\\
        continue-on-error: true/" "$wf" > "$tmp/ci-3.yml"
  sed 's/^            tools\/changelog\.sh check HEAD^1 .*/& || true/' "$wf" > "$tmp/ci-4.yml"
  sed 's/^  check:$/&\
    continue-on-error: true/' "$wf" > "$tmp/ci-5.yml"
  sed "s/^  check:\$/&\\
    if: github.event_name == 'push'/" "$wf" > "$tmp/ci-6.yml"
  sed "s/^$step\$/      - name: Something else/" "$wf" > "$tmp/ci-7.yml"
  # The step above the gate, alone and besides the one below it.
  grep -v '^ *#' "$wf" > "$tmp/ci-plain.yml"
  awk -v step="$tmp/want-step" '
    /^      - name: Architecture rules$/ { while ((getline line < step) > 0) print line }
    { print }
  ' "$tmp/ci-plain.yml" > "$tmp/ci-8.yml"
  awk '
    /^      - / { skip = 0 }
    /^      - name: Architecture rules$/ { below = 1 }
    /^      - name: Changelog entries$/ && below { skip = 1 }
    !skip
  ' "$tmp/ci-8.yml" > "$tmp/ci-9.yml"
  for i in 1 2 3 4 5 6 7 8 9; do
    if cmp -s "$wf" "$tmp/ci-$i.yml"; then
      fail_msg "ci-$i.yml is ci.yml unchanged"
      return 1
    fi
    if changelog_wiring "$tmp/ci-$i.yml" > /dev/null; then
      fail_msg "the detector passed ci-$i.yml"
      return 1
    fi
  done
}

check changelog_two_entries_merge_cleanly
check changelog_entry_survives_a_release
check changelog_check_rejects_stale_cut
check changelog_recut_follows_main
check changelog_check_prints_names_as_text
check changelog_check_rejects_changelog_edit
check changelog_check_rejects_bad_name
check changelog_check_rejects_unknown_kind
check changelog_check_rejects_bad_text
check changelog_check_rejects_special_files
check changelog_check_accepts_valid_entries
check changelog_check_requires_entry_or_reason
check changelog_check_needs_the_base_commit
check changelog_check_needs_a_version
check changelog_check_accepts_a_release
check changelog_check_rejects_incomplete_release
check changelog_release_assembles_in_order
check changelog_release_keeps_unreleased_text
check changelog_release_ends_each_entry
check changelog_release_without_entries
check changelog_release_refuses_and_changes_nothing
check release_check_rejects_leftover_entries
check changelog_release_keeps_an_overlong_section
check changelog_names_the_limit
check changelog_check_is_wired

# --- third-party-notices.sh --------------------------------------------------

# A fake registry: one directory per crate, a `cargo metadata` document
# for them, and `cargo tree` output that names them.
reg="$tmp/registry"
meta="$tmp/metadata.json"
# crate <name> <version> <license-expression>; then files go to $reg/<name>-<version>.
crate() {
  dir="$reg/$1-$2"
  mkdir -p "$dir"
  printf 'x\n' > "$dir/Cargo.toml"
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$dir/Cargo.toml" >> "$tmp/crates.tsv"
}
# Writes the metadata document from crates.tsv, plus one workspace member.
write_meta() {
  {
    printf '{"packages":['
    printf '{"name":"boneli-egress","version":"0.0.0","license":"Apache-2.0","repository":null,"source":null,"manifest_path":"%s"},' \
      "$tmp/ws-member/Cargo.toml"
    awk -F '\t' '{
      if (NR > 1) printf ","
      printf "{\"name\":\"%s\",\"version\":\"%s\",\"license\":\"%s\",\"repository\":\"https://example.invalid/%s\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"manifest_path\":\"%s\"}", $1, $2, $3, $1, $4
    }' "$tmp/crates.tsv"
    printf '],"workspace_members":[]}\n'
  } > "$meta"
}
notices() {
  # $1: file with `cargo tree` output.
  run env NOTICES_CRATES="$1" NOTICES_METADATA="$meta" NOTICES_SYSROOT="$sysroot" \
    sh "$tools/third-party-notices.sh" x86_64-unknown-linux-gnu boneli-egress
}
# Prints the copy of file $3 in the section of crate "$1 $2" of notices $4.
copy_of() {
  awk -v hdr="$1 $2" -v mark="==> $3 <==" '
    function flush() {
      if (n > 0 && lines[n] == "") n--
      for (i = 1; i <= n; i++) print lines[i]
      found = 1
    }
    BEGIN { for (i = 0; i < 80; i++) sep = sep "=" }
    # Separators come in pairs around a crate header.
    $0 == sep {
      if (on) { flush(); on = 0 }
      inhead = !inhead
      if (inhead) { getline; crate = $0 }
      next
    }
    /^==> .* <==$/ {
      if (on) { flush(); on = 0 }
      if (crate == hdr && $0 == mark) { on = 1; n = 0 }
      next
    }
    on { lines[++n] = $0 }
    END { if (on) flush(); if (!found) exit 1 }
  ' "$4"
}

rm -f "$tmp/crates.tsv"
crate alpha 1.0.0 "MIT OR Apache-2.0"
printf 'Apache text\n\n  indented line, trailing blanks follow\n\n\n' > "$reg/alpha-1.0.0/LICENSE-APACHE"
printf 'MIT text without a final newline' > "$reg/alpha-1.0.0/LICENSE-MIT"
printf 'NOTICE text\n' > "$reg/alpha-1.0.0/NOTICE"
printf 'not a license\n' > "$reg/alpha-1.0.0/README.md"
# Nested license files (vendored code), a COPYRIGHT file, and what is
# never read: build output, git data, a symlink.
mkdir -p "$reg/alpha-1.0.0/src/vendored/once" "$reg/alpha-1.0.0/third_party/x" \
  "$reg/alpha-1.0.0/target" "$reg/alpha-1.0.0/.git" "$reg/alpha-1.0.0/sub"
printf 'vendored MIT\n\n  kept verbatim\n' > "$reg/alpha-1.0.0/src/vendored/once/LICENSE-MIT"
printf 'third party notice\n' > "$reg/alpha-1.0.0/third_party/x/NOTICE"
printf 'alpha copyright\n' > "$reg/alpha-1.0.0/COPYRIGHT"
printf 'build output\n' > "$reg/alpha-1.0.0/target/LICENSE"
printf 'git data\n' > "$reg/alpha-1.0.0/.git/LICENSE"
printf 'a source file\n' > "$reg/alpha-1.0.0/src/vendored/once/lib.rs"
crate alpha 2.0.0 "MIT"
printf 'alpha two MIT\n' > "$reg/alpha-2.0.0/LICENSE"
crate a_b 0.1.0 "MIT"
printf 'a_b MIT\n' > "$reg/a_b-0.1.0/LICENSE"
crate a-b 0.1.0 "MIT"
printf 'a-b MIT\n' > "$reg/a-b-0.1.0/LICENSE"
crate Zeta 1.0.0 "MIT"
printf 'Zeta MIT\n' > "$reg/Zeta-1.0.0/LICENSE"
crate gamma 0.3.0 "MIT"
printf 'gamma MIT\n' > "$reg/gamma-0.3.0/License.md"
printf 'gamma copying\n' > "$reg/gamma-0.3.0/copying"
crate delta 0.4.0 "ISC"
printf 'delta ISC\n' > "$reg/delta-0.4.0/licence"
printf 'delta unlicense\n' > "$reg/delta-0.4.0/UNLICENSE"
mkdir -p "$reg/delta-0.4.0/LICENSES"
printf 'in a directory\n' > "$reg/delta-0.4.0/LICENSES/MIT.txt"
crate nolicense 1.0.0 "MIT"
printf 'readme only\n' > "$reg/nolicense-1.0.0/README.md"
crate nestedonly 1.0.0 "MIT"
mkdir -p "$reg/nestedonly-1.0.0/vendor"
printf 'a vendored license only\n' > "$reg/nestedonly-1.0.0/vendor/LICENSE"
crate emptylicense 1.0.0 "MIT"
: > "$reg/emptylicense-1.0.0/LICENSE"
printf ' \n\t\n' > "$reg/emptylicense-1.0.0/LICENSE-MIT"
crate linked 1.0.0 "MIT"
printf 'secret\n' > "$tmp/outside-file"
ln -s "$tmp/outside-file" "$reg/linked-1.0.0/LICENSE"
mkdir -p "$tmp/ws-member"
write_meta
ln -s "$tmp/outside-file" "$reg/alpha-1.0.0/sub/LICENSE"

# A fake toolchain: the standard library's notices name Apache-2.0 and
# MIT, not GPL-2.0-only.
sysroot="$tmp/sysroot"
rustdoc="$sysroot/share/doc/rust"
mkdir -p "$rustdoc/licenses"
printf '<html>\n<p>License: Apache-2.0 OR MIT</p>\n<p>gimli: notices</p>\n</html>\n' > "$rustdoc/COPYRIGHT-library.html"
printf 'Apache text of the toolchain\n' > "$rustdoc/licenses/Apache-2.0.txt"
printf 'MIT text of the toolchain\n' > "$rustdoc/licenses/MIT.txt"
printf 'GPL text\n' > "$rustdoc/licenses/GPL-2.0-only.txt"
rust_version=$(cd "$root" && rustc -V | cut -d' ' -f2)

# The toolchain's self-contained musl for x86_64: a libc.a whose version.lo
# holds the version string as musl's src/internal/version.c compiles it,
# NUL-terminated next to other strings (ADR-111, D3).
musl_libc() {
  # $1: the version string of the fixture's libc.a, or "" for no version.lo.
  dir="$sysroot/lib/rustlib/x86_64-unknown-linux-musl/lib/self-contained"
  rm -rf "$dir" "$tmp/ar"
  mkdir -p "$dir" "$tmp/ar"
  printf 'an object\n' > "$tmp/ar/printf.lo"
  if [ -n "$1" ]; then
    { printf '\000\177'; printf '%s' "$1"; printf '\000GCC: (GNU) 9.4.0\000'; } > "$tmp/ar/version.lo"
    (cd "$tmp/ar" && ar rc "$dir/libc.a" printf.lo version.lo)
  else
    (cd "$tmp/ar" && ar rc "$dir/libc.a" printf.lo)
  fi
}
# The musl version the notices script pins (ADR-111, D3).
musl_v=$(sed -n "s/^musl_version=//p" "$tools/third-party-notices.sh")
[ -n "$musl_v" ] || { echo "FAIL: no musl_version= line in tools/third-party-notices.sh"; exit 1; }
musl_libc "$musl_v"

# The tree as cargo prints it: members with their path, repeats marked
# (*), a proc macro, a blank line between two roots.
tree_ok="$tmp/tree-ok"
{
  printf 'boneli-egress v0.0.0 (%s)\n' "$tmp/ws-member"
  printf 'alpha v1.0.0\n'
  printf 'gamma v0.3.0 (proc-macro)\n'
  printf 'alpha v2.0.0\n'
  printf 'a_b v0.1.0\n'
  printf 'alpha v1.0.0 (*)\n'
  printf '\n'
  printf 'boneli-egress v0.0.0 (%s) (*)\n' "$tmp/ws-member"
  printf 'delta v0.4.0\n'
  printf 'a-b v0.1.0\n'
  printf 'Zeta v1.0.0\n'
} > "$tree_ok"

notices_copy_every_license_file() {
  notices "$tree_ok" || true
  want_rc 0 || return 1
  cp "$out" "$tmp/notices"
  for f in LICENSE-APACHE NOTICE; do
    copy_of alpha 1.0.0 "$f" "$tmp/notices" > "$tmp/copy" || fail_msg "no copy of $f" || return 1
    cmp -s "$tmp/copy" "$reg/alpha-1.0.0/$f" || fail_msg "$f is not verbatim" || return 1
  done
  copy_of alpha 1.0.0 LICENSE-MIT "$tmp/notices" > "$tmp/copy" || fail_msg "no copy of LICENSE-MIT" || return 1
  { cat "$reg/alpha-1.0.0/LICENSE-MIT"; printf '\n'; } > "$tmp/want"
  cmp -s "$tmp/copy" "$tmp/want" || fail_msg "LICENSE-MIT is not verbatim" || return 1
  hasnt "$tmp/notices" "not a license" || return 1
  has_line "$tmp/notices" "License: MIT OR Apache-2.0" || return 1
  has_line "$tmp/notices" "Repository: https://example.invalid/alpha"
}

notices_filename_case() {
  notices "$tree_ok" || true
  want_rc 0 || return 1
  cp "$out" "$tmp/notices"
  copy_of gamma 0.3.0 License.md "$tmp/notices" > /dev/null || fail_msg "License.md missing" || return 1
  copy_of gamma 0.3.0 copying "$tmp/notices" > /dev/null || fail_msg "copying missing" || return 1
  copy_of delta 0.4.0 licence "$tmp/notices" > /dev/null || fail_msg "licence missing" || return 1
  copy_of delta 0.4.0 UNLICENSE "$tmp/notices" > /dev/null || fail_msg "UNLICENSE missing" || return 1
  hasnt "$tmp/notices" "in a directory"
}

notices_fail_on_missing_license() {
  cp "$tree_ok" "$tmp/tree"
  printf 'nolicense v1.0.0\n' >> "$tmp/tree"
  notices "$tmp/tree" || true
  want_rc 1 || return 1
  has "$err" "nolicense 1.0.0" || return 1
  test ! -s "$out" || fail_msg "wrote notices on failure"
}

notices_fail_on_empty_license() {
  cp "$tree_ok" "$tmp/tree"
  printf 'emptylicense v1.0.0\n' >> "$tmp/tree"
  notices "$tmp/tree" || true
  want_rc 1 || return 1
  has "$err" "emptylicense 1.0.0" || return 1
  test ! -s "$out" || fail_msg "wrote notices on failure"
}

notices_fail_on_symlinked_license() {
  printf 'linked v1.0.0\n' > "$tmp/tree"
  notices "$tmp/tree" || true
  want_rc 1 || return 1
  has "$err" "linked 1.0.0" || return 1
  hasnt "$out" "secret"
}

notices_fail_on_unknown_crate() {
  printf 'ghost v9.9.9\n' > "$tmp/tree"
  notices "$tmp/tree" || true
  want_rc 1 || return 1
  has "$err" "ghost 9.9.9"
}

notices_two_versions() {
  notices "$tree_ok" || true
  want_rc 0 || return 1
  has_line "$out" "alpha 1.0.0" || return 1
  has_line "$out" "alpha 2.0.0" || return 1
  copy_of alpha 2.0.0 LICENSE "$out" > /dev/null || fail_msg "alpha 2.0.0 LICENSE missing"
}

# A locale that collates "alpha" before "Zeta", unlike C; empty if this
# host has none.
collating_locale() {
  for l in en_US.UTF-8 en_US.utf8 $(locale -a 2> /dev/null); do
    case $l in
      C | C.* | POSIX) continue ;;
    esac
    if [ "$(printf 'Zeta\nalpha\n' | LC_ALL=$l sort 2> /dev/null | head -n 1)" = alpha ]; then
      printf '%s\n' "$l"
      return 0
    fi
  done
}

notices_deterministic_order() {
  run env LC_ALL=C NOTICES_CRATES="$tree_ok" NOTICES_METADATA="$meta" NOTICES_SYSROOT="$sysroot" \
    sh "$tools/third-party-notices.sh" x86_64-unknown-linux-gnu boneli-egress || true
  want_rc 0 || return 1
  cp "$out" "$tmp/first"
  loc=$(collating_locale)
  if [ -z "$loc" ]; then
    echo "    note: no collating locale on this host; input order only"
    loc=C
  fi
  # Reversed, with repeats, under a collating locale.
  awk '{ l[NR] = $0 } END { for (i = NR; i > 0; i--) print l[i] }' "$tree_ok" > "$tmp/tree"
  cat "$tree_ok" >> "$tmp/tree"
  run env LC_ALL="$loc" LANG="$loc" NOTICES_CRATES="$tmp/tree" NOTICES_METADATA="$meta" NOTICES_SYSROOT="$sysroot" \
    sh "$tools/third-party-notices.sh" x86_64-unknown-linux-gnu boneli-egress || true
  want_rc 0 || return 1
  cmp -s "$out" "$tmp/first" || fail_msg "output depends on input order or locale ($loc)" || return 1
  # The standard library first, then each crate once, in C order of
  # "name version": Zeta first, a-b before a_b.
  grep -xE '[A-Za-z_-]+ [0-9.]+' "$tmp/first" > "$tmp/headers"
  printf 'rust-std %s\n' "$rust_version" > "$tmp/want"
  printf 'Zeta 1.0.0\na-b 0.1.0\na_b 0.1.0\nalpha 1.0.0\nalpha 2.0.0\ndelta 0.4.0\ngamma 0.3.0\n' >> "$tmp/want"
  cmp -s "$tmp/headers" "$tmp/want" || fail_msg "headers: $(tr '\n' ' ' < "$tmp/headers")"
}

notices_excludes_members_and_dev() {
  notices "$tree_ok" || true
  want_rc 0 || return 1
  hasnt_line "$out" "boneli-egress 0.0.0" || return 1
  has_line "$out" "gamma 0.3.0"
}

notices_copy_nested_license_files() {
  notices "$tree_ok" || true
  want_rc 0 || return 1
  cp "$out" "$tmp/notices"
  for f in src/vendored/once/LICENSE-MIT third_party/x/NOTICE COPYRIGHT; do
    copy_of alpha 1.0.0 "$f" "$tmp/notices" > "$tmp/copy" || fail_msg "no copy of $f" || return 1
    cmp -s "$tmp/copy" "$reg/alpha-1.0.0/$f" || fail_msg "$f is not verbatim" || return 1
  done
  # Build output, git data, a symlink and other files are never read.
  for s in "build output" "git data" "secret" "a source file"; do
    hasnt "$tmp/notices" "$s" || return 1
  done
  # Crate-relative paths in C order: top level first, then by directory.
  awk '$0 == "alpha 1.0.0" { on = 1 } on && /^==> / { print } on && $0 == "alpha 2.0.0" { exit }' \
    "$tmp/notices" > "$tmp/marks"
  printf '==> COPYRIGHT <==\n==> LICENSE-APACHE <==\n==> LICENSE-MIT <==\n==> NOTICE <==\n==> src/vendored/once/LICENSE-MIT <==\n==> third_party/x/NOTICE <==\n' > "$tmp/want"
  cmp -s "$tmp/marks" "$tmp/want" || fail_msg "files of alpha: $(tr '\n' ' ' < "$tmp/marks")"
}

notices_fail_on_nested_only_license() {
  printf 'nestedonly v1.0.0\n' > "$tmp/tree"
  notices "$tmp/tree" || true
  want_rc 1 || return 1
  has "$err" "nestedonly 1.0.0" || return 1
  test ! -s "$out" || fail_msg "wrote notices on failure"
}

notices_rust_toolchain_section() {
  notices "$tree_ok" || true
  want_rc 0 || return 1
  cp "$out" "$tmp/notices"
  has_line "$tmp/notices" "rust-std $rust_version" || return 1
  for f in share/doc/rust/COPYRIGHT-library.html share/doc/rust/licenses/Apache-2.0.txt share/doc/rust/licenses/MIT.txt; do
    copy_of rust-std "$rust_version" "$f" "$tmp/notices" > "$tmp/copy" || fail_msg "no copy of $f" || return 1
    cmp -s "$tmp/copy" "$sysroot/$f" || fail_msg "$f is not verbatim" || return 1
  done
  # A license text the library's notices do not name stays out.
  hasnt "$tmp/notices" "GPL text"
}

notices_fail_without_toolchain_notices() {
  mv "$rustdoc/COPYRIGHT-library.html" "$tmp/library.html"
  notices "$tree_ok" || true
  mv "$tmp/library.html" "$rustdoc/COPYRIGHT-library.html"
  want_rc 1 || return 1
  has "$err" "rust-std" || return 1
  test ! -s "$out" || fail_msg "wrote notices without the toolchain's notices" || return 1
  # An empty document fails too.
  cp "$rustdoc/COPYRIGHT-library.html" "$tmp/library.html"
  printf ' \n' > "$rustdoc/COPYRIGHT-library.html"
  notices "$tree_ok" || true
  mv "$tmp/library.html" "$rustdoc/COPYRIGHT-library.html"
  want_rc 1 || return 1
  # So does a document whose MIT text is missing.
  mv "$rustdoc/licenses/MIT.txt" "$tmp/MIT.txt"
  notices "$tree_ok" || true
  mv "$tmp/MIT.txt" "$rustdoc/licenses/MIT.txt"
  want_rc 1
}

check notices_copy_every_license_file
check notices_copy_nested_license_files
check notices_fail_on_nested_only_license
check notices_rust_toolchain_section
check notices_fail_without_toolchain_notices
check notices_filename_case
check notices_fail_on_missing_license
check notices_fail_on_empty_license
check notices_fail_on_symlinked_license
check notices_fail_on_unknown_crate
check notices_two_versions
check notices_deterministic_order
check notices_excludes_members_and_dev

# --- musl notices (ADR-111, D3) ---------------------------------------------

musl_copyright="$tools/licenses/musl-$musl_v-COPYRIGHT"
notices_musl() {
  # $1: file with `cargo tree` output; $2: the script (default: the real one).
  run env NOTICES_CRATES="$1" NOTICES_METADATA="$meta" NOTICES_SYSROOT="$sysroot" \
    sh "${2:-$tools/third-party-notices.sh}" x86_64-unknown-linux-musl boneli-shim
}
# A copy of the notices script next to a copy of the vendored file, so a
# case can break the file without touching the repository.
notices_copy() {
  rm -rf "$tmp/nt"
  mkdir -p "$tmp/nt/tools/licenses"
  cp "$tools/third-party-notices.sh" "$tmp/nt/tools/"
  cp "$musl_copyright" "$tmp/nt/tools/licenses/"
}

musl_notices_carry_musls_copyright() {
  notices_musl "$tree_ok" || true
  want_rc 0 || return 1
  cp "$out" "$tmp/notices"
  has_line "$tmp/notices" "Target: x86_64-unknown-linux-musl" || return 1
  has_line "$tmp/notices" "musl $musl_v" || return 1
  has_line "$tmp/notices" "License: MIT" || return 1
  copy_of musl "$musl_v" COPYRIGHT "$tmp/notices" > "$tmp/copy" || fail_msg "no copy of musl's COPYRIGHT" || return 1
  cmp -s "$tmp/copy" "$musl_copyright" || fail_msg "musl's COPYRIGHT is not verbatim" || return 1
  # The crates and the standard library are there as for glibc.
  has_line "$tmp/notices" "rust-std $rust_version" || return 1
  has_line "$tmp/notices" "alpha 1.0.0" || return 1
  # Its header comes right after the standard library, before the crates.
  grep -xE '[A-Za-z_-]+ [0-9.]+' "$tmp/notices" | head -n 3 > "$tmp/headers"
  printf 'rust-std %s\nmusl %s\nZeta 1.0.0\n' "$rust_version" "$musl_v" > "$tmp/want"
  cmp -s "$tmp/headers" "$tmp/want" || fail_msg "headers: $(tr '\n' ' ' < "$tmp/headers")"
}

musl_notices_fail_on_changed_copyright() {
  # One byte changed: the pin breaks.
  notices_copy
  f="$tmp/nt/tools/licenses/musl-$musl_v-COPYRIGHT"
  sed '1s/MIT/BSD/' "$musl_copyright" > "$f"
  cmp -s "$f" "$musl_copyright" && { fail_msg "the fixture changed nothing"; return 1; }
  notices_musl "$tree_ok" "$tmp/nt/tools/third-party-notices.sh" || true
  want_rc 1 || return 1
  has "$err" "musl-$musl_v-COPYRIGHT" || return 1
  test ! -s "$out" || fail_msg "wrote notices with a changed COPYRIGHT" || return 1
  # Missing.
  rm "$f"
  notices_musl "$tree_ok" "$tmp/nt/tools/third-party-notices.sh" || true
  want_rc 1 || return 1
  has "$err" "musl-$musl_v-COPYRIGHT" || return 1
  test ! -s "$out" || fail_msg "wrote notices without musl's COPYRIGHT" || return 1
  # A symlink to the right bytes is never read.
  ln -s "$musl_copyright" "$f"
  notices_musl "$tree_ok" "$tmp/nt/tools/third-party-notices.sh" || true
  want_rc 1 || return 1
  test ! -s "$out" || fail_msg "read a symlinked COPYRIGHT" || return 1
  # The unchanged copy passes, so the cases above failed for the file.
  rm "$f"
  cp "$musl_copyright" "$f"
  notices_musl "$tree_ok" "$tmp/nt/tools/third-party-notices.sh" || true
  want_rc 0
}

musl_notices_fail_on_toolchain_version() {
  # The toolchain's musl is another version than the vendored file's.
  musl_libc 9.9.9
  notices_musl "$tree_ok" || true
  musl_libc "$musl_v"
  want_rc 1 || return 1
  has "$err" "9.9.9" || return 1
  test ! -s "$out" || fail_msg "wrote notices for another musl" || return 1
  # No version in libc.a.
  musl_libc ""
  notices_musl "$tree_ok" || true
  musl_libc "$musl_v"
  want_rc 1 || return 1
  test ! -s "$out" || fail_msg "wrote notices without a musl version" || return 1
  # No libc.a at all.
  mv "$sysroot/lib/rustlib/x86_64-unknown-linux-musl/lib/self-contained/libc.a" "$tmp/libc.a"
  notices_musl "$tree_ok" || true
  mv "$tmp/libc.a" "$sysroot/lib/rustlib/x86_64-unknown-linux-musl/lib/self-contained/libc.a"
  want_rc 1 || return 1
  has "$err" "libc.a" || return 1
  # A musl target the script has no rule for.
  run env NOTICES_CRATES="$tree_ok" NOTICES_METADATA="$meta" NOTICES_SYSROOT="$sysroot" \
    sh "$tools/third-party-notices.sh" armv7-unknown-linux-musleabihf boneli-shim || true
  want_rc 1 || return 1
  has "$err" "armv7-unknown-linux-musleabihf"
}

gnu_notices_never_carry_it() {
  notices "$tree_ok" || true
  want_rc 0 || return 1
  hasnt_line "$out" "musl $musl_v" || return 1
  hasnt "$out" "$(head -n 1 "$musl_copyright")" || return 1
  # A glibc build does not read the file: a broken copy changes nothing.
  notices_copy
  printf 'broken\n' > "$tmp/nt/tools/licenses/musl-$musl_v-COPYRIGHT"
  cp "$out" "$tmp/first"
  run env NOTICES_CRATES="$tree_ok" NOTICES_METADATA="$meta" NOTICES_SYSROOT="$sysroot" \
    sh "$tmp/nt/tools/third-party-notices.sh" x86_64-unknown-linux-gnu boneli-egress || true
  want_rc 0 || return 1
  cmp -s "$out" "$tmp/first" || fail_msg "the glibc notices changed with the musl file"
}

check musl_notices_carry_musls_copyright
check musl_notices_fail_on_changed_copyright
check musl_notices_fail_on_toolchain_version
check gnu_notices_never_carry_it

# The real dependency graph through cargo: the TLS stack of ADR-005 and
# the egress binary. Names only, so a version bump keeps passing; a new
# crate without a license file turns these red.
real_notices() {
  run sh -c 'cd "$1" && shift && sh tools/third-party-notices.sh "$@"' sh "$root" "$@"
}

notices_real_graph_tls() {
  real_notices x86_64-unknown-linux-gnu boneli-https || true
  want_rc 0 || return 1
  cp "$out" "$tmp/tls"
  for c in rustls webpki-roots ring rustls-webpki rustls-pki-types untrusted subtle \
           zeroize once_cell getrandom cfg-if libc; do
    grep -qE "^$c [0-9]" "$tmp/tls" || fail_msg "no header for $c" || return 1
  done
  has_line "$tmp/tls" "# Community Data License Agreement - Permissive - Version 2.0" || return 1
  # ring's three top-level files and the nested ones its LICENSE points
  # to (vendored once_cell code, fiat-crypto).
  v=$(grep -E '^ring [0-9]' "$tmp/tls" | cut -d' ' -f2)
  for f in LICENSE LICENSE-BoringSSL LICENSE-other-bits src/polyfill/once_cell/LICENSE-APACHE \
           src/polyfill/once_cell/LICENSE-MIT third_party/fiat/LICENSE; do
    copy_of ring "$v" "$f" "$tmp/tls" > /dev/null || fail_msg "ring $f missing" || return 1
  done
  # The standard library: the active toolchain's own notices, verbatim.
  sr=$(cd "$root" && rustc --print sysroot)
  copy_of rust-std "$rust_version" share/doc/rust/COPYRIGHT-library.html "$tmp/tls" > "$tmp/copy" \
    || fail_msg "no notices of the standard library" || return 1
  # The notices end every file with a newline; this one ships without.
  lib="$sr/share/doc/rust/COPYRIGHT-library.html"
  { cat "$lib"; [ -z "$(tail -c 1 "$lib")" ] || printf '\n'; } > "$tmp/want"
  cmp -s "$tmp/copy" "$tmp/want" || fail_msg "std notices not verbatim" || return 1
  copy_of rust-std "$rust_version" share/doc/rust/licenses/MIT.txt "$tmp/tls" > /dev/null \
    || fail_msg "no MIT text of the toolchain" || return 1
  # Build-only (cc) and dev-only crates, and workspace members, are not
  # linked into the binary.
  for c in cc shlex find-msvc-tools boneli-https boneli-http; do
    if grep -qE "^$c [0-9]" "$tmp/tls"; then
      fail_msg "header for $c"
      return 1
    fi
  done
}

# Every package of the glibc list (the CLI and the egress), so a crate
# without a license file under any of them turns `check` red.
notices_real_graph_egress() {
  pkgs=$(sh "$tools/release-check.sh" --packages) || fail_msg "release-check --packages failed" || return 1
  # shellcheck disable=SC2086 # package names, checked by release-check
  real_notices x86_64-unknown-linux-gnu $pkgs || true
  want_rc 0 || return 1
  has_line "$out" "Packages: $(printf '%s' "$pkgs" | tr '\n' ' ')" || return 1
  grep -qE '^httparse [0-9]' "$out" || fail_msg "no header for httparse"
}

# The graph of the musl list (the shim) on both musl targets through cargo and the active
# toolchain's own self-contained musl (both musl targets installed, as in
# CI's `check` job): the toolchain's musl must be the vendored file's
# version, or this turns red before a release does.
notices_real_graph_shim_musl() {
  pkgs=$(sh "$tools/release-check.sh" --musl-packages) || fail_msg "release-check --musl-packages failed" || return 1
  for t in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    # shellcheck disable=SC2086 # package names, checked by release-check
    real_notices "$t" $pkgs || true
    want_rc 0 || return 1
    has_line "$out" "Target: $t" || return 1
    grep -qE '^libc [0-9]' "$out" || fail_msg "no header for libc on $t" || return 1
    copy_of musl "$musl_v" COPYRIGHT "$out" > "$tmp/copy" || fail_msg "no musl COPYRIGHT on $t" || return 1
    cmp -s "$tmp/copy" "$tools/licenses/musl-$musl_v-COPYRIGHT" || fail_msg "musl COPYRIGHT not verbatim on $t" || return 1
  done
}

check notices_real_graph_tls
check notices_real_graph_egress
check notices_real_graph_shim_musl

# --- release-package.sh ------------------------------------------------------

pkg_inputs() {
  mkdir -p "$tmp/in"
  printf '#!/bin/sh\necho dummy\n' > "$tmp/in/boneli-dummy"
  chmod 0755 "$tmp/in/boneli-dummy"
  printf 'license text\n' > "$tmp/in/LICENSE"
  printf 'notices text\n' > "$tmp/in/notices.txt"
}

package() {
  run env SOURCE_DATE_EPOCH=1700000000 sh "$tools/release-package.sh" \
    "boneli-v0.1.0-linux-x86_64" "$1" "$tmp/in/LICENSE" "$tmp/in/notices.txt" "$tmp/in/boneli-dummy"
}

package_contents() {
  pkg_inputs
  rm -rf "$tmp/dist1"
  package "$tmp/dist1" || true
  want_rc 0 || return 1
  ls "$tmp/dist1" > "$tmp/files"
  printf 'boneli-v0.1.0-linux-x86_64.tar.gz\nboneli-v0.1.0-linux-x86_64.tar.gz.sha256\n' > "$tmp/want"
  cmp -s "$tmp/files" "$tmp/want" || fail_msg "dist holds: $(tr '\n' ' ' < "$tmp/files")" || return 1
  tar -tzf "$tmp/dist1/boneli-v0.1.0-linux-x86_64.tar.gz" > "$tmp/list"
  printf 'boneli-v0.1.0-linux-x86_64/\nboneli-v0.1.0-linux-x86_64/LICENSE\nboneli-v0.1.0-linux-x86_64/THIRD-PARTY-NOTICES.txt\nboneli-v0.1.0-linux-x86_64/boneli-dummy\n' > "$tmp/want"
  cmp -s "$tmp/list" "$tmp/want" || fail_msg "archive lists: $(tr '\n' ' ' < "$tmp/list")" || return 1
  tar -tvzf "$tmp/dist1/boneli-v0.1.0-linux-x86_64.tar.gz" > "$tmp/long"
  grep -q '^-rwxr-xr-x 0/0 .* boneli-v0.1.0-linux-x86_64/boneli-dummy$' "$tmp/long" || fail_msg "binary mode or owner: $(cat "$tmp/long")" || return 1
  grep -q '^-rw-r--r-- 0/0 .* boneli-v0.1.0-linux-x86_64/THIRD-PARTY-NOTICES.txt$' "$tmp/long" || fail_msg "notices mode or owner" || return 1
  # Every entry carries SOURCE_DATE_EPOCH (1700000000) as its mtime.
  TZ=UTC tar --full-time -tvzf "$tmp/dist1/boneli-v0.1.0-linux-x86_64.tar.gz" > "$tmp/long"
  n=$(grep -c ' 2023-11-14 22:13:20 ' "$tmp/long")
  [ "$n" = 4 ] || fail_msg "mtimes: $(cat "$tmp/long")" || return 1
  mkdir "$tmp/x"
  tar -xzf "$tmp/dist1/boneli-v0.1.0-linux-x86_64.tar.gz" -C "$tmp/x"
  cmp -s "$tmp/x/boneli-v0.1.0-linux-x86_64/THIRD-PARTY-NOTICES.txt" "$tmp/in/notices.txt" || fail_msg "notices changed" || return 1
  cmp -s "$tmp/x/boneli-v0.1.0-linux-x86_64/LICENSE" "$tmp/in/LICENSE" || fail_msg "LICENSE changed"
}

package_is_reproducible() {
  pkg_inputs
  rm -rf "$tmp/dist1" "$tmp/dist2"
  package "$tmp/dist1" || true
  want_rc 0 || return 1
  # Other input mtimes and another umask give the same bytes.
  touch -d '2001-02-03 04:05:06' "$tmp/in/LICENSE" "$tmp/in/notices.txt" "$tmp/in/boneli-dummy"
  chmod 0700 "$tmp/in/boneli-dummy"
  rc=0
  (umask 077 && env SOURCE_DATE_EPOCH=1700000000 sh "$tools/release-package.sh" \
    "boneli-v0.1.0-linux-x86_64" "$tmp/dist2" "$tmp/in/LICENSE" "$tmp/in/notices.txt" "$tmp/in/boneli-dummy") \
    > "$out" 2> "$err" || rc=$?
  want_rc 0 || return 1
  cmp -s "$tmp/dist1/boneli-v0.1.0-linux-x86_64.tar.gz" "$tmp/dist2/boneli-v0.1.0-linux-x86_64.tar.gz" \
    || fail_msg "two runs differ"
}

package_sidecar_verifies() {
  pkg_inputs
  rm -rf "$tmp/dist1"
  package "$tmp/dist1" || true
  want_rc 0 || return 1
  (cd "$tmp/dist1" && sha256sum -c boneli-v0.1.0-linux-x86_64.tar.gz.sha256) > /dev/null || fail_msg "sha256sum -c failed" || return 1
  grep -qE '^[0-9a-f]{64}  boneli-v0.1.0-linux-x86_64\.tar\.gz$' "$tmp/dist1/boneli-v0.1.0-linux-x86_64.tar.gz.sha256" \
    || fail_msg "sidecar: $(cat "$tmp/dist1/boneli-v0.1.0-linux-x86_64.tar.gz.sha256")"
}

package_requires_source_date_epoch() {
  pkg_inputs
  rm -rf "$tmp/dist1"
  run env -u SOURCE_DATE_EPOCH sh "$tools/release-package.sh" \
    "boneli-v0.1.0-linux-x86_64" "$tmp/dist1" "$tmp/in/LICENSE" "$tmp/in/notices.txt" "$tmp/in/boneli-dummy" || true
  want_rc 2
}

check package_contents
check package_is_reproducible
check package_sidecar_verifies
check package_requires_source_date_epoch

# --- release.yml -------------------------------------------------------------

# Prints every `${{` inside a `run:` value (single line or block) of the
# workflow files given; exits 1 when there is one. Ref names and other
# context values reach the shell through `env:` only.
expr_in_run() {
  awk '
    function indent(s) { match(s, /^ */); return RLENGTH }
    {
      if (inrun) {
        if ($0 ~ /^[ \t]*$/) next
        if (indent($0) > runind) {
          if (index($0, "${{")) { print FILENAME ":" FNR ": " $0; bad = 1 }
          next
        }
        inrun = 0
      }
      if ($0 ~ /^ *(- )?run:/) {
        at = index($0, "run:")
        runind = at - 1
        if (index(substr($0, at), "${{")) { print FILENAME ":" FNR ": " $0; bad = 1 }
        inrun = 1
      }
    }
    END { exit bad }
  ' "$@"
}

# The fixtures hold literal workflow expressions, not shell ones.
# shellcheck disable=SC2016
release_workflow_no_expression_in_run() {
  # The detector finds both forms and ignores env values.
  printf 'jobs:\n  a:\n    steps:\n      - run: echo ${{ github.ref_name }}\n' > "$tmp/bad1.yml"
  printf 'jobs:\n  a:\n    steps:\n      - name: x\n        run: |\n          echo ok\n\n          echo "${{ github.ref_name }}"\n' > "$tmp/bad2.yml"
  printf 'jobs:\n  a:\n    steps:\n      - name: x\n        env:\n          TAG: ${{ github.ref_name }}\n        run: |\n          echo "$TAG"\n      - uses: x/y@v1\n        with:\n          name: ${{ matrix.arch }}\n' > "$tmp/good.yml"
  for f in bad1 bad2; do
    if expr_in_run "$tmp/$f.yml" > /dev/null; then
      fail_msg "detector missed $f"
      return 1
    fi
  done
  expr_in_run "$tmp/good.yml" > /dev/null || fail_msg "detector flagged an env value" || return 1
  expr_in_run "$root/.github/workflows/release.yml"
}

release_workflow_publish_gate_and_pins() {
  wf="$root/.github/workflows/release.yml"
  # Only a tag push publishes; a dispatch on a tag ref does not.
  awk '/^  publish:$/ { on = 1; next } on && /^  [^ ]/ { exit } on' "$wf" > "$tmp/publish"
  has_line "$tmp/publish" "    if: github.event_name == 'push' && github.ref_type == 'tag'" || return 1
  # Publishing checks the tag against the built commit, before and after.
  # shellcheck disable=SC2016 # a literal line of the workflow
  n=$(grep -cF 'tagged=$(tag_commit)' "$tmp/publish")
  [ "$n" = 2 ] || fail_msg "tag_commit checks in publish: $n" || return 1
  # errexit does not reach into $(...): a failed fetch must fail the
  # function, and an unreadable tag after publishing takes the release down.
  # shellcheck disable=SC2016 # a literal regex over the workflow
  grep -qE 'git fetch .*refs/tags/\$TAG.* \|\| return 1$' "$tmp/publish" ||
    fail_msg "tag_commit does not fail on a failed fetch" || return 1
  # shellcheck disable=SC2016 # a literal line of the workflow
  has_line "$tmp/publish" '          tagged=$(tag_commit) || tagged=unreadable' || return 1
  # Every action outside actions/ is pinned to a full commit.
  if grep -nE '^ *(- )?uses: ' "$wf" | grep -v 'uses: actions/' | grep -vE 'uses: [^@ ]+@[0-9a-f]{40}( |$)'; then
    fail_msg "a third-party action is not pinned to a commit"
    return 1
  fi
}


# Checks the musl job `build-musl` of workflow $1: it builds the musl list,
# runs the static check on every binary of that list, with the test's own
# report asserted, before the notices and the package; nothing in the job
# may go on after a failed step (ADR-111, D4). Prints what is wrong; exits
# 1 then.
musl_job_order() {
  awk '
    /^  build-musl:$/ { on = 1; next }
    on && /^  [^ ]/ { on = 0 }
    !on { next }
    /continue-on-error/ { print FNR ": continue-on-error in the musl job"; bad = 1 }
    /cargo build --release --locked --target "\$TARGET"/ && !build { build = FNR }
    /release-check\.sh --musl-packages/ && !list { list = FNR }
    /binary::shim_binary_is_static/ && !static { static = FNR }
    /release-check\.sh --musl-bins/ && !bins { bins = FNR }
    /\^test result: ok\\\. 1 passed; 0 failed; / && !report { report = FNR }
    /tools\/third-party-notices\.sh/ && !notices { notices = FNR }
    /tools\/release-package\.sh/ && !package { package = FNR }
    # A step that may be skipped: only the tag guard has an `if:`.
    /^      - / { step = $0 }
    /^        if: / && step !~ /Guard the tag/ { print FNR ": a conditional step in the musl job: " step; bad = 1 }
    END {
      if (!build || !list || !static || !bins || !report || !notices || !package) {
        print "missing: build " build ", list " list ", static check " static ", bins " bins ", report " report ", notices " notices ", package " package
        exit 1
      }
      if (!(list < build && build < static && bins < static && static < report && report < notices && notices < package)) {
        print "order: list " list ", build " build ", bins " bins ", static check " static ", report " report ", notices " notices ", package " package
        exit 1
      }
      exit bad
    }
  ' "$1"
}

# A musl archive is packaged only after its binaries passed the static
# check (ADR-111, D4).
static_check_precedes_packaging() {
  good="$tmp/musl-good.yml"
  cat > "$good" <<'YAML'
jobs:
  build-musl:
    steps:
      - name: Guard the tag
        if: github.ref_type == 'tag'
        run: tools/release-check.sh "$TAG" "$GITHUB_SHA"
      - name: Build
        run: |
          pkgs=$(tools/release-check.sh --musl-packages)
          cargo build --release --locked --target "$TARGET" "$@"
      - name: Static check
        run: |
          for b in $(tools/release-check.sh --musl-bins); do
            cargo test -p boneli-shim -- --ignored --exact binary::shim_binary_is_static
            grep -q '^test result: ok\. 1 passed; 0 failed; ' "$out"
          done
      - name: Third-party notices
        run: tools/third-party-notices.sh "$TARGET" $pkgs
      - name: Package
        run: tools/release-package.sh x dist LICENSE n "$@"
  publish:
    steps:
      - run: tools/release-package.sh is not in the musl job
YAML
  musl_job_order "$good" > /dev/null || fail_msg "the detector refused a good job: $(musl_job_order "$good")" || return 1
  # Packaging before the static check; no static check; a skippable
  # static check; a step that goes on after a failure; no report check.
  sed -e "/run: tools\/release-package.sh x dist/d" \
    -e "s/      - name: Static check/      - name: Package\n        run: tools\/release-package.sh x dist LICENSE n\n      - name: Static check/" \
    "$good" > "$tmp/musl-bad1.yml"
  grep -v 'binary::shim_binary_is_static' "$good" > "$tmp/musl-bad2.yml"
  sed 's/      - name: Static check/      - name: Static check\n        if: false/' "$good" > "$tmp/musl-bad3.yml"
  sed 's/      - name: Static check/      - name: Static check\n        continue-on-error: true/' "$good" > "$tmp/musl-bad4.yml"
  grep -v 'test result: ok' "$good" > "$tmp/musl-bad5.yml"
  for f in bad1 bad2 bad3 bad4 bad5; do
    if musl_job_order "$tmp/musl-$f.yml" > /dev/null; then
      fail_msg "the detector passed musl-$f"
      return 1
    fi
  done
  musl_job_order "$root/.github/workflows/release.yml" || fail_msg "release.yml's musl job"
}

# Publishing waits for all four archives, and its asset list names them;
# a rehearsal checks the same list (ADR-111, D4 and D6).
release_workflow_waits_for_musl() {
  wf="$root/.github/workflows/release.yml"
  for job in publish rehearsal; do
    awk -v j="  $job:" '$0 == j { on = 1; next } on && /^  [^ ]/ { exit } on' "$wf" > "$tmp/job"
    has_line "$tmp/job" "    needs: [build, build-musl]" || return 1
    has "$tmp/job" "printf 'boneli-%s-linux-%s-musl.tar.gz" || return 1
  done
}

# Prints job $2 of workflow $1 without its comments.
job_of() {
  awk -v j="  $2:" '$0 == j { on = 1; next } on && /^  [^ ]/ { exit } on' "$1" | grep -v '^ *#'
}

# Checks that the publish job of workflow $1 makes the notes in a command of
# its own, whose failure ends the step, before it creates the release from
# them. Prints what is wrong; exits 1 then.
notes_before_release() {
  # shellcheck disable=SC2016 # literal lines of the workflow
  job_of "$1" publish | awk -v notes='          tools/release-notes.sh "${TAG#v}" > "$RUNNER_TEMP/notes.md"' \
    -v from='--notes-file "$RUNNER_TEMP/notes.md"' '
    /continue-on-error|set \+e/ { print "goes on after a failure: " $0; bad = 1 }
    /release-notes\.sh/ && $0 != notes { print "not the plain call: " $0; bad = 1 }
    $0 == notes && !made { made = NR }
    /gh release create/ && !create { create = NR }
    index($0, from) && !used { used = NR }
    END {
      if (!made || !create || !used || made > create || used < create) {
        print "notes " made ", create " create ", --notes-file " used
        bad = 1
      }
      exit bad
    }
  '
}

release_workflow_notes_before_release() {
  wf="$root/.github/workflows/release.yml"
  notes_before_release "$wf" || fail_msg "release.yml" || return 1
  call='^          tools\/release-notes\.sh .*'
  # A hidden failure (three forms), no call, a call after the release, and
  # a release that takes other notes.
  sed "s/$call/& || true/" "$wf" > "$tmp/notes-1.yml"
  sed "s/$call/          set +e\\
&/" "$wf" > "$tmp/notes-2.yml"
  sed 's/^      - name: Publish GitHub Release$/&\
        continue-on-error: true/' "$wf" > "$tmp/notes-3.yml"
  sed "/$call/d" "$wf" > "$tmp/notes-4.yml"
  awk '
    /^          tools\/release-notes\.sh / && !held { held = $0; next }
    { print }
    held && /--notes-file/ { print held; held = "" }
  ' "$wf" > "$tmp/notes-5.yml"
  sed 's/--notes-file "[^"]*"/--generate-notes/' "$wf" > "$tmp/notes-6.yml"
  for i in 1 2 3 4 5 6; do
    if cmp -s "$wf" "$tmp/notes-$i.yml"; then
      fail_msg "notes-$i.yml is release.yml unchanged"
      return 1
    fi
    if notes_before_release "$tmp/notes-$i.yml" > /dev/null; then
      fail_msg "the detector passed notes-$i.yml"
      return 1
    fi
  done
}

# Prints the script of the step named $1 of the job on stdin.
step_script() {
  awk -v name="      - name: $1" '
    /^      - / { step = ($0 == name); run = 0 }
    step && run { print substr($0, 11) }
    step && /^        run: \|$/ { run = 1 }
  '
}

# Runs the rehearsal's steps with the scripts of this tree and a `gh` that
# keeps the draft in a directory. $gh_limit is the limit of that GitHub, in
# characters; $gh_keeps is how many bytes of a body it stores.
rehearse() {
  reh="$tmp/rehearsal"
  rm -rf "$reh"
  mkdir -p "$reh/bin" "$reh/work/dist" "$reh/tmp" "$reh/draft"
  cp -R "$tools" "$reh/work/tools"
  for arch in aarch64 x86_64; do
    for libc in '' -musl; do
      asset="boneli-dev-0-linux-$arch$libc.tar.gz"
      printf '%s\n' "$asset" > "$reh/work/dist/$asset"
      (cd "$reh/work/dist" && sha256sum "$asset" > "$asset.sha256")
    done
  done
  cat > "$reh/bin/gh" <<'SH'
#!/bin/sh
set -eu
# Not `jq -Rs length`: it splits a letter of two bytes between two reads.
length() { LC_ALL=C tr -d '\200-\277' < "$1" | wc -c; }
case "$1 $2" in
  "release create")
    body=
    for arg in "$@"; do
      case $arg in dist/*) cp "$arg" "$DRAFT_DIR/" ;; esac
      [ "${last-}" != --notes-file ] || body=$arg
      last=$arg
    done
    if [ "$(length "$body")" -gt "$GH_LIMIT" ]; then
      echo "body is too long (maximum is $GH_LIMIT characters)" >&2
      exit 1
    fi
    head -c "$GH_KEEPS" "$body" > "$DRAFT_DIR/../body"
    ;;
  "release view")
    case $5 in
      isDraft) echo true ;;
      assets) ls "$DRAFT_DIR" ;;
      body) [ "$7" = '.body | length' ] && length "$DRAFT_DIR/../body" ;;
    esac
    ;;
  "release download") mkdir -p "$5" && cp "$DRAFT_DIR"/* "$5/" ;;
  *) exit 1 ;;
esac
SH
  chmod +x "$reh/bin/gh"
  job_of "$root/.github/workflows/release.yml" rehearsal > "$tmp/job"
  for step in "Create a draft release" "Check the draft"; do
    step_script "$step" < "$tmp/job" > "$tmp/step.sh"
    test -s "$tmp/step.sh" || fail_msg "no step '$step'" || return 1
    # The shell GitHub runs a step with.
    (cd "$reh/work" && env PATH="$reh/bin:$PATH" DRAFT_DIR="$reh/draft" \
      GH_LIMIT="${gh_limit:-125000}" GH_KEEPS="${gh_keeps:-250000}" \
      DRAFT=rehearsal-1-1 GITHUB_SHA=0 NAME=dev-0 RUNNER_TEMP="$reh/tmp" \
      bash -e "$tmp/step.sh") > "$tmp/step.out" 2>&1 || {
      printf '%s: %s\n' "$step" "$(cat "$tmp/step.out")"
      return 1
    }
  done
}

# The rehearsal sends a body of exactly the limit, in a letter of two bytes,
# and reads its length back (ADR-123).
release_workflow_rehearses_the_limit() {
  rehearse || fail_msg "the rehearsal failed" || return 1
  [ "$(LC_ALL=C tr -d '\200-\277' < "$reh/body" | wc -c)" -eq 125000 ] || fail_msg "the body is not at the limit" || return 1
  [ "$(wc -c < "$reh/body")" -gt 200000 ] || fail_msg "the body does not tell characters from bytes" || return 1
  has "$reh/body" "deleted by the same run" || return 1
  # A lower limit at GitHub, and a body that is stored cut, are red.
  gh_limit=124999
  if rehearse > "$tmp/red"; then
    fail_msg "a lower limit at GitHub passed"
    return 1
  fi
  has "$tmp/red" "Create a draft release: " || return 1
  has "$tmp/red" "body is too long" || return 1
  unset gh_limit
  gh_keeps=240000
  if rehearse > "$tmp/red"; then
    fail_msg "a body stored cut passed"
    return 1
  fi
  has "$tmp/red" "Check the draft: " || return 1
  unset gh_keeps
  # The scripts come from a checkout, which cleans the directory: it is the
  # first step, and it leaves no token behind.
  job_of "$root/.github/workflows/release.yml" rehearsal |
    awk '/^    steps:$/ { on = 1; next } /^      - / { n++ } on && n == 1' > "$tmp/first-step"
  printf '      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n' > "$tmp/want"
  diff "$tmp/want" "$tmp/first-step"
}

check release_workflow_no_expression_in_run
check release_workflow_publish_gate_and_pins
check static_check_precedes_packaging
check release_workflow_waits_for_musl
check release_workflow_notes_before_release
check release_workflow_rehearses_the_limit

# -----------------------------------------------------------------------------

total=$((passed + failed))
if [ "$failed" -ne 0 ]; then
  printf 'FAIL: test-release: %d of %d cases failed\n' "$failed" "$total"
  exit 1
fi
printf 'OK: test-release: %d cases passed\n' "$total"
