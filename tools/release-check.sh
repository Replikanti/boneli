#!/bin/sh
# The guards of a release (#22, ADR-019, ADR-111, ADR-122, ADR-123). Usage:
#
#   tools/release-check.sh <tag> [<sha>]   guard a release tag
#   tools/release-check.sh --packages      print the packages of the glibc archives
#   tools/release-check.sh --bins          print their binary targets
#   tools/release-check.sh --musl-packages print the packages of the musl archives
#   tools/release-check.sh --musl-bins     print their binary targets
#
# Every mode first checks both package lists, tools/release-packages (the
# glibc archives) and tools/release-packages-musl (the static musl
# archives): one package per line (`#` comments and blank lines aside), at
# least one per list, each a member of this workspace with a binary target
# and none of the test or tool roots. With a tag it also requires that the
# tag is exactly `v` + the workspace version, that every listed package is
# at that version, that <sha> (default HEAD) is an ancestor of origin/main,
# that no entry file is left in changelog.d/ at that commit (its text would be
# missing from the notes), and that tools/release-notes.sh can make the notes
# of the version: CHANGELOG.md has a non-empty section for it, and the notes
# fit GitHub's limit on a release body (ADR-123). Exits 1 on a failed guard,
# 2 on a usage error. POSIX sh, dash-safe; needs cargo, jq and git. Acts on
# the workspace this script lives in.
set -eu
export LC_ALL=C

usage() {
  echo "usage: $0 <tag> [<sha>] | --packages | --bins | --musl-packages | --musl-bins" >&2
  exit 2
}

fail() {
  echo "release-check: $*" >&2
  exit 1
}

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage
mode=tag
case $1 in
  --packages | --bins | --musl-packages | --musl-bins)
    [ "$#" -eq 1 ] || usage
    mode=${1#--}
    ;;
esac

root=$(cd "$(dirname "$0")/.." && pwd)

# Test and tool roots never ship (roles.roots in tools/architecture.toml:
# the replay gate of ADR-002, the live tests of ADR-014 D12 and the
# architecture checker of ADR-015).
not_shipped="boneli-replay-check boneli-arch-check boneli-acceptance"

meta=$(cd "$root" && cargo metadata --no-deps --format-version 1 --offline) \
  || fail "cargo metadata failed"

# Prints the binary targets of package $1.
bins_of() {
  printf '%s' "$meta" | jq -r --arg p "$1" \
    '.packages[] | select(.name == $p) | .targets[] | select(.kind | index("bin")) | .name'
}

# Checks the list tools/$1 and prints its packages, one per line. Both
# lists take the same rules (ADR-111, D2).
read_list() {
  list="$root/tools/$1"
  [ -f "$list" ] || fail "tools/$1 not found"
  packages=$(grep -v -e '^#' -e '^[[:space:]]*$' "$list" || true)
  [ -n "$packages" ] || fail "tools/$1 lists no package"
  # One name per line, nothing else: a crate name, which also keeps option
  # look-alikes out of `cargo -p` and leaves nothing for the shell to split
  # or expand in the loops below.
  bad=$(printf '%s\n' "$packages" | grep -v -E '^[A-Za-z0-9_][A-Za-z0-9_-]*$' || true)
  [ -z "$bad" ] || fail "not a package name in tools/$1: $bad"
  for p in $packages; do
    for root_crate in $not_shipped; do
      [ "$p" != "$root_crate" ] || fail "$p in tools/$1 is a test or tool root and never ships"
    done
    found=$(printf '%s' "$meta" | jq -r --arg p "$p" '[.packages[] | select(.name == $p)] | length')
    [ "$found" = 1 ] || fail "$p in tools/$1 is not a member of this workspace"
    [ -n "$(bins_of "$p")" ] || fail "$p in tools/$1 has no binary target"
  done
  printf '%s\n' "$packages"
}

# A failed check inside $(...) ends only the subshell; `|| exit 1` carries
# it out (its message is already on stderr).
gnu=$(read_list release-packages) || exit 1
musl=$(read_list release-packages-musl) || exit 1

case $mode in
  packages)
    printf '%s\n' "$gnu"
    exit 0
    ;;
  musl-packages)
    printf '%s\n' "$musl"
    exit 0
    ;;
  bins)
    for p in $gnu; do
      bins_of "$p"
    done
    exit 0
    ;;
  musl-bins)
    for p in $musl; do
      bins_of "$p"
    done
    exit 0
    ;;
esac

tag=$1
sha=${2:-HEAD}

# Every member inherits [workspace.package] version; the first listed
# package stands for it, and every other listed package must agree.
first=$(printf '%s\n' "$gnu" | head -n 1)
version=$(printf '%s' "$meta" | jq -r --arg p "$first" '.packages[] | select(.name == $p) | .version')
for p in $gnu $musl; do
  v=$(printf '%s' "$meta" | jq -r --arg p "$p" '.packages[] | select(.name == $p) | .version')
  [ "$v" = "$version" ] || fail "$p is at $v, $first at $version"
done

# `v` + MAJOR.MINOR.PATCH with an optional prerelease, and equal to the
# workspace version.
case $tag in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) fail "tag '$tag' is not v<MAJOR>.<MINOR>.<PATCH>[-<prerelease>]" ;;
esac
[ "$tag" = "v$version" ] || fail "tag $tag does not match the workspace version v$version"

commit=$(git -C "$root" rev-parse --verify --quiet "$sha^{commit}") \
  || fail "$sha is not a commit"
git -C "$root" merge-base --is-ancestor "$commit" origin/main \
  || fail "commit $commit is not on origin/main"

left=$(git -C "$root" ls-tree -r --name-only "$commit" -- changelog.d) \
  || fail "cannot list changelog.d of $commit"
[ -z "$left" ] || fail "changelog entries left out of the release: $left"

sh "$root/tools/release-notes.sh" "$version" "$root/CHANGELOG.md" > /dev/null \
  || fail "no release notes for $version (the reason is above)"

echo "OK: $tag is v$version on origin/main ($commit), changelog section present, ships: $(printf '%s' "$gnu" | tr '\n' ' '), musl: $(printf '%s' "$musl" | tr '\n' ' ')"
