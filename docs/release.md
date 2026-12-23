# Releasing

A release is a `vX.Y.Z` git tag on a commit in `main`. Pushing the tag runs
[`.github/workflows/release.yml`](../.github/workflows/release.yml), which
tests the workspace, builds the packages listed in
[`tools/release-packages`](../tools/release-packages) (the CLI `boneli` and
`boneli-egress`) for Linux x86_64 and aarch64 against glibc, and those in
[`tools/release-packages-musl`](../tools/release-packages-musl) (the shim
`boneli-shim`) as static musl binaries, and publishes four archives, one
per architecture and libc, each with a SHA-256 sidecar, as a GitHub
Release, with the matching [`CHANGELOG.md`](../CHANGELOG.md) section as
release notes, or a link to it when it is too long for GitHub
([Release notes](#release-notes)). Nothing is published to crates.io
(`publish = false`). Decisions and their reasons:
[ADR-019](adr/019-release-process-and-third-party-notices.md),
[ADR-111](adr/111-the-cli-and-the-static-shim-ship.md),
[ADR-122](adr/122-changelog-entry-files.md) and
[ADR-123](adr/123-release-notes-within-githubs-body-limit.md).

## Versioning

[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the version
is below 1.0, a breaking change (CLI flags, config, file or log formats,
anything a stored run depends on) bumps the **minor** version and is marked
**Breaking:** under `Changed` in the changelog; everything else bumps the
patch. The single source of truth is `[workspace.package] version` in
`Cargo.toml`, which every member inherits. A version with a prerelease part
(`0.2.0-rc.1`) is published as a GitHub prerelease.

## Changelog entries

A pull request never edits `CHANGELOG.md`; two that did would conflict
there. It writes its entry to a file of its own, and the release PR moves
the files into the version's section.

- **Name:** `changelog.d/<number>-<slug>.<kind>.md`, for example
  `changelog.d/439-entry-files.changed.md`. `<number>` is the issue the PR
  closes, or the PR's own number when it closes none, without a leading
  zero. `<slug>` is lower-case words (`a-z`, `0-9`) joined by `-`.
  `<kind>` is `added`, `changed`, `fixed` or `removed`. A PR with entries
  of two kinds writes two files.
- **Text:** Markdown bullets, as they will stand in `CHANGELOG.md`. The
  first line starts with `- `; every other line starts with `- ` or is
  indented by at least two spaces. No headings, blank lines, tabs or CRs.
  Every bullet has a letter or digit (ASCII) and does not start with `<`.
- **Who needs one:** every PR except a release PR. A PR with nothing to
  tell a user (a test fix, for example) has a line
  `No-Changelog: <reason>` in its body instead.
- An entry that is not released yet may be edited or removed by a later PR,
  for a correction or a revert. Editing one counts as that PR's entry,
  removing one does not.

CI checks this in the step "Changelog entries" of `check`. Before a push,
commit and run it with the file that holds the PR body:

```sh
tools/changelog.sh check origin/main pr-body.md
```

It reads commits, not the working tree. Without the body file it does not
look for a missing entry or `No-Changelog:` line, so it can pass where CI
fails.

Text that stood under `## [Unreleased]` when entry files came in (#439)
stays there until the next release PR. The revert of a PR merged before
that also takes its text out of `CHANGELOG.md`, which the check refuses:
put the file back with `git checkout origin/main -- CHANGELOG.md` and write
an entry that names the text the revert voids. As long as no release
holds that text, the release PR takes both out after the cut. Once one
does, the entry stays, because it tells users that the change is gone.

## Release notes

`tools/release-notes.sh X.Y.Z` prints the notes of a release: the text of
the version's section in `CHANGELOG.md`, as it stands there. GitHub takes at
most **125,000 characters** as the body of a release. A longer section stays
whole in `CHANGELOG.md`, and the notes are this text instead:

```markdown
The changelog of this version is longer than GitHub allows in a release body (125000 characters).

[Read it in full in CHANGELOG.md at vX.Y.Z](https://github.com/Replikanti/boneli/blob/vX.Y.Z/CHANGELOG.md#xyz---yyyy-mm-dd)
```

The script then says on stderr how long the section is. It counts what it
is about to print and fails, with the count and the limit, when that is over
the limit. The tag guard runs it before anything is built, and `publish`
runs it again before it creates the release.

The limit counts Unicode characters, not bytes; a line feed is one, the
last one included. GitHub's documentation does not mention it. The number
is the API's own answer (2026-12-23, the measurement is in ADR-123). To ask
again without creating anything, send a body that is too long together with
a tag name GitHub refuses as well (more than 256 characters):

```sh
head -c 125001 /dev/zero | tr '\0' a > body.txt
head -c 5000 /dev/zero | tr '\0' a > tag.txt
gh api repos/Replikanti/boneli/releases -F draft=true -F tag_name=@tag.txt -F body=@body.txt
```

The answer is HTTP 422 with `body is too long (maximum is 125000
characters)` and an error for the tag; with one character less, only the
error for the tag is left. When the number changes, change `limit` in
`tools/release-notes.sh`, the count in `tools/test-release.sh` and this
section, and rehearse ([Dry run](#dry-run)).

## Recipe

1. **Release PR.**
   - Bump `[workspace.package] version` in `Cargo.toml` and refresh the
     lockfile with `cargo check --workspace`.
   - Run `tools/changelog.sh release X.Y.Z YYYY-MM-DD`. It moves the text
     under `## [Unreleased]` and the files of `changelog.d/` into the
     section `## [X.Y.Z] - YYYY-MM-DD` and deletes the files. Headings are
     Keep a Changelog, in this order: `Added`, `Changed`, `Fixed`,
     `Removed`; below each the text of `[Unreleased]` comes first, then the
     files by number and slug. The wording may be edited afterwards.
   - A release needs something to say: a final release after a release
     candidate with nothing new in between needs one entry that says so.
   - Preview the notes: `tools/release-notes.sh X.Y.Z`. It fails when the
     section is missing or empty, and prints a link when the section is
     longer than GitHub takes ([Release notes](#release-notes)).
     An interrupted run is undone with
     `git checkout HEAD -- ':(top,icase)changelog*'`, which brings back
     `CHANGELOG.md` and every committed entry file it deleted.
   - Cut again whenever `main` gained, changed or removed an entry after
     the cut. `check` fails only on a gained one, which is left as a file;
     the text of a removed one stays in the section unnoticed. Before the
     branch is updated, `git log HEAD..origin/main -- changelog.d` (after
     `git fetch origin`) lists the commits that touched entries. To cut
     again (edits of the wording are lost), resolve any conflict outside
     `CHANGELOG.md` and `changelog.d/` before the third command; the last one
     commits every file as it stands:

     ```sh
     git fetch origin
     git merge origin/main   # a conflict in the changelog files needs no resolving
     git restore --source=origin/main --staged --worktree -- ':(top,icase)changelog*'
     tools/changelog.sh release X.Y.Z YYYY-MM-DD
     cargo check --workspace   # the lockfile, as above
     git commit -a -m "Cut X.Y.Z again"
     ```

     The one pattern stands for `CHANGELOG.md` and `changelog.d/`, so the
     command also works when `main` has no entry file left.
   - The PR body carries the usual `Closes #N` or `No-Issue: <reason>` line.
2. **Tag after the merge.** Tag the squash-merge commit and push the tag
   immediately: `git tag vX.Y.Z <merge-sha> && git push origin vX.Y.Z`. A
   merge without the tag is not a release.
3. **Verify.** The release holds, for `<arch>` in `x86_64` and `aarch64`,
   `boneli-vX.Y.Z-linux-<arch>.tar.gz` (glibc: `boneli`, `boneli-egress`)
   and `boneli-vX.Y.Z-linux-<arch>-musl.tar.gz` (static: `boneli-shim`),
   each with its `.sha256`. Download them and run `sha256sum -c` on each
   sidecar; then `tar -tzf` lists exactly one directory named like the
   archive with the binaries, `LICENSE` and `THIRD-PARTY-NOTICES.txt`. When
   the notes are a link, open it: it leads to the version's section in
   `CHANGELOG.md` at the tag.

## What the workflow checks

Before building anything, on tag pushes, `tools/release-check.sh`: the tag
is exactly `v` + the workspace version, the tagged commit is an ancestor of
`origin/main`, no entry file is left in `changelog.d/`, `CHANGELOG.md` has
a non-empty section for it (no release with an empty body), the notes fit
GitHub's limit ([Release notes](#release-notes)), and every package in
`tools/release-packages` and `tools/release-packages-musl` is a member with
a binary target and not one of the test or tool roots
(`boneli-replay-check`, `boneli-acceptance`, `boneli-arch-check`). Then, on
each architecture, `cargo test --workspace --locked`, a `--locked` release
build of the listed packages (a drifting `Cargo.lock` fails the release),
`tools/third-party-notices.sh` and `tools/release-package.sh`. The notices
hold the Rust standard library's notices from the toolchain, then every
license, copyright, copying and notice file of every bundled crate,
nested ones included; the step fails when the toolchain lacks its notices
or a bundled crate ships no license file at its top level, and nothing is
packaged then. The musl job (`build-musl`) builds the musl list for
`<arch>-unknown-linux-musl` on the same runners, runs
`binary::shim_binary_is_static` on every binary of it (no program
interpreter, no shared library, the runner's machine) and only then
writes the notices and the archive. Its notices also carry musl's
`COPYRIGHT`, vendored as `tools/licenses/musl-<version>-COPYRIGHT` and
pinned by SHA-256 in `tools/third-party-notices.sh`; the step fails when
the file is not the pinned one or when the toolchain's self-contained
`libc.a` is another musl version. `publish` runs only for a tag push and
only when all four legs built, and it is the one job with a write token. It requires
that the tag still points at the commit the run built, before and after
creating the release.

The archive is reproducible from the same inputs: entries sorted, owner 0,
every mtime the commit time, gzip without a time stamp. `sh
tools/test-release.sh` tests all of the tooling; CI runs it in `check`.

## Platform floor

The glibc archives (the CLI and the egress) need Linux on x86_64 or
aarch64 with glibc 2.35 or newer: the binaries are built
natively on Ubuntu 22.04, and a binary needs at least the glibc of its
builder. The sandbox runtime needs Linux 6.1 (ADR-044), so the hosts that
can run it mostly have this glibc (Ubuntu 22.04 has 2.35, Debian 12
has 2.36). Hosts on an older glibc build from source; Amazon Linux 2023
is one of them: its kernel is 6.1 or newer, its glibc 2.34 (ADR-044).
The musl archive (the shim) is static and needs no C library on the host;
it runs inside the sandboxes.

## Dry run

A pull request that changes the release files, and
`Actions > Release > Run workflow` (or `gh workflow run release.yml`), build
and test exactly like a tag push and upload the archives as the artifacts
`dist-<arch>` and `dist-<arch>-musl` (named
`boneli-dev-<sha>-linux-<arch>[-musl]`), but never publish, also when
dispatched on a tag ref (the tag guard runs then). A dispatch on a branch
(`gh workflow run release.yml --ref <branch>`) also rehearses the publish
path: it creates a draft release with the archives and with notes of
exactly the length `tools/release-notes.sh` allows, holds its asset list
to the four archives and four sidecars publish requires, checks the
checksums and that GitHub stored every character of the notes, and deletes
it again, also when a step before failed. GitHub creates a draft's
tag only on publishing, so no tag appears. Use it after changing the
workflow or the toolchain, before cutting a tag.

## A failed release run

When a leg of a tag push run fails for a reason outside the tree (a runner
or registry hiccup), re-run it with `gh run rerun <run-id> --failed`: the
re-run keeps the tag push event and publishes. A new dispatch does not.

## A bad release

Never move a published tag silently. Delete the GitHub Release and the tag
(`gh release delete vX.Y.Z --cleanup-tag`), fix forward on `main` and tag
again; if users may already have the archive, publish the fix as the next
patch version instead.

## A new binary

Add its package to `tools/release-packages` (a glibc archive) or to
`tools/release-packages-musl` (a static musl archive) in the PR that makes
it shippable (the runner, #33). `tools/release-check.sh` refuses, in every
mode, a package of either list that is not a member, has no binary target
or is a test or tool root, and either list when it is empty. A binary of
the musl list must pass the static check; one that links C code needs a C
toolchain the runners lack and a notices rule for it (ADR-111).

The notices follow from the dependency graph. A crate without a license
file turns `check` red on every PR when it sits under `boneli-https` or
under a package of either list (`tools/test-release.sh` runs the notices
over them), and the release dry run red as well: the PR that edits either
list runs it.

## A new musl

The musl in the musl archives is the one the release toolchain's
self-contained `libc.a` was built from, and the notices carry that
version's `COPYRIGHT`. When a Rust release moves to another musl, the
notices step and the `check` job's `notices_real_graph_shim_musl` fail and
name the version the toolchain has. Take that version's `COPYRIGHT` from
the musl release tarball (`https://musl.libc.org/releases/`), commit it as
`tools/licenses/musl-<version>-COPYRIGHT` in place of the old one, and set
`musl_version` and `musl_sha256` in `tools/third-party-notices.sh`; the
tests read the version from there. Record in the PR where the version came
from (ADR-111, D3).
