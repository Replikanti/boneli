# ADR-122: Changelog entry files

- Status: accepted
- Date: 2026-12-23

Amends ADR-019: D1 (who writes the version's section) and D2 (two more
guards). The rest of ADR-019 stands. #439.

## Context

Every pull request added its line to the end of one of three lists under
`## [Unreleased]` in `CHANGELOG.md`, so two open pull requests that added
to the same list changed the same lines. Branch protection wants a branch
up to date before it merges, so every merge sends every other open pull
request through an update, and one that conflicts takes a rebase by hand
and one more run of CI.

Counted in #439 on the 60 pull requests merged last before 2026-12-23 (the
method is in the issue; the count was not repeated for this ADR): 134
force-pushes moved a branch onto a newer `main`. In 62 of them git could
not have merged the old head by itself; `CHANGELOG.md` was among the files
in conflict in 53 and the only one in 44. No source file came to more than
3.

## Decision

### D1. One entry file per pull request

A pull request writes its entry to `changelog.d/<number>-<slug>.<kind>.md`.
Two pull requests never write to the same file, so entries do not conflict.

- `<number>` is the issue the pull request closes, or the pull request's
  own number when it closes none. It makes the name unique enough without a
  counter to allocate, and gives the order inside a list. No leading zero,
  so one number has one spelling.
- `<slug>` is lower-case `a-z0-9` words joined by `-`: it tells two entries
  of one issue apart and is safe in every shell and file system.
- `<kind>` is `added`, `changed`, `fixed` or `removed`, the four headings
  `docs/release.md` names. It is in the name, not on the first line, so a
  file list shows it and the text can be joined as it is.
- The text is Markdown bullets. A line starts with `- ` or is indented by
  two spaces or more; every line under `[Unreleased]` had this form when the
  rule was written. The indent matters: `tools/release-notes.sh` ends a
  section at any line that starts with `## [`, so an entry with such a line
  would cut the notes short. Blank lines, tabs, CRs and other control
  characters are refused, so entries join into one list and every awk reads
  them alike. A bullet needs an ASCII letter or digit and may not start with
  `<`: a bullet of invisible characters or an HTML comment would pass as an
  entry and show nothing.

### D2. An entry is mandatory

Every pull request except a release needs an entry file, or a line
`No-Changelog: <reason>` in its body (the form of `No-Issue:`). Of the last
60 commits on `main` at 4715f213, 52 changed `CHANGELOG.md` and 8 did not
(`git log -60`, then `git diff-tree` of each), so the line is the exception.
Without the rule, a pull request that was open at the switch and dropped
its `CHANGELOG.md` hunk would lose the entry and nothing would say so.

### D3. Only a release edits `CHANGELOG.md`

A release is a change of `[workspace.package] version`, which is already
the source of truth for the version (ADR-019 D1). Without one,
`CHANGELOG.md` must be the same blob with the same mode as on `main`. With
one, no entry file may be left, `[Unreleased]` must be empty, and the next
section must be new, dated, non-empty and of exactly that version. The
section's wording is not compared with the entries, so a release pull
request may edit it.

`tools/changelog.sh release <X.Y.Z> <YYYY-MM-DD>` writes the section:
Added, Changed, Fixed, Removed, and in each the text already under
`[Unreleased]`, then the entry files by number and slug. The date is an
argument, so the same tree and arguments give the same bytes. It checks
everything first and changes nothing when it refuses. What stood under
`[Unreleased]` at the switch stays there, byte for byte, until the first
release cuts it.

### D4. Two more guards

- `tools/changelog.sh check` runs in the required `check` job, directly
  below the architecture gate: it is a script of the checkout, and none may
  run before the gate, or it could change what the gate reads (ADR-015
  D2). It compares two commits, `HEAD` and its
  merge base with the base, and never the working tree. The checkout gets
  `fetch-depth: 2`: the commit that is checked out plus its parents. On a
  pull request that is GitHub's merge commit, whose first parent is `main`;
  on a push to `main` the first parent is the commit before, because merges
  are squash-only. A depth of 1 has no parent and fails the check; more
  depth adds nothing. A version, commit or file it cannot read is a
  failure.
- `tools/release-check.sh` refuses a tag on a commit that still has files
  in `changelog.d/`: their text would be missing from the notes.

The cases of both run in `tools/test-release.sh` (ADR-019 D2).

### D5. A POSIX sh script

The job is git plumbing and joining lines. The script needs git, awk and
the shell and no build, sits next to `release-notes.sh`, which it uses, and
its cases run in the suite the other release scripts have.

| Option | What it adds | Why it lost |
|---|---|---|
| Rust member crate, std only | A test or tool root in `tools/architecture.toml`, an entry in `not_shipped` of `release-check.sh`, a build before it can run | A crate, a policy entry and a review surface for a job that compares git objects and joins lines, which git, awk and the shell do (as with the notices crate, ADR-019 D4). It would win if the rule ever has to parse Markdown |
| `unclog` 0.7.3 (Rust) | 15 direct dependencies, among them `git2`, `clap` and `serde`; last updated 2024-02 on crates.io; one more binary to install in `check` | Supply chain. The rule on `CHANGELOG.md` edits would still be ours |
| `changie` (Go) | A third-party binary in the release path | The same |
| `towncrier` | An interpreter | ADR-015 D10 bans it |
| `CHANGELOG.md merge=union` in `.gitattributes` | One line | When two sides change the same line, union keeps both versions and reports no conflict (reproduced with `git merge-tree`). Whether GitHub's own merge applies the attribute was not tried |

## Consequences

- Open pull requests stop conflicting in `CHANGELOG.md`. #439 gets a recount
  over the first 30 pull requests merged after the switch.
- A pull request that was open at the switch moves its text to an entry
  file in its next update. It has to update before it merges, and `check`
  then fails on an edit of `CHANGELOG.md`, so no entry can slip in the old
  way.
- An entry that lands on `main` after a release was cut fails the release
  pull request until it is cut again. That is one more command, not a
  conflict.
- A published section can be corrected only in the next release pull
  request.
- Reverting a merged release pull request fails the check: it changes the
  version without cutting a section. `docs/release.md` says to fix
  forward.
- A pull request can weaken the script it is checked by. That holds for
  every check of this repository (ADR-019 D2); `.github/workflows/` and
  the scripts are reviewed for it.
- The script reads one form of the version line. A `Cargo.toml` that writes
  it another way fails the check rather than being guessed at.

## Alternatives considered

- **The tools of D5.**
- **The kind on the first line of the file**: a file list would not show
  it, and the line would have to be cut out again.
- **Entry files without a rule that demands them**: D2.
- **Rewriting the text under `[Unreleased]` into entry files**: hundreds
  of files for a section the first release cuts whole.
- **A merge queue**: it does not resolve conflicts; it becomes possible
  once updates stop conflicting, and is a decision of its own.
