# ADR-123: Release notes within GitHub's body limit

- Status: accepted (2026-12-23, after the draft-release rehearsal of #441,
  run 51337385057)
- Date: 2026-12-23

Amends ADR-019: D1 (the changelog section is the release notes only while it
fits GitHub's limit, and `tools/release-notes.sh` is no longer mie's script
unchanged) and ADR-111: D6 (what the rehearsal checks). #441.

## Context

`publish` passes the version's section of `CHANGELOG.md` to `gh release
create` as the body of the release (ADR-019 D1). GitHub refuses a body over
a certain length, and the section of the first release is far over it: a
trial `tools/changelog.sh release 0.1.0 2026-12-23` on `main` at ac3f1c54
gives notes of 359,606 characters. The tag would have been pushed, all four
archives built, and the last step would have failed.

GitHub's documentation does not mention the limit, so it was measured on
2026-12-23 against this repository: requests for a draft release whose tag
name GitHub refuses for its length whatever the body is, so none could
create anything. The answer lists the error for the body next to the one
for the tag.

| Body | Characters | UTF-8 bytes | `body is too long (maximum is 125000 characters)` |
|---|---|---|---|
| `a` | 125,000 | 125,000 | no |
| `a` | 125,001 | 125,001 | yes |
| U+00E9 | 125,000 | 250,000 | no |
| U+00E9 | 125,001 | 250,002 | yes |
| U+1F600 (two UTF-16 units) | 125,000 | 500,000 | no |
| U+1F600 | 125,001 | 500,004 | yes |
| `a` and a line feed, repeated | 125,000 | 125,000 | no |
| 125,000 `a` and a last line feed | 125,001 | 125,001 | yes |

So the limit is 125,000 Unicode code points, inclusive. It counts neither
bytes nor UTF-16 units, a line feed is one character, and the last line feed
counts.

## Decision

### D1. A section over the limit is replaced by a link

`tools/release-notes.sh` prints the section as before while it fits. When it
does not, it prints one sentence that says why the text is not there and a
link to the section in `CHANGELOG.md` at the tag. The file at the tag is the
full text and does not change afterwards. `CHANGELOG.md` itself always gets
the whole section.

The section is not cut. In the trial above, 261,035 characters stand before
`Changed` and 308,271 before `Fixed`, so the first 125,000 characters are 139 of
364 entries, all of them under `Added`. The five `**Breaking:**` markers all
stand behind the cut. Notes that look complete and leave out every breaking
change are worse than a sentence that says where the text is.

The limit in the script is GitHub's own number, without a margin. A lower
one would replace notes GitHub takes; a higher one would bring the failure
back. The script counts code points as the bytes that are not UTF-8
continuation bytes, over exactly what it prints. `wc -m` depends on the
locale, and awk's `length` counts bytes in mawk.

### D2. The length is checked before anything is published

The script counts what it is about to print, the link text included, and
fails with the count and the limit when that is too long. It prints nothing
then. Its two callers were there before: `tools/release-check.sh`, the tag
guard both build jobs run before they build, and `publish`, which makes the
notes in a command of its own before `gh release create`.

### D3. The rehearsal sends notes of exactly the limit

The refused requests above show where GitHub draws the line, not that it
stores a body of that length. The rehearsal (ADR-111 D6) therefore gives its
draft notes of exactly `limit` characters, read from the script and passed
through it, in a letter of two bytes, and requires that the stored body has
that many characters. A limit that GitHub lowers, or starts to count in
bytes, turns the rehearsal red before a tag does. In run 51337385057 GitHub
stored all 125,000. The job needs the scripts
for this, so it checks the repository out first, without keeping the token
(`persist-credentials: false`), as `publish` does.

## Consequences

- The first release has a link for notes. Later ones have their section, as
  long as it is under the limit.
- If GitHub lowers the limit and nobody rehearses, the create request is
  refused and there is no release. If it raises it, a section between the
  two values gets a link it did not need; the rehearsal does not show that.
- The anchor in the link follows GitHub's rule for headings, which is not a
  documented interface. If it changes, the link opens the right file at its
  top. Step 3 of the recipe has a person open it.
- The repository's URL stands in the script. A test compares it with
  `repository` in `Cargo.toml`.
- A section with bytes that are not UTF-8 is counted too low by the stray
  continuation bytes. Within that many characters of the limit, GitHub would
  refuse it.

## Alternatives considered

- **Cutting the section at the limit and adding a link**: D1.
- **Always a link**: a short section would lose its notes for a limit it
  does not reach.
- **The full text as an asset of the release**: `publish` requires exactly
  eight assets (ADR-111 D4), and the text is already in the repository at
  the tag.
- **A limit in bytes**: simpler to count, but it would refuse text GitHub
  takes, and the measurement shows the unit.
- **A Rust tool**: a crate, a policy entry and a build for one count and one
  link in a script that exists and is tested. The same weighing as in
  ADR-019 D4 and ADR-122 D5.
