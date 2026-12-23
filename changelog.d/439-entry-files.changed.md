- Changelog: a pull request writes its entry to a file of its own in
  `changelog.d/` instead of `CHANGELOG.md`, so open pull requests no longer
  conflict there. `tools/changelog.sh check` enforces it in CI (an entry
  file, or a `No-Changelog: <reason>` line in the PR body), and
  `tools/changelog.sh release` moves the entries into the version's section
  (ADR-122).
