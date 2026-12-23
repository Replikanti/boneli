- Release: a version whose changelog section is longer than the 125,000
  characters GitHub takes as a release body no longer fails to publish. Its
  notes are a link to the section in `CHANGELOG.md` at the tag
  (`tools/release-notes.sh`), and the tag guard checks the length before
  anything is built (ADR-123).
