- The case repository rule compares single files too (ADR-120, amends
  ADR-113 D1 and D3, #418): a case is refused as `RepoRule::SharesFile`
  when a file in its git directories is, by device and inode, a file of
  this repository's git directories, a hard link or a bind mount of it, or
  when both link to the same file elsewhere. A push appended its line to a
  reflog hard-linked to one of this repository's. This repository's working
  trees are not compared. Files beneath the case's own `objects/` do not
  count, since a local clone hard-links them; a repository deduplicated
  against this checkout with `hardlink -c` is refused until it is copied
  with `cp -a`. `WalkStep::File` tells a test the read of such a file.
