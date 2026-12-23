- The case repository rule compares this repository's working trees too
  (ADR-127, amends ADR-113 and ADR-120, #445): a case is refused as
  `RepoRule::LeadsIntoWorkingTree` when a link or a bind mount in its git
  directories leads into the main checkout or a linked worktree, or when a
  git directory of its own lies in one, and as `RepoRule::SharesFile` when a
  file there is a hard link of one in them. A push appended its line to such
  a file, or created one in such a folder. `RepoRule::TreesUncompared` says
  that the two cannot be compared. The working trees are searched only for a
  case with a file that has a second name. The mount table reader moves from
  `boneli-cli` to `boneli-sys` (`places`).
