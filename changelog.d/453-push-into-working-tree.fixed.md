- The case repository rule refuses a case whose configuration has
  `receive.denyCurrentBranch=updateInstead`, as
  `RepoRule::PushUpdatesWorkingTree` (ADR-131, amends ADR-127, #453). With
  that value a push writes the case's own working tree, and the push of a
  build wrote into this repository's checkout when `core.worktree` named it,
  when a linked worktree of the case lay in it, or when a folder of it was
  bind-mounted into the case's working tree. The value is read as git reads
  it at the case path and as the receiving side of a push reads it, includes
  and `config.worktree` followed, and any of several values counts. Remove it
  from the case repository to use that case again.
- A case repository URL with a `%` in its path is refused, as
  `RepoRule::PercentInUrl` (ADR-131, #453). git decodes percent escapes, so
  the rule judged the folder `p%61` and the push went into `pa`. Rename the
  folder, or name it by a link without a `%`.
