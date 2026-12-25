- `GitCli::push` into a `file://` repository runs none of that repository's
  commands and writes no working tree of it (ADR-133, amends ADR-010 D4,
  #467). git starts the receiving side without the adapter's configuration,
  so a build of a case ran the hooks of the case repository as the runner
  user, and an `updateInstead` behind an `include.path = ~/../...`, which the
  case repository rule cannot see, wrote its working tree. The push now hands
  the receiving side its own settings: no hooks, no auto gc, no
  `core.alternateRefsCommand`, and `receive.denyCurrentBranch=refuse`. A hook
  that would refuse such a push is no longer asked. A push over `https://` is
  unchanged. Known limit: git 2.54.x still runs hooks that the repository
  defines by `hook.<name>.command`.
