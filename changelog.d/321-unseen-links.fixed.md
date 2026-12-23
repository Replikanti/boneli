- `boneli-verifier-replica` (#321, #325, ADR-121): the fix gate refuses
  what could divert a symlink the checkout does not hold, one in a sealed
  dependency folder, one the pod's open makes or one of the image. Before
  any pod, a fix with a change at a symlink of the base (K1) or with an
  entry where the base has a folder (K2) is a `JobFailure`; after the open
  of the pods T, F, T2, F2 and D, so is an open that left other symlinks
  than pod B's, by path and target (R7), or whose checkout tracks an entry
  where pod B's open made a folder and this one did not (R8). A lookup that
  ended at a runner path in pod B then ends there or fails. Before, a fix
  could retarget `shared` in `node_modules/cfg -> ../shared` and have the
  test runner load a file of its own, and so it could with two base links
  in a row (#325). `Git::changes_between` reports the added symlinks with
  their targets (`WorkspaceChanges::added_links`), with a contract mutant;
  the ports `Replica` and `Sandbox` do not change. The replica acceptance
  follows every sealed symlink of the shipped replicas and fails when a
  base link leads through one, or through a link the open made, to a
  tracked file no runner path covers or to a folder that holds one or a
  link to one.
- `replicas/documenso.toml` (#321, ADR-121): 29 more runner paths. The
  runner compiles Lingui's macros in its own process, and a fix could add a
  file that this process loads: `locales`, `locales.js`, `locales.mjs` or
  `locales.cjs` beside the listed `locales.ts`, a `zod` in
  `packages/lib/constants/node_modules` or `packages/node_modules`, a
  `.config.*` of cosmiconfig or a PostCSS configuration in the root. The
  gates refuse each now. 0 of Documenso's 1,287 fix commits touch one.
- `replicas/cal-diy.toml` (#321, ADR-121): 16 more runner paths, the names
  of a PostCSS configuration in the root. vite runs one there whenever
  vitest starts, in the runner's own process, and Cal.diy has none, so a
  fix could add one. The gates refuse each now. 0 of Cal.diy's 4,986 fix
  commits touch one.
