# ADR-131: A push to a case repository writes no working tree

- Status: accepted (2026-12-24, on the host tests on x86_64)
- Date: 2026-12-24

Amends ADR-127: the case repository rule judges one more value of the case's
configuration, and refuses a case URL with a `%`. Closes its known limits "The case's configuration can name
this checkout as its working tree" and "The case's own working trees are not
read". #453.

## Context

A build pushes a case's two branches into the case's own `file://`
repository. git refuses a push into a branch that is checked out there,
unless `receive.denyCurrentBranch` says otherwise. With the value
`updateInstead` git takes the push and updates the working tree that has the
branch. The case repository rule compared what the case's *git directories*
reach with this repository's working trees (ADR-127) and never looked at the
case's own working tree. Three setups made by hand put that tree into a
checkout of this repository. The rule accepted each, and the push wrote the
case's files into the checkout:

- `core.worktree` of the case names the main checkout or a linked worktree;
- a linked worktree of the case lies in a checkout;
- a folder of a checkout is bind-mounted into the case's working tree.

Run during planning and in the tests of this change (git 2.56.1, a real
`git push` into the checked-out branch):

| `receive.denyCurrentBranch` of the case | The push |
|---|---|
| `updateInstead`, `UpdateInstead`, `UPDATEINSTEAD` | lands and writes the working tree |
| unset, `refuse`, `true`, the key without a value | is refused, nothing is written |
| `warn`, `ignore`, `false` | lands, no working tree is written |
| `updateInstead`, then `refuse` | is refused: the last value counts |
| `updateInstead` from `include.path`, `includeIf` or the `config.worktree` of the case's git directory | lands and writes the working tree |
| `updateInstead` in the `config.worktree` of a linked worktree of the case only | is refused: the push does not read that file |

git takes `core.worktree` from the case's `config` and its `config.worktree`,
and not from an included file: with both values in an include, the push wrote
the case's own working tree.

Where git is asked matters for an include. The receiving side of a push
changes into the case's git directory and calls it `.`, and git at the case
path calls it by its full path. `includeIf "gitdir:<git directory>/"`, and
the short `gitdir:.git/`, hold for the first and not for the second. Measured
with `updateInstead` in the included file (review of this change):

| Condition | git at the case path | git in the git directory, named `.` | The push |
|---|---|---|---|
| `gitdir:<case>/.git/`, `gitdir:.git/`, `gitdir:<case>/.git/**` | no value | `updateInstead` | writes |
| `gitdir:<git directory>/`, named by a `.git` file | no value | `updateInstead` | writes |
| `gitdir:<case>/`, `gitdir:<case>/.git`, `onbranch:`, a bare case | `updateInstead` | `updateInstead` | writes |
| `gitdir:<case>/`, with `.git` a link to a git directory elsewhere | `updateInstead` | no value | is refused |

The rule also took the path of the case's URL as it is written, while git
decodes percent escapes in it. With a repository in a folder named `p%61` and
another in `pa`, it judged the first and the push went into the second, past
every check of the rule.

## Decision

A case is refused as `PushUpdatesWorkingTree` ("its configuration lets a push
write a working tree") when any value of `receive.denyCurrentBranch` is
`updateInstead`, compared without case, as git compares it.

- **The value is judged, not the working tree.** All three setups need it,
  and no other documented value writes a working tree, so one question
  closes them at once. Which tree would be written is not determined.
- **git reads it, twice**, in the plain environment of the rule's other
  questions: `git config -z --get-all`, without `--local` or a file, so
  includes and `config.worktree` are followed. Once at the case path, and once
  in the case's git directory with `--git-dir=. --work-tree=.`, as the
  receiving side names it. `--work-tree=.` is there because git replaces the
  `.` by the full path when `core.worktree` holds the git directory, and the
  include is then missed again (measured with `core.worktree=..`).
- **Any value of either read counts**, not only the last one. The read at the
  case path may see an include that the push does not (the last row above),
  and the last value here is then not the last one there. Counting every
  value seen can only refuse more.
- **The user's and the system's configuration are not read.** The receiving
  side of a local push inherits `GIT_CONFIG_GLOBAL` and
  `GIT_CONFIG_NOSYSTEM`, and the adapter's push sets both so that neither
  file is read (`a_push_reads_the_global_configuration_its_environment_names`
  shows that the first one arrives).
- **It fails closed.** git answers 0 for a value and 1 for none. Anything
  else, from either read, is `GitDirUnreadable`.
- **A URL with a `%` in its path is refused** as `PercentInUrl` ("named by a
  URL with a %, which git decodes"), before anything is read. The rule does
  not decode it itself: it would have to do so exactly as every git does, and
  a folder that needs an escape can be renamed or reached by a link. Nothing
  in this repository writes an escape into a case URL.
- **It comes before the walk** of the case's git directories, next to the
  other question to the configuration (ADR-113 D6), so such a case costs no
  walk.

## Consequences

- A push of a build writes no working tree through
  `receive.denyCurrentBranch`, of this repository or of any other, up to the
  limits below.
- A case with `updateInstead` is refused even when its working trees lie
  nowhere near this repository, and even when it is bare and has none.
  Default, `--bare`, `--shared` and `--reference` clones do not set the
  value. The remedy is to remove it; `docs/cases.md` says how to find it.
- The rule starts two more git processes per call.
- A case in a folder with a `%` in its name is refused, also when git would
  not decode it (`100%`). A link without one, to that folder, passes.
- The rule rests on `updateInstead` being the only built-in value with which
  a push writes a working tree. The tests pin that for the values above; a
  future git could add one.
- The bind mount is tested in `oci-acceptance`, which is no required check.
  The other two setups are tested in every `cargo test`.

Known limits:

- **Hooks of the case repository run on the build's push**, as the user the
  runner runs as, and can write anywhere. The adapter sets
  `core.hooksPath=/dev/null` on its own git, and that does not reach the
  `receive-pack` it pushes to (measured during planning). Tracked in #467.
  Closed by ADR-133.
- **A path that begins with `~/` in the case's configuration** (`include.path`
  or an `includeIf "gitdir:~/..."`) is resolved against another home here than
  on the push. The rule's home cannot exist (ADR-119), and the push's is the
  empty `home` of the git root it runs on. An ordinary `~/file` is missing for
  both. With a `..` after the `~/` the path leads out of the push's home, so
  the push reads a file that the rule does not (measured). The rule cannot use
  the push's home: it is asked before that git root is made, and each root has
  a path of its own, to which such a path is relative. Only a line written by
  hand has this form; a clone sets none. Closed by ADR-133.
- A configuration changed after the rule read it, or a `HEAD` changed then
  that decides an `onbranch:` include, is not seen. Closed by ADR-133 for the
  working tree.
- An include through `/proc/self` can lead elsewhere in each process, as a
  link through it can (ADR-127), so the push may read a value the rule did
  not (by reading). Closed by ADR-133 for the working tree.

## Alternatives considered

- **Compare `core.worktree` with this repository's working trees**, as the
  issue first proposed: closes the first setup only. The second needs the
  case's linked worktrees listed as well, and the third the mount table
  applied to the case's working tree. Rejected.
- **Judge the last value only**, as the push does: accepts a case when the
  rule reads an include that the push does not (above). Rejected.
- **Switch the value off on the push**, with `--receive-pack="git -c
  receive.denyCurrentBranch=refuse receive-pack"`: no case would be refused,
  but it changes the push of the `Git` port for every remote, and the case
  would fail at its push instead of before its first fetch. Rejected.
- **Read the value in the git directory only**, as the push does: enough for
  every setup measured, but it rests on this rule naming the directory exactly
  as each git's `receive-pack` does. The read at the case path stays, since a
  value that only it sees refuses more and never less. Rejected.
