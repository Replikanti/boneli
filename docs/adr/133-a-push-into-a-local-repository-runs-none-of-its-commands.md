# ADR-133: A push into a local repository runs none of its commands

- Status: accepted (2026-12-25, on the host tests on x86_64 with git 2.56.1)
- Date: 2026-12-25

Amends ADR-010 D4: "nothing named by config runs" now holds for the receiving
side of a push to a `file://` repository too. Closes two known limits of
ADR-131, "Hooks of the case repository run on the build's push" and "A path
that begins with `~/` in the case's configuration", and for the working tree
its other two. #467.

## Context

A build pushes the two branches of a benchmark case into the case's own
`file://` repository. git starts the receiving side, `git receive-pack`, as a
process of its own, and does not hand the command-scope configuration of the
pushing side to it. So `core.hooksPath=/dev/null` of ADR-010 did not count
there: the hooks of the case repository ran, as the user the runner runs as,
who can write anywhere that user can.

The same gap left a hole in ADR-131. Its rule refuses a case that sets
`receive.denyCurrentBranch=updateInstead`, but it resolves an
`include.path = ~/../...` against another home than the push does, so it
accepted such a case and the push wrote the working tree.

Measured during planning, with throwaway repositories and the adapter's
environment. "All versions" are git 2.39.5, 2.54.0, 2.54.1, 2.55.0 and 2.56.1;
without a version it is 2.56.1.

| Measured | Result |
|---|---|
| five hooks in `hooks/`: a plain push, and one with `core.hooksPath=/dev/null` on the receiving side | all five run; none runs and the push lands (all versions) |
| the same hooks named by `core.hooksPath`, in `config`, in `config.worktree` and through an `includeIf` | run; do not run |
| hooks defined by `hook.<name>.command` and `hook.<name>.event` (new in git 2.54), with `core.hooksPath=/dev/null` on the receiving side | all five still run. `hook.<event>.enabled=false` stops them on 2.55.0 and 2.56.1, and not on 2.54.0 and 2.54.1. git 2.39.5 has no such hooks and ignores the keys |
| `updateInstead` behind `include.path = ~/../...`, `HEAD` on the pushed branch, which does not exist yet | a plain push writes the working tree; with `receive.denyCurrentBranch=refuse` on the receiving side it is refused and writes nothing, and a push to another new branch lands (2.39.5, 2.54.1, 2.56.1) |
| what the local `receive-pack` inherits | `HOME`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_NOSYSTEM`, `GIT_ALLOW_PROTOCOL`; not `GIT_CONFIG_COUNT` or `GIT_CONFIG_PARAMETERS` |
| how git finds the receiving program | through `sh`, with git's own exec path first in `PATH` and `/usr/bin:/bin` last. The packages of Fedora, Debian, Alpine and conda-forge have a `git` in the exec path, of the same installation |
| the option of the decision over HTTP (a local `git http-backend`) | the push lands, the server's hook runs, git warns "setting remote service path not supported by protocol" |
| the option over SSH (a stub) | the server is asked to run `git -c ... receive-pack '<path>'`, which a restricted server refuses |

## Decision

`GitCli::push` passes one more argument when the URL is a `file://` one:

```text
--receive-pack=git -c core.hooksPath=/dev/null
  -c hook.pre-receive.enabled=false -c hook.update.enabled=false
  -c hook.reference-transaction.enabled=false
  -c hook.post-receive.enabled=false -c hook.post-update.enabled=false
  -c receive.denyCurrentBranch=refuse -c receive.autogc=false
  -c core.alternateRefsCommand=true receive-pack
```

(one line; broken here to be read). The values are in the command scope of the
receiving git, which wins over every file the repository can name (its
`config`, an include, `config.worktree`), whenever that file was written. They
also reach the processes the receiving git starts.

Why each of the nine is there:

- **`core.hooksPath=/dev/null`**: no hook in a file runs, neither from
  `hooks/` nor from a directory the configuration names. That includes
  `proc-receive`.
- **`hook.<event>.enabled=false`** for `pre-receive`, `update`,
  `reference-transaction`, `post-receive` and `post-update`, the five events of
  a push that creates a branch: from git 2.54 on the configuration can define a
  hook by a command, and `core.hooksPath` does not switch those off. One pair
  per event, because the names of such hooks are the repository's own choice
  and cannot be listed here.
- **`receive.denyCurrentBranch=refuse`**: no value of the repository lets a
  push write a working tree. `refuse` is what git does without the value, so
  only a repository that set `warn`, `ignore`, `false` or `updateInstead` sees
  a change: a push to its checked-out branch now fails. With no working tree
  update there is also no `push-to-checkout` hook, `core.fsmonitor` or
  `filter.<driver>.smudge`.
- **`receive.autogc=false`**: the push starts no gc there. A gc runs
  `pre-auto-gc` and `gc.recentObjectsHook`, the second also with hooks off.
- **`core.alternateRefsCommand=true`**: for a repository with an alternate, git
  runs this command to ask for the alternate's branch tips, also with hooks off.
  The value is the program `true`, which prints nothing, so there are none. An
  empty value works too, and prints errors.

`git` in the argument is a bare name. git's own exec path finds it (above), and
it is then the same installation; the configured absolute path would need
quoting for the shell.
Keys and values hold only letters, digits, `.`, `/` and `-`, which a test pins,
so nothing in the command needs quoting; git quotes the repository path behind
it.

**Which pushes get it.** `Transports` accepts two forms, `https://<host>/...`
and `file:///<absolute path>`, and refuses everything else before a process
starts. The check now says which of the two it accepted, and `push` matches on
that, so a third transport does not compile before somebody decides. For
`https://` the push has the arguments it had before.

### What the configuration of a receiving repository can name

Read from the keys that `git help --config` of 2.56.1 lists:

| Key | On this path | Now |
|---|---|---|
| `core.hooksPath`, files in `hooks/` | yes | closed |
| `hook.<name>.command` | yes | closed from git 2.55 on; 2.54.x is a known limit |
| `proc-receive` hook, with `receive.procReceiveRefs` | yes, from `hooks/`; as `hook.<name>.command` it did not run | closed; git then fails the push, as it does without the hook |
| `core.alternateRefsCommand` | yes, with an alternate | closed |
| `gc.recentObjectsHook`, `pre-auto-gc` | yes, through the auto gc | closed |
| `push-to-checkout` hook, `core.fsmonitor`, `filter.<driver>.smudge` | when a push updates a working tree | closed |
| `remote.<name>.uploadpack` | yes, in a partial clone that lacks a delta base | known limit |
| `gpg.program` | for a signed push only (git's documentation); the adapter sends none | not reached |
| `core.sshCommand`, `core.gitProxy`, `core.askPass`, `credential.helper`, `core.pager`, `pager.*`, `alias.*`, `diff.external`, `uploadpack.packObjectsHook`, `remote.<name>.receivepack` | planted, none ran on a push, an `ls-remote` or a `fetch` | nothing to do |
| editors, merge, diff, mail, manual, browser and GUI tools, trailers | belong to commands a push does not start (by reading) | nothing to do |

## Consequences

- A build's push runs no hook of the case repository, starts no gc there and
  writes no working tree, up to the limits below. Each test has a premise that
  runs the same push without the argument and shows that the command ran
  (`receive::` and
  `case_repository::update_instead_behind_a_home_include_writes_no_working_tree`).
- **A hook that would refuse the push is no longer asked**, so the push lands.
  Intended: the case repository is the operator's own, and a build creates only
  the two branches of the case.
- **A case repository with `receive.procReceiveRefs` on `refs/heads` cannot
  take a build's push.** git wants the `proc-receive` hook for it and finds
  none.
- **A case repository that only builds push to is no longer repacked by
  them.** Any other git command there that runs the auto gc still does it. In
  return the build's own push no longer starts the gc that made the case rule
  repeat its walk (ADR-117). The repeated walk stays, for a gc that something
  else started.
- The rule of ADR-131 stays as it is, as the first line: it refuses such a case
  before its first fetch and says why, where the push would only fail.
- Every other caller that pushes over `file://` gets the settings too, the
  tests of this repository among them.

Known limits:

- **git 2.54.x still runs hooks defined by `hook.<name>.command`**, since that
  release line has such hooks and no switch per event (measured with 2.54.0 and
  2.54.1). It needs a hook defined in the case's own configuration. Hooks in
  files are off there too. The remedy is another git version.
- **A partial clone fetches missing objects** with the program that
  `remote.<name>.uploadpack` names. The case rule refuses partial clones.
- **A later git can add a hook event or another command to this path.** The
  tests cannot see a new one. The table above says what was read, and on which
  version.
- A package of git without a `git` in its exec path would find the one in
  `/usr/bin` or `/bin`, and without one there the push fails (by reading).

## Alternatives considered

- **Refuse a case repository with active hooks.** The rule would have the blind
  spots that ADR-131 lists (`~/../`, `/proc/self`, a change after the read),
  would refuse an ordinary clone that sets `core.hooksPath` for its own work,
  and is asked only by the case commands, while the gap is in every push of
  `GitCli`. Rejected.
- **Pass the option for every remote**, the form ADR-131 rejected: over HTTPS
  it has no effect but a warning, and over SSH a restricted server refuses it
  (above). A server's hooks are the server's. Rejected.
- **A configuration file of our own through `GIT_CONFIG_GLOBAL`**, which the
  receiving side inherits: the repository's own `core.hooksPath` wins over it
  (measured). Rejected.
- **`GIT_CONFIG_COUNT=<n> git-receive-pack` as the command**: works today,
  because git removes the count and leaves the pairs in the environment. It
  rests on that leftover, and would apply settings meant for the sending side,
  such as `transfer.fsckObjects`, to the receiving one. Rejected.
- **Close git 2.54.x as well**, by reading every hook name from the receiving
  repository before each push, or by refusing `file://` pushes on that line.
  The first has the blind spots of a rule that reads the configuration, and the
  second stops the tests of this repository there. Rejected.
