# ADR-119: The case build command

- Status: proposed
- Date: 2026-12-22

#359, part 2 of 3. `boneli case build` builds the benchmark cases of a
directory with the installed program. Until now the only way was
`bench::build_cases`, an ignored test of `boneli-acceptance` (ADR-100
D11). Part 1 moved the two rules both roots need into library crates;
part 3 adds the round command and its decisions to this ADR.

Replaces the entry of ADR-100 D11 (the test, its variables and its work
directory); what a build does to a case (ADR-100 D6) and the rule on case
repositories (ADR-100 D11, ADR-113, ADR-117) stay as they are.

## Context

The by-hand build ran from a checkout with a toolchain, on a second
wiring of the same adapters `boneli debug` opens: its own store without
an image policy, its own host overrides, its own egress. So the cases of
a benchmark were built on a configuration no run uses. A command on the
program's own configuration removes that, and raises one question the
test never had. The test's rules keep a private case out of "this
repository", which is the checkout the test runs in. An installed program
runs in no checkout, and what must stay out is still the same: a private
ticket, a hidden test or a failure text staged by `git add -A` in a
public clone, or two case branches pushed into one.

What goes wrong is lopsided. A legitimate directory refused costs the
operator another path; a private case in a public repository cannot be
taken back.

## Decision

### D1. One wiring in `boneli-cli`, over the ports

- `rigs::CliCaseRigs` is the one implementation of `CaseRigs` on real
  adapters. It takes the ports `boneli debug` takes (`Replica`,
  `Sessions`, `Evidence`, `Clock`, `Git`, `Verifiers`), so the in-memory
  tests run it with a fault at every port call and not a stand-in.
- `case_build` is the loop over the cases; `case_build::wire` opens the
  adapters, with the image policy, the shim, the egress and the host
  overrides of the program's configuration (ADR-093, ADR-110).
- The agent of a rig comes from the command (`RigAgents`). A build passes
  `NoAgent`, whose jobs fail without a call, since a build asks none
  (ADR-100 D6). The forge is the in-memory one.
- Each case has a git adapter on a root of its own in the process's work
  directory, with `file://` and HTTPS and no credentials. The transport is
  wider than the cases need, because a rule and not the transport refuses
  a forge's URL: the rule runs before the adapter is asked for anything.
- `boneli-acceptance` loses its copy: the root, the rigs, the lines, the
  report and the by-hand test.

### D2. `case build`: its form, output and exit codes

`boneli case build --config <file> --cases <dir> --out <dir> [--case <id>]`
builds every case of the set in ascending id order, or the one named.
There is no `--dry-run`: a build calls no model and touches no forge, and
its only effect outside its own directories is two new local branches per
case.

- **Standard output** has one line per case and step, the counts and the
  report's file name. The lines come from a type of enums and numbers
  (`BuildLine`), so none can hold an id, a path, a commit or a text.
- **The private report** `<out>/build-<n>.txt` (a new file, mode 0600, `n`
  one above the highest there by number) maps each ordinal to its case and
  holds the failure texts, each on one line with every control character
  escaped, since a workload wrote some of them.
- **The log** on standard error names no case, but it holds host paths and
  pod ids, so it is not for publishing.
- **Exit codes**, as ADR-114 D9 uses them: 0 when every selected case is
  built or already was, the report is stored and nothing is left; 1 when a
  case ended any other way, or the report or a cleanup failed; 2 when
  nothing ran: the command line, the configuration, a directory rule, the
  case set's listing, a `--case` the set lacks, or the host's start. An
  empty set is done: 0.
- A case that fails ends itself and never the ones after it.

### D3. What "this repository" is for an installed program

Both of the following, and a case repository, `--cases` and `--out` are
each held to both:

1. **The checkout the program was built from**: the package directory
   compiled in (`CARGO_MANIFEST_DIR`), when it exists and git resolves a
   working tree there. Every working tree of that repository counts, its
   git directories (ADR-113) and the running program's directory, which is
   its build's output. The root is derived through git, since the package
   directory is a subdirectory of it. A released binary's build path does
   not exist on an operator's host, and then this part says nothing.
2. **Any clone of this project**: a repository that has the object of one
   of the project's root commits, on a ref or not. It is asked of each case
   repository, and of the working tree, if any, that `--cases` or `--out`
   lies in.

The project has two histories: `main` with every branch made from it, and
the branch `ledger`, which shares no commit with them. A clone of one
branch (`git clone --single-branch --branch ledger`) has the objects of
that branch only, so the rule asks for both roots. The list
(`ROOT_COMMITS`) is the whole output of this command on 2026-12-23, with
all six branches of the remote fetched:

```
$ git rev-list --max-parents=0 --remotes=origin
76ff5dd4d9e328918794193a1906ae32b03dbb01
ef1af3178e71d6be9ad78b7a17741188f19507cf
```

The first is the root of `ledger`, the second of the other five. So a full
clone of any of these branches has the object of a listed root. CI checks
out one commit, where that command prints another one, so no test there
can check the list; `root_commits_are_this_projects` compares it with the
remote's branches where the history is there and otherwise checks only its
form. The rule takes the roots as a parameter, and its tests use a small
repository's own.

The object is asked for and not a ref's history, because a history needs
no ref: `git init`, a fetch of this project and `git checkout FETCH_HEAD`
give a full working tree of it and an empty `for-each-ref`, and
`git replace --graft` cuts a ref's history short of the root while every
object stays. Both are clones that a `git push` would publish from.

git is asked three questions, in this order, each in the plain environment
of the case repository rule (no inherited `GIT_*`, no user or system
configuration, and a home, `/dev/null/home`, that cannot exist: without
one git dies on a `~/` path in the repository's own configuration, such as
`core.hooksPath` or `include.path`, and the user's own would be read
through it):

1. `rev-parse --is-shallow-repository`. Anything but `false` refuses: a
   shallow repository may lack the roots because its history was cut, and
   git answers for it as for a foreign one. The refusal is one of its own
   and says to complete the history (`git fetch --unshallow`).
2. `config --get-regexp` for a remote that promises objects
   (`remote.<name>.promisor`, `partialclonefilter`,
   `extensions.partialClone`). One found refuses. The usual filters keep
   every commit, but `--filter=object:type=tree` leaves them out (tried
   with git 2.56.1), and then a missing root says nothing. It is asked
   before the lookup, so the lookup never makes git fetch the object from
   that remote, also with a git too old for `GIT_NO_LAZY_FETCH`, which is
   set as well.
3. `cat-file --batch-check` with the roots' ids, with replace refs
   switched off. `<root> commit <size>` for one of them is a clone. "Not a
   clone" is one answer only: the whole output is `<root> missing` for
   each, nothing is on standard error and git succeeded.

Anything else (git not started, killed, a warning, another text) refuses.
A warning may be harmless, such as the one git 2.56.1 prints for the
deprecated key `core.fsyncObjectFiles`, but telling a harmless one from
"I skipped an object" means reading git's prose. git's text is not in the
refusal, which must not hold a value; `docs/cases.md` gives the commands
that show it.
The same holds for the checkout of item 1: when git fails there for
another reason than that there is no repository, the command ends with 2.
That checkout itself is never asked these questions, so a program built
from a shallow checkout, as CI's is, runs.

The git directories of item 1 are now asked for in the plain environment
too: an exported `GIT_DIR` named another repository there and took the
checkout's own out of the rule. This replaces "`GIT_DIR` included" in
ADR-100 D11, whose by-hand test is gone.

**What this costs.** A private repository that ever fetched this project,
to compare or to copy from, has a root commit and is refused, even after
the remote is removed, until its unreachable objects are pruned. A
shallow case repository or private repository has to be completed first,
and a partial clone replaced by a full one, whatever project they are of.
One for which git prints a warning is refused until the warning's cause is
gone. Each refusal is before any fetch and any pod, and the operator can
act on it: the refusal or `docs/cases.md` says how. A program whose build
checkout is there but unreadable for the user, or owned by another one,
ends every `case build` with 2, since item 1 cannot be told.

The process's working directory is never read. An operator may well stand
in the private repository that holds the case set, and a case set in such
a repository stays allowed.

A refusal of a directory names the flag and the rule; a refusal of a case
repository is one of the fixed names of `CaseRepoRule` in the printed
line. Neither holds a value.

**Known limit.** A repository without one of the listed root commits is not
recognised as this project's: a copy of its files without the history, a
history rewritten from the root on, or a clone of a single branch that got
a new root of its own after the list was made. Such a branch needs its
root added to `ROOT_COMMITS`. Neither is one whose store is damaged so
that git misses objects and says nothing (a pack whose index is gone). A directory in a bare clone's own directory lies in no working
tree, so it is not asked either; no `git add` stages from there.

## Consequences

- Private cases are built on the configuration a debug run uses, image
  policy included: an operator whose policy requires signatures gets them
  checked for a case's images as well.
- The image store is the configuration's, shared with the other commands
  under its budget, not a store per work directory.
- The variables `BONELI_BENCH_CASES`, `BONELI_BENCH_WORK` and
  `BONELI_BENCH_CASE` are gone, and the reports of earlier builds stay
  where they were: `--out` numbers its own.
- Three more git processes per case repository, and a few at the start for
  the checkout and the two directories.
- What stays in the program's work directory at the end is something left
  behind (D2): `case build` removes its process directory before it gives
  its exit code, and ends with 1 and a `work.kept` line in the log when
  that fails.
- An operator who keeps a case set inside a full clone of this project,
  ignored by git, is refused. That is meant: an ignore rule is one edit
  away from a stage.
- `boneli-cli` depends on `boneli-cases-toml`, a workspace member; no
  external crate is added.

## Alternatives considered

- **Compare the remote's URL** to tell a clone. A clone of a clone, a
  renamed or removed remote or a fork has another URL or none, so clones
  would pass. That a private repository may name this one as a remote for
  reading is no argument for the root commits: once it has fetched, it is
  refused by that as well (see the costs in D3).
- **Ask the history of the refs** (`git for-each-ref --contains <root>`).
  The first form of this rule. A fetch without a ref and a graft pass it.
- **Compare the root tree or a marker file.** Files are copied and edited;
  a root commit's object is in every full clone of a branch.
- **Refuse every directory inside any git working tree.** It would refuse
  the private repository that holds the operator's case set, which is
  where a case set belongs.
- **Judge the process's working directory.** It says where the operator
  stands and not where a case goes.
- **Keep the by-hand test beside the command.** Two wirings of one job
  drift, and the tested one would not be the one used.

## Accept when

`case_build::builds_the_synthetic_set` passes in `oci-acceptance` on x86_64
and arm64, and part 3 adds its decisions.
