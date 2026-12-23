# ADR-119: The benchmark commands: case build and bench

- Status: accepted
- Date: 2026-12-23

#359. `boneli case build` builds the benchmark cases of a directory with
the installed program (D1 to D3), and `boneli bench` runs a round over
them (D4 to D8). Until now the only way to build was
`bench::build_cases`, an ignored test of `boneli-acceptance` (ADR-100
D11), and no way ran a round over a private set. Part 1 moved the two
rules both roots need into library crates, part 2 added the build and
part 3 the round.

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
configuration, and a home, `/proc/no-home`, that cannot exist: without
one git dies on a `~/` path in the repository's own configuration, such as
`core.hooksPath` or `include.path`, and the user's own would be read
through it. A home beneath a file, such as `/dev/null/home`, is not
enough: `includeIf "gitdir:~/..."` resolves the path, and git ends on the
"Not a directory" it gets there, where a missing name in `/proc`, in which
nobody can make one, is only a condition that does not hold):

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

### D4. `bench`: its form and the round file

`boneli bench --config <file> --cases <dir> --round <file> --out <dir>
[--dry-run]` runs one round of ADR-100 D8 to D10 over a built case set on
the wiring of D1. The rules on directories and case repositories are
D3's, asked again: a set may have moved since its build.

What a round is lies in a file and not in flags, since two rounds are
comparable only when all of it is the same, and the file is copied beside
the round's results. It is TOML, read under the operator file rules
(`config::read_operator_file`). A refusal names every wrong key at once
and no value.

| Key | Rule | Why, and where a number comes from |
| --- | --- | --- |
| the file | at most 4,096 B | the file with every key at its widest is 438 B, so 3,658 B are left for comments; the same cap as the run file of the onboarding benchmark (ADR-078). `round_file_bounds_match_the_adr` measures it. A smaller cap costs comments first; a larger one only lets a wrong file be read further before it is refused |
| `format` | 1 | |
| `label` | 1 to 64 bytes, printable ASCII without `\` | `MAX_ROUND_NAME` is 64: the aggregate cuts a longer name and escapes other bytes, so two labels could print alike |
| `model` | a full id, at most 64 bytes, not `none` | D8. The model id rule allows 128 bytes, the aggregate prints 64; `none` is what a control prints as its model |
| `cutoff` | `"YYYY-MM-DD"` or `"none"` | a string, since the TOML subset has no dates (ADR-011). Without a default: without a cutoff every real case of set A is excluded (ADR-100 D8), and the operator should have said so |
| `controls` | optional; `decoy`, `questions`, each at most once | there are two; the oracle always runs, since a measured round needs its calibration |
| `[budget] cost_micro_usd`, `duration_ms` | 1 to 9,223,372,036,854,775,807 | one case, as in ADR-114 D6. The largest is the largest TOML integer. 0 is refused here because `Run::new` would refuse it in the middle of a round |
| `[budget] max_round_cost_micro_usd` | 1 to 9,223,372,036,854,775,807, and not below one case's cost cap and one job's cap together | the whole round, D5. Without a default: only the operator knows what a round may cost. Below that sum not even one case could start |
| `[patch] max_changed_files`, `max_changed_lines`, `max_changed_bytes` | optional; 1 to 324, 4,294,967,295 and 4,294,967,295; 25, 1,000 and 42,000 when left out | the bounds and defaults of `[debug.patch]`, read by the same function |

### D5. The order of a round, and its limit

Each step refuses before the next one costs anything:

1. everything that can be read: the configuration, the round file, the
   case set, `--out`; for a round that pays, also `[agent.claude_code]`,
   the claude binary, the playbooks and the token. Exit 2.
2. the line that says what the listed cases could cost at most;
3. the oracle round, whose calibration says which cases count (ADR-100
   D9);
4. the worst case of the calibrated cases against the round's limit;
5. the controls the file asks for;
6. the measured round.

With `c` calibrated cases the worst case is `c x (cost_micro_usd +
max_job_cost_micro_usd)`. The round starts when that is at most
`max_round_cost_micro_usd`; equal starts. The product is computed in 128
bits: 10,000 cases, the most a set holds, with both caps at their largest
give 184,467,440,737,095,516,140,000, which 64 bits do not hold, and a
product that wrapped would pass the check. The bound holds because a run
starts a job only while it has spent less than its cost cap (ADR-114 D6),
so it spends less than that plus its last job, and because each case is
paid for once: a case is tried again only when its rig did not open, which
is before any job.

- **One model turn per case can go beyond it.** claude checks its own cap
  between turns, so a job can pass `max_job_cost_micro_usd` by the turn it
  is in. The printed line, `--help` and `docs/bench.md` say so. Nothing on
  our side can end a turn that is already being answered.
- **A round that runs is never cut.** Half a round compares with nothing,
  so a limit checked on the way would spend money for no result.
- **The number of listed cases refuses nothing.** Some of them may be
  unbuilt, stale, over the round's patch limits or not held by the oracle,
  so a refusal there would turn away rounds the limit allows. It is
  printed before the oracle round, which costs no money but time, so the
  operator can end the command there.
- `c` counts a case the cutoff or a probe record excludes later as well.
  That errs on the high side: such a round may be refused although it
  would cost less.

The measured round does not start, and the command ends with 1, when no
case is calibrated, when the worst case is above the limit, or when a
control did not hold: the decoy's fix hit, the questions control hit
anything, or a control scored no case. Then the scoring is wrong, or shown
by nothing, and a paid number would mean nothing. It does not start either
after an earlier round that ended with an error, left something behind or
met a refused repository (D7).

A measured round that scored no case (every one excluded, by the cutoff or
because no rig opened) measured nothing: a line says so and the command
ends with 1. One that ends early prints no aggregate and ends with 1; the
cases it finished were paid for, so `scores.txt` holds them (D6).

`--dry-run` ends after step 5. It reads no token, needs no
`[agent.claude_code]` and opens no session to the model's API; where that
table is present, only its job cap is used, for step 4. Above the limit it
still runs the controls, since it costs no money and is there to find
everything, and ends with 1. A built case the oracle does not hold gives 1
as well: the dry run is what checks a set. In a paid round it is one
excluded case.

Exit codes: 0 every round asked for ran to its end, every private file is
stored and nothing is left behind, and the measured round scored a case
and is a measurement (D7, D8), whatever was excluded or missed; 1 one of
these did not hold; 2 nothing ran. A failure on the runner's side after a
model answered (the evidence store, a verifier) is a miss of that case and
gives 0, as ADR-100 D8 has it: the `end` and `unscorable` lines of
`scores.txt` show it. `bench_fault_at_every_port_call_leaves_nothing` pins
the code for a fault at each port call of a round of two cases.

### D6. What is public and what is private

Standard output holds enums, numbers, the round's label and the model:
the aggregates (`RoundAggregate::render`) and the lines of `bench_lines`,
with a case by its ordinal. Everything else goes to a new directory
`<out>/round-<n>` (mode 0700, `n` one above the highest there): the copy
of the round file, `scores.txt` (mode 0600), which maps each ordinal to
its case and holds its end, marks, run, failure text and playbooks, and
for each job its charge and every model id claude reported, and one run
store per agent. The ordinal is the case's place in the listing at the
start, in every line of the run; a case that turns up later has 0. A round
that ends early still writes the cases it finished, and the jobs of the
one it did not.

One store per agent, because the log and the evidence of a control hold
the hidden answers. In one store they would lie beside the measured runs
that an operator opens to read what the agent did. The run store of
`boneli debug` (`store.root`) is never touched, so no benchmark run can
be taken for a customer's.

### D7. git

A round reads case repositories and nothing else: its git port refuses
every URL that is not `file:///` and every push. `DebugTicket` pushes only
through a delivery, and a round's forge is the in-memory one, so a push
that arrives here is a mistake in the wiring.

The rule on a case's repository (D3) is asked before the start, where a
refusal ends the command with 2, and again before each fetch, since a
repository can change while a round runs. A refusal there is told with the
case's number and the rule, no later round starts and the command ends
with 1. The round it falls in may still print its aggregate, with that case
excluded or missed; a line beside it says that it is no measurement.

Each case has a git root of its own, removed when its rig closes. A
measured case makes 13 fetches of depth 1 (3 by `RunBench`, 1 for the
prepare, 4 for the jobs, 5 by the verifier and the scoring; counted by
reading the code). One such store takes 131,097,784 B for Cal.diy,
184,518,797 B for Twenty and 52,067,388 B for Documenso at the commits in
`replicas/` (measured on 2026-12-23), so a case of Cal.diy leaves 13 x
131,097,784 = 1,704,271,192 B, and 100 of them kept to the end would hold
170 GB. The root of a case that waits for `RunBench`'s one more try stays,
since that try uses the checkouts made before the first.

### D8. The model of a round

The round file names a full id, never an alias such as `haiku`: an alias
moves, and the cutoff belongs to one model. It takes the place of the
configuration's `model`. The id goes to `--model`, to the aggregate and to
a check of every job: `modelUsage` must hold exactly this one id and no
other, the rule of the contamination probe (`only_model`; ADR-115, D6).

claude can go on under another model by itself, after a refusal or when
the model is not available, and then both ids stand in `modelUsage`. So the
jobs of a round run, as the probe job does and an ordinary run's do not,
with `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1` and
`CLAUDE_CODE_NO_MODEL_FALLBACK=1` (`ClaudeCodeConfig::one_model`), both
found by a string search in the pinned 2.1.332; no fallback was provoked.
An ordinary run keeps claude's own behaviour: there an answer from another
model is worth more than none. That a job on one model reports that model
alone was seen once on the real API: the probe job of #360 on 2026-12-23,
the pinned claude 2.1.332 with `--model claude-haiku-5-5` and both
switches, three turns, `modelUsage` with that one id.

At the first job that reports another id, or that succeeds and reports
none, every later job fails before its pod opens, no measured aggregate is
printed and the command ends with 1, since a number under a wrong model's
name is worse than none. When no job of that case names the round's id,
as under an alias, `RunBench` ends the round there as well
(`RunBenchError::UnreportedModel`; ADR-115, D6): no rig is opened for a
later case, and `scores.txt` has the case as not finished, with its jobs.
When the round's id stands beside another, the later cases are walked with
no paid job. A job that failed may report none: claude gives
`modelUsage` with its result, and a job ended at its `wall_ms` has no
result. The ids of every job are in `scores.txt`, so a mismatch is read
there and not paid for twice.

A job the API did not serve (an outage, a usage limit) is a miss under
ADR-100 D8 and would read as a weak agent. The command counts the runs with
such a job, says so in a line of its own and ends with 1; the aggregate is
printed, and that line says why it is no measurement. A failed job counts
as one when

- no model answered it: its transcript holds no message of a model and its
  result no usage, or claude never started; or
- its result names an HTTP status in `api_error_status` other than 400 and
  413. Those two refuse the request itself, above all a conversation that
  outgrew the model's context, which ADR-053 T10 measured as a 400, and
  that is how the agent ended.

Every other failed job is the agent's own result, a miss with exit 0: a job
that ran into its `wall_ms`, its turns, its cost cap or its output cap
after a model had answered. An empty usage alone shows nothing, since every
job without a result has one.

**Known limit.** After a model's first answer these cannot be told from a
job that failed by itself, and count as misses: an API failure whose result
names no HTTP status, such as a lost connection; an API that stays silent
until `wall_ms`; and a 400 for a reason other than the request's size. That
claude 2.1.332 names the status of an outage or a usage limit after its
first turns is read from its strings and was not provoked.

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
- A round takes the time of its oracle round and controls before the first
  paid job, every time. A calibration is not kept between rounds: it holds
  for one host and one state of the set (`docs/bench.md`).
- A private run directory per round is never removed by the program: the
  operator deletes it.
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
- **A limit that refuses on the listed cases** or that ends a running
  round: see D5.
- **Take the measured agent's job caps from the round file too.** They are
  the configuration's in every command; two places for one cap would let a
  round measure an agent no `debug` run uses.
- **One run store per command**, with the agent's name in each run: see D6.
- **Keep the by-hand test beside the command.** Two wirings of one job
  drift, and the tested one would not be the one used.

## Accept when

`case_build::builds_the_synthetic_set`, `bench::dry_run_scores_and_controls`
and `bench::measured_round_on_the_fake_api` pass in `oci-acceptance` on
x86_64 and arm64.
