# The bench harness: rounds, scoring and the aggregate

The benchmark (ARCHITECTURE "Benchmark", ADR-100) runs the debugger over
built cases (`docs/cases.md`) and scores each run against the case's
hidden part. This document is what a round does, what it counts and what
it prints, as `boneli_app::RunBench` (#16 part 5, ADR-100 D8 to D10)
implements it. `RunBench` runs in the replay corpus
(`boneli_replay_check::bench_app`) and behind `boneli bench` (ADR-119,
"Running a round" below), which `boneli-cli`'s host tests run on the real
verifier and pods over a synthetic case set
(`bench::dry_run_scores_and_controls` with the three controls and scripted
measured rounds, `bench::measured_round_on_the_fake_api` with the pinned
claude). The set itself is built by `boneli case build`, `docs/cases.md`,
"Building a case set".

## Running a round

```sh
systemd-run --user --scope -q -p Delegate=yes \
  boneli bench --config <file> --cases <dir> --round <file> --out <dir> [--dry-run]
```

`--config` is the configuration of `boneli debug` ([`cli.md`](cli.md)):
`[store]`, `[images]`, `[sandbox]`, `[egress]` and, for a round that pays,
`[agent.claude_code]` with its token, its playbooks and a limit per job.
`--cases` is a set `boneli case build` built, and `--out` a private
directory (mode 0700) under the same rules as there (`docs/cases.md`,
"Building a case set"). `--round` is the round file, owned by you and
writable by nobody else, in the operator file rules of the configuration:

```toml
format = 1
label = "smoke"
model = "<full model id>"
cutoff = "none"
controls = ["decoy", "questions"]

[budget]
cost_micro_usd = 100000              # one case
duration_ms = 1800000                # one case
max_round_cost_micro_usd = 450000    # the whole round

[patch]                              # may be left out
max_changed_files = 25
max_changed_lines = 1000
max_changed_bytes = 42000
```

| Key | Meaning |
| --- | --- |
| `label` | names the round in its results: 1 to 64 printable ASCII characters without `\`. It is printed, so it names no case |
| `model` | the full id of the model under measurement, not an alias such as `haiku`; it wins over the configuration's model |
| `cutoff` | the last day of the model's training data, `"YYYY-MM-DD"`, or `"none"`, which excludes every case of set A |
| `controls` | which controls run beside the oracle, or none |
| `[budget]` | the caps of one case, and of the whole round |
| `[patch]` | the size limits of a fix; the values shown are the defaults |

Bounds and reasons: ADR-119 D4. A wrong file ends the command with 2 and
names every wrong key, never a value.

The command runs, in this order, and each step may be the last:

1. the oracle round, which gives the calibration;
2. the cost check: the calibrated cases times (`cost_micro_usd` plus the
   configuration's `max_job_cost_micro_usd`) against
   `max_round_cost_micro_usd`. Equal starts;
3. the controls of the file: the decoy's fix must hit nowhere and the
   questions control nothing at all, else the scoring is wrong;
4. the measured round, the only step that pays.

**What a round can cost.** At most the worst case the command prints, plus
up to one model turn per case, because claude checks its own cap between
two turns and not within one. The limit is checked once, before the first
paid job; a round that runs is never cut, since half a round compares with
nothing. The first line gives the same product for every listed case, so
you can stop there before the oracle round takes its time.

```
bench: 100 cases listed: at most 15000000 of 5000000 µUSD: too much unless at most 33 are calibrated
bench: worst case: 3 calibrated cases, 450000 of 450000 µUSD, plus up to one model turn per case: within the limit
```

**`--dry-run`** ends before the measured round. It costs no money, needs
no token, no playbooks and no `[agent.claude_code]`, and opens no session
to the model's API. Run it after every build of a set and before every
paid round: with the job cap in the configuration, a dry run that ends
with 0 says that the same files on the same set pass the calibration, the
cost check and the controls. Without a job cap the cost check is reported
as not made.

**Reading the output.** Standard output holds the aggregate of each round
(below) and lines that begin with `bench:`. It names no case, path or
commit, so it may be published; the log on standard error may not. The
private files are in a new directory `round-<n>` in `--out`:

- `round.toml`, the copy of the round file;
- `scores.txt`: per agent and case, the case id, how the run ended, the
  four marks, its run id, cost, duration and the text of a failure, and
  for each paid job its charge and every model claude reported. The number
  of a case is its place in the listing at the start; 0 is one that turned
  up later. A round that ended early still has the cases it finished and
  the jobs it paid for;
- `oracle/`, `decoy/`, `questions/` and `measured/`, one run store each.
  The first three hold the hidden answers. Read the agent's work in
  `measured/` alone, and give nobody the others.

Nothing removes such a directory but you.

| Exit code | Meaning |
| --- | --- |
| 0 | every round asked for ran to its end, every private file is stored and nothing is left behind. An excluded case or a miss is a result and no failure |
| 1 | no case is calibrated; the worst case is above the limit; a control did not hold; a job was not answered by the round's model alone; no model answered a run, or its API failed; the measured round scored no case; a repository was refused while a round ran; a round ended early; a file was not stored or something was left behind; in a dry run also a built case the oracle does not hold |
| 2 | nothing ran: the command line, the configuration, the round file, a directory, the case set, the token, the playbooks or the host was refused |

Three things make an aggregate no measurement. The command says which, and
ends with 1:

- **Another model.** Every job must report exactly the round's model id. A
  job that reports another one beside it, or that succeeds and reports
  none, ends the paid work: no later job starts and no measured aggregate
  is printed. A case that never ran under the round's id, as under an
  alias, ends the round itself (`the round failed: the agent's model`).
  `scores.txt` has the ids of every job.
- **No model.** A run with a job no model answered, or whose API failed
  with an HTTP status (an outage, a usage limit), scores as a miss and
  makes the agent look weaker than it is. These runs are counted. A job
  that ended at a cap of its own after a model answered (`wall_ms`, turns,
  cost, output, the model's context) is a miss like any other and gives 0.
  An API failure without a status after the first answer, such as a lost
  connection or an API that is silent until `wall_ms`, cannot be told from
  that and counts as such a miss: look at the `end` lines of a surprising
  round.
- **A refused repository.** One that was accepted at the start and turned
  into a clone of this project, or an incomplete one, while a round ran.
  The aggregate beside the refusal lacks that case.

## A round

A round (`Round`) is one agent, one model name, one budget and one set of
patch limits over every case of the set, in ascending id order. Its
agent (`RoundAgent`) is one of:

| Agent | What it answers |
| --- | --- |
| `measured` | the agent under measurement, as the root builds it |
| `oracle` | the case's own answers: the oracle as its test, one citation of each truth span's first line as the base holds it, and the original fix with the oracle |
| `decoy` | the oracle's answers, but a fix that only appends a line end to the first truth span's file (with the oracle): its fix must fail |
| `questions` | triage asks one question, so the run ends `NeedsInformation` |

The three controls get their answers (`ControlAnswers`) from the hidden
part through `oracle_answers`, `decoy_answers` and `questions_answers`,
the only functions that make them; the rig's root builds the control
agent from them. A measured round opens every rig without them.

An oracle round gives the calibration (`RoundReport::calibration`): the
cases it scored a hit on all four marks, each at the stamp it was read
with. A measured round takes that calibration and counts only those
cases at those stamps; a measured round without one counts no case.
Before every measured round the oracle round runs over the same cases on
the same host. The types hold the cases and their stamps: a calibration
comes only from an oracle round's own report, whose fields are private
(read through `aggregate()` and `cases()`), so no root can rewrite the
results it was made from. The host and the order in time are the root's
duty: a calibration names neither, so the root runs the oracle round
first, on the measured round's host, and hands its calibration to that
round alone. `boneli bench` does so in every call and keeps none for the
next one.

## Each case

For each case `RunBench`:

1. reads it through `Cases::read`. A stale case (a source changed since
   its build) is excluded and nothing of it runs; any other read error
   ends the round. A case without a build record is excluded.
2. in a measured round only: a set-A case counts only when it is a real
   case whose fix landed after the round's cutoff (on the cutoff day, an
   injected set-A case and a round without a cutoff exclude it); a case
   that a probe record of the round's model hit is excluded; a case the
   calibration does not hold at its current stamp is excluded.
3. fetches the build record's base and fixed commits, makes the oracle's
   diff on the base and scans the visible text again by the leakage
   rules (ADR-100 D3, D4), against canaries made from those commits. A
   finding ends the round; it is for the case's author and is never
   printed by the round (`RunBenchError::Leak` withholds it).
4. judges the original fix alone by every rule of the round's patch
   limits, and the fix with the oracle by their three size limits only,
   as `BuildCase` does: over either, the case is excluded.
5. opens the case's rig on the base (the root sees the visible part, the
   case repository and the replica configuration, `CaseView`). A rig
   that fails to open on the case's side (origin `Workload`) excludes
   the case as broken; one that fails on the runner's side (`Host`) is
   tried once more after the last case, and failing on the runner's
   side again, the case is void.
6. runs `DebugTicket` with the rig's agent, verifier and forge on a
   request made from the visible part alone (`debug_request`). The
   ticket's key is `CASE-<n>`, the case's position in the round from 1
   (`neutral_key`), not the case id.
7. scores the run from its stored run log (`EventStore::load`), then
   closes the rig. The rig is closed once on every path that opened it.
   In a measured round, a rig whose agent reports models but not the
   round's then ends the round (`UnreportedModel`, ADR-115 D6).

The build record (`built.toml`) is a cache that is not authenticated
(ADR-100 D5): the round trusts its commits. Step 3 makes every canary
from them again and step 4 judges them again, so an edited record that
names a fix the policy refuses is excluded, but a record that names
other commits the rules pass is run as written.

## Exclusions

| Name | Meaning |
| --- | --- |
| `stale` | a source changed since the build |
| `not-built` | no build record |
| `before-cutoff` | set A, and the fix did not land after the measured model's cutoff (or the round names none) |
| `contaminated` | a probe record of the round's model, by its exact id, hit the case (`docs/cases.md`, "Probing a case set by hand") |
| `uncalibrated` | the oracle round did not score a hit on all four marks of the case at its current stamp, or the round has no calibration |
| `over-limits` | the original fix is over the round's patch limits, or the fix with the oracle over their size limits |
| `broken` | the rig failed to open on the case's side |
| `void` | the rig failed to open on the runner's side twice |

The table is in the order a case is judged and the classes are printed: a
case that meets two is counted under the earlier one (`Exclusion::ALL`).
A case without a build record cannot be stale, and a case is `broken` or
`void` by its rig's last failure, so neither of those pairs meets.

An excluded case is not part of any rate: every rate is over the scored
cases. A round in which every case is excluded scores `0 of 0` on every
metric.

## Metrics

Each scored case gets four marks, `hit`, `miss` or `unscorable`:

- **reproduction:** the run's reproduction gate passed on the base (the
  agent's test failed on an assertion there), and the same test passes on
  the fixed commit (the base with the original fix). The test must be one
  new regular file on the fixed commit, as the verifier requires of a
  test; one that cannot be (the original fix leaves a file at, above or
  beneath its path) is unscorable (`test-path`). Git refuses to create
  the test there, so scoring then places the test on the base and
  compares its path with the files the original fix adds or changes; any
  other refusal is `apply`, and so is a test that cannot be placed on the
  base either. The kind comes from paths and the error's variant, never
  from the error's text. Known limit, by reasoning and not by a run
  on the real verifier: a test that asserts a source file's text rather
  than the behaviour (that the file does not read as on the base) also
  fails on the base and passes on the fixed commit, when the original fix
  changes that text. It needs the text the fix changes, so the agent has
  found the place, and the mark then overstates its reproduction, not its
  localization; the fix mark is judged by the oracle and is not affected.
- **localization-file** and **localization-span:** some verified citation
  of the run names a truth span's file (byte for byte), and lies inside a
  span (its line from the span's start to its end, both included). A
  citation the verifier did not verify counts for neither.
- **fix:** the run delivered, and the agent's fix with the oracle added
  passes the fix gate with the oracle as the test. A delivered fix holds
  the run's own test; when that test sits at the oracle's path, the
  oracle replaces it and the fix is scored like any other. The file
  counts as the run's test only when it is the change the run's stored
  log gives (its reproduction test placed on the base: same path, same
  file), never by a guess from the diff. Any other file at, above or
  beneath the oracle's path, the oracle's own bytes included, is
  unscorable (`oracle-path`). The replacement never credits code that
  the oracle and the gate do not accept, and nothing the agent wrote at
  that path reaches the gates: a fix that needs its own test file there
  misses, and a hit needs the oracle to pass on the agent's code. It can
  turn a miss into a hit, since such a fix was `oracle-path` before this
  rule whatever its code did, and it can score a fix higher than the same
  fix with its test elsewhere, whose test may disturb the oracle; either
  way the mark is the gate's on the agent's code with the oracle. The
  oracle control is a case of
  this rule: its test is the oracle, at the oracle's path.

  | What the run wrote at the oracle's path | What becomes of it |
  | --- | --- |
  | its own test, one new regular file | replaced by the oracle, the fix scored |
  | any other file, executable or not | `oracle-path` |
  | its own test, made executable by the fix | fails the run's own fix gate, which requires the test unchanged: a miss |
  | a gitlink, or a symlink where the patch policy knows the path as a test's | refused by the run's patch gate: a miss |
  | a symlink the patch policy passes | `oracle-path` |
  | a file above or beneath the path, its own test there included | `oracle-path` |
  | a test that is no regular file, or a test patch of several files | refused by the verifier on the base: the run ends there, a miss of the reproduction and the fix |

A scoring call that fails (an evidence read, a git call, the verifier) is
`unscorable` (`call`), and so are all four marks when the store does not
give the run log back. A test or fix that does not apply is `apply`: the
git port's `Failed` does not say whether the patch or the host failed,
so the kind names neither; the other git errors name the runner's own
commit, checkout or branch and are `call`. Each kind comes from a typed
value alone, never from an error's text. An unscorable mark is not a hit,
so it counts as a miss in the rate; the aggregate counts each kind per
metric.

A run that ended early is scored on what it did: a job failure while the
fix was written still counts the reproduction and the localization it
reached, and misses the fix. A job failure is never a hit: every hit
needs events that only a step which succeeded appends, and a failed job
appends none. Whose a job failure is does not
change the mark: a failure on the runner's side counts as a miss of the
agent, and the run's end, counted by kind in the aggregate, shows how
many runs ended that way.

## The aggregate

`RoundAggregate::render` is the only text of a round that may be
published. It holds no case id, path, commit id or case text, only
counts and the round's own label, agent and model (each at most 64 bytes,
printable ASCII other than `\` as it is, every other byte as `\xHH`, and
`...` when cut). `RoundReport::cases()` lists each case id with its result
for the operator and is not published. For a round of two cases:

```
round round-1
agent measured
model model-x
cases 2 scored 2 excluded 0
excluded stale 0
...
excluded void 0
reproduction 2 of 2
localization-file 2 of 2
localization-span 2 of 2
fix 2 of 2
set A reproduction 1 of 1
...
category Code reproduction 2 of 2
...
unscorable reproduction call 0
...
end delivered 2
verified-citations median 1
cost median 4000 p90 4000 sum 8000 micro-usd
duration median 80 p90 80 sum 160 ms
contamination set A not measured
contamination set B not measured
contamination set C not measured
```

Every exclusion, set, category, metric and unscorable kind has a line,
zeros included; `end` lines name only the ends that occurred. Medians and
p90s are nearest ranks over the scored cases: the value at rank ⌈n/2⌉
and ⌈9n/10⌉ of the ascending list (n = 1: both the one value; n = 2:
the lower and the higher; n = 10: the 5th and the 9th); with no scored
case the lines read `verified-citations none`, `cost none` and
`duration none`. Sums saturate.

`contamination set <S>` counts, in a measured round, the built cases of
the set read, those with a probe record of the round's model and those
a record hit (`k hit of p probed of n cases`); `not measured` when no
case of the set has a record of the model, and always in a control
round.

## Cost

Per case that runs, `RunBench` makes 9 git calls to prepare it (10 for an
injected case), 2 more plus one read per distinct truth file for the
oracle's answers (3 more for the decoy's), and up to 9 git calls, 3
evidence reads, 1 run log load and 2 verifier calls to score it, on top
of the run itself (2 of the git calls and 1 read only when the fix holds
a file at the oracle's path, to place the logged test on the base; 1 more
git call and no reproduction check when git refuses the test on the
fixed commit, which places it on the base and reads its change there
instead of on the fixed commit). The two extras meet only when a host
failure refuses a test at the oracle's path, since a case whose fix
touches that path is not built; that case takes 10 git calls.
The two verifier calls are one reproduction check on
the fixed commit, made only when the run's reproduction gate passed, and
one fix gate, made only when the run delivered: on the replica verifier
one pod and one whole fix gate (up to 2,425.5 s on a Cal.diy-sized
replica, ADR-100 D6, derived). A case whose rig failed on the runner's side
opens a second rig, whose root prepares the replica again, and makes the
control answers' git calls again; its preparation is kept.

## What a failure leaves behind

A read error, a leakage finding, a git failure while preparing or
answering, a `DebugTicket` error and an agent that does not report the
round's model end the round with a `RunBenchError`, whose side (`Author`,
`Host` or `Operator`) is fixed by its variant;
a rig opened for that case is closed first. Run logs stored before it
stay in the store. Nothing `RunBench` makes reaches a run log but what
`DebugTicket` appends.
