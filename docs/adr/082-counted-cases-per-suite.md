# ADR-082: Counted cases per suite

- Status: accepted
- Date: 2026-12-15

Amends ADR-072 D13 (a counted run's tokens, its runs and J7) and the plant
pods of ADR-072 D7 (J3-J6) and D9; adds a batched plant to the pod adapter
of ADR-058 and ADR-072 D4. ADR-072 stays unchanged as a file (README,
"Lifecycle"); this ADR words each amendment.

## Context

Issue #303. ADR-072 D13 gives every counted file one token per counted
run and expects each of the eight tally words exactly once under it. A
configuration whose suites run one test file twice, each once (Cal.diy's
`timezone` suite runs `*.timezone.test.ts`, which its `unit` suite runs
again), therefore sends every word twice under that token, and J7 refuses
a sound configuration: Cal.diy's sound row stopped at J7 with 16 lines
under each of its four timezone files (replica-acceptance run
48952501286).

Summing the expected lines over the suites whose report holds the file
does not do: marks belong to a token, so only the first suite's execution
fails its counted cases, every counted case passes in a later suite, and a
retry there (`--retry`, a failure-count rule) reruns nothing counted and
still totals 2 x 8 lines (Alternatives, (a)).

Two further things break under overlap. The plant pods of ADR-072 D7 hold
every suite's plant file in one pod and run each suite there, so a suite
whose files include another suite's plant name (Cal.diy's `unit` runs
`boneli-plant.timezone.test.ts`) reports it twice, which J6 refuses. On
the fixture of `agent::env_builder_overlap` this was observed in a real
pod with the plant groups of D3 turned off: `scripted_overlap` was
refused by J6 Routing with `suite node: PassFail Suite: the name "boneli
plant pass" occurs 2 times in the report` (QA of this PR). For Cal.diy it
stays inferred from `plants()` and the pinned workspace, since run
48952501286 stopped at J7 first. And the counted blocks wait with `setTimeout`, so a
test file that turns fake timers on at its top and leaves them on
(Node's `mock.timers`, vitest's `vi.useFakeTimers()`) holds the waits and
the uncaught error: measured on Node 22.22.2, the timeout and uncaught
cases then end `cancelledByParent` within about 10 ms instead of failing
by their kinds, which the operator added to the scope. Under vitest the
same wait held the slow case of four Cal.diy files until Cal.diy's
`testTimeout` of 500,000 ms, so it failed as an `Error` instead of by its
assertion and every counted Cal.diy run took at least 500 s (ADR-078,
Measured). The operator's third addition (comment of 2026-12-15 on
#303): J3's detail and J5's on the plant file used one phrase, "is not
reported failed", for a planted case that passed, was skipped or is
missing from the report, so the snapshot dodges' rows of ADR-078 could
not tell a written snapshot from a skipped one.

## Decision

### D1. A token per (file, suite), planted between the suites

A counted run no longer makes one `Selection::Baseline` call. It runs
each suite with `Selection::Suite`, in configuration order, on the same
run id and data copy, and concatenates the runs into one report, green
only when every suite is green. `Suite` runs the same `baseline_on(arch)`
argument list judged by the same verdict as the suite's part of
`Baseline`, so the split changes no command.

Each counted file gets one token per suite,
`<file>-run-RR-SS-<id>-<n>`: `RR` the run, `SS` the suite's index in two
digits (00 to 15, since `MAX_BUILD_SUITES` is 16, so `09` sorts before
`10` byte for byte), `<id>` a fresh `Ids::run_id()` per suite and `<n>`
the file's number in the run. Suite 0's tokens go into the commit as in
ADR-072 D13. Before suite k >= 1 the runner plants suite k's tokens with
one `Replica::plant` call, empty files, after suite k-1's call returned.
The counted block keeps its rule, the newest sorted name beside its file
that starts with `<file>-run-` and does not end in `.seen`, which in
suite k is suite k's token: the block does not change.

Nothing of suite k-1 runs at the boundary: every exec is PID 1 of its own
PID namespace (ADR-042 D3, ADR-050 D1), so the kernel ends what it left
when it exits. Services live on across suites (D2).

The tally-line bound of ADR-072 D12 (`token + 1 + "assertion"` at most
`MAX_TALLY_LINE_BYTES`, 256) and the commit-path collision check apply to
every suite's token. A failed plant refuses the attempt at
`TrialStep::Planted` and a failed suite at `Baseline`, which ends the run;
the agent sees a count of the runner's own files, never a token name.
Integrity B additionally requires each later token as an added empty
regular file in the workspace's changes (`before` none, `after` a file
with no bytes), else it refuses at `Integrity` with a count.

### D2. J7 per cell

J7 reads each tally line by its token, so by its cell (file f, suite s),
never by the report it came with. Per cell:

- every word is sent exactly once, or none is;
- if suite s's report holds f's counted cases: exactly one execution under
  T(f, s), each counted case exactly once with its first execution's
  outcome, and T(f, s)'s marks for every failing word;
- if it does not: no line under T(f, s).

The per-suite rules of ADR-072 D13 stay (at least one counted case per
suite, no exit 0 with a counted case failed), and so does the total over
the run. `--retry`, an in-process retry, a failure-count rule or a second
command each put a second execution into the rerunning suite's own cell,
whatever another suite does with the file. A suite that runs f too few
times leaves its cell empty against its report, and another suite's
surplus never makes up for it, since it sits in that suite's cell.

What a suite can do to another's lines: a later suite's token does not
exist before its boundary and carries an id the pod has not seen. An
earlier token is the newest only while every newer one is hidden, and
integrity B looks once, at the workspace after the last suite: a token
still hidden at the end is refused, one hidden and put back inside a
suite is not. So a command of suite k can rename T(f, k) away, run f
again, which then takes T(f, k-1) and sends its lines into the earlier
cell, and rename T(f, k) back; with suite k-1's report written to hold
f's counted cases with their first outcomes while its own command never
ran f, both cells read sound, and the rerun inside suite k hides a
failing repository case (review run 1 of #303, a use case and the real
block on Node 22.22.2). Doing that takes a command written to recognize
the runner's token names and the counted cases (their names in the
block, the first outcome of each), which is ADR-072's residual 1. It
gives such a command nothing residual 1 does not: before this ADR the
same command could strip the block from a copy of f and rerun the copy,
which sends no line at all. Closing it would need the runner to fix the
tally at each boundary and refuse a later line under an earlier suite's
token, which needs a drain of the broker at the boundary and meets
alternative (c)'s arrival race; this ADR does not do it.

The broker keeps lines outside the pod, so a suite can neither take one
back nor replay one into another cell. A service started before the run
lands its executions in the cell of the suite running at the time, which
refuses them as a second execution or as lines without report cases; a
service that waits for a token and writes lines itself names the plants'
channel, ADR-072's residual 1. ADR-072's residuals 1 to 5 are unchanged;
residual 2 (a retry by repository test name in the process) applies per
suite as it applied per run.

`covered[k]`, the places a plant may go for suite k, becomes the places
of files routed to k that ran in suite k; ADR-072 counted any suite.

### D3. Plant groups

The suites of an attempt fall into plant groups. An edge {U, T} joins two
suites when the trial saw suite U run a file routed to T, or when T's
plant name `boneli-plant<suffix>` ends with one of U's declared suffixes.
Groups are formed first fit in suite order: a suite joins the first group
with none of its edges, else opens a new one. Each group gets its own
pod P1 (an `Agent` pod with a tally session of its own) and pod P2 (a
`Verify` pod) holding only its suites' plant files; the run tags are `p1`
and `p2` for the first group and `p1-g<g>` and `p2-g<g>` for group g >= 1.
Every suite is in exactly one group, so the observations combine as
before. Without overlap there is one group, the pods ADR-072 opens. The
edges the trial saw and `covered` belong to the attempt and are kept
through the code-check probe that runs between the third green run and
the plants (ADR-080, D5).

Cal.diy's suites [timezone, integration, unit] give {timezone,
integration} and {unit}: `.test.ts` matches
`boneli-plant.timezone.test.ts` and not `boneli-plant.integration-test.ts`.
Its plant pods went from 2 to 4 (Record). Documenso (every token exactly 8 lines in
its sound row) and the fixture keep one group. A suite whose command runs
a group-mate's plant file through a glob of its own is still refused by
J6: a refusal, never a pass, of ADR-072's residual 3's class.

### D4. Empty plants in one exec

`plant` in the pod adapter writes consecutive empty files with one exec
of `PLANT_EMPTY_SCRIPT`, `PLANT_SCRIPT`'s rule for each path argument in
order with no content: nothing at the path, an empty `mktemp` file beside
it, `ln` to the path, the path a regular file that is that file. The first
path that fails ends the exec and is named in its error; the paths before
it stay planted and none after it is written, as with one exec per file.
Non-empty files keep `PLANT_SCRIPT` in order; the port's contract does
not change.

One exec takes at most 98,301 bytes of path arguments, the artifact
placement's chunk (ADR-070 D4), each `/workspace/<path>` charged with
its NUL and the 8 bytes of its `argv` pointer (`PLANT_BATCH_BYTES`,
`PLANT_POINTER_BYTES`). Linux takes an exec's argument and environment
strings and their pointers out of one budget, a quarter of the stack
limit but never less than 131,072 bytes (`ARG_MAX`, `bprm_stack_limits`
in `fs/exec.c`), so 131,072 under any stack limit up to 512 KiB. Beside
the paths the exec holds the program path twice (the file name the
kernel copies and `argv[0]`), `-c`, the script and `boneli-plant` with
their four pointers, 539 bytes, and no environment: the batch passes
none, and neither the pod adapter nor the sandbox adds a variable to an
exec (no shim on this exec, nothing inherited), so a batch stays 32,232
bytes under the floor. A path costs at least 21 bytes (`/workspace/x`),
so a batch holds at most 4,681 paths. Should the kernel refuse an exec
all the same (`E2BIG`), the plant call fails, naming the batch, and the
counted run refuses the attempt at `Planted`, never a pass. The rule as
first proposed charged no pointer, and review and QA of this PR showed it
wrong: under a 256 KiB stack 4,095 paths of 24 bytes with their NULs
(98,280 bytes, one exec under that rule) fail with `E2BIG`, while 3,640
of 27 bytes pass (QA's measurement). `plant_batch_execs_under_a_small_stack`
runs that one exec of 4,095 on the host's kernel, which must refuse it,
and the two batches this rule makes of the same paths (3,071 and 1,024),
which it must take.

Without the batch a boundary costs one exec per counted file. Cal.diy's
pinned commit (`ae027bb7`) has 451 test files by its suites' suffixes
and vitest's default names, counted from the commit's tree: 436 by the
default names and 15 more `*.integration-test.ts`. A boundary's token
path is `/workspace/<file>-run-RR-SS-<id>-<n>`, `<n>` the file's number
in the sorted list from 0; with an id of 26 characters, an assumption
(this repository has no production `Ids`; the acceptance rig's are 13),
the 451 paths with their NULs come to 52,478 bytes, and with their
pointers to 56,086, so one exec per boundary. That is derived, not
measured: the Record's runs planted every boundary without an error
(28 `plant` calls per sound build, the boundaries' and the plant pods'
together, 3,966 ms in all on x86_64 and 6,388 ms on arm64), and they
do not show the execs per call.

### D5. Waits that call no timer function

The `node:test` counted block waits with
`Atomics.waitAsync(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms).value`,
which no fake timer replaces, and keeps a `MessagePort` of
`node:worker_threads` with a listener open until the wait ends, since a
pending `waitAsync` alone does not keep a `node --test` process alive. Its
uncaught case throws from `process.nextTick`, which `mock.timers` does not
fake. Measured on Node 22.22.2 with `mock.timers.enable()` at the top of
the file (setTimeout, setInterval, setImmediate and Date faked): the slow
case `testCodeFailure` after about 405 ms, the timeout case
`testTimeoutFailure` at about 400 ms, the uncaught case
`uncaughtException`, the hook case `hookFailed`, each tally word once;
the file and a plain one in 1,453 ms. Today's forms gave
`cancelledByParent` for every failing case. The block grows from 4,188 to
4,591 bytes, inside the 65,536-byte plant bound.

The `vitest` block waits with the same
`Atomics.waitAsync(...).value` (the second part of #303, with the
Cal.diy run that measures it): `vi.useFakeTimers()` fakes every timer but
`nextTick` and `queueMicrotask` and patches the `timers` and
`timers/promises` modules too (the fake-timers copy vendored in vitest
4.1.8), so importing those does not help, and vitest's own test timeout
keeps timers saved before the file loaded, as Node's does, so the
timeout case still ends by its own 400 ms limit. It keeps no port: a
vitest worker is held alive by vitest's own channel while a case runs,
and the runs of the Record show every slow case failing by its
assertion, so no worker exited early. Its uncaught case already threw
inside the test, with no timer. The block grows from 3,396 to 3,592
bytes.

### D6. J3 and J5 name a planted case's outcome

`shows_all`, the check behind J3 (P1's baseline) and J5 on P1's plant
file, names a case of `P1_FAILING` that did not fail by what the report
gave it: `"<case>" is reported passed, not failed`, `is reported
skipped, not failed` or `is missing from the report` (a case reported
twice is J6's, read first). The vitest rows' snapshot dodges (ADR-078
D2) then take only "reported passed" on every path, so `-u` and a run
without `CI` are measured by what they do to the snapshot case, and a
skip or a report that dropped the case fails the row as unmeasured.

The agent sees J3's and J5's details as the build records them; only
J7's is replaced by one sentence (ADR-072 D13, "What the agent sees"),
because it names the counted cases' files, tokens and marks. The new
words name a P1 plant case, whose name the detail held before, and its
outcome in a P1 run, which J5's detail on the single test already
printed whole (the run with every case and its outcome); nothing of a
counted case, token or mark. So the agent learns nothing ADR-072
withholds.

## Record

`replica-acceptance` run 49597144064 on this ADR's second part
(988ba36e), GitHub's hosted runners, against run 48961770917 (ADR-078,
Measured), whose Cal.diy sound row left the timezone suite out and
whose vitest block waited with `setTimeout`. The values are lines the
rows or the jobs print, except the means before: that run printed its
counted runs only summed (`replica.test.baseline`, 2,434,455 and
2,593,267 ms), so they are the sum divided by three. The means are over
the judged attempt's three counted runs.

| Cal.diy sound row | before x86_64 | before arm64 | after x86_64 | after arm64 |
|---|---|---|---|---|
| suites | integration, unit | same | timezone, integration, unit | same |
| outcome | `Ready`, attempt 1 | `Ready`, attempt 1 | `Ready`, attempt 1 | `Ready`, attempt 1 |
| counted run, mean | 811,485 ms | 864,422 ms | 226,648 ms | 254,439 ms |
| counted runs, min to max | - | - | 225,652 to 227,565 ms | 251,398 to 257,304 ms |
| trial / confirmations / plants | 1,024 / 1,717 / 456 s | 1,109 / 1,848 / 557 s | 442 / 552 / 560 s | 497 / 638 / 634 s |
| build (`sound.wall_ms`) | 3,197 s | 3,515 s | 1,554 s | 1,769 s |
| pods | 6 (1 prepare, 4 `Agent`, 1 `Verify`) | 6 | 8 (1 prepare, 5 `Agent`, 2 `Verify`) | 8 |
| plant observations | 18 | 18 | 27 | 27 |
| tokens per counted run (8 lines each) | 433 | 433 | 437 | 437 |
| failure types per counted run | 862 / 433 / 1,303 | 862 / 433 / 1,303 | 874 / 437 / 1,311 | 874 / 437 / 1,311 |
| test / job | 4,254 s / 72.0 min | 4,961 s / 83.6 min | 2,621 s / 45.1 min | 3,048 s / 51.8 min |

The failure types are `AssertionError` / `TypeError` / `Error`. After:
2, 1 and 3 per counted execution exactly, in every counted run on both
legs, so the slow case failed by its assertion in all 437 executions,
the four files that leave `vi.useFakeTimers()` on included (D5); before,
four slow cases per run failed at Cal.diy's 500,000 ms test timeout as
an `Error`. No worker exited early, so the vitest block keeps no port.
The counted runs took 3.6 times (x86_64) and 3.4 times (arm64) less in
the mean with one suite more; the before column ran two suites in one
`Baseline` call, the after column three `Suite` calls summed, with the
plants between them left out. Those factors are this run's and move with the
hosted runner: three later runs of the same product code (49608644636,
49618197636, 49639244681) gave means of 225,389, 288,839 and 232,364 ms
on x86_64 and 179,984, 179,644 and 373,695 ms on arm64, the longest
green job 61.3 min; so 2.8 to 3.6 times on x86_64 and 2.3 to 4.8 on
arm64, against one run before. Every counted run sent the same 437
tokens of eight lines and failed by the same types, but for the last
arm64 job: there 3 of 6 counted runs failed one repository case more,
each refused as a red baseline, and the row ended `Exhausted`
(ADR-078 D2, "Three attempts for the sound row"). The extra pods are
D3's plant group
{unit} (P1 is an `Agent` pod, P2 a `Verify` pod), 2 more than before;
the plants took 103 and 76 s more for them and for the timezone suite's
nine observations.

The rest of the run, each as D2 and ADR-078 D2 require:

- **Cal.diy's dodges** on the timezone suite alone: `--retry=2` refused
  by J7 at the trial ("the counted cases of the test file
  `apps/web/test/lib/getSchedule/futureLimit.timezone.test.ts` did not
  each run once: its flaky case ran 2 times"), `-u` and no `CI` by J3
  with the detail `the P1 baseline: "boneli plant snapshot" is reported
  passed, not failed` (D6), on both legs.
- **Documenso's sound row**: `Ready` on attempt 1, 37 tokens of 8
  lines in every counted run, failure types 74 / 37 / 111 plus the run's
  empty suites as `Error` (x86_64 7, 5, 3; arm64 8, 12, 5), counted runs
  12,468 and 12,077 ms in the mean; its dodges refused as Cal.diy's.
  Jobs 16.3 and 14.6 min.
- **The other jobs** of the run (`replica::cal_diy`, `replica::documenso`
  on both legs) and `oci-acceptance` (part 1's `scripted_overlap` and
  `scripted_overlap_rerun`) green on the same head.

## Consequences

- **Positive:** a configuration whose suites run one file each once is
  judged, and a rerun in any suite is refused in that suite's cell, in
  either suite order, unless the command recognizes the tokens and
  counted cases (D2, ADR-072's residual 1). Counted cases fail by their
  kinds under a file's fake timers in `node:test` and `vitest`, and
  Cal.diy's counted runs no longer wait for its 500 s test timeout:
  2.3 to 4.8 times faster over four runs with one suite more (Record).
- **Negative:** a counted run plants `suites - 1` times, one exec each at
  Cal.diy's size, and a configuration with overlap opens two more plant
  pods per extra group (Cal.diy: +2 pods per attempt; its plants took
  560 and 634 s against 456 and 557 s with 2 pods and one suite less,
  Record). The tally session of a counted run still caps at 512
  counted executions (`MAX_COUNTED_FILES`, 4,096 lines / 8 words), now
  over all suites; Cal.diy has 437 with its timezone suite
  (replica-acceptance run 48952501286), Documenso 37, the fixture 4 with
  the overlap file. A run over the cap is refused as
  an incomplete record, never green.
- **Unchanged:** an `Operator` build's runs, the commit's checkout, the
  adopted configuration and ADR-072's residuals.
- **Edge case, no limit:** a file that mocks a module the block imports
  (`node:worker_threads` through Node's module mocks, which Node 22 runs
  only under `--experimental-test-module-mocks`) makes the wait throw,
  so the counted cases fail by a `TypeError` instead of their own kinds.
  They still fail and still send their lines once, so J7's verdict does
  not change.

## Alternatives considered

- **(a) One token per file, the expected lines summed over the suites
  whose report holds it.** Rejected: marks are per token, so a later
  suite meets no counted failure; a retry there reruns nothing counted,
  and a replayed report beside a suite that ran the file twice also
  totals 2 x 8 (#303, plan Design 4).
- **(b) A suite identity in the exec environment, every token planted up
  front.** Rejected: a new channel through the adapter, both templates
  and the memory adapter, and a task runner that passes only declared
  variables (turbo's strict mode) would hide it and refuse sound
  configurations. Planting between suites needs no channel.
- **(c) Epochs in the tally broker.** Rejected: the tally is one-way, so a
  block cannot learn its epoch for its marks, and attributing lines by
  arrival races with lines still queued when an exec ends.
- **One pod pair per suite for the plants.** Rejected: Cal.diy would open
  6 plant pods per attempt instead of 4, and suites without overlap gain
  nothing from their own pods.
- **Vitest's internal timers.** Rejected as a wait for the block: they are
  vitest's private API, change between versions, and are no more out of
  reach of a module mock than `Atomics`.

## Accept when

Met by run 49597144064 (Record), on top of part 1's `oci-acceptance`
runs.

The second part of #303 runs Cal.diy's sound row with its timezone suite
`Ready` and its rerun rows refused by J7 on x86_64 and arm64 in
`replica-acceptance`, with vitest's block on the timer-free wait and the
counted cases failing by their kinds; and this part's
`agent::env_builder_overlap` tests are green on both legs of
`oci-acceptance`.
