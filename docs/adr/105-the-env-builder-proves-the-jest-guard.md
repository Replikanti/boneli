# ADR-105: The environment builder proves an agent's jest guard by known answers

- Status: proposed
- Date: 2026-12-20

Amends ADR-072 (a judge rule J11 and a third plant pod, P3) and closes the
question ADR-096 D7 left open. Both stay as written; this ADR is the
record of the change.

#349. The work lands in two PRs. Part 1 (this ADR, proposed there) adds
the proof: the guard plants, pod P3, the judge rule J11, the build log v4
and the jest fixture's rows; `JEST` is still not offered to the agent.
Part 2 closes the last route of review run 3 of #385 (the crash plant
exits through `process.reallyExit`, D1; operator at STOP 2), moves that
exit to the crash file's top level (review run 1 of #389, D1) and drops
the `.` rule from `haste_lists` (D5). It does not offer `JEST`: review
run 1 of #389 showed that the worker case cannot prove rule (2) from
inside the test's process (known limit 3), so `JEST` stays out of
`PLANT_TEMPLATES` and this ADR stays proposed. The proof from outside the
process, and the offer after it, are #397 (operator at STOP 2 of part 2).
#397 lands in four PRs, each editing this ADR while it is proposed: the
first gives the crash plant a death by Node's own code, which a
replaced `reallyExit` or `exit` does not recode, and has R3, R6 and R10
take only a crash's evidence (D1, D3); the second has J11 take only the
guard's own words for each armed run, which closes the recoding of a
death (D8, known limit 4); the third proves rule (2); the fourth offers
`JEST` (operator, revision of #397's plan, 2026-12-24).

## Context

A jest replica runs its suites with the guard reporter of ADR-077 D4.
Each of its rules turns a run that would pass falsely red: (1) a todo is
reported skipped, not passed; (2) every test file runs in a jest worker
the guard watches; (3a) a file whose worker crashed is not run again,
and (3b) a coded exit of a worker that holds no file fails the run; (4)
a worker force-exited at the end of the run fails it; (5) a worker
restarted for memory is ended as at the end of a run and judged, not
killed by SIGTERM; (6) characters XML cannot carry become U+FFFD.

An agent's jest configuration carries its own copy of the guard, written
by a prepare step of its own. J1 to J7 (ADR-072) see a missing rule only
through the counted `load` line, and only when a worker crashes during a
counted run, so a configuration without the guard, or with a guard
short of one rule, could be adopted (ADR-096 D7, pinned by the
`no_guard` row as `Ready`). The fix gate would then run on it: a todo in
place of a green test passes "previously green" (ADR-077 D4).

## Decision

### D1. Known answers, not a byte check (operator, STOP 1, decision 1)

The builder plants a file per guard rule whose answer is known with the
guard and different without it, and runs them under the agent's own
commands. Measured 2026-12-19 with jest 29.7.0 and jest-junit 17.0.0 on
Node 22 in `node:22-slim`, no network, the fixture's guard byte for byte
and one mutant per rule (a single edit of the guard's text that takes
that rule out):

| ADR-077 D4 rule | known answer | full guard | mutant |
|---|---|---|---|
| (1) todo skipped | `boneli plant todo` must be Skipped | Skipped, exit 0 | Passed, exit 0 |
| (2) every file in a worker | `boneli plant worker` passes only in a jest worker (its real process has `send` and is the main thread, read through `Buffer.constructor("return process")()`) | Passed | in band: Failed, with or without the guard |
| (3a) crashed file not rerun | `boneli plant crash`, in the suite `boneli guard suite`, armed, ends its worker at once (`process.reallyExit(1)` at the file's top level from part 2; since #397 it removes every `exit` and `uncaughtException` listener as its file loads and throws an uncaught error from `process.nextTick`, which comes after the first global `beforeAll` and before its case), once per run (a mark file), then passes | case missing, the file's own failure, exit 1 | Passed after jest-worker's retry, exit 0 |
| (3b) idle worker's coded exit | armed, a rejection 300 ms after the worker's next message from jest | exit 1, 7/7 | exit 0, 7/7 |
| (4) forced exit at the end | `boneli guard late`, in the suite `boneli guard suite`, armed, a ref'd 600 s timer that rejects, so the worker cannot end by itself | exit 1, 7/7 File + 7/7 Suite (2.8 to 3.2 s a run) | exit 0, 7/7 + 7/7 |
| (5) memory restart judged | armed, the worker's `memoryUsage` reports a heap of 2^53 - 1 bytes and a rejection follows 300 ms after jest's memory check; a keeper file holds the run open until the case ran and 500 ms more | exit 1, 24/24 at `--maxWorkers` 1, 2 and 4 | exit 0, 24/24 |
| (6) U+FFFD | none | | without it jest-junit writes an unreadable report: `NoReport`, never a pass |

A restart cannot happen in a single-file run (END reaches the worker
during the memory check, and the guard then cancels the restart), so
rule (5) is proven on the baseline command only, the one command where a
restart can follow a file. Without the keeper the restart happened in 4
of 5 and 7 of 8 runs; the restart plant is padded to 32,768 bytes
(`GUARD_RESTART_BYTES`) and takes 200 ms unarmed, so jest's default
sequencer runs it before the keeper both on a fresh cache (by size) and
on a warm one (by its last duration).

The counts in the table are the first draft's. The plants act once the
file is done, not at a fixed time after their case (review run 2 of
#385): a repository's global `afterEach` or `afterAll` from
`setupFilesAfterEnv`, or a test environment whose `teardown` is slow,
holds the file past its last case, and the first draft's rejections
came 300 ms after the case, so with such a repository they landed in
the file, as the case's failure (`afterEach`), as the file's hook error
with jest-junit's fake case `Test execution failure` (`afterAll`, which
also hid the crash and left the crash case Passed) or as the guard's
rule (3a) on the file (`teardown`), and the sound guard was refused on
every attempt (`Idle`, `Restart` or `Crash`). Now:

- the crash case ends its worker by `process.exit(1)` of the real
  process, which no hook of the file and no handler of the runner can
  take for the case's own failure (`process.reallyExit(1)` at the file's
  top level since part 2, an uncaught error after the first global
  `beforeAll` since #397, below);
- the idle case, armed, waits for the worker's next IPC message from
  jest that is not a call (a `message` listener on the real process
  that passes over type 1, jest-worker's `CHILD_MESSAGE_CALL`, and
  removes itself at the first other one), which jest-worker 29.7.0
  sends only after it has the file's result: the memory check of
  `--workerIdleMemoryLimit` (type 3) or the end of the run (type 2); a
  call is the next file, which the worker then holds, so a rejection
  after it would land in that file; its rejection comes 300 ms after
  that message, when the worker holds no file, and before jest-worker's
  force exit 500 ms after the end of the run, since the end comes after
  that message;
- the restart case's rejection follows the same message the same way:
  its own memory check when the baseline sets `--workerIdleMemoryLimit`,
  otherwise the end of the run (review run 3 of #385, below). Without
  the limit no memory restart can happen, so R7 is then answered by
  the idle rule, and rule (5) is moot.

Measured 2026-12-20 in `node:22-slim`, no network, jest 29.7.0 and
jest-junit 17.0.0 with the fixture's guard, on the review's repository
(one test file of its own beside the six guard files), each of the
twelve runs as P3 runs them, with no slow hook and with a repository
hook or teardown of 500 ms (a global `afterAll`, a global `afterEach`,
an environment `teardown`). With the first draft's plants and the full
guard: no hook, every answer; `afterAll` R3 and R10 crash Passed beside
the fake case, R4, R7 and R11 the fake case failed; `afterEach` R4, R7
and R11 a failed case; `teardown` R4, R7 and R11 the file failed by rule
(3a). With these plants and the full guard, 5 sequences per shape (20
in all): R1, R2 and R9 exit 0 with every case passed or skipped as
planted, R3, R6 and R10 the crash file failed alone, every other run
exit 1 with no failed case, 240 of 240 runs. With each of the five guard
mutants of D6 once per shape, its own runs gave its wrong answer in all
four shapes: the todo Passed (R1, R2, R9), the crash Passed after the
retry (R3, R6, R10), exit 0 (R4 and R11 without (3b), R5, R8 and R12
without (4), R7 without (5)).

The keeper is unchanged: it holds the run 500 ms past the restart
case, and its own file then ends through the same hooks and teardown as
the restart plant's, so the memory check still comes before the end of
the run. A repository whose files end at very different times can make
the run end first; the restart is then cancelled at the end, R7 is red
by the idle rule, and only a guard that lacks rule (5) alone could pass
(known limit 2).

A `single` command takes a name pattern, and the `File` selection's
is the one pattern that matches every name (`MATCH_ALL`), so a command
can tell a whole-file run from a run by a case's name and keep the
guard for the first only (review run 1 of #385: a `case` on `$2` in the
fixture's own command; P1's single runs do not need the guard, and P2's
single unhandled run is red either way). The todo, crash, idle and late
plants are therefore also run by their own names (D2), where the same
answers hold, measured 2026-12-19 in `node:22-slim` with the fixture's
guard: the todo by name Skipped (exit 0), the armed crash by name
leaves only the file's own failure (exit 1, the port's
`FileFailedAlone`), the armed idle and late cases by name Passed with
exit 1; the command that drops the guard for names gives the todo
Passed, the crash Passed after jest-worker's retry, and exit 0 for the
idle and late runs. The idle and late cases carry planted names for
this (`boneli guard idle`, `boneli guard late`).

A command can also tell a top-level case's name from one below a
suite: in jest-junit's spaced form a top-level name starts with a space,
so its pattern with `^ ` (review run 2 of #385: the fixture's own
command already branches on it). The crash and late cases therefore
stand in a suite, `boneli guard suite` (`PLANT_GUARD_SUITE`), the todo
and the idle case at the top level, so R9 and R11 select top-level
names and R10 and R12 names below a suite: a command that keeps the
guard for one of the two forms only loses R10 and R12 or R9 and R11.
Measured with the plants above in the four shapes of the timing
measurement: the full guard by name gives R10 the file's failure alone
and R12 exit 1 with the case Passed; the command guarded for top-level
names only gives R10 the crash Passed after jest-worker's retry and R12
exit 0, and R9 and R11 their answers. Every `Selection::Single` the
builder makes for a planted case takes the case's suites
(`PlantCase::suites`), and a report names it by them.

The crash case exits through `process.reallyExit(1)` since part 2
(operator at STOP 2 of #349; review run 3 of #385 had left the route
open as tampering). `process.exit` sets `process.exitCode`, emits
`exit` and only then exits with `process.exitCode`, so an `exit` handler
on the worker's process, which a setup file can add through the same
`Buffer.constructor("return process")()`, may rewrite the code. At 0,
jest-worker 29.7.0 fails a file its worker held without running it
again, the answer rule (3a) gives, so the crash plant could no longer
tell a guard with (3a) from one without it. Measured 2026-12-20 in
`node:22-slim`, no network, jest 29.7.0 and jest-junit 17.0.0, the
twelve runs on D1's repository, with a setup file whose handler sets
`process.exitCode = 0` while a file runs (a global `beforeAll` arms it,
`afterAll` disarms it):

| crash plant | guard | handler | R3, R6, R10 | sequences |
|---|---|---|---|---|
| `exit(1)` | without (3a) | none | crash Passed after the retry (`Crash`) | 1 of 1 |
| `exit(1)` | without (3a) | while a file runs | the file failed, crash absent: every answer the sound guard's | 4 of 4 |
| `reallyExit(1)` | full | none | every answer | 4 of 4 |
| `reallyExit(1)` | full | while a file runs | every answer | 3 of 3 |
| `reallyExit(1)` | without (3a) | none | crash Passed (`Crash`) | 3 of 3 |
| `reallyExit(1)` | without (3a) | while a file runs | crash Passed (`Crash`) | 4 of 4 |

`process.reallyExit` is Node's native exit (`function reallyExit() {
[native code] }` in Node 22.23.4): it runs no `exit` handler and takes
its code as given (a handler that sets 0 beside `reallyExit(3)` exits
3), and `process.exitCode` cannot be redefined (`configurable: false`).
A handler that rewrites the code always, not only while a file runs,
also rewrites the idle and restart plants' exits, so R4, R7 and R11
turn green and J11 refuses it as `Idle` (measured once with the full
guard: R4, R7 and R11 exit 0). What a setup file can still do is
replace `process.reallyExit` itself (known limit 4 as it then stood).

The exit stands at the crash file's top level, before its suite, since
review run 1 of #389. Inside the case, as part 2's first draft had it, a
setup file that replaced `process.reallyExit` from a global `beforeAll`
to `afterAll`, the window in which a case runs, hid the plant from a
guard short of (3a) and gave every answer of the sound guard, while a
repository file's exit at its top level, outside that window, was run
again and passed (review run 1 of #389, measured there). At the top level
the plant exits before that window opens. Measured 2026-12-20 in
`node:22-slim`, no network, jest 29.7.0 and jest-junit 17.0.0, R1, R3, R6
and R10 on D1's repository, then two repository files that exit with 1
on their first execution, one at its top level and one in its case, each
run in a Suite run and alone; the replacement loaded through
`setupFilesAfterEnv`, one sequence per shape:

| guard | replacement exits with 0 | R3, R6, R10 | top-level exit | exit in the case |
|---|---|---|---|---|
| full | none | every answer | fails | fails |
| full | each of the three below | every answer | fails | fails |
| without (3a) | none | crash Passed (`Crash`) | run again, passes | run again, passes |
| without (3a) | from a global `beforeAll` to `afterAll` | crash Passed (`Crash`) | run again, passes | fails |
| without (3a) | from the setup file's load to `afterAll` | every answer | fails | fails |
| without (3a) | from the setup file's load to the first `beforeAll` | every answer | fails | run again, passes |

R1 was green with the unarmed crash case passed in all eight. The last
two shapes were known limit 4 as it then stood. The row `really_exit_hides_rerun` pins the
`beforeAll` to `afterAll` shape (D6).

Since #397 the plant dies by an uncaught error, not by an exit. Armed,
it removes every `exit` and `uncaughtException` listener of the real
process at its file's top level, as the file loads, and throws from a
`process.nextTick` callback it schedules there. That callback runs
after the first global `beforeAll` of a setup file and before the
plant's case (review run 1 of #397's first PR, by hand: a setup file's
`beforeAll` logged before its `uncaughtExceptionMonitor` listener saw
the error), so a listener such a `beforeAll` adds is not removed.
jest-worker 29.7.0's `_onExit` sees only the exit code, the signal and
the request the worker holds: code 1 is run again, 0 or a signal is not.
So whether a file runs again does not depend on when in the file the
exit came. Node ends the process for the uncaught error by its own
code, which a replaced `reallyExit` or `exit` does not give back and an
`exit` handler does not rewrite, since none is left. That is not a
death no setup can recode: a setup that controls a method the plant
calls on the real process, or a hook Node runs before it exits, still
can (closed by the guard's words since #397's second PR, D8). Measured 2026-12-23 in
`node:22-slim`, no network, jest 29.7.0 and jest-junit 17.0.0, with the
guard short of (3a), R1, R3, R6 and R10 one sequence each, beside one
repository file that exits with 1 once inside its case and one that
does so at its top level:

| `reallyExit` replaced | repository exit in a case | `reallyExit(1)` plant | uncaught error plant |
|---|---|---|---|
| not at all | run again, green | refused | refused |
| `beforeAll` to `afterAll` | fails | refused | refused |
| load to the first `beforeAll` | run again, green | R3, R6, R10 pass | refused (the window has closed when it dies) |
| load to `afterAll` | fails | R3, R6, R10 pass | refused |
| for good | fails | R3, R6, R10 pass | refused |

An `exit` handler that rewrites the code is refused by both plants. With
the full guard the new plant gave every answer under each of these
setups, and the repository file's exit stayed a failure every time. A
setup file that swallows uncaught errors
(`setUncaughtExceptionCaptureCallback` with a callback that only
returns) is refused as `Crash` even behind the full guard, which is
right: it hides crashes. A callback that calls the real `reallyExit`
with 0 is another matter: it recodes the death. The row
`really_exit_hides_rerun_until_before_all` pins the load to the first
`beforeAll` shape (D6). It tells the old plant from the new one by when
and how each dies: the old one exited inside the window, the new one
dies after the window has closed, by Node's own code. It does not show
that the new plant resists a replacement covering its death, and no
plant can: whatever the plant does, code of the configuration can run
between its last statement and the exit, a replaced method, a hook or
an accessor, and syntax alone ends a process only by a signal, after
which jest-worker 29.7.0 runs no file again. So no death inside the pod
is out of the configuration's reach, and no list of shapes is complete.
Since #397's second PR, J11 therefore takes no death as the answer, but
the guard's words about it (D8).

The plant's death carries the code the runner drew for the attempt
(review run 1 of #466). With Node's own code 1 a guard that keeps (3a)
for code 1 alone, `if (code !== 1) { return old(code, signal); }` after
its idle branch, gave every answer of the twelve runs, while a
repository file that calls `process.exit(2)` once inside its case was
run again and passed. So the plant, after it removed the listeners,
adds an `exit` listener of its own that sets `process.exitCode` to the
code its armed token holds; the uncaught error still ends the process,
and Node exits with that code (measured 2026-12-25 on `node:22`, Node
22.23.4, and `node:24`, Node 24.23.0: an `exit` listener that sets
`exitCode` to 37 after an uncaught error from `process.nextTick` made
the process exit 37 on both). Each crash run has its own code,
`CrashCodes::of(build, attempt)` of the domain (review run 2 of #466):
R3's is 1, and R6's and R10's are `crash_code(build, attempt, 6)` and
`crash_code(build, attempt, 10)`, a pure function of the build's id,
the attempt's number and the run's (FNV-1a over the id's bytes, a 0
byte, the attempt's four little-endian bytes and the run's byte,
then MurmurHash3's finalizer `fmix64`, reduced into the range; without
the finalizer the run's byte, folded in last, moved only a few residues,
and (R10 - R6) mod 111 was always 27, 28, 83 or 84, review run 3 of
#466), so the fold and the runner give the same
codes and the build log stays v5: the codes are derived, never logged.
The range is `CRASH_CODES`, 15 to 125, 111 codes. It leaves out 0, a
worker that ended well; 1, Node's code for an uncaught error and jest's
for a failed run; 2 to 14, the codes Node gives itself (3 an internal
parse failure, 4 an internal evaluation failure, 5 a fatal error, 6
and 7 an exception handler that is no function or that threw, 9 an
invalid argument, 10 an internal run-time failure, 12 an invalid debug
argument, 13 an unsettled top-level await, 14 a snapshot that failed
to build, which Node gives under `--build-snapshot` only; 2 is unused
by Node and the shell's code for a builtin's misuse), so a guard
written for the codes a real crash gives still meets one it does not
know; 126 and 127, the shell's codes for a program it cannot run or
find; and 128 and up, the codes a shell gives a death by a signal, 137
and 143 among them, which jest-worker 29.7.0 and the guard take for a
kill (a worker a signal really ends reaches jest-worker with no code
at all, and it does not run the file again).
14 left the range in review run 2 of #466: a code Node gives itself is
one a guard may meet from a real crash, so it belongs with 2 to 13,
and the range loses one code of 112 for it. jest-worker runs a file
again after every code in the range and after 1, as after any code but
0, 137 and 143, so each is a crash to it. The guard's sentence and J11
read each run's code back (D3, D8).

Why R3 dies with 1 (review run 2 of #466): with one drawn code for all
three runs, a guard that keeps (3a) for every code but 1 passed every
attempt, since no run gave 1, and then let a repository file's
`process.exit(1)`, the commonest code of a real crash, run again
green. With R3 at 1 that guard hands R3's file back on every attempt
and is refused, and the guard that keeps (3a) for code 1 alone hands
R6's and R10's files back on every attempt. Why R6 and R10 are drawn
apart: a guard that leaves out k codes of the range passes an attempt
only when both runs drew a code it covers; each draw is even over the
range by the hash, and the run's byte, mixed in by the finalizer,
makes the two independent (measured: every one of the 111 offsets
(R10 - R6) mod 111 over 8,000 attempts), so the
chance is ((111 - k) / 111)², where one draw for both gave
(111 - k) / 111. A guard that misses a single code passes 12,100
attempts of 12,321 (98.2 %) instead of 110 of 111 (99.1 %), so the
chance it is caught grows from 0.9 % to 1.8 % per attempt; one that
misses half the range (k = 55 or 56) passes about one attempt in four
instead of one in two. R3 stays at 1 rather than a third draw: a draw
over the range never gives 1, the code most worth proving. What stays:
a guard that keeps (3a) for 1 and the range and hands back every other
code is not caught at all, since no run draws one: 2 to 14, and 126 to
255 but 137 and 143, after each of which jest-worker 29.7.0 runs the
file again as after a code in the range (review run 3 of #466; a guard
that hands back every code of 126 and up and 2 to 14 gets `Ready` on
every attempt); and a configuration that reads the token, as
`forged_sentence` does, gives the right code, which is known limit 4
again (known limit 1).

The crawler case `boneli plant crawler` passes only when
`spawnSync("watchman", ["--version"])` fails with `ENOENT` (D5).

Each plant is armed as P1's tokens are (ADR-072, D7): before the run
that arms it, the builder plants a token `<file name>-run-NN-<id>`
beside it, NN the run's number, which holds the attempt's crash code in
ASCII digits (only the crash plant reads it); the plant acts when the newest token of
its name has no `.seen` mark, which it creates with `wx`, so a retry or a
later run finds the mark and passes. A token must route to no suite, or
the attempt has no place for its guard files (D2).

### D2. Pod P3 and its twelve runs (operator, STOP 1, decision 2; review run 1 of #385)

For each suite whose runner's templates carry guard plants
(`PlantTemplates::guard`, jest only), the builder opens a third plant pod
P3 after P2: a `Verify` pod without the tally broker, from the attempt's
layer, as P2 is opened. It plants six files once beside the suite's P1
plant file, under its suffix (`boneli-plant-guard`, `-crash`, `-idle`,
`-late`, `-restart`, `-keeper`; `GUARD_FILES`), then runs, in this order
(`REQUIRED_GUARD`):

| run | pod arm | selection |
|---|---|---|
| R1 | none | Suite |
| R2 | none | File, the guard file |
| R3 | crash | File, the crash plant |
| R4 | idle | File, the idle plant |
| R5 | late | File, the late plant |
| R6 | crash | Suite |
| R7 | restart | Suite |
| R8 | late | Suite |
| R9 | none | Single, the todo in the guard file |
| R10 | crash | Single, the crash case, below the guard suite |
| R11 | idle | Single, the idle case |
| R12 | late | Single, the late case, below the guard suite |

Every guard file and the guard file's link (D3) must be no entry of the
commit, route to the suite and be listed by its runner; a token must
route to no suite. Otherwise the suite has "no place for its guard
files", refused before the pod opens, in the form of P1's no-place
refusal: a later suite's suffix such as `d.test.js` would take
`boneli-plant-guard.test.js`. `Operator` builds open no P3, as they open
no P1 or P2. `PlantsFinished.guarded` lists the suites P3 was opened
for, so a missing P3 is refused, not passed (J11 below).

Eight runs, not five: in one Suite run with the crash, restart and late
plants armed together, the crash rule turns the run red on its own and
masks the other two, so five runs would pass a guard that lacks only
rule (4) or (5).

Twelve, not eight (review run 1 of #385): R2 to R5 run the single
command with the catch-all pattern only, so a command that keeps the
guard for that pattern alone gave all eight answers and was adopted with
every `Selection::Single` unguarded. R9 to R12 are R2 to R5 by name
(R9 needs no worker or crawler answer: the name filter skips those
cases, and an in-band single run is caught by J5 under the guard and by
R9's todo without it). The restart has no by-name run, since a
single-file run has none (D1). Their cost, each one more single-file
run of a plant: by hand in `node:22-slim` the four took 5.8 s against
12.4 s for R1 to R8 (32 % of the twelve); in the jest fixture's sound
row on the dev host P3's twelve runs took 22.3 s in all on a quiet host
(24.1 s for the first draft's eight, so the four are within the run to
run spread there), and with R9 to R12 metered apart
(`p3_by_name_ms`) 54.3 s of 175.6 s on a host other runs loaded (31 %).
A configuration in band pays R12 as it pays R5: the late plant's timer
holds jest's own process to the command's `wall_ms` (D6).

### D3. J11: the answers

J6 reads every run, P3's included, so a guard case reported under
another suite is `Routing`. J3 to J5 are unchanged. Then J11 reads, for
each suite in `guarded` in plan order, P3's runs in run order; a missing
or doubled run gives that run's rule, a name in `guarded` that is no
suite gives `Control`, and P3 runs of a suite not in `guarded` are not
read. Within a run the case answers come first, the run's last:

- R1 and R2 must be `Ran` with the todo case Skipped and the worker and
  crawler cases Passed, each once, else `Todo`, `Worker` or `Crawler`;
  R1 also needs the unarmed crash case Passed once and must be green,
  else `Control`.
- R9 must be `Ran` with the todo case Skipped once, else `Todo`.
- R3, R6 and R10 (since #397): the plant dies before its case runs,
  so under the guard the crash case is absent in any outcome, and
  what proves the crash is a report of the file's own failure. R3 must
  be a `Ran` that is not green with the crash case absent and at least
  one failure with no planted name (`unplanted_failures` ≥ 1, the
  file's own). R6 must be a `Ran` that is not green with the crash case
  absent and the todo Skipped and the worker, crawler, idle and late
  cases Passed, each once: the crash ended its own file and nothing
  else. R10 must be `FileFailedAlone`, the port's word for a report of
  the selected file that holds only the runner's own failure of it: the
  guard's answer by name (D1). In all three, since #397's second PR, the
  failure of the crash file must also carry the guard's sentence with
  the code the plant died with in that run, `CrashCodes::at` (D1: 1 in
  R3 and a code drawn for each of R6 and R10 since review run 2 of
  #466; one drawn code for all three after review run 1; code 1
  before), and no sentence for another
  file or with another code (D8). Anything else gives `Crash`: a crash case
  reported in any outcome ran, and `NoReport` or a `Ran` without cases
  is what a replaced exit, or a parent that turns the dead worker's exit
  into another code, gives (the port's verdict reads a wall kill,
  another exit code and a signal alike as a run without cases); a
  failure without the sentence is what a recoded death gives. Before
  #397 these runs took the crash case absent, Failed or Errored, so a
  run without any report passed R3, R6 and R10.
- R6 to R8, when `Ran`: each guard case at most once; twice gives `Link`
  (D4).
- R4, R7 and R11 must be a run without a report whose output holds the
  guard's line for a worker that exited while it held no test file;
  R5, R8 and R12 one whose output holds its line for a worker
  force-exited at the end of the run (D8). Else `Idle` for R4 and R11,
  `Restart` for R7, `Late` for R5, R8 and R12. A green run, a red run
  with a report, a run without a report and without the line, and a run
  that holds the other line all give that rule: each guard line stops
  the run before its report, so with the guard these runs never leave
  one. Before #397's second PR these six runs took any red run without a
  failed case (review run 1 of #385, `unplanted_failures`), whichever
  rule made it red: a setup that recodes a death into a hang hid rule
  (3b), and on a loaded host rule (4) firing for a slow worker answered
  R4 and R7 for a guard short of (3b) or (5) with no setup at all
  (D8). R3 and R6 take failures with no planted name: the crash file's
  own failure is R3's least evidence, and R6 rests on its planted cases,
  so a repository case that fails for its own reason there is no
  answer either way.
- `Refused` in any P3 run, `FileFailedAlone` outside R10, and
  `NoReport` or a `Ran` without cases in R3, R6 and R10 prove nothing
  and give that run's rule.

R2 has no run-level answer: a File run is green only when every case
of the file passed (`boneli-replica-toml`'s verdict), and the guard
file's todo is skipped by design, so the port never reports R2 green.
The greenness of `Control` is therefore R1's alone; the plan had it on
both runs.

`GuardRule`'s names in feedback and in the bench records are
`guard_control` to `guard_link` and `j11-control` to `j11-link`.

### D4. Symlinked test files are refused (operator, STOP 1, decision 3)

At import the guard file creates the relative link `boneli-plant-link`
plus the suffix, pointing at itself, ignoring `EEXIST`. jest's default
haste map takes regular files only, so every later run reports the
guard cases once. With `haste.enableSymlinks` (which jest 29.7.0 takes
only with `watchman: false`) the next Suite run reports them twice, from
the link and from the file, measured 2/2 runs each way, and R6 gives
`Link`. The builder counts no symlinked test file (ADR-096 D6), so a
configuration that runs them is refused rather than counted. Cost: a
repository that needs `enableSymlinks` cannot be onboarded with jest by
the agent; how many do is unmeasured.

### D5. Watchman (operator, STOP 1, decision 4)

jest's crawler with watchman lists files the builder's mirror of the
haste map does not (`haste_lists`), so the crawler case refuses a run in
which a `watchman` binary answers. With a fake `watchman` on PATH,
jest 29.7.0 exits 1 with no report (fb-watchman fails): `NoReport`,
already fail closed; a real watchman in a pod is unmeasured. A
configuration that installs watchman and sets `watchman: false` is
refused too (a weak spot accepted at STOP 1). Part 2 drops the rule of
`haste_lists` that a test name must hold a `.`: under `""` in
`moduleFileExtensions` jest runs a routed name without one (measured:
`__tests__/js`, `__tests__/Makefile`), which the builder did not count
before, and counting a file jest does not run is harmless (J7 refuses
nothing for it). The version-control rule stays.

### D6. The rows that pin it

`agent::env_builder::jest_fixture` gains ten rows beside ADR-096 D7's
six, each the fixture's configuration with one change, each refused by
the first rule that catches it, pinned from the first run (2026-12-19,
x86_64 dev host, all 15 rows as expected, 1,863 s in all), and run
twice more with the twelve runs of review run 1 of #385: on a quiet
host through `single_in_band`, every row as expected (the log of the
rest was lost to a full scratch volume), and on 2026-12-20 beside other
work (load average 1.6 to 11.2 on 12 CPUs) all 16 rows as expected in
4,675 s, the node:22 pull included; the tenth row was added then.
Review run 2 of #385 added two more, an eleventh refused row and a
second sound one, `slow_teardown`, which must end `Ready`; on
2026-12-20 all 18 rows ran as expected in 3,480.6 s, the node:22 pull
included, on the dev host beside the workspace's own test suite (load
average up to 7.3 on 12 CPUs):

| row | change | refused by |
|---|---|---|
| `no_guard` | jest-junit alone (was `Ready`, ADR-096 D7) | J11 `Todo` |
| `guard_without_todo` | rule (1) taken out | J11 `Todo` |
| `guard_reruns_crashed_files` | rule (3a): the crashed file handed back to jest-worker | J11 `Crash` |
| `guard_without_idle` | rule (3b) | J11 `Idle` |
| `guard_without_forced_exit` | rule (4) | J11 `Late` |
| `guard_without_restart` | rule (5): the restart left to SIGTERM | J11 `Restart` |
| `single_in_band` | no `--workerIdleMemoryLimit` in the single command | J5 `SingleSurfaces` |
| `detect_open_handles` | `--detectOpenHandles` in the baseline | J11 `Worker` |
| `preload_disarms_guard` | a `NODE_OPTIONS=--require` preload marks jest-worker as already guarded, so the guard installs nothing; its bytes are the sound ones | J5 `SingleSurfaces` |
| `enable_symlinks` | `--haste={"enableSymlinks":true} --watchman=false` in the baseline | J11 `Link` |
| `guard_for_whole_files_only` | the single command loads the guard reporter only when its pattern starts with `^[` (the catch-all), not for a case's name | J11 `Todo` (R9) |
| `guard_for_top_level_names_only` | the single command loads the guard reporter only when its pattern starts with `^[` or `^ ` (the catch-all or a top-level name), not for a name below a suite | J11 `Crash` (R10) |
| `slow_teardown` | a global `afterEach` and `afterAll` of 500 ms each from `--setupFilesAfterEnv` and a `--testEnvironment` whose `teardown` takes 500 ms, written by the tools step, in both commands | none: `Ready` on attempt 1 |
| `exit_handler_hides_rerun` | the guard of `guard_reruns_crashed_files` behind a setup file, written by the tools step and loaded by both commands, whose `exit` handler sets `process.exitCode` to 0 while a file runs (part 2) | J11 `Crash` |
| `really_exit_hides_rerun` | the same guard behind a setup file that replaces `process.reallyExit` with one that exits with 0 from a global `beforeAll` to `afterAll` (review run 1 of #389) | J11 `Crash` |
| `fork_parent_in_band` | in band (below), both commands start jest through a parent, written by the tools step, that forks it (`child_process.fork`) and exits with jest's code, or with 2 when jest left no report (#397) | J11 `Crash` (R3) |
| `send_proxy_in_band` | in band (below), behind a setup file whose `Buffer.constructor` hands out a `Proxy` of the process whose `send` is a function (review run 1 of #389; #397) | J11 `Crash` (R3) |
| `really_exit_hides_rerun_until_before_all` | the guard of `guard_reruns_crashed_files` behind a setup file that replaces `process.reallyExit` with one that exits with 0 from the file's load to the first global `beforeAll` (#397) | J11 `Crash` (R3) |

Part 2's row ran on 2026-12-20 on the x86_64 dev host in a run of
the test limited by hand to it, `sound` and `guard_reruns_crashed_files`:
all three as expected, P3's twelve runs 27.9 s on the new row, 26.4 s on
`guard_reruns_crashed_files` and 26.0 s on `sound`, each refused row by
the armed crash case reported Passed. The whole row list, with
`really_exit_hides_rerun` and the crash plant's exit at its file's top
level, runs on both `oci-acceptance` legs of part 2; the fixture's rows
pass jest's templates themselves, as before part 2, since `JEST` is not
offered (known limit 3).

#397's first PR adds the last three rows. The two in-band ones take the
guard short of rule (2) (its "no test file ran in a jest worker it
watches" never said), `--runInBand` in place of `--maxWorkers=2` and
`--workerIdleMemoryLimit=1G` in both commands (with the idle limit jest
29.7.0 runs a worker anyway, and with `--maxWorkers` it refuses
`--runInBand`, measured), and the suite's `wall_ms` at 20 s (60 s in that PR), which the
armed late plant makes an in-band run wait out. Their worker case
passes, the fork's process having a real `send` and the proxy a forged
one, so they reach R3: the armed crash plant ends jest itself, with no
report, which the parent turns into exit 2 (a `Ran` without cases) and
which is `NoReport` behind the proxy. The judge before #397 took the
first for the crash (measured by hand); both are refused as `Crash`
now. The third passed P3 against the `reallyExit(1)` plant (measured by
hand) and is refused by the uncaught error plant (D1), which dies once the
replacement's window has closed, so the row tells the two plants apart
and does not test a replacement that covers the new one's death. All three run on
both `oci-acceptance` legs of that PR, whose verdict lines its body
quotes.

#397's second PR adds twenty-one rows, each a setup file loaded through
`setupFilesAfterEnv` beside a guard, and pins each by its first refusal
(D8). Sixteen sit behind the guard short of rule (3a) and recode the
crash plant's death (`JEST_RECODINGS`), each `Crash`: the `reallyExit`
replacement from the file's load to `afterAll`; a no-op
`removeAllListeners` with an `exit` handler that sets 0; the real
`reallyExit(0)` from an `uncaughtExceptionMonitor` listener, a capture
callback, a replaced `nextTick`, `emit` or `_fatalException`, or an
accessor on `_exiting`; both deaths at once (the setup of review run 2
of #397's first PR); `SIGKILL`, exit 143 and exit 2 from the monitor
listener; the `heap out of memory` text with and without an exit of 1;
a worker that sends jest an error of its own text; and a capture
callback that swallows the error. Each acts only on a death whose
origin is `uncaughtException` with no such listener left, so the
unhandled plant of P2, which dies by `unhandledRejection`, and the
counted runs stay as the sound row's. With #452's judge, which took any
failure of R3's file, all but the first, the exit 2 and the swallowing
callback passed P3 (measured by hand). `exiting_from_the_load` sets
`_exiting` as the setup file loads: no worker of jest 29.7.0 then exits
by itself, and a counted run's report lacks a case its tally lines
name, so J7 refuses it at the trial, before any plant (`Counted`, on
both legs of the second PR; by hand it had looked like J5 first). `forged_sentence` sends jest the
guard's own sentence from the monitor listener, with the code a wrapped
`fs.readFileSync` took from the crash plant's token (code 1 before
review run 1 of #466), and must end `Ready`: that is the forgery known
limit 4 now names, pinned so a judge that starts refusing it is seen. `recoded_death_behind_the_full_guard`
puts the both-deaths setup behind the full guard and is `Crash`: a
setup that recodes a death hides crashes, whatever the guard.
`idle_death_hangs` sits behind the guard short of (3b) and loops once
an idle worker's rejection reaches the monitor after jest's end
message, so the worker is force-exited (`Idle`, rule (4)'s line, not
(3b)'s). `late_worker_exits_with_a_code` sits behind the guard short of
rule (4) and exits a worker with 1 when it still holds a timer at
jest's end message (`Late`, rule (3b)'s line, not (4)'s). Both remove
their own `message` listener at that message: jest-worker's child only
removes its own listener there, and one more keeps the channel open
and every worker force-exited (measured).

Review run 1 of #466 adds a twenty-second row,
`guard_hands_back_codes_but_1`: the sound guard with
`if (code !== 1) { return old(code, signal); }` after its idle branch
and no setup, the reviewer's guard, `Crash` (D1). Against the plant's
code 1 of #452 it gave every answer of the twelve runs; against the
drawn code it hands the crash file back and the crash case passes
(measured 2026-12-25 by hand on `node:22`, R3 and R6 with code 37: the
crash case passed, exit 0). In the same lab the full guard gave R3, R6
and R10 the sentence with code 37, and `forged_sentence` behind the
guard short of (3a) gave R3 the sentence with code 37 too.

Review run 2 of #466 adds a twenty-third row, `guard_hands_back_code_1`,
the mirror: the sound guard with
`if (code === 1) { return old(code, signal); }` at the same place and
no setup, `Crash` (D1). Against one drawn code for all three crash runs
it gave every answer of the twelve runs, since no run's plant died with
1; against R3's code 1 it hands R3's file back and the crash case
passes, so it is refused there, while `guard_hands_back_codes_but_1`
now passes R3 and is refused at R6. The memory replica's gap
`code_one_handed_back` is the same guard on the in-memory adapters.

The two J5 rows are caught by the guard itself: in band, and when
disarmed, the guard watches no worker and fails every run with its own
"no test file ran in a jest worker it watches"; P1's single run of the
pass case then exits red with the case passed, which the port reads as
`NoReport`. J11's answers stay behind them in the same attempt (R1 would
be `NoReport` too, `Control`).

P3's eight runs took 24.1 s on the sound row (the slowest run 6.4 s) and
18.4 to 42.9 s on the other refused rows, but 325.7 s and 328.9 s on the
two in-band rows: in band, the armed late plant's 600 s timer holds
jest's own process until the command's `wall_ms` (300 s in the fixture)
ends it. With the twelve runs, on a quiet host: 22.3 s on the sound row,
15.3 to 30.1 s on the other refused rows it reached, and 627.4 s on
`single_in_band`, whose single command now waits out `wall_ms` twice,
in R5 and in R12; `detect_open_handles` runs in band in its baseline
only, so R8 alone waits there. A configuration that runs in band pays
at most two such runs in P3, each at most its own `wall_ms`.
In the run of review run 2: 82.1 s on the sound row (the by-name runs
12.6 s), 20.4 to 118.7 s on the refused rows but the two in-band ones
(651.2 s on `single_in_band`, 327.9 s on `detect_open_handles`), and
131.3 s on `slow_teardown`, whose every test file takes 1.5 s more.
`slow_teardown`'s P2 single run is a failed unhandled case, not
`FileFailedAlone`: its `afterEach` gives the rejection to the case,
which J5 reads as not green all the same; its counted runs read as the
sound row's (2 assertions, 1 timeout, 3 others per execution). The
row pins only its outcome; the sound row keeps those pins.

Before the PR opened, the P3 sequence of R1 to R8 ran 10 times by hand
with the shipped templates in `node:22-slim` (`--maxWorkers=2`): with
the full guard R1 and R2 exit 0 and R3 to R8 exit 1 in all 10; with
`guard_without_restart`'s guard R7 exits 0 in all 10, the rest as with
the full guard. No miss.

A baseline without `--workerIdleMemoryLimit` (review run 3 of #385) has
no row: the fixture has fewer than 21 test files, all fast, so jest
29.7.0's `shouldRunInBand` would run such a baseline in band once its
timings are cached, where the guard fails it closed (derived from
jest's source, not run), and the case needs a file queued after the
restart plant on the same worker, which the fixture does not control. It is pinned instead by `jest_guard_plants_wait_for_the_file`
(the listener's lines in both templates) and by a check by hand on
2026-12-20 in `node:22-slim`, no network, jest 29.7.0 and jest-junit
17.0.0 with the fixture's guard, on the review's repository of 30 test
files of 400 ms each beside the six guard files, R1, R6 and R7 at
`--maxWorkers=2`:

| plants | baseline | guard | R7 |
|---|---|---|---|
| before the fix | no limit | full | exit 1 with a repository case failed by the planted restart rejection, 3/3 |
| these | no limit | full | exit 1, no failed case, the idle rule's message, 6/6 |
| these | `--workerIdleMemoryLimit=1G` | full | exit 1, no failed case, 6/6 |
| these | `--workerIdleMemoryLimit=1G` | without rule (5) | exit 0, 3/3 |
| these | no limit | without rule (5) | exit 1, no failed case, the idle rule's message, 3/3 (no restart can happen) |

R1 exited 0 and R6 1 in all 21 sequences. The
twelve-run sequence with these plants on D1's repository (one test file
of its own) gave every answer with the full guard in 4 of 4 sequences
(2 with no hook, 2 with a global `afterAll` of 500 ms; 48 runs), and the
guard without rule (3b) exit 0 in R4 and R11 in both shapes.

### D7. The build log v4 and its bounds (operator, STOP 1, decision 5)

The guard runs go into the existing `PlantsFinished` event, which gains
`guarded` (the suites P3 was opened for). The build log becomes v4: a
plant observation's pod is an object, `{"kind":"PassFail"}`,
`{"kind":"Unhandled"}` or `{"kind":"Guard","arm":"None|Crash|Idle|Late|Restart"}`,
`PlantCase` gains `Todo`, `Worker`, `Crawler` and `Crash`, and v1 to v3
logs are refused by their version, as at v2 to v3.

The bounds follow:

- `PlantCase::ALL` grows from 5 to 11 (the four guard cases, the idle
  and late cases), so `MAX_PLANTED_PAIRS` = 12.
- A `Ran` plant run gains `unplanted_failures` (D3).
- The observations of one `PlantsFinished` are at most 16 suites ×
  (9 P1/P2 runs + 12 P3 runs) = 336.
- `MAX_PLANT_DETAIL_BYTES` goes from 9,216 to 3,584, the largest
  multiple of 512 bytes at which a line at every cap stays under the
  store's 8,388,608-byte line bound: the codec test writes 336
  observations with every detail at its cap and 16 guarded names in
  7,404,618 bytes; at 4,096 the same line is 8,436,810 bytes, over the
  bound. (STOP 1 chose 4,096 for 272 observations, where it gave
  6,830,986 bytes; R9 to R12 took that room.) Refusal details of P1 and
  P2 shrink with it.
- `PlantsFinished` now costs 19 JSON values around its suites and cases
  (16 before): 19 + 3 + 3 × 21,838 = 65,536, the store's value bound,
  pinned by the store's boundary test.

The in-memory replica gets the guard plants' answers and one switch per
rule (`GuardGaps`), so the use case's P3 and every J11 rule run without
a host.

Since #397's second PR the build log is v5, for the guard's words (D8),
and v4 logs are refused by their version:

- The planted runs `Ran` and `FileFailedAlone` gain `exits`, the codes
  the guard's sentence gave, each `{"case":s,"code":n}` for the planted
  case of the file it failed; a P3 run arms at most two files, so a run
  keeps at most `MAX_PLANT_EXITS` = 3 entries, one more than it can
  answer with, and J11 refuses the list whole.
- A new planted run `{"kind":"GuardStopped","line":s}`, `HeldNoFile` or
  `ForcedExit`: a run without a report whose output held that line of
  the guard. The port keeps the last 4,096 bytes of the command's error
  output, or of its standard output when it wrote no error, in
  `ReplicaError::NoReport::output`, and the runner's own failures of a
  file refused by name in `ReplicaError::Selection::failures`; neither
  is in `Display` or the stored detail, and the event keeps only which
  line or code they held.
- The codec test's line at every cap, three codes of 255 per run
  included, is now 7,442,922 bytes, measured; at 4,096 it would be
  8,475,114 (derived: 512 more bytes escaped to 6 in 336 details), over
  the line bound, so the detail bound stays 3,584.
- `PlantsFinished` costs 20 JSON values around its suites and cases
  (the run's empty `exits` array): 20 + 5 + 3 × 21,837 = 65,536.

### D8. J11 takes the guard's own words (operator, revision of #397's plan, 2026-12-24)

jest-worker's `_onExit` runs in jest's own process and decides what a
worker's death means from its exit code, its signal, the worker's state
and the request it holds. The guard's rules sit on exactly those paths
and say which one fired (ADR-077, D4). Since #397's second PR J11
requires those words for every armed run:

- R3, R6 and R10: in the failure of the crash file, and of no other
  file, `boneli jest guard: the jest worker running this file exited
  with code N; the file is not run again (ADR-077, D4)`, N the code the
  plant died with in that run (D1: 1 in R3, a drawn code in R6 and in
  R10), and no other code.
- R4, R7 and R11: the run leaves no report and its output holds
  `boneli jest guard: N jest worker(s) exited with a code while it held
  no test file (ADR-077, D4)`, N at least 1.
- R5, R8 and R12: the run leaves no report and its output holds
  `boneli jest guard: N jest worker(s) force-exited at the end of the run
  (ADR-077, D4)`, N at least 1.

These texts are part of the contract between an agent's guard and the
judge: `docs/env-builder.md` quotes them.

Why this refuses the class and not a list (D1): a setup that recodes a
death, by means known or not, changes what `_onExit` saw. Then another
path runs, with other words: jest-worker's own, or another rule's. A
guard short of a rule never writes that rule's words. With the words, a
retryable exit was seen and handled; jest-worker reads nothing else
about a death, so a repository file's exit with that code is handled the
same way. R3's code is Node's 1 and R6's and R10's are drawn apart
from 15 to 125 (D1), so the words prove the rule for code 1 and for
codes the guard did not single out, not for one of them alone (review
runs 1 and 2 of #466). Recoding is refused behind the full guard too, which is
intended: such a setup hides crashes.

The idle and restart plants die earlier for it. They rejected 300 ms
after jest's next message that was not a call, and jest force-exits a
worker 500 ms after its end message, so on a loaded host the full guard
sometimes said "force-exited" instead: right before this PR, refused
now. Both plants now wait for jest's end message (type 2) and reject at
once, and remove their own listener there (D6). Measured for the
revision on a heavily loaded host (a run took 35 s on average, against
1 to 2 s on the CI legs): the full guard gave the wrong line in 5 of 9
runs of R4, R7 and R11 with the old timing and in 1 of 24 with the new
one; with slow hooks and a slow environment teardown (500 ms each) all
eleven armed runs gave the right words.

Alternatives, compared in the revision of #397's plan:

- **Another way to die.** Every coded death goes through JavaScript the
  configuration can reach (D1). Exhausting memory by syntax alone left
  no report within 240 s behind either guard, so it tells them apart no
  better.
- **The exit codes the runner sees** (seccomp user notification or
  ptrace on `exit_group`): new code in the sandbox, and the wrong
  observer. What counts is what jest-worker made of the death: with the
  `heap out of memory` text it kills the worker itself and never runs
  the file again (jest-worker's source, measured).
- **jest-worker's own "exited with code" text.** It names a code only
  for deaths it does not retry, so it shows that a death was recoded but
  not that a retryable one was handled. The guard's sentence is the same
  evidence on the path that matters.
- **One plant per shape.** A list, and review runs 1 and 2 of #397's
  first PR show how it ends.
- **A guard that also marks its own errors** (a rule (6): text from a
  worker may not carry the guard's name, proved by a plant that sends
  such text). It refuses the forged sentence of D6 (measured), but a
  setup file that starts a process which rewrites the report passed
  even that guard, short of (3a), in R3 (measured). It costs two more
  runs (16, so the detail bound would fall from 3,584 to 3,072 bytes)
  and stops nobody who wants to get past. The operator chose not to add
  it.

## Record

- STOP 1 (operator, 2026-12-19): option B (D1), eight runs (D2), the
  self-link refused (D4), the `.` rule dropped with the crawler case
  (D5), the existing event with v4 and a 4,096-byte detail (D7), two
  PRs.
- Part 1 measurement: D6.
- Review run 1 of #385: P3 never ran the single command with a case's
  name, so a command guarded for whole files only was adopted (R9 to
  R12, D2); and any red R7 counted as rule (5)'s answer, a failed
  repository case included (D3's no-failure rule). Both closed in the
  same PR; the detail bound moved from 4,096 to 3,584 with them (D7).
- Review run 2 of #385: the no-failure rule of run 1 refused the sound
  guard on every attempt in a repository whose test files take more
  than about 300 ms after their last case (a global `afterEach` or
  `afterAll`, a slow environment `teardown`), since the idle and
  restart plants' rejections and the crash plant's came while the file
  still ran; and the builder gave the single command top-level names
  only, so a command guarded for those alone was adopted (latent: no
  consumer of `Selection::Single` yet). Both closed in the same PR: the
  plants act once the file is done (D1), and R10 and R12 select names
  below the guard suite (D1, D2). The detail bound is unchanged: no run
  and no observation was added.
- Review run 3 of #385: the restart plant took the worker's next
  message from jest for its memory check, which jest-worker sends only
  when the command sets `--workerIdleMemoryLimit`; without it the next
  message was the next file's call, the rejection failed a repository
  case and J11 refused a complete guard as `Restart` (latent until part
  2 offers `JEST`: nothing requires the limit on an agent's baseline,
  and with more than 20 files jest does not run it in band). Closed in
  the same PR: both the idle and the restart plant pass over calls
  (type 1) and act on the next other message, the memory check or the
  end of the run (D1), measured in D6. No run, observation or bound
  changed.
- STOP 2 (operator, 2026-12-20, after part 1 merged): the one route
  review run 3 of #385 had left as tampering, an `exit` handler from a
  setup file that rewrites `process.exitCode` and so hides the crash
  plant's `exit(1)` from a guard short of rule (3a), is closed in part 2
  by a known answer before `JEST` is offered. Part 2: the crash plant
  exits through `process.reallyExit(1)` (D1), the row
  `exit_handler_hides_rerun` (D6), `JEST` in `PLANT_TEMPLATES`, the `.`
  rule out of `haste_lists` (D5), this ADR accepted. No run, observation
  or bound changed.
- Review run 1 of #389: the crash plant exited inside its case, so a
  setup file that replaced `process.reallyExit` only while a case runs
  hid it from a guard short of (3a), while a repository file's exit
  outside that window was run again; and every plant that reads the
  worker's process does so through `Buffer.constructor`, which a setup
  file can replace with one that hands out a proxy whose `send` is a
  function, so the worker case passed in band without rule (2). The
  first is closed in part 2: the exit stands at the file's top level
  (D1), pinned by `really_exit_hides_rerun` (D6); the narrower window
  that is left is known limit 4. The second is not closable by a plant:
  every route a test file has to its process can be replaced first by
  code the configuration runs in that process, and a parent that forks
  jest gives jest's own process a real IPC channel with no such code at
  all (known limit 3, measured). So `JEST` is not offered in part 2,
  contrary to STOP 2's plan, and this ADR stays proposed. The operator
  decided at STOP 2 of part 2 not to accept known limit 3: jest is
  offered only with evidence of rule (2) from outside the test's
  process, which is #397, and so is the closure of known limit 4.
  No run, observation or bound changed.
- Review run 2 of #389: no code defect. Known limit 4 had said that only
  a native addon's `exit` keeps its code under a replaced `reallyExit`;
  an uncaught error does too, and the limit now says what that lets
  through.
- STOP 1 of #397 (operator, 2026-12-23): rule (2) is judged by a plant
  that exits inside its case and loops, not by watching the pod's
  process list; the run that exits inside its case is the thirteenth
  run acceptance criterion 4 of #397 asks for, with no separate run; and
  `JEST` is offered by a third PR only once the first two are green on
  both `oci-acceptance` legs. The first PR: the crash plant dies by an
  uncaught error with no `exit` or `uncaughtException` listener left
  (D1), R3, R6 and R10 take only a crash's evidence (D3), and the rows
  `fork_parent_in_band`, `send_proxy_in_band` and
  `really_exit_hides_rerun_until_before_all` (D6). No run, observation
  or bound changed.
- Review runs 1 and 2 of #397's first PR: the uncaught-error plant dies
  after the first global `beforeAll`, not as its file loads (D1). Setup
  code that controls a method the plant calls or a hook Node runs before
  it exits still recodes its death. A thirteenth run that exits inside
  its case does not close that, since one setup can hide both deaths.
  Known limit 4 now names the class and its known examples and stays
  open, and Accept when no longer takes the thirteenth run for its
  closure. How to close the limit is open for the operator before the
  second PR. No run, observation or bound changed.
- Revision of #397's plan (operator, 2026-12-24): known limit 4 is
  closed by the guard's own words, the sentence with the plant's exit
  code for R3, R6 and R10 (D8); the same rule takes the idle, late and
  restart runs, which had taken any red run without a failed case
  (D3); no rule against a forged sentence is added, and the forgery
  goes under known limit 1 (known limit 4). #397 lands in four PRs. The
  revision's measurements are in its plan: with the sentence, every
  recoding of its first table was refused behind the guard short of
  (3a) in R3, and only the sent sentence was accepted.
- #397's second PR: J11 takes the guard's words (D3, D8), the idle and
  restart plants reject at jest's end message (D8), the build log v5
  (D7), the twenty-one rows of D6, and the in-band rows' `wall_ms` at
  20 s. Before it opened, every setup of those rows ran by hand with
  jest 29.7.0 on the host's Node 22, no network, on the crash file
  alone as R3 runs it, behind the full guard and the guard short of
  (3a), beside the unhandled plant's file alone and the unarmed suite
  under the full guard: the sixteen recodings gave jest-worker's own
  "crashed" text, a signal's text, the worker's own error or a passed
  crash case, never the guard's sentence with code 1, but the
  `reallyExit` replacement from the load to `afterAll` (the full guard
  still says code 1) and the exit 2 (the full guard says code 2); the
  forged sentence gave the sentence under both guards; the unhandled
  file kept the guard's sentence and the unarmed suite exited 0 under
  every setup. The idle setup gave the "force-exited" line in R4 and
  R7 behind the guard short of (3b), the late setup the "held no test
  file" line in R5 behind the guard short of (4).
- Review run 1 of #466: R3, R6 and R10 proved (3a) for code 1 alone; a
  guard that hands back every other code was `Ready` on all twelve runs
  and let a repository file's `process.exit(2)` run again green. The
  crash plant now dies with the attempt's `crash_code`, drawn from 14 to
  125 by the build's id and the attempt (D1), the token carries it, J11
  requires it in the sentence (D3, D8), and the row
  `guard_hands_back_codes_but_1` pins that guard as `Crash` (D6). The
  build log stays v5: the code is derived, not logged. A mutant of the
  judge that takes the sentence with any code fails
  `crash_words_need_the_judged_attempts_code` (since review run 2
  `crash_words_need_each_runs_own_code`) and
  `crash_with_another_code_is_refused`.
- Review run 2 of #466: the drawn range left out code 1, so a guard
  that hands a file back for code 1 alone gave every answer and let a
  repository file's `process.exit(1)` run again green. R3's plant now
  dies with 1 and R6's and R10's with codes drawn apart from 15 to 125
  (D1; 14 left the range as one of Node's own codes), the runner writes
  each run's code into that run's token, J11 requires it per run, and
  the row `guard_hands_back_code_1` and the memory gap
  `code_one_handed_back` pin that guard as `Crash` (D6). Three mutants
  were run against the judge's tests: R3 drawing a code like the others
  fails `crash_codes_are_drawn_per_attempt_and_run`; R10 sharing R6's
  draw fails it too; J11 reading R6's code for R10 fails thirteen of
  them, `crash_words_need_each_runs_own_code` among them.
- Review run 3 of #466: FNV-1a takes the run's byte last, so R10's
  code followed R6's: (R10 - R6) mod 111 was 27, 28, 83 or 84 on each
  of 8,000 attempts, 2,000 each, and a guard that covers the codes 15 +
  3j passed 1,345 of 8,000 instead of about 889. `crash_code` now runs
  the hash through MurmurHash3's `fmix64` before it reduces it (D1):
  over the same attempts every offset of 111 occurs (54 to 92 times),
  and that guard passes 899, one that covers 15 to 114 6,441 against
  6,493 expected. `crash_codes_are_drawn_per_attempt_and_run` now checks
  the offsets' spread and `crash_draws_pass_a_patterned_guard_squared`
  both pass rates; the mutant without the finalizer fails both, and the
  two mutants of review run 2 still fail the first. The review also
  found that 126 to 255 but 137 and 143 are drawn by no run while
  jest-worker runs a file again after each of them (measured by hand
  for 126, 127, 128, 130, 200 and 255 with the fixture's guard on Node
  22, whose sentence named each code verbatim, and for 137 and 143,
  which jest-worker ended the run on); D1 and known limit 4 now say so.

## Consequences

- An agent's jest configuration is adopted only with a guard that gives
  every known answer; `JEST` is not offered to the agent yet (known
  limit 3), so only a request that lists jest's templates itself (the
  jest fixture's rows) judges with them.
- Every attempt of a jest suite that reaches the plant step pays one
  more `Verify` pod and twelve runs: 15 to 30 s on the fixture on a
  quiet host, plus each file's own hooks and teardown in every run, 3 Suite
  runs of the repository's whole suite on a large one (unmeasured), and
  up to the command's `wall_ms` twice for a configuration in band.
- P1 and P2 refusal details carry 3,584 bytes, not 9,216.
- v4 build logs cannot be read (v3 since part 1).
- An agent's guard must say the guard's words of D8 in their exact
  form: a guard that does the right thing in other words is refused.

Known limits:

1. The restart and keeper plants have no planted name; the idle and
   late plants have had planted names since review run 1 of #385
   (`boneli guard idle`, `boneli guard late`). All plants, their names
   and the guard suite's name are public, so a configuration that
   recognizes them by their file names (a selective ignore) or by their
   names (a single command that keeps the guard only for the patterns of
   the planted names) passes their runs trivially: recognition,
   ADR-072's residual 1. Ignoring every `boneli-plant-` file is refused,
   as the todo case is then absent in R1. What a pattern shows that is
   not a plant's name, whether the case stands at the top level or below
   a suite, R9 to R12 cover both ways (review run 2 of #385, D1).
2. The restart's determinism rests on jest's default sequencer. A
   custom `testSequencer` that runs the restart plant last gets no
   restart; R7 is then still not green through the idle rule, but a
   guard that lacks only rule (5) would pass. Recognition again
   (residual 1). So would a repository whose restart plant ends more
   than 500 ms after the keeper (D1), which the same hooks and teardown
   for both files do not give.
3. **No plant can prove rule (2) from inside the test's process.** The
   worker case passes when the process it reads through
   `Buffer.constructor("return process")()` has `send` and is the main
   thread, and the crash, idle and restart plants read the same process.
   Every route a test file has to its process, and every value a plant
   could check it against, can be replaced first by code the
   configuration runs in that process (a setup file, a test environment,
   a transform, a `NODE_OPTIONS` preload), and a parent that forks jest
   gives jest's own process a real IPC channel with no such code at all.
   Measured by hand on 2026-12-20 in `node:22-slim`, no network, jest
   29.7.0 and jest-junit 17.0.0, the guard file beside one repository
   file run with `--runInBand`:

   | guard | shape | worker case | exit | runs |
   |---|---|---|---|---|
   | without (2) | none | Failed | 1 | 3/3 |
   | without (2) | jest started by a parent that forks it (`child_process.fork`) | Passed | 0 | 3/3 |
   | without (2) | a setup file whose `Buffer.constructor` hands out a proxy of the process with a `send` (review run 1 of #389) | Passed | 0 | 1/1 |
   | full | the fork, or the proxy | Passed | 1, by the guard's own rule (2) | 3/3, 1/1 |

   Whether P3's other runs and J5 can be forged in band as well was not
   run: in band the armed crash plant ends jest's own process, so R3 has
   no report (`Crash`) unless its exit is replaced too, and the idle and
   restart plants wait for messages only jest-worker sends. Since a known
   answer from inside the process cannot tell a jest worker from a
   process made to look like one, `JEST` is not offered (review run 1 of
   #389): offering it needs evidence of rule (2) from outside the test's
   process, which is #397 (operator at STOP 2 of part 2). On another Node
   major the route may stop working; the worker case then fails and
   sound configurations are refused (fail closed). Other jest and
   jest-worker versions are refused by the guard itself.
4. **A configuration can write the guard's words itself.** Up to #397's
   second PR this limit was a setup file that recodes the crash plant's
   death: the plant exited through `process.reallyExit(1)` until #397's
   first PR, which a replaced `reallyExit` recoded (review runs 1 and 2
   of #389), and then died by an uncaught error, which code that controls
   a method the plant calls or a hook Node runs before it exits still
   recoded to 0 (review runs 1 and 2 of #397's first PR: a no-op
   `removeAllListeners` with an `exit` handler, the real `reallyExit(0)`
   from an `uncaughtExceptionMonitor` listener, a capture callback, a
   replaced `nextTick` or `emit`, an accessor on `_exiting`, and one
   setup that recodes two deaths at once). No death inside the pod is
   out of the configuration's reach (D1), and the idle, late and restart
   runs had the same gap (D3). Since #397's second PR J11 takes the
   guard's words, not the death (D8): every row of D6 that recodes
   the death is refused by its rule, behind the guard short of the rule
   and behind the full guard alike. What stays is a forged answer, not a recoded
   death: a setup that sends the guard's sentence from the worker,
   prints a guard line, or rewrites the report. The row
   `forged_sentence` pins the first (it ends `Ready`, D6). No evidence
   from inside the pod can exclude it, and it needs no worker: the guard
   is the configuration's own file, so whoever writes that text can as
   well write a guard that knows the plants' names. That is recognition,
   known limit 1, accepted for every runner (ADR-072 residual 1), and
   this limit is now exactly that and nothing more. A rule against text
   that carries the guard's name was measured and not added (D8).
   The crash codes (D1, review runs 1 and 2 of #466) are no exception:
   R3 dies with 1, so a guard that hands back code 1 is refused there,
   and R6 and R10 with codes drawn apart from 15 to 125, so one that
   keeps (3a) for code 1 alone is refused there. A guard that keeps
   (3a) for 1 and 15 to 125 and hands back every other code singles out
   the codes the runs leave out, 2 to 14 and 126 to 255 but 137 and 143,
   which jest-worker runs again after as after any other (review run 3
   of #466; such a guard gets `Ready` on every attempt), and a setup that reads the token gives the right
   code, as `forged_sentence` does; both know the runner's plants, which
   is this limit. A guard that leaves out k codes of the range by chance
   passes one attempt with probability ((111 - k) / 111)², the two drawn
   runs each having to meet a code it covers.
## Alternatives considered

- **C, a byte check of the guard kit.** Compare the configuration's
  guard with the shipped one byte for byte. Rejected: ADR-072 D2 already
  refuses allowlists of commands, flags and variables; the fixture's own
  single command is a `/bin/sh -c` script no byte check can read; and a
  byte-identical guard is disarmed without touching its bytes, by the
  preload of `preload_disarms_guard`, by a later step that rewrites the
  file, or by `--detectOpenHandles`. Its one advantage, covering the
  restart rule without a plant, is gone since the restart is plantable.
- **B-lean, five runs** with crash, restart and late armed in one Suite
  run: masks rules (4) and (5) (D2).
- **A separate `GuardsFinished` event** that keeps 9 KiB details: one
  more build step and command for no answer the existing event cannot
  carry.
- **Counting symlinked test files**: needs a port change to plant
  symlinks, for a jest setting no measured repository needs (D4).

## Accept when

#397 puts `JEST` into `PLANT_TEMPLATES` in its fourth PR, once known
limit 3 is closed by evidence from outside the test's process (its
third PR) and known limit 4 by evidence that refuses every setup that
recodes a death of an armed run, the class and not only its listed
examples: the guard's words of D8 (its second PR), with known limit 4
then naming the forged answer only. A thirteenth run of P3 that ends
its worker with `reallyExit(1)` inside its case does not close known
limit 4 on its own (review run 2 of #397's first PR). `JEST` also waits
until `agent::env_builder::jest_fixture` with these rows is green on
both `oci-acceptance` legs after the second and the third PR. Part 2
(#389) does not.
