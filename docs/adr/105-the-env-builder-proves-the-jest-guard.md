# ADR-105: The environment builder proves an agent's jest guard by known answers

- Status: proposed
- Date: 2026-12-19

Amends ADR-072 (a judge rule J11 and a third plant pod, P3) and closes the
question ADR-096 D7 left open. Both stay as written; this ADR is the
record of the change.

#349. The work lands in two PRs. Part 1 (this ADR, proposed there) adds
the proof: the guard plants, pod P3, the judge rule J11, the build log v4
and the jest fixture's rows; `JEST` is still not offered to the agent.
Part 2 offers `JEST` through `PLANT_TEMPLATES`, drops the `.` rule from
`haste_lists` (D5) and accepts this ADR.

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
| (3a) crashed file not rerun | `boneli plant crash`, armed, rejects once per run (a mark file), then passes | case missing, exit 1 | Passed after jest-worker's retry, exit 0 |
| (3b) idle worker's coded exit | armed, a rejection 300 ms after the case passed | exit 1, 7/7 | exit 0, 7/7 |
| (4) forced exit at the end | armed, a ref'd 600 s timer that rejects, so the worker cannot end by itself | exit 1, 7/7 File + 7/7 Suite (2.8 to 3.2 s a run) | exit 0, 7/7 + 7/7 |
| (5) memory restart judged | armed, the worker's `memoryUsage` reports a heap of 2^53 - 1 bytes and a rejection follows 300 ms later; a keeper file holds the run open until the case ran and 500 ms more | exit 1, 24/24 at `--maxWorkers` 1, 2 and 4 | exit 0, 24/24 |
| (6) U+FFFD | none | | without it jest-junit writes an unreadable report: `NoReport`, never a pass |

A restart cannot happen in a single-file run (END reaches the worker
during the memory check, and the guard then cancels the restart), so
rule (5) is proven on the baseline command only, the one command where a
restart can follow a file. Without the keeper the restart happened in 4
of 5 and 7 of 8 runs; the restart plant is padded to 32,768 bytes
(`GUARD_RESTART_BYTES`) and takes 200 ms unarmed, so jest's default
sequencer runs it before the keeper both on a fresh cache (by size) and
on a warm one (by its last duration).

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

The crawler case `boneli plant crawler` passes only when
`spawnSync("watchman", ["--version"])` fails with `ENOENT` (D5).

Each plant is armed as P1's tokens are (ADR-072, D7): before the run
that arms it, the builder plants an empty token `<file name>-run-NN-<id>`
beside it, NN the run's number; the plant acts when the newest token of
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
| R10 | crash | Single, the crash case |
| R11 | idle | Single, the idle case |
| R12 | late | Single, the late case |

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
- R3, R6 and R10: the crash case absent, Failed or Errored; Passed or
  Skipped gives `Crash`. R10 also takes `FileFailedAlone`, the port's
  word for a report of the selected file that holds only the runner's
  own failure of it: the guard's answer by name (D1).
- R6 to R8, when `Ran`: each guard case at most once; twice gives `Link`
  (D4).
- R4 and R11 must not be green, else `Idle`; R5, R8 and R12 else
  `Late`; R7 else `Restart`. Not green is `Ran { green: false }` or
  `NoReport`; these six runs accept `NoReport` because their answer is
  the run's, and no other run does. A `Ran` one must also hold no Failed
  or Errored case, planted or not (`PlantRun::Ran::unplanted_failures`
  counts the cases with no planted name), else the same rule (review run
  1 of #385): with the guard every case of these runs passes or is
  skipped (measured, D1), so a red that comes with a failed case may be
  that case's alone, a flaky or folder-listing repository test in R7
  for one, and proves no rule. This also closes what was known limit 3
  of the first draft, a keeper that fails on purpose and so turns R7
  red. R3, R6 and R10 take failed cases: the crash file's own failure is
  their answer.
- `Refused` in any P3 run, and `FileFailedAlone` outside R10, prove
  nothing and give that run's rule.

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
refused too (a weak spot accepted at STOP 1). In part 2, `haste_lists`
drops its rule that a test name must hold a `.`: under `""` in
`moduleFileExtensions` jest runs a routed name without one, which the
builder does not count today, and counting a file jest does not run is
harmless (J7 refuses nothing for it).

### D6. The rows that pin it

`agent::env_builder::jest_fixture` gains ten rows beside ADR-096 D7's
six, each the fixture's configuration with one change, each refused by
the first rule that catches it, pinned from the first run (2026-12-19,
x86_64 dev host, all 15 rows as expected, 1,863 s in all), and run
twice more with the twelve runs of review run 1 of #385: on a quiet
host through `single_in_band`, every row as expected (the log of the
rest was lost to a full scratch volume), and on 2026-12-20 beside other
work (load average 1.6 to 11.2 on 12 CPUs) all 16 rows as expected in
4,675 s, the node:22 pull included; the tenth row was added then:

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

Before the PR opened, the P3 sequence of R1 to R8 ran 10 times by hand
with the shipped templates in `node:22-slim` (`--maxWorkers=2`): with
the full guard R1 and R2 exit 0 and R3 to R8 exit 1 in all 10; with
`guard_without_restart`'s guard R7 exits 0 in all 10, the rest as with
the full guard. No miss.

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

## Consequences

- An agent's jest configuration is adopted only with a guard that gives
  every known answer; `JEST` can be offered (part 2).
- Every attempt of a jest suite that reaches the plant step pays one
  more `Verify` pod and twelve runs: 15 to 30 s on the fixture, 3 Suite
  runs of the repository's whole suite on a large one (unmeasured), and
  up to the command's `wall_ms` twice for a configuration in band.
- P1 and P2 refusal details carry 3,584 bytes, not 9,216.
- v3 build logs cannot be read.

Known limits:

1. The idle, late, restart and keeper plants have no planted name, and
   all plants are public, so a configuration that recognizes them by
   their file names (a selective ignore) passes their runs trivially:
   recognition, ADR-072's residual 1. Ignoring every `boneli-plant-` file
   is refused, as the todo case is then absent in R1.
2. The restart's determinism rests on jest's default sequencer. A
   custom `testSequencer` that runs the restart plant last gets no
   restart; R7 is then still not green through the idle rule, but a
   guard that lacks only rule (5) would pass. Recognition again
   (residual 1).
3. The worker and restart plants read the real process through
   `Buffer.constructor("return process")()`, measured on Node 22 only.
   On another Node major it may stop working; the worker case then fails
   and sound configurations are refused (fail closed). Other jest and
   jest-worker versions are refused by the guard itself.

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

Part 2 is merged with `JEST` in `PLANT_TEMPLATES`, after
`agent::env_builder::jest_fixture` with these rows is green on both
`oci-acceptance` legs.
