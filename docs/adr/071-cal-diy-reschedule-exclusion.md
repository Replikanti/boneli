# ADR-071: Cal.diy's unit baseline excludes reschedule.test.ts

- Status: accepted
- Date: 2026-12-08

Amends ADR-058 D10: Cal.diy's exclusions (none → `reschedule.test.ts` on
both legs) and the `unit` suite's `min_passed` (4,104 → 4,086). ADR-058
is accepted and stays as written (docs/adr/README, lifecycle); its D10
still reads "Exclusions: none" and 4,104, and this ADR is the record that
replaces those two lines. Everything else in D10 holds.

#250. One test file of Cal.diy's `unit` suite fails the baseline now and
then although every one of its cases passes. This ADR records why the
file leaves the baseline on both architectures, the evidence that names
it, the check that the failure it causes is still caught elsewhere, and
the numbers the configuration carries.

## Context

`replicas/cal-diy.toml` runs Cal.diy's vitest suites at commit
`ae027bb7` (ADR-058 D10). No failure is tolerated (ADR-058 D7): a suite
that exits with `failure_exit` (1) while its report holds no failed or
errored case is `NoReport`, "the exit status and the report disagree".

**The mechanism** (read at the pinned commit). The round-robin cases of
`packages/features/bookings/lib/handleNewBooking/test/reschedule.test.ts`
call `expectSuccessfulRoundRobinReschedulingEmails` of
`packages/testing/src/lib/bookingScenario/expects.ts`, which calls
`vi.waitFor` two or three times and awaits none of them. `vi.waitFor`
retries its callback every 50 ms and rejects after 1,000 ms (vitest's
defaults; the helper sets neither). When an email has not arrived within
that second, the rejection lands after the case has already passed. Vitest
reports it as an unhandled error, writes a report in which every case
passed, and exits 1. The verdict is `NoReport`, and the whole baseline
fails. `git grep` on the pinned commit finds the helper called only in
`reschedule.test.ts` (5 call sites) and `vi.waitFor(` only in
`expects.ts` (4 calls, all in this helper). The file has 18 cases.

**Measured** (#250's plan, from the Actions API: every completed
`replica-acceptance` run from 2026-12-04 to 2026-12-08 12:13 UTC, 84
`cal-diy` legs plus 2 diagnostic full unit runs on arm64):

| | x86_64 | arm64 |
| --- | --- | --- |
| Full unit runs that included the file | 41 | 43 (41 baselines + 2 "without its exclusions") |
| Runs with the file's rejections | 1 (run 48038292553: 3 `Unhandled Rejection`s, exit 1, 4,146 passed, `NoReport`) | 0 |
| Unit baseline wall time | 143-260 s; the failing run took 258.5 s, 1 of the 12 runs at 240 s or more, 0 of the 29 below | 104-184 s |
| The file alone | 18 of 18 passed, exit 0 (run 47301699759, the one run that excluded it) | — |

- The dev host (x86_64, a pod of 3 CPUs, the unit suite in 573-655 s)
  failed 2 of 2 runs this way (ADR-058 D10).
- On the runners: 1 in 84 full unit runs pooled; 1 in 41 (2.4 %) on the
  x86_64 leg, whose 95 % interval reaches about 13 %.
- arm64's 0 of 43 is what a rate of 1 in 41 gives with probability
  (40/41)^43 = 0.35: the runs cannot tell the two legs apart.
- The 1 in 35 in the issue came from one day's count and is superseded
  by these numbers.

## Decision

### D1. The exclusion, and why

The `unit` suite gets, on both architectures,
`["--exclude", "packages/features/bookings/lib/handleNewBooking/test/reschedule.test.ts"]`
(ADR-058 D5). The path is exact and from the workspace root, with no
wildcard: vitest's `--exclude` is a glob relative to its root, which is
the workspace (the suite passes no `--dir`), so a `./` or `/workspace/`
prefix, a blank or a look-alike character keeps nothing out. vitest's
file filter, by contrast, is a substring match, which is why a single test
of the file still runs it (D5 of ADR-058: a selection by name runs
whatever the exclusion says).

Why this file leaves the baseline rather than staying in it: the failure
comes from the test's own helper, not from the code under test, and no
change to the verdict can make such a run green without tolerating a
failure. ADR-058 names this remedy for a flaky test: "a flaky test fails
the baseline in every run it fails, until a human (or #14) excludes it"
(Consequences).

Why both legs (#250 STOP 1, decision 2): the cause is a 1,000 ms timeout
in the helper, not the architecture. Failures follow slow runs: the dev
host failed 2 of 2 at 573-655 s, x86_64 failed 1 of the 12 runs at 240 s
or more and 0 of the 29 below, and arm64 never ran longer than 184 s.
The fix gate of #17 runs on the operator's host, not on GitHub's runners,
and a slow host is where the file fails. arm64 has no failing run, so its
exclusion names the mechanism and the x86_64 runs instead of a run of its
own.

### D2. The evidence such an exclusion names

ADR-058 D5 asks an exclusion to name its evidence. For a failure the
report cannot attribute to a case and that depends on the host's speed,
the evidence is:

- the failing runs and the measured rate (Context);
- the mechanism, read in the source at the pinned commit (Context);
- the file on its own, and the suite without its exclusions, both run by
  `replica::cal_diy` after the baseline in every run, under the same
  load, and printed: the "on its own" and "without its exclusions"
  lines. They show the day the pinned commit no longer needs the
  exclusion (a helper that awaits its `vi.waitFor`), and the exclusion
  is removed then.

Every run also checks that the glob keeps a file out (the driver's
"keeps out no file" assertion of ADR-068) and that no case of the file is
in the baseline's report (`Checks::unreported`). On Cal.diy the driver's
static-parse listing counts no case at all ("0 of 0 listed case(s)"), so
the 18 cases come from the run counts instead: the baseline passes
4,128, the suite without its exclusions 4,146, and the file alone 18
(Accept when).

### D3. The probe: a rejection elsewhere is still caught

An exclusion must not hide the failure class it was made for. After the
single tests and before the pod closes, `replica::cal_diy` plants
`packages/boneli-probe/unhandled-rejection.test.ts` in the pod's
workspace and runs the `unit` suite's baseline on this platform on that
file alone, exclusion arguments included: the file filter after the
baseline's own arguments and before the exclusions, where vitest reads
`--exclude` after a file filter (ADR-058 D5). Its report goes to
`/tmp/boneli-probe.xml`, not `tests.junit`, so the layout check keeps
reading the baseline's report. The probe's two cases pass:

1. one calls `Promise.reject(new Error(...))` with no handler;
2. one leaves `vi.waitFor(() => { throw ... }, { timeout: 50, interval:
   10 })` unawaited and then awaits a 500 ms timer, the shape of
   `reschedule.test.ts`.

The test requires exit 1, a report of exactly those two cases, both
passed, and the verdict of `verdict::baseline` on that suite alone to be
`NoReport` with "disagree". A probe vitest did not collect
(`passWithNoTests` exits 0 with no case) or whose rejections did not fire
fails that assertion; a report that was never written fails the case
count before it. The file and the report are removed afterwards.

The numbers: a 50 ms timeout runs the callback about five times at the
10 ms interval and rejects well inside the case; the case waits 500 ms,
10 times that, so the rejection lands while the case still runs on any
host that runs the suite at all, and the wait costs half a second. The
probe is one vitest run of one file per leg: 1.2-2.7 s in the PR's runs
(Accept when).

Three unit tests in `boneli-replica-toml` pin the same on the shipped
configuration with no pod: the exclusion is exactly those two arguments
on both architectures and in `unit` only
(`cal_diy_excludes_only_the_reschedule_file`), a rejection in any of the
three suites is `NoReport`, also when the excluded file's cases are in
the report (`cal_diy_rejection_elsewhere_is_no_report`), and the
minimums of D4 hold inclusively (`cal_diy_min_passed_is_99_percent_of_measured`).

### D4. The numbers

- **`min_passed` of `unit`: 4,086.** 99 % of the passes measured with
  the exclusion, rounded down, the rule of ADR-058 D10: 4,146 − 18 =
  4,128, and 4,128 × 99 / 100 = 4,086.72. The 1 % is the drift ADR-058
  lets a suite lose before it is red (cases that turn skipped, a file
  that stops being collected). At 4,104, the old value, runs stay green,
  but the suite could then lose only 24 of 4,128 passes (0.58 %) instead
  of 1 %, a rule no other suite has. At 4,128, any one case that turns
  skipped would be red. Where the two legs measure
  different counts, the smaller one sets it. The timezone (61) and
  integration (112) minimums are unchanged.
- **The rate.** 1 in 41 on x86_64 (Context). It is used for the
  acceptance below, not for a threshold.
- **Acceptance: 3 green attempts of the PR's head on both legs**, each
  printing the checks of D2 and D3 (#250 STOP 1, decision 4). With the
  file not run, no count of runs is needed to show its failure gone: each
  run proves it. A count that would show it statistically is
  ln 0.05 / ln(40/41) = 122 x86_64 runs at the measured rate (weekly,
  more than two years), and over 122 runs #248's `handleMarkNoShow`
  failure (1 in 42 x86_64 legs) leaves a streak of green only
  (41/42)^122 = 5.3 % of the time, so such a criterion would measure
  #248, not this change. 3 attempts is ADR-058 part 4's acceptance; a red
  attempt from #248 (1 − (41/42)^3 = 7.0 %) is re-run and recorded by
  its `FAIL` line.

## Consequences

- The `unit` baseline no longer fails on this file's late rejections, on
  either leg and on a slow host.
- **Negative:** 18 of 4,146 unit passes (0.43 %) leave every baseline.
  #17's "previously green" comparison no longer covers the round-robin
  reschedule path: a fix that breaks it is not caught by the baseline.
  A `File` or `Single` selection of the file still runs it, and can still
  hit the rejection, which is `NoReport` (fail closed). The fix gate runs
  the file alone on the base and on base plus the fix (ADR-065 D7).
- **Negative:** nothing removes the exclusion by itself. The "on its
  own" and "without its exclusions" lines show when the pinned commit no
  longer needs it.
- **Negative:** ADR-058 D10 still reads "Exclusions: none" and
  `min_passed` 4,104, with no pointer here; the lifecycle allows a
  pointer sentence only on a known limit.
- The probe adds one vitest run of one file per leg and a planted file in
  the pod's workspace, which runs last and goes away with the pod.
- **Negative:** the exclusion removes this file's rejections, not every
  unhandled error of the suite. In attempt 3 on arm64 (Accept when) the
  suite without its exclusions exited 1 with 4,146 passed and an
  unhandled error that vitest attributed to
  `packages/ui/components/editor/Editor.test.tsx`, while the baseline of
  the same attempt passed. Such an error in a baseline is still
  `NoReport`, as the probe of D3 shows; excluding another file needs its
  own evidence and is not decided here.

## Alternatives considered

- **A bounded retry of the baseline.** On a slow host the attempts fail
  together (the dev host failed 2 of 2). In #17's fix gate a retry of
  baseline A lets a flake that the fix introduced at rate f pass with
  probability 1 − f² instead of 1 − f (at f = 0.5, 75 % instead of 50 %),
  which reverses ADR-058 D7 and #17 STOP 1 decision 3, and would add
  contract clauses and mutants to an always-review crate.
- **A change in the judging layer.** It can turn `NoReport` into a failed
  case, never into green without tolerating the failure.
- **The file in a suite of its own.** It keeps the 18 cases, but the
  suite stays timing-dependent and fails the baseline at the same rate;
  showing its rate below 1 in 41 at 95 % takes 122 runs.
- **Excluding the 5 round-robin cases by name.** vitest's only name
  filter, `-t`, selects; leaving 5 names out takes a negative pattern
  applied to all 4,146 names, which the loader cannot check and which a
  renamed case escapes silently. It would keep 13 cases of the file.
- **x86_64 only.** Keeps the 18 cases on arm64, where no failure was
  seen, but the mechanism is the same there (D1), and a slower arm64
  host fails the same way.
- **Fewer workers.** A lower `--maxWorkers` lowers the load and slows the
  whole suite (143-260 s at 4 workers), but the 1,000 ms race stays and
  still depends on the host.
- **An injected setup file** that raises `vi.waitFor`'s timeout or awaits
  pending calls. It would run code that is not in the repository inside
  the replica: the configuration copies no file of Cal.diy and leaves its
  tracked tree as it was (ADR-058 D10, "the setup changed the tree"
  check), and a change to the test's behaviour belongs upstream.

## Accept when

`replica::cal_diy` is green on x86_64 and arm64 in three attempts of the
PR's head, each printing that the glob keeps out 1 file and 18 cases,
the "on its own" and "without its exclusions" lines, and the probe's
`NoReport`, and the passed counts confirm D4's 4,128.

*Met:* `replica-acceptance` run 48149736999, attempts 1-3, on both legs
at commit `ffb2a091`, 2026-12-08. Since then the PR changed only a loop
in a unit test (for clippy 1.100) and this text. In each of the 6 legs:

| Per leg | x86_64 (attempts 1, 2, 3) | arm64 (attempts 1, 2, 3) |
| --- | --- | --- |
| `--exclude` keeps out | 1 of 418 files | 1 of 418 files |
| Unit baseline | exit 0, 4,128 passed, 0 failed; 158.9, 195.2, 191.3 s | exit 0, 4,128 passed, 0 failed; 168.3, 190.1, 277.5 s |
| Without its exclusions | exit 0, 0, 0; 4,146 passed | exit 0, 0, 1; 4,146 passed (attempt 3: 1 unhandled error, attributed to `Editor.test.tsx`) |
| The file on its own | exit 0, 18 of 18 passed | exit 0, 18 of 18 passed |
| Probe | exit 1, 2 passed, 2 errors, `NoReport`; 1.2-1.4 s | exit 1, 2 passed, 2 errors, `NoReport`; 1.5-2.7 s |
| `replica::cal_diy` total | 643.1, 820.2, 812.8 s | 801.6, 801.3, 998.8 s |

Both legs passed 4,128, so `min_passed` is 4,128 × 99 / 100 rounded
down = 4,086, as D4 expected. By vitest's attribution, no leg of the
three attempts showed `reschedule.test.ts`'s rejection: the suite
without its exclusions runs it once per leg, 6 runs in all, where 1 in
41 is the measured rate.
