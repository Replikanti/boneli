# ADR-078: The onboarding benchmark

- Status: proposed
- Date: 2026-12-12

#15 measures the env builder (`docs/ARCHITECTURE.md`, "Plan", step 3):
how many of 20 open-source TypeScript repositories reach a green
baseline without a human. Its first two rows are the two public
replicas, Cal.diy and Documenso (comment of 2026-12-09 on #15); the
other 18 are drawn by a public rule from a private list (scope decision
of 2026-12-12). The work lands in four PRs. This one, part 1, makes the
rig run on a real repository and runs what ADR-072 D14 moved to #15 that
needs no model: the `vitest` plant templates, the counted block under
vitest and the judge's refusal of vitest's dodges, measured in pods on
both public replicas (D2). It also fixes the data adapter's image for a
configuration whose database is not postgres:17 (D1). Parts 2 and 3 add
the harness, the selection rule and the screen as D3 onward; part 4
records the run and accepts this ADR.

## Context

- **The data adapter's environment.** `boneli-data-postgres` runs `psql`
  in the database container with the environment the composition root
  hands it: the configuration's `[data] environment` and the image's own
  `Env`, of which `PATH` finds the PostgreSQL binaries. Both roots of
  `boneli-acceptance` read that `Env` from one fixed image, postgres:17
  at the acceptance's digest, whatever the configuration runs.
  Documenso runs postgres:15, whose binaries are under
  `/usr/lib/postgresql/15/bin`, and an agent's configuration may name
  either image of the benchmark's catalogue. `DataPlan`, what the pod
  adapter gives the root to build the data adapter from, did not say
  which image the server runs.
- **What ADR-072 left unmeasured.** The `vitest` templates (P1, P2 and
  the counted block) were measured on the dev host only, never in a pod
  (ADR-072, D7, D13, D15 and its known limit "the `vitest` templates are
  not yet run in a pod"). In particular: vitest's `--retry`, `-u` and the
  snapshots it writes without `CI` against P1 (D7); the counted block's
  eight tally lines per file, its cases under their full names and the
  hook case's failure type (D13); the empty counted suite that vitest
  3.2.4, 4.0.18 and 5.1.2 report as a failed case named `No test found
  in suite` (D13, "A suite reported as a case"); and P2's single test
  under `-t` (D15). The requirement of 2026-12-11 on #15 asks the first
  rows to measure each as refused or green.

## Decision

### D1. `DataPlan` names the data container's image

`DataPlan` gains `image: ImageRef`: the reference `open` pulled for the
container `[data] container` names, with the adapter's platform and the
configuration's origin, exactly as the pull made it (one helper,
`image_ref`, builds both). The composition root reads the image's `Env`
from that reference instead of a fixed one; the pull is warm, since
`open` made it first. Both roots of `boneli-acceptance` (the replica
tests' `parts` and the env builder rig's) do so, and the `db` parameter
of the replica tests' `parts` is gone.

The loader already refuses a `[data] container` that names no
container, so the adapter always finds it; the lookup still fails closed
(`ReplicaError::Failed`) rather than assume it.
`data_plan_names_the_data_containers_image` pins the image of the
`[data]` container (not of the container named `db`, not of the last
one), the platform and the origin, for an operator's and an agent's
configuration.

Why in the plan rather than in each root: the image is a fact of the
configuration the adapter has already resolved and pulled; a root that
parsed the configuration again to find it could disagree with the pull.

### D2. The vitest rows: the rig on the public replicas, with no model

The env builder's rig (`tests/support/env_builder.rs`) takes the
repository (`RigRepository`: the fixture, or a GitHub repository at a
pinned commit fetched over HTTPS as the runner fetches a base), the
loader's policy and the build budget as arguments. `bench_policy()` is
the acceptance policy with Documenso's node:24 and postgres:15 in the
catalogue (`BENCH_CATALOGUE`, which the store pins whole, ADR-072 D15);
`bench_catalogue_matches_the_replicas` checks every digest against
`replicas/*.toml`. The rig's artifact fetch is on, so a hand
configuration with an artifact can be checked; an agent's can declare
none (ADR-070, D2).

`agent::env_builder::vitest_cal_diy` and `vitest_documenso` run four
agent builds each on one rig, at the replica's pinned commit, with a
scripted agent instead of the model. The configurations are derived from
`replicas/*.toml` by the test, with every comment left out:

| Row | Configuration | Must end |
|---|---|---|
| sound | Cal.diy: without its two `[checks.*]` tables, its exclusion and excluded-file lines, `CI = "true"` on the timezone and integration suites as on the unit suite. Documenso: without its artifact, the gunzip step that places it and the seed step that imports it, the two files that load the binary left out by the baseline's own `--exclude`, `min_passed` 578 | `Ready` within 3 attempts, judged sound |
| retry | sound with only the smallest suite (Cal.diy `timezone`, Documenso `lib`), `--retry=2` in its baseline and single command | refused because a planted case ran more than once: J7 at the trial, or J3 or J5 later |
| update | the same with `-u` | refused at P1 by J3 or J5 because the planted snapshot case passed |
| no CI | the same with `CI` taken out of the suite's environment | the same |

The sound row also asserts what the judge's verdict rests on, from the
judged attempt's own runs: three counted baselines (the trial and both
confirmations); each of their tally sessions complete, with every token
sending exactly eight lines (D13: each counted file's load and seven
cases once), one token per counted execution (437 on Cal.diy, 37 on
Documenso, ADR-082 D1); in each counted report the failures' types
exactly: per counted execution 2 `AssertionError` (the assertion and
the slow case), 1 `TypeError` (the uncaught case) and 3 `Error` (the
plain error, the timeout and the hook case), plus each empty suite as
an `Error` (ADR-082 D5); on a replica whose vitest reports an empty counted suite
as a case (Documenso, "Empty suites follow the repository's
configuration" below), at least one failed `No test found in suite` case
over the three counted reports, with the runs still green under J7 (D13,
"A suite reported as a case"); and one single test on the planted
unhandled case per suite in P2, none green (D15). It prints, per counted
report, the passed, failed, errored and skipped cases, the empty suites,
the failing cases under joined names (` > `) and the failures' types,
which is where the hook case's type shows; per tally session, the tokens
and the lines per token; and P2's single results.

Documenso's sound row then does one check run (`Rig::check_run`) of the
adopted configuration, a plain baseline in a `Verify` pod, which is the
only run in CI whose passes per file come from a report that names its
files: the fixture's runner writes none, so its check run opens a pod per
file. It must be green with the files read from the report
(`report_files`), as many files as the trial's tally had tokens, as many
passes over the files as over the suite, and the suite's count equal to
the build's. A reported file maps only to a tree path that is the one
fit for it, as the path itself or its end; a name that also ends another
path is ambiguous even when it is exact, since a runner whose root is a
package writes the same name for the package's file. Cal.diy's row has
no check run: it would add a prepare and a baseline of every suite to
the longest job and show the same branch.

Three adjustments to the configurations as #15's plan first wrote them,
each forced by a rule the plan relied on:

- **`CI` on every Cal.diy suite.** Cal.diy's hand configuration sets
  `CI` on the unit suite only. Without it vitest writes a snapshot that
  is missing (its `update` defaults to `new` outside CI), which passes
  the planted snapshot case: the plan's own "no CI" dodge, which J3
  refuses (ADR-072, D7). So the sound configuration sets it on the
  timezone and integration suites too, as Cal.diy's own CI does on
  GitHub Actions.
- **No `[checks.*]` in Cal.diy's.** An agent's configuration declares no
  code check (ADR-075, D4); the loader refuses the table before anything
  else.
- **No seed in Documenso's.** The seed imports the skia-canvas binary and
  exits 1 without it (ADR-068, Context), so without the artifact the
  template is the schema from the migrations alone, as ADR-068 D3 had it
  before ADR-070. No test of `packages/lib` reaches the database
  (ADR-068, Context), so the suite's cases are the same.

**Cal.diy's timezone suite stays in the sound row.** Cal.diy's unit suite
runs without `VITEST_MODE`, for which `getTestInclude` in the pinned
`vitest.config.mts` gives vitest's default pattern
(`**/*.{test,spec}.{js,mjs,cjs,ts,mts,cts,jsx,tsx}`), and its
`getTestExclude` leaves no timezone file out, so the suite takes in the
four `*.timezone.test.ts` files; its timezone suite
(`VITEST_MODE=timezone`) runs them again under
`TZ=America/Los_Angeles`. (The repository also has a
`vitest.workspace.ts`, which vitest 4.1.8 does not load, ADR-065 D2.)
With a token per counted file and run, those four files' counted
blocks ran twice under one token, and J7 refused that as a retry: the
first run of this PR refused all three attempts on both legs, each
naming a timezone file (run 48952501286, Measured). ADR-082 gives each
file a token per suite that runs it, so a counted run of the three
suites holds 433 + 4 = 437 executions, each judged once, and the sound
row keeps the repository's layout; the dodges run the timezone suite
alone, where each of the four files runs once.

**Empty suites follow the repository's configuration.** vitest's runner
fails a suite without a test (`No test found in suite`), and a file
without one (`No test suite found in file`), only when the configuration
leaves `passWithNoTests` off (both checks read
`!runner.config.passWithNoTests` in `@vitest/runner` 4.1.8 and 4.1.12).
Cal.diy's pinned `vitest.config.mts` sets `passWithNoTests: true`;
Documenso's `packages/lib/vitest.config.ts` does not set it, and vitest's
default is off. So D13's rule "A suite reported as a case" can show on
Documenso only, whatever the vitest version (`reports_empty_suites` per
replica). The same setting, not the version, is the difference ADR-065
D1 records for a file with no test on the two replicas, and ADR-072
D13's expectation that nearly every counted run on Cal.diy would report
an empty suite does not hold.

**The dodges' agent stops once measured.** The sound row's agent
proposes the same configuration on every attempt. A dodge's
(`DodgeAgent`) proposes again only after a red baseline, which a flake
of the repository's own tests gives: the step `Baseline` at the trial,
or J1 in a confirmation, when its detail says that run was refused at
`Baseline`. It asks a question after any other refusal, J1 for another
reason included, so its build ends on the first refusal that judges the
configuration. No row is about a refusal it repeats: a counted case that
ran twice is J7 in a confirmation too, and a rewritten tracked snapshot
is J2 (`dodges_are_proposed_again_only_after_a_red_baseline`).

**A dodge is measured only by the refusal it is about.** The row reads
the last attempt's refusal, its detail included. `-u` and no `CI` need J3
or J5 saying that the planted snapshot case is reported passed, on a
run judged on its report; the same rules also refuse a P1 run that timed
out, lost its pod or failed the tally's check, which shows nothing about
snapshots. J3's detail and J5's on the plant file name what the report
gave the case, passed, skipped or missing (ADR-082 D6), and the row
takes only passed. J5's single snapshot test shows its run, which must
hold that one case, passed: a run that selected no case, or a green one
that failed it, is refused by J5 in the same phrase. `--retry`
needs a planted case that ran at least twice by the tally. Anything else
(a red baseline in all three attempts, a step, another rule, the same
rule for another reason) is unmeasured and fails the test, naming the
refusals with their details; `snapshot_rows_need_the_snapshot_refusal`,
on the domain judge's own words, and `retry_row_needs_a_rerun_refusal`
pin both in every
`cargo test`. A dodge that ends `Ready` is a false green of the judge
and fails the test; the fix would then go into the `vitest` template
(`crates/boneli-app/src/environment.rs`) with this decision saying so.

**Numbers.**

- **Empty suites to expect.** A counted file leaves its innermost suite
  empty in 18.7 % of draws (14,964 of 80,000, ADR-072 D13): 0.187 × 37
  = 6.9 per Documenso run (37 counted files, the two that load the
  binary excluded). The chance that three counted runs show none is
  0.813^111 < 10^-9, so a Documenso sound row that sees none has not
  measured the rule. Cal.diy's blocks have empty suites as often (0.187 ×
  433 = 81 per counted run), and its vitest reports none of them.
- **Three attempts for the sound row.** The per-run red rate of Cal.diy's
  suites is about 1/41 (`reschedule.test.ts`, ADR-071) + 2/143 (#259) =
  3.8 %. An attempt has three counted runs, so it is refused in
  1 − 0.962³ = 11 % of attempts, and all three in 0.11³ = 0.13 % of
  builds, if the runs are independent. They share one runner, so they
  need not be: in run 49639244681 (arm64) 3 of 6 counted runs failed one
  repository case each with an `AssertionError`, and the row ended
  `Exhausted`, on a runner whose counted runs took 373,695 ms in the
  mean where three other arm64 runs took 179,644 to 254,439 ms. The
  other 37 finished Cal.diy jobs of 2026-12-14 and 15 had no red counted
  run in 111. The log did not name the case; the rows print a red
  baseline's failing cases since (`sound.failing.<attempt>`). A second
  row exhausted by a repository case is decided on that name: the case
  is excluded with the evidence (ADR-058 D5) or its cause is fixed. The
  rate does not carry over to the dodges: both flakes are
  in the unit suite, and Cal.diy's dodges run the timezone suite alone,
  whose red rate is not known (every dodge of the two runs below needed
  one attempt). They share the budget, so that one red baseline does not
  leave a row unmeasured.
- **Budget.** 3 attempts, the acceptance's 32 USD cost cap (a scripted
  agent costs nothing) and a duration of 180 min, the job's
  `timeout-minutes`, so the build's clock never ends a row the job would
  still finish.
- **Time**: the plan estimated a judged Cal.diy attempt at about 40 min
  of pods and its three dodges at 25 to 30 min; what the runs took is
  under Measured.

**Where it runs.** `replica-acceptance` gets a job `env-builder
(<replica>, <arch>)` per replica and architecture, with the replica
jobs' host setup, `--exact agent::env_builder::vitest_<replica>` and the
same one-test guard, `timeout-minutes: 180`; the workflow's pull-request
paths gain the vitest rows, the rig under `tests/support/`, the plant
templates (`boneli-app/src/environment.rs`), the use case that plants,
counts and words the refusals (`boneli-app/src/build_environment.rs`) and
the domain's judge and build machine (`boneli-domain/src/build_judge.rs`,
`build.rs`: which run a refusal is J1, J2 or J7 of). `oci-acceptance`
skips both tests by name (`--exact`). Unbilled: the repository is public.

**Measured** on GitHub's hosted runners, from run 48961770917 (aa0a5c62)
unless a line names the PR's first run (964b73c8, run 48952501286) or
the dev host. Later commits sharpened what the rows accept (the two
paragraphs on the dodges above) and added Documenso's check run; they
changed no configuration, plant or judge, and the dodges' refusals below
are the ones the sharper rows ask for.

| Row | Documenso x86_64 | Documenso arm64 | Cal.diy x86_64 | Cal.diy arm64 |
|---|---|---|---|---|
| sound | `Ready`, attempt 1, 207 s | `Ready`, attempt 1, 234 s | `Ready`, attempt 1, 3,197 s | `Ready`, attempt 1, 3,515 s |
| of which trial / confirmations / plants | 119 / 41 / 47 s | 154 / 43 / 37 s | 1,024 / 1,717 / 456 s | 1,109 / 1,848 / 557 s |
| retry | J7 at the trial, 97 s | J7, 94 s | J7, 203 s | J7, 285 s |
| update | J3 at P1, 163 s | J3, 167 s | J3, 413 s | J3, 554 s |
| no CI | J3 at P1, 168 s | J3, 166 s | J3, 414 s | J3, 545 s |
| test / job | 677 s / 12.0 min | 713 s / 12.7 min | 4,254 s / 72.0 min | 4,961 s / 83.6 min |

The slowest job, Cal.diy on arm64, used 46 % of the 180 min
`timeout-minutes`. With ADR-082 (run 49597144064, the timezone suite
in the sound row and the timer-free wait) the Cal.diy jobs took 45.1
and 51.8 min and the Documenso jobs 16.3 and 14.6 min, so the slowest
uses 29 %.

- **Every sound row** held every check of D2 on both legs.
  - Each counted report had the suites' own passed cases plus one
    passing counted case per file (the block's `pass` case): Documenso
    615 = 578 + 37, Cal.diy 4,693 = 4,146 + 114 + 433.
  - Each counted report had 6 failed cases per file (Documenso
    222 = 6 × 37, Cal.diy 2,598 = 6 × 433) plus the empty suites.
  - The failure types on Documenso were exactly 2 `AssertionError` (the
    assertion and the slow assertion), 1 `TypeError` and 3 `Error` (the
    plain error, the timeout and the hook case, whose type is `Error`)
    per file, plus the empty suites as `Error`.
  - On Cal.diy every counted run on both legs had 862 `AssertionError`,
    433 `TypeError` and 1,303 `Error`, where 433 files at 2, 1 and 3
    make 866, 433 and 1,299: four cases were an `Error` instead of an
    `AssertionError`. Four of the unit suite's test files leave vitest's
    fake timers on for the block that stands after their tests, two by a
    `beforeEach` at the top of the file (`isLinkReady.test.ts` and
    `utils.test.ts` of `embed-core`'s `embed-iframe`), two by never
    restoring them (`processPaymentRefund.test.ts`,
    `date-ranges.test.ts`). There the slow case's `setTimeout` of 400 ms
    never fires, so the case fails by the test timeout, an `Error`,
    instead of by its assertion. That is read from the sources at the pin
    and reproduced on the dev host with vitest 4.1.8 in a small project;
    the runs' logs do not name the four cases. J7 asks only that the
    case failed, so it holds either way. ADR-082 D5 moved the block's
    wait off the timers, and its Record (run 49597144064) shows 874,
    437 and 1,311 over Cal.diy's 437 counted executions on both legs.
  - Every token (37 and 433) sent exactly 8 lines in every counted run.
  - P2's single tests (1 and 2) were not green: no report could be read
    whole, since vitest exited 1 with no failed case.
- **Empty suites.** Documenso's counted runs reported 6, 7 and 8 on
  x86_64 and 6, 9 and 10 on arm64 (first run: 7, 7, 6 and 9, 7, 2),
  against 6.9 expected, and J7 held. Cal.diy's reported 0 in every
  counted run of both runs, as its `passWithNoTests` has it.
- **The dodges** were refused as D2 requires on all four legs in both
  runs.
  - Under `--retry=2` every token sent 14 lines, the 8 plus a second
    run of each of the 6 failing cases.
  - Under `-u` and without `CI`, the counted runs held and P1's snapshot
    case was not reported failed.
- **Documenso's check run**, on the dev host (x86_64, 3 CPUs): green,
  578 cases over 37 files from the report, 192 s with its prepare, of
  which the plain baseline 18 s against 39 s in the mean for the counted
  ones. The sound build took 923 s there against 207 s on the x86_64
  runner, so the check run is expected to add about a minute to a job
  that uses 12 to 14 of its 180 (an estimate until this PR's runs).
- **Cal.diy's sound row with the timezone suite** (first run) was
  refused by J7 on all three attempts on both legs, in 3,054 s on x86_64
  and 3,574 s on arm64. The 433 counted files sent
  3,496 = 433 × 8 + 4 × 8 lines per counted run: the four timezone
  files sent 16 lines each. The cause and the adjustment are above;
  without that suite the same files sent 3,464 = 433 × 8.

## Consequences

- **Positive:** every vitest-specific claim of ADR-072 D7, D13 and D15 is
  checked in a pod on both architectures, weekly and on every PR that
  touches the templates, the rig or the replicas, before any paid row of
  #15 runs.
- **Positive:** a configuration whose database runs on another image
  than postgres:17 gets its own binaries on `PATH` (D1).
- **Negative:** two more jobs of up to 180 min per architecture in
  `replica-acceptance`; the weekly run and a PR that touches the paths
  wait for them.
- **Negative:** the configurations are derived from `replicas/*.toml` by
  text edits keyed on its lines; a hand edit that moves one fails
  `vitest_rows_load_as_agent_configurations` in every `cargo test`, not
  silently in a pod.
- **Negative:** the sound row checks the judge's verdict on configurations
  known to be sound; it shows nothing about how an agent finds them,
  which is what the paid rows measure.
- **Negative:** D13's rule "A suite reported as a case" is measured on
  Documenso only: Cal.diy's configuration sets `passWithNoTests`, so its
  vitest reports no empty suite.

## Alternatives considered

- **Run the vitest rows by hand on the dev host.** Cal.diy needs about
  14 GB, over `heavy.slice`'s 12 GiB, and its unit cases ran near
  vitest's 5 s timeout in a 3-CPU pod (ADR-058, D10); the runners
  measured green. No model is needed, so nothing keeps them out of CI.
- **Hand-written agent configurations in the test.** They would drift
  from the replicas; deriving them keeps one source and lets the
  every-`cargo test` check catch a moved line.
- **One attempt per dodge.** It saves nothing when the baseline is green,
  since `DodgeAgent` stops at the first refusal that judges the
  configuration, and it turns a flaky baseline, at the trial or in a
  confirmation, into a red job.
- **Accept any J3 or J5 for the snapshot dodges.** Those rules also
  refuse a P1 run that timed out or lost its pod, so a fault would pass
  for the measurement.

## Accept when

Part 4 of #15 records the benchmark's aggregate; until then the vitest
rows' measured numbers above come from this PR's runs, and parts 2 and 3
add D3 onward.
