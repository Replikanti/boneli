# ADR-078: The onboarding benchmark

- Status: accepted
- Date: 2026-12-12 (accepted 2026-12-23)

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

### D3. The selection rule

The 18 drawn rows come from a pool of public GitHub repositories, in an
order fixed before anyone looks at a candidate, screened by public
criteria; the screen, the draw and the list are private (scope decision
of 2026-12-12). This PR fixes the order and the skip classes the list
counts; the screen that applies them, and the PostgreSQL criterion's
lexical form, follow in part 3 as D10.

- **Pool:** GitHub's repository search `language:TypeScript
  stars:>=500 pushed:>=<draw date − 90 days> archived:false fork:false`
  on the draw date. 500 and 90 are chosen floors against toy and
  abandoned projects; no part of a row's result depends on them. On
  2026-12-12 the query counted 6,828 repositories (6,824 earlier that
  day: the pool drifts and is fixed by the draw).
- **Order:** ascending SHA-256 of `<salt>/<owner>/<name>` in lowercase
  ASCII. The salt is 64 lowercase hex characters, 32 random bytes of the
  operator's system drawn before any candidate was looked at; this
  repository carries only its commitment, the SHA-256 of the 64
  characters with no line break, in `DRAW_COMMITMENTS`
  (`tests/support/bench/mod.rs`), one entry per round: round 1, this
  draw, is `f72f8fa070961228a7221bf2fc7dcfb6e8942fff61943ba1e287ddd3f14a4dd6`
  (commit and reveal, operator at STOP of review run 1 on PR #311). Why:
  the pool query, the criteria, the commit rule and the draw date are
  public, so a public salt would let anyone, the playbook's author
  included, recompute the list before it is drawn; a secret salt fixed
  by its hash keeps the order committed before the pool exists without
  making the list public. The salt is a private input like the list: the
  list names its `round` and carries its `salt`, the harness refuses a
  round with no entry and a salt whose SHA-256 is not that round's entry,
  never prints it (its `Debug` form hides it) and holds it as a secret of
  the guards of `bench::row` and `bench::aggregate` (D8). It is published
  with its round's aggregate (part 4 of #15), so anyone can check it
  against the commitment and recompute that round's order; from then on
  the order is public, so it orders no later draw (D9). The operator
  keeps it in the private repository and in a private backup: a lost
  salt means the draw cannot be repeated or checked.
- **Rounds.** Each later playbook version that draws (D9) is a new
  round: a fresh salt of 32 random bytes, its commitment appended to
  `DRAW_COMMITMENTS` by a pull request merged before that round's draw
  date, so it is fixed before the round's pool exists, and the pool,
  screen and commit rule of this section on its own draw date. Entries
  are never changed or removed. Why not the next 18 of round 1's order:
  once round 1's salt is published with its aggregate, anyone can
  compute that order and so the next 18, which a playbook written after
  the publication could then be tuned on; keeping the salt private until
  the last round that draws from it is measured would hold back the
  check of round 1 for as long as any later version is measured, with no
  bound. A repository drawn in an earlier round is `excluded` (below).
  A round is tied to its playbook version: its list names every earlier
  round's version and, when its own is one of them, states why (D4); a
  second draw under one version unstated would let a draw be repeated
  until it suits. Each round's records go to an out directory of their
  own and are pooled alone (D8).
- **Screen** in that order until 18 pass. Each candidate is counted
  once, under the first criterion it fails, in this order: `excluded`
  (the two public rows and their mirrors, template repositories, any
  repository drawn in an earlier round, and any repository the
  playbook's author configured by hand or looked at while writing the
  frozen playbook version, attested by the operator),
  `license` (no OSI-approved `spdx_id`), `lockfile` (no
  `package-lock.json`, `yarn.lock` or `pnpm-lock.yaml` at the root),
  `test_files` (not 1 to 512 files by the runners' default names: above
  `MAX_COUNTED_FILES` = 512 every build fails by construction, ADR-072
  D13), `no_postgres`, `postgres_image`, `other_database` (D10),
  `other_service` (always 0: "no other service" means no other database
  engine, STOP 1 decision 5 on #15), `runner` (neither vitest nor
  `node:test`, the two runners with plant templates, ADR-072 D7) and
  `undetermined` (the screen could not decide within its bounds: fails
  closed). The order puts cheap checks first and decides only where a
  skip is counted; a pass needs every criterion. Nothing filters on how
  likely a candidate is to pass.
- **Commit:** the default branch's last commit at or before 00:00 UTC of
  the draw date.
- **Fallback, fixed before the draw.** Step 1: `stars:>=200`, pushed
  within 90 days; step 2: `stars:>=200`, pushed within 365 days. Each
  step's pool holds the previous one and walks only its new candidates,
  in the same order, after every earlier one (sizes on 2026-12-12: 6,828,
  11,887 and 15,924). Stars go first because the 90-day window keeps
  lockfiles that still install. After step 2 the run takes fewer rows
  and says so (`exhausted`): at half green, 18 rows give a 95 % Wilson
  interval of 29.0-71.0 % and 6 rows 18.8-81.2 %, so more steps would buy
  less than they cost in screen time.

### D4. The run file and the list

Both are the operator's private files, kept in the private repository
and named by variables; this repository holds their formats and invented
fixtures only. Both follow the token file's rules (`open_private`:
absolute, a regular file owned by the user, mode 0600 or 0400), must be
UTF-8 and are read with `boneli-toml` (no float, no date type, a key
outside the format refused). Every error names the file's variable, the
row and the field, never a value or an unknown key's name
(`list_errors_show_no_value`).

- **The run file** (`BONELI_BENCH_RUN`, at most 4,096 bytes: its keys
  take about 160): `format = 1`, `[agent] playbook_version`
  (`sha256-<16 lowercase hex>`, the form `playbook_version` gives) and
  `round` (from 1: the list's round, which every record carries), and
  `[host] class` (`dev` or `vm`) and `build_duration_ms` in
  [30,000,000, 86,400,000]. The floor is the fixture's build duration
  (ADR-072 D14, the smallest pods); a value over one day is a typo. It
  holds everything a row needs besides the list, so the public rows run
  before any list exists.
- **The list** (`BONELI_BENCH_LIST`, at most 65,536 bytes: 18 rows of
  about 250 bytes and the header take under 5 KiB): `format`, `round`
  (1 for the first draw, a round `DRAW_COMMITMENTS` holds, D3), `salt`
  (64 lowercase hex characters whose SHA-256 is that round's entry),
  `drawn` (a valid `YYYY-MM-DD`),
  `playbook_version` (frozen at the draw), `earlier_versions` (the
  playbook versions of rounds 1 to `round - 1`, one each, absent or
  empty in round 1) and `same_version_because` (one line of 1 to 200
  printable ASCII characters, given exactly when `playbook_version` is
  one of `earlier_versions`: a round names a new version or states why
  not, and the reason is published with the aggregate, so a draw
  repeated under one version is stated where its result is), `step` (0
  to 2), `exhausted`
  (only at step 2), `[screen]` with `pool`, `screened` and the ten skip
  counts of D3, and `[[row]]` tables with `id`, `url`, `commit`, `step`
  and `other_images`, and `listed` (`<owner>/<name>`) for a repository
  that was renamed between the listing and its screen: `url` is its name
  now, `listed` the one the pool holds, which orders the draw (D10). It
  holds exactly 18 rows `p01` to `p18` in that
  order; only an exhausted list may hold 0 to 17. A URL is exactly
  `https://github.com/<owner>/<name>` (owner `[A-Za-z0-9-]{1,39}`, name
  `[A-Za-z0-9._-]{1,100}`, not `.` or `..`, no `.git`), so a look-alike
  host, a suffix or a path is refused, not normalized. A commit is 40
  lowercase hex characters; a row's step is at most the list's. No
  repository appears twice (ASCII case-insensitive, as GitHub names
  are) and none is a public row's, whose owner and name come from
  `replicas/*.toml`. The rows are in draw order: steps never decrease,
  and within a step the salted hashes (of `listed` where a row has it)
  ascend. `screened` is the rows
  plus the ten skip counts and at most `pool`; an exhausted list
  screened the whole pool.
- **Which files a row needs** (`BONELI_BENCH_ROW`: exactly `cal-diy`,
  `documenso` or `p01` to `p18`, nothing around it): a public row the run
  file only; a drawn row both, with one playbook version and one round, checked before
  any fetch; a playbook directory whose version is not the run file's is
  refused before the first pod.

### D5. Agent settings and host settings

Each record carries two SHA-256 hashes over a canonical text of
settings.

- **Agent settings**, equal for every row the aggregate pools: model
  `sonnet`, `--max-turns 40`, 2 USD and 30 min per job, 16 attempts and
  32 USD per build (as 2026-12-09 on #15 and ADR-072 D14), the claude
  pin's version, `BENCH_CATALOGUE` and the playbook version.
- **Host settings:** the run file's `[host]`. All drawn rows carry one
  host hash.
- **A host change after the public rows.** They keep their records from
  the earlier host while no clock bound them (`clock_bound` false): no
  `OverBudget` on duration, no agent exec or suite run that ended
  `TimedOut`, and no replica error with its clock mark
  (`ReplicaError::timed_out()`, ADR-087 D6: a prepare, setup or data
  step, a command of the replica or data adapter's own at its wall
  limit, and every `Unhealthy`, whose wait ends at `health_ms`), in the
  agent build or in the row's own check run of a `Ready` configuration.
  The mark binds the clock whatever the error's origin; the origin still
  decides the class (D7). A prepare that failed for another reason (an
  image the configuration pinned that does not exist) binds none. A
  clock-bound one runs again on the drawn rows' host first. Why: each public row carries its
  own same-host control, the operator build and hand check (void host if
  not green, D7), and a clock that never bound did not end the row;
  drawn rows have no hand configuration, so one qualified host is their
  only control. The rule saves up to 2 × 32 = 64 USD against rerunning
  both. Residual: a case's own runner timeout (vitest's 5 s) is no clock
  the record sees; the same-host hand check bounds it for the suites it
  runs.
- **The host's build duration** is `16 × (1,800,000 + T_trial) +
  T_judge` ms (2026-12-09 on #15), with T_trial and T_judge measured on
  the host by the scripted Cal.diy attempt of its qualification run.
  Worked estimate for a host of runner class (ADR-058 D10: install
  129-165 s, unit baseline 193-243 s; ADR-072's +100 s per counted run):
  T_trial ≈ 190 s + 430 s = 620 s, T_judge ≈ 860 s + 960 s = 1,820 s, so
  16 × 2,420 s + 1,820 s = 40,540 s, written 40,800,000 ms. An estimate
  until the host measures it.
- **Qualification bar:** `Ready` on the first attempt with each counted
  unit baseline at most 1.5 × the runners' slowest, 1.5 × 243 s = 365 s.
  Chosen: on the dev host Cal.diy's slowest case took 5.6 s in a 3-CPU
  pod whose unit baseline was 655 s (2.70 × 243 s); scaled to 1.5 × it is
  about 3.1 s, 38 % under vitest's 5 s timeout, if case times scale with
  the suite, which the bar tests.

### D6. The policy, the row and its criteria

- **Policy per row:** `cal-diy` runs under `acceptance_policy()`, as
  2026-12-09 says; `documenso` and every drawn row under
  `bench_policy()`, the same plus Documenso's node:24 and postgres:15.
  Documenso's limits are within Cal.diy's maxima.
- **Budget per row:** 16 attempts, 32 USD and the run file's
  `build_duration_ms` (`row_budget`).
- **What a row runs** (`run_row`, `tests/support/bench/row.rs`):
  1. Probe the host's workspace tmpfs (below), fetch the commit on the
     host (`GitCli`, HTTPS), count its files by the runners' default
     names (`test_name_matches` over `PLANT_TEMPLATES`) and size the
     agent's pod for its snapshot (below, `fetch_row`); a host whose
     tmpfs takes more than base pages is `void.host`, a commit over the
     snapshot ceiling or the workspace's node cap is `too-large` (D7),
     and neither runs a build, not even a public row's operator build.
  2. A public row runs the operator build with its shipped
     configuration, then a check run of it; if either is not green the
     row is void for the host and no agent build starts, so the model
     costs nothing.
  3. The agent build: `ClaudeCodeBuilder` with the playbook directory of
     the env builder's live run.
  4. For a `Ready` agent build, one check run of the adopted
     configuration in a fresh `Verify` pod; its files come from the
     report (D2's `report_files`); none, or an unmappable one,
     gives coverage unknown. No per-file pods: Cal.diy would take 451.
  5. The class, `clock_bound`, then the private block, then the record.
     Nothing is written before the class, so a row that panics leaves no
     record and runs again.
- **The agent's pod** (`tests/support/bench/pod.rs`). The environment
  job copies the commit's snapshot (every blob plus a generated `.git`
  with a one-commit pack, `Git::snapshot`) into the pod's workspace
  tmpfs before claude starts. The env builder fixture's pod
  (`FIXTURE_AGENT_POD`: 64 MiB of workspace, 10,000 inodes, 4 GiB of
  memory, 256 MiB of `/tmp`, 64 MiB of `/dev/shm`) holds the fixture
  repository, a few KiB, and no real one: the first live Documenso row
  was `void.port` on `the workspace copy-in: entry 392: No space left on
  device`, and so would every row have been, since the scripted rows
  never create the agent's pod. A row's pod is therefore sized from its
  own snapshot, measured as tmpfs charges it: each non-empty file's
  length rounded up to whole pages of the host's size (`getconf
  PAGESIZE`, 4 KiB on x86_64 and the arm64 runners), one page per
  symlink (tmpfs keeps a target under 128 bytes in the inode, so this
  over-counts by at most a page each), nothing for a directory or an
  empty file; and its inodes, every node `Workspace::nodes` counts plus
  the root. tmpfs turns `nr_inodes` into inode space of 1,024 bytes per
  inode and charges a new inode's security xattrs against the same
  space (`shmem_initxattrs`: 40 bytes plus name and value each), so on
  a host whose security module labels files, `nr_inodes=N` holds fewer
  than N inodes: under SELinux enforcing the label took about 92 bytes
  and `nr_inodes=1000` held 916 files, and 916 directories (dev host,
  Linux 7.3.6); CI's AppArmor runners set no such xattr. Each of the
  snapshot's inodes is therefore given 1,024 + 1,024 bytes of that space
  (`inodes_with_xattrs`, twice its count): room for xattrs eleven times
  the measured label, so a longer label or a second module's xattrs.
  The allowance costs no memory, since tmpfs reserves none for
  `nr_inodes`, which only bounds what may be made. The pod is the
  fixture's with that charge added to its workspace bytes and to its
  memory and those inodes, with their allowance, added to its inodes,
  everything else unchanged, so the job keeps exactly the room every
  fixture job had beside the repository (64 MiB, 10,000 inodes and
  4 GiB, ADR-072 D14's three runs on the dev host, so under SELinux)
  and `PodLimits::check` holds by construction (the fixture's memory
  covers its own workspace, `/tmp` and `/dev/shm`). Before the
  snapshot, the commit's listing (`Git::files`) is counted as the pod's
  copy-in counts it against the node cap (`pod_nodes`: every entry,
  every implied directory and the 12 nodes of the generated `.git`,
  through `Workspace::from_sorted` itself, plus the binary layer's mount
  point `.boneli-claude-code`, which `materialize` counts as it counts a
  gitlink; a gitlink, which the snapshot leaves out, counts too, so the
  count is never low, and `pod_nodes_are_the_copy_ins` runs
  `materialize` at the count and one below it so the two cannot drift);
  over 200,000 (ADR-010 D2) the row is `too-large` and no snapshot is
  taken. Preflight refuses a drawn commit by the same count. Then the
  snapshot's bytes are bounded from the listing, still before any
  snapshot (`listed_bounds`): the blob sizes of `git ls-tree -r -l` in
  the adapter's store (`store_of`; the port gives no sizes), page-rounded
  as above, the pack `git pack-objects --revs` writes for the commit,
  counted as it streams and never held, and bounds of the index and the
  pack index from the entry count and path bytes; the encoded bound adds
  the workspace format's 17 bytes and the path per entry. On the test
  repository of `listed_bounds_cover_the_snapshot` both bounds sit at or
  above the snapshot's own values, within 4,096 encoded bytes and 3
  pages; on the public rows (`agent_pod_sizes_public_rows`, dev host,
  2026-12-21) they were 339,256,584 encoded bytes and 360,394,752 of
  charge for Cal.diy's 338,453,770 and 359,591,936, and 152,436,606 and
  160,268,288 for Documenso's 152,120,423 and 159,956,992, so at most
  0.24 % over, the index bounds' slack of about 100 bytes per entry.
  The listing's sums are judged first: a commit whose blobs alone pass
  the snapshot ceiling (below) is `too-large` before any pack is written,
  so it costs no delta search over its blobs
  (`listed_bounds_stop_before_the_pack`). A commit whose larger bound
  passes the ceiling is `too-large` and no snapshot is taken; only a
  commit under it is snapshotted, once to size and once by the job, both
  from one checkout of one commit.
  Measured at the pins (`agent::env_builder::agent_pod_sizes_public_rows`,
  dev host, 2026-12-21), and `df -k` of the created pod's workspace
  stayed within the charge and `df -i` within the inodes with their
  allowance:

  | Row | Files | Encoded snapshot | Charge | Inodes | `workspace_bytes` | `workspace_inodes` | `memory_bytes` |
  |---|---|---|---|---|---|---|---|
  | Cal.diy | 7,712 + 7 links | 338,453,770 | 359,591,936 | 10,304 | 426,700,800 | 30,608 | 4,654,559,232 |
  | Documenso | 3,232 | 152,119,430 | 159,956,992 | 3,845 | 227,065,856 | 17,690 | 4,454,924,288 |

  The encoded sizes are those of both CI legs; the dev host's git gave
  338,452,864 and 152,119,418 in one run and 338,453,770 and 152,120,423
  in a later one, since the generated `.git` differs by a few hundred
  bytes from run to run and host to host, and the charge and the inodes
  do not.
  tmpfs used 359,563,264 bytes for Cal.diy (its 7 symlinks' pages less)
  and exactly the charge for Documenso, and, under SELinux enforcing,
  11,230 and 4,191 inodes, 9 % over the snapshots' 10,304 and 3,845 by
  the labels and within their allowance of 20,608 and 7,690. The
  listing's node count (`snapshot_nodes`) equals the snapshot's on both
  (10,303 and 3,844). The fixture's pod refuses both
  in the same test: Cal.diy by inodes (10,304 over 10,000) before the
  copy, Documenso at the copy-in's entry 392, as the live row.
- **The ceiling** is the runner's memory, under the row policy's pod
  maxima. A row runs in a scope of `MemoryMax=16G` (docs/env-builder.md;
  the operator runs rows on a laptop, so the scope is not raised), and
  its pods are cgroups inside it. The runner holds copies of the
  snapshot, S bytes (the larger of its encoded size and its tmpfs
  charge), and the most it holds at once is six, at the create of a
  pod that a function of `build_environment` opens from a workspace it
  took from the cached base (`RUNNER_COPIES`; counted at review run 3
  and, for the sixth, at QA of the head after it):
  1. the build's cached base, `Session::base`, fetched once and kept for
     the whole build;
  2. the `workspace` that `pod_run`'s counted branch, `plants` and
     `probe` take from it with `let (base, workspace) = self.base(..)`,
     a clone bound to the end of the function (the counted run shadows
     the name with the extended snapshot, which does not drop it);
  3. the workspace the pod opens from, the extended snapshot or a clone
     of it (`WorkspaceBytes::new(workspace.clone())`);
  4. the spec's `workspace.clone()` in `boneli-replica-toml`'s `prepare`
     and `open`, alive through the create;
  5. `Sandbox::create`'s decoded copy (`Workspace::decode` copies every
     blob);
  6. the pages `copy_in` writes into the pod's tmpfs, from the runner
     process through `/proc/self/fd`, so they are charged to the
     runner's cgroup in the scope, not to the pod.
  A trial's Prepare create holds five (no second clone of the base), an
  environment job after the first trial four (the cached base, its own
  snapshot, the decoded copy, the pages), the sizing two
  (`Git::snapshot` holds `cat-file`'s output and the blobs, then the
  workspace and its encoding; measured at review run 2: a
  1,074,622,377-byte snapshot grew the peak RSS 2.0 times). Three of the
  copies stay while a pod of the build runs: the cached base, the
  function's clone and the pages `copy_in` wrote into that pod's tmpfs
  (`COPIES_BESIDE_A_POD`; `pod_run`'s non-counted branch moves its clone
  into the open and holds two, the bound is the largest). A
  configuration pod may ask the row policy's pod maximum of 12 GiB of
  memory (`POLICY_POD_MEMORY`), so with 1 GiB left to the runner the
  ceiling is the smaller of two bounds of the scope:
  1. a builder pod at the maximum beside its three copies,
     (16 GiB − 1 GiB − 12 GiB) / 3 = 1 GiB;
  2. the six copies of a create, (16 GiB − 1 GiB) / 6 = 2.5 GiB.
  The first binds: `SNAPSHOT_MAX` = 1 GiB (1,073,741,824 bytes). A
  row at it peaks at exactly 16 GiB with a 12 GiB configuration pod
  running, and at 7 GiB at a create; an agent job (its pod asks 4 GiB +
  the charge, 5 GiB at the ceiling, beside four copies) peaks at 10 GiB.
  `agent_pod_ceiling` checks both bounds at compile time and pins the
  policy's maximum to `POLICY_POD_MEMORY`. The margin is an assumption
  with a measured floor: the scripted fixture row (`bench_row_scripted`,
  dev host, 2026-12-22, snapshot 49,152 bytes, so the copies are nil)
  peaked at 37,816 kB of resident memory in the test process and
  593,043,456 bytes of `memory.peak` in its cgroup, the egress proxy and
  the page cache it wrote included; the paid row also seals claude's
  binary before the build, which this does not measure.
  The ceiling is this low because of copies the product keeps:
  removing the cached base (`Session::base`, held for the whole build),
  the Prepare and `open` spec clones and the functions' unused clone in
  product code would leave only the pages beside a pod and three copies
  at a create, which would raise the ceiling to 3 GiB (16 GiB − 1 GiB −
  12 GiB over one copy). That is product work outside this benchmark,
  whose rows take the ceiling the product has today. The 1.5 GiB of
  the head before QA would have needed 17.5 GiB beside a 12 GiB
  configuration pod, the 3 GiB of review run 3 19 GiB, the 5 GiB of
  review run 2 26 GiB at a create, the 6 GiB of the first sizing 31 GiB.
  The row policy's maxima (`max_pod()`, equal in
  `acceptance_policy()` and `bench_policy()`: 6,442,450,944 bytes of
  workspace, 1,000,000 inodes and 12,884,901,888 bytes of memory) stay a
  second check on the agent's own pod, so it never asks the host for
  more than a `Verify` pod of the row may. None of them can bind first:
  at the snapshot ceiling the workspace is 1 GiB + 64 MiB and the
  memory 5 GiB, and a snapshot under the node cap asks at most
  10,000 + 2 × 200,000 = 410,000 inodes. A snapshot over the ceiling or the
  cap is not shrunk to fit: the row is `too-large` (D7). The public rows
  sit at 33.5 % (Cal.diy, 359,591,936 bytes of charge) and 14.9 %
  (Documenso, 159,956,992) of it.
- **Huge pages.** The charge assumes base pages, and the adapter mounts
  the workspace tmpfs without `huge=`. A host whose shmem huge pages are
  forced on every tmpfs (`shmem_enabled` `force`) or whose tmpfs mounts
  default to huge pages charges a file of one byte a whole huge folio
  (the reviewer measured 6,656 KiB for ten one-byte files under
  `huge=always`, 40 KiB without), so no sized pod holds its repository
  there. The row probes it before anything else (`huge_page_probe`): a
  pod of the fixture's limits on the real adapter whose workspace holds
  16 files of one byte, and `df -k` of it; more than 16 pages used makes
  the row `void.host` (D7) with no fetch, no build and no model call.
  Mounting the workspace with `huge=never` would remove the condition,
  but it changes the mount of every pod of `boneli-sandbox-linux`, a
  product change outside this benchmark; the probe is the smaller
  change. A probe that cannot run sizes no pod (`void.port`).
- **Green, the headline:** the agent build is `Ready` within 16
  attempts with origin `Agent`, its events show the judge ran (`judged`),
  and its check run is green. N counts green rows of 2 + k.
- **The public rows' verdicts of 2026-12-09**, reported beside their
  class and not counted in N: Cal.diy passes with `Ready`, every file
  with a passed case under the hand check run also passed under the
  agent's, and a lowest-pass sum of at least 4,277 = 61 + 112 + 4,086
  (the hand minimums) + 18 (`reschedule.test.ts`, which an agent may not
  exclude). Documenso passes with `Ready`, the same coverage and at least
  586 passed (ADR-070), or with a `Question` whose text contains `skia`
  in ASCII case alone (a look-alike letter or a zero-width character
  inside it does not count; only the boolean is kept).
- **Coverage bands** (green rows, for reading only): files with a passed
  case in the check run over the commit's files by the default names of
  the runners the adopted plans name, as at least 90 %, 50 to 89 %,
  under 50 % or unknown.

### D7. Classes and void rules

One class per record, from a closed set, published by count
(`tests/support/bench/record.rs`): `green.<band>`, `ready-check-red`,
`question`, `exhausted.<step or rule>[.egress]` (the last attempt's
step `check` to `planted` or rule `j1` to `j7`, `unknown` when the log
cannot be replayed, `.egress` when that attempt's egress refused a
host), `agent-job.<turn-limit|cost-cap|timeout|pod|other>` (the
job's `subtype` `error_max_turns` or `error_max_budget_usd`; its claude
exec killed at the job's wall, `TimedOut`; a pod failure of the job
whose origin is the workload's (ADR-087), such as an output over
`output_bytes`, 16 MiB; anything else),
`builder-limit` (the builder failed the job with no failed adapter call,
for example on ADR-072 D13's counted-plan limits), `over-budget.<cost|
duration>`, `too-large` (the commit's snapshot passes the snapshot
ceiling or does not fit the agent's pod under the policy's maxima, or
makes more nodes than the workspace's cap, D6), `void.<host|api|port|fetch>` and `defect` (a `Ready` whose
events do not show the judge, from an operator or over 16 attempts: a
false green, never expected).

Precedence, first match: a host whose workspace tmpfs takes more than
base pages (D6's probe) is `void.host`; a public row whose hand build or
check is not green is `void.host`; an unfetched commit `void.fetch` (an
`UnknownCommit` stops the run instead: the list is wrong); a commit
whose snapshot is over the snapshot ceiling or the agent pod's maxima
(by the listing's bounds before any snapshot, then by the snapshot
itself), or whose listing makes more nodes than the workspace's cap
(counted as the pod's copy-in counts them, D6; preflight refuses a
drawn row by the same count), `too-large`,
before any build (none runs). It is no void: the size is the commit's
and would be the same on a rerun, so it counts in the 2 + k as a row
that is not green, by its own count, and costs no model call. A
snapshot that fails otherwise (a git error, or paths no workspace
carries) sizes no pod either and is `void.port`, as the job that failed
on it before claude was; any
`BuildEnvironmentError`, a leaked one included, `void.port`; a build that
did not end `Ready` after an adapter's or the host's error anywhere in
it (below) `void.port`: the builder turns a replica adapter's error into
a refused attempt, so a broken host would otherwise end `exhausted`
against the agent; a `Ready` build after such an error is measured, the
attempt it cost counted against it. Then `Failed` after the agent's
job: a job that left no job record failed before the claude exec (its
base fetch, a setup writer, its pod) and is `void.port`; one whose
claude exec ran into its wall or failed in the pod for the workload's
reason is `agent-job.timeout` or `agent-job.pod` (the killed exec
leaves no `num_turns`, so these are read from the exec, not the turns:
a slow or looping agent is the agent's failure, not void); one with no answered turn (`num_turns` 0
or absent) inside both limits is `void.api` (a usage limit or an
outage); with one or more, `agent-job` by its `subtype`. `Failed` with
no failed call, or after a refused one, is `builder-limit`. A `Ready`
build that is no `defect` and whose check run met an adapter's or the
host's error is `void.port`; one whose check run failed on the
configuration's own end is `ready-check-red`.

Whose error it is (`replica_is_adapter` in `classify.rs`) is the
error's typed origin, `FaultOrigin::Host` or `FaultOrigin::Workload`
(ADR-087), and nothing else: no detail is read. The adapters set it
where the error is created, by an exhaustive `match`, so a new variant
does not compile without a decision. The adapter's or the host's: an
origin `Host` (a pod's create, a pull that failed, an operator
artifact, a destroy, a release, the data adapter's construction, the
runner-wide total layer budget, a lost cgroup, statistics keeper or
seccomp supervisor, an anchor that ended other than by a verified OOM
group kill, a tree changed under a frozen pod, a file type the tree walk
does not know (ADR-089), an OOM kill read across a keeper gap, ADR-007
D8 (4), a start refused with `EAGAIN` or `ENOMEM` while the pod's own
`processes` or `memory_bytes` count did not rise, which on 6.1, where
`pids.events.local` does not exist, is every such `EAGAIN` (fail
closed), and a command of the adapter's own that its wall limit ended
while the pod's own `cpu.max` did not hold the pod back),
`UnknownPrepared`, `UnknownPod`, `GitError::Failed`, any egress or
tally error, and a failed `Git` call or a `Sandbox` call of origin
`Host` in the agent's job. So a host out of disk at the seal, a store
that cannot pull and a pod lost under a prepare step void the row
(review run 2 of #311), and so does a host fault followed by a destroy
that fails too, which keeps the first failure's origin (review run 3,
finding 2). The configuration's, never sticky: an origin `Workload`
(its own command that ended, a limit it set and went over, a verified
OOM kill under its `memory_bytes` and the anchors that the kill's group
kill ended with it, a start its own `processes` or `memory_bytes`
refused by the pod's count, a `create` that refuses its limits, a tree
its commands left that breaks a seal or export rule, the per-layer disk
budget, and a command of the adapter's own that its wall limit ended
while the pod's own `cpu.max` held the pod back, a limit the
configuration chose), and `Config`, `Unhealthy` and `Selection`. A
failure with the clock mark (ADR-087 D6) also makes the row
clock-bound (D5) whatever its origin, so neither its class nor the
clock rule alone judges it. A tree the agent's own commands
made unexportable (a directory of mode 000, a path over 4,096 bytes,
more than 200,000 nodes) is the configuration's at the export as at the
seal (review run 3, finding 1). Where an error type cannot tell, the
adapter decides and ADR-087 D2 says why (an image store's `Failed` is
the host's). A void runs the row again, so the origin decides whether
a failure costs the agent a row or gives it a second draw; the cases
ADR-087 decides on one side (a refused image signature is the host's,
a host refusal of a start while another task of the pod meets the
pod's own limit the workload's, every `processes` refusal on 6.1 the
host's) are listed there. Thin recording wrappers beside `Metered` (`classify.rs`)
keep which call failed last, whether any adapter failed and whether a
clock ran out; each agent job starts with a clean job state and is
classed by the record it left itself, never by an earlier job's. A void row counts neither as
green nor as a failure and runs once more after the other rows; a second
void stays void.

### D8. Outputs and guards

- **Private, per row.** `BONELI_BENCH_OUT` is absolute, a directory owned
  by the user, of mode 0700, not a symlink, and after canonicalization
  outside the target directory and every working tree of the repository
  (the checkout's, the main one and every linked worktree its git common
  directory lists, so no `git add -A` in any of them stages a record). An exclusive `FileLock`
  (ADR-030) on `<out>/lock` keeps two rows from running at once. Each run
  of a row writes `<id>-<n>.txt` (a new file, mode 0600): the fixture
  run's block lines plus the row's own, behind the fixture's guard
  (`Fragments`: no token, playbook or, for a drawn row, draw-salt
  fragment; a block that holds one is replaced by one line and the test
  fails). A `defect` row writes its record and fails the test. Then it appends one line to
  `rows.tsv` (mode 0600, synced) of numbers, ids, two hashes and enum
  names, with no free-text field, its round the first column; a row
  whose round is not every earlier record's in `rows.tsv` is refused
  before it runs, so each round has an out directory of its own; a line without its newline is a torn
  write and refused, never guessed. `n` is one above every record's and
  every block's of that row, so a run killed between the two writes
  never overwrites a block. A drawn row prints only its id and class; a
  public row also prints its block.
- **Which records count.** A record of another round than the list's
  is refused, so a round is never pooled with an earlier round's rows
  left in its out directory (review run 3 of #311, finding 4: its
  `p01` to `p18` are other repositories, and under one stated version
  their agent hash would match). A record under another agent hash than the
  list freezes is superseded when it is a public row's (ignored and
  counted) and refused when it is a drawn row's. Per row and host one
  record is final, or a void one and its rerun, taken in the order of
  their run numbers and never of the lines (records merged from two
  hosts may come in any order); a third, two that are not void, or two
  with one run number (a line copied twice) are refused. A public row's record on the drawn rows' host
  wins; one from another host counts only while it is not clock-bound
  (D5). Every listed row needs a final record.
- **The public aggregate** (`bench::aggregate`): the agent settings
  without the catalogue's digests, each group's host class, the round,
  the earlier rounds' versions and a stated reason for a repeated one, the draw
  date, the step, `exhausted`, the pool and screen counts, the drawn
  rows with no other image and with some, `green: N of 2 + k (drawn
  rows: M of k)` (just `N of 2` before a draw), the bands, every class
  and sub-class with its count, superseded records, void reruns, and
  each public row's class and verdict. It is built from a type that
  holds the list's numbers and the records' enums and no text of a row,
  so it cannot name a repository (`aggregate_names_no_repository`: two
  draws with other repositories render byte-identical blocks). Before
  printing, every line is checked against each drawn row's URL, its
  `owner/name` (and the name a renamed row was listed under), the first 7 hex characters of its commit (every longer
  prefix contains them; 7 is git's short form) and its id, all ASCII
  case-insensitive, and against the token, playbook and draw-salt
  fragments; a hit
  withholds the whole block and fails the test. The check fails closed:
  a 7-hex prefix that happens to be a number the block prints withholds
  it too.

### D9. Order, stop rule and hygiene; cost and time

**Order** (by hand, after this PR and part 3 merge): qualify the host
(D5, no model); write the run file; run `cal-diy`, then `documenso`;
checkpoint for the operator (both public blocks with their verdicts, per
row the times, attempts, cost and `clock_bound`, and the projection for
18 drawn rows); a later playbook version reruns both public rows first
and repeats the checkpoint; draw (part 3's screen writes the list with
the version frozen); `bench::preflight`; run `p01` to `p<k>` in order,
then the void rows once more; the closing qualification; then
`bench::aggregate`.

**A drawn commit gone before preflight.** A drawn row whose commit
preflight cannot fetch, or a sampled class all of whose candidates are
gone, fails preflight. The operator runs preflight again at least an
hour later. When the second run fails with the same lines and each is a
row's "the commit could not be fetched" or "the repository has no such
commit", or a class's "no … skip was judged again" whose candidates
were all not fetched (the line says how many were), the run goes on by
hand: the row stays in the list and is run as any other, so `bench::row`
records it `void.fetch` (D6), and it is not replaced, since a
replacement picked after the draw was seen could steer it; a class whose
candidates are all gone counts as sampled with zero judged. Any other
failure, or a line that changed between the two runs, stops the run as
before. Why by hand: preflight writes nothing, and holding the first
run's failures for the second would need a state file of its own for a
case no run has met (git fetched 172 of 172 pool repositories in review
run 3). This rule was set before the draw date.

**Stop rule.** A usage limit pauses the run (the build it hit is
`void.api` and reruns at the end); two void rows in a row stop it to fix
the host. Nothing stops the run on results, which would bias N; every
row is measured once and nothing reruns to confirm a pass.

**Hygiene.** Measure only. The drawn rows are spent by this run: their
private records may be read for diagnosis, but a later playbook version
is measured on a draw of its own, a new round of D3 with a fresh salt
whose commitment merges before its draw date and with every earlier
round's rows `excluded`, never on these and never by the published
salt's order. The public rows are known to the playbook's author, which
is why the drawn rows' count stands apart in the headline.

**Cost** (Claude Code's reported API-equivalent cost against the
subscription's usage windows, not billed money): at most 2 USD per job
and 32 USD per build. The public rows under v0: at most 64 USD; one
rerun of both: 64 more; drawn rows: at most 18 × 32 = 576; in all at most
640 without a rerun and 704 with one, each void rerun at most 32 more.
Expected from 0.71 to 1.68 USD (20 rows `Ready` on their first attempt at
the fixture's measured 35,320 to 83,814 µUSD, ADR-072 D14) up to the caps;
the public rows replace this with a measured cost before any drawn row.

**Time** (estimate for a host of runner class): a refused Cal.diy-size
attempt about 10 min of pods plus its job (at most 30 min), a judged one
about 40 min, an operator build about 20 min; a row ends at the latest at
its build duration (about 680 min), so 20 rows take about a day if every
row is `Ready` at once and 9 to 10 days if every one runs out its clock.

**The scripted row.** `agent::env_builder::bench_row_scripted` runs the
fixture as a row (`p01`, with its hand configuration) with a scripted
agent through `run_row`: run file, out directory and lock, record and
its read-back, class green. It runs in `oci-acceptance` on both legs, so
the whole row path runs before any paid row.

### D10. The screen: the PostgreSQL criterion's lexical form and the tool

The screen (part 3 of #15) applies D3 through GitHub's API. Its rule is
plain functions in `tests/support/bench/rule.rs` over a tree listing and
file bytes, so two sources feed the same rule: the screen reads the
listing and the files from the API, and `bench::preflight` reads them
from the git tree it fetches (below).

**The PostgreSQL criterion** (the operator's rule, STOP 1 on #15). It is
read at the pinned commit from every `.github/workflows/*.yml` and
`*.yaml` file (direct children only, as GitHub runs them) and every
compose file (every name `docker-compose*.yml` or `compose*.yml`, also
as `.yaml`, at any depth outside `node_modules/`, so
`docker-compose-test.yml` and `compose-dev.yaml` too; a name the pattern
takes that is no compose file, as `composer.yml`, only adds lines to
read). There is no YAML reader; the rule is lexical, over lines. The
operator allows no second database engine, so every form the rule cannot
read fails closed (2026-12-20).

- **Image line:** after a comment is removed (`#` at the line start or
  after a blank, outside quotes), a line `<blanks>[- ]image: <value>`
  with the whole value on that line: a plain, `'…'` or `"…"` scalar and
  nothing after it.
- **Fails closed (`undetermined`):** an empty value; a value that begins
  with `&`, `*`, `!`, `|`, `>`, `{` or `[`; a quoted scalar with an
  escape or anything after its closing quote; a plain value with a
  blank or a `: ` in it; a repository part (before the tag's `:` or the
  `@`) that holds `$`, so an image picked by a variable or `${{ … }}`;
  a reference outside the image grammar in lowercase printable ASCII
  (look-alike letters, zero-width or other non-ASCII characters, upper
  case, an empty or doubled path component, a digest that is not
  `sha256:` and 64 hex); a key spelled otherwise, `"image":`,
  `'image':`, `image :` or an explicit `? image`, which YAML reads as the
  same key; and an `image` key inside a flow mapping, in any of these
  spellings right after a `{` or a `,` outside quotes
  (`db: {image: mysql:8}`), whatever its value. A variable
  in the tag only (`postgres:${PG:-16}`, `postgres:${{ matrix.pg }}`)
  keeps the repository, and the line counts.
- **Classes.** Official postgres: `postgres`, `library/postgres`,
  `docker.io/postgres`, `docker.io/library/postgres`,
  `index.docker.io/library/postgres`, any tag, an optional
  `@sha256:<64 hex>`; `docker.io/postgres` is Docker's own short form of
  that repository and pulls the same image. Derived postgres: any other
  reference whose last path component contains `postgres`, `postgis`,
  `pgvector` or `timescale` (also `registry-1.docker.io/library/postgres`
  and `localhost:5000/postgres`, which are other registries' copies).
  Other database engine: a last component that starts with `mysql`,
  `mariadb`, `percona` (a MySQL server), `azure-sql-edge` (SQL Server),
  `mongo`, `cockroach`, `clickhouse`, `cassandra`, `scylla`,
  `couchdb`, `neo4j` or `surrealdb`, or a repository that holds `mssql`.
  Anything else is another image, counted by its repository without
  the tag, so `mailhog/mailhog:v1` and `mailhog/mailhog:latest` count
  once.
- **Judgement** over all image lines of a candidate, in D3's order:
  neither an official nor a derived postgres image → `no_postgres`; a
  derived one → `postgres_image`; an other database engine →
  `other_database`; otherwise it passes, with `other_images` the number
  of distinct other repositories. A fail-closed line leaves a criterion
  open unless a line already decides it: with `${IMAGE}` and a derived
  postgres the candidate is `postgres_image`, with `${IMAGE}` and only
  `postgres:16` it is `undetermined`, since the variable may be MySQL.
- **Why these classes.** A derived image is outside the policy catalogue
  (official postgres 15 and 17 only), so its row would measure the
  catalogue. A second database engine marks a multi-database project,
  typically an ORM or a driver, not a PostgreSQL application. Other
  images (mail catchers, caches, object stores, the project's own image)
  are counted, not filtered: both public rows declare such images and
  run their vitest suites green with PostgreSQL as their only service
  (`replicas/*.toml`).

**The other criteria' forms.**
- `lockfile`: a root `package-lock.json`, `yarn.lock` or
  `pnpm-lock.yaml` that is a file (mode 100644 or 100755); one that is
  a symlink or a submodule, with no other, is `undetermined`.
- `test_files`: the paths of files that `test_name_matches` takes for
  a default name of any plant template (`PLANT_TEMPLATES`, ADR-072 D13),
  the same function the harness counts with; 1 to 512 pass.
- `runner`: a root `package.json` script decides first: vitest when a
  script runs a word `vitest` (or a path ending in `/vitest`) in any of
  its commands, `node:test` when one command holds a word `node` (or
  `…/node`) and later a word `--test`; commands split at `;`, `|`, `&`,
  `(`, `)` and line breaks, words at blanks, quotes around a word
  dropped. Only when no script decides is the root lockfile read, and
  only when there is exactly one, and only an entry of an installed
  package counts: npm's (lockfile version 2 or 3), read as JSON, by a
  key `node_modules/vitest` or `…/node_modules/vitest` of `packages`;
  Yarn's by an unindented key one of whose `, `-separated descriptors is
  the package `vitest` (Yarn 1 `vitest@^1.0.0:`, Yarn berry
  `"vitest@npm:4.1.8":`); pnpm's by a key of `packages:` or `snapshots:`
  (pnpm 5 `/vitest/0.34.6:`, pnpm 6 `/vitest@1.0.0:`, pnpm 9
  `vitest@1.2.3:`) or a `vitest:` in an importer's `dependencies` or
  `devDependencies`. Another registry's host before a pnpm name
  (`registry.npmmirror.com/vitest@0.34.6:`) is passed over when a
  version follows the name, since `github.com/<owner>/<repository>/…` is
  a Git dependency. A `vitest` another package names as a dependency, a
  peer or an optional peer installs nothing and does not count: a Jest
  project's lockfile holds one through `@testing-library/jest-dom` 6
  (peer `vitest: '>= 0.32'`) or `@vitest/eslint-plugin` (peer
  `vitest: '*'`), and would pass otherwise.
  `@vitest/coverage-v8`, `vitest-environment-nuxt` and `vite@5` are not
  vitest. A `package.json` that is no JSON object or has a script that is
  no string, two root lockfiles with no deciding script, an npm lockfile
  of version 1 (keys are bare names, so a nested `vitest` cannot be told
  from a top one) and one that is not JSON of version 2 or 3 with
  `packages` are `undetermined`. So is every `yarn.lock` and
  `pnpm-lock.yaml` the rule does not recognise, since "no vitest" read
  from a Git LFS pointer, an empty file or another layout would be a
  wrong `runner` skip (review run 2 of PR #395). Recognised is a file
  with the line `# yarn lockfile v1`, a `__metadata:` of version 4 to 10
  (10 is the newest seen, 2026-12-20), or a top-level `lockfileVersion`
  5, 6 or 9 in each of its YAML documents (pnpm 11 writes two), in which
  every unindented line is a comment, a key or `---`, no line is indented
  by a tab, and what stands beneath a key is indented by 2 more than the
  key. On 21 lockfiles of public projects, of Yarn 1 and berry and of
  pnpm 5, 6 and 9, the reader decided 20 (by hand, 2026-12-20); the one
  left, whose second document is JSON, is `undetermined`.
- `license`: the search item's `license.spdx_id` is one of 38 ids:
  GitHub detects only the 47 licenses of choosealicense.com, and these
  38 of them carry `isOsiApproved` in the SPDX license list (release of
  2026-11-25). The nine others (`BSD-3-Clause-Clear`, `BSD-4-Clause`,
  `CC-BY-4.0`, `CC-BY-SA-4.0`, `CC0-1.0`, `GFDL-1.3`, `ODbL-1.0`, `Vim`,
  `WTFPL`), `NOASSERTION` and no license fail.
- `excluded`: the two public rows by owner and name from
  `replicas/*.toml` (ASCII case-insensitive), template repositories
  (`is_template`) and every `owner/name` line of the operator's
  exclusion file. Before the walk the screen asks GitHub once for each
  of these names (`/repos/<owner>/<name>`, one 301 followed, only to
  `https://api.github.com/repositories/<id>` or `/repos/<owner>/<name>`)
  and excludes the name it has now beside the given one: a repository
  renamed before the listing is in the pool under its new name only, so
  no redirect would show it. A name that answers 404, 410 or as blocked
  stays as given; any other failure stops the screen. Only counts are
  printed. Mirrors of the public rows are not detected; the operator
  lists the ones they know of.

**What this form does not recognise** (against a job-based form that
would read the workflow's jobs):
1. Which job runs the tests: an image line anywhere counts, in an e2e
   job or in a compose file for local development.
2. Test jobs reached through package scripts, `turbo` or reusable
   workflows. The runner signal is the root lockfile or a root script,
   so `node:test` used only in a workspace's script is missed, and a
   vitest that is only a transitive dependency counts.
3. A whole image picked by a matrix or a variable, YAML anchors,
   aliases and block forms: `undetermined`.
4. PostgreSQL from apt, a setup action, `docker run` in a step,
   testcontainers or PGlite: `no_postgres`.

**Why not the job-based form.** It needs a reader for workflow YAML
(jobs, steps, services, matrices), and the workspace has none: an own
parser on the scale of `boneli-toml`, or a new crate with an ADR. It
also needs shell word splitting and the script semantics of npm, pnpm,
yarn and turbo. And at the pinned commits it rejects both public rows
(Cal.diy's vitest job declares mailhog beside postgres, and Documenso's
only CI test step runs Playwright), so its precision measures CI layout
rather than a PostgreSQL application.

**The tool.** `bench::screen` (`tests/bench/screen.rs`, target
`boneli_acceptance_claude_code`), `#[ignore = "network: ..."]`, run by
hand on the draw date. No new crate: the calls follow the `Rest` client
of `tests/github.rs` (`TlsDial`, one `boneli-http` connection per call),
JSON goes through `boneli-json`.

- **Inputs:** `BONELI_BENCH_RUN` (the playbook version frozen into the
  list, and its round, which must be 1: a later round needs the earlier
  rounds' versions and drawn rows, which this tool does not take yet),
  `BONELI_BENCH_SALT_FILE` (the round's salt, under the token file's
  rules, 64 lowercase hex characters whose SHA-256 is that round's
  `DRAW_COMMITMENTS` entry; part 2 replaced the planned public salt by
  commit and reveal, D3, so the tool takes the salt as a secret input and
  writes it only into the list), `BONELI_BENCH_GITHUB_TOKEN_FILE` (a
  token that reads public repositories only, printable ASCII, 20 to
  4,096 bytes: the Actions token held more than 255 on the job's first
  run), `BONELI_BENCH_EXCLUDE` (the operator's attested exclusions,
  at most 65,536 bytes), `BONELI_BENCH_DRAW_DATE` (`YYYY-MM-DD`, UTC)
  and `BONELI_BENCH_SCREEN_DIR` (the out directory's rules and lock,
  D8).
- **Outputs, private, mode 0600:** `pool-<step>.tsv`, each step's
  listing after its draw date, its query and the query's `total_count`,
  written once (synced, then renamed) and read back on any later run;
  `screen.tsv`, the draw date and then one line per candidate (step,
  position, owner, name, a renamed repository's listed name, commit,
  criterion, why,
  test files, the four image counts, other images, REST calls, GraphQL
  queries), appended with `fdatasync`; and `list.toml` (D4), written once
  when 18 pass or step 2 runs out, after the harness's own parser has
  read it. A torn last line of `screen.tsv` is cut away on the next run
  and that candidate screened again; a log that is not this walk's
  prefix stops the run. Stdout carries counts, positions and criterion
  names only.
- **One directory, one draw date.** The commits are cut by the draw date,
  so a screen resumed under another one would mix two cuts in one list.
  Every pool file and `screen.tsv` begin with their date; a resume, the
  check before `list.toml` is written and `bench::preflight` refuse a
  pool file, a log or a list whose date is not `BONELI_BENCH_DRAW_DATE`,
  or a pool file that holds another query than its step's.
- **Listing:** all three steps' pools are listed up front, on the draw
  date only (a pool file already written is read on any date), so a
  screen that runs past midnight still walks the draw date's pools. The
  search answers at most 1,000 results per query, so a query over 1,000
  is cut by stars (`[lo, 2lo − 1]` and `[2lo, ∞)` first, then halves)
  and, at one star count, by push date; each slice is read in pages of
  100. The union must hold `total_count` candidates; while it does not,
  the whole query's `total_count` is read again, then every slice whose
  count changed is read again, at most 3 times, then the run stops. A
  pool is taken only when its union equals the count read in the same
  round as the slices' counts: the pool moves during the minutes the
  slices take, so a union that follows it never equals a count read
  before the move (#15, seen on a live listing). Step k walks only the
  candidates no earlier step's pool holds, by ascending salted hash; the
  list's `pool` is the size of the union of the pools up to its step.
- **Calls per candidate:** none for `excluded` and `license` (the search
  item's fields); else REST `commits?sha=<default
  branch>&until=<date>T00:00:00Z&per_page=1`, REST
  `git/trees/<commit>?recursive=1`, one GraphQL query with every image
  source and the root `package.json` as `object(expression:)` aliases,
  the expressions sent as variables, never in the query text, and the
  root lockfile as a raw blob only when no root script decides the
  runner: at most 3 REST calls and 1 GraphQL query (4 and 1 for a
  renamed repository).
- **A renamed repository.** GitHub answers 301 to a call under a
  repository's old name, and a pool file is never changed, so without a
  rule one rename would stop every resume at the same candidate. A 301
  of the `commits` call is followed once, only to
  `https://api.github.com/repositories/<id>/commits` (what GitHub answers,
  probed 2026-12-20) or `https://api.github.com/repos/<owner>/<name>/commits`,
  with the screen's own query. The commit's own `url` there names the new
  owner and name: the rule judges the repository under them, and
  `screen.tsv` and the list carry them beside the listed name, by which
  the draw stays ordered and the log stays the walk's prefix. If the new
  name is an excluded repository's or a public row's, the candidate is
  `excluded`; if the walk or an earlier line holds it, the repository is
  another candidate too and this one is `undetermined` (`state`), so none
  is drawn twice. A second redirect, another target, a 301 of any other
  call and every other 3xx stop the screen.
- **Caps** per candidate: 100 files and 4 MiB per query by the tree's
  sizes (Cal.diy, the larger public row, needs 56 files and about
  136 KB: one query returned all 50 of its workflow files at a cost of
  1 point), 64 MiB per lockfile (the public rows' are 1,498,966 and
  1,174,242 bytes, so the cap is over 40 times theirs and bounds only a
  hostile file), 32 MiB per tree answer. A truncated tree, a cap reached,
  an `isTruncated` or binary blob → `undetermined` (`bound`): git has the
  bytes the API withholds, so these are the source's limits and not the
  file's form, and preflight does not sample them.
- **Pacing:** 4,500 REST calls and 4,500 GraphQL points per hour (one
  call per 800 ms; a query that cost n points waits n × 800 ms), of the
  token's 5,000 each, and 25 searches per minute (one per 2,400 ms), of
  30. The worst case is 6,828 × 3 = 20,484 REST calls, about 4.6 h, for
  step 0 and 15,924 × 3 = 47,772, about 10.6 h, through step 2 (pool
  sizes of 2026-12-12), plus under 10 minutes of search; the screen
  stops at the 18th pass.
- **Failures never become skips.** A 403 or 429 with `retry-after`, or
  with `x-ratelimit-remaining` 0 and a reset, and GraphQL's
  `RATE_LIMITED` answer wait for the reset (at most 8 waits per call,
  then the run stops). A 5xx or a failed connection is repeated once on
  a new connection (ADR-066's rule); a second failure stops the run
  without a line for that candidate, so it is screened again on the
  next run. A repository that answers 404, 409, 410 or 451, or a 403
  whose JSON body holds a `block` object, or that has no commit at the
  cut, is the candidate's state: `undetermined` (`state`). A 401, 400,
  422 or any other 403 stops at once. Why the `block` object: without it
  one repository GitHub blocks with a 403 would stop every resume at the
  same candidate. The 451 is measured (2026-12-20): 14 of 22
  repositories named in GitHub's public takedown notices answered the
  `commits` call with it and the body `{"message": "Repository access
  blocked", "block": {"reason", "created_at", "html_url"}}`, and none
  with a 403. The 403 with that object is from documentation only:
  GitHub's OpenAPI description gives it for gists (`forbidden_gist`) and
  names neither a 403 nor a 451 for `commits`. A repository whose owner
  admits only listed IP addresses is its own state too, for the same
  reason (review run 3 of PR #395): a 403 whose `message` says the
  organization "has an IP allow list enabled" and the address "is not
  permitted to access this resource", and a GraphQL error of type
  `FORBIDDEN` with `extensions.ip_allow_list_failure` true. Neither form
  is measured: GitHub's documentation says an allow list also refuses
  tokens on public resources, the wording and the error's fields are
  from public reports of client code, and a step-2 pool of 15,988
  repositories read with an OAuth token gave no such error (review run
  3). Any other GraphQL error stops the screen, as before.

**Testing the screen before it decides anything.**
- **Fixtures** (`bench::screen_edge::`, every `cargo test`): every line
  form, class, criterion and the attribution order; a fake GitHub API on
  a fake clock for the calls, the caps, the waits, the stop on a second
  failure, the pacing, the slicing and its re-read (a pool that moves
  once between the count and its slices, one that keeps moving), the
  listing date, the resume of a torn log, a directory of another date, a renamed
  repository and the list the harness reads back. Seven
  hand-applied mutants of the client (no repeat of a 5xx, no re-read of
  short slices, no cut of a torn line, no rate-limit wait, a listing on
  any date, a files cap one higher, no pacing) each fail a fixture, and
  so do 16 of the rules review run 1 of PR #395 added (the rename, the
  dates, preflight's replacement, the lockfiles and the second engine)
  and 33 of those review run 2 changed (the replacement's cap, the
  current names of the exclusions, the blocked repositories, the walk's
  order, the binary blob, the lockfiles' recognition and two image
  lines).
- **Known answers** (`bench::screen_known_answers`, in `oci-acceptance`,
  job `screen known answers`, with the workflow's token): both public
  rows at their `replicas/*.toml` commits through the real API, about
  10 calls. Measured on 2026-12-20 (a run by hand, before CI):

  | | Cal.diy `ae027bb7` | Documenso `17e302a1` |
  |---|---|---|
  | Language, license | TypeScript, MIT | TypeScript, AGPL-3.0 |
  | Lockfile | `yarn.lock` | `package-lock.json` |
  | Default-name test files | 500 | 253 |
  | Files read (workflows, compose) | 50, 5 | 14, 3 |
  | Official postgres lines | 13 (`postgres:18`, `postgres`) | 3 (`postgres:15`, compose only) |
  | Derived, other database, fail-closed | 0, 0, 0 | 0, 0, 0 |
  | Other images | 3 | 4 |
  | Root script | vitest | none |
  | Lockfile names vitest | yes | yes |
  | Verdict | pass | pass |

- **Preflight's re-judgement** (`bench::preflight`, needs
  `BONELI_BENCH_SCREEN_DIR` and `BONELI_BENCH_DRAW_DATE` too): the list,
  the pool files and the screen log must be of that date; the log's lines
  must be the beginning of the walk computed again from the pool files
  and the list's salt, each at its candidate's step and position; the
  log's passes must be the list's rows in order; every drawn row is fetched by git (`GitCli`) and
  judged again by the same rule over `Git::files` and `Git::read`, and
  must pass with the screen's test files and image counts; then the first
  2 skips of each class git can judge (`lockfile`, `test_files`,
  `no_postgres`, `postgres_image`, `other_database`, `runner` and
  `undetermined` of `form`; at most 14) are judged again and must keep
  their class. A drawn row git cannot fetch fails preflight. A sample is
  replaced by the next of its class when its tree holds more than the
  workspace's 200,000 entries (`DEFAULT_MAX_NODES`, counted over git's
  listing), and when its commit cannot be fetched or is gone, at most 2
  times per run over all classes (`MAX_REPLACED`); the third such failure
  ends the run as an outage. So each class ends with 2 skips judged, or
  with all of its candidates that were not replaced, and a class that has
  candidates but none judged fails. The number of replacements is
  printed, never a name.
- **Why 2 replacements.** With none, one sampled repository deleted or
  made private between the draw and preflight fails every run for ever.
  Were each of the 14 samples lost with a chance of 1 % (an assumption,
  no measurement), a run would lose at least one in 13.1 % of the draws,
  more than one in 0.84 % and more than two in 0.034 %; at 5 % more than
  two in 3.0 %. An outage fails every fetch from its start on, so it
  meets the third failure within three samples, and a class it leaves
  with none judged fails before that. What passes is an outage that
  begins at the last one or two samples, in a class that has a judged
  skip already and no further candidate. A cap that grew with the number
  of samples would only let a longer outage through.
  `excluded` and `license` come from the search's fields, which git does
  not see, and an `undetermined` of `bound` or `state` depends on the
  API's own limits, so they are not sampled. A failure names the row id
  or the class, never a repository.

## Results: round 1

Run on the dev host (class `dev`, i7-1355U, 12 threads, 32 GB, CPU
energy preference `performance`, other heavy work held), playbook v1
(`sha256-5f9938b3e0aa9056`), at 41b2094e. The aggregate, as
`bench::aggregate` printed it on 2026-12-23:

```text
settings.model: sonnet
settings.max_turns: 40
settings.job: 2000000 micro-USD, 1800000 ms
settings.build: 16 attempts, 32000000 micro-USD
settings.catalogue: 4 images
pin.version: 2.1.332
playbook.version: sha256-5f9938b3e0aa9056
draw.round: 1
draw.earlier_versions: none
draw.date: 2026-12-22
draw.step: 0
draw.exhausted: false
screen.pool: 6930
screen.screened: 1184
screen.excluded: 16
screen.license: 178
screen.lockfile: 182
screen.test_files: 191
screen.no_postgres: 546
screen.postgres_image: 10
screen.other_database: 11
screen.other_service: 0
screen.runner: 9
screen.undetermined: 23
drawn.other_images.none: 7
drawn.other_images.some: 11
host.cal-diy: dev
host.documenso: dev
host.drawn: dev
green: 3 of 20 (drawn rows: 3 of 18)
band.ge90: 1
band.50-89: 0
band.under50: 2
band.unknown: 0
class.agent-job: 0
class.builder-limit: 0
class.defect: 0
class.exhausted: 4
class.green: 3
class.over-budget: 0
class.question: 13
class.ready-check-red: 0
class.too-large: 0
class.void: 0
subclass.exhausted.baseline: 2
subclass.exhausted.j7: 1
subclass.exhausted.open: 1
subclass.green.ge90: 1
subclass.green.under50: 2
subclass.question: 13
records.superseded: 0
records.void_reruns: 0
row.cal-diy: question, 2026-12-09 verdict fail
row.documenso: question, 2026-12-09 verdict pass
```

**The metric.** 3 of 20 repositories reached a green baseline with the
agent alone, all three drawn rows; neither public row did. Documenso
passes by its question (it names `skia`, D6); Cal.diy has no pass by
question. No row was void, so nothing ran again, and no row's clock
bound it (`clock_bound` false in all 20 records). 11 of the 13
questions are drawn rows; 7 of those came before the agent's first
proposal (0 attempts), which is where the next playbook version
starts.

**Cost and time** (Claude Code's reported API-equivalent cost): the 18
drawn rows 10,390,207 µUSD in 3 h 27 min of wall time (2026-12-22,
20:03 to 23:30 Prague time), every row under its 32 USD cap; the
public rows under v1 1,858,623 µUSD (Cal.diy, 10 attempts, 73.5 min)
and 302,436 µUSD (Documenso, 3 attempts, 8.9 min).

**Playbook versions.** v0 (`sha256-ce71093c1b0870d5`) ran the public rows
first: Cal.diy `exhausted.baseline` after 16 attempts, Documenso
`question` (pass) after 4. At the checkpoint the operator chose a v1
before the draw (D9); v1 reran both public rows into its own out
directory, the operator froze it, and only then was the list drawn. No
v0 record is pooled.

**The draw.** Step 0's pool held the 18 rows (1,184 of 6,930 screened);
the pools of steps 1 and 2 were listed (12,046 and 16,005) and not
used. `bench::preflight` passed the same evening: 18 drawn rows judged
again by git with 0 failures, and 2 sampled skips of every class git
judges kept their class. The first screen stopped on a step-1 pool that
grew while it was listed (12,041 against 12,039 after 3 re-reads);
#429 re-reads the total in every relist round (D10) and the screen ran
again on the same draw date, reusing step 0's pool file. The salt of
round 1, whose SHA-256 is the commitment above, is

```text
f5586507c8d41ad876376717c940b1126376e21e8ac9861488a9bc2abca6e284
```

so anyone can check it and recompute round 1's order; from now on it
orders no later draw (D3, D9). The list and the per-row records stay
private.

**Deviation.** The screen's GitHub token was the operator's own login
token, which can write, not a token that reads public repositories
only (operator's choice on 2026-12-22, after two attempts to install a
read-only one failed). The screen only sends search and contents
requests.

**The host's qualification.** At the start (2026-12-20, `vitest_cal_diy`,
8 CPUs / 16 GiB): `Ready` on the first attempt, counted unit baselines
258, 272 and 284 s against the bar of 365 s, `build_duration_ms`
39,495,611. The closing qualification after the last row missed the bar
twice:

- 2026-12-23 02:57, with other sessions' tests running (mean load 6.9):
  `Exhausted` after 3 attempts, counted baselines 334 to 437 s, with
  the Spam Detection case failing as in the misses before 2026-12-20.
- 2026-12-23 10:36, on a quiet host (load under 2 for three checks
  before the start): `Ready` on the first attempt with every suite
  green, counted baselines 334.6, 353.8 and 370.7 s, so one of three
  5.7 s (1.6 %) over the bar.

The operator recorded the second as a narrow miss and kept the results
(2026-12-23): the bar guards against suites so slow that cases fail on
their own runner timeouts, and no row's record shows a clock that bound
it. The miss is still a limit of these numbers: the drawn rows have no
other host control, and the same test measured 258 to 284 s three days
earlier on this host.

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
- **Positive:** the private list reaches public text only through a type
  without row text and a textual guard that fails closed (D8).
- **Negative:** the classes read only enums, counts and origins; a usage
  limit after the job's first answered turn is `agent-job.other`, not
  void, since only the job's text could tell (D7).
- **Negative:** a drawn repository whose snapshot passes the ceiling
  (1 GiB of files and pack in tmpfs pages, or encoded) is `too-large`
  and can never be green on this harness, though the product might
  onboard it with a larger pod or a runner with more memory; the class
  counts it, so the headline does not hide it. The listing's bounds sit
  about 0.24 % above the snapshot, so a commit that close to the
  ceiling is `too-large` though its snapshot would fit. The sizing reads the
  snapshot once more on the runner, twice its size in memory for a
  moment (676 MB for Cal.diy), and only for a commit under the ceiling;
  the bounds run `git ls-tree` once more on the host, and `git
  pack-objects` only for a commit whose blobs are under the ceiling. A
  host with forced tmpfs huge pages runs no row at all.
- **Negative:** a void row costs a rerun; an adapter's or the host's
  error voids any build that did not end `Ready`, also one the agent
  would have lost anyway.
- **Negative:** whose a port error is rests on the origin each adapter
  sets (D7, ADR-087); an adapter that sets it wrong moves a failure
  across the line. The contract holds every adapter to one host and one
  workload failure per port, with mutants, and ADR-087 lists the cases
  it decides on one side for want of a finer type. On the 6.1 floor a
  row whose agent filled its own `processes` limit is void, a rerun.
- **Negative:** every playbook version that draws needs a fresh salt
  and a commitment merged before its draw (D3), so a later round's rows
  are not the next of round 1's order and their pools differ by date.
- **Negative:** the screen's criterion is lexical (D10): it counts an
  image line in any job or compose file and misses PostgreSQL provided
  any other way, so the drawn rows are repositories that name the
  official image somewhere, not every PostgreSQL application.
- **Positive:** the screen and preflight share one rule over two
  sources, so a misjudged class shows before any drawn row runs.
- **Negative:** the screen takes round 1 only; a later round needs it to
  read the earlier rounds' versions and rows first.
- **Negative:** the aggregate's textual guard can withhold a clean block
  when a commit's 7-hex prefix equals a number it prints; the run then
  fails and the operator reads why privately.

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

- **A crate for the benchmark** (ARCHITECTURE's "Bench runner"). That
  runner runs the debugger over cases (plan step 6); this is 20 builds
  run by hand on the fixture's rig, and a crate would add an ADR and
  policy edges nothing reuses.
- **A private screen tool beside the list.** The private repository has
  no code and keeps its CI to seconds, so the tool would run there
  untested and unreviewed, and preflight could not share its rule; the
  rule is public, only the names and the list are private (D10).
- **Reject records under mixed host settings.** Both public rows would
  run again after any host move, at up to 64 USD; the clock-bound rule
  (D5) keeps what a clock did not end.

## Accept when

Accepted 2026-12-23 with round 1's aggregate ("Results: round 1"). Part 2
added D3 to D9; part 3 added D10 (the PostgreSQL criterion's lexical
form and the screen) with its known answers, measured by hand and in
`oci-acceptance`'s job `screen known answers`.
