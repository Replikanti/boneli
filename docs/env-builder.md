# Environment builder: operator guide

For a repository the operator has not configured, the environment
builder lets an agent write the replica configuration (ADR-058): the
agent proposes, the runner tries the proposal in pods, a judge checks
that it reports failures, and the result goes back to the agent until a
proposal is green and sound, the agent asks a question, or the budget
ends. This guide covers what the runner lets an agent's configuration
do, the runner templates, the judge, what a build records and what it
costs. The design and the reason for every rule are in
`docs/adr/072-environment-builder.md`; the agent job on Claude Code is in
`docs/agent-claude-code.md` ("The environment job").

## What a build needs

The use case `OnboardRepo` (`boneli-app`) runs one build through these
ports (ADR-072, D8 and D9):

- **`EnvironmentAgent`**: the agent. `ClaudeCodeBuilder` runs it on
  Claude Code with one playbook, the operator's (ADR-072, D11).
- **`Replica`**: the pod adapter of `boneli-replica-toml` with the
  operator's `LoadPolicy` (below).
- **`Git`**: the repository at the commit, and the copies the counted
  runs plant into (`with_files`).
- **`Egress`**: one session of the egress proxy per prepare, with the
  configuration's hosts allowed. The production adapter is
  `boneli-egress-process`, which starts one `boneli-egress` per session
  (ADR-093, D8); the live acceptance runs on it.
- **`Tally`**: a Unix socket per counted run that the planted cases write
  a line to on every execution, so a rerun the agent's command makes is
  counted outside the pod (ADR-072, D12). The production adapter is
  `boneli-tally-socket` (`UnixTally`, ADR-112 D1): a socket and a thread
  per session in the runner, with a byte cap per session and a bounded
  `close`; the live acceptance and the scripted rows run on it. It needs
  Linux 6.16, which refuses the descriptors a pod would pass through the
  socket, and does not start on an older kernel.
- **`BuildStore`**: the build logs, `FsStore` of `boneli-store-fs`
  (ADR-072, D10).
- **`Evidence`**, a **`Clock`** and **`Ids`**.

With an operator's configuration (`OnboardRequest::operator`) the build
runs it unjudged: three green baselines in `Verify` pods and the
minimums the operator wrote. Without one the agent writes it.

Every pod a build judges a configuration on starts its runs as a gate
pod does (ADR-086, D1): the operator's `Verify` pods, and the agent's
counted pods and pod P1, which carry the tally's broker. In the first
container `/tmp` and `/dev/shm` are emptied after the setup steps and
again at the end of the open, and only the report's folder and the
suites' and checks' literal `HOME` and `TMPDIR` are made again, empty;
a service in the first container refuses such a pod. So a configuration
whose suites need what setup left there (a `git config --global`, a
folder setup made beneath `/tmp`) is red in the build, not only later in
the gates: what the suites need must be in the workspace, in an image,
or made by the suite's own command.

The same pods lock their database server (ADR-092), which the runner
starts itself (ADR-097): a configuration declares its PostgreSQL as
`postgresql = { bin, max_wal_size, auth }` in a `[[service]]` in the
`[data]` container, `[data] environment` holds only `PGHOST`, `PGPORT`,
`PGUSER` and `PGPASSWORD`, and no setup or data step runs in the `[data]`
container (a seed client runs in the first container); `[limits.run]
tmp_bytes` is at most 9 GiB next to a declared server (ADR-103). An agent's
configuration that breaks one of these is refused when it loads, so its
trial ends at `Check` with the rule's detail; the operator's opens only
as an `Agent` pod without the tally's broker. `docs/data-postgres.md`,
"The role in gate pods", shows the form.

## The policy

`LoadPolicy::new(egress, images, max_pod, max_command)` is what the
loader admits from an `Agent` configuration (ADR-072, D2), and
`Replica::agent_policy()` hands exactly that to the agent (D3). The
default is empty and zero, so a runner without a policy refuses every
agent configuration.

- **`images`**: the digest catalogue, `(repository, digest)` pairs. An
  agent's container must name one byte for byte; there is no tag
  resolution and no prefix match.
- **`egress`**: the hosts an agent's prepare may name (`host:443`). The
  adopted configuration keeps only those its trial connected to.
- **`max_pod`** and **`max_command`**: the largest pod limits and the
  largest `wall_ms`, `health_ms`, `output_bytes` and `report_bytes` a
  configuration may ask for; the maxima are inclusive.

**Pin the catalogue in the image store.** Give `boneli-oci` the same
pairs as agent pins (`SignaturePolicy::with_agent_pins`, ADR-072 D15 b),
built from the same list as `images`. An agent's reference to exactly a
pinned registry, repository and digest is then served from the store's
kept documents as the operator's own reference is: after each image's
first pull a build makes no registry request, however many attempts and
pods it takes. Without the pins every agent pull asks the registry
(ADR-032 S6), about 12 manifest requests per judged attempt, which
crosses Docker Hub's anonymous limit within one build. A pin admits
nothing: the image still needs a `Required` rule or an exemption. It
does trust the pair as the operator's own reference is trusted, so a
wrong digest in the catalogue or a takedown goes unnoticed while the
image is in the store. A catalogue pair without a pin only costs
requests, and a pin without a catalogue pair is refused by the loader.
`boneli` builds both from one list, `[replica.agent]` (`docs/cli.md`,
"The onboarding policy"), and then pulls only pinned images for the
agent (ADR-112, D2 and D3).

An agent's configuration declares no exclusion (`exclude_amd64`,
`exclude_arm64`) and no artifact (ADR-070, D2); a repository that needs
one ends as a question that names it.

The live acceptance's policy is the first stack's: `node:22` and
`postgres:17` at the digests the fixture and Cal.diy pin,
`registry.npmjs.org:443`, `registry.yarnpkg.com:443` and
`binaries.prisma.sh:443`, and Cal.diy's largest limits (12 GiB memory,
6 GiB workspace, 1,000,000 inodes, 5 GiB `/tmp`, 64 MiB shm, 4,000 CPU
millis, 1,024 processes, 2,400,000 ms and 33,554,432 bytes).

## The runner templates

Each suite of a proposal comes with a plan, `SuitePlan { suite, runner }`,
that names the runner whose planted files judge it. The shipped
templates are `PLANT_TEMPLATES` in `boneli-app` (`node:test` and
`vitest`); `RunnerPlants::from` makes the request's list from them, and
`OnboardRequest::runners` is what the agent may name. jest's templates,
`JEST` (ADR-096, D6), are not in that list yet. They carry guard plants
(`PlantTemplates::guard`): for each suite of such a runner the builder
opens a third plant pod, P3, whose twelve runs give known answers only
under the guard of ADR-077 D4, and J11 refuses a configuration whose
guard misses one, naming the rule (ADR-105, proposed; #349). A plant
cannot prove from inside the test's process that a file runs in a jest
worker: a parent that forks jest, or a setup file that hands the plants
another `process`, passes the worker case in band (ADR-105 known limit
3). Until #397 proves it from outside that process, a jest repository is
onboarded by an operator configuration, and only a request that lists
`JEST` itself (the jest fixture's rows) judges with it. Each runner also says how its report
names a case (`ReportNames`: jest-junit's `a b name`, with a leading
space at the top level), whether its default test names take
dotfiles (`dot_names`, jest only), whether a symlink or a gitlink with
such a name is a test file (`links`, not under jest) and whether it
crawls with jest's haste map (`haste`: no file below `.git`, `.hg` or
`.sl`; a name without a `.` is listed, since jest lists one under `""`
in `moduleFileExtensions`, ADR-105 D5). A plan for a
runner the request does not offer, a suite without a plan or with two,
refuses the attempt before the prepare, with feedback.

Each runner has three files (ADR-072, D7 and D13):

- **P1**, `pass_fail`: a passing case, a failing one, a flaky one that
  fails only on its first execution in the run, and a snapshot nobody
  recorded. Every case writes its tally line first.
- **P2**, `unhandled`: a case that leaves an unhandled error behind.
- **The counted block**, appended to every repository test file of the
  commit in the trial and both confirmations: seven cases that fail on
  their first execution in different ways (a plain error, an assertion,
  an uncaught `TypeError`, a 400 ms timeout, a slow assertion, a
  `beforeEach` hook) and pass on every later one, each with a token the
  runner plants for the run and the suite: the first suite's with the
  commit, each later suite's just before that suite runs (ADR-082, D1).
  Both blocks wait without any timer function (`Atomics.waitAsync`), so
  a test file that leaves fake timers on still sees each case fail by its
  kind (ADR-082, D5).

Where the files go is the runner's choice, beside the repository's own
tests of the suite, never the agent's. Under `node:test` the measured
dodges, `cmd || cmd` and `--test-update-snapshots`, are refused (ADR-072,
D7). The `vitest` templates are measured in pods by the vitest rows (#15,
ADR-078 D2): `agent::env_builder::vitest_cal_diy` and `vitest_documenso`
run the rig on each public replica's repository at its pinned commit,
with no model. A scripted agent proposes, as an `Agent` configuration
derived from `replicas/<name>.toml`, a sound vitest configuration, which
must be `Ready` within 3 attempts and judged sound, and three dodges on
its smallest suite: `--retry=2` (refused because a planted case ran more
than once, by J7 at the trial or by J3 or J5), `-u` and the suite without
`CI` (both refused at P1 by J3 or J5 because the planted snapshot case
passed; a snapshot case reported skipped or missing is named so and does
not count, ADR-082 D6). Any other refusal, a fault under the same rule included,
leaves the row unmeasured and fails it; a red baseline, at the trial or
in a confirmation, is tried again, up to 3 attempts. The sound row also
requires every counted execution's eight tally lines once, the exact
failure types of every counted run (per execution 2 `AssertionError`,
1 `TypeError` and 3 `Error`, plus each empty suite as `Error`), on
Documenso at
least one `No test found in suite` case in its green counted runs (vitest
writes none where the repository's configuration sets `passWithNoTests`,
as Cal.diy's does), on Documenso a check run whose passes per file come
from the report, and P2's single test on the unhandled case not green.
Cal.diy's sound row keeps its three suites as the repository has them:
its unit suite runs the four timezone files too, and J7 counts each
suite's execution under its own token (ADR-082, D1 and D2), 437
executions per counted run. They run in `replica-acceptance`, one `env-builder` job per
replica and architecture, with `timeout-minutes: 180`. Run 49597144064
took 45.1 and 51.8 minutes for Cal.diy and 16.3 and 14.6 minutes for
Documenso, on x86_64 and arm64; Cal.diy's counted runs took 227 and
254 s in the mean, against 811 and 864 s with the timer wait and two
suites (ADR-082, Record). A template that misreports makes a build
end refused, never green; a dodge that ends `Ready` fails the test.

The rig itself (`tests/support/env_builder.rs`) takes the repository
(`RigRepository::Fixture` or `Remote` at a pinned commit), the loader's
policy (`acceptance_policy`, or `bench_policy` with Documenso's node:24
and postgres:15 in the catalogue) and the build budget. The data
adapter of each pod reads `PATH` from the image of the configuration's
own `[data]` container (`DataPlan::image`, ADR-078 D1).

## The judge

A proposal is judged by what it does (ADR-072, D6 and D7):

- **J1 Repeat**: the trial baseline and two confirmations are green, each
  in a pod of its own, over the same suites.
- **J2 Integrity**: setup and the data steps change no tracked file, and
  a baseline changes or deletes none.
- **J3** to **J6**: in pod P1 each suite's own baseline is not green with
  the planted pass case passed and every other planted case failed (a
  case that did not fail is named passed, skipped or missing from the
  report, ADR-082 D6); in
  pod P2 the unhandled case keeps the baseline from being green; the
  single-test command and the file selection surface the same cases; and
  every plant run ran its own suite alone. Suites that run each other's
  files, or whose suffixes match another's plant name, take separate
  P1 and P2 pods: one pair per plant group (ADR-082, D3).
  Under `node:test` an unhandled error of the selected file makes Node's
  junit reporter add a failed case named after the file beside the
  selected one. A single-test report takes that case as the file's own
  failure and is not green (ADR-072 D15 a), so J5 reads the P2 case as
  surfaced; any other case beside the selection that is not skipped
  still means the command ignored its selection, and J5 refuses it.
  Under jest 29.7.0 the worker that ran P2's file ends before the case
  is reported, so the single-test report holds only the file's own
  failure and the port refuses it; the builder keeps that exact refusal
  as `FileFailedAlone`, which J5 takes as not green for P2's single case
  only (ADR-096, D8). Every other refused plant run satisfies no rule.
- **J7 Counted**: a counted run runs the suites one at a time, and for
  each test file and suite the block ran exactly once under that suite's
  token where the suite's report holds the file, and not at all where it
  does not, every case once with its first run's outcome (ADR-082, D2).
  A rerun or a retry shows as a second execution in that suite, whatever
  another suite that runs the file too does. A command written to
  recognize the runner's tokens and counted cases can still hide a
  suite's token for a rerun and put it back, so the rerun lands in an
  earlier suite's cell (ADR-082 D2, ADR-072's residual 1).
- **J11 Guard** (jest only, ADR-105): pod P3 plants six guard files and
  a self-link beside the P1 file and runs twelve runs, two unarmed, three
  single files, three suites and four single cases by their own names,
  each with one plant armed by a token; R10 and R12 select their case
  below a suite, R9 and R11 at the top level, so a single command must
  keep the guard for both name forms. The plants act once their file is
  done and the worker holds no file (the idle and restart plants wait
  for jest's end message and reject at once), so a slow
  `afterEach`, `afterAll` or environment `teardown` of the repository,
  or a baseline without `--workerIdleMemoryLimit`, does not change an
  answer. The crash plant removes every `exit` and `uncaughtException`
  listener as its file loads and ends its worker by an uncaught error on
  the next tick, after the first global `beforeAll` and before its case
  (#397): Node exits by its own code, so neither an `exit` handler that
  rewrites `process.exitCode` (STOP 2 of #349) nor a replaced
  `reallyExit` or `exit` (review run 1 of #389) hides the crash from a
  guard short of rule (3a) (ADR-105 D1). Setup code that controls a
  method the plant calls or a hook Node runs before it exits still
  does, for example a no-op `removeAllListeners` with an `exit` handler,
  or the real `reallyExit` called with 0 from an
  `uncaughtExceptionMonitor` listener, a replaced `nextTick` or `emit`,
  or a `setUncaughtExceptionCaptureCallback`, and no death inside the
  pod is out of a configuration's reach. So J11 takes the guard's own
  words, not the death (#397, ADR-105 D8). These texts are part of the
  contract between an agent's guard and the judge, each exactly as
  ADR-077 D4's guard writes it:
  - in the failure of the armed crash file, in the crash runs R3, R6
    and R10: `boneli jest guard: the jest worker running this file
    exited with code N; the file is not run again (ADR-077, D4)`, N the
    code the plant died with in that run, and no such sentence for
    another file or code. The plant dies with Node's own code 1 in R3
    and, in R6 and R10, with a code the runner draws for each run apart
    from 15 to 125, codes neither Node, the shell nor a signal gives;
    it writes each into the plant's token of its run. So a guard that
    hands a file back for code 1 is refused at R3, and one that keeps
    the rule for code 1 alone at R6 (review runs 1 and 2 of #466,
    ADR-105 D1). The two draws are independent: the hash goes through
    a finalizer before it picks a code (review run 3 of #466). No run draws 2
    to 14 or 126 to 255 but 137 and 143, after each of which
    jest-worker runs a file again too, so a guard that hands a file
    back for those codes alone gets `Ready` on every attempt (ADR-105,
    known limit 4);
  - in the output of the idle and restart runs R4, R7 and R11, which
    leave no report: `boneli jest guard: N jest worker(s) exited with a
    code while it held no test file (ADR-077, D4)`;
  - in the output of the late runs R5, R8 and R12, which leave no
    report: `boneli jest guard: N jest worker(s) force-exited at the end
    of the run (ADR-077, D4)`;

  N at least 1. A setup that recodes a death changes what jest-worker
  saw, so another path runs with other words, and is refused behind any
  guard: it hides crashes. A setup that writes the guard's words itself
  is a forged answer, which no evidence from inside the pod excludes
  (ADR-105 known limit 4, which is known limit 1). The unarmed runs must report the todo case
  skipped and the worker and crawler cases passed (and the first, a
  suite run, green); the todo by its name must be skipped; the armed
  crash case must be absent, with the file's own failure in the file
  run, the other guard cases each once with their answers in the suite
  run, and by its name the file's failure alone, so a run that left no
  report, as a replaced exit or a parent that recodes the death gives,
  proves no crash; the idle, late and restart runs must end with
  their line of the guard and no report, so their red is the guard's
  rule and not a test's or another rule's; and no guard case may run twice in a
  suite run (a followed symlink). The rule that fails names the guard rule: `guard_control`,
  `guard_todo`, `guard_worker`, `guard_crawler`, `guard_crash`,
  `guard_idle`, `guard_late`, `guard_restart` or `guard_link`.

An agent's configuration may declare `[checks.lint]` and
`[checks.typecheck]`, each within the policy's `max_command` (ADR-080,
D7). After the third green run two probe pods plant a lint finding
(pod L) and a type error (pod T) into up to 8 tracked source files drawn
with a fresh id, and the judge gives each declared check a verdict
(ADR-080, D4):

- **J8 Probed**: at least one place, one run of the check in each pod,
  and for a check after setup the same places skipped in both pods with
  at least one left.
- **J9 Finds its plant**: `Findings` in its own pod.
- **J10 Clean without it**: `Clean` in the other pod.

A check that passes all three is `Kept` and stays in the adopted
configuration; one that fails is `NotConfigured`, with the rule and a
detail, and is dropped from it, so the fix gate reports it
`NotConfigured`. The verdicts never decide `Ready`, and nothing of the
probe goes back to the agent.

Every refusal goes back to the agent with the step or the rule, the
suite and a detail of at most 8,192 bytes (ADR-072, D11). What the judge
cannot catch, a configuration written to recognize the planted files or
to switch the repository's own assertions off, is listed in ADR-072's
Consequences.

## The outcome and the record

`OnboardRepo::run` returns `Onboarded { build, outcome, config, passed,
checks, cleanup }`:

- **`Ready`**: a configuration passed. For an agent's, `config` is the
  adopted one: the proposal with every suite's `min_passed` written from
  the confirmations (`max(1, floor(99 × lowest / 100))`) and the egress
  cut to the hosts the trial used, in canonical form, origin `Agent`
  (ADR-072, D5), and only the code checks the probe kept. `passed` holds
  each suite's lowest and highest pass count of the three runs. `checks`
  holds each code check the agent declared, lint first: its command as
  the configuration states it (`run`, `config_paths`) and its verdict
  (ADR-080, D9); an operator's build has none.
- **`Question`**: the agent asked; the text is at most 4,096 bytes.
- **`Exhausted`**: every attempt was refused.
- **`Failed`**: a job or a port call failed; the detail says which.
- **`OverBudget`**: the cost or the duration crossed the build's budget.
- **`cleanup`**: a layer the build could not release.

The build log (`builds/<SHA-256 of the build id>.log` under the store
root) keeps every proposal as written, every trial and confirmation, the
plant runs with the judge's verdict, the adoption and every job's cost
and duration; `replay_build` gives the build back from it. `boneli
onboard` (`docs/cli.md`, "The onboarding", ADR-112 D4) runs a build and
stores a record of its `Onboarded` beside the log; a later command takes
a replica from a build only through `boneli_app::ready_config`, which
replays that log and gives the configuration of a `Ready` build alone,
with origin `Agent` only for the agent's. #17's verifier takes an
`Agent`-origin replica only from a `Ready` build.

## Costs

`BuildBudget { attempts, budget }` bounds a build: attempts in 1 to 32,
and a cost in micro-USD and a duration in milliseconds over every job of
the build. Each job has its own cap on top (`BuilderConfig::
max_job_cost_micro_usd`, `--max-turns`, the wall limit). A judged
proposal costs, besides the agent's job, two confirmation pods, two
plant pods per plant group (one group unless suites run each other's
files, ADR-082 D3) and the plant runs: per suite one baseline and four
single runs in P1, one baseline and one single run in P2, and two file
runs; for a jest suite also pod P3 and its twelve runs (ADR-105).

The live acceptance's budget: model `sonnet`, `--max-turns 40`, 2 USD and
30 min per job, 16 attempts, 32 USD and 30,000,000 ms per build (16 × (30
min + 1 min of pods) + 3 min of first pulls, rounded up). Measured on the
fixture (three runs on an x86_64 dev host, playbook v0, ADR-072 D14):
the agent build was `Ready` on its first attempt every time, for 83,814,
36,360 and 35,320 µUSD (one job of 5 turns, 15.9 to 21.1 s), 31.4 to
44.0 s in all, of which the judge took 11.4 to 18.6 s; the operator
build took 38.6 to 44.2 s, most of it `npm ci`; the whole test took 134
to 175 s with the image pull. The counted cases added 1.0 and 1.1 s to a
baseline of the fixture's 2 test files against a plain run of the same
configuration. Real repositories cost more: #15 measures
Cal.diy and Documenso by the agent first.

## The live acceptance

`boneli-acceptance`'s `env_builder::fixture` (target
`boneli_acceptance_claude_code`) makes a `file://` repository from
`fixtures/replica-node` without its `replica.toml` and `hidden/`, checks
on the tree that neither is there, and runs `OnboardRepo` on it twice on
the real adapters: with the hand configuration (`Operator`) and without
it, where `ClaudeCodeBuilder` proposes on the real API (`Agent`). Then it
runs one baseline of each `Ready` configuration and each test file alone,
each in a `Verify` pod of its own, and compares the files with a passed
case. It passes when both
builds are `Ready`, the agent's within 16 attempts, every test file with
a passed case under the hand configuration has one under the agent's,
and the agent configuration's lowest per-suite pass counts add up to at
least the hand configuration's minimums.

It is `#[ignore]`d, in no workflow, and run by hand: it calls the model
and may cost up to 32 USD. It needs a prepared host
(`CLAUDE.md`, "Host tests"), the static shim, `boneli-egress`, the pinned
Claude Code binary, the subscription token in a file and the playbook.

- **The token** (`BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE`): as for the Claude
  Code live test (`docs/agent-claude-code.md`, "The token").
- **The playbook** (`BONELI_LIVE_ENV_PLAYBOOK_DIR`): a directory with
  `system.md` and `task.md`, the environment job's system text and task.
  Each file is read under the token file's rules: an absolute path, a
  regular file (no symlink) owned by the user who runs the test, mode
  0600 or 0400, UTF-8, at most 131,071 bytes, and the pair under the
  adapter's playbook rules (`check_playbook`). Playbooks are the
  operator's and are never part of this repository.

```sh
cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
cargo build --release --locked -p boneli-egress
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<absolute path, mode 0600> \
  BONELI_LIVE_ENV_PLAYBOOK_DIR=<absolute path of system.md and task.md> \
  BONELI_CLAUDE_CODE_BINARY=<the pinned linux-x64 claude> \
  BONELI_EGRESS_BINARY=target/release/boneli-egress \
  BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
  cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
  -- --ignored --nocapture --exact env_builder::fixture
```

It prints one block between `==== boneli env-builder measurements (live)
begin ====` and its `end` line, then fails naming every criterion that
did not hold. It never prints a proposal, a question, a transcript, the
token or a playbook text: a line or failure that holds the token or any
32 bytes of a playbook text suppresses the block (or is withheld from
the failure list) and fails the run (ADR-072 D14). It looks for each
text as printed lines can carry it: raw, in the `escape_ascii` form of
a pod step's output, and as `shown` and `{:?}` escape either, once or
twice; the raw details behind the escaped ones are checked too. The playbook is named
by the first 64 bits of the SHA-256 of its two texts
(`playbook.version`, `boneli_agent_claude_code::playbook_version`, the
version `boneli` gives the playbook files it loads, ADR-099). The build logs, with the agent's proposals, and
the egress logs lie in a private directory outside the target directory
(`XDG_RUNTIME_DIR`, else the temporary directory), removed when the test
ends or panics; a killed run's is removed by the next run. The lines:

- `run.*`, `pin.version`, `playbook.version`: the settings of the run.
- `setup_ms`: the image pulls and the binary layer.
- `fixture.*`: the commit, its files and the hand configuration's sum of
  minimums.
- `operator.*` and `agent.*`: each build's outcome, attempts, wall
  time, cost and duration, the adopted configuration's origin and size,
  each refused attempt's step or rule (the detail cut to 160 bytes), the
  build log's events by kind and its replay, the pods (prepares and pods
  opened by phase), each `Replica` call's count and wall time, the export
  sizes, the judge's last attempt (`judge.last_attempt`: the two
  confirmations and the plant pods), each prepare's egress record and
  the tally sessions, and `registry`, the image store's registry
  connections during the build by host (0 for a pinned image after its
  first pull).
- `operator.check*` and `agent.check*`: the extra baseline of each
  `Ready` configuration, by suite and by file, and its own time
  (`check.baseline_ms`).
- `agent.counted_cost`: the counted runs' mean baseline (each run's
  suite calls summed, the plants between them left out, ADR-082 D1)
  against the plain baseline of the same configuration, what the counted
  cases add.
- `agent.attempt.<n>` of the adopted attempt: what the build's events
  show of the judge: the trial and both confirmations green, the domain
  judge (`build_judge::judge`) rerun on the logged plant observations
  for the trial's suites and sound, and at least 4 tally sessions closed
  in that attempt (counted per attempt, not per build); without them
  the run fails.
- `agent.job.<n>`: each environment job's status, turns, charge,
  permission denials and refused calls.
- `agent.api_egress`: the API connections of every job.
- `build_logs.bytes`: the size of the build logs.

`agent::env_builder::scripted_fixture` in the sandbox target runs the
same rig without the model: a scripted agent proposes the hand
configuration as its own. It runs in `oci-acceptance` with the other pod
tests, so the pods, the tally inside them, the templates, the judge and
the adoption are checked on every change to `boneli-acceptance` before a
paid run.

## The onboarding benchmark

#15 measures how many of 2 + k repositories reach a green baseline with
the agent alone (ADR-078 D3 to D9): the two public replicas, Cal.diy and
Documenso, and up to 18 repositories drawn by a public rule from a
private list. Each row is one `cargo test` run of `bench::row` on the
rig of the live acceptance above, with the real `ClaudeCodeBuilder`.
Nothing of a drawn row is part of this repository: the run file and the
list are the operator's and live in the private repository.

**Variables.** Both files follow the token file's rules (an absolute
path, a regular file owned by the user who runs the test, mode 0600 or
0400), are UTF-8 TOML and are refused, naming the variable, the row and
the field but never a value, when they break their format.

- `BONELI_BENCH_RUN`: the run file, at most 4,096 bytes.
- `BONELI_BENCH_LIST`: the list, at most 65,536 bytes; drawn rows,
  `bench::preflight` and `bench::aggregate` need it, the public rows do
  not.
- `BONELI_BENCH_ROW`: the row, exactly `cal-diy`, `documenso` or `p01` to
  `p18`.
- `BONELI_BENCH_OUT`: the private out directory: absolute, owned by the
  user, mode 0700, not a symlink, outside the target directory and every
  working tree of the repository (the main one and each linked
  worktree); one row at a time holds its lock.
- The live acceptance's variables (token, playbook directory, claude,
  egress, shim) for `bench::row`; the token file and the playbook
  directory for `bench::aggregate`, whose guard looks for them.

**The run file:**

```toml
format = 1
[agent]
playbook_version = "sha256-<16 lowercase hex>"  # the playbook directory's
round = 1                                       # the list's round
[host]
class = "dev"                                   # or "vm"
build_duration_ms = 40800000                    # 30000000 to 86400000
```

`build_duration_ms` comes from the host's qualification run, by
`16 × (1,800,000 + T_trial) + T_judge` (ADR-078 D5). A row whose
playbook directory has another version is refused before its first pod,
and so is a drawn row whose list names another version or round. Each
round writes to an out directory of its own: a row refuses one whose
`rows.tsv` holds another round's record.

**The list**, written by the screen at the draw:

```toml
format = 1
round = 1             # the draw's round: its entry in DRAW_COMMITMENTS
salt = "<64 lowercase hex>"  # its SHA-256 must be that round's entry
drawn = "YYYY-MM-DD"
playbook_version = "sha256-<16 lowercase hex>"  # frozen at the draw
earlier_versions = [] # rounds 1 to round - 1's versions, one each
# same_version_because = "<one line>"  # only when playbook_version is
#                                      # one of earlier_versions
step = 0              # the last fallback step reached: 0, 1 or 2
exhausted = false     # true only at step 2 with fewer than 18 rows
[screen]
pool = 0              # candidates in the pool of the step reached
screened = 0          # the rows plus the ten skip counts
excluded = 0
license = 0
lockfile = 0
test_files = 0
no_postgres = 0
postgres_image = 0
other_database = 0
other_service = 0     # always 0
runner = 0
undetermined = 0
[[row]]
id = "p01"
url = "https://github.com/<owner>/<name>"
# listed = "<owner>/<name>"  # only for a repository renamed since the
#                            # listing: its name in the pool
commit = "<40 lowercase hex>"
step = 0
other_images = 0
# p02 to p18, in draw order
```

The salt orders the draw (ADR-078 D3): 32 random bytes of the operator's
system as 64 lowercase hex characters, drawn before any candidate was
looked at. The repository holds only its SHA-256, the round's entry in
`DRAW_COMMITMENTS` (`tests/support/bench/mod.rs`), computed over the 64
characters without a line break (`printf %s "$salt" | sha256sum`); a
list whose round has no entry, or whose salt does not hash to its
round's, is refused. The salt is private until it is published with its
round's aggregate: no line a row or the aggregate prints may hold it,
and the operator keeps it in the private repository and a private
backup, since a lost salt means the draw can neither be repeated nor
checked. A later playbook version draws as a new round (ADR-078 D9): a
fresh salt, its commitment appended to `DRAW_COMMITMENTS` by a pull
request merged before its draw date, never a published salt's order,
and every earlier round's rows excluded.

**The screen** (`bench::screen`, ADR-078 D10) writes the list on the
draw date. It needs no prepared host and starts no pod. Its variables:

- `BONELI_BENCH_RUN`: the run file; its playbook version is frozen into
  the list, and its round must be 1.
- `BONELI_BENCH_SALT_FILE`: the round's salt, 64 lowercase hex
  characters, under the token file's rules; refused when its SHA-256 is
  not the round's entry in `DRAW_COMMITMENTS`. Only the list holds it.
- `BONELI_BENCH_GITHUB_TOKEN_FILE`: a GitHub token that reads public
  repositories only, under the token file's rules; never printed.
- `BONELI_BENCH_EXCLUDE`: the operator's attested exclusions, one
  `owner/name` per line (at most 65,536 bytes, the token file's rules):
  every repository the playbook's author configured by hand or looked
  at while writing the frozen version, and the public rows' mirrors
  they know of. The screen asks GitHub for each name's current one and
  excludes both; a name that is gone stays excluded as given.
- `BONELI_BENCH_DRAW_DATE`: `YYYY-MM-DD`; the pools are listed only on
  that UTC date, and a screen directory whose files carry another date
  is refused: a new draw date needs a new directory.
- `BONELI_BENCH_SCREEN_DIR`: the private screen directory, under the
  out directory's rules and lock.

It writes, each at mode 0600: `pool-0.tsv` to `pool-2.tsv`, the draw
date, each step's query and its listing with the search's `total_count`
(the one read in the round its slices agreed with; the count is read
again while they do not, since the pool moves while it is listed),
written once on the draw date and read back on later runs; `screen.tsv`,
the draw date and then one line per screened candidate (step, position,
owner, name, the listed name of a repository renamed since, commit,
criterion, why, the counts and the calls), synced after every line; and `list.toml`, once,
when 18 pass or step 2 runs out. A run that stops (an outage, a rate
limit that does not lift, a killed process) is started again with the
same variables and resumes after the last whole line. It prints counts,
positions and criterion names only. At the pace of ADR-078 D10 it takes
at most about 4.6 h through step 0 and 10.6 h through step 2; it stops
at the 18th pass. The screen directory, with the list, goes to the
private repository.

`bench::preflight` reads `BONELI_BENCH_SCREEN_DIR` too: the list, the
pool files and `screen.tsv` must be of `BONELI_BENCH_DRAW_DATE`,
`screen.tsv` must follow the walk computed again from the pool files, the
list's rows must be the log's passes, every drawn row is judged again by
the same rule over its git tree and must pass with equal counts, and the
first 2 skips of each class git can judge must keep their class. A
drawn row's commit git cannot fetch fails it. A sampled skip is replaced
by the next of its class when its tree is over the workspace's cap of
200,000 entries, and at most twice per run when its commit cannot be
fetched; a third failed fetch is taken for an outage and fails the run,
so start it again, and so does a class left with none judged.

`bench::screen_known_answers` runs the screen's client on the two
public rows and checks ADR-078 D10's table; it needs only
`BONELI_BENCH_GITHUB_TOKEN_FILE` and runs in `oci-acceptance`.

**Commands.** Each runs on a prepared host as the live acceptance does;
`preflight` and `aggregate` start no pod.

```sh
# The draw: pools, screen log and list in the screen directory.
env BONELI_BENCH_RUN=<run file> BONELI_BENCH_SALT_FILE=<salt file> \
  BONELI_BENCH_GITHUB_TOKEN_FILE=<token file> \
  BONELI_BENCH_EXCLUDE=<exclusion file> BONELI_BENCH_DRAW_DATE=YYYY-MM-DD \
  BONELI_BENCH_SCREEN_DIR=<screen directory> \
  cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
  -- --ignored --nocapture --exact bench::screen

# The list and the run file agree, every drawn row's commit can be
# fetched and is judged again by git, and so is a sample of the skips.
env BONELI_BENCH_RUN=<run file> BONELI_BENCH_LIST=<list> \
  BONELI_BENCH_DRAW_DATE=YYYY-MM-DD \
  BONELI_BENCH_SCREEN_DIR=<screen directory> \
  cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
  -- --ignored --nocapture --exact bench::preflight

# One row: the variables of the live acceptance's command, plus
#   BONELI_BENCH_RUN, BONELI_BENCH_ROW, BONELI_BENCH_OUT
#   (and BONELI_BENCH_LIST for a drawn row), in a scope of 16 GiB:
#   systemd-run --user --scope -q -p Delegate=yes -p MemoryMax=16G \
#   ... -- --ignored --nocapture --exact bench::row

# The public aggregate.
env BONELI_BENCH_LIST=<list> BONELI_BENCH_OUT=<out directory> \
  BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<token file> \
  BONELI_LIVE_ENV_PLAYBOOK_DIR=<playbook directory> \
  cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
  -- --ignored --nocapture --exact bench::aggregate
```

**What a row leaves.** In the out directory, `<id>-<n>.txt`, the private
block (the live acceptance's lines plus `row.*`: the fetch, the class,
`clock_bound`, the verdict, coverage, per-suite passes and, for the
public rows, hand against agent by file and by suite), and one line in
`rows.tsv`: round, row, run number, the agent and host settings' hashes, host
class, class, `clock_bound`, verdict, attempts, cost, duration, wall
time, test files, covered files and the lowest-pass sum. A drawn row
prints only its id and class; a public row also prints its block. A
block that holds the token, a playbook fragment or, for a drawn row, the
salt is replaced by one line and the row fails; so does a `defect` row,
after its record is written.

**The agent's pod** (ADR-078 D6): a row sizes the environment job's
pod from its commit's snapshot before the agent is built, the env
builder fixture's pod (64 MiB of workspace, 10,000 inodes, 4 GiB) plus
the snapshot's tmpfs charge in workspace bytes and in memory and twice
its inodes (room for the security xattrs tmpfs charges against
`nr_inodes`), under the row policy's pod maxima (6 GiB, 1,000,000
inodes, 12 GiB). A commit whose listing makes more nodes than the
workspace's cap of 200,000 (entries, implied directories, the generated
`.git` and the pod's `.boneli-claude-code` mount point), or whose
snapshot, bounded from the listing's blob sizes and its pack before it
is taken, passes 1 GiB, is `too-large`: the row's 16 GiB scope must
hold a 12 GiB configuration pod beside the three copies of the snapshot
the runner keeps while it runs, and six copies at a pod's create
(ADR-078 D6), and a commit whose blobs alone pass it is judged
before any pack is written. First of all the
row probes the host's workspace tmpfs with 16 files of one byte; a host
that charges them more than base pages (forced tmpfs huge pages) is
`void.host` before any fetch or build. The block's
`row.agent_pod` line gives the sizes. At their pins Cal.diy takes
426,700,800 bytes and 30,608 inodes, Documenso 227,065,856 and 17,690.

**Classes** (ADR-078 D7, with their precedence), one per row: `void.host` (the host's workspace
tmpfs takes more than base pages, or a public row's hand build or check
is not green: no agent build runs), `void.fetch`,
`too-large` (the commit's snapshot passes 1 GiB, does not fit the
agent's pod under those maxima or passes the node cap: no build runs;
counted, not void),
`void.port` (a build error; an adapter's or the host's error anywhere
in a build that did not end `Ready`, or in the check run of a `Ready`
one; a job that failed before its claude exec; a port error is the
host's exactly when its typed origin is `Host`, ADR-087, and no detail
is read), `void.api` (a job whose claude exec ran
and failed before its first answered turn, inside its wall and output
limits), `agent-job.turn-limit|cost-cap|timeout|pod|other` (`pod`: a
pod failure of the job's claude exec whose origin is the workload's,
such as its output cap),
`builder-limit`,
`over-budget.cost|duration`, `exhausted.<step or rule>[.egress]`,
`question`, `defect` (a `Ready` without the judge), `ready-check-red`,
`green.ge90|50-89|under50|unknown`. A void row runs once more after the
others; a second void stays void.

**The aggregate** prints settings, the draw's numbers, the headline
`green: N of 2 + k (drawn rows: M of k)`, counts per band and class and
the public rows' verdicts of 2026-12-09, and nothing of a drawn row. It
refuses records it cannot pool (a record of another round than the
list's, a drawn row under other settings or on a second host, a third record, two records with one run number, a missing
row), reads a row's records in the order of their run numbers, and
withholds the whole block, failing, when a line holds a drawn row's URL,
`owner/name`, a 7-hex commit prefix or id, the token, a playbook
fragment or the salt.

`agent::env_builder::bench_row_scripted` in the sandbox target runs the
fixture as a row with a scripted agent, from a run file to its record,
in `oci-acceptance`.
