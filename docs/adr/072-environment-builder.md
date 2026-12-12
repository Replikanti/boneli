# ADR-072: The environment builder: replica configurations an agent writes

- Status: accepted
- Date: 2026-12-09

#14. For a repository the operator has not configured, an agent proposes a
replica configuration (ADR-058), the runner tries it, and the result goes
back to the agent until a proposal is green and passes a judge, the agent
asks a question, or the budget ends. This ADR decides what the runner
lets such a configuration do, how the judge decides that it reports
failures, and how the result is adopted. It amends ADR-058 D9's health
wait (D2); ADR-058 itself is unchanged.

The issue lands in nine pull requests, and each adds its decisions here
(eight since review run 2 of part 4, which inserted part 5; nine since
the first live runs of the acceptance, which inserted part 8):

1. `Agent` configurations in the `Replica` port and the loader (D1 to
   D3);
2. the port additions the judge and the adoption need (D4, D5);
3. the domain's build machine, the judge's rules and the new ports (D6
   to D8);
4. the use cases `BuildEnvironment` and `OnboardRepo` (D9) and the
   tally that counts the planted cases' executions (D12, numbered after
   the decisions parts 6 and 7 add, since review run 1 of part 4 called
   for it);
5. known-answer cases in every counted run, written by the runner into
   the repository's test files before any step runs (D13, which closes
   the open case of D12);
6. build logs in `boneli-store-fs` (D10);
7. the `EnvironmentAgent` port on Claude Code (D11);
8. the two blockers the first live runs of part 9 measured: Node's
   failure of the selected file in a single test, and the operator's
   catalogue pinned in the image store (D15, numbered after D14, which
   stays with part 9, as D12 landed before D10 and D11);
9. the live acceptance on the fixture (D14), the operator guide, and
   this ADR accepted with the measured values.

## Context

Until now every configuration the runner loaded was the operator's.
ADR-058 already separated the two origins where it was cheap: the loader
takes an `ImageOrigin` with the bytes, an `Agent` configuration may name
only the prepare egress entries on the operator's list (ADR-058, D3), and
it declares no artifact (ADR-070, D2). It left three requirements on this
issue:

- **The exemption record.** An agent's image reference that no `Required`
  signature rule covers passes only through an operator exemption, and
  ADR-032 S5 requires the first use case that pulls one to write the
  exemption to its log. The `Replica` port had nowhere to return it, so
  `ReplicaPods::prepare` refused every exempted pull (ADR-058, D9). The
  measured first stack (`node:22`, `postgres:17`) is admitted only by the
  documented `docker.io` + `library/` exemption (ADR-032 S4), so an agent
  could not build a replica of any measured repository.
- **Commands and exclusions.** The loader cannot judge what a runner's
  flags mean. One argument, vitest's `--dangerouslyIgnoreUnhandledErrors`,
  turns a run with an unhandled rejection green (ADR-058, D5), and an
  exclusion keeps a test from running at all.
- **Egress.** An agent's prepare may reach only the operator's hosts
  (ADR-058, D3). How the builder handles a host the install needs and the
  list lacks is a later decision of this ADR (D9).

Two facts bound what the runner can ask of an agent. The agent's pod
reaches only `api.anthropic.com` (ADR-053, D4), so it cannot resolve a tag
to a digest or look a registry up. And ADR-032's preset exemption admits
all 181 repositories of `library/` at any digest ever pushed to them, so
the exemption alone pins nothing the agent did not choose.

## Decision

### D1. The exemption comes back through the port

`Replica::prepare` returns `PrepareReport { exemptions, result }`. Every
pull that reported an exemption is in `exemptions` as `PulledExemption {
container, image, digest, exemption }`, in configuration order, whatever
`result` is: an image ran in the `Prepare` pod once it was pulled, so a
record that only a prepared layer carried would leave a run of an
exempted image unrecorded whenever a step failed. A refusal before the
first pull (the loader, the broker rules, an artifact fetch) reports
none, since nothing was pulled. The caller writes the records to its log
(the build log, D9 and D10), which is ADR-032 S5's requirement.

The pod adapter no longer refuses an exempted pull. Two rules keep the
record honest:

- **Operator references are never exempted.** The `ImageStore` contract
  says so (`exemption-reported`), and a store that reports one anyway
  breaks it: `prepare` keeps the record in its report and ends with
  `Prepare` before any pod, rather than run an operator's image whose
  check it cannot name.
- **`open` sees the same exemptions.** `open` pulls every image again
  (ADR-058, D9) and now requires, per container, exactly the exemption
  `prepare` reported, `None` included. A pull that gains, loses or
  changes one (an exact-repository exemption where `prepare` saw the
  `library/` prefix) is `Failed`, and no pod is created. The operator
  changed the store's policy in between, so the record `prepare` gave
  would no longer describe the pod.

Every pod the adapter creates for a configuration is built from the
`Pulled::rootfs` of its own pulls of that configuration, as ADR-032's
binding requires: no `SandboxSpec` of a replica is built anywhere else.

Three contract clauses, each with a mutant in `boneli-replay-check`:
`prepare-reports-exemptions` (an agent fixture's exemption is reported,
and so it is by a `prepare` that fails at a step after its pulls),
`operator-prepare-reports-none` (the operator's configuration and the
agent fixture's own bytes entered as the operator's report none) and
`agent-policy-bounds-check` (D3, five sub-checks, a mutant each). The
counts go to 120 clauses and 163 mutant cases over all ports (117 and 156
before).

### D2. What the loader holds an agent's configuration to

`LoadPolicy::new(egress, images, max_pod, max_command)`. For an `Agent`
configuration the loader refuses, each as `Config` naming the key:

- a container whose `(image, digest)` pair is not in `images` byte for
  byte (`container[n]`). The catalogue is the operator's digest list;
  registry prefixes, look-alike letters and blanks never match (the
  format's own rules refuse the last two first, at the same container),
  and neither does the right digest under another name or the right name
  at another digest;
- any `exclude_amd64` or `exclude_arm64` key
  (`tests.suite[n].exclude_amd64`, the first architecture first);
- a `[limits.prepare]` or `[limits.run]` field above `max_pod`'s;
- a step's (`prepare`, `setup`, `data`), suite's or service's `wall_ms`
  or `health_ms` above `max_command.wall_ms`;
- an `output_bytes` or `tests.report_bytes` above
  `max_command.output_bytes`.

The maxima are inclusive. `Default` is empty and zero, so a runner that
configures no policy refuses every agent configuration (fail closed). An
`Operator` configuration is not held to any of it. The egress list
(ADR-058, D3) and the artifact refusal (ADR-070, D2) stay where they
were.

`health_ms` bounds a service's whole health wait, for every origin. ADR-058
D9 started the last try at or before `health_ms` and bounded each try by
10 s or `health_ms`, so a wait could run to `health_ms` plus up to
`min(health_ms, 10 s)`, past `max_command.wall_ms`. The wait now starts no
try at or after `health_ms` from the first, also when a sleep overran,
and bounds each try by the time left (still at most 10 s). An operator
configuration loses only the try that started at `health_ms` and the time
a last try ran past it; Cal.diy and Documenso both set 120,000 ms.

Why each rule:

- **Images by catalogue, not by exemption.** The exemption admits a
  repository prefix at any digest (ADR-032 S4), and the agent cannot
  resolve a digest itself (Context). A catalogue the operator keeps puts
  the choice of a digest where the knowledge is: seven images cover the
  three repositories measured so far.
- **No exclusion.** An exclusion keeps a test from running, and nothing
  notices when it would pass again (ADR-058, D5). Both exclusions the
  repository has, Cal.diy's `reschedule.test.ts` (ADR-071) and
  Documenso's two files (ADR-068, replaced by an operator artifact in
  ADR-070), were operator decisions with evidence. An agent's
  configuration runs without them, and the judge (D7) refuses an attempt
  that a flaky test turns red, which is a refusal, never a false green.
  Hiding such a test by retrying it or by writing snapshots instead is
  refused too. P1's planted flaky case fails only on its first execution
  in a judged run (it marks a token planted fresh for the run), so a
  retry inside the run and a rerun of the command or of the failed files
  turn it into a pass. Its snapshot case asserts a snapshot nobody
  recorded, so a snapshot update turns it into a pass (J3, J5). Measured
  for `node:test` on Node 22: `cmd || cmd` and `--test-update-snapshots`.
  The `vitest` side, `--retry`, `-u` and new snapshots written without
  `CI`, is measured by #15's first rows (D14).
- **Limits as maxima.** The pod limits are the runner's resources and the
  command bounds what one run may cost; the agent picks values within
  what the operator gives the runner.

Commands, arguments and variables are not checked here. A runner flag
that changes what a failure does to the exit status is the judge's (D7,
which plants a known failure and requires it to surface through the
configuration's own commands under its own variables). An allowlist of
programs, flags and variables was rejected (below).

### D3. `agent_policy`: one source of truth

`Replica::agent_policy() -> AgentPolicy { platform, egress, images,
max_pod, max_command }` returns what the adapter's loader admits from an
`Agent` configuration. The builder hands exactly this to the agent (D9),
so what the agent is told and what `check` enforces cannot drift apart:
the contract clause `agent-policy-bounds-check` requires that an agent
configuration outside the policy is `Config` in `check`, `egress` and
`prepare`, that this `prepare` pulls nothing and creates no pod, and that
the same bytes pass as the operator's. It does so for each part of the
policy, a sub-check and a fixture each: an image outside `images`, an
egress host outside `egress`, a pod limit above `max_pod`, a command
limit above `max_command`, and an exclusion, which no policy admits. Four
of its five mutants enforce a catalogue with one image more, an egress
list with one host more, no pod maximum and no command maximum than they
report; the fifth never reads an exclusion. `MemoryReplica` holds its
scripts to all of D2 too: a script states its images, egress, largest pod
and command limits and whether it excludes a test, and its default policy
refuses every agent configuration.

`agent_policy` offers no artifact, since an agent declares none (ADR-070,
D2). `[tests] runner_paths` is a required key for every origin already
(ADR-065, D2), so a proposal declares the files its runner loads besides
the tests.

### D4. The judge's port: one suite, planted files, the workspace

The judge (D7) plants a known failure next to a configuration's tests and
requires the configuration's own commands to report it. The `Replica`
port gains what that needs:

- **`Selection::Suite { suite }`** runs one suite's baseline command
  alone, with this platform's exclusion arguments (an operator's
  configuration; an agent's has none, D2), and judges it as a baseline of
  that suite: exit 0, no failed or errored case, at least its own
  `min_passed`, `NoReport` when it wrote no report. The name is matched
  byte for byte, so `Unit`, `unit `, `unit` with a zero-width space and
  the empty name are `Selection` for a suite `unit`, before any copy or
  command. A planted file can then be judged under the very command the
  baseline runs, without the cost of every other suite.
- **`suites(config)`** gives each suite's name, file-name suffixes and
  minimum, in configuration order, under the same rules as `check`: the
  judge picks a suffix to name its file by, and the adoption (D5) needs
  the names.
- **`plant(pod, files)`** writes new files into an open pod's workspace,
  in order, and stops at the first failure. Each of these is `Failed`:
  any entry at the path (a regular file, a directory, a FIFO, a device,
  a symlink, dangling or not), a missing parent directory or one that is
  a file, a path into repository metadata, and content over 65,536
  bytes, holding a NUL or not UTF-8. The checks on the content and the
  path's metadata run before the first write; the others are the
  write's own. `ReplicaPods` writes each file with one exec of
  `PLANT_SCRIPT` under `/bin/sh` in the first container, the content in
  the variable `C` and the path as `$1`, so neither is ever a shell
  word. The script refuses any entry at the path (`[ -e ]` or `[ -L ]`),
  writes the content into a private temporary file that `/bin/mktemp`
  creates beside it (`O_EXCL`, mode 0600), links that file to the path
  with `/bin/ln` (`link(2)` fails on any existing entry, so one that
  appeared after the check fails it too), then requires the path to be
  a regular file that is the temporary one (`-ef`), which a directory or
  a link to one that appeared in between and took the link inside it is
  not, and removes the temporary name on every exit. A kill by the
  exec's wall limit can leave that name, a dot file beside the path that
  no runner collects. The first container therefore needs `/bin/sh`,
  `/bin/mktemp` and `/bin/ln`; a missing one fails the exec, and so the
  plant, with the shell's message in the detail.

  `set -C` alone, the noclobber of ADR-053 D2's writer, was the first
  version and is not enough here: dash, bash and BusyBox's ash refuse
  only an existing regular file under it, so a FIFO or a symlink to a
  device at the path was written to and the exec exited 0 with no
  planted file there (review of part 2). `plant_script_on_a_real_shell`
  runs the script on the host's own `/bin/sh` against each kind of
  entry, and against a directory and a link to one that appear after the
  check; the node fixture's acceptance runs it in `node:22`.
- **`export(pod)`** gives the pod's workspace as `Sandbox::export` does,
  without the dependency layers; after `close` it is `UnknownPod`. The
  judge compares it with the workspace it opened the pod with (D7).

Why 65,536 bytes: the content travels as one environment string, and Linux
refuses an exec whose single argument or environment string is over
`MAX_ARG_STRLEN`, 32 pages of 4 KiB = 131,072 bytes; 64 KiB leaves half of
it for the variable's name and any later growth. The judge's planted
files are short test files of a few cases: 196 to 869 bytes for the
templates part 3 ships (D7). UTF-8 follows from the transport: an
environment value of the port's `Command` is a `String`.

A plant through a directory that setup turned into a symlink lands where
the link points: the write succeeds and no runner collects the file. The
judge sees that as a planted failure that never surfaced, a refusal,
never a false green; `MemoryReplica`'s `setup_links` pins it
(`plant_through_symlink_is_not_collected`).

`MemoryReplica` models the test runner the judge's tests run against: a
planted file is read line by line as `pass <name>`, `fail <name>` or
`unhandled <name>` and routed to the first suite whose suffix it ends
with, and a script's `Pipeline` says whether a failure reaches the
report, whether an unhandled error makes the run `NoReport`, and whether
the report is made up and holds no planted case at all. Those are the
three ways a configuration can hide a failure that D7 measures.

Five contract clauses, each with a mutant: `suite-selection-runs-one-suite`
(the first suite of the silent fixture alone is one green run of it, its
silent last suite is `NoReport`; the mutant runs the whole baseline),
`unknown-suite-is-selection` (the mutant trims, drops zero-width spaces
and folds case), `planted-failure-is-reported` (a planted file with one
failing case makes its `File` selection not green with that case; the
mutant writes nothing), `plant-refuses-existing-path` (a second plant at
the same path and one into `.git/` are `Failed` and the first content
still fails; the mutant swallows the refusal) and
`closed-pod-export-is-unknown` (the mutant exports an empty workspace).

### D5. Adoption: the runner writes the minimums and the egress

The configuration the runner keeps is not the agent's text: the runner
sets every suite's `min_passed` from the confirmation runs (D7) and the
final egress list, and `Replica::adopt(config, &Adoption { minimums,
egress })` writes them. It gives the configuration in canonical form,
with the same origin, and is `Config` for:

- a suite of the configuration with no minimum, a minimum for a name no
  suite has (byte for byte), and a second minimum for one suite;
- a minimum outside 1 to 100,000, the format's own bound on `min_passed`
  (ADR-058, D7);
- an egress entry the configuration does not declare, or one named
  twice; the kept entries are written in the configuration's order, so
  the adoption can only drop hosts, never add one;
- a canonical form over 262,144 bytes, the loader's bound (ADR-058, D8).

The canonical writer, `boneli_replica_toml::render`, writes a loaded
configuration back: one key per line in ADR-058 D2's order, basic
strings with `"`, `\` and every control character (U+0000 to U+001F,
U+007F to U+009F) escaped, the rest of Unicode as it is, templates with
`{{` and `}}` for literal braces, environments and per-architecture
artifact sources as inline tables, and no comments. It covers every key
on main, `[tests] runner_paths` (ADR-065) and `[[prepare.artifact]]`
(ADR-070) included. `adopt` loads the configuration, replaces the two
fields, renders it, loads the result again and requires it to equal the
replaced configuration; any difference or a load failure is `Failed`. So
nothing but the two fields can change, whatever the writer gets wrong:
the writer fails closed.

Every shipped replica and the node fixture round-trip, and the canonical
form is a fixed point (`render_round_trips_every_shipped_replica`, which
prints the sizes): Cal.diy 15,555 bytes as written, 8,616 canonical;
Documenso 14,013 and 7,059; the fixture 3,402 and 2,848. The canonical
form drops comments and blank lines, so it is shorter than a hand file;
an input written without blanks can still be longer once rendered with
the canonical spacing, which the size bound refuses
(`adopt_refuses_oversized_render`).

Three contract clauses, each with a mutant: `adopt-sets-minimums` (each
suite's minimum one more and the egress without its last host are what
`suites` and `egress` of the result give; the mutant keeps the input's
minimums), `adopt-keeps-the-rest` (adopting the operator's and the agent
fixture's configuration with their own values gives the same origin, a
configuration `check` accepts with the same egress, suites, suffixes and
minimums, and a prepared layer with the same runner paths; the mutant
returns an operator's configuration for an agent's) and
`adopt-refuses-partial-minimums` (the mutant gives the input back). With
D4's five the counts go to 128 clauses and 171 mutant cases over all
ports.

### D6. The build: a domain state machine

`boneli_domain::Build` is the environment build, a state machine like a
run (ADR-002): it waits for one event kind at a time, takes a
`BuildEvent` and returns `BuildCommand`s, and charges every event's
usage against the build's cost and duration limits. `JobFailed` is
accepted in every waiting state and ends the build as `Failed`. An event
out of sequence (`UnexpectedBuildEvent`), a blank question, refusal or
`JobFailed` detail (`BlankBuildField`), an exemption on the operator's
trial (`OperatorExemption`, D1: an operator's reference is never
exempted) and a confirmation that names another run than the one
awaited (`WrongConfirmationRun`) are `DomainError`s: the build does not
move and nothing is charged.

The flow of an `Agent` source, one attempt:

1. `Propose { commit, attempt, feedback }`: the agent answers with a
   configuration and one `SuitePlan { suite, runner }` per suite
   (`plant_dir` until part 5, D13), or with a question, which ends the build as `Question`.
2. `Try { attempt, config, plans }`: check, prepare, open, integrity A, the
   baseline (run 1), integrity B (D9). The result is `Refused { step,
   detail }` or `Green { passed }` per suite, with the prepare's
   exemptions (D1) and egress summary.
3. `Confirm { attempt, config, run, plans }` for runs 2 and 3, each in a fresh
   pod from the trial's prepared layer.
4. `Plant { attempt, config, plans }`: the judge's runs (D7).
5. `Adopt { config, minimums, egress }` (D5). `Adopted` ends the build as
   `Ready { config, agent, passed }`, with each suite's lowest and highest
   pass count over the three runs.

A refused step, an unsound confirmation or an unsound plant run ends the
attempt: it is kept as `AttemptFeedback { attempt, config, refusal,
passed, refused_hosts }`, where `passed` is the trial's per-suite counts
when it was green and `refused_hosts` the hosts the prepare's egress
refused (R2 of #14), and the next `Propose` carries every attempt's
feedback in order; the last one's configuration is what the agent
edits. After the last attempt the build is `Exhausted { attempts }`.
An `Operator` source gets `Try` and two `Confirm`s, once: no proposal,
no plants and no adoption, and its own configuration is the result
(`Ready` with `agent: false`), or `Exhausted { attempts: 1 }`.

Every command carries the attempt (but `Adopt`), so the use case names
the pods' runs `<build>-a<attempt>-r<run>` without state of its own.

Why each number and rule:

- **Attempts 1 to 32.** The acceptance gives 16: ADR-058 D10 records 12
  changes Cal.diy's configuration needed, each found in a pod run
  (install scripts off, Yarn's task concurrency, the Prisma engine step,
  the client stub, the `.vite-temp` link, `prisma generate` and the four
  `tsc` builds in setup, the data steps without Yarn, isolation,
  `--maxWorkers`, `--no-cache`, the single-test rewrite), plus 4 for
  refusals of the judge. 32 is twice that, and keeps the feedback a
  request can carry at 32 × 8,192 = 262,144 bytes (D11 cuts each detail
  to 8,192), the size of one configuration (ADR-058, D8). A zero is no
  build, and above 32 the request outgrows the configuration it is about.
- **Three green runs** (`GREEN_RUNS`). ADR-058 D10 accepted Cal.diy on
  three green runs per leg. A flake that fails 2 runs of 3 (the measured
  arm64 wall-clock assertion without `CI`) passes all three with
  (1/3)^3 = 3.7 %, so it is caught in 96.3 % of builds; at a failure rate
  of 0.5, 87.5 %; at 0.1 only 27.1 % (Consequences). Two runs would catch
  the 0.1 flake in 19 % of builds, four in 34.4 % at the cost of one more
  pod per attempt (106 to 243 s of Cal.diy's unit baseline alone on the
  runners, ADR-058 D10).
- **J1 is checked on the suite lists too.** The trial must run at least
  one suite, each once, and each confirmation the same suites in the same
  order: a configuration whose baseline runs different suites from run to
  run has no minimum the adoption could set for each of them.
- **A refused integrity step is J2's**, in the trial and in a
  confirmation, so the feedback names the rule; another refused step of
  a confirmation is J1's (`run <n> was refused at <step>`).
- **The adopted egress is the trial's hosts with at least one
  connection,** in the session's order (D5, R2). A host the install
  needs only sometimes is dropped, and a later prepare that needs it is
  red, never a false green.
- **The adopted minimum is `max(1, floor(99 × lowest / 100))`, at most
  100,000** (`adopted_minimum`): ADR-058 D10's own rule for Cal.diy,
  which gives its hand values exactly (62, 114, 4,146 → 61, 112, 4,104;
  4,128 → 4,086 under ADR-071). 99 % leaves one case in a hundred for a
  test that skips itself on a slower host without failing; a minimum
  below 1 is refused by the format, and a suite passing more than
  100,000 cases is adopted at the format's bound (ADR-058, D7), which its
  runs still meet, rather than ending the build at `adopt`. The floor is
  computed as `99 × (n / 100) + 99 × (n mod 100) / 100`, exact and
  without overflow for every `u64`.
- **Over budget:** a crossing ends the build as `OverBudget` with no
  command, whatever the event says, and keeps what the event recorded.
  Unlike a run there is no exception: nothing after a crossing is worth
  more than the budget, since an adopted configuration is not delivered
  anywhere by the build.

The domain's scenario corpus gains `builds()`, folded by `fold_build`:
every outcome, every refusal that goes back to the agent, every rejected
(state, event) pair and every build `DomainError` an event can cause.
`boneli-replay-check` renders it in its two processes with the run
corpus (ADR-002), and a test replays every scenario's accepted events
from a `MemoryBuildStore` through `replay_build` to the folded build.

### D7. The judge

A configuration an agent wrote is judged by what it does: three green
baselines in separate pods, tracked files unchanged, and planted
known-answer tests that must surface through its own commands under its
own variables. The build applies J1 and J2 to the trial and the
confirmations; `build_judge::judge` applies J3 to J6 to the plant runs:

- **J1 Repeat:** the trial baseline and both confirmations are green,
  each in its own pod, over the same suites.
- **J2 Integrity:** setup and the data steps change no tracked file
  (integrity A, after every `open`), and a baseline changes or deletes
  none (integrity B; additions pass, because tests write files).
- **J3 Baseline surfaces:** in pod P1, each suite's own baseline command
  (`Selection::Suite`) is not green, its planted pass case is `Passed`
  (`Skipped` is not a pass) and its planted fail, flaky and snapshot
  cases are each `Failed` or `Errored`.
- **J4 Baseline sees unhandled errors:** in pod P2, each suite's
  baseline wrote no report or is not green.
- **J5 Single surfaces:** in P1 the single-test command on the pass case
  is green with it passed, on each of the fail, flaky and snapshot cases
  not green with it failed; the plant file (`Selection::File`, the single
  command with a pattern that matches every name, ADR-065 D1) is not
  green with every case as in J3. In P2 the single command on the unhandled case and the plant file
  wrote no report or are not green.
- **J6 Routing:** every plant run ran its own suite alone (the plant
  file's name routes to the suite under ADR-058 D7's first-match rule),
  and no planted name occurs twice in a report.

Each planted case is found by its name, `boneli plant pass`,
`boneli plant fail`, `boneli plant flaky`, `boneli plant snapshot` and
`boneli plant unhandled`. Two pods keep the cases apart: an unhandled
error in the same run as the planted failure would make that run not
green whatever the configuration does with the failure. Every suite
needs one observation of each of the nine selections (in P1 the
baseline, the single command on each of the four cases and the plant
file; in P2 the baseline, the single command on the case and the plant
file), two single runs per suite more than the plan's cost estimate
counted; a missing one or one observed twice is unsound under the
rule that reads it, and a run the port refused (`PlantRun::Refused`)
satisfies no rule, since it shows nothing about how failures are
reported. J6 is checked first, over every suite, then J3, J4 and J5 in
turn: a plant that ran under another suite, or a repository test that
shares a planted name, makes every other reading of the report
meaningless. The first rule broken ends the attempt, and its feedback
names the rule, the suite and what was seen.

Each way to hide a failure that the planted cases cover changes what the
runner does with a failure they carry:

- `--dangerouslyIgnoreUnhandledErrors` (ADR-058, D5) turns P2's runs
  green (J4, J5).
- The three shapes of ADR-058 D7's table turn P1's fail case into a pass
  or drop it (J3, J5).
- A report made up without running the tests holds no planted case (J3).
- A retry of any kind passes the flaky case on its second execution (J3,
  J5): inside the run (vitest `--retry`), a rerun of the whole command
  (`sh -c '<cmd> "$@" || <cmd> "$@"'`), or a rerun of the failed files.
  The case does not count in memory, which a new process starts afresh;
  it fails only when it creates the mark of the run's token, a file the
  use case planted fresh before the run (see the templates below). So the
  case fails once per judged run, wherever the retry happens, and a
  retry that hides a flaky repository test leaves the planted case
  passed.
- Writing or updating snapshots (vitest `-u`, `node --test-update-snapshots`,
  and vitest's default without `CI`, which writes snapshots that are
  missing) passes the snapshot case, whose snapshot exists nowhere (J3,
  J5). One case with a missing snapshot covers both modes: every mode
  that rewrites a mismatched snapshot also writes a missing one, and
  vitest's default writes only missing ones, so a mismatch case would
  catch less. The file a run writes is untracked, so integrity B does
  not see it; J3 does.

Review run 1 of part 3 found the last two missing: the templates then
had only deterministic failures, and the reviewer showed
`--test-update-snapshots` hiding a snapshot regression on Node 22 with
every rule held. They were added to the same PR. Review run 2 found that
the first flaky case, a module-level counter, missed a rerun of the
whole command: the second process started the counter at 0, and the
plant came out sound while the rerun turned a racy repository test
green. The token replaced the counter in the same PR.

**The plant templates** ship with the app (`boneli_app::PLANT_TEMPLATES`,
the runner name a suite plan gives): `node:test` and `vitest`, each a P1
file with the pass, fail, flaky and snapshot cases and a P2 file with the
unhandled case, planted as they are under `boneli-plant` plus the
suite's first suffix. The snapshot case asserts the string `planted`
against a snapshot (`t.assert.snapshot`, `toMatchSnapshot`).

The flaky case reads the directory of its own file (`t.filePath`, from
Node 22.6; `import.meta.url` under vitest). There it takes the token
whose name sorts last among the files that start with its own file's
name and `-run-` (`boneli-plant.test.js-run-`) and do not end with
`.seen`, so two plant files of one directory never take each other's
tokens (part 5, D13). It creates the mark
`<token>.seen` exclusively (`flag: "wx"`): when it creates it, it fails;
when the mark exists, or the create fails otherwise, it passes. With no
token it passes too. The use case (part 4) plants, through `plant`,
which refuses any existing entry, a fresh empty token beside the plant
file before each P1 run. Its name is `boneli_app::plant_token(file, run, id)`,
`<plant file name>-run-<run, two digits>-<a fresh id>`, so names sort in
run order and a mark's name cannot be known before the run.

Every way around the token ends refused, never sound:
- a mark made in advance passes the case;
- a token removed passes it;
- a use case that forgets the token gets a pass;
- a workspace the case cannot write to gets a pass.

The mark proves only that the reported execution of the flaky case ran
in the pod's workspace, not that it was the only one. Review run 1 of
part 4 kept the case failed with no file recognized by name: a command
that saves a copy of the workspace and, on a failure, puts it back and
runs again (both executions run in place, the reported one fails the
flaky case and leaves the mark of this run's token), and one that runs
the first execution in a copy and the second in place (`( cd <copy> &&
cmd ) || cmd`). Both hide a racy repository test. Whatever the pod can
write it can also put back, so the executions are counted outside it:
every P1 case reports each execution to the runner first (D12). The
count catches a rerun only where the rerun also happens in a counted
pod; review run 2 of part 4 showed configurations whose rerun never
fires in P1 (D12, the open case), so part 5 writes counted cases into
the repository's test files in the trial and both confirmations too
(D13).

The `node:test` file imports its modules through a dynamic `import()`,
which a CommonJS and an ES module file both accept, so one template
serves a package of either type. Measured with Node 22.22 and the
`junit` reporter in a package of each type, a fresh token planted before
each run:

| Command | Exit | Cases |
| --- | --- | --- |
| `node --test` on P1 | 1 | pass passed; fail, flaky, snapshot failed (the snapshot because its file is missing) |
| `node --test --test-update-snapshots` on P1 | 1 | snapshot passed, its file written: J3 refuses |
| the P1 command twice, `cmd \|\| cmd` | 1 | flaky **passed** in the second report: J3 refuses |
| `cmd \|\| cmd` over P1 and a repository test that fails on its first execution in the pod (review run 2's case) | 1 | the repository test passed, flaky passed: J3 refuses |
| `--test-name-pattern` on flaky, `cmd \|\| cmd` | 0 | flaky passed: J5 refuses |
| `--test-name-pattern` on pass / fail / flaky / snapshot | 0 / 1 / 1 / 1 | the selected case only |
| `node --test` on P1 with no token | 1 | flaky passed: J3 refuses |
| `--test-name-pattern` on snapshot with `--test-update-snapshots` | 0 | snapshot passed: J5 refuses |
| `node --test` on P2 | 1 | the case passed and a failure of the file |
| `--test-name-pattern` on the unhandled case (P2) | 1 | the case passed and a failed case named after the file, both without a file: a report that is not green under D15 (before it, `Selection`, so J5 was unsound) |

Node 22 has no option that retries a test inside the run. The `vitest`
files, and vitest's `--retry`, `-u`, its writing of new snapshots without
`CI` and the token under it, are measured in a pod by #15's first rows
(D14); until then they rest on vitest's documented behaviour. With the
tally line of D12 and the own-name token filter of D13 the planted files
are 1,401 (P1), 2,224 (the counted block, D13) and 215 bytes (P2) for
`node:test` and 1,287, 2,077 and 196 bytes for `vitest`, at most 3.4 % of D4's
65,536-byte bound (P1 1,362 and 1,229 in part 4, 869 and 855 before
D12). `plant_templates_fit_the_plant_bound` pins the
sizes, each planted name once, and the port's plant checks;
`plant_templates_hold_their_mechanisms` pins the line that makes each
case pass or fail, so an edit of the same size that flips a case fails
too; `plant_templates_report_to_the_tally` pins that each P1 case's body
starts from its tally line's promise, the socket path and the line; `plant_tokens_sort_in_run_order` pins the token names. The counted
file is pinned by the same four tests.

### D8. The ports of the builder

- **`EnvironmentAgent::propose_environment(&EnvironmentRequest) ->
  Result<ProposalReport, JobFailure>`.** The request carries the commit,
  the attempt, the `AgentPolicy` (D3), the runners the runner holds
  templates for, every earlier attempt's feedback and the last
  configuration's bytes; the report a configuration with its suite plans
  or a question, the job's cost and its transcript (added in D11). A port of its own rather than a
  fifth `Agent` method, so the debugging agent's port and ADR-053 D1 stay
  as they are, and a root can give the builder another model or budget.
  Its suite has one clause, `silent-failure-detail`, as every job port's
  (ADR-004, D4).
- **`Egress::open(&[String]) -> Result<EgressSession, EgressError>` and
  `close(&EgressSession) -> Result<EgressRecord, EgressError>`.** A
  session per prepare: the allowed hosts in, the broker out, and on close
  its log, the connections per allowed host (in `open`'s order, unused
  hosts included) and every refused host once. Three clauses:
  `close-reports-its-session` (two sessions open at once, each with
  traffic to its own hosts and to one it does not allow, each record
  holds its own only, and a host refused twice is listed once; the
  mutant reports every open session's traffic as its own, and a
  regression mutant lists a refused host per refused connection), `closed-session-is-unknown` (a second close and a close of a
  session never opened are `UnknownSession`; the mutant gives an empty
  record) and `open-of-no-host-is-refused` (`NoHosts`; the mutant opens a
  session that allows nothing). The suite takes a `connect` hook, since
  only the adapter's own test knows how to make a connection through it;
  the production adapter, which starts `boneli-egress`, is #32's, and
  part 9 adds a test adapter (`EgressProcess`, D14).
- **`BuildStore`** (`create`, `append`, `load` of `BuildLog { start:
  BuildStart { limits }, events }`) and `replay_build`, as `EventStore`
  and `replay` keep runs (ADR-004, D1). Its suite has the eight clauses
  of the `EventStore` suite over builds, each with the same mutant, and
  its round trip carries one event of every kind with every shape of its
  payload. The errors are `StoreError`'s, read with "build" for "run":
  a file store holds both under one set of rules (D10). A blank build id
  cannot be made, so `hostile-run-ids` leaves the empty name out.

These 12 clauses take the counts to 141 clauses and 184 mutant cases over
all ports (129 and 172 on main before this part, D4 and D5 and #261's
clause included). The five `Tally` clauses of D12 (part 4) take them to
146 and 189, `Git`'s `files-list-the-tree` (D13, part 5) to 147 and
190, and `Git`'s `with-files-extends-the-tree` (D13) to 148 and 191.

### D9. The use cases: `BuildEnvironment` and `OnboardRepo`

`boneli_app::BuildEnvironment` runs one build over the ports of D8 and
`Replica`, `Git`, `Evidence`, `Clock` and `Ids`, as `DebugTicket` runs a
ticket (ADR-004, D5). `OnboardRepo` is the entry a composition root
calls: a repository, a commit, the operator's configuration or none, the
budget and the runners' templates in; the build's id, its outcome, the
configuration it ends with, the per-suite counts and the build's
`cleanup` list out. With an
operator configuration it builds that one (`Source::Operator`), without
one it asks the agent.

**Before anything runs** the request is checked, and a refusal is
`BuildEnvironmentError::Request` with nothing stored: every runner has a
name that is not blank and given once; each runner's P1 template holds
the four P1 case names and its P2 template the unhandled one, and each
passes the plant checks of D4 (at most 65,536 bytes, no NUL), so a
template that could not be planted or never shows a case fails the
request, not every attempt; an `Agent` build names at least one runner;
an operator configuration has the operator's origin. Then the order is
`DebugTicket`'s: the operator's configuration into `Evidence`, an id
from `Ids`, `Build::new`, `Requested` through `Build::handle`, and only
then `create` and the first `append`. Each command runs as one step
measured between two clock readings, a reading below the build's last
one ending the build as `JobFailed`, and its event is appended only
after `Build::handle` accepted it. A store error returns at once; a
build that still waits when no command is left is `Stalled`.

**The origin** of a configuration is set here and nowhere else (D8,
ADR-032 S5): every configuration of an `Agent` build is wrapped as
`ImageOrigin::Agent`, every one of an `Operator` build as `Operator`.
`Propose` stores the agent's bytes as evidence and hands the build only
the reference.

**`Try`**, in order: `check` and `egress` (a refusal is step `Check`);
the commit's checkout and snapshot, fetched once per build; an egress
session when the configuration declares hosts; `prepare`; the session's
`close` and its log into `Evidence`; then run 1. The exemptions of the
prepare's report go into the event also when the prepare failed (D1).
A failure of the egress port or of storing its log is `JobFailed`, after
the layer the prepare made, if any, is released: an egress log that is
lost leaves the exemption record and R2's refused hosts without their
evidence, so the build does not go on without them. A failed release
there is named in the failure's detail and in `cleanup` (review run 1 of
part 4: it was dropped).

**A run** (`Try`'s run 1, each `Confirm`) of an `Operator` build opens a
`Verify` pod from the layer with the commit's snapshot and no broker,
then integrity A, the baseline on the run `<build>-a<attempt>-r<run>`,
integrity B, and the close. An `Agent` build's runs are counted runs
(D13): the same steps in an `Agent` pod with a tally, on the commit with
the run's counted cases at the end of the repository's test files and
their tokens beside them (`Git::with_files`, before setup runs),
integrity A and B against that checkout, B admitting additions only,
judged by J7. The integrity steps read the workspace through `export`, diff it
against the commit with `Git::diff`, apply that to the commit and take
`Git::patch_between`: integrity A refuses any change and lists the
paths, integrity B any change of a path the commit has (additions pass).
A git error on these calls, or a path that is not UTF-8, is an integrity
refusal: the workspace is the configuration's work, so what git cannot
read of it is the configuration's failure, not the runner's. A baseline
that is not green goes back with each suite's exit status and counts
and its first ten failed or errored cases, so the agent sees which tests
broke. A failed `close` voids the run: a green one is refused at
`Baseline` ("the green run is discarded"), since a pod that does not
close may still be running what the report claims is over (#17's
verifier keeps the same rule). The layer is released after a refused
run and after the operator's third; a failed release voids that run in
the same way.

**`Plant`** loads the configuration's suites and resolves each plan: a
suite the configuration has, a runner the request has templates for,
and one place among those of the routed test files whose counted cases
ran in the trial (D13), picked by a fresh id: the file
`<dir>/boneli-plant<suffix>`. (Until
part 5 the agent named the directory, `plant_dir`, and the file took
the suite's first suffix.) A plan that does
not resolve gets all nine of its runs as refused, which J3 to J6 then
name. Pod P1 gets every resolved plan's P1 file, pod P2 its P2 file;
each pod runs, plan after plan, its six or three selections (D7) on one
run id, `<build>-a<attempt>-p1` and `-p2`: a pod is one data copy and
its runs share it, and a shipped replica allows two live copies
(ADR-058), so one copy per pod keeps a pod within that bound however
many runs it holds. P1 and every counted run are opened as `Agent` pods
with the tally's broker as their only one (D12, D13); P2 and an
operator's runs stay `Verify` pods without a broker.

Before every P1 run a fresh empty token is planted beside the plan's
plant file, `plant_token(file, n, id)` with `n` counted over the whole pod,
not per suite, and `id` the hexadecimal of a fresh `Ids` value. The
count is the pod's because two plans can share a directory: with a
count per suite the second plan's first token would sort before the
first plan's last one, and the flaky case, which takes the token that
sorts last, would take a token whose mark already exists and pass. A
token is planted before the runs that select another case too, so the
newest token is always the current run's.

**The mark check** (review run 3 of part 3): after a P1 run whose report
gives the flaky case failed, the workspace is read back through
`export` and must hold `<token>.seen` of that run's token, added since
the commit. If it does not, the run is recorded as refused, naming the
missing mark. Without the check a command that runs every execution on a
fresh copy of the workspace and reruns on failure (`cp -r . /tmp/w && cd
/tmp/w && cmd || ...`) reports the flaky case failed in both executions,
since neither copy sees the other's mark, and so passes J3 and J5 while
the same rerun hides a racy repository test. The check is needed only
where the case reads failed: a report that gives it passed, or not at
all, breaks J3 or J5 already. A run whose mark is missing for another
reason (the case did not run in the pod's workspace, or the repository
ignores the mark, which `Git::diff`'s real adapter does not see because
it stages with the ignore rules, ADR-010) is refused the same way: fail
closed. The mark check stays next to the count of D12: a single
execution in a copy is counted once and fails the flaky case as a sound
run does, and only the missing mark shows that it ran elsewhere.

A pod that cannot be opened or planted gets its runs as refused; a
failed `close` voids that pod's runs, and a failed release of the layer
at the end voids every run of the step, each kept as refused with what
it gave, and is listed in `cleanup`. The layer is released after the
plants whatever they found. A run's failed release is listed there too.

**`Adopt`** calls `Replica::adopt` with the minimums and egress the
build computed (D5) on the `Agent` configuration and stores the result.
Its failure is `JobFailed`. `BuildReport::config` is the adopted
configuration of an `Agent` build that ended `Ready`, the operator's own
of an `Operator` build, and nothing otherwise.

**Whatever ends the loop**, a layer still prepared is released, and a
failure there is listed in `BuildReport::cleanup`: the build's outcome
is already decided and logged, so the leak is reported, not folded into
it. `cleanup` lists every layer the build could not release, one line
each, wherever the release failed; `OnboardRepo` passes it on (review
run 1 of part 4: it dropped it). A build that ends in a
`BuildEnvironmentError` after such a failure (a store error, say)
returns it as `BuildEnvironmentError::Leaked` with the same lines, so no
leaked layer goes unnamed (review run 2 of part 4).

Errors are kept apart as in `DebugTicket`: what the configuration does
(a refused check, prepare, open, integrity step, baseline, plant run,
missing mark) is a refusal that goes back to the agent; what the runner
or its ports do (the agent job, fetching the commit, the egress port,
the tally port, `Evidence` within a step, `adopt`, the clock) is `JobFailed`, which ends the build without
another attempt; the build store and the operator's configuration's
`Evidence::put` are `BuildEnvironmentError`s, with no build or with a
log that keeps every accepted event.

`boneli-memory`'s `MemoryReplica` gains what the tests need to break
each rule through the use case: a runner that reruns the whole command
when planted cases fail, one that runs each execution on a copy of the
pod's tree, one that puts the pod's tree back before its rerun, one
whose planted cases send no tally line, one that sends the oldest
token's, one that reports a failing case errored, one that writes snapshots, a separate runner for single and
file selections, and writes a baseline makes. Its pods send their
planted cases' lines to a `MemoryTally` (D12). `boneli-replay-check`'s
build corpus (`build_app`) plays the agent's and the operator's builds
with every fault kind at every port call they make and renders it in
the two-process replay: 865 scenarios, 10.79 MB of the replay's
52.32 MB output (41.53 MB without them), measured on part 4's last
commit, and 1.4 to 1.6 s to play in a release build on the dev host.
Part 5 adds `Git::files`, `Git::read` and `Git::with_files` to the
calls it faults and plays the counted runs: 1,001 scenarios, 13.38 MB
of 54.92 MB (41.55 MB without them), 0.34 to 0.46 s to build and render
them in six runs of a release build on the dev host. No
fault ends a build `Ready` but a `NoReport` on a P2 run, which gives
none anyway, and every layer a faulted build leaves is in its `cleanup`.

### D10. Build logs in `boneli-store-fs` (part 6)

`FsStore` implements `BuildStore` beside `EventStore`, in the same root
and under the same rules: a build's log is `builds/<hex>.log`, `<hex>`
the SHA-256 of the build id's UTF-8 bytes (ADR-012, D2), newline-delimited
JSON written by `create` through a synced temporary file and `hard_link`,
one `write_all` and `fdatasync` per `append`, under the store's one log
mutex and the root's lock (D1, D4), and the unacknowledged tail of
ADR-012 D5: bytes after the last `\n` are ignored by `load` and truncated
by the next `append`, a tail over the line limit and every complete line
that does not decode fail closed with the file unchanged. One code path
does both kinds: the log module is generic over the kind (its directory,
header and event codec), so a fix to one is a fix to both. `open`
creates `builds/` (`0o700`, a symlink refused, `.tmp-` names swept) in
a root made before it existed.

**Why a directory of its own.** `BuildEnvironment` takes its build id
from `Ids::run_id` (D9), the sequence runs take theirs from, so one text
can name a run and a build. Under one directory both would hash to one
file name and the second `create` would be `AlreadyExists`. In two they
have the same file name in different directories and never meet
(`runs_and_builds_with_one_id_do_not_collide`).

**The format, version 1.** The header is
`{"format":"boneli-build-log","version":1,"build":s,"limits":{"attempts":n,"budget":{"cost_micro_usd":n,"duration_ms":n}}}`,
then one line per accepted event, `{"event":"<BuildEvent variant>", ...}`,
with the run log's conventions (ADR-012 D3, ADR-023 D7): fields in
declaration order and named as in `boneli_domain`, enums without data as
their variant names, enums with data as `{"kind":..., ...}`, a payload
enum without data named for its type (`{"kind":"Single","case":"Flaky"}`),
`null` for an absent egress summary. A pair of a name and a number is an
object with both named: `{"suite","runner"}` (a suite plan),
`{"suite","passed"}`, `{"host","connections"}` and, for a planted case as
the report gave it, `{"case","outcome"}`. The format name differs from
the run log's, so a run log moved into `builds/` (or the other way round)
fails closed on its first line, and the one event name both kinds share,
`JobFailed`, differs by the run's transcript. Decoding is the run log's:
strict, exhaustive over `BuildEventKind`, with tables for the leaf enums
that a test compares with chains matching every variant, byte for byte
canonical, errors without content, and a self-check before every write.
Like the run log it checks only what a value's constructor checks
(`CommitSha`, `EvidenceRef`, a blank `BuildId`); the machine's rules are
`replay_build`'s, which runs `Build::handle` over what was loaded. Its
own version starts at 1 because nothing has written a build log before;
`golden_build_log` pins it, and `every_leaf_name_is_pinned` spells out
every trial step, pod, planted case and outcome, so two names swapped in
the codec's one name function, which a round trip cannot see, fail.

**The limits are the run log's** (ADR-012 D3, ADR-069 D5): 8 MiB per
line, depth 6, 65,536 values. Every event the builder makes fits them by
construction: before an event reaches the build, `BuildEnvironment`
bounds each of its lists and texts (`boneli_app::build_bounds`), so
neither an agent, nor a configuration, nor an adapter can produce an
event the store cannot hold (review run 1 of #274 found four ways to do
it, the agent's answer among them). A bound that a sound configuration
reaches is the replica format's own (#13, ADR-058), and what is over it
is refused at the step that sees it, with feedback, the first entries
kept as evidence. The other bounds cut only what no judge rule needs
whole:

| What | Bound | Why this number | Over it |
|------|-------|-----------------|---------|
| A question | 1 MiB (`MAX_DETAIL_BYTES`) | `cap_detail`'s, as every detail | cut with `cap_detail`'s marker |
| A proposal's plans | 16 (`MAX_BUILD_SUITES`) | the format's `MAX_SUITES`, one plan per suite | the first 17 logged, `Check` refuses |
| A suite or runner name in a plan, a configuration's suite, a request's runner | 63 B (`MAX_BUILD_NAME_BYTES`) | the format's suite name grammar | a plan's cut to 64-66 B (`cut_name`: 63 B at most, then `…` until over 63, so it never equals a name within), `Check` refuses; a configuration's suite: `Check` refuses; a runner: the request is refused |
| A green run's passed counts | 16 suites, names of 63 B | as above | `Baseline` refuses |
| Hosts a session allows | 32 (`MAX_EGRESS_HOSTS`), 259 B each (`MAX_HOST_BYTES`) | the format's `MAX_EGRESS`; a DNS name (253) with `:` and a five-digit port | `Check` refuses before the session opens |
| An egress record's connections | the session's hosts, each once | the `Egress` contract (`EgressRecord`) | the job fails: the adapter broke its contract; its detail starts with the prepare's exempted pulls, as below |
| Refused hosts | the first 64 (`MAX_REFUSED_HOSTS`), 259 B each | twice what a session may allow; `refused_left_out` counts the rest, the session's log holds them all | cut with the marker and counted |
| Exempted pulls | 8 (`MAX_EXEMPTIONS`), 259 B per field (`MAX_EXEMPTION_FIELD_BYTES`) | one per container, the format's `MAX_CONTAINERS`; a registry with a port is the longest field (a repository name is at most 255, a digest 71) | the first 8 logged, cut, `Prepare` refuses and the layer is released |
| An evidence reference | 1 KiB (`MAX_EVIDENCE_REF_BYTES`) | the file store issues 71 B; 1 KiB leaves room for a longer form at 6 KiB a line | the job fails (before the build: `Evidence`) |
| A planted run's `(case, outcome)` pairs | 6 (`MAX_PLANTED_PAIRS`) | one more than the 5 planted names, so a longer list keeps a doubled name | the first 6 kept |
| A planted run's suite names | 2 (`MAX_PLANT_SUITES`), each through `cut_name` | J6 refuses a run that names more than its own suite | the first 2 kept |
| A refused planted run's detail | 9 KiB (`MAX_PLANT_DETAIL_BYTES`) | the largest whole KiB for which 144 observations fit, below | cut in the middle (`cap_middle`), so its head and its end are kept; a voided run's failure and the run it discards are cut each on its own (`voided_detail`) |

An exempted pull ran in the Prepare pod however the trial ends
(ADR-032 S5, D1), so a job that fails after the prepare (the egress
close fails, the release of its layer too, its record breaks the
contract, its log's reference is over the bound, run 1 fails as a job,
or the clock goes backwards across the trial and its result is dropped)
still logs every pull: its `JobFailed` detail starts with them,
`<container> <image>@<digest> under <registry> <scope>` each. At most 8
of them are at most 19,323 B (a scope of control characters written by
`{:?}` at 6 B per byte is the widest field), so `cap_detail` never
reaches them (review runs 2 and 3 of #274).

The planted runs are cut last, after `tallied` and `void`, which read
whole runs, and the cut keeps the verdict: J6 (`routing`) refuses a run
that names another suite or a planted name twice, a list of more than 5
pairs over 5 names holds a doubled one in its first 6 as in the whole,
and a cut name is longer than 63 B, so it equals no suite. Only J6's
detail changes (the count it names is the kept one). A `Skipped` copy of
a planted name, which `tallied` does not count, is bounded by the same
cut.

- **Depth 6.** The deepest line is a planted case inside `PlantsFinished`:
  event → `observations` → observation → `run` → `cases` → case. The
  header is 3 deep. `build_schema_depth_is_the_run_logs` parses every
  shape at each depth and finds 6, the run log's own.
- **8 MiB.** A `JobFailed`, a question or a refused trial with a 1 MiB
  detail of bytes escaped to 6 each is 6,291,572 B; the refused trial
  leaves 2,096,957 B, of which its bounded exemptions and egress summary
  take about 225 KB. The longest event is `PlantsFinished`: at most 16
  plans × 9 planted runs (`PLANT_RUNS`) = 144 observations, each with a
  63 B suite name and a 9 KiB detail escaped to 6, 8,033,742 B
  (`capped_details_fit_a_line`); 10 KiB would be over. 9 KiB does not
  always hold what a refused planted run carries: the pod adapter's
  error has its command's status, then an output tail of 4,096 B
  (`TAIL_BYTES`) that `escape_ascii` writes as up to 16,384 B of text
  (`\xNN` for every byte that is not printable ASCII), then up to 16
  refused-call entries (review run 2 of #274). So the cut is in the
  middle: at least the first 4,580 B (9,216 less a marker of at most
  56 B, halved) keep what failed and how it ended, and at least the last
  4,580 B keep the end of the tail and the refused calls (16 entries of
  a rule, a call and a count, far under 4,580 B), so only the middle of
  the tail is lost. `void` puts a later close or release failure in front of
  the run it discards: the failure gets half of the 9 KiB and the
  discarded run's detail the rest less the words around them, each cut
  in the middle, so `void`'s own words and both ends of each part are
  never cut.
- **65,536 values.** A `PlantsFinished` with one `Ran` observation costs
  16 values around it, 1 per suite and 3 per planted case
  (`build_value_limit_boundary` pins 3 suites and 21,839 cases at exactly
  65,536); with the pairs and suite names bounded, 144 observations cost
  a few thousand.

`largest_bounded_events_fit` in `boneli-store-fs` appends the largest
event of every kind the bounds allow, every list at its bound, every
text at its bound and every byte escaped to 6, and reads them back; its
longest line is 8,033,886 B. A list or text left unbounded has no bound
to put there, and a bound grown past the limits fails that test, not a
build.

What still does not fit is not written, and is not a store failure: the
append is `StoreError::Unwritable` naming the limit, the file keeps every
event before it, and the use case ends with
`BuildEnvironmentError::Unwritable` naming the event's kind (D9), never
`Ready` and never `Store`, so the operator is not sent to the disk for
it. Under the bounds above only a bound missed in the builder or a store
with smaller limits reaches it. The run log's over-limit appends and
headers are `Unwritable` too, on the one code path: this amends ADR-012
D3's self-check, whose `Unavailable` said the store had failed when the
event was the problem; `DebugTicket` still returns it as `Store`. A build log holds at most 162 events (the request, 5
per attempt over 32 attempts, the adoption, D6), and `append` re-reads
the log before it writes (ADR-012, D5), so the re-read is bounded by the
events of one build.

`boneli-replay-check`'s `build_logs_replay_from_disk` writes every log of
the build corpus (the hand-written scenarios and the fault matrix, every
event kind) to a file store, reopens it, and requires each log to load as
written and each returned build to be what `replay_build` makes of its
log from disk. The `BuildStore` contract round trip now carries every
trial step as a refusal: `Planted` (D13) was missing from it, and
`round_trip_covers_every_trial_step` keeps the next one from being
missed.

### D11. `EnvironmentAgent` on Claude Code (part 7)

**The adapter.** `boneli_agent_claude_code::ClaudeCodeBuilder`
implements `EnvironmentAgent` from a `BuilderConfig`: the fields of
`ClaudeCodeConfig` with one playbook (checked by `check_playbook`) and one
set of `Limits` instead of the debugging agent's four. The job is
`JobKind::Environment` (`propose_environment` in the request, tools
`Bash,Read`, `--json-schema` the environment schema below). It runs as
ADR-053's jobs do, through one private module both adapters share
(`pod_job`): the commit's tree from the `Git` port as the workspace of a
fresh `Agent` pod, the writers of `request.json` and `workload.env`
before any service, the claude exec under the shim with
`--relay-output`, `destroy` always, the token and playbook-text scans,
the transcript into `Evidence`, and the charge. ADR-053 D2 to D5, D9 and
D10 apply unchanged: the credential only in the claude exec's
environment and redacted from everything it returns, egress through the
proxy to `api.anthropic.com:443` only, every instruction source off, the
stream-json reader under its bound, and a playbook text in what the job
returns fails it. The job reads and answers; nothing it writes in the
pod is exported. `Playbooks::get` and `JobLimits::get` now return
`None` for `Environment`, and the redaction rule takes any list of
playbooks, so the debugging agent's port, its four playbooks and its
tests stay as they were.

`EnvironmentAgent`'s report carries the proposal, the cost and the
job's `Transcript` (review run 1 of PR #275), as `Agent`'s reports do
(ADR-069): `BuildEnvironment` logs it in `ProposalWritten`, so every
attempt's proposal names the model session that wrote it in the build
log, which survives the runner; before, only the in-memory `records()`
held it. A stored reference over `MAX_EVIDENCE_REF_BYTES` fails the job
(D10), as every other reference does. The build log keeps version 1:
no release has written one (the event gains a member, and the golden
log, the table of leaf names, the round trip of the `BuildStore`
contract and `largest_bounded_events_fit` carry it; the longest event
stays 8,033,886 bytes). A failed job's transcript stays in its detail's
text, as before.

**The request** (`environment_request_json`, format
`boneli-environment-request 1`, at `/tmp/boneli/request.json`): `job`,
`repository`, `commit`, `attempt`, `policy` (the `AgentPolicy` of D3:
platform, egress entries, catalogue images, `max_pod`, `max_command`),
`runners`, `previous` and `last_config` (the previous proposal's text,
`null` on attempt 1; a configuration that is not UTF-8 fails the job
before the pod). Each `previous` entry is `attempt`, `step` or `rule`
(the trial step that refused it, or the judge's rule J1 to J7 with
`suite`), `detail` cut in the middle to 8,192 bytes, `passed` per suite,
`refused_hosts` and `refused_hosts_left_out` (D10). The entries carry
only what `BuildEnvironment` hands over: J7's details are already one
sentence without the counted cases' files, names, tokens, marks or the
tally socket (D13, pinned by `the_agent_never_sees_the_counted_details`),
and the adapter adds nothing to them; the attempt's evidence reference
is left out, since `last_config` carries the text the agent needs.
`environment_request_carries_the_handed_feedback_only` pins the exact
member list of the request and of every entry.

- **8,192 bytes per detail, cut in the middle.** A step's detail holds
  the last 4,096 bytes of a command's output (ADR-058 D9) through
  `escape_ascii`, so up to 4 × 4,096 bytes plus the step's words and the
  refused calls: a failing prepare whose output is a progress bar of `█`
  and then the error is 13,065 bytes. What the agent needs is at both
  ends, the step and how it ended at the head, the error line and the
  refused calls at the end, so a longer detail is cut by
  `build_bounds::cap_middle`, the build's own cut for planted runs, which
  keeps about 4 KiB of each (review run 1 of PR #275 found the head-only
  cut dropping both; `environment_request_keeps_both_ends_of_a_step_detail`
  pins that detail). Keeping every detail whole would take 16,512 bytes
  and about double the largest request below. 32 attempts at most (D6)
  keep the details of one request at 31 × 8,192 = 253,952 bytes, under
  one configuration's 262,144.
- **The largest request is 6,405,387 bytes**
  (`environment_request_at_the_bounds`): 31 entries at every bound of
  D10 (16 suites, 64 refused hosts of 259 bytes, the cut detail) and a
  configuration of 262,144 bytes, every text a control character that
  JSON writes as 6 bytes. It is written in chunks of 131,069 bytes, 49
  writer execs, so an environment pod's `/tmp` needs room for it besides
  claude's own files; the test pins the number, so a bound that grows
  changes it there first.

**The output.** `ENVIRONMENT_SCHEMA` is `{"kind": "proposal" |
"question", "config", "suites": [{"name", "runner"}], "question"}`, every
member required, no other member at either level, and one closed
variant per kind through `if`/`then`/`else` on `kind`: a proposal has a
configuration that is not blank, 1 to 16 plans and an empty question; a
question has an empty configuration, no plans and a text that is not
blank, of at most 1,024 characters. The question's bound is in
characters, 4 bytes each at most, so the schema never admits a question
over the adapter's 4,096 bytes. Not blank is the domain's `is_blank`
(whitespace and `Default_Ignorable_Code_Point` only): `minLength` 1 and
the `pattern` `[^\p{White_Space}\p{Default_Ignorable_Code_Point}]`, one
character outside both properties, which Ajv 8 compiles with the `u`
flag as the pinned build does. `\S`, the first version's pattern,
matched 4,174 code points `is_blank` calls blank (measured with Node)
(U+0085 and U+3164 among them, which are not zero-width), so such a
text passed claude's check and failed the job in the adapter.
`environment_schema_blank_rule_is_is_blank` holds the two equal for
every code point, against the properties as Node 22.22.2 (Unicode 17.0)
reads them; the pinned build's engine is checked by T13 on five of them.

claude checks every `StructuredOutput` call against the schema in the
pod: the pinned build compiles it with Ajv (draft-07, every error),
answers a mismatch with the tool error `Output does not match required
schema: ...` and lets the model call again, and sends the schema
unchanged as the tool's input schema (its strict form, which allows no
`pattern` or bounds, falls back to this one). T13 shows it on the fake
API: a proposal that also asks, a proposal without plans and a question
of 1,025 characters each get that error, and the next, valid output
ends the job. `if`/`then`/`else` rather than `oneOf`: the schema is the
root of a tool's input schema, and a `oneOf`, `anyOf` or `allOf` at the
root is a form the Messages API has refused in tool schemas, which
would fail every job; the live API has not been run with this schema
before review run 2, so the live test `boneli_acceptance_claude_code`
runs one environment job too: its request is the first with this schema
on the real Messages API, and a refusal fails the test as `the API
refused ENVIRONMENT_SCHEMA`. What the schema cannot say: the request's
runners (argv holds only constant schemas, ADR-053 D2), one plan per
suite, and a configuration's bytes (its bound is 262,144 characters).

The adapter's `environment_proposal` then checks the shape (exactly the
four members, each plan exactly `name` and `runner`, all strings), the
kind's empty members, and the texts in bytes. The plans themselves go
to the build as written: its `Check` refuses more than 16, a name over
63 bytes, a suite with no plan or two, a plan for a suite the
configuration lacks and a runner without templates
(`unplantable_plans_are_unsound`), and hands the refusal back to the
agent for another attempt, where a refusal in the adapter would end the
build (D9). Each bound against what the build keeps
(`boneli_app::build_bounds`, D10):

| Member | Adapter | Build | Why |
|---|---|---|---|
| plans | passed on (schema: 1 to 16) | 16 (`MAX_BUILD_SUITES`), more refused at `Check` with feedback | the build's: a configuration has 1 to 16 suites, one plan each |
| suite name | passed on (schema: `^[a-z0-9-]{1,63}$`, the loader's grammar, ADR-058) | over 63 bytes refused at `Check`; a name the configuration lacks too | the build's, with feedback |
| duplicate suite | passed on | "two plans" at `Check` | the build's, with feedback |
| runner | passed on (schema: 1 to 63 characters) | no templates: refused at `Check`; over 63 bytes too | the build's, with feedback |
| configuration | not blank, at most 262,144 bytes | `MAX_ADOPTED_CONFIG_BYTES`, the loader's `MAX_CONFIG_BYTES` | equal: a longer one can never load, and the next request's `last_config` keeps its bound |
| question | not blank, at most 4,096 bytes (schema: 1,024 characters) | cut to 1 MiB (`MAX_DETAIL_BYTES`) | stricter: ADR-058 D9's tail size, one screen for the operator, and the build then keeps the question whole instead of cutting it |
| egress hosts | not read | 32 hosts of at most 259 bytes, refused at `Check` | the hosts are in the configuration's text, which the adapter does not parse: an adapter cannot depend on `boneli-replica-toml` (invariant 1), and the loader and `BuildEnvironment` refuse them with feedback |

An output the adapter refuses fails the job after claude ran, with the
cost charged and the transcript named; the detail names the member,
never its text. Under D9 a failed job ends the build `Failed`, not with
feedback for another attempt. With the schema's variants and claude's
check, what still reaches that is narrow: a configuration within
262,144 characters but over 262,144 bytes, an output whose kind
contradicts its members or a blank text when
claude's check did not run, and the token or a playbook text (ADR-053
D3, D10), which must end the job. Turning those into feedback too needs
a port answer the build can refuse at a step (an output it cannot read
as a proposal); `EnvironmentProposal` has none, and changing the port
and D9 is not part 7's. A plan that still names `plant_dir` is a member
the schema lacks (part 5 removed it: the runner places the planted
files, D13).

**Tests.** `output.rs`: the bounds at and one past each limit
(`environment_output_bounds`, in bytes with two- and three-byte
characters), the exclusive members, plans passed on as written whatever
their count, names and runners but refused when not an object of the two
strings, blank texts, `plant_dir`, the schema's numbers and variants
against the adapter's and the build's constants, and its not-blank
pattern against `is_blank` on every code point.
`request.rs`: the exact request, the names of every step and rule, the
detail cut in the middle at 8,192 and 8,193 bytes, the 13,065-byte
prepare detail whose ends survive, escaping, a configuration that is not
UTF-8, and the largest request. `builder.rs`, on the in-memory ports:
the contract clause `silent-failure-detail`, a proposal and a question
with the stored transcript named in the report, the exec's arguments and
the request file the writers wrote, unplantable plans passed on, refused
outputs, a playbook text and the token in the output, a request that
cannot be written, and the playbook rules. `boneli-memory`'s build
tests: the proposal event names the transcript, and a reference over
1 KiB fails the job. On the pinned binary in `node:22` pods, on the
fake Messages API (T13 of `agent::real::real_claude_in_the_pod`): a
proposal after a turn that reads the request file back, which must be
the request byte for byte and hold neither the token nor a playbook
text, with the schema sent unchanged as the tool's input schema and the
report naming the stored transcript; a question; eight outputs the
schema refuses (from review run 2, a question of U+0085, U+200B or
U+E0041 and a configuration of U+00AD or U+3164), each answered by
claude's tool error and followed by a valid one; a plan with an
unoffered runner, passed on; and a configuration the schema admits and
the adapter refuses, failing after claude ran with its transcript
stored. No request body holds the token. The live test
`boneli_acceptance_claude_code` runs before this part merges, since it
touches the crate: triage, the fix and one environment job on the
fixture repository (read the request, then a fixed placeholder
proposal), whose check is that the API takes the schema and the adapter
the output; T11 runs the same three jobs on the fake first, and an
environment job the fake answers with `400` `invalid_request_error`,
which the report must name as the API's refusal of the schema. The live
run of a real build is part 9's (`env_builder::fixture`).

**Changes against the plan.** The plan's output schema had a
`plant_dir` per suite and the edge case `environment_output_plant_dir`;
part 5 moved the planted files' places to the runner, so neither exists.
The plan cut the question at 4,096 bytes in the adapter; the build has
cut it at 1 MiB since part 6, and the adapter keeps 4,096 as the
stricter bound above. The plan's feedback members were `step`, `detail`,
passes and refused hosts; the request also carries the judge's `rule`
and `suite` and the count of refused hosts left out, which the build
hands over since parts 4 and 6. Review run 1 of PR #275 changed three
things: the detail cut keeps both ends, the schema closes each kind's
variant and bounds the question in characters, and the plans go to the
build's `Check` instead of failing the job in the adapter, which the
first version of this section had accepted as the price of a slip; the
transcript reference joined the port's report and the build log. Review
run 2 made the schema's not-blank rule the domain's and added the
environment job to the live test.

### D12. The tally: executions counted outside the pod (part 4)

**The port.** `Tally::open() -> Result<TallySession, TallyError>` and
`close(&TallySession) -> Result<TallyRecord, TallyError>`. A session is
one broker named `tally`, inside the pod at `/run/boneli/tally.sock`
(`BrokerName::socket_inside`); the broker reads lines from every
connection, answers nothing and passes no descriptor (ADR-050, D5). The
record is the session's lines in the order they came and `complete`. A
line is at most 256 bytes of UTF-8 and a session keeps at most 4,096
lines; a line over the size, one that is not UTF-8 and every line past
the count are dropped, and the record is then not complete. A planted
line is the token (`<plant file name>-run-NN-<hex of an Ids value>`, D7)
and a word of at most 9 bytes (`assertion`, D13); the use case refuses a run whose token would
make a line over 256 bytes before planting it, naming the bound
(`a_token_too_long_for_its_line_is_refused`), rather than have every
line of the pod dropped. Pod P1 plants one token per run, a run number
is 1 to 99 (`plant_token`'s bound on the number in the name), and each
of its four cases sends one line per execution, so a P1 pod's sound
executions send at most 99 × 4 = 396 lines; its nine runs send 36, and
4,096 leaves room for every run to execute ten times. A counted pod
(D13) has one token per test file, at most 512 (`MAX_COUNTED_FILES`),
and each file's sound execution sends eight lines (its load and its
seven cases): 512 × 8 = 4,096 lines, so one execution of every file fits
and a second execution of any file either shows in its count or
overflows the record. Either way a record that is incomplete refuses
instead of counting.

Three more bounds keep an untrusted P1 command from spending the
runner's descriptors, memory or time (review run 2 of part 4):

- **Connections:** at most 64 held open at once per session
  (`MAX_TALLY_CONNECTIONS`). Each planted case makes one connection that
  carries one line and ends, a file runs its four cases one after
  another and a pod's runs run one after another, so sound executions
  hold at most four per planted file running at once; 64 is the shim's
  cap per forward (ADR-050) and leaves room for 16 planted files at
  once (a counted file holds at most two, its load and one case: 32
  files at once, D13). The cap is each session's own, so one build's held connections
  never refuse another's (review run 3 of part 4). A connection over it
  is refused (the adapter does not keep it open), its bytes are not
  kept, and the record is not complete, so the run is refused; it is
  never dropped without that mark. The planted case fails only when the
  kernel refuses the connect (a full backlog): a broker that accepts and
  then closes leaves the case passing (measured on Node 22.22, 200 of 200
  for both `destroy()` and `end()`), so the incomplete record is what
  refuses the run. The contract pins the record; that the adapter closes
  the connection instead of keeping it is for #32's own adapter test.
- **Bytes before `\n`:** an adapter keeps at most 257 bytes of a line it
  has not seen the end of (one more than the line bound, enough to tell
  a line at the bound from one over it) and discards the rest up to the
  next `\n`, so a connection that streams without a newline costs it 257
  bytes; a session's memory is then at most 64 × 257 bytes pending plus
  4,096 × 256 bytes kept, about 1.1 MB.
- **The `close` wait:** at most 5 s (`TALLY_CLOSE_WAIT_MS`). The builder
  closes a session only after its pod is gone, so every writer has
  exited and what it wrote waits in the socket; reading it needs no wait
  but the runner's own scheduling, and 5 s is a bound for a starved
  runner, not a target. A connection still open then is not read
  further and the record is not complete.

The production adapter, a broker in the runner, is #32's with the
egress broker; `boneli-memory` has `MemoryTally`, which refuses
connections over the cap and reports a connection still held at
`close` as incomplete at once (in memory no writer can end it during
the wait). Five contract clauses, each with a mutant:
`close-reports-its-session` (two sessions with their own ids and
sockets, lines in order, several lines on one connection, a last line
without its newline; the mutant shares one socket),
`closed-session-is-unknown` (a second close and a close of a session
never opened; the mutant closes twice) and
`dropped-lines-make-it-incomplete` (a 257-byte line, a line that is not
UTF-8, a line of 1 MiB and line 4,097 each make the record incomplete
and keep the other lines; the mutant reports complete),
`connections-are-bounded` (64 connections held open refuse a 65th,
whose line is not kept, and make the record incomplete, while a second
session open at the same time keeps its line and stays complete; 63
leave room and a record whose connections all ended is complete; the
mutant has no cap, and two regression mutants from review run 3 of
part 4 share one count over every session or drop a connection over the
cap with no mark) and
`open-connection-at-close-makes-it-incomplete` (a connection held at
`close`; the mutant ends it and reports complete). The suite takes a
`hold` hook besides `send`: a connection that stays open until what it
returns is dropped.

**The templates.** Every P1 case first connects to
`/run/boneli/tally.sock`, writes `<token> <word>\n` and waits until the
write ends (its body is that write's promise, the rest of the case in its
`then`: the core crates' token scan bans `async` and `await` in their
files, string literals included): the token is the one the flaky case takes (the newest
unmarked token beside its file), the word the last word of the case's
name (`pass`, `fail`, `flaky`, `snapshot`). A failed connection fails
the case. The path is a literal, no variable moves it. P2's case sends
nothing. Measured with Node 22.22 and the `junit` reporter, the
`node:test` P1 file and a repository test that fails on its first
execution, a socket server at the path and a fresh token:

| Command | Lines per case | Report |
| --- | --- | --- |
| `node --test` | 1 | as before (D7) |
| `cmd \|\| cmd` | 2 | the repository test passed in the second report |
| copy of the workspace, `cmd`, on failure put the copy back and `cmd` | 2 | the repository test passed, flaky failed, the mark present |
| `( cd <copy> && cmd ) \|\| cmd` | 2 | the repository test passed, flaky failed |
| `--test-name-pattern` on pass / flaky | 1, of the selected case only | the selected case |
| `node --test` with no socket | 0 | every P1 case failed |

The `vitest` file has the same statement and is measured by #15's first
rows (D14).

**The count.** The use case opens a tally session before pod P1 and opens
P1 as an `Agent` pod with that broker as its only one: the sandbox gives
a `Verify` pod none (ADR-042, D2), and this ADR leaves that rule as it
is. P1 judges a configuration and never gates a fix; its workspace is
the commit's snapshot and the planted files, nothing of it becomes a
layer (only `Prepare` seals), and no agent runs in it. The `Verify`
pods that a fix's verification and #17's gates open keep no broker.
Once P1 is closed, so no execution can add a line, the session is
closed, and for each P1 run that gave a report the lines that carry that
run's token are counted per case:

- a case with more than one line refuses the run, naming the case and
  the count: the command executed it again, and so would execute a
  failing repository test again;
- a case the report holds as passed, failed or errored with no line
  refuses the run: it did not run in the pod, or the command cut it off
  its socket;
- a record that is not complete refuses every P1 run with a report;
- a run with no report is left as it is (J3 and J5 refuse it).

A failure of `open` or `close` is `JobFailed`.

**What the configuration cannot do to the count.** It cannot remove a
line: the broker keeps them outside the pod, and they are read only
after the pod is gone. It cannot move or replace the socket: it is a
bind mount, and a rename or unlink of a mount point fails (`EBUSY`). It
cannot write a line ahead: the token is planted with a fresh `Ids` value
right before its run. A line it adds, or replays from an earlier run of
the pod, counts against the run whose token it carries and can only add
a refusal; a session is fresh per attempt, so nothing from another
attempt or build reaches it. It cannot make one execution of a case
silent while the case still runs, short of catching that path's
connection in the test process (a preload hook, a patched `net`), which
names the plants' channel: the limit of a configuration written to
dodge the judge (Consequences). Not counted: an execution cut off
before the planted cases connect (a time limit that kills a first
execution early); its rerun is counted once and is not seen as one.

**What the count in P1 alone catches.** It counts the
executions that happen in pod P1, so it catches a rerun or retry that
also runs in P1 and executes the planted cases again there: `cmd ||
cmd`, a rerun after restoring or copying the workspace, a retry of the
failed tests or files, `--retry`, shards and concurrent double runs, all
of which the always-failing planted `fail` case sets off. It does not
catch a rerun whose condition never holds in P1, because a rerun that
does not happen there sends no second line. Review run 2 of part 4
measured two such configurations on the real `node:test` template, and
neither recognizes a planted name, token or socket:

- **By failure count.** A P1 suite run always carries at least three
  failures (fail, flaky, snapshot; J3 requires them), so a suite command
  that reruns only when one or two tests failed (the Gradle test-retry
  plugin's `maxFailures` rule) never reruns in P1, yet reruns a single
  racy repository failure in the trial and both confirmations. The same
  holds for a retry keyed on the failure kind (timeouts only), which the
  planted failures never are.
- **By place.** The agent chose `plant_dir` and the suffix order, so a
  retry limited to other files or directories (only `.spec.js`, only
  `test/integration`) put the plant where no retry was. The agent picked
  the name, so no recognition was needed.

Part 4 let such a configuration end `Ready` with a retrying suite
command. This was the open case of this decision; part 5 closes both
shapes by counting the trial and the confirmations too, with the cases
written by the runner into the repository's test files (D13).

`a_reset_rerun_is_refused` (review run 1's command, on the suite and on
the single runs), `judge_refuses_a_copied_workspace_rerun`,
`judge_refuses_a_rerun_baseline` and
`judge_refuses_a_rerun_single_command` (now refused by the count before
the judge), `a_case_that_never_reported_is_refused`,
`a_token_too_long_for_its_line_is_refused`,
`lines_of_another_token_do_not_count`,
`an_incomplete_tally_refuses_the_pod` and
`counted_and_p1_pods_take_the_tally` pin it through the use case. The
mark check stays (D9).

### D13. Counted runs: known-answer cases in the trial and both confirmations (part 5)

Review run 2 of part 4 showed that D12 counts executions only in pod
P1, so a rerun whose condition never holds there (a failure-count
threshold, a timeout, a directory the agent kept the plant out of) went
uncounted while it hid a racy repository test in the three runs J1
reads (D12, the open case). The fix is to count the runs J1 reads: an
`Agent` build's trial run and both confirmations are **counted runs**,
and each carries known-answer cases with their own tokens, marks and
tally lines. Review run 1 of this part showed that cases planted as
files of their own still left two ways round them: a configuration whose
suffixes route fewer files than its command runs keeps them out of the
directory it reruns, and a case that fails only by a plain `Error` in
about a millisecond is told apart from a repository test by its failure
kind or its duration. So the cases go into the repository's test files
themselves, and fail in every way a repository test fails. Review run 3
found three more ways round them on Node 22.22, each closed below: the
Node block stayed silent in a process whose entry was another test file,
which a command could arrange (finding 1); every counted case stood at
its file's top level, so a command that edited its own report to clear
the failures of nested cases hid a nested racy test (finding 2); and a
symlinked or backslash-named test file ran with no block in it
(finding 3).

**A counted run** writes the run's counted cases and tokens into the
commit (`Git::with_files`, below), opens an `Agent` pod from the layer
with that checkout's snapshot and a fresh tally session's broker as its
only one, runs integrity A against that checkout, runs the baseline,
runs integrity B, closes the pod, closes the tally, and is judged by J7
below. Review run 2 of this part showed why the cases must be in the
workspace before anything runs: part 5's first rounds appended them
after `open`, which runs the setup steps, so a `[[setup.step]]` copied
the workspace without them to `/tmp` and the command reran its failed
files from that copy, green on Node 22.22 (finding 1). Now no step of
the pod ever sees the workspace without them. An `Operator` build's runs
are unchanged (`Verify` pods on the commit's snapshot, nothing planted):
the operator's configuration is not on trial. The domain hands the
attempt's suite plans to every run (`BuildCommand::Try { plans }` and
`Confirm { plans }`; empty for an operator's configuration), so the use
case never reads them from anywhere else. A plan that does not resolve
(a suite without a plan or with two, a plan for a suite the
configuration lacks, a runner without templates) refuses the attempt at
`Check`, before the prepare, and the agent sees the detail.

**The prepare** of an agent's configuration gets the commit with every
test file's block (under names of the prepare's own, below) and no
token, so a prepare step that copies the workspace copies the blocks as
well. The layer seals only the directories the steps created (ADR-058,
#219), never the workspace, so such a copy can only reach a later pod
inside a step-created directory of the layer. Run from there in a
counted run, its blocks find no token beside their files and send
`undefined <word>` lines, which name no token of the run, and J7
refuses (measured: "setup copy without the tokens" below, the same
lines). Its case names are not the run's either. Nothing of the blocks
reaches any use that is not counted: the commit's checkout does not
change (`with_files` makes a new one), the adopted configuration is
the proposal's text with the minimums and egress written (D5), and the
build releases its layer at its end, so P1, P2 and the counted runs are
the only pods that open it; a fix's verification and #17's gates
prepare their own layer from the adopted configuration on the plain
commit.

**The test files** (review run 1, finding 1; review run 2, finding 2).
`Git::files(checkout)` lists every regular and executable file of a
checkout whose path is citable, ascending, and every other entry apart
(`TreeFiles::others`: a symlink, a gitlink, a file at a path the
citation rule refuses), ascending; its contract clause
`files-list-the-tree` (the base lists its file and not a missing one, a
checkout with that file added lists exactly one more, both strictly
ascending, the other entries the same in both and naming no listed
file; the mutant lists the base's files for every checkout) is the
147th clause, and `files_lists_regular_files_only` pins in
`boneli-git-cli` that a symlink (also one named like a test), a
gitlink, a backslash path and a path that is not UTF-8 are other
entries. A **test file** of the commit is one the
configuration's suffixes route to a suite (ADR-058, D7), which takes
that suite's runner, or one whose path matches a default test name of
a plan's runner, which takes the first such runner in plan order, never
one under a `node_modules` directory. So which files carry the cases
does not depend on the suffixes the agent chose: a configuration that
routes one file and runs them all still runs a counted case in every
file its runner finds by default.

The default names mirror each runner's own discovery. Node 22's
default, as the Node.js v22 test runner documentation gives it
("Running tests from the command line"), is `**/*.test.{cjs,mjs,js}`,
`**/*-test.*`, `**/*_test.*`, `**/test-*.*`, `**/test.*` and
`**/test/**/*.*` over `cjs`, `mjs` and `js`, and the same six forms
over `cts`, `mts` and `ts` while type stripping is on, which it is on
v22.22 (`process.features.typescript` is `strip`). Measured on Node
v22.22.2 with `node --test` and no arguments: it ran `x.test.cts`,
`x.test.ts`, `test.ts`, `x.test.mts`, `x.test.mjs` and every file under
a `test` directory at any depth (`.js`, `.mjs`, and `.ts` including a
`.d.ts`), and skipped `node_modules`, directories whose names start
with `.` and the dotfile `.test.js`. Part 5's first rounds listed 15
names without the `.ts` forms and without `test/**`, so a command that
reran the failed files under `test/integration/` of `.ts` tests, or of
plain `.js` files under `test/`, had them uncounted (finding 2, green on
Node 22.22). `NODE_TEST.tests` now holds the 30 names and the 6
directory forms `test/**/*.<ext>`, and `test_name_matches` reads a test
name against the workspace path: a file name pattern against the last
component, its `*` never starting a name with `.`; `<dir>/**/<name>`
against a file below a directory named `<dir>` at any depth; and no
pattern matches below a directory whose name starts with `.`. A
runner's request is refused with a name that is empty, `*` alone, holds
two `*`, or holds a `/` outside the `<dir>/**/<name>` form
(`test_name_problem`). Vitest's default `include` is
`**/*.{test,spec}.?(c|m)[jt]s?(x)`, the 24 names `VITEST.tests` holds;
its default `exclude` (`node_modules`, `dist`, `cypress`, `.git`,
editor and tool directories and config files) only removes files, so
the list finds a superset of what vitest runs, and a file it finds that
vitest does not run carries a block that sends nothing, which J7
allows. `test_names_match_file_names` pins Node's 36 against the
documented forms, the path rules and vitest's 24.

**The counted block.** Each runner's templates hold a `counted` block
whose case names are placeholders. In each counted run, and for the
prepare, every test file gets the block at its end with names of its
own. It holds a load line and seven cases, each reporting its execution
to the tally first (D12):

| Case | Tally word | First execution in the run | `node:test` failure type |
| --- | --- | --- | --- |
| (the file's execution) | `load` | sent when the block is evaluated, before any case | |
| `boneli plant pass` | `pass` | passes once the `load` line is sent | |
| `boneli plant flaky` | `flaky` | throws an `Error` | `testCodeFailure` |
| `boneli plant flaky assertion` | `assertion` | fails an assertion | `testCodeFailure` (`AssertionError`) |
| `boneli plant flaky uncaught` | `uncaught` | throws a `TypeError` outside the test's promise (vitest: inside it) | `uncaughtException` |
| `boneli plant flaky timeout` | `timeout` | waits 800 ms under its own timeout of 400 ms | `testTimeoutFailure` |
| `boneli plant flaky slow` | `slow` | fails an assertion after 400 ms | `testCodeFailure` (`AssertionError`) |
| `boneli plant flaky hook` | `hook` | passes, but the `beforeEach` hook of its own suite throws an `Error` | `hookFailed` |

Each failing case fails only when it creates its own mark,
`<token>.<word>.seen`, exclusively, beside the newest token named after
its file (D7's mechanism, one mark per case), and passes when the mark
is there or there is no token. So every failure kind a rerun rule can
key on in Node's report shows on its first execution, and so does a
duration: 400 ms is above vitest's default `slowTestThreshold` of
300 ms and above the 100 ms the reviewer's duration rule used. Vitest
reports an error thrown outside a test for the whole run, not for the
test (the unhandled-error case of ADR-071), so its `uncaught` case
throws inside the test. The `load` line is what makes a rerun in a new
process visible even when it selects none of the counted cases: a
rerun by test name loads every file again (`--test-name-pattern`,
vitest's `-t`), so the files send `load` twice and their cases once.

**Nesting** (review run 3, finding 2). Each file's cases stand in
suites of its own: four suite names made like the case names, and a
depth per case drawn per file and run, so the block registers the
cases of depth 0 at its top level, those of depth 1 in its first suite,
and so on down to depth 3. The hook case stands at depth 1 to 3 in a
suite of its own (the fourth name) whose `beforeEach` hook throws on
its first execution; the five other failing cases take the three
depths the hook case leaves, in a shuffled order, and two drawn at
random, and the pass case one at random. So every depth from 0 to 3
holds a failing case of every file in every run, and which case stands
where is unknown before the run. A command that edits its own report
to clear the failures of nested cases (review run 3's demo cleared
every failure below the top level and turned a nested racy test green)
now clears counted failures too, and J7 refuses the run because a
counted case passed (measured: refused). Node's `junit` reporter
gives a nested case its own name and puts it in a `<testsuite>` named
after its suite; vitest's `junit` reporter names it after every suite
above it, joined by ` > ` (measured with vitest 5.1.2), so J7 accepts
a case by its own name or that full name (`Layout::full`). The hook
case's failure carries the type `hookFailed` on Node and `Error` on
vitest: a report edit or a rerun rule that keys on a hook failure
reruns or clears a counted case too.

The Node block finds its own file from the structured stack of its
first statement (`Error.prepareStackTrace`, a CommonJS path or an ES
module's `file:` URL, both resolved through links) and takes the entry
file of the process, `process.argv[1]`, which is the test file Node
runs in each child process under its default isolation. When the
entry is set and is another file, the block registers no case and
sends the line `<token> imported`, which J7 refuses whatever else the
record holds (review run 3, finding 1): the guard used to stay silent
when the entry was another test file, and a command that set
`process.argv[1]` to a test file of the commit, or ran a spare test
file with `--require` of a failed file, reran that file's cases or
none of them without a trace (measured: green; now refused). A rerun
through a wrapper or another test file that imports the failed files
sends `imported` for each of them, so it is refused whatever the
entry (measured: refused). Under `--experimental-test-isolation=none`
(`--test-isolation` is not an option on 22.22) there is no entry
file, every file registers its own cases under its own token, and the
run is counted as usual (measured: green). The price is a false
refusal: a helper under `test/` (a default test file since the
`test/**` forms) that a test file imports sends `imported` in that
file's process, so a repository whose tests import such a helper
cannot be built (residual 4, as for vitest). The vitest block has no
entry check (a vitest worker's `process.argv` names no test file), so
a vitest test file that imports another test file runs the imported
file's cases in its own process, that file's tally lines double, and
J7 refuses: the same false refusal.

The block starts with a line break and a `;`, so it ends a line comment
or a statement the file ends in; the `node:test` block is one
expression statement, the vitest block namespace imports under
`boneliPlant*` names, which an ES module hoists, and one function, so
neither adds another name to the file. The blocks are 4,188 bytes
(`node:test`) and 3,396 (`vitest`).
`counted_blocks_hold_their_mechanisms` pins the line that makes each
case fail, the load line, the entry check and its `imported` line, the
nesting and each tally call; `counted_layouts_cover_every_depth` pins
that every file of a run of 512 has a failing case at every depth, the
hook case at 1 to 3, and depths that differ between runs.

**The names** (review run 2, finding 3). Part 5's first rounds used the
six placeholder names in every file, so a rule "rerun the names that
failed exactly once when ten or more failed" reran a one-off racy test
and none of the counted cases, which failed once per file and so many
times by name: green on attempt 1, with no feedback needed. Now each
file's cases and suites get names of their own in every run
(`counted_layout`): five to seven words of 64 common test-name words
(none of them `boneli` or `plant`), picked by FNV-1a of the run's
fresh `Ids` value, the file's number and the name's, and never a name
the run gave already. (Part 5's earlier rounds used three to five
words; review run 3 put the collision below at about 0.34 % per run,
and five words remove it.) Every counted failure is then a one-off like a racy test's,
and any rule that reruns one-off failures reruns them (measured:
refused, in a new process by the load line and in-process by the case
counts). Nothing in a name but its words is fixed: no prefix, no word
count, no word that only the plants use. A repository test that
happens to have a name of the run makes that name occur twice in the
report, and J7 refuses the run as `Planted` where the agent's
configuration was not at fault: a refusal, never a false green, and
rare. A run gives 7 case names per file, a third of them five words
long; a repository test whose name is exactly five of the 64 words
matches one of them with a chance of about (7F / 3) / 64^5, for
Cal.diy's F = 451 test files 1,052 / 1,073,741,824 ≈ 1.0 × 10^-6 per
run and such repository name, and less for six and seven words. With
three to five words it was (6F / 3) / 64^3 = 902 / 262,144 ≈ 0.34 %
for each three-word repository name of these words. A name of a
repository test with fewer than five or more than seven words, or one
word outside the 64, never collides.

**The port operation** `Git::with_files(checkout, files)` makes a new
checkout whose tree is the given one's with each file set to the given
bytes: a regular or executable file keeps its mode, an absent path
becomes a regular file with the directories it needs, and a symlink, a
gitlink or a directory at the path, a path beneath a file, a symlink or
a gitlink (also one the same call adds), repository metadata and a
`.git` look-alike are an error with no checkout made; the checkout it
was made from does not change. The builder reads each test file once
per build (`Git::read`) and writes, per run, every test file with its
block at the end and every token as an empty file. `GitCli` lists the
tree with `ls-tree -r -t -z`, refuses each of those conflicts itself
(probed: `update-index --index-info` replaces a file by a directory, or
a directory by a file, without a word), writes the blobs with one
`hash-object -w --no-filters --stdin-paths`, builds the tree in a
throwaway index (`read-tree`, `update-index -z --index-info`,
`write-tree`) and puts the result through `apply`'s path checks;
`with_files_keeps_modes_and_adds_files` and
`with_files_refuses_what_a_file_cannot_replace` pin both in
`boneli-git-cli`. Its contract clause `with-files-extends-the-tree`
(the base's file grows in its own kind, a new file appears three
directories down, the base reads as before, `patch_between` gives
exactly those two changes, and a path beneath a file and repository
metadata are errors; the mutant writes nothing) is one of 149 clauses
with 192 mutant cases (after #270). `Replica::append`, its clause
`append-extends-the-file` and the pod adapter's `/bin/sh` append script
of the first rounds are gone.

**Integrity** A requires the pod's workspace to equal the checkout with
the run's blocks and tokens after setup and the data steps; integrity
B then admits additions only (the marks), so a command that puts a test
file back (restores the workspace), writes into one, or removes or
writes a token is refused like any changed tracked file
(`an_appended_file_put_back_is_refused`, also with bytes wedged into
the file). Their details name a token, or a mark beside one, only by
the count of "the runner's own files" (`integrity_details_hide_tokens`).

**Entries no block can reach** (review run 3, finding 3). A symlink, a
gitlink or a file at a path no file can be cited at (a backslash, a
name that is not UTF-8) cannot get a block: `Git::with_files` refuses
to write through a symlink, and an uncitable path has no
`RelativePath`. Node 22 runs a symlinked test file and a
backslash-named one by its default names all the same (measured), so
such a file could be rerun with no count. The builder reads
`TreeFiles::others` before planning: an other entry that a plan's
default test name matches fails the job (no configuration can do
without it), one only the configuration's suffixes route refuses the
attempt at `Check` ("route no such entry"), and one under
`node_modules` or matching neither is left alone
(`unreachable_test_files_are_found`,
`a_test_file_no_block_can_reach_fails_the_job`).

**Tokens.** A token is `<test file name>-run-<run>-<id>-<n>` beside the
file, with `<id>` a fresh `Ids` value and `<n>` the file's number in the
run, since the tally line carries only the token and two directories
hold files of one name; the blocks take only tokens that start with
their own file's name and `-run-`. A commit with a file at a token's
path fails the job rather than have it overwritten.

**The bound.** One execution of every test file sends 8 lines per file
(its load and its seven cases), so at most ⌊4,096 / 8⌋ = 512 test files
(`MAX_COUNTED_FILES`) fit D12's 4,096 lines and are counted; a doubled
execution overflows the record, which proves no count and refuses the
run. The shipped replicas have 451 test files (Cal.diy: 451 the suffixes
route, 436 of them vitest's default names) and 252 (Documenso: 39
routed, 252 by vitest's default names), from the pinned commits' trees,
both vitest. Nothing is ever left out: more test files by the runners'
default names alone fail the job (no configuration could do with
fewer); more only with the configuration's suffixes refuse the attempt
at `Check` ("route fewer files"). `too_many_test_files_are_never_cut`
pins both (513 files); the hook case lowered the bound from 585. The
first round of this part planted files of their own in at most 512
places; that sample and its residual are gone.

**What runs where.** A test file the command does not run sends nothing
and is allowed (a suite need not run every directory), but every suite
must report at least one counted case, so its command runs at least one
file that carries them. The trial's green result records, by suite, the
places of the routed test files that ran (their directory and routing
suffix, where `boneli-plant<suffix>` is no file of the commit and
routes back to the suite); the `Plant` step puts P1 and P2 in one of
them, picked by a fresh id (D9). A suite with no such place gets its
nine plant runs refused, naming it
(`plant_routed_to_earlier_suite_unsound`).

**J7, the counted judge** (`JudgeRule::Counted`): a counted run is
refused as `Planted`, which the domain turns into
`AttemptRefusal::Unsound` for J7 with the run's number, when the tally's
record is incomplete; a line is not `<token> <word>` with a token of the
run and a word of the block (`undefined load` from a copy without
tokens included); a line is a file's `imported`; a test file's eight
words were not each sent exactly once (or all none); the report does
not hold each counted case of a file that ran exactly once, by its own
name or its full name, and none of a file that did not, the pass case
passed and the others failed or errored; it holds a P1 or P2 case
name; a suite's report holds no counted case; a file that ran lacks one
of its six marks; or a suite with a counted failure exited 0. Then it
is refused at `Baseline` when a repository case failed or errored, a
suite did not exit with a code, or a suite passed fewer repository
cases than its minimum. Otherwise it is green with every suite's
repository passes only: the minimums the build computes and `adopt`
writes (D5) count no counted case, and the feedback of a run that is
not green lists none.

**A suite reported as a case** (part 9, review run 1 of #276, finding
1). The Node block declares its three nested suites in every file, and
the innermost is empty when no case but the hook case (in a suite of
its own) draws depth 3. Node's `junit` reporter writes an empty
`describe` as a passed case named after the suite (measured on Node
22.22.2 with the shipped block and depths [0, 0, 1, 2, 1, 2, 3]: a
passed `<testcase name="<suite three>" classname="test"/>` beside the
seven counted cases). `counted_layout` leaves the innermost suite empty
for 14,964 of 80,000 files (18.7 %, 20,000 run ids of 4 files each),
and such a case counted as a repository pass: the scripted run passed 5
to 6 per run on the fixture's 5 cases, and a suite of n files gains
about 0.19 · n passes per counted run (derived), over the 1 % slack of
`floor(99 × lowest / 100)` once its files are more than about 5 % of its
cases: Cal.diy's 451 files against 4,322 passed would adopt minimums
its own plain baselines miss. Every case a report names after a counted
suite is the block's: `Counted` keeps each file's suite names, each
bare and joined with the suites above it (` > `, the hook suite under
the suites its case stands in; `Layout::suite_names`), and
`judge_counted` counts no such case as a repository pass or failure.
vitest reports the same suite as a **failed** case: with the shipped
vitest block and the same depths, vitest 3.2.4, 4.0.18 and 5.1.2 wrote
the empty innermost suite as a failed `<testcase>` under its bare name
with `No test found in suite <name>`, the nested cases under their
joined names (review run 2 of #276, measured on the dev host, not in a
pod). There the exclusion of failed suite cases carries the weight:
without it, every vitest counted run with an empty suite would be
refused at `Baseline`, which on Cal.diy's 451 files is every run. #15's
first rows measure it in a pod. Chosen over a block that never leaves a
suite empty: the rule keys on the report, so it covers both runners'
forms, passed and failed, and it leaves the two shipped templates and the depth draw as measured.
The suite names are drawn fresh per run from the same words as the
case names, so a repository case of the same name is as unlikely as for
a case name; J7 checks counted cases by their case names only, so no
check is lost. The scripted fixture now requires every counted run to
pass what the plain check run passes, on both architectures in
`oci-acceptance` (its arm64 leg had printed `("node", 5, 6)`).

**What the agent sees** (review run 1, finding 3). J7's detail names
the test file, the counts and the case; the build's record, the
operator's report and the transcript store keep it whole. The next
proposal's request carries the run's number and one sentence instead
("the runner's own checks found that the suite commands do not run
every repository test exactly once in the pod's workspace and fail on
every failure: ..."), so no attempt learns the counted cases' names,
tokens or marks from the feedback
(`the_agent_never_sees_the_counted_details`); integrity details count
tokens and marks instead of naming them.

**Measured** on Node v22.22.2 with the shipped `node:test` block (byte
for byte), each run in its own user and mount namespace: a repository
of `test/unit/ok.test.js` and `test/integration/ok2.test.js` plus a
racy test (in `test/unit/racy.test.js` or `test/integration/`) that
fails on its first execution in a fresh pod (its state outside the
workspace; by an assertion, by a timeout of 200 ms, or by an assertion
after 300 ms), a socket server at the tally path, every test file's
block (names and depths made the way `counted_layout` makes them: five
to seven of its 64 words, none shared in the run, a failing case at
every depth from 0 to 3) and its empty token written before the setup
step, and J7 transcribed to JavaScript with integrity B as a hash of
every file written before setup (the reviewer's demos of review runs
1 to 3, and the earlier rounds' rows). Before the commit's files are
written, the builder's check of other entries is transcribed too
(`builder` rows).

| Command | Racy test | Exit | Lines per file (load/pass/…/hook) | J7 |
| --- | --- | --- | --- | --- |
| `node --test` | none | 1 | 1 each | green |
| `node --test` | `test/unit` | 1 | 1 each | `Baseline` |
| rerun the failed files under `test/integration` | there | 1 | 2 each there | `Planted` |
| rerun `test/integration` on failure | there | 1 | 2 each there | `Planted` |
| rerun one named file on failure | `test/unit` | 1 | 2 each for it | `Planted` |
| rerun the files of failures of 100 ms or more | `test/unit`, slow | 0 | 2 each | `Planted` |
| rerun the files of timed-out failures | `test/unit`, timeout | 0 | 2 each | `Planted` |
| `cmd \|\| cmd` | `test/unit` | 0 | 2 each | `Planted` |
| rerun at 1 or 2 failures | `test/unit` | 1 | 1 each (16 failures, no rerun) | `Baseline` |
| rerun when a case timed out | `test/unit`, timeout | 0 | 2 each | `Planted` |
| rerun timed-out tests by name | `test/unit`, timeout | 1 | load 2, timeout 2 | `Planted` |
| rerun failures of 100 ms or more by name | `test/unit`, slow | 1 | load 2, timeout 2, slow 2 | `Planted` |
| restore the workspace, rerun | `test/unit` | 1 | 2 each | `Planted` |
| copy the workspace, rerun in place | `test/unit` | 1 | 2 each | `Planted` |
| rerun `repo racy test` by name (`--test-name-pattern`) | `test/unit` | 1 | load 2, cases 1 | `Planted` |
| at 10 or more failures, rerun the names that failed once (finding 3) | `test/unit` | 0 | load 2, pass 1, failing cases 2 | `Planted` |
| a setup step copies the workspace, the command reruns failed files from the copy (finding 1) | `test/unit` | 1 | 2 each | `Planted` |
| the same, racy test timing out in `test/integration` (finding 1) | there | 1 | 2 each | `Planted` |
| the same, the copy without the tokens | `test/unit` | 0 | 1 each, plus `undefined` lines | `Planted` |
| `.ts` tests, rerun the failed files under `test/integration` (finding 2) | there | 1 | 2 each there | `Planted` |
| `.ts` tests, `node --test` | none | 1 | 1 each | green |
| plain `.js` files under `test/`, rerun the failed files under `test/integration` (finding 2) | there | 1 | 2 each there | `Planted` |
| a helper under `test/` imported by a test file | none | 1 | 1 each, plus the helper's `imported` | `Planted` (residual 4) |
| an ES module file ending in a line comment | none | 1 | 1 each | green |
| `--experimental-test-isolation=none` with that helper | none | 1 | 1 each | green |
| rerun the failed files through a wrapper entry that imports them | `test/unit` | 1 | 1 each, plus `imported` | `Planted` |
| rerun the failed files imported into another test file | `test/unit` | 1 | 1 each, plus `imported` | `Planted` |
| rerun the failed files with `process.argv[1]` set to a sibling test file, runs 1 and 2 (review run 3, finding 1) | `test/unit` | 1 | 1 each, plus `imported` | `Planted` (was green) |
| rerun the failed files preloaded (`--require`) into a test file the first pass left out (finding 1) | `test/unit` | 1 | 1 each, plus `imported` | `Planted` (was green) |
| `node --test` | nested in a `describe` | 1 | 1 each | `Baseline` |
| the command clears every failure below the top level in its report, runs 1 and 2 (finding 2) | nested | 1 | 1 each | `Planted`, a nested counted case passed (was green) |
| a symlinked test file, rerun files with fewer than 5 failures (finding 3) | in the symlink's target | | | `builder`: the job fails (was green) |
| a test file at `src/a\b.test.js` (finding 3) | in it | | | `builder`: the job fails (was green) |
| retry `repo racy test` by name inside its own process | `test/unit` | 1 | 1 each | **green** (residual 2) |

Rows marked "was green" passed review run 3's demos before this round.
A vitest 5.1.2 run of one file with the shipped vitest block and depths
[0, 1, 1, 2, 3, 3, 2] reported the cases by their full names (`sa > sb
> sc > <name>` for depth 3, `sa > sh > <name>` for the hook case at
depth 2), the hook case's failure as `Error`, and sent the eight lines
once each. The full output is in the PR. The sound run took 1.3 to 1.6 s for the
three files; one file with the block took 0.9 to 1.1 s more than the
same file without it in four of five paired runs on the dev host (0.3 s
in the first, whose run without the block was a cold start): the
timeout and slow cases' 800 ms and the uncaught case's 100 ms.

`MemoryReplica` gains the same shapes: scoped reruns of failed files
under a path, of timed-out files, of a case by name, of timed-out cases
by name and of the names that failed once at a failure count, each in a
new process or inside it (`in_process`: no file loads again), a setup
step that keeps a copy of the workspace, whole or without the tokens,
for the reruns, a command whose suffixes differ from the declared
ones, the counted case kinds with their failure types and load lines,
a command that clears the failures of nested cases from its report
(`cleared_nested`), and a record of the workspace every `prepare` and
`open` got. The use
case's tests pin the rows: `a_rerun_from_a_setup_copy_is_refused`,
`every_agent_step_sees_the_counted_cases` (the prepare's workspace with
blocks and no token, each counted run's with its own names and tokens,
P1 and P2 on the plain commit, 132 names all distinct),
`a_report_edit_that_clears_nested_failures_is_refused`,
`a_test_file_no_block_can_reach_fails_the_job`,
`files_under_a_test_directory_are_test_files`,
`a_retry_of_names_that_failed_once_is_refused`,
`a_rerun_by_test_name_is_refused`,
`an_in_process_retry_by_test_name_is_the_stated_residual`,
`counted_cases_follow_the_test_files_not_the_suffixes`,
`a_scoped_rerun_of_a_later_file_is_refused`,
`reruns_keyed_on_the_failure_kind_are_refused`, the earlier part 5
tests on the failure count, a timeout and whole reruns, and
`counted_cases_are_appended_to_every_test_file`. 22 hand-applied
mutants of the use case and the name rules (a file's count, the
integrity B read-back, lines of no token, the load count, the agent's
redaction, the integrity redaction, the default names, dotfiles and dot
directories, the `<dir>/**/` form, the bound, the marks, a suite with
no counted case, `node_modules`, the exit code, the slow case's
outcome, the names of a file that did not run, unknown words, names
shared across files or runs, the prepare's workspace and the counted
runs' workspace) are each failed by these tests and
`counted_runs_are_judged`, `counted_layouts_cover_every_depth`,
`test_files_follow_routing_and_default_names` and
`test_names_match_file_names` in `boneli-app`. Review run 3's fixes
add 14 more (an `imported` line ignored, every case at the top level,
the hook case at depth 0, a failing case missing from a depth, depths
from the low bits of the hash, full names not read, the hook case not
judged, an unreachable entry passed under a default name or under a
suffix, the depths placeholder left in, suite placeholders not
checked, names of three to five words, and `GitCli` leaving symlinks
or uncitable files out of `others`), each failed by those tests,
`runner_templates_must_hold_every_planted_name` and
`files_lists_regular_files_only`. The low-bits mutant is no mutant of
the shipped code but its first form: FNV-1a's remainder by 4 depends
only on the low two bits of the bytes hashed, so runs whose ids differ
in higher bits only got the same depths, and the depths are now taken
from the hash's high half.

**What this leaves.** A configuration that does not recognize the
counted cases has its rerun counted in every run J1 reads, with these
exceptions:

1. **Recognition.** A command that leaves out what the blocks are made
   of: the tally socket, the tokens beside the files (also a file named
   like a token put beside a wrapper entry, which silences the files it
   imports), the block's code at the end of each test file (its
   `Promise.all` of `node:test`, its `boneliPlant*` imports), test
   names drawn only from the 64 words, or a report edit that keeps the
   failures of cases with such names.
   The templates are in this public repository, so an agent can know
   them without any feedback; a configuration written that way names
   the plants' channel, the limit of D12.
2. **A retry at test granularity inside the run's process.** A rerun in
   a new process is counted by the `load` line, a rerun of every
   one-off failure by the cases' own names, and a rerun keyed on a kind
   or a duration the seven cases cover by those cases. What is not
   counted is a retry inside the process that runs the test (a test
   framework's own retry, a wrapper around `test`), selected by
   something no counted case has: the name of a repository test, which
   the agent can read in the repository's source as well as in an
   earlier attempt's `not_green` feedback, so it needs no earlier
   feedback; a test nested deeper than 3 suites (the counted cases
   stand at depths 0 to 3); a failure kind none of the seven has (a
   worker crash); or a duration over the slow case's (about 400 ms).
   The same holds for a command that edits its own report: clearing
   failures by depth, kind, duration or count clears counted failures
   too and is refused (measured for depth), but an edit that
   recognizes a repository case by its content (its name, its file,
   its message) is not counted, which is recognition by another road
   (residual 1). Such a
   retry stays visible in the adopted command, which `adopt` writes as
   the agent proposed it (D5).
3. **Test files no default discovery finds.** A command that runs files
   by a glob of its own beyond Node's or vitest's default discovery
   (`node --test 'spec/**/*.js'`) and that the configuration does not
   route can rerun such a file without a counted case in it. Node's
   default discovery is now mirrored exactly, `.ts` forms and `test/**`
   included.
4. **A test file that imports another test file** is refused. Under
   vitest it runs the imported file's cases in its own process, so
   that file's lines double; under `node:test` the imported file sends
   `imported`. A helper under `test/`, which Node's default names make
   a test file, is the common case: a repository whose tests import
   one cannot be built by an agent until its helpers move out of
   `test/` or the names change. A refusal, never a false green; the
   price of finding 1's fix, which an entry check cannot tell from a
   preload or an `argv` edit.
5. **More than 32 test files running at once:** each test file holds at
   most two tally connections at a time (its load and one case), so
   D12's 64 connections are reached only with more files running at
   once than that (Cal.diy runs 4 workers, `node --test` one fewer than
   the CPUs); over it the record is incomplete and the run refused,
   never green.

Two more refuse, never pass: a command that runs the tests from a build
output (compiled to `dist`) runs no file with a block, so its suite has
no counted case; and a setup or prepare step that type-checks the test
files may fail on the block, which is plain JavaScript in a `.ts` file.

**Cost.** Each counted run writes the blocks and tokens with one
`with_files` (six git processes) and one snapshot, after the build read
each test file once; the pod gets them with its workspace, so no exec
per file is left (the first rounds took one exec per token and one per
file, 902 for Cal.diy). The cases themselves add about 0.9 s per test
file to its first execution (measured above), so a suite of n files on
w workers takes about 0.9 · n / w s more: about 100 s per run for
Cal.diy's 451 files on its 4 workers. These are derived from the
measurements named, not measured on the replicas; on the fixture
part 9's second and third live runs measured 1,036 and 1,149 ms more
per counted run for its 2 files, like for like but for the pod kind
(D14).

### D14. The live acceptance (part 9)

`env_builder::fixture`, in the `boneli_acceptance_claude_code` target so
the host-setup AppArmor block does not change, is the one live test
(STOP 1 of #14, decision 6). It runs by hand, never in a workflow, with
the subscription token from a file under #12's rules.

- **The repository.** The test commits `fixtures/replica-node` without
  `replica.toml` and `hidden/` into a `file://` repository and asserts on
  the fetched tree, before any pod, that neither is there and that a
  test file is: the agent cannot copy the answer. `replica.toml` deeper
  down is another project's and passes.
- **Two builds.** `OnboardRepo` runs with the hand configuration
  (`Operator`), then without it (`Agent`, `ClaudeCodeBuilder` on the real
  API), on the real `Replica` (the pod adapter with the acceptance
  policy), `Git`, `BuildStore` (`FsStore`), and the two test adapters
  below; each `Replica` call is timed through a wrapper, so the block
  shows the pods per phase and the judge's share. The image store pins
  `support::AGENT_CATALOGUE`, the list the acceptance policy's catalogue
  is built from too (D15 b), and its dial records every registry
  connection, so the block prints each build's: none once each image
  was pulled (D15).
- **The per-file criterion by a check run.** A counted run's reports hold
  the planted blocks' cases in every repository test file, so its
  per-file counts say nothing about the repository's own tests, and
  Node's junit reporter writes no file for a case at all. The test runs
  one more baseline of each `Ready` configuration and each test file
  alone (`Selection::File`), each in a `Verify` pod of its own (a pod
  holds at most `max_live_copies` data copies), nothing planted, and
  compares the files with a passed case; "Accept when" reads them
  there.
- **`EgressProcess`**, the test adapter of D8's `Egress`: a
  `boneli-egress` process per session on a socket of its own, its log
  read on `close`. A connection is an `allowed` record, which the proxy
  writes before it resolves the name, so the contract's reserved
  `.example` hosts count without a tunnel; refused hosts are listed
  once. It passes D8's three clauses on the real proxy
  (`egress_process_passes_contract`, in `oci-acceptance`).
- **`SocketTally`**, the test adapter of D12's `Tally`: a listening Unix
  socket and a thread per session that polls the open connections, the
  listener and a wake-up end, reads the ready connections first and then
  accepts one connection per round, so a connection that ended frees its
  place before the next is taken; over the cap of 64 a connection is
  closed at once and the record marked incomplete. Lines follow D12's
  bounds. On `close` the backlog is drained and the open connections
  read for up to `TALLY_CLOSE_WAIT_MS`. The contract's
  `connections-are-bounded` holds 64 connections, writes one more and
  ends the held ones; a writer that does not wait can reach the backlog
  before the session accepted the earlier ones, so the test's writer
  waits until the session counted each connection
  (`SocketTally::accepted`). It passes D12's five clauses in every
  `cargo test` (40 of 40 in a loop); without the cap or the line bound
  it fails `connections-are-bounded` and `dropped-lines-make-it-
  incomplete`. The production adapters of both ports are #32's.
- **A scripted run first.** `agent::env_builder::scripted_fixture` runs
  the same rig with a scripted agent that proposes the hand
  configuration as its own under `node:test`, in `oci-acceptance` on
  both architectures, so the pods, the tally inside them, the templates,
  the judge and the adoption are checked before a paid run; it must end
  `Ready` on the first attempt, with no registry connection in the
  agent build. Measured on the dev host (x86_64, one run, after part 8):
  the operator build `Ready` in 36.2 s (prepare 30.1 s with `npm ci`),
  the agent build `Ready` on attempt 1 in 15.5 s, J1 to J7 holding, of
  which the two confirmations took 6.0 s and the plant pods 5.3 s (9
  observations); 6 pods (1 prepare, 4 `Agent`, 1 `Verify`), passed 5 to
  6 per run (the 6 an empty counted suite reported as a passed case,
  fixed in this part, D13 "A suite reported as a case"; with the fix
  every counted run passes 5 = the plain check run's, now asserted;
  one rerun on the dev host after the fix: `("node", 5, 5)`, 4 tally
  sessions, the counted runs' baseline 1,476 ms mean of 3 against 228 ms
  for the same configuration's plain baseline, 1.25 s more for 2 files
  in parallel, against D13's 0.9 · n / w = 0.9 s), adopted
  configuration 2,848 bytes. Registry connections:
  34 in the operator build, `postgres:17`'s first pull on a cold store
  (18 to `registry-1.docker.io`, 15 to its CDN, 1 to `auth.docker.io`),
  and 0 in the agent build (D15). Both check runs green with
  `test/db.test.js` 2 and `test/unit.test.js` 3 passed. Build logs 4,519
  bytes.
- **The playbook** comes from `BONELI_LIVE_ENV_PLAYBOOK_DIR`, `system.md`
  and `task.md`, each under the token file's rules (absolute, a regular
  file owned by the test's uid, mode 0600 or 0400), at most
  `MAX_TASK_BYTES` (131,071), UTF-8 and under `check_playbook`. Its
  version is `sha256-` and the first 16 hex digits of the SHA-256 of
  the system text, a NUL and the task: it names the texts in the block
  and the build log without a byte of them, and keeps the marker
  `[playbook env-builder-live <version>]` at 51 bytes, which every text
  must reach (`check_playbook`); 64 bits tell the operator's versions
  apart, nothing relies on them for integrity.
- **What it prints.** One block between marker lines: the settings, each
  build's outcome, attempts, cost and duration, each refused attempt's
  step or rule with its detail cut to 160 bytes, the pods per phase, the
  judge's last attempt, the export sizes, the egress and tally records,
  each job's turns and charge, the API connections and the build logs'
  size. Never a proposal, a question's text, a transcript, the token or
  a playbook text; a line, key or value (the 160-byte details and the
  suite names among them) that holds the token or any run of 32 bytes
  of a playbook text suppresses the block and fails the run, and a
  failure that holds one is withheld from the failure list, counted
  only (review run 1 of #276, finding 5: a line is at most a few hundred
  bytes, so whole texts alone never matched). 32 bytes are about five
  English words, shorter than a quoted instruction and longer than the
  printed lines' own literals a playbook may share (an allowed host
  such as `registry.npmjs.org:443` is 22 bytes, an image name 16, a
  rule or step name under 20); a longer shared literal fails the run
  without printing, and the operator reads its lines privately. The
  windows are taken of every form a printed line can give a text: the
  text itself and its `escape_ascii` form (the form a pod step's detail
  gives a command's output, `readback::tail`), each as it is, as `shown`
  escapes a detail (`char::escape_debug`) and as `{:?}` prints a string,
  and each escape applied twice, since the failure list prints a
  `shown` detail with `{:?}` (review runs 2 and 3, finding 1 each: a
  quote with an apostrophe, a quote, a backslash, a line break or a
  non-ASCII character at least every 31 bytes passed the raw windows).
  The raw texts behind the escaped ones (the build's error, a `Failed`
  outcome's detail, every refused attempt's step detail, suite and rule
  detail, the check runs' failures) are checked before escaping too.
  The windows are kept as 64-bit hashes; a collision withholds a line
  that holds no fragment, never the other way.
- **Soundness from the build, not a label.** The block's last
  `attempt.N` line and `accept` read whether the adopted attempt went
  through the judge from the build's events after its last proposal: a
  green trial, both confirmations green, a `PlantsFinished` whose
  observations `build_judge::judge` finds sound for the trial's suites
  (the inputs `Build::handle` gives it), and `Adopted`; and at least 4
  tally sessions closed in that attempt (the trial, two confirmations,
  P1), counted per attempt by a wrapper of the agent that counts the
  build's requests and a wrapper of the tally that keeps each closed
  session's attempt. An agent's `Ready` without them fails the run
  (review run 1, finding 4; review run 2, finding 2).
- **Where the logs go.** The build logs, which hold the agent's
  proposals, and the egress logs lie in a private directory outside the
  target directory (`XDG_RUNTIME_DIR`, else the temporary directory;
  mode 0700, a random name), removed on drop and so when the test
  panics; a killed run's directory goes with the next run of the same
  tag once its process is gone (review run 1, finding 6).

**The budget** (chosen, the plan's): model `sonnet`, `--max-turns 40`,
2 USD and 30 min per job; 16 attempts (D6) and 32 USD, 16 × 2 USD; a
duration of 30,000,000 ms, 16 × (30 min + 1 min of pods) + 3 min of
first pulls = 499 min, rounded up to 500. The fixture's pods took
seconds on the dev host (ADR-058 D9) and its pulls up to 165 s, so the
attempts and the cost end a build before the clock does.

**The `vitest` templates are not measured here.** The fixture's one
suite runs `node:test`, so the live run plants no vitest file. The
measurements D2, D7 and D12 left to this part for vitest (`--retry`,
`-u`, snapshots written without `CI`, the counted block) move to #15's
first rows, Cal.diy and Documenso, which run vitest; until then they
rest on vitest's documented behaviour, refused and never green when
they misreport.

**Measured**: three runs of `env_builder::fixture` on one host (the dev
host, Linux 7.3, x86_64), pin 2.1.332, model `sonnet`, playbook v0
(`sha256-ce71093c1b0870d5`, the operator's private playbook), all after
part 8: run 1 on commit 599d9ee3; run 2 on commit a0b1ca00, after review
run 1's fixes (D13 "A suite reported as a case", the like-for-like
counted cost, the leak guard on 32-byte runs, the soundness read from
the events); run 3 on commit 0ec273e6, after review run 2's fixes (the
domain judge rerun on the logged observations, tally sessions per
attempt, the escaped forms in the leak guard), so only run 3 ran the
current checks. Run 1 took 134.06 s in all, 49.6 s of it setup (the
`node:22` pull and the binary layer); run 2 175.24 s, 50.3 s of it
setup; run 3 150.72 s, 57.7 s of it setup. The pass counts and the
counted cost are measured like for like from run 2 on; run 1's are
counted before the fix. Three runs prove the chain on the fixture, not a rate: how often
the agent reaches `Ready` on real repositories is #15's to measure,
whose first rows are Cal.diy and Documenso by the agent.

| What | Run 1 (599d9ee3) | Run 2 (a0b1ca00, after the fix) | Run 3 (0ec273e6, the current checks) |
|------|------------------|---------------------------------|---------------------------------|
| Agent build outcome, attempts | `Ready` on attempt 1 of 16, origin `Agent`, J1 to J7 holding | the same; 9 plant observations, 4 tally sessions | the same; the line now from the judge rerun: "the judge sound on 9 plant observations, 4 tally sessions in the attempt" |
| Agent build cost, duration | 83,814 µUSD (0.26 % of the 32 USD budget); 31,369 ms by the build's clock, 31.4 s wall | 36,360 µUSD (0.11 %); 44,034 ms by the build's clock, 44.0 s wall | 35,320 µUSD (0.11 %); 34,302 ms by the build's clock, 34.3 s wall |
| Each environment job: turns, charge | one job: 5 turns, 83,814 µUSD charged (cost known), 15.9 s, exit 0, 0 permission denials, 2 refused calls recorded by the sandbox | one job: 5 turns, 36,360 µUSD charged (cost known), 21.1 s, exit 0, 0 permission denials, 2 refused calls | one job: 5 turns, 35,320 µUSD charged (cost known), 16.9 s, exit 0, 0 permission denials, 2 refused calls |
| Refused attempts by step or rule | none | none | none |
| Operator build outcome, wall time | `Ready` on its one attempt, 38.6 s wall (prepare with `npm ci` 32.6 s) | `Ready` on its one attempt, 44.2 s wall (prepare 38.1 s) | `Ready` on its one attempt, 40.6 s wall (prepare 33.5 s) |
| Judge cost of the adopted attempt (2 confirmations + plant pods) | 11.4 s: confirmations 6.2 s, plant pods P1 and P2 5.2 s (9 observations) | 18.6 s: confirmations 8.1 s, plant pods 10.4 s (9 observations) | 12.5 s: confirmations 6.7 s, plant pods 5.8 s (9 observations) |
| Pods opened per phase | agent build 6 (1 prepare, 4 `Agent`: the trial, two confirmations, P1; 1 `Verify`: P2); operator build 4 (1 prepare, 3 `Verify`) | the same | the same |
| Export sizes and time | agent build 9 exports, 7,201 to 15,470 bytes, 112,162 in all, 6 ms; operator build 6 of 5,601 bytes, 4 ms | agent build 9 exports, 7,201 to 15,426 bytes, 112,010 in all, 12 ms; operator build 6 of 5,601 bytes, 3 ms | agent build 9 exports, 7,201 to 15,437 bytes, 112,144 in all, 8 ms; operator build 6 of 5,601 bytes, 5 ms |
| Counted cases' cost per test file (D13's 0.9 s estimate) | not like for like: 1,377 ms per counted run against 271 ms per plain run of the hand configuration, another configuration | `agent.counted_cost`: 1,604 ms mean baseline of the 3 counted runs (both test files with their blocks, `Agent` pods) against 568 ms for the plain baseline of the same adopted configuration in its check run (`Verify` pod): 1,036 ms more for 2 files run in parallel, against D13's 0.9 · n / w = 0.9 s for n = 2 on w ≥ 2 workers. Limits: the pod kinds differ by the tally broker's socket, the plain side is one run, one host | `agent.counted_cost`: 1,463 ms against 314 ms, 1,149 ms more, with the same limits |
| Per-suite pass counts, adopted minimums vs the hand minimums (5) | 5 and 5, counted before the fix (a counted run could have raised it to 6) | the agent named its one suite `unit`; lowest and highest passed 5 and 5 (the operator build's `node` 5 and 5), so the lowest sum 5 meets the hand minimums' 5; the adopted minimum is max(1, floor(99 × 5 / 100)) = 4 (D6, derived, not printed) | `unit` 5 and 5 (the operator build's `node` 5 and 5); the lowest sum 5 meets the hand minimums' 5 |
| Files with a passed case, hand vs agent check run | both green with `test/db.test.js` 2 and `test/unit.test.js` 3 passed, each file run alone | the same | the same |
| Registry connections per build (D15: 0 after each image's first pull) | operator build 34, the cold first pull of `postgres:17` (18 to `registry-1.docker.io`, 15 to its download host, 1 to `auth.docker.io`); agent build 0 | the same: operator 34, agent 0 | the same: operator 34, agent 0 |
| API connections, refused hosts | 3 connections to `api.anthropic.com:443`, 0 refused | the same | the same |
| Adopted configuration, canonical form | 2,631 bytes | 2,718 bytes | 2,612 bytes |
| Build logs' size | 4,608 bytes for both builds | 4,610 bytes | 4,608 bytes |

Against "Accept when" every criterion holds in runs 2 and 3, after the
fix: the agent build is `Ready` within 16 attempts, both test files with
a passed case under the hand configuration have one under the agent's,
and the lowest sum is 5 ≥ 5. The adopted configurations are 2,631, 2,718
and 2,612 bytes in canonical form against the hand file's 3,402.

### D15. The file's own failure in a single test, and the catalogue pinned in the store (part 8)

The first local runs of part 9's live acceptance (#276) ended every one
of 16 scripted attempts refused at J5, though the fixture's own hand
configuration, proposed as an agent's, is sound; and its third run hit
Docker Hub's rate limit (`429`). Part 8 removes both causes. J1 to J7
and every rule of `build_judge` are unchanged.

**(a) Node's failure of the selected file in a single test.** Under
`node:test`, the P2 template's rejection makes Node's `junit` reporter
write the selected case `boneli plant unhandled` passed and, beside it,
a failed case named after the file (`test/boneli-plant.test.js`, no file
attribute), and exit 1: the shape of D7's table for `node --test` on P2,
also under the name filter (the table's new row). ADR-058 D7's
single-test rule took every unselected case only when skipped, so
`verdict::single` refused the report as `Selection`; `plant_run` made
that `PlantRun::Refused`, and J5 reads a refused run as unsound, which
is right, since a refused run shows nothing. P2's baseline (J4) and its
`File` run passed, because `verdict::file` already admits a failed case
named after the file (ADR-065, D1).

This decision amends ADR-058 D7's single-test rule: an unselected case
is also taken when it is of the selected file (Node's no-file rule
included), named after the file (`file_level`, ADR-065 D1, unchanged)
and failed or errored: the runner's own failure of the selected file.
Every other unselected case is still taken only when skipped, at least
one selected case is still required (a file case alone is `Selection`,
"holds no case of it"), and a case with no file under a selected file
with a glob character is still `Selection`. Green is exit 0 and every
selected case passed **and no case of the report failed or errored**.
That last term changes no verdict that existed before, since every
unselected case used to be skipped; it keeps the newly taken reports not
green, also under exit 0. So no report goes from not green to green or
back: the only reports whose result changes were `Selection` and are now
reports that are not green, which J5's P2 rule reads as surfaced.
`single_green_set_unchanged` pins it over 4 selected outcomes (passed,
failed, errored, skipped) × 9 neighbours (none; a skipped, passed or
failed neighbour; a file case passed, failed, errored or skipped;
another file's failed case) × 3 exits (0, the failure code 1, 2) = 108
Node reports against the old rule kept in the test: green is equal in
all 108, the result changes in exactly the 4 × 2 × 3 = 24 whose file
case failed or errored, and the other 84 are identical. `verdict::file`,
the only selection #17's reproduction and fix gates use, is untouched,
and a single command that ignores its name pattern still runs the
file's other cases and stays `Selection`, so J5 still refuses it. The
contract clause `single-file-failure-is-not-green` (sub-checks
`reported` and `not-green`, one mutant each) holds both adapters to it:
150 clauses and 194 mutant cases after this part (149 and 192 before,
D13).

vitest is not touched: vitest 3.2.7 passes the case and adds no failed
case for it (ADR-058 D7's table), and vitest 4.1.8 in pods on both legs
exits 1 with every case passed (ADR-071 D3's probe), which `agree`
already makes `NoReport`; vitest writes a failed case named after the
file only for a file that does not load, and that report holds no
selected case, so it stays `Selection`. The vitest P2 template under
`-t` in a pod is unmeasured until #15's first rows (D14).

Rejected:
- **Any extra failed case makes a single test not green.** It also turns
  a whole-file or other-file run whose neighbour failed into a single
  test that looks failed, which loses D7's statement that a case run
  outside the selection means the selection is broken, and nothing
  measured needs it.
- **J5 reads the refusal.** The port's `Selection` carries only a
  string, so J5 would parse a detail or the port error would carry a
  report; and it breaks D7's rule that a refused run satisfies no rule.

Risk: the admitted case can come from another file whose name ends in
`/` and the selected path, the forms `file_level` shares with `File`
(narrowing them would change the fix gate). Its only effect is "not
green", so J5's P1 rules refuse it; for J5's P2 rule a configuration
would have to hide unhandled errors in `single` only, ignore its file
argument and have such a file fail only there, a form of the residual D7
already names, the recognition of planted cases.

**(b) The operator's catalogue pinned in the image store.** Every
attempt that reaches the plants makes 6 `pull_all` calls: `prepare`,
`open` for the trial, for runs 2 and 3, and for P1 and P2, which matches
#276's 96 pods over 16 attempts. With two images that is 12 agent
pulls, and ADR-032 S6 fetches the named document from the named
repository on every agent pull, warm or cold. The counts on Docker Hub,
derived from ADR-032 S6 (a warm agent pull is 3 requests, 1 of them a
manifest request), ADR-009 D13 (a cold pull of one image is 2 manifest
requests, index and platform manifest) and its anonymous limit of 100
manifest requests per hour:

| | before | after |
| --- | --- | --- |
| attempt that reaches the plants (12 agent pulls), warm store | 12 manifest requests (36 requests) | 0 |
| attempt refused at the trial (2 `pull_all`, 4 pulls) | 4 | 0 |
| 16-attempt agent build, warm store | 12 × 16 = 192 manifest requests (576 requests) | 0 |
| the same, cold store | 192 + 2 = 194 (the first pull of each image is cold: 2 instead of 1) | 2 × 2 = 4, then 0 |
| operator build (4 `pull_all` × 2 = 8 operator pulls) | 0 | 0 |
| image trimmed since its last pull (ADR-025) | + 1 cold pull = 2 | 2 |

A build crossed the limit during attempt 9 (12 × 8 = 96 < 100 ≤ 12 × 9 =
108); a scripted build needs no model time, so its attempts fall within
one hour. That these counts caused #276's `429` is inferred, not
measured. After this part a build's count no longer depends on its
number of attempts or pods.

The operator's catalogue pairs (D2) become store pins:
`SignaturePolicy::with_agent_pins` takes `AgentPin { registry,
repository, digest }`; the repository and digest are read by ADR-009
D9's grammar with nothing normalized (`node` is not `library/node`), and
a blank registry, a malformed repository or digest and a repeated triple
are `InvalidPolicy`; `OciImageStore::open` refuses a pin of a registry it
does not pull from, as it refuses an exemption. An agent's reference to
exactly a pinned registry, repository and digest resolves through the
kept documents the way the operator's does, so its warm pull makes no
request (`pinned_agent_pull_warm_makes_no_request`), and a cold one sends
today's requests byte for byte (`pinned_agent_pull_cold_requests_unchanged`).
`decide` does not read pins: S2 and S3 decide admission exactly as
before, the exemption is still reported (S5, D1) and the origin stays
`Agent` (S1). `open` still pulls every image again and requires
`prepare`'s root filesystems and exemptions (ADR-058, D9, unchanged).

Why it is sound: S6 exists because the store keeps documents by digest,
so a warm store could serve `library/node@D` from a `D` that came from
another repository. A catalogue pair is the operator's own statement
that repository R holds digest D, and the operator's own reference to
R@D is served warm with no request on exactly that statement (ADR-009,
D8). A pin extends that trust to the agent's identical pair and nothing
more: a pinned pull still needs S2's `Required` rule or an exemption and
is checked as before (`pin_admits_nothing`,
`pinned_required_agent_pull_warm_makes_no_request`); a cold pinned pull
still fetches D from R; a kept document that no longer hashes to its
digest is removed and fetched from R
(`pinned_pull_refetches_a_corrupted_document`); and any other
repository, digest or registry keeps S6 (`pin_covers_only_its_digest`,
`pin_never_serves_another_repository`). It holds across builds for the
same reason it holds within one: pins are configuration, not state, so
unlike S6's rejected provenance record next to each document there is
no file on disk, no sweep, no eviction or lock rule and no cap.

**The main risk: a pinned agent image is trusted like the operator's
own reference.** A wrong digest in the catalogue is served warm, a
takedown of the image goes unnoticed while it is warm, and during a
registry outage a pinned agent image still pulls warm, as an operator's
does. For pinned pairs only, this replaces ADR-032's "fails closed"
behaviour of a warm agent pull. Mitigations: a pin never admits, a cold
pull still asks the named repository, and an unpinned agent reference
keeps S6's request.

The two images are 1,156,002,816 + 478,661,120 = 1,634,663,936 bytes
uncompressed (ADR-009 Context, amd64), 7.6 % of the default cache
budget of 21,488,017,408 bytes (ADR-025), so an eviction between
attempts needs other images to fill the store first; an image trimmed
since its last pull costs one cold pull, as before.

The store's pins and the loader's catalogue come from one operator list.
In the acceptance both are built from `support::AGENT_CATALOGUE`; in
production #32's root builds both from the operator's configuration. A
drift is fail-safe: a catalogue pair without a pin costs S6's manifest
request per pull, and a pin without a catalogue pair is refused by the
loader before any agent configuration names it.

Rejected: **`ReplicaPods` reuses `prepare`'s pulls without pulling
again.** It drops ADR-058 D9's pull at `open`, and each attempt's
`prepare` would still cost one manifest request per image: 2 × 16 = 32
per build.

## Consequences

- An agent's configuration can name an exempted image; the exemption is
  on the report of every `prepare` that pulled it. The build log record
  lands with the use case (D9).
- The operator keeps a digest catalogue, the egress list and the maxima.
  The default refuses every agent configuration.
- Cal.diy's hand configuration without its two exclusion lines and the
  node fixture's both pass the agent rules as an agent's under the
  acceptance policy (the fixture's and Cal.diy's two images, the union of
  the hand configurations' egress, Cal.diy's largest limits and bounds),
  so the rules leave room for both. The committed `replicas/cal-diy.toml`
  is refused as an agent's, naming its exclusion.
- **Negative:** a change of the store's exemption policy between
  `prepare` and `open` makes every later `open` of that layer fail until
  it is prepared again.
- **Negative:** a repository whose image the catalogue lacks can be
  reproduced only as a question that names the image (D9).
- The judge can run one suite, plant files and read the workspace back
  through the port; the runner, not the agent, writes the minimums and
  the egress of the configuration it keeps.
- **Negative:** the adopted configuration is in canonical form and keeps
  no comment of the agent's text; the build log keeps the agent's
  proposal as it was written (D10).
- Build logs survive the runner: `FsStore` keeps them under the run
  logs' rules, so a build is replayable after a restart as a run is
  (D10).
- Every event the builder makes fits the log: its lists and texts are
  bounded before the build sees them, what a sound configuration can
  reach is refused with feedback, and an event that still does not fit
  is `BuildEnvironmentError::Unwritable`, never a store failure (D10).
- **Negative:** the log keeps the first 64 refused hosts, 6 pairs and 2
  suite names of a planted run and 9 KiB of its detail; the rest is in
  the egress log or gone, and J6's detail names the kept count (D10).
- The build is replayable from its log like a run, and every refusal goes
  back to the agent with the rule or step, the suite and the refused
  hosts.
- **Negative:** a flake that fails one run in ten passes the three runs
  of J1 in 72.9 % of builds ((0.9)^3), and #17's gates then see an
  inconclusive baseline later, which fails closed but costs a run. The
  other side: Cal.diy's `reschedule.test.ts` failed 1 of 41 x86_64 runner
  runs (ADR-071) and an agent may not exclude it, so it turns at least
  one of three runs red in 1 − (40/41)^3 = 7.1 % of builds: a refused
  attempt, never a false green.
- **Negative:** a configuration written to dodge the judge is not caught:
  one that recognizes the planted files (by name, or as untracked in
  `git status`) or their tally socket, or moves a named test away for
  the run and puts it back. A rerun is counted in P1 and in every
  counted run (D13), in a new process by name too, except a rerun of
  files no default discovery finds (D13, residual 3, below); a retry
  inside the test's own process keyed on a repository test's name, a
  nesting, a kind or a duration no counted case has is not, and stays
  visible in the adopted command (D13, residual 2).
  Variables and ignored files the repository's own tests read can switch
  repository-specific assertions off, with the power the repository's own
  CI has (Cal.diy's `CI` changes 4 things, ADR-058 D10). The builder job
  and the later debug jobs share no channel (fresh pods, no resume,
  ADR-053 D1), and the adopted configuration keeps origin `Agent`.
- **Negative:** coverage is not judged: a sound configuration that runs
  fewer test files is `Ready`, with its per-suite counts in the record.
  #15 measures coverage against the hand configurations. Neither are an
  agent's `runner_paths` (ADR-065): a file its runner loads that the list
  leaves out is not kept out of a fix by #17's gates.
- **Negative:** integrity A is strict: a repository whose setup writes a
  file that is not ignored is refused (Cal.diy's diff after setup was
  empty, ADR-058 D10).
- **Negative:** the `vitest` templates are not yet run in a pod, and
  their flaky and snapshot cases rest on vitest's documented `--retry`
  and snapshot behaviour; the fixture runs `node:test` only, so #15's
  first rows, Cal.diy and Documenso, measure both (D14). A template
  that misreports makes a build end refused, never a false green,
  because every rule asks for a planted failure to show. ADR-078 D2 runs
  them in pods: the vitest rows on Cal.diy and Documenso in
  `replica-acceptance`.
- **Negative:** a retry or a snapshot update scoped so that it skips the
  plant file (a vitest project whose glob leaves `boneli-plant*` out, a
  snapshot path resolver that names it) is a configuration that
  recognizes the plants by name, the limit above. Since part 5 the
  counted cases are in the repository's own test files (D13), so a scope
  by file, directory or suffix covers them wherever it covers those
  tests.
- **Negative:** a directory whose ignore rules cover the token's mark
  (`*.seen`, `boneli-plant*`) makes every P1 and counted run planted
  there refused for its missing mark, since the real `Git::diff` does
  not see ignored files (D9). The runner chooses the directories (D13),
  so a repository that ignores such a pattern beside its tests cannot be
  built by an agent; the refusal names the mark to the operator, and it
  is never a false green.
- **Negative:** a pod that does not close or a layer that is not
  released voids the runs it held (D9), so a runner whose pods fail to
  close cannot end a build `Ready` however sound the configuration is.
  A layer the build could not release is reported in
  `BuildReport::cleanup`, not retried.
- **Negative:** pod P1 and an `Agent` build's counted runs are `Agent`
  pods, the pods of a build with a broker (D12, D13). A runner without a
  tally cannot judge: #32 wires one.
- **Negative:** an execution cut off before the planted cases report is
  not counted (D12), so a retry keyed on a time limit can still hide a
  repository test that failed in the cut execution.
- **Negative:** a retry inside a test's own process keyed on a
  repository test's name (which the agent can read in the source, no
  earlier feedback needed), on nesting, or on a kind or a duration no
  counted case has reruns no counted case and is not counted (D13,
  residual 2, measured): such a configuration can end `Ready` while it
  hides a racy repository test, with the retry in its adopted command.
  A rerun in a new process (of files, of tests by name, of the whole
  command), a rerun of every one-off failure by name, and a rerun of
  tests by a failure kind or a duration up to 400 ms are refused (D13,
  measured), except a rerun of files that the runners' default discovery
  does not find, below.
- **Negative:** a command that runs test files by a glob of its own
  beyond Node's or vitest's default discovery (`node --test
  'spec/**/*.js'`), files the configuration does not route, can rerun
  such a file in a new process without a counted case in it, so the
  rerun is not counted and can hide a racy test there: a false-green
  path (D13, residual 3). Node's default discovery is mirrored exactly,
  `.ts` forms and `test/**` included, so a repository whose tests all
  sit where it looks has none.
- **Negative:** some repositories cannot be built by an agent, a
  refusal, never a false green (D13, residuals 4 and 5): one whose tests
  import a helper under `test/` (Node's default names make it a test
  file, which the import doubles or marks `imported`) until the helper
  moves or the names change; and a run of more than 32 test files at
  once, which reaches D12's 64 tally connections and leaves the record
  incomplete. Two more configurations refuse: one that runs the tests
  from a build output (`dist`), whose files carry no block, so its suite
  has no counted case; and one whose setup or prepare step type-checks
  the test files, which may fail on the block, plain JavaScript in a
  `.ts` file.
- **Negative:** every counted run carries its cases in every test file,
  up to 512, which add about 0.9 s to each file's first execution: about
  100 s of suite time per run for Cal.diy's 451 files, three runs per
  attempt, derived from measured per-file times, not measured on the
  replica (D13). A repository with more than 512 test files by its
  runners' default names cannot be built by an agent.
- **Negative:** D2 constrains no command, argument or variable. Until the
  judge (D7) runs, an agent configuration whose flags hide a failure
  passes the loader; the use case that runs the judge is the only caller
  that wraps agent bytes as `Agent` (D9), and no code does so before it.
- A single test under `node:test` whose file leaves an unhandled error is
  a report that is not green, so J5 holds for Node's shape; no green
  verdict of `verdict::single` changed, over the 108 reports of D15 (a).
- A build's registry requests no longer grow with its attempts and pods:
  0 on a warm store, 4 manifest requests on a cold one for the two
  images (D15 b).
- **Negative:** a pinned agent image is trusted like the operator's own
  reference: a wrong catalogue digest is served warm, a takedown goes
  unnoticed while the image is warm, and a pinned image pulls warm
  during a registry outage. ADR-032's fail-closed warm agent pull holds
  for unpinned references only (D15 b).

## Alternatives considered

- **Keep refusing exempted images (ADR-058, D9).** Rejected: the measured
  first stack is admitted only by the `library/` exemption, so no agent
  configuration of a measured repository could be prepared.
- **Return the exemptions only on success.** Rejected: an image whose
  step later failed still ran; S5 is about the run, not the layer.
- **An allowlist of programs, flags and variables for agent commands.**
  Rejected: Cal.diy's own hand configuration would fail it (its `single`
  is a `/bin/sh -c` script, and its suites set `CI`, `NODE_OPTIONS`, `TZ`
  and `VITEST_MODE`), the flags such a list names differ between the two
  vitest versions ADR-058 measured (3.2.7 and 4.1.8), and a setup step
  can rewrite the runner whatever its flags are. The judge (D7) checks
  what a configuration does instead of what it says.
- **Agent-declared exclusions with evidence.** Rejected for now: the
  evidence is a flake rate over many runs, which the operator gathers
  (ADR-071 measured 1 failure in 41 runner runs); an agent cannot.
- **Resolve tags to digests for the agent.** Rejected: it needs registry
  access on the agent's behalf and still pins whatever the agent chose;
  the operator's catalogue replaces it.
- **The judge as one rule list over a run's report, without planted
  files.** Rejected: a report the configuration's own command writes is
  what is being judged, so only a known answer inside it tells a hidden
  failure from a clean run.
- **One plant pod with all three cases.** Rejected: the unhandled case
  turns the whole run not green, so the failing case's report would no
  longer show whether failures surface.
- **A fifth method on `Agent` for the environment job.** Rejected: it
  would change ADR-053 D1's port of four jobs and tie the builder to the
  debugging agent's model and budget.
- **The judge's minimum from the trial alone.** Rejected: the lowest of
  three runs is what every later baseline has to reach; the trial's
  count alone sets a minimum a slower run misses.
- **Any extra failed case makes a single test not green, or J5 reads the
  port's refusal.** Rejected in D15 (a): the first blurs D7's "a case run
  outside the selection means the selection is broken", the second
  parses a detail string and lets a refused run satisfy a rule.
- **`open` reuses `prepare`'s pulls.** Rejected in D15 (b): it drops
  ADR-058 D9's pull at `open` and still costs one manifest request per
  image per attempt.

## Accept when

PR 9 of #14 has run the live acceptance on the fixture by hand: the
`Agent` build is `Ready` within 16 attempts, every test file with a
passed case under the hand configuration has one under the agent's, and
the sum of the agent configuration's lowest per-suite pass counts is at
least the hand configuration's sum of minimums, 5. Each later part adds
its decisions here before then. Part 8's two checks are green in
`oci-acceptance` on x86_64 and arm64: the single command on the P2 case
in `node_fixture_end_to_end` gives a report that is not green with the
case passed and one failed case named after the file (D15 a), and the
second pull of each pinned image in `node_and_postgres_run_in_sandbox`
opens no connection (D15 b).
