# ADR-114: The debug command

- Status: accepted
- Date: 2026-12-21

#338. `boneli debug` runs one ticket end to end on a replica: seal the
agent's binary, fetch the repository at the base, prepare, check the base,
then `DebugTicket` (ADR-002) on the real ports, ending in a pull request
or in triage questions. The issue lands in four parts. Part 1 added the
library pieces (`ReplicaVerifier::check_base`, `boneli_app::previous_run`,
`boneli_store_fs::MAX_PATCH_FILES`). This ADR is proposed with part 2,
which adds the configuration a debug run reads and makes `boneli check`
read the GitHub App's key. Part 3 adds the command and the decisions it
makes (D2 to D4 and D7 to D10; the keys' decisions kept their numbers);
part 4 adds the host tests and the live run, and accepts this ADR.

## Context

A debug run spends money before it knows whether it can deliver: four
agent jobs (triage, reproduction, root cause, fix) are charged before the
fix gate decides. Two things bound what a run may do, and both are run
input that ADR-002 and ADR-013 left to the composition root:

- the **budget** (ADR-002): a cost in micro-USD and a duration in
  milliseconds, each summed over the run's jobs, with the run stopped at
  the first job that crosses either;
- the **patch limits** (ADR-013 D3): the most files, lines and bytes a
  fix may change.

A run that delivers also needs a forge: the GitHub App of ADR-014, its
key, the one repository its tokens are scoped to, and the commit identity.
`boneli run` (ADR-106) needed none of these, so the configuration file of
ADR-093 has no key for them.

What goes wrong is lopsided in the same way as for the image policy
(ADR-110): a key that is too small stops a run and is seen at once; a key
that is too large, or a default nobody chose, spends money or lets
through a fix nobody can review. And a key file that a run would refuse
is only found when the run starts, after the binary is sealed and the
replica prepared, unless something reads it earlier.

## Decision

**D1: Two new tables, `[debug]` and `[forge.github]`, each value through
the library's own rule, every problem named by its key.**

The keys are in [`docs/cli.md`](../cli.md), "The configuration file".
They are read by the file's one collector (ADR-093 D4), which reports
every problem of the file at once, names the key and never echoes the
value: a repository name or a key path is the operator's own, and a log
travels further than the file.

- `[debug.budget]`: `cost_micro_usd` and `duration_ms`, both required in
  `[debug]`, each an integer from 1 to 9,223,372,036,854,775,807 (the
  largest TOML integer, ADR-011). No default (D6).
- `[debug.patch]`: `max_changed_files`, `max_changed_lines`,
  `max_changed_bytes`, each optional with the patch policy's own default
  (D5).
- `[forge.github]`, optional as a whole; a debug run that is not a dry
  run refuses to start without it (part 3). Every key but one is
  required, because each is a fact about the operator's App that the
  program cannot guess:
  - `client_id` through `ClientId::parse`, `installation_id` as a
    `NonZeroU64` (GitHub numbers installations from 1);
  - `key_file` as an absolute path under the file's path rules; its
    content is read by `boneli check` and by each run under the rules of
    secret files (ADR-106 D4);
  - `repository` through `GitHubRepository::parse`, `owner/name`;
  - `commit_name` and `commit_email` through `CommitInfo::new`, the rule
    `GitHubForge::new` holds them to. Each is checked beside a value that
    passes, so a problem names its own key;
  - `base_branch`, the one optional key, through `base_branch_problem`.
    Without it the forge reads the repository's default branch, once per
    run since part 3 (D3), which is the right answer for every
    repository whose fixes go to its default branch.
- Another forge's table (`[forge.gitlab]`), an unknown key and a value of
  the wrong type are refused, naming the key, as everywhere in the file.
  `github` is a table of its own under `[forge]` so that a second forge
  is a second table, not a rename.

**`boneli check` reads the App key.** With `[forge.github]`, `check`
opens the App (`App::open`), which reads the key under the rules of
secret files and parses it, and nothing else: no JWT is signed, no token
is asked for, no connection is made. A refused key ends `check` with 2
and a `config.error` naming `forge.github.key_file`, before the store
root is checked or anything is made. This is the step that finds a key
of mode 0644, a symlink or a file without a key on the host before a
paid run. A wrong client id or installation is not found here: only
GitHub can say, and asking it would make `check` need the network and
mint a token with `contents: write` (ADR-014 D5) for nothing. The first
fetch of a run mints the token, so those are found before any agent job
(part 3).

**D2: The stages, one egress session and one set of job pods per job,
and cleanup on every path.**

`boneli debug --config <file> --replica <file> --ticket <file> --base
<sha> [--previous <run>] [--dry-run]` runs, in this order:

1. **seal**, **fetch**, **prepare**: as `boneli run` (ADR-106 D1), on the
   same code, now shared (`stages.rs`), with one change: the tree fetched
   and prepared is the one at `--base`, not the replica's
   `[repository] commit` (D3).
2. **base**: the base check (D3).
3. **debug**: `DebugTicket` (ADR-002, ADR-004) on the real ports. Each of
   the four agent calls runs inside an egress session of its own on
   `egress::agent_allowlist()`, with job pods of its own on the prepared
   layer (ADR-098), and an agent built for that session's socket. The
   session ends when the call returns, and never under a live pod: the
   pods the adapter left open are closed first.
4. **cleanup**, on every path: job pods still open are closed, the
   prepared and the binary's layers are released and the git root is
   removed; then the summary is stored (D7).

A job fails closed when what it ran on cannot be accounted for, and keeps
whatever charge and transcript it had, so the budget counts what was
paid: a session that does not open is a failure with no charge and
`Transcript::NotRun` (no model ran); a job pod whose open failed is the
cause of whatever the job gave, with the open's origin (ADR-087); a pod
the adapter left open, and an egress log that is not whole for a job
that answered, fail the job as the host's. The run never acts on an
answer whose connections are unrecorded.

The base check and the stages before it are no job of the run (ADR-002
D3): they spend no provider budget and their time is outside
`duration_ms` (D6). A failure names its stage (`seal`, `fetch`,
`prepare`, `base`, `debug`) and its origin; `DebugTicketError`s are the
runner's (the previous run is checked before anything is made, below),
so `host`.
`DebugTicket` records a `JobFailed` without an origin, so the CLI notes
the origin of the last failed job or gate call and reports it beside the
outcome. A failure the adapter gave without an origin is `host`: ADR-087
counts the adapter as the host and fails closed to it where the side
cannot be told (D2), and the Claude Code adapter names no origin even for
its own host steps (the fetch of the base, an exec the sandbox refused).
This amends ADR-106 D1 for `boneli run` too, whose job without a report
was `agent`, so the two commands report the same failure alike; the
`agent` value is gone.

`--previous` is checked before anything is made, against the same store
the run will append to (`boneli_app::previous_run`): unknown, not ending
with triage questions, about another ticket key, or not replaying, each
is a `previous.error` with its reason and exit 2.

**D3: The base check always runs, on `--base`, before any paid job.**

Before any stage the forge says whether the branch its pull requests go
into (`forge.github.base_branch`, else the repository's default branch)
contains `--base` (`Forge::contains_base`). A pull request on any other
commit would also carry every commit between that branch and the base:
the title, the body and the closing reference would present all of them
as the verified fix although no gate and no patch limit judged them, and
merging it would merge them (ADR-014's own Consequences state this for a
base outside the branch's history). A base the branch does not contain,
and a forge that cannot tell, are each a `base.error` naming the base,
and the run ends with 2 before anything is fetched or paid. The port
gained the method for it, with the contract clause `base-containment` (a
commit on the branch is `true`, one off it `false`, a failure never
`true`) and its mutant (invariant 7). `GitHubForge` asks GitHub's
comparison of the branch with the commit, `GET
/repos/{o}/{r}/compare/refs/heads/{branch}...{sha}?per_page=1`, a sixth
endpoint beside ADR-014 D7's five. The branch is named in full: git
resolves a bare name to a tag before a branch, so a tag of the same name
could otherwise answer for the branch the pull request goes into. `ahead_by` counts the commits of the base the
branch lacks, so 0 is contained, and `status` must agree (`identical` or
`behind` with 0, `ahead` or `diverged` with more), any other answer is
unusable. The forge reads the default branch once and keeps it, so a
default branch switched during the run does not move the pull request to
a branch the base was never compared with; and `open_pull_request`
compares again on that branch after the push and right before the
create, creating nothing unless the base is still contained, so a branch
force-pushed during the run is caught where it matters. That second
comparison costs one GET per pull request, and a refusal leaves the
pushed `boneli/` branch for a human to delete. The in-memory forge of a
dry run contains every commit, since its pull request goes nowhere, so a
dry run does not check this. A failed comparison is no refusal of the
base itself but is still exit 2: no stage ran.

After the prepare, the verifier's `check_base` (part 1) runs the fix
gate's pod B alone on the base: the baseline, the excluded files, the
declared code checks and the base links. A base it finds red ends the
run at stage `base` as the workload's, before any agent job, so with no
run log and nothing charged: on a red base no fix can pass the gate
(ADR-065), so every job would be paid for nothing. It has no opt-out
(operator at STOP 1): a red base is not a state a fix gate can judge.

`--base` may be any commit that the target branch contains (STOP 1
allowed any commit of the repository; review narrowed it to the branch,
above): the ticket's bug is in some commit, which need not be the one the
replica was written for. The replica's `[repository] commit` is reported beside it and used
for nothing else; the base check is what says whether the replica
carries that commit. The commands of the declared code checks are read
from the prepared layer here too, for the report (D7).

**D4: One repository value, credentials for the forge's URL only.**

The replica's `[repository] url` is the one value the request, every
job's agent, the verifier, the git credentials and the forge use. With
`[forge.github]` it must be exactly the forge repository's git URL,
`https://github.com/<owner>/<name>.git`, byte for byte, or the run is
refused before anything is made (exit 2); a dry run with the table is
held to the same rule, so it proves the live configuration. A second
spelling would be a repository the credentials do not answer for, or
one the push goes to while the fetch read another.

The git adapter gets credentials (`TokenCredentials`) that answer only
for that URL, with an installation token minted when git asks; every
other URL gets none. The token is minted at the run's first request to
GitHub, the base's comparison (D3), so a wrong App id or installation is
found before any stage. The App's key is read before anything is made.
There is no network probe per debug run (STOP 1): the comparison and the
fetch are requests the run needs anyway. A run that is not dry needs
`[forge.github]`.

Neither refusal of this decision writes a value into the log (D1): the
repository rule names the two keys and the form
`https://github.com/<owner>/<name>.git`, not the forge's repository nor
the replica's URL, and a refused App key is a `config.error` whose
`file` is the configuration file and whose error names
`forge.github.key_file` and the reason, as `boneli check` logs it, not
the key's path.

**D5: The patch limits default to the policy's own, and the file limit is
capped at 324.**

- Each key, when absent, is `PatchLimits::DEFAULT`: 25 files, 1,000
  lines, 42,000 bytes. That default is ADR-013 D3's 97th percentile of
  769 human fixes in the first stack's repositories, the only measured
  distribution of fix sizes there is. The CLI knows nothing about a
  customer's fixes that would justify another value, and a larger one
  lets through diffs a human cannot review line by line before merging
  (ADR-013 D3). An operator with their own measurement sets the keys.
- `max_changed_lines` and `max_changed_bytes` run from 1 to
  4,294,967,295, the range of the `NonZeroU32` the policy holds them in.
  0 would refuse every fix.
- `max_changed_files` runs from 1 to `MAX_PATCH_FILES`, 324. A refused
  `PatchChecked` event names 17 values for the event and the size
  violation plus at most 202 per changed file (ADR-081 D5), and one log
  line holds at most `MAX_VALUES`, 65,536 values (ADR-023). So 324 files
  are 17 + 202 × 324 = 65,465 values and fit, and 325 are 65,667 and do
  not: a verdict on 325 files could not be appended, and the run would
  stop on a store error after the fix job was paid for. With the cap, a
  limit the store cannot record is refused when the file is read.

**D6: The budget has no default, and both keys are required.**

The budget is what the operator agrees to pay and wait for, so a value
the program chose would be a value nobody chose.

- **Duration.** It must fit Σ (the four jobs' `wall_ms` + the agent pod's
  open) + the reproduction gate + the fix gate, or a run that would have
  passed stops on time. The jobs' `wall_ms` are the operator's own
  (`agent.claude_code.limits`), and they dominate the sum. Worked values,
  derived from cited records, not measured as a whole run:
  - **Cal.diy**, with the job limits of `docs/cli.md`'s example (600,000
    + 3 × 1,800,000 ms = 6,000 s): the agent pod's open at most 60.8 s
    (ADR-065 D8, an agent pod being a replica pod, ADR-098), the
    reproduction gate's one pod 60.8 + 1.5 (its run) + 0.15 (its copy) +
    0.3 (its close) s from the same step times + 0.63 s (the open-time
    check, ADR-089) = 63.38, so 63.4 s, and the fix gate 1,248.9 s
    (ADR-075 D5) + 64.4 s (pod D, ADR-108 D4) + 6 × 196.1 = 1,176.6 s
    (the per-fix probe's pods at their cap, ADR-084 D3 and ADR-091 D5)
    + 16.8 s (the importer scan, ADR-091 Record) = 2,506.7 s. In all
    6,000 + 4 × 60.8 + 63.4 + 2,506.7 = 8,813.3 s, so `duration_ms`
    8,813,300 or more.
  - **Twenty**, the same job limits: an open at most 62.6 s (ADR-077 D6),
    the reproduction pod 62.6 + 2.6 + 0.4 = 65.6 s (its open, its run and
    its close, ADR-096), the fix gate 1,401.8 s (ADR-077 D6) + 263.8 s
    (the code checks in pods B and F) + 6 × 197.9 s (the per-fix probe's
    pods at their cap) = 2,853.0 s (ADR-102, Consequences; pod D not
    measured there). In
    all 6,000 + 4 × 62.6 + 65.6 + 2,853.0 = 9,169.0 s.
  - The base check (part 3) and the stages before it are no job of the
    run (ADR-002 D3), so they are outside the duration.
  - An overrun at a passing fix gate still delivers (ADR-002), so a
    duration that is a little short costs nothing when it is crossed at
    the gate; it wastes money only when it is crossed earlier.
- **Cost.** The run stops at the first job that crosses the budget, so
  the most it spends is the budget plus one job's cap
  (`max_job_cost_micro_usd`), plus what claude charges in the one turn in
  which it passes that cap (ADR-106): at 1,000,000 and 250,000 µUSD,
  1,250,000 µUSD and that turn. The live triage jobs on Documenso charged
  8,366 to 12,355 µUSD each (ADR-106 Record), so a default sized for them
  would stop a larger repository's run after the money was spent on its
  first jobs, and one sized for the largest would let a small run spend
  far more than it needs.
- **Both required.** With either left out, the run would have one
  dimension unbounded. The domain refuses a zero in either (`Run::new`),
  so 1 is the least.

**D7: The summary: what the run did and where its evidence is, no
secret and no ticket text.**

A debug run stores one JSON object (`format` 1, `kind` `"debug"`) in the
run store and prints one line: `ok` or `failed`, the run, the outcome,
the summary's reference and the store's root, escaped as the log
escapes paths, so every reference the summary names resolves in a store
the line names (ADR-069 D3). The summary holds the outcome (with the pull
request, the comment, the gate failure, the overrun or the job's detail
and origin), every reference the forge returned (`forge`: the call,
`pull_request` or `questions`, and the reference, kept as the forge
returns it and logged at once as `forge.reference`), the first failure with its stage and origin, the cleanup
problems, the repository, the base and the replica's commit, the
previous run, the budget and what was spent, the patch limits, the base
check, the gates as the stored run log has them (what is reported is
what replays), the declared code checks with who declared them (the
operator or an agent, ADR-080 D9), their commands and configuration
paths, the egress logs (the prepare's and one per job), the adapter's
record of each job, the run's transcripts, the prepare's exemptions and
the layers' disk before and after the release. It holds no token, no
transcript text and no ticket text: the ticket is in the run log, and a
transcript is a reference. The line says `ok` exactly when the exit code
is 0 (D9), so a summary the store refused prints `failed`. After the
outcome the line names each forge reference (`pull_request <ref>`,
`questions <ref>`): a pull request that exists is named even when the run
log could not record it (the append after the forge's answer failed, so
the outcome is unknown) and even when the summary was not stored, so the
operator sees it before rerunning and opening a second one.

**D8: `--dry-run`: the memory forge, no App, no token.**

A dry run opens its pull request or posts its questions on the
in-memory forge, so nothing is pushed and nothing is posted. It opens no
App and mints no token, and its git adapter has no credentials, so it
reaches public and `file://` repositories only. It needs no
`[forge.github]` (STOP 1); with one, D4's repository rule applies. The
summary says `dry_run`, and its pull request reference is the memory
forge's. `boneli case build` has no such switch (ADR-119 D2): it touches
no forge at all.

A dry run's id is `dry-` and the 32 hexadecimal digits of a drawn id, in
place of `run-`. Its questions went to the in-memory forge, which no
reporter reads, so a live run refuses a dry run as `--previous`, by that
prefix and with that reason, before the store is read and before
anything is made (exit 2); a dry run may take either. The mark is in the
id because the id is the one value the run log, the summary, the git
root and `--previous` all carry; a field in the run start would change
the codec of every run log for one bit.

`--dry-run` is the command line's one switch, a flag with no value. This
amends ADR-093 D2 (`--flag value` only) for it alone: a value would be a
second spelling of a yes. `--dry-run=...` and `--dry-run` twice are
refused; an argument after it is a value of no flag and refused as such.

**D9: Exit codes.**

- **0**: the run delivered (a dry run's memory pull request included) or
  ended with triage questions, with no failure, every cleanup done and
  the summary stored. Questions are an outcome the operator asked for
  (they answer and rerun with `--previous`), not a failure.
- **1**: every other outcome (a gate failure, a budget crossed, a job
  failed, an invalid agent output), a stage that failed, a cleanup
  problem or a summary not stored. A run that ends with 1 printed its
  line.
- **2**: no stage ran, so nothing was fetched, no pod ran, nothing was
  paid and no summary was stored or line printed: the command line, a
  file, the forge rule (D4), the App key, `--previous` (D2, D8), the
  store, the host's start, an adapter that would not open (git, replica
  or forge), or the base's comparison (D3). The process's work directory,
  where the start had made it, is removed on exit. The rule is what an
  operator scripts against: 2 means fix the input or the host and run
  again at no cost, 1 means read the summary. (`boneli run` ends with 1
  when its git or replica adapter does not open; ADR-106 is not changed
  here.)

**D10: Ids and the clock.**

- **Ids.** The run's id is drawn from the program's `RandomIds` (ADR-106,
  ids nobody in a pod can predict) before the git root is made, so the
  root is `git-<run>`. `DebugTicket` asks for exactly one id, and
  `FirstThen` gives it that one, so the git root, the run log and the
  summary carry the same id; the job pods' database copies and the
  verifier's probe draw from the same `RandomIds` (the fresh ids ADR-091
  D3 requires of the runner).
- **Clock.** `Monotonic`: milliseconds since the process's own origin on
  `Instant`, which is `CLOCK_MONOTONIC`. A run fails on a clock that goes
  backwards (`DebugTicket`), and a wall clock moved by NTP or the operator
  would do that mid-run; the monotonic one never goes back and its
  readings only feed durations.

## Consequences

- An operator writes the two budget keys before the first debug run, and
  works out the duration from their own job limits; D6 gives the sum and
  two worked values.
- A key file a run would refuse is found by `boneli check`, with no
  network; a wrong App id or installation is found at the run's first
  fetch, before any agent job.
- The file limit can never be set to a value the run log cannot record.
- `boneli debug` reads them; `boneli check` still reads the App key.
- A red base costs no agent job; an operator sees the base's problems in
  the summary before any money is spent.
- A replica of a repository the forge also serves must write its URL as
  the forge's git URL, `.git` included (D4).
- A dry run cannot fetch a private repository (D8).

## Alternatives considered

- **An opt-out of the base check.** Rejected (D3, STOP 1): on a red base
  the fix gate fails every fix, so the run would pay for four jobs it
  cannot deliver.
- **One egress session for all four jobs.** Rejected (D2): the egress
  log is a job's evidence; one log for four jobs cannot tell which job
  made a connection, and a cut log would fail every job after it.
- **Wall-clock time for the jobs.** Rejected (D10): a clock step mid-run
  fails the run or under-charges the duration.

- **A default budget.** Rejected (D6): the duration depends on the
  operator's job limits and the replica (8,813.3 and 9,169.0 s on the two
  measured replicas with the example limits, 6,000 s of each the job
  limits), and a cost default is either too small for a large repository or too large for a
  small one. A refusal at load is seen once; a wrong default is paid for.
- **Normalizing the forge values** (lowercasing the repository, trimming
  spaces). Rejected: one repository value is shared by the request, the
  agent, the verifier and the forge (part 3), and a normalized copy is a
  second spelling the git credentials would not answer for (ADR-014 D3).
- **`boneli check` asks GitHub for a token.** Rejected (D1): it would
  need the network and hold a write token for a check that runs nothing.
- **No cap on `max_changed_files`.** Rejected (D5): a limit above 324
  makes a large refused fix stop the run on a store error instead of a
  refusal the operator can read.

## Accept when

Part 4's live run delivers a pull request in the forge live test's
repository under a configuration with these keys, and the host tests of
the command pass on both `oci-acceptance` legs.

## Record

- 2026-12-22, part 4's host tests on the dev host (x86_64, Fedora 44,
  Linux 7.3.6, in `heavy.slice` at 300 % beside other sessions' work,
  load average 4 to 8.5): `debug::debug_end_to_end_on_the_fake_api`
  (delivered, exit 0) and `debug::wrong_fix_fails_the_gate_on_the_fake_api`
  (`gate_failed` on `FixCheckFailed(ReproductionTest)`, exit 1), each
  twice, the second time inside the whole CLI host suite (20 passed).
  Seconds from each mark of the run's log to the next; a job session's
  time holds the job and the gate after it (the reproduction gate after
  `reproduction`, the citations after `root_cause`, the patch check and
  the fix gate after `fix`), and `seal` holds the two images' pull:

  | Run | seal | prepare | base | triage | reproduction | root cause | fix | debug stage | whole |
  |---|---|---|---|---|---|---|---|---|---|
  | right, 1 | 181.4 | 89.4 | 5.4 | 8.4 | 14.6 | 8.0 | 39.4 | 70.4 | 346.9 |
  | wrong, 1 | 163.1 | 65.3 | 2.9 | 5.7 | 12.0 | 5.9 | 25.1 | 48.7 | 281.3 |
  | right, 2 | 131.1 | 56.5 | 2.8 | 3.9 | 6.1 | 5.6 | 25.8 | 41.4 | 232.2 |
  | wrong, 2 | 68.3 | 30.0 | 2.3 | 2.7 | 5.2 | 4.6 | 20.5 | 33.0 | 133.9 |

  The base check (pod B alone) took 2.3 to 5.4 s and found 5 passed,
  1 skipped. Every run: four claude execs, each job 2 or 3 turns on the
  fake API (4 to 7 µUSD as claude prices the fake's token counts), five
  egress logs in the store (the prepare's to registry.npmjs.org:443, each
  job's to api.anthropic.com:443 alone), every transcript of the
  replayed run log in the store, no layer kept after the release, nothing
  pushed to the scratch repository and nothing left in `work`.
- 2026-12-22, the same tests on both `oci-acceptance` legs of part 4's
  pull request, in the CLI step beside the rest of the CLI host suite
  (20 passed on each leg), the same assertions:

  | Leg, run | seal | prepare | base | triage | reproduction | root cause | fix | whole |
  |---|---|---|---|---|---|---|---|---|
  | x86_64, right | 29.5 | 10.8 | 1.1 | 1.3 | 2.4 | 1.3 | 7.4 | 54.0 |
  | x86_64, wrong | 28.3 | 10.6 | 1.1 | 1.3 | 2.5 | 1.3 | 5.2 | 50.5 |
  | arm64, right | 52.3 | 24.6 | 1.2 | 1.4 | 2.6 | 1.5 | 8.3 | 92.1 |
  | arm64, wrong | 52.4 | 24.5 | 1.2 | 1.4 | 2.7 | 1.5 | 5.8 | 90.0 |

  The CLI step took 164 s on x86_64 and 270 s on arm64 (66 and 81 s in
  part 3's run), and the whole job 35 and 40 minutes, against the job's
  `timeout-minutes` of 75, which stays.
- 2026-12-22, the live run (decision 6 of STOP 1) on the dev host
  (x86_64, Fedora 44, Linux 7.3.6, `kernel.yama.ptrace_scope` 0 under
  `allow_yama_ptrace_scope`, as the host tests there run), the release
  build of part 4's head, in a delegated scope under `heavy.slice`: the
  fixture project with the planted `util/greet.js` bug on a branch of its
  own in the forge live test's private repository, `base_branch` set to
  that branch, a ticket issue there, model `haiku`, `max_turns` 30,
  `max_job_cost_micro_usd` 250,000, `debug.budget` 1,000,000 µUSD and
  7,200 s. Three attempts, each a fresh run:

  | Attempt | Playbooks | Outcome | Spent µUSD | Spent s |
  |---|---|---|---|---|
  | 1 | the format example's four | `gate_failed`, `CitationsNotVerified { indices: [1, 2] }` | 6,605 | 126.8 |
  | 2 | the format example's four | `gate_failed`, `CitationsNotVerified { indices: [1] }` | 3,264 | 109.3 |
  | 3 | the operator's own (private, version 0) | `delivered`, a pull request | 5,161 | 182.1 |

  In attempts 1 and 2 the reproduction gate held (`failed_on_assertion`)
  and the root cause's first citation, `util/greet.js` line 1, was
  verified; the other citations named the reproduction test the run had
  just written, which the base does not hold, so the citations gate
  refused them as `Unverifiable`, as ADR-065 decides. The example's
  texts say nothing about citations; the operator's playbooks for
  attempt 3 say that only lines of the base count.

  Attempt 3, seconds from each mark of the run's log to the next: seal
  10.3, fetch 0.9, prepare 5.5, base 10.1, triage 18.9, reproduction
  51.0, root cause 28.2, fix 91.0, outcome 0.1. Each job 5 turns: triage
  1,242, reproduction 1,708, root cause 993, fix 1,218 µUSD, every cost
  known. The base check found 5 passed, 1 skipped, 0 failed. Gates: the
  reproduction `failed_on_assertion`; one citation, verified; the patch
  policy passed 2 files, 9 lines; the fix gate's reproduction test,
  unchanged test and previously green tests passed, lint and typecheck
  not declared. Egress: every job's log `api.anthropic.com:443` alone
  (3 connections each, 0 refused), the prepare's `registry.npmjs.org:443`
  alone (1 connection, 0 refused). No layer kept after the release,
  nothing left to clean up. The pull request was opened by the App
  against that branch, with the reproduction test and the one-character
  fix to `util/greet.js` and `Fixes #<ticket>` in its body; GitHub lists
  no closing reference for it, since it links closing keywords only on
  pull requests into the default branch. The pull request was closed
  and its branch deleted afterwards, the ticket closed by hand.
