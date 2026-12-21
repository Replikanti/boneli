# ADR-114: The debug command

- Status: proposed
- Date: 2026-12-21

#338. `boneli debug` runs one ticket end to end on a replica: seal the
agent's binary, fetch the repository at the base, prepare, check the base,
then `DebugTicket` (ADR-002) on the real ports, ending in a pull request
or in triage questions. The issue lands in four parts. Part 1 added the
library pieces (`ReplicaVerifier::check_base`, `boneli_app::previous_run`,
`boneli_store_fs::MAX_PATCH_FILES`). This ADR is proposed with part 2,
which adds the configuration a debug run reads and makes `boneli check`
read the GitHub App's key. Part 3 adds the command and the decisions it
makes (D2 to D4 and D7 to D10, numbered now so the keys' decisions keep
their numbers); part 4 adds the host tests and the live run, and accepts
this ADR.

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
    Without it the forge reads the repository's default branch at every
    pull request, as ADR-014 does, which is the right answer for every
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

## Consequences

- An operator writes the two budget keys before the first debug run, and
  works out the duration from their own job limits; D6 gives the sum and
  two worked values.
- A key file a run would refuse is found by `boneli check`, with no
  network; a wrong App id or installation is found at the run's first
  fetch, before any agent job.
- The file limit can never be set to a value the run log cannot record.
- Until part 3, nothing but `boneli check` reads these keys.

## Alternatives considered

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
