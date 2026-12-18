# ADR-098: Agent jobs in replica pods

- Status: proposed
- Date: 2026-12-18

#32, part 3 of 7. The debugging agent's jobs (triage, reproduction, root
cause, fix) run in the replica's own pod: its images, its sealed
dependencies, its services and its database copy, instead of a pod the
Claude Code adapter makes from an `Environment` of its own. Amends
ADR-053 D1 and D10 (where a job's pod comes from, and the order "writers
before services"), ADR-058 D2 (a new optional table `[agent]`) and D9 (a
new way to open a pod), and ADR-086 D1 (which pods are reset). Those ADRs
stay unchanged as files (README, "Lifecycle").

## Context

ADR-053 D10 runs a job as: the workspace, the request, `create` of a pod
from the adapter's `Environment` (containers, limits, layers, base
environment), the two writers (the request file and the workload file
under `/tmp/boneli`), the environment's services, the claude exec, the
export, `destroy`. The writers come first so that no process of the pod's
uid runs while they create `/tmp/boneli` (part 2's review: a service
started first could plant a file there).

A replica's pod (ADR-058 D9) is opened by `boneli-replica-toml`: it pulls
the images again, creates the pod with the sealed layer, starts the
services, runs setup and the data steps and makes the run's database copy.
For the agent to debug in the replica, the composition root (`boneli-cli`,
part 5) must give the adapter such a pod. Two things stand in the way:

1. The adapter makes its own pod, so it cannot take one a replica opened.
2. A replica pod runs its services, setup and data steps before any writer
   could run, which is the order ADR-053 D10 rules out.

What is decided or measured on `main` already:

- Each exec of a pod is PID 1 of its own PID namespace with its own
  procfs (ADR-042): when it ends, every process it started ends, and a
  process of one exec cannot see the processes of another, so it has no
  `/proc/<pid>/root` of a writer to follow (ADR-086, Context, pinned by
  `scratch_late_writer`).
- A service is an exec too, and lives until the pod is destroyed: in the
  first container it could write into `/tmp/boneli`. A `Verify` pod
  already refuses a service there (ADR-079 D1, ADR-086 D1).
- Every container has its own root, `/tmp` and `/dev/shm`.
- The database server of an agent pod keeps its superuser on purpose
  (ADR-092 D3): a reproduction that needs it fails in the gates (ADR-092,
  known limit 6). So a data step, or the tree's code, can make the server
  start a program that outlives the open, with `COPY ... TO PROGRAM`.

## Decision

### D1. The seam: `Pods`

`ClaudeCodeConfig.environment` becomes `pods: Pods`:

- `Pods::Own(Environment)`: the adapter creates every pod as ADR-053 D10
  has it, unchanged. `BuilderConfig` keeps its `environment` and passes
  `Pods::Own`: the environment job (ADR-072 D11) does not change.
- `Pods::Provided(Rc<dyn JobPods>)`: a composition root opens and closes
  each pod. `JobPods::open(job, workspace, layers, egress) -> JobPod` gets
  the job, the workspace from the `Git` port, the binary's layer alone and
  the broker `egress` on the egress socket: nothing it gets holds the
  token. `JobPod` is the pod's `SandboxId` in the adapter's own `Sandbox`
  port, its first container, and its base environment.
  `JobPods::close(sandbox)` ends it.

`JobPod` carries the first container besides the plan's two fields: the
writers and the claude exec name the container they run in, and only the
provider knows it. `JobPods` has no `Send` or `Sync` bound, as the ports
have none, and `Pods::Provided` holds it in an `Rc`, not the plan's `Arc`
of a `Send + Sync` trait: the adapter calls it on the thread that runs
the job, and the replica adapter a provider wraps (`ReplicaPods`, whose
data factory, timer and dial are boxed without those bounds) is neither,
so an `Arc` of it would only pretend to be shareable (clippy's
`arc_with_non_send_sync`). A configuration with provided pods is
therefore neither `Send` nor `Sync`; one with `Pods::Own` is used as
before.

Under `Provided` a job runs: the workspace, the request, `open`, the
check of the pod's base environment, the two writers, the claude exec,
the export (code-writing jobs), `close`, the scans, the transcript, the
result. `close` always runs once for every pod `open` gave, and its
failure fails the job as a failed `destroy` does (ADR-053 D10), named in
the detail, the job charged what it cost. The adapter starts no service
in such a pod.

The adapter's invocation is split: the fixed part (shim and claude paths,
proxy port, model, turns, budget, credential) is checked at construction
under both; the base environment's part (ADR-053 D5: no name the adapter
owns, no proxy variable, no token in a name or a value, a `PATH` none of
whose entries lies at or beneath `/workspace`) is checked at construction
under `Own`, as before, and for every job under `Provided`, before the
writers. A refused environment fails the job before claude, at cost 0
with no transcript, and the pod is closed.

### D2. The provider's contract replaces "writers before services"

For `Provided` pods ADR-053 D10's order becomes a contract on the
provider: **when `open` returns, no process of the pod can reach the
first container's `/tmp`.** So nothing runs while the writers create
`/tmp/boneli` and its files, which is what the order was for. It rests
on three grounds, the first two decided above and the third enforced
here:

1. no process an exec of the open started is alive after it (ADR-042,
   ADR-086);
2. every other container has its own `/tmp`, and a process of a service
   in another container sees only its own PID namespace, so it has no
   `/proc/<pid>/root` into the first container;
3. no service runs in the first container: `open_agent` (D3) refuses such
   a configuration before the pod exists, as a `Verify` pod is refused
   (`service_beside_workspace`).

The open also leaves the first container's `/tmp` and `/dev/shm` empty but
for the folders the configuration's commands name (the scratch reset of
ADR-086, after setup and at the end of the open, now also in an agent
job's pod). A provider that leaves anything at `/tmp/boneli` still fails
closed: the first writer's `mkdir` under `set -C` refuses an existing
entry, so the job fails before claude at cost 0
(`planted_request_dir_fails_the_job`; in a real pod, the provider that
makes `/tmp/boneli`).

`agent::replica_pod::no_process_reaches_the_writers` proves the grounds in
a real pod before the adapter relies on them. Three plants try to write
into `/tmp/boneli` every 50 ms: a detached child of a setup step, a
program the database server starts through `COPY ... TO PROGRAM` from a
data step (it lives as long as the pod: 57 rounds by the close on the dev
host), and through `/proc/<pid>/root` of every process either can see
(the server's program sees 9). None lands; the same plant run by the job
itself does (the control). Had one landed, the fallback was to split
`open` into create and start and run the writers before the services, as
D10 has it; none did, so the order of ADR-058 D9 stays.

### D3. `ReplicaPods::open_agent`

An inherent method of the replica adapter, which a composition root
bridges into `JobPods` (no port change, as ADR-009 D8's methods):
`open_agent(prepared, workspace, brokers, layers, extra)` opens an `Agent`
pod as `Replica::open` does, with:

- `layers` mounted read-only after the sealed layer (the binary's);
- `[limits.run]` plus `extra` (`AgentExtra { memory_bytes, processes }`),
  each by `checked_add`, then `PodLimits::check`. An overflow is refused
  as the host's failure, never wrapped; an extra of 0 gives `[limits.run]`.
  Claude and its shim are no part of the replica's configuration, so the
  replica's limits do not cover them; the values are the composition
  root's (#32 part 5 derives them from the pod's measured `memory.peak`
  and `pids.peak`). The acceptance tests use 1 GiB and 256 tasks, the pod
  the agent pod tests ran the fake and the pinned binary in;
- a service in the first container refused before the pod exists (D2);
- the scratch reset of ADR-086 after setup and at the end of the open, as
  a `Verify` pod has it: a job sees the scratch its result is judged on,
  and nothing setup left in `/tmp` reaches claude or the writers.

The database server is not locked (ADR-092 D3 keeps the superuser in
agent pods). #324 (PR #331) made one predicate decide both the reset and the lock;
`open_pod` now keeps two: `locks` (a `Verify` pod or the tally's broker,
as before) decides the lock, the session end, ADR-092 D5's one-service
rule and ADR-097 D3's rules for a locked pod (a declared server, the
`[data] environment` keys, no step in `[data] container`), and `empties` (`locks` or an agent job's pod) decides the reset and
the first-container rule. `Replica::open` keeps its behaviour, and the
clauses `agent-pods-keep-open-scratch` and `tally-pods-see-no-open-scratch`
do not change.

`ReplicaPods::agent_environment(pod, run)` renders `[agent] environment`
(D4) with the run's copy, made on its first use as `run_data` makes it,
and makes no copy for a table that names no `{database_url}`. The
provider lays it over the first container's image `Env`
(`overlay_environment`): **a name both set takes the `[agent]` value**, in
the image's place, and every name comes once. The agent's adapter refuses
a name given twice (ADR-053 D5), so a plain concatenation would fail every
job of a replica whose `[agent]` sets a name the image sets too, `PATH`
on `node` for one (review of this PR); with the overlay, D4's "`PATH`
passes" holds. `Replica::sandbox` and `Replica::close` serve the rest.

### D4. `[agent] environment`

An optional table of the format:

```toml
[agent]
environment = { DATABASE_URL = "{database_url}", TZ = "UTC", CI = "true" }
```

- One key, `environment`, bounded as a suite's environment (64 variables,
  the argument and variable-name bounds); its one placeholder is
  `{database_url}`, the job's own copy, and it needs `[data]`; `{{` and
  `}}` are literal braces.
- No folder the scratch reset makes (the parent of `[tests] junit`, a
  literal `HOME` or `TMPDIR` of a suite or a code check, ADR-086 D2) may
  lie at or beneath `/tmp/boneli` (`AGENT_FILES_DIR`, a copy of the
  folder of the adapter's request): the reset at the end of an agent
  job's open would make it, and the first writer, which creates that
  folder under `set -C`, would fail every agent job with a detail that
  names the writer, not the configuration (review of this PR). The
  loader refuses such a configuration at the key that names the folder.
- Refused names, in any ASCII case: the runner's proxy variables (refused
  everywhere already) and every name the agent's adapter owns: the names
  it sets on the claude exec (`HOME` and `TMPDIR` among them), its
  token's, the proxy names, the bash names the workload file cannot carry
  and `POSIXLY_CORRECT` (55 names), and every name beginning with
  `ANTHROPIC_` or `CLAUDE_`. The adapter would refuse such an environment
  at every job; the format refuses it where it is written. `PATH` passes,
  and the adapter's `PATH` rule judges it.
- `boneli-replica-toml` cannot depend on the adapter, so it keeps its own
  copy (`AGENT_OWNED_NAMES`, `AGENT_OWNED_PREFIXES`, `AGENT_FILES_DIR`);
  the acceptance test `agent_owned_names_match_the_adapter`, in every
  `cargo test`, requires each to equal the adapter's. The adapter's check
  refuses by the very lists it exports (`owned_environment_names`,
  `OWNED_ENVIRONMENT_PREFIXES`), so the comparison is with what it
  enforces.
- The canonical writer renders `[agent]` before `[checks.*]`, only when
  the table has a variable, so `adopt`'s reload compares equal; an
  agent's configuration may carry it.

The shipped replicas give their agent job the variables their suites use:
Cal.diy `DATABASE_URL`, `DATABASE_DIRECT_URL` (both the copy), `TZ`, `CI`;
Documenso `NEXT_PRIVATE_DATABASE_URL`, `NEXT_PRIVATE_DIRECT_DATABASE_URL`,
`TZ`, `CI`; Twenty `TZ`; the fixture `DATABASE_URL`. None sets `HOME`,
which is the adapter's: the agent's commands get `/tmp/boneli/home`,
writable (ADR-053's workload header), where the suites' own commands use
`/tmp/home`; only a suite that depends on the exact path needs it on the
agent's command. (The plan said every suite writing beneath `HOME` would
need it, taking claude's own `HOME` on its read-only layer for the
commands'.)

## Consequences

- The agent debugs in what the gates judge: the same images, sealed
  dependencies, setup output and a database copy of the same snapshot, as
  the pod's user (999 for every shipped replica, where every agent test so
  far ran as 1000).
- ADR-053 D10's order no longer holds for these pods; its purpose does,
  through D2's contract, which the replica adapter enforces and a real-pod
  test pins. A future provider that is not `ReplicaPods` takes on the same
  contract.
- An agent job's pod empties its scratch twice: two execs of
  `RESET_SCRIPT` per open (#299 measured both resets together at most
  0.215 s per pod).
- Setup's writes into `/workspace` are in the export: a file the
  repository does not ignore enters the job's diff, as it would enter a
  developer's. The fixture's `.gitignore` names `setup.out`; a replica
  whose setup generates tracked or unignored files shows them in every
  fix, which the patch policy and the gates then judge.
- The database server keeps its superuser in the agent's pod, and a
  program it starts lives until the pod is closed; D2's grounds keep it
  from the writers, not from the job's database or from what the agent's
  own commands do later.
- `JobPods` in an `Rc` keeps a configuration with provided pods, and the
  adapter built from it, on one thread, as the replica adapter is.

## Alternatives considered

- **Split `open` into create and start, writers before services** (the
  plan's fallback). Keeps D10 literally, but needs a second phase in the
  replica adapter and a port change, and the writers' files would then sit
  in `/tmp` through setup and the data steps, which the reset would
  remove. Not needed: no plant landed (D2).
- **Keep `Pods::Own` and give it the replica's images and layers.** The
  adapter would have to start the services, run setup and make the copy,
  duplicating the replica adapter. Rejected.
- **Lock the server in agent pods too.** ADR-092 D3 keeps the superuser on
  purpose; a lock would make some reproductions impossible.
- **A census of the pod's processes before the writers.** A process
  appearing after the census would pass; the grounds of D2 hold by
  construction.
- **`Arc` of a `Send + Sync` `JobPods`** (the plan). The replica adapter
  is neither; adding the bounds to its boxed parts changes public types
  every root builds (tried: the acceptance tests' `Dial` boxes are not
  `Send` either), for no thread the adapter uses.

## Accept when

`oci-acceptance` runs `agent::replica_pod::in_replica_pod`,
`agent::replica_pod::no_process_reaches_the_writers` and
`agent::real::real_claude_in_a_replica_pod` green on x86_64 and arm64.

## Record

- Dev host (Fedora 44, x86_64, Linux 7.3.6, Yama 0 under the override),
  2026-12-18: all three green. `open_agent` of the fixture 1.6 to 1.7 s;
  the fix job saw the copy `replica_c2`, the seed and the superuser, `/tmp`
  holding `boneli` alone, `/dev/shm` empty, uid 999; plant (b) ran 57
  rounds and saw 9 processes, plant (a) ran 2 rounds in setup and was gone,
  none reached `/tmp/boneli`, the control did; the provider that left
  `/tmp/boneli` failed the job at the first writer. T14: the pinned binary
  answered 5 main-loop requests of the fake API, its commands printed the
  copy's URL, setup's output, no leftover, uid 999 and the seed's `ok`.
