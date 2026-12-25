# ADR-087: The origin of a port failure

- Status: proposed
- Date: 2026-12-16

Number: open pull requests hold 084 (#315), 085 (#313) and 086 (#318),
so this is 087.

Review run 3 of PR #311 (part 2 of #15, the onboarding benchmark of
ADR-078) found three failures the harness put on the wrong side. The
harness decides whether a failed build is the agent's (it counts) or the
host's (the row is void and runs again, ADR-078 D7). The port errors it
reads carry text only, so it read the adapters' words: a table of
message heads in `classify.rs`. The three cases:

1. An export of the workspace fails on a tree the agent's own commands
   left (a directory of mode 000, a path over 4,096 bytes, more than
   200,000 nodes). The export's words name no rule of the configuration,
   so the table called it the host's and voided the row. The seal's
   failure on the same tree counted against the agent.
2. A host fault (a full disk at the seal) followed by a destroy that
   failed too. The destroy's words came first in the head, and the
   result depended on how the two messages were joined.
3. An OOM kill that the sandbox marks "unverified, the statistics keeper
   had a gap". The words "OOM kill" were the configuration's in the
   table. ADR-007 D8 (4) names a starved keeper as the first suspect of
   such a kill, which makes it the host's.

All three cases come from one cause: text is not a type. Any new message,
rewording or join moves a failure across the line, and a review can only
check the table against the words that exist today. At the STOP the
operator chose to stop reading text: every port error gets its origin
where it is created. The port change is its own pull request (part 2a
of #15), so it is reviewed apart from the harness; #311 then reads the
origin.

## Decision

### D1. The type

`boneli_app::FaultOrigin` has two values:

- `Host`: the runner, its host, the adapter, or a caller that asked for
  something no workload causes. Examples: a full disk, a lost cgroup, a
  stopped keeper or supervisor, a failed destroy, a pull that failed, an
  unknown handle, a call in the wrong phase.
- `Workload`: what ran or what was asked. Examples: a configuration's
  command that ended, a limit it set and went over, a tree its commands
  left, a pod limit it chose, a program that cannot be executed.

The port errors that can be either carry it as a field:

- `SandboxError::Failed { detail, origin }`
- `DataError::Failed { detail, origin }`
- `ReplicaError::{Prepare, Setup, Data, NoReport, Failed} { detail, origin }`
  (`Prepare`, `Setup`, `Data` and `Failed` also carry the clock mark of
  D6)

Each of the three types has an `origin()` method. The variants that can
only be one side answer it from the variant:

- Workload: `SandboxError::NotFound`, `ReplicaError::{Config, Unhealthy,
  Selection}`.
- Host: `SandboxError::UnknownSandbox`, `ReplicaError::{UnknownPrepared,
  UnknownPod}`, `DataError::{UnknownSnapshot, UnknownCopy,
  InvalidRunId}`.

The field has no default, so every construction site states its origin.
A new variant of one of these types cannot compile until its `origin()`
arm is written.

This is a change to the port of ADR-058 (the `Replica` port and its
errors), of ADR-042 D2 (the `Sandbox` port) and of ADR-048 (the
`DataSnapshot` port). Those ADRs are accepted and their decisions stand,
so the change is made here (docs/adr/README.md, "Lifecycle"). One more
change follows from D1: ADR-058 refuses an `open` of a `Prepare` pod, and
of a `Verify` pod with a broker, with `Config`. Both are calls in a shape
no configuration causes, so they are `Failed { origin: Host }` now (D2).
For the same reason a `prepare` with the wrong brokers (one for a
configuration without egress, none or one of another name for one with
egress) and a `prepare` of a configuration with artifacts on a runner
that fetches none are `Failed { origin: Host }`, not `Config` (review
run 2 of #317, finding 2). No other decision of theirs changes.

### D2. Where it is set

The origin is set where the error is created, by an exhaustive `match`
wherever an error type of a lower layer becomes a port error:

- **`tree::Problem::origin()`** (boneli-sandbox-linux). The tree's own
  rules are `Workload`: symlink, mount point, special file, not a
  directory, unreadable, no entries, no paths, overlap, too many nodes,
  names or bytes, a path too long, the layer disk budget. `Changed`,
  `TotalDiskBudget`, `Target`, `Stopped`, `Format` and `Io` are `Host`,
  and so is ADR-089's `UnknownType`, a file type the walk does not know:
  that is the walk's gap, not a node the workload can make.
  `Changed` is `Host` for every read: the export, `copy_out` and the seal
  all read a frozen pod (`Pod::read` freezes the cgroup before the seal's
  copy as before the export's), so the workload cannot change the tree
  while it is read, and three of the `Changed` sites look at the seal's
  own layer directory, not at the pod (review run 1 of #317, finding 3).
  The seal and the export therefore give one answer for the same tree
  (finding 1). `TreeError::into_sandbox()` replaces the `From`
  conversion.
- **`sys_origin(&boneli_sys::Error)`** (boneli-sandbox-linux), when the
  runtime starts or collects a caller's command. A command the runtime
  refuses for its own shape (a relative program, a NUL, an environment
  name, an inside path) is `Workload`, and so is a failed `execve` of the
  program (`Exec`, `Setup { step: Exec }`): the caller chose the command.
  Every other variant of the 52 is `Host`.
- **`spawn_origin`** (boneli-sandbox-linux) judges a start of a command
  that failed, by `sys_origin` except for three cases (review run 1 of
  #317, findings 1 and 7):
  - `EAGAIN` of the `clone3` into the pod, of a setup step or of the
    `execve` is `Workload` only when the pod's own `processes` limit
    refused a fork while the call ran: the pod reads the `max` count of
    its cgroup's `pids.events.local` before the start and after the
    failure, and only a count that rose is the pod's limit. Otherwise a
    limit above the pod refused it (the runner's cgroup, the user's
    `RLIMIT_NPROC`, the kernel's `pid_max`), and it is `Host`. Review run
    1 read `pids.current` after the failure instead; review run 2 found
    that read racing a pod whose tasks come and go (25 of 104 and 5 of
    194 refused starts came out `Host` with the pod's own limit full), so
    the count replaced it. Measured with a child cgroup of 12 forks
    under a parent: on 7.3.6 the child's `pids.events.local` `max` was 6
    under its own `pids.max` of 4 and 0 under the parent's of 4 (the
    parent's 6). On 6.1 (the floor guest, 6.1.0-56) the file does not
    exist, and the child's `pids.events` `max` was 1 under either limit:
    it counts every fork of the cgroup's tasks that was refused,
    whichever cgroup refused it. The kernel added the local file and made
    `pids.events` hierarchical in 6.13; the mount option
    `pids_localevents` restores the old count. So where the file is
    missing or the hierarchy is mounted with `pids_localevents`, the two
    cannot be told apart and every such `EAGAIN` is `Host` (fail closed).
    The mount options are read from mountinfo at `create` and read again
    after a failed start, before the count is trusted: a remount with
    `pids_localevents` in between makes the count hierarchical again
    (review run 3 of #317, finding 5; `a_remount_after_create_is_seen`,
    and `a_pod_its_own_processes_fill_is_the_workloads` under the test
    fault `RemountedLocalEvents`, which adds such a mount to what the
    adapter reads). The floor's runners therefore
    void a row whose agent filled its own `processes` limit, which costs
    a rerun and never passes a fix.
  - `ENOMEM` of the same calls is `Workload` only when the `oom` count of
    the pod's `memory.events` rose between the same two reads: the kernel
    counts it in the cgroup whose `memory.max` was reached and could not
    be reclaimed below, the pod's for its own limit and an ancestor's for
    the ancestor's (measured on 7.3.6 and 6.1: an anonymous allocation
    over 32 MiB raised the child's `oom` by 1 under its own limit and
    left it at 0 under the parent's, whose `oom` rose instead). The same
    rule as `processes`; run 1 read `max`, which rises with no failure at
    all while page cache fills the limit and reclaim succeeds (672 and
    673 on 7.3.6, 768 on 6.1, for one read of a 200 MiB file under a
    32 MiB limit, with `oom` 0), so a call that failed for a host reason
    while the pod's page cache sat at its limit would have been
    `Workload`.
  - `E2BIG` of the `execve` and any failed `execve` of the runner's shim
    at `/run/boneli/shim` are `Host`: the runner sizes the arguments and
    the environment (an agent job's up to 2 × 131,071 B plus 1 MiB) and
    binds the shim, no configuration does. A workload program that is
    missing or cannot be executed stays `Workload`.

  A count that cannot be read before or after shows no limit, so such a
  failure stays `Host` (fail closed). The `oom` count goes through the
  `memory.events` descriptor `create` already holds for `oom_kills`
  (ADR-042 D8). `pids.events.local` is opened beneath the pod's cgroup
  directory descriptor for each read and closed again: a held descriptor
  per pod would pass ADR-042 D10's runner budget of `8 + 3n + 4s`
  (QA of #317, `runner_resources_are_accounted`). A workload with a
  cgroup2 mount of its own that takes that file's mode away makes the
  read fail, so its refused starts are `Host`: the cost is a void row,
  never a pass.
  The counts cover the whole call, not a moment, so a pod whose tasks
  fill the limit and leave again is judged alike on every run
  (`a_pod_churning_at_its_limit_is_judged_alike`: 200 starts against a
  sawtooth and a pool of forking services at `processes` 16, every
  refused start `Workload`; on the head of review run 1 it failed with
  31 of them `Host`). What the counts cannot tell is which task's fork
  the pod's limit refused: a host refusal of the call while another
  task of the pod meets the pod's own limit is `Workload`. The pod is
  then at the limit its configuration chose.
- **The pod's checks** (boneli-sandbox-linux, `outcome.rs`). A verified
  OOM kill at the pod's own memory limit is `Workload`: the pod's own
  `oom` count is above 0 (ADR-132, #460). One at a limit above the pod, one
  read across a keeper gap over ten periods, and one beside a counter that
  cannot be read, are `Host` (finding 3). A
  keeper or supervisor that stopped and an anchor that ended are `Host`,
  except an anchor that such a verified OOM group kill ended
  (`anchor_end_origin`): `memory.oom.group` is 1 on every pod, so the
  kill that the workload's memory overrun causes takes every process of
  the pod, the anchors included, and that end is `Workload` too. Without
  it the anchor's end would make every such overrun `Host` (QA of #317 at
  c2149514: 6 of 6 exec runs, 12 of 12 service runs). A kill of single
  processes (`oom_group_kill` 0) says nothing of the anchor, so an anchor
  that ended beside it stays `Host`; so does one beside an unverified
  kill. Tests: `an_exec_that_fills_the_pod_is_the_workloads`,
  `a_service_that_fills_the_pod_is_the_workloads` (default group kill,
  no fault injected; a run beside a keeper gap is repeated, at most five
  pods, while the test's own thread on the keeper's period was held up
  too, and five such pods end the test inconclusive, with the group kill
  checked in each (#355)). The exec that follows a service's overrun may
  be the one the kill cuts: its own setup then fails (`setns` on the
  reaped anchor, a child gone before its report) before the anchor's
  end shows, and a
  check may read the kill's count before either shows. Such an
  exec error, which on its own is `Host`, never decides: once a check
  hits, the hits alone decide whose the failure is (`outcome::failure`),
  and the operation's words only join the detail (CI of #317 at
  1866e67f; `a_group_kill_decides_whatever_the_exec_said`). The kernel
  counts the victim's kill (`oom_kill`) before the group kill
  (`oom_group_kill`, `oom_kill_process()` in `mm/oom_kill.c`), so a
  check between the two reads `(0 group kills)` with no anchor ended
  yet; that failure is `Workload` all the same, and both tests above
  then wait for the pod's group count before they judge (#348). A
  service that ended is `Workload`. When several checks hit together,
  any `Host` hit makes the whole failure `Host` (`origin_of`), because
  what the workload did beside a host fault may be its consequence.

  *The order of the reads (#457).* The checks look at the anchors first
  and read the counts after that. The other order explained an anchor's
  end by a count read before that end: the kernel raises `oom_kill`, then
  sends the victim SIGKILL, then raises `oom_group_kill`, and only then
  kills the rest of the group. A check that read the counts at the start
  of this and found an anchor ended at its end said `(0 group kills)` and
  `Host` for the workload's own overrun (CI run 51395507434), or, with
  the count read before the first step, `Host` without a word of an OOM
  kill. Read after the look, the count covers every anchor that ended as
  a later member of the group. This turns the order of the list in
  ADR-042 D8 round; that file stays as it is, as in D1.

  One case is left: the anchor itself is the kernel's first victim, and
  so ends before the group is counted. So where an anchor has ended, a
  kill at the pod's own limit is counted (ADR-132), no group kill is, and
  the keeper is within its bound, the checks read the counts again until
  the group kill shows or 5 s have passed (`look_then_count`,
  `GROUP_COUNT_BOUND`). The last read decides, for the origin and for the
  numbers in the detail. If the count never comes, the anchor's end stays
  `Host`: nothing then says that the kernel killed the group.
  - *The bound* follows ADR-042 D8's hang rule, `max(5 s, 10 × the
    slowest measured)`. The table has the time between the two counts, 50
    group kills per cell, as median / slowest in ms. Each is an upper
    bound: it runs from the last read without a kill to the first read
    with the group kill, so it also holds the time the reader itself
    waited for a CPU.

    | Host | idle | `cpu_millis` 10 | 8 spinners per CPU |
    |---|---|---|---|
    | CI x86_64, kernel 7.0 | 0.8 / 7.2 | 1.9 / 3.5 | 23.0 / 61.0 |
    | CI arm64, kernel 7.0 | 0.6 / 11.6 | 0.6 / 13.2 | 25.0 / 54.0 |
    | Floor guest, kernel 6.1 | 2.1 / 2.5 | 2.2 / 4.4 | 38.1 / 128.1 |
    | Dev host, kernel 7.3 | 6.7 / 109.1 | 0.8 / 102.9 | 19.6 / 115.2 |

    The dev host ran other builds in all three columns, so its "idle" is
    not idle. Ten times the slowest is 1.3 s, under 5 s, so the minimum
    applies. A lower bound risks calling a workload's overrun the host's,
    a void row but never a false pass. A higher one holds the one
    operation of a pod whose count never comes that much longer; the pod
    has failed for good by then, so it happens once.
  - *The pause* between two reads is 1 ms, about the median on an idle CI
    host, so the wait adds about that much and makes at most 5,000 reads.
    10 ms would only add latency, and no pause would spin.
  - The wait holds the pod's lock. A `destroy`, which waits for that lock,
    ends it, and `service_refusals` does not need the lock and answers
    during it.

  Tests: `a_group_kill_is_the_workloads_at_every_point_of_the_checks` and
  the four unit tests beside it,
  `a_group_kill_counted_after_the_anchors_end_is_the_workloads`,
  `an_anchor_ended_beside_a_single_kill_is_the_hosts` and
  `a_destroy_cuts_the_wait_for_the_group_count` (host tests).
- **The pod's admission** (`admit`, `Builder::build`). Limits that do not
  fit and two containers of one name (`SpecProblem::origin`), limits that
  leave no room, a dependency conflict and inodes are `Workload`: each
  comes from the configuration's own table, and a runner limit that
  refuses it is the configuration's to fit. The
  spec's brokers (a `Verify` spec with any, two of one name, a socket that
  is no absolute path), its dependency layers listed twice and its user
  are `Host`: the runner chooses them, not the configuration or the agent
  (finding 6). The workspace copy-in is `Workload` only for what the
  source tree holds: an item of a shape the copy refuses, more nodes than
  the cap, and `ENOSPC`, `EDQUOT` or `ENAMETOOLONG` from the pod's tmpfs,
  whose size and inodes the caller set (`workspace_bytes`,
  `workspace_inodes`). The adapter's own target directory, a parent in it
  that is no directory (the decoded workspace has no entry beneath a
  file) and every other I/O error (`EMFILE` of a runner with many pods,
  `ENOMEM`, `EIO`) are `Host` (finding 5). The workspace decode, a layer
  mount, the broker check and every directory, durability, release and
  destroy step are `Host`.
- **An image pull** (boneli-replica-toml, `image_origin`).
  `ImageError::NotFound` is `Workload`: the configuration pinned a
  reference that does not exist. `ImageError::Failed` is `Host`. The
  store's `Failed` cannot tell a refused signature from a broken
  network, and both are the operator's trust and the host's path
  (ADR-029), so the adapter decides `Host` and `ImageError` stays as it
  is.
- **The replica adapter** (boneli-replica-toml):
  - A command of the configuration that ends, a report it cannot be
    judged by, a render of its templates, its data sizing and its
    output over `report_bytes` are `Workload`.
  - An operator artifact, the data adapter's construction, an unknown
    snapshot or copy name it was handed, a re-pull that changed the root
    filesystems, a release in use and a destroy are `Host`.
  - An `open` of a `Prepare` pod and of a `Verify` pod with a broker are
    `Failed { origin: Host }`, not `Config`: a call in the wrong phase or
    with brokers the runner chose (D1, finding 6). So are a `prepare`
    with the wrong brokers and one of a configuration with artifacts on a
    runner without a fetcher (D1; review run 2 of #317, finding 2). The
    sweep of both crates for other refusals only the runner can cause
    kept as they were: a `[[service]]` in the first container beside the
    workspace and a prefix collision of the seed database (a
    configuration can cause either), the render and loader rules of the
    format (the configuration's), the admission's limits (above) and the
    spec's brokers, layers, user and decode (already `Host`).
  - A command of the adapter's own at its wall limit is D6's.
  - A sandbox or data error passes through with its own origin.
- **The data adapter** (boneli-data-postgres). An unregistered or
  unparsable source and a command of the seed that ends are `Workload`.
  A database name that cannot be formed and every adapter step are
  `Host`. Its own writes of the seed file (`PREPARE`, `APPEND`) at their
  wall limit are D6's, and so is an `APPEND` of a registered dump whose
  wall time `transfer_ms` cut: the append runs in the pod under its
  `cpu_millis`, so the pod's own CPU limit can hold it past what is left
  of the bound as much as past `wall_ms` (QA of #317 at c2149514).
- **The in-memory adapters** (boneli-memory) set the same origins for the
  same causes, so the contract can hold both to them.

### D3. Cleanup keeps the cause

A failure followed by cleanup (`abandon`, a destroy after a refused
`create`, a destroy after a failed seal, a partial copy's removal) keeps
the origin of the first failure. The detail still appends the cleanup's
failure. The Linux sandbox's three cleanups (the teardown of a refused
`create`, the destroy after a first check that hit, the removal of a
failed seal's partial copy) are pinned with a cleanup that fails, for
both origins where the site has both
(`a_failed_cleanup_keeps_the_first_origin`, host test); the data
adapter's two cleanup answers (a failed cleanup, a database of another
OID) by `tests::a_failed_cleanup_keeps_the_first_origin`. `abandon` and the data adapter's cleanup also keep the variant
and the clock mark (D6): a `Prepare` or `Setup` whose destroy failed too
is still that `Prepare` or `Setup` (review run 1 of #317, finding 2,
`a_failed_destroy_keeps_the_origin` and
`a_timed_out_step_keeps_its_variant_and_clock`). Only a variant without
a detail, an unknown handle, becomes the host's `Failed`. A failed destroy on its own is `Host`. So a host fault followed
by a failed destroy stays `Host`, and a workload's failure followed by a
failed destroy stays `Workload` (finding 2,
`a_failed_destroy_keeps_the_origin`). `close_pod` collects several
failures and is `Host` when any of them is.

### D4. The contract

- `Sandbox` (`boneli_app::contract::sandbox`):
  - `output-cap` requires the command over its `output_bytes` to fail
    `Workload` (mutant `ExecFailureIsHost`).
  - `seal-prepare-only` requires a seal outside a Prepare pod to fail
    `Host` (mutant `SealRefusalIsWorkload`).
- `Replica` (`boneli_app::contract::replica`):
  - `prepare-reports-exemptions` requires a failing agent prepare step to
    fail `Workload` (mutant `PrepareFailureIsHost`).
  - `release-while-open-fails` requires the refused release to fail
    `Host` (mutant `ReleaseRefusalIsWorkload`).
- Three refusals of a runner's call are held to `Host` as well:
  `verify-without-brokers` (`Sandbox`), `open-refuses-prepare-phase` and
  `verify-pod-takes-no-broker` (`Replica`, `Failed { origin: Host }` in
  place of `Config`). Their own mutants (`VerifyKeepsBrokers`,
  `PrepareAsAgent`, `VerifyKeepsBroker`) still fail them.
- `prepare-broker-is-the-runners` (`Replica`, review run 2 of #317,
  finding 2) is a new clause: a `prepare` with the wrong brokers (none
  for a configuration with egress, one for a configuration without)
  must fail `Failed { origin: Host }` and leave no pod. Its mutant
  `BrokerRefusalIsConfig` turns the refusal back into `Config`.

Each of these clauses already has its own mutant in the bijection table,
so the four join the regression table, as a second check site of a case
does (ADR-004). Every adapter that runs the suites is held to one `Host`
and one `Workload` failure per port: the in-memory adapters and the pod
adapter on fake pods in every `cargo test`, the Linux sandbox in
`linux_sandbox_passes_contract` on the CI `sandbox` legs.

`exec-unthrottled` (`Sandbox`, review run 3 of #317, finding 1) is a new
clause for the port's new field `ExecResult::throttled` (D6): an exec in
a pod that runs nothing else, one that exits and one that its wall limit
ends, must report `throttled` false. Its mutant `ThrottlesAll` reports
every exec throttled, which would make every timed-out command of the
adapters' own `Workload`; as a new clause it joins the bijection table.
That the Linux adapter reports a pod held back by its own limit is
pinned by the host test `an_exec_reports_the_pods_cpu_limit`.

`DataSnapshot` gets no clause. Its origins are pinned by the adapter's
unit tests instead (`sandbox_errors_map_to_failed`,
`load_failure_cleans_up`, `hung_read_fails_within_transfer_ms`). The
data contract runs on PostgreSQL only in `oci-acceptance`, so a clause
there would check the real adapter only weekly and on PRs that touch it.

### D5. Who reads it

The benchmark harness of #311 (`classify.rs`, ADR-078 D7) reads
`origin()` only, in place of its message tables; that change is #311's.
Nothing in this change reads a detail to find a side.

### D6. The clock mark

A step that ends at its wall limit (`ExitStatus::TimedOut`) is the
workload's by D2: its command ran and did not finish. On a starved host
the same step ends there too (the #221 and #178 class), so the reader
needs to know that a clock ended it, as it knows for an exec from the
status. The smallest typed shape is one `bool`:

- `ReplicaError::Setup { timed_out }` and `ReplicaError::Data
  { timed_out }`, set when a setup step, a data step, the scratch reset
  of ADR-086 or the data adapter's command ended `TimedOut`; a `Data`
  made from a `DataError` takes the `DataError`'s mark. Every other end
  of the scratch reset is the workload's, unmarked: an entry or an IPC
  object the open left, a folder something it left keeps from being
  made, an image without the reset's tools.
- `ReplicaError::Prepare { timed_out }`, set when a prepare step of the
  configuration (`Workload`), the discovery's `find` (by the rule below)
  or an artifact's placement (`Host`, a deadline of the placement
  included; it runs before any command of the configuration) ended at
  its limit.
- `ReplicaError::Failed { timed_out }`, set when a command of the
  adapter's own ended at `TOOL_WALL_MS`, 120 s (review run 2 of #317,
  finding 3): the `rm` and the read of a suite's report, a plant, the
  code-check probe's look, write and read-back, and for a file the base
  lacks (ADR-091 D1) its create and removal. The create prints the
  folders it made, which must be the deepest ancestors of the path, top
  down. A list of ancestors in order that is no such tail leaves out a
  folder deeper than one the create made: that folder was missing when
  the create looked at its parent, so it appeared while the create ran,
  between its `mkdir` of the parent and its look at the folder. Only a
  process of the pod can make it, since the runner runs nothing else
  there meanwhile, so that failure is `Workload` (QA of #317 at
  2048f648; `a_folder_made_while_the_create_runs_is_the_workloads` runs
  that interleaving on the real line through a seam). Any other list is
  output the runner's own line cannot print: `Host`, since the fault is
  not shown to be the workload's. A create that ends on its own, such as
  `mkdir` refused, is `Workload` and unmarked, as every other end of the
  probe's lines (`probe_absent_create_failures_have_their_origin`); at
  its wall limit it follows the rule below
  (`probe_absent_create_and_removal_keep_the_clock`).
- `DataError::Failed { timed_out }`, set by `from_exec` for every step
  that ended `TimedOut`: a restore at its full `wall_ms` (`Workload`)
  as much as an append cut by `transfer_ms` (by the rule below).
- `ReplicaError::timed_out()` and `DataError::timed_out()` read it.
  `Unhealthy` answers `true`, as its wait always ends at `health_ms`;
  `Config`, `NoReport`, `Selection` and the unknown handles `false`.

A command of the adapter's own (the `rm` and the read of a suite's
report, the discovery's `find`, a plant, the code-check probe's look,
write and read-back, its create and removal of a file the base lacks,
the scratch reset, the data adapter's seed file
writes, at the full wall limit or one `transfer_ms` cut) runs inside
the pod, under the pod's `cpu_millis`, which the configuration chose and
its services share. So a clock that ends it is not the host's alone: a
pod whose services spin keeps an `rm -f` past 120 s on an idle host
(review run 3 of #317, finding 1: 274.9 s). The port therefore says
whether the pod's own CPU limit held the pod back while an exec ran:
`ExecResult::throttled`, which the Linux adapter sets when the
`nr_throttled` count of the pod's `cpu.stat` rose between a read before
the start and one after the end. The pod's `cpu.max` is set on the
pod's cgroup itself, which has no children (`cgroup.max.descendants`
0), so the count is the pod's own limit and no ancestor's. Each read
opens the file beneath the pod's cgroup directory descriptor and closes
it again, as `pids.events.local` (D2), so the runner's budget of
ADR-042 D10 is unchanged; a count that cannot be read gives `false`, so
the command stays `Host` (fail closed). Adapters with no such limit
report `false`. The rule: a command of the adapter's own that its wall
limit ended is `Workload` when `throttled` is true and `Host` when it is
false, each with the mark (`tool_clock_origin`, `tool_failed`).
Measured on 7.3.6 (`an_exec_reports_the_pods_cpu_limit`): at
`cpu_millis` 200 an `rm` in an idle pod is not throttled, the same `rm`
beside 4 spinning services is, and so is a `sleep` that its wall limit
ends there; at the floor of `cpu_millis` 10 an idle `rm` is throttled
already, by its own exec setup, so a configuration at the floor makes
every such timeout `Workload`. That is the configuration's choice of
limit, never the host's. Memory pressure is not counted: `memory.events`
`max` rises while page cache fills the limit with no stall at all (D2),
so a rise would make an unhindered command `Workload`.

A command that opens a file of the pod's (the report, a probe file, the
data adapter's seed file) could also be held by a FIFO the pod's own
processes put at that path. Each such script opens the path once, read
and write (`<>`: an `O_RDWR` open of a FIFO returns at once on Linux),
requires the open descriptor to be a regular file (`[ -f
/proc/self/fd/3 ]`) and reads or writes only through it, so a FIFO fails
the command at once with an exit, the workload's, and the type is the
descriptor's own, not asked again in a second exec (review run 3,
finding 4; `READ_REGULAR`, `PROBE_START`, `PROBE_APPEND`, `PROBE_LOOK`,
`PREPARE`, `APPEND`). The cost: `<>` needs write permission, so a report
the pod's user cannot write is not read, which is no report, and a name
that went between a look and the open is created empty, which the pod's
own processes could as well have done. A plant writes its content
through the one open that creates its temporary file (review run 3,
finding 2): `mktemp -u` draws the name, anything at it fails the script,
and `>` under `set -C` creates it with `O_EXCL` when it is absent at the
shell's own look; the window from the script's look to the create needs
the drawn name, which no pod process can read. The script before had
`mktemp` create the file and then opened it again by name, when a pod
process could see it in the directory and swap it for a FIFO.

A report read that the clock ended is `Failed` with the mark under an
exit status the verdict judges, never `NoReport`: the suite may have
written its report whole (review run 2, finding 3). Under a status the
verdict does not judge (a crash), the run stands on its status, as with
any report that cannot be read, also when the read timed out (review
run 3, finding 3; `an_unjudged_exit_ignores_the_reads_clock`). A report
path that is no regular file is the suite's `NoReport` under a judged
status. Review run 2 found the mark lost on these commands: a timed-out
`rm` was `Failed { Workload }` without it, a timed-out `cat`
`NoReport { Workload }`, and the data adapter's seed file writes at
their full `wall_ms` were `Workload` (`suite_tool_timeouts_keep_the_clock`,
`probe_and_plant_timeouts_keep_the_clock`,
`prepare_timeouts_keep_the_clock`,
`a_timed_out_seed_write_is_judged_by_the_pods_cpu_limit`,
`an_uncut_transport_failure_is_the_workloads`; the scripts on a real
shell: `opened_lines_decide_on_their_descriptor`,
`opened_lines_ignore_a_swap_after_the_open`,
`seed_writes_ignore_a_swap_after_the_open` (a seam in the test's copy of
the script moves the file away right after the open),
`plant_script_writes_through_one_exclusive_open`,
`seed_writes_refuse_a_fifo_at_once`). A host that starves a pod whose
own limit also held it back is `Workload`; one that starves a pod under
no limit of its own is `Host`. So a timeout goes to the workload only
where the configuration's own limit was met; a host failure voids a
benchmark row and never passes a fix.

The mark does not change the origin; it says only that a clock ended the
failure. A separate variant was rejected because it would split each
marked variant in every reader that matches on it, and a third origin
because the side and the clock are two questions. #311's `clock_bound`
(ADR-078 D5) will read `ReplicaError::timed_out()` alone after its
rebase, in place of the `Prepare` and `Unhealthy` variants it reads now:
`classify.rs` `replica_error` sets the row's clock flag when it is
true, so such a row is judged by the clock rule instead of being charged
to the agent, and a `Prepare` that failed for another reason (an image
the configuration pinned that does not exist) no longer is.

## Consequences

- **Positive:** a rewording cannot move a failure across the line, and
  the three findings follow from the types: `problem_origins`,
  `oom_is_unverified_past_ten_keeper_periods`,
  `hits_of_the_host_make_the_failure_the_hosts`,
  `a_failed_destroy_keeps_the_origin`, `export_keeps_the_origin` and
  `unexportable_trees_are_the_workloads` pin them on the adapters. The
  findings of review run 1 of #317 are pinned by
  `a_pod_its_own_processes_fill_is_the_workloads` and
  `the_runners_exec_failures_are_the_hosts` (host tests),
  `spawn_origin_forms`, `at_limit_between`, `problem_origins` (its
  `Changed` row),
  `copy_in_origins`, `copy_in_to_a_taken_target_is_the_hosts`,
  `spec_problem_origins`, `a_timed_out_step_keeps_its_variant_and_clock`
  and `a_timed_out_restore_carries_the_clock`. The origins QA of #317
  found unpinned are pinned by `variant_origins` (the variants that
  carry no origin), `a_failed_pull_is_judged_by_its_kind`,
  `an_unparsable_source_is_the_workloads`,
  `an_uncut_transport_failure_is_the_workloads`, the two
  `a_failed_cleanup_keeps_the_first_origin` tests and the origin assert
  in `records_of_a_service_that_died_at_once`.
- **Positive:** the findings of review run 2 of #317 are pinned by
  `a_pod_churning_at_its_limit_is_judged_alike`,
  `a_limit_above_the_pod_is_the_hosts` (host tests),
  `pids_counted_apart_reads_the_mount` (with the open `create` holds),
  `parse_limit_event_forms`, `oom_kill_without_the_group_is_seen` (its
  `oom` count),
  `prepare-broker-is-the-runners`, `prepare_without_egress_has_no_broker`,
  `artifacts_need_the_runners_fetcher` and D6's tests.
- **Positive:** every construction site states a side. Of the 52 runtime
  errors and the 20 tree problems, each was decided in a `match`, not
  left to a default.
- **Negative:** on kernels before 6.13, and under `pids_localevents`,
  every `EAGAIN` start is `Host` (D2): a workload that fills its own
  `processes` limit voids its row there instead of counting. The 6.1
  floor is such a kernel.
- **Negative:** the counts say that the pod's limit refused something
  during the call, not that it refused the call. A host refusal of the
  call while another task of the pod meets the pod's own limit is
  `Workload` (D2).
- **Negative:** `throttled` says that the pod's own CPU limit held the
  pod back during the exec, not that it made the exec miss its wall
  limit. A command of the adapter's own that a starved host keeps past
  120 s while the pod also meets its own limit is `Workload` (D6), and
  at `cpu_millis` 10 every such timeout is: there the configuration's
  limit holds back the exec's own setup already.
- **Negative:** an `execve` of a workload program that fails for a reason
  other than `EAGAIN`, `ENOMEM` and `E2BIG` is `Workload` for every
  errno: the program the caller chose is the cause (`ENOENT`, `EACCES`,
  `ENOEXEC`).
- **Negative:** `Problem::Io` is `Host` for every call. An I/O error on a
  file the workload made in a way the tree rules do not name is the
  host's. The rules name what a tree can do wrong (D2), so an I/O error
  outside them is the read or the disk.
- **Negative:** a refused image signature is `Host` (D2). A row whose
  configuration pins an unsigned image under a `Required` rule is
  therefore void, not the agent's. Telling the two apart needs a kind in
  `ImageError`, which no caller other than the benchmark needs today.
- **Negative:** every adapter of these ports, current and future, has to
  decide the origin at each construction site. That is the intended
  cost.
- **Negative:** a verified group kill beside an ended anchor does not
  prove that the kill ended the anchor (D2). An anchor the host ended, in
  a pod that then ran out of memory before the counts were read, is
  `Workload`. Reading the counts after the look adds the time between the
  two, and up to 5 s where a kill is already counted. The anchor's exit
  status would not tell the two apart, as both ends are SIGKILL.
- **Negative, closed by ADR-132 (#460):** an OOM kill alone does not prove
  that the pod's own limit was hit. The kernel counts a kill caused by a
  limit above the pod on the pod as well (a probe with only the parent
  limited read `oom` 0, `oom_kill` 3, `oom_group_kill` 1 on the pod). The
  checks called it the pod's memory limit and `Workload` until they read
  the pod's own `oom` too. What is left is ADR-132 D3: a pod that reached
  its own limit without a kill and is later killed from above is
  `Workload`.

## Alternatives considered

- **Keep the text tables and test them against every message.** This is
  what review run 2 left. Review run 3 found three misplacements in it,
  and every new message would need a new entry. Rejected at the STOP.
- **A kind enum per error instead of a side.** This is finer than any
  caller needs. The harness asks only whose a failure is, and a kind
  would still need a mapping to a side in every caller.
- **An `Unknown` origin.** It would leave the decision to every reader,
  which is the text tables' problem again. Where an error type cannot
  know, the adapter decides and says why (`image_origin`, D2).
- **Call an anchor's end the workload's beside any counted kill (#457).**
  A kill of a single process says nothing of the anchor, so this would
  report a guess as certain.
- **Repeat the read only in the test (#457), as #348 did.** There the
  adapter's verdict was right and the test read too early. Here the
  verdict is wrong, and a benchmark row would be void for it.
- **Record `Host` as the right origin of that window (#457).** The kernel
  did count a group kill on the pod in the failing run, after the check
  had read 0.

## Accept when

The `Sandbox` contract with the origin checks passes on the Linux
adapter on both CI `sandbox` legs, and the first paid benchmark row is
classed from origins alone.
