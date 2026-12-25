# ADR-132: An OOM kill is the workload's only at the pod's own limit

- Status: proposed
- Date: 2026-12-25

Amends ADR-087 D2: "A verified OOM kill is `Workload`" now asks whose limit
ran out. #460.

## Context

The checks after every operation called any OOM kill counted in the pod
"the pod's memory limit" and, with the statistics keeper within its bound,
`Workload` (ADR-087 D2). The kernel counts a kill on the cgroup of the
killed process whatever limit caused it: the pod's own `memory.max`, one of
the runner's cgroup or an outer one, or the memory of the host. So a runner
that ran short of memory blamed the workload under test, and a benchmark
row that the host had spoiled counted against the agent.

What tells them apart is `oom` in the same `memory.events`. The kernel
counts it on the cgroup whose limit ran out and on the cgroups above that
one, never on those below. A host test fills a pod of 512 MiB under a
cgroup limited to 96 MiB, with `memory.oom.group` 0 and 1 on that cgroup.
Main's checks said this of it (the CI runs of this change's first commit,
which holds the test alone):

| Kernel | `memory.oom.group` above | Pod: `oom` / `oom_kill` / `oom_group_kill` | Above, `memory.events.local`: `oom` / `oom_group_kill` | Main's verdict |
|---|---|---|---|---|
| 7.0.0-1024-azure, x86_64 | 0 | 0 / 3 / 1 | 1 / 0 | `Workload`, "the pod's memory limit killed 3 processes" |
| 7.0.0-1024-azure, x86_64 | 1 | 0 / 3 / 0 | 1 / 1 | `Host` for the anchor's end, the same words |
| 7.0.0-1020-azure, aarch64 | 0 | 0 / 3 / 1 | 1 / 0 | `Workload`, the same words |
| 7.0.0-1020-azure, aarch64 | 1 | 0 / 3 / 0 | 1 / 1 | `Host` for the anchor's end, the same words |
| 6.1.0-56-amd64 (the floor) | 0 | 0 / 3 / 1 | 1 / 0 | `Workload`, the same words |
| 6.1.0-56-amd64 (the floor) | 1 | 0 / 3 / 0 | 1 / 1 | `Host` for the anchor's end, the same words |

Measured during planning on 7.3.6 (x86_64), a loaded host:

| Case | Pod: `oom` / `oom_kill` / `oom_group_kill` | Above, `memory.events.local`: `oom` / `oom_group_kill` | Runs |
|---|---|---|---|
| Limit above, group kill on the pod (the adapter) | 0 / 3 / 1 | 1 / 0 | 39 of 39 |
| Limit above, group kill also set above (the adapter) | 0 / 3 / 0 | 1 / 1 | 39 of 39 |
| The pod's own limit only (bare cgroups) | 1, 3 or 10 / 3 / 1 | 0 / 0 | 5 of 5 |
| Both limits equal, 32 MiB (bare cgroups) | 0 / 3 / 1 | 1 or more / 0 | 5 of 5 |

In all 78 runs of the adapter there the detail named the pod's memory
limit. The keeper was past its bound in each, which alone gives `Host`; the
`Workload` verdict was first seen on CI.

## Decision

**D1. The rule.** An OOM kill is the workload's only where the pod's own
`oom` count is at least 1. The counts come from two reads of
`memory.events`, the kills first and `oom` second.

| Kills, read first | Pod's `oom`, read second | Keeper gap | The kill | An ended anchor | Wait for the group count (ADR-087 D2) |
|---|---|---|---|---|---|
| 0 and 0 | anything, unreadable included | any | no hit | `Host` | no |
| unreadable, a line missing or doubled | any | any | `Host`, "cannot be read" | `Host` | no |
| any above 0 | 1 or more | up to 50 ms | `Workload`, "the pod's memory limit" | `Workload` once a group kill is counted, else `Host` | only if an anchor ended and no group kill is counted |
| any above 0 | 1 or more | over 50 ms | `Host`, "unverified" | `Host` | no |
| any above 0 | 0 | any | `Host`, "memory ran out above the pod" | `Host` | no |
| any above 0 | unreadable or missing | any | `Host`, "whose limit was reached cannot be read" | `Host` | no |

The condition is one function, `Counts::by_the_pods_limit`, which the kill's
verdict, the ended anchor's and the wait use. The wait needs it: with
`memory.oom.group` set above the pod the group kill is counted there only,
so a pod whose anchor ended would wait its whole 5 s for a count that never
comes. The two new details carry no "unverified": that word is about the
keeper as a suspect for a kill at the pod's own limit.

**D2. The order of the reads.** For a kill at a cgroup's own limit the
kernel counts `oom` on it, then `oom_kill`, then sends SIGKILL, then counts
`oom_group_kill` (`mem_cgroup_oom` and `memory_max_write` in
`mm/memcontrol.c`, `oom_kill_process` in `mm/oom_kill.c`; read in v6.1,
v6.12, v6.18, v7.0 and v7.3, the same in each). So once the first read shows
such a kill, its `oom` is there for the second. A kill that falls between
the two reads:

- the first read saw no kill: no hit now, and the next check finds it, as
  before this change;
- the first read saw a kill from above, and the pod then reached its own
  limit: `Workload`, the ambiguous case below.

`read_counts` makes the three reads in this order, and
`the_own_count_is_read_after_the_kills` pins it on a model of the kernel:
15 pairs of moments, never `Host`. The other way round 3 of them are.

**D3. The ambiguous case is `Workload`.** A pod that reached its own limit
without a kill, because another task freed memory in time, and is later
killed from above reads `oom` above 0 beside a kill. An ordinary overrun
reads the same, so `Host` here would be `Host` for every overrun. ADR-087
D2 decides `processes` the same way: the pod was at the limit its
configuration chose. The pod fails for good either way, and no gate passes
on it.

**D4. A count that cannot be read is `Host`.** It costs a void row at worst
and never blames a workload without evidence. A workload cannot bring it
about through the file's mode: `create` holds the descriptor
(`oom_count_survives_chmod`).

**D5. No public type of `boneli-sys` changes.** `Cgroup::oom_kills` and
`Cgroup::memory_oom_events` were there, both on the descriptor `create`
holds, so the runner's descriptor budget (ADR-042 D10) stays. The new count
is in the adapter's private `Counts`. The cost is one more read of an open
file per operation.

**Kernels.** All three keys exist in 6.1, the floor (ADR-045). Counts go up
the tree and never down, so a limit above never shows in the pod's `oom`.
The mount option `memory_localevents` changes nothing, as a pod's cgroup has
no children; so, unlike `pids.events.local` (ADR-087 D2), no mount option is
read again.

**Where the numbers come from.** `oom` at least 1: the kernel counts one
before each kill at that limit, and a higher line would call a first kill
`Host`. 50 ms is ADR-007 D8's bound of ten keeper periods and 5 s ADR-087
D2's wait; neither changes. 96, 256 and 512 MiB are the host test's: it
grows to 256 MiB, so it always passes the 96 MiB above and never reaches the
pod's 512 MiB.

## Consequences

- **Positive:** a runner or a host short of memory no longer blames the
  workload, and the detail says where the memory ran out. Pinned by
  `an_oom_kill_from_a_limit_above_the_pod_is_the_hosts` (host test),
  `the_origin_of_a_kill_from_the_counts` (40 rows) and
  `a_kill_from_above_is_the_hosts_at_every_point_of_the_checks` (26 pairs
  of moments).
- **Positive:** the rule covers a host that runs out of memory altogether.
  The kernel then counts no `oom` on the pod either. This is read from the
  source, not measured: it cannot be provoked safely.
- **Negative:** the ambiguous case of D3 is `Workload` though the kill came
  from above.
- **Negative:** where the limit above is no larger than the pod's, the pod's
  own limit is never reached (equal limits: 5 of 5 kills counted above), so
  every overrun there is `Host` and voids its benchmark row. The operator
  guide says what the runner's limit must hold.
- **Negative:** the order of the counts across CPUs is read from the source,
  not proven formally. If a reader ever saw a kill without its `oom`, the
  verdict would be `Host`.

## Alternatives considered

- **`oom` in `OomKills`, from the one read `oom_kills` makes.** This is what
  the issue suggested. `memory.events` prints `oom` before `oom_kill`, so a
  reader held up between the two lines sees a kill without its `oom` and
  calls the workload's own overrun `Host`. No such torn read was seen in 40,
  but the window exists: from `oom` to `oom_kill` it took 0.4 ms in the
  median and 63.9 ms at most over 40 kills on a loaded host.
- **Require `oom` to have risen since the last check,** as failed starts do
  (ADR-087 D2). A check inside that same window would store the new `oom` as
  old, and the next check would call the pod's own overrun `Host`.
- **Read the `oom` of the cgroups above.** They count every pod's and every
  sibling's kills, may lie outside what the runner can see, and show nothing
  when the host itself runs out.
- **Refuse a pod at `create` whose `memory_bytes` a limit above cannot
  hold.** It would not catch several pods that share one limit, and it
  changes admission. It can be a change of its own.

## Accept when

The host tests pass on both CI `sandbox` legs and on the 6.1 floor with the
counts of the first table.
