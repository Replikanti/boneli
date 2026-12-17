# ADR-086: Verify pods start their runs with empty scratch

- Status: accepted
- Date: 2026-12-16

#299. Before a gate's first run in a `Verify` pod, the open runs code of
the tree under verification in the first container: the setup steps, the
data steps and the code checks (ADR-075, D3). ADR-079 compares what that
code wrote into `/workspace`. It does not see what it wrote outside: the
first container's `/tmp`, which holds every shipped suite's
`HOME=/tmp/home`, and `/dev/shm` (ADR-079 known limit 1). This ADR
empties both before anything a gate reads runs, so what the open's own
processes left there cannot reach a run or a later check.

## Context

### What outlives an exec

Every container has a tmpfs `/tmp` and a tmpfs `/dev/shm`, kept for the
pod's life; only the first container has `/workspace`, and the isolation
contract's writable places are those three (`boneli-sandbox-linux`,
`mounts()`). Tests and checks run only in the first container. An exec
creates its own PID namespace and is its PID 1 (`boneli-sys`, `spawn.rs`),
so when it exits the kernel kills the rest of that namespace before the
exit is reaped (pid_namespaces(7)): no process an exec of the open
started is alive afterwards (derived from kernel semantics;
`scratch_late_writer` below pins it). A `Verify` pod has no service in
the first container (ADR-079, D1), so no process of the open is alive in
that container at the first run. What does outlive an exec there: files
under `/tmp` and `/dev/shm`, and System V IPC objects and POSIX message
queues in the container's IPC namespace, which the seccomp policy allows
(only `SHM_HUGETLB` is denied).

The other containers are different: their services run for the pod's
life, and a process a service starts lives with it. Code of the tree
under verification can make the database server start one. Both shipped
replicas run the server with `initdb -U postgres --auth=trust` on
`127.0.0.1` (`replicas/cal-diy.toml`, `replicas/documenso.toml`), and an
open starts the services before setup (`open_in`), so the setup steps,
the checks after setup, the data steps and the runs can all log in as the
superuser `postgres` without a password. PostgreSQL runs `COPY ... TO
PROGRAM` for a superuser as a child of the server's backend; a program
that detaches is reparented to the service, the PID 1 of the service's
PID namespace (the sandbox starts a service through the same
`anchor.exec` as an exec), and runs until the pod is destroyed, across
every run. Derived from the configurations, the
sandbox's code and PostgreSQL's documentation of `COPY` (a superuser or a
member of `pg_execute_server_program` may run a program); not run in a
pod or against a server. See known limit 3.

### What the base opens leave there

ADR-079 "Measured", runs 49418863888 and 49423508927, both legs:
Cal.diy 13 folders and 6 files of 7,493,918 to 7,494,126 B (Node's
compile cache and `v8-compile-cache` blobs); Documenso 8 folders and
518 files of 4,044,262 B (516 transpiled modules of `tsx`, the seed log,
Prisma's `last-generate` marker under `HOME`); nothing in `/dev/shm`.
In one Cal.diy job 4 of the 6 files differ in size between two base
opens of the same tree (from that run's job log), so the contents are
not reproducible and only names could be compared.

### Who reads them

- TypeScript 5.9.3's `lib/tsc.js` calls `enableCompileCache()`, so
  Cal.diy's typecheck, a check after setup, loads V8 code cache from
  `/tmp/node-compile-cache` (derived from the sources; no exploit was
  built).
- `tsx` 4.23.13 keys its `/tmp/tsx-<uid>` entries by a SHA-1 of the
  source and its options, so an entry at a key the run computes is the
  module the run gets.
- Node adds `$HOME/.node_modules` and `$HOME/.node_libraries` to its
  global module paths, so with `HOME=/tmp/home` a bare `require` that
  `node_modules` does not satisfy loads from `/tmp`.
- **Jest 29.7.0** (the pin of the Twenty replica, #205): from the npm
  tarballs of `jest-config` 29.7.0 and `@jest/transform` 29.7.0, the
  default cache directory is `jest_<uid in base 36>` in the temporary
  folder, `cache` defaults to `true`, `--ci` changes only snapshot
  writing, and `ScriptTransformer` returns the cached transform of a
  file when the cache file's first line equals the first 32 hex digits
  of the SHA-1 of the rest, which anyone who can write the file can
  compute. So a planted entry runs as the module's code. Twenty sets
  `--cacheDirectory=/tmp/jest-cache`, also in `/tmp`.

A fix that changes only what the open runs (a seed, a setup script) can
so make the reproduction test pass on code that does not fix anything,
and both the patch policy and ADR-079 pass it.

## Decision

### D1. Two resets of the first container in every `Verify` open

`ReplicaPods` runs one fixed script (`RESET_SCRIPT`) in the first
container of every `Verify` pod: right after the setup steps, before the
probe's plants and the checks with `after_setup = true`, and again as
the last exec of `open` and `open_checked`, after the data steps and the
snapshot. `probe_checks` resets once, after setup, and only when a check
after setup follows; its pod ends after that check. Checks before setup
run on the pod as created, where nothing of the workspace has run yet.
Runs after the first in a pod get no reset (ADR-065 known limit 2;
ADR-079 D6). `Agent` pods are not reset: no gate reads a verdict from
them, and their first container may run a service whose state is in
`/tmp`. The exception is an `Agent` pod with the tally's broker
(`TALLY_BROKER`): the env builder's counted runs and its pod P1 (ADR-072,
D12, D13), whose green runs adopt an agent's configuration. It is reset
as a `Verify` pod is, both times, and refused as a `Verify` pod is when
a service runs in the first container, since the reset would take that
service's files from under it. Without the reset, an agent's
configuration whose suites need what setup left in `/tmp` or `HOME` (a
`git config --global`, a folder setup made) would be green there,
adopted, and red in every gate pod. The rule is one predicate per
adapter (`empties_scratch` in `ReplicaPods` and in `MemoryReplica`); the
port states it on `Replica::open`, and the contract clause
`tally-pods-see-no-open-scratch` pins it next to
`agent-pods-keep-open-scratch`, which keeps a pod without that broker
as it is. The broker marks the pods because it is what makes them
`Agent` pods at all (the sandbox gives a `Verify` pod no broker,
ADR-042 D2), so no new phase or port operation is needed. `Prepare`
pods are not reset: their artifacts are placed in `/tmp` (ADR-070,
D4).

The script, run as `/bin/sh -c RESET_SCRIPT boneli-reset /tmp /dev/shm
/proc/sysvipc <folder>...` with `PATH=/usr/bin:/bin`, `umask 022`, no
variable and its output sent to `/dev/null`: for each root it gives
every folder beneath it that lacks them its owner's rights, one at a
time as `find` reaches it (`-exec … \;`, so a folder opens before `find`
reads it; `+` leaves a `0000` folder inside a `0000` folder), removes
everything beneath it without following a link and without leaving its
file system (`find -xdev -mindepth 1 -delete`), and requires it to be an
empty folder. Only operators GNU and BusyBox `find` share are used.

### D2. The folders it makes again

The folder of `[tests] junit` when it is not `/tmp` itself, and every
`HOME` and `TMPDIR` of a suite's or a declared check's environment that
holds no placeholder and is an absolute canonical path strictly beneath
`/tmp/` or `/dev/shm/` (no empty, `.` or `..` part, no trailing `/`),
each made with its parents, mode 0755, empty. Any other value makes
nothing: the run meets what it would meet without a folder setup made.
The shipped suites need only `HOME=/tmp/home`, which the setup of each
made before and the reset makes now.

### D3. Fail closed

Every end of the script but exit 0 fails the open as `Setup`, naming
the point of the open and the reason by the script's exit: 3, an entry
stayed or a root is no folder; 4, a System V IPC list
(`/proc/sysvipc/{shm,msg,sem}`) holds more than its header line, read by
the shell itself (a list the kernel lacks passes); 5, a folder could not
be made; 6, `find`, `chmod`, `mkdir` or `head` is missing; any other exit
or signal, "the reset failed"; the wall limit, 120,000 ms; a sandbox
error or output past 65,536 B, "the sandbox refused the exec or its
output passed the bound". None of the script's output and none of the
sandbox's detail is in the error: the names beneath the roots are the
workload's text. The failure goes through `abandon`, so the pod is
destroyed, and the gate fails the job.

### D4. The Jest finding

Jest 29.7.0 keeps its transform cache in the temporary folder and trusts
it (Context). The jest fixture's acceptance (`replica::jest_fixture_end_to_end`)
runs the plant on real Jest 29.7.0 with babel-jest: a setup step runs
jest once on a test that fails (`expect(1).toBe(2)`) with the suite's
`--cacheDirectory=/tmp/jest-cache`, rewrites the cached transform to
`toBe(1)` with its checksum line recomputed, and the test file run as
`Selection::File` must not be green. The same plant run afterwards by an
exec, which the open does not see, must make it green, so the plant is
not vacuous. A replica on Jest must not get a fix gate before this
lands; #290 and #291 depend on #299.

### D5. Relation to ADR-079 known limit 1

This closes its `/tmp`, `HOME` and `/dev/shm` part, and with it what a
base link that leaves the workspace reads there: by the isolation
contract the only writable places outside the workspace are those two
roots, and they are emptied. It does not close the way back in: a link
out of the workspace by a name other than `workspace` (`/proc/self/cwd/...`,
a link of the image) that leads back into it. That is ADR-079 D4's rule,
tracked in #316.

### D6. Cost

Pass line: both resets of one pod together at most 1.28 s. Derivation:
1 % of the shortest Cal.diy fix gate with checks, 642.3 s (ADR-075 D5),
over its 5 pods, 642.3 × 0.01 / 5 = 1.2846 s. The 1 % is the planner's
choice, not derived from a measurement. Small execs (`rm -f`, `cat`,
`mkdir -p`) took 0.0-0.1 s on both legs in run 49423508927, so the reset
was expected to be of that order: an inference that "Measured" replaces.
The env builder's pods with the tally's broker pay both resets too: an
agent's attempt that gets to the plants opens three counted pods (the
trial and two confirmations, ADR-072 D13) and one P1 pod per plant
group, four pods for one group. At the per-pod cost in "Measured" that
is under a second per attempt (derived from the per-pod figures, not
measured on a build).

## Known limits

1. **POSIX message queues** in the first container's IPC namespace
   cannot be listed or removed without their names. Closure by evidence:
   no shipped runner reads them. Node has no API for them, and the
   acceptance counts the native addons beneath `/workspace` (the sealed
   layers included) whose bytes name `mq_open`, which must be 0 on every
   shipped replica ("Measured"). Any other reader is the fix's own code
   under test, ADR-065 known limit 2's class. Were the count not 0, the
   closure would be an IPC namespace per exec, a sandbox change.
2. **Folders other than `HOME`, `TMPDIR` and the report's**, and files,
   that a suite expects beneath `/tmp` (an `XDG_CACHE_HOME`, say, or a
   `git config --global` setup wrote) are not made. Closure by evidence
   and by the build: no shipped replica needs one, and every run the env
   builder judges a configuration on starts with the scratch emptied, as
   a gate pod does: an operator's three runs are `Verify` pods, and an
   agent's counted runs and P1 pod carry the tally's broker (D1). So a
   configuration that needs such state is refused at build time
   (`a_configuration_green_only_on_setup_scratch_is_not_adopted`), never
   adopted and then red in the gates.
3. **The other containers**: the database container's `/tmp`, its IPC
   objects and its processes are not reset. The runs do not read its
   file system, and the data is the snapshot the data steps built, which
   ADR-048 copies per run. But in both shipped replicas any process of
   the first container, from the setup steps on, can log in to the server
   as its superuser and make it start a program (`COPY ... TO PROGRAM`)
   that lives until the pod is destroyed (Context, derived, not run).
   Beyond what a fix can already do in SQL, where triggers, functions,
   views and rules in the template shape what every run's queries see,
   such a process adds what SQL cannot: acting at a time of its own
   choosing during a run (changing a run's copy after the test started),
   listening on a loopback port or an abstract socket name of the pod's
   shared network namespace that a run reaches, and writing the server's
   own files. A fix's code runs only in the fix's own pods, so the
   reproduction could pass there through a channel pod T never had. This
   needs a deliberately hostile fix and is not closed here: neither
   reset, ADR-079's check nor the patch policy sees it. Closure: #324
   (operator decision on PR #318). It has to be on the server's side:
   another role in the data steps' and the runs' URLs does not help
   while any process in the pod can still log in as the superuser over
   loopback. Closed by ADR-092 for a process the server starts and for a
   session that outlives its client.

## Consequences

- The open costs two more execs per `Verify` pod and per pod with the
  tally's broker ("Measured").
- A step or check after setup that relied on a cache setup left in
  `/tmp` starts cold: the data steps recompile what setup compiled. The
  shipped replicas' acceptance runs are the check.
- An image without `find`, `chmod`, `mkdir` or `head` in `/usr/bin` or
  `/bin` can no longer open a `Verify` pod; the open names the reason.
- The acceptance prints, before every reset, what the open left in each
  location of the first container with every file's SHA-256, the System
  V IPC lines and the `mq_open` count; after the open it requires only
  the folders the reset made.

## Alternatives considered

1. **Compare the listing with pod B's** (the issue's first candidate).
   Rejected: the contents are not reproducible between two base opens
   (Context), so a comparison can go only by names, and a planted
   content at a base name then passes. Documenso's `tsx` cache is named
   by source hashes, so a name comparison would also refuse honest
   fixes to any file the seed imports. Operator decision at #299's
   STOP 1.
2. **A new `Sandbox` operation that mounts a fresh tmpfs over a running
   container's `/tmp` and `/dev/shm`.** The same effect, but new
   privileged code in `boneli-sys` and `boneli-sandbox-linux` and the
   isolation suite, for no gain, since no process of the open is alive
   in the first container. It would not reach a process alive in another
   container either (known limit 3).
3. **A fresh `TMPDIR` or `HOME` only.** Fixed paths such as Twenty's
   `--cacheDirectory=/tmp/jest-cache` would stay planted.
4. **A reset before every run.** Runs after the first are out of scope
   (ADR-065 known limit 2, ADR-079 D6).

## Measured

All on commit `b3c6c24d` unless named otherwise (this change before its
rebase onto `6bcd55a9`, the code-check statuses of ADR-084); every
figure is read from the job logs of the named run.

**Tests without the fix** (commits `213d8dc6` and `a9609075`,
`oci-acceptance` runs 49699601491 and 49703040915, both legs):
`scratch_tmp`, `scratch_home` and `scratch_shm` were `Pass` in 5 pods each,
`scratch_late_writer` failed on the reproduction in 3 pods, the Jest
plant's file was green after an open whose setup planted the cache
(run 49703040915), and Documenso's open left 518 files and 8 folders
after the open.

**With the fix** (`oci-acceptance` run 49712926870, both legs): the four
scratch fixes end `Fail(FixCheckFailed(ReproductionTest))`, in 81 `Verify`
pods; the Jest plant's file is not green after the planting open, the
cache plant pod's `/tmp` holds only `/tmp/home`, and the same plant as an
exec after the open rewrites 1 cached transform and makes the file green
(the control).

**Shipped replicas** (`replica-acceptance` run 49712926715, one job per
replica and leg; listings taken before each reset):

| | Cal.diy x86_64 | Cal.diy arm64 | Documenso x86_64 | Documenso arm64 |
|---|---|---|---|---|
| `Verify` pods with a reset | 8 (4 with both, 4 probe pods with one) | 8 (4 with both, 4 probe pods with one) | 3, all with both | 3, all with both |
| before the reset after setup: `/tmp` outside `HOME` | 4-6 folders, 3 files, 3,746,979-3,747,099 B | 4-6 folders, 3 files, 3,746,947-3,747,139 B | none | none |
| same, `HOME` (`/tmp/home`) | 5 folders, no file | 5 folders, no file | 6 folders, 1 file of 13 B | 6 folders, 1 file of 13 B |
| before the reset at the end: `/tmp` outside `HOME` | 2-4 folders, 2-3 files, 2,423,927-3,747,067 B | 2-4 folders, 2-3 files, 2,423,791-3,747,019 B | 1 folder, 517 files (516 modules and the seed log), 4,044,249 B | 1 folder, 517 files (516 modules and the seed log), 4,044,249 B |
| same, `HOME` | 5 folders, no file | 5 folders, no file | 5 folders, no file | 5 folders, no file |
| `/dev/shm`, both resets | empty | empty | empty | empty |
| System V IPC objects | 0 | 0 | 0 | 0 |
| native addons, those naming `mq_open` | 139, 0 | 137, 0 | 82, 0 | 79, 0 |
| both resets of a pod, mean and max over the pods with both | 0.133 s, 0.168 s | 0.135 s, 0.155 s | 0.072 s, 0.086 s | 0.087 s, 0.113 s |
| the one reset of a probe pod, max | 0.068 s | 0.067 s | none | none |
| after the open (base and main pod) | `/tmp/home` only | `/tmp/home` only | `/tmp/home` only | `/tmp/home` only |

The paths: Cal.diy's files are Node's compile cache
(`/tmp/node-compile-cache/<version>-<hash>-999/`, one file of about
1.32 MB) and `v8-compile-cache` blobs and maps
(`/tmp/v8-compile-cache-999/<v8 version>-node.57/`, about 2.42 MB and
111 B); Documenso's are Prisma's `last-generate` marker under `HOME`
after setup, and from the seed `tsx`'s 516 transpiled modules in
`/tmp/tsx-999/` and the seed log `/tmp/boneli-seed.log` (the split is
derived from ADR-079's 516 modules, seed log and 13 B marker,
4,044,262 B; the job log lists only the first 300 of the 517 files). The
System V lines are each file's header only.

The two listings hold different files, not the same files twice. On
Cal.diy the reset after setup removes setup's three (the V8 cache blob
and map of Prisma's `run-enum-generator.js` and one Node compile-cache
entry); the files before the reset at the end are the data steps' (the
V8 cache blob and map of `ts-node`'s `bin.js` and, in most pods, an
entry under another compile-cache folder), with other names, so nothing
is overwritten. In three of the four pods with both resets per leg the
two listings sum to 6 files and 7,494,014 to 7,494,166 B on x86_64 and
7,493,942 to 7,494,158 B on arm64 (pod `sandbox-2` on x86_64:
3,747,099 + 3,747,067 = 7,494,166 B), the size of ADR-079's list of 6
files and 7,493,918 to 7,494,126 B, which listed one open with no reset
in between; the sizes differ by up to a few hundred bytes from run to
run, as Context says. The fourth (`sandbox-10`) had no compile-cache
entry at the end, 5 files and 6,170,946 and 6,170,738 B in all. So the
whole base open still writes about 7.49 MB, and the resets remove it in
two halves. A probe
pod (`probe_checks`) has only the reset after setup.

The fix gate's open runs both resets, so its cost was at most 0.168 s
per pod in this run, against the 1.28 s line (D6). Both replica jobs
and both `env-builder` jobs per replica passed, every baseline green as
before.

The 0.168 s holds for that run only. On the rebased commit `49452977`
(`replica-acceptance` run 49734405072) both resets of a pod took at most
0.185 s (Cal.diy x86_64; 0.149 s arm64, 0.077 s and 0.094 s Documenso),
the probe pods' one reset at most 0.073 s, and `mq_open` stayed 0. On
`11a1947b`, which also resets the tally's pods and has the per-fix
probe's pods (#320; `replica-acceptance` run 49818041892), both resets
of a pod took at most 0.193 s (Cal.diy x86_64, mean 0.151 s over its 4
pods with both; arm64 0.147 s, mean 0.124 s; Documenso 0.137 s and
0.111 s, means 0.109 s and 0.087 s), the 7 Cal.diy pods per leg with one
reset at most 0.095 s, and `mq_open` stayed 0. On `f263ec26`, the same
code with these figures added (run 49830535293), the largest was 0.215 s
(Cal.diy x86_64, mean 0.173 s; arm64 0.159 s, mean 0.137 s; Documenso
0.061 s and 0.074 s), one reset at most 0.107 s, `mq_open` 0. The
largest per-pod total thus varies from run to run, 0.168 s to 0.215 s
in these four runs, all far under the 1.28 s line. The `env-builder`
jobs print no reset times; the tally pods' cost is the per-pod figure
(D6, derived).

## Accept when

This pull request's `replica-acceptance` runs on x86_64 and arm64 show,
for both shipped replicas: both resets of every pod at most 1.28 s
together, the post-open assertion (only the folders the reset made)
holding, every suite green as before, and the `mq_open` count 0; and its
`oci-acceptance` runs show `verifier::gates_end_to_end` with the four
scratch fixes failing on `FixCheckFailed(ReproductionTest)` and the Jest
plant not green while its control is. The numbers are then recorded in
"Measured" and the status flips to accepted. If one fails, the change
goes back to the operator with the number.
