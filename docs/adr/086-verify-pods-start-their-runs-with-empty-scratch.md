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
exit is reaped (pid_namespaces(7)): no process an open started is alive
afterwards (derived from kernel semantics; `scratch_late_writer` below
pins it). What does outlive an exec: files under `/tmp` and `/dev/shm`,
and System V IPC objects and POSIX message queues in the container's IPC
namespace, which the seccomp policy allows (only `SHM_HUGETLB` is
denied).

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
`/tmp`. `Prepare` pods are not reset: their artifacts are placed in
`/tmp` (ADR-070, D4).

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

## Known limits

1. **POSIX message queues** in the first container's IPC namespace
   cannot be listed or removed without their names. Closure by evidence:
   no shipped runner reads them. Node has no API for them, and the
   acceptance counts the native addons beneath `/workspace` (the sealed
   layers included) whose bytes name `mq_open`, which must be 0 on every
   shipped replica ("Measured"). Any other reader is the fix's own code
   under test, ADR-065 known limit 2's class. Were the count not 0, the
   closure would be an IPC namespace per exec, a sandbox change.
2. **Folders other than `HOME`, `TMPDIR` and the report's** that a suite
   expects beneath `/tmp` (an `XDG_CACHE_HOME`, say) are not made.
   Closure by evidence: no shipped replica sets one, the tools make their
   cache folders themselves, and the env builder's `Verify` baseline
   fails a new configuration that needs one at build time.
3. **The database container** (its `/tmp` and the database) is out of
   scope: the runs do not read its file system, and the data is the
   snapshot the data steps built, which ADR-048 copies per run.

## Consequences

- The open costs two more execs per `Verify` pod ("Measured").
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
   isolation suite, for no gain, since no process of the open is alive.
3. **A fresh `TMPDIR` or `HOME` only.** Fixed paths such as Twenty's
   `--cacheDirectory=/tmp/jest-cache` would stay planted.
4. **A reset before every run.** Runs after the first are out of scope
   (ADR-065 known limit 2, ADR-079 D6).

## Measured

All on commit `b3c6c24d` unless named otherwise (this change before its
rebase onto `6bcd55a9`, the code-check statuses of ADR-084); every figure is read from the job logs
of the named run.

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
| `Verify` pods with a reset | 8 (4 with both) | 8 (4 with both) | 3 | 3 |
| before the reset after setup: `/tmp` outside `HOME` | 4-6 folders, 3 files, 3,746,979-3,747,099 B | 4-6 folders, 3 files, 3,746,947-3,747,139 B | none | none |
| same, `HOME` (`/tmp/home`) | 5 folders, no file | 5 folders, no file | 6 folders, 1 file of 13 B | 6 folders, 1 file of 13 B |
| before the reset at the end: `/tmp` outside `HOME` | 2-4 folders, 2-3 files, 2,423,927-3,747,067 B | 2-4 folders, 2-3 files, 2,423,791-3,747,019 B | 1 folder, 517 files, 4,044,249 B | 1 folder, 517 files, 4,044,249 B |
| same, `HOME` | 5 folders, no file | 5 folders, no file | 5 folders, no file | 5 folders, no file |
| `/dev/shm`, both resets | empty | empty | empty | empty |
| System V IPC objects | 0 | 0 | 0 | 0 |
| native addons, those naming `mq_open` | 139, 0 | 137, 0 | 82, 0 | 79, 0 |
| both resets of a pod, mean and max | 0.099 s, 0.168 s | 0.100 s, 0.155 s | 0.072 s, 0.086 s | 0.087 s, 0.113 s |
| after the open (base and main pod) | `/tmp/home` only | `/tmp/home` only | `/tmp/home` only | `/tmp/home` only |

The paths: Cal.diy's files are Node's compile cache
(`/tmp/node-compile-cache/<version>-<hash>-999/`, one file of about
1.32 MB) and `v8-compile-cache` blobs and maps
(`/tmp/v8-compile-cache-999/<v8 version>-node.57/`, about 2.42 MB and
111 B); Documenso's are Prisma's `last-generate` marker under `HOME`
after setup and `tsx`'s 517 transpiled modules in `/tmp/tsx-999/` from
the seed. The System V lines are each file's header only. The fix gate's
open runs both resets, so its cost is under 0.17 s per pod on every leg,
against the 1.28 s line (D6). Both replica jobs and both
`env-builder` jobs per replica passed, every baseline green as before.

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
