# ADR-050: The shim: PID 1 of an exec, its own file-system domain and a loopback relay

- Status: accepted
- Date: 2026-12-02, accepted 2026-12-03 with part 2

Implements #9 in two PRs: part 1 adds the runtime side (D2 to D4: the init
primitives of `boneli-sys`, the broker path in `boneli-app`, the shim's
delivery into a pod), part 2 the crate `boneli-shim` (D1, D5 to D8). When
accepted it amends ADR-007 D10 (the shim's ruleset handles no network
right, so it has no port rule) and the second Landlock line of
`docs/ARCHITECTURE.md`; accepted ADRs are not edited.

## Context

ARCHITECTURE ("Isolation", "Sockets instead of a network") has a static
`boneli-shim` inside the sandbox: PID 1 that reaps, a second Landlock
layer applied before the agent starts, and the broker sockets exposed on
loopback, because the agent's tools speak TCP (`HTTPS_PROXY`, an API base
URL) and the pod has no network but `lo` (ADR-042 D2).

Since #8 a pod is a set of anchors, each PID 1 of a PID namespace that
holds only itself, and every exec or service is PID 1 of a PID namespace of
its own, a child of the runner (ADR-042 D3). The runner reaps each through
its pidfd, so nothing in the runner may reap with `waitpid(-1)`
(`anchor.rs`). ADR-047 gives every program a Landlock domain that handles
`EXECUTE` and `REFER` only; ADR-007 D10 sketched the shim's own ruleset
with a port rule per broker.

## Decision

### D1. Who is PID 1

The shim is a program the caller names as an exec's or a service's
program: `/run/boneli/shim [--forward <broker>=<port>]... -- <program>
[<arg>...]`. It is then PID 1 of that exec's PID namespace; it reaps its
program and every orphan the kernel reparents to it, which is that one
exec's tree and nothing else (anchors, services and other execs have PID
namespaces of their own). When the program ends the shim exits with its
status, the kernel kills and reaps the rest of the namespace, and the
runner sees one exit, as before; the wall limit kills the shim from outside
and the tree with it. ADR-047's domain is applied at the shim's `execve`
and every process it starts inherits it.

Anchors stay as they are. The adapter does not wrap every exec in the
shim: only the caller knows its brokers, and the `Sandbox` contract's
fixtures rely on a command being PID 1 itself.

### D2. The init primitives in `boneli-sys` (part 1)

Every call beyond std goes into `boneli_sys::init`, so the shim has no
`unsafe` and no edge into `libc`:

- **`Init::take(forwarded)`** refuses with `Error::NotInit` unless the
  process is PID 1 of its PID namespace and has one thread. The first
  keeps `waitid(P_ALL)` out of the runner, which is never PID 1 of its
  namespace. The second is not in the plan of #9; it was found while
  writing the host tests: a signal blocked in one thread and not in
  another is delivered to the other, and a `SIGCHLD` at its default
  disposition is then dropped, so the `signalfd` would miss children. The
  check is `unshare(CLONE_THREAD)`, which changes nothing and fails with
  `EINVAL` exactly when the thread group has another thread
  (`check_unshare_flags`, unshare(2)); it needs no `/proc` and the policy
  allows it. Then it blocks `SIGCHLD` and the forwarded signals, opens a
  non-blocking, close-on-exec `signalfd` for them, sets `SIGCHLD` to its
  default disposition without `SA_NOCLDWAIT` (at an inherited `SIG_IGN`
  the kernel reaps a child itself and sends no `SIGCHLD`, with
  `SA_NOCLDWAIT` it reaps it before `waitid` can, `do_notify_parent`;
  review run 1, `init_takes_sigchld_back_from_an_inherited_disposition`)
  and sets `SIGPIPE` to ignored, so a write to a closed connection is
  `EPIPE`, not the shim's death.
- **The forwarded set** (`init::FORWARDED`, 20 signals): the standard
  signals 1 to 31 that are asynchronous and can be caught, without
  `SIGCHLD` (the init's own) and `SIGPIPE` (ignored). The fault signals
  `SIGILL`, `SIGTRAP`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGSEGV` and
  `SIGSYS` are raised for the faulting thread and cannot be forwarded
  meaningfully; `SIGKILL` and `SIGSTOP` cannot be blocked.
- **`Init::spawn(&Program)`**: argv and envp are prepared before the fork
  (no allocation in the child, as ADR-007 D4); libc's `fork`, every signal
  blocked around it; in the child every signal but `SIGKILL` and
  `SIGSTOP` at `SIG_DFL`, then the empty mask, then `execve`. An exec
  failure comes back as its errno over a close-on-exec pipe,
  `Error::Exec { errno }`, after the child was reaped. Not std's
  `Command`: it keeps the parent's mask (rust-src 1.98,
  `library/std/src/sys/process/unix/unix.rs`: "Inherit the signal mask
  from the parent rather than resetting it"), so the program would start
  with `SIGCHLD` and every forwarded signal blocked, and it starts the
  child through `posix_spawn` where it can, which glibc runs on `clone3`,
  a call the sandbox refuses and records (ADR-043). glibc's `fork` uses
  `clone`; musl's `_Fork` uses the `fork` system call where the
  architecture has one (x86_64, number 57) and `clone` where it has none
  (aarch64); the census has both as `Own`. Measured for glibc by
  `init_spawn_adds_no_refused_call`: no refused call through
  `Init::spawn`, exactly the `clone3` row through std's `Command` in the
  same sandbox. The static musl shim is measured by part 2's host tests
  on its own artifact (D8): `the_shim_adds_no_refusal` runs it with two
  forwards, its domain, the fork of a program and a relayed connection,
  and the record of refused calls must be empty; it is on x86_64
  (measured), and the aarch64 `sandbox` leg runs the same test, where
  `_Fork` is `clone`. On x86_64 the binary holds one fork-type call, the `fork` system call
  (number 57; no `clone`, no `clone3`, read from its disassembly). The
  probe there is perl without a thread: a glibc program that starts a
  thread tries `clone3` first, a refusal of that program's own (ADR-047),
  not the shim's.
- **`next_signal`, `reap`, `forward`**: `reap` is `waitid(P_ALL, WEXITED |
  WNOHANG)` and returns `None` for "nothing ended" and "no child"; standard
  signals do not queue, so a `SIGCHLD` means "reap until `None`"
  (`init_reaps_every_orphan`: 8 orphans ending together). `forward`
  refuses a pid of 0 or below with `Error::ForwardTarget` before any call,
  because `kill` would signal a process group or every process the shim
  can reach.
- **`poll` and `connect_unix`**: a `poll` over borrowed descriptors whose
  timeout rounds up to whole milliseconds, and a non-blocking,
  close-on-exec Unix stream connect whose full backlog (`EAGAIN`) is
  `None`, never a wait.

The host tests run these in a probe that is PID 1 of a spawned sandbox.
libtest runs every test on a thread of its own, so a libtest probe is
refused by the one-thread rule (`init_refuses_a_second_thread`); the init
probes run from the test binary's `.init_array`, before `main` starts
libtest, and end the process there. No new test executable is needed, so
the AppArmor profile and the kernel-floor leg are unchanged in part 1.
Part 2 adds one test executable, `boneli_shim_tests` (D8).

### D3. One broker path (part 1)

`boneli_app::BROKER_DIR` (`/run/boneli`) and
`BrokerName::socket_inside()` (`/run/boneli/<name>.sock`) are the one
place the adapter's bind (ADR-042 D2) and the shim's connect take the
path from, so they cannot drift.

### D4. The shim in a pod (part 1)

`LinuxSandboxConfig::shim` is an explicit `Option<PathBuf>` with no
default. `LinuxSandbox::new` refuses (`OpenError::Shim`) a path that is
relative or not its own resolved path, not a regular file, owned by anyone
but root or the runner's user (so no other user can replace what every
container executes), writable by group or others, or not executable by
the runner (the owner bit when the runner owns it, else the others bit; a
runner with supplementary groups is refused by the preflight unless
overridden, ADR-042 D9). The owner rule holds only with the directories
above: each must pass the store roots' ancestor rule (ADR-021 D2,
sshd's `StrictModes`: owned by root or the runner, not writable by group
or others unless sticky; `boneli_private_dir::check_ancestor_dirs`,
`OpenError::ShimAncestor`), because whoever may rename an entry of an
ancestor can rename a file of their own into the shim's place after the
check, and every later pod would bind it (review run 1). The shim must
also not lie on a `noexec` mount (`statvfs` `ST_NOEXEC`,
`boneli_sys::fs::mounted_noexec`): the bind keeps that flag, locked
across the user namespace, so every exec of the shim would fail with
`EACCES` in every pod instead of at `new`. Every container's top layer gets an empty mount
point `run/boneli/shim`, and the existing read-only bind puts the file
there (`boneli_sandbox_linux::SHIM_PATH`). Binds are read-only, `nosuid`
and `nodev`, not `noexec`, so the shim runs, and ADR-047's domain allows
it because the bind lies beneath the container's root. A broker cannot
take its place: broker sockets end in `.sock`. Inside, a write, `chmod`,
`touch`, `mv`, `rm` or `ln` over it fails and the host file keeps its
mode, size and times (`the_shim_runs_in_every_container`).

### D5. The shim's own Landlock domain (part 2)

A second, file-system-only domain the shim puts itself in before it
starts the program:

| Rule | Rights |
| --- | --- |
| handled | `AccessFs::all_for(abi)`; no network right, no scope |
| beneath `/` | `EXECUTE`, `READ_FILE`, `READ_DIR` |
| beneath `/tmp`, `/dev` (with `/dev/shm`), `/proc`, and `/workspace` where it exists | every handled right |
| beneath `/run/boneli`, at ABI 9 and above and where it exists | `RESOLVE_UNIX` |

Before it builds the domain the shim reads `/proc/self/mountinfo` and
exits 125 unless the write rules would name the pod's own mounts as the
adapter makes them (ADR-042 D4): `/tmp` and `/dev/shm` read-write tmpfs,
`/dev` a tmpfs, `/workspace` absent or a read-write tmpfs, each a whole
file system (mountinfo root `/`, not a bind of a directory) on a device of
its own, and `/proc` the procfs of the shim's own PID namespace
(`/proc/self` is `1`). Each point is judged by the mount `stat` sees there,
the one the rule tags, so a mount placed beneath the top one
(`MOVE_MOUNT_BENEATH`), listed last, is refused rather than judged in its
place. A writable mount beneath a write rule's directory must be one of
those or the pod's `devpts` at `/dev/pts`. Not told apart: a host tmpfs
bound whole (root `/`) at one of the points, and a host `devpts` bound at
`/dev/pts` (judged by mount point and type only, it would let the agent
open the host's terminals for writing); the adapter binds neither, and
no process of the exec can mount.

**Below Landlock ABI 3** (Linux 6.1 and 6.2, the floor of ADR-044) the
domain does not handle `TRUNCATE`, so `truncate(2)` of a file outside the
rules, through a magic link or in a writable mount, would pass it. There
the shim refuses to start (125) unless two more things hold, which the
adapter's pods meet:

- every descriptor it holds before it opens its own is a pipe, a socket
  or a character device (the adapter hands an exec three pipes): the
  program gets only those three, and the shim's own are reachable at
  `/proc/1/fd`; `truncate` changes none of these kinds;
- no writable mount exists outside the pod's memory, `/proc` and
  `/dev/pts`.

Below ABI 9 the program can also connect to the broker sockets itself,
so a descriptor a broker sent over `SCM_RIGHTS` would reach it outside
these checks. Hence a requirement on every broker: it never passes a
descriptor to a sandbox.

From ABI 3 both are the domain's: the same cases get `EACCES`
(`a_read_only_descriptor_cannot_be_reopened`,
`writes_outside_the_pods_tmpfs_are_refused`, whose expected result
depends on the host's ABI; the floor leg records the ABI 2 side).

- **What it adds** for the agent's whole tree: a file outside the
  container's tree cannot be opened for read or write, or truncated,
  through a magic link (`/proc/<pid>/fd/<n>`, `/proc/<pid>/exe`), because
  Landlock checks the opened file's own path, which no rule covers; so a
  descriptor handed in read-only cannot be reopened writable or emptied
  (the reopen class of CVE-2019-5736, for content), and a writable mount
  outside the list (which ADR-042 D4 forbids) is not writable. Below ABI 3
  the shim refuses those conditions up front instead, as above.
- **What it refuses of a pod today**: nothing; every writable place of a
  pod is in the write list.
- **No network right and no scope**: the agent's work is TCP and UDP to
  any loopback port of the replica, `bind` and `connect`, and services may
  use abstract Unix sockets in the shared network namespace; the network
  namespace leaves nothing else to reach.
- **What it does not add**: Landlock has no right for `chmod`, `chown`,
  times or extended attributes; those stay with the read-only binds and
  ADR-045 D7. A service is covered only when it is started through the
  shim.
- **Cost**: one of the 16 domains a process may have (the workload keeps
  14), one ruleset of at most six rules once per exec.

### D6. The relay (part 2)

One single-threaded `poll` loop: per forward non-blocking listeners on
`127.0.0.1:<port>` and, where the pod's loopback has `::1` (a pod's does
unless the kernel has IPv6 off), on `[::1]:<port>` (ports 1024 to 65535,
a lower one needs `CAP_NET_BIND_SERVICE`, ADR-007 D9), each connection
relayed to the broker's socket through `connect_unix`. Both addresses,
because the pod resolves `localhost` to both (ADR-042) and a client tries
`::1` first: with an IPv4 listener only, a service of the pod on
`[::1]:<port>` would take those clients. A port taken on either address
is the shim's failure (125).

- **At most 64 connections per forward**: the egress proxy's
  `max_connections` (ADR-006 D9: npm's 15 sockets per origin × 2 origins
  plus 34, measured peak 17). More would only move the wait from the
  shim's listen backlog into the broker's; fewer would make npm wait in
  the shim's.
- **16 KiB buffer per direction**: one TLS plaintext fragment (2^14, as
  ADR-006 D7); 2 × 16,384 × 64 = 2 MiB per forward, charged to the pod.
- **No timeout of its own**: the broker owns idle and request timeouts
  (ADR-006 D7, D9), and the shim follows the broker's close.
- **Half-close and resets carried over**: a side's end of stream becomes
  `shutdown(Write)` on the other once its buffer is written; a reset or a
  broken pipe closes the pair. Accepted clients get `TCP_NODELAY`: the
  relay forwards what each side wrote as it came, and the endpoints chose
  their segments already. Each ready connection is pumped at most 8
  rounds per loop pass, so a busy one cannot hold up the others and the
  signals; the listener is not polled while its forward holds 64
  connections, and a refused or busy broker (full backlog) closes the
  client at once.
- **An `accept` that fails** for another reason than an empty backlog
  (`EMFILE`: a process of the exec may lower the shim's soft limit;
  `ENFILE`, `ENOMEM`) leaves the client in the backlog and the listener
  readable; the forward's listeners rest for 100 ms or until a connection
  of the relay closes and frees descriptors, so the loop wakes at most
  about twenty times a second for it instead of spinning.
- **One task**: a thread per connection, as the egress relay has
  (ADR-006 D7), would be 1 + 2 × 64 × N tasks of the pod's `pids.max` at
  the cap (257 for N = 2); the loop is one task whatever the traffic.
- **Descriptors**: `8 + 130 × N` must fit the soft "Max open files" (3
  stdio, the `signalfd`, 4 transient, and per forward 2 listeners and
  2 × 64 connections); the usual soft limit of 1,024 admits N = 7 (918)
  and refuses N = 8 (1,048).
- While the program runs the shim writes nothing to stdout or stderr,
  which are the program's.

### D7. Exit status (part 2)

The program's code; 128 + n when signal n ended it (the kernel drops a
signal a namespace's PID 1 sends itself, so the shim cannot die of the
same signal); 125 for the shim's own failure, 126 when the program cannot
be executed, 127 when it does not exist (the `env(1)` convention).

### D8. A static musl binary (part 2)

The shim's graph is `boneli-sys`, `boneli-app` and `libc`: no C code and
no build script but `libc`'s (ADR-005), so the rustup musl targets link it
with their self-contained musl objects; no `.cargo/config` and no C
toolchain of its own (the x86_64 build: a static PIE of 722,528 bytes,
unstripped). CI builds it natively on each `sandbox` leg
(`cargo build --release --locked -p boneli-shim --target
<arch>-unknown-linux-musl`) and runs the shim's host tests on that
artifact, the 6.1 floor included; `binary::shim_binary_is_static` checks
the artifact itself: no program interpreter, no `DT_NEEDED` entry, the
leg's machine. The host tests are one new test executable,
`boneli_shim_tests`, so the AppArmor profile of the host-setup block and
the floor leg grow by it (four executables there). Release packaging
waits for #32: release.yml ships glibc archives only (ADR-019), and the
shim's archive needs a musl entry and musl's licence in its notices.

## Consequences

- The runner never holds an `Init`; a misuse fails at `take`, not later
  with lost exits.
- An exec through the shim holds two tasks (shim and program) instead of
  one, and up to three while the runner has not yet reaped stage 1, so it
  needs `processes >= n + 3` where `PodLimits::check` admits `n + 2`;
  sizing is #13's.
- The program's exit status loses the distinction between "exited with
  128 + n" and "killed by n"; #12 maps it back.
- `new` checks the shim's path once; nothing re-checks it per pod. The
  ancestor rule is what keeps it the file that was checked.
- A pod without a configured shim is as before; the adapter's tests and
  the acceptance pod run with `shim: None`.
- The `.init_array` probe runs before std's runtime setup (no `SIGPIPE`
  ignore, no stack guard), which is what a PID 1 test needs; it acts only
  on `BONELI_SYS_PROBE=init-*` and ends the process itself.

## Alternatives considered

- **An init inside the runtime**: stage 2 stays as a reaping PID 1 and
  forks the program. Stage 2 is a clone of the runner until it executes,
  so the agent would share a PID namespace with a process whose
  `exe_file` is the runner's binary, the case ADR-047's first known limit
  says an init must avoid by executing first.
- **A thread per connection** (ADR-006 D7): tasks of the pod's
  `pids.max` grow with the traffic (D6).
- **The adapter wraps every exec in the shim**: changes every command's
  PID 1 semantics, which the contract fixtures rely on, and only the
  caller knows its brokers.
- **No own Landlock layer, ADR-047's domain only** (decision 1 at STOP 1
  of #9): leaves the reopen of a read-only descriptor through
  `/proc/<pid>/fd` and any writable mount outside the pod's tmpfs open.
- **std's `Command` for the program**: keeps the blocked mask and reaches
  `clone3` (D2).
- **A separate test executable for the init probes**: a `harness = false`
  target would have a single-threaded `main`, but it is a third
  executable that needs user namespaces, so the AppArmor profile, its
  golden test and the floor leg would grow; the `.init_array` entry keeps
  the existing executable.
- **Rust is the language** of all of it, as of the rest of the runtime;
  no other language was needed.

## Accept when

Part 2's suite of the shim (argument, exit-code, mountinfo, rule-per-ABI
and relay unit tests, and its host tests on the static musl artifact)
passes on both `sandbox` legs and on the 6.1 floor.
