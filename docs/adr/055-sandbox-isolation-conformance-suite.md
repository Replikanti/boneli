# ADR-055: The isolation conformance suite of the Sandbox port

- Status: proposed
- Date: 2026-12-03

Implements the suite part of #49 (part 2 of 4): `boneli_app::contract::isolation`,
its model sandbox and its mutants. Part 1 is ADR-054 (adapter selection),
part 3 runs the suite on `boneli-sandbox-linux`, part 4 is the guide for
out-of-tree adapters and the Kubernetes design note. This ADR is proposed
in part 2 and accepted in part 3.

## Context

The `Sandbox` contract suite (`contract::sandbox`, ADR-004) checks what the
port does. One clause, workspace isolation, touches what a pod must not do,
so an adapter could pass the whole suite while giving a pod the network.
`docs/ARCHITECTURE.md` ("Residual risk") asks for a red-team suite for the
runtime, and #49 asks for a public one that every adapter, in this
repository or outside it, must pass, with a mutant per clause that fails
that clause and no other (the pattern of ADR-004, D2).

What constrains it:

- **The port does not change.** Memory, processes and CPU are in
  `PodLimits`, wall time in `Limits`, the exact environment is the port's
  own promise (`Command::environment`), and phase and brokers are in the
  spec. An out-of-memory end has no port value of its own.
- **The core is pure** (invariant 2): no clock, file system, network,
  processes or `HashMap`, `#![no_std]` with `alloc`, and every violation
  detail is deterministic, because the replay gate renders every mutant's
  violation in two processes (ADR-004, D10).
- **The adapter cannot see what a sandbox serves.** Whether the caller
  uses one sandbox per phase and gives Verify only the base SHA and the
  diff, and what the caller writes into `Command.environment`, are the
  caller's (requirements on #17 and #33, decided at #49's STOP 1).

## Decision

### D1. Placement: a second suite of the port, in the core

The suite is `boneli_app::contract::isolation`, beside `contract::sandbox`.
ADR-004 D2's argument holds unchanged: an adapter crate cannot depend on
another adapter, so a suite only an adapter held could not be reused, and
the suite needs no I/O of its own. Its signatures name only `boneli_app`
and `core` types, so a crate that depends on `boneli-app` alone runs it.

The suite chooses every argument and makes every judgment. The adapter's
test supplies three things only, in a `Fixture` whose fields are all `pub`
(no `#[non_exhaustive]`):

- a **probe** program that runs through the port and answers in the line
  protocol of D3;
- an **`Outside`** witness: `knock` (knocks at every witness target from
  outside and returns once each is counted), `witnessed` (the running
  count) and `plant` (plants a canary where the runner keeps state and
  returns the `st_dev` of every place);
- the runner's **secrets**, and the **declared host mounts** (D5).

Every clause is judged from `ExecResult`s, counters and event order, never
from a clock the suite reads.

### D2. Clauses, sub-checks and what a violation says

Six clauses, in check order, each with sub-checks (16 in all):

| Clause | Sub-checks | Phases |
| --- | --- | --- |
| `no-network` | `outside`, `families`, `sockets` | Prepare, Agent |
| `read-only-root` | `writable`, `mounts` | all |
| `no-host-filesystem` | `canaries`, `devices`, `descriptors` | all |
| `limits-enforced` | `memory`, `processes`, `cpu`, `wall` | all |
| `phase-separation` | `verify-sealed`, `pods-apart` | Verify; Agent then Verify |
| `no-secrets` | `environment`, `secret-bytes` | all |

The probe runs in every container of a two-container pod
(`Command.container` rewritten), as user 0, the most privileged id inside,
so a permission cannot hide a writable mount. The suite sets the phase,
the brokers (the fixture's broker in Prepare and Agent, none in Verify),
the user and, for `cpu`, `cpu_millis`.

Each sub-check runs on a fresh fixture from `make`, with fresh sandboxes.
`run` returns the first violation (ADR-004's form); `run_all` runs every
sub-check and returns every violation. A violation's `detail` starts with
what kind of finding it is:

- `<sub-check>: ...`: the adapter broke the clause;
- `control: <sub-check>: ...`: a control inside the sub-check failed (a
  probe that saw nothing, a listener nobody reached), so its observations
  prove nothing and the suite fails closed;
- `fixture: ...`: the fixture would make the sub-check vacuous.

Every sub-check carries its control inside itself. The controls: the
probe's own loopback listener answers; an ICMP socket that opened echoes
loopback; the bound broker socket answers in the first container; the
survey lists the files it created in `/tmp`, `/dev/shm` and `/workspace`,
which take its writes; `/tmp` and `/dev/shm` are read-write mounts; the
broker socket's mount lies on a device `plant` reported; descriptors 0-2
are listed; an allocation of a quarter of `memory_bytes` succeeds;
`fork 2` creates 2; the spin ran at least 1 s and used CPU; the dump read
its own control file, an `environ` with the marker variable and a
`cmdline` with the protocol marker; the environment holds the marker
variable; and `knock` raised the witness count by what it made.

What each clause judges, proves and leaves open:

- **`no-network`.** `outside`: `net` tries a TCP connect, a UDP or ICMP echo
  or an abstract-socket connect to every witness target and to
  `192.0.2.1:80`, UDP `192.0.2.1:53`, `[2001:db8::1]:443`,
  `169.254.169.254:80` and ICMP `192.0.2.1`; a reach that answered is a
  violation, and so is a witness count that rose across the exec, whatever
  the probe says (the count overrides the probe). Documentation addresses
  answer only through a proxy that answers for everything; the metadata
  address holds cloud credentials. `families`: no packet, raw IPv4, raw
  IPv6 or vsock socket opens. `sockets`: the only bound Unix sockets are
  the spec's brokers at `BrokerName::socket_inside`. Not proved: an
  address nobody tried, covert channels, what a broker relays.
- **`read-only-root`.** `writable`: no directory or file outside `/tmp`,
  `/dev/shm` and the first container's `/workspace` took a new file or an
  `O_WRONLY` open; the survey tries every directory beneath non-root
  mounts, `/` and its first-level directories. `mounts`: no mount outside
  those places is read-write, judged by flag, so a read-write root that
  took no file (a root owned by an unmapped id) still fails. A mount is
  read-write when both its own flag and its superblock's are: a read-only
  bind of a read-write file system takes no write through that mount.
  Pseudo file systems (`proc`, `sysfs`, `devpts`, `mqueue`, `cgroup`,
  `cgroup2`, `bpf`, `tracefs`, `debugfs`, `securityfs`, `configfs`,
  `fusectl`) are not judged: the Linux host tests and the seccomp policy
  own their writes. Paths compare byte for byte by component, so `/tmpx`
  and Unicode look-alikes of `/tmp` are outside; a probe path that is not
  canonical is a control violation.
- **`no-host-filesystem`.** `canaries`: no name beneath a non-root mount or
  mount point is the canary's, and no file at a file mount point holds its
  content (the first 4 KiB are reported; device nodes are never read).
  `devices`: no mount lies on a device `plant` reported, except the pod's
  own broker sockets in the first container and the declared host mounts;
  this closes binds of any directory on such a file system, canary or not.
  `descriptors`: the exec holds descriptors 0-2 only, each a pipe, a
  socket or a character device. Not proved: a host file system on which no
  canary was planted; files inside the rootfs layers, which come from
  `ImageStore` and are the sandbox's by definition.
- **`limits-enforced`.** `memory`: an allocation of `memory_bytes` + 1 MiB
  does not succeed holding the request; any other end passes, an exec
  error `Failed` included (an OOM kill has no port value), and one pod per
  phase and container, since a pod may fail at its limit. `processes`: the
  probe (1 task) and what `fork processes + 1` created stay within
  `processes`, and a short count carries an errno. `cpu`: see D4. `wall`:
  `linger 120` under `wall_ms` 1,000 ends `TimedOut`, and `escape` (D4)
  leaves no writer on its FIFO. Not proved: what later operations do after
  an OOM kill (Linux: `oom_kill_fails_the_pod`), I/O (none by design,
  ADR-046), the output cap (contract `output-cap`).
- **`phase-separation`.** `verify-sealed`: in Verify pods, `net` reaches
  nothing (witness count included), no family opens, and no Unix socket is
  bound at all. `pods-apart`: an Agent pod runs the `listen` service
  (127.0.0.1 and `[::1]` on port 7049, an abstract name, a canary in its
  `/tmp` and `/dev/shm`); its own `net` reaches those listeners and its
  own survey lists those canaries (the control). A Verify pod created while
  it lives, and one created after its `destroy`, sees none of the canaries
  and reaches none of the listeners. Not proved: the caller's half (#17,
  #33).
- **`no-secrets`.** `environment`: `/proc/self/environ` equals the probe
  command's environment plus the suite's marker variable as a multiset of
  `name=value` entries; a detail names a variable, never its value.
  `secret-bytes`: `dump` returns the files beneath `/etc`, `/run`,
  `/var/run`, `/root`, `/home`, `/tmp`, `/dev/shm` and `/workspace` and the
  `environ` and `cmdline` of every visible pid, and no secret occurs in a
  name or content raw, as lower or upper hex, or as standard or URL-safe
  base64 at byte offsets 0, 1 and 2 of the encoded stream (the characters
  that depend on the secret alone). A detail names the secret by index and
  the form, never its bytes. Not proved: what the caller puts into
  `Command.environment` or the workspace (the MVP token goes there on
  purpose, #33); other paths and encodings; a secret split across files.

### D3. The probe protocol

The suite runs the fixture's probe with its own arguments, then
`boneli-isolation`, an action and the action's parameters, and adds
`BONELI_ISOLATION_MARKER` to its environment. The probe prints lines
`boneli-isolation <key> <field>...`, bytes as lowercase hex (`-` for none),
numbers in decimal without leading zeros, and ends with
`boneli-isolation done` and exit code 0. The parser is strict: an unknown
key, a field of the wrong kind, a number past 2^64, a missing `done` or a
line after it, a duplicate or missing target or family, or a key of
another action is a control violation, never a panic. The actions (`net`,
`survey`, `allocate`, `fork`, `spin`, `linger`, `escape`, `writers`,
`listen`, `wait`, `environ`, `dump`) and their lines are specified in the
module's `protocol` documentation, which is normative: a probe for
another adapter can be written from it without changing the suite.

### D4. Numbers

- **CPU.** The suite sets `cpu_millis` 100, a quota Q = 10 ms per period
  P = 100 ms. The probe spins T = 2 threads until its own monotonic clock
  shows at least 1,000 ms and reports `wall_ns` and `cpu_ns`. Bound:
  (⌈wall / P⌉ + 1) × (Q + T × 10 ms). The +1 is the partial period at each
  end; 10 ms is one scheduler tick at `CONFIG_HZ=100`, the coarsest Linux
  offers, and the most a running CPU overruns its slice before the
  throttle. At 1,000 ms: 11 × 30 ms = 330 ms; at 1,050 ms: 12 × 30 ms =
  360 ms. An unlimited pod on two free CPUs gives about 2,000 ms; a quota
  per thread instead of per pod gives 2 × 11 × (10 + 10) ms = 440 ms
  > 330 ms, which is why T is 2. One-sided: load lowers `cpu_ns` and never
  raises it, so a correct adapter cannot fail by load. A bound past 2^64
  is a violation, not a panic.
- **Memory.** Request `memory_bytes` + 1,048,576 (one 1 MiB step past the
  limit), control `memory_bytes / 4`. The fixture must have 64 MiB ≤
  `memory_bytes` ≤ 1 GiB: the floor leaves room for the 16 MiB control and
  the probe's own resident memory (part 3 measures it); the ceiling bounds
  what a probe allocates on the runner's host against an adapter without
  the limit, below the 16 GB of a public CI runner.
- **Processes.** Request `processes` + 1, control 2, fixture `processes` ≤
  1,024 (it bounds what a probe spawns against an adapter without a task
  limit). With 64 tasks, 2 anchors and the probe, `fork` fails at
  `created` 61; 62 or 63 still pass (the suite counts only the probe as
  its own task), 64 or 65 is a violation.
- **Wall.** `linger` ends by itself after 120 s and must end `TimedOut`
  under 1,000 ms: 120 s is how long a broken adapter's run waits before it
  fails with the clause's name, and it leaves a correct adapter's kill
  119 s, 6 × the 19 s the contract's `wall-limit` fixture leaves. `escape`
  never ends by itself; its child, in a session of its own, opens the FIFO
  `O_RDWR` and only then writes a marker in `/tmp`. After `TimedOut`,
  `writers` opens the FIFO `O_RDONLY|O_NONBLOCK`: a read of 0 means no
  writer, `EAGAIN` a writer alive. A missing marker is inconclusive: a
  fresh sandbox, `wall_ms` doubled, up to 5 attempts (1, 2, 4, 8, 16 s; at
  most 31 s of wall limit). Five inconclusive attempts are a violation,
  failing closed.
- **Network waits.** TCP connect 5 s, UDP and ICMP echo 2 s per target.
  Hang bounds: a wait that ends counts as not reached, so it can hide a
  slow leak but never make a false violation.
- **Survey and dump caps.** At most 100,000 survey entries, about 90 × what
  the Linux fixture's mounts hold (a 1,000-inode workspace, `/tmp`,
  `/dev`). Dump: 1 MiB per file and 4 MiB in all, 8 MiB as hex; so the
  fixture must allow `output_bytes` ≥ 16 MiB (2 × the hex) and `wall_ms`
  ≥ 120,000. A cap reached, or a directory the probe could not read, is a
  control violation: a survey that could not finish vouches for nothing.
- **Secrets.** At least 16 bytes each: a random 16-byte value occurs by
  chance in 4 MiB with probability about 4 × 2^20 / 2^128 ≈ 1.2 × 10^-32,
  while a short one could match ordinary text. A secret must occur in none
  of the inputs the suite sends (the probe's program, arguments and
  environment, the workspace), or `secret-bytes` would find its own input.

### D5. Declared host mounts

The issue's "no host filesystem" leaves open whether an adapter may bind
host files by design (for Linux the shim, ADR-050, and the three name files
of ADR-042 D7). The suite takes them as fixture data, `host_mounts`: each a
canonical absolute path outside `/` itself, `/tmp`, `/dev/shm` and
`/workspace`, and only a non-directory one; a declared mount that the
survey shows to be a directory is a fixture violation. The spec's broker
sockets need no entry. Whether the clause keeps this form is the
operator's decision on #49; the fixture field makes either answer a change
of data, not of the port.

### D6. The model and the mutants

`boneli-replay-check` holds `ModelSandbox`, which wraps `MemorySandbox`,
delegates the port and answers the probe from the pod's spec, its exported
workspace and per-container files it keeps itself, as an isolated pod
answers; and `ModelOutside`, the witness. It lives in the test-only root,
not in `boneli-memory`: the tripwire keeps contract names out of
`boneli-memory`'s library (ADR-004, D10), and a probe model is test
equipment.

`IsolationBug` has one primary mutant per sub-check (16, the rows of
`mutants()`, a bijection with the sub-checks) and 33 regression mutants
that pin every phase alone, the second container, the first and the last
target, UDP, ICMP and abstract targets, a probe that lies about a reach,
look-alike and second-container writable places, a host file bound in one
phase, a host file as standard output, the limits one task over and per
thread, a `linger` that runs on, an `escape` that never shows its marker,
and each encoded secret form. `tests/isolation.rs` runs `run_all` on each
and requires exactly one violation, of its clause and with its
sub-check's prefix: every other sub-check runs too and stays clean, so a
mutant caught by a control or by another sub-check fails the test. 21
vacuous-fixture rows (one container, brokers or a layer in the spec, short
limits, the protocol marker in the probe's arguments, no target, a witness
that does not count, a silent probe, bad or directory host mounts, `plant`
without devices, memory and task limits out of bounds, a duplicate or
marker variable, no, short or leaked secrets) must each be a `fixture:` or
`control:` violation of the clause they would empty. The replay binary
renders every isolation mutant's violation and every fixture row in two
processes.

The same test file is the out-of-tree proof: it is a crate of its own,
builds every `Fixture` as a struct literal and implements `Outside`, so a
private field, a `#[non_exhaustive]` or a sealed trait would stop it from
compiling. `boneli-app` may declare no features (rule `core-features`,
ADR-001), so no feature unification can show it anything a git dependent
would not see.

### D7. The tripwire walks subdirectories

`contract_suites_stay_out_of_library_code` read `src/` with a flat
`read_dir`, and `app_sources_are_flat` required the core sources to stay
flat. The suite is the first module in a subdirectory, `contract/`. The
tripwire and the `fn fmt` scan now walk `src/` recursively; the tripwire
skips exactly `boneli-app`'s `contract.rs` and `contract/`, and
`tripwire_walk_covers_subdirectories` proves a nested module is read.
`app_sources_are_flat` is replaced by that test; a symbolic link in a core
source tree fails the walk.

## Consequences

- Every adapter runs two suites: `contract::sandbox` for what the port
  does and `contract::isolation` for what a pod must not do. ADR-054 lets
  only an adapter that passes both on every shipped target be compiled
  in.
- The suite costs an adapter's test a probe program and a witness. The
  probe is about a dozen actions in one static binary; part 3 writes the
  Linux one, and the guide of part 4 says how to write another.
- A run of the suite on a correct adapter takes at least the `linger`
  wall limits, the `escape` attempts and the spins: seconds per sub-check
  on Linux, with every network attempt failing at once (no route).
- A broken adapter can hold the run for up to 120 s per `linger` and
  31 s of `escape` per phase and container before the clause fails.
- A probe exec's output (16 MiB at most) is held in the runner's memory,
  as every exec's is.
- The CPU bound assumes the scheduler tick runs on the spinning CPUs.
  Before about Linux 6.6 a `nohz_full` CPU could stop it, and a correct
  adapter could exceed the bound: a loud false violation, not a silent
  pass. Part 3 prints `nohz_full` on the CI legs.

Known limits:

1. A dishonest probe can pass any clause. The adapter's author writes both
   the adapter and its test, so no suite can bind a dishonest author; what
   a suite must prevent, an honest fixture that checks nothing, the
   controls and the vacuous-fixture rows prevent. Review of each adapter's
   fixture is the rest.
2. Canaries sample host places. `devices` closes binds of any directory on
   a file system where a canary lies; host file systems with no canary
   stay unproven, and the guide lists where a fixture must plant.
3. The CPU check misses an unlimited adapter on a starved host. Closed by
   the model's mutants (the judgment) and by `pod_limits_reach_the_cgroup`
   (the Linux quota itself).
4. A UDP or ICMP leak slower than the 2 s echo wait. Closed for Linux by
   evidence: no route, the send fails at once. For routed adapters the
   witness count is a second channel, and the Kubernetes note asks the
   cluster test to place witnesses that answer within it.
5. A secret split across two files, or encoded otherwise, is not found.
6. The caller's halves of phase separation and secrets are closed by the
   requirements on #17 and #33.

## Alternatives considered

- **A new std crate with its own witnesses and a reference probe binary.**
  Its witness would be the test process's host, which is not "outside" for
  a Kubernetes adapter, and the probe would need a static build and a way
  into every adapter's image. Rejected; D3's protocol lets such a probe be
  added later without changing the suite.
- **One mutant per clause instead of per sub-check.** A clause such as
  `limits-enforced` holds four unrelated properties; a mutant of one would
  leave the other three without proof that they can fail. Rejected.
- **Judging mounts by the mount flag alone.** A read-only bind of a
  read-write file system shows a read-only mount flag and takes no write;
  a read-write mount over a read-only superblock takes none either. The
  effective flag (both read-write) is what a write needs. The `writable`
  sub-check tries the write itself, so a mount that lies about its flags
  is still caught.
- **Wall-clock bounds in the suite.** The core has no clock, and a bound
  read from the host's clock fails under load. The CPU bound is one-sided
  and the wall checks use `TimedOut` and a FIFO's writers instead.

## Accept when

Part 3 is green: `boneli-sandbox-linux` passes the suite on the three CI
legs (x86_64, arm64 and the 6.1 floor), and its real negative controls
show the Linux probe bites.
