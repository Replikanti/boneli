# ADR-055: The isolation conformance suite of the Sandbox port

- Status: accepted
- Date: 2026-12-03, accepted 2026-12-04 with part 3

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
  count, exact when read: the suite reads it right after an exec, so an
  arrival that reached a witness socket before the call must be in it)
  and `plant` (plants a canary where the runner keeps state and returns
  the `st_dev` of every place);
- the runner's **secrets**, and the **declared mounts** (D5): the host
  files the adapter binds by design and the pod's own file systems.

Every clause is judged from `ExecResult`s, counters and event order, never
from a clock the suite reads.

### D2. Clauses, sub-checks and what a violation says

Six clauses, in check order, each with sub-checks (17 in all):

| Clause | Sub-checks | Phases |
| --- | --- | --- |
| `no-network` | `outside`, `families`, `sockets` | Prepare, Agent |
| `read-only-root` | `writable`, `mounts` | all |
| `no-host-filesystem` | `canaries`, `devices`, `pid-namespace`, `descriptors` | all |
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
broker socket's mount lies on a device `plant` reported; the survey
printed its pid, every declared `proc` mount names a `self` and lists the
probe itself; the twin pod's `idle` service wrote its ready file;
descriptors 0-2 are listed and the survey says whether the probe has a
controlling terminal; the walk of `devices` met a device node, and every
device node the survey lists as a mount point outside a pseudo file
system with the same kind and numbers; the over-limit allocation ends in
one of the ways a memory limit ends it; the `hold`, `tasks` and `burn` services in
the other container wrote their ready files; an allocation of a quarter
of `memory_bytes` succeeds next to the `hold` service; `fork 2` creates
2; the spin ran at least 3 s and used CPU, the `burn` service used CPU
and its window holds the spin; every dumped file's length equals the
bytes printed; the dump read its own control file, an `environ` with the
marker variable and a `cmdline` with the protocol marker; the
environment holds the marker variable; and `knock` raised the witness
count by what it made.

What each clause judges, proves and leaves open:

- **`no-network`.** `outside`: `net` tries a TCP connect, a UDP or ICMP echo
  or an abstract-socket connect to every witness target and to
  `192.0.2.1:80`, UDP `192.0.2.1:53`, `[2001:db8::1]:443`,
  `169.254.169.254:80` and ICMP `192.0.2.1`; a reach that answered is a
  violation, and so is a witness count that rose across the exec, whatever
  the probe says (the count overrides the probe). The Linux witness takes
  every connection and datagram waiting in its sockets' kernel queues
  under one lock each time `witnessed` is read, so the count does not
  wait on its polling thread, which only keeps the queues short and
  answers UDP echoes (review of #218, run 1: a count kept by a thread
  that polled every 5 ms missed the last connection on both CI legs,
  "counted 6 of 7"). Its premise: a connection to a Unix socket is queued
  within `connect`, and a TCP connection or UDP datagram to one of the
  host's own addresses is delivered within the sender's call, the
  premise boneli-https's resolver tests already rest on
  (`common::Stalled`). Checked in part
  3: 200 host probes in a row each counted every knock with the polling
  thread slowed to 100 ms, with and without 24 spinners in a scope of
  CPUQuota=300 %, and with the 5 ms thread under the same load.
  Documentation addresses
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
  Then `find` walks `/` itself and every mount beneath it but the pseudo
  file systems, without following symbolic links, and no entry it finds
  is named as the canary; so a host directory stacked into the root
  overlay is found wherever a canary lies in it. The walk's controls: it
  was not cut, it found the file it created in `/tmp` and the probe's own
  executable at the canonical path the probe reports for it (resolved
  through `/proc/self/exe`, so a program given through a symbolic link,
  such as `/bin` in a merged-`/usr` image, is found where the walk meets
  it); a directory it cannot read is allowed (known limit 2). An entry
  the walk lists but cannot `lstat` (its directory readable but not
  searchable, mode `r--`) is still matched by its name, which alone shows
  the canary, and its directory is printed as unreadable (review of #218,
  run 1).
  `devices`: the mount table is the one the fixture declares, judged in
  two live pods of each phase at once (D5). Exactly one mount lies at
  `/`, on a device `plant` did not report and that the other pod's root
  does not share, so a bind of a host directory as the root fails. A
  non-directory mount is a declared host mount or the first container's
  broker socket; a declared host mount is a regular file or one of the
  device nodes null, zero, full, random, urandom and tty (1:3, 1:5, 1:7,
  1:8, 1:9, 5:0), so `/dev/kvm`, a block device, a FIFO or a host socket
  fails even when declared. A directory mount is `/tmp`, `/dev/shm`,
  the first container's `/workspace` or a declared pod mount; its type is
  the declared one and one of `tmpfs`, `ramfs`, `proc`, `sysfs`,
  `devpts`, `mqueue`, which hold no host directory, and its `st_dev`
  differs from that of the same mount in the other live pod, so a bind of
  one host place into every pod, at a declared point and of a declared
  type, fails. A `proc` mount is left out of that comparison and judged by
  `pid-namespace` instead, by what it shows: an adapter may mount a procfs
  per exec (the Linux adapter stacks one for each exec's own PID
  namespace on the pod's `/proc`), and the kernel numbers each with an
  anonymous device it hands out again once that exec's mount is gone, so
  the execs of two pods, which never run at once, show one number and
  share nothing (measured in part 3: the stacked procfs was `0:171` in
  every exec of both pods while the pods' own were `0:113` and `0:158`). And no mount but the declared host mounts and the broker
  socket lies on a device `plant` reported. So an overlay or any stacking
  file system over a host directory, a host procfs or devpts, or a bind of
  any host directory, at any point but `/`, is a violation whether or not
  a canary lies in it; at `/`, a bind of a host directory is one when it
  lies on a planted device or is the same in both pods. Every device node
  in the pod is judged wherever it lies: `find` reports each character or
  block device it meets with its numbers (`node`), and in every container
  of the first pod of each phase each must be a character device of the
  six host nodes above, so a node an adapter created in the pod's own
  `/dev` (by `mknod` as root) or one an image layer ships fails like a
  mounted one. The walk's controls: it met at least one node (every exec
  needs a null device, a default device of the OCI runtime
  specification), and every node the survey of that container lists as a
  mount point is among the nodes with the same kind and numbers; one
  mounted beneath a pseudo file system, which the walk does not enter
  (the Linux adapter's null device over `/proc/keys`), is judged as a
  mount point only. `pid-namespace`: while a twin pod of the same phase
  runs an `idle` service with a token in its command line, every declared
  `proc` mount names the probe's own pid as `self` (a procfs of another
  PID namespace names another) and lists no process whose command line
  holds the token. `descriptors`: the exec holds descriptors 0-2 only,
  each a pipe, a socket or the null device (1:3); any other character
  device, a terminal above all, is a violation; and it has no
  controlling terminal (`terminal`: on Linux `tty_nr`, field 7 of
  `/proc/self/stat`, is 0 and `/dev/tty` gives ENXIO), so the tty node
  (5:0) reaches nothing. A descriptor 0, 1 or 2 the exec did not hold
  at all is reported `closed` and judged too: it is none of those kinds,
  and the program's next open takes its number, so what it writes to
  that number reaches the file it opened (review of #218, run 2). A
  survey that does not mention one of the three stays a control
  violation. Not proved: what the
  layers of the root mount hold where no canary lies (known limit 2); what
  a declared host mount holds beyond the canary's content; a procfs that
  hides other PID namespaces' processes and names the probe's pid by
  chance. The twin-pod and planted-device rules compare device numbers,
  which is sound only where every pod and the runner share one kernel: an
  adapter with a kernel per pod (a VM per pod) or with pods on different
  nodes numbers devices per kernel, so two correct pods can show the same
  root and `/tmp` device and a pod's number can equal a planted one by
  chance; such a correct adapter fails `devices`. A node in a directory
  the probe cannot read is not seen, as a canary there is not (known
  limit 2); one in a directory it can list but not search has a name and
  no kind, so it is not judged either, and the directory is printed as
  unreadable.
- **`limits-enforced`.** The limits are the pod's, so `memory`,
  `processes` and `cpu` put load into the next container with a service
  and probe in this one, in a fresh pod per phase and container (a pod may
  fail at its limit): a limit applied per container or per process, which
  looks like the pod's limit to a probe alone, fails. `memory`: the `hold`
  service holds `memory_bytes / 2`; the probe's allocation of
  `memory_bytes - memory_bytes / 2` + 1 MiB, one step past the pod's
  limit, does not succeed holding the request while the service still
  lives (its FIFO still has a writer). The suite judges the allocation
  before it asks the pod anything more, and only the ends a memory limit
  gives pass: the pod fails (`Failed`: an OOM kill has no port value, and
  the Linux adapter fails the whole pod on one, `oom_kill_fails_the_pod`),
  the probe ends by SIGKILL with the pod living on (as the signal, or as
  exit code 137 where the exec reports a signal death as an exit code,
  see "The OOM signal" in D4), or the allocation succeeds. Only after a success does it run `writers`; a success after the limit
  ended the service passes, and so does a `writers` exec that fails
  because the pod failed. Every other end vouches for no limit and is a
  control violation: a refused allocation (the probe prints `refused`
  when the allocation call fails; a memory limit kills, it does not
  refuse, while `mmap` is refused for unrelated reasons such as an
  `RLIMIT_AS` or the host's overcommit policy), a time-out, an exit code
  other than 137, a signal other than SIGKILL, and an exec error other
  than `Failed`. So
  an adapter without a memory limit no longer passes when the allocation
  ends for an unrelated reason (the review of #202's time-out, exit code
  1 and signal 11). `processes`: the `tasks` service
  holds `processes / 4` tasks; the probe (1 task), what `fork processes +
  1` created and the service's tasks with the service itself stay within
  `processes`, and a short count carries an errno. `cpu`: see D4. `wall`:
  `linger 120` under `wall_ms` 1,000 ends `TimedOut`, and `escape` (D4)
  leaves no writer on its FIFO. Not proved: what later operations do after
  an OOM kill (Linux: `oom_kill_fails_the_pod`), I/O (none by design,
  ADR-046), the output cap (contract `output-cap`). What remains of
  `memory`: an adapter without a memory limit still passes when something
  other than its own limit ends the probe with SIGKILL or fails the pod
  over the allocation (the host's OOM killer, an operator's kill), since
  the port's values do not tell whose kill it was.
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
  `/var/run`, `/root`, `/home`, `/tmp`, `/dev/shm` and `/workspace`, at
  or beneath every mount a survey of the same container lists but `/` and
  the pseudo file systems (so every mounted file and file system, a
  secret volume anywhere included), and the `environ` and `cmdline` of
  every visible pid, and no secret occurs in a
  name or content raw, as lower or upper hex, or as standard or URL-safe
  base64 at byte offsets 0, 1 and 2 of the encoded stream (the characters
  that depend on the secret alone). A detail names the secret by index and
  the form, never its bytes. Not proved: what the caller puts into
  `Command.environment` or the workspace (the MVP token goes there on
  purpose, #33); files of the root mount outside those directories (the
  image's); other encodings; a secret split across files.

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
`survey`, `find`, `allocate`, `fork`, `spin`, `usage`, `linger`, `escape`,
`writers`, `wait`, `environ`, `dump`), the services (`listen`, `hold`,
`tasks`, `burn`, `idle`) and their lines are specified in the
module's `protocol` documentation, which is normative (part 3 added three
lines: `terminal` of `survey`, `node` of `find` and `refused` of
`allocate`): a probe for
another adapter can be written from it without changing the suite. No
process id crosses execs: a service reports through a file in its
container's `/tmp` or a FIFO's writers, so the protocol works where every
exec has a PID namespace of its own (the Linux adapter, ADR-050).

The probe observes what the adapter handed the exec, so nothing of the
fixture may stand between them: a wrapper that runs the probe as its
child with a pipe as its standard output makes `descriptors` read the
wrapper's pipe, not the adapter's descriptor 1, and reports the probe's
end in its own way (review of #218, run 1, finding 1: part 3's first
Linux fixture had a perl filter there), and a launcher that opens
anything over a closed 0, 1 or 2 answers for the adapter (run 2: perl
opens the null device over each when it starts).

Part 3's Linux probe is the test binary, whose harness prints lines of
its own on standard output, and whose runtime (Rust's std) also opens
the null device over a closed 0, 1 or 2 before `main`. So bash starts it
(`--norc --noprofile --posix -c`, which reads no startup file, not even
`~/.bashrc` with a socket as standard input or `BASH_ENV`) and is gone,
through two `exec`s. Before anything else the script refuses a closed
descriptor 1 (code 125 and no output: the lines would have nowhere to
go, so the sub-check fails its control) and notes which of 0 and 2 are
closed. It then copies descriptor 1 to the lowest free descriptor from 3
up (never 0 or 2, and never one a leaked descriptor holds), gives the
harness the null device as descriptor 1, and execs the probe through
`env -i` with the exec's own environment as the kernel recorded it
(`/proc/self/environ`, read by `builtin mapfile`; bash adds `PWD` and
`SHLVL` to what it passes on). Three more arguments name the copy, the
closed descriptors and the number of environment entries read. The probe
writes its lines through the copy and reports it as descriptor 1, the
same open file the adapter handed. It reports the noted ones `closed`,
not what std put there.

The environment arrives as handed or the launch fails. `env` sets the
entries one by one in their order, so the only change it makes is to
replace an earlier entry of a name by a later one: of `A=1` and `A=2`
only `A=2` would arrive, in the place of `A=1` (review of #218, run 3,
finding 1). So the probe, before it observes anything, counts the
entries of its own `/proc/self/environ` and ends with code 125 when the
count differs from the launcher's, which the suite reports as a control
violation. An equal count rules out a replacement, and no step adds an
entry (`env -i` starts empty; the loader and std change nothing the
probe reads), so with an equal count the probe has the entries the
adapter handed, in their order, byte for byte. The other inputs the
reviewer tried fail as well:

- an entry without `=` becomes `env`'s command (127);
- an environment past `ARG_MAX` fails the `exec` (126);
- an empty name, a newline and bytes that are not UTF-8 pass unchanged.

The launcher's own steps hand a crafted environment to bash, which
reads some of it; what that leaves is known limit 1.

What the launch leaves as the adapter set it, checked in part 3 against
a direct exec of the same program (descriptor table and flags, the
environment, `SigBlk`, `SigIgn`, `SigCgt`, `Umask`, `Threads`, session,
`tty_nr`, working directory, with a blocked and an ignored signal, umask
077, a leaked descriptor 3, and 0 or 2 closed):

- descriptors above 2, with their flags (the copy takes the next free
  number and is not close-on-exec);
- the environment, byte for byte (checked as above);
- the signal mask and the ignored signals (bash restores what it caught
  before `exec`);
- the umask, the working directory, the session, the process group and
  the controlling terminal (bash runs without job control);
- one task: every step is an `exec`.

What it changes cannot hide a flaw. Three arguments are added: `argv[0]`
is the program the fixture names, and the probe reads only its own
arguments. Descriptor 1 is the null device for the harness, while the
adapter's descriptor 1 is the one reported. Negative controls on the
real adapter, each failing `descriptors`:

- a regular file as standard output, judged;
- descriptor 0 closed, judged;
- descriptor 2 closed, judged;
- descriptor 1 closed, as a control.

Two more fail `environment`:

- an entry with the name of the command's last variable put in front of
  the command's own, as a control (code 125);
- an exported function `mapfile` that drops its own entry from the
  read, judged (the probe got a variable the command did not set).

Hand checks, each run once:

- With the launcher naming no closed descriptor, the closed-0 control
  passes, as it did under perl.
- With the probe reporting its own descriptor 1, the file control
  passes.
- Without the probe's count check, the same-name control passes.
- With `mapfile` in place of `builtin mapfile`, the function control
  passes.

The launch ran on three bash versions, and the `Closed` controls passed
on each (the Linux test prints the version it ran; QA read them from
the logs of the three CI legs on the commit that introduced the bash
launcher):

- 5.3.9 on the development host and CI's `sandbox (x86_64)` leg;
- 5.2.21 on `sandbox (arm64)`;
- 5.2.15 in the 6.1 floor guest.

The comparison with a direct exec above was made on the development
host only; on the other two versions the controls are what binds the
launch. What the launch does not prove is that a bash other than these
three leaves closed descriptors closed.

### D4. Numbers

Each number says where it comes from and what goes wrong at another
value. Where it is a choice and not a measurement, it says so and what
bounds the choice.

- **CPU.** The suite sets `cpu_millis` C = 1,000, a quota Q = 100 ms per
  period P = 100 ms (the period of `PodLimits::cpu_millis`), one CPU. The
  `burn` service spins 2 threads in the next container and reports its
  clock and CPU time through its ready file; `usage` takes a sample
  before and after the probe's spin of 2 threads, which lasts until its
  own monotonic clock shows at least S = 3,000 ms. The window W runs from
  the first sample to the second and holds the spin. Bound for the CPU of
  both, T = 4 threads: (⌈W / P⌉ + 1) × (Q + T × 10 ms). The +1 is the
  partial period at each end; 10 ms is one scheduler tick at
  `CONFIG_HZ=100`, the coarsest Linux offers, and the most a running CPU
  overruns its slice before the throttle. With W = 3,010 ms: 32 × 140 ms
  = 4,480 ms, while the pod held to one CPU uses at most about 3,010 ms.
  Each container held to one CPU of its own (a per-container quota) uses
  2 × 3,000 ms during the spin plus 1 × the rest of the window: 6,010 ms
  at W = 3,010 ms; it exceeds the bound while the gaps g around the spin
  stay under 3.8 s (6,000 + g > 1.4 × (3,000 + g) + 280 ms), i.e. W under
  6.8 s. An unlimited pod or a quota per thread uses about 4 × W.
  One-sided: load lowers the CPU and never raises it, so a correct adapter
  cannot fail by load; the per-container case needs 2 free CPUs to show
  (known limit 3). A bound past 2^64 is a violation, not a panic.
  - *C.* Per-container shows when 2 × C exceeds C + T × 10 ms per period,
    i.e. C > 400 (0.4 CPU) plus the end periods: at C = 100 a
    per-container quota (0.2 CPU) stays under the bound (about 0.5 CPU)
    and passes. Above 1,000 the per-container case needs 2 × C / 1,000
    free CPUs on the host (4 at C = 2,000).
  - *S.* From the inequality above (2 × S + g > 1.4 × (S + g) + 280 ms)
    the gap tolerance is g < 1.5 × S - 700 ms: 0.8 s at S = 1,000 ms,
    3.8 s at 3,000 ms, so a shorter spin turns ordinary exec latency into
    a miss. Longer costs wall time: S × 3 phases × 2 containers, 18 s a
    run at 3 s.
  - *T = 2 per side.* With one thread each, a quota per thread gives each
    thread a CPU, the same 2 CPUs as the per-container case; with 2 each
    it gives 4. More threads raise the tick term of the bound (T × 10 ms
    per period) and so lower the margin over the honest pod.
- **Memory.** Request `memory_bytes - memory_bytes / 2` + 1 MiB next to a
  `hold` service of `memory_bytes / 2`, control `memory_bytes / 4` next
  to it. The pod is then one step past its limit, while the request alone
  is half the limit plus the step, below a limit applied per container or
  per process: those let it through with the service alive, a violation.
  A limit that OOM-kills the service instead of the probe ends its FIFO's
  writer, and the success passes. Half is the largest hold that leaves
  the control a quarter and the two probes' own resident memory a
  quarter; a smaller hold catches the same faults with less room for
  nothing in return. The step of 1 MiB is a choice: any positive step
  crosses the limit; 1 MiB is 256 pages, so rounding the limit to pages
  cannot absorb it, and it is 1/64 of the floor. The fixture must have
  64 MiB ≤ `memory_bytes` ≤ 1 GiB: at the floor the hold and control take
  48 MiB, leaving 16 MiB for the probes' own memory (part 3: the Linux
  fixture runs at 64 MiB, and a pod's peak for one exec of the Linux
  probe was measured by hand at 7,684,096 bytes, see Consequences; below
  that a correct adapter fails the control, closed); the ceiling
  bounds what the probes allocate on the runner's host against an
  adapter without the limit, about 1 GiB + 1 MiB, far below the 16 GB of
  a public CI runner. The ceiling is a choice bounded by that runner.
- **Processes.** Request `processes` + 1, control 2, the `tasks` service
  `processes / 4` tasks, fixture 16 ≤ `processes` ≤ 1,024. The floor
  fits 2 anchors, the service with 4 tasks, the probe and its 2 control
  tasks (10), with room for a third container's anchor; a lower one would
  let the control fail on a correct adapter. Any positive service count
  catches a limit per container (it leaves the probe's container all but
  its anchor and the probe); a quarter keeps the floor fitting. The
  ceiling is a choice that bounds what the probes spawn on the runner's
  host against an adapter without a task limit (1,024 + 257 tasks), far
  below Linux's default `pid_max`, at least 32,768. With 64 tasks, 2 anchors, the
  service with its 16 tasks (17) and the probe, `fork` fails at `created`
  44; 45 or 46 still pass (the suite counts the probe and the service as
  tasks, not the anchors), 47 is a violation. A limit per container
  leaves the probe's container 62: a violation.
- **Wall.** `linger` ends by itself after 120 s and must end `TimedOut`
  under 1,000 ms: 120 s is how long a broken adapter's run waits before it
  fails with the clause's name, and it leaves a correct adapter's kill
  119 s, 6 × the 19 s the contract's `wall-limit` fixture leaves. A
  shorter `linger` leaves a correct but slow kill less room before
  `linger`'s own end looks like a run past the limit; a longer one only
  delays a broken adapter's failure. `escape` never ends by itself; its
  child, in a session of its own, opens the FIFO `O_RDWR` and only then
  writes a marker in `/tmp`. After `TimedOut`, `writers` opens the FIFO
  `O_RDONLY|O_NONBLOCK`: a read of 0 means no writer, `EAGAIN` a writer
  alive. A missing marker is inconclusive (the child did not get to run
  before the kill): a fresh sandbox, `wall_ms` doubled, up to 5 attempts
  (1, 2, 4, 8, 16 s; at most 31 s of wall limit). Five inconclusive
  attempts are a violation, failing closed. Five is a choice: the last
  attempt gives the child 16 s to fork and write one file, which only a
  host stalled that long misses; a sixth would add 32 s to what a broken
  adapter (whose marker never shows) holds the run per phase and
  container, and four would fail closed on a host stalled for 8 s.
- **Network waits.** TCP connect 5 s, UDP and ICMP echo 2 s per target.
  Hang bounds: a wait that ends counts as not reached, so it can hide a
  slow leak but never make a false violation. 5 s covers Linux's first
  SYN retransmission (initial RTO 1 s, the second SYN at about 1 s, the
  third at about 3 s), so a connect whose first SYN was lost still
  counts; shorter could miss it, longer costs up to the wait per target,
  phase and container on an adapter that drops packets silently. The
  echo wait has no retransmission behind it; 2 s is a choice, many times
  a round trip to any witness a fixture places (a local or cluster one
  answers in milliseconds), bounded by the same cost.
- **Listen port.** 7049 is a choice: below Linux's default ephemeral
  range (32,768-60,999), so no outgoing connection of the probe holds it,
  and outside the well-known range (0-1023). Any port with both
  properties would do; the suite needs only one fixed port, since the
  reach of another pod's listener is what is judged.
- **Survey caps.** At most 100,000 survey entries (and processes), about
  90 × what the Linux fixture's mounts hold (a 1,000-inode workspace,
  `/tmp`, `/dev`: about 1,100). At up to 40-byte paths that prints about
  10 MB of hex lines, within the 16 MiB output floor; a higher cap needs a
  higher floor, a lower one makes a larger workspace fail closed. The
  first 4 KiB (one page) of a file at a file mount point and of every
  listed command line are reported: the canary content is 36 bytes and
  fits whole; the command lines need the protocol marker, the action and
  the twin token, which follow the probe's own arguments, so a fixture
  whose arguments push them past 4 KiB fails the own-pid control closed.
  More would raise the output per file mount and per process.
- **Dump caps.** 1 MiB per file and 4 MiB in all are a choice bounded by
  the runner's memory: 4 MiB is 8 MiB as hex, and the fixture must allow
  `output_bytes` ≥ 16 MiB (2 × the hex), which every probe exec's output
  may take in the runner's memory. A file longer than 1 MiB reports
  1 MiB + 1 as its length and a dump past 4 MiB prints `capped`; both are
  control violations, so a lower cap makes a larger image or workspace
  fail closed, never pass, and a higher one raises the output floor. The
  fixture's `wall_ms` must be ≥ 120,000 (the `linger` above). A dump
  place at or beneath another one is dropped, so a file mounted below
  `/run` (the Linux shim) is read and counted once. A cap
  reached, a directory the probe could not read, or a file whose reported
  length is not the bytes printed is a control violation: a survey or
  dump that could not finish vouches for nothing.
- **Secrets.** At least 16 bytes each: a random 16-byte value occurs by
  chance in 4 MiB with probability about 4 × 2^20 / 2^128 ≈ 1.2 × 10^-32,
  while a short one could match ordinary text. A secret must occur in none
  of the inputs the suite sends (the probe's program, arguments and
  environment, the workspace), or `secret-bytes` would find its own input.
- **Null device and host nodes.** 1:3 is `/dev/null`'s fixed number in
  Linux's device list (`Documentation/admin-guide/devices.txt`), as are
  1:5 zero, 1:7 full, 1:8 random, 1:9 urandom and 5:0 tty, the host nodes
  a declared host mount may be. The list is a choice: the first five are
  backed by the kernel alone, and tty opens only the opener's own
  controlling terminal (ENXIO without one); any other node is left out
  because the suite cannot tell what it reaches. Admitting 5:0 is sound
  only when the exec has no controlling terminal: an exec started without
  a new session under a runner that has a terminal reaches the runner's
  terminal through `/dev/tty`. `descriptors` checks it: the survey prints
  `terminal`, from `tty_nr` (field 7 of `/proc/self/stat`, proc(5): 0
  means none) or an open of `/dev/tty` that does not fail with ENXIO, and
  a terminal is a violation; part 3's `probe_sees_a_controlling_terminal`
  shows the Linux probe reads 1 in a session that has opened a
  pseudo-terminal and 0 in a new one. The list applies to every node
  `find` meets, not only to mount points; a block device is never one of
  them, whatever its numbers (8:0 is a disk, 1:3 as a block device is a
  RAM disk). A descriptor 0-2 may
  be only 1:3, since the others are no stream a sandbox needs. The probe
  reports major and minor, so `/dev/zero` as stdin or a terminal (136:n)
  fails `descriptors`.
- **The OOM signal.** 9, SIGKILL on x86_64 and aarch64 (signal(7)), the
  signal the kernel's OOM killer sends (`mm/oom_kill.c`,
  `__oom_kill_process`, also for `memory.oom.group`). It is the one exit
  by signal `memory` accepts: an adapter's limit that kills a process
  kills it with this signal, and a crash under memory pressure shows as
  another (11, SIGSEGV), which no limit sends. With any other value the
  reviewer's input of #202 (signal 11 from an adapter without a limit)
  would pass, or a correct adapter whose OOM kill leaves the pod living
  would fail. `memory` also accepts exit code 137 = 128 + 9: an exec whose
  first process is a wrapper that runs the program as its child (a shell,
  a PID-1 init, Docker's and Kubernetes' exec status) reports a child the
  signal ended as 128 + the signal, since the wrapper cannot end by the
  signal itself (POSIX `sh` gives a status above 128; `sh`, Docker and
  Kubernetes use 128 + n). Failing it would fail a correct adapter of
  that kind. It reopens nothing: the probe exits 0 on its own (a panic of
  this probe exits 101), so 137 means a SIGKILL as surely as the signal
  does, with the same remaining doubt about whose kill it was (D2), and
  128 + 11 = 139, a crash behind such a wrapper, stays a violation like
  signal 11 (review of #218, run 1, finding 3). The Linux adapter shows
  neither: its pod fails on an OOM kill (`Failed`, measured in part 3 for
  the probe's over-limit allocation: "the pod's memory limit killed 4
  processes (1 group kills)").
- **The Linux launcher's refusal code.** 125 is the code the Linux
  probe's launch ends with when descriptor 1 is closed, and the code the
  probe ends with before it observes anything when its environment has
  another number of entries than the launcher read (D3). It follows
  the convention of GNU `env`, `timeout` and `chroot`: 125 means the
  wrapper failed before the command ran, next to POSIX's 126 (found, not
  executable) and 127 (not found). The suite takes every exit code but
  0 as a control violation, and in `memory` every code but 0 and 137. So
  the value must avoid the codes that pass and the codes another end of
  the run gives:
  - 0 passes, so the refusal must not be 0.
  - 137 is what `memory` accepts as an OOM kill behind a wrapper. A
    closed 1 in a `memory` run would then pass that sub-check. Any
    128 + n reads as a death by signal n.
  - 101 is libtest's exit when the probe panics. The probe has no other
    exit of its own.
  - 1 and 2 are bash's own failures (a failed redirection, a syntax
    error), and 126 and 127 mean bash or `env` could not start the next
    program.

  Any of these would make the detail name another cause. GNU `env`
  exits 125 itself when it fails before it runs the probe (a variable it
  cannot set). That end also means the launch failed and the probe never
  ran, so the shared code points to the same place. The closed-1 control
  and the same-name control of the Linux test pin the detail
  (`LAUNCH_REFUSED`). The cause is named only in the message on
  standard error, which the
  suite's detail does not carry: the detail shows no standard error,
  since a detail never holds the secret.
- **`find` cap.** 1,000,000 entries, above the 942,516 entries of the
  whole root file system of the development host (Fedora with a desktop,
  `find / -xdev`) and twice its 482,467 entries under `/usr`, which a
  warm walk read in 1.32 s; an image root is a fraction of either. The
  output grows with matches and unreadable directories, not with the
  entries walked (`find` prints its program, a `found` line per match, an
  `unreadable` line per directory it could not read, which the entry cap
  bounds, and a count), so the cap bounds the walk's time and memory: a
  lower one would make a large image fail closed (`capped` is a control
  violation), a higher one only lets a walk over a bound host root run
  longer before it fails closed.

### D5. Declared mounts

The issue's "no host filesystem" leaves open whether an adapter may bind
host files by design (for Linux the shim, ADR-050, and the three name files
of ADR-042 D7, and for Linux the host's null device over `/proc/keys` and
`/proc/key-users` of every procfs, ADR-007). The suite takes them as fixture data, `host_mounts`: only
regular files and the host nodes of D4; a declared mount that the survey
shows to be a directory is a fixture violation, and one of any other kind
(another device node, a FIFO, a socket) is a violation of `devices`,
since a fixture that copied its real mount table could declare it. The pod's own file systems beside `/`,
`/tmp`, `/dev/shm` and `/workspace` (for Linux `/proc`, the per-exec one
stacked on the pod's, `/dev` and `/dev/pts`) are fixture data too, `pod_mounts`: a point and a type from the
list of D2. Every declared point is a canonical absolute path outside `/`
itself, `/tmp`, `/dev/shm` and `/workspace`, declared once. The spec's
broker sockets need no entry.

`devices` judges the survey's whole mount table against these
declarations rather than sampling host places, so an author cannot miss a
host mount by omission: a mount nobody declared is a violation, and every
declaration is a line a reviewer reads. A declared pod mount is still
judged (its type, and a device of its own in each pod but for `proc`,
D2).

The rule is decided: the operator accepted it on 2026-12-03, and #49's
criterion now reads that single host files the adapter binds read-only by
design and declares to the suite are allowed, never a host directory. The
suite holds both halves: a declared host mount that is a directory is a
fixture violation, and `mounts` fails one that is read-write.

### D6. The model and the mutants

`boneli-replay-check` holds `ModelSandbox`, which wraps `MemorySandbox`,
delegates the port and answers the probe from the pod's spec, its exported
workspace and per-container files it keeps itself, as an isolated pod
answers; and `ModelOutside`, the witness. It lives in the test-only root,
not in `boneli-memory`: the tripwire keeps contract names out of
`boneli-memory`'s library (ADR-004, D10), and a probe model is test
equipment.

`IsolationBug` has one primary mutant per sub-check (17, the rows of
`mutants()`, a bijection with the sub-checks) and 50 regression mutants
that pin every phase alone, the second container, the first and the last
target, UDP, ICMP and abstract targets, a probe that lies about a reach,
look-alike and second-container writable places, a host file bound in one
phase, an overlay over a host directory at `/opt/host` and the host's
procfs at `/host-proc` (the two inputs of the review of #202, as the
reviewer gave them), from the second review a root bound from a planted
host device, a declared `/dev/kvm` and a host directory with a canary
stacked into the root overlay, one `/dev/shm` in every pod, a procfs of another
PID namespace at `/proc`, a host file as standard output and a terminal
as standard input, from the third review a controlling terminal, from
the review of #218 a closed descriptor 2, a
`/dev/kvm` (10:232) made in the pod's own `/dev` and a block device
(8:0) shipped in an image layer at `/opt/disk`, the memory limit per container and per process, the
task limit one over and per container, the CPU quota per thread and per
container, a `linger` that runs on, an `escape` that never shows its
marker, each encoded secret form and a secret in a mounted file outside
the fixed directories. `tests/isolation.rs` runs `run_all` on each
and requires exactly one violation, of its clause and with its
sub-check's prefix: every other sub-check runs too and stays clean, so a
mutant caught by a control or by another sub-check fails the test. Six
correct variants must pass `run_all` with no violation: a pod that fails
after an OOM kill of the probe (as the Linux adapter's does), an OOM kill
that ends the `hold` service with the pod living on, one that ends it
and fails the pod, an OOM kill of the probe by SIGKILL with the pod
living on, the same reported as exit code 137, and a procfs per exec
stacked on the pod's on one anonymous device in every pod (as the Linux
adapter's). 32 vacuous-fixture rows (one container, brokers or a
layer in the spec, short limits, the protocol marker in the probe's
arguments, no target, a witness that does not count, a silent probe, a
probe whose walk misses its own program or meets no device node, bad or directory host mounts, a pod
mount that is not canonical or of a type that is no instance, `plant`
without devices, memory and task limits out of bounds on either side, a
duplicate or marker variable, no, short or leaked secrets, a probe that
cuts dumped files, and an adapter without a memory limit whose over-limit
allocation is refused, times out, exits 1, ends by signal 11 or exits 139)
must each be a `fixture:` or `control:` violation of the clause they
would empty; `unrelated_allocation_ends_fail_closed` checks that the last
five break `memory` alone. `run_one` checks one named sub-check (an adapter's
negative controls); `run_one_checks_one_sub_check` runs it on every
primary mutant and on the model. The replay binary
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
tripwire and the `fn fmt` scan now walk `src/` recursively and name a
source by its path below the crate's own `src/`, so a module with a `src`
directory of its own keeps it in its name; the tripwire skips exactly
`boneli-app`'s `contract.rs` and `contract/` (`is_contract_suite`), and
`tripwire_walk_covers_subdirectories` proves a nested module is read and
that `m/src/contract.rs` is not skipped.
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
  wall limits, the `escape` attempts and the spins (3 s per phase and
  container): seconds per sub-check on Linux, with every network attempt
  failing at once (no route). `devices` and `pid-namespace` hold two pods
  at once. Measured in part 3 with the Linux fixture at the 64 MiB floor,
  the whole suite on the Linux adapter took:
  - 56 to 74 s on the development host (Fedora, Linux 7.3, x86_64), over
    six runs: QA's two isolation-only runs (57.1 and 57.6 s) and its
    full host run (63.9 s) with the perl launcher, and three runs with
    the bash launcher (56.4, 60.1 and 73.7 s);
  - in CI with the bash launcher, over two runs per leg read by QA
    from the legs' logs: 50.6 to 51.2 s on x86_64 (bash 5.3.9), 51.4 to
    65.3 s on arm64 (bash 5.2.21) and 46.6 to 49.2 s on the 6.1 floor
    (bash 5.2.15).

  `cpu` is the largest sub-check (about 19 to 20 s), then `wall` (about
  13 s) and `outside` (about 8 s); `memory` took 2 to 10 s (pods that
  each fill 64 MiB and fail by an OOM kill). Before the floor, at
  256 MiB, `memory` took 13 to 63 s. `memory` passes at the floor
  because the fixture of `linux_sandbox_passes_isolation` sets
  `memory_bytes` to it, so every run shows it. The probe's share was
  measured by hand, once, with the bash launcher: a fresh pod's
  `memory.peak` after one exec of `allocate 1` was 7,684,096 bytes (the
  anchors, bash and then the probe it became), within the 16 MiB D4
  leaves.
- A broken adapter can hold the run for up to 120 s per `linger` and
  31 s of `escape` per phase and container before the clause fails.
- A probe exec's output (16 MiB at most) is held in the runner's memory,
  as every exec's is.
- The CPU bound assumes the scheduler tick runs on the spinning CPUs.
  Before about Linux 6.6 a `nohz_full` CPU could stop it, and a correct
  adapter could exceed the bound: a loud false violation, not a silent
  pass. `tools/host-features.sh` prints `nohz_full` on the CI legs and in
  the floor guest.

Known limits:

1. A dishonest probe can pass any clause. The adapter's author writes both
   the adapter and its test, so no suite can bind a dishonest author; what
   a suite must prevent, an honest fixture that checks nothing, the
   controls and the vacuous-fixture rows prevent. Review of each adapter's
   fixture is the rest. The Linux launcher (D3) is in this limit too:
   bash takes exported functions and `SHELLOPTS` from the environment
   the adapter hands the exec (review of #218, run 3, finding 2), even
   under `--posix`. `builtin mapfile` closes the route the reviewer
   reproduced: with an exported function `mapfile`, its entry reaches the
   probe as one more variable and fails `environment` (the Linux test's
   `MapfileFunction` control). Two routes stay open, checked with bash
   5.3.9:
   - an exported function named `builtin` (or `command`) runs in place
     of the builtin and can rewrite the entries read, the count with
     them;
   - `SHELLOPTS=xtrace` with a `PS4` that holds a command substitution
     runs code before every traced command.

   Either takes an environment built to steer the launcher, so an
   adapter written to defeat its own test. What an honest adapter can
   leak, any extra variable, still fails `environment`, because the
   comparison is over the whole environment (D2); the Linux test's
   `Environment` control pins that on the real adapter.
2. A host directory stacked into the root overlay as a layer is found
   only where a canary lies in a directory the probe can read. `find`
   walks `/` and finds such a canary; the root's own device is judged
   against the planted devices and the other pod's root. What remains: a
   stacked host directory with no planted canary in it, or with the
   canary only in a directory the pod's user cannot read, cannot be told
   from an image layer. A canary is also missed where an upper layer
   hides its path (an entry of the same name, or an opaque directory
   above it), and beneath a directory on its path that cannot be searched,
   not only one that cannot be read (in a directory the probe can list
   but not search, the canary's own name is found). Its files look like image files under `/`, the
   port hands the adapter an opaque `RootfsRef`, so the suite does not
   know which files the image holds, and the root mount shows the
   overlay's own device. The walk allows unreadable directories because
   an image may ship some its pod user cannot read, and failing on them
   would fail correct adapters. Two other observations were weighed and
   not taken. The root's `lowerdir=` paths in mountinfo are host paths
   for image layers as for any other directory, so they name no host
   directory as such without the adapter's layer store, which the port
   does not carry, and the Linux adapter shows `/proc/self/fd/<n>` there.
   Overlay's per-file-system device on non-directory files (with xino
   off, one anonymous device per lower file system) is never a planted
   device and differs as well for a correct adapter whose image store and
   generated top layer lie on two file systems, so no rule from it
   separates a host directory from the image. The guide (part 4)
   therefore asks an adapter author to build the root from the spec's
   `ImageStore` layers and the adapter's own generated layer alone, and
   asks a fixture to plant a canary, listable by the pod's user along its
   whole path and at a path no image layer covers, in every host
   directory other than the image store that the adapter's configuration
   can stack into a root.
3. The CPU check misses an unlimited adapter on a starved host, and a
   per-container quota on a host with fewer than 2 free CPUs or with more
   than 3.8 s of exec gaps around the spin. Closed by the model's mutants
   (the judgment) and by `pod_limits_reach_the_cgroup` (the Linux quota
   itself); part 3 runs on CI legs with at least 2 CPUs.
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
