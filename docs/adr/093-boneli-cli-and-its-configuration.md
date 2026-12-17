# ADR-093: `boneli-cli` and its configuration

- Status: accepted (2026-12-17, with the first PR of #32: the host tests
  passed on x86_64 and arm64; see Accept when)
- Date: 2026-12-17

#32, part 1 of 7. `boneli-cli` is the first composition root that runs
sandboxes. This ADR decides its command line, its log, the configuration
file and who may write it, the directory each process works in and how a
later start cleans up after a killed one, how the sandbox adapter is
selected and built, the one TLS dial, and the egress of a run's phases.
The trust refresh, agent jobs in replica pods, playbooks and the run
itself are the later parts'.

## Context

- The adapters exist, each with a constructor that takes values and reads
  no configuration. The acceptance tests wire them by hand.
- ADR-054 decides how a root selects a `Sandbox` adapter. ADR-016 D7 gives
  each host an explicit choice of the key exchange. ADR-039 gives the
  connections a proxy. ADR-072 D8 defines the `Egress` port and leaves its
  production adapter to the runner. None had a root to live in.
- ADR-054 D1 and ADR-039 D3 named #33, the long-running runner, as the
  place of the configuration file. The CLI comes first.
- A process that is killed leaves pods behind: their anchors hold the
  mounts of its sealed layers (ADR-042 D3), up to 25 GiB of them (ADR-073),
  so nobody gets that disk back before the anchors are gone.

## Decision

### D1. One crate, a library and a binary, in Rust

`crates/boneli-cli` is a library with the binary `boneli` on top. Why a
library: the tests and the later parts call the pieces without a process
per case. Why Rust: the root links the adapters, which are Rust crates, and
the workspace gates (`unsafe` containment, the dependency allowlist) hold
only for members. A shell wrapper over small tools would have to carry the
file rules, the locks and the JSON log in shell. No external crate is
added.

### D2. Arguments: `--flag value` only

The parser is the egress proxy's in style (ADR-006 D1): a flag's value is
the next argument as it is, whatever bytes it has, also when it starts with
`--`; each flag once; errors name the flag and never the value. Why not
both forms: `--config=x` and `--config x` would be two spellings to test
for every flag, and a value that starts with `--` would be ambiguous in
one of them. Rejected: an argument-parsing crate, a new external edge with
a tree of its own for one flag.

Exit codes are 0, 1 for a check or run that did not hold, and 2 for a
command line, configuration or host that is refused. Why 2 and not 1 for a
host the adapter refuses: nothing ran, and the remedy is the operator's,
as for a wrong file (ADR-054 D2).

### D3. The log: one JSON object per line on standard error

Members are `t`, `level`, `event`, then the event's own, always in this
order, written with `boneli-json`. Results go to standard output, so a
script reads one without the other. Bytes that are no UTF-8 (a path) are
escaped so that no two byte strings look alike; none is dropped. A port
error with a `FaultOrigin` (ADR-087) is logged with `origin` = `host` or
`workload`.

Rejected: lines of `key=value`, as the egress log has. That is a second
escaping code to get right; ADR-006 D8 chose it only because `boneli-json`
did not exist. Rejected: a logging crate, which would be a new external
edge for one function.

### D4. The configuration file

One TOML file (ADR-011), given by `--config`; there is no default path and
no environment variable, so a log line or a process list says which file
was used. `docs/cli.md` lists every key.

**Who may write it.** The file chooses the isolation boundary and switches
host checks off, so whoever can write it can weaken the sandbox. It must be
a regular file itself, owned by root or the user the program runs as, not
writable by group or others, and its directory, resolved, must pass
`boneli_private_dir::check_ancestor_dirs` (ADR-024): no one else may be
able to rename it away. Other users may read it, since it holds no secret
(a proxy's credentials are refused here; ADR-039 D3 gives them a file of
their own). The directory is resolved rather than refused when a symlink
leads to it, as `prepare_root` does, because some distributions have
`/home` as a symlink; the rules then hold for where the file really is.

**1,048,576 bytes at most.** The largest plausible file is one of image
policy rules (part 6): 1,000 rules of about 400 bytes are 400 KB, so the
cap is 2.6 times that. A smaller cap could refuse a real policy; without
one, a wrong path such as a disk image is read into memory.

**Strict.** An unknown key, a wrong type and a path that is relative or
has a `.` or `..` component are errors that name the key path, and every
problem is reported at once. A mistyped `overrides` key that is ignored
would leave an operator believing in a setting he does not have.

**`work`, `store.root` and `images.root` are apart.** Two that are the same
directory, or one inside another, are an error. The run store and `work`
lock the same name, `lock`, so a run that holds a store at `work` would
make every other start wait 10 s and fail. The sweep removes what is named
like a dead process's directory, so it would remove a store at
`work/p-1-1`; the image store evicts what is named like a layer. Other
nestings only log `work.foreign_kept` at every start, or nothing. They are
refused as well: telling them apart needs the names of three layouts here,
and a new name in one would make a configuration that works today lose
data. A separate directory costs the operator nothing. Compared are the
resolved paths, and of what exists the device and inode, because a bind
mount gives a directory a second path that no resolving shows.

**The keys of this part** are `work`, `store.root`, `images.root`,
`images.cache_budget`, `sandbox.adapter`, `sandbox.linux.*`, `tls.*` and
`egress.*`. Defaults come from the crates that derived them: the cache
budget of 21,488,017,408 bytes (ADR-025 D8), the layer budgets of
12,884,901,888 (ADR-064 D2) and 26,843,545,600 bytes (ADR-073 D1). A budget
is passed on as it is, a total below the per-layer value included, since
ADR-073 D2 defines what it means; only a negative one, and a cache budget
of 0, which the store refuses, are refused here. Each field of
`HostOverrides` has one key, read through a pattern without `..`, so a new
override does not build until it has a key.

**The file lands here and not with #33**, against what ADR-054 D1 and
ADR-039 D3 expected when no root existed. The runner reuses the keys; the
reader moves into a support crate when, and only if, it needs one.

### D5. One directory per process, and the sweep

`work` is a private root (ADR-021). Each process makes
`<work>/p-<pid>-<unix ms>` below it and puts everything there that is not
in a store: the sandbox adapter's root, the egress sockets and, later, each
run's git root. It holds an exclusive `flock` (`FileLock`, ADR-030) on the
directory's `lock` file for its whole life and writes `owner`, the boot id,
its pid and the cgroup its pods lie below.

A start takes the lock of `work` and tries the lock of every process
directory. A lock that is free has no living owner, because the kernel
releases it with the process and no child keeps a runner descriptor
(ADR-042 D3, #156). A directory without a lock file is dead too: a live
process makes both under the lock of `work`. The start keeps the locks it
got, gives up the one of `work`, ends the pods and removes the directories.
Then it takes the lock of `work` again and makes its own directory; if
that fails half way, it removes what it made.

**The sweep comes before the own directory.** The layers of a dead process
may be what fills the disk. A start that first made its directory would
fail there on its few bytes of `owner`, every time, and never reach the
sweep that frees the space. The lock of `work` is not held over the
removals, which may take 10 s per pod and minutes for a large tree; the
locks of the dead directories are, so no other start works on the same
one. A second start at the same time skips them, and on a disk that is
still full it fails and can be repeated.

- **Pods first.** When the recorded boot is the current one, every cgroup
  `boneli-<pid>-*` below the recorded parent gets `cgroup.kill`, then `max`
  in `cpu.max`, up to 10 s until it is empty, then `rmdir`. Without this
  the kernel would keep the disk of the removed layers while the anchors
  live. The CPU limit goes for the reason `Cgroup::destroy` lifts it
  (ADR-007 D8): a quota that is used up holds a killed process back until
  its next period. It goes after the kill, since nothing of the pod reaches
  user space then. A cgroup without the file, or one that refuses it, only
  ends later. 10 s is a choice, not a measurement: killed processes
  normally end within milliseconds, so a pod that takes longer is stuck in
  the kernel, and a longer wait would only delay the start.
- **What cannot be removed stays**, logged as `work.stale_kept`, and the
  start goes on: an old directory costs disk, a program that does not start
  costs the operator's work. The next start tries again.
- **A live process with the dead one's pid** that runs in or below the
  recorded cgroup names its pods like the dead one's. When there are such
  pods, none is killed and the directory stays. The question goes to
  `/proc/<pid>/cgroup`, not to the other directories in `work`, so it also
  protects a process that uses another `work`. A process that ended and
  whose parent has not waited for it is not alive, although `/proc` still
  shows it and its cgroup: `/proc/<pid>/stat` has state `Z` or `X` and no
  other thread. It is often the dead owner itself, killed a moment ago.
  What cannot be read counts as alive, because a pod left for the next
  start costs less than a killed one of a living process.
- **Anything else in `work`** is logged and left. The names are parsed
  strictly and symlinks are not followed.

Rejected: telling the dead by `/proc/<pid>`, since pids are reused, and by
age, since a run may take hours. Rejected: killing pods by a search over
the whole cgroup tree, which could reach another user's or another
installation's.

**`work` has at most 73 bytes, resolved.** A socket address holds 107
bytes without its NUL. The longest socket below `work` adds `/p-` (3), a
pid of at most 7 digits (the kernel's maximum is 4,194,304), `-` (1), a
time of 13 digits (until the year 2286) and `/e999.sock` (10), in all 34,
and 107 - 34 = 73. One byte more and the 100th to 999th egress of a long
process would fail in the middle of a run instead of at the start. `,`, `:`
and `\` are refused because the adapter's root lies below and they
separate overlay mount options.

The lock of `work` is waited for at most 10 s, each of the two times. It
is held for a listing or for two small files, never for the sweep, so a
longer wait means a disk that does not answer.

This is the CLI's share of the clean-up after a crash. A service that
restarts on its own, and the order of its start, stay with #33.

### D6. The sandbox adapter

`sandbox.adapter` is looked up in a static table, as ADR-054 decides:
absent is `linux`, anything that is not exactly a compiled-in name is an
error that shows the value in ASCII escapes (so a Cyrillic letter shows)
and the names there are. The selection is made before anything is written,
the line `sandbox.selected` follows, and the constructor runs once; its
failure ends the program with 2.

The Linux adapter needs a delegated cgroup without processes as the pods'
parent. `boneli` makes its own cgroup that parent with
`Parent::vacate_and_delegate`, which moves every process in it, so it does
so only when it is alone there. Otherwise it is refused before anything
moves, and the message has the `systemd-run` line. Why not just do it: in a
terminal that cgroup holds the session, and reorganizing it is not what a
check was asked for. Rejected: a configured parent cgroup, one more path
an operator can get wrong, for which the scope of `systemd-run` already is
the answer.

Every override that let a check pass is logged, as is the disk of the
sealed layers after the constructor, after every seal and at the end
(ADR-073).

`boneli check` does all this and ends. It does not open `store.root`:
that store has one process at a time (ADR-012), and a check should not
fail because a run is under way. But it holds the root to the rules the
store opens it under, with their own code, and ends with 2 otherwise: a
check that says "ok" for a root with a wrong mode only moves the error to
the first run. `prepare_root` (ADR-021 D2) judges a root that is there, and
makes nothing then; for a missing one `check_ancestor_dirs` judges the
deepest directory above it that exists, resolved, as `prepare_root` would
before it made the root. The rules say who else may change the root, not
whether this user can: a mode of 0500, or a missing root below `/srv`,
passes them. So the root that is there is also opened for reading, since
the store syncs it, and it, or the directory above a missing one, must let
the process write and search by `faccessat` with the effective ids
(`boneli_sys::fs::check_dir_writable`). The kernel answers for
capabilities, ACLs and a read-only mount as well. Rejected: reading the
mode, which sees none of these, and making a file to try, since a check
makes nothing. No lock is taken. Not seen: a full disk or a quota, and what
lies in the store, with its modes.

### D7. One TLS dial, the key exchange per host

`KexRouter` is a `Dial` with two `TlsDial`s, hybrid and classical, and
chooses by the exact host name from `tls.classical_hosts`, whose default is
empty (ADR-016 D7). The image store uses it, and the artifact fetch and the
trust refresh will. A failed hybrid handshake is never repeated classically:
whoever can break a handshake could then choose the key exchange. A name
does not cover its subdomains: each one is a server of its own, and the
list says exactly which are dialed without post-quantum protection. The
entries must be in the form the HTTP layer hands to a dial, or a
differently spelled one would silently not match. Every dial is logged
with the key exchange it used.

`tls.proxy` goes into both configurations (ADR-039 D8), and a store behind
it gets the longer setup timeout of ADR-039 D9.

### D8. Egress per phase, its log kept whatever happened

`boneli-egress-process` is the production adapter of the `Egress` port
(ADR-072 D8): one `boneli-egress` per session, in a crate of its own
because it is an adapter and a second root (#33) will use it. It replaces
the acceptance tests' own.

- **The log is a pipe** the adapter drains from the start, so the proxy
  never blocks on it, and the bytes are kept exactly as written.
- **`finish`** ends a session and gives the log with how it ended: whole,
  cut at the cap, ended by itself, or unreadable. The port's `close`
  fails for every end but the first and then has no log to give; the CLI
  calls `finish` and stores the log in every case, because the log of a
  session that went wrong is the one somebody will want to read.
- **The cap is 67,108,864 bytes.** The longest records of one connection
  have 325 (`allowed`, a 253-byte host and 20-digit numbers), 105 (`open`,
  an IPv6 address) and 113 bytes (`close`), 543 in all, so it holds at
  least 123,589 connections; Documenso's prepare made 22 (ADR-068). Past
  it the proxy is ended at once and the phase fails. Without a cap a
  hostile install fills the runner's memory with its log; a cap that
  dropped lines instead would hide exactly what it dropped.
- **60 s to the `start` record**, which the proxy writes after its NAT64
  discovery. Discovery is one `getaddrinfo`, which took 28.0 s with three
  dead name servers, the most glibc asks (ADR-006); twice that, rounded up.
  Less would fail a prepare on a host whose DNS is merely slow.
- **The program is checked at the start**, before anything is made, with
  the rules of the shim (ADR-050 D4): its own resolved path, a regular file
  of root or the runner's user that nobody else can write and the runner
  can execute, no directory above it that another user can change, no
  `noexec` mount. It runs outside the sandbox with the runner's rights and
  decides what a pod reaches, so whoever can replace it has both. A refusal
  ends the program with 2; without the check, `boneli check` called a host
  ready whose proxy was not there. The rules are the adapter's own code,
  `boneli_sandbox_linux::check_program`, made public for this. No
  dependency edge is new. Rejected: a second copy, which would drift, and a
  move into `boneli-private-dir`, which depends on `std` alone and cannot
  ask for `noexec`.
- **A change after the check is not noticed.** Each session starts what is
  at the path then. Only root and the runner's user can change that, and
  either can do more than replace this file. So an upgrade under a running
  `boneli` takes effect at the next session, and a file that is gone fails
  the next phase. The check says nothing about which program it is: a digest
  in the configuration would have to change with every upgrade, and whoever
  can replace the file can, by the same rules, usually edit that one too.
- **The proxy gets no environment.** It parses bytes from inside the pod
  and needs nothing of the runner's.

A phase's session ends after its pods are destroyed, so no pod loses its
egress while it runs and nothing a pod does escapes the log. An empty
allowlist starts no proxy.

**The prepare's hosts** come from `Replica::egress`, whose error is the
run's error and never an empty list. The CLI refuses GitHub's domains
(`github.com`, `githubusercontent.com`, `github.io`, `githubassets.com`,
`ghcr.io`) and everything beneath them on any port, as the replica format
does (ADR-058), with a list of its own: what the proxy lets through should
not depend on one check in another crate, and a test keeps the format's
list inside this one. **The agent's host** is `api.anthropic.com:443` and
nothing else (ADR-006 D1, ADR-053 D4).

## Consequences

- An operator can check a host before a first run, and a killed run costs
  one start instead of a manual clean-up.
- The keys decided here bind #33.
- `boneli` from a plain terminal is refused and has to be started through
  `systemd-run`.
- On an Ubuntu host with AppArmor's user namespace restriction the binary
  needs a profile of its own; the host-setup block in `CLAUDE.md` has one
  for the test host's build.

### Known limits

1. **NAT64 discovery always runs.** `egress.nat64_prefixes` adds prefixes
   and does not skip the proxy's own discovery, so a host with dead name
   servers waits up to 28 s per session either way.
2. **An idle proxy outlives a killed process.** The proxy of a `boneli`
   that was killed ends when it next writes a record, since nobody reads
   its log (ADR-006 D8). Once the sweep has ended the pods no record comes,
   so it stays, idle and with its socket gone, until the scope is stopped.
   The sweep does not kill it: it runs in the dead process's own `leaf`
   cgroup, where a later process of the same unit may live too.

## Alternatives considered

Each is in its decision above: a parser or logging crate (D2, D3),
`key=value` lines (D3), a default path or an environment variable for the
file (D4), liveness by pid or age (D5), a configured parent cgroup (D6), a
classical retry (D7), a dropped-line cap (D8).

## Accept when

Met on 2026-12-17 (`oci-acceptance` run 50065545893, both architectures):
the host tests of `boneli-cli` pass on x86_64 and arm64 in `oci-acceptance`:
`check_builds_the_linux_adapter`, `leftover_pod_is_killed_first` (a process
killed with a pod running, then a second start) and
`real_egress_log_round_trip` (the stored log equals what the proxy wrote).
