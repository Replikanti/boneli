# The command line: operator guide

`boneli` runs Boneli by hand on one host (`boneli-cli`, ADR-093). This
version has one command, `check`, which shows whether a configuration and
a host can carry a run. The reasons behind the rules are in
`docs/adr/093-boneli-cli-and-its-configuration.md`.

## Commands

```
boneli check --config <file>
boneli --help
```

`check` reads the configuration, checks the root of the run store and the
egress program, removes what dead processes left in `work`, opens the image
store and builds the selected sandbox adapter, which checks the shim and
the host. It pulls nothing and starts no pod.

It does not open the run store, which one process has at a time, so it can
run while a run is under way. It holds `store.root` to the rules a run
opens it under: a directory of the user `boneli` runs as, without any
permission for group or others, below directories nobody else can change,
which that user can read and write; a missing one passes when a run may
make it there, so the deepest directory above it that exists must let the
user write. A file system mounted read-only is refused too. It does not say
whether the disk has room, or whether what lies in the store can be read
and written.

A value is the argument after its flag, exactly as given; `--config=<file>`
is refused, and so is a flag given twice.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | a check or a run did not hold (no command of this version ends with it) |
| 2 | the command line, the configuration or the host was refused |

## Starting it

The Linux adapter makes the pods' parent out of the program's own cgroup,
so `boneli` must be alone in a delegated one. From a terminal, whose cgroup
holds the whole session, start it in a scope of its own:

```sh
systemd-run --user --scope -q -p Delegate=yes boneli check --config /etc/boneli/boneli.toml
```

Started next to another process it ends with 2 and says so, before it
moves anything. What else the host needs is in
[`sandbox-linux.md`](sandbox-linux.md).

## The configuration file

TOML, in the subset of ADR-011, of at most 1 MiB. It chooses the sandbox
and can switch host checks off, so only root or the user `boneli` runs as
may be able to change it:

- it is a regular file itself, not a symlink, owned by one of the two and
  not writable by group or others;
- no directory above it, with symlinks resolved, can be changed by anyone
  else (the rules of ADR-024).

A key this version does not know is an error, as is a value of the wrong
type; every problem of the file is reported at once. A path is absolute
and has no `.` or `..` component; `~` and variables are not expanded.

`work`, `store.root` and `images.root` are three directories apart: no two
are the same, and none lies inside another, also through a symlink or a
bind mount. Each is locked and cleaned up by name on its own: a store in
`work` could be removed as a dead process's directory, and one at `work`
would hold the lock every start needs. One directory above all three, as
in the example, is fine.

```toml
work = "/var/lib/boneli/work"

[store]
root = "/var/lib/boneli/store"

[images]
root = "/var/lib/boneli/images"

[sandbox]
adapter = "linux"

[sandbox.linux]
shim = "/usr/lib/boneli/boneli-shim"

[tls]
classical_hosts = []

[egress]
binary = "/usr/lib/boneli/boneli-egress"
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `work` | path | required | The private directory every process makes its own directory in. At most 73 bytes with its symlinks resolved, and without `,`, `:` and `\`. On a disk, not a tmpfs: sealed dependency layers lie there |
| `store.root` | path | required | The run log and evidence store (ADR-012) |
| `images.root` | path | required | The image store (ADR-009) |
| `images.cache_budget` | bytes | 21488017408 | What a trim keeps the image store at or under (ADR-025) |
| `sandbox.adapter` | name | `"linux"` | The sandbox adapter (ADR-054). One that is not compiled in, or that refuses the host, ends the program; no other is tried |
| `sandbox.linux.shim` | path | required for `linux` | The static `boneli-shim` ([`sandbox-linux.md`](sandbox-linux.md), "The shim") |
| `sandbox.linux.layer_disk_budget` | bytes | 12884901888 | The most disk one sealed layer may take (ADR-064) |
| `sandbox.linux.total_layer_disk_budget` | bytes | 26843545600 | The most disk all sealed layers of one process may take (ADR-073) |
| `sandbox.linux.overrides.allow_runner_swap` | boolean | `false` | Each override lets the adapter start although one check of the host does not hold. [`sandbox-linux.md`](sandbox-linux.md) says what each one costs |
| `sandbox.linux.overrides.allow_module_autoload` | boolean | `false` | as above |
| `sandbox.linux.overrides.allow_supplementary_groups` | boolean | `false` | as above |
| `sandbox.linux.overrides.allow_binfmt_interpreters` | boolean | `false` | as above |
| `sandbox.linux.overrides.allow_ext4_fast_commit` | boolean | `false` | as above |
| `sandbox.linux.overrides.allow_yama_ptrace_scope` | boolean | `false` | as above |
| `tls.classical_hosts` | array of hosts | `[]` | Hosts dialed without the hybrid post-quantum key exchange (ADR-016), for a server or middlebox that cannot take its larger ClientHello. Exact names: lowercase, no port, no wildcard, an IPv6 address without brackets. A subdomain is a host of its own |
| `tls.proxy` | `host:port` | none | The HTTP proxy every HTTPS connection of `boneli` itself goes through (ADR-039), without credentials. The egress of a pod does not use it |
| `egress.binary` | path | required | The `boneli-egress` program. It is checked at every start, see below |
| `egress.nat64_prefixes` | array of prefixes | `[]` | NAT64 prefixes of the network, such as `"64:ff9b::/96"`, next to those the proxy discovers itself (ADR-006). They only add refusals |

**The two programs**, `egress.binary` and `sandbox.linux.shim`, are checked
at every start by the same rules: the path has no symlink in it, the file
is a regular one, owned by root or the user `boneli` runs as, not writable
by group or others, and executable by that user (through the owner's bit
when it is the owner, else through the others' bit); no directory above it
can be changed by anyone else; and its mount is not `noexec`. Otherwise
`boneli` ends with 2. It does not look again: a file that root or that
user replaces under a running `boneli` is used from the next egress or pod
on, so upgrade the two between runs.

**A host with 64 KiB blocks** (some arm64 kernels) needs both layer
budgets raised: a small file takes a whole block, and the defaults are
derived for 4 KiB ones (ADR-064 D2).

## The log

Standard error gets one JSON object per line; a command's result goes to
standard output. Every line has `t` (Unix time in milliseconds), `level`
(`info`, `warn`, `error`) and `event`, in this order, then the event's own
members. A path that is no UTF-8 is written with `\xHH` for each byte that
is not, and a backslash in a path as two.

| Event | Members | When |
|---|---|---|
| `usage.error` | `error` | The command line is refused |
| `config.error` | `file`, `error` | One per problem of the file |
| `sandbox.selected` | `adapter` | Before any work |
| `sandbox.overridden` | `adapter`, `detail` | One per host check that did not hold and an override let through |
| `sandbox.layer_disk` | `at` (`start`, `seal`, `end`), `bytes` (`budget`, `kept`, `sealing`, `removing`) | The disk of the sealed layers (ADR-073) |
| `work.stale_removed` | `path` | A dead process's directory is gone, its pods ended first |
| `work.stale_kept` | `path`, `cause` | It could not be removed; the next start tries again |
| `work.foreign_kept` | `path` | Something in `work` that `boneli` did not make; it is left alone |
| `tls.dial` | `host`, `port`, `key_exchange` (`hybrid`, `classical`) | Before each HTTPS connection of `boneli` itself |
| `egress.opened` | `phase`, `allow` | A pod's egress proxy runs |
| `egress.closed` | `phase`, `bytes`, `log`, and `error` when the log is not whole | It ended; `log` is the reference of its connection log in the evidence store |
| `start.failed` | `error` | The host or a store was refused |

## What lies in `work`

Each process has a directory `p-<pid>-<start in Unix ms>` there, with a
lock it holds for its whole life, an `owner` file, the sandbox adapter's
root and the sockets of its egress proxies. It is removed at the end.

A process that was killed leaves it behind, and its pods running. The next
start of any command finds the directory by its free lock, ends the pods
the owner left (those below the cgroup it recorded, and only within the
same boot), then removes it. It does so before it makes a directory of its
own, so a start also works when the dead one filled the disk. A pod that
does not end within 10 s keeps its directory, with a `work.stale_kept`
line; the start goes on.

Do not put anything else there, and do not remove the directory of a
running process.
