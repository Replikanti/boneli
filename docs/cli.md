# The command line: operator guide

`boneli` runs Boneli by hand on one host (`boneli-cli`, ADR-093). This
version has two commands: `check`, which shows whether a configuration and
a host can carry a run, and `trust refresh`, which keeps the trusted roots
of image signatures current (ADR-095). The reasons behind the rules are in
`docs/adr/093-boneli-cli-and-its-configuration.md` and
`docs/adr/095-the-trust-refresh-command.md`.

## Commands

```
boneli check --config <file>
boneli trust refresh --config <file> [--root sigstore|github]
boneli --help
```

`check` reads the configuration, checks the root of the run store and the
egress program, removes what dead processes left in `work`, opens the image
store and builds the selected sandbox adapter, which checks the shim and
the host. It pulls nothing and starts no pod. Where the file configures
them, it loads the playbooks first and logs each one's stage, id and
version, never a text ([`playbooks.md`](playbooks.md), ADR-099).

It does not open the run store, which one process has at a time, so it can
run while a run is under way. It holds `store.root` to the rules a run
opens it under: a directory of the user `boneli` runs as, without any
permission for group or others, below directories nobody else can change,
which that user can read and write; a missing one passes when a run may
make it there, so the deepest directory above it that exists must let the
user write. A file system mounted read-only is refused too. It does not say
whether the disk has room, or whether what lies in the store can be read
and written.

It is stricter than a run in one case: a store that is there, has been
used, and whose root was set to mode 0500 later. A run still opens it,
since its lock file and its folders `runs/`, `builds/` and `evidence/`
are there already and keep their own modes, but `check` refuses a root
this user cannot write in and ends with 2. That is the safe side: `check`
may refuse a root a run opens, never pass one a run refuses. Give the
root back its mode 0700.

`trust refresh` refreshes `trusted_root.json` of each root `[trust]`
configures, below; it needs no cgroup of its own and builds no sandbox.

A value is the argument after its flag, exactly as given; `--config=<file>`
is refused, and so is a flag given twice.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | a check or a run did not hold: a root that `trust refresh` did not refresh |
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
type; every problem of the file is reported at once. A path is absolute,
has no `.` or `..` component and no component longer than 255 bytes, which
no Linux file system can make or open; `~` and variables are not expanded.

`work`, `store.root`, `images.root` and `trust.base` are four directories
apart: no two are the same, and none lies inside another, also through a
symlink or a bind mount, a bind of a directory inside another included,
and also as two spellings of one directory on a case-folding file system.
The two trust directories, `<trust.base>/sigstore` and
`<trust.base>/github`, each one's `tuf/` and its `lock` are held apart
from `work` and the stores the same way, so a symlink or a bind mount
there cannot lead into them: a refresh removes `.tmp-` files from its
`tuf/`, as a store names its own.
Each is locked and cleaned up by name on its own: a store in `work` could
be removed as a dead process's directory, one at `work` would hold the
lock every start needs, and a trust directory's remedy removes its `tuf/`.
One directory above all four, as in the example, is fine. Besides the
resolved paths, `boneli` compares where each directory lies in its file
system, from its mount's line in `/proc/self/mountinfo`, so a second path
that a bind mount gives a directory does not hide it; a directory whose
mount has no such line, or one `boneli` cannot read, is refused. A line
it cannot read on another mount, such as a network namespace file that
`ip netns add` or a container runtime binds, does not matter. What it cannot see through is a file
system that shows another one's files under a device of its own: an
overlay's merged view of its upper directory, FUSE, or two network mounts
of one export. Do not give `boneli` one directory through two such views.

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

[trust]
base = "/var/lib/boneli/trust"

[trust.sigstore]
initial_root = "/etc/boneli/sigstore-16.root.json"
pin = "27aea7e372aa7864065174f0661784fcf8b0e28b1dbfebeada31a0f1fb19167f"

[trust.github]
initial_root = "/etc/boneli/github-3.root.json"
pin = "98cba97be9075bc98b2322de3de85fbd1b70ec7392991dfd2f53d215bede1a8d"

[agent.claude_code]
# Owned by root, read through a group of the runner's, so it cannot
# write them: chown -R root:boneli, the directory chmod 0750 (or 0550),
# each file chmod 0640 (or 0440); below root-owned directories only and
# with no ACL (playbooks.md). Owned by the runner's user instead:
# 0700 (or 0500) and 0600 (or 0400).
playbooks = "/etc/boneli/playbooks"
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
| `trust.base` | path | required in `[trust]` | The base of the trust directories: `<base>/sigstore` and `<base>/github` (ADR-041). Without `[trust]` there is nothing to refresh |
| `trust.sigstore.initial_root` | path | required in `[trust.sigstore]` | The Sigstore root the first refresh starts from, at most 65,536 bytes ([`sigstore-trust.md`](sigstore-trust.md), "The initial root and its pin") |
| `trust.sigstore.pin` | 64 lower-case hex | required in `[trust.sigstore]` | Its SHA-256 |
| `trust.github.initial_root` | path | required in `[trust.github]` | GitHub's root v3, as for Sigstore (ADR-041 D1) |
| `trust.github.pin` | 64 lower-case hex | required in `[trust.github]` | Its SHA-256 |
| `agent.claude_code.playbooks` | path | required in `[agent.claude_code]` | The directory of the playbooks ([`playbooks.md`](playbooks.md)): the ancestor rule of this file holds for it, and the directory and every file in it are either owned by the runner's user (directory 0700 or 0500, files 0600 or 0400) or by root with a group of the runner's (directory 0750 or 0550, files 0640 or 0440), so no one else may write or read them; for the root-owned layout the directories above it must be root's and it must carry no ACL, which this version does not check yet (ADR-099 D4). Without `[agent.claude_code]` none are loaded |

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
| `playbook.loaded` | `stage`, `id`, `version` | One per playbook loaded, never a text ([`playbooks.md`](playbooks.md)) |
| `playbooks.error` | `dir`, `error` | One per problem of the playbook directory |
| `sandbox.selected` | `adapter` | Before any work |
| `sandbox.overridden` | `adapter`, `detail` | One per host check that did not hold and an override let through |
| `sandbox.layer_disk` | `at` (`start`, `seal`, `end`), `bytes` (`budget`, `kept`, `sealing`, `removing`) | The disk of the sealed layers (ADR-073) |
| `work.stale_removed` | `path` | A dead process's directory is gone, its pods ended first |
| `work.stale_kept` | `path`, `cause` | It could not be removed; the next start tries again |
| `work.foreign_kept` | `path` | Something in `work` that `boneli` did not make; it is left alone |
| `tls.dial` | `host`, `port`, `key_exchange` (`hybrid`, `classical`) | Before each HTTPS connection of `boneli` itself |
| `egress.opened` | `phase`, `allow` | A pod's egress proxy runs |
| `egress.closed` | `phase`, `bytes`, `log`, and `error` when the log is not whole | It ended; `log` is the reference of its connection log in the evidence store |
| `trust.refreshed` | `root`, `outcome` (`updated`, `unchanged`), `root_version`, `timestamp_version`, `snapshot_version`, `targets_version`, `sha256` | A root's `trusted_root.json` is current |
| `trust.failed` | `root`, `step`, `error` | A root did not refresh; `step` is where (the table in [`sigstore-trust.md`](sigstore-trust.md), "Failures", plus `directories apart`, `identity` and `initial root` below) |
| `start.failed` | `error` | The host or a store was refused |

## Refreshing the trusted roots

```sh
boneli trust refresh --config /etc/boneli/boneli.toml
```

refreshes Sigstore's root first and GitHub's second, each configured one
(`[trust.sigstore]`, `[trust.github]`), through TUF from its fixed
repository (`tuf-repo-cdn.sigstore.dev`, `tuf-repo.github.com`) into its
trust directory below `trust.base`. `--root sigstore` or `--root github`
refreshes one; one that the file does not configure ends with 2. A root
that fails does not keep the other from its refresh, and the exit code is
1 when any failed. Standard output gets one line per root:

```text
sigstore: updated: root v16, timestamp v864, snapshot v166, targets v14, trusted_root.json sha256 6494e2...
github: failed at timestamp
```

Run it weekly, and at once when a signature is refused for an unknown log
or CA, or a GitHub bundle with `Timestamp(SigningCertificate)`
([`sigstore-trust.md`](sigstore-trust.md) has why, the requests each run
makes and what each failure means). It dials through `tls.proxy` when
there is one, and with the classical key exchange only for a host in
`tls.classical_hosts`.

Before each root it compares the configured directories again as loading
the file does, so a bind mount made since is seen; a root that fails it
fails at the step `directories apart` and is not refreshed. Then it
checks the two trust directories against each other
by what they are, not by their paths: neither may be the other, nor `tuf/`
of the other or a directory in it, the two `tuf/` may share no entry (one
`tuf/` for both, or one below the other), and the two may not share their
`lock` or have it in the other's `tuf/` (a symlink, a bind mount or a hard
link can make one so, and the other root's remedy, removing `tuf/`, would
then remove this root's state). A `lock` that is a symlink is refused. Such a root fails at the step `identity` and is not
refreshed. A `tuf/` of more than 1,024 entries is no TUF state and fails
the check, and so does a mount inside a `tuf/`, which the remedy would
cross. The check runs again before the second root, so a directory the
first refresh made counts. A mount set up while a refresh runs is not
seen.

The initial root is read fresh for each refresh, at most 65,536 bytes, and
must be a regular file that hashes to its pin; otherwise that root fails
at `initial root`. A FIFO there fails at once, without waiting for a
writer.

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
line; the start goes on. The sweep never crosses a mount: a directory
there that is on another mount than `work` (a bind mount of a store at a
process directory's name, say) is kept with a `work.stale_kept` line and
nothing in it is opened, and a removal that meets a mount below stops
there, with the same line.

Do not put anything else there, and do not remove the directory of a
running process.
