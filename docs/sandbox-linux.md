# Linux sandbox: operator guide

`LinuxSandbox` (`boneli-sandbox-linux`) runs the reproduction, the agent and
the verification in pods on the runner's own host: one cgroup, one user
namespace and one `lo`-only network namespace per pod, a container per root
filesystem, all writable storage in memory (ADR-042, on the runtime of
ADR-007). This guide covers what the host must provide, the checks the
adapter makes of it before every pod, the overrides of those checks and
what each costs, what the runner itself needs, and the known limits. The
reasons for every rule are in `docs/adr/042-linux-sandbox-pods.md` and
`docs/adr/007-sandbox-runtime-id-mapping-and-seccomp-policy.md`.

The adapter is the library call
`LinuxSandbox::new(LinuxSandboxConfig { parent, root, rootfs, host, shim, layer_disk_budget, total_layer_disk_budget })`.
The command line `boneli` builds it from a configuration file: the keys of
`[sandbox.linux]` are `shim`, `layer_disk_budget` and
`total_layer_disk_budget`, and `[sandbox.linux.overrides]` has one boolean
per override below. `boneli check` runs every check of this guide and
exits ([`cli.md`](cli.md), ADR-093). The long-running runner is #33's.

## The host

| Requirement | Why | How to check |
|---|---|---|
| Linux 6.1 or newer | the floor (ADR-044) | `uname -r`; the probe reads `pids.peak` |
| Unprivileged user namespaces | the only id mapping (ADR-007 D1) | `unshare -U true` as the runner's user |
| Landlock ABI 2 or newer | every program runs in a domain (ADR-047) | the probe |
| cgroup v2 at `/sys/fs/cgroup`, mounted with `nsdelegate` | a pod cannot move itself out of its cgroup or raise its limits (ADR-007 D8) | `grep cgroup2 /proc/mounts` |
| The runner's cgroup delegated with `cpu`, `io`, `memory` and `pids` | pods are cgroups below it | `cat <cgroup>/cgroup.controllers` |
| No `io.max` on that cgroup or above it | a limit there holds the host's `fsync` (ADR-046) | `cat <cgroup>/io.max` up the tree |
| The runner's own `memory.swap.max` at 0 | copied-in workspaces are the runner's pages (D4) | `cat <cgroup>/memory.swap.max` |
| No module a sandbox can make the kernel load | the tc classifier and binfmt residuals (ADR-007 D2, risks 3 and 4) | the preflight |
| A runner user in no group but its own | supplementary groups stay effective inside (ADR-007 D1) | `id -G` |
| The runner in the host's user, PID and mount namespaces | the kernel's modprobe and binfmt_misc interpreters resolve there, so the module and binfmt checks read the host's files only there (ADR-042 D9) | `readlink /proc/self/ns/user /proc/self/ns/pid /proc/self/ns/mnt` as the runner: `user:[4026531837]`, `pid:[4026531836]`, and from Linux 6.17 `mnt:[4026531832]`; the `/` line of `/proc/self/mountinfo` equal to `/proc/1/mountinfo`'s |
| No binfmt_misc entry with `F` whose interpreter the runner's user owns or others may write | a sandbox runs it and can change it (ADR-047) | `cat /proc/sys/fs/binfmt_misc/*` |
| The adapter root not on ext4 with fast commits, nor on overlayfs or ecryptfs over such a file system; for an overlay root, its upper directory searchable by the runner's user (for an ecryptfs root, its lower directory listable by it), and that directory on a file system that stores its own files | on Linux 6.1 a pod's `fsync` of a host file it read held every write to that file system for up to 11.6 s, and overlayfs and ecryptfs pass that `fsync` to the file system beneath (ADR-049, D7; ADR-067) | `findmnt -no FSTYPE,SOURCE,OPTIONS -T <root>` shows the root's type, and for overlay `upperdir=`, for ecryptfs the lower directory as its source; `dumpe2fs -h <device>` of that file system as root lists `fast_commit` among the features; the preflight reads `/proc/fs/ext4/<device>/fc_info` |
| `kernel.yama.ptrace_scope` 1 or higher | at 0, or without Yama, a program in a pod can attach to the other processes of its exec, the agent's claude process included, and write their memory (ADR-060) | `cat /proc/sys/kernel/yama/ptrace_scope` |

`boneli-sys`'s `Features::probe` tries the first five itself (ADR-007 D3).
The host-setup block in `CLAUDE.md` prepares a test host; a production
host needs the same, as follows.

### A unit for the runner

The runner runs as a service of its own, for example:

```ini
[Service]
User=boneli
Group=boneli
# No SupplementaryGroups=.
Delegate=cpu io memory pids
MemorySwapMax=0
# No IOReadBandwidthMax=, IOWriteBandwidthMax=, IOReadIOPSMax= or
# IOWriteIOPSMax= here or on its slice (ADR-046).
```

Run the runner in the host's mount namespace, or at least in one that
shows the same files under `/lib/modules`, `/usr/lib/modules`, the
`modprobe.d` directories and every binfmt interpreter's path: no
`RootDirectory=`, `RootImage=`, `TemporaryFileSystem=` or `BindPaths=`
over them, and no container. The kernel loads modules
through modprobe with init's root and mounts and runs binfmt_misc
interpreters from where they were registered, so the module tree, the
kmod configuration and the interpreters the preflight reads must be the
host's. The module and binfmt checks refuse a runner whose user or PID
namespace is not the initial one (a container); on Linux 6.17 and newer
one whose mount namespace is not the initial one (its inode is fixed:
`readlink /proc/self/ns/mnt` reads `mnt:[4026531832]` in the host's); and
on every kernel one whose mount at `/` is not PID 1's, or that has none
(a chroot), by `/proc/self/mountinfo` against `/proc/1/mountinfo`. A host
that hides `/proc/1` from the runner (`hidepid`) leaves only the inode,
so before 6.17 such a host is refused unless overridden.

`Delegate=` gives the service's cgroup to the runner's user; the runner
moves its own processes into a `leaf/` child and creates every pod's cgroup
next to it (`Parent::vacate_and_delegate`, ADR-007 D8). Do not limit the
service's CPU so hard that a pod's statistics keeper, one thread of the
runner per pod reading the pod's `memory.stat` every 5 ms, falls behind: a
starved keeper turns an OOM kill into "unverified" (ADR-007 D8), and the
pods' own CPU limits are their `cpu_millis`, not the runner's. A Landlock
ruleset applied to the runner must allow reading `memory.stat` below the
parent, or every `create` fails.

`nsdelegate` is systemd's default for the cgroup2 mount. A remount without
it (seen once on a development host while containers were started) is
refused at the next `create`; the remedy is
`mount -o remount,nsdelegate /sys/fs/cgroup` as root.

### AppArmor (Ubuntu 23.10 and newer)

Where `kernel.apparmor_restrict_unprivileged_userns` is 1, the runner's
binary needs a profile that allows user namespaces. Give it a root-owned
path, so that only root can put something there:

```text
abi <abi/4.0>,
include <tunables/global>
profile boneli-runner /usr/local/bin/boneli-runner flags=(unconfined) {
  userns,
}
```

Load it with `apparmor_parser -r` as root. The host-setup block's profile
matches cargo's test binaries under a target directory the building user
can write: fine on a CI runner, not on a shared host.

### Module autoload

A sandbox can make the kernel load a tc classifier by name (every kernel)
and, before 7.0, a binfmt handler by the bytes of a file it executes; no
seccomp rule can stop either (ADR-007, residual risks 3 and 4). Either:

- set `kernel.modules_disabled=1` after boot, once every module the host
  needs is loaded (it cannot be turned off until the next boot); or
- keep the modules out with one line per module in a file under
  `/etc/modprobe.d`, as step 4 of the host-setup block writes it
  (`MODPROBE_INSTALL=1`):

  ```text
  install cls_basic /bin/false
  install cls_u32 /bin/false
  ```

  The modules are every one that a `net-cls-*`, `binfmt-*` or `cls-*`
  alias of the running kernel's `modules.alias` names or whose name in its
  `modules.dep` starts with `cls_`, in any directory (an out-of-tree
  classifier under `updates/` too; a module's name is its file name up to
  the first `.`, with `-` as `_`). With modules enabled, the running
  kernel's tree must be visible to the runner, or the check refuses. The preflight's refusal lists exactly the lines
  this host lacks. A `blacklist` line does not count: Linux 6.1 asks for
  `cls_<kind>` by module name, and `blacklist` only hides a module's
  aliases. The command must be one of `/bin/false`, `/bin/true`,
  `/usr/bin/false` or `/usr/bin/true` and nothing else. kmod uses the first
  `install` line that matches, in the order of the file names across its
  directories, so an earlier `install cls_* /sbin/modprobe ...` wins over
  a later `/bin/false`.

A kernel update brings a new module tree: run step 4 again (or write the
lines for the new release) before the runner starts on it.

### binfmt_misc

Hosts that run foreign architectures through `qemu-user` register its
interpreters with binfmt_misc, often with the flag `F`: the kernel opens the
interpreter at registration and runs that file for every program with the
registered magic, in a sandbox too, outside the container's Landlock rule
(ADR-047, known limits). The preflight refuses an enabled entry with `F`
whose interpreter the runner's user owns or that its group or others may
write. Fix it as root: remove the entry (`echo -1 >
/proc/sys/fs/binfmt_misc/<name>`), register it without `F`, or give it an
interpreter that root owns with mode `0755`. A host whose binfmt_misc is
not mounted cannot show its entries, which are kept in the kernel; mount it
(`mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc`) or override.

### Yama

Inside a pod every process of an exec runs with the same uid in the same
PID namespace, and the seccomp policy allows `ptrace`, `process_vm_readv`,
`process_vm_writev` and `pidfd_getfd` for debuggers in the workload. At
`kernel.yama.ptrace_scope` 0, or without Yama, a command an agent runs can
therefore attach to its ancestors, the claude process among them, write
their memory and take their descriptors; at 1 a process may attach only to
its own descendants (measured, ADR-060). Set it as root:

```sh
sysctl -w kernel.yama.ptrace_scope=1
echo 'kernel.yama.ptrace_scope = 1' > /etc/sysctl.d/99-boneli-yama.conf
sysctl --system
```

The file must sort after every other file that sets the key; find those
with `grep -r ptrace_scope /etc/sysctl.d /run/sysctl.d
/usr/local/lib/sysctl.d /usr/lib/sysctl.d /etc/sysctl.conf`. Measured
defaults: Fedora 44 has 0 (`/usr/lib/sysctl.d/10-default-yama-scope.conf`,
package `elfutils-default-yama-scope`), the Debian 12 cloud image 0, the
Ubuntu images of GitHub's runners 1. Scopes 2 and 3 pass the check too, but
a debugger inside a pod then fails (it can no longer attach to its own
child), and 3 cannot be lowered before a reboot. A kernel without Yama has
no `/proc/sys/kernel/yama`: boot it with `yama` in `lsm=`.

## The preflight

`LinuxSandbox::new` and every `create` check the host (ADR-042, D9):
`boneli-sys`'s probe, `nsdelegate`, module autoload, supplementary groups,
binfmt_misc entries, Yama's `kernel.yama.ptrace_scope` (1, 2 or 3 pass;
0, no Yama and a value it cannot read or tell refuse, ADR-060) and the
adapter root's file system (ext4 with fast commits, ADR-049). `new` also
sets the runner's swap limit to 0 and reads it back (D4). The root check reads the counters of
`/proc/fs/ext4/<device>/fc_info`, which move only where fast commits are
on; on a fresh ext4 file system where they read 0, `new` writes and syncs
up to three one-byte files `fast-commit-probe` in the new root first, and
every `create` reads them again. On a root on overlayfs or ecryptfs the check reads
the file system of the upper or lower directory instead (ADR-049, D7). For
an overlay it first proves that `upperdir=` still names the upper
directory: at `new` and at every `create` it makes an empty file
`stack-mark-<pid>-<n>` in the root, looks for it there and removes it (no
data, no sync), and the file the root shows must have the inode number
of the file there; an ecryptfs root is proved by the inode number and the
`statfs` file system id of its mount point, which must be the source's,
and by such a file made in the root that must appear in the root's own
lower directory, found by inode numbers on the source's own device (so
another mount inside the lower path, a btrfs subvolume among them,
refuses), and be gone there once removed (ADR-067). An upper or lower directory passes only on ext2, ext3 or ext4
(judged as above), tmpfs, ramfs or rootfs, or a type
`/proc/filesystems` lists without `nodev` other than `fuseblk`: such a
file system stores its files on its own block device, while any other
type mounted over that path can show the files of the real directory, so
the mark proves nothing about it. Where the directory's device has no
mountinfo line (a btrfs subvolume), the deepest mount that holds its
resolved path decides, and that path must be the directory itself (a
path through `/proc/<pid>/root` into another mount namespace refuses). A check that fails refuses: `new` with
`OpenError::Host`, `create` with `SandboxError::Failed`; the text names the
fix and the override. A host changed while the runner lives (a remount, a
new binfmt entry, a module configuration removed) refuses the next `create`.

Each check that has an override has it in `LinuxSandboxConfig::host`
(`HostOverrides`), every one off by default. What an override lets through
is reported: `LinuxSandbox::overridden()` lists the runner's swap as `new`
found it and the preflight's findings of the last `new` or `create`; log it
at start and after creates.

| Override | Lets through | What it costs |
|---|---|---|
| `allow_runner_swap` | a runner whose cgroup may swap | the copied-in workspace pages, which a pod can rewrite in place, can reach the host's disk (D4) |
| `allow_module_autoload` | modules a sandbox can make the kernel load | a classifier's or handler's code runs in the host kernel at a sandbox's request; no capability inside makes use of it, the risk is the code itself |
| `allow_supplementary_groups` | a runner user with more groups | every pod holds those groups (shown as `overflowgid`) and can open what they can |
| `allow_binfmt_interpreters` | an `F` interpreter a sandbox could change | a sandbox can `chmod`, touch or set `user.*` attributes on that host file through `/proc/self/exe`, or write it where it is writable |
| `allow_ext4_fast_commit` | a root on ext4 with fast commits, or on overlayfs or ecryptfs over one, or one where that cannot be told (an overlay whose upper directory the runner cannot look up or that a mark does not prove, an ecryptfs whose source a file system id or a file made in the root does not prove, an upper or lower directory on a type `/proc/filesystems` lists as `nodev` or does not list, or on `fuseblk` or a FUSE subtype (stacking, FUSE, network, ZFS, UBIFS), aufs, shiftfs) | on Linux before 6.18 a pod can hold every write to that file system for seconds through `fsync` of host files it read: 11.6 s measured on 6.1, nothing on 7.2 (ADR-049) |
| `allow_yama_ptrace_scope` | `kernel.yama.ptrace_scope` 0, no Yama, or a value that cannot be read or told | any program of an exec can write the memory of, and take descriptors from, every other process of that exec, the claude process included (ADR-060). What stays open at every scope, with or without the override: reading their environment. The agent's result cannot be forged through a reopen of claude's output at any scope, because the shim relays it through sockets (ADR-062) |

`boneli-sys`'s own probe (kernel, user namespaces, Landlock, cgroups,
seccomp) and `nsdelegate` have no override: the runtime refuses such a host
itself.

The preflight costs one read of a few `/proc` files, the module lists of
the running kernel (2.1 MB on the development host) and the kmod
configuration, plus the probe's two short-lived children: 6.1 ms median per
`create` on the development host in a release build (ADR-042, D9).

## What the runner needs

- **Memory.** A pod's memory is its `memory_bytes`, which must hold its
  memory file systems: `workspace_bytes + containers × (tmp_bytes +
  shm_bytes)` (D2). The copied-in workspace is the runner's, not the pod's,
  until the pod rewrites it, so the runner needs the sum of
  `workspace_bytes` over its live pods, plus `workspace_bytes + 51,800,000`
  bytes for every export running at the same time (D4, D5), 19,200,000
  bytes more for one that lists the nodes it skips (ADR-089, D2), and up to
  736,000,000 bytes of name lists for every seal running at the same time
  (ADR-057). A runner short of memory is OOM-killed with every pod it
  holds, since it may not swap. So a memory limit on the runner's cgroup,
  or on one above it, must exceed the sum of `memory_bytes` over its live
  pods plus the runner's own needs above. Below that a pod can be killed
  before it reaches its own limit, and its failure is then the host's, not
  the workload's: "memory ran out above the pod" (ADR-132).
- **Tasks.** A pod's `processes` count its anchors, one per container, and
  two for an exec while it starts; an exec through the shim holds one more
  for its life, the shim itself, whose relay is one task (ADR-050 D6).
- **The shim.** `LinuxSandboxConfig::shim` names the static `boneli-shim`
  binary, bound read-only at `/run/boneli/shim` in every container
  (ADR-050 D4); `None` leaves it out. `new` refuses a path that is relative
  or not its own resolved path, not a regular file, owned by anyone but
  root or the runner's user, writable by group or others, or not
  executable by the runner; in a directory that someone else could rename
  entries of (any directory above it owned by another user, or writable
  by group or others without the sticky bit, `OpenError::ShimAncestor`);
  or on a `noexec` mount. Install it root-owned with mode 0755 in a
  root-owned directory such as `/usr/local/libexec/boneli`. A release
  ships it in `boneli-<tag>-linux-<arch>-musl.tar.gz` (`docs/release.md`);
  to build it from the repository instead, run `cargo build --release
  --locked -p boneli-shim --target <arch>-unknown-linux-musl` (x86_64 or
  aarch64; `rustup target add` the target once). A command
  runs through it as `/run/boneli/shim [--relay-output] [--forward
  <broker>=<port>]... -- <program> [<arg>...]`; it exits 125 for its own
  failure (not PID 1 of the exec, a missing broker socket, a mount that is
  not the pod's, too few descriptors, a forwarded port taken on
  `127.0.0.1` or `[::1]`, and on kernels whose Landlock lacks ABI 3 (Linux
  6.1, 6.2) a descriptor that is a file or directory or a writable mount
  outside the pod's memory), with a line on stderr that starts
  `boneli-shim: ` (ADR-050 D5 to D7). With `--relay-output` the program's
  standard output and error are sockets the shim relays, and a write on
  standard output by any process but the program is one more such failure
  (ADR-062). The agent adapter runs claude with it.
- **Descriptors.** A pod at rest holds `8 + 3n + 4s` for n containers and s
  services, a running exec 6 more, and a lease what the image store holds
  (`boneli-oci`: one per distinct layer). Size `RLIMIT_NOFILE` for the most
  pods the runner keeps at once. An exec's and a service's standard input
  is the container's `/dev/null`, opened read-only (ADR-060, D5).
- **Threads and CPU.** One statistics keeper per pod and one seccomp
  supervisor per service or running exec. The supervisor runs on the
  runner's CPU, not the pod's: a workload that spins on refused calls costs
  at most one runner core per exec or service (ADR-043).
- **Disk.** Sealed dependency layers live under `<root>/layers/` on the
  file system of the adapter's root, which must be on disk, and keep
  their disk until `release`. The seal's caps bound nodes (at most
  1,000,000, and fewer than the pod's `workspace_inodes`), names and the
  bytes the walk counts (file data, link targets and paths), and the
  layer disk budget, `layer_disk_budget` (default
  `DEFAULT_LAYER_DISK_BUDGET`, 12 GiB = 12,884,901,888 bytes), bounds the
  disk one layer takes as the seal charges it (ADR-064): every node 4,096
  bytes before it is created, and its blocks (`st_blocks` × 512) with
  1/32 of them on top once it is complete (twice the widest btrfs
  checksum, sha256 or blake2, as DUP metadata stores it), and a file of
  more than one 4 KiB block 512 bytes for each extent past its first: a
  btrfs whose unallocated space is gone splits files at its free holes,
  down to one block an extent. A file whose blocks take up to 256 KiB
  (`FIEMAP_ABOVE_BYTES`) is charged the most extents they can form, one
  per 4 KiB block, without asking; a larger one is counted with FIEMAP,
  which first writes that file back, so the seal waits for the write-back
  of each such file in turn, while the pod is frozen. A seal past
  the budget fails closed and leaves no layer;
  `LinuxSandbox::layer_charge` reports a live layer's charge. The budget
  is per layer. The total layer disk budget,
  `total_layer_disk_budget` (default `DEFAULT_TOTAL_LAYER_DISK_BUDGET`,
  25 GiB = 26,843,545,600 bytes, twice the per-layer default and 1 GiB:
  the agent binary's layer and two dependency layers at the full
  per-layer budget), bounds all layers of the adapter together
  (ADR-073): each seal is granted the smaller of the per-layer budget
  and the room the kept layers, other seals and directories not yet
  removed leave, gives back what its layer did not use, and fails closed
  past its grant ("the total layer disk budget"); a seal that would get
  less than 4,096 bytes is refused before it writes ("release a layer
  first"). Only `release` frees room, once the layer's directory is
  gone; `destroy` only unmounts, and the adapter never evicts a layer.
  `LinuxSandbox::layer_disk` reports the total and what holds it. The
  layers take at most the total plus one node's blocks per seal in
  progress. The total is per adapter, so per runner process: raise it
  for a runner with concurrent jobs or one that keeps layers across
  runs. On a file system with 64 KiB blocks a small file is charged
  16 times what 4 KiB blocks give (Cal.diy's tree alone about 19.6 GB,
  derived), so raise the budget there. The per-node figures below are
  why the charge has its fixed share. The largest allocation measured per
  node beyond what the walk counted, on 2,000-node samples with 4 KiB
  blocks, names of 5 to 255 bytes and file sizes across each file
  system's inline limit and block boundaries: 4,091 bytes on ext4, 8,725
  on xfs with parent pointers (`-n parent=1`, the default of xfsprogs
  7.1.1; 4,629 with `parent=0`), and on btrfs 5,530 logical and 8,186 raw
  plus 0.2 % (0.4 % raw) of the data for checksums. By these figures a
  hostile install of 1,000,000 one-byte files with 255-byte names takes
  about 9.0 GB on xfs with parent pointers, 4.9 GB without and 4.4 GB on
  ext4, its 0.29 GB of counted bytes included; on btrfs 1,000,000 files
  of 4,097 bytes with such names take about 9.9 GB logical and 11.6 GB
  raw, their 4.4 GB
  of counted bytes included (scaled from the samples, not run at the
  cap). These are measurements, not a bound: other block sizes, file
  systems, mkfs options and security labels, and what the kernel
  allocates when the runner writes the layer, were not measured and can
  cost more; the budget bounds what the seal charges, not those figures.
  On ext4, whose inodes are fixed at mkfs time, count a free inode per
  node as well: the budget is bytes, not inodes. A seal ends with a `syncfs` of that file system
  (ADR-046 D6), which also waits for everything else dirty on it; keep the
  root off a file system that other heavy writers share.
- **Bounds.** Waits for a setup, a kill and a freeze are hang bounds (D8):
  past one a pod fails and keeps no worker thread longer. A `destroy`
  during a seal stops the seal's copy at its next name or 64 KiB chunk,
  or before the extent count of a file over 256 KiB, and waits at most
  for the read or the sort of one directory's names: measured on the
  development host in a release build, about 1.1 s for 917,569 names of
  255 bytes that share a 248-byte prefix and about 2.6 s for the sort of
  2,000,000 of them, the name cap, whose read is shorter (ADR-057 D4);
  or for the write-back of one file over 256 KiB whose count had begun
  (ADR-064 D1): the part of it still dirty, at most what the kernel lets
  the runner keep dirty (`vm.dirty_ratio` of the memory it may dirty, or
  of its cgroup's limit under cgroup write-back), over the device's write
  rate. On the development host (NVMe under dm-crypt, a cgroup limit of
  12 GiB) after files of 2 and 6 GiB were written the host held 44 and
  132 MB dirty or in write-back, and the count waited 0.04 and 0.08 s; a runner allowed gigabytes of dirty
  data on a volume that writes 125 MB/s would wait tens of seconds
  (derived, not measured). The seal then
  fails and leaves no layer. A `destroy` during an export still waits for
  the export's walk.
- **The runner's process.** It is the parent of every anchor and every
  program, so nothing else in it may reap with `waitpid(-1)` or ignore
  `SIGCHLD`.

## After a crash

A runner that is killed leaves its pods' anchors and cgroups, the adapter's
root and the sealed layers behind; the anchors hold their pins, so the image
cache keeps their layers (ADR-025).

After a killed `boneli`, the next start of any of its commands with the
same `work` sweeps them, in the same boot: it ends the pods below the
cgroup the dead process recorded, then removes its directory
([`cli.md`](cli.md), "What lies in `work`"; ADR-093, D5). For any other
program that uses the adapter, and for a directory `boneli` logged as
`work.stale_kept`, do it by hand: remove the cgroups named
`boneli-<pid>-...` below the parent after their processes are gone
(`cgroup.kill`, then `rmdir`) and the adapter's root. The sweep of the
long-running service is #33's.

## Known limits

- The module check reads the running kernel's own lists and the `install`
  lines of kmod's five configuration directories as the runner sees them;
  on Linux 6.17 or newer with `/proc/1` hidden (`hidepid`), a chroot onto
  a mount point is not detected (see the unit above). It does not follow an
  `alias` line of the configuration that points a classifier or handler
  name at another module, it ignores `MODPROBE_OPTIONS` and
  `/proc/sys/kernel/modprobe`, and a pattern it cannot decide (a bracket
  with `[=`, `[.` or `[:`) counts as a line that does not keep the module
  out.
- A root-owned `F` interpreter passes the binfmt check. From Linux 6.9 such
  an interpreter is expected to run in a sandbox, and on 6.9 and 6.10 with
  the BPF LSM its `security.*` attributes to be settable (read from the
  source, not run; ADR-047, known limits).
- The checks run before a pod starts; a host changed under a running pod is
  found by the next `create`, not by that pod.
- `workspace_inodes` is exact only where files carry no security label
  (D4).
- The fast commit check refuses an ext4 root where `/proc/fs/ext4` is
  hidden; it resolves one stacking level of overlayfs and ecryptfs, passes
  an upper or lower directory only on a type the kernel stores on a
  device of its own or in memory (an out-of-tree driver that declares
  `FS_REQUIRES_DEV` is taken at its word), and refuses aufs and shiftfs
  roots as "cannot be told", while other out-of-tree stacking file
  systems as a root pass on their own type; ecryptfs is tested on
  fixtures and stand-in directories only (ADR-049, D6 and D7; ADR-067). The probes at `new` can
  miss fast commits on a file system that a neighbour makes commit many
  times a second; the first `create`'s own name files then move the
  counters, and the next one refuses (ADR-049, D6).
- **The agent's output is relayed by the shim** (ADR-062). Claude's exec
  runs under the shim's `--relay-output`, so claude's standard output and
  error are Unix sockets the shim relays to the runner. A descendant of
  claude gets ENXIO when it reopens them through `/proc/<pid>/fd/<n>` and
  EACCES for the shim's own descriptors (the shim is not dumpable), at
  every Yama scope, and a write on claude's standard output by any other
  process ends the exec with 125. That closes the forgery of the agent's
  result through a reopen of claude's output (ADR-060, D7 item 2). What
  it leaves open (ADR-062, D5):
  - a plain exec's standard output and error are still pipes, which its
    descendants can reopen for reading and writing; the runner's own
    execs and services have no trusted program with untrusted
    descendants (`ancestor_memory_by_yama_scope` pins the reopen);
  - a process that inherited claude's fd 2 can add text to its error
    output, which can only fail a job or add detail to a failed one;
  - signals to claude: a stop or a kill fails the job or runs it into its
    wall limit; so does a descendant that passes the shim a socket with a
    lingering close;
  - the output of claude's commands: claude holds no pipe (measured with
    the pinned binary, ADR-062 M4). Each Bash command writes its standard
    output and error to a file under `/tmp/claude-<uid>/`, which claude
    reads back, and which any process of the pod's uid can write. Those
    bytes are tool results: they reach the runner only as string values
    inside claude's own transcript lines, where they can fail a job (a
    credential in them, or enough of them to pass the exec's output cap),
    and never become a result, a verdict or a cost;
  - claude's `/proc/<pid>/environ`, which holds the token (the MVP
    exception, until the gateway mode of #20);
  - a program that has to let its own child write its standard output
    cannot run with the flag, and a program under it cannot write to
    `/dev/stdout` or `/dev/stderr` by path (ENXIO).
- Yama's scope 1 also leaves open, between the processes of one exec
  (ADR-060, D7):
  - reading an ancestor's `/proc/<pid>/environ`, which for the agent
    holds the token (the documented MVP exception, until the gateway mode
    of #20);
  - signals to the ancestor: a stop and a continue the runner does not
    see, or a kill, which fails the job or runs it into its wall limit;
  - reads of `maps`, the `cwd` and `root` links, `kcmp` and `pidfd_open`;
  - a process that names its own tracer with `prctl(PR_SET_PTRACER)`.
    Scope 2 would close that, and it is not measured for the pinned
    claude build.
