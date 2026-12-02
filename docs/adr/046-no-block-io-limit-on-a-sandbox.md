# ADR-046: No block IO limit on a sandbox, and no host file system sync from one

- Status: accepted (2026-12-02, with part 2 of #162)
- Date: 2026-12-01

Implements #162. Part 1: the runtime sets no `io.max` and refuses to run
under one (D1 to D7). Part 2: the sandbox is denied the calls that run a
host file system's sync in the caller (D8; "D. The CPU quota" and "E" below
are its evidence). Amends ADR-007 D8: the `io` limit, the lift of `io.max`,
the device mapping and the IO timing tests no longer apply. Amends ADR-007
D2 by two rows and four census verdicts, and ADR-043's program length and
key count (D8).

## Context

ADR-007 D8 gave every sandbox's cgroup an optional `io.max`. #157 found
what such a limit does to everyone else: on btrfs a commit that runs in the
limited cgroup waits for the limit while it holds the file system, and every
`fsync` on that file system waits for the commit (a file written by another
test waited past 30 s). #162 asked which calls reach that. Planning found
that the limit itself is the problem, reads included.

**Where the facts come from.** Kernel claims are read from the v7.2 and
v6.1 sources. The numbers in A to D were measured at planning (2026-12-01,
main at 52782ff) by programs outside boneli, and not repeated for this PR,
because repeating them stalls the host they run on. The attacker was an
unprivileged process, not a boneli sandbox; there was one VM setup and one
to three runs per cell, on a development host loaded by other work. What
this PR measured itself is in D5.

### A. What a write limit buys: nothing

A pod's writable storage is tmpfs and `memory.swap.max` is 0 (#8, D4), so
nothing the workload writes reaches a block device. The only writes charged
to a pod are the file system commits it triggers, and those are the hazard.
Outside boneli-sys's own tests nothing built a non-empty `IoLimits`.

### B. A read limit holds host syncs on ext4

`blk-throttle` queues a bio while the file system still holds a lock for
it. `__ext4_get_inode_loc` reads ahead up to 32 inode-table blocks
(`ext4_sb_breadahead_unmovable`) with `REQ_RAHEAD` and without `REQ_META`,
so on 7.2 these bios get no priority-inversion exemption and wait in the
throttle queue with their buffers locked. 6.1 exempts no bio. A host task
that creates a file whose inode lies in such a block waits for the buffer
with a journal handle open, the jbd2 commit waits for the handle, and every
`fsync` waits for the commit. How long is the workload's choice: the bytes
it has queued ÷ `rbps`.

QEMU VM (2 vCPU, 1.5 GiB, virtio-blk on tmpfs), fresh file system, cold
cache after a remount; attacker uid 1000 without capabilities, read-only
access, alone in a cgroup with `rbps` 10 MiB/s: queues direct reads of a
layer file, then `stat`s layer files. Host: one process appends 4 KiB and
`fdatasync`s an unrelated file every 50 ms, another creates files in the
image store. "Starved" is the longest delay of a sleeping guest thread; a
value near it says nothing.

| Kernel, file system | Queued, limit | Longest host `fdatasync` | Longest runner create | Starved |
|---|---|---|---|---|
| 7.2.10 ext4 | 128 MiB, 10 MiB/s | **11.34 / 11.30 / 11.40 s** (3 runs) | 11.38 / 11.40 / 11.40 s | 0.58 s (third run) |
| 7.2.10 ext4 | 256 MiB, 10 MiB/s | **24.61 s** | 24.71 s | no gauge |
| 7.2.10 ext4 | 128 / 256 MiB, none | 0.21 / 0.21 s | under 0.01 / 0.08 s | 0.09 s (256) |
| 6.1.192 ext4 | 128 MiB, 10 MiB/s | **12.62 s** | 12.81 s | 0.38 s |
| 6.1.192 ext4 | 128 MiB, none | 0.91 s | 0.40 s | 0.28 s |
| 7.2.10 btrfs / xfs | 128 MiB, 10 MiB/s | 0.51 / 0.40 s (none: 0.40 / 0.49 s) | under 0.01 / 0.40 s | 0.58 / 0.18 s |
| 7.2.10 ext4, host reads a page the attacker's read holds | 128 MiB, 10 MiB/s | | **11.70 s for the read** (none: 0.00 s) | 0.38 s |

The last row is the page cache, so it is not expected to depend on the file
system: one pod can hold a page of a layer that another pod or the runner
needs.

### C. The write limit, per file system

- btrfs: 2.1 to 6.7 s under a write limit (#157). Without a limit, so that
  nothing stalled: `ioctl(BTRFS_IOC_SYNC)` on a read-only directory
  descriptor commits in the caller and charges it like `syncfs`
  (16,347,136 bytes in 1,001 writes against 19,689,472 in 1,205), with no
  capability check (`btrfs_ioctl`, 6.1 and 7.2). `fsync`/`fdatasync`
  through a read-only descriptor of a file another cgroup just made writes
  that file's log commit, 36,864 bytes in 4 writes charged to the caller
  (9 of 9), and 0 bytes for an old file (3 of 3). On an overlay `ovl_fsync`
  does not sync lower files; a read-only bind of a host file does.
- btrfs in the VM (7.2.10 and 6.1.192): the commit's metadata was charged
  to the root cgroup (18.4 MB, 0.37 MB to the caller), so there was no
  stall. What decides who is charged is not known.
- ext4: `sync` and `syncfs` are not held, because jbd2 commits in its own
  thread and 0 bytes were charged to the caller. `wbps` 1 MiB/s, `sync` 62
  times in 6 s: 0.10 s (starved 0.08 s); with another process dirtying
  metadata throughout 0.13 s (no limit 0.23 s). 6.1.192: 0.30 s (none
  0.60 s). One earlier run without the gauge, with continuous dirtying and
  the limit set, showed 11.6 s with 0 bytes charged; it was not reproduced
  with the gauge and is attributed to starvation, not proven.
- xfs 7.2.10, 1 MiB/s: `syncfs` 0.10 s, `sync` 0.01 s (none 0.39 s).
- The shape of the removed `io_limit_throttles_writes` on ext4 7.2.10 (8 MiB
  direct at 4 MiB/s): 1.20 s (none 0.31 s, starved 0.38 s). The buffered
  shape could not be told from starvation.

### D. The CPU quota, with no `io.max`

A task throttled by `cpu.max` inside the kernel keeps its locks until the
next period. 7.2 defers the throttle to the return to user space
(`throttle_cfs_rq_work`); 6.1 does not. Same VM; the attacker loops the
call on a read-only descriptor of the file system for 10 s beside 8 busy
loops in its cgroup while another process dirties metadata:

| Kernel, file system | `cpu.max` | Call | Longest host `fdatasync` | Control: `fsync` of an old directory | Starved |
|---|---|---|---|---|---|
| 6.1.192 btrfs | 10 of 100 ms | `syncfs` | **30.8 / 5.2 s** (2 runs) | 0.12 s | 0.58 / 0.19 s |
| 6.1.192 btrfs | 50 of 100 ms | `syncfs` | 2.2 s | | 0.16 s |
| 6.1.192 btrfs | 20 of 100 ms | `sync` | 1.8 s | | 0.18 s |
| 6.1.192 btrfs | 1 CPU | `syncfs` | 1.8 s | 0.11 s | 0.20 s |
| 6.1.192 btrfs | none | `syncfs` | 0.61 s | | 0.11 s |
| 6.1.192 ext4 | 10 of 100 ms | `syncfs` | **5.8 s** (create: 5.6 s) | 0.29 s | 0.15 s |
| 7.2.10 btrfs | 10 of 100 ms | `syncfs` | 4.1 / 0.22 s | 1.5 s | 0.28 / 0.18 s |
| 7.2.10 btrfs | 1 CPU | `syncfs` | 0.81 s | 2.9 s | 0.48 s |
| 7.2.10 ext4 | 10 of 100 ms | `syncfs` | 0.50 s | | 0.26 s |

On 7.2 no effect can be told from the controls. Between 6.1 and 7.2 nothing
was measured. So removing `io.max` does not by itself close the calls that
commit in the caller on the floor kernel; D8 does.

### E. Every way to sync a host file system

Read in the v7.2 source at planning, unless marked. Not run, except where
C says so. "Again" marks what this PR read again in v6.1 and v7.2.

**In the caller, on the whole file system: denied by D8.**

- `sync` (again: `ksys_sync` calls `iterate_supers(sync_fs_one_sb)` in the
  caller) and `syncfs`, whose descriptor may be read-only and may name a
  directory.
- `ioctl(BTRFS_IOC_SYNC)` (again: `btrfs_sync_fs`, no capability check, no
  write access). The other ioctls of `fs/btrfs/ioctl.c` that commit in the
  caller (again: snapshot, subvolume flags, received subvolume, resize,
  label, features) need write access to the mount or `CAP_SYS_ADMIN`, and
  `BTRFS_IOC_START_SYNC` hands the commit to the transaction thread.
- bcachefs (in mainline from 6.7 to 6.17, so inside the supported range):
  `ioctl(BCH_IOCTL_SUBVOLUME_CREATE)`, `_IOW(0xbc, 16, struct
  bch_ioctl_subvolume)` = 0x4020bc10, with `BCH_SUBVOL_SNAPSHOT_CREATE`
  runs `sync_inodes_sb` of the whole file system in the caller, under
  `s_umount`, before `user_path_create`, `inode_permission` or any
  capability check (`bch2_ioctl_subvolume_create`, read in 6.7, 6.12 and
  6.17, the same number in every release from 6.7 to 6.17; found at the
  review of this PR). The call fails afterwards, the writeback done. Any
  descriptor on the file system will do: `bch2_fs_file_ioctl` serves files
  and directories. `BCH_IOCTL_SUBVOLUME_DESTROY` syncs nothing, the
  shutdown ioctl needs `CAP_SYS_ADMIN`, and the device ioctls behind
  `bch2_fs_ioctl` sync nothing.
- Searched at the review of this PR and found nothing else that syncs a
  file system in the caller without a capability or write access: the
  ioctls of xfs, ext4, gfs2, ocfs2, f2fs and FUSE, and btrfs 7.2's
  `GET_CSUMS`, `SUBVOL_SYNC_WAIT` and `SHUTDOWN` (read in 6.1, 6.12 and
  7.2).
- `quotactl(Q_SYNC)` and `quotactl_fd` (again). `check_quotactl_permission`
  lists `Q_SYNC` among the commands that "do not require any special"
  privilege, and `quotactl_cmd_write` among those that need no write access.
  `dquot_quota_sync` calls `sync_fs` and `sync_blockdev` unless the file
  system's quota files are hidden (`DQUOT_QUOTA_SYS_FILE`); it does not ask
  whether quotas are on. ext4 without its `quota` feature is one such file
  system on any kernel with `CONFIG_QUOTA`, because it sets `s_quota_types`
  for every mount. With no device named, `quota_sync_all` walks all of them.
  (The plan had "on a file system with quota files", which is too narrow.
  The census called both calls gated by `CAP_SYS_ADMIN`, which `Q_SYNC` is
  not.)
- nilfs2's `NILFS_IOCTL_SYNC` (again) has no capability check either, but
  only wakes the log writer thread and waits (`nilfs_segctor_sync`), so
  nothing of the caller's is held; it stays allowed.

**Not the whole file system, or not in the caller: allowed.**

- `fsync`, `fdatasync`: one inode, a host file on a read-only bind
  included; a database must be able to call them (C has the numbers, D6 the
  limit). On an overlay without an upper layer neither reaches the lower
  file.
- `sync_file_range`, `FIEMAP_FLAG_SYNC`: one inode's data, charged to its
  owner, no commit.
- `msync`: a shared mapping of a read-only descriptor loses `VM_SHARED`, so
  nothing is synced.
- AIO `IOCB_CMD_FSYNC`: runs in a kernel worker.
- `close`, `rename`, exit, and the unmounts of the sandbox's tmpfs, its
  binds (not the file system's last mount) and an overlay without an upper
  layer: no sync of a host file system.
- Reclaim: the pod owns no dirty pages of a block device, and swap is 0.

**At exit, with a writable overlay: no row can deny it.** The last unmount
of `Mount::Overlay` whose `upper` is on a host file system runs
`sync_filesystem` on all of that file system, in the exiting task, without
any call (measured on 7.2.10 and btrfs, #165: 0.3 and 0.4 s with no limit
set). So what this ADR decides holds only while no sandbox mounts one. No
production code does, and the requirement that no pod does is on #8; the
host tests of `mounts.rs` do.

## Decision

### D1. No `io.max` on a sandbox

`Limits` has four parts: `memory.max`, `memory.swap.max`, `pids.max` and
`cpu.max`. `Cgroup::create` writes no `io.max`, reads it back and requires
it to be empty. All four fields of the old limit go, reads included (B).
The `io` controller stays required and enabled for the sandboxes' cgroups:
`io.stat` per sandbox is what the tests read to see whether a write reached
a disk.

Kept out on purpose: `limits_have_exactly_four_parts` destructures `Limits`
without `..`, so a fifth part fails to compile at a test that names this
ADR, and `sandbox_cgroup_has_no_io_limit` reads the file from both sides.

### D2. No sandbox under somebody else's `io.max`

The same queue forms one level up: a limit on the runner's unit, its slice
or any cgroup above the sandboxes holds a sandbox's bios exactly as its own
would, and a limit on the unit is what an operator would reach for.
`Parent::open`, `Parent::vacate_and_delegate` (before it moves anything)
and `Cgroup::create` (before it makes the directory) therefore walk from
the held descriptor of the parent through `openat(dir, "..")` and read
`io.max` at every level:

- a line that is not blank, whatever it says, is
  `Error::AncestorIoLimit { path, line }`, which names the cgroup, the line
  and the remedy (the four `IO…Max=` properties of systemd);
- no `io.max` is no limit there (the root of the hierarchy has none, and
  neither has a cgroup whose parent enables no `io` controller) and the
  walk goes on;
- an `io.max` that cannot be read, or a `..` that cannot be passed, is
  `Error::IoLimitUnknown { path, error }`, never "no limit". Every level is
  needed, because a limit on any of them holds the sandbox, so no level may
  be skipped. What a level needs is as little as that: search permission
  and a readable `io.max`. `..` is opened with `O_PATH`, so an ancestor that
  is search-only, or the directory the mount sits in, refuses nobody.

**Where the walk ends.** Where `..` leaves cgroup2 (the root of the mount),
or is the directory itself (the root of what the process sees). "Itself" is
the mount id and the inode: a cgroup bind-mounted below itself is its own
`..` by inode, and ending there would skip its ancestors. Or where the mount
sits on a cgroup that is not its parent: at the edge between two mounts the
walk goes on only if the directory there holds an entry with the inode of
the cgroup below, or is that cgroup again; listing it is the one place that
needs read permission on a directory. systemd's `ReadWritePaths=` on a
cgroup makes such an edge (a bind of the cgroup onto itself), and there the
walk goes on.

The last level must be the root of its mount (`STATX_ATTR_MOUNT_ROOT`, Linux
5.8, taken as missing where the kernel does not report it), else the result
is `Error::IoLimitUnknown`. Every end above is one, unless something was
mounted over an ancestor after the parent was opened: then `..` of the held
descriptor leads into that mount, and the rest of the ancestry is hidden
(review of this PR, round 2).

**A mount that shows only a part of the hierarchy** hides the cgroups above
that part (found by the review: a bind of `top/sub` was accepted under a
limit on `top`). The last mount of the walk must therefore be whole: its
root field in mountinfo is `/`, the root of the reader's cgroup namespace,
or it is only `..` components, which is how a mount made outside that
namespace shows, and the directory is the real root of the hierarchy, the
one cgroup without a `cgroup.events`. Any other root, or a mount that is not
in mountinfo, is `Error::PartialCgroupMount { path, root }`. The kernel
prints the root relative to the reader's cgroup namespace, so `/` says what
is whole for the reader, not more (D6).

The `/../..` forms in the table are the host's own mount at
`/sys/fs/cgroup`, so the real root: no setup in it is refused (by reading;
in the podman and docker rows the directory was seen to have no `io.max`,
which only the root lacks). A namespace made inside a container with a
private one (`unshare -C` or bwrap there) shows the container's mount as
`/..`, and it is not the real root: refused (by reading), because the
container's ancestors are on no mount there either.

That no ordinary host is refused was checked on one host (Linux 7.2.10,
2026-12-01) by reading mountinfo inside each setup:

| Setup | Root of the mount at `/sys/fs/cgroup` |
|---|---|
| the host itself | `/` |
| podman 5.8.7 rootless: crun 1.28 and runc 1.5.2, each with a private and the host's cgroup namespace; also `--userns=keep-id`, `--cgroups=split`, `--cgroups=disabled`, `--systemd=always` | `/` |
| docker (root daemon), private and host cgroup namespace | `/` |
| podman and docker, host's `/sys/fs/cgroup` as a volume, host cgroup namespace | `/` |
| the same, private cgroup namespace | `/../..` forms |
| bwrap `--dev-bind / /`; `unshare -Urm` | `/` |
| bwrap `--unshare-all`; `unshare -UrmC` | `/../..` forms |
| systemd 259 user unit, `ProtectControlGroups=yes` | `/` |
| the same, `ProtectControlGroups=private` | `/`, stacked on a `/../..` form |
| the same with `ReadWritePaths=` on a cgroup | `/`, and a bind of that cgroup onto itself with its path as root |

Not run: systemd-nspawn (needs root), LXC and Incus, Kubernetes runtimes
(containerd, CRI-O), WSL. What they show is not known here; a setup that
shows a sub-path at the end of the walk is refused with the root in the
error. `nsenter` into a container's mount namespace but not into its cgroup
namespace shows a sub-path by how the kernel prints roots (not run), and the
refusal is right there: the container's ancestors are not on that mount.

`create` checks as well as `open`, so a limit set while the runner holds
its parent (`systemctl set-property`) stops the next sandbox. Per level it
costs two `openat` (`..` and `io.max`), up to two `pread` (to the end of the
file), one `statx` and one `fstatfs`, plus one read of
`/proc/self/mountinfo` per check.

### D3. `destroy` lifts `cpu.max` only

There is nothing else to lift. What D8 of ADR-007 says about queued
`O_DIRECT` bios at the kill, the disk behind a path (`block_device_of` with
its errors) and the IO timing tests is void; the code is removed. That a
limit the kernel refuses leaves no directory behind, and that a failed lift
skips neither the wait nor the removal, stays tested on `pids.max` and
`cpu.max`.

### D4. What limits a pod's disk use

- Writes: tmpfs, so `memory.max`, and the size of each tmpfs.
- The image cache: the byte budget of ADR-025.
- Reads of the layers: nothing. A pod can read them at the disk's speed.

An operator who needs a cap sets it below the cgroup: on the VM's virtual
disk, or with a separate disk for the image store. `io.max` on the
runner's unit is what D2 refuses. #54's finding that `memory.max` and
`wbps` are sized together is void.

### D5. Tests, and the coverage that goes

The check is tested by host tests that set a limit on a cgroup **without
processes** (`IoMaxLine::set` asserts that), at values no disk reaches:
2^40 bytes per second for `rbps` and `wbps`, and 2^31 operations per second
for `riops` and `wiops`, because the kernel keeps operations in 32 bits,
where 2^32 − 1 is no limit. They take the smallest disk that accepts the
line, the one least likely to be in use. No test sets `io.max` on a cgroup
with processes any more, so no test run holds anybody's `fsync`.

Lost: that `io.max` throttles direct and buffered writes, that `destroy`
lifts it from a writer held in one large write, dirty throttling against a
limited device, and the disk behind a path. All of it tested what is gone.

**The keeper at its floor.** `io_limit_holds_buffered_writes_at_floor` ran
the statistics keeper (ADR-007 D8) at its floor of 64 MiB under a write
limit. `buffered_writes_at_floor_are_not_killed` replaces it: 64 MiB,
128 MiB buffered, no limit. The rule for keeping it, fixed at planning: a
CI run with the keeper switched off OOM-kills it in at least 1 of 10 runs
on some class, else it would pass without a keeper and prove nothing.
Measured on 2026-12-01 on a temporary branch, 12 runs each way per copy
(runs 46697185149 and 46697598878):

| Class | Kernel | Keeper off: OOM-killed | Keeper on: killed |
|---|---|---|---|
| Azure arm64 (4 copies) | 7.0.0-1020-azure | 48 of 48 | 0 of 48 |
| Azure x86_64 (6 copies) | 7.0.0-1020-azure | 61 of 72 | 0 of 72 |
| AWS x86_64 (2 copies) | 7.0.0-1018-aws | 10 of 24 | 0 of 24 |
| Floor VM | 6.1.0-56 (Debian's 6.1.192) | 0 of 12 | 0 of 12 |

So the rule is met on all three 7.0 classes and the test stays. All 156
runs with the keeper were `Held` at the first attempt, so none needed the
retry. On the floor kernel this shape is not killed without the keeper, so
there the test shows a missing keeper only through its report
(`KeeperStalled`), not through a kill.

The test of the same name without the floor
(`buffered_writes_without_io_max_are_not_killed`, 256 MiB, 512 MiB) keeps
its name because ADR-007 cites it. Both take the bytes written from the
`io.stat` line with the most, so they need no device lookup; a file system
that stripes its data over several disks itself (btrfs raid0) splits the
bytes over their lines and fails them as `OffDevice`, where the lookup
failed on such a file system before. They fail first, saying so, when the
target directory is on no disk (an anonymous device that is not btrfs): on
tmpfs the writer is OOM-killed whatever the keeper does, and the verdict
blamed the keeper (review of this PR).

### D6. Known limits

- A limit set on an ancestor while a sandbox runs holds that sandbox; the
  next `create` refuses.
- An ancestor outside the runner's cgroup namespace that its mount does not
  show. Blind are exactly the mounts whose root is the namespace's root and
  so shows as `/`: in a container with a private cgroup namespace, under
  `ProtectControlGroups=private`, any cgroup2 mounted inside a namespace,
  and a bind of the namespace's root cgroup. What is above the namespace's root there (the unit, pod or
  slice the container sits in) is not seen. The limit a container engine
  sets on the container itself is on the namespace's root, which is read:
  `io.max` is there in podman's and docker's private namespaces (measured),
  and it is a limited container's own (review of this PR, podman with crun).
- A cgroup that is no ancestor of the sandboxes, such as the `leaf` the
  runner's own processes sit in, is not looked at. A limit there holds the
  runner's IO, not a sandbox's.
- `io.latency` and `io.cost` of an ancestor (`io.latency`, `io.cost.qos`,
  `io.weight`) are not checked, and what they do to a host's `fsync` was
  not measured. Neither is `io.low`, which is `blk-throttle` itself on
  kernels built with `CONFIG_BLK_DEV_THROTTLING_LOW` (6.1 has the option;
  not run).
- **`fsync` and `fdatasync` stay allowed** (D8). Through a read-only bind
  they run a host inode's log commit in the caller, and btrfs turns some of
  them into a full commit (#157: a file in a subvolume made by the same
  transaction; under a write limit, 3.1 s). What `cpu.max` does to such a
  call on 6.1 was not measured. On btrfs only an inode that changed since
  the last commit has anything to write (an old file: 0 bytes, C), and the
  inodes bound into a pod do not change while it lives, so it takes a file
  made just before the pod starts, once per file and pod. In ADR-042's pods
  those are the generated `hosts`, `hostname` and `resolv.conf`, and every
  node of a sealed dependency layer, up to 200,000 per layer
  (`DEFAULT_MAX_NODES`), written by `seal` into the runner's store seconds
  before the next pod binds it, with its data possibly still dirty: one
  log commit in the caller per node, or one per directory for its new
  entries, each under the file system's shared log mutex. **Closed by
  part 7 of #8** (a requirement from this ADR): `seal` ends with a `syncfs`
  of the layer's file system (`durable` in `boneli-sandbox-linux`'s
  `sandbox.rs`), and the name files are written back with `fsync` before
  any container resumes (`write_names`, `pod.rs`), both by the runner,
  outside every sandbox's cgroup, so an `fsync` from inside finds nothing
  to commit on btrfs.
- **ext4 with `fast_commit`** (not the mke2fs default). The sentence above
  does not hold on ext4: `__ext4_iget` sets `i_sync_tid` and
  `i_datasync_tid` of an inode read from disk to the running transaction,
  "as we cannot be sure that the inode … isn't part of the transaction"
  (v6.1 `fs/ext4/inode.c:4925`, v7.2 `:5463`), so an `fsync` of any bound
  host file not yet in the cache has a transaction to wait for. Without
  `fast_commit` that is `jbd2_complete_transaction`, a commit in the jbd2
  thread, not in the caller (but one a pod can ask for again and again,
  and on 7.2 `fsync` of a directory is `ext4_force_commit` every time).
  With `fast_commit`, `ext4_fc_commit` runs the fast commit in the caller:
  on 6.1 `jbd2_fc_begin_commit` takes `jbd2_journal_lock_updates`, which
  holds every new handle on the file system until the fast commit ends,
  and on 7.2 the lock is taken in `ext4_fc_perform_commit` for a shorter
  part, while `JBD2_FAST_COMMIT_ONGOING` still parks other fast commits and
  the full commit. Each newly read inode can do it again until the next
  full commit. Read in v6.1 and v7.2, not run. Planned follow-up: measure
  it in a VM under `cpu.max` on 6.1 and 7.2, and decide. Measured on 6.1
  and 7.2 and closed by ADR-049 (#179): an adapter root on such a file
  system is refused.
- **f2fs**, `fsync` of a directory, or of a file with more than one link:
  `need_do_checkpoint` returns `CP_NON_REGULAR` or `CP_HARDLINK`, and
  `f2fs_sync_file` runs `f2fs_sync_fs`, which with `checkpoint_merge` off
  (on by default in 6.1 and 7.2) writes the checkpoint in the caller (read,
  not run).
- CPU throttling of a task that holds another lock of a host file system
  (a lookup, a read) on kernels that throttle inside the kernel. D8 denies
  the calls that were seen to hold one for seconds, not the class.
- The sync at exit of a writable overlay on a host file system (E): no
  sandbox may mount one.
- Ioctls of file systems other than those E names, and file systems
  outside the kernel tree, were not searched for another such call.
- Who is charged for a btrfs commit (C) is not known.

### D7. Vacating retries for a second while the cgroup is busy

Not about block IO: this PR's CI failed on it. `Parent::vacate_and_delegate`
moves every process into `leaf` and then enables the controllers, which the
kernel refuses (EBUSY) while a task is left in the cgroup. ADR-007 D8
retried that 3 times at once, for a process forked in between; the four
attempts took 30 to 70 µs.

What is left, measured on GitHub runners (2026-12-01): **an exiting thread
of a process that was moved.** The kernel moves no task that is already
exiting (`cgroup_migrate_add_task`, read) and counts it in its old cgroup
until its exit is done. `cgroup.procs` is empty then, so there is nothing
left to move, and `cgroup.events` says `populated 1`. In 71 refusals
`cgroup.procs` was empty every time and `cgroup.threads` named one task in
67. The 65 of those that could still be looked at were all threads of the
calling process itself, with the name of the test that started them, and
the flags of 64 were read, each with `PF_EXITING`. Cargo's children and
systemd were not among them.

How long it lasts: 71 waits from the first refusal to the first write that
passed (66 on arm64, 5 on x86_64, of 3,000 runs each) took 0.1 to 2.9 ms,
median 0.8 ms. With the old retry 36 of 2,339 runs of the
boneli-oci host step on arm64 failed (1.5 %) and 2 of 1,800 on x86_64, at
the same rate on main before this PR (13 of 779 on arm64) as on two commits
of it (11 and 12 of 780), so this PR did not cause it. A runner that ends a
thread while it vacates would meet the same.

So EBUSY on `cgroup.subtree_control` is retried every 1 ms for up to 1 s,
each time with the moves first, and then returned as it is.

- 1 ms: about the median wait, so one or two retries are usual; a shorter
  pause only adds writes.
- 1 s: 346 times the longest wait, because an exiting thread needs CPU to
  finish and a starved host froze threads for 50 to 70 ms here (the
  keeper's largest gap, ADR-007 D8). At the old 40 µs the failures above
  come back; a longer bound only delays the error of a cgroup that is busy
  for good, such as one a process keeps forking into.

Only that file's EBUSY is retried: any other error, and EBUSY of a move,
ends it at once. `vacate_retry_is_bounded` pins pause, bound and that rule
on a fake clock; `vacate_gives_up_on_a_busy_cgroup` pins the bound, the
error and the moves at each attempt on the host, with a process of another
PID namespace that cannot be moved.

### D8. No host file system sync in the caller

Two rows of the seccomp policy, both EPERM, and both answered and recorded
like every errno row (ADR-043):

| Row | Match | Why |
|---|---|---|
| `FsSync` | `sync`, `syncfs`, `quotactl`, `quotactl_fd`, every form | D and E. Nothing a pod may need: its own storage is tmpfs, where these calls write nothing, and what it must flush it flushes with `fsync`. The quota calls are denied whole although only `Q_SYNC` syncs: no other command is of use to a pod, which has no file system with quotas, and Docker's profile denies both calls. |
| `FsSyncIoctl` | `ioctl` with low32(arg 1) = `BTRFS_IOC_SYNC`, `_IO(0x94, 8)` = 0x9408, or `BCH_IOCTL_SUBVOLUME_CREATE`, `_IOW(0xbc, 16, 32)` = 0x4020bc10 | The same commit, or for bcachefs a writeback of every inode, through a read-only descriptor (C, E). The low word, because `cmd` is an `unsigned int`. Type 0x94 is registered to btrfs alone (`ioctl-number.rst` in 7.2); the numbers in it that other file systems serve too (`FICLONE` 0x40049409, `FICLONERANGE` 0x4020940d) stay allowed. bcachefs's command is refused whole, its snapshot flag being behind a pointer; a pod never creates a subvolume, which needs write access to the mount anyway. Type 0xbc is registered to nobody (`ioctl-number.rst` in 6.12 and 7.2 lists neither it nor bcachefs), so a driver that happened to use the same number would get EPERM; none was looked for. bcachefs left the tree in 6.18, and the number stays in the row for kernels that build it from outside the tree. |

| Call | x86_64 | aarch64 |
|---|---|---|
| `sync` / `syncfs` | 162 / 306 | 81 / 267 |
| `quotactl` / `quotactl_fd` | 179 / 443 | 60 / 443 |

**Why EPERM and not success.** A row can only answer an errno: seccomp's
errno 0 would be a success the call did not have, which ADR-043 D5 keeps out
of the supervisor for good, and a program that relies on `syncfs` should
see that it did nothing. Not ENOSYS: that would say the kernel lacks the
call, and EPERM says that a policy refused it; it is also what Docker's
profile answers for the quota calls.

**What a program sees.** `sync(2)` cannot report an error, so `sync` the
program exits 0 and no caller notices (`seccomp_rows` runs it). A program
that checks `syncfs` fails or warns; the refusal is in the run's record. Of
PostgreSQL that is the non-default `recovery_init_sync_method=syncfs` (17:
`--sync-method=syncfs`). What `sync -f` and `sync FILE` do is their
implementation's choice, printed by the test.

**Numbers.** Rows 22 → 24. Program 104 → 112 instructions on both
architectures: 4 compares for the calls, 2 for the ioctls and 2 returns;
the longest jump goes from 101 to 109, below the 8-bit limit of 255. Keys
723 → 729: 4 for `FsSync`, by syscall number, and 2 for `FsSyncIoctl`, by
command, so the record's bound is 729 × 144 bytes = 104,976 bytes per
sandbox. The
planning estimate of about 93 instructions counted from ADR-007's 88;
ADR-043 had made it 104.

**Census** (385 names): `Row` 21 → 25, `NeedsCap` 83 → 81, `Own` 267 → 265,
`NotImplemented` 14. `quotactl` and `quotactl_fd` were two of the four
`Unproven` entries. The comparison with Docker's profile loses their two
rows (67 → 65, with an aarch64 number 51 → 49); `sync` and `syncfs` Docker
allows, so there this policy is the stricter one.

**Tests.** `fs_sync_rows` and `fs_sync_ioctl_row` run every form through
the interpreter on both architectures; `seccomp_rows` makes the calls in
the kernel as ids 0 and 999 against the same calls without the filter, and
`notified_rows_answer_as_plain_filter` with and without the supervisor;
`own_file_sync_allowed` flushes the sandbox's own tmpfs file and directory
in every allowed way. The unfiltered baseline makes one `sync` per run of
`seccomp_rows` and never a `Q_SYNC`. A kernel without `CONFIG_QUOTACTL`
answers the quota calls with ENOSYS, which is not the row's EPERM, so it is
no host gap (the plan expected one).

What each call gave without the filter, and what the programs did inside
(2026-12-02, temporary branches, runs 46768313558 and 46768312156; the
bcachefs column runs 46776906999 and 46776907511, on 7.0.0-1020-azure for
both CI legs and the same floor VM):

| Host | `sync` | `syncfs` (memfd) | `quotactl` (`Q_GETFMT`, no device) | `quotactl_fd(-1)` | `ioctl(BTRFS_IOC_SYNC)` (memfd) | `ioctl(BCH_IOCTL_SUBVOLUME_CREATE)` (memfd) |
|---|---|---|---|---|---|---|
| CI x86_64, 7.0.0-1018-aws | 0 | 0 | ENODEV | EBADF | ENOTTY | ENOTTY |
| CI arm64, 7.0.0-1020-azure | 0 | 0 | ENODEV | EBADF | ENOTTY | ENOTTY |
| Floor VM, 6.1.0-56-amd64 | 0 | 0 | ENODEV | EBADF | ENOTTY | ENOTTY |
| Every one of them inside, ids 0 and 999 | EPERM | EPERM | EPERM | EPERM | EPERM | EPERM |

| Program inside, ids 0 and 999 | GNU coreutils (9.4 on CI arm64; Debian 12's in the floor VM) | uutils coreutils 0.10.0 (CI x86_64) |
|---|---|---|
| `sync` | exits 0, `sync` refused | exits 0, `sync` refused |
| `sync /tmp` | exits 0, nothing refused (`fsync`) | exits 0, `sync` refused: it calls `sync` for a file too |
| `sync -f /tmp` | exits 1, "Operation not permitted" | exits 1, "Permission denied" |

The development host was not measured: its cgroup2 mount lacked `nsdelegate`
that day, which the host tests need.

## Consequences

- A sandbox's queued IO is never held back by a limit, so it holds nobody
  else's locks for longer than the disk takes.
- No call of a sandbox runs a commit of a whole host file system in a task
  that its CPU quota can stop (D8), with the limits of D6.
- A program that treats a failing `syncfs` as fatal fails in a sandbox.
- A pod can read layers at full disk speed (D4).
- A host whose runner unit or slice has an IO limit no longer starts
  sandboxes. The error names the cgroup and the properties to remove.
- Neither does a runner that reaches its cgroup through a bind of a part of
  the hierarchy, or one with an ancestor it may not search or whose `io.max`
  it may not read. The errors name the place.
- The removed API (`IoLimits`, `IoMax`, `DeviceNumber`, `block_device_of`,
  `Error::NoBlockDevice`, `Error::MultiDeviceFilesystem`, `Limits::io`) had
  no user outside the tests. Part 6 of #8 builds `Limits` without an IO
  part, whichever of the two merges first.

## Alternatives considered

- **Refuse only write limits (`wbps`, `wiops`)**, and keep read limits for
  the layers, as #8 planned: table B, 11 to 25 s on ext4.
- **Keep the limits and deny `sync` and `syncfs`**: `fsync`, the btrfs
  ioctl and plain reads stay (B, C).
- **An unlimited task as the committer**: the commit runs in the calling
  task (`btrfs_sync_fs`), so there is nothing to hand it to.
- **A sentence for the operator instead of D2**: the error would come as an
  unexplained stall of the whole host, at the hands of the workload.
- **`io.latency` or `io.cost` instead**: not measured, and both delay bios
  in the block layer as well.
- **Dropping the `io` controller from the host requirements**: out of
  scope; the tests read `io.stat`.
- **Comparing the paths of mountinfo at a mount edge** instead of listing
  the directory: in another cgroup namespace the kernel prints the same
  place in two ways (`/../..` from the common ancestor), which would refuse
  a `ReadWritePaths=` bind there.
- **For D7: waiting for `populated 0` in `cgroup.events`.** It does not say
  when the controllers can be enabled, since a moved-away cgroup is
  populated through `leaf`; the write itself is the test.
- **A timing test** ("`sync` inside, `fdatasync` outside under x ms"): it
  would need the stall it guards against, and the runs above show what a
  loaded host does to such a bound.

- **For D8: `sync` and `syncfs` alone.** Both other ways run the same
  commit (E).
- **For D8: deny `Q_SYNC` only** (a row on the command word): the rest of
  the quota calls buys a pod nothing.
- **For D8: deny `fsync` and `fdatasync` too.** A database under debugging
  must flush its files; `own_file_sync_allowed` holds that.
- **For D8: deny every btrfs ioctl** (type 0x94): `FICLONE` is one, and
  `cp` uses it.

## Accept when

Part 2 of #162 adds its decision here (the calls that run a host file
system's sync in the caller) with its tests green on CI and on the floor
leg. Met with D8.
