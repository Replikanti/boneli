# ADR-046: No block IO limit on a sandbox

- Status: proposed (2026-12-01, with part 1 of #162)
- Date: 2026-12-01

Implements part 1 of #162: the runtime sets no `io.max` and refuses to run
under one. Part 2 of #162 adds the decision on the calls that run a host
file system's sync in the caller ("D. The CPU quota" below is its evidence)
and accepts this ADR. Amends ADR-007 D8: the `io` limit, the lift of
`io.max`, the device mapping and the IO timing tests no longer apply.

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
commit in the caller on the floor kernel; that is part 2 of #162.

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
- The calls of table D on kernels that throttle inside the kernel: part 2
  of #162.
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

## Consequences

- A sandbox's queued IO is never held back by a limit, so it holds nobody
  else's locks for longer than the disk takes.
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

## Accept when

Part 2 of #162 adds its decision here (the calls that run a host file
system's sync in the caller) with its tests green on CI and on the floor
leg.
