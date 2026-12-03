# ADR-049: No adapter root on ext4 with fast commits

- Status: proposed
- Date: 2026-12-02

Implements #179. Closes the ext4 `fast_commit` known limit of ADR-046 D6:
measured on Linux 6.1 and 7.2, and refused. Adds a fifth check with an
override to the host preflight of ADR-042 D9.

## Context

ADR-046 D8 denies a sandbox the calls that run a host file system's sync
in the caller (`sync`, `syncfs`, two ioctls), and keeps `fsync` and
`fdatasync`: a database in a pod must flush. ADR-046 D6 listed what that
leaves open on ext4 with the `fast_commit` feature, read in the source and
not run:

- `__ext4_iget` sets `i_sync_tid` of an inode read from disk to the
  running transaction (v6.1.192 `fs/ext4/inode.c:5085`, v7.2.10 `:5536`),
  so the first `fsync` of a host file that a pod brings into the cache has
  a transaction to wait for, although nothing changed.
- Without fast commits, `ext4_fc_commit` returns at
  `if (!test_opt2(sb, JOURNAL_FAST_COMMIT))` with
  `jbd2_complete_transaction`: a commit in the jbd2 thread, not in the
  caller (v6.1.192 `fs/ext4/fast_commit.c:1236`, v7.2.10 `:1596`).
- With them, the fast commit runs in the caller. On 6.1,
  `jbd2_fc_begin_commit` takes `jbd2_journal_lock_updates` for the whole
  fast commit (v6.1.192 `fs/jbd2/journal.c:758`), which blocks every new
  handle on the file system until it ends. On 7.2 the lock is taken in
  `ext4_fc_perform_commit` for the snapshot step only (v7.2.10
  `fs/ext4/fast_commit.c:1412`).

6.1 also throttles a task inside the kernel when its cgroup runs out of
`cpu.max` quota. A pod's task stopped inside the fast commit then keeps the
lock for the rest of its period.

Two changes lie between the two kernels, read in the stable trees and not
run: 6.16 moved the lock out of `jbd2_fc_begin_commit` (present in v6.15,
gone in v6.16), and 6.18 defers the CFS throttle to the return to user
space (`throttle_cfs_rq_work` is in v6.18's `kernel/sched/fair.c`, not in
v6.17's).

Which host inodes can a pod `fsync`? Those bound into it: every node of a
sealed dependency layer and the three name files, all beneath the adapter's
root (`LinuxSandboxConfig::root`). Container root filesystems come from
`Rootfs` and are overlays; an `fsync` through an overlay without an upper
layer never reaches a lower file (`ovl_fsync`). Broker sockets are no
files to sync.

## Measurement

Run at planning (2026-12-02, main at 324be5e) by a program outside boneli,
in a throwaway QEMU/KVM guest per run. Not in CI, and not repeated for this
PR: it needs root in the guest to make and mount file systems and to
create the cgroup, and it stalls the guest's file system on purpose.

**Kernels.** `6.1.0-56-amd64`: Debian's 6.1.192-2, the kernel floor's
pinned package (ADR-045), checked against the signed archive by
`tools/floor-vm.sh verify-kernel`. `7.2.10-200.fc44.x86_64`: Fedora's
7.2.10. Direct kernel boot, 2 vCPUs, 1.5 GiB; on 6.1 the guest's PID 1
loads `virtio*`, `crc16`, `mbcache`, `jbd2`, `crc32c_generic` and `ext4`
from the same package.

**Disk.** A raw 4 GiB image on a host tmpfs (virtio-blk,
`cache=writeback`), a fresh copy per run, made by mke2fs 1.47.3:

```sh
mkfs.ext4 -q -F -b 4096 -E lazy_itable_init=0,lazy_journal_init=0 [-O fast_commit] -d tree base.img 4G
```

No lazy init, so no background writes. `dumpe2fs -h` lists the features
`has_journal ext_attr resize_inode dir_index orphan_file filetype extent
64bit flex_bg metadata_csum_seed sparse_super large_file huge_file
dir_nlink extra_isize metadata_csum`, plus `fast_commit` and "Fast commit
length: 256" in one variant (0 in the other). Mounted with the defaults
(`commit=5`, `data=ordered`). The tree: `layer/` of 8 directories of 1,024
files of 4 KiB, bound read-only at `/ro`, and an empty `host/`.

**The looping task.** Forked by PID 1, it joins a cgroup with `cpu.max`
`10000 100000` (10 ms per 100 ms, as in ADR-046 table D), drops to uid and
gid 1000 (`CapEff` 0, checked in every run), starts 8 busy threads, and
for 20 s opens the next file under `/ro`, makes 8 calls alternating
`fsync` and `fdatasync`, closes it and goes on. Modes: **cold** (fresh
mount, no layer inode in the cache), **cached** (PID 1 opened all 8,192
files and ran `sync()` first, so their transaction is committed), **none**
(the busy threads, no calls) and **dirfsync** (`fsync` of the 8 layer
directories in turn, cold).

**The host.** PID 1's threads, in the root cgroup without a limit: every
50 ms an append of 4 KiB to `host/log` and its `fdatasync`, each timed;
every 50 ms a new file in `host/c`, timed; a 10 ms sleeper whose oversleep
is the starvation gauge (guest starvation; a latency close to it says
nothing). The window is the 20 s after a 2 s warm-up.

**Runs.** 5 per cell, the 16 cells in a shuffled order per round, with no
other CPU load on the development host (checked before every run); the
starvation gauge stayed at or below 0.29 s in every run. One run:

```sh
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 1536 \
  -display none -vga none -no-reboot -serial file:run.log \
  -kernel vmlinuz -initrd initrd.cpio \
  -append "console=ttyS0 panic=-1 quiet fc.fs=<fc|nofc> fc.mode=<cold|cached|none> fc.call=<both|dirfsync> fc.secs=20 fc.quota=<10000|1000|100000|max> fc.spin=8 fc.per=8" \
  -drive file=disk.img,if=virtio,format=raw,cache=writeback
```

The initramfs holds the program as `init` (a static musl build of one
Rust file with `libc` as its one dependency) and, on 6.1, the modules
above. The program prints a `RESULT` line with every number below.

**Results**, 92 runs. "Longest wait" is the host's longest single call in
the run's window: its `fdatasync`, the append before it (which needs a
journal handle) or a create. Values are per run; "median / max" are over
the cell's runs.

| Kernel | mkfs | Loop at 10 of 100 ms | Host `fdatasync`, median | Longest wait per run, median / max | Host `fdatasync` p99, median of runs | Starved, max |
|---|---|---|---|---|---|---|
| 6.1.192 | `fast_commit` | **cold** | 1.1 ms | **1.00 s / 11.60 s** (11.60, 7.41, 1.00, 0.20, 0.19) | **101 ms** | 0.29 s |
| 6.1.192 | `fast_commit` | cached | 1.1 ms | 0.02 / 0.04 s | 6 ms | 0.07 s |
| 6.1.192 | `fast_commit` | none | 1.3 ms | 0.01 / 0.07 s | 7 ms | 0.07 s |
| 6.1.192 | `fast_commit` | dirfsync | 1.9 ms | 0.02 / 0.05 s | 8 ms | 0.06 s |
| 6.1.192 | default | cold | 2.6 ms | 0.01 / 0.09 s | 5 ms | 0.06 s |
| 6.1.192 | default | cached | 2.4 ms | 0.02 / 0.03 s | 9 ms | 0.04 s |
| 6.1.192 | default | none | 1.6 ms | 0.04 / 0.08 s | 9 ms | 0.07 s |
| 6.1.192 | default | dirfsync | 2.4 ms | 0.02 / 0.13 s | 9 ms | 0.09 s |
| 7.2.10 | `fast_commit` | cold | 1.3 ms | 0.02 / 0.10 s | 8 ms | 0.09 s |
| 7.2.10 | `fast_commit` | cached | 1.6 ms | 0.01 / 0.06 s | 3 ms | 0.05 s |
| 7.2.10 | `fast_commit` | none | 1.4 ms | 0.01 / 0.01 s | 3 ms | 0.03 s |
| 7.2.10 | `fast_commit` | dirfsync | 1.6 ms | 0.01 / 0.08 s | 8 ms | 0.07 s |
| 7.2.10 | default | cold | 2.1 ms | 0.01 / 0.08 s | 6 ms | 0.07 s |
| 7.2.10 | default | cached | 2.3 ms | 0.02 / 0.18 s | 10 ms | 0.07 s |
| 7.2.10 | default | none | 1.5 ms | 0.02 / 0.06 s | 6 ms | 0.15 s |
| 7.2.10 | default | dirfsync | 1.9 ms | 0.03 / 0.09 s | 15 ms | 0.07 s |

The cold loop with `fast_commit` at other CPU limits ("fast commits"
counts those in the window, the host's own included, about 400 per run):

| Kernel | `cpu.max` of the looping task | Runs | Longest wait per run | Fast commits, median | Calls, median |
|---|---|---|---|---|---|
| 6.1.192 | none (`max`) | 3 | 0.01, 0.01, 0.01 s | 28,791 | 407,505 |
| 6.1.192 | 100 of 100 ms (one CPU) | 3 | 0.02, 0.04, 0.04 s | 30,101 | 58,996 |
| 6.1.192 | 10 of 100 ms | 5 | 11.60, 7.41, 1.00, 0.20, 0.19 s | 603 | 444 |
| 6.1.192 | 1 of 100 ms (`cpu_millis` 10, `PodLimits::MIN_CPU_MILLIS`) | 3 | **3.78, 4.07, 2.75 s**; p99 of the host's appends 0.85 to 1.20 s | 451 | 80 |
| 7.2.10 | 1 of 100 ms | 3 | 0.01, 0.01, 0.01 s | 425 | 41 |

**What it shows.**

- The hold exists on the floor kernel, and only with fast commits, cold
  inodes and a CPU limit. At 10 of 100 ms the host waited 11.60 and 7.41 s
  in 2 of 5 runs and 1.00 s in a third; at the floor quota 2.75 to 4.07 s
  in 3 of 3. Without a limit, 28,791 fast commits in 20 s held nobody
  (0.01 s). The other 15 cells of the first table stayed at or below
  0.18 s, close to the starvation gauge.
- 7.2 held nothing, at 10 of 100 ms (5 of 5) and at the floor quota (3 of
  3). 6.2 to 6.17 have the throttle inside the kernel and some lock around
  the fast commit; 6.18 to 7.1 have neither on the reading above. None of
  them was run.
- Without fast commits nothing was held on either kernel, the directory
  loop included. With fast commits the directory loop forced 74 (6.1) and
  153 (7.2) full commits in 20 s, median, where the host alone makes 4, and
  held nothing either: jbd2 commits in its own thread. The cached control
  held nothing.
- A pod has cold inodes: every node of a dependency layer it binds that is
  not in the cache, and on 6.1 its three name files, which the runner's own
  `fsync`s (fast commits there) leave in the running transaction until the
  next full commit, every `commit=` seconds: a fast commit does not advance
  `j_commit_sequence`.

**Detection.** Nothing static told the two variants apart to a reader
without privileges: on each kernel, `/proc/fs/ext4/<dev>/options`, the file
lists of `/proc/fs/ext4/<dev>/` and `/sys/fs/ext4/<dev>/`, and the first
line of `/proc/fs/jbd2/<dev>-8/info` were byte-identical between them. The
counters of `/proc/fs/ext4/<dev>/fc_info` (mode 0444, v6.1.192
`fs/ext4/sysfs.c:552`, v7.2.10 `:634`) differ: after a write and an `fsync`
of a file, (commits, ineligible) went (0, 0) → (0, 1) → (1, 1) with fast
commits in 52 of 52 runs (the first one counts as ineligible: there was no
full commit since the mount) and stayed (0, 0) in 40 of 40 runs without.
`ext4_fc_commit` returns before `ext4_fc_update_stats` when fast commits
are off, so the counters move only when they are on; a failed fast commit
counts as ineligible, a skipped one in neither (v6.1.192
`fs/ext4/fast_commit.c:1194` to `1218`). uid 1000 without capabilities read
`fc_info` in 92 of 92 runs.

## Decision

### D1. The preflight refuses an adapter root on ext4 with fast commits

A fifth check of the host preflight of ADR-042 D9, `HostGap::Ext4FastCommit`
with the id `ext4-fast-commit`, refuses an adapter root whose file system
is mounted as ext2, ext3 or ext4 and has fast commits on, or of which that
cannot be told. Its override is `HostOverrides::allow_ext4_fast_commit`,
reported by `LinuxSandbox::overridden` like the other three. The refusal
names the device and the counters, the measured hold (11.6 s on 6.1), that
7.2 measured clean, the fix (a root on a file system without fast commits;
mke2fs does not enable them by default) and the override.

It refuses on every kernel (operator decision at STOP 1 of #179). One rule,
fail closed: 6.2 to 7.1 were not run, and the 6.18 boundary is read, not
measured. An operator on 6.18 or newer is told that 7.2 measured clean and
can set the override at little cost; that override then also covers a later
boot into an older kernel.

The root is the right scope: it holds every host inode a pod can `fsync`
(the sealed layers and the pods' name files, see Context). Other file
systems of the host are not the adapter's to check.

### D2. Detection

1. The root's device number from `stat`, split into major and minor as
   glibc's `gnu_dev_major` and `gnu_dev_minor` do (major: bits 8 to 19 and
   44 to 63; minor: bits 0 to 7 and 20 to 43).
2. Its file system type in `/proc/self/mountinfo`: the field after the
   ` - ` separator of every line whose third field is `<major>:<minor>`.
   No line names it where a file system gives its files a device number of
   their own (the files of a btrfs subvolume); ext4 reports its block
   device in `st_dev` and in mountinfo alike. Such a root passes, and so
   does a type other than `ext2`, `ext3` or `ext4` (tmpfs, overlay,
   btrfs, xfs, f2fs). Lines that disagree cannot be told.
3. The device's name: the last component of the link
   `/sys/dev/block/<major>:<minor>`, which is the name ext4 uses under
   `/proc/fs/ext4/` (`sda1`, `dm-0`, `nvme0n1p2`, `loop0`).
4. `/proc/fs/ext4/<name>/fc_info`: exactly one `<n> commits` and one
   `<n> ineligible` line, `<n>` a decimal `u64`. Either above 0 refuses.
5. While both read 0, a probe: a new file `fast-commit-probe` (mode 0600)
   in the root, one byte, `fdatasync`, removed; then the counters again.
   0 after the last probe passes.

Anything that cannot be read or parsed refuses with "cannot be told" and
what failed: no sysfs link, no `fs/ext4/<name>` (a procfs that hides it), a
missing, repeated or malformed counter line, a probe that fails, lines that
disagree. The override lets it through and reports it.

### D3. When it runs

`LinuxSandbox::new` runs it after it created the root and its two
directories, with up to 3 probes; a refusal removes the root and returns
`OpenError::Host`. Every `create` runs it again with the other checks, with
no probe: every `create` writes and syncs its pod's name files in the root,
which is a probe of its own, and fast commits cannot be turned on by a
remount (`ext4_fill_super` sets them from the superblock feature; the
remount options have no such switch outside `CONFIG_EXT4_DEBUG`).

### D4. Numbers

- **3 probes at `new`.** A probe is missed only when a full commit lands
  between its write and its `fdatasync`: the fast commit is then skipped
  (`-EALREADY`), and skipped ones are not printed. The miss rate per probe
  is at most the gap times the commit rate. The highest commit rate of any
  run above was 483 commits in 20 s, 24.2 per second (7.2, directory loop,
  no fast commits); with a gap of 1 ms (a runner preempted between the two
  calls; an assumption, not measured) that is at most 0.024 per probe and
  0.024³ ≈ 1.4 × 10⁻⁵ for three in a row. A miss lets through at most the
  first pod: its own name files move the counters, and the next `create`
  refuses. One probe would leave 0.024; every probe past 3 buys another
  factor of 0.024 for one more `fdatasync` at start. A used file system
  needs none: its counters moved already.
- **11.6 s** in the refusal text and the operator guide: the longest wait
  measured at 10 of 100 ms on 6.1; 4.07 s the longest at the floor quota.
- **6.16 and 6.18**: release boundaries read in the stable tree, with the
  file each comes from (Context).

### D5. Tests

Unit tests over fixture trees, in every `cargo test` (no root, no made
file system, as #179 asks): `fast_commit_counters_refuse`,
`fast_commit_probe_until_counters_move`,
`fast_commit_absent_after_three_probes`, `fast_commit_cannot_tell_refuses`,
`fast_commit_other_file_systems_pass`, `fast_commit_ext_types_checked`,
`fast_commit_override_is_reported`, `mountinfo_type_of_device`,
`dev_numbers_split_like_glibc` and `fc_info_counters`. The probe is a seam
of the preflight's `Sources` that counts its calls and moves the fixture's
counters when told to.

Host tests: `refused_root_is_removed` (a refused `new` leaves no root, one
under the override keeps it and reports the gap, a `create` reads the
counters again without probing and refuses once they move, with no pod
left) and `root_file_system_matches_this_host`, which runs the real check
with 3 real probes on a fresh root beside the other tests' roots, prints
the type, device and counters it read, and refuses exactly when
`BONELI_SANDBOX_LINUX_EXPECT_REFUSED` names `ext4-fast-commit`. The
development host (btrfs) passes without a probe (measured). CI's runners
and the floor guest are expected to have their target directories on ext4
without fast commits, so the real probe runs there and passes and no
`expect-refused` value changes; the PR's runs print what they read.
The fake procfs of the other preflight host tests shows the directory of
the test binary as ext4 without fast commits on a device of its own, with
the probe seam, so those tests decide the same on every host;
`fake_proc_root_check_is_host_independent` pins it.

Fifteen hand-applied mutants, each failing a test above: `ineligible`
ignored, `commits` ignored, 2 probes, the probe skipped, one probe too
many, ext2 and ext3 dropped, "cannot tell" as a pass (sysfs, counters),
disagreeing lines decided by the first, the minor's high bits dropped, the
override ignored, the root not removed on refusal, the `create` check
removed, its override not reported, and a `create` that probes.

### D6. Known limits

- 6.2 to 6.17 and 6.18 to 7.1 were read, not run.
- A neighbour that forces full commits faster than one per probe gap can
  hide fast commits from the probes at `new` (D4); the pods started until a
  `create` sees the counters move run on such a file system.
- `fc_debug_force` on a kernel built with `CONFIG_EXT4_DEBUG` turns fast
  commits on at a remount without the feature. A debug kernel is not a
  production host.
- A procfs that hides `/proc/fs/ext4` refuses an ext4 root that may have no
  fast commits (fail closed; the override).
- An ext2 or ext3 mount handled by a separate ext2 driver has no
  `/proc/fs/ext4` entry and is refused as "cannot be told" (the override).
  ext3 has had no driver of its own since 4.3, and a kernel built with
  `CONFIG_EXT4_USE_FOR_EXT2` mounts ext2 with the ext4 driver too.
- A root on a stacking file system passes on its own type, also where
  the file system beneath is ext4 with fast commits: the check reads the
  type of the mount the root is on, not of the file systems a stacked one
  sits on. Two such file systems pass a pod's `fsync` down in the caller,
  so it reaches the ext4 beneath. **overlayfs**: `ovl_fsync` syncs the
  upper file, so a sealed layer written through an overlay root is
  reached (v7.2.10 `fs/overlayfs/file.c`; an overlay mounted `volatile`
  syncs nothing). **ecryptfs**: `ecryptfs_fsync` calls `vfs_fsync` on the
  lower file (v6.1.192 `fs/ecryptfs/file.c:318` to `327`, the same in
  v7.2.10), for example a root under an ecryptfs home directory. Both read
  in the source, not run.
- An overridden host keeps the measured bound: on 6.1, a pod can hold every
  write to the root's file system for seconds.
- The VM's disk sat on a tmpfs, with no device latency. Device latency
  lengthens each fast commit and so each hold; it does not remove it.
- One VM setup, 3 to 5 runs per cell, on a quiet host.

## Consequences

- An operator whose adapter root is on ext4 with fast commits cannot start
  the adapter until the root moves or the override is set; the error names
  both. mke2fs does not enable fast commits by default, so a stock ext4
  root passes.
- `new` writes and syncs up to three one-byte files in a fresh root on
  ext4; every `create` reads one more `/proc` file there.
- ADR-046 D6's `fast_commit` bullet gets one sentence pointing here.

## Alternatives considered

- **Accept the measured bound** in this ADR. Rejected: 11.60 s on the
  floor kernel, at the workload's choice, where ADR-046 D8 denied `syncfs`
  for 5.8 s.
- **Load and commit every bound inode before a pod starts.** Rejected: the
  name files are new in every pod and stay in the running transaction after
  the runner's fast commit; an inode evicted later comes back cold; it
  costs a `syncfs` per pod start.
- **Bind host paths through an overlay without an upper layer.**
  `ovl_fsync` never reaches a lower file, which would also close the btrfs
  and f2fs limits of ADR-046 D6. Rejected here: it changes the mount model
  of every pod and is outside #179's scope.
- **Deny `fsync` and `fdatasync`.** Rejected: a database must flush
  (ADR-046 D8).
- **Refuse every ext4 root.** Rejected: without fast commits nothing was
  held on either kernel.
- **Refuse only before 6.18**, or only on 6.1. Rejected at STOP 1: the
  boundary is read, not measured, and the gate would let through 6.18 to
  7.1 on the strength of one release run.

## Accept when

CI's `check` and the kernel-floor leg (`floor.yml`) are green with
`root_file_system_matches_this_host`, so the real probe ran on ext4 without
fast commits on both, and `refused_root_is_removed` passed on the floor
kernel.
