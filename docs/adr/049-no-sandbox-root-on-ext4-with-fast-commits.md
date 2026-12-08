# ADR-049: No adapter root on ext4 with fast commits

- Status: accepted (2026-12-03, with #190)
- Date: 2026-12-02

Implements #179. Closes the ext4 `fast_commit` known limit of ADR-046 D6:
measured on Linux 6.1 and 7.2, and refused. Adds a fifth check with an
override to the host preflight of ADR-042 D9. Amended by #190 while still
proposed (operator decision at STOP 1 of #190): D7 applies the same check
through overlayfs and ecryptfs to the file system beneath, with the same
id and override.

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

**Stacked roots** (#190, read in the v6.1.192 and v7.2.10 stable trees,
not run there; the floor run of D5 runs the overlay case on 6.1). The root
itself may sit on a stacking file system, whose `fsync` reaches the file
system beneath in the caller:

- overlayfs syncs the upper file only: `ovl_fsync`, "Don't sync lower
  file" (6.1 `fs/overlayfs/file.c:463-480`, 7.2 `:442-465`), so `lowerdir`
  never matters. An overlay without an upper layer is forced read-only
  (6.1 `super.c:2110-2112`, 7.2 `super.c:1464-1466`). An overlay cannot be
  the upper layer of another (`DCACHE_OP_REAL`; 6.1 `super.c:906-907`, 7.2
  `params.c:328-329`).
- `upperdir=` in mountinfo is the string the mounter passed (6.1
  `super.c:542`, `match_strdup`; 7.2 `params.c:451`, "Store the user
  provided path string"), or the `d_path` of a layer passed by descriptor
  (7.2 `params.c:480`). `seq_show_option` octal-escapes `,`, blank, tab,
  newline and `\` in the value (`include/linux/seq_file.h`, 6.1 `:239-248`,
  7.2 `:264-273`). The kernel looked the string up relative to the
  mounter's working directory after its own unescaping (`ovl_unescape`;
  6.1 `super.c:897-903`, 7.2 `params.c:269-292`), so a relative path, or
  one that holds `\`, cannot be read back exactly; and the directory the
  string names now may not be the one looked up then.
- ecryptfs: `kern_path(source)` (6.1 `fs/ecryptfs/main.c:527`, 7.2 `:484`)
  on an anonymous device of its own; `inode->i_ino = lower_inode->i_ino`
  (6.1 `inode.c:52`), which `ecryptfs_getattr` reports (`inode.c:1007` to
  `1024`); `ecryptfs_fsync` calls `vfs_fsync` on the lower file (6.1
  `file.c:318-327`). `mangle` prints the source with blank, tab, newline,
  `\` and `#` escaped (`fs/proc_namespace.c:87-89`, both trees).
- FUSE is no such case: `fuse_fsync` sends `FUSE_FSYNC` to the daemon (7.2
  `fs/fuse/file.c:540-581`), and `passthrough.c` forwards read, write,
  splice and mmap, not `fsync`. Beneath a stacked root it is one all the
  same: a passthrough FUSE mount (bindfs, fuse-overlayfs) or a network
  mount of this host's directory over the upper directory's path shows
  the files of the real upper directory, while overlay's `fsync` still
  reaches that directory's own file system.
- ecryptfs reports its lower file system's `statfs` with only the type
  and the name length replaced (`ecryptfs_statfs`, 6.1
  `fs/ecryptfs/super.c:90-107`), so `f_fsid` through the mount is the
  lower file system's. A fuse-overlayfs mount reported 0 on 7.3, its
  tmpfs upper a non-zero id (measured for #190).
- Out of tree, aufs and Ubuntu's shiftfs also pass `fsync` down.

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
   does a type other than `ext2`, `ext3` or `ext4` (tmpfs, btrfs, xfs,
   f2fs, FUSE), except the stacking types of D7. Lines that disagree
   cannot be told.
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

A root on overlayfs gets one mark (D7) in every check, at `new` and at
every `create`: one exclusive create and one unlink in the root, no data
and no sync. `create` still runs no probe. The mark runs at `create` too
because the upper directory's proof is only as old as the check: an
operator can bind another directory over the string's path while the
runner lives.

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
- **1 resolved stacking level** (D7). The kernel's
  `FILESYSTEM_MAX_STACK_DEPTH` of 2 allows a second level. Proving it would
  need a second proof through a layer the runner does not write through,
  and no host that stacks twice under an adapter root is known, so it is
  refused as "cannot be told" (the override's case). At 2 levels the check
  would carry code no host exercises; at 0 it would be the limit #190
  closes.
- **1 mark per check.** One exclusive create under a name unique per
  process and call (`stack-mark-<pid>-<n>`) either appears in the upper
  directory or not; a second mark in the same check adds nothing, and none
  at `create` would leave the bind-over case of D3 open until the next
  `new`.
- **3 probes, unchanged, for a stacked root too.** The probes write
  through the root, so through the stacking layer, and reach the backing
  file in the same order as on a plain root: overlay writes the upper file
  directly, and ecryptfs writes the lower page inside
  `file_write_and_wait` of the same `fsync`. So the per-probe bound above
  (commit rate times gap) holds for the backing file system: at most 0.024
  per probe and 1.4 × 10⁻⁵ for three.
- **128 MiB per floor image** (D5). e2fsprogs'
  `ext2fs_default_journal_size` gives 4,096 journal blocks from 32,768
  blocks of 4 KiB (128 MiB) up, and `-O fast_commit` adds 4,096 / 64 = 64
  blocks for fast commits. The kernel refuses a fast-commit journal whose
  remainder is under `JBD2_MIN_JOURNAL_BLOCKS` (1,024). At 64 MiB the
  journal would get 1,024 + 16 blocks, a remainder of exactly that
  minimum, so any change in the defaults would break the step; 128 MiB
  gives 4,096 + 64, four times the minimum, for two sparse files in the
  throwaway guest. Derived from the source and confirmed by the step's
  `dumpe2fs -h` in the PR's floor run (mke2fs 1.47.0): 4,160 total journal
  blocks with fast commit length 64 for the fast-commit image, 4,096 and 0
  for the other.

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

Stacked roots (#190): unit tests `mountinfo_lines_decode`,
`octal_unescape_round_trips_every_byte`, `overlay_upperdir_option`,
`stacked_overlay_fast_commit_refuses`,
`stacked_overlay_without_fast_commit_passes`,
`stacked_ecryptfs_fast_commit_refuses`,
`stacked_ecryptfs_without_fast_commit_passes`,
`stacked_overlay_maps_root_into_upper`,
`stacked_read_only_overlay_without_upper_passes`,
`stacked_cannot_tell_refuses` (53 rows, each also under the override),
`stacked_create_marks_without_probe`,
`mark_is_seen_only_in_its_own_directory` and
`mark_names_are_unique_across_threads`, and in boneli-sys
`file_system_ids_are_read`. Stat, mark and the file system id are seams
of `Sources` next to the probe; the mark seam sees a mark only in the one
directory the fixture calls the true upper directory, and the id seam
answers only for the paths a fixture set. The host test
`stacked_roots_on_real_overlays` runs in the floor guest, whose `stacked`
step makes, as root inside the throwaway VM, two 128 MiB ext4 images with
ADR-049's mkfs flags, one with `-O fast_commit` (the step refuses unless
`dumpe2fs -h` shows the feature on exactly that one), loop-mounts them,
adds a tmpfs, and mounts overlays over each with `--no-canonicalize`: the
fast-commit one names its upper directory through a symlink, and a fourth
has a stale `upperdir=` (a bind mounted over the string's path after the
overlay). The test binaries stay unprivileged (operator decision 1 at
STOP 1 of #190: the floor guest, not a `sudo` step in `ci.yml`). It checks
seven fresh roots with the real stat, mark and probes, by verdict kind:
the fast-commit overlay refused for fast commits on a `loop` device with
the symlinked string in the text, the other overlay passing with its
upper's counters still at 0 after three real probes, the tmpfs overlay
passing, a plain directory on the fast-commit image refused (the first
real-host refusal of D2's plain path), the stale overlay refused as
"cannot be told", and the two overlays again at `create` (no probe). It
prints every verdict and `7 of 7 verdicts as expected`, which `floor.yml`
looks for; elsewhere (`ci.yml`'s `sandbox` legs, the development host)
`BONELI_SANDBOX_LINUX_STACKED` is unset, and it prints `skipped:`.
ecryptfs is tested on fixtures only (D6).

Eighteen hand-applied mutants of D7, each failing a unit test above:
`upperdir=` ignored, the mark skipped, the mark's answer ignored, a
relative `upperdir=` accepted, a `\` accepted, a two-digit escape, `\000`
accepted, the first or the last holding mount instead of the deepest, a
string prefix instead of a component prefix, a `rw` overlay without
`upperdir=` passing, a second level passing, the ecryptfs inode check or
its device check dropped, the probe on the backing directory instead of
the root, `create` skipping the mark, aufs and shiftfs passing, and lines
that disagree on source or options taken as one file system. Each
"cannot be told" row asserts its own reason, so a mutant that refuses for
another reason fails it (the relative and `\` mutants survived until the
reasons were added). Seven more after review run 1 of #190, each failing
`stacked_cannot_tell_refuses`: FUSE, network and stacking backing types
passing, the ecryptfs file system id unchecked, an id of 0 accepted, the
mount point's id read for the source, and the self-mount check dropped.
The mirror rows were also run once by hand on a real kernel (7.3, rootless
user namespace, tmpfs upper): the plain overlay passes, fuse-overlayfs or
a read-only kernel overlay mounted over its `upperdir=` path refuses as
"cannot be told" (before the fix the first passed); not in CI, as the
floor guest has no FUSE tools.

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
- Stacked roots (D7, #190), what stays open:
  - Out-of-tree stacking file systems other than aufs and shiftfs pass on
    their own type; the check does not know them.
  - A second stacking level, and an upper or lower directory on a FUSE or
    network file system, are refused as "cannot be told", also where the
    file system at the bottom has no fast commits (the override). Types
    that can mirror a directory but are not listed in D7 step 5 pass on
    their own type. OrangeFS registers as `pvfs2`, not the `orangefs` of
    D7 step 5; ADR-063 lists it (#210). Closed by ADR-067 (#198): a
    backing directory passes only on a type the kernel stores on a device
    of its own.
  - Two file systems with one file system id (ext4 images cloned with one
    UUID) and one source inode number cannot be told apart by the ecryptfs
    proof. Closed by ADR-067 (#198): a file made in the root must appear
    in the root's lower directory.
  - ecryptfs is tested on fixtures built from the source lines of Context
    only: a real ecryptfs mount needs an auth token in the kernel keyring
    (`ecryptfs_sig=`), and the offline floor guest has nothing to make one
    (an assumption: Debian's generic cloud image is expected to carry
    neither ecryptfs-utils nor keyutils; `dpkg-query -W ecryptfs-utils
    keyutils` in the guest would show it). The overlay path runs on a real
    6.1 kernel in the floor guest.
  - An overlay whose upper directory the runner's user cannot look up (a
    container engine's root-only storage) refuses as "cannot be told".
    The text names the directory and the override.
  - The proof is as old as the check: an upper directory replaced between
    a `create`'s check and the pod's `fsync` is found by the next `create`.
- An overridden host keeps the measured bound: on 6.1, a pod can hold every
  write to the root's file system for seconds.
- The VM's disk sat on a tmpfs, with no device latency. Device latency
  lengthens each fast commit and so each hold; it does not remove it.
- One VM setup, 3 to 5 runs per cell, on a quiet host.

### D7. Stacked roots (#190)

When the root's own mount (found by D2 steps 1 and 2) is `overlay` or
`ecryptfs`, the check judges the file system of the directory beneath it
that a pod's `fsync` reaches, by the unchanged D2 steps (device, type,
`fc_info`, the probes through the root), with the same id
`ext4-fast-commit` and the same override. Anything it cannot read, parse
or prove refuses as "cannot be told" (operator decisions 3 and 4 at STOP 1
of #190).

1. **One superblock.** Every mountinfo line of the root's device must
   agree on type, source and super options; otherwise cannot be told.
2. **The mount the root is reached through**: the line whose mount point
   is the longest prefix of the root, component by component (`/srv/a`
   does not hold `/srv/ab`). No such line, or two lines with that mount
   point and different mount roots: cannot be told.
3. **overlay**: exactly one `upperdir=` super option, its key equal to
   `upperdir` byte for byte after decoding the kernel's `\ooo` escapes,
   its value decoded the same way (`\000`, a `\` without three octal
   digits or a value above 255 is an error). Without one the root passes
   only when the super options begin with `ro` (no upper layer); otherwise
   cannot be told. The value must be absolute and hold no `\` after
   decoding. The backing directory is upper / mount root / the root's path
   below the mount point. **Proof**: a `create_new` empty file
   `stack-mark-<pid>-<n>` (mode 0600) in the root must be a regular file
   in that directory too; it is removed through the root on every path.
   Not seen: cannot be told ("a file made in the root did not appear in
   ..."); an error: cannot be told with the error. `lowerdir` is never
   read: `ovl_fsync` does not sync a lower file.
4. **ecryptfs**: the decoded source must be absolute. A line of the device
   with the mount root `/` must exist. The source must be on a device
   other than the root's (else the path reaches the mount itself, as after
   `mount -t ecryptfs /d /d`: the lower directory is hidden under the
   mount). The mount point of that line must be on the root's device with
   the inode number of the source, and `statfs` of the mount point must
   report the same non-zero file system id as `statfs` of the source: the
   inode number alone names no file system (every ext4 root is inode 2, a
   btrfs subvolume root 256), so another file system mounted over the
   source path would pass on it. Otherwise cannot be told. The backing
   directory is the source. No mark: inode and file system id are the
   proof.
5. **Below**: the backing directory's device by `stat` (symlinks followed,
   as the kernel's `LOOKUP_FOLLOW` was), its lines by mountinfo. No line
   passes (a btrfs subvolume, D2.2). A type that can show the files of
   another directory cannot be told: a stacking one (`overlay`,
   `ecryptfs`, `aufs`, `shiftfs`), a FUSE one (`fuse`, `fuseblk`,
   `fuse.*`) or a network one (`nfs`, `nfs4`, `cifs`, `smb3`, `9p`,
   `virtiofs`, `ceph`, `afs`, `coda`, `orangefs`). Mounted over the upper
   directory's path after the overlay, such a mirror passes the mark
   (the file shows through it) while `stat` reports its own device, not
   the one `ovl_fsync` reaches; a second stacking level looks the same.
   ext2, ext3, ext4: D2 steps 3 to 5. Any other type passes.
6. **aufs and shiftfs roots** cannot be told: both pass `fsync` down and
   neither is resolved here. Other out-of-tree stacking types pass on
   their own type (D6).

Refusals name the chain: "the adapter root R is on overlay, whose upper
directory U is on ext4 with fast commits: ...", and the fix text says that
for a root on overlayfs or ecryptfs the upper or lower directory's file
system is the one to change.

## Consequences

- An operator whose adapter root is on ext4 with fast commits cannot start
  the adapter until the root moves or the override is set; the error names
  both. mke2fs does not enable fast commits by default, so a stock ext4
  root passes.
- `new` writes and syncs up to three one-byte files in a fresh root on
  ext4; every `create` reads one more `/proc` file there.
- A root on overlayfs gets one mark per check, at `new` and at every
  `create`: one create and one unlink in the root, no sync (D3). ENOSPC on
  the upper layer then refuses a `create`, where the pod would fail
  anyway.
- A root on overlayfs whose upper directory is root-only, or that stacks
  twice, or whose upper or lower directory is on FUSE or a network file
  system, or on aufs or shiftfs, or on ecryptfs whose lower file system
  reports no file system id, now refuses where it passed before; the
  error names the override.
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
- **Stacked roots, matching `statfs` `f_fsid`** to find the backing file
  system (#190). Rejected: v7.2.10 `ovl_statfs` replaces `f_fsid` with the
  overlay's own uuid under `uuid=on|auto` (`fs/overlayfs/super.c:290-291`),
  so it matches nothing on current kernels, and it needs a new `unsafe`
  wrapper in `boneli-sys`.
- **Diffing every `/proc/fs/ext4/*/fc_info` around a probe.** Rejected:
  a neighbour's `fsync` on any other fast-commit file system refuses a
  good root, and `create` has no probe to look with.
- **The mountinfo strings without a proof.** Rejected: a stale
  `upperdir=` (a directory bound over the string's path after the mount)
  would let the check read the wrong file system and pass.
- **Resolving `lowerdir`.** Rejected: `ovl_fsync` never syncs a lower
  file, so a lower layer on ext4 with fast commits holds nothing.
- **Passing overlays mounted `volatile`**, which sync nothing. Rejected:
  it needs every sync path re-read for a rare setup, and resolving them
  like any other overlay fails closed.
- **A `sudo` fixture step in `ci.yml`'s `sandbox` job** for the real
  overlay test (a required check on 7.0, both architectures). Rejected at
  STOP 1 of #190: it would be that job's first privileged step outside the
  host-setup block, against the rule that tests never need root; the floor
  guest is a throwaway VM and runs 6.1, the kernel that held host writes.
  The cost: the floor is not a required check and covers one kernel.
- **aufs and shiftfs named in the text only.** Rejected at STOP 1 of
  #190: two names, refused, fail closed.

## Accept when

CI's `check` and the kernel-floor leg (`floor.yml`) are green with
`root_file_system_matches_this_host`, so the real probe ran on ext4 without
fast commits on both, and `refused_root_is_removed` passed on the floor
kernel; and the floor leg printed
`stacked_roots_on_real_overlays: 7 of 7 verdicts as expected` (#190).
