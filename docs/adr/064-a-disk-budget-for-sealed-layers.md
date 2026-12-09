# ADR-064: A disk budget for sealed layers

- Status: accepted
- Date: 2026-12-08

Closes the "Known limit: no disk budget" of ADR-057. ADR-057's caps
(D1) and ADR-042 D6's seal stay as they are; a seal gains one more bound,
on the disk its layer takes, and fails closed past it as it fails past a
cap (ADR-042 D6: the partial layer directory is removed, no layer is
added).

## Context

A `Prepare` pod runs an install, so a hostile package (and from #14 on an
agent-proposed configuration) can shape the tree that `seal` writes into a
dependency layer on the runner's disk. ADR-057 D1 bounds the nodes
(1,000,000), the names (2,000,000) and the bytes the walk counts
(`workspace_bytes + 259,000,000`: file data, link targets and 17 + the
path per entry). It does not bound the blocks the file system allocates
for those nodes. ADR-057 measured that allocation on 2,000-node samples
written by each file system's populate option (Consequences, Disk), and
called the figures measured allocations, not a bound. The largest share
per node beyond what the walk counts, with 255-byte names:

| File system | `a` per node (ADR-057) | of which `st_blocks` shows beyond the count | not in `st_blocks` |
| --- | --- | --- | --- |
| ext4 | 4,091 | 4,091 | 0 (the inode table is preallocated) |
| xfs, `parent=1` | 8,725 | 8,213 | 512 (the inode) |
| xfs, `parent=0` | 4,629 | 4,117 | 512 (the inode) |
| btrfs | 5,530 logical, 7,250 raw (4,097-byte file) | 3,810 | 1,720 logical, 3,440 raw |

The btrfs row is derived from ADR-057's samples: a 4,097-byte file with a
255-byte name is counted at 17 + 268 + 4,097 = 4,382 bytes, its
`st_blocks` show 8,192, 3,810 past the count, so 5,530 − 3,810 = 1,720
bytes logical (twice that raw, in DUP metadata) are metadata items. The
131,073-byte sample gives 1,925 logical and 3,850 raw; the extra 205
bytes are its checksum item, which grows with the file. The xfs inode
size is mkfs's default; its inodes are allocated in chunks and are not in
`di_nblocks` (reasoned from the xfs code), while the attribute blocks
that hold parent pointers past their spill are (reasoned from the xfs
code).

Short names go past the btrfs row, whose 3,810 needs a 255-byte name. On
btrfs a directory shows no blocks and a file or symlink of up to 4,096
bytes shows 4,096 (the planning check below), so a node's `st_blocks`
beyond the count is at most 4,096 − (17 + path + 1): 4,075 for a 1-byte
file `a/x`, the shortest path beneath a seal path (a 1-byte seal path,
`/` and a 1-byte name). D5's `short` sample, 60-byte files with 11-byte
paths, shows 4,008 on btrfs (4,096 against 88 counted); ext4 and xfs
stay below their rows on it.

The planning check for #208 (development host, Linux 7.3, btrfs) found
`st_blocks` 8 for files of 1, 2,048 and 4,095 bytes, before and after
`sync -f`, 16 for 4,097 bytes, 0 for a directory of 2,000 entries with
251-byte names and 8 for symlinks with 5-byte and 3,000-byte targets. So
delayed allocation is visible before write-back, and on btrfs a
directory's entries and every inode item are absent from `st_blocks`. On
ext4 and xfs, the kernels' `getattr` adds reserved delayed blocks to
`st_blocks` (reasoned from the kernel code); D5's sweep measured it.

## Decision

### D1. The charge

The seal charges every node it creates in the layer, the layer directory
itself included:

- `NODE_METADATA_CHARGE` = **4,096 bytes**, before the node is created,
  for what `st_blocks` does not show: the inode and, on btrfs, its
  metadata items. It is one 4 KiB block, 19 % above the largest such
  share in the table, 3,440 bytes raw on btrfs. Were it 0, a btrfs layer
  of empty files and directories would be charged nothing, which D5's
  sweep fails.
- The node's blocks, `b` = `st_blocks` × 512, once the node is complete
  (`lstat` for a directory or a symlink, `fstat` for a file), plus
  `div_ceil(b, 32)` (`DATA_CHECKSUM_DIVISOR`) for btrfs's data checksums,
  which grow with a file's size and so cannot come out of the fixed
  4,096. The widest
  checksum `mkfs.btrfs --csum` offers, sha256 or blake2, stores 32 bytes
  per 4,096-byte block, 1/128 logical and 1/64 raw with DUP metadata;
  1/32 = 3.1 % is twice that, so no checksum choice under-charges
  while metadata is kept twice (DUP, the single-device default, or
  RAID1; crc32c, the default checksum, stores 4 bytes, 1/512 raw;
  xxhash 8). RAID1C3 and RAID1C4 metadata keep three and four copies,
  1/43 and 1/32 raw for sha256, and also raise the small-file share the
  fixed charge covers; they are among the btrfs profiles outside the
  fixtures (Consequences). The other half, 1/64 of the blocks, is for
  the items of extents that FIEMAP (next item) maps as one: btrfs keeps
  extents apart that lie next to each other on the device, such as the
  128 KiB extents `compress-force` writes for data zstd cannot shrink:
  D5's `random` there is 512 extents that FIEMAP maps as 1, and took
  65,536 (x86_64) and 98,304 (arm64) bytes more than on `btrfs-sha256`,
  128 and 192 a piece (run 48014923295). At 512 bytes an extent, the most D5 measured for
  one with its checksum, the 1/64 covers such extents while they average
  32 KiB or more. Compressed extents FIEMAP counts one by one.
- `EXTENT_CHARGE` = **512 bytes** for each extent of a file past its
  first, for a file whose blocks take more than 4,096 bytes
  (`ONE_EXTENT_BYTES`). How many extents a file is charged is the next
  item. A btrfs with no unallocated space left places a file in the free holes
  of its block groups and halves an extent it cannot place until one
  fits (`btrfs_reserve_extent`), down to one block. A long-lived btrfs
  reaches that state in normal use, with no attacker: D5's `btrfs-frag` fixture
  wrote a 64 MiB file as 16,384 extents, which took 4.06 to 4.39 MB raw
  beyond its blocks where the checksum share paid 2.10 MB. Why 512: on `btrfs-force`
  an extent with its checksum took at most 512 bytes raw (the `big`
  file's 2,392,064 bytes used, the most of runs 48008836018 and
  48014923295, less 2,097,152 of data and about 32 KiB of tree nodes,
  over 512 extents), so 448 beyond the 64-byte checksum the share pays; on
  `btrfs-frag` 248 to 268 with the checksum, less because its items went
  into leaves the deletes had half emptied (reasoned, not measured). An extent of one block is charged 512 +
  128 = 640 against at most 512, 1.25 times.
- The extents charged. An extent maps at least one block, so a file
  whose blocks take `b` bytes has at most ⌈b / 4,096⌉ extents on 4 KiB
  blocks (`most_extents`), and a file of one block at most one, whose
  items the fixed charge covers (the table's 4,097-byte sample is one
  extent of two blocks). A file whose blocks take at most
  `FIEMAP_ABOVE_BYTES` = **262,144 bytes** (256 KiB) is charged that
  most, (⌈b / 4,096⌉ − 1) × 512, without asking the file system: at most
  an eighth of its blocks less 512, 32,256 bytes at 256 KiB, and never
  less than FIEMAP would count. `b` is read before the file is written
  back; on btrfs it is the uncompressed size also for a compressed file,
  and every extent, a compressed one too, maps at least one 4 KiB block
  of the file. The test `most_extents_covers_fiemap` writes files block
  by block between the blocks of a sibling, each block synced, so the
  file system places each block apart where it can: on the development
  host's btrfs they reached the bound exactly (17 of 17 extents at
  65,537 bytes, 49 of 49 at 200,000, 64 of 64 at 262,143), and no file
  passed it. Blocks under 4 KiB (an ext4 or xfs made so) allow more
  extents than that, but those file systems keep their extent blocks in
  `st_blocks` (above); btrfs, whose extent items the charge is for, has
  blocks of at least 4 KiB. A larger file is counted with `FS_IOC_FIEMAP` and
  `FIEMAP_FLAG_SYNC` once it is closed, so the file is written back
  first and its delayed allocation is counted as the extents it became;
  the seal looks at its stop flag right before (ADR-057 D4).

Why the threshold. The count waits for the file's write-back, and the
seal asks one file after another with the pod frozen. Review run 3 of
#237 measured that wait at 8.0 to 11.9 ms a file on the development host
(btrfs `compress=zstd:1` over dm-crypt on NVMe, 10,000 and 2,000 files of
12 KiB) against 0.7 to 0.9 ms without the question. The same script
took 11.2 to 14.6 ms a file here against 1.7 to 2.8 ms without (2,000
files each, random and base64 text), and one of six seals by the old
rule showed it too (Consequences, Time). Cal.diy's layer, as the acceptance
prints it by the bytes of each file's blocks (run 48108528867, x86_64;
arm64 differs by at most 2 files a class):

| Blocks of a file | Files | Bytes of blocks |
| --- | --- | --- |
| up to 4 KiB | 215,032 | 879,394,816 |
| 4 KiB to 16 KiB | 37,735 | 384,417,792 |
| 16 KiB to 64 KiB | 11,296 | 364,732,416 |
| 64 KiB to 256 KiB | 3,383 | 444,932,096 |
| 256 KiB to 1 MiB | 1,144 | 588,587,008 |
| above 1 MiB | 304 | 1,372,364,800 |

So 53,862 files have more than one block. Charged unasked, a class
costs its blocks ÷ 8 less 512 a file more than FIEMAP counts on a
device with room (the runners' FIEMAP counted 0 extents past the first
for all of them): 28,731,904, 39,808,000 and 53,884,416 bytes for the
three classes up to 256 KiB, 122,424,320 in all, which is what the
acceptance printed as the unasked charge; 72,987,648 for the next and
171,389,952 for the last (derived from the class sums).
The choices, for Cal.diy:

| Threshold | Files asked, each a write-back wait | Unasked over-count |
| --- | --- | --- |
| 4 KiB (the charge before this) | 53,862 | 0 |
| 64 KiB | 4,831 | 68,539,904 |
| **256 KiB** | **1,448** | **122,424,320** |
| 1 MiB | 304 | 195,411,968 |
| none (never ask) | 0 | 366,801,920 |

At about 10 ms a wait, 53,862 files are about 9 min of a frozen pod on
the development host's disk and 1,448 about 15 s (derived); 256 KiB
keeps the over-count under 1 % of the budget (122,424,320 is 0.95 % of
12 GiB) where 1 MiB would take 1.5 % to save about 11 s more. Never
asking would charge every file an eighth of its blocks beyond what it
takes: a single file at Cal.diy's byte cap, 6,701,450,944 bytes, would
be charged 837,681,152 bytes for extents it does not have. A file above
256 KiB carries at least 256 KiB of data that the seal's closing
`syncfs` (ADR-046 D6) would write anyway, so its wait is mostly that
write, moved earlier; below, the wait is mostly the latency of one
write-back, which the over-count spares (both reasoned from the 12 KiB
files' 11 to 15 ms against 0.04 and 0.08 s for files of 2 and 6 GiB,
Consequences, Destroy).

The layer directory, which `seal` creates before the copy starts, is
charged its 4,096 first, before any node is copied.

So a node costs `b + div_ceil(b, 32) + 4,096`: 4,096 for an empty file
or a btrfs directory, 8,320 for a 1-byte file on 4 KiB blocks, 12,544 for
a 4,097-byte one written as one extent; a file of more than one block
also 512 for each extent past its first. One formula for every file
system: it over-charges ext4 (no hidden share) by 4,096 a node, and a
file that ext4 or xfs splits into extents by 512 for each (their extent
blocks are in `st_blocks`), which is the price of not telling file
systems apart (Alternatives).

When a node is complete:

- A file when it is written, its mode set and its descriptor closed
  (closing first lets xfs free speculative preallocation past the end of
  the file; reasoned, not run); it is then opened again beneath the
  layer directory (`openat2`, no symlink followed) for its `fstat` and
  its extents. A symlink when it is created.
- A directory strictly beneath a seal path when the next entry no longer
  lies beneath it, or when that path's walk ends; a seal path's own
  directory when its walk ends; the directories above the seal paths and
  the layer directory itself when the copy ends. Each is charged exactly
  once, also when two seal paths share an ancestor.

The blocks of a directory still being filled are not yet in the total.
The 4,096 already charged for each entry exceeds what that entry adds to
its directory: about 8 + the name's length on ext4 and xfs, and nothing
in `st_blocks` on btrfs.

If the rule is ever revisited because a measured sample exceeds it: the
fixed charge becomes the next multiple of 512 at or above 1.2 times the
largest per-node share beyond `st_blocks` measured, and the budget window
of D2 is redone with it.

### D2. The budget: `LinuxSandboxConfig::layer_disk_budget`, default 12 GiB

The budget is an operator field of the adapter's configuration,
`layer_disk_budget: u64`, with the default `DEFAULT_LAYER_DISK_BUDGET` =
**12 GiB = 12,884,901,888 bytes**. It applies per layer: one budget for
all paths of one seal, as ADR-057 D1's caps.

Where 12 GiB comes from, using upper estimates of the charge that put
every node at the worst per-node figure (`st_blocks` beyond the count:
ext4 4,096, a directory, which the walk counts as 0 bytes and ext4 gives
one 4 KiB block (ADR-057 measured 4,091 on files); xfs `parent=1` 8,213
and xfs `parent=0` 4,117 from ADR-057; btrfs 4,075 for the shortest
path, Context) plus 4,096, the checksum share and one byte a node for
its rounding up:

- **Cal.diy, measured** (ADR-057: 299,006 nodes, 3,278,224,334 counted
  bytes): ext4 5,868,697,771; xfs `parent=1` 7,138,174,464; xfs
  `parent=0` 5,875,173,120; btrfs 5,862,222,422 (derived). The real tree
  has longer names, so its real charge is lower; this PR's acceptance
  runs measured it (Consequences).
- **Twenty (#205), estimated** (ADR-057: ≈ 346,000 nodes). Its bytes are
  estimated nowhere, so this **assumes** Cal.diy's 10,964 counted bytes
  per node, 3,793,454,377 in all. On xfs `parent=1` that is
  8,260,062,889 (derived).
- **A hostile install at Cal.diy's own prepare limits**
  (`workspace_bytes` 6 GiB, so a byte cap of 6,701,450,944, and 1,000,000
  nodes): the upper estimate of the charge the caps admit, at the
  figures above, is btrfs 15,210,215,036; ext4 15,231,871,286; xfs
  `parent=0` 15,253,527,536; xfs `parent=1` 19,477,527,536 (derived). A
  directory that grows past one block takes more than the estimate gives
  it (its entries' names), so these are estimates, not bounds; the
  window's upper bound rests on a tree that reaches a charge, not on
  them. On btrfs a tree reaches 15,206,995,328 of the estimate
  (derived): seal path `a`, 999,998 files of 1 byte named by 1 to 4
  printable ASCII characters (93 + 8,835 + 830,584 + 160,486) and one
  file with the rest of the byte cap, 6,678,299,484 bytes; the 3,219,708
  bytes to the bound are the paths of 4 to 6 bytes most of the files
  need.

The window:

- Lower bound: 1.5 × Twenty's xfs `parent=1` estimate =
  12,390,094,334. The 1.5 is headroom on an estimate ADR-057 calls a
  lower bound, made with assumed bytes.
- Upper bound: the smallest charge a hostile install reaches,
  15,206,995,328 on btrfs. A budget at or above it would bound nothing
  at the limits the first replica uses.
- 12 GiB is the smallest whole GiB inside the window, 2,322,093,440
  bytes below its upper bound. It leaves Cal.diy 1.80× (xfs `parent=1`)
  to 2.20× (btrfs) under its upper estimates and Twenty 1.56×.

The estimates above are for a device with room for a file's extents.
Where every free range is one 4 KiB block, each file of more than one
block is also charged 512 per block past its first, at most an eighth
of the counted bytes: 409,778,042 more for Cal.diy and 474,181,797 for
Twenty (derived). A file of up to 256 KiB is charged that worst case on
every device (D1), so part of it is always in: 122,424,320 for Cal.diy,
measured. Twenty's xfs `parent=1` estimate then becomes
8,734,244,686, and 12 GiB is 1.48 times that; Cal.diy's btrfs one
6,272,000,464, 2.05 times. Both stack two worst cases, each node at its
largest share and every file split block by block (on xfs, which keeps
its extent blocks in `st_blocks`, the extent charge only adds
over-charge), so the default stays: the lower bound's 1.5 is headroom on
the estimate of an unfragmented device, and the window's upper bound
still holds: the extent charge only adds to what the hostile tree
reaches.

What breaks at another value:

- 8 GiB (8,589,934,592) is only 1.04 × Twenty's estimate, so #205 could
  fail closed on xfs with long names.
- 14 GiB (15,032,385,536) is inside the window too, but only 174,609,792
  bytes (1.1 %) below its upper bound, so a node figure a little above
  the ones measured would put it past what a hostile install reaches;
  16 GiB (17,179,869,184) is above the hostile maximum on ext4, xfs
  `parent=0` and btrfs at Cal.diy's limits, so it binds only at larger
  `workspace_bytes`.
- On a file system with 64 KiB blocks a small file is charged 16 times
  what 4 KiB blocks give (ADR-057, reasoned, not run): Cal.diy alone is
  then about 299,006 × 64 KiB ≈ 19.6 GB (derived), and that host needs a
  raised budget.

Why the operator owns it and not the spec: `SandboxSpec` limits are the
caller's, and from #14 on an agent-proposed configuration's, which is
ADR-057's reason for the runner owning its caps. A value below 4,096, 0
included, refuses every seal at its first node (fail closed); there is no
separate error at `new`.

### D3. Fail closed

- A node whose fixed charge no longer fits is refused before it is
  created.
- A file's data copy is limited to the room left, `budget − charged`
  after its fixed charge: at most room + 1 bytes are read, also from a
  sparse source file, which reads as zeros of its full size.
- When the room is smaller than the walk's byte limit for that file,
  more data than the room is `Problem::DiskBudget { max }`; otherwise the
  byte cap's `TooManyBytes` stands, and on a tie the byte cap wins.
- The total is checked after every charge: exactly the budget passes, one
  byte more fails. The arithmetic is checked and fails closed on
  overflow.
- So at every check a seal holds at most the budget plus what the one
  node that crossed it took: its blocks and, for a file, the items of
  its extents, which are charged (above 256 KiB counted first) right
  after its blocks and before the next node. Those items are at most 448 bytes raw for each
  4 KiB block of the file on the fixtures (D1), about 11 % of its
  blocks, and its data is at most the room left (above).

The outcome is a `Failed` with the detail "makes the layer take more than
N bytes of disk as the seal charges it (the layer disk budget)". No port
error and no contract clause change: the in-memory adapter has no disk.
A `destroy` during a seal still ends it with `Stopped` (ADR-057 D4).

### D4. What the operator sees

`LinuxSandbox::layer_charge(&LayerRef) -> Option<u64>` returns a live
layer's charge as its seal counted it, `None` once it is released or for
a handle the adapter never issued.

### D5. Measured on the file systems ADR-057 sampled

The host test `seal_disk_budget_on_real_file_systems` runs on fixtures
that CI's `sandbox` legs make as root on the throwaway runner:
2 GiB sparse images, loop-mounted, made with `mkfs.ext4 -O ^fast_commit`
(ADR-049 refuses a root with fast commits), `mkfs.xfs -n parent=1`,
`mkfs.xfs -n parent=0`, `mkfs.btrfs`, `mkfs.btrfs --csum sha256`
(`btrfs-sha256`, the widest checksum) and the same mounted
`compress-force=zstd` (`btrfs-force`, which writes a file as many
extents); and `btrfs-frag`, `btrfs-sha256` on a 1,280 MiB image aged as
a long-lived host is: filled with 4 KiB files until ENOSPC (225,024 of
them, 1 MiB of the device left unallocated), then every other file
deleted, so its free space is 4 KiB holes. Each has a runner-owned directory for adapter roots. On each it seals
2,000-node samples, each as its own layer kept to the end (so xfs inode chunks are not reused):
1-byte, 2,048-, 4,095- and 4,097-byte files with 255-byte names; symlinks
with 60- and 1,000-byte targets and 255-byte names (xfs refuses a target
longer than 1,024 bytes with ENAMETOOLONG, so a seal of such a symlink
fails on xfs whatever the budget; the first run with 3,000 bytes did);
200 chains of 14
directories with 248-byte names down to a 1-byte file; 2,000 60-byte
files with 5-byte names; one 64 MiB file of `x`; and one 64 MiB file
from `/dev/urandom` (`random`), which compression cannot shrink, so
`btrfs-force` stores it as uncompressed extents with every checksum. For
every sample it prints the extents `filefrag` counts over its files and
the seal's time. For each it reads the used bytes before and after, after `sync -f` (`statfs` on ext4 and xfs; on
btrfs the sum of `disk_used` of data, metadata and system, raw), and
asserts the charge is at least the growth.

Measured on CI run 48007088641 (both legs Linux 7.0.0-1020-azure;
x86_64: mke2fs 1.47.2, xfsprogs 6.18.0, btrfs-progs 6.17.1; arm64:
mke2fs 1.47.0, xfsprogs 6.6.0, btrfs-progs 6.6.3, no `parent=1`). Each
cell is the charge over the used-bytes growth, then in brackets the
growth beyond `st_blocks` per node; where two figures stand, x86_64's
is first:

| Sample | ext4 | xfs `parent=1` | xfs `parent=0` | btrfs | btrfs `sha256` | btrfs `sha256` + `compress-force` |
|---|---|---|---|---|---|---|
| f1 | 1.943 / 1.945 (0) | 1.428 (507) | 1.759 (507) | 2.823 / 2.776 (−1,145 / −1,096) | 2.732 / 2.746 (−1,047 / −1,063) | 2.838 / 2.761 (−1,162 / −1,080) |
| f2048 | 1.943 / 1.945 (0) | 1.428 (507) | 1.759 (507) | 1.122 / 1.114 (3,322 / 3,371) | 1.112 / 1.104 (3,388 / 3,437) | 2.776 / 2.792 (−1,096 / −1,112) |
| f4095 | 1.943 / 1.945 (0) | 1.428 (507) | 1.759 (507) | 1.142 / 1.163 (3,191 / 3,060) | 1.137 / 1.144 (3,224 / 3,175) | 2.823 / 2.870 (−1,145 / −1,194) |
| f4097 | 1.508 / 1.509 (0) | 1.304 (507) | 1.428 (507) | 1.100 / 1.104 (3,208 / 3,175) | 1.102 / 1.094 (3,191 / 3,273) | 1.741 / 1.733 (−982 / −949) |
| l60 | 1.943 / 1.945 (0) | 1.759 (507) | 5.397 (507) | 3.061 / 3.079 (−1,374 / −1,391) | 3.061 / 3.042 (−1,374 / −1,358) | 3.079 / 3.098 (−1,391 / −1,407) |
| l1000 | 1.943 / 1.945 (0) | 1.428 (507) | 1.759 (507) | 1.776 / 1.783 (589 / 572) | 1.776 (589) | 1.783 (572) |
| chains | 2.025 / 2.024 (0) | 1.846 (523) | 1.846 (523) | 1.767 / 1.736 (2,204 / 2,248) | 1.736 / 1.774 (2,248 / 2,193) | 1.736 / 1.782 (2,248 / 2,183) |
| short | 2.026 (0) | 1.801 (507) | 1.801 (507) | 6.960 / 7.258 (−2,897 / −2,946) | 7.363 / 7.156 (−2,962 / −2,929) | 7.698 / 7.816 (−3,011 / −3,028) |
| big | 1.031 (0) | 1.031 (0) | 1.031 (0) | 1.029 (54,613) | 1.015 (360,448) | 29.339 (−21,583,189) |
| random | 1.031 (0) | 1.031 (0) | 1.031 (0) | 1.029 (43,690) | 1.016 (349,525) | 1.015 (371,370) |

Every charge covered its growth, so the rule of D1 stands. The tightest
cells are on btrfs: small files whose data `st_blocks` counts once while
the default metadata profile writes their items twice, up to 3,437 bytes
a node beyond `st_blocks` (sha256, 2,048-byte files), which the fixed
4,096 covers with 19 % to spare (a ratio of 1.094 over the tightest
sample); and the 64 MiB files under sha256, whose 1,048,576 bytes of
checksums beyond `st_blocks` (32 bytes per block, twice) the checksum
share of 2,097,152 bytes covers at a ratio of 1.015. At the earlier 1/250
(268,436 bytes) or at 1/128 (524,288) that file would have been charged
less than it took: 1/128 is the widest checksum logical, not raw.
Under `compress-force` the `x` file was written as 512 compressed
extents of 128 KiB and took 2,359,296 bytes, its `st_blocks` the
uncompressed size; the random one, which zstd cannot shrink, took
1,114,112 bytes beyond `st_blocks`, 65,536 more than on `btrfs-sha256`
for the items of its extents (`filefrag` merges them into 1), and was
charged 995,328 bytes more than that. Every other 64 MiB file was 1
extent. Negative cells are btrfs inline and compressed files and
symlinks, whose `st_blocks` exceeds what they take. The run before the
review (47984519721) measured the four first fixtures with the 1/250
share; the first run (47980667206) failed on symlink targets of 3,000
bytes (above).

The table predates the extent charge. Run 48014923295, with it, charged
every cell above the same except two: `btrfs-force`'s `big`, whose 512
compressed extents FIEMAP counts one by one, 261,632 bytes more (29.046
/ 29.864), and ext4's, which moved by one to three directory blocks
(4,224 bytes charged each) up or down between the runs. `btrfs-frag`, before the extent
charge (run 48012244543) and with it (run 48014923295), the charge over
the used-bytes growth, x86_64 first:

| Sample | extents | without the extent charge | with it |
|---|---|---|---|
| f1 | 2,000 | 2.660 / 2.688 | 2.717 / 2.702 |
| f2048 | 2,000 | 1.124 / 1.122 | 1.119 / 1.114 |
| f4095 | 2,000 | 1.182 / 1.160 | 1.190 / 1.179 |
| f4097 | 4,000 | 1.115 / 1.120 | 1.188 / 1.197 |
| l60 | 0 | 3.024 / 3.042 | 3.024 / 3.079 |
| l1000 | 0 | 1.789 / 1.764 | 1.776 / 1.795 |
| chains | 200 | 1.919 / 1.901 | 1.919 / 1.928 |
| short | 2,000 | 8.760 / 8.611 | 9.073 / 8.760 |
| big | 16,384 | **0.971 / 0.971** | 1.087 / 1.090 |
| random | 16,384 | **0.968 / 0.970** | 1.089 / 1.090 |

Without the extent charge the 64 MiB files took 2.05 to 2.28 MB more
than their charge on both legs, and the sweep failed; with it every cell is
covered, the tightest at 1.087. Every 4,097-byte file there is two
extents, where every other fixture has one. A seal of the 64 MiB file
took 0.88 to 1.02 s on `btrfs-frag` against 0.32 to 0.76 s uncompressed
on the other btrfs fixtures, and of the 2,000 files of 4,097 bytes,
each asked for its extents, 0.32 to 0.35 s on ext4 against 0.16 to 0.18
s for the 2,000 files of 4,095 bytes, which are not and hold half the
data (run 48014923295; one run per leg on shared runners, so these
bound the cost rather than measure it).

Run 48108528854 charges a file of up to 256 KiB the most extents its
blocks can form (D1). Of the samples only the 4,097-byte files change:
each is charged 512 more for its second block on every fixture, also
where it is one extent, so the cell rose on ext4 to 1.568 / 1.568, on
xfs `parent=1` to 1.382, on xfs `parent=0` to 1.485 / 1.485, on btrfs
to 1.152 / 1.147, on `btrfs-sha256` to 1.136 / 1.140 and on
`btrfs-force` to 1.787 / 1.775; on `btrfs-frag`, where FIEMAP counted
the two extents before, the charge is the same (1.160 / 1.165, the used
bytes differ between runs). The 64 MiB files are still asked, and
`btrfs-frag`'s are covered at 1.089 / 1.086 (`big`) and 1.086 / 1.086
(`random`); the tightest cell of the run is 1.014, `btrfs-force`'s
`random` on arm64. The 2,000 files of 4,097 bytes now seal in 271 and
187 ms on ext4 against 234 and 153 ms for those of 4,095 bytes.

Then AC 2 of #208: the 1-byte-file sample (2,001 nodes, 552,000 counted
bytes, under every cap of ADR-057 D1) is sealed by an adapter whose
budget is half its charge on that file system: refused, nothing left in
the layer directory, and `layer-1` unknown to a later `create`.

## Consequences

- **Disk.** The disk sealed layers take is at most the number of layers
  kept at once times the budget, plus one node's blocks per seal in
  progress. A total over all layers of an adapter is not bounded here:
  that is the planned follow-up #232, a runner-wide budget over the
  layers the adapter keeps at once. ADR-073 bounds the total.
- **What the budget does not cover** (carried over from ADR-057's
  not-measured list, and not measured here): file systems, block sizes
  and mkfs options outside the seven fixtures (64 KiB blocks charge more,
  D2; ext4's `inline_data`, other xfs inode sizes, btrfs node sizes and
  profiles: a RAID1 data profile writes data twice, which the checksum
  share does not cover, and RAID1C3 or RAID1C4 metadata keeps more
  copies than D1's share counts); security labels and default ACLs (the
  hosted runners label no file, so the fixtures carry none; ADR-057's
  samples carried a 36-byte SELinux label); a directory of 1,000,000
  entries, which no sample reached; extents that FIEMAP maps as one and
  that average less than 32 KiB, which only the 1/64 of the checksum
  share pays for (D1: btrfs keeps extents apart that lie next to each
  other on the device; compression writes them as 128 KiB pieces, and a
  file that the kernel writes back in parts during its copy is split at
  what one write-back takes, reasoned, not run); a file system without
  FIEMAP (tmpfs, whose `st_blocks` shows the pages it takes; ZFS, not
  measured), whose files above 256 KiB are charged no extents (those up
  to it get the most their blocks can form, as everywhere); and space a file system
  reserves ahead or frees later in the background. The charge reads what
  the file system reports per node, so a layout the kernel chooses is
  seen as far as `st_blocks` and FIEMAP show it; what they do not show
  is the fixed charge's to cover, and D5 is where that was measured.
- **ext4 inodes.** The charge is bytes; ext4's inodes are fixed at mkfs
  time, and a layer still takes a free inode per node, as ADR-057 notes.
- **Cal.diy.** `replica-acceptance` run 48007088739 charged its one layer
  5,513,043,072 bytes on x86_64 (299,006 nodes, 3,278,224,334 counted
  bytes) and 5,469,637,504 on arm64 (299,004 nodes, 3,236,137,230
  counted), 1.68 and 1.69 times its counted bytes, 43 % and 42 % of the
  default budget and below every upper estimate of D2. With the 1/250
  share (run 47980667226) it was 5,399,900,817 and 5,357,641,994. With
  the extent charge (run 48014923294) it is 5,513,047,552 and
  5,469,674,880, 4,480 and 37,376 bytes more: a few dozen extents past a
  file's first on the runners' ext4, whose directories also differ by a
  block between runs (D5). With the most extents for files of up to
  256 KiB (D1; run 48108528867) it is 5,635,473,920 and 5,592,099,712,
  43.7 % and 43.4 % of the default budget: 122,424,320 and 122,452,480
  bytes of the extents those files could form and did not (the runners'
  FIEMAP counted none past a first among them), and the 10,752 and 9,728
  bytes of the larger files' extents. Documenso's layer (ADR-068), on the
  same rule: 3,103,243,520 and 3,051,832,704, 24.1 % and 23.7 %.
- **Time.** One `lstat` per node more, about 1.3 million at the cap.
  `seal_beyond_the_export_cap` (200,001 files) took 4,763 ms on x86_64
  and 6,501 ms on arm64 here against 3,818 and 5,654 ms on main's run
  47953359808, and Cal.diy's seal 24.8 s and 19.3 s against 25.2 s and
  18.3 s on run 47965361491; each pair ran on different runner
  instances, so these bound the cost rather than measure it. The extent
  count adds a write-back and its wait to every file of more than one
  block: Cal.diy's seal took 40.3 s (x86_64) and 33.5 s (arm64) with it
  (run 48014923294) against 23.6 s and 18.3 s without it (run
  48012238597), 1.7 and 1.8 times, on different runner instances too.
  With the count only above 256 KiB (D1) it took 24.6 s and 23.3 s (run
  48108528867). The runners' disks hide most of the wait; the
  development host does not (Linux 7.3, btrfs `compress=zstd:1` over
  dm-crypt on NVMe, other sessions writing to it). There a tree of
  Cal.diy's file-size distribution at a quarter of its size (67,224
  files, 966,983,724 bytes, the classes of D1's table; a full-size one
  did not fit the memory the host's build slice had left for its tmpfs)
  was sealed from a tmpfs, as a pod's workspace is, into the btrfs by
  `copy_tree` and the closing `syncfs` of a release build, the old rule
  and the new one in turn: the old one took 11.3, 13.7, 16.6, 18.9,
  24.5 and 196.1 s, the new one 8.2, 8.4, 9.0, 9.9, 11.1, 11.9 and 20.7 s.
  The 196.1 s is about 14 ms for each of the quarter's 13,466 files of
  more than one block, the per-file wait review run 3 measured. At full
  size the old rule's runs come to 45 s to 13 min of a frozen pod and
  the new one's to 33 to 83 s (derived, four times the quarter).
  The wait per file follows what else the disk is doing, so the old
  rule's seal time did, and the new one's spread is the copy's own. The
  copy's data must reach the disk before the layer is used anyway
  (ADR-046 D6's `syncfs` at the end of a seal); the count of a file
  above 256 KiB moves that file's share of it earlier.
- **Destroy.** A `destroy` during a seal still stops it at the next
  look (ADR-057 D4), and the seal looks at the flag before each count
  as well. One wait has no look inside it: the write-back of a file over
  256 KiB whose count had begun, which takes what of that file is still
  dirty over the device's write rate. That is at most what the kernel
  lets the runner keep dirty (`vm.dirty_ratio`, 20 by default, of the
  memory it may dirty, or of its cgroup's limit under cgroup write-back).
  On the development host (NVMe under dm-crypt, in a cgroup limited to
  12 GiB) files of 2 and 6 GiB left the host with 44 and 132 MB dirty or
  in write-back, and the count waited 0.04 and 0.08 s. A runner allowed
  gigabytes of dirty data on a volume that writes 125 MB/s would wait
  tens of seconds (derived, not measured). Files up to 256 KiB, 97 % of
  Cal.diy's files of more than one block, are not asked and add no wait.
- **Security.** The meter is new code on the runner's side of the
  boundary. It uses `lstat` (no follow) inside the private 0700 layer
  directory, as `materialize`'s path-based writes do (ADR-010 D3), and
  opens a file it wrote again with `openat2` beneath the layer directory
  (no symlink followed) for `fstat` and FIEMAP; it adds no dependency
  and one `unsafe` block, the `ioctl` of `boneli_sys::fs::extent_count`
  in `boneli-sys`, and sees only block and extent counts: every name
  still goes through the walk of ADR-042 D5.
- Tests (in every `cargo test`): `default_layer_disk_budget` pins
  12,884,901,888, 4,096, 32, 512, 4,096 and 262,144;
  `disk_charge_arithmetic` the worked values, the extent charge and
  `most_extents`; `disk_meter_refuses_on_overflow`
  sums near 2^64, an extent count included;
  `disk_budget_inclusive` a charge equal to the budget and one byte less;
  `disk_budget_below_one_node` budgets 0 and 4,095 (refused at the layer
  directory) and 4,096 and 8,191 (at the first directory), with nothing
  created;
  `disk_budget_limits_the_data_copy` a sparse 1 GiB file under a 1 MiB
  budget; `byte_cap_and_disk_room_precedence` the three orders of limit
  and room; `disk_charge_counts_every_node_once` the charge against a
  recomputation by `lstat` and FIEMAP of every node;
  `disk_charge_counts_extents_past_one_block` that exactly the files
  whose blocks take more than 256 KiB are asked for their extents (a file
  of exactly 256 KiB is not) and that the charge is never below one by
  FIEMAP for every file; `most_extents_covers_fiemap` the bound against
  FIEMAP on files placed apart block by block (D1);
  `extent_count_looks_at_the_stop_flag` that a set flag stops the seal
  before the count of a file over 256 KiB, with no FIEMAP asked;
  `disk_budget_holds_across_paths` one budget over two paths; and
  `boneli-sys`'s `extent_count_writes_back_and_counts` the FIEMAP count
  (none for an empty file, one for 8 KiB just written, no longer delayed
  after it, two around a hole), which CI requires to run. Six hand-applied mutants (no check before a
  node is created, a copy past the room, no directory charges, `>=` for
  `>`, a fixed charge of 0, no checksum share) are all caught (the fixed
  charge of 0 already by the tests' build: their budgets underflow); the
  directory mutant survived the sum check alone on the dev host's btrfs
  (a btrfs directory shows no blocks), so the test also compares the charged nodes by name,
  each once. Four more for the extent charge (every file asked, files of
  one block asked, the first extent charged, FIEMAP without
  `FIEMAP_FLAG_SYNC`) are caught by the unit tests on the dev host's
  btrfs; a fifth, no extent charge at all, is what run 48012244543 ran,
  and D5's `btrfs-frag` cells caught it. Four for the threshold rule are
  caught by the unit tests: no look at the stop flag before the count,
  `<` for `<=` at 256 KiB, `most_extents` rounded down, and files up to
  256 KiB charged no extents. Host tests:
  `seal_over_disk_budget_leaves_no_layer` on the host's own file system,
  and D5's test on the fixtures.

## Alternatives considered

- **A `statfs` used-blocks delta of the root's file system before and
  after the seal.** It sees every other writer on that file system (other
  seals, the image store, the host), so it cannot be attributed to one
  layer, and it arrives only after the whole tree is on disk, which the
  caller's `workspace_bytes` leaves unbounded.
- **Project quotas or btrfs qgroups.** They need privileges the rootless
  runner lacks (ADR-007 D1).
- **A fixed-size loop file system per layer.** It needs mount privilege
  on the host.
- **A `SandboxSpec` limit, or one derived from `workspace_bytes`.** Both
  are the caller's, and from #14 on an agent's (D2).
- **A re-walk of the layer after the seal.** The disk the seal takes while
  it runs stays unbounded until the re-walk refuses it.
- **Per-file-system charges** (a constant per type and detection of the
  type, to over-charge ext4 less). More code on the boundary and a
  detection that can be wrong (stacked and network file systems,
  ADR-049), for a smaller over-charge of a budget that has headroom.
