# ADR-063: A disk budget for sealed layers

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
- The node's blocks, `b` = `st_blocks` × 512, read with `lstat` once the
  node is complete, plus `div_ceil(b, 250)` (`DATA_CHECKSUM_DIVISOR`) for
  btrfs's data checksums. crc32c stores 4 bytes per 4,096-byte block,
  0.098 % logical and 0.195 % raw with DUP metadata; 1/250 = 0.4 % is
  ADR-057's raw `k`, twice the derived figure. It covers the checksum
  items of large files, which grow with size and so cannot come out of
  the fixed 4,096.

The layer directory, which `seal` creates before the copy starts, is
charged its 4,096 first, before any node is copied.

So a node costs `b + div_ceil(b, 250) + 4,096`: 4,096 for an empty file
or a btrfs directory, 8,209 for a 1-byte file on 4 KiB blocks, 12,321 for
a 4,097-byte one. One formula for every file system: it over-charges
ext4 (no hidden share) by 4,096 a node, which is the price of not
telling file systems apart (Alternatives).

When a node is complete:

- A file when it is written, its mode set and its descriptor closed
  (closing first lets xfs free speculative preallocation past the end of
  the file; reasoned, not run). A symlink when it is created.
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
every node at the sweep's worst per-node figure of ADR-057 (`st_blocks`
beyond the count: ext4 4,091, xfs `parent=1` 8,213, xfs `parent=0`
4,117, btrfs 3,810) plus 4,096 and the checksum share:

- **Cal.diy, measured** (ADR-057: 299,006 nodes, 3,278,224,334 counted
  bytes): ext4 5,744,491,294; xfs `parent=1` 6,981,924,037; xfs
  `parent=0` 5,752,296,547; btrfs 5,660,134,525 (derived). The real tree
  has short names, so its real charge is lower; this PR's acceptance
  runs measured it (Consequences).
- **Twenty (#205), estimated** (ADR-057: ≈ 346,000 nodes). Its bytes are
  estimated nowhere, so this **assumes** Cal.diy's 10,964 counted bytes
  per node, 3,793,454,377 in all. On xfs `parent=1` that is
  8,079,254,987 (derived).
- **A hostile install at Cal.diy's own prepare limits**
  (`workspace_bytes` 6 GiB, so a byte cap of 6,701,450,944, and 1,000,000
  nodes): the largest charge the caps admit is btrfs 14,650,496,748;
  ext4 14,932,620,748; xfs `parent=0` 14,958,724,748; xfs `parent=1`
  19,071,108,748 (derived).

The window:

- Lower bound: 1.5 × Twenty's xfs `parent=1` estimate =
  12,118,882,481. The 1.5 is headroom on an estimate ADR-057 calls a
  lower bound, made with assumed bytes.
- Upper bound: the smallest hostile maximum, 14,650,496,748. A budget at
  or above it would bound nothing at the limits the first replica uses.
- 12 GiB is the smallest whole GiB inside the window. It leaves Cal.diy
  1.85× (xfs `parent=1`) to 2.28× (btrfs) under its upper estimates and
  Twenty 1.59×.

What breaks at another value:

- 8 GiB (8,589,934,592) is only 1.06 × Twenty's estimate, so #205 could
  fail closed on xfs with long names.
- 14 GiB (15,032,385,536) and 16 GiB (17,179,869,184) are above the
  hostile maximum on ext4, xfs `parent=0` and btrfs at Cal.diy's limits,
  so they bind only at larger `workspace_bytes`.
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
- So at every check a seal holds at most the budget plus the blocks of
  the one node that crossed it.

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
`mkfs.xfs -n parent=0` and `mkfs.btrfs`, each with a runner-owned
directory for adapter roots. On each it seals 2,000-node samples, each
as its own layer kept to the end (so xfs inode chunks are not reused):
1-byte, 2,048-, 4,095- and 4,097-byte files with 255-byte names; symlinks
with 60- and 1,000-byte targets and 255-byte names (xfs refuses a target
longer than 1,024 bytes with ENAMETOOLONG, so a seal of such a symlink
fails on xfs whatever the budget; the first run with 3,000 bytes did);
200 chains of 14
directories with 248-byte names down to a 1-byte file; 2,000 60-byte
files with 5-byte names; and one 64 MiB file. For each it reads the used
bytes before and after, after `sync -f` (`statfs` on ext4 and xfs; on
btrfs the sum of `disk_used` of data, metadata and system, raw), and
asserts the charge is at least the growth.

Measured on CI run 47983346465 (x86_64: Linux 7.0.0-1018-aws, mke2fs
1.47.2, xfsprogs 6.18.0, btrfs-progs 6.17.1; arm64: Linux 7.0.0-1020-azure,
mke2fs 1.47.0, xfsprogs 6.6.0, btrfs-progs 6.6.3, no `parent=1`). Each
cell is the charge over the used-bytes growth, then in brackets the
growth beyond `st_blocks` per node; ext4 (but for `short`) and xfs gave
the same figures on both legs, btrfs the x86_64 one first and arm64's
second:

| Sample | ext4 | xfs `parent=1` | xfs `parent=0` | btrfs |
|---|---|---|---|---|
| f1 | 1.917 (0) | 1.402 (507) | 1.735 (507) | 2.785 / 2.724 (−1,145 / −1,080) |
| f2048 | 1.917 (0) | 1.402 (507) | 1.735 (507) | 1.090 / 1.102 (3,437 / 3,355) |
| f4095 | 1.917 (0) | 1.402 (507) | 1.735 (507) | 1.139 / 1.132 (3,109 / 3,158) |
| f4097 | 1.482 (0) | 1.278 (507) | 1.402 (507) | 1.081 / 1.082 (3,208 / 3,191) |
| l60 | 1.917 (0) | 1.735 (507) | 5.387 (507) | 3.057 / 3.002 (−1,407 / −1,358) |
| l1000 | 1.917 (0) | 1.402 (507) | 1.735 (507) | 1.759 / 1.759 (572 / 572) |
| chains | 1.998 (0) | 1.822 (523) | 1.822 (523) | 1.689 / 1.718 (2,314 / 2,270) |
| short | 1.998 / 1.999 (0) | 1.776 (507) | 1.776 (507) | 6.962 / 7.265 (−2,913 / −2,962) |
| big | 1.004 (0) | 1.004 (0) | 1.004 (0) | 1.002 / 1.002 (54,613) |

Every charge covered its growth, so the rule of D1 stands. The tightest
cells are on btrfs: small files whose data `st_blocks` counts once while
the default metadata profile writes their items twice, up to 3,437 bytes
a node beyond `st_blocks`, which the fixed 4,096 covers with 19 % to
spare (a ratio of 1.090 over the whole sample); and the 64 MiB file,
whose 163,840 bytes of checksums and extent items beyond `st_blocks` the
checksum share (268,436 bytes) covers at a ratio of 1.002. Negative
cells are btrfs inline files and symlinks, whose `st_blocks` exceeds
what they take. The first run (47980667206) measured the same figures on
ext4 and up to `l60` on both xfs fixtures, then failed on the 3,000-byte
targets (above).

Then AC 2 of #208: the 1-byte-file sample (2,001 nodes, 552,000 counted
bytes, under every cap of ADR-057 D1) is sealed by an adapter whose
budget is half its charge on that file system: refused, nothing left in
the layer directory, and `layer-1` unknown to a later `create`.

## Consequences

- **Disk.** The disk sealed layers take is at most the number of layers
  kept at once times the budget, plus one node's blocks per seal in
  progress. A total over all layers of an adapter is not bounded here:
  that is the planned follow-up #232, a runner-wide budget over the
  layers the adapter keeps at once.
- **What the budget does not cover** (carried over from ADR-057's
  not-measured list, and not measured here): file systems, block sizes
  and mkfs options outside the four fixtures (64 KiB blocks charge more,
  D2; ext4's `inline_data`, other xfs inode sizes, btrfs node sizes and
  profiles: a RAID1 data profile writes data twice, which the checksum
  share does not cover); security labels and default ACLs (the hosted
  runners label no file, so the fixtures carry none; ADR-057's samples
  carried a 36-byte SELinux label); a directory of 1,000,000 entries,
  which no sample reached; and space a file system reserves ahead or
  frees later in the background. The charge reads what the file system
  reports per node, so a layout the kernel chooses is seen as far as
  `st_blocks` shows it; what it does not show is the fixed charge's to
  cover, and D5 is where that was measured.
- **ext4 inodes.** The charge is bytes; ext4's inodes are fixed at mkfs
  time, and a layer still takes a free inode per node, as ADR-057 notes.
- **Cal.diy.** `replica-acceptance` run 47980667226 charged its one layer
  5,399,900,817 bytes on x86_64 and 5,357,641,994 on arm64, 1.65 and
  1.63 times its 3,278,224,334 counted bytes, 42 % of the default budget
  and below every upper estimate of D2.
- **Time.** One `lstat` per node more, about 1.3 million at the cap.
  `seal_beyond_the_export_cap` (200,001 files) took 4,763 ms on x86_64
  and 6,501 ms on arm64 here against 3,818 and 5,654 ms on main's run
  47953359808, and Cal.diy's seal 24.8 s and 19.3 s against 25.2 s and
  18.3 s on run 47965361491; each pair ran on different runner
  instances, so these bound the cost rather than measure it.
- **Security.** The meter is new code on the runner's side of the
  boundary. It uses `lstat` (no follow) inside the private 0700 layer
  directory, as `materialize`'s path-based writes do (ADR-010 D3), adds
  no `unsafe` and no dependency, and sees only block counts: every name
  still goes through the walk of ADR-042 D5.
- Tests (in every `cargo test`): `default_layer_disk_budget` pins
  12,884,901,888, 4,096 and 250; `disk_charge_arithmetic` the worked
  values; `disk_meter_refuses_on_overflow` sums near 2^64;
  `disk_budget_inclusive` a charge equal to the budget and one byte less;
  `disk_budget_below_one_node` budgets 0 and 4,095 (refused at the layer
  directory) and 4,096 and 8,191 (at the first directory), with nothing
  created;
  `disk_budget_limits_the_data_copy` a sparse 1 GiB file under a 1 MiB
  budget; `byte_cap_and_disk_room_precedence` the three orders of limit
  and room; `disk_charge_counts_every_node_once` the charge against a
  recomputation by `lstat` of every node; `disk_budget_holds_across_paths`
  one budget over two paths. Six hand-applied mutants (no check before a
  node is created, a copy past the room, no directory charges, `>=` for
  `>`, a fixed charge of 0, no checksum share) are all caught (the fixed
  charge of 0 already by the tests' build: their budgets underflow); the
  directory mutant survived the sum check alone on the dev host's btrfs
  (a btrfs directory shows no blocks), so the test also compares the charged nodes by name,
  each once. Host tests: `seal_over_disk_budget_leaves_no_layer`
  on the host's own file system, and D5's test on the fixtures.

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
