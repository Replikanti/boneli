# ADR-057: Seal caps for dependency layers

- Status: accepted
- Date: 2026-12-03

Part 1 of #13 (replica configurations). Amends ADR-042 D5 (the caps) and
D6 (the seal walks "under the caps of D5") for `seal` only: a seal walks
with caps of its own, `Caps::for_seal`, and stops at a `destroy` of its
pod (D4). The export and `copy_out` keep the caps of ADR-042 D5
unchanged. ADR-042 stays accepted for everything else.

## Context

`seal` copies directories of a `Prepare` pod into a dependency layer that
later pods mount read-only (ADR-042 D6). Until now it walked under the
export's caps (`Caps::for_workspace`, ADR-042 D5): 200,000 nodes (files,
symlinks and the directories they imply), 400,000 names and
`workspace_bytes + 51,800,000` bytes. The 200,000 is the workspace
format's cap (`DEFAULT_MAX_NODES`), derived in ADR-010 D2 from the
candidate *repositories*: about 3.6 times the largest checkout, 55,025
nodes. ADR-010 D2 already expected that "a workspace that carries
`node_modules` may exceed it".

A dependency tree is what #13 seals, and it is larger than a checkout.
The plan of #13 estimated the `node_modules` of the first repositories:

| Repository | `node_modules` nodes (**estimated**) |
| --- | --- |
| Cal.diy (the first replica) | ≈ 277,000 |
| Twenty | ≈ 346,000 |
| Documenso | ≈ 135,000-140,000 |

These are **estimates, not measurements**: no install was run. For each
lockfile entry of the Linux x64 glibc install set, the plan took
`dist.fileCount` and `dist.unpackedSize` from the npm registry's
metadata, scaled entries without metadata in proportionally, and added
directories at 0.054-0.105 per file, a ratio measured on 80 sampled
tarballs per repository. Where a lockfile has one entry per resolution
the result is a lower bound. Part 4 of #13 seals Cal.diy's tree for real
and prints its node count and bytes; that measurement settles this ADR.

**Measured** in part 4 (`replica::cal_diy` in the `replica-acceptance`
workflow, ADR-058 D10; Cal.diy at commit `ae027bb7`, its `node_modules`
after the install, Prisma's engines and its generated client stub):

| Leg | Runs (attempts), 2026-12-04 to 2026-12-07 | Nodes (files and symlinks) | Bytes |
| --- | --- | --- | --- |
| x86_64 | 47301699759, 47305022663 (2), 47881533000 (2), 47897194391 (3) | 299,006 (269,260) | 3,278,224,334 |
| arm64 | the same 8 runs | 299,004 (269,258) | 3,236,137,230 |
| dev host, x86_64 | 1 (2026-12-04) | 298,995 | 3,278,197,500 |

Every run of a leg sealed the same count. The estimate, ≈ 277,000, was
7.4 % low, as a lower bound should be. Against the caps of D1: 29.9 % of
the 1,000,000 nodes and 48.9 % of the 6,701,450,944 bytes a 6 GiB
workspace allows; the bytes left for paths and link targets beyond the
file data are not printed apart.

Under the export's caps the seal of the first replica fails with
`TooManyNodes { max: 200000 }`, so the cap blocks #13.

What the caps must still do: a `Prepare` pod runs an install, so a
hostile package (or, from #14 on, an agent-proposed configuration) can
shape the tree being sealed. The seal runs as the runner user and writes
onto the host's disk, so every walk must stay bounded in nodes, names,
bytes, path length and descriptors, and fail closed past a bound, exactly
as ADR-042 D5 requires.

## Decision

### D1. The seal has caps of its own

`Caps::for_seal(workspace_bytes)` in `crates/boneli-sandbox-linux/src/tree.rs`:

- **Nodes: 1,000,000** (`MAX_SEAL_NODES`), counted as ADR-042 D5 counts
  them and over all paths of one seal, as one budget (ADR-042 D6).
  - It is 3.6 times Cal.diy's estimate of ≈ 277,000 and 2.9 times
    Twenty's ≈ 346,000, the largest estimate. 3.6 is the headroom ADR-010
    D2 gave the format over the largest checkout; here it also covers
    that the estimates are lower bounds and that a prepare step adds
    generated files to the tree (Prisma's engines and client for
    Cal.diy) that the registry metadata does not count.
  - What breaks at another value: 500,000 is 1.4 times the largest
    estimate, too little for a lower bound that generated files grow; a
    tree of that size would fail closed in Part 4 and reopen this
    decision. 2,000,000 or more doubles the costs below (disk, memory,
    the walk's time) for no tree we know of.
- **Names: 2,000,000**, twice the node cap, for ADR-042 D5's reason: every
  name the walk sees costs an open and an `fstat`, skipped or not. A tree
  at the node cap may hold as many names again that git would skip
  (FIFOs, sockets, devices, empty directories); an install makes none of
  those in numbers.
  - The pod's tmpfs bounds the names too: it is mounted with
    `nr_inodes = workspace_inodes` (`pod.rs`, `mounts`), and tmpfs
    charges an inode for every name, a hardlink's included (the kernel's
    `shmem_link` reserves one). **Measured** on the development host
    (Linux 7.3), a tmpfs with `nr_inodes=10` under `unshare -Urm`: one
    file, then `ln` in a loop, and the 8th link fails with `ENOSPC` with
    10 of 10 inodes used. Not run on the 6.1 floor. So a walk sees fewer
    names than the pod's `workspace_inodes`, and both caps here bind only
    for a pod whose `workspace_inodes` is above them.
  - The caps are still the runner's own: `workspace_inodes` comes from
    the caller, from #14 on from an agent-proposed configuration, and
    `SandboxSpec::check` asks only that it is not zero, so without the
    caps the nodes, bytes and memory per seal, and the disk that grows
    with them (Consequences), would be whatever the caller grants.
  - ADR-042 D5 gives the opposite premise for its name cap (hardlinks of
    one FIFO as one inode and any number of names). On the pod's tmpfs it
    does not hold; this ADR amends D5 for the seal, and its caps stand
    for the reason above.
- **Bytes: `workspace_bytes + 259,000,000`** (`SEAL_METADATA_BUDGET`):
  1,000,000 × 259, where 259 is the 17 bytes of an entry's kind and two
  lengths plus 242. The budget is over the whole seal, so what must fit
  is the *average* path plus link target per node, not the longest one.
  - 242 is the longest path of the largest measured checkout (ADR-010
    D2). It is not measured on a `node_modules` tree; there the average
    path of a hoisted install (`node_modules/<scope>/<package>/<file>`)
    is expected well below it, an assumption Part 4 checks with the
    seal's printed bytes. A tree whose average is above it fails closed
    with `TooManyBytes`, naming the cap.
  - `workspace_bytes`, the tmpfs's size, bounds the file data a real
    tree holds; the 259,000,000 bound the paths and link targets, which
    the tmpfs size does not. Without them a hostile tree at the node cap
    reaches 1,000,000 × (17 + 4,096 + 4,095) = 8,208,000,000 bytes, as
    ADR-042 D5 counts it. A sparse file reads as zeros of its full size,
    so the byte cap, not the tmpfs, is what bounds the copy.
- Path length (4,095 bytes) and descriptors (at most 34 directories) stay
  as in ADR-042 D5: they do not depend on the node count.

`Caps::for_seal` returns `None` when the byte sum passes 2^64, as
`for_workspace` does.

### D2. Only a `Prepare` pod gets them, only `seal` uses them

`create` computes the seal's caps for a `Prepare` pod only, next to the
export's (`ReadCaps { export, seal }` in `pod.rs`), and refuses a
`Prepare` pod whose `workspace_bytes` leaves no room for the seal's byte
sum. An `Agent` or `Verify` pod has no seal caps, so its `create` is
exactly as before, and `seal` refuses every pod that is not a `Prepare`
pod before it looks at caps (ADR-042, invariant 6).

### D3. The export and `copy_out` keep the format's caps

- **The export's output is a workspace.** It is decoded by the git
  adapter under the format's cap (`Workspace::decode`, 200,000 nodes,
  ADR-010 D2) and written onto the host by `materialize`; a larger export
  would be refused there anyway. A sealed layer is never decoded: it is
  mounted.
- **Dependencies never reach an export.** A layer is a mount point in
  every pod that mounts it, and the export skips mount points (ADR-042
  D5), so the agent's and the verifier's workspaces stay checkout-sized.
- **The export is held in the runner's memory**, reserved at its byte cap
  and one byte more (ADR-042 D5). The seal's budget would add
  259,000,000 − 51,800,000 = 207,200,000 bytes to every export's
  reservation, for trees an export never holds.
- `copy_out` reads one file with `workspace_bytes` as its cap and walks
  no directory; it is unchanged.

### D4. A destroy stops the seal's walk

`destroy` sets the pod's `destroying` flag, kills the pod and then waits
for the pod's lock (ADR-042 D5), which the seal holds for its whole walk;
killing the pod does not end the walk, which holds the tmpfs's root open.
At five times the nodes that wait would grow to the seal's full time
(Consequences, Time), and a runner that destroys a `Prepare` pod at its
run deadline, or drops the adapter, would wait with it.

- The seal's walk (`copy_tree`) is handed the pod's flag and looks at it
  before every name it opens, in its listing and in its walk, and before
  every chunk of a file it copies (`COPY_CHUNK`, 65,536 bytes, the
  export's read chunk: a file costs one copy call per chunk instead of
  one in all, 640 for a file of 40 MiB). Once it is set, the copy fails
  with `Stopped` at that name.
- The outcome is the port's existing one for an operation a destroy
  overtakes: `Failed`, "the sandbox was destroyed while the operation
  ran", as an exec gets (`operate_then`). The seal then removes its
  partial layer directory and adds no layer, as after any failed walk
  (ADR-042 D6). No port error and no contract clause change: the
  in-memory adapter seals in memory under its one lock, so a destroy
  there comes before or after a seal, never during one.
- What a destroy still waits for, after it set the flag: at most one of
  the open and `fstat` of one name, the copy of one chunk, the re-open of
  a directory through at most 63 components (ADR-042 D5), the
  `getdents64` read of one directory's names, or the sort of those names
  into git tree order; then the thaw and the checks of ADR-042 D8. No
  look splits the read or the sort; the per-name opens between them are
  looked at, so a flag lands in one of the two, and the wait is the
  longer one, not their sum. The sort is the longer one for long names.
  ADR-064 D1 adds one item: the write-back of one file whose blocks take
  more than 256 KiB, which its extent count waits for after the file's
  last chunk; the flag is looked at before it, not during it.
- The sort compares two names' common length as one slice, a `memcmp`,
  and then at most three bytes one at a time (`Child::tree_order`). It
  first compared the keys byte by byte through a chained iterator, and
  names that share a long prefix made every comparison a walk over it:
  one directory of 255-byte names sharing a 248-byte prefix, which a
  `Prepare` install can create, sorted for seconds with no look at the
  flag. The order is unchanged: `tree_order_equals_the_reference_on_every_pair`
  and `sort_tree_equals_the_reference_sort` compare it with the old key
  on names that meet at every byte value after shared prefixes of up to
  254 bytes, names that are prefixes of others, names at the 255-byte
  limit and every kind, and `tree_order_cost_is_bounded` counts at most
  three bytes compared one at a time per comparison (counted, not timed).
- **Measured** on the development host (Linux 7.3, release build of the
  walk's `Child` and both comparators, under a 300 % CPU quota shared
  with another test run, three runs each): a directory on a private
  tmpfs of 917,569 names of 255 bytes sharing a 248-byte prefix (asked
  for 1,000,000 with `nr_inodes` 1,000,010; the tmpfs charges each
  file's security label to the same budget) took 569-709 ms to read
  (`std::fs::read_dir`, the same `getdents64` loop), and its names, in
  the order the read gave them, 5,648-5,666 ms to sort with the old key
  and 996-1,014 ms with `tree_order`; the same names shuffled 5,336-5,411
  ms and 1,075-1,103 ms. 2,000,000 such names, the name cap, generated
  and shuffled in memory, took 12,520-12,545 ms with the old key and
  2,643-2,646 ms with `tree_order` (two runs each); a plain sort of the
  same names as byte strings took 961-965 ms at 917,569 (two runs), so the sort is
  now bounded by `memcmp` over the shared prefix, not by the comparator.
  The read of 2,000,000 such names would take about 1.5 s, **scaled
  linearly, not run** (it needs a pod whose `workspace_inodes` is above
  2,000,000, D1). So a destroy now waits at most about 1.1 s at 917,569
  names and about 2.6 s at the name cap, against about 5.7 s and 12.5 s
  with the old key. These are the host's numbers for a directory built
  to be slow to sort; a directory of short names reads and sorts in a
  fraction of that, and a runner on a slower CPU waits longer.
- **Measured** end to end (`destroy_stops_a_seal`, debug build): a
  destroy during the seal of 100,000 files returned in 241 ms alone and
  in 233 ms in the full host run, teardown included, and in 3,234 ms with
  the flag not handed to the walk (the control, run once, which waits for
  the whole copy).
- The export keeps its behaviour: its walk is handed no flag, so a
  destroy during an export still waits for it, as before this ADR, for at
  most the format's 200,000 nodes (ADR-042 D5). Handing it the flag
  would change the export's outcome under a destroy, which is outside
  this ADR, and the export's bound is not changed here.

## Consequences

What the larger cap costs the runner, per seal, at the cap. Derived from
the code, not measured unless the line says so:

- **Disk.** The layer is written to the adapter's layer directory
  (`<root>/layers/<n>/`) and keeps its disk until `release`. The caps
  bound nodes, names and the bytes the walk counts (file data, link
  targets, and 17 + the path length per file or symlink; a directory
  counts as a node and no bytes). They do not bound the blocks the file
  system allocates for them: every non-empty file and every directory
  the copier writes can take a block of its own, every node an inode and
  a directory entry, and on xfs with parent pointers every name is stored
  a second time, as an attribute of the child. The copier writes a
  hardlink as a file of its own, one file per name, sets no extended
  attribute itself, and every name costs the pod an inode (D1), so a
  layer holds no more files than the pod had names. What follows is the
  **largest allocation measured** over the sweep below, per file system,
  and **not a proven upper bound**: inputs and file systems outside the
  sweep can cost more (the last sub-bullet), and the runner enforces no
  disk budget (Known limit, below). It is stated as

  `C × (1 + k) + N × a`

  where C is the bytes the walk counted, at most the byte cap
  (`workspace_bytes + 259,000,000`), N the layer's nodes, at most
  min(1,000,000, `workspace_inodes`) plus the directories above each
  sealed path, at most as many as its components (ADR-042 D6), `a` the
  largest measured allocation of one node beyond what the walk counted
  for it, and `k` what btrfs allocates per byte of data on top (its
  checksums); `k` = 0 on ext4 and xfs. On btrfs, where a node's cost
  grows with its data, `a` and `k` are measured values that together
  cover every sample, as stated below.
  - **Measured** on samples of 2,000 nodes under a `node_modules`
    directory, each written into a fresh image by the file system's own
    populate option (`mke2fs -d`, `mkfs.xfs -p`, `mkfs.btrfs --rootdir`;
    4 KiB blocks, otherwise the defaults of e2fsprogs 1.47.3, xfsprogs
    7.1.1 and btrfs-progs 7.1), against the same image of an empty
    `node_modules`; the used bytes from the superblock (ext4, xfs: used
    blocks; btrfs: `bytes_used`, and the raw bytes as each block group's
    use times its copies, two for btrfs's default DUP metadata). xfsprogs
    7.1.1 turns parent pointers on by default (`-n parent=1`); xfs was
    measured with `parent=1` and with `parent=0`. Inputs: names of 5 and
    of 255 bytes (the longest a name can be) for files of 0, 1, 60,
    2,048, 2,049, 3,000, 4,095, 4,096, 4,097, 8,192, 8,193, 12,289,
    65,537 and 131,073 bytes, for symlinks with targets of 1 to 3,000
    bytes, for directories that hold one file and for chains of 14 or 15
    directories down to one file; and names of 11 lengths from 32 to 248
    bytes for files of 0, 1 and 4,097 bytes, 60-byte symlinks and
    directory chains. An empty directory is not in the sweep: the copier
    creates a directory only as the parent of an entry it writes. Every
    sampled node carried the source tree's SELinux label, a 36-byte
    `security.selinux` attribute that the populate options copy, as the
    kernel labels every file the runner writes on a host with SELinux.
    The largest `a`, in bytes a node beyond what the walk counted:
    - ext4: 4,091 (one-byte files with 248-byte names; 4,076 with 5-byte
      names, 4,084 with 255-byte ones). `k` = 0.
    - xfs with `parent=1`: 8,725, for files of 1 byte, or one byte past a
      block, with 255-byte names: a data block and an attribute block,
      because from a name length between 209 and 224 bytes on the parent
      pointer no longer fits in the 512-byte inode beside the label. With
      5-byte names the same file costs 4,612; with 255-byte names an
      empty file costs 4,630, and a directory holding one such file 8,588
      a node over the two. `k` = 0.
    - xfs with `parent=0`: 4,629, the same one-byte file with a 255-byte
      name. `k` = 0.
    - btrfs, which keeps small files inline in its metadata: 5,530
      logical and 7,250 raw for a 4,097-byte file with a 255-byte name,
      the first size past one block, and 8,186 raw for a 4,095-byte one,
      which mkfs keeps inline, so its data is written twice in DUP
      metadata. Past one block a file costs more with its size, for the
      checksum of every 4 KiB block: 5,735 logical and 7,660 raw at
      131,073 bytes. `a` = 5,530 logical (8,186 raw) with `k` = 0.002
      (0.004 raw), with which `a` + `k` × a file's size is at least every
      btrfs sample, one of 200 files of 1,048,577 bytes included. The
      kernel's default `max_inline` of 2,048 bytes keeps a file the
      runner writes inline only up to 2,048 bytes, so a 4,095-byte one
      then takes a data block (from the documented default, not run).
      The btrfs figures depend on the names, not only on their length:
      5,530 and 7,250 (and 8,186) come from names of 251 letters and a
      four-digit number; names of 249 letters and a six-digit number gave
      5,489 logical and 7,168 raw for the same 4,097-byte files.
  - At the cap, **scaled linearly from the 2,000-node samples, not run
    at the cap**: N × a at 1,000,000 nodes is 4,091,000,000 bytes on
    ext4, 8,725,000,000 on xfs with `parent=1`, 4,629,000,000 with
    `parent=0` and 5,530,000,000 logical (8,186,000,000 raw) on btrfs, on
    top of C, which btrfs's checksums raise by 0.2 % (0.4 % raw). At the
    export's 200,000 nodes, the node cap of a seal before this ADR, it is
    818,200,000, 1,745,000,000, 925,800,000 and 1,106,000,000
    (1,637,200,000 raw).
  - A hostile install that writes 1,000,000 one-byte files with 255-byte
    names, in a pod whose `workspace_inodes` is above that, is counted at
    286,000,000 bytes (17 + a 268-byte path + 1 byte each, derived), which
    the byte budget admits from a `workspace_bytes` of 27,000,000 on. By
    its measured per-node figures the layer takes about 9.0 GB on xfs
    with `parent=1` (286,000,000 + 1,000,000 × 8,725), 4.9 GB with
    `parent=0` (+ 4,629 each) and 4.4 GB on ext4 (+ 4,084 each), against
    about 1.8, 0.98 and 0.87 GB at 200,000 nodes (scaled, not run). On
    btrfs the costly install is 1,000,000 files of 4,097 bytes with
    255-byte names: counted at 4,382,000,000 bytes (17 + 268 + 4,097
    each), which a `workspace_bytes` of 4,123,000,000 or more admits, and
    about 9.9 GB logical (+ 5,530 each) and 11.6 GB raw (+ 7,250 each);
    with files of 4,095 bytes placed inline as mkfs places them, about
    12.6 GB raw (4,380,000,000 + 1,000,000 × 8,186).
  - **Not measured, and able to cost more:** what the kernel allocates
    when the runner writes the layer (the populate options place files
    as their tools do; a file the kernel writes in more than one extent
    costs more extent items, and copy-on-write metadata, speculative
    preallocation and space a file system reserves ahead can hold more
    than the samples' used bytes; mkfs.xfs adds parent pointers through
    the kernel's own xfs code, so the same layout is expected there,
    reasoned, not run); other block sizes (a 64 KiB block per non-empty
    file is 16 times a 4 KiB one, reasoned); other file systems and
    other mkfs options (ext4's `inline_data`, xfs inode sizes, btrfs node
    sizes and profiles: a RAID1 data profile writes the data twice, which
    `k` does not cover); another security label or a default ACL on the
    layer directory, which adds an attribute to every node (a longer
    label moves xfs's spill to shorter names, none moves it to longer
    ones, reasoned); btrfs names in patterns other than the two above;
    and a directory of 1,000,000 entries, whose index the 2,000-node
    samples scale linearly. xfsprogs refused symlink targets of 1,024
    bytes and more, and btrfs-progs a chain of 248-byte names, so those
    were not measured.
  - On ext4, whose inode count is fixed at mkfs time, a layer also takes
    up to 1,000,000 free inodes; at mkfs's default of one inode per
    16 KiB that is the inode share of about 16 GB of the file system.
- **Known limit: no disk budget.** The runner does not enforce a disk
  budget on a sealed layer today. The caps bound what the walk reads,
  and the figures under Disk are measured allocations, not a bound on
  what the file system takes. A hostile install inside a `Prepare` pod
  can make a layer take the measured worst case per node (8,725 bytes on
  xfs with parent pointers), or more on an input or a file system the
  sweep did not cover, and the layer keeps that disk until `release`. A
  hard bound would have to measure what the runner actually wrote, for
  example the allocated blocks of the written tree, and fail the seal
  closed above a budget; this ADR does not do that. ADR-064 closes this
  limit: every seal charges the blocks it wrote and fails closed above
  the operator's per-layer budget, `layer_disk_budget`.
- **Memory.** The seal's copier holds no file data (it writes each entry
  as it comes); its memory is the walk's name lists, which the name cap
  bounds. Per name the walk holds, at most: 24 bytes in the listing's
  vector (48 with its growth), 48 bytes for its `Child` (a `Vec<u8>`, two
  `u64` and a one-byte kind on a 64-bit target), and the name's own
  allocation, 272 bytes for a 255-byte name in glibc's malloc (255 + 8
  rounded up to 16). That is 368 bytes a name, so 736,000,000 bytes at
  2,000,000 names, against 147,200,000 at the 400,000 before. Every name
  costs the pod an inode (D1), so the lists hold fewer names than the
  pod's `workspace_inodes`, and the bound is 368 × min(2,000,000,
  `workspace_inodes`) bytes: reaching 736,000,000 takes a hostile tree of
  2,000,000 names of 255 bytes in a pod whose `workspace_inodes` is above
  2,000,000. A real install holds a fraction of it. The runner needs it
  for every seal running at the same time.
- **Time.** Measured on the development host (Fedora 44, Linux 7.3,
  btrfs, debug build, under a 300 % CPU quota): the seal of 200,001 empty
  files took 24,814 ms in its first run and 11,946 ms in the run of the
  whole host suite (`seal_beyond_the_export_cap`, two runs). At the cap
  that is about 60 s to 124 s, extrapolated linearly from those two runs
  and not measured; the `Prepare` pod
  stays frozen, and its lock held, for the whole walk (ADR-042 D5), and
  the `syncfs` that makes the layer durable (ADR-042 D6) then writes up
  to 1,000,000 nodes. ADR-042 D6 said "up to 200,000" of them; it is up to
  1,000,000 for a seal now. A `destroy` during the walk does not wait for
  it: the walk stops at its next name (D4). Those runs used short names;
  names that share a long prefix add their sort, about 2.6 s for one
  directory at the name cap (D4, measured in a release build).
- **Security.** The walk is the same code with larger numbers: every name
  through `openat2` beneath the pod's root without following anything,
  every entry classified by `fstat` of its own `O_PATH` descriptor, the
  pod frozen, and a refusal at the first node, name or byte past a cap,
  which removes the partial copy (ADR-042 D5, D6). A hostile install can
  make the runner use up to the memory bound above, and as much disk as
  the measured worst case per node or more (Known limit: the caps do not
  bound the blocks a layer takes).
- Tests: `seal_caps_of_a_pod` pins the three values, the byte sum at
  2^64 − 1 and one byte past it, and the export's caps next to them;
  `seal_caps_hold_across_paths` and `seal_name_cap_inclusive` walk a
  seal at a cap and one past it for nodes, bytes and names. A walk at the
  real 1,000,000 nodes is not run in `cargo test`: the export's walk at
  the format's real 200,000 (`export_default_node_cap_inclusive`) already
  runs for over 60 s on the development host, so five times that would
  dominate the suite. The host test `seal_beyond_the_export_cap` instead
  seals 200,001 empty files that the export refuses with the format's
  cap, and lists all of them in a `Verify` pod that mounts the layer; with
  the seal on the export's caps (the mutant, run once) it fails at the
  200,000th file in path order, the 200,001st node.
- Tests of D4: `walk_stops_at_the_next_name` sets the flag in the 5th
  file of 20 and the walk takes no 6th; `listing_stops_before_its_first_open`
  sets it before a listing of 100 names and the walk opens none of them;
  `file_copy_stops_after_one_chunk` sets it during the first chunk of a
  1 MiB file and the copy ends after 65,536 bytes;
  `file_copy_in_chunks_is_whole` pins the chunked copy without the flag,
  up to `limit + 1`; `seal_stopped_writes_nothing` fails a seal with the
  flag set and an empty target. Each of the three looks, removed by hand
  (run once each), fails its test. The host test `destroy_stops_a_seal`
  destroys a `Prepare` pod during the seal of 100,000 files: the destroy
  returns, the copier's own result is `Stopped`, the seal is `Failed`
  ("destroyed while"), no layer directory is left and `layer-1` is
  unknown to a later `create`; with the flag not handed to the walk (the
  control, run once) the copier's result is `Ok` and the test fails.
  The sort's order and cost tests (D4) failed against four hand-applied
  mutants, run once each: the old byte-by-byte key, a common length of 0
  (every comparison byte by byte), no `/` for a directory, and a rest
  ordered by length alone.

## Alternatives considered

- **Raise the format's cap, `DEFAULT_MAX_NODES`, for every walk.** It
  would raise the git adapter's decode and `materialize` bound, which caps
  the inodes a hostile workspace asks of the host (ADR-010 D2), and every
  export's reservation by 207,200,000 bytes, for trees that never reach an
  export (D3).
- **No node cap on the seal, relying on `workspace_inodes`.** The pod's
  tmpfs charges an inode for every name, a hardlink's included (D1), so
  `workspace_inodes` does bound the names a seal sees and the files it
  writes, one per name. It is not the runner's bound: the value comes
  from the caller, and from #14 on from an agent-proposed configuration,
  and `SandboxSpec::check` asks only that it is not zero, so the nodes,
  bytes and memory per seal, and the disk that grows with them
  (Consequences), would be whatever the caller grants.
- **A cap taken from the pod's `workspace_inodes`.** The same bound as
  the alternative above under another name, with the same flaw: the
  runner's nodes, bytes and memory per seal would have no cap of its
  own.
- **Seal a large tree as several layers under the old cap.** The caller
  would have to know the tree to split it, every replica configuration
  would carry the split, and a single package directory past 200,000
  nodes could still not be sealed.
- **Seal caps on every pod.** A pod that is never sealed would carry them
  for nothing, and an `Agent` or `Verify` pod with a `workspace_bytes`
  close to 2^64 would newly be refused by a sum it never uses.

## Accept when

Part 4 of #13 seals Cal.diy's dependency tree on both CI legs
(`replica-acceptance`, x86_64 and arm64) and prints its node count and
bytes, and both are under the caps of D1. The measured numbers replace
the estimates in Context here. *Part 4*: met, the measured table in
Context (299,004-299,006 nodes, 3.24-3.28 GB, under 1,000,000 and
6,701,450,944). A count over 1,000,000, or bytes over the
budget, fails that seal closed with a detail that names the cap, and this
ADR is revisited with the measured numbers before it is accepted.
