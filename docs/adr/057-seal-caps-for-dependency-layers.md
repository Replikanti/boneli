# ADR-057: Seal caps for dependency layers

- Status: proposed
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
    decision. 2,000,000 or more doubles the worst case below (disk,
    memory, the walk's time) for no tree we know of.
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
    caps the runner's disk and memory per seal (Consequences) would be
    whatever the caller grants.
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
  a directory through at most 63 components (ADR-042 D5), or the listing
  of one directory, a `getdents64` over all its names and their sort,
  which no look splits; then the thaw and the checks of ADR-042 D8.
  The listing is the largest of these. **Measured** on the development
  host (Linux 7.3, under a 300 % CPU quota), a directory on a private
  tmpfs: 917,569 names took 449-460 ms to read and 731-745 ms to read and
  sort (`ls -f` and `LC_ALL=C ls`, three runs each). 1,000,000 files were
  asked for; the tmpfs, mounted with `nr_inodes` 1,000,010, took 917,569,
  because it charges each file's security label to the same budget. A
  directory of the name cap, 2,000,000 names, would take about 1.6 s,
  **scaled linearly, not run**, and needs a pod whose `workspace_inodes`
  is above 2,000,000 (D1).
- **Measured** end to end (`destroy_stops_a_seal`, one run each, debug
  build): a destroy during the seal of 100,000 files returned in 241 ms,
  teardown included, and in 3,234 ms with the flag not handed to the walk
  (the control, which waits for the whole copy).
- The export keeps its behaviour: its walk is handed no flag, so a
  destroy during an export still waits for it, as before this ADR, for at
  most the format's 200,000 nodes (ADR-042 D5). Handing it the flag
  would change the export's outcome under a destroy, which is outside
  this ADR, and the export's bound is not changed here.

## Consequences

What the larger cap costs the runner, per seal, at the cap. Derived from
the code, not measured unless the line says so:

- **Disk.** The layer is written to the adapter's layer directory
  (`<root>/layers/<n>/`) and keeps its disk until `release`. The byte cap
  counts what the walk reads (file data, link targets, and 17 + the path
  length per entry), not what the file system allocates for it: every
  non-empty file and every directory the copier writes takes at least
  one block, and every node an inode and a directory entry. The copier
  writes a hardlink as a file of its own, one file per name, and every
  name costs the pod an inode (D1), so a layer holds no more files than
  the pod had names. The upper bound of host disk per sealed layer is

  `(workspace_bytes + 259,000,000) + N × a`

  where N is the layer's nodes, at most min(1,000,000, `workspace_inodes`),
  plus the directories above each sealed path, at most as many as its
  components (ADR-042 D6), and `a` is the file system's allocation per
  node beyond the data bytes the budget counted.
  - `a`, **measured** on 2,000-node samples, each written into a fresh
    image by the file system's own populate option (`mke2fs -d`,
    `mkfs.xfs -p`, `mkfs.btrfs --rootdir`; 4 KiB blocks, the defaults of
    e2fsprogs 1.47.3, xfsprogs 7.1.1 and btrfs-progs 7.1), against the
    same image of an empty directory: 2,000 one-byte files cost 4,107
    bytes a node beyond their data on ext4, 4,637 on xfs and 539 on btrfs
    (which keeps small files inline in its metadata); 2,000 directories of
    one one-byte file each cost 4,101, 2,581 and 687; 2,000 files of
    2,049 bytes 2,059, 2,589 and 834. The one-byte file is the worst
    case of the block rounding (4,095 bytes of its block unused, as of
    the second block of a 4,097-byte file); xfs adds its 512-byte inode.
    Not measured: what the kernel allocates when the runner writes the
    layer (the populate options place files as their tools do), other
    block sizes, and other file systems.
  - At the cap, **scaled linearly from those samples, not run at the
    cap**: N × a is 1,000,000 × 4,637 = 4,637,000,000 bytes on xfs,
    4,107,000,000 on ext4 and 834,000,000 on btrfs, on top of the byte
    budget; at the export's 200,000 nodes, which bounded a seal before
    this ADR, it was 927,400,000, 821,400,000 and 166,800,000. A hostile
    install that writes 1,000,000 one-byte files, in a pod with a
    `workspace_inodes` above that, costs about 29,000,000 bytes of the
    byte budget (17 + an 11-byte path + 1 byte each, derived) and
    about 4.1 GB of ext4 or 4.6 GB of xfs, against about 0.82 GB and
    0.93 GB before.
  - On ext4, whose inode count is fixed at mkfs time, a layer also takes
    up to 1,000,000 free inodes; at mkfs's default of one inode per
    16 KiB that is the inode share of about 16 GB of the file system.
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
  it: the walk stops at its next name (D4).
- **Security.** The walk is the same code with larger numbers: every name
  through `openat2` beneath the pod's root without following anything,
  every entry classified by `fstat` of its own `O_PATH` descriptor, the
  pod frozen, and a refusal at the first node, name or byte past a cap,
  which removes the partial copy (ADR-042 D5, D6). A hostile install can
  make the runner use up to the disk and memory bounds above, the disk
  bound with the file system's allocation per node: the byte cap alone
  does not bound the disk a layer takes.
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
  and `SandboxSpec::check` asks only that it is not zero, so the runner's
  disk and memory per seal (Consequences) would be whatever the caller
  grants.
- **A cap taken from the pod's `workspace_inodes`.** The same bound as
  the alternative above under another name, with the same flaw: the
  runner's disk and memory would have no bound of its own.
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
the estimates in Context here. A count over 1,000,000, or bytes over the
budget, fails that seal closed with a detail that names the cap, and this
ADR is revisited with the measured numbers before it is accepted.
