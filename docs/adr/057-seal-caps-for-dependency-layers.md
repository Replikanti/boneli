# ADR-057: Seal caps for dependency layers

- Status: proposed
- Date: 2026-12-03

Part 1 of #13 (replica configurations). Amends ADR-042 D5 (the caps) and
D6 (the seal walks "under the caps of D5") for `seal` only: a seal walks
with caps of its own, `Caps::for_seal`. The export and `copy_out` keep the
caps of ADR-042 D5 unchanged. ADR-042 stays accepted for everything else.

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
  name the walk sees costs an open and an `fstat`, skipped or not, and
  hardlinks make names without inodes, so the tmpfs's inode cap does not
  bound them. A tree at the node cap may hold as many names again that
  git would skip (FIFOs, sockets, devices, empty directories); an install
  makes none of those in numbers.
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

## Consequences

What the larger cap costs the runner, per seal, at the cap. Derived from
the code, not measured unless the line says so:

- **Disk.** The layer is written to the adapter's layer directory
  (`<root>/layers/<n>/`) and stays there until `release`. Counted by the
  cap: at most `workspace_bytes + 259,000,000` bytes of file data, link
  targets, and paths counted at 17 + length per entry, against
  `workspace_bytes + 51,800,000` before: 207,200,000 bytes more. Not
  counted by the cap: the file system's own metadata for up to 1,000,000
  nodes (inodes, directory entries) plus the directories above each
  sealed path, at most as many as its components (ADR-042 D6). On ext4,
  whose inode count is fixed at mkfs time, that is up to 1,000,000 free
  inodes per layer; at mkfs's default of one inode per 16 KiB that is the
  inode share of about 16 GB of the file system.
- **Memory.** The seal's copier holds no file data (it writes each entry
  as it comes); its memory is the walk's name lists, which the name cap
  bounds. Per name the walk holds, at most: 24 bytes in the listing's
  vector (48 with its growth), 48 bytes for its `Child` (a `Vec<u8>`, two
  `u64` and a one-byte kind on a 64-bit target), and the name's own
  allocation, 272 bytes for a 255-byte name in glibc's malloc (255 + 8
  rounded up to 16). That is 368 bytes a name, so 736,000,000 bytes at
  2,000,000 names, against 147,200,000 at the 400,000 before. Reaching it
  takes a hostile tree of 2,000,000 names of 255 bytes, whose dentries
  the pod's own memory pays for (hardlinks need no inode); a real install
  holds a fraction of it. The runner needs it for every seal running at
  the same time.
- **Time.** Measured on the development host (Fedora 44, Linux 7.3,
  btrfs, debug build, under a 300 % CPU quota): the seal of 200,001 empty
  files took 24,814 ms in its first run and 11,946 ms in the run of the
  whole host suite (`seal_beyond_the_export_cap`, two runs). At the cap
  that is about 60 s to 124 s, extrapolated linearly from those two runs
  and not measured; the `Prepare` pod
  stays frozen, and its lock held, for the whole walk (ADR-042 D5), and
  the `syncfs` that makes the layer durable (ADR-042 D6) then writes up
  to 1,000,000 nodes. ADR-042 D6 said "up to 200,000" of them; it is up to
  1,000,000 for a seal now.
- **Security.** The walk is the same code with larger numbers: every name
  through `openat2` beneath the pod's root without following anything,
  every entry classified by `fstat` of its own `O_PATH` descriptor, the
  pod frozen, and a refusal at the first node, name or byte past a cap,
  which removes the partial copy (ADR-042 D5, D6). A hostile install can
  make the runner write up to the costs above, and no more.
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

## Alternatives considered

- **Raise the format's cap, `DEFAULT_MAX_NODES`, for every walk.** It
  would raise the git adapter's decode and `materialize` bound, which caps
  the inodes a hostile workspace asks of the host (ADR-010 D2), and every
  export's reservation by 207,200,000 bytes, for trees that never reach an
  export (D3).
- **No node cap on the seal, relying on `workspace_inodes`.** Nodes are
  not inodes: the copier writes each hardlink as a file of its own, so a
  tree of one inode and a million names would write a million files to
  the host. Names are not inodes either (ADR-042 D5, "Rejected").
- **A cap taken from the pod's `workspace_inodes`.** The value comes from
  the caller, and from #14 on from an agent-proposed configuration, so the
  runner's disk and memory would have no bound of its own; and hardlinks
  break the link between inodes and nodes anyway.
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
