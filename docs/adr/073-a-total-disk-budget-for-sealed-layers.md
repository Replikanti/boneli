# ADR-073: A total disk budget for sealed layers

- Status: accepted
- Date: 2026-12-09

#232. ADR-064 bounds the disk one sealed layer takes. It names, as a known
limit, that nothing bounds what all layers of an adapter take together:
the layers kept at once take up to their number times the per-layer
budget. This ADR adds that bound. ADR-064's charge rules (D1), its
per-layer budget (D2) and its fail-closed seal (D3) are unchanged; a seal
gains one more bound and fails closed past it the same way.

## Context

A sealed layer stays on the runner's disk until the caller releases it
(ADR-042 D6). Each layer is charged by ADR-064 D1 and bounded by
`layer_disk_budget` (default 12 GiB). Nothing bounds how many layers are
kept, so a caller that seals and never releases, or a run whose prepare
is retried while the old layer is still held, fills the file system of
the adapter's root. That file system also holds the image cache
(ADR-025, default 21,488,017,408 bytes) and may hold the run store
(where it lies is #32's choice), so a full disk fails more than the seal.

What a runner keeps at once, from the plans of #32 and #12:

| Item | Bytes | Source |
|---|---|---|
| Per-layer budget | 12,884,901,888 | ADR-064 D2 |
| Agent binary layer (claude 2.1.332 `linux-x64`, the largest pin, 402,325,736 B) | 414,974,080 | derived below |
| Cal.diy layer | 5,635,481,856 (x86_64) / 5,592,111,360 (arm64) | replica-acceptance run 48257021303 |
| Documenso layer | 3,134,632,064 / 3,083,260,160 | same run |
| Twenty (#205), upper estimate | 8,260,062,889 | ADR-064 D2 (xfs `parent=1`) |
| Image cache default | 21,488,017,408 | ADR-025 D8 |
| Hosted-runner free root disk at job start | 87G / 90G / 106G / 106G (`df -h`, which rounds up, so more than 86 GiB) | same run, 4 legs |

The binary layer's charge, by ADR-064 D1 on 4 KiB blocks: the file takes
98,225 blocks = 402,329,600 bytes, with 1/32 on top 414,902,400; 9 nodes
× 4,096 = 36,864; 4 small files and 4 ext4 directories at one block and
its 1/32 each, 8 × 4,224 = 33,792; 2 extents past the first (ext4 caps an
extent at 128 MiB, so a 384 MiB file has 3) × 512 = 1,024. In all
414,974,080 (derived, not measured).

## Decision

### D1. The field and its default: 25 GiB

`LinuxSandboxConfig::total_layer_disk_budget: u64`, with the default
`DEFAULT_TOTAL_LAYER_DISK_BUDGET = 2 × DEFAULT_LAYER_DISK_BUDGET + 1 GiB`
= **26,843,545,600 bytes (25 GiB)** (operator decision at #232 STOP 1).
`new` refuses no value, as ADR-064 D2 does not: a total below the
per-layer budget binds in its place, and one below 4,096 refuses every
seal before it writes (D2).

Where 25 GiB comes from:

- **Floor: one run of the runner at worst.** #32 builds one adapter per
  runner process and seals the agent binary once per process (#12), so a
  run keeps the binary's layer, one dependency layer and, while a
  prepare is redone (a retry, or #14's next proposed configuration while
  the last one is still held), a second dependency layer in progress.
  With both dependency layers at the full per-layer budget that is
  2 × 12,884,901,888 + 414,974,080 = **26,184,777,856**. 24 GiB
  (25,769,803,776) misses it by exactly the binary's layer, so the
  second dependency layer of such a run would be refused by the total
  although each layer fits its own budget.
- **Ceiling: the disk.** The smallest measured free disk less the image
  cache's default is 86 × 2^30 − 21,488,017,408 = **70,853,779,456**.
  Above that, the disk fills before the budget binds, and the budget
  bounds nothing.
- **25 GiB** is the smallest whole GiB at or above the floor: 658,767,744
  bytes above it. The 1 GiB term is 2.59 times the binary layer's
  charge, so the binary can grow that much before the floor passes the
  default. A smaller default refuses a worst-case run; a larger one only
  moves the bound towards the ceiling, which other writers on the same
  file system share.
- **Measured set.** With the binary, Cal.diy and Documenso kept
  (414,974,080 + 5,635,481,856 + 3,134,632,064 = 9,185,088,000) the room
  is 17,658,457,600, so a new seal still gets its full 12 GiB grant. With
  Twenty's upper estimate kept as well (17,445,150,889 in all), the room
  is 9,398,394,711: below 12 GiB but above every shipped replica's
  charge. A runner that keeps layers across runs fits
  (26,843,545,600 − 414,974,080) / 5,635,481,856 = 4.69, so 4 Cal.diy-sized
  layers.

The weak spot: the default rests on one run per process. #33's runner
with N concurrent jobs needs about N × 12 GiB + 1 GiB, and a host with
64 KiB blocks, where ADR-064 D2 already asks for a larger per-layer
budget, needs both raised.

### D2. A grant at the start of each seal

In `LinuxSandbox::seal`, after the phase and seal-caps checks and before
a layer number or a directory exists, the seal computes, under the
layers' one mutex, `room = total − (kept + sealing + removing)` with
checked arithmetic (a sum past 2^64 is a refusal), and is granted
`grant = min(layer_disk_budget, room)` (operator decision at #232 STOP 1).

- If the total binds (`room < layer_disk_budget`) and the grant is below
  `NODE_METADATA_CHARGE` (4,096), the seal fails before anything is
  written: no layer number, no directory, no freeze, no copy. The
  layer directory is a node, so a smaller grant could create nothing.
  The detail reads "the sealed layers hold H bytes of the T-byte total
  layer disk budget, which leaves R bytes, less than one node's 4096:
  release a layer first (ADR-073)".
- Otherwise `sealing += grant`, and ADR-064's meter bounds the copy by
  `min(grant, layer_disk_budget)` with its rules unchanged. ADR-064 D3's
  data-copy room becomes `grant − charged`, so a sparse file under a small
  grant is read only up to that room and one byte.
- A refusal names the bound that binds. Where `grant < layer_disk_budget`
  it is the new `Problem::TotalDiskBudget { max: total, granted }`:
  "makes the sealed layers take more than T bytes of disk as their seals
  charge them (the total layer disk budget; this seal was granted G
  bytes of it)". Otherwise it is ADR-064's `Problem::DiskBudget`,
  unchanged. On a tie (`room == layer_disk_budget`) the grant is the
  per-layer budget, which is the one named, so the refusal points to the
  bound the operator would have to raise.

Why a grant and not one meter all seals charge: the result of a seal
must not depend on how another pod's seal interleaves with it node by
node. Under a shared meter two concurrent seals that would fit one
after the other can both fail, a seal's refusal would name a charge it
did not make, and every node would take a lock shared across pods, about
1.3 million times per seal at ADR-057's caps (1,000,000 nodes plus their
data charges). With a grant the decision is made once per seal, under
the lock that already guards the layer map, and a seal's copy is metered
by its own numbers alone.

Why `min(per-layer, room)` and not "the full per-layer budget or
refuse": a seal needs far less than its budget in practice (Cal.diy
44 % of 12 GiB, the binary 3 %). With Twenty's estimate kept the room is
9.4 GB, so "full or refuse" would refuse every seal there although each
real one fits. The cost of the partial grant: a seal holds its whole
grant while it runs, so under #33 a concurrent seal can be refused
although both would fit; with one seal at a time (#32) this never
happens.

### D3. The end of a seal

On success, under one lock: `sealing −= grant`, `kept += charge` (the
charge is at most the grant, D2) and the layer is added, so the unused
part of the grant is back at once. On a failure (a copy error, `Stopped`
by a destroy, the `durable` sync, a refusal by either budget) the partial
directory is removed outside the lock and then `sealing −= grant`, so
the grant is back only once its directory is gone (operator decision at
#232 STOP 1). If that removal fails, the grant moves to `removing`
together with the directory, and every later sweep (D4) tries again.

An RAII `Sealing` value in `layers.rs` carries the grant: `commit` or
`abandon` end it. Dropped without either, as by an unwind inside the
copy, it keeps its grant held: its directory may still be there, and
nothing knows it, so freeing its room would let the disk pass the total.
No path leaks a grant into the free room, and none frees one early.

### D4. What frees room: only `release`, once the directory is gone

`release` refuses a layer a live pod mounts, as before. Otherwise, under
the lock, the layer leaves the map (its handle is unknown from then on,
as before) and its charge moves from `kept` to `removing`; the directory
is removed outside the lock; on success the charge leaves the total. On
failure it stays in `removing` with its directory, and every later
sweep tries again: `create`, `release`, `destroy` and `seal` before it
takes its grant. Each entry is tried by one caller at a time and leaves
the total exactly once (operator decision at #232 STOP 1).

- `destroy`, and a leftover pod's later teardown, only unmount: the
  layer's charge is unchanged.
- The adapter never evicts a layer. The replica adapter maps a prepared
  id to its `LayerRef`, so a layer evicted behind its back would make a
  later `open` fail with "unknown or released"; when to drop a layer is
  the caller's policy (#32 releases at the end of a run, #33).
- ADR-025's LRU trim (#56) evicts from `boneli-oci`'s image store. Those
  are root filesystems leased through `Rootfs`, never under
  `<root>/layers/`, so they are never in this total and the trim does
  not change it.
- Dropping the adapter removes its root, sealed layers included, and the
  total ends with it.

### D5. What the operator sees

`LinuxSandbox::layer_disk() -> LayerDisk { budget, kept, sealing,
removing }`, read under one lock. Invariant: `kept + sealing + removing
≤ budget` at every moment. On disk, sealed layers take at most the total
plus, for each seal in progress, the one node that crossed its grant
(ADR-064 D3: a node's blocks are charged once it is complete).
`layer_charge` (ADR-064 D4) is unchanged.

### D6. Scope: one adapter, one runner process

The total is per adapter, which is one runner process: #32 builds one
adapter per process with a fresh root (operator decision at #232 STOP 1).
`create_root` refuses an existing root, so a restarted runner never
counts, or reuses, a crashed one's layers. A host-wide total would need
a ledger on disk under `boneli_private_dir::lock` shared between
processes: more boundary code for a deployment that does not exist yet.

## Consequences

- **Disk.** All sealed layers of an adapter take at most the total plus
  one node's blocks per seal in progress, instead of their number times
  the per-layer budget.
- **Fails closed.** A caller that never releases fills the total, and
  every later seal fails with "release a layer first". That is the
  intended end state: the operator raises the total or the caller
  releases.
- **What the total does not see:** the image cache and the run store on
  the same file system (the cache has its own budget, ADR-025), other
  writers there, other runner processes on the same host, and adapter
  roots a crashed runner left (removing dead processes' `sandbox-*` roots
  at start is #32's). A `statfs` check of free space is not made.
- **Tests.** In every `cargo test`: the default (`default_total_layer_disk_budget`),
  the ledger (`layers::tests`: grant, shrink, failed seal, release,
  mounted release, unremoved directory, unwind, inclusive bound,
  overflow, and a scripted sequence of 2,000 steps checking the invariant
  after each), the meter (`meter_names_the_bound_that_binds`,
  `total_room_limits_the_data_copy`,
  `grant_of_one_node_refuses_the_first_directory`, and
  `byte_cap_and_disk_room_precedence` under a grant). Host tests on CI's
  `sandbox` legs and the floor: `total_budget_refuses_the_second_layer`,
  `concurrent_seals_share_the_total` (a test-only fault holds the first
  seal at its grant, no timing), `total_budget_zero_refuses_before_writing`,
  `destroy_keeps_the_charge_until_release`, `destroy_stops_a_seal` (its
  grant is back), and case (c) of `seal_disk_budget_on_real_file_systems`
  on every disk fixture (a total of 3/2 of the f1 sample's charge holds
  one such layer, not two, and a release makes room again). Measured on
  this PR's CI: (c) held on all 7 fixtures of the x86_64 leg and all 6 of
  the arm64 leg (xfs with parent pointers is x86_64 only), and
  `total_budget_refuses_the_second_layer` charged A 443,136 and B 759,936
  bytes on both legs, inside the bounds the test states.
- **Replica acceptance** prints what the sealed layers hold of the
  default total after the seal and asserts that nothing is still being
  sealed or removed. Measured on this PR (replica-acceptance run
  48298666417): Cal.diy 5,635,479,680 (x86_64) and 5,592,114,944
  (arm64), Documenso 3,134,667,392 and 3,083,265,408 bytes of the
  26,843,545,600, so 21.0 % and 11.7 % of the total at most, each with
  nothing left sealing or removing. These differ from the planning
  figures of run 48257021303 (Context) by at most 35,328 bytes, so D1's
  arithmetic stands.

## Alternatives considered

- **One meter all seals charge, node by node.** Rejected in D2: results
  depend on another pod's timing, two seals can both fail, a lock per
  node.
- **The full per-layer budget or refuse.** Simpler, but with Twenty's
  estimate kept every seal would be refused although each real one fits
  (D2).
- **A `statfs` free-space bound at each seal.** Free space is shared with
  the image cache, the run store and anything else on the file system,
  so a seal's result would depend on unrelated writers, and it would
  still let the layers take all of it. A fixed total is reproducible and
  leaves the other budgets their room.
- **One budget shared with the image cache.** The cache trims itself by
  LRU (ADR-025); layers cannot be evicted by the adapter (D4). One
  budget would let cache growth refuse seals, or force an eviction rule
  across two stores with different owners.
- **A host-wide ledger file.** Rejected in D6 for now; it is the path if
  more than one runner process shares a disk.
- **Eviction by the adapter** (LRU over unmounted layers). Rejected in
  D4: the adapter does not know which layer a caller will mount next.
- **A default of 24, 32 or 36 GiB.** 24 GiB misses the floor (D1). 32 GiB
  and 36 GiB (two worst-case seals at once and the binary) bound less
  without a measured need; 36 GiB is what #33 with two concurrent jobs
  would set.
