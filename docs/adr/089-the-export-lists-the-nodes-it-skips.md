# ADR-089: The export lists the nodes it skips

- Status: proposed
- Date: 2026-12-16

#305. The open-time check of ADR-079 compares what a `Verify` pod's
workspace holds after its open with the workspace the pod was opened
from. It reads the pod through `Sandbox::export`, whose snapshot format
holds files and symlinks only, and the tree reader skips empty
directories, FIFOs, sockets and devices, as git does (ADR-010, ADR-042
D5). So an open that leaves one of these at a runner path is not seen
(ADR-079 known limit 3). This ADR makes the same walk report them, as a
listing beside the unchanged export, and states the rules the gates
apply to the listing.

It is written in two pull requests. The first adds the listing: the
tree reader's walk, the port method `export_with_skipped` on `Sandbox`
and `Replica` (D1), its bounds (D2) and its contract clauses and mutants
(D4); nothing in the gates changes yet. The second applies D3 in the
gates, replaces the replica driver's runner runs of known limit 3 with
the gates' own judgement and records the measurements this ADR waits for
(Accept when).

## Context

ADR-079 known limit 3 measured the residual on the shipped replicas
(replica-acceptance runs 49418863888 and 49423508927): one green test
file of each replica, run with each absent runner path made a FIFO, an
empty folder or (for a script name) a file that throws, run limit 60 s.
22 of the 26 FIFO and empty-folder cells gave a green run, each equal to
its control run with the name absent. Four failed or timed out: Cal.diy
`vitest.config.ts` (the FIFO timed out, the empty folder exited 1) and
Documenso `lingui.config.js` and `lingui.config.cjs` (the FIFO timed
out). In the fixture gate (oci-acceptance run 49418863927) the FIFO fix
timed out and the empty-folder fix ended in a job failure; neither was
ever `Passed`.

None of these nodes can carry content the open chose (ADR-079 known
limit 3 lists what a reader gets from each). What stays unmeasured is a
runner that only tests whether a name exists: an empty folder at that
name could switch it. A pass from such a pod is possible, so the check
must learn of the names before the gates' change merges (ADR-079 known
limit 3, its planned closure).

The tree reader already classifies every name: it opens each one as
itself (`O_PATH`, which never blocks on a FIFO and never reaches a
device driver) and reads its type with `fstat` on that descriptor, never
from the name or `d_type`, and drops FIFOs, sockets, devices, empty
directories and mount points at one place of the walk.

## Decision

### D1. What the listing holds

`Sandbox::export_with_skipped(id) -> Result<WorkspaceExport,
SandboxError>` and `Replica::export_with_skipped(pod) ->
Result<WorkspaceExport, ReplicaError>` return `WorkspaceExport {
workspace, skipped }`. `workspace` is byte for byte what `export` gives;
`skipped` is a `Vec<SkippedNode { path: TreePath, kind: SkippedKind }>`,
from the same walk under the same freeze, so export and listing describe
one moment of the pod.

- **Listed:** every FIFO (`Fifo`), Unix socket (`Socket`) and device,
  character or block, the 0:0 whiteout included (`Device`), classified
  as today by `fstat` on the `O_PATH` descriptor; and every empty
  directory (`EmptyDirectory`): one whose `getdents64` listing holds no
  name. Each at its full path in the workspace.
- **Not listed:** a mount point (`EXDEV` at the open, the dependency
  binds the adapter makes at the fill point, ADR-042 D5) and anything
  beneath one; a directory that holds any name at all, whose entries or
  listed nodes imply it; the workspace's root. A directory whose only
  name is a dependency mount point is therefore neither listed nor
  exported. An open cannot make a mount point: `mount` needs
  `CAP_SYS_ADMIN` in the mount namespace's owner, and no process of a
  pod holds a capability (ADR-007).
- **Hard links:** one inode at several names is one entry per name, as
  the export reads a hard-linked file once per name.
- **Order:** the order of a git tree, ascending by the bytes of the path
  with `/` appended to an empty directory's path, strictly
  (`SkippedNode::tree_cmp`). That is the order the walk visits names in,
  so no sort is needed: with an empty directory `e` and a FIFO `e.p` the
  listing is `e.p`, `e`, because `.` (0x2E) sorts below `/` (0x2F). The
  walk checks strict ascent as the encoder does for the export's
  entries, and a walk bug fails the call (`Problem::Format`).
  `tree_cmp` lives in `boneli-app` so adapters and the gates share it.
- **Unknown types:** a node whose type is none of directory, regular
  file, symlink, FIFO, socket, character or block device fails the walk
  (`Problem::UnknownType`) instead of being skipped. Linux has no other
  `S_IFMT` value today, so this only fails closed if one appears; it
  holds for the export and the seal too, which share the walk.

`Sandbox::export` keeps its signature and behaviour. `Replica` gets the
same method, delegated to the pod's sandbox by `boneli-replica-toml`.

### D2. Bounds

- **Each listed node is charged `ENTRY_BYTES` + its path's length
  (17 + len) against `caps.bytes`, and it is not counted as a node.**
  `caps.bytes` (`workspace_bytes + 51,800,000`, ADR-042 D5) is the bound
  the export's memory is derived from, and a listed path costs the
  runner what an empty file at that path costs in the format. Without a
  charge the count is bounded only by the names cap of 400,000 (hard
  links make one FIFO any number of names, ADR-042 D5) and each path
  only by `PATH_MAX`, 4,095 bytes: 400,000 × 4,095 = 1,638,000,000 bytes
  of paths outside the budget the runner's memory line counts. A lower
  charge lets the listing grow past that budget; a higher one refuses
  trees for bytes they do not take. A node past the bound is refused as
  the export's entries are, `TooManyBytes` at its path.
- **The node cap is unchanged.** Its reason is the decoder's limit
  (ADR-010 D2), and the listing is never decoded.
- **Memory beyond the charged bytes:** the listing's vector is reserved
  once at the names cap (`caps.names` entries of 32 bytes, address
  space that becomes resident as it is written, as the export's output
  is), so it never reallocates; each listed node then holds its 32-byte
  entry (the path's vector header and the kind) and its path's heap
  allocation, whose allocator header is about 16 bytes. So about 48 bytes
  per node beyond the charged ones (an estimate, not measured), at the
  names cap 400,000 × 48 = 19,200,000 bytes. `docs/sandbox-linux.md`
  adds it to the memory of an export that lists. A reservation the
  allocator refuses fails the call.
- **What does not change:** `tree::export`, and so `Sandbox::export`,
  walks exactly as before, with no listing and no charge, so the agent's
  export and every existing caller keep their behaviour and their
  bounds. A seal (`copy_tree`) neither lists nor charges, so the seal's
  byte cap and the disk charges of ADR-057, ADR-064 and ADR-073 are
  unchanged.

### D3. How the gates read the listing (second pull request)

`Git::changes_between` and the ADR-010 format do not change. The open
check of ADR-079 (`open_writes::check`) calls
`Replica::export_with_skipped`, passes `workspace` to `changes_between`
and `skipped` to `judge_open`; pod B's open hands later pods both its
exported additions and its listing. The rules:

- **Listing order first:** a listing that is not strictly ascending by
  `tree_cmp` is a `JobFailure` naming an adapter fault; R4's lookup
  searches B's listing by that order.
- **R1** is unchanged: a tracked file replaced by a FIFO or a folder
  already shows as removed.
- **R2, R3 and R5** (and any later name rule of ADR-079 D2) run over the
  export's additions and the listing together, in every pod, base pods
  included (operator decision 1 at STOP 1: listed nodes take the rules
  files take). `judge_open` builds one sequence of the export's additions
  followed by the listed nodes, and every name rule iterates it, so a name
  rule added later sees the listing by construction.
- **Repository metadata.** Real workspaces list empty directories under
  `.git` (such as `.git/refs/tags` once git ran in the pod; review of
  part 1). The name rules treat a listed node there as they treat a file
  there: R2 and R3 judge its name, and R3 grants no `package.json`
  exemption beneath a `.git` component; no runner path or macro name lies
  under `.git` in either shipped replica, so these nodes pass the name
  rules. R4 grants them no folder exemption: after B a listed node with a
  `.git` component passes only as the same node of B's listing, exactly
  as an exported path there passes only as the same path. So a git
  command in every open leaves the same empty folders in every pod and
  passes; one only a fix's open runs is refused.
- **R4** (pods T, F, T2, F2): an exported addition is judged as today,
  against B's exported additions only. A listed node passes only if B's
  listing holds the same path with the same kind, or if it lies beneath
  a folder that B's *exported* additions make generated in ADR-079's
  sense, never for repository metadata. B's listing never makes a folder
  generated (operator decision 2 at STOP 1): a cache folder that B's open
  leaves empty and a fix's open fills is exactly what R4 exists to
  refuse.
- The `JobFailure` names the pod, the rule, the counts and how many of
  them are listed nodes, by kind, and never path bytes the open chose.

### D4. Contract

`Sandbox` gets two clauses and one extended:

- `export-with-skipped-agrees-with-export`: on an untouched sandbox and
  after `write`, `workspace` equals `export` and nothing is listed.
- `export-lists-skipped-nodes`: after the fixture's `skip` command the
  listing is exactly the fixture's `skipped` (paths, kinds, order), and
  the workspace equals the plain export of that sandbox. The suite first
  checks the fixture: `skipped` must be strictly in tree order and not
  in byte order, and hold an empty directory, a nested one and another
  kind, so a fixture that cannot tell the mutants apart fails.
- `export-without-mounts` also requires that the listing of a sandbox
  that mounts a layer names nothing at or beneath the dependency path.

`Replica` gets three:

- `export-with-skipped-agrees`: on an open pod the workspace equals
  `export`, and a pod whose open the fixture leaves no skipped node in
  lists nothing.
- `export-with-skipped-lists-nodes`: an open pod of the fixture's
  `skips` configuration lists exactly the fixture's `skips_listing`
  (paths, kinds, order) beside the workspace `export` gives. The suite
  first checks the fixture: the listing must be strictly in tree order
  but not in the byte order of its paths, so a listing sorted by bytes
  fails here, and hold an empty directory and a node of another kind. Without this
  clause an adapter that always lists nothing passes every `Replica`
  clause (review of part 1).
- `closed-pod-export-with-skipped-is-unknown`: a closed pod is
  `UnknownPod`, as for `export`.

Each clause has its mutant in `boneli-replay-check`'s table, which holds
one mutant per clause case (ADR-004): `SkippedNone` (an empty listing)
for `export-lists-skipped-nodes`, `SkippedWorkspaceDiffers` (the last
entry dropped) for `export-with-skipped-agrees-with-export`,
`ReplicaSkippedPhantom` (a node no open made) for
`export-with-skipped-agrees`, `ReplicaSkippedNone` (an empty listing)
for `export-with-skipped-lists-nodes` and `ReplicaSkippedClosedKnown` for
`closed-pod-export-with-skipped-is-unknown`. The other ways to get the
listing wrong are regression mutants, each of which must fail the clause
it names and no other: `SkippedAllAsDirectory`, `SkippedByteOrder`
(plain byte order) and `SkippedFilledDirectory` (the directories that
hold listed nodes listed too) for `export-lists-skipped-nodes`,
`SkippedMountPoint` (the dependency mount points listed as empty
directories) for `export-without-mounts`, and
`ReplicaSkippedWorkspaceDiffers` for `export-with-skipped-agrees`. The
suites go from 174 clauses and 235 mutant cases to 179 and 240. The
in-memory sandbox models skipped nodes (`Write::Skipped`); the in-memory
replica lists what its configuration's script names
(`ReplicaScript::skipped_nodes`), and the pod adapter's fake sandbox
lists what a setup step `/fake/step --skip=<kind>:<path>` left in
the pod. The Linux fixture makes them with `mkdir`, `mkfifo`,
`mknod <name> c 0 0` (an unprivileged whiteout since Linux 5.8, the
floor is 6.1) and a Perl `IO::Socket::UNIX`.

## Consequences

- Every `Sandbox` and `Replica` implementation has the method; it is
  required, with no default, so a wrapper that forgets to forward fails
  to compile rather than pass silently. Wrappers forward; fakes that no
  gate reaches answer `Failed`.
- The tree reader is on the always-review list. The seal's and the
  plain export's paths keep their behaviour by construction (no
  listing, no charge), pinned by `seal_ignores_skipped_nodes`,
  `export_with_skipped_workspace_is_the_export` and the existing cap
  tests.
- An unknown file type now fails every walk instead of being skipped;
  none exists on Linux.
- Known limit 1: a listed node beneath a folder B's open generates
  passes R4, as a file there does. Closure: evidence. It adds nothing a
  file there cannot do, and that case is ADR-079 known limit 2, narrowed
  to open-time code visible in the diff.
- Known limit 2: only names are judged. Directory modes, timestamps and
  ownership are in neither the export nor the listing, so a runner that
  keys a cache on them is not seen. Both shipped replicas run vitest with
  `--no-cache` (`replicas/cal-diy.toml`, `replicas/documenso.toml`),
  because its cache would sit in the sealed `node_modules`. Closure:
  evidence per shipped replica, recorded here by the second pull
  request; a replica whose runner keys on them needs a new issue before
  it gets a fix gate.

## Alternatives considered

1. **F1: new entry kinds in the ADR-010 format**, so `changes_between`
   reports them as added with no gate change. Rejected: `boneli-workspace`
   decodes agent bytes for `diff`, `apply`, `materialize` and
   `changes_between`; each would have to refuse or drop four new kinds,
   and `materialize` would create FIFOs on the host as the runner user.
   All of that for one reader.
2. **F3: a second walk, or an in-pod `find` exec after the export.**
   Rejected: two walks of one tree for one answer, and two moments that
   can differ. `find` adds an exec per pod and a parser on the runner for
   text the pod wrote.
3. **F4: fail the export of a `Verify` pod on any skipped node.**
   Rejected: the walk knows neither runner paths nor phases, and one
   empty folder a base open leaves (unmeasured until M2) would refuse
   every gate on that replica.
4. **F5: `copy_out` probes at each absent runner path.** Rejected: the
   `Replica` port has no `copy_out`, and a probe sees only "at", not
   "above" or "beneath", so R3 and R4 would stay blind.
5. **Change `export`'s return type** instead of adding a method.
   Rejected: it touches all 65 `.export(` calls on main for a field only
   the gates read.

## Accept when

The second pull request's runs show, on both replicas and both legs
(replica-acceptance) and on both oci-acceptance legs:

- **M1**: one open check with the listing on Cal.diy takes at most 6.4 s
  per pod, ADR-079 D5's pass line (5 % of the shortest Cal.diy fix gate,
  0.05 × 642.3 s = 32.1 s over 5 checks), with the listing inside the
  check it bounds. Expected near ADR-079's measured 0.28 s export and
  0.69 s check (an estimate: one push per listed node, no sort).
- **M2**: two base opens list the same nodes (path and kind), and no
  listed node lies at, above or beneath a runner path, or at or beneath
  a dependency path. Otherwise R4 or R2 would refuse every gate on that
  replica, and the pull request goes back to the operator with the lists.
- **M3**: the 26 planted cells of ADR-079 known limit 3 (Cal.diy 7
  absent names, Documenso 6, each as a FIFO and as an empty folder) are
  each refused by R2, and the FIFO and empty-folder fixes of
  `gates_end_to_end` end at pod F's open with no run.
