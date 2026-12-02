# ADR-042: The Linux sandbox adapter: pods, workspace exchange and fail-closed outcomes

- Status: accepted (2026-12-02, with part 7 of #8)
- Date: 2026-11-28

## Context

#8 builds `boneli-sandbox-linux`, the real adapter of the `Sandbox` port
on the runtime of ADR-007. It lands in seven pull requests (six until
the re-plan after part 4: the contract and the runtime calls the adapter
still lacked come as part 5, before the adapter, part 6), and this ADR
grows with them: each PR adds the decision it implements, and the last
one accepts the ADR. This revision holds D1, from part 1, D2, from part
2 with the clauses of part 5, D3, from part 3 with two follow-ups of its
review in part 4, D5 and the copier of D6, from part 4, the remover of
D6, the runtime calls of D8 and the port side of D10, from part 5, and
D4, the lock and the freeze of D5, the rest of D6, D7, D8's outcomes and
D10's adapter side, from part 6, and D9, the host preflight, the durable
layers of D6 and D8's bounds rechecked on the kernel floor, from part 7.

The sandbox copies a workspace in when a sandbox is created and exports
one when the agent is done (ADR-004, D11). The format is ADR-010's (D2):
a magic line and canonical, length-prefixed entries, which the git
adapter decodes on the host before it writes them with `materialize`
(D3) and runs git over them. Both live in `boneli-git-cli`, and an
adapter cannot depend on another adapter (rule `graph-adapter`,
ADR-001). ADR-010 named the way out in its consequences: when #8 needs
the codec, it moves `Workspace` and `materialize` into a support crate
and passes the path rule in, so the support crate stays generic. Since
ADR-018 that rule is the tree path rule (`TreePath::parse` and
`TreePath::is_repository_metadata`), not the citation rule ADR-010 named.

Support crates depend on support crates only (rule `graph-support`), so
the moved code cannot name `TreePath`, which lives in the core crate
`boneli-app`.

One rule differs between the two users. The git adapter refuses
repository metadata in `materialize` as defense in depth: its `diff`
drops metadata first, so an entry there is a bug upstream. The
sandbox's snapshot carries its generated one-commit `.git` on purpose
(ADR-010, D1), and the copy-in must write it.

## Decision

### D1. The workspace format in a support crate, `boneli-workspace`

`Workspace`, `DecodeError`, `EntryProblem`, `Kind`, `MAGIC`,
`DEFAULT_MAX_NODES` and `materialize` (with `MaterializeError`,
`DirectoryProblem` and `Item`) move from `boneli-git-cli` to a new
std-only support crate, `boneli-workspace`, listed in `roles.support` of
`tools/architecture.toml`. It has no dependencies. The code moves with
its unit tests, and nothing it checks or refuses changes.

**The path rule is a type parameter.** The crate defines

```rust
pub trait PathRule {
    type Path: Clone + Debug;
    type Problem: Debug;
    fn check(path: &[u8]) -> Result<Self::Path, Self::Problem>;
    fn is_metadata(path: &[u8]) -> bool;
    fn bytes(path: &Self::Path) -> &[u8];
}
```

and `Workspace<R: PathRule>` keeps each entry under the rule's own path
type, so `iter` and `get` hand the adapter the type it works with.
`DecodeError<P>` carries the rule's problem in `Path`. The git adapter
passes `TreeRule`, whose three functions are `TreePath::parse`,
`TreePath::is_repository_metadata` and `TreePath::as_bytes`, and
re-exports `Workspace` and `DecodeError` as aliases under it, so its
callers keep their names. The sandbox adapter will pass a rule that
delegates the same way. A test in each adapter pins its rule to
`TreePath` byte string by byte string (`git_cli_rule_is_tree_path` for
the git adapter), so the two adapters cannot drift apart from each other
or from the core.

**Order is by bytes, never by the rule's type.** The map is keyed by the
path's bytes (`PathRule::bytes`), compared as bytes. The canonical
encoding, the ancestor check and the directory lookups depend on byte
order (ADR-010, D2), and with this key no rule's `Ord` can change them;
`TreePath`'s order is byte order anyway (ADR-018, D1), so for the git
adapter nothing changes. `decode` also checks order on the bytes it
keeps, the rule's `bytes` of the parsed path, so the map and the checks
see the same bytes.

**`materialize` takes a `Metadata` mode.** `Metadata::Refuse` refuses
repository metadata, in entries and gitlinks alike, before anything is
written: the git adapter passes it, which is the behavior before the
move. `Metadata::Carry` writes metadata like any other entry: the
sandbox passes it. Every other check, the node cap, the gitlink checks,
the parent check, `create_new` and the explicit modes hold in both
modes. `Carry` is only for copying into a sandbox a snapshot whose
repository metadata the runner generated, never for a tree the agent
wrote: on a host directory where any git runs, an agent's `.git/config`
or `.git/hooks` (`core.fsmonitor`, a hook) would run as the runner user.
Every tree read back from a sandbox goes through `Refuse` or drops its
metadata first.

**A test seam for `insert`.** `Workspace::insert` looks every ancestor
up, which costs O(depth × length) per path (ADR-010, D2, review of #30
part 2), so it was test-only. The git adapter's own unit tests build
small workspaces with it, so it is built under the crate's tests and
under the feature `test-seam`, which the adapter enables from
`[dev-dependencies]` only; resolver 3 keeps the feature out of normal
builds, as for `boneli-private-dir` (ADR-030, D4).

Why not `boneli-app`: the codec alone would fit the core, but
`materialize` writes files, which the core cannot (ADR-001), and it uses
the codec's internal walks (`new_directories`, `implies_directory`).
Splitting the two across crates would make those walks public API.

Why not `boneli-sys`: the reasons of ADR-021, D1. It is the one crate
where `unsafe` compiles, and it carries a `compile_error!` for anything
but little-endian Linux on x86_64 and aarch64; the git adapter would
link the sandbox runtime for code that needs no syscall wrapper.

Language: Rust. The code being moved is Rust, and a workspace member
cannot be anything else.

### D2. The port's shape: pods, pod limits, workspace exchange, layers

ADR-004 (D11) left the `Sandbox` port minimal: one root filesystem, a
per-command `Limits { wall_ms, memory_bytes, processes }`, `exec`,
`copy_out` and `destroy`, and no way to copy a workspace in or export
one. #8 needs a pod (the agent's container next to PostgreSQL or Redis,
which talk over loopback), the workspace exchange, the dependency layers
of the prepare phase and the phase rules of ARCHITECTURE "Isolation".
The extension rule of ADR-004 (D1) lets #8 add operations and clauses;
this decision records them, and ADR-004 stays as it is. The port lives
in `boneli-app` (`src/sandbox.rs`), so it is pure: no new crate, no
dependency.

**The spec.**

```rust
SandboxSpec {
    phase,
    containers: Vec<ContainerSpec { name: ContainerName, rootfs }>,
    workspace: WorkspaceBytes,
    dependencies: Vec<LayerRef>,
    brokers: Vec<Broker { name: BrokerName, socket: String }>,
    limits: PodLimits,
    user: u32,
}
PodLimits { memory_bytes, processes, cpu_millis, workspace_bytes,
            workspace_inodes, tmp_bytes, shm_bytes }
Limits { wall_ms, output_bytes }
```

The first container holds the workspace, the dependencies and the
brokers; the others (a database, a cache) get their own root, `/tmp` and
`/dev/shm`. `Command` gains `container`, the name it runs in.

- **Memory and the process count move to the pod.** The cgroup is the
  pod's: ADR-007 (D8) has one keeper per cgroup, no sub-cgroups and
  `memory.oom.group` over the whole tree, so a per-command memory limit
  would need a cgroup per command that the keeper does not watch. What
  stays per command is what only a command has: its wall time and its
  output.
- **`output_bytes`** bounds each of the two streams. One byte more kills
  the command and fails the exec, so a cut transcript is never returned
  as a whole one; the verifier would otherwise judge test output it did
  not see. **`ExitStatus::TimedOut`** is the wall limit's own status: a
  `Signal(9)` would look like the workload's own kill.
- **Copy-in is a spec field, not an operation.** Dependency layers are
  bound under `/workspace` after the copy-in and before `pivot_root`,
  while the host paths are still visible (D3), so the workspace must be
  there before the first process runs. An operation would need a running
  pod, and then the mounts would come after it.
- **`WorkspaceBytes`** prints only its length in `Debug`: the bytes are
  the customer's code, and a spec lands in failure details and logs.
- **Names.** `ContainerName` is an RFC 1123 label,
  `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`, and not `localhost`. It becomes
  the UTS host name and an alias in every `/etc/hosts` of the pod (compose
  files address services by name), so the grammar is also what keeps a
  name from adding a line to those files; 63 is the label limit of
  RFC 1123, and a longer name is no host name. `BrokerName` is
  `[a-z][a-z0-9-]{0,30}`, bound at `/run/boneli/<name>.sock` for the shim
  (#9). The 31 bytes are a choice, not a measurement: the path then has
  at most 48 bytes. The hard ceiling is 90, the 108 bytes of `sun_path`
  minus `/run/boneli/` (12), `.sock` (5) and the NUL; above it the shim's
  `connect` fails. The grammars are ASCII and checked byte by byte, so a
  Cyrillic look-alike, a zero-width or blank character, upper case and a
  newline are all refused.

**The pod relations are one core function.** `PodLimits::check(n)`, with
`n` the number of containers, refuses:

- `n = 0`;
- any size of 0: for a tmpfs, 0 means unlimited (ADR-007);
- `workspace_bytes + n × (tmp_bytes + shm_bytes) > memory_bytes`, or a sum
  past 2^64. Every writable file system of the pod is a tmpfs, and what
  the pod writes there is charged to its `memory.max` (D4; the copied-in
  bytes are the runner's until the pod rewrites them, and it can rewrite
  all of them, so the sum stays what it is); a tmpfs cap above
  `memory.max` never fires before the OOM kill, so it would bound
  nothing;
- `processes < n + 2`. Each container's anchor (D3) is one task for the
  pod's life, and an exec needs two while it starts: the joining process
  and the program it clones. With `n + 1` the first exec cannot start;
- `cpu_millis < 10`. `cpu.max` is `cpu_millis × 100` µs over a period of
  100,000 µs (the kernel default; measured on the dev host: a fresh
  cgroup reads `max 100000`), and the kernel refuses a quota below
  1,000 µs (ADR-007, D8). With 9 the write of `cpu.max` fails at setup.

`SandboxSpec::check` adds what else needs no file system: unique
container, broker and layer names, broker sockets that are absolute paths
without NUL, no broker in a `Verify` sandbox, and a user other than
4,294,967,295, `(uid_t)-1` (ADR-007, D1). Both adapters call it first in
`create`, so they cannot disagree on what a valid pod is. There is no cap
on the number of containers: the bound is `processes`, and the runner's
descriptors, past which `lease` already fails closed (ADR-025, D2).
`overlapping_paths` finds two dependency paths that are equal or nested
(`node_modules` and `node_modules/x`); both adapters use it in `seal`,
and over the paths of all layers of a spec in `create`.

**New operations.**

- `start(id, &Command)`: a service. It runs until `destroy`, and its
  output is discarded; a service that dies fails the pod at the next
  operation (D8).
- `export(id) -> Vec<u8>`: the workspace in the `Git` adapter's snapshot
  format, without the dependency mounts. `Git::diff` takes it.
- `seal(id, &[RelativePath]) -> LayerRef`: copies these directories of a
  `Prepare` sandbox into a new layer. Any other phase, no path and two
  paths that overlap are refused.
- `release(&LayerRef)`: removes a layer. A layer a live sandbox mounts is
  refused, because deleting it under a live bind would empty that pod's
  dependencies (D6).

Every refusal is `SandboxError::Failed` with a detail. No error variant
is added: nothing a caller does differs between the refusals, each of
them is a bug in the caller's spec or a host problem, and the detail
names which. `UnknownSandbox` stays the one handle error, also for
`start`, `export` and `seal` on a destroyed sandbox.

**Phase rules.** A `Verify` spec with any broker is refused (ARCHITECTURE:
verification runs "without either socket"), and only a `Prepare` sandbox
can be sealed. A layer is the one thing that travels from one sandbox
into another, so with this rule nothing the agent wrote can become a
layer the verify sandbox mounts (invariant 6).

**The contract** grows from 7 to 28 clauses, 24 with part 2 and four
more with part 5; each new one has its own mutant in
`boneli-replay-check`, and the mutant table stays a bijection (83
clauses, 100 mutant cases over all ports):

| Clause | What it requires | Mutant |
| --- | --- | --- |
| `unknown-container` | an exec or start in a container the pod does not have is `Failed`; an exec in the second container runs there, and a `write` there leaves the workspace as it was (`copy_out` `NotFound`, export unchanged) | `IgnoresContainer`: runs it in the first |
| `limits-checked` | a two-container spec with 3 tasks, memory one byte below the storage sum, `cpu_millis` 9, a `tmp_bytes` of 0, the user 4,294,967,295, two containers of one name, two brokers of one name, or a broker socket that is relative or holds NUL is `Failed` | `UncheckedLimits`: creates with generous limits |
| `output-cap` | output of exactly `output_bytes` is returned whole, one byte more is `Failed`, on the standard and on the error output | `TruncatesOutput`: cuts it and returns it |
| `wall-limit` (part 5) | a command that runs for 20 times its `wall_ms` ends `TimedOut`, the next one under the same limits ends with its own status, and the first one under limits that leave it the time ends `Code(0)` | `IgnoresWallLimit` |
| `refusals-reported` (part 5) | in each phase: a command that is refused one call reports exactly that refusal, complete, in the first container and in the second, whether it ends with a code, with `Code(0)` or by a signal; the command after it reports none; the first one again reports the same, counted once; a command refused two kinds, one of them three times, reports both in the order first seen; one that hangs after a refused call ends `TimedOut` with that refusal, and the command after it reports none | `DropsRefusals` |
| `start-runs` | what a started service writes is in the workspace once the fixture's `settle` command returns | `StartIgnored`: runs nothing |
| `service-refusals-reported` (part 5) | in each phase: no service record without a service, also after a command was refused a call and after a start that failed; with a service that is refused one call, exactly one record of that service and refusal, on two reads; after it was refused further calls, all of them, in the order first seen; `settled`, `again` and the command next to it report none; a second service of the same program in the same container, and a third in the second container, add a record of their own; another sandbox has none; a command that is refused a call next to them reports exactly that, also one that times out, and leaves the records as they were; once the recorders stopped early, the same records, incomplete, also after a command ran or failed for it, and `destroy` is Ok; a service that ended keeps its record, complete, also after a command ran or failed for it | `DropsServiceRefusals` |
| `export-round-trip` | a sandbox created from a workspace holds its file and exports that workspace byte for byte | `ExportEmpty` |
| `export-sees-write` | after `write`, the export is the workspace with the file set | `ExportStale`: exports the workspace it was created from |
| `copy-out-no-symlink` | `copy_out` through a symlink at the path or at a parent, each to a planted file outside the workspace, and through a link at the path with a relative target inside the workspace, is `Failed` | `FollowsLinks` |
| `verify-without-brokers` | a `Verify` spec with a broker is `Failed`, an `Agent` spec with it is created | `VerifyKeepsBrokers`: creates it as `Agent` |
| `seal-prepare-only` | sealing an `Agent` or `Verify` sandbox is `Failed`, a `Prepare` one is sealed | `SealsAnyPhase`: creates every sandbox as `Prepare` |
| `seal-no-symlink` | with a symlink at the sealed file or at the sealed directory, or a link at the file with a relative target inside the workspace, the seal is `Failed` or gives a layer whose file is not the planted one | `SealFollowsLinks`: copies the planted file in |
| `sealed-layer-mounted` | a sandbox with the layer reads the sealed file, as it was at the seal, after the sealed sandbox wrote again and was destroyed; a sandbox without it reads nothing, and the copy target is empty before the read | `DependencyNotMounted`: drops the dependencies |
| `dependency-read-only` | after a write beneath the mount in an `Agent` sandbox, that sandbox and a `Verify` sandbox with the same layer read the sealed content | `LayerWritable`: the write reaches the layer |
| `export-without-mounts` | the export of a sandbox that mounts a layer is the workspace it was created from | `ExportsMounts`: walks into the mount |
| `dependency-overlap-refused` | a spec that lists one layer twice, two layers sealed from one directory, or (part 5) two where one directory lies in the other, in either order, also as the second directory of one layer or of both and with a third layer before, between or after them, is `Failed`; each layer alone, and two and three of sibling directories whose names share a prefix, are mounted | `IgnoresOverlap`: mounts the last over the others |
| `dependency-over-workspace-refused` (part 5) | a layer over a workspace with a file beneath its path, one the layer holds too and one it does not, at its path, or at a parent of its path is `Failed`, also when it is the second layer's path or a layer's second; each such workspace is created without the layer, and the layer is mounted over one whose file only shares the path's prefix | `HidesWorkspaceFiles`: mounts it over the files |
| `distinct-layers` | three seals give three handles, two of them of the same sandbox | `ReusesLayer` |
| `released-layer-unknown` | after `release`, a spec naming the layer and a second release are `Failed` | `ReleaseIgnored`: reports success, keeps it |
| `layer-in-use-kept` | `release` of a layer a live sandbox mounts is `Failed`, the sandbox still reads it, and after `destroy` it is released | `ReleasesInUse` |

Three of ADR-004's clauses are stronger: `isolated` and
`fresh-after-destroy` also require the other sandbox's export to equal
the workspace it was created from, so a write that leaked into another
sandbox's export is caught and not only one that leaked into its
`copy_out`; `destroyed-is-unknown` also covers `start`, `export`, `seal`
and, since part 5, `service_refusals`.

Review of part 2 (run 1) showed broken adapters that passed the first
version of 18 clauses; each now fails a clause, and six of them stay in
the table as regression mutants: `KnownInFirst` (a known container's
command runs in the first) fails `unknown-container`, `LimitsOnly` (an
adapter that calls `PodLimits::check` and not `SandboxSpec::check`) fails
`limits-checked`, `FollowsRelativeLinks` fails `copy-out-no-symlink`, and
`LayerFollowsSource` (a layer that is a live view of its sandbox),
`LayerDiesWithSource` (a layer that dies with it) and `MountsAll` (every
layer in every sandbox) fail `sealed-layer-mounted`. Run 2 added
`SealFollowsRelativeLinks` (a host-side copier follows a relative link,
which resolves there as it does inside) to `seal-no-symlink` and
`ErrorOutputUncapped` to `output-cap`, and the clause
`dependency-overlap-refused`. A layer listed twice is no variant of
`limits-checked`: it overlaps itself, and that clause, which seals real
layers, checks both refusals; a spec check of its own could not be told
apart from the overlap check. Run 3 left two refusals that `create`
documents and no clause checked, m14 and m15 of that review; part 5 adds
them.

**Part 5's clauses** were written against the adapters they must not let
through, and those that the clause's first case alone would have let
through stay as regression mutants. `wall-limit`: `WallIsSignal` reports
the kill, and `FixedWallLimit` cuts every command off at one time of its
own, which only the run of the same command under longer limits shows.
The suite has no clock (the core has none), so the fixture's command ends
by itself after 20 times its `wall_ms`: an adapter without a limit fails
the clause after that time instead of hanging the suite. The factor 20 is
room for a loaded host, chosen, not measured: a kill that comes 19
`wall_ms` late is still told from none; at 2 a late kill would fail a
sound adapter, and a larger factor only makes the one whole run
longer. `refusals-reported`: `CarriesRefusalsOver`
keeps one record per sandbox, and `CountsRunOn` reports only the kinds of
this command but with the counts of all. `service-refusals-reported`:
`DrainsServiceRefusals`, `MergesServices`, `CommandsAreServices`,
`ServicesInResults`, `ServicesOfTheFirst` (every record names the first
container) and `SharedServiceRecords`; and
`destroyed-is-unknown`: `DestroyedHasNoServices`. `dependency-overlap-refused`:
`EqualPathsOnly` is m15, `OverlapsFirstPathsOnly` compares one path of
each layer, and `RefusesAnyPair` and `PrefixOverlaps` are what the clause
let through without its mounted pairs.
`dependency-over-workspace-refused`: `HidesWorkspaceFiles` is m14;
`SeesCollisionsOnly` refuses only a file the layer holds too,
`SeesFirstMountOnly` and `SeesFirstPathsOnly` check one layer, or one path
of each,
`HidesFileAtMount` and `HidesFileAtParent` miss one place, and
`RefusesTrackedWorkspaces` refuses every workspace with a file. A file at
a parent of the path leaves no place for the mount point; `create`'s
documentation names it since part 5. `distinct-layers` is checked before
the two, because their mounted pairs need two handles.

Review of part 5 (run 1) showed adapters that passed these; each now fails
its clause and stays in the table. `refusals-reported`:
`RefusalsOfTheFirstOnly` (no refusals outside the first container),
`DropsTimedOutRefusals`, `CountsOne`, `FirstKindOnly`.
`service-refusals-reported`: `OneRecordPerContainer`,
`OneRecordPerProgram`, `FreezesServiceRecords` (at the first read),
`ServiceRefusalsOfTheFirstOnly`, `ServiceCountsOne`,
`ServiceFirstKindOnly`, and for a recorder that stopped `AlwaysComplete`,
`DropsIncompleteEntries` and `ForgetsServicesOnceFailed`.
`dependency-overlap-refused`: `OverlapsFirstOfLater` (only the first path of
a later layer is compared) and `OverlapsNeighboursOnly`. Run 2 added, to
`refusals-reported`, `SortsKinds`, `SortsKindsByCount`, `DropsOfFailed`,
`DropsOfSignalled`, `DropsOfZero`, `HandsKilledRecordOn` (to the command
after one that timed out), `CapsCounts` (at 2), `RefusalsInVerifyOnly` and
`NoRefusalsInPrepare`; to `service-refusals-reported`, `ListsFailedStarts`,
`ServiceSortsKinds`, `ServiceCapsCounts`, `ServiceRefusalsInVerifyOnly`,
`ForgetsEndedServices` and `EndedIsIncomplete`; and to
`dependency-overlap-refused`, `OverlapsWithFirstOnly`,
`OverlapsWithLastOnly` and `MissesSecondPaths`. Run 3 added, to
`service-refusals-reported`, `CommandsReachServices`,
`LosesRefusalsNextToServices`, `AgainCarriesServices`,
`SettledCarriesServices` and `TimeoutClearsServices`: no refused command
had run next to a service. Its last three findings came with part 6
(STOP 2 of part 5): `ListsUnexecutedStarts` (a start that failed at its
program has a record; the clause had only failed starts in unknown
containers, so the fixture has an `unstartable` command now), an `end`
command that ran must end with `Code(0)` (an `end` that is no program
ended no service and passed), and the fixture's documentation says that a
command is PID 1 of its PID namespace, so `refused_kinds` must end by a
fault: the kernel drops a signal PID 1 sends itself with the default
action.

`copy-out-no-symlink` closes what ADR-004 (D11) left to #8. It requires
`Failed`, not `NotFound`: an adapter cannot report a refused symlink as a
missing file, and a fixture whose `link` command planted nothing fails
the clause instead of passing it. Its relative link points to a sentinel
inside the workspace, which the container and the host resolve to the
same bytes, so an adapter that follows links where the absolute targets
do not resolve (on the host, as the runner user) shows too. A seal is
not required to refuse every link: D6 carries links in a layer raw, so
`seal-no-symlink` requires only that the planted file never reaches the
layer. The fixture brings what only the adapter's test knows: a second
container, commands that plant a file outside the workspace and link to
it at the path and at a parent, one that links the path to a sentinel by
a relative target, a broker, a dependency directory that the path lies
beneath, a command that copies the path out of a mounted layer to a path
outside it (the real adapter's `copy_out` does not cross a mount, D5), a
command that writes other content over the path, two that print known
output, one on each stream, and a service with a command that waits until the service has
written. Part 5 adds a directory between the dependency and the path
(`nested`), a command that hangs with its limits, commands that are refused
one call and end with a code or with `Code(0)`, two kinds and end by a
signal, and one call before they hang, two services of one program that are
each refused one call, a command that makes the first be refused again, and
a service that ends on a command, each with the refusals expected. The
pod's limits fit two containers with three services and a command. Like the `Git` suite,
`run` takes an `edit` hook over the
adapter's snapshot format. Fixture guards turn the vacuous cases into
violations: empty planted content, an `edit` that changes nothing, a
second container whose name the spec already uses, a path not beneath
the dependency, a copy target inside it, overwritten content equal to
the content, and empty printed output; since part 5 also a hang the other
limits would cut off too, an expected refusal of one call that is not
counted once, one with a field missing, blank or not printable ASCII, kinds
that are fewer than two, in ascending order or all counted less than three
times, a refused command that does not end as it is to, service refusals that equal
each other's or the command's, services that are not one program in the
first container, and a `nested` that is not strictly between the
dependency and the path.

**The in-memory adapter.** `MemorySandbox` reads and writes the workspace
in `MemoryGit`'s packed tree format. A scripted `Program` now writes
`Write::File` or `Write::Symlink` at workspace paths, files outside the
workspace by absolute path (`outside`, for `plant`) and copies from an
absolute path, a mounted layer included, into the workspace (`copies`,
for `read`). Writes replace and never follow, and only a run in the
first container reaches the workspace. `copy_out` refuses a symlink at
the path or at a parent and a path beneath a mount. The packed format
holds files only, so an export of a workspace with a symlink is
`Failed`, never a tree with the link dropped. It checks what needs no
process: `SandboxSpec::check`, the workspace format, known layers and
their paths, that no dependency path lies at or above a file of the
workspace, the workspace's inodes (every file, directory and mount point,
and the root), the seal phase, the output cap and, since part 5, the wall
limit: a program says how long it runs (`runs_ms`), and nothing sleeps.
A program's scripted refusals come back with its result and, for a
service, in its record; its arguments are part of its name, and it can
make running services be refused further (`provokes`) or end them
(`ends`). `lose_recorders` makes the services' records incomplete and fails
the pod, and so does a service that ended, as the Linux adapter's D8 does.
`entry` shows what a
program left at an absolute path, without following anything, as
`commands` shows what ran; the `FollowsLinks` mutant follows links with
it.

Rejected:

- **A copy-in operation.** See above: the mounts must come after the
  copy-in and before `pivot_root`.
- **Keeping memory and processes per command.** It needs a cgroup per
  command, which ADR-007 (D8) excludes, or limits that look per command
  and are the pod's.
- **One root filesystem per sandbox and a service as a second sandbox.**
  Two sandboxes do not share loopback, and the agent's tests reach
  PostgreSQL on 127.0.0.1:5432.
- **New error variants for every refusal** (`UnknownLayer`, `LayerInUse`,
  `WrongPhase`). No caller branches on them yet; the extension rule can
  add one when a caller does.

### D3. The pod's processes: anchors, joined commands, the memory release

The real adapter needs what `spawn` (ADR-007, D4) cannot give: several
containers that share one loopback, commands that run in a container
that already exists, and a holder for the layer pins of ADR-025 (D2)
that lives exactly as long as the pod. Part 3 adds this to `boneli-sys`
(`src/anchor.rs`, `src/release.rs`); the adapter of part 6 uses it.

**A pod** is one user namespace with ADR-007's single id mapping (D1)
and one network namespace with only `lo`, inside one cgroup (ADR-007,
D8). **Each container has an anchor**: a clone of the runner that never
execs, PID 1 of a PID namespace of its own, which owns the container's
mount, UTS and IPC namespaces and holds its pins as open descriptors.

- **The first anchor** (`Anchor::create`) is cloned as `spawn` clones a
  sandbox: `clone3` with the namespaces of ADR-007 (D7) and
  `CLONE_INTO_CGROUP`, the id maps, a session keyring of its own, the
  `oom_score_adj` raise and the cgroup namespace. Its steps differ in
  one place: `lo` comes up before the root, so the anchor can report at
  its fill point which loopback addresses exist (`/etc/hosts` lists
  `::1` only where `lo` has it, D7).
- **A later anchor** (`Anchor::join`) and **every command**
  (`Anchor::exec`, for a service too) start in two stages. Stage 1 is
  cloned into the pod's cgroup with no namespace. It calls `setns` on
  the anchor's pidfd and then `unshare`, then clones stage 2 with
  `CLONE_PARENT | CLONE_PARENT_SETTID`, records its pid and exits:

  | | joins (`setns`) | creates (`unshare`) |
  | --- | --- | --- |
  | exec | user, network, cgroup, mount, UTS, IPC | mount (a copy of the anchor's), PID |
  | later anchor | user, network, cgroup | mount, PID, UTS, IPC |

  An exec's stage 2 is PID 1 of its own PID namespace, as a `spawn`ed
  program is: it takes its orphans and ends them when it exits. It mounts
  a procfs of that namespace over each procfs of the container's root,
  with ADR-007's covers over `keys` and `key-users`, so it never sees the
  anchor; then it runs ADR-007 D4's sequence from `setsid` to `execve`,
  under the notifying program whose denials a supervisor of the runner
  records (ADR-043). The procfs is mounted through the working directory
  (`fchdir`, then `mount` on `.`), because `/proc/self/fd/<n>`, which
  `spawn`'s child uses, resolves in the container's `/proc`, the
  anchor's, which does not show stage 2. A later anchor's stage 2 runs
  the first anchor's sequence from the root on.

**Why two stages and `CLONE_PARENT`.** `unshare(CLONE_NEWPID)` puts only
the caller's children into the new PID namespace, so the program must
be a child of the process that joined. With `CLONE_PARENT` that child
is the runner's, which reaps it through a pidfd of its own
(`pidfd_open`): race-free, because only the parent reaps, and an
unreaped child keeps its pid. The kernel writes stage 2's pid into a
page the runner mapped shared before the first clone
(`CLONE_PARENT_SETTID`), during the clone. So the runner knows its second
child even when stage 1 dies before its record (an OOM group kill or a
`cgroup.kill` during a setup), and checks the record against the page;
without the page that child stayed a zombie for the runner's life
(`lost_first_stage_leaves_no_second`). A gate pipe holds stage 2 until
stage 1 has written its record, so the records arrive in order. Code
in the runner's process that reaps with `waitpid(-1)` or sets `SIGCHLD`
to `SIG_IGN` would take these exits; std does neither, and the crate
docs say so.

**The fill point.** An anchor runs its mounts up to `AnchorSpec::fill_at`,
then reports and waits for one byte on a socket pair. Meanwhile the runner
works in the new root through `Fill::open`: `/proc/<pid>/root` of the
anchor, which has not pivoted, checked against its pidfd after the open,
then `openat2` beneath it with `RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS |
RESOLVE_NO_MAGICLINKS`, so a symlink in an image cannot point the runner,
which holds the git token, at a host path (`fill_follows_no_symlink`).
There it copies the workspace in and creates the mount points of the
dependency binds (D4, D6). Then it resumes the anchor, which mounts the
rest, pivots, sets its hostname, calls `setsid`, drops every privilege
(ADR-007, D9) and loads the plain seccomp program. An anchor installs it
without a listener: it runs no workload, so there is no denied call to
record, and a listener would cost a supervisor thread per container for
the pod's life. The copy-in is not counted in the setup bound, because
the anchor only waits while the runner writes. A socket pair rather than
a pipe, so a resume sent to a dead anchor is EPIPE through
`MSG_NOSIGNAL`, not a SIGPIPE in a runner that does not ignore it. A
later anchor stays dumpable after `setns`: `commit_creds` counts the
runner's credentials, the namespace owner's in the parent, as a superset
(measured: a variant that set `PR_SET_DUMPABLE` again changed nothing,
and the tests fill later anchors through `/proc/<pid>/root`).

**Descriptors.** Right after its clone, an anchor and a join's stage 1
close every descriptor but the ones they keep (the report pipe, the
resume socket, the pins, a join's stdio and listener socket). Without
that, an anchor waiting at its fill point held copies of the runner's
other descriptors, among them the report pipes of other pods' setups,
whose EOF then waited for that fill
(`anchors_at_the_fill_point_hold_no_runner_descriptor`,
`join_stages_hold_no_runner_descriptor`). Before the release, the anchor
closes everything but its pins and the report pipe, which it closes
after its last record: a holding anchor has exactly its pins open
(`anchor_descriptors_are_its_pins`), and its pins stay held when the
runner is killed, until `cgroup.kill` (`anchor_pins_outlive_the_runner`;
#33 sweeps such pods after a crash).

**A fresh stack for every anchor.** A clone without `CLONE_VM`
continues on a copy of the calling thread's stack, with that thread's
TLS. So `create` and `join` clone the anchor (or a later anchor's first
stage) from a thread of their own, whose stack is an anonymous mapping
made for it alone (`pthread_attr_setstack`, 1 MiB with a `PROT_NONE`
guard page at each end). The thread is joined before the call returns,
and the mapping is unmapped after the join. A join that fails, which
only a bug causes, does not return while the thread may still run on the
stack or write into the caller's frame (part 4, STOP 2 of part 3): the
thread records its kernel thread id first, and the runner polls
`tgkill(pid, tid, 0)` every millisecond until it answers ESRCH, which
the kernel gives once it has released the thread, after its last write
to user memory (the clear of its tid word at exit included). The thread
runs only the clone and a few descriptor calls that wait for nothing, so
the wait does not depend on the sandbox. Its length was not measured.
Then it detaches the thread, which frees the C library's record of an ended joinable thread
(glibc keeps that record in a list, on the fresh stack itself, until a
join or a detach; unmapped without it, the list would point into freed
memory), kills and reaps what the thread launched, unmaps the stack and
fails with `pthread_join`'s errno. For a later anchor what was launched
is the first stage, which may have cloned the second already: once the
first is reaped, the pid page (above) holds the second's pid, and `join`
kills and reaps it too. The first version of this left that second stage
unreaped on both CI legs, where the race went that way, and not on the
dev host (`failed_join_unmaps_the_fresh_stack`, which skips the join
through a test seam, and with `JoinFailsAfterExit` waits until the first
stage has exited by itself, so the second always exists). A tid comes back only after
the kernel's cyclic allocation has gone round all of `pid_max`, so the
wait cannot take a new thread for this one. Before part 4, a failed join
returned at once and left the mapping mapped, and the thread could still
write its result into the returned frame. The C library puts the
thread's TLS and
control block at the top of a stack it is given (glibc; musl does the
same where they fit and maps a fresh region of its own otherwise), so the
anchor's stack and TLS hold nothing but this crate's frames. 1 MiB: every
test passed with a 128 KiB stack and failed with 64 KiB (measured,
unoptimized), so 1 MiB is eight times what was enough. Not `std::thread`:
glibc keeps the stacks of exited threads in a cache and hands them to new
threads with their contents. Execs need no such thread: `execve`
replaces their memory. Review run 2 of part 3 showed why this is
needed. An anchor created from a runner thread kept a live marker in the
frame that called `create` and the thread's own thread-local, because
the TLS window lay at the top of that thread's stack. On the main thread
the window reached into the mapping next to rtld's TLS, the top of the
crate's own `memcg-keeper` thread stack. Stale frames under the release
were kept too (1,759 copies of a marker; 1,697 on the main thread)
(`worker_thread_anchor_keeps_no_runner_secret`,
`main_thread_anchor_keeps_no_runner_stack`).

**The memory release.** An anchor never execs, so without a release it
keeps a copy-on-write image of the runner's memory as it was at the
clone, for the pod's life and past the runner's own exit: up to that
much memory per container, buffers the runner has freed or zeroed since
included. Last in its setup, it reads its own `/proc/self/maps` (in its
own procfs, which is why an anchor's root needs a `Mount::Proc`; it also
needs a `Mount::Dev`, whose `null` covers an exec's procfs keys) and
unmaps every shared mapping, whatever its name (an anonymous shared page
reads as `/dev/zero (deleted)`, a memfd and SysV memory have names too),
and every anonymous one (no name, `[heap]`, `[stack…]`, `[anon:…]`),
except three kinds of ranges; a mapping that holds part of one loses
the rest:

- each ELF object's `.bss`, from its `PT_LOAD` headers, which the parent
  reads before the clone (`dl_iterate_phdr`): for each segment whose
  memory size exceeds its file size, the pages from the end of its file
  part to the end of its memory, both rounded up to a page, which is
  what the loader maps as anonymous memory. At most 64 such ranges
  (`BSS_MAX`; the dev host's runner has four objects, the binary, libc,
  libgcc_s and the loader), else `create` fails before the clone;
- the stack from 64 KiB under the release's frame up to a local of its
  caller's frame: nothing above is ever returned to, and the calls after
  the first `munmap` (the scan, libc's `syscall`) are a few KiB deep even
  unoptimized, so 64 KiB is a margin of more than ten. The local's
  address escapes into the call, so the call cannot become a tail call
  that would put the caller's frame below the release's, and the release
  refuses a caller address not above its own frame. Before the first
  `munmap` the release zeroes this window with volatile writes, from its
  bottom up to 4 KiB under a frame one call deeper than its own
  (`ZERO_MARGIN`; the calls it makes from there use a few hundred bytes,
  so 4 KiB is a margin of more than ten). That keeps no stale frame of
  earlier, deeper calls (`release_zeroes_stale_frames_under_it`: 1,280
  copies of a marker survive without it);
- 64 KiB around each of two thread-locals, one of the crate and libc's
  `errno`: glibc's static TLS block with its surplus and the thread
  control block, which holds the stack protector's canary on x86_64, are
  a few KiB, musl's smaller.

Each window ends at the mapping that holds its address, which the
release reads from its maps file before the first `munmap`, and a window
whose address no mapping holds fails the setup. Every window also ends
at the fresh stack's read-write part, whose bounds the plan carries, and
all three addresses must lie there: the stack address (item 6) and both
TLS addresses (item 7, part 4, STOP 2 of part 3), else the setup fails
before the first `munmap`. musl puts a thread's TLS on a stack it was
given only when the TLS and its 1,024 bytes of thread-specific data take
under 2,048 bytes and an eighth of the stack, and maps a fresh region
otherwise, read-write, with no guard page (review run 3 of part 3; the
test binary's TLS is 152 bytes); a window there
would end only at its mapping line, and a line can be two mappings
merged, so it could keep a runner neighbour (`windows_end_at_the_fresh_stack`
refuses either address off the fresh stack). The release ships for
glibc only (ADR-019), whose TLS always lies on the given stack; a musl
runner with a large TLS fails `create` instead of keeping memory. Both
ends of that part are guarded, because one mapping line is no proof of
one mapping: with a guard only under it, the fresh stack's top merged
with a runner mapping right above it into one line, and the TLS window
kept that neighbour's lowest 64 KiB (review run 3 of part 3, 2,048
copies of a marker, `fresh_stack_neighbour_is_released`). The
neighbour in the test is a `MAP_STACK` mapping, which since Linux 6.7
carries the same flags as the fresh stack. On 6.1 to 6.6, and on a
kernel without transparent huge pages, any private anonymous mapping
does, a malloc chunk of 128 KiB or more for one. Either the upper guard
or the clip alone keeps the neighbour out (measured: 0 copies each);
with both removed, 1,920 copies stay.

The `.bss` stays because code the compiler emits on its own needs it:
the first release unmapped it and crashed with SIGSEGV in glibc's
`memset`, which zeroed a stack buffer and read its size threshold from
libc's `.bss` (measured from the core dump). The first version took an
unnamed mapping that starts where a named one ends for a `.bss`, and
kept the whole mapping that held the stack pointer. Review run 1 of
part 3 showed both wrong. A 32 MiB runner buffer right above a shared
page (the pid page of a join running in another thread) or above a
private file mapping was kept, and a secret in it read back through
`/proc/<anchor>/mem` after the runner had zeroed and unmapped it
(`runner_buffers_next_to_named_mappings_are_released`,
`concurrent_setup_pid_page_is_released`). An anchor created on the
runner's main thread kept that thread's whole `[stack]`, the environment
block at its top and stale frames below
(`main_thread_anchor_keeps_no_runner_stack`, which creates the anchor
from an `.init_array` constructor of the test binary, the one place
before libtest's threads). The rest of the code after the first `munmap`
uses only its arguments, stack memory and raw `syscall`s, zeroes its
buffers before the first `munmap`, compares and resets byte by byte, and
cannot panic. Then it blocks every signal, writes its last record,
closes the report pipe and waits in `rt_sigsuspend` with every signal
blocked, so only SIGKILL ends it. A libc that kept a thread's TLS off
the fresh stack fails `create` before the first `munmap` (above), and
one that kept it farther than 64 KiB from both thread-locals would make
the anchor crash here, which fails `create` too: fail closed. Private file mappings stay
whole: code, read-only data and each object's written data, which the
code after the first `munmap` may read.

The numbers: the maps file is read in passes of up to 128 ranges, so it
is never read while it changes (a pass reads it whole, then unmaps), and
with at most 1,024 passes (131,072 ranges, twice the default
`vm.max_map_count` of 65,530) a host that raised the limit past that
fails the setup instead of looping. `anchor_releases_runner_memory`
dirties 268,435,456 bytes of heap before `create` and requires each
anchor's `Anonymous` in `smaps_rollup` below 64 MiB, a quarter of the
buffer, so a release that keeps the heap fails four times over.
Measured on the dev host in two runs: 568 and 572 kB for the first
anchor and 572 and 576 kB for a later one, against 263,272 and 263,380 kB
in the runner, and 568 and 572 kB for an anchor created on the main
thread (656 and 660 kB before review run 1, when the
thread's whole stack mapping stayed; 560 and 564 kB after run 1, before
the fresh stack); with the release removed, the first anchor kept
263,448 kB.

**The report protocol** (ADR-007, D4) becomes a stream of the same
12-byte records, ended by EOF. A record with errno 0 is a progress
record, of one of three steps only: `Forked` (stage 1's record, the
item stage 2's pid), `Fill` (the fill point, the item the loopback
families, bit 0 IPv4 and bit 1 IPv6) and `Release` (the hold, item 0).
Every other record is a failure, which never carries errno 0 (an errno
the call left at 0 is reported as EIO). A first anchor sends `Fill`,
then `Release`, then EOF; a later one `Forked`, `Fill`, `Release`, EOF;
an exec `Forked`, then EOF at its `execve`. Anything else is
`ProtocolError::Unexpected`, `Ended` or `Value`, after which every stage
is killed and reaped. `spawn`'s child sends no progress, and its decoder
refuses one. New step codes 31 to 36: `Setns`, `Unshare`, `InnerClone`,
`Forked`, `Fill`, `Release`; the sequences are
`Step::ANCHOR_SEQUENCE`, `JOIN_SEQUENCE` and `EXEC_SEQUENCE`, and a unit
test fails every step of each and gets its report back.

**`Mount::Tmpfs` gains `inodes`**, `nr_inodes` or `None` for the kernel's
default (half the host's RAM pages); `Some(0)`, which the kernel reads as
unlimited, is refused like a size of 0. The workspace's tmpfs takes
`PodLimits::workspace_inodes` (D2).

**Setup times** for D8's hang bounds (`setup_timing_report`, 50 runs of
each kind, printed on both CI legs too), min / median / p95 / max in two
runs on the dev host: a first anchor from the clone to its hold, created
and resumed with nothing to fill, 7.3 / 9.7 / 13.3 / 47.4 ms and
4.0 / 5.6 / 10.9 / 16.0 ms; a later one 6.8 / 8.9 / 11.6 / 12.8 ms and
3.3 / 5.1 / 6.9 / 7.5 ms; an exec from the clone to `execve`
3.5 / 5.3 / 7.7 / 9.6 ms and 2.5 / 3.2 / 4.4 / 4.8 ms. After review run 2,
with the clone on a thread of its own: 5.8 / 7.2 / 8.9 / 13.6 ms,
7.2 / 13.6 / 20.2 / 21.7 ms and 4.4 / 7.2 / 10.9 / 11.8 ms. Part 5 fixes the
bounds from these and the CI legs' numbers by D8's rule.

Rejected:

- **An exec'd helper binary as the anchor** (STOP 1, decision 2): it
  needs no memory release, but it is one more binary to ship, to find
  at run time and to put under an AppArmor profile, and it cannot use
  ADR-007 D4's allocation-free child as it is.
- **Unmapping the `.bss` too**, with the code after the first `munmap`
  kept free of calls the compiler emits into libc (`memset`, `memcpy`,
  `memcmp`): Rust gives no way to forbid them, and the measured crash
  was one. **Finding the `.bss` by adjacency** (an unnamed mapping that
  starts where a named one ends), the first version: it kept runner
  buffers (review run 1). **Switching the anchor to a stack of its own
  inside the clone**: a stack switch needs assembly per architecture,
  and a fork-like `clone3` cannot continue a Rust frame on another
  stack; a thread on its own stack gets the same without either.
  **A `std::thread` for the clone**: glibc reuses the stacks of exited
  threads with their contents (review run 2).
- **One stage with `setns` into the anchor's PID namespace**: the
  program would then share the anchor's namespace, see it and be no PID
  1, and its orphans would go to the anchor, which never reaps.
- **Stage 1 sending stage 2's pidfd over a socket** instead of the shared
  page: stage 1 can die between the clone and the send, which is the
  window the page closes.

Known limit: the kernel behaviour this relies on (`setns` with several
namespaces through a pidfd, Linux 5.8; a new procfs over the anchor's
in a mount namespace of the same user namespace, whose mounts are not
locked; `CLONE_PARENT_SETTID` with `clone3`) is verified on the dev host
(Linux 7.2), on the CI legs and, since #144 (ADR-045), on the 6.1 floor,
whose leg runs boneli-sys's host suite with the anchor tests; the kernels
between stay unswept, as ADR-007 says. The adapter's own suite joins that
leg in part 7.

**No program runs the runner's binary** (ADR-047, from review run 1 of
part 6). Until its `execve` a program is a clone of the runner, so a
program path, a symlink, a `#!` line or an ELF interpreter that names
`/proc/self/exe` made the runner's binary the program, through the host's
writable mount (the class of CVE-2019-5736). Every program now runs in a
Landlock domain that allows execution beneath its root only; the pod's
cases are refused with EACCES, an exec `Failed` and a start without a
service, in each container, as root and as a user, and the host binary
keeps its mode and times (`the_runners_binary_never_runs`). A debugger
inside one program, and renames and links across directories, work as
before (`a_debugger_works_inside_one_exec`,
`renames_and_links_across_directories`). ADR-047's known limits hold for
pods as they are: a host interpreter registered in binfmt_misc with the
flag `F` still runs for files of its magic (the runner's view of the
host, not the pod's choice); a pod has no root of one layer (D7); and no
process of a pod with the runner's `exe_file` shares a PID namespace with
a program: anchors and first stages are in PID namespaces of their own,
and the second stage is the program itself.

### D4. Writable storage is tmpfs only (part 6)

`/workspace` (the first container only: `workspace_bytes`, `nr_inodes` =
`workspace_inodes`, mode 0700, which `materialize` requires of its
target), `/tmp` and `/dev/shm` of each container are tmpfs of the sizes
the spec gives; the root stays read-only. Nothing a workload writes
reaches the host's disk except through `seal`, which is bounded (D6), and
a pod ends with its memory: no file outlives it, and it has no file on a
host file system to write, so ADR-007 D8's buffered-writeback OOM and the
release of `O_DIRECT` bios after the lift have nothing to arise from. That
is not the same as no block-device write: `sync(2)` in a pod runs the host
file system's own writeback in the pod's task (#157), and part 2 of #162
denies it. `memory.swap.max` of the pod is 0, because swap would move its
tmpfs pages onto the disk. PostgreSQL keeps its data and its socket
directory under `/tmp`, which is the command line of #13 and #31.

**No `io.max`, for reads either** (requirements from #157 and #162,
operator 2026-12-01; the plan had a `LinuxSandboxConfig::io` for reads of
the layers). A limit on a task is a limit on whatever that task carries for
the host: beside a pod at `wbps` 8 MiB/s a host `fdatasync` took 2.8 and
4.3 s instead of 0.05 to 0.10 s (btrfs), and beside a read limit alone
11.3 to 12.6 s instead of 0.2 to 0.9 s (ext4; both measured in those
issues). So the adapter sets none, and no `memory.max` is sized from one.

**One function builds every mount list** (`pod::mounts`), and it has one
place that makes a bind, read-only. A requirement from #144: before Linux
6.11 a sandboxed process can change `security.*` attributes of any file
in a writable bind (ADR-045, D7). `no_pod_mount_is_a_writable_bind` takes
the list of every container, with and without dependencies and brokers
(the phase changes nothing else), and fails on a writable bind or
overlay. The overlay is a requirement of its own, from #165: the last
unmount of a writable overlay syncs the whole file system of its `upper`,
also from a process that exits with it. An exec and a service have no list
but the procfs mounts of a joined process
(`joined_operations_mount_procfs_alone`). The host tests need no bind of the host either: a container's
root there is the host's `/usr` as a read-only layer, so the test-only
host binds the plan had are gone.

**Who pays for the copy-in.** A tmpfs page is charged to the cgroup of
the process that first writes it, and the copy-in is the runner's.
Measured on the dev host (2026-11-30): 100 MiB a process of cgroup
`runner` wrote through `/proc/<pid>/root` into a tmpfs of cgroup `pod`
were 104,857,600 bytes of `shmem` in `runner` and 0 in `pod`, also after
the pod rewrote half of it in place; after it truncated the file and
wrote 50 MiB, 0 and 52,428,800. `copied_in_bytes_are_not_the_pods` pins
it on the adapter: 0 bytes of `shmem` in a pod with 64 MiB copied in
(dev host; the test asks for less than 32 MiB, half). So up to
`workspace_bytes` per live pod sit in the runner's cgroup, and the
runner's memory must hold the sum over its live pods, besides the exports
(Consequences).

**The runner must not swap.** The pod's swap limit does not reach those
pages, and a pod can rewrite them in place. So `LinuxSandbox::new` writes
`0` to `memory.swap.max` of the runner's own cgroup (the `0::` line of
`/proc/self/cgroup`) and reads it back; what it reads decides, so a
service with `MemorySwapMax=0` whose cgroup is not the runner's to write
passes too. Otherwise it refuses, naming that setting and the override
`HostOverrides::allow_runner_swap` (the operator's decision of
2026-11-30), and what an override lets through is in
`LinuxSandbox::overridden`, for the runner's log. Exports and the git
token stay out of swap with it. Rejected: a copy-in by a process of the
pod's cgroup, which is a write protocol in new unsafe child code or the
exec'd helper STOP 1 decision 2 rejected; and documenting it only, which
gives the guarantee up.

Known limit: `nr_inodes` counts more than inodes. Since Linux 6.6 the
kernel charges an inode's security label to the same budget
(`shmem_initxattrs`, 1,024 bytes an inode), so where files are labelled
(SELinux) a workspace of exactly `workspace_inodes` does not fit: on the
dev host a snapshot of 12 inodes needs 14, and with 12 the copy-in fails
with ENOSPC, which fails the `create` (`workspace_inodes_cover_snapshot`).
Adding the label's size was rejected: it is the host policy's, and on a
host without labels it would admit more inodes than the spec says.

### D5. Reading the trees a pod wrote: `copy_out`, `export`, `seal`

The workspace is agent-written, and the runner that reads it back holds
the git token. Part 4 adds the reader, which part 6's pod calls: the
module `tree` of `boneli-sandbox-linux` (`read_file` is `copy_out`,
`export`, `copy_tree` is `seal`'s copier, D6) over three new calls of
`boneli-sys` (`src/fs.rs`), and `Cgroup::freeze`.

**Nothing is followed.** Every name is resolved by `fs::open_beneath`:
`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` always set, and `O_NOFOLLOW |
O_CLOEXEC`. The path must be relative, without NUL and without an empty,
`.` or `..` component, checked before the call, so a lookup never walks
`..`, the one step for which the kernel answers EAGAIN when a rename or
a mount anywhere on the host races it. `copy_out` resolves its path in
one call; the walk opens one component at a time from the directory
descriptor of the level it is in (the descriptors it keeps are below). A
symlink at any component is ELOOP
(as a directory, ENOTDIR at the last one), a mount point EXDEV.

**Each entry is opened as itself first.** `O_PATH`, which never blocks on
a FIFO and never reaches a device driver, then `fstat` on that
descriptor decides what it is; neither the name nor `getdents64`'s
`d_type` does. A regular file is opened again by name with `O_RDONLY |
O_NOFOLLOW | O_NONBLOCK` and must be the same inode; a directory with
`O_DIRECTORY`, likewise; a symlink is read with `readlinkat(fd, "")` on
its `O_PATH` descriptor and carried raw, target bytes as they are. The
pod is frozen while this runs, so a changed inode means the tree changed
anyway, and it fails (`Changed`).

**What git keeps, and nothing else.** FIFOs, sockets, devices (the 0:0
whiteout included) and empty directories are skipped, as git skips them;
ADR-010 left that to #8. A mount point is not part of the workspace: a
dependency bind (D6) at a directory or a file is skipped by the export
(`export_skips_dependency_mounts`, which mounts in a user and mount
namespace of its own through `unshare -Urm`), and `copy_out` and a seal
beneath one are refused, so the export never holds a dependency and a
diff never deletes the tracked files a bind would hide (D6 refuses that
bind at `create`). A hardlink is read as its content, once per name. A
file is `x` when its owner may execute it, else `f`; setuid, setgid and
sticky do not count, so the mode bits that git cannot carry cannot make
an export differ from a checkout. Repository metadata is carried: the
snapshot's `.git` is part of the workspace (ADR-010, D1), and `Git::diff`
drops it.

**Git order.** Siblings are sorted as a git tree sorts them, a directory
as `name/`, and walked depth first, so the entries come out in the byte
order of their full paths (`a-b`, `a.txt`, `a/b`, `a0`) and are encoded
as they come, under the checks of `Workspace::from_sorted` (below); an
order that is not, a bug of the walk, fails there instead of being sorted
silently.

**`copy_out`.** Nothing at the path, a file as a parent and a directory
at the path are `NotFound`, as in the in-memory adapter; a symlink at the
path or a parent, a mount point, a FIFO, a socket, a device, a mode that
forbids the read and a file over its cap are `Failed`. A FIFO fails at
once, without waiting for a writer (`copy_out_fifo_does_not_block`).

**Caps** (`Caps::for_workspace`):

- Nodes: `DEFAULT_MAX_NODES`, 200,000 files, symlinks and the directories
  they imply, as the format counts them (ADR-010, D2). The walk counts a
  directory once the first entry beneath it is accepted, so empty
  directories cost nothing, and stops at the first entry past the cap.
- Bytes: `workspace_bytes + 51,800,000` for the encoded export, the magic
  included. 51,800,000 is 200,000 nodes × 259 bytes, where 259 is the 17
  bytes of an entry's kind and two lengths plus 242, the longest path of
  the largest measured candidate tree (ADR-010, D2). `workspace_bytes`
  is what the tmpfs holds, so a workspace of real files fits; the 51.8 MB
  bound the paths and link targets, which the tmpfs size does not. Without
  it a hostile tree at the node cap reaches 200,000 × (17 + 4,096 +
  4,095) = 1,641,600,000 bytes of metadata. The cap, not the tmpfs, is
  what bounds the export: a sparse file (`truncate -s`) takes no tmpfs
  space and reads as zeros of its full size (review run 1 of part 4). A
  file is read at most one byte past what is left, so a file over the
  budget is never read whole.
- Names: 400,000, twice the node cap. Every name the walk sees costs an
  open and an `fstat`, skipped or not, and the tmpfs's inode cap does not
  bound names: hardlinks of one FIFO are one inode and any number of
  names, each a dentry charged only to the pod's memory. With the cap, a
  tree at the node cap may still hold as many names again that git would
  skip; a checkout holds none of them, so a tree that needs more is not
  a workspace a diff should see. `getdents64` stops at the cap, before
  the next read.
- Path length: 4,095 bytes, `PATH_MAX` without its NUL. The git adapter
  writes every exported path with path-based calls (`materialize`,
  ADR-010 D3), and git does the same; both fail past it, so a longer path
  could never reach a diff. It also bounds the walk's depth: 2,048
  one-byte names nested make a path of 4,095 bytes.

**Descriptors: at most 34 directories, whatever the depth.** The first
version held one descriptor per level. Review run 1 of part 4 ran it
under the default soft `RLIMIT_NOFILE` of 1,024, which ADR-006, 009 and
025 assume for the runner: a chain of 1,100 directories, inside the path
cap, failed with EMFILE, and at 1,018 levels another runner thread that
only opened `/dev/null` got EMFILE 7 times in 20 exports. Now the walk
keeps the descriptor of its top level and of every level at a multiple
of 64 below it (the checkpoints), and of the level it is in. Any other
level's descriptor is closed when the walk enters a directory below it,
and when the walk comes back to it with names left, it opens it again
from the checkpoint above it: `openat2` beneath that checkpoint by the
path between them, at most 63 components, with the same four `RESOLVE_*`
flags, and `fstat` must show the inode it entered. With at most 2,048
levels below the top one, the most is held when the walk enters the
deepest directory: 32 checkpoints above its parent, the parent, whose
descriptor is closed only after the directory was listed, and the
directory: 34 (`HELD_MAX`). That directory's path is 4,095 bytes, so it
can only be empty (a name in it makes 4,097 bytes and is refused), and
an empty directory is skipped like any other. A depth guard of the first
fix refused that tree (review run 2 of part 4);
`walk_enters_the_deepest_empty_directory` exports it under a soft limit of
64 and counts exactly 34. Its other descriptors are one at a time: the name it
classifies with its `fstat` copy, or the file it reads. The seal walks
the same way. `walk_descriptors_stay_bounded` exports a tree at the path
cap's depth (2,047 directories with a file next to each but the top one,
so the walk returns to every level below it) under a soft limit of 1,024 and of 64. It also seals a
tree of 1,500 levels. Both hold at most 34 directories; a
debug assertion counts them, and the mutant that never closes a level
trips it under both limits. Why 64: the
checkpoints cost 2,048 / 64 = 32 descriptors, about 3 % of a soft limit
of 1,024, and a re-open costs at most 63 lookups per directory the walk
returns to, so the walk stays linear. 32 would hold 66, and 128 would
re-open through 127.

**Memory: the export is held once.** The first version kept every file's
data in the entries for `Workspace::from_sorted` and then copied all of
it into the encoding, about twice the cap at the peak (review run 1: 802
MiB for a 400 MiB export of one sparse file). Now the output is reserved
once, at the byte cap and one byte more. That reservation is address
space, and its pages become resident as they are written. Each entry is
encoded into the output as the walk accepts it, and a file's data is read
straight into it, in 64 KiB pieces, and held nowhere else. The output
never grows past its reservation, so it is never copied. A reservation
the allocator refuses fails the export; it never aborts the runner. The
checks `from_sorted` made run on the paths as they come: the tree path
rule, a strictly increasing order, and no entry beneath a file or symlink
entry. The order and nesting checks keep only the earlier paths that are
a string prefix of the previous one, as `from_sorted` does, at most 4,095
paths of at most 4,095 bytes. Empty or NUL-bearing link targets are
refused too. So a walk that broke the format still fails closed
(`encoder_keeps_the_format_rules`). An export's peak memory is therefore
its output, at most `workspace_bytes + 51,800,000` bytes, plus the walk's
name lists, which the name cap bounds. `export_holds_its_bytes_once`
exports a sparse 128 MiB file in a process of its own. Its peak resident
memory grew by 134,332,416 bytes for an export of 134,217,753 bytes
(1.001 times). With a second copy held, the mutant, it fails.

The walk is linear in the names and the bytes of their paths: one path
buffer grows and shrinks with the walk, and only an accepted entry's path
is copied. `export_deep_chain_is_linear` counts the work (every kernel
call and every path byte written or copied) on a chain of 950 and of
1,900 directories, not the wall clock (#128): twice the chain is twice
the work (measured ratio 2.0; a copy of the path per level, the mutant,
gives 4).

**The pod is frozen** (`Cgroup::freeze(bound) -> Frozen`) while a tree is
read: `cgroup.freeze` 1, then `cgroup.events` until `frozen 1`, at most
`bound`. A `Frozen` thaws when it is dropped or `thaw`ed, on every path,
an unwinding panic and a timeout included (`freeze_thaws_on_every_path`);
a freeze that does not reach `frozen 1` within its bound thaws and fails
with `Error::CgroupFreezeTimeout`. `cgroup.freeze` is opened by
`Cgroup::create` next to `cgroup.kill` and `cgroup.events`, before any
task enters, so a workload that changes its mode through a cgroup2 mount
of its own cannot keep a freeze or a thaw from landing (the reason
ADR-007 D8 gives for the kill). A frozen task still dies of SIGKILL, so
`destroy` and the OOM group kill work on a frozen pod. The bound is one
of D8's hang bounds, fixed with them in part 6.

**The lock and the freeze (part 6).** The adapter holds a map of its pods
under a mutex, and each pod a mutex over its state, so different pods run
in parallel (`pods_run_in_parallel`) and `create` builds outside the map's
lock. `exec`, `start`, `copy_out`, `export` and `seal` hold the pod's
mutex for their whole run, so a freeze never lands inside an `exec` of the
same pod (`export_waits_for_a_running_exec`). The three reads freeze under
it, read, and thaw before D8's checks (`reads_thaw_on_success_and_error`);
`export_is_consistent_while_a_service_writes` exports a file a service
rewrites without a pause and sees one content or the other, never a mix.
A freeze or a thaw that fails fails the pod for good: what its next
command gives might be a verdict about processes that stand still. The
reads go through the descriptor of the workspace's root that the fill
point gave, before the dependency binds, so a bind above it answers EXDEV.

`destroy` must not wait for a running command, because the runner kills
the sandbox when the budget is exceeded (ARCHITECTURE). It takes the id
out of the map, sets a flag, calls `Cgroup::kill` and only then takes the
pod's lock, so the cgroup sits outside the state, under a read-write lock
that only the teardown takes for writing. The exec it cut off is `Failed`
and names the destroy; of two `destroy`s at once one is `Ok` and one
`UnknownSandbox` (`destroy_ends_a_running_exec`). `cgroup.kill` reaches
only what is in the cgroup, so an exec looks at the flag once its program
was placed there: set after that look, the kill came after the program;
set before, the exec leaves the program to the teardown, which kills again
(`destroy_during_a_setup_ends_the_exec`). `service_refusals` takes only
the list of services, so it answers while an exec runs
(`service_refusals_answer_during_an_exec`).

**A test seam for the keeper.** `Cgroup::fail_stats_keeper(errno)` makes
the keeper fail as a read with that errno would (`KeeperReport::failed`,
the thread stops), for part 6's test of D8's fail-closed outcome. It is
built under the crate's tests and the feature `test-seam`, which only
`[dev-dependencies]` enable, as for `boneli-private-dir` (ADR-030, D4).

**The tree path rule.** The adapter passes `TreeRule`, whose functions
are `TreePath::parse`, `TreePath::is_repository_metadata` and
`TreePath::as_bytes`, and `sandbox_rule_is_tree_path` pins it to
`TreePath` over the same cases as the git adapter's pin (D1).

Errors are `TreeError::NotFound` or `Refused { path, problem }`; the
path is printed with every byte outside printable ASCII escaped, and
`From<TreeError> for SandboxError` keeps `NotFound` and makes every
refusal `Failed` with that text, which is never blank (ADR-004, D4;
`failure_details_are_never_blank`).

Rejected:

- **Classifying by `fstatat(dir, name, AT_SYMLINK_NOFOLLOW)`** instead of
  an `O_PATH` open: it follows into a mount at the last component, so a
  dependency bind would look like a directory of the workspace unless
  every `st_dev` were compared; `RESOLVE_NO_XDEV` says it in one place.
- **Reading files with a single `O_RDONLY | O_NONBLOCK` open**: a FIFO
  opens and reads as empty, and a device open reaches its driver; the
  `O_PATH` open first reaches neither.
- **Reopening every directory from the root by its path**: quadratic in
  the depth, the cost #30's `materialize` removed (500 entries under
  1,900 directories took 150 s); the checkpoints bound a re-open at 63
  components.
- **One descriptor per level and a raised soft `RLIMIT_NOFILE`**: the
  first version. The descriptors would still scale with the depth an
  agent chooses, and every other thread of the runner shares the limit.
- **A depth cap from a descriptor budget**: it refuses deep trees that git
  holds, for a bound the checkpoints give without refusing anything.
- **Collecting entries and encoding afterwards**: twice the cap at the
  peak (above).
- **No name cap**, relying on `workspace_inodes`: names are not inodes
  (hardlinks), so the walk would be bounded only by the pod's memory.

### D6. Dependency layers: the copier (part 4) and the remover (part 5)

`seal` copies the listed directories of a frozen `Prepare` pod into
`<root>/layers/<n>/`, entry by entry as the walk yields them, under the
rules and the caps of D5, one budget for all paths. `copy_tree` is that
copier. It refuses no path, two paths that are equal or nested
(`overlapping_paths`, D2), a path that is no directory of the workspace
(a symlink, a file, a mount point, nothing) and a directory that holds
no file and no symlink, before or while it writes. The target must be a
new, empty, real directory of mode 0700; files get 0644 or 0755 by
their kind, directories 0755, symlinks their raw targets, and nothing a
walk skips is written, so a layer holds exactly what an export of the
same directory would hold (`seal_round_trips`). The directories above a
sealed path are not counted as nodes: at most as many as its
components. The writes are path-based, as `materialize`'s (ADR-010,
D3): within the private target only a process of the runner's own uid
could plant a symlink while the copy runs. Being path-based, they take
the layer directory's own path from `PATH_MAX`, so an entry whose path
there is longer fails with ENAMETOOLONG, which is closed (the tests seal
1,500 levels). On an error the target may
hold part of the copy, and the pod removes it
(`failed_seal_leaves_no_layer`).

**At `create` (part 6)** the paths of every layer of the spec are compared
with each other (`overlapping_paths`, m15) and with every entry of the
decoded workspace: a path at, above or beneath an entry is refused (m14),
before a root filesystem is leased or a process runs
(`colliding_dependencies_start_nothing`). Mounted over an entry, the layer
would hide a tracked file, the export would skip it, and the diff would
delete it; `materialize`, which makes the mount points as it makes
gitlinks, refuses the same as the second layer. So is a workspace with
more nodes, mount points and their parents, plus the root, than
`workspace_inodes`. Each directory is then bound read-only at its path
(`dependencies_are_read_only`). A layer counts as mounted from before the
first check until the pod's teardown, and `release` refuses it until then;
a failed `create` gives the count back. Handles are `layer-<n>` from a
counter, never reused, and the directory `<root>/layers/<n>` is the
adapter's, so nothing outside can name one.

**The remover.** A released layer, and the partial copy of a failed seal,
are removed by `boneli_private_dir::remove_tree` (part 5). std's
`remove_dir_all` holds one descriptor per level: under a soft
`RLIMIT_NOFILE` of 1,024 it removed 900 levels and failed at 1,100 with
"Too many open files" (measured 2026-11-30, rustc 1.98), while the copier
admits 2,047 levels of an install script's making. `boneli-oci` had the
remover that holds one descriptor whatever the depth, for its layers; it
moves with its test into the support crate that `boneli-oci`
and the sandbox adapter link; not `boneli-workspace`,
which holds a format, nor `boneli-sys` (D1's reasons). A copy in the adapter was rejected: two removers that run over
hostile trees as the runner user. `remove_tree_deep_under_low_nofile`
removes 1,500 levels, what the seal's test makes, under a soft limit of
64, after std's remover failed on the same tree. It is path-based, as the
copier is, so it removes every tree the copier can write; a path past
`PATH_MAX` fails with ENAMETOOLONG. One rule is new with the move: a path
that ends in `/`, `.` or `..` is refused, because the kernel resolves it to
what a symlink there leads to, and the tree behind the link would go
(review run 1 of part 5; `removal_refuses_a_top_that_follows`).

**A sealed layer is durable before a pod mounts it (part 7).** A
requirement from #162 (ADR-046 D6): every node of a freshly sealed layer,
up to 200,000, would otherwise let an `fsync` in a pod run its log commit,
on btrfs possibly a full commit, in a task under the pod's CPU limit. So
`seal` ends, after the thaw and before it hands the layer out, with a
`syncfs` of the layer's file system (`boneli_sys::sync_filesystem`), run by
the runner itself outside every sandbox's cgroup; a failed sync fails the
seal and removes the copy. `sealed_layers_are_durable` seals 128 MiB and
reads the run's own `file_dirty` and `file_writeback` when `seal` returns:
134,332,416 bytes without the sync (dev host, btrfs; all of the copy), 0
with it; the test allows less than 16 MiB, an eighth. `syncfs` rather than
an `fsync` per node: one call, as the image cache commits its layers
(ADR-009, D8), where a call per node could be a log commit each, 200,000
of them. Its cost is that it also waits for everything else dirty on that
file system, so the operator guide asks for the adapter's root on a file
system no heavy writer shares (`docs/sandbox-linux.md`).

### D7. Name files and the top layer (part 6)

Each container's root gets a generated top layer: the mount points, so an
image needs none of them, and empty `etc/hosts`, `etc/hostname` and
`etc/resolv.conf`. With it the root is always an overlay, never the bind
of one directory that `boneli-sys` makes of a root of one layer. That
matters for ADR-047 (a requirement on #8 from it): every program runs in a
Landlock domain that allows execution only beneath its root, and the root
of a bind is a host directory, beneath which every host file would be
allowed, the runner's binary through `/proc/self/exe` included where it
lies there. An overlay's root is an inode of its own
(`container_roots_have_two_layers_at_least`,
`roots_are_overlays_of_two_layers_at_least`, also for an image of one
layer). So an image has
at most 162 layers (ADR-007 D7's 163 minus one; ADR-025's `MAX_LAYERS` of
128 fits); more, or none, is refused before anything is mounted, and so is
a layer path that is relative or has a symlink, with its index
(`root_layer_cap`, `layer_paths_are_checked`).

The contents are written into the pod's directory while the first anchor
waits at its fill point, because only then is it known whether `lo` has
`::1`, written back with their directories by the runner before any
container resumes (part 7, review run 1: they are fresh host inodes, and
an `fsync` of one in a pod would run its commit under the pod's CPU limit,
the class of D6's durable layers; `name_files_are_written_back`, and
`name_files_leave_nothing_dirty`, which asks the file system through
FIEMAP, `boneli_sys::fs::delayed_allocation` (built for tests only,
through the `test-seam` feature, since #180), that no name file is held as
delayed allocation: a cgroup's dirty bytes cannot tell, since on ext4 the
write-back itself leaves the journal's metadata dirty), and bound
read-only over the empty files
(`name_files_are_read_only`: a write, `chmod`, `touch`, a rename over it,
a removal and a mount over it all fail, as root and as a user inside, who
owns the files). `/etc/hosts` lists `127.0.0.1` and, where `lo` has it,
`::1`, each with `localhost` and every container's name of the pod, because
compose files address services by name; one name per line, since musl's
resolver reads lines of at most 1,023 bytes and a pod has no container
cap. A pod whose `lo` has no `127.0.0.1` is refused. `/etc/hostname` and
the UTS name are the container's name. `/etc/resolv.conf` names no server
and has `options attempts:1 timeout:1`: there is no DNS, the egress proxy
resolves `CONNECT` names itself (ADR-006), and without a server a resolver
asks 127.0.0.1, where nothing answers. `localhost_resolves_inside` finds
`localhost` and every container's name with `getent`, and requires a
foreign name to fail within 10 s, between the 2 s this file allows (one
attempt of 1 s for each of two address families) and the 20 s of the
resolver's defaults, on a loaded host too.

### D8. Fail closed: the outcomes (part 6)

After every operation on a pod, `create` included, the adapter checks, in
this order:

1. `Cgroup::oom_kills`: both counts are 0 in a new cgroup and only grow,
   so any other value is an OOM kill;
2. `Cgroup::stats_keeper().failed`;
3. `Denials::failed` of the exec that just ended and of every service;
4. every service's pidfd: a service runs until `destroy`, so one that
   ended, whatever its status, is a hit;
5. every anchor's pidfd.

A check that cannot be made, such as an unreadable `memory.events`, is a
hit. Any hit makes the operation `Failed`, whatever it gave, with a detail
that lists every check that hit, the OOM kill first, because a group kill
trips 3 to 5 as well. The pod has then failed for good: every later
operation but `service_refusals` (D10) and `destroy`, which is still `Ok`,
says so. For an OOM kill the detail adds the keeper's `max_gap` when it
exceeds 10 × `STATS_KEEPER_PERIOD`, 50 ms, to say that the kill is
unverified: ADR-007 D8's own tests call a kill beside a longer gap
`KeeperStalled`, not `OomKilled`, because the keeper, not the workload, is
then its first suspect.

A command that fails by itself (no such program, output past its cap) does
not fail the pod. A `start` adds its service to the list after the checks
of its own call: one that died of a refused call at once then has the
record that says why, which only a start that returned `Ok` has
(`records_of_a_service_that_died_at_once`), and the next operation finds
it dead.

**A kill that does not end.** `Child::collect` waits at most the kill
bound after its SIGKILL; past it the pod has failed and the child stays in
it, because dropping a `Child` waits for it without a bound. `destroy`
runs the cgroup's teardown first (it lifts the CPU limit and kills again),
then closes the workspace's descriptor, which alone would keep the tmpfs,
then drops children and anchors, then the leases, whose layers they had
mounted (`pins_live_until_destroy_returns`), then removes the pod's
directory. If the cgroup could not be removed, something may run in it: the
children, the anchors and the leases are kept instead of waited for, the
directory stays, the layers count as mounted, and the error names the
cgroup.

**A pod that is slow to end.** `Cgroup::destroy` waits 10 s for an empty
cgroup (ADR-007, D8), which is outside the rule below; a host slow enough
for a 23.7 s setup can be slow enough for that. Past it `destroy` is
`Failed` and the handle unknown, and the pod is kept as above. It is not
lost: every later `create`, `destroy` and `release` kills what is left in
the cgroup again, tries to remove it, and then ends the rest of the pod
(`a_pod_slow_to_end_is_ended_later`). Dropping the adapter destroys every
live pod, then tries the kept ones every 20 ms until they are gone or the
kill bound has passed, and removes its root; only a pod that outlives that
stays, with its cgroup, its directory and the root, for #33
(`a_drop_ends_a_pod_that_was_left`). Rejected: a longer wait in `destroy`,
which would hold the caller that ends a run over its budget.

**Standard descriptors.** What a process holds a descriptor of, it can
change through the mount that was opened on: `utime` on the host's
`/dev/null` as an exec's input moved the host's times (review run 1 of part
6), and before Linux 6.11 the same reaches `security.*` (ADR-045, D7). So
an exec gets pipes, its input one that is at its end, and a service an
ended pipe and the container's own `/dev/null`, opened through the
container's `/dev` on its read-only mount, once per descriptor. No host
file is a `Stdio` (`stdio_reaches_no_host_inode`), and `boneli-sys` has no
call that opens one: `Anchor::start`, which did, is gone.

One teardown ends a failed `create` and a `destroy`: after a failure at
the second lease, at the second container's mounts, at the copy-in, at a
broker that is no socket and at the last resume, the cgroup parent, the
pod directory, the descriptors, the threads and the leases are as before
(`partial_create_cleans_up`).

**Hang bounds.** The waits for a setup, a kill and a freeze are bounds
against a hang, by the rule fixed at STOP 1: `max(5 s, 10 × the slowest
run)`, rounded up to the next whole second. Too low fails a healthy pod on
a loaded host (#142, #151); too high only holds a worker thread longer in a
real hang. The stages of a setup run inside the pod's CPU quota, so two
conditions join the idle one: the floor, `cpu_millis` 10 with 1 GiB of
dirty heap in the runner (the first stage of an exec is a clone of the
runner, and its copy of the address space is torn down inside the quota),
and 8 CPU spinners per CPU at `cpu_millis` 1,000. `adapter_timing_report`
times whole operations (a create of two containers, an exec of `true`, an
exec killed at once, a read of a running pod), so each number is at least
what its bound is for. The slowest of each:

| Condition | create | exec | exec killed | freeze, read, thaw |
| --- | --- | --- | --- | --- |
| CI x86_64, 50 runs: idle | 6.2 ms | 1.7 ms | 1.5 ms | 12.0 ms |
| CI x86_64, 50 runs: floor | 5,243.4 ms | 4,100.2 ms | 4,900.4 ms | 2,389.0 ms |
| CI x86_64, 50 runs: 32 spinners | 63.2 ms | 19.2 ms | 57.0 ms | 3.9 ms |
| CI arm64, 50 runs: idle | 7.2 ms | 2.0 ms | 2.7 ms | 11.1 ms |
| CI arm64, 50 runs: floor | 5,298.8 ms | 4,100.3 ms | 4,700.4 ms | 2,987.4 ms |
| CI arm64, 50 runs: 32 spinners | 75.2 ms | 33.0 ms | 28.1 ms | 9.1 ms |
| dev host, shared: 50 runs idle | 66.3 ms | 49.9 ms | 51.8 ms | 29.9 ms |
| dev host, shared: 3 runs floor | 23,683.7 ms | 20,806.2 ms | 15,697.8 ms | 8,597.6 ms |
| dev host, shared: 1 run floor (review of part 6) | 28.7 s | | | |
| dev host, shared: 1 run floor (head of part 6 after #172) | 32,498.0 ms | 26,801.0 ms | 19,699.5 ms | 99.9 ms |
| floor guest (6.1.0-56, 4 CPUs under KVM on CI x86_64), 50 runs: idle | 46.9 ms | 3.0 ms | 2.6 ms | 16.1 ms |
| floor guest, 50 runs: floor | 498.3 ms | 400.1 ms | 499.5 ms | 98.5 ms |
| floor guest, 50 runs: 32 spinners | 698.1 ms | 93.5 ms | 109.0 ms | 0.2 ms |
| dev host, shared: 50 runs idle (part 7) | 69.2 ms | 8.8 ms | 8.1 ms | 12.5 ms |
| dev host, shared: 50 runs floor (part 7) | 18,526.9 ms | 19,200.9 ms | 13,400.2 ms | 0.2 ms |

The dev host's rows are not those of an idle host: it ran other builds in
the same 300 % slice, which is also why part 6 measured its floor 3 times
and once. They are the slowest all the same, so they set the bounds: 325 s
for a setup (the create's time, whose four phases are each bounded), 197 s
for a kill and 86 s for a freeze. The factor 10 is over the worst case
measured, on a host that was loaded while it was measured. Copy-in time is
not counted, because the anchor waits at its fill point while the runner
writes. CI prints the idle condition over 50 runs and the floor once on
every run.

**Rechecked against 50 runs (part 7).** The kernel floor's guest ran every
condition 50 times (through a temporary branch of `floor.yml`, removed
since), the dev host the idle condition and the floor (beside other
sessions' builds and tests in the same slice). By the rule over those sets
alone, the slowest setup is the dev host's exec at the floor, 19,200.9 ms,
so 193 s; the slowest kill 13,400.2 ms, so 135 s; and the slowest freeze
CI arm64's 2,987.4 ms, so 30 s. Each is below the bound part 6 set, so no
50-run set undercuts a bound. The bounds stay at 325, 197 and 86 s,
because the smaller samples of part 6 on the same host measured slower
(32,498.0, 19,699.5 and 8,597.6 ms) and the factor 10 is over the worst
case measured: a bound from the 50-run sets alone would leave a freeze
that was seen to take 8.6 s a margin of 3.5. The guest's floor is about a
tenth of CI's on the host kernels (498.3 against 5,298.8 ms for a
create). The dev host's spinner condition did not finish: under 96
spinners in the shared slice a pod's processes took longer than
`Cgroup::destroy`'s 10 s to end, so `destroy` was `Failed` and the pod
kept, as "A pod that is slow to end" says. Its first attempt found the
preflight's probe children starved past their own 10 s; since then the
preflight gives them the setup bound (D9).

Since part 7 a `create` includes the preflight (D9): idle creates of two
containers take 32 to 38 ms on CI and 19 to 21 ms in the floor guest in a
debug build, against 6 to 7 ms before.

### D8. Fail closed: the runtime calls (part 5)

Part 5 adds the calls of `boneli-sys` that the outcomes rest on, so that
all `unsafe` the adapter needs was merged before it.

- **`Child::collect`** (`src/collect.rs`) runs a command to its end: one
  `poll` loop over its pidfd and the read ends of its two output pipes.
  The wall limit counts from the call, which follows the setup. Past it,
  or past `output_bytes` on one stream, the command is killed through its
  pidfd, which ends its PID namespace, and reaped. `Child::wait` cannot
  do this, because it blocks without a bound, and the adapter cannot poll
  itself, because it has no edge into `libc`.
  - An exit seen in the same turn as the deadline is the exit
    (`collect_exit_wins_over_the_deadline`): the program did end by
    itself, and the deadline is no more than a bound on waiting for it.
  - It never waits for the end of a stream. A program can hand its output
    descriptor to a service over a Unix socket and exit; a collection that
    waited for EOF would then outlive the wall limit for as long as the
    service runs (`collect_does_not_wait_for_a_leaked_pipe`). Nor does it
    wait for an empty pipe: the process that kept the write end can refill
    it faster than it is read, with single bytes in packet mode or through
    `tee` (2.93 s on a wall limit of 1 s, review run 1 of part 5). After the
    reap it reads what each pipe holds then (`FIONREAD`) and no more. A pipe
    is first in, first out, so that is the program's own output, and
    whatever the limit is, `u64::MAX` included, the drain adds at most what
    two pipes hold (`collect_drain_ends_under_a_refilled_pipe`). A process
    that reads the pipe as well can take those bytes out and leave single
    ones, so the reads are counted: one for each slot of the pipe (its size
    in pages), each of which a read empties at least, and one for every
    64 KiB held, plus one (`collect_drain_counts_its_reads`,
    `collect_drains_every_packet`). A deadline was rejected: on a loaded
    host it would cut a sound transcript, and the two counts need no clock.
  - A stream past the limit is `OverCap` whatever ended the program, also
    when only the drain finds it, so a cut transcript never passes for a
    whole one (`collect_over_cap_outranks_the_end`).
  - Each turn reads each stream once, at most 64 KiB, the capacity of a
    pipe nobody resized. A smaller read costs more calls for the same
    bytes; a loop that read until the pipe is empty would let a program
    that writes as fast as it is read hold back the exit and the deadline
    (`collect_ends_a_flood`). A stream that ended is left out of the
    poll, or it would wake every turn (`collect_survives_an_early_eof`
    counts turns, not time).
  - `O_NONBLOCK` is set on the read ends only. A pipe's two ends are open
    file descriptions of their own, so the program's writes still block.
  - After its kill it waits at most `kill_bound`; past it the result is
    `Error::KillTimeout`, and the child stays unreaped for the caller,
    because `Child`'s drop reaps without a bound. A loop that fails itself
    kills and reaps too, and a kill that does not work outranks the cause.
- **`Child::exited` and `Anchor::exited`** look at the pidfd without
  waiting: a service that died, or an anchor that something killed, fails
  its pod.
- **`Cgroup::kill`** writes `cgroup.kill` and does nothing else: no lift,
  no wait, no removal, and the keeper runs on. `destroy` must not wait for
  a running exec, so it kills first and takes the pod's lock after; the
  teardown of `Cgroup::destroy` consumes the cgroup, which the exec still
  uses.
- **`Cgroup::oom_kills`** reads `oom_kill` and `oom_group_kill` of
  `memory.events` through a descriptor `create` opens before any task
  enters, for the reason ADR-007 (D8) gives for `cgroup.kill`: a workload
  with a cgroup2 mount of its own can change the file's mode, and
  permission is checked at the open. Such a workload could also set
  `memory.oom.group` to 0; a kill then takes one process and counts no
  group (`oom_kill` 1, `oom_group_kill` 0, review run 1 of part 5;
  `oom_kill_without_the_group_is_seen`), so both counts are read and a
  change of either is a kill. It cannot lower them: the kernel keeps them
  in a read-only file. The seccomp policy and the dropped capabilities
  leave the workload no such mount (ADR-007, D9); this is the second layer.
  The parser takes, for each key, exactly one line of it, one space and 1
  to 20 digits (20 is the length of 2^64 - 1) that fit a `u64`; anything
  else is an error, and the adapter takes an error for a hit.
- **`Child::fail_supervisor`** (feature `test-seam`, as
  `Cgroup::fail_stats_keeper`) loses the seccomp supervisor: it records
  `SupervisorFailure::Stopped`, ends the thread and closes the listener,
  in the order of a real loss (ADR-043, D4).

### D9. The host preflight (part 7)

ADR-007 leaves three things to the runner that no rule inside a sandbox
can hold: a deployment user without supplementary groups (D1), and the
module loads a sandbox can trigger by name or by file content (D2,
residual risks 3 and 4). ADR-047 adds a fourth, binfmt_misc interpreters
registered with `F`, and part 6's review a fifth, `nsdelegate` lost to a
remount while the runner lives (#8, comment of 2026-12-02). So
`LinuxSandbox::new` and every `create` run one preflight
(`src/preflight.rs`), before `new` touches the runner's swap limit or
creates its root and before `create` leases a root filesystem:

1. **`boneli-sys`'s host check**, `Features::probe` (ADR-007 D3; since
   ADR-044 it refuses a kernel below 6.1 as `kernel-floor`, read from
   `pids.peak`, so this check parses no kernel version), as
   `Features::probe_within(SETUP_BOUND)`: its two probe children get the
   setup bound of D8 instead of their own 10 s. With 10 s, 96 CPU spinners
   beside the runner on the dev host starved the user-namespace child past
   it, and every `create` was refused as `probe-failed`, which says
   nothing about the host; the setup bound is what a pod's own setup gets
   on the same host (`probe_within_bounds_its_children` pins that the
   bound reaches both children).
2. **`nsdelegate`**, from `/proc/self/mountinfo` through
   `Features::nsdelegate`, the parser `Parent::open` uses, made public for
   this; no second parser. The probe of 1 reads it too; 2 exists so that
   the per-`create` check has a source a test can replace
   (`create_runs_the_preflight` refuses a pod after a mountinfo without
   it). One read: 89 µs for 43 mounts on the dev host (part 6).
3. **Module autoload.** It passes when `/proc/sys/kernel/modules_disabled`
   reads `1`, or is missing (a kernel without modules). Otherwise the
   running release (`osrelease`) must have a module tree under
   `/lib/modules` or `/usr/lib/modules`: one the runner cannot see may be
   the host's, which the kernel's modprobe reads, so a missing tree refuses
   (review run 1 of part 7: a unit with `TemporaryFileSystem=` over the
   tree passed). Every module that a `net-cls-*`, `binfmt-*` or `cls-*`
   alias of that tree's `modules.alias` names, or whose name in its
   `modules.dep` starts with `cls_` in any directory (6.1 asks for
   `cls_<kind>` by name, which kmod resolves to a module of that name, an
   out-of-tree `updates/dkms/cls_x.ko` without an alias included, or
   through a plain alias of it; a module's name is its file name up to the
   first `.` with `-` as `_`, so `cls-zz.ko` is `cls_zz`, review run 2, and
   `cls_qq.v2.ko` is `cls_qq`, review run 3), must be
   kept out by an `install` line of kmod's configuration whose command is exactly
   `/bin/false`, `/bin/true`, `/usr/bin/false` or `/usr/bin/true`. The
   configuration is read as kmod 34 reads it (modprobe.d(5), and checked
   against `modprobe -C <dir> -n -v` on the dev host): the directories
   `/etc`, `/run`, `/usr/local/lib`, `/usr/lib` and `/lib` `/modprobe.d` in
   that order, of two files of one name only the earlier directory's, only
   `*.conf` that is neither hidden nor a directory (kmod 34 reads no
   `.alias` file, tried), all sorted by name; `\` and a newline join
   lines; the command name is case-sensitive; `-` is `_` in the module
   pattern outside brackets, and a `]` outside or an unclosed `[` makes
   kmod skip the line; and, as kmod does, the first `install` line whose
   pattern (`fnmatch` with no flags) matches the module decides. An empty
   file or a link to `/dev/null` in an earlier directory masks a later
   one. `blacklist` does not count: 6.1 requests `cls_<kind>` by module
   name (`net/sched/cls_api.c:157`, ADR-044 D4; ADR-007 D2's
   `net-cls-<kind>` alias is 7.2's), and a `blacklist` line only makes kmod
   ignore a module's aliases. Anything that cannot be read refuses, and so
   does a pattern this parser does not decide (a bracket with `[=`, `[.`
   or `[:`): it counts as a match that does not keep the module out. The
   refusal lists the modules and the exact lines that fix it.
4. **Supplementary groups.** `Groups:` of `/proc/self/status` holds no
   group but the effective gid of its `Gid:` line.
5. **binfmt_misc.** No enabled entry of `/proc/sys/fs/binfmt_misc` with the
   flag `F` has an interpreter that the runner's uid (`Uid:`, effective)
   owns or whose mode lets its group or others write it; the kernel opened
   the interpreter at registration and runs that file, so its inode is
   what counts, not the directories above it. An entry that cannot be
   read, an interpreter that cannot be looked at and a binfmt_misc that is
   not mounted (no `status`: what is registered stays in the kernel)
   refuse; a kernel without binfmt_misc and a disabled `status` pass.

**The host's mount namespace.** The kernel runs modprobe through its
usermode helper with the init task's root and mounts, and a binfmt_misc
interpreter was opened where it was registered. So the module tree, kmod's
configuration and the interpreters 3 and 5 read are the host's only when
the runner runs in the host's mount namespace, which is a deployment
requirement. 3 (unless modules are disabled) and 5 (unless binfmt_misc is
disabled) refuse where the runner is elsewhere, each under its own
override, by the inodes of its own namespaces, which an unprivileged
process may read (`/proc/self/ns/<kind>`, `<kind>:[<inode>]`). The initial
namespaces have fixed inodes (uapi `linux/nsfs.h`, `enum init_ns_ino`;
`PROC_*_INIT_INO` in `linux/proc_ns.h` before):

- user, `USER_NS_INIT_INO` 0xEFFFFFFD, on every supported kernel (6.1 has
  `PROC_USER_INIT_INO` with that value): another one refuses, also one
  whose `uid_map` a privileged runtime wrote as the identity map;
- PID, `PID_NS_INIT_INO` 0xEFFFFFFC, likewise: another one refuses. A
  runner in a PID namespace of its own is in a container, whose PID 1 is
  its own init;
- mount, `MNT_NS_INIT_INO` 0xEFFFFFF8, only since Linux 6.17: kernel
  commit 7f4f229195b7 ("mntns: use stable inode number for initial mount
  ns", 2025-06-06), merged for 6.17-rc1 (merge f70d24c230bc). Verified
  against torvalds/linux: `fs/namespace.c` at v6.16 has no
  `PROC_MNT_INIT_INO` and allocates the initial mount namespace's inode
  like any other, v6.17 sets it (`ns->ns.inum = PROC_MNT_INIT_INO`), and
  the commit is in v6.17 and not in v6.16. On the dev host (7.2.10) an
  unprivileged process reads `mnt:[4026531832]` (0xEFFFFFF8), and after
  `unshare -Urm` a dynamic inode. So the initial inode passes on any
  kernel; another one refuses on a release of 6.17 or newer, the one use
  of a kernel version in this preflight (`osrelease`, major and minor; a
  release that cannot be read so refuses); before 6.17 it decides
  nothing, since the initial mount namespace has no fixed inode there;
- the mount at `/`, on every kernel: `/proc/1/mountinfo` is mode 0444,
  and `mounts_open_common` (6.1 `fs/proc_namespace.c`) makes no ptrace
  check, so an unprivileged runner reads init's view; with the PID check
  above, PID 1 is the host's init, and the kernel's modprobe helper runs
  with its root. Mount IDs come from one global allocator, so a copied
  mount namespace has new ones, and a process whose root is no mount
  point sees no `/` line at all, because the kernel skips mounts its root
  cannot reach. So the last `/` line of `/proc/self/mountinfo` must have
  init's mount ID and root field: another one refuses (a private mount
  namespace, a chroot onto a mount point), and so does none (a chroot).
  Measured on the dev host, unprivileged (review run 3, and probed again
  for this part): mount 46 at `/` for both the runner and PID 1; mount 77
  for the runner under `unshare -Urm`, PID 1 still 46; under `unshare
  -Urm` and a `chroot` into a directory that is no mount point, 3 lines,
  none of them `/`, while PID 1's view still has mount 46. Where
  `/proc/1/mountinfo` cannot be read (`hidepid`), the initial mount inode
  decides on 6.17 and newer, and before 6.17 the check refuses, under the
  same override: nothing else there tells the namespaces apart.

The first version of this check compared the `uid_map` text and a
readable `/proc/1/ns/mnt` with the runner's (review run 1); both are
replaced: the user inode is exact where the map text is not, and
`/proc/1/ns/mnt` is readable only to a runner that may trace init, which on
a host it may not (EACCES) and in a container is the container's own
(review run 2). The second version took a private mount namespace on a
kernel before 6.17 for undetectable, and a chroot passed on every kernel;
the mount at `/` against init's sees both (review run 3).
`preflight_host_mount_namespace` covers each verdict on fixtures: the same
mount, another mount ID, another root field, no `/` (a chroot), init's
mountinfo without `/`, and init's mountinfo unreadable on 6.1, 6.16 and
7.2.

**Overrides.** 3, 4 and 5 each have one in `HostOverrides`
(`allow_module_autoload`, `allow_supplementary_groups`,
`allow_binfmt_interpreters`), off by default, beside part 6's
`allow_runner_swap`. A refusal names the fix and the override; a check
let through by its override is reported by `LinuxSandbox::overridden()`,
which since part 7 returns the swap finding of `new` and the preflight's
of the last `new` or `create`, so a host that changes while the runner
lives shows in the log of the next pod. 1 and 2 have none: `boneli-sys`
refuses such a host itself (`Parent::open`, the probe). The host tests and
the real-image pod pass 3, 4 and 5 as overrides (STOP 1 decision 3):
the dev host has 3 supplementary groups and no `install` line for its 8
classifiers, the CI runners' user has 4 groups.
`preflight_matches_this_host` checks the verdict without overrides
against `BONELI_SANDBOX_LINUX_EXPECT_REFUSED`, the exact set per host:
`module-autoload,supplementary-groups` on the dev host,
`supplementary-groups` on both CI legs, whose host-setup runs the opt-in
step 4 (`MODPROBE_INSTALL=1`, which writes the lines the check asks for),
and nothing on the floor guest, whose user has no group but its own.

**Cost.** One preflight is 6.1 ms median (5.2 to 10.8 ms over 20) in a
release build on the dev host, most of it the scan of 2.1 MB of module
lists, and 1.9 ms of it the probe's two children (debug build). In the
debug builds of the tests it is 31.0 and 31.9 ms median on the CI legs and
17.9 ms in the floor guest, which is what an idle `create` there grew by
(D8). Against an idle `create` of two containers of 6 to 7 ms on CI before
it, a release build adds about as much again, once per pod. Rejected: the preflight at `new` only, which would
miss every change of the host while the runner lives, the remount of
2026-12-01 among them; a cache of the module lists keyed by their files'
identity, a second state to keep right for 5 ms.

Rejected for the module check: `modprobe -n -v` per module, which would be
kmod's own answer but runs a host binary on every `create`, honours
`MODPROBE_OPTIONS` and gives no output format to rely on; `blacklist`
lines (above); and `modules_disabled` alone, which a host that loads a
module after boot cannot use. Rejected for the groups: `getgroups`, which
needs an edge into `libc` this adapter does not have. Language: Rust, in
the adapter, which holds the rest of the host's checks.

**Known limits.** The module check does not follow an `alias` line of the
configuration that points a classifier or handler name at another module,
and ignores `MODPROBE_OPTIONS` and `/proc/sys/kernel/modprobe`. On a
kernel of 6.17 or newer whose `/proc/1/mountinfo` is hidden (`hidepid`),
a chroot onto a mount point in the initial mount namespace is not
detected: the initial inode passes, and init's `/` cannot be compared. A
root-owned `F` interpreter passes the binfmt check: from 6.9 it is
expected to run inside a sandbox, and on 6.9 and 6.10 with the BPF LSM
its `security.*` attributes to be settable (read from the source, not
run; ADR-047). The checks run before a pod starts, not while it runs.

**The floor leg.** `floor.yml` builds and runs the adapter's host tests
too (part 6's deviation 1: one executable, `boneli_sandbox_linux`, so
three in all), with step 4 of the host-setup block in the guest. All 70
of the adapter's host tests passed on 6.1.0-56 in the first run, with the
full timing report of D8 (a temporary branch, removed). That run took
285 s for the whole job, so its timeout follows ADR-045's rule, 3 times
the slowest measuring run: 855 s, 15 minutes instead of 11.

### D10. The record of refused calls: the port (part 5)

ADR-043 records every call the seccomp policy denies, per sandbox, and
leaves carrying the record to #8, with five requirements
(https://github.com/Replikanti/boneli/issues/8#issuecomment-7229876019).
Item 1, the notifying program on every path that runs workload code, is
D3's (`Anchor::exec` hands the listener over, an anchor has none). The
rest is here.

**The port carries the record.** `ExecResult` gains

```rust
refusals: Refusals { entries: Vec<Refusal>, complete: bool }
Refusal { row, syscall, arguments, errno, count: u64,
          pid: Option<u32>, comm: Option<String> }
```

one entry per kind of call in the order first seen, at most 729 (ADR-043,
D6, with ADR-046 D8's 6). A kind is the key of ADR-043 (D6): the row and,
for a row that covers
several, the value it tells them apart by, the syscall's number for
`NewUserNamespace` or the family for `SocketFamily`. The arguments are not
part of it: the entry shows the first call's, as it does its errno, pid and
comm, and a later call of the kind may have had others. Each exec loads its own filter with its own supervisor, so its record
is exactly its own calls, and nothing is attributed by time. This value is
the event form ADR-043 (D6) leaves to #8: owned, `Clone + Eq`, without a
type of the runtime and without a time, which would differ between a run
and its replay. Every string is printable ASCII: `boneli-sys` renders the
row, the call, the arguments and the errno from its own tables, and the
comm, which the workload chooses, through `escape_comm`.
`Denial::parts` gives the six, and `Denial::render` is made of them, so
the two cannot drift apart (`refusal_parts_match_render`, every errno
row). No run event holds an `ExecResult` yet, so its codec comes with the
first one that does (#13, #32). The type's documentation says that nearly
every threaded glibc program has one `Clone3` entry (ADR-043, D1), so a
reader does not take it for a finding.

**`complete`** is false when the supervisor stopped early: the calls
stayed refused, and the entries are what it saw. An exec of the Linux
adapter never returns it false, because D8 fails that exec;
`service_refusals` reports through it, and so do later adapters (#49). The
contract makes the services' recorders stop through a hook of `run`
(`lose`): the in-memory adapter's is a method, and the Linux adapter's a
test seam over `Child::fail_supervisor`, which the test of D8's third
check uses too. No hook reaches the recorder of an exec, which lives only
inside the call, so what an exec does whose own recorder stops (the Linux
adapter fails it) stays a host test of part 6
(`supervisor_failure_fails_the_exec`). So does a read of the records while
a command runs (`service_refusals_answer_during_an_exec`), because the suite
runs one call at a time.

**Services report through an operation of their own,**
`service_refusals(id) -> Vec<ServiceRefusals { container, program,
refusals }>`: one record per `start`, in that order, cumulative, at any
time of the pod's life, also on a failed pod (the contract reads them after
`lose` and after a command that then ran or failed). A `start`ed service
discards its output and has no result, and a call refused in postgres can
break the application under test, which is the false bug #45 exists to
prevent. The record matters most when a service died of a refused call.
Then D8 has failed the pod, which rules out the two other places the
requirement names: the next exec's result, because there is none, and
`export`, because a failed pod has none either. At `destroy` the agent is
already gone.

**The adapter (part 6).** The record of an exec is its own supervisor's,
read after the program was reaped; a service's is read at any time from
the list of services, also on a failed pod.

**The runner's resources** (item 5), pinned by
`runner_resources_are_accounted` in a process of its own: a pod of n
containers and s services holds 8 + 3n + 4s descriptors at rest. Seven are
the cgroup's (its directory, its parent, `cgroup.kill`, `cgroup.events`,
`cgroup.freeze`, `memory.events` and the keeper's `memory.stat`), one is
the workspace's root, three are each container's (its anchor's pidfd and
cgroup, and its `/dev`, for the standard descriptors of services) and four each
service's (pidfd, listener, both ends of the supervisor's stop pipe). A
running exec adds those four and the read ends of its two pipes, and a
lease what the store holds (`boneli-oci`: one per distinct layer). Threads:
one `memcg-keeper` per pod and one `seccomp-notify` per service or running
exec, which ends with it, also when the wall limit or `destroy` ended it.
Its CPU time is the runner's: a workload that spins on denied calls costs
at most one runner core per exec or service (ADR-043, accepted).

Rejected:

- **The record as `boneli-sys`'s `Denials`.** The core depends on no
  crate, and the types name syscall numbers and times.
- **One rendered line per entry.** The run and the agent need the fields
  (which row, how often); they would parse our own text back.
- **A list of refusals without `complete`.** A lost supervisor would read
  as a service that was refused nothing.
- **Draining on read.** Two readers, the agent's view and the report, would
  each see half.

## Consequences

- `boneli-workspace` is on the always-review list (decided at #8 STOP 1):
  it writes agent-controlled data onto the host for the git adapter, and
  it is the sandbox's copy-in.
- `boneli-git-cli`'s public API changes shape, not behavior: `Workspace`
  and `DecodeError` are aliases over the generic types, and
  `materialize` takes a fifth argument, the `Metadata` mode. No crate in
  the workspace calls it but the adapter itself.
- A rule that breaks the contract of `PathRule` (a path that is empty,
  absolute or has an empty, `.` or `..` component, or `bytes` that differ
  from what `check` accepted) makes `decode` and `encode` disagree for
  that rule. The crate cannot check that for every rule; each adapter's
  pin test does it for its own.
- The crate's unit tests cannot use `TreePath`, so they run under a copy
  of the tree path rule in `src/test_rule.rs`. It is test-only; the pin
  tests in the adapters hold the real rules to the core.
- The `Sandbox` port changes shape (D2) with no production consumer yet:
  the ripple is the contract suite, `boneli-memory` and the mutants. A
  caller that sized memory per command now sizes the pod, and has to fit
  the storage sum of D2 into `memory_bytes`; all pod storage is memory
  (D4, STOP 1 decision 1).
- The suite's 28 clauses run on `MemorySandbox` in every `cargo test` and
  on the real adapter in its host tests (`linux_sandbox_passes_contract`).
  One clause, `wall-limit`, runs its fixture's command to its end once, so
  it costs the 20 `wall_ms` the fixture chooses: 20 s on the host.
- The adapter's host tests are unit tests of the crate, so the faults they
  inject (a lost supervisor, a freeze without time, a vanished name file)
  exist only under `cfg(test)` and no configuration reaches them. An
  integration target would have needed a feature of the crate that the
  crate enables on itself, an adapter-to-adapter edge for rule
  `graph-adapter`. Their programs that make a raw call are `perl`
  one-liners: a libtest binary has threads, which adds a `Clone3` refusal
  to every record, and Rust needs `unsafe` for a raw call, which this
  crate forbids.
- Every user inside gets a group id equal to its user id: the port has no
  group, and one id is mapped (ADR-007, D1).
- `nsdelegate` is checked when the parent cgroup is opened and, since
  part 7, before every `create` (D9): a host that remounts cgroup2 without
  it under a running adapter starts no further pod. What it guards is the
  second layer: a pod has no cgroup2 mount and no capability to make one.
- Every `create` costs the preflight, about 6 ms in a release build (D9),
  and a host the preflight refuses starts no pod until it is fixed or the
  check overridden; the refusal says which. A seal ends with a `syncfs` of
  the root's file system (D6), which waits for everything dirty there.
- The real-image pod (`boneli-acceptance`, `pod_of_node_and_postgres`)
  pulls `node:22` and `postgres:17` once more per run of `oci-acceptance`,
  4 Docker Hub manifest requests per architecture.
- A runner that is killed leaves its pods' anchors, cgroups, the adapter's
  root and the sealed layers behind (#33).
- The in-memory adapter cannot export a symlink: its snapshot format
  holds files only. No clause exports one, and the real adapter carries
  symlinks raw (D5).
- The runner is the parent of every anchor and every program (D3), so
  nothing else in its process may reap with `waitpid(-1)` or ignore
  `SIGCHLD`. Each anchor costs one task of the pod's `processes` and,
  after the release, a window of its stack, a window around its TLS and
  the runner's `.bss` in resident memory (572 kB measured). Creating
  an anchor starts a thread of the runner for the clone, on a 1 MiB
  mapping that is unmapped once the thread has been joined.
- An anchor's root needs a procfs and a minimal `/dev` (D3); the adapter
  always mounts both, and `Anchor::create` refuses a root
  without them before the clone.
- `Mount::Tmpfs` has a new field, `inodes`; the existing mounts pass
  `None`, which is the kernel's default and the behaviour before.
- A musl runner whose TLS does not fit on the anchor's fresh stack fails
  `create` (D3, part 4); the release ships glibc builds only (ADR-019).
- Every sandbox cgroup holds two more descriptors, `cgroup.freeze` (D5)
  and `memory.events` (D8).
- A caller of `Child::collect` must have closed its own copies of the
  pipes' write ends, or a program's output ends only with its exit; the
  collection still ends then.
- An export holds the whole workspace in the runner's memory once, at
  most `workspace_bytes + 51,800,000` bytes, and reserves that much address
  space up front. A runner sized for pods that export at the same time
  needs that sum. A seal streams and holds no file's data. Both walks hold
  at most 34 directory descriptors and a few more one at a time (D5, D6).
- A tree with more than 400,000 names, or a path longer than 4,095
  bytes, cannot be exported or sealed (D5).
- `export_skips_dependency_mounts` needs `unshare -Urm`; it is a host
  test and runs with the adapter's (CI job `sandbox`).

## Alternatives considered

- **The rule as a value, a validator over bytes** (as ADR-010 put it, and
  as `boneli-private-dir` takes `text_rule`, ADR-021 D2), with paths kept
  as a byte type of this crate. Every call site in the git adapter that
  reads a path (`patch_between`, the look-alike checks of `diff`, the
  gitlinks it passes in) would turn the bytes back into a `TreePath` with
  a parse that cannot fail, each with an error arm or an `expect`.
  Rejected: the associated type keeps the adapter's type and removes
  those arms.
- **Keyed by the rule's type, ordered by its `Ord`.** It needs no key
  type, but the canonical encoding and the range lookup behind the node
  cap and the gitlink checks would then rest on an `Ord` the crate does
  not see. Rejected for the byte key above.
- **A copy of the codec in the sandbox adapter.** Two copies of a
  parser on the security boundary; ADR-021 records what a fix that lands
  in one copy costs. Rejected.
- **`Metadata` as a property of the rule.** The rule says what metadata
  is; whether to write it is the caller's choice, and both adapters use
  the same rule. Rejected.

## Accept when

Part 7 of #8 merges: the sandbox adapter passes the `Sandbox` contract
suite on the host and the real-image pod acceptance is green on both
architectures, with this ADR's later decisions added by the parts that
implement them.
