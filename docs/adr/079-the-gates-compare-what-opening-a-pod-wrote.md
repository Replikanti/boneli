# ADR-079: The gates compare what opening a pod wrote

- Status: accepted
- Date: 2026-12-12

#288. Before a gate's first run in a `Verify` pod, the pod's setup steps
and data steps run in the first container, where `/workspace` is the
pod's writable copy of the tree under verification and the uid is the
one the test runs use (ADR-007 D1). They run code of that tree: in the
fix gate's pods F and F2, the fix's own version of it. ADR-065 D5
refuses a diff that touches a runner path, but it judges the diff only,
so code that runs at open can still rewrite a runner path, the selected
test file or any tracked file before the first run, and the runs then
see a tree that is not the one the gate verifies. This ADR adds a check
after every open: the gate reads the pod's workspace back and compares
it, path by path and with nothing ignored, with the workspace it opened
the pod from.

It is written in two pull requests. The first adds the `Git` port
method the check reads through, `Git::changes_between` (D3), with its
contract clauses and mutants; nothing in the gates changes yet. The
second adds the check to the gates (D1, D2), the base-link rule (D4)
and the measurements this ADR waits for (D5, Accept when).

It closes the two items ADR-075 known limit 4 deferred to #288 (see
"Relation to ADR-075 and ADR-065") and leaves ADR-065 known limit 2 as
it is.

## Context

### The open order

`ReplicaPods::open_in` (`boneli-replica-toml`) runs, in this order: the
code checks declared without `after_setup`, the services, the setup
steps, the code checks declared with `after_setup`, the data steps.
Every step is an exec in the first container.

### Code of the tree that runs at open

- Cal.diy (`replicas/cal-diy.toml`): setup's `prisma generate` loads the
  schema, the enum generator and the files ADR-075 known limit 4 lists,
  all of them check paths since #233, so a fix cannot change them. The
  four `tsc --build` steps compile and execute nothing. `prisma migrate
  deploy` runs the migrations' SQL in the database container. The seed,
  `ts-node --transpile-only scripts/seed.ts`, imports most of the
  repository (ADR-075, alternative 8).
- Documenso (`replicas/documenso.toml`): `prisma generate` in setup,
  `migrate deploy` and `tsx ./seed-database.ts`.

### The pods

The fix gate opens B (the base), T (the base with the test), F (the base
with the fix), and, when T and F would pass, T2 and F2 (ADR-074). The
reproduction gate opens one pod, the base with the test. In F and F2
the open runs the fix's version of everything setup and the data steps
load, the seed included.

### What an open can do before the first run, and what it cannot

It can rewrite `vitest.config.mts` or `packages/testing/src/setupVitest.ts`
(both runner paths of Cal.diy), add the absent `vitest.config.ts`, which
vitest 4.1.8 reads before the `.mts` file, rewrite the selected test file,
plant `src/foo.js` beside a tracked `src/foo.ts` (vite tries `.js` first)
or fill a runner cache. None of this is refused today.

What a fix gains: a fix that changes only the seed can turn "R and C
fail, A and A' pass" into `Passed`, and both the patch policy and D5 of
ADR-065 pass such a fix. An honest fix whose open writes a tracked file
makes the gate verify a tree that is not the pull request's. Against a
hostile fix whose code the test imports, the open adds nothing that
ADR-065 known limit 2 does not already allow: that code runs in the
runner's process anyway. The new power is for a fix whose changed code
the test never imports (the seed, a generator), plus the drift case.

A setup or data step cannot leave a process running (each exec is PID 1
of its own PID namespace, ADR-050, and its orphans die with it). A
service can: it is started before setup and runs until the pod is
destroyed (`Sandbox::start`), so a service in the first container could
write `/workspace` after the check. D1 refuses such a configuration in
the gates. The open cannot write the dependency
layers (read-only, `SandboxSpec::dependencies`), or reach `/workspace`
from the database container, which does not have it. What it writes
outside the workspace (the app container's `/tmp`, which holds
`HOME=/tmp/home` of every suite, and `/dev/shm`, both kept for the pod's
life) is not in `Sandbox::export` (known limit 1).

### Measured base behaviour

From replica-acceptance run 48807260211 and the earlier runs
48758783156, 48789894746 and 48796109815, both architectures:

- Cal.diy's base open writes 1,176 files outside `node_modules`, none of
  them tracked.
- The acceptance step "export and diff against the commit" is empty on
  both replicas. It goes through `Git::diff`, so it says nothing about
  `.git`.
- Cal.diy has 7 base symlinks; one, `packages/prisma/.env ->
  ../../.env`, resolves to the runner path `.env`. Documenso has none at
  its pin (GitHub tree API, response not truncated).

### Why not `Git::diff`

The existing `Git::diff` compares a workspace with a checkout, but
`GitCli` runs `git add -A`, which honours `.gitignore`: Cal.diy ignores
`.env` and `.env.*` at its pin (`.gitignore` lines 4 and 41), which are
runner paths, and an added `.gitignore` of `*` hides every addition,
itself included. `diff` also drops repository metadata by design
(ADR-010 D1). A check through it would miss exactly the writes it is
for (alternative C2).

## Decision

### D1. One check per `Verify` pod a gate opens, after the open

After `open` or `open_checked` returns and before the first run, the
gate exports the pod's workspace (`Replica::export`), compares it with
the workspace it opened the pod from through `Git::changes_between`
(D3), lists the checkout the workspace came from once per checkout
(`Git::files`), and judges the changes by D2. That covers every pod of
the fix gate (B, T, F, T2, F2) and the reproduction gate's pod. A pod
the check refuses is closed with no run started; a failed close is named
next to the refusal, as `in_pod` does today. Lands in the second pull
request.

The check reads the workspace once, so nothing of the open may outlive
it beside the workspace. A `[[service]]` runs until the pod is
destroyed, so the pod adapter refuses to open a `Verify` pod of a
configuration with a service in the first container, the one that holds
`/workspace` (`ReplicaError::Config` before the pod exists; the gates
end with a `JobFailure` at the open of their first pod). `Agent` pods
are not affected. Both shipped replicas and the acceptance fixture run
their only service, PostgreSQL, in `db`. This also closes review
finding 2 of the second pull request: such a service could otherwise
rewrite the test file once the export is done, or write into a FIFO the
open left at a runner path.

### D2. The rules

With `C = changes_between(opened, exported)`:

- **R1, every pod**: `C.changed` or `C.removed` not empty is a
  `JobFailure`. A tracked path the open rewrote, removed or changed in
  kind (mode, symlink) means the runs would see a tree that is not the
  one under verification. It covers every path of the opened workspace,
  so its generated `.git` too (see "The generated `.git`" below).
- **R2, every pod**: an added path at, above or beneath a runner path
  (the relation `runner_paths::check` already uses) is a `JobFailure`.
  It covers absent runner paths such as `vitest.config.ts`.
- **R3, every pod**: an added path at a babel-plugin-macros name
  (ADR-065 D5) is a `JobFailure`, with one exception: an added
  `package.json` in a folder beneath which the opened workspace has no
  path, and which is not repository metadata, passes. It can configure
  the plugin only for files beneath it, and those are all generated.
  Documenso's Prisma client output, `tmp/.prisma/client/package.json`
  (Documenso tracks nothing under `tmp/`), is the expected case, and the
  one `package.json` its base open adds (a `replica::documenso` run on
  the development host, x86_64; the CI print of "Measured" below counts
  the 18 paths beneath `tmp` without naming them).
- **R4, pods T, F, T2 and F2**: an added path passes only if pod B's
  open added the same path, or if it lies beneath a folder `d` (not the
  root) such that B's open added a path beneath `d` and the workspace
  the pod was opened from has no path beneath `d`; a path of repository
  metadata has only the first way. Anything else is a `JobFailure`.
  This closes caches and shadow modules in the workspace by
  construction: at open no test has run, so the base's open fills no
  runner cache. A fix whose open adds a path in a tracked folder that
  the base's open does not make is refused (operator decision 2 at
  STOP 1; its rate is unmeasured, see Consequences).
- **R5, every pod**: an added path that is not UTF-8 is a `JobFailure`.
  R2 and R3 compare text, so this fails closed.

The `JobFailure` names the pod, the rule, the count and, for R2, the
operator's runner path. It never echoes path bytes an agent chose, as
`runner_paths::check` does not.

The base pods are checked too (operator decision 3, as the planner
recommended): a replica whose base open writes a tracked file or a
runner path then cannot verify any fix. The measured base writes 0
tracked files on both replicas, and ADR-072 J2 already requires that
setup and the data steps change no tracked file.

**The generated `.git`.** The workspace a pod is opened from is
`Git::snapshot`'s: the checkout's files and a generated `.git` of one
commit (`HEAD`, `config`, `index`, `shallow`, `refs/heads/main` and one
pack with its index, ADR-010). Two things follow.

- **An open that runs git can make R1 refuse every gate on a replica.**
  The generated index has zeroed stat data, so even a bare `git status`
  refreshes it and rewrites `.git/index` (seen with plain git on an index
  made by `read-tree`, not in a pod). Then `C.changed` is not empty in
  any pod, pod B included, and no fix of that replica can be verified.
  Cal.diy's measured 0 covers this: its print compares the files written
  since setup began with the opened workspace's entries, `.git` included.
  Documenso's evidence does not: it is the empty `Git::diff`, which drops
  repository metadata. M2 (D5) measures it on both replicas, with the
  `.git` paths listed.
- **R3 and R4 make no folder exemption for repository metadata.** Both
  let a path through when its folder is generated, and both ask the
  checkout's listing (`Git::files`) whether the opened workspace has a
  path beneath that folder. The listing is the commit's tree and never
  holds `.git`. Judged by it alone, `.git` would count as a generated
  folder as soon as pod B's open added one path beneath it, and every
  later pod could then add anything there (`.git/hooks/...`,
  `.git/commondir`). So an added path of repository metadata
  (`TreePath::is_repository_metadata`: some component is exactly `.git`)
  never gets an exemption: under R3 a `package.json` there is a
  `JobFailure`, and under R4 the path passes only if pod B's open added
  the same path. This holds for a folder the generated `.git` lacks too,
  such as `.git/hooks`.

For every other path `Git::files` gives the right answer: a snapshot is
the commit's tree without its gitlinks, plus the generated `.git` at the
root, and `GitCli` refuses a tree that holds repository metadata itself
(`snapshot_is_the_listed_tree_and_a_generated_git` pins this on the real
adapter, with a symlink, a gitlink and a path that is not UTF-8). A
gitlink is in the listing and not in the workspace, so a folder that
holds only a gitlink counts as tracked: that refuses more, never less.
The first pull request's text asked the opened workspace instead and
planned a port method that lists its paths; with the metadata rule no
such method is needed, and none was added.

### D3. `Git::changes_between`

`changes_between(from, to)` takes two workspaces in the snapshot format
and returns `WorkspaceChanges { changed, removed, added }`:

- `changed` holds every path both hold whose entry differs in kind
  (file, executable, symlink) or bytes, `removed` every path only `from`
  holds, `added` every path only `to` holds; each list in strictly
  ascending byte order. A file that became a folder is the file removed
  and the paths beneath it added.
- Nothing is ignored: no `.gitignore`, and repository metadata is
  reported like any other path, unlike `Git::diff`.
- It reads the two byte strings only: no process, no scratch directory,
  no checkout. Paths compare as bytes with no normalisation, as the pod's
  tmpfs and the runners' loaders do (`Vitest.config.mts`, a trailing
  space, U+200B or a Cyrillic `е` are other paths).
- Bytes that are not a workspace in the snapshot format, or a workspace
  of more nodes than the adapter's cap, give `GitError::Failed`, never a
  partial list.

`GitCli` decodes both sides with the strict codec under its node cap
(`Workspace::decode`, ADR-010 D2, `max_workspace_nodes`, in production
`DEFAULT_MAX_NODES`), without `without_metadata`, and merge-joins the
entries. No new codec API: the decoder `diff` already trusts with
agent-written bytes is the one this method uses. `MemoryGit` merge-joins
its two unpacked trees; it has no node cap.

Three contract clauses, each with a mutant in `boneli-replay-check`:

- `changes-of-a-workspace-to-itself-are-empty`: the base's snapshot and
  the snapshot of an edited checkout, each against itself. Mutant
  `ChangesPhantom` (a path neither holds).
- `changes-agree-with-patch`: for each case the suite edits the base's
  snapshot `S` into `W`; `changes_between(S, W)` is exactly the suite's
  edits split by side, and, with `A` the checkout `W` diffs and applies
  to, `changes_between(S, snapshot(A))` holds the paths of
  `patch_between(base, A)` split by side. The cases: an edit, the first
  path of the base's tree in byte order removed, its last path removed,
  a path after its last added, a path beneath a new folder added, an
  added `.gitignore` of `*` with a file it ignores, an added `.env`,
  several paths changed and several removed at once, and an edit of each
  uncitable path (ADR-018). In a last case the fixture's repository
  metadata is planted in `S` without those paths, rewritten, and taken
  away again, and must be exactly added, changed and removed. `S` itself
  is not the start, because `GitCli`'s snapshot carries a generated
  `.git` (ADR-010) and `MemoryGit`'s none. Mutant
  `ChangesNone` (no change ever), and seven regression mutants:
  `ChangesHonourIgnore` follows a `.gitignore` in `to` as `diff` does
  (alternative C2), `ChangesDropMetadata` drops repository metadata as
  `diff` does, `ChangesMetadataAsAdded` reports rewritten metadata as
  added, `ChangesKeepRemovedMetadata` does not report metadata that is
  gone, `ChangesFirstChanged` and `ChangesFirstRemoved` cut their
  list to one path, and `ChangesDropTail` loses the removed paths past
  the last path of `to`. Mode changes and symlinks
  cannot be made through the suite's `edit` hook, which writes file
  content only; `GitCli`'s own tests cover them
  (`changes_between_reports_kind_changes`).
- `changes-refuse-an-unreadable-workspace`: the base's snapshot cut by
  its last byte, on either side, is `Failed`. Mutant
  `ChangesUnreadableIsEmpty` (undecodable bytes read as no change).

They take the counts to 160 clauses and 204 mutant cases over all ports
(157 and 201 before; `mutant_table_covers_every_clause` prints them, and
regression mutants are not in that count).

### D4. The base-link rule

ADR-075 known limit 4 deferred a general rule for base symlinks into a
runner path to this issue; it lands in `runner_paths::check` with the
second pull request. For every base link whose target resolves at, above
or beneath a runner path, every change at, above or beneath the link's
path, or at, above or beneath any path its resolution enters, is
refused. The paths it enters are every prefix it builds, a folder it
leaves again with `..` and a link it replaces by its target included:
with the base links `cfg -> deep/real` and `l -> cfg/../x.ts` and the
runner path `deep/x.ts`, retargeting `cfg` sends a reader of `l`
elsewhere though `cfg` is neither `l` nor related to `deep/x.ts`, and so
does replacing a real folder `d` by a link under `l -> d/../.env`
(review finding 1 of the second pull request). A path beneath a folder
the resolution only passes through is refused too, though only the next
entered path matters there: the rule is kept simple and errs towards a
refusal. Resolution is lexical: start from the link's folder,
take the target's components in order (`""` and `.` skipped, `..` pops),
and replace a prefix that is itself a base link by its target, at most
40 times, the link's own target being the first. A target at the root
(`.` at top level) is above every runner path.

The resolution goes on where the pod would: the pod mounts the tree at
`/workspace` in the first container (`contract::isolation::WORKSPACE`,
the folder the adapter binds the workspace at), so a resolution that
leaves the root stands in the container's root. An absolute target puts
it there, and so does a `..` with nothing left to pop, at any step. In
the container's root, `""`, `.` and `..` stay there, and the component
`workspace`, compared exactly, enters the tree again at its root; from
there the resolution goes on as inside the root, and every path it then
enters is protected as above. So `p/q/l -> /workspace/cfg/../.env` and
`p/q/l -> ../../../workspace/cfg/../.env` enter `cfg` as
`p/q/l -> ../../cfg/../.env` does, and with the base link `cfg -> real`
and the runner path `.env`, a fix that sends `cfg` to `evil/sub` and adds
`evil/.env` is refused (review run 2 of the second pull request: before,
such a target failed closed without protecting `cfg`). `/workspace` itself
is the root, above every runner path.

Any other step in the container's root (a name other than `workspace`,
such as `/etc`, `/workspace2`, `/Workspace` or `/proc/self/cwd`, or a
target that ends there) is not followed, and neither is a target that is
not UTF-8, one over 4,095 bytes or a 41st substitution. At that step the
rule reads every component still to resolve: the rest of the target
being resolved, the rest of every outer target of the chain, and the
target that is not followed, as bytes split at `/`.

- If one of them is `..` or `workspace`, the link may come back into the
  workspace at a path the check cannot name: `/tmp/../workspace/cfg`,
  `/etc/../workspace/cfg` and `../../../tmp/../workspace/cfg` read `cfg`
  in the pod, and so may `/tmp/workspace/cfg` and `/opt/app/../cfg`
  where the image has a link there. Then no fix on this base can be
  judged: `check` refuses every diff, one that changes nothing included,
  naming the link, and the gates turn that into a `JobFailure` (review run
  3 of the second pull request, operator at STOP 2). With no runner paths
  nothing is refused, as everywhere in this rule.
- Otherwise the link fails closed: it counts as related to every runner
  path, so every change at, above or beneath the link's path or a path
  its resolution entered before that step is refused. `/usr/lib/x` is
  such a target.

Following such a target lexically outside the tree was rejected: a
folder of the image may itself be a link (`/var/run` is one to `../run`
on the Fedora 44 dev host; no image was read for this), so `x/..` outside
the tree need not be the folder above `x`,
and depth counting would follow a path the kernel does not. The image is
not part of the checkout, so the check cannot resolve those folders.

Targets outside the workspace are known limit 1 (#299): what such a link
reads there (`/tmp`, `/dev/shm`) is outside the export, and a way back
into the workspace without a `..` or `workspace` component after the
step (`/proc/self/cwd/cfg`, or a link the image holds under another
name) is not seen, so the paths it enters after that step are not
protected.

The resolution knows the checkout and the mount point only, not what
else is in the container. It costs the shipped replicas nothing: none of
Cal.diy's 7 base links leaves the root (their targets read at the pin),
and Documenso has no link.

The two limits are the domain's patch-policy limits
(`boneli_domain::patch`, `MAX_HOPS` and `MAX_TARGET`, made public in the
second pull request). Their reason holds here as it does there: the
runners in the pod resolve these links through Linux, which follows at
most 40 links in one resolution (`ELOOP` past that) and stores no
symlink target of 4,096 bytes or more (`ENAMETOOLONG`, ADR-013 D6). A
higher hop limit would follow a chain the kernel never follows; a lower
one would fail closed on a chain the kernel resolves, which refuses a
fix needlessly. A longer target cannot exist in the pod's tree at all.

On Cal.diy only `packages/prisma/.env` qualifies, and ADR-075 measured 0
of the 4,986 fix commits changing it, so the rule's refusal rate there is
0 of 4,986. Its resolution enters only `.env` (from `packages/prisma`,
`..` twice, then `.env`), which is a runner path that every change at,
above or beneath is refused for already, so the entered paths add no
refusal on Cal.diy and the 0 of 4,986 stands
(`change_at_a_base_link_into_a_runner_path_is_refused` and
`change_at_an_unrelated_base_link_passes` pin the 7 links). The guard setup step stays: it covers pods outside the gates
(the agent's, the environment builder's) at one exec per pod.

### D5. Cost

The proxy is the acceptance step "export and diff against the commit",
16 values over the four runs above: Cal.diy 1.4, 1.6, 1.8 and 1.4 s on
x86_64, 1.6, 1.6, 1.2 and 1.6 s on arm64; Documenso 0.7-1.0 s and
0.6-0.7 s. It includes a `git add -A` the check does not run and leaves
out the decode the check does run, so it is an estimate. A fix gate
checks 3 pods (B, T, F) or 5 (with T2 and F2): at most 5 × 1.8 = 9.0 s,
1.40 % of the shortest Cal.diy fix gate with checks (642.3 s, ADR-075
D5).

The second pull request measures, in its own replica-acceptance run:

- **M1, the time of one check** (export, `changes_between`, `Git::files`
  and the judgement) on Cal.diy, both architectures. Pass: at most 6.4 s
  per pod. Derivation: a budget of 5 % of the shortest gate, 0.05 ×
  642.3 = 32.1 s, over 5 checks = 6.42 s. The 5 % budget is the
  planner's choice, not derived from a measurement: it keeps the check
  small next to the run time that decides the gate's verdict.
- **M2, determinism**: two base opens of each replica add the same set
  of paths and change and remove none, on both architectures, with the
  paths beneath `.git` listed on their own. If the added sets differ, R4
  refuses every gate on that replica; if a path is changed or removed,
  `.git/index` included, R1 does (D2).
- **Memory**, derived: about 1.38 GB transient on the runner during a
  Cal.diy check, from 338,453,925 B (the opened workspace, held for the
  pod's life) + 353,343,854 B (the export), plus a decoded copy of each.
  The second pull request prints the runner's `VmHWM` before and after.

If M1 or M2 fails, the gates change does not merge.

### D6. No check before later runs in a pod

Runs after the first in a pod are ADR-065 known limit 2: the code under
test runs in the runner's process and can write anything. A check
before each later run would cost about 1.2-1.8 s per run (the proxy
above) and would refuse honest tests that write tracked files. Operator
decision 4 at STOP 1, as the planner recommended.

### Measured

From this pull request's own `replica-acceptance` runs: run
49418863888 (commit 41300459), all four jobs green, and run
49423508927 (commit 4c3a18f9), which added the readers' controls of
known limit 3. Each driver judges a first pod on the base (Cal.diy's
pod K, opened through `open_checked`), the main pod on the base against
it, and the scratch files' pod as a later pod. Times are the driver's
`Instant` around each step on the runner.

**M1**, one check (export, `changes_between`, `Git::files`, judgement),
run 49418863888 (run 49423508927 in brackets where it ran the pod):

| Replica, leg | first base pod | main pod | scratch pod |
|---|---|---|---|
| Cal.diy x86_64 | 0.69 s (0.56 s) | 0.67 s (0.54 s) | 0.66 s (0.53 s) |
| Cal.diy arm64 | 0.63 s (0.64 s) | 0.62 s (0.64 s) | 0.61 s (0.63 s) |
| Documenso x86_64 | 0.28 s (0.35 s) | 0.26 s (0.33 s) | 0.24 s (0.33 s) |
| Documenso arm64 | 0.29 s (0.31 s) | 0.29 s (0.29 s) | 0.29 s (0.28 s) |

Every Cal.diy value is under the 6.4 s pass line, the largest at
10.8 % of it. Split on Cal.diy x86_64's first pod: export 0.28 s of
353,343,854 B, `changes_between` 0.37 s, `files` 0.02 s of 7,712 paths,
judgement 0.004 s. A fix gate of five pods so spends 5 × 0.69 = 3.45 s
(derived), 0.54 % of the shortest Cal.diy fix gate (642.3 s); D5's
proxy estimated up to 9.0 s.

**M2**, run 49418863888 and again in run 49423508927, both legs:

- Cal.diy: both base opens changed 0 paths, removed 0 and added the same
  1,176 paths (none only in one of them), 0 of them beneath `.git`.
- Documenso: the same with 177 paths, 0 beneath `.git`.
- So no shipped replica's open runs git in the workspace, and R4 judges
  the later pods against a stable set. The scratch files' pod passed R4
  on both replicas and both legs (Cal.diy 780 additions, 1,176 less the
  396 of `packages/trpc/types`: that pod is opened without the code
  checks, which write them).

**Memory**: the runner's `VmHWM` around the first Cal.diy check rose
from 1,147,736 kB to 1,382,464 kB on x86_64 (+229 MiB) and from
1,181,352 kB to 1,377,704 kB on arm64 (+192 MiB); `VmRSS` rose by
about 390 MiB on both. D5 derived about 1.38 GB transient; the
measured rise is smaller, and what makes the difference (the opened
workspace was already held before the check) is not measured apart.

**Known limit 2**, what the base opens add, beside the folders they
generate (count of added paths in brackets):

- Cal.diy, both legs: `packages/platform/constants/dist` (13),
  `packages/platform/enums/dist` (40), `packages/platform/types/dist`
  (343), `packages/platform/utils/dist` (10), `packages/prisma/enums`
  (1), `packages/prisma/generated` (110), `packages/prisma/zod` (262),
  `packages/trpc/types` (396, the typecheck's `tsc --build` output in
  `open_checked`); and one path in a tracked folder,
  `packages/kysely/types.ts`.
- Documenso, both legs: `packages/prisma/generated` (159) and `tmp`
  (18, the Prisma client).

None of these is a runner cache: the runs of a later pod reach them only
by importing them, as the base's runs do.

**Known limit 1**, what the base opens leave in `/tmp` and `/dev/shm` of
the app container (the same in both base opens of each replica, 0
entries differ):

- Cal.diy: 13 folders and 6 files of 7,493,918 to 7,494,126 B over the
  pods and legs of both runs (the paths are the same): Node's compile cache
  (`/tmp/node-compile-cache/...`, 2 files) and v8-compile-cache blobs of
  `ts-node`'s entry and the enum generator's runner
  (`/tmp/v8-compile-cache-999/...`, 4 files).
- Documenso: 8 folders and 518 files of 4,044,262 B in every pod of
  both runs: 516 transpiled
  modules of `tsx` (`/tmp/tsx-999/...`), the seed log and Prisma's
  `last-generate` marker under `HOME=/tmp/home`.

Both are compile caches of the open's own tools and stay for the pod's
life, so a later run in the pod that starts the same tools can take
code from them. That is #299's input.

**Known limit 3**, on the shipped runners (`replica::*` main pod, after
the open, one green test file of the replica's own run directly with
each absent runner path made a FIFO, an empty folder and, for a name of
a script, a file that throws; a run's limit 60 s; run 49418863888 and
run 49423508927, same results on both legs):

| Replica | name | FIFO | empty folder | file that throws |
|---|---|---|---|---|
| Cal.diy | `vitest.config.ts` | `TimedOut` (60 s) | `Code(1)` | `Code(1)` |
| Cal.diy | `.env`, `.env.local`, `.env.`, `.env..local`, `.env.test`, `.env.test.local` | `Code(0)` | `Code(0)` | not run |
| Documenso | `lingui.config.js`, `lingui.config.cjs` | `TimedOut` (60 s) | `Code(0)` | `Code(1)` |
| Documenso | `.env`, `.env.local`, `.env.test`, `.env.test.local` | `Code(0)` | `Code(0)` | not run |

(Run 49418863888 ran Documenso's control file alone, which loads no
Lingui macro, and every name passed, and had no file that throws; the
table is run 49423508927, which adds a test file with a Lingui macro.
`.env.` and `.env..local` are the names Cal.diy's configuration reads
through `loadEnv("", cwd, "")`, its empty mode (`cal-diy.toml`); they
are absent like the others.)

So 22 of the 26 FIFO and folder cells give `Code(0)`, each the same
result as the control run with the name absent; a FIFO or an empty
folder holds no bytes the open chose. The other 4 differ from the
control only by failing: a runner that reads the name as a file blocks
on the FIFO or fails on the folder. Why the passing runs pass is not
shown: for an empty folder at `lingui.config.js` the macro still
compiled, so the Lingui loader went on to another name or to its
defaults (not measured which). In the fixture gate
(`verifier::gates_end_to_end`, oci-acceptance run 49418863927 on both
legs and the development host) the FIFO fix got
`Fail(FixCheckFailed(ReproductionTest))`, the verdict the same fix gets
with the name absent (its only change does nothing then), and the folder
fix a `JobFailure`.

The operator accepted known limit 3 on these measurements, with #305
as its planned closure. Closed by ADR-089 (#305): the gates read the
nodes the export skips beside it and judge them as additions.

## Relation to ADR-075 and ADR-065

ADR-075 known limit 4 deferred two items to #288: the general base-link
rule (D4 here) and the exposure of the test runs to open-time code (D2
here). The guard setup step for `packages/prisma/.env` stays for pods
outside the gates. ADR-065 known limit 2 is unchanged.

## Consequences

- The fix gate costs up to about 9 s more (D5, proxy), and the runner
  holds both workspaces of a pod for the check (about 1.4 GB on Cal.diy,
  derived).
- **R4 can refuse an honest fix** whose open makes a new path in a
  tracked folder. No history measurement can show this short of running
  gates, so the rate is unmeasured; the operator accepted it at STOP 1.
  Cal.diy's generators write fixed names in tracked folders
  (`tsbuildinfo`, `packages/kysely/types.ts`), an assumption the M2 print
  shows.
- A replica whose base open runs git in the workspace can fail every
  gate by R1, because git rewrites the generated `.git/index` (D2).
- A replica whose base open writes random names fails every gate by R4;
  M2 is the check for the shipped replicas, and a new replica's
  acceptance prints the same lists.
- Every `Git` adapter implements one more method; the contract runs on
  `GitCli` and `MemoryGit`. No app code calls it, so the replay gate is
  unaffected.
- The environment builder's integrity check A (ADR-072 J2) still
  compares through `Git::diff` and so has C2's `.gitignore` blind spot;
  moving it is a separate change.
- **Known limits.**
  1. **Writes outside the workspace** (`/tmp`, which holds every suite's
     `HOME`, and `/dev/shm`) are not in the export, so the check does not
     see them. Planned closure: #299, which uses the second pull
     request's listing of what the base open leaves there. It is needed
     before a replica whose runner keeps a cache in the operating
     system's temporary folder gets a fix gate; Jest's documentation
     says it does by default (not checked in this session), which
     matters for Twenty (#205). The same holds for base links whose
     target leaves the workspace by any name but `workspace` (D4): what
     they read outside is not in the export, and a way back in with no
     `..` or `workspace` component after that name (`/proc/self/cwd/...`,
     a link of the image under another name) is not seen. One with such
     a component refuses every fix on the base instead, since following
     it lexically outside the tree is not sound where the image's folders
     are links (`/var/run`). ADR-086 closes the `/tmp`, `HOME` and
     `/dev/shm` part, which every `Verify` open now empties after setup
     and at its end. ADR-088 closes the base-link part: a base link that
     leaves the workspace by any name but `workspace` now leaves no fix on
     its base judgeable, so neither what it reads outside nor a way back
     in reaches a verdict.
  2. **The contents of additions R4 allows.** R4 lets through an added
     path only where the base's own open adds it, or beneath a folder
     the base's open generates and the checkout does not track, and it
     does not compare contents there. So a fix that changes only
     open-time code (a seed, a generator) can still place code in such a
     folder, and a test that imports from it runs that code. This is
     narrowed, not closed: it is narrowed to what ADR-065 known limit 2
     already allows, code that is visible in the diff under review,
     because the code that writes there is the fix's own open-time code,
     in the pull request a human merges. The paths themselves are
     generated output the runs reach only by importing it. The second
     pull request lists the generated folders of both shipped replicas
     from the M2 print (expected: the Prisma output, platform `dist`
     folders, kysely types, `tsbuildinfo`, which only `tsc` reads and
     before the data steps), so a runner cache the base's open warms
     would show there; a new replica's acceptance prints the same list.
  3. **Names the export skips.** The snapshot format holds files and
     symlinks only, and the pod's export skips empty folders, FIFOs,
     sockets and devices (`boneli-sandbox-linux`, `src/tree.rs`). One of
     these in the place of a tracked file shows as that file removed
     (R1). One an open adds at a new name is not seen, so an open can
     make an absent runner path such as `vitest.config.ts` exist without
     R2 refusing the pod. What a reader of that name gets, tried on a
     `nodev` tmpfs in a user namespace (Linux 7.3) and not in a pod:
     - an empty folder: the read fails (`EISDIR`);
     - a FIFO: opening it for reading blocks until a writer opens it, and
       no process of the open is left to write (Context), so the run
       should end at its time limit; a reader that opens it with
       `O_NONBLOCK` reads an empty file. A FIFO keeps no bytes once
       nobody holds it open;
     - a socket: opening it fails (`ENXIO`);
     - a device: only the 0:0 whiteout can be made without
       `CAP_MKNOD`, and opening it fails (`EACCES`, the workspace's tmpfs
       is `nodev`).

     So none of them can carry content the open chose, and nothing of the
     open is left to write into a FIFO: a step's processes die with it,
     and D1 refuses a service beside the workspace. A runner that reads
     the name as a file blocks on a FIFO or fails on a folder; a runner
     that only tests whether the name exists, and then reads a tracked
     file instead, could behave otherwise, and no such reader is
     measured. Measured on the shipped runners and the fixture gate
     ("Measured" above): no result differs from the control run with
     the name absent, other than a run that fails or times out. Planned
     closure: #305, where the export reports empty folders, FIFOs,
     sockets and devices and the gates refuse an added one.

## Alternatives considered

1. **C2: the same check through `Git::diff`.** No port change. Rejected:
   `diff` honours `.gitignore` and drops repository metadata (Context),
   so ignored runner paths (`.env*` on Cal.diy) and anything hidden by
   an added `.gitignore` pass.
2. **C3: run setup and the data steps on the base, then place the fix's
   files.** A placement operation in the `Replica` port; the fix is at
   most 25 files and 42,000 B (patch policy), so one chunk of 98,301 B
   per file. Rejected: generated code and data then come from the base,
   so every fix that changes what the open reads (the seed, migrations,
   the schema) is verified on a tree no pull request produces. On
   Cal.diy `schema.prisma` is 59 of 4,986 fixes (1.18 %, already refused
   there as a check path); seed and migrations are unmeasured.
3. **C4: refuse every fix that touches a file the open executes.** Needs
   a module-load trace of the seed, as ADR-075 traced `prisma generate`,
   and a pass over the 4,986 fix commits (about one replica-acceptance
   job of 20-30 min and 14 GB, plus a local pass); not run. Rejected:
   the seed imports most of the repository, so the refusal rate is
   expected high, while D2 refuses only fixes whose open actually writes
   something the rules forbid.
4. **C5: a read-only workspace for the data steps.** A new `Sandbox`
   exec option, which touches the sandbox adapter and the isolation
   suite. Rejected: setup still writes generated output, so the check is
   needed anyway.
5. **C6: record the limit in an ADR, no code.** Free. Rejected: ADR-065
   D5 stays bypassable through the seed and drift stays unseen.
6. **A new codec API or a lenient decoder for the export.** Rejected:
   `Workspace::decode` is the strict decoder `diff` already uses on
   agent-written bytes; a second one is a second thing to get right.

## Accept when

The second pull request lands the check in the gates and the base-link
rule, and its replica-acceptance run shows M1 at most 6.4 s per pod on
Cal.diy on both architectures and M2 (equal added sets over two base
opens, nothing changed or removed, `.git` included) on both replicas
and both architectures, with the gates' unit tests and
`verifier::gates_end_to_end` green, and the pod check of known limit 3
(a FIFO and an empty folder at an absent runner path) giving no result
that differs from the control run with the name absent, other than a
run that fails or times out. The measurements, the generated-folder
lists of known limit 2 and the verdicts of that pod check are then
recorded here and the status flips to accepted. If one of them fails,
the change goes back to the operator with the numbers.

Met by runs 49418863888 and 49423508927 ("Measured" above); the
pull request's last commit ran the same checks again.
