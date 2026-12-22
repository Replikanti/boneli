# ADR-113: A case repository shares no write path with this repository

- Status: accepted (2026-12-21, on the tests of #407)
- Date: 2026-12-21

Amends ADR-100: D11 (the case repository rule of the by-hand build).

## Context

The by-hand build of an operator's case set (ADR-100 D11) pushes two
branches per case, `boneli/case-<id>-base` and `-fixed`, into the case's
`file://` repository. They hold a case's tree, which must never reach
this repository: a published case measures memory, not debugging. So
`repository_rule` refuses a case path that is this repository's git
directory, by device and inode: the path, a directory above it, and the
git and common directories git resolves there are compared with the
ones `git rev-parse` gives from this checkout.

Review run 3 of PR #404 found that this compares only the git directory
itself. What lies inside it is not followed, so a case git directory
whose `refs` or `objects` are links into this repository's passes: git's
`contrib/workdir/git-new-workdir` builds exactly that, and a
bare-looking directory with such links does too. A push there writes the
case branches into this repository. ADR-100 named it a known limit; #407
closes it.

Measured with git 2.56.1 on the dev host (the tests re-run each premise,
so a git that behaves otherwise fails them instead of silently dropping
a refusal):

- M1. git-new-workdir's layout (`.git` a real directory with its own
  `HEAD`; `refs`, `objects`, `logs/refs`, `packed-refs`, `info`, `hooks`
  and `config` links): a push creates the branch in this repository's
  refs and its reflog file in this repository's `logs/refs/heads/`
  (`new_workdir_layout_really_writes_into_this_repository`).
- M2. `logs/refs` alone linked, in a non-bare case (where
  `core.logAllRefUpdates` defaults to on): the push writes
  `logs/refs/heads/boneli/case-*` here, so the branch name and its
  commit id leak through the reflog. The issue named only `refs` and
  `objects`.
- M3. One level down is the same hole: `refs/heads`, `objects/pack` or a
  loose-object fan-out directory `objects/<xx>` linked.
- M4. A reflog file linked (`logs/refs/heads/main` -> one of this
  repository's reflog files): the push appends its line to this
  repository's file through the link. A linked loose ref file
  (`refs/heads/x` -> this repository's) is not written through: git
  replaces the link with a file of its own (a fast-forward push and a
  delete push measured).
- M5. `info/alternates` naming this repository's `objects`: a push
  succeeds, and the listing of this repository's git directory (path,
  type, size) and its `for-each-ref` are the same before and after. git
  only reads objects through alternates; new objects go to the case's
  own `objects`, and `gc` repacks with `-l`, local objects only (git's
  documentation, not measured here).
- M6. `packed-refs` linked: a create push alone writes only a loose ref
  in the case, but `git pack-refs --all` there (what `gc`, and with it
  `receive.autogc`, runs) wrote the case's branches into this
  repository's `packed-refs` through the link. A dangling `packed-refs`
  link makes `pack-refs` create the file at the link's target.
- M7 (review run 1 of PR #411). `extensions.refStorage` with a path,
  `files://<path>` or `reftable://<path>` (`git help config`), moves the
  whole ref store with no link anywhere: a bare `--shared` clone whose
  value names this repository's git directory, and an unrelated bare
  repository whose value names a folder of it (`info/`), both passed the
  first version of the rule, and a push wrote the branch there. A value
  set only through an `include.path` file is not honored by git: a push
  wrote the branch into the case's own `refs` (measured here).
- M8 (same review). A reftable repository keeps its refs and reflogs in
  `reftable/`, which the first version did not walk; moved into this
  repository's git directory and linked back, it passed, and a push
  wrote `tables.list` and a table there.
- M9 (same review). git removes a ref folder once it is empty, and every
  worktree session of this repository shares its common directory: a
  plain case was refused as unreadable in 5 of 400 rule calls while
  another thread created and deleted nested branches in this repository.
- M10 (review run 2 of PR #411, re-run here as a test). A bare case
  whose `info` alone is a link to this repository's `info/`, with
  `refs`, `objects` and `logs` of its own and no configuration changed:
  after a push, `git gc` in the case (which `receive.autogc` starts)
  writes the case's branch and commit into this repository's
  `info/refs`, since `git repack` runs `update-server-info` by default;
  `receive.updateServerInfo` does the same without a gc. So the names a
  push and its gc write beneath are not a short list.
- M11 (same review). The build's push runs through `GitCli`, whose
  `gc.auto=0` and `maintenance.auto=false` are command-scope settings;
  git does not hand them to the local `receive-pack`, so the case
  repository runs its own detached `git maintenance run --auto` after
  the push. On a case with 12,000 loose objects (over the default
  `gc.auto` of 6,700), 13 of 362 rule calls in the 20 s after the push
  were refused as `GitDirUnreadable`, the first at 4.19 s, while the
  detached gc removed emptied folders under the walk; the same rule
  passed before the push (the reviewer's measurement).

## Decision

### D1. Directories compared by identity, the whole of both sides' git directories

`repository_rule` walks the whole of each of the case's git and common
directories, following links to directories, and records each
directory's device and inode once; it walks this repository's git
directories the same way. Whole on both sides: on this repository's
side, a write anywhere in it is a write into this repository, and M7 and
M8 put a ref store beside the names a push uses (a folder of `info/`, a
moved `reftable/`); on the case's side, a push and the gc it may start
write beneath `refs`, `objects`, `logs`, `reftable` and `info` (M10),
and a list of names is the next finding, as `logs` (M2), `reftable`
(M8) and `info` (M10) each were. A case whose set shares one identity with this
repository's is refused as `ThisRepository`, and so is a case whose walk
roots or link targets resolve, by their path, beneath one of this
repository's git directories (the check of the git directory itself,
applied to them; it needs no listing of this repository, see D4).

Identity, not paths, because a link, a chain of links and a bind mount
all name a directory by another path; only device and inode tell
(`case_repository_sharing_refs_or_objects_is_refused` covers links and a
chain, `case::files::a_bind_mounted_refs_or_packed_refs_is_refused` a
bind mount). The whole tree, not the named entries `refs` and `objects`
the issue proposed, because of M2, M3, M8 and M10. Following links rather than refusing every link,
because an operator may keep several case repositories on one object
store of their own through a link; that stays allowed as long as the
store is not this repository's. For an installed program, which runs in
no checkout, ADR-119 D3 says what this repository is.

A link in the case's git directories to anything other than a directory is
resolved, and refused when the file lies in one of this repository's
walked directories or beneath one of its git directories (M4). A plain
file is not followed: git writes it in the case's own directory.

### D2. `info/alternates` is not compared

By M5 a push only reads through alternates, so an alternates entry
naming this repository's objects writes no ref, name or content here.
One metadata write remains: when a push brings an object this
repository already holds, git "freshens" the existing file with `utime`
instead of writing it again, through an alternate (`--shared`) and
through the hard-linked object files of a default local `git clone`
alike (review run 3 of PR #411). Its only effect is that a prune keeps
that object here longer; no ref, branch name or content crosses.
`case_repository_alternates_pass_and_packed_refs_do_not` pins it: the
layout passes, and a real push through it leaves this repository's git
directory listing and refs unchanged. Comparing it would refuse a
legitimate `git clone --shared` of this repository, which shares
nothing a push writes.

### D3. `logs` and `packed-refs` are compared

`logs` by M2 and M4: it is walked like `refs` and `objects`. A case
without `logs` (a bare repository) is fine.

`packed-refs` by M6. Per case git directory: absent is fine; present, it
must resolve (a dangling link is refused, since git would create the
file at its target), and it is refused when it resolves into one of this
repository's walked directories or git directories, or when its device
and inode are those of this repository's `packed-refs` (a bind mount of
the file, which no path shows).

### D4. What cannot be read is refused

On the case's side, a link that resolves to nothing or loops, a
directory the walk cannot list, a `refs` or `objects` missing from the
case's common directory, and a walk over its bound (D5) are refused with
a rule of their own, `GitDirUnreadable` ("a path git writes in a git
directory cannot be read"), never skipped: a directory the rule cannot
read is one a push might write through.

That includes an entry the case's own detached gc removed while the
rule read it (M11). The build cannot keep that gc from running without
changing `GitCli` (its settings never reach the local `receive-pack`),
and #407 keeps the push path out of scope, so this stays a known limit
that fails closed: a case refused this way right after an earlier case
pushed into the same repository is built again by the next run, once
the gc is done. The reviewer measured 13 refusals in 362 rule calls in
the 20 s after such a push. ADR-117 closes this limit: the case's side is
walked again from its roots when an entry vanishes under the walk.

On this repository's side, the same holds for every error but one: an
entry that vanished between its listing and its read (`ENOENT`: a ref
folder git removed, a link that resolves to nothing) is taken as gone,
by M9. That hides no overlap. git removes a ref folder only once it is
empty, so nothing beneath it was there to share; a removed directory
takes no new entries, even through a bind mount whose source it was (the
mount keeps the removed directory, where a create fails with `ENOENT`),
and a folder made again at the same path is a new directory with a new
inode that no existing bind mount names (review run 2 of PR #411
measured both); and a case directory
reached through a link is also judged by its resolved path (D1), which
reads no listing of this repository, so a link into a folder that
vanished and came back while the rule ran is still refused. Any other
error on this side (a folder it may not list, a walk over its bound) is
`GitDirUnreadable`, so a build whose own git directory cannot be read
refuses every case. `this_repositorys_vanishing_ref_folders_refuse_no_case`
pins both: a dangling link in this repository's git directory refuses
no case, and 200 rule calls during branch churn refuse none.
`ThisRepository` stays for a shared identity, so the operator reads a
layout problem and a read problem apart. A missing `refs` or `objects`
in a non-bare case is refused by git first (`GitDirUnresolved`), which
`case_repository_unreadable_write_paths_are_refused` pins. A link back
into the case's own tree (`refs/a -> ../refs`) is read once and passes.

### D5. At most 100,000 directories per side

`MAX_WALKED_DIRS` bounds each side's walk. A repository needs at most
258 directories under `objects` (256 fan-out directories, `info` and
`pack`) and one per loose ref folder under `refs` and `logs`. Measured
on 2026-12-21: this repository's whole git directory had 285 directories
(242 of them under `refs`, `objects` and `logs`, 19 under `worktrees`),
and the whole git directories of 33 local clones of other projects on
the dev host had 9 to 386 (median 66; 6 to 306 under the three
names). A walk of a tree of 100,173 directories on the dev host's btrfs
stopped at the bound after 1.64 to 2.69 s (3 runs, in a throttled
`heavy.slice` scope), so the bound is a hang bound for a link that leads
somewhere large (a home directory, `/`), not a size limit.

At a lower bound, a case repository with many loose ref folders (one
folder per pull request after a fetch of `refs/pull/*`, before
`pack-refs`) would be refused although nothing is shared; below about
1,000 that is a plausible repository (reasoned, not measured). At a
higher one, a link to a large tree only takes longer to refuse: by the
measured rate, ten times the bound is 16 to 27 s of listing before the
refusal (derived, not run). Over the bound the case is refused as
`GitDirUnreadable`, never judged on a partial walk.

### D6. A case naming its ref store is refused

By M7 a configuration value moves the ref store without a link, so no
walk of the case's own folders sees it. The rule asks git itself, at the
case path and in the plain environment of the git directory check, for
every value of `extensions.refStorage` (`git config --get-all`, which
follows includes and a worktree's `config.worktree`). None, `files` or
`reftable` passes; any other value, a path into this repository or one
of the case's own alike, is refused as `RefStoreNamed` ("its
configuration names where git keeps its refs"), and a read git fails is
`GitDirUnreadable`. Refusing every path rather than resolving it and
walking it like `refs`: resolving would copy git's rules for relative
payloads and both formats into the rule, and a case repository has no
reason to keep its refs outside its git directory. A value only in an
included file is refused too although git does not honor it (M7): the
rule reads more than git does, never less.
`case_repository_naming_its_ref_store_is_refused` pins the four
refused forms (this repository's git directory, a folder of it, a store
of the case's own, an included file), the two plain formats that pass,
and the premise that a push follows the value.

## Consequences

- git-new-workdir layouts, bare-looking directories with linked `refs`,
  `objects`, `logs` or `reftable`, links one level down, chains of
  links, linked reflog files, a linked or bound `packed-refs`, bind
  mounts of these, and a ref store named by `extensions.refStorage` are
  refused; ADR-100 D11's known limit is closed, and
  `docs/cases.md` states the rule as enforced.
- A case repository whose `refs`, `objects` or `logs` link to a store of
  its own passes, and so does one with alternates into this repository;
  `objects/info/alternates` is a file, which the walk does not follow.
- Every case costs one walk of both sides, about 300 directories each
  for this repository and a usual clone, and one `git config` process;
  at the measured rate of the walk that is about 10 ms of listing per
  case (derived from D5's run, not timed on its own).
- The rule reads more of a case repository than before; a repository
  with an unreadable directory anywhere in its git directories, which a
  push might not even touch, is refused, and so is one whose git
  directory links to a tree of more than 100,000 directories.
- A case refused as `GitDirUnreadable` while its repository's own
  detached gc runs after the previous case's push (M11, D4) is built on
  the next run. A link in this repository's git
  directory that leads somewhere large (over 100,000 directories) makes
  every case refused until it is removed.

Known limit, left stated: a hard link of a single file, and a bind mount
of a single file other than `packed-refs`, in the case's git directories show
no identity of a directory. A default local `git clone` makes such links
itself, for every object file, so they are normal: an object is written
once and never rewritten, and a push through one only freshens its time
(D2). A reflog file hard-linked to one of this repository's would take
the push's line; a local clone links the files under `objects/` only,
so that needs a link made by hand. Comparing every file's identity would read every loose object of
both sides on each case. ADR-120 closes this limit for the files
of this repository's git directories, not for those of its working trees:
every file outside the case's own `objects/` is compared with them by
identity.

## Alternatives considered

- **Compare only `refs` and `objects` by identity** (the issue's
  proposal): misses `logs` (M2), links one level down (M3) and linked
  files (M4). Rejected.
- **Refuse any link beneath the case's git directory**: simple, but
  refuses an operator's own shared object store, and a bind mount is no
  link, so it still needs the identity compare. Rejected.
- **Clone each case repository privately before the build and push
  there**: closes every layout at once, but changes the build's data path
  and what ADR-100 D11 says the build writes, which #407 keeps out of
  scope. Not taken here.
- **Compare `info/alternates` too**: refuses `--shared` clones of this
  repository for no write (M5). Rejected.
