# ADR-127: A case repository leads into no working tree of this repository

- Status: accepted (2026-12-24, on the host tests on x86_64 and arm64 and
  the cost below)
- Date: 2026-12-23

Amends ADR-113 D1 and D3 and ADR-120 D1 and D2: what a case's git
directories reach is compared with this repository's working trees too, not
only with its git directories. Closes the known limit "This repository's
working trees are not compared" of ADR-120. #445.

## Context

A build pushes a case's two branches into the case's own `file://`
repository. The case repository rule refuses a case whose git directories
share a write path (ADR-113) or a file (ADR-120) with this repository's git
directories. This repository's working trees, the main checkout and every
linked worktree, it compared with the case's own path only. ADR-120 names
that as a known limit, partly by reading.

Run during planning, on `main` before this change (git 2.56.1, Linux 7.3.6):
"accepted" is the answer of `repository_rule`, the push a real `git push` of
a branch `boneli/case-c1-base`.

| Case | Before | What the push wrote |
|---|---|---|
| its reflog is a symlink to a tracked file, in the main or a linked worktree | accepted | the file is modified |
| its `logs/refs/heads` is a symlink to a folder, in either | accepted | `docs/boneli/case-c1-base` is created |
| its reflog is a hard link of a tracked file | accepted | the file is modified |
| its `logs/refs/heads` is a symlink to the folder *above* a linked worktree named `boneli` | accepted | `case-c1-base` is created in that worktree, since every branch of a build begins with `boneli/` |
| its `.git` file names a bare repository inside the checkout | accepted | its git directory lies in the checkout |
| one file of the checkout is bind-mounted over its reflog | accepted | the file is modified |
| a folder of the checkout is bind-mounted over its `logs/refs/heads`; a link leads to a folder where one is mounted, or through a mount of the whole checkout | accepted | `docs/boneli/` is created |
| the case itself lies beneath a bind mount of a folder of the checkout | accepted | the case is in the checkout |
| a link leads to a folder outside that is bind-mounted *into* the checkout | accepted | new files under `shared/` in the checkout |

Each takes a link or a mount made by hand. What lands in the checkout is a
file that `git status` shows, or an ignored one it does not show.

## Decision

A case whose git directories reach into a working tree of this repository is
refused as `LeadsIntoWorkingTree` ("a path in its git directories leads into
a working tree of this repository"), and one with a hard link of a file there
as `SharesFile`, whose text already says it. Three forms need three means,
since no single one tells them all.

### D1. Links are told by identity

The walk of ADR-113 knows where every link in the case's git directories
leads. The case is refused when one of these paths, or one of the git
directories, has the root of a working tree among its ancestors, by device
and inode, itself included. The other way round it is refused when a
directory the walk listed *is* such a root: a link to the folder above a
worktree named `boneli` leads into none, and the push still writes there.
The root of the main checkout holds the git directory, so a link to it is
`ThisRepository`, as before.

### D2. Bind mounts are told by the mount table

An identity does not tell a bind mount of a folder: the root of the tree is
not among the ancestors of the path it is seen at. ADR-095 D5 has the means,
for the configured directories: a path's *place*, the file system it is on
and its path in it, read from `/proc/self/mountinfo`. A path and its place
through any mount agree. The case is refused when a place it reaches lies in
the place of a working tree.

- **Both sides count what is mounted beneath them.** A mount beneath a
  folder of the case (a folder over `logs/refs/heads`) shows something else
  than the folder's own place says, and so does one in the checkout: a
  folder outside that is mounted *into* it is part of the checkout.
- **For a mount in a tree, the relation is judged both ways.** A link of the
  case to the folder above one that is shown in the checkout leads to it as
  much as a link into it, since the walk went down there. For the tree's own
  root this is D1's second half, by identity, so a listed worktree whose
  folder is gone refuses nothing.
- **What cannot be told is refused** as `TreesUncompared` ("cannot be
  compared with this repository's working trees"): a mount table that cannot
  be read, one that does not place a path, or a line beneath one of these
  directories that names no directory. Such a line elsewhere (`nsfs`, which
  every container host has) says nothing about them and is passed over.
- **A folder is read once per mount it is reached on.** The walk of ADR-113
  read each device and inode once, so that a loop ends. A folder of the case
  that is also bind-mounted over its `logs/refs/heads` was then read at the
  place listed first only, and a relative link in it leads elsewhere from
  the other: whether the case was refused depended on the listing order, and
  a push wrote into the checkout. The mount table does not tell it, since
  the mount shows the case itself. The key is now the mount's id with the
  device and inode. A directory has one path in its file system and a mount
  shows a part of that once, so the key names the place from which the
  kernel resolves `..`. There are finitely many mounts, so a loop still
  ends, one of bind mounts too, and `MAX_WALKED_DIRS` counts each reading.
  The comparison with the git directories (ADR-113) uses the same walk.
- **The reader moves from `boneli-cli` to `boneli-sys`** (`places`), whose
  `fs::mount_id` it needs. `boneli-git-cli` is an adapter and cannot depend
  on the composition root, and a copy would be one more parser of mountinfo
  in this workspace. `boneli-git-cli -> boneli-sys` is a new edge to a
  support crate, and brings no external one.

### D3. Hard links are told by a search, and only when there may be one

Neither a path nor a mount says that a file has another name in a checkout.
Only the checkout's own listing does, and it is large: with build output it
is most of what is on the disk here (see Cost).

- **The search runs only when a file of the case has more than one name.**
  The walk reads that number with the `lstat` or `stat` it makes for ADR-120
  anyway. Files beneath the case's own `objects/` do not count, by ADR-120
  D2, so a hard-linked local clone starts no search. Of 51 git repositories
  on the development host none has such a file, so a normal case does not pay
  for it.
- **By the inode numbers of the listing.** Only an entry whose number is a
  wanted one gets an `lstat`, which adds the device. On the cold first pass
  that is about a third of the time of an `lstat` per file.
- **A file mounted over one of the checkout's** shows the covered file's
  number in the listing, so the mount points found by D2 are asked with a
  `stat` each.
- **Every tree that lies beneath no other one is read whole**, ignored files
  included: an ignore rule is one edit away from a file that is staged
  (ADR-119). Left out are this repository's git directories, which ADR-120
  compares already. No symlink is followed; the file it leads to is not the
  tree's.
- **It fails closed.** An entry that vanished is gone. Any other error, and
  more than `MAX_WALKED_DIRS` directories, is `TreesUncompared`.
- **It comes last**, after everything that can start a walk over (ADR-117),
  so it runs at most once per call of the rule.

**Why 100,000 bounds this search too**, for a reason of its own: the 9
working trees of the development host had 14,919 directories, so it leaves
room for 6.7 times as many. Below about 15,000, a case with such a file would
be refused on this host today. A higher bound only makes a refusal slower: at
the measured rates 100,000 directories take 6 to 14 s, and 82 s at the rate
of the first pass (derived, not run).

### D4. The case's own path is judged before the walk

`InsideTarget`, `InsideWorkingTree`, `InsideCaseSet` and `InsideWork` compare
the case's own path and name the exact directory. They ran after the walk;
now a case in the build directory, which normally lies in the checkout, would
be refused there with the less exact answer. So they come first, and such a
case costs no walk. `ThisRepository` by path stays before them.

The other answers keep their order: `ThisRepository` and ADR-120's
`SharesFile` are judged before the working trees. A program with no checkout
to compare with (ADR-119 D3) skips all of this, the mount table included.

## Cost

On the development host (btrfs, all runs under a CPU quota of three cores
shared with other work, `release` profile), 2026-12-23.

**During planning**, on 9 working trees with 14,919 directories and 120,914
other entries, build output included:

| What | How | Result |
|---|---|---|
| mount table read and parsed, 9 trees and 2 case directories placed | 200 runs, wall | median 0.14 ms |
| search of the trees by the numbers of the listings | 15 runs after a first one, load 5.7 | first 12.2 s; then median 1.5 s (0.93 to 2.1), CPU 0.17 s |
| the same with an `lstat` per file | the same | first 34.3 s; then median 2.7 s (1.8 to 5.4), CPU 0.48 s |

The first pass was not on a cache dropped on purpose, so 12.2 s is what this
host gave and no upper bound.

**On the code before the review** (git 2.56.1, a bare clone of this
repository as the case), by then 11 working trees with 17,077 directories
and 164,903 other entries. Before and after ran in turn; the CPU time is the
calling thread's, without the git processes the rule starts. In wall time the
quota held the runs up, so the CPU column is the one to compare; load average
1.3 to 1.8 on the host.

| What | How | CPU, medians of the runs | Wall, medians of the runs |
|---|---|---|---|
| `repository_rule` before this change | 3 x 60 calls | 9.7, 10.5, 12.0 ms | 16.3, 19.3, 20.7 ms |
| the same with it | 3 x 60 calls | 12.0, 12.3, 12.8 ms | 20.1, 20.8, 82.6 ms |
| the same on a case with one reflog of two names, the other outside every checkout | 3 x 7 calls | 209, 219, 269 ms | 0.61, 0.69, 0.82 s |

A run of the last row 80 s earlier began with 6.2 s for its first call; its
later calls took 0.8 to 1.2 s. So a normal case costs 1 to 3 ms more CPU
time per call, and a case with a second name most of a second, or several
when the listings are not in the cache. Derived, not run: a set of 100 such
cases takes one to two minutes more.

**The mount's id in the walk's key** (D2, last point) came after these runs
and adds one `statx` per folder. It was measured on 2026-12-24, while the
host held its CPU clock at 1.4 of 5.0 GHz, so these times compare with each
other only and not with the table above. The three versions ran in turn, on
a case with 265 folders and this repository's git directory with 343:

| What | How | CPU, medians of the runs |
|---|---|---|
| `repository_rule` before this change | 3 x 60 calls | 16.1, 16.2, 17.2 ms |
| with it, the walk keyed by device and inode | 3 x 60 calls | 16.2, 16.5, 17.3 ms |
| with it, the mount's id in the key | 3 x 60 calls | 17.1, 17.4, 17.7 ms |

So the id adds 0.4 to 1.2 ms on that slow clock, 2 to 7 % of the call. On a
case with a second name the two keys do not differ (3 x 7 calls each, 616 to
639 ms against 609 to 646 ms).


The repositories with a second name were counted with `find <git dir> -path
<git dir>/objects -prune -o -type f -links +1 -print`.

## Consequences

- A push of a build reaches no working tree of this repository through a
  link, a bind mount or a hard link in the case's git directories, up to the
  limits below. The rule reads those directories only, not the case's own
  working trees.
- A case with a hook that is a link to a script in this checkout is refused,
  although a push writes no hook. ADR-120 D1 made the same choice: a list of
  the names git writes is the shape ADR-113 had to extend three times. The
  remedy is a copy of the link's target.
- A case with a file of two names, wherever the other one is, costs a search
  of the working trees, and is refused when they cannot be searched whole.
  `cp -a` of the case repository gives it files of its own. A round of
  `boneli bench` asks the rule before each of the 13 fetches of a measured
  case (ADR-119), so there such a case takes about 8 to 16 s longer (derived
  from the times above).
- `boneli-sys` parses one more file of `/proc`, with the tests of ADR-095.
- The real bind mounts are tested in `oci-acceptance`, which is no required
  check. Its path filter names `places.rs` by itself, since the reader left
  the folder of `boneli-cli`. What the rule makes of a mount table's lines is
  tested in every `cargo test`, on tables of the test's own.

Known limits:

- **The case's configuration can name this checkout as its working tree.**
  With `core.worktree` on it, `receive.denyCurrentBranch=updateInstead` and
  `HEAD` on the case's branch, the rule accepts the case, and a push wrote
  the case's tree into the checkout (run during planning; git refuses when a
  file would be overwritten). It is neither a link nor a git directory but a
  value in the configuration, as the ref store of ADR-113 D6 is. Tracked in
  #453. Closed by ADR-131.
- **The case's own working trees are not read.** With
  `receive.denyCurrentBranch=updateInstead` a push writes them too. Two
  forms are accepted, and the push wrote into the checkout (both run in the
  review): a folder of the checkout that is bind-mounted into the case's
  working tree, with `HEAD` on the case's branch, and a linked worktree of
  the case, on that branch, that lies in the checkout. The second needs
  neither a link nor a mount. Both are tracked in #453, with the form above.
  Closed by ADR-131.
- **A link through `/proc/self`** (`/proc/self/cwd/..`) leads elsewhere in
  each process: the rule judges where it leads in the runner, and git
  follows it in its own process, which runs in the case repository. Such a
  case is accepted when the runner's reading is a harmless folder that
  exists (run in the review).
- **A file system that shows another one's files as its own**: the merged
  view of an overlay, FUSE, two NFS mounts of one export (ADR-095, known
  limit 1). Neither the place nor the identity agrees there. The numbers of a
  listing may differ from `stat`'s on such a file system as well, and D3
  compares those (by reading).
- A program whose build checkout is gone compares nothing (ADR-120).
- The list of working trees is read once per command, so one added during a
  run outside the main checkout is not known (by reading).
- With a separate git directory and a program built from a linked worktree,
  the main working tree is not known: `git worktree list` does not name it
  either (run during planning).
- A file of the checkout renamed while it is searched for can be missed, as
  one of the git directories can (ADR-120 D3).
- The build directory, the case set, the out and the work directory are not
  compared as targets of a link. They are private or build output and in no
  commit; where they lie in a checkout, they are part of it.

## Accepted on

- `case::files::a_bind_mount_of_a_working_tree_is_refused` and the host tests
  of `boneli-cli` that cover the moved reader passed on both `acceptance`
  legs (run 51476021386).
- That run was before the review of the pull request, so it did not cover the
  key of the walk (D2, last point).
  `case::files::a_folder_shown_at_two_places_of_the_case_is_judged_from_both`
  covers it, in both listing orders and with the push. It failed on the old
  key and passed with the new one on the development host (x86_64), and it
  runs on both legs with the others.
- The cost of the whole rule, and of the new key, is recorded above.

## Alternatives considered

- **Read the working trees on every call**: one mechanism for all links, and
  1.5 s per call (12.2 s on the first pass) where the whole rule takes about
  10 ms. Rejected.
- **Refuse every file with a second name**: costs nothing, and refuses a case
  for a name that lies outside every checkout. Rejected.
- **Compare only the files `git ls-files` lists**: leaves ignored files out
  (D3). Rejected.
- **Find mounts by the number a listing gives against the one `stat` gives**:
  needs no mount table, and misses a link to a bound folder and a case
  beneath one, where nothing is covered in a listing the rule reads.
  Rejected.
- **The resolved path as the key of the walk**: tells the two places of a
  folder apart as well, and costs a `realpath` per folder where the mount's
  id costs one `statx`. Rejected.
- **Links and hard links only**, with bind mounts as a known limit: half the
  diff. Every mount in the table above but the one of the whole checkout
  would still pass, and telling them costs 0.14 ms. Rejected (operator,
  2026-12-23).
- **`InsideWorkingTree` for these cases too**: its text says that the case
  lies in a checkout, which is wrong for a link in it. Rejected.
