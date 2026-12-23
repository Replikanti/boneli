# ADR-120: A case repository shares no file with this repository's git directories

- Status: accepted (2026-12-23, on the host tests, the churn and the cost below)
- Date: 2026-12-22

Amends ADR-113: D1 and D3 (a plain file in the case's git directories is
not followed), and adds a step to the walk of ADR-117 D1.

## Context

The case repository rule keeps a benchmark case's branches out of this
repository: a build pushes them into the case's own `file://` repository,
and the rule refuses one whose git directories share a write path with
this repository's (ADR-113). It compares directories by device and inode
and judges where links lead. A plain file it does not look at. So a file
of the case's git directories that *is* a file of this repository's git
directories, by a hard link or a bind mount of that one file, passes;
ADR-113 names this a known limit, and #418 closes it. "A file of this
repository" below means a file in its git directories. Its working trees
are not compared; the known limits say what that leaves. Which checkout is
"this repository" for the installed program is ADR-119 D3's: the one the
program was built from.

Measured during planning with git 2.56.1, on a repository with loose and
packed refs, reflogs, a commit-graph, a multi-pack-index and server info,
and a full hard-link copy of it (`cp -al`) as the case: one operation on
the case, then the SHA-256 of every file of the original compared.

| Operation on the case | Files of this repository that changed |
|---|---|
| push that creates a branch, no reflog of that name | none |
| push that creates a branch whose reflog file is left over | that reflog |
| push to an existing branch | its reflog, and `logs/HEAD` when `HEAD` names it |
| push that deletes a branch, `gc`, `gc --prune=now`, `pack-refs --all`, `update-server-info -f`, `reflog expire --all`, `commit-graph write --split`, `maintenance run`, `git config` | none (git writes a new file and renames it, which breaks the link) |
| `git commit`, `git fetch` run by hand in the case | `COMMIT_EDITMSG` and reflogs; `FETCH_HEAD` |

- M1. **In these runs a push wrote through a shared file only at a
  reflog**: the line it appends carries the case's commit ids. `gc.log`,
  which a failing detached gc writes, was not exercised.
- M2. A bind mount of a single file: a bound reflog takes the push's line;
  a push to a bound loose ref fails (`couldn't set`); `pack-refs` on a
  bound `packed-refs`, and `git config` on a bound `config`, fail with
  `Device or resource busy`; a bound `info/refs` stays unchanged. So git
  2.56.1 does not leak through a bound loose ref or `info/refs`. They are
  refused by D1's principle, not because a leak was seen.
- M3. A case reflog that is a hard link of this repository's
  `objects/info/packs` (mode 0644) took the push's line. Linked to a pack
  (mode 0444), git failed with `Permission denied`.
- M4. A linked worktree as the case, whose own git directory holds a folder
  `objects/l` made by hand, and whose common directory's
  `logs/refs/heads` is a link to that folder: git resolves both
  directories, and a push appends to the reflog in `objects/l`.

Layouts that share files by hard link, counted during planning:

| Layout | Files shared outside the case's `objects/` | Under D1 and D2 |
|---|---|---|
| `git clone` of this repository: default, `--bare`, `--mirror`, `--shared`, `--reference` (with and without `--dissociate`), `--no-hardlinks`, `file://`, `--template=<dir>` with a template without links | 0 | passes |
| the default clone's `objects/` | 9 files beneath it, `objects/info/packs` and the commit-graph files among them | passes |
| `hardlink` (util-linux 2.41.6), default options | 0 | passes |
| `hardlink -t` or `-c` over two unrelated repositories | 19 (`hooks/*.sample`, `description`, `info/exclude`, `HEAD`, `config`, `COMMIT_EDITMSG`) | refused |
| `cp -al` of this repository | 34 | refused |

A template with links is another case. With `init.templateDir` (or
`--template`) holding `hooks/pre-commit` as a link to one script, git
copies the link as a link, so this repository, a clone of it and an
unrelated `git init --bare` all lead to the same file (git 2.56.1, the
same device and inode in each; found by review run 1 of PR #433). D1 says
what the rule does with it.

48 local clones on the dev host had no hard-linked file outside
`objects/`.

"Passes" is the answer of `repository_rule`. `boneli case build` asks a
second question after it, whether the repository has one of this project's
root commits, and refuses every clone of this project by that (ADR-119
D3, merged while this change was in review).

## Decision

### D1. Files are compared by identity too

The walk of ADR-113 already lists every directory of both sides. It now
also takes the device and inode of every file it lists, and of the file a
link leads to, and a case with a file of this repository's is refused as
`SharesFile` ("a file in its git directories is also this repository's").
Every file counts, not only the reflogs M1 found: a list of names that git
writes in place is the shape ADR-113 had to extend three times (`logs`,
`reftable`, `info`), and the next git may write another file in place.

- **By a `stat` of each file's path.** A listing gives an inode number for
  free, but on a bind mount it is the covered file's, so that file would
  not be seen. The number of links says nothing either: a bound file has
  one.
- **A rule of its own.** Overlaps of directories, links and `packed-refs`
  stay `ThisRepository` and are judged first. A `hardlink -c` over two
  unrelated repositories is refused as well, and "this repository's git
  directory" would name the wrong thing there.
- **`hardlink`-deduplicated repositories are refused, with no list of
  exceptions** (operator, 2026-12-22), although a push writes none of the
  19 files they share. One `cp -a` of the case repository gives it files
  of its own (checked: 0 shared afterwards), and it fails closed before
  any push.
- **So is a file outside both repositories that a link on each side leads
  to**, a hook or an `info/exclude` from a shared template. The rule before
  this change accepted that (by reading). It stays refused, although a push writes no hook: the same layout
  with a reflog is a leak, since a push appends through the case's link to
  the file this repository's reflog is
  (`case_repository_linked_to_a_file_this_one_links_to_is_refused`
  measures it), and telling the two apart takes a list of names again.
  `cp -a` does not help here, because it keeps links. The link in the case
  is replaced by a copy of its target:
  `cp --remove-destination "$(readlink -f <link>)" <link>` (checked with
  GNU coreutils 9.10: a file of its own, the target unchanged).

### D2. On the case's side the object store is left out, and only that

- **This repository's side: every file**, `objects/` included, by M3. A
  case reflog that is a hard link of `objects/info/packs` leaks as any
  other.
- **The case's side: every file but those beneath `objects/` of its common
  directory.** A default local `git clone` hard-links them, `objects/`'s
  own metadata among them, and in the table above no push and no
  maintenance command wrote one of them in place. Compared, every plain
  local clone of this repository would be refused as `SharesFile`.
  `boneli case build` refuses such a clone anyway, for its root commit
  (ADR-119 D3), but that is a question of its own, and the rule does not
  rely on it.
- **Only the common directory's.** That folder is git's object store. A
  folder named `objects` in a linked worktree's own git directory is not,
  and holds whatever its maker put there (M4).
- **Read last.** A link elsewhere in the case may lead to a folder beneath
  `objects/` (`logs/refs/heads` to `objects/l`), and git appends to the
  reflogs there. The walk records each folder once, so it puts `objects`
  aside until everything else is read: by then every folder a link names
  has been read with its files, whatever order the file system lists in.
  The common directory is the last of the case's two.

A file that a link beneath `objects/` leads to is judged by its path, as
before (ADR-113 D3), not by its identity.

### D3. A file that vanished

**On the case's side it starts the walk over**, as ADR-117 D1 does for a
folder: a file renamed between its listing and its `lstat` keeps its inode
under a new name, and taken as gone, the case would be accepted with the
file unread (`case_repository_file_renamed_while_walked_is_still_judged`).
Any other error refuses at once as `GitDirUnreadable`: a folder that can
be listed but not searched hides which files it holds. The files of the
case's `objects/` are not read, so the thousands of objects a gc removes
start no walk over.

**On this repository's side it is taken as gone**, as ADR-113 D4 does for
a folder. The other sessions of this repository create and remove refs all
the time, and a strict read here would refuse cases for it. The argument
of the rename does hold here too, and is left as a known limit: `git
branch -m` moves a reflog with its inode, and no path gives a hard link
away. Measured during planning with branches renamed back and forth
without a pause, a tolerant walk missed the reflog's inode in 287 of
10,882 walks on btrfs and 981 of 15,965 on tmpfs. Starting over would not
close it: of as many strict walks run in turn with them, 110 and 833 met
no `ENOENT` at all and missed it as well, since the file had moved into a
folder already listed. It takes a link made by hand and a branch renamed
here in the same milliseconds, and what crosses is a line in a local
reflog.

This repository's files are read again for every walk, as its directories
are (ADR-117 D1).

### D4. The bounds of ADR-113 and ADR-117 stay

`MAX_WALKED_DIRS` (100,000) stays the hang bound, and files get no bound
of their own. They do cost: an attempt takes about 1.7 times the CPU time
it took without them on this repository, and 2.7 times near the bound (see
Cost). `MAX_WALKED_DIRS` does not bound them: a linked folder of 300,000
files counts as one directory, and a call with it took 2.8 s against 0.39 s
before this change (measured by QA of PR #433). A bound on files would cut
such a walk short, at the price of a second limit that a large legitimate
repository can meet. It is left out because such a folder needs a link made
by hand, and the walk still ends with the files that are there: it is slow,
and accepts nothing it should refuse. `WALK_ATTEMPTS` (50)
and the pause of 100 ms stay as ADR-117 D3 derived them: with file reads
no call of the churn below took more than 4 walks.

## Measurement

**Vanishing files, during planning**, before #417 was merged: a standalone
copy of the walk with ADR-117's restart and pauses, not the rule itself,
one round each.

| Churn in the case | Single strict walks that failed | Longest failing stretch | With the restart |
|---|---|---|---|
| 20 files created and removed without a pause, tmpfs | 63,328 of 231,787 (27 %), all on a file | 0.001 s | 765 calls, 248 started over, at most 8 walks, 0 refused |
| the same, btrfs | 13 of 81,287, all on a file | 0.001 s | 507,515 calls, 152 started over, at most 3 walks, 0 refused |
| the push's own gc, 12,000 loose objects, 100 loose refs with reflogs, btrfs | directories only: 64 of 42,603; with files: 74 of 38,474, none on a file | 0.094 s; 0.075 s | 39,542 calls, 1 started over, 3 walks, 0 refused |
| the same with 5,000 loose refs with reflogs | directories only: 4 of 903; with files: 4 of 793, none on a file | 0.183 s; 0.144 s | 769 calls, 1 started over, 2 walks, 0 refused |

**On the rule itself** (2026-12-23, optimized build, git 2.56.1, Linux
7.3.6, the cases on tmpfs, this repository's own checkout as the other
side): the probe of ADR-117 ("Measurement"), a bare case with 12,000 loose
blobs, one push into it as `GitCli` pushes, then calls of the rule for 20 s
while the gc that push started runs; a fresh case per round. In every round
the gc had packed all loose objects by the end. Load average 1 to 12 in the
first row, 13 to 20 in the other two.

| Churn in the case | Rounds | Calls | Refused | Calls that started over | Most walks in a call |
|---|---|---|---|---|---|
| the push's own gc | 18 | 2,807 | 0 | 18, one per round | 4 |
| the same with 5,000 loose refs with reflogs | 2 | 152 | 0 | 2, one per round | 3 |
| 20 files created and removed without a pause, 60 s | 1 | 252 | 0 | 40 | 4 |

So the most is 4 of 50 walks, as in ADR-117's own probe. More than 25
would have meant that the bound of ADR-117 D3 has to be thought over.

### Cost

**During planning**, the standalone copy of the walk, optimized, warm
cache, btrfs, 200 calls per run, median over 4 runs, on a host that was not
idle. This repository then had 313 directories and about 2,200 files, 148
of them outside `objects/`.

| Walk | Median |
|---|---|
| directories only (before this change) | 2.0 to 4.7 ms |
| plus the files outside `objects/` (the case's side, per walk) | 2.1 to 2.8 ms |
| plus every file (this repository's side, per walk) | 4.1 to 6.2 ms |

The first two rows overlap, so the case's side costs no more than the
noise of that host. Derived from the table, not run: one attempt reads
both sides, about 6 to 9 ms; 50 attempts on a small case are 0.3 to 0.45 s
beside the 4.9 s of pauses.

At the bound of 100,000 directories, a link into a tree with 728,684
files, measured the same way: 1.1 to 2.0 s without files, 2.4 to 2.9 s
with them, and 13.0 s on the first pass with a cold cache. Over the bound
the case is refused at once. A case just under it with a link that stays
dangling takes 50 such walks: 120 to 145 s against 55 to 100 s without
files (derived), plus the pauses; ADR-117 D3 accepts minutes there.

**On the rule's own functions** (2026-12-23, `release` profile, warm cache,
btrfs). The figures are CPU time of the calling thread: the probe ran under
a CPU quota shared with other work, which froze it for 64 to 76 ms in many
walks, so its wall time says more about the quota than about the rule. Each
figure is the median of 5 run medians, with their range; 200 calls per run,
100 for the whole call. Load average 1 to 14. This repository had 324
directories and 2,176 files, 144 of them outside `objects/`; the case, a
bare clone of it, 265 directories and 19 files outside `objects/`.

| What | Before this change | With it |
|---|---|---|
| walk of this repository, directories only | 6.0 ms (6.0 to 6.8) | |
| the same with the files outside `objects/` | | 7.0 ms (6.9 to 7.2) |
| the same with every file | | 13.1 ms (12.9 to 13.6) |
| one attempt, both sides | 11.0 ms (9.9 to 11.9) | 18.6 ms (16.9 to 19.8) |
| `repository_rule`, without the git processes it starts | 10.0 ms (9.2 to 11.0) | 17.0 ms (16.4 to 17.6) |

That is about twice the planning figures, and the change adds 7 to 8 ms per
call, nearly all of it for this repository's own files. Near the bound, a
case with a link into a tree of 99,310 directories and 693,018 files (one
run of 7 calls): 1.6 s of CPU time before, 4.3 s with files; in wall time,
under the quota, 4.1 and 10.4 s. Derived, not run: 50 attempts take 0.9 s
of CPU time on a small case, and about 3.5 minutes just under the bound
when a link stays dangling, plus the pauses. In wall time that worst case
is more than the planning estimate above. It is still minutes, which
ADR-117 D3 accepts.

## Consequences

- A hard link or a bind mount of a single file of this repository's git
  directories in a case's git directories, a reflog above all, refuses the
  case. That is the known limit of ADR-113, closed for files of the git
  directories, up to the limits below; files of the working trees stay
  open.
- Clones of this repository pass the rule as before, default (hard-linked)
  `objects/` included, unless a template gave both sides a link to the
  same file. `case build` then refuses them as clones of this project
  (ADR-119 D3).
- A case repository deduplicated against this checkout with `hardlink -c`
  or `-t` is refused although nothing would leak; `docs/cases.md` gives
  the remedy.
- Every case costs one `lstat` per file outside its `objects/` and one per
  file of this repository, for each walk (see Cost).
- A folder that can be listed but not searched refuses the case once it
  holds a file, where it did so before only for a folder or link in it.
  This holds in the case's git directories outside its `objects/`, whose
  files are not read, and anywhere in this repository's.
- The host tests of the bind mounts run in `oci-acceptance`, which is no
  required check.

Known limits:

- **This repository's working trees are not compared**, neither files nor
  folders. A case
  reflog that is a hard link of a file in this checkout passes, and the
  push appends its line to that file (the push measured by review run 1 of
  PR #433, that the rule accepts the case by reading). A bind mount of
  such a file passes in the same way (by reading). So does a symbolic link
  to one, before this change as after it (by reading): a link's target is
  judged by whether it lies in the git directories or is a file of theirs.
  A linked folder has the same gap: with the case's `logs/refs/heads` a
  link to a folder of this checkout, the push created
  `boneli/case-c1-base` in that folder (run by review run 2 of PR #433),
  and the rule accepts the case, before this change as after it (by
  reading), because the folder is neither one of the git directories'
  nor beneath one. #445 is the follow-up for all of these. Each needs a
  link or mount made by hand. What lands in the checkout is a changed file, which `git status` shows when it is
  tracked, or a new one, which it shows as untracked unless ignored.
  ADR-127 closes this limit.
- **A program whose build checkout is gone compares nothing.** ADR-119 D3
  gives a released binary no "this repository" to read, so neither this
  comparison nor ADR-113's has anything to compare with (by reading). A
  case with a file of another checkout's git directories is not refused
  for it, also when that checkout is a clone of this project; a case that
  is itself a clone of this project still is.
- A template with links refuses every case made with it when this
  repository was made with it too (D1), until the links in the case are
  replaced by copies.
- A file of this repository renamed while it is read (D3).
- Reasoned, not observed: this repository is read before the case, so on a
  file system that gives a freed inode number out again, a file removed
  here in between (a `.lock`) can lend its number to one the case's own gc
  makes, and a case that shares nothing is refused. It fails closed, and
  directories had the same window before.
- A file made here after this repository was read for the last walk and
  linked into the case during that walk; ADR-117 states the same for a
  link.
- A file of the case moved, while the rule walks, from a folder not listed
  yet into one already listed is read under neither name, with no error;
  ADR-117 states the same for a folder.
- By reading, not run: the objects of a nested repository beneath the
  case's `modules/` count as files outside `objects/`. They refuse a case
  only when they are hard links of this repository's.

## Accepted on

- The host tests `case::files::a_bind_mounted_single_file_is_refused` and
  `case::files::vanishing_files_of_this_repository_refuse_no_case` passed
  on both `acceptance` legs (run 51298135405).
- The churn on the rule itself refused no case, with some calls started
  over and at most 25 walks in one: 0 refused, 4 walks.
- The cost of the rule's own functions is recorded above.

## Alternatives considered

- **Compare only what git writes in place** (`logs/`): the least refusals
  with git 2.56.1, and a list of names again, which ADR-113 had to extend
  three times. It also misses a bound loose ref and `info/refs`, which
  #418 asks for. Rejected.
- **Leave `objects/` out on both sides** (the issue's proposal): misses
  M3. Rejected.
- **Leave out any folder named `objects` in the case's git directories**:
  misses M4. Rejected.
- **Look only at files with more than one link**: saves nothing, since the
  number of links takes the same `lstat`, and misses every bind mount.
  Rejected.
- **An exemption list for the files `hardlink -c` shares** (`hooks/`,
  `description`, `config`): a list again, to save the operator one
  `cp -a`. Rejected (operator, 2026-12-22).
- **Start the walk over on this repository's side too**: measured not to
  close the rename (D3). Rejected.
