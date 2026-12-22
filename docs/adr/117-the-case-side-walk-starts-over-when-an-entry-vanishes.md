# ADR-117: The case-side walk starts over when an entry vanishes

- Status: accepted (2026-12-22, on the churn probe below)
- Date: 2026-12-22

Amends ADR-113: D4 (what cannot be read on the case's side is refused)
and D1 (a folder a case link resolves to is judged by its ancestors too).

## Context

The case repository rule walks the case's git and common directories
and refuses the case when anything there cannot be read. A push into a
case repository over git's `gc.auto` starts a detached gc there, which
the build cannot switch off (ADR-113 M11), and a rule call that reads a
folder just as that gc removes it was refused as `GitDirUnreadable`: 13
of 362 calls and 13 of 2,529 in the 20 s after such a push (review of
PR #411). It fails closed, but it refuses a legitimate case. #417
proposed to take such an entry as gone, as ADR-113 D4 does on this
repository's side.

That would be wrong on the case's side, for two reasons:

- R1. **A push writes through a dangling link.** A case reflog
  `logs/refs/heads/boneli/case-c1-base` linked to a file this repository
  does not have yet gives `ENOENT` when it is resolved, exactly as a
  removed entry does. A push to that case created the file in this
  repository's git directory (git 2.56.1, `core.logAllRefUpdates` set to
  `always`; `case_repository_dangling_link_into_this_repository_is_refused`
  repeats it). Taken as gone, the case would pass.
- R2. **A rename looks like a removal.** A folder renamed between its
  parent's listing and its own read gives `ENOENT` under the old name.
  Taken as gone, the folder is never read under its new one, a link into
  this repository beneath it included
  (`case_repository_renamed_while_walked_is_still_judged`).

Neither reason holds for this repository's side. Nothing writes through
this repository's own dangling links during a push to a case, and what
hides there is judged by the case's resolved paths too (ADR-113 D4). So
that side keeps its rule, and the two sides differ.

## Decision

### D1. The case is judged again, whole, from its roots

When a step of the case-side walk fails with `ENOENT`, everything that
walk recorded is dropped, this repository's git directories are read
again, and the case's git and common directories are walked again from
their roots, with fresh records and a fresh budget.
The steps are the `stat` of a root, the listing of a directory, the read
of a listed entry, the `stat` and the resolving of a link, the resolving
of `packed-refs` after its `lstat`, and the `stat` of a linked file.

So a case is accepted only after one complete strict walk with no error
in it, which is what the rule demanded before. Nothing carries over from
a failed walk: a directory it had recorded would count as seen and not be
listed again. A folder renamed under one walk is met under its new name
by the next.

What differs is the moment that is judged, which may be up to the bound
of D3 later. The rule was a check of one point in time before the push
already: whoever can change the case's layout while the rule runs can
change it after the rule too.

This repository can change in that time as well, with nobody meaning
harm: its other sessions make branches. The first version of this change
read this repository once, before the first walk, and accepted a case
`main` refuses (review run 1 of PR #426). This repository's `refs` or
`logs` is a link to a store outside its git directory, and the case has a
dangling link to `<store>/refs/heads/feature`. While the rule waited to
walk again, another session created the branch `feature/x`. The next walk
resolved the link to a folder that was not in the old listing, and whose
path is not beneath this repository's git directories, and the push that
followed wrote here. Two rules close it, and each closes what the other
leaves open:

- **This repository is read again for every walk**, the identities of
  its `packed-refs` included, so each attempt compares the two sides as
  one call did before. Only this sees a link made here between two walks
  to a store no earlier listing held, or a `packed-refs` written anew
  (`case_repository_is_judged_against_this_repository_as_it_is_now`).
- **A folder the case's links resolve to is judged by its ancestors
  too**, against every directory read here, as a linked file already
  was: before, only this repository's git directories themselves
  counted. Only this sees a folder made here after this repository was
  read and before the walk reaches it, a gap of milliseconds that `main`
  has too
  (`case_repository_link_into_a_folder_made_here_during_the_walk_is_refused`).

The layout above is refused by either
(`case_repository_link_into_a_folder_made_here_between_walks_is_refused`,
which also repeats that the push writes here).

### D2. Only `ENOENT`, and never taken as gone

Any other error refuses the case at once, as before: a folder the user
may not list (`EACCES`), a link loop (`ELOOP`), a folder that became a
file (`ENOTDIR`), a walk over its budget, a `refs` or `objects` missing
from the common directory, and a `git config` that fails (ADR-113 D6).
None of these is what a gc leaves behind, and waiting for them would
only delay the refusal.

`ENOENT` that stays is refused as well, as `GitDirUnreadable`: a link
that dangles on every walk (R1) and a git directory that is gone. A
common directory that is gone lacks its `refs`, so the second walk
refuses it at once.

### D3. At most 50 walks, 100 ms apart

`WALK_ATTEMPTS` is 50 and the pause after a walk that failed this way is
100 ms, so a case whose entries keep vanishing is refused after 49
pauses, 4.9 s, plus the 50 walks themselves.

The bound comes from a stand-in for the walk, written in Python and run
against the gc after a push into a bare case with 12,000 loose objects:
in 3 runs 5 to 9 of about 1,920 walks failed, and the longest unbroken
stretch of failures was 0.047 to 0.104 s. 4.9 s is about 47 times the
longest. The most walks one call needed in the probe below was 4.

The pause is what outlasts the gc, not the count: 50 walks with no pause
took 4.8 ms on a case where the walk meets the dangling link early
(measured by review run 1 of PR #426 on the case of 20,100 folders
below), less than the shortest stretch. A
test therefore asserts that the 49 pauses passed
(`case_repository_vanishing_for_good_stays_refused`). At a much lower
bound (2 walks with this pause) one stretch as long as the longest
measured one would already refuse a case, and the probe did need 4. At a
higher one only a refusal gets slower.

**The bound counts walks, not time.** What 50 walks cost on top of the
4.9 s depends on the size of both sides:

- A case of a few folders: milliseconds.
- A case of 20,100 folders with one dangling link in the folder listed
  last: refused after 42.7 s, where one clean call took 0.89 s (measured
  by review run 1 of PR #426, capped at 3 CPUs, on the first version,
  which read this repository once).
- A case just under the 100,000 folders of ADR-113 D5: about 80 to 190 s
  of walks (derived, not run: 50 times the 1.64 to 2.69 s of ADR-113 D5
  gives 82 to 135 s, the rate of the case above 188 s).
- This repository, read again for each walk (D1): 0.2 to 0.4 s in all for
  the 285 directories of ADR-113 D5, at the rate measured there (derived,
  not run). If its own git directories came near the 100,000, it would
  add as much as such a case does.

There is no deadline next to the count. A large case is the one that
needs the walks: its gc runs longer, and so does each walk that can meet
it. A deadline would give it the fewest attempts, and would make the
answer depend on how loaded the host is. Without one the rule still ends,
since both the walks and the folders of each are bounded, and it fails
closed. A repository whose gc keeps removing folders under all 50 walks
is refused, pushes nothing, and builds on the next run.

## Measurement

The churn probe, a temporary test that is not committed because it
depends on timing: a bare case repository on tmpfs with 12,000 loose
blobs, a push into it as `GitCli` pushes (clean environment,
command-scope `gc.auto=0` and `maintenance.auto=false`), then rule calls
in a loop for 20 s, a fresh case per round, all on one host (git 2.56.1,
Linux 7.3.6). `main` (292a4c67) and the first version of this change
(1015103d in PR #426, this repository read once) ran six rounds each, in
turn, at a load average of 2.1 to 3.2. The change as it is now, with
D1's two rules, ran four rounds later, at a load average of 4.4 to 7.8,
so its number of calls does not compare with the others. In every round
the gc took the loose objects from 12,000 to 0.

| | calls | refused | calls that walked again | most walks in a call |
|---|---|---|---|---|
| `main` | 27,529 | 68 (10 to 14 per round) | - | 1 |
| first version | 26,976 | 0 | 6 (1 per round) | 2 |
| this change | 6,617 | 0 | 5 (1 or 2 per round) | 4 |

Every refusal was `GitDirUnreadable`, and in each of these rounds on
`main` all of them fell within 0.04 to 0.11 s. So one pause of 100 ms is
about as long as that stretch, which is why one or two calls per round
walk again here where 10 to 14 are refused on `main`.

QA of PR #426 repeated it with a probe of its own on `main` (93ef1f3a)
and on the first version, six rounds each at a load average of 1.7 to
7.9: 78 of 9,137 calls refused on `main`, the refusals of one round up to
0.32 s apart, and 0 of 9,719 on the first version, with 6 calls that
walked again and 4 walks at most. How many walks a call needs depends on
the load; 4 is the most seen in these runs, not a maximum.

## Consequences

- A case built right after another case's push into the same repository
  is no longer refused because of that push's gc; ADR-113's known limit
  is closed up to the bound of D3.
- A dangling link anywhere in the case's git directories, a hook link to
  a script that does not exist included, is refused as before, but after
  50 walks instead of one: 4.9 s of pauses plus the walks, which add
  milliseconds in a small case and minutes near the bound of 100,000
  folders (D3).
- Every walk of a case reads this repository's git directories too, so a
  call that never walks again costs what it did before.
- The rule tells a test each step of the case-side walk just before its
  system call, and each pause (`repository_rule_watched`), so the tests
  change the case at an exact step, with no threads and no timing. It is
  test support code, like the rule itself.

Known limit, the same before and after, by reading and not run: a folder
moved while the rule walks may be read under neither name, with no error,
so no walk can tell. That is a name renamed while its parent is being
listed, which the listing may leave out (POSIX leaves this open for
`readdir`), and a folder moved from a parent not listed yet into one
already listed. Both need someone moving folders in the case's git
directories during the rule. In the same way, a link made in this
repository's git directories after they were read for a walk, to a store
not reached before, is not seen by that walk.

## Alternatives considered

- **Read this repository once**, before the first walk: saves the reads of
  D3's last point and accepts the case of D1. Rejected.
- **A deadline next to the count**: D3. Rejected.
- **Take a vanished entry as gone** (the issue's proposal, ADR-113 D4's
  rule for this repository's side): accepts R1 and R2. Rejected.
- **Take it as gone, but refuse a dangling link**: telling the two apart
  by an `lstat` closes R1 and leaves R2 open. Rejected.
- **Wait for the gc** (its `gc.pid`) **or switch it off in the push**:
  waiting copies git's own lock rules into the rule and misses every
  other process that removes a folder; switching it off changes the push
  path, which has been out of scope since #407. Not taken.
