# ADR-117: The case-side walk starts over when an entry vanishes

- Status: accepted (2026-12-22, on the churn probe below)
- Date: 2026-12-22

Amends ADR-113: D4 (what cannot be read on the case's side is refused).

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

### D1. The case's side is walked again, whole, from its roots

When a step of the case-side walk fails with `ENOENT`, everything that
walk recorded is dropped and the case's git and common directories are
walked again from their roots, with fresh records and a fresh budget.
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
change it after the rule too. This repository's side is read once,
before the first walk, so it may be older than the accepted walk by the
same time. A case link into a folder made here meanwhile is still
refused, since a link is also judged by its resolved path at the time of
the walk (ADR-113 D1).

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
pauses, 4.9 s, plus the walks themselves.

The bound comes from a stand-in for the walk, written in Python and run
against the gc after a push into a bare case with 12,000 loose objects:
in 3 runs 5 to 9 of about 1,920 walks failed, and the longest unbroken
stretch of failures was 0.047 to 0.104 s. 4.9 s is about 47 times the
longest. The probe below, on the rule itself, needed 2 walks at most.

At a much lower bound (2 walks with this pause) one stretch as long as
the longest measured one would already refuse a case. At a higher one
only a refusal gets slower: a link that stays dangling, which was refused
at once before, now takes about 5 s. A repository whose gc removes
folders without a break for longer than 4.9 s is still refused, pushes
nothing, and builds on the next run.

## Measurement

The churn probe, a temporary test that is not committed because it
depends on timing: a bare case repository on tmpfs with 12,000 loose blobs, a
push into it as `GitCli` pushes (clean environment, command-scope
`gc.auto=0` and `maintenance.auto=false`), then rule calls in a loop for
20 s. Six rounds each on `main` (292a4c67) and on this change, in turn on
one host (git 2.56.1, Linux 7.3.6, load average 2.1 to 3.2), a fresh case
per round. In every round the gc took the loose objects from 12,000 to 0.

| | calls | refused | calls that walked again | most walks in a call |
|---|---|---|---|---|
| `main` | 27,529 | 68 (10 to 14 per round) | - | 1 |
| this change | 26,976 | 0 | 6 (1 per round) | 2 |

Every refusal was `GitDirUnreadable`, and in each round on `main` all of
them fell within 0.04 to 0.11 s. So one pause of 100 ms is about as long
as that stretch, which is why one call per round walks again here where
10 to 14 are refused on `main`.

## Consequences

- A case built right after another case's push into the same repository
  is no longer refused because of that push's gc; ADR-113's known limit
  is closed up to the bound of D3.
- A dangling link anywhere in the case's git directories, a hook link to
  a script that does not exist included, is refused as before, after
  about 5 s instead of at once.
- The rule tells a test each step of the case-side walk just before its
  system call (`repository_rule_watched`), so the tests change the case
  at an exact step, with no threads and no timing. It is test support
  code, like the rule itself.

Known limit, the same before and after: a name renamed while its parent
is being listed may be left out of the listing with no error (POSIX
leaves this open for `readdir`), so no walk can tell.

## Alternatives considered

- **Take a vanished entry as gone** (the issue's proposal, ADR-113 D4's
  rule for this repository's side): accepts R1 and R2. Rejected.
- **Take it as gone, but refuse a dangling link**: telling the two apart
  by an `lstat` closes R1 and leaves R2 open. Rejected.
- **Wait for the gc** (its `gc.pid`) **or switch it off in the push**:
  waiting copies git's own lock rules into the rule and misses every
  other process that removes a folder; switching it off changes the push
  path, which has been out of scope since #407. Not taken.
