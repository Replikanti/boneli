# Benchmark cases: the directory format

The benchmark (ARCHITECTURE "Benchmark", ADR-100) runs the debugger over
cases. This document is the format of a case set on disk, as the `Cases`
port's file adapter, `boneli-cases-toml`, reads it (ADR-100, D5). Real
cases live in a private repository; this one holds only the format and
the synthetic example below.

## Layout

A case set is one directory, its root. Every entry of the root whose name
does not start with `.` is a case: a directory named by the case's id.
Entries starting with `.` (a `.git` of a checkout, hidden files) are
skipped and never read. Anything else in the root, a file or a name that
is no case id, is refused when the set is listed. A directory named by a
case id is listed whatever it holds; a case missing from it is refused
when that case is read (an empty one: `case.toml` missing).

```
<root>/
  case-0001/
    case.toml          the description, written by the author
    ticket.md          the ticket's body
    oracle/<file>      the oracle test, named by [oracle] file
    fix.diff           the original fix (a real case), or
    injection.diff     the injection (an injected case), never both
    <file>             the replica configuration, named by [replica] file
    built.toml         the build record, written only by the program
```

Other files in a case directory are not read and do not count for the
stamp below. The program never writes `case.toml`, so its comments stay.

### The root

`TomlCases::open` refuses, as a storage error with the key `root`, a root
that is relative or has a `.` or `..` component, a missing root (it is
never created), a root that is a symbolic link, a resolved root or
ancestor that breaks the store roots' ancestor rule (a directory owned by
root or the caller, not writable by its group or others unless sticky,
ADR-021 D2), a root not owned by the caller or with any group or other
permission bit, and a root replaced by another directory between these
checks and its open. The root may hold at most 10,000 entries, hidden
ones included.

### Files

Every file is opened beneath its case directory without following a
link, and read only when it is a regular file. A symbolic link in its
place, a directory, a FIFO, a socket or a device is refused, naming the
file's key; so is a path through a link or across a mount point. A FIFO
or a device is never opened for reading. Each file has a cap, and one
byte more is refused, naming its key:

| File | Key in a refusal | Cap (bytes) | Why |
|------|------------------|-------------|-----|
| `case.toml` | `case.toml` | 131,072 | the base commit's message, at most 65,536 bytes (the Git port's bound), plus 65,536 for the rest; a description whose lists are longer still (1,000 spans with long paths) is refused, never cut |
| `ticket.md` | `ticket.md` | 65,536 | `MAX_BODY`, the ticket body's bound (ADR-100, D3); UTF-8 |
| `oracle/<file>` | `oracle.file` | 42,000 | a chosen bound on the leakage scan's cost, which compares every text with each oracle line; the patch policy's number of changed bytes (ADR-013). `BuildCase` holds the fix and the oracle together to that policy's three size limits, as a debugger's fix and its test are judged together, so an oracle at the cap leaves no room for the fix. Trim an upstream test file to the tests the case needs |
| `fix.diff`, `injection.diff` | the file's name | 1,048,576 | 42,000 changed bytes, 25 file headers of 400 bytes and 6 context lines of 160 bytes for each of 1,000 changed lines, 1,012,000 in all, rounded up |
| the replica configuration | `replica.file` | 262,144 | the replica format's own cap |
| `built.toml` | `built.toml` | 16,384 | 8 times the longest record the program writes (under 2,048) |

A diff whose context lines are longer is regenerated with less context
(`git diff -U1`). The diffs are the Git adapter's format, `git diff
--binary --full-index --no-renames` from the source commit's tree;
`BuildCase` (part 4) applies them and holds the fix to the patch policy.

## `case.toml`

| Key | Type | Rule |
|-----|------|------|
| `format` | integer | `1` |
| `id` | string | the case id: 1 to 64 bytes of `[a-z0-9-]` that start and end with `[a-z0-9]`, equal to the directory's name |
| `set` | string | `a`, `b` or `c` |
| `category` | string | `code`, `data`, `configuration` or `runtime` |
| `kind` | string | `real` or `injected` |
| `[ticket] source` | string | `github`, `gitlab`, `jira` or `sentry` |
| `[ticket] title` | string | not blank, at most 256 bytes |
| `[base] repository` | string | not blank: the case repository the source commit is fetched from |
| `[base] upstream` | string | the upstream repository's name as a ticket writes it, exactly `owner/name`: each of ASCII letters, digits, `-`, `_` and `.` and 1 to 255 bytes; the owner neither starts nor ends with `.` (a GitLab group, a Gitea or Forgejo owner may hold one inside, `acme.labs/widgets`) and holds none of the forge hosts the `forge-host` rule knows, in any ASCII case, at its start, in its middle or at its end (`github.com/widgets`, `github.com.example/widgets`, `acme.github.com.example/widgets` and `acme.github.io/widgets` are refused: a host written where the owner goes, or a name that cannot be told from one; `forge-host` refuses a ticket that names such an owner anyway); the name not `.` or `..` and not ending in `.git` (in any ASCII case); no scheme, no slash at either end (`acme/widgets`, not `https://github.com/acme/widgets` or `acme/widgets.git`). For a forge whose paths have more levels (`group/subgroup/widgets`) write the last two components (`subgroup/widgets`). A self-hosted forge's host written as the owner (`git.example.org/widgets`) is not refused, and then the canary is that text, so a ticket naming the real `owner/name` is not caught by it: write the owner. A real case must have it, an injected one may. A hidden value: the visible text must not hold it, in any ASCII case, whether or not `[leakage] canaries` lists it; a refusal names `base.upstream` and never shows the value |
| `[base] commit` | string | the source commit's id |
| `[base] name`, `email`, `message` | strings | the base commit's author and message; `BuildCase` holds them to the Git port's commit rules |
| `[replica] file` | string | one file name in the case directory: 1 to 255 bytes, no `/`, not starting with `.`, none of `case.toml`, `ticket.md`, `fix.diff`, `injection.diff`, `built.toml`, `oracle`, `probes` |
| `[oracle] path` | string | where `BuildCase` adds the oracle: the citation path rule, printable ASCII only, no component that starts or ends with a space or holds two spaces in a row |
| `[oracle] file` | string | the oracle's name in `oracle/`: 1 to 255 bytes, no `/`, not starting with `.` |
| `fix_commits` | array of strings | a real case only: at least one commit id (40 or 64 lowercase hex digits) |
| `fixed_on` | string | a real case only: the day the fix landed, `YYYY-MM-DD` |
| `[[truth]] path`, `lines`, `label` | string, `[start, end]`, string | the root cause's spans: the citation path rule, `1 <= start <= end` (integers up to 4,294,967,295), a label that is not blank; at most 1,000 spans and 25 distinct paths (the patch policy's line and file limits) |
| `[leakage] canaries` | array of strings | texts the visible text must not hold (ADR-100, D4): not blank, printable ASCII, no space at either end; `[base] upstream` is one too, without being listed |
| `[[leakage.allow]] class`, `text` | strings | an acknowledged finding (ADR-100, D3): a class that can be acknowledged (`host-like`, `encoded`, `hex-run`, `fix-line` or `oracle-name`) and a text that is not empty |
| `[[probe]] model`, `probed_on`, `paths`, `hit` | string, date, array of strings, boolean | a probe record (ADR-100, D8, part 5): a model that is not blank, every path under the citation path rule (after a leading `https://` or `http://`, or else one leading `./` or `/`); `hit` must be what the guess rule gives for `paths` against the current truth (ADR-115, D2 and D3), so a record with no paths is a miss, and a miss whose paths the rule refuses is refused as `probe[i].paths` |

`[leakage]`, `[[truth]]`, `[[leakage.allow]]` and `[[probe]]` may be
absent. The leak class names are `character`, `url`, `forge-host`,
`host-like`, `reference`, `encoded`, `hidden-markup`, `hex-run`,
`known-commit`, `fix-line`, `oracle-path`, `oracle-name` and `canary`;
which of them can be acknowledged is ADR-100 D3's.

**Ids.** An id must name nothing of the bug, its set, its category or its
kind: `case-0042`, never a name of the fault, its file or that the bug
was injected. The ticket's key the debugger sees is not the id but
`CASE-<n>`, the case's position in the round (ADR-100, D2), and no
request an agent receives holds the id; the id still reaches the root
that opens the case's rig and names the case repository's branches, so
the rule stays, and nothing checks what an id says.

### Refusals

A refusal names the case and the key, never a value: no fix line, listed
canary, oracle path or file name, truth path or label is part of an
error, since an error may reach a log. A list entry is named by its index
from 0 (`truth[1].lines`, `leakage.canaries[1]`), a key of a table by its
dotted name (`ticket.title`). A name you chose that an error does carry,
an unknown key or an entry of the root that is no case id, is shown as it
is when it is at most 16 bytes of ASCII letters, digits, `-` and `_`;
any other is shown in quotes with every byte outside printable ASCII,
both quote marks (`"` and `'`) and a backslash escaped (`"a\nb"`, `"\x1b[2J"`), and cut after 16
bytes with its length (`"abcdefghijklmnop"... (17 bytes)`), so an error
never carries a line break or an escape sequence of yours. A case id is
shown whole in every error, up to its 64 bytes: it holds only `a` to
`z`, `0` to `9` and `-`. The checks run
in this order, and the first that fails is the error:

1. the case directory: a missing one is an unknown id, anything but a
   directory is refused (`directory`);
2. `case.toml`: present, its size, the TOML syntax (a syntax error,
   a key defined twice among them, names the file, the line and the
   column, not the key), the top-level keys (an unknown key is named),
   `format`, then every key's presence and type in the order of the table
   above, each table's unknown keys before its values, and each of the
   two file names' rules right after its key;
3. `ticket.md`: present, its size, UTF-8;
4. the rules, in the order `CaseText::assemble` documents: `id` and that
   it equals the directory's name, `set`, `category`, `kind`,
   `ticket.source`, the title and the body, `base.repository`,
   `base.upstream` present for a real case, `base.commit`, the fix keys
   for the kind, `truth`'s two caps, each span, each allowance, each probe
   record (its date, model and paths, then its `hit` against the truth
   and `base.upstream`), then the hidden part's rules (`fix_commits` not empty,
   `oracle.path`, each listed canary, then `base.upstream` under the
   canaries' rules);
5. the change files: the one the kind does not have must be absent, in
   any form, and is named first, then the one it has must be present;
   then its node and size;
6. the oracle file, then the replica configuration;
7. `built.toml` (below).

## The stamp and `built.toml`

The stamp of a case is `sha256:` and the SHA-256, in lowercase hex, of
`boneli-case-stamp-1` and a NUL, followed for each of `case.toml`,
`ticket.md`, `oracle/<file>`, the change file and the replica
configuration, in that order, by its path in the case directory, a NUL,
its length as 8 bytes little-endian and its bytes. An edit of any of the
five files, a renamed oracle or replica file, and a byte moved from one
file to the next all give another stamp; other files in the directory do
not.

`write_built` checks, in order: the case exists; it reads as above; it
has no `built.toml`; the stamp it is given is the case's current one.
Then it writes the record to a temporary file in the case directory
(`.built.toml.tmp-` and 32 random hex digits, a name no read opens),
created only where no file of that name exists, syncs it, links it to
`built.toml`, which fails when that name exists, so of two writers one
links and the other gets "already built". Every writer tries to remove
its own temporary file; only the one that linked, once that removal
succeeded, syncs the directory, so a crash before that sync leaves no
`built.toml` or a whole one, and perhaps a temporary file back. A
temporary file a crashed writer left
behind stays where it is: no read opens it and no write opens, removes
or is stopped by it, since a writer that meets a taken name draws
another (at most 4 names, then a storage error). Remove such a file by
hand. A record whose `source` is not the case's current stamp makes
the case stale: `read` refuses it, and so does `write_built`; the author
removes `built.toml` and the case's two branches (below) and the case is
built again.

```toml
# Written by write_built (ADR-100, D5); never edited by hand.
format = 1
source = "sha256:<the stamp's 64 hex digits>"
base = "<the base commit>"
fixed = "<the base plus the original fix>"
reproduction = "failed-on-assertion"

[[fix_gate]]
reproduction_test = "passed"
reproduction_test_unchanged = "passed"
previously_green_tests = "passed"
lint = { status = "passed", places = 1 }
typecheck = { status = "not-configured", reason = "not-declared" }

[[fix_gate]]
# the second gate, the same keys
```

Exactly two `[[fix_gate]]` entries. Test statuses are `passed`,
`failed-on-assertion`, `failed-to-build`, `errored`, `timed-out`,
`unknown`; check statuses `passed`, `failed`, `not-configured`,
`unknown`. A code check is an inline table: `status = "passed"` with
`places`; `"failed"` with `failure = "findings"`, or with
`failure = "switched-off"`, `missed` and `basis` (`exit`, `named`); `"unknown"` with `cause`
(`outcomes`, `probe-broken`, `too-many-dropped`, `dropped-unplantable`);
`"not-configured"` with `reason` (`not-declared`, `not-probed`,
`no-place`, `unprobeable` with `files`, `not-read` with `places` and
`missed`, `setup-changed-place` with `places`, `too-many-places` with
`places` and `probed`). Counts are integers from 1 to 4,294,967,295,
`missed` at most `places` and `probed` fewer. Unknown keys, a wrong
`format` and every other break are refused as `built.<key>`.

## Records the program writes: `probes/`

Next to the author's `[[probe]]` entries, the contamination probe
(`ProbeCases`, ADR-115) writes one record per model it probed a case
with, through `write_probe`, as `probes/<name>.toml` in the case
directory. `<name>` is the SHA-256 of the model's bytes in 64 lowercase
hex digits, so every model, whatever its characters, has one safe name.

```toml
# Written by write_probe (ADR-115, D3); never edited by hand.
format = 1
model = "<the exact model id>"
probed_on = "2027-04-01"
paths = ["lib/sum.js", "lib/cart.js"]
hit = true
```

Exactly these keys. `model` is not blank, at most 128 bytes and holds no
control character; `paths` are the model's guess as it gave it, 1 to 5
paths of at most 4,095 bytes under the citation path rule; `hit` is
whether one of them names a truth path, as written, in a written form
ADR-115 D2 reads (quoted, with a line reference, `./`, a diff side or
header, a forge URL, the case's `owner/name` in front) or holding it
with no ASCII path character next to it, one such prefix in front aside
(ADR-129); a held one is a hit when it is the first path of its entry,
whatever follows it (ADR-126), and otherwise only when the paths name at
most 5 in all, each entry counted by its runs of path characters that
hold a `/` or a `.` (a word or a line number beside a path is none) and
the truth path as one (one without either, like `Makefile`, not when only
a character of another script makes it held). More than 5 such runs in all, with the truth path
named by no entry and first in none, are refused like a list of 6 paths.
A hit keeps the paths a record can hold, a refused one as the truth path
it names (ADR-115 D2).
Records are outside the stamp: a probe leaves the build record and the
case's calibrations as they were, and so does removing a record.

A read judges every record again against the current truth: a record
whose `hit` its paths no longer give (the truth was edited and the case
built again) makes the read fail, naming `probes.hit`, or `probes.paths`
when the guess rule now refuses the paths, as it does a list of more
than 5 in one entry that no longer opens with a truth path; remove the
file and probe again. A read also refuses, naming `probes`, a `probes`
that is a link, a file or a mount, a name that is neither a record's nor starts
with `.` (a writer's temporary file, which is skipped), more than 64
records, and a record over 65,536 bytes; a record under another model's
name is `probes.model`, and every other break `probes.<key>`.

`write_probe` checks, in order: the case exists and reads; it has a build
record; the stamp given is its current one; it has no written record of
that model, or that record is a miss and the new one a hit; the record
passes the read's judgement. It writes as
`write_built` does: to `.probe.toml.tmp-` and 32 random hex digits in
`probes/` (made at mode 0700 where absent) and synced. A miss is then
linked to the record's name, which fails when it exists, so a miss never
replaces a record and gets "already has a probe record of this model";
a hit is renamed over the name, so it replaces a miss, also one a racing
writer of the model made after the check, and the record kept is a hit
whenever a writer saw one. Nothing replaces a hit: to probe a case with a
model again, remove its record.

## Building a case

`BuildCase` (ADR-100, D6 and D7) builds a case that has no
`built.toml`. Before it writes anything it refuses, in this order, each
naming the key or the index and never a hidden value:

1. the base commit's `base.name`, `base.email` or `base.message`, the
   first that git would refuse;
2. a change file the kind does not take;
3. a replica configuration the rig's check refuses (`replica.file`);
4. in the order the files are used: a source commit the repository does
   not hold; an injection that does not apply or is not text
   (`injection.diff`); an oracle that cannot be placed at its path
   (`oracle.path`), is not text or is not one new regular file
   (`oracle.file`); a fix that does not apply,
   is not text, touches the oracle's path or is refused by the patch
   policy on its own, by any of its rules (ADR-013, ADR-081, ADR-083:
   size, dependency files, suppression directives, disabled tests and
   the rest; `fix.diff`); then the fix with the oracle added, the patch
   the fix gate takes, over one of the policy's three size limits
   (1,000 changed lines, 25 files, 42,000 bytes), named `fix.diff and
   oracle.file`. The refusal names the limit crossed; for files it also
   gives the count with the oracle, and for every limit the fix's own
   files and lines and the oracle's lines and bytes, but no byte count
   of the fix, since the policy stops counting at a limit: a debugger's
   fix and its test are judged together, so a fix that leaves no room
   for a test of the oracle's size cannot be delivered. The oracle's own
   content is not held to the policy: an upstream test file with an
   `it.skip`, an `xit`, an `it.todo`, a `// @ts-expect-error` or a
   `// eslint-disable-next-line` is a usable oracle and builds, while the
   same line in the fix is refused as `fix.diff`; an oracle that tests
   nothing fails the pre-check or the fix gates. Text means UTF-8 without a NUL byte, so UTF-16
   and Latin-1 files are refused; a leading UTF-8 byte-order mark is
   fine. A change that is not text is named by its index;
5. visible text that leaks (ADR-100, D3 and D4), the upstream's name
   among the canaries; the details are for the author alone;
6. truth spans, one after the other in their order, each by these rules
   in this order: two alike, a file the base does not hold, an end past
   the file's last line, a first line that is not UTF-8 or is blank, a
   span on no line the fix touches; and no span at all. A fix that only
   adds files touches none; one that deletes a file touches every line
   of it;
7. the verifier's own rules that need no pod, on the base the case's
   branch will carry, with the oracle and the fix with the oracle
   (ADR-116), with no pod and no prepare: first the pre-check's (the
   oracle's shape, the runner paths the oracle may not touch, the
   base-link rule and the snapshot-file rule), then the fix gate's (a
   fix path that is not UTF-8, the runner paths the fix may not touch,
   the replica configuration's excluded files, each a regular file at
   the base, and when the configuration declares code checks the
   configuration names a fix may not touch: a `tsconfig.json`, a macro
   name, a code check's configuration). A refusal by one of them is the
   author's (`verifier Inputs failed (Author)` in the build's lines).

These are the core's rules, the rig's check of the replica
configuration and the verifier's rules that need no pod; a refusal by
one of them leaves nothing behind, so correct the case and build it
again. Then it pushes `boneli/case-<id>-base` (the base) and
`boneli/case-<id>-fixed` (the base with the original fix alone) to the
case repository and opens the case's rig. The verifier runs every rule
of item 7 again there, on the pushed base, which the git adapter keeps
as it was judged (ADR-116, D4). The oracle runs on the base in the
pre-check, which must fail on an assertion, then the fix gate twice, on
the fix with the oracle, which must pass both times, and `built.toml` is
written.

Any failure after the base push leaves the branches pushed so far and
no record, and every
later build of the case stops at the base push ("already pushed")
until the author gives the corrected case a new id or the operator
deletes the branches. A failure between the two pushes leaves the base
branch alone, so delete each branch with a command of its own and only
the ones that exist. List the case's two branches by their exact names,
for a `file://` case repository too (`file:///srv/cases.git` or the
like); a pattern such as `case-<id>-*` would also list another case
whose id starts with this one (`case-0001` and `case-0001-2`):

```sh
git ls-remote --heads <case repository> \
  refs/heads/boneli/case-<id>-base refs/heads/boneli/case-<id>-fixed
```

then delete each branch the list shows. For a `file://` case repository
(`case build` takes no other), from any directory, with the path the
URL names:

```sh
git -C <repository path> update-ref -d refs/heads/boneli/case-<id>-base
git -C <repository path> update-ref -d refs/heads/boneli/case-<id>-fixed
```

Each command deletes its one branch, and is a no-op when that branch is
missing. For a case repository on a forge, `git push` needs a local
repository to run in (outside one it exits 128 and deletes nothing); a
scratch one does, one command per branch, since one push that names
both fails when the fixed branch is missing and deletes nothing:

```sh
git init -q <scratch>
git -C <scratch> push <case repository> --delete boneli/case-<id>-base
git -C <scratch> push <case repository> --delete boneli/case-<id>-fixed
```

## Building a case set

```sh
boneli case build --config <file> --cases <dir> --out <dir> [--case <id>]
```

builds every case of the set in ascending id order, or the one `--case`
names (ADR-119). Building a case calls no model: `BuildCase` asks only the
rig's verifier (ADR-100, D6), so the command needs no agent, no token and
no forge. It runs on the program's own configuration
([`cli.md`](cli.md)): its image store and policy, its shim, egress, limits
and host overrides, in a scope of its own like every command that starts
pods ("Starting it" there):

```sh
systemd-run --user --scope -q -p Delegate=yes \
  boneli case build --config /etc/boneli/boneli.toml \
  --cases /srv/boneli-cases/set --out /srv/boneli-cases/out
```

### Inputs

| Flag | What | Rules |
|------|------|-------|
| `--config` | the program's configuration | as for every command |
| `--cases` | the case set's root | absolute, at most 4,095 bytes; a directory of mode 0700 owned by the user, not a symbolic link; resolved, outside this project's repository (below) and the program's `work`, `store.root` and `images.root`; then the root rules above |
| `--out` | where the private reports go | the same rules but the root rules, and a lock on `<out>/lock` that one command holds at a time |
| `--case` | one case (optional) | a case id the set holds |

Neither directory may lie inside the other, and nothing is expanded: a
relative path, one with `~` and a `file://` URL are refused. A refusal
names the flag and the rule, never the value, and ends the command with 2
before a pod or a fetch. The rules both directories share are
`boneli_private_dir::existing`'s.

**This project's repository** is two things (ADR-119, D3): the checkout
the program was built from, when it still exists, with all its working
trees, its git directories and the build's output; and any clone of this
project, told by one of the project's root commits among its objects, on a
branch or not (two are listed: `main`'s and the `ledger` branch's). So no
`git add -A` in a clone can stage a case. A case set in a private
repository of your own is fine, and so is standing in it: the working
directory is never read. Four kinds of private repository are refused all
the same:

- one that ever fetched this project, since it has such a commit. Use
  another repository;
- a shallow one, which cannot show what it is a clone of: complete it with
  `git fetch --unshallow`;
- a partial clone (`git clone --filter=...`), for the same reason: use a
  full clone;
- one git warns about or cannot read ("lies in a repository git cannot
  read", "whose history git cannot read", or "its history cannot be read"
  for a case repository). Any word of git on
  standard error counts, a warning for a deprecated configuration key
  included. The refusal does not repeat git's text, since it may hold a
  path. To see it, ask git what the command asks:

  ```
  plain() {
    env -i PATH="$PATH" HOME=/proc/no-home LC_ALL=C GIT_CONFIG_NOSYSTEM=1 \
      GIT_CONFIG_GLOBAL=/dev/null git -C <repository> "$@"
  }
  plain rev-parse --is-shallow-repository
  printf '%s\n' ef1af3178e71d6be9ad78b7a17741188f19507cf \
    76ff5dd4d9e328918794193a1906ae32b03dbb01 | plain cat-file --batch-check
  ```

  The first must print `false` and the second two lines, one per root
  commit of this project, each ending in `missing`, both with nothing
  else. Remove what git names (the deprecated key, say) or repair
  the repository (`git fsck`), then start the command again.

A copy of this project's files without its history is not recognised, nor
is a clone of a single branch with a root commit that is not listed; keep
private cases out of those yourself.

When the checkout the program was built from is still there but the user
cannot read it, or another user owns it, every `case build` ends with 2:
run it as the user who built the program, or use a program whose build
checkout is not on the host.

The case set's root must exist, be owned by the user and have no group
or other permission bit, and sit on a file system with hard links, which
`write_built` uses to write `built.toml` create-only (ADR-100, D5). A
`.built.toml.tmp-*` file left in a case directory (by a crash between the
temporary file and its removal) is never read; the author removes it.

### Case repositories

The rule of this section is `boneli_git_cli::case_repository`. Each
case's `[base] repository` must be `file:///<absolute path>`, else
the case is refused before any fetch, so no case touches a forge. A `%` in
the path is refused ("named by a URL with a %, which git decodes", ADR-131):
rename the folder, or name it by a link without one. There
must be a git repository there, bare or with a working tree, owned by
the user and resolved outside the case set, the out directory and the
program's work directory. It may not have a root commit of this project ("a
clone of this project"), and it must be able to show that: a shallow
repository ("a shallow repository: complete its history with git fetch
--unshallow") and a partial clone ("a partial clone: use a full clone")
are refused, whatever project they are of, and so is one git cannot
answer for ("its history cannot be read"). The rest of the rule guards the checkout the
program was built from, "this repository" below; a program whose build
path is gone has none. The case repository must lie outside that
checkout's build directory and every working tree of it, and must not be
its git directory: neither the path, a directory
above it, nor the git and common directories git resolves there (run in
a plain environment, looking at that directory alone; none resolved is
a refusal) may be one of the git and common directories `git rev-parse`
gives from this checkout (an exported `GIT_DIR` counts on neither side)
or beneath one, compared by device and inode. So a bare clone that this checkout is a worktree
of, a separate git directory, another name or a bind mount of one, a
`.git` gitfile or link to one, a `commondir` naming one and a linked
worktree moved elsewhere count too. Nor may a push to the case write
into this repository through what lies inside the case's git
directories (ADR-113): every directory of the case's git and common
directories is walked, through links, and compared by device and inode
with every directory of this repository's git directories. So git's
`contrib/workdir/git-new-workdir` layout, a bare-looking directory with
linked `refs`, `objects`, `logs`, `reftable` or `info` (a `gc` after the
push writes the branch into `info/refs`), a link one level down
(`refs/heads`, `objects/pack`) and a bind mount of one are refused as
this repository's git directory; so is a file linked in them (git
appends to a linked reflog) and a `packed-refs` that is a link or a bind
mount of this repository's (`git pack-refs`, which `gc` runs, writes
through it). Nor may a single file in them be a file of this repository's git
directories by device and inode, through a hard link or a bind mount
(ADR-120): a push appends to a hard-linked reflog. Every file counts but those beneath the
case's own `objects/`, which a local `git clone` hard-links; a clone of
this repository is refused for its root commit (above), not for those. A
case that shares a file is refused with "a file in its git directories is also
this repository's". A case repository that `hardlink -c` or `hardlink -t`
deduplicated against this checkout is refused this way too, although a
push writes none of the files they share; a copy made with `cp -a` has
files of its own and passes. Refused too is a case that links to the same
file outside both repositories as this repository does, which a git template
with a linked hook gives every repository made with it. `cp -a` keeps
links, so there replace the link in the case by a copy of its target:
`cp --remove-destination "$(readlink -f <link>)" <link>`. The
case's git directories may not lead into this repository's working trees
either, the main checkout and every linked worktree: a push appends to a
file that stands for a reflog and creates files in a folder that stands for
`logs/refs/heads`. A case whose git directories reach into one, by a link or
a bind mount, or that has a git directory in one, is refused with "a path
in its git directories leads into a working tree of this repository"; replace a link
by a copy of its target as above, or take the mount off. A file that is a
hard link of one in a working tree is refused as a shared file, and a copy of
the case repository made with `cp -a` passes. "cannot be compared with this
repository's working trees" means that the mount table does not say where a
path lies, or that the case has a file with a second name and the working
trees could not be searched for it: a folder there cannot be read, or they
have more than 100,000 folders. For the second, `cp -a` helps as well. A
case whose configuration has `receive.denyCurrentBranch=updateInstead` is
refused ("its configuration lets a push write a working tree", ADR-131),
wherever its working trees lie: a push would write them, and one of them, or
a folder in it, can be in this checkout. The value counts from an included
file and from `config.worktree` too, and also with another value after it.
One of these two names the file it is in, where it can be removed; the second
sees an `includeIf "gitdir:..."` that only a push follows:

```sh
git -C <case> config --show-origin --get-all receive.denyCurrentBranch
git -C "$(git -C <case> rev-parse --absolute-git-dir)" --git-dir=. --work-tree=. \
  config --show-origin --get-all receive.denyCurrentBranch
```

A case whose configuration names where git keeps its refs
(`extensions.refStorage` with a path, read by git with includes) is refused
too ("its configuration names where git keeps its refs"), whatever the path. A case repository whose store is a link of
its own passes. An `info/alternates` entry naming this repository's objects is
allowed: a push only reads through it and writes its objects into the
case's own store (an object this repository already holds only gets its
time touched there, as through the hard-linked objects of a local
`git clone`). A link in the case's git directories that resolves to
nothing or loops, a directory the rule cannot list, or more than 100,000
directories in them is refused too ("a path git writes in a git
directory cannot be read"), never skipped, and so is a folder it can list
but not search once it holds a file outside the case's `objects/`. When a folder or a file vanishes while
the rule reads it, the rule walks the whole case again, up to 50 times
100 ms apart (ADR-117): another git command there can start a background gc
once the repository is over git's `gc.auto` (6,700 loose objects), and a case
built in that moment meets it. A build's own push starts none (ADR-133, below). A link that
stays dangling is still refused, after all 50 walks: 4.9 s of pauses plus
the walks, which add little in a small repository, brought one of 20,100
folders to 42.7 s (measured), and take minutes near the 100,000
(derived). A case refused because its folders kept vanishing that long
pushed nothing and builds on the next run (see "Repeat runs"). In this
repository's git directory a ref folder or a file that another git process
removes while the rule reads it is taken as gone, so branches created and
deleted by parallel sessions refuse no case.
The build reads each case once: the repository rule and `BuildCase`
judge the same bytes, so a `case.toml` rewritten while an earlier case
builds is not built from a repository no rule saw. The repository must hold the
case's `[base] commit` reachable from one of its refs (the fetch is by
id at depth 1) and no branch `boneli/case-<id>-base` or
`boneli/case-<id>-fixed`. A build pushes exactly those two branches for
each case that passes every rule of the core (above), create-only
(ADR-014, D1), and never moves or deletes a ref. Cases may share a
repository.

A build's push runs no hook of the case repository, neither one in its `hooks`
nor one its configuration names, and no other command that configuration names
on the receiving side of a push; it starts no gc there and writes no working tree
(ADR-133). So a hook that would refuse the push is not asked, and a repository
that only builds push to is not repacked by them: run `git gc` there yourself. A
case repository with `receive.procReceiveRefs` on `refs/heads` cannot take a
build's push, since git then needs the `proc-receive` hook. Known limit: git
2.54.x still runs a hook that the case's configuration defines by
`hook.<name>.command`, because that release line cannot switch it off; use
another git version. Older versions have no such hooks, and from 2.55 on they
are off.

A case whose original fix changes only data files (files ADR-108 D1
does not count as code: `.json`, `.sql`, a dump and the like) cannot be
built: the fix gate fails a fix whose changes outside the oracle are all
data (ADR-108, D2), so the case is refused at its first fix gate, after
both pushes. That holds for a real case whose upstream fix touched only
data files as for an injected one, so such bugs are not in the
benchmark. An injected data bug therefore goes into records held in a
module (a file ADR-108 counts as code, such as a seed program the data
steps run or a module the code loads), never into a data file a data
step loads from (`sql:`, `dump:`). `case_build::builds_the_synthetic_set`'s
data case puts its record in `data/limits.js`, a module the code `require`s
and no data step loads: it covers a data case's format and its fix
gate, not a record a data step loads.

### What it writes and prints

Into the case set only `<id>/built.toml` of each built case. Into the out
directory the private report `build-<n>.txt`, a new file of mode 0600
numbered one above the highest there, which maps each case's number to
its id and holds each failure's text, one line each, control characters
escaped. The program's own directories get what every command puts there:
images in `images.root`, each prepare's egress log in `store.root`, and
in `work` one process directory with the pods and a git root per case,
the root removed when its case ends and the directory when the command
ends. Standard output gets one line per case and step, then the counts:

```
case build: case 1 of 2: repository: ok, 0.0 s
case build: case 1 of 2: inputs: ok, 0.0 s
case build: case 1 of 2: prepare: ok, 55.5 s
case build: case 1 of 2: reproduction: ok, 1.1 s
case build: case 1 of 2: fix gate 1: ok, 5.9 s
case build: case 1 of 2: fix gate 2: ok, 6.0 s
case build: case 1 of 2: close: ok, 0.0 s
case build: case 1 of 2: build: built, 68.8 s
case build: case 2 of 2: repository: ok, 0.0 s
case build: case 2 of 2: inputs: ok, 0.0 s
case build: case 2 of 2: prepare: ok, 0.4 s
case build: case 2 of 2: reproduction: ok, 1.1 s
case build: case 2 of 2: fix gate 1: ok, 6.0 s
case build: case 2 of 2: fix gate 2: ok, 6.1 s
case build: case 2 of 2: close: ok, 0.0 s
case build: case 2 of 2: build: built, 14.0 s
case build: cases 2: built: 2
case build: the private report is build-1.txt in the out directory
```

A step's `ok` says that the call returned, not what it found; the
`build` line gives the case's end, and most ends other than built name
in brackets whose they are to act on (`(author)`, `(operator)`,
`(host)`). When a layer, an egress session or a git root could not be
ended, `case build: left behind: <n>` follows the counts.

| Where | What | May be published |
|-------|------|------------------|
| standard output | the `case build:` lines, from a type of numbers and enums only | yes: they hold no id, path, commit or text |
| standard error | the program's log ([`cli.md`](cli.md), "The log") and the sandbox runtime's warnings | no: no case's id, but host paths and pod ids |
| `--out` | case ids and failure texts | no |

| Exit code | Meaning |
|---|---|
| 0 | every case asked for is built or already was, the report is stored and nothing is left; an empty set included |
| 1 | a case ended any other way, or the report was not stored, or something was left behind. The other cases were still built |
| 2 | nothing ran: the command line, the configuration, a directory rule, the case set's listing, a `--case` the set does not hold, or the host |

### Repeat runs

A built case whose sources are unchanged is `already built` and costs
one read: no fetch, no pod. A case edited after its build is `stale` and
runs nothing; remove its `built.toml` and both its branches to build it
again. A case refused by the core's rules or by the verifier's rules that need
no pod has pushed nothing and builds on the next run once corrected. A
case refused after the pushes (the oracle passes on the base or a fix
gate fails) keeps its branches and gets no `built.toml`; its next run is `already pushed` and goes no further
until the branches are deleted with the `file://` commands of "Building
a case" above (`git -C <repository path> update-ref -d ...`, which run
from any directory) or the case gets a new id. The build never deletes a branch or a
`built.toml`.

### Nothing left open

The rig closes on every path, the verifier closes its pods, the egress
proxy lives for one prepare. A killed command leaves its process
directory and perhaps pods; the next start of any command ends those pods
and removes the directory ([`cli.md`](cli.md), "What lies in `work`").

A calibration round over the set (an oracle round, ADR-100 D9) has no
command yet. Running it on the host of the measured round, and before
that round, is the operator's duty (D9).

### Time

On the x86_64 dev host, a synthetic set of two fixture cases (one real,
one injected) built in 82.9 s with an empty image store, 55.5 s of it the
first prepare with the two image pulls; the run again, both `already
built`, took 0.04 s (measured on the by-hand test this command replaces).
A case on a Cal.diy-sized replica takes, derived and
not measured, the replica's prepare plus one pre-check pod and two fix
gates of up to 2,425.5 s each (ADR-100, D6), about 82 minutes beyond the
prepare. No step has a deadline of its own: every pod command is bounded
by its configuration's limits.

## Probing a case set by hand

The contamination probe (ADR-115) asks a model which files a case's fix
changes, from the ticket alone, and writes what it guessed as the case's
record of that model (`probes/`, above). `boneli-acceptance`'s
`bench::probe_cases` runs it over the operator's set: `ProbeCases` with
`ClaudeCodeGuesser` (ADR-115, D6) on the pinned claude in `node:22`
pods, through the static shim and the real `boneli-egress` with
`api.anthropic.com:443` as its only allowed host, on the real API with
the operator's subscription token. It is an ignored test that no
workflow runs and it costs money; its rules (`bench::probe_inputs::`)
run in every `cargo test`.

Only built, current cases are probed; a case that holds a record of the
model is skipped, and so is every case once the set cap leaves no room
for another job (ADR-115, D4). A probe job sees the ticket under the key
`CASE-1` in `/tmp/boneli/request.json` and nothing else: an empty
workspace, the `Read` tool only, no repository, commit or hidden value.
It takes `--max-turns 4` and at most 600 s. It fails, and writes no
record, when its answer is not a list of at most 5 entries, when it
holds the token or a playbook text, and when claude's usage report
does not name the exact model the run names and no other: an alias
such as `haiku` fails every job. An answer is a hit when an entry names
a truth path, as written or in a written form, or opens with one that
has no ASCII path character next to it, one written prefix in front
(`./`, `/`, a diff side, a forge URL, the case's `owner/name`) aside;
any other that lists more than 5 paths in all (counted by their runs of
path characters that hold a `/` or a `.`, so `a.js, b.js` in one entry
counts two and `lib/sum.js (sum)` one) is a refused guess, which
writes no record either (ADR-115, D2; ADR-126). With at most 5, a truth
path held so anywhere in an entry is a hit too. So `./lib/sum.js (sum)`
and a path with Japanese text written against it (`lib/sum.jsの丸め`) are
hits, while a longer path that ends in the truth path (`src/lib/sum.js`)
is a miss with a note as without one. ADR-129 lists the forms that
are still not read; an answer with no other hit is then a miss, or past 5
paths in all a refused guess, and the case counts either way.

### Probe inputs

| Variable | What | Rules |
|----------|------|-------|
| `BONELI_BENCH_PROBE_MODEL` | the model the records name | the exact model id, never an alias (ADR-115, D5): 1 to 128 bytes of printable ASCII without a blank, not starting with `-` |
| `BONELI_BENCH_PROBE_JOB_MICRO_USD` | the most one job may cost | decimal digits only, from 1; claude's `--max-budget-usd` |
| `BONELI_BENCH_PROBE_SET_MICRO_USD` | the most the run may charge | decimal digits only, at least the job cap; a job starts only while the charges so far plus the job cap stay within it |
| `BONELI_BENCH_PROBE_PLAYBOOK_DIR` | the probe job's playbook | absolute; `system.md` and `task.md`, each a regular file of mode 0600 or 0400 owned by the user, at most 131,071 bytes, UTF-8, under `check_playbook` for `guess_paths`. No playbook text is part of this repository |
| `BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE` | the subscription token | the file rules of `docs/agent-claude-code.md` |
| `BONELI_BENCH_CASES`, `BONELI_BENCH_WORK`, `BONELI_BENCH_CASE` | the case set, the work directory, one case | as for the build above, the work directory's lock included |
| `BONELI_CLAUDE_CODE_BINARY`, `BONELI_EGRESS_BINARY`, `BONELI_SHIM_BINARY` | the pinned claude, the egress proxy, the static shim | as for the pod tests (`CLAUDE.md`): a relative path is taken from the workspace root |

The model and the caps are checked first, then the form of the playbook
directory and the token file, then the case set, the work directory and
the case id, before any file is read. A refusal names the variable and
the rule, never the value. The record's date is the run's UTC day at its
start.

### What the probe prints and writes

One line per case, from enums and numbers only:
`probe case <k> of <n>: <outcome> <seconds> s <charge> micro-USD`, the
outcome one of `hit`, `miss`, `unwritten-hit (<why>)`,
`unwritten-miss (<why>)`, `failed-job`, `refused (...)` and
`skipped (not-built | stale | already-probed | over-budget)`; then
`ProbeReport::render`'s counts and total charge, and the egress records
by host. The run fails when the proxy allowed a connection to any other
host or refused one.

The private report `probe-<n>.txt` (mode 0600, `n` one above the highest
there) in the work directory maps each `k` to its case id, its outcome,
its charge, every path the model gave (quoted) and its transcript's
reference; each stored transcript goes beside it as
`probe-<n>.case-<k>.transcript` (mode 0600). They name the cases and what
the model guessed, so they are never published.

### The probe's command

Run from the workspace root, after the two `cargo build` lines of the
build's command above:

```sh
systemd-run --user --scope -q -p Delegate=yes --unit=boneli-case-probe \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_BENCH_CASES=<case set, absolute> \
  BONELI_BENCH_WORK=<work directory, absolute> \
  BONELI_BENCH_PROBE_MODEL=<exact model id> \
  BONELI_BENCH_PROBE_JOB_MICRO_USD=<per-job cap> \
  BONELI_BENCH_PROBE_SET_MICRO_USD=<per-set cap> \
  BONELI_BENCH_PROBE_PLAYBOOK_DIR=<playbook directory, absolute> \
  BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<token file, absolute> \
  BONELI_CLAUDE_CODE_BINARY=<the pinned claude> \
  BONELI_SHIM_BINARY="$PWD/target/x86_64-unknown-linux-musl/release/boneli-shim" \
  BONELI_EGRESS_BINARY="$PWD/target/release/boneli-egress" \
  cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
  -- --ignored --nocapture --exact bench::probe_cases
```

A killed run's pods end with `systemctl --user stop
boneli-case-probe.scope`. A set's total is at most the set cap plus one
job's overshoot past its cap (ADR-115, known limit 4).

### The live probe

`bench::probe_live` is the probe on one synthetic case it writes into a
scratch root at run time (an injected set B case whose truth is
`lib/sum.js`), with a neutral placeholder playbook from this repository,
the model `BONELI_LIVE_PROBE_MODEL` (an exact id) and caps of 100,000
micro-USD per job and per set. It needs the token file and the three
binaries above and prints one block of measurements between two marker
lines: the case line, the counts, the record's model, date, path count
and hit, each job's status, turns, charge and `modelUsage` keys, and the
egress records. It fails unless the record reads back in `Case::probes`
with the stamp unchanged, the job's cost is known, and every egress
record is the API host, allowed, with none refused. ADR-115 was accepted
on its numbers (ADR-115, D6).

```sh
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<token file, absolute> \
  BONELI_LIVE_PROBE_MODEL=<exact model id> \
  BONELI_CLAUDE_CODE_BINARY=<the pinned claude> \
  BONELI_SHIM_BINARY="$PWD/target/x86_64-unknown-linux-musl/release/boneli-shim" \
  BONELI_EGRESS_BINARY="$PWD/target/release/boneli-egress" \
  cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
  -- --ignored --nocapture --exact bench::probe_live
```

On the fake Messages API, with no model and no credential, the same job
runs in the sandbox target's `case::probe::probe_on_the_fake_api` in
`oci-acceptance`: three cases (a hit, a miss and a refused guess), an
alias run that fails, and a measured round over the records.

## Example

A made-up project, `acme/ledger`, whose `sum` skips the last element of a
list. Each block below is one file of the case directory `case-0001`, and
`boneli-cases-toml`'s test `the_documented_example_reads` reads them as a
case.

```toml case-0001/case.toml
format = 1
id = "case-0001"
set = "a"
category = "code"
kind = "real"
fix_commits = ["5d3c9a1e7b2f40c86e19a7d2b04f3c58e6a19d27"]
fixed_on = "2027-03-14"

[ticket]
source = "github"
title = "Total of a list is one short"

[base]
repository = "https://git.example.org/acme/ledger.git"
upstream = "acme/ledger"
commit = "a41f0c7e9d26b358e1c4a07f92d6b8e3c5f17a90"
name = "Ada Example"
email = "ada@example.org"
message = "Add the ledger summary\n"

[replica]
file = "replica.toml"

[oracle]
path = "test/sum.test.js"
file = "sum.test.js"

[[truth]]
path = "lib/sum.js"
lines = [3, 3]
label = "sum"

[leakage]
canaries = ["drops the last amount"]
```

```markdown case-0001/ticket.md
The summary shows a total that is too small. With the amounts 1, 2 and 3
the total reads 3, not 6: the last amount of the list is left out.
```

```js case-0001/oracle/sum.test.js
const test = require('node:test');
const assert = require('node:assert');
const { sum } = require('../lib/sum');

test('sum adds every amount', () => {
  assert.strictEqual(sum([1, 2, 3]), 6);
});
```

```diff case-0001/fix.diff
diff --git a/lib/sum.js b/lib/sum.js
index 7c2e5a9f04b1d38e6a5c9f2071e4b8d3a6f0c512..2b9f6d0e83a4c71f5e2d9b8a06c3f417e5d2a9b6 100644
--- a/lib/sum.js
+++ b/lib/sum.js
@@ -1,7 +1,7 @@
 function sum(values) {
   let total = 0;
-  for (let i = 0; i < values.length - 1; i++) {
+  for (let i = 0; i < values.length; i++) {
     total += values[i];
   }
   return total;
 }
```

```toml case-0001/replica.toml
format = 1
name = "acme-ledger"

[[container]]
name = "app"
image = "library/node"
digest = "sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb"

[limits.prepare]
memory_bytes = 1073741824
processes = 256
cpu_millis = 2000
workspace_bytes = 67108864
workspace_inodes = 10000
tmp_bytes = 268435456
shm_bytes = 67108864

[limits.run]
memory_bytes = 1073741824
processes = 256
cpu_millis = 2000
workspace_bytes = 67108864
workspace_inodes = 10000
tmp_bytes = 268435456
shm_bytes = 67108864

[prepare]
egress = ["registry.npmjs.org:443"]
egress_port = 61000

[[prepare.step]]
container = "app"
run = ["/usr/local/bin/node", "/usr/local/lib/node_modules/npm/bin/npm-cli.js", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--cache", "/tmp/npm-cache"]
wall_ms = 600000
output_bytes = 1048576
environment = { HOME = "/tmp/home", PATH = "/usr/local/bin:/usr/bin:/bin", NPM_CONFIG_UPDATE_NOTIFIER = "false" }

[prepare.seal]
paths = []
discover = "node_modules"

[tests]
junit = "/tmp/junit.xml"
report_bytes = 1048576
failure_exit = 1
runner_paths = []

[[tests.suite]]
name = "node"
suffixes = [".test.js"]
baseline = ["/usr/local/bin/node", "--test", "--test-reporter=junit", "--test-reporter-destination={junit}", "test/*.test.js"]
single = ["/usr/local/bin/node", "--test", "--test-reporter=junit", "--test-reporter-destination={junit}", "--test-name-pattern", "{test_name_pattern}", "{test_file}"]
wall_ms = 300000
output_bytes = 1048576
min_passed = 1
environment = { PATH = "/usr/local/bin:/usr/bin:/bin" }
```

The replica configuration is in the format of `replicas/` (ADR-058), and
`boneli-cli`'s test `documented_case_replica_loads` loads it under the
default policy. The cases adapter reads it as bytes only; `BuildCase`
(part 4) prepares it.
