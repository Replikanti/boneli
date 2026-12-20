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
| `[replica] file` | string | one file name in the case directory: 1 to 255 bytes, no `/`, not starting with `.`, none of `case.toml`, `ticket.md`, `fix.diff`, `injection.diff`, `built.toml`, `oracle` |
| `[oracle] path` | string | where `BuildCase` adds the oracle: the citation path rule, printable ASCII only, no component that starts or ends with a space or holds two spaces in a row |
| `[oracle] file` | string | the oracle's name in `oracle/`: 1 to 255 bytes, no `/`, not starting with `.` |
| `fix_commits` | array of strings | a real case only: at least one commit id (40 or 64 lowercase hex digits) |
| `fixed_on` | string | a real case only: the day the fix landed, `YYYY-MM-DD` |
| `[[truth]] path`, `lines`, `label` | string, `[start, end]`, string | the root cause's spans: the citation path rule, `1 <= start <= end` (integers up to 4,294,967,295), a label that is not blank; at most 1,000 spans and 25 distinct paths (the patch policy's line and file limits) |
| `[leakage] canaries` | array of strings | texts the visible text must not hold (ADR-100, D4): not blank, printable ASCII, no space at either end; `[base] upstream` is one too, without being listed |
| `[[leakage.allow]] class`, `text` | strings | an acknowledged finding (ADR-100, D3): a class that can be acknowledged (`host-like`, `encoded`, `hex-run`, `fix-line` or `oracle-name`) and a text that is not empty |
| `[[probe]] model`, `probed_on`, `paths`, `hit` | string, date, array of strings, boolean | a probe record (ADR-100, D8, part 5): a model that is not blank, every path under the citation path rule |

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
   record, then the hidden part's rules (`fix_commits` not empty,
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
   of it.

These are the core's rules and the rig's check of the replica
configuration; a refusal by one of them leaves nothing behind, so
correct the case and build it again. Then it pushes
`boneli/case-<id>-base` (the base) and `boneli/case-<id>-fixed` (the
base with the original fix alone) to the case repository and opens the
case's rig. There the verifier's own rules that need no pod run, each
in the first verifier call that holds what it judges:

- in the pre-check, after both pushes and before any pod: the oracle's
  shape, the runner paths the oracle may not touch, the base-link rule
  and the snapshot-file rule;
- in the first fix gate, after the pre-check's pod (one pod has run)
  and before the gate's own: a fix path that is not UTF-8, the runner
  paths the fix may not touch, the replica configuration's excluded
  files (each must be a regular file at the base), and when the
  configuration declares code checks the configuration names a fix may
  not touch (a `tsconfig.json`, a macro name, a code check's
  configuration). The first gate also repeats the pre-check's rules,
  which passed there.

A refusal by one of them is the author's. The oracle runs on the base
in the pre-check, which must fail on an assertion, then the fix gate
twice, on the fix with the oracle, which must pass both times, and
`built.toml` is written.

Any failure after the base push, a refusal by those verifier rules
included, leaves the branches pushed so far and no record, and every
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

then, for each branch the list shows:

```sh
git push <case repository> --delete boneli/case-<id>-base
git push <case repository> --delete boneli/case-<id>-fixed
```

One `git push` that names both fails when the fixed branch is missing
and deletes nothing.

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
