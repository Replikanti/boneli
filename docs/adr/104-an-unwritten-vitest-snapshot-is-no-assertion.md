# ADR-104: An unwritten vitest snapshot is no assertion

- Status: accepted
- Date: 2026-12-19

#354, ADR-096 D4 item 6. Under `CI`, which both vitest replicas set,
vitest reports a snapshot it does not have with the same `type` and
message as a snapshot that exists and differs. ADR-065 D6's row 10 reads
a plain vitest `Error` as an assertion, so a reproduction that only asks
for a missing snapshot reproduced, and a fix that ships the snapshot
file holding the base's output passed the fix gate without changing the
product. This ADR tells the two apart by what follows the message in
the failure's text (D2), reads jest-snapshot's words for an unwritten
snapshot under every runner (D3), and refuses a reproduction test whose
default snapshot file is already on the base (D4).

It amends ADR-065 D6 (the failure map gets one more row before row 10)
and ADR-096 D2 (rule 1's phrase is read for every runner, not only for
jest). Both stay as written; ADR-065 D6 and ADR-096 D4 item 6 carry one
pointer sentence each.

## Context

### The hole

`@vitest/snapshot` under `CI` with no update flag writes nothing for a
snapshot it does not have. `SnapshotState.match` returns a failed match
with no expected value, and `SnapshotClient.assert` throws a plain
`Error` with the message `` Snapshot `<name> <count>` mismatched ``, the
very message of a snapshot that differs (ADR-096 D4 item 6, read in the
source). The gate's map reads that `Error` as an assertion. So a test
that asks for a snapshot of the current buggy output reproduces on the
base, and a fix made of the unchanged test plus its
`__snapshots__/<test>.snap`, its file snapshot or an inline snapshot
passes every run on base plus the fix. The tests-only push of this PR
showed it on both legs (D1, Record): G1 and G2 passed the fix gate on
main, and every unwritten shape read `FailedOnAssertion`.

### What a measured report holds

The text of a vitest failure in its JUnit report starts with a line
break, `Error: `, the message and then what vitest printed after it.
When a snapshot exists, vitest prints a comparison of the expected and
the received value: either the single-line form (`Expected: <value>` on
one line, `Received: <value>` on the next) or the diff form (`- Expected`,
`+ Received`, then the diff). When it does not, there is no expected
value and vitest prints nothing between the message and the frame line.
D1 measures this for every snapshot shape vitest has.

The `message` attribute and the text differ in one way that matters
here: the report's XML normalizes the line breaks, tabs and carriage
returns of an attribute value to spaces, and leaves those of the text
as they are (the reader's test `junit_carries_real_failures` pins it).
A test name is part of the snapshot message, so a name with line breaks
puts them into the text's message and spaces into the attribute.

### The orphan form

A test does not need to ask for a missing snapshot to read an
expectation the fix controls. A `.snap` file left on the base by a
removed test (an orphan) holds the expected values of a test of that
name at that path. A reproduction test written at that path with that
name reads its expectation from the orphan, and a fix can then rewrite
the orphan. vitest's and jest's default resolver put a test's snapshot
file at `<parent>/__snapshots__/<name>.snap`, and Node's test runner
(`t.assert.snapshot`) at `<file>.snapshot` beside the test
(`defaultResolveSnapshotPath` returns `` `${testPath}.snapshot` ``, read
from Node 22.23.4's built-in module). Node reads an orphan's differing
value as `AssertionError [ERR_ASSERTION]`, the cause row of ADR-065 D6
(review run 1, Node 22.22.2); a missing one is `ERR_INVALID_STATE`,
already "other".

## Decision

### D1. The measured shapes

Planning measurement: a rootless `node:22-slim` container with no
network after `npm install --ignore-scripts` of vitest 4.1.12 and 4.1.8
(the pins of Documenso and Cal.diy), `CI=true`, `--reporter=junit`, one
run per file, each exit 1. Both versions wrote the same `<testcase>`
elements apart from times. Under `CI` the working tree was unchanged
after every run: nothing writes a `.snap`, an inline snapshot or a file
snapshot.

Pod measurement: twenty scratch files in the scratch pod of
`replica::documenso` (vitest 4.1.12) and `replica::cal_diy` (vitest
4.1.8), on x86_64 and arm64 (`snapshot_shapes.rs`). Each report is
printed, judged by the gate's own `outcome::file_status`, and its first
failure's raw form is pinned: the message, then nothing but the frame
line, or one of the two comparison blocks. On the tests-only push (main's
map) every report had the form the table gives, on both legs of both
replicas (Record).

| Shape | `type`, `message` | After `Error: <message>` | main | this ADR |
|---|---|---|---|---|
| `toMatchSnapshot()` with no `.snap`; with a hint (`<name> > <hint> 1`); `toMatchInlineSnapshot()`; `toThrowErrorMatchingInlineSnapshot()`; `toThrowErrorMatchingSnapshot()`; `toMatchFileSnapshot()` of a missing file; property matchers that hold while the snapshot is missing | `Error`, `` Snapshot `<key>` mismatched `` | the frame line, nothing before it | `FailedOnAssertion` | `Errored` |
| an `expect.extend` matcher that calls `toMatchSnapshot()` without catching | the same | the frame line of the matcher, then the test's | `FailedOnAssertion` | `Errored` |
| `expect.soft` on a missing snapshot, then a failed `toBe` | two failures: the first as row 1, then `AssertionError` | the frame line | `FailedOnAssertion` | `Errored` |
| a test name whose line breaks forge a diff block, snapshot missing | the attribute has spaces for the line breaks | the forged lines are inside the text's message | `FailedOnAssertion` | `Errored` |
| an `expect.extend` matcher whose message is jest-snapshot's words | `Error`, `New snapshot was not written. ...` | the frame line | `FailedOnAssertion` | `Errored` (D3) |
| a single-line value that differs: a `.snap`, an inline snapshot, a file snapshot, a name of 400 characters (the attribute is not cut) | `Error`, `` Snapshot `<key>` mismatched `` | `\n\nExpected: …\nReceived: …\n` | `FailedOnAssertion` | `FailedOnAssertion` |
| a multi-line object that differs; a string of 25,001 characters that differs in its last one; `` toMatchInlineSnapshot(``) `` | the same | `\n\n- Expected\n+ Received\n` | `FailedOnAssertion` | `FailedOnAssertion` |
| property matchers that do not hold | `Error`, `Snapshot properties mismatched` | the diff form | `FailedOnAssertion` | `FailedOnAssertion` (not the snapshot message) |
| a `.snap` key the file does not use | the file's own case, `Obsolete snapshots found when no snapshot update is expected.` | — | `FailedToBuild` | `FailedToBuild` |

Why these values. The string of 25,001 characters is one more than
`@vitest/utils`' string diff limit of 20,000 characters, read in its
source while planning as the size past which vitest stops diffing
strings by character: it shows that past the limit vitest still prints
the diff block's header, so the row holds for large values. The name of
400 characters is there to see whether the reporter cuts a long
attribute: a cut attribute would no longer be a prefix of the text and
would read "other", a false refusal. It is not cut (measured); a longer
name is no different to the rule, which compares the whole attribute. An unused key fails the whole file
(row 6), so an orphan file helps a test only when the test uses every key
in it, which is why D4 refuses on the path and not on the keys.

### D2. The row

A vitest `<failure>` of `type` `Error` whose message starts with
``Snapshot ` `` and ends with `` ` mismatched `` is an assertion only when
its text is exactly a line break, `Error: `, the message attribute byte
for byte, and then one of the two comparison blocks: `\n\nExpected: `
with a next line that starts with `Received: `, or
`\n\n- Expected\n+ Received\n`. Otherwise it is "other", so its case is
no assertion and its file `Errored`. The row sits after the two timeout
rows and before row 10; the missing-symbol row stays first.

Why the attribute. The text alone cannot tell where the message ends:
a test name is in the message, and a name can hold `\n\nExpected: a\n`
`Received: b`. Anchoring the block on the attribute makes the name's
line breaks work against the forger, since the attribute holds spaces
where the text holds line breaks. Why byte for byte and from the first
byte, untrimmed: every accepted text is exactly the measured layout, and
anything else (a block after the frame line, `\r\n` line ends, no
leading line break, white space before the error line, colour codes, an
`Expected: ` line with no `Received: ` after it) reads as no comparison,
which fails closed. A message with the start but not the end, and
`Snapshot properties mismatched`, are not the snapshot form and stay row
10, as before.

`agree` compares cases by how they ended, so R with an unwritten
snapshot and C with one that differs (a snapshot that appeared between
the runs) disagree, and no fix is judged.

### D3. jest-snapshot's words for every runner

ADR-096 D2 rule 1 reads `New snapshot was not written.` in a jest
failure's text. It now applies to the message and the text of every
runner's failure, before the type is read: third-party matchers reuse
jest-snapshot's words (jest-image-snapshot 6.5.2 prints them, read in
its source while planning), and under vitest an `expect.extend`
matcher's message is a plain `Error`, which row 10 would read as an
assertion. jest's own reading is unchanged
(`jest_unwritten_snapshot_is_no_reproduction`).

### D4. A snapshot file on the base at the test's default path

Both gates refuse a reproduction test when one of its two default
snapshot paths, vitest's and jest's `<parent>/__snapshots__/<name>.snap`
(and `__snapshots__/<name>.snap` for a test at the root) and Node's
`<file>.snapshot`, holds an entry in the listing of the checkout they
already take: a file in `files` or anything in `others` (a symlink, a
gitlink, a file at an uncitable path). They also refuse it when any
ancestor of either path (each prefix that ends before a `/`,
`__snapshots__` included) is an entry of `others`: git lists a symlink
under its own path and not what lies behind it, so an orphan read
through a symlinked `__snapshots__` (review run 1) sits in the listing
only under its target's path. Any such entry is refused, not only a
symlink that resolves to an orphan: the listing cannot say what a
gitlink or a link outside the tree holds, so the rule fails closed. A
regular file at an ancestor is not refused, since nothing can lie
beneath it. The reproduction gate checks the
listing of the base with the test before it opens its pod, and the fix
gate the listing of the base right after it takes it, before pod B opens;
the base with the test differs from the base only by the test file,
which can never be at that path. The refusal is a `JobFailure` that
names the rule, never the path (the shape module's own rule). Paths
compare as written: vitest and jest read exactly `__snapshots__`, so
`__Snapshots__` and another test's file are not refused, and an ancestor
matches only at a `/` (a link `__snapshots__x` is no ancestor).

Why a refusal and not a known limit: the check costs one path lookup
over a listing both gates already take, and an honest test is refused
only when its path and name land on an orphan file. Every replica's
acceptance prints the count of snapshot files at a default path at its
pin and of those with no test file beside their folder: Cal.diy 0 and
0, Documenso 0 and 0, Twenty 316 and 0 (Record). The GitHub tree API
listing of each pinned commit (`git/trees/<sha>?recursive=1`, Twenty's
walked per top-level folder since its whole listing is truncated) holds
no `.snapshot` file and no symlink or gitlink named `__snapshots__` or
at a path ending in `.snapshot` (Cal.diy 7 symlinks, Documenso 0,
Twenty 1, none an ancestor of a test file's default paths), so no
shipped replica has an orphan, and no honest test on them is refused by
D4.

### D5. Known limits

1. **An expectation read from a base file the fix rewrites.** A custom
   `snapshotResolver` or `resolveSnapshotPath` that maps a test onto an
   existing file, `toMatchFileSnapshot` of a file that exists, and a plain
   read of a fixture file all let a test read an expectation that a fix
   can rewrite. One mechanism closes all of them, so they share one
   follow-up: #375. The replicas' counts of resolver lines at the pin
   are in the Record. Closed by ADR-108 (pod D).
2. **A wrapper that rewords the snapshot error.** A matcher that
   catches vitest's snapshot error and throws its own words is the
   test's own code; it stays under ADR-065 D6's rule that the test is
   the agent's code and a rewrap is tampering. The wrapper that lets
   vitest's error through (D1) and the one that keeps jest-snapshot's
   words (D3) are closed here.
3. **A fixture the base lacks.** A vitest reproduction that reads a
   fixture file the fix adds fails on the base with `ENOENT` as a plain
   `Error` (measured while planning), which row 10 reads as an
   assertion, so a fix that only adds the fixture passes the same way.
   Not this issue's scope: #374. Closed by ADR-109.
4. **False refusals, all failing closed.** An honest mismatch whose test
   name holds a line break reads "other" (and such a name cannot be
   selected singly anyway, ADR-065 D1); so does colour in the report
   (`FORCE_COLOR`), and a value or a message that holds jest-snapshot's
   words.
5. **Another vitest version.** A later vitest that prints a comparison
   block for a missing snapshot would read as an assertion again. The
   raw-form checks of D1 fail the pinned replicas' runs on any change of
   words; a new replica with another vitest version needs these shapes
   measured, as ADR-096 D4 item 5 asks for jest.
6. **A reproduction that writes its own expectation file.** A comparison
   block shows that some expected value existed when the test ran, not
   that the base held it. A test whose top level writes its own `.snap`
   at its default path when none is there (run at collection, before
   vitest's snapshot client reads the file), or writes a marker file it
   then asserts on, fails on the base with a real comparison block (or a
   plain assertion), which D2 reads as an assertion; a fix that adds only
   that file with the base's output then passes the fix gate. Shown in
   review run 1 on vitest 4.1.12 (`CI=true`, junit reporter, rootless
   `node:24-slim`, no network): exit 1 with ``Snapshot `value 1`
   mismatched`` and an `Expected:`/`Received:` block twice on the base,
   exit 0 with the fix's `.snap`, which the run left byte-identical. D4
   does not fire, since the file is not on the base, and the open-time
   check does not see writes made by a test run. Follow-up: #375, to be
   widened from an expectation read from a base file the fix rewrites to
   one a non-code file the fix adds or rewrites supplies; its candidate
   mechanism, judging a fix that changes no code outside the test as a
   test-only fix, covers this form and the marker-file form too. Closed
   by ADR-108 (D2, and pod D for a fix that also changes code).

## Record

- Tests-only push (main's map, no rule), commit 1fc87066,
  `replica-acceptance` run 50436924984 and `oci-acceptance` run
  50436925051, x86_64 and arm64 each:
  - Cal.diy (vitest 4.1.8) and Documenso (vitest 4.1.12): every shape
    had the raw form D1's table gives, the same text on both versions and
    both legs apart from times; the eleven shapes the table gives
    `Errored` read `FailedOnAssertion`, the other nine read as the table
    gives them. The long name's attribute was not cut.
  - Documenso: G1 and G2 passed the fix gate (`reproduction_test:
    Passed`, `Pass`) in all four runs, 116.5 to 173.2 s each, and C1
    reproduced, 20.6 to 29.1 s.
  - Snapshot files at a default path, those with no test file beside
    their folder, resolver lines: Cal.diy 0, 0, 0; Documenso 0, 0, 0;
    Twenty 316, 0, 0.
  - The unit tests of this PR failed 9 of their 11 on main (`check`);
    `vitest_snapshot_that_differs_is_an_assertion` passed there as a
    regression pin.
- Fix push, commit a59e3659, `replica-acceptance` run 50448396607 and
  `oci-acceptance` run 50448396595, x86_64 and arm64 each: all twenty
  shapes at their status in D1's table on Cal.diy and Documenso; G1 and
  G2 failed the fix gate with `reproduction_test` `Unknown`
  (`FixCheckInconclusive(ReproductionTest)`) in all four Documenso runs,
  78.9 to 103.2 s each, since R and C no longer read as assertions and
  T2/F2 never open; C1 still reproduced, 20.8 to 26.3 s. Twenty, the
  env builder rows and the pod-order smoke stayed green.
- Hand mutants of the fix, each killed by the unit tests: the row
  removed, any text after the message accepted, the block read anywhere
  in the text, the `Expected:` form dropped, the text trimmed first, the
  phrase read for jest only, the default path without `__snapshots__/`
  or without `.snap`, D4 out of the fix gate, D4 out of the reproduction
  gate, D4 over `files` only (11 mutants).
- Fix round after review run 1 and QA, hand mutants each killed by the
  unit tests: Node's `<file>.snapshot` path dropped, the ancestor check
  dropped, the top ancestor skipped, ancestors checked for Node's path
  only, an ancestor matched without a `/` boundary, the exact path
  dropped from the `others` check, jest-snapshot's words read in the text
  only (QA X3), and the ``Snapshot ` `` start check dropped (QA X5)
  (8 mutants). Ancestors checked for vitest's path only is equivalent:
  every ancestor of Node's path is one of vitest's too.

## Consequences

- A vitest reproduction that asks only for a snapshot vitest does not
  have, in any of the measured shapes, fails the reproduction gate, and
  a fix that ships the snapshot no longer passes the fix gate:
  `reproduction_test` is `Unknown`, since R and C are not
  `FailedOnAssertion`. A reproduction that writes its own snapshot when
  none is there is not covered (D5, item 6).
- A reproduction test whose default snapshot file (vitest's, jest's or
  Node's) is on the base, or one of whose ancestors is a symlink, a
  gitlink or an uncitable file there, fails the job before any pod in
  both gates.
- A snapshot that differs is still an assertion, so a test that pins a
  snapshot the base disagrees with still reproduces.
- The rows read vitest 4.1.8 and 4.1.12 (D5, item 5).
- The scratch pods of both vitest replicas run twenty more files, and
  `replica::documenso` runs the three snapshot gates.

## Alternatives considered

- **A patch-policy rule against snapshot files (option (a) of #354).**
  Simpler to audit, but in the planning sample (`gh pr list --state merged
  --search "fix in:title"`, titles starting `fix`: Cal.diy 291, Documenso
  295, Twenty 130, 716 fixes) it refuses 4 of 716 human fixes, all in
  Twenty (jest), 2 of them adding a snapshot file, and 0 of the 586 in the
  two vitest repositories; and it misses `toMatchFileSnapshot` at any path
  and custom resolvers. The issue's third criterion needs the map to
  change anyway. Rejected (operator, STOP 1).
- **vitest's JSON reporter.** It carries the expected value apart, but
  it would be a second reader of agent-influenced output in an
  always-review crate, beside the JUnit one every gate already reads.
- **A marker from a reporter of ours.** Rejected for ADR-096's reasons:
  the reporter runs in the pod beside the code under test.
- **A scan of the reproduction test for snapshot matchers.** A computed
  name (`expect(x)[name]()`) and a wrapper bypass it.

## Accept when

Both legs of `replica-acceptance` (Cal.diy and Documenso) and
`oci-acceptance` are green on the fix commit: every shape gives the
status of D1's table with its raw form, G1 and G2 fail the fix gate with
`reproduction_test` `Unknown`, and C1 reproduces.
