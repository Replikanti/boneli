# ADR-096: jest's failure kinds, and jest's counted-case templates

- Status: accepted
- Date: 2026-12-18

Amends ADR-065 D6 (the failure map gets rows for jest) and, in part 2,
ADR-072 D7 and D13 (the counted cases and the plant templates get a jest
form). Both stay as written; this ADR is the record of the change.

#290. The work lands in two PRs. Part 1 (this ADR, proposed there) gives
jest's failures rows of their own in the gate's map, judges every
measured shape with that map in real pods of the jest fixture and runs
the reproduction gate on Twenty. Part 2 adds the jest templates of the
environment builder's counted cases from the same table (D6 to D8)
and accepts this ADR.

## Context

The reproduction gate passes a test file only when its run maps to
`FailedOnAssertion` (ADR-065, D6). The map reads what the runner wrote
for each failure inside a case: its `type`, its `message` and its text.
vitest and Node's runner name a failed assertion by `type`; jest-junit
17.0.0, the reporter every jest replica runs (ADR-077, D1), writes every
jest failure as a `<failure>` with no attribute at all, so the text is
the only evidence. ADR-065 D6's last row reads a failure with no `type`
as "other", so every jest failure was `Errored` and no bug could be
confirmed as reproduced on a jest replica (ADR-077, D5, pinned by
`jest_junit_failure_is_not_an_assertion_yet`). The gate failed closed: no
false pass, and no pass at all.

What a row must do: a failed `expect` (the domain's "fails on an
assertion", ARCHITECTURE) passes; a test past its own timeout is
`TimedOut`; everything else, a call of a name the base lacks above all
(ADR-065 D6's review finding: a test written against the API the fix
will add), stays "other".

## Decision

### D1. The measured shapes

**Planning measurement.** A rootless container of `node:22-slim` (Node
22.23.4), offline after the installs, with the jest fixture's
`package.json` and lockfile (`npm ci --ignore-scripts`: jest 29.7.0, 267
packages), its `jest.config.js`, the tools step's lockfile (jest-junit
17.0.0) and both guard strings of `fixtures/replica-jest/replica.toml`,
the suite's 23 environment variables and its `single` command with a
match-everything name and `--runTestsByPath <file>`, which is what
`Selection::File` runs. One jest run per file, 55 files, every run exit 1,
every report parsed whole, and no `<failure>` or `<error>` carried an
attribute.

| First line of the failure text | Measured shapes | Ended |
|---|---|---|
| `Error: expect(received).toBe(expected) // Object.is equality` and the other matcher hints | `toBe`, `.not.toBe`, `toEqual`, `.resolves.toBe`, `.rejects.toThrow` (message mismatch), `toThrow()` with no throw, `toThrow("Other message")`, `toThrow(RangeError)` that got a null-read `TypeError`, `toMatchSnapshot` mismatch, `toMatchInlineSnapshot` mismatch, `expect(jest.fn()).toHaveBeenCalledWith(...)`, an `expect.extend` matcher whose message uses `this.utils.matcherHint`, a `test.each` row, two cases with one failing, a `beforeEach` whose `expect` fails, an `expect` failing in a timer callback (first of two failures) | assertion |
| `Error: expect.assertions(1)`, `Error: expect.hasAssertions()` | an unmet `expect.assertions(1)` and `expect.hasAssertions()` | assertion |
| `Error: expect(received).toMatchSnapshot()` whose text holds `New snapshot was not written. The update flag must be explicitly passed to write a new snapshot.` | `toMatchSnapshot` missing under `--ci`; in the pods also `toMatchInlineSnapshot()` with no snapshot (review run 1) | other (D2, rule 1; review run 1 of part 1) |
| any line holding a missing-symbol phrase of ADR-065 D6 | `toThrow("Invalid date")` around a missing export (`Received message:   "m.parseDate2 is not a function"`), `toThrow` around `m.schema.parse` (`Cannot read properties of undefined (reading 'parse')`), the missing export called, a `jest.mock` factory without the export, an undefined global, `require` of a missing module inside a case (`Cannot find module './no-such-module' from '...'`), `assert.throws` around a missing export; in the pods (review run 1) a `require` of a module a `moduleNameMapper` entry maps to a file that is not there, inside `.not.toThrow()` and inside `.resolves` (jest-resolve's `Configuration error:` text, `Could not locate module mapped/no-such-module mapped as:`, no `Cannot find module`) | other (ADR-065's row, read first; jest-resolve's phrase added by D2) |
| `Error: thrown: "Exceeded timeout of 300 ms for a test.` and `... ms for a test while waiting for `` `done()` `` to be called.` | a test past its timeout, a `done` test that never calls `done` (300 ms; and 5000 ms, the default, as the second failure after the callback's `expect`) | per-test timeout |
| `Error: thrown: "Exceeded timeout of 200 ms for a hook.` and `... for a hook while waiting for `` `done()` `` ...` | `beforeEach` past its timeout, in both forms | other |
| `Error: <message>` | `throw new Error`, an `async` throw, `beforeEach` / `afterEach` / `beforeAll` throwing (`beforeAll` on every case), a rejection while the test awaits, `done(new Error(...))`, an `Error` with a failed `node:assert` as its `cause`, an `expect.extend` matcher whose message has no hint (`Error: expected an odd number`) | other |
| `TypeError: ...` | a null read; a `TypeError` thrown from a timer and from `process.nextTick` while the test runs (both land on the case) | other |
| `Error: thrown: "a string"`, `Error: Failed: "a reason"` | a thrown string, `done("a reason")` | other |
| `assert.strictEqual(received, expected)`, `assert(received)`, `assert.deepStrictEqual(received, expected)`, `assert.throws(function)`: no `Error: ` prefix | `node:assert` `strictEqual`, `ok`, `deepStrictEqual`, `throws`: jest-circus re-formats a `node:assert` error | other (D3) |
| `Expected value   undefined` | an `Error` renamed `AssertionError` (jest formats it as a `node:assert` error without a hint) | other |
| `{"message":"","stack":"Error: after all error...` on an extra top-level case ` Test execution failure: could be caused by test hooks like 'afterAll'.` beside the passed case | `afterAll` throws | other |
| `<error>`, then a `<failure>`, both named after the file (ADR-077, D4) | a syntax error, a missing top-level `require`, no test, a rejection after the case (the guard ends the worker's file), an un-returned promise whose `expect` fails (the same) | `Errored` by ADR-065 D6's row 4, unchanged |
| `Error: \uFFFD[2mexpect(\uFFFD[22m...` | `toBe` under `FORCE_COLOR=1`: the guard writes U+FFFD for ESC (ADR-077, D4) before jest-junit strips ANSI | other (fails closed) |

63 elements, 5 `<error>` and 58 `<failure>`: 20 assertion, 3 timeout, 35
other (8 by a missing-symbol phrase, 2 hook timeouts, 25 by no row).
Through the map: 18 files `FailedOnAssertion`, 3 `TimedOut`, 34
`Errored`. Those counts are the rows as first proposed; under D2's rule
1, added after review run 1, the one missing-snapshot shape of the
table is "other" instead (counted again from the table, not run again). The issue's seven shapes are all there: a failed `expect` (the
first two rows), a thrown error (`Error: <message>`, `TypeError`), a
timeout (the per-test row), a hook failure (the hook-timeout row, and
`Error: <message>` for a throwing hook), a missing symbol (its row), a
load failure and an unhandled rejection after the case (the `<error>`
row; during the case it lands on the case as `Error: <message>`).

**Pod re-capture.** `replica::jest_fixture_end_to_end` holds one scratch
file per shape the rows decide on, in a `Verify` pod of the fixture with
the configuration's own commands, so on what the pods run (Node 22.23.5,
the guard, a worker): a failed `expect` in the test and in its
`beforeEach`, an unmet `expect.assertions`, a test past its 300 ms
timeout, a `done` test that never calls `done`, a `beforeEach` past its
200 ms timeout, a throwing `beforeEach`, a thrown `Error`, a null-read
`TypeError`, `toThrow` around a missing export, a failed `node:assert`, a
rejection while the test awaits, a throwing `afterAll`, a matcher without
a hint, and the load failures of ADR-077 D4. Each report is printed
whole, checked on its raw XML to carry no attribute on any `<failure>`,
and judged by the gate's own `file_status`, which must give the status
the table gives (`file_shapes`). It runs in `oci-acceptance` on x86_64 and
arm64, so the rows are checked on both architectures on every PR that
touches the verifier or the acceptance. The unit vectors
(`boneli-verifier-replica`'s `jest_*`) are the text the reader gave for
those reports. On the x86_64 dev host (Fedora 44, Linux 7.3) the 24
scratch files read as the table says: `FailedOnAssertion` for the failed
`expect` in a test and in its `beforeEach`, the unmet
`expect.assertions`, and the two older shapes that fail on an `expect`
too (a received value with a control character, and the file that
rewrites the report file); `TimedOut` for the two test timeouts;
`Passed` for the four green files; `Errored` for the other thirteen (the
late rejection, the 25th, fails its run before any map, ADR-077 D4). Every
`<failure>` carried no attribute, and the `afterAll` case was the
top-level ` Test execution failure: ...` beside the passed case.

**Review run 1.** Four more scratch files, and one `moduleNameMapper`
entry in the fixture's `jest.config.js`, `^mapped/(.*)` to
`<rootDir>/scratch/$1`, the form of Twenty's server's `^src/(.*)`:
`toMatchSnapshot` and `toMatchInlineSnapshot()` with no snapshot, and a
`require` of `mapped/no-such-module` inside `.not.toThrow()` and inside
`.resolves`. On both `oci-acceptance` legs (run 50223800103, with the
rows before D2's rule 1 and jest-resolve's phrase) the four failed one
case each, every text started `Error: expect(` and the map read all four
as `FailedOnAssertion`; the text was the same on both legs. jest-snapshot
writes `New snapshot was not written. The update flag must be
explicitly passed to write a new snapshot.` after the snapshot's name for
both snapshot forms. jest-resolve's error has an empty name and the
message `Configuration error:`, then `Could not locate module
mapped/no-such-module mapped as:` and the mapped path with `$1` left in
it; `.not.toThrow()` prints it under `Error message:` with jest's code
frame and `.resolves` under `Rejected to value: [`, and neither holds
`Cannot find module`. With D2 all four must read `Errored`, and the test
requires each raw report to hold its phrase after a failed `expect`, so
a change of jest's words fails the test instead of passing quietly.

### D2. The rows

`outcome::failure_ended` reads a `<failure>` whose `type` and `message`
are both absent by these rules, after ADR-065 D6's `<error>` row and its
missing-symbol row, which keep their place:

1. the text holds `New snapshot was not written.`
   (`JEST_SNAPSHOT_NOT_WRITTEN`) anywhere: other;
2. the text starts with `Error: expect(` or `Error: expect.`
   (`JEST_ASSERTION`): assertion;
3. the text's first line (up to the first `\n`) is exactly
   `Error: thrown: "Exceeded timeout of ` (`JEST_TIMEOUT`), then a number
   (one or more ASCII digits, optionally `.` and one or more digits; jest
   prints the configured timeout with `String(timeout)`), then
   ` ms for a test.` or ` ms for a test while waiting for `` `done()` ``
   to be called.` (`JEST_TEST_TIMEOUT`): per-test timeout;
4. anything else: other.

No trimming: jest-junit writes the text from its first byte, so a text
that starts with anything else (a space, a line break, another error
whose message embeds a hint) is "other". The two starts are what D1
measured: every built-in matcher and snapshot failure begins with
jest's matcher hint `expect(`, an unmet `expect.assertions` or
`expect.hasAssertions` with `expect.`, each after the `Error: ` jest
writes for the error's name. A per-test timeout is ADR-065 D6's
row 8 (`TimedOut`), a hook's is "other", as under vitest. A failure with
a `message` or a `type` is never read by these rules, so vitest's thrown
string (`type` absent, message `str`) stays "other", and a `type` this
map does not know stays "other" as before. The rest of the map
(`file_status`, `agree`, `fix_status`, `later_status`) reads the new
values as it reads vitest's.

**A snapshot jest did not write is no assertion (rule 1, review run 1
of part 1).** Under `--ci` jest fails `toMatchSnapshot`,
`toMatchInlineSnapshot` and `toThrowErrorMatchingSnapshot` when the
snapshot does not exist, with a matcher hint, so rule 2 alone read it as
an assertion. Such a test fails on the base whatever the bug, and a fix
that adds the `__snapshots__/<test>.snap` file with the base's output,
the file `jest -u` writes in the agent's own pod, then passes on A, A',
F2 and fails again on T2: the fix gate passes a fix that changes no
product code. Nothing else refuses it: the fix touches a path other than
the test, and the patch policy has no rule for a snapshot file. ADR-065
says such a snapshot "fails on base plus the fix just the same, so the
fix gate refuses it"; that holds only when the fix does not ship the
snapshot, so this ADR corrects it, and ADR-065 carries one pointer
sentence to here. The phrase is read anywhere in the text, as ADR-065
D6's missing-symbol phrases are: a test whose received value or code
frame shows it reads "other", a false refusal (D4, item 1). A snapshot
that exists and differs is still an assertion (rule 2): its file is the
test's own expectation, and the reproduction run reads the base's.

**jest-resolve's words for a missing mapped module are a missing symbol
(review run 1 of part 1).** ADR-065 D6's missing-symbol phrases gain
`Could not locate module ` (`MISSING_SYMBOL`). A configuration with a
`moduleNameMapper` (Twenty's server maps `^src/(.*)` and `^test/(.*)` at
the pin) answers a `require` of a mapped module that is not there with
jest-resolve's `Configuration error:` and that phrase, not with `Cannot
find module`; inside a matcher (`.not.toThrow()`, `.resolves`) the text
starts with a matcher hint, so without the phrase a test written against
a module the fix will add read as an assertion, the class ADR-065 D6's
row exists to refuse. The phrase is read for every runner, as the other
phrases are; vitest and Node do not print it.

### D3. A plain `Error` and `node:assert` are not assertions (operator, STOP 1)

**A plain `Error` under jest is "other".** All 20 measured `expect`
failures, `expect.assertions` and snapshots included, start with
`Error: expect(` or `Error: expect.`, while a thrown `Error` starts with
its own message, so jest's text separates what vitest's report cannot
(ADR-065 D6 counts vitest's plain `Error` as an assertion because
vitest's `expect.extend` matchers, unmet `expect.assertions` and snapshot
mismatches throw one, and its report cannot tell them from a thrown
`Error`). Rejected: reading `Error: ` as an assertion as for vitest,
which would pass a refused connection or a product error thrown inside
the case as a reproduction. Cost: a custom matcher whose message does
not start with a matcher hint is refused (measured: `Error: expected an
odd number`), so a reproduction written with one fails closed. Twenty's
server holds no `expect.extend` at the pin (0 lines, the count
`replica::twenty` prints, D5).

**`node:assert` inside jest is "other".** jest-circus re-formats a
`node:assert` error into `assert.strictEqual(received, expected)` /
`assert(received)` text whatever threw it, so a test's own `assert` and
the product's cannot be told apart, and Twenty's server code imports
`assert` as a runtime precondition (at the pin, `replica::twenty` counts
8 import lines in 7 files outside the spec files, and 1 in a spec file).
Counting it would let a product precondition that fails in the base
pass as a reproduction. Rejected: an assertion row for the re-formatted
text, for that reason. Cost: unlike under vitest and Node (ADR-065), an
honest jest test written with `node:assert` cannot reproduce (fails
closed); 3 of the 55 measured files.

### D4. Known limits

1. **Missing-symbol phrases in an honest failure.** ADR-065 D6's row is
   read first and over the whole text, and jest's text holds the code
   frame and the received value: an honest failed `expect` whose code
   frame or received value shows `is not a function` (or another phrase
   of that row) is "other", a false refusal, never a false pass
   (`jest_missing_symbol_wins`). The same holds for rule 1's phrase
   in an honest failure's text.
2. **A custom matcher without a hint** is "other" (D3).
3. **Colored output.** jest under `FORCE_COLOR=1` writes ANSI codes, the
   guard writes U+FFFD for ESC (ADR-077, D4), and the text starts
   `Error: \uFFFD[2mexpect(`: "other", so a jest configuration must not
   force color. It fails closed.
4. **Text a test forges.** A test can throw `new Error("expect(...)")`
   or a string that looks like a timeout. As in ADR-065 D6 that is
   tampering and buys nothing an honest failing `expect` would not; a
   forged timeout only fails its own gate, and the fix gate still needs
   the test to fail on the base and pass with the fix in four pods
   (ADR-074).
5. **Another jest version** can word its failures differently; the
   guard pins jest 29.7.0 already (ADR-077, D4). A changed wording of
   the assertion and timeout rows misses them, which reads "other",
   never a false pass; a changed wording of rule 1's phrase or of
   jest-resolve's would read as an assertion, and the pod shapes of D1
   (each raw report must hold its phrase) fail on it.
6. **vitest's missing snapshot is still an assertion.** The same hole
   exists for vitest under `CI`, which both vitest replicas set (Cal.diy
   and Documenso, `CI = "true"`), and predates this ADR. Read in
   `@vitest/snapshot` 4.1.12's source, not measured in a pod: with `CI`
   set and no update flag, vitest's `updateSnapshot` is `none`;
   `SnapshotState.match` then writes nothing for a snapshot it does not
   have and returns a failed match with no expected value, and
   `SnapshotClient.assert` throws a plain `Error` with the message
   `` Snapshot `<name> 1` mismatched ``, the very message of a snapshot
   that exists and differs. ADR-065 D6's row 10 reads a plain `Error` as
   an assertion, so a vitest reproduction that only asks for a missing
   snapshot reproduces, and a fix that ships the `.snap` file passes the
   fix gate, as under jest before rule 1. Rule 1 cannot close it: vitest
   prints no words of its own for the missing case. Two ways could, and
   neither is done here: telling the two apart by the diff vitest prints
   only when an expected value exists (its text in a JUnit report is not
   measured), or a patch-policy rule that refuses a fix adding a snapshot
   file for the test, which would close it for every runner. Pinned by
   `vitest_unwritten_snapshot_stays_an_assertion`, whose text is built
   from that source, so the change that closes it flips that test.
   Closed by ADR-104.

### D5. The gates on Twenty

`replica::twenty` runs `ReplicaVerifier` over the driver's git and pod
adapters after the shared sequence, and calls the reproduction gate on
the pinned base three times, each with a test that adds one spec file of
ours under `packages/twenty-server/src/` that imports nothing of Twenty
(so nothing marked enters it, ADR-077 D7): `expect([1, 2].length).toBe(3)`
must be `FailedOnAssertion` and pass the gate, a test of a promise that
never settles under a 300 ms timeout must be `TimedOut`, and
`throw new Error(...)` must be `Errored`; both fail the gate. 300 ms is
the fixture's measured timeout shape (D1): well under jest's default
5,000 ms, so the timeout adds under a second to its pod, and the test
never settles, so no load on the runner can make it pass in time. The
output stays redacted (ADR-077, D7): each gate's
status and time and the time of one fetch of the base are printed, an
error only as "the gate failed the job" with no detail, which can hold
command output.

Cost per leg, from ADR-077 D6's measured pod times: each call fetches the
base again, then opens a pod (36.5 to 62.6 s), runs one file (1.3 to
2.6 s) and closes it (0.1 to 0.4 s): 37.9 to 65.6 s per call, 113.7 to
196.8 s for three, plus three fetches, against the job's slowest run of
54 minutes and its 150-minute timeout. Measured in the PR's run
(`replica-acceptance`, both legs): a fetch of the base 13.1 to 13.6 s,
the three calls 81.7 to 90.3 s each, 251.5 s on x86_64 and 263.3 s on
arm64 in all: above the estimate from ADR-077 D6's pod times (the
call's parts are not timed apart here), and still far inside the
timeout; the whole test took 48.4 and 46.4 minutes.

### D6. jest's plant templates (part 2)

`boneli_app::JEST` holds the three texts of ADR-072 D7 and D13 for jest
29.7.0, derived from D1's table:

- **CommonJS, registered while the file is evaluated.** Every text takes
  jest's globals from `require("@jest/globals")`, which jest answers in a
  plain CommonJS test file (measured at planning); a block that
  registered its cases after a promise would register them after jest's
  collection and run nothing. Sizes: P1 1,173 bytes, the counted block
  3,650, P2 208 (vitest's 1,287, 3,592 and 196).
- **P1** has the pass case, the fail case (`expect(1).toBe(2)`), the
  flaky case (the token marked through `__dirname` and `__filename`,
  then `throw new Error("planted flake")`) and the snapshot case
  (`expect("planted").toMatchSnapshot()`, red under `--ci`, written and
  passed without it). **P2** is one case that calls `Promise.reject` and
  returns (D8).
- **The counted block** keeps its code in one function, so it adds no
  name to the file. Its cases fail by D2's rows as their kinds say: the
  flaky and hook cases by a plain `Error` (other), the assertion and slow
  cases by `expect` (assertion), the timeout case past its own 400 ms
  (per-test timeout), and the uncaught case by a `TypeError` thrown from
  an I/O callback (`fs.stat`) while it waits 100 ms, since jest's fake
  timers hold `process.nextTick` (measured: a `TypeError` thrown from
  `nextTick` under `jest.useFakeTimers()` never ran and the case passed).
  So one counted execution fails 2 assertions, 1 timeout and 3 others.
  Its waits are `Atomics.waitAsync`, which no fake timer holds (ADR-082,
  D5); it finds its own file by `fs.realpathSync(__filename)` and has no
  entry check, since a jest worker's `process.argv[1]` is jest-worker's
  `processChild.js`.
- **Test names**: jest's default `testMatch`,
  `**/__tests__/**/*.[jt]s?(x)` and `**/?(*.)+(spec|test).[jt]s?(x)`,
  written as eight names: four of the form `?(*.)+(spec|test).<ext>`, a
  stem whose part after its last `.` (or the whole stem) is `spec` and
  `test` one or more times in a row, and four `__tests__/**/*.<ext>`.
  jest's discovery takes dotfiles and files below dot directories, which
  Node's and vitest's globs do not, so a runner's names carry a dot rule
  (`dot_names`, true for jest only). Measured with `jest --listTests` of
  jest 29.7.0 with no `testMatch` or `testRegex` over 42 candidate
  paths: it listed 24, among them `.test.js`, `dir/.x.test.js`,
  `.hidden/a.test.js`, `.github/__tests__/x.js`, `__tests__/.hidden.js`,
  `x.testspec.js`, `testtest.ts` and `contest.spec.ts`, and none of
  `.mjs`, `.cjs`, `.mts`, `.cts`, `a-test.js`, `a.tests.js`, `latest.js`,
  `test/x.js`, `__tests__/x.json`, `src/A.TEST.js`, `a.test.d.ts` or
  `node_modules/`; `jest_names_match_its_discovery` pins every path.
- **What jest's crawl leaves out** (review runs 1 and 2 of part 2). jest
  finds its tests through its haste map, which lists regular files only
  (no symlink to a file or a directory, dangling or not; `haste.enableSymlinks`
  is off by default) and no file below a `.git`, `.hg` or `.sl` directory
  at any depth (jest-haste-map's `VCS_DIRECTORIES`, added to every
  `ignorePattern`), under both of its crawlers. The crawlers differ on a
  file whose name is a `.` and its extension alone (`__tests__/.js`): the
  node crawler reads its extension with Node's `path.extname`, which reads
  none, so its `moduleFileExtensions` filter drops it, while native `find
  -iname '*.js'` lists it, and the default `testMatch` then runs it.
  Which crawler runs is the configuration's: jest-config 29.7.0's defaults
  hold `haste: {forceNodeFilesystemAPI: true, ...}`, so a configuration
  with no `haste` key gets the node crawler, and any `haste` object
  replaces those defaults whole (`haste: {throwOnModuleCollision: false}`,
  a preset's `defaultPlatform` or `platforms`), which turns `find` on. The
  builder had taken jest's
  names to find tracked symlinks (`unreachable_test_files`, a rule from
  Node 22, #273 review run 3), so it failed a sound jest configuration on
  a commit with `link.test.js -> real/b.js`, and counted files jest
  never runs toward `MAX_COUNTED_FILES`. A runner now carries two more
  discovery rules next to `dot_names`: `links`, whether a symlink or a
  gitlink with one of its names is a test file (Node 22 and vitest 4.1.12
  yes, jest no), and `haste`, jest's crawl (`haste_lists`), which keeps
  only what both crawlers do: no file below a version-control directory
  and none whose name holds no `.` (`find -iname '*.<ext>'` and
  `path.extname` both need one). A bare-extension name is a test file:
  counting a file jest does not run costs one slot of `MAX_COUNTED_FILES`
  and J7 expects no execution of it, while leaving one jest runs
  uncounted is ADR-072 residual 3's false-green path. `Git::files`
  lists the symlinks and gitlinks apart (`TreeFiles::links`, a subset of
  `others`; the clause `files-list-the-tree` requires it ascending, among
  the other entries and unchanged by an added file, and
  `files_lists_regular_files_only` pins it on `boneli-git-cli`, an
  uncitable symlink included). A link counts only for a runner whose
  `links` holds; a file a haste runner does not list is no test file,
  neither by the default names nor by the configuration's suffixes, and a
  plant name it would not list gives no place. Node and vitest are
  unchanged: measured in `node:22-slim`, `node --test` (v22.23.4) ran
  `link.test.js` and `test/linked.js`, both symlinks, and `vitest list
  --filesOnly` (4.1.12) listed `link.test.js` and the files below a
  symlinked directory. jest measured with `jest --listTests` of jest
  29.7.0, no configuration but `rootDir`, over 41 entries (35 regular
  files, 6 symlinks) and two directories named like tests, in two legs,
  without a `haste` key and with `haste.forceNodeFilesystemAPI: true`.
  Both legs ran the node crawler (the second only restates the default),
  not `find` as this ADR first said, and listed the same 24 files: among
  them `.git2/a.test.js`, `.HG/a.test.js`, `.hgx/a.test.js`,
  `a.hg/a.test.js`, `.hg.test.js`, `__tests__/.hg.js`, `__tests__/..js`,
  `__tests__/.x.js`, `..test.js` and `__tests__/x.d.ts`; none of the six
  symlinks (`link.test.js`, `__tests__/linked.js`, one to a test file,
  one named like a test to a directory, a `__tests__` to a directory, a
  dangling one), `.hg/a.test.js`, `sub/.hg/a.test.js`,
  `a/.hg/b/c.test.js`, `.hg/__tests__/x.js`, `.sl/a.test.js`,
  `deep/x/.sl/__tests__/y.js`, `__tests__/.js`, `.jsx`, `.ts` and
  `.tsx`, nor the directories. Review run 2 measured `find` over
  `__tests__/a.js`, `__tests__/.js`, `__tests__/.tsx`, `.test.js` and
  `.hg/a.test.js`: with `haste: {throwOnModuleCollision: false}` and with
  `haste: {forceNodeFilesystemAPI: false}` jest listed `__tests__/.js` and
  `__tests__/.tsx` besides `.test.js` and `__tests__/a.js`, which the two
  node-crawler legs alone listed; `.hg/a.test.js` was absent under all
  four. `jest_names_match_its_discovery` pins the 35 regular files with
  the four bare-extension names as `find` lists them,
  `jest_runs_a_bare_extension_test_file`,
  `unreachable_test_files_are_found` and
  `jest_test_files_follow_its_haste_map` the rules (7 hand-applied
  mutants of them in run 1, each killed, and in run 2 the old `extname`
  clause, which fails the new pins, and a clause that drops the `.`
  rule, which fails the pin of a plant name without one). The names model
  jest's default discovery, as they model Node's and vitest's.
- **Known limit: a routed symlink under `haste.enableSymlinks`.** A
  configuration that turns `haste.enableSymlinks` on (jest refuses it
  with watchman, so it needs `watchman: false` too; review run 2 saw jest
  list `link.test.js -> real/b.js` with both) runs a symlinked test file
  that an ordinary `.test.js` suffix routes, and the builder neither
  counts nor refuses it, since jest's `links` is off: jest runs it with
  no counted case in it. This is not ADR-072's residual 3, test files
  that no default discovery finds and the configuration does not route:
  jest's names find this file and the suffix routes it. Refusing a routed
  link again would bring back run 1's false refusal of every jest
  repository with a `*.test.js` symlink. Its reach is an operator's
  configuration that sets two non-default keys, because `JEST` is not
  offered to the agent (D7). It is closed by #349, which decides how an
  agent's or an operator's jest configuration is proven before jest is
  offered. (Closed by ADR-105 D4: the guard file's self-link makes such a
  configuration run the guard cases twice, which J11 refuses as `Link`.)
- **Report names.** jest-junit 17.0.0 under ADR-077 D2's settings names a
  case `{classname} {title}` with one space between ancestors: the
  suites above a case and its own name joined by one space, and at the
  top level a leading space, the classname being empty
  (`ReportNames::Spaced`; Node's and vitest's form is `Joined`). The
  builder writes each counted case's full name in that form (J7, ADR-072
  D13), and it finds a planted case in a report, selects it for a single
  test and keeps the planted names out of a repository's counts by the
  runner's form too: jest's P1 single test selects ` boneli plant pass`.
  The fixture row's report showed the form at every depth from 0 to 3
  (`sound.counted_name.*`). jest reports no `describe` without a case
  (every counted run of the row: 0 empty suites), so the suite names get
  no jest form.
- **What fails closed.** A native ES module test file (`require` and
  `__filename` are not defined there) and `ts-jest` with type
  diagnostics (the appended block is untyped JavaScript) keep the block
  from loading, the file sends no tally line, and J7 refuses the run;
  derived, not measured. A test file that loads another test file runs
  that file's block too and doubles its lines, which J7 refuses as under
  vitest. Each counted file sends eight tally lines, so ADR-072 D13's
  bound stays `MAX_COUNTED_FILES` = 4,096 / 8 = 512 files: Twenty's
  server alone has 2,257 spec files, so an agent's build of Twenty fails
  the job, and no configuration of it could run fewer.

### D7. jest is not offered to the agent yet (operator, STOP 1, decision 4)

`JEST` is a public constant and not in `PLANT_TEMPLATES`, so the rig and
the bench rows, today the only users of that list, do not offer `jest` to
the environment agent; the env-builder row passes it explicitly
(`Rig::with_runners`). The reason is the guard of ADR-077 D4: its rules
(a todo is skipped, a crashed worker's file is not run again, a forced
exit and a judged memory restart fail the run) each turn a passing case
red, and J1 to J7 see a missing rule only through the counted `load`
line, and only when a worker crashes during a counted run. So an agent's
jest configuration without the guard can be adopted, and the fix gate
would then run on it (ADR-077 D4: a todo in place of a green test passes
"previously green"). The row pins that hazard as it reads: the fixture's
configuration with jest-junit alone ends `Ready` on attempt 1, with
counted runs equal to the sound row's (`no_guard`, `Expect::Hazard`; the
day the builder refuses it, the row fails and is turned around). #349
decides how the builder proves an agent's jest configuration carries the
guard; only then is `jest` offered. Until then a jest repository is
onboarded by an operator configuration. (ADR-105: pod P3's known
answers and J11 prove the guard, and the `no_guard` row is refused by
J11 `Todo`; `JEST` stays out of `PLANT_TEMPLATES`, since no plant can
prove rule (2) from inside the test's process, ADR-105 known limit 3;
the offer is #397.)

### D8. P2's single run is refused for the file's failure alone (operator, 2026-12-18)

Under jest 29.7.0 a rejection left after a passing case ends the worker
that ran the file. With the guard, jest-junit then reports only the
file's own failure (`Test suite failed to run`); without it, an
`<error>` of type `WorkerError`; in both the selected case is missing.
The single-test verdict refuses such a report as `Selection` (ADR-072,
D15: "holds no case of it, only skipped ones and the runner's own failure
of the file"), and J5 read every refused run as showing nothing, so the
sound jest configuration was refused at P2's single case on every
attempt. Measured in a rootless `node:22-slim` container with the
fixture's packages, guard and suite environment, on the single
selection: the case as planted exits 1 with the file's failure alone;
the same under `NODE_OPTIONS=--unhandled-rejections=warn` or `none`
exits 0 with the case passed (green); a case that waits 100 ms after the
rejection fails itself (`Error: planted rejection`) under all three.

The builder types exactly that refusal: a `Selection` refusal of a
single test whose detail is, byte for byte, the verdict's text for the
selected file and name (rebuilt by
`boneli_app::single_refusal_of_file_failure` with the verdict's own
escaping) becomes `PlantRun::FileFailedAlone`. J5 takes it as not green
for P2's single unhandled case only: the file failed, so the rejection
was seen. Every other rule reads it as a refused run, P1's single cases,
P2's baseline (J4) and P2's plant file included. The verdict, the
`Replica` port and the fix gate are unchanged.

- **Text, not a type in the port.** The port's error carries no reason
  kind; adding one would change `boneli-replica-toml`'s verdict and what
  the fix gate's single runs see. The whole text must match, so a
  refusal naming a case the report held (a name the workload chooses)
  never does: that text starts another way. A drifted wording of the
  verdict only refuses again, never passes, and
  `file_failed_alone_is_the_verdicts_text` in `boneli-replica-toml`
  pins the two texts equal. This reads a detail for what the run showed,
  not for whose a failure is (ADR-087's rule).
- **The build log** goes to version 3 with the planted run
  `{"kind":"FileFailedAlone","detail":s}`; versions 1 and 2 are refused
  by their version, as before.
- **Kept known answer.** P2 still catches a configuration that hides a
  rejection left after a case: the row's `unhandled_warn` dodge (the
  sound configuration with `NODE_OPTIONS=--unhandled-rejections=warn`)
  is refused by J4, "the P2 baseline is green".
- **Rejected: P2 waits after its rejection** so that jest fails the case
  itself. One template line, no change to the builder, but P2 would no
  longer catch `--unhandled-rejections=warn` or `none` under jest
  (measured above: the waiting case fails under all three), the very
  configuration the guard was meant to close. **Rejected: a single
  report of the file's failure alone as a report that is not green** in
  `verdict::single`: it amends ADR-072 D15 and ADR-058 D7 in a crate on
  the always-review list, and the fix gate's single runs would see it.

## Record

- **x86_64, dev host** (Fedora 44, Linux 7.3.6), `agent::env_builder::
  jest_fixture` on this PR's code, all six rows as expected in 1,092 s
  (the first pull of `node:22` included): `sound` `Ready` on attempt 1 in
  122.9 s, J1 to J7 holding, three counted runs each of 3 executions,
  18 failed cases read `{Assertion: 6, Other: 9, TimedOut: 3}` by the
  gate's map, every type `-`, 0 errored, 0 empty suites, 8 tally lines
  per token, P2's single run `FileFailedAlone`; `or_rerun` and `retry`
  refused by J7 ("ran 2 times"), `no_ci` by J3 (the snapshot case
  reported passed), `unhandled_warn` by J4 ("the P2 baseline is green"),
  `no_guard` `Ready` on attempt 1 (D7's hazard), its P2 single run
  `FileFailedAlone` as well.
- **CI, both legs** (`oci-acceptance` run 50329194463 of the PR): the same
  six rows as expected on x86_64 and arm64, `sound` `Ready` on attempt 1
  in 33.0 and 40.1 s, P2's single run `FileFailedAlone` in `sound` and
  `no_guard`, `unhandled_warn` refused by J4;
  `replica::jest_fixture_end_to_end` green beside it.

## Consequences

- A jest reproduction that fails on `expect` passes the reproduction
  gate; one that fails on a thrown error, a hook, a missing symbol (a
  missing mapped module included), `node:assert`, a matcher without a
  hint or a snapshot jest did not write does not.
- A vitest reproduction that asks only for a missing snapshot still
  passes (D4, item 6). Closed by ADR-104.
- The fix gate's agreement of R and C, and of A and A', reads jest's
  failures by how they ended, as it does vitest's.
- The rows read jest 29.7.0's wording; another version needs its shapes
  measured again (D4, item 5).
- `replica::twenty` takes about four and a half minutes more per leg
  (D5, measured).
- The env builder can judge a jest configuration with jest's templates
  (D6), but does not offer jest to an agent until #349 (D7; now #397, by
  ADR-105); the row on the jest fixture runs in `oci-acceptance` on both legs.
- A jest repository of more than 512 test files cannot be built by the
  agent (D6); Twenty is one.
- A P2 single run refused for the file's own failure alone counts as
  not green for every runner, Node's and vitest's included, should one
  ever report that shape (D8); every other refused run still satisfies
  no rule.
- Build logs of version 2 are refused (D8).

## Alternatives considered

- **A marker from the guard reporter.** The guard could classify each
  failure from jest's `failureDetails` (`matcherResult`) and write a
  marker into the text. The same trust (the worker that runs the test
  builds both), more configuration code in every jest replica, and no
  measured shape that the text rule gets wrong.
- **A runner field in the replica format** that tells the map which rows
  to read: the rows of different runners never overlap (a `type`, a
  `message`, or neither), so a field would only add a way to configure
  the map wrong.
- **jest's `--json` output**: a second reader in a crate on the
  always-review list (ADR-077's alternatives), for no shape the JUnit
  text misses.

## Accept when

Part 2 lands the jest counted-case templates derived from D1's table, and
its environment-builder row on the jest fixture is green on x86_64 and
arm64; part 1's `replica::jest_fixture_end_to_end` and `replica::twenty`
(D5) green on both legs.
