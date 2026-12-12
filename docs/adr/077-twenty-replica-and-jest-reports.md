# ADR-077: Twenty as the third replica, and jest's reports through the replica format

- Status: proposed
- Date: 2026-12-12

#205. Twenty becomes the third shipped replica, `replicas/twenty.toml`.
Its tests run under jest, the first runner of the format that is neither
vitest nor Node's own: jest has no JUnit reporter, and the checkout's
lockfile does not hold one. This ADR records how the replica gets one,
how it is configured so the checkout cannot change the report, what jest's
reports hold and how the existing rules (ADR-058 D6 and D7, ADR-065 D1 and
D6) read them, and the numbers of Twenty's configuration.

The work lands in two PRs. Part 1 (this ADR, proposed) adds a fixture
project of our own under `crates/boneli-acceptance/fixtures/replica-jest/`
(jest 29.7.0, Twenty's version), its pod test
`replica::jest_fixture_end_to_end` and test vectors captured from it; no
file of Twenty. Part 2 adds `replicas/twenty.toml`, its acceptance and
the redacted output of D7, and accepts this ADR with the measured numbers.

## Context

What #205's plan read and measured at Twenty's
`ba6719924e59decbf1aac5b7714f9eea66768477` (main on 2026-12-11), in
rootless containers on the dev host (x86_64) capped at 12 GiB and 3 CPUs,
with the pinned `node:26` image line (Node 26.15.0 at measurement time):

- The server's tests: 2,257 `.spec.ts` files in `packages/twenty-server`,
  15,942 cases under jest 29.7.0 and `@swc/jest` 0.2.39, upstream's flags,
  offline; 15,923 passed, 4 failed, 15 skipped, 851.5 s with 3 workers and
  a cold transform cache. 3 of the 4 failures are an esbuild bundle under a
  10 s timer in the product code, red alone too; the fourth needed
  twenty-shared's declarations, which the setup builds now make.
- The lockfile holds no JUnit reporter for jest.
- The full install (`yarn install`, 4,045 packages) peaked above 16 GB of
  memory in pod terms; the install focused on the eight workspaces the
  server's tests need (`yarn workspaces focus`) peaked at 2,970,324,992 B
  anonymous plus 6,068,161,511 B in `/tmp`.

What part 1 measured with the fixture, in `Verify` pods of the pinned
`node:22` image (Node 22.23.5) on the dev host, by
`replica::jest_fixture_end_to_end`: jest 29.7.0 and jest-junit 17.0.0 as
installed by D1; the reports it printed are the test vectors of
`boneli-replica-toml`'s `jest_junit_report_reads` and
`jest_junit_load_failure_is_two_cases_named_after_the_file` and of
`boneli-verifier-replica`'s `jest_junit_failure_is_not_an_assertion_yet`.

## Decision

### D1. The reporter

jest-junit 17.0.0 (Apache-2.0, `engines.node >=20`; its 5 dependencies
mkdirp 1.0.4, strip-ansi 6.0.1, ansi-regex 5.0.1, uuid 14.0.3 and xml 1.0.1
are MIT), installed by a prepare step of the configuration's own into
`boneli-tools/` from a lockfile the configuration carries in the step's
environment, with sha512 integrity for all 6 packages, by `npm ci
--ignore-scripts`. The step writes `package.json` and the lockfile with
`printf` (the JSON's braces are doubled in the configuration, the format's
literal brace) and starts with `mkdir boneli-tools` without `-p`: a
checkout that ships the directory fails the step instead of supplying the
reporter (measured: `prepare.step[2]: Code(1); stderr: mkdir: cannot
create directory 'boneli-tools': File exists`, and no layer). The tree is
sealed with every other `node_modules` by discovery and is a runner path
(ADR-065, D2), so a fix that touches it is refused before any pod.

jest-junit is the only reporter on the command line (`--reporters`
replaces the configuration's list), so jest prints no code frame of a
failing test into the command's output (D7). `--reporters` takes every
following argument that is no option (on the dev host, a `test/` after it
was refused as a reporter module), so the commands put it last or before
an option, never before a path.

The fixture's lockfile is 1,996 B in compact JSON, 2,032 B with the braces
doubled, under the format's 4,096 B per string (ADR-058); its tools tree is
133 nodes.

**Why not our own reporter written into the configuration**: code to own
and review per runner, while jest-junit's report fits the reader's element
list (D4) with no reader change (measured). **Why not the checkout's
lockfile**: it has none, and a reporter the checkout supplied would be
code the checkout controls writing the report the gates judge.

### D2. Its configuration

jest-junit's precedence, read in `utils/getOptions.js` and
`utils/buildJsonResults.js` of 17.0.0: its defaults, then the reporter
options, then the nearest `package.json["jest-junit"]` from the working
directory, then the environment, where `getEnvOptions` skips a variable
that is unset or empty. So the suite sets all 20 of its variables, each
non-empty:

| Variable | Value | Why |
|---|---|---|
| `JEST_SUITE_NAME` | `jest tests` | the default, fixed |
| `JEST_JUNIT_OUTPUT_DIR` | `/tmp` | not read when the file is set; fixed |
| `JEST_JUNIT_OUTPUT_NAME` | `junit.xml` | likewise |
| `JEST_JUNIT_OUTPUT_FILE` | `{junit}` | the report's path, as the format gives it |
| `JEST_JUNIT_UNIQUE_OUTPUT_NAME` | `false` | one file at a known path |
| `JEST_JUNIT_CLASSNAME`, `JEST_JUNIT_TITLE` | `{classname} {title}` | D3 |
| `JEST_JUNIT_SUITE_NAME` | `{filepath}` | the file, not a title |
| `JEST_JUNIT_ANCESTOR_SEPARATOR` | one space | jest's own separator of a full name |
| `JEST_JUNIT_ADD_FILE_ATTRIBUTE` | `true` | the reader takes `file` over `classname` (ADR-058, D6) |
| `JEST_JUNIT_FILE_PATH_PREFIX` | `./` | `path.join` drops it, so `file` is relative to `/workspace`, the working directory |
| `JEST_JUNIT_INCLUDE_CONSOLE_OUTPUT`, `..._SHORT_CONSOLE_OUTPUT` | `false` | no test output in the report |
| `JEST_JUNIT_REPORT_TEST_SUITE_ERRORS` | `true` | else a file that fails to load is left out of the report |
| `JEST_JUNIT_NO_STACK_TRACE` | `false` | the failure text keeps jest's message whole for #290 |
| `JEST_USE_PATH_FOR_SUITE_NAME` | `false` | the suite name is set above |
| `JEST_JUNIT_TEST_CASE_PROPERTIES_JSON_FILE`, `..._SUITE_PROPERTIES_JSON_FILE` | `junitTestCaseProperties.js`, `junitProperties.js` | the default names |
| `JEST_JUNIT_TEST_CASE_PROPERTIES_DIR`, `..._SUITE_PROPERTIES_DIR` | `/workspace/boneli-tools/node_modules` | a sealed directory that holds neither file |

The last four matter most: jest-junit `require`s a properties file from
its directory whenever one exists, and the default directory is the
working directory, so a checkout file `junitTestCaseProperties.js` would
run inside the reporter and could write anything into the report.
Measured on the fixture: with a `package.json["jest-junit"]` that moves
the output, drops `file`, changes the name template and leaves load
failures out, and with both properties files planted at `/workspace`
(each writes a marker and adds a property), a single test is green with
the report at `{junit}`, `file` on every case, no `<properties>`, no
marker and nothing at the other output paths.

### D3. Names and selection

A case's name is jest's full name, its ancestors and title joined by one
space, except that a top-level test's name starts with a space: its
`{classname}` (the ancestors) is empty. The single command maps a leading
`^ ` of the pattern to `^ ?`, so the anchored pattern of the report's name
matches jest's name. jest's `-t` is a case-insensitive regular expression
against the full name, and `--runTestsByPath` runs the exact file.

Measured on the fixture: the deepest of three nested `describe`s, a
top-level test, an `it.each` row and a name holding `&`, `<`, `"` and `'`
(entities decoded) are each green as single tests, every other case of the
file `<skipped/>`. Two names that differ only in case (`Adds`, `adds`)
select each other, so the other one runs and the selection is `Selection`,
never green (fail closed). jest-junit fills its templates with
`String.replace`, so a title holding `$&`, `` $` ``, `$'` or `$$` is
written changed: `costs $& more` is reported as `costs {title} more`. Its
report name selects nothing (jest skips the case: not green), and jest's
own title runs the case, which the report then names otherwise, so a case
that was not selected passed: `Selection`. `Selection::File`'s
`MATCH_ALL` works in `-t` unchanged. A name with a line break is written
into an attribute, where XML reads the line break as a space: the report's
name is not jest's, the file runs green as a whole, the report's name as a
single test selects a case jest skips (not green), and jest's own name is
refused before anything runs (ADR-065, D1).

### D4. Outcomes

Measured on the fixture with jest 29.7.0 and jest-junit 17.0.0:

- A skipped test (`test.skip`, a test outside `-t`) is `<skipped/>`.
- A failing test is `<failure>` with no `type` and no `message`
  attribute; its text is jest's message and stack (D5).
- A file that does not parse, one with a missing `require` and one that
  registers no test are each **two** cases named after the file (its path
  relative to the workspace), both of class `Test suite failed to run`:
  first an `<error>` with jest's message (`Errored`), then a `<failure>`
  whose text is the suite's execution error as JSON (`{}` for a syntax
  error), which jest-junit adds for every suite with an execution error;
  exit 1, suite `errors="1"`. #205's plan expected one `<error>` case; the
  second case changes no verdict (`Errored` wins in ADR-065 D6's map, and
  a file case that failed is never a pass under ADR-065 D1).
- `test.todo` gets no child element and reads `Passed`, so a file of a
  passing test and a todo is green. The gates fail closed on it: a todo
  never fails on the base, and ADR-013's disabled-test layer refuses an
  added `.todo` in a fix. Twenty's server specs hold none (read).
- A passing case that leaves a promise rejected and unhandled, run as a
  single file (jest runs one file in band), ends jest's process before
  any reporter runs: exit 1 and no report, so `NoReport`, never a pass.
  What the same file does inside a run of several workers is input for
  #290.
- A failure in `afterAll` adds a failed case (read in
  `buildJsonResults.js`; not measured).

### D5. Failure kinds (known limit)

jest-junit writes no `type` on any failure, so ADR-065 D6's map reads every
jest failure as "other" and the reproduction gate as `Errored`: a Twenty
run fails closed at reproduction until jest's failures get rows of their
own. Pinned by `jest_junit_failure_is_not_an_assertion_yet` (a captured
`expect(1).toBe(2)`, `Errored`). The baseline, single tests and the fix
gate's mechanics are unaffected. Closed by #290, which measures jest's
shapes as ADR-065 did for vitest and Node and flips that test.

### D6. Twenty

Measured by #205's plan, to be confirmed on both legs by part 2:

- **Scope**: the server's unit suite only; no service, no `[data]`, no
  integration suite (its planned closure is #292). One container.
- **Install**: `yarn workspaces focus` on `twenty-monorepo twenty-server
  twenty-shared twenty-emails twenty-client-sdk twenty-sdk twenty-ui
  twenty-oxlint-rules`: 2,471 packages, 218,235 nodes in 4 `node_modules`
  roots, 2,071,793,668 file bytes (2,735,706,112 B in 4 KiB pages), 74 s.
  The full install measured above 16 GB in pod terms, more than a hosted
  runner of 16 GB gives one pod. If a leg runs short of memory: first
  `YARN_NM_MODE=hardlinks-local` (cut the full install's `node_modules` from
  3,715,058,667 to 2,865,698,657 file bytes, measured), then the install in
  two processes, the fetch under `YARN_NODE_LINKER=pnp` and the link from
  the cache in a second (estimated at about 9.9 GB at its peak).
- **Setup builds** in every pod, never sealed: they compile checkout
  sources a fix can change, so a sealed build would run the fix gate's
  server tests against the base's `twenty-shared`. 94.1 s, measured.
- **Prepare pod**: workspace = checkout 576,311,296 + `node_modules`
  2,735,706,112 + tools 544,768 (133 nodes in 4 KiB pages) + setup output
  17,971,237 = 3,330,533,413 B, so 4 GiB leaves 964,433,883 B; `/tmp` peak
  6,068,161,511 B, so 7 GiB leaves 1,448,031,257 B; inodes 61,325 checkout
  + 218,368 sealed = 279,693, so 400,000; memory: the storage check needs
  4 GiB + 7 GiB + 64 MiB = 11,878,268,928 B and the worst sum of the
  sampled peaks is 2,970,324,992 + 6,068,161,511 + 3,330,533,413 =
  12,369,019,916 B, so 13 GiB (13,958,643,712 B) leaves 1,589,623,796 B.
- **Seal**: 218,368 nodes of ADR-057's 1,000,000 (21.8 %), 2,071,956,107 B
  of 4,553,967,296 (45.5 %); disk charge (ADR-064) about 3,624,989,440 B
  (estimated from the dev host's `st_blocks`; extents not counted), 28.1 %
  of 12 GiB per layer.
- **Run pod**: workspace = checkout 576,311,296 + `dist` 20,167,210 +
  8,080 `dist` nodes at up to 4 KiB of slack + the swc plugin cache
  9,831,640 = 639,405,826 B at most, so 1 GiB leaves 434,335,998 B; `/tmp`
  = jest's cache 301,427,645 + the report 6,773,818 = 308,201,463 B, so
  1 GiB leaves 765,540,361 B; inodes 61,325 + 8,080 + a few, so 100,000;
  memory 6,563,074,048 (anonymous peak) + 308,201,463 + 639,405,826 =
  7,510,681,337 B, so 10 GiB leaves 3,226,736,903 B.
- **`min_passed`**: the passed count, exact, if it is equal in every run
  of part 2 on both legs (at least 3 runs per leg, Documenso's rule);
  else 99 % of the lowest count rounded down (Cal.diy's rule). With N
  passed cases that is at most N - ceil(N / 100). Part 2 writes the counts
  here.

### D7. Licence

Twenty is AGPL-3.0 with the Twenty Application Exception; files marked
`@license Enterprise` are under the Twenty Commercial License, which
allows copying for development and testing and forbids publishing.
Nothing of Twenty is copied into this repository: the configuration and
the tests are written by hand, the test vectors come from our own fixture
(part 1), and every path this repository names (exclusions, picks,
selections that must not be green) is of an unmarked file; a marked file
that would need an exclusion stops for the operator. All 2,257 spec files
run (operator, STOP 1 of #205). The public log of `replica::twenty`
carries no failure text and nothing of a marked file but counts: part 2's
redacted output prints no command output of a `Verify` pod, only the
variant of an adapter error whose detail holds such output, no failure
text of any report, and a count line for failed cases in marked files.
Residual: case names of unmarked files are printed, and an `it.each` row
named from a constant of marked code can carry that value.

## Consequences

- A jest repository needs no reporter in its lockfile and cannot change
  the report through `package.json` or properties files.
- Every jest reproduction is `Errored` until #290 (D5).
- A title with a `$` replacement pattern, a name with a line break and
  two names that differ only in case cannot be single tests; each is
  refused or not green, never a false pass.
- The configuration carries a lockfile in a step's environment; a reporter
  update means a new lockfile there.

## Alternatives considered

- **A reporter of our own written into the configuration** (D1): more code
  to own and review than pinning a published reporter whose report the
  reader already takes.
- **jest's `--json` output instead of JUnit**: a second reader and a
  second layout rule in a crate on the always-review list, for no case the
  JUnit report misses (D4).
- **Setting only the variables that differ from jest-junit's defaults**:
  a checkout's `package.json["jest-junit"]` would then decide every other
  option (D2).
- **Building Twenty's workspaces in prepare** (D6): stale code under the
  fix gate.

## Accept when

Part 2 runs `replica::twenty` in `replica-acceptance` on x86_64 and arm64,
at least 3 times per leg: a green baseline with every case of an unmarked
file counted and no exclusion without a red run on that leg (ADR-058 D7),
D6's limits held with `memory.peak` printed, the redacted output of D7
checked by its probe; and `replica::jest_fixture_end_to_end` green on both
`oci-acceptance` legs.
