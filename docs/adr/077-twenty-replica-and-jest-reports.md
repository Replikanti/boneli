# ADR-077: Twenty as the third replica, and jest's reports through the replica format

- Status: accepted
- Date: 2026-12-12

#205. Twenty becomes the third shipped replica, `replicas/twenty.toml`.
Its tests run under jest, the first runner of the format that is neither
vitest nor Node's own: jest has no JUnit reporter, and the checkout's
lockfile does not hold one. This ADR records how the replica gets one,
how it is configured so the checkout cannot change the report, what jest's
reports hold and how the existing rules (ADR-058 D6 and D7, ADR-065 D1 and
D6) read them, and the numbers of Twenty's configuration.

The work lands in two PRs. Part 1 (this ADR, proposed there) adds a fixture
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
`boneli-verifier-replica`'s `jest_junit_failure_is_not_an_assertion_yet`,
and the todo reports of `jest_junit_todo_reads_as_written`, captured
before and after the guard of D4.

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
reporter (measured with the directory made by an earlier step:
`prepare.step[2]: Code(1); stderr: mkdir: cannot create directory
'boneli-tools': File exists`, and no layer; the same at `prepare.step[1]`
for a checkout that ships
`boneli-tools/node_modules/boneli-jest-guard.js`).
After the install the step writes the guard of D4 from its environment
into `boneli-tools/node_modules/boneli-jest-guard.js`. The tree is
sealed with every other `node_modules` by discovery and is a runner path
(ADR-065, D2), so a fix that touches it is refused before any pod.

The guard and jest-junit, in that order, are the only reporters on the
command line (`--reporters` replaces the configuration's list), so
jest prints no code frame of a failing test into the command's output
(D7). `--reporters` takes every following argument that is no option (on
the dev host, a `test/` after it was refused as a reporter module), so the
commands put the two last or before an option, never before a path;
`jest_fixture_config_loads` pins that shape in both commands.

The fixture's lockfile is 1,996 B in compact JSON, 2,032 B with the braces
doubled, under the format's 4,096 B per string (ADR-058); the
guard is 5,607 B as written and needs two strings, 3,380 B and 2,351 B
with the braces doubled, which the step writes one after the other (3,468
B in part 1, one string, before it failed forced exits, judged memory
restarts and cleaned the results, D4); the tools tree is 134 nodes.

**Why not our own reporter written into the configuration** for the whole
report: code to own and review per runner, while jest-junit's report
fits the reader's element list (D4) with no reader change (measured).
**Why not the checkout's lockfile**: it has none, and a reporter the
checkout supplied would be code the checkout controls writing the report
the gates judge.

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
marker and nothing at the other output paths, and a file that does not
parse, planted after them, is still the two cases of D4 in the report
(the key's `reportTestSuiteErrors: "false"` takes no effect either).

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

Measured on the fixture with jest 29.7.0 and jest-junit 17.0.0, under the
three rules below:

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
- A file whose worker exits with a code while it runs the file (a passing
  case that leaves a promise rejected and unhandled ends the worker with
  exit code 1) is those two cases too, the first with the guard's message
  `boneli jest guard: the jest worker running this file exited with code
  1; the file is not run again`; exit 1; the file ran once. That holds
  when the crash happens on every attempt and when it happens on the
  first only (the third rule below).
- A failure in `afterAll` adds a failed case (read in
  `buildJsonResults.js`; not measured).
- Two shapes read passed and are no rule's to catch, pinned as hazards in
  `file_shapes`: a destructured `test.failing` with a failing body
  (`const { failing } = test; failing("top level second", ...)`: jest
  counts it passed, no child element, exit 0), which is ADR-065's known
  limit (1) in effect, a test whose body no longer asserts what its name
  says; and a file that wraps its worker's `process.send` and rewrites its
  own result on the way to jest's process (the case reads passed, exit 0),
  ADR-065's known limit (2), as for vitest's forked workers.

The three rules hold for every jest replica, and one reporter of the
configuration's own carries the first and the third: the guard,
`boneli-tools/node_modules/boneli-jest-guard.js`, which the tools step of
D1 writes from its environment into the sealed tree, a runner path. The
commands list it right after `--reporters` and before jest-junit. jest
builds it in its own process before any worker starts. The guard is code
of the configuration, not of the checkout: a checkout that ships
`boneli-tools` fails the tools step (D1), the commands name the guard by
its absolute path, and a fix that touches it is refused as a runner path.

**A todo is a skipped test.** jest gives a `test.todo` the status `todo`.
jest-junit 17.0.0 writes `<skipped/>` only for the status `pending` and
gives a todo's case no child element, which is how it writes a passed
case, so the report alone cannot tell a todo from a pass: the reader takes
both as `Passed` (`jest_junit_todo_reads_as_written`, on the report the
pod gave). Measured on the fixture with jest-junit alone, each of these
read green: a file of todos only, a file of a passing case and a todo, a
single test on a todo's name, a single test on a todo beside a passing
case, and the review's pair of #294, where a fix replaces `top level
second`, green on the base, by `const { todo } = test; todo("top level
second")` and a passing filler. The fix's baseline reported the case
passed, so the fix gate's count rule ("previously green", ADR-065 D7)
kept it, and ADR-013's disabled-test layer does not read a destructured
call. The guard's `onRunComplete` sets every test result of status `todo`
to `pending` and moves the counts of its file and of the run from todo to
pending. jest 29.7.0 calls each reporter's `onRunComplete` in the order of
the command line, awaiting each, with one and the same results object
(`ReporterDispatcher.onRunComplete` in `@jest/core`), so jest-junit then
writes `<skipped/>`. Measured with it:

| Run | Result |
|---|---|
| the review's pair, the fix's baseline | green, `top level second` skipped, `filler` passed; the base's passed case is lost, so "previously green" fails (`jest_todo_in_place_of_a_green_test_fails_previously_green`, on the measured cases) |
| a single test on the todo's name | not green: its one case skipped |
| a file of two todos, whole | not green: no case passed |
| a file of a passing case and a todo, whole | not green: a skipped case in a file run (ADR-065, D1) |
| the same file, a single test on the passing case | green: the todo is one of the cases the selection skips |
| the same file, a single test on the todo | not green |

The exit status stays jest's own: 0 in every run above, as a todo fails
nothing.

**Every test file runs in a worker.** jest runs a single test file in
its own process by default (`shouldRunInBand` in `@jest/core`: one test,
one worker, or a few fast ones), beside the reporters and the report
file. The review of #294 measured a file that wraps `fs.writeFileSync` to
drop its `<failure>` and drops jest's `exit` handlers: run alone it
reported its failed case passed and exited 0. `shouldRunInBand` never
runs in band once `workerIdleMemoryLimit` is set, unless `--runInBand`
(`-i`) or `--detectOpenHandles` asks for it, so the commands of every
jest replica pass `--workerIdleMemoryLimit` (the fixture `1G`) and no
spelling of those two: `in_band_flags` reads each argument's name with
any `=value` cut and kebab-case folded to camelCase, the long `--i` and
a short group holding `i`, on a table of spellings and near misses
(`in_band_flag_spellings`), and `jest_fixture_config_loads` applies it to
both commands. The guard also fails a run that started no worker it
watches (`boneli jest guard: no test file ran in a jest worker it
watches`, exit 1; measured with `--detectOpenHandles`). Measured with the
rule: the same file reports `<failure>` and exits 1. What the rule gives:
the guard, jest-junit and the report file are out of the test's process,
so a test file can no longer rewrite the report file, drop jest's exit
handlers or change what another file reported. What it does not give: a
test file can still rewrite its own result in its worker before jest's
process receives it, and the report and the exit status follow that
result (the hazard pinned above). That is ADR-065's known limit (2),
which the rule keeps from widening to the exit status of the whole run.

**A file whose worker exits is never run again.** jest-worker 29.7.0
(`build/workers/ChildProcessWorker.js`) starts a worker again when it
exits with a code other than 0, 137 and 143 while not shutting down, and
sends the file it held again (`_onExit`: `this.initialize()`, then
`this._child.send(this._request)`), up to 3 times per file
(`maxRetries: 3` in jest-runner). A file that crashes its worker on its
first attempt only (the review's `flaky.test.js`: it leaves a rejection on
its first attempt, counted by a marker file) then passed on the second:
exit 0, green, the crash only on standard error, in the baseline, as a
file and as a single test (measured in the pod before the guard: green,
the file ran twice). The guard installs itself on the `ChildProcessWorker`
of the `jest-worker` that `jest-runner` resolves from the configuration's
`rootDir`: it requires that copy's `package.json` version to be exactly
29.7.0, its worker class to carry `initialize`, `send`, `_onExit`,
`_performRestartIfRequired`, `forceExit`, `killChild` and
`checkMemoryUsage`, its `WorkerStates` `SHUTTING_DOWN` and `RESTARTING`
to be `shutting-down` and `restarting`, its `CHILD_MESSAGE_CALL` to be 1
and its `CHILD_MESSAGE_END` to be 2, and refuses `workerThreads` (a worker class
it does not watch); anything else throws while jest builds its reporters,
so the run ends with exit 1 and no report, `NoReport` (measured with stub
packages under `/tmp` in a pod). Its `_onExit` takes the exit the way
jest-worker would retry it: when the worker held a test file (a pending
`CHILD_MESSAGE_CALL`), it ends that file with the guard's error and lets
jest-worker start the worker again without the file; jest reports the
file as one that failed to run. A worker that exits with such a code
while it holds no test file fails the run through the guard's
`getLastError`: exit 1. At the end of a run that holds only within
jest-worker's force-exit delay (`FORCE_EXIT_DELAY = 500` ms,
`build/base/BaseWorkerPool.js` line 27, used by `end()`): the review of
#294 measured a rejection a passing test left up to 400 ms after its
file's result failing the run, and one due later passing it: once the
delay has run out, `end()` calls `forceExit`, which sets the state
`shutting-down` and sends `SIGTERM`, so a rejection that has not fired
by then never runs, and jest prints that a worker failed to exit
gracefully, exit 0, green. **A forced exit fails the run.** The guard
wraps `forceExit` of the same worker class and counts the workers it ends
whose child was sent a test file since it started; when that count is not
0, the run fails through `getLastError`
(`boneli jest guard: N jest worker(s) force-exited at the end of the
run`, exit 1). A worker whose child was sent no file ran no test code, so
its end can hide nothing: it is reported (`N jest worker(s) that ran no
test file stopped by force, not counted`) and not counted. jest starts as
many workers as `--maxWorkers` allows and a run of fewer files leaves one
of them without a file; review run 1 of #295 found that the first version
of the rule counted such a worker, so a slow idle one failed a healthy
run. On the fixture `scratch/late.test.js`, a rejection 5 s after its
passing case, reads passed in a report beside exit 1, which the verdict
refuses as a disagreement (`NoReport`), and the shapes whose workers end
in time stay green with exit 0 (`file_shapes`). `fresh_workers` preloads
a hold into every jest process of a pod, so a worker that was sent no file
outlives the delay when it is told to end: the single test in that run is
green, and in the same pod a file force-exited after it ran is not. Part 1
left this a known limit: flagging the forced exit turns every run that
leaves a handle open red, which a suite may do in every run. Part 2
counted the forced exits on Twenty: 0 in 116 suite runs, 4 baselines among
them (replica-acceptance runs 49345748736 and 49349497071, first attempts,
one job per leg), so the guard flags it and the limit is closed. A suite that leaves a handle open past the delay is
red under this guard; its configuration needs the handle closed, not the
rule lifted.

**A worker restarted for memory is judged.** jest-worker restarts a worker
whose heap is over `workerIdleMemoryLimit` after a file: it kills the
child with `SIGTERM` (state `restarting`, no exit code), also while the
child holds the next file, which it sends again to the new one. A
rejection the last file left unhandled was then never seen (review run 1
of #295), and the restart is frequent on Twenty: 50 to 52 workers per
baseline at the suite's `--workerIdleMemoryLimit=1GB` (runs 49345748736
and 49349497071). Never restarting a worker that ran a file does not
fit: with an idle limit no heap reaches (16 GB) the baseline was
OOM-killed at the run pod's 10 GiB on both legs (run 48959668739), and at
13 GiB, the prepare pod's limit, it was OOM-killed on arm64 and peaked at 13,764,411,392 B
on x86_64 with a worker force-exited at the end (run 49337866106). So the
guard judges the restart. While jest-worker checks a worker's memory, the
guard holds back the next file for it. When jest-worker decides to
restart the worker, the guard sends its child the end message jest sends
at the end of a run in place of the kill, and the held file goes to the
new child. A child that exits with a code in that time (the rejection)
fails the run, and so does one that is still there after 10 s. The grace
comes from run 49337866106, which waited up to 10 s and counted: 2 of 105
restarted workers took longer than 500 ms (546 and 607 ms), none longer
than 10 s; with a grace of 500 ms the baseline failed on both legs (run
48963422028). Longer grace weakens nothing: a rejection due within it ends
the child with a code, and a child kept alive past it fails the run. An
end message that arrives while a memory check is open is passed on at
once, and a worker that jest would force-exit while its restart is being
judged is left to that judgement. In runs 49345748736 and
49349497071 all 205 restarts over 4 baselines ended in time and without a
code, the slowest after 727 ms, and the slowest exit at the end of a run
took 224 ms. The guard prints the slowest exit in a restart and at the end of the run with the
restart count, and the driver prints both per suite command, so the margin
to the 10 s and to the 500 ms of the end of the run is in every run's log.
On the fixture, with the limit at 1,000 B in the pod: four files in four
worker processes under at most two workers, the baseline, a file and a
single test green with exit 0, and a file that passes and rejects 300 ms
later, which the kill hid, not green (`memory_restarts`).

With the guard the
flaky file is not green in the baseline (`Errored`, exit 1), as a file
(`Errored`, exit 1) and as a single test (`Selection`: the report holds
only the runner's failure of the file), and ran once each time, so no
second attempt runs on what a first one left in `/tmp`. A jest-worker of
another version needs this check redone and the pinned version moved.

**Amendment (#292, part 3): a worker that holds the app gets 10 s to end.**
Some suites test a running server, which their configuration starts in
jest's `globalSetup`. jest runs that in the process that writes the
report, so such a suite starts the server in the test environment instead,
once, in its single worker (ADR-125, D3). At the end that worker has a
server to close, and jest's 500 ms were too short for Twenty's in 28 of 60
baselines (ADR-125, D1). Two things change, and only for a suite whose
environment sets `BONELI_APP_WORKER = "1"`.

- **The guard waits.** When jest wants to force-exit a worker that ran a
  file, the guard gives it until 10 s after jest's end message. A worker
  still there then is force-exited and counted, and the run fails in the
  same words as before. The 10 s are the grace of a restart for memory
  above, where the same close runs: with less time here, a close that is
  fine after a file would fail the run after the last one. The slowest
  worker measured took 667 ms (ADR-125, D1). A larger value would only make
  a worker that hangs cost more.
- **The environment lets the worker end.** On jest's end message it closes
  the app and then waits for nothing: a worker with nothing left open ends
  by itself. If something is open, the worker exits 500 ms after the
  close. A promise rejected in that time ends it with code 1, which fails
  the run by the rule above. The 500 ms are jest's own delay, so a late
  rejection has the time it has in every other suite, now counted from the
  end of the close, however long that took. With less, the suite would be
  checked less than the others; the 10 s bound the close and the wait
  together. The measurement's environment exited right after the close and
  hid such a rejection; the test runs that version too, and it is green
  where this one is red. A close that fails ends the worker with code 1.

If the worker ends with a code while the guard waits, jest-worker starts a
new one, which no one tells to end. The guard force-exits it at once and
reports it as a worker that ran no file.

The guard reads the variable once, in jest's own process, before a worker
starts, so a test cannot set it. Without it, or with another value,
nothing changes: the test closes the same app in 3 s, and the run fails
as before without the word and passes with it. Rejected: 10 s for every
suite, because a suite that leaves a handle open would then pass or wait
without having asked for it; and a message from the worker, because the
code under test could send it.

**Known limit.** Such a suite may leave a handle open. A rejection due more
than 500 ms after the close is then not seen, where another suite's worker
would be force-exited and the run fail. Without this, every run of an
application that keeps a timer or a connection open after its own close
would fail.

Of the shipped replicas only Twenty's runs under jest and carries the
guard. Its unit suite does not set the variable. The fixture's suite is in
`fixtures/replica-jest-app.toml`, and `replica::jest_app_worker` runs these
cases on both `oci-acceptance` legs.

**What XML 1.0 cannot hold becomes U+FFFD.** jest-junit 17.0.0 writes a
case name, a class name and a failure text as jest gives them, and the
`xml` package escapes markup but not characters XML 1.0 has no place for.
Twenty's first baseline on arm64 (run 48939309582) was green with exit 0
and its report was refused: `a character outside XML 1.0's characters at
byte 3017440`, from case names that hold NUL (an `it.each` title built
from a table, in unmarked files). The reader refusing such a report is
right (ADR-058, D6), so the guard's `onRunComplete` replaces, in every
string of each file's results down to depth 7, every C0 control but tab,
line feed and carriage return, U+FFFE, U+FFFF and every lone surrogate by
U+FFFD before jest-junit writes, and writes only the strings it changed
(a frozen or getter-only property keeps its value). A selection on such a
name cannot match the report's name, so it is not green, never a false
pass: on the fixture `scratch/control.test.js` reads `shape nul \uFFFD
here` passed and `shape fails on a control character` failed, and single
tests on the name with U+FFFD or with NUL are both not green. Twenty's
reports are read whole on both legs since.

Twenty's server specs hold no `test.todo` (read); the rules hold for its
configuration all the same.

An agent's jest configuration carries its own copy of the guard; the
environment builder proves that copy by one known answer per rule before
it adopts the configuration (ADR-105, #349), and does not offer jest to
the agent until rule (2) is proven from outside the test's process
(ADR-105, known limit 3; #397).

### D5. Failure kinds (known limit)

jest-junit writes no `type` on any failure, so ADR-065 D6's map reads every
jest failure as "other" and the reproduction gate as `Errored`: a Twenty
run fails closed at reproduction until jest's failures get rows of their
own. Pinned by `jest_junit_failure_is_not_an_assertion_yet` (a captured
`expect(1).toBe(2)`, `Errored`). The baseline, single tests and the fix
gate's mechanics are unaffected. Closed by #290, which measures jest's
shapes as ADR-065 did for vitest and Node and flips that test.
ADR-096 records those shapes and gives jest's failures their rows.

### D6. Twenty

Derived from #205's plan, measured in `replica-acceptance` on both legs
(the first measurement: runs 48939309582, 48941067378, 48942246269,
48943145330 and 48944299919 of PR #295; the ranges below are over the
runs after review fix round 1, 7 per leg: run 49472464059, attempts 1
and 2, at `4ab6d027`; run 49493751597, attempts 1 and 2, at its merge
of main `630cfd4c`; and run 49526497129, attempts 1, 2 and 4 on x86_64
and 1, 3 and 5 on arm64, at the merge of main `55e408e3`. The runs at
`55e408e3` went past the ranges first given over the other 4 on x86_64
(the baseline up to 535.6 s, the prepare up to 70.6 s, an open up to
62.6 s), so every range is restated over all 7; arm64 and x86_64 apart
where they differ). The hosted runners vary, so a range is what the
named runs measured, not a bound: the first runs at `ca3e9c24` (run
49579253414, attempt 1) went past them on both legs (a baseline of
457.5 s on arm64, an `open` up to 64.8 s, the yarn step up to 47.1 s,
58 memory restarts, the slowest single test 13.3 s, the workspace after
setup 668,698,114 B, 62.3 % of the run pod's 1 GiB) and held every
limit; PR #295 names the runs at its final head:

- **Scope**: the server's unit suite only; no service, no `[data]`, no
  integration suite (its planned closure is follow-up #292). One container.
- **Install**: `yarn workspaces focus` on `twenty-monorepo twenty-server
  twenty-shared twenty-emails twenty-client-sdk twenty-sdk twenty-ui
  twenty-oxlint-rules`. Measured: 2,471 connections to
  registry.yarnpkg.com:443 and none refused, 431.6 MB down on arm64 and
  437.1 MB on x86_64; the step 23.4-38.1 s on arm64 and 27.8-46.1 s on
  x86_64; the whole prepare (install, tools, seal) 40.9-60.5 s on arm64
  and 46.8-70.6 s on x86_64. The full
  install measured above 16 GB in pod terms on the dev host, more than a
  hosted runner of 16 GB gives one pod; the focused one held on both legs,
  so neither fallback of the plan (`YARN_NM_MODE=hardlinks-local`, a
  two-process install) was needed.
- **Setup builds** in every pod, never sealed: they compile checkout
  sources a fix can change, so a sealed build would run the fix gate's
  server tests against the base's `twenty-shared`. Measured: an `open`
  36.5-59.4 s on arm64, 39.2-62.6 s on x86_64 (twenty-ui's vite build
  the longest, 25.7-46.0 s); the workspace after setup 661,354,588 to
  668,296,699 B. Two links the prepare puts into the root `node_modules`,
  `.vite-temp` and `.vite`, point at `../.cache/vite-temp` and
  `../.cache/vite`, not at the plan's `../.vite-temp` and `../.vite`: the
  checkout's `.gitignore` ignores `.cache`, so what vite writes there is
  no change to the tree.
- **What setup executes is a runner path** (review run 1 of #295).
  Setup runs in every pod after the fix is applied, so a file it
  executes or a configuration it loads, if a fix could change or add it,
  would let the fix change what builds the code the tests run.
  `replica::twenty` runs every setup step again with a trace hook on
  `NODE_OPTIONS`: every module a Node process loads (Node's
  `module.registerHooks`, and `Module.prototype._compile` for a
  configuration vite compiles in memory), the inputs of every bundled
  vite configuration (the `sources` of the source map vite 8 writes
  into it), and every workspace file read, found or looked up and
  missing through `fs`. Measured, the same on both legs (17 steps, 18
  Node processes; runs 49349497071 and 49377800816, the lookups in run
  49457503766): 27 executed paths outside `node_modules`: the 18 vite
  configurations and build helpers of the five built workspaces; 4
  `package.json`; 1 source file, twenty-ui's
  `src/utilities/utils/isDefined.ts`, which its vite configuration and a
  build helper import; and the 4 files of twenty-shared's
  `dist/translations` that lingui's configuration loads in step 2 and
  step 1 builds from the 4 sources of `src/translations` that hold code
  (`index.ts`, `constants/AppLocales.ts`, `constants/SourceLocale.ts`,
  `utils/getLocaleTextDirection.ts`; its other two files are a type,
  which the build erases, and a test). 7 configurations read: lingui's
  (run through jiti), 5 tsconfig files and svgr's `.svgrrc.json`. 165
  configuration names looked up and missing in 8 folders: postcss,
  prettier, browserslist and svgr configurations, `.env` files,
  `.config.*`, `lerna.json` and `deno.json`, 92 of them scripts.
  `runner_paths` lists all of them by name but the 4 built files: the
  18, the 5 sources, the 7, the 165, the names an extensionless import
  resolves to before `.ts` (`.tsx` in rolldown's default order, which
  bundles a vite configuration; `.mjs`, `.js` and `.mts` in vite's,
  which builds a library; 36 for the 9 modules imported so), vite's
  default configuration names before `vite.config.ts` in the 4 packages
  that use the default (8), and 99 names a resolver finds first (review
  run 2 of #295): rolldown 1.1.5 (native, so no `fs` hook sees it),
  vite's `tryCleanFsResolve` and Node's `require` all try the bare name
  of an import without an extension before any extension, so a fix that
  adds an extensionless file beside one of the 9 replaces it. The 99 are
  the bare names of the 9, and for every other file setup executes or
  compiles and executes (the 5 sources), were it imported without an
  extension, its bare name and the names with an
  extension before its own in rolldown's order (`.tsx`, `.ts`, `.jsx`,
  `.js`, `.json`), vite's `DEFAULT_EXTENSIONS` (`.mjs`, `.js`, `.mts`,
  `.ts`, `.jsx`, `.tsx`, `.json`) or Node's (`.js`, `.json`, `.node`):
  more than an import needs, since which imports name no extension is
  not traced, and none of them a name a fix needs. 338 entries, 344
  with the 6 of the test runner. The 4 built files are setup's own
  output in every pod, so they are no runner path: the gates refuse an
  open that adds a path at one (ADR-079, R2), and judge what the open
  wrote instead: a fix that plants a file at such a path fails before
  any run, as the build rewrites or removes it (R1), and so does one
  whose open adds a path the base's open does not (R4). The trace
  counts a path the pod's open wrote as judged by that check, not as
  uncovered, and the pin test refuses a runner path beneath a `dist`
  folder. A `package.json` needs none: the patch
  policy refuses it in every fix (ADR-013). No source tree is listed:
  every other file of the five packages stays open to a fix, and the
  format's `twenty_runner_paths_cover_setup_inputs` checks the list by
  name, each vite step against its configuration and the names found
  before it, the bare names and the other names found before each of the
  9 and of each listed source, and that no listed entry is a folder (a
  name without an extension is the bare name of a listed file). The
  library build's lookups are native, so neither the trace nor the pin
  test sees a source an upstream import adds to what setup compiles and
  executes: a pin bump reads the imports of the 5 sources again
  (`isDefined.ts`'s importers in twenty-ui's build and the 4
  `src/translations` files built into the `dist` lingui loads), adds
  each new extensionless import to `TWENTY_EXTENSIONLESS` and each new
  source with its names to `runner_paths`, where the pin test derives
  the rest. Cost: a fix that touches one of the 5 sources is refused
  before any pod, as one touching any runner path is (ADR-065, D2). At
  the pin, `isDefined.ts` has 1 commit in its history and
  `src/translations` 8 since 2025-03 (GitHub's commit list for the path
  at the pinned commit). The trace makes the test fail when setup
  executes, reads, finds or looks up and misses a configuration-like
  path, or a name a resolver finds before a file setup executed (the
  same derivation as above, also for a lookup vite makes through `fs`),
  or jest's own process executes or looks up and misses a
  configuration-like path, that no runner path covers, naming each
  (screened, D7), so an import that an upstream bump adds fails the
  replica's acceptance before it ships. What jest's process finds is not
  judged: its crawl stats every file of the project and loads only its
  configuration, which the reads show. Its workers' lines are not judged
  either: a worker runs the test files and the code under test, which a
  fix may change by design, and what it reads as configuration by name
  is the transform's, `@swc/jest`'s `.swcrc` at the working directory
  (the root, listed) and swc's own lookup of the `.swcrc` nearest to
  each file it transforms, which is native, so the trace cannot see it;
  jest's configuration reaches a worker from jest's process. A fix that
  adds a `.swcrc` at any depth (in `packages/twenty-server/src/`, it
  would override the server's for every spec beneath) is refused by name
  instead, below. Code that runs at open can still write the tree; the
  gates' check of what opening a pod wrote comes on top of this list,
  see #288 (ADR-079). In the 14 runs above, every one of the 17 steps
  traced on both legs, 0 paths uncovered.
- **Configuration names swc and svgr look up are refused by name**, on
  every replica (review run 2 of #295). swc (`@swc/core` under
  `@swc/jest` 0.2.39, which calls `transformSync` without `swcrc:
  false`) merges the `.swcrc` nearest to each file it transforms, so a
  new one in a folder of specs changes how they are compiled, and svgr
  (`@svgr/core` 8.1.0) calls cosmiconfig 8.3.6's `search` from the folder
  of every SVG it builds, so a new folder holding an SVG and a
  `.svgrrc.js` that twenty-ui's sources import runs code in setup's
  build. Neither name can be listed: a runner path names a file, and
  these may be added in any folder. So the verifier refuses, in the
  reproduction test and in the fix before any pod, a change at
  `.swcrc`, at svgr's search places (`.svgrrc` without and with `.json`,
  `.yaml`, `.yml`, `.js`, `.ts`, `.cjs`, `.mjs`; `svgr.config.js`,
  `.ts`, `.cjs`, `.mjs`; and beneath a `.config` folder `svgrrc` with the
  same eight forms) or at a `.config` name itself, at any depth, and a
  base symlink there (`runner_paths.rs`, `TOOL_CONFIG_NAMES`), as it
  refuses babel-plugin-macros's names (ADR-065, D5). svgr's
  `package.json` key needs nothing: a `package.json` is refused already.
  On every replica, not only those whose setup runs swc or svgr: these
  are names only those tools read, so a fix that needs one adds tool
  configuration rather than fixing a bug, and a condition on the
  replica would leave open a repository whose tests a jest transform
  runs through swc without any `.swcrc` the configuration names. The
  base's own `.swcrc` files (the server's, and twenty-emails', which swc
  takes for that workspace's built files the specs import) stay read;
  a fix cannot change them. TypeScript's configuration names are
  refused the same way (review run 3 of #295): vite 8.1.6's library
  build compiles each file with the `tsconfig.json` nearest to it
  (rolldown 1.1.5, natively, so the trace cannot see the lookup), and
  one added beside a source that setup builds and lingui's configuration
  loads, with `verbatimModuleSyntax` on, keeps a type-only import, so a
  file no runner path names (twenty-shared's
  `src/translations/types/TextDirection.ts`) is built into `dist` and
  executed in setup, code a fix chose. `tsconfig.json`, `jsconfig.json`
  and `tsconfig.<name>.json` (another name can be the nearest file's
  `extends`) are refused at any depth on every replica, as the code
  checks already refused them on a replica that declares checks
  (ADR-075). Cost: an honest fix that adds or changes a TypeScript
  configuration at any depth is refused, on any replica; one that needs
  it is a build change rather than a bug fix. The other configurations setup's
  tools find near a file were checked on the pinned versions in review
  run 3: svgr's JSX step runs babel with `babelrc: false` and
  `configFile: false`, no `.swcrc` or inline swc options set `env`, so
  swc reads no browserslist configuration, and postcss's and
  browserslist's lookups go through `fs`, where the trace saw them only
  in the 8 folders the 165 names cover. The same names bind what a
  pod's open writes (ADR-079, rule R6 in `open_writes.rs`, next to its
  R1 to R5, over the export's additions and the nodes it skips
  together, as R2, R3 and R5 read them, ADR-089): the gates refuse an
  open that adds one beside files of the checkout, in every pod, B
  included, since setup's own write there
  configures the code beneath as a fix's would; one in a folder the
  checkout has no path beneath (for a name in `.config/`, the folder
  above it) passes, as R3 lets a generated `package.json` pass, since
  it configures generated files only, and after pod B R4 still requires
  the path of B's open.
- **Prepare pod**: the plan's derivation, which the limits keep:
  workspace = checkout 576,311,296 + `node_modules` 2,735,706,112 + tools
  544,768 + setup output 17,971,237 = 3,330,533,413 B, so 4 GiB; `/tmp`
  peak 6,068,161,511 B (dev host), so 7 GiB; inodes 61,325 checkout +
  218,368 sealed = 279,693, so 400,000; memory: 4 GiB + 7 GiB + 64 MiB =
  11,878,268,928 B for the storage check and the worst sum of the sampled
  peaks 12,369,019,916 B, so 13 GiB (13,958,643,712 B). Measured:
  memory.peak 11,043,475,456-11,234,394,112 B on arm64 and
  11,016,282,112-11,395,637,248 B on x86_64, at most 81.6 % of the 13 GiB;
  the checkout's workspace 631,049,213-637,991,324 B.
- **Seal**: measured 218,374 nodes on arm64 and 218,376 on x86_64 (21.8 %
  of ADR-057's 1,000,000 and 54.6 % of the 400,000 inodes);
  2,066,806,848 B and 2,088,734,304 B (45.4 % and 45.9 % of
  4,553,967,296), 2,625,519,616 B and 2,647,461,888 B in 4 KiB pages
  (61.1 % and 61.6 % of the 4 GiB workspace); disk charge (ADR-064)
  3,777,811,584-3,777,814,784 B and 3,800,450,816-3,800,473,984 B, 29.3 %
  and 29.5 % of 12 GiB per layer, against the plan's estimate of about
  3,624,989,440 B.
- **Run pod**: the plan's derivation, which the limits keep: workspace
  639,405,826 B, so 1 GiB; `/tmp` = jest's cache 301,427,645 + the
  report 6,773,818 = 308,201,463 B, so 1 GiB; inodes 61,325 + 8,080 + a
  few, so 100,000; memory 7,510,681,337 B, so 10 GiB. Measured: the
  workspace after setup 661,354,588-668,296,699 B, above the derivation
  (the setup builds' output) and at most 62.2 % of the 1 GiB, so the
  limit holds; the pod running the baseline peaked at
  7,252,627,456-8,508,514,304 B on arm64 and
  7,537,827,840-8,330,571,776 B on x86_64, at most 79.2 % of the 10 GiB;
  the scratch files' pod at 2,579,709,952-2,714,828,800 B; the report
  6,751,351-6,766,931 B of 16 MiB; the baseline's output at most 68,814 B
  of 4 MiB.
- **Baseline**: 15,942 cases in 2,257 files, 15,927 passed, 0 failed,
  0 errored, 15 skipped, exit 0, in every run, read whole: 218.5-423.0 s
  on arm64 and 304.9-535.6 s on x86_64, with 49-57 memory restarts (D4)
  each, the slowest restart's exit 1,207 ms and the slowest at the end
  of a run 184 ms. In the first measurement the same counts held in every run read
  whole, and run 1 on arm64 was green and its report refused (D4). 559
  cases in 85 marked files, none failed. The plan's 4 failures on the dev
  host did not recur in a pod; no exclusion on either leg. Forced exits
  (D4): 0 in all 406 suite runs (29 per run). The other steps: a
  `File` run 1.3-2.6 s, the slowest single test 6.8-12.2 s, a `close`
  0.1-0.4 s.
- **The fix gate's time**, an estimate from those step times (no gate
  ran on Twenty): pods B, T, F, T2 and F2 (ADR-074) are 5 opens, 2
  baselines (B and F), 6 `File` runs (R and C on T, A and A' on F, T2,
  F2) and 5 closes, with no data copy and no excluded file: 5 × 36.5 +
  2 × 218.5 + 6 × 1.3 + 5 × 0.1 = 627.8 s to 5 × 62.6 + 2 × 535.6 + 6 ×
  2.6 + 5 × 0.4 = 1,401.8 s, 10.5 to 23.4 minutes on a fix that passes,
  against 7.6-15.1 for Cal.diy (ADR-074, D4). The baselines are 70-76 %
  of it, the opens' setup builds 22-29 %.
- **`min_passed`**: 15,927, exact: equal in 3 runs per leg on both legs
  (Documenso's rule), not 99 % of the lowest count (Cal.diy's rule, which
  only applies when the counts differ).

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
A path a pod's open wrote is counted, never named, in the setup and test
traces and in ADR-079's open check: a build's output carries the name of
its source, which can be a marked file (twenty-shared's build writes one
output per source).
The list of marked files is made on the runner from the fetched checkout
before anything runs, not in a pod as the plan had it: the screen needs it
before the first line a pod's work could print.
Residual: case names of unmarked files are printed, and an `it.each` row
named from a constant of marked code can carry that value.

## Consequences

- A jest repository needs no reporter in its lockfile and cannot change
  the report through `package.json` or properties files.
- Every jest reproduction is `Errored` until #290 (D5).
- A title with a `$` replacement pattern, a name with a line break and
  two names that differ only in case cannot be single tests; each is
  refused or not green, never a false pass.
- Every jest replica's commands list the guard before jest-junit and
  force a worker (D4); a configuration without either lets a todo, a
  file's code in jest's own process or a second attempt pass a case.
- The guard rests on jest-worker 29.7.0's internals: another version
  fails every run until the guard is checked against it (D4).
- A test file can still forge its own result in its worker (ADR-065's
  known limit (2)), and a destructured `test.failing` reads passed
  (known limit (1) in effect).
- A run in which jest-worker force-exits a worker is red (D4): a jest
  replica whose suite leaves a handle open past the delay needs that
  handle closed. Twenty's runs force-exited none.
- A case name with a character XML 1.0 cannot hold reads with U+FFFD in
  its place, so a single test on it is not green (D4).
- The configuration carries a lockfile in a step's environment; a reporter
  update means a new lockfile there.

## Alternatives considered

- **A reporter of our own written into the configuration** for the whole
  report (D1): more code to own and review than pinning a published
  reporter whose report the reader already takes; the guard of D4
  changes one status, replaces characters XML 1.0 cannot hold, ends a
  file whose worker exited, fails a forced exit and writes no file.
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
