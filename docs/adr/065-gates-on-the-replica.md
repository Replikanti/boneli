# ADR-065: Gates on the replica: one test file run whole, and the runner's paths

- Status: accepted
- Date: 2026-12-08

Part 1 of #17 (the gates). The reproduction, citation and fix gates of
ADR-002 D2 run on a replica of the application (ADR-058), through a
`Verifier` adapter over the `Git` and `Replica` ports (ADR-004 D3). This
ADR fixes what the `Replica` port gives those gates: D1, a selection
that runs every case of one test file, with the report shapes measured
in pods; D2, the workspace paths the test runner loads besides the
tests, which a diff under verification must not change. Part 2 of #17
adds the adapter, `boneli-verifier-replica`, and D3 to D6: the citation
rule, the reproduction test's shape, the runner-path rule on a diff
(with the babel-plugin-macros names D2 requires) and the outcome
mapping, with D1's comparison against the base run. Part 3a adds what
the fix gate needs from the port and the format: D7's excluded files and
D8's bound of live copies, which amends ADR-058 D8. Part 3b adds the fix
gate itself to D7 (three pods, the agreement of two base runs, "previously
green" over the baseline and each excluded file) and D8's measured
numbers, and accepts this ADR.

## Context

The reproduction gate runs the agent's reproduction test on the base
commit, and the fix gate runs it again on the base with the fix. ADR-058
gave the port two selections: the baseline (every suite) and one case by
file and full name (`Selection::Single`). A single case needs its name
exactly as the report writes it, and that is not always a name a runner
can be asked for:

- vitest joins describe blocks and the title by ` > ` in its report, and
  a title can hold ` > ` itself (ADR-058 D6);
- vitest writes a line break of a name raw into the XML attribute, XML
  reads it as a space, and ADR-058 D4 refuses a line break in a selected
  name, so such a case can never be run alone (28 of Cal.diy's 4,178
  unit cases, ADR-058 D10).

A gate that needs the case name from the agent would also need a change
to the Agent port, its adapter (#12) and the playbook. At #17's STOP 1
the operator decided that the reproduction test is exactly one new test
file, run whole (decision 1). That needs a selection by file.

ADR-058 D7 ends: "The report is only as trustworthy as the code that
writes it ... under #17 an agent's diff could change the reporter or the
test runner's configuration, and #17's diff rules carry that." ADR-013's
patch policy refuses changes to runner configurations by name
(`TestConfigChanged`: `vitest.config.*`, `jest.config.*`, ...), to
manifests and to lockfiles. It does not know a repository's setup files,
its own reporters, the files its configuration imports or the
environment files it reads. At STOP 1 the operator chose a required list
in the replica configuration plus the paths the suite commands name,
checked against both diffs (decision 4).

## Decision

### D1. `Selection::File`: every case of one test file

`Selection::File { file: RelativePath }` runs every case of one file.

- **Routing** is that of a single test (ADR-058 D7): the first suite in
  file order with a suffix the file ends with runs its `single` command,
  with `{test_file}` = the file and `{test_name_pattern}` = `MATCH_ALL`.
  A file no suite takes, or one that starts with `-`, is `Selection`
  before the run's data copy is made and before anything runs.
- **`MATCH_ALL` = `^[\s\S]*$`.** vitest 4.1.8 builds `new
  RegExp(pattern)` from `-t`, and Node 22 `new RegExp(pattern, flags)`
  from `--test-name-pattern` (flags only for the `/.../flags` form), so
  both read it as a JavaScript regular expression without flags.
  `[\s\S]` is any character, line terminators included; `.` without the
  `s` flag is not, so `.*` would leave a name with a line break
  unmatched, and vitest marks an unmatched case `<skipped/>` (ADR-058
  D6): the file would never be green. The pattern holds no ` > `, so
  Cal.diy's command, which rewrites every ` > ` of the pattern into
  `(?: | > )`, passes it on unchanged, and it is no pattern
  `name_pattern` produces (it holds an unescaped `[`), so it never
  selects one case by name. An empty pattern was not taken: vitest reads
  an empty `-t` as no filter at all (`pattern ? new RegExp(pattern) :
  undefined`), which works today by accident of that code, while an
  explicit pattern means the same in both runners.
- **The report** must hold at least one case, and every case must be of
  exactly that file, by `junit::case_file` and Node's no-file rule of
  ADR-058 D6 (a case that names no file counts as the selected file's
  only when the file holds no glob character). A case of another file is
  `Selection` whatever its outcome, skipped included. This is stricter
  than `Single`, which takes skipped cases of other names and files:
  under `MATCH_ALL` nothing is left out by name, so a case of another
  file means the runner ran another file (vitest's file filter is a
  substring match, ADR-058 D7), and no report of it can say what the
  selected file did alone.
- **A case named after the file is no test.** A case whose name is the
  selected file, or a path that ends in `/` plus the file, or a path the
  file ends in after a `/`, is the runner's own case for the file. Node
  names it as its working directory sees the file: as given, absolute
  (`/workspace/t/a.test.js`), from a subdirectory (`../t/a.test.js`) or
  relative to a package (`t/a.test.js` for `packages/api/t/a.test.js`).
  Node 22 writes it failed for a file that does not load, and passed,
  with exit 0, for a file that registers no test or calls
  `process.exit(0)` synchronously before its tests report (measured
  below). When it did not fail, the report is `Selection`, alone or next
  to passed cases: no test of the file passed. A test really named like
  that is refused too, which fails closed. A failed one stays a failed
  case, for part 2's load-failure rule.
- **One report cannot prove that every test of the file ran.** A test
  that never reports leaves no trace: when the second test of a file
  calls `process.exit(0)` after an `await` (code that touches the
  replica's database is async), Node 22.22.2 and 24.23.0 report the
  first test alone, passed, write no case named after the file, and
  exit 0, so the report is green (review of #17's part 1, both reports
  pinned in `async_exit_is_green_alone_and_found_against_the_base`). The
  same holds for a timer in imported code that exits while a later test
  is pending, and for a fix that turns a test's registration off. So
  `File` green means "every reported case passed", not "every test of
  the file passed".
- **Required of parts 2 and 3: the fix run reports every case of the base
  run as passed.** The reproduction and fix gates run the same file on
  base and on base plus fix. The run on base plus fix counts as passed
  only when it is green and reports as passed every case (suite, file,
  name) the run on base of the same file reported, as many times as the
  base run reported it: `TestReport::not_passed_from(base)` must be
  empty. Counts, not a set: Node's report drops describe titles, so
  `it('handles input')` under two describe blocks is one name twice, and
  a fix run that reports it once lost one (review of #17's part 1, Node
  22.22.2, pinned in `a_vanished_duplicate_name_is_found_by_count`). Otherwise the run
  is inconclusive (`Selection`), never `Passed`: the gate fails closed.
  The comparison is a pure function of two `File` reports and sits on
  the port's `TestReport` (`boneli_app::replica`), so the gate crate needs
  no adapter; matching by suite, file and name keeps a case that moved
  to another suite or file from standing in for the one that vanished.
  Applying it, and its outcome in the run state machine, is part 2's
  work (D3 to D8).
- **Green** only on exit 0 with every case `Passed`: a skipped case
  (`.skip`, `.todo`) is no pass, and a failed or errored case anywhere in
  the file is never tolerated. `failure_exit` with no failed or errored
  case is `NoReport` ("disagree"), and an exit outside 0 and
  `failure_exit` with no readable report is a report with no case, not
  green (ADR-058 D7).
- `verdict::file` is a function of its own, beside `verdict::single`, so
  the rules of a single test do not change.

The port's contract gains five clauses, each failed by a mutant in
`boneli-replay-check`: `failed-file-is-never-green` (the fixture's
failing case is not the first of its file, so an adapter that judges a
file by its first case fails it), `skipped-file-is-never-green`,
`empty-file-is-never-green` (a report with no case is `Selection`),
`file-report-holds-only-its-file` (the fixture's file is part of another
test file's path, `src/flaky.test.ts` next to `src/flaky.test.tsx`; an
adapter that keeps what a substring file filter ran fails it) and
`file-named-case-is-no-pass` (a file whose only case is a passed one
named after it is `Selection`). `MemoryReplica` serves a file from
every case of exactly that file in the first suite that has one.

**Measured report shapes** (`replica::node_fixture_end_to_end` and
`replica::cal_diy`, real pods; the reports printed whole by the tests).
Node 22's `junit` reporter, on the fixture:

| File | Exit | Cases | Verdict |
| --- | --- | --- | --- |
| `test/db.test.js` | 0 | 2 passed | green |
| `test/unit.test.js` | 0 | `top level`, `deep case`, `sibling` passed, `skipped one` skipped | not green |
| `hidden/throws.test.js` | 1 | none failed | `NoReport` (disagree) |
| `hidden/late.test.js` | 1 | 1 passed, one failed case named after the file | not green |
| failed `assert` after a passing case | 1 | `passes first` passed, `fails an assert` failed | not green |
| thrown `TypeError` | 1 | `throws a TypeError` failed | not green |
| syntax error | 1 | one failed case named after the file | not green |
| missing `require` | 1 | one failed case named after the file | not green |
| registers no test | 0 | one passed case named after the file | `Selection` |
| synchronous `process.exit(0)` inside its second test | 0 | one passed case named after the file, the passed first test not reported | `Selection` |
| `process.exit(0)` after an `await` in its second test | 0 | the first test passed, nothing of the second | green; only the comparison with the base run finds it (above) |

The pod test asserts the report and the verdict of the two `Selection`
rows; their exit 0, and the whole last row, were measured with Node 22
outside the pod (review of #17's part 1), and the `Selection` verdict
does not depend on the exit.

A failure inside a case is that case failed, after the cases that
passed; a file that does not load is one failed case named after the
file, with no stack in its message (`test failed`). So a reproduction
test that fails because it cannot load (a missing import, a syntax
error) reads as `Failed` like one that fails on the bug. This is the
load-failure rule part 2's outcome mapping (D6) rests on: a failed case
named after its own file is no failed test and maps to
`FailedToBuild`, never to `FailedOnAssertion`; the rule only ever maps
away from `FailedOnAssertion`.

vitest 4.1.8 on Cal.diy (`replica-acceptance` of #17's part 1, x86_64
and arm64, the same on both):

| File | Exit | Cases | Verdict |
| --- | --- | --- | --- |
| `apps/web/lib/withEmbedSsr.test.ts` (names with two spaces in a row: a describe title that ends in a space) | 0 | 8 passed, the baseline's 8 | green |
| `packages/features/calendars/lib/timezone-conversion.test.ts` (the title with ` > `) | 0 | 22 passed, the baseline's 22 | green |
| failed assertion after a passing case | 1 | `passes first` passed, `fails an assertion` failed | not green |
| thrown `TypeError` | 1 | `throws a TypeError` failed | not green |
| syntax error | 1 | one failed case named after the file (`Transform failed`) | not green |
| missing import | 1 | one failed case named after the file (`Failed to resolve import`) | not green |
| a test named by a template literal over two lines | 0 | 1 passed | green |
| registers no test | 0 | none: an empty `testsuite` of the file | `Selection` (no case) |

A whole file runs exactly the cases the baseline ran of it, with the same
names and outcomes, none skipped by the pattern. A test whose name holds
a real line break passes by its file, while the same test selected alone
by the name the report gives (`spans two lines`) is one skipped case,
not green (ADR-058 D10). vitest exits 0 for a file with no test, so the
rule that a report with no case is `Selection` is what keeps it from
passing. The test's count
of passed names with two spaces in a row (47 at the pinned commit) is no
count of line breaks: it also takes describe titles that end in a space,
which vitest's ` > ` join turns into two spaces (`withEmbedSsr.test.ts`
holds one), while ADR-058's 28 counts unit names that hold a line
break. vitest writes a load failure the way Node does: one failed
case whose `classname` and `name` are both the file, with the
transform's or resolver's error as its message. So the load-failure rule
holds for both runners. A run of one file took 0.7 to 1.0 s in the pod.

vitest 4.1.12 on Documenso (ADR-068; the same shared driver, the
scratch files under `packages/lib/boneli-scratch/`, `replica-acceptance`
x86_64 and arm64, the same on both):

| File | Exit | Cases | Verdict |
| --- | --- | --- | --- |
| `packages/lib/utils/sanitize-branding-css.test.ts` (the name with `"`) | 0 | 76 passed, the baseline's 76 | green |
| `packages/lib/server-only/pdf/insert-page-overlay.test.ts` (excluded: loads the skia-canvas binary) | 1 | one failed case named after the file | not green |
| `apps/remix/app/boneli-absent.test.ts` (outside `--dir packages/lib`) | 1 | none | `Selection` (no case) |
| failed assertion after a passing case | 1 | `passes first` passed, `fails an assertion` failed | not green |
| thrown `TypeError` | 1 | `throws a TypeError` failed | not green |
| syntax error | 1 | one failed case named after the file (Babel's `Unexpected token`: the macros plugin parses first) | not green |
| missing import | 1 | one failed case named after the file (`Cannot find module`) | not green |
| a test named by a template literal over two lines | 0 | 1 passed; alone by name not green | green |
| registers no test | 1 | one failed case named after the file (`No test suite found in file`) | not green |

The one shape that differs from vitest 4.1.8 is the file with no test:
4.1.12 fails it as a load failure, where 4.1.8 exited 0 with an empty
suite. Either way it never passes, and both are caught: by the load-
failure rule here, by the no-case rule there. No passed name of
Documenso's baseline holds two spaces in a row.

### D2. Runner paths

`Replica::runner_paths(&PreparedId) -> Result<Vec<RelativePath>,
ReplicaError>` gives the workspace paths the test runner loads besides
the tests, from the configuration the layer was prepared from; an
unknown handle is `UnknownPrepared`. The gates (part 2, D5) refuse a
diff that changes one of them, a path above one or one beneath one,
before any pod exists.

- **The format** gains the required key `[tests] runner_paths`: an
  array, possibly empty, of canonical relative paths by the
  `RelativePath` rule (no leading `/`, no empty, `.` or `..` component,
  no backslash, NUL or blank path), each listed once. Every refusal names
  the key's path (`tests.runner_paths[2]: ...`), as every rule of
  ADR-058 D2 does. A look-alike (`vіtest.config.ts` with a Cyrillic `і`,
  a trailing space) is another path and is taken as written: the runner
  loads the exact one.
- **Required, with no default.** A configuration that says nothing about
  what its runner loads would silently protect nothing; an empty list is
  a statement. A configuration an agent proposes (#14) must carry the
  key too.
- **The paths the commands name** are added to the list: for every
  suite, the program and every whole literal argument of `baseline`, then
  of `single`, that starts with `/workspace/`, the prefix removed, when
  the rest is a canonical relative path; each path once, at its first
  place, after the declared ones. For Cal.diy that adds
  `node_modules/vitest/vitest.mjs`. Not taken: `/workspace` and
  `/workspace/` alone, an option that holds a path (`--x=/workspace/a`),
  an argument with a placeholder, a path that is not canonical
  (`/workspace/a//b`), the exclusion arguments and the environment. The
  operator lists such files; the derivation is a convenience over the
  commands, and the list is what the rule rests on.
- **What to list**: the runner's configuration and the files that would
  replace it, every setup and global-setup file, repository-local
  reporters, the repository files the configuration imports and the
  environment files it or its setup reads. Files that only the code under
  test loads (mocks, fixtures, the code's own configuration) are not
  runner paths: they change what a test does, not what the report says
  about it.

**Cal.diy** (`replicas/cal-diy.toml`), read from the repository at the
pinned commit and from the sources of the versions its lockfile pins
(vitest 4.1.8, vite 6.4.2):

| Path | Why |
| --- | --- |
| `vitest.config.ts` | absent at the commit; vitest 4.1.8 looks for `vitest.config.{ts,mts,cts,js,mjs,cjs}` in that order in the root (`find.any(configFiles)` in `createVitest`), so an added `.ts` would replace the configuration |
| `vitest.config.mts` | the configuration |
| `packages/testing/src/setupVitest.ts` | its `setupFiles`; its imports are packages, and the two modules it imports at test time are mocks |
| `.env`, `.env.local`, `.env.`, `.env..local` | the configuration calls `loadEnv("", process.cwd(), "")`; vite 6.4.2 reads `.env`, `.env.local`, `.env.<mode>` and `.env.<mode>.local`, and with the empty prefix every variable of them that is not set yet is copied into `process.env` |
| `.env.test`, `.env.test.local` | vite reads vitest's mode files `test` with the two above, and vitest 4.1.8 copies their `VITE_` variables into `process.env` (`process.env[name] ??= envs[name]`) |

No `globalSetup`, no repository-local reporter (`dot` and `junit` are
vitest's own), and the configuration imports no repository file.
`vitest.workspace.ts` is not listed: vitest 4.1.8 discovers no workspace
file (`workspaceConfigPath` is always undefined, and a `test.workspace`
option is an error), and ADR-013 refuses changes to it by name anyway.
The aliases of the configuration (`vitest-mocks/...`, the platform
packages' sources) are loaded by the code under test. The fixture of
`boneli-acceptance` lists nothing: its runner is the image's `node` with
a relative glob, and Node 22 reads no configuration file without a flag.
ADR-121 (known limit 2) adds 16 paths to Cal.diy's list.

**Documenso** (`replicas/documenso.toml`, ADR-068), read the same way
(vitest 4.1.12, vite 7.3.7, vite-plugin-babel-macros 1.0.6,
babel-plugin-macros 3.1.0, `@lingui/conf` 5.9.5):

| Path | Why |
| --- | --- |
| `packages/lib/vitest.config.ts` | the configuration; the suite commands name it with `--config`, so vitest looks for no other name (`createVitest` resolves `options.config` and searches `configFiles` only without it) |
| `lingui.config.js`, `lingui.config.cjs`, `lingui.config.ts` | the configuration's only plugin compiles Lingui's macros with Babel inside the runner's own process; the macro loads the Lingui configuration that `@lingui/conf` finds from the working directory, the workspace root, through jiti, trying `lingui.config.js`, `.cjs`, `.ts` in that order. `.ts` is there, and an added `.js` or `.cjs` would replace it |
| `packages/lib/constants/locales.ts` | the one repository file `lingui.config.ts` imports; it imports only `zod` |
| `.env`, `.env.local`, `.env.test`, `.env.test.local` | vite 7.3.7 reads them for vitest's mode `test` from the root (`getEnvFilesForMode`), and vitest copies their `VITE_` variables into `process.env` |

No `setupFiles`, no `globalSetup`, no repository-local reporter, and the
configuration imports no repository file. Lingui's later search places
(`.mjs`, the `lingui` key of `package.json`, `.linguirc*`) are never
read while `lingui.config.ts` exists, and removing it is a change of a
listed path; `package.json` is a dependency file ADR-013 refuses anyway.
ADR-121 (known limit 2) adds 29 paths to this list.

**Not listed, and no fixed list can hold it:** babel-plugin-macros runs
in the runner's process too. For every file that uses a macro it looks
for its own configuration (`.babel-plugin-macrosrc`, `.json`, `.yaml`,
`.yml`, `.js` and `babel-plugin-macros.config.js`, and the `babelMacros`
key of `package.json`) in that file's directory and in every directory
above it, and it loads every import whose source ends in `macro` or
`.macro` (`.js`, `.ts` and the other resolved extensions) as a macro. A
diff that adds such a file beside code a test loads runs its code where
the report is written. 166 files of the commit use a Lingui macro, in
`apps/remix`, `packages/lib`, `packages/ui`, `packages/email` and
`packages/ee`, so the directories are many and grow with the code. Part
2's runner-path rule (D5) must therefore also refuse, by name, a diff
that adds or changes a file of those configuration names anywhere, or a
file whose name without its extension ends in `macro`, on a replica
whose runner compiles macros; this ADR states the requirement, and part
2 decides its form.

`runner-paths-are-declared` is the sixth new clause: the fixture's declared
paths plus those its commands name, exactly; a list without a path fails
the fixture, as `egress-is-declared-hosts` does. Its mutant drops the
last path. The contract then counts 115 clauses and 143 mutant cases
over all ports (109 and 137 before; `mutant_table_covers_every_clause`
prints them).

**No count bound of its own.** A configuration is at most 262,144 B
(ADR-058 D8), and the shortest entry, `"a",`, takes 4 B, so a list holds
at most 65,536 entries; the commands add at most 16 suites × 2 commands
× 64 elements = 2,048. A bound of its own would need a number with a
reason, and any number below what a real repository lists refuses its
configuration. Duplicates are found through a set, so an agent's
configuration of 65,536 entries costs O(n log n) comparisons, where a
scan of the list would make about 2.1 × 10⁹.

### The adapter (part 2)

`boneli-verifier-replica` implements `Verifier` over the `Git` and
`Replica` ports and nothing else: `ReplicaVerifier<G, R>` holds both
behind `Arc`s, as `ReplicaPods` holds its ports, with a
`VerifierConfig { repo, prepared }` per run (#32 builds it from the
run's `DebugRequest.repo` and the replica it prepared from the run's
base). Every call fetches the base itself, so calls are stateless and
none trusts an earlier one. Every port error becomes a `JobFailure`
whose detail is `<step>: <the port's error>` (`fetch_base`, `read`,
`apply`, `patch_between`, `runner_paths`, `snapshot`, `open`, `test`,
`close`), at 0 µUSD. No external crate and no support crate: the
domain and the application only, with `boneli-memory` as a
dev-dependency. `verify_fix` is the fix gate of D7 (part 3b); nothing
wires the crate before #32. The crate is on the always-review list (#17 STOP 1,
decision 5).

### D3. Citations

One `Git::fetch_base`, then one `Git::read` per distinct path, in the
order of the first citation that needs it, so a citation list costs
one read per file however often a file is cited.

- **`Unverifiable`**: the domain's own precheck refuses the citation
  (`gate::citation_problem`: the path rule of ADR-002 D2, line 0, a
  blank quote, a SHA other than the base). The domain checks this before
  it asks, and the adapter applies it again instead of relying on that;
  a blank quote would otherwise match any blank line. Also
  `Unverifiable`: `read` gives no file (absent, a directory, a symlink, a
  gitlink, a path through a linked directory: `boneli-git-cli` reads
  through `ls-tree` and takes only modes `100644` and `100755`), or the
  start line is past the end. A path is literal: `~/x`, `file:x`,
  look-alike dots and a case variant of an existing path are absent
  paths, so `Unverifiable`, and a path the rule refuses is never read.
- **`Mismatch`**: the start line exists and the text differs, including
  a quote that runs past the end of the file.
- **`Verified`** otherwise.

**Lines.** Both the file and the quote split on `\n` only, with one
trailing `\r` removed per line, so a CRLF file verifies an LF quote. A
text that ends in `\n` loses exactly one empty last element: `a\n` is
one line, `\n` one empty line, the empty file no line, and the quote
`x\n\n` is `x` followed by a required blank line. A file with `\r`-only
line ends is one line. Each line is compared byte for byte after ASCII
space (0x20) and tab (0x09) are trimmed at both ends, because an agent
quoting code commonly drops or changes indentation. Nothing else is
normalized: a no-break space, an ideographic space, a Cyrillic letter, a
fullwidth letter, a zero-width character, a tab for a space inside the
line or a case change is a mismatch, and a file that is not UTF-8 is
compared as bytes.

**Arithmetic.** A quote of `k` lines at line `n` of a file of `L` lines
needs `n + k − 1 ≤ L`, computed in `u64`: `n ≤ 4,294,967,295` and `k` is
at most the quote's bytes plus 1, so it cannot overflow. Citations have
no count cap of their own: their number is bounded by the root-cause
job's output limit (the shortest citation object,
`{"path":"a","line":1,"quote":"q"}`, is 32 B plus a comma), and their
time by the run's duration budget, which charges the verify job (ADR-002
D3).

### D4. The reproduction test's shape

The reproduction test is a diff in the `Git` adapter's format (the
agent adapter's `Git::diff` of its export). Applied to the base, the
patch from the base to the result (`Git::patch_between`) must be
`Ok(Ok(patch))` with exactly one change, absent on the base
(`before: None`) and an `EntryKind::File` after, at a path
`RelativePath::parse` accepts. So the test cannot edit application code
that the fix would then revert, cannot remove or replace a file, and
cannot add a symlink, an executable or a gitlink. A diff that does not
apply, a path that is not UTF-8 (`Ok(Err(UnreadablePath))`), 0 or 2
changes, a modified or deleted file and any other kind are a
`JobFailure` before any pod exists. The detail names the rule and the
count or kind, never the agent's bytes or path. Whether a suite takes
the file is the replica's to say: a file no suite takes is `Selection`
from `test`, a `JobFailure` here.

### D5. What a diff must not touch

Applied to every change and every base symlink of a patch: in part 2 to
the reproduction test's, in part 3 to the test's and to the fix's.
Every refusal is a `JobFailure` before any pod exists, naming the rule,
the change's index and the operator's runner path, never the agent's
path.

- **Runner paths** (D2): a change at a runner path, beneath one or above
  one (a file or link replacing a directory that holds one) is refused.
  Paths compare as written: `Setup/vitest.ts`, `setup/vitest.ts ` and
  `setup/vіtest.ts` (a Cyrillic `і`) pass, because the runner loads the
  exact path.
- **Base symlinks** (`Patch::base_links`) at, above or beneath a runner
  path refuse the run, whatever the diff changes: the runner would load
  the link's target, which a diff can change without touching the
  listed path. The detail tells the operator to list the target instead.
- **babel-plugin-macros names** (D2's requirement). A change is refused
  when the last component of its path is one of the plugin's
  configuration names (babel-plugin-macros 3.1.0's cosmiconfig
  `searchPlaces`: `package.json`, which holds its `babelMacros` key,
  `.babel-plugin-macrosrc` and its `.json`, `.yaml`, `.yml` and `.js`
  forms, and `babel-plugin-macros.config.js`), or when any component of
  its path names a module the plugin loads as a macro: it ends in
  `macro` (an import of `x/macro` or `x.macro` resolves that file, or
  that folder's index), it ends in `macro` once its last extension is
  removed (`macro.js`, `x.macro.ts`), it ends in `macro` once a `.js` or
  `.cjs` before that last extension is removed too (`macro.js.ts`), or it
  holds `.macro.` (`x.macro.cjs`, and `x.macro.test.ts`, which the
  requirement names as `*.macro.*`). The match is exact, as the plugin's
  pattern (`/[./]macro(\.c?js)?$/`) and Linux's module resolution are:
  `Macro.ts` and `macros.ts` pass. A base symlink under such a name
  refuses the run: the plugin would load its target, which the name rule
  never sees.
  - **How the set is derived.** babel-plugin-macros 3.1.0 treats an
    import as a macro when its source matches that pattern, so the source
    ends in `/macro`, `.macro`, either with `.js` or `.cjs` after it. It
    then resolves the source with the `resolve` package
    (`nodeResolvePath`): the path as written, then the path with each of
    the plugin's extensions `.js`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.jsx`
    appended, then the path as a folder (its `package.json` `main`, or
    `index` with one of those extensions). So a module it loads is named
    `P` + `macro` + `S` + `E`, where `P` is empty or ends in `.`, `S` is
    empty, `.js` or `.cjs`, and `E` is empty or one extension, or it lies
    in a folder named `P` + `macro` + `S`. The four forms above cover
    every such name: `E` and `S` empty is "ends in `macro`", one of them
    empty is "once its last extension is removed", both present is the
    third form, and a `P` that ends in `.` always leaves `.macro.` or a
    trailing `.macro`. The third form was missing until review run 1 of
    part 2: with only `macro.js.js` in a folder, `resolve.sync('./macro.js',
    {extensions})` returns it (checked with `resolve` 1.22.8, the range
    3.1.0 takes; likewise `macro.cjs.js`, `macro.js.ts`, `macro.cjs.tsx`,
    `macro.js.mjs` and `x.macro.js.jsx`). The rule removes any last
    extension, not only the plugin's six, so `macro.js.map` is refused
    too: a superset costs a refused name, while a list would need a
    change whenever a resolver's list grows. A folder named `macro.js` or
    `macro.cjs` is "once its last extension is removed".
  - **On every replica**, not only those whose runner compiles macros.
    The port does not say what a runner's plugins do, and a flag would be
    one more configuration key whose omission protects nothing, the
    failure mode D2 makes `runner_paths` required to avoid. The cost is
    over-refusal of rare names: a fix to a file named `*macro*` or a
    `package.json` (already refused by ADR-013 as a manifest) in a
    repository that does not use the plugin, and a repository with a
    symlink under such a name cannot be verified at all.
  - Any change counts, a removal included: removing a configuration or a
    macro module changes what the runner's process loads.
- **Cost**: at most 65,536 runner paths (D2) per change; a reproduction
  test has one change, and a fix within ADR-013's default 25-file limit
  costs at most 25 × 65,536 = 1,638,400 prefix comparisons, plus the
  same per base symlink.

### D6. The outcome of a `File` run

The reproduction gate runs, in this order: `fetch_base`; `apply` of the
test; `patch_between`; the shape rule (D4); `runner_paths` of the
prepared replica and D5; `snapshot` of the base with the test; one
`open` of a `Verify` pod with no broker and that snapshot as its
workspace; `test` with run `verify-file` and `Selection::File` of the
test's path; `close`. The pod is closed on every path once it is open.
A `close` that fails after an observation discards the observation and
is a `JobFailure` naming the close's error and the status it discarded;
a `test` and a `close` that both fail are one `JobFailure` naming both.
A status is never returned past a pod that may still hold the run.

The report maps to a `TestStatus` by the first row that matches:

| # | Observation | `TestStatus` |
|---|---|---|
| 1 | a run's status `TimedOut` | `TimedOut` |
| 2 | a run's status `Signal(_)` | `Errored` |
| 3 | not exactly one `SuiteRun`, or no case | `Unknown` |
| 4 | any case `Errored` | `Errored` |
| 5 | any case `Skipped` (`.skip`, `.todo`) | `Unknown` |
| 6 | a case named after the file (D1's rule): failed, it is the runner's load failure; otherwise it is no test | `FailedToBuild`, else `Unknown` |
| 7 | a case `Failed`, status `Code(0)` | `Unknown`: the exit and the report disagree |
| 8 | a failed case has a failure the runner names a per-test timeout | `TimedOut` |
| 9 | a failed case has no failure, or one that is no failed assertion | `Errored` |
| 10 | a case `Failed`, every failure of every failed case a failed assertion | `FailedOnAssertion` |
| 11 | every case `Passed`, status `Code(0)`, the report green | `Passed` |
| 12 | every case `Passed`, otherwise | `Errored` for `Code(n ≠ 0)`, else `Unknown` |

Only `FailedOnAssertion` passes the reproduction gate (ADR-002 D2). One
failing case beside two passing ones is row 10: the file reproduces; a
`Failed` beside an `Errored` case is row 4. Row 6 rests on D1's measured
load failures (a syntax error, a missing import or `require`, a late
failure after the file's tests in Node, and vitest 4.1.12's file with no
test are one failed case named after the file) and only ever maps away
from `FailedOnAssertion`, so a test that cannot load never counts as a
reproduction. A passed case named after the file is `Selection` in the
adapter already (D1); if one reaches the map, row 6 makes it `Unknown`.
Row 9 also requires the report's own `green`, so a map and an adapter
that disagree give `Unknown`. The rule of D1 that recognises a case
named after the file is copied from `boneli-replica-toml`'s verdict,
because an adapter cannot depend on another; both carry the same rule
and the same cases.

**Rows 8 to 10: what the runner says a failure was.** vitest 4 and
Node write every error inside a case as a `<failure>` and never write
`<error>`, so `CaseOutcome::Failed` alone holds a failed assertion, a
call of an export the fix has yet to add, a test past its timeout and a
hook's error alike. Mapped to `FailedOnAssertion` as one row, the gate
passed all of them (review run 1 of part 2): an agent that writes its
test against the API the fix will add (`parseDate2` where the base has
`parseDate`) gets a `TypeError` inside the case, not a load failure:
vitest's module transform turns the named import into a property read
at the call (`__vite_ssr_import_1__.parseDate2 is not a function`), and
a Node namespace import (`m.newFn()`) fails the same way; only Node's
named ESM import fails at load (D1's rule, row 6). The fix then only has
to add the name; nothing was reproduced. The domain separates `FailedOnAssertion` ("failed on an
assertion"), `Errored` ("panic, crash, setup error") and `TimedOut`, and
ARCHITECTURE asks for a test that "fails on an assertion, not on
compilation".

So the `Replica` port carries what the report wrote for each failure
(`TestCase::failures`: every `<failure>` and `<error>` of the case with
its `type`, its `message` and its text, in report order; contract clause
`case-failures-are-carried`, failed by a mutant that drops them), and
the map reads it per failure (`outcome::failure_ended`):

| Runner writes | Ended |
|---|---|
| an `<error>` | other |
| `<failure>` whose message or text holds `is not a function`, `is not defined`, `is not a constructor`, `Cannot read properties of undefined (reading `, `Cannot find module ` or `[vitest] No "` | other |
| `<failure>` with `type="AssertionError"` | assertion |
| `<failure>` with `type="Error"` and a message that starts `Test timed out in ` | per-test timeout |
| `<failure>` with `type="Error"` and a message that starts `Hook timed out in ` | other |
| `<failure>` with `type="Error"`, any other message | assertion |
| `<failure>` with `type="testTimeoutFailure"` | per-test timeout |
| `<failure>` with `type="testCodeFailure"` whose text holds the line `  failureType: 'testCodeFailure',` and, on the line right after the first such line, `  cause: AssertionError [ERR_ASSERTION]: `, unless a later line starts `    operator: 'throws'` or `    operator: 'rejects'` and one starts `    actual: TypeError` or `    actual: ReferenceError` | assertion |
| anything else: another type, no type | other |

The first row that matches wins. The `Error` rows and the
missing-symbol row are the operator's decision on review run 2 of part 2:
failures are classified by type and message, not by type alone. The
last three phrases of that row were added on review run 3 of part 2
(operator decision, below).

A failed case is an assertion only when it has at least one failure and
every one of them is an assertion, and the file only when every failed
case is; a timeout anywhere is row 8, anything else row 9. An empty list
on a failed case is row 9, so an adapter that carries nothing fails
closed, and so does a type a later runner adds.

The names are measured, not taken from documentation (review runs 1
and 2 of part 2 and their fix rounds, the same test files on each
runner, exit 1 every time; the rows added at review run 2 on vitest
4.1.12 only, under Node 22.22.2 and 24.23.0, and on Node's runner also
22.23.4, with the same shapes):

| Inside the case | vitest 4.1.8 and 4.1.12 (`type`, the same in both) | Node 22.22.2 and 24.23.0 (`type`; cause in the text) |
|---|---|---|
| `expect(1).toBe(2)`, `expect(...).toThrow()`, `expect.soft`, `.resolves`, `toEqual` with an asymmetric matcher, `toHaveBeenCalledWith` | `AssertionError` | — |
| an `expect.extend` matcher (jest-dom's `toBeInTheDocument`), `toSatisfy` | `Error` | — |
| `toThrow('Invalid date')`, `toThrow(RangeError)`, `.rejects.toThrow`, `.not.toThrow()` around a missing export, member or constructor, or an undefined global | `AssertionError`; the text shows `... is not a function` (`is not defined`, `is not a constructor`) under `Received:`, the message only when vitest does not cut it short | — |
| `toHaveBeenCalledWith` whose spy got such an error or its message | `AssertionError`; the text shows it in the diff | — |
| `assert.throws` / `assert.rejects` around a missing export or an undefined global | — | `testCodeFailure`; `AssertionError [ERR_ASSERTION]`, its `operator: 'throws'` / `'rejects'` and `actual: TypeError: m.parseDate2 is not a function` (`ReferenceError: ... is not defined`) at four spaces |
| `assert.throws` / `assert.rejects` around another `TypeError` or `ReferenceError` (`Cannot read properties of null`, a binding read before its `let`) | — | the same, with that `actual` |
| `assert.doesNotThrow` / `doesNotReject` around a missing export, `deepStrictEqual` on its message | — | `testCodeFailure`; `AssertionError [ERR_ASSERTION]`, the message shows `is not a function` |
| `assert.ok(m.parseDate2)`, `typeof` compared | `AssertionError` | `testCodeFailure`; `AssertionError [ERR_ASSERTION]` |
| `chai` `assert.equal` (vitest's `assert`) | `AssertionError` | — |
| `node:assert` `strictEqual`, `ok`, `deepStrictEqual`, `throws`, `fail` | `AssertionError` | `testCodeFailure`; `AssertionError [ERR_ASSERTION]` |
| a missing export called | `TypeError` | `testCodeFailure`; `TypeError` (22), `TypeError [Error]` (24) |
| `throw new Error('x')`, a rejected `RangeError` | `Error`, `RangeError` | `testCodeFailure`; `Error`, `RangeError [Error]` (24) |
| a thrown string or `null` | none (text `Unknown Error: str`) | `testCodeFailure`; the value, on one line |
| an `Error` whose `name` is set to `AssertionError` | `AssertionError` | `testCodeFailure`; `Error [AssertionError]` |
| the test past its timeout | `Error`, message `Test timed out in 300ms.` | `testTimeoutFailure` |
| `beforeEach` throws | `Error` (`ECONNREFUSED`) on the case | `hookFailed` |
| `afterEach` throws | `Error` on the case | `hookFailed` |
| `beforeEach` or `afterEach` whose `expect` fails | `AssertionError` on the case | `hookFailed` |
| `beforeEach` past its timeout | `Error`, message `Hook timed out in 200ms.` | `hookFailed`, cause `'test timed out after 200ms'` |
| `before`/`beforeAll` throws | the case `<skipped/>` (row 5), plus a failed case named after the describe | the case `cancelledByParent` |
| `expect.assertions(1)` unmet | `Error` | `t.plan(2)` unmet: `testCodeFailure`, cause a string |
| an inline snapshot mismatch, a snapshot missing under `CI` | `Error` | — |
| an `Error` with a failed assertion as its `[cause]` | — | `testCodeFailure`; `Error`, the assertion as its `[cause]` one level deeper |
| a failed `node:assert` in a subtest | — | `testCodeFailure`; `AssertionError [ERR_ASSERTION]` |

What follows from the table:

- **vitest's `type` is the thrown error's `name`**: its `expect`,
  `chai`'s `assert` and `node:assert` throw an `AssertionError`, and
  every `expect.extend` matcher (vitest's `JestExtendError` sets no
  name), `toSatisfy`, an unmet `expect.assertions` and a snapshot
  mismatch throw a plain `Error`. Both are assertions: Cal.diy's setup
  file registers jest-dom's matchers (review run 2 of part 2 read it at
  the pinned commit), so a reproduction such as
  `toBeInTheDocument()` fails as `Error`, and refusing it would refuse
  an honest failing assertion in normal operation. The report cannot
  tell such an `Error` from a `throw new Error(...)` in the test or in
  the product (both carry a name and a message only), so a plain `Error`
  the code under test throws counts as an assertion too; it still failed
  on the base, and the fix gate (part 3) decides whether the fix ends it.
  A timeout is `Error` with vitest's own message, told apart by its
  start; a hook past its timeout starts `Hook timed out in ` and is a
  hook's error, row 9. An error class with a name of its own (a
  `TypeError`, Testing Library's `TestingLibraryElementError` by its
  source, not measured) is row 9.
- **A missing symbol is no reproduction, also when the test caught it.**
  A test written against the API the fix will add can call the missing
  name inside a matcher or an `assert` that expects a throw:
  `expect(() => parseDate2('bad')).toThrow('Invalid date')`,
  `.rejects.toThrow(...)`, `assert.throws(() => m.parseDate2('bad'),
  /Invalid date/)`. On the base the call throws `TypeError: ... is not
  a function`, the matcher catches it and fails as an assertion, and the
  fix gate would pass as soon as the fix adds the name with that throw
  (review run 2 of part 2). So a failure whose message or text holds
  `is not a function`, `is not defined` or `is not a constructor` (V8's
  words for a call of a non-function, an unbound name and a `new` of a
  non-constructor) is row 9, under both runners. The text is read as
  well as the message because vitest cuts a long received message short
  in the `message` attribute and writes it whole in the text. Under
  vitest this is a heuristic over message text, and its boundary is
  stated here: a test that catches the error and rewraps it so that its
  words are gone passes, and a test whose own expected or received value
  merely reads like one of these three or the three below is refused
  (it fails closed). The rewrap is tampering, not normal operation; a
  matcher reports the error it caught unchanged, as the table shows.
- **Three more phrases, from review run 3 of part 2.** The three V8
  words above are not all the ways a runtime names what the base lacks.
  Measured on vitest 4.1.12 under Node 22.22.2 and Node's runner 22.22.2,
  each with a real report, exit 1:
  - `Cannot read properties of undefined (reading ` is V8's message when
    a missing export or a member the fix adds is used as an object:
    `expect(() => newSchema.parse({})).toThrow('Required')`,
    `schemas.bookingV2.parse(...)` inside `toThrow`, `.rejects.
    toMatchObject({ code })` and `toThrow(expect.objectContaining(...))`
    around it. vitest writes an `AssertionError` that holds the words in
    its text (under `Received:` or in the diff), its message cut short or
    without them. Node's report of `assert.throws` around the same call
    was row 9 already, by the exact rule (`actual: TypeError`).
  - `Cannot find module ` is the loader's message for a module that is
    not there: vitest's `await import('../src/slug.js')` of a module the
    fix adds, inside the case, is a plain `Error` (`Cannot find module
    '/src/slug.js' imported from ...`, `code: 'ERR_MODULE_NOT_FOUND'`);
    Node's runner writes the same words for its ESM loader. A static
    import fails at load (D1's row 6); a dynamic one does not, and
    vitest's docs recommend it after `vi.mock` / `vi.doMock`. A CJS
    `require` of a missing file inside a case gives the same words by
    reasoning, not measured.
  - `[vitest] No "` starts vitest's plain `Error` for a missing export of
    a module the test mocks with `vi.mock(path, async (importOriginal) =>
    ...)`, called with no matcher: `[vitest] No "helperB" export is
    defined on the "../src/helper.js" mock. Did you forget to return it
    from "vi.mock"?`. `is not defined` does not match `is defined`.

  Each phrase is read in the message and the text, as the three before.
- **Known limit: a product crash in these words cannot be reproduced.**
  The rule cannot tell a missing symbol the fix adds from a real crash
  of the product whose message carries the same words:
  `data.items.map is not a function` when an API returns an object, a
  `ReferenceError` from a typo in a rarely run branch, `Cannot read
  properties of undefined (reading 'x')` on a missing field. Every honest
  form of such a reproduction is row 9: the call itself (a `TypeError`
  or `ReferenceError`), `.not.toThrow()`, `.resolves.toEqual(...)`,
  `assert.doesNotThrow`, or an assertion on a handler that returns
  `{ error: e.message }`. vitest's text carries only the assertion's
  frame, not the frame of the caught error, so no rule over the report
  tells the two apart, and a narrower phrase (an import binding only)
  would let a missing method on an existing object through again. Such
  a bug is refused by design until the structural fix (#266) tells the
  two apart by where the error was thrown; refusing it fails closed, and
  a reproduction that hid the words to pass would be the rewrap the
  previous point calls tampering (operator decision on review run 3 of
  part 2).
- **Node's exact rule.** Node writes what an `assert.throws` or
  `assert.rejects` caught as the cause's `actual` property and the
  assertion as its `operator`, both at the cause's property indent of
  four spaces. A failed assertion whose cause has `operator: 'throws'`
  or `'rejects'` and an `actual` that is a `TypeError` or a
  `ReferenceError` is row 9, whatever its message says: those are the
  errors a missing or misused symbol throws, and the two operators are
  the ones that catch them. That also refuses a test that expects a
  `RangeError` and gets a `TypeError` from a real null read on the base;
  it fails closed, and the reproduction states its assertion on the
  value instead. `doesNotThrow`, `doesNotReject` and an assertion on the
  error's message are left to the missing-symbol words above, which
  apply under Node too.
- **Node's `type` is its failure type**, so `testCodeFailure` holds every
  error the test's own code threw and the error's name is only in the
  text, as the `cause` of Node's wrapper error. The text is `util.inspect`
  of the wrapper: its message first, then `code`, `failureType` and
  `cause` at two spaces. The map takes the first failure type line and
  the line after it; Node 24's `TypeError [Error]` and an error renamed
  `Error [AssertionError]` do not match. `hookFailed` (a hook's error,
  its timeout included) and `cancelledByParent` are row 9.
- **A failed assertion or a plain `Error` inside a hook is not told
  apart under vitest**: vitest writes a `beforeEach` or an `afterEach`
  whose `expect` fails, or that throws an `Error`, as the case's own
  failure, with nothing in the type, the message or the text that names
  the hook, so it is row 10. An assertion still failed on the base;
  under Node the same hook is `hookFailed`, row 9. Cal.diy's global
  setup registers no hooks (review run 2 checked the pinned commit), so
  the case arises only from hooks the agent writes in its own test.
  **Requirement on part 3:** the fix gate must refuse a hook
  precondition that still fails with the fix applied; D1's comparison
  gives it that, since the file must pass on base plus the fix. The
  reproduction gate's soundness for this case rests on that.
- **A fault of the environment on one run is no reproduction.** A plain
  `Error` is row 10 under vitest, so a Node system error in the test
  body (`connect ECONNREFUSED`, `ENOENT` from `fs`) on a run where
  PostgreSQL or a service was not yet ready reads as a failed assertion;
  on base plus the fix the fault may be gone, and D1's comparison would
  see a fixed bug. **Requirement on part 3:** the reproduction run and
  the third run, both on base plus the test, must agree on the status
  and on each case's failure classification (`failure_ended`); if they
  do not, the result is `Unknown` and the fix does not pass. A fault
  that happens once lands on one of the two runs only and is refused;
  one that happens every time also fails on base plus the fix, which
  D1's comparison refuses, as for a hook above (operator decision on
  review run 3 of part 2).
  ADR-109 reads `ENOENT` from `fs` and the other file-system codes a
  change to the tree can cause as no assertion; a refused connection
  still is one.
- **An unmet `expect.assertions` and a snapshot mismatch are row 10**:
  vitest throws them as `Error`, which the operator's rule counts as an
  assertion. A snapshot the base run cannot find under `CI` fails on
  base plus the fix just the same, so the fix gate refuses it; Node's
  unmet `t.plan` is a string cause, row 9.
  ADR-096 (D2 and D4, item 6) corrects the snapshot sentence: a fix
  can ship the snapshot file.
  ADR-104 closes it for vitest: a snapshot vitest does not have is no
  assertion.
- **The test is the agent's own code**, and what it throws is its
  choice: an error renamed `AssertionError` reads as one under vitest,
  a message can carry Node's two lines, and a caught error can be
  rewrapped without its words. That is tampering, and it buys nothing a
  real failing assertion would not. The rule refuses a missing symbol
  the runtime reports, by its words or Node's exact rule; it does not
  see a test that checks for the name itself and never calls it
  (`expect(typeof parseDate2).toBe('function')`, `assert.ok(
  m.parseDate2)`), which fails on an assertion about the name, not about
  the bug, and is row 10. Such a test is no reproduction either; telling
  it apart needs the test's source, so it is the reviewer's and the fix
  gate's, as before. The rule classifies what an honest test reports.

**D1's comparison** (the requirement on parts 2 and 3) is
`outcome::file_status_against(after, base, file)`: the same map, and a
`Passed` becomes `Unknown` unless `after.not_passed_from(base)` is
empty, so every case the base run of the file reported, by suite, file
and name, is passed as many times. A report of a passed first test whose
second test vanished maps to `Passed` alone and to `Unknown` against a
base run that reported both. The reproduction gate has no earlier run of
the file to compare with (the file is new on the base), and a vanished
case there leaves a report that maps to `Passed`, which fails the gate;
the fix gate (part 3) judges its run of the file on base plus the fix
against a run of the same file on base plus the test, never alone.

### D7. Excluded files (part 3a) and the fix gate (part 3b)

The fix gate (part 3b) compares the baseline on the base with the
baseline on base plus the fix, case by case. A suite's exclusion
(`exclude_amd64`, `exclude_arm64`, ADR-058 D5) keeps test files out of
both baselines, so a fix that breaks only an excluded file would pass
unseen; ADR-071 recorded that gap for `reschedule.test.ts`. The gate
therefore runs every excluded file alone, with `Selection::File`, on the
base and on base plus the fix (#17 STOP 1 of part 3, decision 3: not
clean on the base is `Unknown`, clean on the base but not with the fix
is `Failed`). For that it must know the files.

- **The port**: `Replica::excluded_files(&PreparedId) ->
  Result<Vec<ExcludedFiles>, ReplicaError>`, with `ExcludedFiles {
  suite, files }`: for each suite that excludes files on the platform
  the layer was prepared for, in the configuration's order, the files
  its exclusion keeps out of the baseline. A suite that excludes none is
  not listed, so a configuration without an exclusion gives an empty
  list. `Selection::File` routes each file to that suite. An unknown or
  released handle is `UnknownPrepared`.
- **The format**: two optional suite keys, `excluded_files_amd64` and
  `excluded_files_arm64` (#17 STOP 1 of part 3, decision 2). Each of the
  following is `Config` at the key's path:
  - the key is missing while the same architecture's `exclude_*` is
    set, or set while that `exclude_*` is missing;
  - it is empty;
  - an entry breaks the `RelativePath` rule (D2's wording), or starts
    with `-`: the file becomes a whole argument of the suite's `single`
    command, where a runner reads it as an option;
  - a file is listed twice by one suite, or by two suites of one
    architecture (named before the route rule below, which would refuse
    the second listing anyway, so the refusal names both suites);
  - an entry routes to another suite: the first suite in file order with
    a suffix the file ends with must be the one that lists it, or no
    suite takes it at all. This is checked once every suite is read;
  - an architecture lists more than `MAX_EXCLUDED_FILES` = 5 files over
    all its suites (D8);
  - with `[data]`, `max_live_copies` is below 3 plus that architecture's
    count (D8).

  A look-alike (a Cyrillic `а`, a directory name with a trailing space)
  is taken as written, as in D2: the gate reads each file at the base
  first, and a file that is not there is a `JobFailure` that names the
  suite and the file (part 3b).
- **Why listed by the operator, not derived from the arguments.** The
  arguments are the runner's own flags: vitest's `--exclude` takes a
  glob, Node's `--test-skip-pattern` a name pattern, and the loader
  checks only their shape (ADR-058 D5). Reading them would mean
  evaluating a glob against a tree the loader does not have, or mapping
  a name pattern to files, both runner-specific. The operator who writes
  the exclusion knows which files it is for (ADR-071 names one), and the
  replica acceptance checks the list at the pinned commit: the baseline
  reports none of the listed files, and each runs alone through the
  port.
- **Why required next to `exclude_*`.** A configuration that excludes
  but lists nothing would let the gate take the excluded files as
  covered by their suite's baseline, which is the gap this decision
  closes. An empty list is refused for the same reason: an exclusion
  that keeps out no test file has no business in the configuration.
- **Why per architecture.** Exclusions are per architecture (ADR-058
  D5, deasync on x64 only), and so are the files they keep out.
- **An agent's configuration** carries neither key: the rule that
  refuses `exclude_*` in it (ADR-072 D2) refuses it at the exclusion
  first, and a list without an exclusion is refused by the format rule
  above, at the list.
- **Shipped**: Cal.diy lists
  `packages/features/bookings/lib/handleNewBooking/test/reschedule.test.ts`
  on both architectures (ADR-071); Documenso and the Node fixture exclude
  nothing. `excluded-files-are-declared` is a new clause: the fixture's
  excluding configuration gives exactly its declared list, a
  configuration without an exclusion gives none, and a released handle
  is `UnknownPrepared`. Both configurations are prepared before either
  handle is asked, so an adapter that answers from its last `prepare`
  instead of the handle it is given fails (review of #270; a regression
  mutant does exactly that). Its mutant drops the last file. The
  contract then counts 147 clauses and 190 mutant cases over all ports
  (146 and 189 before; `mutant_table_covers_every_clause` prints them).
- **The acceptance** (`tests/replica/driver.rs`) requires
  `excluded_files` of the prepared layer to equal the replica's own list
  of files the baseline must not report (Cal.diy: the reschedule file;
  Documenso: none), and after the baseline runs `Selection::File` of
  each listed file and prints its time and report. That report must
  hold only the file's cases under its suite; a `NoReport` is printed as
  such, not failed, because a file excluded for a late rejection may end
  that way (ADR-071) and the acceptance must not turn its flake into its
  own. These lines give D8 the measured time of one excluded file run as
  the gate runs it.

**The fix gate** (part 3b, `fix::verify`) measures every field of
`FixChecks` in three `Verify` pods with no broker, opened one after
another, each from exactly one tree: B, the base; T, the base with the
test; F, the base with the diff (the agent adapter returns the fix diff
against the base, so F holds the test).

| Pod | Runs, in order | Copies |
|---|---|---|
| B | `Baseline` (`verify-baseline`), then `File(e)` for each excluded file `e` (`verify-excluded-<i>`) | 1 + n |
| T | `File(p)` twice: R (`verify-file`), then C (`verify-file-again`) | 2 |
| F | `File(p)` twice, A (`verify-file`) then A' (`verify-file-again`), when the fix changes a path other than `p` and F holds a regular file at `p`; then `Baseline`, then `File(e)` for each excluded file F still holds | 3 + n (1 + n without A and A') |

Before any pod, in this order: the test applied and its shape (D4)
giving its path `p`; the fix applied and its patch (a path that is not
UTF-8 is a `JobFailure` naming the rule); `reproduction_test_unchanged`;
the runner-path and babel-plugin-macros rules (D5) on the test's and the
fix's patch; `excluded_files` and one `Git::read` of each listed file at
the base (no regular file there is a `JobFailure` naming the suite and
the file). Each pod is closed on every path once it is open, and a
failed `close` discards its observations and becomes one `JobFailure`
naming both errors (part 2). Every other port error is a `JobFailure`
naming its step and pod, a `NoReport` included. No field short-circuits
another, so `FixChecks` stays truthful in field order and `fix_gate`
reports the first failure.

- **`reproduction_test`** (`outcome::fix_status`) is `Unknown` unless R
  and C both map to `FailedOnAssertion` and agree. Then:
  - a fix whose patch changes no path but `p` (the test alone, the test
    edited, or nothing at all) is `FailedOnAssertion`, and the file does
    not run on F: the code R and C failed on is unchanged, so nothing
    was fixed, and a run on F could only pass by chance. `fix_gate`
    gives `FixCheckFailed(ReproductionTest)`, the outcome the plan
    already named for "the test alone is the fix"; no new variant;
  - a fix that holds no regular file at `p` is `Unknown`, A and A' not
    run;
  - otherwise A and A' run one after the other in pod F, each is judged
    by D1's comparison `file_status_against(·, C, p)`, and the status is
    their common one when both statuses are equal and the two reports
    agree, else `Unknown`. So the fix passes only when both pass alike;
    one pass and one failure, in either order, is `Unknown`, the same
    outcome as R and C that disagree, and so are two failures that do
    not agree. Two runs, as on the base: the rule on F mirrors the rule
    on T.

  Two reports agree
  (`outcome::agree`) when they hold equal multisets of (suite, file,
  name, class), the class being passed, skipped, errored, or failed with
  how it ended (`failure_ended`); counts are kept, order is ignored and
  messages are not compared, because they carry times and addresses.
  This is D6's requirement on part 3: a fault of the environment that
  shows on one base run only is `Unknown`, and the fix does not pass. R
  and C share pod T, so a file or `/tmp` change by R reaches C; such a
  disagreement is `Unknown` too, an over-refusal that fails closed. C
  is not the reproduction gate's run: the verifier keeps no state
  between calls (the adapter), and the domain records only that gate's
  status.
- **The hook precondition** (D6's other requirement): a hook whose
  failure reads as an assertion still fails on base plus the fix, so A
  is not `Passed` and the gate refuses it; under Node such a hook is
  `hookFailed`, row 9, and no reproduction at all
  (`hook_precondition_failing_with_the_fix_is_refused`,
  `node_hook_failure_is_no_reproduction`).
- **A vanished case**: a fix whose code ends the process after an
  `await` of a timer or of I/O leaves a report of the first case alone,
  which maps to `Passed` on its own and to `Unknown` against C (D1).
  After an `await` of a microtask alone (`await Promise.resolve()`) the
  file ends before Node's reporter wrote the first case, and Node 22.22.2
  writes the passed case named after the file instead (40 of 40 runs
  outside a pod, against 40 of 40 first-case-alone runs with a 10 ms
  timer; the same in the pods of the acceptance), which D1 refuses as
  `Selection`: the gate fails the job, naming pod F. Both fail closed.
- **`reproduction_test_unchanged`** is `Passed` when F's patch has a
  change at `p` equal to T's change, kind and bytes, else `Failed`.
- **`previously_green_tests`** compares passed cases per (suite, file,
  name), counted, over each side's baseline plus its excluded-file runs.
  An excluded-file run is clean when it is one run with exit `Code(0)`,
  at least one case and no failed or errored case (skipped cases pass,
  as in a baseline: Documenso's whole-file run of
  `insert-page-overlay.test.ts` reports 7 passed and 4 skipped). It is
  `Unknown` when B's baseline is not green, the two baselines' suite
  lists differ, or an excluded file is not clean alone on the base (#17
  STOP 1 of part 3, decision 3); `Failed` when A's baseline is not
  green, an excluded file is not clean with the fix, or some key is
  passed fewer times on A's side; `Passed` otherwise. A file the fix
  removes counts as no case on A's side. The backstop for ADR-013's
  lexical layer is this comparison: a dead-code look-alike
  (`if (false) { test(...) }`) and a computed skip
  (`test['sk' + 'ip']`, and an alias of it) keep the declaration counts
  the patch policy reads, so it passes them, and the run then lacks the
  case (`backstop_*` tests and the acceptance).
- **Lint and typecheck** are `NotConfigured` (#233).
- **Known limits.** (1) A test body replaced under the same name passes
  both layers: whether the new body asserts less is a semantic
  question, and a human merges. (2) Code under test can detect the test
  environment or rewrite its report while it runs: the runner and the
  tested code share a uid and a process tree (ADR-007 D1). What the
  pod's setup and data steps write before the first run is judged since
  ADR-079 (#288): the gates compare the workspace after every open with
  the one it was opened from. (3) Runner
  paths and excluded files are as complete as the configuration; at a
  later base a glob can keep out a file the list does not name, and the
  replica acceptance checks the list at the pinned commit only. Test
  files that no baseline reaches and no exclusion names (outside a
  suite's glob) were never previously green and are not compared.
  (4) An intermittent reproduction test can still pass a fix that
  changes nothing that matters but is not empty (a comment, a renamed
  local). Say the test fails on a run with probability q, the same on T
  and on such an F because the code is the same, and runs are
  independent. The fix passes when R and C fail and A and A' pass:
  q² × (1 − q)² = (q(1 − q))². q(1 − q) is largest at q = 1/2, so the
  bound is 1/16 = 6.25 %; at q = 2/3 it is 4/81 ≈ 4.9 %. With one run
  on F, as part 3b first had it (review run 1 of part 3b), the rate was
  q² × (1 − q), at most 4/27 ≈ 14.8 % at q = 2/3, and a fix that held
  the test alone passed at that rate too; an empty change outside `p`
  now never passes. The agreement rules only lower the bound. Runs in
  one pod share its `/tmp` and its database server, so they need not be
  independent; a dependence that makes a later run in a pod pass more
  often (the first-run-only test of the acceptance) is caught by R and
  C disagreeing. The bound also assumes runs in different pods are
  independent. A cause that holds over a whole pod and differs between
  pods (load on the host while pod T runs, a clock window that ends
  between pod T and pod F) makes R and C fail together and A and A'
  pass together; for a fix that changes code but not the bug the rate
  is then q × (1 − q), at most 1/4 = 25 % at q = 1/2, as with one run
  on each side (review run 2 of part 3b). Another base run after pod F
  would catch a cause that ended between T and F, for one more pod open
  per fix gate; not done here. ADR-074 closes this limit with two later
  pods, the base and the fix again, which bound the rate under such a
  cause by (q(1 − q))² ≤ 6.25 %. (5) `previously_green_tests` rests on one run per side:
  a fix that makes a previously green case fail with probability p per
  run passes the check when A's baseline (or the excluded file's run)
  happens to be green, with probability 1 − p for that case. Not
  changed here. ADR-074 D3 states this bound and why no run is added.
- **The acceptance** (`verifier::gates_end_to_end`) runs both gates on
  the real git adapter over a `file://` repository and the pod adapter
  over the fixture project with one excluded file: a reproduction, three
  citations, a fix that passes, one that edits the test, the two
  backstop forms after the patch policy passed them, one that breaks
  only the excluded file (the gap ADR-071 recorded), one whose second
  case ends the process after a timer (`Unknown`) and after a microtask
  (a `JobFailure`), and a test that fails on its first run in a pod
  only, whose fix is `Unknown` (on F too, A fails and A' passes). A recording `Sandbox` checks that
  every pod the verifier caused is `Verify`, has no broker and was
  created from exactly the snapshot of B, T or F (#49's requirement).

### D8. The bound of live copies (part 3a) and the gate's time (part 3b)

A data copy lives until its pod closes (ADR-058, ADR-048 D5). The fix
gate (part 3b) opens three `Verify` pods one after another, and the last
one, base plus the fix, makes one copy for each of the two runs of the
reproduction test (A and A', D7), one for the baseline and one for each
excluded file of the platform: 3 + n. A replica whose `max_live_copies`
is below that fails every fix gate with `Data` in that pod, after the
paid agent jobs ran. The loader refuses it instead:

- **`max_live_copies` ≥ 3 + n** with `[data]`, per architecture, where
  n is that architecture's count of excluded files. With no exclusion
  this means at least 3, so the lower bound of the key moves from 1 to 3
  (`MIN_LIVE_COPIES`). This amends ADR-058 D8's range of 1 to 8. ADR-058
  is accepted and stays as written (docs/adr/README, lifecycle); this
  decision is the record that replaces its lower bound, as ADR-071 is
  for its D10. Part 3a set 2 + n; A' (review run 1 of part 3b) added
  one. Documenso used 2 and moves to 3 below.
- **At most 5 excluded files per architecture** (`MAX_EXCLUDED_FILES`):
  ADR-058 D8 caps `max_live_copies` at 8, so 3 + n ≤ 8 gives n ≤ 5. At 6,
  every fix on a replica with data would fail in the last pod. The cap
  applies without `[data]` too, so the bound does not depend on whether
  the replica has a database, and a replica that gains one later does
  not become unloadable by its list. The shipped replicas list at most
  1 file.
- **Cal.diy** (n = 1 on both legs): `max_live_copies` 2 → 4. Sizing by
  ADR-048 (F ≥ c × S + W) at 4: 4 × 17,973,775 B + 134,217,728 B =
  206,112,828 B, against 998,498,304 B free in `/tmp/pgdata` on both
  legs (replica-acceptance run 48331731025): the template could grow
  about 12-fold, to (998,498,304 − 134,217,728) / 4 = 216,070,144 B,
  before the sizing fails. The acceptance
  checks the rule at its own configured value and now requires every
  run up to the bound to get its copy and the next one to get `Data`.
- **Documenso** (n = 0): 2 → 3. At 3: 3 × 137,658,883 B (its largest
  measured template) + 134,217,728 B = 547,194,377 B, against at least
  778.2 MB free (ADR-070 D7's measurements), computed, not measured at 3.
  The fixture moves to 3, and to 4 in `verifier::gates_end_to_end` with
  its excluded file.

**The gate's time** (part 3b). Pods and copies per call: citations
none; the reproduction gate 1 pod, 1 copy; the fix gate 3 pods opened
one at a time, with 1 + n, 2 and 3 + n copies, so 6 + 2n in all. One
run pod is live at a time, so memory is one pod's limit (Cal.diy 8 GiB,
its unit pod peaked at 2.15-2.41 GB, ADR-058 D10).

Measured on the fixture by `verifier::gates_end_to_end` in
`oci-acceptance` run 48610017329, x86_64 / arm64; each time is the port
call, its copy included:

| Step | x86_64 | arm64 |
|---|---|---|
| `open` (26 per leg) | 1.08-1.68 s | 1.06-1.22 s |
| `Baseline` (15) | 0.23-0.34 s | 0.22-0.32 s |
| `File(p)`, R and A (18) | 0.22-0.38 s | 0.19-0.26 s |
| `File(p)`, C (8) | 0.21-0.31 s | 0.20-0.24 s |
| `File(e)`, the excluded file (15) | 0.22-0.34 s | 0.21-0.29 s |
| `close` (26) | 0.09-0.26 s | 0.07-0.27 s |
| the reproduction gate (2) | 1.82-1.89 s | 1.50-1.55 s |
| the fix gate (8, n = 1) | 5.97-6.74 s | 5.12-6.04 s |
| the whole test, prepare and pulls included | 99.2 s | 123.0 s |

The table is from part 3b's first version, which ran the file once on
F. A' adds one `File(p)` run with its copy to every fix gate that runs
the file on F; from the `File(p)` row that is 0.22-0.38 s on x86_64 and
0.19-0.26 s on arm64, an estimated 6.19-7.12 s and 5.31-6.30 s per fix
gate (n = 1). Measured with A' in `oci-acceptance` run 48624450798,
x86_64 / arm64: the fix gate 5.49-6.53 s / 4.94-7.16 s (8), `open`
1.03-1.35 s / 1.07-1.41 s (26), a `File` run 0.18-0.34 s / 0.19-0.33 s
(48), `Baseline` 0.21-0.34 s / 0.21-0.33 s (15), `close` 0.07-0.28 s /
0.07-0.33 s (26). The second run is within the spread between runs of
the same gate; `open` stays most of it.

By hand on the dev host (x86_64, Linux 7.3, Yama scope 0 under the host
tests' override), the same test passed with `open` 1.55-1.71 s,
`Baseline` 0.22-0.35 s, a `File` run 0.21-0.33 s, `close` 0.08-0.29 s,
the reproduction gate 1.94-1.95 s, the fix gate 6.40-7.34 s and the
whole test 138.2 s. With A' (the same host, one run): `open` 1.57-2.21
s, a `File` run 0.22-0.48 s (48 runs), `close` 0.08-0.41 s, the
reproduction gate 2.05-2.61 s, the fix gate 6.73-9.12 s over its eight
fixes and the whole test 154.6 s.

The plan's estimate for the fixture's fix gate with one excluded file
was 4.4-11.0 s, from the step times of the replica acceptance; the
`open` is two thirds of it.

Cal.diy is estimated, not measured as a gate: `open` 39.2-60.8 s,
`Baseline` 122.1-286.4 s, a `File` run 0.7-1.5 s, a copy 0.05-0.15 s and
`close` 0.1-0.3 s (10 legs of replica-acceptance runs 48331731025,
48314939191, 48293797616, 48319127278 and 48306634890), and the
excluded `reschedule.test.ts` as a `File` run 6.4-8.8 s (7 legs of
replica-acceptance runs 48403765957, 48481004285, 48509477225 and
48606052291, the port call with its copy). The fix gate with n = 1 is
then 3 opens + 2 baselines + 4 `File(p)` (R, C, A, A') + 2 `File(e)` +
6 copies more + 3 closes = 117.6-182.4 + 244.2-572.8 + 2.8-6.0 +
12.8-17.6 + 0.30-0.90 + 0.3-0.9 = 378.0-780.6 s, 6.3-13.0 minutes; A'
is 0.75-1.65 s of it (one `File` run and one copy), against 377.3-779.0
s with one run on F. Of that, pod T
(its open, two runs, two copies and its close: the price of the third
run) is 40.8-64.4 s and the excluded file 12.8-17.6 s. On a host like the dev host's 3-CPU pod,
where the unit suite took 573-655 s (ADR-058 D10), the two baselines
alone take 19.1-21.8 minutes. The budget of a run that fits three pods
and two baselines is #32's.

## Consequences

- Part 3b: a fix gate takes three pods and two baselines, and a
  reproduction gate one pod (D8); on Cal.diy that is an estimated 6.3 to
  13.0 minutes per fix gate on the hosted runners. Any single fault on
  one base run, a vanished case and an excluded file that is not clean
  alone on the base make the fix `Unknown`, and an excluded file not
  clean with the fix, a `NoReport` or a refused selection on any run
  fail it or the job (D7): the gate refuses more than it must rather
  than pass a fix it cannot show. #32 wires the verifier and sets the
  budget.
- Part 3a: the `Replica` port gains `excluded_files`, and the format
  two optional keys that are required next to `exclude_*` (D7). A
  configuration with `[data]` and `max_live_copies` below 3 is refused
  at load, and one that excludes needs a copy more per excluded file
  (D8).
- **Negative:** the operator keeps `excluded_files_*` in step with the
  exclusion arguments by hand; the loader cannot read a glob, and the
  replica acceptance checks the list at the pinned commit only. At a
  later base a glob can keep out a file the list does not name (D7).
- The `Replica` port gains a selection and a method; `MemoryReplica`,
  `ReplicaPods` and the mutant adapter implement both. `TestCase` gains
  `failures` (D6), which `boneli-replica-toml`'s reader fills. Both shipped
  configurations change, and every configuration written before this ADR
  is refused until it carries `runner_paths`.
- A test whose name holds a line break can be run, by its file.
- **Negative:** the reproduction test must be one new file run whole: a
  reproduction that needs a helper or a fixture file must inline it, and
  a new case cannot go into an existing test file (#17 STOP 1, decision
  1).
- **Negative:** vitest's file filter is a substring match, so a file
  whose path is part of another test file's path (`a.test.ts` next to
  `a.test.tsx`) runs both, and its run is `Selection`, never green. The
  agent has to name a new file so that no other path contains it.
- **Negative:** the runner paths are as complete as the configuration
  says. It is trusted as far as its origin (ADR-058 D5); what an
  operator forgets, the rule does not protect, and ADR-013's names are
  the only layer under it. #14's proposals must carry the key.
- **Negative:** a diff that must change a runner path (a fix in a setup
  file) is refused, though it may be correct (part 2, D5).
- **Negative:** the babel-plugin-macros names are refused on every
  replica (D5), so a fix to a file named `*macro*` is refused even where
  no runner compiles macros, and a repository with a symlink under such
  a name, or at, above or beneath a runner path, cannot be verified until
  its configuration changes.
- **Negative:** a citation whose quote re-indents the code passes (space
  and tab are trimmed), and one that changes any other character fails;
  a quote with a no-break space copied from a rendered page is a
  `Mismatch`.

## Alternatives considered

- **The agent declares file and case name, run as `Single`.** Rejected:
  it needs an Agent port change, #12's adapter and the playbook, the
  declared name must match the report's ` > `-joined form exactly, and a
  name with a line break can never be selected.
- **A third command per suite (`file = [...]`).** Rejected: a new
  required command on every configuration for what `single` already does
  with a pattern, and one more command an agent's configuration could
  bend.
- **`.*` or an empty pattern.** Rejected, see `MATCH_ALL` in D1.
- **`Single`'s rule for other files (skipped ones taken).** Rejected: no
  case is filtered out by name under `MATCH_ALL`, so a skipped case of
  another file is a file that ran, not a filtered neighbour.
- **ADR-013's runner configuration names alone.** Rejected at STOP 1: they
  do not cover setup files, reporters, imported files or environment
  files.
- **Row 8 as any failure inside a case** (D6, the other option of review
  run 1 of part 2): keep `CaseOutcome::Failed` as `FailedOnAssertion` and
  say so here. Rejected by the operator: the gate would then accept a
  call of a symbol absent on the base, a timeout and a broken hook as a
  reproduction, the class of failure it exists to stop. A test that only
  checks for the name without calling it is the boundary D6 states, not
  an acceptance of the class.
- **Classify by type alone** (D6 as first written, review run 2 of part
  2): every vitest `Error` row 9 and every caught error an assertion.
  Rejected by the operator: it refused jest-dom's matchers, which
  Cal.diy registers, in normal operation, and accepted a matcher that
  caught a missing symbol. A documented limit with an instruction to the
  agent (built-in matchers only) was the other option; it would leave
  the replica's own matchers unusable for a reproduction.
- **Classify in the reader** (a `CaseOutcome` per runner meaning).
  Rejected: the reader would need the runners' conventions (Node's
  inspect text) and every adapter of the port would have to repeat them;
  carrying what the report wrote keeps the reader a reader and puts the
  judgement where the statuses are made.
- **Excluded files derived from the exclusion arguments** (D7).
  Rejected: they are runner flags (a glob for vitest, a name pattern for
  Node) whose meaning the loader does not know (ADR-058 D5).
- **Run each suite again without its exclusions instead of each file
  alone** (D7). Rejected: that brings back the failure the exclusion
  exists for, 1 in 41 full unit runs on x86_64 for Cal.diy, while the
  file alone passed every measured run (ADR-071).
- **One run of the file on base plus the fix** (D7, part 3b's first
  version). Rejected at review run 1 of part 3b: an intermittent test
  passed a fix that held the test alone at q² × (1 − q), up to 14.8 %.
  Two runs and an empty-change rule bring it to 0 for an empty change
  and at most 6.25 % for a no-op one when runs are independent
  (known limit 4). A third run would
  lower that by another factor of 1 − q (at most 108/3125 ≈ 3.5 %, at
  q = 2/5) for
  one more `File` run, copy and live copy per fix gate; two keep the
  rule on F the rule on T.
- **No loader rule on `max_live_copies`; the gate fails with `Data`**
  (D8). Rejected: the failure would come in the last pod of every fix
  gate, after the agent jobs were paid for, where the loader can refuse
  the configuration before any pod exists.
- **An optional key defaulting to an empty list.** Rejected: a
  configuration written without thinking about it would protect nothing
  and say nothing.

## Accept when

Part 3 of #17 runs the gates end to end on the fixture in real pods
(`verifier::gates_end_to_end`), with D3 to D8 written and D8's numbers
measured.

Met in part 3b: `verifier::gates_end_to_end` passed on both legs of
`oci-acceptance` run 48610017329 (x86_64 and arm64), 26 pods each, every
one `Verify`, without a broker and from its tree; D8's numbers are from
that run.
