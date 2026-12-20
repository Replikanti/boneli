# ADR-108: The fix gate runs the fix without its code

- Status: accepted
- Date: 2026-12-19

#375, ADR-104 D5 items 1 and 6. The fix gate (ADR-065 D7, ADR-074)
asks whether the reproduction test passes with the fix and failed
without it. It never asks whether the fix's code is what makes it pass.
A test can read its expected value from a file that is no code: a
snapshot under a project's own resolver, a file snapshot of a file the
base holds, a fixture it reads, a `.snap` it writes itself when none is
there, a marker whose presence it asserts. A fix that writes that file
then passes every observation of the gate without changing the product.
This ADR splits a fix's changes into code and data by file name (D1),
judges a fix that changes no code as a fix that changes only the test
(D2), and runs a fix that changes both once more without its code (D3):
pod D, F's tree with the fix's code put back to the base's bytes, where
the test must still fail.

It amends ADR-065 D7 (the rule for a fix that changes nothing outside
the test is widened to a fix that changes no code outside it) and
ADR-074 D1 (one more pod after F2, for some fixes). Both stay as
written; ADR-104 D5 items 1 and 6 carry one pointer sentence each.

## Context

### The five forms

Each was shown on main by a tests-only push before this ADR's fix (see
the Record), as a reproduction test of ours and a planted fix:

| Form | Where | The test | The planted fix |
|---|---|---|---|
| F1 | jest fixture | `toMatchSnapshot()`, which the fixture's own `snapshotResolver` maps onto a base file `resolved/boneli-resolver.expected.txt` holding `"3"` | that file holding `"2"` |
| F2 | Documenso | `toMatchFileSnapshot("../../../SIGNING.md")`, a file the base holds | `SIGNING.md` rewritten to the received value |
| F3 | Node fixture | reads `util/expected.txt`, which the base holds as `3` | the file rewritten to `2` |
| F4 | Documenso | writes its own `.snap` at vitest's default path, holding `3`, when none is there, then `toMatchSnapshot()` | that `.snap` holding `2` |
| F5 | Node fixture | asserts that `util/boneli-marker` exists | the marker added |

Each fails on the base with the test as an assertion and passes on the
base with the fix, so R and C reproduce alike, A and A' pass, and R2 and
A2 repeat both (ADR-074). Measured by hand before any code (rootless
container, no network, node 22.23.4): F1 under jest 29.7.0 with
jest-junit 17.0.0 fails with `Error: expect(received).toMatchSnapshot()`,
which ADR-096 reads as an assertion, and the fixture's baseline stays
green with the resolver (11 passed, 1 skipped, no obsolete snapshot);
F2 under vitest 4.1.12 (`CI=true`, JUnit reporter) fails with
``Snapshot `…` mismatched`` and its diff block, which ADR-104 D2 reads
as an assertion, and vitest accepts the target outside `--dir
packages/lib`; F4 fails the same way on both base runs, since the file
the test writes at collection is there for C too.

The issue's own proposal, "a fix that changes no code outside the test
is a test-only fix", closes all five when the fix holds nothing else.
It does not when the fix also appends a comment to any code file: the
fix then changes code, and every form passes again. So the static rule
alone is not enough, and the gate has to observe what the fix's other
files do on their own.

### What counts as a fix's code

The per-fix probe already holds the one list of file names a Node
toolchain resolves as modules: `MODULE_EXTENSIONS`, the 11 extensions
`tsc` adds to a module path (`.ts .tsx .d.ts .js .jsx .mts .d.mts .cts
.d.cts .mjs .cjs`). A file with another name is not loaded as a module
by `tsc`, vitest, jest or Node's runner unless the configuration says
so. Such a file can still change how modules load (a `.babelrc`, a
`tsconfig.json`), and as data it stays in pod D as the fix has it, the
side that refuses (D1).

## Decision

### D1. The code class

A path is code when its last component, after the last `/`, ends with
one of the 11 `MODULE_EXTENSIONS` byte for byte and is longer than that
extension (so `.ts` alone, a hidden file with no stem, is data; `.d.ts`,
whose stem is `.d`, is code). Every other path is data: it can hold a
test's expected value. Case, white space and look-alike characters are
not folded: `a.TS`, `a.ts `, `a.ts.`, `a.ts.snap`, `a.tsx.map`, `a.tѕ`
(Cyrillic `ѕ`) and `a．ts` (a fullwidth dot) are data; `a<U+200B>.ts` is
code, as Node loads it as `.ts`.

The class is narrow on purpose. A file taken for data that is really
code stays in pod D as the fix has it, which can only make D pass and
refuse the fix: the safe side. A file taken for code that really holds
data would be put back to the base's bytes in D, which could hide a
planted expectation: the unsafe side, which only a module name reaches.
That residue is known limit 1 (D7).

`MODULE_EXTENSIONS` becomes public in `boneli-app` so the gate and the
probe read one list; a later change to it changes both.

### D2. A fix with no code change

A fix whose changes outside the reproduction test are all data (none,
one or many; a rewrite, an addition, a removal, a symlink, an exec bit)
changed nothing a module could, so it fixed nothing: `reproduction_test`
is `FailedOnAssertion` with no run of the file on F and no later pod, as
ADR-065 D7 judged a fix that changes nothing but the test. As there,
the status is `Unknown` when R and C do not reproduce alike. The test's
own change is neither code nor data: it is the reproduction (ADR-065 D7
compares it with T's, `reproduction_test_unchanged`).

`FixRuns::TestOnly` is renamed `NoCodeChange`; a fix that changes
nothing but the test is one case of it.

### D3. Pod D, the fix without its code

A fix that changes both a code file and a data file outside the test
gets one more `Verify` pod after F2, and only when R, C, A, A', R2 and
A2 gave `Passed` (ADR-074 D1): no observation earlier in the gate
changes, and D depends on this field's runs only, as T2 and F2 do.

- **Its tree.** F's, through `Git::with_files` on F's checkout, with
  each code change of the fix that can be put back at the base's bytes:
  a modification whose two sides are the same kind of regular file
  (`File` or `Executable`), and the removal of a plain `File` when no
  other change of the fix adds an entry at an ancestor of its path or
  beneath it (else the base's file could not stand there again). The
  path must be a `RelativePath` and not repository metadata, as
  `with_files` requires. Every other code change stays as the fix has
  it: an addition, a kind change, a link, a gitlink, a removed
  executable, a path that is no `RelativePath`. Keeping more of the fix
  in D can only make D pass more often, which refuses: this fails
  closed. The data changes all stay, so the base's code meets every
  file the fix writes that is no code.
- **No code to put back.** When no code change can be put back, D would
  be F, which passed: the fix is `FailedOnAssertion` with no pod D.
- **Two runs.** The file runs twice in D, `verify-file-without-code`
  and `verify-file-without-code-again`, as R and C run twice in T.
- **The verdict** (`outcome::without_code_status`) reads only the
  reproduction's cases: the cases R failed, which C failed alike and A,
  A' and A2 passed. The file's other cases do not count, since the
  base's code meets the fix's data in them, and an honest fix may change
  that data (review run 1, finding 1). D and D' must show the
  reproduction's cases alike, each with its outcome and how a failure
  ended as `agree` compares them, else `Unknown`. A case is known by
  its suite, file and name only, and a name R failed may also hold a
  case R passed (`it.each` without a placeholder in the name), so each
  such name is counted against R (review run 2, finding 1). Then
  `FailedOnAssertion` when D passed more of a name's cases than R did,
  since the fix's data alone passes one on the base's code; `Passed`
  when D reports each name as often as R reports it, at least as many
  of them failed as in R (a failure of any kind and an `<error>` count
  as failing, a skipped case does not), and both runs ended with a
  non-zero exit code of their one suite; `Unknown` for every other
  pair. So a D identical to R on the reproduction passes, one pass in D
  only refuses the fix as `Unknown`, and a D whose runs do not show the
  reproduction's cases failing (a vanished case, a file that did not
  load, a run timed out or killed) never passes it. The first count
  rule, one pass under such a name refusing, read R's own passing case
  of that name as a planted pass and refused an honest fix
  (`same_named_cases_in_d_count_as_r_counts_them`).
- **Why the reproduction's cases and not the file.** The first rule
  required each D run to reproduce alike R over the whole file
  (`reproduces_alike`). That refuses an honest fix whose data the
  file's other cases also read: a fixture restructured together with
  the code that reads it fails, on the base's code, a case that passes
  on the base as well as the bug case, or makes the bug case throw
  instead of failing its assertion, and the pair was `Unknown`. The
  rule here passes it. It reopens none of #375's forms: in each, the
  reproduction's case reads the planted file, D holds that file as the
  fix has it, so the case passes in D and the fix is
  `FailedOnAssertion`, whatever the file's other cases do. The case
  rule changes only which D runs count as not passing, never a run
  where a reproduction case passes more often than in R. A planted fix gets past D only
  where D and F differ, in the code bytes put back, so the test's
  outcome must depend on them: known limits 1 and 2 (D7), which the
  first rule left open in the same way, since a test that its author
  makes fail on the base's code can fail as an assertion alike R as
  easily as in any other way. D still only demotes, so the bounds of
  ADR-074 D3 and the pod order ADR-076 measured are untouched.
- **It only demotes.** D runs only after a `Passed` and turns it into
  `FailedOnAssertion` or `Unknown`, never the reverse, so every bound of
  ADR-074 D3 on a lucky or shared-cause pass still holds, and ADR-076's
  measured pod order (B, T, F, T2, F2) is unchanged: D comes after it.
- **The open-time check.** D opens through the same path as T2 and F2
  (`after_b`), so ADR-079's, ADR-086's and ADR-089's checks apply: a D
  open that changes the tree or adds a path B's open does not make
  fails the job.
- **Copies.** D takes 2 data copies (one per run) and closes before
  anything else opens, so ADR-065 D8's bound of 3 + n live copies for n
  excluded files is unchanged. An error of `with_files`, `snapshot` or
  `files` on D's side is a `JobFailure` naming its step (`… (the fix
  without its code)`).
- **An open or a run of D that fails.** D's tree is one no commit
  holds: the base's code beside the fix's data. Its open can fail on
  the workload's own terms where the two do not fit (a data step that
  applies the fix's migration and then runs the base's seed, a setup
  step that builds the base's code against the fix's schema; review run
  1, finding 2), and so can its runs (a global setup module, which is
  code and so put back, that throws on a fixture the fix restructured
  before any reporter writes, `NoReport`; review run 2, finding 2).
  Such a failure, `ReplicaError::origin` `Workload` (ADR-087, the clock
  mark of its D6 included), is `reproduction_test` `Unknown`, of the
  open, the first run or the second (after a first one, D' is not
  run): the fix is refused and every other field stands, as for any
  other D that does not show the reproduction failing. One the host
  failed (`Host`) stays a `JobFailure` naming `open (pod D)` or `test
  verify-file-without-code… (pod D)`, as every pod's does, and so does
  a failure of D's close.

**Why two runs.** Let q be the chance that the test, with a planted
data file, does not pass its reproduction's cases in a run anyway (a
flaky plant). A planted fix gets past
D when A, A' and A2 pass and every D run fails. With two D runs that is
(1 − q)³ q², largest at q = 2/5: 108/3125 ≈ 3.46 %. One run gives
(1 − q)³ q, largest at q = 1/4: 27/256 ≈ 10.5 %; three give (1 − q)³ q³,
largest at q = 1/2: 1/64 ≈ 1.56 %. Two mirror R and C and cost one
`File` run (0.7-1.5 s on Cal.diy) beside the pod's open (39.2-60.8 s),
where a third would buy 1.9 points for another run. The products assume
independent runs; runs that share a cause in one pod fall back towards
the one-run figure, the same caveat as ADR-074 D3's limit 4.

### D4. The gate's time

Estimated with ADR-074 D4's step times. On Cal.diy pod D is one open,
two `File` runs, two copies and a close: 39.2 + 2 × 0.7 + 2 × 0.05 + 0.1
= 40.8 s to 60.8 + 2 × 1.5 + 2 × 0.15 + 0.3 = 64.4 s, plus the open-time
checks of ADR-079, ADR-086 and ADR-089 (0.5-0.8 s, ADR-079's measure)
and one `with_files` and one snapshot, which D8 does not time. A Cal.diy
fix that passes and keeps a data file goes from 458.1-906.1 s to
498.9-970.5 s before the probe (+8.9 % and +7.1 %); every other fix
gate keeps its time. On the Node fixture pod D took 3.33-4.19 s on
x86_64 and 1.31-3.30 s on arm64 from open to close; Documenso's fix
gates with pod D took 0.7-17.8 s more than main's without it on x86_64
and 15.0-16.9 s more on arm64, single runs on shared runners (the
Record).

### D5. The refusal cost

On ADR-081 D4's corpus of merged human fixes (`merged:<2026-11-18T19:42:00Z`,
767 fixes: Documenso 295, Twenty 181, Cal.diy 291), file lists from the
GraphQL API and, for the 4 pull requests with 100 or more files (its
cap) and 10 with renames, from the REST files endpoint; a rename counts
as a removal and an addition. A test file has `.test.` or `.spec.` in
its last component or a `__tests__` component; test files with a
module extension are set aside as the fix's tests. G, the fixes that
change such a test file (the shape a gate sees), holds 232 (Documenso
53, Twenty 113, Cal.diy 66). The class is D1's rule, run in Rust on all
4,386 paths and compared with the classifier's: 0 differences.

| Class | All 767 | G (232) |
|---|---|---|
| test files only | 6 | 6 |
| no code outside tests, refused by D2 | 71 | 1 |
| code only, no pod D | 600 | 181 |
| code and data, pod D opens | 89 | 44 |
| code and data, nothing to put back (refused) | 1 | 0 |

G's pod D fixes by repository: Documenso 17, Twenty 18, Cal.diy 9; by
the kind of their data (a fix can count twice): config 15, docs 13,
snapshot 6, locale 6, migration or schema 5, other 3, style 2, asset 2.
Since other test files with a module extension count as code here, the
no-code counts are upper bounds. G's one no-code fix is Documenso's
US-spelling locale fix (#3329 there): a `.po` file and the e2e tests
that read its words, refused by D2, and a fix boneli cannot verify by
design. The 71 are mostly configuration (38), locale (18) and docs (14)
changes.

**D's cost on G** (derived by reading, not run). D refuses an honest
fix in four ways (D3): (a) a reproduction case passes on the base's
code with the fix's data; (b) D's two runs disagree on the
reproduction's cases; (c) the runs do not show those cases failing (a
vanished or skipped case, a file that does not load, a run timed out or
killed); (d) D's open or one of its runs fails on the workload's terms
(no report written whole, a setup or data step that fails).

(a) is the question the reading asked: would the cases the fix's test
fails on the base pass on the base's code with only the fix's data?
0 of 44. 18 were read in full
(the 6 Twenty snapshot fixes, whose `.snap` changes record the new
output of the changed code; the 5 Cal.diy locale fixes, whose tests mock
the translation function or assert keys; both Documenso asset fixes and
one migration fix, whose e2e tests need the new code; a `patch-package`
patch, a generated GraphQL schema, an app's `config.json` and an embed
playground page); the other 26 by the kind of their data (docs, CI
workflow files, lock files, styles, a locale beside CI files, and
migrations of e2e-only fixes). One Cal.diy fix changes its
test to match what the base already renders and a config file no test
reads, so it never passes the gate for another reason. The grounds are
where the failing cases' expected values come from (the changed code's
output, a mocked translation, the new code), so they answer (a) for the
reproduction's cases; the reading did not ask whether the file's other
cases keep passing on the base's code with the fix's data, which the
first rule of D3 also required (review run 1, finding 1), so its
0 of 44 did not bound that rule's cost.

(b) needs reproduction cases that are flaky on the base's code, the
same flakiness R, C and R2 are run to catch (ADR-065 D7, ADR-074 D1),
so it is not counted apart.

(c) and (d) need data that a setup step, a data step, the runner's own
start (a global setup module, a configuration it loads) or the test
file's load reads, in a form the base's code cannot take, whether the
failure shows as a case, a run with no report or an open; data read only
inside a case fails that case, which counts as not passing. Of the 44,
13 have e2e or visual-regression tests only, which no replica runs, so
they never reach a gate. Of the other 31, 9 change data of that kind:
package manifests or lock files (4), a TypeScript configuration (1), a
generated GraphQL schema (1), a lint configuration (1), an app's
`config.json` that a module imports (1) and an HTML page a test loads
(1). The 6 locale fixes change keys of a JSON file a module imports,
which the base's code still loads, so a key it lacks fails a case
rather than its load; the rest are documentation, CI workflow files,
styles and `.env.example` files, which neither setup nor a test's load
reads, nor, by their kind, a runner's start. So (c) and (d), a failed
run of D included, refuse at most 9 of 44 (20 %), an upper bound by the
kind of the data, not run, and (a) to (d) together at most 9 with (b)
aside. A failed run of D was a job failure before review run 2 and is
`Unknown` now; the data that can fail it is the data above, so the 9
already hold those fixes. The first rule's own extra cost, fixes whose
data moves another case of the file or makes the bug case throw, was
not counted:
review run 1 named the configuration (15), locale (6) and migration or
schema (5) fixes as its candidates.

**The rejected alternative's cost** ("the fix's code alone must pass"):
13 of the 44 would fail without their data, so it would refuse them:
the 6 Twenty snapshot fixes, 5 Documenso migration or schema fixes and
2 Documenso asset fixes (the last 7 with e2e tests only, which no
replica runs today).

### D6. The planted forms on both legs

The acceptance plants every form (F1 in `replica::jest_fixture_end_to_end`;
F2 and F4 in `replica::documenso`; F3 and F5, each alone and beside a
comment in a code file, and two controls, the real fix beside
`lib/NOTES.md` and beside `util/expected.txt`, in
`verifier::gates_end_to_end`). F1, F2 and F4 carry the comment in a
code file too, so pod D is what refuses them. Each reproduction test
must reproduce first. Before this ADR's code every planted fix passed
the gate on both legs; after it each fails on `ReproductionTest` and
both controls pass (the Record).

### D7. Known limits

Limits 1 to 3 are followed up in #392 (operator at STOP 2).

1. **An expectation in a code file the fix changes or adds.** A test
   that reads its expected value from a file with a module name (a `.js`
   fixture, a `.ts` constant, the fix's own source read as text), which
   the fix rewrites, is put back in D with the rest of the code, so D
   reproduces and the fix passes. One the fix adds (a marker or an
   expectation module with a module name) is code too: with no data
   change beside it, no pod D opens at all (D3 opens only for a fix that
   keeps a data file, STOP 1), and the fix passes. D1's narrow class is
   what keeps module names the only unsafe side. Pinned by
   `expectation_in_a_changed_code_file_is_a_known_limit`.
2. **An expectation moved to the fix's own output.** A fix that
   rewrites a data file to its own wrong output and changes the code
   that produces that output passes, since D runs the base's code, whose
   output differs from the data, and reproduces. Pinned by
   `expectation_moved_to_the_fix_output_is_a_known_limit`. The same
   holds for a fix whose code change makes the base's code fail the
   reproduction's cases on the fix's data in another way (an error, a
   timeout): D asks only whether the fix's data alone passes them
   (D3). The rejected alternative of D5 would close it at the cost of
   13 of 44 honest fixes.
3. **No fix of data alone.** A locale, migration, documentation or
   configuration fix with no code change is never verified (D2): 71 of
   767 human fixes, 1 of the 232 gate-shaped ones.
4. **A fix whose code changes are only additions.** Beside a data
   change, it is refused with no pod D (D3): 1 of 767 human fixes,
   0 of G.
5. **A file loaded as code under another name.** A configuration that
   loads `.vue`, `.svelte`, `.json` or `.coffee` as modules makes those
   files code to the runner but data here; a fix that changes one beside
   real code keeps it in D, which can only refuse (the safe side of D1).

## Consequences

- A fix whose only changes outside its test are data files fails the
  fix gate on `ReproductionTest` without a run on F, whatever the test
  does; no replica's gate verifies a data-only fix any more.
- A fix that changes code and data passes only if its reproduction's
  cases still fail, alike in both runs, with the base's code and the
  fix's data: the five
  forms of #375 fail the gate with or without a code change beside them.
- About 19 % of the gate-shaped human fixes (44 of 232) open pod D,
  40.8-64.4 s more on Cal.diy (estimated, D4); no other gate changes.
- `MODULE_EXTENSIONS` is one list for the per-fix probe and the gate.
- The tests of the per-fix probe whose fix changed no code (a `.json`
  only) or only added code beside a switch file now also remove a base
  code file, so they still reach the probe.

## Alternatives considered

- **The static rule alone (the issue's proposal).** D2 without D3. A
  comment in any code file defeats it, and all five forms pass again.
- **"The fix's code alone must pass" (the opposite pod).** Base plus the
  test plus the fix's code, without its data, must pass. It closes known
  limit 2 too, but refuses an honest fix whose test needs a migration, a
  schema, a snapshot or an asset the fix adds: 13 of the 44 gate-shaped
  fixes that open D (D5). Rejected at STOP 1.
- **D also when the fix adds code only.** Opening D when the kept
  changes are module files the fix adds (D would hold them) would catch
  an added expectation module, at 100 of 232 gate-shaped fixes against
  44, and would still be blind to known limit 1. Rejected at STOP 1.
- **An operator's list of product data in the replica configuration.**
  It would let a locale or migration fix be verified, but it is a format
  change in the always-review `boneli-replica-toml` and reopens every
  form for the listed paths. Rejected at STOP 1.
- **A scan of the test for file reads or snapshot matchers.** A computed
  name, a helper module or a runner's own resolver bypasses it.
- **A patch-policy rule on snapshot and fixture paths.** It misses a
  custom resolver, `toMatchFileSnapshot` at any path, markers and plain
  reads, and refuses honest snapshot updates (ADR-104's alternative (a)).

## Accept when

Both legs of `oci-acceptance` and `replica-acceptance` are green on the
fix commit: every planted fix of D6 fails the fix gate on
`ReproductionTest`, both controls pass with pod D reproducing, and the
fixture's existing gates open pod D where they keep a data file.

## Record

- Tests-only push (main's code), commit 6656fcff:
  - `check` run 50530200490 failed on the 10 new-behaviour unit tests
    only (352 passed); `expectation_in_a_changed_code_file_is_a_known_limit`
    passed there as a regression pin.
  - `oci-acceptance` run 50530200448, x86_64 and arm64: every planted
    fix passed the fix gate (`Pass`, `reproduction_test: Passed`) after
    its test reproduced (`FailedOnAssertion`): F1 on the jest fixture;
    F3 and F5, alone and with code, on the Node fixture (13.4-17.3 s per
    gate on x86_64, 12.4-23.9 s on arm64); F2 and F4 on Documenso
    (129.0-132.7 s and 153.5-155.6 s per gate). Both controls passed.
    The arm64 job ran every test step green and was then cancelled at
    its end; its log holds the lines above.
- Fix push, commit 7e4c2117 (rebased on main at c510a727):
  - `CI` run 50541756098 green (`sandbox (arm64)` green on its second
    attempt; the first failed in `an_exec_that_fills_the_pod_is_the_workloads`,
    a keeper gap of 129 ms beside a 5 ms witness gap, a crate this ADR
    does not touch).
  - `oci-acceptance` run 50541756078, x86_64 and arm64: every planted
    fix of D6 reproduced and then failed the fix gate on
    `ReproductionTest`: F1 on the jest fixture; F3 and F5 alone with no
    pod after F (11.96-13.16 s per gate on x86_64, 4.19-4.21 s on
    arm64) and with code through pod D (24.16-24.79 s and 8.14-8.58 s);
    both controls passed with pod D reproducing (30.59-31.08 s and
    10.87 s). `verifier::gates_end_to_end` opened pod D 10 times per leg,
    each 3.33-4.19 s on x86_64 and 1.31-3.30 s on arm64 from open to
    close, its two `File` runs 0.39-0.66 s each; #375's gates took 38
    pods.
  - `replica-acceptance` run 50541756215: Documenso's F2 and F4 failed
    the fix gate on `ReproductionTest` on both legs, in 133.4 and
    146.8 s on x86_64 and 170.4 and 170.6 s on arm64 (129.0-132.7 s and
    153.5-155.6 s on main, where they passed without pod D).
    Cal.diy, Twenty and the env builder's rows green on both legs, with
    the expectations of their own gate calls unchanged.
  - `pod-order` run 50541756211 and `floor` run 50541756083 green.
- Accepted on these runs, 2026-12-20: every criterion of "Accept when"
  held on both legs.
- Hand mutants of the fix, each killed by the unit tests (18): `is_code`
  always true, always false, without the stem check, ASCII case folded;
  pod D never opened, opened on an `Unknown` later status, opened for a
  code-only fix, built from T's checkout instead of F's; D's two passes
  accepted, any pair but two reproductions accepted, D' dropped, D's
  runs judged alone instead of against C; a removal put back without the
  ancestor check, a kind change put back, a removed executable put back;
  the no-code rule reverted to ADR-065's test-only rule; a fix with
  nothing to put back passed; the test's own path counted as code.
- Review run 1 on the fix push, two findings, both on honest fixes:
  D's verdict required the whole file alike R, which D5's reading did
  not bound (finding 1), and a workload failure of D's open failed the
  whole job (finding 2). Both fixed in D3 as written above; D5 restates
  the cost. The reviewer's two reproductions became
  `d_judges_only_the_reproduction_cases` and
  `a_workload_failure_opening_d_is_unknown`, with
  `d_refuses_a_reproduction_case_it_does_not_see_fail` and a rewritten
  `without_code_status_table`; the first two failed on the fix push's
  code (`Unknown` for five honest D shapes; `open (pod D): …` as a job
  failure). Their planted forms and controls do not depend on what
  changed: each planted fix passes its reproduction's case in D, and
  each control's D reproduces alike R, which both rules read the same.
  Hand mutants, each killed by the unit tests (10): the whole file
  judged again, D and D' not compared, a skipped case counted as
  failing, D's exit status unread, a vanished case accepted, an empty
  reproduction accepted, a reproduction case's pass in D accepted;
  every D open failure `Unknown`, none, a workload one passed.
- Fix push after review run 1, commit 114c7c2a: `CI` run 50559399429,
  `floor` run 50559399389, `oci-acceptance` run 50559399489 (the
  planted forms and controls on the jest and Node fixtures and
  Documenso, both legs), `pod-order` run 50559399438 and
  `replica-acceptance` run 50559399515 (Documenso, Cal.diy and Twenty,
  both legs), all green.
- Review run 2 on 114c7c2a, two findings, both on honest fixes, neither
  a pass: a passing case with the bug case's name counted as a
  reproduction case that passed, so a D identical to R was
  `FailedOnAssertion` (finding 1); a workload failure of D's runs, such
  as `NoReport` from a global setup of the base's code on the fix's
  data, failed the whole job (finding 2). Both fixed in D3 as written
  above, D5 (d) counts the run. The reviewer's reproductions became
  `same_named_cases_in_d_count_as_r_counts_them` and
  `a_workload_failure_running_d_is_unknown`, which failed on 114c7c2a
  (`FailedOnAssertion` for the D alike R; `test
  verify-file-without-code (pod D): …` as a job failure). Hand mutants,
  each killed by the unit tests (7): the old rule (any pass refuses),
  as many passes as R refusing, a name shown more often than in R
  accepted, a skipped case counted as failing, a workload run failure
  failing the job, every run failure `Unknown` (a host one included),
  and a workload failure of the second run failing the job. The planted forms pass their
  reproduction's case in D, where R failed every case of that name, so
  they are refused as before.
