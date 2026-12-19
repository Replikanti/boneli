# ADR-106: The fix gate runs the fix without its code

- Status: proposed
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
- **The verdict** (`outcome::without_code_status`): `Passed` when both
  runs reproduce alike R (each `FailedOnAssertion` and agreeing with R
  case by case, ADR-074's `reproduces_alike`); `FailedOnAssertion` when
  both pass against C and agree with each other, since the fix's data
  alone passes the test on the base's code; `Unknown` for every other
  pair, so one pass in D never refuses the fix on its own and a fault in
  D (an error, a timeout, a build failure, a vanished case) never passes
  it.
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

**Why two runs.** Let q be the chance that the test, with a planted
data file, fails a run anyway (a flaky plant). A planted fix gets past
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
gate keeps its time. Measured on the fixture and on Documenso in the
Record.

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

**D's cost on G** (derived by reading, not run): would the test pass on
the base's code with only the fix's data? 0 of 44. 18 were read in full
(the 6 Twenty snapshot fixes, whose `.snap` changes record the new
output of the changed code; the 5 Cal.diy locale fixes, whose tests mock
the translation function or assert keys; both Documenso asset fixes and
one migration fix, whose e2e tests need the new code; a `patch-package`
patch, a generated GraphQL schema, an app's `config.json` and an embed
playground page); the other 26 by the kind of their data (docs, CI
workflow files, lock files, styles, a locale beside CI files, and
migrations of e2e-only fixes). One Cal.diy fix changes its
test to match what the base already renders and a config file no test
reads, so it never passes the gate for another reason.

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
   `expectation_moved_to_the_fix_output_is_a_known_limit`. The rejected
   alternative of D5 would close it at the cost of 13 of 44 honest
   fixes.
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
- A fix that changes code and data passes only if its test still fails,
  alike R and twice, with the base's code and the fix's data: the five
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
- Hand mutants of the fix, each killed by the unit tests (18): `is_code`
  always true, always false, without the stem check, ASCII case folded;
  pod D never opened, opened on an `Unknown` later status, opened for a
  code-only fix, built from T's checkout instead of F's; D's two passes
  accepted, any pair but two reproductions accepted, D' dropped, D's
  runs judged alone instead of against C; a removal put back without the
  ancestor check, a kind change put back, a removed executable put back;
  the no-code rule reverted to ADR-065's test-only rule; a fix with
  nothing to put back passed; the test's own path counted as code.
