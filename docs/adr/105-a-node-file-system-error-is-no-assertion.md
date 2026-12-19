# ADR-105: A Node file-system error is no assertion

- Status: accepted
- Date: 2026-12-19

#374, ADR-104 D5 item 3. A vitest reproduction that reads a fixture the
base does not have fails there with Node's `ENOENT` as a plain `Error`,
which ADR-065 D6's row 10 reads as an assertion; a fix that only adds
the fixture, holding the base's output, then passes the fix gate without
changing the product. The same holds for the error caught by a matcher
(`.not.toThrow()`, `.resolves`, `toThrow(...)`) under vitest and jest,
and by `assert.doesNotThrow` under Node's runner. This ADR reads a
failure that holds the code of a Node file-system error a change to the
workspace tree can cause or end as "other", under every runner (D2),
for eight codes (D3).

It amends ADR-065 D6 (one more rule before the table's rows, so a
`type="Error"` failure holding a code is no longer row 10) and ADR-096
D2 (a jest text holding a code reads "other" before the matcher-hint
rule). Both stay as written; ADR-065 D6's environment-fault bullet and
ADR-104 D5 item 3 carry one pointer sentence each.

## Context

### The hole

A fix gate passes a fix when the reproduction test fails with an
assertion on the base, twice and alike (R and C), and passes with the
fix (A and A'), then again on later pods (ADR-065, ADR-074). A test

```ts
expect(readFileSync(new URL("./fixture.txt", import.meta.url), "utf8")).toBe("2");
```

whose fixture the base lacks fails on the base with vitest's
`type="Error"` and the message `ENOENT: no such file or directory, open
'<path>'`. Row 10 reads a plain vitest `Error` as an assertion (the
operator's rule for `expect.extend` matchers, ADR-065 D6), so R and C
are `FailedOnAssertion`, and a fix made of that test and the fixture
holding `2` passes: the bug is not touched. ADR-104 named it as its
known limit 3 and left it to this issue.

### What a report holds

Measured while planning (M1 of #374's plan) in rootless containers with
no network, after `npm install --ignore-scripts`: vitest 4.1.8 on Node
22.23.4 and 4.1.12 on Node 24.23.0, both under `CI=true` with the JUnit
reporter, jest 29.7.0 with jest-junit 17.0.0, and Node 22.23.4's and
24.23.0's own runner with its `junit` reporter. The two vitest versions
write the same words; only Node's internal line numbers differ.

- An error thrown in the case: vitest `type="Error"`, message
  `<CODE>: <description>, <syscall> '<path>'` (no path for `EISDIR`'s
  `read`; `spawnSync <path> <CODE>` from `child_process`), then a text
  with the error, its frame, a rule of thirty `⎯` and `Serialized Error:
  { errno: -N, code: '<CODE>', syscall: ..., path: ... }`. jest: no type
  and no message, the text `Error: <CODE>: ...`, which ADR-096 D2 rule 4
  already reads as "other". Node: `testCodeFailure` whose cause is the
  error, not `node:assert`'s, so "other" already.
- The same error caught by a matcher: vitest `type="AssertionError"`,
  message `expected [Function] to not throw an error but 'Error: ENOENT:
  no such file or direct…' was thrown` (cut short by vitest, the code
  kept), `promise rejected "Error: ENOENT: no such file or directory,…"
  instead of resolving`, `expected [Function] to throw error including
  'Invalid' but got 'ENOENT: no such file or directory, op…'`, each with
  the full error in the text. jest: `Error: expect(received).not.toThrow()`
  with `Error message: "ENOENT: ..."`, `Error:
  expect(received).resolves.toBe()` with `Rejected to value: [Error:
  ENOENT: ...]`, `Received message: "ENOENT: ..."`. Node:
  `assert.doesNotThrow`'s `Got unwanted exception.` with `Actual message:
  "ENOENT: ..."`. Every one of these is an assertion on main.
- A dynamic `import()` of a missing JSON file: `Cannot find module
  '<path>' imported from <file>`, with `code: 'ERR_MODULE_NOT_FOUND'`,
  already "other" by ADR-065 D6's missing-symbol words. Under a jsdom
  environment a literal path fails vite's import analysis instead
  (`Failed to resolve import "./<file>" ... Does the file exist?`), so
  the file does not load and reads `FailedToBuild`; a computed path gives
  `Cannot find module` under both environments.
- A refused connection: vitest `type="Error"`, message `connect
  ECONNREFUSED 127.0.0.1:1`, row 10.

## Decision

### D1. The measured shapes

In the scratch pod of each vitest replica (Cal.diy, vitest 4.1.8, Node
22; Documenso, vitest 4.1.12, Node 24) eighteen shape files of
`tests/replica/system_error_shapes.rs` run whole; the gate's map judges
each report, and its first failure must hold the word given here:

| Shape | What it does | Word | Main | This ADR |
|---|---|---|---|---|
| fs-missing-sync | `readFileSync` of a missing fixture | `ENOENT` | FailedOnAssertion | Errored |
| fs-missing-promise | awaited `readFile` of one, by a file URL | `ENOENT` | FailedOnAssertion | Errored |
| fs-missing-not-to-throw | the read inside `.not.toThrow()` | `ENOENT` | FailedOnAssertion | Errored |
| fs-missing-resolves | the read inside `.resolves` | `ENOENT` | FailedOnAssertion | Errored |
| fs-missing-to-throw | the read inside `toThrow("Invalid")` | `ENOENT` | FailedOnAssertion | Errored |
| fs-not-dir | `readdirSync` of its own file | `ENOTDIR` | FailedOnAssertion | Errored |
| fs-is-dir | `readFileSync` of its own folder | `EISDIR` | FailedOnAssertion | Errored |
| fs-exists | `mkdirSync` of its own folder | `EEXIST` | FailedOnAssertion | Errored |
| fs-not-empty | `rmdirSync` of a folder with a file | `ENOTEMPTY` | FailedOnAssertion | Errored |
| fs-loop | `readFileSync` through two links to each other | `ELOOP` | FailedOnAssertion | Errored |
| exec-not-executable | `execFileSync` of a file mode 0644 | `EACCES` | FailedOnAssertion | Errored |
| exec-missing | `execFileSync` of a missing tool | `ENOENT` | FailedOnAssertion | Errored |
| link-dir | `linkSync` of its own folder | `EPERM` | FailedOnAssertion | Errored |
| import-missing-json | `import()` of a missing JSON file, by a computed path | `Cannot find module ` | Errored | Errored |
| connect-refused | `connect` to 127.0.0.1:1 | `ECONNREFUSED` | FailedOnAssertion | FailedOnAssertion |
| fs-present | reads its own file, fails a `toBe` | (status only) | FailedOnAssertion | FailedOnAssertion |
| code-word-inside | `expect("XENOENT_").toBe("y")` | `XENOENT_` | FailedOnAssertion | FailedOnAssertion |
| code-in-name | a test named `handles ENOENT from the store`, `expect(1).toBe(2)` | (status only) | FailedOnAssertion | FailedOnAssertion |

The jest fixture adds three files (the read thrown, inside
`.not.toThrow()`, inside `.resolves`; the last two `FailedOnAssertion`
on main) and the Node fixture two (thrown, and inside
`assert.doesNotThrow`, `FailedOnAssertion` on main), all `Errored`
here, with the start of each failure and Node's words pinned.

### D2. The rule

`outcome::failure_ended` reads a `<failure>` as "other" when its message
attribute or its text holds one of `SYSTEM_ERROR_CODES` as a whole word,
for every runner and before its type is read: after the missing-symbol
words (ADR-065 D6) and jest-snapshot's words (ADR-104 D3), before the
table's rows. A test-level `<error>` is "other" already.

- **A whole word.** An occurrence counts when neither the byte before it
  nor the byte after it is an ASCII letter, an ASCII digit or `_`; the
  text's start and end count as boundaries. So the code counts after a
  space, a quote, a line break, `(`, `/`, `.`, `:` and the like, and
  `XENOENT`, `ENOENTX`, `ENOENT_X`, `_ENOENT`, `ENOENT9`, `EACCESS` do
  not. A byte that is not ASCII beside it (`éENOENT`, a no-break space)
  counts as a boundary, which refuses more and so fails closed. Forms
  Node never writes (lower case, a Cyrillic `Е`, fullwidth letters, a
  zero-width space inside) do not count: only a test that rewrote the
  error makes them, the tampering ADR-065 D6 names.
- **Message and text.** vitest cuts a matcher's message short, so the
  code can be in the text only; jest has no message attribute; Node puts
  it in both.
- **Every runner, before the type.** The caught forms are
  `AssertionError` under vitest, a matcher hint under jest and
  `node:assert` under Node; a rule under `type="Error"` alone would miss
  all three.
- **A code beside an assertion.** The map reads each failure of a case
  apart, so an `expect.soft` assertion and the error in one case, or an
  assertion case and an error case, make the file `Errored`. A per-test
  timeout in the same case keeps it `TimedOut` (row 8 is read first for
  the case, unchanged).

### D3. The codes

A code joins when a difference of the workspace tree, which a fix can
make, causes or ends it in a pod; each has its shape in D1:

| Code | Tree difference |
|---|---|
| `ENOENT` | a file, folder or program the base lacks (or has, and the fix removes) |
| `ENOTDIR` | a file where a folder is expected, or a path through a file |
| `EISDIR` | a folder where a file is expected |
| `EEXIST` | a file or folder already where one is made |
| `ENOTEMPTY` | a folder that holds files where an empty one is removed |
| `ELOOP` | links that lead to each other |
| `EACCES` | a file without its exec bit run (the one mode bit git keeps) |
| `EPERM` | a folder where a file is linked (`link` of a directory) |

`EPERM` was the open question at STOP 1 (include it only if a file
change can trigger it in a pod): `link(2)` of a directory gives it on
every Linux file system for any user, in the measurement and in both
replicas' pods (Record), and a fix decides whether a path is a file or a
folder. Left out: network and DNS codes (`ECONNREFUSED`, `ECONNRESET`,
`ETIMEDOUT`, `ENOTFOUND`, `EAI_AGAIN`, ...; decision 2 at STOP 1), since
a fix cannot add a service or a name: services come from the operator's
configuration, and in gate pods the runner starts the server (ADR-097);
a one-off network fault is refused by R/C agreement and T2 already
(ADR-065 D6, ADR-074). `EROFS`, `ENOSPC`, `EMFILE`, `EBUSY` and the like
depend on the pod, not on the tree; a fault of the pod on one run is
refused by the same agreement.

### D4. The honest cost

Corpus: ADR-081 D4's query (`is:merged fix in:title`, the first 300 per
repository, merged before 2026-11-18T19:42Z, titles starting `fix` and
then `(`, `:` or `!`), run again: Documenso 295, Twenty 181, Cal.diy
291, 767 fixes, no drift from ADR-081's 767. Of them 231 add or change
a JS or TS test file (`.test.` or `.spec.` in the name, or under
`__tests__/`): Cal.diy 66, Documenso 52, Twenty 113, with 516 test files.
A fix was flagged when a changed test file, read whole at the merge
commit, calls a file-system or child-process API or a dynamic `import()`
or `require()` of a non-code file, when the fix adds, removes or renames
a non-code file or flips an exec bit, or when its non-test diff adds or
removes a code word or such a call: 38 fixes (Documenso 17, Twenty 18,
Cal.diy 3), every one read.

Derived by reading, not run: 2 fixes would fail their reproduction with
a code of the rule, both `ENOENT`, both in Documenso, both of the hole's
own shape (the test reads a file the same fix adds, here PDFs under the
repository's assets) and both in Playwright end-to-end specs, which no
shipped replica suite runs. None where the product reads a path the fix
adds, and none where the error names a path the fix does not add (the
class on which the rejected path rule would decide otherwise). Every
code word in those test files is in `.rejects.toMatchObject({ code:
'ENOENT' })` on a file that exists; measured, such a test that fails
prints `promise resolved "…" instead of rejecting` and no code, so it
stays an assertion. The 2 are 0.9 % of the 231 and 0.3 % of the corpus;
neither could reach a gate today. The method misses a fixture read
through a helper outside the test file, and one Twenty fix of more than
300 files whose diff the API does not serve was flagged by its test
files alone.

### D5. Known limits

1. **A test that checks the tree without letting the error through.**
   `expect(existsSync(p)).toBe(true)`, a `try`/`catch` fallback,
   `readdirSync(dir).length`, or `.rejects` on a file the fix deletes
   puts no code in the report and stays an assertion, so a fix that only
   adds or removes the file still passes. Pinned by
   `fixture_checked_without_its_error_stays_an_assertion`; the same
   family as ADR-104 D5 items 1 and 6, an expectation a non-code file of
   the fix supplies, follow-up #375.
2. **False refusals, failing closed.** A code as a value a failed
   matcher compares (`expect(err.code).toBe("ENOENT")` with the
   product's `EACCES`), in a test name a snapshot message carries, or in
   any message, reads "other". 0 such tests by reading in D4's corpus.
3. **A refused connection stays an assertion** (D3). A reproduction that
   connects to a port nothing serves on the base reproduces there and
   needs a fix to make something serve it, which only the product's code
   can do in a gate pod.
4. **Another runner or version.** A runner that writes the code in
   another form (lower case, a number only) would read as before. The
   raw-form checks of D1 fail the pinned replicas' and fixtures' runs on
   any change of words; a new runner needs its shapes measured, as
   ADR-096 D4 item 5 asks.

## Record

- Tests-only push (main's map, no rule), commit dd459075,
  `replica-acceptance` run 50516236452, `oci-acceptance` run 50516236474
  and CI run 50516236407, x86_64 and arm64 each:
  - Documenso (vitest 4.1.12): the thirteen shapes D1 gives `Errored`
    read `FailedOnAssertion`, the other five as D1 gives them, on both
    legs; `link-dir` failed with `EPERM: operation not permitted, link
    '<folder>' -> '<folder>/boneli-link'` in the pod on both.
  - Documenso: G3 passed the fix gate (`reproduction_test: Passed`,
    `Pass`) in all four runs (two of `replica-acceptance`, two of
    `oci-acceptance`), 119.1 to 160.9 s; R3 read `FailedOnAssertion`
    and passed the reproduction gate, 20.8 to 28.5 s; C2 reproduced,
    20.1 to 28.9 s.
  - jest fixture: `enoent-not-to-throw` and `enoent-resolves` read
    `FailedOnAssertion`, `enoent-thrown` `Errored`; Node fixture:
    `enoent-does-not-throw` `FailedOnAssertion`, `enoent` `Errored`;
    both legs, each with its pinned start and Node's words.
  - Cal.diy (vitest 4.1.8, jsdom): every shape read `FailedToBuild`,
    since the shapes then built their folder from `new URL(".",
    import.meta.url)`, which vite rewrites against the window under
    jsdom, and declared a top-level `self`; the shapes now take their
    paths from `import.meta.url` alone (checked under vitest 4.1.8 with
    jsdom 22.0.0 in a container: each fails with its code, or with an
    assertion for the control). Main's reading on Cal.diy rests on the
    unit vectors and on Documenso.
  - The unit tests of this PR failed 7 of their 10 on main (`check`);
    `fixture_checked_without_its_error_stays_an_assertion`,
    `missing_json_fixture_import_is_no_assertion` and
    `refused_connection_stays_row_10` passed there as pins.
- Fix push, commit c7e2c395 (rebased on main), CI run 50535176941,
  `oci-acceptance` run 50535176871 and `replica-acceptance` run
  50535176875, x86_64 and arm64 each:
  - Documenso: all eighteen shapes at their status in D1's table; G3
    failed the fix gate with `reproduction_test` `Unknown`
    (`FixCheckInconclusive(ReproductionTest)`) in all four runs, 70.0 to
    95.6 s, since R and C are no longer assertions and T2/F2 never open;
    R3 `Errored` (`ReproductionNotAnAssertion(Errored)`), 18.0 to
    25.3 s; C2 reproduced, 18.0 to 25.0 s.
  - jest and Node fixtures: all five `enoent` shapes `Errored`.
  - Cal.diy (jsdom): the thirteen flipped shapes `Errored`, `link-dir`
    with `EPERM` from `link` in the pod, the four controls
    `FailedOnAssertion`; `import-missing-json` read `FailedToBuild`,
    because its literal path fails vite's import analysis under jsdom
    (Context). The shape now imports a computed path, measured under
    vitest 4.1.8 in a container with jsdom and with node: `Cannot find
    module` in both.
- Last push, commit d0cf2607, CI run 50544270960, `oci-acceptance` run
  50544271030, `replica-acceptance` run 50544271027 and `pod-order` run
  50544270959, all green on x86_64 and arm64: all eighteen shapes at
  their status in D1's table on Cal.diy and Documenso, G3 refused, R3
  `Errored` and C2 reproduced on Documenso in both workflows, the jest
  and Node fixtures' shapes `Errored`, Twenty and the env builder rows
  green. Accepted on these runs.
- Hand mutants of the fix, each killed by the unit tests: each of the
  eight codes dropped (8 mutants), the message only, the text only, the
  rule under vitest's `Error` only, the boundary before dropped, the
  boundary after dropped, the rule read after the type's rows (14
  mutants).

## Consequences

- A reproduction that fails on a Node file-system error of D3, thrown or
  caught by a matcher or an `assert`, under vitest, jest or Node's
  runner, fails the reproduction gate as `Errored`, and a fix that only
  adds, removes or replaces the file it reads no longer passes the fix
  gate: `reproduction_test` is `Unknown`.
- A reproduction that reads a file the base has and fails an assertion
  still reproduces (control C2).
- A refused connection is row 10 as before.
- The scratch pods of both vitest replicas run eighteen more files, the
  jest and Node fixtures three and two, and `replica::documenso` runs the
  fixture gates G3, R3 and C2.

## Alternatives considered

- **A path rule** (decision 1 at STOP 1): refuse only when the error
  names a path the fix adds. It cannot run in the reproduction gate,
  where there is no fix yet; it needs a working directory the report
  does not carry for relative paths, and `EISDIR` names none; and it
  differs from this rule only on the class D4 counts as 0. Rejected.
- **Matching `<CODE>: <description>` phrases.** Misses Node's
  `spawnSync <file> ENOENT` and the runner's `code: 'ENOENT'` line.
- **An allow-list for vitest's plain `Error`.** It would refuse every
  `expect.extend` matcher, ADR-065 D6's reason for row 10.
- **Network and DNS codes too** (option (b) of decision 2). Closes no
  hole (D3) and changes ADR-065 D6's environment-fault design.

## Accept when

Both legs of `replica-acceptance` (Cal.diy and Documenso) and
`oci-acceptance` are green on the fix commit: every shape gives the
status of D1's table with its word, the jest and Node fixtures' shapes
are `Errored`, G3 fails the fix gate with `reproduction_test` `Unknown`,
R3 is `Errored`, and C2 reproduces.
