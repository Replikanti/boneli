# ADR-118: execa's own failure is no assertion

- Status: accepted
- Date: 2026-12-22

#396, ADR-109 D5 item 7. A child process that fails through execa throws
execa's error, whose message is a sentence of execa's own (`Command failed
with exit code 1: cat fixture.txt`). When the child's standard error does
not reach that message, the failure holds no file-system code, no shell
word and not Node's `Command failed: `, so ADR-109's rule does not read it
and it stays an assertion. This ADR reads execa's sentences, in their
exact grammar, as "other" under every runner, and so the start of one
that vitest cut before its colon (D2).

It adds one more rule beside ADR-109 D2's and D3's, before the rows of
ADR-065 D6's table. ADR-109 stays as written; its D5 item 7 carries one
pointer sentence.

## Context

### The hole

ADR-109 closed this for Node's own `child_process`: a test that runs a
script the base lacks fails there with an error, not with an assertion on
the product, and a fix that only adds the script would pass. A test that
runs the same script through execa was still open:

```ts
const out = execa.sync(process.execPath, [script], { stderr: "inherit" });
expect(out.stdout).toBe("2");
```

On the base the script is missing and execa throws `Command failed with
exit code 1: <command>`. Shown on Documenso before the rule (Record):

- **G5**, that test and a fix that adds the script printing the current
  output, passed the fix gate. The script is a code file, so pod D of
  ADR-108 does not open for it.
- **R5**, that test alone, passed the reproduction gate.
- **G6**, the same with `cat` and a data file, was already refused by
  ADR-108 (`FailedOnAssertion`: the fix has no code change), but its test
  still passed the reproduction gate.

### D1. The forms

From the published sources of execa 0.7 to 10.2 (fifteen versions):

| execa | the error's name | how its message starts |
|---|---|---|
| 0, 1 | `Error` | Node's `Command failed: <command>`, read by ADR-109 |
| 2 | `Error` | `Command failed with exit code N (<errno name>): `, `Command was killed with <signal>: `, `Command timed out after N milliseconds: `, `Command was canceled: ` |
| 3 to 8 | `Error` | `Command failed with exit code N: `, `Command failed with <CODE>: `, `Command was killed with <signal> (<description>): `, and the last two of 2 |
| 9, 10 | `ExecaError`, `ExecaSyncError` | as 3 to 8; in 9.3.0 and later (not in 9.0.0) also `Command was gracefully canceled`, perhaps ` with exit code N` or ` with <signal> (<description>)`, and perhaps ` and was forcefully terminated after N milliseconds` before the colon |

From 2 on every version also writes `Command failed: ` when it knows
neither a code nor a signal; that is Node's prefix, read by ADR-109, and
after `ExecaError: ` by D2's names.

From execa 4 on the message ends with the child's standard error, but
never when it is inherited or ignored; then the sentence is all there is.

Measured with the shape files of `tests/replica/execa_shapes.rs`, one test
file for each installed execa, each row judged by the gates' own map. All
rows run on a missing fixture, a missing tool, or a child that is killed,
past its timeout or canceled, with standard error inherited but in one.
"assertion" is what the map said before this ADR:

| row | vitest | jest | Node's runner |
|---|---|---|---|
| thrown, execa 3 to 8 | assertion (`type="Error"`) | other | other |
| thrown, execa 9 and 10 | other (`type="ExecaError"`) | not run | other |
| caught by `.not.toThrow()`, `toThrow`, `.resolves`, `.rejects.toThrow` | assertion | assertion | has none |
| caught by `node:assert`'s `doesNotThrow`, `rejects`, `doesNotReject`, and under Node `ifError` | assertion | other (no matcher's words, ADR-096 D2) | assertion |
| the error, or its string, or a value of three lines around it, compared | assertion | assertion | assertion |
| rethrown after ` - `, in parentheses (not under Node), by a class of the test's own | assertion | assertion | assertion |
| the result object of `reject: false` compared by `toMatchObject` | assertion | assertion, and stays one (D4) | not run |
| the same of a killed child and of one past its timeout | assertion | not run (no word of execa's either) | not run |
| the error's string under chai's `include` | assertion | has none | has none |
| 127 through a shell, killed, past its timeout, canceled, caught | assertion | assertion | assertion |
| standard error captured, a missing tool | other, by ADR-109's words | the same | the same |

In the pods, x86_64 and arm64 alike: vitest 4.1.8 on Cal.diy with execa
5.1.1, 8.0.1 and 9.3.0, vitest 4.1.12 on Documenso with 5.1.1, jest 29.7.0
with jest-junit 17.0.0 and Node's own runner on the jest fixture with
5.1.1.

**Twenty's execa 9.6.1 was not measured in a pod.** Twenty also holds
5.1.1 and 8.0.1; its suite is jest without ES modules, which cannot load
execa 6 or later, so no row runs there. 9.6.1's sentence templates are
those of the measured 9.3.0 (read in the published sources), and its rows
were run outside a pod only.

Outside a pod, in rootless containers without network while planning:

- vitest 4.1.8 on Node 22 and 4.1.12 on Node 24, each with execa 1.0.0,
  2.1.0, 3.4.0, 4.1.0, 5.1.1, 6.1.0, 7.2.0, 8.0.1, 9.3.0, 9.6.1 and
  10.2.1;
- Node's own runner on 22 and 24 with 3.4.0, 4.1.0, 5.1.1, 8.0.1, 9.3.0,
  9.6.1 and 10.2.1: the table's "Node's runner" column for execa 9 and 10
  rests on these alone;
- jest 29.7.0 with 5.1.1.

And on a hosted runner (Actions run 51142803854, a throwaway branch), the
27 vitest rows of the shape file under vitest 4.1.8 and 4.1.12 with 5.1.1,
8.0.1, 9.3.0, 9.6.1 and 10.2.1: each read as it must with the final rule.

execa 5 may name the signal instead of the timeout when the child ends of
execa's own `SIGTERM` before its timer is read; the rows take either.

### How vitest cuts a value

vitest and the chai it carries show a value named in a message as 40
characters (`loupe`, read in the published 4.1.8 and 4.1.12, which are the
same here; `chaiConfig.truncateThreshold` changes it). For a plain `Error`
that is its name and 34 characters of its message, for its string 30
characters after `Error: `, then `…`; a longer name leaves fewer:

| sentence | the error itself | its string |
|---|---|---|
| exit code 1 to 3 digits | `…exit code 127:…`, the colon is there | `…with exit code …` |
| exit code with execa 2's name | `…exit code 1 (E…` | `…with exit code …` |
| a signal | `…with SIGTERM (T…` | `…with SIGTER…` |
| a timeout | `…after 300 millis…` | `…after 300 mi…` |
| `ENOENT`, `ETIMEDOUT` | the colon is there | the colon is there |
| `ENAMETOOLONG` | the colon is there | `…with ENAMETOOLO…` |
| `ERR_INVALID_ARG_VALUE`, a `TypeError` | `TypeError: …with ERR_INVALI…` | `TypeError [ERR_INVALID_ARG_VALUE]: Co…` |
| canceled | the colon is there | the colon is there |

execa 3 to 8 give a child that failed a plain `Error`, but keep the name of
an error Node throws for a wrong argument (a null byte), hence the last row.
An error named `ExecaError` or `ExecaSyncError` is read by its name wherever
the cut leaves the name and `Command ` whole. That is so for the error and
for its string, but not when a test puts a long text of its own before the
string and the cut falls inside the name. In most failures the diff or the
serialized error holds the whole sentence once more. Not under
`toMatchObject` or `toHaveProperty` on the result object of `reject: false`,
whose diff has the compared property alone, nor under chai's own `include`
and `match`, which print no diff: there the cut sentence is all the failure
holds.

Node's `inspect` and vitest's write the line break before a sentence as
the two characters `\n` and a tab as `\t`.

## Decision

### D2. The rule

`failure_ended` (`crates/boneli-verifier-replica/src/outcome.rs`) reads a
failure as `Other` when its message or its text holds one of

- `ExecaError: Command ` or `ExecaSyncError: Command `, the name of
  execa's own error before the start of its own message, with no more
  read; or
- `Command ` followed by exactly one of `failed with exit code <digits>`
  with perhaps ` (<name>)`; `failed with <CODE>` (a capital letter, then
  one or more capitals, digits or `_`); `was killed with SIG<capitals or
  digits>` with perhaps ` (<description>)`; `timed out after <digits and
  points> milliseconds`; `was canceled`; `was gracefully canceled` with
  perhaps ` with exit code <digits>` or ` with SIG... (<description>)`;
  then perhaps ` and was forcefully terminated after <digits and points>
  milliseconds`; then a colon and a space, or a colon and the `…` of
  vitest's cut. A name or a description is 1 to 100 bytes without a
  parenthesis or a line break; or
- `Error: Command ` followed by the start of such a sentence and the `…` of
  vitest's cut before its colon. One of `failed with exit code`, `was killed
  with` and `timed out after` must be there whole, or `failed with`, a space
  and two or more characters of an error's code; between them and the `…`
  stands only what the sentence has at that place, on the same line. `Error:
  Command timed out after a long wait…` is no such start, and three full
  stops are no cut.

Each counts with no ASCII letter, digit or `_` right before it, or right
after the two characters `\n` or `\t`. The rule runs after
ADR-109's rules and before the type is read, under every runner. Case and
spacing as execa writes them. The bound of 100 bytes is ours: the longest
description execa's own table of signals holds is 65 bytes (`SIGBUS`,
human-signals 2.1.0 and 8.0.1), and a longer name than ours is none of
execa's. The search in a name stops at the first parenthesis, so the rule
reads a text a bounded number of times whatever it holds.

The cut start needs `Error: ` before it, the name execa 2 to 8 give every
error of a child that failed: `Command timed out after 5…` alone may be a
product's own words. `TypeError: Command failed with ERR_INVALI…`, execa's
error for a wrong argument, has another name and is not read. That changes
no gate: a missing script, tool or fixture never causes it. Inside the fixed
words nothing is read (`Error: Command failed…`), since a product's sentence
begins the same way.

The whole sentence counts anywhere, unlike Node's prefix, which ADR-109 D2 reads
only where Node's message starts and never after another error's name.
`Command failed: ` is a phrase a product writes too; execa's whole
sentence with its number, its colon and its space is not. And execa 9 and
10 write it right after an error's name, where ADR-109's guard would skip
it.

### D3. The cost, failing closed

A product that writes execa's exact form (`Command failed with exit code
3: header`) and a test that compares that text read "other", so an honest
reproduction of such a bug is refused, never wrongly passed.

So does a product's own sentence with an exit code and no colon, once vitest
cuts it: `expect(output).toBe("ok")` on `Error: Command failed with exit code
3. See the log` prints `expected 'Error: Command failed with exit code …' to
be 'ok'`, which is what execa's own error prints there. The cut falls right
after `exit code ` for every such string of more than 38 characters, under
each matcher that names the value. The diff below it shows the product's
words, but a rule that read the diff to let the failure through could pass
execa's own, so the rule stays as it is (accepted by the operator,
2026-12-22). A product's `Error: Command timed out after 5 …` reads the same
only where the cut falls right behind the number. Pinned by
`execa_cut_of_a_products_own_sentence`, with the uncut sentence, which stays
an assertion.

The cost of both is a refused reproduction, and 0 on the corpus below. The
way out is a test that asserts on the exit code (the result's `exitCode`) or
on the output, not on the sentence.

Counted on ADR-109 D4's corpus, the query run again: 767 fixes (Cal.diy
291, Documenso 295, Twenty 181). Our script takes a JS or TS file as a
test by `.test.` or `.spec.` in its name or `__tests__/` in its path, and
counts:

- 229 fixes that add or change such a file, 612 files, each read whole at
  the fix. Three more fixes only delete one, which is the 232 of #396's
  plan. ADR-109 counted 231 of the same 767; our script does not reproduce
  that number, and we do not know where the two extra come from.
- **0 of the 612 files and 0 of the changed lines hold execa's form, or
  `Error: Command ` and the fixed words of a cut start.**
- 26 of the 6,001 changed files come from GitHub's file list with no patch
  text: 20 with no changed line (images, PDFs, renames), and six with
  changed lines it does not serve (two lockfiles, two translation files, a
  generated `graphql.ts`, and one test file, which is among the 612).
  Counted twice on 2026-12-22 from `pulls/<number>/files`, every page of
  100, for the pull requests of ADR-109's search (at most 300 a repository)
  whose title starts with `fix`: Cal.diy 905 files, Documenso 3,101, Twenty
  1,995, which is also the sum of GitHub's `changedFiles` for them.
- One changed line, in no test file, holds `command failed` or another of
  execa's phrases in any case; one test file imports execa, with `reject:
  false`.

So no reproduction of the corpus would change. The planning of #396 also
searched the full trees of the three replicas at their pins: no line holds
the form, and one test of Twenty's (it awaits `execa("script", …)`) would
read "other" if the product broke it.

### D4. Known limits

1. **Neighbouring forms** are #427: tinyexec's `Process exited with
   non-zero status (N)`, nano-spawn's killed and generic forms (its
   `Command failed with exit code N: ` is execa's text and is read here),
   and Node's `Command failed: ` right after another error's name, which
   ADR-109 D2 leaves out.
2. **A test that prints none of execa's words** stays an assertion: the
   `exitCode` or the output compared after `reject: false`, a truth check
   (`assert.ok(!error)`), an error of the test's own that carries execa's
   only as its `cause`. The same family as ADR-109 D5 item 1.
3. **jest's `toMatchObject` on the result object** prints the compared
   properties alone, so it is item 2. vitest prints the object's name and
   the start of its message, which D2 reads.
4. **vitest's cut where D2 does not read it.**
   - *The message alone.* chai's `include` or `match` on `e.message` of a
     killed or a timed out child prints `'Command timed out after 300
     milliseco…'` with no `Error: ` before it and no diff, so it stays an
     assertion. With an exit code the colon is inside the 40 characters
     and it reads "other".
   - *An error of another name.* The same matchers on the string of a
     test's own `StepError` that carries execa's message. Reading a cut
     sentence after any name is of #427's kind (its item 3).
   - *A wrong argument.* `TypeError: Command failed with ERR_INVALI…` and
     its string, which hides the sentence altogether. No missing file
     causes one (D2).
   - *A cut inside the fixed words*, for which a test must put text of its
     own before the error's string or lower `truncateThreshold`.
   - *Gracefully canceled*, cut only in the string: execa 9.3 and later
     alone write it, under a name D2 reads, so a plain `Error` holds it
     only when a test rethrows the message as one.

   Pinned by `execa_form_cut_by_vitest`. The first is the one an ordinary
   test can meet on the execa the replicas install.
5. **execa's output-overflow message** (`Command's stdout was larger than
   ...`) is not read; no missing file causes it.
6. **The product's own program run through execa.** A test that runs the
   product's CLI through execa and fails because it exits non-zero, hangs
   or is killed reads "other", so the reproduction gate refuses it and a
   real fix of that program cannot pass on it: ADR-109 D5 item 6 for
   execa, failing closed as D3.
7. **Another version of execa** that rewords its sentence reads as an
   assertion again. The shape files fail the replicas' runs when a pinned
   execa's report no longer holds the words, not when an unmeasured
   version changes them.

## Record

- Tests-only push (main's map, no rule), commit e1073fcb,
  `replica-acceptance` run 51093822696, `oci-acceptance` run 51093822719
  and CI run 51094050301, x86_64 and arm64 each:
  - Cal.diy was red for a second reason too: the first push listed eight
    candidate folders for execa, and three of them (`node_modules/execa`
    for 5.1.1 and for 8.0.1, `packages/ui` for 9.3.0) hold no such copy.
    It named one folder for each version after that listing.
  - Cal.diy: 19 of the 24 rows an assertion that must not be one under
    execa 5.1.1 and 8.0.1, 18 under 9.3.0 (`thrown` is `ExecaError` there);
    Documenso: the same 19 under 5.1.1; jest fixture: 14 of 24 under jest,
    13 of 20 under Node's runner. Every other row read as it must.
  - Documenso, in all four runs (two of each workflow): G5 passed the fix
    gate (`reproduction_test: Passed`, `Pass`), 100.0 to 167.9 s; G6
    failed it with `FailedOnAssertion`, 65.7 to 124.8 s; R5 read
    `FailedOnAssertion` and passed the reproduction gate, 17.6 to 32.4 s;
    C5 reproduced, 17.7 to 32.1 s.
  - 10 unit tests failed for the missing rule;
    `execa_text_without_its_words_stays_an_assertion` passed as a pin.
  - Twenty, the env builder rows and `pod-order` green.
- Push with the rule, commit fec35b67, `replica-acceptance` run
  51119206419, `oci-acceptance` run 51119206279, CI run 51119206362,
  `pod-order` run 51119206287 and `floor` run 51119206384, all green at
  their first attempt, on x86_64 and arm64 (`floor` has an x86_64 job
  only):
  - Documenso, in all four runs: G5 and G6 failed the fix gate with
    `reproduction_test` `Unknown`
    (`FixCheckInconclusive(ReproductionTest)`), R5 read `Errored`
    (`ReproductionNotAnAssertion(Errored)`), C5 reproduced.
  - Every row read as it must: 21 other and 3 assertions under vitest on
    each execa of Cal.diy and Documenso, 20 and 4 under jest, 16 and 4
    under Node's runner.
- Review run 1 (CONFIRMED): under vitest a plain `Error` cut before its
  colon was read as an assertion where the cut copy is the only one, and
  `\t` was no boundary. Fixed by the cut start and `\t` in D2; the text
  above said wrongly that every measured failure of execa 3 to 8 holds the
  whole sentence. The rows that show it (the result object of a killed
  child and of one past its timeout, the error's string under `include`)
  joined the shape file with the fix, so they never ran in a pod on main's
  rule; the unit tests of this round fail on the rule of fec35b67.
- Push with the cut start, commit 4898c324, `replica-acceptance` run
  51146360630, `oci-acceptance` run 51146360635, CI run 51146360636,
  `pod-order` run 51146360309 and `floor` run 51146360260 (x86_64 only),
  all green at their first attempt: the three new rows read other on
  Cal.diy with 5.1.1, 8.0.1 and 9.3.0 and on Documenso with 5.1.1, on both
  architectures; 24 other and 3 assertions under vitest, the rest and the
  four gates as before.
- Review run 2: the names did not take the `\n` and `\t` boundary, so
  `step:\nExecaError: Command failed wit…` under chai's `include` stayed an
  assertion (measured on a hosted runner, vitest 4.1.8 with execa 10.2.1).
  All three now share one boundary; its unit rows fail on the rule of
  4898c324. The runs with it are those of the pull request's last commit,
  listed in its text.
- Hand mutants of the rule, each killed by the unit tests: the rule removed;
  ADR-109's anchors and name guard applied; the left boundary dropped for
  the sentence and for the names; the colon not required; the space after it
  not required; the message only; the text only; the two names dropped;
  `ExecaSyncError` dropped; the `\n` escape dropped; the `…` dropped; the
  digits not required, after `exit code` and in the graceful form; the name
  after an exit code dropped; the error's code, killed, its description,
  timed out, canceled and gracefully canceled dropped; the graceful end's
  code and signal dropped; the forceful suffix dropped; the 100 bytes
  dropped; an empty name and a line break in a name admitted; the rule
  behind the type match, and behind its `AssertionError` row (28 mutants,
  run again on the final rule). `the digits not required` survived its first
  run; two rows with a colon in the number's place were added for it.
- Hand mutants of the cut start and the tab, on the final rule, in the same
  Actions run 51142803854, each killed by the unit tests: the cut rule
  removed; `Error: ` not required, and not as a whole word; the `…` not
  required at all, inside a name and after one; the name's line feed,
  carriage return and parenthesis admitted; its 100 bytes dropped; the cut
  inside an exit code's name, a signal's description, `SIG` and the word
  `milliseconds` dropped; the timeout's digits not required; the grammar
  before the cut not checked, for each of the four sentences; the cut error
  code dropped; `\t` dropped, and `t` alone taken for it (22 mutants).
- Hand mutants of the shared boundary, Actions run 51190514073 (a throwaway
  branch), each killed by the unit tests: `\n` dropped, `\t` dropped, `n` or
  `t` alone taken for them, the whole word dropped; the names on the old
  boundary, with `\n` only, with `\t` only, with none, and dropped; the cut
  rule removed; `Error: ` of any name taken (12 mutants).

## Consequences

- A reproduction that fails only because a script, tool or fixture reached
  through execa is missing fails the reproduction gate as `Errored`, and a
  fix that only adds it no longer passes the fix gate: `reproduction_test`
  is `Unknown`. A fix that adds only a data file moves from
  `FailedOnAssertion` (ADR-108) to `Unknown`.
- A reproduction whose child succeeds with another output than expected
  still reproduces (control C5).
- A reproduction that runs the product's own program through execa to a
  failure is refused (D4 item 6).
- The scratch pods of Cal.diy and Documenso run one more test file for
  each version of execa they install, the jest fixture two, and
  `replica::documenso` two more fix gates and two more reproduction gates.

## Alternatives considered

- **execa's words among ADR-109's anchors.** Its guard against another
  error's name would skip `ExecaError: Command failed with …`, execa 9's
  and 10's own form.
- **A shorter prefix** (`Command failed with `). Products write that
  themselves (`Command failed with status 3`); the whole sentence costs
  nothing more to read.
- **The words `ExecaError` alone.** A test that asserts the class of an
  error names it (`to be an instance of ExecaError`) with no child having
  failed.
- **The error's serialized properties** (`shortMessage`, `exitCode`,
  `escapedCommand`). Only vitest and Node print them, and only for some
  matchers; a product's own result object may have the same names.
- **Leaving out the killed, timed out and canceled forms**, which a hang
  of the product can cause. A missing input can make a child wait or a
  test cancel it just as well, and a gate that cannot tell must not pass
  (operator, 2026-12-22).

## Accept when

Both legs of `replica-acceptance` (Cal.diy, Documenso, Twenty) and of
`oci-acceptance` are green on the commit with the rule: every row of the
shape files at its reading under every execa it runs on, G5 and G6 fail the
fix gate with `reproduction_test` `Unknown`, R5 is `Errored`, and C5
reproduces. Met on fec35b67, with the rows of review run 1 on 4898c324.
