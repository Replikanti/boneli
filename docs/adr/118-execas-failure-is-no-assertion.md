# ADR-118: execa's own failure is no assertion

- Status: proposed
- Date: 2026-12-22

#396, ADR-109 D5 item 7. A child process that fails through execa throws
execa's error, whose message is a sentence of execa's own (`Command failed
with exit code 1: cat fixture.txt`). When the child's standard error does
not reach that message, the failure holds no file-system code, no shell
word and not Node's `Command failed: `, so ADR-109's rule does not read it
and it stays an assertion. This ADR reads execa's sentences, in their
exact grammar, as "other" under every runner (D2).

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
| the result object of `reject: false` compared | assertion | assertion, and stays one (D4) | not run |
| 127 through a shell, killed, past its timeout, canceled, caught | assertion | assertion | assertion |
| standard error captured, a missing tool | other, by ADR-109's words | the same | the same |

In the pods, x86_64 and arm64 alike: vitest 4.1.8 on Cal.diy with execa
5.1.1, 8.0.1 and 9.3.0, vitest 4.1.12 on Documenso with 5.1.1, jest 29.7.0
with jest-junit 17.0.0 and Node's own runner on the jest fixture with
5.1.1. These are the versions the shipped replicas install, but for
Twenty's 9.6.1 (it also holds 5.1.1 and 8.0.1): its suite is jest without
ES modules, which cannot load execa 6 or later, so no row runs there. In
rootless containers without network only: vitest 4.1.8 and 4.1.12 with
9.6.1 and 10.2.1, whose rows read as 9.3.0's. Each pod report held the
same words as the container's for the same versions, but for the timeout
row below.

execa 5 may name the signal instead of the timeout when the child ends of
execa's own `SIGTERM` before its timer is read; the row takes either.

vitest cuts a value it names in a message at 40 characters, so there a
message may hold `ExecaError: Command failed with exit code…` or `Error:
Command failed with exit code 127:…`. Node's `inspect` writes the line
break before a sentence as the two characters `\n`.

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
  parenthesis or a line break.

Either one counts with no ASCII letter, digit or `_` right before it; the
sentence also right after the two characters `\n`. It runs after ADR-109's
rules and before the type is read, under every runner. Case and spacing as
execa writes them. The bound of 100 bytes is ours: the longest description
execa's own table of signals holds is 50 bytes, and a name that
long is no name of execa's. The search in a name stops at the first
parenthesis, so the rule reads a text a bounded number of times whatever
it holds.

The sentence counts anywhere, unlike Node's prefix, which ADR-109 D2 reads
only where Node's message starts and never after another error's name.
`Command failed: ` is a phrase a product writes too; execa's whole
sentence with its number, its colon and its space is not. And execa 9 and
10 write it right after an error's name, where ADR-109's guard would skip
it.

### D3. The cost, failing closed

A product that writes execa's exact form (`Command failed with exit code
3: header`) and a test that compares that text read "other", so an honest
reproduction of such a bug is refused, never wrongly passed. The way out
is a test that compares the result's `exitCode` or output.

Counted on ADR-109 D4's corpus, the query run again: 767 fixes (Cal.diy
291, Documenso 295, Twenty 181), 229 of which add or change a JS or TS
test file (`.test.` or `.spec.` in the name, or under `__tests__/`), 612
test files read whole at the fix. **0 of the test files and 0 of the
changed lines the API serves hold execa's form** (it serves no text for 26
of the changed files). One line, no test file, holds `command failed` or
one of execa's other verbs in any case; one test file imports execa, with
`reject: false`. So no reproduction of the corpus would change. The
planning of #396 also searched the full trees of the three replicas at
their pins: no line holds the form, and one test of Twenty's (it awaits
`execa("script", …)`) would read "other" if the product broke it.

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
   properties alone, so it is item 2; vitest prints the object's message
   and reads "other".
4. **vitest's cut before the colon.** A plain `Error` cut there (`Error:
   Command failed with exit code…`) is not read by itself. The text of
   every measured failure of execa 3 to 8 holds the sentence once more;
   execa 2's compared error object does not and stays an assertion. No
   shipped replica resolves execa 2.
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
- The push with the rule: its runs are named in the pull request.

- Hand mutants of the rule, each killed by the unit tests: the rule
  removed; ADR-109's anchors and name guard applied; the left boundary
  dropped for the sentence and for the names; the colon not required; the
  space after it not required; the message only; the text only; the two
  names dropped; `ExecaSyncError` dropped; the `\n` escape dropped; the
  `…` dropped; the digits not required, after `exit code` and in the
  graceful form; the name after an exit code dropped; the error's code,
  killed, its description, timed out, canceled and gracefully canceled
  dropped; the graceful end's code and signal dropped; the forceful
  suffix dropped; the 100 bytes dropped; an empty name and a line break in
  a name admitted; the rule behind the type match, and behind its
  `AssertionError` row (28 mutants). `the digits not required` survived
  its first run; two rows with a colon in the number's place were added
  for it.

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
shape files at its reading under every installed execa, G5 and G6 fail the
fix gate with `reproduction_test` `Unknown`, R5 is `Errored`, and C5
reproduces.
