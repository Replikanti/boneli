# ADR-109: A Node file-system error is no assertion

- Status: accepted
- Date: 2026-12-19

#374, ADR-104 D5 item 3. A vitest reproduction that reads a fixture the
base does not have fails there with Node's `ENOENT` as a plain `Error`,
which ADR-065 D6's row 10 reads as an assertion; a fix that only adds
the fixture, holding the base's output, then passes the fix gate without
changing the product. The same holds for the error caught by a matcher
(`.not.toThrow()`, `.resolves`, `toThrow(...)`) under vitest and jest,
and by `assert.doesNotThrow` under Node's runner, and for a child
process (`execSync("cat fixture.txt")`) that meets the missing file and
says so in its own words. This ADR reads a failure that holds the code
of a Node file-system error a change to the workspace tree can cause or
end, or the words a C library or a shell writes for one, or Node's
`Command failed: ` prefix for a child process where Node's message
starts, as "other", under every runner (D2), for eight codes, their
words and the prefix (D3).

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
- A child process that meets the same difference (#374's review run
  1): `execSync` and `execFileSync` throw `Command failed: <command>`
  followed by the child's standard error, and the error's serialized
  properties are `status`, `signal`, `output`, `pid`, `stdout` and
  `stderr`, with no code. vitest writes it as `type="Error"`, row 10;
  inside `.not.toThrow()` it is an `AssertionError` whose message vitest
  cuts before the child's words, which are in the text. jest's
  `.not.toThrow()` and Node's `assert.doesNotThrow` around it were
  assertions too; the thrown forms under jest and Node were "other"
  already. The child's words are the C library's (`cat: fixture.txt: No
  such file or directory`) or the shell's own (dash's `sh: 0: cannot open
  ./gen.sh: No such file`, `/bin/sh: 1: ./tool.sh: not found`). So a fix
  made of such a test and the file, the script or its exec bit passed
  the fix gate after the first version of this ADR as G3 did before it.
- A child whose standard error never reaches the error (#374's review
  run 2), measured on the same images with vitest 4.1.8 and 4.1.12, jest
  29.7.0 and Node 22.23.4's and 24.23.0's runner: Node appends the
  child's standard error to `Command failed: <command>` only when it
  captured some, so with `stdio: "inherit"` (the child writes to the
  runner's own stream, which reaches no `<failure>`), with standard
  error ignored, and with `2>&1` and no `encoding` (the words are in a
  `stdout` vitest serializes as `'<Buffer(44) ...>'`) the message is the
  prefix and the command alone, and the serialized properties hold `null`
  or a buffer's length. Thrown, that is vitest's `type="Error"`, row 10;
  inside `.not.toThrow()` it is `'Error: Command failed: cat fixture.tx…'`
  in the message and `"Error: Command failed: <command>"` in the text,
  inside `toThrow("Invalid")` `but got 'Command failed: <command>'`,
  inside `.resolves` around `exec` `promise rejected "Error: Command
  failed: …"` (there the child's words are in the serialized `stdout`
  and count already). jest's `.not.toThrow()` writes `Error message:
  "Command failed: <command>"`, its `toThrow` `Received message:
  "Command failed: …"`, its `.resolves` `[Error: Command failed: …`;
  Node's `assert.doesNotThrow` `Actual message: "Command failed: …"` and
  `assert.throws` `'Error: Command failed: …'`, each also as `cause:
  Error: ` or `actual: Error: ` in Node's text. All of these were
  assertions after the second version of this ADR, so a fix made of
  such a test and the fixture or the script still passed.
- The same child's message inside a sentence of the test's own helper
  (#374's review run 3), measured with vitest 4.1.12 on Node 24: the
  ordinary rethrow with context (`` throw new Error(`fixture step
  failed: ${e.message}`) ``) puts the prefix after `: `, and a header
  line before it (`` `setup\n${e.message}` ``) after a line break.
  Thrown, that is `fixture step failed: Command failed: cat fixture.txt`
  in the message, row 10; inside `.not.toThrow()` `"Error: fixture step
  failed: Command failed: sh ./gen.sh"` in the text; as a header line
  `Error: setup\nCommand failed: cat fixture.txt` in the text; inside
  Node's `assert.doesNotThrow` `Actual message: "fixture step failed:
  Command failed: cat fixture.txt"`. All four were assertions after the
  third version of this ADR, so a fix made of such a test and the
  fixture or the script still passed.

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

Sixteen more shape files run a child through `execSync` (#374's review
run 1); the word is the child's own line, pinned whole, and none of
those lines holds a code:

| Shape | What it runs | Word | Main | This ADR |
|---|---|---|---|---|
| shell-cat-missing | `cat` of a missing fixture | `No such file` (GNU `cat`) | FailedOnAssertion | Errored |
| shell-sh-missing | `sh ./boneli-absent.sh` | `No such file` (dash) | FailedOnAssertion | Errored |
| shell-not-executable | a file mode 0644 | `Permission denied` (dash) | FailedOnAssertion | Errored |
| shell-not-to-throw | `cat` of a missing fixture inside `.not.toThrow()` | `No such file` (GNU `cat`, in the text) | FailedOnAssertion | Errored |
| shell-exec-missing | `./boneli-absent-tool` | `: not found` (dash) | FailedOnAssertion | Errored |
| shell-bash-missing | `bash -c boneli-absent-tool` | `command not found` (bash) | FailedOnAssertion | Errored |
| shell-redirect-missing | `echo 2 > boneli-absent/out` | `Directory nonexistent` (dash) | FailedOnAssertion | Errored |
| shell-cd-missing | `cd boneli-absent` | `can't cd to` (dash) | FailedOnAssertion | Errored |
| shell-not-dir | `ls` of its own file as a folder | `Not a directory` | FailedOnAssertion | Errored |
| shell-is-dir | `cat` of its own folder | `Is a directory` | FailedOnAssertion | Errored |
| shell-exists | `mkdir` of its own folder | `File exists` | FailedOnAssertion | Errored |
| shell-not-empty | `rmdir` of a folder with a file | `Directory not empty` | FailedOnAssertion | Errored |
| shell-loop | `cat` through two links to each other | `Too many levels of symbolic links` | FailedOnAssertion | Errored |
| shell-link-dir | `ln` of its own folder | `hard link not allowed for directory` (GNU `ln`) | FailedOnAssertion | Errored |
| shell-noclobber | `bash -c "set -C; echo 2 > <own file>"` | `cannot overwrite existing file` (bash) | FailedOnAssertion | Errored |
| not-found-word | `expect("Booking not found").toBe("y")` | `Booking not found` | FailedOnAssertion | FailedOnAssertion |

Main's column for these sixteen rests on the unit vectors (the measured
reports read through the gate's map at c3c55d2f) and on the reviewer's
container run, not on a pod run. The jest fixture adds
`shell-not-to-throw` (the `cat` inside `.not.toThrow()`, jest's matcher
hint and GNU `cat`'s line pinned) and the Node fixture
`shell-does-not-throw` (inside `assert.doesNotThrow`), both
`FailedOnAssertion` on main and `Errored` here.

Eight more shape files run a child whose standard error never reaches
the error (#374's review run 2); each `Errored` one's first failure must
hold the line given here and no code or word of D3, so Node's prefix is
the only thing that reads it "other":

| Shape | What it runs | Line | Main | This ADR |
|---|---|---|---|---|
| child-inherit | `cat` of a missing fixture, `stdio: "inherit"` | `Command failed: cat boneli-absent.txt` | FailedOnAssertion | Errored |
| child-merged | the same with `2>&1`, no `encoding` | `Command failed: cat boneli-absent.txt 2>&1` | FailedOnAssertion | Errored |
| child-ignored | the same with standard error `ignore` | `Command failed: cat boneli-absent.txt` | FailedOnAssertion | Errored |
| child-sh-inherit | `sh ./boneli-absent.sh`, `stdio: "inherit"` | `Command failed: sh ./boneli-absent.sh` | FailedOnAssertion | Errored |
| child-not-to-throw | child-merged inside `.not.toThrow()` | `"Error: Command failed: cat boneli-absent.txt 2>&1"` | FailedOnAssertion | Errored |
| child-to-throw | child-inherit inside `toThrow("Invalid")` | `but got 'Command failed: cat boneli-absent.txt'` | FailedOnAssertion | Errored |
| prefix-in-value | `expect("Deploy Command failed: x").toBe("y")` | `'Deploy Command failed: x'` | FailedOnAssertion | FailedOnAssertion |
| prefix-for | a product's `Command failed for 2 workspace(s)` that `toThrow` expected with 3 | `but got 'Command failed for 2 workspace(s)'` | FailedOnAssertion | FailedOnAssertion |

Main's column for these eight rests on the unit vectors (the measured
reports read through the gate's map at the review run's commit) and on
the reviewer's container run. The jest fixture adds `child-not-to-throw`
(inherited, inside `.not.toThrow()`, jest's matcher hint and `Error
message: "Command failed: cat boneli-absent.txt"` pinned) and the Node
fixture `child-does-not-throw` (inherited, inside `assert.doesNotThrow`),
each report holding no code or word of D3, both `FailedOnAssertion`
before and `Errored` here.

Four more shape files put that child's message inside a sentence of
the test's own helper (#374's review run 3): `run(cmd, lead)` runs the
command with its standard error inherited and rethrows `new
Error(lead + e.message)`. Each first failure must hold the line given
here and no code or word of D3:

| Shape | What it runs | Line | Main | This ADR |
|---|---|---|---|---|
| wrap-thrown | `run` of `cat` of a missing fixture, lead `fixture step failed: ` | `fixture step failed: Command failed: cat boneli-absent.txt` | FailedOnAssertion | Errored |
| wrap-not-to-throw | `run` of `sh ./boneli-absent.sh` inside `.not.toThrow()` | `"Error: fixture step failed: Command failed: sh ./boneli-absent.sh"` | FailedOnAssertion | Errored |
| wrap-header-line | `run` of `cat`, lead `setup` and a line break | `Error: setup` + line break + `Command failed: cat boneli-absent.txt` | FailedOnAssertion | Errored |
| wrap-does-not-throw | wrap-thrown inside `assert.doesNotThrow` | `Actual message: "fixture step failed: Command failed: cat boneli-absent.txt"` | FailedOnAssertion | Errored |

Main's column for these four rests on the unit vectors (the reviewer's
measured reports read through the gate's map at the review run's
commit) and on the reviewer's container run; the four files were also
run under vitest 4.1.12 on Node 24 in a container with no network
before the push, each writing its line.

### D2. The rule

`outcome::failure_ended` reads a `<failure>` as "other" when its message
attribute or its text holds one of `SYSTEM_ERROR_CODES` or
`SYSTEM_ERROR_PHRASES` (D3) as a whole word, for every runner and before
its type is read: after the missing-symbol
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
- **A word of D3's second table** is held the same way, case and all,
  with one difference: an edge that is no word byte needs no boundary.
  `: not found` starts with `:`, so dash's `./tool.sh: not found` counts,
  where the byte before the colon is a letter; the colon is what keeps a
  product's `Booking not found` an assertion. Every word ends with a word
  byte (a unit test pins it).
- **Node's prefix where Node's message starts** (D3's last part): a
  failure that holds `Command failed: ` at the start of its message or
  its text, right after `Error: `, a `'`, a `"`, a `: ` or a line break,
  reads "other" too, in the same place in the order, except right after
  another error's name (`AssertionError: `, `TypeError: `: `Error: `
  with a word byte before `Error`). These are the places a runner writes
  a Node error's message (Context), and the places a test's own helper
  puts it when it rethrows it inside a sentence of its own (`fixture step
  failed: Command failed: `) or after a header line (#374's review run
  3). Anywhere else it stays an assertion: inside a sentence with no
  colon before it (`Deploy Command failed: x`), after another error's
  name, after a backquote, a parenthesis or a colon with no space, without
  its colon or its space, in another case, or as `Command failed for` or
  execa's `Command failed with exit code`. A lower-case `error: ` and an
  upper-case `ERROR: ` are no error names Node writes, so `: ` counts
  after them. Another error's name with Node's message right after it
  comes from a test that built that error from the message
  (`assert.fail(e.message)` puts it at the start of the message, which
  counts); only a text without the message keeps it an assertion, and
  none was measured.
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

The same differences reach a test through a child process too, whose
words carry no code (Context), so each code also joins with the words
a C library or a shell writes for it (#374's review run 1, the
reviewer's remedy (a), chosen within decision 2 at STOP 1). Measured in
the three replica images by digest (node:22 and node:24 on Debian 12,
node:26 on Debian 13: glibc, dash, bash 5, GNU coreutils; the same words
in all three) and in Alpine 3.23 (musl, busybox) for each tree
difference of the first table, through `cat`, `ls`, `mkdir`, `rmdir`,
`ln`, `mv`, `cp`, `git`, `python3`, a script, a program, a redirect and
`cd`, by dash and by bash:

| Code | Words | Who writes them |
|---|---|---|
| `ENOENT` | `No such file` | glibc and musl (`No such file or directory`), dash for a script or a redirect it cannot open |
| | `no such file` | busybox for a redirect it cannot open |
| | `: not found` | dash and busybox for a program the tree lacks (`/bin/sh: 1: ./tool.sh: not found`) |
| | `command not found` | bash for a program on no `PATH` folder |
| | `Directory nonexistent` | dash for a redirect into a folder the tree lacks (also `ENOTDIR`) |
| | `nonexistent directory` | busybox, the same |
| | `can't cd to` | dash's `cd`, which gives no reason (also `ENOTDIR`, `ELOOP`), and busybox's |
| `ENOTDIR` | `Not a directory` | glibc, musl, bash |
| `EISDIR` | `Is a directory` | glibc, musl, dash and bash for a redirect onto a folder |
| `EEXIST` | `File exists` | glibc, musl, dash under `set -C` |
| | `cannot overwrite existing file` | bash under `set -C` |
| `ENOTEMPTY` | `Directory not empty` | glibc, musl |
| `ELOOP` | `Too many levels of symbolic links` | glibc |
| | `Symbolic link loop` | musl |
| `EACCES` | `Permission denied` | glibc, musl, dash and bash for a file without its exec bit, or a folder run |
| `EPERM` | `Operation not permitted` | musl's `ln` of a folder (glibc writes it for `link` too) |
| | `hard link not allowed for directory` | GNU `ln`, which refuses a folder before it calls `link` |

`No such file` holds glibc's longer form, so that form is no word of its
own. Matched as written: dash, bash, coreutils and both C libraries
write these words in English under the images' default locale (none
sets `LANG`). Words no measured program wrote for a tree difference
(Go's lower-case `permission denied`, a tool's own sentence such as
`tsc`'s `File '<path>' not found` or npm's `Missing script`) are not
here (D5).

A child's words reach the report only when Node captured them (Context,
#374's review run 2). When they do not, the report holds Node's prefix
and the command, so the prefix joins as well (the reviewer's remedy (a),
chosen by the operator at STOP 2 on the condition that it costs no
honest reproduction, D4):

| Prefix | Who writes it | Where a runner puts it |
|---|---|---|
| `Command failed: ` | Node's `execSync`, `execFileSync`, `exec` and `execFile` for a child that ended with a non-zero status or a signal | the start of the message attribute, after `Error: ` (vitest's text, `Caused by: Error: `, jest's `[Error: `, Node's `cause: Error: ` and `actual: Error: `), after `'` (vitest's `'Error: Command failed: …'` and `but got 'Command failed: …'`, Node's `assert.throws` input), after `"` (vitest's `Received:`, jest's `Error message:` and `Received message:`, Node's `Actual message:`), and after `: ` or a line break where a test's own helper rethrows it inside a sentence of its own (#374's review run 3), never right after another error's name (`AssertionError: `) |

The prefix says only that a child failed, not why, so it also reads
"other" for a child that fails for a reason the tree does not decide,
such as the product's own program ending non-zero (D5 item 6). It is
read in the places Node's message starts, not anywhere, so a sentence
of the product's that holds the words with no colon or line break right
before them reads as before.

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

The words of D3 (#374's review run 1), on the same 231 fixes: a fix was
flagged when a changed test file, read whole at the merge commit, holds
one of the seventeen words (as a whole word, as D2 reads it) or calls a
child process (`exec*`, `spawn*`, `fork`, `execa`, `$` templates), or
when its non-test diff adds or removes one of the words or a child
process call: 2 fixes, both Twenty, both read. One test file starts a
child through `execa` with `reject: false` and changed only its cleanup
(a `process.kill` that may meet `ESRCH`, a code of no rule); its base run
holds none of the words. The other is a product line `.exec(label)` of a
regular expression, no child. So 0 fixes would fail their reproduction
with one of the words: 0 of the hole's shape, 0 where the product reads
a path the fix adds, 0 where the words name a path the fix does not add,
and 0 false refusals of a word in a value or a name; derived by reading,
not run. The bare `not found` would have flagged 155 lines of test files
(`throw new Error('Document not found')`, `it('... is not found')`) and
48 of product diffs, which is why dash's form keeps its colon. A search
of the three repositories' default branches on GitHub for each word but
`: not found` (the search drops the colon) found one, `Permission
denied` in a Documenso documentation page, no code.

Node's prefix (#374's review run 2), on the same 231 fixes and their
509 test files that exist at the merge commit (the other 7 the fix
deletes): a fix was flagged when a changed test file, read whole at the
merge commit, holds `command failed` in any case or calls a child
process (`exec*`, `spawn*`, `fork`, `execa`, `child_process`, `$`
templates), or when its diff adds or removes `command failed` in any
case or, outside the tests, a child process call: 3 fixes, all read.
Twenty's fix above (`execa` with `reject: false`, which throws nothing),
its `.exec(label)` of a regular expression, and a Cal.diy comment that
names `` $` `` as a replacement pattern. No test file and no diff line
of the 231 holds `command failed` in any case. The method misses a child
started through a helper outside the test file or through the product,
so every test file of Twenty's CLI package in the corpus (22 files of 15
fixes) was read for how it starts the CLI: 13 through `runCliForTest`,
which calls the CLI's `runCli` in the test's own process (read at two
merge commits), the other 9 by calling product modules. The package's
product code (searched on the default branch) starts children with
`fork` and `spawn` (no prefix) or `execa` 5 (its own `Command failed with
exit code N: `, D5 item 7), never with Node's `exec*`. So 0 fixes would fail their reproduction with Node's prefix:
0 where a product's program fails through `execSync` and the like (the
reviewer's trade-off), 0 where a value or a name holds the prefix, and
0 of the hole's shape; derived by reading, not run. A search of the
three default branches on GitHub for `"Command failed"` found 9 files:
Twenty's command runners write `Command failed for N workspace(s)` and
log `Command failed` with no colon, a Twenty CLI message reads `The
proxy header command failed`, a Cal.diy script prints `the curl command
failed with`, and the rest are documentation or a test of those
runners; none is Node's prefix where D2 reads it. The `: ` and
line-break places of review run 3 change none of this: the same reading
of the 231 fixes, run again on that commit, finds no test file and no
diff line holding `command failed` in any case, so they cost 0 as well.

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
   any message, reads "other", and so does a word of D3 there
   (`expect(message).toBe("Permission denied")`). 0 such tests by
   reading in D4's corpus, for the codes and for the words.
3. **A refused connection stays an assertion** (D3). A reproduction that
   connects to a port nothing serves on the base reproduces there and
   needs a fix to make something serve it, which only the product's code
   can do in a gate pod.
4. **Another runner or version.** A runner that writes the code in
   another form (lower case, a number only) would read as before. The
   raw-form checks of D1 fail the pinned replicas' and fixtures' runs on
   any change of words; a new runner needs its shapes measured, as
   ADR-096 D4 item 5 asks.
5. **A child's own words.** A program that reports the missing file in
   a sentence of its own and no strerror (`tsc`'s `File '<path>' not
   found`, git's `pathspec '<path>' did not match any files`, npm's
   `Missing script`, Go's lower-case `no such file or directory` counts
   but its `permission denied` does not), a localized C library under a
   `LANG` the replica sets, or a child whose output the test compares
   without letting it through (`spawnSync(...).status`, an `exec` callback
   whose error the test does not pass on), stays an assertion: the same
   family as item 1, #375. A child whose error Node throws is read by its
   prefix (D3) whether or not its words reached the report, also when the
   test's own helper rethrows Node's message inside a sentence or after a
   header line of its own (the prefix then follows `: ` or a line break,
   D2); a helper that drops Node's message (`` `${cmd} exited with
   ${e.status}` ``) or a test that checks `e.status` stays an assertion,
   as the sentences above. The words of
   D3 are those the replica images' shells and core tools write; a new
   image or tool needs its words measured as D3's were.
6. **A reproduction that runs the product's own program to a failure.**
   A test that runs the product's CLI or script through `execSync` and
   the like and fails because it exits non-zero on the base reads
   "other" by Node's prefix, so the reproduction gate refuses it and a
   real fix of that program cannot pass the fix gate on it: a false
   refusal that fails closed (D4: 0 such reproductions in the corpus,
   Twenty's CLI tests run the CLI in the test's own process). Such a
   test that checks `spawnSync(...).status` or the output instead reads
   as an assertion (item 5).
7. **Another library's prefix.** execa writes `Command failed with exit
   code N: <command>` (and others their own), which D2 does not read, so
   a child run through execa whose words do not reach the error stays an
   assertion as Node's did before. Not measured in a pod; Twenty's CLI
   runs its children through execa 5 in its product code, with its own
   messages around them. Follow-up: #396. Closed by ADR-118, which reads
   execa's own sentences.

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
- Review run 1 (CONFIRMED): a missing fixture, script or exec bit met by
  a child process read as an assertion, so a fixture-only fix still
  passed. Fixed by D3's second table (commit 0316ec46, rebased on main),
  measured as D3 says; the 36 measured vitest, jest and Node reports
  read through the JUnit reader and the gate's map: every shell shape
  `Other`, the `not found` control `Assertion`. CI run 50573096115,
  `oci-acceptance` run 50573096165 and `pod-order` run 50573096143 (each
  first attempt red only on Docker Hub answering 502 and 504 at
  03:00Z, green on the rerun of the failed jobs), `replica-acceptance`
  run 50573096212 (its x86_64 jobs the same), all green on x86_64 and
  arm64:
  - Cal.diy (jsdom) and Documenso: the sixteen shell shapes at their
    status in D1's second table, with each child's line in the pod's
    report, next to the eighteen shapes of the first.
  - jest and Node fixtures: `shell-not-to-throw` and
    `shell-does-not-throw` `Errored`, with GNU `cat`'s line.
- Hand mutants of the words, each killed by the unit tests: the words
  not read, each of the seventeen dropped (17 mutants), the boundary
  before checked for every word, for none, the words in the message
  only, in the text only (22 mutants; the last survived its first run,
  and `shell_word_reads_message_and_text` was added for it).
- Review run 2 (CONFIRMED): a child whose standard error was inherited,
  ignored or merged into an unencoded `stdout`, thrown or inside
  `.not.toThrow()`, left only `Command failed: <command>`, read as an
  assertion, so a fixture-only fix still passed. Fixed by D3's prefix,
  after D4's check of its cost on the corpus came out 0 (the operator's
  condition at STOP 2). Measured as Context says; the new unit tests
  failed 4 of 4 on the commit before the rule (the three controls of
  `child_failed_controls` passed there as pins, its last assertion, a
  value that starts with the prefix, failed).
- Hand mutants of the prefix, each killed by the unit tests: the prefix
  not read, read in the message only, in the text only, the text's start
  dropped, read anywhere, each of the three anchors dropped, `Error`'s
  boundary dropped, the boundary required before every anchor, the
  prefix without its space, without its colon, `Error:` without its
  space, the rule read only under vitest's `Error` (14 mutants).
- Review run 2 fix push, commit 4d79cfc6 (rebased on main), CI run
  50615260454, `oci-acceptance` run 50615260430, `replica-acceptance` run
  50615260479, `pod-order` run 50615260446 and `floor` run 50615260428,
  all green on x86_64 and arm64 at their first attempt:
  - Cal.diy (jsdom) and Documenso: the eight child shapes at their status
    in D1's third table, each `Errored` one holding Node's prefix and no
    code or word of D3 in its report, next to the thirty-four shapes of
    the first two tables.
  - jest and Node fixtures: `child-not-to-throw` and
    `child-does-not-throw` `Errored`, their raw reports holding Node's
    prefix and no code or word of D3.
- Review run 3 (CONFIRMED, the last run): a test's own helper that
  rethrows Node's message inside a sentence of its own put the prefix
  after `: ` or a line break, read as an assertion, so a fixture-only
  fix still passed. Fixed by the two places in D2, the reviewer's
  checked remedy, with another error's name kept out. Measured as
  Context says; the new unit tests (`child_failed_inside_a_sentence_is_no_assertion`
  and the new rows of `child_failed_prefix_is_anchored`) failed on the
  commit before the rule, and every other unit test of the crate passed
  there and after it. D4's reading run again on the corpus: 0.
- Hand mutants of the two places, each killed by the unit tests: `: `
  dropped, the line break dropped, the other-name guard dropped, the
  guard without its word byte, with the word byte negated, with the byte
  read one place off (6 mutants).

## Consequences

- A reproduction that fails on a Node file-system error of D3, thrown or
  caught by a matcher or an `assert`, under vitest, jest or Node's
  runner, or on a child process that writes D3's words for one or whose
  error Node throws with its prefix, fails the reproduction gate as
  `Errored`, and a fix that only adds, removes or replaces the file it
  reads, or that only adds a script or its exec bit, no longer passes the
  fix gate: `reproduction_test` is `Unknown`. What stays open is D5 items
  1 and 5 (#375) and 7.
- A reproduction that runs the product's own program through `execSync`
  to a non-zero exit is refused (D5 item 6).
- A reproduction that reads a file the base has and fails an assertion
  still reproduces (control C2).
- A refused connection is row 10 as before.
- The scratch pods of both vitest replicas run forty-six more files,
  the jest and Node fixtures five and four, and `replica::documenso`
  runs the fixture gates G3, R3 and C2.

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
- **A child's error as a known limit only** (the reviewer's remedy (b)
  for #374's review run 1). It leaves the hole open for the commonest
  shapes of a fixture read by a test (`cat`, a script, its exec bit),
  while the words cost 0 by D4.
- **The words only after `Command failed:`**, Node's prefix for a
  child's error. It would refuse fewer product messages that hold a word,
  but it misses a child's standard error that a matcher compares
  (`expect(spawnSync(...).stderr.toString()).toBe("")`), and D4 counts
  those product messages as 0. D3 reads the prefix on its own instead.
- **The child's error as a known limit** (the reviewer's remedy (b) for
  #374's review run 2): name the inherited, ignored and merged forms in
  D5 and pin one. It leaves open the ordinary way a test runs a build or
  generator script (`stdio: "inherit"`), while the prefix costs 0 by D4.
- **The prefix anywhere, or after any byte that is no word byte.** Also
  refuses a product's sentence that holds the words after a space
  (`Deploy Command failed: x`), which no runner writes for Node's error.
  D2's places cover every measured form, the helper's sentence of review
  run 3 included; both would cost 0 on D4's corpus as well, so the choice
  rests on the product sentences outside it.
- **The helper's sentence as a known limit** (the reviewer's other
  remedy for #374's review run 3): name the wrapped form in D5 item 5.
  It leaves open the ordinary rethrow with context, which an agent may
  write in good faith, while `: ` and the line break cost 0 by D4.
- **Words matched without case.** It would add Go's lower-case forms but
  turns HTTP's `Not Found`-style product text into candidates for every
  word; no measured program of the replica images needs it.

## Accept when

Both legs of `replica-acceptance` (Cal.diy and Documenso) and
`oci-acceptance` are green on the fix commit: every shape gives the
status of D1's tables with its word (the child shapes with Node's prefix
and no code or word of D3), the jest and Node fixtures' shapes are
`Errored`, G3 fails the fix gate with `reproduction_test` `Unknown`,
R3 is `Errored`, and C2 reproduces.
