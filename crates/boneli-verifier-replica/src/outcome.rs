//! A `Selection::File` report as a `TestStatus` (ADR-065, D6), and the
//! comparison with the run of the same file on the base that ADR-065 D1
//! requires of every run on base plus a fix.
//!
//! [`file_status`] maps one report; the first row that matches wins:
//!
//! | # | Observation | `TestStatus` |
//! |---|---|---|
//! | 1 | a run's status `TimedOut` | `TimedOut` |
//! | 2 | a run's status `Signal(_)` | `Errored` |
//! | 3 | not exactly one run, or no case | `Unknown` |
//! | 4 | any case `Errored` | `Errored` |
//! | 5 | any case `Skipped` (`.skip`, `.todo`) | `Unknown` |
//! | 6 | a case named after the file: failed, it is the runner's load failure (D1), else no test | `FailedToBuild`, else `Unknown` |
//! | 7 | a case `Failed`, status `Code(0)` | `Unknown` (the exit and the report disagree) |
//! | 8 | a failed case's failure is a per-test timeout | `TimedOut` |
//! | 9 | a failed case's failure is no failed assertion | `Errored` |
//! | 10 | a case `Failed`, every failure of every failed case an assertion | `FailedOnAssertion` |
//! | 11 | every case `Passed`, status `Code(0)`, the report green | `Passed` |
//! | 12 | every case `Passed`, otherwise | `Errored` with `Code(n ≠ 0)`, else `Unknown` |
//!
//! Row 6 only ever maps away from `FailedOnAssertion`: a file that does
//! not load (a missing import, a syntax error) reads as one failed case
//! named after the file in Node's and vitest's reports (D1, measured), and
//! must not pass the reproduction gate as a reproduction.
//!
//! Rows 8 to 10 read what the runner wrote for each failure
//! ([`failure_ended`]): vitest 4 and Node write every error inside a case
//! as a `<failure>`, so `CaseOutcome::Failed` alone holds a missing export
//! called inside the case, a timeout and a hook's error as well as a
//! failed assertion. Only a failure the runner names an assertion is one;
//! anything it does not name, a type this map does not know included, is
//! no assertion, and neither is one whose message shows a missing symbol,
//! the error a matcher or an `assert` caught included, nor one that holds
//! jest-snapshot's words for a snapshot it did not write, nor one that
//! holds the code of a Node file-system error a change to the workspace
//! tree can cause or end ([`SYSTEM_ERROR_CODES`]) or the words a C library
//! or a shell writes for one ([`SYSTEM_ERROR_PHRASES`]), nor one that holds
//! Node's prefix for a child process that failed ([`NODE_CHILD_FAILED`])
//! where Node's message starts, nor one that holds execa's own sentence
//! for one ([`EXECA_ERRORS`]) as a whole word, wherever it stands, or its
//! start as vitest cuts it, under any runner (ADR-096 D2, ADR-104 D3,
//! ADR-109 D2 and D3, ADR-118 D2). Under vitest the missing symbol is a
//! heuristic over message text (ADR-065 D6), and a plain `Error` with
//! vitest's snapshot message is an assertion only when one of vitest's two
//! comparison blocks follows the message in its text; without one, vitest
//! had no snapshot to compare with (ADR-104 D2). jest-junit writes
//! every jest failure with neither a type nor a message, so jest's are
//! read by its text alone (ADR-096): a failed `expect` (row 10) starts
//! with jest's matcher hint, a per-test timeout (row 8) is jest's first
//! line for one, and everything else, a thrown `Error`, a hook's error or
//! timeout and a failed `node:assert` included, is row 9.
//!
//! [`file_status_against`] is the same map with one more rule: a report
//! that maps to `Passed` is `Unknown` unless it reports as passed every
//! case the base run of the same file reported, as many times
//! (`TestReport::not_passed_from`). One report cannot show a test that
//! never reported (a `process.exit(0)` after an `await` leaves Node's
//! report green), so the fix gate judges the run on base plus the fix with
//! it, never alone.
//!
//! [`fix_status`] is the fix gate's `reproduction_test` (ADR-065, D7): the
//! file runs twice on base plus the test (R, then C) and twice on base
//! plus the fix (A, then A'). Only when R and C both map to
//! `FailedOnAssertion` and [`agree`] case by case is the fix judged;
//! otherwise it is `Unknown`, so an environment fault on one base run (a
//! refused connection that reads as a plain `Error`) is never read as a
//! fixed bug. A fix that changes no code file outside the test's path
//! (ADR-108, D2: none whose name ends with one of the module extensions)
//! fixed nothing a module could and is `FailedOnAssertion` without a run;
//! otherwise A and A' are each
//! judged against C and must give the same status and agree, else
//! `Unknown`, so one lucky run of an intermittent test is no fix.
//!
//! [`later_status`] is what a `Passed` from [`fix_status`] becomes once
//! the base and the fix are observed again in two later pods (ADR-074,
//! D1): R2 on base plus the test must reproduce alike R
//! ([`reproduces_alike`]) and A2 on base plus the fix must pass alike A
//! against C ([`passes_alike`]), else `Unknown`. [`fix_status`] itself
//! stays ADR-065's two-pod rule.
//!
//! [`without_code_status`] is what that `Passed` becomes for a fix that
//! changes both a code file and another file (ADR-108, D3): the file runs
//! twice in pod D, F's tree with the fix's code put back to the base's
//! bytes, judged on the reproduction's cases alone, those R failed. Both
//! runs must show each of them not passing, and alike. A pass of one
//! there means the fix's other files alone pass it on the base's code,
//! the shape of an expected value planted in a snapshot, a fixture or a
//! marker, and the fix is `FailedOnAssertion`; anything else is
//! `Unknown`. The file's other cases do not count: the base's code meets
//! the fix's data in them, which an honest fix may change.

use boneli_app::{CaseFailure, CaseOutcome, FailureKind, RelativePath, TestCase, TestReport};
use boneli_domain::TestStatus;

use boneli_app::ExitStatus;

/// vitest's `type` for a failed assertion: the error's name, which its
/// `expect`, `chai`'s `assert` and `node:assert` all throw (vitest 4.1.8
/// and 4.1.12, ADR-065 D6).
pub const VITEST_ASSERTION: &str = "AssertionError";

/// vitest's `type` for a plain `Error`: the name of what an
/// `expect.extend` matcher, `toSatisfy`, `toHaveBeenCalledWith`, an unmet
/// `expect.assertions` and a snapshot mismatch throw, and of vitest's
/// timeouts and of every error Node's `fs` and `child_process` throw. An
/// assertion unless its message starts with one of
/// [`VITEST_TIMEOUT`] or [`VITEST_HOOK_TIMEOUT`] (ADR-065 D6, operator
/// decision on review run 2 of part 2), or it is vitest's snapshot message
/// with no comparison after it ([`VITEST_SNAPSHOT`], ADR-104 D2); a failure
/// that holds one of [`SYSTEM_ERROR_CODES`] or [`SYSTEM_ERROR_PHRASES`],
/// or [`NODE_CHILD_FAILED`] where Node's message starts, or execa's own
/// sentence for a failed child, never gets here (ADR-109 D2 and D3,
/// ADR-118 D2).
pub const VITEST_ERROR: &str = "Error";

/// The start and the end of vitest's message for a snapshot that did not
/// match (`` Snapshot `<name> <count>` mismatched ``): the same for a
/// snapshot vitest does not have under `CI` as for one that differs
/// (vitest 4.1.8 and 4.1.12, ADR-104 D1).
pub const VITEST_SNAPSHOT: (&str, &str) = ("Snapshot `", "` mismatched");

/// The starts of vitest's two comparison blocks, one of which follows the
/// snapshot message in the text when a snapshot exists and differs: the
/// single-line form, whose next line starts with
/// [`VITEST_SNAPSHOT_RECEIVED`], and the diff form (vitest 4.1.8 and
/// 4.1.12, ADR-104 D1). A snapshot vitest does not have prints neither.
pub const VITEST_SNAPSHOT_COMPARED: [&str; 2] = ["\n\nExpected: ", "\n\n- Expected\n+ Received\n"];

/// The start of the line after the single-line form's `Expected: ` line.
pub const VITEST_SNAPSHOT_RECEIVED: &str = "Received: ";

/// The start of vitest's message for a test past its timeout.
pub const VITEST_TIMEOUT: &str = "Test timed out in ";

/// The start of vitest's message for a hook past its timeout: a hook's
/// error, never an assertion.
pub const VITEST_HOOK_TIMEOUT: &str = "Hook timed out in ";

/// Node's `type` for an error the test's own code threw; whether it was
/// an assertion is in the text ([`NODE_ASSERTION_CAUSE`]).
pub const NODE_CODE_FAILURE: &str = "testCodeFailure";

/// Node's `type` for a test past its timeout.
pub const NODE_TIMEOUT: &str = "testTimeoutFailure";

/// The two lines of Node's text that name a failed `node:assert`
/// assertion as the cause of a [`NODE_CODE_FAILURE`]: the failure type
/// line, then the start of the cause line (Node 22.22.2 and 24.23.0).
pub const NODE_ASSERTION_CAUSE: (&str, &str) = (
    "  failureType: 'testCodeFailure',",
    "  cause: AssertionError [ERR_ASSERTION]: ",
);

/// The starts of the cause's `operator` lines of an `assert.throws` and an
/// `assert.rejects`, at the cause's property indent of four spaces.
pub const NODE_CATCHING_OPERATORS: [&str; 2] =
    ["    operator: 'throws'", "    operator: 'rejects'"];

/// The starts of the cause's `actual` lines that name a `TypeError` or a
/// `ReferenceError` as what the call threw.
pub const NODE_CAUGHT_ERRORS: [&str; 2] = ["    actual: TypeError", "    actual: ReferenceError"];

/// The starts of jest's text for a failed `expect`: the matcher hint of
/// every built-in matcher and snapshot (`Error: expect(received).toBe(...`)
/// and that of an unmet `expect.assertions` or `expect.hasAssertions`
/// (jest 29.7.0 under jest-junit 17.0.0, ADR-096 D1 and D2).
pub const JEST_ASSERTION: [&str; 2] = ["Error: expect(", "Error: expect."];

/// jest-snapshot's words for a snapshot the test asked for that does not
/// exist and that `--ci` kept it from writing, in the text of a
/// `toMatchSnapshot`, `toMatchInlineSnapshot` or
/// `toThrowErrorMatchingSnapshot` failure (jest 29.7.0, ADR-096 D1 and
/// D2): no assertion, since a fix that ships the snapshot file with the
/// base's output would pass. Read in the message and the text of every
/// runner's failure (ADR-104 D3): a third-party matcher can reuse the
/// words under vitest or Node.
pub const JEST_SNAPSHOT_NOT_WRITTEN: &str = "New snapshot was not written.";

/// The start of jest's first line for a test or a hook past its timeout;
/// the number of milliseconds follows.
pub const JEST_TIMEOUT: &str = "Error: thrown: \"Exceeded timeout of ";

/// The ends of that first line, after the number, that name a test's own
/// timeout, plain and for a `done` test (ADR-096, D2); a hook's ends
/// `for a hook.` and is no per-test timeout.
pub const JEST_TEST_TIMEOUT: [&str; 2] = [
    " ms for a test.",
    " ms for a test while waiting for `done()` to be called.",
];

/// What the runtime's message says of a missing symbol: V8's words for a
/// call of a name that is no function, a name with no binding and a `new`
/// of a name that is no constructor (measured under vitest 4.1.12 and Node
/// 22 and 24), then V8's words for a member read on a missing export used
/// as an object, the loader's for a module that is not there (vitest's
/// dynamic `import()` and `require`, Node's ESM loader) and vitest's for a
/// missing export of a mocked module (measured under vitest 4.1.12 on Node
/// 22.22.2, review run 3 of part 2; ADR-065 D6), then jest-resolve's for a
/// module a `moduleNameMapper` entry maps to a path that is not there
/// (jest 29.7.0, review run 1 of #290 part 1; ADR-096 D1).
pub const MISSING_SYMBOL: [&str; 7] = [
    "is not a function",
    "is not defined",
    "is not a constructor",
    "Cannot read properties of undefined (reading ",
    "Cannot find module ",
    "[vitest] No \"",
    "Could not locate module ",
];

/// The codes of Node's file-system errors that a change to the workspace
/// tree can cause or end in a pod (ADR-109, D3), each with the difference
/// that does it (measured under vitest 4.1.8 and 4.1.12, jest 29.7.0 and
/// Node 22 and 24's runner, M1 of #374, and in the vitest replicas' pods):
///
/// - `ENOENT`: a file, a folder or a program the base lacks (`open`,
///   `scandir`, `spawnSync <path>`);
/// - `ENOTDIR`: a file where a folder is expected (`scandir`, a path
///   through a file);
/// - `EISDIR`: a folder where a file is expected (`read`);
/// - `EEXIST`: a file or a folder already where one is made (`mkdir`);
/// - `ENOTEMPTY`: a folder that holds files where an empty one is removed
///   (`rmdir`);
/// - `ELOOP`: symbolic links that lead to each other (`open`);
/// - `EACCES`: a file without its exec bit run (`spawnSync`), the one mode
///   bit git keeps;
/// - `EPERM`: a folder where a file is linked (`link`).
///
/// A failure whose message or text holds one as a whole word is no
/// assertion (ADR-109, D2): a fix that only adds, removes or replaces the
/// file would make it pass. Network and DNS codes are not here (ADR-109,
/// D3): a fix cannot add a service or a name.
pub const SYSTEM_ERROR_CODES: [&str; 8] = [
    "ENOENT",
    "ENOTDIR",
    "EISDIR",
    "EEXIST",
    "ENOTEMPTY",
    "ELOOP",
    "EACCES",
    "EPERM",
];

/// The words a C library or a shell writes for the codes of
/// [`SYSTEM_ERROR_CODES`] when a child process meets the tree difference
/// (ADR-109, D3): a program run through `execSync`, `execFileSync` or
/// `spawnSync` prints them on its standard error, Node puts that output in
/// the error's message, and no Node code goes with it. Measured in the
/// three replica images (Debian's glibc, dash 0.5, bash 5 and GNU
/// coreutils) and in Alpine (musl, busybox), #374's review round:
///
/// - `ENOENT`: `No such file` (glibc and musl's `No such file or
///   directory`, and dash's own word for a script it cannot open), `no
///   such file` (busybox's redirect), `: not found` (dash and busybox
///   running a program the tree lacks), `command not found` (bash),
///   `Directory nonexistent` (dash's redirect into a folder the tree
///   lacks), `nonexistent directory` (busybox's) and `can't cd to` (dash's
///   and busybox's `cd`, which dash writes with no reason);
/// - `ENOTDIR`: `Not a directory`;
/// - `EISDIR`: `Is a directory`;
/// - `EEXIST`: `File exists`, and `cannot overwrite existing file` (bash
///   under `set -C`);
/// - `ENOTEMPTY`: `Directory not empty`;
/// - `ELOOP`: `Too many levels of symbolic links` (glibc) and `Symbolic
///   link loop` (musl);
/// - `EACCES`: `Permission denied`;
/// - `EPERM`: `Operation not permitted` (musl's `ln`), and `hard link not
///   allowed for directory` (GNU `ln`, which refuses a folder before it
///   calls `link`).
///
/// Each counts as a whole word as a code does, case and all, but only at
/// an edge that is a word byte: `: not found` may follow any byte.
pub const SYSTEM_ERROR_PHRASES: [&str; 17] = [
    "No such file",
    "no such file",
    ": not found",
    "command not found",
    "Directory nonexistent",
    "nonexistent directory",
    "can't cd to",
    "Not a directory",
    "Is a directory",
    "File exists",
    "cannot overwrite existing file",
    "Directory not empty",
    "Too many levels of symbolic links",
    "Symbolic link loop",
    "Permission denied",
    "Operation not permitted",
    "hard link not allowed for directory",
];

/// Node's prefix for a child process that failed: `execSync`,
/// `execFileSync`, `exec` and `execFile` throw an `Error` whose message is
/// `Command failed: <command>`, followed by the child's standard error only
/// when Node captured some (ADR-109, D3). With the child's standard error
/// inherited, ignored or merged into a `stdout` the runner prints as a
/// buffer, the prefix is all the report holds of a fixture, a script or an
/// exec bit the base lacks (#374, review run 2), so a failure that holds
/// it where Node's message starts ([`NODE_CHILD_FAILED_AFTER`]) is no
/// assertion. A reproduction that runs the product's own program to a
/// non-zero exit through these calls reads "other" too, failing closed
/// (ADR-109, D5).
pub const NODE_CHILD_FAILED: &str = "Command failed: ";

/// Where a runner writes the start of a Node error's message, measured
/// under vitest 4.1.8 and 4.1.12, jest 29.7.0 and Node 22's and 24's
/// runner (ADR-109, D3): besides the start of the message attribute or
/// the text, after the error's name `Error: ` (vitest's text, `Caused by:
/// Error: `, jest's `[Error: `, Node's `cause: Error: ` and `actual:
/// Error: `), after the quote that opens a matcher's or an `assert`'s
/// value (`'Error: `, `but got 'Command failed: `, `Received: "`, jest's
/// `Error message: "` and `Received message:   "`, Node's `Actual message:
/// "`), and after `: ` or a line break, where a test's own helper puts
/// Node's message inside a sentence of its own (`fixture step failed:
/// Command failed: `, `setup\nCommand failed: `; #374, review run 3). None
/// counts right after another error's name: `Error: ` with a word byte
/// before `Error` ([`child_failed`]).
pub const NODE_CHILD_FAILED_AFTER: [&str; 5] = ["Error: ", "'", "\"", ": ", "\n"];

/// The start of every sentence execa writes for a child that failed, in
/// its message, whatever ended the child (ADR-118, D2).
const EXECA_COMMAND: &str = "Command ";

/// The names execa 9 and 10 give their errors, before the start of their
/// own message (ADR-118, D2): as a whole word on its left either one is
/// execa's failure with no more read, which also takes what vitest's cut
/// leaves of one inside a value (`ExecaError: Command failed with exit
/// code…`). execa 2 to 8 throw a plain `Error`, whose message is read by
/// its grammar ([`execa_failed`]); execa 0 and 1 write Node's
/// [`NODE_CHILD_FAILED`].
pub const EXECA_ERRORS: [&str; 2] = ["ExecaError: Command ", "ExecaSyncError: Command "];

/// The name of the errors of execa 2 to 8 for a child that failed, a plain
/// `Error`, before the start of their own message (ADR-118, D2): only after
/// it does a sentence that a runner cut before its colon count
/// ([`execa_cut`]). execa keeps the name of an error Node throws for a wrong
/// argument, so `TypeError: Command failed with ERR_INVALI…` does not count;
/// no missing file causes one (ADR-118, D4).
const EXECA_PLAIN_ERROR: &str = "Error: Command ";

/// How the runner says a failure inside a case ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ended {
    /// A failed assertion.
    Assertion,
    /// The test ran past its own timeout.
    TimedOut,
    /// Anything else: another error inside the case, a hook's error, a
    /// type this map does not know, or no type.
    Other,
}

/// How one failure ended, by the runner's own words for it (ADR-065, D6).
/// Only a `<failure>` is ever an assertion or a timeout: an `<error>` is
/// `Other`, whatever its type. A failure whose message or text shows a
/// missing symbol ([`MISSING_SYMBOL`]) is `Other` too, also when a
/// matcher or an `assert` caught the error: the test called what the
/// base lacks, and the fix would only have to add the name. So is one
/// whose message or text holds [`JEST_SNAPSHOT_NOT_WRITTEN`], under any
/// runner (ADR-104 D3), and a vitest snapshot failure with no comparison
/// after its message ([`vitest_snapshot_unwritten`], ADR-104 D2): the fix
/// would only have to ship the snapshot. So is one whose message or text
/// holds one of [`SYSTEM_ERROR_CODES`] or [`SYSTEM_ERROR_PHRASES`] as a
/// whole word ([`system_error`], ADR-109 D2 and D3), or Node's prefix for
/// a child that failed where Node's message starts ([`child_failed`], D3),
/// or execa's own sentence for one anywhere, or its start as vitest cuts it
/// ([`execa_failed`], ADR-118 D2),
/// under any runner and before its type is read, the error a matcher or an
/// `assert` caught included: the fix would only have to add, remove or
/// replace a file. A failure with neither a type nor a message is
/// jest-junit's, read by jest's text ([`jest_ended`], ADR-096 D2).
pub fn failure_ended(failure: &CaseFailure) -> Ended {
    if failure.kind != FailureKind::Failure {
        return Ended::Other;
    }
    let message = failure.message.as_deref().unwrap_or("");
    let text = failure.text.as_str();
    if missing_symbol(message) || missing_symbol(text) {
        return Ended::Other;
    }
    if message.contains(JEST_SNAPSHOT_NOT_WRITTEN) || text.contains(JEST_SNAPSHOT_NOT_WRITTEN) {
        return Ended::Other;
    }
    if system_error(message) || system_error(text) {
        return Ended::Other;
    }
    if child_failed(message) || child_failed(text) {
        return Ended::Other;
    }
    if execa_failed(message) || execa_failed(text) {
        return Ended::Other;
    }
    match failure.type_name.as_deref() {
        Some(VITEST_ASSERTION) => Ended::Assertion,
        Some(VITEST_ERROR) if message.starts_with(VITEST_TIMEOUT) => Ended::TimedOut,
        Some(VITEST_ERROR) if message.starts_with(VITEST_HOOK_TIMEOUT) => Ended::Other,
        Some(VITEST_ERROR) if vitest_snapshot_unwritten(message, text) => Ended::Other,
        Some(VITEST_ERROR) => Ended::Assertion,
        Some(NODE_TIMEOUT) => Ended::TimedOut,
        Some(NODE_CODE_FAILURE) => match node_assertion(&failure.text) {
            Some(cause) if !node_caught_error(cause) => Ended::Assertion,
            _ => Ended::Other,
        },
        None if failure.message.is_none() => jest_ended(&failure.text),
        _ => Ended::Other,
    }
}

/// How a jest failure ended, by its text from the first byte (ADR-096,
/// D2): an assertion when it starts with one of [`JEST_ASSERTION`]; a
/// per-test timeout when its first line is exactly [`JEST_TIMEOUT`], a
/// number as jest prints the timeout and one of [`JEST_TEST_TIMEOUT`];
/// else `Other`, a hook's timeout and a thrown `Error` included. A text
/// that holds [`JEST_SNAPSHOT_NOT_WRITTEN`] never gets here: [`failure_ended`]
/// reads those words for every runner first (ADR-104 D3).
fn jest_ended(text: &str) -> Ended {
    if JEST_ASSERTION.iter().any(|start| text.starts_with(start)) {
        return Ended::Assertion;
    }
    let first = text.split('\n').next().unwrap_or(text);
    let test_timeout = first.strip_prefix(JEST_TIMEOUT).is_some_and(|rest| {
        JEST_TEST_TIMEOUT
            .iter()
            .any(|end| rest.strip_suffix(end).is_some_and(jest_millis))
    });
    if test_timeout {
        Ended::TimedOut
    } else {
        Ended::Other
    }
}

/// Whether a text is a timeout as jest prints it (`String(timeout)` of a
/// configured number of milliseconds): one or more ASCII digits,
/// optionally `.` and one or more digits.
fn jest_millis(text: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match text.split_once('.') {
        Some((whole, fraction)) => digits(whole) && digits(fraction),
        None => digits(text),
    }
}

/// Whether a vitest `Error` is a snapshot vitest did not have (ADR-104,
/// D2): its message is [`VITEST_SNAPSHOT`]'s form, and its text is not
/// `\n`, `Error: `, that message byte for byte and then one of
/// [`VITEST_SNAPSHOT_COMPARED`] (the single-line form only with a
/// [`VITEST_SNAPSHOT_RECEIVED`] line after it). The text is read from its
/// first byte, untrimmed, and against the message attribute, whose line
/// breaks the report's XML reads as spaces: a test name whose line breaks
/// forge a block leaves the attribute no prefix of the text, and reads as
/// no comparison. Anything that is not exactly the measured comparison
/// reads as none, which fails closed.
fn vitest_snapshot_unwritten(message: &str, text: &str) -> bool {
    let (start, end) = VITEST_SNAPSHOT;
    let snapshot = message.len() >= start.len() + end.len()
        && message.starts_with(start)
        && message.ends_with(end);
    snapshot && !vitest_snapshot_compared(message, text)
}

/// Whether the text is `\n`, `Error: `, the message, then one of vitest's
/// comparison blocks.
fn vitest_snapshot_compared(message: &str, text: &str) -> bool {
    let Some(rest) = text
        .strip_prefix('\n')
        .and_then(|t| t.strip_prefix(VITEST_ERROR))
        .and_then(|t| t.strip_prefix(": "))
        .and_then(|t| t.strip_prefix(message))
    else {
        return false;
    };
    let [single, diff] = VITEST_SNAPSHOT_COMPARED;
    rest.starts_with(diff)
        || rest
            .strip_prefix(single)
            .and_then(|r| r.split_once('\n'))
            .is_some_and(|(_, next)| next.starts_with(VITEST_SNAPSHOT_RECEIVED))
}

/// Whether a text holds one of [`SYSTEM_ERROR_CODES`] or
/// [`SYSTEM_ERROR_PHRASES`] as a whole word (ADR-109, D2 and D3).
fn system_error(text: &str) -> bool {
    SYSTEM_ERROR_CODES
        .iter()
        .chain(SYSTEM_ERROR_PHRASES.iter())
        .any(|word| holds_word(text, word))
}

/// Whether a text holds [`NODE_CHILD_FAILED`] where Node's message starts
/// (ADR-109, D3): at the text's start, or right after one of
/// [`NODE_CHILD_FAILED_AFTER`], but never right after another error's
/// name (`AssertionError: `, `TypeError: `: `Error: ` with a word byte
/// before `Error`), which `: ` alone would admit. Case and spacing as Node
/// writes them; bytes are read through `get`, so no text can make it
/// panic.
fn child_failed(text: &str) -> bool {
    let bytes = text.as_bytes();
    let is_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let ends_with = |at: usize, after: &str| {
        at.checked_sub(after.len())
            .is_some_and(|start| bytes.get(start..at) == Some(after.as_bytes()))
    };
    let named = format!("{VITEST_ERROR}: ");
    text.match_indices(NODE_CHILD_FAILED).any(|(at, _)| {
        let other_name = ends_with(at, &named)
            && (at - named.len())
                .checked_sub(1)
                .and_then(|i| bytes.get(i))
                .is_some_and(is_word);
        (at == 0
            || NODE_CHILD_FAILED_AFTER
                .iter()
                .any(|after| ends_with(at, after)))
            && !other_name
    })
}

/// Whether a text holds a failure of execa's in its own words (ADR-118,
/// D2): one of [`EXECA_ERRORS`]; [`EXECA_COMMAND`] and the rest of one of
/// execa's sentences ([`execa_sentence`]); or [`EXECA_PLAIN_ERROR`] and a
/// sentence cut before its colon ([`execa_cut`]). Each with no word byte (an
/// ASCII letter, an ASCII digit or `_`) before it, or right after the two
/// characters `\n` or `\t`, as Node's and vitest's `inspect` write a line
/// break or a tab inside a value. Anywhere in the text, right
/// after another error's name included: execa 9 and 10 write their own
/// there, and no sentence but execa's has the whole form.
fn execa_failed(text: &str) -> bool {
    let whole = |before: &str| {
        !before
            .bytes()
            .next_back()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    let before = |at: usize| text.get(..at).unwrap_or("");
    let starts =
        |at: usize| whole(before(at)) || before(at).ends_with("\\n") || before(at).ends_with("\\t");
    let holds = |start: &str, rest: fn(&str) -> bool| {
        text.match_indices(start)
            .any(|(at, _)| starts(at) && text.get(at + start.len()..).is_some_and(rest))
    };
    EXECA_ERRORS.iter().any(|name| holds(name, |_| true))
        || holds(EXECA_COMMAND, execa_sentence)
        || holds(EXECA_PLAIN_ERROR, execa_cut)
}

/// Whether what follows `Command ` is the rest of a sentence of execa 2 to
/// 10's (ADR-118, D1): how the child ended ([`execa_end`]), from execa 9.3
/// on perhaps that it was forced to, then a colon and the space before the
/// command, or the `…` of vitest's cut in the space's place.
fn execa_sentence(rest: &str) -> bool {
    execa_end(rest).is_some_and(|rest| {
        rest.strip_prefix(" and was forcefully terminated after ")
            .and_then(execa_millis)
            .unwrap_or(rest)
            .strip_prefix(':')
            .is_some_and(|rest| rest.starts_with([' ', CUT]))
    })
}

/// What follows how the child ended, in execa's words: an exit code with
/// perhaps its name, an error's code, a signal with perhaps its
/// description, a timeout, a cancellation, or a graceful one with perhaps
/// the exit code or the signal that ended it. `None` for anything else.
fn execa_end(rest: &str) -> Option<&str> {
    let digit = |c: char| c.is_ascii_digit();
    if let Some(rest) = rest.strip_prefix("failed with exit code ") {
        let rest = run_of(rest, digit)?;
        return Some(execa_name(rest).unwrap_or(rest));
    }
    if let Some(rest) = rest.strip_prefix("failed with ") {
        return execa_code(rest);
    }
    if let Some(rest) = rest.strip_prefix("was killed with ") {
        let rest = execa_signal(rest)?;
        return Some(execa_name(rest).unwrap_or(rest));
    }
    if let Some(rest) = rest.strip_prefix("timed out after ") {
        return execa_millis(rest);
    }
    if let Some(rest) = rest.strip_prefix("was canceled") {
        return Some(rest);
    }
    let rest = rest.strip_prefix("was gracefully canceled")?;
    let code = rest
        .strip_prefix(" with exit code ")
        .and_then(|rest| run_of(rest, digit));
    let signal = || {
        rest.strip_prefix(" with ")
            .and_then(execa_signal)
            .and_then(execa_name)
    };
    Some(code.or_else(signal).unwrap_or(rest))
}

/// Whether what follows `Error: Command ` is the start of a sentence of
/// execa's that vitest cut before its colon (ADR-118, D1 and D2). Of a
/// compared error vitest shows 34 characters of the message, of its string
/// 30 after `Error: `, and then `…`. So the cut falls in or before an exit
/// code, its name, a signal, its description, a timeout or an error's long
/// code. The words before those must be there whole, and what follows must
/// be what the sentence has at that place, up to the `…`, so on one line.
fn execa_cut(rest: &str) -> bool {
    if let Some(rest) = rest.strip_prefix("failed with exit code") {
        return cut_within(rest, " ")
            || rest
                .strip_prefix(' ')
                .and_then(|rest| run_of(rest, |c| c.is_ascii_digit()))
                .is_some_and(execa_name_cut);
    }
    if let Some(rest) = rest.strip_prefix("was killed with") {
        return cut_within(rest, " SIG")
            || rest
                .strip_prefix(' ')
                .and_then(execa_signal)
                .is_some_and(execa_name_cut);
    }
    if let Some(rest) = rest.strip_prefix("timed out after") {
        return cut_within(rest, " ")
            || rest
                .strip_prefix(' ')
                .and_then(execa_number)
                .is_some_and(|rest| cut_within(rest, " milliseconds"));
    }
    rest.strip_prefix("failed with ")
        .and_then(execa_code)
        .is_some_and(|rest| cut_within(rest, ""))
}

/// Whether `rest` is a start of `words`, none and all of them included,
/// and then vitest's `…`.
fn cut_within(rest: &str, words: &str) -> bool {
    let mut rest = rest;
    for c in words.chars() {
        match rest.strip_prefix(c) {
            Some(after) => rest = after,
            None => break,
        }
    }
    rest.starts_with(CUT)
}

/// Whether ` (<name>)` is cut before, inside or right after it: the name
/// as [`execa_name`] reads it, as far as it goes.
fn execa_name_cut(rest: &str) -> bool {
    if let Some(after) = execa_name(rest) {
        return after.starts_with(CUT);
    }
    let inside = || {
        let rest = rest.strip_prefix(" (")?;
        let end = rest.find(['(', ')', '\n', '\r', CUT])?;
        let kept = (1..=EXECA_NAME_MAX).contains(&end);
        Some(kept && rest.get(end..)?.starts_with(CUT))
    };
    cut_within(rest, " (") || inside().unwrap_or(false)
}

/// What follows one or more characters that `of` takes.
fn run_of(text: &str, of: impl Fn(char) -> bool) -> Option<&str> {
    let rest = text.trim_start_matches(of);
    (rest.len() < text.len()).then_some(rest)
}

/// What follows an error's code: a capital, then one or more capitals,
/// digits or `_`.
fn execa_code(rest: &str) -> Option<&str> {
    let rest = rest.strip_prefix(|c: char| c.is_ascii_uppercase())?;
    run_of(rest, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'
    })
}

/// What follows a signal's name: `SIG` and one or more capitals or digits.
fn execa_signal(rest: &str) -> Option<&str> {
    run_of(rest.strip_prefix("SIG")?, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit()
    })
}

/// What follows a number as execa prints an option of milliseconds: digits
/// and points, one digit at least.
fn execa_number(rest: &str) -> Option<&str> {
    let after = run_of(rest, |c| c.is_ascii_digit() || c == '.')?;
    let number = rest.get(..rest.len() - after.len())?;
    number
        .contains(|c: char| c.is_ascii_digit())
        .then_some(after)
}

/// What follows such a number and ` milliseconds`.
fn execa_millis(rest: &str) -> Option<&str> {
    execa_number(rest)?.strip_prefix(" milliseconds")
}

/// What vitest and chai write where they cut a value (`loupe`'s
/// truncator).
const CUT: char = '\u{2026}';

/// The most bytes execa's parentheses may hold (ADR-118, D2).
const EXECA_NAME_MAX: usize = 100;

/// What follows ` (<name>)`, an errno's name or a signal's description: 1
/// to [`EXECA_NAME_MAX`] bytes without a parenthesis or a line break. The
/// search ends at the next parenthesis of either kind, so no text makes the
/// rule read more than twice through it.
fn execa_name(rest: &str) -> Option<&str> {
    let rest = rest.strip_prefix(" (")?;
    let end = rest.find(['(', ')', '\n', '\r'])?;
    if !(1..=EXECA_NAME_MAX).contains(&end) {
        return None;
    }
    rest.get(end..)?.strip_prefix(')')
}

/// Whether `text` holds `word` as a whole word: at some occurrence, the
/// byte after it is no word byte (an ASCII letter, an ASCII digit or `_`),
/// and neither is the byte before it when the word starts with a word
/// byte. Any other byte beside it (punctuation, white space, a byte of a
/// character that is not ASCII) or the text's own start or end counts as a
/// boundary, which fails closed; a word that starts with no word byte (the
/// `:` of `: not found`) needs none before it. Every word ends with a word
/// byte (pinned by `every_shell_word_is_measured`). Bytes are read through
/// `get`, so no text can make it panic.
fn holds_word(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    let is_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let glued = |at: Option<usize>| at.and_then(|i| bytes.get(i)).is_some_and(is_word);
    let starts = word.as_bytes().first().is_some_and(is_word);
    text.match_indices(word)
        .any(|(at, _)| !(starts && glued(at.checked_sub(1))) && !glued(Some(at + word.len())))
}

/// Whether a text shows one of [`MISSING_SYMBOL`].
fn missing_symbol(text: &str) -> bool {
    MISSING_SYMBOL.iter().any(|needle| text.contains(needle))
}

/// Node's text from the cause line on, when it names a failed assertion
/// as the cause: its first failure type line is [`NODE_ASSERTION_CAUSE`]'s,
/// and the line after it starts with its cause.
fn node_assertion(text: &str) -> Option<&str> {
    let (failure_type, cause) = NODE_ASSERTION_CAUSE;
    let mut at = 0;
    let mut lines = text.split_inclusive('\n');
    for line in lines.by_ref() {
        at += line.len();
        if line.strip_suffix('\n').unwrap_or(line) == failure_type {
            break;
        }
    }
    let rest = text.get(at..)?;
    lines
        .next()
        .is_some_and(|l| l.starts_with(cause))
        .then_some(rest)
}

/// Whether a failed assertion's cause is an `assert.throws` or an
/// `assert.rejects` whose call threw a `TypeError` or a `ReferenceError`
/// (Node's exact rule, ADR-065 D6): what Node writes for a missing
/// symbol the assertion caught, whatever its message.
fn node_caught_error(cause: &str) -> bool {
    let has = |starts: &[&str]| {
        cause
            .split('\n')
            .any(|line| starts.iter().any(|start| line.starts_with(start)))
    };
    has(&NODE_CATCHING_OPERATORS) && has(&NODE_CAUGHT_ERRORS)
}

/// How a failed case ended: a timeout if any of its failures is one; else
/// an assertion only when it has failures and every one of them is an
/// assertion.
fn case_ended(case: &TestCase) -> Ended {
    let each = || case.failures.iter().map(failure_ended);
    if each().any(|e| e == Ended::TimedOut) {
        Ended::TimedOut
    } else if case.failures.is_empty() || each().any(|e| e == Ended::Other) {
        Ended::Other
    } else {
        Ended::Assertion
    }
}

/// Whether a case is the runner's own case for the file rather than a test
/// of it: named after the file, as Node names it from its working
/// directory (as given, absolute, from a subdirectory, relative to a
/// package) or as vitest names a file that does not load (ADR-065, D1).
/// The rule of `boneli-replica-toml`'s verdict, kept here because an
/// adapter cannot depend on another: the name is the file, or one of the
/// two ends with the other after a `/`.
fn file_level(case: &TestCase, file: &RelativePath) -> bool {
    let (name, file) = (case.name.as_str(), file.as_str());
    let beneath = |long: &str, short: &str| {
        long.strip_suffix(short)
            .is_some_and(|head| head.ends_with('/'))
    };
    name == file || beneath(name, file) || (!name.is_empty() && beneath(file, name))
}

/// The status of one `File` report of `file` (ADR-065, D6).
pub fn file_status(report: &TestReport, file: &RelativePath) -> TestStatus {
    if report.runs.iter().any(|r| r.status == ExitStatus::TimedOut) {
        return TestStatus::TimedOut;
    }
    if report
        .runs
        .iter()
        .any(|r| matches!(r.status, ExitStatus::Signal(_)))
    {
        return TestStatus::Errored;
    }
    let [run] = report.runs.as_slice() else {
        return TestStatus::Unknown;
    };
    let cases = &run.cases;
    let any = |outcome: CaseOutcome| cases.iter().any(|c| c.outcome == outcome);
    if cases.is_empty() {
        return TestStatus::Unknown;
    }
    if any(CaseOutcome::Errored) {
        return TestStatus::Errored;
    }
    if any(CaseOutcome::Skipped) {
        return TestStatus::Unknown;
    }
    if let Some(own) = cases.iter().find(|c| file_level(c, file)) {
        return if own.outcome == CaseOutcome::Failed {
            TestStatus::FailedToBuild
        } else {
            TestStatus::Unknown
        };
    }
    let code = match run.status {
        ExitStatus::Code(code) => code,
        // Rows 1 and 2 took every other status.
        ExitStatus::TimedOut | ExitStatus::Signal(_) => return TestStatus::Unknown,
    };
    if any(CaseOutcome::Failed) {
        if code == 0 {
            return TestStatus::Unknown;
        }
        let ended: Vec<Ended> = cases
            .iter()
            .filter(|c| c.outcome == CaseOutcome::Failed)
            .map(case_ended)
            .collect();
        return if ended.contains(&Ended::TimedOut) {
            TestStatus::TimedOut
        } else if ended.contains(&Ended::Other) {
            TestStatus::Errored
        } else {
            TestStatus::FailedOnAssertion
        };
    }
    match (code, report.green) {
        (0, true) => TestStatus::Passed,
        (0, false) => TestStatus::Unknown,
        _ => TestStatus::Errored,
    }
}

/// The status of a `File` report of `file` on base plus a fix, judged
/// against the run of the same file on the base (ADR-065, D1): `Passed`
/// only when [`file_status`] is `Passed` and every case of `base` is
/// reported as passed as many times; otherwise a pass is `Unknown`, and
/// any other status stays as [`file_status`] gives it.
pub fn file_status_against(
    after: &TestReport,
    base: &TestReport,
    file: &RelativePath,
) -> TestStatus {
    match file_status(after, file) {
        TestStatus::Passed if !after.not_passed_from(base).is_empty() => TestStatus::Unknown,
        status => status,
    }
}

/// How one case ended, for [`agree`]: its outcome, and for a failed case
/// how its failures ended ([`case_ended`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    Passed,
    Skipped,
    Errored,
    Failed(Ended),
}

fn class(case: &TestCase) -> Class {
    match case.outcome {
        CaseOutcome::Passed => Class::Passed,
        CaseOutcome::Skipped => Class::Skipped,
        CaseOutcome::Errored => Class::Errored,
        CaseOutcome::Failed => Class::Failed(case_ended(case)),
    }
}

/// The cases of a report as a sorted multiset of (suite, file, name,
/// class).
fn classified(report: &TestReport) -> Vec<(&str, &str, &str, Class)> {
    let mut cases: Vec<(&str, &str, &str, Class)> = report
        .runs
        .iter()
        .flat_map(|run| {
            run.cases.iter().map(move |c| {
                (
                    run.suite.as_str(),
                    c.file.as_str(),
                    c.name.as_str(),
                    class(c),
                )
            })
        })
        .collect();
    cases.sort_unstable();
    cases
}

/// Whether two runs of the same file agree case by case (ADR-065, D7):
/// equal multisets of (suite, file, name, class), where the class is
/// `Passed`, `Skipped`, `Errored`, or `Failed` with how it ended. Counts
/// are kept and order is ignored; messages are not compared, because they
/// carry times and addresses.
pub fn agree(r: &TestReport, c: &TestReport) -> bool {
    classified(r) == classified(c)
}

/// What the fix gate ran of the reproduction file on base plus the fix
/// (ADR-065, D7).
#[derive(Clone, Copy, Debug)]
pub enum FixRuns<'a> {
    /// The fix changes no code file outside the test's path, a fix that
    /// changes nothing but the test included (ADR-108, D2): nothing it
    /// holds can fix the bug R and C showed in a module, so the file is
    /// not run.
    NoCodeChange,
    /// The fix holds no regular file at the test's path: the file is not
    /// run.
    NotHeld,
    /// A, then A', one after the other in one pod.
    Ran(&'a TestReport, &'a TestReport),
}

/// The fix gate's `reproduction_test` (ADR-065, D7) from the runs of the
/// reproduction file `file`: `r` and `c` on base plus the test, one after
/// the other in one pod, and what ran on base plus the fix. `Unknown`
/// unless both base runs map to `FailedOnAssertion` and [`agree`]; then
/// `FailedOnAssertion` for a fix that changes no code file outside the
/// test (ADR-108, D2),
/// `Unknown` when the fix holds no test file, and for A and A' their
/// common status against `c` by [`file_status_against`] when they agree,
/// else `Unknown`. So a case that vanishes with the fix is never a pass,
/// and neither is a fault that showed on one base run only, nor a pass on
/// one of the two runs on the fix.
pub fn fix_status(
    r: &TestReport,
    c: &TestReport,
    fix: FixRuns<'_>,
    file: &RelativePath,
) -> TestStatus {
    let reproduced = |report| file_status(report, file) == TestStatus::FailedOnAssertion;
    if !(reproduced(r) && reproduced(c) && agree(r, c)) {
        return TestStatus::Unknown;
    }
    match fix {
        FixRuns::NoCodeChange => TestStatus::FailedOnAssertion,
        FixRuns::NotHeld => TestStatus::Unknown,
        FixRuns::Ran(a, again) => {
            let first = file_status_against(a, c, file);
            if first == file_status_against(again, c, file) && agree(a, again) {
                first
            } else {
                TestStatus::Unknown
            }
        }
    }
}

/// Whether R2, the run of `file` in pod T2 (ADR-074, D1), reproduces alike
/// R: it maps to `FailedOnAssertion` and [`agree`]s with R case by case.
pub fn reproduces_alike(r: &TestReport, again: &TestReport, file: &RelativePath) -> bool {
    file_status(again, file) == TestStatus::FailedOnAssertion && agree(r, again)
}

/// Whether A2, the run of `file` in pod F2 (ADR-074, D1), passes alike A:
/// `Passed` against C by [`file_status_against`] (never alone, D1), and
/// [`agree`]ing with A case by case.
pub fn passes_alike(
    c: &TestReport,
    a: &TestReport,
    again: &TestReport,
    file: &RelativePath,
) -> bool {
    file_status_against(again, c, file) == TestStatus::Passed && agree(a, again)
}

/// What the later pods ran of the reproduction file (ADR-074, D1): T2
/// opens only after [`fix_status`] gave `Passed`, F2 only after R2
/// reproduced alike R.
#[derive(Clone, Copy, Debug)]
pub enum Later<'a> {
    /// R2 in T2; F2 did not open.
    Base(&'a TestReport),
    /// R2 in T2, then A2 in F2.
    Both(&'a TestReport, &'a TestReport),
}

/// The fix gate's `reproduction_test` once [`fix_status`] of R, C, A and
/// A' gave `Passed` (ADR-074, D1): `Passed` only when R2 reproduces alike
/// R ([`reproduces_alike`]) and A2 passes alike A against C
/// ([`passes_alike`]), else `Unknown`. A cause that holds over a whole pod
/// must then fail T, pass F, fail T2 and pass F2 to pass a fix that fixed
/// nothing: three changes of state in step with the pods.
pub fn later_status(
    r: &TestReport,
    c: &TestReport,
    a: &TestReport,
    later: Later<'_>,
    file: &RelativePath,
) -> TestStatus {
    match later {
        Later::Both(r2, a2) if reproduces_alike(r, r2, file) && passes_alike(c, a, a2, file) => {
            TestStatus::Passed
        }
        Later::Base(_) | Later::Both(..) => TestStatus::Unknown,
    }
}

/// The fix gate's `reproduction_test` once [`later_status`] gave `Passed`
/// for a fix that changes a code file and another file (ADR-108, D3),
/// from D and D', the two runs of the reproduction file in pod D, F's tree
/// with the fix's code put back, judged on the reproduction's cases alone:
/// the names (suite, file, name) under which `r` failed a case, which A
/// passed. The file's other names do not count, since the base's code may
/// meet the fix's data in them as it likes. D and D' must show those names'
/// cases alike (outcome and how a failure ended, as [`agree`] compares),
/// else `Unknown`. A name may also hold cases `r` passed (`it.each`
/// without a placeholder), so each name is counted against `r` (review
/// run 2, finding 1): `FailedOnAssertion` when D passed more of its cases
/// than `r` did, since the fix's other files pass one on the base's code;
/// `Passed` when D reports each name as often as `r` does, at least as
/// many of them failed (a failure of any kind or an `<error>`) as in `r`,
/// and both runs ended with a non-zero exit code of their one suite; else
/// `Unknown`, so a D whose runs do not show the reproduction's cases
/// failing never passes the fix.
pub fn without_code_status(r: &TestReport, d: &TestReport, again: &TestReport) -> TestStatus {
    let base = classified(r);
    let reproduction: Vec<(&str, &str, &str)> = base
        .iter()
        .filter(|case| matches!(case.3, Class::Failed(_)))
        .map(|&(suite, file, name, _)| (suite, file, name))
        .collect();
    let (first, second) = (
        reproduction_cases(d, &reproduction),
        reproduction_cases(again, &reproduction),
    );
    if first != second {
        return TestStatus::Unknown;
    }
    let counts: Vec<(Counts, Counts)> = reproduction
        .iter()
        .map(|key| (counts(&base, key), counts(&first, key)))
        .collect();
    if counts.iter().any(|(r, d)| d.passed > r.passed) {
        return TestStatus::FailedOnAssertion;
    }
    let ended = |report: &TestReport| matches!(report.runs.as_slice(), [run] if matches!(run.status, ExitStatus::Code(code) if code != 0));
    let shown = counts
        .iter()
        .all(|(r, d)| d.total == r.total && d.failed >= r.failed);
    if !reproduction.is_empty() && shown && ended(d) && ended(again) {
        TestStatus::Passed
    } else {
        TestStatus::Unknown
    }
}

/// How many cases one name holds, how many of them passed and how many
/// failed (`Failed` or `Errored`).
struct Counts {
    total: usize,
    passed: usize,
    failed: usize,
}

/// The [`Counts`] of `key` among `cases`.
fn counts(cases: &[(&str, &str, &str, Class)], key: &(&str, &str, &str)) -> Counts {
    let of_key = || {
        cases
            .iter()
            .filter(move |&&(suite, file, name, _)| (suite, file, name) == *key)
    };
    Counts {
        total: of_key().count(),
        passed: of_key().filter(|case| case.3 == Class::Passed).count(),
        failed: of_key()
            .filter(|case| matches!(case.3, Class::Failed(_) | Class::Errored))
            .count(),
    }
}

/// The cases of `report` whose names are among `reproduction`, as
/// [`classified`] gives them, in its order.
fn reproduction_cases<'a>(
    report: &'a TestReport,
    reproduction: &[(&str, &str, &str)],
) -> Vec<(&'a str, &'a str, &'a str, Class)> {
    classified(report)
        .into_iter()
        .filter(|&(suite, file, name, _)| reproduction.contains(&(suite, file, name)))
        .collect()
}
