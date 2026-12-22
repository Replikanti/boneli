//! The execa failure shapes (#396, ADR-118): one test file per execa
//! version whose cases run a child through that copy of execa and fail,
//! thrown inside the case or caught by a matcher or an `assert`, with the
//! child's standard error inherited, so execa's own sentence (`Command
//! failed with exit code 1: <command>` and its other forms) is all the
//! failure holds. Every case of a report is judged by the gate's own rule
//! for one failure (`outcome::failure_ended`) and its raw form is pinned,
//! so an execa or a runner that changes its words fails the run instead of
//! passing quietly (ADR-096, D1's rule).
//!
//! [`vitest_file`] runs in the scratch pod of a vitest replica, once per
//! copy the replica names ([`super::driver::Checks::execa`]); [`jest_file`]
//! holds the same rows for the jest fixture, whose lockfile resolves execa
//! 5.1.1, and [`node_file`] the `node:assert` ones for Node's own runner in
//! the same pod.
//!
//! Controls that stay assertions: a compared `exitCode` after `reject:
//! false`, which holds no word of execa's, and two sentences of a
//! product's that are near execa's form (ADR-118, D4).

use boneli_app::{CaseOutcome, TestCase};
use boneli_verifier_replica::outcome::{
    Ended, NODE_CHILD_FAILED, SYSTEM_ERROR_CODES, SYSTEM_ERROR_PHRASES, failure_ended,
};

use super::redact::Out;

/// The test runner a file is written for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Runner {
    Vitest,
    Jest,
    Node,
}

/// One case of a shape file.
pub(super) struct Row {
    /// The test's name, unique in its file.
    pub name: &'static str,
    /// The test's body, inside an `async` function after the file's
    /// helpers.
    pub body: &'static str,
    /// How the gate's rule must read its failure.
    pub ended: Ended,
    /// The words the raw failure must hold, one of them.
    pub holds: &'static [&'static str],
    /// Whether the failure must hold no code or word of ADR-109 and no
    /// Node prefix. Some of these read "other" without ADR-118 all the
    /// same, by their type or for want of a matcher's words (`thrown` but
    /// under vitest with execa 3 to 8, jest's `node:assert` rows).
    pub alone: bool,
}

/// What execa writes for `cat` of the fixture no folder holds.
const CAT: &[&str] = &["Command failed with exit code 1: cat boneli-absent.txt"];

/// A failure that must read "other" and hold no code or word of ADR-109.
const fn refused(name: &'static str, body: &'static str, holds: &'static [&'static str]) -> Row {
    Row {
        name,
        body,
        ended: Ended::Other,
        holds,
        alone: true,
    }
}

/// A failure ADR-109's words read "other" already.
const fn worded(name: &'static str, body: &'static str, holds: &'static [&'static str]) -> Row {
    Row {
        alone: false,
        ..refused(name, body, holds)
    }
}

/// A failure that stays an assertion.
const fn kept(name: &'static str, body: &'static str, holds: &'static [&'static str]) -> Row {
    Row {
        ended: Ended::Assertion,
        ..refused(name, body, holds)
    }
}

/// The twenty-four rows vitest and jest share. Twenty-one must read
/// `Other`: thrown, with the child's standard error inherited and captured;
/// caught by `.not.toThrow()`, `toThrow`, `.resolves`, `.rejects.toThrow`,
/// `assert.doesNotThrow` and `assert.rejects`; compared as the error, as
/// its string and inside a value of three lines; rethrown after ` - `, in
/// parentheses and by an error class of the test's own; the result object
/// of `reject: false`, which vitest prints with its message; and a shell's
/// 127, a killed, a timed out and a canceled child and a missing tool,
/// each awaited by `.resolves`. Three stay `Assertion`: the `exitCode`
/// alone, and the two sentences. Under jest the result object stays one
/// too ([`rows`]). vitest runs three more ([`VITEST_ROWS`]).
const MATCHER_ROWS: [Row; 24] = [
    refused("thrown", "await p();", CAT),
    worded(
        "thrown, standard error captured",
        "await run(\"cat\", [\"boneli-absent.txt\"], { cwd: here });",
        &["cat: boneli-absent.txt: No such file or directory"],
    ),
    refused("not.toThrow", "expect(s).not.toThrow();", CAT),
    refused("toThrow", "expect(s).toThrow(\"Invalid\");", CAT),
    refused("resolves", "await expect(p()).resolves.toBe(\"2\");", CAT),
    refused(
        "rejects.toThrow",
        "await expect(p()).rejects.toThrow(\"Invalid\");",
        CAT,
    ),
    refused("assert.doesNotThrow", "assert.doesNotThrow(s);", CAT),
    refused(
        "assert.rejects",
        "await assert.rejects(p(), /Invalid/);",
        CAT,
    ),
    refused(
        "the error is undefined",
        "expect(await caught()).toBeUndefined();",
        CAT,
    ),
    refused(
        "the error as a string",
        "expect(String(await caught())).toBe(\"2\");",
        CAT,
    ),
    refused(
        "the message in a value of three lines",
        "expect(`a\\n${(await caught()).message}\\nb`).toBe(\"a\\n2\\nb\");",
        CAT,
    ),
    refused(
        "rethrown after a dash",
        "expect(() => rethrow((m) => new Error(`fixture step failed - ${m}`))).not.toThrow();",
        CAT,
    ),
    refused(
        "rethrown in parentheses",
        "expect(() => rethrow((m) => new Error(`fixture step failed (${m})`))).not.toThrow();",
        CAT,
    ),
    refused(
        "rethrown by a class of its own",
        "expect(() => rethrow((m) => new StepError(m))).not.toThrow();",
        CAT,
    ),
    refused(
        "the result object of reject: false",
        "expect(await kept()).toMatchObject({ exitCode: 0 });",
        // vitest cuts the message of what it compares at 40 characters.
        &[
            "Error: Command failed with exit code 1: c\u{2026}",
            "ExecaError: Command failed with exit code\u{2026}",
        ],
    ),
    refused(
        "a missing tool through the shell",
        "await expect(run(\"./boneli-absent-tool\", [], { ...inherit, shell: true }))\
         .resolves.toBe(\"2\");",
        &["Command failed with exit code 127: ./boneli-absent-tool"],
    ),
    refused(
        "a killed child",
        "await expect(run(\"sh\", [\"-c\", KILLED], inherit)).resolves.toBe(\"2\");",
        &["Command was killed with SIGKILL (Forced termination): sh -c "],
    ),
    refused(
        "a child past its timeout",
        "await expect(run(\"sh\", [\"-c\", WAITS], { ...inherit, timeout: 300 }))\
         .resolves.toBe(\"2\");",
        // execa 5 names the signal it sent when the child ends of it
        // before its own timer is read.
        &[
            "Command timed out after 300 milliseconds: sh -c ",
            "Command was killed with SIGTERM (Termination): sh -c ",
        ],
    ),
    refused(
        "a canceled child",
        "await expect(canceled()).resolves.toBe(\"2\");",
        &["Command was canceled: sh -c "],
    ),
    worded(
        "a missing tool",
        "await expect(run(\"./boneli-absent-tool\", [], inherit)).resolves.toBe(\"2\");",
        &["Command failed with ENOENT: ./boneli-absent-tool"],
    ),
    refused(
        "assert.doesNotReject",
        "await assert.doesNotReject(p());",
        CAT,
    ),
    kept(
        "the exit code alone",
        "expect((await kept()).exitCode).toBe(0);",
        &["expected 1 to be +0", "Received: 1"],
    ),
    kept(
        "a sentence with a full stop",
        "expect(\"The header command failed with exit code 3.\").toBe(\"y\");",
        &["The header command failed with exit code 3."],
    ),
    kept(
        "a sentence with a count",
        "expect(\"Command failed for 2 workspace(s)\").toBe(\"y\");",
        &["Command failed for 2 workspace(s)"],
    ),
];

/// The twenty rows of Node's runner, `node:assert` alone. Sixteen must
/// read `Other`; four stay `Assertion`: a truth check that prints no
/// error (ADR-118, D4), the `exitCode` alone, and the two sentences.
const NODE_ROWS: [Row; 20] = [
    refused("thrown", "await p();", CAT),
    worded(
        "thrown, standard error captured",
        "await run(\"cat\", [\"boneli-absent.txt\"], { cwd: here });",
        &["cat: boneli-absent.txt: No such file or directory"],
    ),
    refused("assert.doesNotThrow", "assert.doesNotThrow(s);", CAT),
    refused(
        "assert.doesNotReject",
        "await assert.doesNotReject(p());",
        CAT,
    ),
    refused(
        "assert.rejects",
        "await assert.rejects(p(), /Invalid/);",
        CAT,
    ),
    refused("assert.ifError", "assert.ifError(await caught());", CAT),
    refused(
        "the error is undefined",
        "assert.strictEqual(await caught(), undefined);",
        CAT,
    ),
    refused(
        "the error as a string",
        "assert.strictEqual(String(await caught()), \"2\");",
        CAT,
    ),
    refused(
        "the message in a value of three lines",
        "assert.strictEqual(`a\\n${(await caught()).message}\\nb`, \"a\\n2\\nb\");",
        // Node writes the value with its line breaks escaped.
        &["'a\\nCommand failed with exit code 1: cat boneli-absent.txt\\nb'"],
    ),
    refused(
        "rethrown after a dash",
        "assert.doesNotThrow(() => rethrow((m) => new Error(`fixture step failed - ${m}`)));",
        CAT,
    ),
    refused(
        "rethrown by a class of its own",
        "assert.doesNotThrow(() => rethrow((m) => new StepError(m)));",
        CAT,
    ),
    refused(
        "a missing tool through the shell",
        "await assert.doesNotReject(run(\"./boneli-absent-tool\", [], { ...inherit, shell: true \
         }));",
        &["Command failed with exit code 127: ./boneli-absent-tool"],
    ),
    refused(
        "a killed child",
        "await assert.doesNotReject(run(\"sh\", [\"-c\", KILLED], inherit));",
        &["Command was killed with SIGKILL (Forced termination): sh -c "],
    ),
    refused(
        "a child past its timeout",
        "await assert.doesNotReject(run(\"sh\", [\"-c\", WAITS], { ...inherit, timeout: 300 }));",
        &[
            "Command timed out after 300 milliseconds: sh -c ",
            "Command was killed with SIGTERM (Termination): sh -c ",
        ],
    ),
    refused(
        "a canceled child",
        "await assert.doesNotReject(canceled());",
        &["Command was canceled: sh -c "],
    ),
    worded(
        "a missing tool",
        "await assert.doesNotReject(run(\"./boneli-absent-tool\", [], inherit));",
        &["Command failed with ENOENT: ./boneli-absent-tool"],
    ),
    kept(
        "no error is there",
        "assert.ok(!(await caught()));",
        &["The expression evaluated to a falsy value:"],
    ),
    kept(
        "the exit code alone",
        "assert.strictEqual((await kept()).exitCode, 0);",
        &["1 !== 0"],
    ),
    kept(
        "a sentence with a full stop",
        "assert.strictEqual(\"The header command failed with exit code 3.\", \"y\");",
        &["The header command failed with exit code 3."],
    ),
    kept(
        "a sentence with a count",
        "assert.strictEqual(\"Command failed for 2 workspace(s)\", \"y\");",
        &["Command failed for 2 workspace(s)"],
    ),
];

/// The three rows vitest alone runs (#428's review run 1), whose only copy
/// of a plain `Error`'s sentence vitest cuts before the colon: the result
/// object of `reject: false` of a child past its timeout and of a killed
/// one, whose diff prints the compared property alone, and the error's
/// string under chai's `include`, which prints no diff. jest's result
/// object holds no word of execa's whatever ended the child
/// ([`JEST_RESULT_OBJECT`]), and its `expect` has no `include`.
const VITEST_ROWS: [Row; 3] = [
    refused(
        "the result object of a child past its timeout",
        "expect(await run(\"sh\", [\"-c\", WAITS], { ...inherit, timeout: 300, reject: false }))\
         .toMatchObject({ exitCode: 0 });",
        &[
            "expected Error: Command timed out after 300 millis\u{2026}",
            "expected Error: Command was killed with SIGTERM (T\u{2026}",
            "expected ExecaError: Command timed out after 300 m\u{2026}",
        ],
    ),
    refused(
        "the result object of a killed child",
        "expect(await run(\"sh\", [\"-c\", KILLED], { ...inherit, reject: false }))\
         .toMatchObject({ exitCode: 0 });",
        &[
            "expected Error: Command was killed with SIGKILL (F\u{2026}",
            "expected ExecaError: Command was killed with SIGKI\u{2026}",
        ],
    ),
    refused(
        "the error as a string under include",
        "expect(String(await caught())).to.include(\"ok\");",
        &[
            "expected 'Error: Command failed with exit code \u{2026}'",
            "expected 'ExecaError: Command failed with exit \u{2026}'",
        ],
    ),
];

/// jest's row of the result object: its diff prints the compared
/// properties alone and no word of execa's, so it stays an assertion
/// (ADR-118, D4), as the `exitCode` alone does.
const JEST_RESULT_OBJECT: Row = kept(
    "the result object of reject: false",
    "expect(await kept()).toMatchObject({ exitCode: 0 });",
    &["\"exitCode\": 1"],
);

/// The rows of `runner`, in the order of its file.
pub(super) fn rows(runner: Runner) -> Vec<&'static Row> {
    match runner {
        Runner::Vitest => MATCHER_ROWS.iter().chain(&VITEST_ROWS).collect(),
        Runner::Jest => MATCHER_ROWS
            .iter()
            .map(|row| {
                if row.name == JEST_RESULT_OBJECT.name {
                    &JEST_RESULT_OBJECT
                } else {
                    row
                }
            })
            .collect(),
        Runner::Node => NODE_ROWS.iter().collect(),
    }
}

/// The helpers every file declares after its imports, `run` and `sync`
/// being the copy's asynchronous and synchronous calls: the child whose
/// fixture the base lacks (`p`, `s`), its error, its result without
/// `reject`, its message rethrown, and a child canceled as its version
/// cancels (`.cancel()` up to execa 8, `cancelSignal` from 9).
const HELPERS: &str = "const inherit = { cwd: here, stdio: \"inherit\" };\n\
const WAITS = \"until [ -f boneli-absent.txt ]; do sleep 0.05; done\";\n\
const KILLED = \"cat boneli-absent.txt || kill -KILL $$\";\n\
const p = () => run(\"cat\", [\"boneli-absent.txt\"], inherit);\n\
const s = () => sync(\"cat\", [\"boneli-absent.txt\"], inherit);\n\
const kept = () => run(\"cat\", [\"boneli-absent.txt\"], { ...inherit, reject: false });\n\
const caught = async () => {\n  try {\n    await p();\n  } catch (e) {\n    return e;\n  }\n};\n\
const rethrow = (as) => {\n  try {\n    s();\n  } catch (e) {\n    throw as(e.message);\n  }\n};\n\
class StepError extends Error {\n  constructor(message) {\n    super(message);\n    this.name = \
\"StepError\";\n  }\n}\n\
const canceled = () => {\n  const stop = new AbortController();\n  \
const old = Number(VERSION.split(\".\")[0]) < 9;\n  \
const child = run(\"sh\", [\"-c\", WAITS], old ? inherit : { ...inherit, cancelSignal: stop.signal \
});\n  setTimeout(() => (old ? child.cancel() : stop.abort()), 200);\n  return child;\n};\n";

/// The tests of `rows`, one per row.
fn tests(rows: &[&Row]) -> String {
    rows.iter()
        .map(|row| {
            format!(
                "\ntest(\"{}\", async () => {{\n  {}\n}});\n",
                row.name, row.body
            )
        })
        .collect()
}

/// The file of vitest's rows for the copy of execa at `dir` from the
/// workspace root, loaded by its own path: a replica holds more than one
/// version and a bare name reaches only one. In Node's environment
/// whatever the suite's is: jsdom's `AbortController` is no signal of
/// Node's. Plain JavaScript, which a `.ts` file may be.
pub(super) fn vitest_file(dir: &str, version: &str) -> String {
    format!(
        "// @vitest-environment node\n\
         // @ts-nocheck\n\
         import {{ expect, test }} from \"vitest\";\n\
         import assert from \"node:assert\";\n\
         import {{ dirname }} from \"node:path\";\n\
         import {{ fileURLToPath }} from \"node:url\";\n\n\
         const VERSION = \"{version}\";\n\
         const copy = \"file:///workspace/{dir}/index.js\";\n\
         const loaded = await import(/* @vite-ignore */ copy);\n\
         const run = loaded.execa ?? loaded.default;\n\
         const sync = loaded.execaSync ?? loaded.default.sync;\n\
         const here = dirname(fileURLToPath(import.meta.url));\n{HELPERS}{}",
        tests(&rows(Runner::Vitest))
    )
}

/// The file of jest's rows, on the execa the fixture's lockfile resolves.
pub(super) fn jest_file() -> String {
    format!(
        "const assert = require(\"node:assert\");\n\
         const run = require(\"execa\");\n\
         const {{ version: VERSION }} = require(\"execa/package.json\");\n\n\
         const sync = run.sync;\n\
         const here = __dirname;\n{HELPERS}{}",
        tests(&rows(Runner::Jest))
    )
}

/// The file of Node's rows, on the same execa.
pub(super) fn node_file() -> String {
    format!(
        "import test from \"node:test\";\n\
         import assert from \"node:assert\";\n\
         import {{ createRequire }} from \"node:module\";\n\
         import {{ dirname }} from \"node:path\";\n\
         import {{ fileURLToPath }} from \"node:url\";\n\
         import run from \"execa\";\n\n\
         const {{ version: VERSION }} = \
         createRequire(import.meta.url)(\"execa/package.json\");\n\
         const sync = run.sync;\n\
         const here = dirname(fileURLToPath(import.meta.url));\n{HELPERS}{}",
        tests(&rows(Runner::Node))
    )
}

/// What is wrong with the cases of the report of `runner`'s file, printed
/// case by case under `label` with how the gate's rule reads each, and
/// returned, so the caller fails only after every file ran. Each row must
/// be one failed case with one failure, read as the row says, holding its
/// words; an `alone` one must hold nothing else the gate refuses.
pub(super) fn judge(out: &Out, label: &str, runner: Runner, cases: &[&TestCase]) -> Vec<String> {
    let rows = rows(runner);
    let mut wrong = Vec::new();
    if cases.len() != rows.len() {
        wrong.push(format!(
            "{label}: {} cases, want {}",
            cases.len(),
            rows.len()
        ));
    }
    for row in rows {
        let what = format!("{label}, {:?}", row.name);
        // jest-junit writes a top-level case with one space before it.
        let found: Vec<&&TestCase> = cases.iter().filter(|c| c.name.trim() == row.name).collect();
        let failure = match found.as_slice() {
            [case] if case.outcome == CaseOutcome::Failed => match case.failures.as_slice() {
                [failure] => failure,
                other => {
                    wrong.push(format!("{what}: {} failures", other.len()));
                    continue;
                }
            },
            other => {
                wrong.push(format!(
                    "{what}: not one failed case: {:?}",
                    other.iter().map(|c| c.outcome).collect::<Vec<_>>()
                ));
                continue;
            }
        };
        let ended = failure_ended(failure);
        out.say(format!(
            "execa shape, {what}: {ended:?} by the gate's rule (want {:?}), type {:?}",
            row.ended, failure.type_name
        ));
        if ended != row.ended {
            wrong.push(format!("{what}: {ended:?}, want {:?}", row.ended));
        }
        let held = |words: &str| {
            failure.text.contains(words)
                || failure
                    .message
                    .as_deref()
                    .is_some_and(|m| m.contains(words))
        };
        if !row.holds.iter().any(|words| held(words)) {
            wrong.push(format!("{what}: holds none of {:?}", row.holds));
        }
        if row.alone
            && SYSTEM_ERROR_CODES
                .iter()
                .chain(SYSTEM_ERROR_PHRASES.iter())
                .chain([&NODE_CHILD_FAILED])
                .any(|words| held(words))
        {
            wrong.push(format!("{what}: holds a code or a word of ADR-109"));
        }
    }
    wrong
}

/// The rows each file holds, by how they must end, with unique names, and
/// each file holding every row once.
#[test]
fn execa_rows_with_their_readings() {
    let out = Out::plain();
    for (runner, all, other, file) in [
        (
            Runner::Vitest,
            27,
            24,
            vitest_file("node_modules/execa", "5.1.1"),
        ),
        (Runner::Jest, 24, 20, jest_file()),
        (Runner::Node, 20, 16, node_file()),
    ] {
        let rows = rows(runner);
        let names: std::collections::BTreeSet<&str> = rows.iter().map(|r| r.name).collect();
        out.check(rows.len() == all && names.len() == all, || {
            format!("{runner:?}: {} rows, {} names", rows.len(), names.len())
        });
        let read = rows.iter().filter(|r| r.ended == Ended::Other).count();
        out.check(read == other, || format!("{runner:?}: {read} read other"));
        out.check(file.matches("\ntest(\"").count() == all, || {
            format!("{runner:?}: the file's tests")
        });
        for row in rows {
            out.check(!row.holds.is_empty(), || {
                format!("{runner:?}, {}: no words pinned", row.name)
            });
        }
    }
}
