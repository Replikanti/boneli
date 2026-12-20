//! The file-system error shapes of a vitest replica's scratch pod (#374):
//! test files that fail on a Node file-system error a change to the
//! workspace tree can cause or end (a fixture the base lacks, a file where
//! a folder is, a folder where a file is, a link loop, a missing exec bit),
//! thrown inside the case or caught by a matcher, each run whole and judged
//! by the gate's own map (`outcome::file_status`), and its first failure's
//! raw form pinned: the code's word in its message or text, as vitest 4.1.8
//! and 4.1.12 write it. A vitest or a Node that changes its words fails the
//! run instead of passing quietly (ADR-096, D1's rule).
//!
//! Controls: a refused connection (no code of the rule, decision 2 at STOP
//! 1 of #374), a dynamic `import()` of a missing JSON file (the loader's
//! words, read since ADR-065 D6), a file that reads its own bytes and then
//! fails a `toBe`, and a code inside a longer word.
//!
//! Then the same tree differences met by a child process (#374's review
//! run 1): `execSync` of `cat`, `sh`, a missing tool, a file without its
//! exec bit and the other commands of [`shell_shapes`], whose error holds
//! only the words dash, bash and GNU coreutils of the replica's image
//! write (ADR-109, D3), each pinned by the child's own line; and a
//! product's `not found` without the shell's colon, which stays an
//! assertion.
//!
//! Last a child whose standard error never reaches the error (#374's
//! review run 2): inherited, merged into a `stdout` vitest prints as a
//! buffer, or ignored, thrown or caught by a matcher ([`child_shapes`]),
//! whose failure holds only Node's `Command failed: <command>` and no code
//! or word of the rule (ADR-109, D3); and two products' sentences that
//! hold the words without Node's form, which stay assertions. Then the
//! same child's message inside a sentence of the test's own helper
//! (#374's review run 3), where the prefix follows `: ` or a line break
//! ([`wrap_shapes`]).

use boneli_domain::TestStatus;

use super::snapshot_shapes::{Form, Shape};

/// What every shape imports. The paths come from `import.meta.url` alone:
/// under a jsdom environment (Cal.diy) vite rewrites `new URL("…",
/// import.meta.url)` against the window's `self`, so the URL is not a
/// `file:` one (measured: `The URL must be of scheme file`), and a
/// top-level `self` of the shape hid the window's (the tests-only push's
/// Cal.diy runs: `Cannot access 'self' before initialization`).
const HEAD: &str = "import { expect, test } from \"vitest\";\n\
     import { execFileSync } from \"node:child_process\";\n\
     import { linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, \
     symlinkSync, writeFileSync } from \"node:fs\";\n\
     import { readFile } from \"node:fs/promises\";\n\
     import { connect } from \"node:net\";\n\
     import { tmpdir } from \"node:os\";\n\
     import { dirname, join } from \"node:path\";\n\
     import { fileURLToPath, pathToFileURL } from \"node:url\";\n\n\
     const ownFile = fileURLToPath(import.meta.url);\n\
     const here = dirname(ownFile);\n\
     void [execFileSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, \
     rmdirSync, symlinkSync, writeFileSync, readFile, connect, tmpdir, join, here, ownFile, \
     pathToFileURL];\n\n";

/// The fixture no shape's folder holds.
const ABSENT: &str = "join(here, \"boneli-absent.txt\")";

/// One test named `name` whose body is `body`, after [`HEAD`].
fn one_test(name: &str, body: &str) -> String {
    format!("{HEAD}test(\"{name}\", async () => {{\n  {body}\n}});\n")
}

/// A shape that must read `Errored` and hold `code` in its first failure.
fn refused(stem: &'static str, code: &str, name: &str, body: &str) -> Shape {
    Shape {
        stem,
        text: one_test(name, body),
        status: TestStatus::Errored,
        form: Form::Holds(String::from(code)),
    }
}

/// The eighteen shapes. Thirteen must be `Errored` (on main all thirteen
/// read `FailedOnAssertion`): a missing fixture read by `readFileSync`, by
/// an awaited `readFile`, inside `.not.toThrow()`, inside `.resolves` and
/// inside `toThrow("Invalid")`; a file listed as a folder (`ENOTDIR`), a
/// folder read as a file (`EISDIR`), a folder made where one is
/// (`EEXIST`), a folder that is not empty removed (`ENOTEMPTY`), a link
/// loop (`ELOOP`), a file without its exec bit run (`EACCES`), a missing
/// tool run (`ENOENT` at the end of `spawnSync`'s words) and a folder
/// linked (`EPERM`). One more `Errored` on main as after: a dynamic
/// `import()` of a missing JSON file, by a computed path (a literal one
/// fails vite's import analysis under jsdom, so the file does not load
/// and reads `FailedToBuild` on Cal.diy, no assertion either). Four `FailedOnAssertion` on both: a
/// refused connection, a file that reads its own bytes and fails a `toBe`,
/// a code inside a longer word, and a test name nobody reads.
pub(super) fn shapes() -> Vec<Shape> {
    use TestStatus::{Errored, FailedOnAssertion};
    vec![
        refused(
            "fs-missing-sync",
            "ENOENT",
            "reads a fixture the base lacks",
            &format!("expect(readFileSync({ABSENT}, \"utf8\")).toBe(\"2\");"),
        ),
        refused(
            "fs-missing-promise",
            "ENOENT",
            "awaits a fixture the base lacks",
            "expect(await readFile(pathToFileURL(join(here, \"boneli-absent.txt\")), \
             \"utf8\")).toBe(\"2\");",
        ),
        refused(
            "fs-missing-not-to-throw",
            "ENOENT",
            "reads a fixture the base lacks inside not.toThrow",
            &format!("expect(() => readFileSync({ABSENT}, \"utf8\")).not.toThrow();"),
        ),
        refused(
            "fs-missing-resolves",
            "ENOENT",
            "awaits a fixture the base lacks inside resolves",
            &format!("await expect(readFile({ABSENT}, \"utf8\")).resolves.toBe(\"2\");"),
        ),
        refused(
            "fs-missing-to-throw",
            "ENOENT",
            "expects another error around a fixture the base lacks",
            &format!(
                "expect(() => JSON.parse(readFileSync({ABSENT}, \"utf8\"))).toThrow(\"Invalid\");"
            ),
        ),
        refused(
            "fs-not-dir",
            "ENOTDIR",
            "lists its own file as a folder",
            "expect(readdirSync(ownFile)).toEqual([]);",
        ),
        refused(
            "fs-is-dir",
            "EISDIR",
            "reads its own folder as a file",
            "expect(readFileSync(here, \"utf8\")).toBe(\"2\");",
        ),
        refused(
            "fs-exists",
            "EEXIST",
            "makes its own folder",
            "mkdirSync(here);\n  expect(1).toBe(1);",
        ),
        refused(
            "fs-not-empty",
            "ENOTEMPTY",
            "removes a folder that is not empty",
            "const d = mkdtempSync(join(tmpdir(), \"boneli-\"));\n  \
             writeFileSync(join(d, \"x\"), \"x\");\n  rmdirSync(d);\n  expect(1).toBe(1);",
        ),
        refused(
            "fs-loop",
            "ELOOP",
            "reads through a link loop",
            "const d = mkdtempSync(join(tmpdir(), \"boneli-\"));\n  \
             symlinkSync(join(d, \"b\"), join(d, \"a\"));\n  \
             symlinkSync(join(d, \"a\"), join(d, \"b\"));\n  \
             expect(readFileSync(join(d, \"a\"), \"utf8\")).toBe(\"2\");",
        ),
        refused(
            "exec-not-executable",
            "EACCES",
            "runs a file without its exec bit",
            "const d = mkdtempSync(join(tmpdir(), \"boneli-\"));\n  \
             writeFileSync(join(d, \"tool\"), \"#!/bin/sh\\necho 2\\n\", { mode: 0o644 });\n  \
             expect(execFileSync(join(d, \"tool\"), { encoding: \"utf8\" })).toBe(\"2\\n\");",
        ),
        refused(
            "exec-missing",
            "ENOENT",
            "runs a tool the base lacks",
            "expect(execFileSync(join(here, \"boneli-absent-tool\"), { encoding: \"utf8\" \
             })).toBe(\"2\\n\");",
        ),
        refused(
            "link-dir",
            "EPERM",
            "links its own folder",
            "linkSync(here, join(here, \"boneli-link\"));\n  expect(1).toBe(1);",
        ),
        Shape {
            stem: "import-missing-json",
            text: one_test(
                "imports a JSON fixture the base lacks",
                "const m = await import(/* @vite-ignore */ join(here, \"boneli-absent.json\"));\n  \
                 expect(m.default).toEqual({ a: 2 });",
            ),
            status: Errored,
            form: Form::Holds(String::from("Cannot find module ")),
        },
        Shape {
            stem: "connect-refused",
            text: one_test(
                "connects to a port nobody serves",
                "await new Promise((resolve, reject) => {\n    \
                 const s = connect(1, \"127.0.0.1\", () => resolve(s));\n    \
                 s.on(\"error\", reject);\n  });\n  expect(1).toBe(1);",
            ),
            status: FailedOnAssertion,
            form: Form::Holds(String::from("ECONNREFUSED")),
        },
        Shape {
            stem: "fs-present",
            text: one_test(
                "reads its own file and fails a toBe",
                "expect(readFileSync(ownFile, \"utf8\").length > 0).toBe(false);",
            ),
            status: FailedOnAssertion,
            form: Form::Status,
        },
        Shape {
            stem: "code-word-inside",
            text: one_test(
                "a code word inside a word",
                "expect(\"XENOENT_\").toBe(\"y\");",
            ),
            status: FailedOnAssertion,
            form: Form::Holds(String::from("XENOENT_")),
        },
        Shape {
            stem: "code-in-name",
            text: one_test("handles ENOENT from the store", "expect(1).toBe(2);"),
            status: FailedOnAssertion,
            form: Form::Status,
        },
    ]
}

/// What a shape that runs a child imports after [`HEAD`]: `execSync`,
/// and `sh`, which runs a command in the shape's folder and gives its
/// output. A failed command throws `Command failed: <command>` with the
/// child's standard error.
const SHELL: &str = "import { execSync } from \"node:child_process\";\n\
     const sh = (cmd: string) => execSync(cmd, { cwd: here, stdio: \"pipe\" }).toString();\n\n";

/// A shape that runs a child, must read `Errored` and hold `line`, the
/// child's own words, in its first failure.
fn shell(stem: &'static str, line: &str, name: &str, body: &str) -> Shape {
    Shape {
        stem,
        text: format!("{HEAD}{SHELL}test(\"{name}\", async () => {{\n  {body}\n}});\n"),
        status: TestStatus::Errored,
        form: Form::Holds(String::from(line)),
    }
}

/// The sixteen shapes of a child process. Fifteen must be `Errored` (on
/// main all fifteen read `FailedOnAssertion`): the review's four (`cat` of
/// a missing fixture, `sh` of a missing script, a file without its exec
/// bit run, and the `cat` inside `.not.toThrow()`), a missing tool run by
/// dash and by bash, a redirect into a missing folder, `cd` into one, and
/// one per other code by GNU coreutils (`ls`, `cat`, `mkdir`, `rmdir`, a
/// link loop, `ln`) and bash under `set -C`. One `FailedOnAssertion` on
/// both: a product's `not found`.
pub(super) fn shell_shapes() -> Vec<Shape> {
    vec![
        shell(
            "shell-cat-missing",
            "cat: boneli-absent.txt: No such file or directory",
            "cats a fixture the base lacks",
            "expect(sh(\"cat boneli-absent.txt\").trim()).toBe(\"2\");",
        ),
        shell(
            "shell-sh-missing",
            "cannot open ./boneli-absent.sh: No such file\n",
            "runs a script the base lacks",
            "expect(sh(\"sh ./boneli-absent.sh\").trim()).toBe(\"2\");",
        ),
        shell(
            "shell-not-executable",
            "/tool: Permission denied",
            "runs a file without its exec bit through the shell",
            "const d = mkdtempSync(join(tmpdir(), \"boneli-\"));\n  \
             writeFileSync(join(d, \"tool\"), \"#!/bin/sh\\necho 2\\n\", { mode: 0o644 });\n  \
             expect(sh(join(d, \"tool\")).trim()).toBe(\"2\");",
        ),
        shell(
            "shell-not-to-throw",
            "cat: boneli-absent.txt: No such file or directory",
            "cats a fixture the base lacks inside not.toThrow",
            "expect(() => sh(\"cat boneli-absent.txt\")).not.toThrow();",
        ),
        shell(
            "shell-exec-missing",
            "./boneli-absent-tool: not found",
            "runs a tool the base lacks through the shell",
            "expect(sh(\"./boneli-absent-tool\").trim()).toBe(\"2\");",
        ),
        shell(
            "shell-bash-missing",
            "boneli-absent-tool: command not found",
            "runs a tool the base lacks through bash",
            "expect(sh(\"bash -c boneli-absent-tool\").trim()).toBe(\"2\");",
        ),
        shell(
            "shell-redirect-missing",
            "cannot create boneli-absent/out: Directory nonexistent",
            "writes into a folder the base lacks",
            "expect(sh(\"echo 2 > boneli-absent/out && echo 2\").trim()).toBe(\"2\");",
        ),
        shell(
            "shell-cd-missing",
            "cd: can't cd to boneli-absent",
            "enters a folder the base lacks",
            "expect(sh(\"cd boneli-absent && echo 2\").trim()).toBe(\"2\");",
        ),
        shell(
            "shell-not-dir",
            "shell-not-dir.test.ts/': Not a directory",
            "lists its own file as a folder through the shell",
            "expect(sh(`ls ${ownFile}/`).trim()).toBe(\"\");",
        ),
        shell(
            "shell-is-dir",
            "boneli-scratch: Is a directory",
            "cats its own folder",
            "expect(sh(`cat ${here}`).trim()).toBe(\"2\");",
        ),
        shell(
            "shell-exists",
            "boneli-scratch': File exists",
            "makes its own folder through the shell",
            "sh(`mkdir ${here}`);\n  expect(1).toBe(1);",
        ),
        shell(
            "shell-not-empty",
            "': Directory not empty",
            "removes a folder that is not empty through the shell",
            "const d = mkdtempSync(join(tmpdir(), \"boneli-\"));\n  \
             writeFileSync(join(d, \"x\"), \"x\");\n  sh(`rmdir ${d}`);\n  expect(1).toBe(1);",
        ),
        shell(
            "shell-loop",
            "/a: Too many levels of symbolic links",
            "cats through a link loop",
            "const d = mkdtempSync(join(tmpdir(), \"boneli-\"));\n  \
             symlinkSync(join(d, \"b\"), join(d, \"a\"));\n  \
             symlinkSync(join(d, \"a\"), join(d, \"b\"));\n  \
             expect(sh(`cat ${join(d, \"a\")}`).trim()).toBe(\"2\");",
        ),
        shell(
            "shell-link-dir",
            "boneli-scratch: hard link not allowed for directory",
            "links its own folder through the shell",
            "sh(`ln ${here} ${join(here, \"boneli-link\")}`);\n  expect(1).toBe(1);",
        ),
        shell(
            "shell-noclobber",
            "shell-noclobber.test.ts: cannot overwrite existing file",
            "overwrites its own file under set -C",
            "expect(sh(`bash -c \"set -C; echo 2 > ${ownFile}\"`).trim()).toBe(\"\");",
        ),
        Shape {
            stem: "not-found-word",
            text: format!(
                "{HEAD}{SHELL}test(\"a product message that says not found\", async () => \
                 {{\n  expect(\"Booking not found\").toBe(\"y\");\n}});\n"
            ),
            status: TestStatus::FailedOnAssertion,
            form: Form::Holds(String::from("Booking not found")),
        },
    ]
}

/// What a shape of [`child_shapes`] imports after [`HEAD`].
const CHILD: &str = "import { execSync } from \"node:child_process\";\n\n";

/// A shape of [`child_shapes`] named `name` whose body is `body`.
fn child_test(name: &str, body: &str) -> String {
    format!("{HEAD}{CHILD}test(\"{name}\", async () => {{\n  {body}\n}});\n")
}

/// A shape that runs a child whose standard error never reaches the
/// error, must read `Errored` and hold `line`, Node's prefix and the
/// command, and no code or word of the rule.
fn child(stem: &'static str, line: &str, name: &str, body: &str) -> Shape {
    Shape {
        stem,
        text: child_test(name, body),
        status: TestStatus::Errored,
        form: Form::Alone(String::from(line)),
    }
}

/// The eight shapes of review run 2. Six must be `Errored` (on main and
/// after review run 1 all six read `FailedOnAssertion`): `cat` of a
/// missing fixture with standard error inherited, merged into `stdout`
/// with no `encoding`, and ignored; `sh` of a missing script with it
/// inherited; the merged form inside `.not.toThrow()`; and the inherited
/// one inside `toThrow("Invalid")`. Two `FailedOnAssertion` on both: the
/// words inside a value, and a product's `Command failed for 2
/// workspace(s)` that `toThrow` expected with another count.
pub(super) fn child_shapes() -> Vec<Shape> {
    vec![
        child(
            "child-inherit",
            "Command failed: cat boneli-absent.txt",
            "cats a fixture the base lacks, its errors inherited",
            "expect(execSync(\"cat boneli-absent.txt\", { cwd: here, stdio: \"inherit\" \
             })).toBe(null);",
        ),
        child(
            "child-merged",
            "Command failed: cat boneli-absent.txt 2>&1",
            "cats a fixture the base lacks, its errors merged into its output",
            "expect(execSync(\"cat boneli-absent.txt 2>&1\", { cwd: here \
             }).toString().trim()).toBe(\"2\");",
        ),
        child(
            "child-ignored",
            "Command failed: cat boneli-absent.txt",
            "cats a fixture the base lacks, its errors ignored",
            "expect(execSync(\"cat boneli-absent.txt\", { cwd: here, stdio: [\"pipe\", \
             \"pipe\", \"ignore\"] }).toString().trim()).toBe(\"2\");",
        ),
        child(
            "child-sh-inherit",
            "Command failed: sh ./boneli-absent.sh",
            "runs a script the base lacks, its errors inherited",
            "execSync(\"sh ./boneli-absent.sh\", { cwd: here, stdio: \"inherit\" });\n  \
             expect(1).toBe(1);",
        ),
        child(
            "child-not-to-throw",
            "\"Error: Command failed: cat boneli-absent.txt 2>&1\"",
            "cats a fixture the base lacks inside not.toThrow, its errors merged",
            "expect(() => execSync(\"cat boneli-absent.txt 2>&1\", { cwd: here \
             })).not.toThrow();",
        ),
        child(
            "child-to-throw",
            "but got 'Command failed: cat boneli-absent.txt'",
            "expects another error around a fixture the base lacks, its errors inherited",
            "expect(() => execSync(\"cat boneli-absent.txt\", { cwd: here, stdio: \
             \"inherit\" })).toThrow(\"Invalid\");",
        ),
        Shape {
            stem: "prefix-in-value",
            text: child_test(
                "a value with the words inside it",
                "expect(\"Deploy Command failed: x\").toBe(\"y\");",
            ),
            status: TestStatus::FailedOnAssertion,
            form: Form::Holds(String::from("'Deploy Command failed: x'")),
        },
        Shape {
            stem: "prefix-for",
            text: child_test(
                "a product's count of failed workspaces",
                "expect(() => {\n    throw new Error(\"Command failed for 2 workspace(s)\");\n  \
                 }).toThrow(\"Command failed for 3\");",
            ),
            status: TestStatus::FailedOnAssertion,
            form: Form::Holds(String::from("but got 'Command failed for 2 workspace(s)'")),
        },
    ]
}

/// What a shape of [`wrap_shapes`] imports after [`HEAD`], and its
/// helper: the ordinary rethrow with context, `run(cmd, lead)` throws a new
/// `Error` whose message is `lead` and then Node's own message, with the
/// child's standard error inherited.
const WRAP: &str = "import { execSync } from \"node:child_process\";\n\
     import assert from \"node:assert\";\n\n\
     const run = (cmd: string, lead: string) => {\n  \
     try {\n    \
     return execSync(cmd, { cwd: here, stdio: \"inherit\" });\n  \
     } catch (e) {\n    \
     throw new Error(`${lead}${(e as Error).message}`);\n  \
     }\n\
     };\n\
     void [assert, run];\n\n";

/// A shape of [`wrap_shapes`]: Node's message inside the helper's
/// sentence, must read `Errored` and hold `line` and no code or word of
/// the rule.
fn wrap(stem: &'static str, line: &str, name: &str, body: &str) -> Shape {
    Shape {
        stem,
        text: format!("{HEAD}{WRAP}test(\"{name}\", async () => {{\n  {body}\n}});\n"),
        status: TestStatus::Errored,
        form: Form::Alone(String::from(line)),
    }
}

/// The four shapes of review run 3, each `FailedOnAssertion` on the
/// review's head and `Errored` after it: the helper's rethrow thrown, the
/// same around a script the base lacks inside `.not.toThrow()`, a header
/// line before Node's message, and the rethrow inside Node's
/// `assert.doesNotThrow`.
pub(super) fn wrap_shapes() -> Vec<Shape> {
    vec![
        wrap(
            "wrap-thrown",
            "fixture step failed: Command failed: cat boneli-absent.txt",
            "a helper rethrows a fixture the base lacks in its own sentence",
            "run(\"cat boneli-absent.txt\", \"fixture step failed: \");",
        ),
        wrap(
            "wrap-not-to-throw",
            "\"Error: fixture step failed: Command failed: sh ./boneli-absent.sh\"",
            "a helper's rethrow of a script the base lacks inside not.toThrow",
            "expect(() => run(\"sh ./boneli-absent.sh\", \"fixture step failed: \")).not.toThrow();",
        ),
        wrap(
            "wrap-header-line",
            "Error: setup\nCommand failed: cat boneli-absent.txt",
            "a helper puts a header line before a fixture the base lacks",
            "run(\"cat boneli-absent.txt\", \"setup\\n\");",
        ),
        wrap(
            "wrap-does-not-throw",
            "Actual message: \"fixture step failed: Command failed: cat boneli-absent.txt\"",
            "a helper's rethrow of a fixture the base lacks inside assert.doesNotThrow",
            "assert.doesNotThrow(() => run(\"cat boneli-absent.txt\", \"fixture step failed: \"));",
        ),
    ]
}

#[test]
fn forty_six_shapes_with_their_statuses() {
    let out = super::redact::Out::plain();
    let (shapes, shell, child, wrap) = (shapes(), shell_shapes(), child_shapes(), wrap_shapes());
    let count = |shapes: &[Shape], status| shapes.iter().filter(|s| s.status == status).count();
    out.check(shapes.len() == 18, || format!("{} shapes", shapes.len()));
    out.check(
        count(&shapes, TestStatus::Errored) == 14
            && count(&shapes, TestStatus::FailedOnAssertion) == 4,
        || String::from("the statuses"),
    );
    out.check(shell.len() == 16, || {
        format!("{} shell shapes", shell.len())
    });
    out.check(
        count(&shell, TestStatus::Errored) == 15
            && count(&shell, TestStatus::FailedOnAssertion) == 1,
        || String::from("the shell shapes' statuses"),
    );
    out.check(child.len() == 8, || format!("{} child shapes", child.len()));
    out.check(
        count(&child, TestStatus::Errored) == 6
            && count(&child, TestStatus::FailedOnAssertion) == 2,
        || String::from("the child shapes' statuses"),
    );
    out.check(
        wrap.len() == 4 && count(&wrap, TestStatus::Errored) == 4,
        || format!("{} wrap shapes", wrap.len()),
    );
    let stems: std::collections::BTreeSet<&str> = shapes
        .iter()
        .chain(&shell)
        .chain(&child)
        .chain(&wrap)
        .map(|s| s.stem)
        .collect();
    out.check(stems.len() == 46, || String::from("unique stems"));
    // The child's words are the only thing that reads the fifteen "other":
    // none of their lines holds a code of the rule.
    for s in &shell {
        if let Form::Holds(line) = &s.form {
            out.check(
                !boneli_verifier_replica::outcome::SYSTEM_ERROR_CODES
                    .iter()
                    .any(|c| line.contains(c)),
                || format!("{}: a code in its line", s.stem),
            );
        }
    }
    // Node's prefix is the only thing that reads the ten "other": none of
    // their lines holds a code or a word of the rule, and each holds the
    // prefix.
    for s in child.iter().chain(&wrap) {
        if let Form::Alone(line) = &s.form {
            out.check(
                line.contains(boneli_verifier_replica::outcome::NODE_CHILD_FAILED)
                    && !boneli_verifier_replica::outcome::SYSTEM_ERROR_CODES
                        .iter()
                        .chain(boneli_verifier_replica::outcome::SYSTEM_ERROR_PHRASES.iter())
                        .any(|w| line.contains(w)),
                || format!("{}: its line", s.stem),
            );
        }
    }
}
