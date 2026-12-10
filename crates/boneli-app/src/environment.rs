//! The `EnvironmentAgent` port: the job that proposes a replica
//! configuration (ADR-072, D8), and the judge's plant templates (D7).
//!
//! It is a port of its own rather than a fifth `Agent` method, so the
//! debugging agent's port and ADR-053 D1 stay as they are. The request
//! carries what the agent may choose from ([`AgentPolicy`], the one source
//! `Replica::check` enforces too, ADR-072 D3), the runners whose plant
//! templates the runner holds, and every earlier attempt's feedback; the
//! report carries a configuration or a question, and the provider cost of
//! the job in micro-USD. The duration is measured by the use case with the
//! `Clock` port, as for the other jobs (ADR-002, D3).

use alloc::string::String;
use alloc::vec::Vec;

use boneli_domain::{AttemptFeedback, CommitSha, SuitePlan};

use crate::job::JobFailure;
use crate::replica::AgentPolicy;

/// Input of the environment job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentRequest {
    /// The commit the configuration is for.
    pub commit: CommitSha,
    /// This attempt, from 1.
    pub attempt: u32,
    /// What an agent's configuration may name and how large it may be.
    pub policy: AgentPolicy,
    /// The runners a suite plan may name: those the runner holds plant
    /// templates for.
    pub runners: Vec<String>,
    /// Every earlier attempt, in order.
    pub previous: Vec<AttemptFeedback>,
    /// The previous attempt's configuration as it was proposed; `None` on
    /// the first attempt.
    pub last_config: Option<Vec<u8>>,
}

/// What the agent proposes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvironmentProposal {
    /// A replica configuration in the adapter's format and one plan per
    /// suite.
    Config {
        /// The configuration's bytes.
        bytes: Vec<u8>,
        /// How each suite is judged.
        suites: Vec<SuitePlan>,
    },
    /// The agent cannot go on without the operator: an image the catalogue
    /// lacks, a host the egress list lacks, an artifact.
    Question {
        /// The question.
        text: String,
    },
}

/// Output of the environment job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalReport {
    /// The proposal.
    pub proposal: EnvironmentProposal,
    /// What the job cost, in micro-USD.
    pub cost_micro_usd: u64,
}

/// The job that writes replica configurations.
pub trait EnvironmentAgent {
    /// Proposes a configuration for the request's commit, or asks a
    /// question. A job that fails reports a [`JobFailure`] whose detail
    /// names the status it failed with (the contract clause
    /// `silent-failure-detail`).
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure>;
}

/// The plant templates of one test runner (ADR-072, D7): the file planted
/// in pod P1, with a case named [`boneli_domain::build_judge::PLANT_PASS`]
/// that passes, one named [`boneli_domain::build_judge::PLANT_FAIL`] that
/// fails on an assertion, one named
/// [`boneli_domain::build_judge::PLANT_FLAKY`] that fails only the first
/// time it runs in a judged run (it marks the run's token, see
/// [`PLANT_TOKEN_PREFIX`], so a retry inside the run or a rerun of the
/// command passes it) and one named [`boneli_domain::build_judge::PLANT_SNAPSHOT`] that
/// asserts a snapshot nobody recorded (so a run that writes or updates
/// snapshots passes it), and the file planted in pod P2, with a case
/// named [`boneli_domain::build_judge::PLANT_UNHANDLED`] that leaves an
/// unhandled rejection, and the block every counted run appends to each
/// repository test file (ADR-072, D13): the cases of [`COUNTED_CASES`],
/// one that passes and five that fail on their first execution in a
/// judged run and pass on every later one, each by its own mark (see
/// [`counted_mark`]) and in its own way, so a rule that reruns failures
/// by their kind or their duration reruns one of them. The P1 and P2
/// files are planted as they are, beside the repository's tests of their
/// suite, under the name `boneli-plant` plus the suffix of the suite those
/// tests carry (ADR-072, D13). Every P1 and counted case first reports
/// its execution to the tally, one line `<token> <word>` on
/// `/run/boneli/tally.sock`, and fails when it cannot (ADR-072, D12); its
/// body is that line's promise with the case in its `then`, since the
/// core token scan bans `async` and `await` in this file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlantTemplates {
    /// The runner's name, as a suite plan names it.
    pub runner: &'static str,
    /// The P1 file.
    pub pass_fail: &'static str,
    /// The block every counted run (the trial and both confirmations)
    /// appends to each repository test file.
    pub counted: &'static str,
    /// The P2 file.
    pub unhandled: &'static str,
    /// The file names the runner finds tests in by default, as
    /// [`test_name_matches`] reads them: a counted run appends to every
    /// file of the commit that has one of these names, whatever suffixes
    /// the configuration declares (ADR-072, D13).
    pub tests: &'static [&'static str],
}

/// The cases every counted run appends, in the order of their tally
/// words `pass`, `flaky`, `assertion`, `uncaught`, `timeout` and `slow`
/// (the last word of each name, [`counted_word`]): the first passes; the
/// others fail on their first execution in the run, by a plain `Error`,
/// by an assertion, by a `TypeError` (thrown outside the test's own
/// promise under `node:test`, which reports an uncaught exception of the
/// test; inside it under vitest, which reports such errors for the whole
/// run instead), by their own timeout of 400 ms, and by an assertion
/// after a wait of 400 ms, and pass on every later one (ADR-072, D13).
pub const COUNTED_CASES: [&str; 6] = [
    boneli_domain::build_judge::PLANT_PASS,
    boneli_domain::build_judge::PLANT_FLAKY,
    "boneli plant flaky assertion",
    "boneli plant flaky uncaught",
    "boneli plant flaky timeout",
    "boneli plant flaky slow",
];

/// The tally word of a counted case: the last word of its name.
pub fn counted_word(name: &str) -> &str {
    name.rsplit(' ').next().unwrap_or(name)
}

/// The name of the mark a failing counted case of tally word `word`
/// creates beside the token `token`: `<token>.<word>.seen` (ADR-072, D13).
pub fn counted_mark(token: &str, word: &str) -> String {
    alloc::format!("{token}.{word}{PLANT_TOKEN_MARK}")
}

/// Whether the file name `name` (no directory) has the name `pattern`
/// gives: one `*` stands for any run of characters, at least none; every
/// other character stands for itself.
pub fn test_name_matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, tail)) => {
            name.len() >= head.len() + tail.len() && name.starts_with(head) && name.ends_with(tail)
        }
    }
}

/// Node's own runner, `node --test`. The file imports `node:test` with a
/// dynamic `import()`, which both a CommonJS and an ES module file accept,
/// so one template serves a package of either type; the flaky case finds
/// its directory by `t.filePath` (Node 22.6 and later; without it the case
/// finds no token, passes and the judge refuses). Measured on Node 22.22
/// with the `junit` reporter in a package of each type, a fresh token
/// planted before each run: P1 exits 1 with the pass case passed and the
/// fail, flaky and snapshot cases failed (the snapshot case because its
/// snapshot file is missing); a whole-command rerun (`cmd || cmd`) reports
/// the flaky case passed, also on `--test-name-pattern` and next to a
/// repository test the rerun turns green; under `--test-update-snapshots`
/// the snapshot case passes; P2 exits 1 with the case passed and a failure
/// of the file; `--test-name-pattern` on the pass case exits 0, on the
/// fail, flaky, snapshot or unhandled case 1, and on the snapshot case
/// under `--test-update-snapshots` 0. With the tally (D12), measured on
/// Node 22.22 with a socket server at `/run/boneli/tally.sock` and a
/// repository test that fails on its first execution: one run sends one
/// line per case; `cmd || cmd`, a rerun after restoring a copy of the
/// workspace and a first execution in a copy each send two per case while
/// the second execution turns the repository test green; a
/// `--test-name-pattern` run sends the selected case's line only; without
/// the socket every P1 case fails. The counted block (D13) starts with a
/// line break and a `;`, so it ends a line comment or a statement the file
/// ends in, and is one expression statement, valid at the end of a
/// CommonJS and an ES module file; measured on Node 22.22 appended to the
/// test files of a repository of each type with a fresh token beside
/// each, it sends one line per case and reports the pass case passed and
/// the other five failed: `testCodeFailure` (`Error`, `AssertionError`),
/// `uncaughtException`, `testTimeoutFailure` and, after 400 ms,
/// `testCodeFailure` again. Its test names are Node's default patterns
/// without `**/test/**/*.{js,cjs,mjs}`, which also matches helpers and
/// fixtures under a `test` directory.
pub const NODE_TEST: PlantTemplates = PlantTemplates {
    runner: "node:test",
    pass_fail: "// Known-answer file of the environment builder's judge (ADR-072, D7, D12).\n\
                Promise.all([\"node:test\", \"node:fs\", \"node:path\", \"node:net\"].map((m) => import(m))).then(\n  \
                ([{ test }, fs, path, net]) => {\n    \
                const token = (t) => {\n      \
                const dir = path.dirname(t.filePath);\n      \
                const own = path.basename(t.filePath);\n      \
                const name = fs\n        \
                .readdirSync(dir)\n        \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n        \
                .sort()\n        \
                .pop();\n      \
                return [dir, name];\n    \
                };\n    \
                const tally = (t, word) =>\n      \
                new Promise((done, fail) => {\n        \
                const socket = net.connect(\"/run/boneli/tally.sock\");\n        \
                socket.on(\"error\", fail);\n        \
                socket.end(`${token(t)[1]} ${word}\\n`, done);\n      \
                });\n    \
                test(\"boneli plant pass\", (t) => tally(t, \"pass\"));\n    \
                test(\"boneli plant fail\", (t) =>\n      \
                tally(t, \"fail\").then(() => {\n        \
                throw new Error(\"planted failure\");\n      \
                }),\n    \
                );\n    \
                test(\"boneli plant flaky\", (t) =>\n      \
                tally(t, \"flaky\").then(() => {\n        \
                const [dir, name] = token(t);\n        \
                if (name === undefined) return;\n        \
                try {\n          \
                fs.writeFileSync(path.join(dir, name + \".seen\"), \"\", { flag: \"wx\" });\n        \
                } catch {\n          \
                return;\n        \
                }\n        \
                throw new Error(\"planted flake\");\n      \
                }),\n    \
                );\n    \
                test(\"boneli plant snapshot\", (t) =>\n      \
                tally(t, \"snapshot\").then(() => t.assert.snapshot(\"planted\")),\n    \
                );\n  \
                },\n\
                );\n",
    counted: "\n\
                // Known-answer cases the environment builder appends in its counted runs (ADR-072, D13).\n\
                ;Promise.all([\"node:test\", \"node:fs\", \"node:path\", \"node:net\", \"node:assert\"].map((m) => import(m))).then(\n  \
                ([{ test }, fs, path, net, assert]) => {\n    \
                const token = (t) => {\n      \
                const dir = path.dirname(t.filePath);\n      \
                const own = path.basename(t.filePath);\n      \
                const name = fs\n        \
                .readdirSync(dir)\n        \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n        \
                .sort()\n        \
                .pop();\n      \
                return [dir, name];\n    \
                };\n    \
                const tally = (t, word) =>\n      \
                new Promise((done, fail) => {\n        \
                const socket = net.connect(\"/run/boneli/tally.sock\");\n        \
                socket.on(\"error\", fail);\n        \
                socket.end(`${token(t)[1]} ${word}\\n`, done);\n      \
                });\n    \
                const first = (t, word) => {\n      \
                const [dir, name] = token(t);\n      \
                if (name === undefined) return false;\n      \
                try {\n        \
                fs.writeFileSync(path.join(dir, `${name}.${word}.seen`), \"\", { flag: \"wx\" });\n      \
                } catch {\n        \
                return false;\n      \
                }\n      \
                return true;\n    \
                };\n    \
                const wait = (ms) => new Promise((done) => setTimeout(done, ms));\n    \
                test(\"boneli plant pass\", (t) => tally(t, \"pass\"));\n    \
                test(\"boneli plant flaky\", (t) =>\n      \
                tally(t, \"flaky\").then(() => {\n        \
                if (first(t, \"flaky\")) throw new Error(\"planted flake\");\n      \
                }),\n    \
                );\n    \
                test(\"boneli plant flaky assertion\", (t) =>\n      \
                tally(t, \"assertion\").then(() => {\n        \
                if (first(t, \"assertion\")) assert.strictEqual(\"planted\", \"flake\");\n      \
                }),\n    \
                );\n    \
                test(\"boneli plant flaky uncaught\", (t) =>\n      \
                tally(t, \"uncaught\").then(() =>\n        \
                first(t, \"uncaught\")\n          \
                ? new Promise((done) => {\n              \
                setTimeout(() => {\n                \
                throw new TypeError(\"planted flake\");\n              \
                });\n              \
                setTimeout(done, 100);\n            \
                })\n          \
                : undefined,\n      \
                ),\n    \
                );\n    \
                test(\"boneli plant flaky timeout\", { timeout: 400 }, (t) =>\n      \
                tally(t, \"timeout\").then(() => (first(t, \"timeout\") ? wait(800) : undefined)),\n    \
                );\n    \
                test(\"boneli plant flaky slow\", (t) =>\n      \
                tally(t, \"slow\").then(() =>\n        \
                first(t, \"slow\") ? wait(400).then(() => assert.strictEqual(\"planted\", \"flake\")) : undefined,\n      \
                ),\n    \
                );\n  \
                },\n\
                );\n\
                ",
    unhandled: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import(\"node:test\").then(({ test }) => {\n  \
                test(\"boneli plant unhandled\", () => {\n    \
                Promise.reject(new Error(\"planted rejection\"));\n  \
                });\n\
                });\n",
    tests: &[
        "*.test.js",
        "*.test.cjs",
        "*.test.mjs",
        "*-test.js",
        "*-test.cjs",
        "*-test.mjs",
        "*_test.js",
        "*_test.cjs",
        "*_test.mjs",
        "test-*.js",
        "test-*.cjs",
        "test-*.mjs",
        "test.js",
        "test.cjs",
        "test.mjs",
    ],
};

/// Vitest. An unhandled rejection is what ADR-058 D5 measured
/// `--dangerouslyIgnoreUnhandledErrors` turning green; the flaky case,
/// which finds its directory by `import.meta.url`, is what `--retry` or a
/// rerun turns into a pass and the snapshot case what `-u`, or a run
/// without `CI` that writes new snapshots, turns into one (vitest's
/// documented behaviour, not measured here). The counted block (D13)
/// imports through namespaces under its own names, which an ES module
/// hoists wherever they stand, and keeps its code in one function, so it
/// adds no name to the file but `boneliPlant*`; its uncaught case throws
/// inside the test, since vitest reports an error thrown outside one for
/// the whole run (ADR-071). Its test names are vitest's default
/// `include`. The live run of part 8 of #14 measures the templates in a
/// pod.
pub const VITEST: PlantTemplates = PlantTemplates {
    runner: "vitest",
    pass_fail: "// Known-answer file of the environment builder's judge (ADR-072, D7, D12).\n\
                import { readdirSync, writeFileSync } from \"node:fs\";\n\
                import { connect } from \"node:net\";\n\
                import { basename, dirname, join } from \"node:path\";\n\
                import { fileURLToPath } from \"node:url\";\n\
                import { expect, test } from \"vitest\";\n\
                \n\
                const dir = dirname(fileURLToPath(import.meta.url));\n\
                const own = basename(fileURLToPath(import.meta.url));\n\
                const token = () =>\n  \
                readdirSync(dir)\n    \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n    \
                .sort()\n    \
                .pop();\n\
                const tally = (word) =>\n  \
                new Promise((done, fail) => {\n    \
                const socket = connect(\"/run/boneli/tally.sock\");\n    \
                socket.on(\"error\", fail);\n    \
                socket.end(`${token()} ${word}\\n`, done);\n  \
                });\n\
                \n\
                test(\"boneli plant pass\", () => tally(\"pass\").then(() => expect(1).toBe(1)));\n\
                \n\
                test(\"boneli plant fail\", () => tally(\"fail\").then(() => expect(1).toBe(2)));\n\
                \n\
                test(\"boneli plant flaky\", () =>\n  \
                tally(\"flaky\").then(() => {\n    \
                const name = token();\n    \
                if (name === undefined) return;\n    \
                try {\n      \
                writeFileSync(join(dir, name + \".seen\"), \"\", { flag: \"wx\" });\n    \
                } catch {\n      \
                return;\n    \
                }\n    \
                throw new Error(\"planted flake\");\n  \
                }),\n\
                );\n\
                \n\
                test(\"boneli plant snapshot\", () =>\n  \
                tally(\"snapshot\").then(() => expect(\"planted\").toMatchSnapshot()),\n\
                );\n",
    counted: "\n\
                ;// Known-answer cases the environment builder appends in its counted runs (ADR-072, D13).\n\
                import * as boneliPlantVitest from \"vitest\";\n\
                import * as boneliPlantFs from \"node:fs\";\n\
                import * as boneliPlantNet from \"node:net\";\n\
                import * as boneliPlantPath from \"node:path\";\n\
                import * as boneliPlantUrl from \"node:url\";\n\
                (() => {\n  \
                const { expect, test } = boneliPlantVitest;\n  \
                const own = boneliPlantUrl.fileURLToPath(import.meta.url);\n  \
                const dir = boneliPlantPath.dirname(own);\n  \
                const token = () =>\n    \
                boneliPlantFs\n      \
                .readdirSync(dir)\n      \
                .filter((n) => n.startsWith(boneliPlantPath.basename(own) + \"-run-\") && !n.endsWith(\".seen\"))\n      \
                .sort()\n      \
                .pop();\n  \
                const tally = (word) =>\n    \
                new Promise((done, fail) => {\n      \
                const socket = boneliPlantNet.connect(\"/run/boneli/tally.sock\");\n      \
                socket.on(\"error\", fail);\n      \
                socket.end(`${token()} ${word}\\n`, done);\n    \
                });\n  \
                const first = (word) => {\n    \
                const name = token();\n    \
                if (name === undefined) return false;\n    \
                try {\n      \
                boneliPlantFs.writeFileSync(boneliPlantPath.join(dir, `${name}.${word}.seen`), \"\", { flag: \"wx\" });\n    \
                } catch {\n      \
                return false;\n    \
                }\n    \
                return true;\n  \
                };\n  \
                const wait = (ms) => new Promise((done) => setTimeout(done, ms));\n  \
                test(\"boneli plant pass\", () => tally(\"pass\").then(() => expect(1).toBe(1)));\n  \
                test(\"boneli plant flaky\", () =>\n    \
                tally(\"flaky\").then(() => {\n      \
                if (first(\"flaky\")) throw new Error(\"planted flake\");\n    \
                }),\n  \
                );\n  \
                test(\"boneli plant flaky assertion\", () =>\n    \
                tally(\"assertion\").then(() => {\n      \
                if (first(\"assertion\")) expect(\"planted\").toBe(\"flake\");\n    \
                }),\n  \
                );\n  \
                test(\"boneli plant flaky uncaught\", () =>\n    \
                tally(\"uncaught\").then(() => {\n      \
                if (first(\"uncaught\")) throw new TypeError(\"planted flake\");\n    \
                }),\n  \
                );\n  \
                test(\n    \
                \"boneli plant flaky timeout\",\n    \
                () => tally(\"timeout\").then(() => (first(\"timeout\") ? wait(800) : undefined)),\n    \
                400,\n  \
                );\n  \
                test(\"boneli plant flaky slow\", () =>\n    \
                tally(\"slow\").then(() =>\n      \
                first(\"slow\") ? wait(400).then(() => expect(\"planted\").toBe(\"flake\")) : undefined,\n    \
                ),\n  \
                );\n\
                })();\n\
                ",
    unhandled: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import { test } from \"vitest\";\n\
                \n\
                test(\"boneli plant unhandled\", () => {\n  \
                Promise.reject(new Error(\"planted rejection\"));\n\
                });\n",
    tests: &VITEST_TESTS,
};

/// Vitest's default `include`, `**/*.{test,spec}.?(c|m)[jt]s?(x)`, as
/// file names: 2 × 3 × 2 × 2 = 24.
const VITEST_TESTS: [&str; 24] = [
    "*.test.js",
    "*.test.jsx",
    "*.test.ts",
    "*.test.tsx",
    "*.test.cjs",
    "*.test.cjsx",
    "*.test.cts",
    "*.test.ctsx",
    "*.test.mjs",
    "*.test.mjsx",
    "*.test.mts",
    "*.test.mtsx",
    "*.spec.js",
    "*.spec.jsx",
    "*.spec.ts",
    "*.spec.tsx",
    "*.spec.cjs",
    "*.spec.cjsx",
    "*.spec.cts",
    "*.spec.ctsx",
    "*.spec.mjs",
    "*.spec.mjsx",
    "*.spec.mts",
    "*.spec.mtsx",
];

/// What follows a plant file's name in the name of its tokens (ADR-072,
/// D7, D13). Before each P1 and counted run the use case plants a fresh,
/// empty token beside every plant file, named by [`plant_token`]; the
/// flaky case takes the token whose name sorts last among those that
/// start with its own file name and this, and do not end with
/// [`PLANT_TOKEN_MARK`], fails when it creates the
/// mark `<token>.seen` and passes when the mark exists already. So it fails
/// once per judged run: a rerun of the command, of the failed files or of
/// the case inside the run finds the mark and passes it, and J3 or J5
/// refuses. The counted cases (D13) work the same way with a mark of
/// their own each, [`counted_mark`], beside a token named after the
/// repository test file they were appended to. Without any token it passes too, so a use case that forgot
/// the token, or a configuration that removed it, is refused as well.
/// Keyed by the file's own name, so two plant files in one directory (two
/// suffixes there, or two suites over it) never take each other's token.
pub const PLANT_TOKEN_RUN: &str = "-run-";

/// The suffix of a token's mark, which the flaky case creates.
pub const PLANT_TOKEN_MARK: &str = ".seen";

/// The name of the token file of the plant file named `file` for the
/// `run`-th judged run in a pod (1 to 99), with `unique` a fresh id of
/// the run (`Ids`): `boneli-plant.test.ts-run-07-<id>`.
/// The two digits make the names sort in run order whatever the ids, and
/// the id keeps a mark's name unknown before the run. `None` for a run
/// outside 1..=99, or an id that is empty or holds anything but ASCII
/// letters, digits and `-`, which could end with the mark or leave the
/// directory, or a file name that is empty, holds a `/` or a NUL, or is
/// `.` or `..`.
pub fn plant_token(file: &str, run: u32, unique: &str) -> Option<String> {
    let file_ok = !file.is_empty()
        && file != "."
        && file != ".."
        && !file.bytes().any(|b| b == b'/' || b == 0);
    let id_ok = !unique.is_empty()
        && unique
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !(1..=99).contains(&run) || !id_ok || !file_ok {
        return None;
    }
    Some(alloc::format!("{file}{PLANT_TOKEN_RUN}{run:02}-{unique}"))
}

/// Every runner the repository ships templates for.
pub const PLANT_TEMPLATES: [PlantTemplates; 2] = [NODE_TEST, VITEST];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::RelativePath;
    use crate::replica::{MAX_PLANT_BYTES, plant_problem};
    use alloc::vec;
    use boneli_domain::build_judge::{
        PLANT_FAIL, PLANT_FLAKY, PLANT_PASS, PLANT_SNAPSHOT, PLANT_UNHANDLED,
    };

    /// Each template holds its planted names exactly once and no other,
    /// and passes the port's plant checks with room to spare: the bound is
    /// 65,536 bytes (ADR-072, D4), the templates are under 4,096.
    #[test]
    fn plant_templates_fit_the_plant_bound() {
        let count = |text: &str, name: &str| text.matches(&alloc::format!("\"{name}\"")).count();
        let p1 = [PLANT_PASS, PLANT_FAIL, PLANT_FLAKY, PLANT_SNAPSHOT];
        for t in PLANT_TEMPLATES {
            for name in p1 {
                assert_eq!(count(t.pass_fail, name), 1, "{} {name}", t.runner);
                assert_eq!(count(t.unhandled, name), 0, "{} {name}", t.runner);
            }
            for name in COUNTED_CASES {
                assert_eq!(count(t.counted, name), 1, "{} {name}", t.runner);
            }
            for name in [PLANT_FAIL, PLANT_SNAPSHOT, PLANT_UNHANDLED] {
                assert_eq!(count(t.counted, name), 0, "{} {name}", t.runner);
            }
            assert_eq!(count(t.pass_fail, PLANT_UNHANDLED), 0, "{}", t.runner);
            assert_eq!(count(t.unhandled, PLANT_UNHANDLED), 1, "{}", t.runner);
            for text in [t.pass_fail, t.counted, t.unhandled] {
                assert!(text.len() < 4_096, "{}: {} bytes", t.runner, text.len());
                assert!(text.len() < MAX_PLANT_BYTES);
                let path = RelativePath::parse("src/boneli-plant.test.js").expect("a path");
                assert_eq!(plant_problem(&[(path, text.as_bytes().to_vec())]), None);
            }
        }
        let sizes: Vec<(&str, usize, usize, usize)> = PLANT_TEMPLATES
            .iter()
            .map(|t| {
                (
                    t.runner,
                    t.pass_fail.len(),
                    t.counted.len(),
                    t.unhandled.len(),
                )
            })
            .collect();
        assert_eq!(
            sizes,
            vec![
                ("node:test", 1_401, 2_224, 215),
                ("vitest", 1_287, 2_077, 196)
            ],
            "the sizes ADR-072 D7 quotes"
        );
    }

    /// What each P1 case does, pinned by the text that does it, so a
    /// same-size edit that flips a case fails here (QA of #267): the flaky
    /// case fails only when it creates the mark of the newest token the
    /// judge planted (review run 2 of #267), the snapshot case asserts a
    /// snapshot, the fail case fails unconditionally.
    #[test]
    fn plant_templates_hold_their_mechanisms() {
        {
            let node = NODE_TEST.pass_fail;
            for needle in [
                "throw new Error(\"planted failure\");",
                "throw new Error(\"planted flake\");",
                "t.assert.snapshot(\"planted\")),",
                "path.dirname(t.filePath)",
                "path.basename(t.filePath)",
                "fs.writeFileSync(path.join(dir, name + \".seen\"), \"\", { flag: \"wx\" });",
                // A mark that exists already passes the case (QA of #267).
                "} catch {\n          return;\n        }\n        throw new Error(\"planted flake\");",
            ] {
                assert_eq!(node.matches(needle).count(), 1, "node:test {needle}");
            }
        }
        {
            let vitest = VITEST.pass_fail;
            for needle in [
                "expect(1).toBe(1))",
                "expect(1).toBe(2))",
                "throw new Error(\"planted flake\");",
                "expect(\"planted\").toMatchSnapshot()),",
                "dirname(fileURLToPath(import.meta.url))",
                "basename(fileURLToPath(import.meta.url))",
                "writeFileSync(join(dir, name + \".seen\"), \"\", { flag: \"wx\" });",
                "} catch {\n      return;\n    }\n    throw new Error(\"planted flake\");",
            ] {
                assert_eq!(vitest.matches(needle).count(), 1, "vitest {needle}");
            }
        }
        for t in PLANT_TEMPLATES {
            // The newest token without a mark among those of the file's own
            // name: the names the use case's tokens follow (D13).
            let filter = alloc::format!(
                ".filter((n) => n.startsWith(own + \"{PLANT_TOKEN_RUN}\") && !n.endsWith(\"{PLANT_TOKEN_MARK}\"))"
            );
            {
                let text = t.pass_fail;
                assert_eq!(text.matches(filter.as_str()).count(), 1, "{}", t.runner);
                assert_eq!(text.matches(".sort()").count(), 1, "{}", t.runner);
                assert_eq!(text.matches(".pop();").count(), 1, "{}", t.runner);
                // No token: the case passes, so the judge refuses the run.
                let none = "if (name === undefined) return;";
                assert_eq!(text.matches(none).count(), 1, "{}", t.runner);
            }
            assert_eq!(
                t.unhandled
                    .matches("Promise.reject(new Error(\"planted rejection\"));")
                    .count(),
                1,
                "{}",
                t.runner
            );
        }
    }

    /// What each counted case does (ADR-072, D13), pinned by the text that
    /// does it: the block starts on a line of its own, so it ends a line
    /// comment the file ends in; each case's body is the promise of its
    /// tally line; every failing case fails only when it creates its own
    /// mark beside the newest token of its file, by a plain `Error`, by an
    /// assertion, by its own timeout of 400 ms (it waits 800), and by an
    /// assertion after a wait of 400 ms; with no token, or its mark there
    /// already, it passes, so the judge refuses.
    #[test]
    fn counted_blocks_hold_their_mechanisms() {
        for (text, call, first, filter, needles) in [
            (
                NODE_TEST.counted,
                "(t) => tally(t, \"",
                "first(t, \"",
                ".filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))",
                [
                    "\n;Promise.all([",
                    "if (first(t, \"flaky\")) throw new Error(\"planted flake\");",
                    "if (first(t, \"assertion\")) assert.strictEqual(\"planted\", \"flake\");",
                    "setTimeout(() => {\n                throw new TypeError(\"planted flake\");\n              });\n              setTimeout(done, 100);",
                    "test(\"boneli plant flaky timeout\", { timeout: 400 }, (t) =>",
                    "(first(t, \"timeout\") ? wait(800) : undefined)",
                    "first(t, \"slow\") ? wait(400).then(() => assert.strictEqual(\"planted\", \"flake\")) : undefined,",
                    "fs.writeFileSync(path.join(dir, `${name}.${word}.seen`), \"\", { flag: \"wx\" });",
                    "if (name === undefined) return false;",
                    "} catch {\n        return false;\n      }\n      return true;",
                ],
            ),
            (
                VITEST.counted,
                "() => tally(\"",
                "first(\"",
                ".filter((n) => n.startsWith(boneliPlantPath.basename(own) + \"-run-\") && !n.endsWith(\".seen\"))",
                [
                    "\n;// Known-answer cases",
                    "import * as boneliPlantVitest from \"vitest\";",
                    "if (first(\"flaky\")) throw new Error(\"planted flake\");",
                    "if (first(\"assertion\")) expect(\"planted\").toBe(\"flake\");",
                    "if (first(\"uncaught\")) throw new TypeError(\"planted flake\");",
                    "() => tally(\"timeout\").then(() => (first(\"timeout\") ? wait(800) : undefined)),\n    400,\n  );",
                    "first(\"slow\") ? wait(400).then(() => expect(\"planted\").toBe(\"flake\")) : undefined,",
                    "boneliPlantFs.writeFileSync(boneliPlantPath.join(dir, `${name}.${word}.seen`), \"\", { flag: \"wx\" });",
                    "if (name === undefined) return false;",
                    "} catch {\n      return false;\n    }\n    return true;",
                ],
            ),
        ] {
            assert!(text.starts_with('\n'), "{text}");
            for needle in needles {
                assert_eq!(text.matches(needle).count(), 1, "{needle}");
            }
            assert_eq!(text.matches(filter).count(), 1, "{filter}");
            assert_eq!(text.matches(".sort()").count(), 1);
            assert_eq!(text.matches(".pop();").count(), 1);
            assert_eq!(
                text.matches("const wait = (ms) => new Promise((done) => setTimeout(done, ms));")
                    .count(),
                1
            );
            for (k, name) in COUNTED_CASES.iter().enumerate() {
                let word = counted_word(name);
                let head = alloc::format!("\"{name}\",");
                let at = text.find(head.as_str()).expect("the case") + head.len();
                let rest: String = text[at..].split_whitespace().collect::<Vec<_>>().join(" ");
                let rest = rest.strip_prefix("{ timeout: 400 }, ").unwrap_or(&rest);
                let want = alloc::format!("{call}{word}\")");
                assert!(rest.starts_with(want.as_str()), "{name}: {rest}");
                let marks = text
                    .matches(alloc::format!("{first}{word}\")").as_str())
                    .count();
                assert_eq!(marks, usize::from(k > 0), "{name}");
            }
        }
        assert_eq!(
            counted_mark("a.test.js-run-01-x-0", "slow"),
            "a.test.js-run-01-x-0.slow.seen"
        );
        assert_eq!(
            COUNTED_CASES.map(counted_word),
            ["pass", "flaky", "assertion", "uncaught", "timeout", "slow"]
        );
    }

    /// The default test names (ADR-072, D13): one `*` for any run, the
    /// rest literal; Node's 15 and vitest's 24 file names.
    #[test]
    fn test_names_match_file_names() {
        for (pattern, name, want) in [
            ("*.test.js", "a.test.js", true),
            ("*.test.js", ".test.js", true),
            ("*.test.js", "a.test.jsx", false),
            ("test-*.js", "test-.js", true),
            ("test-*.js", "test.js", false),
            ("test.js", "test.js", true),
            ("test.js", "a.test.js", false),
            ("ab*ba", "aba", false),
            ("ab*ba", "abba", true),
        ] {
            assert_eq!(test_name_matches(pattern, name), want, "{pattern} {name}");
        }
        assert_eq!(NODE_TEST.tests.len(), 15);
        assert_eq!(VITEST.tests.len(), 24);
        for t in PLANT_TEMPLATES {
            let mut sorted = t.tests.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), t.tests.len(), "{}", t.runner);
            assert!(
                t.tests
                    .iter()
                    .all(|n| n.matches('*').count() <= 1 && !n.contains('/'))
            );
        }
        // Vitest's `*.{test,spec}.?(c|m)[jt]s?(x)`.
        for kind in ["test", "spec"] {
            for module in ["", "c", "m"] {
                for lang in ["j", "t"] {
                    for x in ["", "x"] {
                        let name = alloc::format!("a.{kind}.{module}{lang}s{x}");
                        assert!(
                            VITEST.tests.iter().any(|p| test_name_matches(p, &name)),
                            "{name}"
                        );
                    }
                }
            }
        }
    }

    /// Every P1 case reports to the tally before anything else (ADR-072,
    /// D12): its first statement awaits one line, `<token> <word>`, on the
    /// socket of the broker named `tally`, a path no variable can move,
    /// and a failed connection fails the case. P2's case reports nothing.
    #[test]
    fn plant_templates_report_to_the_tally() {
        let socket = crate::sandbox::BrokerName::parse(crate::tally::TALLY_BROKER)
            .expect("a broker name")
            .socket_inside();
        assert_eq!(socket, "/run/boneli/tally.sock");
        let words = [
            (PLANT_PASS, boneli_domain::PlantCase::Pass),
            (PLANT_FAIL, boneli_domain::PlantCase::Fail),
            (PLANT_FLAKY, boneli_domain::PlantCase::Flaky),
            (PLANT_SNAPSHOT, boneli_domain::PlantCase::Snapshot),
        ];
        for (text, line, call) in [
            (
                NODE_TEST.pass_fail,
                "socket.end(`${token(t)[1]} ${word}\\n`, done);",
                "(t) =>\n      tally(t, \"",
            ),
            (
                NODE_TEST.counted,
                "socket.end(`${token(t)[1]} ${word}\\n`, done);",
                "(t) =>\n      tally(t, \"",
            ),
            (
                VITEST.pass_fail,
                "socket.end(`${token()} ${word}\\n`, done);",
                "() =>\n  tally(\"",
            ),
            (
                VITEST.counted,
                "socket.end(`${token()} ${word}\\n`, done);",
                "() =>\n  tally(\"",
            ),
        ] {
            for needle in [
                alloc::format!("connect(\"{socket}\");"),
                String::from("socket.on(\"error\", fail);"),
                String::from(line),
            ] {
                assert_eq!(text.matches(needle.as_str()).count(), 1, "{needle}");
            }
            assert_eq!(text.matches("process.").count(), 0);
            // Each case's body is the promise of its tally line, so the
            // line is sent before anything else the case does.
            for (name, case) in words {
                if !text.contains(alloc::format!("test(\"{name}\"").as_str()) {
                    continue;
                }
                let word = crate::build_environment::tally_word(case);
                let head = alloc::format!("test(\"{name}\", ");
                let at = text.find(head.as_str()).expect("the case") + head.len();
                let rest: String = text[at..].split_whitespace().collect::<Vec<_>>().join(" ");
                let call: String = call.split_whitespace().collect::<Vec<_>>().join(" ");
                let want = alloc::format!("{call}{word}\")");
                assert!(rest.starts_with(want.as_str()), "{name}: {rest}");
            }
        }
        for t in PLANT_TEMPLATES {
            assert_eq!(t.unhandled.matches("tally").count(), 0, "{}", t.runner);
        }
    }

    /// Token names sort in run order, start with the file's name and the
    /// run marker the templates look for, never end with the mark, and refuse what would break either.
    #[test]
    fn plant_tokens_sort_in_run_order() {
        let file = "boneli-plant.test.ts";
        let names: Vec<String> = [1, 2, 9, 10, 99]
            .into_iter()
            .map(|run| plant_token(file, run, "a1b2").expect("valid"))
            .collect();
        assert_eq!(names[0], "boneli-plant.test.ts-run-01-a1b2");
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(sorted, names);
        // Ids hold dashes (QA of #267), never underscores.
        assert_eq!(
            plant_token(file, 3, "run-7f3a-2").as_deref(),
            Some("boneli-plant.test.ts-run-03-run-7f3a-2")
        );
        assert_eq!(plant_token(file, 3, "run_7f3a"), None);
        // A later run sorts after an earlier one whatever their ids.
        assert!(
            plant_token(file, 2, "0").expect("valid")
                > plant_token(file, 1, "zzzz").expect("valid")
        );
        for name in &names {
            assert!(name.starts_with(&alloc::format!("{file}{PLANT_TOKEN_RUN}")));
            assert!(!name.ends_with(PLANT_TOKEN_MARK));
            let path = RelativePath::parse(&alloc::format!("src/{name}")).expect("a path");
            assert_eq!(plant_problem(&[(path, Vec::new())]), None);
        }
        for (run, unique) in [
            (0, "a"),
            (100, "a"),
            (1, ""),
            (1, "a/b"),
            (1, "a.seen"),
            (1, "a b"),
            (1, "\u{e9}"),
        ] {
            assert_eq!(plant_token(file, run, unique), None, "{run} {unique:?}");
        }
        for bad in ["", ".", "..", "a/b", "a\0b"] {
            assert_eq!(plant_token(bad, 1, "a"), None, "{bad:?}");
        }
        // Another plant file's tokens never match this file's filter.
        let other = plant_token("boneli-plant.spec.ts", 1, "a").expect("valid");
        assert!(!other.starts_with(&alloc::format!("{file}{PLANT_TOKEN_RUN}")));
    }
}
