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
/// unhandled rejection, and the file every counted run carries (ADR-072,
/// D13): the pass and flaky cases of the P1 file and nothing else, so a
/// counted run fails exactly once per planted file, by the flaky case's
/// own mark. Each is planted as it is, beside the repository's tests of
/// its suite, under the name `boneli-plant` plus the suffix of the suite
/// those tests carry (ADR-072, D13). Every P1 and counted case first
/// reports its execution to the tally, one line `<token> <word>` on
/// `/run/boneli/tally.sock`, and fails when it cannot (ADR-072, D12); its
/// body is that line's promise with the case in its `then`, since the
/// core token scan bans `async` and `await` in this file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlantTemplates {
    /// The runner's name, as a suite plan names it.
    pub runner: &'static str,
    /// The P1 file.
    pub pass_fail: &'static str,
    /// The file of every counted run: the trial and both confirmations.
    pub counted: &'static str,
    /// The P2 file.
    pub unhandled: &'static str,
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
/// the socket every P1 case fails.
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
    counted: "// Known-answer file of the environment builder's judge (ADR-072, D7, D12, D13).\n\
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
                );\n  \
                },\n\
                );\n",
    unhandled: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import(\"node:test\").then(({ test }) => {\n  \
                test(\"boneli plant unhandled\", () => {\n    \
                Promise.reject(new Error(\"planted rejection\"));\n  \
                });\n\
                });\n",
};

/// Vitest. An unhandled rejection is what ADR-058 D5 measured
/// `--dangerouslyIgnoreUnhandledErrors` turning green; the flaky case,
/// which finds its directory by `import.meta.url`, is what `--retry` or a
/// rerun turns into a pass and the snapshot case what `-u`, or a run
/// without `CI` that writes new snapshots, turns into one (vitest's
/// documented behaviour, not measured here). The live run of part 8 of
/// #14 measures the templates in a pod.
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
    counted: "// Known-answer file of the environment builder's judge (ADR-072, D7, D12, D13).\n\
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
                );\n",
    unhandled: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import { test } from \"vitest\";\n\
                \n\
                test(\"boneli plant unhandled\", () => {\n  \
                Promise.reject(new Error(\"planted rejection\"));\n\
                });\n",
};

/// What follows a plant file's name in the name of its tokens (ADR-072,
/// D7, D13). Before each P1 and counted run the use case plants a fresh,
/// empty token beside every plant file, named by [`plant_token`]; the
/// flaky case takes the token whose name sorts last among those that
/// start with its own file name and this, and do not end with
/// [`PLANT_TOKEN_MARK`], fails when it creates the
/// mark `<token>.seen` and passes when the mark exists already. So it fails
/// once per judged run: a rerun of the command, of the failed files or of
/// the case inside the run finds the mark and passes it, and J3 or J5
/// refuses. Without any token it passes too, so a use case that forgot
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
    /// 65,536 bytes (ADR-072, D4), the templates are under 2,048.
    #[test]
    fn plant_templates_fit_the_plant_bound() {
        let count = |text: &str, name: &str| text.matches(&alloc::format!("\"{name}\"")).count();
        let p1 = [PLANT_PASS, PLANT_FAIL, PLANT_FLAKY, PLANT_SNAPSHOT];
        for t in PLANT_TEMPLATES {
            for name in p1 {
                assert_eq!(count(t.pass_fail, name), 1, "{} {name}", t.runner);
                assert_eq!(count(t.unhandled, name), 0, "{} {name}", t.runner);
            }
            for name in [PLANT_PASS, PLANT_FLAKY] {
                assert_eq!(count(t.counted, name), 1, "{} {name}", t.runner);
            }
            for name in [PLANT_FAIL, PLANT_SNAPSHOT, PLANT_UNHANDLED] {
                assert_eq!(count(t.counted, name), 0, "{} {name}", t.runner);
            }
            assert_eq!(count(t.pass_fail, PLANT_UNHANDLED), 0, "{}", t.runner);
            assert_eq!(count(t.unhandled, PLANT_UNHANDLED), 1, "{}", t.runner);
            for text in [t.pass_fail, t.counted, t.unhandled] {
                assert!(text.len() < 2_048, "{}: {} bytes", t.runner, text.len());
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
                ("node:test", 1_401, 1_155, 215),
                ("vitest", 1_287, 1_104, 196)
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
        for node in [NODE_TEST.pass_fail, NODE_TEST.counted] {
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
                let want = usize::from(
                    node == NODE_TEST.pass_fail
                        || !(needle.contains("planted failure") || needle.contains("snapshot")),
                );
                assert_eq!(node.matches(needle).count(), want, "node:test {needle}");
            }
        }
        for vitest in [VITEST.pass_fail, VITEST.counted] {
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
                let want = usize::from(
                    vitest == VITEST.pass_fail
                        || !(needle.contains("toBe(2)") || needle.contains("Snapshot")),
                );
                assert_eq!(vitest.matches(needle).count(), want, "vitest {needle}");
            }
        }
        for t in PLANT_TEMPLATES {
            // The newest token without a mark among those of the file's own
            // name: the names the use case's tokens follow (D13).
            let filter = alloc::format!(
                ".filter((n) => n.startsWith(own + \"{PLANT_TOKEN_RUN}\") && !n.endsWith(\"{PLANT_TOKEN_MARK}\"))"
            );
            for text in [t.pass_fail, t.counted] {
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
