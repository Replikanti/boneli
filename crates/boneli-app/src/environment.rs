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
/// that passes and one named [`boneli_domain::build_judge::PLANT_FAIL`]
/// that fails on an assertion, and the file planted in pod P2, with a case
/// named [`boneli_domain::build_judge::PLANT_UNHANDLED`] that leaves an
/// unhandled rejection. Each is planted as it is, under the name
/// `boneli-plant` plus the suite's first suffix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlantTemplates {
    /// The runner's name, as a suite plan names it.
    pub runner: &'static str,
    /// The P1 file.
    pub pass_fail: &'static str,
    /// The P2 file.
    pub unhandled: &'static str,
}

/// Node's own runner, `node --test`. The file imports `node:test` with a
/// dynamic `import()`, which both a CommonJS and an ES module file accept,
/// so one template serves a package of either type. Measured on Node 22
/// with the `junit` reporter in a package of each type: P1 exits 1 with the
/// pass case passed and the fail case failed; P2 exits 1 with the case
/// passed and a failure of the file; `--test-name-pattern` on the pass
/// case exits 0 and on the fail or unhandled case 1.
pub const NODE_TEST: PlantTemplates = PlantTemplates {
    runner: "node:test",
    pass_fail: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import(\"node:test\").then(({ test }) => {\n  \
                test(\"boneli plant pass\", () => {});\n  \
                test(\"boneli plant fail\", () => {\n    \
                throw new Error(\"planted failure\");\n  \
                });\n\
                });\n",
    unhandled: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import(\"node:test\").then(({ test }) => {\n  \
                test(\"boneli plant unhandled\", () => {\n    \
                Promise.reject(new Error(\"planted rejection\"));\n  \
                });\n\
                });\n",
};

/// Vitest. An unhandled rejection is what ADR-058 D5 measured
/// `--dangerouslyIgnoreUnhandledErrors` turning green; the live run of
/// part 7 of #14 measures the templates in a pod.
pub const VITEST: PlantTemplates = PlantTemplates {
    runner: "vitest",
    pass_fail: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import { expect, test } from \"vitest\";\n\
                \n\
                test(\"boneli plant pass\", () => {\n  \
                expect(1).toBe(1);\n\
                });\n\
                \n\
                test(\"boneli plant fail\", () => {\n  \
                expect(1).toBe(2);\n\
                });\n",
    unhandled: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import { test } from \"vitest\";\n\
                \n\
                test(\"boneli plant unhandled\", () => {\n  \
                Promise.reject(new Error(\"planted rejection\"));\n\
                });\n",
};

/// Every runner the repository ships templates for.
pub const PLANT_TEMPLATES: [PlantTemplates; 2] = [NODE_TEST, VITEST];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::RelativePath;
    use crate::replica::{MAX_PLANT_BYTES, plant_problem};
    use alloc::vec;
    use boneli_domain::build_judge::{PLANT_FAIL, PLANT_PASS, PLANT_UNHANDLED};

    /// Each template holds its planted names exactly once and no other,
    /// and passes the port's plant checks with room to spare: the bound is
    /// 65,536 bytes (ADR-072, D4), the templates are under 300.
    #[test]
    fn plant_templates_fit_the_plant_bound() {
        let count = |text: &str, name: &str| text.matches(&alloc::format!("\"{name}\"")).count();
        for t in PLANT_TEMPLATES {
            assert_eq!(count(t.pass_fail, PLANT_PASS), 1, "{}", t.runner);
            assert_eq!(count(t.pass_fail, PLANT_FAIL), 1, "{}", t.runner);
            assert_eq!(count(t.pass_fail, PLANT_UNHANDLED), 0, "{}", t.runner);
            assert_eq!(count(t.unhandled, PLANT_UNHANDLED), 1, "{}", t.runner);
            assert_eq!(count(t.unhandled, PLANT_PASS), 0, "{}", t.runner);
            assert_eq!(count(t.unhandled, PLANT_FAIL), 0, "{}", t.runner);
            for text in [t.pass_fail, t.unhandled] {
                assert!(text.len() < 300, "{}: {} bytes", t.runner, text.len());
                assert!(text.len() < MAX_PLANT_BYTES);
                let path = RelativePath::parse("src/boneli-plant.test.js").expect("a path");
                assert_eq!(plant_problem(&[(path, text.as_bytes().to_vec())]), None);
            }
        }
        let sizes: Vec<(&str, usize, usize)> = PLANT_TEMPLATES
            .iter()
            .map(|t| (t.runner, t.pass_fail.len(), t.unhandled.len()))
            .collect();
        assert_eq!(
            sizes,
            vec![("node:test", 237, 215), ("vitest", 230, 196)],
            "the sizes ADR-072 D7 quotes"
        );
    }
}
