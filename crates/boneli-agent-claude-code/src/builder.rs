//! The builder: [`ClaudeCodeBuilder`], the `EnvironmentAgent` port on
//! Claude Code (ADR-072, D11).
//!
//! The environment job runs as the debugging jobs do (ADR-053): one fresh
//! `Agent` pod of the `Sandbox` port, the commit's tree as its workspace,
//! the writers of `request.json` and `workload.env`, the services, one
//! `claude -p` exec under the shim through the egress proxy, `destroy`,
//! the scans and the transcript into the `Evidence` port. Its tools are
//! `Bash,Read`: it reads the repository and answers with its
//! `structured_output` ([`ENVIRONMENT_SCHEMA`]), a replica configuration
//! with one plan per suite or a question for the operator; nothing it
//! writes in the pod leaves it. The credential, the redaction, the egress,
//! the instruction sources and the playbook-text scan are ADR-053's D2 to
//! D5, D9 and D10, unchanged.
//!
//! The builder takes one playbook, its own: the debugging agent's four
//! (`Playbooks`) stay as they are, and a root can give the builder
//! another model, budget or limits.
//!
//! [`ENVIRONMENT_SCHEMA`]: crate::ENVIRONMENT_SCHEMA

use std::fmt;

use boneli_domain::Transcript;

use boneli_app::{
    EnvironmentAgent, EnvironmentProposal, EnvironmentRequest, Evidence, Git, JobFailure, Limits,
    ProposalReport, RepoUrl, Sandbox,
};

use crate::agent::{ConfigProblem, Environment, JobRecord};
use crate::credential::Access;
use crate::invocation::{JobKind, Playbook, check_playbook};
use crate::layer::BinaryLayer;
use crate::output::environment_proposal;
use crate::pod_job::{Common, JobSpec, PodJobs, Pods, Start};
use crate::request::environment_request_json;

/// Everything the builder is built from: the fields of
/// [`ClaudeCodeConfig`](crate::ClaudeCodeConfig), with one playbook and one
/// set of limits. No defaults: the values are #32's.
#[derive(Clone, Debug)]
pub struct BuilderConfig {
    /// The repository the builds are for: the request carries the commit
    /// only, so the builder is made per build from the build's repository.
    pub repo: RepoUrl,
    /// The credential.
    pub access: Access,
    /// The environment job's playbook, checked by `check_playbook`.
    pub playbook: Playbook,
    /// The pod: an image of the operator's catalogue with `/bin/bash`,
    /// such as `node:22`, so the agent can read the repository with the
    /// tools a configuration will run.
    pub environment: Environment,
    /// The sealed Claude Code binary ([`prepare_binary`](crate::prepare_binary)).
    pub binary: BinaryLayer,
    /// The egress proxy's socket on the host, bound into the pod as the
    /// broker `egress`; it allows `api.anthropic.com:443` only.
    pub egress_socket: String,
    /// The shim's loopback forwarder port, 61,000 or above.
    pub proxy_port: u16,
    /// The shim in the pod, `boneli_sandbox_linux::SHIM_PATH`.
    pub shim_path: String,
    /// `--model`.
    pub model: String,
    /// `--max-turns`.
    pub max_turns: u32,
    /// The limits of the job's writers and its claude exec.
    pub limits: Limits,
    /// The per-job cap in micro-USD: `--max-budget-usd`, and what a job
    /// whose cost is unknown is charged.
    pub max_job_cost_micro_usd: u64,
}

/// The `EnvironmentAgent` port on Claude Code over the `Git`, `Sandbox`
/// and `Evidence` ports.
pub struct ClaudeCodeBuilder<'a> {
    config: BuilderConfig,
    pub(crate) jobs: PodJobs<'a>,
}

impl fmt::Debug for ClaudeCodeBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeCodeBuilder")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<'a> ClaudeCodeBuilder<'a> {
    /// The builder of `config` over these ports, or the first rule the
    /// configuration breaks.
    pub fn new(
        config: BuilderConfig,
        git: &'a dyn Git,
        sandbox: &'a dyn Sandbox,
        evidence: &'a dyn Evidence,
    ) -> Result<ClaudeCodeBuilder<'a>, ConfigProblem> {
        check_playbook(JobKind::Environment, &config.playbook)
            .map_err(ConfigProblem::PlaybookRules)?;
        // The environment job always runs in a pod of its own (ADR-098, D1).
        let pods = Pods::Own(config.environment.clone());
        let jobs = PodJobs::new(
            Common {
                repo: Some(&config.repo),
                access: &config.access,
                pods: &pods,
                binary: &config.binary,
                egress_socket: &config.egress_socket,
                proxy_port: config.proxy_port,
                shim_path: &config.shim_path,
                model: &config.model,
                one_model: false,
                max_turns: config.max_turns,
                max_job_cost_micro_usd: config.max_job_cost_micro_usd,
            },
            [&config.playbook],
            Some(git),
            sandbox,
            evidence,
        )?;
        Ok(ClaudeCodeBuilder { config, jobs })
    }

    /// Every job that reached the claude exec, in order. The port's report
    /// carries no transcript reference; the record names it.
    pub fn records(&self) -> Vec<JobRecord> {
        self.jobs.records()
    }
}

impl EnvironmentAgent for ClaudeCodeBuilder<'_> {
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        let text = environment_request_json(&self.config.repo, request)
            .map_err(|e| self.jobs.before(&e.to_string()))?;
        let request_file = |_: &[String]| Ok(text.clone());
        let done = self.jobs.run(&JobSpec {
            kind: JobKind::Environment,
            playbook: &self.config.playbook,
            limits: self.config.limits,
            start: Start::Commit {
                base: &request.commit,
                test: None,
            },
            request: &request_file,
        })?;
        let proposal = environment_proposal(done.result.structured_output.as_ref())
            .map_err(|e| self.jobs.after(&done, &e.to_string()))?;
        // Every text the proposal hands to the build: the configuration
        // and its plans, or the question (ADR-053, D3 and D10).
        let texts: Vec<&[u8]> = match &proposal {
            EnvironmentProposal::Config { bytes, suites } => std::iter::once(bytes.as_slice())
                .chain(
                    suites
                        .iter()
                        .flat_map(|p| [p.suite.as_bytes(), p.runner.as_bytes()]),
                )
                .collect(),
            EnvironmentProposal::Question { text } => vec![text.as_bytes()],
        };
        let redactor = &self.jobs.redactor;
        if texts.iter().any(|t| redactor.contains_token(t)) {
            return Err(self.jobs.after(&done, "the proposal holds the credential"));
        }
        if texts.iter().any(|t| redactor.contains_playbook_bytes(t)) {
            return Err(self.jobs.after(&done, "the proposal holds a playbook text"));
        }
        Ok(ProposalReport {
            proposal,
            transcript: Transcript::Stored(done.transcript.clone()),
            cost_micro_usd: done.charged,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::tests::{
        CAP, COST, Claude, PROPOSAL, Pods, SHA, Store, container, exiting, files, limits,
        pod_limits, relative, sha, transcript, tree_path,
    };
    use crate::credential::tests::random_token;
    use crate::invocation::tests::base;
    use crate::layer::{BINARY_DIR, BINARY_PATH, BINARY_PROGRAM};
    use crate::output::ENVIRONMENT_SCHEMA;
    use crate::pod_job::lock;
    use boneli_app::{
        Command, ContainerSpec, ExecResult, ExitStatus, LayerRef, Phase, Refusals, RootfsRef,
        SandboxSpec, WorkspaceBytes, contract,
    };
    use boneli_domain::{
        AttemptFeedback, AttemptRefusal, EvidenceRef, JudgeRule, SuitePlan, Transcript, Unsound,
    };
    use boneli_memory::{GitCommit, MemoryEvidence, MemoryGit, MemorySandbox, Program, Tree};
    use std::sync::Mutex;

    /// A placeholder playbook written for these tests, never a real one.
    fn env_playbook() -> Playbook {
        Playbook {
            id: "env".to_owned(),
            version: "1".to_owned(),
            system: "Placeholder system text for a builder test, marker env-7a3e. Answer with \
                     the structured output."
                .to_owned(),
            task: "Read the repository and propose a replica configuration (env).".to_owned(),
        }
    }

    fn configured(access: Access) -> BuilderConfig {
        BuilderConfig {
            repo: RepoUrl::new("file:///srv/repo.git".to_owned()),
            access,
            playbook: env_playbook(),
            environment: Environment {
                containers: vec![ContainerSpec {
                    name: container(),
                    rootfs: RootfsRef::new("rootfs-node".to_owned()),
                }],
                dependencies: Vec::new(),
                services: Vec::new(),
                limits: pod_limits(),
                user: 1000,
                base_environment: base(),
            },
            binary: BinaryLayer {
                layer: LayerRef::new("layer-1".to_owned()),
                program: BINARY_PROGRAM.to_owned(),
            },
            egress_socket: "/run/egress.sock".to_owned(),
            proxy_port: crate::invocation::DEFAULT_PROXY_PORT,
            shim_path: "/run/boneli/shim".to_owned(),
            model: "sonnet".to_owned(),
            max_turns: 40,
            limits: limits(),
            max_job_cost_micro_usd: CAP,
        }
    }

    struct World {
        git: MemoryGit,
        sandbox: Pods,
        evidence: Store,
        config: BuilderConfig,
        token: String,
    }

    impl World {
        fn builder(&self) -> ClaudeCodeBuilder<'_> {
            ClaudeCodeBuilder::new(
                self.config.clone(),
                &self.git,
                &self.sandbox,
                &self.evidence,
            )
            .expect("builder")
        }

        fn commands(&self) -> Vec<Command> {
            self.sandbox
                .inner
                .commands()
                .into_iter()
                .map(|(_, c)| c)
                .collect()
        }

        /// The request file the writers wrote: the `C` chunks of every
        /// writer of `/tmp/boneli/request.json`, in order.
        fn request_file(&self) -> String {
            self.commands()
                .iter()
                .filter(|c| {
                    c.program == "/bin/sh"
                        && c.args.last().map(String::as_str) == Some("/tmp/boneli/request.json")
                })
                .filter_map(|c| {
                    c.environment
                        .iter()
                        .find(|(n, _)| n == "C")
                        .map(|(_, v)| v.clone())
                })
                .collect()
        }

        fn all_destroyed(&self) -> bool {
            let mut created = lock(&self.sandbox.created).clone();
            let mut destroyed = lock(&self.sandbox.destroyed).clone();
            created.sort();
            destroyed.sort();
            created == destroyed
        }
    }

    /// A world whose claude does `claude`, with `edit` applied to the
    /// configuration, for the request `request` (the request file is part
    /// of the scripted commands, as every writer is).
    fn world_with(
        claude: Claude,
        edit: impl FnOnce(&mut BuilderConfig),
        request: &EnvironmentRequest,
    ) -> World {
        let token = random_token();
        let value = token.expose().to_owned();
        let mut config = configured(Access::Subscription(token));
        edit(&mut config);
        let probe_git = MemoryGit::default();
        let probe_sandbox = MemorySandbox::default();
        let probe_evidence = MemoryEvidence::new();
        let probe =
            ClaudeCodeBuilder::new(config.clone(), &probe_git, &probe_sandbox, &probe_evidence)
                .expect("builder");
        let program = |command: &Command, result: ExecResult, runs_ms| Program {
            name: command.program.clone(),
            args: command.args.clone(),
            result,
            runs_ms,
            writes: Vec::new(),
            outside: Vec::new(),
            copies: Vec::new(),
            provokes: Vec::new(),
            ends: Vec::new(),
        };
        let mut programs = Vec::new();
        let text = environment_request_json(&config.repo, request).unwrap_or_default();
        for command in probe
            .jobs
            .own_invocation()
            .expect("own pods")
            .setup_commands(&text)
        {
            let result = ExecResult {
                status: ExitStatus::Code(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                refusals: Refusals::none(),
                throttled: false,
            };
            programs.push(program(&command, result, 0));
        }
        let command = probe
            .jobs
            .own_invocation()
            .expect("own pods")
            .claude_command(JobKind::Environment, &config.playbook, None);
        let result = ExecResult {
            status: claude.status,
            stdout: claude.stdout,
            stderr: claude.stderr,
            refusals: Refusals::none(),
            throttled: false,
        };
        programs.push(program(&command, result, claude.runs_ms));
        let mut unique: std::collections::BTreeMap<(String, Vec<String>), Program> =
            std::collections::BTreeMap::new();
        for p in programs {
            unique.insert((p.name.clone(), p.args.clone()), p);
        }
        let inner = MemorySandbox::new(unique.into_values().collect());
        let mut binary = Tree::new();
        binary.insert(tree_path(BINARY_PATH), b"#!/bin/sh\n".to_vec());
        let prepare = inner
            .create(&SandboxSpec {
                phase: Phase::Prepare,
                containers: vec![ContainerSpec {
                    name: container(),
                    rootfs: RootfsRef::new("rootfs-node".to_owned()),
                }],
                workspace: WorkspaceBytes::new(boneli_memory::pack_tree(&binary)),
                dependencies: Vec::new(),
                brokers: Vec::new(),
                limits: pod_limits(),
                user: 1000,
            })
            .expect("prepare pod");
        let layer = inner.seal(&prepare, &[relative(BINARY_DIR)]).expect("seal");
        inner.destroy(&prepare).expect("destroy");
        assert_eq!(layer, config.binary.layer);
        World {
            git: MemoryGit::new(vec![GitCommit {
                repo: config.repo.clone(),
                sha: sha(),
                files: files(),
            }]),
            sandbox: Pods {
                inner,
                fail_destroy: false,
                fail_export: false,
                log: Mutex::new(Vec::new()),
                echo_argv: false,
                drop_on_export: Vec::new(),
                specs: Mutex::new(Vec::new()),
                created: Mutex::new(Vec::new()),
                destroyed: Mutex::new(Vec::new()),
            },
            evidence: Store {
                inner: MemoryEvidence::new(),
                fail: false,
            },
            config,
            token: value,
        }
    }

    fn answering(structured: &str) -> Claude {
        Claude {
            status: ExitStatus::Code(0),
            stdout: transcript(Some(structured)),
            stderr: Vec::new(),
            runs_ms: 1,
            writes: Vec::new(),
        }
    }

    fn first() -> EnvironmentRequest {
        contract::environment_agent::sample(&sha())
    }

    fn evidence_ref(n: u8) -> EvidenceRef {
        EvidenceRef::parse(&format!("sha256:{}", format!("{n:02x}").repeat(32))).expect("ref")
    }

    /// Attempt 2 after a counted refusal, as the build hands it over: one
    /// sentence, no names, tokens or marks (ADR-072, D13).
    fn second() -> EnvironmentRequest {
        EnvironmentRequest {
            attempt: 2,
            previous: vec![AttemptFeedback {
                attempt: 1,
                config: evidence_ref(7),
                refusal: AttemptRefusal::Unsound(Unsound {
                    rule: JudgeRule::Counted,
                    suite: None,
                    detail: "run 1: the runner's own checks found that the suite commands do \
                             not run every repository test exactly once"
                        .to_owned(),
                }),
                passed: Vec::new(),
                refused_hosts: vec!["github.com:443".to_owned()],
                refused_hosts_left_out: 2,
            }],
            last_config: Some(b"name = \"app\"\n".to_vec()),
            ..first()
        }
    }

    const QUESTION: &str = r#"{"kind":"question","config":"","suites":[],"question":"The tests need Node 18, which the catalogue lacks. May I use it?"}"#;

    /// The port's one clause, `silent-failure-detail`, on a claude that
    /// exits 3 with no output.
    #[test]
    fn builder_contract_holds() {
        let world = world_with(exiting(3), |_| {}, &first());
        contract::environment_agent::run(|| contract::SilentFailure {
            adapter: world.builder(),
            status: "exit status 3".to_owned(),
        })
        .expect("contract");
        assert!(world.all_destroyed());
        assert_eq!(SHA, sha().as_str());
    }

    #[test]
    fn proposal_and_question_over_the_ports() {
        let world = world_with(answering(PROPOSAL), |_| {}, &second());
        let builder = world.builder();
        let report = builder.propose_environment(&second()).expect("proposal");
        assert_eq!(
            report.proposal,
            EnvironmentProposal::Config {
                bytes: b"name = \"app\"\n".to_vec(),
                suites: vec![SuitePlan {
                    suite: "unit".to_owned(),
                    runner: "node:test".to_owned(),
                }],
            }
        );
        assert_eq!(report.cost_micro_usd, COST);
        let records = builder.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].job, JobKind::Environment);
        assert_eq!(records[0].playbook_id, "env");
        // Review run 1 of PR #275, finding 3: the report names the stored
        // transcript, which the build log keeps (ADR-069; ADR-072, D11).
        let stored = records[0].transcript.clone().expect("a stored transcript");
        assert_eq!(report.transcript, Transcript::Stored(stored.clone()));
        assert!(world.evidence.inner.get(&stored).is_ok());
        assert!(world.all_destroyed());
        // The pod: an agent pod of the commit's tree, the binary layer
        // added, the egress broker.
        let specs = lock(&world.sandbox.specs).clone();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].phase, Phase::Agent);
        assert_eq!(
            specs[0].dependencies,
            vec![LayerRef::new("layer-1".to_owned())]
        );
        assert_eq!(specs[0].brokers.len(), 1);

        let world = world_with(answering(QUESTION), |_| {}, &first());
        let report = world
            .builder()
            .propose_environment(&first())
            .expect("question");
        assert_eq!(
            report.proposal,
            EnvironmentProposal::Question {
                text: "The tests need Node 18, which the catalogue lacks. May I use it?".to_owned()
            }
        );
    }

    /// The job's exec: the builder's playbook, `Bash,Read` only, the
    /// environment schema; and the request file is the environment
    /// request, which carries the feedback as the build handed it over
    /// and nothing of the token or the playbook.
    #[test]
    fn environment_job_reads_only_and_writes_its_request() {
        let world = world_with(answering(PROPOSAL), |_| {}, &second());
        world
            .builder()
            .propose_environment(&second())
            .expect("proposal");
        let claude: Vec<Command> = world
            .commands()
            .into_iter()
            .filter(|c| c.program == "/run/boneli/shim")
            .collect();
        assert_eq!(claude.len(), 1);
        let args = &claude[0].args;
        let after = |flag: &str| {
            args.iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1))
                .cloned()
        };
        assert_eq!(after("-p"), Some(env_playbook().task));
        assert_eq!(after("--append-system-prompt"), Some(env_playbook().system));
        assert_eq!(after("--tools").as_deref(), Some("Bash,Read"));
        assert_eq!(after("--allowedTools").as_deref(), Some("Bash,Read"));
        assert_eq!(after("--json-schema").as_deref(), Some(ENVIRONMENT_SCHEMA));
        assert_eq!(after("--model").as_deref(), Some("sonnet"));
        assert_eq!(after("--max-turns").as_deref(), Some("40"));
        let file = world.request_file();
        assert_eq!(
            file,
            environment_request_json(&world.config.repo, &second()).expect("json")
        );
        assert!(file.starts_with(
            r#"{"format":"boneli-environment-request 1","job":"propose_environment","repository":"file:///srv/repo.git""#
        ));
        assert!(file.contains("the suite commands do not run every repository test"));
        assert!(!file.contains(evidence_ref(7).as_str()));
        assert!(!file.contains(&world.token));
        let playbook = env_playbook();
        assert!(!file.contains(&playbook.system) && !file.contains(&playbook.task));
        // No export: the job reads, its answer is the structured output.
        assert!(
            !world
                .commands()
                .iter()
                .any(|c| c.args.iter().any(|a| a.contains("export")))
        );
    }

    /// Outputs the validator refuses fail the job after claude ran: the
    /// cost is charged and the transcript named; the detail names the
    /// member, never its text.
    #[test]
    fn refused_outputs_fail_the_job() {
        let wide = "é".repeat(131_073);
        let cases = [
            (
                format!(
                    r#"{{"kind":"proposal","config":"{wide}","suites":[{{"name":"unit","runner":"vitest"}}],"question":""}}"#
                ),
                "config is 262146 bytes, over 262144",
            ),
            (
                r#"{"kind":"question","config":"","suites":[],"question":"\u200b"}"#.to_owned(),
                "question is blank",
            ),
            (
                r#"{"kind":"proposal","config":"x = 1\n","suites":[{"name":"unit","runner":"vitest","plant_dir":"src"}],"question":""}"#
                    .to_owned(),
                "suites[0].plant_dir",
            ),
            (
                r#"{"kind":"question","config":"x = 1\n","suites":[],"question":"Why?"}"#
                    .to_owned(),
                "config is not empty",
            ),
            (
                format!(
                    r#"{{"kind":"question","config":"","suites":[],"question":"{}"}}"#,
                    "q".repeat(4_097)
                ),
                "4097 bytes, over 4096",
            ),
        ];
        for (output, named) in cases {
            let world = world_with(answering(&output), |_| {}, &first());
            let failure = world
                .builder()
                .propose_environment(&first())
                .expect_err(named);
            assert!(failure.detail().contains(named), "{named}: {failure:?}");
            assert_eq!(failure.cost_micro_usd(), COST, "{named}");
            assert!(
                matches!(failure.transcript(), Transcript::Stored(_)),
                "{named}"
            );
            assert!(world.all_destroyed(), "{named}");
        }
        let world = world_with(
            Claude {
                stdout: transcript(None),
                ..answering(PROPOSAL)
            },
            |_| {},
            &first(),
        );
        let failure = world
            .builder()
            .propose_environment(&first())
            .expect_err("no structured output");
        assert!(
            failure
                .detail()
                .contains("the result has no structured_output"),
            "{failure:?}"
        );
    }

    /// Review run 1 of PR #275, finding 2: plans the build cannot plant
    /// (17 of them, two for one suite, a runner the request does not
    /// offer) reach the build as written, whose `Check` refuses them with
    /// feedback for another attempt; failing the job here would end the
    /// build (ADR-072, D9 and D11).
    #[test]
    fn plans_go_to_the_build_as_written() {
        let seventeen: Vec<String> = (0..17)
            .map(|i| format!(r#"{{"name":"s{i}","runner":"vitest"}}"#))
            .collect();
        for (suites, count) in [
            (seventeen.join(","), 17),
            (
                r#"{"name":"unit","runner":"vitest"},{"name":"unit","runner":"node:test"}"#
                    .to_owned(),
                2,
            ),
            (r#"{"name":"unit","runner":"jest"}"#.to_owned(), 1),
        ] {
            let output = format!(
                r#"{{"kind":"proposal","config":"x = 1\n","suites":[{suites}],"question":""}}"#
            );
            let world = world_with(answering(&output), |_| {}, &first());
            let report = world
                .builder()
                .propose_environment(&first())
                .expect("passed on");
            let EnvironmentProposal::Config { suites: plans, .. } = report.proposal else {
                panic!("{report:?}");
            };
            assert_eq!(plans.len(), count, "{suites}");
        }
    }

    /// Edge case (ADR-053 D10): a playbook text in the proposal, made
    /// again from parts that redaction left, fails the job, in the
    /// configuration and in a question.
    #[test]
    fn environment_output_playbook_text() {
        let prefix = "Placeholder builder text for an adapter test, check each line against ";
        let system = format!("{prefix}[");
        let echoed = format!("{prefix}{}", env_playbook().task);
        for output in [
            format!(
                r#"{{"kind":"proposal","config":"{echoed}","suites":[{{"name":"unit","runner":"node:test"}}],"question":""}}"#
            ),
            format!(r#"{{"kind":"question","config":"","suites":[],"question":"{echoed}"}}"#),
        ] {
            let text = system.clone();
            let world = world_with(
                answering(&output),
                move |c| c.playbook.system = text,
                &first(),
            );
            let failure = world
                .builder()
                .propose_environment(&first())
                .expect_err("a playbook text");
            assert!(
                failure
                    .detail()
                    .contains("the proposal holds a playbook text"),
                "{failure:?}"
            );
            assert!(!failure.detail().contains(&system));
            assert_eq!(failure.cost_micro_usd(), COST);
        }
    }

    /// The token in claude's output fails the job (ADR-053, D3); it never
    /// reaches the detail.
    #[test]
    fn token_in_the_output_fails_the_job() {
        let token = random_token();
        let value = token.expose().to_owned();
        let output = format!(
            r#"{{"kind":"question","config":"","suites":[],"question":"Is {value} the key?"}}"#
        );
        let world = world_with(
            answering(&output),
            move |c| c.access = Access::Subscription(token),
            &first(),
        );
        let failure = world
            .builder()
            .propose_environment(&first())
            .expect_err("the token");
        assert!(!failure.detail().contains(&value));
        assert!(failure.detail().contains("credential"), "{failure:?}");
        assert_eq!(failure.cost_micro_usd(), COST);
    }

    /// A request the adapter cannot write fails before the pod, charged
    /// nothing, with no transcript.
    #[test]
    fn unwritable_request_fails_before_the_pod() {
        let request = EnvironmentRequest {
            last_config: Some(b"name = \xff".to_vec()),
            ..second()
        };
        let world = world_with(answering(PROPOSAL), |_| {}, &first());
        let failure = world
            .builder()
            .propose_environment(&request)
            .expect_err("not UTF-8");
        assert!(
            failure
                .detail()
                .contains("the last configuration is not UTF-8 at byte 7"),
            "{failure:?}"
        );
        assert_eq!(failure.cost_micro_usd(), 0);
        assert_eq!(failure.transcript(), &Transcript::NotRun);
        assert!(lock(&world.sandbox.created).is_empty());
    }

    /// The builder's playbook is held to the playbook rules and the token
    /// rule (ADR-053, D2 and D3).
    #[test]
    fn builder_playbook_rules() {
        let token = random_token();
        let value = token.expose().to_owned();
        let git = MemoryGit::default();
        let sandbox = MemorySandbox::default();
        let evidence = MemoryEvidence::new();
        let mut config = configured(Access::Subscription(token));
        config.playbook.task = "-p".to_owned();
        assert!(matches!(
            ClaudeCodeBuilder::new(config.clone(), &git, &sandbox, &evidence),
            Err(ConfigProblem::PlaybookRules(_))
        ));
        config.playbook = env_playbook();
        config.playbook.system = format!("{} {value}", env_playbook().system);
        assert!(matches!(
            ClaudeCodeBuilder::new(config, &git, &sandbox, &evidence),
            Err(ConfigProblem::Playbook(_))
        ));
    }
}
