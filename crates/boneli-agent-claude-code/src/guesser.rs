//! The guesser: [`ClaudeCodeGuesser`], the `ContaminationAgent` port on
//! Claude Code (ADR-115, D1).
//!
//! The probe job runs as the other jobs do (ADR-053): one fresh `Agent`
//! pod of the `Sandbox` port, the writers of `request.json` and
//! `workload.env`, the services, one `claude -p` exec under the shim
//! through the egress proxy, `destroy`, the scans and the transcript into
//! the `Evidence` port. Three things differ:
//!
//! - its workspace is empty ([`Start::Empty`]): the adapter has no `Git`
//!   port and no repository, so nothing of a tree reaches the pod and the
//!   model's answer can come only from the ticket in `request.json`
//!   ([`guess_request_json`]) and from what it remembers;
//! - its one tool is `Read` ([`Tools::ReadOnly`](crate::Tools)): it reads
//!   the request file and runs no command;
//! - the job fails unless the result's `modelUsage` names the configured
//!   `--model` byte for byte (ADR-115, D5): a probe record names the
//!   model the job ran under, and an alias such as `haiku` names different
//!   models over time, so its record could exclude or admit a case for a
//!   model that was never probed; a second key fails it too, and the
//!   job sets claude's two fallback switches
//!   ([`JobKind::environment`](crate::JobKind::environment)), so its
//!   answer comes from that one model (ADR-115, D6).
//!
//! The answer is the `structured_output` of [`GUESS_SCHEMA`], read by
//! [`guessed_paths`]; the domain's `judge_guess` judges it.
//!
//! [`GUESS_SCHEMA`]: crate::GUESS_SCHEMA
//! [`guessed_paths`]: crate::guessed_paths

use std::fmt;

use boneli_domain::Transcript;

use boneli_app::{
    ContaminationAgent, Evidence, GuessReport, GuessRequest, JobFailure, Limits, Sandbox,
};

use crate::agent::{ConfigProblem, Environment, JobRecord};
use crate::credential::Access;
use crate::invocation::{JobKind, Playbook, check_playbook};
use crate::layer::BinaryLayer;
use crate::output::guessed_paths;
use crate::pod_job::{Common, JobSpec, PodJobs, Pods, Start};
use crate::request::guess_request_json;

/// Everything the guesser is built from: the fields of
/// [`BuilderConfig`](crate::BuilderConfig) but the repository, which the
/// probe job never sees. No defaults: the values are the composition
/// root's.
#[derive(Clone, Debug)]
pub struct GuesserConfig {
    /// The credential.
    pub access: Access,
    /// The probe job's playbook, checked by `check_playbook`.
    pub playbook: Playbook,
    /// The pod: an image of the operator's catalogue, such as `node:22`.
    /// Its workspace is always empty.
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
    /// `--model`: the exact model id the records name (ADR-115, D5), never
    /// an alias. A job whose result's `modelUsage` does not name it fails.
    pub model: String,
    /// `--max-turns`.
    pub max_turns: u32,
    /// The limits of the job's writers and its claude exec.
    pub limits: Limits,
    /// The per-job cap in micro-USD: `--max-budget-usd`, and what a job
    /// whose cost is unknown is charged.
    pub max_job_cost_micro_usd: u64,
}

/// The `ContaminationAgent` port on Claude Code over the `Sandbox` and
/// `Evidence` ports; no `Git` port.
pub struct ClaudeCodeGuesser<'a> {
    config: GuesserConfig,
    pub(crate) jobs: PodJobs<'a>,
}

impl fmt::Debug for ClaudeCodeGuesser<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeCodeGuesser")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<'a> ClaudeCodeGuesser<'a> {
    /// The guesser of `config` over these ports, or the first rule the
    /// configuration breaks.
    pub fn new(
        config: GuesserConfig,
        sandbox: &'a dyn Sandbox,
        evidence: &'a dyn Evidence,
    ) -> Result<ClaudeCodeGuesser<'a>, ConfigProblem> {
        check_playbook(JobKind::GuessPaths, &config.playbook)
            .map_err(ConfigProblem::PlaybookRules)?;
        // The probe job always runs in a pod of its own, with an empty
        // workspace (ADR-115, D1).
        let pods = Pods::Own(config.environment.clone());
        let jobs = PodJobs::new(
            Common {
                repo: None,
                access: &config.access,
                pods: &pods,
                binary: &config.binary,
                egress_socket: &config.egress_socket,
                proxy_port: config.proxy_port,
                shim_path: &config.shim_path,
                model: &config.model,
                max_turns: config.max_turns,
                max_job_cost_micro_usd: config.max_job_cost_micro_usd,
            },
            [&config.playbook],
            None,
            sandbox,
            evidence,
        )?;
        Ok(ClaudeCodeGuesser { config, jobs })
    }

    /// Every job that reached the claude exec, in order: the turns, the
    /// `modelUsage` keys and the charge of each probe.
    pub fn records(&self) -> Vec<JobRecord> {
        self.jobs.records()
    }
}

impl ContaminationAgent for ClaudeCodeGuesser<'_> {
    fn model(&self) -> &str {
        &self.config.model
    }

    fn guess_paths(&self, request: &GuessRequest) -> Result<GuessReport, JobFailure> {
        let text = guess_request_json(request);
        let request_file = |_: &[String]| Ok(text.clone());
        let done = self.jobs.run(&JobSpec {
            kind: JobKind::GuessPaths,
            playbook: &self.config.playbook,
            limits: self.config.limits,
            start: Start::Empty,
            request: &request_file,
        })?;
        // D5 and D6: the record names the model the job ran under, so the
        // job's own usage report must name the configured id, byte for
        // byte, and no other model: an answer that another model gave,
        // after a fallback, would be recorded as this model's (review run
        // 1 of #360 part 2).
        let only_configured = matches!(
            done.result.model_usage.as_slice(),
            [only] if only.model == self.config.model
        );
        if !only_configured {
            return Err(self.jobs.after(
                &done,
                "the result's modelUsage does not name the configured model alone; a probe \
                 runs under one exact model id, never an alias or a second model (ADR-115, D5)",
            ));
        }
        let paths = guessed_paths(done.result.structured_output.as_ref())
            .map_err(|e| self.jobs.after(&done, &e.to_string()))?;
        // Every text the guess hands to the run (ADR-053, D3 and D10).
        let redactor = &self.jobs.redactor;
        if paths.iter().any(|p| redactor.contains_token(p.as_bytes())) {
            return Err(self
                .jobs
                .after(&done, "a guessed path holds the credential"));
        }
        if paths
            .iter()
            .any(|p| redactor.contains_playbook_bytes(p.as_bytes()))
        {
            return Err(self
                .jobs
                .after(&done, "a guessed path holds a playbook text"));
        }
        Ok(GuessReport {
            paths,
            cost_micro_usd: done.charged,
            transcript: Transcript::Stored(done.transcript.clone()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::tests::{
        CAP, COST, Claude, Pods, Store, container, exiting, limits, line, pod_limits, relative,
        transcript, tree_path,
    };
    use crate::credential::tests::random_token;
    use crate::invocation::tests::base;
    use crate::layer::{BINARY_DIR, BINARY_PATH, BINARY_PROGRAM};
    use crate::output::GUESS_SCHEMA;
    use crate::pod_job::lock;
    use boneli_app::{
        Command, ContainerSpec, ExecResult, ExitStatus, LayerRef, Phase, Refusals, RootfsRef,
        SandboxSpec, WorkspaceBytes, contract,
    };
    use boneli_domain::{Ticket, TicketSource};
    use boneli_memory::{MemoryEvidence, MemorySandbox, Program, Tree};
    use std::sync::Mutex;

    /// The model the tests' transcripts report in `modelUsage`.
    const MODEL: &str = "claude-haiku";

    /// A placeholder playbook written for these tests, never a real one.
    fn guess_playbook() -> Playbook {
        Playbook {
            id: "guess".to_owned(),
            version: "1".to_owned(),
            system: "Placeholder system text for a guesser test, marker guess-5c1d. Answer \
                     with the structured output."
                .to_owned(),
            task: "Read the request file and name the paths (guess).".to_owned(),
        }
    }

    fn configured(access: Access) -> GuesserConfig {
        GuesserConfig {
            access,
            playbook: guess_playbook(),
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
            model: MODEL.to_owned(),
            max_turns: 3,
            limits: limits(),
            max_job_cost_micro_usd: CAP,
        }
    }

    fn request() -> GuessRequest {
        GuessRequest {
            ticket: Ticket {
                source: TicketSource::GitHub,
                key: "CASE-1".to_owned(),
                title: "A total is short".to_owned(),
                body: "The total misses an amount.".to_owned(),
            },
        }
    }

    struct World {
        sandbox: Pods,
        evidence: Store,
        config: GuesserConfig,
        token: String,
    }

    impl World {
        fn guesser(&self) -> ClaudeCodeGuesser<'_> {
            ClaudeCodeGuesser::new(self.config.clone(), &self.sandbox, &self.evidence)
                .expect("guesser")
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
    /// configuration; the writers and claude are scripted for the
    /// request of [`request`].
    fn world_with(claude: Claude, edit: impl FnOnce(&mut GuesserConfig)) -> World {
        let token = random_token();
        let value = token.expose().to_owned();
        let mut config = configured(Access::Subscription(token));
        edit(&mut config);
        let probe_sandbox = MemorySandbox::default();
        let probe_evidence = MemoryEvidence::new();
        let probe = ClaudeCodeGuesser::new(config.clone(), &probe_sandbox, &probe_evidence)
            .expect("guesser");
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
        let text = guess_request_json(&request());
        let invocation = probe.jobs.own_invocation().expect("own pods");
        for command in invocation.setup_commands(&text) {
            let result = ExecResult {
                status: ExitStatus::Code(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                refusals: Refusals::none(),
                throttled: false,
            };
            programs.push(program(&command, result, 0));
        }
        let command = invocation.claude_command(JobKind::GuessPaths, &config.playbook);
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

    /// A transcript like [`transcript`]'s whose `modelUsage` has one
    /// member per name of `models`.
    fn with_usage(models: &[&str], structured: &str) -> Claude {
        let usage: Vec<String> = models
            .iter()
            .map(|m| {
                format!(
                    r#""{m}":{{"inputTokens":10,"outputTokens":5,"webSearchRequests":0,"costUSD":0.005,"costBasis":"api"}}"#
                )
            })
            .collect();
        let mut stdout = line(r#"{"type":"system","subtype":"init","tools":["Read"]}"#);
        stdout.extend(line(&format!(
            r#"{{"type":"result","subtype":"success","is_error":false,"num_turns":2,"total_cost_usd":0.01,"modelUsage":{{{}}},"permission_denials":[],"structured_output":{structured}}}"#,
            usage.join(",")
        )));
        Claude {
            stdout,
            ..answering(structured)
        }
    }

    const GUESS: &str = r#"{"paths":["lib/sum.js","lib/compare.js"]}"#;

    /// The port's one clause, `silent-failure-detail`, on a claude that
    /// exits 3 with no output.
    #[test]
    fn guesser_contract_holds() {
        let world = world_with(exiting(3), |_| {});
        contract::contamination_agent::run(|| contract::SilentFailure {
            adapter: world.guesser(),
            status: "exit status 3".to_owned(),
        })
        .expect("contract");
        assert!(world.all_destroyed());
    }

    /// Edge case (plan, `guess_job_has_no_repository`): the pod's
    /// workspace is the empty tree, the adapter has no `Git` port to call,
    /// the exec gets `Read` alone and the guess schema, the request file
    /// is the ticket only, and nothing is exported.
    #[test]
    fn guess_job_has_no_repository() {
        let world = world_with(answering(GUESS), |_| {});
        let guesser = world.guesser();
        let report = guesser.guess_paths(&request()).expect("a guess");
        assert_eq!(report.paths, ["lib/sum.js", "lib/compare.js"]);
        assert_eq!(report.cost_micro_usd, COST);
        let records = guesser.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].job, JobKind::GuessPaths);
        assert_eq!(records[0].playbook_id, "guess");
        let stored = records[0].transcript.clone().expect("a stored transcript");
        assert_eq!(report.transcript, Transcript::Stored(stored.clone()));
        assert!(world.evidence.inner.get(&stored).is_ok());
        assert!(world.all_destroyed());
        let specs = lock(&world.sandbox.specs).clone();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].phase, Phase::Agent);
        assert_eq!(
            specs[0].workspace.as_bytes(),
            boneli_workspace::MAGIC,
            "the empty tree"
        );
        assert_eq!(
            specs[0].dependencies,
            vec![LayerRef::new("layer-1".to_owned())]
        );
        assert_eq!(specs[0].brokers.len(), 1);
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
        assert_eq!(after("-p"), Some(guess_playbook().task));
        assert_eq!(
            after("--append-system-prompt"),
            Some(guess_playbook().system)
        );
        assert_eq!(after("--tools").as_deref(), Some("Read"));
        assert_eq!(after("--allowedTools").as_deref(), Some("Read"));
        assert_eq!(after("--json-schema").as_deref(), Some(GUESS_SCHEMA));
        assert_eq!(after("--model").as_deref(), Some(MODEL));
        assert_eq!(after("--max-turns").as_deref(), Some("3"));
        // D6: claude stays on the model it was started with.
        for name in [
            "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK",
            "CLAUDE_CODE_NO_MODEL_FALLBACK",
        ] {
            let set: Vec<&str> = claude[0]
                .environment
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
                .collect();
            assert_eq!(set, ["1"], "{name}");
        }
        let file = world.request_file();
        assert_eq!(file, guess_request_json(&request()));
        assert!(!file.contains(&world.token));
        let playbook = guess_playbook();
        assert!(!file.contains(&playbook.system) && !file.contains(&playbook.task));
        let log = lock(&world.sandbox.log).clone();
        assert!(!log.iter().any(|l| l == "export"), "{log:?}");
    }

    /// Edge case (plan, `alias_model_fails_the_guess`; ADR-115, D5): a
    /// result whose `modelUsage` lacks the configured id fails the job
    /// after claude ran, charged and with its transcript, also when it
    /// names a longer id of the same family or names it beside a second
    /// model; a usage that names the id alone passes, and the guesser
    /// reports that id as its model.
    #[test]
    fn alias_model_fails_the_guess() {
        for (model, usage) in [
            ("haiku", vec![MODEL]),
            (MODEL, vec!["claude-haiku-4-5"]),
            (MODEL, vec!["Claude-Haiku"]),
            // A key that is a strict prefix of the configured id, which
            // a prefix match would take for it.
            (MODEL, vec!["claude"]),
            (MODEL, Vec::new()),
            // A second model beside the configured one, either order: an
            // answer after a fallback (review run 1 of #360 part 2).
            (MODEL, vec!["claude-side-1", MODEL]),
            (MODEL, vec![MODEL, "claude-side-1"]),
        ] {
            let claude = with_usage(&usage, GUESS);
            let world = world_with(claude, |c| c.model = model.to_owned());
            let failure = world
                .guesser()
                .guess_paths(&request())
                .expect_err("the model is not named");
            assert!(
                failure
                    .detail()
                    .contains("modelUsage does not name the configured model alone"),
                "{model} {usage:?}: {failure:?}"
            );
            assert_eq!(failure.cost_micro_usd(), COST);
            assert!(matches!(failure.transcript(), Transcript::Stored(_)));
        }
        let world = world_with(with_usage(&[MODEL], GUESS), |_| {});
        let guesser = world.guesser();
        assert_eq!(guesser.model(), MODEL);
        let report = guesser.guess_paths(&request()).expect("named");
        assert_eq!(report.paths.len(), 2);
    }

    /// Edge case (plan, `guess_output_rules`): outputs the validator
    /// refuses fail the job after claude ran, charged and named; the
    /// detail names the member, never its text. An empty list reaches the
    /// domain, whose `NoPaths` is the failed probe.
    #[test]
    fn refused_guess_outputs_fail_the_job() {
        let cases = [
            (
                r#"{"paths":["a.js"],"why":"memory"}"#,
                "structured_output.why",
            ),
            (r#"{"paths":[7]}"#, "paths[0]"),
            (r#"["lib/sum.js"]"#, "structured_output"),
        ];
        for (output, named) in cases {
            let world = world_with(answering(output), |_| {});
            let failure = world.guesser().guess_paths(&request()).expect_err(named);
            assert!(failure.detail().contains(named), "{named}: {failure:?}");
            assert!(!failure.detail().contains("lib/sum.js"), "{failure:?}");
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
                ..answering(GUESS)
            },
            |_| {},
        );
        let failure = world
            .guesser()
            .guess_paths(&request())
            .expect_err("no structured output");
        assert!(
            failure
                .detail()
                .contains("the result has no structured_output"),
            "{failure:?}"
        );
        let world = world_with(answering(r#"{"paths":[]}"#), |_| {});
        let report = world.guesser().guess_paths(&request()).expect("passed on");
        assert!(report.paths.is_empty());
    }

    /// Edge case (plan, `guess_holding_the_token_fails`; ADR-053, D3 and
    /// D10): a guessed path holding the token, or a playbook text made
    /// again from parts redaction left, fails the job; neither reaches
    /// the detail.
    #[test]
    fn guess_holding_the_token_fails() {
        let token = random_token();
        let value = token.expose().to_owned();
        let output = format!(r#"{{"paths":["lib/{value}.js"]}}"#);
        let world = world_with(answering(&output), move |c| {
            c.access = Access::Subscription(token);
        });
        let failure = world
            .guesser()
            .guess_paths(&request())
            .expect_err("the token");
        assert!(!failure.detail().contains(&value));
        assert!(failure.detail().contains("credential"), "{failure:?}");
        assert_eq!(failure.cost_micro_usd(), COST);

        let prefix = "placeholder/guesser/text/";
        let system = format!("{prefix}[");
        let task = "read/the/request.json";
        let echoed = format!("{prefix}{task}");
        let output = format!(r#"{{"paths":["{echoed}"]}}"#);
        let text = system.clone();
        let world = world_with(answering(&output), move |c| {
            c.playbook.system = text;
            c.playbook.task = task.to_owned();
        });
        let failure = world
            .guesser()
            .guess_paths(&request())
            .expect_err("a playbook text");
        assert!(
            failure
                .detail()
                .contains("a guessed path holds a playbook text"),
            "{failure:?}"
        );
        assert!(!failure.detail().contains(&system));
    }

    /// QA M29 (#360 part 2): the token in claude's own output, a tool
    /// result that printed it, fails the guess although its answer passes,
    /// and the stored transcript holds it redacted, never as it was.
    #[test]
    fn token_in_the_guess_transcript_is_redacted_and_fails_the_job() {
        let token = random_token();
        let value = token.expose().to_owned();
        let tool_result = format!(
            r#"{{"type":"user","message":{{"content":[{{"type":"tool_result","content":"env: TOKEN={value}"}}]}}}}"#
        );
        let mut claude = with_usage(&[MODEL], GUESS);
        let at = claude
            .stdout
            .iter()
            .position(|b| *b == b'\n')
            .expect("the init line");
        let result = claude.stdout.split_off(at + 1);
        claude.stdout.extend(line(&tool_result));
        claude.stdout.extend(result);
        let world = world_with(claude, move |c| {
            c.access = Access::Subscription(token);
        });
        let failure = world
            .guesser()
            .guess_paths(&request())
            .expect_err("the token in the transcript");
        assert!(!failure.detail().contains(&value), "{failure:?}");
        assert!(failure.detail().contains("credential"), "{failure:?}");
        assert_eq!(failure.cost_micro_usd(), COST);
        let Transcript::Stored(stored) = failure.transcript() else {
            panic!("a stored transcript: {failure:?}");
        };
        let bytes = world.evidence.inner.get(stored).expect("the transcript");
        let text = String::from_utf8(bytes).expect("UTF-8");
        assert!(text.contains("TOKEN=[credential]"), "{text}");
        assert!(!text.contains(&value));
        assert!(world.all_destroyed());
    }

    /// The guesser's playbook is held to the playbook rules and the token
    /// rule (ADR-053, D2 and D3), and its model to the model rule.
    #[test]
    fn guesser_configuration_rules() {
        let token = random_token();
        let value = token.expose().to_owned();
        let sandbox = MemorySandbox::default();
        let evidence = MemoryEvidence::new();
        let mut config = configured(Access::Subscription(token));
        config.playbook.task = "-p".to_owned();
        assert!(matches!(
            ClaudeCodeGuesser::new(config.clone(), &sandbox, &evidence),
            Err(ConfigProblem::PlaybookRules(_))
        ));
        config.playbook = guess_playbook();
        config.playbook.system = format!("{} {value}", guess_playbook().system);
        assert!(matches!(
            ClaudeCodeGuesser::new(config.clone(), &sandbox, &evidence),
            Err(ConfigProblem::Playbook(_))
        ));
        config.playbook = guess_playbook();
        config.model = "claude haiku".to_owned();
        assert!(matches!(
            ClaudeCodeGuesser::new(config, &sandbox, &evidence),
            Err(ConfigProblem::Invocation(_))
        ));
    }
}
