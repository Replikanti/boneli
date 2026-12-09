//! [`MemoryReplica`]: the `Replica` port in memory.

use std::collections::BTreeMap;
use std::sync::Mutex;

use boneli_app::{
    AgentPolicy, Broker, CaseOutcome, CatalogueImage, ExitStatus, ImageOrigin, Limits, Phase,
    PodLimits, PrepareReport, PreparedId, PulledExemption, Refusals, RelativePath, Replica,
    ReplicaConfig, ReplicaError, ReplicaPodId, RunData, SandboxId, Selection, SuiteRun, TestCase,
    TestReport, WorkspaceBytes,
};
use boneli_domain::RunId;

use crate::lock;

/// What one configuration does in memory: its rules and its scripted
/// baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaScript {
    /// Each suite's minimum of passing cases, in the order of
    /// [`ReplicaScript::suites`]; a suite without one is never green.
    pub min_passed: Vec<u64>,
    /// The bound of live copies per pod; 0 for a replica without data.
    pub max_live_copies: u64,
    /// The egress allowlist; with none, `prepare` takes no broker.
    pub egress: Vec<String>,
    /// The baseline's suite runs, as their reports would hold them. A
    /// single test is served from these cases.
    pub suites: Vec<SuiteRun>,
    /// The suites whose command writes no report: a baseline over one of
    /// them, and a single test or a file one of them runs, is `NoReport`.
    pub no_report: Vec<String>,
    /// What `runner_paths` gives for a layer prepared from it (ADR-065,
    /// D2).
    pub runner_paths: Vec<RelativePath>,
    /// It declares operator artifacts, so it is refused as a
    /// configuration an agent wrote (ADR-070, D2).
    pub artifacts: bool,
    /// It excludes tests on an architecture (`exclude_amd64` or
    /// `exclude_arm64`), so it is refused as a configuration an agent
    /// wrote (ADR-072, D2).
    pub exclusions: bool,
    /// The images it names. As a configuration an agent wrote, each must
    /// be in the adapter's [`AgentPolicy::images`] (ADR-072, D2).
    pub images: Vec<CatalogueImage>,
    /// The largest pod limits it sets, key by key over its prepare and
    /// run pods. As a configuration an agent wrote, each must be at most
    /// the adapter's [`AgentPolicy::max_pod`] (ADR-072, D2).
    pub pod: PodLimits,
    /// The largest wall time any of its commands may take (a step's, a
    /// suite's, a service's health wait) and the largest output or report
    /// bound it sets. As a configuration an agent wrote, each must be at
    /// most the adapter's [`AgentPolicy::max_command`] (ADR-072, D2).
    pub command: Limits,
    /// What `prepare` reports as the exemptions of its pulls, for a
    /// configuration an agent wrote only: an operator's references are
    /// never exempted (ADR-032 S5).
    pub exemptions: Vec<PulledExemption>,
    /// `prepare` pulls, creates its pod and then fails at a step:
    /// `Prepare`, with the exemptions reported all the same.
    pub prepare_fails: bool,
}

/// The exit code `MemoryReplica`'s suites use for failed tests.
pub const MEMORY_FAILURE_EXIT: i32 = 1;

#[derive(Debug)]
struct Pod {
    prepared: PreparedId,
    sandbox: SandboxId,
    /// The runs' data, in the order the runs first asked.
    copies: Vec<(RunId, RunData)>,
}

#[derive(Debug, Default)]
struct State {
    /// The number of the next handle, starting at 1; one counter for
    /// prepared repositories, pods, sandboxes and copies, never reused.
    next: u64,
    /// Every pod created, `Prepare` pods included.
    pods_created: u64,
    /// The prepared repositories, by the index of their configuration.
    prepared: BTreeMap<PreparedId, usize>,
    pods: BTreeMap<ReplicaPodId, Pod>,
}

impl State {
    fn issue(&mut self) -> u64 {
        let n = self.next;
        self.next = n.saturating_add(1);
        n
    }
}

/// A `Replica` whose configurations are known byte strings, each with a
/// [`ReplicaScript`]; any other configuration is refused with `Config`.
/// Nothing runs: `prepare` and `open` count the pods they would create,
/// a run's data is a URL naming its own copy (`memory://pod-<n>/copy-<m>`),
/// and `test` serves the script's suites. The baseline is `NoReport` when a
/// suite writes no report; otherwise it is green when every suite exited 0
/// with no failed or errored case and at least its own minimum of passed
/// cases. A single test is `NoReport` when its suite writes no report,
/// exits with [`MEMORY_FAILURE_EXIT`] when a case failed or errored and 0
/// otherwise, and is green when it has cases and every one passed: a
/// skipped case exits 0 and is no pass. A file is served the same way from
/// every case of that file in the first suite that has one (ADR-065, D1).
/// No failure is ever tolerated (ADR-058, D7).
#[derive(Debug)]
pub struct MemoryReplica {
    configs: Vec<(Vec<u8>, ReplicaScript)>,
    policy: AgentPolicy,
    state: Mutex<State>,
}

impl Default for MemoryReplica {
    fn default() -> MemoryReplica {
        MemoryReplica::new(Vec::new())
    }
}

/// The policy of an adapter built without one: `linux/amd64`, no image,
/// no egress and every maximum 0, below any limit a configuration sets
/// (ADR-058), so every configuration an agent wrote is refused.
fn refusing_policy() -> AgentPolicy {
    AgentPolicy {
        platform: String::from("linux/amd64"),
        egress: Vec::new(),
        images: Vec::new(),
        max_pod: PodLimits {
            memory_bytes: 0,
            processes: 0,
            cpu_millis: 0,
            workspace_bytes: 0,
            workspace_inodes: 0,
            tmp_bytes: 0,
            shm_bytes: 0,
        },
        max_command: Limits {
            wall_ms: 0,
            output_bytes: 0,
        },
    }
}

impl MemoryReplica {
    /// An adapter that knows these configurations, under a policy that
    /// admits no configuration an agent wrote.
    pub fn new(configs: Vec<(Vec<u8>, ReplicaScript)>) -> MemoryReplica {
        MemoryReplica {
            configs,
            policy: refusing_policy(),
            state: Mutex::new(State {
                next: 1,
                ..State::default()
            }),
        }
    }

    /// The adapter under this policy: `agent_policy` gives it, and a
    /// configuration an agent wrote may name only its images and egress
    /// hosts and set no limit above its maxima (ADR-072, D2, D3).
    pub fn with_policy(mut self, policy: AgentPolicy) -> MemoryReplica {
        self.policy = policy;
        self
    }

    /// How many pods the adapter has created, `Prepare` pods included.
    pub fn pods_created(&self) -> u64 {
        lock(&self.state).pods_created
    }

    /// The configuration's script, for `check`, `egress` and `prepare`:
    /// unknown bytes are refused, and so is a script whose configuration
    /// an agent wrote with artifacts or outside the policy (ADR-070, D2;
    /// ADR-072, D2).
    fn script(&self, config: &ReplicaConfig) -> Result<usize, ReplicaError> {
        let index = self
            .configs
            .iter()
            .position(|(bytes, _)| *bytes == config.bytes)
            .ok_or_else(|| ReplicaError::Config {
                detail: format!("unknown configuration of {} bytes", config.bytes.len()),
            })?;
        if self.configs[index].1.artifacts && config.origin == ImageOrigin::Agent {
            return Err(ReplicaError::Config {
                detail: String::from(
                    "a configuration an agent wrote declares no artifact; only the operator does",
                ),
            });
        }
        if config.origin == ImageOrigin::Agent {
            agent_rules(&self.configs[index].1, &self.policy)?;
        }
        Ok(index)
    }

    fn pod_script(&self, state: &State, pod: &ReplicaPodId) -> Result<usize, ReplicaError> {
        let pod = state.pods.get(pod).ok_or(ReplicaError::UnknownPod)?;
        state
            .prepared
            .get(&pod.prepared)
            .copied()
            .ok_or_else(|| ReplicaError::Failed {
                detail: String::from("the pod's prepared layer is gone"),
            })
    }

    /// The run's data, made on its first use.
    fn data_for(
        &self,
        state: &mut State,
        pod: &ReplicaPodId,
        run: &RunId,
    ) -> Result<RunData, ReplicaError> {
        let index = self.pod_script(state, pod)?;
        let max = self.configs[index].1.max_live_copies;
        if max == 0 {
            return Ok(RunData { database_url: None });
        }
        let entry = state.pods.get(pod).ok_or(ReplicaError::UnknownPod)?;
        if let Some((_, data)) = entry.copies.iter().find(|(r, _)| r == run) {
            return Ok(data.clone());
        }
        if u64::try_from(entry.copies.len()).unwrap_or(u64::MAX) >= max {
            return Err(ReplicaError::Data {
                detail: format!("the pod holds {max} live copies, its bound"),
            });
        }
        let n = state.issue();
        let data = RunData {
            database_url: Some(format!("memory://{}/copy-{n}", pod.as_str())),
        };
        let entry = state.pods.get_mut(pod).ok_or(ReplicaError::UnknownPod)?;
        entry.copies.push((run.clone(), data.clone()));
        Ok(data)
    }
}

/// The policy's rules for a configuration an agent wrote (ADR-072, D2):
/// its images in the catalogue, no exclusion, its egress hosts in the
/// policy's list, and no limit above the maxima; a limit at its maximum
/// passes.
fn agent_rules(script: &ReplicaScript, policy: &AgentPolicy) -> Result<(), ReplicaError> {
    let refuse = |detail: String| ReplicaError::Config {
        detail: format!("{detail} for configurations an agent wrote"),
    };
    if let Some(outside) = script
        .images
        .iter()
        .find(|image| !policy.images.contains(image))
    {
        return Err(refuse(format!(
            "{}@{} is not in the operator's catalogue",
            outside.image, outside.digest
        )));
    }
    if script.exclusions {
        return Err(refuse(String::from(
            "an exclude_amd64 or exclude_arm64 key is not allowed",
        )));
    }
    if let Some(host) = script.egress.iter().find(|h| !policy.egress.contains(h)) {
        return Err(refuse(format!(
            "egress {host} is not in the operator's list"
        )));
    }
    let (pod, max) = (&script.pod, &policy.max_pod);
    let pod_keys = [
        ("memory_bytes", pod.memory_bytes, max.memory_bytes),
        (
            "processes",
            u64::from(pod.processes),
            u64::from(max.processes),
        ),
        (
            "cpu_millis",
            u64::from(pod.cpu_millis),
            u64::from(max.cpu_millis),
        ),
        ("workspace_bytes", pod.workspace_bytes, max.workspace_bytes),
        (
            "workspace_inodes",
            pod.workspace_inodes,
            max.workspace_inodes,
        ),
        ("tmp_bytes", pod.tmp_bytes, max.tmp_bytes),
        ("shm_bytes", pod.shm_bytes, max.shm_bytes),
    ];
    let (command, most) = (&script.command, &policy.max_command);
    let command_keys = [
        ("wall_ms", command.wall_ms, most.wall_ms),
        ("output_bytes", command.output_bytes, most.output_bytes),
    ];
    for (key, value, max) in pod_keys.into_iter().chain(command_keys) {
        if value > max {
            return Err(refuse(format!(
                "{key} {value} is above the operator's maximum {max}"
            )));
        }
    }
    Ok(())
}

fn is_failure(case: &TestCase) -> bool {
    matches!(case.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
}

/// A single test's or a file's report: exit [`MEMORY_FAILURE_EXIT`] on a
/// failed or errored case, else 0; green when every case passed.
fn selected(suite: String, cases: Vec<TestCase>) -> TestReport {
    // A skipped case is no failure: the runner exits 0 for it, and it is
    // still no pass.
    let failed = cases.iter().any(is_failure);
    let status = ExitStatus::Code(if failed { MEMORY_FAILURE_EXIT } else { 0 });
    let green = !failed && cases.iter().all(|c| c.outcome == CaseOutcome::Passed);
    TestReport {
        runs: vec![SuiteRun {
            suite,
            status,
            cases,
            refusals: Refusals::none(),
        }],
        green,
    }
}

/// The first suite with a case `keep` takes, and those cases.
fn first_with(
    script: &ReplicaScript,
    keep: impl Fn(&TestCase) -> bool,
) -> Option<(String, Vec<TestCase>)> {
    script.suites.iter().find_map(|suite| {
        let cases: Vec<TestCase> = suite.cases.iter().filter(|c| keep(c)).cloned().collect();
        (!cases.is_empty()).then(|| (suite.suite.clone(), cases))
    })
}

fn no_report(suite: &str) -> ReplicaError {
    ReplicaError::NoReport {
        detail: format!("suite {suite:?} exited 0 and wrote no report"),
    }
}

impl Replica for MemoryReplica {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.script(config).map(|_| ())
    }

    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        let index = self.script(config)?;
        Ok(self.configs[index].1.egress.clone())
    }

    fn prepare(
        &self,
        config: &ReplicaConfig,
        _workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        let refused = |error| PrepareReport {
            exemptions: Vec::new(),
            result: Err(error),
        };
        let index = match self.script(config) {
            Ok(index) => index,
            Err(e) => return refused(e),
        };
        let script = &self.configs[index].1;
        if script.egress.is_empty() == egress.is_some() {
            return refused(ReplicaError::Config {
                detail: String::from(
                    "a configuration with egress takes exactly one broker, one without takes none",
                ),
            });
        }
        // The pulls: an operator's references are never exempted.
        let exemptions = match config.origin {
            ImageOrigin::Agent => script.exemptions.clone(),
            ImageOrigin::Operator => Vec::new(),
        };
        let mut state = lock(&self.state);
        state.pods_created = state.pods_created.saturating_add(1);
        if script.prepare_fails {
            return PrepareReport {
                exemptions,
                result: Err(ReplicaError::Prepare {
                    detail: String::from("prepare.step[0] exited 1"),
                }),
            };
        }
        let id = PreparedId::new(format!("prepared-{}", state.issue()));
        state.prepared.insert(id.clone(), index);
        PrepareReport {
            exemptions,
            result: Ok(id),
        }
    }

    fn agent_policy(&self) -> AgentPolicy {
        self.policy.clone()
    }

    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        let index = lock(&self.state)
            .prepared
            .get(prepared)
            .copied()
            .ok_or(ReplicaError::UnknownPrepared)?;
        Ok(self.configs[index].1.runner_paths.clone())
    }

    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        _workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        let mut state = lock(&self.state);
        if !state.prepared.contains_key(prepared) {
            return Err(ReplicaError::UnknownPrepared);
        }
        match phase {
            Phase::Prepare => {
                return Err(ReplicaError::Config {
                    detail: String::from("open makes Agent and Verify pods only"),
                });
            }
            Phase::Verify if !brokers.is_empty() => {
                return Err(ReplicaError::Config {
                    detail: String::from("a Verify pod runs without any broker"),
                });
            }
            Phase::Agent | Phase::Verify => {}
        }
        state.pods_created = state.pods_created.saturating_add(1);
        let n = state.issue();
        let id = ReplicaPodId::new(format!("pod-{n}"));
        let pod = Pod {
            prepared: prepared.clone(),
            sandbox: SandboxId::new(format!("sandbox-{n}")),
            copies: Vec::new(),
        };
        state.pods.insert(id.clone(), pod);
        Ok(id)
    }

    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        let mut state = lock(&self.state);
        self.data_for(&mut state, pod, run)
    }

    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        let mut state = lock(&self.state);
        let index = self.pod_script(&state, pod)?;
        let script = &self.configs[index].1;
        match selection {
            Selection::Baseline => {
                self.data_for(&mut state, pod, run)?;
                if let Some(silent) = script
                    .suites
                    .iter()
                    .find(|s| script.no_report.contains(&s.suite))
                {
                    return Err(no_report(&silent.suite));
                }
                let green = script.suites.iter().enumerate().all(|(i, run)| {
                    let passed = run
                        .cases
                        .iter()
                        .filter(|c| c.outcome == CaseOutcome::Passed)
                        .count();
                    let min = script.min_passed.get(i).copied().unwrap_or(u64::MAX);
                    run.status == ExitStatus::Code(0)
                        && !run.cases.iter().any(is_failure)
                        && u64::try_from(passed).unwrap_or(u64::MAX) >= min
                });
                Ok(TestReport {
                    runs: script.suites.clone(),
                    green,
                })
            }
            Selection::Single { file, name } => {
                let found = first_with(script, |c| c.file == file.as_str() && c.name == *name);
                let Some((suite, cases)) = found else {
                    return Err(ReplicaError::Selection {
                        detail: format!("no case {name:?} in {:?}", file.as_str()),
                    });
                };
                self.data_for(&mut state, pod, run)?;
                if script.no_report.contains(&suite) {
                    return Err(no_report(&suite));
                }
                Ok(selected(suite, cases))
            }
            Selection::File { file } => {
                let Some((suite, cases)) = first_with(script, |c| c.file == file.as_str()) else {
                    return Err(ReplicaError::Selection {
                        detail: format!("no case in {:?}", file.as_str()),
                    });
                };
                // The runner's own case for the file is no test (ADR-065,
                // D1).
                let named = |name: &str| {
                    let beneath = |long: &str, short: &str| {
                        long.strip_suffix(short)
                            .is_some_and(|head| head.ends_with('/'))
                    };
                    name == file.as_str()
                        || beneath(name, file.as_str())
                        || (!name.is_empty() && beneath(file.as_str(), name))
                };
                if cases.iter().any(|c| {
                    named(&c.name)
                        && !matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
                }) {
                    return Err(ReplicaError::Selection {
                        detail: format!(
                            "{:?} holds a case named after the file that did not fail",
                            file.as_str()
                        ),
                    });
                }
                self.data_for(&mut state, pod, run)?;
                if script.no_report.contains(&suite) {
                    return Err(no_report(&suite));
                }
                Ok(selected(suite, cases))
            }
        }
    }

    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        lock(&self.state)
            .pods
            .get(pod)
            .map(|p| p.sandbox.clone())
            .ok_or(ReplicaError::UnknownPod)
    }

    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        match lock(&self.state).pods.remove(pod) {
            Some(_) => Ok(()),
            None => Err(ReplicaError::UnknownPod),
        }
    }

    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        let mut state = lock(&self.state);
        if !state.prepared.contains_key(prepared) {
            return Err(ReplicaError::UnknownPrepared);
        }
        if state.pods.values().any(|p| p.prepared == *prepared) {
            return Err(ReplicaError::Failed {
                detail: String::from("an open pod uses the prepared layer"),
            });
        }
        state.prepared.remove(prepared);
        Ok(())
    }
}
