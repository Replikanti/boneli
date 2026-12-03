//! [`MemoryReplica`]: the `Replica` port in memory.

use std::collections::BTreeMap;
use std::sync::Mutex;

use boneli_app::{
    Broker, CaseOutcome, ExitStatus, Phase, PreparedId, Refusals, Replica, ReplicaConfig,
    ReplicaError, ReplicaPodId, RunData, SandboxId, Selection, SuiteRun, TestCase, TestReport,
    WorkspaceBytes,
};
use boneli_domain::RunId;

use crate::lock;

/// What one configuration does in memory: its rules and its scripted
/// baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaScript {
    /// The baseline's minimum of passing cases.
    pub min_passed: u64,
    /// The bound of live copies per pod; 0 for a replica without data.
    pub max_live_copies: u64,
    /// The egress allowlist; with none, `prepare` takes no broker.
    pub egress: Vec<String>,
    /// The baseline's suite runs, as their reports would hold them. A
    /// single test is served from these cases. Their `quarantined` counts
    /// are ignored: `test` computes them from [`ReplicaScript::quarantine`].
    pub suites: Vec<SuiteRun>,
    /// The quarantined cases, by file and full name.
    pub quarantine: Vec<(String, String)>,
    /// The suites whose command writes no report: a baseline over one of
    /// them, and a single test one of them runs, is `NoReport`.
    pub no_report: Vec<String>,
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
/// suite writes no report; otherwise it is green when every suite has a
/// case and either exited 0 with no failed or errored case or exited with
/// [`MEMORY_FAILURE_EXIT`] with every such case quarantined, and at least
/// `min_passed` cases passed. Every run reports how many of its failed or
/// errored cases are quarantined. A single test is `NoReport` when its
/// suite writes no report, and green when it has cases and every one
/// passed; quarantine does not apply to it.
#[derive(Debug, Default)]
pub struct MemoryReplica {
    configs: Vec<(Vec<u8>, ReplicaScript)>,
    state: Mutex<State>,
}

impl MemoryReplica {
    /// An adapter that knows these configurations.
    pub fn new(configs: Vec<(Vec<u8>, ReplicaScript)>) -> MemoryReplica {
        MemoryReplica {
            configs,
            state: Mutex::new(State {
                next: 1,
                ..State::default()
            }),
        }
    }

    /// How many pods the adapter has created, `Prepare` pods included.
    pub fn pods_created(&self) -> u64 {
        lock(&self.state).pods_created
    }

    fn script(&self, config: &ReplicaConfig) -> Result<usize, ReplicaError> {
        self.configs
            .iter()
            .position(|(bytes, _)| *bytes == config.bytes)
            .ok_or_else(|| ReplicaError::Config {
                detail: format!("unknown configuration of {} bytes", config.bytes.len()),
            })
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

fn is_failure(case: &TestCase) -> bool {
    matches!(case.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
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
    ) -> Result<PreparedId, ReplicaError> {
        let index = self.script(config)?;
        let wants = !self.configs[index].1.egress.is_empty();
        if wants != egress.is_some() {
            return Err(ReplicaError::Config {
                detail: String::from(
                    "a configuration with egress takes exactly one broker, one without takes none",
                ),
            });
        }
        let mut state = lock(&self.state);
        state.pods_created = state.pods_created.saturating_add(1);
        let id = PreparedId::new(format!("prepared-{}", state.issue()));
        state.prepared.insert(id.clone(), index);
        Ok(id)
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
                let quarantined = |case: &TestCase| {
                    script
                        .quarantine
                        .iter()
                        .any(|(file, name)| *file == case.file && *name == case.name)
                };
                let mut runs = script.suites.clone();
                for run in &mut runs {
                    let n = run
                        .cases
                        .iter()
                        .filter(|c| is_failure(c) && quarantined(c))
                        .count();
                    run.quarantined = u64::try_from(n).unwrap_or(u64::MAX);
                }
                let report = TestReport { runs, green: false };
                let ok = report.runs.iter().all(|run| {
                    let failures: Vec<&TestCase> =
                        run.cases.iter().filter(|c| is_failure(c)).collect();
                    !run.cases.is_empty()
                        && match run.status {
                            ExitStatus::Code(0) => failures.is_empty(),
                            ExitStatus::Code(MEMORY_FAILURE_EXIT) => {
                                !failures.is_empty() && failures.iter().all(|c| quarantined(c))
                            }
                            _ => false,
                        }
                });
                let green = ok && report.count(CaseOutcome::Passed) >= script.min_passed;
                Ok(TestReport { green, ..report })
            }
            Selection::Single { file, name } => {
                let found = script.suites.iter().find_map(|suite| {
                    let cases: Vec<TestCase> = suite
                        .cases
                        .iter()
                        .filter(|c| c.file == file.as_str() && c.name == *name)
                        .cloned()
                        .collect();
                    (!cases.is_empty()).then(|| (suite.suite.clone(), cases))
                });
                let Some((suite, cases)) = found else {
                    return Err(ReplicaError::Selection {
                        detail: format!("no case {name:?} in {:?}", file.as_str()),
                    });
                };
                self.data_for(&mut state, pod, run)?;
                if script.no_report.contains(&suite) {
                    return Err(no_report(&suite));
                }
                let green = cases.iter().all(|c| c.outcome == CaseOutcome::Passed);
                let status = ExitStatus::Code(if green { 0 } else { 1 });
                Ok(TestReport {
                    runs: vec![SuiteRun {
                        suite,
                        status,
                        cases,
                        quarantined: 0,
                        refusals: Refusals::none(),
                    }],
                    green,
                })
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
