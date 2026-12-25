//! The environment build state machine (ADR-072, D6;
//! `docs/ARCHITECTURE.md`, "Environment and data").
//!
//! A build makes a replica configuration for one repository at one commit.
//! With an `Agent` source the agent proposes a configuration, the runner
//! tries it (check, prepare, open, the integrity checks and one baseline),
//! confirms it with two more baselines in fresh pods, probes the code checks
//! it declares (ADR-080), plants known-answer test files and judges how
//! they surface (ADR-072, D7), and adopts it with the minimums and the
//! egress the runs showed and the checks the probe kept (D5). A refusal at any
//! of these goes back to the agent as feedback, until a proposal passes,
//! the agent asks a question, or the attempts or the budget end. An
//! `Operator` source gets the trial and the two confirmations only, once:
//! the operator's configuration is the result.
//!
//! Like a run (ADR-002), a build waits for exactly one event kind at a time
//! ([`Build::expects`]); `JobFailed` is accepted in every waiting state;
//! every event's usage is charged against the build's [`Budget`], and a
//! crossing ends it.

use alloc::string::String;
use alloc::vec::Vec;

use crate::budget::{Budget, BudgetDimension, Overrun, Usage};
use alloc::format;
use alloc::vec;

use crate::build_event::{BuildCommand, BuildEvent, BuildEventKind, Proposal};
use crate::build_judge::{
    CheckVerdict, CodeCheck, CrashCodes, JudgeRule, ProbeRun, Unsound, adopted_minimum, judge,
    judge_checks,
};
use crate::error::DomainError;
use crate::values::{CommitSha, EvidenceRef, is_blank};

/// The most attempts a build may be given (ADR-072, D6): twice the 16 the
/// acceptance uses, so a request's feedback stays at most 32 × 8,192 =
/// 262,144 bytes, the size of one configuration (ADR-058, D8).
pub const MAX_BUILD_ATTEMPTS: u32 = 32;

/// Green baselines a configuration needs, each in its own pod: the trial
/// and two confirmations (ADR-072, D7, J1; ADR-058 D10 accepted Cal.diy on
/// three green runs per leg).
pub const GREEN_RUNS: u32 = 3;

/// Identifier of a build. Opaque to the domain; the application makes it
/// from the `Ids` port. Never blank.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BuildId(String);

impl BuildId {
    /// Wraps an identifier; a blank one (see [`is_blank`]) is
    /// [`DomainError::BlankBuildId`].
    pub fn new(id: String) -> Result<BuildId, DomainError> {
        if is_blank(&id) {
            Err(DomainError::BlankBuildId)
        } else {
            Ok(BuildId(id))
        }
    }

    /// The identifier as issued.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The limits of one build: how many configurations the agent may propose
/// and the cost and job time of the whole build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildBudget {
    /// Attempts, in 1..=[`MAX_BUILD_ATTEMPTS`].
    pub attempts: u32,
    /// Cost and duration; both above zero.
    pub budget: Budget,
}

/// Where a build's configuration comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildSource {
    /// The environment agent proposes it.
    Agent,
    /// The operator wrote it; stored as evidence.
    Operator {
        /// The operator's configuration.
        config: EvidenceRef,
    },
}

/// How one suite of a proposal is judged: the runner its plant templates
/// are for. Where the planted files go is the runner's choice, not the
/// agent's: beside the repository's own tests of the suite (ADR-072, D13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuitePlan {
    /// The suite's name in the configuration.
    pub suite: String,
    /// The runner, one of those the request offered.
    pub runner: String,
}

/// One pull an operator exemption let in (ADR-032 S5, ADR-072 D1), as the
/// build log keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExemptionRecord {
    /// The container the image is for.
    pub container: String,
    /// The repository name as the configuration writes it.
    pub image: String,
    /// The digest the configuration pins.
    pub digest: String,
    /// The exemption's registry.
    pub registry: String,
    /// The exemption's repository or prefix.
    pub scope: String,
}

/// What the prepare's egress session recorded (ADR-072, D8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressSummary {
    /// The session's log, stored as evidence.
    pub log: EvidenceRef,
    /// Each allowed host and the connections made to it, in the session's
    /// order.
    pub connections: Vec<(String, u64)>,
    /// Each host the proxy refused, in the session's order: the first
    /// ones only when the session refused more than a build log keeps
    /// (ADR-072, D10).
    pub refused: Vec<String>,
    /// How many refused hosts are left out of `refused`; the session's log
    /// holds them all.
    pub refused_left_out: u64,
}

/// The step of a trial or a confirmation that refused a configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrialStep {
    /// The format's rules (`Replica::check`).
    Check,
    /// The install and the seal (`Replica::prepare`).
    Prepare,
    /// Services, setup and data (`Replica::open`).
    Open,
    /// A tracked file changed (ADR-072, D7, J2).
    Integrity,
    /// The baseline was not green.
    Baseline,
    /// The baseline of an agent's configuration did not show its planted
    /// cases as a run that executes each test once shows them (ADR-072,
    /// D13, J7).
    Planted,
}

/// How a trial or a confirmation run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrialResult {
    /// A step refused the configuration. The detail must not be blank.
    Refused {
        /// The step.
        step: TrialStep,
        /// What it said.
        detail: String,
    },
    /// The baseline was green.
    Green {
        /// Each suite and its passed cases, in the baseline's order.
        passed: Vec<(String, u64)>,
    },
}

/// Why an attempt was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttemptRefusal {
    /// A step of the trial refused the configuration.
    Step {
        /// The step.
        step: TrialStep,
        /// What it said.
        detail: String,
    },
    /// The judge found the configuration unsound (ADR-072, D7).
    Unsound(Unsound),
}

/// One refused attempt, as the next proposal's request gives it back to
/// the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptFeedback {
    /// The attempt, from 1.
    pub attempt: u32,
    /// The configuration it tried.
    pub config: EvidenceRef,
    /// Why it was refused.
    pub refusal: AttemptRefusal,
    /// The trial's passed cases per suite when its baseline was green;
    /// empty otherwise.
    pub passed: Vec<(String, u64)>,
    /// The hosts the prepare's egress refused, as its summary keeps them.
    pub refused_hosts: Vec<String>,
    /// How many refused hosts the summary left out of `refused_hosts`.
    pub refused_hosts_left_out: u64,
}

/// How a build ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildOutcome {
    /// A configuration passed.
    Ready {
        /// The configuration: the adopted one for an agent's, the
        /// operator's own otherwise.
        config: EvidenceRef,
        /// Whether an agent wrote it.
        agent: bool,
        /// Each suite with its lowest and highest pass count over the
        /// three green runs, in the baseline's order.
        passed: Vec<(String, u64, u64)>,
        /// Each code check an agent's configuration declared, lint first,
        /// with what the probe kept of it (ADR-080, D6); none for the
        /// operator's configuration, whose checks are not probed. Nothing
        /// else of `Ready` depends on these verdicts.
        checks: Vec<(CodeCheck, CheckVerdict)>,
    },
    /// The agent asked a question.
    Question {
        /// The question.
        text: String,
    },
    /// Every attempt was refused; the operator's source has one.
    Exhausted {
        /// The attempts made.
        attempts: u32,
    },
    /// The job or port call the build waited for failed.
    Failed {
        /// What went wrong, as reported.
        detail: String,
    },
    /// A budget limit was crossed.
    OverBudget(Overrun),
}

/// Where a build is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildStage {
    /// Waiting for the start.
    Intake,
    /// Waiting for a proposal.
    Propose,
    /// Waiting for the trial.
    Try,
    /// Waiting for a confirmation run.
    Confirm,
    /// Waiting for the code-check probe (ADR-080, D5).
    Probe,
    /// Waiting for the planted runs.
    Plant,
    /// Waiting for the adoption.
    Adopt,
    /// Finished; no event is accepted.
    Done(BuildOutcome),
}

/// The configuration under trial and what its runs have shown so far.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Attempt {
    attempt: u32,
    config: EvidenceRef,
    /// The proposal's plans; empty for the operator's source.
    plans: Vec<SuitePlan>,
    /// The hosts of the trial's egress with at least one connection.
    used_hosts: Vec<String>,
    /// The hosts the trial's egress refused.
    refused_hosts: Vec<String>,
    /// How many refused hosts the egress summary left out.
    refused_hosts_left_out: u64,
    /// The passed counts of each green run, in run order.
    runs: Vec<Vec<(String, u64)>>,
    /// The probe's verdict on each declared check (ADR-080, D4).
    checks: Vec<(CodeCheck, CheckVerdict)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Waiting {
    Proposal { attempt: u32 },
    Trial(Attempt),
    Confirmation(Attempt),
    Probe(Attempt),
    Plants(Attempt),
    Adoption(Attempt),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Intake,
    Waiting(Waiting),
    Done(BuildOutcome),
}

/// One environment build: its limits, what it has spent, where it is and
/// the attempts it has refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Build {
    id: BuildId,
    limits: BuildBudget,
    spent: Usage,
    crossed: Option<BudgetDimension>,
    commit: Option<CommitSha>,
    source: Option<BuildSource>,
    feedback: Vec<AttemptFeedback>,
    state: State,
}

impl Build {
    /// A build in [`BuildStage::Intake`]. Attempts outside
    /// 1..=[`MAX_BUILD_ATTEMPTS`] are [`DomainError::InvalidAttempts`]; a
    /// zero cost or duration limit is [`DomainError::InvalidBudget`].
    pub fn new(id: BuildId, limits: BuildBudget) -> Result<Build, DomainError> {
        if !(1..=MAX_BUILD_ATTEMPTS).contains(&limits.attempts) {
            return Err(DomainError::InvalidAttempts(limits.attempts));
        }
        if limits.budget.cost_micro_usd == 0 {
            return Err(DomainError::InvalidBudget(BudgetDimension::Cost));
        }
        if limits.budget.duration_ms == 0 {
            return Err(DomainError::InvalidBudget(BudgetDimension::Duration));
        }
        Ok(Build {
            id,
            limits,
            spent: Usage::default(),
            crossed: None,
            commit: None,
            source: None,
            feedback: Vec::new(),
            state: State::Intake,
        })
    }

    /// The build's identifier.
    pub fn id(&self) -> &BuildId {
        &self.id
    }

    /// The build's limits.
    pub fn limits(&self) -> BuildBudget {
        self.limits
    }

    /// The total consumption so far, saturated at `u64::MAX`.
    pub fn spent(&self) -> Usage {
        self.spent
    }

    /// Every refused attempt, in order.
    pub fn feedback(&self) -> &[AttemptFeedback] {
        &self.feedback
    }

    /// Where the build is.
    pub fn stage(&self) -> BuildStage {
        match &self.state {
            State::Intake => BuildStage::Intake,
            State::Waiting(Waiting::Proposal { .. }) => BuildStage::Propose,
            State::Waiting(Waiting::Trial(_)) => BuildStage::Try,
            State::Waiting(Waiting::Confirmation(_)) => BuildStage::Confirm,
            State::Waiting(Waiting::Probe(_)) => BuildStage::Probe,
            State::Waiting(Waiting::Plants(_)) => BuildStage::Plant,
            State::Waiting(Waiting::Adoption(_)) => BuildStage::Adopt,
            State::Done(outcome) => BuildStage::Done(outcome.clone()),
        }
    }

    /// The event kind the build waits for; `None` once it is done.
    /// `JobFailed` is also accepted whenever this is neither `None` nor
    /// `Requested`.
    pub fn expects(&self) -> Option<BuildEventKind> {
        match &self.state {
            State::Intake => Some(BuildEventKind::Requested),
            State::Waiting(Waiting::Proposal { .. }) => Some(BuildEventKind::ProposalWritten),
            State::Waiting(Waiting::Trial(_)) => Some(BuildEventKind::TrialFinished),
            State::Waiting(Waiting::Confirmation(_)) => Some(BuildEventKind::ConfirmationFinished),
            State::Waiting(Waiting::Probe(_)) => Some(BuildEventKind::ChecksProbed),
            State::Waiting(Waiting::Plants(_)) => Some(BuildEventKind::PlantsFinished),
            State::Waiting(Waiting::Adoption(_)) => Some(BuildEventKind::Adopted),
            State::Done(_) => None,
        }
    }

    /// Takes one event and returns the next build and the commands to run.
    ///
    /// The order decides the ties, as for a run (ADR-002):
    /// 1. An event the state does not accept is a
    ///    [`DomainError::UnexpectedBuildEvent`], never charged.
    /// 2. Caller input inside a legal pair, never charged: a blank
    ///    question, refusal or `JobFailed` detail is a
    ///    [`DomainError::BlankBuildField`]; an exemption on the operator's
    ///    trial is a [`DomainError::OperatorExemption`]; a confirmation of
    ///    another run is a [`DomainError::WrongConfirmationRun`].
    /// 3. The event's own rule: a refused or unsound attempt is recorded
    ///    in [`Build::feedback`] and goes back to the agent while attempts
    ///    are left (the operator's source has one), else the build is
    ///    `Exhausted`.
    /// 4. The event's usage is charged; a total over a limit ends the
    ///    build as [`BuildOutcome::OverBudget`] with no command, whatever
    ///    step 3 decided. What step 3 recorded stays.
    pub fn handle(self, event: BuildEvent) -> Result<(Build, Vec<BuildCommand>), DomainError> {
        let accepted = match (&self.state, event.kind()) {
            (State::Intake, BuildEventKind::Requested) => true,
            (State::Waiting(_), BuildEventKind::JobFailed) => true,
            (State::Waiting(_), kind) => Some(kind) == self.expects(),
            _ => false,
        };
        if !accepted {
            return Err(DomainError::UnexpectedBuildEvent {
                expected: self.expects(),
                got: event.kind(),
            });
        }
        self.check_input(&event)?;
        let usage = event.usage();
        let Build {
            id,
            limits,
            spent,
            crossed,
            commit,
            source,
            feedback,
            state,
        } = self;
        let mut build = Build {
            id,
            limits,
            spent,
            crossed,
            commit,
            source,
            feedback,
            state: State::Intake,
        };
        let commands = build.advance(state, event);
        if let Some(usage) = usage {
            match crate::budget::charge(build.spent, usage, &limits.budget, build.crossed) {
                Ok(total) => build.spent = total,
                Err(overrun) => {
                    build.spent = overrun.spent;
                    build.crossed = build.crossed.or(Some(overrun.dimension));
                    build.state = State::Done(BuildOutcome::OverBudget(overrun));
                    return Ok((build, Vec::new()));
                }
            }
        }
        Ok((build, commands))
    }

    /// Step 2 of [`Build::handle`].
    fn check_input(&self, event: &BuildEvent) -> Result<(), DomainError> {
        let kind = event.kind();
        let blank = match event {
            BuildEvent::ProposalWritten {
                proposal: Proposal::Question { text },
                ..
            } => is_blank(text),
            BuildEvent::JobFailed { detail, .. } => is_blank(detail),
            BuildEvent::TrialFinished {
                result: TrialResult::Refused { detail, .. },
                ..
            }
            | BuildEvent::ConfirmationFinished {
                result: TrialResult::Refused { detail, .. },
                ..
            } => is_blank(detail),
            BuildEvent::ChecksProbed { observations, .. } => observations
                .iter()
                .any(|o| matches!(&o.run, ProbeRun::Refused { detail } if is_blank(detail))),
            _ => false,
        };
        if blank {
            return Err(DomainError::BlankBuildField(kind));
        }
        if let BuildEvent::TrialFinished { exemptions, .. } = event
            && !exemptions.is_empty()
            && matches!(self.source, Some(BuildSource::Operator { .. }))
        {
            return Err(DomainError::OperatorExemption);
        }
        if let (
            BuildEvent::ConfirmationFinished { run, .. },
            State::Waiting(Waiting::Confirmation(attempt)),
        ) = (event, &self.state)
        {
            let expected = next_run(attempt);
            if *run != expected {
                return Err(DomainError::WrongConfirmationRun {
                    expected,
                    got: *run,
                });
            }
        }
        Ok(())
    }

    /// Step 3 of [`Build::handle`]: sets the next state and returns the
    /// commands. `state` is the build's state before the event, which
    /// step 1 accepted it in.
    fn advance(&mut self, state: State, event: BuildEvent) -> Vec<BuildCommand> {
        let waiting = match (state, event) {
            (State::Intake, BuildEvent::Requested { commit, source }) => {
                self.commit = Some(commit.clone());
                self.source = Some(source.clone());
                return match source {
                    BuildSource::Agent => self.propose(1),
                    BuildSource::Operator { config } => {
                        let command = BuildCommand::Try {
                            attempt: 1,
                            config: config.clone(),
                            plans: Vec::new(),
                        };
                        self.state =
                            State::Waiting(Waiting::Trial(Attempt::new(1, config, Vec::new())));
                        vec![command]
                    }
                };
            }
            (State::Waiting(waiting), event) => (waiting, event),
            // Unreachable: `handle` accepts nothing else. Fail closed.
            (state, _) => {
                self.state = state;
                return Vec::new();
            }
        };
        match waiting {
            (_, BuildEvent::JobFailed { detail, .. }) => {
                self.state = State::Done(BuildOutcome::Failed { detail });
                Vec::new()
            }
            (Waiting::Proposal { attempt }, BuildEvent::ProposalWritten { proposal, .. }) => {
                match proposal {
                    Proposal::Question { text } => {
                        self.state = State::Done(BuildOutcome::Question { text });
                        Vec::new()
                    }
                    Proposal::Config { config, suites } => {
                        let command = BuildCommand::Try {
                            attempt,
                            config: config.clone(),
                            plans: suites.clone(),
                        };
                        self.state =
                            State::Waiting(Waiting::Trial(Attempt::new(attempt, config, suites)));
                        vec![command]
                    }
                }
            }
            (Waiting::Trial(mut a), BuildEvent::TrialFinished { egress, result, .. }) => {
                if let Some(egress) = egress {
                    a.used_hosts = egress
                        .connections
                        .iter()
                        .filter(|(_, n)| *n > 0)
                        .map(|(host, _)| host.clone())
                        .collect();
                    a.refused_hosts = egress.refused;
                    a.refused_hosts_left_out = egress.refused_left_out;
                }
                match result {
                    TrialResult::Refused {
                        step: TrialStep::Integrity,
                        detail,
                    } => self.refuse(a, AttemptRefusal::Unsound(integrity(1, detail))),
                    TrialResult::Refused {
                        step: TrialStep::Planted,
                        detail,
                    } => self.refuse(a, AttemptRefusal::Unsound(counted(1, detail))),
                    TrialResult::Refused { step, detail } => {
                        self.refuse(a, AttemptRefusal::Step { step, detail })
                    }
                    TrialResult::Green { passed } => {
                        if let Err(unsound) = suite_list(&passed) {
                            return self.refuse_green(a, passed, unsound);
                        }
                        a.runs.push(passed);
                        self.confirm(a)
                    }
                }
            }
            (
                Waiting::Confirmation(mut a),
                BuildEvent::ConfirmationFinished { run, result, .. },
            ) => match result {
                TrialResult::Refused {
                    step: TrialStep::Integrity,
                    detail,
                } => {
                    let unsound = integrity(run, detail);
                    self.refuse(a, AttemptRefusal::Unsound(unsound))
                }
                TrialResult::Refused {
                    step: TrialStep::Planted,
                    detail,
                } => self.refuse(a, AttemptRefusal::Unsound(counted(run, detail))),
                TrialResult::Refused { step, detail } => {
                    let unsound = Unsound {
                        rule: JudgeRule::Repeat,
                        suite: None,
                        detail: format!("run {run} was refused at {step:?}: {detail}"),
                    };
                    self.refuse(a, AttemptRefusal::Unsound(unsound))
                }
                TrialResult::Green { passed } => {
                    let names = |p: &[(String, u64)]| -> Vec<String> {
                        p.iter().map(|(name, _)| name.clone()).collect()
                    };
                    let trial = a.runs.first().map(|p| names(p)).unwrap_or_default();
                    if names(&passed) != trial {
                        let unsound = Unsound {
                            rule: JudgeRule::Repeat,
                            suite: None,
                            detail: format!(
                                "run {run} ran the suites {:?}, the trial {trial:?}",
                                names(&passed)
                            ),
                        };
                        return self.refuse(a, AttemptRefusal::Unsound(unsound));
                    }
                    a.runs.push(passed);
                    self.confirm(a)
                }
            },
            (
                Waiting::Probe(mut a),
                BuildEvent::ChecksProbed {
                    declared,
                    places,
                    skipped_l,
                    skipped_t,
                    observations,
                    ..
                },
            ) => {
                // The verdicts decide only which checks the adoption keeps
                // (ADR-080, D4): the plants follow whatever they are.
                a.checks = judge_checks(&declared, &places, &skipped_l, &skipped_t, &observations);
                let command = BuildCommand::Plant {
                    attempt: a.attempt,
                    config: a.config.clone(),
                    plans: a.plans.clone(),
                    crash_codes: CrashCodes::of(self.id.as_str(), a.attempt),
                };
                self.state = State::Waiting(Waiting::Plants(a));
                vec![command]
            }
            (
                Waiting::Plants(a),
                BuildEvent::PlantsFinished {
                    observations,
                    guarded,
                    ..
                },
            ) => {
                let suites: Vec<String> = a
                    .runs
                    .first()
                    .map(|p| p.iter().map(|(name, _)| name.clone()).collect())
                    .unwrap_or_default();
                let codes = CrashCodes::of(self.id.as_str(), a.attempt);
                if let Err(unsound) = judge(&suites, &guarded, &observations, codes) {
                    return self.refuse(a, AttemptRefusal::Unsound(unsound));
                }
                let minimums = suites
                    .iter()
                    .enumerate()
                    .map(|(k, name)| {
                        let counts: Vec<u64> = a.runs.iter().map(|run| run[k].1).collect();
                        (name.clone(), adopted_minimum(&counts))
                    })
                    .collect();
                let command = BuildCommand::Adopt {
                    config: a.config.clone(),
                    minimums,
                    egress: a.used_hosts.clone(),
                    checks: a
                        .checks
                        .iter()
                        .filter(|(_, verdict)| *verdict == CheckVerdict::Kept)
                        .map(|(check, _)| *check)
                        .collect(),
                };
                self.state = State::Waiting(Waiting::Adoption(a));
                vec![command]
            }
            (Waiting::Adoption(a), BuildEvent::Adopted { config, .. }) => {
                self.state = State::Done(BuildOutcome::Ready {
                    config,
                    agent: true,
                    passed: a.ranges(),
                    checks: a.checks,
                });
                Vec::new()
            }
            // Unreachable: `handle` admits only the awaited kind and
            // `JobFailed`, and every such pair has an arm above. Fail
            // closed: the build stays where it was and emits nothing.
            (waiting, _) => {
                self.state = State::Waiting(waiting);
                Vec::new()
            }
        }
    }

    fn is_operator(&self) -> bool {
        matches!(self.source, Some(BuildSource::Operator { .. }))
    }

    /// Waits for the proposal of `attempt` and asks for it.
    fn propose(&mut self, attempt: u32) -> Vec<BuildCommand> {
        self.state = State::Waiting(Waiting::Proposal { attempt });
        match &self.commit {
            Some(commit) => vec![BuildCommand::Propose {
                commit: commit.clone(),
                attempt,
                feedback: self.feedback.clone(),
            }],
            None => Vec::new(),
        }
    }

    /// After a green run: the next confirmation, or, after the third, the
    /// plants for an agent's configuration and `Ready` for the operator's.
    fn confirm(&mut self, a: Attempt) -> Vec<BuildCommand> {
        let run = next_run(&a);
        if run <= GREEN_RUNS {
            let command = BuildCommand::Confirm {
                attempt: a.attempt,
                config: a.config.clone(),
                run,
                plans: a.plans.clone(),
            };
            self.state = State::Waiting(Waiting::Confirmation(a));
            return vec![command];
        }
        if self.is_operator() {
            self.state = State::Done(BuildOutcome::Ready {
                config: a.config.clone(),
                agent: false,
                passed: a.ranges(),
                checks: Vec::new(),
            });
            return Vec::new();
        }
        // The probe runs on the layer the plants use, before them: the
        // plant step releases it (ADR-080, D5).
        let command = BuildCommand::ProbeChecks {
            attempt: a.attempt,
            config: a.config.clone(),
        };
        self.state = State::Waiting(Waiting::Probe(a));
        vec![command]
    }

    /// A green trial the judge refuses before a confirmation: its passes
    /// stay in the feedback.
    fn refuse_green(
        &mut self,
        mut a: Attempt,
        passed: Vec<(String, u64)>,
        unsound: Unsound,
    ) -> Vec<BuildCommand> {
        a.runs.push(passed);
        self.refuse(a, AttemptRefusal::Unsound(unsound))
    }

    /// Records the refused attempt, then the next proposal or `Exhausted`.
    fn refuse(&mut self, a: Attempt, refusal: AttemptRefusal) -> Vec<BuildCommand> {
        self.feedback.push(AttemptFeedback {
            attempt: a.attempt,
            config: a.config,
            refusal,
            passed: a.runs.into_iter().next().unwrap_or_default(),
            refused_hosts: a.refused_hosts,
            refused_hosts_left_out: a.refused_hosts_left_out,
        });
        let last = if self.is_operator() {
            1
        } else {
            self.limits.attempts
        };
        if a.attempt >= last {
            self.state = State::Done(BuildOutcome::Exhausted {
                attempts: a.attempt,
            });
            Vec::new()
        } else {
            self.propose(a.attempt + 1)
        }
    }
}

impl Attempt {
    fn new(attempt: u32, config: EvidenceRef, plans: Vec<SuitePlan>) -> Attempt {
        Attempt {
            attempt,
            config,
            plans,
            used_hosts: Vec::new(),
            refused_hosts: Vec::new(),
            refused_hosts_left_out: 0,
            runs: Vec::new(),
            checks: Vec::new(),
        }
    }

    /// Each suite of the trial with its lowest and highest pass count
    /// over the green runs.
    fn ranges(&self) -> Vec<(String, u64, u64)> {
        let Some(trial) = self.runs.first() else {
            return Vec::new();
        };
        trial
            .iter()
            .enumerate()
            .map(|(k, (name, _))| {
                let counts = self.runs.iter().map(|run| run[k].1);
                let low = counts.clone().min().unwrap_or(0);
                let high = counts.max().unwrap_or(0);
                (name.clone(), low, high)
            })
            .collect()
    }
}

/// The run a confirmation must name: the trial is run 1.
fn next_run(a: &Attempt) -> u32 {
    u32::try_from(a.runs.len())
        .unwrap_or(u32::MAX)
        .saturating_add(1)
}

fn integrity(run: u32, detail: String) -> Unsound {
    Unsound {
        rule: JudgeRule::Integrity,
        suite: None,
        detail: format!("run {run}: {detail}"),
    }
}

/// J7 on run `run`: its planted cases did not show one execution each
/// (ADR-072, D13).
fn counted(run: u32, detail: String) -> Unsound {
    Unsound {
        rule: JudgeRule::Counted,
        suite: None,
        detail: format!("run {run}: {detail}"),
    }
}

/// J1 on the trial: its baseline ran at least one suite, each once.
fn suite_list(passed: &[(String, u64)]) -> Result<(), Unsound> {
    let repeat = |detail: String| Unsound {
        rule: JudgeRule::Repeat,
        suite: None,
        detail,
    };
    if passed.is_empty() {
        return Err(repeat(String::from("the trial's baseline ran no suite")));
    }
    for (k, (name, _)) in passed.iter().enumerate() {
        if passed[..k].iter().any(|(earlier, _)| earlier == name) {
            return Err(repeat(format!("the trial ran the suite {name:?} twice")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_event::Proposal;
    use crate::build_judge::{
        DeclaredCheck, JudgeRule, PlantCase, PlantObservation, PlantPod, PlantRun, PlantSelection,
        PlantedOutcome, ProbeObservation, ProbePod, ProbeRule,
    };
    use crate::values::{ExitStatus, Transcript};
    use alloc::format;
    use alloc::vec;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const JOB: Usage = Usage {
        cost_micro_usd: 1_000,
        duration_ms: 100,
    };

    fn s(text: &str) -> String {
        String::from(text)
    }

    fn limits(attempts: u32) -> BuildBudget {
        BuildBudget {
            attempts,
            budget: Budget {
                cost_micro_usd: 1_000_000,
                duration_ms: 1_000_000,
            },
        }
    }

    fn build(attempts: u32) -> Build {
        let id = BuildId::new(s("build-1")).expect("not blank");
        Build::new(id, limits(attempts)).expect("valid limits")
    }

    fn reference(text: &str) -> EvidenceRef {
        EvidenceRef::parse(text).expect("not blank")
    }

    fn config(n: u32) -> EvidenceRef {
        reference(&format!("evidence/config-{n}"))
    }

    fn commit() -> CommitSha {
        CommitSha::parse(SHA).expect("valid SHA")
    }

    fn requested(source: BuildSource) -> BuildEvent {
        BuildEvent::Requested {
            commit: commit(),
            source,
        }
    }

    fn plans() -> Vec<SuitePlan> {
        vec![
            SuitePlan {
                suite: s("unit"),
                runner: s("vitest"),
            },
            SuitePlan {
                suite: s("api"),
                runner: s("vitest"),
            },
        ]
    }

    fn proposed(n: u32) -> BuildEvent {
        BuildEvent::ProposalWritten {
            proposal: Proposal::Config {
                config: config(n),
                suites: plans(),
            },
            transcript: Transcript::NotRun,
            usage: JOB,
        }
    }

    fn asked(text: &str) -> BuildEvent {
        BuildEvent::ProposalWritten {
            proposal: Proposal::Question { text: s(text) },
            transcript: Transcript::NotRun,
            usage: JOB,
        }
    }

    fn passed(unit: u64, api: u64) -> Vec<(String, u64)> {
        vec![(s("unit"), unit), (s("api"), api)]
    }

    fn egress() -> EgressSummary {
        EgressSummary {
            log: reference("evidence/egress-1"),
            connections: vec![
                (s("registry.npmjs.org:443"), 12),
                (s("binaries.prisma.sh:443"), 0),
                (s("registry.yarnpkg.com:443"), 1),
            ],
            refused: vec![s("github.com:443")],
            refused_left_out: 3,
        }
    }

    fn tried(result: TrialResult) -> BuildEvent {
        BuildEvent::TrialFinished {
            exemptions: vec![],
            egress: Some(egress()),
            result,
            usage: JOB,
        }
    }

    fn green(unit: u64, api: u64) -> TrialResult {
        TrialResult::Green {
            passed: passed(unit, api),
        }
    }

    fn refused(step: TrialStep) -> TrialResult {
        TrialResult::Refused {
            step,
            detail: s("exit status 1: the install failed"),
        }
    }

    fn confirmed(run: u32, result: TrialResult) -> BuildEvent {
        BuildEvent::ConfirmationFinished {
            run,
            result,
            usage: JOB,
        }
    }

    fn sound(suite: &str) -> Vec<PlantObservation> {
        use PlantCase::{Fail, Flaky, Pass, Snapshot, Unhandled};
        use PlantPod::{PassFail, Unhandled as P2};
        use PlantSelection::{File, Single, Suite};
        use PlantedOutcome::{Failed, Passed};
        let ran = |green: bool, cases: &[(PlantCase, PlantedOutcome)]| PlantRun::Ran {
            green,
            suites: vec![s(suite)],
            cases: cases.to_vec(),
            unplanted_failures: 0,
            exits: Vec::new(),
        };
        let obs = |pod, selection, run| PlantObservation {
            suite: s(suite),
            pod,
            selection,
            run,
        };
        let p1 = [
            (Pass, Passed),
            (Fail, Failed),
            (Flaky, Failed),
            (Snapshot, Failed),
        ];
        let mut all = vec![
            obs(PassFail, Suite, ran(false, &p1)),
            obs(PassFail, Single(Pass), ran(true, &[(Pass, Passed)])),
        ];
        for case in [Fail, Flaky, Snapshot] {
            all.push(obs(PassFail, Single(case), ran(false, &[(case, Failed)])));
        }
        all.extend([
            obs(PassFail, File, ran(false, &p1)),
            obs(P2, Suite, PlantRun::NoReport),
            obs(P2, Single(Unhandled), PlantRun::NoReport),
            obs(P2, File, PlantRun::NoReport),
        ]);
        all
    }

    fn planted(observations: Vec<PlantObservation>, usage: Usage) -> BuildEvent {
        BuildEvent::PlantsFinished {
            observations,
            guarded: Vec::new(),
            usage,
        }
    }

    fn sound_plants() -> BuildEvent {
        let mut all = sound("unit");
        all.extend(sound("api"));
        planted(all, JOB)
    }

    /// The probe of a configuration that declares no check: no pod, no
    /// usage (ADR-080, D5).
    fn probed() -> BuildEvent {
        probe_event(vec![], vec![], vec![])
    }

    fn probe_event(
        declared: Vec<DeclaredCheck>,
        places: Vec<String>,
        observations: Vec<ProbeObservation>,
    ) -> BuildEvent {
        BuildEvent::ChecksProbed {
            declared,
            places,
            skipped_l: vec![],
            skipped_t: vec![],
            observations,
            usage: Usage::default(),
        }
    }

    fn adopted() -> BuildEvent {
        BuildEvent::Adopted {
            config: reference("evidence/adopted"),
            usage: JOB,
        }
    }

    /// Feeds every event, each of which must be accepted, and returns the
    /// build with the commands of the last.
    fn feed(mut b: Build, events: Vec<BuildEvent>) -> (Build, Vec<BuildCommand>) {
        let mut last = vec![];
        for (k, event) in events.into_iter().enumerate() {
            let (next, commands) = b
                .handle(event.clone())
                .unwrap_or_else(|e| panic!("event {k} {event:?}: {e}"));
            b = next;
            last = commands;
        }
        (b, last)
    }

    fn done(b: &Build) -> BuildOutcome {
        match b.stage() {
            BuildStage::Done(outcome) => outcome,
            other => panic!("not done: {other:?}"),
        }
    }

    /// Through the trial and both confirmations of attempt 1.
    fn confirmed_path() -> Vec<BuildEvent> {
        vec![
            requested(BuildSource::Agent),
            proposed(1),
            tried(green(10, 5)),
            confirmed(2, green(12, 5)),
            confirmed(3, green(11, 6)),
        ]
    }

    #[test]
    fn build_budget_bounds() {
        let id = || BuildId::new(s("b")).expect("not blank");
        for attempts in [0, 33, u32::MAX] {
            assert_eq!(
                Build::new(id(), limits(attempts)),
                Err(DomainError::InvalidAttempts(attempts))
            );
        }
        for attempts in [1, 32] {
            assert!(Build::new(id(), limits(attempts)).is_ok(), "{attempts}");
        }
        let mut zero = limits(1);
        zero.budget.cost_micro_usd = 0;
        assert_eq!(
            Build::new(id(), zero),
            Err(DomainError::InvalidBudget(BudgetDimension::Cost))
        );
        let mut zero = limits(1);
        zero.budget.duration_ms = 0;
        assert_eq!(
            Build::new(id(), zero),
            Err(DomainError::InvalidBudget(BudgetDimension::Duration))
        );
        for blank in ["", " ", "\u{200B}"] {
            assert_eq!(BuildId::new(s(blank)), Err(DomainError::BlankBuildId));
        }
    }

    #[test]
    fn agent_path_ends_ready() {
        let b = build(4);
        let (b, commands) = feed(b, vec![requested(BuildSource::Agent)]);
        assert_eq!(
            commands,
            vec![BuildCommand::Propose {
                commit: commit(),
                attempt: 1,
                feedback: vec![],
            }]
        );
        let (b, commands) = feed(b, vec![proposed(1)]);
        assert_eq!(
            commands,
            vec![BuildCommand::Try {
                attempt: 1,
                config: config(1),
                plans: plans()
            }]
        );
        let (b, commands) = feed(b, vec![tried(green(10, 5))]);
        assert_eq!(b.stage(), BuildStage::Confirm);
        assert_eq!(
            commands,
            vec![BuildCommand::Confirm {
                attempt: 1,
                config: config(1),
                run: 2,
                plans: plans()
            }]
        );
        let (b, commands) = feed(b, vec![confirmed(2, green(12, 5))]);
        assert_eq!(
            commands,
            vec![BuildCommand::Confirm {
                attempt: 1,
                config: config(1),
                run: 3,
                plans: plans()
            }]
        );
        let (b, commands) = feed(b, vec![confirmed(3, green(11, 6))]);
        assert_eq!(b.stage(), BuildStage::Probe);
        assert_eq!(
            commands,
            vec![BuildCommand::ProbeChecks {
                attempt: 1,
                config: config(1),
            }]
        );
        let (b, commands) = feed(b, vec![probed()]);
        assert_eq!(b.stage(), BuildStage::Plant);
        assert_eq!(
            commands,
            vec![BuildCommand::Plant {
                attempt: 1,
                config: config(1),
                plans: plans(),
                crash_codes: CrashCodes::of("build-1", 1),
            }]
        );
        let (b, commands) = feed(b, vec![sound_plants()]);
        assert_eq!(b.stage(), BuildStage::Adopt);
        // 99 % of the lowest run, at least 1; the hosts with a connection,
        // in the session's order.
        assert_eq!(
            commands,
            vec![BuildCommand::Adopt {
                config: config(1),
                minimums: vec![(s("unit"), 9), (s("api"), 4)],
                egress: vec![s("registry.npmjs.org:443"), s("registry.yarnpkg.com:443")],
                checks: vec![],
            }]
        );
        let (b, commands) = feed(b, vec![adopted()]);
        assert!(commands.is_empty());
        assert_eq!(
            done(&b),
            BuildOutcome::Ready {
                config: reference("evidence/adopted"),
                agent: true,
                passed: vec![(s("unit"), 10, 12), (s("api"), 5, 6)],
                checks: vec![],
            }
        );
        assert_eq!(
            b.spent(),
            Usage {
                cost_micro_usd: 6_000,
                duration_ms: 600
            }
        );
        assert!(b.feedback().is_empty());
        assert_eq!(b.expects(), None);
    }

    #[test]
    fn a_trial_without_egress_adopts_none() {
        let mut events = confirmed_path();
        events[2] = BuildEvent::TrialFinished {
            exemptions: vec![],
            egress: None,
            result: green(10, 5),
            usage: JOB,
        };
        events.extend([probed(), sound_plants()]);
        let (_, commands) = feed(build(1), events);
        assert!(
            matches!(&commands[..], [BuildCommand::Adopt { egress, .. }] if egress.is_empty()),
            "{commands:?}"
        );
    }

    #[test]
    fn single_attempt_exhausts() {
        let (b, commands) = feed(
            build(1),
            vec![
                requested(BuildSource::Agent),
                proposed(1),
                tried(refused(TrialStep::Prepare)),
            ],
        );
        assert!(commands.is_empty(), "no second Propose: {commands:?}");
        assert_eq!(done(&b), BuildOutcome::Exhausted { attempts: 1 });
        assert_eq!(b.feedback().len(), 1);
        assert_eq!(
            b.feedback()[0].refusal,
            AttemptRefusal::Step {
                step: TrialStep::Prepare,
                detail: s("exit status 1: the install failed")
            }
        );
        assert_eq!(b.feedback()[0].refused_hosts, vec![s("github.com:443")]);
        assert_eq!(b.feedback()[0].refused_hosts_left_out, 3);
        assert!(b.feedback()[0].passed.is_empty());
    }

    #[test]
    fn last_attempt_exhausts() {
        let (mut b, _) = feed(build(16), vec![requested(BuildSource::Agent)]);
        for n in 1..=16 {
            let (next, commands) = feed(b, vec![proposed(n), tried(refused(TrialStep::Open))]);
            b = next;
            if n < 16 {
                match &commands[..] {
                    [
                        BuildCommand::Propose {
                            attempt, feedback, ..
                        },
                    ] => {
                        assert_eq!(*attempt, n + 1);
                        assert_eq!(feedback.len(), n as usize);
                        assert_eq!(feedback.last().map(|f| &f.config), Some(&config(n)));
                        assert_eq!(feedback.last().map(|f| f.attempt), Some(n));
                    }
                    other => panic!("attempt {n}: {other:?}"),
                }
            } else {
                assert!(commands.is_empty());
            }
        }
        assert_eq!(done(&b), BuildOutcome::Exhausted { attempts: 16 });
        assert_eq!(b.feedback().len(), 16);
    }

    #[test]
    fn question_first_ends() {
        let (b, commands) = feed(
            build(16),
            vec![
                requested(BuildSource::Agent),
                asked("Which image runs Python 3.12?"),
            ],
        );
        assert!(commands.is_empty(), "nothing tried: {commands:?}");
        assert_eq!(
            done(&b),
            BuildOutcome::Question {
                text: s("Which image runs Python 3.12?")
            }
        );
    }

    #[test]
    fn blank_question_refused() {
        let (b, _) = feed(build(2), vec![requested(BuildSource::Agent)]);
        for blank in ["", "\u{200B}\u{200B}", "\u{3164}", " \n"] {
            assert_eq!(
                b.clone().handle(asked(blank)),
                Err(DomainError::BlankBuildField(
                    BuildEventKind::ProposalWritten
                )),
                "{blank:?}"
            );
        }
        assert_eq!(b.stage(), BuildStage::Propose);
    }

    #[test]
    fn blank_details_refused() {
        let (b, _) = feed(build(2), vec![requested(BuildSource::Agent), proposed(1)]);
        let blank = TrialResult::Refused {
            step: TrialStep::Check,
            detail: s("\u{FEFF}"),
        };
        assert_eq!(
            b.clone().handle(tried(blank.clone())),
            Err(DomainError::BlankBuildField(BuildEventKind::TrialFinished))
        );
        assert_eq!(
            b.clone().handle(BuildEvent::JobFailed {
                detail: s(" "),
                usage: JOB
            }),
            Err(DomainError::BlankBuildField(BuildEventKind::JobFailed))
        );
        let (c, _) = feed(b, vec![tried(green(1, 1))]);
        assert_eq!(
            c.handle(confirmed(2, blank)),
            Err(DomainError::BlankBuildField(
                BuildEventKind::ConfirmationFinished
            ))
        );
    }

    #[test]
    fn job_failed_ends_the_build() {
        let (b, _) = feed(build(2), confirmed_path());
        let (b, commands) = feed(
            b,
            vec![BuildEvent::JobFailed {
                detail: s("pod creation failed"),
                usage: JOB,
            }],
        );
        assert!(commands.is_empty());
        assert_eq!(
            done(&b),
            BuildOutcome::Failed {
                detail: s("pod creation failed")
            }
        );
    }

    /// The refusal of the third run is J1's, and the next attempt gets it.
    #[test]
    fn flaky_third_run_unsound() {
        let mut events = confirmed_path();
        events[4] = confirmed(3, refused(TrialStep::Baseline));
        let (b, commands) = feed(build(2), events);
        let feedback = &b.feedback()[0];
        match &feedback.refusal {
            AttemptRefusal::Unsound(unsound) => {
                assert_eq!(unsound.rule, JudgeRule::Repeat);
                assert!(unsound.detail.contains("run 3"), "{unsound:?}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(feedback.passed, passed(10, 5));
        assert!(matches!(
            &commands[..],
            [BuildCommand::Propose { attempt: 2, .. }]
        ));
    }

    /// A tracked file changed: J2, in the trial and in a confirmation.
    #[test]
    fn integrity_is_unsound() {
        for (k, events) in [
            vec![
                requested(BuildSource::Agent),
                proposed(1),
                tried(refused(TrialStep::Integrity)),
            ],
            {
                let mut events = confirmed_path();
                events[3] = confirmed(2, refused(TrialStep::Integrity));
                events.truncate(4);
                events
            },
        ]
        .into_iter()
        .enumerate()
        {
            let (b, _) = feed(build(1), events);
            assert_eq!(done(&b), BuildOutcome::Exhausted { attempts: 1 });
            assert!(
                matches!(&b.feedback()[0].refusal, AttemptRefusal::Unsound(u) if u.rule == JudgeRule::Integrity),
                "{k}: {:?}",
                b.feedback()
            );
        }
    }

    /// A counted run whose planted cases did not show one execution each:
    /// J7, in the trial and in each confirmation, naming the run
    /// (ADR-072, D13).
    #[test]
    fn planted_refusal_is_j7() {
        for run in 1..=3u32 {
            let mut events = confirmed_path();
            let at = usize::try_from(run).expect("small") + 1;
            events[at] = if run == 1 {
                tried(refused(TrialStep::Planted))
            } else {
                confirmed(run, refused(TrialStep::Planted))
            };
            events.truncate(at + 1);
            let (b, _) = feed(build(1), events);
            assert_eq!(done(&b), BuildOutcome::Exhausted { attempts: 1 });
            match &b.feedback()[0].refusal {
                AttemptRefusal::Unsound(u) => {
                    assert_eq!(u.rule, JudgeRule::Counted, "run {run}");
                    assert!(u.detail.starts_with(&format!("run {run}: ")), "{u:?}");
                }
                other => panic!("run {run}: {other:?}"),
            }
        }
    }

    #[test]
    fn suite_list_changes_unsound() {
        for other in [
            vec![(s("unit"), 10)],
            vec![(s("api"), 5), (s("unit"), 10)],
            vec![(s("unit"), 10), (s("api"), 5), (s("e2e"), 1)],
            vec![(s("unit"), 10), (s("Api"), 5)],
        ] {
            let mut events = confirmed_path();
            events[3] = confirmed(
                2,
                TrialResult::Green {
                    passed: other.clone(),
                },
            );
            events.truncate(4);
            let (b, _) = feed(build(1), events);
            assert!(
                matches!(&b.feedback()[0].refusal, AttemptRefusal::Unsound(u) if u.rule == JudgeRule::Repeat),
                "{other:?}: {:?}",
                b.feedback()
            );
        }
        // A trial whose baseline ran no suite, or one suite twice.
        for trial in [vec![], vec![(s("unit"), 1), (s("unit"), 2)]] {
            let (b, _) = feed(
                build(1),
                vec![
                    requested(BuildSource::Agent),
                    proposed(1),
                    tried(TrialResult::Green { passed: trial }),
                ],
            );
            assert!(
                matches!(&b.feedback()[0].refusal, AttemptRefusal::Unsound(u) if u.rule == JudgeRule::Repeat),
                "{:?}",
                b.feedback()
            );
        }
    }

    #[test]
    fn unsound_plants_go_back_to_the_agent() {
        let mut events = confirmed_path();
        let mut observations = sound("unit");
        observations.extend(sound("api"));
        // The fail case reported as passed in the api baseline (index 9:
        // the first of api's nine runs).
        observations[9].run = PlantRun::Ran {
            green: false,
            suites: vec![s("api")],
            cases: vec![
                (PlantCase::Pass, PlantedOutcome::Passed),
                (PlantCase::Fail, PlantedOutcome::Passed),
            ],
            unplanted_failures: 0,
            exits: Vec::new(),
        };
        events.extend([probed(), planted(observations, JOB)]);
        let (b, commands) = feed(build(2), events);
        match &b.feedback()[0].refusal {
            AttemptRefusal::Unsound(u) => {
                assert_eq!(u.rule, JudgeRule::BaselineSurfaces);
                assert_eq!(u.suite.as_deref(), Some("api"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            &commands[..],
            [BuildCommand::Propose { attempt: 2, .. }]
        ));
    }

    #[test]
    fn operator_source_rules() {
        let source = BuildSource::Operator {
            config: reference("evidence/operator"),
        };
        let (b, commands) = feed(build(5), vec![requested(source.clone())]);
        assert_eq!(
            commands,
            vec![BuildCommand::Try {
                attempt: 1,
                config: reference("evidence/operator"),
                plans: vec![]
            }]
        );
        // No proposal is awaited.
        assert_eq!(
            b.clone().handle(proposed(1)),
            Err(DomainError::UnexpectedBuildEvent {
                expected: Some(BuildEventKind::TrialFinished),
                got: BuildEventKind::ProposalWritten,
            })
        );
        // An operator's reference is never exempted.
        let exempted = BuildEvent::TrialFinished {
            exemptions: vec![ExemptionRecord {
                container: s("app"),
                image: s("library/node"),
                digest: s("sha256:00"),
                registry: s("docker.io"),
                scope: s("library/"),
            }],
            egress: None,
            result: green(1, 1),
            usage: JOB,
        };
        assert_eq!(
            b.clone().handle(exempted),
            Err(DomainError::OperatorExemption)
        );
        // Trial and two confirmations, then Ready with the operator's
        // configuration: no Plant, no Adopt.
        let (b, commands) = feed(
            b,
            vec![
                tried(green(10, 5)),
                confirmed(2, green(10, 5)),
                confirmed(3, green(9, 5)),
            ],
        );
        assert!(commands.is_empty(), "{commands:?}");
        assert_eq!(
            done(&b),
            BuildOutcome::Ready {
                config: reference("evidence/operator"),
                agent: false,
                passed: vec![(s("unit"), 9, 10), (s("api"), 5, 5)],
                checks: vec![],
            }
        );
        assert_eq!(
            b.handle(sound_plants()),
            Err(DomainError::UnexpectedBuildEvent {
                expected: None,
                got: BuildEventKind::PlantsFinished,
            })
        );
        // A refused operator trial ends the build after its one attempt.
        let (b, commands) = feed(
            build(5),
            vec![requested(source), tried(refused(TrialStep::Check))],
        );
        assert!(commands.is_empty());
        assert_eq!(done(&b), BuildOutcome::Exhausted { attempts: 1 });
    }

    #[test]
    fn agent_trials_may_report_exemptions() {
        let mut events = confirmed_path();
        events[2] = BuildEvent::TrialFinished {
            exemptions: vec![ExemptionRecord {
                container: s("app"),
                image: s("library/node"),
                digest: s("sha256:00"),
                registry: s("docker.io"),
                scope: s("library/"),
            }],
            egress: None,
            result: green(10, 5),
            usage: JOB,
        };
        let (b, _) = feed(build(1), events);
        assert_eq!(b.stage(), BuildStage::Probe);
    }

    #[test]
    fn overbudget_during_plants() {
        let mut tight = limits(3);
        // Four jobs of 100 ms fit; the plants' 601 ms cross the limit by 1.
        tight.budget.duration_ms = 1_000;
        let b = Build::new(BuildId::new(s("b")).expect("id"), tight).expect("valid");
        let (b, _) = feed(b, confirmed_path());
        let (b, _) = feed(b, vec![probed()]);
        let mut all = sound("unit");
        all.extend(sound("api"));
        let usage = Usage {
            cost_micro_usd: 0,
            duration_ms: 601,
        };
        let (b, commands) = feed(b, vec![planted(all, usage)]);
        assert!(commands.is_empty(), "{commands:?}");
        assert_eq!(
            done(&b),
            BuildOutcome::OverBudget(Overrun {
                dimension: BudgetDimension::Duration,
                spent: Usage {
                    cost_micro_usd: 4_000,
                    duration_ms: 1_001,
                },
                budget: tight.budget,
            })
        );
    }

    #[test]
    fn build_rejects_out_of_order() {
        let b = build(2);
        assert_eq!(
            b.clone().handle(tried(green(1, 1))),
            Err(DomainError::UnexpectedBuildEvent {
                expected: Some(BuildEventKind::Requested),
                got: BuildEventKind::TrialFinished,
            })
        );
        assert_eq!(
            b.clone().handle(BuildEvent::JobFailed {
                detail: s("x"),
                usage: JOB
            }),
            Err(DomainError::UnexpectedBuildEvent {
                expected: Some(BuildEventKind::Requested),
                got: BuildEventKind::JobFailed,
            })
        );
        let (b, _) = feed(b, vec![requested(BuildSource::Agent)]);
        for event in [
            requested(BuildSource::Agent),
            tried(green(1, 1)),
            confirmed(2, green(1, 1)),
            probed(),
            sound_plants(),
            adopted(),
        ] {
            assert_eq!(
                b.clone().handle(event.clone()),
                Err(DomainError::UnexpectedBuildEvent {
                    expected: Some(BuildEventKind::ProposalWritten),
                    got: event.kind(),
                })
            );
        }
        let (b, _) = feed(b, vec![proposed(1), tried(green(1, 1))]);
        assert_eq!(
            b.clone().handle(confirmed(3, green(1, 1))),
            Err(DomainError::WrongConfirmationRun {
                expected: 2,
                got: 3
            })
        );
        // A refused event is never charged and leaves the build as it was.
        let before = b.clone();
        let _ = b.clone().handle(confirmed(3, green(1, 1)));
        assert_eq!(b, before);
        let (b, _) = feed(b, vec![confirmed(2, green(1, 1))]);
        assert_eq!(
            b.clone().handle(confirmed(2, green(1, 1))),
            Err(DomainError::WrongConfirmationRun {
                expected: 3,
                got: 2
            })
        );
    }

    /// QA of #267: the adopted minimum and the `Ready` range come from the
    /// lowest of the three runs wherever it falls, not from the trial or
    /// the first two runs.
    #[test]
    fn minimums_come_from_the_lowest_of_three_runs() {
        for (runs, low) in [([12, 10, 11], 10), ([12, 11, 10], 10), ([11, 12, 10], 10)] {
            let events = vec![
                requested(BuildSource::Agent),
                proposed(1),
                tried(green(runs[0], 50)),
                confirmed(2, green(runs[1], 50)),
                confirmed(3, green(runs[2], 50)),
                probed(),
                sound_plants(),
            ];
            let (b, commands) = feed(build(1), events);
            assert_eq!(
                commands,
                vec![BuildCommand::Adopt {
                    config: config(1),
                    minimums: vec![(s("unit"), 9), (s("api"), 49)],
                    egress: vec![s("registry.npmjs.org:443"), s("registry.yarnpkg.com:443")],
                    checks: vec![],
                }],
                "{runs:?}"
            );
            let (b, _) = feed(b, vec![adopted()]);
            assert_eq!(
                done(&b),
                BuildOutcome::Ready {
                    config: reference("evidence/adopted"),
                    agent: true,
                    passed: vec![(s("unit"), low, 12), (s("api"), 50, 50)],
                    checks: vec![],
                },
                "{runs:?}"
            );
        }
    }

    /// QA of #267: a `JobFailed` is charged like any event, and its
    /// crossing ends the build over budget.
    #[test]
    fn job_failed_usage_is_charged() {
        let (b, _) = feed(build(2), confirmed_path());
        let (b, _) = feed(
            b,
            vec![BuildEvent::JobFailed {
                detail: s("pod creation failed"),
                usage: JOB,
            }],
        );
        assert_eq!(
            b.spent(),
            Usage {
                cost_micro_usd: 5_000,
                duration_ms: 500
            }
        );
        let id = BuildId::new(s("build-2")).expect("not blank");
        let mut tight = limits(2);
        // The path spends 400 ms; the failed job's 100 ms cross 450.
        tight.budget.duration_ms = 450;
        let b = Build::new(id, tight).expect("valid limits");
        let (b, _) = feed(b, confirmed_path());
        let (b, commands) = feed(
            b,
            vec![BuildEvent::JobFailed {
                detail: s("pod creation failed"),
                usage: JOB,
            }],
        );
        assert!(commands.is_empty());
        assert!(
            matches!(done(&b), BuildOutcome::OverBudget(_)),
            "{:?}",
            b.stage()
        );
    }

    /// QA of #267: every command of a later attempt names that attempt
    /// (deviation 1 of the PR: the pods' run names come from it).
    #[test]
    fn later_attempts_name_themselves() {
        let (b, _) = feed(
            build(2),
            vec![
                requested(BuildSource::Agent),
                proposed(1),
                tried(refused(TrialStep::Prepare)),
                proposed(2),
            ],
        );
        let (b, commands) = feed(b, vec![tried(green(10, 5))]);
        assert_eq!(
            commands,
            vec![BuildCommand::Confirm {
                attempt: 2,
                config: config(2),
                run: 2,
                plans: plans()
            }]
        );
        let (b, commands) = feed(b, vec![confirmed(2, green(10, 5))]);
        assert_eq!(
            commands,
            vec![BuildCommand::Confirm {
                attempt: 2,
                config: config(2),
                run: 3,
                plans: plans()
            }]
        );
        let (b, commands) = feed(b, vec![confirmed(3, green(10, 5))]);
        assert_eq!(
            commands,
            vec![BuildCommand::ProbeChecks {
                attempt: 2,
                config: config(2),
            }]
        );
        let (_, commands) = feed(b, vec![probed()]);
        assert_eq!(
            commands,
            vec![BuildCommand::Plant {
                attempt: 2,
                config: config(2),
                plans: plans(),
                crash_codes: CrashCodes::of("build-1", 2),
            }]
        );
    }

    /// QA of #267: a green trial refused for its suite list keeps its
    /// passes in the feedback.
    #[test]
    fn a_refused_green_trial_keeps_its_passes() {
        let doubled = vec![(s("unit"), 10), (s("unit"), 3)];
        let (b, _) = feed(
            build(2),
            vec![
                requested(BuildSource::Agent),
                proposed(1),
                tried(TrialResult::Green {
                    passed: doubled.clone(),
                }),
            ],
        );
        let feedback = &b.feedback()[0];
        assert!(
            matches!(&feedback.refusal, AttemptRefusal::Unsound(u) if u.rule == JudgeRule::Repeat),
            "{feedback:?}"
        );
        assert_eq!(feedback.passed, doubled);
    }

    /// QA of #267: a confirmation's integrity refusal names its run.
    #[test]
    fn integrity_names_the_run() {
        for run in [2, 3] {
            let mut events = confirmed_path();
            events.truncate(2 + usize::try_from(run).expect("small"));
            let last = events.len() - 1;
            events[last] = confirmed(run, refused(TrialStep::Integrity));
            let (b, _) = feed(build(1), events);
            match &b.feedback()[0].refusal {
                AttemptRefusal::Unsound(u) => {
                    assert_eq!(u.rule, JudgeRule::Integrity);
                    assert!(u.detail.starts_with(&format!("run {run}: ")), "{u:?}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// QA of #267: the judge reads the trial's suites, not the plans the
    /// proposal named: a suite the trial ran without a plan has no plant
    /// run and is unsound.
    #[test]
    fn the_trial_s_suites_are_judged_not_the_plans() {
        let (b, _) = feed(
            build(1),
            vec![
                requested(BuildSource::Agent),
                BuildEvent::ProposalWritten {
                    proposal: Proposal::Config {
                        config: config(1),
                        suites: plans().into_iter().take(1).collect(),
                    },
                    transcript: Transcript::NotRun,
                    usage: JOB,
                },
                tried(green(10, 5)),
                confirmed(2, green(10, 5)),
                confirmed(3, green(10, 5)),
                probed(),
                planted(sound("unit"), JOB),
            ],
        );
        assert_eq!(done(&b), BuildOutcome::Exhausted { attempts: 1 });
        match &b.feedback()[0].refusal {
            AttemptRefusal::Unsound(u) => {
                assert_eq!(u.rule, JudgeRule::BaselineSurfaces);
                assert_eq!(u.suite.as_deref(), Some("api"));
            }
            other => panic!("{other:?}"),
        }
    }

    // ------------------------------------------------ The probe (ADR-080)

    fn ran(check: CodeCheck, pod: ProbePod, code: i32, failure: i32) -> ProbeObservation {
        let status = ExitStatus::Code(code);
        ProbeObservation {
            check,
            pod,
            run: ProbeRun::Ran {
                status,
                outcome: CodeCheckOutcome::of(status, failure),
                tail: s("src/a.ts:1"),
            },
        }
    }

    use crate::build_judge::CodeCheckOutcome;

    /// A lint that finds its plant and a typecheck that is `/bin/true`.
    fn lint_kept_typecheck_true() -> BuildEvent {
        probe_event(
            vec![
                DeclaredCheck {
                    check: CodeCheck::Lint,
                    after_setup: false,
                },
                DeclaredCheck {
                    check: CodeCheck::Typecheck,
                    after_setup: true,
                },
            ],
            vec![s("src/a.ts")],
            vec![
                ran(CodeCheck::Lint, ProbePod::L, 1, 1),
                ran(CodeCheck::Typecheck, ProbePod::L, 0, 2),
                ran(CodeCheck::Lint, ProbePod::T, 0, 1),
                ran(CodeCheck::Typecheck, ProbePod::T, 0, 2),
            ],
        )
    }

    #[test]
    fn lint_kept_typecheck_refused_adopts_lint_only() {
        let mut events = confirmed_path();
        events.extend([lint_kept_typecheck_true(), sound_plants()]);
        let (b, commands) = feed(build(1), events);
        assert!(
            matches!(&commands[..], [BuildCommand::Adopt { checks, .. }] if *checks == vec![CodeCheck::Lint]),
            "{commands:?}"
        );
        let (b, _) = feed(b, vec![adopted()]);
        let BuildOutcome::Ready { checks, .. } = done(&b) else {
            panic!("not ready");
        };
        assert_eq!(checks[0], (CodeCheck::Lint, CheckVerdict::Kept));
        assert!(
            matches!(
                &checks[1],
                (CodeCheck::Typecheck, CheckVerdict::NotConfigured { rule: ProbeRule::FindsItsPlant, detail })
                    if detail.contains("pod T")
            ),
            "{checks:?}"
        );
    }

    /// Whatever the verdicts, the build goes on to the plants and ends
    /// `Ready` with the same configuration and ranges: only `checks`
    /// differs (ADR-080, D4).
    #[test]
    fn ready_does_not_depend_on_verdicts() {
        let end = |probe: BuildEvent| {
            let mut events = confirmed_path();
            events.extend([probe, sound_plants(), adopted()]);
            let (b, _) = feed(build(1), events);
            match done(&b) {
                BuildOutcome::Ready {
                    config,
                    agent,
                    passed,
                    ..
                } => (config, agent, passed, b.spent()),
                other => panic!("{other:?}"),
            }
        };
        let none = end(probed());
        assert_eq!(end(lint_kept_typecheck_true()), none);
        let no_place = probe_event(
            vec![DeclaredCheck {
                check: CodeCheck::Lint,
                after_setup: false,
            }],
            vec![],
            vec![],
        );
        assert_eq!(end(no_place), none);
    }

    #[test]
    fn no_place_build_stays_ready() {
        let declared = vec![DeclaredCheck {
            check: CodeCheck::Typecheck,
            after_setup: true,
        }];
        let mut events = confirmed_path();
        events.extend([probe_event(declared, vec![], vec![]), sound_plants()]);
        let (b, commands) = feed(build(1), events);
        assert!(
            matches!(&commands[..], [BuildCommand::Adopt { checks, .. }] if checks.is_empty()),
            "{commands:?}"
        );
        let (b, _) = feed(b, vec![adopted()]);
        let BuildOutcome::Ready { checks, .. } = done(&b) else {
            panic!("not ready");
        };
        assert!(
            matches!(
                &checks[..],
                [(
                    CodeCheck::Typecheck,
                    CheckVerdict::NotConfigured {
                        rule: ProbeRule::Probed,
                        ..
                    }
                )]
            ),
            "{checks:?}"
        );
    }

    #[test]
    fn operator_build_runs_no_probe() {
        let source = BuildSource::Operator {
            config: reference("evidence/operator"),
        };
        let (b, commands) = feed(
            build(1),
            vec![
                requested(source),
                tried(green(10, 5)),
                confirmed(2, green(10, 5)),
                confirmed(3, green(10, 5)),
            ],
        );
        assert!(commands.is_empty());
        assert!(
            matches!(done(&b), BuildOutcome::Ready { agent: false, checks, .. } if checks.is_empty())
        );
        assert_eq!(
            b.handle(probed()),
            Err(DomainError::UnexpectedBuildEvent {
                expected: None,
                got: BuildEventKind::ChecksProbed,
            })
        );
    }

    #[test]
    fn probe_is_charged_and_refuses_blank_details() {
        let (b, _) = feed(build(1), confirmed_path());
        assert_eq!(b.expects(), Some(BuildEventKind::ChecksProbed));
        for blank in ["", " ", "\u{200B}"] {
            let event = probe_event(
                vec![DeclaredCheck {
                    check: CodeCheck::Lint,
                    after_setup: false,
                }],
                vec![s("src/a.ts")],
                vec![ProbeObservation {
                    check: CodeCheck::Lint,
                    pod: ProbePod::L,
                    run: ProbeRun::Refused { detail: s(blank) },
                }],
            );
            assert_eq!(
                b.clone().handle(event),
                Err(DomainError::BlankBuildField(BuildEventKind::ChecksProbed)),
                "{blank:?}"
            );
        }
        let BuildEvent::ChecksProbed {
            declared,
            places,
            skipped_l,
            skipped_t,
            observations,
            ..
        } = lint_kept_typecheck_true()
        else {
            unreachable!()
        };
        let charged = BuildEvent::ChecksProbed {
            declared,
            places,
            skipped_l,
            skipped_t,
            observations,
            usage: JOB,
        };
        let before = b.spent();
        let (b, _) = feed(b, vec![charged]);
        assert_eq!(b.spent().duration_ms, before.duration_ms + JOB.duration_ms);
        assert_eq!(b.stage(), BuildStage::Plant);
    }

    /// Unsound plants after a probe that kept a check: the next attempt
    /// probes again, and its verdicts replace the first attempt's.
    #[test]
    fn a_later_attempt_probes_again() {
        let mut events = confirmed_path();
        let mut bad = sound("unit");
        bad.extend(sound("api"));
        bad.pop();
        events.extend([
            lint_kept_typecheck_true(),
            planted(bad, JOB),
            proposed(2),
            tried(green(10, 5)),
            confirmed(2, green(10, 5)),
            confirmed(3, green(10, 5)),
        ]);
        let (b, commands) = feed(build(2), events);
        assert!(
            matches!(
                &commands[..],
                [BuildCommand::ProbeChecks { attempt: 2, .. }]
            ),
            "{commands:?}"
        );
        let (b, _) = feed(b, vec![probed(), sound_plants(), adopted()]);
        assert!(matches!(done(&b), BuildOutcome::Ready { checks, .. } if checks.is_empty()));
    }
}
