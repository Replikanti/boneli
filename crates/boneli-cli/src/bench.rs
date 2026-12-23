//! `boneli bench` (ADR-100, ADR-119): one round of the benchmark over a
//! built case set.
//!
//! The stages, each refusing before the next one costs anything:
//!
//! 1. what must be readable is read, and nothing runs when something is
//!    not ([`wire`], [`limit_problem`] and [`admitted`], exit code 2);
//! 2. a line says what the round may cost, from the listed cases;
//! 3. the calibration: a round of the oracle, which answers each case with
//!    its own hidden answers;
//! 4. the worst case, now from the calibrated cases, is held to the
//!    round's limit;
//! 5. the controls the round file names, which must score nothing;
//! 6. the measured round, the only one that is paid for.
//!
//! A dry run ends after stage 5 and needs no secret. Standard output holds
//! numbers, enums and the round's label and model only: no case id, no
//! path and no failure text (ADR-100, D11). Those are in the private files
//! ([`store`]).

use std::io::Write;

use boneli_app::{
    Calibration, CaseResult, Cases, CasesError, Clock, Ids, Replica, Round, RoundAgent,
    RoundReport, RunBench, RunBenchError,
};
use boneli_domain::bench::{Exclusion, Mark, Metric};
use boneli_domain::{CaseId, RunEvent, RunId};

use crate::case_build::RepoCheck;
use crate::egress::Sessions;
use crate::log::{Level, Log};
use crate::rigs::{CliCaseRigs, NoAgent, RigAgents, RigEntry, RigPorts};
use crate::{EXIT_FAILED, EXIT_OK};

use agent::{CaseJobs, MeasuredPorts, RoundAgents};
use git::{CaseRoots, RoundCases, RoundGit, RoundRigs};
use round_file::RoundFile;
use store::{RoundStore, RoundStores};

pub mod agent;
pub mod git;
pub mod round_file;
pub mod store;
pub mod wire;

/// What a run is asked to do.
pub struct BenchPlan<'a> {
    /// The round.
    pub file: &'a RoundFile,
    /// The cap of one job, `agent.claude_code.max_job_cost_micro_usd`. A
    /// dry run may have none.
    pub job_cap: Option<u64>,
    /// No measured round.
    pub dry_run: bool,
    /// The agent's program, for the private file.
    pub program: Option<String>,
}

/// What a run works on.
pub struct BenchPorts<'a> {
    /// The case set.
    pub cases: &'a dyn Cases,
    /// The rule for a case's repository.
    pub repository: &'a RepoCheck<'a>,
    /// Makes each case's git root.
    pub roots: &'a dyn CaseRoots,
    /// The private files.
    pub stores: &'a dyn RoundStores,
    /// The replica's pods.
    pub replica: &'a dyn Replica,
    /// The egress sessions.
    pub sessions: &'a dyn Sessions,
    /// The clock.
    pub clock: &'a dyn Clock,
    /// The ids of the runs.
    pub ids: &'a dyn Ids,
    /// The log.
    pub log: &'a Log,
    /// The measured round's ports; a dry run has none.
    pub measured: Option<MeasuredPorts<'a>>,
}

/// The largest cost of a round of `cases` cases, but for the one model turn
/// per case that claude may finish beyond its cap: a case starts a job only
/// while it has spent less than its budget, so it spends less than that and
/// its last job (ADR-119, D5). In 128 bits, since the largest set with both
/// caps at their maximum is 184,467,440,737,095,516,140,000 µUSD, which 64
/// bits do not hold.
pub fn worst_case(cases: usize, per_case: u64, job_cap: u64) -> u128 {
    // Lossless: no target has a `usize` wider than 64 bits.
    cases as u128 * (u128::from(per_case) + u128::from(job_cap))
}

/// Why the round's limit refuses the round before anything runs: not even
/// one case fits under it. `None` too when there is no job cap to compute
/// with.
pub fn limit_problem(file: &RoundFile, job_cap: Option<u64>) -> Option<String> {
    let one = worst_case(1, file.budget.cost_micro_usd, job_cap?);
    (u128::from(file.max_round_cost_micro_usd) < one).then(|| {
        format!(
            "budget.max_round_cost_micro_usd: it must be at least {one}, one case's \
             budget.cost_micro_usd and the configuration's \
             agent.claude_code.max_job_cost_micro_usd"
        )
    })
}

/// Checks the case set before anything runs, and gives its ids: each case
/// can be read, and the repository of each that a round would fetch may hold
/// cases. A round reads and checks each again when it comes to it. A stale
/// case and one without a build record are no problem: a round excludes them
/// and fetches nothing. `None` when something is refused, which was told.
pub fn admitted(
    cases: &dyn Cases,
    repository: &RepoCheck<'_>,
    log: &Log,
    out: &mut dyn Write,
) -> Option<Vec<CaseId>> {
    let ids = match cases.ids() {
        Ok(ids) => ids,
        Err(e) => {
            let why = format!("case set: {}", broken_rule(&e));
            log.event(Level::Error, "case.refused", [("error", why.into())]);
            return None;
        }
    };
    let mut passed = true;
    for (i, id) in ids.iter().enumerate() {
        let k = i + 1;
        let why = match cases.read(id) {
            Err(CasesError::Stale(_)) => continue,
            Err(e) => {
                let why = format!("case {k}: {}", broken_rule(&e));
                log.event(Level::Error, "case.refused", [("error", why.into())]);
                String::from("unreadable")
            }
            Ok(case) if case.built.is_none() => continue,
            Ok(case) => match repository(&case.source.repo) {
                Ok(_) => continue,
                Err(rule) => format!("repository: {}", rule.name()),
            },
        };
        passed = false;
        say(
            out,
            &format!("bench: case {k} of {}: refused: {why}", ids.len()),
        );
    }
    passed.then_some(ids)
}

/// The rule a refused case breaks, without the case: the log names none
/// (ADR-119, D2).
fn broken_rule(error: &CasesError) -> String {
    match error {
        CasesError::Invalid { key, detail, .. } => format!("{key}: {detail}"),
        CasesError::Storage { key, detail, .. } => format!("{key}: storage failed: {detail}"),
        CasesError::UnknownId(_)
        | CasesError::Stale(_)
        | CasesError::AlreadyBuilt(_)
        | CasesError::NotBuilt(_)
        | CasesError::AlreadyProbed(_) => String::from("it changed while it was read"),
    }
}

/// `1 case`, `2 cases`.
fn counted(n: usize, what: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} {what}{s}")
}

/// A line on standard output. A closed one is the reader's choice; the exit
/// code and the private files say the same.
fn say(out: &mut dyn Write, line: &str) {
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// What one round of an agent gave.
struct Ran {
    report: RoundReport,
    /// Whether everything it made is gone and its private lines are stored.
    whole: bool,
}

/// One run of the command.
struct Bench<'a> {
    ports: &'a BenchPorts<'a>,
    plan: &'a BenchPlan<'a>,
    ids: Vec<CaseId>,
}

/// Runs the stages from the listed cases `ids` on ([`admitted`]). Gives the
/// exit code.
pub fn bench(
    ports: &BenchPorts<'_>,
    plan: &BenchPlan<'_>,
    ids: Vec<CaseId>,
    out: &mut dyn Write,
) -> u8 {
    let bench = Bench { ports, plan, ids };
    let done = bench.stages(out);
    say(
        out,
        &format!(
            "bench: the private files are in {} in the out directory",
            ports.stores.name()
        ),
    );
    if done { EXIT_OK } else { EXIT_FAILED }
}

impl Bench<'_> {
    /// Whether every stage held.
    fn stages(&self, out: &mut dyn Write) -> bool {
        let mut whole = self.record(&self.header());
        self.listed(out);
        let Some(oracle) = self.round(RoundAgent::Oracle, None, out) else {
            return false;
        };
        whole &= oracle.whole;
        let calibration = oracle.report.calibration();
        let calibrated = calibration.as_ref().map_or(0, |c| c.ids().count());
        let held = self.unheld(&oracle.report, calibration.as_ref(), out);
        // In a dry run a finding, in a paid round an excluded case.
        whole &= held || !self.plan.dry_run;
        let calibration = match calibration {
            Some(calibration) if calibrated > 0 => calibration,
            _ => {
                say(out, "bench: no case is calibrated: nothing to measure");
                return false;
            }
        };
        let within = self.limit(calibrated, out);
        if !within && !self.plan.dry_run {
            return false;
        }
        whole &= within;
        for control in &self.plan.file.controls {
            let Some(ran) = self.round(*control, None, out) else {
                return false;
            };
            whole &= ran.whole;
            if !held_control(*control, &ran.report, out) {
                return false;
            }
        }
        if self.plan.dry_run {
            return whole;
        }
        if !whole {
            // The run ends with 1 whatever the agent does: not paid for.
            say(out, "bench: an earlier stage failed: no paid job started");
            return false;
        }
        let ran = self.round(RoundAgent::Measured, Some(calibration), out);
        ran.is_some_and(|ran| ran.whole)
    }

    /// The private file's first lines: what the rounds ran under.
    fn header(&self) -> Vec<String> {
        let file = self.plan.file;
        let limits = file.patch_limits;
        let mut lines = vec![
            format!("label {}", file.label),
            format!("model {}", file.model),
            format!(
                "budget per case {} µUSD, {} ms",
                file.budget.cost_micro_usd, file.budget.duration_ms
            ),
            format!("limit of the round {} µUSD", file.max_round_cost_micro_usd),
            format!(
                "patch limits {} files, {} lines, {} bytes",
                limits.max_changed_files, limits.max_changed_lines, limits.max_changed_bytes
            ),
        ];
        if let Some(cap) = self.plan.job_cap {
            lines.push(format!("budget per job {cap} µUSD"));
        }
        if let Some(program) = &self.plan.program {
            lines.push(format!("program {program}"));
        }
        lines
    }

    /// Stores `lines` in the private file; a failure is told and fails the
    /// run.
    fn record(&self, lines: &[String]) -> bool {
        match self.ports.stores.record(lines) {
            Ok(()) => true,
            Err(why) => {
                let why = format!("the scores: {why}");
                self.ports
                    .log
                    .event(Level::Error, "bench.scores_failed", [("error", why.into())]);
                false
            }
        }
    }

    /// Stage 2. The listed cases are an upper bound of the calibrated ones,
    /// so this line refuses nothing (ADR-119, D5).
    fn listed(&self, out: &mut dyn Write) {
        let listed = self.ids.len();
        let cases = counted(listed, "case");
        let Some(cap) = self.plan.job_cap else {
            say(out, &format!("bench: {cases} listed"));
            return;
        };
        let file = self.plan.file;
        let most = worst_case(listed, file.budget.cost_micro_usd, cap);
        let limit = u128::from(file.max_round_cost_micro_usd);
        let mut line = format!("bench: {cases} listed: at most {most} of {limit} µUSD");
        if most > limit {
            let fit = limit / worst_case(1, file.budget.cost_micro_usd, cap);
            let are = if fit == 1 { "is" } else { "are" };
            line.push_str(&format!(": too much unless at most {fit} {are} calibrated"));
        }
        say(out, &line);
    }

    /// Tells the built cases the oracle did not hold, but for those over
    /// the round's own patch limits. Gives whether there is none.
    fn unheld(
        &self,
        report: &RoundReport,
        calibration: Option<&Calibration>,
        out: &mut dyn Write,
    ) -> bool {
        let mut unheld = 0;
        for (id, result) in report.cases() {
            let judged = match result {
                CaseResult::Scored { .. } => true,
                CaseResult::Excluded(e) => matches!(e, Exclusion::Broken | Exclusion::Void),
            };
            let held = calibration.is_some_and(|c| c.ids().any(|held| held == id));
            unheld += usize::from(judged && !held);
        }
        if unheld > 0 {
            say(
                out,
                &format!("bench: {} not calibrated", counted(unheld, "built case")),
            );
        }
        unheld == 0
    }

    /// Stage 4: the worst case of the calibrated cases against the round's
    /// limit. Equal is within.
    fn limit(&self, calibrated: usize, out: &mut dyn Write) -> bool {
        let Some(cap) = self.plan.job_cap else {
            say(
                out,
                "bench: the round's limit was not checked: no job cap in the configuration",
            );
            return true;
        };
        let file = self.plan.file;
        let most = worst_case(calibrated, file.budget.cost_micro_usd, cap);
        let limit = u128::from(file.max_round_cost_micro_usd);
        let within = most <= limit;
        let verdict = match (within, self.plan.dry_run) {
            (true, _) => "within the limit",
            (false, true) => "above the limit, the round would not start",
            (false, false) => "above the limit, no paid job started",
        };
        say(
            out,
            &format!(
                "bench: worst case: {}, {most} of {limit} µUSD, plus up to one model turn per \
                 case: {verdict}",
                counted(calibrated, "calibrated case")
            ),
        );
        within
    }

    /// Runs one round of `agent` and prints it. `None` when it gave no
    /// report, which was told.
    fn round(
        &self,
        agent: RoundAgent,
        calibration: Option<Calibration>,
        out: &mut dyn Write,
    ) -> Option<Ran> {
        let ports = self.ports;
        let store = match ports.stores.open(agent) {
            Ok(store) => store,
            Err(why) => {
                let why = format!("the store of the {} runs: {why}", agent.name());
                ports
                    .log
                    .event(Level::Error, "bench.store_failed", [("error", why.into())]);
                say(out, &format!("bench: {}: no store", agent.name()));
                return None;
            }
        };
        let git = RoundGit::new(ports.roots, ports.repository, ports.log);
        let (result, seen) = match (agent, &ports.measured) {
            (RoundAgent::Measured, None) => {
                // The wiring gives a paid run its ports.
                say(out, "bench: measured: no agent");
                return None;
            }
            (RoundAgent::Measured, Some(measured)) => {
                let agents = RoundAgents::new(
                    measured,
                    &git,
                    ports.sessions,
                    store.evidence(),
                    ports.log,
                    &self.plan.file.model,
                );
                let (result, mut seen) = self.run(agent, calibration, &*store, &git, &agents);
                seen.left += agents.left();
                seen.jobs = agents.cases();
                seen.mismatch = agents.mismatch();
                (result, seen)
            }
            _ => self.run(agent, calibration, &*store, &git, &NoAgent),
        };
        let mut whole = self.told(agent, &result, &seen, &git, &*store, out);
        if seen.left > 0 {
            say(
                out,
                &format!("bench: {}: left behind: {}", agent.name(), seen.left),
            );
            whole = false;
        }
        match result {
            Ok(report) if !seen.mismatch => Some(Ran { report, whole }),
            _ => None,
        }
    }

    /// The round itself, on rigs whose agents `agents` makes.
    fn run(
        &self,
        agent: RoundAgent,
        calibration: Option<Calibration>,
        store: &dyn RoundStore,
        git: &RoundGit<'_>,
        agents: &dyn RigAgents,
    ) -> (Result<RoundReport, RunBenchError>, Seen) {
        let ports = self.ports;
        let file = self.plan.file;
        let on = RigPorts {
            replica: ports.replica,
            sessions: ports.sessions,
            evidence: store.evidence(),
            clock: ports.clock,
            log: ports.log,
        };
        let rigs = CliCaseRigs::new(on, git, git, agents);
        let mut finished = Vec::new();
        let result = RunBench {
            cases: &RoundCases {
                inner: ports.cases,
                git,
            },
            git,
            rigs: &RoundRigs { inner: &rigs, git },
            events: store.events(),
            evidence: store.evidence(),
            clock: ports.clock,
            ids: ports.ids,
        }
        .run_telling(
            &Round {
                label: file.label.clone(),
                agent,
                model: match agent {
                    RoundAgent::Measured => file.model.clone(),
                    _ => String::from("none"),
                },
                cutoff: file.cutoff,
                budget: file.budget,
                patch_limits: file.patch_limits,
                calibration,
            },
            &mut |id, result| finished.push((id.clone(), result.clone())),
        );
        git.finish();
        let seen = Seen {
            left: rigs.left() + git.left(),
            rigs: rigs.entries(),
            finished,
            jobs: Vec::new(),
            mismatch: false,
        };
        (result, seen)
    }

    /// Prints what the round gave and stores its private lines. Gives
    /// whether nothing of it failed.
    fn told(
        &self,
        agent: RoundAgent,
        result: &Result<RoundReport, RunBenchError>,
        seen: &Seen,
        git: &RoundGit<'_>,
        store: &dyn RoundStore,
        out: &mut dyn Write,
    ) -> bool {
        let name = agent.name();
        let mut private = vec![format!("agent {name}")];
        let mut whole = true;
        if seen.mismatch {
            whole = false;
            let what = "a job was not answered by the round's model alone";
            private.push(String::from(what));
            say(out, &format!("bench: measured: {what}: no measurement"));
        }
        match result {
            Ok(report) => {
                private.extend(self.score_lines(report.cases(), seen, store));
                if !seen.mismatch {
                    let text = report.aggregate().render();
                    private.extend(text.lines().map(String::from));
                    let _ = out.write_all(text.as_bytes());
                }
                let runs: Vec<&CaseId> = report
                    .cases()
                    .iter()
                    .filter(|(_, r)| matches!(r, CaseResult::Scored { .. }))
                    .map(|(id, _)| id)
                    .collect();
                let unserved = seen
                    .jobs
                    .iter()
                    .filter(|j| j.unserved && runs.contains(&&j.case))
                    .count();
                if unserved > 0 && !seen.mismatch {
                    whole = false;
                    say(
                        out,
                        &format!(
                            "bench: measured: no model answered, or its API failed, in \
                             {unserved} of {} runs: the aggregate counts them as misses and is \
                             no measurement",
                            runs.len()
                        ),
                    );
                }
                if agent == RoundAgent::Measured && runs.is_empty() && !seen.mismatch {
                    whole = false;
                    say(
                        out,
                        "bench: measured: no case was scored: nothing was measured",
                    );
                }
            }
            Err(error) => {
                whole = false;
                private.extend(self.score_lines(&seen.finished, seen, store));
                let (case, kind) = failed(error);
                let at = case
                    .and_then(|id| self.ordinal(id))
                    .map_or(String::new(), |k| format!("case {k}: "));
                private.push(format!("{at}the round failed: {error}"));
                if let Some(detail) = withheld(error) {
                    private.push(format!("{at}detail: {detail}"));
                }
                say(out, &format!("bench: {name}: {at}the round failed: {kind}"));
            }
        }
        let refused = git.refused();
        for (id, rule) in &refused {
            whole = false;
            let k = self.place(id);
            private.push(format!(
                "case {k}: {}: repository: {}",
                id.as_str(),
                rule.name()
            ));
            say(
                out,
                &format!(
                    "bench: {name}: case {k}: repository refused: {}",
                    rule.name()
                ),
            );
        }
        if !refused.is_empty() && result.is_ok() && !seen.mismatch {
            say(
                out,
                &format!(
                    "bench: {name}: a repository was refused: the aggregate is no measurement"
                ),
            );
        }
        if seen.left > 0 {
            private.push(format!("left behind: {}", seen.left));
        }
        self.record(&private) && whole
    }

    /// The place of the case `id` in the set, from 1.
    fn ordinal(&self, id: &CaseId) -> Option<usize> {
        self.ids.iter().position(|i| i == id).map(|i| i + 1)
    }

    /// [`Bench::ordinal`] for a line that names the case too: 0 for one
    /// that was not listed at the start. Every line of a run numbers the
    /// cases by the listing of its start, whatever the set became.
    fn place(&self, id: &CaseId) -> usize {
        self.ordinal(id).unwrap_or(0)
    }

    /// The private lines of the cases with these results: which one each
    /// is, how it ended, its marks and run, every failure text and its
    /// jobs. A case without a result, which a round that ended early did
    /// not finish, has the lines of its jobs alone: they were paid for.
    fn score_lines(
        &self,
        cases: &[(CaseId, CaseResult)],
        seen: &Seen,
        store: &dyn RoundStore,
    ) -> Vec<String> {
        let mut lines = Vec::new();
        for (id, result) in cases {
            let k = self.place(id);
            lines.push(format!("case {k}: {}", id.as_str()));
            match result {
                CaseResult::Excluded(e) => lines.push(format!("case {k}: excluded {}", e.name())),
                CaseResult::Scored { run, score } => {
                    lines.push(format!("case {k}: end {}", score.end.name()));
                    for metric in Metric::ALL {
                        lines.push(format!(
                            "case {k}: {} {}",
                            metric.name(),
                            mark(metric.mark(score))
                        ));
                    }
                    lines.push(format!(
                        "case {k}: run {}: {} µUSD, {} ms",
                        run.as_str(),
                        score.cost_micro_usd,
                        score.duration_ms
                    ));
                    lines.extend(
                        failure_texts(store, run)
                            .into_iter()
                            .map(|text| format!("case {k}: detail: {text}")),
                    );
                }
            }
            for jobs in seen.jobs.iter().filter(|j| j.case == *id) {
                lines.extend(job_lines(k, jobs));
            }
        }
        for jobs in &seen.jobs {
            if cases.iter().any(|(id, _)| *id == jobs.case) {
                continue;
            }
            let k = self.place(&jobs.case);
            lines.push(format!("case {k}: {}", jobs.case.as_str()));
            lines.push(format!("case {k}: not finished"));
            lines.extend(job_lines(k, jobs));
        }
        lines.extend(self.rig_failures(&seen.rigs));
        lines
    }

    fn rig_failures(&self, rigs: &[RigEntry]) -> Vec<String> {
        rigs.iter()
            .filter_map(|rig| {
                let failure = rig.failed.as_ref()?;
                let k = self.place(&rig.case);
                Some(format!(
                    "case {k}: rig failed: {:?}: {}",
                    failure.origin, failure.detail
                ))
            })
            .collect()
    }
}

/// The private lines of the jobs of case `k`.
fn job_lines(k: usize, jobs: &CaseJobs) -> Vec<String> {
    let mut lines: Vec<String> = jobs
        .playbooks
        .iter()
        .map(|playbook| format!("case {k}: playbook {playbook}"))
        .collect();
    lines.extend(jobs.jobs.iter().map(|job| format!("case {k}: {job}")));
    if jobs.unserved {
        lines.push(format!("case {k}: no model answered, or its API failed"));
    }
    lines
}

/// What a round left beside its report.
struct Seen {
    left: usize,
    rigs: Vec<RigEntry>,
    /// Each case it tried, with its result: all there is of a round that
    /// ended early.
    finished: Vec<(CaseId, CaseResult)>,
    jobs: Vec<CaseJobs>,
    mismatch: bool,
}

/// Whether the control scored what it must: nothing of its metrics, in at
/// least one scored case. A decoy, a fix that is none, must never hit Fix;
/// the questions control answers nothing, so it must hit no metric. Else
/// the scoring is broken and a paid number would mean nothing.
fn held_control(control: RoundAgent, report: &RoundReport, out: &mut dyn Write) -> bool {
    let rates = &report.aggregate().rates;
    let hit = rates.iter().any(|(metric, rate)| {
        rate.hits > 0 && (control != RoundAgent::Decoy || *metric == Metric::Fix)
    });
    let name = control.name();
    if hit {
        say(
            out,
            &format!(
                "bench: {name}: the control did not hold: the scoring is broken, no paid job started"
            ),
        );
        return false;
    }
    if rates.iter().all(|(_, rate)| rate.of == 0) {
        say(
            out,
            &format!(
                "bench: {name}: the control did not hold: no case was scored, no paid job started"
            ),
        );
        return false;
    }
    true
}

fn mark(mark: Mark) -> String {
    match mark {
        Mark::Hit => String::from("hit"),
        Mark::Miss => String::from("miss"),
        Mark::Unscorable(why) => format!("unscorable {}", why.name()),
    }
}

/// The failure text of the run `run`, from its own log.
fn failure_texts(store: &dyn RoundStore, run: &RunId) -> Vec<String> {
    match store.events().load(run) {
        Ok(log) => log
            .events
            .iter()
            .filter_map(|event| match event {
                RunEvent::JobFailed { detail, .. } => Some(detail.clone()),
                _ => None,
            })
            .collect(),
        Err(e) => vec![format!("the run's log: {e}")],
    }
}

/// The case a failed round ended at, and what failed: numbers and enums
/// only.
fn failed(error: &RunBenchError) -> (Option<&CaseId>, &'static str) {
    match error {
        RunBenchError::Cases(_) => (None, "the case set"),
        RunBenchError::Leak { case, .. } => (Some(case), "a hidden answer in what the agent sees"),
        RunBenchError::Git { case, .. } => (Some(case), "git"),
        RunBenchError::Unreadable { case, .. } => (Some(case), "a path the fix cannot name"),
        RunBenchError::Truth { case, .. } => (Some(case), "a place that is not in the base"),
        RunBenchError::NotBuilt(case) => (Some(case), "not built"),
        RunBenchError::Run { case, .. } => (Some(case), "the run"),
        RunBenchError::UnreportedModel(case) => (Some(case), "the agent's model"),
    }
}

/// What the error withholds, for the private file.
fn withheld(error: &RunBenchError) -> Option<String> {
    match error {
        RunBenchError::Leak { refusal, .. } => Some(format!("{:?}", refusal.get())),
        RunBenchError::Git { error, .. } => Some(format!("{:?}", error.get())),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
