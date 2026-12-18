//! One row of the benchmark (#15, ADR-078 D6): the fetch, the operator
//! build and hand check of a row with a hand configuration, the agent
//! build, the check run of a `Ready` configuration, the class, and then
//! the private block and the record. Nothing is written before the row
//! is classed, so a row that panics leaves no record and simply runs
//! again.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use boneli_app::{EnvironmentAgent, GitError, PLANT_TEMPLATES, test_name_matches};
use boneli_app::{Git, Onboarded, replay_build};
use boneli_domain::{AttemptRefusal, BuildEvent, BuildOutcome, Proposal};

use super::HostSettings;
use super::classify::{
    CallLog, RowFacts, VerdictFacts, band, cal_diy_verdict, classify, covers, documenso_verdict,
    names_skia, row_clock_bound,
};
use super::inputs::{InputError, OutDir};
use super::record::{Class, LastRefusal, Record, RowId, Verdict};
use crate::support::env_builder::{
    ATTEMPTS, BuildRun, CheckRun, Rig, build_lines, check_lines, counted_cost_line, judged,
    raw_texts,
};

/// What a row is.
pub struct RowSpec {
    pub id: RowId,
    /// Whether the row has a hand configuration (the rig's), run first by
    /// the operator.
    pub hand: bool,
    /// [`super::AgentSettings::hash`] of the row's agent settings.
    pub agent_hash: String,
    pub host: HostSettings,
    /// The run's round (the run file's), which the record carries.
    pub round: u32,
}

/// A row that ran and was classed, not yet written.
pub struct RowRun {
    /// The record; its run number is set when it is written.
    pub record: Record,
    /// The private block's lines.
    pub lines: Vec<(String, String)>,
    /// Every text the lines print through `shown`, raw, for the leak
    /// guard.
    pub raw: Vec<String>,
}

/// Whether a path is a test file by a runner's default names
/// (`PlantTemplates::tests`, ADR-072 D13), of the runners `runners` names
/// or, when `None`, of every runner.
fn is_test_file(path: &str, runners: Option<&BTreeSet<String>>) -> bool {
    PLANT_TEMPLATES
        .iter()
        .filter(|t| runners.is_none_or(|r| r.contains(t.runner)))
        .any(|t| {
            t.tests
                .iter()
                .any(|pattern| test_name_matches(pattern, path, t.dot_names))
        })
}

/// The runners of the last configuration the agent proposed.
fn adopted_runners(run: &BuildRun) -> BTreeSet<String> {
    let Some(log) = &run.log else {
        return BTreeSet::new();
    };
    log.events
        .iter()
        .rev()
        .find_map(|e| match e {
            BuildEvent::ProposalWritten {
                proposal: Proposal::Config { suites, .. },
                ..
            } => Some(suites.iter().map(|s| s.runner.clone()).collect()),
            _ => None,
        })
        .unwrap_or_default()
}

/// The build's trials, cost and duration, from its log.
fn spent(run: &BuildRun) -> (u64, u64, u64) {
    let Some(log) = &run.log else {
        return (0, 0, 0);
    };
    let attempts = log
        .events
        .iter()
        .filter(|e| matches!(e, BuildEvent::TrialFinished { .. }))
        .count() as u64;
    let (cost, duration) = log.events.iter().fold((0u64, 0u64), |(c, d), e| {
        let u = e.usage().unwrap_or_default();
        (
            c.saturating_add(u.cost_micro_usd),
            d.saturating_add(u.duration_ms),
        )
    });
    (attempts, cost, duration)
}

/// The last refused attempt's step or rule, and whether its egress
/// refused a host.
fn last_refusal(run: &BuildRun) -> Option<(LastRefusal, bool)> {
    let (Ok(o), Some(log)) = (&run.onboarded, &run.log) else {
        return None;
    };
    let (build, _) = replay_build(&o.build, log).ok()?;
    let last = build.feedback().last()?;
    let refusal = match &last.refusal {
        AttemptRefusal::Step { step, .. } => LastRefusal::Step(*step),
        AttemptRefusal::Unsound(u) => LastRefusal::Rule(u.rule),
    };
    Some((
        refusal,
        !last.refused_hosts.is_empty() || last.refused_hosts_left_out > 0,
    ))
}

/// The check run's files, when it could read them.
fn known_files(check: Option<&CheckRun>) -> Option<&BTreeMap<String, u64>> {
    check
        .filter(|c| c.files_from != "unknown" && c.failure.is_none())
        .map(|c| &c.files)
}

/// Runs the row on `rig` with `agent`: `calls` must be the log the agent's
/// own wrappers write into (`RecAgent` is added here; the agent's pod
/// `Sandbox` and `Git`, and `RecJobs` around an agent that keeps job
/// records, are the caller's to add).
pub fn run_row(spec: &RowSpec, rig: &Rig, agent: &dyn EnvironmentAgent, calls: &CallLog) -> RowRun {
    let started = Instant::now();
    let mut lines: Vec<(String, String)> = vec![("row.id".to_owned(), spec.id.to_string())];
    let mut raw = Vec::new();
    // 1. The commit and its test files, fetched on the host.
    let tree = match rig.git.fetch_base(&rig.repo, &rig.commit) {
        Ok(checkout) => rig.git.files(&checkout).ok(),
        Err(GitError::UnknownCommit) => {
            panic!(
                "{}: the repository has no such commit; the list is wrong",
                spec.id
            )
        }
        Err(_) => None,
    };
    let fetched = tree.is_some();
    let paths: Vec<String> = tree
        .as_ref()
        .map(|t| t.files.iter().map(|p| p.as_str().to_owned()).collect())
        .unwrap_or_default();
    let test_files = paths.iter().filter(|p| is_test_file(p, None)).count() as u64;
    lines.push(("row.fetched".to_owned(), fetched.to_string()));
    lines.push(("row.test_files".to_owned(), test_files.to_string()));
    // 2. The operator build and the hand check; the agent build only on a
    // host where both are green.
    let mut hand: Option<(bool, bool)> = None;
    let mut hand_check: Option<CheckRun> = None;
    if fetched && spec.hand {
        let operator = rig.onboard("operator", agent, Some(rig.hand()));
        let ready = matches!(
            operator.onboarded,
            Ok(Onboarded {
                outcome: BuildOutcome::Ready { .. },
                ..
            })
        );
        lines.extend(build_lines(&operator));
        raw.extend(raw_texts(&operator));
        let check = ready.then(|| rig.check_run(&rig.hand()));
        let green = check
            .as_ref()
            .is_some_and(|c| c.green && c.failure.is_none());
        if let Some(c) = &check {
            lines.extend(check_lines("operator", c));
            raw.extend(c.failure.clone());
        }
        hand = Some((ready, green));
        hand_check = check;
    }
    let host_green = hand.is_none_or(|(r, g)| r && g);
    // 3. The agent build.
    let built =
        (fetched && host_green).then(|| rig.onboard_logged("agent", agent, None, Some(calls)));
    // 4. The check run of a `Ready` configuration, in a fresh pod.
    let ready_config = built.as_ref().and_then(|b| match &b.onboarded {
        Ok(Onboarded {
            outcome: BuildOutcome::Ready { agent: true, .. },
            config: Some(config),
            ..
        }) => Some(config.clone()),
        _ => None,
    });
    let check_calls = CallLog::default();
    let check = ready_config
        .as_ref()
        .map(|c| rig.check_run_logged(c, Some(&check_calls)));
    let check_seen = check_calls.calls();
    if let Some(b) = &built {
        lines.extend(build_lines(b));
        raw.extend(raw_texts(b));
    }
    if let Some(c) = &check {
        lines.extend(check_lines("agent", c));
        raw.extend(c.failure.clone());
        if let Some(b) = &built {
            lines.push(counted_cost_line(b, c));
        }
    }
    // 5. The class.
    let calls_seen = calls.calls();
    let (attempts, cost, duration) = built.as_ref().map_or((0, 0, 0), spent);
    let runners = built.as_ref().map(adopted_runners).unwrap_or_default();
    let counted: BTreeSet<&str> = paths
        .iter()
        .filter(|p| is_test_file(p, Some(&runners)))
        .map(String::as_str)
        .collect();
    let agent_files = known_files(check.as_ref());
    let covered = agent_files.map_or(0, |files| {
        files
            .iter()
            .filter(|(f, n)| **n > 0 && counted.contains(f.as_str()))
            .count() as u64
    });
    let band = band(covered, counted.len() as u64, agent_files.is_some());
    let outcome = built
        .as_ref()
        .map(|b| b.onboarded.as_ref().map(|o| &o.outcome));
    let class = classify(&RowFacts {
        hand,
        fetched,
        build: outcome,
        calls: calls_seen,
        last_job: calls.last_job(),
        attempts,
        max_attempts: u64::from(ATTEMPTS),
        judged: built.as_ref().is_some_and(|b| judged(b).is_ok()),
        last_refusal: built.as_ref().and_then(last_refusal),
        check_green: check.as_ref().map(|c| c.green && c.failure.is_none()),
        check_fault: check_seen.adapter_fault,
        band,
    });
    // The check run's own clocks count too: a suite of it that timed out,
    // or its prepare (review run 1 of #311).
    let bound = row_clock_bound(outcome.and_then(Result::ok), &calls_seen, &check_seen);
    let passed: Vec<(String, u64, u64)> = match outcome {
        Some(Ok(BuildOutcome::Ready { passed, .. })) => passed.clone(),
        _ => Vec::new(),
    };
    let lowest_sum: u64 = passed.iter().map(|(_, low, _)| *low).sum();
    let empty = BTreeMap::new();
    let hand_files = hand_check.as_ref().map_or(&empty, |c| &c.files);
    let facts = VerdictFacts {
        ready: matches!(class, Class::Green(_) | Class::ReadyCheckRed),
        hand_files,
        agent_files,
        lowest_sum,
        question_names_skia: matches!(outcome, Some(Ok(BuildOutcome::Question { text })) if names_skia(text)),
    };
    let verdict = match spec.id {
        _ if class.is_void() => Verdict::None,
        RowId::CalDiy => cal_diy_verdict(&facts),
        RowId::Documenso => documenso_verdict(&facts),
        RowId::Drawn(_) => Verdict::None,
    };
    lines.push(("row.class".to_owned(), class.token()));
    lines.push(("row.clock_bound".to_owned(), bound.to_string()));
    lines.push(("row.verdict".to_owned(), verdict.name().to_owned()));
    lines.push((
        "row.coverage".to_owned(),
        format!(
            "{covered} of {} files by the adopted runners' default names, band {}",
            counted.len(),
            band.name()
        ),
    ));
    lines.push(("row.suites.agent".to_owned(), format!("{passed:?}")));
    if let Some(hc) = &hand_check {
        let agent = agent_files.cloned().unwrap_or_default();
        let hand_only = hc
            .files
            .iter()
            .filter(|(f, n)| **n > 0 && agent.get(*f).copied().unwrap_or(0) == 0)
            .count();
        let agent_only = agent
            .iter()
            .filter(|(f, n)| **n > 0 && hc.files.get(*f).copied().unwrap_or(0) == 0)
            .count();
        lines.push(("row.suites.hand".to_owned(), format!("{:?}", hc.suites)));
        lines.push((
            "row.files".to_owned(),
            format!(
                "hand {} with passes, agent {} with passes, hand only {hand_only}, agent only \
                 {agent_only}, covered {}",
                hc.files.values().filter(|n| **n > 0).count(),
                agent.values().filter(|n| **n > 0).count(),
                covers(&hc.files, agent_files)
            ),
        ));
    }
    let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    lines.push(("row.wall_ms".to_owned(), wall_ms.to_string()));
    RowRun {
        record: Record {
            round: spec.round,
            row: spec.id,
            run: 0,
            agent: spec.agent_hash.clone(),
            host: spec.host.hash(),
            host_class: spec.host.class,
            class,
            clock_bound: bound,
            verdict,
            attempts,
            cost_micro_usd: cost,
            duration_ms: duration,
            wall_ms,
            test_files,
            covered_files: covered,
            lowest_sum,
        },
        lines,
        raw,
    }
}

impl RowRun {
    /// Whether a line or a raw text holds a secret.
    pub fn leaks(&self, secret: &dyn Fn(&str) -> bool) -> bool {
        self.lines.iter().any(|(k, v)| secret(k) || secret(v)) || self.raw.iter().any(|t| secret(t))
    }

    /// Writes the private block as `<id>-<n>.txt` and then appends the
    /// record, `n` the row's next run number; a block that holds a secret
    /// is replaced by one line that says so. Returns the record written
    /// and whether the block was withheld.
    pub fn write(
        mut self,
        out: &OutDir,
        secret: &dyn Fn(&str) -> bool,
    ) -> Result<(Record, bool), InputError> {
        let withheld = self.leaks(secret);
        let run = out.next_run(self.record.row, self.record.round)?;
        self.record.run = run;
        let block: Vec<String> = if withheld {
            vec!["withheld: a line held the token or a playbook fragment".to_owned()]
        } else {
            self.lines
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect()
        };
        out.write_block(self.record.row, run, &block)?;
        out.append(&self.record)?;
        Ok((self.record, withheld))
    }
}
