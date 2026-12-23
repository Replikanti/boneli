//! `boneli case build` (ADR-119, D2): builds the benchmark cases of a
//! directory by `BuildCase` (ADR-100, D6), in ascending order of their
//! ids, each on a git adapter and rigs of its own. This module is the loop
//! over the ports; [`wire`] opens the adapters it runs on.
//!
//! For each case: it is read once ([`ReadOnce`]), so that no rule judges
//! other bytes than the build uses; when it has no record yet, its
//! repository's rules ([`crate::case_dirs`]), before any fetch; then
//! `BuildCase::run`. A case that fails ends itself, never the ones after
//! it.
//!
//! The standard output gets [`BuildLine`]s of enums and numbers, the
//! counts and the private report's name. Everything that names a case is
//! in the private report ([`crate::private_report`]) alone; the log on
//! standard error names none either.
//!
//! Exit codes, as ADR-114 D9 uses them: 0 when every case is built or
//! already was, the report is stored and nothing is left behind; 1 for any
//! other end; [`wire`] gives 2 when nothing ran.

use std::io::Write;
use std::path::{Path, PathBuf};

use boneli_app::{
    BuildCase, BuildCaseError, BuildOutcome, Built, Case, CaseRigs, Cases, CasesError, Clock, Git,
    RepoUrl, SourceStamp,
};
use boneli_domain::CaseId;

use crate::bench_lines::{BuildLine, Ended, LineOutcome, Step, case_lines, end_lines};
use crate::case_dirs::CaseRepoRule;
use crate::debug::Verifiers;
use crate::log::{Level, Log};
use crate::private_report::{next_report, report_lines, write_report};
use crate::rigs::{CliCaseRigs, NoAgent, RigPorts};
use crate::{EXIT_FAILED, EXIT_OK};

pub mod wire;

/// The rule for a case's repository: its resolved path, or why it is
/// refused.
pub type RepoCheck<'a> = dyn Fn(&RepoUrl) -> Result<PathBuf, CaseRepoRule> + 'a;

/// Why a case's own git adapter failed. Each names what went wrong and may
/// name a path, so it goes to the log and the private report only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaseGitError {
    /// It could not be opened, and nothing ran on it.
    Open(String),
    /// What ran on it ended, but its root could not be removed.
    Left(String),
}

/// Git adapters, one per case.
pub trait CaseGits {
    /// Runs `run` on a git adapter with a root of its own and on the
    /// verifiers over that adapter, then removes the root.
    fn with(&self, run: &mut dyn FnMut(&dyn Git, &dyn Verifiers)) -> Result<(), CaseGitError>;
}

/// What a build runs on.
pub struct BuildPorts<'a> {
    /// The case set.
    pub cases: &'a dyn Cases,
    /// The case repositories' rule.
    pub repository: &'a RepoCheck<'a>,
    /// The git adapters.
    pub gits: &'a dyn CaseGits,
    /// The rigs' ports.
    pub rigs: RigPorts<'a>,
}

/// The case store a build hands to `BuildCase`: `read` of its one case
/// gives the result read before the repository's rules, so the rules
/// judge the bytes the build goes on with, and a case rewritten between
/// the two reads is not built from bytes no rule saw (ADR-100, D11).
/// Every other call is the store's.
pub struct ReadOnce<'a> {
    inner: &'a dyn Cases,
    id: CaseId,
    read: Result<Case, CasesError>,
}

impl ReadOnce<'_> {
    /// `BuildCase` on the case as read once: its step 1 reads this store,
    /// never the one beneath it.
    pub fn build(
        &self,
        git: &dyn Git,
        rigs: &dyn CaseRigs,
        clock: &dyn Clock,
    ) -> Result<BuildOutcome, BuildCaseError> {
        BuildCase {
            cases: self,
            git,
            rigs,
            clock,
        }
        .run(&self.id)
    }
}

impl Cases for ReadOnce<'_> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        self.inner.ids()
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        if *id == self.id {
            self.read.clone()
        } else {
            self.inner.read(id)
        }
    }

    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        self.inner.write_built(id, stamp, built)
    }

    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &boneli_domain::Probe,
    ) -> Result<(), CasesError> {
        self.inner.write_probe(id, stamp, probe)
    }
}

/// Reads the case `id` of `cases` once and, when it read and is not built
/// yet, judges its repository. Gives the rule's verdict, `None` when it did
/// not run (a failed read, which `BuildCase` then ends the case with, or a
/// built case, which costs no fetch), and the store `BuildCase` must read
/// the case from.
pub fn check_case<'a>(
    cases: &'a dyn Cases,
    id: &CaseId,
    repository: &RepoCheck<'_>,
) -> (Option<Result<PathBuf, CaseRepoRule>>, ReadOnce<'a>) {
    let read = cases.read(id);
    let verdict = match &read {
        Ok(case) if case.built.is_none() => Some(repository(&case.source.repo)),
        _ => None,
    };
    (
        verdict,
        ReadOnce {
            inner: cases,
            id: id.clone(),
            read,
        },
    )
}

/// What the build gave.
struct Done {
    /// Each case's end, in order.
    ends: Vec<Ended>,
    /// How many layers, egress sessions and git roots could not be ended.
    left: usize,
    /// The private report's lines.
    report: Vec<String>,
}

/// Builds the cases `ids` in their order, handing each line to `say` as it
/// comes.
fn build(ports: &BuildPorts<'_>, ids: &[CaseId], say: &mut dyn FnMut(BuildLine)) -> Done {
    let clock = ports.rigs.clock;
    let of = ids.len();
    let mut done = Done {
        ends: Vec::with_capacity(of),
        left: 0,
        report: Vec::new(),
    };
    for (i, id) in ids.iter().enumerate() {
        let case = i + 1;
        let start = clock.now_ms();
        let since = |start: u64| clock.now_ms().saturating_sub(start);
        let step = |step, passed: bool, ms| BuildLine {
            case,
            of,
            step,
            outcome: if passed {
                LineOutcome::Ok
            } else {
                LineOutcome::Failed
            },
            ms,
        };
        let (verdict, store) = check_case(ports.cases, id, ports.repository);
        if let Some(checked) = verdict {
            say(step(Step::Repository, checked.is_ok(), since(start)));
            if let Err(rule) = checked {
                let end = Ended::Repository(rule);
                for line in case_lines(case, of, &[], end, since(start)) {
                    say(line);
                }
                done.report.push(format!("case {case}: {}", id.as_str()));
                done.report.push(format!("case {case}: {end}"));
                done.ends.push(end);
                continue;
            }
        }
        let mut ran = None;
        let git = ports.gits.with(&mut |git, verifiers| {
            let rigs = CliCaseRigs::new(ports.rigs, git, verifiers, &NoAgent);
            let result = store.build(git, &rigs, clock);
            ran = Some((result, rigs.entries(), rigs.inputs(), rigs.left()));
        });
        let end = if let Some((result, entries, inputs, left)) = ran {
            let end = Ended::of(&result);
            for (passed, ms) in inputs {
                say(step(Step::Inputs, passed, ms));
            }
            for line in case_lines(case, of, &entries, end, since(start)) {
                say(line);
            }
            done.report.extend(report_lines(case, id, &result));
            done.left += left;
            end
        } else {
            let end = Ended::GitAdapter;
            for line in case_lines(case, of, &[], end, since(start)) {
                say(line);
            }
            done.report.push(format!("case {case}: {}", id.as_str()));
            done.report.push(format!("case {case}: {end}"));
            end
        };
        done.ends.push(end);
        match git {
            Ok(()) => {}
            Err(CaseGitError::Open(why)) => {
                let fields = [("error", why.as_str().into())];
                ports
                    .rigs
                    .log
                    .event(Level::Error, "case.git_failed", fields);
                done.report.push(format!("case {case}: detail: {why}"));
            }
            Err(CaseGitError::Left(why)) => {
                // Logged where it failed.
                done.left += 1;
                done.report.push(format!("case {case}: left behind: {why}"));
            }
        }
    }
    done
}

/// Builds the cases `ids` in their order, prints every line on `out` as it
/// comes, then the counts, and stores the private report in `out_dir`.
/// Gives the exit code, 0 or 1.
pub fn case_build(
    ports: &BuildPorts<'_>,
    ids: &[CaseId],
    out_dir: &Path,
    out: &mut dyn Write,
    log: &Log,
) -> u8 {
    // A closed standard output is the reader's choice; the exit code and
    // the report say the same.
    let done = build(ports, ids, &mut |line| {
        let _ = writeln!(out, "case build: {line}");
        let _ = out.flush();
    });
    let report = next_report(out_dir).and_then(|path| {
        write_report(&path, &done.report)?;
        Ok(path)
    });
    if let Err(kind) = &report {
        let why = format!("the private report: {kind}");
        log.event(Level::Error, "case.report_failed", [("error", why.into())]);
    }
    for line in end_lines(&done.ends, done.left, report.as_deref().ok()) {
        let _ = writeln!(out, "{line}");
    }
    if done.ends.iter().all(|end| end.done()) && done.left == 0 && report.is_ok() {
        EXIT_OK
    } else {
        EXIT_FAILED
    }
}

#[cfg(test)]
pub(crate) mod tests;
