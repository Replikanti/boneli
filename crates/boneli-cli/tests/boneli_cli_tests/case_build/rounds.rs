//! Benchmark rounds on the cases a build made (ADR-100, D7 to D9), on the
//! command's own adapters: two oracle rounds, the decoy, the questions
//! control and three rounds of a scripted measured agent, and one that
//! names a model the agent does not report (ADR-115, D6).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::rc::Rc;
use std::time::Instant;

use boneli_app::{
    Built, Case, CaseResult, CaseView, Cases, CasesError, Git, RelativePath, RepoUrl,
    RootCauseReport, Round, RoundAgent, RoundReport, RunBench, RunBenchError, SourceStamp,
    TreePath, TreePathProblem, TriageReport, Written,
};
use boneli_cases_toml::TomlCases;
use boneli_cli::bench_lines::rig_lines;
use boneli_cli::case_build::CaseGits;
use boneli_cli::case_build::wire::CaseAdapters;
use boneli_cli::ids::RandomIds;
use boneli_cli::rigs::{CliCaseRigs, RigEntry};
use boneli_domain::{
    Budget, CaseId, Citation, CommitSha, EventKind, Exclusion, Mark, PatchLimits, RunEnd,
    Transcript, TriageVerdict, Unscorable,
};
use boneli_memory::{AgentScript, MemoryEventStore, MemoryEvidence, Response, ScriptedFailure};
use boneli_workspace::{DEFAULT_MAX_NODES, PathRule, Workspace};

use super::ALL;
use super::agent::{AgentRun, Measured, Scripted, requests_hold_nothing_hidden};
use super::set::{COMPARE, Repository};
use super::span;
use crate::run::{git, host_git};

fn id(text: &str) -> CaseId {
    CaseId::parse(text).expect("a case id")
}

/// The cases `only` of `inner`, so a control runs on one case.
struct Only<'a> {
    inner: &'a TomlCases,
    only: Vec<CaseId>,
}

impl Cases for Only<'_> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        Ok(self.only.clone())
    }
    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        self.inner.read(id)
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

/// The model every round names and the measured agent reports.
const MODEL: &str = "scripted-model-1";

fn round(agent: RoundAgent, calibration: Option<boneli_app::Calibration>) -> Round {
    Round {
        label: format!("fixture {}", agent.name()),
        agent,
        model: String::from(MODEL),
        cutoff: None,
        budget: Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 86_400_000,
        },
        patch_limits: PatchLimits::DEFAULT,
        calibration,
    }
}

/// What the rigs of a round, or of several, did and were asked.
struct Rigs {
    entries: Vec<RigEntry>,
    agents: Vec<Rc<AgentRun>>,
}

impl Rigs {
    /// The case of each rig, in the order opened.
    fn cases(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.case.as_str()).collect()
    }

    fn extend(&mut self, more: Rigs) {
        self.entries.extend(more.entries);
        self.agents.extend(more.agents);
    }

    /// Each rig's whole time, in milliseconds.
    fn times(&self) -> Vec<u64> {
        self.entries
            .iter()
            .map(|e| e.open_ms + e.calls.iter().map(|c| c.ms).sum::<u64>() + e.close_ms)
            .collect()
    }
}

/// Runs one round on `on` over `cases`, printing its aggregate block and
/// every rig's lines.
fn run_round(
    on: &CaseAdapters,
    cases: &dyn Cases,
    round: &Round,
    measured: Option<&Measured<'_>>,
) -> (RoundReport, Rigs, u64) {
    try_round(on, cases, round, measured, MODEL)
        .unwrap_or_else(|e| panic!("the {} round: {e:?}", round.agent.name()))
}

/// [`run_round`] with the measured agent reporting `reports` as its
/// model, and the round's error returned, once every rig it opened is
/// closed.
fn try_round(
    on: &CaseAdapters,
    cases: &dyn Cases,
    round: &Round,
    measured: Option<&Measured<'_>>,
    reports: &str,
) -> Result<(RoundReport, Rigs, u64), RunBenchError> {
    let agents = Scripted::new(measured, reports);
    let ids = RandomIds::new().expect("ids");
    let started = Instant::now();
    let mut ran = None;
    on.on_rig_ports(|ports| {
        CaseGits::with(on, &mut |git, verifiers| {
            let rigs = CliCaseRigs::new(ports, git, verifiers, &agents);
            let report = RunBench {
                cases,
                git,
                rigs: &rigs,
                events: &MemoryEventStore::new(),
                evidence: &MemoryEvidence::new(),
                clock: ports.clock,
                ids: &ids,
            }
            .run(round);
            assert_eq!(
                rigs.left(),
                0,
                "the {} round left something",
                round.agent.name()
            );
            ran = Some((report, rigs.entries()));
        })
    })
    .expect("the round's git root");
    let (report, entries) = ran.expect("the round ran");
    let report = report?;
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    println!(
        "case e2e: {} round: {:.1} s, {} rigs",
        round.agent.name(),
        started.elapsed().as_secs_f64(),
        entries.len()
    );
    for (k, entry) in entries.iter().enumerate() {
        assert_eq!(entry.released, Some(true), "a rig that did not close");
        for line in rig_lines(k + 1, entries.len(), entry) {
            println!("case e2e: {} {line}", round.agent.name());
        }
    }
    println!("{}", report.aggregate().render());
    let rigs = Rigs {
        entries,
        agents: agents.runs(),
    };
    Ok((report, rigs, ms))
}

fn scored(report: &RoundReport, case: &str) -> boneli_domain::CaseScore {
    match report.cases().iter().find(|(i, _)| i.as_str() == case) {
        Some((_, CaseResult::Scored { score, .. })) => *score,
        other => panic!("{case}: not scored: {other:?}"),
    }
}

fn excluded(report: &RoundReport, case: &str) -> Exclusion {
    match report.cases().iter().find(|(i, _)| i.as_str() == case) {
        Some((_, CaseResult::Excluded(e))) => *e,
        other => panic!("{case}: not excluded: {other:?}"),
    }
}

/// A diff of `files` (path, text) placed on `base`.
fn diff_on(git: &dyn Git, repo: &RepoUrl, base: &CommitSha, files: &[(&str, &str)]) -> Vec<u8> {
    let checkout = git.fetch_base(repo, base).expect("fetch the base");
    let files: Vec<(RelativePath, Vec<u8>)> = files
        .iter()
        .map(|(p, t)| {
            (
                RelativePath::parse(p).expect("a path"),
                t.as_bytes().to_vec(),
            )
        })
        .collect();
    let placed = git.with_files(&checkout, &files).expect("place the files");
    let snapshot = git.snapshot(&placed).expect("snapshot");
    git.diff(&checkout, &snapshot).expect("the diff")
}

/// The base's line `line` of `path`.
fn base_line(git: &dyn Git, repo: &RepoUrl, base: &CommitSha, path: &str, line: u32) -> String {
    let checkout = git.fetch_base(repo, base).expect("fetch the base");
    let bytes = git
        .read(&checkout, &RelativePath::parse(path).expect("a path"))
        .expect("read")
        .expect("the file");
    String::from_utf8(bytes)
        .expect("UTF-8")
        .lines()
        .nth(line as usize - 1)
        .expect("the line")
        .to_owned()
}

const AGENT_WITHIN_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { within } = require('../lib/compare');

test('a limit admits itself', () => {
  assert.strictEqual(within(10, 10), true);
});
";

/// A file at `case-0002`'s oracle path that is no test of the run.
const PLACEHOLDER: &str = "const test = require('node:test');

test('placeholder', () => {});
";

const AGENT_LIMITS_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { limit } = require('../lib/limits');

test('weekly allows a full week of daily payments', () => {
  assert.ok(limit('weekly') >= 5 * limit('daily'));
});
";

fn answer<T>(value: T) -> Response<T> {
    Response::Answer(value)
}

fn written(text: Vec<u8>) -> Written {
    Written {
        content: text,
        cost_micro_usd: 10,
        transcript: Transcript::NotProduced,
    }
}

/// What `case-0002`'s measured agent leaves at the oracle's path.
#[derive(Clone, Copy, Debug)]
enum AtOraclePath {
    /// Its own reproduction test, with the right fix: scored with the
    /// oracle in its place. Kept, the fix gate would see the test changed
    /// (the `Verifier` port's test check) and fail the fix.
    OwnTest,
    /// A file that is not its test: `oracle-path`.
    OtherFile,
}

/// The measured round's scripted agent: on `case-0002` a correct fix
/// that also puts a file of its own at the oracle's path, on `case-0003`
/// a test at the path the original fix restores, then a failed analysis.
fn measured_script(
    git: &dyn Git,
    view: &CaseView,
    base: &CommitSha,
    at_oracle: AtOraclePath,
) -> AgentScript {
    let repo = view.repo();
    let ready = answer(TriageReport {
        verdict: TriageVerdict::Ready,
        cost_micro_usd: 10,
        transcript: Transcript::NotProduced,
    });
    match view.visible().id().as_str() {
        "case-0002" => {
            let (test_path, files): (&str, &[(&str, &str)]) = match at_oracle {
                AtOraclePath::OwnTest => (
                    "test/within.test.js",
                    &[
                        ("test/within.test.js", AGENT_WITHIN_TEST),
                        ("lib/compare.js", COMPARE),
                    ],
                ),
                AtOraclePath::OtherFile => (
                    "test/agent-within.test.js",
                    &[
                        ("test/agent-within.test.js", AGENT_WITHIN_TEST),
                        ("lib/compare.js", COMPARE),
                        ("test/within.test.js", PLACEHOLDER),
                    ],
                ),
            };
            let test = diff_on(git, repo, base, &[(test_path, AGENT_WITHIN_TEST)]);
            let quote = base_line(git, repo, base, "lib/compare.js", 3);
            let fix = diff_on(git, repo, base, files);
            AgentScript {
                triage: vec![ready],
                write_reproduction: vec![answer(written(test))],
                analyze_root_cause: vec![answer(RootCauseReport {
                    analysis: b"The comparison excludes the limit itself.\n".to_vec(),
                    citations: vec![Citation {
                        path: String::from("lib/compare.js"),
                        line: 3,
                        sha: base.clone(),
                        quote,
                    }],
                    cost_micro_usd: 10,
                    transcript: Transcript::NotProduced,
                })],
                write_fix: vec![answer(written(fix))],
            }
        }
        "case-0003" => {
            let test = diff_on(
                git,
                repo,
                base,
                &[("test/limits.test.js", AGENT_LIMITS_TEST)],
            );
            AgentScript {
                triage: vec![ready],
                write_reproduction: vec![answer(written(test))],
                analyze_root_cause: vec![Response::Fail(ScriptedFailure {
                    error_output: String::from("stopped after the test"),
                    status: String::from("stopped"),
                    cost_micro_usd: 0,
                    transcript: Transcript::NotRun,
                })],
                write_fix: Vec::new(),
            }
        }
        other => panic!("the measured agent ran on {other}, which the round must exclude"),
    }
}

/// Every object of `branch` in the case repository and of the built
/// base's snapshot, none of which may be one only the later commit has.
fn base_holds_nothing_later(repo: &Repository, adapter: &dyn Git, case: &str, base: &CommitSha) {
    let later_only: Vec<String> = git(
        &repo.dir,
        &[
            "rev-list",
            "--objects",
            &repo.later,
            &format!("^{}", repo.source),
        ],
    )
    .lines()
    .map(|l| l.split(' ').next().unwrap_or("").to_owned())
    .collect();
    assert!(later_only.len() >= 3, "the later commit adds objects");
    let branch = format!("refs/heads/boneli/case-{case}-base");
    let objects = git(&repo.dir, &["rev-list", "--objects", &branch]);
    let mut count = 0;
    for line in objects.lines() {
        count += 1;
        let object = line.split(' ').next().unwrap_or("");
        assert!(
            !later_only.iter().any(|l| l == object),
            "{case}: the base branch holds an object of the later commit"
        );
    }
    assert!(count > 1, "{case}: the base branch holds objects");
    // The snapshot of the base as the rigs fetch it: no file of it is a
    // blob only the later commit has.
    let checkout = adapter.fetch_base(&repo.url, base).expect("fetch the base");
    let snapshot = adapter.snapshot(&checkout).expect("snapshot");
    let workspace =
        Workspace::<TreeRule>::decode(&snapshot, DEFAULT_MAX_NODES).expect("decode the snapshot");
    let mut files = 0;
    for (path, kind, data) in workspace.iter() {
        if kind != boneli_workspace::Kind::File {
            continue;
        }
        files += 1;
        let blob = hash_blob(&repo.dir, data);
        assert!(
            !later_only.contains(&blob),
            "{case}: the base snapshot holds the later commit's {}",
            String::from_utf8_lossy(path.as_bytes())
        );
    }
    assert!(files > 5, "{case}: the snapshot holds the base's files");
}

/// The path rule of a repository's tree, for reading a snapshot.
struct TreeRule;

impl PathRule for TreeRule {
    type Path = TreePath;
    type Problem = TreePathProblem;

    fn check(path: &[u8]) -> Result<TreePath, TreePathProblem> {
        TreePath::parse(path)
    }

    fn is_metadata(path: &[u8]) -> bool {
        TreePath::parse(path).map_or(true, |p| p.is_repository_metadata())
    }

    fn bytes(path: &TreePath) -> &[u8] {
        path.as_bytes()
    }
}

fn hash_blob(dir: &Path, data: &[u8]) -> String {
    use std::io::Write as _;
    let mut child = std::process::Command::new(host_git())
        .args(["hash-object", "--stdin"])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("git hash-object");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(data)
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    String::from_utf8(out.stdout)
        .expect("UTF-8")
        .trim()
        .to_owned()
}

/// Every round, over the case set `cases`, which pass 1 and pass 2 built.
pub(super) fn run_rounds(
    on: &CaseAdapters,
    cases: &Path,
    repo: &Repository,
    hidden: &BTreeMap<String, Vec<Vec<u8>>>,
) {
    let set = TomlCases::open(cases).expect("the case set");
    let mut ran = false;
    CaseGits::with(on, &mut |probe, _| {
        every_round(on, probe, &set, repo, hidden);
        ran = true;
    })
    .expect("the probe's git root");
    assert!(ran);
}

fn every_round(
    on: &CaseAdapters,
    probe: &dyn Git,
    set: &TomlCases,
    repo: &Repository,
    hidden: &BTreeMap<String, Vec<Vec<u8>>>,
) {
    for case in &ALL[..3] {
        let read = set.read(&id(case)).expect("read");
        let built = read.built.expect("built");
        base_holds_nothing_later(repo, probe, case, &built.base);
    }
    // The oracle round over case-0001, case-0002 and the unbuilt
    // case-0004: its calibration holds the two built ones only, so the
    // measured round below must leave case-0003 out as uncalibrated.
    let first = Only {
        inner: set,
        only: vec![id(ALL[0]), id(ALL[1]), id(ALL[3])],
    };
    let (oracle, mut oracle_rigs, mut oracle_ms) =
        run_round(on, &first, &round(RoundAgent::Oracle, None), None);
    for case in &ALL[..2] {
        let s = scored(&oracle, case);
        assert_eq!(
            (s.end, s.reproduction, s.file, s.span, s.fix),
            (
                RunEnd::Delivered,
                Mark::Hit,
                Mark::Hit,
                Mark::Hit,
                Mark::Hit
            ),
            "oracle on {case}"
        );
    }
    assert_eq!(excluded(&oracle, ALL[3]), Exclusion::NotBuilt);
    requests_hold_nothing_hidden(&oracle_rigs.agents, hidden);
    let calibrated = |report: &RoundReport| -> Vec<String> {
        report
            .calibration()
            .expect("an oracle round calibrates")
            .ids()
            .map(|i| i.as_str().to_owned())
            .collect()
    };
    assert_eq!(calibrated(&oracle), ["case-0001", "case-0002"]);

    let one = Only {
        inner: set,
        only: vec![id(ALL[0])],
    };
    let (decoy, decoy_rigs, decoy_ms) = run_round(on, &one, &round(RoundAgent::Decoy, None), None);
    let s = scored(&decoy, ALL[0]);
    assert_eq!(
        (s.end, s.reproduction, s.file, s.span, s.fix),
        (
            RunEnd::GateFailed,
            Mark::Hit,
            Mark::Hit,
            Mark::Hit,
            Mark::Miss
        ),
        "decoy"
    );
    requests_hold_nothing_hidden(&decoy_rigs.agents, hidden);
    let (questions, questions_rigs, questions_ms) =
        run_round(on, &one, &round(RoundAgent::Questions, None), None);
    let s = scored(&questions, ALL[0]);
    assert_eq!(
        (s.end, s.reproduction, s.file, s.span, s.fix),
        (
            RunEnd::NeedsInformation,
            Mark::Miss,
            Mark::Miss,
            Mark::Miss,
            Mark::Miss
        ),
        "questions"
    );
    requests_hold_nothing_hidden(&questions_rigs.agents, hidden);

    // Measured round A, over the whole set with the first calibration:
    // on case-0002 the agent's own test sits at the oracle's path with
    // the right fix, which passes only with the oracle in its place (kept,
    // the gate sees its test changed); case-0003 is uncalibrated.
    let mode = Cell::new(AtOraclePath::OwnTest);
    let measured =
        |view: &CaseView, base: &CommitSha| measured_script(probe, view, base, mode.get());
    let measured_round = |cases: &dyn Cases, calibration| {
        run_round(
            on,
            cases,
            &round(RoundAgent::Measured, calibration),
            Some(&measured),
        )
    };
    let (graded, mut measured_rigs, mut measured_ms) = measured_round(set, oracle.calibration());
    assert_eq!(excluded(&graded, ALL[0]), Exclusion::BeforeCutoff);
    assert_eq!(excluded(&graded, ALL[2]), Exclusion::Uncalibrated);
    assert_eq!(excluded(&graded, ALL[3]), Exclusion::NotBuilt);
    assert_eq!(excluded(&graded, ALL[5]), Exclusion::NotBuilt);
    let s = scored(&graded, ALL[1]);
    assert_eq!(
        (s.end, s.reproduction, s.file, s.span, s.fix),
        (
            RunEnd::Delivered,
            Mark::Hit,
            Mark::Hit,
            Mark::Hit,
            Mark::Hit
        ),
        "measured on case-0002: its own test at the oracle's path, replaced by the oracle"
    );
    assert_eq!(measured_rigs.cases(), [ALL[1]], "measured round A's rigs");

    // The oracle round over case-0003 alone, and measured round B with
    // its calibration over case-0002 (now uncalibrated) and case-0003: a
    // test where the original fix puts a file.
    let third = Only {
        inner: set,
        only: vec![id(ALL[2])],
    };
    let (oracle_b, oracle_b_rigs, oracle_b_ms) =
        run_round(on, &third, &round(RoundAgent::Oracle, None), None);
    let s = scored(&oracle_b, ALL[2]);
    assert_eq!(
        (s.end, s.reproduction, s.file, s.span, s.fix),
        (
            RunEnd::Delivered,
            Mark::Hit,
            Mark::Hit,
            Mark::Hit,
            Mark::Hit
        ),
        "oracle on case-0003"
    );
    requests_hold_nothing_hidden(&oracle_b_rigs.agents, hidden);
    assert_eq!(calibrated(&oracle_b), ["case-0003"]);
    oracle_rigs.extend(oracle_b_rigs);
    oracle_ms += oracle_b_ms;
    let second_third = Only {
        inner: set,
        only: vec![id(ALL[1]), id(ALL[2])],
    };
    let (graded_b, rigs_b, ms_b) = measured_round(&second_third, oracle_b.calibration());
    assert_eq!(excluded(&graded_b, ALL[1]), Exclusion::Uncalibrated);
    let s = scored(&graded_b, ALL[2]);
    assert_eq!(
        (s.end, s.reproduction, s.fix),
        (
            RunEnd::JobFailed(EventKind::RootCauseProposed),
            Mark::Unscorable(Unscorable::TestPath),
            Mark::Miss
        ),
        "measured on case-0003: a test where the original fix puts a file"
    );
    assert_eq!(rigs_b.cases(), [ALL[2]], "measured round B's rigs");
    measured_rigs.extend(rigs_b);
    measured_ms += ms_b;

    // Measured round C, case-0002 with the first calibration again: a file
    // of the agent's own at the oracle's path that is not its test.
    mode.set(AtOraclePath::OtherFile);
    let second = Only {
        inner: set,
        only: vec![id(ALL[1])],
    };
    let (graded_c, rigs_c, ms_c) = measured_round(&second, oracle.calibration());
    let s = scored(&graded_c, ALL[1]);
    assert_eq!(
        (s.end, s.reproduction, s.file, s.span, s.fix),
        (
            RunEnd::Delivered,
            Mark::Hit,
            Mark::Hit,
            Mark::Hit,
            Mark::Unscorable(Unscorable::OraclePath)
        ),
        "measured on case-0002: a file of its own at the oracle's path"
    );
    assert_eq!(rigs_c.cases(), [ALL[1]], "measured round C's rigs");
    measured_rigs.extend(rigs_c);
    measured_ms += ms_c;
    requests_hold_nothing_hidden(&measured_rigs.agents, hidden);

    // ADR-115 D6: every measured round above names the model its agent
    // reports. A round that names another (an alias of it, say) ends with
    // `UnreportedModel` on its first case, its rig closed.
    let alias = Round {
        model: String::from("scripted"),
        ..round(RoundAgent::Measured, oracle.calibration())
    };
    let refused = try_round(on, &second, &alias, Some(&measured), MODEL)
        .err()
        .expect("a round under a model its agent does not report");
    assert!(
        matches!(&refused, RunBenchError::UnreportedModel(case) if case == &id(ALL[1])),
        "{refused:?}"
    );

    let runs: Vec<u64> = [&oracle_rigs, &decoy_rigs, &questions_rigs, &measured_rigs]
        .iter()
        .flat_map(|r| r.times())
        .collect();
    println!("case e2e: rig time per run: {}", span(&runs));
    let round = |ms: u64| span(&[ms]);
    println!(
        "case e2e: rounds oracle {}, decoy {}, questions {}, measured {}",
        round(oracle_ms),
        round(decoy_ms),
        round(questions_ms),
        round(measured_ms)
    );
}
