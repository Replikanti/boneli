//! `boneli case build` on the in-memory ports (ADR-119): what it prints,
//! what it stores, its exit codes, and a fault at every port call it
//! makes, after which nothing is left. The cases are invented.

use super::*;

use std::cell::{Cell, RefCell};
use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

use boneli_app::{
    Agent, CaseText, CaseView, ControlAnswers, FixRequest, JobFailure, PreparedId,
    ReproductionRequest, RigFailure, RootCauseReport, RootCauseRequest, TreePath, TriageReport,
    TriageRequest, TruthText, Verifier, Written,
};
use boneli_domain::{
    CheckStatus, Citation, CitationStatus, CodeCheckStatus, CommitSha, FixChecks, TestStatus,
};
use boneli_git_cli::case_repository::RepoRule;
use boneli_memory::{
    GitCommit, MemoryCase, MemoryCases, MemoryEvidence, MemoryGit, MemoryReplica, MemoryVerifier,
    Response, StepClock, VerifierScript, pack_diff,
};
use boneli_verifier_replica::BaseCheck;

use crate::debug::RunVerifier;
use crate::faults::{
    FEvidence, FGit, FReplica, FSessions, Faults, INJECTED, job_failure, replica_script,
};
use crate::log::tests::Lines;
use crate::rigs::{RigAgent, RigAgents};
use crate::work::tests::Scratch;

pub(crate) const REPLICA: &[u8] = b"replica";
pub(crate) const BUGGY: &str = "// Adds up a list of prices.\n\
export function sum(items) {\n\
  let total = 0;\n\
  for (let i = 0; i <= items.length; i++) {\n\
    total += items[i];\n\
  }\n\
  return total;\n\
}\n";
pub(crate) const ORACLE: &str =
    "import { sum } from \"../lib/sum.js\";\nexpect(sum([2, 3])).toBe(5);\n";

/// What one case of a set is about, beside the code they share.
#[derive(Clone, Copy)]
pub(crate) struct Subject {
    pub(crate) id: &'static str,
    pub(crate) repo: &'static str,
    pub(crate) upstream: &'static str,
    pub(crate) commit: &'static str,
    pub(crate) title: &'static str,
    pub(crate) body: &'static str,
}

pub(crate) const CART: Subject = Subject {
    id: "case-0001",
    repo: "memory://cases/acme/widgets",
    upstream: "acme/widgets",
    commit: "1111111111111111111111111111111111111111",
    title: "Cart total is not a number",
    body: "Adding two items to the cart shows NaN as the total.",
};
pub(crate) const BASKET: Subject = Subject {
    id: "case-0002",
    repo: "memory://cases/acme/baskets",
    upstream: "acme/baskets",
    commit: "2222222222222222222222222222222222222222",
    title: "Checkout shows no price",
    body: "The price at checkout is blank for any order.",
};
pub(crate) const FLEET: Subject = Subject {
    id: "yacht-7",
    repo: "memory://cases/zenith/harbour",
    upstream: "zenith/harbour",
    commit: "3333333333333333333333333333333333333333",
    title: "Berth fee is wrong",
    body: "The monthly fee of a berth cannot be computed.",
};
pub(crate) const FERRY: Subject = Subject {
    id: "zeta-ferry",
    repo: "memory://cases/zenith/ferries",
    upstream: "zenith/ferries",
    commit: "4444444444444444444444444444444444444444",
    title: "Timetable adds up badly",
    body: "The crossing times do not add up to the day's sum.",
};

impl Subject {
    pub(crate) fn id(&self) -> CaseId {
        CaseId::parse(self.id).expect("an id")
    }

    pub(crate) fn case(&self) -> MemoryCase {
        let fixed = BUGGY.replace("i <= items", "i < items");
        MemoryCase {
            text: CaseText {
                id: String::from(self.id),
                set: String::from("a"),
                category: String::from("code"),
                kind: String::from("real"),
                ticket_source: String::from("github"),
                title: String::from(self.title),
                body: String::from(self.body),
                repository: String::from(self.repo),
                upstream: Some(String::from(self.upstream)),
                commit: String::from(self.commit),
                name: String::from("Case Author"),
                email: String::from("author@cases.test"),
                message: String::from("Base of the case"),
                fix_commits: Some(vec!["9".repeat(40)]),
                fixed_on: Some(String::from("2026-01-15")),
                oracle_path: String::from("test/sum.test.js"),
                truth: vec![TruthText {
                    path: String::from("lib/sum.js"),
                    start: 4,
                    end: 4,
                    label: String::from("loop bound"),
                }],
                canaries: Vec::new(),
                allow: Vec::new(),
                probes: Vec::new(),
            },
            fix: Some(pack_diff(&[(path("lib/sum.js"), Some(fixed.into_bytes()))])),
            injection: None,
            oracle: ORACLE.as_bytes().to_vec(),
            replica: REPLICA.to_vec(),
        }
    }

    pub(crate) fn commit(&self) -> GitCommit {
        GitCommit {
            repo: RepoUrl::new(String::from(self.repo)),
            sha: CommitSha::parse(self.commit).expect("a sha"),
            files: [
                (path("lib/sum.js"), BUGGY.as_bytes().to_vec()),
                (path("package.json"), b"{ \"type\": \"module\" }\n".to_vec()),
            ]
            .into_iter()
            .collect(),
        }
    }

    /// Every value of the case that no published line may hold.
    pub(crate) fn values(&self) -> Vec<String> {
        let mut values = vec![
            String::from(self.id),
            String::from(self.repo),
            String::from(&self.commit[..7]),
            String::from(self.title),
            String::from(self.body),
            String::from("lib/sum.js"),
            String::from("sum.test.js"),
            String::from("boneli/"),
            String::from(INJECTED),
        ];
        values.extend(self.upstream.split('/').map(String::from));
        values
    }
}

pub(crate) fn path(text: &str) -> TreePath {
    TreePath::parse(text.as_bytes()).expect("a path")
}

/// The case store, every fallible call counted.
pub(crate) struct FCases {
    pub(crate) inner: MemoryCases,
    pub(crate) f: Rc<Faults>,
}

impl FCases {
    fn storage(id: &CaseId) -> CasesError {
        CasesError::Storage {
            case: String::from(id.as_str()),
            key: String::from("case.toml"),
            detail: String::from(INJECTED),
        }
    }
}

impl Cases for FCases {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        self.inner.ids()
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        if self.f.hit("cases.read") {
            return Err(FCases::storage(id));
        }
        self.inner.read(id)
    }

    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        if self.f.hit("cases.write_built") {
            return Err(FCases::storage(id));
        }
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

/// Verifiers that confirm every case: the reproduction fails on the base
/// and both fix gates pass.
pub(crate) struct FVerifiers {
    pub(crate) f: Rc<Faults>,
}

struct FVerifier<'a> {
    inner: MemoryVerifier,
    f: &'a Faults,
}

pub(crate) fn passing() -> FixChecks {
    let passed = CodeCheckStatus::Passed {
        places: NonZeroU32::MIN,
    };
    FixChecks {
        reproduction_test: TestStatus::Passed,
        reproduction_test_unchanged: CheckStatus::Passed,
        previously_green_tests: CheckStatus::Passed,
        lint: passed,
        typecheck: passed,
    }
}

impl Verifiers for FVerifiers {
    fn verifier(&self, _: &RepoUrl, _: &PreparedId) -> Box<dyn RunVerifier + '_> {
        Box::new(FVerifier {
            inner: MemoryVerifier::new(VerifierScript {
                check_reproduction: vec![Response::Answer(TestStatus::FailedOnAssertion)],
                verify_citations: Vec::new(),
                verify_fix: vec![Response::Answer(passing()), Response::Answer(passing())],
            }),
            f: &self.f,
        })
    }
}

impl Verifier for FVerifier<'_> {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        if self.f.hit("verifier.check_reproduction") {
            return Err(job_failure());
        }
        self.inner.check_reproduction(base, test)
    }

    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        self.inner.verify_citations(base, citations)
    }

    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        if self.f.hit("verifier.verify_fix") {
            return Err(job_failure());
        }
        self.inner.verify_fix(base, diff, test)
    }
}

impl RunVerifier for FVerifier<'_> {
    fn check_base(&self, _: &CommitSha) -> Result<BaseCheck, JobFailure> {
        unreachable!("a build checks no replica baseline")
    }
}

/// The git adapters of the cases, over one set of repositories.
pub(crate) struct FGits {
    pub(crate) f: Rc<Faults>,
    pub(crate) git: Rc<FGit>,
    pub(crate) verifiers: FVerifiers,
    /// Roots made and not removed.
    pub(crate) live: Cell<usize>,
    pub(crate) opened: Cell<usize>,
}

impl CaseGits for FGits {
    fn with(&self, run: &mut dyn FnMut(&dyn Git, &dyn Verifiers)) -> Result<(), CaseGitError> {
        if self.f.hit("gits.open") {
            return Err(CaseGitError::Open(String::from(INJECTED)));
        }
        self.opened.set(self.opened.get() + 1);
        self.live.set(self.live.get() + 1);
        run(&*self.git, &self.verifiers);
        // A failed removal still removes, as a failed release still
        // releases: the end can only be told by what it reports.
        self.live.set(self.live.get() - 1);
        if self.f.hit("gits.remove") {
            return Err(CaseGitError::Left(String::from(INJECTED)));
        }
        Ok(())
    }
}

/// The world of a build: its ports and what they saw.
pub(crate) struct World {
    pub(crate) f: Rc<Faults>,
    pub(crate) cases: FCases,
    pub(crate) gits: FGits,
    pub(crate) replica: Rc<FReplica>,
    pub(crate) sessions: FSessions,
    pub(crate) evidence: FEvidence,
    /// The repositories the rule was asked about.
    pub(crate) judged: RefCell<Vec<String>>,
    /// The repository the rule refuses, if any.
    pub(crate) refuses: Option<(&'static str, CaseRepoRule)>,
    pub(crate) out: Scratch,
}

/// One command's end.
pub(crate) struct Ran {
    pub(crate) code: u8,
    pub(crate) stdout: String,
    pub(crate) log: Lines,
}

impl World {
    pub(crate) fn new(subjects: &[Subject]) -> World {
        let f = Rc::new(Faults::default());
        let cases = MemoryCases::new();
        for subject in subjects {
            cases.put(subject.id, subject.case());
        }
        let replica = Rc::new(FReplica {
            inner: MemoryReplica::new(vec![(REPLICA.to_vec(), replica_script())]),
            f: Rc::clone(&f),
        });
        World {
            cases: FCases {
                inner: cases,
                f: Rc::clone(&f),
            },
            gits: FGits {
                f: Rc::clone(&f),
                git: Rc::new(FGit {
                    inner: MemoryGit::new(subjects.iter().map(Subject::commit).collect()),
                    f: Rc::clone(&f),
                }),
                verifiers: FVerifiers { f: Rc::clone(&f) },
                live: Cell::new(0),
                opened: Cell::new(0),
            },
            sessions: FSessions {
                f: Rc::clone(&f),
                replica: Rc::clone(&replica),
                opened: RefCell::new(Vec::new()),
                finished: Cell::new(0),
                open_at_finish: RefCell::new(Vec::new()),
                cut: None,
            },
            evidence: FEvidence {
                inner: MemoryEvidence::new(),
                f: Rc::clone(&f),
            },
            replica,
            judged: RefCell::new(Vec::new()),
            refuses: None,
            out: Scratch::new(),
            f,
        }
    }

    /// Runs the command on every case of the set.
    pub(crate) fn run(&self) -> Ran {
        let ids = self.cases.inner.ids().expect("ids");
        self.run_on(&ids, self.out.path())
    }

    pub(crate) fn run_on(&self, ids: &[CaseId], out_dir: &Path) -> Ran {
        let (log, lines) = Lines::log();
        let clock = StepClock::new(1_000, 100);
        let ports = BuildPorts {
            cases: &self.cases,
            repository: &|url: &RepoUrl| {
                self.judged.borrow_mut().push(String::from(url.as_str()));
                match self.refuses {
                    Some((repo, rule)) if repo == url.as_str() => Err(rule),
                    _ => Ok(PathBuf::from("/resolved")),
                }
            },
            gits: &self.gits,
            rigs: RigPorts {
                replica: &*self.replica,
                sessions: &self.sessions,
                evidence: &self.evidence,
                clock: &clock,
                log: &log,
            },
        };
        let mut stdout = Vec::new();
        let code = case_build(&ports, ids, out_dir, &mut stdout, &log);
        Ran {
            code,
            stdout: String::from_utf8(stdout).expect("UTF-8"),
            log: lines,
        }
    }

    /// Nothing the command made is still there.
    pub(crate) fn assert_nothing_left(&self, what: &str) {
        assert_eq!(self.replica.inner.open_pods(), 0, "{what}: a pod");
        assert_eq!(self.replica.inner.prepared_layers(), 0, "{what}: a layer");
        assert_eq!(
            self.sessions.opened.borrow().len(),
            self.sessions.finished.get(),
            "{what}: an egress session"
        );
        assert!(
            self.sessions
                .open_at_finish
                .borrow()
                .iter()
                .all(|n| *n == 0),
            "{what}: a session ended under an open pod"
        );
        assert_eq!(self.gits.live.get(), 0, "{what}: a git root");
    }

    pub(crate) fn report(&self, n: u32) -> String {
        fs::read_to_string(self.out.path().join(format!("build-{n}.txt"))).expect("the report")
    }
}

/// The lines with their times taken off.
fn untimed(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(|line| match line.rsplit_once(", ") {
            Some((rest, time)) if time.ends_with(" s") => String::from(rest),
            _ => String::from(line),
        })
        .collect()
}

/// The lines of case `k` of `of` that was built.
fn built_lines(k: usize, of: usize) -> Vec<String> {
    [
        "repository: ok",
        "inputs: ok",
        "prepare: ok",
        "reproduction: ok",
        "fix gate 1: ok",
        "fix gate 2: ok",
        "close: ok",
        "build: built",
    ]
    .iter()
    .map(|step| format!("case build: case {k} of {of}: {step}"))
    .collect()
}

/// The plan's edge case: a set of one case. Every step is a line, the
/// report is stored, the record written, and a second run finds it built
/// without asking the rule, git or a pod for anything.
#[test]
fn one_case_set() {
    let w = World::new(&[CART]);
    let ran = w.run();
    let mut want = built_lines(1, 1);
    want.push(String::from("case build: cases 1: built: 1"));
    want.push(String::from(
        "case build: the private report is build-1.txt in the out directory",
    ));
    assert_eq!(untimed(&ran.stdout), want);
    assert_eq!(ran.code, EXIT_OK);
    w.assert_nothing_left("one case");
    assert_eq!(*w.judged.borrow(), [CART.repo]);
    assert_eq!(w.report(1), "case 1: case-0001\ncase 1: built\n");
    let mode = fs::metadata(w.out.path().join("build-1.txt"))
        .expect("stat")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(
        w.cases
            .inner
            .read(&CART.id())
            .expect("read")
            .built
            .is_some()
    );

    let calls = w.f.calls.borrow().len();
    let again = w.run();
    assert_eq!(
        untimed(&again.stdout),
        [
            "case build: case 1 of 1: build: already built",
            "case build: cases 1: already built: 1",
            "case build: the private report is build-2.txt in the out directory",
        ]
    );
    assert_eq!(again.code, EXIT_OK);
    assert_eq!(
        w.f.calls.borrow()[calls..],
        ["cases.read", "gits.open", "gits.remove"]
    );
    assert_eq!(w.judged.borrow().len(), 1, "a built case costs no fetch");
}

/// An agent no job may reach.
struct Unasked;

impl Agent for Unasked {
    fn triage(&self, _: &TriageRequest) -> Result<TriageReport, JobFailure> {
        unreachable!("a build asks for no triage")
    }

    fn write_reproduction(&self, _: &ReproductionRequest) -> Result<Written, JobFailure> {
        unreachable!("a build asks for no test")
    }

    fn analyze_root_cause(&self, _: &RootCauseRequest) -> Result<RootCauseReport, JobFailure> {
        unreachable!("a build asks for no analysis")
    }

    fn write_fix(&self, _: &FixRequest) -> Result<Written, JobFailure> {
        unreachable!("a build asks for no fix")
    }
}

/// An agent no job reaches runs no model.
impl RigAgent for Unasked {
    fn reported_models(&self) -> Vec<String> {
        Vec::new()
    }
}

impl RigAgents for Unasked {
    fn agent(
        &self,
        _: &CaseView,
        _: &CommitSha,
        _: &PreparedId,
        _: Option<ControlAnswers>,
    ) -> Result<Box<dyn RigAgent + '_>, RigFailure> {
        Ok(Box::new(Unasked))
    }
}

/// An agent no job reaches that reports one model, as a Claude Code agent
/// reports its jobs' `modelUsage` keys.
struct Reporting;

const REPORTED: &str = "claude-haiku-4-5-20251001";

impl Agent for Reporting {
    fn triage(&self, _: &TriageRequest) -> Result<TriageReport, JobFailure> {
        unreachable!("no job runs on the rig")
    }

    fn write_reproduction(&self, _: &ReproductionRequest) -> Result<Written, JobFailure> {
        unreachable!("no job runs on the rig")
    }

    fn analyze_root_cause(&self, _: &RootCauseRequest) -> Result<RootCauseReport, JobFailure> {
        unreachable!("no job runs on the rig")
    }

    fn write_fix(&self, _: &FixRequest) -> Result<Written, JobFailure> {
        unreachable!("no job runs on the rig")
    }
}

impl RigAgent for Reporting {
    fn reported_models(&self) -> Vec<String> {
        vec![String::from(REPORTED)]
    }
}

impl RigAgents for Reporting {
    fn agent(
        &self,
        _: &CaseView,
        _: &CommitSha,
        _: &PreparedId,
        _: Option<ControlAnswers>,
    ) -> Result<Box<dyn RigAgent + '_>, RigFailure> {
        Ok(Box::new(Reporting))
    }
}

/// ADR-115 D6: a rig of this program reports what its agent reports
/// (`RigAgent::reported_models`), so a measured round holds the agent to
/// its model; the build's agents run no model and report none.
#[test]
fn a_rig_reports_the_models_of_its_agent() {
    let w = World::new(&[CART]);
    let (log, _) = Lines::log();
    let clock = StepClock::new(1_000, 100);
    let ports = RigPorts {
        replica: &*w.replica,
        sessions: &w.sessions,
        evidence: &w.evidence,
        clock: &clock,
        log: &log,
    };
    let case = w.cases.inner.read(&CART.id()).expect("the case");
    let view = CaseView::of(&case);
    let base = CommitSha::parse(CART.commit).expect("a sha");
    let agents: [(&dyn RigAgents, &[&str]); 3] =
        [(&Reporting, &[REPORTED]), (&NoAgent, &[]), (&Unasked, &[])];
    for (agents, models) in agents {
        let rigs = CliCaseRigs::new(ports, &*w.gits.git, &w.gits.verifiers, agents);
        let Ok(rig) = rigs.open(&view, &base, None) else {
            panic!("the rig did not open");
        };
        assert_eq!(rig.reported_models(), models);
        rig.close();
        assert_eq!(rigs.left(), 0);
    }
    w.assert_nothing_left("the rigs");
}

/// ADR-100 D6: a build opens one rig, which runs the pre-check and both
/// gates, hands it no control's answers, and calls neither its agent nor
/// its forge.
#[test]
fn a_build_asks_no_agent_and_no_forge() {
    let w = World::new(&[CART]);
    let (log, _) = Lines::log();
    let clock = StepClock::new(1_000, 100);
    let ports = RigPorts {
        replica: &*w.replica,
        sessions: &w.sessions,
        evidence: &w.evidence,
        clock: &clock,
        log: &log,
    };
    let rigs = CliCaseRigs::new(ports, &*w.gits.git, &w.gits.verifiers, &Unasked);
    let built = BuildCase {
        cases: &w.cases,
        git: &*w.gits.git,
        rigs: &rigs,
        clock: &clock,
    }
    .run(&CART.id());
    assert_eq!(Ended::of(&built), Ended::Built);
    let entries = rigs.entries();
    let [entry] = entries.as_slice() else {
        panic!("one rig: {entries:?}");
    };
    assert_eq!(entry.case, CART.id());
    assert!(!entry.control && entry.failed.is_none());
    assert_eq!(entry.forge, 0, "the forge was called");
    assert_eq!(entry.released, Some(true));
    let calls: Vec<_> = entry.calls.iter().map(|c| (c.what, c.ok)).collect();
    assert_eq!(
        calls,
        [
            ("reproduction", true),
            ("fix gate", true),
            ("fix gate", true)
        ]
    );
    assert_eq!(rigs.left(), 0);
    w.assert_nothing_left("the build");
}

/// The plan's edge case: an empty set is done, with its report.
#[test]
fn empty_case_set() {
    let w = World::new(&[]);
    let ran = w.run();
    assert_eq!(
        ran.stdout,
        "case build: cases 0\n\
         case build: the private report is build-1.txt in the out directory\n"
    );
    assert_eq!(ran.code, EXIT_OK);
    assert_eq!(w.report(1), "");
    assert!(w.f.calls.borrow().is_empty());
}

/// The plan's edge case: two sets that end alike print the same bytes,
/// so the lines tell nothing of the cases.
#[test]
fn two_case_sets_print_the_same_build_lines() {
    let one = World::new(&[CART, BASKET]);
    let two = World::new(&[FLEET, FERRY]);
    let (a, b) = (one.run(), two.run());
    assert_eq!(a.stdout, b.stdout);
    assert_eq!((a.code, b.code), (EXIT_OK, EXIT_OK));
    let mut want = built_lines(1, 2);
    want.extend(built_lines(2, 2));
    assert_eq!(untimed(&a.stdout)[..want.len()], want);
    assert_ne!(one.report(1), two.report(1), "the reports name them");
    // And alike when they fail alike.
    for at in 1..=one.f.calls.borrow().len() {
        let (one, two) = (World::new(&[CART, BASKET]), World::new(&[FLEET, FERRY]));
        one.f.at.set(at);
        two.f.at.set(at);
        assert_eq!(one.run().stdout, two.run().stdout, "fault {at}");
    }
}

/// No value of a case, and no path, is on the standard output or in the
/// log, whatever ends the cases came to.
#[test]
fn stdout_holds_no_case_value() {
    let subjects = [CART, BASKET, FLEET, FERRY];
    let check = |ran: &Ran, w: &World, what: &str| {
        let out_dir = w.out.path().to_str().expect("UTF-8").to_owned();
        for subject in &subjects {
            for value in subject.values() {
                assert!(
                    !ran.stdout.contains(&value),
                    "{what}: stdout names {value}: {}",
                    ran.stdout
                );
            }
            // The log says what failed, so its texts are not judged; the
            // case's id it never holds.
            let log = format!("{:?}", ran.log.objects());
            assert!(!log.contains(subject.id), "{what}: the log names a case");
        }
        assert!(
            !ran.stdout.contains(&out_dir),
            "{what}: stdout names a path"
        );
    };
    let mut w = World::new(&subjects);
    check(&w.run(), &w, "built");
    check(&w.run(), &w, "already built");
    // Stale, refused by the rule, already pushed.
    assert!(
        w.cases
            .inner
            .update(CART.id, |c| c.oracle.extend_from_slice(b"// later\n"))
    );
    check(&w.run(), &w, "stale");
    w = World::new(&subjects);
    w.refuses = Some((FLEET.repo, CaseRepoRule::Clone));
    check(&w.run(), &w, "refused");
    let calls = w.f.calls.borrow().len();
    for at in 1..=calls {
        let w = World::new(&subjects);
        w.f.at.set(at);
        check(&w.run(), &w, &format!("fault {at}"));
    }
}

/// The plan's edge case: a fault at every port call the command makes, one
/// at a time: exit 1, nothing left (pod, layer, egress session, git root),
/// the report stored, and the other case built all the same.
#[test]
fn case_build_fault_at_every_port_call_leaves_nothing() {
    let clean = World::new(&[CART, BASKET]);
    assert_eq!(clean.run().code, EXIT_OK);
    let calls = clean.f.calls.borrow().clone();
    for call in [
        "cases.read",
        "cases.write_built",
        "gits.open",
        "gits.remove",
        "git.fetch_base",
        "git.push",
        "replica.check",
        "replica.gate_inputs",
        "replica.prepare",
        "replica.release",
        "egress.open",
        "egress.finish",
        "evidence.put",
        "verifier.check_reproduction",
        "verifier.verify_fix",
    ] {
        assert!(calls.contains(&call), "no {call}: {calls:?}");
    }
    println!(
        "{} fallible port calls in a build of two cases",
        calls.len()
    );
    for at in 1..=calls.len() {
        let w = World::new(&[CART, BASKET]);
        w.f.at.set(at);
        let ran = w.run();
        let what = format!("fault at call {at} ({})", calls[at - 1]);
        assert_eq!(w.f.calls.borrow()[at - 1], calls[at - 1], "{what}");
        assert_eq!(ran.code, EXIT_FAILED, "{what}: {}", ran.stdout);
        w.assert_nothing_left(&what);
        let built = ran.stdout.matches(": build: built,").count();
        let told_left = ran.stdout.contains("case build: left behind: 1\n");
        // What only cleaning up can fail leaves both built.
        let cleaning = ["replica.release", "gits.remove"].contains(&calls[at - 1]);
        assert_eq!(
            built,
            if cleaning { 2 } else { 1 },
            "{what}: {}",
            ran.stdout
        );
        assert_eq!(
            told_left,
            cleaning || calls[at - 1] == "egress.finish",
            "{what}: {}",
            ran.stdout
        );
        let report = w.report(1);
        assert!(report.contains("case 1: case-0001\n"), "{what}: {report}");
        assert!(report.contains("case 2: case-0002\n"), "{what}: {report}");
        assert_eq!(
            ran.stdout.lines().last(),
            Some("case build: the private report is build-1.txt in the out directory"),
            "{what}"
        );
    }
}

/// The plan's edge case: the case was built and its record written, but
/// its layer could not be released: exit 1, the close's line says so and
/// so does the count, and the log has the error.
#[test]
fn failed_close_is_exit_1() {
    let clean = World::new(&[CART]);
    clean.run();
    let at = clean
        .f
        .calls
        .borrow()
        .iter()
        .position(|c| *c == "replica.release")
        .expect("a release")
        + 1;
    let w = World::new(&[CART]);
    w.f.at.set(at);
    let ran = w.run();
    let lines = untimed(&ran.stdout);
    assert!(lines.contains(&String::from("case build: case 1 of 1: close: failed")));
    assert!(lines.contains(&String::from("case build: case 1 of 1: build: built")));
    assert!(lines.contains(&String::from("case build: left behind: 1")));
    assert_eq!(ran.code, EXIT_FAILED);
    assert!(
        ran.log
            .events()
            .contains(&String::from("run.cleanup_failed"))
    );
    // The case is built: the next run has nothing to do.
    assert_eq!(w.run().code, EXIT_OK);
}

/// The plan's edge case: a case changed since its build is stale, and a
/// case whose branches are there but whose record is not is already
/// pushed; the rest of the set is built.
#[test]
fn stale_and_already_pushed_cases_end_themselves() {
    let w = World::new(&[CART, BASKET]);
    assert_eq!(w.run_on(&[CART.id()], w.out.path()).code, EXIT_OK);
    assert!(
        w.cases
            .inner
            .update(CART.id, |c| c.oracle.extend_from_slice(b"// later\n"))
    );
    let ran = w.run();
    let lines = untimed(&ran.stdout);
    assert_eq!(lines[0], "case build: case 1 of 2: build: stale (author)");
    assert_eq!(lines[1..9], built_lines(2, 2));
    assert_eq!(ran.code, EXIT_FAILED);
    // A write of the record that failed: the branches are there.
    let w = World::new(&[CART]);
    let clean = World::new(&[CART]);
    clean.run();
    let calls = clean.f.calls.borrow().clone();
    let at = calls.iter().position(|c| *c == "cases.write_built");
    w.f.at.set(at.expect("a write") + 1);
    assert_eq!(w.run().code, EXIT_FAILED);
    let ran = w.run();
    assert!(
        ran.stdout
            .contains("case 1 of 1: build: already pushed (operator)"),
        "{}",
        ran.stdout
    );
    assert_eq!(ran.code, EXIT_FAILED);
}

/// The plan's edge case: two cases in one repository, each with branches
/// of its own name.
#[test]
fn cases_may_share_a_repository() {
    let shared = Subject {
        repo: CART.repo,
        upstream: CART.upstream,
        ..BASKET
    };
    let w = World::new(&[CART, shared]);
    let ran = w.run();
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    assert_eq!(*w.judged.borrow(), [CART.repo, CART.repo]);
}

/// A refused repository ends its case before any fetch: no git adapter is
/// opened for it; the others are built.
#[test]
fn a_refused_repository_is_never_fetched() {
    let mut w = World::new(&[CART, BASKET]);
    w.refuses = Some((CART.repo, CaseRepoRule::Rule(RepoRule::ThisRepository)));
    let ran = w.run();
    let lines = untimed(&ran.stdout);
    assert_eq!(
        lines[..2],
        [
            "case build: case 1 of 2: repository: failed",
            "case build: case 1 of 2: build: case repository this repository's git directory (operator)",
        ]
    );
    assert_eq!(lines[2..10], built_lines(2, 2));
    assert_eq!(ran.code, EXIT_FAILED);
    assert_eq!(w.gits.opened.get(), 1, "an adapter for the refused case");
    let report = w.report(1);
    assert!(
        report.starts_with(
            "case 1: case-0001\n\
             case 1: case repository this repository's git directory (operator)\n"
        ),
        "{report}"
    );
}

/// A git adapter that will not open ends its case, not the command; why,
/// which may name the work directory, is in the log and the report only.
#[test]
fn a_git_adapter_that_does_not_open_ends_its_case() {
    let w = World::new(&[CART, BASKET]);
    // `cases.read`, then `gits.open`.
    w.f.at.set(2);
    let ran = w.run();
    assert_eq!(w.f.calls.borrow()[1], "gits.open");
    let lines = untimed(&ran.stdout);
    assert_eq!(
        lines[1],
        "case build: case 1 of 2: build: git adapter not opened (host)"
    );
    assert_eq!(lines[2..10], built_lines(2, 2));
    assert!(ran.log.events().contains(&String::from("case.git_failed")));
    assert!(w.report(1).contains("case 1: detail: injected\n"));
}

/// The failure's own text is in the private report, on its one line.
#[test]
fn a_failures_text_is_in_the_report_alone() {
    let clean = World::new(&[CART]);
    clean.run();
    let calls = clean.f.calls.borrow().clone();
    let at = calls.iter().position(|c| *c == "replica.prepare");
    let w = World::new(&[CART]);
    w.f.at.set(at.expect("a prepare") + 1);
    let ran = w.run();
    assert!(!ran.stdout.contains(INJECTED), "{}", ran.stdout);
    let report = w.report(1);
    assert_eq!(report.lines().count(), 3, "{report}");
    let detail = report.lines().last().expect("a detail");
    assert!(detail.starts_with("case 1: detail: prepare: "), "{detail}");
    assert!(detail.contains(INJECTED), "{detail}");
}

/// A report that cannot be stored: exit 1, the log says so, and no line
/// names a report.
#[test]
fn a_report_that_is_not_stored_is_exit_1() {
    let w = World::new(&[CART]);
    let ran = w.run_on(&[CART.id()], &w.out.path().join("gone"));
    assert_eq!(ran.code, EXIT_FAILED);
    assert!(!ran.stdout.contains("private report"), "{}", ran.stdout);
    assert!(ran.stdout.contains("cases 1: built: 1\n"));
    assert!(
        ran.log
            .events()
            .contains(&String::from("case.report_failed"))
    );
}

/// A case store that gives another case from its second read on.
struct Rewrites {
    first: MemoryCases,
    later: MemoryCases,
    reads: Cell<usize>,
}

impl Cases for Rewrites {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        self.first.ids()
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        self.reads.set(self.reads.get() + 1);
        if self.reads.get() == 1 {
            self.first.read(id)
        } else {
            self.later.read(id)
        }
    }

    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        self.first.write_built(id, stamp, built)
    }

    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &boneli_domain::Probe,
    ) -> Result<(), CasesError> {
        self.first.write_probe(id, stamp, probe)
    }
}

/// The repository rule and `BuildCase` judge one read of the case (ADR-100,
/// D11): a case rewritten after the rule read it is not what the build
/// reads, and a read that failed is the build's end, never a second read
/// that might pass unjudged.
#[test]
fn repository_rule_and_build_read_the_case_once() {
    let moved = Subject {
        repo: FLEET.repo,
        ..CART
    };
    let set = |subject: Option<&Subject>| {
        let cases = MemoryCases::new();
        if let Some(subject) = subject {
            cases.put(CART.id, subject.case());
        }
        cases
    };
    let judged = RefCell::new(Vec::new());
    let rule = |url: &RepoUrl| -> Result<PathBuf, CaseRepoRule> {
        judged.borrow_mut().push(String::from(url.as_str()));
        Ok(PathBuf::from("/resolved"))
    };
    let rewritten = Rewrites {
        first: set(Some(&CART)),
        later: set(Some(&moved)),
        reads: Cell::new(0),
    };
    let (verdict, store) = check_case(&rewritten, &CART.id(), &rule);
    assert_eq!(verdict, Some(Ok(PathBuf::from("/resolved"))));
    let read = store.read(&CART.id()).expect("the case");
    assert_eq!(read.source.repo.as_str(), CART.repo);
    assert_eq!(rewritten.reads.get(), 1);
    assert_eq!(*judged.borrow(), [CART.repo]);

    // Gone when the build would read it again: the build has its case, and
    // ends at its fetch, for this git has no commit.
    let world = World::new(&[]);
    let removed = Rewrites {
        first: set(Some(&CART)),
        later: set(None),
        reads: Cell::new(0),
    };
    let (_, store) = check_case(&removed, &CART.id(), &rule);
    let build = |store: &ReadOnce<'_>| {
        let (log, _) = Lines::log();
        let clock = StepClock::new(0, 1);
        let ports = RigPorts {
            replica: &*world.replica,
            sessions: &world.sessions,
            evidence: &world.evidence,
            clock: &clock,
            log: &log,
        };
        let rigs = CliCaseRigs::new(ports, &*world.gits.git, &world.gits.verifiers, &NoAgent);
        store.build(&*world.gits.git, &rigs, &clock)
    };
    let built = build(&store);
    assert!(
        matches!(&built, Err(e) if !matches!(e, BuildCaseError::Cases(_))),
        "the build read the case again: {built:?}"
    );
    assert_eq!(removed.reads.get(), 1);

    // A read that failed ends the build with that failure, though the case
    // reads by the time the build would read it again.
    let appeared = Rewrites {
        first: set(None),
        later: set(Some(&CART)),
        reads: Cell::new(0),
    };
    let asked = judged.borrow().len();
    let (verdict, store) = check_case(&appeared, &CART.id(), &rule);
    assert_eq!(verdict, None, "no rule runs on a failed read");
    assert_eq!(judged.borrow().len(), asked);
    let built = build(&store);
    assert!(matches!(built, Err(BuildCaseError::Cases(_))), "{built:?}");
    assert_eq!(appeared.reads.get(), 1);
}
