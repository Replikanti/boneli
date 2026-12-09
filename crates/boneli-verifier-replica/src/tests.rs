//! The verifier's unit tests (ADR-065, D3 to D6), over `MemoryGit` behind
//! a recording wrapper and a test double of the `Replica` port that serves
//! scripted reports by the workspace each pod was opened with.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use boneli_app::contract::{SilentFailure, verifier as suite};
use boneli_app::{
    BranchName, Broker, CaseOutcome, CheckoutId, CommitInfo, ExitStatus, Git, GitError, Phase,
    PreparedId, Refusals, RelativePath, Replica, ReplicaConfig, ReplicaError, ReplicaPodId,
    RepoUrl, RunData, SandboxId, Selection, SuiteRun, TestCase, TestReport, TreePath, Verifier,
    WorkspaceBytes,
};
use boneli_domain::gate::reproduction_gate;
use boneli_domain::{
    BaseLink, Change, Citation, CitationStatus, CommitSha, Entry, EntryKind, GateOutcome, Patch,
    RunId, TestStatus, UnreadablePath,
};
use boneli_memory::{GitCommit, MemoryGit, Tree, pack_diff, pack_tree};

use crate::outcome::{file_status, file_status_against};
use crate::{ReplicaVerifier, VerifierConfig};

const BASE: &str = "0123456789abcdef0123456789abcdef01234567";
const OTHER: &str = "89abcdef0123456789abcdef0123456789abcdef";
const REPO: &str = "memory://repo";
/// Bytes every reproduction test of these tests holds, so a test can show
/// that no failure detail repeats the agent's bytes.
const MARK: &str = "AGENT-BYTES";

fn sha(text: &str) -> CommitSha {
    CommitSha::parse(text).expect("fixed SHA")
}

fn rel(path: &str) -> RelativePath {
    RelativePath::parse(path).expect("fixed path")
}

fn tree_path(path: &str) -> TreePath {
    TreePath::parse(path.as_bytes()).expect("fixed path")
}

fn tree(files: &[(&str, &[u8])]) -> Tree {
    files
        .iter()
        .map(|(path, content)| (tree_path(path), content.to_vec()))
        .collect()
}

/// The base tree most tests use.
fn base_files() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("lib/sum.js", b"module.exports = (a, b) => a + b + 1;\n"),
        ("setup/vitest.ts", b"export {};\n"),
        ("test/unit.test.js", b"test('top level', () => {});\n"),
    ]
}

/// A diff that adds one file.
fn add(path: &str, content: &[u8]) -> Vec<u8> {
    pack_diff(&[(tree_path(path), Some(content.to_vec()))])
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------- Git ---

/// Scripted faults of [`TestGit`].
#[derive(Default)]
struct GitFaults {
    fetch: Option<GitError>,
    apply: Option<GitError>,
    snapshot: Option<GitError>,
    read: Option<GitError>,
    /// What `patch_between` answers instead of the trees' patch: the
    /// symlinks, executables, gitlinks and base links `MemoryGit` cannot
    /// hold.
    patch: Option<Result<Result<Patch, UnreadablePath>, GitError>>,
}

/// `MemoryGit` that records every call and can fail or answer otherwise.
struct TestGit {
    inner: MemoryGit,
    faults: GitFaults,
    calls: Mutex<Vec<String>>,
}

impl TestGit {
    fn new(files: &[(&str, &[u8])]) -> TestGit {
        TestGit {
            inner: MemoryGit::new(vec![GitCommit {
                repo: RepoUrl::new(String::from(REPO)),
                sha: sha(BASE),
                files: tree(files),
            }]),
            faults: GitFaults::default(),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, call: String) {
        lock(&self.calls).push(call);
    }

    fn calls(&self) -> Vec<String> {
        lock(&self.calls).clone()
    }
}

impl Git for TestGit {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        self.record(String::from("fetch_base"));
        match &self.faults.fetch {
            Some(e) => Err(e.clone()),
            None => self.inner.fetch_base(repo, base),
        }
    }

    fn read(
        &self,
        checkout: &CheckoutId,
        path: &RelativePath,
    ) -> Result<Option<Vec<u8>>, GitError> {
        self.record(format!("read {}", path.as_str()));
        match &self.faults.read {
            Some(e) => Err(e.clone()),
            None => self.inner.read(checkout, path),
        }
    }

    fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
        self.record(format!("snapshot {}", checkout.as_str()));
        match &self.faults.snapshot {
            Some(e) => Err(e.clone()),
            None => self.inner.snapshot(checkout),
        }
    }

    fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        self.record(String::from("diff"));
        self.inner.diff(checkout, workspace)
    }

    fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        self.record(format!("apply {}", checkout.as_str()));
        match &self.faults.apply {
            Some(e) => Err(e.clone()),
            None => self.inner.apply(checkout, diff),
        }
    }

    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        self.record(format!(
            "patch_between {} {}",
            base.as_str(),
            after.as_str()
        ));
        match &self.faults.patch {
            Some(answer) => answer.clone(),
            None => self.inner.patch_between(base, after),
        }
    }

    fn push(
        &self,
        _checkout: &CheckoutId,
        _branch: &BranchName,
        _commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        self.record(String::from("push"));
        Err(GitError::Failed {
            detail: String::from("the verifier never pushes"),
        })
    }
}

// ------------------------------------------------------------ Replica ---

/// One call the verifier made on [`TreeReplica`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    RunnerPaths(PreparedId),
    Open {
        prepared: PreparedId,
        phase: Phase,
        brokers: usize,
        workspace: Vec<u8>,
    },
    Test {
        pod: ReplicaPodId,
        run: String,
        selection: Selection,
    },
    Close(ReplicaPodId),
}

/// A `Replica` that serves scripted reports keyed by the workspace bytes
/// a pod was opened with, and records every call.
struct TreeReplica {
    runner_paths: Result<Vec<RelativePath>, ReplicaError>,
    /// Reports by workspace; `fallback` serves any other workspace.
    reports: BTreeMap<Vec<u8>, Result<TestReport, ReplicaError>>,
    fallback: Option<Result<TestReport, ReplicaError>>,
    open_fault: Option<ReplicaError>,
    close_fault: Option<ReplicaError>,
    calls: Mutex<Vec<Call>>,
    pods: Mutex<BTreeMap<ReplicaPodId, Vec<u8>>>,
}

impl TreeReplica {
    fn new(runner_paths: &[&str]) -> TreeReplica {
        TreeReplica {
            runner_paths: Ok(runner_paths.iter().map(|p| rel(p)).collect()),
            reports: BTreeMap::new(),
            fallback: None,
            open_fault: None,
            close_fault: None,
            calls: Mutex::new(Vec::new()),
            pods: Mutex::new(BTreeMap::new()),
        }
    }

    fn serving(mut self, report: Result<TestReport, ReplicaError>) -> TreeReplica {
        self.fallback = Some(report);
        self
    }

    fn calls(&self) -> Vec<Call> {
        lock(&self.calls).clone()
    }

    fn opens(&self) -> usize {
        self.calls()
            .iter()
            .filter(|c| matches!(c, Call::Open { .. }))
            .count()
    }

    fn record(&self, call: Call) {
        lock(&self.calls).push(call);
    }
}

fn unused(what: &str) -> ReplicaError {
    ReplicaError::Failed {
        detail: format!("{what} is not part of the verifier's flow"),
    }
}

impl Replica for TreeReplica {
    fn check(&self, _config: &ReplicaConfig) -> Result<(), ReplicaError> {
        Err(unused("check"))
    }

    fn egress(&self, _config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        Err(unused("egress"))
    }

    fn prepare(
        &self,
        _config: &ReplicaConfig,
        _workspace: &WorkspaceBytes,
        _egress: Option<Broker>,
    ) -> Result<PreparedId, ReplicaError> {
        Err(unused("prepare"))
    }

    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.record(Call::RunnerPaths(prepared.clone()));
        self.runner_paths.clone()
    }

    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        self.record(Call::Open {
            prepared: prepared.clone(),
            phase,
            brokers: brokers.len(),
            workspace: workspace.as_bytes().to_vec(),
        });
        if let Some(e) = &self.open_fault {
            return Err(e.clone());
        }
        let mut pods = lock(&self.pods);
        let pod = ReplicaPodId::new(format!("pod-{}", pods.len() + 1));
        pods.insert(pod.clone(), workspace.as_bytes().to_vec());
        Ok(pod)
    }

    fn run_data(&self, _pod: &ReplicaPodId, _run: &RunId) -> Result<RunData, ReplicaError> {
        Err(unused("run_data"))
    }

    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        self.record(Call::Test {
            pod: pod.clone(),
            run: String::from(run.as_str()),
            selection: selection.clone(),
        });
        let workspace = lock(&self.pods)
            .get(pod)
            .cloned()
            .ok_or(ReplicaError::UnknownPod)?;
        match self.reports.get(&workspace).or(self.fallback.as_ref()) {
            Some(answer) => answer.clone(),
            None => Err(ReplicaError::Failed {
                detail: String::from("no report scripted for this workspace"),
            }),
        }
    }

    fn sandbox(&self, _pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        Err(unused("sandbox"))
    }

    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        self.record(Call::Close(pod.clone()));
        lock(&self.pods).remove(pod);
        match &self.close_fault {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    fn release(&self, _prepared: &PreparedId) -> Result<(), ReplicaError> {
        Err(unused("release"))
    }
}

// ------------------------------------------------------------ Reports ---

fn case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
    TestCase {
        file: String::from(file),
        name: String::from(name),
        outcome,
    }
}

/// One suite's report of a file, `green` as `verdict::file` computes it.
fn report(status: ExitStatus, cases: Vec<TestCase>) -> TestReport {
    let green = status == ExitStatus::Code(0)
        && !cases.is_empty()
        && cases.iter().all(|c| c.outcome == CaseOutcome::Passed);
    TestReport {
        runs: vec![SuiteRun {
            suite: String::from("unit"),
            status,
            cases,
            refusals: Refusals::none(),
        }],
        green,
    }
}

const REPRO: &str = "test/repro.test.js";

/// The reproduction file's report: one passing and one failing case.
fn reproduced() -> TestReport {
    report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Failed),
        ],
    )
}

// ------------------------------------------------------------ Builder ---

fn verifier(git: TestGit, replica: TreeReplica) -> ReplicaVerifier<TestGit, TreeReplica> {
    ReplicaVerifier::new(
        Arc::new(git),
        Arc::new(replica),
        VerifierConfig {
            repo: RepoUrl::new(String::from(REPO)),
            prepared: PreparedId::new(String::from("prepared-1")),
        },
    )
}

fn repro_test() -> Vec<u8> {
    add(
        REPRO,
        format!("test('x', () => {{ /* {MARK} */ }});\n").as_bytes(),
    )
}

fn citation(path: &str, line: u32, quote: &str) -> Citation {
    Citation {
        path: String::from(path),
        line,
        sha: sha(BASE),
        quote: String::from(quote),
    }
}

fn statuses(files: &[(&str, &[u8])], citations: &[Citation]) -> Vec<CitationStatus> {
    let v = verifier(TestGit::new(files), TreeReplica::new(&[]));
    v.verify_citations(&sha(BASE), citations)
        .expect("the citations are checked")
}

use CitationStatus::{Mismatch, Unverifiable, Verified};

// ---------------------------------------------------------- Citations ---

#[test]
fn citation_line_bounds() {
    let files: &[(&str, &[u8])] = &[
        ("empty", b""),
        ("a", b"a"),
        ("a-nl", b"a\n"),
        ("a-b", b"a\nb"),
        ("nl", b"\n"),
    ];
    // (path, line count, the last line's text)
    let expected: &[(&str, u32, &str)] = &[
        ("empty", 0, ""),
        ("a", 1, "a"),
        ("a-nl", 1, "a"),
        ("a-b", 2, "b"),
        ("nl", 1, ""),
    ];
    for (path, lines, last) in expected {
        let mut asked = Vec::new();
        if *lines > 0 {
            // The last line exists: its text verifies, other text does not.
            let quote = if last.is_empty() { "x" } else { last };
            asked.push((
                citation(path, *lines, quote),
                if last.is_empty() { Mismatch } else { Verified },
            ));
        }
        asked.push((citation(path, lines + 1, "a"), Unverifiable));
        asked.push((citation(path, u32::MAX, "a"), Unverifiable));
        let (citations, want): (Vec<_>, Vec<_>) = asked.into_iter().unzip();
        assert_eq!(statuses(files, &citations), want, "{path}");
    }
    // A quote of k lines at line n needs n + k - 1 <= L; at u32::MAX with
    // two lines it cannot overflow.
    assert_eq!(
        statuses(files, &[citation("a-b", u32::MAX, "a\nb")]),
        vec![Unverifiable]
    );
}

#[test]
fn citation_crlf_and_edges() {
    let files: &[(&str, &[u8])] = &[("src/a.js", b"  let x = 1;\r\n\tfoo()\r\nbar baz\n")];
    let cases = [
        (citation("src/a.js", 1, "let x = 1;"), Verified),
        (citation("src/a.js", 1, " \tlet x = 1;  "), Verified),
        (citation("src/a.js", 1, "let x = 1;\nfoo()"), Verified),
        (citation("src/a.js", 1, "let x = 1;\r\nfoo()\r\n"), Verified),
        (citation("src/a.js", 1, "\u{a0}let x = 1;"), Mismatch),
        (citation("src/a.js", 1, "let x = 1;\u{3000}"), Mismatch),
        (citation("src/a.js", 3, "bar\tbaz"), Mismatch),
        (citation("src/a.js", 3, "bar  baz"), Mismatch),
        (citation("src/a.js", 3, "bar baz"), Verified),
    ];
    let (citations, want): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
    assert_eq!(statuses(files, &citations), want);
}

#[test]
fn citation_multiline() {
    let files: &[(&str, &[u8])] = &[("f", b"a\nb\nc\n"), ("g", b"x\n\ny\n")];
    let cases = [
        (citation("f", 1, "a\nb"), Verified),
        (citation("f", 2, "b\nc\nd"), Mismatch),
        (citation("f", 3, "c\n"), Verified),
        // `c` plus a blank fourth line, which `f` does not have.
        (citation("f", 3, "c\n\n"), Mismatch),
        (citation("g", 1, "x\n\n"), Verified),
        (citation("g", 1, "x\n\ny"), Verified),
        (citation("g", 1, "x\ny"), Mismatch),
    ];
    let (citations, want): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
    assert_eq!(statuses(files, &citations), want);
}

#[test]
fn citation_lookalikes_mismatch() {
    let files: &[(&str, &[u8])] = &[("f", b"let a = 1;\n")];
    let cases = [
        (citation("f", 1, "let a = 1;"), Verified),
        (citation("f", 1, "let \u{430} = 1;"), Mismatch),
        (citation("f", 1, "let a\u{200b} = 1;"), Mismatch),
        (
            citation("f", 1, "\u{ff4c}\u{ff45}\u{ff54} a = 1;"),
            Mismatch,
        ),
        (citation("f", 1, "LET A = 1;"), Mismatch),
    ];
    let (citations, want): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
    assert_eq!(statuses(files, &citations), want);
}

/// `Git::read` gives `None` for every path that is no regular file of the
/// tree: absent, a directory, and (in the real adapter, an `ls-tree` mode
/// check) a symlink, a gitlink and a path through a linked directory, none
/// of which `MemoryGit` can hold, so they are absent here too.
#[test]
fn citation_non_files_unverifiable() {
    let files: &[(&str, &[u8])] = &[("src/a.js", b"let a = 1;\n")];
    let cases = [
        citation("src/absent.js", 1, "let a = 1;"),
        citation("src", 1, "let a = 1;"),
        citation("link/a.js", 1, "let a = 1;"),
        citation("src/a.js/x", 1, "let a = 1;"),
    ];
    assert_eq!(statuses(files, &cases), vec![Unverifiable; 4]);
}

#[test]
fn citation_path_forms_unverifiable() {
    let files: &[(&str, &[u8])] = &[("src/a.js", b"let a = 1;\n")];
    let git = TestGit::new(files);
    let v = verifier(git, TreeReplica::new(&[]));
    let literal = [
        "~/x",
        "file:x",
        "\u{2024}\u{2024}/x",
        "SRC/a.js",
        "src/A.js",
    ];
    let refused = [
        "/src/a.js",
        "../src/a.js",
        "src\\a.js",
        "src//a.js",
        "./src/a.js",
        "",
    ];
    let citations: Vec<Citation> = literal
        .iter()
        .chain(refused.iter())
        .map(|p| citation(p, 1, "let a = 1;"))
        .collect();
    let got = v.verify_citations(&sha(BASE), &citations).expect("checked");
    assert_eq!(got, vec![Unverifiable; citations.len()]);
    // A path the citation rule refuses is never read.
    let reads: Vec<String> = v
        .git
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("read "))
        .collect();
    let want: Vec<String> = literal.iter().map(|p| format!("read {p}")).collect();
    assert_eq!(reads, want);
}

#[test]
fn citation_off_base_unverifiable() {
    let files: &[(&str, &[u8])] = &[("f", b"let a = 1;\n")];
    let mut off_base = citation("f", 1, "let a = 1;");
    off_base.sha = sha(OTHER);
    let cases = [
        off_base,
        citation("f", 0, "let a = 1;"),
        // A blank quote: the domain refuses it before it asks; the adapter
        // does not rely on that, and a blank quote matches any blank line.
        citation("f", 1, " \t"),
        citation("f", 1, "\u{200b}"),
        citation("f", 1, "let a = 1;"),
    ];
    assert_eq!(
        statuses(files, &cases),
        vec![
            Unverifiable,
            Unverifiable,
            Unverifiable,
            Unverifiable,
            Verified
        ]
    );
}

#[test]
fn citations_empty_give_no_status() {
    assert_eq!(statuses(&base_files(), &[]), Vec::new());
}

#[test]
fn citation_reads_each_path_once() {
    let files: &[(&str, &[u8])] = &[("a", b"x\ny\n"), ("b", b"z\n")];
    let v = verifier(TestGit::new(files), TreeReplica::new(&[]));
    let citations = [
        citation("b", 1, "z"),
        citation("a", 1, "x"),
        citation("b", 1, "z"),
        citation("a", 2, "nope"),
        citation("absent", 1, "q"),
        citation("absent", 2, "q"),
    ];
    let got = v.verify_citations(&sha(BASE), &citations).expect("checked");
    assert_eq!(
        got,
        vec![
            Verified,
            Verified,
            Verified,
            Mismatch,
            Unverifiable,
            Unverifiable
        ]
    );
    assert_eq!(
        v.git.calls(),
        vec!["fetch_base", "read b", "read a", "read absent"]
    );
}

#[test]
fn citation_fetch_failure_names_status() {
    for (fault, needle) in [
        (
            GitError::Failed {
                detail: String::from("exit status 3"),
            },
            "exit status 3",
        ),
        (GitError::UnknownCommit, "no such commit"),
    ] {
        let mut git = TestGit::new(&base_files());
        git.faults.fetch = Some(fault);
        let v = verifier(git, TreeReplica::new(&[]));
        let failure = v
            .verify_citations(&sha(BASE), &[citation("lib/sum.js", 1, "x")])
            .expect_err("no base, no statuses");
        assert!(failure.detail().contains(needle), "{}", failure.detail());
        assert!(failure.detail().starts_with("fetch_base: "));
        assert_eq!(failure.cost_micro_usd(), 0);
    }
    // A read that fails is a failure too, never a status.
    let mut git = TestGit::new(&base_files());
    git.faults.read = Some(GitError::Failed {
        detail: String::from("exit status 128"),
    });
    let v = verifier(git, TreeReplica::new(&[]));
    let failure = v
        .verify_citations(&sha(BASE), &[citation("lib/sum.js", 1, "x")])
        .expect_err("read failed");
    assert!(
        failure.detail().contains("exit status 128"),
        "{}",
        failure.detail()
    );
}

#[test]
fn citation_hostile_values_do_not_panic() {
    let files: &[(&str, &[u8])] = &[
        ("bin", b"\xff\xfe\x00x\n"),
        ("cr", b"a\rb\rc"),
        ("long", b"x"),
    ];
    let cases = [
        (citation("bin", 1, "x"), Mismatch),
        (citation("cr", 1, "a\rb\rc"), Verified),
        (citation("cr", 2, "b"), Unverifiable),
        (
            citation("long", u32::MAX, &"q\n".repeat(1000)),
            Unverifiable,
        ),
        (citation("long", 1, &"x\n".repeat(1000)), Mismatch),
    ];
    let (citations, want): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
    assert_eq!(statuses(files, &citations), want);
}

#[test]
fn verifier_passes_the_contract() {
    let answering = || {
        let files: Vec<(&str, &[u8])> = vec![
            ("src/a.rs", b"let x = 1;\n"),
            ("src/b.rs", b"\nlet x = 1;\n"),
        ];
        suite::Answering {
            adapter: verifier(TestGit::new(&files), TreeReplica::new(&[])),
            base: sha(BASE),
            citations: suite::sample(&sha(BASE)),
        }
    };
    let silent = || {
        let mut git = TestGit::new(&base_files());
        git.faults.fetch = Some(GitError::Failed {
            detail: String::from("exit status 3"),
        });
        SilentFailure {
            adapter: verifier(git, TreeReplica::new(&[])),
            status: String::from("exit status 3"),
        }
    };
    suite::run(answering, silent).expect("the Verifier contract holds");
}

// ------------------------------------------------ Reproduction shape ---

fn file_entry(kind: EntryKind, data: &[u8]) -> Entry {
    Entry {
        kind,
        data: data.to_vec(),
    }
}

fn change(path: &str, before: Option<Entry>, after: Option<Entry>) -> Change {
    Change {
        path: String::from(path),
        before,
        after,
    }
}

fn patch(changes: Vec<Change>, base_links: Vec<BaseLink>) -> Result<Patch, UnreadablePath> {
    Ok(Patch {
        changes,
        base_links,
    })
}

/// Runs the reproduction gate with `patch_between` answering `answer`;
/// the replica serves `reproduced()`.
fn shaped(answer: Result<Patch, UnreadablePath>) -> (Result<TestStatus, String>, usize) {
    let mut git = TestGit::new(&base_files());
    git.faults.patch = Some(Ok(answer));
    let v = verifier(git, TreeReplica::new(&[]).serving(Ok(reproduced())));
    let got = v
        .check_reproduction(&sha(BASE), &repro_test())
        .map_err(|f| String::from(f.detail()));
    (got, v.replica.opens())
}

#[test]
fn reproduction_shape_table() {
    let added = |kind| change(REPRO, None, Some(file_entry(kind, MARK.as_bytes())));
    let old = || Some(file_entry(EntryKind::File, b"old"));
    let rows: Vec<(&str, Result<Patch, UnreadablePath>, &str)> = vec![
        ("no change", patch(vec![], vec![]), "0 changes"),
        (
            "two files",
            patch(
                vec![
                    added(EntryKind::File),
                    change(
                        "test/two.test.js",
                        None,
                        Some(file_entry(EntryKind::File, b"x")),
                    ),
                ],
                vec![],
            ),
            "2 changes",
        ),
        (
            "modified",
            patch(
                vec![change(
                    REPRO,
                    old(),
                    Some(file_entry(EntryKind::File, MARK.as_bytes())),
                )],
                vec![],
            ),
            "existing path",
        ),
        (
            "deleted",
            patch(vec![change(REPRO, old(), None)], vec![]),
            "existing path",
        ),
        (
            "symlink",
            patch(vec![added(EntryKind::Symlink)], vec![]),
            "Symlink",
        ),
        (
            "executable",
            patch(vec![added(EntryKind::Executable)], vec![]),
            "Executable",
        ),
        (
            "gitlink",
            patch(vec![added(EntryKind::Gitlink)], vec![]),
            "Gitlink",
        ),
        (
            "not UTF-8",
            Err(UnreadablePath::Change { index: 0 }),
            "not UTF-8",
        ),
        (
            "uncitable path",
            patch(
                vec![change(
                    "test/a\\b.test.js",
                    None,
                    Some(file_entry(EntryKind::File, b"x")),
                )],
                vec![],
            ),
            "citation rule",
        ),
    ];
    for (what, answer, needle) in rows {
        let (got, opens) = shaped(answer);
        let detail = got.expect_err(what);
        assert!(detail.contains("reproduction test"), "{what}: {detail}");
        assert!(detail.contains(needle), "{what}: {detail}");
        assert!(!detail.contains(MARK), "{what}: {detail}");
        assert!(!detail.contains("a\\b"), "{what}: {detail}");
        assert_eq!(opens, 0, "{what}: no pod before the shape holds");
    }
    // Exactly one added regular file runs.
    let (got, opens) = shaped(patch(vec![added(EntryKind::File)], vec![]));
    assert_eq!(got, Ok(TestStatus::FailedOnAssertion));
    assert_eq!(opens, 1);
}

#[test]
fn reproduction_diff_that_does_not_apply_fails() {
    let v = verifier(
        TestGit::new(&base_files()),
        TreeReplica::new(&[]).serving(Ok(reproduced())),
    );
    // Removes a file the base does not have.
    let diff = pack_diff(&[(tree_path("absent.js"), None)]);
    let failure = v
        .check_reproduction(&sha(BASE), &diff)
        .expect_err("does not apply");
    assert!(
        failure.detail().starts_with("apply: "),
        "{}",
        failure.detail()
    );
    assert_eq!(v.replica.opens(), 0);
    let failure = v
        .check_reproduction(&sha(BASE), b"\x00\x00\x00")
        .expect_err("not a diff");
    assert!(
        failure.detail().starts_with("apply: "),
        "{}",
        failure.detail()
    );
}

// ------------------------------------------------------- Runner paths ---

fn with_runner_paths(
    runner: &[&str],
    answer: Option<Result<Patch, UnreadablePath>>,
    test: &[u8],
) -> (Result<TestStatus, String>, usize) {
    let mut git = TestGit::new(&base_files());
    git.faults.patch = answer.map(Ok);
    let v = verifier(git, TreeReplica::new(runner).serving(Ok(reproduced())));
    let got = v
        .check_reproduction(&sha(BASE), test)
        .map_err(|f| String::from(f.detail()));
    (got, v.replica.opens())
}

#[test]
fn reproduction_runner_path_table() {
    // `vitest.config.ts` is absent on the base, as in Cal.diy: a new file
    // there would replace the configuration. `setup/vitest.ts` exists, so
    // a test at it changes a file and the shape rule refuses it first.
    let runner = [
        "setup/vitest.ts",
        "node_modules/vitest/vitest.mjs",
        "vitest.config.ts",
    ];
    let (got, _) = with_runner_paths(&runner, None, &add("setup/vitest.ts", MARK.as_bytes()));
    let detail = got.expect_err("an existing runner path");
    assert!(detail.contains("existing path"), "{detail}");
    for (path, refused) in [
        ("vitest.config.ts", true),
        ("vitest.config.ts/x.test.ts", true),
        ("setup/vitest.ts/x.test.js", true),
        ("setup", true),
        ("node_modules/vitest/vitest.mjs", true),
        ("node_modules/x.test.js", false),
        ("node_modules/vitest/vitest.mjs.test.js", false),
        ("Setup/vitest.ts", false),
        ("setup/vitest.ts ", false),
        ("setup/v\u{456}test.ts", false),
        ("setup/other.test.ts", false),
        ("setupx/vitest.ts", false),
    ] {
        let (got, opens) = with_runner_paths(&runner, None, &add(path, MARK.as_bytes()));
        if refused {
            let detail = got.expect_err(path);
            assert!(detail.contains("runner path"), "{path}: {detail}");
            assert!(!detail.contains(MARK), "{path}: {detail}");
            assert_eq!(opens, 0, "{path}");
        } else {
            assert_eq!(got, Ok(TestStatus::FailedOnAssertion), "{path}");
            assert_eq!(opens, 1, "{path}");
        }
    }
    // A base link at, above or beneath a runner path refuses the run,
    // whatever the diff changes.
    let one_file = || change(REPRO, None, Some(file_entry(EntryKind::File, b"x")));
    for (link, refused) in [
        ("setup", true),
        ("setup/vitest.ts", true),
        ("node_modules/vitest/vitest.mjs/x", true),
        ("node_modules", true),
        ("lib/link.js", false),
        ("setup2", false),
    ] {
        let links = vec![BaseLink {
            path: String::from(link),
            target: b"elsewhere".to_vec(),
        }];
        let (got, opens) =
            with_runner_paths(&runner, Some(patch(vec![one_file()], links)), &repro_test());
        if refused {
            let detail = got.expect_err(link);
            assert!(
                detail.contains("list the link's target"),
                "{link}: {detail}"
            );
            assert_eq!(opens, 0, "{link}");
        } else {
            assert_eq!(got, Ok(TestStatus::FailedOnAssertion), "{link}");
        }
    }
}

/// babel-plugin-macros loads its configuration and every `*macro` import
/// in the runner's process (ADR-065, D2), so such names are refused by
/// name in every diff, on every replica.
#[test]
fn reproduction_macro_names_table() {
    for (path, refused) in [
        ("src/.babel-plugin-macrosrc", true),
        (".babel-plugin-macrosrc.json", true),
        ("a/b/.babel-plugin-macrosrc.yaml", true),
        ("a/.babel-plugin-macrosrc.yml", true),
        ("a/.babel-plugin-macrosrc.js", true),
        ("a/babel-plugin-macros.config.js", true),
        ("packages/x/package.json", true),
        ("src/foo.macro.ts", true),
        ("src/foo.macro.js", true),
        ("src/foo.macro.cjs", true),
        ("src/macro.js", true),
        ("src/macro", true),
        ("src/lingui-macro.ts", true),
        ("src/macro/index.ts", true),
        ("src/x.macro/index.js", true),
        ("src/foo.macro.test.ts", true),
        ("src/Macro.ts", false),
        ("src/macros.ts", false),
        ("src/macrology.test.ts", false),
        ("src/.babel-plugin-macrosrc.toml", false),
        ("src/package.json5", false),
        ("test/repro.test.js", false),
    ] {
        let (got, opens) = with_runner_paths(&[], None, &add(path, MARK.as_bytes()));
        if refused {
            let detail = got.expect_err(path);
            assert!(detail.contains("babel-plugin-macros"), "{path}: {detail}");
            assert!(!detail.contains(MARK), "{path}: {detail}");
            assert_eq!(opens, 0, "{path}");
        } else {
            assert_eq!(got, Ok(TestStatus::FailedOnAssertion), "{path}");
        }
    }
    // A base link under such a name points the runner at a file the name
    // rule never sees.
    for (link, refused) in [
        ("src/foo.macro.js", true),
        ("src/macro", true),
        ("a/.babel-plugin-macrosrc.js", true),
        ("src/foo.js", false),
    ] {
        let links = vec![BaseLink {
            path: String::from(link),
            target: b"real.js".to_vec(),
        }];
        let one = change(REPRO, None, Some(file_entry(EntryKind::File, b"x")));
        let (got, _) = with_runner_paths(&[], Some(patch(vec![one], links)), &repro_test());
        assert_eq!(got.is_err(), refused, "{link}: {got:?}");
    }
}

#[test]
fn reproduction_replica_errors_are_job_failures() {
    let errors = || {
        vec![
            ReplicaError::Config {
                detail: String::from("cfg"),
            },
            ReplicaError::Prepare {
                detail: String::from("prep"),
            },
            ReplicaError::Unhealthy {
                service: String::from("db"),
                detail: String::from("tries"),
            },
            ReplicaError::Setup {
                detail: String::from("step"),
            },
            ReplicaError::Data {
                detail: String::from("copies"),
            },
            ReplicaError::NoReport {
                detail: String::from("disagree"),
            },
            ReplicaError::Selection {
                detail: String::from("no suite takes the file"),
            },
            ReplicaError::UnknownPrepared,
            ReplicaError::UnknownPod,
            ReplicaError::Failed {
                detail: String::from("boom"),
            },
        ]
    };
    for error in errors() {
        let text = error.to_string();
        // At `runner_paths`.
        let mut replica = TreeReplica::new(&[]).serving(Ok(reproduced()));
        replica.runner_paths = Err(error.clone());
        let v = verifier(TestGit::new(&base_files()), replica);
        let failure = v
            .check_reproduction(&sha(BASE), &repro_test())
            .expect_err(&text);
        assert_eq!(failure.detail(), format!("runner_paths: {text}"));
        assert_eq!(v.replica.opens(), 0);
        // At `open`: no pod, nothing to close.
        let mut replica = TreeReplica::new(&[]).serving(Ok(reproduced()));
        replica.open_fault = Some(error.clone());
        let v = verifier(TestGit::new(&base_files()), replica);
        let failure = v
            .check_reproduction(&sha(BASE), &repro_test())
            .expect_err(&text);
        assert_eq!(failure.detail(), format!("open: {text}"));
        assert!(
            !v.replica
                .calls()
                .iter()
                .any(|c| matches!(c, Call::Close(_)))
        );
        // At `test`: the pod is closed all the same.
        let v = verifier(
            TestGit::new(&base_files()),
            TreeReplica::new(&[]).serving(Err(error.clone())),
        );
        let failure = v
            .check_reproduction(&sha(BASE), &repro_test())
            .expect_err(&text);
        assert_eq!(failure.detail(), format!("test: {text}"));
        assert!(matches!(v.replica.calls().last(), Some(Call::Close(_))));
    }
    // Git steps after the fetch fail as their step.
    for step in ["apply", "snapshot"] {
        let mut git = TestGit::new(&base_files());
        let fault = Some(GitError::Failed {
            detail: String::from("exit status 128"),
        });
        match step {
            "apply" => git.faults.apply = fault,
            _ => git.faults.snapshot = fault,
        }
        let v = verifier(git, TreeReplica::new(&[]).serving(Ok(reproduced())));
        let failure = v
            .check_reproduction(&sha(BASE), &repro_test())
            .expect_err(step);
        assert!(
            failure.detail().starts_with(&format!("{step}: ")),
            "{}",
            failure.detail()
        );
        assert!(failure.detail().contains("exit status 128"));
        assert_eq!(v.replica.opens(), 0);
    }
    let mut git = TestGit::new(&base_files());
    git.faults.patch = Some(Err(GitError::UnknownCheckout));
    let v = verifier(git, TreeReplica::new(&[]).serving(Ok(reproduced())));
    let failure = v
        .check_reproduction(&sha(BASE), &repro_test())
        .expect_err("patch");
    assert_eq!(failure.detail(), "patch_between: unknown checkout");
}

// ------------------------------------------------------------ Outcome ---

#[test]
fn reproduction_outcome_table() {
    use CaseOutcome::{Errored, Failed, Passed, Skipped};
    use ExitStatus::{Code, Signal, TimedOut};
    let file = rel(REPRO);
    let c = |name: &str, outcome| case(REPRO, name, outcome);
    let rows: Vec<(&str, TestReport, TestStatus)> = vec![
        (
            "1 timed out",
            report(TimedOut, vec![c("a", Failed)]),
            TestStatus::TimedOut,
        ),
        (
            "2 signal",
            report(Signal(9), vec![c("a", Passed)]),
            TestStatus::Errored,
        ),
        (
            "3 two runs",
            TestReport {
                runs: vec![reproduced().runs[0].clone(), reproduced().runs[0].clone()],
                green: false,
            },
            TestStatus::Unknown,
        ),
        (
            "3 no run",
            TestReport {
                runs: vec![],
                green: false,
            },
            TestStatus::Unknown,
        ),
        ("3 no case", report(Code(1), vec![]), TestStatus::Unknown),
        (
            "4 errored",
            report(Code(1), vec![c("a", Failed), c("b", Errored)]),
            TestStatus::Errored,
        ),
        (
            "5 skipped",
            report(Code(1), vec![c("a", Failed), c("b", Skipped)]),
            TestStatus::Unknown,
        ),
        (
            "6 vitest load failure",
            report(Code(1), vec![c(REPRO, Failed)]),
            TestStatus::FailedToBuild,
        ),
        (
            "6 node load failure",
            report(Code(1), vec![case("", REPRO, Failed)]),
            TestStatus::FailedToBuild,
        ),
        (
            "6 node, absolute",
            report(
                Code(1),
                vec![case("", "/workspace/test/repro.test.js", Failed)],
            ),
            TestStatus::FailedToBuild,
        ),
        (
            "6 node, from a subdirectory",
            report(Code(1), vec![case("", "../test/repro.test.js", Failed)]),
            TestStatus::FailedToBuild,
        ),
        (
            "6 node, relative to a package",
            report(Code(1), vec![case("", "repro.test.js", Failed)]),
            TestStatus::FailedToBuild,
        ),
        (
            "6 late failure after a pass",
            report(Code(1), vec![c("a", Passed), case("", REPRO, Failed)]),
            TestStatus::FailedToBuild,
        ),
        (
            "6 a passed file-named case is no test",
            report(Code(0), vec![c(REPRO, Passed)]),
            TestStatus::Unknown,
        ),
        (
            "7 failed, exit 0",
            report(Code(0), vec![c("a", Failed)]),
            TestStatus::Unknown,
        ),
        ("8 failed", reproduced(), TestStatus::FailedOnAssertion),
        (
            "8 one failing, two passing",
            report(
                Code(1),
                vec![c("a", Passed), c("b", Failed), c("c", Passed)],
            ),
            TestStatus::FailedOnAssertion,
        ),
        (
            "8 failed, another code",
            report(Code(2), vec![c("a", Failed)]),
            TestStatus::FailedOnAssertion,
        ),
        (
            "9 passed",
            report(Code(0), vec![c("a", Passed), c("b", Passed)]),
            TestStatus::Passed,
        ),
        (
            "9 passed but not green",
            TestReport {
                green: false,
                ..report(Code(0), vec![c("a", Passed)])
            },
            TestStatus::Unknown,
        ),
        (
            "10 passed, exit 1",
            report(Code(1), vec![c("a", Passed)]),
            TestStatus::Errored,
        ),
    ];
    for (what, report, want) in rows {
        assert_eq!(file_status(&report, &file), want, "{what}");
    }
    // Through the gate: a scripted report reaches the domain as mapped.
    for (scripted, want) in [
        (reproduced(), TestStatus::FailedOnAssertion),
        (
            report(Code(1), vec![c(REPRO, Failed)]),
            TestStatus::FailedToBuild,
        ),
    ] {
        let v = verifier(
            TestGit::new(&base_files()),
            TreeReplica::new(&[]).serving(Ok(scripted)),
        );
        assert_eq!(v.check_reproduction(&sha(BASE), &repro_test()), Ok(want));
    }
}

/// ADR-065 D1: a run of the file on base plus a fix counts as passed only
/// when every case the run on base reported is passed as often. The pair
/// is the review's: the second test exits the process after an `await`,
/// so only the first is reported, passed, with exit 0.
#[test]
fn outcome_against_base_run() {
    use CaseOutcome::{Failed, Passed};
    use ExitStatus::Code;
    let file = rel(REPRO);
    let node = |name: &str, outcome| case("", name, outcome);
    let base = report(
        Code(1),
        vec![
            node("passes", Passed),
            node("repro", Failed),
            node("repro", Failed),
        ],
    );
    let vanished = report(Code(0), vec![node("passes", Passed)]);
    assert_eq!(
        file_status(&vanished, &file),
        TestStatus::Passed,
        "alone it is green"
    );
    assert_eq!(
        file_status_against(&vanished, &base, &file),
        TestStatus::Unknown
    );
    let once = report(Code(0), vec![node("passes", Passed), node("repro", Passed)]);
    assert_eq!(
        file_status_against(&once, &base, &file),
        TestStatus::Unknown
    );
    let fixed = report(
        Code(0),
        vec![
            node("passes", Passed),
            node("repro", Passed),
            node("repro", Passed),
        ],
    );
    assert_eq!(
        file_status_against(&fixed, &base, &file),
        TestStatus::Passed
    );
    // A new passing case beside them changes nothing.
    let more = report(
        Code(0),
        vec![
            node("passes", Passed),
            node("repro", Passed),
            node("repro", Passed),
            node("new", Passed),
        ],
    );
    assert_eq!(file_status_against(&more, &base, &file), TestStatus::Passed);
    // What is no pass on its own stays as it is.
    let failing = report(Code(1), vec![node("passes", Passed), node("repro", Failed)]);
    assert_eq!(
        file_status_against(&failing, &base, &file),
        TestStatus::FailedOnAssertion
    );
    // A case moved to another suite does not stand in for the one that
    // vanished.
    let mut moved = fixed.clone();
    moved.runs[0].suite = String::from("integration");
    assert_eq!(
        file_status_against(&moved, &base, &file),
        TestStatus::Unknown
    );
}

/// The gate side of the same shape: a reproduction file whose second test
/// vanished is green on its own, so it is no reproduction, and the
/// domain's gate fails it.
#[test]
fn reproduction_vanished_case_is_no_reproduction() {
    let vanished = report(
        ExitStatus::Code(0),
        vec![case("", "passes first", CaseOutcome::Passed)],
    );
    let v = verifier(
        TestGit::new(&base_files()),
        TreeReplica::new(&[]).serving(Ok(vanished)),
    );
    let status = v
        .check_reproduction(&sha(BASE), &repro_test())
        .expect("observed");
    assert_eq!(status, TestStatus::Passed);
    assert!(matches!(reproduction_gate(status), GateOutcome::Fail(_)));
    assert_eq!(
        reproduction_gate(TestStatus::FailedOnAssertion),
        GateOutcome::Pass
    );
}

// --------------------------------------------------------------- Pods ---

#[test]
fn reproduction_pod_is_verify_without_brokers() {
    let v = verifier(
        TestGit::new(&base_files()),
        TreeReplica::new(&["setup/vitest.ts"]).serving(Ok(reproduced())),
    );
    let test = repro_test();
    assert_eq!(
        v.check_reproduction(&sha(BASE), &test),
        Ok(TestStatus::FailedOnAssertion)
    );
    let mut files = tree(&base_files());
    files.insert(
        tree_path(REPRO),
        format!("test('x', () => {{ /* {MARK} */ }});\n").into_bytes(),
    );
    let prepared = PreparedId::new(String::from("prepared-1"));
    let pod = ReplicaPodId::new(String::from("pod-1"));
    assert_eq!(
        v.replica.calls(),
        vec![
            Call::RunnerPaths(prepared.clone()),
            Call::Open {
                prepared,
                phase: Phase::Verify,
                brokers: 0,
                workspace: pack_tree(&files),
            },
            Call::Test {
                pod: pod.clone(),
                run: String::from("verify-file"),
                selection: Selection::File { file: rel(REPRO) },
            },
            Call::Close(pod),
        ]
    );
    // The Git side, in order: the base, the test on it, the patch between
    // them and the snapshot of the tree with the test, nothing else.
    assert_eq!(
        v.git.calls(),
        vec![
            "fetch_base",
            "apply checkout-1",
            "patch_between checkout-1 checkout-2",
            "snapshot checkout-2",
        ]
    );
    // Every call fetches again: a second call trusts nothing of the first.
    assert_eq!(
        v.check_reproduction(&sha(BASE), &test),
        Ok(TestStatus::FailedOnAssertion)
    );
    assert_eq!(v.git.calls()[4], "fetch_base");
    assert_eq!(v.replica.opens(), 2);
}

#[test]
fn reproduction_pod_closed_on_every_path() {
    let close_fault = || {
        Some(ReplicaError::Failed {
            detail: String::from("destroy failed"),
        })
    };
    // The test fails: the pod is closed, the failure is the test's.
    let v = verifier(
        TestGit::new(&base_files()),
        TreeReplica::new(&[]).serving(Err(ReplicaError::NoReport {
            detail: String::from("disagree"),
        })),
    );
    let failure = v
        .check_reproduction(&sha(BASE), &repro_test())
        .expect_err("test");
    assert!(
        failure.detail().starts_with("test: "),
        "{}",
        failure.detail()
    );
    assert!(matches!(v.replica.calls().last(), Some(Call::Close(_))));
    // The close fails after an observation: the observation is discarded.
    let mut replica = TreeReplica::new(&[]).serving(Ok(reproduced()));
    replica.close_fault = close_fault();
    let v = verifier(TestGit::new(&base_files()), replica);
    let failure = v
        .check_reproduction(&sha(BASE), &repro_test())
        .expect_err("no observation past a failed close");
    assert!(
        failure.detail().starts_with("close: "),
        "{}",
        failure.detail()
    );
    assert!(failure.detail().contains("destroy failed"));
    assert!(
        failure.detail().contains("FailedOnAssertion"),
        "{}",
        failure.detail()
    );
    // Both fail: both are reported.
    let mut replica = TreeReplica::new(&[]).serving(Err(ReplicaError::Data {
        detail: String::from("copy bound"),
    }));
    replica.close_fault = close_fault();
    let v = verifier(TestGit::new(&base_files()), replica);
    let failure = v
        .check_reproduction(&sha(BASE), &repro_test())
        .expect_err("both");
    assert!(
        failure.detail().starts_with("test: "),
        "{}",
        failure.detail()
    );
    assert!(failure.detail().contains("copy bound"));
    assert!(failure.detail().contains("close: "));
    assert!(failure.detail().contains("destroy failed"));
    let closes = v
        .replica
        .calls()
        .iter()
        .filter(|c| matches!(c, Call::Close(_)))
        .count();
    assert_eq!(closes, 1);
}

#[test]
fn fix_gate_fails_closed_until_part_three() {
    let v = verifier(
        TestGit::new(&base_files()),
        TreeReplica::new(&[]).serving(Ok(reproduced())),
    );
    let failure = v
        .verify_fix(&sha(BASE), &repro_test(), &repro_test())
        .expect_err("no fix passes");
    assert!(
        failure.detail().contains("not implemented"),
        "{}",
        failure.detail()
    );
    assert_eq!(v.replica.opens(), 0);
    assert_eq!(v.git.calls(), vec!["fetch_base"]);
}
