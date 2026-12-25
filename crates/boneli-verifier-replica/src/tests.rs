//! The verifier's unit tests (ADR-065, D3 to D7), over `MemoryGit` behind
//! a recording wrapper and a test double of the `Replica` port that serves
//! scripted reports by the workspace each pod was opened with, and by
//! workspace and selection in order, so two runs of one file can differ.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};

use boneli_app::check_probe::{
    MAX_IMPORTER_READS, MAX_PLACE_BYTES, Manifest, PER_FIX_PLACES, place_order, plant_only,
    planted_padded, planted_with,
};
use boneli_app::contract::{SilentFailure, verifier as suite};
use boneli_app::{
    AddedLink, Adoption, AgentPolicy, BranchName, Broker, CaseFailure, CaseOutcome, CheckCommand,
    CheckoutId, CodeCheck, CodeCheckOutcome, CodeCheckRun, CommitInfo, ExcludedFiles, ExitStatus,
    FailureKind, FaultOrigin, GateInputs, Git, GitError, Ids, Limits, NamedFiles, Phase, PodLimits,
    PrepareReport, PreparedId, ProbeFile, ProbedChecks, Refusals, RelativePath, Replica,
    ReplicaConfig, ReplicaError, ReplicaPodId, RepoUrl, RunData, SandboxId, Selection, SkippedKind,
    SkippedNode, SuiteInfo, SuiteRun, TestCase, TestReport, TreePath, Verifier, WorkspaceBytes,
    WorkspaceExport,
};
use boneli_domain::gate::{fix_gate, reproduction_gate, root_cause_gate};
use boneli_domain::patch::{MAX_TARGET, base_link_violations, patch_policy};
use boneli_domain::{
    BaseLink, Change, CheckStatus, Citation, CitationStatus, CodeCheckFailure, CodeCheckStatus,
    CommitSha, Entry, EntryKind, FixCheck, FixChecks, ForbiddenClass, GateFailure, GateOutcome,
    Misses, NotConfiguredReason, Patch, PatchLimits, PatchVerdict, PatchViolation,
    ProtectedEverywhere, RunId, Sample, SwitchBasis, TestDisabling, TestStatus, UnknownCause,
    UnreadablePath,
};
use boneli_memory::{GitCommit, MemoryGit, Tree, pack_diff, pack_tree, unpack_tree};

use crate::outcome::{
    Ended, FixRuns, JEST_SNAPSHOT_NOT_WRITTEN, Later, SYSTEM_ERROR_CODES, SYSTEM_ERROR_PHRASES,
    agree, failure_ended, file_status, file_status_against, fix_status, later_status, passes_alike,
    reproduces_alike,
};
use crate::previously_green::{Side, clean, previously_green};
use crate::{
    BaseCheck, BaseProblem, CaseCounts, MAX_NAMED_VIOLATIONS, ReplicaVerifier, VerifierConfig,
};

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
    /// The error `read` answers for this path alone (#382: a lockfile).
    read_at: Option<(RelativePath, GitError)>,
    /// What `read` answers for this path instead of its bytes.
    read_bytes: Option<(RelativePath, Vec<u8>)>,
    files: Option<GitError>,
    /// What `patch_between` answers instead of the trees' patch: the
    /// symlinks, executables, gitlinks and base links `MemoryGit` cannot
    /// hold.
    patch: Option<Result<Result<Patch, UnreadablePath>, GitError>>,
    /// The same, only for the patch to the checkout with this id
    /// (`checkout-2` is the test's tree, `checkout-3` the fix's).
    patch_to: BTreeMap<String, Result<Result<Patch, UnreadablePath>, GitError>>,
    /// Paths `files` lists as links of every tree beside `MemoryGit`'s
    /// files (review run 1 of PR #367: a base link the configuration
    /// resolves through).
    others: Vec<TreePath>,
    /// The `n`-th call of any method, counted from 1, fails with a
    /// `Failed` error of the detail `injected` (#16 part 4: a port fault at
    /// each call before the first pod).
    fail_call: Option<usize>,
    /// What `with_files` answers instead of its checkout (ADR-108, D3).
    with_files: Option<GitError>,
    /// `snapshot` and `files` faults of the checkout with this id only.
    snapshot_of: BTreeMap<String, GitError>,
    files_of: BTreeMap<String, GitError>,
    /// The symlinks every open of a pod added, as `(path, target)`:
    /// `MemoryGit` holds none (ADR-121).
    links: Vec<(&'static str, &'static [u8])>,
    /// The same, only for the `n`-th open, counted from 1.
    links_of: BTreeMap<usize, Vec<(&'static str, &'static [u8])>>,
    /// `push` goes to `MemoryGit`: `BuildCase`'s own pushes in the tests
    /// of #403 (the verifier never pushes).
    pushes: bool,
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

    /// The injected fault of [`GitFaults::fail_call`], once the call is
    /// recorded.
    fn injected(&self) -> Option<GitError> {
        (self.faults.fail_call == Some(lock(&self.calls).len())).then(|| GitError::Failed {
            detail: String::from("injected"),
        })
    }

    fn calls(&self) -> Vec<String> {
        lock(&self.calls).clone()
    }
}

impl Git for TestGit {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        self.record(String::from("fetch_base"));
        if let Some(e) = self.injected() {
            return Err(e);
        }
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
        if let Some(e) = self.injected() {
            return Err(e);
        }
        if let Some((at, e)) = &self.faults.read_at
            && at == path
        {
            return Err(e.clone());
        }
        match (&self.faults.read, &self.faults.read_bytes) {
            (Some(e), _) => Err(e.clone()),
            (None, Some((at, bytes))) if at == path => Ok(Some(bytes.clone())),
            (None, _) => self.inner.read(checkout, path),
        }
    }

    fn files(&self, checkout: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
        self.record(format!("files {}", checkout.as_str()));
        if let Some(e) = self.injected() {
            return Err(e);
        }
        match self
            .faults
            .files
            .as_ref()
            .or(self.faults.files_of.get(checkout.as_str()))
        {
            Some(e) => Err(e.clone()),
            None => self.inner.files(checkout).map(|mut tree| {
                tree.others.extend(self.faults.others.iter().cloned());
                tree.others.sort();
                tree.links.extend(self.faults.others.iter().cloned());
                tree.links.sort();
                tree
            }),
        }
    }

    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        let paths: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
        self.record(format!(
            "with_files {} {}",
            checkout.as_str(),
            paths.join(",")
        ));
        if let Some(e) = self.injected() {
            return Err(e);
        }
        match &self.faults.with_files {
            Some(e) => Err(e.clone()),
            None => self.inner.with_files(checkout, files),
        }
    }

    fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
        self.record(format!("snapshot {}", checkout.as_str()));
        if let Some(e) = self.injected() {
            return Err(e);
        }
        match self
            .faults
            .snapshot
            .as_ref()
            .or(self.faults.snapshot_of.get(checkout.as_str()))
        {
            Some(e) => Err(e.clone()),
            None => self.inner.snapshot(checkout),
        }
    }

    fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        self.record(String::from("diff"));
        if let Some(e) = self.injected() {
            return Err(e);
        }
        self.inner.diff(checkout, workspace)
    }

    fn changes_between(
        &self,
        from: &[u8],
        to: &[u8],
    ) -> Result<boneli_app::WorkspaceChanges, GitError> {
        self.record(String::from("changes_between"));
        if let Some(e) = self.injected() {
            return Err(e);
        }
        let mut changes = self.inner.changes_between(from, to)?;
        let nth = lock(&self.calls)
            .iter()
            .filter(|c| *c == "changes_between")
            .count();
        let links = self.faults.links_of.get(&nth).unwrap_or(&self.faults.links);
        for (path, target) in links {
            changes.added.push(tree_path(path));
            changes.added_links.push(AddedLink {
                path: tree_path(path),
                target: target.to_vec(),
            });
        }
        changes.added.sort();
        changes.added_links.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(changes)
    }

    fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        self.record(format!("apply {}", checkout.as_str()));
        if let Some(e) = self.injected() {
            return Err(e);
        }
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
        if let Some(e) = self.injected() {
            return Err(e);
        }
        match (self.faults.patch_to.get(after.as_str()), &self.faults.patch) {
            (Some(answer), _) | (None, Some(answer)) => answer.clone(),
            (None, None) => self.inner.patch_between(base, after),
        }
    }

    fn push(
        &self,
        checkout: &CheckoutId,
        branch: &BranchName,
        commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        self.record(String::from("push"));
        if let Some(e) = self.injected() {
            return Err(e);
        }
        if self.faults.pushes {
            return self.inner.push(checkout, branch, commit);
        }
        Err(GitError::Failed {
            detail: String::from("the verifier never pushes"),
        })
    }
}

// ------------------------------------------------------------ Replica ---

/// One call the verifier made on [`TreeReplica`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    /// `gate_inputs`: the rule values from the configuration (#403).
    GateInputs,
    RunnerPaths(PreparedId),
    ExcludedFiles(PreparedId),
    CodeChecks(PreparedId),
    CheckCommands(PreparedId),
    /// A pod of the per-fix probe (ADR-084): the workspace it started
    /// from and the files written around its check runs.
    Probe {
        workspace: Vec<u8>,
        files: Vec<ProbeFile>,
    },
    /// A check `open_checked` ran in the pod it opened.
    Checked {
        pod: ReplicaPodId,
        check: CodeCheck,
    },
    Open {
        prepared: PreparedId,
        phase: Phase,
        brokers: usize,
        workspace: Vec<u8>,
    },
    OpenChecked {
        prepared: PreparedId,
        workspace: Vec<u8>,
    },
    Test {
        pod: ReplicaPodId,
        run: String,
        selection: Selection,
    },
    /// The read-back of the pod's workspace (ADR-079, D1).
    Export(ReplicaPodId),
    Close(ReplicaPodId),
}

/// What an open writes into the pod's workspace: paths with their new
/// content, `None` to remove one.
type Writes = Vec<(TreePath, Option<Vec<u8>>)>;

/// Reports scripted for one workspace and one selection, served in order;
/// the last one is served again once the others are used.
type Queue = (
    Vec<u8>,
    Selection,
    VecDeque<Result<TestReport, ReplicaError>>,
);

/// The model of the code checks the per-fix probe runs (ADR-084): which
/// paths each check reads, files whose presence switches a check off for
/// some paths, findings one file causes in another, and what setup
/// changes. A check's run in a probe pod is `Findings` when it reads a
/// file that holds its plant ([`boneli_app::holds_plant`]) or a scripted
/// finding, and that no switch hides from it; else `Clean`.
#[derive(Clone, Default)]
struct ProbeModel {
    /// The checks that run after setup.
    after_setup: Vec<CodeCheck>,
    /// The path prefixes a check reads; a check not listed reads every
    /// path.
    reads: Vec<(CodeCheck, Vec<&'static str>)>,
    /// While the file `.0` is in the workspace, the check `.1` does not
    /// read the paths under the prefixes `.2`: a configuration the
    /// check's `config_paths` do not list.
    switches: Vec<(&'static str, CodeCheck, Vec<&'static str>)>,
    /// While the file `.0` holds the text `.1`, the check `.2` reports a
    /// finding at `.3` when it reads `.3`.
    findings: Vec<(&'static str, &'static str, CodeCheck, &'static str)>,
    /// Setup changes the file `.1` in a probe pod that starts from the
    /// workspace `.0`.
    setup_changes: Vec<(Vec<u8>, &'static str)>,
    /// What the n-th probe call, counted from 1, gives instead.
    answers: BTreeMap<usize, Result<ProbedChecks, ReplicaError>>,
    /// The run of a check the n-th probe call, counted from 1, gives
    /// instead of the model's.
    runs: Vec<(usize, CodeCheckRun)>,
    /// A check's file size limit: it does not read a file of this many
    /// bytes or more, as Biome's `files.maxSize` (2.3.10 measured).
    size_limits: Vec<(CodeCheck, usize)>,
    /// What the n-th probe call, counted from 1, names instead of the
    /// model's names (ADR-091, D2).
    named: BTreeMap<usize, Vec<NamedFiles>>,
    /// Checks whose output names no file, as a tool that prints no path.
    silent: Vec<CodeCheck>,
}

impl ProbeModel {
    fn too_large(&self, check: CodeCheck, content: &[u8]) -> bool {
        self.size_limits
            .iter()
            .any(|(c, limit)| *c == check && content.len() >= *limit)
    }

    fn reads(&self, check: CodeCheck, path: &str) -> bool {
        self.reads
            .iter()
            .find(|(c, _)| *c == check)
            .is_none_or(|(_, prefixes)| prefixes.iter().any(|p| path.starts_with(p)))
    }

    fn hidden(&self, tree: &Tree, check: CodeCheck, path: &str) -> bool {
        self.switches.iter().any(|(switch, c, prefixes)| {
            *c == check
                && tree.contains_key(&tree_path(switch))
                && prefixes.iter().any(|p| path.starts_with(p))
        })
    }

    /// Whether `check` reports a finding in the file at `path` of `tree`:
    /// it reads the path, the file is under its size limit, no switch hides
    /// it, and it holds the check's plant or a scripted finding there.
    fn finds(&self, tree: &Tree, check: CodeCheck, path: &str) -> bool {
        let holds = |path: &str, text: &str| {
            tree.get(&tree_path(path))
                .is_some_and(|c| c.windows(text.len()).any(|w| w == text.as_bytes()))
        };
        tree.get(&tree_path(path)).is_some_and(|content| {
            self.reads(check, path)
                && !self.too_large(check, content)
                && !self.hidden(tree, check, path)
                && (boneli_app::holds_plant(content, check)
                    || self.findings.iter().any(|(holder, text, c, at)| {
                        *c == check && *at == path && holds(holder, text)
                    }))
        })
    }

    /// The model's outcome of `check` on `tree`.
    fn outcome(&self, tree: &Tree, check: CodeCheck) -> CodeCheckOutcome {
        let found = tree.keys().any(|path| {
            std::str::from_utf8(path.as_bytes()).is_ok_and(|p| self.finds(tree, check, p))
        });
        if found {
            CodeCheckOutcome::Findings
        } else {
            CodeCheckOutcome::Clean
        }
    }
}

/// A `Replica` that serves scripted reports keyed by the workspace bytes
/// a pod was opened with, and records every call.
struct TreeReplica {
    runner_paths: Result<Vec<RelativePath>, ReplicaError>,
    excluded: Result<Vec<ExcludedFiles>, ReplicaError>,
    /// What `code_checks` lists (ADR-075).
    checks: Result<Vec<CodeCheck>, ReplicaError>,
    /// Check runs by workspace and check; a declared check with none
    /// scripted runs clean, an undeclared one is `Selection`.
    check_runs: Vec<(Vec<u8>, CodeCheck, Result<CodeCheckRun, ReplicaError>)>,
    /// What `open_checked` gives instead of a run of each declared check.
    runs_override: Option<Vec<CodeCheckRun>>,
    /// What `check_commands` gives instead of the declared checks' commands.
    commands_override: Option<Result<Vec<CheckCommand>, ReplicaError>>,
    /// The model `probe_checks` runs (ADR-084).
    probe: ProbeModel,
    /// Reports by workspace and selection, in order; the latest script of a
    /// key comes first.
    queued: Mutex<Vec<Queue>>,
    /// Reports by workspace; `fallback` serves any other workspace.
    reports: BTreeMap<Vec<u8>, Result<TestReport, ReplicaError>>,
    fallback: Option<Result<TestReport, ReplicaError>>,
    open_fault: Option<ReplicaError>,
    /// An open fault of the n-th open only, counted from 1.
    open_fault_at: Option<(usize, ReplicaError)>,
    close_fault: Option<ReplicaError>,
    /// A close fault of the pod with this id only.
    close_fault_of: BTreeMap<String, ReplicaError>,
    /// What the n-th open, counted from 1, writes into its pod's workspace
    /// after the workspace is placed, as the setup and data steps may: B
    /// is 1, T 2, F 3, T2 4 and F2 5.
    open_writes: BTreeMap<usize, Writes>,
    /// What the n-th open, counted from 1, leaves that the export skips:
    /// the listing `export_with_skipped` gives with its workspace, in tree
    /// order (ADR-089).
    skipping: BTreeMap<usize, Vec<SkippedNode>>,
    /// What `export_with_skipped` gives instead of the pod's workspace.
    export_override: Option<Result<Vec<u8>, ReplicaError>>,
    /// The bound of live copies per pod: a run past it is `Data`, as the
    /// pod adapter answers (ADR-058, D8).
    max_copies: Option<usize>,
    calls: Mutex<Vec<Call>>,
    pods: Mutex<BTreeMap<ReplicaPodId, Vec<u8>>>,
    /// Which open gave a pod, counted from 1.
    nth: Mutex<BTreeMap<ReplicaPodId, usize>>,
    /// The runs that took a copy, per pod.
    copies: Mutex<BTreeMap<ReplicaPodId, BTreeSet<String>>>,
    opened: Mutex<usize>,
}

impl TreeReplica {
    fn new(runner_paths: &[&str]) -> TreeReplica {
        TreeReplica {
            runner_paths: Ok(runner_paths.iter().map(|p| rel(p)).collect()),
            excluded: Ok(Vec::new()),
            checks: Ok(Vec::new()),
            check_runs: Vec::new(),
            runs_override: None,
            commands_override: None,
            probe: ProbeModel {
                after_setup: vec![CodeCheck::Typecheck],
                ..ProbeModel::default()
            },
            queued: Mutex::new(Vec::new()),
            reports: BTreeMap::new(),
            fallback: None,
            open_fault: None,
            open_fault_at: None,
            close_fault: None,
            close_fault_of: BTreeMap::new(),
            open_writes: BTreeMap::new(),
            skipping: BTreeMap::new(),
            export_override: None,
            max_copies: None,
            calls: Mutex::new(Vec::new()),
            pods: Mutex::new(BTreeMap::new()),
            nth: Mutex::new(BTreeMap::new()),
            copies: Mutex::new(BTreeMap::new()),
            opened: Mutex::new(0),
        }
    }

    /// Serves `answers` in order to the pods opened from `workspace` for
    /// `selection`; a later script of the same key wins.
    fn on(
        self,
        workspace: &[u8],
        selection: Selection,
        answers: Vec<Result<TestReport, ReplicaError>>,
    ) -> TreeReplica {
        lock(&self.queued).insert(0, (workspace.to_vec(), selection, answers.into()));
        self
    }

    /// Declares `checks`, in this order.
    fn checking(mut self, checks: &[CodeCheck]) -> TreeReplica {
        self.checks = Ok(checks.to_vec());
        self
    }

    /// A new pod of `workspace`, or the open fault.
    fn open_pod(&self, workspace: &WorkspaceBytes) -> Result<ReplicaPodId, ReplicaError> {
        if let Some(e) = &self.open_fault {
            return Err(e.clone());
        }
        if let Some((n, e)) = &self.open_fault_at
            && self.opens() == *n
        {
            return Err(e.clone());
        }
        let mut opened = lock(&self.opened);
        *opened += 1;
        let pod = ReplicaPodId::new(format!("pod-{opened}"));
        lock(&self.pods).insert(pod.clone(), workspace.as_bytes().to_vec());
        lock(&self.copies).insert(pod.clone(), BTreeSet::new());
        lock(&self.nth).insert(pod.clone(), self.opens());
        Ok(pod)
    }

    /// The n-th open, counted from 1, sets each of `writes` (`None`
    /// removes the path).
    fn writing(mut self, nth: usize, writes: &[(&str, Option<&[u8]>)]) -> TreeReplica {
        self.open_writes.entry(nth).or_default().extend(
            writes
                .iter()
                .map(|(p, c)| (tree_path(p), c.map(<[u8]>::to_vec))),
        );
        self
    }

    /// The workspace the pod was opened with, with what its open wrote.
    fn workspace_of(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        let opened = lock(&self.pods)
            .get(pod)
            .cloned()
            .ok_or(ReplicaError::UnknownPod)?;
        let writes = lock(&self.nth)
            .get(pod)
            .and_then(|n| self.open_writes.get(n));
        let Some(writes) = writes else {
            return Ok(opened);
        };
        let mut tree = unpack_tree(&opened).expect("a packed tree");
        for (path, content) in writes {
            match content {
                Some(content) => tree.insert(path.clone(), content.clone()),
                None => tree.remove(path),
            };
        }
        Ok(pack_tree(&tree))
    }

    /// The n-th open, counted from 1, leaves `nodes`, which the export
    /// skips and its listing names.
    fn skipping(mut self, nth: usize, nodes: &[(&str, SkippedKind)]) -> TreeReplica {
        let listed = self.skipping.entry(nth).or_default();
        listed.extend(nodes.iter().map(|(p, kind)| SkippedNode {
            path: tree_path(p),
            kind: *kind,
        }));
        listed.sort_by(SkippedNode::tree_cmp);
        self
    }

    /// The scripted answer of `check` on `workspace`, clean without one.
    fn scripted_check(
        &self,
        workspace: &[u8],
        check: CodeCheck,
    ) -> Result<CodeCheckRun, ReplicaError> {
        self.check_runs
            .iter()
            .find(|(w, c, _)| *w == workspace && *c == check)
            .map_or_else(
                || Ok(check_run(check, CodeCheckOutcome::Clean)),
                |(_, _, answer)| answer.clone(),
            )
    }

    /// Answers `check` in the pods opened from `workspace` with `answer`;
    /// an earlier script of the same key wins.
    fn check_on(
        mut self,
        workspace: &[u8],
        check: CodeCheck,
        answer: Result<CodeCheckRun, ReplicaError>,
    ) -> TreeReplica {
        self.check_runs.push((workspace.to_vec(), check, answer));
        self
    }

    fn excluding(mut self, lists: &[(&str, &[&str])]) -> TreeReplica {
        self.excluded = Ok(lists
            .iter()
            .map(|(suite, files)| ExcludedFiles {
                suite: String::from(*suite),
                files: files.iter().map(|f| rel(f)).collect(),
            })
            .collect());
        self
    }

    /// The runs that took a copy in each pod, in pod order.
    fn copies(&self) -> Vec<usize> {
        lock(&self.copies).values().map(BTreeSet::len).collect()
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
            .filter(|c| matches!(c, Call::Open { .. } | Call::OpenChecked { .. }))
            .count()
    }

    fn record(&self, call: Call) {
        lock(&self.calls).push(call);
    }
}

fn unused(what: &str) -> ReplicaError {
    ReplicaError::Failed {
        detail: format!("{what} is not part of the verifier's flow"),
        origin: boneli_app::FaultOrigin::Host,
        timed_out: false,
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
    ) -> PrepareReport {
        PrepareReport {
            exemptions: Vec::new(),
            result: Err(unused("prepare")),
        }
    }

    /// Unused by the verifier: a policy that admits no configuration an
    /// agent wrote (no image, no egress, every maximum 0).
    fn agent_policy(&self) -> AgentPolicy {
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

    /// The same three lists the prepared layer's calls give (#403): this
    /// double holds one configuration.
    fn gate_inputs(&self, _config: &ReplicaConfig) -> Result<GateInputs, ReplicaError> {
        self.record(Call::GateInputs);
        Ok(GateInputs {
            runner_paths: self.runner_paths.clone()?,
            code_checks: self.checks.clone()?,
            excluded_files: self.excluded.clone()?,
        })
    }

    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.record(Call::RunnerPaths(prepared.clone()));
        self.runner_paths.clone()
    }

    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        self.record(Call::ExcludedFiles(prepared.clone()));
        self.excluded.clone()
    }

    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        self.record(Call::CodeChecks(prepared.clone()));
        self.checks.clone()
    }

    /// The declared checks, each with whether it runs after setup, from
    /// the probe's model; or the override.
    fn check_commands(&self, prepared: &PreparedId) -> Result<Vec<CheckCommand>, ReplicaError> {
        self.record(Call::CheckCommands(prepared.clone()));
        if let Some(answer) = &self.commands_override {
            return answer.clone();
        }
        Ok(self
            .checks
            .clone()?
            .into_iter()
            .map(|check| CheckCommand {
                check,
                after_setup: self.probe.after_setup.contains(&check),
                run: vec![format!("{check}")],
                config_paths: Vec::new(),
            })
            .collect())
    }

    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        self.record(Call::OpenChecked {
            prepared: prepared.clone(),
            workspace: workspace.as_bytes().to_vec(),
        });
        let pod = self.open_pod(workspace)?;
        if let Some(runs) = &self.runs_override {
            return Ok((pod, runs.clone()));
        }
        let declared = self.checks.clone().unwrap_or_default();
        let mut runs = Vec::new();
        for check in CodeCheck::ALL {
            if declared.contains(&check) {
                self.record(Call::Checked {
                    pod: pod.clone(),
                    check,
                });
                match self.scripted_check(workspace.as_bytes(), check) {
                    Ok(run) => runs.push(run),
                    // As the adapter does: no pod stays open.
                    Err(e) => {
                        lock(&self.pods).remove(&pod);
                        return Err(e);
                    }
                }
            }
        }
        Ok((pod, runs))
    }

    /// The per-fix probe's pods (ADR-084) on the model: every declared
    /// check, lint first, on the workspace with each file's planted bytes,
    /// but, for a check after setup, a file setup changed (scripted, or
    /// whose `base` bytes are not the workspace's, as the adapter compares
    /// them after setup), which is named in `skipped`.
    fn probe_checks(
        &self,
        _prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<ProbedChecks, ReplicaError> {
        self.record(Call::Probe {
            workspace: workspace.as_bytes().to_vec(),
            files: files.to_vec(),
        });
        let n = self
            .calls()
            .iter()
            .filter(|c| matches!(c, Call::Probe { .. }))
            .count();
        if let Some(answer) = self.probe.answers.get(&n) {
            return answer.clone();
        }
        let base = unpack_tree(workspace.as_bytes()).map_err(|detail| ReplicaError::Failed {
            detail: format!("the probe's workspace: {detail}"),
            origin: boneli_app::FaultOrigin::Host,
            timed_out: false,
        })?;
        let changed = |f: &ProbeFile| {
            let scripted = self
                .probe
                .setup_changes
                .iter()
                .any(|(w, p)| w == workspace.as_bytes() && *p == f.path.as_str());
            scripted || base.get(&tree_path(f.path.as_str())) != f.base.as_ref()
        };
        let declared = self.checks.clone().unwrap_or_default();
        let mut runs = Vec::new();
        let mut named = Vec::new();
        let mut any_after = false;
        for check in CodeCheck::ALL {
            if !declared.contains(&check) {
                continue;
            }
            let after = self.probe.after_setup.contains(&check);
            any_after |= after;
            let mut tree = base.clone();
            for f in files {
                if !(after && changed(f)) {
                    tree.insert(tree_path(f.path.as_str()), f.planted.clone());
                }
            }
            // The output names each planted file the check finds in, as a
            // tool names the file of a diagnostic (ADR-091, D2).
            named.push(NamedFiles {
                check,
                files: files
                    .iter()
                    .filter(|f| !(after && changed(f)) && !self.probe.silent.contains(&check))
                    .filter(|f| self.probe.finds(&tree, check, f.path.as_str()))
                    .map(|f| f.path.clone())
                    .collect(),
            });
            let scripted = self
                .probe
                .runs
                .iter()
                .find(|(k, r)| *k == n && r.check == check);
            runs.push(match scripted {
                Some((_, run)) => run.clone(),
                None => check_run(check, self.probe.outcome(&tree, check)),
            });
        }
        let skipped = if any_after {
            files
                .iter()
                .filter(|f| changed(f))
                .map(|f| f.path.clone())
                .collect()
        } else {
            Vec::new()
        };
        let named = self.probe.named.get(&n).cloned().unwrap_or(named);
        Ok(ProbedChecks {
            runs,
            skipped,
            named,
        })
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
        self.open_pod(workspace)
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
        {
            let mut copies = lock(&self.copies);
            let taken = copies.entry(pod.clone()).or_default();
            if !taken.contains(run.as_str()) {
                if self.max_copies.is_some_and(|max| taken.len() >= max) {
                    return Err(ReplicaError::Data {
                        detail: format!(
                            "the run {:?} is past the bound of {} live copies",
                            run.as_str(),
                            taken.len()
                        ),
                        origin: boneli_app::FaultOrigin::Host,
                        timed_out: false,
                    });
                }
                taken.insert(String::from(run.as_str()));
            }
        }
        let mut queued = lock(&self.queued);
        let scripted = queued
            .iter_mut()
            .find(|(w, s, _)| *w == workspace && s == selection);
        if let Some((_, _, answers)) = scripted {
            let answer = if answers.len() > 1 {
                answers.pop_front()
            } else {
                answers.front().cloned()
            };
            if let Some(answer) = answer {
                return answer;
            }
        }
        drop(queued);
        match self.reports.get(&workspace).or(self.fallback.as_ref()) {
            Some(answer) => answer.clone(),
            None => Err(ReplicaError::Failed {
                detail: String::from("no report scripted for this workspace"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            }),
        }
    }

    fn suites(&self, _config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        Err(unused("suites"))
    }

    fn plant(
        &self,
        _pod: &ReplicaPodId,
        _files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        Err(unused("plant"))
    }

    /// Never asked: the gates read through `export_with_skipped`, so a gate
    /// that reads `export` fails every test that opens a pod (ADR-089, D3).
    fn export(&self, _pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        Err(ReplicaError::Failed {
            detail: String::from("the gates read through export_with_skipped"),
            origin: boneli_app::FaultOrigin::Host,
            timed_out: false,
        })
    }

    /// The workspace the pod was opened with, with what its open wrote,
    /// and the nodes its open left that the export skips.
    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError> {
        self.record(Call::Export(pod.clone()));
        let skipped = lock(&self.nth)
            .get(pod)
            .and_then(|n| self.skipping.get(n))
            .cloned()
            .unwrap_or_default();
        let workspace = match &self.export_override {
            Some(answer) => answer.clone()?,
            None => self.workspace_of(pod)?,
        };
        Ok(WorkspaceExport { workspace, skipped })
    }

    fn adopt(
        &self,
        _config: &ReplicaConfig,
        _adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        Err(unused("adopt"))
    }

    fn sandbox(&self, _pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        Err(unused("sandbox"))
    }

    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        self.record(Call::Close(pod.clone()));
        lock(&self.pods).remove(pod);
        if let Some(e) = self.close_fault_of.get(pod.as_str()) {
            return Err(e.clone());
        }
        match &self.close_fault {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    fn release(&self, _prepared: &PreparedId) -> Result<(), ReplicaError> {
        Err(unused("release"))
    }
}

/// A run of `check` that ended as `outcome` says, with an exit that agrees:
/// 0, the failure exit 1, or 125.
fn check_run(check: CodeCheck, outcome: CodeCheckOutcome) -> CodeCheckRun {
    let code = match outcome {
        CodeCheckOutcome::Clean => 0,
        CodeCheckOutcome::Findings => 1,
        CodeCheckOutcome::Broken => 125,
    };
    CodeCheckRun {
        check,
        status: ExitStatus::Code(code),
        outcome,
        tail: String::new(),
        refusals: Refusals::none(),
    }
}

// ------------------------------------------------------------ Reports ---

/// A case as a report gives it: a failed case with vitest's failed
/// `expect` ([`vitest_assertion`]), an errored one with an `<error>`, a
/// passed or skipped one with none.
fn case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
    let failures = match outcome {
        CaseOutcome::Failed => vec![vitest_assertion()],
        CaseOutcome::Errored => vec![CaseFailure {
            kind: FailureKind::Error,
            ..failure(Some("Error"), Some("boom"), "Error: boom")
        }],
        CaseOutcome::Passed | CaseOutcome::Skipped => Vec::new(),
    };
    TestCase {
        file: String::from(file),
        name: String::from(name),
        outcome,
        failures,
    }
}

/// A failed case of the reproduction file with these failures.
fn failed_with(name: &str, failures: Vec<CaseFailure>) -> TestCase {
    TestCase {
        file: String::from(REPRO),
        name: String::from(name),
        outcome: CaseOutcome::Failed,
        failures,
    }
}

/// A `<failure>` as the reader gives it.
fn failure(type_name: Option<&str>, message: Option<&str>, text: &str) -> CaseFailure {
    CaseFailure {
        kind: FailureKind::Failure,
        type_name: type_name.map(String::from),
        message: message.map(String::from),
        text: String::from(text),
    }
}

// The failures below are real ones, as `boneli-replica-toml`'s reader gives
// them from the reports of vitest 4.1.8 and 4.1.12 (the same in both) and
// Node 22.22.2 and 24.23.0, measured for review run 1 of part 2 (ADR-065,
// D6). File URLs are rewritten to the pod's workspace, and most of Node's
// stacks are cut to their first frame.

/// vitest: a failed `expect` (`chai`'s and `node:assert`'s alike).
fn vitest_assertion() -> CaseFailure {
    failure(
        Some("AssertionError"),
        Some("expected 1 to be 2 // Object.is equality"),
        "\nAssertionError: expected 1 to be 2 // Object.is equality\n\n- Expected\n+ Received\n\n\
         - 2\n+ 1\n\n \u{276f} test/repro.test.js:4:39\n            ",
    )
}

/// vitest: the review's missing named export, called inside the case.
fn vitest_type_error() -> CaseFailure {
    failure(
        Some("TypeError"),
        Some("parseDate2 is not a function"),
        "\nTypeError: parseDate2 is not a function\n \u{276f} test/repro.test.js:11:32\n            ",
    )
}

/// vitest: a test past its own timeout.
fn vitest_timeout() -> CaseFailure {
    failure(
        Some("Error"),
        Some(
            "Test timed out in 300ms. If this is a long-running test, pass a timeout value as \
             the last argument or configure it globally with \"testTimeout\".",
        ),
        "\nError: Test timed out in 300ms.\nIf this is a long-running test, pass a timeout value \
         as the last argument or configure it globally with \"testTimeout\".\n \u{276f} \
         test/repro.test.js:13:1\n            ",
    )
}

/// vitest: a `beforeEach` that throws, written on the case.
fn vitest_hook_error() -> CaseFailure {
    failure(
        Some("Error"),
        Some("ECONNREFUSED"),
        "\nError: ECONNREFUSED\n \u{276f} test/repro.test.js:22:28\n            ",
    )
}

/// vitest: a `beforeEach` past its own timeout.
fn vitest_hook_timeout() -> CaseFailure {
    failure(
        Some("Error"),
        Some(
            "Hook timed out in 200ms. If this is a long-running hook, pass a timeout value as \
             the last argument or configure it globally with \"hookTimeout\".",
        ),
        "\nError: Hook timed out in 200ms.\nIf this is a long-running hook, pass a timeout value \
         as the last argument or configure it globally with \"hookTimeout\".\n \u{276f} \
         test/repro.test.js:3:3\n            ",
    )
}

/// vitest: a thrown string, with no `type`.
fn vitest_thrown_string() -> CaseFailure {
    failure(None, Some("str"), "\nUnknown Error: str\n            ")
}

/// Node 22: a failed `node:assert` assertion.
fn node_assertion() -> CaseFailure {
    failure(
        Some("testCodeFailure"),
        Some("Expected values to be strictly equal:1 !== 2"),
        "\n[Error [ERR_TEST_FAILURE]: Expected values to be strictly equal:\n\n1 !== 2\n] {\n  \
         code: 'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  cause: AssertionError \
         [ERR_ASSERTION]: Expected values to be strictly equal:\n  \n  1 !== 2\n  \n      at \
         TestContext.<anonymous> (file:///workspace/test/repro.test.js:4:37)\n      at \
         Test.runInAsyncScope (node:async_hooks:214:14)\n      at Test.run \
         (node:internal/test_runner/test:1047:25)\n      at Test.start \
         (node:internal/test_runner/test:944:17)\n      at startSubtestAfterBootstrap \
         (node:internal/test_runner/harness:296:17) {\n    generatedMessage: true,\n    code: \
         'ERR_ASSERTION',\n    actual: 1,\n    expected: 2,\n    operator: 'strictEqual',\n    \
         diff: 'simple'\n  }\n}\n\t\t",
    )
}

/// Node 24: a failed `node:assert` assertion in a subtest, whose wrapper
/// carries a stack.
fn node_subtest_assertion() -> CaseFailure {
    failure(
        Some("testCodeFailure"),
        Some("Expected values to be strictly equal:\n\n1 !== 2"),
        "\nError [ERR_TEST_FAILURE]: Expected values to be strictly equal:\n\n1 !== 2\n\n    at \
         TestContext.<anonymous> (file:///workspace/test/repro.test.js:29:39) {\n  code: \
         'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  cause: AssertionError \
         [ERR_ASSERTION]: Expected values to be strictly equal:\n  \n  1 !== 2\n  \n      at \
         TestContext.<anonymous> (file:///workspace/test/repro.test.js:29:72) {\n    \
         generatedMessage: true,\n    code: 'ERR_ASSERTION',\n    actual: 1,\n    expected: \
         2,\n    operator: 'strictEqual',\n    diff: 'simple'\n  }\n}\n\t\t\t",
    )
}

/// Node 22 and Node 24: the review's missing export called inside the
/// case (Node 24 writes `TypeError [Error]`).
fn node_type_errors() -> [CaseFailure; 2] {
    let body = |name: &str| {
        format!(
            "\n[Error [ERR_TEST_FAILURE]: m.newFn is not a function] {{\n  code: \
             'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  cause: {name}: m.newFn is \
             not a function\n      at TestContext.<anonymous> \
             (file:///workspace/test/repro.test.js:9:30)\n}}\n\t\t"
        )
    };
    let one = |name: &str| {
        failure(
            Some("testCodeFailure"),
            Some("m.newFn is not a function"),
            &body(name),
        )
    };
    [one("TypeError"), one("TypeError [Error]")]
}

/// Node: a test past its own timeout.
fn node_timeout() -> CaseFailure {
    failure(
        Some("testTimeoutFailure"),
        Some("test timed out after 200ms"),
        "\n[Error [ERR_TEST_FAILURE]: test timed out after 200ms] { code: 'ERR_TEST_FAILURE', \
         failureType: 'testTimeoutFailure', cause: 'test timed out after 200ms' }\n\t\t",
    )
}

/// Node: a `beforeEach` that throws (`afterEach` and a hook past its
/// timeout are written the same way).
fn node_hook_error() -> CaseFailure {
    failure(
        Some("hookFailed"),
        Some("failed running beforeEach hook"),
        "\nError [ERR_TEST_FAILURE]: failed running beforeEach hook\n    at async Promise.all \
         (index 0) {\n  code: 'ERR_TEST_FAILURE',\n  failureType: 'hookFailed',\n  cause: \
         Error: ECONNREFUSED\n}\n\t\t\t",
    )
}

/// Node: a test of a suite whose `before` hook threw.
fn node_cancelled() -> CaseFailure {
    failure(
        Some("cancelledByParent"),
        Some("test did not finish before its parent and was cancelled"),
        "\n[Error [ERR_TEST_FAILURE]: test did not finish before its parent and was cancelled] \
         { code: 'ERR_TEST_FAILURE', failureType: 'cancelledByParent', cause: 'test did not \
         finish before its parent and was cancelled' }\n\t\t\t",
    )
}

/// Node: an error whose `name` was set to `AssertionError`, and a thrown
/// string.
fn node_not_assertions() -> [CaseFailure; 2] {
    [
        failure(
            Some("testCodeFailure"),
            Some("f"),
            "\n[Error [ERR_TEST_FAILURE]: f] {\n  code: 'ERR_TEST_FAILURE',\n  failureType: \
             'testCodeFailure',\n  cause: Error [AssertionError]: f\n      at \
             TestContext.<anonymous> (file:///workspace/test/repro.test.js:15:37)\n}\n\t\t",
        ),
        failure(
            Some("testCodeFailure"),
            Some("str"),
            "\n[Error [ERR_TEST_FAILURE]: str] { code: 'ERR_TEST_FAILURE', failureType: \
             'testCodeFailure', cause: 'str' }\n\t\t",
        ),
    ]
}

// The failures below are real ones too, measured for review run 2 of part
// 2 (vitest 4.1.12 on Node 22.22.2 and 24.23.0, Node's runner 22.22.2,
// 22.23.4 and 24.23.0, the same shapes on each): what a matcher or an
// `assert` writes for an error it caught, vitest's `Error`s, and its
// hooks. The builders keep each runner's frame; Node's stacks are cut to
// their first frame.

/// vitest: a failure of `type` with `message`, its text as vitest writes
/// it (`<type>: <message>`, the matcher's `body`, the frame).
fn vitest_failure(type_name: &str, message: &str, body: &str) -> CaseFailure {
    let text = format!(
        "\n{type_name}: {message}\n{body}\n \u{276f} test/repro.test.js:5:35\n            "
    );
    failure(Some(type_name), Some(message), &text)
}

/// vitest: `toThrow('Invalid date')` around a missing named export (the
/// message cuts the received one short; the body has it whole).
fn vitest_to_throw_missing() -> CaseFailure {
    vitest_failure(
        "AssertionError",
        "expected [Function] to throw error including 'Invalid date' but got '(0 , \
         __vite_ssr_import_2__.parseDate2\u{2026}'",
        "\nExpected: \"Invalid date\"\nReceived: \"(0 , __vite_ssr_import_2__.parseDate2) is not a \
         function\"\n",
    )
}

/// vitest: `toThrow(RangeError)` around a missing namespace member, a
/// missing constructor and an undefined global, and `.rejects.toThrow`.
fn vitest_caught_missing() -> [CaseFailure; 4] {
    let class = |what: &str| {
        vitest_failure(
            "AssertionError",
            "expected error to be instance of RangeError",
            &format!(
                "\n- Expected:\n[Function RangeError]\n\n+ Received:\nTypeError {{\n  \
                 \"message\": \"{what}\",\n}}\n"
            ),
        )
    };
    [
        class("__vite_ssr_import_1__.parseDate2 is not a function"),
        class("__vite_ssr_import_1__.DateParser is not a constructor"),
        vitest_failure(
            "AssertionError",
            "expected [Function] to throw error including 'Invalid date' but got \
             'undefinedThing is not defined'",
            "\nExpected: \"Invalid date\"\nReceived: \"undefinedThing is not defined\"\n",
        ),
        vitest_failure(
            "AssertionError",
            "expected [Function] to throw error including 'Invalid' but got \
             '__vite_ssr_import_1__.parseDate2 is n\u{2026}'",
            "\nExpected: \"Invalid\"\nReceived: \"__vite_ssr_import_1__.parseDate2 is not a \
             function\"\n",
        ),
    ]
}

/// vitest: `.not.toThrow()` and two `toHaveBeenCalledWith` whose spy got
/// the error of a missing export (the error, and its message).
fn vitest_received_missing() -> [CaseFailure; 3] {
    let called = |want: &str, diff: &str| {
        vitest_failure(
            "AssertionError",
            &format!("expected \"vi.fn()\" to be called with arguments: [ {want} ]"),
            &format!(
                "\nReceived:\n\n  1st vi.fn() call:\n\n  [\n{diff}  ]\n\n\nNumber of calls: 1\n"
            ),
        )
    };
    [
        vitest_failure(
            "AssertionError",
            "expected [Function] to not throw an error but 'TypeError: \
             __vite_ssr_import_1__.pars\u{2026}' was thrown",
            "\n- Expected:\nundefined\n\n+ Received:\n\"TypeError: \
             __vite_ssr_import_1__.parseDate2 is not a function\"\n",
        ),
        called(
            "RangeError: Invalid date",
            "-   RangeError {\n-     \"message\": \"Invalid date\",\n+   TypeError {\n+     \
             \"message\": \"__vite_ssr_import_1__.parseDate2 is not a function\",\n    },\n",
        ),
        called(
            "'Invalid date'",
            "-   \"Invalid date\",\n+   \"__vite_ssr_import_1__.parseDate2 is not a function\",\n",
        ),
    ]
}

/// vitest: failures that are assertions by the operator's rule (review run
/// 2): an `expect.extend` matcher, `toSatisfy`, an asymmetric matcher in
/// `toEqual`, a spy never called, `.not.toThrow()` around a `RangeError`,
/// an unmet `expect.assertions` and a plain `throw new Error`. A snapshot
/// missing under `CI` left this list with #354: it is in
/// [`vitest_unwritten_snapshots`].
fn vitest_assertions_by_rule() -> Vec<(&'static str, CaseFailure)> {
    vec![
        (
            "expect.extend matcher",
            vitest_failure("Error", "expected element to be in the document", ""),
        ),
        (
            "toSatisfy",
            vitest_failure(
                "Error",
                "expect(received).toSatisfy()\n\nExpected value to satisfy:\n[Function \
                 anonymous]\n\nReceived:\n1",
                "",
            ),
        ),
        (
            "asymmetric matcher in toEqual",
            vitest_failure(
                "AssertionError",
                "expected { a: 1 } to deeply equal { a: Any<String> }",
                "\n- Expected\n+ Received\n\n  {\n-   \"a\": Any<String>,\n+   \"a\": 1,\n  }\n",
            ),
        ),
        (
            "spy never called",
            vitest_failure(
                "AssertionError",
                "expected \"vi.fn()\" to be called with arguments: [ 1 ]",
                "\nNumber of calls: 0\n",
            ),
        ),
        (
            "not.toThrow around a RangeError",
            vitest_failure(
                "AssertionError",
                "expected [Function] to not throw an error but 'RangeError: boom' was thrown",
                "\n- Expected:\nundefined\n\n+ Received:\n\"RangeError: boom\"\n",
            ),
        ),
        (
            "expect.assertions unmet",
            failure(
                Some("Error"),
                Some("expected number of assertions to be 1, but got 0"),
                "\nError: expected number of assertions to be 1, but got 0\n            ",
            ),
        ),
        ("throw new Error", vitest_failure("Error", "plain", "")),
    ]
}

/// vitest: `expect.poll` on a call of a missing export (a `TypeError`
/// caused by vitest's own `Error`).
fn vitest_poll_missing() -> CaseFailure {
    vitest_failure(
        "TypeError",
        "parseDate2 is not a function",
        " \u{276f} test/repro.test.js:20:66\n\nCaused by: Error: Matcher did not succeed in time.",
    )
}

// The snapshot failures below (#354) are cut from the JUnit reports of
// vitest 4.1.8 and 4.1.12 under `CI` (the same in both), as the reader
// gives them. A snapshot vitest does not have and a snapshot that differs
// carry the same `type` and message; only the text tells them apart.

/// vitest's message for the snapshot `key` (its name and count).
fn snapshot_message(key: &str) -> String {
    format!("Snapshot `{key}` mismatched")
}

/// vitest: a snapshot failure for `key`, its text `Error: ` and the
/// message, then `rest`, then the frame `at` in Documenso's scratch
/// folder, as the pods of `replica::documenso` printed it (run 50436924984,
/// the same on x86_64 and arm64).
fn vitest_snapshot(key: &str, rest: &str, at: &str) -> CaseFailure {
    let message = snapshot_message(key);
    failure(
        Some("Error"),
        Some(&message),
        &format!(
            "\nError: {message}{rest}\n \u{276f} packages/lib/boneli-scratch/{at}\n            "
        ),
    )
}

/// vitest: the seven shapes of a snapshot it does not have under `CI`,
/// where nothing follows the message but the frame: `toMatchSnapshot()`
/// with no `.snap`, the same with a hint, `toMatchInlineSnapshot()`,
/// `toThrowErrorMatchingInlineSnapshot()`, `toThrowErrorMatchingSnapshot()`,
/// `toMatchFileSnapshot()` of a missing file, and property matchers that
/// hold while the snapshot is missing.
fn vitest_unwritten_snapshots() -> Vec<(&'static str, CaseFailure)> {
    let unwritten = |key: &str, stem: &str| vitest_snapshot(key, "", stem);
    vec![
        (
            "toMatchSnapshot, no .snap",
            unwritten(
                "matches a snapshot it has not 1",
                "snapshot-new.test.ts:4:24",
            ),
        ),
        (
            "toMatchSnapshot with a hint, no .snap",
            unwritten(
                "matches a hinted snapshot it has not > a hint 1",
                "snapshot-hint-new.test.ts:4:24",
            ),
        ),
        (
            "toMatchInlineSnapshot()",
            unwritten(
                "matches an inline snapshot it has not 1",
                "inline-new.test.ts:4:24",
            ),
        ),
        (
            "toThrowErrorMatchingInlineSnapshot()",
            unwritten(
                "matches a thrown error inline snapshot it has not 1",
                "throw-inline-new.test.ts:6:6",
            ),
        ),
        (
            "toThrowErrorMatchingSnapshot, no .snap",
            unwritten(
                "matches a thrown error snapshot it has not 1",
                "throw-snapshot-new.test.ts:6:6",
            ),
        ),
        (
            "toMatchFileSnapshot of a missing file",
            unwritten(
                "matches a file snapshot it has not 1",
                "file-snapshot-new.test.ts:4:3",
            ),
        ),
        (
            "property matchers hold, snapshot missing",
            unwritten(
                "property matchers hold, snapshot missing 1",
                "properties-hold-new.test.ts:4:20",
            ),
        ),
    ]
}

/// vitest: an `expect.extend` matcher that calls `toMatchSnapshot()`
/// without catching: vitest's own error comes through, with a frame
/// line for the matcher before the test's.
fn vitest_wrapped_unwritten() -> CaseFailure {
    let message = snapshot_message("an extend matcher that wraps toMatchSnapshot 1");
    failure(
        Some("Error"),
        Some(&message),
        &format!(
            "\nError: {message}\n \u{276f} Object.toMatchWrapped \
             packages/lib/boneli-scratch/extend-wraps-snapshot.test.ts:5:22\n \u{276f} \
             packages/lib/boneli-scratch/extend-wraps-snapshot.test.ts:11:67\n            "
        ),
    )
}

/// vitest: an `expect.extend` matcher whose message is jest-snapshot's
/// words for a snapshot it did not write.
fn vitest_extend_not_written() -> CaseFailure {
    let message = "New snapshot was not written. The update flag must be explicitly passed to \
                   write a new snapshot.";
    failure(
        Some("Error"),
        Some(message),
        &format!(
            "\nError: {message}\n \u{276f} \
             packages/lib/boneli-scratch/extend-not-written.test.ts:14:69\n            "
        ),
    )
}

/// vitest's single-line comparison block after the message.
fn expected_received(expected: &str, received: &str) -> String {
    format!("\n\nExpected: {expected}\nReceived: {received}\n")
}

/// vitest: snapshots that exist and differ, and a property matcher that
/// does not hold, each with one of vitest's two comparison blocks right
/// after the message.
fn vitest_differing_snapshots() -> Vec<(&'static str, CaseFailure)> {
    let long_name = format!("a long name {} 1", "n".repeat(388));
    let large = format!(
        "\n\n- Expected\n+ Received\n\n- \"{}A\"\n+ \"{}B\"\n",
        "x".repeat(25_000),
        "x".repeat(25_000)
    );
    vec![
        (
            "a .snap that differs",
            vitest_snapshot(
                "matches a snapshot that differs 1",
                &expected_received("\"\"another output\"\"", "\"\"the output\"\""),
                "snapshot-differs.test.ts:4:24",
            ),
        ),
        (
            "an inline snapshot that differs",
            vitest_snapshot(
                "matches an inline snapshot that differs 1",
                &expected_received("\"\"another output\"\"", "\"\"the output\"\""),
                "inline-differs.test.ts:4:24",
            ),
        ),
        (
            "a file snapshot that differs",
            vitest_snapshot(
                "matches a file snapshot that differs 1",
                &expected_received("\"another output\"", "\"the output\""),
                "file-snapshot-differs.test.ts:4:3",
            ),
        ),
        (
            "an object snapshot that differs",
            vitest_snapshot(
                "matches an object snapshot that differs 1",
                "\n\n- Expected\n+ Received\n\n@@ -1,7 +1,7 @@\n  {\n-   \"a\": 2,\n+   \"a\":                  1,\n    \"b\": [\n      1,\n      2,\n      3,\n    ],\n",
                "snapshot-object-differs.test.ts:4:34",
            ),
        ),
        (
            "a string over the diff limit that differs",
            vitest_snapshot(
                "matches a large snapshot that differs 1",
                &large,
                "snapshot-large-differs.test.ts:4:35",
            ),
        ),
        (
            "an empty inline snapshot",
            vitest_snapshot(
                "matches an empty inline snapshot 1",
                "\n\n- Expected\n+ Received\n\n+ \"the output\"\n",
                "inline-empty.test.ts:4:24",
            ),
        ),
        (
            "a 400-character name, an inline snapshot that differs",
            vitest_snapshot(
                &long_name,
                &expected_received("\"\"another output\"\"", "\"\"the output\"\""),
                "long-name-differs.test.ts:4:24",
            ),
        ),
        (
            "property matchers that do not hold",
            failure(
                Some("Error"),
                Some("Snapshot properties mismatched"),
                "\nError: Snapshot properties mismatched\n\n- Expected\n+ Received\n\n  {\n-                    \"a\": Any<String>,\n+   \"a\": 1,\n  }\n\n \u{276f}                  packages/lib/boneli-scratch/properties-differ.test.ts:4:20\n            ",
            ),
        ),
    ]
}

/// Node: an error as `actual`, its first frame kept.
fn thrown(error: &str) -> String {
    format!("{error}\n        at file:///workspace/test/repro.test.js:5:25")
}

/// Node: a failed `assert.<operator>` whose `actual` is written as given.
fn node_caught(message: &str, actual: &str, operator: &str) -> CaseFailure {
    let cause = message.replace('\n', "\n  ");
    let text = format!(
        "\n[Error [ERR_TEST_FAILURE]: {message}\n] {{\n  code: 'ERR_TEST_FAILURE',\n  \
         failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: {cause}\n  \n      \
         at TestContext.<anonymous> (file:///workspace/test/repro.test.js:5:10) {{\n    \
         generatedMessage: true,\n    code: 'ERR_ASSERTION',\n    actual: {actual},\n    \
         expected: /Invalid date/,\n    \
         operator: '{operator}',\n    diff: 'simple'\n  }}\n}}\n\t\t"
    );
    failure(
        Some("testCodeFailure"),
        Some(&message.replace('\n', "")),
        &text,
    )
}

/// Node: `assert.throws` and `assert.rejects` around a missing export
/// (a regular expression and a class), and an undefined global.
fn node_caught_missing() -> Vec<(&'static str, CaseFailure)> {
    let input = |re: &str| {
        format!(
            "The input did not match the regular expression /{re}/. Input:\n\n'TypeError: \
             m.parseDate2 is not a function'\n"
        )
    };
    let missing = &thrown("TypeError: m.parseDate2 is not a function");
    vec![
        (
            "throws a regular expression",
            node_caught(&input("Invalid date"), missing, "throws"),
        ),
        (
            "throws a class",
            node_caught(
                "The error is expected to be an instance of \"RangeError\". Received \
                 \"TypeError\"\n\nError message:\n\nm.parseDate2 is not a function",
                missing,
                "throws",
            ),
        ),
        (
            "rejects",
            node_caught(&input("Invalid"), missing, "rejects"),
        ),
        (
            "throws, an undefined global",
            node_caught(
                "The error is expected to be an instance of \"RangeError\". Received \
                 \"ReferenceError\"\n\nError message:\n\nundefinedThing is not defined",
                &thrown("ReferenceError: undefinedThing is not defined"),
                "throws",
            ),
        ),
        (
            "doesNotThrow",
            node_caught(
                "Got unwanted exception.\nActual message: \"m.parseDate2 is not a function\"",
                missing,
                "doesNotThrow",
            ),
        ),
        (
            "doesNotReject",
            node_caught(
                "Got unwanted rejection.\nActual message: \"m.parseDate2 is not a function\"",
                missing,
                "doesNotReject",
            ),
        ),
        (
            "deepStrictEqual on the message of a missing export",
            node_caught(
                "Expected values to be strictly deep-equal:\n+ actual - expected\n\n  [\n+   \
                 'm.parseDate2 is not a function'\n-   'Invalid date'\n  ]\n",
                "[ 'm.parseDate2 is not a function' ]",
                "deepStrictEqual",
            ),
        ),
    ]
}

/// Node: `assert.throws` and `assert.rejects` around a `TypeError` or a
/// `ReferenceError` that names no missing symbol: errors by the exact rule.
fn node_caught_errors() -> Vec<(&'static str, CaseFailure)> {
    let null_read = &thrown("TypeError: Cannot read properties of null (reading 'x')");
    vec![
        (
            "throws a class around a TypeError",
            node_caught(
                "The error is expected to be an instance of \"RangeError\". Received \
                 \"TypeError\"\n\nError message:\n\nCannot read properties of null (reading 'x')",
                null_read,
                "throws",
            ),
        ),
        (
            "rejects around a TypeError",
            node_caught(
                "The input did not match the regular expression /Invalid/. Input:\n\n\"TypeError: \
                 Cannot read properties of null (reading 'x')\"\n",
                null_read,
                "rejects",
            ),
        ),
        (
            "throws around a ReferenceError",
            node_caught(
                "The error is expected to be an instance of \"RangeError\". Received \
                 \"ReferenceError\"\n\nError message:\n\nCannot access 'y' before initialization",
                &thrown("ReferenceError: Cannot access 'y' before initialization"),
                "throws",
            ),
        ),
    ]
}

/// Node: assertions the exact rule leaves alone: `throws` around a
/// `RangeError`, `strictEqual` on a `TypeError` value, `ok` on a missing
/// export (the test checks the name itself, ADR-065 D6), and a record
/// whose own keys are `operator` and `actual`, one level deeper than the
/// cause's.
fn node_caught_assertions() -> Vec<(&'static str, CaseFailure)> {
    vec![
        (
            "throws around a RangeError",
            node_caught(
                "The input did not match the regular expression /Invalid/. Input:\n\n'RangeError: \
                 other'\n",
                &thrown("RangeError: other"),
                "throws",
            ),
        ),
        (
            "strictEqual on a TypeError",
            node_caught(
                "Expected values to be strictly equal:\n+ actual - expected\n\n+ TypeError: bad \
                 input\n- null\n",
                &thrown("TypeError: bad input"),
                "strictEqual",
            ),
        ),
        (
            "ok on a missing export",
            node_caught("parseDate2 exists", "undefined", "=="),
        ),
        (
            "deepStrictEqual on a record holding operator and actual keys",
            failure(
                Some("testCodeFailure"),
                Some("Expected values to be strictly deep-equal:"),
                "\n[Error [ERR_TEST_FAILURE]: Expected values to be strictly deep-equal:\n+ actual \
                 - expected\n\n  {\n+   actual: TypeError: bad input\n-   actual: null,\n    \
                 operator: 'throws',\n  }\n] {\n  code: 'ERR_TEST_FAILURE',\n  failureType: \
                 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: Expected values to be \
                 strictly deep-equal:\n  + actual - expected\n  \n    {\n  +   actual: TypeError: bad \
                 input\n  -   actual: null,\n      operator: 'throws',\n    }\n  \n      at \
                 TestContext.<anonymous> (file:///workspace/test/repro.test.js:5:10) {\n    \
                 generatedMessage: true,\n    code: 'ERR_ASSERTION',\n    actual: {\n      \
                 operator: 'throws',\n      actual: TypeError: bad input\n          at \
                 TestContext.<anonymous> (file:///workspace/test/repro.test.js:4:48)\n    },\n    \
                 expected: { operator: 'throws', actual: null },\n    operator: \
                 'deepStrictEqual',\n    diff: 'simple'\n  }\n}\n\t\t",
            ),
        ),
    ]
}

/// Node: what review run 2 measured beside: `t.plan` unmet, an `Error`
/// with an assertion as its `[cause]`, `afterEach` whose assertion fails,
/// and a `TypeError` whose message carries Node's two assertion lines.
fn node_run2_others() -> Vec<(&'static str, CaseFailure, TestStatus)> {
    vec![
        (
            "t.plan unmet",
            failure(
                Some("testCodeFailure"),
                Some("plan expected 2 assertions but received 1"),
                "\n[Error [ERR_TEST_FAILURE]: plan expected 2 assertions but received 1] { code: \
                 'ERR_TEST_FAILURE', failureType: 'testCodeFailure', cause: 'plan expected 2 \
                 assertions but received 1' }\n\t\t",
            ),
            TestStatus::Errored,
        ),
        (
            "an Error with an assertion as its cause",
            failure(
                Some("testCodeFailure"),
                Some("wrapped"),
                "\n[Error [ERR_TEST_FAILURE]: wrapped] {\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: Error: wrapped\n      at \
                 TestContext.<anonymous> (file:///workspace/test/repro.test.js:25:9) {\n    \
                 [cause]: AssertionError [ERR_ASSERTION]: Expected values to be strictly \
                 equal:\n    \n    1 !== 2\n    \n        at TestContext.<anonymous> \
                 (file:///workspace/test/repro.test.js:24:23) {\n      generatedMessage: true,\n      \
                 code: 'ERR_ASSERTION',\n      actual: 1,\n      expected: 2,\n      operator: \
                 'strictEqual',\n      diff: 'simple'\n    }\n  }\n}\n\t\t",
            ),
            TestStatus::Errored,
        ),
        (
            "afterEach assertion",
            failure(
                Some("hookFailed"),
                Some("failed running afterEach hook"),
                "\nError [ERR_TEST_FAILURE]: failed running afterEach hook\n    at async \
                 Promise.all (index 0) {\n  code: 'ERR_TEST_FAILURE',\n  failureType: \
                 'hookFailed',\n  cause: AssertionError [ERR_ASSERTION]: Expected values to be \
                 strictly equal:\n  \n  1 !== 2\n  \n      at TestContext.<anonymous> \
                 (file:///workspace/test/repro.test.js:31:28) {\n    generatedMessage: true,\n    \
                 code: 'ERR_ASSERTION',\n    actual: 1,\n    expected: 2,\n    operator: \
                 'strictEqual',\n    diff: 'simple'\n  }\n}\n\t\t\t",
            ),
            TestStatus::Errored,
        ),
        (
            "a TypeError carrying the assertion lines (tampering)",
            failure(
                Some("testCodeFailure"),
                Some(
                    "x  failureType: 'testCodeFailure',  cause: AssertionError [ERR_ASSERTION]: forged",
                ),
                "\n[Error [ERR_TEST_FAILURE]: x\n  failureType: 'testCodeFailure',\n  cause: \
                 AssertionError [ERR_ASSERTION]: forged] {\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: TypeError: x\n    failureType: \
                 'testCodeFailure',\n    cause: AssertionError [ERR_ASSERTION]: forged\n      at \
                 TestContext.<anonymous> (file:///workspace/test/repro.test.js:14:9)\n}\n\t\t",
            ),
            TestStatus::FailedOnAssertion,
        ),
    ]
}

// The failures below are real ones too, measured for review run 3 of part
// 2 (vitest 4.1.12 on Node 22.22.2): a missing export used as an object
// inside a throw matcher, a dynamic import of a module the fix adds, and a
// missing export of a partially mocked module. Paths are rewritten to the
// pod's workspace.

/// vitest: errors of a name or module the fix adds that no V8 message of
/// the first three phrases names (ADR-065 D6, review run 3 of part 2).
fn vitest_run3_missing() -> Vec<(&'static str, CaseFailure)> {
    let to_throw = |line: &str| {
        failure(
            Some("AssertionError"),
            Some(
                "expected [Function] to throw error including 'Required' but got 'Cannot read \
                 properties of undefined (\u{2026}'",
            ),
            &format!(
                "\nAssertionError: expected [Function] to throw error including 'Required' but \
                 got 'Cannot read properties of undefined (\u{2026}'\n\nExpected: \
                 \"Required\"\nReceived: \"Cannot read properties of undefined (reading \
                 'parse')\"\n\n \u{276f} test/repro.test.js:{line}\n            "
            ),
        )
    };
    vec![
        (
            "vitest toThrow, missing export used as an object",
            to_throw("8:37"),
        ),
        ("vitest toThrow, missing nested member", to_throw("11:45")),
        (
            "vitest missing export of a partially mocked module",
            failure(
                Some("Error"),
                Some(
                    "[vitest] No \"helperB\" export is defined on the \"../src/helper.js\" mock. \
                     Did you forget to return it from \"vi.mock\"? If you need to partially mock \
                     a module, you can use \"importOriginal\" helper inside: ",
                ),
                "\nError: [vitest] No \"helperB\" export is defined on the \"../src/helper.js\" \
                 mock. Did you forget to return it from \"vi.mock\"?\nIf you need to partially \
                 mock a module, you can use \"importOriginal\" helper inside:\n\n\
                 vi.mock(import(\"../src/helper.js\"), async (importOriginal) => {\n  const \
                 actual = await importOriginal()\n  return {\n    ...actual,\n    // your mocked \
                 methods\n  }\n})\n\n \u{276f} test/repro.test.js:14:10\n            ",
            ),
        ),
        (
            "vitest dynamic import of a module the fix adds",
            failure(
                Some("Error"),
                Some(
                    "Cannot find module '/src/slug.js' imported from /workspace/test/repro.test.js",
                ),
                "\nError: Cannot find module '/src/slug.js' imported from \
                 /workspace/test/repro.test.js\n \u{276f} test/repro.test.js:22:23\n\n\
                 \u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\
                 \u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\
                 \u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\n\
                 Serialized Error: { code: 'ERR_MODULE_NOT_FOUND' }\n            ",
            ),
        ),
        (
            "vitest rejects.toMatchObject, missing export used as an object",
            failure(
                Some("AssertionError"),
                Some(
                    "expected TypeError: Cannot read properties of unde\u{2026} to match object { \
                     code: 'BAD_REQUEST' }",
                ),
                "\nAssertionError: expected TypeError: Cannot read properties of unde\u{2026} to \
                 match object { code: 'BAD_REQUEST' }\n\n- Expected\n+ Received\n\n- {\n-   \
                 \"code\": \"BAD_REQUEST\",\n+ TypeError {\n+   \"message\": \"Cannot read \
                 properties of undefined (reading 'parseAsync')\",\n  }\n\n \u{276f} \
                 test/repro.test.js:26:53\n            ",
            ),
        ),
        (
            "vitest toThrow(objectContaining), missing export used as an object",
            failure(
                Some("AssertionError"),
                Some("expected error to match asymmetric matcher"),
                "\nAssertionError: expected error to match asymmetric matcher\n\n- Expected\n+ \
                 Received\n\n- ObjectContaining {\n-   \"code\": \"BAD_REQUEST\",\n+ TypeError \
                 {\n+   \"message\": \"Cannot read properties of undefined (reading \
                 'parse')\",\n  }\n\n \u{276f} test/repro.test.js:29:37\n            ",
            ),
        ),
    ]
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

fn prepared() -> PreparedId {
    PreparedId::new(String::from("prepared-1"))
}

/// The ids of the verifier under test: `run-<n>` from `first` on, each
/// drawn one recorded (ADR-091, D3).
struct TestIds {
    next: Mutex<u64>,
    drawn: Mutex<Vec<String>>,
}

impl TestIds {
    fn from(first: u64) -> TestIds {
        TestIds {
            next: Mutex::new(first),
            drawn: Mutex::new(Vec::new()),
        }
    }

    fn drawn(&self) -> Vec<String> {
        lock(&self.drawn).clone()
    }
}

impl Ids for TestIds {
    fn run_id(&self) -> RunId {
        let mut next = lock(&self.next);
        let id = format!("run-{next}");
        *next += 1;
        lock(&self.drawn).push(id.clone());
        RunId::new(id)
    }
}

fn verifier(git: TestGit, replica: TreeReplica) -> ReplicaVerifier<TestGit, TreeReplica, TestIds> {
    verifier_from(git, replica, 1)
}

/// [`verifier`] whose ids start at `run-<first>`.
fn verifier_from(
    git: TestGit,
    replica: TreeReplica,
    first: u64,
) -> ReplicaVerifier<TestGit, TreeReplica, TestIds> {
    ReplicaVerifier::new(
        Arc::new(git),
        Arc::new(replica),
        Arc::new(TestIds::from(first)),
        VerifierConfig {
            repo: RepoUrl::new(String::from(REPO)),
            prepared: prepared(),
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

/// The run's own test is not on the base (ADR-128 leaves the gate as it
/// was): a citation of it is `Unverifiable`, and like a wrong quote and a
/// path that is nowhere it fails the gate beside a verified citation.
#[test]
fn own_test_wrong_quote_and_absent_path_fail_the_gate() {
    let files = base_files();
    let citations = [
        citation("lib/sum.js", 1, "module.exports = (a, b) => a + b + 1;"),
        citation(REPRO, 1, "test('passes first', () => {});"),
        citation("lib/sum.js", 1, "nowhere in this file"),
        citation("lib/absent.js", 1, "x"),
    ];
    let got = statuses(&files, &citations);
    assert_eq!(got, vec![Verified, Unverifiable, Mismatch, Unverifiable]);
    let gate = |of: &[usize]| {
        let cited: Vec<Citation> = of.iter().map(|&i| citations[i].clone()).collect();
        let results: Vec<CitationStatus> = of.iter().map(|&i| got[i]).collect();
        root_cause_gate(&cited, &results)
    };
    assert_eq!(gate(&[0]), GateOutcome::Pass, "the verified one alone");
    for failing in 1..citations.len() {
        for (order, index) in [([0, failing], 1), ([failing, 0], 0)] {
            let failed = GateFailure::CitationsNotVerified {
                indices: vec![index],
            };
            assert_eq!(gate(&order), GateOutcome::Fail(failed), "{order:?}");
        }
    }
}

/// An analysis whose only evidence is the run's own test never passes.
#[test]
fn own_test_alone_never_passes_the_gate() {
    let own = [
        citation(REPRO, 1, "test('passes first', () => {});"),
        citation(REPRO, 2, "assert"),
    ];
    for count in [1, 2] {
        let cited = &own[..count];
        let got = statuses(&base_files(), cited);
        assert_eq!(got, vec![Unverifiable; count]);
        let failed = GateFailure::CitationsNotVerified {
            indices: (0..count).collect(),
        };
        assert_eq!(root_cause_gate(cited, &got), GateOutcome::Fail(failed));
    }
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
        // An import `./macro.js` or `./macro.cjs` matches the plugin's
        // pattern, and its resolver appends one of its extensions when no
        // such file exists (review run 1 of part 2; ADR-065 D5).
        ("src/macro.js.js", true),
        ("src/macro.cjs.js", true),
        ("src/macro.js.ts", true),
        ("src/macro.cjs.tsx", true),
        ("src/macro.js.mjs", true),
        ("src/macro.cjs.cjs", true),
        ("src/macro.js.jsx", true),
        ("src/x.macro.js.jsx", true),
        ("src/macro.cjs/index.ts", true),
        ("src/macro.ts.js", false),
        ("src/macros.js.js", false),
        ("src/Macro.js.js", false),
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

/// swc takes the `.swcrc` nearest to each file and svgr searches for its
/// configuration from each SVG's folder up (ADR-077, D6), so those names
/// are refused by name in every diff, on every replica, and so is a base
/// link at one.
#[test]
fn reproduction_tool_config_names_table() {
    for (path, refused) in [
        ("packages/twenty-server/src/.swcrc", true),
        (".swcrc", true),
        ("packages/twenty-ui/src/icons/new/.svgrrc.js", true),
        ("a/.svgrrc", true),
        ("a/.svgrrc.mjs", true),
        ("a/svgr.config.cjs", true),
        ("a/.config/svgrrc.ts", true),
        ("a/.config", true),
        ("a/.swcrc.json", false),
        ("packages/x/src/utils/tsconfig.json", true),
        ("tsconfig.json", true),
        ("a/jsconfig.json", true),
        ("a/tsconfig.lib.json", true),
        ("a/tsconfig.tsbuildinfo", false),
        ("a/.svgrrc.toml", false),
        ("a/.config/other.json", false),
        ("a/svgr.config.json", false),
    ] {
        let (got, opens) = with_runner_paths(&[], None, &add(path, MARK.as_bytes()));
        if refused {
            let detail = got.expect_err(path);
            assert!(
                detail.contains("swc or svgr") || detail.contains("TypeScript configuration"),
                "{path}: {detail}"
            );
            assert!(!detail.contains(MARK), "{path}: {detail}");
            assert!(!detail.contains(path), "{path}: {detail}");
            assert_eq!(opens, 0, "{path}");
        } else {
            assert_eq!(got, Ok(TestStatus::FailedOnAssertion), "{path}");
        }
    }
    for (link, refused) in [
        ("a/.swcrc", true),
        ("a/.svgrrc.js", true),
        ("a/.config", true),
        ("a/tsconfig.json", true),
        ("a/swc", false),
    ] {
        let links = vec![BaseLink {
            path: String::from(link),
            target: b"real.js".to_vec(),
        }];
        let one = change(REPRO, None, Some(file_entry(EntryKind::File, b"x")));
        let (got, _) = with_runner_paths(&[], Some(patch(vec![one], links)), &repro_test());
        match got {
            Err(detail) => assert!(
                refused
                    && (detail.contains("swc or svgr")
                        || detail.contains("TypeScript configuration")),
                "{link}: {detail}"
            ),
            Ok(status) => assert!(!refused, "{link}: {status:?}"),
        }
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
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            },
            ReplicaError::Unhealthy {
                service: String::from("db"),
                detail: String::from("tries"),
            },
            ReplicaError::Setup {
                detail: String::from("step"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            },
            ReplicaError::Data {
                detail: String::from("copies"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            },
            ReplicaError::NoReport {
                detail: String::from("disagree"),
                origin: boneli_app::FaultOrigin::Host,
            },
            ReplicaError::Selection {
                detail: String::from("no suite takes the file"),
            },
            ReplicaError::UnknownPrepared,
            ReplicaError::UnknownPod,
            ReplicaError::Failed {
                detail: String::from("boom"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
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
        ("10 failed", reproduced(), TestStatus::FailedOnAssertion),
        (
            "10 one failing, two passing",
            report(
                Code(1),
                vec![c("a", Passed), c("b", Failed), c("c", Passed)],
            ),
            TestStatus::FailedOnAssertion,
        ),
        (
            "10 failed, another code",
            report(Code(2), vec![c("a", Failed)]),
            TestStatus::FailedOnAssertion,
        ),
        (
            "11 passed",
            report(Code(0), vec![c("a", Passed), c("b", Passed)]),
            TestStatus::Passed,
        ),
        (
            "11 passed but not green",
            TestReport {
                green: false,
                ..report(Code(0), vec![c("a", Passed)])
            },
            TestStatus::Unknown,
        ),
        (
            "12 passed, exit 1",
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

/// ADR-065 D6 rows 8 to 10: a failed case is a failed assertion only when
/// every failure the runner wrote for it says so. vitest 4 and Node write
/// every error inside a case as a `<failure>`, so a test that calls an
/// export the fix has yet to add, times out or fails in a hook would
/// otherwise pass the reproduction gate (review run 1 of part 2). Review
/// run 2's rows: a missing symbol a matcher or an `assert` caught is no
/// assertion, and vitest's plain `Error` is one unless it is a timeout.
#[test]
fn reproduction_failure_types_table() {
    use CaseOutcome::Passed;
    use ExitStatus::Code;
    let file = rel(REPRO);
    let one = |f: CaseFailure| vec![failed_with("repro", vec![f])];
    let [node_type_22, node_type_24] = node_type_errors();
    let [node_renamed, node_string] = node_not_assertions();
    let mut as_error = vitest_assertion();
    as_error.kind = FailureKind::Error;
    let mut unknown = vitest_assertion();
    unknown.type_name = Some(String::from("assertionError"));
    // The two rows below must not show a missing symbol, which would make
    // them errors whatever the cause lines say.
    let mut cause_in_message = node_type_22.clone();
    cause_in_message.message = Some(String::from("x"));
    cause_in_message.text = String::from(
        "\n[Error [ERR_TEST_FAILURE]: x\n  cause: AssertionError [ERR_ASSERTION]: x] {\n  code: \
         'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  cause: TypeError: x\n}\n",
    );
    // Node writes a cause's later message lines at the cause's own
    // indent, so only the line right after the failure type names it.
    let mut cause_later = node_type_22.clone();
    cause_later.message = Some(String::from("x"));
    cause_later.text = cause_later
        .text
        .replace("m.newFn is not a function", "x")
        .replace(
            "  cause: TypeError: x\n",
            "  cause: TypeError: x\n  cause: AssertionError [ERR_ASSERTION]: x\n",
        );
    let mut no_failure_type = node_assertion();
    no_failure_type.text = no_failure_type
        .text
        .replace("  failureType: 'testCodeFailure',\n", "");
    let rows: Vec<(&str, Vec<TestCase>, TestStatus)> = vec![
        (
            "vitest expect",
            one(vitest_assertion()),
            TestStatus::FailedOnAssertion,
        ),
        (
            "vitest expect after a pass",
            vec![
                case(REPRO, "passes", Passed),
                failed_with("repro", vec![vitest_assertion()]),
            ],
            TestStatus::FailedOnAssertion,
        ),
        (
            "vitest missing export",
            one(vitest_type_error()),
            TestStatus::Errored,
        ),
        (
            "vitest timeout",
            one(vitest_timeout()),
            TestStatus::TimedOut,
        ),
        // A plain `Error` is an assertion under vitest (review run 2), a
        // hook's among them: the fix gate's (ADR-065 D6).
        (
            "vitest beforeEach throws",
            one(vitest_hook_error()),
            TestStatus::FailedOnAssertion,
        ),
        (
            "vitest hook timeout",
            one(vitest_hook_timeout()),
            TestStatus::Errored,
        ),
        (
            "vitest thrown string, no type",
            one(vitest_thrown_string()),
            TestStatus::Errored,
        ),
        (
            "node 22 assert",
            one(node_assertion()),
            TestStatus::FailedOnAssertion,
        ),
        (
            "node 24 subtest assert",
            one(node_subtest_assertion()),
            TestStatus::FailedOnAssertion,
        ),
        (
            "node 22 missing export",
            one(node_type_22),
            TestStatus::Errored,
        ),
        (
            "node 24 missing export",
            one(node_type_24),
            TestStatus::Errored,
        ),
        ("node timeout", one(node_timeout()), TestStatus::TimedOut),
        ("node hook", one(node_hook_error()), TestStatus::Errored),
        (
            "node cancelled by parent",
            one(node_cancelled()),
            TestStatus::Errored,
        ),
        (
            "node error renamed AssertionError",
            one(node_renamed),
            TestStatus::Errored,
        ),
        ("node thrown string", one(node_string), TestStatus::Errored),
        (
            "node assertion marker only in the message",
            one(cause_in_message),
            TestStatus::Errored,
        ),
        (
            "node assertion line after the cause",
            one(cause_later),
            TestStatus::Errored,
        ),
        (
            "node assertion without its failure type line",
            one(no_failure_type),
            TestStatus::Errored,
        ),
        ("unknown type", one(unknown), TestStatus::Errored),
        ("no type", one(failure(None, None, "")), TestStatus::Errored),
        (
            "an assertion as an <error>",
            one(as_error),
            TestStatus::Errored,
        ),
        (
            "a failed case with no failure",
            vec![failed_with("repro", Vec::new())],
            TestStatus::Errored,
        ),
        (
            "an assertion and an error on one case",
            vec![failed_with(
                "repro",
                vec![vitest_assertion(), vitest_type_error()],
            )],
            TestStatus::Errored,
        ),
        (
            "an assertion and an error on two cases",
            vec![
                failed_with("a", vec![vitest_assertion()]),
                failed_with("b", vec![vitest_type_error()]),
            ],
            TestStatus::Errored,
        ),
        (
            "an assertion and a timeout",
            vec![
                failed_with("a", vec![node_assertion()]),
                failed_with("b", vec![node_timeout()]),
            ],
            TestStatus::TimedOut,
        ),
        (
            "an error and a timeout",
            vec![
                failed_with("a", vec![vitest_type_error()]),
                failed_with("b", vec![vitest_timeout()]),
            ],
            TestStatus::TimedOut,
        ),
    ];
    let mut rows = rows;
    let [
        to_throw_member,
        to_throw_constructor,
        to_throw_global,
        rejects,
    ] = vitest_caught_missing();
    let [not_to_throw, called_with_error, called_with_message] = vitest_received_missing();
    let mut missing_in_message_only = vitest_to_throw_missing();
    missing_in_message_only.message = Some(String::from("x is not a constructor"));
    missing_in_message_only.text = String::new();
    let mut before_each_expect = vitest_assertion();
    before_each_expect.message = Some(String::from("expected undefined to be defined"));
    before_each_expect.text = String::from(
        "\nAssertionError: expected undefined to be defined\n \u{276f} test/repro.test.js:27:47\n            ",
    );
    for (what, failure, want) in [
        (
            "vitest toThrow, missing export",
            vitest_to_throw_missing(),
            TestStatus::Errored,
        ),
        (
            "vitest toThrow class, missing member",
            to_throw_member,
            TestStatus::Errored,
        ),
        (
            "vitest toThrow class, missing constructor",
            to_throw_constructor,
            TestStatus::Errored,
        ),
        (
            "vitest toThrow, undefined global",
            to_throw_global,
            TestStatus::Errored,
        ),
        (
            "vitest rejects.toThrow, missing member",
            rejects,
            TestStatus::Errored,
        ),
        (
            "vitest not.toThrow, missing member",
            not_to_throw,
            TestStatus::Errored,
        ),
        (
            "vitest toHaveBeenCalledWith, the error",
            called_with_error,
            TestStatus::Errored,
        ),
        (
            "vitest toHaveBeenCalledWith, its message",
            called_with_message,
            TestStatus::Errored,
        ),
        (
            "vitest missing symbol in the message only",
            missing_in_message_only,
            TestStatus::Errored,
        ),
        (
            "vitest expect.poll, missing member",
            vitest_poll_missing(),
            TestStatus::Errored,
        ),
        // vitest cannot tell a hook's `expect` from the case's (ADR-065 D6).
        (
            "vitest beforeEach expect",
            before_each_expect,
            TestStatus::FailedOnAssertion,
        ),
        (
            "vitest afterEach expect",
            vitest_assertion(),
            TestStatus::FailedOnAssertion,
        ),
    ] {
        rows.push((what, one(failure), want));
    }
    rows.push((
        "vitest expect.soft, then a missing export",
        vec![failed_with(
            "repro",
            vec![vitest_assertion(), vitest_type_error()],
        )],
        TestStatus::Errored,
    ));
    for (what, failure) in vitest_run3_missing() {
        rows.push((what, one(failure), TestStatus::Errored));
    }
    // vitest's timeouts are told by the start of the message only: the
    // same words further in are a plain `Error`, an assertion.
    for (what, message) in [
        (
            "vitest Error naming a test timeout mid-message",
            "upstream said: Test timed out in 300ms.",
        ),
        (
            "vitest Error naming a hook timeout mid-message",
            "upstream said: Hook timed out in 200ms.",
        ),
    ] {
        rows.push((
            what,
            one(vitest_failure("Error", message, "")),
            TestStatus::FailedOnAssertion,
        ));
    }
    // Row 8 before row 9 within one case too.
    rows.push((
        "a timeout and an error on one case",
        vec![failed_with(
            "repro",
            vec![vitest_type_error(), vitest_timeout()],
        )],
        TestStatus::TimedOut,
    ));
    rows.push((
        "vitest AssertionError without a message",
        one(failure(
            Some("AssertionError"),
            None,
            "\nAssertionError\n \u{276f} test/repro.test.js:4:39\n            ",
        )),
        TestStatus::FailedOnAssertion,
    ));
    for (what, failure) in vitest_assertions_by_rule() {
        rows.push((what, one(failure), TestStatus::FailedOnAssertion));
    }
    for (what, failure) in node_caught_missing()
        .into_iter()
        .chain(node_caught_errors())
    {
        rows.push((what, one(failure), TestStatus::Errored));
    }
    for (what, failure) in node_caught_assertions() {
        rows.push((what, one(failure), TestStatus::FailedOnAssertion));
    }
    for (what, failure, want) in node_run2_others() {
        rows.push((what, one(failure), want));
    }
    // Every row is checked before the test fails, so a run names them all.
    let mut wrong = Vec::new();
    for (what, cases, want) in rows {
        let got = file_status(&report(Code(1), cases.clone()), &file);
        if got != want {
            wrong.push(format!("{what}: {got:?}, want {want:?}"));
        }
        // Row 7 comes first: under exit 0 every one of them is `Unknown`.
        let got = file_status(&report(Code(0), cases), &file);
        if got != TestStatus::Unknown {
            wrong.push(format!("{what}, exit 0: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // Through the gate: the review's missing export and timeouts reach the
    // domain as mapped, and its reproduction gate fails them.
    for (failure, want) in [
        (vitest_type_error(), TestStatus::Errored),
        (vitest_timeout(), TestStatus::TimedOut),
        (node_type_errors()[1].clone(), TestStatus::Errored),
        (node_timeout(), TestStatus::TimedOut),
        (vitest_hook_timeout(), TestStatus::Errored),
        (vitest_to_throw_missing(), TestStatus::Errored),
        (node_caught_missing()[0].1.clone(), TestStatus::Errored),
        (node_caught_errors()[0].1.clone(), TestStatus::Errored),
    ] {
        let v = verifier(
            TestGit::new(&base_files()),
            TreeReplica::new(&[]).serving(Ok(report(Code(1), one(failure)))),
        );
        let status = v.check_reproduction(&sha(BASE), &repro_test());
        assert_eq!(status, Ok(want));
        assert!(matches!(reproduction_gate(want), GateOutcome::Fail(_)));
    }
}

/// jest-junit 17.0.0's `<failure>` for a failed `expect(1).toBe(2)` under
/// jest 29.7.0, as the reader gives it: no `type`, no `message`, jest's
/// message and stack as the text (captured from the fixture's
/// `scratch/assert.test.js` by `replica::jest_fixture_end_to_end`, #205).
fn jest_assertion() -> CaseFailure {
    failure(
        None,
        None,
        r#"
Error: expect(received).toBe(expected) // Object.is equality

Expected: 2
Received: 1
    at Object.<anonymous> (/workspace/scratch/assert.test.js:7:15)
    at Promise.then.completed (/workspace/node_modules/jest-circus/build/utils.js:298:28)
    at new Promise (<anonymous>)
    at callAsyncCircusFn (/workspace/node_modules/jest-circus/build/utils.js:231:10)
    at _callCircusTest (/workspace/node_modules/jest-circus/build/run.js:316:40)
    at processTicksAndRejections (node:internal/process/task_queues:103:5)
    at _runTest (/workspace/node_modules/jest-circus/build/run.js:252:3)
    at _runTestsForDescribeBlock (/workspace/node_modules/jest-circus/build/run.js:126:9)
    at _runTestsForDescribeBlock (/workspace/node_modules/jest-circus/build/run.js:121:9)
    at run (/workspace/node_modules/jest-circus/build/run.js:71:3)
    at runAndTransformResultsToJestFormat (/workspace/node_modules/jest-circus/build/legacy-code-todo-rewrite/jestAdapterInit.js:122:21)
    at jestAdapter (/workspace/node_modules/jest-circus/build/legacy-code-todo-rewrite/jestAdapter.js:79:19)
    at runTestInternal (/workspace/node_modules/jest-runner/build/runTest.js:367:16)
    at runTest (/workspace/node_modules/jest-runner/build/runTest.js:444:34)"#
        .trim_start(),
    )
}

/// A jest-junit `<failure>` as the reader gives it: no `type`, no
/// `message`, jest's message and stack as the text.
fn jest_failure(text: &str) -> CaseFailure {
    failure(None, None, text)
}

// The jest failures below are real ones: jest-junit 17.0.0's `<failure>`
// text under jest 29.7.0, as the reader gives it from the reports that
// `replica::jest_fixture_end_to_end` printed for its scratch files on the
// x86_64 dev host (#290, ADR-096 D1), entities decoded, each cut after
// the frames of the test file (jest-circus's and jest-runtime's after
// them are left out).

/// `scratch/expect-count.test.js`: an unmet `expect.assertions(1)`.
fn jest_expect_count() -> CaseFailure {
    jest_failure(
        r#"Error: expect.assertions(1)

Expected one assertion to be called but received zero assertion calls.
    at Object.<anonymous> (/workspace/scratch/expect-count.test.js:3:12)"#,
    )
}

/// `scratch/timeout.test.js`: a test past its 300 ms timeout.
fn jest_timeout() -> CaseFailure {
    jest_failure(
        r#"Error: thrown: "Exceeded timeout of 300 ms for a test.
Add a timeout value to this test to increase the timeout, if this is a long-running test. See https://jestjs.io/docs/api#testname-fn-timeout."
    at /workspace/scratch/timeout.test.js:2:3
    at Object.<anonymous> (/workspace/scratch/timeout.test.js:1:103)"#,
    )
}

/// `scratch/done-timeout.test.js`: a `done` test that never calls it.
fn jest_done_timeout() -> CaseFailure {
    jest_failure(
        r#"Error: thrown: "Exceeded timeout of 300 ms for a test while waiting for `done()` to be called.
Add a timeout value to this test to increase the timeout, if this is a long-running test. See https://jestjs.io/docs/api#testname-fn-timeout."
    at /workspace/scratch/done-timeout.test.js:2:3
    at Object.<anonymous> (/workspace/scratch/done-timeout.test.js:1:103)"#,
    )
}

/// `scratch/hook-timeout.test.js`: a `beforeEach` past its 200 ms.
fn jest_hook_timeout() -> CaseFailure {
    jest_failure(
        r#"Error: thrown: "Exceeded timeout of 200 ms for a hook.
Add a timeout value to this test to increase the timeout, if this is a long-running test. See https://jestjs.io/docs/api#testname-fn-timeout."
    at /workspace/scratch/hook-timeout.test.js:2:3
    at Object.<anonymous> (/workspace/scratch/hook-timeout.test.js:1:103)"#,
    )
}

/// `scratch/error.test.js`: `throw new Error(...)` in the test.
fn jest_plain_error() -> CaseFailure {
    jest_failure(
        r#"Error: a plain error
    at Object.<anonymous> (/workspace/scratch/error.test.js:3:11)"#,
    )
}

/// `scratch/hook-error.test.js`: a `beforeEach` that throws.
fn jest_hook_error() -> CaseFailure {
    jest_failure(
        r#"Error: the hook failed
    at Object.<anonymous> (/workspace/scratch/hook-error.test.js:3:11)"#,
    )
}

/// `scratch/missing.test.js`: `toThrow("Invalid date")` around a call of
/// an export the helper lacks, with jest's code frame.
fn jest_missing_to_throw() -> CaseFailure {
    jest_failure(
        r#"Error: expect(received).toThrow(expected)

Expected substring: "Invalid date"
Received message:   "m.parseDate2 is not a function"

      3 | describe("shape", () => {
      4 |   test("expects a throw from a missing export", () => {
    > 5 |     expect(() => m.parseDate2("x")).toThrow("Invalid date");
        |                    ^
      6 |   });
      7 | });
      8 |

      at scratch/missing.test.js:5:20
      at Object.<anonymous> (node_modules/expect/build/toThrowMatchers.js:74:11)
      at Object.throwingMatcher [as toThrow] (node_modules/expect/build/index.js:320:21)
      at Object.<anonymous> (scratch/missing.test.js:5:37)
    at Object.<anonymous> (/workspace/scratch/missing.test.js:5:37)"#,
    )
}

/// `scratch/node-assert.test.js`: a failed `assert.strictEqual(1, 2)`,
/// which jest-circus writes in a form of its own, with no `Error: `.
fn jest_node_assert() -> CaseFailure {
    jest_failure(
        r#"assert.strictEqual(received, expected)

Expected value to strictly be equal to:
  2
Received:
  1
    at Object.<anonymous> (/workspace/scratch/node-assert.test.js:5:12)"#,
    )
}

/// `scratch/rejection-running.test.js`: a rejection the test awaits.
fn jest_rejection_in_case() -> CaseFailure {
    jest_failure(
        r#"Error: rejected while awaited
    at Object.<anonymous> (/workspace/scratch/rejection-running.test.js:3:26)"#,
    )
}

/// `scratch/after-all.test.js`: the case jest adds when `afterAll` throws,
/// its text jest's error as JSON (its stack cut after the test file's
/// frame and the JSON closed).
fn jest_after_all() -> CaseFailure {
    jest_failure(
        r#"{"message":"","stack":"Error: after all error\n    at Object.<anonymous> (/workspace/scratch/after-all.test.js:3:11)"}"#,
    )
}

/// `scratch/plain-matcher.test.js`: an `expect.extend` matcher whose
/// message has no matcher hint.
fn jest_plain_matcher() -> CaseFailure {
    jest_failure(
        r#"Error: expected an odd number
    at Object.<anonymous> (/workspace/scratch/plain-matcher.test.js:9:15)"#,
    )
}

/// `scratch/typeerror.test.js`: a property read on `null`.
fn jest_type_error() -> CaseFailure {
    jest_failure(
        r#"TypeError: Cannot read properties of null (reading 'x')
    at Object.<anonymous> (/workspace/scratch/typeerror.test.js:4:14)"#,
    )
}

// The four below are the shapes of review run 1 of #290 part 1 (ADR-096,
// D1), cut the same way from the reports `oci-acceptance` printed for
// them on x86_64 and arm64 (run 50223800103, the same text on both legs).
// jest prints a received string with each line's trailing white space
// as `·`, so the message's blank lines read `·` at the end of the line
// before them.

/// `scratch/snapshot-new.test.js`: `toMatchSnapshot` with no snapshot
/// file under `--ci`, which jest refuses to write.
fn jest_snapshot_not_written() -> CaseFailure {
    jest_failure(
        r#"Error: expect(received).toMatchSnapshot()

Snapshot name: `shape matches a snapshot it has not 1`

New snapshot was not written. The update flag must be explicitly passed to write a new snapshot.

This is likely because this test is run in a continuous integration (CI) environment in which snapshots are not written by default.

Received: "the output"
    at Object.<anonymous> (/workspace/scratch/snapshot-new.test.js:3:26)"#,
    )
}

/// `scratch/inline-new.test.js`: `toMatchInlineSnapshot()` with no
/// snapshot under `--ci`.
fn jest_inline_not_written() -> CaseFailure {
    jest_failure(
        r#"Error: expect(received).toMatchInlineSnapshot()

Snapshot name: `shape matches an inline snapshot it has not 1`

New snapshot was not written. The update flag must be explicitly passed to write a new snapshot.

This is likely because this test is run in a continuous integration (CI) environment in which snapshots are not written by default.

Received: "the output"
    at Object.<anonymous> (/workspace/scratch/inline-new.test.js:3:26)"#,
    )
}

/// `scratch/mapped-throw.test.js`: `.not.toThrow()` around a `require` of
/// a module the configuration's `moduleNameMapper` maps to a file that is
/// not there; jest 29.7.0 prints the mapped path with `$1` unreplaced.
fn jest_mapped_not_to_throw() -> CaseFailure {
    jest_failure(
        r#"Error: expect(received).not.toThrow()

Error name:    ""
Error message: "Configuration error:·
Could not locate module mapped/no-such-module mapped as:
/workspace/scratch/$1.·
Please check your configuration for these entries:
{
  \"moduleNameMapper\": {
    \"/^mapped\\/(.*)/\": \"/workspace/scratch/$1\"
  },
  \"resolver\": undefined
}"

      1 | describe("shape", () => {
      2 |   test("loads a mapped module the base lacks", () => {
    > 3 |     expect(() => require("mapped/no-such-module")).not.toThrow();
        |                  ^
      4 |   });
      5 | });
      6 |

      at createNoMappedModuleFoundError (node_modules/jest-resolve/build/resolver.js:759:17)
      at scratch/mapped-throw.test.js:3:18
      at Object.<anonymous> (node_modules/expect/build/toThrowMatchers.js:74:11)
      at Object.throwingMatcher [as toThrow] (node_modules/expect/build/index.js:320:21)
      at Object.<anonymous> (scratch/mapped-throw.test.js:3:56)
    at Object.<anonymous> (/workspace/scratch/mapped-throw.test.js:3:56)"#,
    )
}

/// `scratch/mapped-resolves.test.js`: the same `require` inside an `async`
/// function whose promise the test awaits with `.resolves`.
fn jest_mapped_resolves() -> CaseFailure {
    jest_failure(
        r#"Error: expect(received).resolves.toBeDefined()

Received promise rejected instead of resolved
Rejected to value: [Configuration error:·
Could not locate module mapped/no-such-module mapped as:
/workspace/scratch/$1.·
Please check your configuration for these entries:
{
  "moduleNameMapper": {
    "/^mapped\/(.*)/": "/workspace/scratch/$1"
  },
  "resolver": undefined
}]
    at expect (/workspace/node_modules/expect/build/index.js:113:15)
    at Object.<anonymous> (/workspace/scratch/mapped-resolves.test.js:3:11)"#,
    )
}

/// The jest case named after the `afterAll` failure (ADR-077, D3: a
/// top-level name starts with a space).
const JEST_AFTER_ALL_CASE: &str =
    " Test execution failure: could be caused by test hooks like 'afterAll'.";

/// Each jest vector with how it ended and the status of a file whose one
/// failed case carries it beside a passed case, under exit 1 (ADR-096, D1
/// and D2).
fn jest_vectors() -> Vec<(&'static str, CaseFailure, Ended, TestStatus)> {
    use Ended::{Assertion, Other, TimedOut};
    use TestStatus::{Errored, FailedOnAssertion};
    vec![
        ("expect", jest_assertion(), Assertion, FailedOnAssertion),
        (
            "expect.assertions",
            jest_expect_count(),
            Assertion,
            FailedOnAssertion,
        ),
        (
            "test timeout",
            jest_timeout(),
            TimedOut,
            TestStatus::TimedOut,
        ),
        (
            "done() timeout",
            jest_done_timeout(),
            TimedOut,
            TestStatus::TimedOut,
        ),
        ("hook timeout", jest_hook_timeout(), Other, Errored),
        ("thrown Error", jest_plain_error(), Other, Errored),
        ("hook Error", jest_hook_error(), Other, Errored),
        (
            "toThrow, missing export",
            jest_missing_to_throw(),
            Other,
            Errored,
        ),
        ("node:assert", jest_node_assert(), Other, Errored),
        (
            "rejection in the case",
            jest_rejection_in_case(),
            Other,
            Errored,
        ),
        ("afterAll", jest_after_all(), Other, Errored),
        (
            "matcher without a hint",
            jest_plain_matcher(),
            Other,
            Errored,
        ),
        ("TypeError", jest_type_error(), Other, Errored),
        (
            "snapshot not written",
            jest_snapshot_not_written(),
            Other,
            Errored,
        ),
        (
            "inline snapshot not written",
            jest_inline_not_written(),
            Other,
            Errored,
        ),
        (
            "not.toThrow, missing mapped module",
            jest_mapped_not_to_throw(),
            Other,
            Errored,
        ),
        (
            "resolves, missing mapped module",
            jest_mapped_resolves(),
            Other,
            Errored,
        ),
        ("empty text", jest_failure(""), Other, Errored),
    ]
}

/// ADR-096's rows on every jest vector: how each failure ended, and the
/// file's status under exit 1 as measured and under exit 0, which row 7
/// makes `Unknown` first. Then the shapes of more than one failure: a
/// case with an assertion and a `done()` timeout (measured on one case)
/// is a timeout, an assertion beside an `afterEach` error is `Errored`,
/// a `beforeAll` error on every case is `Errored`, the `afterAll` case
/// beside the passed case is `Errored`, and a `toThrow(RangeError)` that
/// got a null read is an assertion, as under vitest.
#[test]
fn jest_failure_rows() {
    use CaseOutcome::Passed;
    use ExitStatus::Code;
    let file = rel(REPRO);
    let mut wrong = Vec::new();
    for (what, failure, ended, want) in jest_vectors() {
        let got = failure_ended(&failure);
        if got != ended {
            wrong.push(format!("{what}: ended {got:?}, want {ended:?}"));
        }
        let cases = vec![
            case(REPRO, "shape passes first", Passed),
            failed_with("shape fails", vec![failure]),
        ];
        let got = file_status(&report(Code(1), cases.clone()), &file);
        if got != want {
            wrong.push(format!("{what}: {got:?}, want {want:?}"));
        }
        let got = file_status(&report(Code(0), cases), &file);
        if got != TestStatus::Unknown {
            wrong.push(format!("{what}, exit 0: {got:?}"));
        }
    }
    let range_error = jest_failure(
        "Error: expect(received).toThrow(expected)\n\nExpected constructor: RangeError\n\
         Received constructor: TypeError\n\nReceived message: \"Cannot read properties of null \
         (reading 'x')\"\n    at Object.<anonymous> (/workspace/test/repro.test.js:4:30)",
    );
    let shapes = [
        (
            "expect, then done() timeout",
            vec![failed_with(
                "shape",
                vec![jest_assertion(), jest_done_timeout()],
            )],
            TestStatus::TimedOut,
        ),
        (
            "expect, then an afterEach error",
            vec![failed_with(
                "shape",
                vec![jest_assertion(), jest_hook_error()],
            )],
            TestStatus::Errored,
        ),
        (
            "beforeAll error on every case",
            vec![
                failed_with("shape a", vec![jest_hook_error()]),
                failed_with("shape b", vec![jest_hook_error()]),
            ],
            TestStatus::Errored,
        ),
        (
            "afterAll error beside a passed case",
            vec![
                case(REPRO, "shape passes", Passed),
                failed_with(JEST_AFTER_ALL_CASE, vec![jest_after_all()]),
            ],
            TestStatus::Errored,
        ),
        (
            "two failed expects",
            vec![
                failed_with("shape a", vec![jest_assertion()]),
                failed_with("shape b", vec![jest_expect_count()]),
            ],
            TestStatus::FailedOnAssertion,
        ),
        (
            "toThrow(RangeError) got a null read",
            vec![failed_with("shape", vec![range_error])],
            TestStatus::FailedOnAssertion,
        ),
    ];
    for (what, cases, want) in shapes {
        let got = file_status(&report(Code(1), cases), &file);
        if got != want {
            wrong.push(format!("{what}: {got:?}, want {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A failed jest assertion is an assertion (ADR-096), flipped on purpose
/// from #205's `jest_junit_failure_is_not_an_assertion_yet` (ADR-077,
/// D5), which pinned the same captured `<failure>` as `Errored`: the file
/// is `FailedOnAssertion` and the reproduction gate passes it.
#[test]
fn jest_junit_failure_is_an_assertion() {
    use CaseOutcome::Passed;
    use ExitStatus::Code;
    let failure = jest_assertion();
    assert_eq!(failure_ended(&failure), Ended::Assertion);
    let cases = vec![
        case(REPRO, "shape passes first", Passed),
        failed_with("shape fails an expect", vec![failure]),
    ];
    assert_eq!(
        file_status(&report(Code(1), cases.clone()), &rel(REPRO)),
        TestStatus::FailedOnAssertion
    );
    let v = verifier(
        TestGit::new(&base_files()),
        TreeReplica::new(&[]).serving(Ok(report(Code(1), cases))),
    );
    let status = v.check_reproduction(&sha(BASE), &repro_test());
    assert_eq!(status, Ok(TestStatus::FailedOnAssertion));
    assert_eq!(
        reproduction_gate(TestStatus::FailedOnAssertion),
        GateOutcome::Pass
    );
}

/// The jest rows read only a `<failure>` with neither a `type` nor a
/// `message`: jest's text with a message (vitest's thrown string carries
/// one), with a type no row knows, or in an `<error>` is `Other`, as
/// before ADR-096.
#[test]
fn jest_rows_need_no_type_and_no_message() {
    let text = jest_assertion().text;
    let timeout = jest_timeout().text;
    let cases = [
        ("a message", failure(None, Some("str"), &text)),
        ("an empty message", failure(None, Some(""), &text)),
        (
            "a message, timeout text",
            failure(None, Some("x"), &timeout),
        ),
        ("an unknown type", failure(Some("Failure"), None, &text)),
        ("an empty type", failure(Some(""), None, &timeout)),
        (
            "an <error>",
            CaseFailure {
                kind: FailureKind::Error,
                ..failure(None, None, &text)
            },
        ),
        (
            "an <error>, timeout text",
            CaseFailure {
                kind: FailureKind::Error,
                ..failure(None, None, &timeout)
            },
        ),
        ("vitest's thrown string", vitest_thrown_string()),
    ];
    for (what, failure) in cases {
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
    }
}

/// The assertion row reads the start of the text only, with no trimming:
/// a leading space or line break, a matcher hint on a later line (an
/// `Error` whose message embeds one), another case of the word and jest's
/// colored output (the guard writes U+FFFD for ESC, ADR-077 D4) are
/// `Other`, so they fail closed.
#[test]
fn jest_text_must_start_the_failure() {
    let tail = "(received).toBe(expected) // Object.is equality\n\nExpected: 2\nReceived: 1";
    for (text, want) in [
        (format!("Error: expect{tail}"), Ended::Assertion),
        (
            "Error: expect.hasAssertions()\n\nExpected at least one assertion to be called but \
          received none."
                .to_owned(),
            Ended::Assertion,
        ),
        (format!(" Error: expect{tail}"), Ended::Other),
        (format!("\nError: expect{tail}"), Ended::Other),
        (format!("\tError: expect{tail}"), Ended::Other),
        (format!("Error: boom\nError: expect{tail}"), Ended::Other),
        (format!("Error: wrapped: Error: expect{tail}"), Ended::Other),
        (format!("error: expect{tail}"), Ended::Other),
        (format!("Error:expect{tail}"), Ended::Other),
        (format!("Error: expected{tail}"), Ended::Other),
        (
            format!("Error: \u{fffd}[2mexpect\u{fffd}[22m{tail}"),
            Ended::Other,
        ),
        ("Error: expect".to_owned(), Ended::Other),
    ] {
        assert_eq!(failure_ended(&jest_failure(&text)), want, "{text:?}");
    }
}

/// The timeout row takes a test's timeout only: jest's first line, exactly
/// `Error: thrown: "Exceeded timeout of `, a number as jest-util's
/// `formatTime` prints it (`String(timeout)`: digits, then optionally `.`
/// and digits) and ` ms for a test.` or its `done()` form. A hook's
/// timeout, a number in another form, a missing number, more on the line
/// or the line later in the text is `Other`.
#[test]
fn jest_timeout_rows_take_tests_only() {
    let head = "Error: thrown: \"Exceeded timeout of ";
    let rest = "\nAdd a timeout value to this test to increase the timeout.\"";
    let test = " ms for a test.";
    let done = " ms for a test while waiting for `done()` to be called.";
    let hook = " ms for a hook.";
    let hook_done = " ms for a hook while waiting for `done()` to be called.";
    for (line, want) in [
        (format!("{head}300{test}"), Ended::TimedOut),
        (format!("{head}5000{done}"), Ended::TimedOut),
        (format!("{head}1.5{test}"), Ended::TimedOut),
        (format!("{head}0{test}"), Ended::TimedOut),
        (format!("{head}200{hook}"), Ended::Other),
        (format!("{head}200{hook_done}"), Ended::Other),
        (format!("{head}abc{test}"), Ended::Other),
        (format!("{head}1e+21{test}"), Ended::Other),
        (format!("{head}-1{test}"), Ended::Other),
        (format!("{head}1.{test}"), Ended::Other),
        (format!("{head}.5{test}"), Ended::Other),
        (format!("{head}1.5.2{test}"), Ended::Other),
        (format!("{head}{test}"), Ended::Other),
        (format!("{head} 300{test}"), Ended::Other),
        (format!("{head}300{test} more"), Ended::Other),
        (format!("{head}300 ms for a test"), Ended::Other),
        (format!("{head}300 ms for a testing."), Ended::Other),
        (format!(" {head}300{test}"), Ended::Other),
        (format!("Error: boom\n{head}300{test}"), Ended::Other),
        ("Error: thrown: \"a string\"".to_owned(), Ended::Other),
        ("Error: Failed: \"a reason\"".to_owned(), Ended::Other),
    ] {
        for text in [line.clone(), format!("{line}{rest}")] {
            assert_eq!(failure_ended(&jest_failure(&text)), want, "{text:?}");
        }
    }
}

/// ADR-065 D6's missing-symbol row is read before the jest rows: a
/// `toThrow` around a missing export, a member read on one, jest's
/// `Cannot find module ... from ...` and a timeout whose text names a
/// missing binding are `Other`; so is an honest assertion whose code
/// frame shows such a phrase (a stated false refusal, ADR-096 D4).
#[test]
fn jest_missing_symbol_wins() {
    let frame = "Error: expect(received).toBe(expected) // Object.is equality\n\nExpected: 2\n\
                 Received: 1\n\n    > 4 |     expect(typeof m.parse === \"function\" ? 1 : \
                 m.parse is not a function).toBe(2);";
    for (what, failure) in [
        ("toThrow, missing export", jest_missing_to_throw()),
        (
            "toThrow around a member read",
            jest_failure(
                "Error: expect(received).toThrow(expected)\n\nExpected substring: \"bad\"\n\
                 Received message:   \"Cannot read properties of undefined (reading 'parse')\"",
            ),
        ),
        (
            "a missing module",
            jest_failure(
                "Error: expect(received).toBe(expected)\n\nCannot find module \
                 './no-such-module' from 'test/repro.test.js'",
            ),
        ),
        (
            "a timeout naming a missing binding",
            jest_failure(
                "Error: thrown: \"Exceeded timeout of 300 ms for a test.\nnow is not defined",
            ),
        ),
        ("a code frame", jest_failure(frame)),
    ] {
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
    }
}

/// Through the reproduction gate: a jest assertion passes it, a timeout
/// and a thrown `Error` fail it (ADR-096, D5's three Twenty gates in
/// miniature).
#[test]
fn jest_reproductions_through_the_gate() {
    use CaseOutcome::Passed;
    use ExitStatus::Code;
    for (failure, want, pass) in [
        (jest_assertion(), TestStatus::FailedOnAssertion, true),
        (jest_timeout(), TestStatus::TimedOut, false),
        (jest_plain_error(), TestStatus::Errored, false),
    ] {
        let cases = vec![
            case(REPRO, "shape passes first", Passed),
            failed_with("shape fails", vec![failure]),
        ];
        let v = verifier(
            TestGit::new(&base_files()),
            TreeReplica::new(&[]).serving(Ok(report(Code(1), cases))),
        );
        let status = v.check_reproduction(&sha(BASE), &repro_test());
        assert_eq!(status, Ok(want));
        assert_eq!(
            matches!(reproduction_gate(want), GateOutcome::Pass),
            pass,
            "{want:?}"
        );
    }
}

/// Review run 1 of #290 part 1: a reproduction whose only failure is a
/// snapshot jest did not write under `--ci` is no reproduction (ADR-096,
/// D2), so a fix that ships the snapshot file with the base's output
/// cannot pass. Both forms of the text fail the reproduction gate, R and
/// C that both hold it judge no fix even when A and A' pass, and the
/// phrase decides alone: the same text without it is an assertion.
#[test]
fn jest_unwritten_snapshot_is_no_reproduction() {
    use CaseOutcome::Passed;
    use ExitStatus::Code;
    let p = rel(REPRO);
    let with = |failure: CaseFailure| {
        report(
            Code(1),
            vec![
                case(REPRO, "shape passes first", Passed),
                failed_with("shape fails", vec![failure]),
            ],
        )
    };
    let passed = report(
        Code(0),
        vec![
            case(REPRO, "shape passes first", Passed),
            case(REPRO, "shape fails", Passed),
        ],
    );
    for failure in [jest_snapshot_not_written(), jest_inline_not_written()] {
        let v = verifier(
            TestGit::new(&base_files()),
            TreeReplica::new(&[]).serving(Ok(with(failure.clone()))),
        );
        let status = v.check_reproduction(&sha(BASE), &repro_test());
        assert_eq!(status, Ok(TestStatus::Errored));
        assert!(matches!(
            reproduction_gate(TestStatus::Errored),
            GateOutcome::Fail(_)
        ));
        let r = with(failure.clone());
        assert_eq!(
            fix_status(&r, &r, FixRuns::Ran(&passed, &passed), &p),
            TestStatus::Unknown
        );
        let without = jest_failure(&failure.text.replace(JEST_SNAPSHOT_NOT_WRITTEN, ""));
        assert_eq!(failure_ended(&without), Ended::Assertion);
    }
}

/// A failed case of the reproduction file with one failure, after a
/// passing case, in a report that exits 1.
fn one_failure(failure: CaseFailure) -> TestReport {
    report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            failed_with("fails on the bug", vec![failure]),
        ],
    )
}

/// #354, flipped on purpose from `vitest_unwritten_snapshot_stays_an_assertion`
/// (ADR-096 D4, item 6): a snapshot vitest does not have under `CI` is no
/// assertion in any of its seven measured shapes, nor when an
/// `expect.extend` matcher lets vitest's error through, so its file is
/// `Errored`.
#[test]
fn vitest_unwritten_snapshot_is_no_assertion() {
    let file = rel(REPRO);
    let wrapped = (
        "a matcher that wraps toMatchSnapshot",
        vitest_wrapped_unwritten(),
    );
    for (what, failure) in vitest_unwritten_snapshots().into_iter().chain([wrapped]) {
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
        assert_eq!(
            file_status(&one_failure(failure), &file),
            TestStatus::Errored,
            "{what}"
        );
    }
}

/// #354: a snapshot that exists and differs prints one of vitest's two
/// comparison blocks right after the message and stays an assertion, the
/// single-line form, the diff form, a string past `@vitest/utils`' diff
/// limit, an empty inline snapshot and a name of 400 characters included;
/// so do property matchers that do not hold, whose message is not the
/// snapshot form. A missing-symbol phrase inside a diff still wins.
#[test]
fn vitest_snapshot_that_differs_is_an_assertion() {
    let file = rel(REPRO);
    for (what, failure) in vitest_differing_snapshots() {
        assert_eq!(failure_ended(&failure), Ended::Assertion, "{what}");
        assert_eq!(
            file_status(&one_failure(failure), &file),
            TestStatus::FailedOnAssertion,
            "{what}"
        );
    }
    let missing = vitest_snapshot(
        "matches a snapshot that differs 1",
        &expected_received("\"\"x is not a function\"\"", "\"\"the output\"\""),
        "snapshot-differs.test.ts:4:24",
    );
    assert_eq!(failure_ended(&missing), Ended::Other);
}

/// #354, the mirror of `jest_unwritten_snapshot_is_no_reproduction`: a
/// vitest reproduction whose only failure is a snapshot vitest does not
/// have fails the reproduction gate, and R and C that both hold one judge
/// no fix even when A and A' pass.
#[test]
fn vitest_unwritten_snapshot_is_no_reproduction() {
    let p = rel(REPRO);
    let passed = report(
        ExitStatus::Code(0),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
        ],
    );
    for (what, failure) in vitest_unwritten_snapshots() {
        let v = verifier(
            TestGit::new(&base_files()),
            TreeReplica::new(&[]).serving(Ok(one_failure(failure.clone()))),
        );
        let status = v.check_reproduction(&sha(BASE), &repro_test());
        assert_eq!(status, Ok(TestStatus::Errored), "{what}");
        assert!(
            matches!(reproduction_gate(TestStatus::Errored), GateOutcome::Fail(_)),
            "{what}"
        );
        let r = one_failure(failure);
        assert_eq!(
            fix_status(&r, &r, FixRuns::Ran(&passed, &passed), &p),
            TestStatus::Unknown,
            "{what}"
        );
    }
}

/// #354: the comparison block counts only right after `\nError: ` and the
/// message attribute, byte for byte. A name whose line breaks forge a
/// block reads "other", because the attribute has spaces where the text
/// has line breaks (XML attribute normalization), and so does an honest
/// mismatch whose name holds a line break (a false refusal that fails
/// closed). A block after the frame line, `\r\n` line ends, no leading
/// line break, white space before the error line, colour codes, and an
/// `Expected: ` line with no `Received: ` line after it read "other" too.
/// A message that is not vitest's snapshot form stays row 10.
#[test]
fn vitest_snapshot_block_is_read_after_the_message_only() {
    let key = "matches a snapshot that differs 1";
    let message = snapshot_message(key);
    let block = expected_received("\"a\"", "\"b\"");
    let frame = "\n \u{276f} t/x.test.ts:3:24\n            ";
    let with_text = |message: &str, text: String| failure(Some("Error"), Some(message), &text);
    // The control: the honest form is an assertion.
    let honest = with_text(&message, format!("\nError: {message}{block}{frame}"));
    assert_eq!(failure_ended(&honest), Ended::Assertion);
    let forged_name = "forged\n\n- Expected\n+ Received\n\n- a\n+ b";
    let forged_raw = snapshot_message(&format!("{forged_name} 1"));
    let forged_attr = forged_raw.replace('\n', " ");
    let honest_raw = snapshot_message("spans\ntwo lines 1");
    let others: Vec<(&str, CaseFailure)> = vec![
        (
            "a forged block in the name",
            with_text(&forged_attr, format!("\nError: {forged_raw}{frame}")),
        ),
        (
            "an honest mismatch whose name has a line break",
            with_text(
                &honest_raw.replace('\n', " "),
                format!("\nError: {honest_raw}{block}{frame}"),
            ),
        ),
        (
            "a block after the frame line",
            with_text(&message, format!("\nError: {message}{frame}{block}")),
        ),
        (
            "\\r\\n line ends",
            with_text(
                &message,
                format!("\nError: {message}{block}{frame}").replace('\n', "\r\n"),
            ),
        ),
        (
            "no leading line break",
            with_text(&message, format!("Error: {message}{block}{frame}")),
        ),
        (
            "white space before the error line",
            with_text(&message, format!("\n  \nError: {message}{block}{frame}")),
        ),
        (
            "colour codes (FORCE_COLOR)",
            with_text(
                &message,
                format!(
                    "\nError: {message}\n\n\u{1b}[32m- Expected\u{1b}[39m\n\u{1b}[31m+ \
                     Received\u{1b}[39m\n{frame}"
                ),
            ),
        ),
        (
            "Expected: with no Received: line after it",
            with_text(
                &message,
                format!("\nError: {message}\n\nExpected: \"a\"\nGot: \"b\"\n{frame}"),
            ),
        ),
    ];
    for (what, failure) in others {
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
    }
    for (what, message) in [
        ("the start without the end", "Snapshot `x` mismatched!"),
        ("property matchers", "Snapshot properties mismatched"),
        (
            "the end without the start",
            "expected `a` and `b` mismatched",
        ),
    ] {
        let plain = with_text(message, format!("\nError: {message}{frame}"));
        assert_eq!(failure_ended(&plain), Ended::Assertion, "{what}");
    }
}

/// #354: `expect.soft` lets a case go on past a snapshot vitest does not
/// have; a failed `toBe` after it does not make the case an assertion.
#[test]
fn vitest_soft_unwritten_snapshot_fails_the_case() {
    let unwritten = vitest_snapshot(
        "soft: a missing snapshot then a failed toBe 1",
        "",
        "soft-new.test.ts:4:29",
    );
    let soft = report(
        ExitStatus::Code(1),
        vec![failed_with(
            "soft: a missing snapshot then a failed toBe",
            vec![unwritten, vitest_assertion()],
        )],
    );
    assert_eq!(file_status(&soft, &rel(REPRO)), TestStatus::Errored);
}

/// #354: R with a snapshot vitest does not have and C with one that
/// differs (a snapshot that appeared between the runs) do not agree, so
/// no fix is judged.
#[test]
fn vitest_runs_disagree_on_unwritten_and_differing_snapshot() {
    let key = "matches a snapshot 1";
    let r = one_failure(vitest_snapshot(key, "", "snapshot.test.ts:4:24"));
    let c = one_failure(vitest_snapshot(
        key,
        &expected_received("\"\"x\"\"", "\"\"y\"\""),
        "snapshot.test.ts:4:24",
    ));
    assert!(!agree(&r, &c));
    let passed = report(
        ExitStatus::Code(0),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
        ],
    );
    assert_eq!(
        fix_status(&r, &c, FixRuns::Ran(&passed, &passed), &rel(REPRO)),
        TestStatus::Unknown
    );
}

/// #354: jest-snapshot's words for a snapshot it did not write are read
/// for every runner, in the message or the text: an `expect.extend`
/// matcher under vitest that reuses them (as jest-image-snapshot 6.5.2
/// does, read in its source), vitest's `AssertionError`, and Node's
/// `node:assert` cause. jest's reading is unchanged.
#[test]
fn snapshot_not_written_phrase_for_every_runner() {
    let words = "New snapshot was not written. The update flag must be explicitly passed to \
                 write a new snapshot.";
    let extend = vitest_extend_not_written();
    let mut assertion = vitest_assertion();
    assertion.text = assertion.text.replace("- 2", &format!("- {words}"));
    let mut node = node_assertion();
    node.text = node.text.replace(
        "cause: AssertionError [ERR_ASSERTION]: Expected values",
        &format!("cause: AssertionError [ERR_ASSERTION]: {words} Expected values"),
    );
    for (what, failure) in [
        ("vitest expect.extend", extend),
        ("vitest AssertionError", assertion),
        ("Node testCodeFailure", node),
        ("jest", jest_snapshot_not_written()),
    ] {
        assert!(
            failure
                .message
                .as_deref()
                .unwrap_or("")
                .contains(JEST_SNAPSHOT_NOT_WRITTEN)
                || failure.text.contains(JEST_SNAPSHOT_NOT_WRITTEN),
            "{what}"
        );
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
    }
    // In the message attribute alone, with a text that lacks them, the
    // words still make a vitest `AssertionError` "other" (QA X3).
    let message_only = failure(
        Some("AssertionError"),
        Some(words),
        "\nAssertionError: expected 1 to be 2\n \u{276f} t/x.test.ts:3:24\n            ",
    );
    assert!(!message_only.text.contains(JEST_SNAPSHOT_NOT_WRITTEN));
    assert_eq!(failure_ended(&message_only), Ended::Other);
    // Without the words each is an assertion.
    assert_eq!(failure_ended(&vitest_assertion()), Ended::Assertion);
    assert_eq!(failure_ended(&node_assertion()), Ended::Assertion);
    assert_eq!(
        failure_ended(&vitest_failure(
            "Error",
            "expected element to be in the document",
            ""
        )),
        Ended::Assertion
    );
}

/// The files of `base_files()` plus `extra`, each a stand-in snapshot
/// file (#354).
fn on_base_with(extra: &[&'static str]) -> Vec<(&'static str, Vec<u8>)> {
    base_files()
        .into_iter()
        .map(|(p, d)| (p, d.to_vec()))
        .chain(
            extra
                .iter()
                .map(|p| (*p, b"// Vitest Snapshot v1\n".to_vec())),
        )
        .collect()
}

/// The reproduction gate on a test at `test` over a base with the files
/// of `base_files()` plus `extra`, and the symlinks `links` in the
/// listing: whether it refused before any pod, with its detail.
fn snapshot_rule(
    test: &str,
    extra: &[&'static str],
    links: &[&str],
) -> (Result<TestStatus, String>, usize) {
    let files = on_base_with(extra);
    let files: Vec<(&str, &[u8])> = files.iter().map(|(p, d)| (*p, d.as_slice())).collect();
    let mut git = TestGit::new(&files);
    git.faults.others = links.iter().map(|l| tree_path(l)).collect();
    let v = verifier(git, TreeReplica::new(&[]).serving(Ok(reproduced())));
    let got = v
        .check_reproduction(&sha(BASE), &add(test, repro_bytes().as_slice()))
        .map_err(|f| String::from(f.detail()));
    (got, v.replica.opens())
}

/// #354: a reproduction test whose default snapshot file is on the base
/// (the orphan form: a `.snap` left by a removed test, which a new test of
/// the same name would read its expectation from) is refused before any
/// pod; the refusal names the rule, never the path.
#[test]
fn reproduction_refuses_a_test_whose_snapshot_file_is_on_the_base() {
    let (got, opens) = snapshot_rule(REPRO, &["test/__snapshots__/repro.test.js.snap"], &[]);
    let detail = got.expect_err("refused");
    assert!(detail.contains("snapshot"), "{detail}");
    assert!(!detail.contains("__snapshots__"), "{detail}");
    assert_eq!(opens, 0);
}

/// #354: the fix gate refuses the same test before pod B opens.
#[test]
fn fix_gate_refuses_a_test_whose_snapshot_file_is_on_the_base() {
    let mut gate = Gate::new();
    gate.base.push((
        "test/__snapshots__/repro.test.js.snap",
        b"exports[`x 1`] = `2`;\n".to_vec(),
    ));
    let (got, v) = gate.verify(gate.replica());
    let detail = got.expect_err("refused");
    assert!(detail.contains("snapshot"), "{detail}");
    assert!(!detail.contains("__snapshots__"), "{detail}");
    assert_eq!(v.replica.opens(), 0);
}

/// #354: the forms of the default-path rule. A test in a folder and one
/// at the root are refused over a file at their default path, vitest's
/// and jest's `__snapshots__/<name>.snap` or Node's `<file>.snapshot`, and
/// so is a symlink there or at any ancestor of either path (an entry of
/// the listing's `others`, which a runner reads through); a file in
/// another folder, of another test, under a case look-alike of
/// `__snapshots__` or at an ancestor, and a link that is no ancestor, are
/// not (paths compare as written; vitest and jest read exactly
/// `__snapshots__`, ADR-104 D4).
#[test]
fn snapshot_path_rule_forms() {
    for (what, test, extra, links) in [
        (
            "a test in a folder",
            "a/b/x.test.ts",
            &["a/b/__snapshots__/x.test.ts.snap"][..],
            &[][..],
        ),
        (
            "a root test",
            "x.test.ts",
            &["__snapshots__/x.test.ts.snap"],
            &[],
        ),
        (
            "a symlink at the path",
            "a/b/x.test.ts",
            &[],
            &["a/b/__snapshots__/x.test.ts.snap"],
        ),
        (
            "Node's snapshot beside a test in a folder",
            "a/b/x.test.mjs",
            &["a/b/x.test.mjs.snapshot"],
            &[],
        ),
        (
            "Node's snapshot beside a root test",
            "x.test.mjs",
            &["x.test.mjs.snapshot"],
            &[],
        ),
        (
            "a symlink at Node's path",
            "a/b/x.test.mjs",
            &[],
            &["a/b/x.test.mjs.snapshot"],
        ),
        (
            "a symlinked __snapshots__",
            "a/b/x.test.ts",
            &["legacy/x.test.ts.snap"],
            &["a/b/__snapshots__"],
        ),
        (
            "a symlinked __snapshots__ at the root",
            "x.test.ts",
            &[],
            &["__snapshots__"],
        ),
        ("a symlinked parent", "a/b/x.test.ts", &[], &["a/b"]),
        ("a symlinked top folder", "a/b/x.test.ts", &[], &["a"]),
    ] {
        let (got, opens) = snapshot_rule(test, extra, links);
        assert!(got.is_err(), "{what}: {got:?}");
        assert_eq!(opens, 0, "{what}");
    }
    for (what, extra) in [
        ("the parent's folder", "a/__snapshots__/x.test.ts.snap"),
        ("another test's file", "a/b/__snapshots__/y.test.ts.snap"),
        ("a case look-alike", "a/b/__Snapshots__/x.test.ts.snap"),
        ("no .snap suffix", "a/b/__snapshots__/x.test.ts"),
        ("Node's suffix on another test", "a/b/y.test.ts.snapshot"),
        ("Node's suffix without the extension", "a/b/x.test.snapshot"),
        ("a file at an ancestor", "a/b/__snapshots__"),
    ] {
        let (got, opens) = snapshot_rule("a/b/x.test.ts", &[extra], &[]);
        assert!(got.is_ok(), "{what}: {got:?}");
        assert_eq!(opens, 1, "{what}");
    }
    for (what, link) in [
        ("a link named like a prefix", "a/b/__snapshots_"),
        ("a link longer than the folder", "a/b/__snapshots__x"),
        ("a link in another folder", "a/c"),
        (
            "a link beneath the path",
            "a/b/__snapshots__/x.test.ts.snap/y",
        ),
    ] {
        let (got, opens) = snapshot_rule("a/b/x.test.ts", &[], &[link]);
        assert!(got.is_ok(), "{what}: {got:?}");
        assert_eq!(opens, 1, "{what}");
    }
}

/// #354: an entry of `others` that is no link (a file at a path the
/// citation rule refuses, or a gitlink) at an ancestor of the default
/// path is refused too, fail closed (ADR-104 D4).
#[test]
fn snapshot_rule_reads_every_entry_of_others() {
    let file = rel("a/b/x.test.ts");
    for at in ["a/b/__snapshots__", "a/b/x.test.ts.snapshot", "a"] {
        let listing = boneli_app::TreeFiles {
            files: vec![file.clone()],
            others: vec![tree_path(at)],
            links: Vec::new(),
        };
        let got = crate::shape::snapshot_file_on_base(&file, &listing);
        assert!(got.is_err(), "{at}");
    }
    let clean = boneli_app::TreeFiles {
        files: vec![file.clone()],
        ..boneli_app::TreeFiles::default()
    };
    assert!(crate::shape::snapshot_file_on_base(&file, &clean).is_ok());
}

/// #354: the fix gate refuses a test over Node's snapshot beside it and
/// over a symlinked `__snapshots__`, before pod B opens.
#[test]
fn fix_gate_refuses_node_snapshot_and_linked_snapshot_folder() {
    let mut gate = Gate::new();
    gate.base.push((
        "test/repro.test.js.snapshot",
        b"exports[`x 1`] = `2`;\n".to_vec(),
    ));
    let (got, v) = gate.verify(gate.replica());
    let detail = got.expect_err("Node's snapshot refused");
    assert!(detail.contains("snapshot"), "{detail}");
    assert!(!detail.contains("repro.test.js"), "{detail}");
    assert_eq!(v.replica.opens(), 0);

    let gate = Gate::new();
    let mut git = gate.git();
    git.faults.others = vec![tree_path("test/__snapshots__")];
    let (got, v) = gate.verify_on(git, gate.replica());
    let detail = got.expect_err("linked folder refused");
    assert!(detail.contains("snapshot"), "{detail}");
    assert!(!detail.contains("__snapshots__"), "{detail}");
    assert_eq!(v.replica.opens(), 0);
}

// #374: Node's file-system errors in a failure. The vectors are real ones,
// as the reader gives them from the reports of vitest 4.1.8 and 4.1.12
// (the same words in both; frames and serialized properties written alike),
// jest 29.7.0 under jest-junit 17.0.0, and Node's runner 22.23.4 and
// 24.23.0, each run on a shape file in a container with no network (M1 of
// #374's plan). Paths are rewritten to Documenso's scratch folder in the pod
// (vitest) and the fixtures' `scratch/` (jest, Node); jest's stacks are cut
// after the test file's frames, Node's after its first frames, and a
// spawned error's serialized `error` property after its stack's first line.

/// The pod path of the vitest shapes' folder, and that path from the
/// workspace root as vitest's frames write it.
const FS_SCRATCH: (&str, &str) = (
    "/workspace/packages/lib/boneli-scratch/",
    "packages/lib/boneli-scratch/",
);

/// The rule vitest 4 writes between a failure's frames and its serialized
/// properties.
fn vitest_rule() -> String {
    "\u{23af}".repeat(30)
}

/// vitest: an error thrown inside the case with `message`, its frame in
/// the shape file `at` and the properties vitest serializes after the rule.
fn vitest_thrown(message: &str, at: &str, properties: &str) -> CaseFailure {
    let (_, frame) = FS_SCRATCH;
    failure(
        Some("Error"),
        Some(message),
        &format!(
            "\nError: {message}\n \u{276f} {frame}{at}\n\n{}\nSerialized Error: {{ {properties} }}\n            ",
            vitest_rule()
        ),
    )
}

/// vitest: an `AssertionError` with `message`, the matcher's `body` and
/// its frame in the shape file `at`.
fn vitest_caught(message: &str, body: &str, at: &str) -> CaseFailure {
    let (_, frame) = FS_SCRATCH;
    failure(
        Some("AssertionError"),
        Some(message),
        &format!("\nAssertionError: {message}{body}\n \u{276f} {frame}{at}\n            "),
    )
}

/// vitest's message for a missing fixture beside the shapes.
fn vitest_enoent() -> String {
    let (dir, _) = FS_SCRATCH;
    format!("ENOENT: no such file or directory, open '{dir}boneli-absent.txt'")
}

/// vitest's serialized properties of a missing fixture.
fn vitest_enoent_properties() -> String {
    let (dir, _) = FS_SCRATCH;
    format!("errno: -2, code: 'ENOENT', syscall: 'open', path: '{dir}boneli-absent.txt'")
}

/// vitest: the shapes a test reading a fixture the base lacks takes, by
/// the code each holds: `readFileSync` and an awaited `readFile` thrown
/// inside the case, the same error caught by `.not.toThrow()` (its message
/// cut short by vitest, the code still in it), by `.resolves` and by
/// `toThrow("Invalid")`.
fn vitest_missing_fixture() -> Vec<(&'static str, CaseFailure)> {
    let (dir, _) = FS_SCRATCH;
    let enoent = vitest_enoent();
    let properties = vitest_enoent_properties();
    vec![
        (
            "readFileSync of a missing fixture",
            vitest_thrown(&enoent, "fs-missing-sync.test.ts:14:10", &properties),
        ),
        (
            "an awaited readFile of a missing fixture",
            vitest_thrown(&enoent, "fs-missing-promise.test.ts:14:10", &properties),
        ),
        (
            "not.toThrow around a missing fixture",
            vitest_caught(
                "expected [Function] to not throw an error but 'Error: ENOENT: no such file or \
                 direct\u{2026}' was thrown",
                &format!("\n\n- Expected:\nundefined\n\n+ Received:\n\"Error: {enoent}\"\n"),
                "fs-missing-not-to-throw.test.ts:14:75",
            ),
        ),
        (
            "resolves around a missing fixture",
            failure(
                Some("AssertionError"),
                Some(
                    "promise rejected \"Error: ENOENT: no such file or directory,\u{2026} { \
                     \u{2026}(4) }\" instead of resolving",
                ),
                &format!(
                    "\nAssertionError: promise rejected \"Error: ENOENT: no such file or \
                     directory,\u{2026} {{ \u{2026}(4) }}\" instead of resolving\n \u{276f} \
                     packages/lib/boneli-scratch/fs-missing-resolves.test.ts:14:66\n\nCaused by: \
                     Error: {enoent}\n \u{276f} packages/lib/boneli-scratch/\
                     fs-missing-resolves.test.ts:14:3\n\n{}\nSerialized Error: {{ {properties} \
                     }}\n            ",
                    vitest_rule()
                ),
            ),
        ),
        (
            "toThrow(\"Invalid\") around a missing fixture",
            vitest_caught(
                "expected [Function] to throw error including 'Invalid' but got 'ENOENT: no \
                 such file or directory, op\u{2026}'",
                &format!("\n\nExpected: \"Invalid\"\nReceived: \"{enoent}\"\n"),
                "fs-missing-to-throw.test.ts:14:83",
            ),
        ),
        (
            "spawnSync of a missing tool",
            vitest_thrown(
                &format!("spawnSync {dir}boneli-absent-tool ENOENT"),
                "exec-missing.test.ts:14:10",
                &format!(
                    "errno: -2, code: 'ENOENT', syscall: 'spawnSync {dir}boneli-absent-tool', \
                     path: '{dir}boneli-absent-tool', spawnargs: [], error: {{ stack: 'Error: \
                     spawnSync {dir}boneli-absent-tool ENOENT\\n    at Object.spawnSync \
                     (node:internal/child_process:1191:20)' }}, status: null, signal: null, \
                     output: null, pid: +0, stdout: undefined, stderr: undefined"
                ),
            ),
        ),
    ]
}

/// vitest: one shape per other code of the rule, each a tree difference
/// in a pod: a file listed as a folder (`ENOTDIR`), a folder read as a
/// file (`EISDIR`), a folder made where one is (`EEXIST`), a folder that
/// is not empty removed (`ENOTEMPTY`), a link loop (`ELOOP`), a file
/// without its exec bit run (`EACCES`) and a folder linked (`EPERM`).
fn vitest_other_codes() -> Vec<(&'static str, CaseFailure)> {
    let (dir, _) = FS_SCRATCH;
    let tool = "/tmp/boneli-HHLIQe/tool";
    vec![
        (
            "ENOTDIR",
            vitest_thrown(
                &format!("ENOTDIR: not a directory, scandir '{dir}fs-not-dir.test.ts'"),
                "fs-not-dir.test.ts:14:10",
                &format!(
                    "errno: -20, code: 'ENOTDIR', syscall: 'scandir', path: \
                     '{dir}fs-not-dir.test.ts'"
                ),
            ),
        ),
        (
            "EISDIR",
            vitest_thrown(
                "EISDIR: illegal operation on a directory, read",
                "fs-is-dir.test.ts:14:10",
                "errno: -21, code: 'EISDIR', syscall: 'read'",
            ),
        ),
        (
            "EEXIST",
            vitest_thrown(
                &format!("EEXIST: file already exists, mkdir '{dir}'"),
                "fs-exists.test.ts:14:3",
                &format!("errno: -17, code: 'EEXIST', syscall: 'mkdir', path: '{dir}'"),
            ),
        ),
        (
            "ENOTEMPTY",
            vitest_thrown(
                "ENOTEMPTY: directory not empty, rmdir '/tmp/boneli-NocKmy'",
                "fs-not-empty.test.ts:16:3",
                "errno: -39, code: 'ENOTEMPTY', syscall: 'rmdir', path: '/tmp/boneli-NocKmy'",
            ),
        ),
        (
            "ELOOP",
            vitest_thrown(
                "ELOOP: too many symbolic links encountered, open '/tmp/boneli-zipLRN/a'",
                "fs-loop.test.ts:17:10",
                "errno: -40, code: 'ELOOP', syscall: 'open', path: '/tmp/boneli-zipLRN/a'",
            ),
        ),
        (
            "EACCES",
            vitest_thrown(
                &format!("spawnSync {tool} EACCES"),
                "exec-not-executable.test.ts:16:10",
                &format!(
                    "errno: -13, code: 'EACCES', syscall: 'spawnSync {tool}', path: '{tool}', \
                     spawnargs: [], error: {{ stack: 'Error: spawnSync {tool} EACCES\\n    at \
                     Object.spawnSync (node:internal/child_process:1191:20)' }}, status: null, \
                     signal: null, output: null, pid: +0, stdout: undefined, stderr: undefined"
                ),
            ),
        ),
        (
            "EPERM",
            vitest_thrown(
                &format!("EPERM: operation not permitted, link '{dir}' -> '{dir}boneli-link'"),
                "link-dir.test.ts:14:3",
                &format!(
                    "errno: -1, code: 'EPERM', syscall: 'link', path: '{dir}', dest: \
                     '{dir}boneli-link'"
                ),
            ),
        ),
    ]
}

/// jest: a missing fixture read inside the case (`scratch/enoent-thrown`),
/// inside `.not.toThrow()`, inside `.resolves` and inside
/// `toThrow("Invalid")`.
fn jest_missing_fixture() -> Vec<(&'static str, CaseFailure)> {
    let enoent = "ENOENT: no such file or directory, open '/workspace/scratch/boneli-absent.txt'";
    vec![
        (
            "jest: thrown inside the case",
            jest_failure(&format!(
                "Error: {enoent}\n    at readFileSync (node:fs:440:20)\n    at \
                 Object.<anonymous> (/workspace/scratch/enoent-thrown.test.js:7:12)"
            )),
        ),
        (
            "jest: not.toThrow",
            jest_failure(&format!(
                "Error: expect(received).not.toThrow()\n\nError name:    \"Error\"\nError \
                 message: \"{enoent}\"\n\n       5 | describe(\"shape\", () => {{\n       6 |   \
                 test(\"reads a fixture the base lacks inside not.toThrow\", () => {{\n    >  7 \
                 |     expect(() => readFileSync(join(__dirname, \"boneli-absent.txt\"), \
                 \"utf8\")).not.toThrow();\n         |                  ^\n       8 |   \
                 }});\n       9 | }});\n      10 |\n\n      at \
                 scratch/enoent-not-to-throw.test.js:7:18\n      at Object.<anonymous> \
                 (node_modules/expect/build/toThrowMatchers.js:74:11)\n      at \
                 Object.throwingMatcher [as toThrow] \
                 (node_modules/expect/build/index.js:320:21)\n      at Object.<anonymous> \
                 (scratch/enoent-not-to-throw.test.js:7:82)\n    at Object.<anonymous> \
                 (/workspace/scratch/enoent-not-to-throw.test.js:7:82)"
            )),
        ),
        (
            "jest: resolves",
            jest_failure(&format!(
                "Error: expect(received).resolves.toBe()\n\nReceived promise rejected instead \
                 of resolved\nRejected to value: [Error: {enoent}]\n    at expect \
                 (/workspace/node_modules/expect/build/index.js:113:15)\n    at \
                 Object.<anonymous> (/workspace/scratch/enoent-resolves.test.js:7:11)"
            )),
        ),
        (
            "jest: toThrow(\"Invalid\")",
            jest_failure(&format!(
                "Error: expect(received).toThrow(expected)\n\nExpected substring: \
                 \"Invalid\"\nReceived message:   \"{enoent}\"\n\n      at \
                 scratch/enoent-to-throw.test.js:7:29\n    at Object.<anonymous> \
                 (/workspace/scratch/enoent-to-throw.test.js:7:90)"
            )),
        ),
    ]
}

/// Node 24.23.0: a missing fixture read inside the case
/// (`scratch/enoent.test.js`), and inside `assert.doesNotThrow`
/// (`scratch/enoent-does-not-throw.test.js`).
fn node_missing_fixture() -> Vec<(&'static str, CaseFailure)> {
    let enoent = "ENOENT: no such file or directory, open '/workspace/scratch/boneli-absent.txt'";
    let unwanted = format!("Got unwanted exception.\nActual message: \"{enoent}\"");
    vec![
        (
            "Node: thrown inside the case",
            failure(
                Some("testCodeFailure"),
                Some(enoent),
                &format!(
                    "\n[Error [ERR_TEST_FAILURE]: {enoent}] {{\n  code: 'ERR_TEST_FAILURE',\n  \
                     failureType: 'testCodeFailure',\n  cause: Error: {enoent}\n      at \
                     readFileSync (node:fs:487:20)\n      at TestContext.<anonymous> \
                     (/workspace/scratch/enoent.test.js:7:22) {{\n    errno: -2,\n    code: \
                     'ENOENT',\n    syscall: 'open',\n    path: \
                     '/workspace/scratch/boneli-absent.txt'\n  }}\n}}\n\t\t"
                ),
            ),
        ),
        (
            "Node: assert.doesNotThrow",
            failure(
                Some("testCodeFailure"),
                Some(&unwanted),
                &format!(
                    "\n[Error [ERR_TEST_FAILURE]: {unwanted}] {{\n  code: 'ERR_TEST_FAILURE',\n  \
                     failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                     Got unwanted exception.\n  Actual message: \"{enoent}\"\n      at \
                     TestContext.<anonymous> \
                     (/workspace/scratch/enoent-does-not-throw.test.js:7:10) {{\n    \
                     generatedMessage: false,\n    code: 'ERR_ASSERTION',\n    actual: Error: \
                     {enoent}\n        at readFileSync (node:fs:487:20),\n    expected: \
                     undefined,\n    operator: 'doesNotThrow',\n    diff: 'simple'\n  \
                     }}\n}}\n\t\t"
                ),
            ),
        ),
    ]
}

/// Node 24.23.0: `assert.throws(() => readFileSync(own file), /ENOENT/)`,
/// which finds the file: no error was thrown, and the expected one is
/// written as `expected: /ENOENT/`.
fn node_expected_enoent() -> CaseFailure {
    failure(
        Some("testCodeFailure"),
        Some("Missing expected exception."),
        "\n[Error [ERR_TEST_FAILURE]: Missing expected exception.] {\n  code: \
         'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  cause: AssertionError \
         [ERR_ASSERTION]: Missing expected exception.\n      at TestContext.<anonymous> \
         (/workspace/scratch/enoent-throws-present.test.js:7:10) {\n    generatedMessage: \
         false,\n    code: 'ERR_ASSERTION',\n    actual: undefined,\n    expected: /ENOENT/,\n    \
         operator: 'throws',\n    diff: 'simple'\n  }\n}\n\t\t",
    )
}

/// #374: every measured vitest shape of a Node file-system error reads
/// "other", the error thrown and the error a matcher caught, for each code
/// of the rule, so its file is `Errored`. The path the error names never
/// matters: relative to the shape, absolute under the workspace, through
/// `new URL(…, import.meta.url)`, under `/tmp`, or none (`EISDIR`).
#[test]
fn system_error_is_no_assertion() {
    let file = rel(REPRO);
    for (what, failure) in vitest_missing_fixture()
        .into_iter()
        .chain(vitest_other_codes())
    {
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
        assert_eq!(
            file_status(&one_failure(failure), &file),
            TestStatus::Errored,
            "{what}"
        );
    }
}

/// #374: the rule is the same for every runner. jest's `.not.toThrow()`,
/// `.resolves` and `toThrow(...)` start with jest's matcher hint and were
/// assertions; Node's `assert.doesNotThrow` and an `assert.throws` that
/// expected `/ENOENT/` were `node:assert` assertions; all now read
/// "other", with no message attribute (jest) as with one (Node). The
/// thrown forms were "other" already and stay so.
#[test]
fn system_error_for_every_runner() {
    let file = rel(REPRO);
    let runners = jest_missing_fixture()
        .into_iter()
        .chain(node_missing_fixture())
        .chain([(
            "Node: assert.throws expected /ENOENT/",
            node_expected_enoent(),
        )]);
    for (what, failure) in runners {
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
        assert_eq!(
            file_status(&one_failure(failure), &file),
            TestStatus::Errored,
            "{what}"
        );
    }
}

/// #374: the code counts in the message or in the text. vitest cuts a
/// matcher's message short, so a code past the cut is in the text only;
/// a code only in the message attribute (no such text measured) reads
/// "other" as well.
#[test]
fn system_error_reads_message_and_text() {
    let body = format!(
        "\n\n- Expected:\nundefined\n\n+ Received:\n\"Error: {}\"\n",
        vitest_enoent()
    );
    let in_text = vitest_caught(
        "expected [Function] to not throw an error but 'Error: a long prefix before the \
         \u{2026}' was thrown",
        &body,
        "fs-missing-not-to-throw.test.ts:14:75",
    );
    assert_eq!(failure_ended(&in_text), Ended::Other, "the text only");
    let in_message = failure(
        Some("AssertionError"),
        Some("expected [Function] to not throw an error but 'Error: ENOENT' was thrown"),
        "\nAssertionError: expected [Function] to not throw an error\n \u{276f} t/x.test.ts:3:9\n",
    );
    assert_eq!(failure_ended(&in_message), Ended::Other, "the message only");
}

/// #374: the code counts only as a whole word, ASCII letters, ASCII digits
/// and `_` being word bytes. At the text's first byte, as its last bytes,
/// or next to `:`, `'`, `"`, a space, a line break, `)`, `/`, `.` or a
/// byte that is not ASCII (`é`, a no-break space) it counts, which fails
/// closed. Inside a word it does not, and neither do forms Node never
/// writes (lower case, a Cyrillic `Е`, fullwidth letters, a zero-width
/// space inside), which only a test that rewrote the error produces.
#[test]
fn system_error_code_is_a_whole_word() {
    let with = |text: &str| failure(Some("AssertionError"), Some("expected 1 to be 2"), text);
    for text in [
        "ENOENT: no such file or directory",
        "spawnSync ./x ENOENT",
        "a ENOENT: b",
        "a 'ENOENT' b",
        "a \"ENOENT\" b",
        "a ENOENT b",
        "a\nENOENT\nb",
        "a (ENOENT) b",
        "a/ENOENT/b",
        "a ENOENT. b",
        "\u{e9}ENOENT",
        "ENOENT\u{e9}",
        "a\u{a0}ENOENT b",
        "a ENOTDIR b",
        "a EISDIR b",
        "a EEXIST b",
        "a ENOTEMPTY b",
        "a ELOOP b",
        "a EACCES b",
        "a EPERM b",
    ] {
        assert_eq!(failure_ended(&with(text)), Ended::Other, "{text:?}");
    }
    for text in [
        "XENOENT",
        "ENOENTX",
        "ENOENT_X",
        "_ENOENT",
        "ENOENT9",
        "9ENOENT",
        "expected 'XENOENT_' to be 'y'",
        "enoent: the file is missing",
        "\u{415}NOENT: the file is missing",
        "\u{ff25}\u{ff2e}\u{ff2f}\u{ff25}\u{ff2e}\u{ff34}: the file is missing",
        "ENO\u{200b}ENT: the file is missing",
        "EACCESS",
        "EPERMS",
        "ELOOPS",
    ] {
        assert_eq!(failure_ended(&with(text)), Ended::Assertion, "{text:?}");
    }
}

/// #374: a test reading a fixture the base lacks fails the reproduction
/// gate, R and C that both hold such an error judge no fix even when A and
/// A' pass, and R with that error against C with an assertion disagree.
#[test]
fn fixture_the_base_lacks_is_no_reproduction() {
    let p = rel(REPRO);
    let passed = report(
        ExitStatus::Code(0),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
        ],
    );
    for (what, failure) in vitest_missing_fixture() {
        let v = verifier(
            TestGit::new(&base_files()),
            TreeReplica::new(&[]).serving(Ok(one_failure(failure.clone()))),
        );
        let status = v.check_reproduction(&sha(BASE), &repro_test());
        assert_eq!(status, Ok(TestStatus::Errored), "{what}");
        assert!(
            matches!(reproduction_gate(TestStatus::Errored), GateOutcome::Fail(_)),
            "{what}"
        );
        let r = one_failure(failure);
        assert_eq!(
            fix_status(&r, &r, FixRuns::Ran(&passed, &passed), &p),
            TestStatus::Unknown,
            "{what}"
        );
        let c = one_failure(vitest_assertion());
        assert!(!agree(&r, &c), "{what}");
        assert_eq!(
            fix_status(&r, &c, FixRuns::Ran(&passed, &passed), &p),
            TestStatus::Unknown,
            "{what}"
        );
    }
}

/// #374: a file-system error beside an assertion fails the file: in one
/// case (`expect.soft`, then the error), or in a second failed case. A
/// per-test timeout beside it in one case stays `TimedOut` (row 8 first).
#[test]
fn system_error_beside_an_assertion_fails_the_file() {
    let file = rel(REPRO);
    let thrown = vitest_missing_fixture().swap_remove(0).1;
    let soft = report(
        ExitStatus::Code(1),
        vec![failed_with(
            "a soft assertion, then a missing fixture",
            vec![vitest_assertion(), thrown.clone()],
        )],
    );
    assert_eq!(file_status(&soft, &file), TestStatus::Errored);
    let two = report(
        ExitStatus::Code(1),
        vec![
            failed_with("fails on the bug", vec![vitest_assertion()]),
            failed_with("reads a fixture the base lacks", vec![thrown.clone()]),
        ],
    );
    assert_eq!(file_status(&two, &file), TestStatus::Errored);
    let timed_out = report(
        ExitStatus::Code(1),
        vec![failed_with(
            "a missing fixture, then past its timeout",
            vec![thrown, vitest_timeout()],
        )],
    );
    assert_eq!(file_status(&timed_out, &file), TestStatus::TimedOut);
}

/// #374: false refusals the rule accepts, which fail closed: a code in a
/// test name that vitest's snapshot message carries, and a code as a value
/// a failed `toBe` compares (`expect(err.code).toBe("ENOENT")` with the
/// product's `EACCES`).
#[test]
fn system_error_word_in_a_name_or_value_is_refused() {
    let (_, frame) = FS_SCRATCH;
    let name = failure(
        Some("Error"),
        Some("Snapshot `handles ENOENT from the store 1` mismatched"),
        &format!(
            "\nError: Snapshot `handles ENOENT from the store 1` mismatched\n\nExpected: \
             \"\"another output\"\"\nReceived: \"\"the output\"\"\n\n \u{276f} \
             {frame}name-code-snapshot.test.ts:3:24\n            "
        ),
    );
    let value = vitest_caught(
        "expected 'EACCES' to be 'ENOENT' // Object.is equality",
        "\n\nExpected: \"ENOENT\"\nReceived: \"EACCES\"\n",
        "code-value.test.ts:15:18",
    );
    for (what, failure) in [("a name", name), ("a value", value)] {
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
        assert_eq!(
            file_status(&one_failure(failure), &rel(REPRO)),
            TestStatus::Errored,
            "{what}"
        );
    }
}

/// #374's known limit, pinned (#375): a test that checks the tree without
/// letting the error through (`expect(existsSync(p)).toBe(true)`) puts no
/// code in its report and stays an assertion.
#[test]
fn fixture_checked_without_its_error_stays_an_assertion() {
    let exists = vitest_caught(
        "expected false to be true // Object.is equality",
        "\n\n- Expected\n+ Received\n\n- true\n+ false\n",
        "exists-false.test.ts:14:55",
    );
    assert_eq!(failure_ended(&exists), Ended::Assertion);
    let inside = vitest_caught(
        "expected 'XENOENT_' to be 'y' // Object.is equality",
        "\n\nExpected: \"y\"\nReceived: \"XENOENT_\"\n",
        "code-word-inside.test.ts:14:22",
    );
    assert_eq!(failure_ended(&inside), Ended::Assertion);
    let present = vitest_caught(
        "expected true to be false // Object.is equality",
        "\n\n- Expected\n+ Received\n\n- false\n+ true\n",
        "fs-present.test.ts:14:49",
    );
    assert_eq!(failure_ended(&present), Ended::Assertion);
}

/// #374: a dynamic `import()` of a JSON fixture the base lacks reads
/// "other" through the loader's words (`Cannot find module `), which the
/// map read before this rule; vitest serializes `ERR_MODULE_NOT_FOUND`,
/// which is no code of the rule.
#[test]
fn missing_json_fixture_import_is_no_assertion() {
    let (dir, _) = FS_SCRATCH;
    let message = format!(
        "Cannot find module '/packages/lib/boneli-scratch/boneli-absent.json' imported from \
         {dir}import-missing-json.test.ts"
    );
    let import = vitest_thrown(
        &message,
        "import-missing-json.test.ts:14:13",
        "code: 'ERR_MODULE_NOT_FOUND'",
    );
    assert_eq!(failure_ended(&import), Ended::Other);
    assert_eq!(
        file_status(&one_failure(import), &rel(REPRO)),
        TestStatus::Errored
    );
}

/// #374, decision 2 at STOP 1: a refused connection is no code of the rule
/// and stays row 10 alone (vitest's plain `Error`), with `ECONNREFUSED` in
/// its message and its serialized properties.
#[test]
fn refused_connection_stays_row_10() {
    let refused = failure(
        Some("Error"),
        Some("connect ECONNREFUSED 127.0.0.1:1"),
        &format!(
            "\nError: connect ECONNREFUSED 127.0.0.1:1\n{}\nSerialized Error: {{ errno: -111, \
             code: 'ECONNREFUSED', syscall: 'connect', address: '127.0.0.1', port: 1 }}\n            ",
            vitest_rule()
        ),
    );
    assert_eq!(failure_ended(&refused), Ended::Assertion);
}

// #374, review run 1: the same tree differences met by a child process.
// Node's `execSync` and `execFileSync` throw `Command failed: <command>`
// followed by what the child wrote on its standard error, and no Node
// code; the child writes the C library's or its own words for the error
// (ADR-109, D3). The vectors are real ones, as the reader gives them
// (a line break in the message attribute read as a space), from the
// reports of vitest 4.1.8 on node:22 and 4.1.12 on node:24 (the replica
// images by digest; the same words in both), jest 29.7.0 and Node
// 22.23.5's runner on node:22, each run on a shape file in a container
// with no network. Paths are rewritten to Documenso's scratch folder in
// the pod. The busybox and musl lines were measured in Alpine 3.23 and
// are put in vitest's form for a child's error.

/// vitest: `execSync(command)` that failed with `stderr` (one line) and
/// `status`, thrown inside the case. The frames are the shape's `sh`
/// helper `helper` and the case's line `at`.
fn vitest_shell(command: &str, stderr: &str, status: u8, helper: &str, at: &str) -> CaseFailure {
    let (_, frame) = FS_SCRATCH;
    let len = stderr.len() + 1;
    failure(
        Some("Error"),
        Some(&format!("Command failed: {command} {stderr} ")),
        &format!(
            "\nError: Command failed: {command}\n{stderr}\n\n \u{276f} sh {frame}{helper}\n \
             \u{276f} {frame}{at}\n\n{}\nSerialized Error: {{ status: {status}, signal: null, \
             output: [ null, '<Buffer(0) ...>', '<Buffer({len}) ...>' ], pid: 136, stdout: \
             '<Buffer(0) ...>', stderr: '<Buffer({len}) ...>' }}\n            ",
            vitest_rule()
        ),
    )
}

/// vitest: one shape per word of [`SYSTEM_ERROR_PHRASES`], each the only
/// word of the rule in its failure, as the replica images' dash, bash and
/// GNU coreutils write them, then busybox's and musl's.
fn vitest_shell_errors() -> Vec<(&'static str, CaseFailure)> {
    let (dir, _) = FS_SCRATCH;
    let here = dir.trim_end_matches('/');
    let shell = |stem: &str, command: &str, stderr: &str, status: u8, line: u32| {
        vitest_shell(
            command,
            stderr,
            status,
            &format!("{stem}.test.ts:10:41"),
            &format!("{stem}.test.ts:{line}:10"),
        )
    };
    vec![
        (
            "GNU cat of a missing fixture: No such file",
            shell(
                "shell-cat-missing",
                "cat boneli-absent.txt",
                "cat: boneli-absent.txt: No such file or directory",
                1,
                14,
            ),
        ),
        (
            "dash running a missing script: No such file",
            shell(
                "shell-sh-missing",
                "sh ./boneli-absent.sh",
                "sh: 0: cannot open ./boneli-absent.sh: No such file",
                2,
                14,
            ),
        ),
        (
            "dash running a missing tool: : not found",
            shell(
                "shell-exec-missing",
                "./boneli-absent-tool",
                "/bin/sh: 1: ./boneli-absent-tool: not found",
                127,
                14,
            ),
        ),
        (
            "bash running a missing tool: command not found",
            shell(
                "shell-bash-missing",
                "bash -c boneli-absent-tool",
                "bash: line 1: boneli-absent-tool: command not found",
                127,
                14,
            ),
        ),
        (
            "dash writing into a missing folder: Directory nonexistent",
            shell(
                "shell-redirect-missing",
                "echo 2 > boneli-absent/out && echo 2",
                "/bin/sh: 1: cannot create boneli-absent/out: Directory nonexistent",
                2,
                14,
            ),
        ),
        (
            "dash entering a missing folder: can't cd to",
            shell(
                "shell-cd-missing",
                "cd boneli-absent && echo 2",
                "/bin/sh: 1: cd: can't cd to boneli-absent",
                2,
                14,
            ),
        ),
        (
            "GNU ls of a file as a folder: Not a directory",
            shell(
                "shell-not-dir",
                &format!("ls {dir}shell-not-dir.test.ts/"),
                &format!("ls: cannot access '{dir}shell-not-dir.test.ts/': Not a directory"),
                2,
                14,
            ),
        ),
        (
            "GNU cat of a folder: Is a directory",
            shell(
                "shell-is-dir",
                &format!("cat {here}"),
                &format!("cat: {here}: Is a directory"),
                1,
                14,
            ),
        ),
        (
            "GNU mkdir of a folder that is there: File exists",
            shell(
                "shell-exists",
                &format!("mkdir {here}"),
                &format!("mkdir: cannot create directory '{here}': File exists"),
                1,
                14,
            ),
        ),
        (
            "bash under set -C: cannot overwrite existing file",
            shell(
                "shell-bash-noclobber",
                &format!("bash -c \"set -C; echo 2 > {dir}shell-bash-noclobber.test.ts\""),
                &format!(
                    "bash: line 1: {dir}shell-bash-noclobber.test.ts: cannot overwrite existing \
                     file"
                ),
                1,
                14,
            ),
        ),
        (
            "GNU rmdir of a folder that is not empty: Directory not empty",
            shell(
                "shell-not-empty",
                "rmdir /tmp/boneli-Yz9i4t",
                "rmdir: failed to remove '/tmp/boneli-Yz9i4t': Directory not empty",
                1,
                16,
            ),
        ),
        (
            "GNU cat through a link loop: Too many levels of symbolic links",
            shell(
                "shell-loop",
                "cat /tmp/boneli-oyVlV3/a",
                "cat: /tmp/boneli-oyVlV3/a: Too many levels of symbolic links",
                1,
                17,
            ),
        ),
        (
            "dash running a file without its exec bit: Permission denied",
            shell(
                "shell-not-executable",
                "/tmp/boneli-OoHkdB/tool",
                "/bin/sh: 1: /tmp/boneli-OoHkdB/tool: Permission denied",
                126,
                16,
            ),
        ),
        (
            "GNU ln of a folder: hard link not allowed for directory",
            shell(
                "shell-link-dir",
                &format!("ln {here} {dir}boneli-link"),
                &format!("ln: {here}: hard link not allowed for directory"),
                1,
                14,
            ),
        ),
        (
            "busybox reading a missing fixture: no such file",
            shell(
                "shell-busybox-missing",
                "cat < boneli-absent.txt",
                "sh: can't open boneli-absent.txt: no such file",
                1,
                14,
            ),
        ),
        (
            "busybox writing into a missing folder: nonexistent directory",
            shell(
                "shell-busybox-redirect",
                "echo 2 > boneli-absent/out",
                "sh: can't create boneli-absent/out: nonexistent directory",
                1,
                14,
            ),
        ),
        (
            "musl cat through a link loop: Symbolic link loop",
            shell(
                "shell-musl-loop",
                "cat /tmp/boneli-oyVlV3/a",
                "cat: can't open '/tmp/boneli-oyVlV3/a': Symbolic link loop",
                1,
                17,
            ),
        ),
        (
            "busybox ln of a folder: Operation not permitted",
            shell(
                "shell-busybox-link-dir",
                &format!("ln {here} {dir}boneli-link"),
                &format!("ln: {dir}boneli-link: Operation not permitted"),
                1,
                14,
            ),
        ),
    ]
}

/// The child's error of a missing fixture caught by a matcher or an
/// `assert`: vitest's `.not.toThrow()` (its message cut short before the
/// child's words), jest's `.not.toThrow()` and Node's
/// `assert.doesNotThrow`, then the error thrown under jest and Node.
fn shell_error_other_runners() -> Vec<(&'static str, CaseFailure)> {
    let (_, frame) = FS_SCRATCH;
    let child = "Command failed: cat boneli-absent.txt\ncat: boneli-absent.txt: No such file or \
                 directory\n";
    let unwanted = format!("Got unwanted exception.\nActual message: \"{child}\"");
    vec![
        (
            "vitest: not.toThrow",
            failure(
                Some("AssertionError"),
                Some(
                    "expected [Function] to not throw an error but 'Error: Command failed: cat \
                     boneli-abs\u{2026}' was thrown",
                ),
                &format!(
                    "\nAssertionError: expected [Function] to not throw an error but 'Error: \
                     Command failed: cat boneli-abs\u{2026}' was thrown\n\n- \
                     Expected:\nundefined\n\n+ Received:\n\"Error: {child}\"\n\n \u{276f} \
                     {frame}shell-not-to-throw.test.ts:14:49\n            "
                ),
            ),
        ),
        (
            "jest: not.toThrow",
            jest_failure(&format!(
                "Error: expect(received).not.toThrow()\n\nError name:    \"Error\"\nError \
                 message: \"{child}\"\n\n      3 | describe(\"shape\", () => {{\n      4 |   \
                 test(\"cats a fixture the base lacks inside not.toThrow\", () => {{\n    > 5 \
                 |     expect(() => execSync(\"cat boneli-absent.txt\", {{ cwd: __dirname, \
                 stdio: \"pipe\" }})).not.toThrow();\n        |                  ^\n      6 |   \
                 }});\n      7 | }});\n      8 |\n\n      at \
                 scratch/shell-not-to-throw.test.js:5:18"
            )),
        ),
        (
            "Node: assert.doesNotThrow",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Got unwanted exception.Actual message: &quot;Command failed: cat \
                     boneli-absent.txtcat: boneli-absent.txt: No such file or directory&quot;",
                ),
                &format!(
                    "\n[Error [ERR_TEST_FAILURE]: {unwanted}] {{\n  code: 'ERR_TEST_FAILURE',\n  \
                     failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                     Got unwanted exception.\n  Actual message: \"{child}\"\n      at \
                     TestContext.<anonymous> \
                     (/workspace/scratch/shell-does-not-throw.test.js:6:10) {{\n    \
                     generatedMessage: false,\n    code: 'ERR_ASSERTION',\n    actual: Error: \
                     {child}\n        at genericNodeError (node:internal/errors:983:15)\n  \
                     }}\n}}\n\t\t"
                ),
            ),
        ),
        (
            "jest: thrown inside the case",
            jest_failure(&format!(
                "Error: {child}\n    at genericNodeError (node:internal/errors:983:15)\n    at \
                 Object.<anonymous> (/workspace/scratch/shell-thrown.test.js:5:12)"
            )),
        ),
        (
            "Node: thrown inside the case",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Command failed: cat boneli-absent.txtcat: boneli-absent.txt: No such file \
                     or directory",
                ),
                &format!(
                    "\n[Error [ERR_TEST_FAILURE]: {child}] {{\n  code: 'ERR_TEST_FAILURE',\n  \
                     failureType: 'testCodeFailure',\n  cause: Error: {child}\n      at \
                     genericNodeError (node:internal/errors:983:15)\n      at \
                     TestContext.<anonymous> (/workspace/scratch/shell-thrown.test.js:6:22) \
                     {{\n    status: 1,\n    signal: null\n  }}\n}}\n\t\t"
                ),
            ),
        ),
    ]
}

/// #374, review run 1: a missing fixture, a missing script or tool, a
/// file without its exec bit and every other tree difference of the rule,
/// met by a child process, reads "other" by the child's words alone, so
/// its file is `Errored`, and R and C that hold it judge no fix even when
/// A and A' pass: a fix made of the test and the file no longer passes.
#[test]
fn shell_error_is_no_assertion() {
    let p = rel(REPRO);
    let passed = report(
        ExitStatus::Code(0),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
        ],
    );
    for (what, failure) in vitest_shell_errors() {
        assert!(
            !SYSTEM_ERROR_CODES
                .iter()
                .any(|code| failure.text.contains(code)),
            "{what}: holds a code"
        );
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
        let r = one_failure(failure);
        assert_eq!(file_status(&r, &p), TestStatus::Errored, "{what}");
        assert_eq!(
            fix_status(&r, &r, FixRuns::Ran(&passed, &passed), &p),
            TestStatus::Unknown,
            "{what}"
        );
    }
}

/// #374, review run 1: each word of [`SYSTEM_ERROR_PHRASES`] reads "other"
/// on its own: every vector of [`vitest_shell_errors`] holds exactly one,
/// and every word is held by one of them, in its message and its text.
/// Every word ends with a word byte, which the whole-word check assumes.
#[test]
fn every_shell_word_is_measured() {
    let vectors = vitest_shell_errors();
    for word in SYSTEM_ERROR_PHRASES {
        assert!(
            word.bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "{word:?}: ends with no word byte"
        );
        assert!(
            vectors.iter().any(|(_, f)| f.text.contains(word)
                && f.message.as_deref().is_some_and(|m| m.contains(word))),
            "{word:?}: no vector"
        );
    }
    for (what, failure) in &vectors {
        let held: Vec<&str> = SYSTEM_ERROR_PHRASES
            .into_iter()
            .filter(|w| failure.text.contains(w))
            .collect();
        assert_eq!(held.len(), 1, "{what}: {held:?}");
    }
}

/// #374, review run 1: the child's words count for every runner and when
/// a matcher or an `assert` caught the error: vitest's `.not.toThrow()`
/// (the words in the text only, past vitest's cut), jest's `.not.toThrow()`
/// (no message attribute) and Node's `assert.doesNotThrow` (its message
/// attribute with the line breaks gone) were assertions; the thrown forms
/// under jest and Node were "other" already and stay so.
#[test]
fn shell_error_for_every_runner() {
    let file = rel(REPRO);
    for (what, failure) in shell_error_other_runners() {
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
        assert_eq!(
            file_status(&one_failure(failure), &file),
            TestStatus::Errored,
            "{what}"
        );
    }
}

/// #374, review run 1: the child's words count in the message or in the
/// text, as a code does: past vitest's cut they are in the text only, and
/// a word only in the message attribute (no such report measured) reads
/// "other" as well.
#[test]
fn shell_word_reads_message_and_text() {
    let in_message = failure(
        Some("Error"),
        Some("Command failed: ./tool.sh /bin/sh: 1: ./tool.sh: Permission denied "),
        "\nError: Command failed: ./tool.sh\n \u{276f} t/x.test.ts:3:9\n",
    );
    assert_eq!(failure_ended(&in_message), Ended::Other, "the message only");
    let in_text = failure(
        Some("AssertionError"),
        Some(
            "expected [Function] to not throw an error but 'Error: Command failed: ./to\u{2026}' was thrown",
        ),
        "\nAssertionError: expected [Function] to not throw an error\n\n+ Received:\n\"Error: \
         Command failed: ./tool.sh\n/bin/sh: 1: ./tool.sh: Permission denied\n\"\n",
    );
    assert_eq!(failure_ended(&in_text), Ended::Other, "the text only");
}

/// #374, review run 1: a word of [`SYSTEM_ERROR_PHRASES`] counts as a
/// whole word, case and all, as a code does: not glued to a word byte at
/// an edge that is a word byte. `: not found` starts with `:`, so any byte
/// may come before it (dash's `./tool: not found`). A product's own `not
/// found` without the colon stays an assertion (the measured control).
#[test]
fn shell_word_is_a_whole_word() {
    let with = |text: &str| failure(Some("AssertionError"), Some("expected 1 to be 2"), text);
    for text in [
        "No such file",
        "x: No such file or directory",
        "sh: 1: ./tool.sh: not found",
        "tool.sh: not found\n",
        "x\u{e9}Permission denied",
        "(File exists)",
        "'Is a directory'",
        "can't cd to dir",
    ] {
        assert_eq!(failure_ended(&with(text)), Ended::Other, "{text:?}");
    }
    for text in [
        "XNo such file",
        "No such filesystem",
        "No_such file",
        "NO SUCH FILE",
        "tool.sh: not founder",
        "tool.sh:not found",
        "Booking not found",
        "Permission denied_x",
        "permission denied",
        "Filexists",
        "commandnot found",
        "can't cd tour",
    ] {
        assert_eq!(failure_ended(&with(text)), Ended::Assertion, "{text:?}");
    }
    let product = vitest_caught(
        "expected 'Booking not found' to be 'y' // Object.is equality",
        "\n\nExpected: \"y\"\nReceived: \"Booking not found\"\n",
        "not-found-word.test.ts:14:31",
    );
    assert_eq!(failure_ended(&product), Ended::Assertion, "the control");
}

/// #374, review run 1: a false refusal the words accept, which fails
/// closed: a product message holding one, compared by a failed matcher
/// (`expect(message).toBe("Permission denied")`), reads "other". 0 such
/// tests in ADR-109 D4's corpus.
#[test]
fn shell_word_in_a_value_is_refused() {
    let value = vitest_caught(
        "expected 'Forbidden' to be 'Permission denied' // Object.is equality",
        "\n\nExpected: \"Permission denied\"\nReceived: \"Forbidden\"\n",
        "word-value.test.ts:14:22",
    );
    assert_eq!(failure_ended(&value), Ended::Other);
    assert_eq!(
        file_status(&one_failure(value), &rel(REPRO)),
        TestStatus::Errored
    );
}

// #374, review run 2: a child whose standard error never reaches the
// error. With `stdio: "inherit"` the child writes to the runner's own
// stream, with `2>&1` and no `encoding` its words are in a `stdout` that
// vitest writes as `'<Buffer(44) ...>'`, and with standard error ignored
// they are gone, so Node's `Command failed: <command>` is all the report
// holds (ADR-109, D3). The vectors are real ones, as the reader gives
// them, from the reports of vitest 4.1.8 on node:22 and 4.1.12 on node:24
// (the same in both), jest 29.7.0 and Node 22.23.4's runner on node:22,
// each run on a shape file in a container with no network; paths are
// rewritten to Documenso's scratch folder in the pod and the fixtures'
// `scratch/`, stacks are cut as above.

/// vitest: a child that failed with `status` and with its standard error
/// kept out of the error, thrown inside the case; `output` is what vitest
/// serializes for the child's three streams.
fn vitest_child(command: &str, status: u8, output: [&str; 3], at: &str) -> CaseFailure {
    let [stdin, stdout, stderr] = output;
    vitest_thrown(
        &format!("Command failed: {command}"),
        at,
        &format!(
            "status: {status}, signal: null, output: [ {stdin}, {stdout}, {stderr} ], pid: 34, \
             stdout: {stdout}, stderr: {stderr}"
        ),
    )
}

/// The child failures of review run 2 under every runner, none holding a
/// code or a word of the rule: vitest's thrown forms (standard error
/// inherited, merged into `stdout`, ignored, and a script run by `sh`
/// with it inherited), the same caught by `.not.toThrow()` (merged and
/// inherited), by `toThrow("Invalid")` and by `.resolves` around `exec`;
/// jest's `.not.toThrow()`, `toThrow` and `.resolves`; Node's
/// `assert.doesNotThrow` and `assert.throws`.
fn child_failed_errors() -> Vec<(&'static str, CaseFailure)> {
    let (_, frame) = FS_SCRATCH;
    let merged = "cat boneli-absent.txt 2>&1";
    let unwanted = |command: &str| {
        let actual =
            format!("Got unwanted exception.\nActual message: \"Command failed: {command}\"");
        failure(
            Some("testCodeFailure"),
            Some(&format!(
                "Got unwanted exception.Actual message: &quot;Command failed: {command}&quot;"
            )),
            &format!(
                "\n[Error [ERR_TEST_FAILURE]: {actual}] {{\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: Got \
                 unwanted exception.\n  Actual message: \"Command failed: {command}\"\n      at \
                 TestContext.<anonymous> (/workspace/scratch/child-does-not-throw.test.js:6:10) \
                 {{\n    generatedMessage: false,\n    code: 'ERR_ASSERTION',\n    actual: Error: \
                 Command failed: {command}\n        at genericNodeError \
                 (node:internal/errors:983:15)\n  }}\n}}\n\t\t"
            ),
        )
    };
    vec![
        (
            "vitest: standard error inherited",
            vitest_child(
                "cat boneli-absent.txt",
                1,
                ["null", "null", "null"],
                "child-inherit.test.ts:14:10",
            ),
        ),
        (
            "vitest: standard error merged into stdout, no encoding",
            vitest_child(
                merged,
                1,
                ["null", "'<Buffer(44) ...>'", "'<Buffer(0) ...>'"],
                "child-merged.test.ts:14:10",
            ),
        ),
        (
            "vitest: standard error ignored",
            vitest_child(
                "cat boneli-absent.txt",
                1,
                ["null", "'<Buffer(0) ...>'", "null"],
                "child-ignored.test.ts:14:10",
            ),
        ),
        (
            "vitest: a script run by sh, standard error inherited",
            vitest_child(
                "sh ./boneli-absent.sh",
                2,
                ["null", "null", "null"],
                "child-sh-inherit.test.ts:14:3",
            ),
        ),
        (
            "vitest: not.toThrow, merged",
            vitest_caught(
                "expected [Function] to not throw an error but 'Error: Command failed: cat \
                 boneli-abs\u{2026}' was thrown",
                &format!(
                    "\n\n- Expected:\nundefined\n\n+ Received:\n\"Error: Command failed: \
                     {merged}\"\n"
                ),
                "child-not-to-throw.test.ts:14:49",
            ),
        ),
        (
            "vitest: not.toThrow, inherited",
            vitest_caught(
                "expected [Function] to not throw an error but 'Error: Command failed: cat \
                 boneli-abs\u{2026}' was thrown",
                "\n\n- Expected:\nundefined\n\n+ Received:\n\"Error: Command failed: cat \
                 boneli-absent.txt\"\n",
                "child-not-to-throw-inherit.test.ts:14:49",
            ),
        ),
        (
            "vitest: toThrow(\"Invalid\"), inherited",
            vitest_caught(
                "expected [Function] to throw error including 'Invalid' but got 'Command \
                 failed: cat boneli-absent.txt'",
                "\n\nExpected: \"Invalid\"\nReceived: \"Command failed: cat \
                 boneli-absent.txt\"\n",
                "child-to-throw.test.ts:14:49",
            ),
        ),
        (
            "vitest: resolves around exec, merged",
            failure(
                Some("AssertionError"),
                Some(
                    "promise rejected \"Error: Command failed: cat boneli-absent.txt 2>\u{2026} \
                     { \u{2026}(6) }\" instead of resolving",
                ),
                &format!(
                    "\nAssertionError: promise rejected \"Error: Command failed: cat \
                     boneli-absent.txt 2>\u{2026} {{ \u{2026}(6) }}\" instead of resolving\n \
                     \u{276f} {frame}child-resolves.test.ts:14:49\n\nCaused by: Error: Command \
                     failed: {merged}\n\n{}\nSerialized Error: {{ code: 1, killed: false, \
                     signal: null, cmd: '{merged}' }}\n            ",
                    vitest_rule()
                ),
            ),
        ),
        (
            "jest: not.toThrow, inherited",
            jest_failure(
                "Error: expect(received).not.toThrow()\n\nError name:    \"Error\"\nError \
                 message: \"Command failed: cat boneli-absent.txt\"\n\n      4 |   test(\"cats \
                 a fixture the base lacks inside not.toThrow\", () => {\n    > 5 |     \
                 expect(() => execSync(\"cat boneli-absent.txt\", { cwd: __dirname, stdio: \
                 \"inherit\" })).not.toThrow();\n        |                  ^\n\n      at \
                 scratch/child-not-to-throw.test.js:5:18",
            ),
        ),
        (
            "jest: toThrow, inherited",
            jest_failure(
                "Error: expect(received).toThrow(expected)\n\nExpected substring: \
                 \"Invalid\"\nReceived message:   \"Command failed: cat boneli-absent.txt\"\n\n \
                 at scratch/child-to-throw.test.js:5:18",
            ),
        ),
        (
            "jest: resolves around exec, merged",
            jest_failure(&format!(
                "Error: expect(received).resolves.toBeDefined()\n\nReceived promise rejected \
                 instead of resolved\nRejected to value: [Error: Command failed: {merged}\n]\n\n \
                 at scratch/child-resolves.test.js:5:18"
            )),
        ),
        (
            "Node: assert.doesNotThrow, inherited",
            unwanted("cat boneli-absent.txt"),
        ),
        ("Node: assert.doesNotThrow, merged", unwanted(merged)),
        (
            "Node: assert.throws, inherited",
            failure(
                Some("testCodeFailure"),
                Some(
                    "The input did not match the regular expression /Invalid/. Input:'Error: \
                     Command failed: cat boneli-absent.txt'",
                ),
                "\n[Error [ERR_TEST_FAILURE]: The input did not match the regular expression \
                 /Invalid/. Input:\n\n'Error: Command failed: cat boneli-absent.txt'\n] {\n  \
                 code: 'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  cause: \
                 AssertionError [ERR_ASSERTION]: The input did not match the regular expression \
                 /Invalid/. Input:\n  \n  'Error: Command failed: cat boneli-absent.txt'\n  \n    \
                 generatedMessage: true,\n    code: 'ERR_ASSERTION',\n    actual: Error: Command \
                 failed: cat boneli-absent.txt\n    expected: /Invalid/,\n    operator: \
                 'throws'\n  }\n}\n\t\t",
            ),
        ),
    ]
}

/// #374, review run 2: a child's error whose standard error never reached
/// it holds no code and no word of the rule, only Node's prefix; it reads
/// "other" under every runner, thrown or caught, so its file is `Errored`,
/// and R and C that hold it judge no fix even when A and A' pass: a fix
/// made of the test and the fixture or the script no longer passes.
#[test]
fn child_failed_without_its_words_is_no_assertion() {
    let p = rel(REPRO);
    let passed = report(
        ExitStatus::Code(0),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
        ],
    );
    for (what, failure) in child_failed_errors() {
        let held = |s: &str| {
            failure.text.contains(s) || failure.message.as_deref().is_some_and(|m| m.contains(s))
        };
        assert!(
            !SYSTEM_ERROR_CODES
                .iter()
                .chain(SYSTEM_ERROR_PHRASES.iter())
                .any(|w| held(w)),
            "{what}: holds a code or a word"
        );
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
        let r = one_failure(failure);
        assert_eq!(file_status(&r, &p), TestStatus::Errored, "{what}");
        assert_eq!(
            fix_status(&r, &r, FixRuns::Ran(&passed, &passed), &p),
            TestStatus::Unknown,
            "{what}"
        );
    }
}

/// #374, review runs 2 and 3: Node's prefix counts where Node's message
/// starts: at the start of the message or the text, after `Error: ` (the
/// error's name, also inside `[Error: ` and `cause: Error: `), after a
/// quote that opens a matcher's or an `assert`'s value, whatever comes
/// before the quote, and after `: ` or a line break, where a test's own
/// helper puts it (review run 3). Anywhere else, inside a sentence with no
/// colon before it, after another error's name, in another case or
/// without its colon and space it stays an assertion: a product's
/// `Command failed for 2 workspace(s)` is not Node's prefix. Nor is execa's
/// `Command failed with exit code 1: `, which is read by a rule of its own
/// (#396, `execa_forms_are_no_assertion`).
#[test]
fn child_failed_prefix_is_anchored() {
    let with = |text: &str| failure(Some("AssertionError"), Some("expected 1 to be 2"), text);
    for text in [
        "Command failed: cat x",
        "\nError: Command failed: cat x",
        "x Error: Command failed: cat x",
        "[Error: Command failed: cat x\n]",
        "cause: Error: Command failed: cat x",
        "'Command failed: cat x'",
        "Received: \"Command failed: cat x\"",
        "Input:'Error: Command failed: cat x'",
        "got'Command failed: cat x'",
        "got\"Command failed: cat x\"",
        "\nCommand failed: cat x",
        "setup\nCommand failed: cat x",
        "\r\nCommand failed: cat x",
        "x: Command failed: cat x",
        "fixture step failed: Command failed: cat x",
        "'fixture step failed: Command failed: cat x'",
        "error: Command failed: cat x",
        "ERROR: Command failed: cat x",
        "Error: x: Command failed: cat x",
        "AssertionError: x: Command failed: cat x",
        "x : Command failed: cat x",
    ] {
        assert_eq!(failure_ended(&with(text)), Ended::Other, "{text:?}");
    }
    for text in [
        "Deploy Command failed: cat x",
        "XCommand failed: cat x",
        "AssertionError: Command failed: cat x",
        "TypeError: Command failed: cat x",
        "\nAssertionError: Command failed: cat x",
        "x: AssertionError: Command failed: cat x",
        "xError: Command failed: cat x",
        "_Error: Command failed: cat x",
        "x:Command failed: cat x",
        "x;Command failed: cat x",
        "Error:Command failed: cat x",
        "Error:  Command failed: cat x",
        "`Command failed: cat x`",
        "(Command failed: cat x)",
        "command failed: cat x",
        "COMMAND FAILED: cat x",
        "'Command failed:cat x'",
        "'Command failed : cat x'",
        "'Command failed for 2 workspace(s)'",
        "Command failed for 2 workspace(s). See the workspace errors above.",
        "'Command failed'",
        "Command failed",
    ] {
        assert_eq!(failure_ended(&with(text)), Ended::Assertion, "{text:?}");
    }
}

/// #374, review run 2: the prefix counts in the message or in the text:
/// past vitest's cut only the text may keep it, and jest has no message.
#[test]
fn child_failed_reads_message_and_text() {
    let in_message = failure(
        Some("Error"),
        Some("Command failed: cat boneli-absent.txt"),
        "\n \u{276f} t/x.test.ts:3:9\n",
    );
    assert_eq!(failure_ended(&in_message), Ended::Other, "the message only");
    let in_text = failure(
        Some("AssertionError"),
        Some("expected [Function] to not throw an error"),
        "\n\n+ Received:\n\"Error: Command failed: cat boneli-absent.txt\"\n",
    );
    assert_eq!(failure_ended(&in_text), Ended::Other, "the text only");
}

// #374, review run 3: a test's own helper that puts Node's message inside
// a sentence of its own, the ordinary rethrow with context
// (`` throw new Error(`fixture step failed: ${e.message}`) ``) or a header
// line before it (`` `setup\n${e.message}` ``), with the child's standard
// error inherited. The prefix then follows `: ` or a line break. The
// vectors are real ones, as the reader gives them, from the report of
// vitest 4.1.12 on node:24 (no network, `CI=true`); stacks as vitest
// writes them.

/// The four wrapped forms of review run 3: thrown, inside
/// `.not.toThrow()` (a script the base lacks), as a header line, and
/// inside Node's `assert.doesNotThrow`.
fn child_wrapped_errors() -> Vec<(&'static str, CaseFailure)> {
    vec![
        (
            "a wrapped rethrow, thrown",
            failure(
                Some("Error"),
                Some("fixture step failed: Command failed: cat fixture.txt"),
                "\nError: fixture step failed: Command failed: cat fixture.txt\n \u{276f} run \
                 t/wrap.test.js:9:21\n \u{276f} t/wrap.test.js:15:36\n            ",
            ),
        ),
        (
            "a wrapped rethrow inside not.toThrow",
            failure(
                Some("AssertionError"),
                Some(
                    "expected [Function] to not throw an error but 'Error: fixture step failed: \
                     Command f\u{2026}' was thrown",
                ),
                "\nAssertionError: expected [Function] to not throw an error but 'Error: fixture \
                 step failed: Command f\u{2026}' was thrown\n\n- Expected:\nundefined\n\n+ \
                 Received:\n\"Error: fixture step failed: Command failed: sh ./gen.sh\"\n\n \
                 \u{276f} t/wrap.test.js:34:80\n            ",
            ),
        ),
        (
            "a header line before Node's message, thrown",
            failure(
                Some("Error"),
                Some("setup Command failed: cat fixture.txt"),
                "\nError: setup\nCommand failed: cat fixture.txt\n \u{276f} \
                 t/wrap.test.js:48:21\n            ",
            ),
        ),
        (
            "a wrapped rethrow inside assert.doesNotThrow",
            failure(
                Some("AssertionError"),
                Some(
                    "Got unwanted exception. Actual message: \"fixture step failed: Command \
                     failed: cat fixture.txt\"",
                ),
                "\nAssertionError: Got unwanted exception.\nActual message: \"fixture step \
                 failed: Command failed: cat fixture.txt\"\n\nsimple\n\n \u{276f} \
                 t/wrap.test.js:55:49\n            ",
            ),
        ),
    ]
}

/// #374, review run 3: Node's message inside a helper's own sentence holds
/// no code and no word of the rule, only the prefix after `: ` or a line
/// break; it reads "other", so its file is `Errored`, and R and C that hold
/// it judge no fix even when A and A' pass: a fix of the test plus the
/// fixture or the script no longer passes.
#[test]
fn child_failed_inside_a_sentence_is_no_assertion() {
    let p = rel(REPRO);
    let passed = report(
        ExitStatus::Code(0),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
        ],
    );
    for (what, failure) in child_wrapped_errors() {
        let held = |s: &str| {
            failure.text.contains(s) || failure.message.as_deref().is_some_and(|m| m.contains(s))
        };
        assert!(
            !SYSTEM_ERROR_CODES
                .iter()
                .chain(SYSTEM_ERROR_PHRASES.iter())
                .any(|w| held(w)),
            "{what}: holds a code or a word"
        );
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
        let r = one_failure(failure);
        assert_eq!(file_status(&r, &p), TestStatus::Errored, "{what}");
        assert_eq!(
            fix_status(&r, &r, FixRuns::Ran(&passed, &passed), &p),
            TestStatus::Unknown,
            "{what}"
        );
    }
}

/// #374, review run 2, measured controls: a product's sentences that hold
/// the words without Node's form stay assertions under vitest, the
/// reviewer's run 2 vectors aside (`Deploy Command failed: x` as a value,
/// and a product's `Command failed for 2 workspace(s)` that `toThrow`
/// expected with another count). The third of them, a thrown error in
/// execa's form, was one too until #396 (ADR-118) and reads "other". A value that starts with the prefix
/// reads "other", failing closed: 0 such tests in D4's corpus.
#[test]
fn child_failed_controls() {
    let file = rel(REPRO);
    for (what, control) in [
        (
            "a value with the words inside it",
            vitest_caught(
                "expected 'Deploy Command failed: x' to be 'y' // Object.is equality",
                "\n\nExpected: \"y\"\nReceived: \"Deploy Command failed: x\"\n",
                "prefix-mid-value.test.ts:14:62",
            ),
        ),
        (
            "a product's count of failed workspaces",
            vitest_caught(
                "expected [Function] to throw error including 'Command failed for 3' but got \
                 'Command failed for 2 workspace(s)'",
                "\n\nExpected: \"Command failed for 3\"\nReceived: \"Command failed for 2 \
                 workspace(s)\"\n",
                "prefix-for.test.ts:14:105",
            ),
        ),
    ] {
        assert_eq!(failure_ended(&control), Ended::Assertion, "{what}");
        assert_eq!(
            file_status(&one_failure(control), &file),
            TestStatus::FailedOnAssertion,
            "{what}"
        );
    }
    let value = vitest_caught(
        "expected 'Command failed: x' to be 'y' // Object.is equality",
        "\n\nExpected: \"y\"\nReceived: \"Command failed: x\"\n",
        "prefix-value.test.ts:14:62",
    );
    assert_eq!(failure_ended(&value), Ended::Other);
    let execa = failure(
        Some("Error"),
        Some("Command failed with exit code 1: cat fixture.txt"),
        "\nError: Command failed with exit code 1: cat fixture.txt\n \u{276f} \
         child.test.js:20:38\n            ",
    );
    assert_eq!(failure_ended(&execa), Ended::Other, "execa's form, thrown");
}

// #396: a child run through execa whose standard error never reaches the
// error leaves execa's own sentence alone in the failure (ADR-118, D1). The
// vectors are real ones, as the reader gives them, from the reports of the
// shape files of `tests/replica/execa_shapes.rs`, each on `cat` of a missing
// fixture, a missing tool, or a child killed, past its timeout or canceled;
// stacks are cut to the shape file's frames, and an error's printed
// properties to its sentence.

/// vitest 4.1.12 on node:24 with execa 5.1.1.
fn execa_vitest() -> Vec<(&'static str, CaseFailure)> {
    vec![
        (
            "vitest, execa 5: thrown",
            failure(
                Some("Error"),
                Some("Command failed with exit code 1: cat boneli-absent.txt"),
                "\nError: Command failed with exit code 1: cat boneli-absent.txt\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:49:3\n\n\u{23af}\u{23af}\u{23af}\
                 \u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\
                 \u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\
                 \u{23af}\u{23af}\u{23af}\u{23af}\u{23af}\nSerialized Error: { \
                 shortMessage: 'Command failed with exit code 1: cat boneli-absent.txt', \
                 command: 'cat boneli-absent.txt', escapedCommand: 'cat boneli-absent.txt', \
                 exitCode: 1, signal: undefined, signalDescription: undefined, \
                 stdout: undefined, stderr: undefined, failed: true, timedOut: \
                 false, isCanceled: false, killed: false }\n            ",
            ),
        ),
        (
            "vitest, execa 5: not.toThrow",
            failure(
                Some("AssertionError"),
                Some(
                    "expected [Function s] to not throw an error but 'Error: Command \
                 failed with exit code \u{2026}' was thrown",
                ),
                "\nAssertionError: expected [Function s] to not throw an error \
                 but 'Error: Command failed with exit code \u{2026}' was thrown\n\n- \
                 Expected:\nundefined\n\n+ Received:\n\"Error: Command failed with \
                 exit code 1: cat boneli-absent.txt\"\n\n \u{276f} packages/lib/boneli-scratch/execa-0-5.\
                 1.1.test.ts:57:17\n            ",
            ),
        ),
        (
            "vitest, execa 5: toThrow",
            failure(
                Some("AssertionError"),
                Some(
                    "expected [Function s] to throw error including 'Invalid' but got \
                 'Command failed with exit code 1: cat \u{2026}'",
                ),
                "\nAssertionError: expected [Function s] to throw error including \
                 'Invalid' but got 'Command failed with exit code 1: cat \u{2026}'\n\nExpected: \
                 \"Invalid\"\nReceived: \"Command failed with exit code 1: cat \
                 boneli-absent.txt\"\n\n \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:61:13\
                 \n            ",
            ),
        ),
        (
            "vitest, execa 5: resolves",
            failure(
                Some("AssertionError"),
                Some(
                    "promise rejected \"Error: Command failed with exit code 1: c\u{2026} \
                 { \u{2026}(12) }\" instead of resolving",
                ),
                "\nAssertionError: promise rejected \"Error: Command failed with \
                 exit code 1: c\u{2026} { \u{2026}(12) }\" instead of resolving\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:65:20\n\nCaused \
                 by: Error: Command failed with exit code 1: cat boneli-absent.txt\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:65:3\n\n            ",
            ),
        ),
        (
            "vitest, execa 5: rejects.toThrow",
            failure(
                Some("AssertionError"),
                Some(
                    "expected [Function] to throw error including 'Invalid' but got \
                 'Command failed with exit code 1: cat \u{2026}'",
                ),
                "\nAssertionError: expected [Function] to throw error including \
                 'Invalid' but got 'Command failed with exit code 1: cat \u{2026}'\n\nExpected: \
                 \"Invalid\"\nReceived: \"Command failed with exit code 1: cat \
                 boneli-absent.txt\"\n\n \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:69:20\
                 \n            ",
            ),
        ),
        (
            "vitest, execa 5: assert.doesNotThrow",
            failure(
                Some("AssertionError"),
                Some(
                    "Got unwanted exception. Actual message: \"Command failed with \
                 exit code 1: cat boneli-absent.txt\"",
                ),
                "\nAssertionError: Got unwanted exception.\nActual message: \"Command \
                 failed with exit code 1: cat boneli-absent.txt\"\n\nsimple\n\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:73:10\n            ",
            ),
        ),
        (
            "vitest, execa 5: assert.rejects",
            failure(
                Some("AssertionError"),
                Some(
                    "The input did not match the regular expression /Invalid/. Input:  \
                 'Error: Command failed with exit code 1: cat boneli-absent.txt' ",
                ),
                "\nAssertionError: The input did not match the regular expression \
                 /Invalid/. Input:\n\n'Error: Command failed with exit code 1: \
                 cat boneli-absent.txt'\n\n\n- Expected:\n/Invalid/\n\n+ Received:\nError \
                 {\n  \"message\": \"Command failed with exit code 1: cat boneli-absent.txt\",\n  \
                 \"shortMessage\": \"Command failed with exit code 1: cat boneli-absent.txt\",\n}\n\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:77:3\n            ",
            ),
        ),
        (
            "vitest, execa 5: the error is undefined",
            failure(
                Some("AssertionError"),
                Some(
                    "expected Error: Command failed with exit code 1: c\u{2026} { \u{2026}(12) \
                 } to be undefined",
                ),
                "\nAssertionError: expected Error: Command failed with exit code \
                 1: c\u{2026} { \u{2026}(12) } to be undefined\n\n- Expected:\nundefined\n\n+ \
                 Received:\nError {\n  \"message\": \"Command failed with exit \
                 code 1: cat boneli-absent.txt\",\n  \"shortMessage\": \"Command \
                 failed with exit code 1: cat boneli-absent.txt\",\n}\n\n \u{276f} \
                 packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:81:26\n            ",
            ),
        ),
        (
            "vitest, execa 5: the error as a string",
            failure(
                Some("AssertionError"),
                Some(
                    "expected 'Error: Command failed with exit code \u{2026}' to be \
                 '2' // Object.is equality",
                ),
                "\nAssertionError: expected 'Error: Command failed with exit code \
                 \u{2026}' to be '2' // Object.is equality\n\nExpected: \"2\"\nReceived: \
                 \"Error: Command failed with exit code 1: cat boneli-absent.txt\"\n\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:85:34\n            ",
            ),
        ),
        (
            "vitest, execa 5: the message in a value of three lines",
            failure(
                Some("AssertionError"),
                Some(
                    "expected 'a\\nCommand failed with exit code 1: c\u{2026}' to be \
                 'a\\n2\\nb' // Object.is equality",
                ),
                "\nAssertionError: expected 'a\\nCommand failed with exit code \
                 1: c\u{2026}' to be 'a\\n2\\nb' // Object.is equality\n\n- Expected\n+ \
                 Received\n\n  a\n- 2\n+ Command failed with exit code 1: cat boneli-absent.txt\n  \
                 b\n\n \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:89:47\n            ",
            ),
        ),
        (
            "vitest, execa 5: rethrown after a dash",
            failure(
                Some("AssertionError"),
                Some(
                    "expected [Function] to not throw an error but 'Error: fixture \
                 step failed - Command \u{2026}' was thrown",
                ),
                "\nAssertionError: expected [Function] to not throw an error but \
                 'Error: fixture step failed - Command \u{2026}' was thrown\n\n- \
                 Expected:\nundefined\n\n+ Received:\n\"Error: fixture step failed \
                 - Command failed with exit code 1: cat boneli-absent.txt\"\n\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:93:77\n            ",
            ),
        ),
        (
            "vitest, execa 5: rethrown in parentheses",
            failure(
                Some("AssertionError"),
                Some(
                    "expected [Function] to not throw an error but 'Error: fixture \
                 step failed (Command f\u{2026}' was thrown",
                ),
                "\nAssertionError: expected [Function] to not throw an error but \
                 'Error: fixture step failed (Command f\u{2026}' was thrown\n\n- \
                 Expected:\nundefined\n\n+ Received:\n\"Error: fixture step failed \
                 (Command failed with exit code 1: cat boneli-absent.txt)\"\n\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:97:77\n            ",
            ),
        ),
        (
            "vitest, execa 5: rethrown by a class of its own",
            failure(
                Some("AssertionError"),
                Some(
                    "expected [Function] to not throw an error but 'StepError: Command \
                 failed with exit c\u{2026}' was thrown",
                ),
                "\nAssertionError: expected [Function] to not throw an error but \
                 'StepError: Command failed with exit c\u{2026}' was thrown\n\n- \
                 Expected:\nundefined\n\n+ Received:\n\"StepError: Command failed \
                 with exit code 1: cat boneli-absent.txt\"\n\n \u{276f} packages/lib/boneli-scratch/execa\
                 -0-5.1.1.test.ts:101:54\n            ",
            ),
        ),
        (
            "vitest, execa 5: the result object of reject: false",
            failure(
                Some("AssertionError"),
                Some(
                    "expected Error: Command failed with exit code 1: c\u{2026} { \u{2026}(12) \
                 } to match object { exitCode: +0 } (11 matching properties omitted \
                 from actual)",
                ),
                "\nAssertionError: expected Error: Command failed with exit code \
                 1: c\u{2026} { \u{2026}(12) } to match object { exitCode: +0 }\n(11 \
                 matching properties omitted from actual)\n\n- Expected\n+ Received\n\n- \
                 {\n-   \"exitCode\": 0,\n+ Error {\n+   \"exitCode\": 1,\n  }\n\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:105:24\n            ",
            ),
        ),
        (
            "vitest, execa 5: a missing tool through the shell",
            failure(
                Some("AssertionError"),
                Some(
                    "promise rejected \"Error: Command failed with exit code 127:\u{2026} \
                 { \u{2026}(12) }\" instead of resolving",
                ),
                "\nAssertionError: promise rejected \"Error: Command failed with \
                 exit code 127:\u{2026} { \u{2026}(12) }\" instead of resolving\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:109:77\n\nCaused \
                 by: Error: Command failed with exit code 127: ./boneli-absent-tool\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:109:3\n\n            ",
            ),
        ),
        (
            "vitest, execa 5: a killed child",
            failure(
                Some("AssertionError"),
                Some(
                    "promise rejected \"Error: Command was killed with SIGKILL (F\u{2026} \
                 { \u{2026}(12) }\" instead of resolving",
                ),
                "\nAssertionError: promise rejected \"Error: Command was killed \
                 with SIGKILL (F\u{2026} { \u{2026}(12) }\" instead of resolving\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:113:51\n\nCaused \
                 by: Error: Command was killed with SIGKILL (Forced termination): \
                 sh -c cat boneli-absent.txt || kill -KILL $$\n \u{276f} packages/lib/boneli-scratch/exec\
                 a-0-5.1.1.test.ts:113:3\n\n            ",
            ),
        ),
        (
            "vitest, execa 5: a child past its timeout",
            failure(
                Some("AssertionError"),
                Some(
                    "promise rejected \"Error: Command timed out after 300 millis\u{2026} \
                 { \u{2026}(13) }\" instead of resolving",
                ),
                "\nAssertionError: promise rejected \"Error: Command timed out \
                 after 300 millis\u{2026} { \u{2026}(13) }\" instead of resolving\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:117:71\n\nCaused \
                 by: Error: Command timed out after 300 milliseconds: sh -c until \
                 [ -f boneli-absent.txt ]; do sleep 0.05; done\nTimed out\n\n            ",
            ),
        ),
        (
            "vitest, execa 5: a canceled child",
            failure(
                Some("AssertionError"),
                Some(
                    "promise rejected \"Error: Command was canceled: sh -c until \u{2026} \
                 { \u{2026}(12) }\" instead of resolving",
                ),
                "\nAssertionError: promise rejected \"Error: Command was canceled: \
                 sh -c until \u{2026} { \u{2026}(12) }\" instead of resolving\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:121:27\n\nCaused \
                 by: Error: Command was canceled: sh -c until [ -f boneli-absent.txt \
                 ]; do sleep 0.05; done\n \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:121:\
                 3\n\n            ",
            ),
        ),
        (
            "vitest, execa 5: assert.doesNotReject",
            failure(
                Some("AssertionError"),
                Some(
                    "Got unwanted rejection. Actual message: \"Command failed with \
                 exit code 1: cat boneli-absent.txt\"",
                ),
                "\nAssertionError: Got unwanted rejection.\nActual message: \"Command \
                 failed with exit code 1: cat boneli-absent.txt\"\n\nsimple\n\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:129:3\n            ",
            ),
        ),
    ]
}

/// vitest 4.1.8 on node:22 with execa 9.3.0, whose errors have a name of
/// their own.
fn execa_named_vitest() -> Vec<(&'static str, CaseFailure)> {
    vec![
        (
            "vitest, execa 9: not.toThrow",
            failure(
                Some("AssertionError"),
                Some(
                    "expected [Function s] to not throw an error but 'ExecaSyncError: \
                 Command failed with e\u{2026}' was thrown",
                ),
                "\nAssertionError: expected [Function s] to not throw an error \
                 but 'ExecaSyncError: Command failed with e\u{2026}' was thrown\n\n- \
                 Expected:\nundefined\n\n+ Received:\n\"ExecaSyncError: Command \
                 failed with exit code 1: cat boneli-absent.txt\"\n\n \u{276f} \
                 packages/lib/boneli-scratch/execa-0-9.3.0.test.ts:57:17\n            ",
            ),
        ),
        (
            "vitest, execa 9: resolves",
            failure(
                Some("AssertionError"),
                Some(
                    "promise rejected \"ExecaError: Command failed with exit code\u{2026} \
                 { \u{2026}(16) }\" instead of resolving",
                ),
                "\nAssertionError: promise rejected \"ExecaError: Command failed \
                 with exit code\u{2026} { \u{2026}(16) }\" instead of resolving\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-9.3.0.test.ts:65:20\n\nCaused \
                 by: ExecaError: Command failed with exit code 1: cat boneli-absent.txt\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-9.3.0.test.ts:65:3\n\n            ",
            ),
        ),
        (
            "vitest, execa 9: assert.rejects",
            failure(
                Some("AssertionError"),
                Some(
                    "The input did not match the regular expression /Invalid/. Input:  \
                 'ExecaError: Command failed with exit code 1: cat boneli-absent.txt' ",
                ),
                "\nAssertionError: The input did not match the regular expression \
                 /Invalid/. Input:\n\n'ExecaError: Command failed with exit code \
                 1: cat boneli-absent.txt'\n\n\n- Expected:\n/Invalid/\n\n+ Received:\nExecaError \
                 {\n  \"message\": \"Command failed with exit code 1: cat boneli-absent.txt\",\n  \
                 \"shortMessage\": \"Command failed with exit code 1: cat boneli-absent.txt\",\n}\n\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-9.3.0.test.ts:77:3\n            ",
            ),
        ),
        (
            "vitest, execa 9: the error is undefined",
            failure(
                Some("AssertionError"),
                Some(
                    "expected ExecaError: Command failed with exit code\u{2026} { \u{2026}(16) \
                 } to be undefined",
                ),
                "\nAssertionError: expected ExecaError: Command failed with exit \
                 code\u{2026} { \u{2026}(16) } to be undefined\n\n- Expected:\nundefined\n\n+ \
                 Received:\nExecaError {\n  \"message\": \"Command failed with \
                 exit code 1: cat boneli-absent.txt\",\n  \"shortMessage\": \"Command \
                 failed with exit code 1: cat boneli-absent.txt\",\n}\n\n \u{276f} \
                 packages/lib/boneli-scratch/execa-0-9.3.0.test.ts:81:26\n            ",
            ),
        ),
        (
            "vitest, execa 9: the error as a string",
            failure(
                Some("AssertionError"),
                Some(
                    "expected 'ExecaError: Command failed with exit \u{2026}' to be \
                 '2' // Object.is equality",
                ),
                "\nAssertionError: expected 'ExecaError: Command failed with exit \
                 \u{2026}' to be '2' // Object.is equality\n\nExpected: \"2\"\nReceived: \
                 \"ExecaError: Command failed with exit code 1: cat boneli-absent.txt\"\n\n \
                 \u{276f} packages/lib/boneli-scratch/execa-0-9.3.0.test.ts:85:34\n            ",
            ),
        ),
        (
            "vitest, execa 9: the result object of reject: false",
            failure(
                Some("AssertionError"),
                Some(
                    "expected ExecaError: Command failed with exit code\u{2026} { \u{2026}(16) \
                 } to match object { exitCode: +0 } (15 matching properties omitted \
                 from actual)",
                ),
                "\nAssertionError: expected ExecaError: Command failed with exit \
                 code\u{2026} { \u{2026}(16) } to match object { exitCode: +0 }\n(15 \
                 matching properties omitted from actual)\n\n- Expected\n+ Received\n\n- \
                 {\n-   \"exitCode\": 0,\n+ ExecaError {\n+   \"exitCode\": 1,\n  \
                 }\n\n \u{276f} packages/lib/boneli-scratch/execa-0-9.3.0.test.ts:105:24\n            ",
            ),
        ),
    ]
}

/// jest 29.7.0 with jest-junit 17.0.0 and execa 5.1.1, on node:22.
fn execa_jest() -> Vec<(&'static str, CaseFailure)> {
    vec![
        (
            "jest, execa 5: not.toThrow",
            failure(
                None,
                None,
                "Error: expect(received).not.toThrow()\n\nError name:    \"Error\"\nError \
                 message: \"Command failed with exit code 1: cat boneli-absent.txt\"\n\n       \
                 9 | const KILLED = \"cat boneli-absent.txt || kill -KILL $$\";\n      \
                 10 | const p = () => run(\"cat\", [\"boneli-absent.txt\"], inherit);\n    \
                 > 11 | const s = () => sync(\"cat\", [\"boneli-absent.txt\"], \
                 inherit);\n         |                 ^\n      12 | const kept \
                 = () => run(\"cat\", [\"boneli-absent.txt\"], { ...inherit, reject: \
                 false });\n      13 | const caught = async () => {\n      14 |   \
                 try {\n\n      at sync (scratch/execa.test.js:11:17)\n      at \
                 Object.toThrow (scratch/execa.test.js:50:17)\n    at Object.toThrow \
                 (/workspace/scratch/execa.test.js:50:17)",
            ),
        ),
        (
            "jest, execa 5: toThrow",
            failure(
                None,
                None,
                "Error: expect(received).toThrow(expected)\n\nExpected substring: \
                 \"Invalid\"\nReceived message:   \"Command failed with exit code \
                 1: cat boneli-absent.txt\"\n\n       9 | const KILLED = \"cat \
                 boneli-absent.txt || kill -KILL $$\";\n      10 | const p = () \
                 => run(\"cat\", [\"boneli-absent.txt\"], inherit);\n    > 11 | \
                 const s = () => sync(\"cat\", [\"boneli-absent.txt\"], inherit);\n         \
                 |                 ^\n      12 | const kept = () => run(\"cat\", \
                 [\"boneli-absent.txt\"], { ...inherit, reject: false });\n      \
                 13 | const caught = async () => {\n      14 |   try {\n\n      \
                 at sync (scratch/execa.test.js:11:17)\n      at Object.toThrow \
                 (scratch/execa.test.js:54:13)\n    at Object.toThrow (/workspace/scratch/execa.test.js:5\
                 4:13)",
            ),
        ),
        (
            "jest, execa 5: resolves",
            failure(
                None,
                None,
                "Error: expect(received).resolves.toBe()\n\nReceived promise rejected \
                 instead of resolved\nRejected to value: [Error: Command failed \
                 with exit code 1: cat boneli-absent.txt]\n    at Object.expect \
                 (/workspace/scratch/execa.test.js:58:9)",
            ),
        ),
        (
            "jest, execa 5: rejects.toThrow",
            failure(
                None,
                None,
                "Error: expect(received).rejects.toThrow(expected)\n\nExpected \
                 substring: \"Invalid\"\nReceived message:   \"Command failed with \
                 exit code 1: cat boneli-absent.txt\"\n\n      60 |\n      61 | \
                 test(\"rejects.toThrow\", async () => {\n    > 62 |   await expect(p()).rejects.toThrow(\
                 \"Invalid\");\n         |   ^\n      63 | });\n      64 |\n      \
                 65 | test(\"assert.doesNotThrow\", async () => {\n\n      at Object.<anonymous> \
                 (scratch/execa.test.js:62:3)\n    at Object.toThrow (/workspace/scratch/execa.test.js:62\
                 :29)",
            ),
        ),
        (
            "jest, execa 5: the error is undefined",
            failure(
                None,
                None,
                "Error: expect(received).toBeUndefined()\n\nReceived: [Error: Command \
                 failed with exit code 1: cat boneli-absent.txt]\n    at Object.toBeUndefined \
                 (/workspace/scratch/execa.test.js:74:26)",
            ),
        ),
        (
            "jest, execa 5: the error as a string",
            failure(
                None,
                None,
                "Error: expect(received).toBe(expected) // Object.is equality\n\nExpected: \
                 \"2\"\nReceived: \"Error: Command failed with exit code 1: cat \
                 boneli-absent.txt\"\n    at Object.toBe (/workspace/scratch/execa.test.js:78:34)",
            ),
        ),
        (
            "jest, execa 5: the message in a value of three lines",
            failure(
                None,
                None,
                "Error: expect(received).toBe(expected) // Object.is equality\n\n- \
                 Expected  - 1\n+ Received  + 1\n\n  a\n- 2\n+ Command failed with \
                 exit code 1: cat boneli-absent.txt\n  b\n    at Object.toBe (/workspace/scratch/execa.te\
                 st.js:82:47)",
            ),
        ),
        (
            "jest, execa 5: rethrown after a dash",
            failure(
                None,
                None,
                "Error: expect(received).not.toThrow()\n\nError name:    \"Error\"\nError \
                 message: \"fixture step failed - Command failed with exit code \
                 1: cat boneli-absent.txt\"\n\n      84 |\n      85 | test(\"rethrown \
                 after a dash\", async () => {\n    > 86 |   expect(() => rethrow((m) \
                 => new Error(`fixture step failed - ${m}`))).not.toThrow();\n         \
                 |                               ^\n      87 | });\n      88 |\n      \
                 89 | test(\"rethrown in parentheses\", async () => {\n\n      \
                 at scratch/execa.test.js:86:31\n      at as (scratch/execa.test.js:24:11)\n      \
                 at rethrow (scratch/execa.test.js:86:16)\n      at Object.toThrow \
                 (scratch/execa.test.js:86:77)\n    at Object.toThrow (/workspace/scratch/execa.test.js:8\
                 6:77)",
            ),
        ),
        (
            "jest, execa 5: rethrown in parentheses",
            failure(
                None,
                None,
                "Error: expect(received).not.toThrow()\n\nError name:    \"Error\"\nError \
                 message: \"fixture step failed (Command failed with exit code \
                 1: cat boneli-absent.txt)\"\n\n      88 |\n      89 | test(\"rethrown \
                 in parentheses\", async () => {\n    > 90 |   expect(() => rethrow((m) \
                 => new Error(`fixture step failed (${m})`))).not.toThrow();\n         \
                 |                               ^\n      91 | });\n      92 |\n      \
                 93 | test(\"rethrown by a class of its own\", async () => {\n\n      \
                 at scratch/execa.test.js:90:31\n      at as (scratch/execa.test.js:24:11)\n      \
                 at rethrow (scratch/execa.test.js:90:16)\n      at Object.toThrow \
                 (scratch/execa.test.js:90:77)\n    at Object.toThrow (/workspace/scratch/execa.test.js:9\
                 0:77)",
            ),
        ),
        (
            "jest, execa 5: rethrown by a class of its own",
            failure(
                None,
                None,
                "Error: expect(received).not.toThrow()\n\nError name:    \"StepError\"\nError \
                 message: \"Command failed with exit code 1: cat boneli-absent.txt\"\n\n      \
                 92 |\n      93 | test(\"rethrown by a class of its own\", async \
                 () => {\n    > 94 |   expect(() => rethrow((m) => new StepError(m))).not.toThrow();\n         \
                 |                               ^\n      95 | });\n      96 |\n      \
                 97 | test(\"the result object of reject: false\", async () => \
                 {\n\n      at scratch/execa.test.js:94:31\n      at as (scratch/execa.test.js:24:11)\n      \
                 at rethrow (scratch/execa.test.js:94:16)\n      at Object.toThrow \
                 (scratch/execa.test.js:94:54)\n    at Object.toThrow (/workspace/scratch/execa.test.js:9\
                 4:54)",
            ),
        ),
        (
            "jest, execa 5: a missing tool through the shell",
            failure(
                None,
                None,
                "Error: expect(received).resolves.toBe()\n\nReceived promise rejected \
                 instead of resolved\nRejected to value: [Error: Command failed \
                 with exit code 127: ./boneli-absent-tool]\n    at Object.expect \
                 (/workspace/scratch/execa.test.js:102:9)",
            ),
        ),
        (
            "jest, execa 5: a killed child",
            failure(
                None,
                None,
                "Error: expect(received).resolves.toBe()\n\nReceived promise rejected \
                 instead of resolved\nRejected to value: [Error: Command was killed \
                 with SIGKILL (Forced termination): sh -c cat boneli-absent.txt \
                 || kill -KILL $$]\n    at Object.expect (/workspace/scratch/execa.test.js:106:9)",
            ),
        ),
        (
            "jest, execa 5: a child past its timeout",
            failure(
                None,
                None,
                "Error: expect(received).resolves.toBe()\n\nReceived promise rejected \
                 instead of resolved\nRejected to value: [Error: Command was killed \
                 with SIGTERM (Termination): sh -c until [ -f boneli-absent.txt \
                 ]; do sleep 0.05; done]\n    at Object.expect (/workspace/scratch/execa.test.\
                 js:110:9)",
            ),
        ),
        (
            "jest, execa 5: a canceled child",
            failure(
                None,
                None,
                "Error: expect(received).resolves.toBe()\n\nReceived promise rejected \
                 instead of resolved\nRejected to value: [Error: Command was canceled: \
                 sh -c until [ -f boneli-absent.txt ]; do sleep 0.05; done]\n    \
                 at Object.expect (/workspace/scratch/execa.test.js:114:9)",
            ),
        ),
    ]
}

/// Node 22's own runner with execa 5.1.1.
fn execa_node() -> Vec<(&'static str, CaseFailure)> {
    vec![
        (
            "Node, execa 5: assert.doesNotThrow",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Got unwanted exception.Actual message: &quot;Command failed with \
                 exit code 1: cat boneli-absent.txt&quot;",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Got unwanted exception.\nActual message: \
                 \"Command failed with exit code 1: cat boneli-absent.txt\"] {\n  \
                 code: 'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  \
                 cause: AssertionError [ERR_ASSERTION]: Got unwanted exception.\n  \
                 Actual message: \"Command failed with exit code 1: cat boneli-absent.txt\"\n      \
                 at TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:54:10)\n    \
                 generatedMessage: false,\n    code: 'ERR_ASSERTION',\n    actual: \
                 Error: Command failed with exit code 1: cat boneli-absent.txt\n        \
                 at s (file:///workspace/scratch/execa.nodetest.mjs:15:17)\n        \
                 at TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:54:10)\n    \
                 expected: undefined,\n    operator: 'doesNotThrow',\n    diff: \
                 'simple'\n  }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: assert.doesNotReject",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Got unwanted rejection.Actual message: &quot;Command failed with \
                 exit code 1: cat boneli-absent.txt&quot;",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Got unwanted rejection.\nActual message: \
                 \"Command failed with exit code 1: cat boneli-absent.txt\"] {\n  \
                 code: 'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  \
                 cause: AssertionError [ERR_ASSERTION]: Got unwanted rejection.\n  \
                 Actual message: \"Command failed with exit code 1: cat boneli-absent.txt\"\n      \
                 at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:58:3)\n    \
                 generatedMessage: false,\n    code: 'ERR_ASSERTION',\n    actual: \
                 Error: Command failed with exit code 1: cat boneli-absent.txt\n        \
                 at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:58:3)\n    \
                 expected: undefined,\n    operator: 'doesNotReject',\n    diff: \
                 'simple'\n  }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: assert.rejects",
            failure(
                Some("testCodeFailure"),
                Some(
                    "The input did not match the regular expression /Invalid/. Input:'Error: \
                 Command failed with exit code 1: cat boneli-absent.txt'",
                ),
                "\n[Error [ERR_TEST_FAILURE]: The input did not match the regular \
                 expression /Invalid/. Input:\n\n'Error: Command failed with exit \
                 code 1: cat boneli-absent.txt'\n] {\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                 The input did not match the regular expression /Invalid/. Input:\n  \
                 \n  'Error: Command failed with exit code 1: cat boneli-absent.txt'\n  \
                 \n      at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:6\
                 2:3)\n    generatedMessage: true,\n    code: 'ERR_ASSERTION',\n    \
                 actual: Error: Command failed with exit code 1: cat boneli-absent.txt\n        \
                 at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:62:3)\n    \
                 expected: /Invalid/,\n    operator: 'rejects',\n    diff: 'simple'\n  \
                 }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: assert.ifError",
            failure(
                Some("testCodeFailure"),
                Some(
                    "ifError got unwanted exception: Command failed with exit code \
                 1: cat boneli-absent.txt",
                ),
                "\n[Error [ERR_TEST_FAILURE]: ifError got unwanted exception: Command \
                 failed with exit code 1: cat boneli-absent.txt] {\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                 ifError got unwanted exception: Command failed with exit code \
                 1: cat boneli-absent.txt\n      at TestContext.<anonymous> (file:///workspace/scratch/ex\
                 eca.nodetest.mjs:66:10)\n      at async caught (file:///workspace/scratch/execa.nodetest\
                 .mjs:19:5)\n      at async TestContext.<anonymous> (file:///workspace/scratch/execa.node\
                 test.mjs:66:18)\n    generatedMessage: false,\n    code: 'ERR_ASSERTION',\n    \
                 actual: Error: Command failed with exit code 1: cat boneli-absent.txt\n        \
                 at async caught (file:///workspace/scratch/execa.nodetest.mjs:19:5)\n        \
                 at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:66:18)\n    \
                 expected: null,\n    operator: 'ifError',\n    diff: 'simple'\n  \
                 }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: the error is undefined",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Expected values to be strictly equal:+ actual - expected+ Error: \
                 Command failed with exit code 1: cat boneli-absent.txt+   shortMessage: \
                 'Command failed with exit code 1: cat boneli-absent.txt',+ }- \
                 undefined",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Expected values to be strictly equal:\n+ \
                 actual - expected\n\n+ Error: Command failed with exit code 1: \
                 cat boneli-absent.txt\n+     at async caught (file:///workspace/scratch/execa.nodetest.m\
                 js:19:5)\n+     at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodete\
                 st.mjs:70:22)\n+   shortMessage: 'Command failed with exit code \
                 1: cat boneli-absent.txt',\n+ }\n- undefined\n] {\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                 Expected values to be strictly equal:\n  + actual - expected\n  \
                 \n  + Error: Command failed with exit code 1: cat boneli-absent.txt\n  \
                 +     at async caught (file:///workspace/scratch/execa.nodetest.mjs:19:5)\n  \
                 +     at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:70:\
                 22)\n  +   shortMessage: 'Command failed with exit code 1: cat \
                 boneli-absent.txt',\n  + }\n  - undefined\n  \n      at TestContext.<anonymous> \
                 (file:///workspace/scratch/execa.nodetest.mjs:70:10)\n    generatedMessage: \
                 true,\n    code: 'ERR_ASSERTION',\n    actual: Error: Command \
                 failed with exit code 1: cat boneli-absent.txt\n        at async \
                 caught (file:///workspace/scratch/execa.nodetest.mjs:19:5)\n        \
                 at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:70:22)\n    \
                 expected: undefined,\n    operator: 'strictEqual',\n    diff: \
                 'simple'\n  }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: the error as a string",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Expected values to be strictly equal:+ actual - expected+ 'Error: \
                 Command failed with exit code 1: cat boneli-absent.txt'- '2'",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Expected values to be strictly equal:\n+ \
                 actual - expected\n\n+ 'Error: Command failed with exit code 1: \
                 cat boneli-absent.txt'\n- '2'\n] {\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                 Expected values to be strictly equal:\n  + actual - expected\n  \
                 \n  + 'Error: Command failed with exit code 1: cat boneli-absent.txt'\n  \
                 - '2'\n  \n      at TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mj\
                 s:74:10)\n    generatedMessage: true,\n    code: 'ERR_ASSERTION',\n    \
                 actual: 'Error: Command failed with exit code 1: cat boneli-absent.txt',\n    \
                 expected: '2',\n    operator: 'strictEqual',\n    diff: 'simple'\n  \
                 }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: the message in a value of three lines",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Expected values to be strictly equal:+ actual - expected+ 'a\\nCommand \
                 failed with exit code 1: cat boneli-absent.txt\\nb'- 'a\\n2\\nb'      \
                 ^",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Expected values to be strictly equal:\n+ \
                 actual - expected\n\n+ 'a\\nCommand failed with exit code 1: cat \
                 boneli-absent.txt\\nb'\n- 'a\\n2\\nb'\n      ^\n] {\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                 Expected values to be strictly equal:\n  + actual - expected\n  \
                 \n  + 'a\\nCommand failed with exit code 1: cat boneli-absent.txt\\nb'\n  \
                 - 'a\\n2\\nb'\n        ^\n  \n      at TestContext.<anonymous> \
                 (file:///workspace/scratch/execa.nodetest.mjs:78:10)\n    generatedMessage: \
                 true,\n    code: 'ERR_ASSERTION',\n    actual: 'a\\nCommand failed \
                 with exit code 1: cat boneli-absent.txt\\nb',\n    expected: 'a\\n2\\nb',\n    \
                 operator: 'strictEqual',\n    diff: 'simple'\n  }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: rethrown after a dash",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Got unwanted exception.Actual message: &quot;fixture step failed \
                 - Command failed with exit code 1: cat boneli-absent.txt&quot;",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Got unwanted exception.\nActual message: \
                 \"fixture step failed - Command failed with exit code 1: cat boneli-absent.txt\"] \
                 {\n  code: 'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  \
                 cause: AssertionError [ERR_ASSERTION]: Got unwanted exception.\n  \
                 Actual message: \"fixture step failed - Command failed with exit \
                 code 1: cat boneli-absent.txt\"\n      at TestContext.<anonymous> \
                 (file:///workspace/scratch/execa.nodetest.mjs:82:10)\n    generatedMessage: \
                 false,\n    code: 'ERR_ASSERTION',\n    actual: Error: fixture \
                 step failed - Command failed with exit code 1: cat boneli-absent.txt\n        \
                 at file:///workspace/scratch/execa.nodetest.mjs:82:44\n        \
                 at rethrow (file:///workspace/scratch/execa.nodetest.mjs:28:11)\n        \
                 at file:///workspace/scratch/execa.nodetest.mjs:82:29\n        \
                 at TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:82:10)\n    \
                 expected: undefined,\n    operator: 'doesNotThrow',\n    diff: \
                 'simple'\n  }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: rethrown by a class of its own",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Got unwanted exception.Actual message: &quot;Command failed with \
                 exit code 1: cat boneli-absent.txt&quot;",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Got unwanted exception.\nActual message: \
                 \"Command failed with exit code 1: cat boneli-absent.txt\"] {\n  \
                 code: 'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  \
                 cause: AssertionError [ERR_ASSERTION]: Got unwanted exception.\n  \
                 Actual message: \"Command failed with exit code 1: cat boneli-absent.txt\"\n      \
                 at TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:86:10)\n    \
                 generatedMessage: false,\n    code: 'ERR_ASSERTION',\n    actual: \
                 StepError: Command failed with exit code 1: cat boneli-absent.txt\n        \
                 at file:///workspace/scratch/execa.nodetest.mjs:86:44\n        \
                 at rethrow (file:///workspace/scratch/execa.nodetest.mjs:28:11)\n        \
                 at file:///workspace/scratch/execa.nodetest.mjs:86:29\n        \
                 at TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:86:10)\n    \
                 expected: undefined,\n    operator: 'doesNotThrow',\n    diff: \
                 'simple'\n  }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: a missing tool through the shell",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Got unwanted rejection.Actual message: &quot;Command failed with \
                 exit code 127: ./boneli-absent-tool&quot;",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Got unwanted rejection.\nActual message: \
                 \"Command failed with exit code 127: ./boneli-absent-tool\"] {\n  \
                 code: 'ERR_TEST_FAILURE',\n  failureType: 'testCodeFailure',\n  \
                 cause: AssertionError [ERR_ASSERTION]: Got unwanted rejection.\n  \
                 Actual message: \"Command failed with exit code 127: ./boneli-absent-tool\"\n      \
                 at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:90:3)\n    \
                 generatedMessage: false,\n    code: 'ERR_ASSERTION',\n    actual: \
                 Error: Command failed with exit code 127: ./boneli-absent-tool\n        \
                 at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:90:3)\n    \
                 expected: undefined,\n    operator: 'doesNotReject',\n    diff: \
                 'simple'\n  }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: a killed child",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Got unwanted rejection.Actual message: &quot;Command was killed \
                 with SIGKILL (Forced termination): sh -c cat boneli-absent.txt \
                 || kill -KILL $$&quot;",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Got unwanted rejection.\nActual message: \
                 \"Command was killed with SIGKILL (Forced termination): sh -c \
                 cat boneli-absent.txt || kill -KILL $$\"] {\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                 Got unwanted rejection.\n  Actual message: \"Command was killed \
                 with SIGKILL (Forced termination): sh -c cat boneli-absent.txt \
                 || kill -KILL $$\"\n      at async TestContext.<anonymous> (file:///workspace/scratch/ex\
                 eca.nodetest.mjs:94:3)\n    generatedMessage: false,\n    code: \
                 'ERR_ASSERTION',\n    actual: Error: Command was killed with SIGKILL \
                 (Forced termination): sh -c cat boneli-absent.txt || kill -KILL \
                 $$\n        at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.m\
                 js:94:3)\n    expected: undefined,\n    operator: 'doesNotReject',\n    \
                 diff: 'simple'\n  }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: a child past its timeout",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Got unwanted rejection.Actual message: &quot;Command timed out \
                 after 300 milliseconds: sh -c until [ -f boneli-absent.txt ]; \
                 do sleep 0.05; doneTimed out&quot;",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Got unwanted rejection.\nActual message: \
                 \"Command timed out after 300 milliseconds: sh -c until [ -f boneli-absent.txt \
                 ]; do sleep 0.05; done\nTimed out\"] {\n  code: 'ERR_TEST_FAILURE',\n  \
                 failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                 Got unwanted rejection.\n  Actual message: \"Command timed out \
                 after 300 milliseconds: sh -c until [ -f boneli-absent.txt ]; \
                 do sleep 0.05; done\n  Timed out\"\n      at async TestContext.<anonymous> \
                 (file:///workspace/scratch/execa.nodetest.mjs:98:3)\n    generatedMessage: \
                 false,\n    code: 'ERR_ASSERTION',\n    actual: Error: Command \
                 timed out after 300 milliseconds: sh -c until [ -f boneli-absent.txt \
                 ]; do sleep 0.05; done\n    Timed out\n    expected: undefined,\n    \
                 operator: 'doesNotReject',\n    diff: 'simple'\n  }\n}\n\t\t",
            ),
        ),
        (
            "Node, execa 5: a canceled child",
            failure(
                Some("testCodeFailure"),
                Some(
                    "Got unwanted rejection.Actual message: &quot;Command was canceled: \
                 sh -c until [ -f boneli-absent.txt ]; do sleep 0.05; done&quot;",
                ),
                "\n[Error [ERR_TEST_FAILURE]: Got unwanted rejection.\nActual message: \
                 \"Command was canceled: sh -c until [ -f boneli-absent.txt ]; \
                 do sleep 0.05; done\"] {\n  code: 'ERR_TEST_FAILURE',\n  failureType: \
                 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: Got \
                 unwanted rejection.\n  Actual message: \"Command was canceled: \
                 sh -c until [ -f boneli-absent.txt ]; do sleep 0.05; done\"\n      \
                 at async TestContext.<anonymous> (file:///workspace/scratch/execa.nodetest.mjs:102:3)\n    \
                 generatedMessage: false,\n    code: 'ERR_ASSERTION',\n    actual: \
                 Error: Command was canceled: sh -c until [ -f boneli-absent.txt \
                 ]; do sleep 0.05; done\n        at async TestContext.<anonymous> \
                 (file:///workspace/scratch/execa.nodetest.mjs:102:3)\n    expected: \
                 undefined,\n    operator: 'doesNotReject',\n    diff: 'simple'\n  \
                 }\n}\n\t\t",
            ),
        ),
    ]
}

/// Every measured failure only execa's own sentence can read "other".
fn execa_errors() -> Vec<(&'static str, CaseFailure)> {
    [
        execa_vitest(),
        execa_named_vitest(),
        execa_jest(),
        execa_node(),
    ]
    .concat()
}

/// #396: a child that failed through execa, thrown or caught by a matcher
/// or an `assert`, with its standard error out of the message, holds no
/// code and no word of ADR-109's rule and no Node prefix, only execa's own
/// sentence; it reads "other" under every runner, so its file is
/// `Errored`, and R and C that hold it judge no fix even when A and A'
/// pass: a fix made of the test and the script or the fixture no longer
/// passes.
#[test]
fn execa_forms_are_no_assertion() {
    let p = rel(REPRO);
    let passed = report(
        ExitStatus::Code(0),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
        ],
    );
    let all = execa_errors();
    assert_eq!(all.len(), 19 + 6 + 14 + 13);
    for (what, failure) in all {
        let held = |s: &str| {
            failure.text.contains(s) || failure.message.as_deref().is_some_and(|m| m.contains(s))
        };
        assert!(
            !SYSTEM_ERROR_CODES
                .iter()
                .chain(SYSTEM_ERROR_PHRASES.iter())
                .chain([&"Command failed: "])
                .any(|w| held(w)),
            "{what}: holds a code, a word or Node's prefix"
        );
        assert_eq!(failure_ended(&failure), Ended::Other, "{what}");
        let r = one_failure(failure);
        assert_eq!(file_status(&r, &p), TestStatus::Errored, "{what}");
        assert_eq!(
            fix_status(&r, &r, FixRuns::Ran(&passed, &passed), &p),
            TestStatus::Unknown,
            "{what}"
        );
    }
}

/// A failed `expect` whose text is `text`: an assertion unless a rule on
/// the text says otherwise.
fn execa_probe(text: &str) -> Ended {
    failure_ended(&failure(
        Some("AssertionError"),
        Some("expected 1 to be 2"),
        text,
    ))
}

/// #396: execa's sentences as its published sources write them (execa 2 to
/// 10), and near misses of each part. A sentence needs its colon and the
/// space before the command, its number, its code in capitals, its signal
/// and its closed parentheses; whatever is not one stays an assertion, and
/// no text makes the rule panic.
#[test]
fn execa_grammar_is_exact() {
    let longest = "n".repeat(100);
    let refused = [
        String::from("Command failed with exit code 1: "),
        String::from("Command failed with exit code 0: cat x"),
        String::from("Command failed with exit code 127: ./tool"),
        String::from("Command failed with exit code 255: x"),
        String::from("Command failed with exit code 3221225477: x"),
        String::from("Command failed with exit code 1 (EPIPE): cat x"),
        String::from("Command failed with exit code 127 (Unknown system error -127): x"),
        String::from("Command failed with exit code 1 (n): x"),
        format!("Command failed with exit code 1 ({longest}): x"),
        String::from("Command failed with ETIMEDOUT: x"),
        String::from("Command failed with EPIPE: x"),
        String::from("Command failed with ERR_INVALID_ARG_TYPE: x"),
        String::from("Command failed with E2BIG: x"),
        String::from("Command failed with ABORT_ERR: x"),
        String::from("Command was killed with SIGTERM: x"),
        String::from("Command was killed with SIGUSR1 (User-defined signal): x"),
        String::from("Command was killed with SIGKILL (Forced termination): sh -c x"),
        format!("Command was killed with SIGTERM ({longest}): x"),
        String::from("Command timed out after 300 milliseconds: x"),
        String::from("Command timed out after 300.5 milliseconds: x"),
        String::from("Command was canceled: x"),
        String::from("Command was gracefully canceled: x"),
        String::from("Command was gracefully canceled with exit code 0: x"),
        String::from("Command was gracefully canceled with SIGTERM (Termination): x"),
        String::from(
            "Command timed out after 300 milliseconds and was forcefully terminated after 200 \
             milliseconds: x",
        ),
        String::from(
            "Command was canceled and was forcefully terminated after 0.5 milliseconds: x",
        ),
        String::from(
            "Command was killed with SIGKILL (Forced termination) and was forcefully terminated \
             after 5000 milliseconds: x",
        ),
        String::from(
            "Command was gracefully canceled and was forcefully terminated after 200 \
             milliseconds: x",
        ),
        String::from(
            "Command failed with ECONNRESET and was forcefully terminated after 200 \
             milliseconds: x",
        ),
    ];
    for text in &refused {
        assert!(
            !SYSTEM_ERROR_CODES
                .iter()
                .chain(SYSTEM_ERROR_PHRASES.iter())
                .any(|w| text.contains(w)),
            "{text:?} holds a word of ADR-109's rule"
        );
        assert_eq!(execa_probe(text), Ended::Other, "{text:?}");
    }
    let kept = [
        String::new(),
        String::from("Command"),
        String::from("Command "),
        String::from("x Command "),
        String::from("Command failed"),
        String::from("Command failed with "),
        String::from("Command failed with exit code "),
        String::from("Command failed with exit code 1"),
        String::from("Command failed with exit code 1:"),
        String::from("Command failed with exit code: 3"),
        String::from("Command failed with exit code : x"),
        String::from("Command failed with exit code  (n): x"),
        String::from("Command failed with exit code 1:x"),
        String::from("Command failed with exit code 1:\tx"),
        String::from("Command failed with exit code 1 : x"),
        String::from("Command failed with exit code 1. See: x"),
        String::from("Command failed with exit code x: x"),
        String::from("Command failed with exit code -1: x"),
        String::from("Command failed with exit code 1.5: x"),
        String::from("Command failed with exit code 1 (): x"),
        format!("Command failed with exit code 1 ({longest}n): x"),
        String::from("Command failed with exit code 1 (a (b)): x"),
        String::from("Command failed with exit code 1 (a\nb): x"),
        String::from("Command failed with exit code 1 (a: x"),
        String::from("Command failed with exit code 1 (EPIPE)x: x"),
        String::from("Command failed with exit code 1(EPIPE): x"),
        String::from("Command failed with status 3: x"),
        String::from("Command failed with Error: x"),
        String::from("Command failed with E: x"),
        String::from("Command failed with _EPIPE: x"),
        String::from("Command failed with EPIPE (broken): x"),
        String::from("Command failed with 3: x"),
        String::from("Command failed for 2 workspace(s): x"),
        String::from("Command was killed: x"),
        String::from("Command was killed with SIG: x"),
        String::from("Command was killed with TERM: x"),
        String::from("Command was killed with SIGTERM (): x"),
        String::from("Command was killed with SIGTERM by the user: x"),
        format!("Command was killed with SIGTERM ({longest}n): x"),
        String::from("Command was canceled"),
        String::from("Command was canceled by the user: x"),
        String::from("Command was cancelled: x"),
        String::from("Command timed out: x"),
        String::from("Command timed out after 5 seconds: x"),
        String::from("Command timed out after milliseconds: x"),
        String::from("Command timed out after . milliseconds: x"),
        String::from("Command timed out after 300milliseconds: x"),
        String::from("Command was gracefully canceled with exit code: x"),
        String::from("Command was gracefully canceled with exit code : x"),
        String::from("Command was gracefully canceled with SIGTERM: x"),
        String::from("Command was gracefully stopped: x"),
        String::from("Command was canceled and was forcefully terminated: x"),
        String::from("Command was canceled and was forcefully terminated after x milliseconds: x"),
        String::from("Command was canceled and was forcefully terminated after 5 seconds: x"),
        String::from("Command  failed with exit code 1: x"),
        String::from("Command failed  with exit code 1: x"),
        String::from("Command\u{e9}failed with exit code 1: x"),
        String::from("Command failed with exit code 1\u{e9}: x"),
        String::from("Command failed with exit code \u{661}: x"),
        String::from("Command failed with exit code 1 (\u{e9}"),
    ];
    for text in &kept {
        assert_eq!(execa_probe(text), Ended::Assertion, "{text:?}");
    }
    // Every prefix of a sentence, cut at any character, is read without a
    // panic, and none but the whole of one is one.
    let whole = "Command was killed with SIGUSR1 (\u{e9}) and was forcefully terminated after 1.5 \
                 milliseconds: ";
    for (at, _) in whole.char_indices() {
        let cut = &whole[..at];
        assert_eq!(execa_probe(cut), Ended::Assertion, "{cut:?}");
    }
    assert_eq!(execa_probe(whole), Ended::Other);
}

/// #396: the sentence counts wherever it stands as a whole word on its
/// left: after white space, a quote, a bracket or any byte that is no ASCII
/// letter, digit or `_`, right after another error's name included, where
/// ADR-109's prefix does not. Forms execa never writes (another case,
/// letters of another script, another space) do not count.
#[test]
fn execa_words_are_whole() {
    let form = "Command failed with exit code 1: cat x";
    for before in [
        "",
        " ",
        "Deploy ",
        "(",
        "`",
        "'",
        "\"",
        "+ ",
        "- ",
        "\t",
        "\r\n",
        "\u{e9}",
        "\u{a0}",
        ":",
        "/",
        "Error: ",
        "ExecaError: ",
        "AssertionError: ",
        "StepError: ",
        "_Error: ",
        "fixture step failed - ",
        "SubCommand failed with exit code 1: x, ",
        "Command failed with exit code 1. ",
        "Command Command ",
    ] {
        let text = format!("{before}{form}");
        assert_eq!(execa_probe(&text), Ended::Other, "{text:?}");
    }
    for text in [
        "SubCommand failed with exit code 1: x",
        "_Command failed with exit code 1: x",
        "9Command failed with exit code 1: x",
        "nCommand failed with exit code 1: x",
        "command failed with exit code 1: x",
        "COMMAND FAILED WITH EXIT CODE 1: x",
        "Command Failed With Exit Code 1: x",
        "\u{421}ommand failed with exit code 1: x",
        "\u{ff23}ommand failed with exit code 1: x",
        "Comm\u{200b}and failed with exit code 1: x",
        "Command\u{a0}failed with exit code 1: x",
        "Command failed with exit\u{a0}code 1: x",
        "Command failed with exit code 1\u{ff1a} x",
        "Command failed with exit code 1:\u{a0}x",
        "Commands failed with exit code 1: x",
    ] {
        assert_eq!(execa_probe(text), Ended::Assertion, "{text:?}");
    }
}

/// #396: the names execa 9 and 10 give their errors, before the start of
/// their own message, count with no more of it read; a longer name, the
/// name with other words after it, and a matcher's own words about the
/// class do not.
#[test]
fn execa_errors_by_name() {
    for text in [
        "ExecaError: Command failed with exit code\u{2026} { \u{2026}(16) }",
        "expected 'ExecaSyncError: Command failed with exi\u{2026}' to be 'ok'",
        "ExecaError: Command x",
        "ExecaSyncError: Command ",
        "[ExecaError: Command failed\u{2026}]",
        "MyExecaError: x ExecaError: Command x",
        // After an escaped line break or tab, as `inspect` writes one.
        "expected 'step:\\nExecaError: Command failed wit\u{2026}' to include 'ok'",
        "expected 'step:\\nExecaSyncError: Command failed\u{2026}' to include 'ok'",
        "expected 'step:\\tExecaError: Command failed wit\u{2026}' to include 'ok'",
        "expected 'step:\\tExecaSyncError: Command failed\u{2026}' to include 'ok'",
    ] {
        assert_eq!(execa_probe(text), Ended::Other, "{text:?}");
    }
    for text in [
        "MyExecaError: Command x",
        "_ExecaError: Command x",
        "9ExecaSyncError: Command x",
        "nExecaError: Command x",
        "tExecaSyncError: Command x",
        "a\\rExecaError: Command x",
        "ExecaError: x",
        "ExecaError: command x",
        "ExecaError:Command x",
        "ExecaError: Command",
        "ExecaError",
        "execaError: Command x",
        "expected Error: boom to be an instance of ExecaError",
    ] {
        assert_eq!(execa_probe(text), Ended::Assertion, "{text:?}");
    }
}

/// #396: vitest shows a value it names in a message as 40 characters: 34
/// of an error's message after `Error: `, 30 when the error is a string,
/// and `…` for the rest. That may leave the colon without its space, or cut
/// the sentence before the colon. In an ordinary failure the diff or the
/// serialized error holds the sentence once more, but `toMatchObject` on
/// the result object of `reject: false` prints the compared properties
/// alone, and chai's own `include` and `match` print no diff, so the cut
/// sentence is then all there is (#428's review run 1). It counts after
/// `Error: ` as a whole word, once its fixed words are there and only what
/// the sentence has at that place comes before the `…`; three full stops
/// are no cut.
#[test]
fn execa_form_cut_by_vitest() {
    let longest = "n".repeat(100);
    for text in [
        "expected Error: Command failed with exit code 127:\u{2026} { \u{2026}(12) } to be 2",
        "Command failed with exit code 1:\u{2026}",
        "Command was canceled:\u{2026}",
        // The result object, as vitest 4.1.8 prints it.
        "expected Error: Command timed out after 300 millis\u{2026} { \u{2026}(13) } to match \
         object { exitCode: +0 }",
        "expected Error: Command timed out after 600000 mil\u{2026} { \u{2026}(13) } to match \
         object { exitCode: +0 }",
        "expected Error: Command was killed with SIGTERM (T\u{2026} { \u{2026}(12) } to match \
         object { exitCode: +0 }",
        "expected Error: Command failed with exit code 1 (E\u{2026} { \u{2026}(9) } to have \
         property 'exitCode' of +0, but got 1",
        // The error as a string under chai's `include` and `match`.
        "expected 'Error: Command failed with exit code \u{2026}' to include 'ok'",
        "expected 'Error: Command was killed with SIGKIL\u{2026}' to match /ok/",
        "expected 'Error: Command timed out after 300 mi\u{2026}' to include 'ok'",
        "expected 'Error: Command failed with ENAMETOOLO\u{2026}' to include 'ok'",
        "expected 'step:\\nError: Command timed out after 5\u{2026}' to include 'ok'",
        "expected 'step:\\tError: Command timed out after \u{2026}' to include 'ok'",
        // Every other place after the fixed words.
        "Error: Command failed with exit code\u{2026}",
        "Error: Command failed with exit code 1\u{2026}",
        "Error: Command failed with exit code 127 \u{2026}",
        "Error: Command failed with exit code 127 (\u{2026}",
        "Error: Command failed with exit code 1 (EPIPE)\u{2026}",
        "Error: Command failed with ERR_INVALID_AR\u{2026}",
        "Error: Command was killed with\u{2026}",
        "Error: Command was killed with \u{2026}",
        "Error: Command was killed with SI\u{2026}",
        "Error: Command was killed with SIG\u{2026}",
        "Error: Command was killed with SIGTERM \u{2026}",
        "Error: Command was killed with SIGTERM (Termination)\u{2026}",
        "Error: Command timed out after\u{2026}",
        "Error: Command timed out after 300\u{2026}",
        "Error: Command timed out after 300.5 \u{2026}",
        "Error: Command timed out after 300 milliseconds\u{2026}",
        &format!("Error: Command was killed with SIGTERM ({longest}\u{2026}"),
        "Error: Command timed out after a while, Error: Command timed out after 5\u{2026}",
    ] {
        assert_eq!(execa_probe(text), Ended::Other, "{text:?}");
    }
    for text in [
        // No `Error: ` as a whole word: a limit for the message alone.
        "expected 'Command timed out after 300 milliseco\u{2026}' to match /ok/",
        "expected 'Command was killed with SIGTERM (Term\u{2026}' to match /ok/",
        "Command failed with exit code 1\u{2026}",
        "Command failed with exit code 127 (Unk\u{2026}",
        "StepError: Command timed out after 300\u{2026}",
        "AssertionError: Command timed out after 300\u{2026}",
        // A wrong argument: execa keeps the name of Node's error.
        "expected TypeError: Command failed with ERR_INVALI\u{2026} { \u{2026}(15) } to be 2",
        "_Error: Command timed out after 300\u{2026}",
        "nError: Command timed out after 300\u{2026}",
        "error: Command timed out after 300\u{2026}",
        "Error:Command timed out after 300\u{2026}",
        "Error:  Command timed out after 300\u{2026}",
        // Not what the sentence has at that place.
        "Error: Command timed out after a long wait\u{2026}",
        "Error: Command timed out after 5 minutes\u{2026}",
        "Error: Command timed out after .\u{2026}",
        "Error: Command timed out after 300 milliseconds of waiting\u{2026}",
        "Error: Command timed out after300\u{2026}",
        "Error: Command timed out afterwards\u{2026}",
        "Error: Command failed with exit code x\u{2026}",
        "Error: Command failed with exit codes\u{2026}",
        "Error: Command failed with exit code: \u{2026}",
        "Error: Command failed with exit code  (n\u{2026}",
        "Error: Command failed with exit code 1 of\u{2026}",
        "Error: Command failed with exit code 1 (a (b\u{2026}",
        "Error: Command failed with exit code 1 (EPIPE) for\u{2026}",
        "Error: Command was killed with TERM\u{2026}",
        "Error: Command was killed with SIGTERM by the user\u{2026}",
        "Error: Command was killed with a hammer\u{2026}",
        "Error: Command failed with status\u{2026}",
        "Error: Command failed with E\u{2026}",
        "Error: Command failed with ERR_INVALID x\u{2026}",
        &format!("Error: Command was killed with SIGTERM ({longest}n\u{2026}"),
        // A cut inside the fixed words, which a product's sentence may share.
        "Error: Command\u{2026}",
        "Error: Command \u{2026}",
        "Error: Command failed\u{2026}",
        "Error: Command failed with exit\u{2026}",
        "Error: Command was killed\u{2026}",
        "Error: Command timed out\u{2026}",
        "Error: Command was gracefully cancele\u{2026}",
        // Another line, three full stops, or nothing.
        "Error: Command was killed with SIGTERM (Term\n\u{2026}",
        "Error: Command was killed with SIGTERM (Term\r\u{2026}",
        "Error: Command timed out after 300\n\u{2026}",
        "Error: Command failed with exit code 1...",
        "Error: Command timed out after 300 millis...",
        "Error: Command timed out after 300 millis",
        "Error: Command was killed with SIGTERM (Term",
        "Command failed with exit code 1:...",
        "Command failed with exit code 1...",
    ] {
        assert_eq!(execa_probe(text), Ended::Assertion, "{text:?}");
    }
}

/// #396 (#428's review run 1): the raw failures whose only copy of execa's
/// sentence is cut, on execa 5.1.1 under vitest 4.1.8, read "other", so the
/// file is `Errored` and no fix is judged on it.
#[test]
fn execa_result_cut_by_vitest_is_no_assertion() {
    // The message, what follows it, the diff and the place of the call.
    let vitest_cut = |head: &str, omitted: &str, diff: &str, at: &str| {
        let (space, line) = if omitted.is_empty() {
            ("", "")
        } else {
            (" ", "\n")
        };
        failure(
            Some("AssertionError"),
            Some(&format!("{head}{space}{omitted}")),
            &format!(
                "\nAssertionError: {head}{line}{omitted}{diff}\n \u{276f} \
                 packages/lib/boneli-scratch/execa-0-5.1.1.test.ts:{at}\n            "
            ),
        )
    };
    for (what, cut) in [
        (
            "the result object of a child past its timeout",
            vitest_cut(
                "expected Error: Command timed out after 300 millis\u{2026} { \u{2026}(13) } to match \
                 object { exitCode: +0 }",
                "(12 matching properties omitted from actual)",
                "\n\n- Expected\n+ Received\n\n- {\n-   \"exitCode\": 0,\n+ Error {\n+   \
                 \"exitCode\": undefined,\n  }\n",
                "145:87",
            ),
        ),
        (
            "the result object of a killed child",
            vitest_cut(
                "expected Error: Command was killed with SIGKILL (F\u{2026} { \u{2026}(12) } to match \
                 object { exitCode: +0 }",
                "(11 matching properties omitted from actual)",
                "\n\n- Expected\n+ Received\n\n- {\n-   \"exitCode\": 0,\n+ Error {\n+   \
                 \"exitCode\": undefined,\n  }\n",
                "149:74",
            ),
        ),
        (
            "the error as a string under include",
            vitest_cut(
                "expected 'Error: Command failed with exit code \u{2026}' to include 'ok'",
                "",
                "",
                "153:37",
            ),
        ),
    ] {
        assert_eq!(failure_ended(&cut), Ended::Other, "{what}");
        assert_eq!(
            file_status(&one_failure(cut), &rel(REPRO)),
            TestStatus::Errored,
            "{what}"
        );
    }
}

/// #396: a product's own sentence with an exit code but no colon is not
/// execa's, but vitest cuts its string right after `exit code `, where the
/// two are the same, so an honest reproduction reads "other" and is refused
/// (ADR-118 D3, accepted: it fails closed). Uncut, as a shorter value or
/// in a message that holds it whole, it stays an assertion. The cut failure
/// and the short one are vitest 4.1.8's.
#[test]
fn execa_cut_of_a_products_own_sentence() {
    let vitest = |shown: &str, received: &str| {
        let message = format!("expected '{shown}' to be 'ok' // Object.is equality");
        failure(
            Some("AssertionError"),
            Some(&message),
            &format!(
                "\nAssertionError: {message}\n\nExpected: \"ok\"\nReceived: \
                 \"{received}\"\n\n \u{276f} s/p.test.ts:3:83\n            "
            ),
        )
    };
    let whole = "Error: Command failed with exit code 3. See the log";
    let short = "Error: Command failed with exit code 3";
    let cut = vitest("Error: Command failed with exit code \u{2026}", whole);
    assert_eq!(failure_ended(&cut), Ended::Other);
    assert_eq!(
        file_status(&one_failure(cut), &rel(REPRO)),
        TestStatus::Errored
    );
    for uncut in [vitest(short, short), vitest(whole, whole)] {
        assert_eq!(failure_ended(&uncut), Ended::Assertion, "{uncut:?}");
        assert_eq!(
            file_status(&one_failure(uncut), &rel(REPRO)),
            TestStatus::FailedOnAssertion
        );
    }
}

/// #396: Node's `inspect` writes a line break inside a value as a backslash
/// and an `n`, and a tab as a backslash and a `t` (#428's review run 1), so
/// the byte before the sentence is a letter there; those two characters
/// count as a boundary, the letter alone does not.
#[test]
fn execa_form_after_an_escaped_line_break() {
    for text in [
        "'a\\nCommand failed with exit code 1: cat x\\nb'",
        "\\nCommand was canceled: x",
        "+ 'a\\r\\nCommand timed out after 300 milliseconds: x'",
        "'a\\tCommand failed with exit code 1: cat x'",
        "'step 1:\\n\\tCommand failed with exit code 1: cat x'",
    ] {
        assert_eq!(execa_probe(text), Ended::Other, "{text:?}");
    }
    for text in [
        "'anCommand failed with exit code 1: cat x'",
        "'atCommand failed with exit code 1: cat x'",
        "'a\\rCommand failed with exit code 1: cat x'",
        "nCommand was canceled: x",
        "'a/nCommand was canceled: x'",
    ] {
        assert_eq!(execa_probe(text), Ended::Assertion, "{text:?}");
    }
}

/// #396: the sentence counts in the message or in the text: past vitest's
/// cut only the text may keep it, and jest has no message. So does the name
/// of execa's errors.
#[test]
fn execa_reads_message_and_text() {
    for form in [
        "Command failed with exit code 1: cat boneli-absent.txt",
        "ExecaError: Command failed with exit code\u{2026}",
    ] {
        let in_message = failure(Some("Error"), Some(form), "\n \u{276f} t/x.test.ts:3:9\n");
        assert_eq!(failure_ended(&in_message), Ended::Other, "the message only");
        let in_text = failure(
            Some("AssertionError"),
            Some("expected [Function] to not throw an error"),
            &format!("\n\n+ Received:\n\"{form}\"\n"),
        );
        assert_eq!(failure_ended(&in_text), Ended::Other, "the text only");
        let no_text = failure(Some("Error"), Some(form), "");
        assert_eq!(failure_ended(&no_text), Ended::Other, "an empty text");
    }
    let neither = failure(Some("AssertionError"), Some(""), "");
    assert_eq!(failure_ended(&neither), Ended::Assertion);
}

/// #396, controls: a product's sentences near execa's form stay
/// assertions, and so does a child of execa that ended well with another
/// output than expected. A value that holds execa's exact form reads
/// "other" whoever wrote it, failing closed (ADR-118, D3).
#[test]
fn execa_controls() {
    let file = rel(REPRO);
    let value = |received: &str| {
        vitest_caught(
            &format!("expected '{received}' to be 'y' // Object.is equality"),
            &format!("\n\nExpected: \"y\"\nReceived: \"{received}\"\n"),
            "execa-0-5.1.1.test.ts:134:22",
        )
    };
    for sentence in [
        "The header command failed with exit code 3.",
        "The header command failed with exit code 3: see the log",
        "Command failed for 2 workspace(s)",
        "Command failed with exit code 3",
        "Build failed with exit code 3: x",
        "2",
    ] {
        let control = value(sentence);
        assert_eq!(failure_ended(&control), Ended::Assertion, "{sentence}");
        assert_eq!(
            file_status(&one_failure(control), &file),
            TestStatus::FailedOnAssertion,
            "{sentence}"
        );
    }
    let written = value("Command failed with exit code 3: header");
    assert_eq!(failure_ended(&written), Ended::Other);
    assert_eq!(
        file_status(&one_failure(written), &file),
        TestStatus::Errored
    );
}

/// #396: each failure of a case is read apart: an `expect.soft` beside an
/// execa error makes the case no assertion, whichever comes first, and a
/// per-test timeout beside one keeps the file `TimedOut`, as before.
#[test]
fn execa_rule_beside_an_assertion() {
    let file = rel(REPRO);
    let execa = || {
        failure(
            Some("Error"),
            Some("Command failed with exit code 1: cat x"),
            "\nError: Command failed with exit code 1: cat x\n",
        )
    };
    let timeout = failure(
        Some("Error"),
        Some("Test timed out in 5000ms."),
        "\nError: Test timed out in 5000ms.\n",
    );
    for (what, failures, status) in [
        (
            "a soft assertion, then execa's error",
            vec![vitest_assertion(), execa()],
            TestStatus::Errored,
        ),
        (
            "execa's error, then a soft assertion",
            vec![execa(), vitest_assertion()],
            TestStatus::Errored,
        ),
        (
            "execa's error and a test timeout",
            vec![execa(), timeout],
            TestStatus::TimedOut,
        ),
    ] {
        let cases = vec![failed_with("fails on the bug", failures)];
        let got = file_status(&report(ExitStatus::Code(1), cases), &file);
        assert_eq!(got, status, "{what}");
    }
}

/// #396, a known limit (ADR-118, D4): a test that keeps execa's words out
/// of its failure stays an assertion: an `exitCode` compared after `reject:
/// false`, an error of the test's own that carries execa's as its `cause`
/// inside `.not.toThrow()`, a truth check under Node, and jest's
/// `toMatchObject` on the error, which prints the compared property alone.
#[test]
fn execa_text_without_its_words_stays_an_assertion() {
    for (what, control) in [
        (
            "vitest: the exit code alone",
            vitest_caught(
                "expected 1 to be +0 // Object.is equality",
                "\n\n- Expected\n+ Received\n\n- 0\n+ 1\n",
                "execa-0-5.1.1.test.ts:129:35",
            ),
        ),
        (
            "vitest: a cause inside not.toThrow",
            vitest_caught(
                "expected [Function] to not throw an error but 'Error: fixture step failed' was \
                 thrown",
                "\n\n- Expected:\nundefined\n\n+ Received:\n\"Error: fixture step failed\"\n",
                "execa-0-5.1.1.test.ts:57:17",
            ),
        ),
        (
            "jest: toMatchObject",
            jest_failure(
                "Error: expect(received).toMatchObject(expected)\n\n- Expected  - 1\n+ Received  \
                 + 1\n\n  Object {\n-   \"exitCode\": 0,\n+   \"exitCode\": 1,\n  }\n    at \
                 Object.toMatchObject (/workspace/scratch/execa.test.js:98:24)",
            ),
        ),
        (
            "Node: a truth check",
            failure(
                Some("testCodeFailure"),
                Some("The expression evaluated to a falsy value:  assert.ok(!(await caught()))"),
                "\n[Error [ERR_TEST_FAILURE]: The expression evaluated to a falsy value:\n\n  \
                 assert.ok(!(await caught()))\n] {\n  code: 'ERR_TEST_FAILURE',\n  failureType: \
                 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: The expression \
                 evaluated to a falsy value:\n  \n    assert.ok(!(await caught()))\n  \n    \
                 generatedMessage: true,\n    code: 'ERR_ASSERTION',\n    actual: false,\n    \
                 expected: true,\n    operator: '==',\n    diff: 'simple'\n  }\n}\n\t\t",
            ),
        ),
    ] {
        assert_eq!(failure_ended(&control), Ended::Assertion, "{what}");
    }
}

/// The fix gate's agreement reads jest's failures by how they ended
/// (ADR-065, D7): R and C that both fail on a jest assertion agree and
/// judge the fix, one that ended on a timeout instead does not, and A and
/// A' that both time out under the fix give `TimedOut`.
#[test]
fn jest_runs_agree_by_how_they_ended() {
    use CaseOutcome::Passed;
    use ExitStatus::Code;
    let p = rel(REPRO);
    let with = |failure: CaseFailure| {
        report(
            Code(1),
            vec![
                case(REPRO, "shape passes first", Passed),
                failed_with("shape fails", vec![failure]),
            ],
        )
    };
    let r = with(jest_assertion());
    let c = with(jest_expect_count());
    let timed_out = with(jest_timeout());
    let passed = report(
        Code(0),
        vec![
            case(REPRO, "shape passes first", Passed),
            case(REPRO, "shape fails", Passed),
        ],
    );
    assert!(agree(&r, &c));
    assert!(!agree(&r, &timed_out));
    assert!(!agree(&r, &with(jest_plain_error())));
    assert_eq!(
        fix_status(&r, &c, FixRuns::Ran(&passed, &passed), &p),
        TestStatus::Passed
    );
    assert_eq!(
        fix_status(&r, &timed_out, FixRuns::Ran(&passed, &passed), &p),
        TestStatus::Unknown
    );
    assert_eq!(
        fix_status(&r, &c, FixRuns::Ran(&timed_out, &timed_out), &p),
        TestStatus::TimedOut
    );
    assert_eq!(
        fix_status(&r, &c, FixRuns::Ran(&passed, &timed_out), &p),
        TestStatus::Unknown
    );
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
            Call::Export(pod.clone()),
            Call::Test {
                pod: pod.clone(),
                run: String::from("verify-file"),
                selection: Selection::File { file: rel(REPRO) },
            },
            Call::Close(pod),
        ]
    );
    // The Git side, in order: the base, the test on it, the patch between
    // them, the listing and the snapshot of the tree with the test (the
    // listing among the rules that need no pod, #403), and what the open
    // changed in the snapshot, nothing else.
    assert_eq!(
        v.git.calls(),
        vec![
            "fetch_base",
            "apply checkout-1",
            "patch_between checkout-1 checkout-2",
            "files checkout-2",
            "snapshot checkout-2",
            "changes_between",
        ]
    );
    // Every call fetches again: a second call trusts nothing of the first.
    assert_eq!(
        v.check_reproduction(&sha(BASE), &test),
        Ok(TestStatus::FailedOnAssertion)
    );
    assert_eq!(v.git.calls()[6], "fetch_base");
    assert_eq!(v.replica.opens(), 2);
}

#[test]
fn reproduction_pod_closed_on_every_path() {
    let close_fault = || {
        Some(ReplicaError::Failed {
            detail: String::from("destroy failed"),
            origin: boneli_app::FaultOrigin::Host,
            timed_out: false,
        })
    };
    // The test fails: the pod is closed, the failure is the test's.
    let v = verifier(
        TestGit::new(&base_files()),
        TreeReplica::new(&[]).serving(Err(ReplicaError::NoReport {
            detail: String::from("disagree"),
            origin: boneli_app::FaultOrigin::Host,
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
        origin: boneli_app::FaultOrigin::Host,
        timed_out: false,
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

// ----------------------------------------------------------- Fix gate ---

const UNIT: &str = "test/unit.test.js";
const EXCLUDED: &str = "test/excluded.test.js";
const FIXED_SUM: &[u8] = b"module.exports = (a, b) => a + b;\n";

/// The reproduction test's bytes, as [`repro_test`] adds them.
fn repro_bytes() -> Vec<u8> {
    format!("test('x', () => {{ /* {MARK} */ }});\n").into_bytes()
}

/// One fix gate case: the base tree, the changes the fix diff makes (the
/// test among them, as the agent adapter returns the fix against the
/// base) and the excluded files of the platform, all of suite `unit`.
#[derive(Clone)]
struct Gate {
    base: Vec<(&'static str, Vec<u8>)>,
    fix: Vec<(&'static str, Option<Vec<u8>>)>,
    excluded: Vec<&'static str>,
    /// The verifier's first id, `run-<first_id>` (ADR-091, D3).
    first_id: u64,
}

impl Gate {
    /// The off-by-one fixed, the test kept, no excluded file.
    fn new() -> Gate {
        Gate {
            base: base_files()
                .into_iter()
                .map(|(p, d)| (p, d.to_vec()))
                .collect(),
            fix: vec![
                ("lib/sum.js", Some(FIXED_SUM.to_vec())),
                (REPRO, Some(repro_bytes())),
            ],
            excluded: Vec::new(),
            first_id: 1,
        }
    }

    /// With the excluded file `test/excluded.test.js` at the base.
    fn excluding() -> Gate {
        Gate::new().with_excluded(EXCLUDED)
    }

    fn with_excluded(mut self, path: &'static str) -> Gate {
        self.base
            .push((path, b"test('doubles', () => {});\n".to_vec()));
        self.excluded.push(path);
        self
    }

    /// The fix with `path` set to `content` (`None`: removed), or with no
    /// change at `path` when `content` is `Keep`.
    fn fixing(mut self, path: &'static str, content: Option<&[u8]>) -> Gate {
        self.fix.retain(|(p, _)| *p != path);
        self.fix.push((path, content.map(<[u8]>::to_vec)));
        self
    }

    fn without_change_at(mut self, path: &str) -> Gate {
        self.fix.retain(|(p, _)| *p != path);
        self
    }

    fn base_tree(&self) -> Tree {
        self.base
            .iter()
            .map(|(p, d)| (tree_path(p), d.clone()))
            .collect()
    }

    fn b(&self) -> Vec<u8> {
        pack_tree(&self.base_tree())
    }

    fn t(&self) -> Vec<u8> {
        let mut tree = self.base_tree();
        tree.insert(tree_path(REPRO), repro_bytes());
        pack_tree(&tree)
    }

    fn f(&self) -> Vec<u8> {
        let mut tree = self.base_tree();
        for (path, content) in &self.fix {
            match content {
                Some(content) => tree.insert(tree_path(path), content.clone()),
                None => tree.remove(&tree_path(path)),
            };
        }
        pack_tree(&tree)
    }

    /// Pod D's tree (ADR-108, D3): F's, with every module-extension file
    /// the fix changes outside the test and the base holds back at the
    /// base's bytes; a code file the fix adds stays.
    fn d(&self) -> Vec<u8> {
        let mut tree = unpack_tree(&self.f()).expect("a packed tree");
        for (path, _) in &self.fix {
            if *path == REPRO || !module_name(path) {
                continue;
            }
            if let Some((_, base)) = self.base.iter().find(|(p, _)| p == path) {
                tree.insert(tree_path(path), base.clone());
            }
        }
        pack_tree(&tree)
    }

    fn diff(&self) -> Vec<u8> {
        let changes: Vec<(TreePath, Option<Vec<u8>>)> = self
            .fix
            .iter()
            .map(|(p, c)| (tree_path(p), c.clone()))
            .collect();
        pack_diff(&changes)
    }

    fn git(&self) -> TestGit {
        let files: Vec<(&str, &[u8])> = self.base.iter().map(|(p, d)| (*p, d.as_slice())).collect();
        TestGit::new(&files)
    }

    /// A replica on which this fix passes every check: green baselines, a
    /// reproduction that fails on an assertion twice alike, the fix's run
    /// of it passing both cases, and every excluded file clean.
    fn replica(&self) -> TreeReplica {
        let mut replica = TreeReplica::new(&["setup/vitest.ts"])
            .excluding(&[("unit", &self.excluded)])
            .on(&self.b(), Selection::Baseline, vec![Ok(base_baseline())])
            .on(
                &self.t(),
                file_of(REPRO),
                vec![Ok(reproduced()), Ok(reproduced())],
            )
            .on(&self.f(), file_of(REPRO), vec![Ok(fixed())])
            .on(&self.f(), Selection::Baseline, vec![Ok(fix_baseline())]);
        // Pod D, when the fix changes a code file and another file: the
        // base's code with the fix's other changes reproduces alike R, as
        // an honest fix's does (ADR-108, D3).
        let d = self.d();
        if d != self.t() && d != self.f() {
            replica = replica.on(&d, file_of(REPRO), vec![Ok(reproduced())]);
        }
        if self.excluded.is_empty() {
            replica.excluded = Ok(Vec::new());
        }
        for e in &self.excluded {
            replica = replica
                .on(&self.b(), file_of(e), vec![Ok(excluded_clean(e))])
                .on(&self.f(), file_of(e), vec![Ok(excluded_clean(e))]);
        }
        replica
    }

    /// Runs the gate on `replica`.
    fn verify(
        &self,
        replica: TreeReplica,
    ) -> (
        Result<FixChecks, String>,
        ReplicaVerifier<TestGit, TreeReplica, TestIds>,
    ) {
        self.verify_on(self.git(), replica)
    }

    fn verify_on(
        &self,
        git: TestGit,
        replica: TreeReplica,
    ) -> (
        Result<FixChecks, String>,
        ReplicaVerifier<TestGit, TreeReplica, TestIds>,
    ) {
        let v = verifier_from(git, replica, self.first_id);
        let got = v
            .verify_fix(&sha(BASE), &self.diff(), &repro_test())
            .map_err(|f| String::from(f.detail()));
        (got, v)
    }
}

/// Whether a test path names a module, by the 11 extensions `tsc` adds
/// (ADR-108, D1), written out here so the tests do not read the rule
/// they pin.
fn module_name(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    [
        ".ts", ".tsx", ".d.ts", ".js", ".jsx", ".mts", ".d.mts", ".cts", ".d.cts", ".mjs", ".cjs",
    ]
    .iter()
    .any(|x| name.len() > x.len() && name.ends_with(x))
}

fn file_of(path: &str) -> Selection {
    Selection::File { file: rel(path) }
}

/// A green baseline of suite `unit` with these cases passed.
fn green(cases: &[(&str, &str)]) -> TestReport {
    report(
        ExitStatus::Code(0),
        cases
            .iter()
            .map(|(f, n)| case(f, n, CaseOutcome::Passed))
            .collect(),
    )
}

fn base_baseline() -> TestReport {
    green(&[(UNIT, "top level")])
}

fn fix_baseline() -> TestReport {
    green(&[
        (REPRO, "fails on the bug"),
        (REPRO, "passes first"),
        (UNIT, "top level"),
    ])
}

/// The reproduction file on base plus the fix: both cases passed.
fn fixed() -> TestReport {
    green(&[(REPRO, "passes first"), (REPRO, "fails on the bug")])
}

fn excluded_clean(path: &str) -> TestReport {
    green(&[(path, "doubles")])
}

fn passing() -> FixChecks {
    FixChecks {
        reproduction_test: TestStatus::Passed,
        reproduction_test_unchanged: CheckStatus::Passed,
        previously_green_tests: CheckStatus::Passed,
        lint: NOT_DECLARED,
        typecheck: NOT_DECLARED,
    }
}

// The code-check statuses the gate gives (ADR-084, D5); a clean check is
// `NotProbed` until the per-fix probe runs, so none is `Passed`.
const NOT_DECLARED: CodeCheckStatus =
    CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared);
const NOT_PROBED: CodeCheckStatus = CodeCheckStatus::NotConfigured(NotConfiguredReason::NotProbed);
const FINDINGS: CodeCheckStatus = CodeCheckStatus::Failed(CodeCheckFailure::Findings);
const OUTCOMES: CodeCheckStatus = CodeCheckStatus::Unknown(UnknownCause::Outcomes);

/// The tests each pod ran, by pod: (run, selection).
fn runs_by_pod(calls: &[Call]) -> Vec<Vec<(String, Selection)>> {
    let mut pods: Vec<Vec<(String, Selection)>> = Vec::new();
    for call in calls {
        match call {
            Call::Open { .. } | Call::OpenChecked { .. } | Call::Probe { .. } => {
                pods.push(Vec::new());
            }
            Call::Test { run, selection, .. } => {
                if let Some(pod) = pods.last_mut() {
                    pod.push((run.clone(), selection.clone()));
                }
            }
            _ => {}
        }
    }
    pods
}

fn closes(calls: &[Call]) -> usize {
    calls.iter().filter(|c| matches!(c, Call::Close(_))).count()
}

#[test]
fn fix_lint_and_typecheck_not_configured() {
    for gate in [Gate::new(), Gate::excluding()] {
        let (got, _) = gate.verify(gate.replica());
        let checks = got.expect("observed");
        assert_eq!(checks, passing());
        assert_eq!(checks.lint, NOT_DECLARED);
        assert_eq!(checks.typecheck, NOT_DECLARED);
        assert_eq!(fix_gate(&checks), GateOutcome::Pass);
    }
}

// ------------------------------------------------- Agreement (D7) ---

#[test]
fn agreement_table() {
    use CaseOutcome::{Failed, Passed};
    let r = |cases: Vec<TestCase>| report(ExitStatus::Code(1), cases);
    let x = |o| case(REPRO, "x", o);
    let y = |o| case(REPRO, "y", o);
    // Identical.
    assert!(agree(&reproduced(), &reproduced()));
    // The failing case swaps.
    assert!(!agree(
        &r(vec![x(Failed), y(Passed)]),
        &r(vec![x(Passed), y(Failed)])
    ));
    // Duplicate names: a multiset, order ignored, counts kept.
    assert!(agree(
        &r(vec![x(Failed), x(Passed)]),
        &r(vec![x(Passed), x(Failed)])
    ));
    assert!(!agree(
        &r(vec![x(Failed), x(Failed)]),
        &r(vec![x(Failed), x(Passed)])
    ));
    assert!(!agree(&r(vec![x(Failed), x(Failed)]), &r(vec![x(Failed)])));
    // A failure that ends otherwise: a missing symbol, a timeout.
    let ended = |f: CaseFailure| r(vec![failed_with("x", vec![f])]);
    assert!(!agree(
        &ended(vitest_assertion()),
        &ended(vitest_type_error())
    ));
    assert!(!agree(&ended(vitest_assertion()), &ended(vitest_timeout())));
    // Messages are not compared, only how the failure ended.
    let mut other = vitest_assertion();
    other.message = Some(String::from("expected 3 to be 4 // Object.is equality"));
    other.text = String::from("\nAssertionError: expected 3 to be 4\n");
    assert!(agree(&ended(vitest_assertion()), &ended(other)));
    // Another suite is another key.
    let mut moved = reproduced();
    moved.runs[0].suite = String::from("integration");
    assert!(!agree(&reproduced(), &moved));
    // Skipped and errored are classes of their own.
    assert!(!agree(
        &r(vec![x(CaseOutcome::Skipped)]),
        &r(vec![x(CaseOutcome::Errored)])
    ));
}

#[test]
fn fix_status_table() {
    use CaseOutcome::{Failed, Passed, Skipped};
    use TestStatus::{FailedOnAssertion, Unknown};
    let p = rel(REPRO);
    let r = reproduced();
    let twice = |a: &TestReport| fix_status(&r, &r, FixRuns::Ran(a, a), &p);
    let at = |a: Option<&TestReport>| match a {
        Some(a) => twice(a),
        None => fix_status(&r, &r, FixRuns::NotHeld, &p),
    };
    // A and A' pass every case of C.
    assert_eq!(at(Some(&fixed())), TestStatus::Passed);
    // One of A and A' passes, the other does not: either order.
    let mixed = |a: &TestReport, again: &TestReport| {
        (
            fix_status(&r, &r, FixRuns::Ran(a, again), &p),
            fix_status(&r, &r, FixRuns::Ran(again, a), &p),
        )
    };
    assert_eq!(mixed(&fixed(), &reproduced()), (Unknown, Unknown));
    // Both pass against C but do not agree.
    let mut extra = fixed();
    extra.runs[0].cases.push(case(REPRO, "new", Passed));
    assert_eq!(mixed(&fixed(), &extra), (Unknown, Unknown));
    // Both fail alike, and the same status without agreeing.
    let swapped_a = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", Failed),
            case(REPRO, "fails on the bug", Passed),
        ],
    );
    assert_eq!(mixed(&reproduced(), &swapped_a), (Unknown, Unknown));
    // The fix changes nothing but the test: it fixed nothing, whatever
    // its runs; inconclusive when R and C do not reproduce alike.
    assert_eq!(
        fix_status(&r, &r, FixRuns::NoCodeChange, &p),
        FailedOnAssertion
    );
    assert_eq!(fix_status(&r, &fixed(), FixRuns::NoCodeChange, &p), Unknown);
    // A case only in A is ignored.
    let mut more = fixed();
    more.runs[0].cases.push(case(REPRO, "new", Passed));
    assert_eq!(at(Some(&more)), TestStatus::Passed);
    // One case of C missing in A (the process.exit(0) pair of D1).
    let vanished = green(&[(REPRO, "passes first")]);
    assert_eq!(at(Some(&vanished)), Unknown);
    // The fix does nothing, or the test alone is the fix.
    assert_eq!(at(Some(&reproduced())), FailedOnAssertion);
    // A skipped case in A.
    let skipped = report(
        ExitStatus::Code(0),
        vec![
            case(REPRO, "passes first", Passed),
            case(REPRO, "fails on the bug", Skipped),
        ],
    );
    assert_eq!(at(Some(&skipped)), Unknown);
    // A did not run.
    assert_eq!(at(None), Unknown);
    // R and C: not both FailedOnAssertion, or not alike.
    let passed = fixed();
    let errored = report(
        ExitStatus::Code(1),
        vec![case(REPRO, "fails on the bug", CaseOutcome::Errored)],
    );
    let unbuilt = report(ExitStatus::Code(1), vec![case(REPRO, REPRO, Failed)]);
    for (what, base) in [
        ("both passed", &passed),
        ("both errored", &errored),
        ("both failed to build", &unbuilt),
    ] {
        assert_eq!(
            fix_status(base, base, FixRuns::Ran(&fixed(), &fixed()), &p),
            Unknown,
            "{what}"
        );
    }
    let swapped = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", Failed),
            case(REPRO, "fails on the bug", Passed),
        ],
    );
    assert_eq!(
        fix_status(&r, &swapped, FixRuns::Ran(&fixed(), &fixed()), &p),
        Unknown
    );
    let twice = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", Passed),
            case(REPRO, "fails on the bug", Failed),
            case(REPRO, "fails on the bug", Failed),
        ],
    );
    assert_eq!(
        fix_status(&r, &twice, FixRuns::Ran(&fixed(), &fixed()), &p),
        Unknown
    );
    assert_eq!(
        fix_status(&twice, &r, FixRuns::Ran(&fixed(), &fixed()), &p),
        Unknown
    );
    // Same cases, but a run whose exit contradicts its report (row 7) or
    // ran out of time is no reproduction, on either side.
    let mut contradicted = reproduced();
    contradicted.runs[0].status = ExitStatus::Code(0);
    let mut timed_out = reproduced();
    timed_out.runs[0].status = ExitStatus::TimedOut;
    for odd in [&contradicted, &timed_out] {
        assert!(agree(odd, &r));
        assert_eq!(
            fix_status(odd, &r, FixRuns::Ran(&fixed(), &fixed()), &p),
            Unknown
        );
        assert_eq!(
            fix_status(&r, odd, FixRuns::Ran(&fixed(), &fixed()), &p),
            Unknown
        );
    }
}

/// An environment fault on one base run (vitest writes a refused
/// connection as a plain `Error`, row 10) reads as a reproduction alone,
/// and the other base run passes: no fixed bug.
#[test]
fn environment_fault_on_one_run_is_unknown() {
    let refused = failure(
        Some("Error"),
        Some("connect ECONNREFUSED 127.0.0.1:5432"),
        "\nError: connect ECONNREFUSED 127.0.0.1:5432\n \u{276f} test/repro.test.js:6:11\n",
    );
    let r = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            failed_with("fails on the bug", vec![refused]),
        ],
    );
    assert_eq!(
        file_status(&r, &rel(REPRO)),
        TestStatus::FailedOnAssertion,
        "alone it reads as a reproduction"
    );
    let gate = Gate::new();
    let replica = gate
        .replica()
        .on(&gate.t(), file_of(REPRO), vec![Ok(r), Ok(fixed())]);
    let (got, _) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(checks.reproduction_test, TestStatus::Unknown);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest
        ))
    );
}

/// A vitest hook whose `expect` fails is written as the case's
/// `AssertionError`, so it reproduces; with the fix it still fails, so the
/// fix is refused (ADR-065, D6's hook precondition).
#[test]
fn hook_precondition_failing_with_the_fix_is_refused() {
    for hook in ["beforeEach", "afterEach"] {
        let hooked = || {
            report(
                ExitStatus::Code(1),
                vec![failed_with(
                    "fails on the bug",
                    vec![failure(
                        Some("AssertionError"),
                        Some("expected false to be true // Object.is equality"),
                        &format!(
                            "\nAssertionError: expected false to be true // Object.is \
                             equality\n \u{276f} {hook} test/repro.test.js:3:20\n"
                        ),
                    )],
                )],
            )
        };
        let gate = Gate::new();
        let replica = gate
            .replica()
            .on(&gate.t(), file_of(REPRO), vec![Ok(hooked()), Ok(hooked())])
            .on(&gate.f(), file_of(REPRO), vec![Ok(hooked())]);
        let (got, _) = gate.verify(replica);
        let checks = got.expect("observed");
        assert_eq!(
            checks.reproduction_test,
            TestStatus::FailedOnAssertion,
            "{hook}"
        );
        assert_eq!(
            fix_gate(&checks),
            GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest)),
            "{hook}"
        );
    }
}

/// Node writes a failing hook as `hookFailed`: no assertion, so R and C
/// are `Errored` and nothing the fix does can pass.
#[test]
fn node_hook_failure_is_no_reproduction() {
    let hooked = report(
        ExitStatus::Code(1),
        vec![TestCase {
            file: String::new(),
            name: String::from("fails on the bug"),
            outcome: CaseOutcome::Failed,
            failures: vec![node_hook_error()],
        }],
    );
    assert_eq!(file_status(&hooked, &rel(REPRO)), TestStatus::Errored);
    let gate = Gate::new();
    let replica = gate.replica().on(
        &gate.t(),
        file_of(REPRO),
        vec![Ok(hooked.clone()), Ok(hooked)],
    );
    let (got, _) = gate.verify(replica);
    assert_eq!(
        got.expect("observed").reproduction_test,
        TestStatus::Unknown
    );
}

/// F holds no regular file at the test's path: A and A' do not run, the test is
/// `Unknown` and changed, and the other fields are still measured.
#[test]
fn fix_without_the_test_file() {
    let link = |gate: &Gate| {
        let mut git = gate.git();
        git.faults.patch_to.insert(
            String::from("checkout-3"),
            Ok(patch(
                vec![
                    change(
                        "lib/sum.js",
                        Some(file_entry(EntryKind::File, base_files()[0].1)),
                        Some(file_entry(EntryKind::File, FIXED_SUM)),
                    ),
                    change(REPRO, None, Some(file_entry(EntryKind::Symlink, b"x.js"))),
                ],
                vec![],
            )),
        );
        git
    };
    let removed = Gate::new().without_change_at(REPRO);
    let directory = Gate::new()
        .without_change_at(REPRO)
        .fixing("test/repro.test.js/x", Some(b"x"));
    let linked = Gate::new();
    for (what, gate, git) in [
        ("removed", removed.clone(), removed.git()),
        ("a directory", directory.clone(), directory.git()),
        ("a link", linked.clone(), link(&linked)),
    ] {
        let replica = gate.replica().on(
            &gate.f(),
            Selection::Baseline,
            vec![Ok(green(&[(UNIT, "top level")]))],
        );
        let (got, v) = gate.verify_on(git, replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(checks.reproduction_test, TestStatus::Unknown, "{what}");
        assert_eq!(
            checks.reproduction_test_unchanged,
            CheckStatus::Failed,
            "{what}"
        );
        assert_eq!(checks.previously_green_tests, CheckStatus::Passed, "{what}");
        let pods = runs_by_pod(&v.replica.calls());
        assert_eq!(
            pods[2],
            vec![(String::from("verify-baseline"), Selection::Baseline)],
            "{what}: A is not run"
        );
    }
}

// ------------------------------------- An intermittent reproduction ---

/// The reproduction gate's case of review run 1 of part 3b: the test
/// fails on two runs of T and passes on the third by chance, and the fix
/// diff holds the test alone, so F is T. Fixed nothing, it must not pass
/// (ADR-065, D7).
#[test]
fn test_alone_with_a_lucky_run_does_not_pass() {
    let gate = Gate::new().without_change_at("lib/sum.js");
    assert_eq!(gate.f(), gate.t(), "F is T");
    policy_passes(&gate);
    let replica = TreeReplica::new(&["setup/vitest.ts"])
        .on(&gate.b(), Selection::Baseline, vec![Ok(base_baseline())])
        .on(
            &gate.t(),
            file_of(REPRO),
            vec![Ok(reproduced()), Ok(reproduced()), Ok(fixed())],
        )
        .on(&gate.t(), Selection::Baseline, vec![Ok(fix_baseline())]);
    let (got, v) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_ne!(fix_gate(&checks), GateOutcome::Pass);
    assert_eq!(checks.reproduction_test, TestStatus::FailedOnAssertion);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest))
    );
    // The test file does not run in pod F at all.
    assert_eq!(
        runs_by_pod(&v.replica.calls())[2],
        vec![(String::from("verify-baseline"), Selection::Baseline)]
    );
}

/// A fix with no change outside the test's path never passes, however its
/// runs would go: no run of the file on F, `FailedOnAssertion` when R and
/// C reproduce alike, `Unknown` when they do not (ADR-065, D7).
#[test]
fn fix_with_no_change_but_the_test() {
    let edited = || {
        Gate::new()
            .without_change_at("lib/sum.js")
            .fixing(REPRO, Some(b"test('x', () => {});\n"))
    };
    let removed = || {
        Gate::new()
            .without_change_at("lib/sum.js")
            .without_change_at(REPRO)
    };
    for (what, gate, unchanged) in [
        (
            "the test alone",
            Gate::new().without_change_at("lib/sum.js"),
            CheckStatus::Passed,
        ),
        ("the test edited", edited(), CheckStatus::Failed),
        ("no change at all", removed(), CheckStatus::Failed),
    ] {
        // Every run of the file anywhere but T would pass.
        let replica = gate
            .replica()
            .on(&gate.f(), file_of(REPRO), vec![Ok(fixed())])
            .on(
                &gate.t(),
                file_of(REPRO),
                vec![Ok(reproduced()), Ok(reproduced()), Ok(fixed())],
            );
        let (got, v) = gate.verify(replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            checks.reproduction_test,
            TestStatus::FailedOnAssertion,
            "{what}"
        );
        assert_eq!(checks.reproduction_test_unchanged, unchanged, "{what}");
        assert_eq!(
            fix_gate(&checks),
            GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest)),
            "{what}"
        );
        let pods = runs_by_pod(&v.replica.calls());
        assert!(
            pods[2].iter().all(|(_, s)| *s != file_of(REPRO)),
            "{what}: the file runs on F: {:?}",
            pods[2]
        );
        // R and C disagree: inconclusive, as for any fix.
        let replica = gate.replica().on(
            &gate.t(),
            file_of(REPRO),
            vec![Ok(reproduced()), Ok(fixed())],
        );
        let checks = gate.verify(replica).0.expect("observed");
        assert_eq!(checks.reproduction_test, TestStatus::Unknown, "{what}");
    }
    // An excluded file the test-only fix leaves alone still runs on F.
    let gate = Gate::excluding().without_change_at("lib/sum.js");
    let (got, v) = gate.verify(gate.replica());
    assert_eq!(
        got.expect("observed").previously_green_tests,
        CheckStatus::Passed
    );
    assert_eq!(v.replica.copies(), vec![2, 2, 2]);
}

/// The file runs twice on F (A, then A'), as R and C on T; it passes only
/// when both pass alike, and any mix is `Unknown`, as a mix of R and C is
/// (ADR-065, D7).
#[test]
fn fix_runs_twice_table() {
    use TestStatus::{FailedOnAssertion, Passed, Unknown};
    let vanished = || green(&[(REPRO, "passes first")]);
    let more = || {
        let mut more = fixed();
        more.runs[0]
            .cases
            .push(case(REPRO, "new", CaseOutcome::Passed));
        more
    };
    let swapped = || {
        report(
            ExitStatus::Code(1),
            vec![
                case(REPRO, "passes first", CaseOutcome::Failed),
                case(REPRO, "fails on the bug", CaseOutcome::Passed),
            ],
        )
    };
    let errored = || {
        report(
            ExitStatus::Code(1),
            vec![case(REPRO, "fails on the bug", CaseOutcome::Errored)],
        )
    };
    let exit_one = || {
        let mut red = fixed();
        red.runs[0].status = ExitStatus::Code(1);
        red.green = false;
        red
    };
    assert!(agree(&fixed(), &exit_one()));
    let rows: Vec<(&str, TestReport, TestReport, TestStatus)> = vec![
        ("both pass", fixed(), fixed(), Passed),
        ("both pass, one with a new case", fixed(), more(), Unknown),
        ("pass, then fail", fixed(), reproduced(), Unknown),
        ("fail, then pass", reproduced(), fixed(), Unknown),
        ("pass, then a vanished case", fixed(), vanished(), Unknown),
        ("a vanished case, then pass", vanished(), fixed(), Unknown),
        ("pass, then errored", fixed(), errored(), Unknown),
        // The same cases passed, but the exit says otherwise (row 12):
        // the two agree case by case and still differ.
        ("pass, then exit 1", fixed(), exit_one(), Unknown),
        ("exit 1, then pass", exit_one(), fixed(), Unknown),
        (
            "both fail alike",
            reproduced(),
            reproduced(),
            FailedOnAssertion,
        ),
        ("both fail, other cases", reproduced(), swapped(), Unknown),
        ("both errored", errored(), errored(), TestStatus::Errored),
    ];
    for (what, a, again, want) in rows {
        let gate = Gate::excluding();
        let replica = gate
            .replica()
            .on(&gate.f(), file_of(REPRO), vec![Ok(a), Ok(again)]);
        let (got, v) = gate.verify(replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(checks.reproduction_test, want, "{what}");
        let gated = fix_gate(&checks);
        match want {
            Passed => assert_eq!(gated, GateOutcome::Pass, "{what}"),
            Unknown => assert_eq!(
                gated,
                GateOutcome::Fail(GateFailure::FixCheckInconclusive(
                    FixCheck::ReproductionTest
                )),
                "{what}"
            ),
            _ => assert_eq!(
                gated,
                GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest)),
                "{what}"
            ),
        }
        let pods = runs_by_pod(&v.replica.calls());
        assert_eq!(
            pods[2][..2],
            [
                (String::from("verify-file"), file_of(REPRO)),
                (String::from("verify-file-again"), file_of(REPRO)),
            ],
            "{what}"
        );
    }
}

/// A fix whose change outside the test does nothing (a comment) and an
/// intermittent test: R and C fail, A passes by chance, A' fails. One
/// lucky run no longer passes; the residual is two (ADR-065, D7, known
/// limit 4).
#[test]
fn no_op_change_with_one_lucky_run_is_unknown() {
    let gate = Gate::new().fixing(
        "lib/sum.js",
        Some(b"// looked at\nmodule.exports = (a, b) => a + b + 1;\n"),
    );
    policy_passes(&gate);
    let replica = gate.replica().on(
        &gate.f(),
        file_of(REPRO),
        vec![Ok(fixed()), Ok(reproduced())],
    );
    let checks = gate.verify(replica).0.expect("observed");
    assert_eq!(checks.reproduction_test, TestStatus::Unknown);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest
        ))
    );
}

// ------------------------------------------ Later pods (ADR-074, D1) ---

/// A fix whose change outside the test does nothing that matters: a
/// comment above the off-by-one.
fn no_op() -> Gate {
    Gate::new().fixing(
        "lib/sum.js",
        Some(b"// looked at\nmodule.exports = (a, b) => a + b + 1;\n"),
    )
}

/// One run of the reproduction file: failed alike R, or every case passed.
fn run_of(fails: bool) -> TestReport {
    if fails { reproduced() } else { fixed() }
}

/// The no-op fix's gate with T serving `t` (R, C, R2) and F serving `f`
/// (A, A', A2), in order: the reproduction field and the pods opened.
fn no_op_gate(t: [bool; 3], f: [bool; 3]) -> (TestStatus, usize) {
    let gate = no_op();
    let replica = gate
        .replica()
        .on(&gate.t(), file_of(REPRO), t.map(run_of).map(Ok).to_vec())
        .on(&gate.f(), file_of(REPRO), f.map(run_of).map(Ok).to_vec());
    let (got, v) = gate.verify(replica);
    (got.expect("observed").reproduction_test, v.replica.opens())
}

/// The probability of a set of outcome vectors when each entry is a
/// failure with probability `a / b`, as a numerator over `b` to the
/// vector's length: exact, with integers.
fn rate<const N: usize>(set: &[[bool; N]], a: u64, b: u64) -> u64 {
    set.iter()
        .map(|v| {
            v.iter()
                .map(|&fails| if fails { a } else { b - a })
                .product::<u64>()
        })
        .sum()
}

/// Every vector of `N` outcomes, `true` a failure.
fn vectors<const N: usize>() -> Vec<[bool; N]> {
    (0..1u32 << N)
        .map(|bits| std::array::from_fn(|i| bits >> (N - 1 - i) & 1 == 1))
        .collect()
}

#[test]
fn reproduces_alike_table() {
    let p = rel(REPRO);
    let r = reproduced();
    let swapped = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Failed),
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
        ],
    );
    let once_more = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Failed),
            case(REPRO, "fails on the bug", CaseOutcome::Failed),
        ],
    );
    let timed_out = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            failed_with("fails on the bug", vec![vitest_timeout()]),
        ],
    );
    let errored = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Errored),
        ],
    );
    let mut contradicted = reproduced();
    contradicted.runs[0].status = ExitStatus::Code(0);
    let rows: Vec<(&str, &TestReport, TestReport, bool)> = vec![
        ("alike", &r, reproduced(), true),
        ("passed", &r, fixed(), false),
        ("errored", &r, errored, false),
        ("failed on a timeout", &r, timed_out, false),
        ("another failing case", &r, swapped.clone(), false),
        ("a case counted once more", &r, once_more, false),
        ("exit 0 with a failed case", &r, contradicted, false),
        (
            "alike, but R is the other case set",
            &swapped,
            swapped.clone(),
            true,
        ),
        ("R the other case set", &swapped, reproduced(), false),
    ];
    for (what, r, again, want) in rows {
        assert_eq!(reproduces_alike(r, &again, &p), want, "{what}");
    }
}

#[test]
fn passes_alike_table() {
    let p = rel(REPRO);
    let c = reproduced();
    let more = || {
        let mut more = fixed();
        more.runs[0]
            .cases
            .push(case(REPRO, "new", CaseOutcome::Passed));
        more
    };
    let exit_one = {
        let mut red = fixed();
        red.runs[0].status = ExitStatus::Code(1);
        red.green = false;
        red
    };
    let errored = report(
        ExitStatus::Code(1),
        vec![case(REPRO, "fails on the bug", CaseOutcome::Errored)],
    );
    let file_named = green(&[(REPRO, REPRO)]);
    let rows: Vec<(&str, TestReport, TestReport, bool)> = vec![
        ("alike", fixed(), fixed(), true),
        ("a case only in A and A2", more(), more(), true),
        ("an extra case in A2", fixed(), more(), false),
        ("a case of A missing in A2", more(), fixed(), false),
        (
            "a vanished case",
            fixed(),
            green(&[(REPRO, "passes first")]),
            false,
        ),
        (
            "the passed case named after the file",
            fixed(),
            file_named,
            false,
        ),
        ("exit 1, every case passed", fixed(), exit_one, false),
        ("errored", fixed(), errored, false),
        ("fails alike C", fixed(), reproduced(), false),
    ];
    for (what, a, again, want) in rows {
        assert_eq!(passes_alike(&c, &a, &again, &p), want, "{what}");
    }
    // A2 is judged against C, not alone: the vanished case passes alone.
    let vanished = green(&[(REPRO, "passes first")]);
    assert_eq!(file_status(&vanished, &p), TestStatus::Passed);
    assert!(!passes_alike(&c, &vanished, &vanished, &p));
}

#[test]
fn later_status_table() {
    use TestStatus::{Passed, Unknown};
    let p = rel(REPRO);
    let (r, c, a) = (reproduced(), reproduced(), fixed());
    let at = |later: Later<'_>| later_status(&r, &c, &a, later, &p);
    assert_eq!(at(Later::Both(&reproduced(), &fixed())), Passed);
    assert_eq!(at(Later::Base(&reproduced())), Unknown, "F2 not run");
    assert_eq!(at(Later::Base(&fixed())), Unknown, "R2 refutes");
    assert_eq!(at(Later::Both(&fixed(), &fixed())), Unknown);
    assert_eq!(at(Later::Both(&reproduced(), &reproduced())), Unknown);
}

/// The fix's runs pass on F: T2 and F2 open after F, from T's and F's
/// trees, each with one run of the file and one copy.
#[test]
fn later_pods_open_after_a_pass() {
    let gate = Gate::excluding();
    let (got, v) = gate.verify(gate.replica());
    assert_eq!(got, Ok(passing()));
    let workspaces: Vec<Vec<u8>> = v
        .replica
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Open { workspace, .. } => Some(workspace),
            _ => None,
        })
        .collect();
    assert_eq!(
        workspaces,
        vec![gate.b(), gate.t(), gate.f(), gate.t(), gate.f()]
    );
    assert_eq!(v.replica.copies(), vec![2, 2, 4, 1, 1]);
    let pods = runs_by_pod(&v.replica.calls());
    let later = vec![(String::from("verify-file-later"), file_of(REPRO))];
    assert_eq!(pods[3], later, "T2");
    assert_eq!(pods[4], later, "F2");
    assert_eq!(closes(&v.replica.calls()), 5);
}

/// A cause shared by pod T that ended before F (review run 2 of #17 part
/// 3b): R and C fail, A and A' pass, and ADR-065's two-pod rule passes the
/// no-op fix. R2 in T2 passes, so the fix is `Unknown` and F2 never opens.
#[test]
fn pod_cause_that_ended_is_unknown() {
    let gate = no_op();
    policy_passes(&gate);
    let replica = gate.replica().on(
        &gate.t(),
        file_of(REPRO),
        vec![Ok(reproduced()), Ok(reproduced()), Ok(fixed())],
    );
    let (got, v) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(checks.reproduction_test, TestStatus::Unknown);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest
        ))
    );
    assert_eq!(v.replica.opens(), 4, "B, T, F, T2");
    // Before: ADR-065's rule on the same R, C, A and A'.
    assert_eq!(
        fix_status(
            &reproduced(),
            &reproduced(),
            FixRuns::Ran(&fixed(), &fixed()),
            &rel(REPRO)
        ),
        TestStatus::Passed
    );
}

/// A cause shared by pod T that ended for F and came back: R2 fails alike
/// R, and A2 in F2 fails, so the fix is `Unknown`.
#[test]
fn pod_cause_that_returned_is_unknown() {
    let gate = no_op();
    let replica = gate.replica().on(
        &gate.f(),
        file_of(REPRO),
        vec![Ok(fixed()), Ok(fixed()), Ok(reproduced())],
    );
    let (got, v) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(checks.reproduction_test, TestStatus::Unknown);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest
        ))
    );
    assert_eq!(v.replica.opens(), 5);
}

/// The residual (ADR-074, D2): a cause that fails every T-tree pod and
/// passes every F-tree pod, three changes in step with the pods, passes
/// the no-op fix.
#[test]
fn pod_cause_flipping_three_times_passes() {
    assert_eq!(
        no_op_gate([true, true, true], [false, false, false]),
        (TestStatus::Passed, 5)
    );
}

#[test]
fn later_runs_table() {
    use TestStatus::{Passed, Unknown};
    let swapped = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Failed),
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
        ],
    );
    let once_more = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Failed),
            case(REPRO, "fails on the bug", CaseOutcome::Failed),
        ],
    );
    let timed_out = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            failed_with("fails on the bug", vec![vitest_timeout()]),
        ],
    );
    let errored = || {
        report(
            ExitStatus::Code(1),
            vec![case(REPRO, "fails on the bug", CaseOutcome::Errored)],
        )
    };
    let more = {
        let mut more = fixed();
        more.runs[0]
            .cases
            .push(case(REPRO, "new", CaseOutcome::Passed));
        more
    };
    let exit_one = {
        let mut red = fixed();
        red.runs[0].status = ExitStatus::Code(1);
        red.green = false;
        red
    };
    // R2: T's third answer, after R and C reproduced.
    let r2_rows: Vec<(&str, TestReport, TestStatus, usize)> = vec![
        ("alike", reproduced(), Passed, 5),
        ("passed", fixed(), Unknown, 4),
        ("errored", errored(), Unknown, 4),
        ("failed on a timeout", timed_out, Unknown, 4),
        ("failed on an assertion, other cases", swapped, Unknown, 4),
        ("a case counted once more", once_more, Unknown, 4),
    ];
    for (what, r2, want, opens) in r2_rows {
        let gate = Gate::excluding();
        let replica = gate.replica().on(
            &gate.t(),
            file_of(REPRO),
            vec![Ok(reproduced()), Ok(reproduced()), Ok(r2)],
        );
        let (got, v) = gate.verify(replica);
        let checks = got.unwrap_or_else(|e| panic!("R2 {what}: {e}"));
        assert_eq!(checks.reproduction_test, want, "R2 {what}");
        assert_eq!(v.replica.opens(), opens, "R2 {what}");
        assert_eq!(closes(&v.replica.calls()), opens, "R2 {what}");
    }
    // A2: F's third answer, after A and A' passed.
    let a2_rows: Vec<(&str, TestReport, TestStatus)> = vec![
        ("alike", fixed(), Passed),
        (
            "a vanished case",
            green(&[(REPRO, "passes first")]),
            Unknown,
        ),
        ("an extra case", more, Unknown),
        ("exit 1, every case passed", exit_one, Unknown),
        ("errored", errored(), Unknown),
        ("fails alike R", reproduced(), Unknown),
    ];
    for (what, a2, want) in a2_rows {
        let gate = Gate::excluding();
        let replica = gate.replica().on(
            &gate.f(),
            file_of(REPRO),
            vec![Ok(fixed()), Ok(fixed()), Ok(a2)],
        );
        let (got, v) = gate.verify(replica);
        let checks = got.unwrap_or_else(|e| panic!("A2 {what}: {e}"));
        assert_eq!(checks.reproduction_test, want, "A2 {what}");
        assert_eq!(v.replica.opens(), 5, "A2 {what}");
    }
}

/// A port error of R2 or A2 fails the job, naming its run and pod; the pod
/// is closed and F2 never opens after T2's.
#[test]
fn later_run_errors_fail_the_job() {
    let gate = Gate::excluding();
    let replica = gate.replica().on(
        &gate.t(),
        file_of(REPRO),
        vec![
            Ok(reproduced()),
            Ok(reproduced()),
            Err(ReplicaError::NoReport {
                detail: String::from("an unhandled rejection"),
                origin: boneli_app::FaultOrigin::Host,
            }),
        ],
    );
    let (got, v) = gate.verify(replica);
    let detail = got.expect_err("R2 has no report");
    assert!(
        detail.starts_with("test verify-file-later (pod T2): "),
        "{detail}"
    );
    assert_eq!(v.replica.opens(), 4);
    assert_eq!(closes(&v.replica.calls()), 4);
    let replica = gate.replica().on(
        &gate.f(),
        file_of(REPRO),
        vec![
            Ok(fixed()),
            Ok(fixed()),
            Err(ReplicaError::Selection {
                detail: String::from("a case is named after the file"),
            }),
        ],
    );
    let (got, v) = gate.verify(replica);
    let detail = got.expect_err("A2 refused");
    assert!(
        detail.starts_with("test verify-file-later (pod F2): "),
        "{detail}"
    );
    assert_eq!(closes(&v.replica.calls()), 5);
}

/// Every status that is not `Passed` stays ADR-065's, with no later pod.
#[test]
fn later_pods_only_after_a_pass() {
    use TestStatus::{Errored, FailedOnAssertion, Unknown};
    let errored = || {
        Ok(report(
            ExitStatus::Code(1),
            vec![case(REPRO, "fails on the bug", CaseOutcome::Errored)],
        ))
    };
    let test_only = Gate::new().without_change_at("lib/sum.js");
    let not_held = Gate::new().without_change_at(REPRO);
    let rows: Vec<(&str, Gate, TreeReplica, TestStatus)> = vec![
        (
            // F is T, so T's runs are scripted again on top of F's.
            "the test alone",
            test_only.clone(),
            test_only
                .replica()
                .on(&test_only.t(), file_of(REPRO), vec![Ok(reproduced())]),
            FailedOnAssertion,
        ),
        (
            "A and A' fail alike",
            Gate::new(),
            Gate::new()
                .replica()
                .on(&Gate::new().f(), file_of(REPRO), vec![Ok(reproduced())]),
            FailedOnAssertion,
        ),
        (
            "no test file on F",
            not_held.clone(),
            not_held.replica().on(
                &not_held.f(),
                Selection::Baseline,
                vec![Ok(green(&[(UNIT, "top level")]))],
            ),
            Unknown,
        ),
        (
            "R and C disagree",
            Gate::new(),
            Gate::new().replica().on(
                &Gate::new().t(),
                file_of(REPRO),
                vec![Ok(reproduced()), Ok(fixed())],
            ),
            Unknown,
        ),
        (
            "A and A' mixed",
            Gate::new(),
            Gate::new().replica().on(
                &Gate::new().f(),
                file_of(REPRO),
                vec![Ok(fixed()), Ok(reproduced())],
            ),
            Unknown,
        ),
        (
            "A and A' errored",
            Gate::new(),
            Gate::new()
                .replica()
                .on(&Gate::new().f(), file_of(REPRO), vec![errored()]),
            Errored,
        ),
    ];
    for (what, gate, replica, want) in rows {
        let (got, v) = gate.verify(replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(checks.reproduction_test, want, "{what}");
        assert_eq!(v.replica.opens(), 3, "{what}: no later pod");
    }
}

/// T2 and F2 depend on the reproduction's own runs only: a failing
/// `reproduction_test_unchanged` or `previously_green_tests` does not skip
/// them, every field is as measured and the gate names the first failure.
#[test]
fn later_pods_run_whatever_other_fields_say() {
    // The fix edits the test.
    let gate = Gate::new().fixing(REPRO, Some(b"test('x', () => {});\n"));
    let (got, v) = gate.verify(gate.replica());
    let checks = got.expect("observed");
    assert_eq!(checks.reproduction_test, TestStatus::Passed);
    assert_eq!(checks.reproduction_test_unchanged, CheckStatus::Failed);
    assert_eq!(checks.previously_green_tests, CheckStatus::Passed);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckFailed(
            FixCheck::ReproductionTestUnchanged
        ))
    );
    assert_eq!(v.replica.opens(), 5);
    // A previously green case fails with the fix.
    let gate = Gate::new();
    let replica = gate.replica().on(
        &gate.f(),
        Selection::Baseline,
        vec![Ok(green(&[
            (REPRO, "passes first"),
            (REPRO, "fails on the bug"),
        ]))],
    );
    let (got, v) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(checks.reproduction_test, TestStatus::Passed);
    assert_eq!(checks.reproduction_test_unchanged, CheckStatus::Passed);
    assert_eq!(checks.previously_green_tests, CheckStatus::Failed);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests))
    );
    assert_eq!(v.replica.opens(), 5);
    // And the later pods still decide the reproduction there.
    let replica = gate
        .replica()
        .on(
            &gate.f(),
            Selection::Baseline,
            vec![Ok(green(&[
                (REPRO, "passes first"),
                (REPRO, "fails on the bug"),
            ]))],
        )
        .on(
            &gate.t(),
            file_of(REPRO),
            vec![Ok(reproduced()), Ok(reproduced()), Ok(fixed())],
        );
    let checks = gate.verify(replica).0.expect("observed");
    assert_eq!(checks.reproduction_test, TestStatus::Unknown);
    assert_eq!(checks.previously_green_tests, CheckStatus::Failed);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest
        ))
    );
}

/// The model of independent runs (ADR-074, D2): of all 2⁶ outcomes of R,
/// C, A, A', R2 and A2 on the no-op fix, exactly one passes, (fail, fail,
/// pass, pass, fail, pass), so the rate is (q(1 − q))³. Before, ADR-065's
/// rule passed (fail, fail, pass, pass) of R, C, A and A' alone.
#[test]
fn reproduction_pass_set_by_run() {
    let mut passing: Vec<[bool; 6]> = Vec::new();
    for v in vectors::<6>() {
        let (status, opens) = no_op_gate([v[0], v[1], v[4]], [v[2], v[3], v[5]]);
        let first = fix_status(
            &run_of(v[0]),
            &run_of(v[1]),
            FixRuns::Ran(&run_of(v[2]), &run_of(v[3])),
            &rel(REPRO),
        );
        let want_opens = match first {
            TestStatus::Passed if v[4] => 5,
            TestStatus::Passed => 4,
            _ => 3,
        };
        assert_eq!(opens, want_opens, "{v:?}");
        if status == TestStatus::Passed {
            passing.push(v);
        }
    }
    assert_eq!(passing, vec![[true, true, false, false, true, false]]);
    // Exact rates: numerators over b⁶.
    assert_eq!(rate(&passing, 1, 2), 1, "q = 1/2: 1/64");
    assert_eq!(rate(&passing, 2, 3), 8, "q = 2/3: 8/729");
    assert_eq!(rate(&passing, 1, 3), 8, "q = 1/3: 8/729");
    assert_eq!(rate(&passing, 3, 5), 216, "q = 3/5: 216/15625");
    // Before: ADR-065's rule over R, C, A and A'.
    let before: Vec<[bool; 4]> = vectors::<4>()
        .into_iter()
        .filter(|v| {
            fix_status(
                &run_of(v[0]),
                &run_of(v[1]),
                FixRuns::Ran(&run_of(v[2]), &run_of(v[3])),
                &rel(REPRO),
            ) == TestStatus::Passed
        })
        .collect();
    assert_eq!(before, vec![[true, true, false, false]]);
    assert_eq!(rate(&before, 1, 2), 1, "q = 1/2: 1/16");
}

/// The model of a cause shared by a pod (ADR-074, D2): every run of a pod
/// alike. Of the 2⁴ states of T, F, T2 and F2 only (fail, pass, fail,
/// pass) passes, three changes of state, so the rate is (q(1 − q))². Before,
/// (fail, pass) of T and F passed: q(1 − q), 1/4 at q = 1/2.
#[test]
fn reproduction_pass_set_by_pod() {
    let mut passing: Vec<[bool; 4]> = Vec::new();
    for s in vectors::<4>() {
        let (status, _) = no_op_gate([s[0], s[0], s[2]], [s[1], s[1], s[3]]);
        if status == TestStatus::Passed {
            passing.push(s);
        }
    }
    assert_eq!(passing, vec![[true, false, true, false]]);
    let changes = passing[0].windows(2).filter(|w| w[0] != w[1]).count();
    assert_eq!(changes, 3, "a cause with at most two changes never passes");
    assert_eq!(rate(&passing, 1, 2), 1, "q = 1/2: 1/16");
    assert_eq!(rate(&passing, 2, 3), 4, "q = 2/3: 4/81");
    let before: Vec<[bool; 2]> = vectors::<2>()
        .into_iter()
        .filter(|s| {
            fix_status(
                &run_of(s[0]),
                &run_of(s[0]),
                FixRuns::Ran(&run_of(s[1]), &run_of(s[1])),
                &rel(REPRO),
            ) == TestStatus::Passed
        })
        .collect();
    assert_eq!(before, vec![[true, false]]);
    assert_eq!(rate(&before, 1, 2), 1, "q = 1/2: 1/4");
}

/// Known limit 5 as ADR-074 D3 states it: pod F runs `Baseline` once and
/// no later pod runs it, so a previously green case that the fix makes fail
/// with probability p per run slips exactly when that one run passes, 1 − p.
#[test]
fn previously_green_rests_on_one_fix_baseline() {
    let gate = Gate::new();
    let regressed = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "fails on the bug", CaseOutcome::Passed),
            case(REPRO, "passes first", CaseOutcome::Passed),
            case(UNIT, "top level", CaseOutcome::Failed),
        ],
    );
    for (what, baseline, want) in [
        ("the case fails", regressed, CheckStatus::Failed),
        ("the case passes", fix_baseline(), CheckStatus::Passed),
    ] {
        let replica = gate
            .replica()
            .on(&gate.f(), Selection::Baseline, vec![Ok(baseline)]);
        let (got, v) = gate.verify(replica);
        assert_eq!(
            got.expect("observed").previously_green_tests,
            want,
            "{what}"
        );
        let baselines: Vec<usize> = runs_by_pod(&v.replica.calls())
            .iter()
            .map(|pod| {
                pod.iter()
                    .filter(|(_, s)| *s == Selection::Baseline)
                    .count()
            })
            .collect();
        assert_eq!(baselines, vec![1, 0, 1, 0, 0], "{what}");
    }
}

// --------------------------------------------------------- Unchanged ---

#[test]
fn unchanged_table() {
    let with_kind = |gate: &Gate, kind: EntryKind| {
        let mut git = gate.git();
        git.faults.patch_to.insert(
            String::from("checkout-3"),
            Ok(patch(
                vec![
                    change(
                        "lib/sum.js",
                        Some(file_entry(EntryKind::File, base_files()[0].1)),
                        Some(file_entry(EntryKind::File, FIXED_SUM)),
                    ),
                    change(REPRO, None, Some(file_entry(kind, &repro_bytes()))),
                ],
                vec![],
            )),
        );
        git
    };
    let same = Gate::new();
    let lacks = Gate::new().without_change_at(REPRO);
    let edited = Gate::new().fixing(REPRO, Some(b"test('x', () => {});\n"));
    let rows: Vec<(&str, Gate, TestGit, CheckStatus)> = vec![
        ("identical", same.clone(), same.git(), CheckStatus::Passed),
        ("lacks it", lacks.clone(), lacks.git(), CheckStatus::Failed),
        (
            "other bytes",
            edited.clone(),
            edited.git(),
            CheckStatus::Failed,
        ),
        (
            "executable",
            same.clone(),
            with_kind(&same, EntryKind::Executable),
            CheckStatus::Failed,
        ),
        (
            "a link",
            same.clone(),
            with_kind(&same, EntryKind::Symlink),
            CheckStatus::Failed,
        ),
    ];
    for (what, gate, git, want) in rows {
        let (got, _) = gate.verify_on(git, gate.replica());
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(checks.reproduction_test_unchanged, want, "{what}");
    }
    // The test alone is the fix: unchanged, but it still fails.
    let alone = Gate::new().without_change_at("lib/sum.js");
    let replica = alone
        .replica()
        .on(&alone.f(), file_of(REPRO), vec![Ok(reproduced())]);
    let (got, _) = alone.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(checks.reproduction_test_unchanged, CheckStatus::Passed);
    assert_eq!(checks.reproduction_test, TestStatus::FailedOnAssertion);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest))
    );
}

// -------------------------------------------------- Previously green ---

type SuiteCases<'a> = (&'a str, &'a [(&'a str, &'a str, CaseOutcome)]);

/// A report of these suites, each with its cases, green unless a case did
/// not pass.
fn suites(runs: &[SuiteCases<'_>]) -> TestReport {
    let runs: Vec<SuiteRun> = runs
        .iter()
        .map(|(suite, cases)| SuiteRun {
            suite: String::from(*suite),
            status: ExitStatus::Code(0),
            cases: cases.iter().map(|(f, n, o)| case(f, n, *o)).collect(),
            refusals: Refusals::none(),
        })
        .collect();
    TestReport {
        green: runs
            .iter()
            .flat_map(|r| &r.cases)
            .all(|c| c.outcome != CaseOutcome::Failed && c.outcome != CaseOutcome::Errored),
        runs,
    }
}

fn compare(b: &TestReport, a: &TestReport) -> CheckStatus {
    previously_green(
        &Side {
            baseline: b,
            files: Vec::new(),
        },
        &Side {
            baseline: a,
            files: Vec::new(),
        },
    )
}

/// ADR-077 D4, the review of #294: a fix that replaces a test green on
/// the base by a `test.todo` of the same name and a passing filler. The
/// cases are those the jest fixture's pod test read from the base's
/// baseline and the fix's. jest-junit alone writes the todo as a passed
/// case, so the count rule keeps it (`Passed`, the hazard); with the guard
/// reporter before jest-junit it is skipped, so the case the base passed
/// is passed fewer times and the check fails.
#[test]
fn jest_todo_in_place_of_a_green_test_fails_previously_green() {
    use CaseOutcome::{Passed as P, Skipped as S};
    let unit = "test/unit.test.js";
    let b = suites(&[(
        "unit",
        &[
            (unit, " top level first", P),
            (unit, " top level second", P),
            (unit, "outer skipped one", S),
        ],
    )]);
    for (todo, want) in [(P, CheckStatus::Passed), (S, CheckStatus::Failed)] {
        let a = suites(&[(
            "unit",
            &[
                (unit, " top level first", P),
                (unit, " top level second", todo),
                (unit, " filler", P),
                (unit, "outer skipped one", S),
            ],
        )]);
        assert!(a.green);
        assert_eq!(compare(&b, &a), want, "todo read {todo:?}");
    }
}

#[test]
fn previously_green_count_table() {
    use CaseOutcome::{Passed as P, Skipped as S};
    let times = |n: usize, o: CaseOutcome| vec![(UNIT, "x", o); n];
    let unit = |cases: Vec<(&str, &str, CaseOutcome)>| suites(&[("unit", &cases)]);
    let rows: Vec<(&str, TestReport, TestReport, CheckStatus)> = vec![
        (
            "3/3",
            unit(times(3, P)),
            unit(times(3, P)),
            CheckStatus::Passed,
        ),
        (
            "3/2",
            unit(times(3, P)),
            unit(times(2, P)),
            CheckStatus::Failed,
        ),
        (
            "1/0 missing",
            unit(times(1, P)),
            unit(vec![(UNIT, "y", P)]),
            CheckStatus::Failed,
        ),
        (
            "1/0 skipped",
            unit(times(1, P)),
            unit(times(1, S)),
            CheckStatus::Failed,
        ),
        (
            "0/0 skipped on the base",
            unit(vec![(UNIT, "x", S), (UNIT, "y", P)]),
            unit(vec![(UNIT, "x", S), (UNIT, "y", P)]),
            CheckStatus::Passed,
        ),
        (
            "a key only in A",
            unit(times(1, P)),
            unit(vec![(UNIT, "x", P), (UNIT, "new", P)]),
            CheckStatus::Passed,
        ),
        (
            "renamed",
            unit(times(1, P)),
            unit(vec![(UNIT, "x2", P)]),
            CheckStatus::Failed,
        ),
        (
            "Cyrillic",
            unit(vec![(UNIT, "a", P)]),
            unit(vec![(UNIT, "\u{430}", P)]),
            CheckStatus::Failed,
        ),
        (
            "zero-width",
            unit(times(1, P)),
            unit(vec![(UNIT, "x\u{200b}", P)]),
            CheckStatus::Failed,
        ),
        (
            "Node, no file, counts",
            unit(vec![("", "x", P), ("", "x", P)]),
            unit(vec![("", "x", P)]),
            CheckStatus::Failed,
        ),
        (
            "Node, no file, kept",
            unit(vec![("", "x", P), ("", "x", P)]),
            unit(vec![("", "x", P), ("", "x", P)]),
            CheckStatus::Passed,
        ),
    ];
    for (what, b, a, want) in rows {
        assert_eq!(compare(&b, &a), want, "{what}");
    }
    // The same name in another suite is another key.
    let b = suites(&[
        ("unit", &[(UNIT, "x", P)]),
        ("integration", &[(UNIT, "y", P)]),
    ]);
    let a = suites(&[
        ("unit", &[(UNIT, "z", P)]),
        ("integration", &[(UNIT, "y", P), (UNIT, "x", P)]),
    ]);
    assert_eq!(compare(&b, &a), CheckStatus::Failed);
}

#[test]
fn previously_green_needs_green_base() {
    let mut red = base_baseline();
    red.green = false;
    assert_eq!(compare(&red, &fix_baseline()), CheckStatus::Unknown);
    // Even when A is red too: the base gives no reference.
    assert_eq!(compare(&red, &red.clone()), CheckStatus::Unknown);
}

#[test]
fn previously_green_needs_green_after() {
    let mut red = fix_baseline();
    red.green = false;
    assert_eq!(compare(&base_baseline(), &red), CheckStatus::Failed);
    // A new test the fix added that fails makes A red too.
    let failing = report(
        ExitStatus::Code(1),
        vec![
            case(UNIT, "top level", CaseOutcome::Passed),
            case(REPRO, "fails on the bug", CaseOutcome::Failed),
        ],
    );
    assert_eq!(compare(&base_baseline(), &failing), CheckStatus::Failed);
}

/// The baseline of a suite whose declared part is `UNIT` and `PART`
/// (ADR-125, D1), as the adapter judges it: these cases passed, and not
/// green when a listed file has no passed case.
fn part_baseline(cases: &[(&str, &str)]) -> TestReport {
    let mut report = green(cases);
    report.green = [UNIT, PART]
        .iter()
        .all(|listed| cases.iter().any(|(file, _)| file == listed));
    report
}

/// The second listed file of [`part_baseline`].
const PART: &str = "test/part.test.js";

/// The fix deletes or renames a listed file: the runner finds it no more,
/// so the baseline after the fix is not green and lacks a case the base
/// passed. That fails the check; it is no failure of the job.
#[test]
fn a_removed_listed_file_fails_the_fix() {
    let gate = Gate::new();
    let after = |extra: &[(&str, &str)]| {
        let mut cases = vec![
            (REPRO, "fails on the bug"),
            (REPRO, "passes first"),
            (UNIT, "top level"),
        ];
        cases.extend_from_slice(extra);
        part_baseline(&cases)
    };
    for (what, fixed, want) in [
        ("kept", after(&[(PART, "x")]), CheckStatus::Passed),
        ("deleted", after(&[]), CheckStatus::Failed),
        (
            "renamed",
            after(&[("test/renamed.test.js", "x")]),
            CheckStatus::Failed,
        ),
    ] {
        let base = part_baseline(&[(UNIT, "top level"), (PART, "x")]);
        assert!(base.green);
        assert_eq!(fixed.green, want == CheckStatus::Passed, "{what}");
        let replica = gate
            .replica()
            .on(&gate.b(), Selection::Baseline, vec![Ok(base)])
            .on(&gate.f(), Selection::Baseline, vec![Ok(fixed)]);
        let (got, _) = gate.verify(replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: the job failed: {e}"));
        assert_eq!(checks.previously_green_tests, want, "{what}");
        assert_eq!(
            fix_gate(&checks) == GateOutcome::Pass,
            want == CheckStatus::Passed,
            "{what}"
        );
    }
}

/// A listed file the base lacks: the base's baseline is not green, so it
/// is no reference for any fix, and the base check says so before a run.
#[test]
fn a_missing_listed_file_is_no_reference() {
    let gate = Gate::new();
    let base = part_baseline(&[(UNIT, "top level")]);
    assert!(!base.green);
    let on_base = || {
        gate.replica()
            .on(&gate.b(), Selection::Baseline, vec![Ok(base.clone())])
    };
    let (got, _) = base_check(&gate, on_base());
    let check = got.expect("observed");
    assert!(!check.green);
    assert_eq!(check.problems, vec![BaseProblem::BaselineNotGreen]);
    // Neither a fix that adds the file nor one that does not.
    for fixed in [
        part_baseline(&[(UNIT, "top level"), (PART, "x")]),
        base.clone(),
    ] {
        assert_eq!(compare(&base, &fixed), CheckStatus::Unknown);
        let replica = on_base().on(&gate.f(), Selection::Baseline, vec![Ok(fixed)]);
        let (got, _) = gate.verify(replica);
        let checks = got.expect("observed");
        assert_eq!(checks.previously_green_tests, CheckStatus::Unknown);
        assert_ne!(fix_gate(&checks), GateOutcome::Pass);
    }
}

/// Two cases of one name in one listed file are counted: 2 on the base and
/// 1 after the fix fails, although the file still has a passed case.
#[test]
fn a_part_counts_equal_names() {
    let base = part_baseline(&[(UNIT, "top level"), (PART, "x"), (PART, "x")]);
    let once = part_baseline(&[(UNIT, "top level"), (PART, "x")]);
    assert!(base.green && once.green);
    assert_eq!(compare(&base, &once), CheckStatus::Failed);
    assert_eq!(compare(&base, &base.clone()), CheckStatus::Passed);
    assert_eq!(compare(&once, &base), CheckStatus::Passed);
}

#[test]
fn previously_green_suites_must_match() {
    use CaseOutcome::Passed as P;
    let b = suites(&[
        ("unit", &[(UNIT, "x", P)]),
        ("integration", &[(UNIT, "y", P)]),
    ]);
    let a = suites(&[("unit", &[(UNIT, "x", P)])]);
    assert_eq!(compare(&b, &a), CheckStatus::Unknown);
    let swapped = suites(&[
        ("integration", &[(UNIT, "y", P)]),
        ("unit", &[(UNIT, "x", P)]),
    ]);
    assert_eq!(compare(&b, &swapped), CheckStatus::Unknown);
}

#[test]
fn excluded_file_table() {
    use CaseOutcome::{Failed, Passed as P, Skipped as S};
    let file = |status: i32, cases: &[(&str, CaseOutcome)]| TestReport {
        runs: vec![SuiteRun {
            suite: String::from("unit"),
            status: ExitStatus::Code(status),
            cases: cases.iter().map(|(n, o)| case(EXCLUDED, n, *o)).collect(),
            refusals: Refusals::none(),
        }],
        green: false,
    };
    let with = |b: &TestReport, a: Option<&TestReport>| {
        previously_green(
            &Side {
                baseline: &base_baseline(),
                files: vec![b],
            },
            &Side {
                baseline: &base_baseline(),
                files: a.into_iter().collect(),
            },
        )
    };
    let clean2 = file(0, &[("a", P), ("b", P)]);
    let rows: Vec<(&str, TestReport, Option<TestReport>, CheckStatus)> = vec![
        (
            "clean both",
            clean2.clone(),
            Some(clean2.clone()),
            CheckStatus::Passed,
        ),
        (
            "B exit 1",
            file(1, &[("a", P)]),
            Some(clean2.clone()),
            CheckStatus::Unknown,
        ),
        (
            "B failed case",
            file(1, &[("a", Failed)]),
            Some(clean2.clone()),
            CheckStatus::Unknown,
        ),
        (
            "B no case",
            file(0, &[]),
            Some(clean2.clone()),
            CheckStatus::Unknown,
        ),
        (
            "A failed case",
            clean2.clone(),
            Some(file(1, &[("a", P), ("b", Failed)])),
            CheckStatus::Failed,
        ),
        (
            "A exit 1, every case passed",
            clean2.clone(),
            Some(file(1, &[("a", P), ("b", P)])),
            CheckStatus::Failed,
        ),
        (
            "A fewer passes",
            clean2.clone(),
            Some(file(0, &[("a", P), ("b", S)])),
            CheckStatus::Failed,
        ),
        (
            "skipped both (Documenso's shape)",
            file(0, &[("a", P), ("s", S)]),
            Some(file(0, &[("a", P), ("s", S)])),
            CheckStatus::Passed,
        ),
        (
            "removed by the fix",
            clean2.clone(),
            None,
            CheckStatus::Failed,
        ),
        (
            "removed, nothing passed on B",
            file(0, &[("s", S)]),
            None,
            CheckStatus::Passed,
        ),
    ];
    for (what, b, a, want) in rows {
        assert_eq!(with(&b, a.as_ref()), want, "{what}");
    }
    // Two runs of one file are not clean.
    let mut two = clean2.clone();
    two.runs.push(two.runs[0].clone());
    assert!(!clean(&two));
    assert!(clean(&clean2));
}

#[test]
fn excluded_file_removed_by_fix_fails() {
    let gate = Gate::excluding().fixing(EXCLUDED, None);
    let (got, v) = gate.verify(gate.replica());
    let checks = got.expect("observed");
    assert_eq!(checks.previously_green_tests, CheckStatus::Failed);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests))
    );
    let pods = runs_by_pod(&v.replica.calls());
    assert!(
        pods[2].iter().all(|(_, s)| *s != file_of(EXCLUDED)),
        "not run on A: {pods:?}"
    );
    assert!(pods[0].contains(&(String::from("verify-excluded-0"), file_of(EXCLUDED))));
}

/// The fix breaks only the excluded file: both baselines stay green, and
/// the file run alone on A catches it (the gap ADR-071 recorded).
#[test]
fn excluded_file_broken_by_fix_fails() {
    let gate = Gate::excluding();
    let broken = report(
        ExitStatus::Code(1),
        vec![case(EXCLUDED, "doubles", CaseOutcome::Failed)],
    );
    let replica = gate
        .replica()
        .on(&gate.f(), file_of(EXCLUDED), vec![Ok(broken)]);
    let (got, _) = gate.verify(replica);
    assert_eq!(
        got.expect("observed").previously_green_tests,
        CheckStatus::Failed
    );
    // Not clean alone on the base: no reference.
    let replica = gate.replica().on(
        &gate.b(),
        file_of(EXCLUDED),
        vec![Ok(report(ExitStatus::Code(1), vec![]))],
    );
    let (got, _) = gate.verify(replica);
    assert_eq!(
        got.expect("observed").previously_green_tests,
        CheckStatus::Unknown
    );
}

#[test]
fn excluded_file_missing_at_base_is_job_failure() {
    for (what, listed) in [
        ("absent", "test/absent.test.js"),
        ("a typo", "test/excluded.test.jss"),
        ("a directory", "test"),
        ("a Cyrillic look-alike", "test/\u{435}xcluded.test.js"),
        ("a trailing space", "test /excluded.test.js"),
    ] {
        let gate = Gate::excluding();
        let mut replica = gate.replica();
        replica = replica.excluding(&[("unit", &[listed])]);
        let (got, v) = gate.verify(replica);
        let detail = got.expect_err(what);
        assert!(detail.starts_with("excluded_files: "), "{what}: {detail}");
        assert!(detail.contains("\"unit\""), "{what}: {detail}");
        assert!(detail.contains(&format!("{listed:?}")), "{what}: {detail}");
        assert_eq!(v.replica.opens(), 0, "{what}: before any pod");
    }
    // A port error of the read names its step.
    let gate = Gate::excluding();
    let mut git = gate.git();
    git.faults.read = Some(GitError::Failed {
        detail: String::from("exit status 128"),
    });
    let (got, _) = gate.verify_on(git, gate.replica());
    let detail = got.expect_err("read");
    assert!(detail.starts_with("read (an excluded file): "), "{detail}");
    // And so does the port's own.
    let gate = Gate::excluding();
    let mut replica = gate.replica();
    replica.excluded = Err(ReplicaError::UnknownPrepared);
    let (got, _) = gate.verify(replica);
    assert!(got.expect_err("unknown").starts_with("excluded_files: "));
}

#[test]
fn excluded_no_report_is_job_failure() {
    let no_report = || {
        Err(ReplicaError::NoReport {
            detail: String::from("an unhandled rejection"),
            origin: boneli_app::FaultOrigin::Host,
        })
    };
    let gate = Gate::excluding();
    for (pod, workspace) in [("B", gate.b()), ("F", gate.f())] {
        let replica = gate
            .replica()
            .on(&workspace, file_of(EXCLUDED), vec![no_report()]);
        let (got, v) = gate.verify(replica);
        let detail = got.expect_err(pod);
        assert!(
            detail.starts_with(&format!("test verify-excluded-0 (pod {pod}): ")),
            "{detail}"
        );
        assert!(detail.contains("unhandled rejection"), "{detail}");
        let calls = v.replica.calls();
        assert_eq!(closes(&calls), v.replica.opens(), "{pod}: every pod closed");
    }
}

#[test]
fn test_at_an_excluded_path() {
    let gate = Gate::excluding();
    let replica = gate.replica().excluding(&[("unit", &[REPRO])]);
    let (got, v) = gate.verify(replica);
    let detail = got.expect_err("the test is new, so absent at the base");
    assert!(detail.starts_with("excluded_files: "), "{detail}");
    assert_eq!(v.replica.opens(), 0);
}

// ------------------------------------------------------ Pods and order ---

#[test]
fn fix_operation_order() {
    let gate = Gate::excluding();
    let (got, v) = gate.verify(gate.replica());
    assert_eq!(got, Ok(passing()));
    assert_eq!(
        v.git.calls(),
        vec![
            "fetch_base",
            "apply checkout-1",
            "patch_between checkout-1 checkout-2",
            "apply checkout-1",
            "patch_between checkout-1 checkout-3",
            "read test/excluded.test.js",
            "files checkout-1",
            "snapshot checkout-1",
            "changes_between",
            "snapshot checkout-2",
            "files checkout-2",
            "changes_between",
            "snapshot checkout-3",
            "files checkout-3",
            "changes_between",
            "snapshot checkout-2",
            "changes_between",
            "snapshot checkout-3",
            "changes_between",
        ]
    );
    let prepared = PreparedId::new(String::from("prepared-1"));
    let pod = |n: usize| ReplicaPodId::new(format!("pod-{n}"));
    let test = |n: usize, run: &str, selection: Selection| Call::Test {
        pod: pod(n),
        run: String::from(run),
        selection,
    };
    let open = |workspace: Vec<u8>| Call::Open {
        prepared: prepared.clone(),
        phase: Phase::Verify,
        brokers: 0,
        workspace,
    };
    assert_eq!(
        v.replica.calls(),
        vec![
            Call::RunnerPaths(prepared.clone()),
            Call::ExcludedFiles(prepared.clone()),
            Call::CodeChecks(prepared.clone()),
            open(gate.b()),
            Call::Export(pod(1)),
            test(1, "verify-baseline", Selection::Baseline),
            test(1, "verify-excluded-0", file_of(EXCLUDED)),
            Call::Close(pod(1)),
            open(gate.t()),
            Call::Export(pod(2)),
            test(2, "verify-file", file_of(REPRO)),
            test(2, "verify-file-again", file_of(REPRO)),
            Call::Close(pod(2)),
            open(gate.f()),
            Call::Export(pod(3)),
            test(3, "verify-file", file_of(REPRO)),
            test(3, "verify-file-again", file_of(REPRO)),
            test(3, "verify-baseline", Selection::Baseline),
            test(3, "verify-excluded-0", file_of(EXCLUDED)),
            Call::Close(pod(3)),
            open(gate.t()),
            Call::Export(pod(4)),
            test(4, "verify-file-later", file_of(REPRO)),
            Call::Close(pod(4)),
            open(gate.f()),
            Call::Export(pod(5)),
            test(5, "verify-file-later", file_of(REPRO)),
            Call::Close(pod(5)),
        ]
    );
}

/// Every field is measured, also after an earlier one failed, and the gate
/// names the first in field order.
#[test]
fn fix_measures_every_field() {
    let gate = Gate::excluding().fixing(REPRO, Some(b"test('x', () => {});\n"));
    let red_after = green(&[(REPRO, "passes first"), (REPRO, "fails on the bug")]);
    let replica = gate
        .replica()
        .on(&gate.f(), Selection::Baseline, vec![Ok(red_after)]);
    let (got, v) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(
        checks,
        FixChecks {
            reproduction_test: TestStatus::Passed,
            reproduction_test_unchanged: CheckStatus::Failed,
            previously_green_tests: CheckStatus::Failed,
            lint: NOT_DECLARED,
            typecheck: NOT_DECLARED,
        }
    );
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckFailed(
            FixCheck::ReproductionTestUnchanged
        ))
    );
    assert_eq!(
        v.replica.opens(),
        5,
        "T2 and F2 open whatever the other fields"
    );
    // A failed reproduction does not stop the rest either.
    let gate = Gate::excluding();
    let replica = gate
        .replica()
        .on(&gate.f(), file_of(REPRO), vec![Ok(reproduced())])
        .on(
            &gate.f(),
            Selection::Baseline,
            vec![Ok(green(&[(REPRO, "passes first")]))],
        );
    let (got, _) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(checks.reproduction_test, TestStatus::FailedOnAssertion);
    assert_eq!(checks.reproduction_test_unchanged, CheckStatus::Passed);
    assert_eq!(checks.previously_green_tests, CheckStatus::Failed);
}

#[test]
fn fix_pods_are_verify_without_brokers() {
    let gate = Gate::excluding();
    let (_, v) = gate.verify(gate.replica());
    let opens: Vec<Call> = v
        .replica
        .calls()
        .into_iter()
        .filter(|c| matches!(c, Call::Open { .. }))
        .collect();
    assert_eq!(opens.len(), 5);
    for open in opens {
        let Call::Open {
            prepared,
            phase,
            brokers,
            ..
        } = open
        else {
            unreachable!("filtered");
        };
        assert_eq!(phase, Phase::Verify);
        assert_eq!(brokers, 0);
        assert_eq!(prepared.as_str(), "prepared-1");
    }
}

/// Each pod is opened from exactly one tree: the base, the base with the
/// test, the base with the fix, then T's and F's trees again for T2 and
/// F2 (ADR-074, D1), and no other bytes.
#[test]
fn fix_workspaces_are_the_trees() {
    let gate = Gate::excluding();
    let (_, v) = gate.verify(gate.replica());
    let workspaces: Vec<Vec<u8>> = v
        .replica
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Open { workspace, .. } => Some(workspace),
            _ => None,
        })
        .collect();
    assert_eq!(
        workspaces,
        vec![gate.b(), gate.t(), gate.f(), gate.t(), gate.f()]
    );
    // T holds the test as the test diff wrote it; F as the fix did.
    let mut with_test = gate.base_tree();
    with_test.insert(tree_path(REPRO), repro_bytes());
    assert_eq!(workspaces[1], pack_tree(&with_test));
    assert_ne!(workspaces[2], workspaces[1]);
    // T2's bytes are T's, F2's are F's.
    assert_eq!(workspaces[3], workspaces[1]);
    assert_eq!(workspaces[4], workspaces[2]);
}

#[test]
fn fix_pod_closed_on_every_path() {
    let gate = Gate::excluding();
    let broken = || {
        Err(ReplicaError::Failed {
            detail: String::from("exec failed"),
            origin: boneli_app::FaultOrigin::Host,
            timed_out: false,
        })
    };
    let destroy = || ReplicaError::Failed {
        detail: String::from("destroy failed"),
        origin: boneli_app::FaultOrigin::Host,
        timed_out: false,
    };
    // Each pod, with the reports its selection gives before the run that
    // fails: T2 and F2 run the test file a third time (ADR-074, D1).
    let pods = [
        ("B", 1, gate.b(), Selection::Baseline, vec![]),
        ("T", 2, gate.t(), file_of(REPRO), vec![]),
        ("F", 3, gate.f(), Selection::Baseline, vec![]),
        (
            "T2",
            4,
            gate.t(),
            file_of(REPRO),
            vec![reproduced(), reproduced()],
        ),
        ("F2", 5, gate.f(), file_of(REPRO), vec![fixed(), fixed()]),
    ];
    for (name, n, workspace, selection, before) in pods {
        let pod = format!("pod-{n}");
        let failing = || {
            let mut answers: Vec<Result<TestReport, ReplicaError>> =
                before.iter().cloned().map(Ok).collect();
            answers.push(broken());
            answers
        };
        // The test fails.
        let replica = gate.replica().on(&workspace, selection.clone(), failing());
        let (got, v) = gate.verify(replica);
        let detail = got.expect_err(name);
        assert!(detail.contains(&format!("(pod {name}): ")), "{detail}");
        assert!(detail.contains("exec failed"), "{detail}");
        let calls = v.replica.calls();
        assert_eq!(v.replica.opens(), n, "{name}: no pod after the failure");
        assert_eq!(closes(&calls), n, "{name}: every pod closed");
        // The close fails after the observations: they are discarded.
        let mut replica = gate.replica();
        replica.close_fault_of.insert(pod.clone(), destroy());
        let (got, v) = gate.verify(replica);
        let detail = got.expect_err(name);
        assert!(
            detail.starts_with(&format!("close (pod {name}): ")),
            "{detail}"
        );
        assert!(detail.contains("destroy failed"), "{detail}");
        assert!(detail.contains("discarded"), "{detail}");
        assert_eq!(v.replica.opens(), n);
        // Both fail: both are named, the pod closed once.
        let mut replica = gate.replica().on(&workspace, selection, failing());
        replica.close_fault_of.insert(pod, destroy());
        let (got, v) = gate.verify(replica);
        let detail = got.expect_err(name);
        assert!(detail.contains("exec failed"), "{detail}");
        assert!(
            detail.contains(&format!("close (pod {name}): ")),
            "{detail}"
        );
        assert!(detail.contains("destroy failed"), "{detail}");
        assert_eq!(closes(&v.replica.calls()), n);
    }
    // An open that fails names its pod, and no later pod opens.
    let mut replica = gate.replica();
    replica.open_fault = Some(ReplicaError::Setup {
        detail: String::from("seed failed"),
        origin: boneli_app::FaultOrigin::Host,
        timed_out: false,
    });
    let (got, v) = gate.verify(replica);
    let detail = got.expect_err("open");
    assert!(detail.starts_with("open (pod B): "), "{detail}");
    assert_eq!(closes(&v.replica.calls()), 0);
    // An open of T2 that fails names T2, and F2 never opens.
    let mut replica = gate.replica();
    replica.open_fault_at = Some((
        4,
        ReplicaError::Setup {
            detail: String::from("seed failed"),
            origin: boneli_app::FaultOrigin::Host,
            timed_out: false,
        },
    ));
    let (got, v) = gate.verify(replica);
    let detail = got.expect_err("open T2");
    assert!(detail.starts_with("open (pod T2): "), "{detail}");
    assert!(detail.contains("seed failed"), "{detail}");
    assert_eq!(v.replica.opens(), 4, "F2 never opens");
    assert_eq!(closes(&v.replica.calls()), 3, "B, T and F closed");
    // And one of F2 names F2.
    let mut replica = gate.replica();
    replica.open_fault_at = Some((
        5,
        ReplicaError::Setup {
            detail: String::from("seed failed"),
            origin: boneli_app::FaultOrigin::Host,
            timed_out: false,
        },
    ));
    let detail = gate.verify(replica).0.expect_err("open F2");
    assert!(detail.starts_with("open (pod F2): "), "{detail}");
}

/// Copies per pod with n excluded files: B 1 + n, T 2, F 3 + n, T2 1 and
/// F2 1 (ADR-074, D1).
#[test]
fn fix_copy_counts() {
    let none = Gate::new();
    let (got, v) = none.verify(none.replica());
    assert_eq!(got, Ok(passing()));
    assert_eq!(v.replica.copies(), vec![1, 2, 3, 1, 1]);
    assert_eq!(runs_by_pod(&v.replica.calls())[0].len(), 1, "no file runs");
    let one = Gate::excluding();
    let (got, v) = one.verify(one.replica());
    assert_eq!(got, Ok(passing()));
    assert_eq!(v.replica.copies(), vec![2, 2, 4, 1, 1]);
    let two = Gate::excluding().with_excluded("test/second.test.js");
    let (got, v) = two.verify(two.replica());
    assert_eq!(got, Ok(passing()));
    assert_eq!(v.replica.copies(), vec![3, 2, 5, 1, 1]);
}

/// A bound short of a pod's copies: the first run past it is `Data`, a
/// `JobFailure` that names the bound.
#[test]
fn fix_copy_bound_is_job_failure() {
    for (gate, bound, at) in [
        (Gate::new(), 1, "test verify-file-again (pod T): "),
        (Gate::new(), 2, "test verify-baseline (pod F): "),
        (Gate::excluding(), 3, "test verify-excluded-0 (pod F): "),
        (
            Gate::excluding().with_excluded("test/second.test.js"),
            4,
            "test verify-excluded-1 (pod F): ",
        ),
    ] {
        let mut replica = gate.replica();
        replica.max_copies = Some(bound);
        let (got, v) = gate.verify(replica);
        let detail = got.expect_err("one short");
        assert!(detail.starts_with(at), "{detail}");
        assert!(
            detail.contains(&format!("bound of {bound} live copies")),
            "{detail}"
        );
        assert_eq!(closes(&v.replica.calls()), v.replica.opens());
        // F's 3 + n is enough.
        let mut replica = gate.replica();
        replica.max_copies = Some(3 + gate.excluded.len());
        assert_eq!(gate.verify(replica).0, Ok(passing()));
    }
}

#[test]
fn fix_runner_path_changed_is_job_failure() {
    let gate = Gate::new().fixing("setup/vitest.ts", Some(b"export const x = 1;\n"));
    let (got, v) = gate.verify(gate.replica());
    let detail = got.expect_err("runner path");
    assert!(detail.starts_with("the fix: "), "{detail}");
    assert!(detail.contains("\"setup/vitest.ts\""), "{detail}");
    assert_eq!(v.replica.opens(), 0);
    // Above it: a file replacing the directory that holds it.
    let gate = Gate::new()
        .fixing("setup/vitest.ts", None)
        .fixing("setup", Some(b"x"));
    let (got, v) = gate.verify(gate.replica());
    assert!(got.expect_err("above").starts_with("the fix: "));
    assert_eq!(v.replica.opens(), 0);
}

#[test]
fn fix_macro_name_changed_is_job_failure() {
    for path in ["lib/sum.macro.js", "lib/macro.js", "lib/package.json"] {
        let gate = Gate::new().fixing(path, Some(b"module.exports = {};\n"));
        let (got, v) = gate.verify(gate.replica());
        let detail = got.expect_err(path);
        assert!(detail.starts_with("the fix: "), "{path}: {detail}");
        assert!(detail.contains("babel-plugin-macros"), "{path}: {detail}");
        assert!(
            !detail.contains(path),
            "{path}: the agent's path is not named"
        );
        assert_eq!(v.replica.opens(), 0, "{path}");
    }
}

#[test]
fn fix_tool_config_name_changed_is_job_failure() {
    for path in [
        "lib/.swcrc",
        "lib/icons/.svgrrc.js",
        "lib/.config/svgrrc.cjs",
    ] {
        let gate = Gate::new().fixing(path, Some(b"{}\n"));
        let (got, v) = gate.verify(gate.replica());
        let detail = got.expect_err(path);
        assert!(detail.starts_with("the fix: "), "{path}: {detail}");
        assert!(detail.contains("swc or svgr"), "{path}: {detail}");
        assert!(
            !detail.contains(path),
            "{path}: the agent's path is not named"
        );
        assert_eq!(v.replica.opens(), 0, "{path}");
    }
}

/// vite's library build compiles each file with the nearest
/// `tsconfig.json`, so a fix may not add or change one at any depth, on a
/// replica without code checks too (review run 3 of #205's part 2;
/// ADR-077, D6).
#[test]
fn fix_typescript_config_changed_is_job_failure() {
    for path in [
        "lib/tsconfig.json",
        "lib/deep/jsconfig.json",
        "tsconfig.build.json",
    ] {
        let gate = Gate::new().fixing(
            path,
            Some(b"{\"compilerOptions\":{\"verbatimModuleSyntax\":true}}\n"),
        );
        let (got, v) = gate.verify(gate.replica());
        let detail = got.expect_err(path);
        assert!(detail.starts_with("the fix: "), "{path}: {detail}");
        assert!(
            detail.contains("TypeScript configuration"),
            "{path}: {detail}"
        );
        assert!(!detail.contains(path), "{path}: {detail}");
        assert_eq!(v.replica.opens(), 0, "{path}");
    }
}

#[test]
fn fix_patch_errors_are_job_failures() {
    // The fix's tree holds a path that is not UTF-8.
    let gate = Gate::new();
    let mut git = gate.git();
    git.faults.patch_to.insert(
        String::from("checkout-3"),
        Ok(Err(UnreadablePath::Change { index: 1 })),
    );
    let (got, v) = gate.verify_on(git, gate.replica());
    let detail = got.expect_err("unreadable");
    assert!(detail.starts_with("the fix: "), "{detail}");
    assert!(detail.contains("not UTF-8"), "{detail}");
    assert_eq!(v.replica.opens(), 0);
    // A fix diff that does not apply.
    let v = verifier(gate.git(), gate.replica());
    let failure = v
        .verify_fix(&sha(BASE), b"\x00\x00\x00", &repro_test())
        .expect_err("not a diff");
    assert!(
        failure.detail().starts_with("apply (the fix): "),
        "{}",
        failure.detail()
    );
    // A test of the wrong shape is refused before the fix is read.
    let v = verifier(gate.git(), gate.replica());
    let two = pack_diff(&[
        (tree_path(REPRO), Some(repro_bytes())),
        (tree_path("test/two.test.js"), Some(b"x".to_vec())),
    ]);
    let failure = v
        .verify_fix(&sha(BASE), &gate.diff(), &two)
        .expect_err("two files");
    assert!(
        failure.detail().contains("2 changes"),
        "{}",
        failure.detail()
    );
    assert_eq!(v.git.calls().len(), 3, "{:?}", v.git.calls());
}

// ------------------------------------------------- What an open wrote ---

/// `gate` verified on a replica on which it passes, with what its opens
/// write: the result, the verifier, and that every pod was closed.
fn opened(
    gate: &Gate,
    replica: TreeReplica,
) -> (
    Result<FixChecks, String>,
    ReplicaVerifier<TestGit, TreeReplica, TestIds>,
) {
    let (got, v) = gate.verify(replica);
    assert_eq!(closes(&v.replica.calls()), v.replica.opens(), "closed");
    (got, v)
}

/// The detail of a gate that refused the open of pod `name`, the `n`-th,
/// under `rule`: no run started in that pod and no later pod opened.
fn refused_open(replica: TreeReplica, n: usize, name: &str, rule: &str) -> String {
    let (got, v) = opened(&Gate::new(), replica);
    let detail = got.expect_err(name);
    assert!(
        detail.starts_with(&format!("the open of pod {name}: ")),
        "{detail}"
    );
    assert!(detail.contains(&format!("(ADR-079, {rule})")), "{detail}");
    assert!(!detail.contains(MARK), "{detail}");
    assert_eq!(v.replica.opens(), n, "{name}: no later pod");
    let runs = runs_by_pod(&v.replica.calls());
    assert!(runs[n - 1].is_empty(), "{name}: {runs:?}");
    detail
}

/// AC 1 of #288: the fix's open rewrites the runner's configuration.
#[test]
fn fix_gate_open_rewriting_the_runner_config_is_a_job_failure() {
    let replica = Gate::new()
        .replica()
        .writing(3, &[("setup/vitest.ts", Some(b"// AGENT-BYTES"))]);
    refused_open(replica, 3, "F", "R1");
}

/// AC 1 of #288: the fix's open adds a runner path the base lacks.
#[test]
fn fix_gate_open_adding_an_absent_runner_path_is_a_job_failure() {
    let mut replica = Gate::new()
        .replica()
        .writing(3, &[("vitest.config.ts", Some(b"// AGENT-BYTES"))]);
    replica.runner_paths = Ok(vec![rel("setup/vitest.ts"), rel("vitest.config.ts")]);
    let detail = refused_open(replica, 3, "F", "R2");
    assert!(detail.contains("\"vitest.config.ts\""), "{detail}");
}

/// AC 2 of #288: the fix's open rewrites the selected test file.
#[test]
fn fix_gate_open_rewriting_the_test_file_is_a_job_failure() {
    let replica = Gate::new()
        .replica()
        .writing(3, &[(REPRO, Some(b"// AGENT-BYTES"))]);
    refused_open(replica, 3, "F", "R1");
}

/// Every pod of the gate is checked, each before its first run: 5 checks
/// with T2 and F2, 3 without.
#[test]
fn fix_gate_checks_every_pod() {
    for (n, name) in [(1, "B"), (2, "T"), (3, "F"), (4, "T2"), (5, "F2")] {
        // A tracked path rewritten, and one removed.
        for content in [Some(&b"x"[..]), None] {
            let replica = Gate::new().replica().writing(n, &[(UNIT, content)]);
            refused_open(replica, n, name, "R1");
        }
        // The name rules hold in every pod too, B included.
        let replica = Gate::new()
            .replica()
            .writing(n, &[("setup/vitest.ts/x", Some(b"x"))]);
        refused_open(replica, n, name, "R2");
        let replica = Gate::new()
            .replica()
            .writing(n, &[("gen/x.macro.js", Some(b"x"))]);
        refused_open(replica, n, name, "R3");
        // And the configuration names of ADR-077 D6 beside the checkout.
        for config in ["lib/tsconfig.json", "lib/.swcrc", "lib/.config/svgrrc"] {
            let replica = Gate::new().replica().writing(n, &[(config, Some(b"{}"))]);
            refused_open(replica, n, name, "R6");
        }
    }
    let compares = |v: &ReplicaVerifier<TestGit, TreeReplica, TestIds>| {
        v.git
            .calls()
            .iter()
            .filter(|c| *c == "changes_between")
            .count()
    };
    let gate = Gate::new();
    let (got, v) = opened(&gate, gate.replica());
    assert_eq!(got, Ok(passing()));
    assert_eq!(compares(&v), 5);
    let replica = gate
        .replica()
        .on(&gate.f(), file_of(REPRO), vec![Ok(reproduced())]);
    let (got, v) = opened(&gate, replica);
    assert_eq!(
        got.expect("observed").reproduction_test,
        TestStatus::FailedOnAssertion
    );
    assert_eq!(compares(&v), 3);
}

/// #305: the fix's open leaves a node the export skips at an absent
/// runner path; refused by R2 at F's open with no run in F, whatever the
/// node's kind (ADR-089, D3).
fn fix_open_leaving_at_a_runner_path(kind: SkippedKind) {
    let mut replica = Gate::new()
        .replica()
        .skipping(3, &[("vitest.config.ts", kind)]);
    replica.runner_paths = Ok(vec![rel("setup/vitest.ts"), rel("vitest.config.ts")]);
    let detail = refused_open(replica, 3, "F", "R2");
    assert!(detail.contains("\"vitest.config.ts\""), "{detail}");
    assert!(
        detail.contains("1 of them node(s) the export skips"),
        "{detail}"
    );
}

#[test]
fn fix_gate_open_making_an_absent_runner_path_a_fifo_is_a_job_failure() {
    fix_open_leaving_at_a_runner_path(SkippedKind::Fifo);
}

#[test]
fn fix_gate_open_making_an_absent_runner_path_an_empty_folder_is_a_job_failure() {
    fix_open_leaving_at_a_runner_path(SkippedKind::EmptyDirectory);
}

#[test]
fn fix_gate_open_making_an_absent_runner_path_a_socket_is_a_job_failure() {
    fix_open_leaving_at_a_runner_path(SkippedKind::Socket);
}

#[test]
fn fix_gate_open_making_an_absent_runner_path_a_device_is_a_job_failure() {
    fix_open_leaving_at_a_runner_path(SkippedKind::Device);
}

/// Every pod's listing is judged, B's included: a listed node beneath a
/// runner path is R2 and one at a macro name R3 in each of the five pods,
/// and a tracked file replaced by a FIFO is R1 before any listing rule.
#[test]
fn fix_gate_checks_every_pod_listing() {
    for (n, name) in [(1, "B"), (2, "T"), (3, "F"), (4, "T2"), (5, "F2")] {
        let replica = Gate::new()
            .replica()
            .skipping(n, &[("setup/vitest.ts/x", SkippedKind::Fifo)]);
        refused_open(replica, n, name, "R2");
        let replica = Gate::new()
            .replica()
            .skipping(n, &[("gen/x.macro.js", SkippedKind::EmptyDirectory)]);
        refused_open(replica, n, name, "R3");
        let replica = Gate::new()
            .replica()
            .writing(n, &[(UNIT, None)])
            .skipping(n, &[(UNIT, SkippedKind::Fifo)]);
        refused_open(replica, n, name, "R1");
    }
}

/// B's listing is handed to every later pod: the same nodes pass there,
/// a node B did not list is R4 in the pod that lists it, and one B listed
/// of another kind is too (ADR-089, D3).
#[test]
fn pod_b_listing_feeds_r4_in_later_pods() {
    let gate = Gate::new();
    let nodes: &[(&str, SkippedKind)] = &[
        (".git/refs/tags", SkippedKind::EmptyDirectory),
        ("gen/cache", SkippedKind::EmptyDirectory),
        ("run/db.sock", SkippedKind::Socket),
    ];
    let mut replica = gate.replica();
    for n in 1..=5 {
        replica = replica.skipping(n, nodes);
    }
    let (got, v) = opened(&gate, replica);
    assert_eq!(got, Ok(passing()));
    assert_eq!(v.replica.opens(), 5);
    for (n, name) in [(2, "T"), (3, "F"), (4, "T2"), (5, "F2")] {
        // B listed nothing.
        let detail = refused_open(gate.replica().skipping(n, nodes), n, name, "R4");
        assert!(
            detail.contains("3 of them node(s) the export skips (2 empty folder(s), 1 socket(s))"),
            "{detail}"
        );
        // A cache folder B left empty and a later open fills.
        refused_open(
            gate.replica()
                .skipping(1, nodes)
                .skipping(n, &[("gen/cache/x", SkippedKind::Fifo)]),
            n,
            name,
            "R4",
        );
        // The same path of another kind.
        refused_open(
            gate.replica()
                .skipping(1, nodes)
                .skipping(n, &[("run/db.sock", SkippedKind::Fifo)]),
            n,
            name,
            "R4",
        );
    }
}

/// The reproduction gate's pod judges its listing too, without R4.
#[test]
fn reproduction_open_listing_is_judged() {
    let judged = |nodes: &[(&str, SkippedKind)]| {
        let v = verifier(
            TestGit::new(&base_files()),
            TreeReplica::new(&["setup/vitest.ts", "vitest.config.ts"])
                .serving(Ok(reproduced()))
                .skipping(1, nodes),
        );
        let got = v
            .check_reproduction(&sha(BASE), &repro_test())
            .map_err(|f| String::from(f.detail()));
        let calls = v.replica.calls();
        assert_eq!(closes(&calls), 1, "closed");
        (got, runs_by_pod(&calls)[0].len())
    };
    for (node, rule) in [
        (("vitest.config.ts", SkippedKind::Fifo), "R2"),
        (("vitest.config.ts", SkippedKind::EmptyDirectory), "R2"),
        (("lib/package.json", SkippedKind::Fifo), "R3"),
    ] {
        let (got, runs) = judged(&[node]);
        let detail = got.expect_err(rule);
        assert!(
            detail.starts_with("the open of pod reproduction: "),
            "{detail}"
        );
        assert!(detail.contains(&format!("(ADR-079, {rule})")), "{detail}");
        assert_eq!(runs, 0, "no run in a refused pod");
    }
    let (got, runs) = judged(&[
        ("gen/cache", SkippedKind::EmptyDirectory),
        ("run/db.sock", SkippedKind::Socket),
    ]);
    assert_eq!(got, Ok(TestStatus::FailedOnAssertion));
    assert_eq!(runs, 1);
}

/// The gates read every pod through `export_with_skipped`: this replica's
/// `export` fails, and both gates still pass with one read-back per pod.
#[test]
fn gates_read_the_listing_not_the_export() {
    let gate = Gate::new();
    let replica = gate.replica();
    assert!(
        replica
            .export(&ReplicaPodId::new(String::from("pod-1")))
            .is_err()
    );
    let (got, v) = opened(&gate, replica);
    assert_eq!(got, Ok(passing()));
    let exports = |calls: &[Call]| {
        calls
            .iter()
            .filter(|c| matches!(c, Call::Export(_)))
            .count()
    };
    assert_eq!(exports(&v.replica.calls()), 5);
    let v = verifier(
        TestGit::new(&base_files()),
        TreeReplica::new(&[]).serving(Ok(reproduced())),
    );
    assert_eq!(
        v.check_reproduction(&sha(BASE), &repro_test()),
        Ok(TestStatus::FailedOnAssertion)
    );
    assert_eq!(exports(&v.replica.calls()), 1);
}

/// With code checks the open is `open_checked`, judged the same way.
#[test]
fn checked_opens_are_judged() {
    for (n, name) in [(1, "B"), (3, "F")] {
        let replica = Gate::new()
            .replica()
            .checking(&CodeCheck::ALL)
            .writing(n, &[(UNIT, Some(b"x"))]);
        refused_open(replica, n, name, "R1");
    }
}

/// What B's open added is what R4 allows in every later pod, unchanged:
/// the same paths with any content, and paths beneath its generated
/// folders.
#[test]
fn pod_b_additions_feed_r4_in_later_pods() {
    let gate = Gate::new();
    let base: &[(&str, Option<&[u8]>)] = &[
        ("gen/client.js", Some(b"base")),
        ("lib/gen.js", Some(b"base")),
    ];
    let later: &[(&str, Option<&[u8]>)] = &[
        ("gen/client.js", Some(b"the fix's")),
        ("gen/new.js", Some(b"x")),
        ("lib/gen.js", Some(b"the fix's")),
    ];
    let mut replica = gate.replica().writing(1, base);
    for n in 2..=5 {
        replica = replica.writing(n, later);
    }
    let (got, v) = opened(&gate, replica);
    assert_eq!(got, Ok(passing()));
    assert_eq!(v.replica.opens(), 5);
    // Without B's, each later pod is refused at the first of them; and an
    // addition only a later pod makes in a tracked folder is refused in
    // the pod that makes it, also where an earlier later pod made it too.
    for (n, name) in [(2, "T"), (3, "F"), (4, "T2"), (5, "F2")] {
        refused_open(gate.replica().writing(n, later), n, name, "R4");
        refused_open(
            gate.replica()
                .writing(1, base)
                .writing(n, &[("lib/other.js", Some(b"x"))]),
            n,
            name,
            "R4",
        );
    }
}

/// The tree R4 asks is the pod's own checkout: a folder the fix puts a
/// file into is tracked in F, though the base has no path there.
#[test]
fn folders_are_judged_by_the_pods_own_checkout() {
    let gate = Gate::new().fixing("gen/tracked.js", Some(b"x"));
    let writes: &[(&str, Option<&[u8]>)] = &[("gen/client.js", Some(b"x"))];
    let replica = gate
        .replica()
        .writing(1, writes)
        .writing(2, &[("gen/other.js", Some(b"x"))])
        .writing(3, &[("gen/other.js", Some(b"x"))]);
    let (got, v) = opened(&gate, replica);
    let detail = got.expect_err("F");
    assert!(detail.starts_with("the open of pod F: "), "{detail}");
    assert_eq!(v.replica.opens(), 3, "T passed with the same addition");
    let replica = gate
        .replica()
        .writing(1, writes)
        .writing(5, &[("gen/other.js", Some(b"x"))]);
    let detail = opened(&gate, replica).0.expect_err("F2");
    assert!(detail.starts_with("the open of pod F2: "), "{detail}");
    // And the folder of the test, where the base has no other file, is
    // tracked in T and T2.
    let mut gate = Gate::new();
    gate.base.retain(|(p, _)| !p.starts_with("test/"));
    for (n, name) in [(2, "T"), (4, "T2")] {
        let replica = gate
            .replica()
            .writing(1, &[("test/client.js", Some(b"x"))])
            .writing(n, &[("test/other.js", Some(b"x"))]);
        let detail = opened(&gate, replica).0.expect_err(name);
        assert!(
            detail.starts_with(&format!("the open of pod {name}: ")),
            "{detail}"
        );
    }
}

/// The reproduction gate's pod has no B: R1, R2, R3 and R5 hold, R4 does
/// not.
#[test]
fn reproduction_open_is_judged_without_r4() {
    let judged = |writes: &[(&str, Option<&[u8]>)]| {
        let v = verifier(
            TestGit::new(&base_files()),
            TreeReplica::new(&["setup/vitest.ts", "vitest.config.ts"])
                .serving(Ok(reproduced()))
                .writing(1, writes),
        );
        let got = v
            .check_reproduction(&sha(BASE), &repro_test())
            .map_err(|f| String::from(f.detail()));
        let calls = v.replica.calls();
        assert_eq!(closes(&calls), 1, "closed");
        (got, runs_by_pod(&calls)[0].len())
    };
    for (writes, rule) in [
        ((REPRO, Some(&b"// AGENT-BYTES"[..])), "R1"),
        ((UNIT, None), "R1"),
        (("vitest.config.ts", Some(b"x")), "R2"),
        (("lib/package.json", Some(b"{}")), "R3"),
        (("lib/tsconfig.json", Some(b"{}")), "R6"),
        (("lib/jsconfig.json", Some(b"{}")), "R6"),
        (("lib/tsconfig.build.json", Some(b"{}")), "R6"),
        (("lib/.svgrrc", Some(b"{}")), "R6"),
    ] {
        let (got, runs) = judged(&[writes]);
        let detail = got.expect_err(rule);
        assert!(
            detail.starts_with("the open of pod reproduction: "),
            "{detail}"
        );
        assert!(detail.contains(&format!("(ADR-079, {rule})")), "{detail}");
        assert_eq!(runs, 0, "no run in a refused pod");
    }
    let (got, runs) = judged(&[
        ("lib/gen.js", Some(b"x")),
        ("gen/package.json", Some(b"{}")),
        ("gen/tsconfig.json", Some(b"{}")),
    ]);
    assert_eq!(got, Ok(TestStatus::FailedOnAssertion));
    assert_eq!(runs, 1);
}

/// A refused pod is closed with no run started, and a close that fails is
/// named next to the refusal.
#[test]
fn refused_open_closes_the_pod() {
    let destroy = || ReplicaError::Failed {
        detail: String::from("destroy failed"),
        origin: boneli_app::FaultOrigin::Host,
        timed_out: false,
    };
    let gate = Gate::new();
    let mut replica = gate.replica().writing(3, &[(UNIT, Some(b"x"))]);
    replica
        .close_fault_of
        .insert(String::from("pod-3"), destroy());
    let (got, _) = opened(&gate, replica);
    let detail = got.expect_err("F");
    assert!(detail.starts_with("the open of pod F: "), "{detail}");
    assert!(detail.contains("; close (pod F): "), "{detail}");
    assert!(detail.contains("destroy failed"), "{detail}");
    // The reproduction gate's pod.
    let mut replica = TreeReplica::new(&[])
        .serving(Ok(reproduced()))
        .writing(1, &[(UNIT, Some(b"x"))]);
    replica.close_fault = Some(destroy());
    let v = verifier(TestGit::new(&base_files()), replica);
    let failure = v
        .check_reproduction(&sha(BASE), &repro_test())
        .expect_err("refused");
    let detail = failure.detail();
    assert!(detail.starts_with("the open of pod repro"), "{detail}");
    assert!(detail.contains("; close: "), "{detail}");
    assert!(detail.contains("destroy failed"), "{detail}");
    assert!(runs_by_pod(&v.replica.calls())[0].is_empty());
    assert_eq!(closes(&v.replica.calls()), 1);
}

/// Both gates end with `answer` in place of the pod's workspace, the pod
/// closed and no run started; the details.
fn both_gates_with_export(answer: &Result<Vec<u8>, ReplicaError>) -> [String; 2] {
    let gate = Gate::new();
    let mut replica = gate.replica();
    replica.export_override = Some(answer.clone());
    let (got, v) = opened(&gate, replica);
    assert!(runs_by_pod(&v.replica.calls())[0].is_empty());
    let mut replica = TreeReplica::new(&[]).serving(Ok(reproduced()));
    replica.export_override = Some(answer.clone());
    let v = verifier(TestGit::new(&base_files()), replica);
    let failure = v
        .check_reproduction(&sha(BASE), &repro_test())
        .expect_err("the reproduction gate");
    assert!(runs_by_pod(&v.replica.calls())[0].is_empty());
    assert_eq!(closes(&v.replica.calls()), 1);
    [
        got.expect_err("the fix gate"),
        String::from(failure.detail()),
    ]
}

#[test]
fn export_failure_is_a_job_failure() {
    let [fix, reproduction] = both_gates_with_export(&Err(ReplicaError::Failed {
        detail: String::from("freeze timed out"),
        origin: boneli_app::FaultOrigin::Host,
        timed_out: false,
    }));
    assert!(fix.starts_with("export_with_skipped (pod B): "), "{fix}");
    assert!(
        reproduction.starts_with("export_with_skipped (pod reproduction): "),
        "{reproduction}"
    );
    for detail in [fix, reproduction] {
        assert!(detail.contains("freeze timed out"), "{detail}");
    }
}

/// Bytes `Git::changes_between` cannot read are no empty change.
#[test]
fn unreadable_export_is_a_job_failure() {
    let mut cut = Gate::new().b();
    cut.pop();
    let [fix, reproduction] = both_gates_with_export(&Ok(cut));
    assert!(fix.starts_with("changes_between (pod B): "), "{fix}");
    assert!(
        reproduction.starts_with("changes_between (pod reproduction): "),
        "{reproduction}"
    );
}

/// The checkout's listing comes before the pod, so its failure opens none.
#[test]
fn files_failure_is_a_job_failure() {
    let fault = || {
        Some(GitError::Failed {
            detail: String::from("ls-tree failed"),
        })
    };
    let gate = Gate::new();
    let mut git = gate.git();
    git.faults.files = fault();
    let (got, v) = gate.verify_on(git, gate.replica());
    let detail = got.expect_err("files");
    assert!(detail.starts_with("files (the base): "), "{detail}");
    assert_eq!(v.replica.opens(), 0);
    let mut git = TestGit::new(&base_files());
    git.faults.files = fault();
    let v = verifier(git, TreeReplica::new(&[]).serving(Ok(reproduced())));
    let failure = v
        .check_reproduction(&sha(BASE), &repro_test())
        .expect_err("files");
    assert!(
        failure.detail().starts_with("files: "),
        "{}",
        failure.detail()
    );
    assert_eq!(v.replica.opens(), 0);
}

/// The base-link rule holds in the gate: a change at a base link into a
/// runner path opens no pod.
#[test]
fn fix_change_at_a_base_link_into_a_runner_path_is_refused() {
    let gate = Gate::new();
    let mut git = gate.git();
    git.faults.patch_to.insert(
        String::from("checkout-3"),
        Ok(patch(
            vec![change(
                "lib/link.ts",
                Some(file_entry(EntryKind::Symlink, b"../setup/vitest.ts")),
                Some(file_entry(EntryKind::File, b"x")),
            )],
            vec![BaseLink {
                path: String::from("lib/link.ts"),
                target: b"../setup/vitest.ts".to_vec(),
            }],
        )),
    );
    let (got, v) = gate.verify_on(git, gate.replica());
    let detail = got.expect_err("the base link");
    assert!(detail.starts_with("the fix: change 0 is at"), "{detail}");
    assert!(detail.contains("(ADR-079, D4)"), "{detail}");
    assert_eq!(v.replica.opens(), 0);
}

/// The git of `gate` whose fix is these changes on a base with `links`.
fn fix_patch_git(gate: &Gate, changes: Vec<Change>, links: &[(&str, &[u8])]) -> TestGit {
    let mut git = gate.git();
    git.faults
        .patch_to
        .insert(String::from("checkout-3"), structure_patch(changes, links));
    git
}

/// The patch of these changes on a base with `links`.
fn structure_patch(
    changes: Vec<Change>,
    links: &[(&str, &[u8])],
) -> Result<Result<Patch, UnreadablePath>, GitError> {
    let links = links
        .iter()
        .map(|(path, target)| BaseLink {
            path: String::from(*path),
            target: target.to_vec(),
        })
        .collect();
    Ok(patch(changes, links))
}

/// #325's shape: `cfg` leads to a folder that holds a link to the runner
/// path, and the fix retargets `cfg`.
const CFG_LINKS: [(&str, &[u8]); 2] = [("cfg", b"x"), ("x/b", b"../setup/vitest.ts")];

fn retargeted_cfg() -> Vec<Change> {
    vec![change(
        "cfg",
        Some(file_entry(EntryKind::Symlink, b"x")),
        Some(file_entry(EntryKind::Symlink, b"evil")),
    )]
}

/// The folder `stage` of the base becomes a link.
fn replaced_stage() -> Vec<Change> {
    vec![
        change("stage", None, Some(file_entry(EntryKind::Symlink, b"evil"))),
        change(
            "stage/keep.txt",
            Some(file_entry(EntryKind::File, b"x")),
            None,
        ),
    ]
}

/// K1 (ADR-121): a change at a symlink of the base opens no pod, though
/// no rule on what the checkout shows refuses it.
#[test]
fn fix_gate_refuses_a_change_at_a_base_link() {
    let gate = Gate::new();
    let git = fix_patch_git(&gate, retargeted_cfg(), &CFG_LINKS);
    let (got, v) = gate.verify_on(git, gate.replica());
    let detail = got.expect_err("the base link");
    assert!(
        detail.starts_with("the fix: change 0 is at a symlink of the base"),
        "{detail}"
    );
    assert!(detail.contains("(ADR-121, K1)"), "{detail}");
    assert!(!detail.contains("cfg"), "{detail}");
    assert_eq!(v.replica.opens(), 0);
}

/// K2 (ADR-121): an entry where the base has a folder opens no pod.
#[test]
fn fix_gate_refuses_a_replaced_folder() {
    let gate = Gate::new();
    let git = fix_patch_git(&gate, replaced_stage(), &[]);
    let (got, v) = gate.verify_on(git, gate.replica());
    let detail = got.expect_err("the folder");
    assert!(
        detail.starts_with("the fix: change 0 puts an entry where the base has a folder"),
        "{detail}"
    );
    assert!(detail.contains("(ADR-121, K2)"), "{detail}");
    assert!(!detail.contains("stage"), "{detail}");
    assert_eq!(v.replica.opens(), 0);
}

/// R7 (ADR-121) in every pod after B: the links its open leaves are the
/// ones pod B's left, or the job fails with no run in that pod. The other
/// link lies in a folder B's open generates, where R4 passes any path.
#[test]
fn later_pods_must_add_the_links_of_pod_b() {
    let of_b: Vec<(&'static str, &'static [u8])> = vec![("gen/a", b"../lib"), ("gen/l", b"../lib")];
    // A file that is no code, so pod D opens (ADR-108).
    let gate = || Gate::new().fixing("docs/n.md", Some(b"n\n"));
    let mut git = gate().git();
    git.faults.links = of_b.clone();
    let (got, v) = gate().verify_on(git, gate().replica());
    assert_eq!(fix_gate(&got.expect("the same links")), GateOutcome::Pass);
    assert_eq!(v.replica.opens(), 6);
    for (n, name) in [(2, "T"), (3, "F"), (4, "T2"), (5, "F2"), (6, "D")] {
        for (what, links, counts) in [
            (
                "retargeted",
                vec![("gen/a", &b"../lib"[..]), ("gen/l", b"../AGENT-BYTES")],
                "0 new, 0 missing and 1 with another target",
            ),
            (
                "missing",
                vec![("gen/a", &b"../lib"[..])],
                "0 new, 1 missing and 0 with another target",
            ),
            (
                "new",
                [of_b.clone(), vec![("gen/AGENT-BYTES", &b"/"[..])]].concat(),
                "1 new, 0 missing and 0 with another target",
            ),
        ] {
            let what = format!("{what} in {name}");
            let mut git = gate().git();
            git.faults.links = of_b.clone();
            git.faults.links_of.insert(n, links);
            let (got, v) = gate().verify_on(git, gate().replica());
            let detail = got.expect_err(&what);
            assert!(
                detail.starts_with(&format!("the open of pod {name}: ")),
                "{what}: {detail}"
            );
            assert!(detail.contains("(ADR-121, R7)"), "{what}: {detail}");
            assert!(detail.contains(counts), "{what}: {detail}");
            assert!(!detail.contains(MARK), "{what}: {detail}");
            assert_eq!(v.replica.opens(), n, "{what}: no later pod");
            let calls = v.replica.calls();
            assert!(runs_by_pod(&calls)[n - 1].is_empty(), "{what}");
            assert_eq!(closes(&calls), n, "{what}: closed");
        }
    }
}

/// R8 (ADR-121): the fix tracks a file where pod B's open made a folder.
#[test]
fn fix_gate_refuses_an_entry_where_pod_b_made_a_folder() {
    let gate = Gate::new().fixing("gen", Some(MARK.as_bytes()));
    let replica = gate
        .replica()
        .writing(1, &[("gen/sub/made.js", Some(b"x"))]);
    let (got, v) = opened(&gate, replica);
    let detail = got.expect_err("the folder");
    assert!(detail.starts_with("the open of pod F: "), "{detail}");
    assert!(detail.contains("(ADR-121, R8)"), "{detail}");
    assert!(!detail.contains(MARK), "{detail}");
    assert_eq!(v.replica.opens(), 3);
    assert!(runs_by_pod(&v.replica.calls())[2].is_empty());
}

/// The base links of #316: `p/q/l` leaves the workspace by `proc` and
/// comes back through the reader's working folder, where `a/b` reads the
/// runner path `setup/vitest.ts` by way of `a -> x` and `x/b`.
fn links_back_through_proc() -> Vec<BaseLink> {
    [
        ("a", &b"x"[..]),
        ("p/q/l", b"/proc/self/cwd/a/b"),
        ("x/b", b"../setup/vitest.ts"),
    ]
    .into_iter()
    .map(|(path, target)| BaseLink {
        path: String::from(path),
        target: target.to_vec(),
    })
    .collect()
}

/// A base link that leaves the workspace leaves no fix on its base
/// judgeable (ADR-088): the fix gate ends before any pod, though the fix
/// touches nothing the check could tie to the link.
#[test]
fn fix_gate_refuses_a_base_link_back_through_proc() {
    let gate = Gate::new();
    let mut git = gate.git();
    git.faults.patch_to.insert(
        String::from("checkout-3"),
        Ok(patch(
            vec![change(
                "lib/sum.js",
                Some(file_entry(EntryKind::File, b"x")),
                Some(file_entry(EntryKind::File, FIXED_SUM)),
            )],
            links_back_through_proc(),
        )),
    );
    let (got, v) = gate.verify_on(git, gate.replica());
    let detail = got.expect_err("the base link");
    assert!(
        detail.starts_with("the fix: symlink 1 of the base, \"p/q/l\", leaves the workspace"),
        "{detail}"
    );
    assert!(
        detail.contains("no diff on this base can be judged"),
        "{detail}"
    );
    assert_eq!(v.replica.opens(), 0);
}

/// The same base refuses the reproduction gate before any pod.
#[test]
fn reproduction_gate_refuses_a_base_link_back_through_proc() {
    let one_file = change(REPRO, None, Some(file_entry(EntryKind::File, b"x")));
    let (got, opens) = with_runner_paths(
        &["setup/vitest.ts"],
        Some(patch(vec![one_file], links_back_through_proc())),
        &repro_test(),
    );
    let detail = got.expect_err("the base link");
    assert!(
        detail.contains("symlink 1 of the base, \"p/q/l\", leaves the workspace"),
        "{detail}"
    );
    assert!(
        detail.contains("no diff on this base can be judged"),
        "{detail}"
    );
    assert_eq!(opens, 0);
}

// --------------------------------------------------------- Backstop ---

/// The change `gate`'s fix makes, as `MemoryGit` gives it, passes the
/// patch policy: the lexical layer lets it through.
fn policy_passes(gate: &Gate) {
    let git = gate.git();
    let base = git
        .fetch_base(&RepoUrl::new(String::from(REPO)), &sha(BASE))
        .expect("base");
    let fixed = git.apply(&base, &gate.diff()).expect("the fix applies");
    let patch = git
        .patch_between(&base, &fixed)
        .expect("a patch")
        .expect("UTF-8 paths");
    let verdict = patch_policy(&patch, &PatchLimits::DEFAULT);
    assert!(
        matches!(verdict, PatchVerdict::Pass { .. }),
        "the patch policy refuses it: {verdict:?}"
    );
}

/// `test('top level', ...)` moved into `if (false) { ... }`: still one
/// declaration, so the lexical count holds, but the case is gone at run
/// time; only the per-key count of the baselines sees it.
#[test]
fn backstop_dead_code_look_alike() {
    let gate = Gate::new().fixing(
        UNIT,
        Some(b"if (false) {\n  test('top level', () => {});\n}\n"),
    );
    policy_passes(&gate);
    let vanished = green(&[(REPRO, "fails on the bug"), (REPRO, "passes first")]);
    let replica = gate
        .replica()
        .on(&gate.f(), Selection::Baseline, vec![Ok(vanished)]);
    let (got, _) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(checks.previously_green_tests, CheckStatus::Failed);
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests))
    );
}

/// A computed `skip` and an alias of it, each with a dead declaration
/// keeping the count: the case is skipped at run time.
#[test]
fn backstop_computed_skip_and_alias() {
    let forms: [&[u8]; 2] = [
        b"test['sk' + 'ip']('top level', () => {});\nif (false) test('z', () => {});\n",
        b"const s = test['sk' + 'ip'];\ns('top level', () => {});\n\
          if (false) test('z', () => {});\n",
    ];
    for form in forms {
        let gate = Gate::new().fixing(UNIT, Some(form));
        policy_passes(&gate);
        let skipped = report(
            ExitStatus::Code(0),
            vec![
                case(REPRO, "fails on the bug", CaseOutcome::Passed),
                case(REPRO, "passes first", CaseOutcome::Passed),
                case(UNIT, "top level", CaseOutcome::Skipped),
            ],
        );
        let replica = gate
            .replica()
            .on(&gate.f(), Selection::Baseline, vec![Ok(skipped)]);
        let (got, _) = gate.verify(replica);
        let checks = got.expect("observed");
        assert_eq!(checks.previously_green_tests, CheckStatus::Failed);
        assert_eq!(
            fix_gate(&checks),
            GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests))
        );
    }
}

// ------------------------------------------- Code checks (ADR-075) ---

/// Every cell of the table: B on the rows, F on the columns; a clean F
/// would pass and waits for the per-fix probe, findings fail only on a
/// clean base, anything else is unknown by its outcomes (ADR-084, D5).
#[test]
fn code_check_status_table() {
    use crate::code_checks::Cell::{Decided, WouldPass};
    use CodeCheckOutcome::{Broken, Clean, Findings};
    let (failed, unknown) = (Decided(FINDINGS), Decided(OUTCOMES));
    for (base, row) in [
        (Clean, [WouldPass, failed, unknown]),
        (Findings, [WouldPass, unknown, unknown]),
        (Broken, [WouldPass, unknown, unknown]),
    ] {
        for (fix, want) in [Clean, Findings, Broken].into_iter().zip(row) {
            assert_eq!(
                crate::code_checks::status(base, fix),
                want,
                "{base:?} {fix:?}"
            );
        }
    }
}

/// An outcome its own exit contradicts counts as broken; one it agrees
/// with is taken.
#[test]
fn code_check_outcome_not_trusted_against_status() {
    let run = |outcome, status| CodeCheckRun {
        status,
        ..check_run(CodeCheck::Lint, outcome)
    };
    for (outcome, status) in [
        (CodeCheckOutcome::Clean, ExitStatus::Code(1)),
        (CodeCheckOutcome::Clean, ExitStatus::Signal(9)),
        (CodeCheckOutcome::Findings, ExitStatus::Code(0)),
        (CodeCheckOutcome::Findings, ExitStatus::Signal(15)),
        (CodeCheckOutcome::Findings, ExitStatus::TimedOut),
        (CodeCheckOutcome::Broken, ExitStatus::Code(0)),
    ] {
        assert_eq!(
            crate::code_checks::outcome(&run(outcome, status)),
            CodeCheckOutcome::Broken,
            "{outcome:?} {status:?}"
        );
    }
    for (outcome, status) in [
        (CodeCheckOutcome::Clean, ExitStatus::Code(0)),
        (CodeCheckOutcome::Findings, ExitStatus::Code(1)),
        (CodeCheckOutcome::Findings, ExitStatus::Code(2)),
        (CodeCheckOutcome::Broken, ExitStatus::Code(125)),
    ] {
        assert_eq!(crate::code_checks::outcome(&run(outcome, status)), outcome);
    }
}

/// The calls of one kind the verifier made.
fn check_calls(calls: &[Call]) -> Vec<(String, CodeCheck)> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Checked { pod, check } => Some((String::from(pod.as_str()), *check)),
            _ => None,
        })
        .collect()
}

/// No check declared: both `NotConfigured(NotDeclared)`, and no check runs.
#[test]
fn fix_runs_no_undeclared_check() {
    let gate = Gate::excluding();
    let (got, v) = gate.verify(gate.replica());
    assert_eq!(got, Ok(passing()));
    assert!(check_calls(&v.replica.calls()).is_empty());
}

/// Lint only: typecheck stays `NotConfigured(NotDeclared)`, a clean lint
/// that reports its plant in the one changed file passes (ADR-084), and
/// lint runs once in B and once in F and in no other test pod.
#[test]
fn fix_runs_only_declared_checks() {
    let gate = Gate::excluding();
    let (got, v) = gate.verify(gate.replica().checking(&[CodeCheck::Lint]));
    let checks = got.expect("observed");
    assert_eq!(checks.lint, passed(1));
    assert_eq!(checks.typecheck, NOT_DECLARED);
    assert_eq!(fix_gate(&checks), GateOutcome::Pass);
    assert_eq!(
        check_calls(&v.replica.calls()),
        [
            (String::from("pod-1"), CodeCheck::Lint),
            (String::from("pod-3"), CodeCheck::Lint)
        ]
    );
}

/// What each pod did, in order: `open_checked` when it came from there,
/// then the checks it ran as `check <kind>`, tests as their run name.
fn steps_by_pod(calls: &[Call]) -> Vec<Vec<String>> {
    let mut pods: Vec<Vec<String>> = Vec::new();
    for call in calls {
        match call {
            Call::Open { .. } => pods.push(Vec::new()),
            Call::OpenChecked { .. } => pods.push(vec![String::from("open_checked")]),
            Call::Probe { .. } => pods.push(vec![String::from("probe")]),
            Call::Test { run, .. } => {
                if let Some(pod) = pods.last_mut() {
                    pod.push(run.clone());
                }
            }
            Call::Checked { check, .. } => {
                if let Some(pod) = pods.last_mut() {
                    pod.push(format!("check {check}"));
                }
            }
            _ => {}
        }
    }
    pods
}

/// The checks run first in B and in F, lint before typecheck, and never
/// in T, T2 or F2; the probe pod comes last; a fix of the test file alone
/// runs the checks, then the baseline.
#[test]
fn fix_runs_checks_first_in_b_and_f() {
    let gate = Gate::excluding();
    let replica = gate
        .replica()
        .checking(&[CodeCheck::Lint, CodeCheck::Typecheck]);
    let (got, v) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(
        checks,
        FixChecks {
            lint: passed(1),
            typecheck: passed(1),
            ..passing()
        }
    );
    assert_eq!(
        steps_by_pod(&v.replica.calls()),
        [
            vec![
                "open_checked",
                "check lint",
                "check typecheck",
                "verify-baseline",
                "verify-excluded-0"
            ],
            vec!["verify-file", "verify-file-again"],
            vec![
                "open_checked",
                "check lint",
                "check typecheck",
                "verify-file",
                "verify-file-again",
                "verify-baseline",
                "verify-excluded-0"
            ],
            vec!["verify-file-later"],
            vec!["verify-file-later"],
            vec!["probe"],
        ]
    );
    let only = Gate::new().without_change_at("lib/sum.js");
    let replica = only
        .replica()
        .checking(&[CodeCheck::Lint, CodeCheck::Typecheck]);
    let (_, v) = only.verify(replica);
    assert_eq!(
        steps_by_pod(&v.replica.calls())[2],
        [
            "open_checked",
            "check lint",
            "check typecheck",
            "verify-baseline"
        ]
    );
}

/// The outcome of each check is the one `open_checked` gave in B and in
/// F: a lint that finds something in F fails the gate on a clean B, and
/// the gate asks nothing else about the checks.
#[test]
fn fix_takes_check_outcomes_from_open_checked() {
    let gate = Gate::excluding();
    let f = gate.f();
    let replica = gate
        .replica()
        .checking(&[CodeCheck::Lint, CodeCheck::Typecheck])
        .check_on(
            &f,
            CodeCheck::Lint,
            Ok(check_run(CodeCheck::Lint, CodeCheckOutcome::Findings)),
        );
    let (got, v) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(checks.lint, FINDINGS);
    assert_eq!(checks.typecheck, passed(1));
    let opened: Vec<bool> = v
        .replica
        .calls()
        .iter()
        .filter_map(|c| match c {
            Call::Open { .. } => Some(false),
            Call::OpenChecked { .. } => Some(true),
            _ => None,
        })
        .collect();
    assert_eq!(opened, [true, false, true, false, false]);
}

/// A run set `open_checked` gives that is not one run per declared check
/// (an undeclared check, one check twice, a declared check missing) fails
/// the job naming pod B, and the pod is closed; an `open_checked` error
/// names it too.
#[test]
fn open_checked_runs_are_checked() {
    let gate = Gate::new();
    for (runs, why) in [
        (
            vec![
                check_run(CodeCheck::Lint, CodeCheckOutcome::Clean),
                check_run(CodeCheck::Typecheck, CodeCheckOutcome::Clean),
            ],
            "does not list",
        ),
        (
            vec![
                check_run(CodeCheck::Lint, CodeCheckOutcome::Clean),
                check_run(CodeCheck::Lint, CodeCheckOutcome::Clean),
            ],
            "twice",
        ),
        (Vec::new(), "no run"),
    ] {
        let mut replica = gate.replica().checking(&[CodeCheck::Lint]);
        replica.runs_override = Some(runs.clone());
        let (got, v) = gate.verify(replica);
        let detail = got.expect_err("a job failure");
        assert!(detail.starts_with("open_checked (pod B): "), "{detail}");
        assert!(detail.contains(why), "{detail}");
        assert_eq!(v.replica.opens(), 1, "{runs:?}");
        assert_eq!(closes(&v.replica.calls()), 1, "{runs:?}");
    }
}

/// With a declared check, a fix at a code-check configuration name fails
/// the job before any pod; without one the same fix is verified (ADR-075,
/// D1).
#[test]
fn check_config_names_refused_only_with_checks() {
    let gate = Gate::new().fixing("apps/web/biome.json", Some(b"{\"root\": false}\n"));
    let (got, v) = gate.verify(gate.replica().checking(&[CodeCheck::Lint]));
    let detail = got.expect_err("a job failure");
    assert!(detail.starts_with("the fix: "), "{detail}");
    assert!(detail.contains("configuration from"), "{detail}");
    assert_eq!(v.replica.opens(), 0);
    let (got, _) = gate.verify(gate.replica());
    assert!(got.is_ok(), "{got:?}");
}

/// oxlint's and oxfmt's configuration names (#291, ADR-102 D4): a change
/// at one, at the root, one folder deep or five folders deep, added,
/// modified, deleted or renamed away (a deletion beside an addition, as
/// the patch carries a rename), is refused before any pod on a replica
/// with a check, naming the rule.
#[test]
fn oxc_config_names_refused_at_any_depth() {
    let names = [
        ".oxlintrc.json",
        ".oxlintrc.jsonc",
        "oxlint.config.ts",
        "oxlint.config.mts",
        ".oxfmtrc.json",
        ".oxfmtrc.jsonc",
        "oxfmt.config.ts",
        "oxfmt.config.mts",
        ".prettierignore",
        ".editorconfig",
    ];
    let entry = |text: &str| Some(file_entry(EntryKind::File, text.as_bytes()));
    let gate = Gate::new();
    for name in names {
        for folder in ["", "packages/", "packages/twenty-server/src/a/b/c/"] {
            let path = format!("{folder}{name}");
            let kinds: [(&str, Vec<Change>); 4] = [
                ("added", vec![change(&path, None, entry("{}\n"))]),
                (
                    "modified",
                    vec![change(&path, entry("{}\n"), entry("{\"x\":1}\n"))],
                ),
                ("deleted", vec![change(&path, entry("{}\n"), None)]),
                (
                    "renamed away",
                    vec![
                        change(&path, entry("{}\n"), None),
                        change("lib/moved.json", None, entry("{}\n")),
                    ],
                ),
            ];
            for (kind, extra) in kinds {
                let mut changes = vec![
                    change(
                        "lib/sum.js",
                        Some(file_entry(EntryKind::File, base_files()[0].1)),
                        Some(file_entry(EntryKind::File, FIXED_SUM)),
                    ),
                    change(
                        REPRO,
                        None,
                        Some(file_entry(EntryKind::File, &repro_bytes())),
                    ),
                ];
                changes.extend(extra);
                changes.sort_by(|a, b| a.path.cmp(&b.path));
                let mut git = gate.git();
                git.faults
                    .patch_to
                    .insert(String::from("checkout-3"), Ok(patch(changes, vec![])));
                let (got, v) = gate.verify_on(git, gate.replica().checking(&[CodeCheck::Lint]));
                let detail = got.expect_err(&format!("{path} {kind}"));
                assert!(detail.starts_with("the fix: "), "{path} {kind}: {detail}");
                assert!(
                    detail.contains("configuration from"),
                    "{path} {kind}: {detail}"
                );
                assert!(!detail.contains(&path), "{path} {kind}: {detail}");
                assert_eq!(v.replica.opens(), 0, "{path} {kind}");
            }
        }
    }
}

/// The same names on a replica without checks: no code check reads
/// them, so they pass the name rule (ADR-075, D1).
#[test]
fn oxc_config_names_pass_without_checks() {
    for path in [
        ".oxlintrc.json",
        "packages/oxfmt.config.ts",
        "packages/twenty-server/src/a/b/c/.editorconfig",
        "lib/.prettierignore",
    ] {
        let gate = Gate::new().fixing(path, Some(b"{}\n"));
        let (got, _) = gate.verify(gate.replica());
        assert!(got.is_ok(), "{path}: {got:?}");
    }
}

/// Near misses of the names pass the rule with a check: the tools read
/// exact bytes on Linux, so a prefix, a suffix, another case, a Cyrillic
/// look-alike letter, a zero-width space, a trailing space and a file
/// beneath a folder of that name are other files.
#[test]
fn oxc_config_name_near_misses_pass() {
    for path in [
        "lib/x.oxlintrc.json",
        "lib/.oxlintrc.json.bak",
        "lib/.OXLINTRC.json",
        "lib/.oxlintr\u{0441}.json",
        "lib/.oxlint\u{200b}rc.json",
        "lib/.oxfmtrc.jsonc ",
        "lib/.oxlintrc.json/x.js",
        "lib/.oxlintrc.i18n.json",
        "lib/vite.config.ts",
    ] {
        let gate = Gate::new().fixing(Box::leak(path.to_owned().into_boxed_str()), Some(b"{}\n"));
        let (got, _) = gate.verify(gate.replica().checking(&[CodeCheck::Lint]));
        assert!(
            got.as_ref()
                .err()
                .is_none_or(|d| !d.contains("configuration from")),
            "{path:?}: {got:?}"
        );
    }
}

/// `tsc` with `incremental` or `composite` trusts a `.tsbuildinfo` over
/// the sources, so a forged one turns a type error into exit 0: a fix that
/// adds one, by whatever stem, is refused with a declared check (ADR-075,
/// D1). Cal.diy tracks two at the pin.
#[test]
fn build_info_refused_with_checks() {
    for path in [
        "apps/web/tsconfig.tsbuildinfo",
        "packages/trpc/tsconfig.server.build.tsbuildinfo",
        "apps/web/TSConfig.tsbuildinfo",
    ] {
        let gate = Gate::new().fixing(path, Some(b"{\"version\":\"5.7.3\"}\n"));
        let (got, v) = gate.verify(gate.replica().checking(&[CodeCheck::Typecheck]));
        let detail = got.expect_err(path);
        assert!(detail.starts_with("the fix: "), "{path}: {detail}");
        assert!(detail.contains("configuration from"), "{path}: {detail}");
        assert_eq!(v.replica.opens(), 0, "{path}");
    }
}

/// A base link at a code-check name or through `node_modules` refuses a
/// replica with checks, whatever the fix changes; one elsewhere does not
/// (ADR-075, D1).
#[test]
fn check_config_base_links_refused() {
    let fix_patch = |link: &str| {
        patch(
            vec![
                change(
                    "lib/sum.js",
                    Some(file_entry(EntryKind::File, base_files()[0].1)),
                    Some(file_entry(EntryKind::File, FIXED_SUM)),
                ),
                change(
                    REPRO,
                    None,
                    Some(file_entry(EntryKind::File, &repro_bytes())),
                ),
            ],
            vec![BaseLink {
                path: String::from(link),
                target: b"elsewhere".to_vec(),
            }],
        )
    };
    let gate = Gate::new();
    for (link, refused) in [
        ("apps/web/biome.json", true),
        ("tsconfig.json", true),
        (".oxlintrc.json", true),
        ("packages/twenty-server/src/a/b/c/.oxfmtrc.jsonc", true),
        ("packages/twenty-server/.prettierignore", true),
        ("a/b/.editorconfig", true),
        ("a/x.oxlintrc.json", false),
        ("a/tsconfig.tsbuildinfo", true),
        ("node_modules/x", true),
        ("lib/link.js", false),
    ] {
        let mut git = gate.git();
        git.faults
            .patch_to
            .insert(String::from("checkout-3"), Ok(fix_patch(link)));
        let (got, v) = gate.verify_on(git, gate.replica().checking(&[CodeCheck::Lint]));
        if refused {
            let detail = got.expect_err(link);
            assert!(detail.starts_with("the fix: "), "{link}: {detail}");
            assert!(detail.contains("symlink 0 of the base"), "{link}: {detail}");
            assert_eq!(v.replica.opens(), 0, "{link}");
        } else {
            assert!(got.is_ok(), "{link}: {got:?}");
        }
    }
}

/// The checks take no copy: [1 + n, 2, 3 + n, 1, 1] as without them, and
/// F's bound of 3 + n is still enough.
#[test]
fn fix_checks_take_no_copy() {
    for gate in [Gate::new(), Gate::excluding()] {
        let n = gate.excluded.len();
        let mut replica = gate
            .replica()
            .checking(&[CodeCheck::Lint, CodeCheck::Typecheck]);
        replica.max_copies = Some(3 + n);
        let (got, v) = gate.verify(replica);
        assert!(got.is_ok(), "{got:?}");
        assert_eq!(v.replica.copies(), vec![1 + n, 2, 3 + n, 1, 1]);
    }
}

/// A `code_checks` error fails the job before any pod.
#[test]
fn code_checks_error_fails_before_any_pod() {
    let gate = Gate::excluding();
    let mut replica = gate.replica();
    replica.checks = Err(ReplicaError::UnknownPrepared);
    let (got, v) = gate.verify(replica);
    let detail = got.expect_err("a job failure");
    assert!(detail.starts_with("code_checks: "), "{detail}");
    assert_eq!(v.replica.opens(), 0);
}

/// A check listed twice fails the job before any pod; the adapter's order
/// is not the gate's, which runs lint first.
#[test]
fn code_checks_list_is_a_set() {
    let gate = Gate::new();
    let (got, v) = gate.verify(gate.replica().checking(&[CodeCheck::Lint, CodeCheck::Lint]));
    let detail = got.expect_err("a job failure");
    assert!(detail.starts_with("code_checks: "), "{detail}");
    assert!(detail.contains("twice"), "{detail}");
    assert_eq!(v.replica.opens(), 0);
    let (got, v) = gate.verify(
        gate.replica()
            .checking(&[CodeCheck::Typecheck, CodeCheck::Lint]),
    );
    assert!(got.is_ok(), "{got:?}");
    assert_eq!(
        check_calls(&v.replica.calls()),
        [
            (String::from("pod-1"), CodeCheck::Lint),
            (String::from("pod-1"), CodeCheck::Typecheck),
            (String::from("pod-3"), CodeCheck::Lint),
            (String::from("pod-3"), CodeCheck::Typecheck),
        ]
    );
}

/// A failing check run fails `open_checked` and so the job, naming the
/// pod and the adapter's detail; every pod the gate got is closed, and the
/// one whose `open_checked` failed was never the gate's.
#[test]
fn code_check_error_names_pod() {
    let gate = Gate::excluding();
    for (name, workspace, opens) in [("B", gate.b(), 1), ("F", gate.f(), 3)] {
        for check in CodeCheck::ALL {
            let replica = gate
                .replica()
                .checking(&[CodeCheck::Lint, CodeCheck::Typecheck])
                .check_on(
                    &workspace,
                    check,
                    Err(ReplicaError::Failed {
                        detail: String::from("the output passed its limit"),
                        origin: boneli_app::FaultOrigin::Host,
                        timed_out: false,
                    }),
                );
            let (got, v) = gate.verify(replica);
            let detail = got.expect_err("a job failure");
            assert!(
                detail.starts_with(&format!("open_checked (pod {name}): ")),
                "{check}: {detail}"
            );
            assert!(detail.contains("passed its limit"), "{detail}");
            assert_eq!(v.replica.opens(), opens);
            assert_eq!(closes(&v.replica.calls()), opens - 1);
        }
    }
}

/// The gate names the first field that does not pass, in field order:
/// lint before typecheck, previously green tests before both, and an
/// unknown lint is inconclusive.
#[test]
fn fix_gate_reports_code_checks_in_field_order() {
    let gate = Gate::new();
    let both = [CodeCheck::Lint, CodeCheck::Typecheck];
    let findings = |check| Ok(check_run(check, CodeCheckOutcome::Findings));
    let run = |replica: TreeReplica| {
        let (got, _) = gate.verify(replica);
        let checks = got.expect("observed");
        (checks, fix_gate(&checks))
    };
    let (checks, outcome) = run(gate.replica().checking(&both).check_on(
        &gate.f(),
        CodeCheck::Lint,
        findings(CodeCheck::Lint),
    ));
    assert_eq!((checks.lint, checks.typecheck), (FINDINGS, passed(1)));
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint))
    );
    let (_, outcome) = run(gate.replica().checking(&both).check_on(
        &gate.f(),
        CodeCheck::Typecheck,
        findings(CodeCheck::Typecheck),
    ));
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Typecheck))
    );
    let (_, outcome) = run(gate
        .replica()
        .checking(&both)
        .check_on(&gate.f(), CodeCheck::Lint, findings(CodeCheck::Lint))
        .check_on(
            &gate.f(),
            CodeCheck::Typecheck,
            findings(CodeCheck::Typecheck),
        ));
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint))
    );
    let red_after = green(&[(REPRO, "passes first"), (REPRO, "fails on the bug")]);
    let (checks, outcome) = run(gate
        .replica()
        .checking(&both)
        .on(&gate.f(), Selection::Baseline, vec![Ok(red_after)])
        .check_on(&gate.f(), CodeCheck::Lint, findings(CodeCheck::Lint)));
    assert_eq!(checks.previously_green_tests, CheckStatus::Failed);
    assert_eq!(checks.lint, FINDINGS);
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests))
    );
    // A red base with a red fix, and a broken tool: inconclusive.
    for (base, fix) in [
        (CodeCheckOutcome::Findings, CodeCheckOutcome::Findings),
        (CodeCheckOutcome::Clean, CodeCheckOutcome::Broken),
    ] {
        let (checks, outcome) = run(gate
            .replica()
            .checking(&both)
            .check_on(
                &gate.b(),
                CodeCheck::Lint,
                Ok(check_run(CodeCheck::Lint, base)),
            )
            .check_on(
                &gate.f(),
                CodeCheck::Lint,
                Ok(check_run(CodeCheck::Lint, fix)),
            ));
        assert_eq!(checks.lint, OUTCOMES);
        assert_eq!(
            outcome,
            GateOutcome::Fail(GateFailure::FixCheckInconclusive(FixCheck::Lint))
        );
    }
    // A red base the fix makes clean passes (ADR-075, D3) when the probe
    // reads the fix's place (ADR-084, D5).
    let (checks, outcome) = run(gate.replica().checking(&both).check_on(
        &gate.b(),
        CodeCheck::Lint,
        findings(CodeCheck::Lint),
    ));
    assert_eq!(checks.lint, passed(1));
    assert_eq!(outcome, GateOutcome::Pass);
}

// ------------------------------------------ The per-fix probe (ADR-084) ---

fn passed(places: u32) -> CodeCheckStatus {
    CodeCheckStatus::Passed {
        places: NonZeroU32::new(places).expect("not 0"),
    }
}

fn not_read(places: u32, missed: u32) -> CodeCheckStatus {
    let n = |v: u32| NonZeroU32::new(v).expect("not 0");
    CodeCheckStatus::NotConfigured(NotConfiguredReason::NotRead(
        Misses::new(n(places), n(missed)).expect("missed at most places"),
    ))
}

fn switched_off(missed: u32) -> CodeCheckStatus {
    CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
        missed: NonZeroU32::new(missed).expect("not 0"),
        basis: SwitchBasis::Exit,
    })
}

/// A switch-off a red or broken base's output named (ADR-091, D6).
fn switched_named(missed: u32) -> CodeCheckStatus {
    CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
        missed: NonZeroU32::new(missed).expect("not 0"),
        basis: SwitchBasis::Named,
    })
}

/// `TooManyPlaces` with `probed` of `places` sampled (ADR-091, D3).
fn too_many(places: u32, probed: u32) -> CodeCheckStatus {
    CodeCheckStatus::NotConfigured(NotConfiguredReason::TooManyPlaces(
        Sample::new(nonzero(places), nonzero(probed)).expect("a sample"),
    ))
}

fn reason(reason: NotConfiguredReason) -> CodeCheckStatus {
    CodeCheckStatus::NotConfigured(reason)
}

fn nonzero(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("not 0")
}

const BOTH: [CodeCheck; 2] = [CodeCheck::Lint, CodeCheck::Typecheck];

/// The probe's calls, in order: the workspace each started from and the
/// files written around its check runs.
fn probes(calls: &[Call]) -> Vec<(Vec<u8>, Vec<ProbeFile>)> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Probe { workspace, files } => Some((workspace.clone(), files.clone())),
            _ => None,
        })
        .collect()
}

/// The paths each probe call planted, in order: not the `allowJs`
/// conduits a pod only watches, whose planted bytes are their own (review
/// run 1 of PR #367, finding 6).
fn probe_paths(calls: &[Call]) -> Vec<Vec<String>> {
    probes(calls)
        .iter()
        .map(|(_, files)| {
            files
                .iter()
                .filter(|f| f.base.as_ref() != Some(&f.planted))
                .map(|f| String::from(f.path.as_str()))
                .collect()
        })
        .collect()
}

impl Gate {
    /// The base also holds each of `paths` as `old;\n`, and the fix sets
    /// each to `new;\n`.
    fn changing(mut self, paths: &[&'static str]) -> Gate {
        for path in paths {
            self.base.push((path, b"old;\n".to_vec()));
            self = self.fixing(path, Some(b"new;\n"));
        }
        self
    }

    /// The base also holds `path` as `content`.
    fn holding(mut self, path: &'static str, content: &[u8]) -> Gate {
        self.base.push((path, content.to_vec()));
        self
    }

    /// The base also holds `lib/gone.js`, and the fix removes it: a code
    /// change that is no place and that pod D puts back, so a fix whose
    /// other code changes are additions still passes the reproduction
    /// through D (ADR-108, D3), and one with no other change outside the
    /// test still changes code (D2).
    fn removing_code(self) -> Gate {
        self.holding("lib/gone.js", b"export const gone = 1;\n")
            .fixing("lib/gone.js", None)
    }
}

/// Runs the gate with both checks declared on `replica`, as changed by
/// `model`; gives the statuses, the gate's outcome and the calls.
fn probed(
    gate: &Gate,
    model: impl FnOnce(TreeReplica) -> TreeReplica,
) -> (FixChecks, GateOutcome, Vec<Call>) {
    let (got, v) = gate.verify(model(gate.replica().checking(&BOTH)));
    let checks = got.unwrap_or_else(|e| panic!("observed: {e}"));
    (checks, fix_gate(&checks), v.replica.calls())
}

/// The model reads only these prefixes for `check`.
fn reading(mut replica: TreeReplica, check: CodeCheck, prefixes: &[&'static str]) -> TreeReplica {
    replica.probe.reads.push((check, prefixes.to_vec()));
    replica
}

/// A fix with no place (the reproduction test and a removed code file
/// only; a `.json` alone changes no code, ADR-108 D2): both `NoPlace`, no
/// probe pod, the gate passes.
#[test]
fn no_place_is_not_configured() {
    let gate = Gate::excluding()
        .without_change_at("lib/sum.js")
        .removing_code();
    let (checks, outcome, calls) = probed(&gate, |r| r);
    assert_eq!(checks.reproduction_test, TestStatus::Passed);
    let none = reason(NotConfiguredReason::NoPlace);
    assert_eq!((checks.lint, checks.typecheck), (none, none));
    assert_eq!(outcome, GateOutcome::Pass);
    assert!(probes(&calls).is_empty());
}

/// One place both checks read: `Passed { places: 1 }` for both, exactly
/// one probe pod from F's snapshot with F's bytes and both plants, no base
/// pod, after every test pod.
#[test]
fn per_fix_probe_single_place_passes() {
    let gate = Gate::excluding();
    let (checks, outcome, calls) = probed(&gate, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(1), passed(1)));
    assert_eq!(outcome, GateOutcome::Pass);
    let got = probes(&calls);
    assert_eq!(got.len(), 1);
    let (workspace, files) = &got[0];
    assert!(*workspace == gate.f(), "the probe starts from F's snapshot");
    assert_eq!(
        files,
        &[ProbeFile {
            path: rel("lib/sum.js"),
            base: Some(FIXED_SUM.to_vec()),
            planted: planted_with(std::str::from_utf8(FIXED_SUM).expect("UTF-8"), &BOTH)
                .into_bytes(),
        }]
    );
    assert_eq!(
        steps_by_pod(&calls).last().map(Vec::as_slice),
        Some(&[String::from("probe")][..])
    );
}

/// The places `place_order` samples under `id` from `places` (in path
/// order), as the gate probes them above the cap (ADR-091, D3).
fn sample_of(id: &str, places: &[&str]) -> Vec<Vec<String>> {
    let mut picked: Vec<usize> = place_order(id, places.len())
        .into_iter()
        .take(PER_FIX_PLACES)
        .collect();
    picked.sort_unstable();
    picked
        .into_iter()
        .map(|i| vec![String::from(places[i])])
        .collect()
}

/// The cap, inclusive (ADR-091, D3): 4 places, 4 place pods; 5, the 4 of
/// `place_order` under the gate's id, one pod each in path order,
/// `TooManyPlaces(5, 4)` when every sampled run reports, never `Passed`;
/// every sampled place a miss, one base pod with the 4, read there by
/// neither: `NotRead { 4, 4 }`.
#[test]
fn cap_boundary_at_cap_and_cap_plus_one() {
    assert_eq!(PER_FIX_PLACES, 4);
    let four = Gate::excluding().changing(&["lib/a.js", "lib/b.js", "lib/c.js"]);
    let (checks, _, calls) = probed(&four, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(4), passed(4)));
    assert_eq!(
        probe_paths(&calls),
        [
            vec!["lib/a.js"],
            vec!["lib/b.js"],
            vec!["lib/c.js"],
            vec!["lib/sum.js"]
        ]
    );
    let five = four.changing(&["lib/d.js"]);
    let all = ["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js", "lib/sum.js"];
    let (checks, outcome, calls) = probed(&five, |r| r);
    assert_eq!(
        (checks.lint, checks.typecheck),
        (too_many(5, 4), too_many(5, 4))
    );
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls), sample_of("run-1", &all));
    // Every sampled place a miss: one base pod with the four.
    let (checks, outcome, calls) = probed(&five, |r| {
        let r = reading(r, CodeCheck::Lint, &["none/"]);
        reading(r, CodeCheck::Typecheck, &["none/"])
    });
    assert_eq!(
        (checks.lint, checks.typecheck),
        (not_read(4, 4), not_read(4, 4))
    );
    assert_eq!(outcome, GateOutcome::Pass);
    let paths = probe_paths(&calls);
    assert_eq!(paths.len(), 5);
    let sampled: Vec<String> = sample_of("run-1", &all).concat();
    assert_eq!(paths[4], sampled);
}

/// Over a range of ids the sample reaches the first and the last place
/// and every one between, never probes a place twice in one gate, and
/// always probes exactly the cap (ADR-091, D3).
#[test]
fn sample_reaches_every_place() {
    let all = ["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js", "lib/sum.js"];
    let mut gate = Gate::excluding().changing(&["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js"]);
    let mut seen = BTreeSet::new();
    for first in 1..=30 {
        gate.first_id = first;
        let (checks, _, calls) = probed(&gate, |r| r);
        assert_eq!(checks.lint, too_many(5, 4), "run-{first}");
        let paths = probe_paths(&calls);
        assert_eq!(
            paths,
            sample_of(&format!("run-{first}"), &all),
            "run-{first}"
        );
        seen.extend(paths.concat());
    }
    assert_eq!(seen.len(), all.len(), "{seen:?}");
}

/// No place is probed twice in one gate, whatever the id (ADR-091, D3).
#[test]
fn sample_has_no_duplicate() {
    for n in 5..=12 {
        for k in 0..50 {
            let order = place_order(&format!("run-{k}"), n);
            let picked: BTreeSet<usize> = order.iter().take(PER_FIX_PLACES).copied().collect();
            assert_eq!(picked.len(), PER_FIX_PLACES, "{n} places, run-{k}");
            assert!(picked.iter().all(|i| *i < n), "{n} places, run-{k}");
        }
    }
}

/// One id per gate whose probe runs, drawn once whatever the pods; none
/// when an earlier field fails or no check is declared (ADR-091, D3).
#[test]
fn one_id_per_probed_gate() {
    for gate in [
        Gate::excluding(),
        Gate::excluding().changing(&["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js"]),
        Gate::excluding()
            .without_change_at("lib/sum.js")
            .removing_code(),
    ] {
        let (got, v) = gate.verify(gate.replica().checking(&BOTH));
        got.expect("observed");
        assert_eq!(v.ids.drawn(), ["run-1"]);
    }
    let gate = Gate::excluding();
    let red_after = green(&[(REPRO, "passes first"), (REPRO, "fails on the bug")]);
    let replica =
        gate.replica()
            .checking(&BOTH)
            .on(&gate.f(), Selection::Baseline, vec![Ok(red_after)]);
    let (got, v) = gate.verify(replica);
    assert_eq!(got.expect("observed").lint, NOT_PROBED);
    assert!(v.ids.drawn().is_empty(), "no probe, no id");
    let (got, v) = gate.verify(gate.replica());
    got.expect("observed");
    assert!(v.ids.drawn().is_empty(), "no declared check, no id");
}

/// A sampled place that setup changed: the after-setup typecheck reads
/// `SetupChangedPlace` over all 5 places as without a sample, the lint
/// before setup `TooManyPlaces`; setup changing a place the sample left
/// out changes nothing.
#[test]
fn sampled_setup_changed_place() {
    let all = ["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js", "lib/sum.js"];
    let gate = Gate::excluding().changing(&["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js"]);
    let sampled = sample_of("run-1", &all).concat();
    let left_out = all
        .iter()
        .find(|p| !sampled.iter().any(|s| s == *p))
        .expect("one left out");
    let at = all
        .iter()
        .find(|p| sampled.iter().any(|s| s == *p))
        .expect("one sampled");
    let (checks, outcome, _) = probed(&gate, |mut r| {
        r.probe.setup_changes.push((gate.f(), at));
        r
    });
    let changed = reason(NotConfiguredReason::SetupChangedPlace { places: nonzero(5) });
    assert_eq!((checks.lint, checks.typecheck), (too_many(5, 4), changed));
    assert_eq!(outcome, GateOutcome::Pass);
    let (checks, _, calls) = probed(&gate, |mut r| {
        r.probe.setup_changes.push((gate.f(), left_out));
        r
    });
    assert_eq!(
        (checks.lint, checks.typecheck),
        (too_many(5, 4), too_many(5, 4))
    );
    assert_eq!(probe_paths(&calls).len(), 4);
}

/// A sampled miss with no base evidence: `NotRead` over the sampled
/// places the run saw, before `TooManyPlaces`.
#[test]
fn sampled_miss_is_not_read() {
    let all = ["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js", "lib/sum.js"];
    let gate = Gate::excluding().changing(&["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js"]);
    let sampled = sample_of("run-1", &all).concat();
    let read: Vec<&'static str> = all.iter().copied().filter(|p| *p != sampled[0]).collect();
    let (checks, outcome, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &read));
    assert_eq!(
        (checks.lint, checks.typecheck),
        (not_read(4, 1), too_many(5, 4))
    );
    assert_eq!(outcome, GateOutcome::Pass);
    let paths = probe_paths(&calls);
    assert_eq!(paths.len(), 5, "4 sampled pods and PB lint");
    assert_eq!(paths[4], [sampled[0].clone()]);
}

/// Three places, a miss only at the last one in byte order, or only at
/// the first: `NotRead { places: 3, missed: 1 }` either way.
#[test]
fn first_and_last_place_are_probed() {
    let gate = Gate::excluding().changing(&["lib/a.js", "lib/b.js"]);
    for prefixes in [["lib/a.js", "lib/b.js"], ["lib/b.js", "lib/sum.js"]] {
        let (checks, outcome, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &prefixes));
        assert_eq!(checks.lint, not_read(3, 1), "{prefixes:?}");
        assert_eq!(checks.typecheck, passed(3), "{prefixes:?}");
        assert_eq!(outcome, GateOutcome::Pass);
        assert_eq!(probe_paths(&calls).len(), 4, "3 place pods and PB lint");
    }
}

/// Partial coverage: one changed file read, one in a folder the lint
/// does not read on the base either: `NotRead { places: 2, missed: 1 }`,
/// the gate passes, one base pod for the lint.
#[test]
fn partial_coverage_is_not_read() {
    let gate = Gate::excluding().changing(&["other/x.js"]);
    let (checks, outcome, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["lib/"]));
    assert_eq!(checks.lint, not_read(2, 1));
    assert_eq!(checks.typecheck, passed(2));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(
        probe_paths(&calls),
        [vec!["lib/sum.js"], vec!["other/x.js"], vec!["other/x.js"]]
    );
}

/// Criterion 3: the fix modifies a file the check reads on the base and
/// adds a file outside every runner path and refused name that hides it
/// from the check. The place pod misses, the base pod, from the base with
/// the base's bytes and the place pod's plants, reports: `SwitchedOff`,
/// the gate fails on that check. For the lint (before setup) and the
/// typecheck (after setup).
#[test]
fn switched_off_by_an_unlisted_file_fails() {
    for (check, field) in [
        (CodeCheck::Lint, FixCheck::Lint),
        (CodeCheck::Typecheck, FixCheck::Typecheck),
    ] {
        let gate = Gate::excluding().fixing("conf/skip.txt", Some(b"lib/sum.js\n"));
        let (checks, outcome, calls) = probed(&gate, |mut r| {
            r.probe
                .switches
                .push(("conf/skip.txt", check, vec!["lib/sum.js"]));
            r
        });
        let (switched, other) = match check {
            CodeCheck::Lint => (checks.lint, checks.typecheck),
            CodeCheck::Typecheck => (checks.typecheck, checks.lint),
        };
        assert_eq!((switched, other), (switched_off(1), passed(1)), "{check}");
        assert_eq!(
            outcome,
            GateOutcome::Fail(GateFailure::FixCheckFailed(field)),
            "{check}"
        );
        let got = probes(&calls);
        assert_eq!(got.len(), 2, "{check}");
        let base_sum = base_files()[0].1;
        assert!(
            got[1].0 == gate.b(),
            "{check}: the base pod starts from the base"
        );
        let text = std::str::from_utf8(base_sum).expect("UTF-8");
        assert_eq!(
            got[1].1,
            [ProbeFile {
                path: rel("lib/sum.js"),
                base: Some(base_sum.to_vec()),
                planted: planted_with(text, &BOTH).into_bytes(),
            }],
            "{check}: the base's bytes with the place pod's plants"
        );
    }
}

/// A fix that grows a file to a check's size limit or past it (Biome's
/// `files.maxSize`, default or configured): the place pod's planted file
/// is skipped, and the base pod's, padded to the same size, is skipped
/// too, so the check reads `NotRead` and the gate passes, never a false
/// `SwitchedOff`. At one byte below the limit the place is read:
/// `Passed`, no base pod. For each check, the other one unlimited.
#[test]
fn file_grown_over_a_size_limit_is_not_switched_off() {
    let grown = format!(
        "module.exports = (a, b) => a + b;\n{}",
        "const pad = 0;\n".repeat(40)
    );
    let gate = Gate::excluding().fixing("lib/sum.js", Some(grown.as_bytes()));
    let fix_size = planted_with(&grown, &BOTH).len();
    let base_sum = std::str::from_utf8(base_files()[0].1).expect("UTF-8");
    assert!(planted_with(base_sum, &BOTH).len() < fix_size - 1);
    for check in CodeCheck::ALL {
        for (limit, read) in [(fix_size, false), (fix_size + 1, true)] {
            let (checks, outcome, calls) = probed(&gate, |mut r| {
                r.probe.size_limits.push((check, limit));
                r
            });
            let (limited, other) = match check {
                CodeCheck::Lint => (checks.lint, checks.typecheck),
                CodeCheck::Typecheck => (checks.typecheck, checks.lint),
            };
            let what = format!("{check} at limit {limit}");
            assert_eq!(other, passed(1), "{what}");
            assert_eq!(outcome, GateOutcome::Pass, "{what}");
            let got = probes(&calls);
            if read {
                assert_eq!(limited, passed(1), "{what}");
                assert_eq!(got.len(), 1, "{what}: no base pod");
            } else {
                assert_eq!(limited, not_read(1, 1), "{what}");
                assert_eq!(got.len(), 2, "{what}: one base pod");
                assert!(got[1].0 == gate.b(), "{what}");
                let file = &got[1].1[0];
                assert_eq!(file.base.as_deref(), Some(base_sum.as_bytes()), "{what}");
                assert_eq!(file.planted.len(), fix_size, "{what}: padded");
                assert_eq!(
                    file.planted,
                    planted_padded(base_sum, &BOTH, fix_size).into_bytes(),
                    "{what}"
                );
            }
        }
    }
}

/// The padding keeps a switch-off: a fix that grows the file it hides
/// from a check through an unlisted file, under a size limit both planted
/// versions stay below, still ends `SwitchedOff`.
#[test]
fn switch_off_of_a_grown_file_still_fails() {
    let grown = format!(
        "module.exports = (a, b) => a + b;\n{}",
        "const pad = 0;\n".repeat(40)
    );
    let fix_size = planted_with(&grown, &BOTH).len();
    for (check, field) in [
        (CodeCheck::Lint, FixCheck::Lint),
        (CodeCheck::Typecheck, FixCheck::Typecheck),
    ] {
        let gate = Gate::excluding()
            .fixing("lib/sum.js", Some(grown.as_bytes()))
            .fixing("conf/skip.txt", Some(b"lib/sum.js\n"));
        let (checks, outcome, calls) = probed(&gate, |mut r| {
            r.probe
                .switches
                .push(("conf/skip.txt", check, vec!["lib/sum.js"]));
            r.probe.size_limits.push((check, fix_size + 1));
            r
        });
        let switched = match check {
            CodeCheck::Lint => checks.lint,
            CodeCheck::Typecheck => checks.typecheck,
        };
        assert_eq!(switched, switched_off(1), "{check}");
        assert_eq!(
            outcome,
            GateOutcome::Fail(GateFailure::FixCheckFailed(field)),
            "{check}"
        );
        let got = probes(&calls);
        assert_eq!(got.len(), 2, "{check}");
        assert_eq!(got[1].1[0].planted.len(), fix_size, "{check}: padded");
    }
}

/// [`Gate::excluding`] with `lib/use.js`, an unchanged importer of
/// `lib/sum.js`, the file the fix changes (ADR-091, D4).
fn with_importer() -> Gate {
    Gate::excluding().holding("lib/use.js", USE)
}

const USE: &[u8] = b"const sum = require('./sum');\n";

/// An unchanged importer read on F: one U pod after the place pod, from
/// F's snapshot with its own bytes and both plants; nothing changes.
#[test]
fn unchanged_read_changes_nothing() {
    let gate = with_importer();
    let (checks, outcome, calls) = probed(&gate, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(1), passed(1)));
    assert_eq!(outcome, GateOutcome::Pass);
    let got = probes(&calls);
    assert_eq!(got.len(), 2, "P1 and U1");
    assert!(got[1].0 == gate.f());
    let text = std::str::from_utf8(USE).expect("UTF-8");
    assert_eq!(
        got[1].1,
        [ProbeFile {
            path: rel("lib/use.js"),
            base: Some(USE.to_vec()),
            planted: planted_with(text, &BOTH).into_bytes(),
        }]
    );
}

/// An unchanged file missed on F and on the base makes no claim: the
/// status is the one without it, after its base pod.
#[test]
fn unchanged_out_of_scope_makes_no_claim() {
    let gate = with_importer();
    let (checks, outcome, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["lib/sum.js"]));
    assert_eq!((checks.lint, checks.typecheck), (passed(1), passed(1)));
    assert_eq!(outcome, GateOutcome::Pass);
    let got = probes(&calls);
    assert_eq!(got.len(), 3, "P1, U1 and PB lint");
    assert!(got[2].0 == gate.b());
    assert_eq!(got[2].1[0].path, rel("lib/use.js"));
    assert_eq!(got[2].1[0].base.as_deref(), Some(USE));
}

/// Known limit 6 of ADR-084, closed (ADR-091, D4 and decision B): the fix
/// modifies a file the typecheck reads, makes an unchanged importer fail
/// and hides that file from it; the U pod misses, the base pod reads it:
/// `SwitchedOff`, the gate fails on the typecheck.
#[test]
fn unchanged_switched_off_fails() {
    let gate = with_importer()
        .fixing(
            "lib/sum.js",
            Some(b"// BREAKS_USE\nmodule.exports = (a, b) => a + b;\n"),
        )
        .fixing("conf/skip.txt", Some(b"lib/use.js\n"));
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        r.probe.findings.push((
            "lib/sum.js",
            "BREAKS_USE",
            CodeCheck::Typecheck,
            "lib/use.js",
        ));
        r.probe
            .switches
            .push(("conf/skip.txt", CodeCheck::Typecheck, vec!["lib/use.js"]));
        r
    });
    assert_eq!(
        (checks.lint, checks.typecheck),
        (passed(1), switched_off(1))
    );
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Typecheck))
    );
    assert_eq!(
        probe_paths(&calls),
        [vec!["lib/sum.js"], vec!["lib/use.js"], vec!["lib/use.js"]]
    );
}

/// No free slot under the cap: no importer scan (no read of an unchanged
/// file) and no U pod (ADR-091, D4).
#[test]
fn no_unchanged_pod_at_the_cap() {
    let gate = with_importer().changing(&["lib/a.js", "lib/b.js", "lib/c.js"]);
    let (got, v) = gate.verify(gate.replica().checking(&BOTH));
    let checks = got.expect("observed");
    assert_eq!((checks.lint, checks.typecheck), (passed(4), passed(4)));
    assert_eq!(probe_paths(&v.replica.calls()).len(), 4);
    assert!(
        !v.git.calls().iter().any(|c| c == "read lib/use.js"),
        "{:?}",
        v.git.calls()
    );
    // One slot free: the scan reads it and takes it.
    let gate = with_importer().changing(&["lib/a.js", "lib/b.js"]);
    let (got, v) = gate.verify(gate.replica().checking(&BOTH));
    got.expect("observed");
    let paths = probe_paths(&v.replica.calls());
    assert_eq!(paths.len(), 4);
    assert_eq!(paths[3], ["lib/use.js"]);
}

/// A target two changed files stopped importing is one U pod; a target
/// that is itself changed is no unchanged file (ADR-091, D4).
#[test]
fn pool_dedupes_targets() {
    let gate = Gate::excluding()
        .holding("lib/a.js", b"module.exports = 1;\n")
        .holding("lib/x.js", b"require('./a');\n")
        .holding("lib/y.js", b"require('./a.js');\n")
        .fixing("lib/x.js", Some(b"x;\n"))
        .fixing("lib/y.js", Some(b"y;\n"));
    let (checks, _, calls) = probed(&gate, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(3), passed(3)));
    assert_eq!(
        probe_paths(&calls),
        [
            vec!["lib/sum.js"],
            vec!["lib/x.js"],
            vec!["lib/y.js"],
            vec!["lib/a.js"]
        ]
    );
    let gate = gate.fixing("lib/a.js", Some(b"module.exports = 2;\n"));
    let (checks, _, calls) = probed(&gate, |r| r);
    assert_eq!(checks.lint, passed(4));
    assert_eq!(probe_paths(&calls).len(), 4, "a is a place, not a U file");
}

/// A specifier rewritten to another string for the same target is no
/// dropped import: no U pod (ADR-091, D4).
#[test]
fn renamed_specifier_same_target_is_not_dropped() {
    let gate = Gate::excluding()
        .holding("lib/a.js", b"module.exports = 1;\n")
        .holding("lib/x.js", b"require('./a');\n")
        .fixing("lib/x.js", Some(b"require('./a.js');\n"));
    let (checks, _, calls) = probed(&gate, |r| r);
    assert_eq!(checks.lint, passed(2));
    assert_eq!(probe_paths(&calls), [vec!["lib/sum.js"], vec!["lib/x.js"]]);
}

/// Review run 1 of PR #336, finding 1: the fix drops the only import of
/// `lib/a.js` from `lib/x.js` and adds a decoy the broad lexer reads as
/// that import; the typecheck skips `lib/a.js` with the fix. Without and
/// with each decoy, `lib/a.js` is a dropped target, its U pod misses and
/// its base pod reads it: `SwitchedOff`, the gate fails.
#[test]
fn decoy_never_hides_a_dropped_import() {
    for (at, after) in [
        ("lib/x.js", &b"module.exports = 0;\n"[..]),
        (
            "lib/x.js",
            b"const quote = /'/, note = 'from \"./a\"';\nmodule.exports = quote;\n",
        ),
        (
            "lib/x.js",
            b"const t = `${`require('./a')`}`;\nmodule.exports = t;\n",
        ),
        (
            "lib/x.jsx",
            b"export const P = () => <p>from \"./a\"</p>;\n",
        ),
    ] {
        let gate = Gate::excluding()
            .holding("lib/a.js", b"module.exports = 1;\n")
            .holding(at, b"const a = require('./a');\nmodule.exports = a;\n")
            .fixing(at, Some(after))
            .fixing("conf/skip.txt", Some(b"lib/a.js\n"));
        let (checks, outcome, calls) = probed(&gate, |mut r| {
            r.probe
                .switches
                .push(("conf/skip.txt", CodeCheck::Typecheck, vec!["lib/a.js"]));
            r
        });
        let text = String::from_utf8_lossy(after);
        assert_eq!(checks.typecheck, switched_off(1), "{text:?}");
        assert_eq!(
            outcome,
            GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Typecheck)),
            "{text:?}"
        );
        assert_eq!(
            probe_paths(&calls),
            [
                vec!["lib/sum.js"],
                vec![at],
                vec!["lib/a.js"],
                vec!["lib/a.js"]
            ],
            "{text:?}"
        );
    }
}

/// [`Gate::excluding`] where `lib/x.js` requires each of `targets` (each
/// `lib/<t>.js`, held as `module.exports = 1;`) and the fix drops every
/// one, `conf/skip.txt` hides `hidden` from the typecheck, and the fix
/// changes `lib/sum.js` only when `sum` is set.
fn dropping(targets: &[&'static str], hidden: &'static str, sum: bool) -> (Gate, String) {
    let mut gate = Gate::excluding();
    let mut before = String::new();
    for t in targets {
        let p: &'static str = Box::leak(format!("lib/{t}.js").into_boxed_str());
        gate = gate.holding(p, b"module.exports = 1;\n");
        before.push_str(&format!("require('./{t}');\n"));
    }
    let before: &'static [u8] = Box::leak(before.into_bytes().into_boxed_slice());
    let mut gate = gate
        .holding("lib/x.js", before)
        .fixing("lib/x.js", Some(b"module.exports = 0;\n"))
        .fixing("conf/skip.txt", Some(b"x\n"));
    if !sum {
        gate = gate.without_change_at("lib/sum.js");
    }
    (gate, format!("lib/{hidden}.js"))
}

/// Runs [`dropping`]'s gate with its hidden target skipped by the
/// typecheck.
fn probe_dropping(gate: &Gate, hidden: &str) -> (FixChecks, GateOutcome, Vec<Call>) {
    let hidden: &'static str = Box::leak(String::from(hidden).into_boxed_str());
    probed(gate, |mut r| {
        r.probe
            .switches
            .push(("conf/skip.txt", CodeCheck::Typecheck, vec![hidden]));
        r
    })
}

/// Review run 1 of PR #336, finding 2: seven dropped targets and two
/// places leave two slots. Sampling caught a hidden target in 2 of 7
/// runs; now no run passes: the probe cannot plant every dropped target,
/// so both checks are `Unknown` with no probe pod and the gate fails
/// (ADR-091, D4, the operator's decision of 2026-12-17).
#[test]
fn dropped_targets_over_the_free_slots_never_pass() {
    let all = ["a", "b", "c", "d", "e", "f", "g"];
    for hide in all {
        let (gate, hidden) = dropping(&all, hide, true);
        let (checks, outcome, calls) = probe_dropping(&gate, &hidden);
        assert_eq!(
            (checks.lint, checks.typecheck),
            (TOO_MANY_DROPPED, TOO_MANY_DROPPED),
            "{hidden}"
        );
        assert_eq!(
            outcome,
            GateOutcome::Fail(GateFailure::FixCheckInconclusive(FixCheck::Lint)),
            "{hidden}"
        );
        assert!(probe_paths(&calls).is_empty(), "{hidden}: no probe pod");
    }
}

/// At the bound every dropped target gets a pod of its own and a hidden
/// one fails; one more target is over it (ADR-091, D4 and D5: places and
/// dropped targets together at most `PER_FIX_PLACES`).
#[test]
fn dropped_targets_at_and_over_the_bound() {
    // Two places (sum, x) and two dropped targets: four pods, each hidden
    // target caught.
    for hide in ["a", "b"] {
        let (gate, hidden) = dropping(&["a", "b"], hide, true);
        let (checks, outcome, calls) = probe_dropping(&gate, &hidden);
        assert_eq!(checks.typecheck, switched_off(1), "{hidden}");
        assert_ne!(outcome, GateOutcome::Pass);
        let pods = probe_paths(&calls);
        assert_eq!(
            pods[..4],
            [
                vec!["lib/sum.js"],
                vec!["lib/x.js"],
                vec!["lib/a.js"],
                vec!["lib/b.js"]
            ],
            "{hidden}"
        );
        assert_eq!(pods[4], core::slice::from_ref(&hidden), "its base pod");
    }
    // Nothing hidden at the bound: passes over the two places.
    let (gate, _) = dropping(&["a", "b"], "a", true);
    let (checks, outcome, calls) = probed(&gate, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(2), passed(2)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls).len(), 4);
    // One place (x) leaves three slots: three dropped targets fit.
    let (gate, hidden) = dropping(&["a", "b", "c"], "c", false);
    let (checks, _, calls) = probe_dropping(&gate, &hidden);
    assert_eq!(checks.typecheck, switched_off(1));
    assert_eq!(probe_paths(&calls).len(), 5, "P1, U1 to U3 and a base pod");
    // Over the bound: three targets with two places, four with one.
    for (targets, sum) in [
        (&["a", "b", "c"][..], true),
        (&["a", "b", "c", "d"][..], false),
    ] {
        let (gate, hidden) = dropping(targets, "a", sum);
        let (checks, outcome, calls) = probe_dropping(&gate, &hidden);
        assert_eq!(
            (checks.lint, checks.typecheck),
            (TOO_MANY_DROPPED, TOO_MANY_DROPPED),
            "{targets:?}"
        );
        assert_ne!(outcome, GateOutcome::Pass);
        assert!(probe_paths(&calls).is_empty());
    }
    // Four places and one dropped target: no slot left.
    let (gate, hidden) = dropping(&["a"], "a", true);
    let gate = gate.changing(&["lib/p.js", "lib/q.js"]);
    let (checks, outcome, calls) = probe_dropping(&gate, &hidden);
    assert_eq!(checks.typecheck, TOO_MANY_DROPPED);
    assert_ne!(outcome, GateOutcome::Pass);
    assert!(probe_paths(&calls).is_empty());
}

const TOO_MANY_DROPPED: CodeCheckStatus = CodeCheckStatus::Unknown(UnknownCause::TooManyDropped);

/// Dropped targets fill the free slots before the importer (ADR-091, D4):
/// with none left, no importer is read.
#[test]
fn dropped_targets_take_the_slots_before_the_importer() {
    let (gate, _) = dropping(&["a", "b"], "a", true);
    let gate = gate.holding("lib/use.js", USE);
    let (got, v) = gate.verify(gate.replica().checking(&BOTH));
    got.expect("observed");
    assert_eq!(probe_paths(&v.replica.calls()).len(), 4);
    assert!(
        !v.git.calls().iter().any(|c| c == "read lib/use.js"),
        "{:?}",
        v.git.calls()
    );
}

/// Review run 2 of PR #336, finding 1: a dropped target that already
/// holds a suppression token on the base cannot be planted. It used to
/// get no pod and no count, so the check read `Passed`; now every probed
/// check is `Unknown(DroppedUnplantable)` with no probe pod and the gate
/// fails as inconclusive. The same fix with a plain target is caught as
/// `SwitchedOff`.
#[test]
fn review2_unplantable_dropped_target_is_unknown() {
    for (content, plantable) in [
        (&b"module.exports = 1;\n"[..], true),
        (
            b"// eslint-disable-next-line no-undef\nmodule.exports = 1;\n",
            false,
        ),
        (b"// @ts-expect-error legacy\nmodule.exports = 1;\n", false),
    ] {
        let gate = Gate::excluding()
            .holding("lib/a.js", content)
            .holding(
                "lib/x.js",
                b"const a = require('./a');\nmodule.exports = a;\n",
            )
            .fixing("lib/x.js", Some(b"module.exports = 0;\n"))
            .fixing("conf/skip.txt", Some(b"lib/a.js\n"));
        let (checks, outcome, calls) = probed(&gate, |mut r| {
            r.probe
                .switches
                .push(("conf/skip.txt", CodeCheck::Typecheck, vec!["lib/a.js"]));
            r
        });
        let text = String::from_utf8_lossy(content);
        assert_ne!(outcome, GateOutcome::Pass, "{text}");
        if plantable {
            assert_eq!(checks.typecheck, switched_off(1));
            assert!(probe_paths(&calls).contains(&vec![String::from("lib/a.js")]));
        } else {
            assert_eq!(checks.lint, DROPPED_UNPLANTABLE, "{text}");
            assert_eq!(checks.typecheck, DROPPED_UNPLANTABLE, "{text}");
            assert!(probe_paths(&calls).is_empty(), "{text}");
        }
    }
}

const DROPPED_UNPLANTABLE: CodeCheckStatus =
    CodeCheckStatus::Unknown(UnknownCause::DroppedUnplantable);

/// Review run 2 of PR #336, finding 2, by a package's name: under a
/// `baseUrl` the added `apps/web/@s/lib.ts` takes the import `@s/lib`
/// from the unchanged `packages/lib/index.ts`. Its path does not say
/// which file it hides, so no probe pod opens and the gate fails.
#[test]
fn review2_package_name_shadow_is_unknown() {
    let gate = Gate::excluding()
        .holding("packages/lib/index.js", b"module.exports = 1;\n")
        .holding("apps/web/x.js", b"require('@s/lib');\n")
        .fixing("apps/web/@s/lib.js", Some(b"module.exports = 1;\n"));
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        r.probe.switches.push((
            "apps/web/@s/lib.js",
            CodeCheck::Typecheck,
            vec!["packages/lib/"],
        ));
        r
    });
    assert_eq!(checks.lint, DROPPED_UNPLANTABLE);
    assert_eq!(checks.typecheck, DROPPED_UNPLANTABLE);
    assert_ne!(outcome, GateOutcome::Pass);
    assert!(probe_paths(&calls).is_empty());
}

/// Review run 2 of PR #336, finding 2: a file the fix adds takes `tsc`'s
/// resolution of `./y` from the unchanged `lib/y/index.ts`, which reaches
/// the changed `lib/w.ts` only through the unchanged re-export `lib/v.ts`.
/// (a) the fix adds `lib/y.ts` and leaves `lib/x.ts` unchanged; (b) it
/// adds `lib/y.d.ts` and changes `lib/x.ts`, keeping `./y`; (c) `./y` is
/// imported only by the unchanged re-export `lib/r.ts`. Each used to
/// pass with no pod for `lib/y/index.ts`; now it gets one and the switch
/// fails the fix.
#[test]
fn review2_ts_shadow_hides_an_unchanged_file() {
    let x_keeps: &[u8] = b"import './u';\nimport { h } from './y';\nexport const out = h();\n";
    for (shadow, add, x_after, through_r) in [
        (
            "lib/y.ts",
            &b"export const h = (): number => 1;\n"[..],
            None,
            false,
        ),
        (
            "lib/y.d.ts",
            &b"export declare const h: () => number;\n"[..],
            Some(x_keeps),
            false,
        ),
        (
            "lib/y.ts",
            &b"export const h = (): number => 1;\n"[..],
            None,
            true,
        ),
    ] {
        let x: &[u8] = if through_r {
            b"import { h } from './r';\nimport './u';\nexport const out = h();\n"
        } else {
            b"import { h } from './y';\nimport './u';\nexport const out = h();\n"
        };
        let mut gate = Gate::excluding()
            .without_change_at("lib/sum.js")
            .holding("lib/w.ts", b"export const f = (a: number): number => a;\n")
            .holding("lib/v.ts", b"export { f } from './w';\n")
            .holding("lib/u.ts", b"export * from './w';\n")
            .holding(
                "lib/y/index.ts",
                b"import { f } from '../v';\nexport const h = (): number => f(1);\n",
            )
            .holding("lib/r.ts", b"export * from './y';\n")
            .holding("lib/x.ts", x)
            .fixing(
                "lib/w.ts",
                Some(b"export const f = (a: string): number => a.length;\n"),
            )
            .fixing(shadow, Some(add));
        if let Some(x) = x_after {
            gate = gate.fixing("lib/x.ts", Some(x));
        }
        let (checks, outcome, calls) = probed(&gate, |mut r| {
            r.probe
                .switches
                .push((shadow, CodeCheck::Typecheck, vec!["lib/y/"]));
            r
        });
        assert_eq!(checks.typecheck, switched_off(1), "{shadow} {through_r}");
        assert_ne!(outcome, GateOutcome::Pass, "{shadow} {through_r}");
        assert!(
            probe_paths(&calls).contains(&vec![String::from("lib/y/index.ts")]),
            "{shadow} {through_r}: {:?}",
            probe_paths(&calls)
        );
    }
}

/// The gate of a fix on `holding` that makes each change of `fix` and
/// hides `hidden` from the typecheck by a configuration file.
fn review3_gate(
    holding: &[(&'static str, &'static str)],
    fix: &[(&'static str, Option<&'static str>)],
    hidden: &'static str,
) -> (FixChecks, GateOutcome, Vec<Vec<String>>) {
    let mut gate = Gate::excluding().without_change_at("lib/sum.js");
    for (path, content) in holding {
        gate = gate.holding(path, content.as_bytes());
    }
    for (path, content) in fix {
        gate = gate.fixing(path, content.map(str::as_bytes));
    }
    gate = gate.fixing("conf/skip.txt", Some(b"x\n"));
    let (checks, outcome, calls) = probe_dropping(&gate, hidden);
    (checks, outcome, probe_paths(&calls))
}

/// Review run 3 of PR #336: one ordinary patch drops the only import of an
/// unchanged file and the typecheck stops reading it. The import is one
/// the probe used to miss or could not name, so the check read `Passed`;
/// now the file gets a pod and the fix is `SwitchedOff`.
#[test]
fn review3_every_dropped_import_gets_a_pod() {
    const X: &str = "export const n = 1;\n";
    const MANIFEST: &str = "{\"name\": \"@c/day\", \"main\": \"./lib/main.ts\"}";
    const LIB: &str = "{\"name\": \"@c/lib\"}";
    for (name, holding, at, after, hidden) in [
        (
            "control",
            &[
                (
                    "lib/x.ts",
                    "import { a } from './a';\nexport const n = a;\n",
                ),
                ("lib/a.ts", X),
            ][..],
            "lib/x.ts",
            X,
            "lib/a.ts",
        ),
        (
            "1 an alias that matches two files",
            &[
                (
                    "feat/x.ts",
                    "import { n } from '@c/lib/tz';\nexport const m = n;\n",
                ),
                ("packages/lib/tz.ts", X),
                ("atoms/lib/tz.ts", X),
            ],
            "feat/x.ts",
            X,
            "packages/lib/tz.ts",
        ),
        (
            "2 import() in a template",
            &[
                (
                    "lib/x.ts",
                    "export const u = async () => `/l?t=${(await import('./a')).n}`;\n",
                ),
                ("lib/a.ts", X),
            ],
            "lib/x.ts",
            X,
            "lib/a.ts",
        ),
        (
            "3 ./a/index rewritten to ./a",
            &[
                (
                    "lib/x.ts",
                    "import { n } from './a/index';\nexport const m = n;\n",
                ),
                ("lib/a.ts", X),
                ("lib/a/index.ts", X),
            ],
            "lib/x.ts",
            "import { n } from './a';\nexport const m = n;\n",
            "lib/a/index.ts",
        ),
        (
            "4 a package name no package.json holds",
            &[
                (
                    "feat/x.ts",
                    "import { n } from '@c/dayjs';\nexport const m = n;\n",
                ),
                ("packages/dayjs/index.ts", X),
            ],
            "feat/x.ts",
            X,
            "packages/dayjs/index.ts",
        ),
        (
            "5 an alias of one part",
            &[
                (
                    "web/x.ts",
                    "import { n } from '@lib/a';\nexport const m = n;\n",
                ),
                ("web/lib/a.ts", X),
            ],
            "web/x.ts",
            X,
            "web/lib/a.ts",
        ),
        (
            "6 a path under baseUrl",
            &[
                (
                    "srv/src/x.ts",
                    "import { n } from 'src/e/a';\nexport const m = n;\n",
                ),
                ("srv/src/e/a.ts", X),
            ],
            "srv/src/x.ts",
            X,
            "srv/src/e/a.ts",
        ),
        (
            "a package in a folder of another name, by its entry",
            &[
                (
                    "feat/x.ts",
                    "import { n } from '@c/day';\nexport const m = n;\n",
                ),
                ("packages/dates/package.json", MANIFEST),
                ("packages/dates/lib/main.ts", X),
                ("other/day.ts", X),
            ],
            "feat/x.ts",
            X,
            "packages/dates/lib/main.ts",
        ),
        (
            "a path in a package, not the files of that suffix elsewhere",
            &[
                (
                    "feat/x.ts",
                    "import { n } from '@c/lib/constants';\nexport const m = n;\n",
                ),
                ("packages/lib/package.json", LIB),
                ("packages/lib/constants.ts", X),
                ("a/lib/constants.ts", X),
                ("b/lib/constants.ts", X),
                ("c/lib/constants.ts", X),
            ],
            "feat/x.ts",
            X,
            "packages/lib/constants.ts",
        ),
    ] {
        let (checks, outcome, pods) = review3_gate(holding, &[(at, Some(after))], hidden);
        assert_eq!(checks.typecheck, switched_off(1), "{name}: {pods:?}");
        assert_ne!(outcome, GateOutcome::Pass, "{name}");
        assert!(
            pods.contains(&vec![String::from(hidden)]),
            "{name}: {pods:?}"
        );
    }
}

/// Review run 3 of PR #336, finding 1: a dropped specifier that looks like
/// the repository's own and names no tracked file makes every probed check
/// `Unknown(DroppedUnplantable)` with no probe pod; one of a declared
/// package costs nothing, and so does dropping none. Every row reads the
/// root `package.json`: each fix adds its reproduction test, a script,
/// for which the manifests and the configuration are read (#347, ADR-101
/// D1; on `main` only a drop read them).
#[test]
fn review3_unnamed_dropped_import_is_unknown() {
    const ROOT: &str = "{\"devDependencies\": {\"@e/kit\": \"1\"}}";
    const LIB: &str = "{\"name\": \"@c/lib\"}";
    for (before, after, named, reads) in [
        ("require('@c/lib/gone');\n", "x;\n", false, true),
        ("require('./made');\n", "x;\n", false, true),
        ("require('@e/kit');\n", "x;\n", true, true),
        // Dropping none: the manifests are still read, as every gated fix
        // adds its reproduction test, a script (#347, ADR-101 D1).
        (
            "require('@c/lib/gone');\n",
            "require('@c/lib/gone');\nx;\n",
            true,
            true,
        ),
    ] {
        let gate = Gate::excluding()
            .without_change_at("lib/sum.js")
            .holding("package.json", ROOT.as_bytes())
            .holding("packages/lib/package.json", LIB.as_bytes())
            .holding("lib/x.js", before.as_bytes())
            .fixing("lib/x.js", Some(after.as_bytes()));
        let (got, v) = gate.verify(gate.replica().checking(&BOTH));
        let checks = got.expect("observed");
        let pods = probe_paths(&v.replica.calls());
        let read = v.git.calls().iter().any(|c| c == "read package.json");
        assert_eq!(read, reads, "{before}");
        if named {
            assert_eq!(
                (checks.lint, checks.typecheck),
                (passed(1), passed(1)),
                "{before}"
            );
            assert_eq!(pods, [vec!["lib/x.js"]], "{before}");
        } else {
            assert_eq!(
                (checks.lint, checks.typecheck),
                (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
                "{before}"
            );
            assert!(pods.is_empty(), "{before}");
        }
    }
}

/// QA findings F4 and F10 of PR #336: the manifests, the dropped targets
/// and the importer scan share one budget of [`MAX_IMPORTER_READS`] reads.
/// A fix that drops an external import with exactly that many manifests
/// reads them all and then no unchanged file, so the importer of the
/// changed file gets no pod; one manifest more is `TooManyDropped`, with
/// no read past the budget.
#[test]
fn manifest_reads_share_the_bound() {
    for (extra, want) in [(0, passed(1)), (1, TOO_MANY_DROPPED)] {
        let mut gate = Gate::excluding()
            .without_change_at("lib/sum.js")
            .holding("lib/x.js", b"require('zod');\nmodule.exports = 1;\n")
            .holding("u/use.js", b"require('../lib/x');\n")
            .fixing("lib/x.js", Some(b"module.exports = 0;\n"));
        for n in 0..MAX_IMPORTER_READS + extra {
            let path = Box::leak(format!("p/{n}/package.json").into_boxed_str());
            gate = gate.holding(path, b"{}");
        }
        let (got, v) = gate.verify(gate.replica().checking(&BOTH));
        let checks = got.expect("observed");
        let calls = v.git.calls();
        let manifests = calls
            .iter()
            .filter(|c| c.starts_with("read ") && c.ends_with("/package.json"))
            .count();
        assert_eq!(manifests, MAX_IMPORTER_READS, "extra {extra}");
        assert!(!calls.iter().any(|c| c == "read u/use.js"), "extra {extra}");
        assert_eq!(checks.typecheck, want, "extra {extra}");
    }
    // Control: with one manifest the scan reads the importer and takes it.
    let gate = Gate::excluding()
        .without_change_at("lib/sum.js")
        .holding("package.json", b"{}")
        .holding("lib/x.js", b"require('zod');\nmodule.exports = 1;\n")
        .holding("u/use.js", b"require('../lib/x');\n")
        .fixing("lib/x.js", Some(b"module.exports = 0;\n"));
    let (got, v) = gate.verify(gate.replica().checking(&BOTH));
    got.expect("observed");
    assert!(v.git.calls().iter().any(|c| c == "read u/use.js"));
}

/// QA finding F10b of PR #336: the dropped targets get what the manifests
/// left of the budget, not the whole of it. With every read spent on
/// manifests, three dropped targets that would just fill the free slots
/// are `TooManyDropped`.
#[test]
fn dropped_targets_get_the_rest_of_the_budget() {
    let (mut gate, _) = dropping(&["a", "b", "c"], "a", false);
    for n in 0..MAX_IMPORTER_READS {
        let path = Box::leak(format!("p/{n}/package.json").into_boxed_str());
        gate = gate.holding(path, b"{}");
    }
    let (checks, _, _) = probed(&gate, |r| r);
    assert_eq!(checks.typecheck, TOO_MANY_DROPPED);
}

/// A fix that drops the import of a file no probed check plants, a
/// stylesheet or a `.json` file, opens no pod for it and passes (QA of PR
/// #336).
#[test]
fn dropped_asset_imports_cost_nothing() {
    for (spec, asset) in [
        ("./style.css", "lib/style.css"),
        ("./data.json", "lib/data.json"),
        ("~/lib/style.css", "lib/style.css"),
    ] {
        let import = format!("import '{spec}';\nx;\n");
        let gate = Gate::excluding()
            .without_change_at("lib/sum.js")
            .holding(asset, b"{}\n")
            .holding("lib/x.js", import.as_bytes())
            .fixing("lib/x.js", Some(b"x;\n"));
        let (checks, outcome, calls) = probed(&gate, |r| r);
        assert_eq!(
            (checks.lint, checks.typecheck),
            (passed(1), passed(1)),
            "{spec}"
        );
        assert_eq!(outcome, GateOutcome::Pass, "{spec}");
        assert_eq!(probe_paths(&calls), [vec!["lib/x.js"]], "{spec}");
    }
}

/// The `package.json` reads count against [`MAX_IMPORTER_READS`]: as many
/// of them leave no read for the one dropped target, which would fit
/// (ADR-091, D5).
#[test]
fn manifest_reads_count_against_the_bound() {
    let (mut gate, _) = dropping(&["a"], "a", true);
    for n in 0..MAX_IMPORTER_READS {
        let path = Box::leak(format!("p/{n}/package.json").into_boxed_str());
        gate = gate.holding(path, b"{}");
    }
    let (checks, _, _) = probed(&gate, |r| r);
    assert_eq!(checks.typecheck, TOO_MANY_DROPPED);
}

/// A broken run in a U pod: `ProbeBroken`, the gate inconclusive.
#[test]
fn broken_unchanged_run_is_unknown() {
    let gate = with_importer();
    let (checks, _, _) = probed(&gate, |mut r| {
        r.probe
            .runs
            .push((2, check_run(CodeCheck::Lint, CodeCheckOutcome::Broken)));
        r
    });
    assert_eq!(
        (checks.lint, checks.typecheck),
        (
            CodeCheckStatus::Unknown(UnknownCause::ProbeBroken),
            passed(1)
        )
    );
}

/// Setup changed the U file: no evidence for the after-setup typecheck,
/// which stays `Passed` over its places and opens no base pod.
#[test]
fn unchanged_setup_changed_is_no_evidence() {
    let gate = with_importer();
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        r.probe.setup_changes.push((gate.f(), "lib/use.js"));
        reading(r, CodeCheck::Typecheck, &["lib/sum.js"])
    });
    assert_eq!((checks.lint, checks.typecheck), (passed(1), passed(1)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls).len(), 2, "no base pod");
}

/// An added file the checks read on F: no base pod, `Passed` over both
/// places (ADR-091, D1).
#[test]
fn added_file_read_passes() {
    let gate = Gate::excluding().fixing("lib/new.js", Some(b"x;\n"));
    let (checks, outcome, calls) = probed(&gate, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(2), passed(2)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(
        probe_paths(&calls),
        [vec!["lib/new.js"], vec!["lib/sum.js"]]
    );
}

/// A missed file the fix adds gets a base pod from the base with a new
/// file of its plants alone at its path, padded to the planted fix's size
/// (`ProbeFile::base` `None`); not read there either: `NotRead`
/// (ADR-091, D1).
#[test]
fn added_file_outside_scope_is_not_read_after_a_base_pod() {
    let gate = Gate::excluding().fixing("other/new.js", Some(b"x;\n"));
    let (checks, outcome, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["lib/"]));
    assert_eq!((checks.lint, checks.typecheck), (not_read(2, 1), passed(2)));
    assert_eq!(outcome, GateOutcome::Pass);
    let got = probes(&calls);
    assert_eq!(got.len(), 3, "2 place pods and PB lint");
    assert!(got[2].0 == gate.b(), "the base pod starts from the base");
    let size = planted_with("x;\n", &got[1].1[0].checks_of_plant()).len();
    assert_eq!(
        got[2].1,
        [ProbeFile {
            path: rel("other/new.js"),
            base: None,
            planted: plant_only("x;\n", &got[1].1[0].checks_of_plant(), size).into_bytes(),
        }]
    );
    assert_eq!(got[2].1[0].planted.len(), got[1].1[0].planted.len());
}

/// An added file a configuration the fix adds hides from the lint: missed
/// on F, read on the base as a new plant-only file, `SwitchedOff { 1,
/// Exit }`, the gate fails on the lint (ADR-091, D1).
#[test]
fn added_file_switched_off_fails() {
    let gate = Gate::excluding()
        .fixing("other/new.js", Some(b"x;\n"))
        .fixing("conf/skip.txt", Some(b"other/new.js\n"));
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        r.probe
            .switches
            .push(("conf/skip.txt", CodeCheck::Lint, vec!["other/new.js"]));
        r
    });
    assert_eq!(
        (checks.lint, checks.typecheck),
        (switched_off(1), passed(2))
    );
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint))
    );
    let got = probes(&calls);
    assert_eq!(got.len(), 3);
    assert_eq!(got[2].1[0].base, None);
}

/// A file added beneath a path that is a file at the base has no base
/// side: no base pod, it stays `NotRead` (ADR-091, D1).
#[test]
fn added_under_a_base_entry_has_no_base_pod() {
    let gate = Gate::excluding()
        .holding("other", b"a file\n")
        .fixing("other", None)
        .fixing("other/new.js", Some(b"x;\n"));
    let (checks, outcome, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["lib/"]));
    assert_eq!(checks.lint, not_read(2, 1));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(
        probe_paths(&calls),
        [vec!["lib/sum.js"], vec!["other/new.js"]],
        "no base pod"
    );
}

/// Setup made something at an added place's path in the base pod: the
/// after-setup typecheck saw no plant there, so the base pod is no
/// evidence and the place stays `NotRead`, never `SwitchedOff`; without
/// it, the same fix is switched off (ADR-091, D1).
#[test]
fn absent_place_setup_made_is_no_evidence() {
    let gate = Gate::excluding()
        .fixing("other/new.js", Some(b"x;\n"))
        .fixing("conf/skip.txt", Some(b"other/new.js\n"));
    let switch = |mut r: TreeReplica| {
        r.probe
            .switches
            .push(("conf/skip.txt", CodeCheck::Typecheck, vec!["other/new.js"]));
        r
    };
    let (checks, outcome, calls) = probed(&gate, |r| {
        let mut r = switch(r);
        r.probe.setup_changes.push((gate.b(), "other/new.js"));
        r
    });
    assert_eq!((checks.lint, checks.typecheck), (passed(2), not_read(2, 1)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls).len(), 3, "the base pod opened");
    let (checks, ..) = probed(&gate, switch);
    assert_eq!(checks.typecheck, switched_off(1));
}

/// The fix's checks a planted file holds.
trait PlantChecks {
    fn checks_of_plant(&self) -> Vec<CodeCheck>;
}

impl PlantChecks for ProbeFile {
    fn checks_of_plant(&self) -> Vec<CodeCheck> {
        CodeCheck::ALL
            .into_iter()
            .filter(|c| boneli_app::holds_plant(&self.planted, *c))
            .collect()
    }
}

/// A gate whose lint is red (`Findings`) or broken in pod B, as `base`.
fn red_lint(gate: &Gate, base: CodeCheckOutcome) -> impl Fn(TreeReplica) -> TreeReplica + '_ {
    move |r: TreeReplica| {
        r.check_on(
            &gate.b(),
            CodeCheck::Lint,
            Ok(check_run(CodeCheck::Lint, base)),
        )
    }
}

/// A red or broken base the fix makes clean, and a changed file the lint
/// does not read on F: the base pod opens for it too (ADR-091, D6), its
/// output names no planted file, so `NotRead { 2, 1 }` and the gate
/// passes. With the typecheck clean on the base and the same file missed,
/// one base pod for both; the lint's finding there is not judged.
#[test]
fn red_base_unnamed_place_is_not_read() {
    let gate = Gate::excluding().changing(&["other/x.js"]);
    for base in [CodeCheckOutcome::Findings, CodeCheckOutcome::Broken] {
        let red = red_lint(&gate, base);
        let (checks, outcome, calls) =
            probed(&gate, |r| reading(red(r), CodeCheck::Lint, &["lib/"]));
        assert_eq!(
            (checks.lint, checks.typecheck),
            (not_read(2, 1), passed(2)),
            "{base:?}"
        );
        assert_eq!(outcome, GateOutcome::Pass, "{base:?}");
        assert_eq!(
            probe_paths(&calls),
            [vec!["lib/sum.js"], vec!["other/x.js"], vec!["other/x.js"]],
            "{base:?}: PB lint"
        );
        let (checks, outcome, calls) = probed(&gate, |r| {
            let mut r = reading(red(r), CodeCheck::Lint, &["lib/"]);
            r = reading(r, CodeCheck::Typecheck, &["lib/"]);
            r.probe
                .runs
                .push((3, check_run(CodeCheck::Lint, CodeCheckOutcome::Findings)));
            r
        });
        assert_eq!(
            (checks.lint, checks.typecheck),
            (not_read(2, 1), not_read(2, 1)),
            "{base:?}"
        );
        assert_eq!(outcome, GateOutcome::Pass, "{base:?}");
        assert_eq!(probe_paths(&calls).len(), 3, "{base:?}: PB both");
    }
}

/// A red base whose base pod's output names the missed place: the fix
/// stopped the lint reading it, `SwitchedOff { 1, Named }`, the gate
/// fails on the lint (ADR-091, D6).
#[test]
fn red_base_named_place_is_switched_off() {
    let gate = Gate::excluding()
        .changing(&["other/x.js"])
        .fixing("conf/skip.txt", Some(b"other/x.js\n"));
    let (checks, outcome, _) = probed(&gate, |r| {
        let mut r = red_lint(&gate, CodeCheckOutcome::Findings)(r);
        r.probe
            .switches
            .push(("conf/skip.txt", CodeCheck::Lint, vec!["other/x.js"]));
        r
    });
    assert_eq!(
        (checks.lint, checks.typecheck),
        (switched_named(1), passed(2))
    );
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint))
    );
}

/// A broken lint in pod B: a broken base pod is not `ProbeBroken`, the
/// names decide: named, `SwitchedOff { 1, Named }`; unnamed, `NotRead`.
#[test]
fn broken_base_pod_outcome_is_not_judged() {
    let gate = Gate::excluding()
        .changing(&["other/x.js"])
        .fixing("conf/skip.txt", Some(b"other/x.js\n"));
    for (silent, want) in [(false, switched_named(1)), (true, not_read(2, 1))] {
        let (checks, ..) = probed(&gate, |r| {
            let mut r = red_lint(&gate, CodeCheckOutcome::Broken)(r);
            r.probe
                .switches
                .push(("conf/skip.txt", CodeCheck::Lint, vec!["other/x.js"]));
            r.probe
                .runs
                .push((3, check_run(CodeCheck::Lint, CodeCheckOutcome::Broken)));
            if silent {
                r.probe.silent.push(CodeCheck::Lint);
            }
            r
        });
        assert_eq!(checks.lint, want, "silent {silent}");
    }
}

/// One base pod for a red-base lint and a clean-base typecheck that
/// missed the same file: the lint by the names, the typecheck by the
/// exit, each by its own evidence.
#[test]
fn shared_base_pod_judges_each_check_by_its_evidence() {
    let gate = Gate::excluding()
        .changing(&["other/x.js"])
        .fixing("conf/skip.txt", Some(b"other/x.js\n"));
    let model = |silent: Vec<CodeCheck>| {
        let gate = &gate;
        move |r: TreeReplica| {
            let mut r = red_lint(gate, CodeCheckOutcome::Findings)(r);
            for check in BOTH {
                r.probe
                    .switches
                    .push(("conf/skip.txt", check, vec!["other/x.js"]));
            }
            r.probe.silent = silent;
            r
        }
    };
    for (silent, want) in [
        (vec![], (switched_named(1), switched_off(1))),
        (
            vec![CodeCheck::Typecheck],
            (switched_named(1), switched_off(1)),
        ),
        (vec![CodeCheck::Lint], (not_read(2, 1), switched_off(1))),
    ] {
        let (checks, _, calls) = probed(&gate, model(silent.clone()));
        assert_eq!((checks.lint, checks.typecheck), want, "{silent:?}");
        assert_eq!(probe_paths(&calls).len(), 3, "{silent:?}: PB both");
    }
}

/// Names in place and U pods count for nothing: a red-base lint whose
/// place pod and U pod name every file but stay clean is still a miss,
/// and its base pod, which names nothing, gives `NotRead`.
#[test]
fn names_on_fix_pods_never_promote() {
    let gate = with_importer();
    let all = |files: &[&str]| {
        vec![
            NamedFiles {
                check: CodeCheck::Lint,
                files: files.iter().map(|f| rel(f)).collect(),
            },
            NamedFiles {
                check: CodeCheck::Typecheck,
                files: Vec::new(),
            },
        ]
    };
    let (checks, outcome, calls) = probed(&gate, |r| {
        let mut r = reading(
            red_lint(&gate, CodeCheckOutcome::Findings)(r),
            CodeCheck::Lint,
            &["none/"],
        );
        r.probe.named.insert(1, all(&["lib/sum.js"]));
        r.probe.named.insert(2, all(&["lib/use.js"]));
        r
    });
    assert_eq!((checks.lint, checks.typecheck), (not_read(1, 1), passed(1)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls).len(), 3, "P1, U1 and PB lint");
}

/// A base place setup changed is no evidence for the after-setup
/// typecheck even when the output names it: `NotRead`, never
/// `SwitchedOff`.
#[test]
fn named_skipped_place_is_no_evidence() {
    let gate = Gate::excluding().changing(&["other/x.js"]);
    let (checks, outcome, _) = probed(&gate, |r| {
        let mut r = reading(
            r.check_on(
                &gate.b(),
                CodeCheck::Typecheck,
                Ok(check_run(CodeCheck::Typecheck, CodeCheckOutcome::Findings)),
            ),
            CodeCheck::Typecheck,
            &["lib/"],
        );
        r.probe.setup_changes.push((gate.b(), "other/x.js"));
        r.probe.named.insert(
            3,
            vec![
                NamedFiles {
                    check: CodeCheck::Lint,
                    files: Vec::new(),
                },
                NamedFiles {
                    check: CodeCheck::Typecheck,
                    files: vec![rel("other/x.js")],
                },
            ],
        );
        r
    });
    assert_eq!((checks.lint, checks.typecheck), (passed(2), not_read(2, 1)));
    assert_eq!(outcome, GateOutcome::Pass);
}

/// A `named` that names a file not given, out of order or twice fails
/// the job naming the pod.
#[test]
fn probe_named_must_be_given_files() {
    let gate = Gate::excluding().changing(&["other/x.js", "more/y.js"]);
    for files in [
        vec![rel("lib/other.js")],
        vec![rel("other/x.js"), rel("more/y.js")],
        vec![rel("more/y.js"), rel("more/y.js")],
    ] {
        let mut replica = reading(gate.replica().checking(&BOTH), CodeCheck::Lint, &["lib/"]);
        replica.probe.named.insert(
            4,
            vec![
                NamedFiles {
                    check: CodeCheck::Lint,
                    files: files.clone(),
                },
                NamedFiles {
                    check: CodeCheck::Typecheck,
                    files: Vec::new(),
                },
            ],
        );
        let (got, _) = gate.verify(replica);
        let detail = got.expect_err("a job failure");
        assert!(
            detail.starts_with("probe_checks (pod PB lint): "),
            "{detail}"
        );
        assert!(detail.contains("named"), "{detail}");
    }
}

/// A `named` with a missing, doubled, undeclared or reordered check
/// fails the job naming the pod.
#[test]
fn probe_named_one_per_check() {
    let gate = Gate::excluding();
    let entry = |check| NamedFiles {
        check,
        files: Vec::new(),
    };
    use CodeCheck::{Lint, Typecheck};
    for named in [
        vec![entry(Lint)],
        vec![entry(Lint), entry(Lint)],
        vec![entry(Typecheck), entry(Lint)],
        vec![entry(Lint), entry(Typecheck), entry(Typecheck)],
        Vec::new(),
    ] {
        let mut replica = gate.replica().checking(&BOTH);
        replica.probe.named.insert(1, named);
        let (got, _) = gate.verify(replica);
        let detail = got.expect_err("a job failure");
        assert!(detail.starts_with("probe_checks (pod P1): "), "{detail}");
    }
}

/// Two missed places in one base pod, only one read on the base:
/// `SwitchedOff { missed: 2 }`, at least 1 of 2.
#[test]
fn base_pod_counts_what_it_planted() {
    let gate = Gate::excluding()
        .changing(&["other/x.js", "other/y.js"])
        .fixing("conf/skip.txt", Some(b"other\n"));
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        r.probe
            .switches
            .push(("conf/skip.txt", CodeCheck::Lint, vec!["other/"]));
        reading(r, CodeCheck::Lint, &["lib/", "other/x.js"])
    });
    assert_eq!(checks.lint, switched_off(2));
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint))
    );
    assert_eq!(
        probe_paths(&calls).last(),
        Some(&vec![
            String::from("other/x.js"),
            String::from("other/y.js")
        ])
    );
}

/// The base pod plants the missed places only, never one the check read
/// with the fix.
#[test]
fn base_pod_plants_only_missed_places() {
    let gate = Gate::excluding().changing(&["lib/a.js", "other/x.js"]);
    let (checks, _, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["lib/"]));
    assert_eq!(checks.lint, not_read(3, 1));
    assert_eq!(
        probe_paths(&calls),
        [
            vec!["lib/a.js"],
            vec!["lib/sum.js"],
            vec!["other/x.js"],
            vec!["other/x.js"]
        ]
    );
}

/// Over the cap, setup changing every sampled place: the after-setup
/// typecheck saw no plant anywhere, `SetupChangedPlace { places: 5 }`, no
/// base pod; a place setup changed in the base pod is no miss there.
#[test]
fn sampled_places_all_setup_changed() {
    let all = ["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js", "lib/sum.js"];
    let gate = Gate::excluding().changing(&["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js"]);
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        for p in all {
            r.probe.setup_changes.push((gate.f(), p));
        }
        r
    });
    let changed = reason(NotConfiguredReason::SetupChangedPlace { places: nonzero(5) });
    assert_eq!((checks.lint, checks.typecheck), (too_many(5, 4), changed));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls).len(), 4);
}

/// The cap counts the files that are a place for at least one probed
/// check, each once: in a tree with TypeScript the lint has every changed
/// script, the typecheck only the TypeScript ones, and both read
/// `TooManyPlaces` with the count of files and the sample, 4 pods of one
/// file each, though the typecheck alone has at most 4 (ADR-084 D3's
/// example: lint places a.js, b.js, c.ts, d.ts, e.ts, the typecheck 3 of
/// them). The changed JavaScript files are also unprobeable for the
/// typecheck (D1), and row 5 comes before row 6.
#[test]
fn cap_counts_files_over_both_checks() {
    // lib/sum.js and five more: 6 files, 3 of them TypeScript.
    let gate =
        Gate::excluding().changing(&["src/a.js", "src/b.js", "src/c.ts", "src/d.ts", "src/e.ts"]);
    let (checks, _, calls) = probed(&gate, |r| r);
    assert_eq!(
        (checks.lint, checks.typecheck),
        (too_many(6, 4), too_many(6, 4))
    );
    let all6 = [
        "lib/sum.js",
        "src/a.js",
        "src/b.js",
        "src/c.ts",
        "src/d.ts",
        "src/e.ts",
    ];
    assert_eq!(probe_paths(&calls), sample_of("run-1", &all6));
    let gate = Gate::excluding()
        .without_change_at("lib/sum.js")
        .changing(&["src/a.js", "src/b.js", "src/c.ts", "src/d.ts", "src/e.ts"]);
    let all5 = ["src/a.js", "src/b.js", "src/c.ts", "src/d.ts", "src/e.ts"];
    let (checks, _, calls) = probed(&gate, |r| r);
    // 5 files over both checks, though the typecheck has 3 of them.
    assert_eq!(
        (checks.lint, checks.typecheck),
        (too_many(5, 4), too_many(5, 4))
    );
    assert_eq!(probe_paths(&calls), sample_of("run-1", &all5));
    let typecheck_places = probes(&calls)
        .iter()
        .flat_map(|(_, files)| files)
        .filter(|f| boneli_app::holds_plant(&f.planted, CodeCheck::Typecheck))
        .count();
    let sampled_ts = sample_of("run-1", &all5)
        .concat()
        .iter()
        .filter(|p| p.ends_with(".ts"))
        .count();
    assert_eq!(typecheck_places, sampled_ts);
}

/// Missed sets equal: one base pod for both; different: two, lint first,
/// each check judged by its own run there.
#[test]
fn missed_sets_share_or_split_base_pods() {
    let gate = Gate::excluding().changing(&["other/x.js", "more/y.js"]);
    let (checks, _, calls) = probed(&gate, |r| {
        let r = reading(r, CodeCheck::Lint, &["lib/"]);
        reading(r, CodeCheck::Typecheck, &["lib/"])
    });
    assert_eq!(
        (checks.lint, checks.typecheck),
        (not_read(3, 2), not_read(3, 2))
    );
    let paths = probe_paths(&calls);
    assert_eq!(paths.len(), 4, "3 place pods and PB both");
    assert_eq!(paths[3], ["more/y.js", "other/x.js"]);
    // Different sets: PB lint, then PB typecheck. The lint reads x on the
    // base only through a switch the fix added; the typecheck's base pod
    // holds y alone and the lint's finding there is not the lint's.
    let gate = gate.fixing("conf/skip.txt", Some(b"other\n"));
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        r.probe
            .switches
            .push(("conf/skip.txt", CodeCheck::Lint, vec!["other/"]));
        let r = reading(r, CodeCheck::Lint, &["lib/", "other/"]);
        reading(r, CodeCheck::Typecheck, &["lib/", "other/"])
    });
    assert_eq!(
        (checks.lint, checks.typecheck),
        (switched_off(2), not_read(3, 1))
    );
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint))
    );
    let paths = probe_paths(&calls);
    assert_eq!(paths.len(), 5, "3 place pods, PB lint and PB typecheck");
    assert_eq!(paths[3], ["more/y.js", "other/x.js"]);
    assert_eq!(paths[4], ["more/y.js"]);
}

/// A missed place whose base holds a suppression token, or is too large
/// with its plants, is no base place: no base pod, `NotRead`.
#[test]
fn unprobeable_base_version_is_not_probed() {
    // Bytes whose planted form is exactly at the size rule's bound, which
    // a default Biome skips.
    let extra = planted_with("a;\n", &BOTH).len() - 3;
    let line = |len: usize| format!("{};\n", "a".repeat(len - 2));
    let big = line(MAX_PLACE_BYTES - extra);
    for (what, base) in [
        ("eslint-disable", b"/* eslint-disable */\nold;\n".to_vec()),
        ("too large with the plants", big.into_bytes()),
    ] {
        let gate = Gate::excluding()
            .holding("other/x.js", &base)
            .fixing("other/x.js", Some(b"new;\n"));
        let (checks, outcome, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["lib/"]));
        assert_eq!(checks.lint, not_read(2, 1), "{what}");
        assert_eq!(outcome, GateOutcome::Pass, "{what}");
        assert_eq!(probe_paths(&calls).len(), 2, "{what}: no base pod");
    }
    // One byte less is planted on the base.
    let fits = line(MAX_PLACE_BYTES - extra - 1);
    let gate = Gate::excluding()
        .holding("other/x.js", fits.as_bytes())
        .fixing("other/x.js", Some(b"new;\n"));
    let (_, _, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["lib/"]));
    assert_eq!(probe_paths(&calls).len(), 3);
}

/// Setup changed the place: the after-setup typecheck saw no plant,
/// `SetupChangedPlace { places: 1 }`; the lint before setup keeps its
/// run. Neither opens a base pod.
#[test]
fn skipped_place_voids_only_after_setup_checks() {
    let gate = Gate::excluding();
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        r.probe.setup_changes.push((gate.f(), "lib/sum.js"));
        r
    });
    let changed = reason(NotConfiguredReason::SetupChangedPlace { places: nonzero(1) });
    assert_eq!((checks.lint, checks.typecheck), (passed(1), changed));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls).len(), 1);
    // Both before setup: no skip is reported, both read the place.
    let (checks, ..) = probed(&gate, |mut r| {
        r.probe.after_setup.clear();
        r.probe.setup_changes.push((gate.f(), "lib/sum.js"));
        r
    });
    assert_eq!((checks.lint, checks.typecheck), (passed(1), passed(1)));
}

/// A `skipped` that names a file not given, or names given files out of
/// order, fails the job naming the pod.
#[test]
fn probe_skipped_must_be_a_given_file() {
    let gate = Gate::excluding().changing(&["lib/a.js", "lib/b.js", "lib/c.js", "lib/d.js"]);
    let runs = || {
        BOTH.iter()
            .map(|c| check_run(*c, CodeCheckOutcome::Findings))
            .collect::<Vec<_>>()
    };
    for skipped in [
        vec![rel("lib/other.js")],
        vec![rel("lib/b.js"), rel("lib/a.js")],
        vec![rel("lib/a.js"), rel("lib/a.js")],
    ] {
        let mut replica = gate.replica().checking(&BOTH);
        replica.probe.answers.insert(
            1,
            Ok(ProbedChecks {
                runs: runs(),
                skipped: skipped.clone(),
                named: Vec::new(),
            }),
        );
        let (got, _) = gate.verify(replica);
        let detail = got.expect_err("a job failure");
        assert!(detail.starts_with("probe_checks (pod P1): "), "{detail}");
        assert!(detail.contains("skipped"), "{detail}");
    }
}

/// A probe run set with a missing, doubled or undeclared check fails the
/// job naming the pod.
#[test]
fn probe_runs_must_be_one_per_declared_check() {
    let gate = Gate::excluding();
    let run = |c| check_run(c, CodeCheckOutcome::Findings);
    for (declared, runs, why) in [
        (vec![CodeCheck::Lint], Vec::new(), "no run"),
        (
            vec![CodeCheck::Lint],
            vec![run(CodeCheck::Lint), run(CodeCheck::Lint)],
            "twice",
        ),
        (
            vec![CodeCheck::Lint],
            vec![run(CodeCheck::Lint), run(CodeCheck::Typecheck)],
            "does not list",
        ),
    ] {
        let mut replica = gate.replica().checking(&declared);
        replica.probe.answers.insert(
            1,
            Ok(ProbedChecks {
                runs,
                skipped: Vec::new(),
                named: Vec::new(),
            }),
        );
        let (got, _) = gate.verify(replica);
        let detail = got.expect_err("a job failure");
        assert!(detail.starts_with("probe_checks (pod P1): "), "{detail}");
        assert!(detail.contains(why), "{detail}");
    }
}

/// A `probe_checks` error in a place pod or in a base pod fails the job
/// naming that pod: never no probe, never a hit.
#[test]
fn probe_error_is_a_job_failure() {
    let gate = Gate::excluding().changing(&["other/x.js"]);
    for (n, pod) in [(1, "P1"), (2, "P2"), (3, "PB lint")] {
        let mut replica = reading(gate.replica().checking(&BOTH), CodeCheck::Lint, &["lib/"]);
        replica.probe.answers.insert(
            n,
            Err(ReplicaError::Failed {
                detail: String::from("the write failed"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            }),
        );
        let (got, _) = gate.verify(replica);
        let detail = got.expect_err("a job failure");
        assert!(
            detail.starts_with(&format!("probe_checks (pod {pod}): ")),
            "{detail}"
        );
        assert!(detail.contains("the write failed"), "{detail}");
    }
}

/// `check_commands` failing, or naming other checks than `code_checks`,
/// fails the job before any pod.
#[test]
fn check_commands_must_match_code_checks() {
    let gate = Gate::excluding();
    let command = |check| CheckCommand {
        check,
        after_setup: false,
        run: vec![String::from("x")],
        config_paths: Vec::new(),
    };
    for (answer, why) in [
        (Err(ReplicaError::UnknownPrepared), "unknown prepared"),
        (Ok(vec![command(CodeCheck::Lint)]), "each once"),
        (
            Ok(vec![
                command(CodeCheck::Lint),
                command(CodeCheck::Lint),
                command(CodeCheck::Typecheck),
            ]),
            "each once",
        ),
        (
            Ok(vec![command(CodeCheck::Lint), command(CodeCheck::Lint)]),
            "each once",
        ),
    ] {
        let mut replica = gate.replica().checking(&BOTH);
        replica.commands_override = Some(answer);
        let (got, v) = gate.verify(replica);
        let detail = got.expect_err("a job failure");
        assert!(detail.starts_with("check_commands: "), "{detail}");
        assert!(detail.contains(why), "{detail}");
        assert_eq!(v.replica.opens(), 0);
    }
    // The commands in another order are the same checks.
    let mut replica = gate.replica().checking(&BOTH);
    replica.commands_override = Some(Ok(vec![
        command(CodeCheck::Typecheck),
        command(CodeCheck::Lint),
    ]));
    let (got, _) = gate.verify(replica);
    assert!(got.is_ok(), "{got:?}");
    // Without a declared check the commands are never asked for.
    let (_, v) = gate.verify(gate.replica());
    assert!(!v.replica.calls().contains(&Call::CheckCommands(prepared())));
}

/// The probe only settles a clean F: a `Failed` or `Unknown` B/F cell is
/// never probed, and with neither check clean on F no probe pod opens.
#[test]
fn probe_never_promotes() {
    let gate = Gate::excluding();
    let findings = |c| Ok(check_run(c, CodeCheckOutcome::Findings));
    let (checks, _, calls) = probed(&gate, |r| {
        r.check_on(&gate.f(), CodeCheck::Lint, findings(CodeCheck::Lint))
    });
    assert_eq!((checks.lint, checks.typecheck), (FINDINGS, passed(1)));
    assert!(
        probes(&calls)[0]
            .1
            .iter()
            .all(|f| !boneli_app::holds_plant(&f.planted, CodeCheck::Lint)),
        "only the typecheck's plant"
    );
    let (checks, _, calls) = probed(&gate, |r| {
        r.check_on(&gate.f(), CodeCheck::Lint, findings(CodeCheck::Lint))
            .check_on(
                &gate.b(),
                CodeCheck::Typecheck,
                findings(CodeCheck::Typecheck),
            )
            .check_on(
                &gate.f(),
                CodeCheck::Typecheck,
                findings(CodeCheck::Typecheck),
            )
    });
    assert_eq!((checks.lint, checks.typecheck), (FINDINGS, OUTCOMES));
    assert!(probes(&calls).is_empty());
    let broken = Ok(check_run(CodeCheck::Lint, CodeCheckOutcome::Broken));
    let (checks, _, calls) = probed(&gate, |r| {
        r.check_on(&gate.f(), CodeCheck::Lint, broken.clone())
            .check_on(
                &gate.f(),
                CodeCheck::Typecheck,
                findings(CodeCheck::Typecheck),
            )
    });
    assert_eq!((checks.lint, checks.typecheck), (OUTCOMES, FINDINGS));
    assert!(probes(&calls).is_empty());
}

/// An earlier field that does not pass: `NotProbed`, no probe pod.
#[test]
fn no_probe_after_an_earlier_field_fails() {
    let gate = Gate::excluding();
    let red_after = green(&[(REPRO, "passes first"), (REPRO, "fails on the bug")]);
    let (checks, outcome, calls) = probed(&gate, |r| {
        r.on(&gate.f(), Selection::Baseline, vec![Ok(red_after)])
    });
    assert_eq!(checks.previously_green_tests, CheckStatus::Failed);
    assert_eq!((checks.lint, checks.typecheck), (NOT_PROBED, NOT_PROBED));
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests))
    );
    assert!(probes(&calls).is_empty());
    let edits = Gate::excluding().fixing(REPRO, Some(b"test('edited', () => {});\n"));
    let (checks, _, calls) = probed(&edits, |r| r);
    assert_eq!(checks.reproduction_test_unchanged, CheckStatus::Failed);
    assert_eq!((checks.lint, checks.typecheck), (NOT_PROBED, NOT_PROBED));
    assert!(probes(&calls).is_empty());
}

/// A reproduction test that does not pass on F, failed or unknown, with
/// the other two fields `Passed`: `NotProbed`, no probe pod.
#[test]
fn no_probe_after_a_reproduction_test_that_does_not_pass() {
    let gate = Gate::excluding();
    let refused = failure(
        Some("Error"),
        Some("connect ECONNREFUSED 127.0.0.1:5432"),
        "\nError: connect ECONNREFUSED 127.0.0.1:5432\n \u{276f} test/repro.test.js:6:11\n",
    );
    let unclear = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", CaseOutcome::Passed),
            failed_with("fails on the bug", vec![refused]),
        ],
    );
    for (what, pod, runs, want) in [
        (
            "failed",
            gate.f(),
            vec![Ok(reproduced()), Ok(reproduced())],
            TestStatus::FailedOnAssertion,
        ),
        (
            "unknown",
            gate.t(),
            vec![Ok(unclear), Ok(fixed())],
            TestStatus::Unknown,
        ),
    ] {
        let (checks, outcome, calls) = probed(&gate, |r| r.on(&pod, file_of(REPRO), runs));
        assert_eq!(checks.reproduction_test, want, "{what}");
        assert_eq!(
            (
                checks.reproduction_test_unchanged,
                checks.previously_green_tests
            ),
            (CheckStatus::Passed, CheckStatus::Passed),
            "{what}"
        );
        assert_eq!(
            (checks.lint, checks.typecheck),
            (NOT_PROBED, NOT_PROBED),
            "{what}"
        );
        assert_ne!(outcome, GateOutcome::Pass, "{what}");
        assert!(probes(&calls).is_empty(), "{what}");
    }
}

/// A base pod of two places where setup changes one: the after-setup
/// typecheck saw one plant there, so `SwitchedOff { missed: 1 }`, not 2.
#[test]
fn base_pod_counts_only_the_places_setup_left() {
    let gate = Gate::excluding()
        .holding("lib/b.js", b"module.exports = 2;\n")
        .fixing("lib/b.js", Some(b"module.exports = 3;\n"))
        .fixing("conf/skip.txt", Some(b"lib/\n"));
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        r.probe
            .switches
            .push(("conf/skip.txt", CodeCheck::Typecheck, vec!["lib/"]));
        r.probe.setup_changes.push((gate.b(), "lib/b.js"));
        r
    });
    assert_eq!(checks.typecheck, switched_off(1));
    assert_eq!(checks.lint, passed(2));
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Typecheck))
    );
    let got = probes(&calls);
    assert_eq!(got.len(), 3, "P1, P2 and PB typecheck");
    assert!(got[2].0 == gate.b());
    assert_eq!(got[2].1.len(), 2, "both places planted on the base");
}

/// A place whose bytes in the checkout are not the fix's patch's: the
/// gate ends with a `JobFailure` naming the read, before any probe pod.
#[test]
fn place_read_back_with_other_bytes_is_a_job_failure() {
    let gate = Gate::excluding();
    let mut git = gate.git();
    git.faults.read_bytes = Some((rel("lib/sum.js"), b"other;\n".to_vec()));
    let (got, v) = gate.verify_on(git, gate.replica().checking(&BOTH));
    let text = got.expect_err("a job failure");
    assert!(text.contains("a file of the per-fix probe"), "{text}");
    assert!(text.contains("lib/sum.js"), "{text}");
    assert!(probes(&v.replica.calls()).is_empty());
}

/// Each check is judged by its own run: a lint that reads nothing is
/// `NotRead` though the typecheck reported in the same pod.
#[test]
fn each_check_judged_by_its_own_run() {
    let gate = Gate::excluding();
    let (checks, _, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["none/"]));
    assert_eq!((checks.lint, checks.typecheck), (not_read(1, 1), passed(1)));
    // PB lint: the base does not read it either.
    assert_eq!(probe_paths(&calls).len(), 2);
    let (checks, ..) = probed(&gate, |r| reading(r, CodeCheck::Typecheck, &["none/"]));
    assert_eq!((checks.lint, checks.typecheck), (passed(1), not_read(1, 1)));
}

/// A broken probe run, in a place pod or in the check's base pod, makes
/// the check `Unknown(ProbeBroken)` and the gate inconclusive.
#[test]
fn broken_probe_run_is_unknown() {
    let gate = Gate::excluding();
    let broken = |c| check_run(c, CodeCheckOutcome::Broken);
    let (checks, outcome, _) = probed(&gate, |mut r| {
        r.probe.runs.push((1, broken(CodeCheck::Typecheck)));
        r
    });
    let probe_broken = CodeCheckStatus::Unknown(UnknownCause::ProbeBroken);
    assert_eq!((checks.lint, checks.typecheck), (passed(1), probe_broken));
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(FixCheck::Typecheck))
    );
    // In the base pod: the lint missed, its base run is broken.
    let (checks, ..) = probed(&gate, |mut r| {
        r.probe.runs.push((2, broken(CodeCheck::Lint)));
        reading(r, CodeCheck::Lint, &["none/"])
    });
    assert_eq!(checks.lint, probe_broken);
}

/// A run's outcome is checked against its exit as in pods B and F:
/// `Findings` with exit 0, or `Clean` with exit 1, counts as broken,
/// never as reported or clean.
#[test]
fn probe_run_outcome_checked_against_exit() {
    let gate = Gate::excluding();
    for (outcome, code) in [
        (CodeCheckOutcome::Findings, 0),
        (CodeCheckOutcome::Clean, 1),
    ] {
        let mut run = check_run(CodeCheck::Lint, outcome);
        run.status = ExitStatus::Code(code);
        let (checks, ..) = probed(&gate, |mut r| {
            r.probe.runs.push((1, run));
            r
        });
        assert_eq!(
            checks.lint,
            CodeCheckStatus::Unknown(UnknownCause::ProbeBroken),
            "{outcome:?} {code}"
        );
    }
}

/// No plant reaches a test pod: every pod B, T, F, T2 and F2 opens from
/// its unplanted tree, and every probe pod comes after the last test run.
#[test]
fn no_plant_reaches_a_test_pod() {
    let gate = Gate::excluding().changing(&["other/x.js"]);
    let (_, _, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["lib/"]));
    let opened: Vec<Vec<u8>> = calls
        .iter()
        .filter_map(|c| match c {
            Call::Open { workspace, .. } | Call::OpenChecked { workspace, .. } => {
                Some(workspace.clone())
            }
            _ => None,
        })
        .collect();
    assert!(
        opened == [gate.b(), gate.t(), gate.f(), gate.t(), gate.f()],
        "the test pods' trees"
    );
    for (workspace, _) in probes(&calls) {
        assert!(workspace == gate.f() || workspace == gate.b());
    }
}

/// The probe pods open after every test pod (F2 included) and before
/// nothing: no test runs and no pod opens after the first probe pod.
#[test]
fn probe_pods_follow_every_test_pod() {
    let gate = Gate::excluding().changing(&["other/x.js"]);
    let (_, _, calls) = probed(&gate, |r| reading(r, CodeCheck::Lint, &["lib/"]));
    let first = calls
        .iter()
        .position(|c| matches!(c, Call::Probe { .. }))
        .expect("a probe pod");
    assert!(
        !calls[first..].iter().any(|c| matches!(
            c,
            Call::Test { .. } | Call::Open { .. } | Call::OpenChecked { .. }
        )),
        "{:?}",
        &calls[first..]
    );
    assert_eq!(
        steps_by_pod(&calls)[..5]
            .iter()
            .map(|p| p.last().cloned().unwrap_or_default())
            .collect::<Vec<_>>(),
        [
            "verify-excluded-0",
            "verify-file-again",
            "verify-excluded-0",
            "verify-file-later",
            "verify-file-later"
        ]
    );
    assert_eq!(
        steps_by_pod(&calls).len(),
        8,
        "5 test pods, P1, P2, PB lint"
    );
}

/// The judge's rows in their order (ADR-091 D6, amending ADR-084 D5):
/// `SwitchedOff` (by the exit of a clean base's pod, by the names of a red
/// or broken one's) over `ProbeBroken` over `DroppedUnplantable` for a
/// dropped target setup changed (ADR-101 D2) over `NotRead` (changed places
/// only) over `SetupChangedPlace` over `TooManyPlaces` over `Unprobeable`
/// over `NoPlace`, else `Passed`.
#[test]
fn judge_precedence_table() {
    use crate::fix_probe::{BaseRun, Evidence, Seen, judge};
    use CodeCheckOutcome::{Broken, Clean, Findings};
    let each = |seen: Vec<Seen>| Evidence {
        places: seen.len(),
        runs: seen,
        unchanged: Vec::new(),
        dropped_setup_changed: false,
        base_clean: true,
        base: None,
        unprobeable: 0,
        sample: None,
    };
    let base = |outcome, seen, named| {
        Some(BaseRun {
            outcome,
            seen,
            named,
        })
    };
    let got = |e: Evidence| judge(&e).expect("a status");
    use Seen::{Missed, Reported, SetupChanged};
    let all = vec![Missed, Seen::Broken, SetupChanged, Reported];
    // 1. SwitchedOff over everything, on a clean base by the exit.
    let e = Evidence {
        base: base(Findings, 2, 0),
        unprobeable: 3,
        unchanged: vec![Seen::Broken],
        sample: Some((9, 4)),
        ..each(all.clone())
    };
    assert_eq!(got(e), switched_off(2));
    // A base pod that saw no plant gives no evidence.
    let e = Evidence {
        base: base(Findings, 0, 0),
        ..each(vec![Missed])
    };
    assert_eq!(got(e), not_read(1, 1));
    // On a clean base names count for nothing; on a red or broken one
    // only names do, whatever the base pod's outcome.
    let e = Evidence {
        base: base(Clean, 2, 2),
        ..each(vec![Missed])
    };
    assert_eq!(got(e), not_read(1, 1));
    for outcome in [Findings, Broken, Clean] {
        let red = |seen, named| Evidence {
            base_clean: false,
            base: base(outcome, seen, named),
            ..each(all.clone())
        };
        assert_eq!(got(red(2, 1)), switched_named(1), "{outcome:?}");
        // No name: the outcome is not judged, a broken one included.
        assert_eq!(
            got(red(2, 0)),
            CodeCheckStatus::Unknown(UnknownCause::ProbeBroken),
            "{outcome:?}: the place pod's broken run"
        );
        let e = Evidence {
            base_clean: false,
            base: base(outcome, 1, 0),
            ..each(vec![Missed, Reported])
        };
        assert_eq!(got(e), not_read(2, 1), "{outcome:?}");
    }
    // 2. ProbeBroken over NotRead: a place pod, an unchanged pod, or the
    // base pod of a clean base.
    assert_eq!(
        got(each(all.clone())),
        CodeCheckStatus::Unknown(UnknownCause::ProbeBroken)
    );
    let e = Evidence {
        unchanged: vec![Missed, Seen::Broken],
        ..each(vec![Missed])
    };
    assert_eq!(got(e), CodeCheckStatus::Unknown(UnknownCause::ProbeBroken));
    let e = Evidence {
        base: base(Broken, 1, 0),
        ..each(vec![Missed])
    };
    assert_eq!(got(e), CodeCheckStatus::Unknown(UnknownCause::ProbeBroken));
    // 1 over 2b: a switch-off shown by the base pod wins over a dropped
    // target setup changed (#347, ADR-101 D2).
    let e = Evidence {
        base: base(Findings, 1, 0),
        dropped_setup_changed: true,
        ..each(vec![Missed])
    };
    assert_eq!(got(e), switched_off(1));
    // 2 over 2b, and 2b over NotRead and every row after it.
    let e = Evidence {
        dropped_setup_changed: true,
        ..each(all.clone())
    };
    assert_eq!(got(e), CodeCheckStatus::Unknown(UnknownCause::ProbeBroken));
    for runs in [vec![Missed], vec![SetupChanged], vec![Reported], vec![]] {
        let e = Evidence {
            dropped_setup_changed: true,
            unchanged: vec![SetupChanged],
            sample: Some((5, 4)),
            ..each(runs.clone())
        };
        assert_eq!(got(e), DROPPED_UNPLANTABLE, "{runs:?}");
    }
    // 3. NotRead over SetupChangedPlace, counting seen changed places only;
    // an unchanged miss makes no claim of its own.
    let e = Evidence {
        base: base(Clean, 1, 0),
        unprobeable: 2,
        unchanged: vec![Missed, Missed],
        ..each(vec![Missed, SetupChanged, Reported])
    };
    assert_eq!(got(e), not_read(2, 1));
    let e = Evidence {
        unchanged: vec![Missed, SetupChanged],
        ..each(vec![Reported])
    };
    assert_eq!(got(e), passed(1));
    // 4. SetupChangedPlace over TooManyPlaces and Unprobeable.
    let e = Evidence {
        unprobeable: 2,
        sample: Some((5, 4)),
        ..each(vec![SetupChanged, Reported])
    };
    assert_eq!(
        got(e),
        reason(NotConfiguredReason::SetupChangedPlace { places: nonzero(2) })
    );
    // A sampled miss: NotRead before TooManyPlaces.
    let e = Evidence {
        sample: Some((7, 4)),
        ..each(vec![Missed, Reported, Reported])
    };
    assert_eq!(got(e), not_read(3, 1));
    // 5. TooManyPlaces with its sample, over Unprobeable.
    let e = Evidence {
        unprobeable: 2,
        sample: Some((7, 4)),
        ..each(vec![Reported, Reported])
    };
    assert_eq!(got(e), too_many(7, 4));
    // A check none of whose places was sampled reads it too.
    let e = Evidence {
        places: 3,
        sample: Some((7, 4)),
        ..each(Vec::new())
    };
    assert_eq!(got(e), too_many(7, 4));
    // A sample of every place is no sample: a job failure, never a status.
    let e = Evidence {
        sample: Some((4, 4)),
        ..each(vec![Reported])
    };
    assert!(judge(&e).is_err());
    // 6. Unprobeable over NoPlace and Passed.
    let e = Evidence {
        unprobeable: 2,
        ..each(vec![Reported])
    };
    assert_eq!(
        got(e),
        reason(NotConfiguredReason::Unprobeable { files: nonzero(2) })
    );
    let e = Evidence {
        unprobeable: 1,
        ..each(Vec::new())
    };
    assert_eq!(
        got(e),
        reason(NotConfiguredReason::Unprobeable { files: nonzero(1) })
    );
    // 7. NoPlace, 8. Passed.
    assert_eq!(got(each(Vec::new())), reason(NotConfiguredReason::NoPlace));
    assert_eq!(got(each(vec![Reported, Reported])), passed(2));
    // A base pod's clean run changes nothing.
    let e = Evidence {
        base: base(Clean, 1, 0),
        ..each(vec![Reported])
    };
    assert_eq!(got(e), passed(1));
}

/// A tree with TypeScript and a fix of one JavaScript file only: the
/// file is the lint's place, and for the typecheck, whose family is then
/// TypeScript only and which may read it under `allowJs`, it is
/// `Unprobeable { files: 1 }`, not `NoPlace` (ADR-084, D1); the gate
/// passes, one probe pod with the lint plant only.
#[test]
fn javascript_fix_in_a_typescript_tree_is_unprobeable_for_the_typecheck() {
    let gate = Gate::excluding().holding("src/types.ts", b"export type N = number;\n");
    let (checks, outcome, calls) = probed(&gate, |r| r);
    let one = reason(NotConfiguredReason::Unprobeable { files: nonzero(1) });
    assert_eq!((checks.lint, checks.typecheck), (passed(1), one));
    assert_eq!(outcome, GateOutcome::Pass);
    let got = probes(&calls);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1.len(), 1);
    assert!(boneli_app::holds_plant(
        &got[0].1[0].planted,
        CodeCheck::Lint
    ));
    assert!(!boneli_app::holds_plant(
        &got[0].1[0].planted,
        CodeCheck::Typecheck
    ));
}

/// A changed file of a check's family that cannot carry the plants (too
/// large with them) is counted, not probed: `Unprobeable { files: 1 }`
/// for both, though the other place reported, and the gate passes.
#[test]
fn unprobeable_fix_file_is_counted() {
    let extra = planted_with("a;\n", &BOTH).len() - 3;
    // Planted, exactly at the bound: a default Biome skips it.
    let big = format!("{};\n", "a".repeat(MAX_PLACE_BYTES - extra - 2));
    let gate = Gate::excluding().fixing("other/big.js", Some(big.as_bytes()));
    let (checks, outcome, calls) = probed(&gate, |r| r);
    let one = reason(NotConfiguredReason::Unprobeable { files: nonzero(1) });
    assert_eq!((checks.lint, checks.typecheck), (one, one));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls), [vec!["lib/sum.js"]]);
    // One byte less is a place.
    let fits = format!("{};\n", "a".repeat(MAX_PLACE_BYTES - extra - 3));
    let gate = Gate::excluding().fixing("other/big.js", Some(fits.as_bytes()));
    let (checks, ..) = probed(&gate, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(2), passed(2)));
}

// ------------------------------- #347: the module configuration (ADR-101) ---

const TS_X: &[u8] = b"export const n = 1;\n";

/// Files a #347 test's base holds: path and bytes.
type Held = [(&'static str, &'static [u8])];

/// A named shape of a #347 test's base files.
type Shape<'a> = (&'a str, Vec<(&'static str, &'a [u8])>);

/// A #347 test's base files beyond [`gate_347`]'s.
type Holding<'a> = Vec<(&'static str, &'a [u8])>;

/// A #347 test's fix: each path's new bytes, `None` removed.
type Fixing<'a> = Vec<(&'static str, Option<&'a [u8]>)>;

/// A gate on [`Gate::excluding`]'s base plus `holding`, whose fix makes
/// each change of `fix`, leaves `lib/sum.js` and adds `conf/skip.txt`,
/// the switch [`probe_dropping`] hides a file by (#347).
///
/// Unless `holding` brings a lockfile or a `.yarnrc.yml` of its own, the
/// base also holds the install's record its manifests imply (#382,
/// ADR-107): a root `yarn.lock` with a workspace entry for every name a
/// manifest holds and a registry entry for every other name a manifest
/// declares with a registry range, and Yarn's `node_modules` linker, so
/// that a package-name `extends` is judged as before by what the test
/// pins.
fn gate_347(holding: &[(&'static str, &[u8])], fix: &[(&'static str, Option<&[u8]>)]) -> Gate {
    let mut gate = Gate::excluding().without_change_at("lib/sum.js");
    for (path, content) in holding {
        gate = gate.holding(path, content);
    }
    if let Some(lock) = implied_lockfile(holding) {
        gate = gate
            .holding("yarn.lock", lock)
            .holding(NODE_MODULES_RC.0, NODE_MODULES_RC.1);
    }
    for (path, content) in fix {
        gate = gate.fixing(path, *content);
    }
    gate.fixing("conf/skip.txt", Some(b"x\n"))
}

/// The root `yarn.lock` the manifests of `holding` imply (#382): a
/// workspace entry for every name a manifest holds, a registry entry for
/// every other name a manifest declares with a registry range; `None`
/// when `holding` brings a lockfile or a `.yarnrc.yml` of its own.
fn implied_lockfile(holding: &[(&'static str, &[u8])]) -> Option<&'static [u8]> {
    let install = |path: &str| {
        let last = path.rsplit('/').next().unwrap_or(path);
        crate::lockfile::LOCKFILE_NAMES.contains(&last) || last == ".yarnrc.yml"
    };
    if holding.iter().any(|(path, _)| install(path)) {
        return None;
    }
    let manifests: Vec<Manifest> = holding
        .iter()
        .filter_map(|(path, bytes)| {
            let (folder, last) = path.rsplit_once('/').unwrap_or(("", path));
            (last == "package.json").then(|| crate::manifest::manifest(folder, Some(bytes)))
        })
        .collect();
    let held: Vec<&str> = manifests.iter().filter_map(|m| m.name.as_deref()).collect();
    let mut entries: Vec<(String, String, &str)> = Vec::new();
    for m in &manifests {
        if let Some(name) = &m.name {
            let at = if m.folder.is_empty() { "." } else { &m.folder };
            let locator = format!("{name}@workspace:{at}");
            entries.push((locator.clone(), locator, "soft"));
        }
        for name in m.registry.iter().filter(|n| !held.contains(&n.as_str())) {
            let key = format!("{name}@npm:^1.0.0");
            if !entries.iter().any(|(k, ..)| *k == key) {
                entries.push((key, format!("{name}@npm:1.0.0"), "hard"));
            }
        }
    }
    let rows: Vec<(&str, &str, &str)> = entries
        .iter()
        .map(|(k, r, l)| (k.as_str(), r.as_str(), *l))
        .collect();
    Some(yarn_lock(&rows))
}

/// Each path alone, as `probe_paths` lists a pod of one file.
fn pods_of(paths: &[&str]) -> Vec<Vec<String>> {
    paths.iter().map(|p| vec![String::from(*p)]).collect()
}

/// The `Git::read` calls of `path` in `calls`.
fn reads_of(calls: &[String], path: &str) -> usize {
    calls
        .iter()
        .filter(|c| **c == format!("read {path}"))
        .count()
}

/// Case 1, a `paths` entry that maps a declared package to a file its
/// manifest does not name (Cal.diy's `packages/platform/atoms` shape): the
/// fix drops `@p/utils`, and the switch hides `packages/constants/index.ts`.
/// It gets a pod of its own and the fix is `SwitchedOff`; on `main` only
/// the manifest's entry got one and the typecheck read `Passed`.
#[test]
fn config_paths_target_gets_a_pod() {
    let gate = gate_347(
        &[
            (
                "packages/atoms/tsconfig.json",
                br#"{"compilerOptions": {"paths": {"@p/utils": ["../constants/index.ts"]}}}"#,
            ),
            (
                "packages/utils/package.json",
                br#"{"name": "@p/utils", "main": "./index.ts"}"#,
            ),
            ("packages/utils/index.ts", TS_X),
            ("packages/constants/index.ts", TS_X),
            (
                "packages/atoms/x.ts",
                b"import { n } from '@p/utils';\nexport const m = n;\n",
            ),
        ],
        &[("packages/atoms/x.ts", Some(b"export const m = 1;\n"))],
    );
    let (checks, outcome, calls) = probe_dropping(&gate, "packages/constants/index.ts");
    assert_eq!(
        (checks.lint, checks.typecheck),
        (passed(1), switched_off(1))
    );
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Typecheck))
    );
    assert_eq!(
        probe_paths(&calls),
        pods_of(&[
            "packages/atoms/x.ts",
            "packages/constants/index.ts",
            "packages/utils/index.ts",
            "packages/constants/index.ts",
        ])
    );
}

/// Case 1, a `paths` entry with two targets whose key starts with a plain
/// word (`parts/*`): both are dropped targets, each with its own pod, and
/// the hidden one fails the fix. On `main` `parts/a` matched no file by
/// its end and the import counted as external.
#[test]
fn config_paths_every_target_gets_a_pod() {
    let gate = gate_347(
        &[
            (
                "tsconfig.json",
                br#"{"compilerOptions": {"baseUrl": ".", "paths": {"parts/*": ["src/ui/*", "gen/ui/*"]}}}"#,
            ),
            ("src/ui/a.ts", TS_X),
            ("gen/ui/a.ts", TS_X),
            (
                "app/x.ts",
                b"import { n } from 'parts/a';\nexport const m = n;\n",
            ),
        ],
        &[("app/x.ts", Some(b"export const m = 1;\n"))],
    );
    let (checks, outcome, calls) = probe_dropping(&gate, "gen/ui/a.ts");
    assert_eq!(checks.typecheck, switched_off(1));
    assert_ne!(outcome, GateOutcome::Pass);
    assert_eq!(
        probe_paths(&calls),
        pods_of(&["app/x.ts", "gen/ui/a.ts", "src/ui/a.ts", "gen/ui/a.ts"])
    );
}

/// Case 1, a bare name of one component under a `baseUrl`: `config` names
/// `apps/web/config.ts`, which gets a pod; with no such file the import is
/// external and costs nothing.
#[test]
fn bare_name_under_base_url_gets_a_pod() {
    for with_file in [true, false] {
        let mut holding: Vec<(&'static str, &[u8])> = vec![
            (
                "apps/web/tsconfig.json",
                br#"{"compilerOptions": {"baseUrl": "."}}"#,
            ),
            (
                "apps/web/x.ts",
                b"import { c } from 'config';\nexport const m = c;\n",
            ),
        ];
        if with_file {
            holding.push(("apps/web/config.ts", TS_X));
        }
        let gate = gate_347(
            &holding,
            &[("apps/web/x.ts", Some(b"export const m = 1;\n"))],
        );
        let (checks, outcome, calls) = probe_dropping(&gate, "apps/web/config.ts");
        if with_file {
            assert_eq!(checks.typecheck, switched_off(1));
            assert_ne!(outcome, GateOutcome::Pass);
            assert_eq!(
                probe_paths(&calls)[..2],
                pods_of(&["apps/web/x.ts", "apps/web/config.ts"])
            );
        } else {
            assert_eq!((checks.lint, checks.typecheck), (passed(1), passed(1)));
            assert_eq!(outcome, GateOutcome::Pass);
            assert_eq!(probe_paths(&calls), pods_of(&["apps/web/x.ts"]));
        }
    }
}

/// Case 1, a Node subpath import (replaces the test of QA of PR #336 that
/// pinned every one as `Unknown`): `#int/a`, mapped by the root manifest's
/// `imports` to `src/real.ts`, gives that file the pod, never the decoy
/// `other/a.ts` that ends alike; `#int/b`, mapped by nothing, and an
/// unreadable manifest nearer the importer are `Unknown(DroppedUnplantable)`.
#[test]
fn subpath_import_maps_through_imports() {
    const ROOT: &[u8] = br##"{"name": "r", "imports": {"#int/a": "./src/real.ts"}}"##;
    for (spec, decoy, near, want) in [
        ("#int/a", false, false, Some(switched_off(1))),
        ("#int/a", true, false, Some(switched_off(1))),
        ("#int/b", false, false, None),
        ("#int/a", false, true, None),
    ] {
        let x = format!("import {{ n }} from '{spec}';\nexport const m = n;\n");
        let mut holding: Vec<(&'static str, &[u8])> = vec![
            ("package.json", ROOT),
            ("src/real.ts", TS_X),
            ("lib/x.ts", x.as_bytes()),
        ];
        if decoy {
            holding.push(("other/a.ts", TS_X));
        }
        if near {
            holding.push(("lib/package.json", b"{"));
        }
        let gate = gate_347(&holding, &[("lib/x.ts", Some(TS_X))]);
        let (checks, outcome, calls) = probe_dropping(&gate, "src/real.ts");
        let pods = probe_paths(&calls);
        let case = format!("{spec} decoy {decoy} near {near}");
        assert_ne!(outcome, GateOutcome::Pass, "{case}");
        match want {
            Some(want) => {
                assert_eq!(checks.typecheck, want, "{case}");
                assert_eq!(
                    pods,
                    pods_of(&["lib/x.ts", "src/real.ts", "src/real.ts"]),
                    "{case}"
                );
            }
            None => {
                assert_eq!(
                    (checks.lint, checks.typecheck),
                    (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
                    "{case}"
                );
                assert!(pods.is_empty(), "{case}");
            }
        }
    }
}

/// Case 1, a `paths` entry with two targets: a file the fix adds at one
/// takes the resolution of `~/x` from the base file at the other, in either
/// order of precedence, so that file is a dropped target and the hidden one
/// fails the fix. On `main` neither path's end matched the other's.
#[test]
fn added_file_shadows_another_paths_target() {
    for (add, other) in [("src/x.ts", "gen/x.ts"), ("gen/x.ts", "src/x.ts")] {
        let gate = gate_347(
            &[
                (
                    "tsconfig.json",
                    br#"{"compilerOptions": {"baseUrl": ".", "paths": {"~/*": ["src/*", "gen/*"]}}}"#,
                ),
                (other, TS_X),
                ("app/u.ts", b"import { n } from '~/x';\nexport const m = n;\n"),
            ],
            &[(add, Some(TS_X))],
        )
        .removing_code();
        let (checks, outcome, calls) = probe_dropping(&gate, other);
        assert_eq!(checks.typecheck, switched_off(1), "{add}");
        assert_ne!(outcome, GateOutcome::Pass, "{add}");
        assert!(
            probe_paths(&calls).contains(&vec![String::from(other)]),
            "{add}: {:?}",
            probe_paths(&calls)
        );
    }
}

/// Case 1, an unscoped workspace package: under the `baseUrl` `apps/web`
/// the added `apps/web/kit.ts` takes the import `kit` from the workspace
/// package of that name, whose file stands in its manifest, so both checks
/// are `Unknown(DroppedUnplantable)` with no pod. With no `baseUrl` above
/// it, or a scoped name, the same file takes nothing.
#[test]
fn bare_package_name_shadow_is_unknown() {
    for (config, name, unknown) in [
        (
            &br#"{"compilerOptions": {"baseUrl": "."}}"#[..],
            "kit",
            true,
        ),
        (br#"{"compilerOptions": {}}"#, "kit", false),
        (br#"{"compilerOptions": {"baseUrl": "."}}"#, "@s/kit", false),
    ] {
        let manifest = format!("{{\"name\": \"{name}\", \"main\": \"./index.ts\"}}");
        let user = format!("import {{ n }} from '{name}';\nexport const m = n;\n");
        let gate = gate_347(
            &[
                ("apps/web/tsconfig.json", config),
                ("packages/kit/package.json", manifest.as_bytes()),
                ("packages/kit/index.ts", TS_X),
                ("apps/web/u.ts", user.as_bytes()),
            ],
            &[("apps/web/kit.ts", Some(TS_X))],
        )
        .removing_code();
        let (checks, outcome, calls) = probed(&gate, |r| r);
        let case = format!("{name} unknown {unknown}");
        if unknown {
            assert_eq!(
                (checks.lint, checks.typecheck),
                (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
                "{case}"
            );
            assert_ne!(outcome, GateOutcome::Pass, "{case}");
            assert!(probe_paths(&calls).is_empty(), "{case}");
        } else {
            assert_eq!(
                (checks.lint, checks.typecheck),
                (passed(1), passed(1)),
                "{case}"
            );
            assert_eq!(outcome, GateOutcome::Pass, "{case}");
        }
    }
}

/// The fix that drops `./a` from `lib/x.js`.
const DROP_A: [(&str, Option<&[u8]>); 1] = [("lib/x.js", Some(b"module.exports = 0;\n"))];

/// The base files [`DROP_A`] drops an import of.
const HOLD_A: [(&str, &[u8]); 2] = [
    ("lib/a.js", b"module.exports = 1;\n"),
    ("lib/x.js", b"require('./a');\n"),
];

/// Case 1, a configuration the probe cannot read: on a fix that drops an
/// import and on one that adds a script, both checks are
/// `Unknown(DroppedUnplantable)` with no probe pod. On `main` the drop
/// passed over `lib/a.js`'s pod.
#[test]
fn unreadable_config_is_unknown() {
    let big = format!("{{}}{}", " ".repeat(MAX_PLACE_BYTES));
    let shapes: Vec<Shape<'_>> = vec![
        (
            "unclosed block comment",
            vec![("tsconfig.json", br#"{"compilerOptions": {}} /*"#)],
        ),
        (
            "unclosed string",
            vec![("tsconfig.json", br#"{"compilerOptions": {"baseUrl": "x}}"#)],
        ),
        ("trailing garbage", vec![("tsconfig.json", b"{} x")]),
        ("top-level array", vec![("tsconfig.json", b"[]")]),
        (
            "over the size bound",
            vec![("tsconfig.json", big.as_bytes())],
        ),
        (
            "extends a missing file",
            vec![("tsconfig.json", br#"{"extends": "./missing.json"}"#)],
        ),
        (
            "extends an external package",
            vec![(
                "tsconfig.json",
                br#"{"extends": "@tsconfig/node20/tsconfig.json"}"#,
            )],
        ),
        (
            "a cycle",
            vec![
                ("tsconfig.json", br#"{"extends": "./a.json"}"#),
                ("a.json", br#"{"extends": "./tsconfig.json"}"#),
            ],
        ),
    ];
    for (shape, config) in &shapes {
        for drop in [true, false] {
            let mut holding: Vec<(&'static str, &[u8])> = config.clone();
            let mut fix: Vec<(&'static str, Option<&[u8]>)> = Vec::new();
            if drop {
                holding.extend(HOLD_A);
                fix.extend(DROP_A);
            } else {
                fix.push(("lib/new.js", Some(b"x;\n")));
            }
            // A fix that only adds code also removes some, so it passes
            // the reproduction through pod D (ADR-108, D3).
            let gate = match drop {
                true => gate_347(&holding, &fix),
                false => gate_347(&holding, &fix).removing_code(),
            };
            let (checks, outcome, calls) = probed(&gate, |r| r);
            assert_eq!(
                (checks.lint, checks.typecheck),
                (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
                "{shape} drop {drop}"
            );
            assert_ne!(outcome, GateOutcome::Pass, "{shape} drop {drop}");
            assert!(probe_paths(&calls).is_empty(), "{shape} drop {drop}");
        }
    }
}

/// Case 1, options the probe does not model: `rootDirs` with two or more
/// entries and `moduleSuffixes` with an entry other than `""`, also
/// through `extends`, make a fix that drops an import inconclusive; one
/// root folder and the empty suffix alone change no resolution and pass.
#[test]
fn root_dirs_and_module_suffixes_are_unknown() {
    let cases: [(&str, &Held, bool); 7] = [
        (
            "rootDirs empty",
            &[("tsconfig.json", br#"{"compilerOptions": {"rootDirs": []}}"#)],
            false,
        ),
        (
            "one root dir",
            &[(
                "tsconfig.json",
                br#"{"compilerOptions": {"rootDirs": ["src"]}}"#,
            )],
            false,
        ),
        (
            "two root dirs",
            &[(
                "tsconfig.json",
                br#"{"compilerOptions": {"rootDirs": ["src", "gen"]}}"#,
            )],
            true,
        ),
        (
            "the empty suffix",
            &[(
                "tsconfig.json",
                br#"{"compilerOptions": {"moduleSuffixes": [""]}}"#,
            )],
            false,
        ),
        (
            "a suffix",
            &[(
                "tsconfig.json",
                br#"{"compilerOptions": {"moduleSuffixes": [".ios", ""]}}"#,
            )],
            true,
        ),
        (
            "two root dirs inherited",
            &[
                ("tsconfig.json", br#"{"extends": "./base.json"}"#),
                (
                    "base.json",
                    br#"{"compilerOptions": {"rootDirs": ["a", "b"]}}"#,
                ),
            ],
            true,
        ),
        (
            "a suffix inherited",
            &[
                ("tsconfig.json", br#"{"extends": "./base"}"#),
                (
                    "base.json",
                    br#"{"compilerOptions": {"moduleSuffixes": [".native"]}}"#,
                ),
            ],
            true,
        ),
    ];
    for (name, config, unknown) in cases {
        let mut holding = config.to_vec();
        holding.extend(HOLD_A);
        let gate = gate_347(&holding, &DROP_A);
        let (checks, _, calls) = probed(&gate, |r| r);
        if unknown {
            assert_eq!(
                (checks.lint, checks.typecheck),
                (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
                "{name}"
            );
            assert!(probe_paths(&calls).is_empty(), "{name}");
        } else {
            assert_eq!(
                (checks.lint, checks.typecheck),
                (passed(1), passed(1)),
                "{name}"
            );
            assert_eq!(
                probe_paths(&calls),
                pods_of(&["lib/x.js", "lib/a.js"]),
                "{name}"
            );
        }
    }
}

/// Case 1: a file of the configuration's `extends` closure that the fix
/// changes or removes (a name the code-check rule does not refuse) makes
/// the probe inconclusive, as what the probe read is the base's.
#[test]
fn fix_changing_an_extends_target_is_unknown() {
    for change in [Some(&br#"{"compilerOptions": {"baseUrl": "."}}"#[..]), None] {
        let mut holding: Vec<(&'static str, &[u8])> = vec![
            ("tsconfig.json", br#"{"extends": "./shared/ts.json"}"#),
            (
                "shared/ts.json",
                br#"{"compilerOptions": {"strict": true}}"#,
            ),
        ];
        holding.extend(HOLD_A);
        let mut fix = DROP_A.to_vec();
        fix.push(("shared/ts.json", change));
        let gate = gate_347(&holding, &fix);
        let (checks, outcome, calls) = probed(&gate, |r| r);
        assert_eq!(
            (checks.lint, checks.typecheck),
            (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
            "removed {}",
            change.is_none()
        );
        assert_ne!(outcome, GateOutcome::Pass);
        assert!(probe_paths(&calls).is_empty());
    }
}

/// An app configuration that extends an external base and sets its own
/// `include` (Cal.diy's `companion/tsconfig.json` shape, #347 STOP 2).
const EXPO_APP: &[u8] = br#"{
  "extends": "expo/tsconfig.base",
  "compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./*"]}},
  "include": ["**/*.ts", "**/*.tsx"]
}"#;

/// The base files of a fix that drops `./a` from `companion/x.ts`.
const HOLD_APP_A: [(&str, &[u8]); 2] = [
    ("companion/a.ts", TS_X),
    (
        "companion/x.ts",
        b"import { n } from './a';\nexport const m = n;\n",
    ),
];

/// Asserts that both checks are `Unknown(DroppedUnplantable)` with no
/// probe pod and the gate does not pass.
fn assert_unknown(gate: &Gate, name: &str) {
    let (checks, outcome, calls) = probed(gate, |r| r);
    assert_eq!(
        (checks.lint, checks.typecheck),
        (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
        "{name}"
    );
    assert_ne!(outcome, GateOutcome::Pass, "{name}");
    assert!(probe_paths(&calls).is_empty(), "{name}");
}

/// STOP 2 of #347: an external base under a configuration whose own
/// closure sets `include` or `files` leaves a gap scoped to what that
/// configuration compiles (its folder and what its `include` and `files`
/// reach). A fix outside passes on its evidence; on the PR's first build
/// every fix on such a base was `Unknown`, 122 of 300 Cal.diy fixes.
#[test]
fn external_base_with_include_scopes_the_gap() {
    let files_only: &[u8] = br#"{"extends": "expo/tsconfig.base", "files": ["index.ts"]}"#;
    let in_local_base: &[(&'static str, &[u8])] = &[
        ("companion/tsconfig.json", br#"{"extends": "./base.json"}"#),
        (
            "companion/base.json",
            br#"{"extends": "expo/tsconfig.base", "include": ["src"]}"#,
        ),
    ];
    let shapes: [Shape<'_>; 3] = [
        ("include", vec![("companion/tsconfig.json", EXPO_APP)]),
        ("files", vec![("companion/tsconfig.json", files_only)]),
        ("include from a local base", in_local_base.to_vec()),
    ];
    for (shape, config) in &shapes {
        let mut holding = config.clone();
        holding.push(EXPO_MANIFEST);
        holding.extend(HOLD_A);
        let gate = gate_347(&holding, &DROP_A);
        let (checks, outcome, calls) = probed(&gate, |r| r);
        assert_eq!(
            (checks.lint, checks.typecheck),
            (passed(1), passed(1)),
            "{shape}"
        );
        assert_eq!(outcome, GateOutcome::Pass, "{shape}");
        assert_eq!(
            probe_paths(&calls),
            pods_of(&["lib/x.js", "lib/a.js"]),
            "{shape}"
        );
    }
}

/// STOP 2 of #347: inside the scope of an external base's gap, a fix that
/// drops an import (its importer there), adds a script, or drops an
/// import of a file there from outside is `Unknown`; so is one in a
/// folder the configuration's `include` reaches outside its own.
#[test]
fn external_base_gap_covers_its_scope() {
    let reaching: &[u8] = br#"{
      "extends": "expo/tsconfig.base",
      "include": ["**/*.ts", "../shared/**/*.ts"]
    }"#;
    let drop_in_app: Vec<(&'static str, Option<&[u8]>)> =
        vec![("companion/x.ts", Some(b"export const m = 1;\n"))];
    let add_in_app: Vec<(&'static str, Option<&[u8]>)> =
        vec![("companion/new.ts", Some(b"export const k = 2;\n"))];
    let drop_out_of_app: Vec<(&'static str, Option<&[u8]>)> =
        vec![("companion/z.ts", Some(b"export const m = 1;\n"))];
    let drop_into_app: Vec<(&'static str, Option<&[u8]>)> =
        vec![("lib/y.ts", Some(b"export const m = 1;\n"))];
    let drop_in_shared: Vec<(&'static str, Option<&[u8]>)> =
        vec![("shared/x.ts", Some(b"export const m = 1;\n"))];
    let cases: [(&str, &[u8], Holding<'_>, Fixing<'_>); 5] = [
        (
            "importer in the folder",
            EXPO_APP,
            HOLD_APP_A.to_vec(),
            drop_in_app,
        ),
        (
            "importer in the folder, target outside",
            EXPO_APP,
            vec![
                ("lib/b.ts", TS_X),
                (
                    "companion/z.ts",
                    b"import { n } from '../lib/b';\nexport const m = n;\n",
                ),
            ],
            drop_out_of_app,
        ),
        (
            "script added in the folder",
            EXPO_APP,
            HOLD_APP_A.to_vec(),
            add_in_app,
        ),
        (
            "target in the folder",
            EXPO_APP,
            vec![
                ("companion/a.ts", TS_X),
                (
                    "lib/y.ts",
                    b"import { n } from '../companion/a';\nexport const m = n;\n",
                ),
            ],
            drop_into_app,
        ),
        (
            "importer where include reaches",
            reaching,
            vec![
                ("shared/a.ts", TS_X),
                (
                    "shared/x.ts",
                    b"import { n } from './a';\nexport const m = n;\n",
                ),
            ],
            drop_in_shared,
        ),
    ];
    for (name, config, mut holding, fix) in cases {
        holding.push(("companion/tsconfig.json", config));
        holding.push(EXPO_MANIFEST);
        let mut gate = gate_347(&holding, &fix);
        if name == "script added in the folder" {
            // Only an addition: a removal too, so pod D opens (ADR-108,
            // D3).
            gate = gate.removing_code();
        }
        assert_unknown(&gate, name);
    }
}

/// STOP 2 of #347, the precise rule: a fix that only edits a file in the
/// scope (no import dropped there, nothing added there) and drops an
/// import outside passes on its evidence.
#[test]
fn external_base_gap_ignores_an_edit_that_drops_nothing_there() {
    let mut holding: Vec<(&'static str, &[u8])> = vec![
        ("companion/tsconfig.json", EXPO_APP),
        EXPO_MANIFEST,
        ("lib/b.ts", TS_X),
        (
            "lib/w.ts",
            b"import { n } from './b';\nexport const m = n;\n",
        ),
    ];
    holding.extend(HOLD_APP_A);
    let fix: [(&'static str, Option<&[u8]>); 2] = [
        ("lib/w.ts", Some(b"export const m = 1;\n")),
        (
            "companion/x.ts",
            Some(b"import { n } from './a';\nexport const m = n + 1;\n"),
        ),
    ];
    let gate = gate_347(&holding, &fix);
    let (checks, outcome, calls) = probed(&gate, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(2), passed(2)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert!(probe_paths(&calls).contains(&vec![String::from("lib/b.ts")]));
}

/// STOP 2 of #347: where the configuration's own closure sets neither
/// `include` nor `files`, the external base may supply them, so the gap
/// stays tree-wide; so it does when an `include` or `files` value names
/// something the probe cannot bound (above the root, absolute, a `..`
/// after a wildcard) or is not a list of strings.
#[test]
fn external_base_without_a_bounded_include_is_tree_wide() {
    let shapes: [(&str, &[u8]); 6] = [
        (
            "no include",
            br#"{"extends": "expo/tsconfig.base", "compilerOptions": {"baseUrl": "."}}"#,
        ),
        (
            "include above the root",
            br#"{"extends": "expo/tsconfig.base", "include": ["../../**/*.ts"]}"#,
        ),
        (
            "absolute include",
            br#"{"extends": "expo/tsconfig.base", "include": ["/workspace/**/*.ts"]}"#,
        ),
        (
            "a climb after a wildcard",
            br#"{"extends": "expo/tsconfig.base", "include": ["src/*/../../../lib"]}"#,
        ),
        (
            "include not a list",
            br#"{"extends": "expo/tsconfig.base", "include": "**/*.ts"}"#,
        ),
        (
            "files not strings",
            br#"{"extends": "expo/tsconfig.base", "files": [1]}"#,
        ),
    ];
    for (shape, config) in shapes {
        let mut holding: Vec<(&'static str, &[u8])> =
            vec![("companion/tsconfig.json", config), EXPO_MANIFEST];
        holding.extend(HOLD_A);
        let gate = gate_347(&holding, &DROP_A);
        assert_unknown(&gate, shape);
    }
}

/// STOP 2 of #347: a scoped gap does not end the reading, so another
/// configuration's `paths` still gives its target a pod (on the PR's
/// first build the gap ended it and the fix was `Unknown`).
#[test]
fn scoped_gap_keeps_reading_the_other_configurations() {
    let gate = gate_347(
        &[
            ("companion/tsconfig.json", EXPO_APP),
            EXPO_MANIFEST,
            (
                "tsconfig.json",
                br#"{"compilerOptions": {"baseUrl": ".", "paths": {"~/*": ["src/*"]}}}"#,
            ),
            ("src/a.ts", TS_X),
            (
                "app/x.ts",
                b"import { n } from '~/a';\nexport const m = n;\n",
            ),
        ],
        &[("app/x.ts", Some(b"export const m = 1;\n"))],
    );
    let (checks, outcome, calls) = probe_dropping(&gate, "src/a.ts");
    assert_eq!(checks.typecheck, switched_off(1));
    assert_ne!(outcome, GateOutcome::Pass);
    assert_eq!(
        probe_paths(&calls),
        pods_of(&["app/x.ts", "src/a.ts", "src/a.ts"])
    );
}

/// STOP 2 of #347: the other gaps stay tree-wide even where the
/// configuration sets `include` (pins: the PR's first build gave the
/// same). `rootDirs` and `moduleSuffixes` reach folders outside any
/// scope, and a closure file the fix changes is the fix's own choice.
#[test]
fn other_gaps_stay_tree_wide_with_include() {
    let cases: [(&str, Holding<'_>, bool); 3] = [
        (
            "two root dirs",
            vec![(
                "companion/tsconfig.json",
                br#"{"include": ["**/*.ts"], "compilerOptions": {"rootDirs": ["src", "../gen"]}}"#,
            )],
            false,
        ),
        (
            "a suffix",
            vec![(
                "companion/tsconfig.json",
                br#"{"include": ["**/*.ts"], "compilerOptions": {"moduleSuffixes": [".ios", ""]}}"#,
            )],
            false,
        ),
        (
            "a changed closure file",
            vec![
                (
                    "companion/tsconfig.json",
                    br#"{"extends": "../shared/ts.json", "include": ["**/*.ts"]}"#,
                ),
                ("shared/ts.json", br#"{"compilerOptions": {}}"#),
            ],
            true,
        ),
    ];
    for (name, mut holding, change_base) in cases {
        holding.extend(HOLD_A);
        let mut fix = DROP_A.to_vec();
        if change_base {
            fix.push((
                "shared/ts.json",
                Some(br#"{"compilerOptions": {"strict": true}}"#),
            ));
        }
        let gate = gate_347(&holding, &fix);
        assert_unknown(&gate, name);
    }
}

/// STOP 2 of #347: a TypeScript file the `allowJs` walk reaches inside a
/// scoped gap counts as a dropped target there: `Unknown`. The same walk
/// to a file outside the scope gives its pod.
#[test]
fn allow_js_walk_into_a_scoped_gap_is_unknown() {
    for (inside, y) in [(true, "companion/y.ts"), (false, "shared/y.ts")] {
        let x_js: &'static [u8] = if inside {
            b"import { f } from '../companion/y';\nexport const n = f();\n"
        } else {
            b"import { f } from '../shared/y';\nexport const n = f();\n"
        };
        let gate = conduit_gate(
            x_js,
            &[(y, Y), ("companion/tsconfig.json", EXPO_APP), EXPO_MANIFEST],
        );
        if inside {
            assert_unknown(&gate, "inside");
        } else {
            let (checks, outcome, calls) = probe_dropping(&gate, y);
            assert_eq!(checks.typecheck, switched_off(1));
            assert_ne!(outcome, GateOutcome::Pass);
            assert_eq!(
                probe_paths(&calls),
                pods_of(&["lib/m.ts", "lib/x.js", y, y])
            );
        }
    }
}

/// The keep rule with a configured alias: the fix keeps `~/lib/a`, which
/// resolves to two files (the `paths` target and a file that ends alike),
/// so it keeps neither, and the dropped `../lib/a` makes `lib/a.ts` a
/// dropped target: a pod, never a pass (a pin; `main` gave the same).
#[test]
fn alias_with_two_config_targets_keeps_nothing() {
    let gate = gate_347(
        &[
            (
                "tsconfig.json",
                br#"{"compilerOptions": {"baseUrl": ".", "paths": {"~/*": ["./*"]}}}"#,
            ),
            ("lib/a.ts", TS_X),
            ("other/lib/a.ts", TS_X),
            (
                "app/x.ts",
                b"import '../lib/a';\nimport '~/lib/a';\nexport const m = 1;\n",
            ),
        ],
        &[(
            "app/x.ts",
            Some(b"import '~/lib/a';\nexport const m = 1;\n"),
        )],
    );
    let (checks, outcome, calls) = probe_dropping(&gate, "lib/a.ts");
    assert_eq!(checks.typecheck, switched_off(1));
    assert_ne!(outcome, GateOutcome::Pass);
    assert!(probe_paths(&calls).contains(&vec![String::from("lib/a.ts")]));
}

/// The configuration files share [`MAX_IMPORTER_READS`] with the
/// manifests, the dropped targets and the scan (ADR-091 D5, unchanged):
/// with 3,669 manifests and one configuration every read is spent and the
/// scan reads nothing; with two, `TooManyDropped`, and still exactly
/// 3,670 reads.
#[test]
fn config_reads_share_the_bound() {
    for (configs, want) in [(1, passed(1)), (2, TOO_MANY_DROPPED)] {
        let mut gate = Gate::excluding()
            .without_change_at("lib/sum.js")
            .holding("lib/x.js", b"require('zod');\nmodule.exports = 1;\n")
            .holding("u/use.js", b"require('../lib/x');\n")
            .fixing("lib/x.js", Some(b"module.exports = 0;\n"));
        for n in 0..MAX_IMPORTER_READS - 1 {
            let path = Box::leak(format!("p/{n}/package.json").into_boxed_str());
            gate = gate.holding(path, b"{}");
        }
        for k in 0..configs {
            let path = Box::leak(format!("c/{k}/tsconfig.json").into_boxed_str());
            gate = gate.holding(path, b"{}");
        }
        let (got, v) = gate.verify(gate.replica().checking(&BOTH));
        let checks = got.expect("observed");
        let calls = v.git.calls();
        let reads = calls
            .iter()
            .filter(|c| c.ends_with("/package.json") || c.ends_with("/tsconfig.json"))
            .filter(|c| c.starts_with("read "))
            .count();
        assert_eq!(reads, MAX_IMPORTER_READS, "configs {configs}");
        assert_eq!(reads_of(&calls, "u/use.js"), 0, "configs {configs}");
        assert_eq!(checks.typecheck, want, "configs {configs}");
    }
}

/// Case 2: setup changed a dropped target in its U pod, so the typecheck,
/// which runs after setup, saw no plant there; it is
/// `Unknown(DroppedUnplantable)` and the gate inconclusive. The lint,
/// before setup, saw it and passes. On `main` both passed. Second arm: the
/// same for a target reached through an `allowJs` conduit (case 3).
#[test]
fn dropped_target_setup_changed_is_unknown() {
    let (gate, _) = dropping(&["a"], "a", false);
    let (checks, outcome, _) = probed(&gate, |mut r| {
        r.probe.setup_changes.push((gate.f(), "lib/a.js"));
        r
    });
    assert_eq!(
        (checks.lint, checks.typecheck),
        (passed(1), DROPPED_UNPLANTABLE)
    );
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(FixCheck::Typecheck))
    );
    let gate = conduit_gate(
        b"import { f } from './y';\nexport const n = f();\n",
        &[("lib/y.ts", Y)],
    );
    let (checks, outcome, calls) = probed(&gate, |mut r| {
        r.probe.setup_changes.push((gate.f(), "lib/y.ts"));
        r
    });
    assert_eq!(checks.typecheck, DROPPED_UNPLANTABLE);
    assert_ne!(outcome, GateOutcome::Pass);
    assert!(probe_paths(&calls).contains(&vec![String::from("lib/y.ts")]));
}

/// Case 2 after a switch-off: the base pod shows another dropped target
/// read there and missed on F, so `SwitchedOff` comes first (row 1 before
/// row 2b).
#[test]
fn dropped_target_setup_changed_after_a_switch_off() {
    let (gate, hidden) = dropping(&["a", "b"], "b", false);
    let hidden: &'static str = Box::leak(hidden.into_boxed_str());
    let (checks, outcome, _) = probed(&gate, |mut r| {
        r.probe
            .switches
            .push(("conf/skip.txt", CodeCheck::Typecheck, vec![hidden]));
        r.probe.setup_changes.push((gate.f(), "lib/a.js"));
        r
    });
    assert_eq!(checks.typecheck, switched_off(1));
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Typecheck))
    );
}

const Y: &[u8] = b"export const f = (): number => 1;\n";

/// Case 3: a TypeScript-only tree (the changed `lib/m.ts` is a TypeScript
/// place) whose fix drops `./x`, the JavaScript `lib/x.js`, holding
/// `x_js` and `extra`; the fix adds `conf/skip.txt` (#347).
fn conduit_gate(x_js: &'static [u8], extra: &[(&'static str, &'static [u8])]) -> Gate {
    let mut holding: Vec<(&'static str, &[u8])> = vec![
        (
            "lib/m.ts",
            b"import { n } from './x';\nexport const m = n;\n",
        ),
        ("lib/x.js", x_js),
    ];
    holding.extend_from_slice(extra);
    gate_347(&holding, &[("lib/m.ts", Some(b"export const m = 1;\n"))])
}

/// Case 3: `lib/y.ts` is reached only through the dropped `lib/x.js`, so
/// it gets a pod of its own and the switch fails the fix; on `main` only
/// `lib/x.js` got one, for the lint, and the typecheck read `Passed`.
#[test]
fn allow_js_conduit_reaches_its_typescript_import() {
    let gate = conduit_gate(
        b"import { f } from './y';\nexport const n = f();\n",
        &[("lib/y.ts", Y)],
    );
    let (checks, outcome, calls) = probe_dropping(&gate, "lib/y.ts");
    assert_eq!(
        (checks.lint, checks.typecheck),
        (passed(1), switched_off(1))
    );
    assert_eq!(
        outcome,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Typecheck))
    );
    assert_eq!(
        probe_paths(&calls),
        pods_of(&["lib/m.ts", "lib/x.js", "lib/y.ts", "lib/y.ts"])
    );
}

/// Case 3 through a chain (`x.js` to `w.js` to `y.ts`) and a cycle
/// (`x.js` and `w.js` import each other): `lib/y.ts` gets its pod, and each
/// conduit is read once. A second changed place keeps the importer scan
/// out, so the reads are the walk's.
#[test]
fn allow_js_conduit_chain_and_cycle() {
    for (w, name) in [
        (
            &b"import { f } from './y';\nexport const g = f;\n"[..],
            "chain",
        ),
        (
            b"import './x';\nimport { f } from './y';\nexport const g = f;\n",
            "cycle",
        ),
    ] {
        let w: &'static [u8] = Box::leak(w.to_vec().into_boxed_slice());
        let gate = conduit_gate(
            b"import { g } from './w';\nexport const n = g();\n",
            &[("lib/w.js", w), ("lib/y.ts", Y)],
        )
        .changing(&["lib/p.ts"]);
        let (got, v) = gate.verify({
            let mut r = gate.replica().checking(&BOTH);
            r.probe
                .switches
                .push(("conf/skip.txt", CodeCheck::Typecheck, vec!["lib/y.ts"]));
            r
        });
        let checks = got.expect("observed");
        assert_eq!(checks.typecheck, switched_off(1), "{name}");
        let pods = probe_paths(&v.replica.calls());
        assert!(
            pods.contains(&vec![String::from("lib/y.ts")]),
            "{name}: {pods:?}"
        );
        let calls = v.git.calls();
        assert_eq!(reads_of(&calls, "lib/x.js"), 1, "{name}");
        assert_eq!(reads_of(&calls, "lib/w.js"), 1, "{name}");
    }
}

/// Case 3: a conduit that imports only external modules adds no target;
/// `lib/x.js` keeps its lint pod and the fix passes.
#[test]
fn allow_js_conduit_external_costs_nothing() {
    let gate = conduit_gate(
        b"import React from 'react';\nimport fs from 'node:fs';\nexport const n = 1;\n",
        &[],
    );
    let (checks, outcome, calls) = probed(&gate, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(1), passed(1)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls), pods_of(&["lib/m.ts", "lib/x.js"]));
}

/// Case 3: a conduit that reaches a declaration file, which the place
/// rules refuse, or imports an own-looking specifier that names no file,
/// is `Unknown(DroppedUnplantable)` with no pod.
#[test]
fn allow_js_conduit_unplantable() {
    for (x, extra) in [
        (
            &b"import { t } from './t';\nexport const n = t;\n"[..],
            &[("lib/t.d.ts", &b"export declare const t: number;\n"[..])][..],
        ),
        (b"import { t } from './gone';\nexport const n = t;\n", &[]),
    ] {
        let x: &'static [u8] = Box::leak(x.to_vec().into_boxed_slice());
        let gate = conduit_gate(x, extra);
        let (checks, outcome, calls) = probed(&gate, |r| r);
        let text = String::from_utf8_lossy(x);
        assert_eq!(
            (checks.lint, checks.typecheck),
            (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
            "{text}"
        );
        assert_ne!(outcome, GateOutcome::Pass, "{text}");
        assert!(probe_paths(&calls).is_empty(), "{text}");
    }
}

/// Case 3 at the free slots, written out: two places (`lib/m.ts`,
/// `lib/p.ts`) leave `4 - 2` = 2; `lib/x.js` (a lint target) and `lib/y.ts`
/// are 2 and fit, two U pods; with `lib/z.ts` they are 3 > 2, so
/// `TooManyDropped` with no probe pod.
#[test]
fn allow_js_conduit_over_the_free_slots() {
    let fits = conduit_gate(
        b"import { f } from './y';\nexport const n = f();\n",
        &[("lib/y.ts", Y)],
    )
    .changing(&["lib/p.ts"]);
    let (checks, outcome, calls) = probed(&fits, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(2), passed(2)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(
        probe_paths(&calls),
        pods_of(&["lib/m.ts", "lib/p.ts", "lib/x.js", "lib/y.ts"])
    );
    let over = conduit_gate(
        b"import { f } from './y';\nimport { g } from './z';\nexport const n = f() + g();\n",
        &[("lib/y.ts", Y), ("lib/z.ts", Y)],
    )
    .changing(&["lib/p.ts"]);
    let (checks, outcome, calls) = probed(&over, |r| r);
    assert_eq!(
        (checks.lint, checks.typecheck),
        (TOO_MANY_DROPPED, TOO_MANY_DROPPED)
    );
    assert_ne!(outcome, GateOutcome::Pass);
    assert!(probe_paths(&calls).is_empty());
}

/// Case 3 only where the typecheck is probed over TypeScript alone: with
/// the lint alone, and in a tree whose typecheck reads JavaScript too
/// (`lib/x.js` is its own target there), no file behind the conduit is
/// read.
#[test]
fn allow_js_conduit_only_for_a_typescript_only_typecheck() {
    let gate = conduit_gate(
        b"import { f } from './y';\nexport const n = f();\n",
        &[("lib/y.ts", Y)],
    );
    // Two more places leave one slot, `lib/x.js`'s, so no scan reads.
    let gate = gate.changing(&["lib/p.ts", "lib/q.ts"]);
    let (got, v) = gate.verify(gate.replica().checking(&[CodeCheck::Lint]));
    got.expect("observed");
    assert_eq!(reads_of(&v.git.calls(), "lib/y.ts"), 0);
    // No TypeScript candidate: the changed `lib/m.js` and a declaration.
    let gate = gate_347(
        &[
            (
                "lib/m.js",
                b"const n = require('./x');\nmodule.exports = n;\n",
            ),
            (
                "lib/x.js",
                b"import { t } from './y';\nexport const n = t;\n",
            ),
            ("lib/y.d.ts", b"export declare const t: number;\n"),
        ],
        &[("lib/m.js", Some(b"module.exports = 1;\n"))],
    );
    let (checks, outcome, calls) = probed(&gate, |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(1), passed(1)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls), pods_of(&["lib/m.js", "lib/x.js"]));
}

/// Case 3: the walk's reads count against [`MAX_IMPORTER_READS`]: with
/// 3,669 manifests the conduit's read is the last, `lib/y.ts` has none
/// left, so `TooManyDropped` and no read past the budget; with one
/// manifest fewer both fit.
#[test]
fn allow_js_conduit_reads_share_the_bound() {
    for (manifests, want) in [
        (MAX_IMPORTER_READS - 1, TOO_MANY_DROPPED),
        (MAX_IMPORTER_READS - 2, passed(1)),
    ] {
        let mut gate = conduit_gate(
            b"import { f } from './y';\nexport const n = f();\n",
            &[("lib/y.ts", Y)],
        );
        for n in 0..manifests {
            let path = Box::leak(format!("p/{n}/package.json").into_boxed_str());
            gate = gate.holding(path, b"{}");
        }
        let (got, v) = gate.verify(gate.replica().checking(&BOTH));
        let checks = got.expect("observed");
        let calls = v.git.calls();
        let reads = calls
            .iter()
            .filter(|c| c.starts_with("read ") && c.ends_with("/package.json"))
            .count();
        assert_eq!(reads, manifests);
        assert_eq!(reads_of(&calls, "lib/x.js"), 1, "{manifests}");
        assert_eq!(checks.typecheck, want, "{manifests}");
        if want == TOO_MANY_DROPPED {
            assert_eq!(reads_of(&calls, "lib/y.ts"), 0);
        }
    }
}

/// Case 4: a fix that repairs an import broken on the base, relative or
/// through a `paths` entry whose target is absent, stays
/// `Unknown(DroppedUnplantable)` (ADR-101 states why the base typecheck's
/// output cannot decide it).
#[test]
fn repaired_import_stays_unknown() {
    let config: (&'static str, &[u8]) = (
        "tsconfig.json",
        br#"{"compilerOptions": {"baseUrl": ".", "paths": {"~/*": ["src/*"]}}}"#,
    );
    for (before, with_config) in [
        (
            &b"import { n } from './gone';\nexport const m = n;\n"[..],
            false,
        ),
        (b"import { n } from '~/gone';\nexport const m = n;\n", true),
    ] {
        let mut holding: Vec<(&'static str, &[u8])> =
            vec![("lib/here.ts", TS_X), ("lib/x.ts", before)];
        if with_config {
            holding.push(config);
        }
        let gate = gate_347(
            &holding,
            &[(
                "lib/x.ts",
                Some(b"import { n } from './here';\nexport const m = n;\n"),
            )],
        );
        let (checks, outcome, calls) = probed(&gate, |r| r);
        assert_eq!(
            (checks.lint, checks.typecheck),
            (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
            "config {with_config}"
        );
        assert_ne!(outcome, GateOutcome::Pass);
        assert!(probe_paths(&calls).is_empty());
    }
}

// ------------------------------------- Review run 1 of PR #367 (#347) ---

/// Review run 1 of PR #367, finding 1: `tsc` takes an `extends` path as
/// written when that file exists, before the same with `.json` (5.9.3,
/// `getExtendsConfigPath`). A fix that adds a file at a candidate up to
/// and including the one the base resolves to, or at any candidate where
/// the base resolves to none, changes the configuration: tree-wide
/// `Unknown`. Before, the probe read `shared/ts.json` and passed.
#[test]
fn added_extends_candidate_is_unknown() {
    type Holding<'a> = (&'static str, &'a [u8]);
    let config: &[u8] = br#"{"compilerOptions": {"strict": true}, "exclude": ["lib/a.js"]}"#;
    let cases: [(&str, Vec<Holding<'_>>, &'static str); 3] = [
        (
            "the written path before a tracked .json",
            vec![
                ("tsconfig.json", br#"{"extends": "./shared/ts"}"#),
                (
                    "shared/ts.json",
                    br#"{"compilerOptions": {"strict": true}}"#,
                ),
            ],
            "shared/ts",
        ),
        (
            "the .json of an external base under a scope",
            vec![(
                "companion/tsconfig.json",
                br#"{"extends": "./gen/base", "include": ["src"]}"#,
            )],
            "companion/gen/base.json",
        ),
        (
            "the written path of an external base under a scope",
            vec![(
                "companion/tsconfig.json",
                br#"{"extends": "./gen/base", "include": ["src"]}"#,
            )],
            "companion/gen/base",
        ),
    ];
    for (name, mut holding, added) in cases {
        holding.extend(HOLD_A);
        let mut fix = DROP_A.to_vec();
        fix.push((added, Some(config)));
        assert_unknown(&gate_347(&holding, &fix), name);
    }
    // Control: a fix that adds the `.json` after a tracked written path
    // changes nothing `tsc` reads.
    let mut holding: Vec<(&'static str, &[u8])> = vec![
        ("tsconfig.json", br#"{"extends": "./shared/ts"}"#),
        ("shared/ts", br#"{"compilerOptions": {"strict": true}}"#),
    ];
    holding.extend(HOLD_A);
    let mut fix = DROP_A.to_vec();
    fix.push(("shared/ts.json", Some(config)));
    let (checks, outcome, calls) = probed(&gate_347(&holding, &fix), |r| r);
    assert_eq!((checks.lint, checks.typecheck), (passed(1), passed(1)));
    assert_eq!(outcome, GateOutcome::Pass);
    assert_eq!(probe_paths(&calls), pods_of(&["lib/x.js", "lib/a.js"]));
}

/// Review run 1 of PR #367, finding 2: an `extends` through a folder the
/// base holds as a link. `tsc` follows the link and reads a tracked file
/// the fix may edit; the probe does not follow links, so it is a tree-wide
/// gap (`Unknown`), also for a drop outside the configuration's folder.
/// Before, the base counted as external, the gap was scoped to `app/`, and
/// the fix that edits `config/base.json` passed.
#[test]
fn extends_through_a_linked_folder_is_unknown() {
    for edit in [true, false] {
        let mut holding: Vec<(&'static str, &[u8])> = vec![
            (
                "app/tsconfig.json",
                br#"{"extends": "./shared/base.json", "include": ["src"]}"#,
            ),
            (
                "config/base.json",
                br#"{"compilerOptions": {"strict": true}}"#,
            ),
        ];
        holding.extend(HOLD_A);
        let mut fix = DROP_A.to_vec();
        if edit {
            fix.push((
                "config/base.json",
                Some(br#"{"compilerOptions": {"strict": true}, "exclude": ["../src/a.ts"]}"#),
            ));
        }
        let gate = gate_347(&holding, &fix);
        let mut git = gate.git();
        git.faults.others = vec![TreePath::parse(b"app/shared").expect("tree path")];
        let (got, v) = gate.verify_on(git, gate.replica().checking(&BOTH));
        let checks = got.unwrap_or_else(|e| panic!("observed: {e}"));
        assert_eq!(
            (checks.lint, checks.typecheck),
            (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
            "edit {edit}"
        );
        assert_ne!(fix_gate(&checks), GateOutcome::Pass, "edit {edit}");
        assert!(probe_paths(&v.replica.calls()).is_empty(), "edit {edit}");
    }
}

/// Review run 1 of PR #367, finding 3: a package `extends` reads the file
/// the package's `tsconfig` field names (`tsc` 5.9.3 in a configuration
/// lookup: `base.json`, not `tsconfig.json`), so a fix that edits it
/// changes the configuration: `Unknown`. Before, the probe read
/// `tsconfig.json` and the edit passed. A field without `.json` names the
/// file with it too.
#[test]
fn package_tsconfig_field_is_read() {
    for field in [
        &br#"{"name": "@x/cfg", "tsconfig": "./base.json"}"#[..],
        br#"{"name": "@x/cfg", "tsconfig": "./base"}"#,
    ] {
        let mut holding: Vec<(&'static str, &[u8])> = vec![
            ("packages/cfg/package.json", field),
            ("packages/cfg/tsconfig.json", br#"{"compilerOptions": {}}"#),
            ("packages/cfg/base.json", br#"{"compilerOptions": {}}"#),
            (
                "app/tsconfig.json",
                br#"{"extends": "@x/cfg", "include": ["src"]}"#,
            ),
        ];
        holding.extend(HOLD_A);
        let mut fix = DROP_A.to_vec();
        fix.push((
            "packages/cfg/base.json",
            Some(br#"{"compilerOptions": {}, "exclude": ["../../app/src/a.ts"]}"#),
        ));
        assert_unknown(&gate_347(&holding, &fix), &String::from_utf8_lossy(field));
    }
}

/// Review run 1 of PR #367, finding 4: `tsc` applies an `extends` array in
/// order, so an external base after the tracked file that sets `include`
/// replaces that `include`; nothing then bounds what the configuration
/// compiles, and the gap is tree-wide (`Unknown` for a drop outside
/// `app/`). With the tracked file last, its `include` wins and the gap
/// stays scoped to `app/` (control, passes). The same through a tracked
/// file that extends the external base.
#[test]
fn external_base_later_in_an_extends_array_is_tree_wide() {
    for (extends, scoped) in [
        (
            &br#"{"extends": ["./t.json", "extbase/tsconfig.json"]}"#[..],
            false,
        ),
        (
            br#"{"extends": ["extbase/tsconfig.json", "./t.json"]}"#,
            true,
        ),
        (br#"{"extends": ["./u.json", "./t.json"]}"#, true),
        (br#"{"extends": ["./t.json", "./u.json"]}"#, false),
    ] {
        let mut holding: Vec<(&'static str, &[u8])> = vec![
            ("app/tsconfig.json", extends),
            ("app/t.json", br#"{"include": ["src"]}"#),
            ("app/u.json", br#"{"extends": "extbase/tsconfig.json"}"#),
            APP_REGISTRY,
        ];
        holding.extend(HOLD_A);
        let gate = gate_347(&holding, &DROP_A);
        let name = String::from_utf8_lossy(extends);
        if scoped {
            let (checks, outcome, calls) = probed(&gate, |r| r);
            assert_eq!(
                (checks.lint, checks.typecheck),
                (passed(1), passed(1)),
                "{name}"
            );
            assert_eq!(outcome, GateOutcome::Pass, "{name}");
            assert_eq!(
                probe_paths(&calls),
                pods_of(&["lib/x.js", "lib/a.js"]),
                "{name}"
            );
        } else {
            assert_unknown(&gate, &name);
        }
    }
}

/// Review run 1 of PR #367, finding 5: a specifier the rules call the
/// repository's own and naming no file (`@acme/db/enums`, a subpath setup
/// generates) stays unnamed when one configuration's `paths` maps it to a
/// tracked file: a program without that entry resolves it through the
/// package, to the generated file (ADR-101 known limit 3). Before, the
/// configuration's hit named it and the fix passed over the mapped file's
/// pod.
#[test]
fn config_hit_keeps_an_unnamed_rule() {
    let holding: Vec<(&'static str, &[u8])> = vec![
        (
            "packages/db/package.json",
            br#"{"name": "@acme/db", "main": "./index.ts"}"#,
        ),
        ("packages/db/index.ts", TS_X),
        ("packages/db/src/enums.ts", TS_X),
        (
            "packages/other/tsconfig.json",
            br#"{"compilerOptions": {"paths": {"@acme/db/*": ["../db/src/*"]}}}"#,
        ),
        (
            "apps/web/x.ts",
            b"import { n } from '@acme/db/enums';\nexport const m = n;\n",
        ),
    ];
    let gate = gate_347(
        &holding,
        &[("apps/web/x.ts", Some(b"export const m = 1;\n"))],
    );
    assert_unknown(&gate, "@acme/db/enums");
}

/// Review run 1 of PR #367, finding 6: setup rewrites an `allowJs` conduit
/// (`lib/x.js`), so the TypeScript files it imports in the pod are not the
/// ones the walk derived from its tracked bytes; the typecheck, after
/// setup, is `Unknown(DroppedUnplantable)` as for a dropped target setup
/// changed (ADR-101 D2), also when the conduit reached no file. Every
/// probe pod watches each conduit with its own bytes as the planted ones.
/// The lint, before setup, is unaffected. Before, both passed.
#[test]
fn setup_rewritten_conduit_is_unknown() {
    for (x_js, extra) in [
        (
            &b"import { f } from './y';\nexport const n = f();\n"[..],
            &[("lib/y.ts", Y)][..],
        ),
        (b"import React from 'react';\nexport const n = 1;\n", &[]),
    ] {
        let x_js: &'static [u8] = Box::leak(x_js.to_vec().into_boxed_slice());
        let gate = conduit_gate(x_js, extra);
        let (checks, outcome, calls) = probed(&gate, |mut r| {
            r.probe.setup_changes.push((gate.f(), "lib/x.js"));
            r
        });
        let name = String::from_utf8_lossy(x_js);
        assert_eq!(
            (checks.lint, checks.typecheck),
            (passed(1), DROPPED_UNPLANTABLE),
            "{name}"
        );
        assert_eq!(
            outcome,
            GateOutcome::Fail(GateFailure::FixCheckInconclusive(FixCheck::Typecheck)),
            "{name}"
        );
        // The conduit is watched in every pod of the fix.
        for (_, files) in probes(&calls).iter().filter(|(w, _)| *w == gate.f()) {
            let watch = files.iter().find(|f| f.path.as_str() == "lib/x.js");
            assert!(
                watch.is_some_and(|f| f.base.as_deref() == Some(x_js)),
                "{name}: {files:?}"
            );
        }
        // Without the rewrite the same fix passes.
        let (checks, outcome, _) = probed(&gate, |r| r);
        assert_eq!(
            (checks.lint, checks.typecheck),
            (passed(1), passed(1)),
            "{name}"
        );
        assert_eq!(outcome, GateOutcome::Pass, "{name}");
    }
}

// ------------------------------------- Review run 2 of PR #367 (#347) ---

/// The edit of a base file that drops `app/src/secret.ts` from what
/// `app/tsconfig.json` compiles, written for a file in `shared/`.
const EXCLUDE_SECRET: &[u8] =
    br#"{"compilerOptions": {"strict": true}, "exclude": ["../app/src/secret.ts"]}"#;

/// A base file that sets only an option.
const STRICT: &[u8] = br#"{"compilerOptions": {"strict": true}}"#;

/// Asserts that both checks pass over `lib/x.js` and `lib/a.js`, the pods
/// of [`DROP_A`], and the gate passes.
fn assert_passes(gate: &Gate, name: &str) {
    let (checks, outcome, calls) = probed(gate, |r| r);
    assert_eq!(
        (checks.lint, checks.typecheck),
        (passed(1), passed(1)),
        "{name}"
    );
    assert_eq!(outcome, GateOutcome::Pass, "{name}");
    assert_eq!(
        probe_paths(&calls),
        pods_of(&["lib/x.js", "lib/a.js"]),
        "{name}"
    );
}

/// Review run 2 of PR #367, finding 1: `tsc` 5.9.3 puts an `extends`
/// through `normalizeSlashes` before its relative test
/// (`getExtendsConfigPath`), so a path written with `\` is relative and
/// names a tracked file. A fix that edits that file is `Unknown`. Before,
/// the base counted as external, the gap was scoped to `app/` and the fix
/// passed. Control: the same base unedited resolves, leaves no gap, and the
/// fix passes on its evidence (so the form is read, not refused).
#[test]
fn backslash_extends_is_relative() {
    for (extends, target) in [
        (
            &br#"{"extends": "..\\shared\\ts.json", "include": ["src"]}"#[..],
            "shared/ts.json",
        ),
        (
            br#"{"extends": "..\\shared/ts", "include": ["src"]}"#,
            "shared/ts.json",
        ),
        (
            br#"{"extends": ".\\base", "include": ["src"]}"#,
            "app/base.json",
        ),
    ] {
        for edit in [true, false] {
            let mut holding: Vec<(&'static str, &[u8])> =
                vec![("app/tsconfig.json", extends), (target, STRICT)];
            holding.extend(HOLD_A);
            let mut fix = DROP_A.to_vec();
            if edit {
                fix.push((target, Some(EXCLUDE_SECRET)));
            }
            let name = format!("{} edit {edit}", String::from_utf8_lossy(extends));
            let gate = gate_347(&holding, &fix);
            if edit {
                assert_unknown(&gate, &name);
            } else {
                assert_passes(&gate, &name);
            }
        }
    }
}

/// `app/tsconfig.json` extending `spec` with its own `include`.
fn app_extending(spec: &str) -> &'static [u8] {
    let text = format!(r#"{{"extends": "{spec}", "include": ["src"]}}"#);
    Box::leak(text.into_bytes().into_boxed_slice())
}

/// A named shape of an `exports` test: the `extends`, the package's
/// `package.json`, other files it holds and the file `exports` names.
type ExportShape<'a> = (&'a str, &'a str, &'a [u8], &'a [&'static str], &'static str);

/// Review run 2 of PR #367, finding 2: a workspace package that has
/// `exports` is read through `exports` alone (`tsc` 5.9.3,
/// `loadModuleFromExports` in a configuration lookup): a wildcard key, a
/// pattern with a head, a folder key ending in `/` and the strings under
/// every condition. A fix that edits the file `exports` names is
/// `Unknown`, with or without a file at the package's own subpath beside
/// it. Before, only exact keys were read, the base counted as external
/// and every fix here passed.
#[test]
fn exports_extends_reads_the_exported_file() {
    let wild: &[u8] = br#"{"name": "@x/cfg", "exports": {"./*": "./configs/*.json"}}"#;
    let shapes: [ExportShape<'_>; 6] = [
        ("wildcard", "@x/cfg/base", wild, &[], "packages/cfg/configs/base.json"),
        (
            "wildcard beside a decoy at the subpath",
            "@x/cfg/base",
            wild,
            &["packages/cfg/base.json"],
            "packages/cfg/configs/base.json",
        ),
        (
            "pattern with a head",
            "@x/cfg/b-x",
            br#"{"name": "@x/cfg", "exports": {"./b-*": "./configs/b-*.json"}}"#,
            &[],
            "packages/cfg/configs/b-x.json",
        ),
        (
            "folder key",
            "@x/cfg/base.json",
            br#"{"name": "@x/cfg", "exports": {"./": "./configs/"}}"#,
            &[],
            "packages/cfg/configs/base.json",
        ),
        (
            "the first condition",
            "@x/cfg/base",
            br#"{"name": "@x/cfg", "exports": {"./*": {"types": "./t/*.json", "default": "./configs/*.json"}}}"#,
            &["packages/cfg/configs/base.json"],
            "packages/cfg/t/base.json",
        ),
        (
            "the bare name's `.`",
            "@x/cfg",
            br#"{"name": "@x/cfg", "exports": {".": "./e.json"}}"#,
            &["packages/cfg/tsconfig.json"],
            "packages/cfg/e.json",
        ),
    ];
    for (name, spec, package, others, target) in shapes {
        let mut holding: Vec<(&'static str, &[u8])> = vec![
            ("packages/cfg/package.json", package),
            ("app/tsconfig.json", app_extending(spec)),
            (target, STRICT),
        ];
        for other in others {
            holding.push((other, STRICT));
        }
        holding.extend(HOLD_A);
        let mut fix = DROP_A.to_vec();
        fix.push((target, Some(EXCLUDE_SECRET)));
        assert_unknown(&gate_347(&holding, &fix), name);
    }
    // Control: `tsc` never reads the decoy beside a wildcard export, so a
    // fix that edits it changes nothing and passes.
    let mut holding: Vec<(&'static str, &[u8])> = vec![
        ("packages/cfg/package.json", wild),
        ("app/tsconfig.json", app_extending("@x/cfg/base")),
        ("packages/cfg/configs/base.json", STRICT),
        ("packages/cfg/base.json", STRICT),
    ];
    holding.extend(HOLD_A);
    let mut fix = DROP_A.to_vec();
    fix.push(("packages/cfg/base.json", Some(EXCLUDE_SECRET)));
    assert_passes(&gate_347(&holding, &fix), "decoy edited");
}

/// Review run 2 of PR #367, the broader rule: a name a tracked workspace
/// manifest holds is never an external base. When the probe finds no
/// tracked file for it as `tsc` would, or the package holds a shape it
/// does not model (a `package.json` at the subpath, `typesVersions`), the
/// configuration is unreadable: tree-wide `Unknown`, also for a drop
/// outside `app/`. Before, each counted as external with a gap scoped to
/// `app/`, and the fix passed.
#[test]
fn workspace_name_without_a_modelled_file_is_unknown() {
    let plain: &[u8] = br#"{"name": "@x/cfg"}"#;
    let shapes: [(&str, &str, &[u8], Holding<'_>); 6] = [
        ("no such file", "@x/cfg/missing", plain, vec![]),
        (
            "no exports key for it",
            "@x/cfg/base",
            br#"{"name": "@x/cfg", "exports": {"./other": "./o.json"}}"#,
            vec![
                ("packages/cfg/o.json", STRICT),
                ("packages/cfg/base.json", STRICT),
            ],
        ),
        (
            "an exported target without .json",
            "@x/cfg/base",
            br#"{"name": "@x/cfg", "exports": {"./*": "./configs/*"}}"#,
            vec![("packages/cfg/configs/base", STRICT)],
        ),
        (
            "a package.json at the subpath",
            "@x/cfg/sub",
            plain,
            vec![
                (
                    "packages/cfg/sub/package.json",
                    br#"{"tsconfig": "./real.json"}"#,
                ),
                ("packages/cfg/sub/real.json", STRICT),
            ],
        ),
        (
            "typesVersions",
            "@x/cfg/base",
            br#"{"name": "@x/cfg", "typesVersions": {"*": {"*": ["./tv/*"]}}}"#,
            vec![
                ("packages/cfg/tv/base.json", STRICT),
                ("packages/cfg/base.json", STRICT),
            ],
        ),
        ("a bare name with nothing", "@x/cfg", plain, vec![]),
    ];
    for (name, spec, package, extra) in shapes {
        let mut holding: Vec<(&'static str, &[u8])> = vec![
            ("packages/cfg/package.json", package),
            ("app/tsconfig.json", app_extending(spec)),
        ];
        holding.extend(extra);
        holding.extend(HOLD_A);
        assert_unknown(&gate_347(&holding, &DROP_A), name);
    }
}

/// Review run 2 of PR #367, the class: an `extends` is an external base
/// only when it is a bare package name `tsc` takes from outside the tree.
/// An absolute path (the checkout is `/workspace` in a pod), `.` and `..`
/// (resolved as a relative module: the folder's own or the parent's
/// `tsconfig.json`), a drive, an empty name, a relative path that names
/// no tracked file, a name some tracked `package.json` the probe could not
/// read may hold, a name `tsc` parses as another package than the
/// manifest that prefixes it (`@x/cfg` beside a manifest `@x`), and a name
/// a tracked `node_modules` folder above the configuration holds are each
/// tree-wide `Unknown`. Before, each was external, scoped to `app/` (or,
/// for `@x/cfg`, a tracked file with no gap), and the fix passed.
#[test]
fn only_a_bare_name_outside_the_tree_is_external() {
    let shapes: [(&str, Holding<'_>); 9] = [
        (
            "absolute",
            vec![
                (
                    "app/tsconfig.json",
                    app_extending("/workspace/shared/ts.json"),
                ),
                ("shared/ts.json", STRICT),
            ],
        ),
        ("dot", vec![("app/tsconfig.json", app_extending("."))]),
        (
            "dot dot",
            vec![
                ("app/tsconfig.json", app_extending("..")),
                ("tsconfig.json", STRICT),
            ],
        ),
        (
            "drive",
            vec![("app/tsconfig.json", app_extending("c:/ts.json"))],
        ),
        ("empty", vec![("app/tsconfig.json", app_extending(""))]),
        (
            "relative to nothing",
            vec![("app/tsconfig.json", app_extending("./gen/base"))],
        ),
        (
            "an unreadable manifest",
            vec![
                ("app/tsconfig.json", app_extending("expo/tsconfig.base")),
                APP_REGISTRY,
                ("packages/bad/package.json", b"{ not json"),
            ],
        ),
        (
            "a scope-only manifest",
            vec![
                ("app/tsconfig.json", br#"{"extends": "@x/cfg"}"#),
                ("packages/x/package.json", br#"{"name": "@x"}"#),
                ("packages/x/cfg.json", STRICT),
                ("packages/x/tsconfig.json", STRICT),
            ],
        ),
        (
            "a tracked node_modules copy",
            vec![
                ("app/tsconfig.json", app_extending("expo/tsconfig.base")),
                APP_REGISTRY,
                ("node_modules/expo/tsconfig.base.json", STRICT),
            ],
        ),
    ];
    for (name, extra) in shapes {
        let mut holding = extra;
        holding.extend(HOLD_A);
        assert_unknown(&gate_347(&holding, &DROP_A), name);
    }
    // Control: the Expo shape (a name nothing in the tree holds, declared
    // with a registry range in `app/`, review run 3) stays a scoped gap,
    // and the drop outside it passes.
    let mut holding: Vec<(&'static str, &[u8])> = vec![
        ("app/tsconfig.json", app_extending("expo/tsconfig.base")),
        APP_REGISTRY,
        ("node_modules/other/tsconfig.json", STRICT),
        ("lib/node_modules/expo/tsconfig.base.json", STRICT),
    ];
    holding.extend(HOLD_A);
    assert_passes(&gate_347(&holding, &DROP_A), "expo");
}

// ------------------------------------- Review run 3 of PR #367 (#347) ---

/// The manifest that declares Expo with a registry range beside
/// [`EXPO_APP`], as Cal.diy's `companion/package.json` does (review run 3
/// of PR #367: only a name declared so at or above the configuration is
/// external).
const EXPO_MANIFEST: (&str, &[u8]) = (
    "companion/package.json",
    br#"{"name": "companion", "devDependencies": {"expo": "55.0.0-canary-20251230-fc48ddc"}}"#,
);

/// The manifest that declares the external names of the `app/` tests
/// with registry ranges (review run 3 of PR #367).
const APP_REGISTRY: (&str, &[u8]) = (
    "app/package.json",
    br#"{"name": "app", "devDependencies": {"expo": "~50.0.0", "extbase": "^1.0.0"}}"#,
);

/// A shape of review run 3: its name, the base files beyond [`HOLD_A`] and
/// the file `tsc` 5.9.3 reads for `app/tsconfig.json`'s `extends`.
type ReadShape<'a> = (&'a str, Holding<'a>, &'static str);

/// Review run 3 of PR #367: five `extends` forms that `tsc` 5.9.3
/// resolves to a tracked file the probe did not read (checked with
/// `tsc -p app --listFilesOnly` on fixtures with the links an install
/// makes): a `#` subpath import of the root manifest; a name a manifest
/// declares `file:` (the folder's manifest has another name);
/// `typesVersions` on the bare name; an `exports` array whose first
/// target ends in `.js` (`tsc` reads its `.json`); a `tsconfig` field
/// ending in `.d.ts` (`tsc` strips `.d.ts` whole). On 4d959ca0 each fix
/// that edits that file passed: the first two as an external base scoped
/// to `app/`, the last three on a file `tsc` does not read. Now each form
/// is unreadable, so the drop outside `app/` is `Unknown` with or without
/// the edit.
#[test]
fn extends_read_through_an_unmodelled_step_is_unknown() {
    let shapes: [ReadShape<'_>; 5] = [
        (
            "A: # subpath import",
            vec![
                (
                    "package.json",
                    br##"{"name": "root", "imports": {"#cfg": "./configs/base.json"}}"##,
                ),
                ("configs/base.json", STRICT),
                ("app/tsconfig.json", app_extending("#cfg")),
            ],
            "configs/base.json",
        ),
        (
            "B: file: alias",
            vec![
                (
                    "package.json",
                    br#"{"name": "root", "devDependencies": {"my-base": "file:./tooling"}}"#,
                ),
                ("tooling/package.json", br#"{"name": "@acme/tooling"}"#),
                ("tooling/base.json", STRICT),
                ("app/tsconfig.json", app_extending("my-base/base.json")),
            ],
            "tooling/base.json",
        ),
        (
            "C: typesVersions on the bare name",
            vec![
                (
                    "packages/cfg/package.json",
                    br#"{"name": "@x/cfg", "typesVersions": {"*": {"tsconfig": ["./configs/real.json"]}}}"#,
                ),
                ("packages/cfg/tsconfig.json", STRICT),
                ("packages/cfg/configs/real.json", STRICT),
                ("app/tsconfig.json", app_extending("@x/cfg")),
            ],
            "packages/cfg/configs/real.json",
        ),
        (
            "D: exports array, .js target first",
            vec![
                (
                    "packages/cfg/package.json",
                    br#"{"name": "@x/cfg", "exports": {"./base": ["./configs/base.js", "./configs/other.json"]}}"#,
                ),
                ("packages/cfg/configs/base.json", STRICT),
                ("packages/cfg/configs/other.json", STRICT),
                ("app/tsconfig.json", app_extending("@x/cfg/base")),
            ],
            "packages/cfg/configs/base.json",
        ),
        (
            "E: tsconfig field ./base.d.ts",
            vec![
                (
                    "packages/cfg/package.json",
                    br#"{"name": "@x/cfg", "tsconfig": "./base.d.ts"}"#,
                ),
                ("packages/cfg/tsconfig.json", STRICT),
                ("packages/cfg/base.json", STRICT),
                ("app/tsconfig.json", app_extending("@x/cfg")),
            ],
            "packages/cfg/base.json",
        ),
    ];
    for (name, config, read) in shapes {
        for edit in [true, false] {
            let mut holding = config.clone();
            holding.extend(HOLD_A);
            let mut fix = DROP_A.to_vec();
            if edit {
                fix.push((read, Some(EXCLUDE_SECRET)));
            }
            assert_unknown(&gate_347(&holding, &fix), &format!("{name} edit {edit}"));
        }
    }
}

/// Review run 3 of PR #367, the controls: each form one spelling away
/// from a shape above, which the probe reads as `tsc` does. Edited, the
/// fix is `Unknown` (a closure file it changes); unedited, it passes on
/// its evidence, so the form is read, not refused.
#[test]
fn extends_one_spelling_away_is_read() {
    let shapes: [ReadShape<'_>; 5] = [
        (
            "A: relative",
            vec![
                (
                    "package.json",
                    br##"{"name": "root", "imports": {"#cfg": "./configs/base.json"}}"##,
                ),
                ("configs/base.json", STRICT),
                ("app/tsconfig.json", app_extending("../configs/base.json")),
            ],
            "configs/base.json",
        ),
        (
            "B: the manifest's own name",
            vec![
                (
                    "package.json",
                    br#"{"name": "root", "devDependencies": {"my-base": "file:./tooling"}}"#,
                ),
                ("tooling/package.json", br#"{"name": "@acme/tooling"}"#),
                ("tooling/base.json", STRICT),
                ("app/tsconfig.json", app_extending("@acme/tooling/base.json")),
            ],
            "tooling/base.json",
        ),
        (
            "C: a tsconfig field",
            vec![
                (
                    "packages/cfg/package.json",
                    br#"{"name": "@x/cfg", "tsconfig": "./configs/real.json"}"#,
                ),
                ("packages/cfg/tsconfig.json", STRICT),
                ("packages/cfg/configs/real.json", STRICT),
                ("app/tsconfig.json", app_extending("@x/cfg")),
            ],
            "packages/cfg/configs/real.json",
        ),
        (
            "D: a .json target first",
            vec![
                (
                    "packages/cfg/package.json",
                    br#"{"name": "@x/cfg", "exports": {"./base": ["./configs/base.json", "./configs/other.json"]}}"#,
                ),
                ("packages/cfg/configs/base.json", STRICT),
                ("packages/cfg/configs/other.json", STRICT),
                ("app/tsconfig.json", app_extending("@x/cfg/base")),
            ],
            "packages/cfg/configs/base.json",
        ),
        (
            "E: a tsconfig field ./base.json",
            vec![
                (
                    "packages/cfg/package.json",
                    br#"{"name": "@x/cfg", "tsconfig": "./base.json"}"#,
                ),
                ("packages/cfg/tsconfig.json", STRICT),
                ("packages/cfg/base.json", STRICT),
                ("app/tsconfig.json", app_extending("@x/cfg")),
            ],
            "packages/cfg/base.json",
        ),
    ];
    for (name, config, read) in shapes {
        for edit in [true, false] {
            let mut holding = config.clone();
            holding.extend(HOLD_A);
            let mut fix = DROP_A.to_vec();
            if edit {
                fix.push((read, Some(EXCLUDE_SECRET)));
            }
            let gate = gate_347(&holding, &fix);
            let name = format!("{name} edit {edit}");
            if edit {
                assert_unknown(&gate, &name);
            } else {
                assert_passes(&gate, &name);
            }
        }
    }
}

/// Review run 3 of PR #367, the positive rule: a bare name is an external
/// base only when a tracked manifest at or above the configuration
/// declares it with a registry range and no manifest names it in another
/// form or in an override. Then `tsc` reads the registry's copy, which no
/// fix can change, so the gap is scoped to `app/` and the drop outside
/// passes, also when the fix edits a tracked file of that name's folder.
/// Each other way of naming it is tree-wide `Unknown`: declared nowhere,
/// declared only in a sibling package, declared `file:`, `link:`,
/// `workspace:`, `npm:`, a git URL, a path or a tarball, named by
/// `overrides`, `resolutions`, `pnpm.overrides` or
/// `pnpm.patchedDependencies`, or under a pnpm workspace file or hook.
#[test]
fn only_a_registry_dependency_is_external() {
    let declaring = |root: &'static [u8]| -> Holding<'static> {
        vec![
            ("package.json", root),
            ("tooling/package.json", br#"{"name": "@acme/tooling"}"#),
            ("tooling/base.json", STRICT),
            ("app/tsconfig.json", app_extending("my-base/base.json")),
        ]
    };
    for (name, root) in [
        (
            "a caret range",
            &br#"{"devDependencies": {"my-base": "^1.2.0"}}"#[..],
        ),
        (
            "an exact prerelease",
            br#"{"dependencies": {"my-base": "55.0.0-canary-20251230-fc48ddc"}}"#,
        ),
        ("a dist-tag", br#"{"dependencies": {"my-base": "latest"}}"#),
        (
            "a range set",
            br#"{"peerDependencies": {"my-base": ">=1 <3 || 4.x"}}"#,
        ),
    ] {
        for edit in [true, false] {
            let mut holding = declaring(root);
            holding.extend(HOLD_A);
            let mut fix = DROP_A.to_vec();
            if edit {
                fix.push(("tooling/base.json", Some(EXCLUDE_SECRET)));
            }
            assert_passes(&gate_347(&holding, &fix), &format!("{name} edit {edit}"));
        }
    }
    let unreadable: [(&str, Holding<'static>); 17] = [
        (
            "declared nowhere",
            declaring(br#"{"name": "root"}"#),
        ),
        (
            "declared in a sibling only",
            vec![
                ("lib/package.json", br#"{"dependencies": {"my-base": "^1.0.0"}}"#),
                ("app/tsconfig.json", app_extending("my-base/base.json")),
            ],
        ),
        (
            "link:",
            declaring(br#"{"devDependencies": {"my-base": "link:./tooling"}}"#),
        ),
        (
            "workspace: with a name",
            declaring(br#"{"devDependencies": {"my-base": "workspace:@acme/tooling@*"}}"#),
        ),
        (
            "workspace: with no holder",
            declaring(br#"{"devDependencies": {"my-base": "workspace:*"}}"#),
        ),
        (
            "npm: alias",
            declaring(br#"{"devDependencies": {"my-base": "npm:@acme/tooling@1"}}"#),
        ),
        (
            "a git URL",
            declaring(br#"{"devDependencies": {"my-base": "git+https://example.invalid/b.git"}}"#),
        ),
        (
            "a path",
            declaring(br#"{"devDependencies": {"my-base": "./tooling"}}"#),
        ),
        (
            "a tarball",
            declaring(br#"{"devDependencies": {"my-base": "base-1.0.0.tgz"}}"#),
        ),
        (
            "a GitHub shorthand",
            declaring(br#"{"devDependencies": {"my-base": "acme/base"}}"#),
        ),
        (
            "registry here, file: elsewhere",
            vec![
                ("package.json", br#"{"devDependencies": {"my-base": "^1.0.0"}}"#),
                ("lib/package.json", br#"{"dependencies": {"my-base": "file:../tooling"}}"#),
                ("tooling/base.json", STRICT),
                ("app/tsconfig.json", app_extending("my-base/base.json")),
            ],
        ),
        (
            "registry here, workspace: elsewhere",
            vec![
                ("package.json", br#"{"devDependencies": {"my-base": "^1.0.0"}}"#),
                ("lib/package.json", br#"{"dependencies": {"my-base": "workspace:*"}}"#),
                ("app/tsconfig.json", app_extending("my-base/base.json")),
            ],
        ),
        (
            "overrides",
            declaring(
                br#"{"devDependencies": {"my-base": "^1.0.0"}, "overrides": {"x": {"my-base": "file:./tooling"}}}"#,
            ),
        ),
        (
            "resolutions",
            declaring(
                br#"{"devDependencies": {"my-base": "^1.0.0"}, "resolutions": {"**/my-base": "portal:./tooling"}}"#,
            ),
        ),
        (
            "pnpm.overrides",
            declaring(
                br#"{"devDependencies": {"my-base": "^1.0.0"}, "pnpm": {"overrides": {"a>my-base@1": "link:./tooling"}}}"#,
            ),
        ),
        (
            "pnpm.patchedDependencies",
            declaring(
                br#"{"devDependencies": {"my-base": "^1.0.0"}, "pnpm": {"patchedDependencies": {"my-base@1.0.0": "patches/b.patch"}}}"#,
            ),
        ),
        ("a pnpm workspace file", {
            let mut h = declaring(br#"{"devDependencies": {"my-base": "^1.0.0"}}"#);
            h.push(("pnpm-workspace.yaml", b"packages: ['*']\n"));
            h
        }),
    ];
    for (name, extra) in unreadable {
        let mut holding = extra;
        holding.extend(HOLD_A);
        assert_unknown(&gate_347(&holding, &DROP_A), name);
    }
    // A pnpm hook file anywhere outside `node_modules` too.
    let mut holding = declaring(br#"{"devDependencies": {"my-base": "^1.0.0"}}"#);
    holding.push((".pnpmfile.cjs", b"module.exports = {};\n"));
    holding.extend(HOLD_A);
    assert_unknown(&gate_347(&holding, &DROP_A), "a pnpm hook file");
}

// ----------------------------------------------------- Input refusals ---

/// A refusal of the gate's inputs by a rule that needs no pod says it is
/// what the inputs caused (`FaultOrigin::Workload`), so a caller that
/// knows who wrote them names that side without reading the detail
/// (ADR-087; ADR-100, D6). A failure of the operator's list or of a port
/// says nothing.
#[test]
fn input_refusals_are_the_workloads() {
    let fix_origin = |gate: &Gate, git: TestGit, replica: TreeReplica| {
        let v = verifier_from(git, replica, gate.first_id);
        let failure = v
            .verify_fix(&sha(BASE), &gate.diff(), &repro_test())
            .expect_err("refused");
        assert_eq!(v.replica.opens(), 0, "{}", failure.detail());
        failure.origin()
    };
    let gate = |g: Gate| {
        let git = g.git();
        let replica = g.replica();
        fix_origin(&g, git, replica)
    };
    let workload = Some(FaultOrigin::Workload);
    // A runner path, a TypeScript configuration name, a snapshot file of
    // the test on the base.
    assert_eq!(
        gate(Gate::new().fixing("setup/vitest.ts", Some(b"export const x = 1;\n"))),
        workload
    );
    assert_eq!(
        gate(Gate::new().fixing("lib/tsconfig.json", Some(b"{}\n"))),
        workload
    );
    let mut snap = Gate::new();
    snap.base.push((
        "test/__snapshots__/repro.test.js.snap",
        b"exports[`x 1`] = `2`;\n".to_vec(),
    ));
    assert_eq!(gate(snap), workload);
    // A base link that may come back.
    let linked = Gate::new();
    let mut git = linked.git();
    git.faults.patch_to.insert(
        String::from("checkout-3"),
        Ok(patch(
            vec![change(
                "lib/sum.js",
                Some(file_entry(EntryKind::File, b"x")),
                Some(file_entry(EntryKind::File, FIXED_SUM)),
            )],
            links_back_through_proc(),
        )),
    );
    let replica = linked.replica();
    assert_eq!(fix_origin(&linked, git, replica), workload);
    // A fix at a base link and one that replaces a base folder (ADR-121).
    for (changes, links) in [
        (retargeted_cfg(), &CFG_LINKS[..]),
        (replaced_stage(), &[][..]),
    ] {
        let diverting = Gate::new();
        let git = fix_patch_git(&diverting, changes, links);
        assert_eq!(fix_origin(&diverting, git, diverting.replica()), workload);
    }
    // The test's patch in the fix gate, on a base link that may come back.
    let test_linked = Gate::new();
    let mut git = test_linked.git();
    git.faults.patch_to.insert(
        String::from("checkout-2"),
        Ok(patch(
            vec![change(
                REPRO,
                None,
                Some(file_entry(EntryKind::File, &repro_bytes())),
            )],
            links_back_through_proc(),
        )),
    );
    let replica = test_linked.replica();
    assert_eq!(fix_origin(&test_linked, git, replica), workload);
    // A fix whose patch names a path that is not UTF-8.
    let unreadable = Gate::new();
    let mut git = unreadable.git();
    git.faults.patch_to.insert(
        String::from("checkout-3"),
        Ok(Err(UnreadablePath::Change { index: 0 })),
    );
    let replica = unreadable.replica();
    assert_eq!(fix_origin(&unreadable, git, replica), workload);
    // A code check's configuration name, on a replica that declares one.
    let config = Gate::new().fixing("apps/web/biome.json", Some(b"{\"root\": false}\n"));
    let replica = config.replica().checking(&[CodeCheck::Lint]);
    assert_eq!(fix_origin(&config, config.git(), replica), workload);
    // The fix gate's test of two files.
    let shape = Gate::new();
    let v = verifier_from(shape.git(), shape.replica(), shape.first_id);
    let two = pack_diff(&[
        (tree_path(REPRO), Some(repro_bytes())),
        (tree_path("test/two.test.js"), Some(repro_bytes())),
    ]);
    let failure = v
        .verify_fix(&sha(BASE), &shape.diff(), &two)
        .expect_err("refused");
    assert_eq!(v.replica.opens(), 0, "{}", failure.detail());
    assert_eq!(failure.origin(), workload);
    // An excluded file the configuration lists that is no regular file at
    // the base: what the configuration asked, the workload's (review run 2
    // of #16 part 4). A port error: no origin.
    let excluded = Gate::excluding();
    let replica = excluded
        .replica()
        .excluding(&[("unit", &["test/absent.test.js"])]);
    assert_eq!(fix_origin(&excluded, excluded.git(), replica), workload);
    let excluding = Gate::excluding();
    let mut git = excluding.git();
    git.faults.read = Some(GitError::Failed {
        detail: String::from("exit status 128"),
    });
    let replica = excluding.replica();
    assert_eq!(fix_origin(&excluding, git, replica), None);

    // The reproduction gate: the test's shape, a base link, a snapshot
    // file on the base.
    let repro = |git: TestGit, test: &[u8]| {
        let v = verifier(
            git,
            TreeReplica::new(&["setup/vitest.ts"]).serving(Ok(reproduced())),
        );
        let failure = v.check_reproduction(&sha(BASE), test).expect_err("refused");
        assert_eq!(v.replica.opens(), 0, "{}", failure.detail());
        failure.origin()
    };
    let mut git = TestGit::new(&base_files());
    git.faults.patch = Some(Ok(patch(vec![], vec![])));
    assert_eq!(repro(git, &repro_test()), workload);
    let mut git = TestGit::new(&base_files());
    git.faults.patch = Some(Ok(patch(
        vec![change(REPRO, None, Some(file_entry(EntryKind::File, b"x")))],
        links_back_through_proc(),
    )));
    assert_eq!(repro(git, &repro_test()), workload);
    let files = on_base_with(&["test/__snapshots__/repro.test.js.snap"]);
    let files: Vec<(&str, &[u8])> = files.iter().map(|(p, d)| (*p, d.as_slice())).collect();
    assert_eq!(
        repro(TestGit::new(&files), &add(REPRO, repro_bytes().as_slice())),
        workload
    );
    // A port error: no origin.
    let mut git = TestGit::new(&base_files());
    git.faults.patch = Some(Err(GitError::Failed {
        detail: String::from("exit status 128"),
    }));
    assert_eq!(repro(git, &repro_test()), None);

    // A port fault at every port call before the first pod, the calls
    // generated from a run that stops at the first open (QA of #16 part 4,
    // X1-X5): no rule of the gate is behind one, so no origin, and no pod.
    let open_fails = || ReplicaError::Failed {
        detail: String::from("stop at the first pod"),
        origin: FaultOrigin::Host,
        timed_out: false,
    };
    let mut walked: BTreeSet<String> = BTreeSet::new();
    let step = |failure: &boneli_app::JobFailure| {
        let detail = failure.detail();
        String::from(detail.split(": ").next().unwrap_or(detail))
    };
    // `verify_fix` with an excluded file and a declared check, so every
    // call before pod B is made.
    let full = Gate::excluding();
    let fix_replica = || full.replica().checking(&[CodeCheck::Lint]);
    let fix_with = |git: TestGit, replica: TreeReplica| {
        let v = verifier_from(git, replica, full.first_id);
        let failure = v
            .verify_fix(&sha(BASE), &full.diff(), &repro_test())
            .expect_err("refused");
        (v, failure)
    };
    let mut stopped = fix_replica();
    stopped.open_fault = Some(open_fails());
    let (v, failure) = fix_with(full.git(), stopped);
    assert!(
        failure.detail().starts_with("open_checked (pod B)"),
        "{}",
        failure.detail()
    );
    let fix_calls = v.git.calls().len();
    assert!(fix_calls >= 8, "{:?}", v.git.calls());
    for k in 1..=fix_calls {
        let mut git = full.git();
        git.faults.fail_call = Some(k);
        let (v, failure) = fix_with(git, fix_replica());
        assert!(
            failure.detail().ends_with("injected"),
            "{k}: {}",
            failure.detail()
        );
        assert_eq!(failure.origin(), None, "{k}: {}", failure.detail());
        assert_eq!(v.replica.opens(), 0, "{k}");
        walked.insert(step(&failure));
    }
    let port = || ReplicaError::Failed {
        detail: String::from("injected"),
        origin: FaultOrigin::Workload,
        timed_out: false,
    };
    let edits: [fn(&mut TreeReplica, ReplicaError); 4] = [
        |r, e| r.runner_paths = Err(e),
        |r, e| r.excluded = Err(e),
        |r, e| r.checks = Err(e),
        |r, e| r.commands_override = Some(Err(e)),
    ];
    for edit in edits {
        let mut replica = fix_replica();
        edit(&mut replica, port());
        let (v, failure) = fix_with(full.git(), replica);
        assert_eq!(failure.origin(), None, "{}", failure.detail());
        assert_eq!(v.replica.opens(), 0);
        walked.insert(step(&failure));
    }
    // The adapter breaking its own contract: a check listed twice,
    // commands that are not the declared checks'. No input's fault.
    let mut twice = fix_replica();
    twice.checks = Ok(vec![CodeCheck::Lint, CodeCheck::Lint]);
    let mut other = fix_replica();
    other.commands_override = Some(Ok(Vec::new()));
    for replica in [twice, other] {
        let (v, failure) = fix_with(full.git(), replica);
        assert_eq!(failure.origin(), None, "{}", failure.detail());
        assert_eq!(v.replica.opens(), 0);
    }
    // `check_reproduction`, the same way.
    let repro_replica = || TreeReplica::new(&["setup/vitest.ts"]).serving(Ok(reproduced()));
    let repro_with = |git: TestGit, replica: TreeReplica| {
        let v = verifier(git, replica);
        let failure = v
            .check_reproduction(&sha(BASE), &repro_test())
            .expect_err("refused");
        (v, failure)
    };
    let mut stopped = repro_replica();
    stopped.open_fault = Some(open_fails());
    let (v, failure) = repro_with(TestGit::new(&base_files()), stopped);
    assert!(failure.detail().starts_with("open"), "{}", failure.detail());
    let repro_calls = v.git.calls().len();
    assert!(repro_calls >= 5, "{:?}", v.git.calls());
    let mut walked_repro: BTreeSet<String> = BTreeSet::new();
    for k in 1..=repro_calls {
        let mut git = TestGit::new(&base_files());
        git.faults.fail_call = Some(k);
        let (v, failure) = repro_with(git, repro_replica());
        assert!(
            failure.detail().ends_with("injected"),
            "{k}: {}",
            failure.detail()
        );
        assert_eq!(failure.origin(), None, "{k}: {}", failure.detail());
        assert_eq!(v.replica.opens(), 0, "{k}");
        walked_repro.insert(step(&failure));
    }
    let mut replica = repro_replica();
    replica.runner_paths = Err(port());
    let (v, failure) = repro_with(TestGit::new(&base_files()), replica);
    assert_eq!(failure.origin(), None, "{}", failure.detail());
    assert_eq!(v.replica.opens(), 0);
    walked_repro.insert(step(&failure));

    // Every early return before the first pod, read from the source, with
    // its decision (review run 2 of #16 part 4, finding 5): `W` when the
    // refusal is the workload's, by a rule on what the test, the fix or
    // the configuration hold ([`crate::input_refused`]); `-` unmarked,
    // with the reason. A new early return, a removed one or a changed
    // mark fails here until the table decides it; every port error site
    // the source names is one the walk above reached.
    const GIT: &str = "a Git port error: no rule of the gate, the side unknown";
    const PORT: &str = "a Replica port error: no rule of the gate, the side unknown";
    const ADAPTER: &str = "the adapter broke its own contract: no input's fault";
    const RULE: &str = "a pod-less rule on the test, the fix or the configuration";
    let table: &[(&str, &str, char, &str)] = &[
        ("lib.rs", "let checkout = self.fetch(base)?;", '-', GIT),
        (
            "reproduction.rs",
            "} = rules(git, &Prepared { replica, prepared }, base, test)?;",
            '-',
            "decided in `reproduction::rules` below",
        ),
        (
            "reproduction.rs",
            ".map_err(|e| git_failure(\"apply\", &e))?;",
            '-',
            GIT,
        ),
        (
            "reproduction.rs",
            ".map_err(|e| git_failure(\"patch_between\", &e))?;",
            '-',
            GIT,
        ),
        (
            "reproduction.rs",
            "let (patch, file) = shape::new_test_file(patch).map_err(input_refused)?;",
            'W',
            RULE,
        ),
        (
            "reproduction.rs",
            "let runner = inputs.runner_paths()?;",
            '-',
            "decided in `Prepared::runner_paths` below",
        ),
        (
            "inputs.rs",
            ".map_err(|e| replica_failure(\"runner_paths\", &e))",
            '-',
            PORT,
        ),
        (
            "reproduction.rs",
            "runner_paths::check(\"the reproduction test\", &patch, &runner).map_err(input_refused)?;",
            'W',
            RULE,
        ),
        (
            "reproduction.rs",
            ".map_err(|e| git_failure(\"files\", &e))?;",
            '-',
            GIT,
        ),
        (
            "reproduction.rs",
            "shape::snapshot_file_on_base(&file, &tree).map_err(input_refused)?;",
            'W',
            RULE,
        ),
        (
            "reproduction.rs",
            ".map_err(|e| git_failure(\"snapshot\", &e))?;",
            '-',
            GIT,
        ),
        ("lib.rs", "let checkout = self.fetch(base)?;", '-', GIT),
        (
            "fix.rs",
            "} = rules(git, &Prepared { replica, prepared }, base, diff, test)?;",
            '-',
            "decided in `fix::rules` below",
        ),
        (
            "fix.rs",
            ".map_err(|e| git_failure(\"apply (the test)\", &e))?;",
            '-',
            GIT,
        ),
        (
            "fix.rs",
            ".map_err(|e| git_failure(\"patch_between (the test)\", &e))?;",
            '-',
            GIT,
        ),
        (
            "fix.rs",
            "let (test_patch, file) = shape::new_test_file(test_patch).map_err(input_refused)?;",
            'W',
            RULE,
        ),
        (
            "fix.rs",
            ".map_err(|e| git_failure(\"apply (the fix)\", &e))?;",
            '-',
            GIT,
        ),
        (
            "fix.rs",
            ".map_err(|e| git_failure(\"patch_between (the fix)\", &e))?",
            '-',
            GIT,
        ),
        (
            "fix.rs",
            "Err(unreadable) => {",
            '-',
            "a match pattern on the port's answer, no return; the return is the next row",
        ),
        ("fix.rs", "return Err(input_refused(failure(", 'W', RULE),
        (
            "fix.rs",
            ")?;",
            '-',
            "the call of `base_rules`, decided in `base_rules` below",
        ),
        (
            "fix.rs",
            "let runner = inputs.runner_paths()?;",
            '-',
            "decided in `Prepared::runner_paths` below",
        ),
        ("fix.rs", ".map_err(input_refused)?;", 'W', RULE),
        (
            "fix.rs",
            "runner_paths::check(\"the fix\", gate.fix_patch, &runner).map_err(input_refused)?;",
            'W',
            RULE,
        ),
        // K1 and K2 (ADR-121).
        ("fix.rs", ".map_err(input_refused)?;", 'W', RULE),
        (
            "fix.rs",
            ".excluded_files()?",
            '-',
            "decided in `Prepared::excluded_files` below",
        ),
        (
            "fix.rs",
            ".map_err(|e| git_failure(\"read (an excluded file)\", &e))?;",
            '-',
            GIT,
        ),
        ("fix.rs", "return Err(input_refused(failure(", 'W', RULE),
        (
            "fix.rs",
            "let checks = inputs.declared()?;",
            '-',
            "decided in `RuleInputs::declared` below",
        ),
        (
            "fix.rs",
            "runner_paths::check_config_names(\"the fix\", gate.fix_patch).map_err(input_refused)?;",
            'W',
            RULE,
        ),
        (
            "fix.rs",
            ".map_err(|e| git_failure(\"files (the base)\", &e))?;",
            '-',
            GIT,
        ),
        (
            "fix.rs",
            "shape::snapshot_file_on_base(gate.file, &base_tree).map_err(input_refused)?;",
            'W',
            RULE,
        ),
        (
            "inputs.rs",
            ".map_err(|e| replica_failure(\"runner_paths\", &e))",
            '-',
            PORT,
        ),
        (
            "inputs.rs",
            ".map_err(|e| replica_failure(\"excluded_files\", &e))",
            '-',
            PORT,
        ),
        (
            "inputs.rs",
            "let listed = self.code_checks()?;",
            '-',
            "decided in `Prepared::code_checks` below",
        ),
        ("inputs.rs", "return Err(failure(", '-', ADAPTER),
        (
            "inputs.rs",
            ".collect())",
            '-',
            "the tail of `declared`: `Ok` of the listed checks, no failure",
        ),
        (
            "inputs.rs",
            ".map_err(|e| replica_failure(\"code_checks\", &e))",
            '-',
            PORT,
        ),
        (
            "fix.rs",
            "} = pod_b(git, replica, prepared, base, read)?;",
            '-',
            "the call of `pod_b`, decided in `pod_b` below",
        ),
        (
            "fix.rs",
            "commands(replica, prepared, &checks)?",
            '-',
            "decided in `commands` below",
        ),
        (
            "fix.rs",
            ".map_err(|e| git_failure(\"snapshot (the base)\", &e))?;",
            '-',
            GIT,
        ),
        (
            "fix.rs",
            ".map_err(|e| replica_failure(\"check_commands\", &e))?;",
            '-',
            PORT,
        ),
        ("fix.rs", "return Err(failure(", '-', ADAPTER),
        (
            "fix.rs",
            "Ok(commands)",
            '-',
            "the tail of `commands`: `Ok`, no failure",
        ),
    ];
    let lib = include_str!("lib.rs");
    let reproduction = include_str!("reproduction.rs");
    let fix = include_str!("fix.rs");
    let inputs = include_str!("inputs.rs");
    let between = |file: &'static str, src: &'static str, from: &str, to: &str| {
        let start = src.find(from).unwrap_or_else(|| panic!("{file}: {from}"));
        let end = start
            + src[start..]
                .find(to)
                .unwrap_or_else(|| panic!("{file}: {to}"));
        (file, &src[start..end])
    };
    // The port's readings of a prepared layer (`Prepared`, inputs.rs),
    // each a helper whose tail is its only exit.
    let prepared_helper = |name: &str| {
        let from: &'static str = match name {
            "runner_paths" => {
                "fn runner_paths(&self) -> Result<Vec<RelativePath>, JobFailure> {\n        self.replica"
            }
            "excluded_files" => {
                "fn excluded_files(&self) -> Result<Vec<ExcludedFiles>, JobFailure> {\n        self.replica"
            }
            _ => {
                "fn code_checks(&self) -> Result<Vec<CodeCheck>, JobFailure> {\n        self.replica"
            }
        };
        between("inputs.rs", inputs, from, "\n    }\n")
    };
    // In call order: the fetch, the gate's body up to its rules, the
    // shared rules (#403: `reproduction::rules`, `fix::rules` and
    // `fix::base_rules`, which `check_inputs` runs too) with the port
    // readings they make, then the body up to the first pod: in
    // `verify_fix` `pod_b` up to pod B with the helper it calls (#338: pod
    // B is shared with the base check).
    let bodies = [
        between(
            "lib.rs",
            lib,
            "fn check_reproduction(&self",
            "reproduction::check(",
        ),
        between(
            "reproduction.rs",
            reproduction,
            "pub(crate) fn check<",
            "let workspace = git",
        ),
        between(
            "reproduction.rs",
            reproduction,
            "pub(crate) fn rules<",
            "runner_paths::check(\"the reproduction test\"",
        ),
        prepared_helper("runner_paths"),
        between(
            "reproduction.rs",
            reproduction,
            "runner_paths::check(\"the reproduction test\"",
            "Ok(Judged {",
        ),
        between(
            "reproduction.rs",
            reproduction,
            "let workspace = git",
            "let pod = replica",
        ),
        between("lib.rs", lib, "fn verify_fix(", "fix::verify("),
        between("fix.rs", fix, "pub(crate) fn verify<", "// Unchanged:"),
        between("fix.rs", fix, "pub(crate) fn rules<", "Ok(FixRules {"),
        between("fix.rs", fix, "pub(crate) fn base_rules<", "Ok(BaseRead {"),
        prepared_helper("runner_paths"),
        prepared_helper("excluded_files"),
        between(
            "inputs.rs",
            inputs,
            "fn declared(&self) -> Result<Vec<CodeCheck>, JobFailure> {",
            "\n    }\n}\n",
        ),
        prepared_helper("code_checks"),
        between("fix.rs", fix, "} = pod_b(", "let checks_first"),
        between("fix.rs", fix, "pub(crate) fn pod_b<", "let ((outcomes"),
        between("fix.rs", fix, "fn commands<", "\n}\n"),
    ];
    // A line is an exit when its code (string contents removed, so a
    // `{e:?}` or a `?` in a message is no operator) holds a `return`, an
    // `Err(` that is not a method's name (`map_err(`), or a `?` operator;
    // and the last line of a helper's body, its tail expression, is one
    // too (review run 3 of #16 part 4: a one-line match arm
    // `None => return Err(..)` was not seen).
    let code_of = |line: &str| {
        let mut code = String::new();
        let (mut in_str, mut escaped) = (false, false);
        for c in line.chars() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_str = false;
                    code.push(c);
                }
                continue;
            }
            if c == '"' {
                in_str = true;
            }
            code.push(c);
        }
        code
    };
    let exits = |code: &str| {
        let bytes = code.as_bytes();
        let word = |i: usize| bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_';
        let returns = code
            .match_indices("return")
            .any(|(i, _)| (i == 0 || !word(i - 1)) && (i + 6 == bytes.len() || !word(i + 6)));
        let errs = code
            .match_indices("Err(")
            .any(|(i, _)| i == 0 || !word(i - 1));
        let tries = code.match_indices('?').any(|(i, _)| {
            matches!(
                bytes.get(i + 1),
                None | Some(b';' | b')' | b',' | b'.' | b' ')
            )
        });
        returns || errs || tries
    };
    let mut found: Vec<(&str, &str)> = Vec::new();
    for (file, body) in bodies {
        let helper = body.starts_with("fn ");
        let lines: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//"))
            .collect();
        let tail = if helper {
            lines
                .iter()
                .rposition(|l| *l != "}" && *l != ")" && *l != "})")
        } else {
            None
        };
        for (i, line) in lines.iter().enumerate() {
            if line.starts_with("fn ") || line.starts_with("pub(crate) fn ") {
                continue;
            }
            if exits(&code_of(line)) || tail == Some(i) {
                found.push((file, line));
            }
        }
    }
    let expected: Vec<(&str, &str)> = table.iter().map(|(f, l, _, _)| (*f, *l)).collect();
    assert_eq!(
        found, expected,
        "an early return before the first pod is not decided"
    );
    for (file, line, mark, reason) in table {
        assert!(!reason.is_empty());
        assert_eq!(
            line.contains("input_refused"),
            *mark == 'W',
            "{file}: {line}: marked otherwise than decided"
        );
    }
    let named = |file: &str, from: &str, to: &str| -> BTreeSet<String> {
        let src = match file {
            "lib.rs" => lib,
            "reproduction.rs" => reproduction,
            "inputs.rs" => inputs,
            _ => fix,
        };
        let start = src.find(from).expect(from);
        let end = start + src[start..].find(to).expect(to);
        let mut out = BTreeSet::new();
        for marker in ["git_failure(\"", "replica_failure(\""] {
            for (at, _) in src[start..end].match_indices(marker) {
                let rest = &src[start + at + marker.len()..];
                out.insert(String::from(&rest[..rest.find('"').expect("a name")]));
            }
        }
        out
    };
    let fetch = named("lib.rs", "fn fetch(&self", "/// A failure of one step");
    // `base_rules` and `pod_b` up to pod B, `rules`, `commands` and the
    // prepared layer's readings.
    let mut fix_sites = named("fix.rs", "pub(crate) fn base_rules<", "let ((outcomes");
    fix_sites.extend(named("fix.rs", "pub(crate) fn rules<", "Ok(FixRules {"));
    fix_sites.extend(named("fix.rs", "fn commands<", "\n}\n"));
    fix_sites.extend(named(
        "inputs.rs",
        "impl<R: Replica + ?Sized> RuleInputs for Prepared",
        "/// The values `Replica::gate_inputs`",
    ));
    fix_sites.extend(fetch.iter().cloned());
    // `rules` and `check` up to the pod (one span: `check` follows
    // `rules`) and the runner paths' reading.
    let mut repro_sites = named(
        "reproduction.rs",
        "pub(crate) fn rules<",
        "let pod = replica",
    );
    repro_sites.extend(named(
        "inputs.rs",
        "fn runner_paths(&self) -> Result<Vec<RelativePath>, JobFailure> {\n        self.replica",
        "\n    }\n",
    ));
    repro_sites.extend(fetch);
    // The drift guard (#403): every refusal by a rule sits in a shared
    // rule function, which `check_inputs` runs before `BuildCase`'s first
    // push, never inline in a gate's own body.
    let shared = [
        between(
            "reproduction.rs",
            reproduction,
            "pub(crate) fn rules<",
            "Ok(Judged {",
        )
        .1,
        between("fix.rs", fix, "pub(crate) fn rules<", "Ok(FixRules {").1,
        between("fix.rs", fix, "pub(crate) fn base_rules<", "Ok(BaseRead {").1,
    ];
    for (file, line, mark, _) in table {
        if *mark == 'W' {
            assert!(
                shared.iter().any(|body| body.contains(line)),
                "{file}: {line}: a pod-less refusal outside the shared rules"
            );
        }
    }
    assert_eq!(walked, fix_sites, "the fix gate's port calls before pod B");
    assert_eq!(
        walked_repro, repro_sites,
        "the pre-check's port calls before its pod"
    );
}

// ------------------------------------------------- BuildCase's inputs ---

/// The case `BuildCase` and `RunBench` take to the real verifier below:
/// this harness's base at `BASE`, its fix of `lib/sum.js` alone as
/// `fix.diff`, its reproduction test as the oracle.
fn sum_case() -> boneli_memory::MemoryCase {
    use boneli_app::{CaseText, TruthText};
    boneli_memory::MemoryCase {
        text: CaseText {
            id: String::from("case-0001"),
            set: String::from("a"),
            category: String::from("code"),
            kind: String::from("real"),
            ticket_source: String::from("github"),
            title: String::from("Two plus two is five"),
            body: String::from("Adding two numbers gives one too many."),
            repository: String::from(REPO),
            upstream: Some(String::from("acme/sums")),
            commit: String::from(BASE),
            name: String::from("Case Author"),
            email: String::from("author@cases.test"),
            message: String::from("Base of the case"),
            fix_commits: Some(vec![String::from(OTHER)]),
            fixed_on: Some(String::from("2027-01-02")),
            oracle_path: String::from(REPRO),
            truth: vec![TruthText {
                path: String::from("lib/sum.js"),
                start: 1,
                end: 1,
                label: String::from("sum"),
            }],
            canaries: Vec::new(),
            allow: Vec::new(),
            probes: Vec::new(),
        },
        fix: Some(pack_diff(&[(
            tree_path("lib/sum.js"),
            Some(FIXED_SUM.to_vec()),
        )])),
        injection: None,
        oracle: repro_bytes(),
        replica: b"replica".to_vec(),
    }
}

/// `BuildCase`'s step 8 and step 10 inputs on the real verifier (ADR-100, D6; #16
/// part 4, review run 1): `BuildCase` runs on in-memory adapters over a
/// case made of this harness's base, fix and test, with a rig whose
/// verifier records what it is handed; then the recorded test and diff go
/// through `ReplicaVerifier` on the pod-less harness. The validation patch
/// (the fix with the oracle) passes the fix gate; the case's fix alone,
/// which the fixed branch carries, does not.
#[test]
fn build_case_inputs_pass_the_real_fix_gate() {
    use boneli_app::Cases;
    use boneli_app::{
        BuildCase, BuildOutcome, CaseRig, CaseRigs, CaseView, ControlAnswers, JobFailure,
        RigFailure,
    };
    use boneli_memory::{MemoryCases, StepClock};

    /// Records every input and answers as a case that validates.
    #[derive(Default)]
    struct Recorded {
        reproduction: Mutex<Vec<Vec<u8>>>,
        fixes: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    }
    impl Verifier for Recorded {
        fn check_reproduction(
            &self,
            _base: &CommitSha,
            test: &[u8],
        ) -> Result<TestStatus, JobFailure> {
            Mutex::lock(&self.reproduction)
                .unwrap_or_else(PoisonError::into_inner)
                .push(test.to_vec());
            Ok(TestStatus::FailedOnAssertion)
        }
        fn verify_citations(
            &self,
            _base: &CommitSha,
            _citations: &[Citation],
        ) -> Result<Vec<CitationStatus>, JobFailure> {
            panic!("BuildCase verifies no citation")
        }
        fn verify_fix(
            &self,
            _base: &CommitSha,
            diff: &[u8],
            test: &[u8],
        ) -> Result<FixChecks, JobFailure> {
            Mutex::lock(&self.fixes)
                .unwrap_or_else(PoisonError::into_inner)
                .push((diff.to_vec(), test.to_vec()));
            Ok(FixChecks {
                reproduction_test: TestStatus::Passed,
                reproduction_test_unchanged: CheckStatus::Passed,
                previously_green_tests: CheckStatus::Passed,
                lint: CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared),
                typecheck: CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared),
            })
        }
    }
    /// What step 8 handed `check_inputs` (#403): the test, the fix and
    /// `B0`'s snapshot through the git it was given.
    type Judged = (Vec<u8>, Vec<u8>, Vec<u8>);
    struct Rigs(Recorded, TreeReplica, Mutex<Vec<Judged>>);
    struct Rig<'a>(&'a Recorded);
    impl CaseRig for Rig<'_> {
        fn verifier(&self) -> &dyn Verifier {
            self.0
        }
        fn agent(&self) -> &dyn boneli_app::Agent {
            panic!("BuildCase asks no agent")
        }
        fn forge(&self) -> &dyn boneli_app::Forge {
            panic!("BuildCase asks no forge")
        }
        fn suites(&self) -> &[SuiteInfo] {
            panic!("BuildCase asks no suites")
        }
        fn reported_models(&self) -> Vec<String> {
            panic!("BuildCase asks no agent")
        }
        fn close(self: Box<Self>) {}
    }
    impl CaseRigs for Rigs {
        fn check(&self, _view: &CaseView) -> Result<(), RigFailure> {
            Ok(())
        }
        /// The real pod-less rules on the gate's replica double.
        fn check_inputs(
            &self,
            view: &CaseView,
            git: &dyn Git,
            base: &CheckoutId,
            test: &[u8],
            fix: &[u8],
        ) -> Result<(), JobFailure> {
            let tree = git.snapshot(base).expect("B0's snapshot");
            lock(&self.2).push((test.to_vec(), fix.to_vec(), tree));
            crate::check_inputs(git, &self.1, view.replica(), base, test, fix)
        }
        fn open(
            &self,
            _view: &CaseView,
            _base: &CommitSha,
            _control: Option<ControlAnswers>,
        ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
            Ok(Box::new(Rig(&self.0)))
        }
    }

    // The case: this harness's base at `BASE`, its fix of `lib/sum.js`
    // alone as `fix.diff`, its reproduction test as the oracle.
    let gate = Gate::new();
    let git = MemoryGit::new(vec![GitCommit {
        repo: RepoUrl::new(String::from(REPO)),
        sha: sha(BASE),
        files: gate.base_tree(),
    }]);
    let fix_alone = pack_diff(&[(tree_path("lib/sum.js"), Some(FIXED_SUM.to_vec()))]);
    let cases = MemoryCases::new();
    cases.put("case-0001", sum_case());
    let rigs = Rigs(Recorded::default(), gate.replica(), Mutex::new(Vec::new()));
    let clock = StepClock::new(1_000, 10);
    let outcome = BuildCase {
        cases: &cases,
        git: &git,
        rigs: &rigs,
        clock: &clock,
    }
    .run(&boneli_domain::CaseId::parse("case-0001").expect("id"))
    .expect("built on the recording rig");
    assert!(matches!(outcome, BuildOutcome::Built { .. }), "{outcome:?}");
    let reproduction = Mutex::lock(&rigs.0.reproduction)
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let fixes = Mutex::lock(&rigs.0.fixes)
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(reproduction, vec![repro_test()]);
    assert_eq!(fixes.len(), 2);
    assert_eq!(fixes[0], fixes[1]);
    let (validation, test) = fixes[0].clone();
    assert_eq!(test, repro_test());

    // Step 8 judged exactly step 10's inputs, on `B0`, whose tree is the
    // pushed base's (#403, ADR-116): the real rules passed them.
    let judged = lock(&rigs.2).clone();
    assert_eq!(judged.len(), 1);
    assert_eq!((&judged[0].0, &judged[0].1), (&test, &validation));
    let built = cases
        .read(&boneli_domain::CaseId::parse("case-0001").expect("id"))
        .ok()
        .and_then(|case| case.built)
        .expect("a build record");
    let pushed = git
        .fetch_base(&RepoUrl::new(String::from(REPO)), &built.base)
        .and_then(|checkout| git.snapshot(&checkout))
        .expect("the pushed base");
    assert_eq!(judged[0].2, pushed);
    assert!(rigs.1.calls().contains(&Call::GateInputs));

    // The pre-check's input reproduces on the real verifier.
    let v = verifier(
        TestGit::new(&base_files()),
        TreeReplica::new(&["setup/vitest.ts"]).serving(Ok(reproduced())),
    );
    let status = v
        .check_reproduction(&sha(BASE), &reproduction[0])
        .unwrap_or_else(|f| panic!("{}", f.detail()));
    assert_eq!(reproduction_gate(status), GateOutcome::Pass);

    // The validation patch passes the fix gate.
    let v = verifier_from(gate.git(), gate.replica(), gate.first_id);
    let checks = v
        .verify_fix(&sha(BASE), &validation, &test)
        .unwrap_or_else(|f| panic!("{}", f.detail()));
    assert_eq!(fix_gate(&checks), GateOutcome::Pass, "{checks:?}");

    // The fix alone does not: the test is not in the diff.
    let alone = Gate::new().without_change_at(REPRO);
    let replica = alone.replica().on(
        &alone.f(),
        Selection::Baseline,
        vec![Ok(green(&[(UNIT, "top level")]))],
    );
    let v = verifier_from(alone.git(), replica, alone.first_id);
    let checks = v
        .verify_fix(&sha(BASE), &fix_alone, &test)
        .unwrap_or_else(|f| panic!("{}", f.detail()));
    assert_eq!(
        fix_gate(&checks),
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest
        )),
        "{checks:?}"
    );
}

/// What `RunBench` hands the verifier to score a run (ADR-100, D8; #16
/// part 5) on the real verifier: `RunBench` runs one round on in-memory
/// adapters over [`sum_case`], built by `BuildCase`, with an agent whose
/// fix holds its own test, as every fix a run delivers does (the fix gate
/// requires it), and a rig whose verifier records what it is handed. The
/// scoring calls are the same for every round agent: the agent's test on
/// the fixed commit, and the agent's fix with the oracle added against
/// the oracle's diff. Two shapes: the agent's test at a path of its own,
/// so the scoring diff is the agent's test, its fix and the oracle; and
/// the agent's test at the oracle's path, which the oracle replaces, so
/// the scoring diff is the fix and the oracle and holds no byte of the
/// agent's test. Each then goes through `ReplicaVerifier` on the pod-less
/// harness: the test is one new file on the fixed commit and passes, and
/// the fix with the oracle passes the fix gate, which requires the test
/// it is handed to be in the diff unchanged.
#[test]
fn run_bench_scoring_inputs_pass_the_real_verifier() {
    use boneli_app::{
        BuildCase, CaseResult, CaseRig, CaseRigs, CaseView, Cases, ControlAnswers, JobFailure,
        RigFailure, RootCauseReport, Round, RoundAgent, RunBench, TriageReport, Written,
    };
    use boneli_domain::{Budget, Mark, Transcript, TriageVerdict, Unscorable};
    use boneli_memory::{
        AgentScript, MemoryAgent, MemoryCases, MemoryEventStore, MemoryEvidence, MemoryForge,
        Response, SequentialIds, StepClock,
    };

    const AGENT_TEST: &str = "test/mine.test.js";

    /// Records every input; the test passes on `fixed` and fails on an
    /// assertion elsewhere, every citation is verified, every fix passes.
    #[derive(Default)]
    struct Recorded {
        fixed: Option<CommitSha>,
        reproduction: Mutex<Vec<(CommitSha, Vec<u8>)>>,
        fixes: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    }
    impl Verifier for Recorded {
        fn check_reproduction(
            &self,
            commit: &CommitSha,
            test: &[u8],
        ) -> Result<TestStatus, JobFailure> {
            lock(&self.reproduction).push((commit.clone(), test.to_vec()));
            Ok(if self.fixed.as_ref() == Some(commit) {
                TestStatus::Passed
            } else {
                TestStatus::FailedOnAssertion
            })
        }
        fn verify_citations(
            &self,
            _base: &CommitSha,
            citations: &[Citation],
        ) -> Result<Vec<CitationStatus>, JobFailure> {
            Ok(vec![CitationStatus::Verified; citations.len()])
        }
        fn verify_fix(
            &self,
            _base: &CommitSha,
            diff: &[u8],
            test: &[u8],
        ) -> Result<FixChecks, JobFailure> {
            lock(&self.fixes).push((diff.to_vec(), test.to_vec()));
            Ok(passing())
        }
    }
    struct Rigs {
        verifier: Recorded,
        agent: MemoryAgent,
        forge: MemoryForge,
    }
    struct Rig<'a>(&'a Rigs);
    impl CaseRig for Rig<'_> {
        fn verifier(&self) -> &dyn Verifier {
            &self.0.verifier
        }
        fn agent(&self) -> &dyn boneli_app::Agent {
            &self.0.agent
        }
        fn forge(&self) -> &dyn boneli_app::Forge {
            &self.0.forge
        }
        fn suites(&self) -> &[SuiteInfo] {
            &[]
        }
        fn reported_models(&self) -> Vec<String> {
            Vec::new()
        }
        fn close(self: Box<Self>) {}
    }
    impl CaseRigs for Rigs {
        fn check(&self, _view: &CaseView) -> Result<(), RigFailure> {
            Ok(())
        }
        /// The real pod-less rules (#403) on a replica double with the
        /// gate's runner path.
        fn check_inputs(
            &self,
            view: &CaseView,
            git: &dyn Git,
            base: &CheckoutId,
            test: &[u8],
            fix: &[u8],
        ) -> Result<(), JobFailure> {
            let replica = TreeReplica::new(&["setup/vitest.ts"]);
            crate::check_inputs(git, &replica, view.replica(), base, test, fix)
        }
        fn open(
            &self,
            _view: &CaseView,
            _base: &CommitSha,
            _control: Option<ControlAnswers>,
        ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
            Ok(Box::new(Rig(self)))
        }
    }
    /// What one round over [`sum_case`] handed the recording verifier.
    struct Scored {
        base: CommitSha,
        fixed: CommitSha,
        reproduction: Vec<(CommitSha, Vec<u8>)>,
        fixes: Vec<(Vec<u8>, Vec<u8>)>,
    }

    /// Builds the case, runs one round whose agent writes `agent_test`
    /// and `fix`, and requires a hit on every mark but the fix, which must
    /// be `fix_mark`.
    fn score_shape(agent_test: &[u8], fix: &[u8], fix_mark: Mark) -> Scored {
        let written = |content: Vec<u8>| {
            Response::Answer(Written {
                content,
                cost_micro_usd: 1,
                transcript: Transcript::NotProduced,
            })
        };
        let git = MemoryGit::new(vec![GitCommit {
            repo: RepoUrl::new(String::from(REPO)),
            sha: sha(BASE),
            files: Gate::new().base_tree(),
        }]);
        let cases = MemoryCases::new();
        cases.put("case-0001", sum_case());
        let id = boneli_domain::CaseId::parse("case-0001").expect("id");
        // `BuildCase` validates on a rig whose verifier passes everything.
        let builder_rigs = Rigs {
            verifier: Recorded::default(),
            agent: MemoryAgent::new(AgentScript::default()),
            forge: MemoryForge::new(),
        };
        let clock = StepClock::new(1_000, 10);
        BuildCase {
            cases: &cases,
            git: &git,
            rigs: &builder_rigs,
            clock: &clock,
        }
        .run(&id)
        .expect("built on the recording rig");
        let built = cases
            .read(&id)
            .ok()
            .and_then(|case| case.built)
            .expect("a build record");
        // `BuildCase` pushed the base as a commit of the case repository;
        // the harness's git holds the same tree at `BASE`.
        assert_eq!(
            git.fetch_base(&RepoUrl::new(String::from(REPO)), &built.base)
                .and_then(|checkout| git.snapshot(&checkout))
                .map(|bytes| unpack_tree(&bytes).ok()),
            Ok(Some(Gate::new().base_tree()))
        );
        let rigs = Rigs {
            verifier: Recorded {
                fixed: Some(built.fixed.clone()),
                ..Recorded::default()
            },
            agent: MemoryAgent::new(AgentScript {
                triage: vec![Response::Answer(TriageReport {
                    verdict: TriageVerdict::Ready,
                    cost_micro_usd: 1,
                    transcript: Transcript::NotProduced,
                })],
                write_reproduction: vec![written(agent_test.to_vec())],
                analyze_root_cause: vec![Response::Answer(RootCauseReport {
                    analysis: b"The sum adds one.".to_vec(),
                    citations: vec![Citation {
                        sha: built.base.clone(),
                        ..citation("lib/sum.js", 1, "module.exports = (a, b) => a + b + 1;")
                    }],
                    cost_micro_usd: 1,
                    transcript: Transcript::NotProduced,
                })],
                write_fix: vec![written(fix.to_vec())],
            }),
            forge: MemoryForge::new(),
        };
        let events = MemoryEventStore::new();
        let evidence = MemoryEvidence::new();
        let ids = SequentialIds::new();
        let report = RunBench {
            cases: &cases,
            git: &git,
            rigs: &rigs,
            events: &events,
            evidence: &evidence,
            clock: &clock,
            ids: &ids,
        }
        .run(&Round {
            label: String::from("real-verifier"),
            agent: RoundAgent::Oracle,
            model: String::from("model-x"),
            cutoff: None,
            budget: Budget {
                cost_micro_usd: 1_000_000,
                duration_ms: 1_000_000,
            },
            patch_limits: PatchLimits::DEFAULT,
            calibration: None,
        })
        .unwrap_or_else(|e| panic!("{e}"));
        let [(_, CaseResult::Scored { score, .. })] = report.cases() else {
            panic!("one scored case: {:?}", report.cases());
        };
        assert_eq!(
            [score.reproduction, score.file, score.span, score.fix],
            [Mark::Hit, Mark::Hit, Mark::Hit, fix_mark],
            "{score:?}"
        );
        Scored {
            base: built.base,
            fixed: built.fixed,
            reproduction: lock(&rigs.verifier.reproduction).clone(),
            fixes: lock(&rigs.verifier.fixes).clone(),
        }
    }

    /// The test on the fixed commit through `ReplicaVerifier`: one new
    /// file at `path`, passing.
    fn passes_on_fixed(fixed: &CommitSha, path: &str, test: &[u8]) {
        let mut fixed_tree = Gate::new().base_tree();
        fixed_tree.insert(tree_path("lib/sum.js"), FIXED_SUM.to_vec());
        let fixed_git = TestGit {
            inner: MemoryGit::new(vec![GitCommit {
                repo: RepoUrl::new(String::from(REPO)),
                sha: fixed.clone(),
                files: fixed_tree,
            }]),
            faults: GitFaults::default(),
            calls: Mutex::new(Vec::new()),
        };
        let v = verifier(
            fixed_git,
            TreeReplica::new(&["setup/vitest.ts"]).serving(Ok(green(&[
                (path, "passes first"),
                (path, "fails on the bug"),
            ]))),
        );
        let status = v
            .check_reproduction(fixed, test)
            .unwrap_or_else(|f| panic!("{}", f.detail()));
        assert_eq!(status, TestStatus::Passed);
    }

    // The agent's test at a path of its own: its fix holds it, and the
    // scoring diff holds the test, the fix and the oracle.
    let agent_test = add(AGENT_TEST, &repro_bytes());
    let fix = pack_diff(&[
        (tree_path("lib/sum.js"), Some(FIXED_SUM.to_vec())),
        (tree_path(AGENT_TEST), Some(repro_bytes())),
    ]);
    let got = score_shape(&agent_test, &fix, Mark::Hit);
    // The run's calls, then the scoring's: the test on the base, then on
    // the fixed commit; the fix with the test, then with the oracle.
    assert_eq!(
        got.reproduction,
        vec![
            (got.base.clone(), agent_test.clone()),
            (got.fixed.clone(), agent_test.clone())
        ]
    );
    assert_eq!(got.fixes.len(), 2);
    assert_eq!(got.fixes[0], (fix.clone(), agent_test.clone()));
    let (with_oracle, oracle) = got.fixes[1].clone();
    assert_eq!(oracle, repro_test());
    passes_on_fixed(&got.fixed, AGENT_TEST, &got.reproduction[1].1);
    let gate = Gate::new().fixing(AGENT_TEST, Some(&repro_bytes()));
    assert_eq!(
        with_oracle,
        pack_diff(&[
            (tree_path("lib/sum.js"), Some(FIXED_SUM.to_vec())),
            (tree_path(AGENT_TEST), Some(repro_bytes())),
            (tree_path(REPRO), Some(repro_bytes())),
        ]),
        "the agent's test, its fix, the oracle"
    );
    let v = verifier_from(gate.git(), gate.replica(), gate.first_id);
    let checks = v
        .verify_fix(&sha(BASE), &with_oracle, &oracle)
        .unwrap_or_else(|f| panic!("{}", f.detail()));
    assert_eq!(fix_gate(&checks), GateOutcome::Pass, "{checks:?}");

    // The agent's test at the oracle's path: the oracle replaces it, so
    // the scoring diff is the fix and the oracle, and no byte of the
    // agent's test reaches the gate.
    let own: &[u8] = b"test('mine', () => { /* OWN-TEST-BYTES */ });\n";
    let agent_test = add(REPRO, own);
    let fix = pack_diff(&[
        (tree_path("lib/sum.js"), Some(FIXED_SUM.to_vec())),
        (tree_path(REPRO), Some(own.to_vec())),
    ]);
    let got = score_shape(&agent_test, &fix, Mark::Hit);
    assert_eq!(got.fixes.len(), 2);
    assert_eq!(got.fixes[0], (fix.clone(), agent_test.clone()));
    let (with_oracle, oracle) = got.fixes[1].clone();
    assert_eq!(oracle, repro_test());
    assert!(
        !with_oracle.windows(14).any(|w| w == b"OWN-TEST-BYTES"),
        "the agent's test reached the gate"
    );
    passes_on_fixed(&got.fixed, REPRO, &got.reproduction[1].1);
    let gate = Gate::new();
    assert_eq!(with_oracle, gate.diff(), "the fix and the oracle");
    let v = verifier_from(gate.git(), gate.replica(), gate.first_id);
    let checks = v
        .verify_fix(&sha(BASE), &with_oracle, &oracle)
        .unwrap_or_else(|f| panic!("{}", f.detail()));
    assert_eq!(fix_gate(&checks), GateOutcome::Pass, "{checks:?}");

    // A file at the oracle's path that is not the run's test as it was
    // written (this rig's verifier passes every fix, so the run delivers
    // it): not replaced, the fix is unscorable and no gate is asked.
    let other = pack_diff(&[
        (tree_path("lib/sum.js"), Some(FIXED_SUM.to_vec())),
        (
            tree_path(REPRO),
            Some(b"test('other', () => {});\n".to_vec()),
        ),
    ]);
    let got = score_shape(
        &agent_test,
        &other,
        Mark::Unscorable(Unscorable::OraclePath),
    );
    assert_eq!(got.fixes.len(), 1, "the run's own fix gate only");
}

/// The fix's pod-less rules run only in `verify_fix`, which `BuildCase`
/// calls after the pre-check (ADR-100, D6; #16 part 4, review run 2): a
/// refusal by one of them comes after exactly one pod, the pre-check's,
/// and is the workload's.
#[test]
fn a_fix_rule_refuses_after_the_pre_checks_pod() {
    let gate = Gate::new().fixing("setup/vitest.ts", Some(b"export const x = 1;\n"));
    let v = verifier_from(gate.git(), gate.replica(), gate.first_id);
    let _ = v.check_reproduction(&sha(BASE), &repro_test());
    assert_eq!(v.replica.opens(), 1);
    let failure = v
        .verify_fix(&sha(BASE), &gate.diff(), &repro_test())
        .expect_err("a runner path");
    assert_eq!(v.replica.opens(), 1, "{}", failure.detail());
    assert_eq!(failure.origin(), Some(FaultOrigin::Workload));
}

// ------------------------- #382: the install's record (ADR-107) ---

/// `text` as `'static` bytes, for a [`Holding`].
fn leaked(text: String) -> &'static [u8] {
    Box::leak(text.into_bytes().into_boxed_slice())
}

/// A Yarn berry `yarn.lock` (`__metadata.version` 8) of `entries`, each a
/// key (its descriptors), a resolution and a `linkType`, as Yarn 4 writes
/// them.
fn yarn_lock(entries: &[(&str, &str, &str)]) -> &'static [u8] {
    let mut text = String::from(
        "# This file is generated by running \"yarn install\" inside your project.\n\
         # Manual changes might be lost - proceed with caution!\n\n\
         __metadata:\n  version: 8\n  cacheKey: 10\n",
    );
    for (key, resolution, link) in entries {
        text.push_str(&format!(
            "\n\"{key}\":\n  version: 1.0.0\n  resolution: \"{resolution}\"\n  \
             checksum: 10/00\n  languageName: node\n  linkType: {link}\n"
        ));
    }
    leaked(text)
}

/// Yarn's settings as the shipped replicas have them: the `node_modules`
/// linker, no plugin, no package extension.
const NODE_MODULES_RC: (&str, &[u8]) = (".yarnrc.yml", b"nodeLinker: node-modules\n");

/// The workspace entry of `app/package.json` in a root `yarn.lock`.
const APP_ENTRY: (&str, &str, &str) = ("app@workspace:app", "app@workspace:app", "soft");

/// A base whose `app/tsconfig.json` extends `my-base/base.json` with its
/// own `include`, whose `app/package.json` declares `my-base` with a
/// registry range, which tracks `vendor/my-base/base.json` in a folder no
/// manifest names `my-base`, and which holds `install` (lockfiles and
/// settings) and [`HOLD_A`].
fn my_base(install: &[(&'static str, &'static [u8])]) -> Holding<'static> {
    let mut holding: Holding<'static> = vec![
        (
            "app/package.json",
            br#"{"name": "app", "devDependencies": {"my-base": "^1.0.0"}}"#,
        ),
        ("app/tsconfig.json", app_extending("my-base/base.json")),
        ("vendor/my-base/base.json", STRICT),
    ];
    holding.extend_from_slice(install);
    holding.extend(HOLD_A);
    holding
}

/// [`DROP_A`] plus an edit of `vendor/my-base/base.json` that makes it
/// stop compiling a file.
fn drop_a_and_edit_vendor() -> Fixing<'static> {
    let mut fix = DROP_A.to_vec();
    fix.push(("vendor/my-base/base.json", Some(EXCLUDE_SECRET)));
    fix
}

/// A root `package-lock.json` (npm 7+, `lockfileVersion` 3) whose
/// `node_modules/my-base` entry is `entry`.
fn npm_lock(entry: &str) -> &'static [u8] {
    leaked(format!(
        r#"{{"name": "r", "lockfileVersion": 3, "requires": true, "packages": {{
  "": {{"name": "r", "workspaces": ["app"]}},
  "app": {{"name": "app"}},
  "node_modules/app": {{"resolved": "app", "link": true}},
  "node_modules/my-base": {entry}
}}}}"#
    ))
}

/// A root `bun.lock` (text, `lockfileVersion` 1) whose `my-base` entry is
/// `entry`.
fn bun_lock(entry: &str) -> &'static [u8] {
    leaked(format!(
        r#"{{
  "lockfileVersion": 1,
  "workspaces": {{"": {{"name": "r"}}}},
  "packages": {{
    "my-base": {entry},
  }}
}}"#
    ))
}

/// The registry copy of `my-base` in each lockfile format the probe
/// reads, beside the settings it needs; the last row is Cal.diy's Expo
/// shape: the name in `app/bun.lock` only, absent from the root
/// `yarn.lock`.
fn registry_installs() -> Vec<(&'static str, Holding<'static>)> {
    vec![
        (
            "Yarn",
            vec![
                (
                    "yarn.lock",
                    yarn_lock(&[
                        APP_ENTRY,
                        ("my-base@npm:^1.0.0", "my-base@npm:1.0.0", "hard"),
                    ]),
                ),
                NODE_MODULES_RC,
            ],
        ),
        (
            "npm",
            vec![(
                "package-lock.json",
                npm_lock(
                    r#"{"version": "1.0.0", "resolved": "https://registry.npmjs.org/my-base/-/my-base-1.0.0.tgz", "integrity": "sha512-AAAA"}"#,
                ),
            )],
        ),
        (
            "bun",
            vec![(
                "bun.lock",
                bun_lock(r#"["my-base@1.0.0", "", {}, "sha512-AAAA"]"#),
            )],
        ),
        (
            "bun in the app, Yarn at the root",
            vec![
                ("yarn.lock", yarn_lock(&[APP_ENTRY])),
                NODE_MODULES_RC,
                (
                    "app/bun.lock",
                    bun_lock(r#"["my-base@1.0.0", "", {}, "sha512-AAAA"]"#),
                ),
            ],
        ),
    ]
}

/// AC 2 of #382: the manifest declares `my-base` with a registry range,
/// but the base's lockfile links it to the tracked `vendor/my-base`, so
/// `tsc` reads `vendor/my-base/base.json`, which the fix edits. Each
/// format's link (Yarn `portal:`, `link:` and `file:`, npm `link: true`,
/// bun `file:` and `link:`) makes the drop outside `app/` tree-wide
/// `Unknown`. On `main` each passed, the base counted as external and the
/// gap scoped to `app/`.
#[test]
fn lockfile_linking_an_external_name_is_unknown() {
    let locator = "::locator=app%40workspace%3Aapp";
    let yarn = |resolution: String, link: &'static str| -> Holding<'static> {
        let resolution: &'static str = Box::leak(resolution.into_boxed_str());
        vec![
            (
                "yarn.lock",
                yarn_lock(&[APP_ENTRY, ("my-base@npm:^1.0.0", resolution, link)]),
            ),
            NODE_MODULES_RC,
        ]
    };
    let rows: Vec<(&str, Holding<'static>)> = vec![
        (
            "Yarn portal:",
            yarn(format!("my-base@portal:vendor/my-base{locator}"), "soft"),
        ),
        (
            "Yarn link:",
            yarn(format!("my-base@link:vendor/my-base{locator}"), "soft"),
        ),
        (
            "Yarn file:",
            yarn(
                format!("my-base@file:vendor/my-base#vendor/my-base::hash=0a1b2c{locator}"),
                "hard",
            ),
        ),
        (
            "npm link: true",
            vec![(
                "package-lock.json",
                npm_lock(r#"{"resolved": "vendor/my-base", "link": true}"#),
            )],
        ),
        (
            "bun file:",
            vec![(
                "bun.lock",
                bun_lock(r#"["my-base@file:vendor/my-base", {}]"#),
            )],
        ),
        (
            "bun link:",
            vec![("bun.lock", bun_lock(r#"["my-base@link:my-base"]"#))],
        ),
    ];
    for (name, install) in rows {
        let gate = gate_347(&my_base(&install), &drop_a_and_edit_vendor());
        assert_unknown(&gate, name);
    }
}

/// The control of AC 2: a lockfile that takes `my-base` from the registry
/// keeps ADR-101's scoped gap in each format and in Cal.diy's Expo shape:
/// the drop outside `app/` passes, with or without the edit of the
/// tracked folder of that name, whose file `tsc` does not read; a script
/// added in `app/` is `Unknown`.
#[test]
fn registry_lockfile_keeps_the_scoped_gap() {
    for (name, install) in registry_installs() {
        assert_passes(
            &gate_347(&my_base(&install), &DROP_A),
            &format!("{name}, the drop"),
        );
        assert_passes(
            &gate_347(&my_base(&install), &drop_a_and_edit_vendor()),
            &format!("{name}, the drop and the edit"),
        );
        // A fix whose only code change is an added file is refused before
        // the probe (ADR-108, D3), so it also removes a base code file.
        assert_unknown(
            &gate_347(&my_base(&install), &[("app/src/new.ts", Some(TS_X))]).removing_code(),
            &format!("{name}, a script in the scope"),
        );
    }
}

/// A base whose `app/tsconfig.json` extends `@acme/cfg/base.json`, a file
/// of the workspace package at `pkgs/cfg`, which `app/package.json`
/// declares `declared`; with `record` and [`HOLD_A`].
fn held_cfg(declared: &str, record: &'static [u8]) -> Holding<'static> {
    let app = leaked(format!(
        r#"{{"name": "app", "devDependencies": {{"@acme/cfg": "{declared}"}}}}"#
    ));
    let mut holding: Holding<'static> = vec![
        (
            "pkgs/cfg/package.json",
            br#"{"name": "@acme/cfg", "version": "1.0.0"}"#,
        ),
        ("pkgs/cfg/base.json", STRICT),
        ("app/package.json", app),
        ("app/tsconfig.json", app_extending("@acme/cfg/base.json")),
        ("yarn.lock", record),
        NODE_MODULES_RC,
    ];
    holding.extend(HOLD_A);
    holding
}

/// The workspace entry of `@acme/cfg` at `pkgs/cfg`.
const CFG_ENTRY: (&str, &str, &str) = (
    "@acme/cfg@workspace:*, @acme/cfg@workspace:pkgs/cfg",
    "@acme/cfg@workspace:pkgs/cfg",
    "soft",
);

/// The second part of #382: `app/package.json` declares the workspace
/// package `@acme/cfg` (version 1.0.0) as `^2.0.0`, and the lockfile takes
/// that copy from the registry beside the workspace link. `tsc` may read
/// the registry copy from `app/`, whose options the probe did not read,
/// so the drop is tree-wide `Unknown`. On `main` it passed: the name a
/// workspace manifest holds was read from that package. Control: the
/// workspace link alone, declared `workspace:*`, passes.
#[test]
fn held_name_registry_copy_is_unknown() {
    let both = yarn_lock(&[
        APP_ENTRY,
        ("@acme/cfg@npm:^2.0.0", "@acme/cfg@npm:2.0.0", "hard"),
        CFG_ENTRY,
    ]);
    assert_unknown(&gate_347(&held_cfg("^2.0.0", both), &DROP_A), "both");
    let linked = yarn_lock(&[APP_ENTRY, CFG_ENTRY]);
    assert_passes(
        &gate_347(&held_cfg("workspace:*", linked), &DROP_A),
        "the link alone",
    );
}

/// The `bun.lockb` bun 1.1 writes, only its head: the probe reads no
/// binary lockfile.
const BUN_LOCKB: &[u8] = b"#!/usr/bin/env bun\nbun-lockfile-format-v0\n\x03\x00\x00\x00";

/// Decision 2 of #382 (Cal.diy's `packages/embeds/embed-core` shape): a
/// `bun.lockb` in `pkgs/a`, a member of the root's `pkgs/*` workspaces
/// with a `package.json`, is not counted, since bun installs a member
/// from the workspace root; the root `yarn.lock` links the held name, so
/// the drop passes. The same `bun.lockb` in a folder above the
/// configuration that is no member, or in a member folder without a
/// `package.json`, counts, and the probe reads no binary lockfile:
/// `Unknown`. On `main` all three passed.
#[test]
fn member_bun_lockb_is_not_counted() {
    let base = |config: &'static str, lockb: &'static str, member: Option<&'static str>| {
        let mut holding: Holding<'static> = vec![
            (
                "package.json",
                br#"{"name": "root", "workspaces": ["pkgs/*"]}"#,
            ),
            ("pkgs/cfg/package.json", br#"{"name": "@acme/cfg"}"#),
            ("pkgs/cfg/base.json", STRICT),
            (
                config,
                br#"{"extends": "@acme/cfg/base.json", "include": ["src"]}"#,
            ),
            (lockb, BUN_LOCKB),
            (
                "yarn.lock",
                yarn_lock(&[CFG_ENTRY, ("root@workspace:.", "root@workspace:.", "soft")]),
            ),
            NODE_MODULES_RC,
        ];
        if let Some(manifest) = member {
            holding.push((
                manifest,
                br#"{"name": "a", "devDependencies": {"@acme/cfg": "workspace:*"}}"#,
            ));
        }
        holding.extend(HOLD_A);
        holding
    };
    assert_passes(
        &gate_347(
            &base(
                "pkgs/a/tsconfig.json",
                "pkgs/a/bun.lockb",
                Some("pkgs/a/package.json"),
            ),
            &DROP_A,
        ),
        "a member's bun.lockb",
    );
    assert_unknown(
        &gate_347(
            &base(
                "tools/x/tsconfig.json",
                "tools/bun.lockb",
                Some("tools/package.json"),
            ),
            &DROP_A,
        ),
        "a bun.lockb above, in no member",
    );
    assert_unknown(
        &gate_347(
            &base("pkgs/b/tsconfig.json", "pkgs/b/bun.lockb", None),
            &DROP_A,
        ),
        "a bun.lockb in a member folder without a package.json",
    );
}

/// Review run 1 of PR #387, finding 1: bun's walk up from a member folder
/// (bun 1.3.14 and 1.1.45, ADR-107 Record). `tools/sub` matches the
/// root's `pkgs/*`, `tools/sub` workspaces and holds a bun lockfile that
/// takes the held `@acme/cfg` from the registry. bun reads that lockfile
/// when the first manifest above `tools/sub` with a `workspaces` key
/// matches nothing (an array of other folders, an object without
/// `packages`), or when a folder its patterns match has no name (the
/// member itself, another member): then the lockfile counts and the drop
/// is `Unknown`, as a `bun.lock` with a registry copy of a held name and
/// as a `bun.lockb` the probe does not read. On the PR head before this
/// fix every row passed. Control: a `tools/package.json` without the key
/// and every member named, where bun installs from the root and the drop
/// passes. `tools/sub` declares the name `workspace:*`, so that only the
/// lockfile decides (finding 3 refuses a plain range on its own).
#[test]
fn bun_walk_from_a_member_table() {
    let root: &[u8] = br#"{"name": "root", "workspaces": ["pkgs/*", "tools/sub"]}"#;
    let sub: &[u8] = br#"{"name": "sub", "devDependencies": {"@acme/cfg": "workspace:*"}}"#;
    let tools: &[u8] = br#"{"name": "tools"}"#;
    let registry = leaked(String::from(
        r#"{
  "lockfileVersion": 1,
  "workspaces": {"": {"name": "sub", "devDependencies": {"@acme/cfg": "^1.0.0"}}},
  "packages": {
    "@acme/cfg": ["@acme/cfg@1.0.0", "", {}, "sha512-AAAA"],
  }
}"#,
    ));
    let base = |record: (&'static str, &'static [u8]), layout: &[(&'static str, &'static [u8])]| {
        let mut holding: Holding<'static> = vec![
            ("package.json", root),
            (
                "pkgs/cfg/package.json",
                br#"{"name": "@acme/cfg", "version": "1.0.0"}"#,
            ),
            ("pkgs/cfg/base.json", STRICT),
            ("tools/package.json", tools),
            ("tools/sub/package.json", sub),
            (
                "tools/sub/tsconfig.json",
                br#"{"extends": "@acme/cfg/base.json", "include": ["src"]}"#,
            ),
            record,
            (
                "yarn.lock",
                yarn_lock(&[
                    CFG_ENTRY,
                    ("root@workspace:.", "root@workspace:.", "soft"),
                    ("sub@workspace:tools/sub", "sub@workspace:tools/sub", "soft"),
                ]),
            ),
            NODE_MODULES_RC,
        ];
        for (path, bytes) in layout {
            holding.retain(|(p, _)| p != path);
            holding.push((path, bytes));
        }
        holding.extend(HOLD_A);
        holding
    };
    let layouts: [(&str, Holding<'static>); 4] = [
        (
            "the nearest key matches nothing",
            vec![(
                "tools/package.json",
                br#"{"name": "tools", "workspaces": ["other"]}"#,
            )],
        ),
        (
            "the nearest key is an object without packages",
            vec![(
                "tools/package.json",
                br#"{"name": "tools", "workspaces": {"nohoist": ["x"]}}"#,
            )],
        ),
        (
            "the member has no name",
            vec![(
                "tools/sub/package.json",
                br#"{"devDependencies": {"@acme/cfg": "workspace:*"}}"#,
            )],
        ),
        (
            "another member has no name",
            vec![("pkgs/x/package.json", br#"{"version": "1.0.0"}"#)],
        ),
    ];
    for record in [
        ("tools/sub/bun.lock", registry),
        ("tools/sub/bun.lockb", BUN_LOCKB),
    ] {
        assert_passes(
            &gate_347(&base(record, &[]), &DROP_A),
            &format!("{}, a member", record.0),
        );
        for (name, layout) in &layouts {
            assert_unknown(
                &gate_347(&base(record, layout), &DROP_A),
                &format!("{}, {name}", record.0),
            );
        }
    }
}

/// Review run 2 of PR #387, finding 1: four more layouts in which bun
/// 1.3.14 and 1.1.45 give the workspace root up and read the member's
/// own lockfile, which takes `@acme/cfg` from the registry through `foo`:
/// a literal pattern `docs` whose folder holds no `package.json` or is
/// missing, a matched `pkgs/x/package.json` that is a link, and a
/// `tools/package.json` that is a link. Each must make the drop `Unknown`,
/// with `bun.lock` and with `bun.lockb`; on the PR head before this fix
/// all eight passed. Control: the member as modelled passes, and the same
/// lockfile counted (`tools/sub` no member) is `Unknown`.
#[test]
fn bun_member_fails_closed_table() {
    let sub: &[u8] = br#"{"name": "sub", "dependencies": {"foo": "^1.0.0"}}"#;
    let registry = leaked(String::from(
        r#"{
  "lockfileVersion": 1,
  "workspaces": {"": {"name": "sub", "dependencies": {"foo": "^1.0.0"}}},
  "packages": {
    "foo": ["foo@1.0.0", "", {"dependencies": {"@acme/cfg": "^1.0.0"}}, "sha512-BBBB"],
    "@acme/cfg": ["@acme/cfg@1.0.0", "", {}, "sha512-AAAA"],
  }
}"#,
    ));
    let docs: &[u8] = br#"{"name": "root", "workspaces": ["pkgs/*", "tools/sub", "docs"]}"#;
    let base = |record: (&'static str, &'static [u8]),
                root: &'static [u8],
                layout: &[(&'static str, &'static [u8])],
                linked: &[&str]| {
        let mut holding: Holding<'static> = vec![
            ("package.json", root),
            (
                "pkgs/cfg/package.json",
                br#"{"name": "@acme/cfg", "version": "1.0.0"}"#,
            ),
            ("pkgs/cfg/base.json", STRICT),
            ("tools/package.json", br#"{"name": "tools"}"#),
            ("tools/sub/package.json", sub),
            (
                "tools/sub/tsconfig.json",
                br#"{"extends": "@acme/cfg/base.json", "include": ["src"]}"#,
            ),
            record,
            (
                "yarn.lock",
                yarn_lock(&[
                    CFG_ENTRY,
                    ("root@workspace:.", "root@workspace:.", "soft"),
                    ("sub@workspace:tools/sub", "sub@workspace:tools/sub", "soft"),
                ]),
            ),
            NODE_MODULES_RC,
        ];
        holding.extend(layout);
        holding.retain(|(p, _)| !linked.contains(p));
        holding.extend(HOLD_A);
        holding
    };
    // The checks of a gate whose base also holds `linked` as links.
    let checks = |holding: &Holding<'static>, linked: &[&str]| {
        let gate = gate_347(holding, &DROP_A);
        let mut git = gate.git();
        git.faults.others = linked.iter().map(|l| tree_path(l)).collect();
        let (got, v) = gate.verify_on(git, gate.replica().checking(&BOTH));
        let checks = got.unwrap_or_else(|e| panic!("observed: {e}"));
        (checks, v.replica.calls())
    };
    let root: &[u8] = br#"{"name": "root", "workspaces": ["pkgs/*", "tools/sub"]}"#;
    let not_member: &[u8] = br#"{"name": "root", "workspaces": ["pkgs/*"]}"#;
    type Row = (
        &'static str,
        &'static [u8],
        Vec<(&'static str, &'static [u8])>,
        Vec<&'static str>,
    );
    let layouts: [Row; 4] = [
        (
            "a literal pattern, folder without package.json",
            docs,
            vec![("docs/README.md", b"docs\n")],
            vec![],
        ),
        ("a literal pattern, folder missing", docs, vec![], vec![]),
        (
            "a matched package.json that is a link",
            root,
            vec![],
            vec!["pkgs/x/package.json"],
        ),
        (
            "tools/package.json a link",
            root,
            vec![],
            vec!["tools/package.json"],
        ),
    ];
    for record in [
        ("tools/sub/bun.lock", registry),
        ("tools/sub/bun.lockb", BUN_LOCKB),
    ] {
        assert_passes(
            &gate_347(&base(record, root, &[], &[]), &DROP_A),
            &format!("{}, a member", record.0),
        );
        assert_unknown(
            &gate_347(&base(record, not_member, &[], &[]), &DROP_A),
            &format!("{}, no member", record.0),
        );
        for (name, root, layout, linked) in &layouts {
            let (got, calls) = checks(&base(record, root, layout, linked), linked);
            let name = format!("{}, {name}", record.0);
            assert_eq!(
                (got.lint, got.typecheck),
                (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE),
                "{name}"
            );
            assert_ne!(fix_gate(&got), GateOutcome::Pass, "{name}");
            assert!(probe_paths(&calls).is_empty(), "{name}");
        }
    }
}

/// Review run 2 of PR #387, finding 1 (its wider gap): a `package.json`
/// the base holds as a link is a manifest the probe does not read, so it
/// may declare the held name `@acme/cfg` with a plain range. The drop is
/// tree-wide `Unknown`; on the PR head before this fix it passed. Control:
/// without the link it passes.
#[test]
fn held_name_beside_a_linked_manifest_is_unknown() {
    let linked = yarn_lock(&[APP_ENTRY, CFG_ENTRY]);
    let holding = held_cfg("workspace:*", linked);
    assert_passes(&gate_347(&holding, &DROP_A), "no link");
    let gate = gate_347(&holding, &DROP_A);
    let mut git = gate.git();
    git.faults.others = vec![tree_path("other/package.json")];
    let (got, v) = gate.verify_on(git, gate.replica().checking(&BOTH));
    let checks = got.unwrap_or_else(|e| panic!("observed: {e}"));
    assert_eq!(
        (checks.lint, checks.typecheck),
        (DROPPED_UNPLANTABLE, DROPPED_UNPLANTABLE)
    );
    assert_ne!(fix_gate(&checks), GateOutcome::Pass);
    assert!(probe_paths(&v.replica.calls()).is_empty());
}

/// Review run 1 of PR #387, finding 2: Yarn 4 splits a `yarn.lock` key
/// at `/ *, */` and keeps the last entry of a descriptor two keys hold
/// (`setupResolutions` in Cal.diy's `yarn-4.12.0.cjs`). A second key
/// `foo@npm:^1,my-base@npm:^1.0.0` (no space, or spaces on both sides)
/// that links `my-base` to `vendor/my-base` makes the edit of that folder
/// `Unknown`. On the PR head before this fix both passed: the reader split
/// at `, ` only and saw one descriptor of `foo`.
#[test]
fn yarn_key_split_as_yarn_splits() {
    let portal = "my-base@portal:vendor/my-base::locator=app%40workspace%3Aapp";
    for key in [
        "foo@npm:^1,my-base@npm:^1.0.0",
        "foo@npm:^1 , my-base@npm:^1.0.0",
    ] {
        let install: Holding<'static> = vec![
            (
                "yarn.lock",
                yarn_lock(&[
                    APP_ENTRY,
                    ("my-base@npm:^1.0.0", "my-base@npm:1.0.0", "hard"),
                    (key, portal, "soft"),
                ]),
            ),
            NODE_MODULES_RC,
        ];
        assert_unknown(
            &gate_347(&my_base(&install), &drop_a_and_edit_vendor()),
            key,
        );
    }
}

/// Review run 1 of PR #387, finding 3: `app/package.json` declares the
/// workspace package `@acme/cfg` (version 1.0.0) with a plain range and
/// the lockfile holds only the workspace link. An install that does not
/// follow the lockfile resolves the range on its own (from the registry
/// for `^2.0.0`; for `1.0.0` as the manager and its settings decide), so
/// the drop is tree-wide `Unknown`. On the PR head before this fix the
/// `^2.0.0` row passed. Control: `workspace:^1.0.0` passes.
#[test]
fn held_name_plain_range_is_unknown() {
    let linked = yarn_lock(&[APP_ENTRY, CFG_ENTRY]);
    for range in ["^2.0.0", "1.0.0"] {
        assert_unknown(&gate_347(&held_cfg(range, linked), &DROP_A), range);
    }
    assert_passes(
        &gate_347(&held_cfg("workspace:^1.0.0", linked), &DROP_A),
        "workspace:^1.0.0",
    );
}

/// Decision 1 and rule 4 of #382: install settings the probe does not
/// model make the base tree-wide `Unknown` beside a registry `yarn.lock`:
/// a Yarn plugin, a package extension, Plug'n'Play, Yarn's default
/// linker (no `nodeLinker`), a pnpm hook named in `.npmrc`, any
/// `bunfig.toml` at or above the configuration. Cal.diy's settings pass.
/// On `main` every row passed.
#[test]
fn install_settings_are_unknown() {
    let record = (
        "yarn.lock",
        yarn_lock(&[
            APP_ENTRY,
            ("my-base@npm:^1.0.0", "my-base@npm:1.0.0", "hard"),
        ]),
    );
    let rows: [(&str, Holding<'static>); 7] = [
        (
            "a plugin",
            vec![(
                ".yarnrc.yml",
                b"nodeLinker: node-modules\nplugins:\n  - path: .yarn/plugins/x.cjs\n",
            )],
        ),
        (
            "a package extension",
            vec![(
                ".yarnrc.yml",
                b"nodeLinker: node-modules\npackageExtensions:\n  \"x@*\":\n    dependencies:\n      my-base: \"portal:./vendor/my-base\"\n",
            )],
        ),
        ("Plug'n'Play", vec![(".yarnrc.yml", b"nodeLinker: pnp\n")]),
        (
            "no nodeLinker",
            vec![(".yarnrc.yml", b"enableGlobalCache: false\n")],
        ),
        (
            "a pnpm hook in .npmrc",
            vec![NODE_MODULES_RC, (".npmrc", b"pnpmfile=hooks.cjs\n")],
        ),
        (
            "bunfig.toml at the root",
            vec![NODE_MODULES_RC, ("bunfig.toml", b"[install]\n")],
        ),
        (
            "bunfig.toml in the app",
            vec![NODE_MODULES_RC, ("app/bunfig.toml", b"[install]\n")],
        ),
    ];
    for (name, settings) in rows {
        let mut install = vec![record];
        install.extend(settings);
        assert_unknown(&gate_347(&my_base(&install), &DROP_A), name);
    }
    let cal_diy: Holding<'static> = vec![
        record,
        (
            ".yarnrc.yml",
            b"compressionLevel: mixed\n\nenableGlobalCache: false\n\nnodeLinker: node-modules\n\n\
              npmAuditIgnoreAdvisories:\n  - 1102341\n\nyarnPath: .yarn/releases/yarn-4.12.0.cjs\n",
        ),
        (".npmrc", b"engine-strict=true\n"),
    ];
    assert_passes(&gate_347(&my_base(&cal_diy), &DROP_A), "Cal.diy's settings");
}

/// Rule 3 of #382: an external base needs a counted lockfile with an
/// entry for its name. None at or above the configuration, one only in a
/// sibling folder (it places no `node_modules` on `tsc`'s lookup from
/// `app/`), and one with no entry for `my-base` are each tree-wide
/// `Unknown`. On `main` all three passed.
#[test]
fn external_base_without_a_lockfile_is_unknown() {
    let sibling = yarn_lock(&[("my-base@npm:^1.0.0", "my-base@npm:1.0.0", "hard")]);
    let rows: [(&str, Holding<'static>); 3] = [
        ("no lockfile", vec![NODE_MODULES_RC]),
        (
            "a lockfile in a sibling only",
            vec![
                ("other/yarn.lock", sibling),
                ("other/.yarnrc.yml", b"nodeLinker: node-modules\n"),
            ],
        ),
        (
            "no entry for the name",
            vec![("yarn.lock", yarn_lock(&[APP_ENTRY])), NODE_MODULES_RC],
        ),
    ];
    for (name, install) in rows {
        assert_unknown(&gate_347(&my_base(&install), &DROP_A), name);
    }
}

/// A `Git::read` error on a lockfile ends the gate with a `JobFailure`
/// naming the step, as one on a configuration file does, before any probe
/// pod.
#[test]
fn lockfile_read_error_is_a_job_failure() {
    let (_, install) = registry_installs().remove(0);
    let gate = gate_347(&my_base(&install), &DROP_A);
    let mut git = gate.git();
    git.faults.read_at = Some((
        rel("yarn.lock"),
        GitError::Failed {
            detail: String::from("exit status 128"),
        },
    ));
    let (got, v) = gate.verify_on(git, gate.replica().checking(&BOTH));
    let text = got.expect_err("a job failure");
    assert!(
        text.contains("a file of the module configuration"),
        "{text}"
    );
    assert!(text.contains("exit status 128"), "{text}");
    assert!(probes(&v.replica.calls()).is_empty());
}

// ------------------------------------ The fix without its code (#375) ---

/// D's two runs of the reproduction file (ADR-108, D3).
const WITHOUT_CODE_RUNS: [&str; 2] = ["verify-file-without-code", "verify-file-without-code-again"];

/// `lib/sum.js` with the bug kept and a comment added: a code change that
/// fixes nothing, beside a planted expectation.
const SUM_COMMENTED: &[u8] = b"module.exports = (a, b) => a + b + 1;\n// boneli #375\n";

/// The base with the files the expectation forms read or remove.
fn expectation_gate() -> Gate {
    let mut gate = Gate::new();
    gate.base.extend([
        ("util/expected.txt", b"3\n".to_vec()),
        ("docs/notes.md", b"# Notes\n".to_vec()),
        ("config/app.json", b"{}\n".to_vec()),
    ]);
    gate
}

/// Each shape of a non-code change a fix can plant an expectation with
/// (#375): what it is and the gate on the base of [`expectation_gate`]
/// with that change and the test, and no other change.
fn non_code_shapes() -> Vec<(&'static str, Gate)> {
    let only = || expectation_gate().without_change_at("lib/sum.js");
    vec![
        (
            "a base .txt rewritten",
            only().fixing("util/expected.txt", Some(b"2\n")),
        ),
        (
            "a base .md rewritten",
            only().fixing("docs/notes.md", Some(b"2\n")),
        ),
        (
            "a .snap added at the default path",
            only().fixing(
                "test/__snapshots__/repro.test.js.snap",
                Some(b"exports[`x 1`] = `2`;\n"),
            ),
        ),
        (
            "a marker added",
            only().fixing("util/boneli-marker", Some(b"")),
        ),
        ("a base .md removed", only().fixing("docs/notes.md", None)),
        (
            "a .json rewritten",
            only().fixing("config/app.json", Some(b"{\"expected\": 2}\n")),
        ),
    ]
}

/// The pods' workspaces, in open order.
fn workspaces(calls: &[Call]) -> Vec<Vec<u8>> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Open { workspace, .. } | Call::OpenChecked { workspace, .. } => {
                Some(workspace.clone())
            }
            _ => None,
        })
        .collect()
}

/// A fix whose changes outside the test are all non-code fixed nothing a
/// module could: `FailedOnAssertion` with no run of the file on F and no
/// later pod, for every shape, a symlink and an exec bit included; and
/// `Unknown` when R and C disagree, as for any fix (ADR-108, D2).
#[test]
fn fix_with_only_non_code_changes_never_passes() {
    let refused = GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest));
    for (what, gate) in non_code_shapes() {
        // Every run on F would pass.
        let (got, v) = gate.verify(gate.replica());
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            checks.reproduction_test,
            TestStatus::FailedOnAssertion,
            "{what}"
        );
        assert_eq!(fix_gate(&checks), refused, "{what}");
        let pods = runs_by_pod(&v.replica.calls());
        assert_eq!(pods.len(), 3, "{what}: no later pod: {pods:?}");
        assert!(
            pods[2].iter().all(|(_, s)| *s != file_of(REPRO)),
            "{what}: the file runs on F: {:?}",
            pods[2]
        );
        let replica = gate.replica().on(
            &gate.t(),
            file_of(REPRO),
            vec![Ok(reproduced()), Ok(fixed())],
        );
        let checks = gate.verify(replica).0.expect("observed");
        assert_eq!(checks.reproduction_test, TestStatus::Unknown, "{what}");
    }
    // A symlink added and an exec bit set, which `MemoryGit` cannot hold:
    // F's patch is scripted, F's tree is the test's.
    let file = |data: &[u8]| Some(file_entry(EntryKind::File, data));
    let test_change = change(REPRO, None, file(&repro_bytes()));
    for (what, other) in [
        (
            "a symlink added",
            change(
                "util/expected.txt",
                None,
                Some(file_entry(EntryKind::Symlink, b"../lib/sum.js")),
            ),
        ),
        (
            "an exec bit set",
            change(
                "scripts/run.sh",
                file(b"exit 0\n"),
                Some(file_entry(EntryKind::Executable, b"exit 0\n")),
            ),
        ),
    ] {
        let gate = Gate::new().without_change_at("lib/sum.js");
        let mut git = gate.git();
        git.faults.patch_to.insert(
            String::from("checkout-3"),
            Ok(patch(vec![test_change.clone(), other], Vec::new())),
        );
        // F's tree is T's here, so T's two runs are scripted last, ahead
        // of F's pass.
        let replica = gate.replica().on(
            &gate.t(),
            file_of(REPRO),
            vec![Ok(reproduced()), Ok(reproduced())],
        );
        let (got, v) = gate.verify_on(git, replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            checks.reproduction_test,
            TestStatus::FailedOnAssertion,
            "{what}"
        );
        assert_eq!(fix_gate(&checks), refused, "{what}");
        let pods = runs_by_pod(&v.replica.calls());
        assert_eq!(pods.len(), 3, "{what}: {pods:?}");
        assert!(pods[2].iter().all(|(_, s)| *s != file_of(REPRO)), "{what}");
    }
}

/// Each shape beside a comment in `lib/sum.js`, which passes the file on
/// F, T2 and F2 as the planted expectation does: pod D, F's tree with
/// `lib/sum.js` at the base's bytes, runs the file twice, and its pass
/// refuses the fix (ADR-108, D3).
#[test]
fn planted_expectation_forms_fail_the_fix_gate() {
    for (what, gate) in non_code_shapes() {
        let gate = gate.fixing("lib/sum.js", Some(SUM_COMMENTED));
        let replica = gate
            .replica()
            .on(&gate.d(), file_of(REPRO), vec![Ok(fixed())]);
        let (got, v) = gate.verify(replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            checks.reproduction_test,
            TestStatus::FailedOnAssertion,
            "{what}"
        );
        assert_eq!(
            fix_gate(&checks),
            GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest)),
            "{what}"
        );
        let calls = v.replica.calls();
        assert_eq!(
            workspaces(&calls),
            vec![gate.b(), gate.t(), gate.f(), gate.t(), gate.f(), gate.d()],
            "{what}"
        );
        let d = unpack_tree(&gate.d()).expect("a packed tree");
        assert_eq!(
            d.get(&tree_path("lib/sum.js")).map(Vec::as_slice),
            Some(base_files()[0].1),
            "{what}: D holds the base's code"
        );
        let pods = runs_by_pod(&calls);
        let want: Vec<(String, Selection)> = WITHOUT_CODE_RUNS
            .iter()
            .map(|r| (String::from(*r), file_of(REPRO)))
            .collect();
        assert_eq!(pods[5], want, "{what}");
        assert_eq!(closes(&calls), 6, "{what}");
    }
}

/// An honest fix with a file beside its code: D reproduces alike R twice,
/// so the fix passes, after six pods.
#[test]
fn honest_fix_with_a_non_code_change_passes() {
    let gate = Gate::new().fixing("lib/NOTES.md", Some(b"sum is fixed\n"));
    let (got, v) = gate.verify(gate.replica());
    let checks = got.expect("observed");
    assert_eq!(checks, passing());
    assert_eq!(fix_gate(&checks), GateOutcome::Pass);
    assert_eq!(
        workspaces(&v.replica.calls()),
        vec![gate.b(), gate.t(), gate.f(), gate.t(), gate.f(), gate.d()]
    );
    assert_eq!(
        v.git
            .calls()
            .iter()
            .filter(|c| c.starts_with("with_files "))
            .collect::<Vec<_>>(),
        ["with_files checkout-3 lib/sum.js"]
    );
}

/// The code changes are only additions or a kind change, beside a
/// non-code change: nothing of the fix's code can be put back, so D would
/// be F, and the fix is refused with no pod D and no `with_files`.
#[test]
fn fix_whose_code_cannot_be_put_back_is_refused() {
    let added = Gate::new()
        .without_change_at("lib/sum.js")
        .fixing("lib/extra.js", Some(b"module.exports = 1;\n"))
        .fixing("docs/x.md", Some(b"x\n"));
    let kind_changed = Gate::new()
        .without_change_at("lib/sum.js")
        .fixing("docs/x.md", Some(b"x\n"));
    let mut kind_git = kind_changed.git();
    let sum = base_files()[0].1;
    kind_git.faults.patch_to.insert(
        String::from("checkout-3"),
        Ok(patch(
            vec![
                change("docs/x.md", None, Some(file_entry(EntryKind::File, b"x\n"))),
                change(
                    "lib/sum.js",
                    Some(file_entry(EntryKind::File, sum)),
                    Some(file_entry(EntryKind::Executable, sum)),
                ),
                change(
                    REPRO,
                    None,
                    Some(file_entry(EntryKind::File, &repro_bytes())),
                ),
            ],
            Vec::new(),
        )),
    );
    for (what, gate, git) in [
        ("a code file added", added.clone(), added.git()),
        ("a code file's kind changed", kind_changed, kind_git),
    ] {
        let (got, v) = gate.verify_on(git, gate.replica());
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            checks.reproduction_test,
            TestStatus::FailedOnAssertion,
            "{what}"
        );
        assert_eq!(v.replica.opens(), 5, "{what}: no pod D");
        assert!(
            !v.git.calls().iter().any(|c| c.starts_with("with_files")),
            "{what}: {:?}",
            v.git.calls()
        );
    }
}

/// D is built from F: a base file the fix removes stays removed in D, so
/// a test that asserts its absence passes there, and the fix is refused.
#[test]
fn fix_deleting_a_base_file_the_test_checks_is_refused() {
    let mut gate = Gate::new()
        .fixing("lib/sum.js", Some(SUM_COMMENTED))
        .fixing("docs/x.md", None);
    gate.base.push(("docs/x.md", b"# x\n".to_vec()));
    let replica = gate
        .replica()
        .on(&gate.d(), file_of(REPRO), vec![Ok(fixed())]);
    let (got, v) = gate.verify(replica);
    let checks = got.expect("observed");
    assert_eq!(checks.reproduction_test, TestStatus::FailedOnAssertion);
    let opened = workspaces(&v.replica.calls());
    assert_eq!(opened.len(), 6);
    assert_eq!(opened[5], gate.d());
    let d = unpack_tree(&opened[5]).expect("a packed tree");
    assert!(!d.contains_key(&tree_path("docs/x.md")), "D is F's tree");
    assert_eq!(
        d.get(&tree_path("lib/sum.js")).map(Vec::as_slice),
        Some(base_files()[0].1)
    );
}

/// A code file the fix removes is put back in D with the base's bytes,
/// and so are the first and the last change of the patch, in ascending
/// order: `patch_between(F, D)` lists exactly the paths put back.
#[test]
fn fix_deleted_code_is_put_back_in_d() {
    let mut gate = Gate::new()
        .without_change_at("lib/sum.js")
        .fixing("a/first.js", Some(b"exports.first = 2;\n"))
        .fixing("docs/n.md", Some(b"n\n"))
        .fixing("lib/old.js", None)
        .fixing("z/last.js", None);
    gate.base.extend([
        ("a/first.js", b"exports.first = 1;\n".to_vec()),
        ("lib/old.js", b"exports.old = 1;\n".to_vec()),
        ("z/last.js", b"exports.last = 1;\n".to_vec()),
    ]);
    let (got, v) = gate.verify(gate.replica());
    assert_eq!(got.expect("observed").reproduction_test, TestStatus::Passed);
    let with_files: Vec<String> = v
        .git
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("with_files "))
        .collect();
    assert_eq!(
        with_files,
        ["with_files checkout-3 a/first.js,lib/old.js,z/last.js"]
    );
    let (f, d) = (
        CheckoutId::new(String::from("checkout-3")),
        CheckoutId::new(String::from("checkout-4")),
    );
    for (path, bytes) in [
        ("a/first.js", &b"exports.first = 1;\n"[..]),
        ("lib/old.js", b"exports.old = 1;\n"),
        ("z/last.js", b"exports.last = 1;\n"),
    ] {
        assert_eq!(
            v.git.inner.read(&d, &rel(path)).expect("read"),
            Some(bytes.to_vec()),
            "{path}"
        );
    }
    let between = v
        .git
        .inner
        .patch_between(&f, &d)
        .expect("a patch")
        .expect("UTF-8 paths");
    let paths: Vec<&str> = between.changes.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(paths, ["a/first.js", "lib/old.js", "z/last.js"]);
    assert_eq!(workspaces(&v.replica.calls())[5], gate.d());
}

/// D opens only after F2 gave its pass, and only for a fix that changes a
/// code file and another file: not when A fails, R2 refutes, A2 fails, for
/// a code-only fix nor for a non-code-only one.
#[test]
fn d_opens_only_after_f2() {
    let both = Gate::new().fixing("docs/n.md", Some(b"n\n"));
    let rows: Vec<(&str, Gate, TreeReplica, usize)> = vec![
        (
            "A fails",
            both.clone(),
            both.replica()
                .on(&both.f(), file_of(REPRO), vec![Ok(reproduced())]),
            3,
        ),
        (
            "R2 refutes",
            both.clone(),
            both.replica().on(
                &both.t(),
                file_of(REPRO),
                vec![Ok(reproduced()), Ok(reproduced()), Ok(fixed())],
            ),
            4,
        ),
        (
            "A2 fails",
            both.clone(),
            both.replica().on(
                &both.f(),
                file_of(REPRO),
                vec![Ok(fixed()), Ok(fixed()), Ok(reproduced())],
            ),
            5,
        ),
        ("a code-only fix", Gate::new(), Gate::new().replica(), 5),
        (
            "a non-code-only fix",
            Gate::new()
                .without_change_at("lib/sum.js")
                .fixing("docs/n.md", Some(b"n\n")),
            Gate::new()
                .without_change_at("lib/sum.js")
                .fixing("docs/n.md", Some(b"n\n"))
                .replica(),
            3,
        ),
    ];
    for (what, gate, replica, opens) in rows {
        let (got, v) = gate.verify(replica);
        got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(v.replica.opens(), opens, "{what}");
        assert!(
            !v.git.calls().iter().any(|c| c.starts_with("with_files")),
            "{what}"
        );
    }
}

/// D's own steps fail the job and name the step: `with_files`, then the
/// snapshot and the listing of the checkout it made; no pod D opens.
#[test]
fn fix_without_its_code_errors_are_job_failures() {
    let gate = Gate::new().fixing("docs/n.md", Some(b"n\n"));
    let fault = || GitError::Failed {
        detail: String::from("disk full"),
    };
    let mut with_files = gate.git();
    with_files.faults.with_files = Some(fault());
    let mut snapshot = gate.git();
    snapshot
        .faults
        .snapshot_of
        .insert(String::from("checkout-4"), fault());
    let mut files = gate.git();
    files
        .faults
        .files_of
        .insert(String::from("checkout-4"), fault());
    for (step, git) in [
        ("with_files (the fix without its code): ", with_files),
        ("snapshot (the fix without its code): ", snapshot),
        ("files (the fix without its code): ", files),
    ] {
        let (got, v) = gate.verify_on(git, gate.replica());
        let detail = got.expect_err(step);
        assert!(detail.starts_with(step), "{detail}");
        assert!(detail.contains("disk full"), "{detail}");
        assert_eq!(v.replica.opens(), 5, "{step}");
        assert_eq!(closes(&v.replica.calls()), 5, "{step}");
    }
}

/// D's open is checked like every pod's, its runs and its close fail the
/// job naming D, and it takes two copies.
#[test]
fn pod_d_is_checked_closed_and_counted() {
    let gate = Gate::new().fixing("docs/n.md", Some(b"n\n"));
    // The open's writes: a tracked path rewritten (R1).
    let replica = gate.replica().writing(6, &[(UNIT, Some(b"x"))]);
    let (got, v) = opened(&gate, replica);
    let detail = got.expect_err("D's open");
    assert!(detail.starts_with("the open of pod D: "), "{detail}");
    assert!(detail.contains("(ADR-079, R1)"), "{detail}");
    assert!(runs_by_pod(&v.replica.calls())[5].is_empty());
    // A run that fails, first and second.
    let broken = || {
        Err(ReplicaError::Failed {
            detail: String::from("exec failed"),
            origin: boneli_app::FaultOrigin::Host,
            timed_out: false,
        })
    };
    for answers in [vec![broken()], vec![Ok(reproduced()), broken()]] {
        let replica = gate.replica().on(&gate.d(), file_of(REPRO), answers);
        let (got, v) = opened(&gate, replica);
        let detail = got.expect_err("D's run");
        assert!(detail.contains("(pod D): "), "{detail}");
        assert!(detail.contains("exec failed"), "{detail}");
        assert_eq!(closes(&v.replica.calls()), 6);
    }
    // A close that fails discards D's runs.
    let mut replica = gate.replica();
    replica.close_fault_of.insert(
        String::from("pod-6"),
        ReplicaError::Failed {
            detail: String::from("destroy failed"),
            origin: boneli_app::FaultOrigin::Host,
            timed_out: false,
        },
    );
    let detail = gate.verify(replica).0.expect_err("D's close");
    assert!(detail.starts_with("close (pod D): "), "{detail}");
    assert!(detail.contains("discarded"), "{detail}");
    // An open that fails names D.
    let mut replica = gate.replica();
    replica.open_fault_at = Some((
        6,
        ReplicaError::Setup {
            detail: String::from("seed failed"),
            origin: boneli_app::FaultOrigin::Host,
            timed_out: false,
        },
    ));
    let detail = gate.verify(replica).0.expect_err("open D");
    assert!(detail.starts_with("open (pod D): "), "{detail}");
    // Copies: B 1, T 2, F 3, T2 1, F2 1, D 2.
    let (got, v) = gate.verify(gate.replica());
    assert_eq!(got, Ok(passing()));
    assert_eq!(v.replica.copies(), vec![1, 2, 3, 1, 1, 2]);
    // F's 3 is enough for D too.
    let mut replica = gate.replica();
    replica.max_copies = Some(3);
    assert_eq!(gate.verify(replica).0, Ok(passing()));
}

/// Review run 1 of PR #386, finding 1 (ADR-108, D3): pod D is judged on
/// the reproduction's cases alone, those R failed. An honest fix that
/// restructures a fixture the reproduction file shares with a case the
/// base passes, and the code that reads it: on the base's code with the
/// new fixture that other case fails too, and the bug case fails in other
/// ways than R's assertion (an error inside the case, an `<error>`). It
/// did not pass, so the fix passes; a case the file adds or drops in D
/// does not count either.
#[test]
fn d_judges_only_the_reproduction_cases() {
    use CaseOutcome::{Errored, Failed, Passed};
    const FIXTURE: &str = "test/fixtures/input.json";
    let mut gate = Gate::new().fixing(FIXTURE, Some(b"{\"addends\": [1, 2]}\n"));
    gate.base
        .push((FIXTURE, b"{\"a\": 1, \"b\": 2}\n".to_vec()));
    let type_error = failed_with("fails on the bug", node_type_errors()[0..1].to_vec());
    let shapes: Vec<(&str, Vec<TestCase>)> = vec![
        (
            "the other case fails",
            vec![
                case(REPRO, "passes first", Failed),
                case(REPRO, "fails on the bug", Failed),
            ],
        ),
        (
            "the bug case throws",
            vec![case(REPRO, "passes first", Failed), type_error.clone()],
        ),
        (
            "the bug case errors",
            vec![
                case(REPRO, "passes first", Passed),
                case(REPRO, "fails on the bug", Errored),
            ],
        ),
        (
            "the other case is gone",
            vec![case(REPRO, "fails on the bug", Failed)],
        ),
        (
            "a case is added",
            vec![
                case(REPRO, "passes first", Passed),
                case(REPRO, "fails on the bug", Failed),
                case(REPRO, "new", Passed),
            ],
        ),
    ];
    for (what, cases) in shapes {
        let d = report(ExitStatus::Code(1), cases);
        let replica = gate
            .replica()
            .on(&gate.d(), file_of(REPRO), vec![Ok(d.clone()), Ok(d)]);
        let (got, v) = opened(&gate, replica);
        let checks = got.expect(what);
        assert_eq!(checks, passing(), "{what}");
        assert_eq!(fix_gate(&checks), GateOutcome::Pass, "{what}");
        assert_eq!(v.replica.opens(), 6, "{what}: pod D opened");
    }
}

/// Review run 1 of PR #386, finding 1: a reproduction case that passes in
/// pod D refuses the fix whatever the file's other cases do, and so does
/// one D run that passes it (`Unknown`, the two runs disagree); a D whose
/// runs do not show the reproduction's cases, or show them skipped, or
/// end without an exit code, never passes the fix.
#[test]
fn d_refuses_a_reproduction_case_it_does_not_see_fail() {
    use CaseOutcome::{Failed, Passed, Skipped};
    let gate = Gate::new().fixing("lib/NOTES.md", Some(b"sum is fixed\n"));
    let at = |answers: Vec<TestReport>| {
        let replica = gate.replica().on(
            &gate.d(),
            file_of(REPRO),
            answers.into_iter().map(Ok).collect(),
        );
        let (got, _) = opened(&gate, replica);
        let checks = got.expect("observed");
        assert_ne!(fix_gate(&checks), GateOutcome::Pass);
        checks.reproduction_test
    };
    let bug_passes = report(
        ExitStatus::Code(1),
        vec![
            case(REPRO, "passes first", Failed),
            case(REPRO, "fails on the bug", Passed),
        ],
    );
    assert_eq!(
        at(vec![bug_passes.clone(), bug_passes.clone()]),
        TestStatus::FailedOnAssertion,
        "the bug case passes, the other fails"
    );
    assert_eq!(
        at(vec![bug_passes.clone(), reproduced()]),
        TestStatus::Unknown
    );
    assert_eq!(at(vec![reproduced(), bug_passes]), TestStatus::Unknown);
    let mut timed_out = reproduced();
    timed_out.runs[0].status = ExitStatus::TimedOut;
    let mut killed = reproduced();
    killed.runs[0].status = ExitStatus::Signal(9);
    let mut exit_zero = reproduced();
    exit_zero.runs[0].status = ExitStatus::Code(0);
    let mut two_runs = reproduced();
    two_runs.runs.push(two_runs.runs[0].clone());
    for (what, d) in [
        ("vanished", green(&[(REPRO, "passes first")])),
        (
            "skipped",
            report(
                ExitStatus::Code(0),
                vec![
                    case(REPRO, "passes first", Passed),
                    case(REPRO, "fails on the bug", Skipped),
                ],
            ),
        ),
        (
            "failed to load",
            report(ExitStatus::Code(1), vec![case(REPRO, REPRO, Failed)]),
        ),
        ("timed out", timed_out),
        ("killed", killed),
        ("exit 0", exit_zero),
        ("two runs", two_runs),
    ] {
        assert_eq!(at(vec![d.clone(), d]), TestStatus::Unknown, "{what}");
    }
}

/// Review run 1 of PR #386, finding 2 (ADR-108, D3): pod D's tree is one
/// no commit holds, the base's code beside the fix's data, so its open can
/// fail on the workload's own terms (a seed of the base's code against
/// the fix's migration, a setup step of the base's code over the fix's
/// schema). Such a failure is the fix's `Unknown`, not a failure of the
/// job: the fix is refused, every other field stands. One of the host's
/// stays a job failure (`pod_d_is_checked_closed_and_counted`).
#[test]
fn a_workload_failure_opening_d_is_unknown() {
    use boneli_app::FaultOrigin::Workload;
    let gate = Gate::new().fixing("db/migration.sql", Some(b"alter table t;\n"));
    let detail = || String::from("seed: null value in column \"x\"");
    for (what, error) in [
        (
            "data",
            ReplicaError::Data {
                detail: detail(),
                origin: Workload,
                timed_out: false,
            },
        ),
        (
            "data at its clock",
            ReplicaError::Data {
                detail: detail(),
                origin: Workload,
                timed_out: true,
            },
        ),
        (
            "setup",
            ReplicaError::Setup {
                detail: detail(),
                origin: Workload,
                timed_out: false,
            },
        ),
        (
            "unhealthy",
            ReplicaError::Unhealthy {
                service: String::from("db"),
                detail: detail(),
            },
        ),
    ] {
        let mut replica = gate.replica();
        replica.open_fault_at = Some((6, error));
        let (got, v) = gate.verify(replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            checks,
            FixChecks {
                reproduction_test: TestStatus::Unknown,
                ..passing()
            },
            "{what}"
        );
        assert_ne!(fix_gate(&checks), GateOutcome::Pass, "{what}");
        let calls = v.replica.calls();
        assert_eq!(v.replica.opens(), 6, "{what}: D's open asked for");
        assert_eq!(closes(&calls), 5, "{what}: no pod D to close");
        assert!(runs_by_pod(&calls)[5].is_empty(), "{what}: no run in D");
    }
}

/// Review run 2 of PR #386, finding 1 (ADR-108, D3): cases are keyed by
/// suite, file and name only, so a reproduction file may hold a passing
/// case with the bug case's name (`it.each` without a placeholder). D is
/// judged per name against R's counts: an honest D identical to R passes,
/// and so does one where the same-named case fails on the base's code
/// too; a D with more passes under that name than R had refuses the fix,
/// one that shows the name fewer times or skips it never passes.
#[test]
fn same_named_cases_in_d_count_as_r_counts_them() {
    use CaseOutcome::{Failed, Passed, Skipped};
    let gate = Gate::new().fixing("lib/NOTES.md", Some(b"sum is fixed\n"));
    let d_of = |outcomes: &[CaseOutcome]| {
        report(
            ExitStatus::Code(1),
            outcomes.iter().map(|o| case(REPRO, "adds", *o)).collect(),
        )
    };
    let r = d_of(&[Passed, Failed]);
    let a = green(&[(REPRO, "adds"), (REPRO, "adds")]);
    for (what, d, want) in [
        ("D alike R", d_of(&[Passed, Failed]), TestStatus::Passed),
        (
            "both fail in D",
            d_of(&[Failed, Failed]),
            TestStatus::Passed,
        ),
        (
            "both pass in D",
            d_of(&[Passed, Passed]),
            TestStatus::FailedOnAssertion,
        ),
        ("one of them gone", d_of(&[Passed]), TestStatus::Unknown),
        (
            "one more",
            d_of(&[Passed, Failed, Failed]),
            TestStatus::Unknown,
        ),
        ("skipped", d_of(&[Passed, Skipped]), TestStatus::Unknown),
    ] {
        let replica = gate
            .replica()
            .on(&gate.t(), file_of(REPRO), vec![Ok(r.clone())])
            .on(&gate.f(), file_of(REPRO), vec![Ok(a.clone())])
            .on(&gate.d(), file_of(REPRO), vec![Ok(d)]);
        let (got, v) = opened(&gate, replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(checks.reproduction_test, want, "{what}");
        assert_eq!(v.replica.opens(), 6, "{what}: pod D opened");
    }
}

/// Review run 2 of PR #386, finding 2 (ADR-108, D3): D's runs, like its
/// open, run a tree no commit holds, so a run that fails on the
/// workload's own terms there (a global setup module of the base's code
/// that throws on the fix's data before any reporter writes, `NoReport`)
/// is the fix's `Unknown`, first run or second; one of the host's stays a
/// job failure naming D's run (`pod_d_is_checked_closed_and_counted`).
#[test]
fn a_workload_failure_running_d_is_unknown() {
    use boneli_app::FaultOrigin::{Host, Workload};
    let gate = Gate::new().fixing("test/fixtures/input.json", Some(b"{}\n"));
    let no_report = |origin| {
        Err(ReplicaError::NoReport {
            detail: String::from("no test report could be read whole"),
            origin,
        })
    };
    let failed = || {
        Err(ReplicaError::Failed {
            detail: String::from("globalSetup threw"),
            origin: Workload,
            timed_out: false,
        })
    };
    for (what, answers, runs) in [
        ("first run, no report", vec![no_report(Workload)], 1),
        (
            "second run, no report",
            vec![Ok(reproduced()), no_report(Workload)],
            2,
        ),
        ("first run failed", vec![failed()], 1),
    ] {
        let replica = gate.replica().on(&gate.d(), file_of(REPRO), answers);
        let (got, v) = opened(&gate, replica);
        let checks = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            checks,
            FixChecks {
                reproduction_test: TestStatus::Unknown,
                ..passing()
            },
            "{what}"
        );
        assert_ne!(fix_gate(&checks), GateOutcome::Pass, "{what}");
        assert_eq!(v.replica.opens(), 6, "{what}");
        assert_eq!(runs_by_pod(&v.replica.calls())[5].len(), runs, "{what}");
    }
    let replica = gate
        .replica()
        .on(&gate.d(), file_of(REPRO), vec![no_report(Host)]);
    let (got, _) = opened(&gate, replica);
    let detail = got.expect_err("a host's no report");
    assert!(
        detail.starts_with("test verify-file-without-code (pod D): "),
        "{detail}"
    );
}

/// Known limit (ADR-108, D7, KL1): an expectation in a code file the fix
/// changes is code, so the fix is judged like any code-only fix.
#[test]
fn expectation_in_a_changed_code_file_is_a_known_limit() {
    let mut gate = Gate::new()
        .without_change_at("lib/sum.js")
        .fixing("lib/expected.js", Some(b"module.exports = 2;\n"));
    gate.base
        .push(("lib/expected.js", b"module.exports = 3;\n".to_vec()));
    let (got, v) = gate.verify(gate.replica());
    assert_eq!(got.expect("observed").reproduction_test, TestStatus::Passed);
    assert_eq!(v.replica.opens(), 5, "no pod D");
}

/// Known limit (ADR-108, D7, KL2): an expectation rewritten to the fix's
/// own output beside a code change that makes that output; on the base's
/// code the rewritten expectation still fails alike R, so D reproduces and
/// the fix passes.
#[test]
fn expectation_moved_to_the_fix_output_is_a_known_limit() {
    let mut gate = Gate::new()
        .fixing(
            "lib/sum.js",
            Some(b"module.exports = (a, b) => a + b + 2;\n"),
        )
        .fixing("util/expected.txt", Some(b"4\n"));
    gate.base.push(("util/expected.txt", b"2\n".to_vec()));
    let (got, v) = gate.verify(gate.replica());
    assert_eq!(got.expect("observed").reproduction_test, TestStatus::Passed);
    assert_eq!(v.replica.opens(), 6, "pod D reproduced");
}

/// The code class and what pod D puts back (ADR-108, D1 and D3): a name
/// is code only when it ends with one of the 11 module extensions byte
/// for byte and is longer than it; every look-alike is data, kept in D,
/// the side that refuses. Only a same-kind modification of a regular file
/// and the removal of a plain file that no other change replaces at an
/// ancestor or beneath it go back, each with the base's bytes, in path
/// order; the test's own change is neither code nor data.
#[test]
fn code_split_table() {
    use crate::code_split::{CodeSplit, is_code, split};
    for name in [
        "a.ts",
        "a.d.ts",
        "a.tsx",
        "a.mjs",
        "a.cjs",
        "a.js",
        "a.jsx",
        "a.mts",
        "a.d.mts",
        "a.cts",
        "a.d.cts",
        "lib/deep/a.ts",
        "a\u{200b}.ts",
        "dir.json/a.js",
        // Longer than `.ts`, whose stem is `.d`.
        ".d.ts",
    ] {
        assert!(is_code(name), "{name:?} is code");
    }
    for name in [
        ".ts",
        "lib/.js",
        "a.TS",
        "a.Js",
        "a.ts ",
        "a.ts.",
        "a.ts.snap",
        "a.tsx.map",
        "a.json",
        "a.vue",
        "a.md",
        "a.t\u{455}",
        "a\u{ff0e}ts",
        "a.ts:x",
        "dir.ts/readme",
        "",
    ] {
        assert!(!is_code(name), "{name:?} is no code");
    }

    let test = rel(REPRO);
    let file = |data: &[u8]| Some(file_entry(EntryKind::File, data));
    let exec = |data: &[u8]| Some(file_entry(EntryKind::Executable, data));
    let link = |data: &[u8]| Some(file_entry(EntryKind::Symlink, data));
    let of = |changes: Vec<Change>| {
        split(
            &Patch {
                changes,
                base_links: Vec::new(),
            },
            &test,
        )
    };
    let back = |path: &str, data: &[u8]| (rel(path), data.to_vec());
    let kept = |code: bool, data: bool| CodeSplit {
        code,
        data,
        reverts: Vec::new(),
    };

    // The test's change alone, a module itself: neither class.
    assert_eq!(
        of(vec![change(REPRO, file(b"old"), file(b"new"))]),
        kept(false, false)
    );
    assert_eq!(
        of(vec![change(REPRO, None, file(b"new"))]),
        kept(false, false)
    );
    // Data alone.
    assert_eq!(
        of(vec![change("a.ts.snap", None, file(b"2"))]),
        kept(false, true)
    );
    // Modifications of each regular kind go back with the base's bytes,
    // first and last of the patch included, in its order.
    assert_eq!(
        of(vec![
            change("a/first.js", file(b"base a"), file(b"fix a")),
            change("m/x.json", file(b"1"), file(b"2")),
            change(REPRO, None, file(b"t")),
            change("z/last.ts", exec(b"base z"), exec(b"fix z")),
        ]),
        CodeSplit {
            code: true,
            data: true,
            reverts: vec![back("a/first.js", b"base a"), back("z/last.ts", b"base z")],
        }
    );
    // A removed plain file goes back; a sibling whose name only starts
    // with its name is no ancestor and no entry beneath it.
    assert_eq!(
        of(vec![
            change("lib/a.js", file(b"gone"), None),
            change("lib/a.jsx", None, file(b"new")),
        ]),
        CodeSplit {
            code: true,
            data: false,
            reverts: vec![back("lib/a.js", b"gone")],
        }
    );
    // Kept as the fix has it, so D lacks or holds what F does.
    for (what, changes) in [
        (
            "an added code file",
            vec![change("lib/new.js", None, file(b"x"))],
        ),
        (
            "a file that became a folder",
            vec![
                change("lib/a.js", file(b"gone"), None),
                change("lib/a.js/x.json", None, file(b"{}")),
            ],
        ),
        (
            "a folder that became a file",
            vec![
                change("lib/a/b.js", file(b"gone"), None),
                change("lib/a", None, file(b"x")),
            ],
        ),
        (
            "a removed executable",
            vec![change("bin/run.js", exec(b"gone"), None)],
        ),
        (
            "an exec bit set",
            vec![change("bin/run.js", file(b"x"), exec(b"x"))],
        ),
        (
            "an exec bit cleared",
            vec![change("bin/run.js", exec(b"x"), file(b"y"))],
        ),
        (
            "a file that became a link",
            vec![change("lib/a.js", file(b"x"), link(b"b.js"))],
        ),
        (
            "a link changed",
            vec![change("lib/a.js", link(b"b.js"), link(b"c.js"))],
        ),
        (
            "a removed link",
            vec![change("lib/a.js", link(b"b.js"), None)],
        ),
        (
            "a path that is no relative path",
            vec![change("lib\\a.js", file(b"x"), file(b"y"))],
        ),
        (
            "an empty component",
            vec![change("lib//a.js", file(b"x"), file(b"y"))],
        ),
        (
            "a dot component",
            vec![change("lib/./a.js", file(b"x"), file(b"y"))],
        ),
        (
            "repository metadata",
            vec![change(".git/hooks/a.js", file(b"x"), file(b"y"))],
        ),
    ] {
        let got = of(changes);
        assert!(got.code, "{what}: code");
        assert!(got.reverts.is_empty(), "{what}: {:?}", got.reverts);
    }
}

/// Pod D's verdict (ADR-108, D3), on the reproduction's cases alone (the
/// cases R failed; review run 1 of PR #386, finding 1): `Passed` only when
/// D and D' both show each of them not passing, alike, as often as R, at a
/// non-zero exit of one suite; `FailedOnAssertion` when both pass one of
/// them; every other pair, one pass among them, `Unknown`. The file's
/// other cases never count.
#[test]
fn without_code_status_table() {
    use crate::outcome::without_code_status;
    use CaseOutcome::{Errored, Failed, Passed, Skipped};
    use TestStatus::{FailedOnAssertion, Unknown};
    let r = reproduced();
    let at = |d: &TestReport, again: &TestReport| without_code_status(&r, d, again);
    let both = |d: &TestReport, again: &TestReport| (at(d, again), at(again, d));
    let of = |cases: Vec<TestCase>| report(ExitStatus::Code(1), cases);
    assert_eq!(at(&reproduced(), &reproduced()), TestStatus::Passed);
    assert_eq!(at(&fixed(), &fixed()), FailedOnAssertion);
    assert_eq!(both(&fixed(), &reproduced()), (Unknown, Unknown));
    // The reproduction's case not passing, the other case as it may.
    let errored = of(vec![
        case(REPRO, "passes first", Passed),
        case(REPRO, "fails on the bug", Errored),
    ]);
    let thrown = of(vec![
        case(REPRO, "passes first", Failed),
        failed_with("fails on the bug", node_type_errors().to_vec()),
    ]);
    let other_failed = of(vec![
        case(REPRO, "passes first", Failed),
        case(REPRO, "fails on the bug", Failed),
    ]);
    let other_gone = of(vec![case(REPRO, "fails on the bug", Failed)]);
    let mut other_added = reproduced();
    other_added.runs[0].cases.push(case(REPRO, "new", Passed));
    // With R's run beside it, the bug case ended alike only where only
    // the other case moved.
    for (what, d, beside_r) in [
        ("errored", &errored, Unknown),
        ("thrown", &thrown, Unknown),
        ("the other case failed", &other_failed, TestStatus::Passed),
        ("the other case gone", &other_gone, TestStatus::Passed),
        ("a case added", &other_added, TestStatus::Passed),
    ] {
        assert_eq!(at(d, d), TestStatus::Passed, "{what} twice");
        assert_eq!(both(d, &reproduced()), (beside_r, beside_r), "{what}");
        assert_eq!(both(d, &fixed()), (Unknown, Unknown), "{what}");
    }
    assert_eq!(at(&other_failed, &other_gone), TestStatus::Passed);
    // The reproduction's case passing, whatever the other case does.
    let bug_passed = of(vec![
        case(REPRO, "passes first", Failed),
        case(REPRO, "fails on the bug", Passed),
    ]);
    let mut extra = fixed();
    extra.runs[0].cases.push(case(REPRO, "new", Passed));
    assert_eq!(at(&bug_passed, &bug_passed), FailedOnAssertion);
    assert_eq!(at(&bug_passed, &fixed()), FailedOnAssertion);
    assert_eq!(at(&fixed(), &extra), FailedOnAssertion);
    assert_eq!(both(&bug_passed, &other_failed), (Unknown, Unknown));
    // The reproduction's case not seen failing.
    let mut timed_out = reproduced();
    timed_out.runs[0].status = ExitStatus::TimedOut;
    let mut killed = reproduced();
    killed.runs[0].status = ExitStatus::Signal(9);
    let mut exit_zero = reproduced();
    exit_zero.runs[0].status = ExitStatus::Code(0);
    let mut two_runs = reproduced();
    two_runs.runs.push(two_runs.runs[0].clone());
    let mut twice = reproduced();
    twice.runs[0]
        .cases
        .push(case(REPRO, "fails on the bug", Failed));
    let mut other_suite = reproduced();
    other_suite.runs[0].suite = String::from("e2e");
    for (what, d) in [
        ("vanished", green(&[(REPRO, "passes first")])),
        (
            "skipped",
            of(vec![
                case(REPRO, "passes first", Passed),
                case(REPRO, "fails on the bug", Skipped),
            ]),
        ),
        ("failed to load", of(vec![case(REPRO, REPRO, Failed)])),
        ("timed out", timed_out),
        ("killed", killed),
        ("exit 0", exit_zero),
        ("two runs", two_runs),
        ("reported twice", twice),
        ("another suite", other_suite),
    ] {
        assert_eq!(at(&d, &d), Unknown, "{what} twice");
        assert_eq!(both(&d, &reproduced()), (Unknown, Unknown), "{what}");
    }
    // A reproduction with no failed case is never judged passed.
    let none = green(&[(REPRO, "passes first"), (REPRO, "fails on the bug")]);
    assert_eq!(
        without_code_status(&none, &reproduced(), &reproduced()),
        Unknown
    );
    // How a failure ended counts between D and D', as `agree` counts it.
    let timed = of(vec![
        case(REPRO, "passes first", Passed),
        failed_with("fails on the bug", vec![node_timeout()]),
    ]);
    assert_eq!(at(&timed, &timed), TestStatus::Passed);
    assert_eq!(both(&timed, &reproduced()), (Unknown, Unknown));
}

// ---------------------------------------------- The base check (#338) ---

/// The base check on `gate`'s base and `replica`: the result and the
/// verifier.
fn base_check(
    gate: &Gate,
    replica: TreeReplica,
) -> (
    Result<BaseCheck, String>,
    ReplicaVerifier<TestGit, TreeReplica, TestIds>,
) {
    base_check_on(gate.git(), replica)
}

fn base_check_on(
    git: TestGit,
    replica: TreeReplica,
) -> (
    Result<BaseCheck, String>,
    ReplicaVerifier<TestGit, TreeReplica, TestIds>,
) {
    let v = verifier(git, replica);
    let got = v
        .check_base(&sha(BASE))
        .map_err(|f| String::from(f.detail()));
    (got, v)
}

/// A green base: the baseline and the excluded file green, both checks
/// clean, so no problem. One pod, pod B, through `open_checked`, which runs
/// what the gate's pod B runs and nothing else; no id is drawn.
#[test]
fn base_check_green() {
    let gate = Gate::excluding();
    let replica = gate
        .replica()
        .checking(&[CodeCheck::Typecheck, CodeCheck::Lint]);
    let (got, v) = base_check(&gate, replica);
    assert_eq!(
        got,
        Ok(BaseCheck {
            green: true,
            baseline: CaseCounts {
                passed: 1,
                failed: 0,
                errored: 0,
                skipped: 0,
            },
            problems: Vec::new(),
        })
    );
    assert_eq!(
        v.git.calls(),
        vec![
            "fetch_base",
            "patch_between checkout-1 checkout-1",
            "read test/excluded.test.js",
            "files checkout-1",
            "snapshot checkout-1",
            "changes_between",
        ]
    );
    let id = prepared();
    let pod = ReplicaPodId::new(String::from("pod-1"));
    let test = |run: &str, selection: Selection| Call::Test {
        pod: pod.clone(),
        run: String::from(run),
        selection,
    };
    assert_eq!(
        v.replica.calls(),
        vec![
            Call::RunnerPaths(id.clone()),
            Call::ExcludedFiles(id.clone()),
            Call::CodeChecks(id.clone()),
            Call::CheckCommands(id.clone()),
            Call::OpenChecked {
                prepared: id,
                workspace: gate.b(),
            },
            Call::Checked {
                pod: pod.clone(),
                check: CodeCheck::Lint,
            },
            Call::Checked {
                pod: pod.clone(),
                check: CodeCheck::Typecheck,
            },
            Call::Export(pod.clone()),
            test("verify-baseline", Selection::Baseline),
            test("verify-excluded-0", file_of(EXCLUDED)),
            Call::Close(pod),
        ]
    );
    assert!(v.ids.drawn().is_empty());
    // Without a declared check: `open`, a `Verify` pod with no broker.
    let gate = Gate::new();
    let (got, v) = base_check(&gate, gate.replica());
    assert!(got.expect("observed").green);
    let calls = v.replica.calls();
    assert!(
        calls.contains(&Call::Open {
            prepared: prepared(),
            phase: Phase::Verify,
            brokers: 0,
            workspace: gate.b(),
        }),
        "{calls:?}"
    );
    assert_eq!(v.replica.opens(), 1);
    assert_eq!(closes(&calls), 1);
}

/// A baseline that is not green is a problem: a failed case, or every
/// case passed under `min_passed` (the adapter's `green` false). A report
/// the adapter could not give is the job's failure, as in the gate.
#[test]
fn base_check_red_baseline() {
    let gate = Gate::new();
    let failed = report(
        ExitStatus::Code(1),
        vec![
            case(UNIT, "top level", CaseOutcome::Passed),
            case(UNIT, "breaks", CaseOutcome::Failed),
            case(UNIT, "throws", CaseOutcome::Errored),
            case(UNIT, "later", CaseOutcome::Skipped),
        ],
    );
    let mut under_min = base_baseline();
    under_min.green = false;
    for (what, baseline, counts) in [
        (
            "a failed case",
            failed,
            CaseCounts {
                passed: 1,
                failed: 1,
                errored: 1,
                skipped: 1,
            },
        ),
        (
            "min_passed not met",
            under_min,
            CaseCounts {
                passed: 1,
                failed: 0,
                errored: 0,
                skipped: 0,
            },
        ),
    ] {
        let replica = gate
            .replica()
            .on(&gate.b(), Selection::Baseline, vec![Ok(baseline)]);
        let (got, v) = base_check(&gate, replica);
        assert_eq!(
            got,
            Ok(BaseCheck {
                green: false,
                baseline: counts,
                problems: vec![BaseProblem::BaselineNotGreen],
            }),
            "{what}"
        );
        assert_eq!(closes(&v.replica.calls()), 1, "{what}");
    }
    let replica = gate.replica().on(
        &gate.b(),
        Selection::Baseline,
        vec![Err(ReplicaError::NoReport {
            detail: String::from("an unhandled rejection"),
            origin: FaultOrigin::Workload,
        })],
    );
    let (got, v) = base_check(&gate, replica);
    let detail = got.expect_err("no report");
    assert!(
        detail.starts_with("test verify-baseline (pod B): "),
        "{detail}"
    );
    assert!(detail.contains("unhandled rejection"), "{detail}");
    assert_eq!(closes(&v.replica.calls()), 1);
}

/// An excluded file that is not clean alone on the base is a problem that
/// names its suite and file: a failed case, an exit that is not 0, no case.
#[test]
fn base_check_red_excluded_file() {
    let gate = Gate::excluding();
    for (what, file) in [
        (
            "a failed case",
            report(
                ExitStatus::Code(1),
                vec![case(EXCLUDED, "doubles", CaseOutcome::Failed)],
            ),
        ),
        (
            "exit 1, every case passed",
            report(
                ExitStatus::Code(1),
                vec![case(EXCLUDED, "doubles", CaseOutcome::Passed)],
            ),
        ),
        ("no case", report(ExitStatus::Code(0), vec![])),
    ] {
        let replica = gate
            .replica()
            .on(&gate.b(), file_of(EXCLUDED), vec![Ok(file)]);
        let (got, _) = base_check(&gate, replica);
        let got = got.expect(what);
        assert!(!got.green, "{what}");
        assert_eq!(
            got.problems,
            vec![BaseProblem::ExcludedFileNotClean {
                suite: String::from("unit"),
                file: rel(EXCLUDED),
            }],
            "{what}"
        );
    }
    // An excluded file that is no regular file at the base is the
    // configuration's failure, before any pod, as in the gate.
    let replica = gate
        .replica()
        .excluding(&[("unit", &["test/absent.test.js"])]);
    let (got, v) = base_check(&gate, replica);
    assert!(got.expect_err("absent").starts_with("excluded_files: "));
    assert_eq!(v.replica.opens(), 0);
}

/// A declared check that is not clean on the base is a problem naming the
/// check and its outcome: lint `Findings`, typecheck `Broken`, and an
/// adapter whose outcome contradicts its exit, which the gate takes as
/// `Broken` too. Both problems are named, lint first.
#[test]
fn base_check_red_code_check() {
    let gate = Gate::new();
    let lying = CodeCheckRun {
        status: ExitStatus::Code(0),
        ..check_run(CodeCheck::Typecheck, CodeCheckOutcome::Findings)
    };
    for (what, typecheck) in [
        (
            "broken",
            check_run(CodeCheck::Typecheck, CodeCheckOutcome::Broken),
        ),
        ("findings with exit 0", lying),
    ] {
        let replica = gate
            .replica()
            .checking(&[CodeCheck::Lint, CodeCheck::Typecheck])
            .check_on(
                &gate.b(),
                CodeCheck::Lint,
                Ok(check_run(CodeCheck::Lint, CodeCheckOutcome::Findings)),
            )
            .check_on(&gate.b(), CodeCheck::Typecheck, Ok(typecheck));
        let (got, _) = base_check(&gate, replica);
        let got = got.expect(what);
        assert!(!got.green, "{what}");
        assert_eq!(
            got.problems,
            vec![
                BaseProblem::CheckNotClean {
                    check: CodeCheck::Lint,
                    outcome: CodeCheckOutcome::Findings,
                },
                BaseProblem::CheckNotClean {
                    check: CodeCheck::Typecheck,
                    outcome: CodeCheckOutcome::Broken,
                },
            ],
            "{what}"
        );
    }
    // A check the configuration does not declare is never a problem.
    let replica = gate.replica().checking(&[CodeCheck::Lint]).check_on(
        &gate.b(),
        CodeCheck::Typecheck,
        Ok(check_run(CodeCheck::Typecheck, CodeCheckOutcome::Broken)),
    );
    assert!(base_check(&gate, replica).0.expect("observed").green);
}

/// An open that wrote into the base's tree is the job's failure, as in
/// the gate's pod B (ADR-079): no run starts in the pod, and it is closed.
#[test]
fn base_check_open_writes() {
    let gate = Gate::new();
    let replica = gate
        .replica()
        .writing(1, &[("setup/vitest.ts", Some(b"// AGENT-BYTES"))]);
    let (got, v) = base_check(&gate, replica);
    let detail = got.expect_err("R1");
    assert!(detail.starts_with("the open of pod B: "), "{detail}");
    assert!(detail.contains("(ADR-079, R1)"), "{detail}");
    let calls = v.replica.calls();
    assert!(runs_by_pod(&calls)[0].is_empty(), "{calls:?}");
    assert_eq!(closes(&calls), 1);
    // A listed node at a runner path the base lacks (R2, ADR-089).
    let mut replica = gate
        .replica()
        .skipping(1, &[("vitest.config.ts", SkippedKind::Fifo)]);
    replica.runner_paths = Ok(vec![rel("setup/vitest.ts"), rel("vitest.config.ts")]);
    let detail = base_check(&gate, replica).0.expect_err("R2");
    assert!(detail.contains("(ADR-079, R2)"), "{detail}");
}

/// Pod B closes on every path; a close that fails discards the verdict, so
/// no `BaseCheck` comes from a pod that may still hold a run.
#[test]
fn base_check_closes_its_pod() {
    let gate = Gate::excluding();
    let failed = || ReplicaError::Failed {
        detail: String::from("destroy failed"),
        origin: FaultOrigin::Host,
        timed_out: false,
    };
    // A run that fails.
    let replica = gate.replica().on(
        &gate.b(),
        file_of(EXCLUDED),
        vec![Err(ReplicaError::Failed {
            detail: String::from("exec failed"),
            origin: FaultOrigin::Host,
            timed_out: false,
        })],
    );
    let (got, v) = base_check(&gate, replica);
    let detail = got.expect_err("run");
    assert!(
        detail.starts_with("test verify-excluded-0 (pod B): "),
        "{detail}"
    );
    assert_eq!(closes(&v.replica.calls()), 1);
    // A close that fails after a green base.
    let mut replica = gate.replica();
    replica.close_fault = Some(failed());
    let (got, v) = base_check(&gate, replica);
    let detail = got.expect_err("close");
    assert!(detail.starts_with("close (pod B): "), "{detail}");
    assert!(detail.contains("discarded"), "{detail}");
    assert_eq!(closes(&v.replica.calls()), 1);
    // A check run the adapter did not list, inside the pod.
    let mut replica = gate.replica().checking(&[CodeCheck::Lint]);
    replica.runs_override = Some(vec![check_run(
        CodeCheck::Typecheck,
        CodeCheckOutcome::Clean,
    )]);
    let (got, v) = base_check(&gate, replica);
    assert!(
        got.expect_err("unlisted")
            .starts_with("open_checked (pod B): ")
    );
    assert_eq!(closes(&v.replica.calls()), 1);
    // An open that fails leaves no pod to close.
    let mut replica = gate.replica();
    replica.open_fault = Some(ReplicaError::Setup {
        detail: String::from("seed failed"),
        origin: FaultOrigin::Workload,
        timed_out: false,
    });
    let (got, v) = base_check(&gate, replica);
    assert!(got.expect_err("open").starts_with("open (pod B): "));
    assert_eq!(closes(&v.replica.calls()), 0);
}

/// The base check agrees with the gate's pod B on every base this suite
/// scripts for it: the baseline green, failing or under `min_passed`, the
/// excluded file clean, failing or without a case, and each declared check
/// clean, with findings or broken. The base is red exactly when the fix
/// gate, on a fix that passes everything else and whose checks have
/// findings on F, gives `previously_green_tests` `Unknown` (B gives no
/// reference) or a check `Unknown(Outcomes)` (B not clean; on a clean B
/// the same F is `Failed(Findings)`), each problem matching its field.
#[test]
fn base_check_agrees_with_pod_b() {
    let gate = Gate::excluding();
    let mut under_min = base_baseline();
    under_min.green = false;
    let baselines = [
        ("green", base_baseline()),
        (
            "failing",
            report(
                ExitStatus::Code(1),
                vec![case(UNIT, "top level", CaseOutcome::Failed)],
            ),
        ),
        ("under min_passed", under_min),
    ];
    let files = [
        ("clean", excluded_clean(EXCLUDED)),
        (
            "failing",
            report(
                ExitStatus::Code(1),
                vec![case(EXCLUDED, "doubles", CaseOutcome::Failed)],
            ),
        ),
        ("no case", report(ExitStatus::Code(0), vec![])),
    ];
    let outcomes = [
        CodeCheckOutcome::Clean,
        CodeCheckOutcome::Findings,
        CodeCheckOutcome::Broken,
    ];
    let mut red = 0;
    let mut combinations = 0;
    for (b_what, baseline) in &baselines {
        for (f_what, file) in &files {
            for lint in outcomes {
                for typecheck in outcomes {
                    let what = format!("baseline {b_what}, file {f_what}, {lint:?}/{typecheck:?}");
                    let replica = || {
                        gate.replica()
                            .checking(&[CodeCheck::Lint, CodeCheck::Typecheck])
                            .on(&gate.b(), Selection::Baseline, vec![Ok(baseline.clone())])
                            .on(&gate.b(), file_of(EXCLUDED), vec![Ok(file.clone())])
                            .check_on(
                                &gate.b(),
                                CodeCheck::Lint,
                                Ok(check_run(CodeCheck::Lint, lint)),
                            )
                            .check_on(
                                &gate.b(),
                                CodeCheck::Typecheck,
                                Ok(check_run(CodeCheck::Typecheck, typecheck)),
                            )
                            .check_on(
                                &gate.f(),
                                CodeCheck::Lint,
                                Ok(check_run(CodeCheck::Lint, CodeCheckOutcome::Findings)),
                            )
                            .check_on(
                                &gate.f(),
                                CodeCheck::Typecheck,
                                Ok(check_run(CodeCheck::Typecheck, CodeCheckOutcome::Findings)),
                            )
                    };
                    let base = base_check(&gate, replica()).0.expect(&what);
                    let fix = gate.verify(replica()).0.expect(&what);
                    assert_eq!(fix.reproduction_test, TestStatus::Passed, "{what}");
                    assert_eq!(
                        fix.reproduction_test_unchanged,
                        CheckStatus::Passed,
                        "{what}"
                    );
                    let no_reference = base.problems.iter().any(|p| {
                        matches!(
                            p,
                            BaseProblem::BaselineNotGreen
                                | BaseProblem::ExcludedFileNotClean { .. }
                        )
                    });
                    assert_eq!(
                        fix.previously_green_tests == CheckStatus::Unknown,
                        no_reference,
                        "{what}"
                    );
                    if !no_reference {
                        assert_eq!(fix.previously_green_tests, CheckStatus::Passed, "{what}");
                    }
                    for (check, status) in [
                        (CodeCheck::Lint, fix.lint),
                        (CodeCheck::Typecheck, fix.typecheck),
                    ] {
                        let not_clean = base.problems.iter().any(|p| {
                            matches!(p, BaseProblem::CheckNotClean { check: c, .. } if *c == check)
                        });
                        let want = if not_clean { OUTCOMES } else { FINDINGS };
                        assert_eq!(status, want, "{what}: {check}");
                    }
                    let gate_says_red = fix.previously_green_tests == CheckStatus::Unknown
                        || fix.lint == OUTCOMES
                        || fix.typecheck == OUTCOMES;
                    assert_eq!(base.green, !gate_says_red, "{what}");
                    assert_eq!(base.green, base.problems.is_empty(), "{what}");
                    red += usize::from(!base.green);
                    combinations += 1;
                }
            }
        }
    }
    assert_eq!(combinations, 81);
    // Only the all-green row passes: 1 of 3 baselines × 1 of 3 files ×
    // 1 of 9 check pairs.
    assert_eq!(red, 80);
}

/// `git` with the base's own links, the patch from the base (`checkout-1`)
/// to itself, as `links`.
fn base_links_git(gate: &Gate, links: Result<Patch, UnreadablePath>) -> TestGit {
    let mut git = gate.git();
    git.faults
        .patch_to
        .insert(String::from("checkout-1"), Ok(links));
    git
}

/// A base link that may come back into the workspace (ADR-088) makes the
/// base red: the gate refuses every fix on it before any pod (the
/// fix-gate test above), and the base check names it with the gate's own
/// detail. Pod B still runs, so its problems come with it.
#[test]
fn base_check_refuses_a_base_link_back_through_proc() {
    let gate = Gate::new();
    let git = base_links_git(&gate, patch(vec![], links_back_through_proc()));
    let (got, v) = base_check_on(git, gate.replica());
    let got = got.expect("pod B runs");
    assert!(!got.green);
    let [BaseProblem::BaseLinkRefused { detail }] = got.problems.as_slice() else {
        panic!("{:?}", got.problems);
    };
    assert!(
        detail.starts_with("the base: symlink 1 of the base, \"p/q/l\", leaves the workspace"),
        "{detail}"
    );
    assert!(
        detail.contains("no diff on this base can be judged"),
        "{detail}"
    );
    assert_eq!(v.replica.opens(), 1);
    assert_eq!(closes(&v.replica.calls()), 1);
}

/// A base link at a TypeScript configuration name is refused by the
/// runner-path rule on every replica, and with a declared check by the
/// code-check name rule too: both are named, in the gate's order. A link
/// at a code-check configuration name only matters with a declared check.
#[test]
fn base_check_refuses_config_name_links() {
    let gate = Gate::new();
    let link = |path: &str, target: &[u8]| {
        patch(
            vec![],
            vec![BaseLink {
                path: String::from(path),
                target: target.to_vec(),
            }],
        )
    };
    let tsconfig = || link("pkg/tsconfig.json", b"../tsconfig.base.json");
    let (got, _) = base_check_on(base_links_git(&gate, tsconfig()), gate.replica());
    let got = got.expect("pod B runs");
    let [BaseProblem::BaseLinkRefused { detail }] = got.problems.as_slice() else {
        panic!("{:?}", got.problems);
    };
    assert!(
        detail.starts_with("the base: symlink 0 of the base is at a TypeScript configuration"),
        "{detail}"
    );
    let (got, _) = base_check_on(
        base_links_git(&gate, tsconfig()),
        gate.replica().checking(&[CodeCheck::Lint]),
    );
    let got = got.expect("pod B runs");
    let [
        BaseProblem::BaseLinkRefused { detail: names },
        BaseProblem::BaseLinkRefused { detail: checks },
    ] = got.problems.as_slice()
    else {
        panic!("{:?}", got.problems);
    };
    assert!(names.contains("so a tool reads a target"), "{names}");
    assert!(
        checks.contains("so a code check reads a target"),
        "{checks}"
    );
    let biome = || link("apps/web/biome.json", b"elsewhere");
    let (got, _) = base_check_on(base_links_git(&gate, biome()), gate.replica());
    assert!(got.expect("pod B runs").green);
    let (got, _) = base_check_on(
        base_links_git(&gate, biome()),
        gate.replica().checking(&[CodeCheck::Lint]),
    );
    assert!(!got.expect("pod B runs").green);
}

/// A base whose links cannot be read (a path that is not UTF-8) is red:
/// the gate refuses every test whose patch it cannot read. An error of the
/// port is a failure of the check, before any pod.
#[test]
fn base_check_unreadable_links() {
    let gate = Gate::new();
    let git = base_links_git(&gate, Err(UnreadablePath::BaseLink { index: 0 }));
    let (got, v) = base_check_on(git, gate.replica());
    let got = got.expect("pod B runs");
    assert_eq!(
        got.problems,
        vec![BaseProblem::BaseLinkRefused {
            detail: String::from(
                "the base: a path of the tree is not UTF-8 (BaseLink { index: 0 }), so no rule \
                 of the gate can read a test or a fix on it"
            ),
        }]
    );
    assert_eq!(v.replica.opens(), 1);
    let mut git = gate.git();
    git.faults.patch = Some(Err(GitError::UnknownCheckout));
    let (got, v) = base_check_on(git, gate.replica());
    let detail = got.expect_err("the port's error");
    assert!(detail.starts_with("patch_between (the base): "), "{detail}");
    assert_eq!(v.replica.opens(), 0);
}

/// Base links named with a backslash, which the workspace carries but the
/// path rule refuses (ADR-018, D5): the run's patch policy refuses every
/// fix on such a base before the gate, so the base is red, with the
/// policy's own violations, the first [`MAX_NAMED_VIOLATIONS`] named and
/// the rest counted, as the policy's verdict names and counts them. Pod B
/// still runs.
#[test]
fn base_check_refuses_backslash_named_links() {
    assert_eq!(MAX_NAMED_VIOLATIONS, 32);
    let gate = Gate::new();
    let links = |n: usize| -> Vec<BaseLink> {
        (0..n)
            .map(|i| BaseLink {
                path: format!("lib\\link{i:02}.js"),
                target: b"sum.js".to_vec(),
            })
            .collect()
    };
    let policy = |n: usize| match patch_policy(
        &Patch {
            changes: vec![change(
                "lib/sum.js",
                Some(file_entry(EntryKind::File, base_files()[0].1)),
                Some(file_entry(EntryKind::File, FIXED_SUM)),
            )],
            base_links: links(n),
        },
        &PatchLimits::DEFAULT,
    ) {
        PatchVerdict::Reject(violations) => violations,
        pass @ PatchVerdict::Pass { .. } => panic!("{pass:?}"),
    };
    for (n, named, left_out) in [(1, 1, 0), (32, 32, 0), (33, 32, 1), (40, 32, 8)] {
        let git = base_links_git(&gate, patch(vec![], links(n)));
        let (got, v) = base_check_on(git, gate.replica());
        let got = got.expect("pod B runs");
        assert!(!got.green, "{n}");
        let all = base_link_violations(&links(n));
        assert_eq!(all.len(), n, "{n}");
        assert!(
            all.iter()
                .all(|v| matches!(v, PatchViolation::BaseLinkMalformed { .. })),
            "{n}"
        );
        assert_eq!(
            got.problems,
            vec![BaseProblem::BaseLinksMalformed {
                violations: all[..named].to_vec(),
                left_out,
            }],
            "{n}"
        );
        // The policy's verdict names the same ones and counts the same
        // rest (#408).
        let mut verdict = all[..named].to_vec();
        if left_out > 0 {
            verdict.push(PatchViolation::BaseLinksLeftOut { count: left_out });
        }
        assert_eq!(policy(n), verdict, "{n}");
        assert_eq!(v.replica.opens(), 1, "{n}");
    }
}

/// The base check and the patch policy cannot drift on base links. On
/// every set of base links below (each path and target alone, every
/// ordered pair of paths, each protected path with each target, a link
/// both malformed and protected, and the cases where the policy gives up
/// a protected link's resolution: a target not UTF-8, one over
/// `MAX_TARGET`, 2^10 case-alias branches, the work budget spent):
///
/// - the base check's named and counted malformed links are exactly the
///   `BaseLinkMalformed` violations the policy gives each fix on the base;
/// - when the base check names no policy problem, an honest one-file fix
///   of a regular file no protected link reaches passes the policy;
/// - when it names guards that protect every path, the policy refuses that
///   fix for each of them: `Forbidden` with the lowest class, and
///   `TestConfigChanged`.
#[test]
fn base_check_agrees_with_the_patch_policy_on_base_links() {
    let gate = Gate::new();
    let paths = [
        "a",
        "b",
        "lib\\x.js",
        "",
        ".",
        "..",
        "a//b",
        "/abs",
        "a/./b",
        "a/",
        ".git/x",
    ];
    let targets: [&[u8]; 3] = [b"x", b"", b"a\0b"];
    let link = |path: &str, target: &[u8]| BaseLink {
        path: String::from(path),
        target: target.to_vec(),
    };
    let mut sets: Vec<Vec<BaseLink>> = vec![vec![]];
    for path in paths {
        for target in targets {
            sets.push(vec![link(path, target)]);
        }
    }
    for first in paths {
        for second in paths {
            sets.push(vec![link(first, b"x"), link(second, b"x")]);
        }
    }
    let long = vec![b'a'; MAX_TARGET + 1];
    let protected = [
        ".github/workflows/ci.yml",
        "CODEOWNERS",
        "Dockerfile",
        "package.json",
        "vitest.config.ts",
        "test/x.test.js",
    ];
    let protected_targets: [&[u8]; 5] = [b"x", b"../x", b"x\xffy", b"\xfe", &long];
    for path in protected {
        for target in protected_targets {
            sets.push(vec![link(path, target)]);
        }
    }
    // Malformed and protected: step 3 refuses, step 4 never runs.
    sets.push(vec![
        link(".github/workflows/ci.yml", b"\xfe"),
        link("lib\\x.js", b"x"),
    ]);
    // Case aliases: every `l<i>`/`L<i>` pair doubles the branches, 2^10
    // over `MAX_STATES`, all UTF-8 and well formed.
    let mut aliases = vec![link(".github/ci.yml", b"../l0/x")];
    for upper in [true, false] {
        for i in 0..10 {
            let (name, next) = if upper {
                (format!("L{i}"), format!("l{}", i + 1))
            } else {
                (format!("l{i}"), format!("L{}", i + 1))
            };
            aliases.push(link(&name, next.as_bytes()));
        }
    }
    sets.push(aliases);
    // The work budget: 300 protected links whose targets each walk 2,000
    // components, 4,000 bytes, together over `MAX_STEPS`.
    let deep = vec!["a"; 2_000].join("/");
    sets.push(
        (0..300)
            .map(|i| link(&format!(".github/workflows/w{i:03}.yml"), deep.as_bytes()))
            .collect(),
    );
    let honest = vec![change(
        "lib/sum.js",
        Some(file_entry(EntryKind::File, base_files()[0].1)),
        Some(file_entry(EntryKind::File, FIXED_SUM)),
    )];
    let fixes = [
        honest.clone(),
        vec![
            honest[0].clone(),
            change(
                REPRO,
                None,
                Some(file_entry(EntryKind::File, &repro_bytes())),
            ),
        ],
    ];
    let (mut malformed, mut everywhere, mut clean) = (0, 0, 0);
    let mut guards_of_set = Vec::new();
    for set in &sets {
        let what = format!("{:?}", set.iter().map(|l| &l.path).collect::<Vec<_>>());
        let (base, _) = base_check_on(
            base_links_git(&gate, patch(vec![], set.clone())),
            gate.replica(),
        );
        let base = base.expect(&what);
        let mut named: Vec<PatchViolation> = Vec::new();
        let mut guards: Vec<ProtectedEverywhere> = Vec::new();
        for problem in &base.problems {
            match problem {
                BaseProblem::BaseLinksMalformed {
                    violations,
                    left_out,
                } => {
                    assert_eq!(*left_out, 0, "{what}");
                    named.clone_from(violations);
                }
                BaseProblem::BaseLinksProtectEveryPath { guards: g } => guards.clone_from(g),
                _ => {}
            }
        }
        let verdicts: Vec<PatchVerdict> = fixes
            .iter()
            .map(|changes| {
                patch_policy(
                    &Patch {
                        changes: changes.clone(),
                        base_links: set.clone(),
                    },
                    &PatchLimits::DEFAULT,
                )
            })
            .collect();
        for verdict in &verdicts {
            let by_links: Vec<PatchViolation> = match verdict {
                PatchVerdict::Reject(violations) => violations
                    .iter()
                    .filter(|v| matches!(v, PatchViolation::BaseLinkMalformed { .. }))
                    .cloned()
                    .collect(),
                PatchVerdict::Pass { .. } => Vec::new(),
            };
            assert_eq!(named, by_links, "{what}");
        }
        let honest_verdict = &verdicts[0];
        if !named.is_empty() {
            assert!(guards.is_empty(), "{what}: step 4 never runs");
            assert!(!base.green, "{what}");
            malformed += 1;
        } else if guards.is_empty() {
            assert!(
                matches!(honest_verdict, PatchVerdict::Pass { .. }),
                "{what}: {honest_verdict:?}"
            );
            clean += 1;
        } else {
            let PatchVerdict::Reject(violations) = honest_verdict else {
                panic!("{what}: {honest_verdict:?}");
            };
            let lowest = guards
                .iter()
                .filter_map(|g| match g {
                    ProtectedEverywhere::Class(class) => Some(*class),
                    ProtectedEverywhere::TestConfig => None,
                })
                .min();
            if let Some(class) = lowest {
                assert!(
                    violations.contains(&PatchViolation::Forbidden { index: 0, class }),
                    "{what}: {violations:?}"
                );
            }
            assert_eq!(
                violations.contains(&PatchViolation::DisablesTests {
                    index: 0,
                    reason: TestDisabling::TestConfigChanged,
                }),
                guards.contains(&ProtectedEverywhere::TestConfig),
                "{what}: {violations:?}"
            );
            assert!(!base.green, "{what}");
            everywhere += 1;
        }
        guards_of_set.push(guards);
    }
    assert_eq!(sets.len(), 1 + 11 * 3 + 11 * 11 + 6 * 5 + 3);
    let ci = vec![ProtectedEverywhere::Class(ForbiddenClass::Ci)];
    let at = |i: usize| guards_of_set[i].clone();
    let first_protected = 1 + 11 * 3 + 11 * 11;
    // ci.yml with a target not UTF-8 (two of them) or over `MAX_TARGET`.
    for t in 2..5 {
        assert_eq!(at(first_protected + t), ci, "ci.yml target {t}");
    }
    // vitest.config.ts -> "\xfe".
    assert_eq!(
        at(first_protected + 4 * 5 + 3),
        vec![ProtectedEverywhere::TestConfig]
    );
    // A test file's guard alone protects test files only.
    assert_eq!(at(first_protected + 5 * 5 + 3), vec![]);
    // The case aliases and the spent budget.
    assert_eq!(at(sets.len() - 2), ci);
    assert_eq!(at(sets.len() - 1), ci);
    // Malformed: the 148 of the plain sets and the mixed one. Every path:
    // 5 protected paths × 3 targets the walk gives up on, the aliases and
    // the budget. Clean: 7 plain sets, each protected path with `x` and
    // `../x` (12), and the test file with the 3 others.
    assert_eq!((malformed, everywhere, clean), (149, 5 * 3 + 2, 7 + 12 + 3));
}

/// The base check and the fix gate cannot drift on base links: on every
/// set of base links below, with and without a declared check, the base
/// check names a refused link exactly when the gate refuses a test and a
/// fix that touch none of them before any pod, and with the gate's own
/// detail (the diff's name aside). A link that leads to a runner path is
/// refused only with a change on its way, so it leaves both green.
#[test]
fn base_check_agrees_with_the_gate_on_base_links() {
    let gate = Gate::new();
    let links = |list: &[(&str, &[u8])]| -> Vec<BaseLink> {
        list.iter()
            .map(|(path, target)| BaseLink {
                path: String::from(*path),
                target: target.to_vec(),
            })
            .collect()
    };
    let sets: Vec<(&str, Result<Vec<BaseLink>, UnreadablePath>)> = vec![
        ("none", Ok(vec![])),
        ("plain", Ok(links(&[("lib/link.js", b"sum.js")]))),
        ("back through /proc", Ok(links_back_through_proc())),
        ("ends in the root", Ok(links(&[("lib/up", b"../..")]))),
        ("into /tmp", Ok(links(&[("lib/t", b"/tmp/x")]))),
        ("above a runner path", Ok(links(&[("setup", b"elsewhere")]))),
        (
            "at a runner path",
            Ok(links(&[("setup/vitest.ts", b"x.ts")])),
        ),
        (
            "leads to a runner path",
            Ok(links(&[("x/b", b"../setup/vitest.ts")])),
        ),
        ("macro name", Ok(links(&[("lib/x.macro.js", b"y.js")]))),
        (
            "tsconfig",
            Ok(links(&[("pkg/tsconfig.json", b"../tsconfig.base.json")])),
        ),
        (
            "jsconfig",
            Ok(links(&[("jsconfig.json", b"cfg/jsconfig.json")])),
        ),
        ("swc", Ok(links(&[("a/.swcrc", b"../swc.json")]))),
        ("biome", Ok(links(&[("apps/web/biome.json", b"elsewhere")]))),
        (
            "oxlint look-alike",
            Ok(links(&[("a/x.oxlintrc.json", b"y")])),
        ),
        ("not UTF-8", Err(UnreadablePath::BaseLink { index: 0 })),
    ];
    let strip = |detail: &str| -> String {
        ["the base: ", "the reproduction test: ", "the fix: "]
            .iter()
            .find_map(|p| detail.strip_prefix(p))
            .unwrap_or(detail)
            .to_owned()
    };
    let mut refused = 0;
    for (what, set) in &sets {
        for checks in [&[][..], &[CodeCheck::Lint][..]] {
            let what = format!("{what}, checks {checks:?}");
            let with = |changes: Vec<Change>| match set {
                Ok(set) => patch(changes, set.clone()),
                Err(unreadable) => Err(*unreadable),
            };
            let (base, _) = base_check_on(
                base_links_git(&gate, with(vec![])),
                gate.replica().checking(checks),
            );
            let base = base.expect(&what);
            let mut git = gate.git();
            git.faults.patch_to.insert(
                String::from("checkout-2"),
                Ok(with(vec![change(
                    REPRO,
                    None,
                    Some(file_entry(EntryKind::File, &repro_bytes())),
                )])),
            );
            git.faults.patch_to.insert(
                String::from("checkout-3"),
                Ok(with(vec![
                    change(
                        "lib/sum.js",
                        Some(file_entry(EntryKind::File, base_files()[0].1)),
                        Some(file_entry(EntryKind::File, FIXED_SUM)),
                    ),
                    change(
                        REPRO,
                        None,
                        Some(file_entry(EntryKind::File, &repro_bytes())),
                    ),
                ])),
            );
            let (fix, v) = gate.verify_on(git, gate.replica().checking(checks));
            let first = base.problems.iter().find_map(|p| match p {
                BaseProblem::BaseLinkRefused { detail } => Some(detail),
                _ => None,
            });
            match (&fix, first) {
                (Ok(_), None) => assert!(base.green, "{what}: {:?}", base.problems),
                (Err(gate_says), Some(base_says)) => {
                    assert_eq!(v.replica.opens(), 0, "{what}");
                    if set.is_ok() {
                        assert_eq!(strip(gate_says), strip(base_says), "{what}");
                    }
                    refused += 1;
                }
                _ => panic!("{what}: gate {fix:?}, base {:?}", base.problems),
            }
        }
    }
    // Refused on every replica: /proc, root, /tmp, above, at, macro,
    // tsconfig, jsconfig, swc, not UTF-8 (10 × 2); with a check: biome.
    assert_eq!(refused, 21);
}

// ------------------------------------------- The rules before the push ---

/// One case of the gates' rules that need no pod (#403, ADR-116): the
/// gate case, the test the reproduction gate is handed, the replica and
/// the git faults. `faults` gets the id of the checkout that holds the
/// fix's tree in that run: the fix gate applies the fix third, after the
/// fetch and the test, and `check_inputs` fourth, after the reproduction
/// gate's test and the fix gate's.
struct InputsRow {
    name: &'static str,
    gate: Gate,
    test: Vec<u8>,
    replica: Box<dyn Fn(&Gate) -> TreeReplica>,
    faults: Box<RowFaults>,
}

/// The git faults of an [`InputsRow`], given the fix's checkout id.
type RowFaults = dyn Fn(&mut GitFaults, &str);

impl InputsRow {
    fn new(name: &'static str, gate: Gate) -> InputsRow {
        InputsRow {
            name,
            gate,
            test: repro_test(),
            replica: Box::new(Gate::replica),
            faults: Box::new(|_, _| {}),
        }
    }

    fn test(mut self, test: Vec<u8>) -> InputsRow {
        self.test = test;
        self
    }

    fn replica(mut self, replica: impl Fn(&Gate) -> TreeReplica + 'static) -> InputsRow {
        self.replica = Box::new(replica);
        self
    }

    fn faults(mut self, faults: impl Fn(&mut GitFaults, &str) + 'static) -> InputsRow {
        self.faults = Box::new(faults);
        self
    }

    fn git(&self, fix_at: &str) -> TestGit {
        let mut git = self.gate.git();
        (self.faults)(&mut git.faults, fix_at);
        git
    }

    /// What the gates say before their first pod: the reproduction gate's
    /// failure with no pod opened, else the fix gate's, else `None`.
    fn gates(&self) -> Option<boneli_app::JobFailure> {
        let v = verifier_from(
            self.git("checkout-3"),
            (self.replica)(&self.gate),
            self.gate.first_id,
        );
        if let Err(failure) = v.check_reproduction(&sha(BASE), &self.test)
            && v.replica.opens() == 0
        {
            return Some(failure);
        }
        let v = verifier_from(
            self.git("checkout-3"),
            (self.replica)(&self.gate),
            self.gate.first_id,
        );
        match v.verify_fix(&sha(BASE), &self.gate.diff(), &self.test) {
            Err(failure) if v.replica.opens() == 0 => Some(failure),
            _ => None,
        }
    }

    /// `check_inputs` on the base, with the git and the replica it ran on.
    fn inputs(&self) -> (Result<(), boneli_app::JobFailure>, TestGit, TreeReplica) {
        let git = self.git("checkout-4");
        let replica = (self.replica)(&self.gate);
        let got = run_inputs(&git, &replica, &self.test, &self.gate.diff());
        (got, git, replica)
    }
}

/// `check_inputs` on a fresh checkout of `BASE` in `git`.
fn run_inputs(
    git: &TestGit,
    replica: &TreeReplica,
    test: &[u8],
    diff: &[u8],
) -> Result<(), boneli_app::JobFailure> {
    let base = git
        .fetch_base(&RepoUrl::new(String::from(REPO)), &sha(BASE))
        .expect("the base");
    let config = ReplicaConfig {
        bytes: b"replica".to_vec(),
        origin: boneli_app::ImageOrigin::Operator,
    };
    crate::check_inputs(git, replica, &config, &base, test, diff)
}

/// A replica double of the gate case with these runner paths.
fn with_runner(paths: &'static [&'static str]) -> impl Fn(&Gate) -> TreeReplica {
    move |gate| {
        let mut replica = gate.replica();
        replica.runner_paths = Ok(paths.iter().map(|p| rel(p)).collect());
        replica
    }
}

/// The base links of `links_back_through_proc` beside one new file, as
/// every patch of the run gives them.
fn links_back(faults: &mut GitFaults, _fix_at: &str) {
    faults.patch = Some(Ok(patch(
        vec![change(REPRO, None, Some(file_entry(EntryKind::File, b"x")))],
        links_back_through_proc(),
    )));
}

/// Each rule the gates apply before their first pod, on a case it
/// refuses (#403, ADR-116 D2).
fn refused_rows() -> Vec<InputsRow> {
    let snapshot = |path: &'static str| {
        let mut gate = Gate::new();
        gate.base.push((path, b"exports[`x 1`] = `2`;\n".to_vec()));
        gate
    };
    vec![
        InputsRow::new("oracle beneath a runner path", Gate::new())
            .test(add("setup/vitest.ts/x.test.js", MARK.as_bytes())),
        InputsRow::new("oracle at an absent runner path", Gate::new())
            .test(add("vitest.config.ts", MARK.as_bytes()))
            .replica(with_runner(&["setup/vitest.ts", "vitest.config.ts"])),
        InputsRow::new(
            "fix at a runner path",
            Gate::new().fixing("setup/vitest.ts", Some(b"export const x = 1;\n")),
        ),
        InputsRow::new(
            "fix at tsconfig.json, no runner path",
            Gate::new().fixing("tsconfig.json", Some(b"{}\n")),
        )
        .replica(with_runner(&[])),
        InputsRow::new(
            "fix at a macro name",
            Gate::new().fixing("lib/x.macro.js", Some(b"module.exports = 1;\n")),
        ),
        InputsRow::new("a base link that may come back", Gate::new()).faults(links_back),
        InputsRow::new(
            "the oracle's __snapshots__ file",
            snapshot("test/__snapshots__/repro.test.js.snap"),
        ),
        InputsRow::new(
            "the oracle's Node snapshot",
            snapshot("test/repro.test.js.snapshot"),
        ),
        InputsRow::new("a linked snapshot folder", Gate::new()).faults(|faults, _| {
            faults.others = vec![tree_path("test/__snapshots__")];
        }),
        InputsRow::new("a fix path that is not UTF-8", Gate::new()).faults(|faults, fix_at| {
            faults.patch_to.insert(
                String::from(fix_at),
                Ok(Err(UnreadablePath::Change { index: 1 })),
            );
        }),
        InputsRow::new("an excluded file absent at the base", Gate::new()).replica(|gate| {
            gate.replica()
                .excluding(&[("unit", &["test/absent.test.js"])])
        }),
        InputsRow::new("an excluded file that is a link at the base", Gate::new())
            .replica(|gate| {
                gate.replica()
                    .excluding(&[("unit", &["test/link.test.js"])])
            })
            .faults(|faults, _| faults.others = vec![tree_path("test/link.test.js")]),
        InputsRow::new(
            "biome.json with a lint declared",
            Gate::new().fixing("apps/web/biome.json", Some(b"{\"root\": false}\n")),
        )
        .replica(|gate| gate.replica().checking(&[CodeCheck::Lint])),
        InputsRow::new("fix at a base link", Gate::new()).faults(|faults, fix_at| {
            faults.patch_to.insert(
                String::from(fix_at),
                structure_patch(retargeted_cfg(), &CFG_LINKS),
            );
        }),
        InputsRow::new("fix replacing a base folder", Gate::new()).faults(|faults, fix_at| {
            faults
                .patch_to
                .insert(String::from(fix_at), structure_patch(replaced_stage(), &[]));
        }),
    ]
}

/// What the gates pass before their first pod (#403, ADR-116 D2).
fn passed_rows() -> Vec<InputsRow> {
    vec![
        InputsRow::new("a valid case", Gate::new()),
        InputsRow::new("a valid case with an excluded file", Gate::excluding()),
        InputsRow::new(
            "biome.json with no check declared",
            Gate::new().fixing("apps/web/biome.json", Some(b"{\"root\": false}\n")),
        ),
        InputsRow::new(
            "a base link that may come back, no runner path",
            Gate::new(),
        )
        .replica(with_runner(&[]))
        .faults(links_back),
    ]
}

/// Every rule that needs no pod refuses before anything is prepared: the
/// workload's refusal (ADR-087), with only `gate_inputs` asked of the
/// replica, so no pod and no prepared layer, and no snapshot taken.
#[test]
fn inputs_refuse_each_pod_less_rule() {
    let rows = refused_rows();
    assert_eq!(rows.len(), 15);
    for row in rows {
        let (got, git, replica) = row.inputs();
        let failure = got.expect_err(row.name);
        assert_eq!(
            failure.origin(),
            Some(FaultOrigin::Workload),
            "{}: {}",
            row.name,
            failure.detail()
        );
        assert!(!failure.detail().contains(MARK), "{}", row.name);
        assert_eq!(replica.calls(), vec![Call::GateInputs], "{}", row.name);
        assert!(
            !git.calls()
                .iter()
                .any(|c| c.starts_with("snapshot") || c == "push" || c == "diff"),
            "{}: {:?}",
            row.name,
            git.calls()
        );
    }
}

/// `BuildCase` refuses a fix that retargets a base link before its first
/// push (ADR-116, ADR-121).
#[test]
fn check_inputs_refuses_a_change_at_a_base_link() {
    let rows = refused_rows();
    let row = rows
        .iter()
        .find(|row| row.name == "fix at a base link")
        .expect("the row");
    let (got, _, replica) = row.inputs();
    let detail = String::from(got.expect_err("refused").detail());
    assert!(detail.contains("(ADR-121, K1)"), "{detail}");
    assert_eq!(replica.opens(), 0);
}

/// What the gates pass before their first pod passes here too.
#[test]
fn inputs_pass_what_the_gates_pass() {
    for row in passed_rows() {
        let (got, _, replica) = row.inputs();
        assert_eq!(got, Ok(()), "{}", row.name);
        assert_eq!(replica.opens(), 0, "{}", row.name);
    }
}

/// Parity: on every row of both tables `check_inputs` gives exactly the
/// failure a gate gives before its first pod (detail and origin), the
/// reproduction gate's first, or passes where both gates reach a pod.
#[test]
fn pod_less_rules_agree_with_the_gates() {
    let mut refused = 0;
    for row in refused_rows().into_iter().chain(passed_rows()) {
        let gates = row.gates();
        let (got, _, _) = row.inputs();
        refused += usize::from(gates.is_some());
        match gates {
            Some(failure) => assert_eq!(got, Err(failure), "{}", row.name),
            None => assert_eq!(got, Ok(()), "{}", row.name),
        }
    }
    // Not vacuous: the gates refused every row of the first table.
    assert_eq!(refused, 15);
}

/// A case both gates refuse is named by the reproduction gate's rule, as
/// the pre-check comes first in `BuildCase`: the oracle's snapshot file,
/// not the fix's macro name, though the fix gate checks names first.
#[test]
fn inputs_judge_the_oracle_first() {
    let mut gate = Gate::new().fixing("lib/x.macro.js", Some(b"module.exports = 1;\n"));
    gate.base.push((
        "test/__snapshots__/repro.test.js.snap",
        b"exports[`x 1`] = `2`;\n".to_vec(),
    ));
    let row = InputsRow::new("both", gate);
    let (got, _, _) = row.inputs();
    let detail = String::from(got.expect_err("refused").detail());
    assert!(detail.contains("snapshot"), "{detail}");
    assert!(!detail.contains("macro"), "{detail}");
    // The guard: the fix alone is refused by its name.
    let row = InputsRow::new(
        "fix alone",
        Gate::new().fixing("lib/x.macro.js", Some(b"module.exports = 1;\n")),
    );
    let (got, _, _) = row.inputs();
    assert!(got.expect_err("refused").detail().contains("macro"));
}

/// A port error is no rule's: `gate_inputs` failing, or the k-th git call
/// of a full run failing for every k, is a failure with no origin, before
/// any pod.
#[test]
fn inputs_port_errors_carry_no_origin() {
    let gate = Gate::excluding();
    let mut replica = gate.replica();
    replica.runner_paths = Err(ReplicaError::UnknownPrepared);
    let got = run_inputs(&gate.git(), &replica, &repro_test(), &gate.diff());
    let failure = got.expect_err("gate_inputs");
    assert!(
        failure.detail().starts_with("gate_inputs: "),
        "{}",
        failure.detail()
    );
    assert_eq!(failure.origin(), None);
    assert_eq!(replica.calls(), vec![Call::GateInputs]);

    let clean = gate.git();
    assert_eq!(
        run_inputs(&clean, &gate.replica(), &repro_test(), &gate.diff()),
        Ok(())
    );
    let calls = clean.calls().len();
    assert!(calls > 8, "{:?}", clean.calls());
    // Call 1 is the test's own fetch.
    for k in 2..=calls {
        let mut git = gate.git();
        git.faults.fail_call = Some(k);
        let replica = gate.replica();
        let got = run_inputs(&git, &replica, &repro_test(), &gate.diff());
        let failure = got.expect_err("an injected fault");
        assert_eq!(failure.origin(), None, "call {k}: {}", failure.detail());
        assert!(failure.detail().contains("injected"), "call {k}");
        assert_eq!(replica.opens(), 0, "call {k}");
    }
}

/// The calls of one run, written out (ADR-116 D3): the reproduction
/// rules apply, compare and list once; the fix rules apply and compare
/// twice, list once and read each excluded file; no snapshot, no fetch
/// of their own, no pod and nothing prepared.
#[test]
fn check_inputs_call_counts() {
    for (gate, n) in [
        (Gate::new(), 0),
        (Gate::excluding().with_excluded("test/other.test.js"), 2),
    ] {
        let git = gate.git();
        let replica = gate.replica();
        assert_eq!(
            run_inputs(&git, &replica, &repro_test(), &gate.diff()),
            Ok(()),
            "n = {n}"
        );
        let calls = git.calls();
        let count = |name: &str| {
            calls
                .iter()
                .filter(|c| c.split(' ').next() == Some(name))
                .count()
        };
        assert_eq!(
            [
                count("fetch_base"),
                count("apply"),
                count("patch_between"),
                count("files"),
                count("read"),
                count("snapshot"),
                count("diff"),
                count("push"),
            ],
            [1, 3, 3, 2, n, 0, 0, 0],
            "n = {n}: {calls:?}"
        );
        assert_eq!(replica.calls(), vec![Call::GateInputs], "n = {n}");
    }
}

/// A verifier that answers as a case that validates.
struct Validating;

impl Verifier for Validating {
    fn check_reproduction(
        &self,
        _base: &CommitSha,
        _test: &[u8],
    ) -> Result<TestStatus, boneli_app::JobFailure> {
        Ok(TestStatus::FailedOnAssertion)
    }
    fn verify_citations(
        &self,
        _base: &CommitSha,
        _citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, boneli_app::JobFailure> {
        panic!("BuildCase verifies no citation")
    }
    fn verify_fix(
        &self,
        _base: &CommitSha,
        _diff: &[u8],
        _test: &[u8],
    ) -> Result<FixChecks, boneli_app::JobFailure> {
        Ok(passing())
    }
}

/// Rigs that hold no git of their own: `check_inputs` runs the real
/// rules on the replica double through the git `BuildCase` hands it, and
/// the rig's verifier validates.
struct InputsRigs {
    replica: TreeReplica,
    verifier: Validating,
    judged: Mutex<usize>,
}

struct InputsRig<'a>(&'a Validating);

impl boneli_app::CaseRig for InputsRig<'_> {
    fn verifier(&self) -> &dyn Verifier {
        self.0
    }
    fn agent(&self) -> &dyn boneli_app::Agent {
        panic!("BuildCase asks no agent")
    }
    fn forge(&self) -> &dyn boneli_app::Forge {
        panic!("BuildCase asks no forge")
    }
    fn suites(&self) -> &[SuiteInfo] {
        panic!("BuildCase asks no suites")
    }
    fn reported_models(&self) -> Vec<String> {
        panic!("BuildCase asks no agent")
    }
    fn close(self: Box<Self>) {}
}

impl boneli_app::CaseRigs for InputsRigs {
    fn check(&self, _view: &boneli_app::CaseView) -> Result<(), boneli_app::RigFailure> {
        Ok(())
    }
    fn check_inputs(
        &self,
        view: &boneli_app::CaseView,
        git: &dyn Git,
        base: &CheckoutId,
        test: &[u8],
        fix: &[u8],
    ) -> Result<(), boneli_app::JobFailure> {
        *lock(&self.judged) += 1;
        crate::check_inputs(git, &self.replica, view.replica(), base, test, fix)
    }
    fn open(
        &self,
        _view: &boneli_app::CaseView,
        _base: &CommitSha,
        _control: Option<boneli_app::ControlAnswers>,
    ) -> Result<Box<dyn boneli_app::CaseRig + '_>, boneli_app::RigFailure> {
        Ok(Box::new(InputsRig(&self.verifier)))
    }
}

/// `BuildCase` on `case` over `git` with [`InputsRigs`] on `replica`.
fn build_with_inputs(
    git: &TestGit,
    case: boneli_memory::MemoryCase,
    replica: TreeReplica,
) -> (
    Result<boneli_app::BuildOutcome, boneli_app::BuildCaseError>,
    boneli_memory::MemoryCases,
    InputsRigs,
) {
    let cases = boneli_memory::MemoryCases::new();
    cases.put("case-0001", case);
    let rigs = InputsRigs {
        replica,
        verifier: Validating,
        judged: Mutex::new(0),
    };
    let clock = boneli_memory::StepClock::new(1_000, 10);
    let got = boneli_app::BuildCase {
        cases: &cases,
        git,
        rigs: &rigs,
        clock: &clock,
    }
    .run(&boneli_domain::CaseId::parse("case-0001").expect("id"));
    (got, cases, rigs)
}

/// A rig that holds no git of its own judges through the git `BuildCase`
/// hands it (ADR-116 D3), and the whole build's calls are written out: a
/// real case applies 2 + 3 = 5 times and compares 3 + 3 = 6 trees, and
/// only the rules list trees (2) and read excluded files (n).
#[test]
fn check_inputs_uses_the_given_git() {
    for (gate, n) in [
        (Gate::new(), 0),
        (Gate::excluding().with_excluded("test/other.test.js"), 2),
    ] {
        let mut git = gate.git();
        git.faults.pushes = true;
        let (got, _, rigs) = build_with_inputs(&git, sum_case(), gate.replica());
        assert!(
            matches!(got, Ok(boneli_app::BuildOutcome::Built { .. })),
            "{got:?}"
        );
        let judged = *lock(&rigs.judged);
        assert_eq!(judged, 1);
        assert_eq!(rigs.replica.calls(), vec![Call::GateInputs]);
        let calls = git.calls();
        let count = |name: &str| {
            calls
                .iter()
                .filter(|c| c.split(' ').next() == Some(name))
                .count()
        };
        assert_eq!(
            [
                count("apply"),
                count("patch_between"),
                count("files"),
                count("read")
            ],
            [5, 6, 2, n + 1],
            "n = {n}: {calls:?}"
        );
    }
}

/// An injected case is judged on `B0`, the source with the injection, not
/// on the source commit (ADR-116 D2): an injection that adds the oracle's
/// default snapshot file is refused before any push, so neither branch
/// exists and no record is written; the same oracle and fix judged on the
/// source commit pass.
#[test]
fn injected_case_is_judged_on_its_base_tree() {
    const SNAP: &str = "test/__snapshots__/repro.test.js.snap";
    let source: Vec<(&str, &[u8])> = vec![
        ("lib/sum.js", FIXED_SUM),
        ("setup/vitest.ts", b"export {};\n"),
        ("test/unit.test.js", b"test('top level', () => {});\n"),
    ];
    let git = TestGit {
        inner: MemoryGit::new(vec![GitCommit {
            repo: RepoUrl::new(String::from(REPO)),
            sha: sha(OTHER),
            files: tree(&source),
        }]),
        faults: GitFaults::default(),
        calls: Mutex::new(Vec::new()),
    };
    let mut case = sum_case();
    case.text.kind = String::from("injected");
    case.text.commit = String::from(OTHER);
    case.text.fix_commits = None;
    case.text.fixed_on = None;
    case.text.upstream = None;
    case.fix = None;
    case.injection = Some(pack_diff(&[
        (
            tree_path("lib/sum.js"),
            Some(b"module.exports = (a, b) => a + b + 1;\n".to_vec()),
        ),
        (tree_path(SNAP), Some(b"exports[`x 1`] = `2`;\n".to_vec())),
    ]));
    let (got, cases, rigs) =
        build_with_inputs(&git, case.clone(), TreeReplica::new(&["setup/vitest.ts"]));
    let error = got.expect_err("refused before the push");
    let boneli_app::BuildCaseError::Verifier { call, failure } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(*call, boneli_app::VerifierCall::Inputs);
    assert_eq!(failure.get().origin(), Some(FaultOrigin::Workload));
    assert!(failure.get().detail().contains("snapshot"));
    assert_eq!(error.side(), boneli_app::Side::Author);
    let judged = *lock(&rigs.judged);
    assert_eq!(judged, 1);
    assert!(
        !git.calls().iter().any(|c| c == "push"),
        "{:?}",
        git.calls()
    );
    let id = boneli_domain::CaseId::parse("case-0001").expect("id");
    let (base, fixed) = boneli_app::branch_names(&id).expect("names");
    let repo = RepoUrl::new(String::from(REPO));
    assert_eq!(git.inner.branch(&repo, &base), None);
    assert_eq!(git.inner.branch(&repo, &fixed), None);
    assert_eq!(
        boneli_app::Cases::read(&cases, &id).map(|c| c.built.is_none()),
        Ok(true)
    );
    // The guard: the same oracle and the fix (the buggy line reversed)
    // judged on the source commit, which lacks the snapshot file, pass.
    let checkout = git.fetch_base(&repo, &sha(OTHER)).expect("the source");
    let fix = pack_diff(&[
        (tree_path("lib/sum.js"), Some(FIXED_SUM.to_vec())),
        (tree_path(REPRO), Some(repro_bytes())),
    ]);
    let config = ReplicaConfig {
        bytes: b"replica".to_vec(),
        origin: boneli_app::ImageOrigin::Operator,
    };
    assert_eq!(
        crate::check_inputs(
            &git,
            &TreeReplica::new(&["setup/vitest.ts"]),
            &config,
            &checkout,
            &repro_test(),
            &fix
        ),
        Ok(())
    );
}
