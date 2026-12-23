//! `boneli case build` end to end on a prepared host (ADR-119; ADR-100 D10
//! and D11): the command itself, on the real adapters, builds a synthetic
//! case set from a `file://` case repository in three passes. The rounds
//! over what it builds are in `bench.rs`.
//!
//! The case repository is the node fixture (`fixtures/replica-node`)
//! plus `lib/sum.js`, `lib/compare.js`, `data/limits.js` read by
//! `lib/limits.js` and `test/limits.test.js`, one commit; a later commit
//! fixes `lib/sum.js` and adds `test/total.test.js`, and carries a tag, a
//! branch and a note. The cases, by neutral id (ADR-100, D2; the names
//! are this test's only):
//!
//! | id | name | set | category | kind | what |
//! |----|------|-----|----------|------|------|
//! | `case-0001` | real-sum | a | code | real | the later commit's code part as `fix.diff`, its new test as the oracle |
//! | `case-0002` | inj-code | b | code | injected | `<=` made `<` in `lib/compare.js` |
//! | `case-0003` | inj-data | b | data | injected | the weekly record in `data/limits.js` cut to a tenth, and the test that reads it removed |
//! | `case-0004` | bad-oracle | b | code | injected | an oracle that already passes on the base |
//! | `case-0005` | (none) | b | code | injected | `case-0002` on a forge's `https://` URL, refused before any fetch |
//! | `case-0006` | inj-snapshot | b | code | injected | `case-0002` whose injection also adds Node's snapshot file of the oracle, refused by the verifier's pod-less rules on `B0` before any push (#403, ADR-116) |
//!
//! Each stage runs in a process of its own (this binary again, on
//! [`DIR_VAR`]), alone in a cgroup as `boneli` must be; the pass with
//! `--case` is the program `boneli` itself. A pass's process leaves what
//! it printed and what its ports saw in files, which the test here reads.

pub(crate) mod set;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use boneli_app::{
    BranchName, CheckoutId, Command, CommitInfo, EgressError, EgressSession, ExecResult, Git,
    GitError, LayerRef, Limits, RelativePath, RepoUrl, Sandbox, SandboxError, SandboxId,
    SandboxSpec, ServiceRefusals, TreeFiles, WorkspaceChanges, WorkspaceExport,
};
use boneli_cli::case_build::wire::{self as case_wire, CaseBuildArgs};
use boneli_cli::egress::Sessions;
use boneli_cli::log::Log;
use boneli_cli::sandbox::{ADAPTERS, Adapter, DiskCell, Inputs, disk_now};
use boneli_cli::wire::Seams;
use boneli_domain::{CommitSha, Patch, UnreadablePath};
use boneli_egress_process::{Finished, SessionEnd};

use crate::run::{file, git, install};
use crate::support::{Cgroup, config_in, named_binary, one_fixture_line};

use self::set::{Repository, Spec, hidden_values, specs};

/// Set to the test's directory when this binary runs one stage.
const DIR_VAR: &str = "BONELI_CLI_TEST_CASE_BUILD";
/// The stage: `pass-<n>`.
const STAGE_VAR: &str = "BONELI_CLI_TEST_CASE_BUILD_STAGE";

/// The cases, in the order of a build.
pub(crate) const ALL: [&str; 6] = [
    "case-0001",
    "case-0002",
    "case-0003",
    "case-0004",
    "case-0005",
    "case-0006",
];

/// The forge URL of `case-0005`.
const FORGE: &str = "https://git.example.org/acme/ledger.git";

/// A directory under `std::env::temp_dir()`, mode 0700, removed on drop.
/// Its name holds no run of hex digits: the case repository's path is in
/// every `case.toml`, and nothing of it may look like a commit id.
pub(crate) struct Base(pub(crate) PathBuf);

impl Base {
    pub(crate) fn new() -> Base {
        let letters: String = std::process::id()
            .to_string()
            .bytes()
            .map(|d| char::from(b'g' + (d - b'0')))
            .collect();
        let dir = std::env::temp_dir()
            .canonicalize()
            .expect("the temp dir")
            .join(format!("bct-{letters}"));
        let _ = fs::remove_dir_all(&dir);
        private(&dir);
        Base(dir)
    }
}

impl Drop for Base {
    fn drop(&mut self) {
        let removed = boneli_private_dir::remove_tree(&self.0);
        if !std::thread::panicking() {
            removed.expect("remove the test's directory");
        }
    }
}

pub(crate) fn private(dir: &Path) {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .expect("a private directory");
}

/// Milliseconds as seconds: the span of `v`, or its one value.
pub(crate) fn span(v: &[u64]) -> String {
    let s = |ms: u64| format!("{}.{}", ms / 1000, (ms % 1000) / 100);
    let least = v.iter().min().copied().unwrap_or(0);
    let most = v.iter().max().copied().unwrap_or(0);
    if v.len() == 1 {
        format!("{} s", s(least))
    } else {
        format!("{}-{} s", s(least), s(most))
    }
}

/// Every file of the case set, by path, with its bytes.
pub(crate) fn files_of(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).expect("read").flatten() {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .expect("beneath")
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.insert(rel, fs::read(&path).expect("read a file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// Copies the directory `from` to `to`, files and directories only.
fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir(to).expect("mkdir");
    for entry in fs::read_dir(from).expect("read_dir").flatten() {
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy");
        }
    }
}

/// The names in `dir`, sorted.
pub(crate) fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("list")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// How many processes have `dir` in their command line.
fn processes_naming(dir: &Path) -> usize {
    let needle = dir.as_os_str().as_encoded_bytes();
    fs::read_dir("/proc")
        .expect("proc")
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter(|e| {
            fs::read(e.path().join("cmdline"))
                .is_ok_and(|c| c.windows(needle.len()).any(|w| w == needle))
        })
        .count()
}

// ------------------------------------------------- what a stage records

/// The two ports a case's build calls and how often: `(fetch_base, push)`
/// of each git adapter, in the order opened. The rig fetches through the
/// same view; the verifier takes the adapter itself.
pub(crate) type GitCalls = Arc<Mutex<Vec<(usize, usize)>>>;

pub(crate) struct Counted<'a> {
    inner: &'a dyn Git,
    calls: GitCalls,
    index: usize,
}

impl Counted<'_> {
    fn count(&self, change: impl FnOnce(&mut (usize, usize))) {
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut calls[self.index]);
    }
}

impl Git for Counted<'_> {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        self.count(|c| c.0 += 1);
        self.inner.fetch_base(repo, base)
    }
    fn read(&self, c: &CheckoutId, p: &RelativePath) -> Result<Option<Vec<u8>>, GitError> {
        self.inner.read(c, p)
    }
    fn files(&self, c: &CheckoutId) -> Result<TreeFiles, GitError> {
        self.inner.files(c)
    }
    fn with_files(
        &self,
        c: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        self.inner.with_files(c, files)
    }
    fn snapshot(&self, c: &CheckoutId) -> Result<Vec<u8>, GitError> {
        self.inner.snapshot(c)
    }
    fn diff(&self, c: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        self.inner.diff(c, workspace)
    }
    fn changes_between(&self, from: &[u8], to: &[u8]) -> Result<WorkspaceChanges, GitError> {
        self.inner.changes_between(from, to)
    }
    fn apply(&self, c: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        self.inner.apply(c, diff)
    }
    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        self.inner.patch_between(base, after)
    }
    fn push(
        &self,
        c: &CheckoutId,
        branch: &BranchName,
        commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        self.count(|c| c.1 += 1);
        self.inner.push(c, branch, commit)
    }
}

/// The egress sessions, each one's log kept as a line of what it allowed
/// and refused.
pub(crate) struct Seen<'a> {
    inner: &'a dyn Sessions,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Sessions for Seen<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        self.inner.open(hosts)
    }

    fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError> {
        let finished = self.inner.finish(session)?;
        assert_eq!(finished.end, SessionEnd::Whole, "a cut egress log");
        let mut hosts: Vec<String> = Vec::new();
        for line in String::from_utf8_lossy(&finished.log).lines() {
            let words: Vec<&str> = line.split(' ').collect();
            if !["allowed", "refused"].contains(&words[0]) {
                continue;
            }
            let field = |key: &str| {
                words
                    .iter()
                    .find_map(|w| w.strip_prefix(key))
                    .unwrap_or("?")
                    .to_owned()
            };
            let host = format!("{} {}:{}", words[0], field("host="), field("port="));
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        self.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hosts.join(", "));
        Ok(finished)
    }
}

/// What the Linux adapter held when the last user let it go, before it
/// cleans up after itself: `pods, layers, kept bytes, sealing bytes`, and
/// the git roots beside its directory, which the process's directory would
/// take with it unseen a moment later.
pub(crate) static HELD: Mutex<Option<[u64; 5]>> = Mutex::new(None);

/// The Linux adapter, which says in [`HELD`] what it held at its end.
pub(crate) const WATCHED: &[Adapter] = &[("linux", watched)];

fn watched(inputs: Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
    let (root, disk) = (inputs.root.clone(), Arc::clone(&inputs.disk));
    let (_, construct) = ADAPTERS[0];
    Ok(Box::new(Watched {
        inner: construct(inputs)?,
        root,
        disk,
    }))
}

struct Watched {
    inner: Box<dyn Sandbox>,
    root: PathBuf,
    disk: DiskCell,
}

impl Drop for Watched {
    fn drop(&mut self) {
        // The adapter makes both directories as it starts.
        let count = |name: &str| {
            fs::read_dir(self.root.join(name)).map_or(u64::MAX, |entries| entries.count() as u64)
        };
        let disk = disk_now(&self.disk).map_or((u64::MAX, u64::MAX), |d| (d.kept, d.sealing));
        let roots = self.root.parent().map_or(u64::MAX, |process| {
            names(process)
                .iter()
                .filter(|name| name.starts_with("git-"))
                .count() as u64
        });
        *HELD.lock().unwrap_or_else(PoisonError::into_inner) =
            Some([count("pods"), count("layers"), disk.0, disk.1, roots]);
    }
}

impl Sandbox for Watched {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.inner.create(spec)
    }
    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.inner.exec(id, command, limits)
    }
    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.inner.start(id, command)
    }
    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.inner.service_refusals(id)
    }
    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.inner.copy_out(id, path)
    }
    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.inner.export(id)
    }
    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        self.inner.export_with_skipped(id)
    }
    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.inner.seal(id, paths)
    }
    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.inner.release(layer)
    }
    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.inner.destroy(id)
    }
}

// ------------------------------------------------------------ the stages

/// One stage, in the process [`stage`] starts; on its own it does nothing.
#[test]
#[ignore = "host: the process builds_the_synthetic_set starts"]
fn runs_a_stage() {
    let Some(dir) = std::env::var_os(DIR_VAR).map(PathBuf::from) else {
        return;
    };
    let stage = std::env::var(STAGE_VAR).expect("which stage");
    let log = Log::to(std::io::stderr());
    let calls: GitCalls = Arc::new(Mutex::new(Vec::new()));
    let hosts = Arc::new(Mutex::new(Vec::new()));
    let mut seams = Seams::production().expect("the production wiring");
    {
        let (calls, opened) = (Arc::clone(&calls), Cell::new(0usize));
        seams.git_view = Some(Box::new(move |inner| {
            let index = opened.get();
            opened.set(index + 1);
            calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((0, 0));
            Box::new(Counted {
                inner,
                calls: Arc::clone(&calls),
                index,
            })
        }));
    }
    {
        let hosts = Arc::clone(&hosts);
        seams.sessions_view = Some(Box::new(move |inner| {
            Box::new(Seen {
                inner,
                lines: Arc::clone(&hosts),
            })
        }));
    }
    let mut out = Vec::new();
    let args = CaseBuildArgs {
        config: &dir.join("boneli.toml"),
        cases: &dir.join("cases"),
        out: &dir.join("out"),
        case: None,
    };
    let code = case_wire::with(&args, WATCHED, seams, &mut out, &log);
    fs::write(dir.join(format!("{stage}.out")), out).expect("write");
    fs::write(dir.join(format!("{stage}.code")), code.to_string()).expect("write");
    holds_nothing(&stage);
    let calls = calls.lock().unwrap_or_else(PoisonError::into_inner);
    let calls: Vec<String> = calls.iter().map(|(f, p)| format!("{f} {p}")).collect();
    fs::write(dir.join(format!("{stage}.git")), calls.join("\n")).expect("write");
    let hosts = hosts.lock().unwrap_or_else(PoisonError::into_inner);
    fs::write(dir.join(format!("{stage}.egress")), hosts.join("\n")).expect("write");
    println!("case e2e: {stage} held");
}

/// What the stage's own process left once its adapters are gone.
pub(crate) fn holds_nothing(stage: &str) {
    let held = HELD.lock().unwrap_or_else(PoisonError::into_inner).take();
    assert_eq!(
        held,
        Some([0, 0, 0, 0, 0]),
        "{stage}: pods, layers, kept, sealing, git roots"
    );
}

/// The git roots in the process directories below the work directory.
pub(crate) fn git_roots(dir: &Path) -> usize {
    names(&dir.join("w"))
        .iter()
        .filter(|name| name.starts_with("p-"))
        .flat_map(|name| names(&dir.join("w").join(name)))
        .filter(|name| name.starts_with("git-"))
        .count()
}

/// Runs `command` and prints what it printed; its standard output.
pub(crate) fn output_of(command: std::process::Command, cgroup: &Cgroup) -> (Option<i32>, String) {
    let ended = ended(command, cgroup);
    print!("{}", ended.stdout);
    eprint!("{}", ended.stderr);
    ended.left_no_process();
    (ended.code, ended.stdout)
}

/// How a stage's process ended, nothing of it printed.
pub(crate) struct Ended {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    /// The cgroups below its own, and whether each still holds a process.
    left: BTreeMap<String, bool>,
}

impl Ended {
    pub(crate) fn failed(&self) -> bool {
        self.code != Some(0)
    }

    fn left_no_process(&self) {
        let left = &self.left;
        assert!(
            left.iter()
                .all(|(name, populated)| name == "leaf" || !populated),
            "{left:?}"
        );
    }

    /// Requires that the stage `name` held and left nothing.
    pub(crate) fn held(&self, dir: &Path, name: &str) {
        self.left_no_process();
        assert_eq!(self.code, Some(0), "the stage {name} failed");
        assert!(
            self.stdout.contains(&format!("case e2e: {name} held")),
            "{name}"
        );
        left_nothing(dir, name);
    }
}

fn ended(mut command: std::process::Command, cgroup: &Cgroup) -> Ended {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the stage");
    let mut stderr = child.stderr.take().expect("its stderr");
    let printer = std::thread::spawn(move || {
        let mut all = String::new();
        stderr.read_to_string(&mut all).expect("read stderr");
        all
    });
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .expect("its stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    let status = child.wait().expect("wait");
    let stderr = printer.join().expect("the printer");
    Ended {
        code: status.code(),
        stdout,
        stderr,
        left: cgroup.children(),
    }
}

fn stage(dir: &Path, name: &str) {
    stage_in(dir, name, "case_build::runs_a_stage", DIR_VAR, STAGE_VAR);
}

/// Runs the stage `name` in a process of its own, the ignored test `test`
/// on the variables it reads its directory and stage from, and checks what
/// every stage must leave: no process directory and no egress proxy.
pub(crate) fn stage_in(dir: &Path, name: &str, test: &str, dir_var: &str, stage_var: &str) {
    let started = Instant::now();
    let ended = stage_output(dir, name, test, dir_var, stage_var);
    print!("{}", ended.stdout);
    eprint!("{}", ended.stderr);
    println!(
        "case e2e: {name} took {:.1} s",
        started.elapsed().as_secs_f64()
    );
    ended.held(dir, name);
}

/// [`stage_in`], which prints nothing and requires nothing.
pub(crate) fn stage_output(
    dir: &Path,
    name: &str,
    test: &str,
    dir_var: &str,
    stage_var: &str,
) -> Ended {
    let cgroup = Cgroup::new();
    let mut command = stage_command(&cgroup, test);
    command.env(dir_var, dir).env(stage_var, name);
    ended(command, &cgroup)
}

fn stage_command(cgroup: &Cgroup, test: &str) -> std::process::Command {
    cgroup.command(
        &std::env::current_exe().expect("current_exe"),
        &["--exact", test, "--ignored", "--nocapture"],
    )
}

/// [`stage_output`] whose process writes to `<name>.stdout` and
/// `<name>.log` in `kept` itself, so that they are there even when this
/// process is killed. `vars` is the stage's whole environment beside this
/// process's.
pub(crate) fn stage_kept(kept: &Path, name: &str, test: &str, vars: &[(&str, &Path)]) -> Ended {
    let cgroup = Cgroup::new();
    let (stdout, stderr) = (format!("{name}.stdout"), format!("{name}.log"));
    let written = |name: &str| {
        let path = file(kept, name, b"");
        let opened = fs::OpenOptions::new().append(true).open(path);
        opened.expect("open a stage's file")
    };
    let status = stage_command(&cgroup, test)
        .envs(vars.iter().copied())
        .stdin(Stdio::null())
        .stdout(written(&stdout))
        .stderr(written(&stderr))
        .status()
        .expect("start the stage");
    let read = |name: &str| {
        let bytes = fs::read(kept.join(name)).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    Ended {
        code: status.code(),
        stdout: read(&stdout),
        stderr: read(&stderr),
        left: cgroup.children(),
    }
}

pub(crate) fn left_nothing(dir: &Path, what: &str) {
    let left: Vec<String> = names(&dir.join("w"))
        .into_iter()
        .filter(|name| name.starts_with("p-"))
        .collect();
    assert!(left.is_empty(), "{what}: {left:?} is still there");
    assert_eq!(
        processes_naming(&dir.join("w")),
        0,
        "{what}: a process outlived it"
    );
}

// ------------------------------------------------------------ the passes

/// What one pass printed and its ports saw.
pub(crate) struct Pass {
    pub(crate) code: u8,
    /// Every line, as printed.
    pub(crate) lines: Vec<String>,
    /// `(fetch_base, push)` of each git adapter.
    git: Vec<(usize, usize)>,
    /// What each egress session allowed and refused.
    egress: Vec<String>,
}

impl Pass {
    pub(crate) fn run(dir: &Path, name: &str) -> Pass {
        stage(dir, name);
        let read = |kind: &str| {
            fs::read_to_string(dir.join(format!("{name}.{kind}"))).expect("the stage's file")
        };
        Pass {
            code: read("code").parse().expect("an exit code"),
            lines: read("out").lines().map(str::to_owned).collect(),
            git: read("git")
                .lines()
                .map(|line| {
                    let (fetches, pushes) = line.split_once(' ').expect("two counts");
                    (
                        fetches.parse().expect("a count"),
                        pushes.parse().expect("a count"),
                    )
                })
                .collect(),
            egress: read("egress").lines().map(str::to_owned).collect(),
        }
    }

    /// Each step's time in milliseconds, for the steps `name` starts.
    fn times(&self, name: &str) -> Vec<u64> {
        let step = format!(": {name}");
        self.lines
            .iter()
            .filter(|line| line.contains(&step))
            .filter_map(|line| line.rsplit_once(", ")?.1.strip_suffix(" s"))
            .filter_map(|s| {
                let (whole, tenth) = s.split_once('.')?;
                Some(whole.parse::<u64>().ok()? * 1000 + tenth.parse::<u64>().ok()? * 100)
            })
            .collect()
    }
}

/// Requires the lines of a pass, but their times: a case line per entry
/// of `steps` (the case's ordinal, its step, what it gave), then the
/// counts and the report's name; and none of `forbidden` in any.
fn check_lines(
    lines: &[String],
    of: usize,
    steps: &[(usize, &str)],
    counts: &str,
    report: &str,
    forbidden: &[String],
) {
    let mut want: Vec<String> = steps
        .iter()
        .map(|(case, step)| format!("case build: case {case} of {of}: {step}"))
        .collect();
    want.push(format!("case build: cases {of}: {counts}"));
    want.push(format!(
        "case build: the private report is {report} in the out directory"
    ));
    let got: Vec<&str> = lines
        .iter()
        .map(|line| match line.rsplit_once(", ") {
            Some((rest, time)) if time.ends_with(" s") => rest,
            _ => line,
        })
        .collect();
    assert_eq!(got, want);
    for line in lines {
        for value in forbidden {
            assert!(
                !line.contains(value.as_str()),
                "a line names a case or path"
            );
        }
    }
}

/// The steps of a case that is built.
fn built(case: usize) -> Vec<(usize, &'static str)> {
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
    .map(|step| (case, step))
    .to_vec()
}

/// The end of the case whose repository is a forge's, and of the one the
/// verifier's pod-less rules refuse, the same in every pass.
const FORGE_END: &str = "build: case repository not a file:/// URL (operator)";
const INPUTS_END: &str = "build: verifier Inputs failed (Author)";

/// The last two cases' steps, the same in every pass.
fn refused_every_time() -> Vec<(usize, &'static str)> {
    vec![
        (5, "repository: failed"),
        (5, FORGE_END),
        (6, "repository: ok"),
        (6, "inputs: failed"),
        (6, INPUTS_END),
    ]
}

/// The configuration, the two private directories, the repository and the
/// cases `only`, in `dir`; gives the repository and the values no printed
/// line may hold.
pub(crate) fn lay_out(dir: &Path, only: &[&str]) -> (Repository, Vec<String>) {
    install(
        &named_binary("BONELI_SHIM_BINARY"),
        &dir.join("shim"),
        "0755",
    );
    install(
        &named_binary("BONELI_EGRESS_BINARY"),
        &dir.join("egress"),
        "0755",
    );
    file(dir, "boneli.toml", config_in(dir, "").as_bytes());
    let cases = dir.join("cases");
    private(&cases);
    private(&dir.join("out"));
    let repo = Repository::make(dir);
    let specs = specs(dir, &repo);
    for spec in specs.iter().filter(|s| only.contains(&s.id)) {
        spec.write(&cases, &repo);
    }
    let hidden = hidden_values(&specs, &repo);
    // The data case's short record lines are searched too.
    for line in ["weekly: 250,", "weekly: 2500,"] {
        assert!(
            hidden["case-0003"].iter().any(|v| v == line.as_bytes()),
            "{line} is not searched"
        );
    }
    for spec in &specs {
        for (i, value) in hidden[spec.id].iter().enumerate() {
            let holds = |text: &str| text.as_bytes().windows(value.len()).any(|w| w == value);
            assert!(
                !holds(spec.title) && !holds(spec.body),
                "{}: the authored ticket holds hidden value {i}",
                spec.id
            );
        }
    }
    if only.contains(&ALL[4]) {
        on_a_forge(&cases);
    }
    let forbidden = forbidden_values(dir, &repo, &specs);
    (repo, forbidden)
}

/// A fifth case, case-0002 on a forge's URL: refused by the repository
/// rule before any fetch, in every pass.
fn on_a_forge(cases: &Path) {
    copy_dir(&cases.join("case-0002"), &cases.join("case-0005"));
    let toml = cases.join("case-0005/case.toml");
    let text: String = fs::read_to_string(&toml)
        .expect("case.toml")
        .lines()
        .map(|l| {
            if l.starts_with("repository = ") {
                format!("repository = \"{FORGE}\"\n")
            } else if l.starts_with("id = ") {
                String::from("id = \"case-0005\"\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    assert!(text.contains(FORGE) && text.contains("\"case-0005\""));
    fs::write(&toml, text).expect("case.toml");
}

/// What no line on standard output may hold: a case's id or name, the
/// repository, a commit or a directory.
pub(crate) fn forbidden_values(dir: &Path, repo: &Repository, specs: &[Spec]) -> Vec<String> {
    let mut forbidden: Vec<String> = specs
        .iter()
        .flat_map(|s| [s.id.to_owned(), s.name.to_owned()])
        .collect();
    forbidden.extend([
        repo.source[..7].to_owned(),
        repo.later[..7].to_owned(),
        dir.to_string_lossy().into_owned(),
        String::from("case-0005"),
        String::from("git.example.org"),
    ]);
    forbidden
}

/// The case branches of `case` in the repository.
fn case_branches(repo: &Repository, case: &str) -> usize {
    git(
        &repo.dir,
        &[
            "for-each-ref",
            "--format=%(refname)",
            &format!("refs/heads/boneli/case-{case}-base"),
            &format!("refs/heads/boneli/case-{case}-fixed"),
        ],
    )
    .lines()
    .count()
}

#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through \
            boneli-egress; host: needs a delegated cgroup, the static shim and the egress \
            (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn builds_the_synthetic_set() {
    let _line = one_fixture_line();
    let total = Instant::now();
    let base = Base::new();
    let dir = base.0.as_path();
    let (repo, forbidden) = lay_out(dir, &ALL);
    let (cases, out) = (dir.join("cases"), dir.join("out"));
    let before = files_of(&cases);

    // Pass 1: three built, the bad oracle refused in its pre-check with
    // both branches pushed and its rig closed.
    let pass1 = Pass::run(dir, "pass-1");
    let report = fs::read_to_string(out.join("build-1.txt")).expect("the report");
    for line in report.lines() {
        println!("case e2e report: {line}");
    }
    let mut steps: Vec<(usize, &str)> = (1..=3).flat_map(built).collect();
    steps.extend([
        (4, "repository: ok"),
        (4, "inputs: ok"),
        (4, "prepare: ok"),
        (4, "reproduction: ok"),
        (4, "close: ok"),
        (4, "build: refused: oracle.file (author)"),
    ]);
    steps.extend(refused_every_time());
    check_lines(
        &pass1.lines,
        6,
        &steps,
        "built: 3, refused: oracle.file (author): 1, \
         case repository not a file:/// URL (operator): 1, verifier Inputs failed (Author): 1",
        "build-1.txt",
        &forbidden,
    );
    assert_eq!(pass1.code, 1, "three cases are not built");
    // The private report maps each ordinal to its case, and holds the
    // refused case's detail (it is the author's alone).
    for (k, case) in ALL.iter().enumerate() {
        let line = format!("case {}: {case}", k + 1);
        assert!(report.lines().any(|l| l == line), "{line}");
    }
    assert!(
        report.lines().any(|l| l.starts_with("case 4: detail: ")),
        "the refused case's detail"
    );
    assert!(
        report
            .lines()
            .any(|l| l == format!("case 5: {}", FORGE_END.trim_start_matches("build: "))),
        "the repository rule's end"
    );
    // The four cases with a rig: the source, the pushed base and the
    // rig's own fetch of it, and two branches pushed. The fifth opened no
    // git adapter; the sixth has one fetch of the source and no push
    // (#403).
    assert_eq!(pass1.git, [(3, 2), (3, 2), (3, 2), (3, 2), (1, 0)]);
    // An egress session per prepare, which reached the registry alone and
    // refused no host.
    assert_eq!(pass1.egress, ["allowed registry.npmjs.org:443"; 4]);
    for case in &ALL[..4] {
        assert_eq!(case_branches(&repo, case), 2, "{case}: both branches");
    }
    for case in &ALL[4..] {
        assert_eq!(case_branches(&repo, case), 0, "{case}: a branch");
    }
    let mut built_files = before;
    for case in &ALL[..3] {
        let path = format!("{case}/built.toml");
        let record = fs::read(cases.join(&path)).expect("a build record");
        built_files.insert(path, record);
    }
    assert_eq!(
        files_of(&cases),
        built_files,
        "the case set gained more than one built.toml per built case"
    );
    let refs = git(&repo.dir, &["for-each-ref"]);

    // Pass 2: nothing new: the built ones cost a read, the refused one
    // stops at its pushed base.
    let pass2 = Pass::run(dir, "pass-2");
    let mut steps = vec![
        (1, "build: already built"),
        (2, "build: already built"),
        (3, "build: already built"),
        (4, "repository: ok"),
        (4, "inputs: ok"),
        (4, "build: already pushed (operator)"),
    ];
    steps.extend(refused_every_time());
    check_lines(
        &pass2.lines,
        6,
        &steps,
        "already built: 3, already pushed (operator): 1, \
         case repository not a file:/// URL (operator): 1, verifier Inputs failed (Author): 1",
        "build-2.txt",
        &forbidden,
    );
    assert_eq!(pass2.code, 1);
    // A built case costs one read; the refused one a depth-1 fetch, its
    // local rules and the base push git refuses (create-only).
    assert_eq!(pass2.git, [(0, 0), (0, 0), (0, 0), (1, 1), (1, 0)]);
    assert!(pass2.egress.is_empty(), "a pod opened");
    assert_eq!(files_of(&cases), built_files, "pass 2 wrote");

    // The program itself, on the one case `--case` names, which is built.
    let cgroup = Cgroup::new();
    let at = |name: &str| dir.join(name).to_str().expect("UTF-8").to_owned();
    let command = cgroup.command(
        Path::new(env!("CARGO_BIN_EXE_boneli")),
        &[
            "case",
            "build",
            "--config",
            &at("boneli.toml"),
            "--cases",
            &at("cases"),
            "--out",
            &at("out"),
            "--case",
            ALL[1],
        ],
    );
    let (code, stdout) = output_of(command, &cgroup);
    let lines: Vec<String> = stdout.lines().map(str::to_owned).collect();
    check_lines(
        &lines,
        1,
        &[(1, "build: already built")],
        "already built: 1",
        "build-3.txt",
        &forbidden,
    );
    assert_eq!(code, Some(0), "the one case asked for is built");
    left_nothing(dir, "the program");
    assert_eq!(files_of(&cases), built_files, "the program wrote");

    // Pass 3: one byte of a ticket changed: that case is stale and runs
    // nothing, the rest as in pass 2.
    let ticket = cases.join("case-0002/ticket.md");
    let mut bytes = fs::read(&ticket).expect("the ticket");
    bytes[0] = b'a';
    fs::write(&ticket, &bytes).expect("change one byte");
    built_files.insert(String::from("case-0002/ticket.md"), bytes);
    let pass3 = Pass::run(dir, "pass-3");
    let mut steps = vec![
        (1, "build: already built"),
        (2, "build: stale (author)"),
        (3, "build: already built"),
        (4, "repository: ok"),
        (4, "inputs: ok"),
        (4, "build: already pushed (operator)"),
    ];
    steps.extend(refused_every_time());
    check_lines(
        &pass3.lines,
        6,
        &steps,
        "already built: 2, stale (author): 1, already pushed (operator): 1, \
         case repository not a file:/// URL (operator): 1, verifier Inputs failed (Author): 1",
        "build-4.txt",
        &forbidden,
    );
    assert_eq!(pass3.code, 1);
    assert_eq!(pass3.git, [(0, 0), (0, 0), (0, 0), (1, 1), (1, 0)]);
    assert!(pass3.egress.is_empty(), "a pod opened");
    assert_eq!(files_of(&cases), built_files, "pass 3 wrote");
    assert_eq!(
        git(&repo.dir, &["for-each-ref"]),
        refs,
        "a ref of the case repository changed after pass 1"
    );
    assert_eq!(
        names(&out),
        [
            "build-1.txt",
            "build-2.txt",
            "build-3.txt",
            "build-4.txt",
            "lock"
        ],
        "the out directory holds more than its lock and the reports"
    );
    let mode = fs::metadata(out.join("build-1.txt"))
        .expect("the report")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // The times ADR-100 D7, D9 and D11 take.
    for (what, step) in [
        ("prepare per rig", "prepare"),
        ("pre-check at build", "reproduction"),
        ("fix gate at build", "fix gate"),
        ("build per case in pass 1", "build"),
    ] {
        println!("case e2e: {what}: {}", span(&pass1.times(step)));
    }
    println!("case e2e: total {:.1} s", total.elapsed().as_secs_f64());
}
