//! `RunBench` on the git adapter (ADR-100, D8): which kind a reproduction
//! test gets that git does not apply to the fixed commit. `git apply
//! --cached` refuses to create a file where the tree holds one at, above
//! or beneath its path; the in-memory git overwrites, so the corpus only
//! imitates the refusal. The test lives in this test-only root, which may
//! wire the git adapter beside the in-memory ones.
//!
//! It runs the first `git` on `PATH` on a fixture repository, as the
//! adapter's own tests do, and needs neither root nor a network.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use boneli_app::{
    Agent, Built, CaseResult, CaseRig, CaseRigs, CaseView, Cases, ControlAnswers, Forge, Git,
    GitError, RelativePath, RepoUrl, RigFailure, Round, RoundAgent, RunBench, SuiteInfo,
    TriageReport, Validation, Verifier, Written,
};
use boneli_domain::{
    Budget, CommitSha, EventKind, Mark, PatchLimits, RunEnd, TestStatus, Transcript, TriageVerdict,
    Unscorable,
};
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_memory::{
    AgentScript, MemoryAgent, MemoryCases, MemoryEventStore, MemoryEvidence, MemoryForge,
    MemoryVerifier, Response, ScriptedFailure, SequentialIds, StepClock, VerifierRequest,
    VerifierScript,
};
use boneli_replay_check::app::transcript;
use boneli_replay_check::case_app::{BUGGY, CORRECT, REAL, case_id, passing, real_case};

const TEST: &str = "test/cart.test.js";
const TEST_TEXT: &str = "expect(1).toBe(2);\n";

/// A directory under `CARGO_TARGET_TMPDIR`, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("git-cli-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create the test's temp dir");
        // `GitCli::open` refuses a root with dot components (ADR-024).
        TempDir(path.canonicalize().expect("resolve the test's temp dir"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The first `git` on `PATH`, as an absolute path.
fn host_git() -> PathBuf {
    let path = std::env::var_os("PATH").expect("PATH is set for the tests");
    std::env::split_paths(&path)
        .map(|dir| dir.join("git"))
        .find(|candidate| candidate.is_absolute() && candidate.is_file())
        .expect("a git on PATH")
}

/// Runs the host's git in `dir` with a cleared environment and fixed
/// identities, so no developer's configuration reaches the fixture.
fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(host_git())
        .args(args.iter().map(OsStr::new))
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
        .env("LC_ALL", "C")
        .output()
        .expect("run the fixture git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("UTF-8 output");
    String::from(text.trim_end())
}

fn write(dir: &Path, path: &str, text: &str) {
    let file = dir.join(path);
    std::fs::create_dir_all(file.parent().expect("a parent")).expect("parents");
    std::fs::write(file, text).expect("write");
}

fn commit(dir: &Path) -> CommitSha {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "--no-verify", "-m", "fixture"]);
    CommitSha::parse(&git(dir, &["rev-parse", "HEAD"])).expect("a commit id")
}

/// A rig with a scripted agent and verifier, the control answers unused.
struct Rigs {
    agent: MemoryAgent,
    verifier: MemoryVerifier,
    forge: MemoryForge,
}

struct Rig<'a>(&'a Rigs);

impl CaseRig for Rig<'_> {
    fn verifier(&self) -> &dyn Verifier {
        &self.0.verifier
    }
    fn agent(&self) -> &dyn Agent {
        &self.0.agent
    }
    fn forge(&self) -> &dyn Forge {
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
    fn check_inputs(
        &self,
        _view: &CaseView,
        _git: &dyn boneli_app::Git,
        _base: &boneli_app::CheckoutId,
        _test: &[u8],
        _fix: &[u8],
    ) -> Result<(), boneli_app::JobFailure> {
        Ok(())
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

/// What a round said of one reproduction test.
struct Scored {
    /// Whether git refused the test's diff on the fixed commit.
    refused: bool,
    reproduction: Mark,
    /// The commits the verifier was asked to check the test on.
    checked: usize,
}

/// One round over a case in a fixture repository whose base holds the
/// buggy module and whose fixed commit corrects it and adds `added`. The
/// agent writes `test` (a path and its text) as a diff the adapter made on
/// the base, and fails at the root cause, so the reproduction alone is
/// scored; the verifier fails the test on the base and passes it after.
fn score(test: (&str, &str), added: Option<(&str, &str)>) -> Scored {
    let tmp = TempDir::new();
    let source = tmp.0.join("source");
    std::fs::create_dir_all(&source).expect("source dir");
    git(&source, &["init", "-q", "-b", "main", "."]);
    write(&source, "lib/sum.js", BUGGY);
    let base = commit(&source);
    write(&source, "lib/sum.js", CORRECT);
    if let Some((path, text)) = added {
        write(&source, path, text);
    }
    let fixed = commit(&source);
    let repo = RepoUrl::new(format!("file://{}", source.display()));

    let cli = GitCli::open(GitCliConfig {
        git: host_git(),
        root: tmp.0.join("root"),
        transports: Transports::HttpsAndFile,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .expect("open the adapter");
    let on_base = cli.fetch_base(&repo, &base).expect("fetch the base");
    let path = RelativePath::parse(test.0).expect("the test's path");
    let placed = cli
        .with_files(&on_base, &[(path, test.1.as_bytes().to_vec())])
        .expect("place the test on the base");
    let placed = cli.snapshot(&placed).expect("snapshot it");
    let diff = cli.diff(&on_base, &placed).expect("the test's diff");
    let on_fixed = cli.fetch_base(&repo, &fixed).expect("fetch the fix");
    let refused = match cli.apply(&on_fixed, &diff) {
        Ok(_) => false,
        Err(GitError::Failed { .. }) => true,
        Err(other) => panic!("apply on the fixed commit: {other:?}"),
    };

    let cases = MemoryCases::new();
    let mut case = real_case();
    case.text.repository = String::from(repo.as_str());
    case.text.commit = String::from(base.as_str());
    cases.put(REAL, case);
    let id = case_id(REAL);
    let stamp = cases.read(&id).expect("read the case").stamp;
    let validation = Validation {
        reproduction: TestStatus::FailedOnAssertion,
        fix_gates: [passing(), passing()],
    };
    cases
        .write_built(
            &id,
            &stamp,
            &Built {
                base,
                fixed: fixed.clone(),
                validation,
            },
        )
        .expect("record the build");

    let rigs = Rigs {
        agent: MemoryAgent::new(AgentScript {
            triage: vec![Response::Answer(TriageReport {
                verdict: TriageVerdict::Ready,
                cost_micro_usd: 1,
                transcript: transcript("triage"),
            })],
            write_reproduction: vec![Response::Answer(Written {
                content: diff,
                cost_micro_usd: 1,
                transcript: transcript("reproduction"),
            })],
            analyze_root_cause: vec![Response::Fail(ScriptedFailure {
                error_output: String::from("stop here"),
                status: String::from("stopped"),
                cost_micro_usd: 0,
                transcript: Transcript::NotRun,
            })],
            write_fix: Vec::new(),
        }),
        verifier: MemoryVerifier::new(VerifierScript {
            check_reproduction: vec![
                Response::Answer(TestStatus::FailedOnAssertion),
                Response::Answer(TestStatus::Passed),
            ],
            ..VerifierScript::default()
        }),
        forge: MemoryForge::new(),
    };
    let report = RunBench {
        cases: &cases,
        git: &cli,
        rigs: &rigs,
        events: &MemoryEventStore::new(),
        evidence: &MemoryEvidence::new(),
        clock: &StepClock::new(1_000, 10),
        ids: &SequentialIds::new(),
    }
    .run(&Round {
        label: String::from("git-cli"),
        // A control round needs no calibration; the rig answers with the
        // script all the same.
        agent: RoundAgent::Oracle,
        model: String::from("model-x"),
        cutoff: None,
        budget: Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 10_000_000,
        },
        patch_limits: PatchLimits::DEFAULT,
        calibration: None,
    })
    .expect("the round");
    let [(_, CaseResult::Scored { score, .. })] = report.cases() else {
        panic!("one scored case: {:?}", report.cases());
    };
    assert_eq!(score.end, RunEnd::JobFailed(EventKind::RootCauseProposed));
    let asked: Vec<CommitSha> = rigs
        .verifier
        .requests()
        .into_iter()
        .map(|r| match r {
            VerifierRequest::CheckReproduction { base, .. } => base,
            other => panic!("only reproduction checks: {other:?}"),
        })
        .collect();
    if let Some(second) = asked.get(1) {
        assert_eq!(*second, fixed);
    }
    Scored {
        refused,
        reproduction: score.reproduction,
        checked: asked.len(),
    }
}

#[test]
fn a_test_the_fix_collides_with_is_test_path_on_real_git() {
    let test_path = Mark::Unscorable(Unscorable::TestPath);
    for (name, test, added) in [
        ("other bytes", TEST, (TEST, "// kept\n")),
        ("same bytes", TEST, (TEST, TEST_TEXT)),
        ("beneath", TEST, ("test/cart.test.js/kept.js", "// kept\n")),
        ("above", "spec/cart.test.js", ("spec", "// kept\n")),
    ] {
        let got = score((test, TEST_TEXT), Some(added));
        assert!(got.refused, "{name}: git takes the test");
        assert_eq!(got.reproduction, test_path, "{name}");
        assert_eq!(got.checked, 1, "{name}: no check on the fixed commit");
    }
}

#[test]
fn a_test_the_fix_leaves_alone_is_checked_on_real_git() {
    for added in [None, Some(("test/cart.test.jsx", "// kept\n"))] {
        let got = score((TEST, TEST_TEXT), added);
        assert!(!got.refused, "{added:?}");
        assert_eq!(got.reproduction, Mark::Hit, "{added:?}");
        assert_eq!(got.checked, 2, "{added:?}");
    }
}

/// A patch git refuses for a reason other than a new file's path: it edits
/// the line the fix edits. The verifier refuses such a test on the base;
/// the scripted one here does not, so scoring sees it, and it is no new
/// file on the base whose path could be compared.
#[test]
fn another_refusal_stays_apply_on_real_git() {
    let edited = BUGGY.replace("i <= items.length", "i < items.length - 1");
    assert_ne!(edited, BUGGY);
    let got = score(("lib/sum.js", &edited), None);
    assert!(got.refused);
    assert_eq!(got.reproduction, Mark::Unscorable(Unscorable::Apply));
    assert_eq!(got.checked, 1);
}
