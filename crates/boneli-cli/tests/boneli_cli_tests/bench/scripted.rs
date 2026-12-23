//! What the scripted measured agent of the bench tests writes on each
//! synthetic case, and the check that a built base holds nothing of the
//! later commit.

use std::path::Path;
use std::process::Stdio;

use boneli_app::{
    CaseView, Git, RelativePath, RepoUrl, RootCauseReport, TreePath, TreePathProblem, TriageReport,
    Written,
};
use boneli_domain::{Citation, CommitSha, Transcript, TriageVerdict};
use boneli_memory::{AgentScript, Response, ScriptedFailure};
use boneli_workspace::{DEFAULT_MAX_NODES, PathRule, Workspace};

use crate::case_build::set::{COMPARE, Repository, SUM_FIXED};
use crate::run::{git, host_git};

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

pub(crate) const AGENT_WITHIN_TEST: &str = "const test = require('node:test');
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
pub(crate) enum AtOraclePath {
    /// Its own reproduction test, with the right fix: scored with the
    /// oracle in its place. Kept, the fix gate would see the test changed
    /// (the `Verifier` port's test check) and fail the fix.
    OwnTest,
    /// A file that is not its test: `oracle-path`.
    OtherFile,
}

const AGENT_SUM_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { sum } = require('../lib/sum');

test('three amounts add up', () => {
  assert.strictEqual(sum([1, 2, 3]), 6);
});
";

/// The measured round's scripted agent: on `case-0001` the right answers
/// in files of its own, on `case-0002` a correct fix
/// that also puts a file of its own at the oracle's path, on `case-0003`
/// a test at the path the original fix restores, then a failed analysis.
pub(crate) fn measured_script(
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
        "case-0001" => {
            let path = "test/agent-sum.test.js";
            let test = diff_on(git, repo, base, &[(path, AGENT_SUM_TEST)]);
            let fix = diff_on(
                git,
                repo,
                base,
                &[(path, AGENT_SUM_TEST), ("lib/sum.js", SUM_FIXED)],
            );
            AgentScript {
                triage: vec![ready],
                write_reproduction: vec![answer(written(test))],
                analyze_root_cause: vec![answer(RootCauseReport {
                    analysis: b"The loop leaves one amount out.\n".to_vec(),
                    citations: vec![Citation {
                        path: String::from("lib/sum.js"),
                        line: 3,
                        sha: base.clone(),
                        quote: base_line(git, repo, base, "lib/sum.js", 3),
                    }],
                    cost_micro_usd: 10,
                    transcript: Transcript::NotProduced,
                })],
                write_fix: vec![answer(written(fix))],
            }
        }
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
pub(crate) fn base_holds_nothing_later(
    repo: &Repository,
    adapter: &dyn Git,
    case: &str,
    base: &CommitSha,
) {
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
