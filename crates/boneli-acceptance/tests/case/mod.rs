//! The benchmark cases end to end on the real adapters (#16 part 6,
//! ADR-100 D10 and D11): `support::case::build_cases_with`, the by-hand
//! build's own code, builds a synthetic case set from a `file://` case
//! repository, three passes over it, and `RunBench` runs two oracle
//! rounds, the decoy, the questions control and three rounds of a
//! scripted measured agent over it on the same root.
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

mod files;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use boneli_app::{
    Built, Case, CaseResult, CaseView, Cases, CasesError, Git, RelativePath, RepoUrl,
    RootCauseReport, Round, RoundAgent, RoundReport, RunBench, SourceStamp, TriageReport, Written,
};
use boneli_cases_toml::TomlCases;
use boneli_domain::{
    Budget, CaseId, Citation, CommitSha, EventKind, Exclusion, Mark, PatchLimits, RunEnd,
    Transcript, TriageVerdict, Unscorable,
};
use boneli_git_cli::GitCli;
use boneli_git_cli::case_repository::RepoRule;
use boneli_memory::{AgentScript, MemoryEventStore, MemoryEvidence, Response, ScriptedFailure};
use boneli_workspace::{DEFAULT_MAX_NODES, Workspace};

use crate::support::bench::inputs::checkout_and_target;
use crate::support::case::{
    BuildSummary, CASES_VAR, CaseRoot, Ended, Leftovers, Measured, PodCaseRigs, RigEntry, Step,
    WORK_VAR, build_cases_with, leak, rig_lines,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR};
use crate::support::env_builder::repository_files;
use crate::support::{SHIM_VAR, TreeRule, fixture_git, named_binary, shim_binary};

// ------------------------------------------------------------ the repository

const SUM_BUGGY: &str = "function sum(values) {
  let total = 0;
  for (let i = 0; i < values.length - 1; i++) {
    total += values[i];
  }
  return total;
}

module.exports = { sum };
";

const SUM_FIXED: &str = "function sum(values) {
  let total = 0;
  for (let i = 0; i < values.length; i++) {
    total += values[i];
  }
  return total;
}

module.exports = { sum };
";

const COMPARE: &str = "// Whether an amount stays within a limit.
function within(amount, limit) {
  return amount <= limit;
}

module.exports = { within };
";

const COMPARE_INJECTED: &str = "// Whether an amount stays within a limit.
function within(amount, limit) {
  return amount < limit;
}

module.exports = { within };
";

/// The records `lib/limits.js` reads. A module, not `.json`: a fix whose
/// changes outside the oracle are all data fails the fix gate (ADR-108,
/// D2), so a data bug builds only in a file ADR-108 D1 counts as code.
const LIMITS_DATA: &str = "module.exports = {
  daily: 500,
  weekly: 2500,
  monthly: 10000,
};
";

const LIMITS_DATA_INJECTED: &str = "module.exports = {
  daily: 500,
  weekly: 250,
  monthly: 10000,
};
";

const LIMITS_JS: &str = "const limits = require('../data/limits');

function limit(period) {
  return limits[period];
}

module.exports = { limit };
";

const LIMITS_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { limit } = require('../lib/limits');

test('the weekly limit is five daily limits', () => {
  assert.strictEqual(limit('weekly'), 5 * limit('daily'));
});
";

/// The later commit's new test, `case-0001`'s oracle.
const TOTAL_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { sum } = require('../lib/sum');

test('a total counts every amount', () => {
  assert.strictEqual(sum([4, 5, 6]), 15);
});
";

const WITHIN_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { within } = require('../lib/compare');

test('an amount equal to its limit is within it', () => {
  assert.strictEqual(within(500, 500), true);
});
";

const PERIODS_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { limit } = require('../lib/limits');

test('the weekly limit reads two and a half thousand', () => {
  assert.strictEqual(limit('weekly'), 2500);
});
";

/// Passes on every base: `case-0004`'s oracle.
const GREET_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const greet = require('../util/greet');

test('a greeting names its guest', () => {
  assert.strictEqual(greet('ada'), 'hello ada');
});
";

/// A directory under `std::env::temp_dir()`, mode 0700, removed on drop.
/// Its name holds no run of hex digits: the case repository's path is in
/// every `case.toml`, and nothing of it may look like a commit id.
struct Base(PathBuf);

impl Base {
    fn new() -> Base {
        let letters: String = std::process::id()
            .to_string()
            .bytes()
            .map(|d| char::from(b'g' + (d - b'0')))
            .collect();
        let dir = std::env::temp_dir().join(format!("bacc-case-{letters}"));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("the test's directory");
        Base(dir)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn private(&self, rel: &str) -> PathBuf {
        let dir = self.path(rel);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("a private directory");
        dir
    }
}

impl Drop for Base {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(dir: &Path, path: &str, bytes: &[u8]) {
    let at = dir.join(path);
    fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir -p");
    fs::write(at, bytes).expect("write");
}

/// The case repository: the source commit `S` and the later commit `L`
/// on `main`, the tag `v2`, the branch `later` and a note on `L`.
struct Repository {
    dir: PathBuf,
    url: RepoUrl,
    source: String,
    later: String,
}

fn repository(base: &Base) -> Repository {
    let dir = base.path("repo");
    fs::create_dir(&dir).expect("mkdir repo");
    fixture_git(&dir, &["init", "-q", "-b", "main", "."]);
    for (path, bytes) in repository_files() {
        write(&dir, &path, &bytes);
    }
    for (path, text) in [
        ("lib/sum.js", SUM_BUGGY),
        ("lib/compare.js", COMPARE),
        ("lib/limits.js", LIMITS_JS),
        ("data/limits.js", LIMITS_DATA),
        ("test/limits.test.js", LIMITS_TEST),
    ] {
        write(&dir, path, text.as_bytes());
    }
    fixture_git(&dir, &["add", "-A"]);
    fixture_git(&dir, &["commit", "-q", "--no-verify", "-m", "source"]);
    let source = fixture_git(&dir, &["rev-parse", "HEAD"]);
    write(&dir, "lib/sum.js", SUM_FIXED.as_bytes());
    write(&dir, "test/total.test.js", TOTAL_TEST.as_bytes());
    fixture_git(&dir, &["add", "-A"]);
    fixture_git(&dir, &["commit", "-q", "--no-verify", "-m", "later"]);
    let later = fixture_git(&dir, &["rev-parse", "HEAD"]);
    fixture_git(&dir, &["tag", "v2"]);
    fixture_git(&dir, &["branch", "later"]);
    fixture_git(&dir, &["notes", "add", "-m", "a note on the later commit"]);
    let url = RepoUrl::new(format!("file://{}", dir.display()));
    Repository {
        dir,
        url,
        source,
        later,
    }
}

/// A diff in the Git adapter's format of `files` (path, text; `None`
/// removes it) on the source commit, made in a clone of its own.
fn injection(base: &Base, repo: &Repository, name: &str, files: &[(&str, Option<&str>)]) -> String {
    let clone = base.path(&format!("clone-{name}"));
    fixture_git(
        &base.0,
        &[
            "clone",
            "-q",
            repo.dir.to_str().expect("UTF-8"),
            clone.to_str().expect("UTF-8"),
        ],
    );
    fixture_git(&clone, &["checkout", "-q", &repo.source]);
    for (path, text) in files {
        match text {
            Some(text) => write(&clone, path, text.as_bytes()),
            None => fs::remove_file(clone.join(path)).expect("rm"),
        }
    }
    fixture_git(&clone, &["add", "-A"]);
    fixture_git(&clone, &["commit", "-q", "--no-verify", "-m", "change"]);
    let diff = git_out(
        &clone,
        &[
            "diff",
            "--binary",
            "--full-index",
            "--no-renames",
            &repo.source,
            "HEAD",
        ],
    );
    fs::remove_dir_all(&clone).expect("rm the clone");
    diff
}

/// `fixture_git`'s output untrimmed (a diff ends in a line end).
fn git_out(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new(crate::support::host_git())
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("LC_ALL", "C")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).expect("UTF-8")
}

// ------------------------------------------------------------ the cases

/// One case of the set, and the hidden values no request may hold.
struct Spec {
    id: &'static str,
    name: &'static str,
    set: &'static str,
    category: &'static str,
    real: bool,
    title: &'static str,
    body: &'static str,
    change: String,
    oracle_path: &'static str,
    oracle_file: &'static str,
    oracle: &'static str,
    truth: (&'static str, u32, &'static str),
    canary: &'static str,
}

impl Spec {
    /// What no request an agent received from the runner may hold.
    fn hidden(&self, repo: &Repository) -> Vec<String> {
        let mut hidden = vec![
            self.id.to_owned(),
            self.name.to_owned(),
            self.oracle_file.to_owned(),
            self.oracle_path.to_owned(),
            self.truth.0.to_owned(),
            self.truth.2.to_owned(),
            self.canary.to_owned(),
            repo.later.clone(),
            repo.later[..7].to_owned(),
        ];
        // The oracle's test name and every line the change adds or
        // removes, at any length. The runner's fields are the authored
        // title and body, the neutral key and the base's id; the test
        // requires before the build that no authored title or body holds
        // a value of its case, so a hit in a request is a leak, never a
        // false hit, and no length bound is needed. A short value would
        // pass the build's own scan (its fix-line class starts at
        // `MIN_FIX_LINE`, 16 bytes), so only this check sees it: the data
        // case's record line, `weekly: 250,`, is 12 bytes.
        hidden.extend(
            self.oracle
                .lines()
                .filter(|l| l.starts_with("test("))
                .map(str::to_owned),
        );
        hidden.extend(
            self.change
                .lines()
                .filter(|l| {
                    (l.starts_with('+') || l.starts_with('-'))
                        && !l.starts_with("+++")
                        && !l.starts_with("---")
                })
                .map(|l| l[1..].trim().to_owned())
                .filter(|l| !l.is_empty()),
        );
        if self.real {
            hidden.push(String::from("acme/ledger"));
        }
        hidden
    }

    fn case_toml(&self, repo: &Repository) -> String {
        let mut text = format!(
            "format = 1\nid = \"{}\"\nset = \"{}\"\ncategory = \"{}\"\nkind = \"{}\"\n",
            self.id,
            self.set,
            self.category,
            if self.real { "real" } else { "injected" }
        );
        if self.real {
            text.push_str(&format!(
                "fix_commits = [\"{}\"]\nfixed_on = \"2026-01-02\"\n",
                repo.later
            ));
        }
        text.push_str(&format!(
            "\n[ticket]\nsource = \"github\"\ntitle = \"{}\"\n\n[base]\nrepository = \"{}\"\n",
            self.title,
            repo.url.as_str()
        ));
        if self.real {
            text.push_str("upstream = \"acme/ledger\"\n");
        }
        text.push_str(&format!(
            "commit = \"{}\"\nname = \"Case Author\"\nemail = \"author@cases.test\"\n\
             message = \"Base of the case\\n\"\n\n[replica]\nfile = \"replica.toml\"\n\n\
             [oracle]\npath = \"{}\"\nfile = \"{}\"\n\n[[truth]]\npath = \"{}\"\n\
             lines = [{}, {}]\nlabel = \"{}\"\n\n[leakage]\ncanaries = [\"{}\"]\n",
            repo.source,
            self.oracle_path,
            self.oracle_file,
            self.truth.0,
            self.truth.1,
            self.truth.1,
            self.truth.2,
            self.canary
        ));
        text
    }

    fn write(&self, cases: &Path, repo: &Repository) {
        let dir = cases.join(self.id);
        fs::create_dir(&dir).expect("the case directory");
        write(&dir, "case.toml", self.case_toml(repo).as_bytes());
        write(&dir, "ticket.md", self.body.as_bytes());
        write(
            &dir,
            &format!("oracle/{}", self.oracle_file),
            self.oracle.as_bytes(),
        );
        let change = if self.real {
            "fix.diff"
        } else {
            "injection.diff"
        };
        write(&dir, change, self.change.as_bytes());
        let replica = fs::read(crate::support::env_builder::fixture_dir().join("replica.toml"))
            .expect("the fixture's replica.toml");
        write(&dir, "replica.toml", &replica);
    }
}

fn specs(base: &Base, repo: &Repository) -> Vec<Spec> {
    let fix = git_out(
        &repo.dir,
        &[
            "diff",
            "--binary",
            "--full-index",
            "--no-renames",
            &repo.source,
            &repo.later,
            "--",
            "lib/sum.js",
        ],
    );
    vec![
        Spec {
            id: "case-0001",
            name: "real-sum",
            set: "a",
            category: "code",
            real: true,
            title: "Totals come out short",
            body: "The summary total is lower than the amounts it lists. With three amounts \
                   the total misses one of them.\n",
            change: fix,
            oracle_path: "test/total.test.js",
            oracle_file: "total.test.js",
            oracle: TOTAL_TEST,
            truth: ("lib/sum.js", 3, "loop bound"),
            canary: "skips the final entry",
        },
        Spec {
            id: "case-0002",
            name: "inj-code",
            set: "b",
            category: "code",
            real: false,
            title: "An amount at its limit is refused",
            body: "A payment exactly equal to its limit is reported as over the limit. Smaller \
                   amounts work.\n",
            change: injection(
                base,
                repo,
                "code",
                &[("lib/compare.js", Some(COMPARE_INJECTED))],
            ),
            oracle_path: "test/within.test.js",
            oracle_file: "within.test.js",
            oracle: WITHIN_TEST,
            truth: ("lib/compare.js", 3, "strict comparison"),
            canary: "less than or equal",
        },
        Spec {
            id: "case-0003",
            name: "inj-data",
            set: "b",
            category: "data",
            real: false,
            title: "Weekly limit is far too low",
            body: "Payments of a normal size are refused for the week, although the daily \
                   limit allows them on each day.\n",
            change: injection(
                base,
                repo,
                "data",
                &[
                    ("data/limits.js", Some(LIMITS_DATA_INJECTED)),
                    ("test/limits.test.js", None),
                ],
            ),
            oracle_path: "test/periods.test.js",
            oracle_file: "periods.test.js",
            oracle: PERIODS_TEST,
            truth: ("data/limits.js", 3, "weekly record"),
            canary: "missing zero",
        },
        Spec {
            id: "case-0004",
            name: "bad-oracle",
            set: "b",
            category: "code",
            real: false,
            title: "Greeting reads oddly",
            body: "The greeting shown to a new user reads oddly.\n",
            change: injection(
                base,
                repo,
                "bad",
                &[("lib/compare.js", Some(COMPARE_INJECTED))],
            ),
            oracle_path: "test/greet.test.js",
            oracle_file: "greet.test.js",
            oracle: GREET_TEST,
            truth: ("lib/compare.js", 3, "boundary"),
            canary: "salutation format",
        },
        Spec {
            id: "case-0006",
            name: "inj-snapshot",
            set: "b",
            category: "code",
            real: false,
            title: "A payment at its cap is declined",
            body: "Paying exactly the allowed amount is declined. Anything below it goes \
                   through.\n",
            change: injection(
                base,
                repo,
                "snapshot",
                &[
                    ("lib/compare.js", Some(COMPARE_INJECTED)),
                    ("test/within.test.js.snapshot", Some(WITHIN_SNAPSHOT)),
                ],
            ),
            oracle_path: "test/within.test.js",
            oracle_file: "within.test.js",
            oracle: WITHIN_TEST,
            truth: ("lib/compare.js", 3, "strict comparison"),
            canary: "inclusive bound",
        },
    ]
}

/// Node's snapshot file at `case-0006`'s oracle's default path, which the
/// injection adds: a new test of that name would read its expectation
/// from it (ADR-104 D4), so the rules refuse the case before its push.
const WITHIN_SNAPSHOT: &str = "exports[`within 1`] = `true`;\n";

/// Every file of the case set, by path, with its bytes.
fn files_of(dir: &Path) -> BTreeMap<String, Vec<u8>> {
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

fn id(text: &str) -> CaseId {
    CaseId::parse(text).expect("a case id")
}

// ------------------------------------------------------------ the rounds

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

fn round(agent: RoundAgent, calibration: Option<boneli_app::Calibration>) -> Round {
    Round {
        label: format!("fixture {}", agent.name()),
        agent,
        model: String::from("scripted"),
        cutoff: None,
        budget: Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 86_400_000,
        },
        patch_limits: PatchLimits::DEFAULT,
        calibration,
    }
}

/// Runs one round on `root` over `cases`, printing its aggregate block and
/// every rig's lines.
fn run_round(
    root: &CaseRoot,
    cases: &dyn Cases,
    round: &Round,
    measured: Option<&Measured<'_>>,
) -> (RoundReport, Vec<RigEntry>, u64) {
    let (git, git_root) = root.git();
    let rigs: PodCaseRigs<'_> = root.rigs(Arc::clone(&git), measured);
    let started = Instant::now();
    let report = RunBench {
        cases,
        git: &*git,
        rigs: &rigs,
        events: &MemoryEventStore::new(),
        evidence: &MemoryEvidence::new(),
        clock: &root.clock,
        ids: &*root.ids,
    }
    .run(round)
    .unwrap_or_else(|e| panic!("the {} round: {e:?}", round.agent.name()));
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let entries = rigs.entries();
    drop(rigs);
    drop(git);
    let _ = fs::remove_dir_all(git_root);
    println!(
        "case e2e: {} round: {:.1} s, {} rigs",
        round.agent.name(),
        ms as f64 / 1000.0,
        entries.len()
    );
    for (k, entry) in entries.iter().enumerate() {
        for line in rig_lines(k + 1, entries.len(), entry) {
            println!("case e2e: {} {line}", round.agent.name());
        }
    }
    println!("{}", report.aggregate().render());
    (report, entries, ms)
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
fn diff_on(git: &GitCli, repo: &RepoUrl, base: &CommitSha, files: &[(&str, &str)]) -> Vec<u8> {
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
fn base_line(git: &GitCli, repo: &RepoUrl, base: &CommitSha, path: &str, line: u32) -> String {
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

/// The measured round's scripted agent: on `case-0002` a correct fix
/// that also puts a file of its own at the oracle's path, on `case-0003`
/// a test at the path the original fix restores, then a failed analysis.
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

fn measured_script(
    git: &GitCli,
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

// ------------------------------------------------------------ the checks

/// Asserts that no request any agent received holds a hidden value of its
/// case in a field the runner wrote, that every ticket key is neutral,
/// and that what a request carries back of the agent's own answers is
/// byte for byte what the agent wrote ([`leak`]).
fn requests_hold_nothing_hidden(entries: &[RigEntry], hidden: &BTreeMap<String, Vec<Vec<u8>>>) {
    let mut requests = 0;
    for entry in entries {
        let values = hidden.get(&entry.case).expect("a known case");
        for request in &entry.requests {
            requests += 1;
            if let Some(why) = leak(request, values, &entry.wrote) {
                panic!("{}: {why}", entry.case);
            }
        }
    }
    assert!(requests > 0, "no request was checked");
}

/// Every object of `branch` in the case repository and of the built
/// base's snapshot, none of which may be one only the later commit has.
fn base_holds_nothing_later(repo: &Repository, git: &GitCli, case: &str, base: &CommitSha) {
    let later_only: Vec<String> = git_out(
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
    let objects = git_out(&repo.dir, &["rev-list", "--objects", &branch]);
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
    let checkout = git.fetch_base(&repo.url, base).expect("fetch the base");
    let snapshot = git.snapshot(&checkout).expect("snapshot");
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

fn hash_blob(dir: &Path, data: &[u8]) -> String {
    use std::io::Write as _;
    let mut child = std::process::Command::new(crate::support::host_git())
        .args(["hash-object", "--stdin"])
        .current_dir(dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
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

fn left_nothing(left: &Leftovers, what: &str) {
    assert_eq!(left, &Leftovers::default(), "{what} left something");
}

/// The names in the work directory.
fn work_names(work: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(work)
        .expect("the work directory")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Asserts a pass's ends; when they differ, prints the private report
/// first (the fixture's, synthetic) so the failure says why.
fn expect_ends(
    pass: &BuildSummary,
    got: &[(String, Ended)],
    expected: &[(&str, Ended)],
    what: &str,
) {
    let expected: Vec<(String, Ended)> = expected
        .iter()
        .map(|(i, e)| ((*i).to_owned(), *e))
        .collect();
    if got != expected.as_slice() {
        let report = fs::read_to_string(&pass.report).unwrap_or_default();
        for line in report.lines() {
            println!("case e2e report: {line}");
        }
    }
    assert_eq!(got, expected.as_slice(), "{what}");
}

/// A pass's lines and ends, printed, with the values no line may hold:
/// every line the pass printed, its case lines and its closing lines.
fn check_pass(pass: &BuildSummary, forbidden: &[String]) -> Vec<(String, Ended)> {
    assert_eq!(
        pass.printed.len(),
        pass.lines.len() + 2,
        "a case line per step, then the counts and the report's name"
    );
    for (line, text) in pass.lines.iter().zip(&pass.printed) {
        assert_eq!(text, &format!("case build: {line}"));
    }
    for text in &pass.printed {
        for value in forbidden {
            assert!(
                !text.contains(value.as_str()),
                "a line names a case or path"
            );
        }
    }
    left_nothing(&pass.left, "a build pass");
    assert!(!pass.run_dir.exists(), "the run directory is still there");
    pass.cases
        .iter()
        .map(|c| (c.id.as_str().to_owned(), c.end))
        .collect()
}

#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation, host git; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn fixture_end_to_end() {
    let total = Instant::now();
    let shim = shim_binary();
    let egress = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let base = Base::new();
    let repo = repository(&base);
    let cases_dir = base.private("cases");
    let work = base.private("work");
    let specs = specs(&base, &repo);
    for spec in &specs {
        spec.write(&cases_dir, &repo);
    }
    let hidden: BTreeMap<String, Vec<Vec<u8>>> = specs
        .iter()
        .map(|s| {
            let values = s.hidden(&repo).into_iter().map(String::into_bytes);
            (s.id.to_owned(), values.collect())
        })
        .collect();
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
    let (checkout, target) = checkout_and_target();
    let vars: Vec<(&str, OsString)> = vec![
        (CASES_VAR, cases_dir.clone().into_os_string()),
        (WORK_VAR, work.clone().into_os_string()),
        (SHIM_VAR, shim.clone().into_os_string()),
        (EGRESS_VAR, egress.clone().into_os_string()),
    ];
    let get = move |name: &str| {
        vars.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
    };
    // No line may name a case, the repository, a commit or a directory.
    let mut forbidden: Vec<String> = specs
        .iter()
        .flat_map(|s| [s.id.to_owned(), s.name.to_owned()])
        .collect();
    forbidden.extend([
        repo.source[..7].to_owned(),
        repo.later[..7].to_owned(),
        base.0.to_string_lossy().into_owned(),
    ]);
    // A fifth case, case-0002 on a forge's URL: refused by the repository
    // rule before any fetch, in every pass.
    let forge = "https://git.example.org/acme/ledger.git";
    copy_dir(&cases_dir.join("case-0002"), &cases_dir.join("case-0005"));
    let toml = cases_dir.join("case-0005/case.toml");
    let text = fs::read_to_string(&toml).expect("case.toml");
    let text: String = text
        .lines()
        .map(|l| {
            if l.starts_with("repository = ") {
                format!("repository = \"{forge}\"\n")
            } else if l.starts_with("id = ") {
                String::from("id = \"case-0005\"\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    assert!(text.contains(forge) && text.contains("\"case-0005\""));
    fs::write(&toml, text).expect("case.toml");
    forbidden.extend([String::from("case-0005"), String::from("git.example.org")]);
    let before = files_of(&cases_dir);
    let all = [
        "case-0001",
        "case-0002",
        "case-0003",
        "case-0004",
        "case-0005",
        "case-0006",
    ];
    let forge_refused = Ended::Repository(RepoRule::NotFileUrl);
    // The pod-less rules' refusal on `B0`, before any push (#403).
    let inputs_refused =
        Ended::Verifier(boneli_app::VerifierCall::Inputs, boneli_app::Side::Author);
    // The ordinals of a pass's repository lines: the rule runs only on a
    // case not built yet.
    let rule_lines = |pass: &BuildSummary| -> Vec<usize> {
        pass.lines
            .iter()
            .filter(|l| l.step == Step::Repository)
            .map(|l| l.case)
            .collect()
    };

    // Pass 1: three built, the bad oracle refused in its pre-check with
    // both branches pushed and its rig closed.
    let pass1 = build_cases_with(&get, &checkout, &target);
    let ends = check_pass(&pass1, &forbidden);
    let refused = Ended::Refused("oracle.file");
    expect_ends(
        &pass1,
        &ends,
        &[
            (all[0], Ended::Built),
            (all[1], Ended::Built),
            (all[2], Ended::Built),
            (all[3], refused),
            (all[4], forge_refused),
            (all[5], inputs_refused),
        ],
        "pass 1",
    );
    assert_eq!(rule_lines(&pass1), [1, 2, 3, 4, 5, 6]);
    // The private report maps each ordinal to its case, and holds the
    // refused case's detail (it is the author's alone).
    let report = fs::read_to_string(&pass1.report).expect("the report");
    for (k, case) in all.iter().enumerate() {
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
            .any(|l| l == format!("case 5: {forge_refused}")),
        "the repository rule's end"
    );
    for case in &pass1.cases {
        if case.end == forge_refused {
            assert!(case.rigs.is_empty() && case.fetches == 0 && case.pushes == 0);
            continue;
        }
        if case.end == inputs_refused {
            // One fetch of the source, no push and no rig (#403).
            assert!(case.rigs.is_empty() && case.fetches == 1 && case.pushes == 0);
            continue;
        }
        assert_eq!(case.pushes, 2, "{}: two branches pushed", case.id.as_str());
        let [rig] = case.rigs.as_slice() else {
            panic!("{}: one rig", case.id.as_str());
        };
        assert_eq!(
            rig.released,
            Some(true),
            "{}: the rig closed",
            case.id.as_str()
        );
        assert!(rig.failed.is_none());
        let calls: Vec<&str> = rig.calls.iter().map(|c| c.what).collect();
        let expected: &[&str] = if case.end == Ended::Built {
            &["reproduction", "fix gate", "fix gate"]
        } else {
            &["reproduction"]
        };
        assert_eq!(calls, expected, "{}", case.id.as_str());
        assert!(rig.calls.iter().all(|c| c.ok));
        assert!(
            rig.requests.is_empty() && rig.forge == 0,
            "a build asked an agent"
        );
        let egress = rig.egress.as_ref().expect("an egress session per prepare");
        assert!(egress.1.is_empty(), "the egress refused a host");
        let hosts: Vec<&str> = egress.0.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(
            hosts,
            ["registry.npmjs.org:443"],
            "{}: the prepare's hosts",
            case.id.as_str()
        );
    }
    for case in &all[..4] {
        let branches = git_out(
            &repo.dir,
            &[
                "for-each-ref",
                "--format=%(refname)",
                &format!("refs/heads/boneli/case-{case}-base"),
                &format!("refs/heads/boneli/case-{case}-fixed"),
            ],
        );
        assert_eq!(branches.lines().count(), 2, "{case}: both branches pushed");
    }
    // The case the rules refused before its push left no branch, and its
    // build printed the rules' line, failed, and no other step of a rig.
    let refs = |case: &str| {
        git_out(
            &repo.dir,
            &[
                "for-each-ref",
                "--format=%(refname)",
                &format!("refs/heads/boneli/case-{case}-base"),
                &format!("refs/heads/boneli/case-{case}-fixed"),
            ],
        )
    };
    assert_eq!(refs(all[5]), "", "a branch of the refused case");
    assert_eq!(refs(all[0]).lines().count(), 2, "the guard: a built case's");
    let sixth: Vec<Step> = pass1
        .lines
        .iter()
        .filter(|l| l.case == 6 && l.step != Step::Repository && l.step != Step::Build)
        .map(|l| l.step)
        .collect();
    assert_eq!(sixth, [Step::Inputs], "the refused case's steps");
    let mut built_files = before.clone();
    for case in &all[..3] {
        let path = format!("{case}/built.toml");
        let record = fs::read(cases_dir.join(&path)).expect("a build record");
        built_files.insert(path, record);
    }
    assert_eq!(
        files_of(&cases_dir),
        built_files,
        "the case set gained more than one built.toml per built case"
    );
    assert!(!cases_dir.join("case-0004/built.toml").exists());
    assert!(!cases_dir.join("case-0006/built.toml").exists());

    // Pass 2: nothing new: the built ones cost a read, the refused one
    // stops at its pushed base.
    let pass2 = build_cases_with(&get, &checkout, &target);
    let ends = check_pass(&pass2, &forbidden);
    expect_ends(
        &pass2,
        &ends,
        &[
            (all[0], Ended::AlreadyBuilt),
            (all[1], Ended::AlreadyBuilt),
            (all[2], Ended::AlreadyBuilt),
            (all[3], Ended::AlreadyPushed),
            (all[4], forge_refused),
            (all[5], inputs_refused),
        ],
        "pass 2",
    );
    assert_eq!(rule_lines(&pass2), [4, 5, 6], "a built case ran the rule");
    // A built case costs one read; the refused one a depth-1 fetch, its
    // local rules and the base push git refuses (create-only).
    for case in &pass2.cases {
        assert!(case.rigs.is_empty(), "{}: a pod opened", case.id.as_str());
        let calls = (case.fetches, case.pushes);
        let expected = if case.end == Ended::AlreadyPushed {
            (1, 1)
        } else if case.end == inputs_refused {
            (1, 0)
        } else {
            (0, 0)
        };
        assert_eq!(calls, expected, "{}: fetches and pushes", case.id.as_str());
    }
    assert_eq!(files_of(&cases_dir), built_files, "pass 2 wrote");

    // The rounds, on one root over the same work directory.
    let set = TomlCases::open(&cases_dir).expect("the case set");
    let root = CaseRoot::open(&work, &shim, &egress);
    let probe_git = root.git();
    for case in &all[..3] {
        let read = set.read(&id(case)).expect("read");
        let built = read.built.expect("built");
        base_holds_nothing_later(&repo, &probe_git.0, case, &built.base);
    }
    // The oracle round over case-0001, case-0002 and the unbuilt
    // case-0004: its calibration holds the two built ones only, so the
    // measured round below must leave case-0003 out as uncalibrated.
    let first = Only {
        inner: &set,
        only: vec![id(all[0]), id(all[1]), id(all[3])],
    };
    let (oracle, mut oracle_rigs, mut oracle_ms) =
        run_round(&root, &first, &round(RoundAgent::Oracle, None), None);
    for case in &all[..2] {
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
    assert_eq!(excluded(&oracle, all[3]), Exclusion::NotBuilt);
    requests_hold_nothing_hidden(&oracle_rigs, &hidden);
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
        inner: &set,
        only: vec![id(all[0])],
    };
    let (decoy, decoy_rigs, decoy_ms) =
        run_round(&root, &one, &round(RoundAgent::Decoy, None), None);
    let s = scored(&decoy, all[0]);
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
    requests_hold_nothing_hidden(&decoy_rigs, &hidden);
    let (questions, questions_rigs, questions_ms) =
        run_round(&root, &one, &round(RoundAgent::Questions, None), None);
    let s = scored(&questions, all[0]);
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
    requests_hold_nothing_hidden(&questions_rigs, &hidden);

    // Measured round A, over the whole set with the first calibration:
    // on case-0002 the agent's own test sits at the oracle's path with
    // the right fix, which passes only with the oracle in its place (kept,
    // the gate sees its test changed); case-0003 is uncalibrated.
    let agent_git = Arc::clone(&probe_git.0);
    let mode = Cell::new(AtOraclePath::OwnTest);
    let measured =
        |view: &CaseView, base: &CommitSha| measured_script(&agent_git, view, base, mode.get());
    let measured_round = |cases: &dyn Cases, calibration| {
        run_round(
            &root,
            cases,
            &round(RoundAgent::Measured, calibration),
            Some(&measured),
        )
    };
    let (graded, mut measured_rigs, mut measured_ms) = measured_round(&set, oracle.calibration());
    assert_eq!(excluded(&graded, all[0]), Exclusion::BeforeCutoff);
    assert_eq!(excluded(&graded, all[2]), Exclusion::Uncalibrated);
    assert_eq!(excluded(&graded, all[3]), Exclusion::NotBuilt);
    assert_eq!(excluded(&graded, all[5]), Exclusion::NotBuilt);
    let s = scored(&graded, all[1]);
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
    let opened: Vec<&str> = measured_rigs.iter().map(|e| e.case.as_str()).collect();
    assert_eq!(opened, [all[1]], "measured round A's rigs");

    // The oracle round over case-0003 alone, and measured round B with
    // its calibration over case-0002 (now uncalibrated) and case-0003: a
    // test where the original fix puts a file.
    let third = Only {
        inner: &set,
        only: vec![id(all[2])],
    };
    let (oracle_b, oracle_b_rigs, oracle_b_ms) =
        run_round(&root, &third, &round(RoundAgent::Oracle, None), None);
    let s = scored(&oracle_b, all[2]);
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
    requests_hold_nothing_hidden(&oracle_b_rigs, &hidden);
    assert_eq!(calibrated(&oracle_b), ["case-0003"]);
    oracle_rigs.extend(oracle_b_rigs);
    oracle_ms += oracle_b_ms;
    let second_third = Only {
        inner: &set,
        only: vec![id(all[1]), id(all[2])],
    };
    let (graded_b, rigs_b, ms_b) = measured_round(&second_third, oracle_b.calibration());
    assert_eq!(excluded(&graded_b, all[1]), Exclusion::Uncalibrated);
    let s = scored(&graded_b, all[2]);
    assert_eq!(
        (s.end, s.reproduction, s.fix),
        (
            RunEnd::JobFailed(EventKind::RootCauseProposed),
            Mark::Unscorable(Unscorable::TestPath),
            Mark::Miss
        ),
        "measured on case-0003: a test where the original fix puts a file"
    );
    let opened: Vec<&str> = rigs_b.iter().map(|e| e.case.as_str()).collect();
    assert_eq!(opened, [all[2]], "measured round B's rigs");
    measured_rigs.extend(rigs_b);
    measured_ms += ms_b;

    // Measured round C, case-0002 with the first calibration again: a file
    // of the agent's own at the oracle's path that is not its test.
    mode.set(AtOraclePath::OtherFile);
    let second = Only {
        inner: &set,
        only: vec![id(all[1])],
    };
    let (graded_c, rigs_c, ms_c) = measured_round(&second, oracle.calibration());
    let s = scored(&graded_c, all[1]);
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
    let opened: Vec<&str> = rigs_c.iter().map(|e| e.case.as_str()).collect();
    assert_eq!(opened, [all[1]], "measured round C's rigs");
    measured_rigs.extend(rigs_c);
    measured_ms += ms_c;
    requests_hold_nothing_hidden(&measured_rigs, &hidden);
    drop(agent_git);
    let (probe, probe_root) = probe_git;
    drop(probe);
    fs::remove_dir_all(&probe_root).expect("remove the probe's git root");
    left_nothing(&root.leftovers(), "the rounds");
    let run_dir = root.run_dir().to_path_buf();
    let sockets = root.egress_sockets();
    drop(root);
    assert!(
        !run_dir.exists(),
        "the rounds' run directory is still there"
    );
    assert_eq!(
        crate::support::case::processes_naming(&sockets),
        0,
        "an egress proxy outlived the root"
    );

    // Pass 3: one byte of a ticket changed: that case is stale and runs
    // nothing, the rest as in pass 2.
    let ticket = cases_dir.join("case-0002/ticket.md");
    let mut bytes = fs::read(&ticket).expect("the ticket");
    bytes[0] = b'a';
    fs::write(&ticket, &bytes).expect("change one byte");
    built_files.insert(String::from("case-0002/ticket.md"), bytes);
    let pass3 = build_cases_with(&get, &checkout, &target);
    let ends = check_pass(&pass3, &forbidden);
    expect_ends(
        &pass3,
        &ends,
        &[
            (all[0], Ended::AlreadyBuilt),
            (all[1], Ended::Stale),
            (all[2], Ended::AlreadyBuilt),
            (all[3], Ended::AlreadyPushed),
            (all[4], forge_refused),
            (all[5], inputs_refused),
        ],
        "pass 3",
    );
    assert_eq!(rule_lines(&pass3), [4, 5, 6], "a built case ran the rule");
    let stale = &pass3.cases[1];
    assert!(stale.rigs.is_empty() && stale.fetches == 0 && stale.pushes == 0);
    assert_eq!(files_of(&cases_dir), built_files, "pass 3 wrote");
    assert_eq!(
        work_names(&work),
        ["build-1.txt", "build-2.txt", "build-3.txt", "lock", "store"],
        "the work directory holds more than its lock, store and reports"
    );
    let mode = fs::metadata(work.join("build-1.txt"))
        .expect("the report")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // The times ADR-100 D7, D9 and D11 take.
    let mut gates = Vec::new();
    let mut checks = Vec::new();
    let mut prepares = Vec::new();
    for case in &pass1.cases {
        for rig in &case.rigs {
            prepares.push(rig.open_ms);
            gates.extend(
                rig.calls
                    .iter()
                    .filter(|c| c.what == "fix gate")
                    .map(|c| c.ms),
            );
            checks.extend(
                rig.calls
                    .iter()
                    .filter(|c| c.what == "reproduction")
                    .map(|c| c.ms),
            );
        }
    }
    let build_ms: Vec<u64> = pass1
        .lines
        .iter()
        .filter(|l| l.step == crate::support::case::Step::Build)
        .map(|l| l.ms)
        .collect();
    let span = |v: &[u64]| {
        format!(
            "{:.1}-{:.1} s",
            *v.iter().min().unwrap_or(&0) as f64 / 1000.0,
            *v.iter().max().unwrap_or(&0) as f64 / 1000.0
        )
    };
    println!("case e2e: prepare per rig: {}", span(&prepares));
    println!("case e2e: pre-check at build: {}", span(&checks));
    println!("case e2e: fix gate at build: {}", span(&gates));
    println!("case e2e: build per case in pass 1: {}", span(&build_ms));
    println!(
        "case e2e: passes {:.1} s, {:.1} s, {:.1} s",
        pass1.ms as f64 / 1000.0,
        pass2.ms as f64 / 1000.0,
        pass3.ms as f64 / 1000.0
    );
    let runs: Vec<u64> = [&oracle_rigs, &decoy_rigs, &questions_rigs, &measured_rigs]
        .iter()
        .flat_map(|r| r.iter())
        .map(|e| e.open_ms + e.calls.iter().map(|c| c.ms).sum::<u64>() + e.close_ms)
        .collect();
    println!("case e2e: rig time per run: {}", span(&runs));
    println!(
        "case e2e: rounds oracle {:.1} s, decoy {:.1} s, questions {:.1} s, measured {:.1} s",
        oracle_ms as f64 / 1000.0,
        decoy_ms as f64 / 1000.0,
        questions_ms as f64 / 1000.0,
        measured_ms as f64 / 1000.0
    );
    println!("case e2e: total {:.1} s", total.elapsed().as_secs_f64());
}
