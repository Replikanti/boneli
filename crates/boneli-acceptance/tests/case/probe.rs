//! The contamination probe end to end on the fake Messages API (#360
//! part 2, ADR-115): `ProbeCases` over a `TomlCases` set of three
//! synthetic cases (a copy of three of `boneli-cli`'s, at the end of this
//! file), its job `ClaudeCodeGuesser` on the pinned claude in `node:22`
//! pods, then a measured `RunBench` round that reads the records the
//! probe wrote.
//!
//! The cases are `case-0001` (set A, real, truth `lib/sum.js`),
//! `case-0002` (set B, injected, truth `lib/compare.js`) and `case-0003`
//! (set B, injected, truth `data/limits.js`), with build records of
//! synthetic commits: with no calibration a measured round ends every
//! case at its step 2, before any git call (ADR-100, D9), so no build is
//! needed. The fake reads the request file with `Read` and answers
//! `lib/sum.js` (a hit), `lib/other.js` (a miss) and `data//limits.js`
//! (refused by the path rule, so no record). No model is called and no
//! credential is real (`agent::real`).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use boneli_agent_claude_code::guess_request_json;
use boneli_app::{
    CaseResult, CaseRig, CaseRigs, CaseView, Cases, CheckoutId, ContaminationAgent, ControlAnswers,
    FaultOrigin, GuessReport, GuessRequest, JobFailure, ProbeCases, ProbeFailure, ProbeOutcome,
    ProbeRun, RepoUrl, RigFailure, Round, RoundAgent, RoundReport, RunBench, contract,
};
use boneli_cases_toml::TomlCases;
use boneli_domain::{Budget, CaseId, CommitSha, Date, Exclusion, PatchLimits};
use boneli_memory::{MemoryEventStore, MemoryEvidence, MemoryGit, SequentialIds, StepClock};

use crate::agent::{ProbeSeen, Rig, probe_job, probe_rig};
use crate::support::env_builder::repository_files;
use crate::support::fixture_git;

/// The model the probe runs under and the round measures: an exact id
/// (ADR-115, D5), which the fake echoes back as claude's `modelUsage` key.
const MODEL: &str = "claude-haiku-4-5-20251001";

/// The cases probed, in ascending order.
const PROBED: [&str; 3] = ["case-0001", "case-0002", "case-0003"];

/// The probe job, scripted per case by the ticket's title: each call runs
/// one job on the pinned binary and the fake, and keeps what it saw.
struct Scripted<'r> {
    rig: &'r Rig,
    answers: BTreeMap<String, Vec<&'static str>>,
    seen: Mutex<Vec<(GuessRequest, ProbeSeen)>>,
}

impl ContaminationAgent for Scripted<'_> {
    fn model(&self) -> &str {
        MODEL
    }
    fn guess_paths(&self, request: &GuessRequest) -> Result<GuessReport, JobFailure> {
        let paths = self
            .answers
            .get(&request.ticket.title)
            .unwrap_or_else(|| panic!("no answer for the ticket {:?}", request.ticket.title));
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let tag = format!("case{}", seen.len() + 1);
        let (answer, observed) = probe_job(self.rig, &tag, MODEL, paths, request);
        seen.push((request.clone(), observed));
        answer
    }
}

/// Rigs a round with no calibration never opens: it ends every case at
/// its step 2.
struct NoRigs;

impl CaseRigs for NoRigs {
    fn check(&self, _view: &CaseView) -> Result<(), RigFailure> {
        Err(RigFailure {
            detail: String::from("no rig"),
            origin: FaultOrigin::Workload,
        })
    }
    fn check_inputs(
        &self,
        _view: &CaseView,
        _git: &dyn boneli_app::Git,
        _base: &CheckoutId,
        _test: &[u8],
        _fix: &[u8],
    ) -> Result<(), JobFailure> {
        unreachable!("RunBench judges no inputs")
    }
    fn open(
        &self,
        _view: &CaseView,
        _base: &CommitSha,
        _control: Option<ControlAnswers>,
    ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
        unreachable!("a round with no calibration opens no rig")
    }
}

/// The text of the first main-loop request's `messages`: what reaches the
/// model outside claude's own system prompt and tool descriptions.
fn first_messages(seen: &ProbeSeen) -> String {
    let body = seen.bodies.first().expect("a first request");
    let value = boneli_json::parse(
        body.as_bytes(),
        &boneli_json::Limits::new(64 << 20, 256, 1 << 22).expect("limits"),
    )
    .expect("the first request's body");
    value
        .get("messages")
        .map(|m| boneli_json::to_string(m).unwrap_or_default())
        .unwrap_or_default()
}

#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation, host git; needs BONELI_SHIM_BINARY and BONELI_CLAUDE_CODE_BINARY"]
fn probe_on_the_fake_api() {
    let base = Base::named("probe");
    let repo = repository(&base);
    let cases_dir = base.private("cases");
    let all = specs(&base, &repo);
    let probed: Vec<_> = all.iter().filter(|s| PROBED.contains(&s.id)).collect();
    assert_eq!(probed.len(), 3);
    for spec in &probed {
        spec.write(&cases_dir, &repo);
    }
    let set = TomlCases::open(&cases_dir).expect("the case set");
    let builts = contract::cases::every_built().expect("build records");
    for (k, case) in PROBED.iter().enumerate() {
        let read = set.read(&id(case)).expect("read");
        set.write_built(&id(case), &read.stamp, &builts[k])
            .expect("a build record");
    }
    let stamps: Vec<_> = PROBED
        .iter()
        .map(|c| set.read(&id(c)).expect("read").stamp)
        .collect();

    let rig = probe_rig();
    let answers: BTreeMap<String, Vec<&'static str>> = probed
        .iter()
        .zip([
            vec!["lib/sum.js"],
            vec!["lib/other.js"],
            vec!["data//limits.js"],
        ])
        .map(|(spec, paths)| (spec.title.to_owned(), paths))
        .collect();
    let agent = Scripted {
        rig: &rig,
        answers,
        seen: Mutex::new(Vec::new()),
    };
    let report = ProbeCases {
        cases: &set,
        agent: &agent,
    }
    .run(&ProbeRun {
        model: MODEL.to_owned(),
        probed_on: Date::parse("2026-12-23").expect("a date"),
        job_cap_micro_usd: 1_000_000,
        set_cap_micro_usd: 3_000_000,
        only: None,
    })
    .unwrap_or_else(|e| panic!("the probe: {e}"));
    print!("probe: {}", report.render());
    let outcomes: Vec<(&str, ProbeOutcome)> = report
        .entries()
        .iter()
        .map(|e| (e.id.as_str(), e.outcome))
        .collect();
    assert_eq!(outcomes.len(), 3, "{outcomes:?}");
    assert_eq!(
        outcomes[..2],
        [
            ("case-0001", ProbeOutcome::Probed { hit: true }),
            ("case-0002", ProbeOutcome::Probed { hit: false }),
        ]
    );
    assert_eq!(outcomes[2].0, "case-0003");
    assert!(
        matches!(
            outcomes[2].1,
            ProbeOutcome::Failed(ProbeFailure::Refused(_))
        ),
        "{outcomes:?}"
    );
    for entry in report.entries() {
        assert!(
            entry.charged_micro_usd > 0,
            "{}: charged",
            entry.id.as_str()
        );
        assert!(
            matches!(entry.transcript, Some(boneli_domain::Transcript::Stored(_))),
            "{}: {:?}",
            entry.id.as_str(),
            entry.transcript
        );
    }

    // What each job saw: the request file is the ticket only, under the
    // neutral key; neither it nor the first request's messages hold a
    // value of the hidden part, and the first request holds no case id,
    // truth path, oracle path or later commit anywhere; every request
    // offers `Read` and the structured output only, under the exact id,
    // and the job's usage names that id.
    let seen = agent.seen.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(seen.len(), 3);
    for ((request, job), spec) in seen.iter().zip(&probed) {
        assert_eq!(request.ticket.key, "CASE-1", "{}", spec.id);
        assert_eq!(request.ticket.title, spec.title, "{}", spec.id);
        let file = guess_request_json(request);
        let results: Vec<&(String, bool, String)> = job.results.iter().collect();
        assert_eq!(results.len(), 1, "{}: {results:?}", spec.id);
        assert!(!results[0].1, "{}: the read failed", spec.id);
        assert!(
            results[0].2.contains(&file),
            "{}: the request file as read: {}",
            spec.id,
            results[0].2
        );
        let messages = first_messages(job);
        let hidden = spec.hidden(&repo);
        for value in &hidden {
            assert!(
                !file.contains(value.as_str()),
                "{}: the request file",
                spec.id
            );
            assert!(
                !messages.contains(value.as_str()),
                "{}: the first request's messages",
                spec.id
            );
        }
        let first = &job.bodies[0];
        for value in [
            spec.id,
            spec.name,
            spec.truth.0,
            spec.truth.2,
            spec.oracle_path,
            spec.canary,
            repo.later.as_str(),
        ] {
            assert!(!first.contains(value), "{}: the first request", spec.id);
        }
        for value in [&job.playbook.system, &job.playbook.task] {
            assert!(
                !file.contains(value.as_str()),
                "{}: a playbook text",
                spec.id
            );
        }
        for tools in &job.tools {
            let mut names = tools.clone();
            names.sort();
            assert_eq!(names, ["Read", "StructuredOutput"], "{}", spec.id);
        }
        assert!(
            job.models.iter().all(|m| m == MODEL),
            "{}: {:?}",
            spec.id,
            job.models
        );
        let record = job.record.as_ref().expect("a record");
        let keys: Vec<&str> = record
            .model_usage
            .iter()
            .map(|u| u.model.as_str())
            .collect();
        println!(
            "probe: {} num_turns {:?}, modelUsage {keys:?}, charged {} µUSD",
            spec.id, record.num_turns, record.charged_micro_usd
        );
        // The exact id alone (ADR-115, D6): a second key fails the job.
        assert_eq!(keys, [MODEL], "{}", spec.id);
    }
    // Two cases with equal visible parts would give equal requests: these
    // three differ only by their tickets.
    assert!(
        seen.iter()
            .all(|(r, _)| r.ticket.key == seen[0].0.ticket.key)
    );
    let first_request = seen[0].0.clone();
    drop(seen);

    // The records as the set reads them back: a hit and a miss of the
    // model, none for the refused guess, and no stamp changed (ADR-115,
    // D3).
    for (k, case) in PROBED.iter().enumerate() {
        let read = set.read(&id(case)).expect("read");
        assert_eq!(read.stamp, stamps[k], "{case}: the stamp");
        let hits: Vec<bool> = read
            .probes
            .iter()
            .filter(|p| p.model() == MODEL)
            .map(|p| p.hit())
            .collect();
        let expected: &[bool] = match k {
            0 => &[true],
            1 => &[false],
            _ => &[],
        };
        assert_eq!(hits, expected, "{case}: the records");
    }

    // D5 on the pinned binary: claude resolves an alias before it asks,
    // so the usage names another id and the job fails.
    let (answer, alias) = probe_job(&rig, "alias", "haiku", &["lib/sum.js"], &first_request);
    println!("probe: alias haiku asked as {:?}", alias.models);
    let failure = answer.expect_err("an alias is no exact id");
    assert!(
        failure
            .detail()
            .contains("modelUsage does not name the configured model"),
        "{failure:?}"
    );
    assert!(failure.cost_micro_usd() > 0);
    assert!(
        alias.models.iter().all(|m| m != "haiku"),
        "{:?}",
        alias.models
    );

    // A measured round of the model reads the records: case-0001 is
    // contaminated, the others count no calibration.
    let round = Round {
        label: String::from("probe fixture"),
        agent: RoundAgent::Measured,
        model: MODEL.to_owned(),
        cutoff: Some(Date::parse("2025-06-01").expect("a date")),
        budget: Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 86_400_000,
        },
        patch_limits: PatchLimits::DEFAULT,
        calibration: None,
    };
    let git = MemoryGit::default();
    let bench = RunBench {
        cases: &set,
        git: &git,
        rigs: &NoRigs,
        events: &MemoryEventStore::new(),
        evidence: &MemoryEvidence::new(),
        clock: &StepClock::new(1_000, 10),
        ids: &SequentialIds::new(),
    }
    .run(&round)
    .unwrap_or_else(|e| panic!("the measured round: {e}"));
    let text = bench.aggregate().render();
    print!("{text}");
    assert_eq!(excluded(&bench, "case-0001"), Exclusion::Contaminated);
    assert_eq!(excluded(&bench, "case-0002"), Exclusion::Uncalibrated);
    assert_eq!(excluded(&bench, "case-0003"), Exclusion::Uncalibrated);
    assert!(
        text.contains("contamination set A 1 hit of 1 probed of 1 cases\n"),
        "{text}"
    );
    assert!(
        text.contains("contamination set B 0 hit of 1 probed of 2 cases\n"),
        "{text}"
    );
}

// ------------------------------------------------------------ the cases
//
// The three cases on a case repository of their own: a copy of the
// subset of `boneli-cli`'s synthetic set
// (`tests/boneli_cli_tests/case_build/set.rs`) this probe needs, kept
// here because nothing may depend on `boneli-cli`, the composition root
// (ADR-119). Two copies: a change to the set's cases belongs in both.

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

/// A directory under `std::env::temp_dir()`, mode 0700, removed on drop.
/// Its name holds no run of hex digits: the case repository's path is in
/// every `case.toml`, and nothing of it may look like a commit id.
struct Base(PathBuf);

impl Base {
    /// `bacc-<tag>-<pid in letters>`: a test of its own in the same
    /// process takes a tag of its own.
    fn named(tag: &str) -> Base {
        let letters: String = std::process::id()
            .to_string()
            .bytes()
            .map(|d| char::from(b'g' + (d - b'0')))
            .collect();
        let dir = std::env::temp_dir().join(format!("bacc-{tag}-{letters}"));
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
    ]
}

fn id(text: &str) -> CaseId {
    CaseId::parse(text).expect("a case id")
}

fn excluded(report: &RoundReport, case: &str) -> Exclusion {
    match report.cases().iter().find(|(i, _)| i.as_str() == case) {
        Some((_, CaseResult::Excluded(e))) => *e,
        other => panic!("{case}: not excluded: {other:?}"),
    }
}
