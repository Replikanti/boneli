//! The rules of the by-hand build of an operator's case set (#16 part 6,
//! ADR-100 D11), whose entry `bench::build_cases` is ignored and in no
//! workflow: its inputs and outputs, which need no host and run in every
//! `cargo test`. `case::fixture_end_to_end` in the sandbox target runs
//! the same `support::case::build_cases_with` on a synthetic set in
//! `oci-acceptance`.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use boneli_app::{
    BuildCaseError, BuildOutcome, CaseRefusal, CasesError, FaultOrigin, GitCall, RepoUrl, RigCall,
    RigFailure, VerifierCall,
};
use boneli_domain::{CaseId, GateFailure};

use crate::support::bench::inputs::{DirFacts, OutDir, checkout_and_target, out_dir_problem};
use crate::support::case::{
    BuildLine, CASE_VAR, CASES_VAR, CaseInputError, Ended, LineOutcome, MAX_PATH_BYTES, Outside,
    RepoRule, RigEntry, Rule, RunDir, Step, WORK_VAR, build_cases_with, case_lines, case_set_dir,
    counts_line, next_report, open_inputs, path_var, repository_rule, scrub, write_report,
};
use crate::support::egress::EGRESS_VAR;
use crate::support::{SHIM_VAR, Scratch};

// ------------------------------------------------------------ helpers

fn getter(vars: Vec<(&'static str, OsString)>) -> impl Fn(&str) -> Option<OsString> {
    move |name: &str| {
        vars.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
    }
}

fn private_dir(base: &Scratch, name: &str, mode: u32) -> PathBuf {
    let dir = base.path(name);
    fs::create_dir(&dir).expect("mkdir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("chmod");
    dir
}

/// A case set with the cases `ids` (empty directories: listing reads no
/// case) and a work directory, both under the rules, and a checkout and a
/// target directory they lie outside of.
struct Dirs {
    base: Scratch,
    checkout: Scratch,
    target: Scratch,
    cases: PathBuf,
    work: PathBuf,
}

impl Dirs {
    fn new(tag: &str, ids: &[&str]) -> Dirs {
        let base = Scratch::private(tag);
        let cases = private_dir(&base, "cases", 0o700);
        for id in ids {
            fs::create_dir(cases.join(id)).expect("a case directory");
        }
        let work = private_dir(&base, "work", 0o700);
        Dirs {
            base,
            checkout: Scratch::private(&format!("{tag}-checkout")),
            target: Scratch::private(&format!("{tag}-target")),
            cases,
            work,
        }
    }

    fn vars(&self, extra: &[(&'static str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let mut vars = vec![
            (CASES_VAR, self.cases.clone().into_os_string()),
            (WORK_VAR, self.work.clone().into_os_string()),
        ];
        for (var, value) in extra {
            vars.retain(|(v, _)| v != var);
            vars.push((var, OsString::from(value)));
        }
        getter(vars)
    }

    fn open(&self, extra: &[(&'static str, &str)]) -> Result<Vec<CaseId>, CaseInputError> {
        let get = self.vars(extra);
        open_inputs(&get, &self.checkout.path(""), &self.target.path("")).map(|i| i.ids)
    }
}

fn rule_of(result: Result<Vec<CaseId>, CaseInputError>) -> CaseInputError {
    match result {
        Err(e) => e,
        Ok(ids) => panic!("accepted: {} cases", ids.len()),
    }
}

/// Every text a refusal shows must hold none of `values`.
fn shows_none(error: &CaseInputError, values: &[&str]) {
    let shown = format!("{error} {error:?}");
    for value in values {
        assert!(
            !shown.contains(value),
            "the refusal shows a value: {}",
            error.var
        );
    }
}

// ------------------------------------------------------------ the inputs

#[test]
fn case_inputs_name_the_variable_never_the_value() {
    let dirs = Dirs::new("case-inputs", &["case-0001"]);
    // Unset or empty, each variable before anything is read: the work
    // directory and the case set stay as they were.
    for var in [CASES_VAR, WORK_VAR] {
        for value in [None, Some("")] {
            let mut vars = vec![
                (CASES_VAR, dirs.cases.clone().into_os_string()),
                (WORK_VAR, dirs.work.clone().into_os_string()),
            ];
            vars.retain(|(v, _)| *v != var);
            if let Some(value) = value {
                vars.push((var, OsString::from(value)));
            }
            let get = getter(vars);
            let e = open_inputs(&get, &dirs.checkout.path(""), &dirs.target.path(""))
                .err()
                .expect("refused");
            assert_eq!((e.var, &e.rule), (var, &Rule::Unset), "{var} {value:?}");
            assert!(e.to_string().starts_with(var));
        }
    }
    assert!(!dirs.work.join("lock").exists(), "the lock was taken");
    // The case set is checked first, then the work directory.
    let get = getter(Vec::new());
    let e = open_inputs(&get, &dirs.checkout.path(""), &dirs.target.path(""))
        .err()
        .expect("refused");
    assert_eq!(e.var, CASES_VAR);
    // The length bound: 4,095 bytes pass the rule, 4,096 do not.
    let path = |n: usize| {
        let mut p = String::from("/");
        p.push_str(&"a".repeat(n - 1));
        OsString::from(p)
    };
    assert_eq!(MAX_PATH_BYTES, 4_095);
    for var in [CASES_VAR, WORK_VAR] {
        let get = getter(vec![(var, path(4_095))]);
        assert!(path_var(&get, var).is_ok(), "{var}: 4,095 bytes");
        let get = getter(vec![(var, path(4_096))]);
        let e = path_var(&get, var).expect_err("4,096 bytes");
        assert_eq!((e.var, e.rule.clone()), (var, Rule::TooLong));
        shows_none(&e, &["aaaaaaaa"]);
        let get = getter(vec![(var, OsString::from("relative/dir"))]);
        let e = path_var(&get, var).expect_err("relative");
        assert_eq!(e.rule, Rule::NotAbsolute);
        shows_none(&e, &["relative/dir"]);
    }
    // BONELI_BENCH_CASE: 64 bytes pass, 65, upper case and an unknown id
    // do not, the last before any case is read.
    let long = format!("c{}", "0".repeat(63));
    let longer = format!("c{}", "0".repeat(64));
    assert_eq!(long.len(), 64);
    let e = rule_of(dirs.open(&[(CASE_VAR, &long)]));
    assert_eq!((e.var, &e.rule), (CASE_VAR, &Rule::UnknownId));
    shows_none(&e, &[&long]);
    for bad in [longer.as_str(), "Case-0001", "case-0001 ", "-case"] {
        let e = rule_of(dirs.open(&[(CASE_VAR, bad)]));
        assert_eq!((e.var, &e.rule), (CASE_VAR, &Rule::NotCaseId), "{bad:?}");
        shows_none(&e, &[bad.trim()]);
    }
    let e = rule_of(dirs.open(&[(CASE_VAR, "case-0002")]));
    assert_eq!((e.var, &e.rule), (CASE_VAR, &Rule::UnknownId));
    shows_none(&e, &["case-0002"]);
    assert_eq!(
        dirs.open(&[(CASE_VAR, "case-0001")]).expect("one case"),
        vec![CaseId::parse("case-0001").expect("id")]
    );
    assert_eq!(
        dirs.open(&[(CASE_VAR, "")]).expect("every case"),
        vec![CaseId::parse("case-0001").expect("id")]
    );
    // A case set the adapter refuses: its key and rule, never the entry.
    fs::write(dirs.cases.join("Secret-Name"), b"").expect("a stray file");
    let e = rule_of(dirs.open(&[]));
    assert_eq!(e.var, CASES_VAR);
    assert!(matches!(&e.rule, Rule::CaseSet { key, .. } if key == "directory"));
    shows_none(&e, &["Secret-Name", "Secret"]);
    fs::remove_file(dirs.cases.join("Secret-Name")).expect("rm");
    // No refusal shows the directories' paths.
    let base = dirs.base.path("");
    let base = base.to_str().expect("UTF-8");
    for e in [
        rule_of(dirs.open(&[(CASE_VAR, "case-0002")])),
        rule_of(dirs.open(&[(WORK_VAR, "/nonexistent-work")])),
    ] {
        shows_none(&e, &[base, "nonexistent-work"]);
    }
}

#[test]
fn build_cases_with_refuses_before_any_root() {
    let dirs = Dirs::new("case-entry", &["case-0001"]);
    let (checkout, target) = (dirs.checkout.path(""), dirs.target.path(""));
    let binary = dirs.base.path("binary");
    fs::write(&binary, b"").expect("a stand-in binary");
    let binary = binary.to_str().expect("UTF-8").to_owned();
    let panic_of = |vars: Vec<(&'static str, OsString)>| -> String {
        let get = getter(vars);
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            build_cases_with(&get, &checkout, &target)
        }))
        .err()
        .expect("refused");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default()
    };
    // Each binary variable, then each directory, named; nothing made.
    let shim = (SHIM_VAR, OsString::from(&binary));
    let egress = (EGRESS_VAR, OsString::from(&binary));
    let cases = (CASES_VAR, dirs.cases.clone().into_os_string());
    let work = (WORK_VAR, dirs.work.clone().into_os_string());
    for (vars, named) in [
        (vec![egress.clone(), cases.clone(), work.clone()], SHIM_VAR),
        (vec![shim.clone(), cases.clone(), work.clone()], EGRESS_VAR),
        (vec![shim.clone(), egress.clone(), work.clone()], CASES_VAR),
        (vec![shim.clone(), egress.clone(), cases.clone()], WORK_VAR),
    ] {
        let message = panic_of(vars);
        assert!(message.starts_with(named), "{named}: {message}");
        assert!(
            !message.contains(&binary),
            "{named}: the message names a path"
        );
        assert_eq!(
            fs::read_dir(&dirs.work).expect("work").count(),
            0,
            "{named}: the work directory was written"
        );
    }
}

#[test]
fn case_dirs_outside_checkout_target_and_each_other() {
    let dirs = Dirs::new("case-dirs", &["case-0001"]);
    let base = &dirs.base;
    let rule = |extra: &[(&'static str, &str)]| {
        let e = rule_of(dirs.open(extra));
        (e.var, e.rule)
    };
    let s = |p: &Path| p.to_str().expect("UTF-8").to_owned();
    assert!(dirs.open(&[]).is_ok());
    for var in [CASES_VAR, WORK_VAR] {
        let good = if var == CASES_VAR {
            &dirs.cases
        } else {
            &dirs.work
        };
        // Relative.
        assert_eq!(rule(&[(var, "cases")]), (var, Rule::NotAbsolute));
        // A symlink to a good directory.
        let link = base.path(&format!("{var}-link"));
        symlink(good, &link).expect("symlink");
        assert_eq!(
            rule(&[(var, &s(&link))]),
            (var, Rule::Directory("is a symlink"))
        );
        // Mode 0750.
        let wide = private_dir(base, &format!("{var}-wide"), 0o750);
        if var == CASES_VAR {
            fs::create_dir(wide.join("case-0001")).expect("a case");
        }
        assert_eq!(
            rule(&[(var, &s(&wide))]),
            (var, Rule::Directory("is not of mode 0700"))
        );
        // Not a directory.
        let file = base.path(&format!("{var}-file"));
        fs::write(&file, b"").expect("file");
        assert_eq!(
            rule(&[(var, &s(&file))]),
            (var, Rule::Directory("is not a directory"))
        );
        // Inside the target directory.
        let in_target = dirs.target.path(&format!("{var}-in"));
        fs::create_dir(&in_target).expect("mkdir");
        fs::set_permissions(&in_target, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(
            rule(&[(var, &s(&in_target))]),
            (var, Rule::Directory("lies inside the target directory"))
        );
        // Inside the main working tree, and inside a linked worktree.
        let in_tree = dirs.checkout.path(&format!("{var}-in"));
        fs::create_dir(&in_tree).expect("mkdir");
        fs::set_permissions(&in_tree, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(
            rule(&[(var, &s(&in_tree))]),
            (
                var,
                Rule::Directory("lies inside a working tree of the repository")
            )
        );
    }
    // Another owner, by the facts both directories' rules read (no root
    // here to make one).
    let facts = DirFacts {
        symlink: false,
        directory: true,
        uid: 1,
        mode: 0o40700,
    };
    assert_eq!(out_dir_problem(facts, 2), Some("is owned by another user"));
    // A linked worktree of the checkout's repository.
    let linked = Scratch::private("case-dirs-linked");
    let main = private_dir(base, "main", 0o700);
    let admin = main.join(".git").join("worktrees").join("wt");
    fs::create_dir_all(&admin).expect("admin dir");
    fs::write(
        admin.join("gitdir"),
        format!("{}\n", linked.path(".git").display()),
    )
    .expect("gitdir");
    let in_linked = linked.path("cases");
    fs::create_dir(&in_linked).expect("mkdir");
    fs::set_permissions(&in_linked, fs::Permissions::from_mode(0o700)).expect("chmod");
    assert_eq!(
        case_set_dir(&in_linked, &main, &dirs.target.path("")),
        Err(Rule::Directory(
            "lies inside a working tree of the repository"
        ))
    );
    assert!(case_set_dir(&dirs.cases, &main, &dirs.target.path("")).is_ok());
    // One inside the other, both ways.
    let nested_work = dirs.cases.join(".work");
    fs::create_dir(&nested_work).expect("mkdir");
    fs::set_permissions(&nested_work, fs::Permissions::from_mode(0o700)).expect("chmod");
    assert_eq!(
        rule(&[(WORK_VAR, &s(&nested_work))]),
        (WORK_VAR, Rule::InsideTheOther)
    );
    let nested_cases = dirs.work.join("cases");
    fs::create_dir(&nested_cases).expect("mkdir");
    fs::set_permissions(&nested_cases, fs::Permissions::from_mode(0o700)).expect("chmod");
    assert_eq!(
        rule(&[(CASES_VAR, &s(&nested_cases))]),
        (WORK_VAR, Rule::InsideTheOther)
    );
    assert_eq!(
        rule(&[(CASES_VAR, &s(&dirs.work))]),
        (WORK_VAR, Rule::InsideTheOther)
    );
}

#[test]
fn case_repository_must_be_a_local_file_url() {
    let dirs = Dirs::new("case-repo", &["case-0001"]);
    let get = dirs.vars(&[]);
    let inputs =
        open_inputs(&get, &dirs.checkout.path(""), &dirs.target.path("")).expect("the inputs");
    let outside = Outside::of(&inputs, &dirs.checkout.path(""), &dirs.target.path(""));
    let git = |dir: &Path| {
        fs::create_dir_all(dir.join(".git")).expect("a .git");
    };
    let repo = dirs.base.path("repo");
    git(&repo);
    let bare = dirs.base.path("bare.git");
    fs::create_dir_all(bare.join("objects")).expect("objects");
    fs::write(bare.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
    let url = |text: String| RepoUrl::new(text);
    let check = |text: String| repository_rule(&url(text), &outside);
    assert!(check(format!("file://{}", repo.display())).is_ok());
    assert!(check(format!("file://{}", bare.display())).is_ok());
    // A repository of another user: the same one, read as if the user's
    // uid were one more than its owner's.
    let mut other = outside.clone();
    other.uid = outside.uid.map(|u| u + 1);
    assert_eq!(
        repository_rule(&url(format!("file://{}", repo.display())), &other),
        Err(RepoRule::OtherOwner)
    );
    for (text, expected) in [
        (
            String::from("https://git.example.org/acme/ledger.git"),
            RepoRule::NotFileUrl,
        ),
        (String::from("file://host/x"), RepoRule::NotFileUrl),
        (String::from("file:relative"), RepoRule::NotFileUrl),
        (format!("{}", repo.display()), RepoRule::NotFileUrl),
        (
            format!("file://{}", dirs.base.path("missing").display()),
            RepoRule::Missing,
        ),
        (
            format!("file://{}", dirs.base.path("").display()),
            RepoRule::NotGit,
        ),
    ] {
        assert_eq!(check(text.clone()), Err(expected), "{text}");
    }
    for (dir, expected) in [
        (dirs.target.path("repo"), RepoRule::InsideTarget),
        (dirs.checkout.path("repo"), RepoRule::InsideWorkingTree),
        (dirs.cases.join(".repo"), RepoRule::InsideCaseSet),
        (dirs.work.join("repo"), RepoRule::InsideWork),
    ] {
        git(&dir);
        assert_eq!(
            check(format!("file://{}", dir.display())),
            Err(expected),
            "{expected:?}"
        );
    }
    // Every rule has a fixed name of its own.
    let mut names: Vec<&str> = Vec::new();
    for rule in [
        RepoRule::NotFileUrl,
        RepoRule::Missing,
        RepoRule::NotGit,
        RepoRule::OtherOwner,
        RepoRule::InsideTarget,
        RepoRule::InsideWorkingTree,
        RepoRule::InsideCaseSet,
        RepoRule::InsideWork,
    ] {
        assert!(!names.contains(&rule.name()), "{rule:?}");
        names.push(rule.name());
    }
}

#[test]
fn work_directory_is_locked() {
    let dirs = Dirs::new("case-lock", &["case-0001"]);
    let get = dirs.vars(&[]);
    let (c, t) = (dirs.checkout.path(""), dirs.target.path(""));
    let first = open_inputs(&get, &c, &t).expect("the first build");
    let Err(e) = open_inputs(&get, &c, &t) else {
        panic!("the second build was not refused");
    };
    assert_eq!((e.var, e.rule), (WORK_VAR, Rule::Locked));
    // The first is unaffected: its lock and its case set still answer.
    assert_eq!(first.ids, vec![CaseId::parse("case-0001").expect("id")]);
    assert!(OutDir::open(first.work.path(), &c, &t).is_err());
    drop(first);
    assert!(open_inputs(&get, &c, &t).is_ok());
}

#[test]
fn run_directory_is_removed_on_panic() {
    let dirs = Dirs::new("case-panic", &["case-0001"]);
    let get = dirs.vars(&[]);
    let (c, t) = (dirs.checkout.path(""), dirs.target.path(""));
    let mut seen = None;
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inputs = open_inputs(&get, &c, &t).expect("inputs");
        let run = RunDir::new(inputs.work.path());
        fs::create_dir(run.path().join("git-1")).expect("a git root");
        fs::write(run.path().join("git-1").join("f"), b"x").expect("a file in it");
        seen = Some(run.path().to_path_buf());
        panic!("a build that panics after its first case");
    }));
    assert!(ran.is_err());
    let run = seen.expect("the run directory was made");
    assert!(!run.exists(), "the run directory is still there");
    // The lock went with the panic.
    let inputs = open_inputs(&get, &c, &t).expect("the lock is free again");
    // A run killed before its drop: the next run removes the directory of
    // a process that is gone (pid 4,194,305 is above Linux's largest pid)
    // and keeps a live one's (pid 1).
    let dead = inputs.work.path().join("run-4194305");
    let live = inputs.work.path().join("run-1");
    fs::create_dir_all(dead.join("git-1")).expect("a dead run");
    fs::create_dir_all(live.join("git-1")).expect("a live run");
    let mine = RunDir::new(inputs.work.path());
    assert!(!dead.exists(), "a dead run's directory stayed");
    assert!(live.exists(), "a live run's directory was removed");
    assert_eq!(
        mine.path(),
        inputs
            .work
            .path()
            .join(format!("run-{}", std::process::id()))
    );
}

// ------------------------------------------------------------ the lines

/// Every `Ended`, generated: each named by the one before it in an
/// exhaustive match, so a new variant does not compile until it is here.
fn every_end() -> Vec<Ended> {
    let mut all = Vec::new();
    let mut next = Some(Ended::Built);
    while let Some(end) = next {
        next = match end {
            Ended::Built => Some(Ended::AlreadyBuilt),
            Ended::AlreadyBuilt => Some(Ended::Stale),
            Ended::Stale => Some(Ended::Invalid),
            Ended::Invalid => Some(Ended::Raced),
            Ended::Raced => Some(Ended::Storage),
            Ended::Storage => Some(Ended::Refused("oracle.file")),
            Ended::Refused(_) => Some(Ended::Leak),
            Ended::Leak => Some(Ended::AlreadyPushed),
            Ended::AlreadyPushed => Some(Ended::FixedPushed),
            Ended::FixedPushed => Some(Ended::Git(GitCall::FetchSource)),
            Ended::Git(_) => Some(Ended::Rig(
                RigCall::Open,
                crate::support::case::Origin::Workload,
            )),
            Ended::Rig(..) => Some(Ended::Verifier(
                VerifierCall::Reproduction,
                boneli_app::Side::Author,
            )),
            Ended::Verifier(..) => Some(Ended::Repository(RepoRule::NotFileUrl)),
            Ended::Repository(_) => None,
        };
        all.push(end);
    }
    all
}

/// The errors of one case set: each that can name the case, with `id`
/// and `text` in every value it holds.
fn errors(id: &str, text: &str) -> Vec<Result<BuildOutcome, BuildCaseError>> {
    let case = CaseId::parse(id).expect("id");
    let branch = |side: &str| {
        boneli_app::BranchName::parse(&format!("boneli/case-{id}-{side}")).expect("branch")
    };
    vec![
        Err(BuildCaseError::Cases(CasesError::Stale(case.clone()))),
        Err(BuildCaseError::Cases(CasesError::UnknownId(case.clone()))),
        Err(BuildCaseError::Cases(CasesError::Invalid {
            case: id.to_owned(),
            key: text.to_owned(),
            detail: text.to_owned(),
        })),
        Err(BuildCaseError::Cases(CasesError::Storage {
            case: id.to_owned(),
            key: text.to_owned(),
            detail: text.to_owned(),
        })),
        Err(BuildCaseError::Cases(CasesError::AlreadyBuilt(
            case.clone(),
        ))),
        Err(BuildCaseError::AlreadyPushed {
            base: branch("base"),
        }),
        Err(BuildCaseError::FixedPushed {
            base: branch("base"),
            fixed: branch("fixed"),
        }),
        Err(BuildCaseError::Refused(CaseRefusal::Reproduction(
            GateFailure::ReproductionPassedOnBase,
        ))),
        // `Git`, `Rig` and `Verifier` carry their detail `Withheld`, which
        // no test outside the core can make; `Ended::of` reads only their
        // call, origin and side, which hold no text by type.
    ]
}

/// A rig of a case set: its id and `text` in every field that holds text.
fn rig(id: &str, text: &str, failed: bool) -> RigEntry {
    RigEntry {
        case: id.to_owned(),
        control: false,
        open_ms: 1_234,
        failed: failed.then(|| RigFailure {
            detail: format!("{id} {text}"),
            origin: FaultOrigin::Workload,
        }),
        egress: Some((
            vec![(format!("{text}.example:443"), 3)],
            vec![text.to_owned()],
        )),
        calls: vec![
            crate::support::case::Call {
                what: "reproduction",
                ms: 2_000,
                ok: true,
            },
            crate::support::case::Call {
                what: "fix gate",
                ms: 5_000,
                ok: true,
            },
            crate::support::case::Call {
                what: "fix gate",
                ms: 6_100,
                ok: false,
            },
        ],
        requests: Vec::new(),
        forge: 0,
        released: Some(!failed),
        close_ms: 99,
    }
}

/// Everything a build prints for a set of cases that ended as `results`.
fn printed(id: &str, text: &str) -> Vec<String> {
    let results = errors(id, text);
    let of = results.len();
    let mut lines: Vec<BuildLine> = Vec::new();
    let mut ends = Vec::new();
    for (i, result) in results.iter().enumerate() {
        let end = Ended::of(result);
        ends.push(end);
        let entries = [rig(id, text, false), rig(id, text, true)];
        lines.extend(case_lines(i + 1, of, &entries, end, 7_890));
    }
    let mut out: Vec<String> = lines.iter().map(ToString::to_string).collect();
    out.push(counts_line(&ends));
    out
}

/// Each error a test can make ends as its own `Ended`: the cases
/// adapter's four answers and the branch and refusal ends.
#[test]
fn errors_end_by_their_variant() {
    let ends: Vec<Ended> = errors("case-0001", "x").iter().map(Ended::of).collect();
    assert_eq!(
        ends,
        vec![
            Ended::Stale,
            Ended::Invalid,
            Ended::Invalid,
            Ended::Storage,
            Ended::Raced,
            Ended::AlreadyPushed,
            Ended::FixedPushed,
            Ended::Refused("oracle.file"),
        ]
    );
}

#[test]
fn build_lines_name_no_case() {
    let one = printed("case-0001", "upstream-acme-ledger");
    let two = printed("case-0002-b", "other-widgets");
    assert_eq!(one, two, "two case sets with equal ends print differently");
    for line in &one {
        for value in ["case-0001", "upstream", "acme", "ledger", "abab", "example"] {
            assert!(!line.contains(value), "a line names {value}: {line}");
        }
    }
    // Every step of a rig gets its line: open, reproduction, two gates,
    // close; a failed open says so.
    let lines = case_lines(2, 5, &[rig("case-0001", "x", true)], Ended::Built, 1);
    let steps: Vec<(Step, LineOutcome)> = lines.iter().map(|l| (l.step, l.outcome)).collect();
    assert_eq!(
        steps,
        vec![
            (Step::Prepare, LineOutcome::Failed),
            (Step::Reproduction, LineOutcome::Ok),
            (Step::FixGate(1), LineOutcome::Ok),
            (Step::FixGate(2), LineOutcome::Failed),
            (Step::Close, LineOutcome::Failed),
            (Step::Build, LineOutcome::Ended(Ended::Built)),
        ]
    );
    let closed = case_lines(1, 1, &[rig("case-0001", "x", false)], Ended::Built, 1);
    assert_eq!(closed[4].to_string(), "case 1 of 1: close: ok, 0.0 s");
    assert_eq!(lines[0].to_string(), "case 2 of 5: prepare: failed, 1.2 s");
    assert_eq!(
        lines[3].to_string(),
        "case 2 of 5: fix gate 2: failed, 6.1 s"
    );
    // Every end has a text of its own, and none of an operator's input.
    let texts: Vec<String> = every_end().iter().map(ToString::to_string).collect();
    for (i, text) in texts.iter().enumerate() {
        assert!(!texts[..i].contains(text), "two ends print {text}");
        assert!(!text.is_empty());
    }
    assert_eq!(
        counts_line(&[Ended::Built, Ended::AlreadyPushed, Ended::Built]),
        "cases 3: built: 2, already pushed (operator): 1"
    );
    // Only built and already built count as done.
    let done: Vec<Ended> = every_end().into_iter().filter(|e| e.done()).collect();
    assert_eq!(done, vec![Ended::Built, Ended::AlreadyBuilt]);
}

/// The private report: one above the highest `build-<n>.txt` (other
/// names ignored), a new file of mode 0600, never one that exists.
#[test]
fn report_is_numbered_new_and_private() {
    let dirs = Dirs::new("case-report", &["case-0001"]);
    let work = &dirs.work;
    assert_eq!(next_report(work), work.join("build-1.txt"));
    for name in [
        "build-2.txt",
        "build-7.txt",
        "build-x.txt",
        "build-9.log",
        "build-10",
    ] {
        fs::write(work.join(name), b"").expect("a name");
    }
    let next = next_report(work);
    assert_eq!(next, work.join("build-8.txt"));
    write_report(&next, &[String::from("case 1: case-0001")]);
    let meta = fs::metadata(&next).expect("the report");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read(&next).expect("read"), b"case 1: case-0001\n");
    let again = std::panic::catch_unwind(|| write_report(&next, &[String::from("x")]));
    assert!(again.is_err(), "an existing report was written over");
    assert_eq!(fs::read(&next).expect("read"), b"case 1: case-0001\n");
}

#[test]
fn root_errors_name_no_path() {
    let named = [
        (PathBuf::from("/srv/private/work"), WORK_VAR),
        (PathBuf::from("/srv/private/work/cases"), CASES_VAR),
        (PathBuf::from("/opt/shim"), SHIM_VAR),
    ];
    assert_eq!(
        scrub(
            "the sandbox: /srv/private/work/run-1/sandbox: no; /srv/private/work/cases/x and /opt/shim",
            &named
        ),
        "the sandbox: <BONELI_BENCH_WORK>/run-1/sandbox: no; <BONELI_BENCH_CASES>/x and \
         <BONELI_SHIM_BINARY>"
    );
    // A path of one byte (`/`) is never replaced.
    assert_eq!(scrub("a/b", &[(PathBuf::from("/"), WORK_VAR)]), "a/b");
    let _ = checkout_and_target;
}
