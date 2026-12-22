//! The rules of the by-hand build of an operator's case set (#16 part 6,
//! ADR-100 D11), whose entry `bench::build_cases` is ignored and in no
//! workflow: its inputs and outputs, which need no host and run in every
//! `cargo test`. `case::fixture_end_to_end` in the sandbox target runs
//! the same `support::case::build_cases_with` on a synthetic set in
//! `oci-acceptance`.

use std::cell::Cell;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use boneli_app::{
    BuildCaseError, BuildOutcome, Built, Case, CaseRefusal, CaseRig, CaseRigs, CaseView, Cases,
    CasesError, ControlAnswers, FaultOrigin, GitCall, PreviousTriage, RepoUrl, RigCall, RigFailure,
    SourceStamp, TriageRequest, VerifierCall,
};
use boneli_cases_toml::TomlCases;
use boneli_domain::{CaseId, CommitSha, GateFailure, Outcome, RunId, Ticket, TicketSource};
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_memory::{AgentRequest, MemoryGit, StepClock};

use crate::support::bench::inputs::{DirFacts, OutDir, checkout_and_target, out_dir_problem};
use crate::support::case::{
    BuildLine, CASE_VAR, CASES_VAR, CaseInputError, Ended, LineOutcome, MAX_PATH_BYTES,
    MAX_WALKED_DIRS, Outside, RepoRule, Request, RigEntry, Rule, RunDir, Step, WALK_ATTEMPTS,
    WORK_VAR, WalkStep, WritePaths, Wrote, build_cases_with, case_git_dirs, case_lines,
    case_set_dir, check_case, counts_line, directory_ids, end_lines, git_dirs, git_open_failure,
    leak, next_report, open_inputs, path_var, repository_rule, repository_rule_watched, request,
    scrub, work_names, write_report,
};
use crate::support::egress::EGRESS_VAR;
use crate::support::{SHIM_VAR, Scratch, fixture_git};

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
        fs::create_dir_all(dir).expect("mkdir");
        fixture_git(dir, &["init", "-q"]);
    };
    let repo = dirs.base.path("repo");
    git(&repo);
    let bare = dirs.base.path("bare.git");
    fs::create_dir(&bare).expect("mkdir");
    fixture_git(&bare, &["init", "-q", "--bare"]);
    // A `.git` git reads no repository from: its git directory cannot be
    // judged, so it is refused.
    let empty = dirs.base.path("empty");
    fs::create_dir_all(empty.join(".git")).expect("an empty .git");
    let url = |text: String| RepoUrl::new(text);
    let check = |text: String| repository_rule(&url(text), &outside);
    assert!(check(format!("file://{}", repo.display())).is_ok());
    assert!(check(format!("file://{}", bare.display())).is_ok());
    assert_eq!(
        check(format!("file://{}", empty.display())),
        Err(RepoRule::GitDirUnresolved)
    );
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
        RepoRule::ThisRepository,
        RepoRule::GitDirUnresolved,
        RepoRule::GitDirUnreadable,
        RepoRule::RefStoreNamed,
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
        wrote: crate::support::case::Wrote {
            test: text.as_bytes().to_vec(),
            analysis: format!("{id} {text}").into_bytes(),
        },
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
    // The closing lines: the counts and the report's name, equal for two
    // work directories, naming neither (B5 of QA run 1).
    let ends = [Ended::Built, Ended::AlreadyPushed, Ended::Built];
    let one = end_lines(&ends, Path::new("/srv/operator-one/work/build-3.txt"));
    let two = end_lines(&ends, Path::new("/home/someone/w/build-3.txt"));
    assert_eq!(one, two, "the closing lines name the work directory");
    assert_eq!(
        one,
        [
            "case build: cases 3: built: 2, already pushed (operator): 1",
            "case build: the private report is build-3.txt in the work directory",
        ]
    );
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

// ------------------------------------------------- review run 1 of part 6

/// The workspace's `docs/cases.md`.
fn cases_doc() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cases.md");
    fs::read_to_string(path).expect("docs/cases.md")
}

/// The first ```sh block of `doc` after the line `after` that holds
/// `holding`, its lines with a trailing ` \` taken off.
fn doc_block(doc: &str, after: &str, holding: &str) -> Vec<String> {
    let start = doc.find(after).unwrap_or_else(|| panic!("no {after:?}"));
    let mut rest = &doc[start..];
    loop {
        let open = rest.find("```sh\n").expect("a sh block");
        let body = &rest[open + 6..];
        let close = body.find("```").expect("a closed block");
        let block = &body[..close];
        if block.contains(holding) {
            return block
                .lines()
                .map(|l| l.trim().trim_end_matches('\\').trim_end().to_owned())
                .filter(|l| !l.is_empty())
                .collect();
        }
        rest = &body[close + 3..];
    }
}

/// The documented by-hand command's path variables, as an operator in
/// the workspace root types them, pass the build's path rule (finding 1
/// of review run 1: the shim and egress paths were relative, and cargo
/// runs the test in the package's directory).
#[test]
fn documented_command_takes_absolute_paths() {
    let doc = cases_doc();
    let lines = doc_block(&doc, "### The command", "bench::build_cases");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the workspace root");
    let mut vars: Vec<(&'static str, OsString)> = Vec::new();
    for var in [CASES_VAR, WORK_VAR, SHIM_VAR, EGRESS_VAR] {
        let prefix = format!("{var}=");
        let line = lines
            .iter()
            .map(|l| l.strip_prefix("env ").unwrap_or(l))
            .find(|l| l.starts_with(&prefix))
            .unwrap_or_else(|| panic!("{var} is not in the command"));
        let value = line[prefix.len()..].trim_matches('"');
        let value = if value.starts_with('<') {
            assert!(
                value.ends_with(", absolute>"),
                "{var}: a placeholder must say it is absolute"
            );
            String::from("/an/absolute/path")
        } else {
            value.replace("$PWD", workspace.to_str().expect("a UTF-8 workspace"))
        };
        assert!(!value.contains('$'), "{var}: an unexpanded variable");
        vars.push((var, OsString::from(value)));
    }
    let get = getter(vars);
    for var in [CASES_VAR, WORK_VAR, SHIM_VAR, EGRESS_VAR] {
        let path = path_var(&get, var).unwrap_or_else(|e| panic!("{e}"));
        if var == SHIM_VAR || var == EGRESS_VAR {
            assert!(path.starts_with(workspace.join("target")), "{var}");
        }
    }
}

/// A git command in `cwd` with nothing of the user's configuration.
fn plain_git(cwd: &Path) -> std::process::Command {
    let mut git = std::process::Command::new(crate::support::host_git());
    git.current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("LC_ALL", "C");
    git
}

/// A bare repository at `<base>/repo.git` with one commit and the
/// branches `boneli/case-c1-base` and `-fixed`.
fn repo_with_case_branches(base: &Path) -> PathBuf {
    fixture_git(base, &["init", "-q", "src"]);
    fixture_git(
        &base.join("src"),
        &["commit", "-q", "--allow-empty", "-m", "base"],
    );
    fixture_git(base, &["clone", "-q", "--bare", "src", "repo.git"]);
    let repo = base.join("repo.git");
    for branch in ["boneli/case-c1-base", "boneli/case-c1-fixed"] {
        fixture_git(&repo, &["branch", branch, "HEAD"]);
    }
    repo
}

fn case_branches(repo: &Path) -> String {
    fixture_git(
        repo,
        &["for-each-ref", "--format=%(refname)", "refs/heads/boneli"],
    )
}

/// Runs each line of `block` through `sh -c` in `cwd`, which is in no
/// repository, and gives each exit code.
fn run_lines(block: &[String], cwd: &Path) -> Vec<i32> {
    block
        .iter()
        .map(|line| {
            std::process::Command::new("/bin/sh")
                .args(["-c", line])
                .current_dir(cwd)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", cwd)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .expect("sh")
                .status
                .code()
                .unwrap_or(-1)
        })
        .collect()
}

/// The recovery commands of `docs/cases.md` delete both case branches
/// from a plain shell outside any repository, each a no-op when its
/// branch is gone (finding 2 of review run 1: `git push <url> --delete`
/// exits 128 outside a repository).
#[test]
fn recovery_commands_run_from_a_plain_shell() {
    let doc = cases_doc();
    let base = Scratch::private("recovery");
    let repo = repo_with_case_branches(&base.path(""));
    let elsewhere = base.path("elsewhere");
    fs::create_dir(&elsewhere).expect("a directory in no repository");
    let not_a_repo = plain_git(&elsewhere)
        .args(["rev-parse", "--git-dir"])
        .output()
        .expect("git");
    assert!(
        !not_a_repo.status.success(),
        "the shell's directory is in a repository"
    );
    // The file:// form.
    let local: Vec<String> = doc_block(&doc, "## Building a case", "update-ref -d")
        .iter()
        .map(|l| {
            l.replace("<repository path>", repo.to_str().expect("UTF-8"))
                .replace("<id>", "c1")
        })
        .collect();
    assert_eq!(local.len(), 2, "one command per branch");
    assert!(case_branches(&repo).lines().count() == 2);
    assert_eq!(run_lines(&local, &elsewhere), [0, 0]);
    assert_eq!(case_branches(&repo), "", "the branches are gone");
    assert_eq!(
        run_lines(&local, &elsewhere),
        [0, 0],
        "a missing branch is a no-op"
    );
    assert_eq!(
        fixture_git(
            &repo,
            &["for-each-ref", "--format=%(refname)", "refs/heads"]
        )
        .trim(),
        "refs/heads/master",
        "only the case branches went"
    );
    // The form for a forge, through a scratch repository; a file:// URL
    // stands in for the forge.
    let repo = {
        fs::remove_dir_all(&repo).expect("remove");
        fs::remove_dir_all(base.path("src")).expect("remove");
        repo_with_case_branches(&base.path(""))
    };
    let url = format!("file://{}", repo.display());
    let scratch = base.path("scratch");
    let remote: Vec<String> = doc_block(&doc, "## Building a case", "push <case repository>")
        .iter()
        .map(|l| {
            l.replace("<scratch>", scratch.to_str().expect("UTF-8"))
                .replace("<case repository>", &url)
                .replace("<id>", "c1")
        })
        .collect();
    assert_eq!(remote.len(), 3, "init and one push per branch");
    assert_eq!(run_lines(&remote, &elsewhere), [0, 0, 0]);
    assert_eq!(case_branches(&repo), "", "the branches are gone");
    // What the text says of a push outside a repository.
    let plain_push = plain_git(&elsewhere)
        .args(["push", &url, "--delete", "boneli/case-c1-base"])
        .output()
        .expect("git");
    assert_eq!(plain_push.status.code(), Some(128));
}

/// A case repository is refused when the case path, a directory above it,
/// or the git or common directory git resolves at it is one of the git
/// directories `git rev-parse` gives from this checkout or beneath one,
/// compared by device and inode. Checkouts: a plain clone, a linked
/// worktree, a worktree of a bare clone, a separate git directory,
/// `GIT_DIR`. Case paths: the git directory itself, a repository inside
/// it, a link to it, and four that only git's own resolution tells: a
/// `.git` gitfile and a `.git` link to it, a directory whose `commondir`
/// names it, and a linked worktree moved with `mv` (finding 3 of review
/// run 1, finding 1 of review run 2).
#[test]
fn case_repository_is_never_this_repositorys_git_directory() {
    let dirs = Dirs::new("this-repo", &["case-0001"]);
    let get = dirs.vars(&[]);
    let inputs =
        open_inputs(&get, &dirs.checkout.path(""), &dirs.target.path("")).expect("the inputs");
    let target = dirs.target.path("");
    let layouts = Scratch::private("this-repo-layouts");
    let root = layouts.path("");
    let git = |cwd: &Path, args: &[&str]| {
        fixture_git(cwd, args);
    };
    git(&root, &["init", "-q", "plain"]);
    git(
        &root.join("plain"),
        &["commit", "-q", "--allow-empty", "-m", "base"],
    );
    git(&root.join("plain"), &["worktree", "add", "-q", "../linked"]);
    git(&root, &["clone", "-q", "--bare", "plain", "bare.git"]);
    git(&root.join("bare.git"), &["worktree", "add", "-q", "../bw"]);
    git(&root, &["init", "-q", "--bare", "bare.git/inner.git"]);
    git(
        &root,
        &["init", "-q", "--separate-git-dir", "sep.git", "sep"],
    );
    git(&root, &["init", "-q", "--bare", "env.git"]);
    git(&root, &["init", "-q", "--bare", "other.git"]);
    fs::create_dir(root.join("plainwd")).expect("a directory without .git");
    symlink(root.join("bare.git"), root.join("alias.git")).expect("a link");
    // The forms only git's resolution at the case path tells.
    let plain_git = root.join("plain/.git");
    fs::create_dir(root.join("pointer")).expect("mkdir");
    fs::write(
        root.join("pointer/.git"),
        format!("gitdir: {}\n", plain_git.display()),
    )
    .expect("a gitfile");
    fs::create_dir(root.join("linkwd")).expect("mkdir");
    symlink(&plain_git, root.join("linkwd/.git")).expect("a .git link");
    fs::create_dir_all(root.join("cd.git/objects")).expect("mkdir");
    fs::write(root.join("cd.git/HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
    fs::write(
        root.join("cd.git/commondir"),
        format!("{}\n", plain_git.display()),
    )
    .expect("commondir");
    git(&root.join("plain"), &["worktree", "add", "-q", "../wt"]);
    fs::rename(root.join("wt"), root.join("moved")).expect("mv");
    let url = |dir: &str| RepoUrl::new(format!("file://{}", root.join(dir).display()));
    let env_git = root.join("env.git");
    for (checkout, case, env) in [
        ("plain", "plain/.git", None),
        ("linked", "plain/.git", None),
        ("bw", "bare.git", None),
        ("bw", "bare.git/inner.git", None),
        ("bw", "alias.git", None),
        ("plain", "pointer", None),
        ("plain", "linkwd", None),
        ("plain", "cd.git", None),
        ("plain", "moved", None),
        ("sep", "sep.git", None),
        ("plainwd", "env.git", Some(env_git.as_os_str())),
    ] {
        let mut outside = Outside::of(&inputs, &root.join(checkout), &target);
        if let Some(value) = env {
            outside.git_dirs =
                git_dirs(&root.join(checkout), &[("GIT_DIR", value)]).expect("GIT_DIR's");
        }
        assert_eq!(
            repository_rule(&url(case), &outside),
            Err(RepoRule::ThisRepository),
            "{checkout} with {case}"
        );
        assert!(
            repository_rule(&url("other.git"), &outside).is_ok(),
            "{checkout}: another repository passes"
        );
    }
    // A checkout git finds no repository from has no git directory; one
    // with a `.git` git cannot read refuses the build.
    assert_eq!(git_dirs(&root.join("plainwd"), &[]), Ok(Vec::new()));
    fs::write(root.join("plainwd/.git"), b"not a gitdir line\n").expect(".git");
    assert!(git_dirs(&root.join("plainwd"), &[]).is_err());
    let missing = root.join("missing.git");
    assert!(git_dirs(&root.join("bw"), &[("GIT_DIR", missing.as_os_str())]).is_err());
}

/// A fixture of "this repository" for the write-path rule (#407,
/// ADR-113): a plain clone `this` with one commit, its refs packed once
/// so it has a `packed-refs`, and a clone `src` of it to push from. The
/// rule's other inputs come from `dirs`.
struct ThisRepo {
    _dirs: Dirs,
    _layouts: Scratch,
    root: PathBuf,
    outside: Outside,
}

impl ThisRepo {
    fn new(tag: &str) -> ThisRepo {
        let dirs = Dirs::new(tag, &["case-0001"]);
        let inputs = {
            let get = dirs.vars(&[]);
            open_inputs(&get, &dirs.checkout.path(""), &dirs.target.path("")).expect("the inputs")
        };
        let layouts = Scratch::private(&format!("{tag}-layouts"));
        let root = layouts.path("");
        fixture_git(&root, &["init", "-q", "this"]);
        fixture_git(
            &root.join("this"),
            &["commit", "-q", "--allow-empty", "-m", "base"],
        );
        fixture_git(&root.join("this"), &["pack-refs", "--all"]);
        assert!(root.join("this/.git/packed-refs").is_file(), "packed-refs");
        fixture_git(&root, &["clone", "-q", "this", "src"]);
        fixture_git(
            &root.join("src"),
            &["commit", "-q", "--allow-empty", "-m", "case"],
        );
        let outside = Outside::of(&inputs, &root.join("this"), &dirs.target.path(""));
        ThisRepo {
            _dirs: dirs,
            _layouts: layouts,
            root,
            outside,
        }
    }

    /// `this`'s git directory, joined with `rel`.
    fn git(&self, rel: &str) -> PathBuf {
        self.root.join("this/.git").join(rel)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// The rule on the case path `rel`, after checking that git itself
    /// resolves a git directory there, so the layout is one a push takes
    /// and a refusal is the new rule's, not `GitDirUnresolved`.
    fn rule(&self, rel: &str) -> Result<PathBuf, RepoRule> {
        self.watched(rel, &mut |_, _| {})
    }

    /// [`ThisRepo::rule`], with `at` told each step of the case-side walk
    /// just before its system call (#417).
    fn watched(&self, rel: &str, at: &mut dyn FnMut(WalkStep, &Path)) -> Result<PathBuf, RepoRule> {
        let dir = self.path(rel);
        assert!(case_git_dirs(&dir).is_some(), "git resolves {rel}");
        repository_rule_watched(
            &RepoUrl::new(format!("file://{}", dir.display())),
            &self.outside,
            at,
        )
    }

    /// A bare repository at `rel` made by `git init --bare`.
    fn bare(&self, rel: &str) -> PathBuf {
        fixture_git(&self.root, &["init", "-q", "--bare", rel]);
        self.path(rel)
    }

    /// Pushes `src`'s HEAD to the branch `branch` of the case path `rel`.
    fn push(&self, rel: &str, branch: &str) {
        let target = self.path(rel);
        fixture_git(
            &self.path("src"),
            &[
                "push",
                "-q",
                &target.display().to_string(),
                &format!("HEAD:refs/heads/{branch}"),
            ],
        );
    }

    /// `this`'s refs as git lists them.
    fn refs(&self) -> String {
        fixture_git(
            &self.path("this"),
            &["for-each-ref", "--format=%(refname) %(objectname)"],
        )
    }

    /// Path, type and size of everything beneath `this`'s git directory,
    /// sorted; no times, which a read changes.
    fn listing(&self) -> Vec<(PathBuf, String, u64)> {
        let mut out = Vec::new();
        let mut stack = vec![self.git("")];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("list").flatten() {
                let meta = entry.path().symlink_metadata().expect("lstat");
                let kind = if meta.is_dir() {
                    stack.push(entry.path());
                    "dir"
                } else if meta.is_symlink() {
                    "link"
                } else {
                    "file"
                };
                let size = if meta.is_dir() { 0 } else { meta.len() };
                out.push((entry.path(), kind.to_owned(), size));
            }
        }
        out.sort();
        out
    }
}

/// The premise of the write-path rule (#407, ADR-113 D1): git's
/// `contrib/workdir/git-new-workdir` layout, built by hand as the script
/// builds it (`.git` a real directory with its own `HEAD`, links for
/// `refs`, `objects`, `logs/refs`, `packed-refs`, `info`, `hooks` and
/// `config`), really writes a push into this repository: the branch and
/// its reflog line appear there. If git ever stops doing so, this test
/// fails and the rule's reason with it.
#[test]
fn new_workdir_layout_really_writes_into_this_repository() {
    let this = ThisRepo::new("newwd-premise");
    new_workdir(&this, "nw");
    this.push("nw", "boneli/case-c1-base");
    assert!(
        this.refs().contains("refs/heads/boneli/case-c1-base"),
        "the push wrote the branch into this repository"
    );
    assert!(
        this.git("logs/refs/heads/boneli/case-c1-base").is_file(),
        "and its reflog"
    );
}

/// Builds git-new-workdir's layout of `this` at `rel`.
fn new_workdir(this: &ThisRepo, rel: &str) {
    let git = this.path(rel).join(".git");
    fs::create_dir_all(git.join("logs")).expect("mkdir");
    for name in [
        "refs",
        "objects",
        "logs/refs",
        "packed-refs",
        "info",
        "hooks",
        "config",
    ] {
        symlink(this.git(name), git.join(name)).expect("a link");
    }
    fs::copy(this.git("HEAD"), git.join("HEAD")).expect("HEAD");
}

/// A case repository whose git directories share a directory with this
/// repository's is refused (#407, ADR-113 D1): the whole
/// git-new-workdir layout, each of the three linked alone, a link one
/// level down (`refs/heads`, `objects/pack`, a fan-out directory), a
/// chain of links and a reflog file linked into this repository. Each
/// passed the rule before #407. A repository with its own store, and a
/// `git clone --shared` of another repository, pass.
#[test]
fn case_repository_sharing_refs_or_objects_is_refused() {
    let this = ThisRepo::new("write-paths");
    new_workdir(&this, "nw");
    // `refs` alone: a push writes the branch into this repository.
    let refs_only = this.bare("refs-only.git");
    fs::remove_dir_all(refs_only.join("refs")).expect("rm refs");
    symlink(this.git("refs"), refs_only.join("refs")).expect("link");
    // `objects` alone: a push writes the private case tree there.
    let objects_only = this.bare("objects-only.git");
    fs::remove_dir_all(objects_only.join("objects")).expect("rm objects");
    symlink(this.git("objects"), objects_only.join("objects")).expect("link");
    // `logs/refs` alone in a non-bare repository, whose reflog is on.
    fixture_git(&this.root, &["init", "-q", "logs-only"]);
    let logs = this.path("logs-only/.git/logs");
    let _ = fs::remove_dir_all(&logs);
    fs::create_dir(&logs).expect("mkdir logs");
    symlink(this.git("logs/refs"), logs.join("refs")).expect("link");
    // One level down.
    let heads = this.bare("heads.git");
    fs::remove_dir_all(heads.join("refs/heads")).expect("rm heads");
    symlink(this.git("refs/heads"), heads.join("refs/heads")).expect("link");
    let pack = this.bare("pack.git");
    fs::remove_dir_all(pack.join("objects/pack")).expect("rm pack");
    symlink(this.git("objects/pack"), pack.join("objects/pack")).expect("link");
    let fan_out = fs::read_dir(this.git("objects"))
        .expect("list objects")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.len() == 2 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("a loose object's fan-out directory");
    let fan = this.bare("fan.git");
    symlink(
        this.git(&format!("objects/{fan_out}")),
        fan.join("objects").join(&fan_out),
    )
    .expect("link");
    // A chain: `refs` leads elsewhere, whose `heads` leads here.
    let elsewhere = this.path("elsewhere/r");
    fs::create_dir_all(elsewhere.join("tags")).expect("mkdir");
    symlink(this.git("refs/heads"), elsewhere.join("heads")).expect("link");
    let chain = this.bare("chain.git");
    fs::remove_dir_all(chain.join("refs")).expect("rm refs");
    symlink(&elsewhere, chain.join("refs")).expect("link");
    // A reflog file linked into this repository's: git appends through
    // the link (measured, ADR-113 D3).
    fixture_git(&this.root, &["init", "-q", "logfile"]);
    let heads_log = this.path("logfile/.git/logs/refs/heads");
    fs::create_dir_all(&heads_log).expect("mkdir");
    fs::write(this.git("logs/refs/heads/kept"), b"").expect("a reflog");
    symlink(this.git("logs/refs/heads/kept"), heads_log.join("main")).expect("link");
    // A reftable store moved into this repository's git directory, beside
    // the names a push writes into there, and linked back (review run 1
    // of PR #411, finding 2).
    fixture_git(
        &this.root,
        &["init", "-q", "--bare", "--ref-format=reftable", "table.git"],
    );
    fs::rename(this.path("table.git/reftable"), this.git("moved-table")).expect("mv");
    symlink(this.git("moved-table"), this.path("table.git/reftable")).expect("link");
    // `refs` linked to a folder of this repository's `info/`, which no
    // push of this repository writes.
    let info = this.bare("info.git");
    fs::create_dir_all(this.git("info/case-refs/heads")).expect("mkdir");
    fs::remove_dir_all(info.join("refs")).expect("rm refs");
    symlink(this.git("info/case-refs"), info.join("refs")).expect("link");
    // `info` alone linked to this repository's: `git gc` in the case,
    // which a push may start (`receive.autogc`), writes the branch and its
    // commit into this repository's `info/refs` (review run 2 of PR #411,
    // finding 1; the premise is checked below).
    let server_info = this.bare("server-info.git");
    fs::remove_dir_all(server_info.join("info")).expect("rm info");
    symlink(this.git("info"), server_info.join("info")).expect("link");
    for case in [
        "server-info.git",
        "table.git",
        "info.git",
        "nw",
        "refs-only.git",
        "objects-only.git",
        "logs-only",
        "heads.git",
        "pack.git",
        "fan.git",
        "chain.git",
        "logfile",
    ] {
        assert_eq!(this.rule(case), Err(RepoRule::ThisRepository), "{case}");
    }
    // Repositories with stores of their own pass: a plain clone of
    // another repository and a `--shared` clone of it, whose alternates
    // name the other's objects, not this repository's.
    fixture_git(&this.root, &["init", "-q", "--bare", "other.git"]);
    fixture_git(
        &this.root,
        &["clone", "-q", "--shared", "other.git", "shared"],
    );
    fixture_git(&this.root, &["clone", "-q", "src", "plain"]);
    for case in ["other.git", "shared", "plain"] {
        assert!(this.rule(case).is_ok(), "{case}");
    }
    this.push("server-info.git", "boneli/case-c1-base");
    fixture_git(&server_info, &["gc", "-q"]);
    let written = fs::read_to_string(this.git("info/refs")).expect("info/refs");
    assert!(
        written.contains("refs/heads/boneli/case-c1-base"),
        "gc in the case wrote its branch into this repository's info/refs"
    );
}

/// `info/alternates` naming this repository's objects is no write path
/// and passes; a `packed-refs` link is one and is refused (#407,
/// ADR-113 D2 and D3). Both premises are measured here on git itself: a
/// push through alternates changes nothing in this repository's git
/// directory, and `git pack-refs --all` in a case whose `packed-refs` is
/// a link writes the case's branches into this repository's.
#[test]
fn case_repository_alternates_pass_and_packed_refs_do_not() {
    let this = ThisRepo::new("alternates");
    let alt = this.bare("alt.git");
    fs::write(
        alt.join("objects/info/alternates"),
        format!("{}\n", this.git("objects").display()),
    )
    .expect("alternates");
    assert!(this.rule("alt.git").is_ok(), "alternates alone pass");
    let (listing, refs) = (this.listing(), this.refs());
    this.push("alt.git", "boneli/case-c1-base");
    assert_eq!(this.listing(), listing, "a push through alternates");
    assert_eq!(this.refs(), refs, "a push through alternates");
    // The same layout with `packed-refs` linked to this repository's.
    let packed = this.bare("packed.git");
    fs::write(
        packed.join("objects/info/alternates"),
        format!("{}\n", this.git("objects").display()),
    )
    .expect("alternates");
    symlink(this.git("packed-refs"), packed.join("packed-refs")).expect("link");
    assert_eq!(this.rule("packed.git"), Err(RepoRule::ThisRepository));
    let before = fs::read(this.git("packed-refs")).expect("read");
    this.push("packed.git", "boneli/case-c1-base");
    assert_eq!(
        fs::read(this.git("packed-refs")).expect("read"),
        before,
        "a create push alone writes a loose ref in the case"
    );
    fixture_git(&packed, &["pack-refs", "--all"]);
    assert!(
        this.refs().contains("refs/heads/boneli/case-c1-base"),
        "pack-refs wrote the case's branch through the link"
    );
}

/// What the rule cannot read is refused, never skipped (#407, ADR-113
/// D4): a dangling link and a link loop beneath `refs`, a dangling
/// `packed-refs` and a dangling `logs`, and a directory it may not list.
/// A missing `refs` or `objects` is git's own refusal first. A link back
/// into the case's own tree is read once and passes.
#[test]
fn case_repository_unreadable_write_paths_are_refused() {
    let this = ThisRepo::new("unreadable");
    let dangling = this.bare("dangling.git");
    symlink(this.path("nowhere"), dangling.join("refs/heads/x")).expect("link");
    let looped = this.bare("loop.git");
    symlink("x", looped.join("refs/heads/x")).expect("link");
    let packed = this.bare("packed.git");
    symlink(this.path("nowhere"), packed.join("packed-refs")).expect("link");
    let logs = this.bare("logs.git");
    symlink(this.path("nowhere"), logs.join("logs")).expect("link");
    for case in ["dangling.git", "loop.git", "packed.git", "logs.git"] {
        assert_eq!(this.rule(case), Err(RepoRule::GitDirUnreadable), "{case}");
    }
    let closed = this.bare("closed.git");
    let heads = closed.join("refs/heads");
    fs::set_permissions(&heads, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    if fs::read_dir(&heads).is_err() {
        let rule = this.rule("closed.git");
        fs::set_permissions(&heads, fs::Permissions::from_mode(0o755)).expect("chmod back");
        assert_eq!(rule, Err(RepoRule::GitDirUnreadable), "a closed directory");
    } else {
        // Root reads it all the same: the row says nothing there.
        fs::set_permissions(&heads, fs::Permissions::from_mode(0o755)).expect("chmod back");
        println!("skipped: the closed directory is readable to this user");
    }
    for (name, gone) in [("no-refs", "refs"), ("no-objects", "objects")] {
        fixture_git(&this.root, &["init", "-q", name]);
        fs::remove_dir_all(this.path(name).join(".git").join(gone)).expect("rm");
        let url = RepoUrl::new(format!("file://{}", this.path(name).display()));
        assert_eq!(
            repository_rule(&url, &this.outside),
            Err(RepoRule::GitDirUnresolved),
            "{name}"
        );
    }
    let back = this.bare("back.git");
    symlink("../refs", back.join("refs/a")).expect("link");
    assert!(this.rule("back.git").is_ok(), "a loop into its own tree");
}

/// Removes `path`: a folder with nothing in it, a file or a link.
fn remove(path: &Path) {
    if path.symlink_metadata().expect("lstat").is_dir() {
        fs::remove_dir(path).expect("rmdir");
    } else {
        fs::remove_file(path).expect("rm");
    }
}

/// An entry of the case's git directory that vanishes while the rule
/// reads it refuses no case (#417, ADR-117 D1): the case is walked again
/// from its roots, and passes. One row per step of the walk, each on a
/// case of its own; the hook removes the entry just before that step's
/// system call, once, as the case's own gc does after a push.
#[test]
fn case_repository_entry_vanishing_during_the_walk_refuses_no_case() {
    let this = ThisRepo::new("vanish");
    let case = |n: usize| {
        let dir = this.bare(&format!("v{n}.git"));
        dir.canonicalize().expect("resolve")
    };
    let empty = |n: usize| {
        let gone = case(n).join("refs/heads/gone");
        fs::create_dir(&gone).expect("mkdir");
        (gone.clone(), vec![gone])
    };
    let link = |n: usize| {
        let gone = case(n).join("refs/heads/gone");
        symlink("../tags", &gone).expect("link");
        (gone.clone(), vec![gone])
    };
    // A reflog linked to a file of the case's own: the step reads the file.
    let reflog = |n: usize| {
        let dir = case(n);
        fs::create_dir_all(dir.join("logs/refs/heads")).expect("mkdir");
        let own = dir.join("logs/own");
        fs::write(&own, b"").expect("a reflog");
        let log = dir.join("logs/refs/heads/main");
        symlink(&own, &log).expect("link");
        (own.clone(), vec![log, own])
    };
    let packed = |n: usize| {
        let file = case(n).join("packed-refs");
        fs::write(&file, b"# pack-refs with: peeled fully-peeled sorted\n").expect("packed-refs");
        (file.clone(), vec![file])
    };
    let rows = [
        ("a folder, listed", WalkStep::List, empty(0)),
        ("a folder, stat", WalkStep::Entry, empty(1)),
        ("a link, stat", WalkStep::Entry, link(2)),
        ("a link, resolved", WalkStep::Target, link(3)),
        ("a linked file", WalkStep::Linked, reflog(4)),
        ("packed-refs", WalkStep::PackedRefs, packed(5)),
    ];
    for (n, (what, step, (path, gone))) in rows.into_iter().enumerate() {
        let (mut fired, mut pauses, mut again) = (0, 0, 0);
        let rule = this.watched(&format!("v{n}.git"), &mut |at, read| {
            if at == step && read == path {
                gone.iter().for_each(|p| remove(p));
                fired += 1;
            } else if at == WalkStep::Pause {
                pauses += 1;
            } else if at == WalkStep::Root && pauses > 0 {
                again += 1;
            }
        });
        assert_eq!(fired, 1, "{what}: the entry vanished at its step");
        assert!(rule.is_ok(), "{what}: {rule:?}");
        assert_eq!(pauses, 1, "{what}: one more walk");
        // A bare case's git directory is its common directory too: two roots.
        assert_eq!(again, 2, "{what}: walked again from the roots");
    }
}

/// A linked worktree of a repository of the case's own at `rel`, whose
/// git directory is not its common directory; gives the git directory.
fn linked_worktree(this: &ThisRepo, rel: &str) -> PathBuf {
    let main = format!("{rel}-main");
    fixture_git(&this.root, &["init", "-q", &main]);
    let main = this.path(&main);
    fixture_git(&main, &["commit", "-q", "--allow-empty", "-m", "own"]);
    let tree = this.path(rel).display().to_string();
    fixture_git(&main, &["worktree", "add", "-q", "--detach", &tree]);
    let dirs = case_git_dirs(&this.path(rel)).expect("git directories");
    assert_ne!(dirs[0], dirs[1], "a git directory of its own");
    dirs[0].clone()
}

/// A folder renamed between its listing and its read is judged under its
/// new name (#417, ADR-117 D1): `refs/heads/a` holds a link to this
/// repository's `refs/heads` and becomes `refs/heads/b` as the walk
/// reads it. Taking `a` as gone would accept the case with the link
/// unread.
#[test]
fn case_repository_renamed_while_walked_is_still_judged() {
    let this = ThisRepo::new("renamed");
    let heads = this.bare("case.git").canonicalize().expect("resolve");
    let (a, b) = (heads.join("refs/heads/a"), heads.join("refs/heads/b"));
    fs::create_dir(&a).expect("mkdir");
    symlink(this.git("refs/heads"), a.join("shared")).expect("link");
    let mut renamed = 0;
    let rule = this.watched("case.git", &mut |at, read| {
        if at == WalkStep::Entry && read == a {
            fs::rename(&a, &b).expect("mv");
            renamed += 1;
        }
    });
    assert_eq!(renamed, 1, "renamed at its step");
    assert_eq!(rule, Err(RepoRule::ThisRepository));
}

/// A case reflog linked to a file this repository does not have yet is
/// refused, after every walk found the link dangling (#417, ADR-117 D2),
/// and never taken as gone. The premise is measured: a push to the case
/// creates that file in this repository's git directory.
#[test]
fn case_repository_dangling_link_into_this_repository_is_refused() {
    let this = ThisRepo::new("dangling-in");
    let case = this.bare("case.git");
    fixture_git(&case, &["config", "core.logAllRefUpdates", "always"]);
    let leaked = this.git("logs/refs/heads/leaked");
    assert!(!leaked.exists(), "not there yet");
    let logs = case.join("logs/refs/heads/boneli");
    fs::create_dir_all(&logs).expect("mkdir");
    symlink(&leaked, logs.join("case-c1-base")).expect("link");
    assert_eq!(this.rule("case.git"), Err(RepoRule::GitDirUnreadable));
    assert!(!leaked.exists(), "the rule wrote nothing");
    this.push("case.git", "boneli/case-c1-base");
    assert!(
        leaked.is_file(),
        "the push created the reflog in this repository through the link"
    );
}

/// Moves `name` of this repository's git directory to `store`, outside of
/// it, and links it back.
fn move_out(this: &ThisRepo, name: &str, store: &Path) {
    fs::create_dir_all(store).expect("mkdir");
    fs::rename(this.git(name), store.join(name)).expect("mv");
    symlink(store.join(name), this.git(name)).expect("link");
}

/// A dangling link of the case into a store outside this repository's git
/// directory that its `refs` or `logs` is a link to, whose folder another
/// session makes while the rule waits to walk again, is refused as this
/// repository's (#417, ADR-117 D1; review run 1 of PR #426, finding 1).
/// The premise is measured: the push then writes into this repository.
/// Either half of the rule is enough here, reading this repository again
/// or judging a folder by its ancestors; the next two tests pin each.
#[test]
fn case_repository_link_into_a_folder_made_here_between_walks_is_refused() {
    for (name, folder) in [("refs", "refs/heads"), ("logs", "logs/refs/heads")] {
        let this = ThisRepo::new(&format!("made-{name}"));
        let store = this.path("store");
        move_out(&this, name, &store);
        let case = this.bare("case.git");
        fixture_git(&case, &["config", "core.logAllRefUpdates", "always"]);
        // The branch made here is read through the case's `refs` link.
        fs::write(
            case.join("objects/info/alternates"),
            format!("{}\n", this.git("objects").display()),
        )
        .expect("alternates");
        let feature = store.join(folder).join("feature");
        fs::create_dir_all(case.join(folder)).expect("mkdir");
        symlink(&feature, case.join(folder).join("boneli")).expect("link");
        assert!(!feature.exists(), "{name}: dangling at the first walk");
        let mut pauses = 0;
        let rule = this.watched("case.git", &mut |at, _| {
            if at == WalkStep::Pause {
                pauses += 1;
                if pauses == 1 {
                    fixture_git(&this.path("this"), &["branch", "feature/x"]);
                    assert!(feature.is_dir(), "{name}: the branch made the folder");
                }
            }
        });
        assert_eq!(rule, Err(RepoRule::ThisRepository), "{name}");
        assert_eq!(pauses, 1, "{name}: judged by the second walk");
        this.push("case.git", "boneli/case-c1-base");
        assert!(
            this.git(folder).join("feature/case-c1-base").is_file(),
            "{name}: the push wrote into this repository"
        );
    }
}

/// A folder made in this repository's outside store after the rule read
/// this repository, before the one walk of the case, is refused by its
/// ancestors: its own identity was not there to read (#417, ADR-117 D1).
/// Reading this repository again per walk does not help here.
#[test]
fn case_repository_link_into_a_folder_made_here_during_the_walk_is_refused() {
    let this = ThisRepo::new("made-during");
    let store = this.path("store");
    move_out(&this, "refs", &store);
    let case = this.bare("case.git");
    let feature = store.join("refs/heads/feature");
    symlink(&feature, case.join("refs/heads/boneli")).expect("link");
    let (mut made, mut pauses) = (0, 0);
    let rule = this.watched("case.git", &mut |at, _| {
        if at == WalkStep::Root && made == 0 {
            fs::create_dir(&feature).expect("mkdir");
            made += 1;
        } else if at == WalkStep::Pause {
            pauses += 1;
        }
    });
    assert_eq!(rule, Err(RepoRule::ThisRepository));
    assert_eq!((made, pauses), (1, 0), "judged by the first walk");
}

/// This repository is read again for every walk of the case (#417,
/// ADR-117 D1): what changed here between two walks and shows in no
/// ancestor read before is refused too. A new link here to a store no
/// earlier read saw, which the case links into, and a `packed-refs`
/// written anew here (a new inode) that the case's is, by a hard link as
/// it would be by a bind mount.
#[test]
fn case_repository_is_judged_against_this_repository_as_it_is_now() {
    let this = ThisRepo::new("read-again");
    let case = this.bare("store.git");
    let store = this.path("new-store");
    let link = case.join("refs/heads/boneli");
    symlink(store.join("heads"), &link).expect("link");
    let mut pauses = 0;
    let rule = this.watched("store.git", &mut |at, _| {
        if at == WalkStep::Pause {
            pauses += 1;
            if pauses == 1 {
                fs::create_dir_all(store.join("heads")).expect("mkdir");
                symlink(&store, this.git("refs/moved")).expect("link");
            }
        }
    });
    assert_eq!(rule, Err(RepoRule::ThisRepository), "a new store");
    assert_eq!(pauses, 1, "a new store: judged by the second walk");

    let case = this.bare("packed.git").canonicalize().expect("resolve");
    let gone = case.join("refs/heads/gone");
    fs::create_dir(&gone).expect("mkdir");
    let before = fs::metadata(this.git("packed-refs")).expect("stat").ino();
    let mut pauses = 0;
    let rule = this.watched("packed.git", &mut |at, read| {
        if at == WalkStep::List && read == gone {
            remove(&gone);
        } else if at == WalkStep::Pause {
            pauses += 1;
            let new = this.git("packed-refs.new");
            fs::copy(this.git("packed-refs"), &new).expect("cp");
            fs::rename(&new, this.git("packed-refs")).expect("mv");
            fs::hard_link(this.git("packed-refs"), case.join("packed-refs")).expect("ln");
        }
    });
    let after = fs::metadata(this.git("packed-refs")).expect("stat").ino();
    assert_ne!(before, after, "packed-refs: a new inode");
    assert_eq!(rule, Err(RepoRule::ThisRepository), "packed-refs");
    assert_eq!(pauses, 1, "packed-refs: judged by the second walk");
}

/// What keeps vanishing, and what stays gone, is refused after exactly
/// [`WALK_ATTEMPTS`] walks (#417, ADR-117 D3): a folder made again before
/// every walk and removed as it is listed, and a git directory moved
/// away. A common directory moved away lacks its `refs` at the second
/// walk, which refuses at once. The first two take at least the 49 pauses
/// of 100 ms: without them the walks are over in milliseconds, before a gc
/// is.
#[test]
fn case_repository_vanishing_for_good_stays_refused() {
    let this = ThisRepo::new("for-good");
    let count = |walks: &mut u32| {
        *walks += 1;
        assert!(*walks <= WALK_ATTEMPTS, "walked past the bound");
    };
    let churned = this.bare("churned.git").canonicalize().expect("resolve");
    let gone = churned.join("refs/heads/gone");
    let pauses = Duration::from_millis(4_900);
    let mut walks = 0;
    let start = Instant::now();
    let rule = this.watched("churned.git", &mut |at, read| {
        if at == WalkStep::Root {
            count(&mut walks);
            fs::create_dir(&gone).expect("mkdir");
        } else if at == WalkStep::List && read == gone {
            remove(&gone);
        }
    });
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable), "a churned folder");
    assert_eq!(walks, WALK_ATTEMPTS, "a churned folder");
    assert!(start.elapsed() >= pauses, "a churned folder: no pauses");

    let git_dir = linked_worktree(&this, "tree");
    let mut walks = 0;
    let start = Instant::now();
    let rule = this.watched("tree", &mut |at, read| {
        if at == WalkStep::Root {
            assert_eq!(read, git_dir, "the git directory is read first");
            count(&mut walks);
            if walks == 1 {
                fs::rename(&git_dir, this.path("away")).expect("mv");
            }
        }
    });
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable), "no git directory");
    assert_eq!(walks, WALK_ATTEMPTS, "no git directory");
    assert!(start.elapsed() >= pauses, "no git directory: no pauses");

    let common = this.bare("common.git").canonicalize().expect("resolve");
    let mut walks = 0;
    let rule = this.watched("common.git", &mut |at, _| {
        if at == WalkStep::Root {
            count(&mut walks);
            fs::rename(&common, this.path("common-away")).expect("mv");
        }
    });
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable), "no common directory");
    assert_eq!(walks, 1, "its refs are missing before the second walk");
    assert_eq!(WALK_ATTEMPTS, 50, "docs/cases.md and ADR-117 D3 name it");
}

/// Only a vanished entry is walked again (#417, ADR-117 D2): a folder
/// that became a file as it is listed (`ENOTDIR`, which root gets too)
/// refuses the case after the one walk.
#[test]
fn case_repository_other_errors_are_not_retried() {
    let this = ThisRepo::new("not-retried");
    let case = this.bare("case.git").canonicalize().expect("resolve");
    let folder = case.join("refs/heads/folder");
    fs::create_dir(&folder).expect("mkdir");
    let (mut walks, mut fired) = (0, 0);
    let rule = this.watched("case.git", &mut |at, read| {
        if at == WalkStep::Root {
            walks += 1;
        } else if at == WalkStep::List && read == folder {
            remove(&folder);
            fs::write(&folder, b"").expect("a file");
            fired += 1;
        }
    });
    assert_eq!(fired, 1, "replaced at its step");
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable));
    assert_eq!(walks, 1, "walked once");
}

/// A case whose configuration names where git keeps its refs is refused
/// (review run 1 of PR #411, finding 1; ADR-113 D6): `extensions.refStorage`
/// with a path moves the ref store with no link anywhere, so the walk of
/// the case's own `refs` sees nothing. Into this repository's git
/// directory, into a folder of it, into a store of the case's own and
/// through an included file: all refused, since any path is. The plain
/// formats pass. The premise is measured: a push to the case naming a
/// folder of this repository writes the branch there.
#[test]
fn case_repository_naming_its_ref_store_is_refused() {
    let this = ThisRepo::new("ref-store");
    let this_git = this.git("").display().to_string();
    let this_git = this_git.trim_end_matches('/');
    let store = |case: &str, value: &str| {
        fixture_git(
            &this.path(case),
            &["config", "core.repositoryformatversion", "1"],
        );
        fixture_git(
            &this.path(case),
            &["config", "extensions.refStorage", value],
        );
    };
    fixture_git(
        &this.root,
        &["clone", "-q", "--bare", "--shared", "this", "here.git"],
    );
    store("here.git", &format!("files://{this_git}"));
    this.bare("info.git");
    store("info.git", &format!("files://{this_git}/info"));
    this.bare("own.git");
    let own = this.path("own-refs");
    fs::create_dir(&own).expect("mkdir");
    store("own.git", &format!("files://{}", own.display()));
    let included = this.bare("included.git");
    fs::write(
        this.path("ref-store.inc"),
        format!("[extensions]\n\trefStorage = files://{this_git}/info\n"),
    )
    .expect("an included file");
    fixture_git(&included, &["config", "core.repositoryformatversion", "1"]);
    fixture_git(
        &included,
        &[
            "config",
            "include.path",
            &this.path("ref-store.inc").display().to_string(),
        ],
    );
    for case in ["here.git", "info.git", "own.git", "included.git"] {
        assert_eq!(this.rule(case), Err(RepoRule::RefStoreNamed), "{case}");
    }
    // The plain formats name no place.
    this.bare("files.git");
    store("files.git", "files");
    fixture_git(
        &this.root,
        &[
            "init",
            "-q",
            "--bare",
            "--ref-format=reftable",
            "reftable.git",
        ],
    );
    for case in ["files.git", "reftable.git"] {
        assert!(this.rule(case).is_ok(), "{case}");
    }
    this.push("info.git", "boneli/case-c1-base");
    assert!(
        this.git("info/refs/heads/boneli/case-c1-base").is_file(),
        "the push wrote the branch into this repository's git directory"
    );
}

/// Ref folders of this repository that vanish while the rule reads them
/// refuse no case (review run 1 of PR #411, finding 3; ADR-113 D4): git
/// removes an emptied ref folder, and every worktree session of this
/// repository shares its common directory. A dangling link in this
/// repository's git directory is read as gone, deterministically; a
/// branch created and deleted under nested folders while the rule runs
/// 200 times must never make it refuse a plain case. The case's own side
/// stays strict (`case_repository_unreadable_write_paths_are_refused`).
#[test]
fn this_repositorys_vanishing_ref_folders_refuse_no_case() {
    let this = ThisRepo::new("vanishing");
    this.bare("plain.git");
    symlink(this.path("nowhere"), this.git("refs/gone")).expect("a dangling link");
    assert!(
        this.rule("plain.git").is_ok(),
        "a dangling link of this repository"
    );
    fs::remove_file(this.git("refs/gone")).expect("rm");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let churn = {
        let stop = std::sync::Arc::clone(&stop);
        let dir = this.path("this");
        std::thread::spawn(move || {
            let mut n = 0_u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let branch = format!("x{n}/y/z");
                fixture_git(&dir, &["branch", &branch]);
                fixture_git(&dir, &["branch", "-D", &branch]);
                n += 1;
            }
            n
        })
    };
    let refused = (0..200).filter(|_| this.rule("plain.git").is_err()).count();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let churned = churn.join().expect("the churn thread");
    assert!(churned > 0, "no branch churned");
    assert_eq!(refused, 0, "refused under {churned} branch churns");
}

/// A folder of this repository's git directory that the rule cannot list
/// refuses every case (ADR-113 D4): only an entry that vanished is taken
/// as gone on this side; any other error is `GitDirUnreadable`, since an
/// unread folder may be the one a case shares (QA of PR #411).
#[test]
fn this_repositorys_unreadable_folder_refuses_every_case() {
    let this = ThisRepo::new("this-closed");
    this.bare("plain.git");
    assert!(this.rule("plain.git").is_ok(), "before");
    let closed = this.git("refs/closed");
    fs::create_dir(&closed).expect("mkdir");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    if fs::read_dir(&closed).is_ok() {
        // Root reads it all the same: the row says nothing there.
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");
        println!("skipped: the closed directory is readable to this user");
        return;
    }
    let rule = this.rule("plain.git");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable));
}

/// The walk stops at its budget of directories: a tree of 4 passes on a
/// budget of 4 and is refused on one of 3 (#407, ADR-113 D5).
#[test]
fn case_repository_walk_is_bounded() {
    let scratch = Scratch::private("walk-budget");
    let tree = scratch.path("tree");
    fs::create_dir_all(tree.join("a/b/c")).expect("mkdir");
    let walk = |budget: usize| {
        let mut seen = WritePaths::default();
        let mut left = budget;
        directory_ids(&tree, &mut seen, &mut left)
    };
    assert!(walk(4).is_ok(), "at the budget");
    assert!(walk(3).is_err(), "over it");
    assert_eq!(
        MAX_WALKED_DIRS, 100_000,
        "docs/cases.md and ADR-113 D5 name it"
    );
}

/// The leak scan reads the bytes the agent got: a hidden value holding
/// `"`, `\` or a tab, which the `Debug` form escapes, and a short one;
/// what a request hands back of the agent's answers must be byte for byte
/// what it wrote (finding 5 of review run 1).
#[test]
fn leak_scan_reads_raw_bytes_and_compares_echoes() {
    let hidden: Vec<Vec<u8>> = vec![
        b"say \"no\"".to_vec(),
        b"a\\b".to_vec(),
        b"x\ty".to_vec(),
        b"weekly: 250,".to_vec(),
        Vec::new(),
    ];
    let wrote = Wrote {
        test: b"the agent's test\n".to_vec(),
        analysis: b"the agent's analysis".to_vec(),
    };
    let clean = Request {
        job: "fix",
        runner: vec![
            ("key", b"CASE-1".to_vec()),
            ("title", b"A total is short".to_vec()),
            ("body", b"The total misses an amount.".to_vec()),
            ("base", b"1234567890abcdef".to_vec()),
        ],
        echoed: vec![
            ("test", wrote.test.clone()),
            ("analysis", wrote.analysis.clone()),
        ],
    };
    assert_eq!(leak(&clean, &hidden, &wrote), None);
    for (i, value) in hidden.iter().enumerate().take(4) {
        for field in [1, 2] {
            let mut planted = clean.clone();
            planted.runner[field].1 = [b"before ".as_slice(), value, b" after"].concat();
            assert_eq!(
                leak(&planted, &hidden, &wrote),
                Some(format!(
                    "the fix request's {} holds hidden value {i}",
                    planted.runner[field].0
                ))
            );
        }
        if i < 3 {
            // What the `Debug` form shows of it holds no such run.
            let shown = format!("{:?}", String::from_utf8_lossy(value));
            assert!(!shown.contains(&*String::from_utf8_lossy(value)));
        }
    }
    let mut question = clean.clone();
    question
        .runner
        .push(("question", b"is weekly: 250, right?".to_vec()));
    assert!(leak(&question, &hidden, &wrote).is_some());
    for (part, k) in [("test", 0), ("analysis", 1)] {
        let mut echoed = clean.clone();
        echoed.echoed[k].1.extend_from_slice(b"weekly: 250,");
        assert_eq!(
            leak(&echoed, &hidden, &wrote),
            Some(format!(
                "the fix request's {part} is not what the agent wrote"
            ))
        );
        let mut shorter = clean.clone();
        shorter.echoed[k].1.pop();
        assert!(leak(&shorter, &hidden, &wrote).is_some(), "{part} cut");
        // Same length, one byte changed.
        let mut changed = clean.clone();
        changed.echoed[k].1[0] ^= 0x20;
        assert_eq!(changed.echoed[k].1.len(), clean.echoed[k].1.len());
        assert!(leak(&changed, &hidden, &wrote).is_some(), "{part} changed");
    }
    for key in [
        b"CASE-".as_slice(),
        b"CASE-1a",
        b"case-0001",
        b"CASE-1 ",
        b"",
    ] {
        let mut keyed = clean.clone();
        keyed.runner[0].1 = key.to_vec();
        assert_eq!(
            leak(&keyed, &hidden, &wrote),
            Some(String::from("the fix request's key is not neutral")),
            "{key:?}"
        );
    }
    let mut keyless = clean.clone();
    keyless.runner.remove(0);
    assert!(leak(&keyless, &hidden, &wrote).is_some());
}

/// A case set holding one injected case `id` whose repository is `repo`.
fn one_case(set: &Path, id: &str, repo: &str) {
    let dir = set.join(id);
    fs::create_dir_all(&dir).expect("the case directory");
    fs::write(dir.join("case.toml"), case_toml(id, repo)).expect("case.toml");
    fs::write(dir.join("ticket.md"), "The total misses an amount.\n").expect("ticket");
    fs::create_dir_all(dir.join("oracle")).expect("oracle/");
    fs::write(dir.join("oracle/check.test.js"), "// the oracle\n").expect("oracle");
    fs::write(dir.join("injection.diff"), "diff --git a/x b/x\n").expect("injection");
    fs::write(dir.join("replica.toml"), "# the replica\n").expect("replica");
}

fn case_toml(id: &str, repo: &str) -> String {
    format!(
        "format = 1\nid = \"{id}\"\nset = \"b\"\ncategory = \"code\"\nkind = \"injected\"\n\n\
         [ticket]\nsource = \"github\"\ntitle = \"A total is short\"\n\n\
         [base]\nrepository = \"{repo}\"\n\
         commit = \"1234567890abcdef1234567890abcdef12345678\"\n\
         name = \"Case Author\"\nemail = \"author@cases.test\"\n\
         message = \"Base of the case\\n\"\n\n\
         [replica]\nfile = \"replica.toml\"\n\n\
         [oracle]\npath = \"test/check.test.js\"\nfile = \"check.test.js\"\n\n\
         [[truth]]\npath = \"lib/sum.js\"\nlines = [3, 3]\nlabel = \"loop bound\"\n"
    )
}

/// A case store that counts its reads and, after the first, replaces the
/// case's `case.toml` with `after` (or removes it).
struct Rewrites<'a> {
    inner: &'a dyn Cases,
    file: PathBuf,
    after: Option<String>,
    reads: Cell<usize>,
}

impl Cases for Rewrites<'_> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        self.inner.ids()
    }
    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        self.reads.set(self.reads.get() + 1);
        let read = self.inner.read(id);
        if self.reads.get() == 1 {
            match &self.after {
                Some(text) => fs::write(&self.file, text).expect("rewrite"),
                None => fs::remove_file(&self.file).expect("remove"),
            }
        }
        read
    }
    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        self.inner.write_built(id, stamp, built)
    }
}

/// Rigs whose check refuses every case, so a build ends before a push.
struct NoRigs;

impl CaseRigs for NoRigs {
    fn check(&self, _view: &CaseView) -> Result<(), RigFailure> {
        Err(RigFailure {
            detail: String::from("no rig"),
            origin: FaultOrigin::Workload,
        })
    }
    fn open(
        &self,
        _view: &CaseView,
        _base: &CommitSha,
        _control: Option<ControlAnswers>,
    ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
        unreachable!("a build that ends at the rig's check opens none")
    }
    fn check_inputs(
        &self,
        _view: &CaseView,
        _git: &dyn boneli_app::Git,
        _base: &boneli_app::CheckoutId,
        _test: &[u8],
        _fix: &[u8],
    ) -> Result<(), boneli_app::JobFailure> {
        unreachable!("a build that ends at the rig's check judges no inputs")
    }
}

/// The repository rule and `BuildCase` judge one read of the case
/// (finding 8 of review run 1): a `case.toml` rewritten after the rule
/// read it is not what the build reads, and a read that failed is the
/// build's end, never a second read that might pass unjudged.
#[test]
fn repository_rule_and_build_read_the_case_once() {
    let dirs = Dirs::new("read-once", &[]);
    let one = "case-0001";
    one_case(&dirs.cases, one, "file:///nowhere");
    let toml = TomlCases::open(&dirs.cases).expect("the case set");
    let outside = {
        let get = dirs.vars(&[]);
        let inputs =
            open_inputs(&get, &dirs.checkout.path(""), &dirs.target.path("")).expect("the inputs");
        Outside::of(&inputs, &dirs.checkout.path(""), &dirs.target.path(""))
    };
    let elsewhere = format!("file://{}", dirs.base.path("elsewhere").display());
    let file = dirs.cases.join(one).join("case.toml");
    let rewrites = Rewrites {
        inner: &toml,
        file: file.clone(),
        after: Some(case_toml(one, &elsewhere)),
        reads: Cell::new(0),
    };
    let (verdict, store) = check_case(&rewrites, &CaseId::parse(one).expect("an id"), &outside);
    assert_eq!(verdict, Some(Err(RepoRule::Missing)));
    let repo = |case: Result<Case, CasesError>| case.expect("a read").source.repo;
    let id = CaseId::parse(one).expect("an id");
    assert_eq!(repo(store.read(&id)).as_str(), "file:///nowhere");
    // The rewrite took: a second read of the set would see the new one.
    assert_eq!(repo(toml.read(&id)).as_str(), elsewhere);
    assert_eq!(rewrites.reads.get(), 1);

    // The build runs on the read the rule judged: `case.toml` is gone
    // after it, and the build still reads a case, which the rig refuses.
    fs::write(&file, case_toml(one, "file:///nowhere")).expect("case.toml");
    let removes = Rewrites {
        inner: &toml,
        file: file.clone(),
        after: None,
        reads: Cell::new(0),
    };
    let (_, store) = check_case(&removes, &id, &outside);
    let git = MemoryGit::new(Vec::new());
    let built = store.build(&git, &NoRigs, &StepClock::new(0, 1));
    assert!(
        !matches!(built, Err(BuildCaseError::Cases(_))),
        "the build read the case again: {built:?}"
    );
    assert!(toml.read(&id).is_err(), "the case is gone");
    assert_eq!(removes.reads.get(), 1);

    // A read that failed ends the build with that failure, though the
    // case reads by the time the build would read it again.
    let rewritten = Rewrites {
        inner: &toml,
        file: file.clone(),
        after: Some(case_toml(one, &elsewhere)),
        reads: Cell::new(0),
    };
    let (verdict, store) = check_case(&rewritten, &id, &outside);
    assert_eq!(verdict, None, "no rule runs on a failed read");
    assert!(toml.read(&id).is_ok(), "the case reads now");
    let built = store.build(&git, &NoRigs, &StepClock::new(0, 1));
    assert!(matches!(built, Err(BuildCaseError::Cases(_))), "{built:?}");
    assert_eq!(rewritten.reads.get(), 1);
}

/// The panic of a case's git root that will not open names no path of
/// the work directory, as given or resolved (finding 9 of review run 1).
#[test]
fn git_open_failure_names_no_path() {
    let base = Scratch::private("git-open");
    let real = private_dir(&base, "real-work", 0o700);
    let work = base.path("work");
    symlink(&real, &work).expect("a link to the work directory");
    // A group-writable run directory breaks ADR-024's ancestor rule.
    private_dir(&base, "real-work/run-1", 0o770);
    let error = GitCli::open(GitCliConfig {
        git: crate::support::host_git(),
        root: work.join("run-1/git-1"),
        transports: Transports::HttpsAndFile,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .expect_err("an open refused");
    let raw = error.to_string();
    let real = real.canonicalize().expect("resolved");
    assert!(
        raw.contains(real.to_str().expect("UTF-8")) || raw.contains(work.to_str().expect("UTF-8")),
        "the refusal names a path: {raw}"
    );
    let text = git_open_failure(&error, &work_names(&work));
    assert!(text.starts_with("open git: "), "{text}");
    assert!(text.contains("<BONELI_BENCH_WORK>"), "{text}");
    for path in [&real, &work, &base.path("")] {
        assert!(!text.contains(path.to_str().expect("UTF-8")), "{text}");
    }
}

/// `build_cases_with` scrubs the root's error: a regular file where the
/// image store goes makes the root fail, and the panic names the work
/// directory as `<BONELI_BENCH_WORK>` and no path (B23 of QA run 1).
#[test]
fn build_cases_with_scrubs_the_roots_error() {
    let dirs = Dirs::new("case-scrub", &["case-0001"]);
    let (checkout, target) = (dirs.checkout.path(""), dirs.target.path(""));
    let binary = dirs.base.path("binary");
    fs::write(&binary, b"").expect("a stand-in binary");
    fs::write(dirs.work.join("store"), b"").expect("a file at the store");
    let get = getter(vec![
        (SHIM_VAR, binary.clone().into_os_string()),
        (EGRESS_VAR, binary.clone().into_os_string()),
        (CASES_VAR, dirs.cases.clone().into_os_string()),
        (WORK_VAR, dirs.work.clone().into_os_string()),
    ]);
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        build_cases_with(&get, &checkout, &target)
    }))
    .err()
    .expect("the root failed");
    let message = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_default();
    assert!(message.contains("<BONELI_BENCH_WORK>"), "{message}");
    for path in [dirs.base.path(""), dirs.work.clone(), binary] {
        assert!(
            !message.contains(path.to_str().expect("UTF-8")),
            "the panic names a path: {message}"
        );
    }
}

/// The case set is judged before the work directory: both refused gives
/// the case set's refusal, and a refused case set takes no lock in a good
/// work directory (B1 of QA run 1).
#[test]
fn case_set_is_judged_before_the_work_directory() {
    let dirs = Dirs::new("case-order", &["case-0001"]);
    let (c, t) = (dirs.checkout.path(""), dirs.target.path(""));
    let missing = dirs.base.path("no-cases");
    let open = private_dir(&dirs.base, "open-work", 0o755);
    let both = getter(vec![
        (CASES_VAR, missing.clone().into_os_string()),
        (WORK_VAR, open.into_os_string()),
    ]);
    assert_eq!(
        rule_of(open_inputs(&both, &c, &t).map(|i| i.ids)).var,
        CASES_VAR
    );
    let good_work = getter(vec![
        (CASES_VAR, missing.into_os_string()),
        (WORK_VAR, dirs.work.clone().into_os_string()),
    ]);
    assert_eq!(
        rule_of(open_inputs(&good_work, &c, &t).map(|i| i.ids)).var,
        CASES_VAR
    );
    assert!(
        !dirs.work.join("lock").exists(),
        "a refused case set took the lock"
    );
    assert!(open_inputs(&dirs.vars(&[]), &c, &t).is_ok());
    assert!(dirs.work.join("lock").exists(), "the lock is <work>/lock");
}

/// A directory with `HEAD` but no `objects/` is no bare repository (B2 of
/// QA run 1).
#[test]
fn head_alone_is_no_bare_repository() {
    let dirs = Dirs::new("case-head", &["case-0001"]);
    let get = dirs.vars(&[]);
    let inputs =
        open_inputs(&get, &dirs.checkout.path(""), &dirs.target.path("")).expect("the inputs");
    let outside = Outside::of(&inputs, &dirs.checkout.path(""), &dirs.target.path(""));
    // Inside another repository's working tree: git must not resolve
    // that repository from here.
    let outer = dirs.base.path("outer");
    fs::create_dir(&outer).expect("mkdir");
    fixture_git(&outer, &["init", "-q"]);
    let dir = outer.join("head.git");
    fs::create_dir(&dir).expect("mkdir");
    fs::write(dir.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
    let url = RepoUrl::new(format!("file://{}", dir.display()));
    assert_eq!(repository_rule(&url, &outside), Err(RepoRule::NotGit));
    fs::create_dir(dir.join("objects")).expect("objects/");
    // `HEAD` and `objects/` pass this rule; git wants `refs/` too.
    assert_eq!(
        repository_rule(&url, &outside),
        Err(RepoRule::GitDirUnresolved)
    );
    fs::create_dir(dir.join("refs")).expect("refs/");
    assert!(repository_rule(&url, &outside).is_ok());
}

/// A triage after questions: the previous run's id, its outcome's
/// reference and each question are scanned as the runner hands them back
/// (finding 2 of review run 2).
#[test]
fn a_triage_after_questions_is_scanned() {
    let ticket = Ticket {
        source: TicketSource::GitHub,
        key: String::from("CASE-1"),
        title: String::from("A total is short"),
        body: String::from("The total misses an amount."),
    };
    let base = CommitSha::parse("1234567890abcdef1234567890abcdef12345678").expect("a sha");
    let triage = AgentRequest::Triage(TriageRequest {
        ticket,
        base,
        previous: Some(PreviousTriage {
            run: RunId::new(String::from("run-7")),
            outcome: Outcome::NeedsInformation {
                comment: String::from("comment-3"),
            },
            questions: vec![String::from("Which \"total\"?"), String::from("a\tb")],
        }),
    });
    let recorded = request(&triage);
    let field = |name: &str| -> Vec<Vec<u8>> {
        recorded
            .runner
            .iter()
            .filter(|(f, _)| *f == name)
            .map(|(_, b)| b.clone())
            .collect()
    };
    assert_eq!(
        field("question"),
        [b"Which \"total\"?".to_vec(), b"a\tb".to_vec()]
    );
    assert_eq!(field("previous run"), [b"run-7".to_vec()]);
    assert_eq!(field("previous outcome"), [b"comment-3".to_vec()]);
    let wrote = Wrote::default();
    assert_eq!(leak(&recorded, &[b"elsewhere".to_vec()], &wrote), None);
    for (hidden, name) in [
        (b"\"total\"".as_slice(), "question"),
        (b"a\tb", "question"),
        (b"run-7", "previous run"),
        (b"comment-3", "previous outcome"),
    ] {
        assert_eq!(
            leak(&recorded, &[hidden.to_vec()], &wrote),
            Some(format!("the triage request's {name} holds hidden value 0")),
            "{name}"
        );
    }
}

/// The run directory is the user's alone (B3 of QA run 1).
#[test]
fn run_directory_is_private() {
    let base = Scratch::private("run-mode");
    let run = RunDir::new(&base.path(""));
    let mode = fs::metadata(run.path()).expect("stat").permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

/// A case set reached through a linked parent is used and compared as
/// resolved: given through a link into the target directory it is
/// refused, given through a link to a place of its own it opens at its
/// resolved path (B8, B9 of QA run 1).
#[test]
fn case_set_is_compared_resolved() {
    let dirs = Dirs::new("case-resolved", &[]);
    let (c, t) = (dirs.checkout.path(""), dirs.target.path(""));
    private_dir(&dirs.target, "cases", 0o700);
    symlink(dirs.target.path(""), dirs.base.path("to-target")).expect("a link");
    let linked = dirs.base.path("to-target/cases");
    assert_eq!(
        case_set_dir(&linked, &c, &t),
        Err(Rule::Directory("lies inside the target directory"))
    );
    let elsewhere = Scratch::private("case-resolved-link");
    symlink(dirs.base.path(""), elsewhere.path("base")).expect("a link");
    let named = elsewhere.path("base/cases");
    let resolved = dirs.cases.canonicalize().expect("resolved");
    assert_ne!(named, resolved);
    assert_eq!(case_set_dir(&named, &c, &t), Ok(resolved.clone()));
    let get = getter(vec![
        (CASES_VAR, named.into_os_string()),
        (WORK_VAR, dirs.work.clone().into_os_string()),
    ]);
    let inputs = open_inputs(&get, &c, &t).expect("the inputs");
    assert_eq!(inputs.cases_dir, resolved);
}
