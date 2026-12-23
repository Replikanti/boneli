//! `boneli case build` from its files on a sandbox that makes no pod: what
//! is refused with 2 before anything is made, and what a set whose cases
//! all end early leaves.

use super::*;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use boneli_json::Object;

use crate::EXIT_OK;
use crate::images::tests::{config_text, memory};
use crate::log::tests::{Lines, text};
use crate::work::tests::Scratch;

fn private(base: &Path, name: &str) -> PathBuf {
    let dir = base.join(name);
    fs::create_dir_all(&dir).expect("mkdir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    dir
}

/// A configuration, an empty case set and an out directory.
struct Files {
    scratch: Scratch,
    config: PathBuf,
    cases: PathBuf,
    out: PathBuf,
}

/// What one command gave.
struct Ran {
    code: u8,
    stdout: String,
    log: Vec<Object>,
}

impl Ran {
    /// The one event `name`, by its text fields `keys`.
    fn event(&self, name: &str, keys: &[&str]) -> Vec<String> {
        let found: Vec<&Object> = self
            .log
            .iter()
            .filter(|o| text(o, "event") == name)
            .collect();
        assert_eq!(found.len(), 1, "{name}: {:?}", self.log);
        keys.iter().map(|key| text(found[0], key)).collect()
    }
}

impl Files {
    fn new() -> Files {
        let scratch = Scratch::new();
        let config = scratch.path().join("boneli.toml");
        fs::write(&config, config_text(&scratch, "")).expect("write");
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).expect("chmod");
        Files {
            config,
            cases: private(scratch.path(), "kase"),
            out: private(scratch.path(), "aus"),
            scratch,
        }
    }

    /// A case `id` on disk whose repository is `repo`.
    fn put(&self, id: &str, repo: &str) {
        let dir = self.cases.join(id);
        fs::create_dir_all(dir.join("oracle")).expect("the case directory");
        let toml = format!(
            "format = 1\nid = \"{id}\"\nset = \"b\"\ncategory = \"code\"\nkind = \"injected\"\n\n\
             [ticket]\nsource = \"github\"\ntitle = \"A total is short\"\n\n\
             [base]\nrepository = \"{repo}\"\n\
             commit = \"1234567890abcdef1234567890abcdef12345678\"\n\
             name = \"Case Author\"\nemail = \"author@cases.test\"\n\
             message = \"Base of the case\\n\"\n\n\
             [replica]\nfile = \"replica.toml\"\n\n\
             [oracle]\npath = \"test/check.test.js\"\nfile = \"check.test.js\"\n\n\
             [[truth]]\npath = \"lib/sum.js\"\nlines = [3, 3]\nlabel = \"loop bound\"\n"
        );
        for (name, content) in [
            ("case.toml", toml.as_str()),
            ("ticket.md", "The total misses an amount.\n"),
            ("oracle/check.test.js", "// the oracle\n"),
            ("injection.diff", "diff --git a/x b/x\n"),
            ("replica.toml", "# the replica\n"),
        ] {
            fs::write(dir.join(name), content).expect("a file of the case");
        }
    }

    fn run(&self, case: Option<&str>) -> Ran {
        self.run_with(&self.config, &self.cases, &self.out, case)
    }

    fn run_with(&self, config: &Path, cases: &Path, out: &Path, case: Option<&str>) -> Ran {
        let case = case.map(|id| CaseId::parse(id).expect("an id"));
        let args = CaseBuildArgs {
            config,
            cases,
            out,
            case: case.as_ref(),
        };
        let seams = Seams::production().expect("a pin for this host");
        let (log, lines) = Lines::log();
        let mut stdout = Vec::new();
        let code = with(&args, &[("linux", memory)], seams, &mut stdout, &log);
        Ran {
            code,
            stdout: String::from_utf8(stdout).expect("UTF-8"),
            log: lines.objects(),
        }
    }

    /// The command ended with 2 before it made anything of its own.
    fn assert_nothing_made(&self, ran: &Ran) {
        assert_eq!(ran.code, EXIT_CONFIG, "{:?}", ran.log);
        assert_eq!(ran.stdout, "");
        for made in ["w", "s", "i"] {
            assert!(!self.scratch.path().join(made).exists(), "{made} made");
        }
        assert!(
            !fs::read_dir(&self.out)
                .expect("list")
                .any(|e| e.expect("an entry").file_name() != "lock"),
            "a report was written"
        );
    }
}

/// The plan's edge case: `--case` with an id the set does not hold ends
/// with 2 before anything is made, and the refusal does not hold the id.
#[test]
fn unknown_case_is_refused_before_any_fetch() {
    let files = Files::new();
    files.put("case-0001", "https://example.test/acme/widgets");
    let ran = files.run(Some("case-0002"));
    files.assert_nothing_made(&ran);
    assert_eq!(
        ran.event("case.refused", &["flag", "error"]),
        ["--case", "names no case of the set"]
    );
    // An empty set knows no case either.
    let empty = Files::new();
    let ran = empty.run(Some("case-0002"));
    empty.assert_nothing_made(&ran);
    assert_eq!(ran.event("case.refused", &["flag"]), ["--case"]);
}

/// Each input is refused with 2, by its flag and rule and no value.
#[test]
fn refused_inputs_end_with_2() {
    let files = Files::new();
    let missing = files.scratch.path().join("no-such");
    let ran = files.run_with(&missing, &files.cases, &files.out, None);
    files.assert_nothing_made(&ran);
    ran.event("config.error", &["error"]);

    let ran = files.run_with(&files.config, &missing, &files.out, None);
    files.assert_nothing_made(&ran);
    let refused = ran.event("case.refused", &["flag", "error"]);
    assert_eq!(refused[0], "--cases");
    assert!(!refused[1].contains("no-such"), "{refused:?}");

    let ran = files.run_with(&files.config, &files.cases, &files.cases, None);
    files.assert_nothing_made(&ran);
    assert_eq!(
        ran.event("case.refused", &["flag", "error"]),
        ["--out", "and --cases lie one inside the other"]
    );

    // The working tree these tests run in is the checkout this program was
    // built from.
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ran = files.run_with(&files.config, &files.cases, here, None);
    assert_eq!(ran.code, EXIT_CONFIG);
    assert_eq!(ran.event("case.refused", &["flag"]), ["--out"]);

    // The set itself: the adapter's key and rule, never the entry.
    fs::write(files.cases.join("Secret-Name"), b"").expect("a stray file");
    let ran = files.run(None);
    files.assert_nothing_made(&ran);
    let refused = ran.event("case.refused", &["flag", "error"]);
    assert_eq!(refused[0], "--cases");
    assert!(
        refused[1].starts_with("is refused as a case set: directory: "),
        "{refused:?}"
    );
    assert!(!refused[1].contains("Secret"), "{refused:?}");
}

/// Neither directory may lie in one the program keeps things in, as the
/// configuration names them: each of the three, for each flag.
#[test]
fn a_directory_in_the_programs_own_ends_with_2() {
    let files = Files::new();
    for (own, rule) in [
        ("w", "lies inside the program's work directory"),
        ("s", "lies inside the run store"),
        ("i", "lies inside the image store"),
    ] {
        let place = private(&private(files.scratch.path(), own), "mine");
        for (flag, cases, out) in [
            ("--out", &files.cases, &place),
            ("--cases", &place, &files.out),
        ] {
            let ran = files.run_with(&files.config, cases, out, None);
            assert_eq!(ran.code, EXIT_CONFIG, "{own}: {:?}", ran.log);
            assert_eq!(ran.stdout, "");
            assert_eq!(ran.event("case.refused", &["flag", "error"]), [flag, rule]);
        }
        let left = fs::read_dir(&place).expect("list").count();
        assert_eq!(left, 0, "{own}: something was written");
    }
}

/// The plan's edge case: the out directory's lock is held by another
/// command.
#[test]
fn a_locked_out_directory_ends_with_2() {
    let files = Files::new();
    let project = Project::of_this_program(Path::new(crate::wire::GIT_BINARY)).expect("told");
    let first = project
        .open_dirs(&files.cases, &files.out, &[])
        .expect("the first command");
    let ran = files.run(None);
    files.assert_nothing_made(&ran);
    assert_eq!(
        ran.event("case.refused", &["flag", "error"]),
        ["--out", "is locked by someone else"]
    );
    drop(first);
    assert_eq!(files.run(None).code, EXIT_OK);
}

/// A git program that cannot be run fails the start: what the rules ask it
/// is never taken as "no repository".
#[test]
fn a_missing_git_ends_with_2() {
    let files = Files::new();
    let args = CaseBuildArgs {
        config: &files.config,
        cases: &files.cases,
        out: &files.out,
        case: None,
    };
    let seams = Seams {
        git: files.scratch.path().join("no-git"),
        ..Seams::production().expect("a pin for this host")
    };
    let (log, lines) = Lines::log();
    let mut stdout = Vec::new();
    let code = with(&args, &[("linux", memory)], seams, &mut stdout, &log);
    let ran = Ran {
        code,
        stdout: String::from_utf8(stdout).expect("UTF-8"),
        log: lines.objects(),
    };
    files.assert_nothing_made(&ran);
}

/// An empty set through the whole wiring: exit 0, a report, and the
/// process's directory gone.
#[test]
fn an_empty_set_through_the_wiring() {
    let files = Files::new();
    let ran = files.run(None);
    assert_eq!(ran.code, EXIT_OK, "{:?}", ran.log);
    assert_eq!(
        ran.stdout,
        "case build: cases 0\n\
         case build: the private report is build-1.txt in the out directory\n"
    );
    assert_eq!(process_dirs(&files), 0);
}

/// A sandbox adapter whose own directory stays when it ends, as with a pod
/// that did not end.
fn leaves_its_root(inputs: crate::sandbox::Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
    fs::create_dir(&inputs.root).map_err(|e| e.to_string())?;
    memory(inputs)
}

/// A process directory that stays is something left behind: exit 1 and a
/// line in the log, though every case is done and the report is stored.
#[test]
fn a_work_directory_that_stays_is_exit_1() {
    let files = Files::new();
    let args = CaseBuildArgs {
        config: &files.config,
        cases: &files.cases,
        out: &files.out,
        case: None,
    };
    let seams = Seams::production().expect("a pin for this host");
    let (log, lines) = Lines::log();
    let mut stdout = Vec::new();
    let adapters: &[Adapter] = &[("linux", leaves_its_root)];
    let code = with(&args, adapters, seams, &mut stdout, &log);
    let ran = Ran {
        code,
        stdout: String::from_utf8(stdout).expect("UTF-8"),
        log: lines.objects(),
    };
    assert_eq!(ran.code, EXIT_FAILED, "{:?}", ran.log);
    assert_eq!(
        ran.event("work.kept", &["cause"]),
        ["the sandbox adapter left its own directory"]
    );
    assert_eq!(process_dirs(&files), 1);
    assert!(files.out.join("build-1.txt").exists());
}

/// The process directories in the work directory.
fn process_dirs(files: &Files) -> usize {
    fs::read_dir(files.scratch.path().join("w"))
        .expect("list")
        .filter(|e| {
            let name = e.as_ref().expect("an entry").file_name();
            name.to_string_lossy().starts_with("p-")
        })
        .count()
}

/// Every case of a set whose repositories the rule refuses ends itself,
/// `--case` builds the one it names, and neither prints a value. A remote
/// repository is refused before any fetch.
#[test]
fn cases_with_refused_repositories_end_themselves() {
    let files = Files::new();
    let nowhere = files.scratch.path().join("nowhere");
    files.put("case-0001", "https://example.test/acme/widgets");
    files.put("case-0002", &format!("file://{}", nowhere.display()));
    let ran = files.run(None);
    assert_eq!(ran.code, EXIT_FAILED, "{:?}", ran.log);
    let ends: Vec<&str> = ran
        .stdout
        .lines()
        .filter(|l| l.contains(": build: "))
        .collect();
    assert_eq!(ends.len(), 2, "{}", ran.stdout);
    assert!(
        ends[0].starts_with("case build: case 1 of 2: build: case repository not a file:/// URL"),
        "{}",
        ends[0]
    );
    assert!(
        ends[1].starts_with("case build: case 2 of 2: build: case repository missing"),
        "{}",
        ends[1]
    );
    for value in ["case-0001", "case-0002", "example.test", "nowhere"] {
        assert!(!ran.stdout.contains(value), "{value}: {}", ran.stdout);
    }
    assert_eq!(process_dirs(&files), 0);

    let one = files.run(Some("case-0002"));
    assert_eq!(one.code, EXIT_FAILED);
    assert!(
        one.stdout
            .contains("case build: case 1 of 1: build: case repository missing"),
        "{}",
        one.stdout
    );
    let report = fs::read_to_string(files.out.join("build-2.txt")).expect("the report");
    assert!(report.starts_with("case 1: case-0002\n"), "{report}");
}

/// The plan's edge case: what a killed build left in the work directory,
/// its git roots among it, goes at the next start.
#[test]
fn next_start_sweeps_a_dead_round() {
    let files = Files::new();
    assert_eq!(files.run(None).code, EXIT_OK);
    // A directory of a process that is gone (its pid is above Linux's
    // largest), with a case's git root in it.
    let dead = files.scratch.path().join("w/p-5000000-1");
    fs::create_dir_all(dead.join("git-case-1/objects")).expect("mkdir");
    fs::write(dead.join("git-case-1/objects/f"), b"x").expect("a file");
    let ran = files.run(None);
    assert_eq!(ran.code, EXIT_OK, "{:?}", ran.log);
    assert!(!dead.exists(), "the dead build's directory stayed");
    ran.event("work.stale_removed", &["path"]);
}

/// Each case's git adapter has a root of its own, which is gone when the
/// case has ended.
#[test]
fn a_git_root_per_case() {
    let files = Files::new();
    let config = config::load(&files.config).expect("the configuration");
    let seams = Seams::production().expect("a pin for this host");
    let (log, _) = Lines::log();
    let adapters =
        CaseAdapters::open(&config, &[("linux", memory)], seams, &log).expect("the adapters");
    let roots = || -> Vec<String> {
        fs::read_dir(adapters.work.path())
            .expect("list")
            .map(|e| {
                e.expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with("git-"))
            .collect()
    };
    for n in 1..=2 {
        let mut ran = false;
        let ended = CaseGits::with(&adapters, &mut |_, _| {
            assert_eq!(roots(), [format!("git-case-{n}")]);
            ran = true;
        });
        assert_eq!(ended, Ok(()));
        assert!(ran);
        assert_eq!(roots(), Vec::<String>::new());
    }
}
