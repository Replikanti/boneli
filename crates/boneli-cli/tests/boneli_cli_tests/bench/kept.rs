//! What a paid stage leaves, and where: in a directory outside the test's
//! own, so that it is still there when the test passed, failed, panicked
//! or was killed. The round's `--out` is that directory from the start,
//! and the stage's files are written beside it as they come. A try that is
//! refused before its stage starts leaves the directory's lock alone, and
//! the next try takes such a directory; one a stage started in is never
//! used again, also when that stage paid nothing.

use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use boneli_agent_claude_code::JobKind;
use boneli_cli::bench::store::SCORES;
use boneli_cli::case_dirs::Project;

use super::Lines;
use super::commands::holds;
use crate::case_build::Ended;

/// The first round's directory in the out directory.
pub(crate) const ROUND: &str = "round-1";

/// The kinds of jobs a round can pay for, as a request and the scores name
/// them.
fn kinds() -> [&'static str; 4] {
    [
        JobKind::Triage,
        JobKind::Reproduction,
        JobKind::RootCause,
        JobKind::Fix,
    ]
    .map(JobKind::as_str)
}

/// Whether `entry` is what a try refused before its stage leaves: the lock
/// of [`open`], a regular file without a byte.
fn is_a_refused_trys(entry: &fs::DirEntry) -> bool {
    // Of the entry itself: a link is not followed.
    entry.file_name() == "lock" && entry.metadata().is_ok_and(|m| m.is_file() && m.len() == 0)
}

/// Opens `path` as the directory that keeps a paid stage: empty but for the
/// lock of a refused try, and under the rules `boneli bench` has for its
/// `--out`, the case set `cases` included, and outside the build's target
/// directory. Taking the lock shows that it can be written. It is released
/// on return, so the stage still has to [`claim`] the directory. It says no
/// path.
pub(crate) fn open(git: &Path, cases: &Path, path: &Path) -> Result<PathBuf, String> {
    let mut entries = fs::read_dir(path).map_err(|e| format!("it cannot be listed: {e}"))?;
    if let Some(first) = entries.next() {
        let alone = entries.next().is_none();
        if !(alone && first.is_ok_and(|entry| is_a_refused_trys(&entry))) {
            return Err(String::from("it is not empty"));
        }
    }
    // `<target>/tmp`, wherever the target directory is.
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .ok_or("no target directory")?;
    let dirs = Project::of_this_program(git)?
        .open_dirs(cases, path, &[(target, "the target directory")])
        .map_err(|e| e.to_string())?;
    Ok(dirs.out.clone())
}

/// Claims the directory `kept` for the stage `stage` by making its
/// `<stage>.stdout`, which must not be there: of two tries that [`open`]
/// let through one gets to pay, and [`open`] refuses the directory from
/// then on. It says no path.
pub(crate) fn claim(kept: &Path, stage: &str) -> Result<(), String> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(kept.join(format!("{stage}.stdout")))
        .map(drop)
        .map_err(|e| format!("the stage {stage} cannot claim it: {}", e.kind()))
}

/// Reads every file below `dir` and removes each that holds `secret`; the
/// paths below `root` of those, and of what could not be read or removed.
pub(crate) fn purge(root: &Path, secret: &str) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, secret: &str, bad: &mut Vec<String>) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = path.strip_prefix(root).unwrap_or(&path).display();
            if entry.file_type()?.is_dir() {
                if let Err(e) = walk(root, &path, secret, bad) {
                    bad.push(format!("{name}: not searched: {}", e.kind()));
                }
                continue;
            }
            match fs::read(&path) {
                Ok(text) if !holds(&text, secret) => {}
                Ok(_) => bad.push(match fs::remove_file(&path) {
                    Ok(()) => format!("{name}: held the token, removed"),
                    Err(e) => format!("{name}: holds the token, not removed: {}", e.kind()),
                }),
                Err(e) => bad.push(format!("{name}: not searched: {}", e.kind())),
            }
        }
        Ok(())
    }
    let mut bad = Vec::new();
    if let Err(e) = walk(root, root, secret, &mut bad) {
        bad.push(format!("the directory: not searched: {}", e.kind()));
    }
    bad
}

/// A paid stage that ended, however it did.
pub(crate) struct Paid {
    pub(crate) stage: String,
    pub(crate) end: Ended,
    /// The files [`purge`] found fault with.
    pub(crate) bad: Vec<String>,
}

impl Paid {
    /// The stage `stage`, which ended as `end` and left its files in
    /// `kept`: they are searched for `secret`, then printed, but the run
    /// store, whose files are counted.
    pub(crate) fn told(stage: &str, end: Ended, kept: &Path, secret: &str) -> Paid {
        let bad = purge(kept, secret);
        for fault in &bad {
            println!("bench e2e: {stage}: {fault}");
        }
        let kinds = ["stdout", "log", "code", "out", "hosts", "search"];
        let mut files: Vec<String> = kinds.iter().map(|k| format!("{stage}.{k}")).collect();
        files.push(format!("{ROUND}/{SCORES}"));
        for name in files {
            if bad.iter().any(|b| b.starts_with(&format!("{name}: "))) {
                continue;
            }
            match fs::read(kept.join(&name)) {
                Err(e) => println!("bench e2e: {name}: {}", e.kind()),
                Ok(text) => {
                    for line in String::from_utf8_lossy(&text).lines() {
                        println!("bench e2e: {name}: {line}");
                    }
                }
            }
        }
        Paid {
            stage: stage.to_owned(),
            end,
            bad,
        }
    }

    /// Requires that no file held the token, that the stage held and that
    /// the search of its commands ran and found nothing.
    pub(crate) fn held(&self, dir: &Path, kept: &Path) {
        let stage = &self.stage;
        assert!(self.bad.is_empty(), "{stage}: {:?}", self.bad);
        self.end.held(dir, stage);
        let found = fs::read_to_string(kept.join(format!("{stage}.search"))).expect("the search");
        assert!(!found.contains("found: "), "{stage}: {found}");
        assert!(!found.contains(" in 0 pods"), "{stage}: {found}");
    }
}

/// The lines of a stage's search that say which jobs it covers: `ran` is
/// the kind of each searched pod's job.
pub(crate) fn coverage(ran: &[String]) -> Vec<String> {
    let count = |kind: &str| ran.iter().filter(|r| *r == kind).count();
    let mut lines: Vec<String> = kinds()
        .iter()
        .map(|kind| format!("searched {kind} jobs: {}", count(kind)))
        .collect();
    lines.extend(
        kinds()
            .iter()
            .filter(|kind| count(kind) == 0)
            .map(|kind| format!("no {kind} job ran: this round shows nothing of it")),
    );
    lines
}

/// Whether the command said in `lines` that `cases` cases were calibrated:
/// what a paid session waits for, and what a measurement needs.
pub(crate) fn all_calibrated(cases: usize, lines: &[String]) -> bool {
    let calibrated = format!("worst case: {cases} calibrated case");
    lines.iter().any(|l| l.contains(&calibrated))
}

/// Whether a round measured anything, however bad its score: each of
/// `cases` is calibrated and ended, each had a triage job, and the
/// commands of every job in the scores were searched. `lines` is what the
/// command printed, `search` its stage's search, `scores` the measured
/// agent's lines. A case the model ended early is a result; `Err` says
/// what is not.
pub(crate) fn measured(
    cases: &[&str],
    lines: &[String],
    search: &str,
    scores: &Lines,
) -> Result<(), String> {
    if !all_calibrated(cases.len(), lines) {
        return Err(format!("not {} calibrated cases", cases.len()));
    }
    let has = |case: &str, start: &str| {
        scores
            .get(case)
            .is_some_and(|lines| lines.iter().any(|l| l.starts_with(start)))
    };
    for case in cases {
        if !has(case, "end ") {
            return Err(format!("{case} was not measured"));
        }
        if !has(case, "job triage: ") {
            return Err(format!("{case} had no triage job"));
        }
    }
    for kind in kinds() {
        let job = format!("job {kind}: ");
        let paid = scores
            .values()
            .flatten()
            .filter(|l| l.starts_with(&job))
            .count();
        let line = format!("searched {kind} jobs: {paid}");
        if !search.lines().any(|l| l == line) {
            return Err(format!("{paid} paid {kind} jobs, not all of them searched"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;

    use boneli_cli::wire::Seams;
    use boneli_git_cli::case_repository::working_tree_root;
    use boneli_private_dir::existing::open_existing;

    use super::*;
    use crate::case_build::{names, private};
    use crate::support::Scratch;

    /// A private directory outside a [`Scratch`], removed on drop.
    struct Made(PathBuf);

    impl Made {
        fn new(dir: PathBuf) -> Made {
            private(&dir);
            Made(dir)
        }
    }

    impl Drop for Made {
        fn drop(&mut self) {
            let removed = boneli_private_dir::remove_tree(&self.0);
            if !std::thread::panicking() {
                removed.expect("remove the test's directory");
            }
        }
    }

    #[test]
    fn a_paid_round_keeps_its_evidence_in_an_empty_private_directory_outside() {
        let git = Seams::production().expect("the production wiring").git;
        let base = Scratch::new();
        let at = |name: &str| base.path().join(name);
        for name in ["cases", "out", "open", "full"] {
            private(&at(name));
        }
        let cases = at("cases");
        let refused = |path: &Path| open(&git, &cases, path).expect_err("refused");
        assert_eq!(open(&git, &cases, &at("out")), Ok(at("out")));
        assert!(at("out").join("lock").is_file(), "nothing was written");

        fs::write(at("full").join("x"), b"").expect("write");
        assert_eq!(refused(&at("full")), "it is not empty");
        assert!(refused(&at("missing")).contains("cannot be listed"));
        fs::set_permissions(at("open"), fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(refused(&at("open")).contains("0700"));
        fs::set_permissions(at("open"), fs::Permissions::from_mode(0o700)).expect("chmod");
        symlink(at("open"), at("link")).expect("symlink");
        assert!(refused(&at("link")).contains("symlink"));
        private(&cases.join("inside"));
        assert!(refused(&cases.join("inside")).contains("one inside the other"));

        let mut trees = vec![env!("CARGO_TARGET_TMPDIR")];
        let package = env!("CARGO_MANIFEST_DIR");
        match working_tree_root(&git, Path::new(package)).expect("the source tree") {
            Some(_) => trees.push(package),
            None => println!(
                "bench e2e: the source tree is in no git working tree, so no rule names it: \
                 only the target directory is tried"
            ),
        }
        let name = format!("kept-{}", std::process::id());
        for tree in trees {
            let inside = Made::new(Path::new(tree).join(&name));
            let why = refused(&inside.0);
            assert!(why.contains("lies inside"), "{why}");
            assert_eq!(names(&inside.0), [""; 0], "it stayed empty");
        }
    }

    /// The lock of a try that was refused after [`open`] is no evidence.
    /// Anything else in the directory may be, and every other rule holds
    /// for the second try as for the first.
    #[test]
    fn a_retry_takes_a_directory_that_holds_only_the_lock() {
        let git = Seams::production().expect("the production wiring").git;
        let base = Scratch::new();
        let cases = base.path().join("cases");
        private(&cases);
        let tried = |dir: PathBuf| {
            private(&dir);
            assert_eq!(names(&dir), [""; 0]);
            fs::write(dir.join("lock"), b"").expect("write");
            dir
        };
        let refused = |path: &Path| open(&git, &cases, path).expect_err("refused");

        let out = base.path().join("out");
        private(&out);
        for _ in 0..3 {
            assert_eq!(open(&git, &cases, &out), Ok(out.clone()));
            assert_eq!(names(&out), ["lock"]);
        }

        type Change = fn(&Path);
        let rows: [(&str, Change); 9] = [
            ("a round beside it", |dir| private(&dir.join(ROUND))),
            ("a stage's file beside it", |dir| {
                fs::write(dir.join("paid.stdout"), b"").expect("write");
            }),
            // The other order: a listing gives the newest first, or not.
            ("an older file beside it", |dir| {
                fs::remove_file(dir.join("lock")).expect("remove");
                fs::write(dir.join("paid.stdout"), b"").expect("write");
                fs::write(dir.join("lock"), b"").expect("write");
            }),
            ("another name", |dir| {
                fs::rename(dir.join("lock"), dir.join("x")).expect("rename");
            }),
            ("a link to an empty file", |dir| {
                let empty = dir.with_extension("empty");
                fs::rename(dir.join("lock"), &empty).expect("rename");
                symlink(empty, dir.join("lock")).expect("symlink");
            }),
            ("a link to nothing", |dir| {
                fs::remove_file(dir.join("lock")).expect("remove");
                symlink("missing", dir.join("lock")).expect("symlink");
            }),
            ("a directory", |dir| {
                fs::remove_file(dir.join("lock")).expect("remove");
                private(&dir.join("lock"));
            }),
            // Empty like the lock, and no regular file.
            ("a socket", |dir| {
                fs::remove_file(dir.join("lock")).expect("remove");
                UnixListener::bind(dir.join("lock")).expect("bind");
            }),
            ("a byte in it", |dir| {
                fs::write(dir.join("lock"), b"1").expect("write");
            }),
        ];
        for (n, (what, change)) in rows.into_iter().enumerate() {
            let dir = tried(base.path().join(format!("row-{n}")));
            change(&dir);
            let before = names(&dir);
            assert_eq!(refused(&dir), "it is not empty", "{what}");
            assert_eq!(names(&dir), before, "{what}");
        }

        let held = tried(base.path().join("held"));
        let lock = open_existing(&held, &[])
            .expect("the directory")
            .take_lock()
            .expect("the lock");
        let why = refused(&held);
        assert!(why.starts_with("--out "), "{why}");
        drop(lock);
        assert_eq!(open(&git, &cases, &held), Ok(held));

        let wide = tried(base.path().join("wide"));
        fs::set_permissions(&wide, fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(refused(&wide).contains("0700"));
        let inside = tried(cases.join("inside"));
        assert!(refused(&inside).contains("one inside the other"));
    }

    #[test]
    fn a_paid_stage_claims_its_directory_once() {
        let git = Seams::production().expect("the production wiring").git;
        let base = Scratch::new();
        let [cases, out] = ["cases", "out"].map(|name| base.path().join(name));
        private(&cases);
        private(&out);
        // Two tries that both came past the check before one of them paid.
        for _ in 0..2 {
            assert_eq!(open(&git, &cases, &out), Ok(out.clone()));
        }
        assert_eq!(claim(&out, "paid"), Ok(()));
        let file = out.join("paid.stdout");
        let mode = fs::metadata(&file).expect("the claim").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::write(&file, b"what was paid for").expect("write");
        let why = claim(&out, "paid").expect_err("a second claim");
        assert!(why.contains("cannot claim it"), "{why}");
        assert_eq!(fs::read(&file).expect("read"), b"what was paid for");
        assert_eq!(
            open(&git, &cases, &out),
            Err(String::from("it is not empty"))
        );
    }

    #[test]
    fn a_kept_file_with_the_token_is_named_and_removed() {
        let base = Scratch::new();
        let deep = base.path().join("round-1");
        private(&deep);
        base.file("clean", b"nothing");
        base.file("paid.log", b"a line with invented-secret in it");
        fs::write(deep.join("evidence"), b"\xffinvented-secret").expect("write");
        let mut bad = purge(base.path(), "invented-secret");
        bad.sort();
        assert_eq!(
            bad,
            [
                "paid.log: held the token, removed",
                "round-1/evidence: held the token, removed",
            ]
        );
        assert!(!base.path().join("paid.log").exists());
        assert!(!deep.join("evidence").exists());
        assert!(base.path().join("clean").exists());
        assert_eq!(purge(base.path(), "invented-secret"), [""; 0]);
    }

    #[test]
    fn a_bad_score_is_a_measurement_and_an_empty_round_is_none() {
        let cases = ["a", "b"];
        let printed = |n: usize| vec![format!("bench: worst case: {n} calibrated cases, 3 of 4")];
        let scores = |a: &[&str], b: &[&str]| -> Lines {
            [("a", a), ("b", b)]
                .into_iter()
                .map(|(case, lines)| {
                    let lines = lines.iter().map(|l| String::from(*l)).collect();
                    (String::from(case), lines)
                })
                .collect()
        };
        let search = |ran: &[&str]| {
            let ran: Vec<String> = ran.iter().map(|r| String::from(*r)).collect();
            coverage(&ran).join("\n")
        };
        let (end, triage) = ("end needs-information", "job triage: 5 µUSD, models m");
        let judged = |n: usize, scores: &Lines, ran: &[&str]| {
            measured(&cases, &printed(n), &search(ran), scores)
        };

        // The model asked questions on both cases: a miss, and measured.
        let asked = scores(&[end, triage], &[end, triage]);
        assert_eq!(judged(2, &asked, &["triage", "triage"]), Ok(()));
        let told = search(&["triage", "triage"]);
        assert!(told.contains("searched triage jobs: 2"), "{told}");
        for kind in ["write_reproduction", "analyze_root_cause", "write_fix"] {
            assert!(told.contains(&format!("no {kind} job ran")), "{told}");
        }

        let why = |got: Result<(), String>| got.expect_err("no measurement");
        let both = ["triage", "triage"];
        assert!(all_calibrated(3, &printed(3)));
        assert!(all_calibrated(
            1,
            &[String::from("bench: worst case: 1 calibrated case, 1 of 1")]
        ));
        for n in [0, 1, 2, 4, 13, 30] {
            assert!(!all_calibrated(3, &printed(n)), "{n} for 3");
        }
        assert!(!all_calibrated(3, &[]));
        let unchecked = "bench: the round's limit was not checked: no job cap in the configuration";
        assert!(!all_calibrated(3, &[String::from(unchecked)]));
        assert!(why(judged(1, &asked, &both)).contains("calibrated"));
        let left_out = scores(&[end, triage], &["excluded before-cutoff"]);
        assert_eq!(why(judged(2, &left_out, &["triage"])), "b was not measured");
        let unfinished = scores(&[end, triage], &["not finished", triage]);
        assert_eq!(why(judged(2, &unfinished, &both)), "b was not measured");
        let no_job = scores(&[end, triage], &["end rig-failed"]);
        assert_eq!(why(judged(2, &no_job, &["triage"])), "b had no triage job");
        assert!(why(judged(2, &asked, &["triage"])).contains("not all of them searched"));
        let fixed = scores(
            &[end, triage, "job write_fix: 5 µUSD, models m"],
            &[end, triage],
        );
        assert!(why(judged(2, &fixed, &both)).contains("1 paid write_fix jobs"));
    }
}
