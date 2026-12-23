//! What a paid stage leaves, and where: in a directory outside the test's
//! own, so that it is still there when the test passed, failed, panicked
//! or was killed. The round's `--out` is that directory from the start,
//! and the stage's files are written beside it as they come.

use std::fs;
use std::io;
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

/// Opens `path` as the directory that keeps a paid stage: empty, and under
/// the rules `boneli bench` has for its `--out`, the case set `cases`
/// included, and outside the build's target directory. Taking the lock
/// shows that it can be written. It says no path.
pub(crate) fn open(git: &Path, cases: &Path, path: &Path) -> Result<PathBuf, String> {
    let mut entries = fs::read_dir(path).map_err(|e| format!("it cannot be listed: {e}"))?;
    if entries.next().is_some() {
        return Err(String::from("it is not empty"));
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
    let calibrated = format!("worst case: {} calibrated case", cases.len());
    if !lines.iter().any(|l| l.contains(&calibrated)) {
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

    use boneli_cli::wire::Seams;

    use super::*;
    use crate::case_build::private;
    use crate::support::Scratch;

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

        let name = format!("kept-{}", std::process::id());
        for tree in [env!("CARGO_MANIFEST_DIR"), env!("CARGO_TARGET_TMPDIR")] {
            let inside = Path::new(tree).join(&name);
            private(&inside);
            let why = refused(&inside);
            fs::remove_dir(&inside).expect("it stayed empty");
            assert!(why.contains("lies inside"), "{why}");
        }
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
