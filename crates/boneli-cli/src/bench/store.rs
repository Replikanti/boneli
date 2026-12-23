//! The private files of a benchmark run (ADR-119, D6): a new directory
//! `round-<n>` of mode 0700 in the out directory, with a copy of the round
//! file, `scores.txt` and one store per agent.
//!
//! One store per agent and not one per command, because the log and the
//! evidence of a control hold the hidden answers of the cases, and must not
//! lie in the store an operator opens to read the measured runs. The store
//! of `boneli debug` is never touched. No error of this module holds a
//! path.

use std::cell::RefCell;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use boneli_app::{EventStore, Evidence, RoundAgent};
use boneli_store_fs::FsStore;

use crate::private_report::one_line;

/// The copy of the round file.
pub const ROUND_COPY: &str = "round.toml";

/// The file that says which case each ordinal is and how it scored.
pub const SCORES: &str = "scores.txt";

/// Where one agent's runs are kept.
pub trait RoundStore {
    /// The run logs.
    fn events(&self) -> &dyn EventStore;

    /// The evidence.
    fn evidence(&self) -> &dyn Evidence;
}

/// The private files of a run.
pub trait RoundStores {
    /// A new, empty store for the runs of `agent`.
    fn open(&self, agent: RoundAgent) -> Result<Box<dyn RoundStore>, String>;

    /// Adds `lines` to the scores and stores them.
    fn record(&self, lines: &[String]) -> Result<(), String>;

    /// The name of the run's directory in the out directory.
    fn name(&self) -> String;
}

/// `round-<n>` as the directory rule writes it: digits only and no leading
/// zero, so that one number has one name.
fn number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("round-")?;
    let n = digits.parse::<u32>().ok()?;
    (n.to_string() == digits).then_some(n)
}

/// One above the highest `round-<n>` in `out`, whatever is there under
/// that name, a file too.
fn next_round(out: &Path) -> Result<u32, ErrorKind> {
    let mut highest = 0_u32;
    for entry in fs::read_dir(out).map_err(|e| e.kind())? {
        let name = entry.map_err(|e| e.kind())?.file_name();
        highest = highest.max(name.to_str().and_then(number).unwrap_or(0));
    }
    highest.checked_add(1).ok_or(ErrorKind::AlreadyExists)
}

/// A new file of mode 0600.
fn create_private(path: &Path) -> Result<File, ErrorKind> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| e.kind())
}

/// The directory of one run.
#[derive(Debug)]
pub struct RoundDir {
    path: PathBuf,
    name: String,
    scores: RefCell<File>,
}

impl RoundDir {
    /// Makes the next `round-<n>` in `out` with a copy of `round_file` and
    /// an empty `scores.txt`. It never opens a directory that is there: the
    /// caller holds the lock of `out`, and a name taken all the same is an
    /// error.
    pub fn create(out: &Path, round_file: &[u8]) -> Result<RoundDir, ErrorKind> {
        let name = format!("round-{}", next_round(out)?);
        let path = out.join(&name);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| e.kind())?;
        let mut copy = create_private(&path.join(ROUND_COPY))?;
        copy.write_all(round_file).map_err(|e| e.kind())?;
        copy.sync_data().map_err(|e| e.kind())?;
        let scores = create_private(&path.join(SCORES))?;
        Ok(RoundDir {
            path,
            name,
            scores: RefCell::new(scores),
        })
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl RoundStores for RoundDir {
    fn open(&self, agent: RoundAgent) -> Result<Box<dyn RoundStore>, String> {
        let root = self.path.join(agent.name());
        let store = FsStore::open(&root).map_err(|e| e.to_string())?;
        Ok(Box::new(AgentStore(store)))
    }

    /// Each round's lines are on the disk before the next round starts, so
    /// a run that dies keeps the rounds it had.
    fn record(&self, lines: &[String]) -> Result<(), String> {
        let mut text = String::new();
        for line in lines {
            text.push_str(&one_line(line));
            text.push('\n');
        }
        let mut scores = self.scores.borrow_mut();
        scores
            .write_all(text.as_bytes())
            .and_then(|()| scores.sync_data())
            .map_err(|e| e.kind().to_string())
    }

    fn name(&self) -> String {
        self.name.clone()
    }
}

struct AgentStore(FsStore);

impl RoundStore for AgentStore {
    fn events(&self) -> &dyn EventStore {
        &self.0
    }

    fn evidence(&self) -> &dyn Evidence {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::work::tests::Scratch;

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path)
            .expect("it works")
            .permissions()
            .mode()
            & 0o7777
    }

    /// Edge case `round_numbers_are_numeric_and_create_only`: the number is
    /// compared as a number, a file takes a name as a directory does, and
    /// only the one spelling of a number counts.
    #[test]
    fn round_numbers_are_numeric_and_create_only() {
        let out = Scratch::new();
        let next = || next_round(out.path()).expect("it works");
        assert_eq!(next(), 1);
        for name in [
            "round-007",
            "round-x",
            "round-+8",
            "round-",
            "Round-9",
            "build-20.txt",
        ] {
            fs::write(out.path().join(name), b"").expect("it works");
        }
        assert_eq!(next(), 1);
        for name in ["round-9", "round-10"] {
            fs::create_dir(out.path().join(name)).expect("it works");
        }
        assert_eq!(next(), 11);
        fs::write(out.path().join("round-11"), b"").expect("it works");
        let dir = RoundDir::create(out.path(), b"x").expect("it works");
        assert_eq!(dir.name(), "round-12");
        assert_eq!(dir.path(), out.path().join("round-12"));
        fs::write(out.path().join(format!("round-{}", u32::MAX)), b"").expect("it works");
        assert_eq!(next_round(out.path()), Err(ErrorKind::AlreadyExists));
    }

    /// Edge case `scores_round_trip`: what is recorded is on the disk as
    /// recorded, round after round, beside the round file's own bytes, for
    /// the operator alone.
    #[test]
    fn scores_round_trip() {
        let out = Scratch::new();
        let dir = RoundDir::create(out.path(), b"format = 1\n").expect("it works");
        dir.record(&[String::from("label a"), String::from("agent oracle")])
            .expect("it works");
        let scores = dir.path().join(SCORES);
        assert_eq!(
            fs::read(&scores).expect("it works"),
            b"label a\nagent oracle\n"
        );
        dir.record(&[String::from("agent decoy")])
            .expect("it works");
        assert_eq!(
            fs::read(&scores).expect("it works"),
            b"label a\nagent oracle\nagent decoy\n"
        );
        let copy = dir.path().join(ROUND_COPY);
        assert_eq!(fs::read(&copy).expect("it works"), b"format = 1\n");
        assert_eq!(mode(dir.path()), 0o700);
        assert_eq!(mode(&scores), 0o600);
        assert_eq!(mode(&copy), 0o600);
    }

    /// Edge case `private_file_escapes_failure_text`: a failure text is
    /// what a workload printed. It makes no line of its own, so it cannot
    /// forge a score.
    #[test]
    fn private_file_escapes_failure_text() {
        let out = Scratch::new();
        let dir = RoundDir::create(out.path(), b"").expect("it works");
        dir.record(&[String::from("case 1: detail: a\ncase 2: fix hit\u{1b}[2J")])
            .expect("it works");
        assert_eq!(
            fs::read_to_string(dir.path().join(SCORES)).expect("it works"),
            "case 1: detail: a\\u{a}case 2: fix hit\\u{1b}[2J\n"
        );
    }

    /// One store per agent, each a directory of its own.
    #[test]
    fn every_agent_has_its_own_store() {
        let out = Scratch::new();
        let dir = RoundDir::create(out.path(), b"").expect("it works");
        for agent in RoundAgent::ALL {
            let store = dir.open(agent).expect("it works");
            store
                .evidence()
                .put(agent.name().as_bytes())
                .expect("it works");
        }
        let mut names: Vec<String> = fs::read_dir(dir.path())
            .expect("it works")
            .map(|e| {
                e.expect("it works")
                    .file_name()
                    .into_string()
                    .expect("it works")
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "decoy",
                "measured",
                "oracle",
                "questions",
                "round.toml",
                "scores.txt"
            ]
        );
    }
}
