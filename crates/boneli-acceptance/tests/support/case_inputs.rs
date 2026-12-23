//! The by-hand probe's inputs (ADR-100 D11, ADR-115 D4), named by
//! variables: `BONELI_BENCH_CASES` (the case set), `BONELI_BENCH_WORK`
//! (the work directory, locked) and `BONELI_BENCH_CASE` (one case, or
//! every case). A refusal names the variable and the rule, never a value.
//!
//! A copy of the by-hand build's input rules, which stood in
//! `support::case` until `boneli case build` took the build over
//! (ADR-119) and now live as `boneli-cli`'s `case_dirs` and
//! `private_report`; `bench::probe` is the one user here, and a change
//! to one copy's rules belongs in the other.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use boneli_app::{Cases, CasesError};
use boneli_cases_toml::TomlCases;
use boneli_domain::CaseId;
use boneli_private_dir::existing::MAX_PATH_BYTES;

use super::bench::inputs::{InputError, OutDir, open_outside};

/// The variable that names the case set.
pub const CASES_VAR: &str = "BONELI_BENCH_CASES";
/// The variable that names the work directory.
pub const WORK_VAR: &str = "BONELI_BENCH_WORK";
/// The variable that names the one case to probe; unset or empty for all.
pub const CASE_VAR: &str = "BONELI_BENCH_CASE";

/// How a by-hand probe reads a variable: the process's environment, or a
/// test's own values.
pub type Vars<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// The rule an input breaks. No variant holds a value of the input: a
/// path, an id or a name the operator chose (ADR-100, D11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rule {
    /// The variable is unset or empty.
    Unset,
    /// Longer than [`MAX_PATH_BYTES`].
    TooLong,
    /// Not an absolute path.
    NotAbsolute,
    /// The directory rules of ADR-078 D8 (a directory of mode 0700 owned
    /// by the user, not a symlink, outside the target directory and every
    /// working tree), as their fixed texts give them.
    Directory(&'static str),
    /// The case set and the work directory lie one inside the other.
    InsideTheOther,
    /// Another build holds the work directory's lock.
    Locked,
    /// The directory could not be read.
    Io(ErrorKind),
    /// `TomlCases::open` or `ids` refused the case set: the key and the
    /// adapter's fixed rule text, never the case or entry it names.
    CaseSet { key: String, detail: String },
    /// Not a case id.
    NotCaseId,
    /// No case of the set has this id.
    UnknownId,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rule::Unset => f.write_str("is unset or empty"),
            Rule::TooLong => write!(f, "is longer than {MAX_PATH_BYTES} bytes"),
            Rule::NotAbsolute => f.write_str("is not an absolute path"),
            Rule::Directory(why) => write!(f, "names a directory that {why}"),
            Rule::InsideTheOther => {
                f.write_str("lies inside the other directory of the build, or holds it")
            }
            Rule::Locked => f.write_str("is locked by another build"),
            Rule::Io(kind) => write!(f, "cannot be read: {kind:?}"),
            Rule::CaseSet { key, detail } => write!(f, "is refused as a case set: {key}: {detail}"),
            Rule::NotCaseId => f.write_str(
                "is not a case id (1 to 64 bytes of a-z, 0-9 and -, a letter or digit at \
                 either end)",
            ),
            Rule::UnknownId => f.write_str("names no case of the set"),
        }
    }
}

/// An input refused: the variable and the rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseInputError {
    pub var: &'static str,
    pub rule: Rule,
}

impl fmt::Display for CaseInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.var, self.rule)
    }
}

fn refused(var: &'static str, rule: Rule) -> CaseInputError {
    CaseInputError { var, rule }
}

/// The by-hand probe's inputs, checked: the case set open, the work
/// directory locked.
pub struct Inputs {
    pub cases: TomlCases,
    /// The case set, resolved.
    pub cases_dir: PathBuf,
    /// The work directory, its lock held until this drops.
    pub work: OutDir,
    /// The ids, ascending: the one `BONELI_BENCH_CASE` names, or every
    /// case of the set.
    pub ids: Vec<CaseId>,
}

/// A path variable: set, not empty, at most [`MAX_PATH_BYTES`] bytes,
/// absolute.
pub fn path_var(get: Vars<'_>, var: &'static str) -> Result<PathBuf, CaseInputError> {
    let value = get(var)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| refused(var, Rule::Unset))?;
    if value.as_encoded_bytes().len() > MAX_PATH_BYTES {
        return Err(refused(var, Rule::TooLong));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(refused(var, Rule::NotAbsolute));
    }
    Ok(path)
}

/// The optional case id: unset or empty for every case.
pub fn case_var(get: Vars<'_>) -> Result<Option<CaseId>, CaseInputError> {
    let Some(value) = get(CASE_VAR).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    value
        .to_str()
        .and_then(|v| CaseId::parse(v).ok())
        .map(Some)
        .ok_or_else(|| refused(CASE_VAR, Rule::NotCaseId))
}

/// The case set's directory rules, ADR-078 D8's out-directory rules
/// without the lock: a directory of mode 0700 owned by the user, not a
/// symlink, and resolved outside `target` and every working tree of
/// `checkout`'s repository. Returns it resolved.
pub fn case_set_dir(path: &Path, checkout: &Path, target: &Path) -> Result<PathBuf, Rule> {
    open_outside(path, checkout, target)
        .map(|dir| dir.path().to_path_buf())
        .map_err(work_rule)
}

/// The rule of `OutDir::open`'s and `open_outside`'s error.
fn work_rule(error: InputError) -> Rule {
    match error {
        InputError::OutDir { why } => Rule::Directory(why),
        InputError::Locked => Rule::Locked,
        InputError::Io(kind) => Rule::Io(kind),
        _ => Rule::Directory("is refused"),
    }
}

/// A `CasesError` of the set as a rule: its key and fixed detail only.
fn case_set_rule(error: CasesError) -> Rule {
    match error {
        CasesError::Invalid { key, detail, .. } | CasesError::Storage { key, detail, .. } => {
            Rule::CaseSet { key, detail }
        }
        CasesError::UnknownId(_) => Rule::UnknownId,
        CasesError::Stale(_)
        | CasesError::AlreadyBuilt(_)
        | CasesError::NotBuilt(_)
        | CasesError::AlreadyProbed(_) => Rule::CaseSet {
            key: String::from("case"),
            detail: String::from("unexpected answer"),
        },
    }
}

/// Reads and checks the inputs of ADR-100 D11 in this order: each
/// variable's presence and form (`BONELI_BENCH_CASES`,
/// `BONELI_BENCH_WORK`, then `BONELI_BENCH_CASE`), before any file is
/// read; the case set's directory rules; the work directory's (ADR-078
/// D8's out-directory rules and its lock); neither inside the other;
/// `TomlCases::open` and `ids`; the one id the set must hold.
pub fn open_inputs(
    get: Vars<'_>,
    checkout: &Path,
    target: &Path,
) -> Result<Inputs, CaseInputError> {
    let cases = path_var(get, CASES_VAR)?;
    let work = path_var(get, WORK_VAR)?;
    let only = case_var(get)?;
    let cases_dir =
        case_set_dir(&cases, checkout, target).map_err(|rule| refused(CASES_VAR, rule))?;
    let work =
        OutDir::open(&work, checkout, target).map_err(|e| refused(WORK_VAR, work_rule(e)))?;
    if work.path().starts_with(&cases_dir) || cases_dir.starts_with(work.path()) {
        return Err(refused(WORK_VAR, Rule::InsideTheOther));
    }
    let set = TomlCases::open(&cases_dir).map_err(|e| refused(CASES_VAR, case_set_rule(e)))?;
    let mut ids = set
        .ids()
        .map_err(|e| refused(CASES_VAR, case_set_rule(e)))?;
    if let Some(only) = only {
        if !ids.contains(&only) {
            return Err(refused(CASE_VAR, Rule::UnknownId));
        }
        ids = vec![only];
    }
    Ok(Inputs {
        cases: set,
        cases_dir,
        work,
        ids,
    })
}

/// `<prefix>-<n>.txt` in `work`, `n` one above the highest of that
/// prefix there: the probe's private report is `probe` (`bench::probe`).
pub fn next_numbered(work: &Path, prefix: &str) -> PathBuf {
    let start = format!("{prefix}-");
    let highest = fs::read_dir(work)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| {
                    e.file_name()
                        .to_str()
                        .and_then(|n| n.strip_prefix(start.as_str()))
                        .and_then(|n| n.strip_suffix(".txt"))
                        .and_then(|n| n.parse::<u32>().ok())
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    work.join(format!("{prefix}-{}.txt", highest + 1))
}

/// Writes the private report, a new file of mode 0600.
pub fn write_report(path: &Path, lines: &[String]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|e| panic!("the report: {:?}", e.kind()));
    let mut text = lines.join("\n");
    text.push('\n');
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_data())
        .unwrap_or_else(|e| panic!("the report: {:?}", e.kind()));
}
