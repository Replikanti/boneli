//! The benchmark's private inputs (#15, ADR-078 D4): the run file
//! (`BONELI_BENCH_RUN`), the list (`BONELI_BENCH_LIST`), the out directory
//! (`BONELI_BENCH_OUT`) and the row a run measures (`BONELI_BENCH_ROW`).
//! The run file and the list live in the operator's private repository
//! and are opened under the token file's rules (`open_private`). Every
//! error names the file, the row and the field, never a value: a list's
//! value is a repository the benchmark must not name in public.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use boneli_private_dir::lock::{FileLock, Kind, TakeError};
use boneli_toml::{Limits, Table, Value};

use super::record::{Record, RecordError, RowId, parse_records};
use super::{DRAWN_ROWS, HostClass, HostSettings, LAST_STEP, Salt, SaltError, salted_hash};
use crate::support::private_file::{TokenFileError, open_private};
use boneli_private_dir::secret::SecretFileError;

/// The variable that names the run file.
pub const RUN_VAR: &str = "BONELI_BENCH_RUN";
/// The variable that names the list.
pub const LIST_VAR: &str = "BONELI_BENCH_LIST";
/// The variable that names the out directory.
pub const OUT_VAR: &str = "BONELI_BENCH_OUT";
/// The variable that names the row to run.
pub const ROW_VAR: &str = "BONELI_BENCH_ROW";

/// The run file's cap: its few keys take about 150 bytes, so 4 KiB is
/// room for comments and never a real file's limit.
pub const RUN_FILE_BYTES: usize = 4_096;

/// The list's cap: 18 rows of about 250 bytes each and the header take
/// under 5 KiB; 64 KiB leaves room for comments.
pub const LIST_BYTES: usize = 65_536;

/// The lowest build duration a run file may set: the fixture's
/// (`BUILD_DURATION_MS`, ADR-072 D14), whose pods are the smallest.
pub const MIN_BUILD_DURATION_MS: u64 = 30_000_000;

/// The highest: one day; a larger value is a typo.
pub const MAX_BUILD_DURATION_MS: u64 = 86_400_000;

/// The format version of both files.
const FORMAT: i64 = 1;

/// Where in a file an error is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// The file's top level.
    Top,
    /// A table of the file.
    Table(&'static str),
    /// The list's row at this position (1-based), with its id once read.
    Row { position: usize, id: Option<RowId> },
}

impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            At::Top => f.write_str("the top level"),
            At::Table(name) => write!(f, "[{name}]"),
            At::Row { id: Some(id), .. } => write!(f, "row {id}"),
            At::Row { position, id: None } => write!(f, "row {position}"),
        }
    }
}

/// Why an input was refused. No variant holds a value of the file.
#[derive(Debug, PartialEq, Eq)]
pub enum InputError {
    /// The file breaks the token file's rules.
    File(TokenFileError),
    /// Longer than its cap.
    TooLarge { cap: usize },
    /// Not UTF-8.
    NotUtf8,
    /// Not TOML the reader takes (a float, a date, a duplicate key, ...).
    Toml(boneli_toml::Error),
    /// A field is missing, of another type, or breaks its rule.
    Field {
        at: At,
        field: &'static str,
        why: &'static str,
    },
    /// The list has a number of rows its header does not allow.
    RowCount { rows: usize, why: &'static str },
    /// The screen's counts do not add up.
    Screen { why: &'static str },
    /// The variable is unset or empty.
    Unset,
    /// The variable names no row this harness knows.
    NoSuchRow,
    /// A drawn row needs the list, and `BONELI_BENCH_LIST` is unset.
    NeedsList,
    /// The list holds no row with this id.
    NotListed { row: RowId },
    /// Two inputs name different playbook versions.
    PlaybookMismatch { what: &'static str },
    /// The out directory breaks a rule.
    OutDir { why: &'static str },
    /// Another row holds the out directory's lock.
    Locked,
    /// The out directory could not be read or written.
    Io(std::io::ErrorKind),
    /// A record of `rows.tsv` is refused.
    Records(RecordError),
    /// The list and the run file name different rounds.
    RoundMismatch,
    /// `rows.tsv` holds a record of another round than this run's: each
    /// round has an out directory of its own.
    OtherRound { round: u32 },
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputError::File(e) => write!(f, "the file is refused: {e}"),
            InputError::TooLarge { cap } => write!(f, "larger than {cap} bytes"),
            InputError::NotUtf8 => f.write_str("not UTF-8"),
            InputError::Toml(e) => write!(f, "not TOML this reader takes: {e}"),
            InputError::Field { at, field, why } => write!(f, "{at}: `{field}` {why}"),
            InputError::RowCount { rows, why } => write!(f, "{rows} row(s): {why}"),
            InputError::Screen { why } => write!(f, "[screen]: {why}"),
            InputError::Unset => f.write_str("unset or empty"),
            InputError::NoSuchRow => f.write_str(
                "names no row: `cal-diy`, `documenso` or `p01` to `p18`, nothing around it",
            ),
            InputError::NeedsList => {
                write!(f, "a drawn row needs the list, and {LIST_VAR} is unset")
            }
            InputError::NotListed { row } => write!(f, "the list holds no row {row}"),
            InputError::PlaybookMismatch { what } => {
                write!(f, "the playbook version differs: {what}")
            }
            InputError::OutDir { why } => write!(f, "the out directory {why}"),
            InputError::Locked => f.write_str("another row holds the out directory's lock"),
            InputError::Io(kind) => write!(f, "the out directory: {kind}"),
            InputError::Records(e) => write!(f, "rows.tsv: {e}"),
            InputError::RoundMismatch => {
                f.write_str("the list and the run file name different rounds")
            }
            InputError::OtherRound { round } => write!(
                f,
                "rows.tsv holds a record of round {round}: each round has an out directory of \
                 its own"
            ),
        }
    }
}

/// An input error and the variable whose file or value it is about.
#[derive(Debug, PartialEq, Eq)]
pub struct VarError {
    pub var: &'static str,
    pub error: InputError,
}

impl fmt::Display for VarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.var, self.error)
    }
}

/// The run file (ADR-078 D4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunFile {
    /// The playbook version every row of the run uses.
    pub playbook_version: String,
    /// The round the run belongs to (ADR-078 D3, D9), from 1: the list's
    /// when there is one; every record of the run carries it.
    pub round: u32,
    pub host: HostSettings,
}

/// The screen's counts as the list carries them (ADR-078 D3): numbers
/// only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScreenCounts {
    pub pool: u64,
    pub screened: u64,
    pub excluded: u64,
    pub license: u64,
    pub lockfile: u64,
    pub test_files: u64,
    pub no_postgres: u64,
    pub postgres_image: u64,
    pub other_database: u64,
    pub other_service: u64,
    pub runner: u64,
    pub undetermined: u64,
}

impl ScreenCounts {
    /// The ten skip counts, by name, in the screen's order.
    pub fn skips(&self) -> [(&'static str, u64); 10] {
        [
            ("excluded", self.excluded),
            ("license", self.license),
            ("lockfile", self.lockfile),
            ("test_files", self.test_files),
            ("no_postgres", self.no_postgres),
            ("postgres_image", self.postgres_image),
            ("other_database", self.other_database),
            ("other_service", self.other_service),
            ("runner", self.runner),
            ("undetermined", self.undetermined),
        ]
    }
}

/// One drawn row of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrawnRow {
    pub id: RowId,
    pub owner: String,
    pub name: String,
    /// The owner and name the pool listed the repository under, when it
    /// was renamed before its screen (ADR-078 D10): the draw ordered it by
    /// these. `None` when they are `owner` and `name`.
    pub listed: Option<(String, String)>,
    /// 40 lowercase hex characters.
    pub commit: String,
    pub step: u8,
    pub other_images: u64,
}

impl DrawnRow {
    pub fn url(&self) -> String {
        format!("https://github.com/{}/{}", self.owner, self.name)
    }

    /// The owner and name the draw ordered the row by.
    pub fn drawn_as(&self) -> (&str, &str) {
        self.listed
            .as_ref()
            .map_or((&self.owner, &self.name), |(o, n)| (o, n))
    }
}

/// The list (ADR-078 D4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    /// The draw's round: 1 for the first playbook version's draw, one
    /// more for each later one (ADR-078 D9), at most the rounds
    /// `DRAW_COMMITMENTS` holds.
    pub round: u32,
    /// The round's draw salt, checked against that round's commitment; a
    /// secret until the round's aggregate is published.
    pub salt: Salt,
    /// The draw date, `YYYY-MM-DD`.
    pub drawn: String,
    pub playbook_version: String,
    /// The playbook versions of rounds 1 to `round - 1`, in order, as
    /// their published aggregates name them; empty in round 1. A round is
    /// tied to its version (ADR-078 D9): it names a version none of them
    /// is, or states why not.
    pub earlier_versions: Vec<String>,
    /// Why this round draws again under a version an earlier round
    /// named: one line of printable ASCII, published with the aggregate.
    /// `None` when the version is new.
    pub same_version_because: Option<String>,
    pub step: u8,
    pub exhausted: bool,
    pub screen: ScreenCounts,
    pub rows: Vec<DrawnRow>,
}

impl List {
    /// The drawn row `id`, if the list holds it.
    pub fn row(&self, id: RowId) -> Option<&DrawnRow> {
        self.rows.iter().find(|r| r.id == id)
    }

    /// Refuses a list whose draw date is not `date`
    /// (`BONELI_BENCH_DRAW_DATE`).
    pub fn drawn_on(&self, date: &str) -> Result<(), InputError> {
        if self.drawn == date {
            Ok(())
        } else {
            Err(field(At::Top, "drawn", "is not BONELI_BENCH_DRAW_DATE"))
        }
    }
}

/// Reads a private file: the token file's rules, at most `cap` bytes,
/// UTF-8.
pub fn read_private(path: &Path, cap: usize) -> Result<String, InputError> {
    let file = open_private(path).map_err(InputError::File)?;
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| InputError::File(TokenFileError::File(SecretFileError::Io(e.kind()))))?;
    if bytes.len() > cap {
        return Err(InputError::TooLarge { cap });
    }
    String::from_utf8(bytes).map_err(|_| InputError::NotUtf8)
}

fn parse_toml(text: &str, cap: usize) -> Result<Table, InputError> {
    let limits = Limits::new(cap, 8).expect("valid limits");
    boneli_toml::parse(text.as_bytes(), &limits).map_err(InputError::Toml)
}

fn field(at: At, field: &'static str, why: &'static str) -> InputError {
    InputError::Field { at, field, why }
}

/// Refuses a key of `table` outside `keys`, without naming it: a key may be
/// anything the file holds.
fn only(table: &Table, keys: &[&str], at: At) -> Result<(), InputError> {
    match table.iter().find(|(k, _)| !keys.contains(k)) {
        Some(_) => Err(field(at, "a key", "is not part of the format")),
        None => Ok(()),
    }
}

fn get<'t>(table: &'t Table, key: &'static str, at: At) -> Result<&'t Value, InputError> {
    table.get(key).ok_or_else(|| field(at, key, "is missing"))
}

fn string<'t>(table: &'t Table, key: &'static str, at: At) -> Result<&'t str, InputError> {
    get(table, key, at)?
        .as_str()
        .ok_or_else(|| field(at, key, "is not a string"))
}

fn integer(table: &Table, key: &'static str, at: At) -> Result<u64, InputError> {
    let value = get(table, key, at)?
        .as_integer()
        .ok_or_else(|| field(at, key, "is not an integer"))?;
    u64::try_from(value).map_err(|_| field(at, key, "is negative"))
}

fn boolean(table: &Table, key: &'static str, at: At) -> Result<bool, InputError> {
    get(table, key, at)?
        .as_bool()
        .ok_or_else(|| field(at, key, "is not a boolean"))
}

fn table<'t>(table: &'t Table, key: &'static str, at: At) -> Result<&'t Table, InputError> {
    match get(table, key, at)? {
        Value::Table(t) => Ok(t),
        _ => Err(field(at, key, "is not a table")),
    }
}

fn format_one(top: &Table) -> Result<(), InputError> {
    match get(top, "format", At::Top)?.as_integer() {
        Some(FORMAT) => Ok(()),
        _ => Err(field(At::Top, "format", "is not 1")),
    }
}

fn lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `sha256-<16 lowercase hex>`, the form `playbook_version` gives.
pub fn is_playbook_version(text: &str) -> bool {
    text.strip_prefix("sha256-")
        .is_some_and(|h| h.len() == 16 && lower_hex(h))
}

/// Parses a run file's text.
pub fn parse_run_file(text: &str) -> Result<RunFile, InputError> {
    let top = parse_toml(text, RUN_FILE_BYTES)?;
    only(&top, &["format", "agent", "host"], At::Top)?;
    format_one(&top)?;
    let agent_at = At::Table("agent");
    let agent = table(&top, "agent", At::Top)?;
    only(agent, &["playbook_version", "round"], agent_at)?;
    let playbook_version = string(agent, "playbook_version", agent_at)?;
    let round = u32::try_from(integer(agent, "round", agent_at)?)
        .ok()
        .filter(|r| *r >= 1)
        .ok_or_else(|| field(agent_at, "round", "is not a round from 1 to 2^32 - 1"))?;
    if !is_playbook_version(playbook_version) {
        return Err(field(
            agent_at,
            "playbook_version",
            "is not sha256-<16 lowercase hex>",
        ));
    }
    let host_at = At::Table("host");
    let host = table(&top, "host", At::Top)?;
    only(host, &["class", "build_duration_ms"], host_at)?;
    let class = HostClass::parse(string(host, "class", host_at)?)
        .ok_or_else(|| field(host_at, "class", "is not \"dev\" or \"vm\""))?;
    let build_duration_ms = integer(host, "build_duration_ms", host_at)?;
    if !(MIN_BUILD_DURATION_MS..=MAX_BUILD_DURATION_MS).contains(&build_duration_ms) {
        return Err(field(
            host_at,
            "build_duration_ms",
            "is outside [30000000, 86400000]",
        ));
    }
    Ok(RunFile {
        playbook_version: playbook_version.to_owned(),
        round,
        host: HostSettings {
            class,
            build_duration_ms,
        },
    })
}

/// Reads the run file at `path` under the token file's rules.
pub fn read_run_file(path: &Path) -> Result<RunFile, InputError> {
    parse_run_file(&read_private(path, RUN_FILE_BYTES)?)
}

/// `YYYY-MM-DD`, a day of the Gregorian calendar.
fn is_date(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        let s = &text[r];
        s.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| s.parse().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// The owner and name of a repository URL in its one canonical form,
/// `https://github.com/<owner>/<name>`: owner `[A-Za-z0-9-]{1,39}`, name
/// `[A-Za-z0-9._-]{1,100}`, not `.` or `..` and not ending in `.git`.
pub fn github_repository(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://github.com/")?;
    let (owner, name) = rest.split_once('/')?;
    let owner_ok = (1..=39).contains(&owner.len())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let name_ok = (1..=100).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "."
        && name != ".."
        && !name.to_ascii_lowercase().ends_with(".git");
    (owner_ok && name_ok).then_some((owner, name))
}

/// The key two repositories are the same by: GitHub's names are ASCII
/// case-insensitive.
fn same_key(owner: &str, name: &str) -> String {
    format!("{owner}/{name}").to_ascii_lowercase()
}

/// Parses a list's text. `public` holds the owner and name of the public
/// rows, which no drawn row may be; `commitments` holds each round's
/// commitment to its draw salt (`DRAW_COMMITMENTS`, or a test's own).
pub fn parse_list(
    text: &str,
    public: &[(String, String)],
    commitments: &[&str],
) -> Result<List, InputError> {
    let top = parse_toml(text, LIST_BYTES)?;
    only(
        &top,
        &[
            "format",
            "round",
            "salt",
            "drawn",
            "playbook_version",
            "earlier_versions",
            "same_version_because",
            "step",
            "exhausted",
            "screen",
            "row",
        ],
        At::Top,
    )?;
    format_one(&top)?;
    // A round without a commitment here was never committed before its
    // draw, so its salt proves nothing (D3).
    let no_round = || field(At::Top, "round", "names no round of DRAW_COMMITMENTS");
    let round = u32::try_from(integer(&top, "round", At::Top)?).map_err(|_| no_round())?;
    let commitment = round
        .checked_sub(1)
        .and_then(|k| commitments.get(usize::try_from(k).ok()?))
        .ok_or_else(no_round)?;
    let salt = Salt::parse(string(&top, "salt", At::Top)?, commitment).map_err(|e| {
        field(
            At::Top,
            "salt",
            match e {
                SaltError::Form => "is not 64 lowercase hex characters",
                SaltError::Commitment => {
                    "does not hash to its round's commitment in DRAW_COMMITMENTS"
                }
            },
        )
    })?;
    let drawn = string(&top, "drawn", At::Top)?;
    if !is_date(drawn) {
        return Err(field(At::Top, "drawn", "is not a YYYY-MM-DD date"));
    }
    let playbook_version = string(&top, "playbook_version", At::Top)?;
    if !is_playbook_version(playbook_version) {
        return Err(field(
            At::Top,
            "playbook_version",
            "is not sha256-<16 lowercase hex>",
        ));
    }
    let (earlier_versions, same_version_because) = round_versions(&top, round, playbook_version)?;
    let step = integer(&top, "step", At::Top)?;
    if step > u64::from(LAST_STEP) {
        return Err(field(At::Top, "step", "is not 0, 1 or 2"));
    }
    let step = step as u8;
    let exhausted = boolean(&top, "exhausted", At::Top)?;
    if exhausted && step != LAST_STEP {
        return Err(field(
            At::Top,
            "exhausted",
            "is true before the last fallback step",
        ));
    }
    let screen = screen_counts(table(&top, "screen", At::Top)?)?;
    let rows = match top.get("row") {
        None => Vec::new(),
        Some(Value::Array(items)) => items.as_slice().to_vec(),
        Some(_) => return Err(field(At::Top, "row", "is not an array of tables")),
    };
    match (exhausted, rows.len()) {
        (false, DRAWN_ROWS) => {}
        (false, n) => {
            return Err(InputError::RowCount {
                rows: n,
                why: "a list that is not exhausted holds exactly 18",
            });
        }
        (true, n) if n < DRAWN_ROWS => {}
        (true, n) => {
            return Err(InputError::RowCount {
                rows: n,
                why: "an exhausted list holds fewer than 18",
            });
        }
    }
    let public: Vec<String> = public.iter().map(|(o, n)| same_key(o, n)).collect();
    let mut seen: Vec<String> = Vec::new();
    let mut seen_listed: Vec<String> = Vec::new();
    let mut out: Vec<DrawnRow> = Vec::new();
    for (k, item) in rows.iter().enumerate() {
        let position = k + 1;
        let mut at = At::Row { position, id: None };
        let Value::Table(row) = item else {
            return Err(field(at, "row", "is not a table"));
        };
        only(
            row,
            &["id", "url", "listed", "commit", "step", "other_images"],
            at,
        )?;
        let id = RowId::parse(string(row, "id", at)?)
            .filter(|id| *id == RowId::Drawn(position as u8))
            .ok_or_else(|| field(at, "id", "is not the p01 to p18 of its position"))?;
        at = At::Row {
            position,
            id: Some(id),
        };
        let (owner, name) = github_repository(string(row, "url", at)?)
            .ok_or_else(|| field(at, "url", "is not https://github.com/<owner>/<name>"))?;
        // The pool's name of a repository renamed before its screen.
        let listed = match row.get("listed") {
            None => None,
            Some(_) => {
                let url = format!("https://github.com/{}", string(row, "listed", at)?);
                let (o, n) = github_repository(&url)
                    .filter(|(o, n)| same_key(o, n) != same_key(owner, name))
                    .ok_or_else(|| {
                        field(at, "listed", "is not another <owner>/<name> than the url's")
                    })?;
                Some((o.to_owned(), n.to_owned()))
            }
        };
        let commit = string(row, "commit", at)?;
        if commit.len() != 40 || !lower_hex(commit) {
            return Err(field(at, "commit", "is not 40 lowercase hex characters"));
        }
        let row_step = integer(row, "step", at)?;
        if row_step > u64::from(step) {
            return Err(field(at, "step", "is above the list's step"));
        }
        let row_step = row_step as u8;
        let other_images = integer(row, "other_images", at)?;
        let key = same_key(owner, name);
        if public.contains(&key) {
            return Err(field(at, "url", "is a public row's repository"));
        }
        if seen.contains(&key) {
            return Err(field(at, "url", "names a repository of an earlier row"));
        }
        let drawn_row = DrawnRow {
            id,
            owner: owner.to_owned(),
            name: name.to_owned(),
            listed,
            commit: commit.to_owned(),
            step: row_step,
            other_images,
        };
        let (listed_owner, listed_name) = drawn_row.drawn_as();
        let listed_key = same_key(listed_owner, listed_name);
        if drawn_row.listed.is_some() && public.contains(&listed_key) {
            return Err(field(at, "listed", "is a public row's repository"));
        }
        if seen_listed.contains(&listed_key) {
            return Err(field(at, "listed", "is the listed name of an earlier row"));
        }
        if let Some(before) = out.last() {
            let (o, n) = before.drawn_as();
            let in_order = before.step < row_step
                || (before.step == row_step
                    && salted_hash(&salt, o, n) < salted_hash(&salt, listed_owner, listed_name));
            if !in_order {
                return Err(field(
                    at,
                    "url",
                    "breaks the draw order (step, then salted hash)",
                ));
            }
        }
        seen.push(key);
        seen_listed.push(listed_key);
        out.push(drawn_row);
    }
    let skipped: u64 = screen.skips().iter().map(|(_, n)| n).sum();
    if screen.screened != out.len() as u64 + skipped {
        return Err(InputError::Screen {
            why: "`screened` is not the rows plus the ten skip counts",
        });
    }
    if screen.screened > screen.pool {
        return Err(InputError::Screen {
            why: "`screened` is above `pool`",
        });
    }
    if exhausted && screen.screened != screen.pool {
        return Err(InputError::Screen {
            why: "an exhausted list screened the whole pool",
        });
    }
    Ok(List {
        round,
        salt,
        drawn: drawn.to_owned(),
        playbook_version: playbook_version.to_owned(),
        earlier_versions,
        same_version_because,
        step,
        exhausted,
        screen,
        rows: out,
    })
}

/// The longest `same_version_because`, in bytes.
pub const REASON_BYTES: usize = 200;

/// The tie of a round to its playbook version (ADR-078 D9): round 1 names
/// no earlier version; round `n` names the `n - 1` versions of the rounds
/// before it, and states why (`same_version_because`) exactly when its own
/// version is one of them. A second draw under one version would let a
/// draw be repeated until it suits; the reason is published with the
/// aggregate, so the repeat is stated where the result is.
fn round_versions(
    top: &Table,
    round: u32,
    version: &str,
) -> Result<(Vec<String>, Option<String>), InputError> {
    let earlier: Vec<String> = match top.get("earlier_versions") {
        None => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| match v {
                Value::String(v) if is_playbook_version(v) => Ok(v.clone()),
                _ => Err(field(
                    At::Top,
                    "earlier_versions",
                    "holds an entry that is not sha256-<16 lowercase hex>",
                )),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => {
            return Err(field(
                At::Top,
                "earlier_versions",
                "is not an array of strings",
            ));
        }
    };
    if u64::try_from(earlier.len()).ok() != Some(u64::from(round) - 1) {
        return Err(field(
            At::Top,
            "earlier_versions",
            "does not name one version for each earlier round",
        ));
    }
    let repeats = earlier.iter().any(|v| v == version);
    let because = match top.get("same_version_because") {
        None => None,
        Some(Value::String(because)) => Some(because.clone()),
        Some(_) => {
            return Err(field(At::Top, "same_version_because", "is not a string"));
        }
    };
    match (&because, repeats) {
        (None, false) => {}
        (None, true) => {
            return Err(field(
                At::Top,
                "playbook_version",
                "is an earlier round's version, and same_version_because states no reason",
            ));
        }
        (Some(_), false) => {
            return Err(field(
                At::Top,
                "same_version_because",
                "is given for a version no earlier round named",
            ));
        }
        (Some(because), true) => {
            let printable = because.bytes().all(|b| (b' '..=b'~').contains(&b));
            if !printable || because.trim().is_empty() || because.len() > REASON_BYTES {
                return Err(field(
                    At::Top,
                    "same_version_because",
                    "is not one line of 1 to 200 printable ASCII characters",
                ));
            }
        }
    }
    Ok((earlier, because))
}

fn screen_counts(screen: &Table) -> Result<ScreenCounts, InputError> {
    let at = At::Table("screen");
    let keys = [
        "pool",
        "screened",
        "excluded",
        "license",
        "lockfile",
        "test_files",
        "no_postgres",
        "postgres_image",
        "other_database",
        "other_service",
        "runner",
        "undetermined",
    ];
    only(screen, &keys, at)?;
    let counts = ScreenCounts {
        pool: integer(screen, "pool", at)?,
        screened: integer(screen, "screened", at)?,
        excluded: integer(screen, "excluded", at)?,
        license: integer(screen, "license", at)?,
        lockfile: integer(screen, "lockfile", at)?,
        test_files: integer(screen, "test_files", at)?,
        no_postgres: integer(screen, "no_postgres", at)?,
        postgres_image: integer(screen, "postgres_image", at)?,
        other_database: integer(screen, "other_database", at)?,
        other_service: integer(screen, "other_service", at)?,
        runner: integer(screen, "runner", at)?,
        undetermined: integer(screen, "undetermined", at)?,
    };
    if counts.other_service != 0 {
        return Err(field(
            at,
            "other_service",
            "is not 0: the literal rule was not kept",
        ));
    }
    Ok(counts)
}

/// Reads the list at `path` under the token file's rules.
pub fn read_list(
    path: &Path,
    public: &[(String, String)],
    commitments: &[&str],
) -> Result<List, InputError> {
    parse_list(&read_private(path, LIST_BYTES)?, public, commitments)
}

/// The row a value of `BONELI_BENCH_ROW` names: the value exactly, with
/// nothing around it.
pub fn parse_row(value: Option<&OsString>) -> Result<RowId, InputError> {
    let value = value.filter(|v| !v.is_empty()).ok_or(InputError::Unset)?;
    value
        .to_str()
        .and_then(RowId::parse)
        .ok_or(InputError::NoSuchRow)
}

/// What a row needs before anything runs.
#[derive(Debug)]
pub struct RowInputs {
    pub row: RowId,
    pub run: RunFile,
    /// The list; read only for a drawn row.
    pub list: Option<List>,
}

fn path_of(get: &dyn Fn(&str) -> Option<OsString>, var: &'static str) -> Result<PathBuf, VarError> {
    get(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or(VarError {
            var,
            error: InputError::Unset,
        })
}

/// The run file, and for a drawn row the list, read and checked against
/// each other before any fetch: a public row needs the run file only, a
/// drawn row needs both with one playbook version.
pub fn row_inputs(
    get: &dyn Fn(&str) -> Option<OsString>,
    public: &[(String, String)],
    commitments: &[&str],
) -> Result<RowInputs, VarError> {
    let row = parse_row(get(ROW_VAR).as_ref()).map_err(|error| VarError {
        var: ROW_VAR,
        error,
    })?;
    let run = read_run_file(&path_of(get, RUN_VAR)?).map_err(|error| VarError {
        var: RUN_VAR,
        error,
    })?;
    let list = match row {
        RowId::CalDiy | RowId::Documenso => None,
        RowId::Drawn(_) => {
            let path = path_of(get, LIST_VAR).map_err(|_| VarError {
                var: LIST_VAR,
                error: InputError::NeedsList,
            })?;
            let list = read_list(&path, public, commitments).map_err(|error| VarError {
                var: LIST_VAR,
                error,
            })?;
            if list.row(row).is_none() {
                return Err(VarError {
                    var: ROW_VAR,
                    error: InputError::NotListed { row },
                });
            }
            agree(&list, &run)?;
            Some(list)
        }
    };
    Ok(RowInputs { row, run, list })
}

/// The list's frozen playbook version and its round must be the run
/// file's.
pub fn agree(list: &List, run: &RunFile) -> Result<(), VarError> {
    if list.playbook_version != run.playbook_version {
        return Err(VarError {
            var: LIST_VAR,
            error: InputError::PlaybookMismatch {
                what: "the list froze another version than the run file names",
            },
        });
    }
    if list.round != run.round {
        return Err(VarError {
            var: LIST_VAR,
            error: InputError::RoundMismatch,
        });
    }
    Ok(())
}

/// The run file and the list, for `bench::preflight`: both, one version.
pub fn preflight_inputs(
    get: &dyn Fn(&str) -> Option<OsString>,
    public: &[(String, String)],
    commitments: &[&str],
) -> Result<(RunFile, List), VarError> {
    let run = read_run_file(&path_of(get, RUN_VAR)?).map_err(|error| VarError {
        var: RUN_VAR,
        error,
    })?;
    let list =
        read_list(&path_of(get, LIST_VAR)?, public, commitments).map_err(|error| VarError {
            var: LIST_VAR,
            error,
        })?;
    agree(&list, &run)?;
    Ok((run, list))
}

/// A row's playbook must be the run file's version, checked before the
/// first pod.
pub fn check_playbook(run: &RunFile, playbook_version: &str) -> Result<(), InputError> {
    if run.playbook_version == playbook_version {
        Ok(())
    } else {
        Err(InputError::PlaybookMismatch {
            what: "the playbook directory's texts are not the run file's version",
        })
    }
}

/// What the out directory's rules read of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirFacts {
    pub symlink: bool,
    pub directory: bool,
    pub uid: u32,
    pub mode: u32,
}

/// The rule the facts break, if any: a directory, not a symlink, owned by
/// `uid`, of mode 0700.
pub fn out_dir_problem(facts: DirFacts, uid: u32) -> Option<&'static str> {
    if facts.symlink {
        Some("is a symlink")
    } else if !facts.directory {
        Some("is not a directory")
    } else if facts.uid != uid {
        Some("is owned by another user")
    } else if facts.mode & 0o7777 != 0o700 {
        Some("is not of mode 0700")
    } else {
        None
    }
}

/// The out directory, its lock held: one row at a time.
pub struct OutDir {
    path: PathBuf,
    _lock: FileLock,
}

/// The records file in the out directory.
pub const RECORDS: &str = "rows.tsv";

impl OutDir {
    /// Opens `path` under the rules: absolute, a directory of mode 0700
    /// owned by this user, not a symlink, and after canonicalization
    /// outside `target` and outside every working tree of `checkout`'s
    /// repository ([`working_trees`]: the main one and every linked
    /// worktree, so a `git add -A` in none of them can stage a record);
    /// then takes the exclusive lock on `<path>/lock`.
    pub fn open(path: &Path, checkout: &Path, target: &Path) -> Result<OutDir, InputError> {
        let rule = |why| InputError::OutDir { why };
        if !path.is_absolute() {
            return Err(rule("is not an absolute path"));
        }
        let meta = fs::symlink_metadata(path).map_err(|e| InputError::Io(e.kind()))?;
        let facts = DirFacts {
            symlink: meta.file_type().is_symlink(),
            directory: meta.is_dir(),
            uid: meta.uid(),
            mode: meta.mode(),
        };
        let uid = fs::metadata("/proc/self")
            .map_err(|e| InputError::Io(e.kind()))?
            .uid();
        if let Some(why) = out_dir_problem(facts, uid) {
            return Err(rule(why));
        }
        let resolved = path.canonicalize().map_err(|e| InputError::Io(e.kind()))?;
        let mut outside: Vec<(PathBuf, &'static str)> = working_trees(checkout)?
            .into_iter()
            .map(|tree| (tree, "lies inside a working tree of the repository"))
            .collect();
        outside.push((target.to_path_buf(), "lies inside the target directory"));
        for (outside, why) in outside {
            if let Ok(outside) = outside.canonicalize()
                && resolved.starts_with(&outside)
            {
                return Err(rule(why));
            }
        }
        not_a_link(&resolved.join("lock"))?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(resolved.join("lock"))
            .map_err(|e| InputError::Io(e.kind()))?;
        let lock = match FileLock::try_take(file, Kind::Exclusive) {
            Ok(lock) => lock,
            Err(TakeError::Busy) => return Err(InputError::Locked),
            Err(TakeError::Io(e)) => return Err(InputError::Io(e.kind())),
        };
        Ok(OutDir {
            path: resolved,
            _lock: lock,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Every record so far; none when `rows.tsv` does not exist yet.
    pub fn records(&self) -> Result<Vec<Record>, InputError> {
        match fs::read(self.path.join(RECORDS)) {
            Ok(bytes) => parse_records(&bytes).map_err(InputError::Records),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(InputError::Io(e.kind())),
        }
    }

    /// The number of the next run of `row` in `round`: one above every
    /// record's and every block file's of that row, so a block left
    /// without its record (a run killed between the two writes) is never
    /// overwritten. A record of another round refuses it: a round's runs
    /// never follow another round's, nor share its `rows.tsv`.
    pub fn next_run(&self, row: RowId, round: u32) -> Result<u32, InputError> {
        let records = self.records()?;
        if let Some(other) = records.iter().find(|r| r.round != round) {
            return Err(InputError::OtherRound { round: other.round });
        }
        let mut highest = records
            .iter()
            .filter(|r| r.row == row)
            .map(|r| r.run)
            .max()
            .unwrap_or(0);
        let prefix = format!("{row}-");
        for entry in fs::read_dir(&self.path).map_err(|e| InputError::Io(e.kind()))? {
            let entry = entry.map_err(|e| InputError::Io(e.kind()))?;
            let name = entry.file_name();
            let n = name
                .to_str()
                .and_then(|n| n.strip_prefix(&prefix))
                .and_then(|n| n.strip_suffix(".txt"))
                .and_then(|n| n.parse::<u32>().ok());
            if let Some(n) = n {
                highest = highest.max(n);
            }
        }
        Ok(highest + 1)
    }

    /// Writes the block of run `run` of `row` as `<row>-<run>.txt`, a new
    /// file of mode 0600.
    pub fn write_block(&self, row: RowId, run: u32, lines: &[String]) -> Result<(), InputError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path.join(format!("{row}-{run}.txt")))
            .map_err(|e| InputError::Io(e.kind()))?;
        let mut text = lines.join("\n");
        text.push('\n');
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_data())
            .map_err(|e| InputError::Io(e.kind()))
    }

    /// Appends `record` to `rows.tsv` (mode 0600) and syncs it.
    pub fn append(&self, record: &Record) -> Result<(), InputError> {
        not_a_link(&self.path.join(RECORDS))?;
        let mut file: File = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(self.path.join(RECORDS))
            .map_err(|e| InputError::Io(e.kind()))?;
        file.write_all(record.line().as_bytes())
            .and_then(|()| file.sync_data())
            .map_err(|e| InputError::Io(e.kind()))
    }
}

/// The checkout this test binary was built from and its target directory:
/// what the out directory must lie outside of.
pub fn checkout_and_target() -> (PathBuf, PathBuf) {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("the target directory")
        .to_path_buf();
    (checkout, target)
}

/// Every working tree of the repository `checkout` is a working tree of:
/// `checkout` itself; through its `.git` (a directory, or in a linked
/// worktree a file naming its git directory) the common git directory
/// (`commondir`), the main working tree beside a common directory named
/// `.git`, and every linked worktree the common directory lists under
/// `worktrees/<name>/gitdir`. A `.git` that cannot be read is refused; a
/// listed worktree that no longer exists is skipped by the caller's
/// `canonicalize`. A checkout without `.git` (a source archive) is a
/// working tree of its own only.
pub fn working_trees(checkout: &Path) -> Result<Vec<PathBuf>, InputError> {
    let unreadable = |_| InputError::OutDir {
        why: "cannot tell the repository's working trees: its .git is unreadable",
    };
    let mut trees = vec![checkout.to_path_buf()];
    let dot_git = checkout.join(".git");
    let meta = match fs::metadata(&dot_git) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(trees),
        Err(e) => return Err(unreadable(e)),
    };
    let relative = |base: &Path, text: &str| -> PathBuf {
        let named = Path::new(text.trim_end_matches(['\n', '\r']));
        if named.is_absolute() {
            named.to_path_buf()
        } else {
            base.join(named)
        }
    };
    let git_dir = if meta.is_dir() {
        dot_git.clone()
    } else {
        let text = fs::read_to_string(&dot_git).map_err(unreadable)?;
        let named = text.strip_prefix("gitdir: ").ok_or(InputError::OutDir {
            why: "cannot tell the repository's working trees: its .git file names no gitdir",
        })?;
        relative(checkout, named)
    };
    let common = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(text) => relative(&git_dir, &text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => git_dir,
        Err(e) => return Err(unreadable(e)),
    };
    let common = common.canonicalize().map_err(unreadable)?;
    if common.file_name().is_some_and(|n| n == ".git")
        && let Some(main) = common.parent()
    {
        trees.push(main.to_path_buf());
    }
    match fs::read_dir(common.join("worktrees")) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(unreadable)?;
                match fs::read_to_string(entry.path().join("gitdir")) {
                    Ok(text) => {
                        let linked = relative(&entry.path(), &text);
                        if let Some(tree) = linked.parent() {
                            trees.push(tree.to_path_buf());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(unreadable(e)),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(unreadable(e)),
    }
    Ok(trees)
}

/// Refuses a symlink at `path`: the lock and the records file are never
/// reached through one (the directory is the user's alone, mode 0700, so
/// only the user can plant one).
fn not_a_link(path: &Path) -> Result<(), InputError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(InputError::OutDir {
            why: "holds a symlink where its lock or rows.tsv belongs",
        }),
        _ => Ok(()),
    }
}
