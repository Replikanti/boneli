//! The adapter's tests: the contract suite on temporary directories, and
//! the file, root and codec rules (ADR-100, D5).

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use boneli_app::contract::cases::{
    Author, BROKEN, Broken, SourcePart, every_built, hidden_values, sample,
};
use boneli_app::{Built, Case, CaseText, Cases, CasesError, SourceStamp, contract};
use boneli_domain::{CaseId, Probe};

use crate::case_file::{self, RESERVED};
use crate::probe_file;
use crate::{
    MAX_CASE_TOML, MAX_CHANGE, MAX_ORACLE, MAX_REPLICA, TEMP_TRIES, TomlCases, built_file,
};

static SCRATCH: AtomicU64 = AtomicU64::new(0);

/// A hook between a check of a node and its open, for the swap tests: the
/// thread that sets it is the only one that calls it.
pub(crate) mod seam {
    use std::cell::RefCell;
    use std::path::Path;

    type Hook = Box<dyn FnMut(&Path)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Called by the adapter after it checked `path` and before it opens it.
    pub(crate) fn between_checks(path: &Path) {
        HOOK.with(|hook| {
            if let Some(f) = hook.borrow_mut().as_mut() {
                f(path);
            }
        });
    }

    /// Runs `body` with `hook` set on this thread.
    pub(crate) fn with<T>(hook: impl FnMut(&Path) + 'static, body: impl FnOnce() -> T) -> T {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
        let out = body();
        HOOK.with(|h| *h.borrow_mut() = None);
        out
    }

    type Names = Box<dyn FnMut() -> Option<String>>;

    thread_local! {
        static NAMES: RefCell<Option<Names>> = const { RefCell::new(None) };
    }

    /// The temporary name the adapter takes next, when a test forces one:
    /// `Some(None)` is a random source that failed.
    pub(crate) fn temp_name() -> Option<Option<String>> {
        NAMES.with(|names| names.borrow_mut().as_mut().map(|f| f()))
    }

    /// Runs `body` with every temporary name on this thread from `names`.
    pub(crate) fn with_names<T>(
        names: impl FnMut() -> Option<String> + 'static,
        body: impl FnOnce() -> T,
    ) -> T {
        NAMES.with(|n| *n.borrow_mut() = Some(Box::new(names)));
        let out = body();
        NAMES.with(|n| *n.borrow_mut() = None);
        out
    }
}

/// A directory of mode 0700 under the temporary directory, removed on
/// drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "boneli-cases-toml-{}-{}",
            std::process::id(),
            SCRATCH.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).expect("scratch");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The adapter over a scratch root, with the root's path for the author.
struct Fixture {
    cases: TomlCases,
    root: PathBuf,
    _scratch: Scratch,
}

impl Fixture {
    fn new() -> Fixture {
        let scratch = Scratch::new();
        let root = scratch.0.clone();
        Fixture {
            cases: TomlCases::open(&root).expect("open"),
            root,
            _scratch: scratch,
        }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Cases for Fixture {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        self.cases.ids()
    }
    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        self.cases.read(id)
    }
    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        self.cases.write_built(id, stamp, built)
    }
    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &Probe,
    ) -> Result<(), CasesError> {
        self.cases.write_probe(id, stamp, probe)
    }
}

const REPLICA_FILE: &str = "replica.toml";
const ORACLE_FILE: &str = "check.test.js";

/// Writes `text` and the sources of `case` as a case directory `dir`.
fn write_dir(dir: &Path, text: &CaseText, case: &Case) -> std::io::Result<()> {
    fs::create_dir(dir)?;
    fs::write(
        dir.join("case.toml"),
        case_file::render(text, REPLICA_FILE, ORACLE_FILE),
    )?;
    fs::write(dir.join("ticket.md"), &text.body)?;
    fs::create_dir(dir.join("oracle"))?;
    fs::write(dir.join("oracle").join(ORACLE_FILE), &case.source.oracle)?;
    if let Some(fix) = &case.source.fix {
        fs::write(dir.join("fix.diff"), fix)?;
    }
    if let Some(injection) = &case.source.injection {
        fs::write(dir.join("injection.diff"), injection)?;
    }
    fs::write(dir.join(REPLICA_FILE), &case.source.replica.bytes)
}

/// Decodes the case directory `dir`, changes `part` with
/// `contract::cases::edit_sources` and writes every file back.
fn edit_dir(dir: &Path, part: SourcePart) -> std::io::Result<()> {
    let bad = |e: String| std::io::Error::other(e);
    let file = case_file::decode(&fs::read(dir.join("case.toml"))?)
        .map_err(|r| bad(format!("{}: {}", r.key, r.detail)))?;
    let mut text = file.text;
    text.body = fs::read_to_string(dir.join("ticket.md"))?;
    let oracle_path = dir.join("oracle").join(&file.oracle_file);
    let mut oracle = fs::read(&oracle_path)?;
    let mut fix = fs::read(dir.join("fix.diff")).ok();
    let mut injection = fs::read(dir.join("injection.diff")).ok();
    let mut replica = fs::read(dir.join(&file.replica_file))?;
    contract::cases::edit_sources(
        contract::cases::SourcesMut {
            text: &mut text,
            fix: &mut fix,
            injection: &mut injection,
            oracle: &mut oracle,
            replica: &mut replica,
        },
        part,
    );
    fs::write(
        dir.join("case.toml"),
        case_file::render(&text, &file.replica_file, &file.oracle_file),
    )?;
    fs::write(dir.join("ticket.md"), &text.body)?;
    fs::write(&oracle_path, &oracle)?;
    if let Some(fix) = fix {
        fs::write(dir.join("fix.diff"), fix)?;
    }
    if let Some(injection) = injection {
        fs::write(dir.join("injection.diff"), injection)?;
    }
    fs::write(dir.join(&file.replica_file), &replica)
}

fn text_of(case: &Case) -> CaseText {
    CaseText::of(
        &case.visible,
        &case.hidden,
        &case.source.repo,
        case.source.upstream.as_deref(),
        &case.source.commit,
    )
}

fn append(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut all = fs::read(path)?;
    all.extend_from_slice(bytes);
    fs::write(path, all)
}

/// Breaks the value `broken` names in `t` and returns the key.
fn break_text(t: &mut CaseText, broken: Broken) -> &'static str {
    match broken {
        Broken::Id => {
            t.id = String::from("Bad_Id");
            "id"
        }
        Broken::Title => {
            t.title = String::from(" \t ");
            "ticket.title"
        }
        Broken::Commit => {
            t.commit = String::from("not-a-commit");
            "base.commit"
        }
        Broken::FixCommit => {
            if let Some(list) = t.fix_commits.as_mut() {
                list[1] = String::from("not-a-commit");
            }
            "fix_commits[1]"
        }
        Broken::FixedOn => {
            t.fixed_on = Some(String::from("2027-02-29"));
            "fixed_on"
        }
        Broken::OraclePath => {
            t.oracle_path.insert(0, '/');
            "oracle.path"
        }
        Broken::Canary => {
            t.canaries[1].clear();
            "leakage.canaries[1]"
        }
        Broken::Truth => {
            t.truth[1].start = 0;
            "truth[1].lines"
        }
        Broken::Allowance => {
            t.allow[1].class = String::from("canary");
            "leakage.allow[1].class"
        }
        Broken::Probe => {
            t.probes[1].model.clear();
            "probe[1].model"
        }
    }
}

/// The contract's author: writes case directories as an author does.
struct TomlAuthor;

impl Author<Fixture> for TomlAuthor {
    fn fresh(&self) -> Fixture {
        Fixture::new()
    }

    fn write(&self, adapter: &Fixture, name: &str, case: &Case) -> Result<(), String> {
        write_dir(&adapter.dir(name), &text_of(case), case).map_err(|e| e.to_string())
    }

    fn write_broken(
        &self,
        adapter: &Fixture,
        case: &Case,
        broken: Broken,
    ) -> Result<String, String> {
        let mut text = text_of(case);
        let key = break_text(&mut text, broken);
        write_dir(&adapter.dir(case.visible.id().as_str()), &text, case)
            .map_err(|e| e.to_string())?;
        Ok(String::from(key))
    }

    /// Edits as an author edits the files: decodes `case.toml` and every
    /// source, changes `part` through the suite's own edit and writes every
    /// file again.
    fn edit(&self, adapter: &Fixture, name: &str, part: SourcePart) -> Result<(), String> {
        edit_dir(&adapter.dir(name), part).map_err(|e| e.to_string())
    }

    /// Writes the record as `write_probe` names and renders it, with none of
    /// its checks, as an operator's copy of a records directory would.
    fn write_probe_raw(&self, adapter: &Fixture, name: &str, probe: &Probe) -> Result<(), String> {
        let dir = adapter.dir(name).join(crate::PROBE_DIR);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::write(
            dir.join(probe_file::file_name(probe.model())),
            probe_file::render(probe),
        )
        .map_err(|e| e.to_string())
    }
}

fn id(text: &str) -> CaseId {
    CaseId::parse(text).expect("id")
}

/// A fixture with one valid case `case-1`, real or injected.
fn one(real: bool) -> (Fixture, Case) {
    let f = Fixture::new();
    let case = sample("case-1", 0, real).expect("sample");
    TomlAuthor.write(&f, "case-1", &case).expect("write");
    (f, case)
}

fn key_of(result: Result<Case, CasesError>) -> Option<(String, String)> {
    match result {
        Err(CasesError::Invalid { key, detail, .. }) => Some((key, detail)),
        _ => None,
    }
}

fn read_key(f: &Fixture, name: &str) -> Option<String> {
    key_of(f.read(&id(name))).map(|(k, _)| k)
}

fn built_of(k: usize) -> Built {
    every_built().expect("records")[k].clone()
}

// ----------------------------------------------------------- the contract

#[test]
fn toml_cases_passes_contract() {
    assert_eq!(contract::cases::run(&TomlAuthor), Ok(()));
}

#[test]
fn each_clause_passes_alone() {
    for &clause in contract::cases::CLAUSES {
        assert_eq!(
            contract::cases::check(clause, &TomlAuthor),
            Ok(()),
            "{clause}"
        );
    }
}

// ------------------------------------------------------------- the caps

/// `file` padded to exactly `size` bytes reads, one byte more is refused
/// naming `key`.
fn cap_edge(real: bool, file: &str, size: usize, key: &str, pad: fn(usize) -> Vec<u8>) {
    let (f, _) = one(real);
    let path = f.dir("case-1").join(file);
    let current = fs::read(&path).expect("file").len();
    let mut bytes = fs::read(&path).expect("file");
    bytes.extend(pad(size - current));
    assert_eq!(bytes.len(), size);
    fs::write(&path, &bytes).expect("pad");
    assert!(f.read(&id("case-1")).is_ok(), "{file} at {size}");
    bytes.extend(pad(1));
    fs::write(&path, &bytes).expect("pad");
    let got = key_of(f.read(&id("case-1")));
    assert_eq!(
        got.map(|(k, _)| k).as_deref(),
        Some(key),
        "{file} at {}",
        size + 1
    );
}

/// `n` bytes of a TOML comment block: `#`, spaces and a line end.
fn comment(n: usize) -> Vec<u8> {
    let mut bytes = vec![b' '; n];
    if n >= 2 {
        bytes[0] = b'\n';
        bytes[1] = b'#';
    } else if n == 1 {
        bytes[0] = b'\n';
    }
    bytes
}

fn spaces(n: usize) -> Vec<u8> {
    vec![b' '; n]
}

#[test]
fn caps_hold_at_their_edges() {
    cap_edge(true, "case.toml", MAX_CASE_TOML, "case.toml", comment);
    cap_edge(true, "ticket.md", 65_536, "ticket.md", spaces);
    cap_edge(
        true,
        "oracle/check.test.js",
        MAX_ORACLE,
        "oracle.file",
        spaces,
    );
    cap_edge(true, "fix.diff", MAX_CHANGE, "fix.diff", spaces);
    cap_edge(
        false,
        "injection.diff",
        MAX_CHANGE,
        "injection.diff",
        spaces,
    );
    cap_edge(true, REPLICA_FILE, MAX_REPLICA, "replica.file", spaces);
    assert_eq!(
        (MAX_CASE_TOML, MAX_ORACLE, MAX_CHANGE, MAX_REPLICA),
        (131_072, 42_000, 1_048_576, 262_144)
    );
}

#[test]
fn built_record_cap_holds_at_its_edge() {
    let (f, _) = one(true);
    let stamp = f.read(&id("case-1")).expect("read").stamp;
    f.write_built(&id("case-1"), &stamp, &built_of(0))
        .expect("write");
    let path = f.dir("case-1").join("built.toml");
    let mut bytes = fs::read(&path).expect("record");
    let current = bytes.len();
    bytes.extend(comment(crate::MAX_BUILT_TOML - current));
    fs::write(&path, &bytes).expect("pad");
    assert_eq!(
        f.read(&id("case-1")).expect("read").built,
        Some(built_of(0))
    );
    bytes.push(b' ');
    fs::write(&path, &bytes).expect("pad");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("built.toml"));
}

/// The largest record the writer makes stays under 2,048 bytes, an
/// eighth of the cap.
#[test]
fn records_stay_far_below_the_cap() {
    let stamp = format!("sha256:{}", "f".repeat(64));
    let longest = every_built()
        .expect("records")
        .iter()
        .map(|b| built_file::render(&stamp, b).len())
        .max()
        .unwrap_or(0);
    assert!(longest > 0 && longest < 2_048, "{longest}");
    assert_eq!(crate::MAX_BUILT_TOML, 8 * 2_048);
}

#[test]
fn every_record_round_trips_through_the_codec() {
    let stamp = format!("sha256:{}", "0".repeat(64));
    for built in every_built().expect("records") {
        let text = built_file::render(&stamp, &built);
        let record = built_file::decode(text.as_bytes()).expect("decode");
        assert_eq!(record.source, stamp);
        assert_eq!(record.built, built);
    }
}

// ----------------------------------------------------------- file nodes

#[test]
fn a_symlinked_source_is_refused() {
    for (file, key) in [
        ("case.toml", "case.toml"),
        ("ticket.md", "ticket.md"),
        ("oracle/check.test.js", "oracle.file"),
        ("fix.diff", "fix.diff"),
        (REPLICA_FILE, "replica.file"),
    ] {
        let (f, _) = one(true);
        let dir = f.dir("case-1");
        let real = dir.join("elsewhere");
        fs::rename(dir.join(file), &real).expect("move");
        symlink(&real, dir.join(file)).expect("link");
        assert_eq!(
            key_of(f.read(&id("case-1"))),
            Some((String::from(key), String::from("not a regular file"))),
            "{file}"
        );
    }
    // A link as a component: `oracle/` points at a directory.
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::rename(dir.join("oracle"), dir.join("other")).expect("move");
    symlink(dir.join("other"), dir.join("oracle")).expect("link");
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((String::from("oracle.file"), String::from("a symbolic link")))
    );
}

#[test]
fn other_node_types_are_refused() {
    // A directory in place of a file.
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::remove_file(dir.join("ticket.md")).expect("rm");
    fs::create_dir(dir.join("ticket.md")).expect("dir");
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((
            String::from("ticket.md"),
            String::from("not a regular file")
        ))
    );
    // A socket.
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::remove_file(dir.join(REPLICA_FILE)).expect("rm");
    let _listener = std::os::unix::net::UnixListener::bind(dir.join(REPLICA_FILE)).expect("socket");
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((
            String::from("replica.file"),
            String::from("not a regular file")
        ))
    );
    // A FIFO: refused without being opened for reading, so without
    // waiting for a writer.
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::remove_file(dir.join("fix.diff")).expect("rm");
    let made = std::process::Command::new("mkfifo")
        .arg(dir.join("fix.diff"))
        .status()
        .expect("mkfifo");
    assert!(made.success());
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((String::from("fix.diff"), String::from("not a regular file")))
    );
    // `oracle` a file, so a component is no directory.
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::remove_dir_all(dir.join("oracle")).expect("rm");
    fs::write(dir.join("oracle"), b"x").expect("file");
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((
            String::from("oracle.file"),
            String::from("a component is not a directory")
        ))
    );
}

#[test]
fn a_case_directory_must_be_a_directory() {
    let f = Fixture::new();
    fs::write(f.dir("case-1"), b"x").expect("file");
    assert_eq!(
        f.read(&id("case-1")).err(),
        Some(CasesError::Invalid {
            case: String::from("case-1"),
            key: String::from("directory"),
            detail: String::from("not a directory"),
        })
    );
    let f = Fixture::new();
    let elsewhere = Scratch::new();
    let case = sample("case-1", 0, true).expect("sample");
    write_dir(&elsewhere.0.join("case-1"), &text_of(&case), &case).expect("write");
    symlink(elsewhere.0.join("case-1"), f.dir("case-1")).expect("link");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("directory"));
}

#[test]
fn a_missing_source_is_named() {
    for (file, key) in [
        ("case.toml", "case.toml"),
        ("ticket.md", "ticket.md"),
        ("oracle/check.test.js", "oracle.file"),
        (REPLICA_FILE, "replica.file"),
    ] {
        let (f, _) = one(true);
        fs::remove_file(f.dir("case-1").join(file)).expect("rm");
        assert_eq!(
            key_of(f.read(&id("case-1"))),
            Some((String::from(key), String::from("missing"))),
            "{file}"
        );
    }
    let (f, _) = one(true);
    fs::remove_dir_all(f.dir("case-1").join("oracle")).expect("rm");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("oracle.file"));
}

#[test]
fn the_change_file_matches_the_kind() {
    let (f, _) = one(true);
    fs::remove_file(f.dir("case-1").join("fix.diff")).expect("rm");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("fix.diff"));
    // The other one present in any form is refused.
    let (f, _) = one(true);
    fs::create_dir(f.dir("case-1").join("injection.diff")).expect("dir");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("injection.diff"));
    let (f, _) = one(false);
    fs::write(f.dir("case-1").join("fix.diff"), b"x").expect("file");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("fix.diff"));
    let (f, _) = one(false);
    fs::remove_file(f.dir("case-1").join("injection.diff")).expect("rm");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("injection.diff"));
}

#[test]
fn a_ticket_that_is_not_utf8_is_refused() {
    let (f, _) = one(true);
    fs::write(f.dir("case-1").join("ticket.md"), [b'a', 0xFF]).expect("write");
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((String::from("ticket.md"), String::from("not UTF-8")))
    );
}

// --------------------------------------------------------------- names

fn with_case_toml(edit: impl Fn(String) -> String) -> Fixture {
    let (f, _) = one(true);
    let path = f.dir("case-1").join("case.toml");
    let text = fs::read_to_string(&path).expect("read");
    fs::write(&path, edit(text)).expect("write");
    f
}

#[test]
fn file_names_cannot_leave_the_case_directory() {
    let long = "a".repeat(256);
    let bad_oracle = [
        "",
        ".",
        "..",
        "../x.js",
        "a/b.js",
        ".hidden.js",
        "a\0b.js",
        long.as_str(),
    ];
    for bad in bad_oracle {
        let f = with_case_toml(|t| {
            t.replace(
                &format!("file = \"{ORACLE_FILE}\""),
                &format!("file = {}", case_file::quote(bad)),
            )
        });
        let (key, detail) = key_of(f.read(&id("case-1"))).expect("refused");
        assert_eq!(key, "oracle.file", "{bad:?}");
        assert!(detail.starts_with("not one file name"), "{bad:?}: {detail}");
    }
    // The format's own names, written out: a changed `RESERVED` goes red.
    // `probes` too (review run 1 of #360 part 1): a replica file of that
    // name is refused at its key, not read as a records directory.
    let reserved = [
        "case.toml",
        "ticket.md",
        "fix.diff",
        "injection.diff",
        "built.toml",
        "oracle",
        "probes",
    ];
    assert_eq!(RESERVED, reserved);
    let mut bad_replica: Vec<String> = [
        "",
        "..",
        "../replica.toml",
        "a/b",
        ".x",
        "a\0b.toml",
        long.as_str(),
    ]
    .iter()
    .map(|s| String::from(*s))
    .collect();
    bad_replica.extend(reserved.iter().map(|s| String::from(*s)));
    for bad in &bad_replica {
        let f = with_case_toml(|t| {
            t.replace(
                &format!("file = \"{REPLICA_FILE}\""),
                &format!("file = {}", case_file::quote(bad)),
            )
        });
        let (key, detail) = key_of(f.read(&id("case-1"))).expect("refused");
        assert_eq!(key, "replica.file", "{bad:?}");
        assert!(detail.starts_with("not one file name"), "{bad:?}: {detail}");
    }
    // 255 bytes is a name.
    let (f, case) = one(true);
    let name = "r".repeat(255);
    let dir = f.dir("case-1");
    fs::write(dir.join(&name), &case.source.replica.bytes).expect("write");
    let path = dir.join("case.toml");
    let text = fs::read_to_string(&path).expect("read");
    fs::write(
        &path,
        text.replace(
            &format!("file = \"{REPLICA_FILE}\""),
            &format!("file = \"{name}\""),
        ),
    )
    .expect("write");
    assert!(f.read(&id("case-1")).is_ok());
}

// ------------------------------------------------------- strict keys

#[test]
fn unknown_keys_are_named() {
    let cases: [(&str, &str, &str); 6] = [
        ("format = 1\n", "format = 1\nextra = 1\n", "extra"),
        ("\n[ticket]\n", "\n[ticket]\nextra = 1\n", "ticket.extra"),
        ("\n[base]\n", "\n[base]\nextra = 1\n", "base.extra"),
        ("\n[oracle]\n", "\n[oracle]\nextra = 1\n", "oracle.extra"),
        ("\n[replica]\n", "\n[replica]\nextra = 1\n", "replica.extra"),
        ("\n[leakage]\n", "\n[leakage]\nextra = 1\n", "leakage.extra"),
    ];
    for (from, to, key) in cases.iter() {
        let f = with_case_toml(|t| t.replacen(from, to, 1));
        assert_eq!(
            key_of(f.read(&id("case-1"))),
            Some((String::from(*key), String::from("unknown key"))),
            "{key}"
        );
    }
    // The second entry of each array of tables.
    for (header, key) in [
        ("[[truth]]", "truth[1].extra"),
        ("[[leakage.allow]]", "leakage.allow[1].extra"),
        ("[[probe]]", "probe[1].extra"),
    ] {
        let f = with_case_toml(|t| {
            let first = t.find(header).expect("first");
            let second =
                first + header.len() + t[first + header.len()..].find(header).expect("second");
            let at = second + header.len();
            format!("{}\nextra = 1{}", &t[..at], &t[at..])
        });
        assert_eq!(read_key(&f, "case-1").as_deref(), Some(key), "{header}");
    }
}

#[test]
fn types_and_format_are_checked_with_the_key() {
    let cases: Vec<(String, &str, &str)> = vec![
        (String::from("format = 2\n"), "format", "not 1"),
        (String::new(), "format", "missing"),
        (String::from("format = 1\nid = 1\n"), "id", "not a string"),
    ];
    for (head, key, detail) in cases {
        let f = with_case_toml(|t| {
            let rest = t.replacen("format = 1\n", "", 1);
            let rest = if key == "id" {
                rest.replacen("id = \"case-1\"\n", "", 1)
            } else {
                rest
            };
            format!("{head}{rest}")
        });
        assert_eq!(
            key_of(f.read(&id("case-1"))),
            Some((String::from(key), String::from(detail))),
            "{key}"
        );
    }
    let edits: [(&str, &str, &str, &str); 8] = [
        (
            "lines = [1, 1]",
            "lines = [1]",
            "truth[0].lines",
            "not two integers from 0 to 4,294,967,295",
        ),
        (
            "lines = [1, 1]",
            "lines = [1, 4294967296]",
            "truth[0].lines",
            "not two integers from 0 to 4,294,967,295",
        ),
        (
            "lines = [1, 1]",
            "lines = [-1, 1]",
            "truth[0].lines",
            "not two integers from 0 to 4,294,967,295",
        ),
        (
            "lines = [1, 1]",
            "lines = [1, 1, 1]",
            "truth[0].lines",
            "not two integers from 0 to 4,294,967,295",
        ),
        (
            "hit = false",
            "hit = \"no\"",
            "probe[0].hit",
            "not a boolean",
        ),
        (
            "canaries = [",
            "canaries = [1, ",
            "leakage.canaries[0]",
            "not a string",
        ),
        (
            "upstream = ",
            "upstream = 7\n# ",
            "base.upstream",
            "not a string",
        ),
        // A real case without the upstream's name.
        (
            "upstream = ",
            "# upstream = ",
            "base.upstream",
            "missing for a real case",
        ),
    ];
    for (from, to, key, detail) in edits {
        let f = with_case_toml(|t| t.replacen(from, to, 1));
        assert_eq!(
            key_of(f.read(&id("case-1"))),
            Some((String::from(key), String::from(detail))),
            "{to}"
        );
    }
    let f = with_case_toml(|t| {
        t.replacen(&format!("\n[replica]\nfile = \"{REPLICA_FILE}\"\n"), "", 1)
            .replacen("format = 1\n", "format = 1\nreplica = \"x\"\n", 1)
    });
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((String::from("replica"), String::from("not a table")))
    );
    // 4,294,967,295 is a line number: the fixture's second span ends there.
    let (f, _) = one(true);
    let text = fs::read_to_string(f.dir("case-1").join("case.toml")).expect("read");
    assert!(text.contains("lines = [11, 4294967295]"));
    assert!(f.read(&id("case-1")).is_ok());
}

#[test]
fn syntax_errors_name_the_file_and_line() {
    let f = with_case_toml(|t| format!("{t}\n[ticket]\nsource = \"github\"\n"));
    let (key, detail) = key_of(f.read(&id("case-1"))).expect("refused");
    assert_eq!(key, "case.toml");
    assert!(
        detail.starts_with("not TOML: a table defined twice at line "),
        "{detail}"
    );
    let f = with_case_toml(|t| t.replacen("format = 1\n", "format = 1\nformat = 1\n", 1));
    let (key, detail) = key_of(f.read(&id("case-1"))).expect("refused");
    assert_eq!(key, "case.toml");
    assert_eq!(detail, "not TOML: a key defined twice at line 2, column 1");
    let f = with_case_toml(|t| t.replacen("format = 1\n", "format = 1.5\n", 1));
    let (key, detail) = key_of(f.read(&id("case-1"))).expect("refused");
    assert_eq!(key, "case.toml");
    assert!(detail.starts_with("not TOML of the subset"), "{detail}");
}

/// Keys are checked before `format`, `format` before any value's type,
/// types before the rules.
#[test]
fn checks_run_in_the_documented_order() {
    let f = with_case_toml(|t| t.replacen("format = 1\n", "format = 2\nextra = 1\n", 1));
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("extra"));
    let f = with_case_toml(|t| {
        t.replacen("format = 1\n", "format = 2\n", 1)
            .replacen("id = \"case-1\"", "id = 1", 1)
    });
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("format"));
    // A type error late in the file before a rule early in it.
    let f = with_case_toml(|t| {
        t.replacen("id = \"case-1\"", "id = \"Bad_Id\"", 1)
            .replacen("hit = false", "hit = 1", 1)
    });
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("probe[0].hit"));
    // case.toml before ticket.md.
    let f = with_case_toml(|t| t.replacen("format = 1\n", "format = 2\n", 1));
    fs::write(f.dir("case-1").join("ticket.md"), [0xFF]).expect("write");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("format"));
    // ticket.md before the rules.
    let f = with_case_toml(|t| t.replacen("id = \"case-1\"", "id = \"Bad_Id\"", 1));
    fs::write(f.dir("case-1").join("ticket.md"), [0xFF]).expect("write");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("ticket.md"));
    // The rules before the change files.
    let f = with_case_toml(|t| t.replacen("id = \"case-1\"", "id = \"Bad_Id\"", 1));
    fs::remove_file(f.dir("case-1").join("fix.diff")).expect("rm");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("id"));
    // `base.upstream` (a rule) before the change files: a real case without
    // it that also has both change files names the upstream.
    let f = with_case_toml(|t| t.replacen("upstream = ", "# upstream = ", 1));
    fs::write(f.dir("case-1").join("injection.diff"), b"x").expect("write");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("base.upstream"));
    // The change files before the oracle, the oracle before the replica.
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::remove_file(dir.join("fix.diff")).expect("rm");
    fs::remove_file(dir.join("oracle").join(ORACLE_FILE)).expect("rm");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("fix.diff"));
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::write(dir.join("fix.diff"), vec![b' '; MAX_CHANGE + 1]).expect("write");
    fs::remove_file(dir.join("oracle").join(ORACLE_FILE)).expect("rm");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("fix.diff"));
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::remove_file(dir.join("oracle").join(ORACLE_FILE)).expect("rm");
    fs::remove_file(dir.join(REPLICA_FILE)).expect("rm");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("oracle.file"));
    // The sources before built.toml.
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::write(dir.join("built.toml"), b"not toml").expect("write");
    fs::remove_file(dir.join(REPLICA_FILE)).expect("rm");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("replica.file"));
}

// --------------------------------------------------------------- ids

#[test]
fn ids_refuse_what_is_no_case_and_skip_hidden_entries() {
    let (f, _) = one(true);
    fs::create_dir(f.root.join(".git")).expect("hidden");
    fs::write(f.root.join(".notes"), b"x").expect("hidden");
    assert_eq!(f.ids(), Ok(vec![id("case-1")]));
    fs::create_dir(f.root.join("Not_An_Id")).expect("dir");
    assert_eq!(
        f.ids(),
        Err(CasesError::Invalid {
            case: String::from("Not_An_Id"),
            key: String::from("directory"),
            detail: String::from("not a case id"),
        })
    );
    let (f, _) = one(true);
    fs::write(f.root.join("case-2"), b"x").expect("file");
    assert_eq!(
        f.ids(),
        Err(CasesError::Invalid {
            case: String::from("case-2"),
            key: String::from("directory"),
            detail: String::from("not a directory"),
        })
    );
    let (f, _) = one(true);
    symlink(f.dir("case-1"), f.root.join("case-2")).expect("link");
    assert!(matches!(f.ids(), Err(CasesError::Invalid { key, .. }) if key == "directory"));
}

#[test]
fn ids_stop_past_ten_thousand_entries() {
    assert_eq!(crate::MAX_ENTRIES, 10_000);
    let f = Fixture::new();
    for i in 0..crate::MAX_ENTRIES {
        fs::write(f.root.join(format!(".e{i}")), b"").expect("entry");
    }
    assert_eq!(f.ids(), Ok(Vec::new()));
    fs::write(f.root.join(".last"), b"").expect("entry");
    assert_eq!(
        f.ids(),
        Err(CasesError::Invalid {
            case: String::new(),
            key: String::from("root"),
            detail: String::from("more than 10,000 entries"),
        })
    );
}

// --------------------------------------------------------------- root

fn root_refusal(path: &Path) -> Option<String> {
    match TomlCases::open(path) {
        Err(CasesError::Storage { key, detail, .. }) if key == "root" => Some(detail),
        Err(other) => Some(format!("other: {other:?}")),
        Ok(_) => None,
    }
}

#[test]
fn the_root_follows_the_store_root_rules() {
    let s = Scratch::new();
    assert_eq!(root_refusal(&s.0), None);
    // A directory root owns, which passes the ancestor rule.
    assert_eq!(
        root_refusal(Path::new("/usr")).as_deref(),
        Some("must be owned by the caller")
    );
    assert_eq!(
        root_refusal(Path::new("relative/cases")).as_deref(),
        Some("must be absolute, without a `.` or `..` component")
    );
    assert_eq!(
        root_refusal(&s.0.join("..").join(s.0.file_name().expect("name"))).as_deref(),
        Some("must be absolute, without a `.` or `..` component")
    );
    // A `.` component, which `Path` would skip when it walks the path.
    let dotted = PathBuf::from(format!("{}/.", s.0.display()));
    assert_eq!(
        root_refusal(&dotted).as_deref(),
        Some("must be absolute, without a `.` or `..` component")
    );
    assert_eq!(
        root_refusal(&s.0.join("missing")).as_deref(),
        Some("missing")
    );
    let link = Scratch::new();
    let at = link.0.join("link");
    symlink(&s.0, &at).expect("link");
    assert_eq!(root_refusal(&at).as_deref(), Some("is a symbolic link"));
    for mode in [0o750, 0o705, 0o770] {
        fs::set_permissions(&s.0, fs::Permissions::from_mode(mode)).expect("mode");
        assert!(root_refusal(&s.0).is_some(), "{mode:o}");
    }
    fs::set_permissions(&s.0, fs::Permissions::from_mode(0o500)).expect("mode");
    assert_eq!(root_refusal(&s.0), None, "no group or other bit");
    fs::set_permissions(&s.0, fs::Permissions::from_mode(0o700)).expect("mode");
    // A group-writable ancestor that is not sticky.
    let parent = Scratch::new();
    let root = parent.0.join("cases");
    fs::create_dir(&root).expect("root");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("mode");
    fs::set_permissions(&parent.0, fs::Permissions::from_mode(0o770)).expect("mode");
    assert_eq!(
        root_refusal(&root).as_deref(),
        Some(
            "an ancestor of the root must not be writable by its group or others unless it is sticky"
        )
    );
    fs::set_permissions(&parent.0, fs::Permissions::from_mode(0o1770)).expect("mode");
    assert_eq!(root_refusal(&root), None, "sticky");
    // A file is no root.
    let file = parent.0.join("file");
    fs::write(&file, b"x").expect("file");
    assert!(root_refusal(&file).is_some());
}

// ------------------------------------------------------- write_built

#[test]
fn two_writers_build_a_case_once() {
    for _ in 0..30 {
        let (f, _) = one(true);
        let f = Arc::new(f);
        let stamp = f.read(&id("case-1")).expect("read").stamp;
        let barrier = Arc::new(Barrier::new(2));
        let writers: Vec<_> = (0..2)
            .map(|k| {
                let (f, stamp, barrier) = (Arc::clone(&f), stamp.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    f.write_built(&id("case-1"), &stamp, &built_of(k))
                })
            })
            .collect();
        let results: Vec<_> = writers
            .into_iter()
            .map(|w| w.join().expect("writer"))
            .collect();
        let ok = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(ok, 1, "{results:?}");
        assert!(results.contains(&Err(CasesError::AlreadyBuilt(id("case-1")))));
        let winner = results.iter().position(Result::is_ok).unwrap_or(0);
        assert_eq!(
            f.read(&id("case-1")).expect("read").built,
            Some(built_of(winner))
        );
        let leftovers = fs::read_dir(f.dir("case-1"))
            .expect("list")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .count();
        assert_eq!(leftovers, 0, "a temporary file was left");
    }
}

/// The temporary names a test forces, one per call, and how many the
/// adapter took.
fn forced(names: &[&str]) -> (Rc<Cell<usize>>, impl FnMut() -> Option<String> + 'static) {
    let taken = Rc::new(Cell::new(0));
    let count = Rc::clone(&taken);
    let names: Vec<String> = names.iter().map(|n| String::from(*n)).collect();
    (taken, move || {
        let at = count.get();
        count.set(at + 1);
        Some(
            names
                .get(at)
                .cloned()
                .unwrap_or_else(|| String::from(".unused")),
        )
    })
}

/// The names in a case directory that start with `.`, with their bytes.
fn dot_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<_> = fs::read_dir(dir)
        .expect("list")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('.'))
        .map(|n| {
            let bytes = fs::read(dir.join(&n)).expect("read");
            (n, bytes)
        })
        .collect();
    found.sort();
    found
}

/// Review run 1 of #16 part 3: a leftover at the name a writer takes made
/// that write fail and was then removed. Now a taken name is neither
/// opened, truncated nor removed, and the writer takes the next name;
/// without a forced name, an earlier scheme's leftover is not in the way.
#[test]
fn a_taken_temporary_name_is_left_and_another_tried() {
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    let leftover = (
        String::from(".built.toml.tmp-taken"),
        b"another writer's".to_vec(),
    );
    fs::write(dir.join(&leftover.0), &leftover.1).expect("leftover");
    let stamp = f.read(&id("case-1")).expect("read").stamp;
    let (taken, names) = forced(&[".built.toml.tmp-taken", ".built.toml.tmp-free"]);
    let got = seam::with_names(names, || f.write_built(&id("case-1"), &stamp, &built_of(0)));
    assert_eq!(got, Ok(()));
    assert_eq!(taken.get(), 2);
    assert_eq!(dot_files(&dir), vec![leftover.clone()]);
    assert_eq!(
        f.read(&id("case-1")).expect("read").built,
        Some(built_of(0))
    );
    // An unforced write, past a leftover of the pid-and-counter scheme.
    let (g, _) = one(true);
    let old = (
        format!(".built.toml.tmp-{}-0", std::process::id()),
        b"x".to_vec(),
    );
    fs::write(g.dir("case-1").join(&old.0), &old.1).expect("leftover");
    let stamp = g.read(&id("case-1")).expect("read").stamp;
    assert_eq!(g.write_built(&id("case-1"), &stamp, &built_of(1)), Ok(()));
    assert_eq!(dot_files(&g.dir("case-1")), vec![old]);
}

/// A write tries [`TEMP_TRIES`] names and no more: the last one free is
/// taken, and with all of them taken the write is a named storage error
/// that leaves every name as it was.
#[test]
fn taken_temporary_names_end_after_the_bound() {
    let taken_name = ".built.toml.tmp-taken";
    let leftover = (String::from(taken_name), b"keep".to_vec());
    for all_taken in [false, true] {
        let (f, _) = one(true);
        let dir = f.dir("case-1");
        fs::write(dir.join(taken_name), &leftover.1).expect("leftover");
        let stamp = f.read(&id("case-1")).expect("read").stamp;
        let mut list = vec![taken_name; TEMP_TRIES - 1];
        list.push(if all_taken {
            taken_name
        } else {
            ".built.toml.tmp-last"
        });
        list.push(".built.toml.tmp-past-the-bound");
        let (taken, names) = forced(&list);
        let got = seam::with_names(names, || f.write_built(&id("case-1"), &stamp, &built_of(0)));
        assert_eq!(taken.get(), TEMP_TRIES, "all taken: {all_taken}");
        assert_eq!(dot_files(&dir), vec![leftover.clone()]);
        if all_taken {
            assert_eq!(
                got,
                Err(CasesError::Storage {
                    case: String::from("case-1"),
                    key: String::from("built.toml"),
                    detail: String::from("all 4 temporary names tried were taken"),
                })
            );
            assert_eq!(f.read(&id("case-1")).expect("read").built, None);
        } else {
            assert_eq!(got, Ok(()));
        }
    }
}

/// A random source that fails is a named storage error, with nothing
/// created.
#[test]
fn no_random_bytes_is_a_named_error() {
    let (f, _) = one(true);
    let stamp = f.read(&id("case-1")).expect("read").stamp;
    let got = seam::with_names(
        || None,
        || f.write_built(&id("case-1"), &stamp, &built_of(0)),
    );
    assert_eq!(
        got,
        Err(CasesError::Storage {
            case: String::from("case-1"),
            key: String::from("built.toml"),
            detail: String::from("no random bytes for a temporary name"),
        })
    );
    assert_eq!(dot_files(&f.dir("case-1")), vec![]);
    assert_eq!(f.read(&id("case-1")).expect("read").built, None);
}

/// A writer that lost the link to another removes its own temporary
/// file, and only that: the winner's record and a taken name stay.
#[test]
fn the_loser_removes_only_its_own_temporary_file() {
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    let leftover = (String::from(".built.toml.tmp-taken"), b"keep".to_vec());
    fs::write(dir.join(&leftover.0), &leftover.1).expect("leftover");
    let stamp = f.read(&id("case-1")).expect("read").stamp;
    let winner = built_file::render(&String::from_utf8_lossy(stamp.as_bytes()), &built_of(1));
    let record = dir.join("built.toml");
    let (_, mut names) = forced(&[".built.toml.tmp-taken", ".built.toml.tmp-mine"]);
    // The other writer links its record after this one's checks.
    let got = seam::with_names(
        move || {
            if !record.exists() {
                fs::write(&record, &winner).expect("winner");
            }
            names()
        },
        || f.write_built(&id("case-1"), &stamp, &built_of(0)),
    );
    assert_eq!(got, Err(CasesError::AlreadyBuilt(id("case-1"))));
    assert_eq!(dot_files(&dir), vec![leftover]);
    assert_eq!(
        f.read(&id("case-1")).expect("read").built,
        Some(built_of(1))
    );
}

#[test]
fn a_partial_record_is_never_a_build() {
    let (f, _) = one(true);
    let stamp = f.read(&id("case-1")).expect("read").stamp;
    // A writer that died before the link leaves a temporary file only.
    fs::write(
        f.dir("case-1").join(".built.toml.tmp-1-1"),
        b"format = 1\nsour",
    )
    .expect("temp");
    assert_eq!(f.read(&id("case-1")).expect("read").built, None);
    let record = built_file::render(&String::from_utf8_lossy(stamp.as_bytes()), &built_of(0));
    // Every cut of the record is refused, never read as built.
    let path = f.dir("case-1").join("built.toml");
    for cut in (0..record.len() - 1).step_by(7) {
        fs::write(&path, &record.as_bytes()[..cut]).expect("cut");
        let got = f.read(&id("case-1"));
        assert!(
            matches!(&got, Err(CasesError::Invalid { key, .. }) if key.starts_with("built")),
            "cut at {cut}: {got:?}"
        );
    }
    fs::remove_file(&path).expect("rm");
    f.write_built(&id("case-1"), &stamp, &built_of(0))
        .expect("write");
    assert_eq!(
        f.read(&id("case-1")).expect("read").built,
        Some(built_of(0))
    );
}

#[test]
fn a_hand_made_symlink_record_is_refused() {
    let (f, _) = one(true);
    let stamp = f.read(&id("case-1")).expect("read").stamp;
    let record = built_file::render(&String::from_utf8_lossy(stamp.as_bytes()), &built_of(0));
    let elsewhere = f.dir("case-1").join("record");
    fs::write(&elsewhere, record).expect("write");
    symlink(&elsewhere, f.dir("case-1").join("built.toml")).expect("link");
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((
            String::from("built.toml"),
            String::from("not a regular file")
        ))
    );
}

// ------------------------------------------------------------- stamp

/// The stamp of a known case, computed here from the documented input:
/// the prefix, then each file's path, a NUL, its length as 8 bytes
/// little-endian and its bytes, in the documented order.
#[test]
fn the_stamp_is_the_documented_hash() {
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    let mut input = b"boneli-case-stamp-1\0".to_vec();
    for (name, path) in [
        ("case.toml", dir.join("case.toml")),
        ("ticket.md", dir.join("ticket.md")),
        ("oracle/check.test.js", dir.join("oracle").join(ORACLE_FILE)),
        ("fix.diff", dir.join("fix.diff")),
        (REPLICA_FILE, dir.join(REPLICA_FILE)),
    ] {
        let bytes = fs::read(path).expect("source");
        input.extend_from_slice(name.as_bytes());
        input.push(0);
        input.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        input.extend_from_slice(&bytes);
    }
    let hex: String = boneli_https::Sha256::digest(&input)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let want = format!("sha256:{hex}");
    assert_eq!(
        f.read(&id("case-1")).expect("read").stamp.as_bytes(),
        want.as_bytes()
    );
}

/// Bytes that move from one file into the next together with the next
/// file's own header give another stamp: the lengths keep the files apart.
#[test]
fn the_stamp_keeps_the_files_apart() {
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    let header = b"oracle/check.test.js\0";
    fs::write(dir.join("ticket.md"), b"t").expect("ticket");
    let mut oracle = b"o1".to_vec();
    oracle.extend_from_slice(header);
    oracle.extend_from_slice(b"o2");
    fs::write(dir.join("oracle").join(ORACLE_FILE), &oracle).expect("oracle");
    let first = f.read(&id("case-1")).expect("read").stamp;
    let mut ticket = b"t".to_vec();
    ticket.extend_from_slice(header);
    ticket.extend_from_slice(b"o1");
    fs::write(dir.join("ticket.md"), &ticket).expect("ticket");
    fs::write(dir.join("oracle").join(ORACLE_FILE), b"o2").expect("oracle");
    assert_ne!(f.read(&id("case-1")).expect("read").stamp, first);
}

#[test]
fn the_stamp_covers_exactly_the_five_sources() {
    let (f, _) = one(true);
    let first = f.read(&id("case-1")).expect("read").stamp;
    assert!(first.as_bytes().starts_with(b"sha256:"));
    assert_eq!(first.as_bytes().len(), 7 + 64);
    // A file the format does not name is not covered.
    fs::write(f.dir("case-1").join("NOTES.md"), b"x").expect("write");
    fs::write(f.dir("case-1").join(".built.toml.tmp-9-9"), b"x").expect("write");
    assert_eq!(f.read(&id("case-1")).expect("read").stamp, first);
    // A byte moved from one source to the next changes it.
    let dir = f.dir("case-1");
    let mut ticket = fs::read(dir.join("ticket.md")).expect("ticket");
    let byte = ticket.pop().expect("byte");
    fs::write(dir.join("ticket.md"), &ticket).expect("write");
    let mut oracle = fs::read(dir.join("oracle").join(ORACLE_FILE)).expect("oracle");
    oracle.insert(0, byte);
    fs::write(dir.join("oracle").join(ORACLE_FILE), &oracle).expect("write");
    assert_ne!(f.read(&id("case-1")).expect("read").stamp, first);
    // The oracle under another name, same bytes, changes it.
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    fs::rename(
        dir.join("oracle").join(ORACLE_FILE),
        dir.join("oracle").join("b.js"),
    )
    .expect("mv");
    let path = dir.join("case.toml");
    let text = fs::read_to_string(&path).expect("read");
    let before = f.read(&id("case-1")).err();
    assert!(before.is_some());
    fs::write(&path, text.replace(ORACLE_FILE, "b.js")).expect("write");
    let renamed = f.read(&id("case-1")).expect("read").stamp;
    assert_ne!(renamed, first);
}

/// What only this format has, edited after the build, makes the case
/// stale: any byte of `case.toml` (a comment included, since the stamp
/// covers the file, not its keys), each other source file, and a renamed
/// oracle or replica file. The contract's clause edits every key and file
/// through the description.
/// One edit of a case directory.
type DirEdit = Box<dyn Fn(&Path)>;

#[test]
fn an_edit_of_each_file_and_name_is_stale() {
    type FileEdit = fn(&Path);
    let rename = |dir: &Path, from: &Path, to: &Path, old: &str, new: &str| {
        fs::rename(from, to).expect("rename");
        let path = dir.join("case.toml");
        let text = fs::read_to_string(&path).expect("case.toml");
        assert!(text.contains(old), "{old}");
        fs::write(&path, text.replacen(old, new, 1)).expect("case.toml");
    };
    let edits: [(&str, FileEdit); 5] = [
        ("case.toml", |d| {
            append(&d.join("case.toml"), b"# edited\n").expect("edit")
        }),
        ("ticket.md", |d| {
            append(&d.join("ticket.md"), b"x").expect("edit")
        }),
        ("oracle", |d| {
            append(&d.join("oracle").join(ORACLE_FILE), b"x").expect("edit")
        }),
        ("change", |d| {
            let fix = d.join("fix.diff");
            let path = if fix.exists() {
                fix
            } else {
                d.join("injection.diff")
            };
            append(&path, b"x").expect("edit");
        }),
        ("replica", |d| {
            append(&d.join(REPLICA_FILE), b"x").expect("edit")
        }),
    ];
    for real in [true, false] {
        let mut runs: Vec<(&str, DirEdit)> = edits
            .iter()
            .map(|(name, edit)| (*name, Box::new(*edit) as DirEdit))
            .collect();
        runs.push((
            "oracle name",
            Box::new(move |d: &Path| {
                rename(
                    d,
                    &d.join("oracle").join(ORACLE_FILE),
                    &d.join("oracle").join("renamed.test.js"),
                    &format!("file = \"{ORACLE_FILE}\""),
                    "file = \"renamed.test.js\"",
                );
            }),
        ));
        runs.push((
            "replica name",
            Box::new(move |d: &Path| {
                rename(
                    d,
                    &d.join(REPLICA_FILE),
                    &d.join("renamed.toml"),
                    &format!("file = \"{REPLICA_FILE}\""),
                    "file = \"renamed.toml\"",
                );
            }),
        ));
        for (what, edit) in runs {
            let (f, _) = one(real);
            let stamp = f.read(&id("case-1")).expect("read").stamp;
            f.write_built(&id("case-1"), &stamp, &built_of(0))
                .expect("write");
            edit(&f.dir("case-1"));
            assert_eq!(
                f.read(&id("case-1")),
                Err(CasesError::Stale(id("case-1"))),
                "{what}"
            );
            assert_eq!(
                f.write_built(&id("case-1"), &stamp, &built_of(0)),
                Err(CasesError::Stale(id("case-1"))),
                "{what}"
            );
        }
    }
}

// ----------------------------------------------------- built.toml keys

fn record_with(edit: impl Fn(String) -> String) -> Option<(String, String)> {
    let (f, _) = one(true);
    let stamp = f.read(&id("case-1")).expect("read").stamp;
    f.write_built(&id("case-1"), &stamp, &built_of(0))
        .expect("write");
    let path = f.dir("case-1").join("built.toml");
    let text = fs::read_to_string(&path).expect("read");
    let edited = edit(text);
    fs::remove_file(&path).expect("rm");
    fs::write(&path, edited).expect("write");
    key_of(f.read(&id("case-1")))
}

/// How [`crate::shown`] renders a name: bare at most 16 bytes of
/// letters, digits, `-` and `_`; quoted and escaped otherwise; cut after
/// 16 bytes with the length.
#[test]
fn names_in_errors_are_escaped_and_bounded() {
    let shown = crate::shown;
    assert_eq!(crate::MAX_SHOWN_BYTES, 16);
    assert_eq!(shown(b"extra"), "extra");
    assert_eq!(shown(b"a-b_C9"), "a-b_C9");
    assert_eq!(shown(b"abcdefghijklmnop"), "abcdefghijklmnop");
    assert_eq!(
        shown(b"abcdefghijklmnopq"),
        "\"abcdefghijklmnop\"... (17 bytes)"
    );
    assert_eq!(shown(b""), "\"\"");
    assert_eq!(shown(b"a.b"), "\"a.b\"");
    assert_eq!(shown(b"a\nb"), "\"a\\nb\"");
    assert_eq!(shown(b"\x1b[2J"), "\"\\x1b[2J\"");
    assert_eq!(shown("caf\u{e9}".as_bytes()), "\"caf\\xc3\\xa9\"");
    assert_eq!(shown(b"\"\\"), "\"\\\"\\\\\"");
    assert_eq!(shown(b"'"), "\"\\'\"");
    // Both quote marks are escaped in a cut name too.
    assert_eq!(
        shown(b"ab'cd\"efghijklmnopq"),
        "\"ab\\'cd\\\"efghijklmn\"... (19 bytes)"
    );
    // A name that needs quoting is whole at 16 bytes and cut at 17.
    assert_eq!(shown(b"abcdefghijklmn\n."), "\"abcdefghijklmn\\n.\"");
    assert_eq!(
        shown(b"abcdefghijklmn\n.z"),
        "\"abcdefghijklmn\\n.\"... (17 bytes)"
    );
    assert_eq!(shown(b"\xff"), "\"\\xff\"");
    let long = format!("x\n{}", "y".repeat(40));
    assert_eq!(
        shown(long.as_bytes()),
        "\"x\\nyyyyyyyyyyyyyy\"... (42 bytes)"
    );
}

/// The temporary name `write_built` creates outside the test seam: the
/// prefix and 16 random bytes as 32 lowercase hex digits, a new one each
/// time.
#[test]
fn the_temporary_name_holds_16_random_bytes() {
    let first = crate::temp_name(crate::TEMP_PREFIX).expect("random bytes");
    let second = crate::temp_name(crate::TEMP_PREFIX).expect("random bytes");
    assert_ne!(first, second);
    for name in [first, second] {
        let digits = name.strip_prefix(crate::TEMP_PREFIX).expect("prefix");
        assert_eq!(digits.len(), 32, "{name}");
        assert!(
            digits
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{name}"
        );
    }
}

/// An unknown key with a line break, an escape or many bytes reaches no
/// error as it is: neither in `case.toml`, at the top and in a table, nor
/// in `built.toml`.
#[test]
fn unknown_keys_are_shown_escaped() {
    let forged = "x\nINFO forged\u{1b}[2J";
    let want = "\"x\\nINFO forged\\x1b[2\"... (17 bytes)";
    let (f, _) = one(true);
    let path = f.dir("case-1").join("case.toml");
    let text = fs::read_to_string(&path).expect("case.toml");
    let quoted = format!("{forged:?}").replace("\\u{1b}", "\\u001B");
    fs::write(&path, format!("{quoted} = 1\n{text}")).expect("write");
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((String::from(want), String::from("unknown key")))
    );
    let (f, _) = one(true);
    let text = fs::read_to_string(path_of(&f)).expect("case.toml");
    fs::write(
        path_of(&f),
        text.replacen("[ticket]\n", &format!("[ticket]\n{quoted} = 1\n"), 1),
    )
    .expect("write");
    assert_eq!(
        key_of(f.read(&id("case-1"))),
        Some((format!("ticket.{want}"), String::from("unknown key")))
    );
    assert_eq!(
        record_with(|t| t.replacen("format = 1", &format!("format = 1\n{quoted} = 1"), 1)),
        Some((format!("built.{want}"), String::from("unknown key")))
    );
}

/// `[replica]` and `[oracle]` are checked before `fix_commits`, as
/// `case_file::decode` says: with both wrong, the table is named.
#[test]
fn file_tables_are_checked_before_fix_commits() {
    let whole_line = |text: &str, start: &str, to: &str| -> String {
        let at = text.find(start).expect("line");
        let end = at + text[at..].find('\n').expect("end");
        format!("{}{to}{}", &text[..at], &text[end..])
    };
    for (start, key) in [
        (format!("file = \"{REPLICA_FILE}\""), "replica.file"),
        (format!("file = \"{ORACLE_FILE}\""), "oracle.file"),
    ] {
        let (f, _) = one(true);
        let text = fs::read_to_string(path_of(&f)).expect("case.toml");
        let broken = whole_line(&text, "fix_commits = [", "fix_commits = 1");
        let broken = whole_line(&broken, &start, "file = 1");
        fs::write(path_of(&f), broken).expect("write");
        assert_eq!(
            key_of(f.read(&id("case-1"))),
            Some((String::from(key), String::from("not a string")))
        );
    }
}

/// The order `docs/cases.md` gives, one pair at a time: `case.toml`
/// before `ticket.md`; the first unknown key in document order, at the
/// top and in a table; a table's unknown keys before its values; each
/// file name's rule right after its key.
#[test]
fn checks_keep_their_documented_order() {
    let whole_line = |text: &str, start: &str, to: &str| -> String {
        let at = text.find(start).expect("line");
        let end = at + text[at..].find('\n').expect("end");
        format!("{}{to}{}", &text[..at], &text[end..])
    };
    let refused = |edit: &dyn Fn(&Path, String) -> String| {
        let (f, _) = one(true);
        let dir = f.dir("case-1");
        let text = fs::read_to_string(dir.join("case.toml")).expect("case.toml");
        fs::write(dir.join("case.toml"), edit(&dir, text)).expect("write");
        key_of(f.read(&id("case-1"))).map(|(k, _)| k)
    };
    // A syntax error in case.toml, with ticket.md missing.
    assert_eq!(
        refused(&|dir, t| {
            fs::remove_file(dir.join("ticket.md")).expect("rm");
            format!("{t}\n= broken\n")
        }),
        Some(String::from("case.toml"))
    );
    // Two unknown keys: the first in the document, not in sorted order.
    assert_eq!(
        refused(&|_, t| format!("zz = 1\naa = 1\n{t}")),
        Some(String::from("zz"))
    );
    assert_eq!(
        refused(&|_, t| t.replacen("[ticket]\n", "[ticket]\nzz = 1\naa = 1\n", 1)),
        Some(String::from("ticket.zz"))
    );
    // An unknown key in [ticket] with its title missing.
    assert_eq!(
        refused(&|_, t| {
            let t = whole_line(&t, "title = ", "");
            t.replacen("[ticket]\n", "[ticket]\nx = 1\n", 1)
        }),
        Some(String::from("ticket.x"))
    );
    // A bad replica file name before the type of [oracle] path; a bad
    // oracle file name before the type of fix_commits.
    assert_eq!(
        refused(&|_, t| {
            let t = t.replacen(&format!("file = \"{REPLICA_FILE}\""), "file = \"../x\"", 1);
            whole_line(&t, "path = ", "path = 1")
        }),
        Some(String::from("replica.file"))
    );
    assert_eq!(
        refused(&|_, t| {
            let t = t.replacen(&format!("file = \"{ORACLE_FILE}\""), "file = \"../x\"", 1);
            whole_line(&t, "fix_commits = [", "fix_commits = 1")
        }),
        Some(String::from("oracle.file"))
    );
}

/// The nesting each file admits: 4 levels counting the document as 1, so
/// a value three arrays deep reads up to its type check, four do not
/// parse.
#[test]
fn nesting_stops_past_four_levels() {
    let (f, _) = one(true);
    let path = path_of(&f);
    let text = fs::read_to_string(&path).expect("case.toml");
    let deep = |arrays: usize| format!("{}1{}", "[".repeat(arrays), "]".repeat(arrays));
    let fixed_on = |value: String| {
        let at = text.find("fixed_on = ").expect("fixed_on");
        let end = at + text[at..].find('\n').expect("end");
        format!("{}fixed_on = {value}{}", &text[..at], &text[end..])
    };
    fs::write(&path, fixed_on(deep(3))).expect("write");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("fixed_on"));
    fs::write(&path, fixed_on(deep(4))).expect("write");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("case.toml"));
    let with_x = |value: String| {
        move |t: String| t.replacen("format = 1", &format!("format = 1\nx = {value}"), 1)
    };
    assert_eq!(
        record_with(with_x(deep(3))),
        Some((String::from("built.x"), String::from("unknown key")))
    );
    assert_eq!(
        record_with(with_x(deep(4))).map(|(k, _)| k).as_deref(),
        Some("built.toml")
    );
}

/// The record is written with mode 0600.
#[test]
fn the_record_is_private() {
    let (f, _) = one(true);
    let stamp = f.read(&id("case-1")).expect("read").stamp;
    f.write_built(&id("case-1"), &stamp, &built_of(0))
        .expect("write");
    let mode = fs::metadata(f.dir("case-1").join("built.toml"))
        .expect("record")
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o600);
}

fn path_of(f: &Fixture) -> PathBuf {
    f.dir("case-1").join("case.toml")
}

/// A root entry that is no case id is named escaped and bounded.
#[test]
fn root_entries_are_shown_escaped() {
    for (name, want) in [
        (&b"Bad_Id"[..], "Bad_Id"),
        (b"bad\nINFO forged", "\"bad\\nINFO forged\""),
        (b"\x1b[2Jcase-1", "\"\\x1b[2Jcase-1\""),
        (b"\xffcase", "\"\\xffcase\""),
        (
            b"Case-0000000000000001",
            "\"Case-00000000000\"... (21 bytes)",
        ),
    ] {
        use std::os::unix::ffi::OsStrExt;
        let (f, _) = one(true);
        fs::create_dir(f.root.join(std::ffi::OsStr::from_bytes(name))).expect("dir");
        assert_eq!(
            f.ids(),
            Err(CasesError::Invalid {
                case: String::from(want),
                key: String::from("directory"),
                detail: String::from("not a case id"),
            })
        );
    }
}

/// A root entry whose name is a case id is named whole in `ids`'s
/// errors, at 17 bytes and at the most, 64; a name that is no case id is
/// cut past 16 bytes, also one of the grammar's bytes that is too long.
#[test]
fn case_ids_in_root_errors_are_shown_whole() {
    let id_17 = "case-000000000017";
    let id_64 = format!("case-{}", "0".repeat(59));
    assert_eq!((id_17.len(), id_64.len()), (17, boneli_domain::MAX_CASE_ID));
    for id in [id_17, id_64.as_str()] {
        let (f, _) = one(true);
        fs::write(f.root.join(id), b"").expect("file");
        assert_eq!(
            f.ids(),
            Err(CasesError::Invalid {
                case: String::from(id),
                key: String::from("directory"),
                detail: String::from("not a directory"),
            })
        );
    }
    let id_65 = format!("case-{}", "0".repeat(60));
    for (name, want) in [
        ("Case-000000000017", "\"Case-00000000001\"... (17 bytes)"),
        (id_65.as_str(), "\"case-00000000000\"... (65 bytes)"),
    ] {
        let (f, _) = one(true);
        fs::write(f.root.join(name), b"").expect("file");
        assert_eq!(
            f.ids(),
            Err(CasesError::Invalid {
                case: String::from(want),
                key: String::from("directory"),
                detail: String::from("not a case id"),
            })
        );
    }
}

/// `ids` lists a directory that is a case id whether it holds a case or
/// not; `read` of it is the error, `case.toml` missing, with the id whole.
#[test]
fn a_case_directory_without_a_case_is_listed_and_refused_by_read() {
    let (f, _) = one(true);
    let id = format!("case-{}", "1".repeat(59));
    fs::create_dir(f.root.join(&id)).expect("dir");
    let listed = f.ids().expect("ids");
    let empty = CaseId::parse(&id).expect("id");
    assert!(listed.contains(&empty), "{listed:?}");
    assert_eq!(
        f.read(&empty),
        Err(CasesError::Invalid {
            case: id,
            key: String::from("case.toml"),
            detail: String::from("missing"),
        })
    );
}

/// The record with the second gate's `lint` line replaced by `value`.
fn record_with_lint(value: &str) -> Option<(String, String)> {
    let value = String::from(value);
    record_with(move |t| {
        let at = t.rfind("\nlint = ").expect("lint") + 1;
        let end = at + t[at..].find('\n').expect("end");
        format!("{}lint = {value}{}", &t[..at], &t[end..])
    })
}

/// Every table of a record refuses a key it does not know, whatever its
/// status and reason, and so does a `[[fix_gate]]` entry; a count outside
/// 1 to 4,294,967,295 is refused, not wrapped into range.
#[test]
fn every_table_of_a_record_is_strict() {
    let lint = "built.fix_gate[1].lint";
    let unknown = |key: &str| Some((format!("{lint}.{key}"), String::from("unknown key")));
    for value in [
        r#"{ status = "not-configured", reason = "not-declared", x = 1 }"#,
        r#"{ status = "not-configured", reason = "not-probed", x = 1 }"#,
        r#"{ status = "not-configured", reason = "no-place", x = 1 }"#,
        r#"{ status = "not-configured", reason = "unprobeable", files = 1, x = 1 }"#,
        r#"{ status = "not-configured", reason = "not-read", places = 2, missed = 1, x = 1 }"#,
        r#"{ status = "not-configured", reason = "setup-changed-place", places = 1, x = 1 }"#,
        r#"{ status = "not-configured", reason = "too-many-places", places = 9, probed = 4, x = 1 }"#,
        r#"{ status = "passed", places = 1, x = 1 }"#,
        r#"{ status = "unknown", cause = "outcomes", x = 1 }"#,
        r#"{ status = "failed", failure = "findings", x = 1 }"#,
        r#"{ status = "failed", failure = "switched-off", missed = 1, basis = "exit", x = 1 }"#,
    ] {
        assert_eq!(record_with_lint(value), unknown("x"), "{value}");
        // Without the extra key the value reads.
        let honest = value.replace(", x = 1", "");
        assert_eq!(record_with_lint(&honest), None, "{honest}");
    }
    // A key that another reason or failure has is unknown beside this one.
    for (value, key) in [
        (
            r#"{ status = "not-configured", reason = "not-declared", files = 1 }"#,
            "files",
        ),
        (
            r#"{ status = "not-configured", reason = "not-probed", places = 1 }"#,
            "places",
        ),
        (
            r#"{ status = "not-configured", reason = "no-place", missed = 1 }"#,
            "missed",
        ),
        (
            r#"{ status = "not-configured", reason = "unprobeable", files = 1, places = 1 }"#,
            "places",
        ),
        (
            r#"{ status = "not-configured", reason = "not-read", places = 2, missed = 1, probed = 1 }"#,
            "probed",
        ),
        (
            r#"{ status = "not-configured", reason = "setup-changed-place", places = 1, files = 1 }"#,
            "files",
        ),
        (
            r#"{ status = "not-configured", reason = "too-many-places", places = 9, probed = 4, missed = 1 }"#,
            "missed",
        ),
        (
            r#"{ status = "failed", failure = "findings", missed = 1 }"#,
            "missed",
        ),
        // A key of another status beside each status.
        (
            r#"{ status = "passed", places = 1, cause = "outcomes" }"#,
            "cause",
        ),
        (
            r#"{ status = "unknown", cause = "outcomes", places = 1 }"#,
            "places",
        ),
        (
            r#"{ status = "failed", failure = "switched-off", missed = 1, basis = "exit", places = 1 }"#,
            "places",
        ),
    ] {
        assert_eq!(record_with_lint(value), unknown(key), "{value}");
    }
    // Two unknown keys: the first in the document is named, not the
    // first in sorted order.
    assert_eq!(
        record_with_lint(r#"{ status = "passed", places = 1, zz = 1, aa = 1 }"#),
        unknown("zz")
    );
    assert_eq!(
        record_with(|t| {
            let at = t.rfind("[[fix_gate]]\n").expect("gate") + "[[fix_gate]]\n".len();
            format!("{}x = 1\n{}", &t[..at], &t[at..])
        }),
        Some((
            String::from("built.fix_gate[1].x"),
            String::from("unknown key")
        ))
    );
    let range = || {
        Some((
            format!("{lint}.places"),
            String::from("not an integer from 1 to 4,294,967,295"),
        ))
    };
    for places in ["-1", "0", "4294967296", "4294967297"] {
        assert_eq!(
            record_with_lint(&format!(r#"{{ status = "passed", places = {places} }}"#)),
            range(),
            "{places}"
        );
    }
    for places in ["1", "4294967295"] {
        assert_eq!(
            record_with_lint(&format!(r#"{{ status = "passed", places = {places} }}"#)),
            None,
            "{places}"
        );
    }
}

/// One edit of a record's text.
type Edit = Box<dyn Fn(String) -> String>;

#[test]
fn records_are_read_strictly() {
    let first_gate = |t: &str| t.find("[[fix_gate]]").expect("gate");
    let cases: Vec<(Edit, &str, &str)> = vec![
        (
            Box::new(|t| t.replacen("format = 1", "format = 1\nextra = 1", 1)),
            "built.extra",
            "unknown key",
        ),
        (
            Box::new(|t| t.replacen("format = 1", "format = 2", 1)),
            "built.format",
            "not 1",
        ),
        (
            Box::new(|t| t.replacen("base = \"", "base = \"x", 1)),
            "built.base",
            "not a commit id",
        ),
        (
            Box::new(|t| t.replacen("fixed = \"", "fixed = \"x", 1)),
            "built.fixed",
            "not a commit id",
        ),
        (
            Box::new(|t| t.replacen("reproduction = \"", "reproduction = \"x", 1)),
            "built.reproduction",
            "not a known name",
        ),
        (
            Box::new(move |t| {
                let at = first_gate(&t);
                format!(
                    "{}{}",
                    &t[..at],
                    t[at..].replacen("[[fix_gate]]", "", 1).replacen(
                        "reproduction_test",
                        "[x]\nreproduction_test",
                        1
                    )
                )
            }),
            "built.x",
            "unknown key",
        ),
        (
            Box::new(|t| {
                let at = t.rfind("[[fix_gate]]").expect("second");
                String::from(&t[..at])
            }),
            "built.fix_gate",
            "not exactly two entries",
        ),
        (
            Box::new(|t| {
                let at = t.find("[[fix_gate]]").expect("first");
                format!("{t}\n{}", &t[at..t.rfind("[[fix_gate]]").expect("second")])
            }),
            "built.fix_gate",
            "not exactly two entries",
        ),
        (
            Box::new(|t| {
                let at = t.rfind("lint = {").expect("lint");
                format!(
                    "{}lint = {{ status = \"passed\", places = 0 }}\n{}",
                    &t[..at],
                    &t[at..][t[at..].find('\n').expect("end") + 1..]
                )
            }),
            "built.fix_gate[1].lint.places",
            "not an integer from 1 to 4,294,967,295",
        ),
        (
            Box::new(|t| {
                let at = t.rfind("lint = {").expect("lint");
                format!(
                    "{}lint = {{ status = \"passed\", places = 4294967296 }}\n{}",
                    &t[..at],
                    &t[at..][t[at..].find('\n').expect("end") + 1..]
                )
            }),
            "built.fix_gate[1].lint.places",
            "not an integer from 1 to 4,294,967,295",
        ),
        (
            Box::new(|t| {
                let at = t.rfind("lint = {").expect("lint");
                format!(
                    "{}lint = {{ status = \"passed\", places = 1, x = 1 }}\n{}",
                    &t[..at],
                    &t[at..][t[at..].find('\n').expect("end") + 1..]
                )
            }),
            "built.fix_gate[1].lint.x",
            "unknown key",
        ),
        (
            Box::new(|t| {
                let at = t.rfind("lint = {").expect("lint");
                format!(
                    "{}lint = {{ status = \"not-configured\", reason = \"not-read\", places = 1, missed = 2 }}\n{}",
                    &t[..at],
                    &t[at..][t[at..].find('\n').expect("end") + 1..]
                )
            }),
            "built.fix_gate[1].lint.missed",
            "more than places",
        ),
        (
            Box::new(|t| {
                let at = t.rfind("lint = {").expect("lint");
                format!(
                    "{}lint = {{ status = \"not-configured\", reason = \"too-many-places\", places = 2, probed = 2 }}\n{}",
                    &t[..at],
                    &t[at..][t[at..].find('\n').expect("end") + 1..]
                )
            }),
            "built.fix_gate[1].lint.probed",
            "not fewer than places",
        ),
        (
            Box::new(|t| {
                let at = t.rfind("lint = {").expect("lint");
                format!(
                    "{}lint = {{ status = \"failed\", failure = \"findings\", missed = 1 }}\n{}",
                    &t[..at],
                    &t[at..][t[at..].find('\n').expect("end") + 1..]
                )
            }),
            "built.fix_gate[1].lint.missed",
            "unknown key",
        ),
        (
            Box::new(|t| {
                let at = t.rfind("lint = {").expect("lint");
                format!(
                    "{}lint = {{ status = \"maybe\" }}\n{}",
                    &t[..at],
                    &t[at..][t[at..].find('\n').expect("end") + 1..]
                )
            }),
            "built.fix_gate[1].lint.status",
            "not a known name",
        ),
    ];
    for (k, (edit, key, detail)) in cases.into_iter().enumerate() {
        assert_eq!(
            record_with(edit),
            Some((String::from(key), String::from(detail))),
            "edit {k}"
        );
    }
}

// ------------------------------------------------------- hidden values

/// No refusal of this adapter holds a hidden value of the case: every
/// break of the contract, the file refusals and the oracle file's own
/// name (an `OracleName` value when it equals the path's last component).
#[test]
fn no_error_holds_a_hidden_value() {
    let f = Fixture::new();
    for (k, broken) in BROKEN.into_iter().enumerate() {
        let name = format!("case-{k}");
        let case = sample(&name, k, true).expect("sample");
        let mut text = text_of(&case);
        break_text(&mut text, broken);
        write_dir(&f.dir(&name), &text, &case).expect("write");
        let error = f.read(&id(&name)).expect_err("broken");
        let shown = format!("{error:?}\n{error}");
        for value in hidden_values(k) {
            assert!(!shown.contains(&value), "{broken:?} shows {value:?}");
        }
    }
    // The oracle's own file name as the path's last component, refused for
    // size, for its type and as missing.
    let (f, case) = one(true);
    let last = case
        .hidden
        .oracle_path()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned();
    let dir = f.dir("case-1");
    let path = dir.join("case.toml");
    let text = fs::read_to_string(&path).expect("read");
    fs::write(&path, text.replace(ORACLE_FILE, &last)).expect("write");
    let oracle = dir.join("oracle").join(&last);
    fs::write(&oracle, vec![b' '; MAX_ORACLE + 1]).expect("write");
    let mut shown = Vec::new();
    shown.push(f.read(&id("case-1")).expect_err("size"));
    fs::remove_file(&oracle).expect("rm");
    fs::create_dir(&oracle).expect("dir");
    shown.push(f.read(&id("case-1")).expect_err("type"));
    fs::remove_dir(&oracle).expect("rm");
    shown.push(f.read(&id("case-1")).expect_err("missing"));
    for error in shown {
        let text = format!("{error:?}\n{error}");
        assert!(!text.contains(&last), "{text}");
        for value in hidden_values(0) {
            assert!(!text.contains(&value), "{text} shows {value:?}");
        }
    }
}

// ------------------------------------------------------------ the doc

/// The example of `docs/cases.md`, each block marked with its file, reads
/// as a valid real case with at least one listed canary.
#[test]
fn the_documented_example_reads() {
    let doc = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cases.md"))
        .expect("docs/cases.md");
    let f = Fixture::new();
    let mut files = 0;
    let mut lines = doc.lines();
    while let Some(line) = lines.next() {
        let Some(info) = line.strip_prefix("```") else {
            continue;
        };
        let Some(file) = info.split_whitespace().nth(1) else {
            continue;
        };
        let mut body = String::new();
        for line in lines.by_ref() {
            if line == "```" {
                break;
            }
            body.push_str(line);
            body.push('\n');
        }
        let path = f.root.join(file);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("dirs");
        }
        fs::write(&path, body).expect("write");
        files += 1;
    }
    assert_eq!(
        files, 5,
        "case.toml, ticket.md, the oracle, fix.diff and the replica"
    );
    assert_eq!(f.ids(), Ok(vec![id("case-0001")]));
    let case = f.read(&id("case-0001")).expect("the example reads");
    assert!(case.source.fix.is_some());
    assert!(!case.hidden.canaries().is_empty());
    assert_eq!(case.built, None);
}

/// A root swapped for another directory between its checks and its open
/// is refused: the open directory must be the checked one.
#[test]
fn a_root_swapped_after_its_checks_is_refused() {
    let s = Scratch::new();
    let root = s.0.join("root");
    let other = s.0.join("other");
    fs::create_dir(&root).expect("root");
    fs::create_dir(&other).expect("other");
    for dir in [&root, &other] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("mode");
    }
    let (from, to) = (other.clone(), root.clone());
    let refused = seam::with(
        move |_| {
            fs::rename(&to, to.with_extension("old")).expect("move");
            fs::rename(&from, &to).expect("swap");
        },
        || match TomlCases::open(&root) {
            Err(CasesError::Storage { key, detail, .. }) => Some((key, detail)),
            _ => None,
        },
    );
    assert_eq!(
        refused,
        Some((
            String::from("root"),
            String::from("changed while it was checked")
        ))
    );
}

/// A source replaced between its check and its open is refused, never read.
#[test]
fn a_source_replaced_while_it_is_read_is_refused() {
    let (f, _) = one(true);
    let dir = f.dir("case-1");
    let ticket = dir.join("ticket.md");
    let spare = dir.join("spare");
    fs::write(&spare, b"other ticket").expect("spare");
    let mut done = false;
    let result = seam::with(
        move |path| {
            if !done && path == Path::new("ticket.md") {
                done = true;
                fs::rename(&spare, &ticket).expect("replace");
            }
        },
        || key_of(f.read(&id("case-1"))),
    );
    assert_eq!(
        result,
        Some((
            String::from("ticket.md"),
            String::from("replaced while it was read")
        ))
    );
}

/// A built case refuses a second record as `AlreadyBuilt` also when the
/// stamp offered is not the current one: that check comes first.
#[test]
fn already_built_comes_before_stale() {
    let (f, _) = one(true);
    let case = f.read(&id("case-1")).expect("read");
    let built = every_built().expect("built").remove(0);
    f.write_built(&id("case-1"), &case.stamp, &built)
        .expect("first record");
    let other = SourceStamp::new(b"sha256:0".to_vec());
    assert!(matches!(
        f.write_built(&id("case-1"), &other, &built),
        Err(CasesError::AlreadyBuilt(_))
    ));
}

/// Every string `quote` writes reads back as itself, control characters,
/// quotes and backslashes included.
#[test]
fn quoted_strings_read_back() {
    for text in [
        "plain",
        "a\"b",
        "back\\slash",
        "line\nbreak",
        "tab\tand\u{1}\u{7f}",
        "\u{1b}[0m",
    ] {
        let doc = format!("k = {}\n", case_file::quote(text));
        let table = boneli_toml::parse(
            doc.as_bytes(),
            &boneli_toml::Limits::new(1024, 2).expect("limits"),
        )
        .unwrap_or_else(|e| panic!("{text:?}: {e:?}"));
        assert_eq!(
            table.get("k").and_then(|v| v.as_str()),
            Some(text),
            "{text:?}"
        );
    }
}

// ------------------------------------------------------- probe records

/// `case-1`, real, built: the case a probe record needs.
fn built_one() -> (Fixture, Case) {
    let (f, _) = one(true);
    let stamp = f.read(&id("case-1")).expect("read").stamp;
    f.write_built(&id("case-1"), &stamp, &built_of(0))
        .expect("built");
    let case = f.read(&id("case-1")).expect("read");
    (f, case)
}

fn day() -> boneli_domain::Date {
    boneli_domain::Date::parse("2027-04-01").expect("date")
}

fn probe(model: &str, paths: &[&str], hit: bool) -> Probe {
    Probe::new(
        model,
        day(),
        paths.iter().map(|p| String::from(*p)).collect(),
        hit,
    )
    .expect("record")
}

fn probes_dir(f: &Fixture) -> PathBuf {
    f.dir("case-1").join(crate::PROBE_DIR)
}

/// What `write_probe` writes reads back as itself (`render`, then
/// `decode`, then through the port): a `"` in a path, a path outside
/// ASCII, and the largest record the rules admit, a model of 128 bytes
/// and five paths of 4,095 bytes, each of `"`, which TOML escapes, so it
/// renders twice its bytes and stays under the 65,536-byte cap.
#[test]
fn probe_record_round_trip() {
    let quoted = String::from("lib/\"quoted\".js");
    let wide = format!("lib/{}", "\"".repeat(4_091));
    let model = "\"".repeat(128);
    let records = [
        probe("model-x", &[&quoted, "lib/caf\u{e9}.js"], false),
        Probe::new(&model, day(), vec![wide.clone(); 5], false).expect("largest"),
    ];
    for record in &records {
        let text = crate::probe_file::render(record);
        assert!(text.len() <= crate::MAX_PROBE_TOML, "{}", text.len());
        assert_eq!(
            crate::probe_file::decode(text.as_bytes()).as_ref(),
            Ok(record)
        );
    }
    assert!(crate::probe_file::render(&records[1]).len() > 40_000);
    let (f, case) = built_one();
    for record in &records {
        f.write_probe(&id("case-1"), &case.stamp, record)
            .expect("write_probe");
    }
    let mut got = f.read(&id("case-1")).expect("read").probes;
    got.sort_by(|a, b| a.model().cmp(b.model()));
    let mut want = records.to_vec();
    want.sort_by(|a, b| a.model().cmp(b.model()));
    assert_eq!(got, want);
}

/// A record file of exactly 65,536 bytes reads; one byte more is refused
/// before it is parsed.
#[test]
fn probe_record_cap_holds_at_its_edge() {
    let (f, case) = built_one();
    let record = probe("model-x", &["lib/other.js"], false);
    f.write_probe(&id("case-1"), &case.stamp, &record)
        .expect("write_probe");
    let path = probes_dir(&f).join(crate::probe_file::file_name("model-x"));
    let mut bytes = fs::read(&path).expect("record");
    let current = bytes.len();
    bytes.extend(comment(crate::MAX_PROBE_TOML - current));
    fs::write(&path, &bytes).expect("pad");
    assert_eq!(f.read(&id("case-1")).expect("read").probes, [record]);
    bytes.push(b' ');
    fs::write(&path, &bytes).expect("pad");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("probes"));
}

/// The rules of `probes/`: a name that is not the SHA-256 of its record's
/// model, a name of no record's form, `probes` as a symbolic link or a
/// file, an unknown key and a wrong `format` are refused, naming the key;
/// 64 records read and a 65th is refused; a `.`-prefixed leftover of a
/// write is skipped. (`probes` across a mount needs a mount namespace:
/// `boneli-acceptance`'s `case::files::a_mount_inside_a_case_set_is_refused`.)
#[test]
fn probe_dir_rules() {
    let (f, case) = built_one();
    let dir = probes_dir(&f);
    // A leftover temporary file and no record.
    fs::create_dir(&dir).expect("probes");
    fs::write(dir.join(".probe.toml.tmp-0123"), "not toml").expect("leftover");
    assert_eq!(f.read(&id("case-1")).expect("read").probes, []);
    // A record under another model's name.
    let record = probe("model-x", &["lib/other.js"], false);
    let wrong = dir.join(crate::probe_file::file_name("model-y"));
    fs::write(&wrong, crate::probe_file::render(&record)).expect("record");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("probes.model"));
    fs::remove_file(&wrong).expect("remove");
    // A name of no record's form, upper-case hex included.
    for name in [
        String::from("notes.txt"),
        crate::probe_file::file_name("model-x").to_uppercase(),
        format!("{}.toml.bak", "0".repeat(64)),
    ] {
        fs::write(dir.join(&name), "x").expect("foreign");
        assert_eq!(read_key(&f, "case-1").as_deref(), Some("probes"), "{name}");
        fs::remove_file(dir.join(&name)).expect("remove");
    }
    // An unknown key and a wrong format.
    let right = dir.join(crate::probe_file::file_name("model-x"));
    let text = crate::probe_file::render(&record);
    for (bad, key) in [
        (format!("{text}extra = 1\n"), "probes.extra"),
        (text.replace("format = 1", "format = 2"), "probes.format"),
        (text.replace("hit = false", "hit = \"no\""), "probes.hit"),
        (
            text.replace("probed_on = \"2027-04-01\"", "probed_on = \"2027-02-29\""),
            "probes.probed_on",
        ),
    ] {
        fs::write(&right, bad).expect("record");
        assert_eq!(read_key(&f, "case-1").as_deref(), Some(key));
    }
    fs::remove_file(&right).expect("remove");
    // 64 records read; a 65th is refused.
    for k in 0..crate::MAX_PROBE_RECORDS {
        let model = format!("model-{k}");
        f.write_probe(
            &id("case-1"),
            &case.stamp,
            &probe(&model, &["lib/other.js"], false),
        )
        .expect("write_probe");
    }
    assert_eq!(f.read(&id("case-1")).expect("read").probes.len(), 64);
    let last = probe("model-64", &["lib/other.js"], false);
    fs::write(
        dir.join(crate::probe_file::file_name("model-64")),
        crate::probe_file::render(&last),
    )
    .expect("65th");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("probes"));
    // `probes` as a file, then as a link to a directory of good records.
    let kept = f.dir("kept-probes");
    fs::rename(&dir, &kept).expect("move");
    fs::remove_file(kept.join(crate::probe_file::file_name("model-64"))).expect("remove");
    fs::write(&dir, "").expect("file");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("probes"));
    let got = f.write_probe(&id("case-1"), &case.stamp, &record);
    assert!(
        matches!(&got, Err(CasesError::Invalid { key, .. }) if key == "probes"),
        "{got:?}"
    );
    fs::remove_file(&dir).expect("remove");
    symlink(&kept, &dir).expect("link");
    assert_eq!(read_key(&f, "case-1").as_deref(), Some("probes"));
}

/// `write_probe` makes `probes/` at mode 0700, leaves no temporary file,
/// and keeps the case's sources and `built.toml` byte for byte.
#[test]
fn write_probe_leaves_the_case_alone() {
    let (f, case) = built_one();
    let before: Vec<(PathBuf, Vec<u8>)> = files_of(&f.dir("case-1"));
    let record = probe("model-x", &["lib/other.js"], false);
    f.write_probe(&id("case-1"), &case.stamp, &record)
        .expect("write_probe");
    let dir = probes_dir(&f);
    assert_eq!(
        fs::metadata(&dir).expect("probes").permissions().mode() & 0o777,
        0o700
    );
    let names: Vec<String> = fs::read_dir(&dir)
        .expect("list")
        .map(|e| e.expect("entry").file_name().into_string().expect("name"))
        .collect();
    assert_eq!(names, [crate::probe_file::file_name("model-x")]);
    let after: Vec<(PathBuf, Vec<u8>)> = files_of(&f.dir("case-1"))
        .into_iter()
        .filter(|(p, _)| !p.starts_with(&dir))
        .collect();
    assert_eq!(before, after);
    assert_eq!(f.read(&id("case-1")).expect("read").stamp, case.stamp);
}

/// Every regular file beneath `dir` with its bytes, by path.
fn files_of(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(next) = todo.pop() {
        for entry in fs::read_dir(&next).expect("list") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                todo.push(path);
            } else {
                let bytes = fs::read(&path).expect("read");
                out.push((path, bytes));
            }
        }
    }
    out.sort();
    out
}

/// Two writers of one model at once, `hits` saying which write a hit:
/// their results, after which one record and one name are left.
fn race_probe_writers(hits: [bool; 2]) -> (Vec<Result<(), CasesError>>, Probe) {
    let (f, case) = built_one();
    let f = Arc::new(f);
    let barrier = Arc::new(Barrier::new(2));
    let writers: Vec<_> = hits
        .into_iter()
        .enumerate()
        .map(|(k, hit)| {
            let (f, barrier, stamp) = (Arc::clone(&f), Arc::clone(&barrier), case.stamp.clone());
            let truth = case.hidden.truth()[0].path().to_string();
            std::thread::spawn(move || {
                let paths = if hit {
                    vec![format!("lib/other-{k}.js"), truth]
                } else {
                    vec![format!("lib/other-{k}.js")]
                };
                let record = Probe::new("model-x", day(), paths, hit).expect("record");
                barrier.wait();
                f.write_probe(&id("case-1"), &stamp, &record)
            })
        })
        .collect();
    let results: Vec<_> = writers
        .into_iter()
        .map(|w| w.join().expect("writer"))
        .collect();
    let mut kept = f.read(&id("case-1")).expect("read").probes;
    assert_eq!(kept.len(), 1, "{results:?}");
    let names = fs::read_dir(probes_dir(&f)).expect("list").count();
    assert_eq!(names, 1, "no temporary name is left");
    (results, kept.remove(0))
}

/// Two writers of one model at once: of two misses exactly one links and
/// the other gets `AlreadyProbed`; of a hit and a miss the hit is kept
/// whichever comes first (review run 1 of #360 part 1), so a racing miss
/// never makes the case count; of two hits both succeed and one is kept.
#[test]
fn racing_probe_writers_write_one_record() {
    let probed = Err(CasesError::AlreadyProbed(id("case-1")));
    for _ in 0..20 {
        let (results, kept) = race_probe_writers([false, false]);
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert!(results.contains(&probed), "{results:?}");
        assert!(!kept.hit());

        let (results, kept) = race_probe_writers([true, false]);
        assert_eq!(results[0], Ok(()), "{results:?}");
        assert!(results[1] == Ok(()) || results[1] == probed, "{results:?}");
        assert!(kept.hit(), "{results:?}");
        assert_eq!(kept.paths()[0], "lib/other-0.js");

        let (results, kept) = race_probe_writers([true, true]);
        assert!(results.contains(&Ok(())), "{results:?}");
        assert!(
            results.iter().all(|r| *r == Ok(()) || *r == probed),
            "{results:?}"
        );
        assert!(kept.hit());
    }
}

/// A stored hit by the first path of a list (#442) reads while the truth
/// is unchanged; once the truth is edited and the case built again, the
/// list is more than five paths and no hit, so the guess rule refuses it
/// and the read names `probes.paths`, not `probes.hit`.
#[test]
fn stale_probe_list_refused_by_its_paths() {
    let (f, case) = built_one();
    let truth = case.hidden.truth()[0].path().to_string();
    let list = format!("{truth}, a.js, b.js, c.js, d.js, e.js");
    f.write_probe(
        &id("case-1"),
        &case.stamp,
        &probe("model-x", &[&list], true),
    )
    .expect("write_probe");
    assert!(f.read(&id("case-1")).expect("read").probes[0].hit());
    let dir = f.dir("case-1");
    fs::remove_file(dir.join("built.toml")).expect("unbuild");
    let toml = fs::read_to_string(dir.join("case.toml")).expect("case.toml");
    let edited = toml.replace(&format!("\"{truth}\""), "\"lib/rate.js\"");
    assert_ne!(toml, edited, "the truth path is edited");
    fs::write(dir.join("case.toml"), edited).expect("edit");
    let got = f.read(&id("case-1"));
    assert!(
        matches!(&got, Err(CasesError::Invalid { key, .. }) if key == "probes.paths"),
        "{got:?}"
    );
}

/// A stored hit that the current truth no longer gives: the record was
/// written against one truth, then the truth was edited and the case
/// built again; its read refuses the record, naming `probes.hit`.
#[test]
fn stale_probe_judgement_refused() {
    let (f, case) = built_one();
    let truth = case.hidden.truth()[0].path().to_string();
    let record = probe("model-x", &[&truth], true);
    f.write_probe(&id("case-1"), &case.stamp, &record)
        .expect("write_probe");
    let dir = f.dir("case-1");
    fs::remove_file(dir.join("built.toml")).expect("unbuild");
    let toml = fs::read_to_string(dir.join("case.toml")).expect("case.toml");
    let moved = format!("{truth}.moved");
    assert!(
        toml.contains(&format!("\"{truth}\"")),
        "the truth path is written once"
    );
    fs::write(
        dir.join("case.toml"),
        toml.replace(&format!("\"{truth}\""), &format!("\"{moved}\"")),
    )
    .expect("edit");
    let got = f.read(&id("case-1"));
    assert!(
        matches!(&got, Err(CasesError::Invalid { key, .. }) if key == "probes.hit"),
        "{got:?}"
    );
    // A record whose paths still give its judgement reads.
    fs::remove_file(probes_dir(&f).join(crate::probe_file::file_name("model-x"))).expect("rm");
    fs::write(
        probes_dir(&f).join(crate::probe_file::file_name("model-x")),
        crate::probe_file::render(&probe("model-x", &[&truth], false)),
    )
    .expect("miss");
    assert_eq!(f.read(&id("case-1")).expect("read").probes.len(), 1);
}
