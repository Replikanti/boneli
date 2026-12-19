//! The adapter's tests: the contract suite on temporary directories, and
//! the file, root and codec rules (ADR-100, D5).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use boneli_app::contract::cases::{
    Author, BROKEN, Broken, PARTS, SourcePart, every_built, hidden_values, sample,
};
use boneli_app::{Built, Case, CaseText, Cases, CasesError, SourceStamp, contract};
use boneli_domain::CaseId;

use crate::case_file::{self, RESERVED};
use crate::{MAX_CASE_TOML, MAX_CHANGE, MAX_ORACLE, MAX_REPLICA, TomlCases, built_file};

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

fn text_of(case: &Case) -> CaseText {
    CaseText::of(
        &case.visible,
        &case.hidden,
        &case.source.repo,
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

    fn edit(&self, adapter: &Fixture, name: &str, part: SourcePart) -> Result<(), String> {
        let dir = adapter.dir(name);
        let done = match part {
            SourcePart::Description => {
                let path = dir.join("case.toml");
                fs::read_to_string(&path).and_then(|text| {
                    fs::write(
                        &path,
                        text.replacen("\ntitle = \"", "\ntitle = \"Edited: ", 1),
                    )
                })
            }
            SourcePart::Body => append(&dir.join("ticket.md"), b"\nEdited."),
            SourcePart::Oracle => append(&dir.join("oracle").join(ORACLE_FILE), b"// edited\n"),
            SourcePart::Change => {
                let fix = dir.join("fix.diff");
                let path = if fix.exists() {
                    fix
                } else {
                    dir.join("injection.diff")
                };
                append(&path, b" edited\n")
            }
            SourcePart::Replica => append(&dir.join(REPLICA_FILE), b"# edited\n"),
        };
        done.map_err(|e| e.to_string())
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
    let mut bad_replica: Vec<String> = ["", "..", "../replica.toml", "a/b", ".x", long.as_str()]
        .iter()
        .map(|s| String::from(*s))
        .collect();
    bad_replica.extend(RESERVED.iter().map(|s| String::from(*s)));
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
    let edits: [(&str, &str, &str, &str); 6] = [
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

/// Each of the five sources edited after the build makes the case stale,
/// on a real and an injected case (the contract's clause, here per file).
#[test]
fn an_edit_of_each_source_is_stale() {
    for real in [true, false] {
        for part in PARTS {
            let (f, _) = one(real);
            let stamp = f.read(&id("case-1")).expect("read").stamp;
            f.write_built(&id("case-1"), &stamp, &built_of(0))
                .expect("write");
            TomlAuthor.edit(&f, "case-1", part).expect("edit");
            assert_eq!(
                f.read(&id("case-1")),
                Err(CasesError::Stale(id("case-1"))),
                "{part:?}"
            );
            assert_eq!(
                f.write_built(&id("case-1"), &stamp, &built_of(0)),
                Err(CasesError::Stale(id("case-1"))),
                "{part:?}"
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
