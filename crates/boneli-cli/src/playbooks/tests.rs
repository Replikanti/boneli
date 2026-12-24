//! The format and the directory rules, on placeholder texts.

use super::*;

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;

use crate::log::tests::Lines;
use crate::work::tests::Scratch;

/// A placeholder text of a test: longer than any marker these tests make,
/// and no playbook.
fn text(what: &str, id: &str) -> String {
    format!(
        "Placeholder {what} of the test playbook {id}. It only fills the field \
         and has to be longer than the marker that would replace it."
    )
}

/// A whole file in the format, the texts as literal multi-line strings.
fn file_with(id: &str, stage: &str, system: &str, task: &str) -> String {
    format!(
        "format = 1\nid = \"{id}\"\nstage = \"{stage}\"\nagent = \"claude-code\"\n\
         system = '''\n{system}'''\ntask = '''\n{task}'''\n"
    )
}

fn file(id: &str, stage: &str) -> String {
    file_with(id, stage, &text("system", id), &text("task", id))
}

/// The four debugging stages' names.
const DEBUGGING: [&str; 4] = ["triage", "reproduction", "root_cause", "fix"];

/// A private directory with `files` (name, content), each mode 0600.
fn dir_with(files: &[(&str, String)]) -> Scratch {
    let scratch = Scratch::new();
    for (name, content) in files {
        let path = scratch.path().join(name);
        fs::write(&path, content).expect("write");
        chmod(&path, 0o600);
    }
    scratch
}

/// A directory with one file per debugging stage, `<stage>.toml`.
pub(crate) fn four() -> Scratch {
    let files: Vec<_> = DEBUGGING
        .iter()
        .map(|s| (format!("{s}.toml"), file(&format!("t-{s}"), s)))
        .collect();
    let files: Vec<_> = files.iter().map(|(n, c)| (n.as_str(), c.clone())).collect();
    dir_with(&files)
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn refused(dir: &Path) -> Vec<String> {
    match load(dir) {
        Err(e) => {
            assert!(!e.problems.is_empty());
            e.problems
        }
        Ok(got) => panic!("{} loaded as {got:?}", dir.display()),
    }
}

fn parsed(text: &str) -> (Stage, Playbook) {
    parse("p.toml", text.as_bytes()).unwrap_or_else(|e| panic!("{text}\n{e:?}"))
}

fn parse_problems(text: &str) -> Vec<String> {
    match parse("p.toml", text.as_bytes()) {
        Err(problems) => {
            assert!(!problems.is_empty());
            problems
        }
        Ok(got) => panic!("{text}\nparsed as {got:?}"),
    }
}

/// Whether one of `problems` holds every one of `words`.
fn says(problems: &[String], words: &[&str]) -> bool {
    problems.iter().any(|p| words.iter().all(|w| p.contains(w)))
}

/// The texts and the version `boneli-acceptance`'s
/// `bench::edge::row_takes_the_version_the_cli_loads` gives the benchmark's
/// playbook directory of the same two texts (ADR-078): one constant on
/// both sides.
const SHARED_SYSTEM: &str = "Placeholder system text that the CLI and the benchmark version \
                             tests share; it only fills the field and is longer than any marker.";
const SHARED_TASK: &str = "Placeholder task text that the CLI and the benchmark version tests \
                           share; it only fills the field and is longer than any marker.";
const SHARED_VERSION: &str = "sha256-5e771dd89e8eff1f";

#[test]
fn playbook_version_is_adr_078s() {
    let bytes = file("t-triage", "triage");
    let (stage, playbook) = parsed(&bytes);
    assert_eq!(stage, Stage::Triage);
    assert_eq!(
        playbook.version,
        playbook_version(&playbook.system, &playbook.task)
    );
    assert!(
        playbook.version.starts_with("sha256-"),
        "{}",
        playbook.version
    );
    assert_eq!(playbook.version.len(), 7 + 16);
    // A comment and the order of the keys change the file, not the texts.
    let (_, commented) = parsed(&format!("# a comment\n{bytes}# another\n"));
    assert_eq!(commented.version, playbook.version);
    let (_, reordered) = parsed(&bytes.replace("format = 1\n", "").replace(
        "agent = \"claude-code\"\n",
        "agent = \"claude-code\"\nformat = 1\n",
    ));
    assert_eq!(reordered.version, playbook.version);
    // A byte more in a text is another version.
    let (_, other) = parsed(&file_with(
        "t-triage",
        "triage",
        &text("system", "t-triage"),
        &format!("{}.", text("task", "t-triage")),
    ));
    assert_ne!(other.version, playbook.version);
    // Through the directory, too.
    let dir = four();
    let loaded = load(dir.path()).expect("load");
    for (_, playbook) in loaded.each() {
        assert_eq!(
            playbook.version,
            playbook_version(&playbook.system, &playbook.task)
        );
    }
}

#[test]
fn cli_version_is_the_benchmarks() {
    let (_, playbook) = parsed(&file_with("t", "triage", SHARED_SYSTEM, SHARED_TASK));
    assert_eq!(playbook.system, SHARED_SYSTEM);
    assert_eq!(playbook.task, SHARED_TASK);
    assert_eq!(playbook.version, SHARED_VERSION);
}

#[test]
fn fields_are_read_as_written() {
    let id = "t-fix";
    let (stage, playbook) = parsed(&file(id, "fix"));
    assert_eq!(stage, Stage::Fix);
    assert_eq!(playbook.id, id);
    assert_eq!(playbook.system, text("system", id));
    assert_eq!(playbook.task, text("task", id));
    for (stage, name, job) in [
        (Stage::Triage, "triage", JobKind::Triage),
        (Stage::Reproduction, "reproduction", JobKind::Reproduction),
        (Stage::RootCause, "root_cause", JobKind::RootCause),
        (Stage::Fix, "fix", JobKind::Fix),
        (Stage::Environment, "environment", JobKind::Environment),
    ] {
        assert_eq!(stage.name(), name);
        assert_eq!(stage.job(), job);
        assert_eq!(parsed(&file("t", name)).0, stage);
    }
}

#[test]
fn one_playbook_per_stage() {
    // Values of `stage` that are none, and of `agent`.
    for stage in ["Triage", "TRIAGE", "triage ", "plan", "write_fix", ""] {
        let problems = parse_problems(&file("t", stage));
        assert!(
            says(&problems, &["p.toml", "stage"]),
            "{stage:?}: {problems:?}"
        );
    }
    for agent in ["Claude-Code", "claude", "codex", ""] {
        let text = file("t", "fix").replace("\"claude-code\"", &format!("\"{agent}\""));
        let problems = parse_problems(&text);
        assert!(
            says(&problems, &["p.toml", "agent"]),
            "{agent:?}: {problems:?}"
        );
    }
    for format in ["0", "2", "-1", "\"1\""] {
        let text = file("t", "fix").replace("format = 1", &format!("format = {format}"));
        let problems = parse_problems(&text);
        assert!(
            says(&problems, &["p.toml", "format"]),
            "{format}: {problems:?}"
        );
    }

    // The directory: each debugging stage once.
    let one = |name: &str, stage: &str| (format!("{name}.toml"), file(name, stage));
    let names = |files: Vec<(String, String)>| -> Vec<String> {
        let files: Vec<_> = files.iter().map(|(n, c)| (n.as_str(), c.clone())).collect();
        refused(dir_with(&files).path())
    };
    let missing = names(vec![
        one("a", "triage"),
        one("b", "reproduction"),
        one("c", "fix"),
    ]);
    assert!(says(&missing, &["root_cause"]), "{missing:?}");
    assert_eq!(missing.len(), 1, "{missing:?}");
    let twice = names(vec![
        one("a", "triage"),
        one("a2", "triage"),
        one("b", "reproduction"),
        one("c", "root_cause"),
        one("d", "fix"),
    ]);
    assert!(says(&twice, &["triage", "a.toml", "a2.toml"]), "{twice:?}");
    let environment_twice = names(vec![
        one("a", "triage"),
        one("b", "reproduction"),
        one("c", "root_cause"),
        one("d", "fix"),
        one("e", "environment"),
        one("e2", "environment"),
    ]);
    assert!(
        says(&environment_twice, &["environment", "e.toml", "e2.toml"]),
        "{environment_twice:?}"
    );
}

#[test]
fn environment_stage_is_optional() {
    let dir = four();
    let loaded = load(dir.path()).expect("four");
    assert_eq!(loaded.environment, None);
    let stages: Vec<_> = loaded.each().iter().map(|(s, _)| *s).collect();
    assert_eq!(stages, Stage::ALL[..4]);
    let path = dir.path().join("env.toml");
    fs::write(&path, file("t-env", "environment")).expect("write");
    chmod(&path, 0o600);
    let loaded = load(dir.path()).expect("five");
    let environment = loaded.environment.as_ref().expect("environment");
    assert_eq!(environment.id, "t-env");
    let each = loaded.each();
    assert_eq!(each.len(), 5);
    assert_eq!(each[4], (Stage::Environment, environment));
    for (stage, playbook) in &each[..4] {
        assert_eq!(Some(*playbook), loaded.agent.get(stage.job()));
    }
}

#[test]
fn unknown_playbook_keys_are_refused() {
    let good = file("t", "fix");
    for (extra, key) in [
        ("model = \"haiku\"\n", "model"),
        ("[limits]\nturns = 3\n", "limits"),
        ("\"a b\" = 1\n", "\"a b\""),
    ] {
        let problems = parse_problems(&format!("{good}{extra}"));
        assert!(
            says(&problems, &["p.toml", key, "no key"]),
            "{key}: {problems:?}"
        );
    }
    for key in ["format", "id", "stage", "agent", "system", "task"] {
        let without: String = good
            .split_inclusive('\n')
            .scan(false, |inside, line| {
                // Drop the key's line, and a text's lines up to its end.
                let starts = line.starts_with(&format!("{key} = "));
                let keep = !(*inside || starts);
                if starts && line.ends_with("'''\n") {
                    *inside = true;
                } else if *inside && line.ends_with("'''\n") {
                    *inside = false;
                }
                Some(if keep { line } else { "" })
            })
            .collect();
        assert!(!without.contains(&format!("{key} = ")), "{without}");
        let problems = parse_problems(&without);
        assert!(
            says(&problems, &["p.toml", key, "missing"]),
            "{key}: {problems:?}"
        );
    }
    // A key is echoed as a short prefix and its length: text written
    // where a key should be stays out of the problem.
    let secret = "SECRETTEXT".repeat(1_000);
    for (extra, shown) in [
        (
            format!("{secret} = 1\n"),
            "\"SECRETTEXTSECRET\"... (10000 bytes)",
        ),
        (
            format!("\"{secret} x\" = 1\n"),
            "\"SECRETTEXTSECRET\"... (10002 bytes)",
        ),
    ] {
        let problems = parse_problems(&format!("{good}{extra}"));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            says(&problems, &["p.toml", shown, "no key"]),
            "{problems:?}"
        );
        assert!(problems[0].len() < 100, "{problems:?}");
        assert!(!problems[0].contains("SECRETTEXTSECRETT"), "{problems:?}");
    }
    // At the cap the key is shown whole.
    let problems = parse_problems(&format!("{good}{} = 1\n", "k".repeat(16)));
    assert!(
        says(&problems, &["p.toml", &"k".repeat(16), "no key"]),
        "{problems:?}"
    );
    assert!(!says(&problems, &["bytes"]), "{problems:?}");
    let typed = good.replace("id = \"t\"", "id = 7");
    let problems = parse_problems(&typed);
    assert!(
        says(&problems, &["p.toml", "id", "a string", "an integer"]),
        "{problems:?}"
    );
    let problems = parse_problems("format = 1\nid = [\n");
    assert!(says(&problems, &["p.toml", "TOML"]), "{problems:?}");
}

#[test]
fn playbook_id_bounds() {
    let id_of = |id: &str| parse("p.toml", file(id, "triage").as_bytes());
    for id in ["a", &"a".repeat(64), "A.b_c-9"] {
        let (_, playbook) = id_of(id).unwrap_or_else(|e| panic!("{id}: {e:?}"));
        assert_eq!(playbook.id, id);
    }
    for id in ["", &"a".repeat(65), "a/b", "a b", "\u{17e}", "a\u{200b}"] {
        let problems = id_of(id).expect_err(id);
        assert!(says(&problems, &["p.toml", "Id"]), "{id:?}: {problems:?}");
    }
}

#[test]
fn playbook_text_at_least_its_marker() {
    // `[playbook a sha256-<16 hex>]`: 10 + 1 + 1 + 23 + 1 bytes.
    let marker = 36;
    let long = "x".repeat(marker);
    let short = "x".repeat(marker - 1);
    for (system, task, ok) in [
        (&long, &long, true),
        (&short, &long, false),
        (&long, &short, false),
    ] {
        // Without the literal string's first newline, the text is exactly
        // the bytes between the quotes.
        let text = format!(
            "format = 1\nid = \"a\"\nstage = \"triage\"\nagent = \"claude-code\"\n\
             system = '{system}'\ntask = '{task}'\n"
        );
        match parse("p.toml", text.as_bytes()) {
            Ok((_, playbook)) => {
                assert!(ok, "{} {}", system.len(), task.len());
                assert_eq!(playbook.system.len(), system.len());
            }
            Err(problems) => {
                assert!(!ok, "{problems:?}");
                assert!(says(&problems, &["p.toml", "marker"]), "{problems:?}");
            }
        }
    }
}

#[test]
fn playbook_refusals_name_the_file() {
    let secret = "Q7 this sentence stands for a private text and is long enough to be one";
    let padded = |head: &str| format!("{head}{secret}{}", " and more".repeat(8));
    let basic = |s: &str| {
        let mut out = String::from("\"");
        for c in s.chars() {
            match c {
                '\0' => out.push_str("\\u0000"),
                '"' => out.push_str("\\\""),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    };
    let cases = [
        ("blank", basic(&" ".repeat(200)), "blank"),
        ("zero-width", basic(&"\u{200b}".repeat(100)), "blank"),
        ("nul", basic(&padded("\0")), "NUL"),
        ("dash", basic(&padded("-")), "'-'"),
        ("marker", basic(&padded("[credential] ")), "marker"),
    ];
    for (name, task, why) in cases {
        let text = format!(
            "format = 1\nid = \"t\"\nstage = \"fix\"\nagent = \"claude-code\"\n\
             system = {}\ntask = {task}\n",
            basic(&padded("")),
        );
        let file = format!("{name}.toml");
        let problems = parse(&file, text.as_bytes()).expect_err(name);
        assert!(says(&problems, &[&file, why]), "{name}: {problems:?}");
        for problem in &problems {
            assert!(!problem.contains("Q7"), "{name}: {problem}");
            assert!(!problem.contains("and more"), "{name}: {problem}");
        }
    }
}

#[test]
fn largest_texts_fit_the_file() {
    let big = "y".repeat(MAX_TASK_BYTES);
    let text = file_with("a", "fix", &big, &big);
    assert!(text.len() <= MAX_PLAYBOOK_FILE_BYTES, "{}", text.len());
    let (_, playbook) = parsed(&text);
    assert_eq!(playbook.task.len(), MAX_TASK_BYTES);
    // One byte more is `check_playbook`'s.
    let over = file_with("a", "fix", &big, &format!("{big}y"));
    let problems = parse_problems(&over);
    assert!(says(&problems, &["p.toml", "131071"]), "{problems:?}");
}

#[test]
fn playbook_dir_rules() {
    // The cap: a file of exactly the bound loads, one byte more does not.
    let dir = four();
    let path = dir.path().join("fix.toml");
    let mut bytes = fs::read(&path).expect("read");
    bytes.extend_from_slice(b"#");
    bytes.resize(MAX_PLAYBOOK_FILE_BYTES - 1, b'x');
    bytes.push(b'\n');
    fs::write(&path, &bytes).expect("write");
    load(dir.path()).expect("a file at the bound");
    bytes.insert(bytes.len() - 1, b'x');
    fs::write(&path, &bytes).expect("write");
    let problems = refused(dir.path());
    assert!(says(&problems, &["fix.toml", "266238"]), "{problems:?}");

    // Entries that are no playbook file.
    let other = |make: &dyn Fn(&Path), name: &str, why: &str| {
        let dir = four();
        make(&dir.path().join(name));
        let problems = refused(dir.path());
        assert!(says(&problems, &[name, why]), "{name}: {problems:?}");
    };
    other(
        &|p| symlink(p.with_file_name("fix.toml"), p).expect("symlink"),
        "link.toml",
        "symlink",
    );
    other(
        &|p| fs::create_dir(p).expect("mkdir"),
        "sub.toml",
        "directory",
    );
    other(
        &|p| {
            let made = Command::new("mkfifo").arg(p).status().expect("mkfifo");
            assert!(made.success());
        },
        "pipe.toml",
        "FIFO",
    );
    other(
        &|p| {
            fs::write(p, file("t-env", "environment")).expect("write");
            chmod(p, 0o600);
        },
        "notes.txt",
        ".toml",
    );
    other(
        &|p| {
            fs::write(p, file("t-env", "environment")).expect("write");
            chmod(p, 0o600);
        },
        ".toml",
        ".toml",
    );
    // A file others could change: refused by the layout before it is
    // opened.
    let dir = four();
    chmod(&dir.path().join("fix.toml"), 0o620);
    let problems = refused(dir.path());
    assert!(
        says(&problems, &["fix.toml", "0600 or 0400", "0620"]),
        "{problems:?}"
    );

    // 64 entries are read, the 65th is refused.
    let dir = four();
    for n in 0..60 {
        let path = dir.path().join(format!("x{n:02}.toml"));
        fs::write(&path, file(&format!("x{n}"), "nothing")).expect("write");
        chmod(&path, 0o600);
    }
    let problems = refused(dir.path());
    assert!(!says(&problems, &["more than 64"]), "{problems:?}");
    assert!(says(&problems, &["x00.toml", "stage"]), "{problems:?}");
    let path = dir.path().join("x60.toml");
    fs::write(&path, "").expect("write");
    chmod(&path, 0o600);
    let problems = refused(dir.path());
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(says(&problems, &["more than 64"]), "{problems:?}");

    // An empty directory names the four stages.
    let empty = Scratch::new();
    let problems = refused(empty.path());
    for stage in DEBUGGING {
        assert!(says(&problems, &[stage]), "{stage}: {problems:?}");
    }
    assert!(!says(&problems, &["environment"]), "{problems:?}");

    // The directory itself: named as the playbook directory, never by
    // the store-root words of the ancestor rule.
    let dir = four();
    for mode in [0o770, 0o1777] {
        chmod(dir.path(), mode);
        let problems = refused(dir.path());
        assert_eq!(problems.len(), 1, "{mode:o}: {problems:?}");
        assert!(
            says(&problems, &["the playbook directory", "0700 or 0500"]),
            "{mode:o}: {problems:?}"
        );
        assert!(!says(&problems, &["store root"]), "{problems:?}");
        assert!(!says(&problems, &["the root"]), "{problems:?}");
    }
    chmod(dir.path(), 0o700);
    let problems = refused(&dir.path().join("fix.toml"));
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        says(&problems, &["the playbook directory", "not a directory"]),
        "{problems:?}"
    );
    let problems = refused(&dir.path().join("absent"));
    assert_eq!(problems.len(), 1, "{problems:?}");
    // A directory above that others could change: they could rename
    // another directory over this one.
    let open = Scratch::new();
    let inner = open.path().join("playbooks");
    fs::create_dir(&inner).expect("mkdir");
    chmod(&inner, 0o700);
    for name in DEBUGGING {
        let path = inner.join(format!("{name}.toml"));
        fs::write(&path, file(name, name)).expect("write");
        chmod(&path, 0o600);
    }
    load(&inner).expect("below a private directory");
    chmod(open.path(), 0o777);
    let problems = refused(&inner);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        says(
            &problems,
            &[
                "the playbook directory",
                "above it",
                "must not be writable by its group or others"
            ]
        ),
        "{problems:?}"
    );
    assert!(!says(&problems, &["store root"]), "{problems:?}");
    assert!(!says(&problems, &["the root"]), "{problems:?}");
    chmod(open.path(), 0o700);
    // A symlink to the directory is followed: the rules hold for where it
    // leads.
    let holder = Scratch::new();
    let link = holder.path().join("playbooks");
    symlink(dir.path(), &link).expect("symlink");
    load(&link).expect("through a symlink");
}

/// Layout (a) on real files (ADR-099, D4): a runner-owned directory and
/// its files are read by the runner alone. Layout (b) needs root; its
/// rules are `root_owned_layout` and its siblings, and the real tree is
/// the host test `root_owned_playbooks_are_read_through_the_group`.
#[test]
fn playbooks_are_private() {
    for mode in [0o600, 0o400] {
        let dir = four();
        chmod(&dir.path().join("fix.toml"), mode);
        load(dir.path()).unwrap_or_else(|e| panic!("{mode:o}: {e}"));
    }
    for mode in [0o644, 0o640, 0o604, 0o700, 0o500, 0o610, 0o601, 0o2600] {
        let dir = four();
        chmod(&dir.path().join("fix.toml"), mode);
        let problems = refused(dir.path());
        assert_eq!(problems.len(), 1, "{mode:o}: {problems:?}");
        assert!(
            says(
                &problems,
                &[
                    "fix.toml",
                    "0600 or 0400",
                    &format!("{mode:o}"),
                    "no one else"
                ]
            ),
            "{mode:o}: {problems:?}"
        );
    }
    for mode in [0o700, 0o500] {
        let dir = four();
        chmod(dir.path(), mode);
        let loaded = load(dir.path());
        chmod(dir.path(), 0o700);
        loaded.unwrap_or_else(|e| panic!("{mode:o}: {e}"));
    }
    for mode in [0o750, 0o705, 0o755, 0o710, 0o701, 0o740, 0o704, 0o2700] {
        let dir = four();
        chmod(dir.path(), mode);
        let problems = refused(dir.path());
        chmod(dir.path(), 0o700);
        assert_eq!(problems.len(), 1, "{mode:o}: {problems:?}");
        assert!(
            says(
                &problems,
                &[
                    "the playbook directory",
                    "0700 or 0500",
                    &format!("{mode:o}"),
                    "no one else"
                ]
            ),
            "{mode:o}: {problems:?}"
        );
    }
}

/// A runner of uid 1000, group 1000, in the supplementary groups 10 and
/// 2000 (and its own).
fn runner() -> Runner {
    Runner {
        uid: 1000,
        gid: 1000,
        groups: vec![10, 1000, 2000],
    }
}

const DIR_TYPE: u32 = 0o040_000;
const FILE_TYPE: u32 = 0o100_000;

fn layout(entry: Entry, owner: u32, group: u32, mode: u32) -> Result<Layout, String> {
    let kind = match entry {
        Entry::Directory => DIR_TYPE,
        Entry::File => FILE_TYPE,
    };
    layout_problem(entry, owner, group, kind | mode, &runner())
}

fn refused_layout(entry: Entry, owner: u32, group: u32, mode: u32, words: &[&str]) {
    let why = layout(entry, owner, group, mode)
        .err()
        .unwrap_or_else(|| panic!("{entry:?} {owner}:{group} {mode:04o} passed"));
    let shown = format!("{mode:04o}");
    for word in words.iter().copied().chain([shown.as_str()]) {
        assert!(
            why.contains(word),
            "{entry:?} {owner}:{group} {mode:04o}: {why}"
        );
    }
}

/// Layout (a): owned by the runner's user, which alone reads it; the
/// group does not matter.
#[test]
fn runner_owned_layout() {
    for group in [1000, 4242, 0] {
        for mode in [0o700, 0o500] {
            assert_eq!(
                layout(Entry::Directory, 1000, group, mode),
                Ok(Layout::RunnerOwned),
                "{mode:o}"
            );
        }
        for mode in [0o600, 0o400] {
            assert_eq!(
                layout(Entry::File, 1000, group, mode),
                Ok(Layout::RunnerOwned),
                "{mode:o}"
            );
        }
    }
    let words = [
        "the user this program runs as",
        "0700 or 0500",
        "no one else",
    ];
    for mode in [
        0o750, 0o550, 0o770, 0o755, 0o705, 0o701, 0o710, 0o740, 0o704, 0o600, 0o2700, 0o1700,
    ] {
        refused_layout(Entry::Directory, 1000, 1000, mode, &words);
    }
    let words = [
        "the user this program runs as",
        "0600 or 0400",
        "no one else",
    ];
    for mode in [
        0o640, 0o440, 0o644, 0o604, 0o660, 0o610, 0o601, 0o700, 0o500, 0o2600, 0o4600,
    ] {
        refused_layout(Entry::File, 1000, 1000, mode, &words);
    }
}

/// Layout (b): owned by root, read through one of the runner's groups,
/// written by root alone.
#[test]
fn root_owned_layout() {
    // The effective group and both supplementary groups.
    for group in [1000, 10, 2000] {
        for mode in [0o750, 0o550] {
            assert_eq!(
                layout(Entry::Directory, 0, group, mode),
                Ok(Layout::RootOwned),
                "{group} {mode:o}"
            );
        }
        for mode in [0o640, 0o440] {
            assert_eq!(
                layout(Entry::File, 0, group, mode),
                Ok(Layout::RootOwned),
                "{group} {mode:o}"
            );
        }
    }
    let words = ["owned by root", "0750 or 0550"];
    for mode in [
        0o700, 0o500, 0o770, 0o755, 0o751, 0o754, 0o740, 0o710, 0o570, 0o2750, 0o1750, 0o650,
    ] {
        refused_layout(Entry::Directory, 0, 1000, mode, &words);
    }
    let words = ["owned by root", "0640 or 0440"];
    for mode in [
        0o600, 0o400, 0o660, 0o644, 0o641, 0o642, 0o460, 0o740, 0o2640, 0o4640, 0o650,
    ] {
        refused_layout(Entry::File, 0, 1000, mode, &words);
    }
    // The effective group counts where the supplementary list lacks it.
    let alone = Runner {
        uid: 1000,
        gid: 7,
        groups: Vec::new(),
    };
    assert_eq!(
        layout_problem(Entry::Directory, 0, 7, DIR_TYPE | 0o750, &alone),
        Ok(Layout::RootOwned)
    );
}

/// Layout (b) needs a group the runner is in: else it could not read the
/// entry, and the refusal says so before an open would fail.
#[test]
fn root_owned_needs_a_group_of_the_runner() {
    for (entry, mode) in [
        (Entry::Directory, 0o750),
        (Entry::Directory, 0o700),
        (Entry::File, 0o640),
        (Entry::File, 0o600),
    ] {
        for group in [0, 3, 1001] {
            let why = layout(entry, 0, group, mode).expect_err("another group");
            let shown = format!("group {group} ");
            for word in ["owned by root", &shown, "not one of", "1000, 10, 2000"] {
                assert!(why.contains(word), "{entry:?} {group} {mode:o}: {why}");
            }
        }
    }
}

/// Any other owner fits neither layout, whatever its group and mode.
#[test]
fn other_owners_are_refused() {
    for entry in [Entry::Directory, Entry::File] {
        for owner in [1, 1001, 65_534] {
            for (group, mode) in [(1000, 0o700), (1000, 0o750), (owner, 0o600), (10, 0o640)] {
                let why = layout(entry, owner, group, mode).expect_err("another owner");
                let shown = format!("uid {owner}");
                for word in [&shown[..], "the user this program runs as", "root"] {
                    assert!(why.contains(word), "{entry:?} {owner}: {why}");
                }
            }
        }
    }
    // A runner that is root reads its own entries by layout (a).
    let root = Runner {
        uid: 0,
        gid: 0,
        groups: vec![0],
    };
    let dir = DIR_TYPE | 0o700;
    assert_eq!(
        layout_problem(Entry::Directory, 0, 0, dir, &root),
        Ok(Layout::RunnerOwned)
    );
    let open = DIR_TYPE | 0o750;
    assert!(layout_problem(Entry::Directory, 0, 0, open, &root).is_err());
}

/// Every file is owned as its directory is: a runner-owned directory
/// could have its root-owned files renamed away by the runner, and a
/// root-owned one would hand the runner files it may rewrite.
#[test]
fn files_take_their_directory_layout() {
    for layout in [Layout::RunnerOwned, Layout::RootOwned] {
        assert_eq!(layout_mismatch(layout, layout), None);
    }
    let why = layout_mismatch(Layout::RunnerOwned, Layout::RootOwned).expect("mixed");
    for word in [
        "owned by root",
        "the directory",
        "the user this program runs as",
    ] {
        assert!(why.contains(word), "{why}");
    }
    let why = layout_mismatch(Layout::RootOwned, Layout::RunnerOwned).expect("mixed");
    for word in [
        "the user this program runs as",
        "the directory",
        "owned by root",
    ] {
        assert!(why.contains(word), "{why}");
    }
}

#[test]
fn runner_ids_from_proc_status() {
    let text = "Name:\tboneli\nUmask:\t0022\nState:\tR (running)\n\
                Uid:\t1000\t1001\t1002\t1003\nGid:\t2000\t2001\t2002\t2003\n\
                FDSize:\t64\nGroups:\t10 2001 3000 \nNStgid:\t1\n";
    assert_eq!(
        Runner::from_status(text),
        Some(Runner {
            uid: 1001,
            gid: 2001,
            groups: vec![10, 2001, 3000],
        })
    );
    let none = text.replace("Groups:\t10 2001 3000 ", "Groups:\t");
    let runner = Runner::from_status(&none).expect("no supplementary groups");
    assert_eq!(runner.groups, Vec::<u32>::new());
    for broken in [
        text.replace("Uid:", "Xid:"),
        text.replace("Gid:", "Xid:"),
        text.replace("Groups:", "Xroups:"),
        text.replace("\t1001\t", "\tx\t"),
        text.replace("3000", "-1"),
        text.replace("Uid:\t1000\t1001\t1002\t1003", "Uid:\t1000"),
    ] {
        assert_eq!(Runner::from_status(&broken), None, "{broken}");
    }
    // This process: its user owns /proc/self.
    let me = Runner::current().expect("this process");
    let owner = fs::metadata("/proc/self").expect("/proc/self").uid();
    assert_eq!(me.uid, owner);
}

/// A file name that is not UTF-8, or that holds a control character or a
/// backslash, is named by its escaped bytes (`log::escaped`).
#[test]
fn odd_file_names_are_escaped() {
    use std::ffi::OsStr;
    let dir = four();
    for name in [&b"a\xff.toml"[..], b"b\x01.toml", b"c\\.toml"] {
        let path = dir.path().join(OsStr::from_bytes(name));
        fs::write(&path, "").expect("write");
        chmod(&path, 0o600);
    }
    let problems = refused(dir.path());
    for shown in ["a\\xff.toml", "b\u{1}.toml", "c\\\\.toml"] {
        assert!(
            says(&problems, &[&format!("{shown}: "), "missing"]),
            "{shown:?}: {problems:?}"
        );
    }
    assert!(!says(&problems, &["\u{fffd}"]), "{problems:?}");
}

#[test]
fn playbook_text_never_logged() {
    let dir = four();
    let loaded = load(dir.path()).expect("load");
    let (log, lines) = Lines::log();
    loaded.log(&log);
    let objects = lines.objects();
    assert_eq!(objects.len(), 4);
    let all = format!("{objects:?} {loaded:?}");
    for (stage, playbook) in loaded.each() {
        assert!(!all.contains(&playbook.system), "{stage:?}");
        assert!(!all.contains(&playbook.task), "{stage:?}");
        assert!(all.contains(&playbook.version), "{stage:?}");
        assert!(all.contains(&playbook.id), "{stage:?}");
    }
    assert!(!all.contains("Placeholder"), "{all}");
    let events = lines.events();
    assert!(events.iter().all(|e| e == "playbook.loaded"), "{events:?}");
}

fn docs() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/playbooks.md");
    fs::read_to_string(path).expect("docs/playbooks.md")
}

/// The example of `docs/playbooks.md`: every TOML block, whose first line
/// names its file, written into a directory and loaded.
#[test]
fn documented_example_loads() {
    let docs = docs();
    let blocks: Vec<&str> = docs
        .split("```toml\n")
        .skip(1)
        .filter_map(|t| t.split("```").next())
        .collect();
    assert_eq!(blocks.len(), 4, "one block per debugging stage");
    let files: Vec<(PathBuf, &str)> = blocks
        .iter()
        .map(|block| {
            let name = block
                .lines()
                .next()
                .and_then(|l| l.strip_prefix("# file: "))
                .expect("the block names its file");
            (PathBuf::from(name), *block)
        })
        .collect();
    let named: Vec<_> = files
        .iter()
        .map(|(n, c)| (n.to_str().expect("UTF-8"), c.to_string()))
        .collect();
    let dir = dir_with(&named);
    let loaded = load(dir.path()).expect("the documented example");
    assert_eq!(loaded.environment, None);
}

/// The author of a playbook reads what the adapter itself tells the root
/// cause job about citations (ADR-128).
#[test]
fn playbook_docs_state_the_citation_rule() {
    let docs = docs();
    let section = docs
        .split("\n## ")
        .find(|s| s.starts_with("What the adapter tells a job itself\n"))
        .expect("the section");
    let text = section.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "at the base commit",
        "never the reproduction test",
        "`test_paths`",
        "handed back",
        "costs a turn",
        "after 5 refused answers the job fails",
        "fails the citation gate",
        "need not repeat",
        "must not ask for a citation of the test",
        "ADR-128",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
}

/// Runs `setfacl` with `args`; the test fails, naming the program, where
/// it is missing or the file system takes no ACL.
fn setfacl(args: &[&str], path: &Path) {
    let done = Command::new("setfacl")
        .args(args)
        .arg(path)
        .status()
        .expect("setfacl (the acl package) runs");
    assert!(done.success(), "setfacl {args:?} {}", path.display());
}

/// A POSIX ACL with a named entry is refused on every playbook file and
/// on the directory, also one that grants nothing and so leaves the
/// mode bits as they were, and a default ACL on the directory too
/// (ADR-099 D4, gap 2; ADR-106 D9). Without it the same tree loads.
#[test]
fn extended_acls_are_refused() {
    // The file's access ACL: `---` keeps the mask, so the mode stays 0600
    // and only the attribute tells.
    let dir = four();
    let fix = dir.path().join("fix.toml");
    setfacl(&["-m", "u:65534:---"], &fix);
    let mode = fs::metadata(&fix).expect("stat").permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    let problems = refused(dir.path());
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        says(&problems, &["fix.toml", "system.posix_acl_access", "ACL"]),
        "{problems:?}"
    );
    setfacl(&["-b"], &fix);
    load(dir.path()).expect("the ACL removed");

    // The directory's access and default ACLs.
    for (args, name) in [
        (&["-m", "u:65534:---"][..], "system.posix_acl_access"),
        (&["-d", "-m", "u:65534:---"], "system.posix_acl_default"),
    ] {
        let dir = four();
        setfacl(args, dir.path());
        let problems = refused(dir.path());
        assert_eq!(problems.len(), 1, "{args:?}: {problems:?}");
        assert!(
            says(&problems, &["the playbook directory", name, "ACL"]),
            "{args:?}: {problems:?}"
        );
        setfacl(&["-b"], dir.path());
        load(dir.path()).expect("the ACL removed");
    }
}

/// The verdict on what was read: a network or FUSE file system is refused
/// whatever the file carries, a type or names that cannot be read are
/// refused, a network file system's ACL names are refused with their own
/// remedy, and a local file without ACL names passes (ADR-106, D9).
#[test]
fn acl_verdict_fails_closed() {
    const EXT4: u64 = 0xef53;
    let local = || Ok(b"ext4".to_vec());
    assert_eq!(acl_verdict(Ok(EXT4), local(), Ok(Vec::new())), None);
    // Every type of the runner's one list, the stacking ones included.
    for (magic, _, name, _) in boneli_sys::fs::NOT_LOCAL_FILE_SYSTEMS {
        let why = acl_verdict(Ok(magic), local(), Ok(Vec::new())).expect("refused");
        assert!(
            why.contains(name) && why.contains("local file system"),
            "{why}"
        );
    }
    for (magic, name) in [
        (0x6969, "NFS"),
        (0xff53_4d42, "CIFS"),
        (0x6573_5546, "FUSE"),
        (0x2003_0528, "OrangeFS"),
        (0x1983_0326, "BeeGFS"),
        (0x7461_636f, "OCFS2"),
        (0x0116_1970, "GFS2"),
        (0x786f_4256, "vboxsf"),
        (0x7c7c_6673, "prl_fs"),
        (0xbacb_acbc, "vmhgfs"),
        (0x794c_7630, "overlayfs"),
        (0xf15f, "eCryptfs"),
        (0x6175_6673, "aufs"),
        (0x6a65_6a62, "shiftfs"),
    ] {
        let why = acl_verdict(Ok(magic), local(), Ok(Vec::new())).expect("refused");
        assert!(why.contains(name), "{why}");
    }
    // By the mount's name alone, where `fstatfs` shows the lower file
    // system's type: shiftfs with `passthrough=3`, as LXD mounted it.
    for (_, names, name, _) in boneli_sys::fs::NOT_LOCAL_FILE_SYSTEMS {
        for mounted in names {
            let mounted = Ok(mounted.as_bytes().to_vec());
            let why = acl_verdict(Ok(EXT4), mounted, Ok(Vec::new())).expect("refused");
            assert!(why.contains(name), "{why}");
        }
    }
    let shiftfs = Ok(b"shiftfs".to_vec());
    let why = acl_verdict(Ok(EXT4), shiftfs, Ok(Vec::new())).expect("refused");
    assert!(why.contains("shiftfs, a stacking file system"), "{why}");
    let why = acl_verdict(Ok(EXT4), Err(String::from("no line")), Ok(Vec::new())).expect("refused");
    assert!(why.contains("file system cannot be told: no line"), "{why}");
    let why = acl_verdict(Err(String::from("EIO")), local(), Ok(Vec::new())).expect("refused");
    assert!(why.contains("file system cannot be told: EIO"), "{why}");
    let why = acl_verdict(Ok(EXT4), local(), Err(String::from("EIO"))).expect("refused");
    assert!(why.contains("ACL cannot be read: EIO"), "{why}");
    let why = acl_verdict(Ok(EXT4), local(), Ok(vec!["system.posix_acl_access"])).expect("refused");
    assert!(why.contains("setfacl -b"), "{why}");
    for name in ["system.nfs4_acl", "system.cifs_acl"] {
        let why = acl_verdict(Ok(EXT4), local(), Ok(vec![name])).expect("refused");
        assert!(
            why.contains(name) && why.contains("network file system"),
            "{why}"
        );
        assert!(!why.contains("setfacl"), "{why}");
    }
    let why = acl_verdict(
        Ok(EXT4),
        local(),
        Ok(vec!["system.posix_acl_access", "system.nfs4_acl"]),
    )
    .expect("refused");
    assert!(why.contains("network file system"), "{why}");
    // Every name the system call layer reads is one the verdict weighs.
    for name in boneli_sys::fs::ACL_NAMES {
        assert!(
            acl_verdict(Ok(EXT4), local(), Ok(vec![name])).is_some(),
            "{name}"
        );
    }
}

/// A directory swapped between its checks and its open is refused.
#[test]
fn a_replaced_directory_is_refused() {
    let one = four();
    let other = four();
    let meta = fs::symlink_metadata(one.path()).expect("stat");
    let opened = fs::File::open(one.path()).expect("open");
    same_file(&opened, &meta).expect("the same directory");
    let swapped = fs::File::open(other.path()).expect("open");
    assert_eq!(
        same_file(&swapped, &meta),
        Err(String::from("it was replaced while it was read"))
    );
}

/// One entry of the fake file system of the path rule's tests.
fn entry(owner: u32, mode: u32, link: Option<&str>) -> PathEntry {
    PathEntry {
        owner,
        mode,
        link: link.map(PathBuf::from),
    }
}

const DIR: u32 = 0o040_000;
const LINK: u32 = 0o120_000;

/// The path rule of layout (b) on a fake file system of `entries`:
/// every entry its resolution looks at, symlinks and their targets'
/// paths included, owned by root and, if not a symlink, writable by
/// neither group nor others (ADR-106, D9).
fn path_rule(entries: &[(&str, PathEntry)], path: &str) -> Result<(), String> {
    let look = |p: &Path| -> std::io::Result<PathEntry> {
        entries
            .iter()
            .find(|(at, _)| Path::new(at) == p)
            .map(|(_, e)| e.clone())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
    };
    root_path_problem(Path::new(path), &look)
}

#[test]
fn root_owned_layout_needs_a_root_owned_path() {
    let good = || {
        vec![
            ("/", entry(0, DIR | 0o755, None)),
            ("/etc", entry(0, DIR | 0o755, None)),
            ("/etc/boneli", entry(0, DIR | 0o755, None)),
            ("/etc/boneli/playbooks", entry(0, DIR | 0o750, None)),
            ("/opt", entry(0, DIR | 0o755, None)),
            ("/opt/pb", entry(0, DIR | 0o750, None)),
            ("/etc/link", entry(0, LINK | 0o777, Some("/opt/pb"))),
            ("/etc/rel", entry(0, LINK | 0o777, Some("../opt/pb"))),
            ("/etc/hop", entry(0, LINK | 0o777, Some("link"))),
        ]
    };
    for path in ["/etc/boneli/playbooks", "/etc/link", "/etc/rel", "/etc/hop"] {
        path_rule(&good(), path).unwrap_or_else(|e| panic!("{path}: {e}"));
    }
    // Each break, with the entry the problem must name.
    type Break = (&'static str, PathEntry, &'static str, &'static str);
    let breaks: [Break; 8] = [
        // The review's case: a parent of the runner's.
        (
            "/etc/boneli",
            entry(1000, DIR | 0o755, None),
            "/etc/boneli/playbooks",
            "uid 1000",
        ),
        (
            "/etc",
            entry(0, DIR | 0o775, None),
            "/etc/boneli/playbooks",
            "writable",
        ),
        (
            "/",
            entry(0, DIR | 0o757, None),
            "/etc/boneli/playbooks",
            "writable",
        ),
        // Sticky, as /tmp: others can still make entries in it.
        (
            "/etc/boneli",
            entry(0, DIR | 0o1777, None),
            "/etc/boneli/playbooks",
            "writable",
        ),
        // A symlink of the runner's on the configured path.
        (
            "/etc/link",
            entry(1000, LINK | 0o777, Some("/opt/pb")),
            "/etc/link",
            "uid 1000",
        ),
        // A directory only the symlink's target passes through.
        (
            "/opt",
            entry(1000, DIR | 0o755, None),
            "/etc/link",
            "uid 1000",
        ),
        ("/opt", entry(0, DIR | 0o775, None), "/etc/rel", "writable"),
        // A symlink a symlink leads to.
        (
            "/etc/link",
            entry(1000, LINK | 0o777, Some("/opt/pb")),
            "/etc/hop",
            "uid 1000",
        ),
    ];
    for (at, broken, path, word) in breaks {
        let mut entries = good();
        let slot = entries
            .iter_mut()
            .find(|(p, _)| *p == at)
            .expect("an entry");
        slot.1 = broken;
        let why = path_rule(&entries, path).expect_err(path);
        assert!(
            why.contains(at) && why.contains(word),
            "{path} by {at}: {why}"
        );
    }
    // A loop of symlinks ends, refused.
    let mut entries = good();
    entries.push(("/etc/a", entry(0, LINK | 0o777, Some("/etc/b"))));
    entries.push(("/etc/b", entry(0, LINK | 0o777, Some("/etc/a"))));
    let why = path_rule(&entries, "/etc/a").expect_err("a loop");
    assert!(why.contains("symlinks"), "{why}");
}
