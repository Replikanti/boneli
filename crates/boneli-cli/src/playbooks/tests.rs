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

#[test]
fn playbook_version_is_the_file_hash() {
    assert_eq!(
        version(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        version(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let bytes = file("t-triage", "triage");
    let (stage, playbook) = parsed(&bytes);
    assert_eq!(stage, Stage::Triage);
    assert_eq!(playbook.version, version(bytes.as_bytes()));
    assert_eq!(playbook.version.len(), 64);
    // One byte more, even a comment's, is another version.
    let (_, again) = parsed(&format!("{bytes}#\n"));
    assert_ne!(again.version, playbook.version);
    // Through the directory, too.
    let dir = four();
    let loaded = load(dir.path()).expect("load");
    let on_disk = fs::read(dir.path().join("triage.toml")).expect("read");
    let triage = loaded.agent.get(JobKind::Triage).expect("triage");
    assert_eq!(triage.version, version(&on_disk));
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
    // `[playbook a <64 hex>]`: 10 + 1 + 1 + 64 + 1 bytes.
    let marker = 77;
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
    // A file others could change.
    let dir = four();
    chmod(&dir.path().join("fix.toml"), 0o620);
    let problems = refused(dir.path());
    assert!(
        says(&problems, &["fix.toml", "group or others"]),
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

    // The directory itself.
    let dir = four();
    chmod(dir.path(), 0o770);
    let problems = refused(dir.path());
    assert!(says(&problems, &["group or others"]), "{problems:?}");
    // Sticky, so the ancestor rule lets it pass: others could still add a
    // playbook.
    chmod(dir.path(), 0o1777);
    let problems = refused(dir.path());
    assert!(
        says(&problems, &["the directory", "group or others"]),
        "{problems:?}"
    );
    chmod(dir.path(), 0o700);
    let problems = refused(&dir.path().join("fix.toml"));
    assert!(says(&problems, &["directory"]), "{problems:?}");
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
    assert!(
        says(
            &problems,
            &["the directory", "writable by its group or others"]
        ),
        "{problems:?}"
    );
    chmod(open.path(), 0o700);
    // A symlink to the directory is followed: the rules hold for where it
    // leads.
    let holder = Scratch::new();
    let link = holder.path().join("playbooks");
    symlink(dir.path(), &link).expect("symlink");
    load(&link).expect("through a symlink");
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
