//! The onboarding's files, checked before anything is made (ADR-112, D4).

use super::*;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use crate::config::tests::{AGENT_KEYS, LEAST, agent_table, env_table};
use crate::log::tests::{Lines, text};
use crate::work::tests::Scratch;

/// The shipped Documenso replica, whose `[repository]` the tests compare.
fn documenso() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas/documenso.toml");
    fs::read_to_string(path).expect("replicas/documenso.toml")
}

const DOCUMENSO: &str = "https://github.com/documenso/documenso";
const DOCUMENSO_COMMIT: &str = "17e302a100de3316c796c695c25382371cd573c2";

fn write(scratch: &Scratch, name: &str, bytes: &[u8]) -> PathBuf {
    let path = scratch.path().join(name);
    fs::write(&path, bytes).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}

fn without_repository(text: &str) -> String {
    let start = text.find("[repository]").expect("a [repository] table");
    let end = start + text[start..].find("\n\n").expect("its end");
    format!("{}{}", &text[..start], &text[end..])
}

fn sha(text: &str) -> CommitSha {
    CommitSha::parse(text).expect("a sha")
}

/// A `--replica` whose `[repository]` names another repository or commit
/// is refused, naming neither; an equal one, or none, is taken.
#[test]
fn operator_replica_of_another_repository_is_refused() {
    let scratch = Scratch::new();
    let path = write(&scratch, "documenso.toml", documenso().as_bytes());
    let repo = RepoUrl::new(String::from(DOCUMENSO));
    let commit = sha(DOCUMENSO_COMMIT);
    let taken = operator_replica(&path, &repo, &commit).expect("the same repository");
    assert_eq!(taken.origin, ImageOrigin::Operator);
    let other_repo = RepoUrl::new(String::from("https://example.org/secret-app"));
    let other_commit = sha(&"a".repeat(40));
    for (repo, commit) in [(&other_repo, &commit), (&repo, &other_commit)] {
        let Err(refusal) = operator_replica(&path, repo, commit) else {
            panic!("another repository or commit was taken");
        };
        assert_eq!(refusal.event, "replica.error");
        let problem = refusal.problems.join("; ");
        assert!(problem.contains("[repository]"), "{problem}");
        for value in ["secret-app", "documenso", "aaaa", "17e302a1"] {
            assert!(!problem.contains(value), "{problem}");
        }
    }
    // Without `[repository]` the flags name it.
    let bare = write(
        &scratch,
        "bare.toml",
        without_repository(&documenso()).as_bytes(),
    );
    assert!(operator_replica(&bare, &other_repo, &other_commit).is_ok());
}

/// A directory with the four debugging playbooks.
fn playbooks() -> Scratch {
    crate::playbooks::tests::four()
}

/// A configuration of `LEAST` plus `extra`, in a file of its own.
fn config_file(scratch: &Scratch, extra: &str) -> PathBuf {
    write(scratch, "boneli.toml", format!("{LEAST}{extra}").as_bytes())
}

/// What `boneli onboard` gives for `config` and `replica`: the exit code
/// and the log's events, with no sandbox adapter, so nothing past the
/// files can start.
fn onboard_with(config: &Path, replica: Option<&Path>) -> (u8, Vec<(String, String)>) {
    let repo = RepoUrl::new(String::from(DOCUMENSO));
    let commit = sha(DOCUMENSO_COMMIT);
    let files = Files {
        config,
        repo: &repo,
        commit: &commit,
        replica,
    };
    let (log, lines) = Lines::log();
    let mut out = Vec::new();
    let seams = Seams::production().expect("a pinned platform");
    let code = with(&files, &[], seams, &mut out, &log);
    assert!(out.is_empty(), "standard output: {out:?}");
    let events = lines
        .objects()
        .iter()
        .map(|o| {
            let error = o
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or_default()
                .to_owned();
            (text(o, "event"), error)
        })
        .collect();
    (code, events)
}

/// An agent's build refuses a configuration without its settings with 2,
/// naming what is missing, before anything starts (no `start.failed`,
/// which the missing adapter would give).
#[test]
fn onboard_agent_needs_its_settings() {
    let scratch = Scratch::new();
    let books = playbooks();
    let claude = format!(
        "[agent.claude_code]\n{}",
        AGENT_KEYS.replace(
            "playbooks = \"/p\"",
            &format!("playbooks = \"{}\"", books.path().display())
        )
    );
    let cases = [
        (
            "no env_builder",
            format!("{claude}{}", agent_table()),
            "config.error",
            "env_builder is missing",
        ),
        (
            "no replica.agent",
            format!("{claude}{}", env_table()),
            "config.error",
            "replica.agent",
        ),
        (
            "no agent.claude_code",
            format!("{}{}", agent_table(), env_table()),
            "config.error",
            "agent.claude_code",
        ),
        (
            "no environment playbook",
            format!("{claude}{}{}", agent_table(), env_table()),
            "playbooks.error",
            "no environment playbook",
        ),
    ];
    for (name, extra, event, want) in cases {
        let config = config_file(&scratch, &extra);
        let (code, events) = onboard_with(&config, None);
        assert_eq!(code, crate::EXIT_CONFIG, "{name}: {events:?}");
        assert!(
            events
                .iter()
                .any(|(e, error)| e == event && error.contains(want)),
            "{name}: {events:?}"
        );
        assert!(
            !events.iter().any(|(e, _)| e == "start.failed"),
            "{name}: {events:?}"
        );
    }
    // An operator's build needs `[env_builder]` (which the configuration
    // takes only beside `[replica.agent]`) and nothing of the agent's: it
    // gets past the files and stops at the missing adapter.
    let replica = write(&scratch, "documenso.toml", documenso().as_bytes());
    let config = config_file(&scratch, &format!("{}{}", agent_table(), env_table()));
    let (code, events) = onboard_with(&config, Some(&replica));
    assert_eq!(code, crate::EXIT_CONFIG, "{events:?}");
    assert!(
        events.iter().any(|(e, _)| e == "start.failed"),
        "{events:?}"
    );
    let config = config_file(&scratch, &agent_table());
    let (code, events) = onboard_with(&config, Some(&replica));
    assert_eq!(code, crate::EXIT_CONFIG);
    assert!(
        events
            .iter()
            .any(|(e, error)| e == "config.error" && error.contains("env_builder is missing")),
        "{events:?}"
    );
}

/// Every missing setting is named at once, each with its file: missing
/// tables do not hide each other, nor a playbook or token problem
/// (review run 1 of #421: the first one stopped the check).
#[test]
fn onboard_names_every_missing_setting() {
    let scratch = Scratch::new();
    let config = config_file(&scratch, "");
    let (code, events) = onboard_with(&config, None);
    assert_eq!(code, crate::EXIT_CONFIG, "{events:?}");
    for want in ["env_builder", "replica.agent", "agent.claude_code"] {
        assert!(
            events.iter().any(|(e, error)| e == "config.error"
                && error.starts_with(want)
                && error.contains("is missing")),
            "{want}: {events:?}"
        );
    }
    assert_eq!(events.len(), 3, "{events:?}");

    // The agent's table is there, its playbooks lack the environment one
    // and its token file is missing: all four problems at once.
    let books = playbooks();
    let claude = format!(
        "[agent.claude_code]\n{}",
        AGENT_KEYS.replace(
            "playbooks = \"/p\"",
            &format!("playbooks = \"{}\"", books.path().display())
        )
    );
    let config = config_file(&scratch, &claude);
    let (code, events) = onboard_with(&config, None);
    assert_eq!(code, crate::EXIT_CONFIG, "{events:?}");
    let has = |event: &str, want: &str| {
        events
            .iter()
            .any(|(e, error)| e == event && error.contains(want))
    };
    assert!(has("config.error", "env_builder is missing"), "{events:?}");
    assert!(has("config.error", "replica.agent"), "{events:?}");
    assert!(
        has("playbooks.error", "no environment playbook"),
        "{events:?}"
    );
    assert!(
        has("config.error", "agent.claude_code.token_file"),
        "{events:?}"
    );
    assert!(
        !events.iter().any(|(e, _)| e == "start.failed"),
        "{events:?}"
    );
}

/// A pair a `[repository]` cannot hold is refused before anything starts
/// also when the caller built `Files` itself, with the flags' words.
#[test]
fn onboard_refuses_a_pair_the_format_cannot_hold() {
    let scratch = Scratch::new();
    let bare = write(
        &scratch,
        "bare.toml",
        without_repository(&documenso()).as_bytes(),
    );
    let config = config_file(&scratch, &format!("{}{}", agent_table(), env_table()));
    let repo = RepoUrl::new(String::from(DOCUMENSO));
    let commit = sha(&"a".repeat(64));
    let files = Files {
        config: &config,
        repo: &repo,
        commit: &commit,
        replica: Some(&bare),
    };
    let (log, lines) = Lines::log();
    let mut out = Vec::new();
    let seams = Seams::production().expect("a pinned platform");
    let code = with(&files, &[], seams, &mut out, &log);
    assert_eq!(code, crate::EXIT_CONFIG);
    let objects = lines.objects();
    let events: Vec<String> = objects.iter().map(|o| text(o, "event")).collect();
    assert_eq!(events, ["usage.error"], "{events:?}");
    assert!(text(&objects[0], "error").starts_with("--commit must be 40"));
}
