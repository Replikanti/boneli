//! What needs no prepared host: usage and configuration errors.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;

use crate::support::{Scratch, boneli, config, events, run, stub_egress, text};

fn failed(args: &[&str]) -> (Vec<u8>, boneli_json::Object) {
    let out = run(boneli().args(args));
    assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
    let mut lines = events(&out.stderr);
    assert_eq!(lines.len(), 1, "{args:?}: {out:?}");
    (out.stdout, lines.remove(0))
}

#[test]
fn help_goes_to_stdout() {
    let out = run(boneli().arg("--help"));
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.starts_with(b"boneli: "));
    assert!(out.stderr.is_empty());
}

#[test]
fn usage_errors_exit_2() {
    for args in [
        &[][..],
        &["check"],
        &["check", "--config"],
        &["check", "--config=/secret"],
        &["nothing", "--config", "/secret"],
    ] {
        let (stdout, line) = failed(args);
        assert!(stdout.is_empty());
        assert_eq!(text(&line, "event"), "usage.error");
        assert_eq!(text(&line, "level"), "error");
        assert!(!text(&line, "error").contains("secret"));
    }
}

#[test]
fn configuration_errors_exit_2() {
    let scratch = Scratch::new();
    let missing = scratch.file("missing.toml", b"");
    let out = run(boneli().arg("check").arg("--config").arg(&missing));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let lines = events(&out.stderr);
    assert_eq!(lines.len(), 5, "{lines:?}");
    for line in &lines {
        assert_eq!(text(line, "event"), "config.error");
        assert_eq!(text(line, "file"), missing.to_str().expect("UTF-8"));
        assert!(text(line, "error").ends_with(" is missing"));
    }
    let unknown = scratch.file(
        "unknown.toml",
        config(&scratch, "adapter = \"linu\u{445}\"").as_bytes(),
    );
    let (_, line) = failed(&["check", "--config", unknown.to_str().expect("UTF-8")]);
    assert_eq!(text(&line, "event"), "start.failed");
    assert!(text(&line, "error").contains("compiled in: linux"));
}

/// The file is found under its exact bytes, and the log shows them.
#[test]
fn non_utf8_config_path_is_read() {
    let scratch = Scratch::new();
    let mut name = scratch.path().as_os_str().to_owned().into_vec();
    name.extend_from_slice(b"/a\xff.toml");
    let path = OsString::from_vec(name);
    std::fs::write(&path, "nothing = 1\n").expect("write");
    let out = run(boneli().arg("--config").arg(&path).arg("check"));
    let lines = events(&out.stderr);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&lines[0], "file").ends_with("/a\\xff.toml"));
    assert!(
        lines
            .iter()
            .any(|l| text(l, "error").starts_with("nothing is no key")),
        "{lines:?}"
    );
}

/// A check must not call a host ready whose egress is missing.
#[test]
fn a_missing_egress_exits_2() {
    let scratch = Scratch::new();
    let file = scratch.file("boneli.toml", config(&scratch, "").as_bytes());
    let out = run(boneli().arg("check").arg("--config").arg(&file));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    let lines = events(&out.stderr);
    let last = lines.last().expect("a line");
    assert_eq!(text(last, "event"), "start.failed");
    let why = text(last, "error");
    assert!(why.starts_with("egress.binary"), "{why}");
    assert!(!scratch.work().exists());
}

/// `boneli` next to another process, this one, in its cgroup: refused
/// with the way out, and this process is where it was.
#[test]
fn a_shared_cgroup_is_refused() {
    let scratch = Scratch::new();
    stub_egress(&scratch);
    let file = scratch.file("boneli.toml", config(&scratch, "").as_bytes());
    let before = std::fs::read_to_string("/proc/self/cgroup").expect("the cgroup");
    let out = run(boneli().arg("check").arg("--config").arg(&file));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    let lines = events(&out.stderr);
    let names: Vec<_> = lines.iter().map(|l| text(l, "event")).collect();
    assert_eq!(names, ["sandbox.selected", "images.policy", "start.failed"]);
    let why = text(&lines[2], "error");
    assert!(why.contains("systemd-run --user --scope"), "{why}");
    let after = std::fs::read_to_string("/proc/self/cgroup").expect("the cgroup");
    assert_eq!(before, after);
    assert_eq!(scratch.process_dirs(), 0);
}

/// `check` ends with 2 on an image policy it cannot build, here for a key
/// file that is not there, and makes nothing; a misspelled key is the
/// file's problem and named as one.
#[test]
fn a_policy_that_cannot_be_built_exits_2() {
    let scratch = Scratch::new();
    stub_egress(&scratch);
    let key = scratch.path().join("gone.pem");
    let policy = |keys: &str| {
        format!(
            "{}[images.signatures]\ndefault = \"required\"\ndefault_trust = \"t\"\n\
             [[images.signatures.trusts]]\nname = \"t\"\n{keys} = [\"{}\"]\n",
            config(&scratch, ""),
            key.display()
        )
    };
    for (keys, event, want) in [
        (
            "keys",
            "start.failed",
            "images.signatures.trusts[0].keys[0] ",
        ),
        (
            "key",
            "config.error",
            "images.signatures.trusts[0].keys is missing",
        ),
    ] {
        let file = scratch.file("boneli.toml", policy(keys).as_bytes());
        let out = run(boneli().arg("check").arg("--config").arg(&file));
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty());
        let lines = events(&out.stderr);
        let said = lines
            .iter()
            .any(|l| text(l, "event") == event && text(l, "error").starts_with(want));
        assert!(said, "{lines:?}");
        assert!(!scratch.work().exists());
        assert!(!scratch.path().join("i").exists());
    }
}

/// `trust refresh`'s command line and a file without the root: exit 2,
/// one line, nothing on standard output.
#[test]
fn trust_refresh_refusals_exit_2() {
    for args in [
        &["trust", "refresh", "--config", "/x", "--root", "both"][..],
        &["trust", "refresh", "--config", "/x", "--root", "Sigstore"],
        &["trust", "refresh", "--config", "/x", "--root", ""],
        &[
            "trust", "refresh", "--config", "/x", "--root", "github", "--root", "github",
        ],
        &["trust", "--config", "/x"],
        &["check", "--config", "/x", "--root", "github"],
    ] {
        let (stdout, line) = failed(args);
        assert!(stdout.is_empty());
        assert_eq!(text(&line, "event"), "usage.error", "{args:?}");
    }
    let scratch = Scratch::new();
    let file = scratch.file("boneli.toml", config(&scratch, "").as_bytes());
    let file = file.to_str().expect("UTF-8");
    let (_, line) = failed(&["trust", "refresh", "--config", file]);
    assert_eq!(text(&line, "event"), "config.error");
    assert!(text(&line, "error").starts_with("trust is missing"));
    let (_, line) = failed(&["trust", "refresh", "--config", file, "--root", "github"]);
    assert!(text(&line, "error").starts_with("trust is missing"));
}

/// A playbook directory `check` refuses ends it with 2 before anything is
/// made, one line per problem, naming the stages and never a text
/// (ADR-099).
#[test]
fn refused_playbooks_exit_2() {
    let scratch = Scratch::new();
    let playbooks = scratch.path().join("p");
    std::fs::create_dir(&playbooks).expect("mkdir");
    let mode = |mode| {
        std::fs::set_permissions(&playbooks, PermissionsExt::from_mode(mode)).expect("chmod")
    };
    mode(0o700);
    let triage = "format = 1\nid = \"t\"\nstage = \"triage\"\nagent = \"claude-code\"\n\
                  system = 'Q7 a placeholder text that is no playbook and stands for one, \
                  long enough to pass its marker'\ntask = 'blank-free placeholder task Q7 \
                  that is no playbook either, long enough to pass its marker too'\n";
    scratch.file("p/triage.toml", triage.as_bytes());
    let extra = format!(
        "[agent.claude_code]\nbinary = \"/opt/claude\"\ntoken_file = \"/run/token\"\n\
         playbooks = \"{}\"\nmodel = \"haiku\"\nmax_turns = 10\n\
         max_job_cost_micro_usd = 250000\n{}",
        playbooks.display(),
        ["triage", "reproduction", "root_cause", "fix"]
            .map(|job| format!(
                "[agent.claude_code.limits.{job}]\nwall_ms = 600000\noutput_bytes = 16777216\n"
            ))
            .concat()
    );
    let file = scratch.file(
        "boneli.toml",
        format!("{}{extra}", config(&scratch, "")).as_bytes(),
    );
    let out = run(boneli().arg("check").arg("--config").arg(&file));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    let lines = events(&out.stderr);
    let missing: Vec<_> = lines
        .iter()
        .map(|l| {
            assert_eq!(text(l, "event"), "playbooks.error");
            text(l, "error")
        })
        .collect();
    assert_eq!(missing.len(), 3, "{missing:?}");
    for stage in ["reproduction", "root_cause", "fix"] {
        assert!(
            missing.iter().any(|m| m.contains(stage)),
            "{stage}: {missing:?}"
        );
    }
    assert!(!String::from_utf8_lossy(&out.stderr).contains("Q7"));
    assert!(!scratch.work().exists());
    // A directory others may list: playbooks are private.
    mode(0o755);
    let out = run(boneli().arg("check").arg("--config").arg(&file));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let lines = events(&out.stderr);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(text(&lines[0], "event"), "playbooks.error");
    let error = text(&lines[0], "error");
    assert!(
        error.starts_with("the playbook directory: ") && error.contains("0700 or 0500"),
        "{error}"
    );
    assert!(!scratch.work().exists());
}
