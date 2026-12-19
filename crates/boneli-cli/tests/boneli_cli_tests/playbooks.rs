//! The root-owned layout of the playbook directory (ADR-099, D4, layout
//! (b)) on a real tree: root owns it and the runner reads it through one
//! of its groups. Only root can make such a tree, so the test runs itself
//! again in a user namespace with a range of ids mapped (`unshare
//! --map-auto`, `newuidmap` and `/etc/subuid`), builds the tree there as
//! its root, and loads it as uid 1 in group 1 with the supplementary
//! group 2.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use boneli_cli::playbooks::load;

use crate::support::Scratch;

/// Set in the run inside the namespace.
const MAPPED_VAR: &str = "BONELI_CLI_TEST_MAPPED_ROOT";

/// The four debugging stages.
const STAGES: [&str; 4] = ["triage", "reproduction", "root_cause", "fix"];

/// A placeholder playbook file of `stage`; no playbook.
fn playbook_file(stage: &str) -> String {
    let text = |what: &str| {
        format!(
            "Placeholder {what} of the layout test for {stage}. It only fills the field \
             and is longer than its marker."
        )
    };
    format!(
        "format = 1\nid = \"layout-{stage}\"\nstage = \"{stage}\"\nagent = \"claude-code\"\n\
         system = '{}'\ntask = '{}'\n",
        text("system"),
        text("task")
    )
}

/// Runs the test `name` of this binary again as uid 1, group 1 and
/// supplementary group 2, in a 1 MiB tmpfs as its root, inside a user
/// namespace that maps root to this user and 65,535 ids from
/// `/etc/subuid` and `/etc/subgid` after it, and in a mount namespace,
/// after the shell commands `setup` ran there as that root, in the new
/// root's directory and with the playbook files of `template` in `$T`.
/// Says whether this is that run.
fn in_mapped_root(name: &str, setup: &str) -> bool {
    if std::env::var_os(MAPPED_VAR).is_some() {
        return true;
    }
    let scratch = Scratch::new();
    let template = scratch.path().join("template");
    fs::create_dir(&template).expect("mkdir");
    for stage in STAGES {
        let path = template.join(format!("{stage}.toml"));
        fs::write(&path, playbook_file(stage)).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
    }
    let root = scratch.path().join("root");
    fs::create_dir(&root).expect("mkdir");
    let script = format!(
        "set -eu; T=\"$3\"; mount -t tmpfs -o size=1m,mode=0755 none \"$1\"; cd \"$1\"
        mkdir usr proc; mount --rbind /usr usr; mount --rbind /proc proc
        for l in bin lib lib64; do ln -s usr/$l $l; done
        : > test; mount --bind \"$2\" test
        {setup}
        exec chroot . /usr/bin/setpriv --reuid=1 --regid=1 --groups=2 -- \
            /test --exact {name} --ignored --nocapture"
    );
    let run = Command::new("unshare")
        .args(["--map-auto", "--map-root-user", "--mount", "--"])
        .args(["/bin/sh", "-c", &script, "sh"])
        .arg(&root)
        .arg(std::env::current_exe().expect("current_exe"))
        .arg(&template)
        .env(MAPPED_VAR, "1")
        .output()
        .expect("run unshare");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        run.status.success() && text.contains("1 passed"),
        "the run in the namespace failed (it needs `unshare --map-auto`, \
         `newuidmap` and `newgidmap`, and a range for this user in /etc/subuid \
         and /etc/subgid): {}\n{text}",
        run.status
    );
    false
}

/// The problems of loading `dir`, which must be refused.
fn refused(dir: &str) -> Vec<String> {
    match load(Path::new(dir)) {
        Err(e) => e.problems,
        Ok(loaded) => panic!("{dir} loaded as {loaded:?}"),
    }
}

/// Every problem says `words` and none is the bare `EACCES` of an open.
fn named(dir: &str, words: &[&str]) {
    let problems = refused(dir);
    assert_eq!(problems.len(), 1, "{dir}: {problems:?}");
    for word in words {
        assert!(problems[0].contains(word), "{dir}: {problems:?}");
    }
    assert!(!problems[0].contains("Permission denied"), "{problems:?}");
}

/// A root-owned tree read through the runner's effective or
/// supplementary group loads; every other shape is refused by name
/// before an open could fail with `EACCES`.
#[test]
#[ignore = "host: user namespaces with mapped ranges (unshare --map-auto, /etc/subuid)"]
fn root_owned_playbooks_are_read_through_the_group() {
    // A directory `$1` of owner, group and mode `$2` to `$4`, with the
    // four files of the template as owner, group and mode `$5` to `$7`.
    let setup = "tree() { mkdir \"$1\"; cp \"$T\"/*.toml \"$1\"/
            chown \"$5:$6\" \"$1\"/*.toml; chmod \"$7\" \"$1\"/*.toml
            chown \"$2:$3\" \"$1\"; chmod \"$4\" \"$1\"; }
        tree supplementary 0 2 0750 0 2 0640
        tree effective 0 1 0550 0 1 0440
        tree root-only 0 0 0700 0 0 0600
        tree other-group 0 3 0750 0 3 0640
        tree root-file 0 2 0750 0 2 0640; chmod 0600 root-file/fix.toml
        tree mixed-runner 1 1 0700 1 1 0600; chown 0:2 mixed-runner/fix.toml
        chmod 0640 mixed-runner/fix.toml
        tree mixed-root 0 2 0750 0 2 0640; chown 1:1 mixed-root/fix.toml
        chmod 0600 mixed-root/fix.toml
        tree other-owner 5 1 0750 5 1 0640
        mkdir runner-parent; chown 1:1 runner-parent; chmod 0755 runner-parent
        tree runner-parent/pb 0 2 0750 0 2 0640
        tree linked 0 2 0750 0 2 0640
        ln -s /linked root-link; ln -s /linked runner-link; chown -h 1:1 runner-link
        mkdir sticky; chmod 1777 sticky; tree sticky/pb 0 2 0750 0 2 0640
        tree acl 0 2 0750 0 2 0640; setfacl -m u:5:r acl/fix.toml";
    if !in_mapped_root(
        "playbooks::root_owned_playbooks_are_read_through_the_group",
        setup,
    ) {
        return;
    }
    for dir in ["/supplementary", "/effective"] {
        let loaded = load(Path::new(dir)).unwrap_or_else(|e| panic!("{dir}: {e}"));
        let ids: Vec<_> = loaded.each().iter().map(|(_, p)| p.id.clone()).collect();
        assert_eq!(ids.len(), 4, "{dir}");
    }
    // The review's case: root's own 0700 directory.
    named(
        "/root-only",
        &["the playbook directory", "group 0 ", "not one of"],
    );
    named(
        "/other-group",
        &["the playbook directory", "group 3 ", "not one of"],
    );
    named(
        "/root-file",
        &["fix.toml", "owned by root", "0640 or 0440", "0600"],
    );
    named(
        "/mixed-runner",
        &[
            "fix.toml",
            "owned by root",
            "the directory is owned by the user",
        ],
    );
    named(
        "/mixed-root",
        &[
            "fix.toml",
            "owned by the user",
            "the directory is owned by root",
        ],
    );
    named("/other-owner", &["the playbook directory", "uid 5"]);

    // ADR-099 D4's first gap (ADR-106, D9): a root-owned tree whose path
    // the runner can change. Reached through a symlink of root's it loads.
    load(Path::new("/root-link")).unwrap_or_else(|e| panic!("/root-link: {e}"));
    named(
        "/runner-link",
        &["the playbook directory", "/runner-link", "uid 1"],
    );
    named(
        "/runner-parent/pb",
        &["the playbook directory", "/runner-parent ", "uid 1"],
    );
    named("/sticky/pb", &["the playbook directory", "/sticky"]);
    // What the rule keeps from loading: below its own directory the
    // runner swaps the root-owned tree for one of its own, which is its
    // own layout, (a), and loads as such.
    fs::rename("/runner-parent/pb", "/runner-parent/old").expect("the runner renames it");
    fs::create_dir("/runner-parent/pb").expect("mkdir");
    fs::set_permissions("/runner-parent/pb", fs::Permissions::from_mode(0o700)).expect("chmod");
    for stage in STAGES {
        let to = format!("/runner-parent/pb/{stage}.toml");
        fs::write(&to, playbook_file(stage)).expect("write");
        fs::set_permissions(&to, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    load(Path::new("/runner-parent/pb")).expect("the swapped tree is the runner's own layout");

    // ADR-099 D4's second gap: a named ACL entry behind mode 0640.
    let mode = fs::metadata("/acl/fix.toml")
        .expect("stat")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o640);
    named("/acl", &["fix.toml", "system.posix_acl_access", "ACL"]);
}
