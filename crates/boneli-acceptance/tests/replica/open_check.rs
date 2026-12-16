//! What an open writes into a shipped replica's workspace (#288, ADR-079):
//! the gates' own check after the open, on the replica's real open, timed
//! and printed in three `Verify` pods.
//!
//! - Two pods on the base, each judged as the fix gate judges pod B; the
//!   second again as a later pod, against what the first one's open added.
//!   Neither may change or remove a path of the opened workspace, its
//!   generated `.git` included, and both must add the same paths (M2).
//! - The scratch files' pod, opened without the code checks from the base
//!   plus new files, judged as pods T and F are.
//!
//! Printed per pod: the time of the export, `Git::changes_between`,
//! `Git::files` and the judgement (M1), the runner's `VmHWM` before and
//! after, and what the open added: the generated folders (the topmost
//! folder with no path of the checkout beneath it) with their counts, the
//! paths added in folders of the checkout, and those beneath `.git`. Of
//! the base pods also what is left outside the workspace, in `/tmp` and
//! `/dev/shm` of the app container, once the open emptied them (#299,
//! ADR-086): the folders it made and nothing else.
//!
//! [`skipped_names`] makes each absent runner path the configuration
//! declares a FIFO and an empty folder in turn, which the export does not
//! hold, and prints how the replica's own runner ends (known limit 3).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{Duration, Instant};

use boneli_app::{
    CheckoutId, Command, ExitStatus, Git, Limits, RelativePath, Replica, ReplicaPodId, Sandbox,
    TreeFiles, TreePath, WorkspaceBytes, WorkspaceChanges,
};
use boneli_git_cli::GitCli;
use boneli_replica_toml::Config;
use boneli_verifier_replica::open_writes::judge_open;
use boneli_verifier_replica::runner_paths;

use super::driver::Pods;

/// The most one check may take in a pod of Cal.diy (ADR-079, M1): 5 % of
/// the shortest measured fix gate, 642.3 s, over the 5 pods it opens.
/// Printed next to the time, not asserted: a runner's wall clock is no
/// verdict on a change.
const M1_SECONDS: f64 = 6.4;

/// How many lines of a listing are printed.
const LISTED: usize = 200;

/// The checkout the pods are opened from and the runner paths.
pub(super) struct Judge<'a> {
    pub pods: &'a Pods,
    pub git: &'a GitCli,
    pub checkout: &'a CheckoutId,
    pub runner: Vec<RelativePath>,
}

/// The runner's `VmHWM` and `VmRSS`, as `/proc/self/status` prints them.
fn memory() -> String {
    fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("VmHWM:") || l.starts_with("VmRSS:"))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join(", ")
}

fn shown(path: &TreePath) -> String {
    String::from_utf8_lossy(path.as_bytes()).into_owned()
}

/// Whether the checkout has a path beneath `folder`.
fn tracked_beneath(tree: &TreeFiles, folder: &str) -> bool {
    let prefix = format!("{folder}/");
    tree.files.iter().any(|p| p.as_str().starts_with(&prefix))
        || tree
            .others
            .iter()
            .any(|p| p.as_bytes().starts_with(prefix.as_bytes()))
}

/// The added paths as known limit 2 lists them: each topmost folder with
/// no path of the checkout beneath it and how many paths were added there,
/// the paths in folders of the checkout, and those beneath `.git`.
fn sorted_out(
    added: &[TreePath],
    tree: &TreeFiles,
) -> (BTreeMap<String, usize>, Vec<String>, Vec<String>) {
    let (mut folders, mut single, mut metadata) = (BTreeMap::new(), Vec::new(), Vec::new());
    // Every folder is asked once.
    let mut known: BTreeMap<String, bool> = BTreeMap::new();
    for path in added {
        let text = shown(path);
        if path.is_repository_metadata() {
            metadata.push(text);
            continue;
        }
        let generated = text
            .match_indices('/')
            .map(|(at, _)| &text[..at])
            .find(|f| {
                !*known
                    .entry((*f).to_owned())
                    .or_insert_with(|| tracked_beneath(tree, f))
            });
        match generated {
            Some(folder) => *folders.entry(folder.to_owned()).or_insert(0) += 1,
            None => single.push(text),
        }
    }
    (folders, single, metadata)
}

impl Judge<'_> {
    /// The base-link rule of the gates (ADR-079 D4, ADR-088) on the
    /// replica's own base with no change: every base link against the
    /// runner paths. A base link that leaves the workspace, or one at,
    /// above or beneath a runner path, fails here with the gate's own
    /// detail, as it would fail every gate on the replica (ADR-088, D4).
    pub(super) fn base_links(&self) {
        let patch = self
            .git
            .patch_between(self.checkout, self.checkout)
            .expect("patch_between")
            .unwrap_or_else(|p| panic!("the base's paths: {p:?}"));
        assert!(patch.changes.is_empty(), "the base against itself");
        if let Err(f) = runner_paths::check("the base", &patch, &self.runner) {
            panic!("the base-link rule: {}", f.detail());
        }
        println!(
            "replica acceptance: base links {}, the base-link rule (ADR-079 D4, ADR-088) \
             with no change: ok",
            patch.base_links.len()
        );
    }

    /// Reads the workspace of `pod` back, right after its open, and judges
    /// it as the gates do, with `extra` files on top of the checkout and,
    /// in a pod after the base's, what that one's open added. Every step
    /// is timed and printed, then a refusal fails. The paths the open
    /// added.
    pub(super) fn check(
        &self,
        pod: &ReplicaPodId,
        which: &str,
        opened: &WorkspaceBytes,
        extra: &[&str],
        base_added: Option<&[TreePath]>,
    ) -> Vec<TreePath> {
        let before = memory();
        let started = Instant::now();
        let exported = self.pods.export(pod).expect("export");
        let export = started.elapsed();
        let changes = self
            .git
            .changes_between(opened.as_bytes(), &exported)
            .expect("changes_between");
        let compared = started.elapsed();
        let mut tree = self.git.files(self.checkout).expect("files");
        let listed = started.elapsed();
        tree.files.extend(
            extra
                .iter()
                .map(|p| RelativePath::parse(p).expect("a path")),
        );
        tree.files.sort();
        let judging = Instant::now();
        let verdict = judge_open(which, &changes, base_added, &tree, &self.runner);
        let judged = judging.elapsed();
        let seconds = |d: Duration| d.as_secs_f64();
        println!(
            "replica acceptance: open check ({which}): {:.2} s in all (M1: at most {M1_SECONDS} s \
             on Cal.diy, ADR-079): export {:.2} s of {} B, changes_between {:.2} s, files {:.2} \
             s of {} path(s), judgement {:.3} s; the runner before: {before}; after: {}",
            seconds(listed + judged),
            seconds(export),
            exported.len(),
            seconds(compared - export),
            seconds(listed - compared),
            tree.files.len() + tree.others.len(),
            seconds(judged),
            memory()
        );
        let WorkspaceChanges {
            changed,
            removed,
            added,
        } = &changes;
        println!(
            "replica acceptance: open check ({which}): changed {} {:?}, removed {} {:?}, added {}",
            changed.len(),
            changed.iter().take(LISTED).map(shown).collect::<Vec<_>>(),
            removed.len(),
            removed.iter().take(LISTED).map(shown).collect::<Vec<_>>(),
            added.len()
        );
        let (folders, single, metadata) = sorted_out(added, &tree);
        println!(
            "replica acceptance: open check ({which}): {} generated folder(s) {folders:?}; {} \
             path(s) added in folders of the checkout {:?}; {} path(s) beneath .git {:?}",
            folders.len(),
            single.len(),
            &single[..single.len().min(LISTED)],
            metadata.len(),
            &metadata[..metadata.len().min(LISTED)]
        );
        // The names R3 exempts in a generated folder.
        let packages: Vec<String> = added
            .iter()
            .map(shown)
            .filter(|p| p.ends_with("/package.json"))
            .collect();
        println!(
            "replica acceptance: open check ({which}): {} package.json added {:?}",
            packages.len(),
            &packages[..packages.len().min(LISTED)]
        );
        if let Err(refusal) = verdict {
            panic!("the gates refuse this open ({which}): {}", refusal.detail());
        }
        assert!(
            changed.is_empty() && removed.is_empty(),
            "the open changed or removed a path ({which})"
        );
        changes.added
    }

    /// M2: the second base pod's open against the first one's: the same
    /// added paths. `first` and `second` are what [`Judge::check`] gave.
    pub(super) fn same_paths(&self, first: &[TreePath], second: &[TreePath]) {
        let (a, b): (BTreeSet<_>, BTreeSet<_>) = (first.iter().collect(), second.iter().collect());
        let only = |x: &BTreeSet<&TreePath>, y: &BTreeSet<&TreePath>| -> Vec<String> {
            x.difference(y).take(LISTED).map(|p| shown(p)).collect()
        };
        println!(
            "replica acceptance: two base opens (M2, ADR-079): {} and {} path(s) added, only in \
             the first {:?}, only in the second {:?}",
            first.len(),
            second.len(),
            only(&a, &b),
            only(&b, &a)
        );
        assert!(a == b, "two opens of the base add different paths");
    }
}

/// What is left outside the workspace in the app container after the
/// open (#299, ADR-086): every entry of `/tmp` and `/dev/shm` but folders,
/// with its type and size, the first [`LISTED`] printed, which must be
/// none, and the folders, which must be those the open's last reset made
/// (and their parents beneath the roots). The names.
pub(super) fn outside_workspace(pods: &Pods, pod: &ReplicaPodId, which: &str) -> BTreeSet<String> {
    let (status, text) = sh(
        pods,
        pod,
        &[],
        "exec find /tmp /dev/shm -mindepth 1 -printf '%y %s %p\\n'",
        &[],
        Duration::from_secs(60),
    );
    assert_eq!(status, ExitStatus::Code(0), "find: {text}");
    let mut entries: Vec<(&str, &str, u64)> = text
        .lines()
        .filter_map(|l| {
            let mut fields = l.splitn(3, ' ');
            let (kind, size) = (fields.next()?, fields.next()?.parse().ok()?);
            Some((fields.next()?, kind, size))
        })
        .collect();
    entries.sort();
    let (folders, files): (Vec<_>, Vec<_>) = entries.iter().partition(|(_, kind, _)| *kind == "d");
    println!(
        "replica acceptance: outside the workspace after the open ({which}): {} folder(s), {} \
         other entries of {} B in /tmp and /dev/shm of the app container (ADR-086)",
        folders.len(),
        files.len(),
        files.iter().map(|(_, _, size)| size).sum::<u64>()
    );
    for (path, kind, size) in files.iter().take(LISTED) {
        println!("replica acceptance:   {kind} {size} B {path}");
    }
    if files.len() > LISTED {
        println!("replica acceptance:   and {} more", files.len() - LISTED);
    }
    let id = pods.sandbox(pod).expect("the pod's sandbox");
    let made: Vec<String> = pods
        .sandbox_port()
        .scratch_of(&id)
        .last()
        .map(|l| l.folders.clone())
        .unwrap_or_default();
    let unmade: Vec<&str> = folders
        .iter()
        .map(|(p, _, _)| *p)
        .filter(|p| {
            !made
                .iter()
                .any(|m| m == p || m.starts_with(&format!("{p}/")))
        })
        .collect();
    println!("replica acceptance:   folders the reset made: {made:?}, others: {unmade:?}");
    assert!(
        files.is_empty() && unmade.is_empty(),
        "the open left entries outside the workspace ({which}, #299): {} not a folder, folders \
         the reset did not make: {unmade:?}",
        files.len()
    );
    entries.iter().map(|(p, _, _)| (*p).to_owned()).collect()
}

/// One `/bin/sh -c` script in the app container, its status and output.
fn sh(
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    script: &str,
    args: &[String],
    wall: Duration,
) -> (ExitStatus, String) {
    let id = pods.sandbox(pod).expect("the pod's sandbox");
    let mut argv = vec!["-c".to_owned(), script.to_owned(), "sh".to_owned()];
    argv.extend(args.iter().cloned());
    let out = pods
        .sandbox_port()
        .exec(
            &id,
            &Command {
                container: crate::name("app"),
                program: "/bin/sh".to_owned(),
                args: argv,
                environment: environment.to_vec(),
            },
            &Limits {
                wall_ms: u64::try_from(wall.as_millis()).expect("a limit"),
                output_bytes: 8 << 20,
            },
        )
        .unwrap_or_else(|e| panic!("sh -c {script}: {e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status, text)
}

/// The wall limit of one run of [`skipped_names`]: far more than the
/// control takes, so a run that reaches it is blocked.
const SKIPPED_WALL: Duration = Duration::from_secs(60);

/// Known limit 3 on the replica's own runner: every runner path the
/// configuration declares and the pod lacks, made a FIFO and then an empty
/// folder, with `command` (one green test file) run on each. The names,
/// the exit and the time are printed next to the control's, which must
/// pass before and after. A name of a script is also made a file that
/// throws, so a run that passes with it never read the name. `probe` is a
/// test file to plant for these runs, which `command` names. The pod is
/// left as it was.
pub(super) fn skipped_names(
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    environment: &[(String, String)],
    command: &[String],
    probe: Option<(&str, &str)>,
) {
    let short = Duration::from_secs(60);
    if let Some((file, content)) = probe {
        let place = "/bin/mkdir -- \"${1%/*}\" && printf '%s' \"$2\" > \"$1\"";
        let args = [format!("/workspace/{file}"), content.to_owned()];
        let (status, text) = sh(pods, pod, &[], place, &args, short);
        assert_eq!(status, ExitStatus::Code(0), "plant {file}: {text}");
    }
    let run = |what: &str| -> ExitStatus {
        let started = Instant::now();
        let (status, text) = sh(
            pods,
            pod,
            environment,
            "exec \"$@\" 2>&1",
            command,
            SKIPPED_WALL,
        );
        let tail: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        println!(
            "replica acceptance: skipped names: {what}: {status:?} in {:.1} s\n{}",
            started.elapsed().as_secs_f64(),
            tail[tail.len().saturating_sub(12)..].join("\n")
        );
        status
    };
    assert_eq!(run("nothing planted"), ExitStatus::Code(0), "the control");
    let (mut passed, mut unread) = (Vec::new(), Vec::new());
    for path in &loaded.tests.listed_runner_paths {
        let path = path.as_str();
        let at = [format!("/workspace/{path}")];
        let absent = "[ ! -e \"$1\" ] && [ ! -L \"$1\" ]";
        if sh(pods, pod, &[], absent, &at, short).0 != ExitStatus::Code(0) {
            continue;
        }
        for (kind, make, remove) in [
            (
                "a FIFO",
                "exec /usr/bin/mkfifo -- \"$1\"",
                "/bin/rm -- \"$1\"",
            ),
            (
                "an empty folder",
                "exec /bin/mkdir -- \"$1\"",
                "/bin/rmdir -- \"$1\"",
            ),
        ] {
            let (status, text) = sh(pods, pod, &[], make, &at, short);
            assert_eq!(status, ExitStatus::Code(0), "{path} as {kind}: {text}");
            if run(&format!("{path} as {kind}")) == ExitStatus::Code(0) {
                passed.push(format!("{path} as {kind}"));
            }
            let (status, text) = sh(pods, pod, &[], remove, &at, short);
            assert_eq!(status, ExitStatus::Code(0), "remove {path}: {text}");
        }
        if [".ts", ".js", ".cjs"].iter().any(|e| path.ends_with(e)) {
            let throws = "printf 'throw new Error(\"boneli: the name is read\");' > \"$1\"";
            let (status, text) = sh(pods, pod, &[], throws, &at, short);
            assert_eq!(status, ExitStatus::Code(0), "{path}: {text}");
            if run(&format!("{path} as a file that throws")) == ExitStatus::Code(0) {
                unread.push(path);
            }
            let (status, text) = sh(pods, pod, &[], "/bin/rm -- \"$1\"", &at, short);
            assert_eq!(status, ExitStatus::Code(0), "remove {path}: {text}");
        }
    }
    println!(
        "replica acceptance: skipped names: the runner passes the file with {} of them: \
         {passed:?}; script names it does not read in these runs: {unread:?}",
        passed.len()
    );
    assert_eq!(run("nothing left"), ExitStatus::Code(0), "the control");
    if let Some((file, _)) = probe {
        let args = [format!("/workspace/{file}")];
        let remove = "/bin/rm -- \"$1\" && /bin/rmdir -- \"${1%/*}\"";
        let (status, text) = sh(pods, pod, &[], remove, &args, short);
        assert_eq!(status, ExitStatus::Code(0), "remove {file}: {text}");
    }
}
