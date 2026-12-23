//! What an open writes into a shipped replica's workspace (#288, ADR-079;
//! #305, ADR-089): the gates' own check after the open, on the replica's
//! real open, timed and printed in three `Verify` pods.
//!
//! - Two pods on the base, each judged as the fix gate judges pod B; the
//!   second again as a later pod, against what the first one's open added
//!   and listed. Neither may change or remove a path of the opened
//!   workspace, its generated `.git` included, both must add the same
//!   paths, with the same targets where they are symlinks (ADR-121, R7),
//!   and list the same nodes the export skips (M2), and no listed
//!   node may lie at or beneath a dependency mount of the pod.
//! - The scratch files' pod, opened without the code checks from the base
//!   plus new files, judged as pods T and F are.
//!
//! Printed per pod: the time of `export_with_skipped`,
//! `Git::changes_between`, `Git::files` and the judgement (M1), the
//! runner's `VmHWM` before and after, what the open added: the generated
//! folders (the topmost folder with no path of the checkout beneath it)
//! with their counts, the paths added in folders of the checkout, and those
//! beneath `.git`; and the nodes the export skips, by kind. Of the base
//! pods also what is left outside the workspace, in `/tmp` and `/dev/shm`
//! of the app container, once the open emptied them (#299, ADR-086): the
//! folders it made and nothing else.
//!
//! [`Judge::planted_skipped_nodes`] makes each absent runner path the
//! configuration lists a FIFO and an empty folder in turn, in the main pod
//! before any run, and requires the gates' judgement to refuse each by R2
//! (M3, ADR-089), with no run of the replica's runner.
//!
//! Everything prints and fails through [`Out`]. On a redacted replica
//! (ADR-077, D7) no path the open wrote or listed is named, only counted:
//! a build's output can be named after a marked source. The runner paths
//! M3 plants at are the configuration's own.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{Duration, Instant};

use boneli_app::{
    CheckoutId, Command, ExitStatus, Git, Limits, RelativePath, Replica, ReplicaPodId, Sandbox,
    SkippedKind, SkippedNode, TreeFiles, TreePath, WorkspaceBytes, WorkspaceChanges,
};
use boneli_git_cli::GitCli;
use boneli_replica_toml::config::Seal;
use boneli_verifier_replica::open_writes::{OpenAdded, judge_open};
use boneli_verifier_replica::runner_paths;

use super::driver::Pods;
use super::redact::Out;

/// The most one check may take in a pod of Cal.diy (ADR-079, M1; ADR-089
/// M1, with the listing): 5 % of the shortest measured fix gate, 642.3 s,
/// over the 5 pods it opens. Printed next to the time, not asserted: a
/// runner's wall clock is no verdict on a change.
const M1_SECONDS: f64 = 6.4;

/// How many lines of a listing are printed.
const LISTED: usize = 200;

/// The checkout the pods are opened from, the runner paths and what the
/// configuration seals, whose mounts nothing may be listed beneath.
pub(super) struct Judge<'a> {
    pub pods: &'a Pods,
    pub git: &'a GitCli,
    pub checkout: &'a CheckoutId,
    pub runner: Vec<RelativePath>,
    pub seal: &'a Seal,
    pub out: &'a Out,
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

/// A listed node's kind as a detail of the gates counts it.
fn kind_name(kind: SkippedKind) -> &'static str {
    match kind {
        SkippedKind::EmptyDirectory => "empty folder(s)",
        SkippedKind::Fifo => "FIFO(s)",
        SkippedKind::Socket => "socket(s)",
        SkippedKind::Device => "device(s)",
    }
}

/// A listing as printed: each node's kind and path.
fn listed(nodes: &[SkippedNode]) -> Vec<String> {
    nodes
        .iter()
        .map(|n| format!("{:?} {}", n.kind, shown(&n.path)))
        .collect()
}

/// Whether one path is the other or lies beneath it.
pub(super) fn at_or_beneath(path: &str, folder: &str) -> bool {
    path == folder
        || path
            .strip_prefix(folder)
            .is_some_and(|rest| rest.starts_with('/'))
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

/// The generated folders as printed: each with its count, or on a
/// redacted replica the counts alone, since a folder the open made is a
/// path it wrote and may be named after a marked source (ADR-077, D7).
pub(super) fn folders_shown(folders: &BTreeMap<String, usize>, redacted: bool) -> String {
    if redacted {
        format!("{:?}", folders.values().collect::<Vec<_>>())
    } else {
        format!("{folders:?}")
    }
}

/// The mount points beneath `/workspace` in the app container, relative to
/// it: the dependency binds the adapter makes (ADR-042 D5), read from the
/// kernel's `/proc/self/mountinfo` with its octal escapes undone.
pub(super) fn workspace_mounts(out: &Out, pods: &Pods, pod: &ReplicaPodId) -> Vec<String> {
    let (status, text) = sh(
        out,
        pods,
        pod,
        &[],
        "exec /bin/cat /proc/self/mountinfo",
        &[],
        Duration::from_secs(60),
    );
    out.check(status == ExitStatus::Code(0), || {
        format!("mountinfo: {status:?}")
    });
    let unescape = |field: &str| -> String {
        let bytes = field.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            let octal = bytes.get(i + 1..i + 4).and_then(|o| {
                std::str::from_utf8(o)
                    .ok()
                    .and_then(|o| u8::from_str_radix(o, 8).ok())
            });
            match (bytes[i], octal) {
                (b'\\', Some(b)) => {
                    out.push(b);
                    i += 4;
                }
                (b, _) => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    text.lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(unescape)
        .filter_map(|m| m.strip_prefix("/workspace/").map(str::to_owned))
        .collect()
}

impl Judge<'_> {
    /// The base-link rule of the gates (ADR-079 D4, ADR-088) on the
    /// replica's own base with no change: every base link against the
    /// runner paths. A base link that leaves the workspace, or one at,
    /// above or beneath a runner path, fails here with the gate's own
    /// detail, as it would fail every gate on the replica (ADR-088, D4).
    pub(super) fn base_links(&self) {
        let out = self.out;
        let patch = out.must(
            self.git.patch_between(self.checkout, self.checkout),
            "patch_between",
        );
        let Ok(patch) = patch else {
            out.fail("the base's paths: one is not UTF-8")
        };
        out.check(patch.changes.is_empty(), || {
            "the base against itself".to_owned()
        });
        if let Err(f) = runner_paths::check("the base", &patch, &self.runner) {
            out.fail(format!("the base-link rule: {}", f.detail()));
        }
        out.say(format!(
            "base links {}, the base-link rule (ADR-079 D4, ADR-088) with no change: ok",
            patch.base_links.len()
        ));
    }

    /// Reads the workspace of `pod` back with the nodes its export skips,
    /// right after its open, and judges it as the gates do, with `extra`
    /// files on top of the checkout and, in a pod after the base's, what
    /// that one's open added and listed. Every step is timed and printed,
    /// then a refusal fails, and so does a listed node at or beneath a
    /// dependency mount. What the open added.
    pub(super) fn check(
        &self,
        pod: &ReplicaPodId,
        which: &str,
        opened: &WorkspaceBytes,
        extra: &[&str],
        base: Option<&OpenAdded>,
    ) -> OpenAdded {
        let out = self.out;
        let before = memory();
        let started = Instant::now();
        let exported = out.must_replica(self.pods.export_with_skipped(pod), "export_with_skipped");
        let export = started.elapsed();
        let changes = out.must(
            self.git
                .changes_between(opened.as_bytes(), &exported.workspace),
            "changes_between",
        );
        let compared = started.elapsed();
        let mut tree = out.must(self.git.files(self.checkout), "files");
        let listed_files = started.elapsed();
        tree.files.extend(
            extra
                .iter()
                .map(|p| out.some(RelativePath::parse(p).ok(), "a path")),
        );
        tree.files.sort();
        let judging = Instant::now();
        let verdict = judge_open(
            which,
            &changes,
            &exported.skipped,
            base,
            &tree,
            &self.runner,
        );
        let judged = judging.elapsed();
        let seconds = |d: Duration| d.as_secs_f64();
        out.say(format!(
            "open check ({which}): {:.2} s in all (M1: at most {M1_SECONDS} s on Cal.diy, \
             ADR-079, ADR-089): export_with_skipped {:.2} s of {} B and {} listed node(s), \
             changes_between {:.2} s, files {:.2} s of {} path(s), judgement {:.3} s; the \
             runner before: {before}; after: {}",
            seconds(listed_files + judged),
            seconds(export),
            exported.workspace.len(),
            exported.skipped.len(),
            seconds(compared - export),
            seconds(listed_files - compared),
            tree.files.len() + tree.others.len(),
            seconds(judged),
            memory()
        ));
        let WorkspaceChanges {
            changed,
            removed,
            added,
            added_links,
        } = &changes;
        // On a redacted replica no path the open touched or listed is
        // named: a build's output can be named after a marked source
        // (ADR-077, D7).
        let named = if out.is_redacted() { 0 } else { LISTED };
        out.say(format!(
            "open check ({which}): changed {} {:?}, removed {} {:?}, added {}",
            changed.len(),
            changed.iter().take(named).map(shown).collect::<Vec<_>>(),
            removed.len(),
            removed.iter().take(named).map(shown).collect::<Vec<_>>(),
            added.len()
        ));
        out.say(format!(
            "open check ({which}): {} symlink(s) added (ADR-121) {:?}",
            added_links.len(),
            added_links
                .iter()
                .take(named)
                .map(|l| format!(
                    "{} -> {}",
                    shown(&l.path),
                    String::from_utf8_lossy(&l.target)
                ))
                .collect::<Vec<_>>()
        ));
        let (folders, single, metadata) = sorted_out(added, &tree);
        out.say(format!(
            "open check ({which}): {} generated folder(s) {}; {} path(s) added in folders of \
             the checkout {:?}; {} path(s) beneath .git {:?}",
            folders.len(),
            folders_shown(&folders, out.is_redacted()),
            single.len(),
            &single[..single.len().min(named)],
            metadata.len(),
            &metadata[..metadata.len().min(named)]
        ));
        // The names R3 exempts in a generated folder.
        let packages: Vec<String> = added
            .iter()
            .map(shown)
            .filter(|p| p.ends_with("/package.json"))
            .collect();
        out.say(format!(
            "open check ({which}): {} package.json added {:?}",
            packages.len(),
            &packages[..packages.len().min(named)]
        ));
        // The nodes the export skips (ADR-089): counts by kind, then each.
        let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
        for node in &exported.skipped {
            *kinds.entry(kind_name(node.kind)).or_insert(0) += 1;
        }
        let shown_nodes = listed(&exported.skipped);
        out.say(format!(
            "open check ({which}): {} node(s) the export skips {kinds:?}: {:?}",
            exported.skipped.len(),
            &shown_nodes[..shown_nodes.len().min(named)]
        ));
        // M2 (ADR-089): nothing listed at or beneath a dependency mount.
        let mounts = workspace_mounts(out, self.pods, pod);
        let in_mounts: Vec<&String> = shown_nodes
            .iter()
            .zip(&exported.skipped)
            .filter(|(_, n)| {
                let path = shown(&n.path);
                mounts.iter().any(|m| at_or_beneath(&path, m))
                    || self
                        .seal
                        .paths
                        .iter()
                        .any(|s| at_or_beneath(&path, s.as_str()))
            })
            .map(|(s, _)| s)
            .collect();
        let in_mounts_named = &in_mounts[..in_mounts.len().min(named)];
        out.say(format!(
            "open check ({which}): {} mount(s) beneath /workspace, {} listed node(s) at or \
             beneath one or a sealed path {in_mounts_named:?}",
            mounts.len(),
            in_mounts.len()
        ));
        if let Err(refusal) = verdict {
            out.fail(format!(
                "the gates refuse this open ({which}): {}",
                refusal.detail()
            ));
        }
        out.check(changed.is_empty() && removed.is_empty(), || {
            format!("the open changed or removed a path ({which})")
        });
        out.check(in_mounts.is_empty(), || {
            format!(
                "{} listed node(s) at or beneath a dependency mount ({which}): \
                 {in_mounts_named:?}",
                in_mounts.len()
            )
        });
        OpenAdded {
            exported: changes.added,
            skipped: exported.skipped,
            links: changes.added_links,
        }
    }

    /// M2: the second base pod's open against the first one's: the same
    /// added paths and the same listed nodes (path and kind). `first` and
    /// `second` are what [`Judge::check`] gave.
    pub(super) fn same_paths(&self, first: &OpenAdded, second: &OpenAdded) {
        let (a, b): (BTreeSet<_>, BTreeSet<_>) = (
            first.exported.iter().collect(),
            second.exported.iter().collect(),
        );
        let out = self.out;
        let named = if out.is_redacted() { 0 } else { LISTED };
        let only = |x: &BTreeSet<&TreePath>, y: &BTreeSet<&TreePath>| -> Vec<String> {
            x.difference(y).take(named).map(|p| shown(p)).collect()
        };
        out.say(format!(
            "two base opens (M2, ADR-079): {} and {} path(s) added, only in the first {} {:?}, \
             only in the second {} {:?}",
            first.exported.len(),
            second.exported.len(),
            a.difference(&b).count(),
            only(&a, &b),
            b.difference(&a).count(),
            only(&b, &a)
        ));
        let (x, y): (BTreeSet<String>, BTreeSet<String>) = (
            listed(&first.skipped).into_iter().collect(),
            listed(&second.skipped).into_iter().collect(),
        );
        out.say(format!(
            "two base opens (M2, ADR-089): {} and {} node(s) listed, only in the first {} {:?}, \
             only in the second {} {:?}",
            first.skipped.len(),
            second.skipped.len(),
            x.difference(&y).count(),
            x.difference(&y).take(named).collect::<Vec<_>>(),
            y.difference(&x).count(),
            y.difference(&x).take(named).collect::<Vec<_>>()
        ));
        out.check(a == b, || {
            "two opens of the base add different paths".to_owned()
        });
        out.say(format!(
            "two base opens (ADR-121, R7): {} and {} symlink(s) added, the same {}",
            first.links.len(),
            second.links.len(),
            first.links == second.links
        ));
        out.check(first.links == second.links, || {
            "two opens of the base add different symlinks".to_owned()
        });
        out.check(first.skipped == second.skipped, || {
            "two opens of the base list different nodes the export skips".to_owned()
        });
    }

    /// M3 (ADR-089) on the replica's own open: every runner path of
    /// `listed_runner` the main pod lacks, made a FIFO and then an empty
    /// folder by exec, is read back through `export_with_skipped` and
    /// judged as the gates judge a pod of the base; each must be refused by
    /// R2 with one listed node of its kind, at a runner path related to it.
    /// No runner runs. The node is removed after each cell, and at the end
    /// the pod must read back as `main`, what its open added and listed.
    pub(super) fn planted_skipped_nodes(
        &self,
        pod: &ReplicaPodId,
        opened: &WorkspaceBytes,
        listed_runner: &[RelativePath],
        main: &OpenAdded,
    ) {
        let out = self.out;
        let short = Duration::from_secs(60);
        let tree = out.must(self.git.files(self.checkout), "files");
        let read_back = || {
            let exported =
                out.must_replica(self.pods.export_with_skipped(pod), "export_with_skipped");
            let changes = out.must(
                self.git
                    .changes_between(opened.as_bytes(), &exported.workspace),
                "changes_between",
            );
            (changes, exported.skipped)
        };
        let (mut cells, mut missed) = (0usize, Vec::new());
        for path in listed_runner {
            let path = path.as_str();
            let at = [format!("/workspace/{path}")];
            let absent = "[ ! -e \"$1\" ] && [ ! -L \"$1\" ]";
            if sh(out, self.pods, pod, &[], absent, &at, short).0 != ExitStatus::Code(0) {
                continue;
            }
            for (kind, make, remove) in [
                (
                    SkippedKind::Fifo,
                    "exec /usr/bin/mkfifo -- \"$1\"",
                    "/bin/rm -- \"$1\"",
                ),
                (
                    SkippedKind::EmptyDirectory,
                    "exec /bin/mkdir -- \"$1\"",
                    "/bin/rmdir -- \"$1\"",
                ),
            ] {
                cells += 1;
                let (status, _) = sh(out, self.pods, pod, &[], make, &at, short);
                out.check(status == ExitStatus::Code(0), || {
                    format!("{path} as {kind:?}: {status:?}")
                });
                let started = Instant::now();
                let (changes, skipped) = read_back();
                let verdict = judge_open("M3", &changes, &skipped, None, &tree, &self.runner);
                let took = started.elapsed().as_secs_f64();
                let listed_here = skipped
                    .iter()
                    .any(|n| n.path.as_bytes() == path.as_bytes() && n.kind == kind);
                let detail = verdict.err().map(|f| f.detail().to_owned());
                let refused = listed_here
                    && detail.as_deref().is_some_and(|d| {
                        d.contains("(ADR-079, R2)")
                            && d.contains(&format!(
                                "added 1 path(s), 1 of them node(s) the export skips (1 {})",
                                kind_name(kind)
                            ))
                            && self.runner.iter().any(|r| {
                                (at_or_beneath(path, r.as_str()) || at_or_beneath(r.as_str(), path))
                                    && d.contains(&format!("{:?}", r.as_str()))
                            })
                    });
                out.say(format!(
                    "planted (M3, ADR-089): {path} as {kind:?}: listed {listed_here}, refused by \
                     R2 {refused} in {took:.2} s: {detail:?}"
                ));
                if !refused {
                    missed.push(format!("{path} as {kind:?}"));
                }
                let (status, _) = sh(out, self.pods, pod, &[], remove, &at, short);
                out.check(status == ExitStatus::Code(0), || {
                    format!("remove {path}: {status:?}")
                });
            }
        }
        out.say(format!(
            "planted (M3, ADR-089): {} of {cells} cell(s) refused by R2, not refused: \
             {missed:?}",
            cells - missed.len()
        ));
        let (changes, skipped) = read_back();
        out.check(
            changes.changed.is_empty() && changes.removed.is_empty(),
            || "the planted cells left a change".to_owned(),
        );
        // Counts only: the additions are what the open wrote.
        out.check(changes.added == main.exported, || {
            format!(
                "the pod's additions after M3: {} against the open's {}",
                changes.added.len(),
                main.exported.len()
            )
        });
        out.check(skipped == main.skipped, || {
            format!(
                "the pod's listing after M3: {} node(s) against the open's {}",
                skipped.len(),
                main.skipped.len()
            )
        });
        out.check(cells > 0, || "no absent runner path to plant at".to_owned());
        out.check(missed.is_empty(), || {
            format!("planted nodes not refused: {missed:?}")
        });
    }
}

/// What is left outside the workspace in the app container after the
/// open (#299, ADR-086): every entry of `/tmp` and `/dev/shm` but folders,
/// with its type and size, the first [`LISTED`] printed, which must be
/// none, and the folders, which must be those the open's last reset made
/// (and their parents beneath the roots). The names.
pub(super) fn outside_workspace(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    which: &str,
) -> BTreeSet<String> {
    let (status, text) = sh(
        out,
        pods,
        pod,
        &[],
        "exec find /tmp /dev/shm -mindepth 1 -printf '%y %s %p\\n'",
        &[],
        Duration::from_secs(60),
    );
    out.check(status == ExitStatus::Code(0), || {
        format!("find: {status:?}")
    });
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
    out.say(format!(
        "outside the workspace after the open ({which}): {} folder(s), {} other entries of {} B \
         in /tmp and /dev/shm of the app container (ADR-086)",
        folders.len(),
        files.len(),
        files.iter().map(|(_, _, size)| size).sum::<u64>()
    ));
    // On a redacted replica the names are output of a command in the pod
    // and stay unprinted (ADR-077, D7, R1).
    let named = if out.is_redacted() { 0 } else { LISTED };
    for (path, kind, size) in files.iter().take(named) {
        out.say(format!("  {kind} {size} B {path}"));
    }
    if files.len() > named {
        out.say(format!("  and {} more", files.len() - named));
    }
    let id = out.must_replica(pods.sandbox(pod), "the pod's sandbox");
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
    let unmade_named = &unmade[..unmade.len().min(named)];
    out.say(format!(
        "  folders the reset made: {made:?}, {} other(s): {unmade_named:?}",
        unmade.len()
    ));
    out.check(files.is_empty() && unmade.is_empty(), || {
        format!(
            "the open left entries outside the workspace ({which}, #299): {} not a folder, {} \
             folder(s) the reset did not make: {unmade_named:?}",
            files.len(),
            unmade.len()
        )
    });
    entries.iter().map(|(p, _, _)| (*p).to_owned()).collect()
}

/// One `/bin/sh -c` script in the app container, its status and output.
pub(super) fn sh(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    script: &str,
    args: &[String],
    wall: Duration,
) -> (ExitStatus, String) {
    let id = out.must_replica(pods.sandbox(pod), "the pod's sandbox");
    let mut argv = vec!["-c".to_owned(), script.to_owned(), "sh".to_owned()];
    argv.extend(args.iter().cloned());
    let done = pods.sandbox_port().exec(
        &id,
        &Command {
            container: crate::name("app"),
            program: "/bin/sh".to_owned(),
            args: argv,
            environment: environment.to_vec(),
        },
        &Limits {
            wall_ms: u64::try_from(wall.as_millis()).unwrap_or(u64::MAX),
            output_bytes: 8 << 20,
        },
    );
    let done = out.must(done, &format!("sh -c {script}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
    (done.status, text)
}
