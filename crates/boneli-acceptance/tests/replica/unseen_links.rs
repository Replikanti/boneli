//! The symlinks no checkout of a shipped replica holds (#321, ADR-121):
//! what its sealed dependency folders link to, what a base open links to,
//! and whether a base link reads through either.
//!
//! In the main pod, once its open is judged, every symlink beneath each
//! mount in the workspace is listed with its target and followed here, name
//! by name as Linux follows it, over the base's links, the sealed ones and
//! the open's. Per mount the step prints how many there are, how many lead
//! back into the workspace, how many of those lead at, above or beneath a
//! runner path, to a folder or to nothing, and names those that lead back.
//! It prints each base link that passes through a mount or through a link
//! the open made, and it fails when one of them comes back to a tracked
//! file no runner path covers, or to a folder that holds one or a link that
//! leads on to one: the runner may load that file, no rule keeps a fix from
//! editing it, and the configuration has to list it (ADR-065, D5).
//!
//! A sealed link that leads to nothing in the workspace, or to a folder
//! there, is ADR-121's known limit 2: a fix can add a name the runner looks
//! for, so an operator reads the names. On a redacted replica only the
//! counts are printed (ADR-077, D7).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use boneli_app::{ExitStatus, Git, RelativePath, ReplicaPodId};
use boneli_verifier_replica::open_writes::OpenAdded;

use super::open_check::{Judge, at_or_beneath, sh, workspace_mounts};

#[cfg(test)]
mod tests;

/// How many links of a kind are named.
const NAMED: usize = 200;

/// The most links one lookup follows, as Linux does.
const MAX_LINKS: usize = 40;

/// The folder the pod mounts the workspace at, as a path without its first
/// `/`, which is how every path of this module is written.
const WORKSPACE: &str = "workspace";

/// Where a link leads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Way {
    /// Every path the lookup stood at, links left out, in order.
    pub passed: Vec<String>,
    /// Every link it followed, in order.
    pub followed: Vec<String>,
    /// Where it ended, unless it followed more than [`MAX_LINKS`] links.
    pub end: Option<String>,
}

/// Follows `path` over `links`, by their paths and targets from the
/// container's root. A name no link is at counts as a folder or a file
/// that is there: whether it is, only the pod can say.
pub(super) fn follow(links: &BTreeMap<String, String>, path: &str) -> Way {
    let steps = |text: &str| -> Vec<String> {
        text.split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .rev()
            .map(str::to_owned)
            .collect()
    };
    let mut way = Way::default();
    let mut at = String::new();
    let mut pending = steps(path);
    while let Some(step) = pending.pop() {
        if step == ".." {
            at.truncate(at.rfind('/').unwrap_or(0));
            continue;
        }
        let next = if at.is_empty() {
            step
        } else {
            format!("{at}/{step}")
        };
        if let Some(target) = links.get(&next) {
            way.followed.push(next);
            if way.followed.len() > MAX_LINKS {
                return way;
            }
            if target.starts_with('/') {
                at.clear();
            }
            pending.extend(steps(target));
        } else {
            way.passed.push(next.clone());
            at = next;
        }
    }
    way.end = Some(at);
    way
}

/// The part of `path` beneath the workspace, `""` for its root.
pub(super) fn in_workspace(path: &str) -> Option<&str> {
    if path == WORKSPACE {
        return Some("");
    }
    path.strip_prefix(WORKSPACE)?.strip_prefix('/')
}

/// Whether `path`, beneath the workspace, is at, above or beneath a runner
/// path; the root is above every one.
fn at_a_runner_path(path: &str, runner: &[RelativePath]) -> bool {
    path.is_empty()
        || runner
            .iter()
            .any(|r| at_or_beneath(path, r.as_str()) || at_or_beneath(r.as_str(), path))
}

/// Whether a runner path keeps every fix from changing the file `path`.
fn covered(path: &str, runner: &[RelativePath]) -> bool {
    runner.iter().any(|r| at_or_beneath(path, r.as_str()))
}

/// One symlink of a mount as `find` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SealedLink {
    /// The type of what it leads to: `f`, `d`, ..., `N` for nothing and
    /// `L` for a loop.
    pub leads_to: char,
    pub path: String,
    pub target: String,
}

/// The listing `find -printf '%Y\0%p\0%l\0'` gives; `None` when it is no
/// list of three fields each.
pub(super) fn parse_listing(text: &str) -> Option<Vec<SealedLink>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let fields: Vec<&str> = text.strip_suffix('\0')?.split('\0').collect();
    fields
        .chunks(3)
        .map(|link| match link {
            [kind, path, target] => Some(SealedLink {
                leads_to: kind.chars().next()?,
                path: path.strip_prefix('/')?.to_owned(),
                target: (*target).to_owned(),
            }),
            _ => None,
        })
        .collect()
}

/// What the links of one mount lead to.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Counts {
    pub all: usize,
    /// Those that lead to nothing or in a loop, wherever that is.
    pub dangling: usize,
    /// Those that lead into the workspace outside every mount.
    pub back: usize,
    /// Of those: at, above or beneath a runner path.
    pub at_runner_path: usize,
    /// Of those: to a folder.
    pub to_folder: usize,
    /// Of those: to nothing, so that a fix can add what is found there.
    pub back_dangling: usize,
    /// Those that lead back, as printed.
    pub named: Vec<String>,
}

/// Counts where the links of one mount lead, over `links`, every link of
/// the pod's workspace.
pub(super) fn count(
    of_mount: &[SealedLink],
    links: &BTreeMap<String, String>,
    mounts: &[String],
    runner: &[RelativePath],
) -> Counts {
    let mut counts = Counts::default();
    for link in of_mount {
        counts.all += 1;
        let nothing = matches!(link.leads_to, 'N' | 'L');
        counts.dangling += usize::from(nothing);
        let way = follow(links, &link.path);
        let Some(back) = way
            .end
            .as_deref()
            .and_then(in_workspace)
            .filter(|end| !mounts.iter().any(|m| at_or_beneath(end, m)))
        else {
            continue;
        };
        counts.back += 1;
        counts.at_runner_path += usize::from(at_a_runner_path(back, runner));
        counts.to_folder += usize::from(link.leads_to == 'd');
        counts.back_dangling += usize::from(nothing);
        counts
            .named
            .push(format!("{} -> {back} ({})", link.path, link.leads_to));
    }
    counts
}

/// A base link whose lookup passes a mount or a link the open made.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Through {
    pub path: String,
    /// Where it leads, beneath the workspace.
    pub end: Option<String>,
    /// How many tracked files no runner path covers are there: at that path
    /// or beneath it, or where a link beneath it leads, and so on; none
    /// when it is in a mount.
    pub uncovered: usize,
}

/// The base links that pass through one of `mounts` or through one of
/// `opened`, the links the open made, over `links`, which holds them all.
pub(super) fn through_unseen(
    base_links: &[String],
    links: &BTreeMap<String, String>,
    opened: &BTreeSet<String>,
    mounts: &[String],
    runner: &[RelativePath],
    tracked: &[RelativePath],
) -> Vec<Through> {
    let in_mount = |path: &str| mounts.iter().any(|m| at_or_beneath(path, m));
    let at = |path: &str, end: &str| end.is_empty() || at_or_beneath(path, end);
    // `end` and every place outside the mounts that the links beneath it,
    // the base's and the open's, lead on to.
    let reached = |end: &str| {
        let mut places = BTreeSet::new();
        let mut pending = vec![end.to_owned()];
        while let Some(place) = pending.pop() {
            if in_mount(&place) || !places.insert(place.clone()) {
                continue;
            }
            pending.extend(
                links
                    .keys()
                    .filter(|l| in_workspace(l).is_some_and(|l| !in_mount(l) && at(l, &place)))
                    .filter_map(|l| {
                        let end = follow(links, l).end?;
                        in_workspace(&end).map(str::to_owned)
                    }),
            );
        }
        places
    };
    base_links
        .iter()
        .filter_map(|path| {
            let way = follow(links, &format!("{WORKSPACE}/{path}"));
            let unseen = way.followed.iter().any(|l| opened.contains(l))
                || way
                    .passed
                    .iter()
                    .filter_map(|p| in_workspace(p))
                    .any(in_mount);
            unseen.then(|| {
                let end = way.end.as_deref().and_then(in_workspace);
                let places = end.map(reached).unwrap_or_default();
                let uncovered = tracked
                    .iter()
                    .map(RelativePath::as_str)
                    .filter(|t| places.iter().any(|p| at(t, p)) && !covered(t, runner))
                    .count();
                Through {
                    path: path.clone(),
                    end: end.map(str::to_owned),
                    uncovered,
                }
            })
        })
        .collect()
}

/// The step in the main pod, whose open added `added`.
pub(super) fn check(judge: &Judge<'_>, pod: &ReplicaPodId, added: &OpenAdded) {
    let out = judge.out;
    let started = Instant::now();
    let named = if out.is_redacted() { 0 } else { NAMED };
    let patch = out.must(
        judge.git.patch_between(judge.checkout, judge.checkout),
        "patch_between",
    );
    let Ok(patch) = patch else {
        out.fail("the base's paths: one is not UTF-8")
    };
    let tree = out.must(judge.git.files(judge.checkout), "files");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    // A reader's working folder is the workspace, as the suites run.
    let mut links = BTreeMap::from([("proc/self/cwd".to_owned(), format!("/{WORKSPACE}"))]);
    links.extend(
        patch
            .base_links
            .iter()
            .map(|l| (format!("{WORKSPACE}/{}", l.path), text(&l.target))),
    );
    let mut opened = BTreeSet::new();
    for link in &added.links {
        let path = format!("{WORKSPACE}/{}", text(link.path.as_bytes()));
        opened.insert(path.clone());
        links.insert(path, text(&link.target));
    }
    let mounts = workspace_mounts(out, judge.pods, pod);
    let mut sealed: Vec<(&String, Vec<SealedLink>)> = Vec::new();
    for mount in &mounts {
        let (status, listing) = sh(
            out,
            judge.pods,
            pod,
            &[],
            "exec find \"$1\" -xdev -type l -printf '%Y\\0%p\\0%l\\0'",
            &[format!("/{WORKSPACE}/{mount}")],
            Duration::from_secs(300),
        );
        out.check(status == ExitStatus::Code(0), || {
            format!("the links of a mount: {status:?}")
        });
        let of_mount = out.some(parse_listing(&listing), "the listing of a mount's links");
        links.extend(of_mount.iter().map(|l| (l.path.clone(), l.target.clone())));
        sealed.push((mount, of_mount));
    }
    for (mount, of_mount) in &sealed {
        let counts = count(of_mount, &links, &mounts, &judge.runner);
        out.say(format!(
            "sealed links (AC 3, ADR-121): {mount}: {} symlink(s), {} dangling, {} back into the \
             workspace; of those {} at, above or beneath a runner path, {} to a folder, {} to \
             nothing: {:?}",
            counts.all,
            counts.dangling,
            counts.back,
            counts.at_runner_path,
            counts.to_folder,
            counts.back_dangling,
            &counts.named[..counts.named.len().min(named)]
        ));
    }
    let base_links: Vec<String> = patch.base_links.iter().map(|l| l.path.clone()).collect();
    let through = through_unseen(
        &base_links,
        &links,
        &opened,
        &mounts,
        &judge.runner,
        &tree.files,
    );
    let uncovered = through.iter().filter(|t| t.uncovered > 0).count();
    out.say(format!(
        "base links through a mount or a link the open made (ADR-121): {} of {}, {uncovered} of \
         them to a tracked file no runner path covers or to a folder that holds one or a link to \
         one: {:?}; links the open added: {}; the step took {:.2} s",
        through.len(),
        base_links.len(),
        &through[..through.len().min(named)],
        added.links.len(),
        started.elapsed().as_secs_f64()
    ));
    out.check(uncovered == 0, || {
        format!(
            "{uncovered} base link(s) lead through a sealed folder or a link the open made back to \
             a tracked file no runner path covers, or to a folder that holds one or a link to \
             one; the replica configuration must list the file or the folder (ADR-121)"
        )
    });
}
