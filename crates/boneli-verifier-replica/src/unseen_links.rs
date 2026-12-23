//! The argument of ADR-121 (D3), tried on small random trees: when K1, K2,
//! R7 and R8 all pass, a lookup that ended at a tracked file on the base
//! ends at the same file with the fix, or fails, whatever symlinks the
//! image, the sealed layers, the kernel and the open put on its way. The
//! one other outcome is a file the fix itself changed, which is the fix's
//! own content; a runner path is never one ([`crate::runner_paths::check`]).
//!
//! Each rule is also left out in turn, which must give a lookup that ends
//! elsewhere in a case that this rule refuses and no other does: none of
//! the four is implied by the others, and the trees do reach what each one
//! refuses.

use std::collections::{BTreeMap, BTreeSet};

use boneli_app::{AddedLink, RelativePath, SkippedKind, SkippedNode, TreeFiles, TreePath};
use boneli_domain::{BaseLink, Change, Entry, EntryKind, Patch};

use crate::open_writes::{LinkChanges, blocked_folders, folders_made};
use crate::runner_paths::{changed_base_link, replaced_folder};

/// splitmix64 from a fixed seed: the same trees in every run.
struct Random(u64);

impl Random {
    fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n`.
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.draw() % n as u64).expect("below n")
    }

    fn pick<'a, T>(&mut self, list: &'a [T]) -> Option<&'a T> {
        if list.is_empty() {
            None
        } else {
            list.get(self.below(list.len()))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Folder,
    /// A file, by what it holds.
    File(u8),
    /// A symlink, by its target.
    Link(String),
}

/// Files and links by path (and, of what an open made, empty folders), none
/// beneath another.
type Nodes = BTreeMap<String, Node>;

/// The names tracked paths and what an open makes are built from.
const NAMES: [&str; 3] = ["a", "b", "c"];

/// The steps of a lookup: `nm` is the sealed folder.
const STEPS: [&str; 5] = ["a", "b", "c", "..", "nm"];

/// Where a link target or a lookup starts: at its own folder, in the
/// workspace by its name or by the reader's working folder, in the root of
/// the container, or at a link of the image.
const STARTS: [&str; 8] = ["", "", "", "", "/workspace/", "/proc/self/cwd/", "/", "/i/"];

/// A path of one to three names.
fn path(r: &mut Random) -> String {
    let parts: Vec<&str> = (0..=r.below(3)).map(|_| NAMES[r.below(3)]).collect();
    parts.join("/")
}

/// Any start and up to four steps, `..` and the sealed folder among them.
fn way(r: &mut Random) -> String {
    let start = STARTS[r.below(8)];
    let steps: Vec<&str> = (0..r.below(5)).map(|_| STEPS[r.below(5)]).collect();
    format!("{start}{}", steps.join("/"))
}

/// The target of a link at `at`: mostly a known path, so that lookups
/// arrive somewhere, else any way.
fn target(r: &mut Random, at: &str, known: &[String]) -> String {
    if known.is_empty() || r.below(4) == 0 {
        return way(r);
    }
    let goal = &known[r.below(known.len())];
    match r.below(6) {
        0 => format!("/workspace/{goal}"),
        1 => format!("/proc/self/cwd/{goal}"),
        _ => format!("{}{goal}", "../".repeat(at.matches('/').count())),
    }
}

/// What a reader asks for: mostly a known path with up to three steps
/// more.
fn ask(r: &mut Random, known: &[String]) -> String {
    if known.is_empty() || r.below(4) == 0 {
        return way(r);
    }
    let mut asked = known[r.below(known.len())].clone();
    for _ in 0..r.below(4) {
        asked.push('/');
        asked.push_str(STEPS[r.below(5)]);
    }
    asked
}

/// Every folder above `path`.
fn above(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(move |(at, _)| &path[..at])
}

/// Whether a node can be made at `path` beside those of `trees`.
fn fits(trees: &[&Nodes], path: &str) -> bool {
    let beneath = format!("{path}/");
    trees.iter().all(|t| {
        !t.contains_key(path)
            && !above(path).any(|a| t.contains_key(a))
            && !t.keys().any(|k| k.starts_with(&beneath))
    })
}

/// The folders of `trees`, ascending.
fn folders(trees: &[&Nodes]) -> Vec<String> {
    let mut found = BTreeSet::new();
    for (path, node) in trees.iter().copied().flatten() {
        found.extend(above(path).map(String::from));
        if *node == Node::Folder {
            found.insert(path.clone());
        }
    }
    found.into_iter().collect()
}

/// The folders and every node of `trees`, ascending.
fn known(trees: &[&Nodes]) -> Vec<String> {
    let mut found: BTreeSet<String> = folders(trees).into_iter().collect();
    found.extend(trees.iter().flat_map(|t| t.keys().cloned()));
    found.into_iter().collect()
}

/// A tracked entry, a file in `files` of 100 cases.
fn entry(r: &mut Random, files: usize, at: &str, known: &[String]) -> Node {
    if r.below(100) < files {
        Node::File(u8::try_from(r.below(4)).expect("below 4"))
    } else {
        Node::Link(target(r, at, known))
    }
}

/// What a setup step makes.
fn made(r: &mut Random, at: &str, known: &[String]) -> Node {
    match r.below(10) {
        0..=4 => Node::Link(target(r, at, known)),
        5..=7 => Node::File(9),
        _ => Node::Folder,
    }
}

/// One base, the links outside the checkout, a fix, and what the opens of
/// pod B and of the fix's pod made.
#[derive(Debug)]
struct Case {
    base: Nodes,
    /// The links in the sealed folder `nm`, the same in every pod.
    sealed: Nodes,
    /// The target of the image's link `/i`, the same in every pod.
    image: String,
    opened: Nodes,
    fixed: Nodes,
    reopened: Nodes,
}

impl Case {
    fn new(r: &mut Random) -> Case {
        let mut base = Nodes::new();
        for _ in 0..6 + r.below(7) {
            let at = path(r);
            let node = entry(r, 60, &at, &known(&[&base]));
            if fits(&[&base], &at) {
                base.insert(at, node);
            }
        }
        let tracked = known(&[&base]);
        let sealed = ["nm/a", "nm/b", "nm/c/a"]
            .into_iter()
            .map(|at| (String::from(at), Node::Link(target(r, at, &tracked))))
            .collect();
        let image = way(r);
        let mut opened = Nodes::new();
        for _ in 0..r.below(5) {
            let at = path(r);
            let node = made(r, &at, &tracked);
            if fits(&[&base, &opened], &at) {
                opened.insert(at, node);
            }
        }
        let mut fixed = base.clone();
        for _ in 0..=r.below(2) {
            fixed = edit(r, &fixed, &opened);
        }
        let reopened = reopen(r, &opened, &fixed);
        Case {
            base,
            sealed,
            image,
            opened,
            fixed,
            reopened,
        }
    }

    /// The fix as `Git::patch_between` gives it.
    fn patch(&self) -> Patch {
        let side = |node: Option<&Node>| {
            node.map(|n| match n {
                Node::Link(to) => Entry {
                    kind: EntryKind::Symlink,
                    data: to.clone().into_bytes(),
                },
                Node::File(k) => Entry {
                    kind: EntryKind::File,
                    data: vec![*k],
                },
                Node::Folder => unreachable!("a tree holds no folder"),
            })
        };
        let paths: BTreeSet<&String> = self.base.keys().chain(self.fixed.keys()).collect();
        Patch {
            changes: paths
                .into_iter()
                .filter(|p| self.base.get(*p) != self.fixed.get(*p))
                .map(|p| Change {
                    path: p.clone(),
                    before: side(self.base.get(p)),
                    after: side(self.fixed.get(p)),
                })
                .collect(),
            base_links: links(&self.base)
                .into_iter()
                .map(|l| BaseLink {
                    path: String::from_utf8(l.path.as_bytes().to_vec()).expect("ASCII"),
                    target: l.target,
                })
                .collect(),
        }
    }

    /// Whether K1, K2, R7 and R8 refuse the fix, by the functions the gate
    /// calls.
    fn refused(&self) -> [bool; 4] {
        let patch = self.patch();
        let (exported, skipped) = additions(&self.opened);
        let (exported_now, skipped_now) = additions(&self.reopened);
        [
            changed_base_link(&patch).is_some(),
            replaced_folder(&patch).is_some(),
            LinkChanges::between(&links(&self.opened), &links(&self.reopened))
                != LinkChanges::default(),
            blocked_folders(
                &listed(&self.fixed),
                &folders_made(&exported, &skipped),
                &folders_made(&exported_now, &skipped_now),
            ) > 0,
        ]
    }

    /// The container a pod of `tree` whose open made `made` shows a reader.
    fn container(&self, tree: &Nodes, made: &Nodes) -> Nodes {
        let mut all = Nodes::new();
        for folder in ["", "workspace", "workspace/nm", "proc", "proc/self"] {
            all.insert(String::from(folder), Node::Folder);
        }
        let cwd = Node::Link(String::from("/workspace"));
        all.insert(String::from("proc/self/cwd"), cwd);
        all.insert(String::from("i"), Node::Link(self.image.clone()));
        for (path, node) in self.sealed.iter().chain(tree).chain(made) {
            for folder in above(path) {
                all.insert(format!("workspace/{folder}"), Node::Folder);
            }
            all.insert(format!("workspace/{path}"), node.clone());
        }
        all
    }
}

/// The paths of the links of `tree`, or of its files.
fn of_kind(tree: &Nodes, link: bool) -> Vec<String> {
    tree.iter()
        .filter(|(_, n)| matches!(n, Node::Link(_)) == link)
        .map(|(p, _)| p.clone())
        .collect()
}

/// `tree` after one edit of a fix: a link retargeted, an entry removed, a
/// folder (one that only pod B's open made too) replaced by an entry, an
/// entry added, or a file rewritten or made a link.
fn edit(r: &mut Random, tree: &Nodes, opened: &Nodes) -> Nodes {
    let now = known(&[tree]);
    let mut fixed = tree.clone();
    match r.below(6) {
        0 => {
            if let Some(at) = r.pick(&of_kind(tree, true)) {
                fixed.insert(at.clone(), Node::Link(target(r, at, &now)));
            }
        }
        1 => {
            let all: Vec<String> = tree.keys().cloned().collect();
            if let Some(at) = r.pick(&all) {
                fixed.remove(at);
            }
        }
        2 | 5 => {
            let from = if r.below(2) == 0 {
                folders(&[opened])
            } else {
                folders(&[tree])
            };
            if let Some(at) = r.pick(&from) {
                let deep: Vec<String> = folders(&[tree])
                    .into_iter()
                    .filter(|f| f.contains('/'))
                    .collect();
                let node = if !deep.is_empty() && r.below(2) == 0 {
                    Node::Link(format!("/workspace/{}", deep[r.below(deep.len())]))
                } else {
                    entry(r, 20, at, &now)
                };
                let beneath = format!("{at}/");
                fixed.retain(|p, _| !p.starts_with(&beneath));
                if fits(&[&fixed], at) {
                    fixed.insert(at.clone(), node);
                }
            }
        }
        3 => {
            let at = path(r);
            let node = entry(r, 50, &at, &now);
            if fits(&[&fixed], &at) {
                fixed.insert(at, node);
            }
        }
        _ => {
            if let Some(at) = r.pick(&of_kind(tree, false)) {
                fixed.insert(at.clone(), entry(r, 50, at, &now));
            }
        }
    }
    fixed
}

/// What the open of the fix's pod made: what pod B's did, where the fix's
/// tree leaves room, and in a third of the cases something else too.
fn reopen(r: &mut Random, opened: &Nodes, fixed: &Nodes) -> Nodes {
    let mut now = Nodes::new();
    for (at, node) in opened {
        if fits(&[fixed, &now], at) {
            now.insert(at.clone(), node.clone());
        }
    }
    if r.below(3) != 0 {
        return now;
    }
    let tracked = known(&[fixed]);
    let all: Vec<String> = now.keys().cloned().collect();
    match r.below(4) {
        0 => {
            if let Some(at) = r.pick(&all) {
                now.remove(at);
            }
        }
        1 | 2 => {
            if let Some(at) = r.pick(&all) {
                now.insert(at.clone(), made(r, at, &tracked));
            }
        }
        _ => {
            let at = path(r);
            let node = made(r, &at, &tracked);
            if fits(&[fixed, &now], &at) {
                now.insert(at, node);
            }
        }
    }
    now
}

fn tree_path(path: &str) -> TreePath {
    TreePath::parse(path.as_bytes()).expect("a tree path")
}

/// The links of `nodes`, ascending.
fn links(nodes: &Nodes) -> Vec<AddedLink> {
    nodes
        .iter()
        .filter_map(|(path, node)| match node {
            Node::Link(to) => Some(AddedLink {
                path: tree_path(path),
                target: to.clone().into_bytes(),
            }),
            Node::Folder | Node::File(_) => None,
        })
        .collect()
}

/// What an open that made `nodes` exports and lists.
fn additions(nodes: &Nodes) -> (Vec<TreePath>, Vec<SkippedNode>) {
    let (empty, exported): (Vec<_>, Vec<_>) =
        nodes.iter().partition(|(_, node)| **node == Node::Folder);
    let skipped = empty
        .into_iter()
        .map(|(path, _)| SkippedNode {
            path: tree_path(path),
            kind: SkippedKind::EmptyDirectory,
        })
        .collect();
    (
        exported.into_iter().map(|(p, _)| tree_path(p)).collect(),
        skipped,
    )
}

/// The checkout as `Git::files` lists it.
fn listed(tree: &Nodes) -> TreeFiles {
    let linked: Vec<TreePath> = links(tree).into_iter().map(|l| l.path).collect();
    TreeFiles {
        files: tree
            .iter()
            .filter(|(_, node)| matches!(node, Node::File(_)))
            .map(|(path, _)| RelativePath::parse(path).expect("a path"))
            .collect(),
        others: linked.clone(),
        links: linked,
    }
}

/// The file a lookup of `asked` from the workspace ends at, as Linux
/// resolves it: one component after the other, `..` from where the lookup
/// is, a link's target in its place, 40 links at most.
fn look(container: &Nodes, asked: &str) -> Option<String> {
    let steps = |path: &str| -> Vec<String> {
        path.split('/')
            .filter(|c| !c.is_empty())
            .rev()
            .map(String::from)
            .collect()
    };
    let start =
        |path: &str, from: &str| String::from(if path.starts_with('/') { "" } else { from });
    let mut at = start(asked, "workspace");
    let mut pending = steps(asked);
    let mut hops = 0;
    while let Some(step) = pending.pop() {
        if container.get(&at) != Some(&Node::Folder) {
            return None;
        }
        if step == ".." {
            let parent = at.rfind('/').unwrap_or(0);
            at.truncate(parent);
            continue;
        }
        let next = if at.is_empty() {
            step
        } else {
            format!("{at}/{step}")
        };
        if let Node::Link(to) = container.get(&next)? {
            hops += 1;
            if hops > 40 {
                return None;
            }
            at = start(to, &at);
            pending.extend(steps(to));
        } else {
            at = next;
        }
    }
    matches!(container.get(&at), Some(Node::File(_))).then_some(at)
}

/// The rules in the order of [`Case::refused`].
const RULES: [&str; 4] = ["K1", "K2", "R7", "R8"];

/// How many trees each test builds. The first case that only one rule stops
/// is the 54th for K1, the 1,555th for K2, the 4,392nd for R7 and the
/// 10,728th for R8, so both tests see each rule fail; the rest is room for
/// an edit of the generator.
const CASES: usize = 40_000;

/// What the cases that the rules pass showed.
#[derive(Debug, Default)]
struct Seen {
    /// Cases whose fix changes the tree.
    fixes: usize,
    /// Lookups that ended on the base at a tracked file the fix keeps.
    lookups: usize,
    /// Those that fail with the fix (ADR-121, known limit 1).
    failed: usize,
    /// The first one that ends at another file, with what each rule says of
    /// its case.
    diverted: Option<([bool; 4], String)>,
}

/// Tries [`CASES`] cases, or fewer when a lookup is diverted, with the rule
/// `without` left out.
fn run(without: Option<usize>) -> Seen {
    let mut r = Random(321);
    let mut seen = Seen::default();
    for _ in 0..CASES {
        let case = Case::new(&mut r);
        let mut paths = known(&[&case.base, &case.opened]);
        paths.extend(case.sealed.keys().cloned());
        let mut asked: Vec<String> = (0..12).map(|_| ask(&mut r, &paths)).collect();
        // Out of every folder again, where a replaced folder shows.
        for folder in folders(&[&case.base, &case.opened]) {
            asked.extend(NAMES.iter().map(|n| format!("{folder}/../{n}")));
        }
        let refused = case.refused();
        if refused
            .iter()
            .enumerate()
            .any(|(rule, refused)| *refused && Some(rule) != without)
        {
            continue;
        }
        seen.fixes += usize::from(case.fixed != case.base);
        let before = case.container(&case.base, &case.opened);
        let after = case.container(&case.fixed, &case.reopened);
        for asked in asked {
            let Some(end) = look(&before, &asked) else {
                continue;
            };
            let kept = end
                .strip_prefix("workspace/")
                .and_then(|p| Some((case.base.get(p)?, case.fixed.get(p)?)))
                .is_some_and(|(was, is)| was == is);
            if !kept {
                continue;
            }
            seen.lookups += 1;
            match look(&after, &asked) {
                None => seen.failed += 1,
                Some(now) if now != end => {
                    let told = format!("{asked}: {end}, then {now}, in {case:?}");
                    seen.diverted = Some((refused, told));
                    return seen;
                }
                Some(_) => {}
            }
        }
    }
    seen
}

/// Under the four rules no lookup is diverted.
#[test]
fn lookups_reach_the_same_file_or_nothing() {
    let seen = run(None);
    assert_eq!(seen.diverted, None);
    // Not vacuous: 9,910 fixes and 38,382 lookups of these cases, 699 of
    // which fail, by a model of this test in another language; the floors
    // leave room for an edit of the generator.
    assert!(seen.fixes >= 7_000, "{seen:?}");
    assert!(seen.lookups >= 28_000, "{seen:?}");
    assert!(seen.failed >= 400, "{seen:?}");
}

/// Without any one of them some lookup is, and the rule left out is the one
/// that refuses the case: a rule that passes everything fails here too.
#[test]
fn every_rule_is_needed() {
    for (rule, name) in RULES.into_iter().enumerate() {
        let seen = run(Some(rule));
        let Some((refused, told)) = seen.diverted else {
            panic!("without {name}: {seen:?}");
        };
        let only: [bool; 4] = std::array::from_fn(|other| other == rule);
        assert_eq!(refused, only, "without {name}: {told}");
    }
}
