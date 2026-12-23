//! The step's own rules, on links as literals: no pod.

use std::collections::{BTreeMap, BTreeSet};

use boneli_app::RelativePath;

use super::{Counts, SealedLink, Way, count, follow, parse_listing, through_unseen};

fn links(list: &[(&str, &str)]) -> BTreeMap<String, String> {
    list.iter()
        .map(|(p, t)| ((*p).to_owned(), (*t).to_owned()))
        .collect()
}

fn paths(list: &[&str]) -> Vec<RelativePath> {
    list.iter()
        .map(|p| RelativePath::parse(p).expect("a path"))
        .collect()
}

fn end(list: &[(&str, &str)], path: &str) -> Option<String> {
    follow(&links(list), path).end
}

#[test]
fn a_lookup_follows_links_name_by_name() {
    let chain = [
        ("workspace/tools/s", "../nm/cfg/entry.js"),
        ("workspace/nm/cfg", "../shared"),
        ("workspace/shared", "real"),
    ];
    assert_eq!(
        follow(&links(&chain), "workspace/tools/s"),
        Way {
            passed: [
                "workspace",
                "workspace/tools",
                "workspace/nm",
                "workspace/real",
                "workspace/real/entry.js",
            ]
            .map(str::to_owned)
            .to_vec(),
            followed: ["workspace/tools/s", "workspace/nm/cfg", "workspace/shared"]
                .map(str::to_owned)
                .to_vec(),
            end: Some("workspace/real/entry.js".to_owned()),
        }
    );
    // `..` leaves the folder the link led into, not the link's own.
    let out_again = [
        ("workspace/s", "nm/stage/../entry.js"),
        ("workspace/nm/stage", "../stage/sub"),
    ];
    assert_eq!(
        end(&out_again, "workspace/s").as_deref(),
        Some("workspace/stage/entry.js")
    );
    // Absolute targets, the root and the reader's working folder.
    let root = [
        ("workspace/s", "m/proc/self/cwd/a"),
        ("workspace/m", "/"),
        ("proc/self/cwd", "/workspace"),
    ];
    assert_eq!(end(&root, "workspace/s").as_deref(), Some("workspace/a"));
    assert_eq!(
        end(&[("workspace/s", "/")], "workspace/s").as_deref(),
        Some("")
    );
    assert_eq!(
        end(&[("workspace/s", "../../../x/./y/")], "workspace/s").as_deref(),
        Some("x/y")
    );
    // A loop has no end.
    let looped = [("workspace/a", "b"), ("workspace/b", "a")];
    assert_eq!(end(&looped, "workspace/a"), None);
}

#[test]
fn a_listing_is_read_by_threes() {
    let link = |leads_to, path: &str, target: &str| SealedLink {
        leads_to,
        path: path.to_owned(),
        target: target.to_owned(),
    };
    assert_eq!(parse_listing(""), Some(vec![]));
    assert_eq!(
        parse_listing("d\0/workspace/nm/a\0../../pkg\0N\0/workspace/nm/b\0x\ny\0"),
        Some(vec![
            link('d', "workspace/nm/a", "../../pkg"),
            link('N', "workspace/nm/b", "x\ny"),
        ])
    );
    for broken in [
        "d\0/workspace/nm/a\0",
        "d\0/workspace/nm/a\0x",
        "d\0relative\0x\0",
        "\0/workspace/nm/a\0x\0",
        "find: something\n",
    ] {
        assert_eq!(parse_listing(broken), None, "{broken:?}");
    }
}

#[test]
fn sealed_links_are_counted_by_where_they_lead() {
    let of_mount = [
        // Within the mount, to another mount, out of the workspace.
        ('f', "workspace/nm/.bin/x", "../x/cli.js"),
        ('d', "workspace/nm/y", "../sub/nm/y"),
        ('f', "workspace/nm/sh", "/bin/sh"),
        ('N', "workspace/nm/gone", "missing"),
        ('L', "workspace/nm/loop", "loop"),
        // Back into the workspace.
        ('d', "workspace/nm/@s/pkg", "../../pkgs/pkg"),
        ('f', "workspace/nm/run", "../runner/entry.js"),
        ('N', "workspace/nm/cache", "../.cache"),
        ('d', "workspace/nm/all", ".."),
    ]
    .map(|(leads_to, path, target)| SealedLink {
        leads_to,
        path: path.to_owned(),
        target: target.to_owned(),
    });
    let all: BTreeMap<String, String> = of_mount
        .iter()
        .map(|l| (l.path.clone(), l.target.clone()))
        .collect();
    let mounts = ["nm".to_owned(), "sub/nm".to_owned()];
    assert_eq!(
        count(&of_mount, &all, &mounts, &paths(&["runner/entry.js"])),
        Counts {
            all: 9,
            dangling: 3,
            back: 4,
            at_runner_path: 2,
            to_folder: 2,
            back_dangling: 1,
            named: [
                "workspace/nm/@s/pkg -> pkgs/pkg (d)",
                "workspace/nm/run -> runner/entry.js (f)",
                "workspace/nm/cache -> .cache (N)",
                "workspace/nm/all ->  (d)",
            ]
            .map(str::to_owned)
            .to_vec(),
        }
    );
}

/// The base links of `base` that pass an unseen link, by path, where each
/// leads and how many tracked files no runner path covers are there. `nm`
/// is the mount, and `gen`, `out/up` and those of `made` are links the open
/// made.
fn judged(
    base: &[(&str, &str)],
    made: &[(&str, &str)],
    tracked: &[&str],
    runner: &[&str],
) -> Vec<(String, String, usize)> {
    let mut all = links(&[("workspace/nm/cfg", "../real"), ("workspace/nm/all", "..")]);
    let mut opened = BTreeSet::new();
    for (path, target) in [("gen", "real"), ("out/up", "../nm/pkg")]
        .iter()
        .chain(made)
    {
        opened.insert(format!("workspace/{path}"));
        all.insert(format!("workspace/{path}"), (*target).to_owned());
    }
    let mut names = Vec::new();
    for (path, target) in base {
        names.push((*path).to_owned());
        all.insert(format!("workspace/{path}"), (*target).to_owned());
    }
    through_unseen(
        &names,
        &all,
        &opened,
        &["nm".to_owned()],
        &paths(runner),
        &paths(tracked),
    )
    .into_iter()
    .map(|t| (t.path, t.end.unwrap_or_default(), t.uncovered))
    .collect()
}

/// [`judged`] on the base links `tools/<name>` over three tracked files.
fn through(base: &[(&str, &str)], runner: &[&str]) -> Vec<(String, String, usize)> {
    let named: Vec<(String, &str)> = base
        .iter()
        .map(|(name, target)| (format!("tools/{name}"), *target))
        .collect();
    let base: Vec<(&str, &str)> = named.iter().map(|(p, t)| (p.as_str(), *t)).collect();
    judged(
        &base,
        &[],
        &["real/entry.js", "real/sub/b.js", "realm/c.js"],
        runner,
    )
}

fn row(name: &str, end: &str, uncovered: usize) -> (String, String, usize) {
    (format!("tools/{name}"), end.to_owned(), uncovered)
}

/// AC 1's situation on a replica: a base link through a mount back to a
/// tracked file is refused unless a runner path covers the file.
#[test]
fn a_base_link_through_a_mount_needs_a_runner_path() {
    let base = [
        ("back", "../nm/cfg/entry.js"),
        ("stays", "../nm/pkg/index.js"),
        ("plain", "../real/entry.js"),
        ("untracked", "../nm/cfg/made.js"),
    ];
    let want = |uncovered| {
        vec![
            row("back", "real/entry.js", uncovered),
            row("stays", "nm/pkg/index.js", 0),
            row("untracked", "real/made.js", 0),
        ]
    };
    assert_eq!(through(&base, &["other.js", "real/entry.jsx"]), want(1));
    assert_eq!(through(&base, &["real/entry.js"]), want(0));
    // The folder as a runner path covers what is beneath it.
    assert_eq!(through(&base, &["real"]), want(0));
}

/// One that ends at a folder counts every tracked file beneath it, and only
/// those: all of them have to be covered, not one.
#[test]
fn a_base_link_through_a_mount_to_a_folder_needs_every_file_covered() {
    let base = [("cfg", "../nm/cfg"), ("root", "../nm/all")];
    let want = |cfg, root| vec![row("cfg", "real", cfg), row("root", "", root)];
    assert_eq!(through(&base, &[]), want(2, 3));
    assert_eq!(through(&base, &["real/entry.js"]), want(1, 2));
    assert_eq!(through(&base, &["real/entry.js", "real/sub"]), want(0, 1));
    assert_eq!(through(&base, &["real", "realm"]), want(0, 0));
}

/// One that passes no mount, only a link the open made, is judged the same;
/// one that such a link leads into a mount stays there.
#[test]
fn a_base_link_through_a_link_the_open_made_needs_a_runner_path() {
    let base = [
        ("file", "../gen/entry.js"),
        ("folder", "../gen"),
        ("sealed", "../out/up/index.js"),
        // Beside the open's links, not through one.
        ("made", "../out/made.js"),
        ("plain", "../real/entry.js"),
    ];
    let want = |file, folder| {
        vec![
            row("file", "real/entry.js", file),
            row("folder", "real", folder),
            row("sealed", "nm/pkg/index.js", 0),
        ]
    };
    assert_eq!(through(&base, &[]), want(1, 2));
    assert_eq!(through(&base, &["real/entry.js"]), want(0, 1));
    assert_eq!(through(&base, &["real"]), want(0, 0));
}

/// A folder that holds no tracked file but links to some: every file the
/// links lead on to has to be covered, through a second folder too, and a
/// loop or a link into a mount adds none.
#[test]
fn a_base_link_to_a_folder_of_links_needs_what_they_lead_to_covered() {
    let base = [
        ("tools/cfg", "../nm/cfg"),
        ("real/entry.js", "../lib/entry.js"),
        ("real/more", "../far"),
        ("far/back", "../real"),
        ("far/loop", "loop"),
        ("real/pkg", "../nm/pkg"),
        // Not beneath the folder.
        ("realm/other.js", "../lib/other.js"),
    ];
    let made = [("far/made.js", "../deep/made.js")];
    let tracked = ["deep/made.js", "far/x.js", "lib/entry.js", "lib/other.js"];
    let want = |uncovered| {
        vec![
            row("cfg", "real", uncovered),
            ("real/pkg".to_owned(), "nm/pkg".to_owned(), 0),
        ]
    };
    let count = |runner: &[&str]| judged(&base, &made, &tracked, runner);
    assert_eq!(count(&[]), want(3));
    assert_eq!(count(&["lib/entry.js"]), want(2));
    assert_eq!(count(&["lib/entry.js", "far"]), want(1));
    assert_eq!(count(&["lib/entry.js", "far", "deep/made.js"]), want(0));
}
