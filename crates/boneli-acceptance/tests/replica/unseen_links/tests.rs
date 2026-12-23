//! The step's own rules, on links as literals: no pod.

use std::collections::BTreeMap;

use boneli_app::RelativePath;

use super::{Counts, SealedLink, Way, count, follow, parse_listing, through_mounts};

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

/// AC 1's situation on a replica: a base link through a mount back to a
/// tracked file is refused unless a runner path covers the file.
#[test]
fn a_base_link_through_a_mount_needs_a_runner_path() {
    let all = links(&[
        ("workspace/tools/back", "../nm/cfg/entry.js"),
        ("workspace/tools/stays", "../nm/pkg/index.js"),
        ("workspace/tools/plain", "../real/entry.js"),
        ("workspace/tools/untracked", "../nm/cfg/made.js"),
        ("workspace/nm/cfg", "../real"),
    ]);
    let base: Vec<String> = ["back", "stays", "plain", "untracked"]
        .map(|n| format!("tools/{n}"))
        .to_vec();
    let mounts = ["nm".to_owned()];
    let tracked = paths(&["real/entry.js"]);
    let shown = |runner: &[&str]| -> Vec<(String, Option<String>, bool)> {
        through_mounts(&base, &all, &mounts, &paths(runner), &tracked)
            .into_iter()
            .map(|t| (t.path, t.end, t.uncovered))
            .collect()
    };
    let row = |path: &str, end: &str, uncovered| (path.to_owned(), Some(end.to_owned()), uncovered);
    let want = |uncovered| {
        vec![
            row("tools/back", "real/entry.js", uncovered),
            row("tools/stays", "nm/pkg/index.js", false),
            row("tools/untracked", "real/made.js", false),
        ]
    };
    assert_eq!(shown(&["other.js", "real/entry.jsx"]), want(true));
    assert_eq!(shown(&["real/entry.js"]), want(false));
    // The folder as a runner path covers what is beneath it.
    assert_eq!(shown(&["real"]), want(false));
}
