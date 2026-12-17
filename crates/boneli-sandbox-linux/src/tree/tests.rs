//! The edge cases of ADR-042 D5 and D6 on plain host directories, so they
//! run in every `cargo test`; the one that needs a mount point re-runs
//! this binary in a user and mount namespace of its own (`unshare -Urm`).

use super::*;
use boneli_workspace::{Metadata, materialize};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

/// A fresh directory of mode 0700 next to the test binary, on the target
/// directory's file system, removed on drop with every mode opened up.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let exe = std::env::current_exe().expect("current_exe");
        let dir = exe
            .parent()
            .expect("the test binary's directory")
            .join(format!("bsl-{tag}-{}-{n}", std::process::id()));
        // A run that was killed may have had this process id.
        for leftover in leftovers(&dir) {
            remove_scratch(&leftover).expect("remove a leftover");
        }
        fs::create_dir(&dir).expect("create the scratch directory");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        Scratch(dir)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn fd(&self) -> OwnedFd {
        File::open(&self.0).expect("open the scratch").into()
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let p = self.path(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create the parents");
        }
        fs::write(p, data).expect("write");
    }

    fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.path(rel)).expect("mkdir");
    }

    fn chmod(&self, rel: &str, mode: u32) {
        fs::set_permissions(self.path(rel), fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// A Unix socket at `rel`, bound through a short symlink in the temp
    /// directory: `sun_path` holds 108 bytes, less than the scratch path.
    fn socket(&self, rel: &str) -> std::os::unix::net::UnixListener {
        let short = std::env::temp_dir().join(format!(
            "bsl-{}-{}",
            std::process::id(),
            COUNTER_SOCK.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_file(&short);
        symlink(&self.0, &short).expect("short symlink");
        let listener = std::os::unix::net::UnixListener::bind(short.join(rel)).expect("bind");
        fs::remove_file(&short).expect("remove the short symlink");
        listener
    }
}

static COUNTER_SOCK: AtomicU32 = AtomicU32::new(0);

impl Drop for Scratch {
    /// A tree left behind fails the test that made it: the deepest ones are
    /// longer than `PATH_MAX`, and `tar --exclude`, which the CI cache is
    /// saved with, does not finish on them. A test that already failed keeps
    /// its own message, as a second panic would abort the process.
    fn drop(&mut self) {
        if let Err(e) = remove_scratch(&self.0) {
            let message = format!("{} left behind: {e}", self.0.display());
            if std::thread::panicking() {
                eprintln!("{message}");
            } else {
                panic!("{message}");
            }
        }
    }
}

/// Removes a scratch tree, whatever its depth and the modes a test left on
/// it. `fs::remove_dir_all` holds a descriptor per level, too many for the
/// deepest trees, so every directory is moved next to the scratch
/// directory before it is read: no path here is more than one name longer
/// than that, and one directory is open at a time.
fn remove_scratch(dir: &Path) -> io::Result<()> {
    let mut moved = 0u32;
    let mut left = vec![dir.to_path_buf()];
    while let Some(next) = left.pop() {
        fs::set_permissions(&next, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(&next)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                // A directory is moved only by who may write to it.
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o700))?;
                let mut name = dir.as_os_str().to_os_string();
                name.push(format!(".rm-{moved}"));
                moved += 1;
                fs::rename(entry.path(), &name)?;
                left.push(PathBuf::from(name));
            } else {
                fs::remove_file(entry.path())?;
            }
        }
        fs::remove_dir(&next)?;
    }
    Ok(())
}

/// What lies in the place of the scratch directory `dir` and of the names
/// [`remove_scratch`] moves its directories to, the longest names first: the
/// removal of one takes names that start with its own, which are free then.
fn leftovers(dir: &Path) -> Vec<PathBuf> {
    let name = dir.file_name().expect("a name").as_bytes();
    let moved = [name, b".rm-"].concat();
    let mut left: Vec<_> = fs::read_dir(dir.parent().expect("a parent"))
        .expect("read the parent")
        .map(|e| e.expect("an entry"))
        .filter(|e| {
            let n = e.file_name();
            n.as_bytes() == name || n.as_bytes().starts_with(&moved)
        })
        .map(|e| e.path())
        .collect();
    left.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
    left
}

/// The scratch directory is gone, and nothing of it lies next to it, after
/// a tree deeper than `PATH_MAX` bytes with a directory of mode 0.
#[test]
fn scratch_leaves_nothing_behind() {
    let s = Scratch::new("gone");
    let dir = s.0.clone();
    chain(&dir, "dd", DEPTH_MAX, "leaf");
    s.mkdir("shut/inner");
    s.chmod("shut/inner", 0);
    s.chmod("shut", 0);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).expect("chmod the top");
    drop(s);
    let left = leftovers(&dir);
    assert!(left.is_empty(), "{left:?}");
}

/// What a killed run left under the same name, halfway through a removal,
/// is removed before the name is used again.
#[test]
fn scratch_removes_what_a_killed_run_left() {
    let s = Scratch::new("killed");
    s.mkdir("a/b");
    s.mkdir("c");
    let mut moved = s.0.clone().into_os_string();
    moved.push(".rm-0");
    fs::create_dir_all(Path::new(&moved).join("x/y")).expect("a moved directory");
    for leftover in leftovers(&s.0) {
        remove_scratch(&leftover).expect("remove a leftover");
    }
    assert!(leftovers(&s.0).is_empty());
    fs::create_dir(&s.0).expect("make it again for the drop");
}

/// A removal that fails at its last step says so, not only one that fails
/// at its first.
#[test]
fn scratch_reports_a_failed_removal() {
    let s = Scratch::new("kept");
    s.write("shut/inner/f", b"x");
    s.chmod("shut", 0o500);
    let e = remove_scratch(&s.path("shut/inner")).expect_err("not removed");
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
}

/// A removal that fails is not silent.
#[test]
#[should_panic(expected = "left behind")]
fn scratch_not_removed_fails_the_test() {
    let s = Scratch::new("fails");
    fs::remove_dir(&s.0).expect("remove it first");
}

/// Makes `<dir>/<name>/<name>/…/<leaf>`, `depth` directories deep, with
/// path-based calls of short paths only: each step moves the chain built
/// so far into a new directory and renames that into its place, so a chain
/// longer than the path-based calls of std take is made without a
/// `chdir`, which would change every test thread's directory.
fn chain(dir: &Path, name: &str, depth: usize, leaf: &str) {
    chain_with(dir, name, depth, Some(leaf), None);
}

/// [`chain`], with a file `sibling` next to the directory at every level
/// but the top, which sorts after `name/`, so the walk comes back to every
/// level for it; without a `leaf`, the deepest directory is empty.
fn chain_with(dir: &Path, name: &str, depth: usize, leaf: Option<&str>, sibling: Option<&str>) {
    let built = dir.join("chain-built");
    let next = dir.join("chain-next");
    fs::create_dir(&built).expect("mkdir");
    if let Some(leaf) = leaf {
        fs::write(built.join(leaf), b"x").expect("write the leaf");
    }
    for _ in 1..depth {
        fs::create_dir(&next).expect("mkdir");
        fs::rename(&built, next.join(name)).expect("move the chain down");
        if let Some(sibling) = sibling {
            fs::write(next.join(sibling), b"s").expect("write the sibling");
        }
        fs::rename(&next, &built).expect("move it back up");
    }
    fs::rename(&built, dir.join(name)).expect("name the top");
}

fn rel(path: &str) -> RelativePath {
    RelativePath::parse(path).expect("a relative path")
}

fn caps() -> Caps {
    Caps::for_workspace(1 << 30).expect("caps")
}

fn tp(bytes: &[u8]) -> TreePath {
    TreePath::parse(bytes).expect("a tree path")
}

/// The workspace of these entries, in the order given.
fn workspace(entries: &[(&[u8], Kind, &[u8])]) -> Workspace {
    Workspace::from_sorted(
        entries.iter().map(|(p, k, d)| (tp(p), *k, d.to_vec())),
        DEFAULT_MAX_NODES,
    )
    .expect("a workspace")
}

fn decode(bytes: &[u8]) -> Workspace {
    Workspace::decode(bytes, DEFAULT_MAX_NODES).expect("the export decodes")
}

fn paths(w: &Workspace) -> Vec<Vec<u8>> {
    w.iter().map(|(p, _, _)| p.as_bytes().to_vec()).collect()
}

fn refused(r: Result<impl fmt::Debug, TreeError>) -> (Vec<u8>, Problem) {
    match r {
        Err(TreeError::Refused { path, problem }) => (path, problem),
        other => panic!("{other:?}"),
    }
}

/// Runs `f` on a thread of its own and fails if it does not return within
/// 10 s: a read that blocked on a FIFO would hang the test otherwise.
fn promptly<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("returned within 10 s, without blocking")
}

/// The rule is `TreePath`'s, byte string by byte string (ADR-042, D1): the
/// git adapter's pin test (`git_cli_rule_is_tree_path`) for this adapter.
#[test]
fn sandbox_rule_is_tree_path() {
    let cases: [&[u8]; 30] = [
        b"",
        b"/",
        b"/abs",
        b"a",
        b"a/b",
        b"a//b",
        b"a/",
        b"./a",
        b"a/./b",
        b"../a",
        b"a/..",
        b"a\0b",
        b"a\\b",
        b"..\\x",
        b" ",
        b"\t",
        b"x\xff",
        b"\xc0\xae\xc0\xae",
        b".git",
        b".git/config",
        b"sub/.git",
        b"sub/.git/HEAD",
        b".gitignore",
        b".github/workflows/ci.yml",
        b".GIT",
        b".git\\x",
        b"a.git",
        b"git",
        "\u{17E}/\u{200B}".as_bytes(),
        b"~/x",
    ];
    for bytes in cases {
        let ours = TreeRule::check(bytes);
        assert_eq!(ours, TreePath::parse(bytes), "{bytes:?}");
        if let Ok(path) = ours {
            assert_eq!(TreeRule::bytes(&path), bytes, "{bytes:?}");
            assert_eq!(
                TreeRule::is_metadata(bytes),
                path.is_repository_metadata(),
                "{bytes:?}"
            );
        } else {
            assert!(TreeRule::is_metadata(bytes), "{bytes:?} fails closed");
        }
    }
    assert!(TreeRule::is_metadata(b"sub/.git/HEAD"));
    assert!(!TreeRule::is_metadata(b".gitignore"));
}

#[test]
fn copy_out_empty_file() {
    let s = Scratch::new("empty-file");
    s.write("e", b"");
    assert_eq!(read_file(s.fd().as_fd(), &rel("e"), 10), Ok(Vec::new()));
}

#[test]
fn copy_out_reads_files_only() {
    let s = Scratch::new("copy-out");
    s.write("d/f", b"content");
    s.write("sentinel", b"inside");
    symlink("/etc/hostname", s.path("abs")).expect("symlink");
    symlink("sentinel", s.path("rel")).expect("symlink");
    symlink("d", s.path("dirlink")).expect("symlink");
    let fd = s.fd();
    let root = fd.as_fd();
    assert_eq!(read_file(root, &rel("d/f"), 7), Ok(b"content".to_vec()));
    assert_eq!(
        refused(read_file(root, &rel("d/f"), 6)),
        (b"d/f".to_vec(), Problem::TooManyBytes { max: 6 }),
        "one byte over the cap"
    );
    for missing in ["none", "d/none", "d/f/below", "d"] {
        assert_eq!(
            read_file(root, &rel(missing), 10),
            Err(TreeError::NotFound),
            "{missing}"
        );
    }
    for (link, at) in [("abs", "abs"), ("rel", "rel"), ("dirlink/f", "dirlink/f")] {
        assert_eq!(
            refused(read_file(root, &rel(link), 100)),
            (at.as_bytes().to_vec(), Problem::Symlink),
            "{link}"
        );
    }
    s.chmod("d/f", 0o000);
    assert_eq!(
        refused(read_file(root, &rel("d/f"), 100)),
        (b"d/f".to_vec(), Problem::Unreadable)
    );
}

#[test]
fn copy_out_fifo_does_not_block() {
    let s = Scratch::new("fifo");
    boneli_sys::make_fifo(&s.path("p"), 0o644).expect("mkfifo");
    let _listener = s.socket("sock");
    let fd = s.fd();
    let result = promptly(move || {
        (
            read_file(fd.as_fd(), &rel("p"), 100),
            read_file(fd.as_fd(), &rel("sock"), 100),
        )
    });
    assert_eq!(refused(result.0), (b"p".to_vec(), Problem::Special));
    assert_eq!(refused(result.1), (b"sock".to_vec(), Problem::Special));
}

#[test]
fn export_of_emptied_workspace() {
    let s = Scratch::new("emptied");
    s.write("a/b/c", b"x");
    fs::remove_dir_all(s.path("a")).expect("delete everything");
    assert_eq!(export(s.fd().as_fd(), &caps()), Ok(MAGIC.to_vec()));
}

/// Copies `w` into a new directory with `materialize`, as the copy-in will
/// (`Metadata::Carry`, ADR-042 D1), and exports it again.
fn round_trip(tag: &str, w: &Workspace) -> Vec<u8> {
    let s = Scratch::new(tag);
    materialize(w, &s.0, &[], DEFAULT_MAX_NODES, Metadata::Carry).expect("materialize");
    export(s.fd().as_fd(), &caps()).expect("export")
}

#[test]
fn empty_workspace_round_trips() {
    let w = Workspace::decode(MAGIC, DEFAULT_MAX_NODES).expect("magic only");
    assert_eq!(round_trip("magic-only", &w), MAGIC);
}

#[test]
fn hostile_names_round_trip() {
    // ADR-018: a backslash, a blank, a tab, a newline and bytes that are
    // not UTF-8 are name bytes, carried both ways.
    let w = workspace(&[
        (b"\t", Kind::File, b"tab"),
        (b"\n", Kind::File, b"newline"),
        (b" ", Kind::Executable, b"blank"),
        (b"..\\x", Kind::File, b"dots"),
        (b"a\\b", Kind::Symlink, b"..\\.."),
        (b"d/\xc0\xae\xc0\xae", Kind::File, b"overlong"),
        (b"d/\xff\xfe", Kind::File, b"latin"),
    ]);
    assert_eq!(round_trip("hostile", &w), w.encode());
}

#[test]
fn workspace_metadata_carried() {
    let w = workspace(&[
        (b".git/HEAD", Kind::File, b"ref: refs/heads/main\n"),
        (b".git/objects/ab/cdef", Kind::File, b"object"),
        (b".gitignore", Kind::File, b"target\n"),
        (b"sub/.git", Kind::File, b"gitdir: ../.git/modules/sub\n"),
    ]);
    assert_eq!(round_trip("metadata", &w), w.encode());
}

#[test]
fn export_orders_like_git() {
    let s = Scratch::new("order");
    for name in ["a-b", "a.txt", "a/b", "a0"] {
        s.write(name, name.as_bytes());
    }
    let got = decode(&export(s.fd().as_fd(), &caps()).expect("export"));
    assert_eq!(
        paths(&got),
        [&b"a-b"[..], b"a.txt", b"a/b", b"a0"].map(<[u8]>::to_vec)
    );
}

/// The order the walk sorted by before ADR-057 D4's fix, kept as the
/// reference [`Child::tree_order`] must equal: the bytes of `name/` for a
/// directory and of `name` otherwise, compared one at a time.
fn reference_order(a: &Child, b: &Child) -> std::cmp::Ordering {
    fn key(c: &Child) -> impl Iterator<Item = &u8> {
        let slash: &[u8] = if c.node == Node::Directory { b"/" } else { b"" };
        c.name.iter().chain(slash)
    }
    key(a).cmp(key(b))
}

/// Every kind a name can be classified as; the key tells only a directory
/// apart from the rest.
const NODES: [Node; 8] = [
    Node::Directory,
    Node::File { exec: false },
    Node::File { exec: true },
    Node::Symlink,
    Node::Special(SkippedKind::Fifo),
    Node::Special(SkippedKind::Socket),
    Node::Special(SkippedKind::Device),
    Node::MountPoint,
];

fn child(name: &[u8], node: Node) -> Child {
    Child {
        name: name.to_vec(),
        node,
        dev: 0,
        ino: 0,
    }
}

/// Names that meet at every byte value, in groups by a shared prefix of
/// 0, 1, 8, 247 and 254 bytes (254 + 1 is the 255-byte limit of a name):
/// the prefix alone, so one name is a prefix of the group's others, then
/// each of the 256 byte values after it, and some of those with a tail
/// byte, where `/` (0x2F) meets a directory's suffix and 0x00 and 0xFF
/// sit at the ends.
fn meeting_groups() -> Vec<Vec<Vec<u8>>> {
    let mut groups = Vec::new();
    for len in [0, 1, 8, 247, 254] {
        let prefix = vec![b'q'; len];
        let mut names = vec![prefix.clone()];
        for byte in 0..=u8::MAX {
            let mut name = prefix.clone();
            name.push(byte);
            names.push(name.clone());
            if name.len() < 255 && [0x00, b'.', b'/', b'0', b'q', 0xFF].contains(&byte) {
                name.push(b'z');
                names.push(name);
            }
        }
        groups.push(names);
    }
    groups.push(vec![
        vec![0xFF; 255],
        vec![0x00; 255],
        [vec![b'q'; 254], b"/".to_vec()].concat(),
        vec![b'q'; 255],
    ]);
    groups
}

#[test]
fn tree_order_equals_the_reference_on_every_pair() {
    let groups = meeting_groups();
    let all: Vec<&Vec<u8>> = groups.iter().flatten().collect();
    assert!(all.iter().all(|n| n.len() <= 255));
    let mut pairs = 0u64;
    let mut check = |a: &[u8], b: &[u8]| {
        for (na, nb) in [
            (Node::Directory, Node::Directory),
            (Node::Directory, Node::File { exec: true }),
            (Node::File { exec: false }, Node::Directory),
            (Node::Symlink, Node::Special(SkippedKind::Fifo)),
            (Node::MountPoint, Node::Special(SkippedKind::Device)),
        ] {
            let (ca, cb) = (child(a, na), child(b, nb));
            assert_eq!(
                ca.tree_order(&cb),
                reference_order(&ca, &cb),
                "{a:?} as {na:?} against {b:?} as {nb:?}"
            );
            pairs += 1;
        }
    };
    // Every pair inside a group, where the names meet after the prefix.
    for group in &groups {
        for a in group {
            for b in group {
                check(a, b);
            }
        }
    }
    // Every name against every group's first two names and the long
    // names, both ways: the groups meet inside each other's prefixes.
    for anchor in groups
        .iter()
        .flat_map(|g| g.iter().take(2))
        .chain(&groups[5])
    {
        for name in &all {
            check(anchor, name);
            check(name, anchor);
        }
    }
    // Every kind against every kind on names that are prefixes of each
    // other and on equal names, where the suffix decides.
    for (a, b) in [
        (&b"q"[..], &b"q"[..]),
        (b"q", b"q/"),
        (b"q", b"q."),
        (b"q", b"q0"),
        (b"q", b"q\0"),
        (b"q", b"q\xFF"),
        (b"", b""),
        (b"", b"/"),
    ] {
        for na in NODES {
            for nb in NODES {
                for (ca, cb) in [(child(a, na), child(b, nb)), (child(b, nb), child(a, na))] {
                    assert_eq!(ca.tree_order(&cb), reference_order(&ca, &cb));
                    pairs += 1;
                }
            }
        }
    }
    assert!(pairs > 1_000_000, "{pairs} pairs");
}

/// A pseudo-random listing of `count` names: a 248-byte shared prefix,
/// then 0 to 7 bytes from an alphabet of the bytes around `/` and the
/// ends, so many names are prefixes of others; random kinds.
fn hostile_listing(count: usize) -> Vec<Child> {
    let alphabet = [0x00, b'.', b'/', b'0', b'q', b'z', 0xFF];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    (0..count)
        .map(|_| {
            let mut name = vec![b'q'; 248];
            let tail = next() % 8;
            for _ in 0..tail {
                name.push(alphabet[(next() % alphabet.len() as u64) as usize]);
            }
            child(&name, NODES[(next() % NODES.len() as u64) as usize])
        })
        .collect()
}

#[test]
fn sort_tree_equals_the_reference_sort() {
    let mut ours = hostile_listing(20_000);
    let mut theirs = hostile_listing(20_000);
    sort_tree(&mut ours);
    theirs.sort_by(reference_order);
    let view = |c: &[Child]| {
        c.iter()
            .map(|c| (c.name.clone(), c.node))
            .collect::<Vec<_>>()
    };
    assert_eq!(view(&ours), view(&theirs));
    assert!(ours.windows(2).any(|w| w[1].name.starts_with(&w[0].name)));
}

/// ADR-057 D4: a comparison is one slice comparison of the common length
/// and at most three bytes one at a time, whatever the names share, so
/// the sort of a listing of names with a 248-byte common prefix does not
/// step through the prefix. Counted, not timed.
#[test]
fn tree_order_cost_is_bounded() {
    let mut listing = hostile_listing(20_000);
    let _ = take_sort_work();
    sort_tree(&mut listing);
    let (comparisons, bytes) = take_sort_work();
    assert!(comparisons > 20_000, "{comparisons} comparisons");
    assert!(bytes > 0, "no comparison reached a name's end");
    assert!(
        bytes <= 3 * comparisons,
        "{bytes} bytes one at a time in {comparisons} comparisons"
    );
    for (a, b) in [
        (vec![b'q'; 255], vec![b'q'; 255]),
        (vec![b'q'; 254], vec![b'q'; 255]),
        ([vec![b'q'; 254], vec![0]].concat(), vec![b'q'; 255]),
    ] {
        for (na, nb) in [
            (Node::Directory, Node::Symlink),
            (Node::Directory, Node::Directory),
        ] {
            let _ = child(&a, na).tree_order(&child(&b, nb));
            let (c, n) = take_sort_work();
            assert_eq!(c, 1);
            assert!(n <= 3, "{n} bytes one at a time for {a:?} against {b:?}");
        }
    }
}

#[test]
fn export_reads_hardlinks_as_content() {
    let s = Scratch::new("hardlink");
    s.write("f", b"shared");
    fs::hard_link(s.path("f"), s.path("g")).expect("hard link");
    let got = decode(&export(s.fd().as_fd(), &caps()).expect("export"));
    assert_eq!(
        got,
        workspace(&[(b"f", Kind::File, b"shared"), (b"g", Kind::File, b"shared")])
    );
}

#[test]
fn export_keeps_symlinks_raw() {
    let s = Scratch::new("links");
    s.write("d/f", b"x");
    s.write("sentinel", b"inside");
    symlink("/etc/passwd", s.path("abs")).expect("symlink");
    symlink("../../outside", s.path("d/up")).expect("symlink");
    symlink("dangling", s.path("dangle")).expect("symlink");
    symlink("d", s.path("dirlink")).expect("symlink");
    symlink("sentinel", s.path("rel")).expect("symlink");
    let got = decode(&export(s.fd().as_fd(), &caps()).expect("export"));
    assert_eq!(
        got,
        workspace(&[
            (b"abs", Kind::Symlink, b"/etc/passwd"),
            (b"d/f", Kind::File, b"x"),
            (b"d/up", Kind::Symlink, b"../../outside"),
            (b"dangle", Kind::Symlink, b"dangling"),
            (b"dirlink", Kind::Symlink, b"d"),
            (b"rel", Kind::Symlink, b"sentinel"),
            (b"sentinel", Kind::File, b"inside"),
        ]),
        "every link raw, none followed, the linked directory not walked"
    );
}

#[test]
fn export_skips_specials() {
    let s = Scratch::new("specials");
    s.write("kept", b"x");
    boneli_sys::make_fifo(&s.path("fifo"), 0o644).expect("mkfifo");
    s.mkdir("d");
    boneli_sys::make_fifo(&s.path("d/fifo"), 0o644).expect("mkfifo");
    let _listener = s.socket("sock");
    // An unprivileged process may create the 0:0 whiteout (Linux 5.8).
    boneli_sys::make_whiteout(&s.path("whiteout")).expect("mknod 0:0");
    s.mkdir("empty/deeper/still");
    let fd = s.fd();
    let exported = promptly(move || export(fd.as_fd(), &caps()));
    assert_eq!(
        decode(&exported.expect("export")),
        workspace(&[(b"kept", Kind::File, b"x")]),
        "FIFOs, a socket, a whiteout and empty directories are skipped"
    );
}

/// The listing of `export_with_skipped` as (path, kind) pairs.
fn listed(nodes: &[SkippedNode]) -> Vec<(Vec<u8>, SkippedKind)> {
    nodes
        .iter()
        .map(|n| (n.path.as_bytes().to_vec(), n.kind))
        .collect()
}

/// `export_with_skipped` on the scratch, on a thread of its own: a walk
/// that opened a FIFO for reading would block.
fn with_skipped(s: &Scratch, caps: Caps) -> Result<(Vec<u8>, Vec<SkippedNode>), TreeError> {
    let fd = s.fd();
    promptly(move || export_with_skipped(fd.as_fd(), &caps))
}

/// ADR-089 D1: every FIFO, socket and device (the whiteout) is listed at
/// its full path with its kind, and of a chain of empty directories only
/// the innermost, the one that holds no name; the file is exported.
#[test]
fn export_with_skipped_lists_every_kind() {
    let s = Scratch::new("listing");
    s.write("kept", b"x");
    boneli_sys::make_fifo(&s.path("fifo"), 0o644).expect("mkfifo");
    s.mkdir("d");
    boneli_sys::make_fifo(&s.path("d/fifo"), 0o644).expect("mkfifo");
    let _listener = s.socket("sock");
    boneli_sys::make_whiteout(&s.path("whiteout")).expect("mknod 0:0");
    s.mkdir("empty/deeper/still");
    let (encoded, skipped) = with_skipped(&s, caps()).expect("export_with_skipped");
    assert_eq!(decode(&encoded), workspace(&[(b"kept", Kind::File, b"x")]));
    assert_eq!(
        listed(&skipped),
        [
            (b"d/fifo".to_vec(), SkippedKind::Fifo),
            (b"empty/deeper/still".to_vec(), SkippedKind::EmptyDirectory),
            (b"fifo".to_vec(), SkippedKind::Fifo),
            (b"sock".to_vec(), SkippedKind::Socket),
            (b"whiteout".to_vec(), SkippedKind::Device),
        ]
    );
}

/// ADR-089 D2: the workspace bytes are exactly the plain export's, on a
/// tree with specials and on hostile names.
#[test]
fn export_with_skipped_workspace_is_the_export() {
    let s = Scratch::new("listing-same");
    s.write("kept", b"x");
    s.write("d/e/f", b"deep");
    boneli_sys::make_fifo(&s.path("fifo"), 0o644).expect("mkfifo");
    boneli_sys::make_fifo(&s.path("d/fifo"), 0o644).expect("mkfifo");
    let _listener = s.socket("sock");
    boneli_sys::make_whiteout(&s.path("whiteout")).expect("mknod 0:0");
    s.mkdir("empty/deeper/still");
    let plain = export(s.fd().as_fd(), &caps()).expect("export");
    let (encoded, _) = with_skipped(&s, caps()).expect("export_with_skipped");
    assert_eq!(encoded, plain, "specials");
    let hostile = workspace(&[
        (b"\t", Kind::File, b"tab"),
        (b"\n", Kind::File, b"newline"),
        (b" ", Kind::Executable, b"blank"),
        (b"..\\x", Kind::File, b"dots"),
        (b"a\\b", Kind::Symlink, b"..\\.."),
        (b"d/\xc0\xae\xc0\xae", Kind::File, b"overlong"),
        (b"d/\xff\xfe", Kind::File, b"latin"),
    ]);
    let s = Scratch::new("listing-hostile");
    materialize(&hostile, &s.0, &[], DEFAULT_MAX_NODES, Metadata::Carry).expect("materialize");
    let (encoded, skipped) = with_skipped(&s, caps()).expect("export_with_skipped");
    assert_eq!(encoded, hostile.encode(), "hostile names");
    assert_eq!(skipped, [], "nothing skipped");
}

/// ADR-089 D1: the listing is in git tree order, where an empty directory
/// sorts as `name/`, so not in the plain byte order of its paths.
#[test]
fn listing_is_in_tree_order() {
    let s = Scratch::new("listing-order");
    s.mkdir("e");
    boneli_sys::make_fifo(&s.path("e.p"), 0o644).expect("mkfifo");
    let (_, skipped) = with_skipped(&s, caps()).expect("export_with_skipped");
    assert_eq!(
        listed(&skipped),
        [
            (b"e.p".to_vec(), SkippedKind::Fifo),
            (b"e".to_vec(), SkippedKind::EmptyDirectory),
        ]
    );
    let s = Scratch::new("listing-order");
    s.write("a/x", b"x");
    s.mkdir("a/y");
    boneli_sys::make_fifo(&s.path("a.b"), 0o644).expect("mkfifo");
    let (_, skipped) = with_skipped(&s, caps()).expect("export_with_skipped");
    assert_eq!(
        listed(&skipped),
        [
            (b"a.b".to_vec(), SkippedKind::Fifo),
            (b"a/y".to_vec(), SkippedKind::EmptyDirectory),
        ]
    );
    for pair in skipped.windows(2) {
        assert_eq!(pair[0].tree_cmp(&pair[1]), std::cmp::Ordering::Less);
    }
}

/// ADR-089 D1: a directory that holds a name is not listed, whatever the
/// name is: one of only a FIFO lists the FIFO, one of only an empty
/// directory lists the inner one.
#[test]
fn filled_directory_is_not_listed() {
    let s = Scratch::new("listing-filled");
    s.mkdir("only-fifo");
    boneli_sys::make_fifo(&s.path("only-fifo/p"), 0o644).expect("mkfifo");
    s.mkdir("only-dir/inner");
    let (encoded, skipped) = with_skipped(&s, caps()).expect("export_with_skipped");
    assert_eq!(encoded, MAGIC);
    assert_eq!(
        listed(&skipped),
        [
            (b"only-dir/inner".to_vec(), SkippedKind::EmptyDirectory),
            (b"only-fifo/p".to_vec(), SkippedKind::Fifo),
        ]
    );
}

/// ADR-089 D2: a listed node costs `ENTRY_BYTES` and its path of the byte
/// cap, an empty file's entry. File `a` of 1 byte and FIFO `p`: 19 + 19 =
/// 38 bytes of export and 18 more with the listing; 56 passes, 55 is
/// refused at `p`, and the plain export still passes at 38.
#[test]
fn listing_byte_cap_inclusive() {
    let s = Scratch::new("listing-bytes");
    s.write("a", b"1");
    boneli_sys::make_fifo(&s.path("p"), 0o644).expect("mkfifo");
    assert_eq!(MAGIC.len(), 19);
    let (encoded, skipped) = with_skipped(&s, small(100, 100, 56)).expect("56 bytes");
    assert_eq!(encoded.len(), 38);
    assert_eq!(listed(&skipped), [(b"p".to_vec(), SkippedKind::Fifo)]);
    assert_eq!(
        refused(with_skipped(&s, small(100, 100, 55))),
        (b"p".to_vec(), Problem::TooManyBytes { max: 55 })
    );
    assert_eq!(
        export(s.fd().as_fd(), &small(100, 100, 38)).map(|e| e.len()),
        Ok(38),
        "the plain export charges no listing"
    );
}

/// ADR-089 D1 and D2: the deepest empty directory, at the path cap's
/// 4,095 bytes, is listed and charged 17 + 4,095 = 4,112 bytes, so one
/// byte less fails the walk; the walk holds its bounded descriptors, so it
/// runs under a soft `RLIMIT_NOFILE` of 64 as
/// `walk_enters_the_deepest_empty_directory` does.
#[test]
fn deepest_empty_directory_is_listed() {
    if std::env::var_os(UNDER_LIMIT).is_none() {
        rerun("tree::tests::deepest_empty_directory_is_listed", Some(64));
        return;
    }
    let s = Scratch::new("listing-deepest");
    chain_with(&s.0, "d", DEPTH_MAX, None, Some("e"));
    let plain = export(s.fd().as_fd(), &caps()).expect("export");
    let exact = plain.len() as u64 + ENTRY_BYTES + PATH_MAX as u64;
    assert_eq!(exact - plain.len() as u64, 4112);
    let (encoded, skipped) =
        export_with_skipped(s.fd().as_fd(), &small(DEFAULT_MAX_NODES, 1 << 20, exact))
            .expect("export_with_skipped at the exact bytes");
    assert_eq!(encoded, plain);
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].path.as_bytes().len(), PATH_MAX);
    assert_eq!(skipped[0].kind, SkippedKind::EmptyDirectory);
    let (at, problem) = refused(export_with_skipped(
        s.fd().as_fd(),
        &small(DEFAULT_MAX_NODES, 1 << 20, exact - 1),
    ));
    // In tree order the deepest directory comes first (`d/d/` sorts below
    // `d/e`) and the top sibling last, so the byte short is found there.
    assert_eq!(at, b"d/e");
    assert_eq!(problem, Problem::TooManyBytes { max: exact - 1 });
}

/// ADR-089 D1: hard links of one FIFO are one inode and as many names, and
/// each name is an entry, charged on its own.
#[test]
fn listing_counts_hardlinks_by_name() {
    let s = Scratch::new("listing-links");
    boneli_sys::make_fifo(&s.path("p"), 0o644).expect("mkfifo");
    fs::hard_link(s.path("p"), s.path("q")).expect("hard link");
    let (encoded, skipped) = with_skipped(&s, caps()).expect("export_with_skipped");
    assert_eq!(
        listed(&skipped),
        [
            (b"p".to_vec(), SkippedKind::Fifo),
            (b"q".to_vec(), SkippedKind::Fifo),
        ]
    );
    let both = encoded.len() as u64 + 2 * (ENTRY_BYTES + 1);
    assert!(with_skipped(&s, small(100, 100, both)).is_ok());
    assert_eq!(
        refused(with_skipped(&s, small(100, 100, both - 1))),
        (b"q".to_vec(), Problem::TooManyBytes { max: both - 1 })
    );
}

/// ADR-089 D2: a seal neither lists nor charges skipped nodes. The same
/// files sealed with FIFOs, a socket, a whiteout and empty directories
/// beside them make the same layer for the same disk charge, and fit the
/// byte cap of the files alone.
#[test]
fn seal_ignores_skipped_nodes() {
    let fill = |s: &Scratch| {
        s.write("node_modules/a/index.js", b"module.exports = 1;\n");
        s.write("node_modules/b.js", b"b");
    };
    let plain = Scratch::new("seal-plain");
    fill(&plain);
    let busy = Scratch::new("seal-busy");
    fill(&busy);
    boneli_sys::make_fifo(&busy.path("node_modules/p"), 0o644).expect("mkfifo");
    boneli_sys::make_fifo(&busy.path("node_modules/a/q"), 0o644).expect("mkfifo");
    let _listener = busy.socket("node_modules/sock");
    boneli_sys::make_whiteout(&busy.path("node_modules/w")).expect("mknod 0:0");
    busy.mkdir("node_modules/empty/deeper");
    // The files' entries alone: (17 + 23 + 20) + (17 + 17 + 1).
    let bytes = 60 + 35;
    let seal = |s: &Scratch, tag: &str| {
        let target = layer(tag);
        let charge = copy_tree(
            s.fd().as_fd(),
            &[rel("node_modules")],
            &target.0,
            &small(100, 100, bytes),
        )
        .expect("seal");
        let sealed = export(target.fd().as_fd(), &caps()).expect("export the layer");
        (charge, sealed)
    };
    assert_eq!(seal(&busy, "layer-busy"), seal(&plain, "layer-plain"));
}

#[test]
fn export_maps_modes_to_git() {
    let s = Scratch::new("modes");
    let modes = [
        ("plain", 0o644, Kind::File),
        ("exec", 0o755, Kind::Executable),
        ("owner-only", 0o700, Kind::Executable),
        ("others-only", 0o611, Kind::File),
        ("read-exec", 0o500, Kind::Executable),
        ("setuid", 0o4755, Kind::Executable),
        ("setgid", 0o2644, Kind::File),
        ("sticky", 0o1755, Kind::Executable),
    ];
    for (name, mode, _) in modes {
        s.write(name, name.as_bytes());
        s.chmod(name, mode);
    }
    let got = decode(&export(s.fd().as_fd(), &caps()).expect("export"));
    for (name, mode, kind) in modes {
        assert_eq!(
            got.get(&tp(name.as_bytes())),
            Some((kind, name.as_bytes())),
            "{name} {mode:o}"
        );
    }
}

#[test]
fn export_unreadable_fails_closed() {
    for (what, mode, at) in [
        ("file 000", 0o000, &b"d/f"[..]),
        ("directory 000", 0o000, b"d"),
        ("directory without read", 0o300, b"d"),
        ("directory without search", 0o400, b"d/f"),
    ] {
        let s = Scratch::new("unreadable");
        s.write("d/f", b"x");
        let target = if what.starts_with("file") { "d/f" } else { "d" };
        s.chmod(target, mode);
        assert_eq!(
            refused(export(s.fd().as_fd(), &caps())),
            (at.to_vec(), Problem::Unreadable),
            "{what}: the path is named"
        );
    }
}

/// Review run 3 of #311, finding 1 (ADR-087): a tree the workload's own
/// commands left that the export cannot carry (a directory of mode 000, a
/// path over 4,096 bytes, more nodes than the cap) fails the export as
/// the workload's, as the same tree fails a seal, never as the host's.
#[test]
fn unexportable_trees_are_the_workloads() {
    let unreadable = Scratch::new("origin-000");
    unreadable.write("d/f", b"x");
    unreadable.chmod("d", 0o000);
    let long = Scratch::new("origin-path");
    chain(&long.0, &"d".repeat(250), 16, &"f".repeat(80));
    let many = Scratch::new("origin-nodes");
    many.write("d/f1", b"1");
    many.write("d/f2", b"2");
    many.write("g", b"3");
    for (what, s, caps, problem) in [
        ("directory 000", &unreadable, caps(), Problem::Unreadable),
        (
            "path over 4,096 bytes",
            &long,
            caps(),
            Problem::PathTooLong { max: PATH_MAX },
        ),
        (
            "more nodes than the cap",
            &many,
            small(3, 100, 1 << 20),
            Problem::TooManyNodes { max: 3 },
        ),
    ] {
        let error = export(s.fd().as_fd(), &caps).expect_err(what);
        assert!(
            matches!(&error, TreeError::Refused { problem: p, .. } if *p == problem),
            "{what}: {error:?}"
        );
        let failed = error.clone().into_sandbox();
        assert_eq!(failed.origin(), FaultOrigin::Workload, "{what}");
        assert!(
            matches!(&failed, SandboxError::Failed { .. }),
            "{what}: {failed:?}"
        );
    }
}

fn small(nodes: usize, names: usize, bytes: u64) -> Caps {
    Caps {
        nodes,
        names,
        bytes,
    }
}

#[test]
fn export_node_cap_inclusive() {
    // `d/f1`, `d/f2`, `g`: four nodes, the directory included.
    let s = Scratch::new("nodes");
    s.write("d/f1", b"1");
    s.write("d/f2", b"2");
    s.write("g", b"3");
    let fd = s.fd();
    assert!(
        export(fd.as_fd(), &small(4, 100, 1 << 20)).is_ok(),
        "exactly 4"
    );
    assert_eq!(
        refused(export(fd.as_fd(), &small(3, 100, 1 << 20))),
        (b"g".to_vec(), Problem::TooManyNodes { max: 3 })
    );
    // Empty directories and skipped names are no nodes.
    s.mkdir("empty/deeper");
    boneli_sys::make_fifo(&s.path("p"), 0o644).expect("mkfifo");
    assert!(
        export(fd.as_fd(), &small(4, 100, 1 << 20)).is_ok(),
        "still 4"
    );
}

/// The real cap, 200,000 nodes (ADR-010, D2): one directory and 199,999
/// empty files pass, one file more fails.
#[test]
fn export_default_node_cap_inclusive() {
    let s = Scratch::new("cap");
    s.mkdir("d");
    // Mostly hard links of a few empty files: one call each, and each is
    // a file of its own to the walk. A new file every 60,000 names, under
    // the link limits of btrfs (65,535) and ext4 (65,000).
    for i in 0..(DEFAULT_MAX_NODES - 1) {
        let at = s.path(&format!("d/{i}"));
        if i % 60_000 == 0 {
            File::create(&at).expect("create");
        } else {
            fs::hard_link(s.path(&format!("d/{}", i - i % 60_000)), at).expect("link");
        }
    }
    let fd = s.fd();
    let encoded = export(fd.as_fd(), &caps()).expect("exactly the node cap");
    assert_eq!(decode(&encoded).nodes(), DEFAULT_MAX_NODES);
    File::create(s.path("one-more")).expect("create");
    assert_eq!(
        refused(export(fd.as_fd(), &caps())),
        (
            b"one-more".to_vec(),
            Problem::TooManyNodes {
                max: DEFAULT_MAX_NODES
            }
        )
    );
}

#[test]
fn export_byte_cap_inclusive() {
    let s = Scratch::new("bytes");
    s.write("d/file", b"0123456789");
    symlink("target", s.path("link")).expect("symlink");
    let fd = s.fd();
    let whole = export(fd.as_fd(), &caps()).expect("export");
    // MAGIC + (17 + 6 + 10) + (17 + 4 + 6).
    assert_eq!(whole.len(), MAGIC.len() + 33 + 27);
    let exact = whole.len() as u64;
    assert_eq!(export(fd.as_fd(), &small(100, 100, exact)), Ok(whole));
    assert_eq!(
        refused(export(fd.as_fd(), &small(100, 100, exact - 1))),
        (b"link".to_vec(), Problem::TooManyBytes { max: exact - 1 }),
        "one byte short, in the last link's target"
    );
    // Short in the file's data, and short before it.
    let file_end = (MAGIC.len() + 33) as u64;
    assert_eq!(
        refused(export(fd.as_fd(), &small(100, 100, file_end - 1))),
        (
            b"d/file".to_vec(),
            Problem::TooManyBytes { max: file_end - 1 }
        )
    );
    assert_eq!(
        refused(export(fd.as_fd(), &small(100, 100, MAGIC.len() as u64 + 3))),
        (
            b"d/file".to_vec(),
            Problem::TooManyBytes {
                max: MAGIC.len() as u64 + 3
            }
        )
    );
}

#[test]
fn export_caps_of_a_pod() {
    assert_eq!(METADATA_BUDGET, 51_800_000);
    assert_eq!(
        Caps::for_workspace(536_870_912),
        Some(Caps {
            nodes: 200_000,
            names: 400_000,
            bytes: 536_870_912 + 51_800_000,
        })
    );
    assert_eq!(
        Caps::for_workspace(u64::MAX - 51_800_000).map(|c| c.bytes),
        Some(u64::MAX)
    );
    assert_eq!(Caps::for_workspace(u64::MAX - 51_799_999), None);
}

/// ADR-057: the seal's caps, 1,000,000 nodes, 2,000,000 names and
/// `workspace_bytes` + 1,000,000 × 259 bytes; the sum at 2^64 - 1 fits and
/// one byte more is refused. The export's stay the format's.
#[test]
fn seal_caps_of_a_pod() {
    assert_eq!(MAX_SEAL_NODES, 1_000_000);
    assert_eq!(ENTRY_BYTES + LONGEST_PATH, 259);
    assert_eq!(SEAL_METADATA_BUDGET, 259_000_000);
    assert_eq!(
        Caps::for_seal(536_870_912),
        Some(Caps {
            nodes: 1_000_000,
            names: 2_000_000,
            bytes: 536_870_912 + 259_000_000,
        })
    );
    assert_eq!(
        Caps::for_seal(u64::MAX - 259_000_000).map(|c| c.bytes),
        Some(u64::MAX)
    );
    assert_eq!(Caps::for_seal(u64::MAX - 258_999_999), None);
    assert_eq!(
        Caps::for_workspace(536_870_912).map(|c| (c.nodes, c.names, c.bytes)),
        Some((
            DEFAULT_MAX_NODES,
            2 * DEFAULT_MAX_NODES,
            536_870_912 + 51_800_000
        )),
        "the export's caps are unchanged"
    );
}

#[test]
fn export_name_cap_inclusive() {
    // Five names: `d`, `d/f`, an empty directory, a FIFO and `g`.
    let s = Scratch::new("names");
    s.write("d/f", b"1");
    s.write("g", b"2");
    s.mkdir("empty");
    boneli_sys::make_fifo(&s.path("p"), 0o644).expect("mkfifo");
    let fd = s.fd();
    assert!(
        export(fd.as_fd(), &small(100, 5, 1 << 20)).is_ok(),
        "exactly 5"
    );
    assert_eq!(
        refused(export(fd.as_fd(), &small(100, 4, 1 << 20))).1,
        Problem::TooManyNames { max: 4 }
    );
}

#[test]
fn export_path_cap_inclusive() {
    // 16 directories of 250 bytes and a file: 16 × 251 + 79 = 4,095 bytes,
    // then one byte more.
    let dir = "d".repeat(250);
    let s = Scratch::new("path");
    chain(&s.0, &dir, 16, &"f".repeat(79));
    let got = decode(&export(s.fd().as_fd(), &caps()).expect("4,095 bytes"));
    assert_eq!(paths(&got)[0].len(), PATH_MAX);
    let s = Scratch::new("path");
    chain(&s.0, &dir, 16, &"f".repeat(80));
    let (at, problem) = refused(export(s.fd().as_fd(), &caps()));
    assert_eq!(
        (at.len(), problem),
        (4096, Problem::PathTooLong { max: PATH_MAX })
    );
}

/// ADR-042 D5, as #128: the work of a walk down a chain of 1,900
/// directories (`d/d/…/f`, 3,801 bytes) is linear in the chain, counted,
/// not timed: twice the chain is about twice the work.
#[test]
fn export_deep_chain_is_linear() {
    let chain = |depth: usize| {
        let s = Scratch::new("chain");
        chain(&s.0, "d", depth, "f");
        let (encoded, measure) = export_measured(s.fd().as_fd(), &caps()).expect("export");
        assert_eq!(paths(&decode(&encoded))[0].len(), 2 * depth + 1);
        measure.work
    };
    let half = chain(950);
    let full = chain(1900);
    // Linear: 2.0 (measured 2.0). Quadratic in the depth: 4.
    assert!(
        full * 10 <= half * 22,
        "work {full} for 1,900 directories, {half} for 950"
    );
    // A few operations per directory and byte, not per directory squared.
    assert!(full <= 20 * 3_801, "work {full}");
}

/// The inode check behind `Changed`: another file, or the same one of
/// another kind, is refused.
#[test]
fn inode_check_refuses_another_file() {
    let s = Scratch::new("inode");
    s.write("a", b"1");
    s.write("b", b"2");
    let open = |p: &str| -> OwnedFd { File::open(s.path(p)).expect("open").into() };
    let a = stat(&open("a"), b"a").expect("stat");
    assert_eq!(same(&open("a"), &a, b"a"), Ok(()));
    assert_eq!(
        refused(same(&open("b"), &a, b"a")),
        (b"a".to_vec(), Problem::Changed)
    );
}

/// The walk's own inode check: a name that is now another inode than the
/// listing saw is refused.
#[test]
fn reopen_refuses_another_inode() {
    let s = Scratch::new("reopen");
    s.write("a", b"1");
    let fd = s.fd();
    let meta = fs::metadata(s.path("a")).expect("stat");
    let caps = caps();
    let mut walk = Walk::new(&caps, 0);
    assert!(
        walk.reopen(&fd, b"a", b"a", Open::Read, meta.dev(), meta.ino())
            .is_ok()
    );
    assert_eq!(
        refused(walk.reopen(&fd, b"a", b"a", Open::Read, meta.dev(), meta.ino() + 1)),
        (b"a".to_vec(), Problem::Changed)
    );
    assert_eq!(
        refused(walk.reopen(&fd, b"a", b"a", Open::Read, meta.dev() + 1, meta.ino())),
        (b"a".to_vec(), Problem::Changed)
    );
}

/// The variable that tells a re-run of this binary which soft
/// `RLIMIT_NOFILE` it was started under.
const UNDER_LIMIT: &str = "BONELI_SANDBOX_LINUX_TEST_NOFILE";

/// Runs the test `name` of this binary again in a child process: under
/// `sh -c 'ulimit -Sn <limit>'` when `limit` is given, alone, so that
/// what it measures of the process (descriptors, peak memory) is its own.
fn rerun(name: &str, limit: Option<u32>) {
    let exe = std::env::current_exe().expect("current_exe");
    let limit_cmd = limit.map_or(String::new(), |l| format!("ulimit -Sn {l} && "));
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "{limit_cmd}exec \"$0\" --exact \"$1\" --nocapture --test-threads=1"
        ))
        .arg(exe)
        .arg(name)
        .env(
            UNDER_LIMIT,
            limit.map_or(String::from("none"), |l| l.to_string()),
        )
        .status()
        .expect("run sh");
    assert!(status.success(), "{name} under {limit:?}: {status}");
}

/// Review run 1 of part 4: the walk holds a bounded number of directory
/// descriptors, whatever the depth. A tree at the path cap's depth, 2,047
/// directories with a file next to each, so the walk returns to every
/// level, exports (and one of 1,500 levels seals) under a soft
/// `RLIMIT_NOFILE` of 1,024 and of
/// 64, holding at most `HELD_MAX` (34) directory descriptors; a walk that
/// kept one per level failed at about 1,018 levels under 1,024.
#[test]
fn walk_descriptors_stay_bounded() {
    let Some(limit) = std::env::var_os(UNDER_LIMIT) else {
        for limit in [1024, 64] {
            rerun("tree::tests::walk_descriptors_stay_bounded", Some(limit));
        }
        return;
    };
    assert_ne!(limit, "none");
    let s = Scratch::new("held");
    chain_with(&s.0, "d", DEPTH_MAX - 1, Some("f"), Some("e"));
    let (encoded, measure) = export_measured(s.fd().as_fd(), &caps()).expect("export");
    let got = decode(&encoded);
    assert_eq!(got.len(), DEPTH_MAX - 1, "2,046 siblings and the leaf");
    assert_eq!(
        paths(&got).iter().map(Vec::len).max(),
        Some(PATH_MAX),
        "the leaf at the path cap"
    );
    assert_eq!(HELD_MAX, 34);
    assert!(
        measure.held <= HELD_MAX,
        "held {} directories",
        measure.held
    );
    assert!(
        measure.held >= HELD_MAX - 1,
        "the checkpoints are held: {}",
        measure.held
    );
    // The seal walks the same way. Its writes are path-based below the
    // layer directory (ADR-042, D6), so its tree is 1,500 levels deep, which
    // the layer's own path plus 3,001 bytes leaves under PATH_MAX; still
    // past the depth where a walk with a descriptor per level failed.
    let s = Scratch::new("held-seal");
    chain_with(&s.0, "d", 1500, Some("f"), Some("e"));
    let target = layer("layer-held");
    copy_tree(s.fd().as_fd(), &[rel("d")], &target.0, &caps()).expect("seal");
    let sealed = decode(&export(target.fd().as_fd(), &caps()).expect("export the layer"));
    assert_eq!(
        sealed,
        decode(&export(s.fd().as_fd(), &caps()).expect("export"))
    );
}

/// Review run 2 of part 4: the deepest directory the path cap admits, 2,048
/// one-byte levels and itself empty, has a path of 4,095 bytes. It is a
/// name git skips, not a reason to refuse the tree, and entering it is
/// where the walk holds exactly `HELD_MAX` directories. A name in it makes
/// 4,097 bytes and is refused.
#[test]
fn walk_enters_the_deepest_empty_directory() {
    if std::env::var_os(UNDER_LIMIT).is_none() {
        rerun(
            "tree::tests::walk_enters_the_deepest_empty_directory",
            Some(64),
        );
        return;
    }
    assert_eq!(2 * DEPTH_MAX - 1, PATH_MAX, "the deepest directory's path");
    let s = Scratch::new("deepest");
    chain_with(&s.0, "d", DEPTH_MAX, None, Some("e"));
    let (encoded, measure) = export_measured(s.fd().as_fd(), &caps()).expect("export");
    let got = decode(&encoded);
    assert_eq!(got.len(), DEPTH_MAX - 1, "the siblings");
    assert_eq!(measure.held, HELD_MAX);
    let s = Scratch::new("deepest-name");
    chain_with(&s.0, "d", DEPTH_MAX, Some("f"), None);
    let (at, problem) = refused(export(s.fd().as_fd(), &caps()));
    assert_eq!(at.len(), PATH_MAX + 2);
    assert_eq!(problem, Problem::PathTooLong { max: PATH_MAX });
}

/// A level opened again from its checkpoint must be the inode the walk
/// entered.
#[test]
fn restore_refuses_another_inode() {
    let s = Scratch::new("restore");
    s.write("a/b/f", b"1");
    let caps = caps();
    let level = |dir: Option<OwnedFd>, path_len: usize, ino: u64, dev: u64| Level {
        dir,
        dev,
        ino,
        children: Vec::new(),
        next: 0,
        path_len,
        counted: true,
    };
    let a = fs::metadata(s.path("a/b")).expect("stat");
    for (ino, ok) in [(a.ino(), true), (a.ino() + 1, false)] {
        let mut walk = Walk::new(&caps, 0);
        let mut stack = vec![
            level(Some(s.fd()), 0, 0, 0),
            level(None, 1, 0, 0),
            level(None, 3, ino, a.dev()),
        ];
        let result = walk.restore(&mut stack, b"a/b/f");
        if ok {
            assert_eq!(result, Ok(()));
            assert!(stack[2].dir.is_some(), "a/b opened again");
        } else {
            assert_eq!(refused(result), (b"a/b".to_vec(), Problem::Changed));
        }
    }
}

/// The export's encoder keeps the format's rules (ADR-010, D2), so a walk
/// that broke them fails closed: entries in order, none beneath a file or
/// symlink entry, and symlink targets that are not empty.
#[test]
fn encoder_keeps_the_format_rules() {
    let begin = |paths: &[&[u8]]| {
        let mut e = Encode::new(Vec::new());
        paths.iter().try_for_each(|p| e.begin(p, Kind::File))
    };
    assert_eq!(begin(&[b"a", b"a-b", b"a.txt", b"b/c"]), Ok(()));
    for (paths, at) in [
        (&[&b"b"[..], b"a"][..], &b"a"[..]),
        (&[b"a", b"a"], b"a"),
        (&[b"a", b"a-b", b"a/x"], b"a/x"),
        (&[b"x", b"x\x00"], b"x\x00"),
    ] {
        let (path, problem) = refused(begin(paths));
        assert_eq!(path, at, "{paths:?}");
        assert!(
            matches!(problem, Problem::Format(_)),
            "{paths:?}: {problem:?}"
        );
    }
    let mut e = Encode::new(Vec::new());
    assert!(matches!(
        refused(e.link(b"l", Vec::new())).1,
        Problem::Format(_)
    ));
}

/// Review run 1 of part 4: an export holds its bytes once. A sparse file
/// of 128 MiB takes no space in the file system and still makes 128 MiB
/// of export; the process's peak resident memory grows by about that much,
/// not by twice it (the first version kept every file's data and then
/// copied it into the encoding: 2.0 times). Measured in a process of its
/// own, so no other test's memory counts.
#[test]
fn export_holds_its_bytes_once() {
    if std::env::var_os(UNDER_LIMIT).is_none() {
        rerun("tree::tests::export_holds_its_bytes_once", None);
        return;
    }
    const SIZE: u64 = 128 << 20;
    let hwm = || -> u64 {
        let status = fs::read_to_string("/proc/self/status").expect("status");
        let line = status
            .lines()
            .find_map(|l| l.strip_prefix("VmHWM:"))
            .expect("VmHWM");
        line.trim()
            .trim_end_matches("kB")
            .trim()
            .parse::<u64>()
            .expect("kB")
            << 10
    };
    let s = Scratch::new("sparse");
    File::create(s.path("sparse"))
        .expect("create")
        .set_len(SIZE)
        .expect("a sparse file");
    let fd = s.fd();
    let before = hwm();
    let encoded = export(fd.as_fd(), &Caps::for_workspace(SIZE).expect("caps")).expect("export");
    let grew = hwm().saturating_sub(before);
    assert_eq!(
        encoded.len() as u64,
        MAGIC.len() as u64 + ENTRY_BYTES + 6 + SIZE
    );
    eprintln!("export of {SIZE} bytes: peak resident memory grew by {grew} bytes");
    assert!(grew >= SIZE, "the export is resident once: {grew}");
    assert!(grew <= SIZE + SIZE / 8, "and only once: {grew}");
}

#[test]
fn failure_details_are_never_blank() {
    let problems = [
        Problem::Symlink,
        Problem::MountPoint,
        Problem::Special,
        Problem::UnknownType { mode: 0o170_000 },
        Problem::NotADirectory,
        Problem::Unreadable,
        Problem::Changed,
        Problem::NoEntries,
        Problem::NoPaths,
        Problem::Overlap {
            other: b"x".to_vec(),
        },
        Problem::TooManyNodes { max: 1 },
        Problem::TooManyNames { max: 1 },
        Problem::TooManyBytes { max: 1 },
        Problem::PathTooLong { max: 1 },
        Problem::Target,
        Problem::Stopped,
        Problem::Format(String::from("why")),
        Problem::Io {
            call: "read",
            detail: String::from("why"),
        },
    ];
    for problem in problems {
        for path in [&b""[..], b"a/\xff"] {
            let e = TreeError::at(path, problem.clone());
            let text = e.to_string();
            assert!(!text.trim().is_empty(), "{e:?}");
            match e.clone().into_sandbox() {
                SandboxError::Failed { detail, origin } => {
                    assert_eq!(detail, text);
                    assert_eq!(origin, problem.origin());
                }
                other => panic!("{other:?}"),
            }
        }
    }
    assert_eq!(
        TreeError::at(b"a/\xff", Problem::Symlink).to_string(),
        "\"a/\\xff\" is or passes a symlink, which is never followed"
    );
    assert_eq!(TreeError::NotFound.into_sandbox(), SandboxError::NotFound);
    assert!(!TreeError::NotFound.to_string().trim().is_empty());
}

/// Whose a problem is (ADR-087): what the workload left is its own, so an
/// export the agent's own commands made unreadable is judged as its seal.
/// A tree that changed while it was read is the host's at the seal too
/// (review run 1 of #317, finding 3): the seal reads a frozen pod, and
/// three of the `Changed` sites look at the runner's own layer directory.
/// A file type the walk does not know (ADR-089) is the walk's gap.
#[test]
fn problem_origins() {
    use FaultOrigin::{Host, Workload};
    let rows = [
        (Problem::Symlink, Workload),
        (Problem::MountPoint, Workload),
        (Problem::Special, Workload),
        (Problem::UnknownType { mode: 0o170_000 }, Host),
        (Problem::NotADirectory, Workload),
        (Problem::Unreadable, Workload),
        (Problem::Changed, Host),
        (Problem::NoEntries, Workload),
        (Problem::NoPaths, Workload),
        (Problem::Overlap { other: Vec::new() }, Workload),
        (Problem::TooManyNodes { max: 1 }, Workload),
        (Problem::TooManyNames { max: 1 }, Workload),
        (Problem::TooManyBytes { max: 1 }, Workload),
        (Problem::PathTooLong { max: 1 }, Workload),
        (Problem::DiskBudget { max: 1 }, Workload),
        (Problem::TotalDiskBudget { max: 2, granted: 1 }, Host),
        (Problem::Target, Host),
        (Problem::Stopped, Host),
        (Problem::Format(String::new()), Host),
        (
            Problem::Io {
                call: "read",
                detail: String::new(),
            },
            Host,
        ),
    ];
    for (problem, origin) in rows {
        assert_eq!(problem.origin(), origin, "{problem:?}");
    }
}

/// A new, empty layer directory of mode 0700 next to the test binary.
fn layer(tag: &str) -> Scratch {
    Scratch::new(tag)
}

/// The seal's copier with a stop flag nothing sets and no disk budget.
fn copy_tree(
    root: BorrowedFd<'_>,
    paths: &[RelativePath],
    target: &Path,
    caps: &Caps,
) -> Result<u64, TreeError> {
    budgeted(root, paths, target, caps, u64::MAX)
}

/// The seal's copier with a stop flag nothing sets and the disk budget
/// `budget`, all of it granted.
fn budgeted(
    root: BorrowedFd<'_>,
    paths: &[RelativePath],
    target: &Path,
    caps: &Caps,
    budget: u64,
) -> Result<u64, TreeError> {
    granted(root, paths, target, caps, SealBudget::layer_only(budget))
}

/// The seal's copier with a stop flag nothing sets under `budget`
/// (ADR-073).
fn granted(
    root: BorrowedFd<'_>,
    paths: &[RelativePath],
    target: &Path,
    caps: &Caps,
    budget: SealBudget,
) -> Result<u64, TreeError> {
    static GO: AtomicBool = AtomicBool::new(false);
    super::copy_tree(root, paths, target, caps, &GO, budget)
}

#[test]
fn seal_needs_paths() {
    let s = Scratch::new("seal-none");
    let target = layer("layer-none");
    assert_eq!(
        refused(copy_tree(s.fd().as_fd(), &[], &target.0, &caps())),
        (Vec::new(), Problem::NoPaths)
    );
}

#[test]
fn dependency_paths_overlap_refused() {
    let s = Scratch::new("seal-overlap");
    s.write("node_modules/x/f", b"1");
    for (a, b) in [
        ("node_modules", "node_modules"),
        ("node_modules", "node_modules/x"),
        ("node_modules/x", "node_modules"),
    ] {
        let target = layer("layer-overlap");
        assert_eq!(
            refused(copy_tree(
                s.fd().as_fd(),
                &[rel(a), rel(b)],
                &target.0,
                &caps()
            )),
            (
                a.as_bytes().to_vec(),
                Problem::Overlap {
                    other: b.as_bytes().to_vec()
                }
            ),
            "{a} with {b}"
        );
        assert_eq!(
            fs::read_dir(&target.0).expect("list").count(),
            0,
            "nothing copied"
        );
    }
}

#[test]
fn seal_refuses_what_is_no_directory() {
    let s = Scratch::new("seal-refused");
    s.write("dir/f", b"1");
    s.write("file", b"2");
    s.mkdir("empty/deeper");
    boneli_sys::make_fifo(&s.path("dir/p"), 0o644).expect("mkfifo");
    symlink("dir", s.path("link")).expect("symlink");
    s.mkdir("only-specials");
    boneli_sys::make_fifo(&s.path("only-specials/p"), 0o644).expect("mkfifo");
    for (path, at, problem) in [
        ("link", "link", Problem::Symlink),
        ("link/f", "link/f", Problem::Symlink),
        ("file", "file", Problem::NotADirectory),
        ("none", "none", Problem::NotADirectory),
        ("empty", "empty", Problem::NoEntries),
        ("only-specials", "only-specials", Problem::NoEntries),
    ] {
        let target = layer("layer-refused");
        assert_eq!(
            refused(copy_tree(s.fd().as_fd(), &[rel(path)], &target.0, &caps())),
            (at.as_bytes().to_vec(), problem),
            "{path}"
        );
    }
}

#[test]
fn seal_target_must_be_new_and_private() {
    let s = Scratch::new("seal-target");
    s.write("dir/f", b"1");
    let open = layer("layer-open");
    open.chmod("", 0o755);
    let full = layer("layer-full");
    full.write("x", b"");
    let inner = layer("layer-inner");
    let linked = layer("layer-link");
    let link = linked.path("to-inner");
    symlink(&inner.0, &link).expect("symlink");
    for target in [&open.0, &full.0, &link, &linked.path("none")] {
        assert_eq!(
            refused(copy_tree(s.fd().as_fd(), &[rel("dir")], target, &caps())),
            (Vec::new(), Problem::Target),
            "{}",
            target.display()
        );
    }
}

#[test]
fn seal_round_trips() {
    let s = Scratch::new("seal");
    s.write("node_modules/a/index.js", b"module.exports = 1;\n");
    s.write("node_modules/.bin/tool", b"#!/bin/sh\n");
    s.chmod("node_modules/.bin/tool", 0o755);
    symlink("../a/index.js", s.path("node_modules/.bin/a")).expect("symlink");
    boneli_sys::make_fifo(&s.path("node_modules/p"), 0o644).expect("mkfifo");
    s.mkdir("node_modules/empty");
    s.write("vendor/lib/x.rb", b"x");
    s.write("src/main.js", b"not sealed");
    let target = layer("layer");
    copy_tree(
        s.fd().as_fd(),
        &[rel("node_modules"), rel("vendor/lib")],
        &target.0,
        &caps(),
    )
    .expect("seal");
    let sealed = decode(&export(target.fd().as_fd(), &caps()).expect("export the layer"));
    let workspace = decode(&export(s.fd().as_fd(), &caps()).expect("export"));
    let expected: Vec<_> = workspace
        .iter()
        .filter(|(p, _, _)| !p.as_bytes().starts_with(b"src/"))
        .map(|(p, k, d)| (p.clone(), k, d.to_vec()))
        .collect();
    assert_eq!(
        sealed,
        Workspace::from_sorted(expected, DEFAULT_MAX_NODES).expect("expected"),
        "the sealed directories, as they are, at their paths"
    );
    let mode = |p: &str| {
        fs::symlink_metadata(target.path(p))
            .expect("stat")
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(mode("node_modules/a/index.js"), 0o644);
    assert_eq!(mode("node_modules/.bin/tool"), 0o755);
    assert_eq!(mode("node_modules/.bin"), 0o755);
    assert_eq!(mode("vendor"), 0o755);
    assert!(
        !target.path("node_modules/empty").exists(),
        "no empty directory"
    );
    assert!(!target.path("node_modules/p").exists(), "no FIFO");
}

#[test]
fn seal_caps_hold_across_paths() {
    let s = Scratch::new("seal-caps");
    s.write("a/f", b"1");
    s.write("b/f", b"2");
    // a, a/f, b, b/f: 4 nodes; one fewer fails in the second path.
    let fits = layer("layer-fits");
    assert!(
        copy_tree(
            s.fd().as_fd(),
            &[rel("a"), rel("b")],
            &fits.0,
            &small(4, 100, 1 << 20)
        )
        .is_ok()
    );
    let short = layer("layer-short");
    assert_eq!(
        refused(copy_tree(
            s.fd().as_fd(),
            &[rel("a"), rel("b")],
            &short.0,
            &small(3, 100, 1 << 20)
        )),
        (b"b/f".to_vec(), Problem::TooManyNodes { max: 3 })
    );
    // Bytes: (17 + 3 + 1) per file, 42 for both.
    let exact = layer("layer-exact");
    assert!(
        copy_tree(
            s.fd().as_fd(),
            &[rel("a"), rel("b")],
            &exact.0,
            &small(100, 100, 42)
        )
        .is_ok()
    );
    let over = layer("layer-over");
    assert_eq!(
        refused(copy_tree(
            s.fd().as_fd(),
            &[rel("a"), rel("b")],
            &over.0,
            &small(100, 100, 41)
        )),
        (b"b/f".to_vec(), Problem::TooManyBytes { max: 41 })
    );
}

#[test]
fn seal_name_cap_inclusive() {
    // Three names over both paths: `a/f`, the FIFO `a/p`, which is
    // skipped and still seen, and `b/f`; one fewer fails at `b`.
    let s = Scratch::new("seal-names");
    s.write("a/f", b"1");
    boneli_sys::make_fifo(&s.path("a/p"), 0o644).expect("mkfifo");
    s.write("b/f", b"2");
    let fits = layer("layer-names-fit");
    assert!(
        copy_tree(
            s.fd().as_fd(),
            &[rel("a"), rel("b")],
            &fits.0,
            &small(100, 3, 1 << 20)
        )
        .is_ok(),
        "exactly 3"
    );
    let short = layer("layer-names-short");
    assert_eq!(
        refused(copy_tree(
            s.fd().as_fd(),
            &[rel("a"), rel("b")],
            &short.0,
            &small(100, 2, 1 << 20)
        )),
        (b"b".to_vec(), Problem::TooManyNames { max: 2 })
    );
}

/// A sink that sets the stop flag in its `at`-th entry, as a `destroy` of
/// the pod does from another thread, and counts the entries it was given.
struct StopAt<'s> {
    stop: &'s AtomicBool,
    at: usize,
    entries: usize,
}

impl StopAt<'_> {
    fn count(&mut self) {
        self.entries += 1;
        if self.entries == self.at {
            self.stop.store(true, Ordering::SeqCst);
        }
    }
}

impl Sink for StopAt<'_> {
    fn file(&mut self, _: &[u8], _: bool, _: File, _: u64) -> Result<u64, TreeError> {
        self.count();
        Ok(0)
    }

    fn link(&mut self, _: &[u8], _: Vec<u8>) -> Result<(), TreeError> {
        self.count();
        Ok(())
    }

    fn skipped(&mut self, _: &[u8], _: SkippedKind) -> Result<(), TreeError> {
        self.count();
        Ok(())
    }
}

/// ADR-057: a seal's walk looks at the stop flag before every name, so once
/// the flag is set it takes no other entry: it stops at the next name,
/// here the 6th file of 20, and fails closed.
#[test]
fn walk_stops_at_the_next_name() {
    let s = Scratch::new("stop-name");
    for i in 0..20 {
        s.write(&format!("d/f{i:02}"), b"x");
    }
    let stop = AtomicBool::new(false);
    let caps = caps();
    let mut walk = Walk::new(&caps, 0).with_stop(&stop);
    let mut sink = StopAt {
        stop: &stop,
        at: 5,
        entries: 0,
    };
    let dir = File::open(s.path("d")).expect("open d").into();
    assert_eq!(
        refused(walk.walk(dir, b"d", &mut sink)),
        (b"d/f05".to_vec(), Problem::Stopped)
    );
    assert_eq!(sink.entries, 5, "no entry after the flag");
}

/// A listing looks at the flag before it opens each name: with the flag
/// set, the walk of a directory of 100 names does the `getdents64` of its
/// listing (one unit of work) and opens none of them.
#[test]
fn listing_stops_before_its_first_open() {
    let s = Scratch::new("stop-list");
    for i in 0..100 {
        s.write(&format!("d/f{i:03}"), b"x");
    }
    let stop = AtomicBool::new(true);
    let caps = caps();
    let mut walk = Walk::new(&caps, 0).with_stop(&stop);
    let mut sink = StopAt {
        stop: &stop,
        at: 0,
        entries: 0,
    };
    let dir = File::open(s.path("d")).expect("open d").into();
    let (path, problem) = refused(walk.walk(dir, b"d", &mut sink));
    assert_eq!(problem, Problem::Stopped);
    assert!(path.starts_with(b"d/f"), "{}", path.escape_ascii());
    assert_eq!(walk.work, 1, "the listing only");
    assert_eq!(sink.entries, 0);
}

/// A reader that sets the stop flag in its first read.
struct SetsStop<'s> {
    data: io::Cursor<Vec<u8>>,
    stop: &'s AtomicBool,
}

impl Read for SetsStop<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stop.store(true, Ordering::SeqCst);
        self.data.read(buf)
    }
}

/// Inside one file the copy looks at the flag before every chunk: a flag
/// set during the first chunk of a 1 MiB file ends the copy after that
/// chunk, [`COPY_CHUNK`] bytes.
#[test]
fn file_copy_stops_after_one_chunk() {
    let stop = AtomicBool::new(false);
    let mut from = SetsStop {
        data: io::Cursor::new(vec![7; 1 << 20]),
        stop: &stop,
    };
    let mut out = Vec::new();
    assert_eq!(
        copy_chunks(&mut from, &mut out, 1 << 20, &stop).expect("copy"),
        None
    );
    assert_eq!(out.len() as u64, COPY_CHUNK);
}

/// Without the flag the chunks add up to the whole file, and past `limit`
/// to `limit + 1` bytes, which the walk refuses as over the byte cap.
#[test]
fn file_copy_in_chunks_is_whole() {
    let stop = AtomicBool::new(false);
    for (len, limit, copied) in [
        (0, 10, 0),
        (3 * COPY_CHUNK + 5, 3 * COPY_CHUNK + 5, 3 * COPY_CHUNK + 5),
        (3 * COPY_CHUNK + 5, COPY_CHUNK, COPY_CHUNK + 1),
    ] {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let mut out = Vec::new();
        assert_eq!(
            copy_chunks(&mut io::Cursor::new(&data), &mut out, limit, &stop).expect("copy"),
            Some(copied),
            "{len} bytes under {limit}"
        );
        assert_eq!(out, data[..copied as usize], "{len} bytes under {limit}");
    }
}

/// A seal whose flag is set before it begins writes nothing and fails
/// closed with `Stopped`.
#[test]
fn seal_stopped_writes_nothing() {
    let s = Scratch::new("stop-seal");
    s.write("deps/a/f", b"1");
    let target = layer("layer-stopped");
    let stop = AtomicBool::new(true);
    let (_, problem) = refused(super::copy_tree(
        s.fd().as_fd(),
        &[rel("deps")],
        &target.0,
        &caps(),
        &stop,
        SealBudget::layer_only(u64::MAX),
    ));
    assert_eq!(problem, Problem::Stopped);
    assert_eq!(fs::read_dir(&target.0).expect("list").count(), 0);
}

/// The variable that tells a re-run of this binary that it runs inside
/// `unshare -Urm`.
const IN_USERNS: &str = "BONELI_SANDBOX_LINUX_TEST_IN_USERNS";

/// ADR-042 D5: a mount point (a dependency bind) is not part of the
/// workspace. The export skips it, at a directory and at a file, and
/// `copy_out` and a seal beneath it are refused. Needs a mount, so the
/// test runs itself again in a user and mount namespace of its own.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn export_skips_dependency_mounts() {
    if std::env::var_os(IN_USERNS).is_none() {
        let run = std::process::Command::new("unshare")
            .args(["-Urm", "--"])
            .arg(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                "tree::tests::export_skips_dependency_mounts",
                "--ignored",
                "--nocapture",
            ])
            .env(IN_USERNS, "1")
            .output()
            .expect("run unshare");
        // Captured, so that the run's own summary line does not stand
        // beside this binary's (the floor leg checks every one), and
        // checked to have run the test.
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        assert!(
            run.status.success() && text.contains("1 passed"),
            "the run in the namespace failed: {}\n{text}",
            run.status
        );
        return;
    }
    let s = Scratch::new("mounts");
    s.write("a", b"tracked");
    s.mkdir("node_modules");
    s.write("covered", b"under the bind");
    let mount = |args: &[&str]| {
        let status = std::process::Command::new("mount")
            .args(args)
            .status()
            .expect("run mount");
        assert!(status.success(), "mount {args:?}");
    };
    let dir = s.path("node_modules");
    let dir = dir.to_str().expect("UTF-8 scratch path");
    mount(&["-t", "tmpfs", "none", dir]);
    fs::write(s.path("node_modules/dep.js"), b"dependency").expect("write in the mount");
    // Beneath a mount: nothing is listed (ADR-089, D1).
    boneli_sys::make_fifo(&s.path("node_modules/p"), 0o644).expect("mkfifo in the mount");
    fs::create_dir(s.path("node_modules/empty")).expect("empty directory in the mount");
    let covered = s.path("covered");
    mount(&["--bind", "/etc/hostname", covered.to_str().expect("UTF-8")]);
    // A directory whose only name is a mount point, itself an empty
    // directory: neither is listed.
    s.mkdir("only/m");
    let only = s.path("only/m");
    let only = only.to_str().expect("UTF-8 scratch path");
    mount(&["-t", "tmpfs", "none", only]);
    let fd = s.fd();
    let got = decode(&export(fd.as_fd(), &caps()).expect("export"));
    assert_eq!(
        got,
        workspace(&[(b"a", Kind::File, b"tracked")]),
        "every mount point skipped"
    );
    let (encoded, skipped) = export_with_skipped(fd.as_fd(), &caps()).expect("with skipped");
    assert_eq!(decode(&encoded), got);
    assert_eq!(skipped, [], "no mount point and nothing beneath one listed");
    assert_eq!(
        refused(read_file(fd.as_fd(), &rel("node_modules/dep.js"), 100)),
        (b"node_modules/dep.js".to_vec(), Problem::MountPoint)
    );
    assert_eq!(
        refused(read_file(fd.as_fd(), &rel("covered"), 100)),
        (b"covered".to_vec(), Problem::MountPoint)
    );
    let target = layer("layer-mount");
    assert_eq!(
        refused(copy_tree(
            fd.as_fd(),
            &[rel("node_modules")],
            &target.0,
            &caps()
        )),
        (b"node_modules".to_vec(), Problem::MountPoint)
    );
    for d in [dir, covered.to_str().expect("UTF-8"), only] {
        let _ = std::process::Command::new("umount").arg(d).status();
    }
}

/// What the seal charges for the tree under `target`, recomputed from
/// `lstat` of every node in it, the target itself included: the fixed
/// [`NODE_METADATA_CHARGE`], the node's blocks with their checksum share
/// and, for a file whose blocks take more than [`ONE_EXTENT_BYTES`],
/// [`EXTENT_CHARGE`] for each extent past its first: [`most_extents`] of
/// its blocks up to [`FIEMAP_ABOVE_BYTES`], the extents FIEMAP counts
/// above (ADR-064, D1). Independent of the file system: no block or
/// extent count is written down.
fn recomputed(target: &Path) -> u64 {
    charged_as(target, |bytes, file| {
        if bytes <= FIEMAP_ABOVE_BYTES {
            Some(most_extents(bytes))
        } else {
            boneli_sys::fs::extent_count(file.as_fd()).expect("fiemap")
        }
    })
}

/// The charge of the tree under `target` were every file of more than one
/// block charged the extents FIEMAP counts, as the seal charged before
/// [`FIEMAP_ABOVE_BYTES`]: what the seal's charge must never be below.
fn fiemap_recomputed(target: &Path) -> u64 {
    charged_as(target, |_, file| {
        boneli_sys::fs::extent_count(file.as_fd()).expect("fiemap")
    })
}

/// The charge of the tree under `target` by `lstat` of every node, with
/// `extents` asked for the extents of a file whose blocks take more than
/// [`ONE_EXTENT_BYTES`], given those bytes and the open file.
fn charged_as(target: &Path, extents: impl Fn(u64, &File) -> Option<u64>) -> u64 {
    let mut total = 0u64;
    let mut pending = vec![target.to_path_buf()];
    while let Some(at) = pending.pop() {
        let meta = fs::symlink_metadata(&at).expect("lstat");
        total += NODE_METADATA_CHARGE + data_charge(meta.blocks() * 512).expect("no overflow");
        if meta.is_file() && meta.blocks() * 512 > ONE_EXTENT_BYTES {
            let file = File::open(&at).expect("open");
            if let Some(extents) = extents(meta.blocks() * 512, &file) {
                total += extents.saturating_sub(1) * EXTENT_CHARGE;
            }
        }
        if meta.is_dir() {
            for entry in fs::read_dir(&at).expect("list") {
                pending.push(entry.expect("an entry").path());
            }
        }
    }
    total
}

/// ADR-064: the budget's default and the constants of the charge.
#[test]
fn default_layer_disk_budget() {
    assert_eq!(crate::DEFAULT_LAYER_DISK_BUDGET, 12_884_901_888);
    assert_eq!(crate::DEFAULT_LAYER_DISK_BUDGET, 12 << 30);
    assert_eq!(NODE_METADATA_CHARGE, 4_096);
    assert_eq!(DATA_CHECKSUM_DIVISOR, 32);
    assert_eq!(EXTENT_CHARGE, 512);
    assert_eq!(ONE_EXTENT_BYTES, 4_096);
    assert_eq!(FIEMAP_ABOVE_BYTES, 262_144);
}

/// ADR-073 D1: the total's default, twice the per-layer default and 1 GiB.
#[test]
fn default_total_layer_disk_budget() {
    assert_eq!(crate::DEFAULT_TOTAL_LAYER_DISK_BUDGET, 26_843_545_600);
    assert_eq!(
        crate::DEFAULT_TOTAL_LAYER_DISK_BUDGET,
        2 * 12_884_901_888 + 1_073_741_824
    );
    assert_eq!(crate::DEFAULT_TOTAL_LAYER_DISK_BUDGET, 25 << 30);
}

/// ADR-073 D2: the meter's bound is the smaller of the per-layer budget and
/// the grant, and its refusal names the one that binds: the total's where
/// the grant is below the per-layer budget, the per-layer budget's on a tie
/// and above. Each parenthetical is matched whole, since "(the layer disk
/// budget)" is no substring of the total's, nor the other way round.
#[test]
fn meter_names_the_bound_that_binds() {
    let layer_text = "(the layer disk budget)";
    let total_text = "(the total layer disk budget; this seal was granted";
    for (layer, granted, want) in [
        (
            10_000,
            6_000,
            Problem::TotalDiskBudget {
                max: 50_000,
                granted: 6_000,
            },
        ),
        (10_000, 10_000, Problem::DiskBudget { max: 10_000 }),
        (6_000, 10_000, Problem::DiskBudget { max: 6_000 }),
        (0, 0, Problem::DiskBudget { max: 0 }),
    ] {
        let bound = layer.min(granted);
        let mut meter = DiskMeter::new(SealBudget {
            layer,
            total: 50_000,
            granted,
        });
        // Inclusive at the bound, refused one byte past it.
        assert_eq!(meter.add_exact(bound), Ok(()), "{layer} {granted}");
        assert_eq!(meter.room(), 0);
        let problem = meter.add_exact(1).expect_err("past the bound");
        assert_eq!(problem, want, "{layer} {granted}");
        let text = problem.to_string();
        let total = matches!(problem, Problem::TotalDiskBudget { .. });
        assert_eq!(text.contains(total_text), total, "{text}");
        assert_eq!(text.contains(layer_text), !total, "{text}");
        assert!(!text.contains("(the layer disk budget;"), "{text}");
    }
    assert_eq!(
        Problem::TotalDiskBudget {
            max: 50_000,
            granted: 6_000
        }
        .to_string(),
        "makes the sealed layers take more than 50000 bytes of disk as their seals charge \
         them (the total layer disk budget; this seal was granted 6000 bytes of it)"
    );
}

/// ADR-073 D2 with ADR-064 D3: under a grant below the per-layer budget a
/// file's data is copied only up to the room the grant leaves: a sparse
/// source of 1 GiB under a grant of 1 MiB leaves a partial file of the
/// room and one byte, and the total is named.
#[test]
fn total_room_limits_the_data_copy() {
    let s = Scratch::new("total-sparse");
    s.mkdir("d");
    File::create(s.path("d/big"))
        .expect("create")
        .set_len(1 << 30)
        .expect("a sparse 1 GiB");
    let target = layer("layer-total-sparse");
    let budget = SealBudget {
        layer: crate::DEFAULT_LAYER_DISK_BUDGET,
        total: 3 << 20,
        granted: 1 << 20,
    };
    assert_eq!(
        refused(granted(
            s.fd().as_fd(),
            &[rel("d")],
            &target.0,
            &small(100, 100, 2 << 30),
            budget
        )),
        (
            b"d/big".to_vec(),
            Problem::TotalDiskBudget {
                max: 3 << 20,
                granted: 1 << 20
            }
        )
    );
    let room = (1 << 20) - 3 * NODE_METADATA_CHARGE;
    let partial = fs::symlink_metadata(target.path("d/big")).expect("the partial file");
    assert_eq!(partial.len(), room + 1, "the room and one byte");
}

/// ADR-073 D1 edge: a grant of exactly one node charges the target and
/// refuses the first path's directory, by the total.
#[test]
fn grant_of_one_node_refuses_the_first_directory() {
    let s = Scratch::new("total-one-node");
    s.write("d/f", b"1");
    let target = layer("layer-total-one-node");
    assert_eq!(
        refused(granted(
            s.fd().as_fd(),
            &[rel("d")],
            &target.0,
            &caps(),
            SealBudget {
                layer: crate::DEFAULT_LAYER_DISK_BUDGET,
                total: NODE_METADATA_CHARGE,
                granted: NODE_METADATA_CHARGE,
            }
        )),
        (
            b"d".to_vec(),
            Problem::TotalDiskBudget {
                max: NODE_METADATA_CHARGE,
                granted: NODE_METADATA_CHARGE
            }
        )
    );
    assert_eq!(fs::read_dir(&target.0).expect("list").count(), 0);
}

/// ADR-064 D1: the charge of one node, by the worked values.
#[test]
fn disk_charge_arithmetic() {
    let node = |bytes: u64| NODE_METADATA_CHARGE + data_charge(bytes).expect("no overflow");
    assert_eq!(node(0), 4_096, "an empty file or a btrfs directory");
    assert_eq!(node(4_096), 8_320, "a 1-byte file on 4 KiB blocks");
    assert_eq!(node(8_192), 12_544, "a 4,097-byte file on 4 KiB blocks");
    assert_eq!(data_charge(32), Some(33));
    assert_eq!(data_charge(33), Some(35));
    assert_eq!(data_charge(1), Some(2));
    // The meter: a node and its 8 blocks of 512 bytes.
    let mut meter = DiskMeter::new(SealBudget::layer_only(u64::MAX));
    meter.node().expect("a node");
    meter.blocks(8).expect("its blocks");
    assert_eq!(meter.charged(), 8_320);
    // A file's extents: none and the first are not charged, each one past
    // the first is.
    meter.extents(0).expect("no extents");
    meter.extents(1).expect("one extent");
    assert_eq!(meter.charged(), 8_320);
    meter.extents(3).expect("three extents");
    assert_eq!(meter.charged(), 8_320 + 2 * 512);
    // The extents a file's blocks can form, one per 4 KiB block.
    assert_eq!(most_extents(0), 0);
    assert_eq!(most_extents(512), 1);
    assert_eq!(most_extents(4_096), 1, "one block: no extent charged");
    assert_eq!(most_extents(4_608), 2);
    assert_eq!(most_extents(8_192), 2, "a 4,097-byte file on 4 KiB blocks");
    assert_eq!(most_extents(FIEMAP_ABOVE_BYTES), 64);
    assert_eq!(most_extents(u64::MAX), u64::MAX / 4_096 + 1, "no overflow");
    // The most a file at the threshold is charged for its extents: 63 ×
    // 512, an eighth of its blocks less 512.
    let mut meter = DiskMeter::new(SealBudget::layer_only(u64::MAX));
    meter
        .extents(most_extents(FIEMAP_ABOVE_BYTES))
        .expect("the threshold's extents");
    assert_eq!(meter.charged(), 32_256);
    assert_eq!(meter.charged(), FIEMAP_ABOVE_BYTES / 8 - EXTENT_CHARGE);
}

/// Sums near 2^64 are refused as over the budget, never wrapped.
#[test]
fn disk_meter_refuses_on_overflow() {
    let over = Problem::DiskBudget { max: u64::MAX };
    let mut meter = DiskMeter::new(SealBudget::layer_only(u64::MAX));
    assert_eq!(meter.blocks(u64::MAX), Err(over.clone()), "st_blocks × 512");
    assert_eq!(
        meter.blocks(u64::MAX / 512),
        Err(over.clone()),
        "the checksum share on top"
    );
    assert_eq!(data_charge(u64::MAX), None);
    assert_eq!(
        meter.extents(u64::MAX),
        Err(over.clone()),
        "extents × EXTENT_CHARGE"
    );
    meter.blocks(u64::MAX / 1_024).expect("half of the range");
    assert_eq!(meter.blocks(u64::MAX / 1_024), Err(over), "the running sum");
}

/// The budget is inclusive: a seal whose charge is exactly the budget
/// passes, one byte less is refused.
#[test]
fn disk_budget_inclusive() {
    let s = Scratch::new("disk-inclusive");
    s.write("d/f", b"1");
    s.write("d/e/g", &[7; 5_000]);
    let first = layer("layer-disk-measure");
    let charge = copy_tree(s.fd().as_fd(), &[rel("d")], &first.0, &caps()).expect("seal");
    assert_eq!(charge, recomputed(&first.0));
    let exact = layer("layer-disk-exact");
    assert_eq!(
        budgeted(s.fd().as_fd(), &[rel("d")], &exact.0, &caps(), charge),
        Ok(charge)
    );
    let short = layer("layer-disk-short");
    let (_, problem) = refused(budgeted(
        s.fd().as_fd(),
        &[rel("d")],
        &short.0,
        &caps(),
        charge - 1,
    ));
    assert_eq!(problem, Problem::DiskBudget { max: charge - 1 });
}

/// A budget below one node's fixed charge refuses the target itself, the
/// layer's first node, and one below two nodes the first directory; either
/// way before anything is created in the target.
#[test]
fn disk_budget_below_one_node() {
    let s = Scratch::new("disk-none");
    s.write("d/f", b"1");
    for (budget, at) in [
        (0, &b""[..]),
        (NODE_METADATA_CHARGE - 1, b""),
        (NODE_METADATA_CHARGE, b"d"),
        (2 * NODE_METADATA_CHARGE - 1, b"d"),
    ] {
        let target = layer("layer-disk-none");
        assert_eq!(
            refused(budgeted(
                s.fd().as_fd(),
                &[rel("d")],
                &target.0,
                &caps(),
                budget
            )),
            (at.to_vec(), Problem::DiskBudget { max: budget }),
            "{budget}"
        );
        assert_eq!(
            fs::read_dir(&target.0).expect("list").count(),
            0,
            "nothing created under {budget}"
        );
    }
}

/// A file's data is copied only up to the room the budget leaves: a sparse
/// source of 1 GiB, which reads as zeros of its full size, under a byte
/// cap of 2 GiB and a budget of 1 MiB leaves a partial file of the room
/// and one byte, and the seal is refused.
#[test]
fn disk_budget_limits_the_data_copy() {
    let s = Scratch::new("disk-sparse");
    s.mkdir("d");
    File::create(s.path("d/big"))
        .expect("create")
        .set_len(1 << 30)
        .expect("a sparse 1 GiB");
    let target = layer("layer-disk-sparse");
    let budget = 1 << 20;
    assert_eq!(
        refused(budgeted(
            s.fd().as_fd(),
            &[rel("d")],
            &target.0,
            &small(100, 100, 2 << 30),
            budget
        )),
        (b"d/big".to_vec(), Problem::DiskBudget { max: budget })
    );
    // The room after the target, `d` and `d/big` were charged their fixed
    // share.
    let room = budget - 3 * NODE_METADATA_CHARGE;
    let partial = fs::symlink_metadata(target.path("d/big")).expect("the partial file");
    assert_eq!(partial.len(), room + 1, "the room and one byte");
}

/// Which cap a file past both names: the byte cap where its limit is at or
/// below the room, the disk budget where the room is below the limit.
#[test]
fn byte_cap_and_disk_room_precedence() {
    let s = Scratch::new("disk-precedence");
    s.write("d/f", &[1; 10_000]);
    // `d/f`: 17 + 3 bytes before its data; the target, `d` and `d/f` take
    // 12,288 of the budget before the copy.
    let need = ENTRY_BYTES + 3;
    let fixed = 3 * NODE_METADATA_CHARGE;
    for (limit, room, want) in [
        (
            5_000,
            u64::MAX - fixed,
            Problem::TooManyBytes { max: need + 5_000 },
        ),
        (
            (1 << 30) - need,
            5_000,
            Problem::DiskBudget { max: fixed + 5_000 },
        ),
        (5_000, 5_000, Problem::TooManyBytes { max: need + 5_000 }),
    ] {
        let target = layer("layer-disk-precedence");
        assert_eq!(
            refused(budgeted(
                s.fd().as_fd(),
                &[rel("d")],
                &target.0,
                &small(100, 100, need + limit),
                fixed + room
            )),
            (b"d/f".to_vec(), want),
            "limit {limit}, room {room}"
        );
    }
    // The same under a grant of the total below the per-layer budget
    // (ADR-073): the room is the grant's, the byte cap still wins a tie,
    // and the total is named.
    let total = |granted| Problem::TotalDiskBudget {
        max: 1 << 40,
        granted,
    };
    for (limit, room, want) in [
        (5_000, 1 << 30, Problem::TooManyBytes { max: need + 5_000 }),
        ((1 << 30) - need, 5_000, total(fixed + 5_000)),
        (5_000, 5_000, Problem::TooManyBytes { max: need + 5_000 }),
    ] {
        let target = layer("layer-total-precedence");
        assert_eq!(
            refused(granted(
                s.fd().as_fd(),
                &[rel("d")],
                &target.0,
                &small(100, 100, need + limit),
                SealBudget {
                    layer: u64::MAX,
                    total: 1 << 40,
                    granted: fixed + room,
                }
            )),
            (b"d/f".to_vec(), want),
            "limit {limit}, room {room}"
        );
    }
}

/// Every node is charged exactly once: two seal paths that share their
/// parent `a`, an empty file, a 1-byte and a 4,097-byte file, a short and a
/// 3,000-byte symlink, a hardlinked pair (a file per name), directories
/// that end inside a path and the target itself.
#[test]
fn disk_charge_counts_every_node_once() {
    let s = Scratch::new("disk-once");
    s.write("a/b/empty", b"");
    s.write("a/b/one", b"1");
    s.write("a/b/sub/deep/four", &[4; 4_097]);
    s.write("a/b/sub/later", b"later");
    symlink("x", s.path("a/b/fast")).expect("symlink");
    symlink("t".repeat(3_000), s.path("a/b/long")).expect("symlink");
    s.write("a/c/hard1", &[2; 3_000]);
    fs::hard_link(s.path("a/c/hard1"), s.path("a/c/hard2")).expect("hardlink");
    s.write("a/c/z/last", b"z");
    let target = layer("layer-disk-once");
    take_charged();
    let charge = copy_tree(
        s.fd().as_fd(),
        &[rel("a/b"), rel("a/c")],
        &target.0,
        &caps(),
    )
    .expect("seal");
    // Every node's blocks were charged once, by name: on btrfs, where a
    // directory shows no blocks, the sums alone cannot tell.
    let mut charged = take_charged();
    charged.sort();
    // 16 nodes: the target, a, a/b, a/b/sub, a/b/sub/deep, a/c, a/c/z and
    // nine entries.
    let mut nodes = Vec::new();
    let mut pending = vec![target.0.clone()];
    while let Some(at) = pending.pop() {
        let rel = at.strip_prefix(&target.0).expect("beneath the target");
        nodes.push(rel.as_os_str().as_bytes().to_vec());
        if fs::symlink_metadata(&at).expect("lstat").is_dir() {
            for entry in fs::read_dir(&at).expect("list") {
                pending.push(entry.expect("an entry").path());
            }
        }
    }
    nodes.sort();
    assert_eq!(nodes.len(), 16);
    assert_eq!(charged, nodes, "each node charged once");
    assert_eq!(charge, recomputed(&target.0));
}

/// ADR-064 D1: exactly the files whose blocks take more than
/// [`FIEMAP_ABOVE_BYTES`] are asked for their extents, each once, after it
/// is written back; a file of more blocks up to it is charged
/// [`most_extents`] of them unasked, which is never below what FIEMAP
/// counts. Where the target's file system has no FIEMAP nothing is asked.
#[test]
fn disk_charge_counts_extents_past_one_block() {
    let s = Scratch::new("disk-extents");
    s.write("d/one", b"1");
    s.write("d/block", &[3; 4_096]);
    s.write("d/two", &[4; 4_097]);
    s.write("d/edge", &[6; FIEMAP_ABOVE_BYTES as usize]);
    s.write("d/above", &[7; FIEMAP_ABOVE_BYTES as usize + 1]);
    s.write("d/e/big", &[5; 1 << 20]);
    let target = layer("layer-disk-extents");
    let probe = File::open(s.path("d/two")).expect("open");
    let fiemap = boneli_sys::fs::extent_count(probe.as_fd())
        .expect("fiemap")
        .is_some();
    take_extents();
    let charge = copy_tree(s.fd().as_fd(), &[rel("d")], &target.0, &caps()).expect("seal");
    let mut counted = take_extents();
    counted.sort();
    let names: Vec<&[u8]> = counted.iter().map(|(p, _)| p.as_slice()).collect();
    // Which files take more than the threshold on this file system: on 4
    // KiB blocks `d/above` and `d/e/big`, not `d/edge`.
    let over = |name: &str| {
        fs::symlink_metadata(target.path(name))
            .expect("lstat")
            .blocks()
            * 512
            > FIEMAP_ABOVE_BYTES
    };
    let mut want: Vec<&[u8]> = ["d/above", "d/e/big", "d/edge", "d/two"]
        .into_iter()
        .filter(|n| over(n))
        .map(str::as_bytes)
        .collect();
    want.sort();
    if fiemap {
        assert_eq!(names, want);
        assert!(!over("d/edge"), "d/edge has at most the threshold's blocks");
        assert!(counted.iter().all(|(_, n)| *n >= 1), "{counted:?}");
    } else {
        assert!(names.is_empty(), "{counted:?}");
    }
    assert_eq!(charge, recomputed(&target.0));
    assert!(charge >= fiemap_recomputed(&target.0), "{charge}");
}

/// ADR-064 D1: a file of up to [`FIEMAP_ABOVE_BYTES`] has at most
/// [`most_extents`] of the blocks `fstat` shows once it is closed, before
/// its write-back, as the seal reads them: each file is written block by
/// block between the blocks of a sibling, each block forced to the device
/// before the next, so the file system places it apart where it can, and
/// FIEMAP then counts at most one extent per block.
#[test]
fn most_extents_covers_fiemap() {
    let s = Scratch::new("disk-most-extents");
    s.mkdir("d");
    let mut worst = Vec::new();
    for size in [
        4_097,
        8_192,
        65_537,
        200_000,
        FIEMAP_ABOVE_BYTES as usize - 1,
        FIEMAP_ABOVE_BYTES as usize,
    ] {
        for split in [false, true] {
            let name = format!("d/f{size}-{split}");
            let mut file = File::create(s.path(&name)).expect("create");
            if split {
                let mut sibling = File::create(s.path(&format!("{name}-sibling"))).expect("create");
                for chunk in vec![9u8; size].chunks(4_096) {
                    file.write_all(chunk).expect("a block");
                    file.sync_data().expect("to the device");
                    sibling.write_all(&[1; 4_096]).expect("a sibling block");
                    sibling.sync_data().expect("to the device");
                }
            } else {
                file.write_all(&vec![9u8; size]).expect("write");
            }
            drop(file);
            let file = File::open(s.path(&name)).expect("open");
            let bytes = file.metadata().expect("fstat").blocks() * 512;
            let Some(extents) = boneli_sys::fs::extent_count(file.as_fd()).expect("fiemap") else {
                return;
            };
            assert!(
                extents <= most_extents(bytes),
                "{name}: {extents} extents, {bytes} bytes of blocks"
            );
            worst.push((name, extents, most_extents(bytes)));
        }
    }
    eprintln!("most_extents_covers_fiemap: {worst:?}");
}

/// ADR-064 D1 and ADR-057 D4: the extent count of a file over
/// [`FIEMAP_ABOVE_BYTES`], which waits for its write-back, looks at the
/// stop flag first: with the flag set after the file's last chunk it fails
/// with `Stopped` and asks nothing, while a file up to the threshold,
/// which waits for nothing, is still charged.
#[test]
fn extent_count_looks_at_the_stop_flag() {
    let target = layer("layer-disk-stop");
    fs::write(target.path("small"), vec![1u8; 8_192]).expect("small");
    fs::write(
        target.path("large"),
        vec![2u8; FIEMAP_ABOVE_BYTES as usize + 1],
    )
    .expect("large");
    let stop = AtomicBool::new(true);
    let mut sink = CopyInto {
        target: target.0.clone(),
        dir: File::open(&target.0).expect("open the target").into(),
        previous: None,
        stop: &stop,
        meter: DiskMeter::new(SealBudget::layer_only(u64::MAX)),
        prefix: Vec::new(),
        open: Vec::new(),
        above: Vec::new(),
    };
    take_extents();
    sink.charge_file(b"small").expect("a small file is charged");
    let charged = sink.meter.charged();
    assert!(charged > 0);
    assert_eq!(
        refused(sink.charge_file(b"large")),
        (b"large".to_vec(), Problem::Stopped)
    );
    assert_eq!(take_extents(), Vec::new(), "no FIEMAP asked");
    stop.store(false, Ordering::SeqCst);
    sink.charge_file(b"large")
        .expect("charged once the flag is clear");
}

/// One budget for all paths of a seal: the first path fits alone, the
/// second takes the seal past the budget and is refused inside it.
#[test]
fn disk_budget_holds_across_paths() {
    let s = Scratch::new("disk-paths");
    s.write("a/f", b"1");
    s.write("b/f", b"2");
    let alone = layer("layer-disk-alone");
    let first = copy_tree(s.fd().as_fd(), &[rel("a")], &alone.0, &caps()).expect("seal a");
    let fits = layer("layer-disk-fits");
    assert_eq!(
        budgeted(s.fd().as_fd(), &[rel("a")], &fits.0, &caps(), first),
        Ok(first)
    );
    let both = layer("layer-disk-both");
    let (at, problem) = refused(budgeted(
        s.fd().as_fd(),
        &[rel("a"), rel("b")],
        &both.0,
        &caps(),
        first,
    ));
    assert_eq!(problem, Problem::DiskBudget { max: first });
    assert!(at.starts_with(b"b"), "{}", at.escape_ascii());
}
