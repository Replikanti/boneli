//! What only a second file system or a full one shows of the case set's
//! file adapter (`boneli-cases-toml`, ADR-100 D5; #16 part 6, from the
//! amendments after part 3, item 14). Each test runs itself again in a
//! root of its own, a 1 MiB tmpfs in a user and mount namespace
//! ([`in_own_root`]), so this user owns every directory up to `/` (the
//! case set's ancestor rule) and may mount there; nothing of the host is
//! changed.
//!
//! - [`a_root_swapped_by_a_mount_is_refused`]: the root's device compare
//!   in `TomlCases::open` (ADR-100's "Untestable here", Q06), with a
//!   directory of the same inode number on a second tmpfs mounted over
//!   the case set and taken off again while the test opens it.
//! - [`a_mount_inside_a_case_set_is_refused`]: a tmpfs mounted inside a
//!   case set. The read's device compare (Q09) stays unreachable: both of
//!   its opens resolve beneath one directory descriptor with
//!   `RESOLVE_NO_XDEV`, so a mount fails the first one, as this test
//!   shows, and the second cannot land on another file system.
//! - [`a_failed_record_write_removes_its_temporary_file`]: a case set on
//!   a full tmpfs, where the record's write fails and `write_built` must
//!   remove the temporary file it made (Q35, N07).
//! - [`a_bind_mount_of_the_git_directory_is_refused`]: the case
//!   repository rule on a bind mount of this repository's git directory,
//!   whose path names nothing the rule knows: only its device and inode
//!   tell it (finding 3 of part 6's review run 1).
//! - [`a_bind_mounted_refs_or_packed_refs_is_refused`]: the rule's write
//!   paths (#407, ADR-113) on a bind mount of this repository's `refs`
//!   and of its `packed-refs` file over a case's.
//! - [`a_bind_mounted_single_file_is_refused`]: the rule's single files
//!   (#418, ADR-120) on a bind mount of one reflog, loose ref or
//!   `info/refs` of this repository over a case's, which no hard link
//!   count and no listing shows.
//! - [`a_bind_mount_of_a_working_tree_is_refused`]: the rule's bind mounts of
//!   this repository's working trees (#445, ADR-127), of a file, a folder, a
//!   whole checkout and into one, each with the push it lets through.
//! - `a_folder_shown_at_two_places_of_the_case_is_judged_from_both`: a
//!   folder of the case bound over its own `logs/refs/heads`, whose relative
//!   link leads elsewhere from there (#445, ADR-127).
//! - [`a_folder_bound_into_the_cases_own_working_tree_is_refused`]: a folder
//!   of the checkout in the working tree of a case whose configuration lets
//!   a push write it (#453, ADR-131), with that push.
//! - [`vanishing_files_of_this_repository_refuse_no_case`]: files of this
//!   repository created and removed while the rule reads them (ADR-120),
//!   on tmpfs, where a strict read met one gone in 27 % of the walks.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, symlink};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use boneli_app::contract::cases::every_built;
use boneli_app::{Cases, CasesError, RepoUrl};
use boneli_cases_toml::TomlCases;
use boneli_domain::CaseId;
use boneli_git_cli::case_repository::{
    Outside, RepoRule, WalkStep, repository_rule, repository_rule_watched,
};

use crate::support::{Scratch, fixture_git, host_git};

/// Set when this binary is re-run in a root of its own.
const OWN_ROOT_VAR: &str = "BONELI_ACCEPTANCE_TEST_OWN_ROOT";

/// Runs the test `name` of this binary again with a 1 MiB tmpfs as its
/// root, in a user and mount namespace (`unshare -Urm`), with the host's
/// `/usr`, `/proc` and `/dev/null` bound in (git opens `/dev/null` at
/// start). Says whether this is that run; the outer
/// one has checked that it ran and passed. As `boneli-cli`'s host tests
/// do it.
fn in_own_root(name: &str) -> bool {
    if std::env::var_os(OWN_ROOT_VAR).is_some() {
        return true;
    }
    let tag = name.rsplit("::").next().unwrap_or(name);
    let scratch = Scratch::new(&format!("case-root-{tag}"));
    let script = format!(
        "set -eu; mount -t tmpfs -o size=1m,mode=0755 none \"$1\"; cd \"$1\"
        mkdir usr proc dev; mount --rbind /usr usr; mount --rbind /proc proc
        : > dev/null; mount --bind /dev/null dev/null
        for l in bin lib lib64; do ln -s usr/$l $l; done
        : > test; mount --bind \"$2\" test
        exec chroot . /test --exact {name} --ignored --nocapture"
    );
    let run = Command::new("unshare")
        .args(["-Urm", "--", "/bin/sh", "-c", &script, "sh"])
        .arg(scratch.path(""))
        .arg(std::env::current_exe().expect("current_exe"))
        .env(OWN_ROOT_VAR, "1")
        .stdin(Stdio::null())
        .output()
        .expect("run unshare");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    println!("{text}");
    assert!(
        run.status.success() && text.contains("1 passed"),
        "the run in the namespace failed: {}",
        run.status
    );
    false
}

/// A case directory `<set>/<id>` the file adapter reads: an injected
/// case with every file present.
fn write_case(set: &Path, id: &str) {
    let dir = set.join(id);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("the case directory");
    let toml = format!(
        "format = 1\nid = \"{id}\"\nset = \"b\"\ncategory = \"code\"\nkind = \"injected\"\n\n\
         [ticket]\nsource = \"github\"\ntitle = \"A total is short\"\n\n\
         [base]\nrepository = \"file:///nowhere\"\n\
         commit = \"1234567890abcdef1234567890abcdef12345678\"\n\
         name = \"Case Author\"\nemail = \"author@cases.test\"\n\
         message = \"Base of the case\\n\"\n\n\
         [replica]\nfile = \"replica.toml\"\n\n\
         [oracle]\npath = \"test/check.test.js\"\nfile = \"check.test.js\"\n\n\
         [[truth]]\npath = \"lib/sum.js\"\nlines = [3, 3]\nlabel = \"loop bound\"\n\n\
         [leakage]\ncanaries = [\"final entry\"]\n"
    );
    fs::write(dir.join("case.toml"), toml).expect("case.toml");
    fs::write(dir.join("ticket.md"), "The total misses an amount.\n").expect("ticket");
    fs::create_dir(dir.join("oracle")).expect("oracle/");
    fs::write(dir.join("oracle/check.test.js"), "// the oracle\n").expect("oracle");
    fs::write(dir.join("injection.diff"), "diff --git a/x b/x\n").expect("injection");
    fs::write(dir.join("replica.toml"), "# the replica\n").expect("replica");
}

fn id(text: &str) -> CaseId {
    CaseId::parse(text).expect("a case id")
}

fn run(program: &str, args: &[&str]) {
    let status = Command::new(program)
        .args(args)
        .status()
        .unwrap_or_else(|e| panic!("run {program}: {e}"));
    assert!(status.success(), "{program} {args:?}: {status}");
}

/// A child that is killed and reaped on drop, a panic included.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The root's device compare (Q06): `/a/cases` (mode 0700, the case
/// `case-0001`) and `/b/cases` (mode 0755, which the root's mode rule
/// refuses, the case `case-0002`) are the first directories of two fresh
/// tmpfs, so they have the same inode number on different devices. A
/// loop binds `/b/cases` over `/a/cases` and takes it off again while the
/// test opens `/a/cases`. When the bind lands between the mode check and
/// the open, only the device tells the two apart: the open must be
/// refused as changed, never give a set that lists `case-0002`. The test
/// requires at least one such refusal, so the race was reached.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_root_swapped_by_a_mount_is_refused() {
    if !in_own_root("case::files::a_root_swapped_by_a_mount_is_refused") {
        return;
    }
    for dir in ["/a", "/b"] {
        fs::create_dir(dir).expect("mkdir");
        run(
            "mount",
            &["-t", "tmpfs", "-o", "size=256k,mode=0755", "none", dir],
        );
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create("/a/cases")
        .expect("/a/cases");
    fs::DirBuilder::new()
        .mode(0o755)
        .create("/b/cases")
        .expect("/b/cases");
    let (a, b) = (
        fs::metadata("/a/cases").expect("stat"),
        fs::metadata("/b/cases").expect("stat"),
    );
    assert_eq!(
        a.ino(),
        b.ino(),
        "the two directories need one inode number"
    );
    assert_ne!(a.dev(), b.dev());
    write_case(Path::new("/a/cases"), "case-0001");
    write_case(Path::new("/b/cases"), "case-0002");
    let _loop = Killed(
        Command::new("sh")
            .args([
                "-c",
                "while :; do mount --bind /b/cases /a/cases; umount -l /a/cases; done",
            ])
            // Inherited: the root has no `/dev/null`.
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("the mount loop"),
    );
    let (mut changed, mut opened, mut other) = (0_u32, 0_u32, 0_u32);
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(20) && changed < 20 {
        match TomlCases::open(Path::new("/a/cases")) {
            Ok(set) => {
                opened += 1;
                let ids = set.ids().expect("the ids");
                assert_eq!(ids, [id("case-0001")], "opened the mounted directory");
            }
            Err(e) if e.to_string().contains("changed while it was checked") => changed += 1,
            Err(_) => other += 1,
        }
    }
    println!(
        "case files: root swaps: {changed} refused as changed, {opened} opened, {other} other"
    );
    assert!(changed > 0, "no open met the bind between its checks");
    assert!(opened > 0, "no open of the case set itself");
}

/// A tmpfs mounted inside a case set: over a case's `oracle/`, over a
/// whole case directory and over a case's `probes/` (ADR-115, D3). Each
/// read fails naming the part and "crosses a mount point", before any
/// device compare.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_mount_inside_a_case_set_is_refused() {
    if !in_own_root("case::files::a_mount_inside_a_case_set_is_refused") {
        return;
    }
    let set = Path::new("/cases");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(set)
        .expect("/cases");
    write_case(set, "case-0001");
    write_case(set, "case-0002");
    write_case(set, "case-0003");
    write_case(set, "case-0004");
    fs::create_dir("/cases/case-0004/probes").expect("probes");
    let cases = TomlCases::open(set).expect("the case set");
    for case in ["case-0001", "case-0002", "case-0003", "case-0004"] {
        cases.read(&id(case)).expect("reads before any mount");
    }
    run(
        "mount",
        &[
            "-t",
            "tmpfs",
            "-o",
            "size=64k",
            "none",
            "/cases/case-0001/oracle",
        ],
    );
    fs::write("/cases/case-0001/oracle/check.test.js", "// the oracle\n").expect("write");
    run(
        "mount",
        &[
            "-t",
            "tmpfs",
            "-o",
            "size=64k,mode=0700",
            "none",
            "/cases/case-0002",
        ],
    );
    write_case(set, "case-0002/inner");
    run(
        "mount",
        &[
            "-t",
            "tmpfs",
            "-o",
            "size=64k",
            "none",
            "/cases/case-0004/probes",
        ],
    );
    let refused = |case: &str, key: &str| match cases.read(&id(case)) {
        Err(CasesError::Invalid { key: k, detail, .. }) => {
            assert_eq!(k, key, "{case}");
            assert_eq!(detail, "crosses a mount point", "{case}");
        }
        other => panic!("{case}: {other:?}"),
    };
    refused("case-0001", "oracle.file");
    refused("case-0002", "directory");
    refused("case-0004", "probes");
    cases
        .read(&id("case-0003"))
        .expect("a case beside the mounts");
}

/// A case set on a full tmpfs (Q35, N07): the record's temporary file is
/// created (an empty file needs no block, which a probe shows first), its
/// write fails, and `write_built` must fail and leave no temporary file
/// and no `built.toml`. Once there is room the same call writes it.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_failed_record_write_removes_its_temporary_file() {
    if !in_own_root("case::files::a_failed_record_write_removes_its_temporary_file") {
        return;
    }
    let set = Path::new("/cases");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(set)
        .expect("/cases");
    write_case(set, "case-0001");
    let cases = TomlCases::open(set).expect("the case set");
    let case = cases.read(&id("case-0001")).expect("read");
    let built = every_built().expect("records")[0].clone();
    // Fill the root's tmpfs.
    let mut fill = fs::File::create("/fill").expect("the filler");
    let chunk = [0_u8; 4_096];
    let full = loop {
        if let Err(e) = fill.write_all(&chunk) {
            break e;
        }
    };
    drop(fill);
    assert_eq!(full.raw_os_error(), Some(28), "ENOSPC: {full}");
    let dir = set.join("case-0001");
    let probe = dir.join(".probe");
    fs::File::create_new(&probe).expect("an empty file needs no block");
    fs::remove_file(&probe).expect("rm the probe");
    let names = || {
        let mut names: Vec<String> = fs::read_dir(&dir)
            .expect("list")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let before = names();
    match cases.write_built(&id("case-0001"), &case.stamp, &built) {
        Err(CasesError::Storage { key, detail, .. }) => {
            assert_eq!(key, "built.toml");
            assert_eq!(detail, "StorageFull");
        }
        other => panic!("on a full file system: {other:?}"),
    }
    assert_eq!(names(), before, "the failed write left a file");
    fs::remove_file("/fill").expect("rm the filler");
    cases
        .write_built(&id("case-0001"), &case.stamp, &built)
        .expect("with room again");
    let mut expected = before;
    expected.push(String::from("built.toml"));
    expected.sort();
    assert_eq!(names(), expected);
}

/// A bind mount of this repository's git directory is refused as this
/// repository's: the mount point's path is no git directory's, its device
/// and inode are. A plain directory with the same files passes, so the
/// refusal is the identity's.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_bind_mount_of_the_git_directory_is_refused() {
    if !in_own_root("case::files::a_bind_mount_of_the_git_directory_is_refused") {
        return;
    }
    let bare = |dir: &Path| {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .expect("a git directory");
        fs::create_dir(dir.join("objects")).expect("objects/");
        fs::create_dir(dir.join("refs")).expect("refs/");
        fs::write(dir.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
    };
    bare(Path::new("/repo.git"));
    bare(Path::new("/other.git"));
    fs::create_dir("/alias.git").expect("the mount point");
    run("mount", &["--bind", "/repo.git", "/alias.git"]);
    let outside = Outside {
        uid: Some(fs::metadata("/repo.git").expect("stat").uid()),
        git_dirs: vec![Path::new("/repo.git").to_path_buf()],
        target: Path::new("/target").to_path_buf(),
        trees: vec![Path::new("/checkout").to_path_buf()],
        cases: Path::new("/cases").to_path_buf(),
        work: Path::new("/work").to_path_buf(),
    };
    let rule = |dir: &str| {
        repository_rule(
            &host_git(),
            &RepoUrl::new(format!("file://{dir}")),
            &outside,
        )
    };
    assert_eq!(rule("/alias.git"), Err(RepoRule::ThisRepository));
    assert_eq!(rule("/repo.git"), Err(RepoRule::ThisRepository));
    assert!(rule("/other.git").is_ok());
}

/// A bind mount of this repository's `refs` over a case's `refs`, and of
/// its `packed-refs` file over the case's, is refused as this
/// repository's (#407, ADR-113 D1 and D3): no path names this
/// repository's git directory, only the device and inode tell it. With
/// both taken off again the case passes, so the refusal is the mount's.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_bind_mounted_refs_or_packed_refs_is_refused() {
    if !in_own_root("case::files::a_bind_mounted_refs_or_packed_refs_is_refused") {
        return;
    }
    let bare = |dir: &Path| {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .expect("a git directory");
        fs::create_dir(dir.join("objects")).expect("objects/");
        fs::create_dir_all(dir.join("refs/heads")).expect("refs/");
        fs::write(dir.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
        fs::write(dir.join("packed-refs"), b"# pack-refs with: peeled\n").expect("packed-refs");
    };
    bare(Path::new("/repo.git"));
    bare(Path::new("/case.git"));
    let outside = Outside {
        uid: Some(fs::metadata("/repo.git").expect("stat").uid()),
        git_dirs: vec![Path::new("/repo.git").to_path_buf()],
        target: Path::new("/target").to_path_buf(),
        trees: vec![Path::new("/checkout").to_path_buf()],
        cases: Path::new("/cases").to_path_buf(),
        work: Path::new("/work").to_path_buf(),
    };
    let rule = || {
        repository_rule(
            &host_git(),
            &RepoUrl::new(String::from("file:///case.git")),
            &outside,
        )
    };
    assert!(rule().is_ok(), "the case alone");
    run("mount", &["--bind", "/repo.git/refs", "/case.git/refs"]);
    assert_eq!(rule(), Err(RepoRule::ThisRepository), "refs bound");
    run("umount", &["/case.git/refs"]);
    run(
        "mount",
        &["--bind", "/repo.git/packed-refs", "/case.git/packed-refs"],
    );
    assert_eq!(rule(), Err(RepoRule::ThisRepository), "packed-refs bound");
    run("umount", &["/case.git/packed-refs"]);
    assert!(rule().is_ok(), "both taken off");
}

/// Two bare repositories in the root of their own, `/repo.git` for this
/// repository and `/case.git`, each with the branch `main` pushed from
/// `/src`, its reflog and `info/refs`; gives what a case must lie outside
/// of. No templates: the root's tmpfs holds 1 MiB.
fn two_repositories() -> Outside {
    let root = Path::new("/");
    fixture_git(root, &["init", "-q", "--template=", "src"]);
    fixture_git(
        Path::new("/src"),
        &["commit", "-q", "--allow-empty", "-m", "base"],
    );
    for dir in ["/repo.git", "/case.git"] {
        fixture_git(root, &["init", "-q", "--bare", "--template=", dir]);
        fixture_git(
            Path::new(dir),
            &["config", "core.logAllRefUpdates", "always"],
        );
        push_main(dir);
        fixture_git(Path::new(dir), &["update-server-info"]);
        for file in SINGLE_FILES {
            assert!(Path::new(dir).join(file).is_file(), "{dir}: {file}");
        }
    }
    Outside {
        uid: Some(fs::metadata("/repo.git").expect("stat").uid()),
        git_dirs: vec![Path::new("/repo.git").to_path_buf()],
        target: Path::new("/target").to_path_buf(),
        trees: vec![Path::new("/checkout").to_path_buf()],
        cases: Path::new("/cases").to_path_buf(),
        work: Path::new("/work").to_path_buf(),
    }
}

/// The files the single-file test binds: a reflog, a loose ref and the
/// server info.
const SINGLE_FILES: [&str; 3] = ["logs/refs/heads/main", "refs/heads/main", "info/refs"];

/// Pushes `/src`'s HEAD to the branch `main` of `dir`.
fn push_main(dir: &str) {
    fixture_git(
        Path::new("/src"),
        &["push", "-q", dir, "HEAD:refs/heads/main"],
    );
}

/// The rule on `/case.git`.
fn case_rule(outside: &Outside) -> Result<(), RepoRule> {
    repository_rule(
        &host_git(),
        &RepoUrl::new(String::from("file:///case.git")),
        outside,
    )
    .map(|_| ())
}

/// A bind mount of one file of this repository's over the same file of a
/// case's is refused as a shared file (#418, ADR-120 D1): a reflog, a
/// loose ref and `info/refs`, each alone. Such a file has one link, and
/// its folder's listing gives the covered file's inode number, so only a
/// `stat` of its path tells it. Each taken off again, the case passes. The
/// premise for the reflog is measured: a push to the case appends its line
/// to this repository's.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_bind_mounted_single_file_is_refused() {
    if !in_own_root("case::files::a_bind_mounted_single_file_is_refused") {
        return;
    }
    let outside = two_repositories();
    assert_eq!(case_rule(&outside), Ok(()), "the case alone");
    for file in SINGLE_FILES {
        let (ours, theirs) = (format!("/repo.git/{file}"), format!("/case.git/{file}"));
        assert_eq!(fs::metadata(&ours).expect("stat").nlink(), 1, "{file}");
        run("mount", &["--bind", &ours, &theirs]);
        assert_eq!(case_rule(&outside), Err(RepoRule::SharesFile), "{file}");
        run("umount", &[&theirs]);
        assert_eq!(case_rule(&outside), Ok(()), "{file} taken off");
    }
    let (ours, theirs) = (
        format!("/repo.git/{}", SINGLE_FILES[0]),
        format!("/case.git/{}", SINGLE_FILES[0]),
    );
    run("mount", &["--bind", &ours, &theirs]);
    let before = fs::read(&ours).expect("read");
    fixture_git(
        Path::new("/src"),
        &["commit", "-q", "--allow-empty", "-m", "case"],
    );
    push_main("/case.git");
    let after = fs::read(&ours).expect("read");
    assert!(
        after.len() > before.len() && after.starts_with(&before),
        "the push appended to this repository's reflog"
    );
    run("umount", &[&theirs]);
}

/// A bind mount through which a push to a case reaches a working tree of
/// this repository is refused (#445, ADR-127 D2), told by the mount table:
/// one file bound over the case's reflog, which has one link; a folder over
/// its `logs/refs/heads`; a link of the case to a bound folder, and through
/// a bind mount of the whole checkout; the case itself beneath a bound
/// folder; and a mount inside the checkout whose source the case links to,
/// or whose parent it links to. Each premise is measured by a push, but for
/// the case beneath a bound folder, which itself lies there; and each mount
/// taken off again, the case passes. Last, a file outside that is bound
/// over a file of the checkout and has a hard link in the case: no listing
/// of the checkout shows its inode number, so the mount point's own `stat`
/// tells it.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_bind_mount_of_a_working_tree_is_refused() {
    if !in_own_root("case::files::a_bind_mount_of_a_working_tree_is_refused") {
        return;
    }
    let outside = two_repositories();
    for dir in [
        "/checkout/docs",
        "/checkout/shared",
        "/checkout/in",
        "/view",
    ] {
        fs::create_dir_all(dir).expect("mkdir");
    }
    fs::write("/checkout/notes", b"notes\n").expect("write");
    let heads = "/case.git/logs/refs/heads";
    let reflog = "/case.git/logs/refs/heads/main";
    let refused = Err(RepoRule::LeadsIntoWorkingTree);
    let bind = |source: &str, at: &str| run("mount", &["--bind", source, at]);
    let off = |at: &str| run("umount", &[at]);
    let commit = || {
        fixture_git(
            Path::new("/src"),
            &["commit", "-q", "--allow-empty", "-m", "case"],
        );
    };
    // A push of a branch of the case's prefix creates its reflog.
    let push_creates = |what: &str, new: &str| {
        assert!(!Path::new(new).exists(), "{what}: {new} is there before");
        fixture_git(
            Path::new("/src"),
            &["push", "-q", "/case.git", "HEAD:refs/heads/boneli/case"],
        );
        assert!(Path::new(new).is_file(), "{what}: the push created {new}");
        fixture_git(
            Path::new("/case.git"),
            &["update-ref", "-d", "refs/heads/boneli/case"],
        );
    };
    assert_eq!(case_rule(&outside), Ok(()), "the case alone");

    assert_eq!(fs::metadata("/checkout/notes").expect("stat").nlink(), 1);
    bind("/checkout/notes", reflog);
    assert_eq!(case_rule(&outside), refused, "a file over the reflog");
    commit();
    push_main("/case.git");
    let notes = fs::read("/checkout/notes").expect("read");
    assert!(
        notes.len() > 6 && notes.starts_with(b"notes\n"),
        "the push appended to the file of the checkout"
    );
    off(reflog);
    assert_eq!(case_rule(&outside), Ok(()), "the file taken off");

    bind("/checkout/docs", heads);
    assert_eq!(
        case_rule(&outside),
        refused,
        "a folder over logs/refs/heads"
    );
    push_creates("a folder", "/checkout/docs/boneli/case");
    off(heads);
    assert_eq!(case_rule(&outside), Ok(()), "the folder taken off");

    // From here on `logs/refs/heads` is a link.
    fs::rename(heads, "/heads").expect("mv");
    let link = |target: &str| {
        let _ = fs::remove_file(heads);
        symlink(target, heads).expect("link");
    };
    for (what, source, at, target, new) in [
        (
            "a link to a bound folder",
            "/checkout/docs",
            "/view",
            "/view",
            "/checkout/docs/boneli/case",
        ),
        (
            "a link through a mount of the checkout",
            "/checkout",
            "/view",
            "/view/docs",
            "/checkout/docs/boneli/case",
        ),
        (
            "a link to a folder shown in the checkout",
            "/hold",
            "/checkout/shared",
            "/hold",
            "/checkout/shared/boneli/case",
        ),
        (
            "a link above a folder shown in the checkout",
            "/hold/boneli",
            "/checkout/shared",
            "/hold",
            "/checkout/shared/case",
        ),
    ] {
        // Deleting the branch of the row before removes its empty folders.
        for dir in ["/view/docs", "/hold/boneli"] {
            fs::create_dir_all(dir).expect("mkdir");
        }
        let _ = fs::remove_dir_all("/checkout/docs/boneli");
        link(target);
        assert_eq!(case_rule(&outside), Ok(()), "{what}: before");
        bind(source, at);
        assert_eq!(case_rule(&outside), refused, "{what}");
        push_creates(what, new);
        off(at);
        assert_eq!(case_rule(&outside), Ok(()), "{what}: taken off");
    }
    fs::remove_file(heads).expect("rm");
    fs::rename("/heads", heads).expect("mv back");

    // The case beneath a bound folder: its path lies outside.
    fixture_git(
        Path::new("/"),
        &["init", "-q", "--bare", "--template=", "/checkout/in/x.git"],
    );
    fixture_git(
        Path::new("/"),
        &["init", "-q", "--bare", "--template=", "/plain/x.git"],
    );
    let beneath = || {
        repository_rule(
            &host_git(),
            &RepoUrl::new(String::from("file:///view/x.git")),
            &outside,
        )
        .map(|_| ())
    };
    bind("/checkout/in", "/view");
    assert_eq!(beneath(), refused, "the case beneath a bound folder");
    off("/view");
    bind("/plain", "/view");
    assert_eq!(beneath(), Ok(()), "beneath a folder beside the checkout");
    off("/view");

    // A file outside with a hard link in the case, bound over a file of
    // the checkout.
    fs::write("/log", b"").expect("write");
    let left = "/case.git/logs/refs/heads/left";
    fs::hard_link("/log", left).expect("ln");
    assert_eq!(case_rule(&outside), Ok(()), "a second name outside");
    bind("/log", "/checkout/notes");
    assert_eq!(
        case_rule(&outside),
        Err(RepoRule::SharesFile),
        "shown inside"
    );
    commit();
    fixture_git(
        Path::new("/src"),
        &["push", "-q", "/case.git", "HEAD:refs/heads/left"],
    );
    assert!(
        !fs::read("/checkout/notes").expect("read").is_empty(),
        "the push wrote what the checkout shows"
    );
    off("/checkout/notes");
    assert_eq!(case_rule(&outside), Ok(()), "taken off");
}

/// A folder of the case that is also bind-mounted over its
/// `logs/refs/heads` is judged from both places (ADR-127 D2). It holds a
/// relative link that leads to a harmless folder of the case from its own
/// place, and into the checkout, or into this repository's git directory,
/// from the mount. The mount table shows the case itself there. Whichever
/// place the walk lists first, the case is refused: each row is run with
/// the folder made before and after `logs`, and the test requires that the
/// two were listed in both orders. In one row `logs/refs/heads` is a link
/// to the folder the mount is on: the mount of the target counts, not the
/// link's. The premise is measured by a push, and without the mount the
/// case passes. Last, a case mounted beneath itself, twice, ends the walk.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_folder_shown_at_two_places_of_the_case_is_judged_from_both() {
    if !in_own_root("case::files::a_folder_shown_at_two_places_of_the_case_is_judged_from_both") {
        return;
    }
    let outside = two_repositories();
    fs::create_dir("/view").expect("mkdir");
    let tree = ("checkout/docs", RepoRule::LeadsIntoWorkingTree);
    let git = ("repo.git/held", RepoRule::ThisRepository);
    for (name, linked, (into, expected)) in [
        ("tree", false, tree),
        ("git", false, git),
        ("link", true, tree),
    ] {
        let led = Path::new("/").join(into);
        fs::create_dir_all(&led).expect("mkdir");
        let mut hold_first = Vec::new();
        for made in [
            ["a/b/c/hold", "logs/refs/heads"],
            ["logs/refs/heads", "a/b/c/hold"],
        ] {
            let case = format!("/{name}-{}.git", hold_first.len());
            let case = Path::new(&case);
            fixture_git(
                Path::new("/"),
                &[
                    "init",
                    "-q",
                    "--bare",
                    "--template=",
                    &case.display().to_string(),
                ],
            );
            fixture_git(case, &["config", "core.logAllRefUpdates", "always"]);
            for dir in made {
                fs::create_dir_all(case.join(dir)).expect("mkdir");
            }
            // `<case>/<into>` from `hold`, `/<into>` from `heads`.
            fs::create_dir_all(case.join(into)).expect("mkdir");
            let (hold, heads) = (case.join("a/b/c/hold"), case.join("logs/refs/heads"));
            symlink(Path::new("../../../..").join(into), hold.join("boneli")).expect("link");
            let mut at = heads.display().to_string();
            if linked {
                at = String::from("/view");
                fs::remove_dir(&heads).expect("rmdir");
                symlink(&at, &heads).expect("link");
            }
            let mut listed = Vec::new();
            let mut rule = || {
                listed.clear();
                repository_rule_watched(
                    &host_git(),
                    &RepoUrl::new(format!("file://{}", case.display())),
                    &outside,
                    &mut |step, path| {
                        if step == WalkStep::List && (path == hold || path == heads) {
                            listed.push(path.to_path_buf());
                        }
                    },
                )
                .map(|_| ())
            };
            assert_eq!(rule(), Ok(()), "{name}, {made:?}: no mount");
            run("mount", &["--bind", &hold.display().to_string(), &at]);
            let got = rule();
            hold_first.push(listed.first() == Some(&hold));
            assert_eq!(got, Err(expected), "{name}, {made:?}");
            fixture_git(
                Path::new("/src"),
                &[
                    "push",
                    "-q",
                    &case.display().to_string(),
                    "HEAD:refs/heads/boneli/case",
                ],
            );
            let new = led.join("case");
            assert!(new.is_file(), "the push created {}", new.display());
            fs::remove_file(new).expect("rm");
            run("umount", &[&at]);
        }
        hold_first.sort_unstable();
        assert_eq!(hold_first, [false, true], "{name}: both listing orders");
    }

    fs::create_dir_all("/case.git/x/y").expect("mkdir");
    for at in ["/case.git/x", "/case.git/x/x/y"] {
        run("mount", &["--rbind", "/case.git", at]);
    }
    assert_eq!(case_rule(&outside), Ok(()), "a case beneath itself");
}

/// A case with a folder of the checkout bind-mounted into its own working
/// tree is refused once a push may write that tree (#453, ADR-131), and
/// the push then creates a file in the checkout. Without `updateInstead`
/// it passes: the rule does not look at the case's working tree.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_folder_bound_into_the_cases_own_working_tree_is_refused() {
    if !in_own_root("case::files::a_folder_bound_into_the_cases_own_working_tree_is_refused") {
        return;
    }
    let outside = two_repositories();
    let init = ["init", "-q", "--template=", "-b", "boneli/case", "/wcase"];
    fixture_git(Path::new("/"), &init);
    for dir in ["/wcase/sub", "/checkout/docs", "/src/sub"] {
        fs::create_dir_all(dir).expect("mkdir");
    }
    run("mount", &["--bind", "/checkout/docs", "/wcase/sub"]);
    let rule = || {
        let url = RepoUrl::new(String::from("file:///wcase"));
        repository_rule(&host_git(), &url, &outside).map(|_| ())
    };
    assert_eq!(rule(), Ok(()), "without the value");
    fixture_git(
        Path::new("/wcase"),
        &["config", "receive.denyCurrentBranch", "updateInstead"],
    );
    assert_eq!(rule(), Err(RepoRule::PushUpdatesWorkingTree));

    fs::write("/src/sub/case", b"case\n").expect("write");
    fixture_git(Path::new("/src"), &["add", "sub/case"]);
    fixture_git(Path::new("/src"), &["commit", "-q", "-m", "case"]);
    assert!(!Path::new("/checkout/docs/case").exists(), "there before");
    fixture_git(
        Path::new("/src"),
        &["push", "-q", "/wcase", "HEAD:refs/heads/boneli/case"],
    );
    assert!(
        Path::new("/checkout/docs/case").is_file(),
        "the push wrote into the checkout"
    );
}

/// Files of this repository that vanish while the rule reads them refuse
/// no case (#418, ADR-120 D3): 50 calls while a thread creates and removes
/// 20 files in its `refs/heads` without a pause, as its other git
/// processes do more slowly. Taking a vanished file here as unreadable
/// would refuse some of them.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn vanishing_files_of_this_repository_refuse_no_case() {
    if !in_own_root("case::files::vanishing_files_of_this_repository_refuse_no_case") {
        return;
    }
    let outside = two_repositories();
    let stop = Arc::new(AtomicBool::new(false));
    let churn = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let files: Vec<String> = (0..20)
                .map(|n| format!("/repo.git/refs/heads/x{n}"))
                .collect();
            let mut rounds = 0_u64;
            while !stop.load(Ordering::Relaxed) {
                for file in &files {
                    fs::write(file, b"").expect("create");
                }
                for file in &files {
                    fs::remove_file(file).expect("rm");
                }
                rounds += 1;
            }
            rounds
        })
    };
    let refused: Vec<RepoRule> = (0..50).filter_map(|_| case_rule(&outside).err()).collect();
    stop.store(true, Ordering::Relaxed);
    let rounds = churn.join().expect("the churn thread");
    println!("case files: 50 rule calls beside {rounds} rounds of 20 files");
    assert!(rounds > 0, "no file churned");
    assert!(refused.is_empty(), "refused: {refused:?}");
}
