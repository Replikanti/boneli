//! The case repository rule (`boneli_git_cli::case_repository`; ADR-100
//! D11, ADR-113, ADR-117, ADR-120) on real repositories: the case path
//! itself, what git resolves at it, every path a push writes through, and
//! single files shared with this repository's git directories. The rule on
//! bind mounts is `case::files::` of `boneli-acceptance`, which needs a
//! mount namespace.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use boneli_app::{BranchName, CommitInfo, Git, RepoUrl};
use boneli_domain::CommitSha;
use boneli_git_cli::case_repository::{
    self, MAX_WALKED_DIRS, NoAnswer, Outside, RepoRule, Unreadable, WALK_ATTEMPTS, WalkStep,
    WritePaths, directory_ids, tree_has_file,
};
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_sys::places::TABLE_OVERRIDE;

use crate::support::{
    failed, fgit as fixture_git, host_git, write_executable, write_receive_pack_filter,
};

// ------------------------------------------------------------ helpers

/// A directory of mode 0700, removed on drop, in the runtime directory
/// (`XDG_RUNTIME_DIR`) or else the temporary directory: outside this
/// repository's checkout, whose `.git` git would find from a directory
/// under `CARGO_TARGET_TMPDIR`. `tag` is unique in this file.
struct Scratch(PathBuf);

impl Scratch {
    fn private(tag: &str) -> Scratch {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("git-case-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("create the scratch directory");
        Scratch(dir)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A case set and a work directory, and a checkout and a target directory
/// they lie outside of.
struct Dirs {
    base: Scratch,
    checkout: Scratch,
    target: Scratch,
    cases: PathBuf,
    work: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let base = Scratch::private(tag);
        let made = |name: &str| {
            let dir = base.path(name);
            fs::create_dir(&dir).expect("mkdir");
            dir.canonicalize().expect("resolve")
        };
        let (cases, work) = (made("cases"), made("work"));
        Dirs {
            base,
            checkout: Scratch::private(&format!("{tag}-checkout")),
            target: Scratch::private(&format!("{tag}-target")),
            cases,
            work,
        }
    }

    /// What a case built from `checkout` must lie outside of.
    fn outside(&self, checkout: &Path) -> Outside {
        Outside::of(
            &host_git(),
            checkout,
            &self.target.path(""),
            &self.cases,
            &self.work,
        )
        .expect("this repository's directories")
    }
}

// The rule and what it asks git, with the test's own git.

fn repository_rule(url: &RepoUrl, outside: &Outside) -> Result<PathBuf, RepoRule> {
    case_repository::repository_rule(&host_git(), url, outside)
}

fn repository_rule_watched(
    url: &RepoUrl,
    outside: &Outside,
    at: &mut dyn FnMut(WalkStep, &Path),
) -> Result<PathBuf, RepoRule> {
    case_repository::repository_rule_watched(&host_git(), url, outside, at)
}

fn git_dirs(checkout: &Path) -> Result<Vec<PathBuf>, &'static str> {
    case_repository::git_dirs(&host_git(), checkout)
}

fn working_trees(checkout: &Path) -> Result<Vec<PathBuf>, &'static str> {
    case_repository::working_trees(&host_git(), checkout)
}

fn working_tree_root(dir: &Path) -> Result<Option<PathBuf>, &'static str> {
    case_repository::working_tree_root(&host_git(), dir)
}

fn case_git_dirs(dir: &Path) -> Option<Vec<PathBuf>> {
    case_repository::case_git_dirs(&host_git(), dir)
}

// ------------------------------------------------------------ the rule

#[test]
fn case_repository_must_be_a_local_file_url() {
    let dirs = Dirs::new("case-repo");
    let outside = dirs.outside(&dirs.checkout.path(""));
    let git = |dir: &Path| {
        fs::create_dir_all(dir).expect("mkdir");
        fixture_git(dir, &["init", "-q"]);
    };
    let repo = dirs.base.path("repo");
    git(&repo);
    let bare = dirs.base.path("bare.git");
    fs::create_dir(&bare).expect("mkdir");
    fixture_git(&bare, &["init", "-q", "--bare"]);
    // A `.git` git reads no repository from: its git directory cannot be
    // judged, so it is refused.
    let empty = dirs.base.path("empty");
    fs::create_dir_all(empty.join(".git")).expect("an empty .git");
    let url = |text: String| RepoUrl::new(text);
    let check = |text: String| repository_rule(&url(text), &outside);
    assert!(check(format!("file://{}", repo.display())).is_ok());
    assert!(check(format!("file://{}", bare.display())).is_ok());
    assert_eq!(
        check(format!("file://{}", empty.display())),
        Err(RepoRule::GitDirUnresolved)
    );
    // A repository of another user: the same one, read as if the user's
    // uid were one more than its owner's.
    let mut other = outside.clone();
    other.uid = outside.uid.map(|u| u + 1);
    assert_eq!(
        repository_rule(&url(format!("file://{}", repo.display())), &other),
        Err(RepoRule::OtherOwner)
    );
    for (text, expected) in [
        (
            String::from("https://git.example.org/acme/ledger.git"),
            RepoRule::NotFileUrl,
        ),
        (String::from("file://host/x"), RepoRule::NotFileUrl),
        (String::from("file:relative"), RepoRule::NotFileUrl),
        (format!("{}", repo.display()), RepoRule::NotFileUrl),
        (
            format!("file://{}", dirs.base.path("missing").display()),
            RepoRule::Missing,
        ),
        (
            format!("file://{}", dirs.base.path("").display()),
            RepoRule::NotGit,
        ),
    ] {
        assert_eq!(check(text.clone()), Err(expected), "{text}");
    }
    for (dir, expected) in [
        (dirs.target.path("repo"), RepoRule::InsideTarget),
        (dirs.checkout.path("repo"), RepoRule::InsideWorkingTree),
        (dirs.cases.join(".repo"), RepoRule::InsideCaseSet),
        (dirs.work.join("repo"), RepoRule::InsideWork),
    ] {
        git(&dir);
        assert_eq!(
            check(format!("file://{}", dir.display())),
            Err(expected),
            "{expected:?}"
        );
    }
    // The target directory lies in the checkout as a rule: a case there
    // is named by it, not by the working tree nor by where its own git
    // directory lies (#445).
    let mut usual = outside.clone();
    usual.target = dirs.checkout.path("target");
    let built = usual.target.join("repo");
    git(&built);
    assert_eq!(
        repository_rule(&url(format!("file://{}", built.display())), &usual),
        Err(RepoRule::InsideTarget)
    );
    // Every rule has a fixed name of its own.
    let mut names: Vec<&str> = Vec::new();
    for rule in [
        RepoRule::NotFileUrl,
        RepoRule::PercentInUrl,
        RepoRule::Missing,
        RepoRule::NotGit,
        RepoRule::OtherOwner,
        RepoRule::ThisRepository,
        RepoRule::SharesFile,
        RepoRule::LeadsIntoWorkingTree,
        RepoRule::TreesUncompared,
        RepoRule::GitDirUnresolved,
        RepoRule::GitDirUnreadable,
        RepoRule::RefStoreNamed,
        RepoRule::PushUpdatesWorkingTree,
        RepoRule::InsideTarget,
        RepoRule::InsideWorkingTree,
        RepoRule::InsideCaseSet,
        RepoRule::InsideWork,
    ] {
        assert!(!names.contains(&rule.name()), "{rule:?}");
        names.push(rule.name());
    }
}

/// A case repository is refused when the case path, a directory above it,
/// or the git or common directory git resolves at it is one of the git
/// directories `git rev-parse` gives from this checkout or beneath one,
/// compared by device and inode. Checkouts: a plain clone, a linked
/// worktree, a worktree of a bare clone, a separate git directory.
/// Case paths: the git directory itself, a repository inside
/// it, a link to it, and four that only git's own resolution tells: a
/// `.git` gitfile and a `.git` link to it, a directory whose `commondir`
/// names it, and a linked worktree moved with `mv` (finding 3 of review
/// run 1, finding 1 of review run 2).
#[test]
fn case_repository_is_never_this_repositorys_git_directory() {
    let dirs = Dirs::new("this-repo");
    let layouts = Scratch::private("this-repo-layouts");
    let root = layouts.path("");
    let git = |cwd: &Path, args: &[&str]| {
        fixture_git(cwd, args);
    };
    git(&root, &["init", "-q", "plain"]);
    git(
        &root.join("plain"),
        &["commit", "-q", "--allow-empty", "-m", "base"],
    );
    git(&root.join("plain"), &["worktree", "add", "-q", "../linked"]);
    git(&root, &["clone", "-q", "--bare", "plain", "bare.git"]);
    git(&root.join("bare.git"), &["worktree", "add", "-q", "../bw"]);
    git(&root, &["init", "-q", "--bare", "bare.git/inner.git"]);
    git(
        &root,
        &["init", "-q", "--separate-git-dir", "sep.git", "sep"],
    );
    git(&root, &["init", "-q", "--bare", "other.git"]);
    fs::create_dir(root.join("plainwd")).expect("a directory without .git");
    symlink(root.join("bare.git"), root.join("alias.git")).expect("a link");
    // The forms only git's resolution at the case path tells.
    let plain_git = root.join("plain/.git");
    fs::create_dir(root.join("pointer")).expect("mkdir");
    fs::write(
        root.join("pointer/.git"),
        format!("gitdir: {}\n", plain_git.display()),
    )
    .expect("a gitfile");
    fs::create_dir(root.join("linkwd")).expect("mkdir");
    symlink(&plain_git, root.join("linkwd/.git")).expect("a .git link");
    fs::create_dir_all(root.join("cd.git/objects")).expect("mkdir");
    fs::write(root.join("cd.git/HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
    fs::write(
        root.join("cd.git/commondir"),
        format!("{}\n", plain_git.display()),
    )
    .expect("commondir");
    git(&root.join("plain"), &["worktree", "add", "-q", "../wt"]);
    fs::rename(root.join("wt"), root.join("moved")).expect("mv");
    let url = |dir: &str| RepoUrl::new(format!("file://{}", root.join(dir).display()));
    for (checkout, case) in [
        ("plain", "plain/.git"),
        ("linked", "plain/.git"),
        ("bw", "bare.git"),
        ("bw", "bare.git/inner.git"),
        ("bw", "alias.git"),
        ("plain", "pointer"),
        ("plain", "linkwd"),
        ("plain", "cd.git"),
        ("plain", "moved"),
        ("sep", "sep.git"),
    ] {
        let outside = dirs.outside(&root.join(checkout));
        assert_eq!(
            repository_rule(&url(case), &outside),
            Err(RepoRule::ThisRepository),
            "{checkout} with {case}"
        );
        assert!(
            repository_rule(&url("other.git"), &outside).is_ok(),
            "{checkout}: another repository passes"
        );
    }
    // A checkout git finds no repository from has no git directory; one
    // with a `.git` git cannot read refuses the build.
    assert_eq!(git_dirs(&root.join("plainwd")), Ok(Vec::new()));
    fs::write(root.join("plainwd/.git"), b"not a gitdir line\n").expect(".git");
    assert!(git_dirs(&root.join("plainwd")).is_err());
    assert!(git_dirs(&root.join("missing")).is_err());
}

/// A fixture of "this repository" for the write-path rule (#407,
/// ADR-113): a plain clone `this` with one commit, its refs packed once
/// so it has a `packed-refs`, and a clone `src` of it to push from. The
/// rule's other inputs come from `dirs`.
struct ThisRepo {
    dirs: Dirs,
    _layouts: Scratch,
    root: PathBuf,
    outside: Outside,
}

impl ThisRepo {
    fn new(tag: &str) -> ThisRepo {
        let dirs = Dirs::new(tag);
        let layouts = Scratch::private(&format!("{tag}-layouts"));
        let root = layouts.path("");
        fixture_git(&root, &["init", "-q", "this"]);
        fixture_git(
            &root.join("this"),
            &["commit", "-q", "--allow-empty", "-m", "base"],
        );
        fixture_git(&root.join("this"), &["pack-refs", "--all"]);
        assert!(root.join("this/.git/packed-refs").is_file(), "packed-refs");
        fixture_git(&root, &["clone", "-q", "this", "src"]);
        fixture_git(
            &root.join("src"),
            &["commit", "-q", "--allow-empty", "-m", "case"],
        );
        let outside = dirs.outside(&root.join("this"));
        ThisRepo {
            dirs,
            _layouts: layouts,
            root,
            outside,
        }
    }

    /// `this`'s git directory, joined with `rel`.
    fn git(&self, rel: &str) -> PathBuf {
        self.root.join("this/.git").join(rel)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// The rule on the case path `rel`, after checking that git itself
    /// resolves a git directory there, so the layout is one a push takes
    /// and a refusal is the new rule's, not `GitDirUnresolved`.
    fn rule(&self, rel: &str) -> Result<PathBuf, RepoRule> {
        self.watched(rel, &mut |_, _| {})
    }

    /// [`ThisRepo::rule`], with `at` told each step of the case-side walk
    /// just before its system call (#417).
    fn watched(&self, rel: &str, at: &mut dyn FnMut(WalkStep, &Path)) -> Result<PathBuf, RepoRule> {
        let dir = self.path(rel);
        assert!(case_git_dirs(&dir).is_some(), "git resolves {rel}");
        repository_rule_watched(
            &RepoUrl::new(format!("file://{}", dir.display())),
            &self.outside,
            at,
        )
    }

    /// A bare repository at `rel` made by `git init --bare`.
    fn bare(&self, rel: &str) -> PathBuf {
        fixture_git(&self.root, &["init", "-q", "--bare", rel]);
        self.path(rel)
    }

    /// Pushes `src`'s HEAD to the branch `branch` of the case path `rel`.
    fn push(&self, rel: &str, branch: &str) {
        let target = self.path(rel);
        fixture_git(
            &self.path("src"),
            &[
                "push",
                "-q",
                &target.display().to_string(),
                &format!("HEAD:refs/heads/{branch}"),
            ],
        );
    }

    /// `this`'s refs as git lists them.
    fn refs(&self) -> String {
        fixture_git(
            &self.path("this"),
            &["for-each-ref", "--format=%(refname) %(objectname)"],
        )
    }

    /// Path, type and size of everything beneath `this`'s git directory,
    /// sorted; no times, which a read changes.
    fn listing(&self) -> Vec<(PathBuf, String, u64)> {
        let mut out = Vec::new();
        let mut stack = vec![self.git("")];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("list").flatten() {
                let meta = entry.path().symlink_metadata().expect("lstat");
                let kind = if meta.is_dir() {
                    stack.push(entry.path());
                    "dir"
                } else if meta.is_symlink() {
                    "link"
                } else {
                    "file"
                };
                let size = if meta.is_dir() { 0 } else { meta.len() };
                out.push((entry.path(), kind.to_owned(), size));
            }
        }
        out.sort();
        out
    }
}

/// The premise of the write-path rule (#407, ADR-113 D1): git's
/// `contrib/workdir/git-new-workdir` layout, built by hand as the script
/// builds it (`.git` a real directory with its own `HEAD`, links for
/// `refs`, `objects`, `logs/refs`, `packed-refs`, `info`, `hooks` and
/// `config`), really writes a push into this repository: the branch and
/// its reflog line appear there. If git ever stops doing so, this test
/// fails and the rule's reason with it.
#[test]
fn new_workdir_layout_really_writes_into_this_repository() {
    let this = ThisRepo::new("newwd-premise");
    new_workdir(&this, "nw");
    this.push("nw", "boneli/case-c1-base");
    assert!(
        this.refs().contains("refs/heads/boneli/case-c1-base"),
        "the push wrote the branch into this repository"
    );
    assert!(
        this.git("logs/refs/heads/boneli/case-c1-base").is_file(),
        "and its reflog"
    );
}

/// Builds git-new-workdir's layout of `this` at `rel`.
fn new_workdir(this: &ThisRepo, rel: &str) {
    let git = this.path(rel).join(".git");
    fs::create_dir_all(git.join("logs")).expect("mkdir");
    for name in [
        "refs",
        "objects",
        "logs/refs",
        "packed-refs",
        "info",
        "hooks",
        "config",
    ] {
        symlink(this.git(name), git.join(name)).expect("a link");
    }
    fs::copy(this.git("HEAD"), git.join("HEAD")).expect("HEAD");
}

/// A case repository whose git directories share a directory with this
/// repository's is refused (#407, ADR-113 D1): the whole
/// git-new-workdir layout, each of the three linked alone, a link one
/// level down (`refs/heads`, `objects/pack`, a fan-out directory), a
/// chain of links and a reflog file linked into this repository. Each
/// passed the rule before #407. A repository with its own store, and a
/// `git clone --shared` of another repository, pass.
#[test]
fn case_repository_sharing_refs_or_objects_is_refused() {
    let this = ThisRepo::new("write-paths");
    new_workdir(&this, "nw");
    // `refs` alone: a push writes the branch into this repository.
    let refs_only = this.bare("refs-only.git");
    fs::remove_dir_all(refs_only.join("refs")).expect("rm refs");
    symlink(this.git("refs"), refs_only.join("refs")).expect("link");
    // `objects` alone: a push writes the private case tree there.
    let objects_only = this.bare("objects-only.git");
    fs::remove_dir_all(objects_only.join("objects")).expect("rm objects");
    symlink(this.git("objects"), objects_only.join("objects")).expect("link");
    // `logs/refs` alone in a non-bare repository, whose reflog is on.
    fixture_git(&this.root, &["init", "-q", "logs-only"]);
    let logs = this.path("logs-only/.git/logs");
    let _ = fs::remove_dir_all(&logs);
    fs::create_dir(&logs).expect("mkdir logs");
    symlink(this.git("logs/refs"), logs.join("refs")).expect("link");
    // One level down.
    let heads = this.bare("heads.git");
    fs::remove_dir_all(heads.join("refs/heads")).expect("rm heads");
    symlink(this.git("refs/heads"), heads.join("refs/heads")).expect("link");
    let pack = this.bare("pack.git");
    fs::remove_dir_all(pack.join("objects/pack")).expect("rm pack");
    symlink(this.git("objects/pack"), pack.join("objects/pack")).expect("link");
    let fan_out = fs::read_dir(this.git("objects"))
        .expect("list objects")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.len() == 2 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("a loose object's fan-out directory");
    let fan = this.bare("fan.git");
    symlink(
        this.git(&format!("objects/{fan_out}")),
        fan.join("objects").join(&fan_out),
    )
    .expect("link");
    // A chain: `refs` leads elsewhere, whose `heads` leads here.
    let elsewhere = this.path("elsewhere/r");
    fs::create_dir_all(elsewhere.join("tags")).expect("mkdir");
    symlink(this.git("refs/heads"), elsewhere.join("heads")).expect("link");
    let chain = this.bare("chain.git");
    fs::remove_dir_all(chain.join("refs")).expect("rm refs");
    symlink(&elsewhere, chain.join("refs")).expect("link");
    // A reflog file linked into this repository's: git appends through
    // the link (measured, ADR-113 D3).
    fixture_git(&this.root, &["init", "-q", "logfile"]);
    let heads_log = this.path("logfile/.git/logs/refs/heads");
    fs::create_dir_all(&heads_log).expect("mkdir");
    fs::write(this.git("logs/refs/heads/kept"), b"").expect("a reflog");
    symlink(this.git("logs/refs/heads/kept"), heads_log.join("main")).expect("link");
    // A reftable store moved into this repository's git directory, beside
    // the names a push writes into there, and linked back (review run 1
    // of PR #411, finding 2).
    fixture_git(
        &this.root,
        &["init", "-q", "--bare", "--ref-format=reftable", "table.git"],
    );
    fs::rename(this.path("table.git/reftable"), this.git("moved-table")).expect("mv");
    symlink(this.git("moved-table"), this.path("table.git/reftable")).expect("link");
    // `refs` linked to a folder of this repository's `info/`, which no
    // push of this repository writes.
    let info = this.bare("info.git");
    fs::create_dir_all(this.git("info/case-refs/heads")).expect("mkdir");
    fs::remove_dir_all(info.join("refs")).expect("rm refs");
    symlink(this.git("info/case-refs"), info.join("refs")).expect("link");
    // `info` alone linked to this repository's: `git gc` in the case,
    // which a push may start (`receive.autogc`), writes the branch and its
    // commit into this repository's `info/refs` (review run 2 of PR #411,
    // finding 1; the premise is checked below).
    let server_info = this.bare("server-info.git");
    fs::remove_dir_all(server_info.join("info")).expect("rm info");
    symlink(this.git("info"), server_info.join("info")).expect("link");
    for case in [
        "server-info.git",
        "table.git",
        "info.git",
        "nw",
        "refs-only.git",
        "objects-only.git",
        "logs-only",
        "heads.git",
        "pack.git",
        "fan.git",
        "chain.git",
        "logfile",
    ] {
        assert_eq!(this.rule(case), Err(RepoRule::ThisRepository), "{case}");
    }
    // Repositories with stores of their own pass: a plain clone of
    // another repository and a `--shared` clone of it, whose alternates
    // name the other's objects, not this repository's.
    fixture_git(&this.root, &["init", "-q", "--bare", "other.git"]);
    fixture_git(
        &this.root,
        &["clone", "-q", "--shared", "other.git", "shared"],
    );
    fixture_git(&this.root, &["clone", "-q", "src", "plain"]);
    for case in ["other.git", "shared", "plain"] {
        assert!(this.rule(case).is_ok(), "{case}");
    }
    this.push("server-info.git", "boneli/case-c1-base");
    fixture_git(&server_info, &["gc", "-q"]);
    let written = fs::read_to_string(this.git("info/refs")).expect("info/refs");
    assert!(
        written.contains("refs/heads/boneli/case-c1-base"),
        "gc in the case wrote its branch into this repository's info/refs"
    );
}

/// `info/alternates` naming this repository's objects is no write path
/// and passes; a `packed-refs` link is one and is refused (#407,
/// ADR-113 D2 and D3). Both premises are measured here on git itself: a
/// push through alternates changes nothing in this repository's git
/// directory, and `git pack-refs --all` in a case whose `packed-refs` is
/// a link writes the case's branches into this repository's.
#[test]
fn case_repository_alternates_pass_and_packed_refs_do_not() {
    let this = ThisRepo::new("alternates");
    let alt = this.bare("alt.git");
    fs::write(
        alt.join("objects/info/alternates"),
        format!("{}\n", this.git("objects").display()),
    )
    .expect("alternates");
    assert!(this.rule("alt.git").is_ok(), "alternates alone pass");
    let (listing, refs) = (this.listing(), this.refs());
    this.push("alt.git", "boneli/case-c1-base");
    assert_eq!(this.listing(), listing, "a push through alternates");
    assert_eq!(this.refs(), refs, "a push through alternates");
    // The same layout with `packed-refs` linked to this repository's.
    let packed = this.bare("packed.git");
    fs::write(
        packed.join("objects/info/alternates"),
        format!("{}\n", this.git("objects").display()),
    )
    .expect("alternates");
    symlink(this.git("packed-refs"), packed.join("packed-refs")).expect("link");
    assert_eq!(this.rule("packed.git"), Err(RepoRule::ThisRepository));
    let before = fs::read(this.git("packed-refs")).expect("read");
    this.push("packed.git", "boneli/case-c1-base");
    assert_eq!(
        fs::read(this.git("packed-refs")).expect("read"),
        before,
        "a create push alone writes a loose ref in the case"
    );
    fixture_git(&packed, &["pack-refs", "--all"]);
    assert!(
        this.refs().contains("refs/heads/boneli/case-c1-base"),
        "pack-refs wrote the case's branch through the link"
    );
}

/// What the rule cannot read is refused, never skipped (#407, ADR-113
/// D4): a dangling link and a link loop beneath `refs`, a dangling
/// `packed-refs` and a dangling `logs`, and a directory it may not list.
/// A missing `refs` or `objects` is git's own refusal first. A link back
/// into the case's own tree is read once and passes.
#[test]
fn case_repository_unreadable_write_paths_are_refused() {
    let this = ThisRepo::new("unreadable");
    let dangling = this.bare("dangling.git");
    symlink(this.path("nowhere"), dangling.join("refs/heads/x")).expect("link");
    let looped = this.bare("loop.git");
    symlink("x", looped.join("refs/heads/x")).expect("link");
    let packed = this.bare("packed.git");
    symlink(this.path("nowhere"), packed.join("packed-refs")).expect("link");
    let logs = this.bare("logs.git");
    symlink(this.path("nowhere"), logs.join("logs")).expect("link");
    for case in ["dangling.git", "loop.git", "packed.git", "logs.git"] {
        assert_eq!(this.rule(case), Err(RepoRule::GitDirUnreadable), "{case}");
    }
    let closed = this.bare("closed.git");
    let heads = closed.join("refs/heads");
    fs::set_permissions(&heads, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    if fs::read_dir(&heads).is_err() {
        let rule = this.rule("closed.git");
        fs::set_permissions(&heads, fs::Permissions::from_mode(0o755)).expect("chmod back");
        assert_eq!(rule, Err(RepoRule::GitDirUnreadable), "a closed directory");
    } else {
        // Root reads it all the same: the row says nothing there.
        fs::set_permissions(&heads, fs::Permissions::from_mode(0o755)).expect("chmod back");
        println!("skipped: the closed directory is readable to this user");
    }
    for (name, gone) in [("no-refs", "refs"), ("no-objects", "objects")] {
        fixture_git(&this.root, &["init", "-q", name]);
        fs::remove_dir_all(this.path(name).join(".git").join(gone)).expect("rm");
        let url = RepoUrl::new(format!("file://{}", this.path(name).display()));
        assert_eq!(
            repository_rule(&url, &this.outside),
            Err(RepoRule::GitDirUnresolved),
            "{name}"
        );
    }
    let back = this.bare("back.git");
    symlink("../refs", back.join("refs/a")).expect("link");
    assert!(this.rule("back.git").is_ok(), "a loop into its own tree");
}

/// Removes `path`: a folder with nothing in it, a file or a link.
fn remove(path: &Path) {
    if path.symlink_metadata().expect("lstat").is_dir() {
        fs::remove_dir(path).expect("rmdir");
    } else {
        fs::remove_file(path).expect("rm");
    }
}

/// An entry of the case's git directory that vanishes while the rule
/// reads it refuses no case (#417, ADR-117 D1): the case is walked again
/// from its roots, and passes. One row per step of the walk, each on a
/// case of its own; the hook removes the entry just before that step's
/// system call, once, as the case's own gc does after a push.
#[test]
fn case_repository_entry_vanishing_during_the_walk_refuses_no_case() {
    let this = ThisRepo::new("vanish");
    let case = |n: usize| {
        let dir = this.bare(&format!("v{n}.git"));
        dir.canonicalize().expect("resolve")
    };
    let empty = |n: usize| {
        let gone = case(n).join("refs/heads/gone");
        fs::create_dir(&gone).expect("mkdir");
        (gone.clone(), vec![gone])
    };
    let link = |n: usize| {
        let gone = case(n).join("refs/heads/gone");
        symlink("../tags", &gone).expect("link");
        (gone.clone(), vec![gone])
    };
    // A reflog linked to a file of the case's own: the step reads the file.
    let reflog = |n: usize| {
        let dir = case(n);
        fs::create_dir_all(dir.join("logs/refs/heads")).expect("mkdir");
        let own = dir.join("logs/own");
        fs::write(&own, b"").expect("a reflog");
        let log = dir.join("logs/refs/heads/main");
        symlink(&own, &log).expect("link");
        (own.clone(), vec![log, own])
    };
    let packed = |n: usize| {
        let file = case(n).join("packed-refs");
        fs::write(&file, b"# pack-refs with: peeled fully-peeled sorted\n").expect("packed-refs");
        (file.clone(), vec![file])
    };
    let loose = |n: usize| {
        let file = case(n).join("refs/heads/gone");
        fs::write(&file, b"").expect("a loose ref");
        (file.clone(), vec![file])
    };
    let rows = [
        ("a folder, listed", WalkStep::List, empty(0)),
        ("a folder, stat", WalkStep::Entry, empty(1)),
        ("a link, stat", WalkStep::Entry, link(2)),
        ("a link, resolved", WalkStep::Target, link(3)),
        ("a linked file", WalkStep::Linked, reflog(4)),
        ("packed-refs", WalkStep::PackedRefs, packed(5)),
        ("a file, stat", WalkStep::File, loose(6)),
    ];
    for (n, (what, step, (path, gone))) in rows.into_iter().enumerate() {
        let (mut fired, mut pauses, mut again) = (0, 0, 0);
        let rule = this.watched(&format!("v{n}.git"), &mut |at, read| {
            if at == step && read == path {
                gone.iter().for_each(|p| remove(p));
                fired += 1;
            } else if at == WalkStep::Pause {
                pauses += 1;
            } else if at == WalkStep::Root && pauses > 0 {
                again += 1;
            }
        });
        assert_eq!(fired, 1, "{what}: the entry vanished at its step");
        assert!(rule.is_ok(), "{what}: {rule:?}");
        assert_eq!(pauses, 1, "{what}: one more walk");
        // A bare case's git directory is its common directory too: two roots.
        assert_eq!(again, 2, "{what}: walked again from the roots");
    }
}

/// A linked worktree of a repository of the case's own at `rel`, whose
/// git directory is not its common directory; gives the git directory.
fn linked_worktree(this: &ThisRepo, rel: &str) -> PathBuf {
    let main = format!("{rel}-main");
    fixture_git(&this.root, &["init", "-q", &main]);
    let main = this.path(&main);
    fixture_git(&main, &["commit", "-q", "--allow-empty", "-m", "own"]);
    let tree = this.path(rel).display().to_string();
    fixture_git(&main, &["worktree", "add", "-q", "--detach", &tree]);
    let dirs = case_git_dirs(&this.path(rel)).expect("git directories");
    assert_ne!(dirs[0], dirs[1], "a git directory of its own");
    dirs[0].clone()
}

/// A folder renamed between its listing and its read is judged under its
/// new name (#417, ADR-117 D1): `refs/heads/a` holds a link to this
/// repository's `refs/heads` and becomes `refs/heads/b` as the walk
/// reads it. Taking `a` as gone would accept the case with the link
/// unread.
#[test]
fn case_repository_renamed_while_walked_is_still_judged() {
    let this = ThisRepo::new("renamed");
    let heads = this.bare("case.git").canonicalize().expect("resolve");
    let (a, b) = (heads.join("refs/heads/a"), heads.join("refs/heads/b"));
    fs::create_dir(&a).expect("mkdir");
    symlink(this.git("refs/heads"), a.join("shared")).expect("link");
    let mut renamed = 0;
    let rule = this.watched("case.git", &mut |at, read| {
        if at == WalkStep::Entry && read == a {
            fs::rename(&a, &b).expect("mv");
            renamed += 1;
        }
    });
    assert_eq!(renamed, 1, "renamed at its step");
    assert_eq!(rule, Err(RepoRule::ThisRepository));
}

/// A case reflog linked to a file this repository does not have yet is
/// refused, after every walk found the link dangling (#417, ADR-117 D2),
/// and never taken as gone. The premise is measured: a push to the case
/// creates that file in this repository's git directory.
#[test]
fn case_repository_dangling_link_into_this_repository_is_refused() {
    let this = ThisRepo::new("dangling-in");
    let case = this.bare("case.git");
    fixture_git(&case, &["config", "core.logAllRefUpdates", "always"]);
    let leaked = this.git("logs/refs/heads/leaked");
    assert!(!leaked.exists(), "not there yet");
    let logs = case.join("logs/refs/heads/boneli");
    fs::create_dir_all(&logs).expect("mkdir");
    symlink(&leaked, logs.join("case-c1-base")).expect("link");
    assert_eq!(this.rule("case.git"), Err(RepoRule::GitDirUnreadable));
    assert!(!leaked.exists(), "the rule wrote nothing");
    this.push("case.git", "boneli/case-c1-base");
    assert!(
        leaked.is_file(),
        "the push created the reflog in this repository through the link"
    );
}

/// Moves `name` of this repository's git directory to `store`, outside of
/// it, and links it back.
fn move_out(this: &ThisRepo, name: &str, store: &Path) {
    fs::create_dir_all(store).expect("mkdir");
    fs::rename(this.git(name), store.join(name)).expect("mv");
    symlink(store.join(name), this.git(name)).expect("link");
}

/// A dangling link of the case into a store outside this repository's git
/// directory that its `refs` or `logs` is a link to, whose folder another
/// session makes while the rule waits to walk again, is refused as this
/// repository's (#417, ADR-117 D1; review run 1 of PR #426, finding 1).
/// The premise is measured: the push then writes into this repository.
/// Either half of the rule is enough here, reading this repository again
/// or judging a folder by its ancestors; the next two tests pin each.
#[test]
fn case_repository_link_into_a_folder_made_here_between_walks_is_refused() {
    for (name, folder) in [("refs", "refs/heads"), ("logs", "logs/refs/heads")] {
        let this = ThisRepo::new(&format!("made-{name}"));
        let store = this.path("store");
        move_out(&this, name, &store);
        let case = this.bare("case.git");
        fixture_git(&case, &["config", "core.logAllRefUpdates", "always"]);
        // The branch made here is read through the case's `refs` link.
        fs::write(
            case.join("objects/info/alternates"),
            format!("{}\n", this.git("objects").display()),
        )
        .expect("alternates");
        let feature = store.join(folder).join("feature");
        fs::create_dir_all(case.join(folder)).expect("mkdir");
        symlink(&feature, case.join(folder).join("boneli")).expect("link");
        assert!(!feature.exists(), "{name}: dangling at the first walk");
        let mut pauses = 0;
        let rule = this.watched("case.git", &mut |at, _| {
            if at == WalkStep::Pause {
                pauses += 1;
                if pauses == 1 {
                    fixture_git(&this.path("this"), &["branch", "feature/x"]);
                    assert!(feature.is_dir(), "{name}: the branch made the folder");
                }
            }
        });
        assert_eq!(rule, Err(RepoRule::ThisRepository), "{name}");
        assert_eq!(pauses, 1, "{name}: judged by the second walk");
        this.push("case.git", "boneli/case-c1-base");
        assert!(
            this.git(folder).join("feature/case-c1-base").is_file(),
            "{name}: the push wrote into this repository"
        );
    }
}

/// A folder made in this repository's outside store after the rule read
/// this repository, before the one walk of the case, is refused by its
/// ancestors: its own identity was not there to read (#417, ADR-117 D1).
/// Reading this repository again per walk does not help here.
#[test]
fn case_repository_link_into_a_folder_made_here_during_the_walk_is_refused() {
    let this = ThisRepo::new("made-during");
    let store = this.path("store");
    move_out(&this, "refs", &store);
    let case = this.bare("case.git");
    let feature = store.join("refs/heads/feature");
    symlink(&feature, case.join("refs/heads/boneli")).expect("link");
    let (mut made, mut pauses) = (0, 0);
    let rule = this.watched("case.git", &mut |at, _| {
        if at == WalkStep::Root && made == 0 {
            fs::create_dir(&feature).expect("mkdir");
            made += 1;
        } else if at == WalkStep::Pause {
            pauses += 1;
        }
    });
    assert_eq!(rule, Err(RepoRule::ThisRepository));
    assert_eq!((made, pauses), (1, 0), "judged by the first walk");
}

/// This repository is read again for every walk of the case (#417,
/// ADR-117 D1): what changed here between two walks and shows in no
/// ancestor read before is refused too. A new link here to a store no
/// earlier read saw, which the case links into, a `packed-refs`
/// written anew here (a new inode) that the case's is, by a hard link as
/// it would be by a bind mount, and a reflog made here that a case's is a
/// hard link of (#418, ADR-120).
#[test]
fn case_repository_is_judged_against_this_repository_as_it_is_now() {
    let this = ThisRepo::new("read-again");
    let case = this.bare("store.git");
    let store = this.path("new-store");
    let link = case.join("refs/heads/boneli");
    symlink(store.join("heads"), &link).expect("link");
    let mut pauses = 0;
    let rule = this.watched("store.git", &mut |at, _| {
        if at == WalkStep::Pause {
            pauses += 1;
            if pauses == 1 {
                fs::create_dir_all(store.join("heads")).expect("mkdir");
                symlink(&store, this.git("refs/moved")).expect("link");
            }
        }
    });
    assert_eq!(rule, Err(RepoRule::ThisRepository), "a new store");
    assert_eq!(pauses, 1, "a new store: judged by the second walk");

    let case = this.bare("packed.git").canonicalize().expect("resolve");
    let gone = case.join("refs/heads/gone");
    fs::create_dir(&gone).expect("mkdir");
    let before = fs::metadata(this.git("packed-refs")).expect("stat").ino();
    let mut pauses = 0;
    let rule = this.watched("packed.git", &mut |at, read| {
        if at == WalkStep::List && read == gone {
            remove(&gone);
        } else if at == WalkStep::Pause {
            pauses += 1;
            let new = this.git("packed-refs.new");
            fs::copy(this.git("packed-refs"), &new).expect("cp");
            fs::rename(&new, this.git("packed-refs")).expect("mv");
            fs::hard_link(this.git("packed-refs"), case.join("packed-refs")).expect("ln");
        }
    });
    let after = fs::metadata(this.git("packed-refs")).expect("stat").ino();
    assert_ne!(before, after, "packed-refs: a new inode");
    assert_eq!(rule, Err(RepoRule::ThisRepository), "packed-refs");
    assert_eq!(pauses, 1, "packed-refs: judged by the second walk");

    let case = this.bare("reflog.git").canonicalize().expect("resolve");
    let gone = case.join("refs/heads/gone");
    fs::create_dir(&gone).expect("mkdir");
    fs::create_dir_all(case.join("logs/refs/heads")).expect("mkdir");
    let new = this.git("logs/refs/heads/new");
    let mut pauses = 0;
    let rule = this.watched("reflog.git", &mut |at, read| {
        if at == WalkStep::List && read == gone {
            remove(&gone);
        } else if at == WalkStep::Pause {
            pauses += 1;
            fs::write(&new, b"").expect("a reflog");
            fs::hard_link(&new, case.join("logs/refs/heads/new")).expect("ln");
        }
    });
    assert_eq!(rule, Err(RepoRule::SharesFile), "a reflog");
    assert_eq!(pauses, 1, "a reflog: judged by the second walk");
}

/// What keeps vanishing, and what stays gone, is refused after exactly
/// [`WALK_ATTEMPTS`] walks (#417, ADR-117 D3): a folder made again before
/// every walk and removed as it is listed, and a git directory moved
/// away. A common directory moved away lacks its `refs` at the second
/// walk, which refuses at once. The first two take at least the 49 pauses
/// of 100 ms: without them the walks are over in milliseconds, before a gc
/// is.
#[test]
fn case_repository_vanishing_for_good_stays_refused() {
    let this = ThisRepo::new("for-good");
    let count = |walks: &mut u32| {
        *walks += 1;
        assert!(*walks <= WALK_ATTEMPTS, "walked past the bound");
    };
    let churned = this.bare("churned.git").canonicalize().expect("resolve");
    let gone = churned.join("refs/heads/gone");
    let pauses = Duration::from_millis(4_900);
    let mut walks = 0;
    let start = Instant::now();
    let rule = this.watched("churned.git", &mut |at, read| {
        if at == WalkStep::Root {
            count(&mut walks);
            fs::create_dir(&gone).expect("mkdir");
        } else if at == WalkStep::List && read == gone {
            remove(&gone);
        }
    });
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable), "a churned folder");
    assert_eq!(walks, WALK_ATTEMPTS, "a churned folder");
    assert!(start.elapsed() >= pauses, "a churned folder: no pauses");

    let git_dir = linked_worktree(&this, "tree");
    let mut walks = 0;
    let start = Instant::now();
    let rule = this.watched("tree", &mut |at, read| {
        if at == WalkStep::Root {
            assert_eq!(read, git_dir, "the git directory is read first");
            count(&mut walks);
            if walks == 1 {
                fs::rename(&git_dir, this.path("away")).expect("mv");
            }
        }
    });
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable), "no git directory");
    assert_eq!(walks, WALK_ATTEMPTS, "no git directory");
    assert!(start.elapsed() >= pauses, "no git directory: no pauses");

    let common = this.bare("common.git").canonicalize().expect("resolve");
    let mut walks = 0;
    let rule = this.watched("common.git", &mut |at, _| {
        if at == WalkStep::Root {
            count(&mut walks);
            fs::rename(&common, this.path("common-away")).expect("mv");
        }
    });
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable), "no common directory");
    assert_eq!(walks, 1, "its refs are missing before the second walk");
    assert_eq!(WALK_ATTEMPTS, 50, "docs/cases.md and ADR-117 D3 name it");
}

/// Only a vanished entry is walked again (#417, ADR-117 D2): a folder
/// that became a file as it is listed (`ENOTDIR`, which root gets too)
/// refuses the case after the one walk.
#[test]
fn case_repository_other_errors_are_not_retried() {
    let this = ThisRepo::new("not-retried");
    let case = this.bare("case.git").canonicalize().expect("resolve");
    let folder = case.join("refs/heads/folder");
    fs::create_dir(&folder).expect("mkdir");
    let (mut walks, mut fired) = (0, 0);
    let rule = this.watched("case.git", &mut |at, read| {
        if at == WalkStep::Root {
            walks += 1;
        } else if at == WalkStep::List && read == folder {
            remove(&folder);
            fs::write(&folder, b"").expect("a file");
            fired += 1;
        }
    });
    assert_eq!(fired, 1, "replaced at its step");
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable));
    assert_eq!(walks, 1, "walked once");
}

/// A case whose configuration names where git keeps its refs is refused
/// (review run 1 of PR #411, finding 1; ADR-113 D6): `extensions.refStorage`
/// with a path moves the ref store with no link anywhere, so the walk of
/// the case's own `refs` sees nothing. Into this repository's git
/// directory, into a folder of it, into a store of the case's own and
/// through an included file: all refused, since any path is. The plain
/// formats pass. The premise is measured: a push to the case naming a
/// folder of this repository writes the branch there.
#[test]
fn case_repository_naming_its_ref_store_is_refused() {
    let this = ThisRepo::new("ref-store");
    let this_git = this.git("").display().to_string();
    let this_git = this_git.trim_end_matches('/');
    let store = |case: &str, value: &str| {
        fixture_git(
            &this.path(case),
            &["config", "core.repositoryformatversion", "1"],
        );
        fixture_git(
            &this.path(case),
            &["config", "extensions.refStorage", value],
        );
    };
    fixture_git(
        &this.root,
        &["clone", "-q", "--bare", "--shared", "this", "here.git"],
    );
    store("here.git", &format!("files://{this_git}"));
    this.bare("info.git");
    store("info.git", &format!("files://{this_git}/info"));
    this.bare("own.git");
    let own = this.path("own-refs");
    fs::create_dir(&own).expect("mkdir");
    store("own.git", &format!("files://{}", own.display()));
    let included = this.bare("included.git");
    fs::write(
        this.path("ref-store.inc"),
        format!("[extensions]\n\trefStorage = files://{this_git}/info\n"),
    )
    .expect("an included file");
    fixture_git(&included, &["config", "core.repositoryformatversion", "1"]);
    fixture_git(
        &included,
        &[
            "config",
            "include.path",
            &this.path("ref-store.inc").display().to_string(),
        ],
    );
    for case in ["here.git", "info.git", "own.git", "included.git"] {
        assert_eq!(this.rule(case), Err(RepoRule::RefStoreNamed), "{case}");
    }
    // The plain formats name no place.
    this.bare("files.git");
    store("files.git", "files");
    fixture_git(
        &this.root,
        &[
            "init",
            "-q",
            "--bare",
            "--ref-format=reftable",
            "reftable.git",
        ],
    );
    for case in ["files.git", "reftable.git"] {
        assert!(this.rule(case).is_ok(), "{case}");
    }
    this.push("info.git", "boneli/case-c1-base");
    assert!(
        this.git("info/refs/heads/boneli/case-c1-base").is_file(),
        "the push wrote the branch into this repository's git directory"
    );
}

/// Ref folders of this repository that vanish while the rule reads them
/// refuse no case (review run 1 of PR #411, finding 3; ADR-113 D4): git
/// removes an emptied ref folder, and every worktree session of this
/// repository shares its common directory. A dangling link in this
/// repository's git directory is read as gone, deterministically; a
/// branch created and deleted under nested folders while the rule runs
/// 200 times must never make it refuse a plain case. The case's own side
/// stays strict (`case_repository_unreadable_write_paths_are_refused`).
#[test]
fn this_repositorys_vanishing_ref_folders_refuse_no_case() {
    let this = ThisRepo::new("vanishing");
    this.bare("plain.git");
    symlink(this.path("nowhere"), this.git("refs/gone")).expect("a dangling link");
    assert!(
        this.rule("plain.git").is_ok(),
        "a dangling link of this repository"
    );
    fs::remove_file(this.git("refs/gone")).expect("rm");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let churn = {
        let stop = std::sync::Arc::clone(&stop);
        let dir = this.path("this");
        std::thread::spawn(move || {
            let mut n = 0_u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let branch = format!("x{n}/y/z");
                fixture_git(&dir, &["branch", &branch]);
                fixture_git(&dir, &["branch", "-D", &branch]);
                n += 1;
            }
            n
        })
    };
    let refused = (0..200).filter(|_| this.rule("plain.git").is_err()).count();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let churned = churn.join().expect("the churn thread");
    assert!(churned > 0, "no branch churned");
    assert_eq!(refused, 0, "refused under {churned} branch churns");
}

/// A folder of this repository's git directory that the rule cannot list
/// refuses every case (ADR-113 D4): only an entry that vanished is taken
/// as gone on this side; any other error is `GitDirUnreadable`, since an
/// unread folder may be the one a case shares (QA of PR #411).
#[test]
fn this_repositorys_unreadable_folder_refuses_every_case() {
    let this = ThisRepo::new("this-closed");
    this.bare("plain.git");
    assert!(this.rule("plain.git").is_ok(), "before");
    let closed = this.git("refs/closed");
    fs::create_dir(&closed).expect("mkdir");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    if fs::read_dir(&closed).is_ok() {
        // Root reads it all the same: the row says nothing there.
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");
        println!("skipped: the closed directory is readable to this user");
        return;
    }
    let rule = this.rule("plain.git");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");
    assert_eq!(rule, Err(RepoRule::GitDirUnreadable));
}

/// The walk stops at its budget of directories: a tree of 4 passes on a
/// budget of 4 and is refused on one of 3 (#407, ADR-113 D5).
#[test]
fn case_repository_walk_is_bounded() {
    let scratch = Scratch::private("walk-budget");
    let tree = scratch.path("tree");
    fs::create_dir_all(tree.join("a/b/c")).expect("mkdir");
    let walk = |budget: usize| {
        let mut seen = WritePaths::default();
        let mut left = budget;
        directory_ids(&tree, &mut seen, &mut left)
    };
    assert!(walk(4).is_ok(), "at the budget");
    assert!(walk(3).is_err(), "over it");
    assert_eq!(
        MAX_WALKED_DIRS, 100_000,
        "docs/cases.md and ADR-113 D5 name it"
    );
}

/// The branch the pushes of the single-file tests create.
const CASE_BRANCH: &str = "boneli/case-c1-base";

/// Hard-links `ours` as the case's reflog of [`CASE_BRANCH`] in the folder
/// `heads`, which stands for `logs/refs/heads`.
fn link_reflog(ours: &Path, heads: &Path) {
    let log = heads.join(CASE_BRANCH);
    fs::create_dir_all(log.parent().expect("a folder")).expect("mkdir");
    fs::hard_link(ours, log).expect("ln");
}

/// A case with a single file of this repository's in its git directories
/// is refused (#418, ADR-120 D1): a left-over reflog that is a hard link of
/// one here; a reflog linked to a file elsewhere that is one; one in a
/// folder beneath the case's `objects/`, or beneath an `objects/` made by
/// hand in a linked worktree's own git directory, that `logs/refs/heads`
/// is a link to; a reflog that is a hard link of `objects/info/packs`
/// here; and `description` alone, which no push writes. Every premise but
/// the last is measured: the push appends its line to the file here. A
/// copy in the place of the link passes, the remedy of `docs/cases.md`.
#[test]
fn case_repository_sharing_a_single_file_is_refused() {
    let this = ThisRepo::new("single-file");
    let ours = this.git("logs/refs/heads/kept");
    fs::write(&ours, b"").expect("a reflog");
    let heads = "logs/refs/heads";
    link_reflog(&ours, &this.bare("reflog.git").join(heads));
    // A link whose target lies in neither repository.
    fs::hard_link(&ours, this.path("elsewhere")).expect("ln");
    let linked = this.bare("linked.git").join(heads).join(CASE_BRANCH);
    fs::create_dir_all(linked.parent().expect("a folder")).expect("mkdir");
    symlink(this.path("elsewhere"), &linked).expect("link");
    // A reflog folder beneath `objects`, whose files are not read there.
    // Two rows: in one the git directory got its `logs` after `objects`,
    // in the other `objects` was moved away and back after `logs`, so
    // that a file system which lists by age gives both orders.
    for (case, objects_newer) in [("beneath.git", false), ("beneath-2.git", true)] {
        let git = this.bare(case);
        link_reflog(&ours, &git.join("objects/l"));
        fs::create_dir_all(git.join("logs/refs")).expect("mkdir");
        symlink("../../objects/l", git.join(heads)).expect("link");
        if objects_newer {
            fs::rename(git.join("objects"), this.path("aside")).expect("mv");
            fs::rename(this.path("aside"), git.join("objects")).expect("mv back");
        }
    }
    // The same in a linked worktree, whose own git directory is not its
    // common one: a folder `objects` there is no object store.
    let own = linked_worktree(&this, "tree");
    let common = case_git_dirs(&this.path("tree")).expect("git directories")[1].clone();
    fs::create_dir(own.join("objects")).expect("mkdir");
    fs::rename(common.join(heads), own.join("objects/l")).expect("mv");
    symlink(own.join("objects/l"), common.join(heads)).expect("link");
    link_reflog(&ours, &own.join("objects/l"));
    // This repository's `objects` counts whole.
    fixture_git(&this.path("this"), &["repack", "-adq"]);
    fixture_git(&this.path("this"), &["update-server-info"]);
    let packs = this.git("objects/info/packs");
    link_reflog(&packs, &this.bare("packs.git").join(heads));
    let rows = [
        ("reflog.git", &ours),
        ("linked.git", &ours),
        ("beneath.git", &ours),
        ("beneath-2.git", &ours),
        ("tree", &ours),
        ("packs.git", &packs),
    ];
    for (case, _) in rows {
        assert_eq!(this.rule(case), Err(RepoRule::SharesFile), "{case}");
    }
    for (case, file) in rows {
        let before = fs::read(file).expect("read");
        this.push(case, CASE_BRANCH);
        let after = fs::read(file).expect("read");
        assert!(
            after.len() > before.len() && after.starts_with(&before),
            "{case}: the push appended to this repository's file"
        );
    }
    // A file no push writes is refused by the same rule, and a copy of it
    // is the case's own.
    let described = this.bare("described.git").join("description");
    fs::write(this.git("description"), b"a repository\n").expect("description");
    let _ = fs::remove_file(&described);
    fs::hard_link(this.git("description"), &described).expect("ln");
    assert_eq!(this.rule("described.git"), Err(RepoRule::SharesFile));
    fs::remove_file(&described).expect("rm");
    fs::copy(this.git("description"), &described).expect("cp");
    assert!(this.rule("described.git").is_ok(), "a copy");
}

/// A file outside both repositories that a link on each side leads to is
/// shared (ADR-120 D1; review run 1 of PR #433, finding 1): a hook, as a
/// git template with a linked hook gives every repository made with it,
/// and a reflog. The hook leaks nothing; the reflog does, which is
/// measured, and the rule tells no names apart. A link of the case's alone
/// passes, and so does the remedy of `docs/cases.md`, the link replaced by
/// a copy of its target.
#[test]
fn case_repository_linked_to_a_file_this_one_links_to_is_refused() {
    let this = ThisRepo::new("same-target");
    let link = |target: &Path, name: PathBuf| {
        fs::create_dir_all(name.parent().expect("a folder")).expect("mkdir");
        let _ = fs::remove_file(&name);
        symlink(target, name).expect("link");
    };
    let script = this.path("shared-hook");
    fs::write(&script, b"#!/bin/sh\nexit 0\n").expect("a hook");
    let hook = this.bare("hook.git").join("hooks/pre-commit");
    link(&script, hook.clone());
    assert!(this.rule("hook.git").is_ok(), "linked by the case alone");
    link(&script, this.git("hooks/pre-commit"));
    assert_eq!(this.rule("hook.git"), Err(RepoRule::SharesFile), "a hook");
    fs::remove_file(&hook).expect("rm");
    fs::copy(&script, &hook).expect("cp");
    assert!(this.rule("hook.git").is_ok(), "a copy of the target");

    let log = this.path("shared-log");
    fs::write(&log, b"").expect("a reflog");
    link(&log, this.git("logs/refs/heads/kept"));
    let heads = this.bare("reflog.git").join("logs/refs/heads");
    link(&log, heads.join(CASE_BRANCH));
    assert_eq!(this.rule("reflog.git"), Err(RepoRule::SharesFile), "reflog");
    this.push("reflog.git", CASE_BRANCH);
    let ours = fs::read(this.git("logs/refs/heads/kept")).expect("read");
    assert!(!ours.is_empty(), "the push appended to this one's reflog");
}

/// Clones of this repository pass (#418, ADR-120 D2): default, which
/// hard-links the files beneath `objects/`, `--bare`, `--shared` and
/// `--reference`, after a repack, a split commit-graph and server info
/// here. The default clone must really share a pack and
/// `objects/info/packs` with this repository, else the test says nothing.
/// A linked worktree of an unrelated repository passes too.
#[test]
fn clones_of_this_repository_pass() {
    let this = ThisRepo::new("clones");
    let dir = this.path("this");
    fixture_git(&dir, &["repack", "-adq"]);
    fixture_git(&dir, &["commit-graph", "write", "--reachable", "--split"]);
    fixture_git(&dir, &["update-server-info"]);
    let clones: [(&str, &[&str]); 4] = [
        ("default", &[]),
        ("bare.git", &["--bare"]),
        ("shared", &["--shared"]),
        ("reference", &["--reference", "this"]),
    ];
    for (rel, options) in clones {
        let mut args = vec!["clone", "-q"];
        args.extend(options);
        args.extend(["this", rel]);
        fixture_git(&this.root, &args);
    }
    let pack = fs::read_dir(this.git("objects/pack"))
        .expect("list")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.ends_with(".pack"))
        .expect("a pack");
    let inode = |path: PathBuf| {
        let meta = fs::metadata(path).expect("stat");
        (meta.dev(), meta.ino())
    };
    for file in [String::from("info/packs"), format!("pack/{pack}")] {
        assert_eq!(
            inode(this.path("default/.git/objects").join(&file)),
            inode(this.git("objects").join(&file)),
            "vacuous: the clone does not share {file}"
        );
    }
    // A default clone whose `objects` is moved out and linked back (QA of
    // PR #433): what lies beneath the link is still its object store.
    fixture_git(&this.root, &["clone", "-q", "this", "moved"]);
    let (objects, store) = (this.path("moved/.git/objects"), this.path("objects-store"));
    fs::rename(&objects, &store).expect("mv");
    symlink(&store, &objects).expect("link");
    assert_eq!(
        inode(store.join("pack").join(&pack)),
        inode(this.git("objects/pack").join(&pack)),
        "vacuous: the store shares no pack"
    );
    linked_worktree(&this, "tree");
    for case in [
        "default",
        "bare.git",
        "shared",
        "reference",
        "moved",
        "tree",
    ] {
        let rule = this.rule(case);
        assert!(rule.is_ok(), "{case}: {rule:?}");
    }
}

/// The folder of a case's branch reflogs.
const HEADS: &str = "logs/refs/heads";

impl ThisRepo {
    /// Commits the file `rel` to `this`; gives its path.
    fn tracked(&self, rel: &str) -> PathBuf {
        let file = self.path("this").join(rel);
        fs::create_dir_all(file.parent().expect("a folder")).expect("mkdir");
        fs::write(&file, b"tracked\n").expect("write");
        fixture_git(&self.path("this"), &["add", rel]);
        fixture_git(&self.path("this"), &["commit", "-q", "-m", "a file"]);
        file
    }

    /// Adds a linked worktree of `this` at `rel` and reads this
    /// repository's directories again.
    fn worktree(&mut self, rel: &str) -> PathBuf {
        let tree = self.path(rel);
        let name = tree.display().to_string();
        fixture_git(
            &self.path("this"),
            &["worktree", "add", "-q", "--detach", &name],
        );
        self.built_from("this");
        tree
    }

    /// The rule of a program built from the checkout `rel`.
    fn built_from(&mut self, rel: &str) {
        self.outside = self.dirs.outside(&self.path(rel));
    }

    /// A bare case that keeps reflogs, with the folder above
    /// [`HEADS`] made.
    fn logging(&self, rel: &str) -> PathBuf {
        let case = self.bare(rel);
        fixture_git(&case, &["config", "core.logAllRefUpdates", "always"]);
        fs::create_dir_all(case.join("logs/refs")).expect("mkdir");
        case
    }

    /// A case whose reflog of [`CASE_BRANCH`] is a link to `target`.
    fn linked_log(&self, rel: &str, target: &Path) {
        let log = self.logging(rel).join(HEADS).join(CASE_BRANCH);
        fs::create_dir_all(log.parent().expect("a folder")).expect("mkdir");
        symlink(target, log).expect("link");
    }

    /// A case whose [`HEADS`] is a link to `target`.
    fn linked_heads(&self, rel: &str, target: &Path) {
        symlink(target, self.logging(rel).join(HEADS)).expect("link");
    }

    /// A push of [`CASE_BRANCH`] to the case `rel` appends to `file`.
    fn push_appends(&self, rel: &str, file: &Path) {
        let before = fs::read(file).expect("read");
        self.push(rel, CASE_BRANCH);
        let after = fs::read(file).expect("read");
        assert!(
            after.len() > before.len() && after.starts_with(&before),
            "{rel}: the push appended to {}",
            file.display()
        );
    }

    /// A push of [`CASE_BRANCH`] to the case `rel` creates the file `new`.
    fn push_creates(&self, rel: &str, new: &Path) {
        assert!(!new.exists(), "{rel}: {} is there before", new.display());
        self.push(rel, CASE_BRANCH);
        assert!(new.is_file(), "{rel}: the push created {}", new.display());
    }
}

/// A case with a link into a working tree of this repository is refused
/// (#445, ADR-127 D1): its reflog a link to a tracked file, and its
/// `logs/refs/heads` a link to a folder, of the main and of a linked
/// worktree, for a program built from either. The premises are measured:
/// the push appends to the file and creates one in the folder.
#[test]
fn case_repository_linked_into_a_working_tree_is_refused() {
    let mut this = ThisRepo::new("into-tree");
    this.tracked("docs/notes.txt");
    this.worktree("wt");
    for from in ["this", "wt"] {
        this.built_from(from);
        for tree in ["this", "wt"] {
            let docs = this.path(tree).join("docs");
            let file = format!("file-{from}-{tree}.git");
            this.linked_log(&file, &docs.join("notes.txt"));
            let folder = format!("folder-{from}-{tree}.git");
            this.linked_heads(&folder, &docs);
            for case in [&file, &folder] {
                assert_eq!(
                    this.rule(case),
                    Err(RepoRule::LeadsIntoWorkingTree),
                    "{case}"
                );
            }
            this.push_appends(&file, &docs.join("notes.txt"));
            this.push_creates(&folder, &docs.join(CASE_BRANCH));
            fs::remove_dir_all(docs.join("boneli")).expect("rm");
        }
    }
}

/// A link to the root of a working tree is refused, and so is one to the
/// folder above a worktree named `boneli` (#445, ADR-127 D1): the case's
/// branch begins with `boneli/`, so the push creates its reflog in that
/// worktree, though the link leads into none. The root of the main one
/// holds the git directory, so it is refused as this repository's, as
/// before.
#[test]
fn case_repository_linked_to_or_above_a_working_tree_is_refused() {
    let mut this = ThisRepo::new("above-tree");
    fs::create_dir(this.path("holder")).expect("mkdir");
    let below = this.worktree("holder/boneli");
    let main = this.path("this");
    this.linked_heads("root.git", &below);
    this.linked_heads("above.git", &this.path("holder"));
    this.linked_heads("main.git", &main);
    for (case, expected) in [
        ("root.git", RepoRule::LeadsIntoWorkingTree),
        ("above.git", RepoRule::LeadsIntoWorkingTree),
        ("main.git", RepoRule::ThisRepository),
    ] {
        assert_eq!(this.rule(case), Err(expected), "{case}");
    }
    this.push_creates("root.git", &below.join(CASE_BRANCH));
    this.push_creates("above.git", &below.join("case-c1-base"));
    this.push_creates("main.git", &main.join(CASE_BRANCH));
}

/// A link that leads beside every working tree passes (#445, criterion
/// 5): into a folder whose name starts with the checkout's, and to a file
/// outside every checkout.
#[test]
fn case_repository_linked_beside_the_working_trees_passes() {
    let mut this = ThisRepo::new("beside-tree");
    this.worktree("wt");
    let other = this.path("this-other");
    fs::create_dir(&other).expect("mkdir");
    this.linked_heads("sibling.git", &other);
    fs::write(this.path("log"), b"").expect("write");
    this.linked_log("file.git", &this.path("log"));
    for case in ["sibling.git", "file.git"] {
        assert_eq!(this.rule(case).err(), None, "{case}");
    }
    this.push_creates("sibling.git", &other.join(CASE_BRANCH));
    this.push_appends("file.git", &this.path("log"));
}

/// A case whose `.git` file names a bare repository in a working tree of
/// this repository is refused (#445): the case path lies outside, the git
/// directory a push writes into does not. One beside the checkout passes.
#[test]
fn case_repository_whose_git_directory_lies_in_a_working_tree_is_refused() {
    let this = ThisRepo::new("git-in-tree");
    for (case, git, expected) in [
        (
            "inside",
            "this/inner.git",
            Some(RepoRule::LeadsIntoWorkingTree),
        ),
        ("beside", "beside.git", None),
    ] {
        let git = this.bare(git);
        fs::create_dir(this.path(case)).expect("mkdir");
        fs::write(
            this.path(case).join(".git"),
            format!("gitdir: {}\n", git.display()),
        )
        .expect("a gitfile");
        assert_eq!(this.rule(case).err(), expected, "{case}");
        this.push_creates(case, &git.join("refs/heads").join(CASE_BRANCH));
    }
}

/// A hard link of a file of a working tree is refused as a shared file
/// (#445, ADR-127 D3): of a tracked file, of an ignored one, of one in a
/// linked worktree, and a link to a third name of one. The premise is
/// measured: the push appends to it. A `cp -a` of the case, the remedy of
/// `docs/cases.md`, passes, and a push to it leaves the file alone.
#[test]
fn case_repository_hard_linked_to_a_working_tree_file_is_refused() {
    let mut this = ThisRepo::new("tree-file");
    let tracked = this.tracked("docs/notes.txt");
    this.tracked(".gitignore");
    let main = this.path("this");
    fs::write(main.join(".gitignore"), b"out/\n").expect("write");
    let ignored = main.join("out/a/log");
    fs::create_dir_all(main.join("out/a")).expect("mkdir");
    fs::write(&ignored, b"built\n").expect("write");
    let listed = fixture_git(&main, &["status", "--porcelain", "--untracked-files=all"]);
    assert!(!listed.contains("out/"), "ignored: {listed}");
    let linked = this.worktree("wt").join("docs/notes.txt");
    let third = this.path("third");
    fs::hard_link(&tracked, &third).expect("ln");
    let hard = [
        ("tracked", &tracked),
        ("ignored", &ignored),
        ("linked", &linked),
    ];
    for (case, file) in hard {
        link_reflog(file, &this.logging(case).join(HEADS));
        assert_eq!(this.rule(case), Err(RepoRule::SharesFile), "{case}");
        this.push_appends(case, file);
        let copy = format!("{case}-copy");
        let status = std::process::Command::new("cp")
            .arg("-a")
            .args([this.path(case), this.path(&copy)])
            .status()
            .expect("run cp");
        assert!(status.success(), "cp -a: {status}");
        assert_eq!(this.rule(&copy).err(), None, "{copy}");
        let before = fs::read(file).expect("read");
        this.push(&copy, "boneli/case-c1-fix");
        fixture_git(
            &this.path("src"),
            &["commit", "-q", "--allow-empty", "-m", "more"],
        );
        this.push(&copy, CASE_BRANCH);
        assert_eq!(
            fs::read(file).expect("read"),
            before,
            "{copy}: its own file"
        );
    }
    this.linked_log("third.git", &third);
    assert_eq!(this.rule("third.git"), Err(RepoRule::SharesFile), "third");
    this.push_appends("third.git", &tracked);
}

/// A file of the case with a second name passes when that name is in no
/// working tree (#445, ADR-127 D3), also when a link in the checkout
/// leads to it or to its folder: the file is not the checkout's. So does a
/// file of the checkout beneath the case's own `objects/`, where git
/// writes none in place (ADR-120 D2).
#[test]
fn case_repository_file_named_outside_the_working_trees_passes() {
    let this = ThisRepo::new("second-name");
    let tracked = this.tracked("docs/notes.txt");
    let store = this.path("store");
    fs::create_dir(&store).expect("mkdir");
    fs::write(store.join("log"), b"").expect("write");
    link_reflog(&store.join("log"), &this.logging("outside.git").join(HEADS));
    symlink(&store, this.path("this/store")).expect("link");
    symlink(store.join("log"), this.path("this/log")).expect("link");
    let objects = this.bare("objects.git").join("objects");
    fs::hard_link(&tracked, objects.join("kept")).expect("ln");
    for case in ["outside.git", "objects.git"] {
        assert_eq!(this.rule(case).err(), None, "{case}");
    }
}

/// The working trees are searched only for a case with a file of more
/// than one name (#445, ADR-127 D3): with a folder of the checkout that
/// cannot be listed a plain case passes, and one with such a file is
/// refused, since the folder may hold the other name.
#[test]
fn working_trees_are_searched_only_for_a_file_with_a_second_name() {
    let this = ThisRepo::new("tree-closed");
    this.bare("plain.git");
    fs::write(this.path("log"), b"").expect("write");
    link_reflog(&this.path("log"), &this.logging("two.git").join(HEADS));
    let rules = || ["plain.git", "two.git"].map(|case| this.rule(case).err());
    assert_eq!(rules(), [None, None], "before");
    let closed = this.path("this/closed");
    fs::create_dir(&closed).expect("mkdir");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    if fs::read_dir(&closed).is_ok() {
        // Root lists it all the same: the test says nothing there.
        println!("skipped: the closed directory is readable to this user");
        return;
    }
    let got = rules();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");
    assert_eq!(got, [None, Some(RepoRule::TreesUncompared)]);
}

/// A worktree this repository still lists but whose folder is gone
/// refuses no case, one with a file of two names neither (#445): gone
/// before this repository's directories were read, and gone since.
#[test]
fn a_working_tree_that_is_gone_refuses_no_case() {
    let mut this = ThisRepo::new("tree-gone");
    fs::write(this.path("log"), b"").expect("write");
    link_reflog(&this.path("log"), &this.logging("two.git").join(HEADS));
    let tree = this.worktree("wt");
    assert!(this.outside.trees.contains(&tree), "listed");
    fs::remove_dir_all(&tree).expect("rm");
    assert_eq!(this.rule("two.git").err(), None, "gone since");
    this.built_from("this");
    assert!(this.outside.trees.contains(&tree), "still listed");
    assert_eq!(this.rule("two.git").err(), None, "gone before");
}

/// The search of the working trees stops at its budget of directories: a
/// tree of 4 is read on a budget of 4, also when one of its folders is
/// given as a tree of its own, and is unreadable on one of 3 (#445,
/// ADR-127 D3). A git directory left out costs nothing.
#[test]
fn working_tree_search_is_bounded() {
    let scratch = Scratch::private("search-budget");
    let tree = scratch.path("tree");
    fs::create_dir_all(tree.join("a/b/c")).expect("mkdir");
    fs::write(tree.join("a/b/c/file"), b"").expect("write");
    let meta = fs::metadata(tree.join("a/b/c/file")).expect("stat");
    let wanted = BTreeSet::from([(meta.dev(), meta.ino())]);
    let none = BTreeSet::from([(meta.dev(), u64::MAX)]);
    let trees = [tree.clone(), tree.join("a")];
    let search = |wanted, skip: &[PathBuf], budget| tree_has_file(&trees, skip, wanted, budget);
    assert_eq!(search(&wanted, &[], 4), Ok(true));
    assert_eq!(search(&none, &[], 4), Ok(false), "at the budget");
    assert_eq!(search(&none, &[], 3), Err(Unreadable), "over it");
    assert_eq!(
        search(&wanted, &[tree.join("a/b")], 2),
        Ok(false),
        "left out"
    );
    // The same number on another device is another file.
    let other = BTreeSet::from([(meta.dev() + 1, meta.ino())]);
    assert_eq!(search(&other, &[], 4), Ok(false));
}

/// Runs `f` with `table` as the mount table the rule reads.
fn with_mounts<T>(table: &[u8], f: impl FnOnce() -> T) -> T {
    TABLE_OVERRIDE.with(|t| *t.borrow_mut() = Some(table.to_vec()));
    let got = f();
    TABLE_OVERRIDE.with(|t| *t.borrow_mut() = None);
    got
}

/// A mount table that tells nothing refuses a case beside this
/// repository's working trees (#445, ADR-127 D2): one with no line for
/// their mount, one no line of which can be read, and one with a line
/// beneath the checkout that names no directory. The same line elsewhere
/// says nothing. A program with no checkout to compare with (a released
/// one) passes the case, and a link into the checkout itself is told by
/// identity, with no table.
#[test]
fn a_mount_table_that_tells_nothing_refuses_beside_working_trees_only() {
    let mut this = ThisRepo::new("no-table");
    let notes = this.tracked("docs/notes.txt");
    this.bare("plain.git");
    this.linked_heads("folder.git", notes.parent().expect("a folder"));
    this.linked_log("file.git", &notes);
    let own = fs::read("/proc/self/mountinfo").expect("mountinfo");
    let nsfs = |point: PathBuf| {
        let line = format!(
            "4294967295 1 0:4 net:[1] {} rw - nsfs nsfs rw\n",
            point.display()
        );
        [own.as_slice(), line.as_bytes()].concat()
    };
    let silent = [
        b"4294967295 1 0:1 / /elsewhere rw - t t rw\n".to_vec(),
        b"not a table\n".to_vec(),
        nsfs(this.path("this/ns")),
    ];
    let rule =
        |this: &ThisRepo, table: &[u8], case: &str| with_mounts(table, || this.rule(case)).err();
    for table in &silent {
        let said = String::from_utf8_lossy(&table[table.len().saturating_sub(80)..]);
        assert_eq!(
            rule(&this, table, "plain.git"),
            Some(RepoRule::TreesUncompared),
            "{said}"
        );
        for linked in ["folder.git", "file.git"] {
            assert_eq!(
                rule(&this, table, linked),
                Some(RepoRule::LeadsIntoWorkingTree),
                "{linked}: {said}"
            );
        }
    }
    let elsewhere = nsfs(this.path("this-ns"));
    assert_eq!(rule(&this, &elsewhere, "plain.git"), None, "elsewhere");
    this.outside.trees.clear();
    for table in &silent {
        assert_eq!(rule(&this, table, "plain.git"), None, "no working trees");
    }
}

/// What the mount table says of a bind mount refuses the case (#445,
/// ADR-127 D2), here with lines no real mount stands behind, so that it
/// needs no mount namespace; `case::files::` of `boneli-acceptance` has the
/// real ones. A folder and a file of the checkout over the case's, a
/// folder outside shown inside the checkout that the case links to, links
/// into or links above, and the case's own git directory shown there. The
/// same mounts of a folder beside them pass.
#[test]
fn case_repository_beside_a_mount_of_a_working_tree_is_refused() {
    let this = ThisRepo::new("mount-lines");
    this.tracked("docs/notes.txt");
    this.bare("plain.git");
    let shared = this.path("hold/shared");
    fs::create_dir_all(shared.join("in")).expect("mkdir");
    this.linked_heads("to.git", &shared);
    this.linked_heads("into.git", &shared.join("in"));
    this.linked_heads("above.git", &this.path("hold"));
    let own = fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    // The line of the mount the fixture is on: the last one of the longest
    // mount point above it.
    let root = this.root.canonicalize().expect("resolve");
    let (device, mount_root, point) = own
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ').skip(2);
            Some((fields.next()?, fields.next()?, fields.next()?))
        })
        .filter(|(_, _, point)| root.starts_with(point))
        .max_by_key(|(_, _, point)| point.len())
        .expect("the fixture's mount");
    let bound = |source: &str, at: &str| {
        let below = this.path(source);
        let below = below.strip_prefix(point).expect("on the mount");
        let source = Path::new(mount_root).join(below);
        let line = format!(
            "4294967295 1 {device} {} {} rw - t t rw\n",
            source.display(),
            this.path(at).display()
        );
        [own.as_bytes(), line.as_bytes()].concat()
    };
    let refused = Some(RepoRule::LeadsIntoWorkingTree);
    for (source, at, case, expected) in [
        ("this/docs", "plain.git/refs/heads", "plain.git", refused),
        (
            "this/docs/notes.txt",
            "plain.git/HEAD",
            "plain.git",
            refused,
        ),
        ("hold", "plain.git/refs/heads", "plain.git", None),
        ("hold/shared", "this/shared", "to.git", refused),
        ("hold/shared", "this/shared", "into.git", refused),
        ("hold/shared", "this/shared", "above.git", refused),
        ("plain.git", "this/shared", "plain.git", refused),
        ("hold/shared", "this/shared", "plain.git", None),
        ("hold/shared", "this-other", "to.git", None),
    ] {
        let got = with_mounts(&bound(source, at), || this.rule(case)).err();
        assert_eq!(got, expected, "{source} at {at}, {case}");
    }
    for case in ["plain.git", "to.git", "into.git", "above.git"] {
        assert_eq!(this.rule(case).err(), None, "{case}: no mount");
    }
}

/// A file renamed between its listing and its read is judged under its
/// new name (#418, ADR-120 D3): a reflog that is a hard link of one here
/// moves to the top of the case's git directory, whose listing is over, so
/// only a second walk finds it. Taking it as gone would accept the case.
#[test]
fn case_repository_file_renamed_while_walked_is_still_judged() {
    let this = ThisRepo::new("file-renamed");
    let ours = this.git("logs/refs/heads/kept");
    fs::write(&ours, b"").expect("a reflog");
    let case = this.bare("case.git").canonicalize().expect("resolve");
    link_reflog(&ours, &case.join("logs/refs/heads"));
    let log = case.join("logs/refs/heads").join(CASE_BRANCH);
    let (mut renamed, mut pauses) = (0, 0);
    let rule = this.watched("case.git", &mut |at, read| {
        if at == WalkStep::File && read == log {
            fs::rename(&log, case.join("moved")).expect("mv");
            renamed += 1;
        } else if at == WalkStep::Pause {
            pauses += 1;
        }
    });
    assert_eq!(renamed, 1, "renamed at its step");
    assert_eq!(rule, Err(RepoRule::SharesFile));
    assert_eq!(pauses, 1, "judged by the second walk");
}

/// A folder that can be listed but not searched hides which files it
/// holds, so it refuses the case (#418, ADR-120 D3): in the case's git
/// directory after one walk, since only a vanished entry is walked again,
/// and in this repository's, which takes only a vanished entry as gone.
#[test]
fn case_repository_closed_folder_with_files_is_refused() {
    let this = ThisRepo::new("file-closed");
    this.bare("plain.git");
    let case = this.bare("case.git");
    for (what, rel, git) in [
        ("the case's", "case.git", case),
        ("this repository's", "plain.git", this.git("")),
    ] {
        assert!(this.rule(rel).is_ok(), "{what}: before");
        let closed = git.join("refs/closed");
        fs::create_dir(&closed).expect("mkdir");
        fs::write(closed.join("file"), b"").expect("a file");
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o444)).expect("chmod 444");
        if closed.join("file").symlink_metadata().is_ok() {
            // Root searches it all the same: the row says nothing there.
            println!("skipped: {what} closed folder is searchable to this user");
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");
            continue;
        }
        let mut pauses = 0;
        let rule = this.watched(rel, &mut |at, _| {
            pauses += u32::from(at == WalkStep::Pause);
        });
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");
        assert_eq!(rule, Err(RepoRule::GitDirUnreadable), "{what}");
        assert_eq!(pauses, 0, "{what}: walked once");
    }
}

/// A directory with `HEAD` but no `objects/` is no bare repository (B2 of
/// QA run 1).
#[test]
fn head_alone_is_no_bare_repository() {
    let dirs = Dirs::new("case-head");
    let outside = dirs.outside(&dirs.checkout.path(""));
    // Inside another repository's working tree: git must not resolve
    // that repository from here.
    let outer = dirs.base.path("outer");
    fs::create_dir(&outer).expect("mkdir");
    fixture_git(&outer, &["init", "-q"]);
    let dir = outer.join("head.git");
    fs::create_dir(&dir).expect("mkdir");
    fs::write(dir.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
    let url = RepoUrl::new(format!("file://{}", dir.display()));
    assert_eq!(repository_rule(&url, &outside), Err(RepoRule::NotGit));
    fs::create_dir(dir.join("objects")).expect("objects/");
    // `HEAD` and `objects/` pass this rule; git wants `refs/` too.
    assert_eq!(
        repository_rule(&url, &outside),
        Err(RepoRule::GitDirUnresolved)
    );
    fs::create_dir(dir.join("refs")).expect("refs/");
    assert!(repository_rule(&url, &outside).is_ok());
}

/// The working trees of a repository are the same from its main checkout
/// and from a linked worktree of it; a directory without `.git` is its
/// own only, and one whose `.git` names no git directory is refused.
#[test]
fn working_trees_are_the_repositorys_from_any_checkout() {
    let base = Scratch::private("trees");
    let root = base.path("").canonicalize().expect("resolve");
    fixture_git(&root, &["init", "-q", "main"]);
    let (main, linked) = (root.join("main"), root.join("linked"));
    fixture_git(&main, &["commit", "-q", "--allow-empty", "-m", "base"]);
    fixture_git(&main, &["worktree", "add", "-q", "../linked"]);
    // A directory beneath a checkout is one of the same repository
    // (`CARGO_MANIFEST_DIR` is such a one): its root and every other tree,
    // never the directory alone.
    let beneath = |tree: &Path| {
        let dir = tree.join("crates").join("one");
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    };
    for checkout in [&main, &linked, &beneath(&main), &beneath(&linked)] {
        let trees = working_trees(checkout).expect("the working trees");
        for tree in [&main, &linked] {
            assert!(trees.contains(tree), "{checkout:?}: {trees:?}");
        }
    }
    let plain = root.join("plain");
    fs::create_dir(&plain).expect("mkdir");
    assert_eq!(working_trees(&plain), Ok(vec![plain.clone()]));
    fs::write(plain.join(".git"), "not a gitdir line\n").expect(".git");
    assert!(working_trees(&plain).is_err());
}

/// `Outside::of` hands on what `working_trees` cannot tell: a checkout git
/// resolves, but whose list of linked worktrees cannot be read, is
/// refused, not taken with itself as its only tree.
#[test]
fn outside_refuses_a_checkout_whose_trees_cannot_be_told() {
    let dirs = Dirs::new("untold");
    let checkout = dirs.base.path("checkout");
    fs::create_dir(&checkout).expect("mkdir");
    fixture_git(&checkout, &["init", "-q", "."]);
    let of = || {
        Outside::of(
            &host_git(),
            &checkout,
            &dirs.target.path(""),
            &dirs.cases,
            &dirs.work,
        )
    };
    let trees = of().expect("a plain checkout").trees;
    assert!(trees.contains(&checkout.canonicalize().expect("resolve")));
    // A worktree's `gitdir` that is a directory cannot be read as a file.
    let admin = checkout.join(".git").join("worktrees").join("one");
    fs::create_dir_all(admin.join("gitdir")).expect("mkdir");
    assert!(git_dirs(&checkout).is_ok(), "git itself reads the checkout");
    assert!(of().is_err());
}

/// The root of the tree a directory lies in: from the root, from beneath
/// it and through a link; none outside every repository and in a bare
/// one; an error where a `.git` is there but git cannot read it, also
/// from a directory beneath it, and where the directory does not exist.
#[test]
fn working_tree_root_fails_closed() {
    let base = Scratch::private("root");
    let root = base.path("").canonicalize().expect("resolve");
    let main = root.join("main");
    let deep = main.join("a").join("b");
    fs::create_dir_all(&deep).expect("mkdir");
    fixture_git(&main, &["init", "-q", "."]);
    symlink(&deep, root.join("link")).expect("a link");
    for dir in [&main, &deep, &root.join("link")] {
        assert_eq!(
            working_tree_root(dir),
            Ok(Some(main.clone())),
            "{}",
            dir.display()
        );
    }
    let plain = root.join("plain");
    fs::create_dir(&plain).expect("mkdir");
    assert_eq!(working_tree_root(&plain), Ok(None));
    fixture_git(&root, &["init", "-q", "--bare", "bare.git"]);
    assert_eq!(working_tree_root(&root.join("bare.git")), Ok(None));
    // In a checkout's git directory there is no working tree, but a
    // repository.
    assert!(working_tree_root(&main.join(".git")).is_err());
    let broken = root.join("broken");
    fs::create_dir_all(broken.join("sub")).expect("mkdir");
    fs::write(broken.join(".git"), "gitdir: /nonexistent/gone\n").expect(".git");
    assert!(working_tree_root(&broken).is_err());
    assert!(working_tree_root(&broken.join("sub")).is_err());
    // An empty `.git`, which git passes over as no repository.
    let hollow = root.join("hollow");
    fs::create_dir_all(hollow.join(".git")).expect("mkdir");
    assert!(working_tree_root(&hollow).is_err());
    assert!(working_tree_root(&root.join("gone")).is_err());
    assert!(
        case_repository::working_tree_root(Path::new("/nonexistent/git"), &plain).is_err(),
        "a git that cannot run"
    );
}

/// A repository `name` of its own in `root` with one commit; its id.
fn repository(root: &Path, name: &str) -> (PathBuf, CommitSha) {
    let dir = root.join(name);
    fs::create_dir(&dir).expect("mkdir");
    fixture_git(&dir, &["init", "-q", "."]);
    fixture_git(&dir, &["commit", "-q", "--allow-empty", "-m", name]);
    let first = fixture_git(&dir, &["rev-parse", "HEAD"]);
    (dir, CommitSha::parse(first.trim()).expect("a commit"))
}

/// `project` in `root`: three commits, so a cut history can lack the
/// first; and the first's id.
fn project(root: &Path) -> (PathBuf, CommitSha) {
    let (dir, first) = repository(root, "project");
    for text in ["two", "three"] {
        fixture_git(&dir, &["commit", "-q", "--allow-empty", "-m", text]);
    }
    fixture_git(&dir, &["config", "uploadpack.allowFilter", "true"]);
    (dir, first)
}

fn holds(dir: &Path, commit: &CommitSha) -> Result<bool, NoAnswer> {
    case_repository::holds_one_of(&host_git(), dir, std::slice::from_ref(commit))
}

/// `holds_one_of` finds the commit wherever its object is: in any form of
/// clone, on a ref or not, behind a replace ref that cuts the history, and
/// in an alternate object store. A repository of another history lacks it,
/// and so does one without a commit.
#[test]
fn holds_one_of_finds_the_object_without_a_ref() {
    let base = Scratch::private("holds");
    let root = base.path("").canonicalize().expect("resolve");
    let (project, first) = project(&root);
    let (other, _) = repository(&root, "other");
    fixture_git(&root, &["init", "-q", "empty"]);
    fixture_git(&root, &["init", "-q", "--bare", "empty.git"]);
    for dir in ["other", "empty", "empty.git"] {
        assert_eq!(holds(&root.join(dir), &first), Ok(false), "{dir}");
    }
    fixture_git(&root, &["clone", "-q", "project", "clone"]);
    fixture_git(&root, &["clone", "-q", "--bare", "project", "bare.git"]);
    // The history without a ref: fetched into an empty repository and
    // checked out from `FETCH_HEAD`, and only fetched into another one.
    let fetched = root.join("fetched");
    fixture_git(&root, &["init", "-q", "fetched"]);
    fixture_git(&fetched, &["fetch", "-q", "../project", "HEAD"]);
    fixture_git(&fetched, &["checkout", "-q", "FETCH_HEAD"]);
    assert_eq!(fixture_git(&fetched, &["for-each-ref"]), "");
    let (beside, _) = repository(&root, "beside");
    fixture_git(&beside, &["fetch", "-q", "../project", "HEAD"]);
    // The tip replaced by one without a parent.
    let grafted = root.join("grafted");
    fixture_git(&root, &["clone", "-q", "project", "grafted"]);
    fixture_git(&grafted, &["replace", "--graft", "HEAD"]);
    let contains = ["for-each-ref", "--contains", first.as_str()];
    assert_eq!(fixture_git(&grafted, &contains), "", "the graft cuts");
    // The first commit's own object replaced by a file's.
    let replaced = root.join("replaced");
    fixture_git(&root, &["clone", "-q", "project", "replaced"]);
    fs::write(replaced.join("file"), "x").expect("a file");
    let blob = fixture_git(&replaced, &["hash-object", "-w", "file"]);
    fixture_git(&replaced, &["replace", "-f", first.as_str(), &blob]);
    // An object store that borrows the project's.
    let (borrowing, _) = repository(&root, "borrowing");
    fs::write(
        borrowing.join(".git/objects/info/alternates"),
        format!("{}\n", project.join(".git/objects").display()),
    )
    .expect("alternates");
    for dir in [
        "project",
        "clone",
        "bare.git",
        "fetched",
        "beside",
        "grafted",
        "replaced",
        "borrowing",
    ] {
        assert_eq!(holds(&root.join(dir), &first), Ok(true), "{dir}");
    }
    assert_eq!(holds(&other, &first), Ok(false), "still another history");
}

/// A shallow repository and a partial clone give no answer, whatever they
/// hold; completed, a shallow clone is told as a clone.
#[test]
fn holds_one_of_never_reads_a_cut_history() {
    let base = Scratch::private("holds-cut");
    let root = base.path("").canonicalize().expect("resolve");
    let (project, first) = project(&root);
    let (other, _) = repository(&root, "other");
    let url = |dir: &Path| format!("file://{}", dir.display());
    let clone = |of: &Path, args: &[&str], name: &str| {
        let mut all = vec!["clone", "-q"];
        all.extend(args);
        let from = url(of);
        all.extend([from.as_str(), name]);
        fixture_git(&root, &all);
        root.join(name)
    };
    fixture_git(&other, &["commit", "-q", "--allow-empty", "-m", "two"]);
    let one = clone(&project, &["--depth", "1"], "one");
    let bare = clone(&project, &["--bare", "--depth", "1"], "one.git");
    // Deep enough to hold the root, or of another project: the same.
    let unrelated = clone(&other, &["--depth", "1"], "unrelated");
    for dir in [&one, &bare, &unrelated] {
        assert_eq!(holds(dir, &first), Err(NoAnswer::Shallow), "{dir:?}");
    }
    fixture_git(&one, &["fetch", "-q", "--unshallow"]);
    assert_eq!(holds(&one, &first), Ok(true));
    fixture_git(&unrelated, &["fetch", "-q", "--unshallow"]);
    assert_eq!(holds(&unrelated, &first), Ok(false));

    // A filter that leaves commits out, and the usual one. The remote is
    // gone afterwards, so an answer that needed it would be another one.
    let mut partial = Vec::new();
    for (filter, name) in [
        ("--filter=object:type=tree", "no-commits"),
        ("--filter=blob:none", "no-blobs"),
    ] {
        partial.push(clone(&project, &["--no-checkout", filter], name));
    }
    fs::rename(&project, root.join("moved")).expect("mv");
    for dir in &partial {
        assert_eq!(holds(dir, &first), Err(NoAnswer::Partial), "{dir:?}");
    }
}

/// Every other result of git is no answer: a git that cannot run or that
/// prints something else, an object or an object store git cannot read,
/// and a directory that is no repository itself.
#[test]
fn holds_one_of_refuses_what_git_cannot_answer() {
    let base = Scratch::private("holds-fails");
    let root = base.path("").canonicalize().expect("resolve");
    let (project, first) = project(&root);
    let (other, _) = repository(&root, "other");
    let unreadable = Err(NoAnswer::Unreadable);
    // Only `dir` itself is asked, never a repository above it.
    let beneath = project.join("beneath");
    fs::create_dir(&beneath).expect("mkdir");
    assert_eq!(holds(&beneath, &first), unreadable);
    assert_eq!(holds(&root.join("gone"), &first), unreadable);
    // The object is there and damaged: git says "missing" and an error.
    let (fan, rest) = first.as_str().split_at(2);
    let objects = other.join(".git/objects");
    fs::create_dir_all(objects.join(fan)).expect("mkdir");
    fs::write(objects.join(fan).join(rest), b"damaged").expect("an object");
    assert_eq!(holds(&other, &first), unreadable);
    fs::remove_file(objects.join(fan).join(rest)).expect("rm");
    assert_eq!(holds(&other, &first), Ok(false));
    // Borrowed objects that are not there.
    let alternates = objects.join("info/alternates");
    fs::write(&alternates, "/nonexistent/objects\n").expect("alternates");
    assert_eq!(holds(&other, &first), unreadable);
    fs::remove_file(&alternates).expect("rm");

    let with =
        |git: &Path| case_repository::holds_one_of(git, &other, std::slice::from_ref(&first));
    assert_eq!(with(Path::new("/nonexistent/git")), unreadable);
    // A git that answers the two questions before the lookup, and then
    // `lookup`: only the exact answer in silence and with success counts.
    let stub = root.join("stub-git");
    let missing = format!("echo {} missing", first.as_str());
    for (lookup, want) in [
        (missing.clone(), Ok(false)),
        (format!("{missing}; exit 1"), unreadable),
        (format!("{missing}; echo warning >&2"), unreadable),
        (format!("{missing}; echo more"), unreadable),
        (format!("echo {} ambiguous", first.as_str()), unreadable),
        (format!("echo {} blob 3", first.as_str()), unreadable),
        (String::from("exit 0"), unreadable),
        (String::from("exit 128"), unreadable),
        (format!("echo {} commit 9", first.as_str()), Ok(true)),
    ] {
        write_executable(
            &stub,
            format!(
                "#!/bin/sh\ncase \"$*\" in\n*--is-shallow-repository) echo false ;;\n\
                 *--get-regexp*) exit 1 ;;\n*cat-file*) read -r line; {lookup} ;;\n\
                 *) exit 3 ;;\nesac\n"
            )
            .as_bytes(),
        );
        assert_eq!(with(&stub), want, "{lookup}");
    }
    // The two questions themselves.
    for (shallow, promised) in [
        ("exit 128", "exit 1"),
        ("echo maybe", "exit 1"),
        ("echo false; echo warning >&2", "exit 1"),
        ("echo false", "exit 128"),
        ("echo false", "echo warning >&2; exit 1"),
    ] {
        write_executable(
            &stub,
            format!(
                "#!/bin/sh\ncase \"$*\" in\n*--is-shallow-repository) {shallow} ;;\n\
                 *--get-regexp*) {promised} ;;\n*) read -r line; {missing} ;;\nesac\n"
            )
            .as_bytes(),
        );
        assert_eq!(with(&stub), unreadable, "{shallow}, {promised}");
    }
}

/// Any one of several commits is enough, wherever it stands in the list,
/// and "none" needs git's answer for each.
#[test]
fn holds_one_of_asks_for_every_commit() {
    let base = Scratch::private("holds-several");
    let root = base.path("").canonicalize().expect("resolve");
    let (project, first) = project(&root);
    let (second, its) = repository(&root, "second");
    let (other, _) = repository(&root, "other");
    let both = [first.clone(), its.clone()];
    let ask = |dir: &Path, commits: &[CommitSha]| {
        case_repository::holds_one_of(&host_git(), dir, commits)
    };
    assert_eq!(ask(&project, &both), Ok(true));
    assert_eq!(ask(&second, &both), Ok(true));
    assert_eq!(ask(&other, &both), Ok(false));
    assert_eq!(ask(&other, &[]), Err(NoAnswer::Unreadable));

    let stub = root.join("stub-git");
    let missing = |c: &CommitSha| format!("echo {} missing", c.as_str());
    let (one, two) = (missing(&first), missing(&its));
    for (lookup, want) in [
        (format!("{one}; {two}"), Ok(false)),
        (one.clone(), Err(NoAnswer::Unreadable)),
        (format!("{two}; {one}"), Err(NoAnswer::Unreadable)),
        (format!("{one}; {one}"), Err(NoAnswer::Unreadable)),
        (format!("{one}; {two}; {two}"), Err(NoAnswer::Unreadable)),
        (
            format!("echo {} blob 3; {two}", first.as_str()),
            Err(NoAnswer::Unreadable),
        ),
    ] {
        write_executable(
            &stub,
            format!(
                "#!/bin/sh\ncase \"$*\" in\n*--is-shallow-repository) echo false ;;\n\
                 *--get-regexp*) exit 1 ;;\n*) cat >/dev/null; {lookup} ;;\nesac\n"
            )
            .as_bytes(),
        );
        let ended = case_repository::holds_one_of(&stub, &other, &both);
        assert_eq!(ended, want, "{lookup}");
    }
}

/// A private repository's own configuration may name paths in the user's
/// home. git needs a home to read such a key at all, so every question
/// here is answered as without the key.
#[test]
fn a_home_path_in_the_configuration_is_no_obstacle() {
    let base = Scratch::private("home-path");
    let root = base.path("").canonicalize().expect("resolve");
    let (project, first) = project(&root);
    let (other, _) = repository(&root, "other");
    for key in [
        "core.hooksPath",
        "core.excludesFile",
        "core.attributesFile",
        "include.path",
        "includeIf.gitdir:~/work/.path",
    ] {
        for dir in [&project, &other] {
            fixture_git(dir, &["config", key, "~/mine"]);
        }
        assert_eq!(holds(&project, &first), Ok(true), "{key}");
        assert_eq!(holds(&other, &first), Ok(false), "{key}");
        let git_dir = other.join(".git");
        assert_eq!(git_dirs(&other), Ok(vec![git_dir.clone()]), "{key}");
        assert_eq!(case_git_dirs(&other), Some(vec![git_dir; 2]), "{key}");
        assert_eq!(working_tree_root(&other), Ok(Some(other.clone())), "{key}");
        for dir in [&project, &other] {
            fixture_git(dir, &["config", "--unset", key]);
        }
    }
}

/// Set in the child of [`exported_git_variables_steer_nothing`].
const EXPORTED_CHILD: &str = "BONELI_GIT_CLI_TEST_EXPORTED";

/// Nothing this module asks git follows a `GIT_DIR` or its relatives the
/// program inherited, nor its `HOME`. They exist only in a child, since `set_var` is
/// `unsafe`.
#[test]
fn exported_git_variables_steer_nothing() {
    if let Some(decoy) = std::env::var_os(EXPORTED_CHILD).map(PathBuf::from) {
        let base = Scratch::private("exported-child");
        let root = base.path("").canonicalize().expect("resolve");
        let (project, first) = project(&root);
        let (other, _) = repository(&root, "other");
        let plain = root.join("plain");
        fs::create_dir(&plain).expect("mkdir");
        // Not vacuous: a git that inherits them answers for the decoy.
        let steered = std::process::Command::new(host_git())
            .current_dir(&project)
            .args(["rev-parse", "--absolute-git-dir"])
            .output()
            .expect("run git");
        let steered = String::from_utf8(steered.stdout).expect("UTF-8");
        assert_eq!(Path::new(steered.trim_end()), decoy);

        assert_eq!(git_dirs(&project), Ok(vec![project.join(".git")]));
        assert_eq!(git_dirs(&plain), Ok(Vec::new()));
        assert_eq!(working_tree_root(&project), Ok(Some(project.clone())));
        assert_eq!(working_tree_root(&plain), Ok(None));
        assert_eq!(working_trees(&project), Ok(vec![project.clone(); 2]));
        let own = case_git_dirs(&project).expect("its git directories");
        assert_eq!(own, vec![project.join(".git"); 2]);
        assert_eq!(holds(&project, &first), Ok(true));
        assert_eq!(holds(&other, &first), Ok(false));
        assert!(holds(&plain, &first).is_err());
        // Nor does an include read the user's home.
        let include = ["config", "include.path", "~/mine"];
        fixture_git(&other, &include);
        assert_eq!(holds(&other, &first), Ok(false));
        println!("steered by nothing");
        return;
    }
    let base = Scratch::private("exported");
    let root = base.path("").canonicalize().expect("resolve");
    let (decoy, _) = repository(&root, "decoy");
    let git_dir = decoy.join(".git");
    let home = root.join("home");
    fs::create_dir(&home).expect("mkdir");
    // Read, it would make a partial clone of every repository.
    for file in ["mine", ".gitconfig"] {
        fs::write(home.join(file), "[remote \"x\"]\n\tpromisor = true\n").expect("a file");
    }
    let out = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--exact",
            "case_repository::exported_git_variables_steer_nothing",
            "--nocapture",
        ])
        .env(EXPORTED_CHILD, &git_dir)
        .env("HOME", &home)
        .env("GIT_DIR", &git_dir)
        .env("GIT_COMMON_DIR", &git_dir)
        .env("GIT_WORK_TREE", &decoy)
        .env("GIT_OBJECT_DIRECTORY", git_dir.join("objects"))
        .env("GIT_INDEX_FILE", git_dir.join("index"))
        .output()
        .expect("start the child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("steered by nothing"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The key whose value `updateInstead` lets a push write a working tree
/// (#453, ADR-131).
const DENY: &str = "receive.denyCurrentBranch";

/// The file a push of `src` brings after [`ThisRepo::commit_case_file`].
const CASE_FILE: &str = "case-file";

impl ThisRepo {
    /// Commits [`CASE_FILE`] to `src`: `src`'s other commits are empty, so
    /// without it a push that updates a working tree writes nothing there.
    fn commit_case_file(&self) {
        let src = self.path("src");
        fs::write(src.join(CASE_FILE), b"case\n").expect("write");
        fixture_git(&src, &["add", CASE_FILE]);
        fixture_git(&src, &["commit", "-q", "-m", "a case file"]);
    }

    /// A case at `rel` with a `.git` and [`CASE_BRANCH`] checked out, so a
    /// push of that branch is one into the current branch.
    fn checked_out(&self, rel: &str) -> PathBuf {
        fixture_git(&self.root, &["init", "-q", "-b", CASE_BRANCH, rel]);
        self.path(rel)
    }

    /// [`ThisRepo::checked_out`] whose `core.worktree` is `tree`.
    fn checked_out_at(&self, rel: &str, tree: &Path) -> PathBuf {
        let case = self.checked_out(rel);
        fixture_git(
            &case,
            &["config", "core.worktree", &tree.display().to_string()],
        );
        case
    }

    /// Whether a push of [`CASE_BRANCH`] to the case `rel` lands, with
    /// `global` as the user's configuration. One that does not must have
    /// been refused for the checked-out branch, not for anything else.
    fn push_lands(&self, rel: &str, global: &Path) -> bool {
        let out = std::process::Command::new(host_git())
            .arg("push")
            .arg(self.path(rel))
            .arg(format!("HEAD:refs/heads/{CASE_BRANCH}"))
            .current_dir(self.path("src"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", global)
            .env("LC_ALL", "C")
            .output()
            .expect("run git");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() || said.contains("(branch is currently checked out)"),
            "{rel}: {said}"
        );
        out.status.success()
    }

    /// The case `rel` is refused for its `updateInstead`, and a push to it
    /// really creates [`CASE_FILE`] in `tree`, which is then removed.
    fn refused_and_push_writes(&self, rel: &str, tree: &Path) {
        assert_eq!(
            self.rule(rel),
            Err(RepoRule::PushUpdatesWorkingTree),
            "{rel}"
        );
        let file = tree.join(CASE_FILE);
        self.push_creates(rel, &file);
        fs::remove_file(file).expect("rm");
    }
}

/// A case whose `core.worktree` is a working tree of this repository, the
/// main checkout or a linked worktree, with `updateInstead`, is refused
/// (#453, ADR-131): a push writes the case's files there. Both a case with
/// a `.git` and a bare one made non-bare by `core.bare`.
#[test]
fn case_repository_with_update_instead_on_this_working_tree_is_refused() {
    let mut this = ThisRepo::new("update-instead");
    let linked = this.worktree("linked");
    let main = this.path("this");
    this.commit_case_file();
    for (rel, tree) in [("on-main", &main), ("on-linked", &linked)] {
        let case = this.checked_out_at(rel, tree);
        fixture_git(&case, &["config", DENY, "updateInstead"]);
        this.refused_and_push_writes(rel, tree);
    }
    for (rel, tree) in [("main.git", &main), ("linked.git", &linked)] {
        fixture_git(
            &this.root,
            &["init", "-q", "--bare", "-b", CASE_BRANCH, rel],
        );
        for (key, value) in [
            ("core.bare", "false"),
            ("core.worktree", &tree.display().to_string()),
            (DENY, "updateInstead"),
        ] {
            fixture_git(&this.path(rel), &["config", key, value]);
        }
        this.refused_and_push_writes(rel, tree);
    }
}

/// A bare case with a linked worktree of its own in a checkout of this
/// repository, on the pushed branch, is refused with `updateInstead`
/// (#453, ADR-131), and the push writes there. No `core.worktree`, link or
/// mount is needed.
#[test]
fn case_repository_with_its_linked_worktree_in_a_checkout_is_refused() {
    let mut this = ThisRepo::new("scratch-tree");
    let trees = [this.path("this"), this.worktree("linked")];
    for rel in ["in-main.git", "in-linked.git"] {
        this.bare(rel);
        this.push(rel, "main");
    }
    this.commit_case_file();
    for (rel, tree) in ["in-main.git", "in-linked.git"].into_iter().zip(trees) {
        let (case, scratch) = (this.path(rel), tree.join("scratch"));
        fixture_git(
            &case,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                CASE_BRANCH,
                &scratch.display().to_string(),
                "main",
            ],
        );
        assert!(this.rule(rel).is_ok(), "{rel}: without the value");
        fixture_git(&case, &["config", DENY, "updateInstead"]);
        this.refused_and_push_writes(rel, &scratch);
    }
}

/// `updateInstead` as a configuration file of its own.
const UPDATE_INSTEAD: &str = "[receive]\n\tdenyCurrentBranch = updateInstead\n";

/// `tree` as the working tree, as a section of a configuration file.
fn worktree_section(tree: &Path) -> String {
    format!("[core]\n\tworktree = {}\n", tree.display())
}

/// The value is read from a file the case's configuration includes (#453,
/// ADR-131), as the push reads it. git takes no `core.worktree` from an
/// include: with both values there the case is refused as well, and the
/// push writes the case's own working tree, not the one named.
#[test]
fn case_repository_update_instead_from_include_path_is_refused() {
    let this = ThisRepo::new("deny-include");
    this.commit_case_file();
    let main = this.path("this");
    let include = |case: &Path, name: &str, text: &str| {
        let file = this.path(name);
        fs::write(&file, text).expect("an included file");
        let name = file.display().to_string();
        fixture_git(case, &["config", "include.path", &name]);
    };
    let case = this.checked_out_at("case", &main);
    assert!(this.rule("case").is_ok(), "without the include");
    include(&case, "deny.inc", UPDATE_INSTEAD);
    this.refused_and_push_writes("case", &main);

    let both = this.checked_out("both");
    let text = worktree_section(&main) + UPDATE_INSTEAD;
    include(&both, "both.inc", &text);
    this.refused_and_push_writes("both", &both);
    assert!(!main.join(CASE_FILE).exists(), "not the tree it names");
}

impl ThisRepo {
    /// Makes the case `rel` include [`UPDATE_INSTEAD`] under `condition`.
    fn include_if(&self, rel: &str, condition: &str) {
        let file = self.path("deny.inc");
        fs::write(&file, UPDATE_INSTEAD).expect("an included file");
        let key = format!("includeIf.{condition}.path");
        fixture_git(
            &self.path(rel),
            &["config", &key, &file.display().to_string()],
        );
    }
}

/// The same through `includeIf`, on the case's checked-out branch and on
/// its git directory. The receiving side of a push takes the git directory
/// as its current directory, so there `<case>/.git/` and `.git/` hold for
/// a case with a `.git`, which git at the case path says they do not
/// (review run 1 of PR #470, finding 1).
#[test]
fn case_repository_update_instead_from_include_if_is_refused() {
    let this = ThisRepo::new("deny-include-if");
    this.commit_case_file();
    let main = this.path("this");
    let root = this.root.canonicalize().expect("resolve");
    let root = root.display();
    for (rel, condition) in [
        ("by-branch", format!("onbranch:{CASE_BRANCH}")),
        ("by-dir", format!("gitdir:{root}/by-dir/")),
        ("by-git-dir", format!("gitdir:{root}/by-git-dir/.git/")),
        ("by-name", String::from("gitdir:.git/")),
        ("by-name-i", String::from("gitdir/i:.GIT/")),
    ] {
        this.checked_out_at(rel, &main);
        this.include_if(rel, &condition);
        this.refused_and_push_writes(rel, &main);
    }
}

/// The same on the other forms of a git directory: a bare one, one a
/// `.git` file names, and one of a linked worktree that is the case path.
#[test]
fn case_repository_include_if_on_any_git_directory_is_refused() {
    let this = ThisRepo::new("deny-git-dirs");
    let main = this.path("this");
    this.bare("own.git");
    this.push("own.git", "main");
    this.commit_case_file();
    let root = this.root.canonicalize().expect("resolve");
    let (root, tree) = (root.display(), main.display().to_string());

    let bare = ["init", "-q", "--bare", "-b", CASE_BRANCH, "bare.git"];
    fixture_git(&this.root, &bare);
    fixture_git(&this.path("bare.git"), &["config", "core.bare", "false"]);
    let separate = ["init", "-q", "-b", CASE_BRANCH, "--separate-git-dir"];
    let separate = [&separate[..], &["sep.git", "by-file"]].concat();
    fixture_git(&this.root, &separate);
    assert!(this.path("by-file/.git").is_file(), "a .git file");
    for (rel, condition) in [
        ("bare.git", format!("gitdir:{root}/bare.git/")),
        ("by-file", format!("gitdir:{root}/sep.git/")),
    ] {
        fixture_git(&this.path(rel), &["config", "core.worktree", &tree]);
        this.include_if(rel, &condition);
        this.refused_and_push_writes(rel, &main);
    }

    let linked = this.path("linked-case");
    let name = linked.display().to_string();
    fixture_git(
        &this.path("own.git"),
        &["worktree", "add", "-q", "-b", CASE_BRANCH, &name, "main"],
    );
    assert!(this.rule("linked-case").is_ok(), "without the include");
    this.include_if("linked-case", "gitdir:worktrees/linked-case/");
    this.refused_and_push_writes("linked-case", &linked);
}

/// A `core.worktree` that holds the case's git directory changes how git
/// names that directory when it is asked there, and not how the push does:
/// the include is still seen.
#[test]
fn case_repository_include_if_below_its_own_working_tree_is_refused() {
    let this = ThisRepo::new("deny-above");
    this.commit_case_file();
    let holder = this.path("holder");
    fs::create_dir(&holder).expect("mkdir");
    let case = this.checked_out("holder/case");
    fixture_git(&case, &["config", "core.worktree", "../.."]);
    this.include_if("holder/case", "gitdir:.git/");
    this.refused_and_push_writes("holder/case", &holder);
}

/// An include only git at the case path follows refuses the case too: a
/// `.git` that is a link, and a condition on the folder it is in. The push
/// resolves the link, does not read the value and is refused.
#[test]
fn case_repository_include_only_the_case_path_shows_is_refused() {
    let this = ThisRepo::new("deny-linked-git");
    this.commit_case_file();
    let main = this.path("this");
    let real = this.checked_out_at("real", &main);
    let case = this.path("case");
    fs::create_dir(&case).expect("mkdir");
    symlink(real.join(".git"), case.join(".git")).expect("link");
    assert!(this.rule("case").is_ok(), "without the include");
    let resolved = case.canonicalize().expect("resolve");
    this.include_if("case", &format!("gitdir:{}/", resolved.display()));
    assert_eq!(this.rule("case"), Err(RepoRule::PushUpdatesWorkingTree));
    assert!(!this.push_lands("case", Path::new("/dev/null")));
    assert!(!main.join(CASE_FILE).exists(), "nothing written");
}

/// The same from the `config.worktree` of the case's git directory, which
/// git reads with `extensions.worktreeConfig`, `core.worktree` included:
/// the value itself, and an include of it that only the push follows.
#[test]
fn case_repository_update_instead_from_config_worktree_is_refused() {
    let this = ThisRepo::new("deny-config-worktree");
    this.commit_case_file();
    let main = this.path("this");
    let deny = this.path("deny.inc");
    fs::write(&deny, UPDATE_INSTEAD).expect("an included file");
    let include = format!(
        "[includeIf \"gitdir:.git/\"]\n\tpath = {}\n",
        deny.display()
    );
    for (rel, section) in [("case", UPDATE_INSTEAD), ("by-name", &include)] {
        let case = this.checked_out(rel);
        for (key, value) in [
            ("core.repositoryformatversion", "1"),
            ("extensions.worktreeConfig", "true"),
        ] {
            fixture_git(&case, &["config", key, value]);
        }
        let text = worktree_section(&main) + section;
        fs::write(case.join(".git/config.worktree"), text).expect("write");
        this.refused_and_push_writes(rel, &main);
    }
}

/// git compares the value without case, so every spelling is refused, and
/// so is the value with another one after it (#453, ADR-131): the push
/// takes the last one, but an include may be read differently there. A
/// bare case with no working tree is refused for the value alone.
#[test]
fn case_repository_update_instead_in_any_spelling_and_position_is_refused() {
    let this = ThisRepo::new("deny-spelling");
    this.commit_case_file();
    let main = this.path("this");
    for value in ["updateInstead", "UpdateInstead", "UPDATEINSTEAD"] {
        let case = this.checked_out_at(value, &main);
        fixture_git(&case, &["config", DENY, value]);
        this.refused_and_push_writes(value, &main);
    }
    let refused = Err(RepoRule::PushUpdatesWorkingTree);
    let case = this.checked_out_at("two-values", &main);
    fixture_git(&case, &["config", DENY, "updateInstead"]);
    fixture_git(&case, &["config", "--add", DENY, "refuse"]);
    assert_eq!(this.rule("two-values"), refused, "refuse after it");
    assert!(
        !this.push_lands("two-values", Path::new("/dev/null")),
        "the push takes the last value"
    );
    fixture_git(&this.bare("bare.git"), &["config", DENY, "updateInstead"]);
    assert_eq!(this.rule("bare.git"), refused, "no working tree at all");
}

/// Every other value passes, with this checkout as the case's working tree
/// (#453, ADR-131): a push is refused or lands, and writes no file there.
#[test]
fn case_repository_with_another_deny_value_passes() {
    let this = ThisRepo::new("deny-others");
    this.commit_case_file();
    let main = this.path("this");
    for (rel, section, lands) in [
        ("unset", "", false),
        ("refuse", "[receive]\n\tdenyCurrentBranch = refuse\n", false),
        ("true", "[receive]\n\tdenyCurrentBranch = true\n", false),
        ("valueless", "[receive]\n\tdenyCurrentBranch\n", false),
        ("warn", "[receive]\n\tdenyCurrentBranch = warn\n", true),
        ("ignore", "[receive]\n\tdenyCurrentBranch = ignore\n", true),
        ("false", "[receive]\n\tdenyCurrentBranch = false\n", true),
    ] {
        let config = this.checked_out_at(rel, &main).join(".git/config");
        let text = fs::read_to_string(&config).expect("read") + section;
        fs::write(&config, text).expect("write");
        let rule = this.rule(rel);
        assert!(rule.is_ok(), "{rel}: {rule:?}");
        assert_eq!(this.push_lands(rel, Path::new("/dev/null")), lands, "{rel}");
        assert!(!main.join(CASE_FILE).exists(), "{rel}: nothing written");
    }
}

/// A value git cannot tell refuses the case (#453, ADR-131): a git that
/// fails on this one question, at the case path or in the git directory,
/// and answers every other.
#[test]
fn case_repository_unreadable_deny_current_branch_is_refused() {
    let this = ThisRepo::new("deny-unreadable");
    let case = this.bare("case.git");
    let url = RepoUrl::new(format!("file://{}", case.display()));
    assert!(this.rule("case.git").is_ok(), "with the host's git");
    for (stub, in_git_dir, at_case_path) in [
        ("no-case-path", ":", "exit 128"),
        ("no-git-dir", "exit 128", ":"),
    ] {
        let file = this.path(stub);
        let script = format!(
            "#!/bin/sh\ncase \"$*\" in\n*--git-dir=.*{DENY}*) {in_git_dir} ;;\n\
             *{DENY}*) {at_case_path} ;;\nesac\nexec '{}' \"$@\"\n",
            host_git().display()
        );
        write_executable(&file, script.as_bytes());
        assert_eq!(
            case_repository::repository_rule(&file, &url, &this.outside),
            Err(RepoRule::GitDirUnreadable),
            "{stub}"
        );
    }
}

/// A `%` in the URL's path is refused (ADR-131; review run 1 of PR #470,
/// finding 3): git decodes percent escapes, so the rule would judge the
/// folder `p%61` and the push go into `pa`, past every check. The premise
/// is measured. A `%` that begins no escape is refused as well, and a link
/// without one to such a folder passes and takes the push.
#[test]
fn case_repository_url_with_a_percent_sign_is_refused() {
    let this = ThisRepo::new("percent");
    this.commit_case_file();
    let main = this.path("this");
    let judged = this.checked_out("p%61");
    let pushed = this.checked_out_at("pa", &main);
    fixture_git(&pushed, &["config", DENY, "updateInstead"]);
    this.checked_out("100%");
    for rel in ["p%61", "100%"] {
        assert_eq!(this.rule(rel), Err(RepoRule::PercentInUrl), "{rel}");
    }
    symlink(this.path("100%"), this.path("alias")).expect("link");
    assert!(this.rule("alias").is_ok(), "by a link");
    fixture_git(&this.path("100%"), &["config", DENY, "ignore"]);
    assert!(this.push_lands("alias", Path::new("/dev/null")));
    fixture_git(
        &this.path("src"),
        &[
            "push",
            "-q",
            &format!("file://{}", judged.display()),
            &format!("HEAD:refs/heads/{CASE_BRANCH}"),
        ],
    );
    assert!(main.join(CASE_FILE).is_file(), "the push went into pa");
    assert_eq!(fixture_git(&judged, &["for-each-ref"]), "", "not into p%61");
}

/// The premise for reading the configuration of the case path only, and of
/// no linked worktree (#453, ADR-131): `updateInstead` in the `config.worktree` of a linked worktree
/// of the case is not what a push to the case reads, so the case passes,
/// the push is refused and nothing is written.
#[test]
fn a_linked_worktrees_own_configuration_does_not_set_deny_current_branch() {
    let this = ThisRepo::new("deny-linked");
    let case = this.bare("case.git");
    this.push("case.git", "main");
    this.commit_case_file();
    let scratch = this.path("this/scratch");
    let name = scratch.display().to_string();
    fixture_git(
        &case,
        &["worktree", "add", "-q", "-b", CASE_BRANCH, &name, "main"],
    );
    for (key, value) in [
        ("core.repositoryformatversion", "1"),
        ("extensions.worktreeConfig", "true"),
    ] {
        fixture_git(&case, &["config", key, value]);
    }
    fixture_git(&scratch, &["config", "--worktree", DENY, "updateInstead"]);
    assert_eq!(
        fixture_git(&scratch, &["config", "--get", DENY]),
        "updateInstead",
        "vacuous: the worktree does not have the value"
    );
    let rule = this.rule("case.git");
    assert!(rule.is_ok(), "{rule:?}");
    assert!(!this.push_lands("case.git", Path::new("/dev/null")));
    assert!(!scratch.join(CASE_FILE).exists(), "nothing written");
}

/// The premise for not reading the user's configuration (#453, ADR-131):
/// the receiving side of a local push inherits `GIT_CONFIG_GLOBAL`. So
/// `updateInstead` in the file it names writes the checkout, and the
/// `/dev/null` the adapter sets on its push keeps the user's own out.
#[test]
fn a_push_reads_the_global_configuration_its_environment_names() {
    let this = ThisRepo::new("deny-global");
    this.commit_case_file();
    let main = this.path("this");
    this.checked_out_at("case", &main);
    let global = this.path("global");
    fs::write(&global, UPDATE_INSTEAD).expect("write");
    assert!(!this.push_lands("case", Path::new("/dev/null")));
    assert!(!main.join(CASE_FILE).exists(), "nothing written");
    assert!(this.push_lands("case", &global));
    assert!(main.join(CASE_FILE).is_file(), "the push wrote");
}

/// `updateInstead` in a file that the case includes as `~/../../<file>`
/// (#467): the rule's home does not exist, so it reads no such file and
/// accepts the case, while on the push `~` is the `home` of the adapter's
/// root and the file is read. A plain push writes the case's working tree.
/// The adapter's own is refused for that branch and writes nothing, and
/// another new branch still lands.
#[test]
fn update_instead_behind_a_home_include_writes_no_working_tree() {
    let this = ThisRepo::new("deny-home");
    // A case with its base on `main` and [`CASE_BRANCH`] checked out before
    // its first commit, with no index and no files: git updates the working
    // tree only when that changes nothing there.
    let case = |name: &str| {
        fixture_git(&this.root, &["init", "-q", "-b", "main", name]);
        let dir = this.path(name);
        fs::write(dir.join(CASE_FILE), b"case\n").expect("write");
        fixture_git(&dir, &["add", CASE_FILE]);
        fixture_git(&dir, &["commit", "-q", "-m", "base"]);
        let base = fixture_git(&dir, &["rev-parse", "HEAD"]);
        let head = format!("refs/heads/{CASE_BRANCH}");
        fixture_git(&dir, &["symbolic-ref", "HEAD", &head]);
        fs::remove_file(dir.join(".git/index")).expect("rm index");
        fs::remove_file(dir.join(CASE_FILE)).expect("rm");
        fixture_git(&dir, &["config", "include.path", "~/../../outer.inc"]);
        assert!(this.rule(name).is_ok(), "{name}: the rule accepts it");
        (dir, CommitSha::parse(&base).expect("a commit"))
    };
    // The adapter's root is `<work>/git`, so `~/../../` is `<work>/`.
    let push = |git: &Path, work: &str, dir: &Path, base: &CommitSha, branch: &str| {
        let work = this.path(work);
        fs::create_dir(&work).expect("mkdir");
        fs::write(work.join("outer.inc"), UPDATE_INSTEAD).expect("write");
        let git = GitCli::open(GitCliConfig {
            git: git.to_path_buf(),
            root: work.join("git"),
            transports: Transports::HttpsAndFile,
            max_workspace_nodes: DEFAULT_MAX_NODES,
            credentials: None,
        })
        .expect("open the adapter");
        let url = RepoUrl::new(format!("file://{}", dir.display()));
        let base = git.fetch_base(&url, base).expect("fetch the base");
        let branch = BranchName::parse(branch).expect("a branch name");
        let info = CommitInfo::new("t", "t@example.invalid", "m\n").expect("an identity");
        git.push(&base, &branch, &info)
    };
    let has = |dir: &Path, branch: &str| {
        let name = format!("refs/heads/{branch}");
        !fixture_git(dir, &["for-each-ref", &name]).is_empty()
    };

    let filtered = this.path("no-receive-pack-git");
    write_receive_pack_filter(&filtered, &host_git());
    let (dir, base) = case("plain");
    push(&filtered, "work-plain", &dir, &base, CASE_BRANCH).expect("a plain push lands");
    assert!(dir.join(CASE_FILE).is_file(), "the premise: it wrote");

    let (dir, base) = case("case");
    let detail = failed(push(&host_git(), "work", &dir, &base, CASE_BRANCH));
    assert!(
        detail.contains("refusing to update checked out branch"),
        "{detail}"
    );
    assert!(!has(&dir, CASE_BRANCH), "no branch");
    push(&host_git(), "work-other", &dir, &base, "boneli/other").expect("another branch lands");
    assert!(has(&dir, "boneli/other"));
    let mut left: Vec<_> = fs::read_dir(&dir).expect("list").flatten().collect();
    left.retain(|e| e.file_name() != ".git");
    assert!(left.is_empty(), "nothing is written: {left:?}");
}
