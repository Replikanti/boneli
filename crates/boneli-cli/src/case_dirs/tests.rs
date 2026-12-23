//! Where a benchmark command's directories and case repositories may lie
//! (ADR-119, D3), on real git repositories in temp directories: a small
//! "project" with a root commit, a checkout "the program was built from",
//! and clones of it.

use super::*;

use std::os::unix::fs::{PermissionsExt, symlink};

use boneli_private_dir::existing::MAX_PATH_BYTES;

use crate::wire::GIT_BINARY;
use crate::work::tests::Scratch;

/// Runs git in `cwd` with nothing of the user's configuration and gives
/// its output.
fn git(cwd: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new(GIT_BINARY)
        .args([
            "-c",
            "init.defaultBranch=main",
            "-c",
            "protocol.file.allow=always",
        ])
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t.test")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t.test")
        .env("LC_ALL", "C")
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("UTF-8")
}

/// A directory `name` of mode `mode` in `base`.
fn dir(base: &Path, name: &str, mode: u32) -> PathBuf {
    let dir = base.join(name);
    fs::create_dir_all(&dir).expect("mkdir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("chmod");
    dir
}

/// A repository `name` of its own in `base` with one commit of `text`.
fn repository(base: &Path, name: &str, text: &str) -> PathBuf {
    let repo = dir(base, name, 0o700);
    git(&repo, &["init", "-q", "."]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", text]);
    repo
}

fn url(path: &Path) -> RepoUrl {
    RepoUrl::new(format!("file://{}", path.display()))
}

/// A project with a checkout the program was built from, two good
/// directories and the program's own places.
struct World {
    base: Scratch,
    /// The checkout, whose `crates/cli` is the package and
    /// `target/debug/boneli` the program.
    checkout: PathBuf,
    root: CommitSha,
    /// The root of the checkout's second branch, a history of its own.
    second: CommitSha,
    cases: PathBuf,
    out: PathBuf,
    work: PathBuf,
    store: PathBuf,
}

impl World {
    fn new() -> World {
        let base = Scratch::new();
        let at = base.path().to_path_buf();
        let checkout = repository(&at, "project", "the root");
        let root = git(&checkout, &["rev-list", "--max-parents=0", "HEAD"]);
        git(&checkout, &["commit", "-q", "--allow-empty", "-m", "later"]);
        let tree = git(&checkout, &["rev-parse", "HEAD^{tree}"]);
        let second = git(&checkout, &["commit-tree", "-m", "a ledger", tree.trim()]);
        git(&checkout, &["branch", "second", second.trim()]);
        dir(&checkout, "crates/cli", 0o700);
        dir(&checkout, "target/debug", 0o700);
        fs::write(checkout.join("target/debug/boneli"), b"").expect("a program");
        World {
            root: CommitSha::parse(root.trim()).expect("a sha"),
            second: CommitSha::parse(second.trim()).expect("a sha"),
            checkout,
            cases: dir(&at, "kase", 0o700),
            out: dir(&at, "aus", 0o700),
            work: dir(&at, "wrk", 0o700),
            store: dir(&at, "depot", 0o700),
            base,
        }
    }

    fn at(&self) -> &Path {
        self.base.path()
    }

    /// The project's root commits, in the order of [`ROOT_COMMITS`].
    fn roots(&self) -> Vec<CommitSha> {
        vec![self.root.clone(), self.second.clone()]
    }

    /// The project as the program built from the checkout sees it.
    fn built(&self) -> Project {
        self.project(&self.checkout.join("crates/cli"))
    }

    /// The project as a released program sees it: no checkout.
    fn released(&self) -> Project {
        let project = self.project(&self.at().join("gone/crates/cli"));
        assert!(project.built.is_none());
        project
    }

    fn project(&self, package: &Path) -> Project {
        Project::new(
            Path::new(GIT_BINARY),
            package,
            &self.checkout.join("target/debug/boneli"),
            self.roots(),
        )
        .expect("the project is told")
    }

    fn open(&self, project: &Project, cases: &Path, out: &Path) -> Result<CaseDirs, DirRefused> {
        let own: [Own<'_>; 2] = [
            (&self.work, "the program's work directory"),
            (&self.store, "the run store"),
        ];
        project.open_dirs(cases, out, &own)
    }

    /// The refusal of `path` as the case set and as the out directory,
    /// which must be the same rule under the flag's own name.
    fn refused(&self, project: &Project, path: &Path) -> String {
        let cases = self.open(project, path, &self.out).expect_err("refused");
        assert_eq!(cases.flag, CASES, "{cases}");
        let out = self.open(project, &self.cases, path).expect_err("refused");
        assert_eq!(out.flag, OUT, "{out}");
        assert_eq!(cases.why, out.why);
        let name = path.file_name().and_then(|n| n.to_str()).expect("a name");
        for text in [cases.to_string(), format!("{cases:?}"), out.to_string()] {
            assert!(!text.contains(name), "names the value: {text}");
            assert!(!text.contains('/'), "names a path: {text}");
        }
        cases.why
    }
}

/// The plan's edge case: each form of a directory an operator may type.
#[test]
fn directory_forms() {
    let w = World::new();
    let project = w.built();
    for form in ["cases", "./cases", "~/cases", "file:///srv/cases", ""] {
        let e = w
            .open(&project, Path::new(form), &w.out)
            .expect_err("refused");
        assert_eq!(
            (e.flag, &*e.why),
            (CASES, "is not an absolute path"),
            "{form}"
        );
        let e = w
            .open(&project, &w.cases, Path::new(form))
            .expect_err("refused");
        assert_eq!(
            (e.flag, &*e.why),
            (OUT, "is not an absolute path"),
            "{form}"
        );
    }
    let link = w.at().join("a-link");
    symlink(&w.cases, &link).expect("symlink");
    assert_eq!(w.refused(&project, &link), "is a symlink");
    let file = w.at().join("a-file");
    fs::write(&file, b"").expect("a file");
    assert_eq!(w.refused(&project, &file), "is not a directory");
    assert!(
        w.refused(&project, &w.at().join("no-such"))
            .starts_with("cannot be read: ")
    );
    let long = PathBuf::from(format!("/{}", "a".repeat(MAX_PATH_BYTES)));
    let e = w.open(&project, &long, &w.out).expect_err("refused");
    assert_eq!(
        e.to_string(),
        format!("{CASES} is longer than {MAX_PATH_BYTES} bytes")
    );
    // Judged and used as resolved: through `..`, and through a linked
    // parent.
    let dotted = w.at().join("wrk/../kase");
    let parent = w.at().join("parent");
    symlink(w.at(), &parent).expect("symlink");
    for form in [dotted, parent.join("kase")] {
        let dirs = w.open(&project, &form, &w.out).expect("accepted");
        assert_eq!((&dirs.cases, &dirs.out), (&w.cases, &w.out));
    }
    // The same two ways into the checkout are refused.
    dir(&w.checkout, "in-tree", 0o700);
    for form in [
        w.at().join("wrk/../project/in-tree"),
        parent.join("project/in-tree"),
    ] {
        assert!(w.refused(&project, &form).contains("the checkout"));
    }
}

/// The plan's edge case: where the out directory may not lie, and that
/// the case set follows the same rules.
#[test]
fn out_directory_rules() {
    let w = World::new();
    let project = w.built();
    // Equal, inside and above the case set: the out directory's refusal.
    let inside = dir(&w.cases, "inside", 0o700);
    let above = dir(w.at(), "above", 0o700);
    let nested = dir(&above, "nested", 0o700);
    for (cases, out) in [(&w.cases, &w.cases), (&w.cases, &inside), (&nested, &above)] {
        let e = w.open(&project, cases, out).expect_err("refused");
        assert_eq!(e.to_string(), "--out and --cases lie one inside the other");
    }
    // The program's own directories, themselves and beneath them.
    for (own, what) in [
        (&w.work, "lies inside the program's work directory"),
        (&w.store, "lies inside the run store"),
    ] {
        assert_eq!(w.refused(&project, own), what);
        assert_eq!(w.refused(&project, &dir(own, "beneath", 0o700)), what);
    }
    // Every working tree of the checkout, and the build's output.
    let linked = w.at().join("linked");
    git(
        &w.checkout,
        &["worktree", "add", "-q", linked.to_str().expect("UTF-8")],
    );
    let project = w.built();
    let tree = "lies inside a working tree of the checkout this program is from";
    assert_eq!(
        w.refused(&project, &dir(&w.checkout, "in-main", 0o700)),
        tree
    );
    assert_eq!(w.refused(&project, &dir(&linked, "in-linked", 0o700)), tree);
    // The mode and the owner.
    for mode in [0o750, 0o755, 0o701, 0o600] {
        let wide = dir(w.at(), &format!("mode-{mode:o}"), mode);
        assert_eq!(
            w.refused(&project, &wide),
            "is not of mode 0700",
            "{mode:o}"
        );
    }
    let other = w.refused(&project, Path::new("/proc/1"));
    let root = fs::metadata("/proc/self").expect("proc").uid() == 0;
    // Another user's, unless the tests run as root.
    assert!(root || other == "is owned by another user", "{other}");
    // Good directories still open.
    assert!(w.open(&project, &w.cases, &w.out).is_ok());
}

/// A build output outside every working tree (a target directory of its
/// own) is refused as the program's.
#[test]
fn a_build_directory_of_its_own_is_refused() {
    let w = World::new();
    let target = dir(w.at(), "target-of-its-own", 0o700);
    let project = Project::new(
        Path::new(GIT_BINARY),
        &w.checkout.join("crates/cli"),
        &target.join("boneli"),
        w.roots(),
    )
    .expect("the project");
    let within = dir(&target, "deps-of", 0o700);
    assert_eq!(
        w.refused(&project, &within),
        "lies inside this program's build directory"
    );
}

/// The lock is the last rule: a refused command takes none, one command
/// holds it at a time, and it is free again when the first has ended. The
/// case set is judged first.
#[test]
fn out_directory_is_locked_last() {
    let w = World::new();
    let project = w.built();
    let missing = w.at().join("no-cases");
    let bad_out = dir(w.at(), "wide-out", 0o755);
    let e = w.open(&project, &missing, &bad_out).expect_err("refused");
    assert_eq!(e.flag, CASES);
    for (cases, out) in [(&missing, &w.out), (&w.out, &w.out)] {
        assert!(w.open(&project, cases, out).is_err());
    }
    assert!(!w.out.join("lock").exists(), "a refused command took it");
    let first = w.open(&project, &w.cases, &w.out).expect("the first");
    let e = w.open(&project, &w.cases, &w.out).expect_err("the second");
    assert_eq!(e.to_string(), "--out is locked by someone else");
    assert!(!w.cases.join("lock").exists(), "the case set is written to");
    drop(first);
    drop(w.open(&project, &w.cases, &w.out).expect("free again"));
    fs::remove_file(w.out.join("lock")).expect("rm");
    symlink(w.at().join("elsewhere"), w.out.join("lock")).expect("symlink");
    let e = w.open(&project, &w.cases, &w.out).expect_err("a link");
    assert_eq!(
        e.to_string(),
        "--out holds a symlink where its lock belongs"
    );
}

/// The plan's edge case: a case set in the operator's own private
/// repository, a subdirectory of its working tree, is accepted; so is a
/// case repository beside it.
#[test]
fn case_set_in_a_private_repository_is_fine() {
    let w = World::new();
    let private = repository(w.at(), "private", "someone's own");
    let cases = dir(&private, "bench/cases", 0o700);
    let out = dir(&private, "bench/out", 0o700);
    let repo = repository(w.at(), "case-repo", "a case");
    for project in [w.built(), w.released()] {
        let dirs = w.open(&project, &cases, &out).expect("accepted");
        let rule = project.repositories(&dirs, &w.work).expect("the rule");
        assert_eq!(rule.check(&url(&repo)), Ok(repo.clone()));
    }
}

/// The plan's edge case: a clone of this project that the program was not
/// built from is refused, as a directory and as a case repository, bare
/// or not and whatever branch holds the root commit.
#[test]
fn any_clone_of_this_project_is_refused() {
    let w = World::new();
    let project = w.built();
    clones_are_refused(&w, &project);
}

/// The same for a released program, whose build checkout does not exist
/// on the host.
#[test]
fn without_a_build_checkout_clones_are_still_refused() {
    let w = World::new();
    let project = w.released();
    clones_are_refused(&w, &project);
    // The checkout is a clone like any other to it.
    let inside = dir(&w.checkout, "in-tree", 0o700);
    assert_eq!(
        w.refused(&project, &inside),
        "lies inside a clone of this project"
    );
    let dirs = w.open(&project, &w.cases, &w.out).expect("the dirs");
    let rule = project.repositories(&dirs, &w.work).expect("the rule");
    assert_eq!(rule.check(&url(&w.checkout)), Err(CaseRepoRule::Clone));
    // A package directory in no repository (a source archive) is none
    // either.
    let archive = dir(w.at(), "archive/crates/cli", 0o700);
    assert!(w.project(&archive).built.is_none());
}

fn clones_are_refused(w: &World, project: &Project) {
    let from = w.checkout.to_str().expect("UTF-8");
    git(w.at(), &["clone", "-q", "--no-hardlinks", from, "fork"]);
    git(
        w.at(),
        &["clone", "-q", "--no-hardlinks", "--bare", from, "fork.git"],
    );
    let (fork, bare) = (w.at().join("fork"), w.at().join("fork.git"));
    let inside = dir(&fork, "private-cases", 0o700);
    assert_eq!(
        w.refused(project, &inside),
        "lies inside a clone of this project"
    );
    // The root commit on a side branch only, and in a history no ref
    // holds: fetched and checked out from `FETCH_HEAD`.
    let side = repository(w.at(), "side", "its own root");
    git(&side, &["fetch", "-q", from, "HEAD:refs/heads/other"]);
    let fetched = dir(w.at(), "fetched", 0o700);
    git(&fetched, &["init", "-q", "."]);
    git(&fetched, &["fetch", "-q", from, "HEAD"]);
    git(&fetched, &["checkout", "-q", "FETCH_HEAD"]);
    assert_eq!(git(&fetched, &["for-each-ref"]), "");
    // The history cut by a replace ref.
    git(w.at(), &["clone", "-q", "--no-hardlinks", from, "cut"]);
    let cut = w.at().join("cut");
    git(&cut, &["replace", "--graft", "HEAD"]);
    // One branch with a root of its own: nothing of the other history.
    // Through a URL, since a clone of a path takes every object along.
    let from = format!("file://{from}");
    let args = ["clone", "-q", "--single-branch", "--branch", "second"];
    git(
        w.at(),
        &[&args[..], &[from.as_str(), "ledger-only"]].concat(),
    );
    let single = w.at().join("ledger-only");
    let objects = ["cat-file", "--batch-all-objects", "--batch-check"];
    let objects = git(&single, &objects);
    assert!(objects.contains(w.second.as_str()) && !objects.contains(w.root.as_str()));
    let dirs = w.open(project, &w.cases, &w.out).expect("the dirs");
    let rule = project.repositories(&dirs, &w.work).expect("the rule");
    for clone in [&fork, &bare, &side, &fetched, &cut, &single] {
        assert_eq!(
            rule.check(&url(clone)),
            Err(CaseRepoRule::Clone),
            "{}",
            clone.display()
        );
    }
    for clone in [&fetched, &cut, &single] {
        assert_eq!(
            w.refused(project, &dir(clone, "of-mine", 0o700)),
            "lies inside a clone of this project"
        );
    }
    // A repository of another root is a case's, and so is one without a
    // commit.
    let own = repository(w.at(), "own", "a case");
    assert_eq!(rule.check(&url(&own)), Ok(own.clone()));
    let empty = dir(w.at(), "no-commits", 0o700);
    git(&empty, &["init", "-q", "."]);
    assert_eq!(rule.check(&url(&empty)), Ok(empty.clone()));
    // One where git cannot read the root commit's object: refused, not
    // passed.
    let broken = repository(w.at(), "broken", "a case");
    let (fan, rest) = w.root.as_str().split_at(2);
    let at = dir(&broken, &format!(".git/objects/{fan}"), 0o700);
    fs::write(at.join(rest), "damaged").expect("an object");
    assert_eq!(
        rule.check(&url(&broken)),
        Err(CaseRepoRule::HistoryUnreadable)
    );
    assert_eq!(
        w.refused(project, &dir(&broken, "of-mine", 0o700)),
        "lies in a repository whose history git cannot read"
    );
}

/// A shallow repository and a partial clone are refused, of this project
/// or of another one, as a directory and as a case repository, and a
/// shallow one passes once its history is complete. The program's own
/// checkout may be shallow, as CI's is.
#[test]
fn cut_histories_are_refused() {
    let w = World::new();
    let source = repository(w.at(), "elsewhere", "someone's own");
    git(&source, &["commit", "-q", "--allow-empty", "-m", "later"]);
    git(&source, &["config", "uploadpack.allowFilter", "true"]);
    let clone = |of: &Path, how: &[&str], name: &str| {
        let from = format!("file://{}", of.display());
        let mut args = vec!["clone", "-q"];
        args.extend(how);
        args.extend([from.as_str(), name]);
        git(w.at(), &args);
        w.at().join(name)
    };
    let depth: &[&str] = &["--depth", "1"];
    let ours = clone(&w.checkout, depth, "one-of-ours");
    let bare = clone(&w.checkout, &["--bare", "--depth", "1"], "one-of-ours.git");
    let theirs = clone(&source, depth, "one-of-theirs");
    let partial = clone(&source, &["--filter=blob:none"], "part-of-theirs");
    let shallow = "lies in a shallow repository, which may be a clone of this project: \
                   complete its history with git fetch --unshallow";
    for project in [w.built(), w.released()] {
        let dirs = w.open(&project, &w.cases, &w.out).expect("the dirs");
        let rule = project.repositories(&dirs, &w.work).expect("the rule");
        drop(dirs);
        for repo in [&ours, &bare, &theirs] {
            let ended = rule.check(&url(repo));
            assert_eq!(ended, Err(CaseRepoRule::Shallow), "{}", repo.display());
        }
        assert_eq!(rule.check(&url(&partial)), Err(CaseRepoRule::Partial));
        for repo in [&ours, &theirs] {
            let inside = dir(repo, "of-mine", 0o700);
            assert_eq!(w.refused(&project, &inside), shallow);
        }
        assert_eq!(
            w.refused(&project, &dir(&partial, "of-mine", 0o700)),
            "lies in a partial clone, which may be one of this project: use a full clone"
        );
    }
    // Completed: one is told as a clone, the other is a private repository.
    for repo in [&ours, &theirs] {
        git(repo, &["fetch", "-q", "--unshallow"]);
    }
    let project = w.built();
    assert_eq!(
        w.refused(&project, &dir(&ours, "of-mine", 0o700)),
        "lies inside a clone of this project"
    );
    let inside = dir(&theirs, "of-mine", 0o700);
    let dirs = w.open(&project, &inside, &w.out).expect("accepted");
    let rule = project.repositories(&dirs, &w.work).expect("the rule");
    assert_eq!(rule.check(&url(&source)), Ok(source.clone()));

    drop(dirs);

    let checkout = clone(&w.checkout, depth, "built-from");
    let project = w.project(&dir(&checkout, "crates/cli", 0o700));
    assert!(project.built.is_some());
    assert!(w.open(&project, &w.cases, &w.out).is_ok());
}

/// A case path whose git directory is the checkout's own is told by that
/// directory, whatever holds the root commit.
#[test]
fn the_checkouts_git_directory_is_this_repository() {
    let w = World::new();
    let project = w.built();
    let dirs = w.open(&project, &w.cases, &w.out).expect("the dirs");
    let rule = project.repositories(&dirs, &w.work).expect("the rule");
    let pointer = dir(w.at(), "pointer", 0o700);
    let named = format!("gitdir: {}\n", w.checkout.join(".git").display());
    fs::write(pointer.join(".git"), named).expect("a gitfile");
    assert_eq!(
        rule.check(&url(&pointer)),
        Err(CaseRepoRule::Rule(RepoRule::ThisRepository))
    );
}

/// The rules above hold in a program that inherited a `GIT_DIR` and its
/// relatives, which name another repository. Run in a child, since
/// `set_var` is `unsafe`.
#[test]
fn exported_git_variables_change_no_rule() {
    let base = Scratch::new();
    let decoy = repository(base.path(), "decoy", "another history");
    let git_dir = decoy.join(".git");
    let rules = [
        "any_clone_of_this_project_is_refused",
        "without_a_build_checkout_clones_are_still_refused",
        "cut_histories_are_refused",
        "the_checkouts_git_directory_is_this_repository",
        "case_set_in_a_private_repository_is_fine",
        "out_directory_rules",
        "only_local_case_repositories",
        "what_git_cannot_answer_is_refused",
        "an_unreadable_build_checkout_is_an_error",
    ]
    .map(|test| format!("case_dirs::tests::{test}"));
    let out = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .arg("--exact")
        .args(&rules)
        .env("GIT_DIR", &git_dir)
        .env("GIT_COMMON_DIR", &git_dir)
        .env("GIT_WORK_TREE", &decoy)
        .env("GIT_OBJECT_DIRECTORY", git_dir.join("objects"))
        .env("GIT_INDEX_FILE", git_dir.join("index"))
        .output()
        .expect("start the child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    let all = format!("test result: ok. {} passed", rules.len());
    assert!(stdout.contains(&all), "{stdout}");
}

/// The plan's edge case: only a local repository outside every private
/// place is a case's; a remote one is refused before any fetch, so no
/// case is pushed anywhere but to this host's disk.
#[test]
fn only_local_case_repositories() {
    let w = World::new();
    let project = w.built();
    let dirs = w.open(&project, &w.cases, &w.out).expect("the dirs");
    let rule = project.repositories(&dirs, &w.work).expect("the rule");
    for remote in [
        "https://github.com/acme/widgets.git",
        "ssh://git@github.com/acme/widgets",
        "git@github.com:acme/widgets.git",
        "http://localhost/x",
        "file://host/srv/x",
        "FILE:///srv/x",
        "/srv/x",
        "",
    ] {
        assert_eq!(
            rule.check(&RepoUrl::new(String::from(remote))),
            Err(CaseRepoRule::Rule(RepoRule::NotFileUrl)),
            "{remote}"
        );
    }
    assert_eq!(
        rule.check(&url(&w.at().join("nothing"))),
        Err(CaseRepoRule::Rule(RepoRule::Missing))
    );
    // This checkout itself, the case set, the work directory and the out
    // directory.
    assert!(matches!(
        rule.check(&url(&w.checkout)),
        Err(CaseRepoRule::Rule(_))
    ));
    for (place, want) in [
        (&w.cases, CaseRepoRule::Rule(RepoRule::InsideCaseSet)),
        (&w.work, CaseRepoRule::Rule(RepoRule::InsideWork)),
        (&w.out, CaseRepoRule::InsideOut),
    ] {
        let repo = repository(place, "repo", "a case");
        assert_eq!(rule.check(&url(&repo)), Err(want));
    }
    // The program's build directory, when the checkout is known, and the
    // released program's own file, which holds nothing.
    let in_target = repository(&w.checkout.join("target/debug"), "repo", "a case");
    assert!(rule.check(&url(&in_target)).is_err());
}

/// The checkout the program was built from exists but git cannot read it:
/// an error, never "no checkout".
#[test]
fn an_unreadable_build_checkout_is_an_error() {
    let w = World::new();
    fs::write(w.checkout.join(".git/HEAD"), "garbage\n").expect("HEAD");
    let project = Project::new(
        Path::new(GIT_BINARY),
        &w.checkout.join("crates/cli"),
        &w.checkout.join("target/debug/boneli"),
        w.roots(),
    );
    let why = project.expect_err("refused");
    assert!(
        why.contains("the checkout this program was built from"),
        "{why}"
    );
    assert!(!why.contains('/') && !why.contains("project"), "{why}");
}

/// A directory in a repository git cannot read is refused, and so is a
/// program without its git.
#[test]
fn what_git_cannot_answer_is_refused() {
    let w = World::new();
    let project = w.built();
    let broken = repository(w.at(), "broken-tree", "x");
    let inside = dir(&broken, "of-cases", 0o700);
    fs::write(broken.join(".git/HEAD"), "garbage\n").expect("HEAD");
    assert_eq!(
        w.refused(&project, &inside),
        "lies in a repository git cannot read"
    );
    let no_git = Project::new(
        Path::new("/nonexistent/git"),
        &w.at().join("gone"),
        &w.checkout.join("target/debug/boneli"),
        w.roots(),
    )
    .expect("no checkout is asked about");
    let e = w.open(&no_git, &w.cases, &w.out).expect_err("refused");
    assert_eq!(
        e.to_string(),
        "--cases lies in a repository git cannot read"
    );
}

/// The constants are full names of commits. When the tests run in a full
/// clone they are the roots of its branches (CI's checkout holds one
/// commit only, and a partial clone may lack a root): `main`'s is there,
/// and no branch of this project's remote has another one. A fork's own
/// branches are not this project's, so their roots are not asked about.
#[test]
fn root_commits_are_this_projects() {
    let roots = ROOT_COMMITS.map(|root| CommitSha::parse(root).expect("a full sha"));
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let git_program = Path::new(GIT_BINARY);
    if let Ok(Some(tree)) = working_tree_root(git_program, here)
        && git(&tree, &["rev-parse", "--is-shallow-repository"]).trim() == "false"
    {
        let main = std::slice::from_ref(&roots[0]);
        match holds_one_of(git_program, &tree, main) {
            Err(NoAnswer::Partial) => return,
            held => assert_eq!(held, Ok(true)),
        }
        let remote = ["config", "--default", "", "--get", "remote.origin.url"];
        let remote = git(&tree, &remote).trim().to_ascii_lowercase();
        let remote = remote.trim_end_matches('/').trim_end_matches(".git");
        if !remote.ends_with("replikanti/boneli") {
            return;
        }
        let found = git(&tree, &["rev-list", "--max-parents=0", "--remotes=origin"]);
        for root in found.lines() {
            assert!(
                ROOT_COMMITS.contains(&root),
                "a branch of origin has another root: add {root} to ROOT_COMMITS"
            );
        }
    }
}
