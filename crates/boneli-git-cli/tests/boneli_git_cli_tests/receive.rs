//! What a push into a repository on the local disk runs there: nothing its
//! configuration or its `hooks` name (#467). git starts the receiving side
//! as a process of its own, which takes none of the adapter's
//! command-scope config, so the push hands it settings of its own.
//!
//! Each premise runs the same push through [`without_receive_pack`], which
//! drops the one argument that carries them.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use boneli_app::{BranchName, CommitInfo, Git, GitError, RepoUrl};
use boneli_domain::CommitSha;
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli};

use crate::support::record::{Call, Recorder};
use crate::support::{
    LIB, Source, TempDir, branch_at, cli, failed, fgit, host_git, open, sha, tracing_git,
    without_receive_pack, write_executable,
};

/// The hooks git runs on the receiving side of a push that creates a
/// branch.
const HOOKS: [&str; 5] = [
    "pre-receive",
    "update",
    "reference-transaction",
    "post-receive",
    "post-update",
];

/// The settings of the receiving side, as the push hands them over.
const RECEIVE_PACK: &str = "--receive-pack=git \
    -c core.hooksPath=/dev/null \
    -c hook.pre-receive.enabled=false \
    -c hook.update.enabled=false \
    -c hook.reference-transaction.enabled=false \
    -c hook.post-receive.enabled=false \
    -c hook.post-update.enabled=false \
    -c receive.denyCurrentBranch=refuse \
    -c receive.autogc=false \
    -c core.alternateRefsCommand=true \
    receive-pack";

/// The names of the planted commands that ran, one line each in a file
/// outside every repository.
struct Ran(PathBuf);

impl Ran {
    fn new(tmp: &TempDir) -> Ran {
        Ran(tmp.path().join("ran"))
    }

    /// A shell command that records `name`; `#` ends it, so what git
    /// appends is no part of it.
    fn command(&self, name: &str) -> String {
        format!("echo {name} >> '{}' #", self.0.display())
    }

    /// Writes an executable hook `name` into `dir` that records its name
    /// and exits with `status`.
    fn hook(&self, dir: &Path, name: &str, status: u8) {
        fs::create_dir_all(dir).expect("the hooks directory");
        let script = format!("#!/bin/sh\n{}\nexit {status}\n", self.command(name));
        write_executable(&dir.join(name), script.as_bytes());
    }

    /// All of [`HOOKS`] in `dir`.
    fn hooks(&self, dir: &Path) {
        for name in HOOKS {
            self.hook(dir, name, 0);
        }
    }

    /// What ran since the last call.
    fn take(&self) -> BTreeSet<String> {
        let text = fs::read_to_string(&self.0).unwrap_or_default();
        let _ = fs::remove_file(&self.0);
        text.lines().map(str::to_owned).collect()
    }
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|n| (*n).to_owned()).collect()
}

/// A repository `name` on `main` with one commit, and that commit.
fn source(tmp: &TempDir, name: &str) -> (Source, String) {
    let source = Source::new(tmp, name, false);
    source.write("src/lib.rs", LIB, false);
    let base = source.commit("base");
    (source, base)
}

/// A bare clone of `source` at `<tmp>/<name>`.
fn bare(tmp: &TempDir, source: &Source, name: &str) -> Source {
    let dir = tmp.path().join(name);
    let (from, to) = (source.dir.display(), dir.display());
    fgit(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--bare",
            "--no-local",
            &from.to_string(),
            &to.to_string(),
        ],
    );
    Source { dir }
}

/// The adapter over a git that drops the receive settings.
fn plain(tmp: &TempDir) -> GitCli {
    let git = without_receive_pack(tmp, &host_git());
    open(tmp, &git, DEFAULT_MAX_NODES)
}

/// Pushes a commit on `base` to the new branch `name` of `repo`.
fn push(git: &GitCli, repo: &RepoUrl, base: &str, name: &str) -> Result<CommitSha, GitError> {
    let base = git.fetch_base(repo, &sha(base)).expect("fetch the base");
    let name = BranchName::parse(name).expect("a valid branch name");
    let info = CommitInfo::new("t", "t@example.invalid", "m\n").expect("a valid identity");
    git.push(&base, &name, &info)
}

/// Pushes one branch to `repo` without the receive settings and one with
/// them, checks that both land, and returns what ran on each.
fn ran_without_and_with(
    tmp: &TempDir,
    repo: &Source,
    base: &str,
    ran: &Ran,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let lands = |git: &GitCli, name: &str| {
        let new = push(git, &repo.url(), base, name).expect("push");
        let (tip, _) = branch_at(&repo.dir, name).expect("the branch");
        assert_eq!(tip, new.as_str(), "{name}");
        ran.take()
    };
    ran.take();
    (
        lands(&plain(tmp), "boneli/plain"),
        lands(&cli(tmp), "boneli/settings"),
    )
}

/// Executable hooks in the repository's own `hooks`, with a working tree
/// and bare: a plain push runs all five, the adapter's runs none.
#[test]
fn push_runs_no_hook_of_a_local_repository() {
    let tmp = TempDir::new("receive-hooks");
    let ran = Ran::new(&tmp);
    let (source, base) = source(&tmp, "src");
    let bare = bare(&tmp, &source, "bare.git");
    for (repo, hooks) in [
        (&source, source.dir.join(".git/hooks")),
        (&bare, bare.dir.join("hooks")),
    ] {
        ran.hooks(&hooks);
        let (without, with) = ran_without_and_with(&tmp, repo, &base, &ran);
        assert_eq!(without, names(&HOOKS), "{hooks:?}: the premise");
        assert_eq!(with, names(&[]), "{hooks:?}");
    }
}

/// The same hooks in a directory that `core.hooksPath` names, from each
/// file the receiving git reads the value from.
#[test]
fn push_runs_no_hook_named_by_core_hooks_path() {
    let tmp = TempDir::new("receive-hooks-path");
    let ran = Ran::new(&tmp);
    let hooks = tmp.path().join("hooks-elsewhere");
    ran.hooks(&hooks);
    let hooks = hooks.display().to_string();
    let included = tmp.path().join("hooks.inc");
    fs::write(&included, format!("[core]\n\thooksPath = {hooks}\n")).expect("write");
    let included = included.display().to_string();
    let rows: [(&str, &[&[&str]]); 3] = [
        ("config", &[&["core.hooksPath", &hooks]]),
        ("include", &[&["include.path", &included]]),
        (
            "config.worktree",
            &[
                &["extensions.worktreeConfig", "true"],
                &["--worktree", "core.hooksPath", &hooks],
            ],
        ),
    ];
    for (name, settings) in rows {
        let (source, base) = source(&tmp, name);
        for args in settings {
            fgit(&source.dir, &[&["config"], *args].concat());
        }
        assert_eq!(
            source.dir.join(".git/config.worktree").exists(),
            name == "config.worktree"
        );
        let (without, with) = ran_without_and_with(&tmp, &source, &base, &ran);
        assert_eq!(without, names(&HOOKS), "{name}: the premise");
        assert_eq!(with, names(&[]), "{name}");
    }
}

/// The major and minor version of the test's own git.
fn git_version() -> (u64, u64) {
    let text = fgit(Path::new("/"), &["version"]);
    let number = text.split_whitespace().nth(2).expect("a version");
    let mut parts = number.split('.').map(|p| p.parse().expect("a number"));
    (parts.next().expect("major"), parts.next().expect("minor"))
}

/// Hooks that the configuration defines (`hook.<name>.command`, git 2.54
/// and later), which `core.hooksPath` does not switch off; also when the
/// repository switches each event on. git 2.54 has no switch per event, a
/// known limit, and an older git has no such hooks.
#[test]
fn push_runs_no_hook_named_by_a_hook_command() {
    let version = git_version();
    if version < (2, 55) {
        println!("skipped: git {version:?} cannot switch off hook.<name>.command (from 2.55 on)");
        return;
    }
    let tmp = TempDir::new("receive-hook-command");
    let ran = Ran::new(&tmp);
    for enabled in [false, true] {
        let (source, base) = source(&tmp, &format!("src-{enabled}"));
        for event in HOOKS {
            let set = |key: &str, value: &str| {
                fgit(&source.dir, &["config", key, value]);
            };
            set(&format!("hook.my-{event}.command"), &ran.command(event));
            set(&format!("hook.my-{event}.event"), event);
            if enabled {
                set(&format!("hook.my-{event}.enabled"), "true");
                set(&format!("hook.{event}.enabled"), "true");
            }
        }
        let (without, with) = ran_without_and_with(&tmp, &source, &base, &ran);
        assert_eq!(without, names(&HOOKS), "enabled {enabled}: the premise");
        assert_eq!(with, names(&[]), "enabled {enabled}");
    }
}

/// A repository with an alternate: the receiving git asks
/// `core.alternateRefsCommand` for the alternate's tips.
#[test]
fn push_runs_no_alternate_refs_command() {
    let tmp = TempDir::new("receive-alternate");
    let ran = Ran::new(&tmp);
    let (origin, base) = source(&tmp, "origin");
    let shared = tmp.path().join("shared");
    let (from, to) = (origin.dir.display(), shared.display());
    fgit(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--shared",
            &from.to_string(),
            &to.to_string(),
        ],
    );
    let shared = Source { dir: shared };
    assert!(shared.dir.join(".git/objects/info/alternates").is_file());
    let command = ran.command("alternate-refs");
    fgit(
        &shared.dir,
        &["config", "core.alternateRefsCommand", &command],
    );
    let (without, with) = ran_without_and_with(&tmp, &shared, &base, &ran);
    assert_eq!(without, names(&["alternate-refs"]), "the premise");
    assert_eq!(with, names(&[]));
}

/// The auto gc a push starts in the receiving repository, by default and
/// with the value set there. Read from git's trace: git starts it whether
/// or not a gc is due.
#[test]
fn push_starts_no_gc_in_a_local_repository() {
    let tmp = TempDir::new("receive-gc");
    let trace = tmp.path().join("trace2.json");
    let tracing = tracing_git(&tmp, &trace);
    let filtered = without_receive_pack(&tmp, &tracing);
    for set in [false, true] {
        let (source, base) = source(&tmp, &format!("src-{set}"));
        if set {
            fgit(&source.dir, &["config", "receive.autogc", "true"]);
        }
        let gc_started = |git: &Path, name: &str| {
            let git = open(&tmp, git, DEFAULT_MAX_NODES);
            let _ = fs::remove_file(&trace);
            push(&git, &source.url(), &base, name).expect("push");
            let events = fs::read_to_string(&trace).expect("a trace");
            assert!(
                events.contains("\"event\":\"cmd_name\"")
                    && events.contains("\"name\":\"receive-pack\""),
                "{name}: the trace holds the receiving side"
            );
            events.lines().any(|line| {
                line.contains("\"event\":\"child_start\"")
                    && (line.contains("\"maintenance\",\"run\",\"--auto\"")
                        || line.contains("\"gc\",\"--auto\""))
            })
        };
        assert!(gc_started(&filtered, "boneli/plain"), "{set}: the premise");
        assert!(!gc_started(&tracing, "boneli/settings"), "{set}");
    }
}

/// A push to the branch that is checked out there, before its first
/// commit, is refused whatever `receive.denyCurrentBranch` says. Without
/// the value git refuses it by itself; the other three let it land.
#[test]
fn push_into_the_checked_out_branch_is_refused() {
    const NAME: &str = "boneli/current";
    let tmp = TempDir::new("receive-current");
    let (plain, git) = (plain(&tmp), cli(&tmp));
    for (value, landed) in [
        (None, false),
        (Some("warn"), true),
        (Some("ignore"), true),
        (Some("false"), true),
    ] {
        let on_branch = |side: &str| {
            let (source, base) = source(&tmp, &format!("{side}-{}", value.unwrap_or("unset")));
            let head = format!("refs/heads/{NAME}");
            fgit(&source.dir, &["symbolic-ref", "HEAD", &head]);
            if let Some(value) = value {
                fgit(&source.dir, &["config", "receive.denyCurrentBranch", value]);
            }
            (source, base)
        };
        let (repo, base) = on_branch("plain");
        let pushed = push(&plain, &repo.url(), &base, NAME);
        assert_eq!(pushed.is_ok(), landed, "{value:?}: the premise");
        assert_eq!(branch_at(&repo.dir, NAME).is_some(), landed, "{value:?}");

        let (repo, base) = on_branch("settings");
        let detail = failed(push(&git, &repo.url(), &base, NAME));
        assert!(
            detail.contains("refusing to update checked out branch"),
            "{value:?}: {detail}"
        );
        assert_eq!(branch_at(&repo.dir, NAME), None, "{value:?}");
        push(&git, &repo.url(), &base, "boneli/another").expect("another branch lands");
    }
}

/// A hook that refuses pushes is no longer asked, so the push lands.
#[test]
fn a_refusing_hook_is_not_asked() {
    let tmp = TempDir::new("receive-refusing");
    let ran = Ran::new(&tmp);
    let (source, base) = source(&tmp, "src");
    ran.hook(&source.dir.join(".git/hooks"), "pre-receive", 1);
    failed(push(&plain(&tmp), &source.url(), &base, "boneli/plain"));
    assert_eq!(branch_at(&source.dir, "boneli/plain"), None);
    assert_eq!(ran.take(), names(&["pre-receive"]), "the premise");
    push(&cli(&tmp), &source.url(), &base, "boneli/settings").expect("push");
    assert!(branch_at(&source.dir, "boneli/settings").is_some());
    assert_eq!(ran.take(), names(&[]));
}

/// `receive.procReceiveRefs` hands the update of a ref to the
/// `proc-receive` hook. It does not run, and git fails the push instead of
/// updating the ref itself.
#[test]
fn proc_receive_is_not_run() {
    let tmp = TempDir::new("receive-proc");
    let ran = Ran::new(&tmp);
    let (source, base) = source(&tmp, "src");
    ran.hook(&source.dir.join(".git/hooks"), "proc-receive", 0);
    let key = "receive.procReceiveRefs";
    fgit(&source.dir, &["config", key, "refs/heads"]);
    failed(push(&plain(&tmp), &source.url(), &base, "boneli/plain"));
    assert_eq!(ran.take(), names(&["proc-receive"]), "the premise");
    failed(push(&cli(&tmp), &source.url(), &base, "boneli/settings"));
    assert_eq!(ran.take(), names(&[]));
    assert_eq!(branch_at(&source.dir, "boneli/settings"), None);
}

/// The receiving command goes through a shell, and git quotes the path
/// behind it. Every form of a local repository takes the push: a path with
/// shell characters, a link, a `.git` file and a linked worktree.
#[test]
fn push_lands_at_a_path_with_shell_characters() {
    let tmp = TempDir::new("receive-path");
    let ran = Ran::new(&tmp);
    let at = |name: &str| tmp.path().join(name);
    let (odd, base) = source(&tmp, "it's;$HOME*\"`x`&");
    symlink(&odd.dir, at("link")).expect("a link");
    let moved = at("git-dir").display().to_string();
    fgit(&odd.dir, &["init", "-q", "--separate-git-dir", &moved]);
    assert!(odd.dir.join(".git").is_file(), "a .git file");
    let linked = at("linked").display().to_string();
    fgit(&odd.dir, &["worktree", "add", "-q", "--detach", &linked]);
    let (direct, direct_base) = source(&tmp, "$(x)|'");
    ran.hooks(&at("git-dir/hooks"));
    ran.hooks(&direct.dir.join(".git/hooks"));
    let git = cli(&tmp);
    for (n, (dir, base)) in [
        (odd.dir.clone(), &base),
        (at("link"), &base),
        (at("linked"), &base),
        (direct.dir.clone(), &direct_base),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("boneli/form-{n}");
        let new = push(&git, &Source { dir: dir.clone() }.url(), base, &name)
            .unwrap_or_else(|e| panic!("{}: {e:?}", dir.display()));
        let (tip, _) = branch_at(&dir, &name).expect("the branch");
        assert_eq!(tip, new.as_str(), "{}", dir.display());
        assert_eq!(ran.take(), names(&[]), "{}", dir.display());
    }
}

/// The settings go to a `file://` URL and to no other. The `https://` URL
/// here is mapped to a second local repository by the git the adapter runs,
/// so the push really happens: its arguments are the ones before #467, and
/// that repository's hooks run as a server's do.
#[test]
fn only_a_file_url_gets_the_receive_settings() {
    const HTTPS: &str = "https://git.example.invalid/acme/app.git";
    const NAME: &str = "boneli/args";
    let tmp = TempDir::new("receive-only-file");
    let ran = Ran::new(&tmp);
    let (source, base) = source(&tmp, "src");
    let server = bare(&tmp, &source, "server.git");
    ran.hooks(&source.dir.join(".git/hooks"));
    ran.hooks(&server.dir.join("hooks"));
    let mapping = tmp.path().join("mapping-git");
    write_executable(
        &mapping,
        format!(
            "#!/bin/sh\nexec '{real}' -c 'url.{to}.insteadOf={HTTPS}' \"$@\"\n",
            real = host_git().display(),
            to = server.url().as_str(),
        )
        .as_bytes(),
    );
    let recorder = Recorder::wrapping(&tmp, &mapping);
    let git = open(&tmp, &recorder.git, DEFAULT_MAX_NODES);
    let lease = format!("--force-with-lease=refs/heads/{NAME}:");
    for (url, dir, settings, hooks) in [
        (source.url(), &source.dir, &[RECEIVE_PACK][..], &[][..]),
        (RepoUrl::new(HTTPS.to_owned()), &server.dir, &[], &HOOKS),
    ] {
        recorder.clear();
        let new = push(&git, &url, &base, NAME).expect("push");
        assert!(branch_at(dir, NAME).is_some(), "{url:?}");
        assert_eq!(ran.take(), names(hooks), "{url:?}");
        let calls = recorder.calls();
        let (pushes, others): (Vec<Call>, Vec<Call>) = calls
            .into_iter()
            .partition(|c| c.subcommand() == Some("push"));
        assert_eq!(pushes.len(), 1, "{url:?}");
        let refspec = format!("{}:refs/heads/{NAME}", new.as_str());
        let want = [
            &["push", "--porcelain", "--no-verify"],
            settings,
            &[&lease, "--", url.as_str(), &refspec],
        ]
        .concat();
        assert!(pushes[0].args[0].starts_with("--git-dir="));
        assert_eq!(pushes[0].args[1..], want, "{url:?}");
        for sub in ["fetch", "ls-remote"] {
            assert!(others.iter().any(|c| c.subcommand() == Some(sub)), "{sub}");
        }
        for call in &others {
            assert!(
                call.args.iter().all(|a| !a.contains("--receive-pack")),
                "{call:?}"
            );
        }
    }
}
