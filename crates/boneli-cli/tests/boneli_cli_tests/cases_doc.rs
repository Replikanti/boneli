//! What `docs/cases.md` tells an operator to type or copy works: the
//! example's replica configuration loads in the replica format (ADR-058)
//! under the default policy, so the documented case is complete (the cases
//! adapter reads the file as bytes only, ADR-100 D5; this root holds the
//! format's loader); the documented `case build` is a command line of this
//! program; and the recovery commands delete a case's branches.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use boneli_app::{ImageOrigin, ReplicaConfig};
use boneli_cli::args::{self, Invocation};
use boneli_replica_toml::config::{LoadPolicy, load};

use crate::run::{git, host_git};
use crate::support::Scratch;

/// The workspace's document `name`.
fn doc(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs")
        .join(name);
    fs::read_to_string(path).unwrap_or_else(|e| panic!("docs/{name}: {e}"))
}

#[test]
fn documented_case_replica_loads() {
    let doc = doc("cases.md");
    let start = doc
        .find("```toml case-0001/replica.toml\n")
        .expect("the example's replica block");
    let body = &doc[start..];
    let body = &body[body.find('\n').expect("line") + 1..];
    let body = &body[..body.find("\n```").expect("end") + 1];
    let config = ReplicaConfig {
        bytes: body.as_bytes().to_vec(),
        origin: ImageOrigin::Operator,
    };
    if let Err(e) = load(&config, &LoadPolicy::default()) {
        panic!("the example's replica configuration does not load: {e:?}");
    }
}

/// The first ```sh block of `doc` after the line `after` that holds
/// `holding`, its lines with a trailing ` \` taken off.
fn doc_block(doc: &str, after: &str, holding: &str) -> Vec<String> {
    let start = doc.find(after).unwrap_or_else(|| panic!("no {after:?}"));
    let mut rest = &doc[start..];
    loop {
        let open = rest.find("```sh\n").expect("a sh block");
        let body = &rest[open + 6..];
        let close = body.find("```").expect("a closed block");
        let block = &body[..close];
        if block.contains(holding) {
            return block
                .lines()
                .map(|l| l.trim().trim_end_matches('\\').trim_end().to_owned())
                .filter(|l| !l.is_empty())
                .collect();
        }
        rest = &body[close + 3..];
    }
}

/// The `case build` an operator reads, its form in both documents and the
/// whole command with its scope, is a command line this program takes, and
/// every path of the example is absolute, as `--cases` and `--out` must be.
#[test]
fn documented_command_is_taken() {
    let parse = |line: &str| {
        let (_, own) = line.split_once("boneli ").expect("the program");
        args::parse(own.split_whitespace().map(OsString::from))
            .unwrap_or_else(|e| panic!("{line:?}: {e}"))
    };
    let form = "boneli case build --config <file> --cases <dir> --out <dir> [--case <id>]";
    for name in ["cases.md", "cli.md"] {
        assert!(doc(name).lines().any(|l| l == form), "{name}");
    }
    let whole = form
        .replace(['[', ']'], "")
        .replace("<id>", "case-0001")
        .replace(['<', '>'], "/");
    let Invocation::CaseBuild { case, .. } = parse(&whole) else {
        panic!("no case build: {whole}");
    };
    assert_eq!(case.expect("--case").as_str(), "case-0001");

    let block = doc_block(&doc("cases.md"), "## Building a case set", "systemd-run");
    let Invocation::CaseBuild {
        config,
        cases,
        out,
        case: None,
    } = parse(&block.join(" "))
    else {
        panic!("no case build of a whole set: {block:?}");
    };
    for path in [config, cases, out] {
        assert!(path.is_absolute(), "{path:?}");
    }
}

/// A shell's environment with nothing of the user's git configuration.
fn plain(program: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("LC_ALL", "C");
    command
}

/// A bare repository at `<base>/repo.git` with one commit on `main` and
/// the branches `boneli/case-c1-base` and `-fixed`.
fn repo_with_case_branches(base: &Path) -> PathBuf {
    git(base, &["init", "-q", "-b", "main", "src"]);
    git(
        &base.join("src"),
        &["commit", "-q", "--allow-empty", "-m", "base"],
    );
    git(base, &["clone", "-q", "--bare", "src", "repo.git"]);
    let repo = base.join("repo.git");
    for branch in ["boneli/case-c1-base", "boneli/case-c1-fixed"] {
        git(&repo, &["branch", branch, "HEAD"]);
    }
    repo
}

fn branches(repo: &Path) -> Vec<String> {
    git(repo, &["for-each-ref", "--format=%(refname)", "refs/heads"])
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Runs each line of `block` through `sh -c` in `cwd`, which is in no
/// repository, and gives each exit code.
fn run_lines(block: &[String], cwd: &Path) -> Vec<i32> {
    block
        .iter()
        .map(|line| {
            plain(Path::new("/bin/sh"), cwd)
                .args(["-c", line])
                .output()
                .expect("sh")
                .status
                .code()
                .unwrap_or(-1)
        })
        .collect()
}

/// The recovery commands of `docs/cases.md` delete both case branches
/// from a plain shell outside any repository, each a no-op when its
/// branch is gone (`git push <url> --delete` exits 128 outside a
/// repository).
#[test]
fn recovery_commands_run_from_a_plain_shell() {
    let doc = doc("cases.md");
    let scratch = Scratch::new();
    let base = scratch.path();
    let repo = repo_with_case_branches(base);
    let elsewhere = base.join("elsewhere");
    fs::create_dir(&elsewhere).expect("a directory in no repository");
    let not_a_repo = plain(&host_git(), &elsewhere)
        .args(["rev-parse", "--git-dir"])
        .output()
        .expect("git");
    assert!(
        !not_a_repo.status.success(),
        "the shell's directory is in a repository"
    );
    // The file:// form.
    let local: Vec<String> = doc_block(&doc, "## Building a case", "update-ref -d")
        .iter()
        .map(|l| {
            l.replace("<repository path>", repo.to_str().expect("UTF-8"))
                .replace("<id>", "c1")
        })
        .collect();
    assert_eq!(local.len(), 2, "one command per branch");
    assert_eq!(branches(&repo).len(), 3);
    assert_eq!(run_lines(&local, &elsewhere), [0, 0]);
    assert_eq!(
        branches(&repo),
        ["refs/heads/main"],
        "the case branches went"
    );
    assert_eq!(
        run_lines(&local, &elsewhere),
        [0, 0],
        "a missing branch is a no-op"
    );
    assert_eq!(
        branches(&repo),
        ["refs/heads/main"],
        "only the case branches"
    );
    // The form for a forge, through a scratch repository; a file:// URL
    // stands in for the forge.
    fs::remove_dir_all(&repo).expect("remove");
    fs::remove_dir_all(base.join("src")).expect("remove");
    let repo = repo_with_case_branches(base);
    let url = format!("file://{}", repo.display());
    let through = base.join("scratch");
    let remote: Vec<String> = doc_block(&doc, "## Building a case", "push <case repository>")
        .iter()
        .map(|l| {
            l.replace("<scratch>", through.to_str().expect("UTF-8"))
                .replace("<case repository>", &url)
                .replace("<id>", "c1")
        })
        .collect();
    assert_eq!(remote.len(), 3, "init and one push per branch");
    assert_eq!(run_lines(&remote, &elsewhere), [0, 0, 0]);
    assert_eq!(
        branches(&repo),
        ["refs/heads/main"],
        "the case branches went"
    );
    // What the text says of a push outside a repository.
    let plain_push = plain(&host_git(), &elsewhere)
        .args(["push", &url, "--delete", "boneli/case-c1-base"])
        .output()
        .expect("git");
    assert_eq!(plain_push.status.code(), Some(128));
}
