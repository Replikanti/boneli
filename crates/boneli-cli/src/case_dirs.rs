//! Where the directories and the repositories of a benchmark command may
//! lie (ADR-119, D3): never in this project's own repository, whose public
//! clone would then hold a private case, its failure texts or its pushed
//! branches.
//!
//! ADR-100 D11 and ADR-113 judge against the checkout a test runs in. An
//! installed program has none, so here "this repository" is both of:
//!
//! - **the checkout the program was built from**: `CARGO_MANIFEST_DIR` as
//!   compiled in, when it still exists and lies in a working tree. All of
//!   that repository's working trees and git directories count, and the
//!   directory of the running program is its build's output. A released
//!   binary's build path does not exist on an operator's host, and then
//!   this part says nothing;
//! - **any clone of this project**: a repository that has the object of
//!   one of the project's root commits ([`ROOT_COMMITS`]), on a ref or
//!   not. It is asked of each case repository and of the working tree, if
//!   there is one, that a directory lies in, so no `git add -A` in any
//!   clone stages a case. A shallow repository or a partial clone may
//!   lack the object and be a clone all the same, so it is refused.
//!
//! The process's working directory is never read: an operator may well
//! stand in the private repository that holds the case set, which stays
//! allowed. What git cannot answer refuses. No refusal holds a value: it
//! names the flag, or for a case repository only the rule.

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use boneli_app::RepoUrl;
use boneli_domain::CommitSha;
use boneli_git_cli::case_repository::{
    NoAnswer, Outside, RepoRule, holds_one_of, repository_rule, working_tree_root, working_trees,
};
use boneli_private_dir::existing::{Existing, ExistingError, open_existing};
use boneli_private_dir::lock::FileLock;

/// This project's root commits: the first of `main` and every branch from
/// it, the second of the branch `ledger`, a history of its own. A clone of
/// one branch has the object of that branch's root only. Checked by hand
/// (ADR-119, D3): the output of
/// `git rev-list --max-parents=0 --remotes=origin` with every branch
/// fetched, since the checkout CI tests in has one commit only. A branch
/// with a new root needs that root here.
pub const ROOT_COMMITS: [&str; 2] = [
    "ef1af3178e71d6be9ad78b7a17741188f19507cf",
    "76ff5dd4d9e328918794193a1906ae32b03dbb01",
];

/// The flag of the case set.
pub const CASES: &str = "--cases";
/// The flag of the out directory.
pub const OUT: &str = "--out";

/// Why a case repository is refused before any fetch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaseRepoRule {
    /// A rule of `boneli_git_cli::case_repository` (ADR-100 D11, ADR-113,
    /// ADR-120, ADR-127).
    Rule(RepoRule),
    /// Inside the out directory.
    InsideOut,
    /// It has one of this project's root commits.
    Clone,
    /// It is shallow, so what it lacks says nothing.
    Shallow,
    /// It is a partial clone, so what it lacks says nothing.
    Partial,
    /// git cannot tell whether it has one of the root commits.
    HistoryUnreadable,
}

impl CaseRepoRule {
    /// The rule's fixed name.
    pub fn name(self) -> &'static str {
        match self {
            CaseRepoRule::Rule(rule) => rule.name(),
            CaseRepoRule::InsideOut => "inside the out directory",
            CaseRepoRule::Clone => "a clone of this project",
            CaseRepoRule::Shallow => {
                "a shallow repository: complete its history with git fetch --unshallow"
            }
            CaseRepoRule::Partial => "a partial clone: use a full clone",
            CaseRepoRule::HistoryUnreadable => "its history cannot be read",
        }
    }
}

/// A directory refused: the flag that named it and the rule, never its
/// path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirRefused {
    /// The flag.
    pub flag: &'static str,
    /// The rule, which reads after the flag.
    pub why: String,
}

impl fmt::Display for DirRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.flag, self.why)
    }
}

/// A directory of the program's own, by what a refusal calls it, which
/// neither the case set nor the out directory may lie in.
pub type Own<'a> = (&'a Path, &'static str);

/// The checkout the program was built from.
#[derive(Clone, Debug)]
struct BuiltFrom {
    /// The root of the working tree.
    checkout: PathBuf,
    /// Every working tree of its repository.
    trees: Vec<PathBuf>,
}

/// This project's repository, as far as this host has one.
#[derive(Clone, Debug)]
pub struct Project {
    git: PathBuf,
    root_commits: Vec<CommitSha>,
    /// The running program.
    program: PathBuf,
    built: Option<BuiltFrom>,
}

/// The two directories of a benchmark command, checked; the out
/// directory's lock is held until this drops.
#[derive(Debug)]
pub struct CaseDirs {
    /// The case set, resolved.
    pub cases: PathBuf,
    /// The out directory, resolved.
    pub out: PathBuf,
    _lock: FileLock,
}

impl Project {
    /// The project of the running program, asked with `git`, the git
    /// program's absolute path.
    pub fn of_this_program(git: &Path) -> Result<Project, String> {
        let roots = ROOT_COMMITS
            .iter()
            .map(|root| CommitSha::parse(root).map_err(|e| format!("a root commit: {e:?}")))
            .collect::<Result<Vec<_>, _>>()?;
        let program = std::env::current_exe()
            .map_err(|e| format!("the running program's path: {}", e.kind()))?;
        Project::new(git, Path::new(env!("CARGO_MANIFEST_DIR")), &program, roots)
    }

    /// The project whose root commits are `root_commits` and whose program
    /// `program` was built from the package directory `package`, which may
    /// be gone.
    pub fn new(
        git: &Path,
        package: &Path,
        program: &Path,
        root_commits: Vec<CommitSha>,
    ) -> Result<Project, String> {
        let told = |why: &str| format!("the checkout this program was built from: {why}");
        let built = match fs::metadata(package) {
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => None,
            Err(e) => return Err(told(&e.kind().to_string())),
            Ok(_) => match working_tree_root(git, package).map_err(told)? {
                None => None,
                Some(checkout) => Some(BuiltFrom {
                    trees: working_trees(git, &checkout).map_err(told)?,
                    checkout,
                }),
            },
        };
        Ok(Project {
            git: git.to_path_buf(),
            root_commits,
            program: program.to_path_buf(),
            built,
        })
    }

    /// The directory the build put the program in.
    fn program_dir(&self) -> &Path {
        self.program.parent().unwrap_or(&self.program)
    }

    /// One directory under the rules of [`Project::open_dirs`].
    fn dir(
        &self,
        flag: &'static str,
        path: &Path,
        own: &[Own<'_>],
    ) -> Result<Existing, DirRefused> {
        let refused = |why: String| DirRefused { flag, why };
        let mut outside: Vec<Own<'_>> = Vec::new();
        if let Some(built) = &self.built {
            for tree in &built.trees {
                outside.push((
                    tree.as_path(),
                    "a working tree of the checkout this program is from",
                ));
            }
            outside.push((self.program_dir(), "this program's build directory"));
        }
        outside.extend(own);
        let paths: Vec<&Path> = outside.iter().map(|(path, _)| *path).collect();
        let dir = open_existing(path, &paths).map_err(|e| {
            refused(match e {
                ExistingError::Inside(n) => match outside.get(n) {
                    Some((_, what)) => format!("lies inside {what}"),
                    None => e.to_string(),
                },
                _ => e.to_string(),
            })
        })?;
        let tree = working_tree_root(&self.git, dir.path())
            .map_err(|_| refused(String::from("lies in a repository git cannot read")))?;
        if let Some(tree) = tree {
            let why = match holds_one_of(&self.git, &tree, &self.root_commits) {
                Ok(false) => return Ok(dir),
                Ok(true) => "lies inside a clone of this project",
                Err(NoAnswer::Shallow) => {
                    "lies in a shallow repository, which may be a clone of this project: \
                     complete its history with git fetch --unshallow"
                }
                Err(NoAnswer::Partial) => {
                    "lies in a partial clone, which may be one of this project: use a full clone"
                }
                Err(NoAnswer::Unreadable) => "lies in a repository whose history git cannot read",
            };
            return Err(refused(String::from(why)));
        }
        Ok(dir)
    }

    /// Opens the case set `cases` and the out directory `out`, in this
    /// order, each under the same rules: absolute, a directory of mode
    /// 0700 owned by the user and not a symbolic link
    /// (`boneli_private_dir::existing`); resolved, outside every working
    /// tree of the checkout the program is from and its build directory,
    /// outside every directory of `own`, and in no clone of this project.
    /// Then neither may lie inside the other, and the lock of the out
    /// directory is taken, which one command holds at a time.
    pub fn open_dirs(
        &self,
        cases: &Path,
        out: &Path,
        own: &[Own<'_>],
    ) -> Result<CaseDirs, DirRefused> {
        let cases = self.dir(CASES, cases, own)?;
        let out = self.dir(OUT, out, own)?;
        if out.path().starts_with(cases.path()) || cases.path().starts_with(out.path()) {
            return Err(DirRefused {
                flag: OUT,
                why: format!("and {CASES} lie one inside the other"),
            });
        }
        let lock = out.take_lock().map_err(|e| DirRefused {
            flag: OUT,
            why: e.to_string(),
        })?;
        Ok(CaseDirs {
            cases: cases.path().to_path_buf(),
            out: out.path().to_path_buf(),
            _lock: lock,
        })
    }

    /// The rule for the case repositories of a command on `dirs`, with
    /// `work` as the program's work directory.
    pub fn repositories(&self, dirs: &CaseDirs, work: &Path) -> Result<Repositories, String> {
        let work = work.canonicalize().unwrap_or_else(|_| work.to_path_buf());
        let outside = match &self.built {
            Some(built) => Outside::of(
                &self.git,
                &built.checkout,
                self.program_dir(),
                &dirs.cases,
                &work,
            )
            .map_err(|why| format!("the checkout this program was built from: {why}"))?,
            None => Outside {
                uid: fs::metadata("/proc/self").ok().map(|m| m.uid()),
                git_dirs: Vec::new(),
                // No build here, so no build directory: the program's own
                // file, which nothing lies inside.
                target: self.program.clone(),
                trees: Vec::new(),
                cases: dirs.cases.clone(),
                work,
            },
        };
        Ok(Repositories {
            git: self.git.clone(),
            root_commits: self.root_commits.clone(),
            outside,
            out: dirs.out.clone(),
        })
    }
}

/// The rule for case repositories: `boneli_git_cli::case_repository`'s
/// against the checkout the program is from, the out directory, and no
/// clone of this project.
#[derive(Clone, Debug)]
pub struct Repositories {
    git: PathBuf,
    root_commits: Vec<CommitSha>,
    outside: Outside,
    out: PathBuf,
}

impl Repositories {
    /// The resolved path of the case repository `url`, or why it is
    /// refused.
    pub fn check(&self, url: &RepoUrl) -> Result<PathBuf, CaseRepoRule> {
        let path = repository_rule(&self.git, url, &self.outside).map_err(CaseRepoRule::Rule)?;
        if path.starts_with(&self.out) {
            return Err(CaseRepoRule::InsideOut);
        }
        match holds_one_of(&self.git, &path, &self.root_commits) {
            Ok(false) => Ok(path),
            Ok(true) => Err(CaseRepoRule::Clone),
            Err(NoAnswer::Shallow) => Err(CaseRepoRule::Shallow),
            Err(NoAnswer::Partial) => Err(CaseRepoRule::Partial),
            Err(NoAnswer::Unreadable) => Err(CaseRepoRule::HistoryUnreadable),
        }
    }
}

#[cfg(test)]
mod tests;
