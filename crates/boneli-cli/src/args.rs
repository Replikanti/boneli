//! The command line (ADR-093, D2), in the style of the egress proxy's
//! (ADR-006, D1): the form `--flag value`, each flag once, and a value is
//! taken as it is, whatever bytes it has, also when it looks like a flag.
//! The one switch, `--dry-run` of `debug`, takes no value: given twice or
//! with `=` it is refused (ADR-114, D8, which amends ADR-093 D2). An error
//! names the flag and never the value, which an operator may have pasted
//! from anywhere.

use std::ffi::OsString;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use boneli_app::RepoUrl;
use boneli_domain::{CommitSha, RunId};
use boneli_git_cli::Transports;
use boneli_replica_toml::{Repository, RepositoryProblem};

use crate::log::escaped;
use crate::trust::RootName;

/// What `--help` prints.
pub const HELP: &str = "\
boneli: reproduce a bug in a replica and find its root cause

usage: boneli check --config <file>
       boneli run --config <file> --replica <file> --ticket <file>
       boneli debug --config <file> --replica <file> --ticket <file>
                    --base <sha> [--previous <run>] [--dry-run]
       boneli onboard --config <file> --repository <url> --commit <sha>
                      [--replica <file>]
       boneli trust refresh --config <file> [--root sigstore|github]
       boneli --help

commands:
  check           read the configuration, sweep what a dead process left,
                  open the image store and build the sandbox adapter (its
                  host checks run), then exit; nothing is pulled and no pod
                  is started
  run             the replica's repository at its commit, the replica
                  prepared, a green baseline, the probe of the agent pod's
                  network, the triage job, and a summary in the run store
  debug           the ticket end to end on the replica at --base: the base
                  checked first, then triage, reproduction, root cause, the
                  fix and its gates, and a pull request or triage questions
                  on the forge; a summary in the run store
  onboard         build the repository's replica configuration at its
                  commit: the environment agent proposes it (or --replica
                  gives it), the builder checks it in real pods, and a
                  record of the build goes to the run store
  trust refresh   refresh trusted_root.json of every configured TUF root
                  through TUF, sigstore first, or of the one --root names;
                  a root that fails does not stop the other

options:
  --config <file>   the configuration file (docs/cli.md lists its keys)
  --replica <file>  run and debug: the replica's configuration; onboard:
                    the operator's configuration, built without an agent
  --ticket <file>   run and debug: the ticket
  --base <sha>      debug only: the full commit SHA to debug at
  --previous <run>  debug only: the run whose triage questions the ticket
                    now answers
  --dry-run         debug only: no GitHub App and no token; the pull
                    request or the questions stay in memory
  --repository <url> onboard only: the repository, https:// only
  --commit <sha>    onboard only: the commit, 40 hex digits
  --root <name>     trust refresh only: sigstore or github
  --help            this text

exit codes:
  0   done (debug: delivered, or triage asked questions)
  1   a check, a run or an onboarding did not hold (a root that did not
      refresh, a debug run that ended in any other way, a build that did
      not end ready)
  2   the command line, the configuration or the host was refused

The log goes to standard error, one JSON object per line.
";

/// What the command line asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    /// `--help`.
    Help,
    /// `check`: load, sweep, build the adapter, exit.
    Check {
        /// `--config`.
        config: PathBuf,
    },
    /// `run`: the M0 run (ADR-106).
    Run {
        /// `--config`.
        config: PathBuf,
        /// `--replica`.
        replica: PathBuf,
        /// `--ticket`.
        ticket: PathBuf,
    },
    /// `debug`: one ticket end to end (ADR-114).
    Debug {
        /// `--config`.
        config: PathBuf,
        /// `--replica`.
        replica: PathBuf,
        /// `--ticket`.
        ticket: PathBuf,
        /// `--base`.
        base: CommitSha,
        /// `--previous`.
        previous: Option<RunId>,
        /// `--dry-run`.
        dry_run: bool,
    },
    /// `onboard`: one build of a repository's replica configuration
    /// (ADR-112, D4).
    Onboard {
        /// `--config`.
        config: PathBuf,
        /// `--repository`, checked by `Transports::Https`.
        repo: RepoUrl,
        /// `--commit`.
        commit: CommitSha,
        /// `--replica`: the operator's configuration; `None` for an
        /// agent's build.
        replica: Option<PathBuf>,
    },
    /// `trust refresh`: refresh the configured TUF roots (ADR-095).
    TrustRefresh {
        /// `--config`.
        config: PathBuf,
        /// `--root`; `None` means every configured one.
        root: Option<RootName>,
    },
}

/// A command line that is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

fn refused(message: impl Into<String>) -> UsageError {
    UsageError(message.into())
}

/// The commands, as the words that name them.
const COMMANDS: [&[&[u8]]; 5] = [
    &[b"check"],
    &[b"run"],
    &[b"debug"],
    &[b"onboard"],
    &[b"trust", b"refresh"],
];

/// The flags that take a value.
const FLAGS: [&str; 8] = [
    "--config",
    "--replica",
    "--ticket",
    "--root",
    "--base",
    "--previous",
    "--repository",
    "--commit",
];

/// The one switch: a flag that takes no value.
const DRY_RUN: &str = "--dry-run";

/// Reads the arguments, without the program's name. `--help` wins over
/// whatever follows it.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Invocation, UsageError> {
    let mut args = args.into_iter().enumerate();
    let mut words: Vec<&[u8]> = Vec::new();
    let mut values: [Option<OsString>; 8] = Default::default();
    let mut dry_run = false;
    while let Some((at, arg)) = args.next() {
        match arg.as_bytes() {
            b"--help" => return Ok(Invocation::Help),
            flag if flag == DRY_RUN.as_bytes() => {
                if dry_run {
                    return Err(refused(format!("{DRY_RUN} is given twice")));
                }
                dry_run = true;
            }
            flag if flag.starts_with(DRY_RUN.as_bytes())
                && flag.get(DRY_RUN.len()) == Some(&b'=') =>
            {
                return Err(refused(format!(
                    "{DRY_RUN} is given with '=': it is a switch and takes no value"
                )));
            }
            flag if FLAGS.iter().any(|f| f.as_bytes() == flag) => {
                let Some(slot) = FLAGS.iter().position(|f| f.as_bytes() == flag) else {
                    continue;
                };
                let name = FLAGS[slot];
                let (_, value) = args
                    .next()
                    .ok_or_else(|| refused(format!("{name} needs a value")))?;
                if values[slot].replace(value).is_some() {
                    return Err(refused(format!("{name} is given twice")));
                }
            }
            flag if flag.starts_with(b"-") => {
                let name = flag.split(|&b| b == b'=').next().unwrap_or(flag);
                return Err(refused(if name.len() < flag.len() {
                    format!(
                        "{} is given with '=': a value is the next argument",
                        escaped(name)
                    )
                } else {
                    format!("unknown flag {}", escaped(name))
                }));
            }
            word => {
                // Each word must continue the name of a command.
                let next = words.len();
                let continues = COMMANDS.iter().any(|command| {
                    command.len() > next && command[..next] == words[..] && command[next] == word
                });
                if !continues {
                    return Err(refused(format!(
                        "argument {} is no command this program has, or a second one (--help lists them)",
                        at + 1
                    )));
                }
                // The words are the commands' own, which live as long.
                let known = COMMANDS
                    .iter()
                    .find_map(|c| c.get(next).copied().filter(|w| *w == word));
                words.extend(known);
            }
        }
    }
    let [
        config,
        replica,
        ticket,
        root,
        base,
        previous,
        repository,
        commit,
    ] = values;
    let path = |value: Option<OsString>, name: &str| {
        value
            .map(PathBuf::from)
            .ok_or_else(|| refused(format!("{name} is missing")))
    };
    let text = |value: Option<&OsString>, name: &str| {
        let value = value.ok_or_else(|| refused(format!("{name} is missing")))?;
        value
            .to_str()
            .map(String::from)
            .ok_or_else(|| refused(format!("{name} is not UTF-8")))
    };
    let foreign = |given: bool, name: &str, of: &str| {
        if given {
            Err(refused(format!("{name} belongs to {of}")))
        } else {
            Ok(())
        }
    };
    let run_flags = |command: &str| {
        foreign(replica.is_some(), "--replica", "run, debug and onboard")
            .and_then(|()| foreign(ticket.is_some(), "--ticket", "run and debug"))
            .map_err(|e| refused(format!("{e}, not to {command}")))
    };
    let debug_flags = |command: &str| {
        foreign(base.is_some(), "--base", "debug")
            .and_then(|()| foreign(previous.is_some(), "--previous", "debug"))
            .and_then(|()| foreign(dry_run, DRY_RUN, "debug"))
            .map_err(|e| refused(format!("{e}, not to {command}")))
    };
    let onboard_flags = |command: &str| {
        foreign(repository.is_some(), "--repository", "onboard")
            .and_then(|()| foreign(commit.is_some(), "--commit", "onboard"))
            .map_err(|e| refused(format!("{e}, not to {command}")))
    };
    match words[..] {
        [] => Err(refused("no command is given (--help lists them)")),
        [b"check"] => {
            foreign(root.is_some(), "--root", "trust refresh")?;
            run_flags("check")?;
            debug_flags("check")?;
            onboard_flags("check")?;
            Ok(Invocation::Check {
                config: path(config, "--config")?,
            })
        }
        [b"run"] => {
            foreign(root.is_some(), "--root", "trust refresh")?;
            debug_flags("run")?;
            onboard_flags("run")?;
            Ok(Invocation::Run {
                config: path(config, "--config")?,
                replica: path(replica.clone(), "--replica")?,
                ticket: path(ticket.clone(), "--ticket")?,
            })
        }
        [b"debug"] => {
            foreign(root.is_some(), "--root", "trust refresh")?;
            onboard_flags("debug")?;
            let config = path(config, "--config")?;
            let replica = path(replica.clone(), "--replica")?;
            let ticket = path(ticket.clone(), "--ticket")?;
            let base = base.ok_or_else(|| refused("--base is missing"))?;
            let base = base
                .to_str()
                .and_then(|text| CommitSha::parse(text).ok())
                .ok_or_else(|| refused("--base must be a full lower-case commit SHA"))?;
            let previous = match previous {
                None => None,
                Some(value) => Some(RunId::new(
                    value
                        .into_string()
                        .map_err(|_| refused("--previous must be UTF-8 text"))?,
                )),
            };
            Ok(Invocation::Debug {
                config,
                replica,
                ticket,
                base,
                previous,
                dry_run,
            })
        }
        [b"onboard"] => {
            foreign(root.is_some(), "--root", "trust refresh")?;
            debug_flags("onboard")?;
            foreign(ticket.is_some(), "--ticket", "run and debug")
                .map_err(|e| refused(format!("{e}, not to onboard")))?;
            let repo = text(repository.as_ref(), "--repository")?;
            Transports::Https
                .check(&repo)
                .map_err(|e| refused(format!("--repository is refused: {e}")))?;
            let commit = text(commit.as_ref(), "--commit")?;
            let commit = CommitSha::parse(&commit)
                .map_err(|_| refused("--commit must be 40 lower-case hexadecimal digits"))?;
            // The adopted configuration names the pair as its
            // `[repository]` (ADR-112, D4): one the format cannot hold is
            // refused here, before anything is paid.
            Repository::new(&repo, commit.as_str()).map_err(|p| refused(pair_refused(p)))?;
            Ok(Invocation::Onboard {
                config: path(config, "--config")?,
                repo: RepoUrl::new(repo),
                commit,
                replica: replica.clone().map(PathBuf::from),
            })
        }
        [b"trust"] => Err(refused(
            "trust needs its command, refresh (--help lists it)",
        )),
        _ => {
            run_flags("trust refresh")?;
            debug_flags("trust refresh")?;
            onboard_flags("trust refresh")?;
            let root = match root.as_ref().map(|r| r.as_bytes()) {
                None => None,
                Some(name) => Some(
                    RootName::from_name(name)
                        .ok_or_else(|| refused("--root must be sigstore or github"))?,
                ),
            };
            Ok(Invocation::TrustRefresh {
                config: path(config, "--config")?,
                root,
            })
        }
    }
}

/// Why `--repository` and `--commit` cannot be a build's pair: the flag and
/// the rule, never a value (ADR-112, D4).
pub(crate) fn pair_refused(problem: RepositoryProblem) -> String {
    match problem {
        RepositoryProblem::Url => format!("--repository is refused: {problem}"),
        RepositoryProblem::Commit => {
            format!("--commit must be 40 lower-case hexadecimal digits: {problem}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    fn parse_text(args: &[&str]) -> Result<Invocation, UsageError> {
        parse(args.iter().map(OsString::from))
    }

    fn why(args: &[&str]) -> String {
        match parse_text(args) {
            Err(e) => e.to_string(),
            Ok(got) => panic!("{args:?} gave {got:?}"),
        }
    }

    fn check(config: &str) -> Invocation {
        Invocation::Check {
            config: PathBuf::from(config),
        }
    }

    #[test]
    fn the_command_and_its_flag_in_either_order() {
        for args in [["check", "--config", "/a"], ["--config", "/a", "check"]] {
            assert_eq!(parse_text(&args), Ok(check("/a")), "{args:?}");
        }
        for args in [&["--help"][..], &["check", "--help", "--nonsense"]] {
            assert_eq!(parse_text(args), Ok(Invocation::Help), "{args:?}");
        }
    }

    fn refresh(root: Option<RootName>) -> Invocation {
        Invocation::TrustRefresh {
            config: PathBuf::from("/a"),
            root,
        }
    }

    /// `--root` takes the two names exactly; anything else, or the flag
    /// twice, is a usage error that does not echo the value.
    #[test]
    fn root_flag_values() {
        for (args, want) in [
            (&["trust", "refresh", "--config", "/a"][..], None),
            (
                &["trust", "refresh", "--config", "/a", "--root", "sigstore"],
                Some(RootName::Sigstore),
            ),
            (
                &["--root", "github", "trust", "--config", "/a", "refresh"],
                Some(RootName::Github),
            ),
        ] {
            assert_eq!(parse_text(args), Ok(refresh(want)), "{args:?}");
        }
        for value in [
            "Sigstore",
            "GITHUB",
            "both",
            "",
            "sigstore ",
            "github\n",
            "--config",
        ] {
            let why = why(&["trust", "refresh", "--config", "/a", "--root", value]);
            assert_eq!(why, "--root must be sigstore or github", "{value:?}");
        }
        for (args, want) in [
            (
                &[
                    "trust", "refresh", "--config", "/a", "--root", "github", "--root", "github",
                ][..],
                "--root is given twice",
            ),
            (
                &["trust", "refresh", "--config", "/a", "--root"],
                "--root needs a value",
            ),
            (
                &["check", "--config", "/a", "--root", "github"],
                "--root belongs to trust refresh",
            ),
            (
                &["trust", "--config", "/a"],
                "trust needs its command, refresh",
            ),
            (&["refresh", "--config", "/a"], "argument 1 is no command"),
            (
                &["trust", "check", "--config", "/a"],
                "argument 2 is no command",
            ),
            (
                &["trust", "refresh", "refresh", "--config", "/a"],
                "argument 3 is no command",
            ),
            (
                &["check", "trust", "--config", "/a"],
                "argument 2 is no command",
            ),
            (
                &["Trust", "refresh", "--config", "/a"],
                "argument 1 is no command",
            ),
            (
                &["trust", "refresh", "--root", "github"],
                "--config is missing",
            ),
            (
                &["trust", "refresh", "--config", "/a", "--root=github"],
                "--root is given with '='",
            ),
        ] {
            let why = why(args);
            assert!(why.starts_with(want), "{args:?}: {why}");
        }
    }

    #[test]
    fn equals_form_is_refused() {
        let why = why(&["check", "--config=/secret"]);
        assert!(why.contains("--config"), "{why}");
        assert!(!why.contains("secret"), "{why}");
    }

    #[test]
    fn flag_value_may_look_like_a_flag() {
        for value in ["--help", "--config", "check", "-", ""] {
            assert_eq!(
                parse_text(&["check", "--config", value]),
                Ok(check(value)),
                "{value:?}"
            );
        }
    }

    #[test]
    fn non_utf8_value_is_kept() {
        let path = OsString::from_vec(b"/a\xff".to_vec());
        let got = parse([
            OsString::from("check"),
            OsString::from("--config"),
            path.clone(),
        ]);
        assert_eq!(
            got,
            Ok(Invocation::Check {
                config: PathBuf::from(path)
            })
        );
    }

    /// The message names the flag or the argument's place, never a value.
    #[test]
    fn usage_errors() {
        for (args, want) in [
            (&[][..], "no command"),
            (&["--config", "/a"], "no command"),
            (&["check"], "--config is missing"),
            (&["check", "--config"], "--config needs a value"),
            (
                &["check", "--config", "/a", "--config", "/a"],
                "--config is given twice",
            ),
            (&["check", "--secret=x"], "--secret is given with '='"),
            (&["check", "-c", "/a"], "unknown flag -c"),
            (&["check", "check", "--config", "/a"], "argument 2"),
            (&["Check", "--config", "/a"], "argument 1"),
            (&["", "--config", "/a"], "argument 1"),
        ] {
            let why = why(args);
            assert!(why.contains(want), "{args:?}: {why}");
        }
        assert!(!why(&["check", "hunter2"]).contains("hunter2"));
    }

    #[test]
    fn run_takes_three_files() {
        let want = Invocation::Run {
            config: PathBuf::from("/c"),
            replica: PathBuf::from("/r"),
            ticket: PathBuf::from("/t"),
        };
        for args in [
            &["run", "--config", "/c", "--replica", "/r", "--ticket", "/t"][..],
            &["--ticket", "/t", "--replica", "/r", "run", "--config", "/c"],
        ] {
            assert_eq!(parse_text(args), Ok(want.clone()), "{args:?}");
        }
        for (args, want) in [
            (
                &["run", "--replica", "/r", "--ticket", "/t"][..],
                "--config is missing",
            ),
            (
                &["run", "--config", "/c", "--ticket", "/t"],
                "--replica is missing",
            ),
            (
                &["run", "--config", "/c", "--replica", "/r"],
                "--ticket is missing",
            ),
            (
                &[
                    "run",
                    "--config",
                    "/c",
                    "--replica",
                    "/r",
                    "--ticket",
                    "/t",
                    "--ticket",
                    "/t",
                ],
                "--ticket is given twice",
            ),
            (
                &[
                    "run",
                    "--config",
                    "/c",
                    "--replica",
                    "/r",
                    "--ticket",
                    "/t",
                    "--root",
                    "github",
                ],
                "--root belongs to trust refresh",
            ),
            (
                &["check", "--config", "/c", "--replica", "/r"],
                "--replica belongs to run, debug and onboard, not to check",
            ),
            (
                &["trust", "refresh", "--config", "/c", "--ticket", "/t"],
                "--ticket belongs to run and debug, not to trust refresh",
            ),
            (
                &["run", "check", "--config", "/c"],
                "argument 2 is no command",
            ),
            (&["run", "--replica=/r"], "--replica is given with '='"),
        ] {
            let why = why(args);
            assert!(why.starts_with(want), "{args:?}: {why}");
        }
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn debug(base: &str, previous: Option<&str>, dry_run: bool) -> Invocation {
        Invocation::Debug {
            config: PathBuf::from("/c"),
            replica: PathBuf::from("/r"),
            ticket: PathBuf::from("/t"),
            base: CommitSha::parse(base).expect("a sha"),
            previous: previous.map(|p| RunId::new(String::from(p))),
            dry_run,
        }
    }

    /// The plan's edge case: `debug` with every flag, in any order.
    #[test]
    fn debug_takes_its_flags() {
        let all = [
            "debug",
            "--config",
            "/c",
            "--replica",
            "/r",
            "--ticket",
            "/t",
            "--base",
            SHA,
            "--previous",
            "run-1",
            "--dry-run",
        ];
        assert_eq!(parse_text(&all), Ok(debug(SHA, Some("run-1"), true)));
        let mut reversed: Vec<&str> = Vec::new();
        for pair in all[1..11].chunks(2).rev() {
            reversed.extend_from_slice(pair);
        }
        reversed.insert(0, "--dry-run");
        reversed.push("debug");
        assert_eq!(parse_text(&reversed), Ok(debug(SHA, Some("run-1"), true)));
        let bare = [
            "debug",
            "--config",
            "/c",
            "--replica",
            "/r",
            "--ticket",
            "/t",
            "--base",
            SHA,
        ];
        assert_eq!(parse_text(&bare), Ok(debug(SHA, None, false)));
        for (missing, want) in [
            ("--config", "--config is missing"),
            ("--replica", "--replica is missing"),
            ("--ticket", "--ticket is missing"),
            ("--base", "--base is missing"),
        ] {
            let at = bare.iter().position(|a| *a == missing).expect("the flag");
            let mut args = bare.to_vec();
            args.drain(at..at + 2);
            assert_eq!(why(&args), want, "{missing}");
        }
        assert!(
            why(&[&bare[..], &["--root", "github"]].concat())
                .starts_with("--root belongs to trust refresh")
        );
    }

    /// The plan's edge case: `--dry-run` is a switch: twice, with `=` or
    /// with a value after it, it is refused.
    #[test]
    fn dry_run_is_a_switch() {
        let bare = [
            "debug",
            "--config",
            "/c",
            "--replica",
            "/r",
            "--ticket",
            "/t",
            "--base",
            SHA,
        ];
        let with = |extra: &[&'static str]| -> Vec<&'static str> { [&bare[..], extra].concat() };
        assert_eq!(
            why(&with(&["--dry-run", "--dry-run"])),
            "--dry-run is given twice"
        );
        for value in ["--dry-run=1", "--dry-run=", "--dry-run=yes"] {
            let said = why(&with(&[value]));
            assert!(
                said.starts_with("--dry-run is given with '='"),
                "{value}: {said}"
            );
            assert!(!said.contains("yes"), "{said}");
        }
        let said = why(&with(&["--dry-run", "yes"]));
        assert!(said.starts_with("argument 11 is no command"), "{said}");
        // A look-alike is an unknown flag, not the switch.
        let said = why(&with(&["--dry-runs"]));
        assert!(said.starts_with("unknown flag --dry-runs"), "{said}");
    }

    /// The plan's edge case: `--base`, `--previous` and `--dry-run` belong
    /// to `debug`, and `--replica` and `--ticket` to `run` and `debug`.
    #[test]
    fn debug_flags_belong_to_debug() {
        for (command, words) in [
            ("check", &["check"][..]),
            ("run", &["run", "--replica", "/r", "--ticket", "/t"]),
            ("trust refresh", &["trust", "refresh"]),
        ] {
            for (flag, extra) in [
                ("--base", &["--base", SHA][..]),
                ("--previous", &["--previous", "run-1"]),
                ("--dry-run", &["--dry-run"]),
            ] {
                let args = [words, &["--config", "/c"], extra].concat();
                assert_eq!(
                    why(&args),
                    format!("{flag} belongs to debug, not to {command}"),
                    "{args:?}"
                );
            }
        }
        assert_eq!(
            why(&["check", "--config", "/c", "--ticket", "/t"]),
            "--ticket belongs to run and debug, not to check"
        );
    }

    /// The plan's edge case: 40 and 64 lower-case hex digits pass; every
    /// other form is refused with one message and no echo of the value.
    #[test]
    fn base_flag_forms() {
        let args = |base: &str| {
            parse(
                [
                    "debug",
                    "--config",
                    "/c",
                    "--replica",
                    "/r",
                    "--ticket",
                    "/t",
                    "--base",
                    base,
                ]
                .into_iter()
                .map(OsString::from),
            )
        };
        let long = "0123456789abcdef".repeat(4);
        for good in [SHA, long.as_str()] {
            assert_eq!(args(good), Ok(debug(good, None, false)), "{good}");
        }
        let forms = [
            SHA[..39].to_owned(),
            format!("{SHA}0"),
            SHA.to_uppercase(),
            String::from("HEAD"),
            String::from("main"),
            format!(" {}", &SHA[1..]),
            format!("{} ", &SHA[..39]),
            format!("\u{430}{}", &SHA[1..]),
            format!("\u{FF10}{}", &SHA[1..]),
            format!("{}\u{200B}", &SHA[..39]),
        ];
        for bad in &forms {
            let got = args(bad);
            assert_eq!(
                got,
                Err(refused("--base must be a full lower-case commit SHA")),
                "{bad:?}"
            );
        }
        let not_utf8 = parse([
            OsString::from("debug"),
            OsString::from("--config"),
            OsString::from("/c"),
            OsString::from("--replica"),
            OsString::from("/r"),
            OsString::from("--ticket"),
            OsString::from("/t"),
            OsString::from("--base"),
            OsString::from_vec(b"0123456789abcdef0123456789abcdef0123456\xff".to_vec()),
        ]);
        assert_eq!(
            not_utf8,
            Err(refused("--base must be a full lower-case commit SHA"))
        );
    }

    /// The plan's edge case: `--previous` is UTF-8 text into a `RunId`; an
    /// empty one parses (the run then finds it unknown), bytes that are
    /// not UTF-8 are a usage error.
    #[test]
    fn previous_flag_forms() {
        let with = |previous: OsString| {
            parse(
                [
                    "debug",
                    "--config",
                    "/c",
                    "--replica",
                    "/r",
                    "--ticket",
                    "/t",
                    "--base",
                    SHA,
                    "--previous",
                ]
                .into_iter()
                .map(OsString::from)
                .chain([previous]),
            )
        };
        assert_eq!(with(OsString::from("")), Ok(debug(SHA, Some(""), false)));
        assert_eq!(
            with(OsString::from("../run-x")),
            Ok(debug(SHA, Some("../run-x"), false))
        );
        let got = with(OsString::from_vec(b"run-\xff".to_vec()));
        assert_eq!(got, Err(refused("--previous must be UTF-8 text")));
    }

    fn onboard(repo: &str, replica: Option<&str>) -> Invocation {
        Invocation::Onboard {
            config: PathBuf::from("/c"),
            repo: RepoUrl::new(String::from(repo)),
            commit: CommitSha::parse(SHA).expect("a sha"),
            replica: replica.map(PathBuf::from),
        }
    }

    #[test]
    fn onboard_takes_a_repository_and_a_commit() {
        let url = "https://example.org/app.git";
        for args in [
            &[
                "onboard",
                "--config",
                "/c",
                "--repository",
                url,
                "--commit",
                SHA,
            ][..],
            &[
                "--commit",
                SHA,
                "--repository",
                url,
                "--config",
                "/c",
                "onboard",
            ],
        ] {
            assert_eq!(parse_text(args), Ok(onboard(url, None)), "{args:?}");
        }
        let args = [
            "onboard",
            "--config",
            "/c",
            "--repository",
            url,
            "--commit",
            SHA,
            "--replica",
            "/r",
        ];
        assert_eq!(parse_text(&args), Ok(onboard(url, Some("/r"))));
        for (args, want) in [
            (
                &["onboard", "--config", "/c", "--commit", SHA][..],
                "--repository is missing",
            ),
            (
                &["onboard", "--repository", url, "--commit", SHA],
                "--config is missing",
            ),
            (
                &[
                    "onboard",
                    "--config",
                    "/c",
                    "--repository",
                    url,
                    "--commit",
                    SHA,
                    "--ticket",
                    "/t",
                ],
                "--ticket belongs to run and debug, not to onboard",
            ),
            (
                &[
                    "onboard",
                    "--config",
                    "/c",
                    "--repository",
                    url,
                    "--commit",
                    SHA,
                    "--root",
                    "github",
                ],
                "--root belongs to trust refresh",
            ),
            (
                &[
                    "onboard",
                    "--config",
                    "/c",
                    "--repository",
                    url,
                    "--commit",
                    SHA,
                    "--base",
                    SHA,
                ],
                "--base belongs to debug, not to onboard",
            ),
            (
                &["check", "--config", "/c", "--repository", url],
                "--repository belongs to onboard, not to check",
            ),
            (
                &[
                    "run",
                    "--config",
                    "/c",
                    "--replica",
                    "/r",
                    "--ticket",
                    "/t",
                    "--commit",
                    SHA,
                ],
                "--commit belongs to onboard, not to run",
            ),
        ] {
            let why = why(args);
            assert!(why.starts_with(want), "{args:?}: {why}");
        }
    }

    /// `--repository` is refused before anything runs, naming the rule and
    /// never the URL.
    #[test]
    fn onboard_repository_must_be_https() {
        for (url, rule) in [
            ("HTTPS://example.org/secret-app", "scheme"),
            ("http://example.org/secret-app", "scheme"),
            ("file:///srv/secret-app", "scheme"),
            ("https://user:token@example.org/secret-app", "userinfo"),
            ("https://example.org/secret app", "whitespace"),
            ("https://example.org/secret\0app", "NUL"),
            ("https://secret-app", "no host or no path"),
        ] {
            let why = why(&[
                "onboard",
                "--config",
                "/c",
                "--repository",
                url,
                "--commit",
                SHA,
            ]);
            assert!(why.starts_with("--repository is refused"), "{url:?}: {why}");
            assert!(why.contains(rule), "{url:?}: {why}");
            assert!(!why.contains("secret"), "{url:?}: {why}");
            assert!(!why.contains("token"), "{url:?}: {why}");
        }
        let not_utf8 = parse([
            OsString::from("onboard"),
            OsString::from("--config"),
            OsString::from("/c"),
            OsString::from("--repository"),
            OsString::from_vec(b"https://example.org/\xff".to_vec()),
            OsString::from("--commit"),
            OsString::from(SHA),
        ]);
        assert_eq!(
            not_utf8.map_err(|e| e.to_string()),
            Err(String::from("--repository is not UTF-8"))
        );
    }

    #[test]
    fn onboard_commit_rules() {
        let url = "https://example.org/app.git";
        let upper = SHA.to_uppercase();
        for commit in [
            upper.as_str(),
            &SHA[..39],
            &SHA[..7],
            "",
            "0123456789abcdef0123456789abcdef0123456g",
        ] {
            let why = why(&[
                "onboard",
                "--config",
                "/c",
                "--repository",
                url,
                "--commit",
                commit,
            ]);
            assert_eq!(
                why, "--commit must be 40 lower-case hexadecimal digits",
                "{commit:?}"
            );
        }
        let why = why(&["onboard", "--config", "/c", "--repository", url]);
        assert_eq!(why, "--commit is missing");
    }

    /// A pair the adopted configuration's `[repository]` cannot hold is
    /// refused at the flags, naming the flag and no value (review run 2 of
    /// #421): a commit of 64 digits, a URL with a byte outside visible
    /// ASCII, a URL over 2,048 bytes. A URL of exactly 2,048 bytes is taken.
    #[test]
    fn onboard_pair_must_fit_a_repository_table() {
        let url = "https://example.org/secret-app";
        let sixty_four = "a".repeat(64);
        let long = format!("https://example.org/secret-{}", "a".repeat(2_048));
        for (repo, commit, want) in [
            (
                url,
                sixty_four.as_str(),
                "--commit must be 40 lower-case hexadecimal digits: ",
            ),
            (
                "https://example.org/secret-\u{17e}lu\u{165}",
                SHA,
                "--repository is refused: ",
            ),
            (long.as_str(), SHA, "--repository is refused: "),
        ] {
            let why = why(&[
                "onboard",
                "--config",
                "/c",
                "--repository",
                repo,
                "--commit",
                commit,
            ]);
            assert!(why.starts_with(want), "{why}");
            assert!(why.contains("[repository]"), "{why}");
            assert!(!why.contains("secret") && !why.contains("aaaa"), "{why}");
        }
        let exact = format!("https://example.org/{}", "a".repeat(2_048 - 20));
        assert_eq!(exact.len(), 2_048);
        let args = [
            "onboard",
            "--config",
            "/c",
            "--repository",
            exact.as_str(),
            "--commit",
            SHA,
        ];
        assert!(parse_text(&args).is_ok());
    }
}
