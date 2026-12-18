//! The command line (ADR-093, D2), in the style of the egress proxy's
//! (ADR-006, D1): only the form `--flag value`, each flag once, and a value
//! is taken as it is, whatever bytes it has, also when it looks like a
//! flag. An error names the flag and never the value, which an operator may
//! have pasted from anywhere.

use std::ffi::OsString;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use crate::log::escaped;
use crate::trust::RootName;

/// What `--help` prints.
pub const HELP: &str = "\
boneli: reproduce a bug in a replica and find its root cause

usage: boneli check --config <file>
       boneli trust refresh --config <file> [--root sigstore|github]
       boneli --help

commands:
  check           read the configuration, sweep what a dead process left,
                  open the image store and build the sandbox adapter (its
                  host checks run), then exit; nothing is pulled and no pod
                  is started
  trust refresh   refresh trusted_root.json of every configured TUF root
                  through TUF, sigstore first, or of the one --root names;
                  a root that fails does not stop the other

options:
  --config <file>   the configuration file (docs/cli.md lists its keys)
  --root <name>     trust refresh only: sigstore or github
  --help            this text

exit codes:
  0   done
  1   a check or a run did not hold (a root that did not refresh)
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
const COMMANDS: [&[&[u8]]; 2] = [&[b"check"], &[b"trust", b"refresh"]];

/// Reads the arguments, without the program's name. `--help` wins over
/// whatever follows it.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Invocation, UsageError> {
    let mut args = args.into_iter().enumerate();
    let mut words: Vec<&[u8]> = Vec::new();
    let mut config: Option<PathBuf> = None;
    let mut root: Option<OsString> = None;
    while let Some((at, arg)) = args.next() {
        match arg.as_bytes() {
            b"--help" => return Ok(Invocation::Help),
            flag @ (b"--config" | b"--root") => {
                let name = if flag == b"--config" {
                    "--config"
                } else {
                    "--root"
                };
                let (_, value) = args
                    .next()
                    .ok_or_else(|| refused(format!("{name} needs a value")))?;
                let twice = if name == "--config" {
                    config.replace(PathBuf::from(value)).is_some()
                } else {
                    root.replace(value).is_some()
                };
                if twice {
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
    let config = || config.clone().ok_or_else(|| refused("--config is missing"));
    match words[..] {
        [] => Err(refused("no command is given (--help lists them)")),
        [b"check"] => {
            if root.is_some() {
                return Err(refused("--root belongs to trust refresh"));
            }
            Ok(Invocation::Check { config: config()? })
        }
        [b"trust"] => Err(refused(
            "trust needs its command, refresh (--help lists it)",
        )),
        _ => {
            let root = match root.as_ref().map(|r| r.as_bytes()) {
                None => None,
                Some(name) => Some(
                    RootName::from_name(name)
                        .ok_or_else(|| refused("--root must be sigstore or github"))?,
                ),
            };
            Ok(Invocation::TrustRefresh {
                config: config()?,
                root,
            })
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
}
