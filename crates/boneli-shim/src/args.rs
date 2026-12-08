//! The command line (ADR-050, D1 and D6; ADR-062, D1):
//!
//! `boneli-shim [--relay-output] [--forward <broker>=<port>]... -- <program> [<arg>...]`
//!
//! `--relay-output` takes no value and may be given once, before or after
//! the forwards: the shim then relays the program's output through sockets
//! of its own ([`crate::output`]).
//!
//! `<broker>` is a broker name (`boneli_app::BrokerName`), `<port>` the
//! loopback port its socket is relayed on: ASCII decimal 1024 to 65535,
//! without sign, blank or leading zero, because a port below 1024 needs
//! `CAP_NET_BIND_SERVICE`, which the sandbox lacks (ADR-007, D9). Brokers
//! and ports are unique. The program is an absolute path (there is no
//! `PATH` search, as for `ExecSpec`), and everything after `--` is passed
//! to it verbatim, bytes that are not UTF-8 included.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use boneli_app::{BrokerName, NameProblem};

/// The usage line, printed after an error in the arguments.
pub const USAGE: &str =
    "usage: boneli-shim [--relay-output] [--forward <broker>=<port>]... -- <program> [<arg>...]";

/// The lowest port a forward may use.
pub const MIN_PORT: u16 = 1024;

/// One `--forward`: the broker whose socket is relayed, and the port on
/// `127.0.0.1` it is relayed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    /// The broker; its socket is `BrokerName::socket_inside`.
    pub broker: BrokerName,
    /// The loopback port.
    pub port: u16,
}

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// The forwards, in the order given.
    pub forwards: Vec<Forward>,
    /// `--relay-output`: the program's output goes through sockets the
    /// shim relays (ADR-062, D1).
    pub relay_output: bool,
    /// The program, an absolute path.
    pub program: PathBuf,
    /// Its arguments after `argv[0]`, verbatim.
    pub args: Vec<OsString>,
}

/// Why a command line is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgsError {
    /// No `--` separates the options from the program.
    NoSeparator,
    /// Nothing follows `--`.
    NoProgram,
    /// The program is not an absolute path.
    RelativeProgram(String),
    /// An argument before `--` that is not `--forward` or `--relay-output`.
    UnknownOption(String),
    /// `--forward` is the last argument before `--`.
    MissingValue,
    /// A forward without `=`.
    NotAForward(String),
    /// A broker name the grammar refuses.
    Broker {
        /// The name as given.
        name: String,
        /// What is wrong with it.
        problem: Option<NameProblem>,
    },
    /// A port outside the grammar.
    Port(String),
    /// The same broker in two forwards.
    DuplicateBroker(String),
    /// The same port in two forwards.
    DuplicatePort(u16),
    /// `--relay-output` given twice.
    DuplicateRelay,
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArgsError::NoSeparator => write!(f, "no -- before the program"),
            ArgsError::NoProgram => write!(f, "no program after --"),
            ArgsError::RelativeProgram(p) => {
                write!(f, "the program {p:?} is not an absolute path")
            }
            ArgsError::UnknownOption(o) => write!(f, "unknown option {o:?}"),
            ArgsError::MissingValue => write!(f, "--forward needs <broker>=<port>"),
            ArgsError::NotAForward(v) => write!(f, "{v:?} is not <broker>=<port>"),
            ArgsError::Broker {
                name,
                problem: Some(problem),
            } => write!(f, "the broker name {name:?} is refused: {problem}"),
            ArgsError::Broker {
                name,
                problem: None,
            } => write!(f, "the broker name {name:?} is not UTF-8"),
            ArgsError::Port(p) => write!(
                f,
                "the port {p:?} is not a decimal number from {MIN_PORT} to 65535"
            ),
            ArgsError::DuplicateBroker(b) => write!(f, "the broker {b:?} is forwarded twice"),
            ArgsError::DuplicatePort(p) => write!(f, "the port {p} is forwarded twice"),
            ArgsError::DuplicateRelay => write!(f, "--relay-output is given twice"),
        }
    }
}

impl std::error::Error for ArgsError {}

/// Text for an error message: invalid UTF-8 replaced, quoted by the caller
/// with `{:?}`, so no byte of an argument reaches stderr raw.
fn lossy(s: &OsStr) -> String {
    s.to_string_lossy().into_owned()
}

/// A port: ASCII digits only, no leading zero, 1024 to 65535.
fn port(text: &[u8]) -> Option<u16> {
    if text.is_empty() || text.len() > 5 || text[0] == b'0' {
        return None;
    }
    if !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = text.iter().fold(0u32, |n, d| n * 10 + u32::from(d - b'0'));
    u16::try_from(value).ok().filter(|p| *p >= MIN_PORT)
}

fn forward(value: &OsStr) -> Result<Forward, ArgsError> {
    let bytes = value.as_bytes();
    let at = bytes
        .iter()
        .position(|&b| b == b'=')
        .ok_or_else(|| ArgsError::NotAForward(lossy(value)))?;
    let (name, rest) = (&bytes[..at], &bytes[at + 1..]);
    let broker = match std::str::from_utf8(name) {
        Ok(text) => BrokerName::parse(text).map_err(|problem| ArgsError::Broker {
            name: text.to_string(),
            problem: Some(problem),
        })?,
        Err(_) => {
            return Err(ArgsError::Broker {
                name: lossy(OsStr::from_bytes(name)),
                problem: None,
            });
        }
    };
    let port = port(rest).ok_or_else(|| ArgsError::Port(lossy(OsStr::from_bytes(rest))))?;
    Ok(Forward { broker, port })
}

impl Args {
    /// Parses the arguments after `argv[0]`.
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Args, ArgsError> {
        let mut args = args.into_iter();
        let mut forwards: Vec<Forward> = Vec::new();
        let mut relay_output = false;
        loop {
            let Some(arg) = args.next() else {
                return Err(ArgsError::NoSeparator);
            };
            match arg.as_bytes() {
                b"--" => break,
                b"--relay-output" => {
                    if relay_output {
                        return Err(ArgsError::DuplicateRelay);
                    }
                    relay_output = true;
                }
                b"--forward" => {
                    let value = args.next().ok_or(ArgsError::MissingValue)?;
                    if value.as_bytes() == b"--" {
                        return Err(ArgsError::MissingValue);
                    }
                    let new = forward(&value)?;
                    if forwards.iter().any(|f| f.broker == new.broker) {
                        return Err(ArgsError::DuplicateBroker(new.broker.as_str().to_string()));
                    }
                    if forwards.iter().any(|f| f.port == new.port) {
                        return Err(ArgsError::DuplicatePort(new.port));
                    }
                    forwards.push(new);
                }
                _ => return Err(ArgsError::UnknownOption(lossy(&arg))),
            }
        }
        let program = args.next().ok_or(ArgsError::NoProgram)?;
        if program.as_bytes().first() != Some(&b'/') {
            return Err(ArgsError::RelativeProgram(lossy(&program)));
        }
        Ok(Args {
            forwards,
            relay_output,
            program: PathBuf::from(program),
            args: args.collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn parse(args: &[&str]) -> Result<Args, ArgsError> {
        Args::parse(os(args))
    }

    #[test]
    fn grammar_table() {
        let refused: &[(&[&str], ArgsError)] = &[
            (&[], ArgsError::NoSeparator),
            (&["/bin/true"], ArgsError::UnknownOption("/bin/true".into())),
            (&["--"], ArgsError::NoProgram),
            (
                &["--", "claude"],
                ArgsError::RelativeProgram("claude".into()),
            ),
            (&["--", ""], ArgsError::RelativeProgram(String::new())),
            (
                &["--", "./claude"],
                ArgsError::RelativeProgram("./claude".into()),
            ),
            (
                &["--verbose", "--", "/bin/true"],
                ArgsError::UnknownOption("--verbose".into()),
            ),
            (
                &["--forward=egress=3128", "--", "/bin/true"],
                ArgsError::UnknownOption("--forward=egress=3128".into()),
            ),
            (&["--forward"], ArgsError::MissingValue),
            (&["--forward", "--", "/bin/true"], ArgsError::MissingValue),
            (
                &["--forward", "egress", "--", "/bin/true"],
                ArgsError::NotAForward("egress".into()),
            ),
            (
                &["--forward", "egress=3128", "/bin/true"],
                ArgsError::UnknownOption("/bin/true".into()),
            ),
        ];
        for (args, want) in refused {
            assert_eq!(parse(args).as_ref(), Err(want), "{args:?}");
        }
        let ok = parse(&["--", "/bin/true"]).expect("no forward");
        assert_eq!(ok.forwards, vec![]);
        assert_eq!(ok.program, PathBuf::from("/bin/true"));
        assert!(ok.args.is_empty());
        let ok = parse(&[
            "--forward",
            "egress=3128",
            "--forward",
            "gw=8080",
            "--",
            "/usr/bin/env",
            "a",
        ])
        .expect("two forwards");
        assert_eq!(
            ok.forwards
                .iter()
                .map(|f| (f.broker.as_str(), f.port))
                .collect::<Vec<_>>(),
            vec![("egress", 3128), ("gw", 8080)]
        );
        assert_eq!(ok.args, os(&["a"]));
    }

    #[test]
    fn port_bounds() {
        for refused in [
            "0",
            "1023",
            "65536",
            "+3128",
            "03128",
            " 3128",
            "3128 ",
            "\u{663}\u{661}\u{662}\u{668}",
            "",
            "-1",
            "3128\n",
            "99999999999",
            "0x10",
        ] {
            let value = format!("egress={refused}");
            assert_eq!(
                parse(&["--forward", &value, "--", "/bin/true"]),
                Err(ArgsError::Port(refused.to_string())),
                "{refused:?}"
            );
        }
        for (accepted, want) in [("1024", 1024), ("65535", 65535), ("3128", 3128)] {
            let value = format!("egress={accepted}");
            let args = parse(&["--forward", &value, "--", "/bin/true"]).expect(accepted);
            assert_eq!(args.forwards[0].port, want);
        }
    }

    #[test]
    fn broker_names_are_broker_names() {
        let thirty_two = "a".repeat(32);
        for refused in [
            "Egress",
            "\u{435}gress",
            "egress\u{200b}",
            "egress ",
            "egress\n",
            "-egress",
            "",
            thirty_two.as_str(),
            "egress.sock",
            "../egress",
        ] {
            let value = format!("{refused}=3128");
            match parse(&["--forward", &value, "--", "/bin/true"]) {
                Err(ArgsError::Broker { name, problem }) => {
                    assert_eq!(name, refused);
                    assert!(problem.is_some(), "{refused:?}");
                }
                other => panic!("{refused:?}: {other:?}"),
            }
        }
        // Not UTF-8.
        let mut value = b"eg".to_vec();
        value.push(0xff);
        value.extend_from_slice(b"=3128");
        let args = vec![
            OsString::from("--forward"),
            OsString::from(OsStr::from_bytes(&value)),
            OsString::from("--"),
            OsString::from("/bin/true"),
        ];
        assert!(matches!(
            Args::parse(args),
            Err(ArgsError::Broker { problem: None, .. })
        ));
        let thirty_one = "a".repeat(31);
        let value = format!("{thirty_one}=3128");
        let args = parse(&["--forward", &value, "--", "/bin/true"]).expect("31 bytes");
        assert_eq!(args.forwards[0].broker.as_str(), thirty_one);
    }

    #[test]
    fn duplicates_refused() {
        assert_eq!(
            parse(&[
                "--forward",
                "egress=3128",
                "--forward",
                "egress=3129",
                "--",
                "/bin/true"
            ]),
            Err(ArgsError::DuplicateBroker("egress".into()))
        );
        assert_eq!(
            parse(&[
                "--forward",
                "egress=3128",
                "--forward",
                "gw=3128",
                "--",
                "/bin/true"
            ]),
            Err(ArgsError::DuplicatePort(3128))
        );
    }

    #[test]
    fn args_relay_output() {
        // Without the flag, off.
        assert!(!parse(&["--", "/bin/true"]).expect("valid").relay_output);
        // Before, between and after the forwards.
        for args in [
            &["--relay-output", "--", "/bin/true"][..],
            &[
                "--relay-output",
                "--forward",
                "egress=3128",
                "--",
                "/bin/true",
            ][..],
            &[
                "--forward",
                "egress=3128",
                "--relay-output",
                "--",
                "/bin/true",
            ][..],
            &[
                "--forward",
                "egress=3128",
                "--relay-output",
                "--forward",
                "gw=8080",
                "--",
                "/bin/true",
            ][..],
        ] {
            let parsed = parse(args).expect("valid");
            assert!(parsed.relay_output, "{args:?}");
            assert_eq!(parsed.program, PathBuf::from("/bin/true"), "{args:?}");
            assert!(parsed.args.is_empty(), "{args:?}");
        }
        // Twice, also with a forward between them.
        for args in [
            &["--relay-output", "--relay-output", "--", "/bin/true"][..],
            &[
                "--relay-output",
                "--forward",
                "egress=3128",
                "--relay-output",
                "--",
                "/bin/true",
            ][..],
        ] {
            assert_eq!(parse(args), Err(ArgsError::DuplicateRelay), "{args:?}");
        }
        // After `--` it is the program's.
        let parsed = parse(&["--", "/bin/prog", "--relay-output"]).expect("valid");
        assert!(!parsed.relay_output);
        assert_eq!(parsed.args, os(&["--relay-output"]));
        // Spellings that are not the flag are unknown options.
        for odd in [
            "--relay-output=1",
            "--relay-output=",
            "--relay_output",
            "\u{2014}relay-output",
            "--relay-output\u{200b}",
            "--RELAY-OUTPUT",
            "-relay-output",
            "--relay-output ",
        ] {
            assert_eq!(
                parse(&[odd, "--", "/bin/true"]),
                Err(ArgsError::UnknownOption(odd.to_string())),
                "{odd:?}"
            );
        }
        // The flag does not take `--` as a value.
        assert_eq!(parse(&["--relay-output"]), Err(ArgsError::NoSeparator));
        assert_eq!(
            ArgsError::DuplicateRelay.to_string(),
            "--relay-output is given twice"
        );
        assert!(USAGE.contains("[--relay-output]"));
    }

    #[test]
    fn after_the_separator_is_verbatim() {
        let mut odd = b"caf".to_vec();
        odd.push(0xe9);
        let odd = OsString::from(OsStr::from_bytes(&odd));
        let mut args = os(&[
            "--forward",
            "egress=3128",
            "--",
            "/bin/prog",
            "--forward",
            "x=1",
        ]);
        args.push(odd.clone());
        args.extend(os(&["--", "", "-"]));
        let parsed = Args::parse(args).expect("valid");
        assert_eq!(parsed.forwards.len(), 1);
        assert_eq!(parsed.program, PathBuf::from("/bin/prog"));
        let mut want = os(&["--forward", "x=1"]);
        want.push(odd);
        want.extend(os(&["--", "", "-"]));
        assert_eq!(parsed.args, want);
        // A program path that is not UTF-8 is a path.
        let mut prog = b"/bin/x".to_vec();
        prog.push(0xff);
        let parsed = Args::parse(vec![
            OsString::from("--"),
            OsString::from(OsStr::from_bytes(&prog)),
        ])
        .expect("valid");
        assert_eq!(parsed.program.as_os_str().as_bytes(), prog.as_slice());
    }
}
