//! The live run of the Claude Code adapter (ADR-053, part 3b; ADR-072,
//! D11; ADR-128): four jobs, triage, the root cause, the fix and then the
//! environment job, of the real `boneli-agent-claude-code` on the
//! pinned `claude` in `node:22` pods of the real sandbox adapter, through
//! the static shim and the real `boneli-egress` with
//! `api.anthropic.com:443` as its only allowed host, signed in with the
//! operator's subscription token. Setup and variables:
//! `docs/agent-claude-code.md`.
//!
//! Run by hand, never in a workflow: it calls the model and costs money.
//!
//! ```sh
//! cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
//! cargo build --release --locked -p boneli-egress
//! systemd-run --user --scope -q -p Delegate=yes \
//!   env BONELI_SYS_TEST_CGROUP=self \
//!   BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<absolute path, mode 0600> \
//!   BONELI_CLAUDE_CODE_BINARY=<the pinned claude> \
//!   BONELI_EGRESS_BINARY=target/release/boneli-egress \
//!   BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
//!   cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
//!   -- --ignored --nocapture --exact live_jobs_edit_and_store_transcripts
//! ```
//!
//! A missing variable fails the test and names it; the test never skips.
//! The token is read from its file by the test (absolute path, a regular
//! file owned by the test's uid, mode 0600 or 0400), never from the test's
//! environment, and nothing prints it: what is said about it is counts and
//! booleans. The jobs ask for mechanical steps only; the texts, the
//! repository and the analysis are `support::live`'s, which the sandbox
//! target's check T11 runs on the fake Messages API first. The test prints
//! one block of measurements between two marker lines, then fails naming
//! every assertion that did not hold.
//!
//! The file rules of the token run in every `cargo test` here, on
//! temporary files with no network.
//!
//! The target also holds the env builder's live acceptance,
//! `env_builder::fixture` (ADR-072, part 9; `docs/env-builder.md`), which
//! costs up to 32 USD: the command above names this test exactly.

mod bench;
mod env_builder;
mod support;

use std::ffi::OsString;
use std::path::Path;
use std::time::Instant;

use boneli_agent_claude_code::{
    Access, BinarySpec, ClaudeCodeAgent, ClaudeCodeBuilder, MAX_TOKEN_BYTES, MIN_TOKEN_BYTES,
    OauthToken, TokenProblem, VERSION, prepare_binary,
};
use boneli_app::Sandbox;
use boneli_private_dir::secret::read_secret_file;

use support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use support::live::{self, LiveTexts, Observed};
use support::plants::repository_files;
use support::private_file::{TokenFileError, open_private};
use support::{
    AGENT_USER, BINARY_VAR, MapEvidence, SHIM_VAR, Scratch, agent_sandbox, fixture_repository,
    named_binary, node_image, real_binary, this_pin,
};

/// The variable that names the token file.
const TOKEN_FILE_VAR: &str = "BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE";

/// The one host the egress allows.
const API_HOST: &str = "api.anthropic.com:443";

/// The variables of the live run, each with what it names.
const VARIABLES: [(&str, &str); 4] = [
    (
        TOKEN_FILE_VAR,
        "the absolute path of a regular file of mode 0600 or 0400, owned by this user, that \
         holds the subscription token from `claude setup-token` (docs/agent-claude-code.md)",
    ),
    (
        BINARY_VAR,
        "the pinned Claude Code binary for this platform, the file from `Pin::url`",
    ),
    (EGRESS_VAR, EGRESS_BUILD),
    (
        SHIM_VAR,
        "the static shim (cargo build --release --locked -p boneli-shim --target \
         <arch>-unknown-linux-musl)",
    ),
];

/// The variables `get` has no non-empty value for, in [`VARIABLES`]'s
/// order.
fn missing_variables(get: impl Fn(&str) -> Option<OsString>) -> Vec<&'static str> {
    VARIABLES
        .iter()
        .filter(|(name, _)| get(name).is_none_or(|v| v.is_empty()))
        .map(|(name, _)| *name)
        .collect()
}

/// Reads the token from `path` under the secret-file rules
/// (`boneli_private_dir::secret`, ADR-106 D4: one trailing `\n` removed,
/// nothing else trimmed), then `OauthToken::new`. Returns the token and
/// its text, which the test only searches for; the buffer is wiped on
/// every refusal.
fn read_token_file(path: &Path) -> Result<(OauthToken, String), TokenFileError> {
    let bytes = read_secret_file(path, MIN_TOKEN_BYTES, MAX_TOKEN_BYTES)
        .map_err(TokenFileError::File)?
        .take();
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(e) => {
            let mut bytes = e.into_bytes();
            let offset = bytes.iter().position(|b| !b.is_ascii()).unwrap_or(0);
            bytes.fill(0);
            return Err(TokenFileError::Token(TokenProblem::InvalidByte { offset }));
        }
    };
    match OauthToken::new(text.clone()) {
        Ok(token) => Ok((token, text)),
        Err(problem) => {
            let mut bytes = text.into_bytes();
            bytes.fill(0);
            Err(TokenFileError::Token(problem))
        }
    }
}

/// The live run. `#[ignore]`d: it needs the network, a prepared host
/// (CLAUDE.md, "Host tests (boneli-sys)") and the four variables, and it
/// costs at most 4 jobs × 1 USD. The environment job is where the real
/// Messages API first sees `ENVIRONMENT_SCHEMA` (ADR-072, D11), and the
/// root cause job where it first sees `ROOT_CAUSE_SCHEMA` with the run's
/// test excluded (ADR-128); a refusal of either is reported as
/// `<job>: the API refused <the schema's name>`.
#[test]
#[ignore = "network: calls the Anthropic API with the operator's subscription token and pulls node:22; host: user namespaces, cgroup v2 delegation; needs BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE, BONELI_CLAUDE_CODE_BINARY, BONELI_EGRESS_BINARY and BONELI_SHIM_BINARY"]
fn live_jobs_edit_and_store_transcripts() {
    let missing = missing_variables(|name| std::env::var_os(name));
    if !missing.is_empty() {
        let named: Vec<String> = VARIABLES
            .iter()
            .filter(|(name, _)| missing.contains(name))
            .map(|(name, what)| format!("{name}: {what}"))
            .collect();
        panic!(
            "the live run needs {} (docs/agent-claude-code.md):\n{}",
            missing.join(", "),
            named.join("\n")
        );
    }
    let token_path = std::env::var_os(TOKEN_FILE_VAR).expect("checked above");
    let (token, token_text) = read_token_file(Path::new(&token_path))
        .unwrap_or_else(|e| panic!("{TOKEN_FILE_VAR}: the token file is refused: {e}"));
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);

    let started = Instant::now();
    let image = node_image();
    let scratch = Scratch::new("claude-code-live");
    let sandbox = agent_sandbox(&scratch, &image);
    let files = repository_files();
    let borrowed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let (git, repo) = fixture_repository(&scratch, &borrowed);
    let binary = prepare_binary(
        &sandbox,
        &BinarySpec {
            rootfs: image.rootfs.clone(),
            user: AGENT_USER,
        },
        real_binary(),
        &this_pin(),
    )
    .unwrap_or_else(|e| panic!("prepare_binary: {e}"));
    println!(
        "claude-code live: node:22 and the pinned {VERSION} {} binary ready in {:.1} s",
        this_pin().platform,
        started.elapsed().as_secs_f64()
    );
    let egress = Egress::start(
        &egress_binary,
        &scratch,
        "claude-code",
        &[API_HOST.to_owned()],
    );
    let evidence = MapEvidence::default();
    let texts = LiveTexts::new();
    // The live run adds nothing to the claude exec's environment: no base
    // URL, so claude goes to its own API host through the shim's proxy.
    let observed = Observed::new(&sandbox, Vec::new());
    let config = live::config(
        &repo,
        Access::Subscription(token),
        &texts,
        &image,
        &binary,
        egress.socket_str(),
    );
    let builder_config = live::builder_config(&config, &texts);
    let agent = ClaudeCodeAgent::new(config, &git, &observed, &evidence)
        .unwrap_or_else(|e| panic!("agent: {e}"));
    let triage = live::triage(&agent, &observed, &evidence, &git);
    let root_cause = live::root_cause(&agent, &observed, &evidence, &git);
    let fix = live::fix(&agent, &observed, &evidence, &git);
    drop(agent);
    let builder = ClaudeCodeBuilder::new(builder_config, &git, &observed, &evidence)
        .unwrap_or_else(|e| panic!("builder: {e}"));
    let environment = live::environment(&builder, &observed, &evidence, &git);
    drop(builder);

    let allowed = egress.records("allowed");
    let refused = egress.records("refused");
    let closes = egress.records("close");
    let hosts: std::collections::BTreeSet<String> = allowed
        .iter()
        .map(|r| format!("{}:{}", Egress::field(r, "host"), Egress::field(r, "port")))
        .collect();
    let sum = |key: &str| -> u64 {
        closes
            .iter()
            .map(|r| Egress::field(r, key).parse::<u64>().unwrap_or(0))
            .sum()
    };
    let refused_hosts: Vec<String> = refused
        .iter()
        .map(|r| format!("{}:{}", Egress::field(r, "host"), Egress::field(r, "port")))
        .collect();
    let extra = vec![
        (
            "egress.allowed_hosts".to_owned(),
            hosts.iter().cloned().collect::<Vec<_>>().join(","),
        ),
        ("egress.connections".to_owned(), allowed.len().to_string()),
        ("egress.refused".to_owned(), refused.len().to_string()),
        ("egress.refused_hosts".to_owned(), refused_hosts.join(",")),
        ("egress.bytes_up".to_owned(), sum("up").to_string()),
        ("egress.bytes_down".to_owned(), sum("down").to_string()),
    ];
    let mut report = live::report(
        &[triage, root_cause, fix, environment],
        &texts,
        &token_text,
        extra,
    );
    report.print("live");
    if hosts.iter().any(|h| h != API_HOST) || hosts.is_empty() {
        report
            .failures
            .push(format!("egress: allowed hosts {hosts:?}"));
    }
    if !refused.is_empty() {
        report
            .failures
            .push(format!("egress: refused {refused_hosts:?}"));
    }
    let _ = sandbox.release(&binary.layer);
    assert!(
        report.failures.is_empty(),
        "the live run: {:#?}",
        report.failures
    );
}

#[cfg(test)]
mod token_file {
    use std::fs;
    use std::io;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    use boneli_private_dir::secret::SecretFileError;

    use super::*;

    /// A fresh directory under the target directory, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            Dir::at(
                Path::new(env!("CARGO_TARGET_TMPDIR"))
                    .join(format!("token-file-{tag}-{}", std::process::id())),
            )
        }

        /// The directory at `path`, made afresh with mode 0700.
        fn at(path: PathBuf) -> Dir {
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("mkdir");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod");
            Dir(path)
        }

        fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, bytes).expect("write");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A random string of the token alphabet, never printed.
    fn synthetic() -> String {
        let mut raw = [0u8; 48];
        boneli_https::fill_random(&mut raw).expect("random");
        const ALPHABET: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/";
        raw.iter()
            .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
            .collect()
    }

    fn refused(path: &Path) -> TokenFileError {
        match read_token_file(path) {
            Ok(_) => panic!("{} was accepted", path.display()),
            Err(e) => e,
        }
    }

    #[test]
    fn modes_0600_and_0400_are_read() {
        let dir = Dir::new("modes");
        for mode in [0o600, 0o400] {
            let token = synthetic();
            let path = dir.file(&format!("t{mode:o}"), token.as_bytes(), mode);
            let (_, text) = read_token_file(&path).expect("a 0600 or 0400 file is read");
            assert!(text == token, "mode {mode:o}: the text differs");
        }
    }

    #[test]
    fn one_trailing_newline_is_removed_and_nothing_else() {
        let dir = Dir::new("newline");
        let token = synthetic();
        let one = dir.file("one", format!("{token}\n").as_bytes(), 0o600);
        let (_, text) = read_token_file(&one).expect("one newline");
        assert!(text == token, "the newline stayed");
        let two = dir.file("two", format!("{token}\n\n").as_bytes(), 0o600);
        assert!(matches!(
            refused(&two),
            TokenFileError::Token(TokenProblem::InvalidByte { .. })
        ));
        let crlf = dir.file("crlf", format!("{token}\r\n").as_bytes(), 0o600);
        assert!(matches!(
            refused(&crlf),
            TokenFileError::Token(TokenProblem::InvalidByte { .. })
        ));
        let space = dir.file("space", format!(" {token}").as_bytes(), 0o600);
        assert!(matches!(
            refused(&space),
            TokenFileError::Token(TokenProblem::InvalidByte { offset: 0 })
        ));
    }

    #[test]
    fn other_modes_are_refused() {
        let dir = Dir::new("other");
        let token = synthetic();
        for (mode, want) in [
            (0o644, TokenFileError::File(SecretFileError::Mode(0o644))),
            (0o640, TokenFileError::File(SecretFileError::Mode(0o640))),
            (0o604, TokenFileError::File(SecretFileError::Mode(0o604))),
            (0o700, TokenFileError::File(SecretFileError::Mode(0o700))),
            (0o500, TokenFileError::File(SecretFileError::Mode(0o500))),
            (0o200, TokenFileError::File(SecretFileError::Mode(0o200))),
            (0o000, TokenFileError::File(SecretFileError::Mode(0o000))),
        ] {
            let path = dir.file(&format!("m{mode:o}"), token.as_bytes(), mode);
            assert_eq!(refused(&path), want, "mode {mode:o}");
        }
    }

    #[test]
    fn relative_paths_symlinks_and_non_files_are_refused() {
        let dir = Dir::new("kinds");
        let token = synthetic();
        let real = dir.file("real", token.as_bytes(), 0o600);
        assert_eq!(
            refused(Path::new("token-file")),
            TokenFileError::File(SecretFileError::NotAbsolute)
        );
        let link = dir.0.join("link");
        symlink(&real, &link).expect("symlink");
        assert_eq!(
            refused(&link),
            TokenFileError::File(SecretFileError::Symlink)
        );
        let sub = dir.0.join("sub");
        fs::create_dir(&sub).expect("mkdir");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(
            refused(&sub),
            TokenFileError::File(SecretFileError::NotRegular)
        );
        // A socket address holds 107 bytes; a deep target directory passes
        // it, so the socket then lies in a directory of its own under the
        // runtime directory, as the egress's does (`support/egress.rs`).
        let mut socket_dir = None;
        let mut socket = dir.0.join("sock");
        if socket.as_os_str().len() > 100 {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let short = Dir::at(base.join(format!("bacc-tf-{}", std::process::id())));
            socket = short.0.join("sock");
            socket_dir = Some(short);
        }
        let _listener = UnixListener::bind(&socket).expect("bind");
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            refused(&socket),
            TokenFileError::File(SecretFileError::NotRegular)
        );
        drop(socket_dir);
        assert_eq!(
            refused(&dir.0.join("absent")),
            TokenFileError::File(SecretFileError::Io(io::ErrorKind::NotFound))
        );
    }

    #[test]
    fn empty_short_and_oversized_files_are_refused() {
        let dir = Dir::new("sizes");
        let empty = dir.file("empty", b"", 0o600);
        let short = TokenFileError::File(SecretFileError::TooShort {
            min: MIN_TOKEN_BYTES,
        });
        assert_eq!(refused(&empty), short);
        let newline = dir.file("newline", b"\n", 0o600);
        assert_eq!(refused(&newline), short);
        let under = dir.file("under", "A".repeat(MIN_TOKEN_BYTES - 1).as_bytes(), 0o600);
        assert_eq!(refused(&under), short);
        let max = "A".repeat(MAX_TOKEN_BYTES);
        let at_cap = dir.file("cap", format!("{max}\n").as_bytes(), 0o600);
        read_token_file(&at_cap).expect("the longest token and its newline");
        let over = dir.file("over", format!("{max}AA").as_bytes(), 0o600);
        let large = TokenFileError::File(SecretFileError::TooLarge {
            max: MAX_TOKEN_BYTES,
        });
        assert_eq!(refused(&over), large);
        let long = dir.file("long", format!("{max}A").as_bytes(), 0o600);
        assert_eq!(refused(&long), large);
        let binary = dir.file("binary", &[0xff; 40], 0o600);
        assert!(matches!(
            refused(&binary),
            TokenFileError::Token(TokenProblem::InvalidByte { offset: 0 })
        ));
    }

    #[test]
    fn every_missing_variable_is_named() {
        let all = missing_variables(|_| None);
        assert_eq!(
            all,
            [TOKEN_FILE_VAR, BINARY_VAR, EGRESS_VAR, SHIM_VAR],
            "every variable"
        );
        let empty = missing_variables(|name| (name == EGRESS_VAR).then(OsString::new));
        assert_eq!(empty.len(), 4, "an empty value is missing");
        let one = missing_variables(|name| (name != SHIM_VAR).then(|| OsString::from("x")));
        assert_eq!(one, [SHIM_VAR]);
        assert!(missing_variables(|_| Some(OsString::from("x"))).is_empty());
    }
}
