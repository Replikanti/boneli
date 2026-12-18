//! The live acceptance of the env builder (ADR-072, part 9): `OnboardRepo`
//! on the real adapters (`support::env_builder`), twice on one `file://`
//! repository made from `fixtures/replica-node` without its
//! `replica.toml` and `hidden/`: once with the hand configuration
//! (`Operator`), once without it, where the real `ClaudeCodeBuilder`
//! proposes on the real API (`Agent`). Then one baseline of each `Ready`
//! configuration in a `Verify` pod of its own, for the per-file check of
//! ADR-072's "Accept when".
//!
//! Run by hand, never in a workflow: it calls the model and costs up to
//! 32 USD (16 attempts of at most 2 USD each). Setup and what each line
//! means: `docs/env-builder.md`.
//!
//! ```sh
//! cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
//! cargo build --release --locked -p boneli-egress
//! systemd-run --user --scope -q -p Delegate=yes \
//!   env BONELI_SYS_TEST_CGROUP=self \
//!   BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<absolute path, mode 0600> \
//!   BONELI_LIVE_ENV_PLAYBOOK_DIR=<absolute path of system.md and task.md> \
//!   BONELI_CLAUDE_CODE_BINARY=<the pinned claude> \
//!   BONELI_EGRESS_BINARY=target/release/boneli-egress \
//!   BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
//!   cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
//!   -- --ignored --nocapture --exact env_builder::fixture
//! ```
//!
//! The playbook is the operator's and private: two files in the directory
//! `BONELI_LIVE_ENV_PLAYBOOK_DIR` names, `system.md` and `task.md`, each
//! read under the token file's rules (absolute, a regular file owned by
//! the test's uid, mode 0600 or 0400). Nothing prints a byte of it, of the
//! token, of a proposal, a question or a transcript; the block names the
//! playbook by the SHA-256 of its two texts. The directory's rules run in
//! every `cargo test` here, on temporary files.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::time::Instant;

use boneli_agent_claude_code::{
    Access, BinarySpec, BuilderConfig, ClaudeCodeBuilder, DEFAULT_PROXY_PORT, Environment, JobKind,
    MAX_TASK_BYTES, Playbook, PlaybookProblem, VERSION, check_playbook, prepare_binary,
};
use boneli_app::{ContainerSpec, Limits, PodLimits, Replica, Sandbox};
use boneli_sandbox_linux::SHIM_PATH;

use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::support::env_builder::{
    ATTEMPTS, BUILD_COST_MICRO_USD, BUILD_DURATION_MS, Rig, RigRepository, accept,
    acceptance_policy, budget, build_lines, check_lines, counted_cost_line, print_block, raw_texts,
    tree_bytes, tree_problems,
};
use crate::support::{
    AGENT_USER, BINARY_VAR, SHIM_VAR, Scratch, agent_sandbox, hex, name, named_binary, node_image,
    real_binary, sha256, this_pin,
};
use crate::{API_HOST, TOKEN_FILE_VAR, TokenFileError, open_private, read_token_file};

/// The variable that names the playbook's directory.
pub const PLAYBOOK_DIR_VAR: &str = "BONELI_LIVE_ENV_PLAYBOOK_DIR";

/// The playbook's two files in that directory.
pub const PLAYBOOK_FILES: [&str; 2] = ["system.md", "task.md"];

/// The model of the environment job (the plan's acceptance budget):
/// the builder reads a repository and writes a configuration across many
/// turns, more than the live jobs' `haiku` placeholders ask.
pub const MODEL: &str = "sonnet";

/// `--max-turns` of each environment job: the plan's 40.
pub const MAX_TURNS: u32 = 40;

/// A job's cost cap in micro-USD, also `--max-budget-usd`: the plan's
/// 2 USD.
pub const MAX_JOB_COST: u64 = 2_000_000;

/// A job's wall limit: the plan's 30 min.
pub const JOB_WALL_MS: u64 = 1_800_000;

/// A job's output bound: the live jobs' 16 MiB.
pub const JOB_OUTPUT_BYTES: u64 = 16 << 20;

/// The playbook's id in the build log and the job records.
pub const PLAYBOOK_ID: &str = "env-builder-live";

/// The variables of the live run, each with what it names.
const VARIABLES: [(&str, &str); 5] = [
    (
        TOKEN_FILE_VAR,
        "the absolute path of a regular file of mode 0600 or 0400, owned by this user, that \
         holds the subscription token from `claude setup-token` (docs/agent-claude-code.md)",
    ),
    (
        PLAYBOOK_DIR_VAR,
        "the absolute path of the directory that holds the environment job's playbook, \
         system.md and task.md, each a regular file of mode 0600 or 0400 owned by this user \
         (docs/env-builder.md)",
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

/// Why the playbook directory was refused. No variant carries a byte of
/// a playbook file.
#[derive(Debug, PartialEq, Eq)]
pub enum PlaybookDirError {
    /// The path is relative (`~` is not expanded).
    NotAbsolute,
    /// The path names no directory.
    NotADirectory,
    /// A file breaks the token file's rules.
    File {
        name: &'static str,
        problem: TokenFileError,
    },
    /// A file is longer than [`MAX_TASK_BYTES`], the most a text of the
    /// playbook may hold.
    TooLarge { name: &'static str },
    /// A file is not UTF-8.
    NotUtf8 { name: &'static str },
    /// The texts break the adapter's playbook rules (`check_playbook`).
    Rules(PlaybookProblem),
}

impl std::fmt::Display for PlaybookDirError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlaybookDirError::NotAbsolute => f.write_str("the path must be absolute"),
            PlaybookDirError::NotADirectory => f.write_str("the path names no directory"),
            PlaybookDirError::File { name, problem } => write!(f, "{name}: {problem}"),
            PlaybookDirError::TooLarge { name } => {
                write!(f, "{name}: larger than {MAX_TASK_BYTES} bytes")
            }
            PlaybookDirError::NotUtf8 { name } => write!(f, "{name}: not UTF-8"),
            PlaybookDirError::Rules(problem) => write!(f, "the playbook rules: {problem}"),
        }
    }
}

/// One playbook file, under the token file's rules and the text bound.
fn read_text(dir: &Path, name: &'static str) -> Result<String, PlaybookDirError> {
    let file = open_private(&dir.join(name))
        .map_err(|problem| PlaybookDirError::File { name, problem })?;
    let mut bytes = Vec::new();
    if let Err(e) = file.take(MAX_TASK_BYTES as u64 + 1).read_to_end(&mut bytes) {
        bytes.fill(0);
        return Err(PlaybookDirError::File {
            name,
            problem: TokenFileError::Io(e.kind()),
        });
    }
    if bytes.len() > MAX_TASK_BYTES {
        bytes.fill(0);
        return Err(PlaybookDirError::TooLarge { name });
    }
    String::from_utf8(bytes).map_err(|e| {
        e.into_bytes().fill(0);
        PlaybookDirError::NotUtf8 { name }
    })
}

/// The version a playbook is named by: the first 64 bits of the SHA-256
/// of its system text, a NUL and its task, so the block and the build log
/// say which texts ran without holding a byte of them. Not the whole
/// digest: the adapter's playbook marker holds the version, and every
/// text must be at least as long as that marker (`check_playbook`).
pub fn playbook_version(system: &str, task: &str) -> String {
    let mut bytes = Vec::with_capacity(system.len() + 1 + task.len());
    bytes.extend_from_slice(system.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(task.as_bytes());
    format!("sha256-{}", &hex(&sha256(&bytes))[..16])
}

/// Reads the playbook from `dir`: absolute, a directory, `system.md` and
/// `task.md` each under the token file's rules (`open_private`), at most
/// [`MAX_TASK_BYTES`] and UTF-8, taken whole (nothing trimmed), and the
/// result under `check_playbook`.
pub fn read_playbook_dir(dir: &Path) -> Result<Playbook, PlaybookDirError> {
    if !dir.is_absolute() {
        return Err(PlaybookDirError::NotAbsolute);
    }
    if !fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err(PlaybookDirError::NotADirectory);
    }
    let system = read_text(dir, PLAYBOOK_FILES[0])?;
    let task = read_text(dir, PLAYBOOK_FILES[1])?;
    let playbook = Playbook {
        id: PLAYBOOK_ID.to_owned(),
        version: playbook_version(&system, &task),
        system,
        task,
    };
    check_playbook(JobKind::Environment, &playbook).map_err(PlaybookDirError::Rules)?;
    Ok(playbook)
}

/// The environment job's pod: `node:22` as one container, the live
/// jobs' limits, the image's environment.
pub fn builder_pod(image: &crate::support::NodeImage) -> Environment {
    Environment {
        containers: vec![ContainerSpec {
            name: name("app"),
            rootfs: image.rootfs.clone(),
        }],
        dependencies: Vec::new(),
        services: Vec::new(),
        limits: PodLimits {
            memory_bytes: 4 << 30,
            processes: 256,
            cpu_millis: 2_000,
            workspace_bytes: 64 << 20,
            workspace_inodes: 10_000,
            tmp_bytes: 256 << 20,
            shm_bytes: 64 << 20,
        },
        user: AGENT_USER,
        base_environment: image.env.clone(),
    }
}

/// The live run. `#[ignore]`d: it needs the network, a prepared host
/// (CLAUDE.md, "Host tests (boneli-sys)") and the five variables.
#[test]
#[ignore = "network: calls the Anthropic API with the operator's subscription token, pulls node:22 and postgres:17 and runs npm ci; host: user namespaces, cgroup v2 delegation; needs BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE, BONELI_LIVE_ENV_PLAYBOOK_DIR, BONELI_CLAUDE_CODE_BINARY, BONELI_EGRESS_BINARY and BONELI_SHIM_BINARY"]
fn fixture() {
    let missing = missing_variables(|name| std::env::var_os(name));
    if !missing.is_empty() {
        let named: Vec<String> = VARIABLES
            .iter()
            .filter(|(name, _)| missing.contains(name))
            .map(|(name, what)| format!("{name}: {what}"))
            .collect();
        panic!(
            "the env builder's live run needs {} (docs/env-builder.md):\n{}",
            missing.join(", "),
            named.join("\n")
        );
    }
    let token_path = std::env::var_os(TOKEN_FILE_VAR).expect("checked above");
    let (token, token_text) = read_token_file(Path::new(&token_path))
        .unwrap_or_else(|e| panic!("{TOKEN_FILE_VAR}: the token file is refused: {e}"));
    let playbook_dir = std::env::var_os(PLAYBOOK_DIR_VAR).expect("checked above");
    let playbook = read_playbook_dir(Path::new(&playbook_dir))
        .unwrap_or_else(|e| panic!("{PLAYBOOK_DIR_VAR}: the playbook is refused: {e}"));
    let texts = [playbook.system.clone(), playbook.task.clone()];
    let version = playbook.version.clone();
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);

    let started = Instant::now();
    let image = node_image();
    let scratch = Scratch::new("env-builder-live");
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new(
        "envl",
        std::sync::Arc::clone(&image),
        sandbox,
        scratch,
        &egress_binary,
        RigRepository::Fixture,
        acceptance_policy(),
        budget(),
    );
    let problems = tree_problems(&rig.tree());
    assert!(
        problems.is_empty(),
        "the repository holds the answer: {problems:?}"
    );
    let binary = prepare_binary(
        &*rig.sandbox,
        &BinarySpec {
            rootfs: image.rootfs.clone(),
            user: AGENT_USER,
        },
        real_binary(),
        &this_pin(),
    )
    .unwrap_or_else(|e| panic!("prepare_binary: {e}"));
    let setup_ms = started.elapsed().as_millis();
    let api = Egress::start_logged(
        &egress_binary,
        &rig.scratch,
        &rig.private,
        "env-api",
        &[API_HOST.to_owned()],
    );
    let builder = ClaudeCodeBuilder::new(
        BuilderConfig {
            repo: rig.repo.clone(),
            access: Access::Subscription(token),
            playbook,
            environment: builder_pod(&image),
            binary: binary.clone(),
            egress_socket: api.socket_str().to_owned(),
            proxy_port: DEFAULT_PROXY_PORT,
            shim_path: SHIM_PATH.to_owned(),
            model: MODEL.to_owned(),
            max_turns: MAX_TURNS,
            limits: Limits {
                wall_ms: JOB_WALL_MS,
                output_bytes: JOB_OUTPUT_BYTES,
            },
            max_job_cost_micro_usd: MAX_JOB_COST,
        },
        &rig.git,
        &*rig.sandbox,
        &rig.evidence,
    )
    .unwrap_or_else(|e| panic!("builder: {e}"));

    let operator = rig.onboard("operator", &builder, Some(rig.hand()));
    let agent = rig.onboard("agent", &builder, None);
    let hand_check = rig.check_run(&rig.hand());
    let agent_check = agent
        .onboarded
        .as_ref()
        .ok()
        .and_then(|o| o.config.as_ref())
        .map(|config| rig.check_run(config));
    let hand_minimums: u64 = rig
        .pods
        .suites(&rig.hand())
        .expect("the hand configuration's suites")
        .iter()
        .map(|s| s.min_passed)
        .sum();
    let records = builder.records();
    drop(builder);

    let mut lines: Vec<(String, String)> = vec![
        ("pin.version".to_owned(), VERSION.to_owned()),
        ("run.model".to_owned(), MODEL.to_owned()),
        ("run.max_turns".to_owned(), MAX_TURNS.to_string()),
        (
            "run.max_job_cost_micro_usd".to_owned(),
            MAX_JOB_COST.to_string(),
        ),
        ("run.job_wall_ms".to_owned(), JOB_WALL_MS.to_string()),
        (
            "run.budget".to_owned(),
            format!(
                "{ATTEMPTS} attempts, {BUILD_COST_MICRO_USD} micro-USD, {BUILD_DURATION_MS} ms"
            ),
        ),
        ("playbook.version".to_owned(), version),
        ("setup_ms".to_owned(), setup_ms.to_string()),
        ("fixture.commit".to_owned(), rig.commit.as_str().to_owned()),
        (
            "fixture.files".to_owned(),
            rig.tree().files.len().to_string(),
        ),
        (
            "fixture.hand_minimums".to_owned(),
            hand_minimums.to_string(),
        ),
    ];
    lines.extend(build_lines(&operator));
    lines.extend(build_lines(&agent));
    lines.extend(check_lines("operator", &hand_check));
    if let Some(check) = &agent_check {
        lines.extend(check_lines("agent", check));
        lines.push(counted_cost_line(&agent, check));
    }
    for (k, record) in records.iter().enumerate() {
        lines.push((
            format!("agent.job.{}", k + 1),
            format!(
                "status {}, turns {:?}, charged {} micro-USD (known {}), denials {}, refusals {}",
                record.status,
                record.num_turns,
                record.charged_micro_usd,
                record.cost_known,
                record.permission_denials,
                record.refusals.entries.len()
            ),
        ));
    }
    let allowed = api.records("allowed");
    let refused = api.records("refused");
    let hosts: std::collections::BTreeSet<String> = allowed
        .iter()
        .map(|r| format!("{}:{}", Egress::field(r, "host"), Egress::field(r, "port")))
        .collect();
    lines.push((
        "agent.api_egress".to_owned(),
        format!(
            "{} connection(s) to {hosts:?}, {} refused",
            allowed.len(),
            refused.len()
        ),
    ));
    lines.push((
        "build_logs.bytes".to_owned(),
        tree_bytes(&rig.private.path("builds")).to_string(),
    ));
    // Nothing printed may hold the token or a fragment of a playbook text.
    let secrets = Fragments::new(&token_text, &texts);
    // The printed lines, and the raw texts they print escaped.
    let leaked = lines
        .iter()
        .any(|(k, v)| secrets.held(k) || secrets.held(v))
        || [&operator, &agent]
            .into_iter()
            .flat_map(raw_texts)
            .chain(
                [&hand_check, agent_check.as_ref().unwrap_or(&hand_check)]
                    .into_iter()
                    .filter_map(|c| c.failure.clone()),
            )
            .any(|t| secrets.held(&t));
    if !leaked {
        print_block("live", &lines);
    }

    let mut failures = accept(
        &operator,
        &agent,
        &hand_check,
        agent_check.as_ref(),
        hand_minimums,
    );
    // Each image was pulled before the agent build (the node image at
    // setup, postgres by the operator build), and the store pins both
    // (ADR-072, D15): the agent build makes no registry request.
    if !agent.registry.is_empty() {
        failures.push(format!(
            "agent: {} registry connection(s) on a warm store: {:?}",
            agent.registry.len(),
            agent.registry
        ));
    }
    if leaked {
        failures.push("a measurement holds the token or a playbook text; not printed".to_owned());
    }
    if hosts.iter().any(|h| h != API_HOST) {
        failures.push(format!("agent egress: allowed hosts {hosts:?}"));
    }
    if !refused.is_empty() {
        failures.push(format!("agent egress: {} refused", refused.len()));
    }
    let _ = rig.sandbox.release(&binary.layer);
    // The failure list is printed too: one that holds a fragment is
    // withheld, counted only.
    let withheld = failures.iter().filter(|f| secrets.held(f)).count();
    if withheld > 0 {
        failures.retain(|f| !secrets.held(f));
        failures.push(format!(
            "{withheld} failure(s) withheld: they hold the token or a playbook fragment"
        ));
    }
    assert!(
        failures.is_empty(),
        "the env builder's live run: {failures:#?}"
    );
}

/// The shortest run of a playbook text's bytes that counts as a leak in
/// a printed line. A quoted instruction is longer, about five English
/// words or more; the printed lines' own literals that a playbook may
/// share are shorter (`registry.npmjs.org:443` is 22 bytes, an image name
/// such as `library/postgres` 16, a rule or step name under 20). A
/// longer shared literal, a command line written in both, withholds the
/// block and fails the run, never prints: the operator reads the run's
/// lines privately then.
pub const FRAGMENT_BYTES: usize = 32;

/// What no printed line may hold: the token, and any run of
/// [`FRAGMENT_BYTES`] bytes of a playbook text (review run 1 of #276,
/// finding 5: a line is at most a few hundred bytes, so the whole texts
/// alone could never match).
pub struct Fragments {
    token: String,
    /// The hash of every window of every form: a collision only
    /// withholds a line that holds no fragment.
    windows: std::collections::HashSet<u64>,
    texts: Vec<String>,
}

/// A window's hash for [`Fragments`].
fn window_hash(window: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    window.hash(&mut hasher);
    hasher.finish()
}

impl Fragments {
    pub fn new(token: &str, texts: &[String]) -> Fragments {
        let mut windows = std::collections::HashSet::new();
        for text in texts {
            // Each text as a printed line may hold it: raw, as `shown`
            // escapes a detail (`char::escape_debug`: `'`, `"`, `\` and
            // line breaks), and as `{:?}` escapes a string in a list or
            // the failure list (review run 2 of #276, finding 1); each of
            // these in two bases, the text itself and its `escape_ascii`
            // form, the form a pod step's detail gives a command's output
            // (`readback::tail`; review run 3, finding 1); and each escape
            // applied twice, since the failure list prints a `shown`
            // detail with `{:?}`.
            let escapes = |form: &str| {
                let debug = format!("{form:?}");
                [
                    form.chars()
                        .flat_map(char::escape_debug)
                        .collect::<String>(),
                    debug[1..debug.len() - 1].to_owned(),
                ]
            };
            let mut forms = Vec::new();
            for base in [text.clone(), text.as_bytes().escape_ascii().to_string()] {
                for once in escapes(&base) {
                    forms.extend(escapes(&once));
                    forms.push(once);
                }
                forms.push(base);
            }
            for form in &forms {
                for window in form.as_bytes().windows(FRAGMENT_BYTES) {
                    windows.insert(window_hash(window));
                }
            }
        }
        Fragments {
            token: token.to_owned(),
            windows,
            texts: texts.to_vec(),
        }
    }

    /// Whether `line` holds the token, a whole text, or a fragment.
    pub fn held(&self, line: &str) -> bool {
        (!self.token.is_empty() && line.contains(&self.token))
            || self
                .texts
                .iter()
                .any(|t| !t.is_empty() && line.contains(t.as_str()))
            || line
                .as_bytes()
                .windows(FRAGMENT_BYTES)
                .any(|w| self.windows.contains(&window_hash(w)))
    }
}

#[cfg(test)]
mod playbook_dir {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use super::*;
    use boneli_forge_github::KeyFileProblem;

    /// A fresh directory under the target directory, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("playbook-dir-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("mkdir");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod");
            Dir(path)
        }

        fn file(&self, name: &str, bytes: &[u8], mode: u32) {
            let path = self.0.join(name);
            fs::write(&path, bytes).expect("write");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
        }

        /// Both files, placeholder texts written for this test.
        fn both(&self, mode: u32) {
            self.file("system.md", TEXT, mode);
            self.file("task.md", &TEXT[1..], mode);
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A placeholder text longer than the playbook marker.
    const TEXT: &[u8] = b"Placeholder text for a rule test of the playbook directory, longer than \
                          the adapter's playbook marker.\n";

    fn refused(dir: &Path) -> PlaybookDirError {
        match read_playbook_dir(dir) {
            Ok(_) => panic!("{} was accepted", dir.display()),
            Err(e) => e,
        }
    }

    #[test]
    fn modes_0600_and_0400_are_read_whole() {
        for mode in [0o600, 0o400] {
            let dir = Dir::new(&format!("m{mode:o}"));
            dir.both(mode);
            let playbook = read_playbook_dir(&dir.0).expect("a 0600 or 0400 pair is read");
            assert_eq!(playbook.id, PLAYBOOK_ID);
            assert_eq!(playbook.system.as_bytes(), TEXT);
            assert_eq!(playbook.task.as_bytes(), &TEXT[1..]);
            assert_eq!(
                playbook.version,
                playbook_version(&playbook.system, &playbook.task)
            );
        }
    }

    #[test]
    fn the_version_names_both_texts() {
        let a = playbook_version("s", "t");
        assert!(a.starts_with("sha256-") && a.len() == 7 + 16, "{a}");
        assert_ne!(a, playbook_version("s", "u"));
        assert_ne!(a, playbook_version("t", "s"));
        // The NUL between them: no split of one text moves bytes unseen.
        assert_ne!(playbook_version("ab", "c"), playbook_version("a", "bc"));
    }

    #[test]
    fn the_directory_must_be_absolute_and_a_directory() {
        assert_eq!(
            refused(Path::new("playbooks/env")),
            PlaybookDirError::NotAbsolute
        );
        let dir = Dir::new("kind");
        dir.both(0o600);
        assert_eq!(
            refused(&dir.0.join("absent")),
            PlaybookDirError::NotADirectory
        );
        assert_eq!(
            refused(&dir.0.join("system.md")),
            PlaybookDirError::NotADirectory
        );
    }

    #[test]
    fn each_file_takes_the_token_file_rules() {
        for (name, other) in [("system.md", "task.md"), ("task.md", "system.md")] {
            let name: &'static str = if name == "system.md" {
                "system.md"
            } else {
                "task.md"
            };
            for (mode, problem) in [
                (0o644, TokenFileError::Problem(KeyFileProblem::Mode(0o644))),
                (0o640, TokenFileError::Problem(KeyFileProblem::Mode(0o640))),
                (0o700, TokenFileError::Mode(0o700)),
                (0o200, TokenFileError::Mode(0o200)),
            ] {
                let dir = Dir::new(&format!("r{mode:o}"));
                dir.file(other, TEXT, 0o600);
                dir.file(name, TEXT, mode);
                assert_eq!(
                    refused(&dir.0),
                    PlaybookDirError::File { name, problem },
                    "{name} of mode {mode:o}"
                );
            }
            let dir = Dir::new("absent");
            dir.file(other, TEXT, 0o600);
            assert_eq!(
                refused(&dir.0),
                PlaybookDirError::File {
                    name,
                    problem: TokenFileError::Io(io::ErrorKind::NotFound)
                }
            );
            let dir = Dir::new("link");
            dir.file(other, TEXT, 0o600);
            dir.file("real", TEXT, 0o600);
            symlink(dir.0.join("real"), dir.0.join(name)).expect("symlink");
            assert_eq!(
                refused(&dir.0),
                PlaybookDirError::File {
                    name,
                    problem: TokenFileError::Problem(KeyFileProblem::Symlink)
                }
            );
            let dir = Dir::new("sub");
            dir.file(other, TEXT, 0o600);
            fs::create_dir(dir.0.join(name)).expect("mkdir");
            fs::set_permissions(dir.0.join(name), fs::Permissions::from_mode(0o600))
                .expect("chmod");
            assert_eq!(
                refused(&dir.0),
                PlaybookDirError::File {
                    name,
                    problem: TokenFileError::Problem(KeyFileProblem::NotRegular)
                }
            );
        }
    }

    #[test]
    fn texts_are_bounded_utf8_and_follow_the_playbook_rules() {
        let dir = Dir::new("bounds");
        dir.file("system.md", TEXT, 0o600);
        let at_cap = format!("P{}", "a".repeat(MAX_TASK_BYTES - 1));
        dir.file("task.md", at_cap.as_bytes(), 0o600);
        read_playbook_dir(&dir.0).expect("a task at the bound");
        dir.file("task.md", format!("{at_cap}a").as_bytes(), 0o600);
        assert_eq!(
            refused(&dir.0),
            PlaybookDirError::TooLarge { name: "task.md" }
        );
        dir.file("task.md", &[b'P', 0xff, b'\n'], 0o600);
        assert_eq!(
            refused(&dir.0),
            PlaybookDirError::NotUtf8 { name: "task.md" }
        );
        dir.file("task.md", b"  \n", 0o600);
        assert!(matches!(
            refused(&dir.0),
            PlaybookDirError::Rules(PlaybookProblem::Blank { .. })
        ));
        dir.file("task.md", b"--help", 0o600);
        assert!(matches!(
            refused(&dir.0),
            PlaybookDirError::Rules(PlaybookProblem::TaskStartsWithDash { .. })
        ));
        let mut nul = TEXT.to_vec();
        nul[1] = 0;
        dir.file("task.md", &nul, 0o600);
        assert!(matches!(
            refused(&dir.0),
            PlaybookDirError::Rules(PlaybookProblem::Nul { .. })
        ));
    }

    #[test]
    fn no_error_shows_a_text() {
        let dir = Dir::new("shown");
        let secret = "Placeholder words that must not be shown";
        dir.file("system.md", secret.as_bytes(), 0o644);
        dir.file("task.md", secret.as_bytes(), 0o600);
        let error = refused(&dir.0);
        assert!(!error.to_string().contains(secret));
        assert!(!format!("{error:?}").contains(secret));
        dir.file("system.md", b"  ", 0o600);
        let error = refused(&dir.0);
        assert!(!format!("{error} {error:?}").contains(secret));
    }

    #[test]
    fn every_missing_variable_is_named() {
        let all = missing_variables(|_| None);
        assert_eq!(
            all,
            [
                TOKEN_FILE_VAR,
                PLAYBOOK_DIR_VAR,
                BINARY_VAR,
                EGRESS_VAR,
                SHIM_VAR
            ]
        );
        let one = missing_variables(|name| (name != PLAYBOOK_DIR_VAR).then(|| OsString::from("x")));
        assert_eq!(one, [PLAYBOOK_DIR_VAR]);
        let empty = missing_variables(|name| (name == PLAYBOOK_DIR_VAR).then(OsString::new));
        assert_eq!(empty.len(), 5, "an empty value is missing");
    }
}

#[cfg(test)]
mod repository {
    use super::*;
    use crate::support::env_builder::{fixture_repo, left_out, repository_files};
    use boneli_app::{RelativePath, TreeFiles, TreePath};

    /// The plan's edge case of part 9: the agent cannot copy the answer,
    /// because the repository it reads holds neither the hand
    /// configuration nor the hidden failure shapes, and the run asserts it
    /// on the tree before anything runs.
    #[test]
    fn the_repository_leaves_the_answer_out() {
        let files = repository_files();
        assert!(files.iter().all(|(p, _)| !left_out(p)), "{files:?}");
        for want in [
            "util/greet.js",
            "package.json",
            "package-lock.json",
            "test/db.test.js",
            "test/unit.test.js",
        ] {
            assert!(files.iter().any(|(p, _)| p == want), "{want} is missing");
        }
        let scratch = Scratch::new("env-repo");
        let (git, repo, commit) = fixture_repo(&scratch);
        let checkout = boneli_app::Git::fetch_base(&git, &repo, &commit).expect("fetch");
        let tree = boneli_app::Git::files(&git, &checkout).expect("files");
        assert!(
            tree_problems(&tree).is_empty(),
            "{:?}",
            tree_problems(&tree)
        );
        let paths: Vec<&str> = tree.files.iter().map(RelativePath::as_str).collect();
        assert_eq!(
            paths,
            [
                "package-lock.json",
                "package.json",
                "test/db.test.js",
                "test/unit.test.js",
                "util/greet.js"
            ]
        );
    }

    #[test]
    fn a_tree_with_the_answer_is_refused() {
        let path = |p: &str| RelativePath::parse(p).expect("a path");
        let good = vec![path("package.json"), path("test/unit.test.js")];
        let with = |extra: &str| TreeFiles {
            files: {
                let mut files = good.clone();
                files.push(path(extra));
                files
            },
            others: Vec::new(),
            links: Vec::new(),
        };
        assert!(tree_problems(&with("src/a.js")).is_empty());
        assert_eq!(
            tree_problems(&with("replica.toml")),
            ["the tree holds replica.toml"]
        );
        assert_eq!(
            tree_problems(&with("hidden/late.test.js")),
            ["the tree holds hidden/late.test.js"]
        );
        // `replica.toml` deeper down is another project's, not the answer.
        assert!(tree_problems(&with("sub/replica.toml")).is_empty());
        let as_other = TreeFiles {
            files: good.clone(),
            others: vec![TreePath::parse(b"replica.toml").expect("a tree path")],
            links: Vec::new(),
        };
        assert_eq!(tree_problems(&as_other), ["the tree holds replica.toml"]);
        let no_tests = TreeFiles {
            files: vec![path("package.json")],
            others: Vec::new(),
            links: Vec::new(),
        };
        assert_eq!(tree_problems(&no_tests), ["the tree holds no test file"]);
    }
}

#[cfg(test)]
mod fragments {
    use super::{FRAGMENT_BYTES, Fragments};

    /// Review run 1 of #276, finding 5: a printed line that holds any
    /// [`FRAGMENT_BYTES`]-byte run of a playbook text is caught, a shorter
    /// shared run is not, and the token is caught on its own.
    #[test]
    fn a_line_with_a_playbook_fragment_is_caught() {
        let system =
            "You build the replica configuration for the repository below and nothing else at all."
                .to_owned();
        let task =
            "Run every suite once before proposing a configuration to the operator.".to_owned();
        let secrets = Fragments::new("tok-secret-value", &[system.clone(), task.clone()]);
        let quoted = &system[10..10 + FRAGMENT_BYTES];
        assert!(secrets.held(&format!("step \"prepare\": {quoted} ...")));
        assert!(secrets.held(&format!("suite {}", &task[3..3 + FRAGMENT_BYTES + 5])));
        assert!(!secrets.held(&format!(
            "detail:|{}|",
            &system[10..10 + FRAGMENT_BYTES - 1]
        )));
        assert!(secrets.held("bearer tok-secret-value"));
        assert!(!secrets.held("agent.registry: []"));
        // Review run 2 of #276, finding 1: a quote with an apostrophe, a
        // quote, a backslash or a line break at most every 31 bytes is
        // caught as `shown` and `{:?}` print it, and in the raw detail.
        let escaped = "Never rerun a repository's failing test.\nDon't add \"--retry\" to a suite's C:\\cmd line.\nKeep it.".to_owned();
        let secrets = Fragments::new("", std::slice::from_ref(&escaped));
        let quote = &escaped[4..84];
        assert!(quote.contains('\'') && quote.contains('"') && quote.contains('\\'));
        assert!(quote.contains('\n'));
        let detail = format!("sh: {quote}: not found");
        assert!(secrets.held(&detail), "raw");
        assert!(
            secrets.held(&crate::support::env_builder::shown(&detail)),
            "shown"
        );
        assert!(
            secrets.held(&format!("{:?}", vec![detail.clone()])),
            "debug"
        );
        assert!(
            secrets.held(&format!("{:#?}", vec![detail])),
            "pretty debug"
        );
        // Review run 3 of #276, finding 1: a pod step's detail carries a
        // command's output as `readback::tail` gives it, `escape_ascii`,
        // so a quote with a non-ASCII character (a typographic apostrophe,
        // an em dash) at most every 31 bytes is caught in that form, as
        // `shown` prints it, and in a failure printed with `{:?}`.
        let curly = "Never rerun a repository\u{2019}s failing test \u{2014} don\u{2019}t add a retry to a suite\u{2019}s command \u{2014} keep it.".to_owned();
        let secrets = Fragments::new("", std::slice::from_ref(&curly));
        let quote = &curly[..80];
        let gaps: Vec<usize> = quote
            .match_indices(|c: char| !c.is_ascii())
            .map(|(i, _)| i)
            .collect();
        assert!(
            gaps.windows(2).all(|w| w[1] - w[0] < FRAGMENT_BYTES),
            "{gaps:?}"
        );
        assert!(gaps[0] < FRAGMENT_BYTES && quote.len() - gaps[gaps.len() - 1] < FRAGMENT_BYTES);
        let detail = boneli_replica_toml::readback::tail(
            format!("sh: 1: {quote}: not found").as_bytes(),
            4096,
        );
        assert!(detail.contains("\\xe2\\x80\\x99"), "{detail}");
        assert!(secrets.held(&detail), "escape_ascii");
        let printed = crate::support::env_builder::shown(&detail);
        assert!(secrets.held(&printed), "shown of escape_ascii");
        assert!(
            secrets.held(&format!("{:?}", vec![printed])),
            "debug of shown"
        );
        // An empty text or token holds nothing.
        let none = Fragments::new("", &[String::new()]);
        assert!(!none.held("anything at all, of any length whatsoever, here"));
    }
}

#[cfg(test)]
mod judge_evidence {
    use std::collections::BTreeMap;

    use boneli_app::{BuildLog, BuildStart, Onboarded, ReplicaConfig, TallyRecord};
    use boneli_domain::build_judge::{PlantCase, PlantedOutcome, REQUIRED};
    use boneli_domain::{
        BuildEvent, BuildId, BuildOutcome, EvidenceRef, PlantObservation, PlantPod, PlantRun,
        PlantSelection, TrialResult, Usage,
    };

    use crate::support::env_builder::{BuildRun, CheckRun, Meter, accept, budget, judged};

    fn green() -> TrialResult {
        TrialResult::Green {
            passed: vec![("node".to_owned(), 5)],
        }
    }

    /// An agent's build that ended `Ready` with `events` after its one
    /// proposal and `sessions` tally sessions in that attempt.
    fn ready(events: Vec<BuildEvent>, sessions: usize) -> BuildRun {
        ready_in(events, vec![1; sessions], 1)
    }

    /// [`ready`] with the attempt each tally session closed in, after
    /// `proposals` proposals.
    fn ready_in(events: Vec<BuildEvent>, attempts: Vec<u32>, proposals: u32) -> BuildRun {
        let sessions = attempts.len();
        let evidence = EvidenceRef::parse("evidence-1").expect("a reference");
        BuildRun {
            label: "agent",
            onboarded: Ok(Onboarded {
                build: BuildId::new("b1".to_owned()).expect("an id"),
                outcome: BuildOutcome::Ready {
                    config: evidence,
                    agent: true,
                    passed: vec![("node".to_owned(), 5, 5)],
                    checks: Vec::new(),
                },
                config: Some(ReplicaConfig {
                    bytes: b"x".to_vec(),
                    origin: boneli_app::ImageOrigin::Agent,
                }),
                passed: vec![("node".to_owned(), 5, 5)],
                checks: Vec::new(),
                cleanup: Vec::new(),
            }),
            wall_ms: 1,
            log: Some(BuildLog {
                start: BuildStart { limits: budget() },
                events,
            }),
            meter: Meter::default(),
            egress: Vec::new(),
            tally: vec![
                TallyRecord {
                    lines: Vec::new(),
                    complete: true,
                };
                sessions
            ],
            tally_attempts: attempts,
            proposals,
            registry: Vec::new(),
        }
    }

    fn trial() -> BuildEvent {
        BuildEvent::TrialFinished {
            exemptions: Vec::new(),
            egress: None,
            result: green(),
            usage: Usage::default(),
        }
    }

    fn confirmation(run: u32) -> BuildEvent {
        BuildEvent::ConfirmationFinished {
            run,
            result: green(),
            usage: Usage::default(),
        }
    }

    /// The nine plant runs of suite `node` as a sound configuration
    /// gives them: P1's baseline and file show the pass case passed and
    /// the three failing cases failed, each single selection runs its case
    /// alone, and P2 is never green.
    fn sound_plants() -> Vec<PlantObservation> {
        let ran = |green: bool, cases: &[(PlantCase, PlantedOutcome)]| PlantRun::Ran {
            green,
            suites: vec!["node".to_owned()],
            cases: cases.to_vec(),
        };
        let p1 = [
            (PlantCase::Pass, PlantedOutcome::Passed),
            (PlantCase::Fail, PlantedOutcome::Failed),
            (PlantCase::Flaky, PlantedOutcome::Failed),
            (PlantCase::Snapshot, PlantedOutcome::Failed),
        ];
        REQUIRED
            .into_iter()
            .map(|(pod, selection)| PlantObservation {
                suite: "node".to_owned(),
                pod,
                selection,
                run: match (pod, selection) {
                    (PlantPod::PassFail, PlantSelection::Single(PlantCase::Pass)) => {
                        ran(true, &[(PlantCase::Pass, PlantedOutcome::Passed)])
                    }
                    (PlantPod::PassFail, PlantSelection::Single(case)) => {
                        ran(false, &[(case, PlantedOutcome::Failed)])
                    }
                    (PlantPod::PassFail, _) => ran(false, &p1),
                    (PlantPod::Unhandled, _) => PlantRun::NoReport,
                },
            })
            .collect()
    }

    fn plants() -> BuildEvent {
        plants_of(sound_plants())
    }

    fn plants_of(observations: Vec<PlantObservation>) -> BuildEvent {
        BuildEvent::PlantsFinished {
            observations,
            usage: Usage::default(),
        }
    }

    fn adopted() -> BuildEvent {
        BuildEvent::Adopted {
            config: EvidenceRef::parse("evidence-1").expect("a reference"),
            usage: Usage::default(),
        }
    }

    fn check() -> CheckRun {
        CheckRun {
            green: true,
            files: BTreeMap::from([("test/unit.test.js".to_owned(), 5)]),
            files_from: "per-file pods",
            suites: vec![("node".to_owned(), 5)],
            wall_ms: 1,
            baseline_ms: 1,
            failure: None,
        }
    }

    fn operator() -> BuildRun {
        let mut run = ready(Vec::new(), 0);
        run.label = "operator";
        if let Ok(o) = &mut run.onboarded {
            o.outcome = BuildOutcome::Ready {
                config: EvidenceRef::parse("evidence-2").expect("a reference"),
                agent: false,
                passed: vec![("node".to_owned(), 5, 5)],
                checks: Vec::new(),
            };
        }
        run
    }

    /// Review run 1 of #276, finding 4: a build that adopted a
    /// configuration without its plant pods, confirmations or counted
    /// runs fails the acceptance, whatever its outcome says.
    #[test]
    fn a_build_that_skipped_the_judge_fails() {
        let whole = vec![
            trial(),
            confirmation(1),
            confirmation(2),
            plants(),
            adopted(),
        ];
        let run = ready(whole.clone(), 4);
        assert!(judged(&run).is_ok(), "{:?}", judged(&run));
        assert!(accept(&operator(), &run, &check(), Some(&check()), 5).is_empty());
        // Review run 2 of #276, finding 2: the judge's verdict, not the
        // events' presence. One P1 single run without a report is J5's
        // refusal, which the build's own judge would have made.
        let mut unsound = sound_plants();
        let single = unsound
            .iter_mut()
            .find(|o| o.selection == PlantSelection::Single(PlantCase::Pass))
            .expect("the single pass run");
        single.run = PlantRun::NoReport;
        let skipped = [
            (
                vec![trial(), confirmation(1), confirmation(2), adopted()],
                3,
                "plant runs",
            ),
            (
                vec![
                    trial(),
                    confirmation(1),
                    confirmation(2),
                    plants_of(unsound),
                    adopted(),
                ],
                4,
                "the judge refuses",
            ),
            (
                vec![trial(), plants(), adopted()],
                2,
                "2 green confirmations",
            ),
            (
                vec![trial(), confirmation(1), confirmation(2), plants()],
                4,
                "the adoption",
            ),
            (whole.clone(), 0, "4 tally sessions"),
            (Vec::new(), 0, "a green trial"),
        ];
        for (events, sessions, why) in skipped {
            let run = ready(events, sessions);
            let failures = accept(&operator(), &run, &check(), Some(&check()), 5);
            assert!(
                failures
                    .iter()
                    .any(|f| f.contains("adopted without the judge") && f.contains(why)),
                "{why}: {failures:?}"
            );
        }
        // Only the last proposal's events count: an earlier attempt's
        // plant runs do not vouch for the adopted one.
        let mut later = whole;
        later.insert(
            0,
            BuildEvent::ProposalWritten {
                proposal: boneli_domain::Proposal::Question {
                    text: "q".to_owned(),
                },
                transcript: boneli_domain::Transcript::NotProduced,
                usage: Usage::default(),
            },
        );
        later.push(BuildEvent::ProposalWritten {
            proposal: boneli_domain::Proposal::Question {
                text: "q".to_owned(),
            },
            transcript: boneli_domain::Transcript::NotProduced,
            usage: Usage::default(),
        });
        later.extend([trial(), confirmation(1), confirmation(2), adopted()]);
        assert!(judged(&ready_in(later, vec![1, 1, 1, 1, 2, 2, 2, 2], 2)).is_err());
        // Tally sessions count for the attempt they ran in: an earlier
        // refused attempt's sessions do not make up the adopted one's.
        let mut second = vec![
            BuildEvent::ProposalWritten {
                proposal: boneli_domain::Proposal::Question {
                    text: "q".to_owned(),
                },
                transcript: boneli_domain::Transcript::NotProduced,
                usage: Usage::default(),
            },
            trial(),
            confirmation(1),
            confirmation(2),
            plants(),
            adopted(),
        ];
        assert!(judged(&ready_in(second.clone(), vec![1, 1, 1, 2, 2, 2, 2], 2)).is_ok());
        let failures = accept(
            &operator(),
            &ready_in(second.clone(), vec![1, 1, 1, 1, 2, 2, 2], 2),
            &check(),
            Some(&check()),
            5,
        );
        assert!(
            failures.iter().any(|f| f.contains("4 tally sessions")),
            "{failures:?}"
        );
        second.truncate(1);
        assert!(judged(&ready_in(second, vec![1, 1, 1, 1], 2)).is_err());
    }
}

#[cfg(test)]
mod private_dir {
    use std::os::unix::fs::PermissionsExt;

    use crate::support::Scratch;

    /// Review run 1 of #276, finding 6: the private directory lies outside
    /// the target directory, is the user's alone, and is gone after a
    /// panic unwound past it; a killed run's directory goes with the next
    /// run of the same tag.
    #[test]
    fn the_private_directory_goes_with_a_panic() {
        let target = std::env::current_exe().expect("current_exe");
        let seen = std::sync::Mutex::new(None);
        let unwound = std::panic::catch_unwind(|| {
            let private = Scratch::private("pd-test");
            let path = private.path("");
            *seen.lock().expect("lock") = Some(path.clone());
            std::fs::write(private.path("log"), b"x").expect("write");
            let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
            assert!(!path.starts_with(target.parent().expect("dir").parent().expect("dir")));
            panic!("unwind");
        });
        assert!(unwound.is_err());
        let path = seen.lock().expect("lock").clone().expect("a path");
        assert!(!path.exists(), "{} left after the panic", path.display());

        // A dead process's directory (pid 0 has no /proc entry) is swept.
        let base = path.parent().expect("a base").to_path_buf();
        let stale = base.join("bacc-private-pd-test-0-00");
        std::fs::create_dir(&stale).expect("a stale directory");
        let next = Scratch::private("pd-test");
        assert!(!stale.exists());
        drop(next);
    }
}
