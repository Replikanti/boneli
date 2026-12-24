//! The configuration file (ADR-093, D4): who may write it, every key with
//! its type and default, and the checks that need nothing but the file.
//!
//! An error names the key and the rule, and collects every problem of the
//! file at once. A value is echoed only where it is a name of ours to
//! begin with; a proxy address or a path may hold what nobody wants in a
//! log.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::net::Ipv6Addr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use boneli_agent_claude_code::{
    DEFAULT_PROXY_PORT, JobLimits, MAX_MODEL_BYTES, MIN_PROXY_PORT, valid_model,
};
use std::num::{NonZeroU32, NonZeroU64};

use boneli_app::git::{MAX_COMMIT_EMAIL, MAX_COMMIT_NAME};
use boneli_app::{CommitInfo, Limits};
use boneli_domain::{Budget, PatchLimits};
use boneli_forge_github::{ClientId, GitHubRepository, MAX_CLIENT_ID, base_branch_problem};
use boneli_http::Target;
use boneli_oci::CACHE_BUDGET_BYTES;
use boneli_private_dir::check_ancestor_dirs;
use boneli_replica_toml::LoadPolicy;
use boneli_sandbox_linux::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, HostOverrides,
};
use boneli_store_fs::MAX_PATCH_FILES;
use boneli_sys::places::{Mounts, Place};
use boneli_toml::{Limits as TomlLimits, MAX_DEPTH, Table, Value};

use crate::log::escaped;
use crate::trust::{ROOTS, RootName};

mod agent_policy;
mod image_policy;

pub(crate) use agent_policy::agent_pins;
pub use agent_policy::{BuilderJob, BuilderPod, EnvBuilderKeys};
pub use image_policy::{Asked, ImagePolicy, Rule, TrustKeys};

/// The largest configuration file, 1 MiB: 1,000 image policy rules of about
/// 400 bytes each are 400 KB (ADR-093, D4).
pub const MAX_CONFIG_BYTES: usize = 1_048_576;

/// The longest `work`, resolved (ADR-093, D5): a socket address holds 107
/// bytes, and the longest socket below `work` takes 34 of them,
/// `/p-<pid>-<unix ms>/e<n>.sock` with 7, 13 and 3 digits.
pub const MAX_WORK_BYTES: usize = 73;

/// The longest name of one directory entry, in bytes: Linux's `NAME_MAX`,
/// which the VFS holds every file system to (`ENAMETOOLONG`). A path with a
/// longer component can neither be made nor opened, so it is refused at
/// load and not at a run's first `mkdir` (ADR-095, D6).
pub const NAME_MAX: usize = 255;

/// The lengths RFC 6052 allows for a NAT64 prefix, as the egress proxy
/// takes them (ADR-006, D4).
const NAT64_LENGTHS: [u32; 6] = [32, 40, 48, 56, 64, 96];

/// The whole configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// `work`: the private directory of the per-process directories.
    pub work: PathBuf,
    /// `store.root`: the run log and evidence store.
    pub store_root: PathBuf,
    /// `[images]`.
    pub images: Images,
    /// `[sandbox]`.
    pub sandbox: SandboxChoice,
    /// `[tls]`.
    pub tls: Tls,
    /// `[egress]`.
    pub egress: EgressBinary,
    /// `[trust]`, absent when the file has no such table.
    pub trust: Option<Trust>,
    /// `[agent.claude_code]`, absent when the file has no such table.
    pub claude_code: Option<ClaudeCode>,
    /// `[replica] user`: the uid of every replica pod (ADR-058, D9).
    pub replica_user: u32,
    /// `[replica.agent]`: what a configuration an agent wrote may name,
    /// absent when the file has no such table (ADR-112, D2).
    pub replica_agent: Option<LoadPolicy>,
    /// `[env_builder]`, absent when the file has no such table (ADR-112,
    /// D2).
    pub env_builder: Option<EnvBuilderKeys>,
    /// `[debug]`, absent when the file has no such table (ADR-114, D1).
    pub debug: Option<DebugKeys>,
    /// `[forge.github]`, absent when the file has no such table (ADR-114,
    /// D1).
    pub forge: Option<ForgeKeys>,
}

/// `[debug]`: what one debug run may spend and what fix it may deliver
/// (ADR-114).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebugKeys {
    /// `[debug.budget]`: both keys required, no default (ADR-114, D6).
    pub budget: Budget,
    /// `[debug.patch]`: each key [`PatchLimits::DEFAULT`]'s when absent,
    /// the file limit at most [`MAX_PATCH_FILES`] (ADR-114, D5).
    pub patch_limits: PatchLimits,
}

/// `[forge.github]`: the GitHub App a debug run opens its pull request as,
/// and where (ADR-014; ADR-114, D1). Each value went through the forge's
/// own rule when it was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgeKeys {
    /// `client_id`: the App's client id or numeric App id, the JWT's
    /// issuer.
    pub client_id: ClientId,
    /// `installation_id`: the App's installation on the repository's owner.
    pub installation_id: NonZeroU64,
    /// `key_file`: the App's private key, read under the rules of secret
    /// files (ADR-106, D4) by `boneli check` and by each debug run.
    pub key_file: PathBuf,
    /// `repository`: `owner/name`, the one repository the tokens are
    /// scoped to.
    pub repository: GitHubRepository,
    /// `commit_name`: the fix commit's author and committer name.
    pub commit_name: String,
    /// `commit_email`: their email.
    pub commit_email: String,
    /// `base_branch`: the branch a pull request goes into; `None` reads
    /// the repository's default branch at each pull request (ADR-014).
    pub base_branch: Option<String>,
}

/// `[agent.claude_code]`: what the Claude Code agent runs with. No key has
/// a default but `proxy_port` (ADR-053 D10 left the values to #32;
/// ADR-106, D2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaudeCode {
    /// `binary`: the pinned Claude Code file, checked against its pin
    /// before it is sealed (ADR-053, D5).
    pub binary: PathBuf,
    /// `token_file`: the subscription token, read once under the rules of
    /// secret files (ADR-106, D4).
    pub token_file: PathBuf,
    /// `playbooks`: the directory of the playbook files (ADR-099).
    pub playbooks: PathBuf,
    /// `model`: `--model`.
    pub model: String,
    /// `max_turns`: `--max-turns`.
    pub max_turns: u32,
    /// `max_job_cost_micro_usd`: the cap per job.
    pub max_job_cost_micro_usd: u64,
    /// `proxy_port`: the shim's loopback forwarder in the pod.
    pub proxy_port: u16,
    /// `[agent.claude_code.limits.<job>]`: each job's exec limits.
    pub limits: JobLimits,
}

/// `[replica] user` when the file has none: the user of the `postgres`
/// images the shipped replicas pin; `initdb` refuses 0 (ADR-106, D2).
pub const DEFAULT_REPLICA_USER: u32 = 999;

/// `[trust]`: the trust directories of the TUF roots (ADR-041, D2) and the
/// pinned initial root of each one `boneli trust refresh` keeps current
/// (ADR-095).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trust {
    /// `base`: each root's trust directory is `<base>/<root name>`.
    pub base: PathBuf,
    /// `[trust.sigstore]`.
    pub sigstore: Option<TrustRoot>,
    /// `[trust.github]`.
    pub github: Option<TrustRoot>,
}

impl Trust {
    /// The keys of `root`, when the file configures it.
    pub fn root(&self, root: RootName) -> Option<&TrustRoot> {
        match root {
            RootName::Sigstore => self.sigstore.as_ref(),
            RootName::Github => self.github.as_ref(),
        }
    }

    /// The trust directory of `root`, configured or not.
    pub fn dir(&self, root: RootName) -> PathBuf {
        self.base.join(root.name())
    }
}

/// `[trust.<root>]`: where a refresh starts from (ADR-033, item 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRoot {
    /// `initial_root`: the file of the root the operator trusts.
    pub initial_root: PathBuf,
    /// `pin`: its SHA-256, 64 lower-case hex characters.
    pub pin: String,
}

/// `[images]`: the image store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Images {
    /// `root`.
    pub root: PathBuf,
    /// `cache_budget`, in bytes (ADR-025, D8).
    pub cache_budget: u64,
    /// `registries`, `default_registry` and `signatures` (ADR-110).
    pub policy: ImagePolicy,
}

/// `[sandbox]`: which adapter, and the keys of each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxChoice {
    /// `adapter` as written; absent means the default (ADR-054, D2).
    pub adapter: Option<String>,
    /// `[sandbox.linux]`.
    pub linux: LinuxKeys,
}

/// `[sandbox.linux]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxKeys {
    /// `shim`. Never `None` when the adapter is `linux`, named or by
    /// default.
    pub shim: Option<PathBuf>,
    /// `layer_disk_budget`, in bytes (ADR-064, D2).
    pub layer_disk_budget: u64,
    /// `total_layer_disk_budget`, in bytes (ADR-073, D1).
    pub total_layer_disk_budget: u64,
    /// `[sandbox.linux.overrides]`.
    pub overrides: HostOverrides,
}

/// `[tls]`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Tls {
    /// `classical_hosts`: the hosts dialed without the hybrid key exchange
    /// (ADR-016, D7).
    pub classical_hosts: BTreeSet<String>,
    /// `proxy`: the customer's HTTP proxy (ADR-039), as host and port.
    pub proxy: Option<(String, u16)>,
}

/// `[egress]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressBinary {
    /// `binary`: the `boneli-egress` to start.
    pub binary: PathBuf,
    /// `nat64_prefixes`.
    pub nat64_prefixes: Vec<String>,
}

/// Why the configuration is refused: every problem found, at least one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    /// One sentence each.
    pub problems: Vec<String>,
}

impl ConfigError {
    pub(crate) fn one(problem: impl Into<String>) -> ConfigError {
        ConfigError {
            problems: vec![problem.into()],
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.problems.join("; "))
    }
}

impl std::error::Error for ConfigError {}

/// Reads and checks the file at `path`. The file chooses the sandbox and
/// switches host checks off, so only root or the runner's own user may be
/// able to change it: it is a regular file itself, owned by one of the two,
/// writable by its owner alone, in a directory under the ancestor rules of
/// ADR-024.
pub fn load(path: &Path) -> Result<Config, ConfigError> {
    parse(&read(path).map_err(ConfigError::one)?)
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    read_operator_file(path, MAX_CONFIG_BYTES)
}

/// Reads a file only root or the runner's user may be able to change, at
/// most `cap` bytes: the configuration file and those of `boneli run`, the
/// replica's and the ticket's (ADR-106, D3), each under this file's rules.
pub(crate) fn read_operator_file(path: &Path, cap: usize) -> Result<Vec<u8>, String> {
    let io = |what: &str, e: std::io::Error| format!("{what}: {e}");
    let name = path.file_name().ok_or("the path names no file")?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    // Where it really is, so the rules hold for the directories on the way
    // there and the file is opened where they were checked.
    let parent = parent.canonicalize().map_err(|e| io("its directory", e))?;
    check_ancestor_dirs(&parent).map_err(|e| format!("its directory: {e}"))?;
    read_checked_file(&parent.join(name), cap, &|_| None, &|_| None)
}

/// Reads the file at `path`, at most `cap` bytes, in a directory that is
/// its own resolved path and whose ancestors the caller checked: a regular
/// file, not a symlink, owned by root or the runner's user, not writable
/// by group or others, under `rule` too (on the opened file, which
/// returns why it is refused) and `opened` on the open file, and opened
/// where it was looked at. An
/// error says which rule failed and never quotes the file.
pub(crate) fn read_checked_file(
    path: &Path,
    cap: usize,
    rule: &dyn Fn(&fs::Metadata) -> Option<String>,
    opened: &dyn Fn(&File) -> Option<String>,
) -> Result<Vec<u8>, String> {
    let io = |what: &str, e: std::io::Error| format!("{what}: {e}");
    let seen = fs::symlink_metadata(path).map_err(|e| io("the file", e))?;
    let kind = seen.file_type();
    if !kind.is_file() {
        let what = if kind.is_symlink() {
            "a symlink"
        } else if kind.is_dir() {
            "a directory"
        } else if kind.is_fifo() {
            "a FIFO"
        } else {
            "a socket or a device"
        };
        return Err(format!("it must be a regular file, it is {what}"));
    }
    // Before the open too: a file the rule refuses may be one this
    // program cannot open, and the rule says why.
    if let Some(why) = rule(&seen) {
        return Err(why);
    }
    let file = File::open(path).map_err(|e| io("the file", e))?;
    let meta = file.metadata().map_err(|e| io("the file", e))?;
    if (meta.dev(), meta.ino()) != (seen.dev(), seen.ino()) {
        return Err(String::from("the file was replaced while it was read"));
    }
    if let Some(why) = writer_problem(meta.uid(), meta.mode(), runner_uid()?) {
        return Err(String::from(why));
    }
    if let Some(why) = rule(&meta) {
        return Err(why);
    }
    if let Some(why) = opened(&file) {
        return Err(why);
    }
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io("the file", e))?;
    if bytes.len() > cap {
        return Err(format!("the file is larger than {cap} bytes"));
    }
    Ok(bytes)
}

/// The user this program runs as: the owner of `/proc/self`.
pub(crate) fn runner_uid() -> Result<u32, String> {
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|e| format!("/proc/self: {e}"))
}

/// Who else could write a file of `owner` and `mode`, when the runner is
/// `uid`.
pub(crate) fn writer_problem(owner: u32, mode: u32, uid: u32) -> Option<&'static str> {
    if owner != 0 && owner != uid {
        Some("it must be owned by root or the user this program runs as")
    } else if mode & 0o022 != 0 {
        Some("it must not be writable by group or others")
    } else {
        None
    }
}

/// Reads the keys. Exposed for tests; [`load`] also checks the file.
pub fn parse(bytes: &[u8]) -> Result<Config, ConfigError> {
    // The crate's own depth limit: the file nests four levels, and the size
    // is what bounds the work.
    let limits = TomlLimits::new(MAX_CONFIG_BYTES, MAX_DEPTH)
        .map_err(|e| ConfigError::one(format!("the limits: {e}")))?;
    let table = boneli_toml::parse(bytes, &limits)
        .map_err(|e| ConfigError::one(format!("it is no TOML this program reads: {e}")))?;
    let problems = RefCell::new(Vec::new());
    let config = read_keys(&table, &problems);
    let problems = problems.into_inner();
    match config {
        Some(config) if problems.is_empty() => Ok(config),
        _ => Err(ConfigError { problems }),
    }
}

/// The keys in the order of `docs/cli.md`. `None` only with a problem.
fn read_keys(table: &Table, problems: &RefCell<Vec<String>>) -> Option<Config> {
    let mut top = Keys::new(String::new(), Some(table), problems);
    let work = top.required(Keys::path, "work");
    if let Some(work) = &work {
        for path in [Some(work.clone()), resolved_form(work)]
            .into_iter()
            .flatten()
        {
            if let Err(why) = work_rule(&path) {
                top.problem("work", why);
                break;
            }
        }
    }

    let mut store = top.section("store");
    let store_root = store.required(Keys::path, "root");
    store.done();

    let mut images = top.section("images");
    let images_root = images.required(Keys::path, "root");
    let cache_budget = images.bytes("cache_budget");
    if cache_budget == Some(0) {
        images.problem("cache_budget", "must be larger than 0");
    }
    let policy = image_policy::read(&mut images);
    images.done();

    let mut sandbox = top.section("sandbox");
    let adapter = sandbox.text("adapter").map(str::to_owned);
    let mut linux = sandbox.section("linux");
    let shim = match adapter.as_deref() {
        None | Some(crate::sandbox::DEFAULT_ADAPTER) => linux.required(Keys::path, "shim"),
        Some(_) => linux.path("shim"),
    };
    let layer_disk_budget = linux.bytes("layer_disk_budget");
    let total_layer_disk_budget = linux.bytes("total_layer_disk_budget");
    let mut overrides = HostOverrides::default();
    let mut keys = linux.section("overrides");
    for (key, allowed) in override_keys(&mut overrides) {
        *allowed = keys.flag(key).unwrap_or(false);
    }
    keys.done();
    linux.done();
    sandbox.done();

    let mut tls = top.section("tls");
    let classical_hosts = classical_hosts(&mut tls);
    let proxy = proxy(&mut tls);
    tls.done();

    let mut egress = top.section("egress");
    let binary = egress.required(Keys::path, "binary");
    let nat64_prefixes = nat64_prefixes(&mut egress);
    egress.done();

    let claude_code = claude_code(&mut top);
    let (replica_user, replica_agent) = replica(&mut top);
    // The store's pins of the agent's images, from the same list: a
    // problem here needs nothing but the file (ADR-112, D2).
    if let (Some(policy), Some(Some(agent))) = (&policy, &replica_agent)
        && let Err(problems) = agent_pins(policy, agent.images())
    {
        top.problems.borrow_mut().extend(problems);
    }
    let env_builder =
        agent_policy::env_builder(&mut top, replica_agent.as_ref().map(Option::as_ref));
    let debug = debug(&mut top);
    let forge = forge(&mut top);
    let (trust, trust_base) = trust(&mut top);
    let dirs = directories(
        work.as_deref(),
        store_root.as_deref(),
        images_root.as_deref(),
        trust_base.as_deref(),
    );
    for (key, why) in apart(&dirs) {
        top.problem(key, &why);
    }
    // A keyless trust reads its root below `trust.base`.
    if let (Some(policy), Some(None)) = (&policy, &trust) {
        for (n, keys) in policy.trusts.iter().enumerate() {
            if keys.keyless.is_some() {
                top.problem(
                    TRUST_BASE,
                    &format!("is missing: images.signatures.trusts[{n}].root is read below it"),
                );
            }
        }
    }
    top.done();

    Some(Config {
        work: work?,
        store_root: store_root?,
        images: Images {
            root: images_root?,
            cache_budget: cache_budget.unwrap_or(CACHE_BUDGET_BYTES),
            policy: policy?,
        },
        sandbox: SandboxChoice {
            adapter,
            linux: LinuxKeys {
                shim,
                layer_disk_budget: layer_disk_budget.unwrap_or(DEFAULT_LAYER_DISK_BUDGET),
                total_layer_disk_budget: total_layer_disk_budget
                    .unwrap_or(DEFAULT_TOTAL_LAYER_DISK_BUDGET),
                overrides,
            },
        },
        tls: Tls {
            classical_hosts,
            proxy,
        },
        egress: EgressBinary {
            binary: binary?,
            nat64_prefixes,
        },
        trust: trust?,
        claude_code: claude_code?,
        replica_user: replica_user?,
        replica_agent: replica_agent?,
        env_builder: env_builder?,
        debug: debug?,
        forge: forge?,
    })
}

/// `[debug]`: `None` when a key of it has a problem, and `Some(None)` when
/// the file has no such table.
fn debug(top: &mut Keys<'_>) -> Option<Option<DebugKeys>> {
    let present = top.has("debug");
    let mut keys = top.section("debug");
    if !present {
        keys.done();
        return Some(None);
    }
    let mut section = keys.section("budget");
    let budget = run_budget(&mut section);
    section.done();
    let patch_limits = patch_limits(&mut keys);
    keys.done();
    Some(Some(DebugKeys {
        budget: budget?,
        patch_limits: patch_limits?,
    }))
}

/// A required integer of 1 to the largest TOML has: a limit on money or
/// time. No default: only the operator knows what a run may cost and the
/// jobs' wall limits its duration must fit (ADR-114, D6).
pub(crate) fn positive(keys: &mut Keys<'_>, key: &'static str) -> Option<u64> {
    let n = keys.required(Keys::integer, key)?;
    let n = u64::try_from(n).ok().filter(|&n| n > 0);
    if n.is_none() {
        keys.problem(key, "must be an integer from 1 to 9223372036854775807");
    }
    n
}

/// The two keys of one run's budget, in `[debug.budget]` and in a round
/// file's `[budget]` (ADR-119, D4).
pub(crate) fn run_budget(budget: &mut Keys<'_>) -> Option<Budget> {
    let cost = positive(budget, "cost_micro_usd");
    let duration = positive(budget, "duration_ms");
    Some(Budget {
        cost_micro_usd: cost?,
        duration_ms: duration?,
    })
}

/// The table `patch` of `keys`, in `[debug]` and in a round file.
pub(crate) fn patch_limits(keys: &mut Keys<'_>) -> Option<PatchLimits> {
    let mut patch = keys.section("patch");
    let mut size = |key: &'static str, max: u32, default: NonZeroU32| match patch.integer(key) {
        None if patch.has(key) => None,
        None => Some(default),
        Some(n) => {
            let n = u32::try_from(n)
                .ok()
                .filter(|&n| n <= max)
                .and_then(NonZeroU32::new);
            if n.is_none() {
                patch.problem(key, &format!("must be an integer from 1 to {max}"));
            }
            n
        }
    };
    let PatchLimits {
        max_changed_files,
        max_changed_lines,
        max_changed_bytes,
    } = PatchLimits::DEFAULT;
    let files = size("max_changed_files", MAX_PATCH_FILES, max_changed_files);
    let lines = size("max_changed_lines", u32::MAX, max_changed_lines);
    let bytes = size("max_changed_bytes", u32::MAX, max_changed_bytes);
    patch.done();
    Some(PatchLimits {
        max_changed_files: files?,
        max_changed_lines: lines?,
        max_changed_bytes: bytes?,
    })
}

/// `[forge]`: `None` when a key of `[forge.github]` has a problem, and
/// `Some(None)` when the file has no such table. `github` is its one key:
/// another forge's table is unknown, as any other key.
fn forge(top: &mut Keys<'_>) -> Option<Option<ForgeKeys>> {
    let mut forge = top.section("forge");
    let present = forge.has("github");
    let mut keys = forge.section("github");
    if !present {
        keys.done();
        forge.done();
        return Some(None);
    }
    // A value is never echoed: the repository and the key file are the
    // operator's own, and a log may travel further than the file.
    let client_id = keys.required(Keys::text, "client_id").and_then(|text| {
        let id = ClientId::parse(text);
        if id.is_none() {
            keys.problem(
                "client_id",
                &format!("must be 1 to {MAX_CLIENT_ID} bytes of letters, digits, '.', '_' and '-'"),
            );
        }
        id
    });
    let installation_id = keys
        .required(Keys::integer, "installation_id")
        .and_then(|n| {
            let id = u64::try_from(n).ok().and_then(NonZeroU64::new);
            if id.is_none() {
                keys.problem(
                    "installation_id",
                    "must be an integer from 1 to 9223372036854775807",
                );
            }
            id
        });
    let key_file = keys.required(Keys::path, "key_file");
    let repository = keys.required(Keys::text, "repository").and_then(|text| {
        let repository = GitHubRepository::parse(text);
        if repository.is_none() {
            keys.problem(
                "repository",
                "must be owner/name on github.com: an owner of letters, digits and '-' not \
                 starting with '-', a name of letters, digits, '.', '_' and '-'",
            );
        }
        repository
    });
    // `GitHubForge::new` holds the two to `CommitInfo::new`'s rule; each is
    // checked beside a value that passes, so a problem names its own key.
    let commit_name = keys.required(Keys::text, "commit_name").and_then(|name| {
        let ok = CommitInfo::new(name, "boneli@example.com", "check").is_some();
        if !ok {
            keys.problem(
                "commit_name",
                &format!(
                    "must be 1 to {MAX_COMMIT_NAME} bytes, not blank, with no control character, '<' \
                     or '>'"
                ),
            );
        }
        ok.then(|| name.to_owned())
    });
    let commit_email = keys.required(Keys::text, "commit_email").and_then(|email| {
        let ok = CommitInfo::new("boneli", email, "check").is_some();
        if !ok {
            keys.problem(
                "commit_email",
                &format!(
                    "must be 3 to {MAX_COMMIT_EMAIL} bytes of visible ASCII with an '@' and no '<' \
                     or '>'"
                ),
            );
        }
        ok.then(|| email.to_owned())
    });
    let base_branch = match keys.text("base_branch") {
        None if keys.has("base_branch") => None,
        None => Some(None),
        Some(name) => match base_branch_problem(name) {
            Some(why) => {
                keys.problem(
                    "base_branch",
                    &format!("must be a branch name git accepts: {why}"),
                );
                None
            }
            None => Some(Some(name.to_owned())),
        },
    };
    keys.done();
    forge.done();
    Some(Some(ForgeKeys {
        client_id: client_id?,
        installation_id: installation_id?,
        key_file: key_file?,
        repository: repository?,
        commit_name: commit_name?,
        commit_email: commit_email?,
        base_branch: base_branch?,
    }))
}

/// `[agent]`: `None` when a key of it has a problem, and `Some(None)` when
/// the file has no `[agent.claude_code]` table.
fn claude_code(top: &mut Keys<'_>) -> Option<Option<ClaudeCode>> {
    let mut agent = top.section("agent");
    let present = agent.table.is_some_and(|t| t.get("claude_code").is_some());
    let mut keys = agent.section("claude_code");
    if !present {
        keys.done();
        agent.done();
        return Some(None);
    }
    let binary = keys.required(Keys::path, "binary");
    let token_file = keys.required(Keys::path, "token_file");
    let playbooks = keys.required(Keys::path, "playbooks");
    let model = keys.required(Keys::text, "model").and_then(|model| {
        if valid_model(model) {
            Some(model.to_owned())
        } else {
            keys.problem(
                "model",
                &format!(
                    "must be 1 to {MAX_MODEL_BYTES} bytes of printable ASCII without space, not \
                     starting with '-'"
                ),
            );
            None
        }
    });
    let max_turns = keys.required(Keys::integer, "max_turns").and_then(|n| {
        let turns = u32::try_from(n).ok().filter(|&t| t > 0);
        if turns.is_none() {
            keys.problem("max_turns", "must be an integer from 1 to 4294967295");
        }
        turns
    });
    let max_cost = keys
        .required(Keys::bytes, "max_job_cost_micro_usd")
        .and_then(|n| {
            if n == 0 {
                keys.problem("max_job_cost_micro_usd", "must be larger than 0");
                None
            } else {
                Some(n)
            }
        });
    let proxy_port = match keys.integer("proxy_port") {
        None => Some(DEFAULT_PROXY_PORT),
        Some(n) => {
            let port = u16::try_from(n).ok().filter(|&p| p >= MIN_PROXY_PORT);
            if port.is_none() {
                keys.problem(
                    "proxy_port",
                    &format!("must be from {MIN_PROXY_PORT} to 65535, above the ephemeral range"),
                );
            }
            port
        }
    };
    let mut limit_keys = keys.section("limits");
    let mut job = |name: &'static str| {
        let mut one = limit_keys.section(name);
        let read = |key: &'static str, one: &mut Keys<'_>| {
            one.required(Keys::bytes, key).and_then(|n| {
                if n == 0 {
                    one.problem(key, "must be larger than 0");
                    None
                } else {
                    Some(n)
                }
            })
        };
        let wall_ms = read("wall_ms", &mut one);
        let output_bytes = read("output_bytes", &mut one);
        one.done();
        Some(Limits {
            wall_ms: wall_ms?,
            output_bytes: output_bytes?,
        })
    };
    let (triage, reproduction, root_cause, fix) = (
        job("triage"),
        job("reproduction"),
        job("root_cause"),
        job("fix"),
    );
    limit_keys.done();
    keys.done();
    agent.done();
    Some(Some(ClaudeCode {
        binary: binary?,
        token_file: token_file?,
        playbooks: playbooks?,
        model: model?,
        max_turns: max_turns?,
        max_job_cost_micro_usd: max_cost?,
        proxy_port: proxy_port?,
        limits: JobLimits {
            triage: triage?,
            reproduction: reproduction?,
            root_cause: root_cause?,
            fix: fix?,
        },
    }))
}

/// `[replica]`: `user`, [`DEFAULT_REPLICA_USER`] when absent, and the
/// table `agent` ([`agent_policy::replica_agent`]).
fn replica(top: &mut Keys<'_>) -> (Option<u32>, Option<Option<LoadPolicy>>) {
    let mut keys = top.section("replica");
    let user = match keys.integer("user") {
        None => Some(DEFAULT_REPLICA_USER),
        Some(0) => {
            keys.problem("user", "must not be 0: initdb refuses root");
            None
        }
        // `u32::MAX` is `(uid_t) -1`, which no file or process can have.
        Some(n) => match u32::try_from(n).ok().filter(|&u| u != u32::MAX && u > 0) {
            Some(user) => Some(user),
            None => {
                keys.problem("user", "must be a uid from 1 to 4294967294");
                None
            }
        },
    };
    let agent = agent_policy::replica_agent(&mut keys);
    keys.done();
    (user, agent)
}

/// `[trust]`: `None` inside when a key of it has a problem, and `Some(None)`
/// when the file has no such table; and `base`, for the directories apart.
fn trust(top: &mut Keys<'_>) -> (Option<Option<Trust>>, Option<PathBuf>) {
    if top.table.is_none_or(|t| t.get("trust").is_none()) {
        // Still read, so the key is known.
        top.section("trust").done();
        return (Some(None), None);
    }
    let mut keys = top.section("trust");
    let base = keys.required(Keys::path, "base");
    let mut roots = [None, None];
    let mut good = true;
    for (slot, root) in roots.iter_mut().zip(ROOTS) {
        let present = keys.table.is_some_and(|t| t.get(root.name()).is_some());
        let mut root_keys = keys.section(root.name());
        if present {
            let initial_root = root_keys.required(Keys::path, "initial_root");
            let pin = root_keys.required(Keys::text, "pin");
            if pin.is_some_and(|p| !lower_hex_sha256(p)) {
                root_keys.problem("pin", "must be 64 lower-case hex characters, a SHA-256");
            }
            match (initial_root, pin) {
                (Some(initial_root), Some(pin)) if lower_hex_sha256(pin) => {
                    *slot = Some(TrustRoot {
                        initial_root,
                        pin: pin.to_owned(),
                    });
                }
                _ => good = false,
            }
        }
        root_keys.done();
    }
    keys.done();
    let [sigstore, github] = roots;
    let trust = match (&base, good) {
        (Some(base), true) => Some(Some(Trust {
            base: base.clone(),
            sigstore,
            github,
        })),
        _ => None,
    };
    (trust, base)
}

/// Whether `text` is a SHA-256 in the form a pin takes (ADR-033, item 5).
fn lower_hex_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Every override with its key. The pattern has no `..`, so a field added
/// to `HostOverrides` does not build until it has a key here.
fn override_keys(overrides: &mut HostOverrides) -> [(&'static str, &mut bool); 6] {
    let HostOverrides {
        allow_runner_swap,
        allow_module_autoload,
        allow_supplementary_groups,
        allow_binfmt_interpreters,
        allow_ext4_fast_commit,
        allow_yama_ptrace_scope,
    } = overrides;
    [
        ("allow_runner_swap", allow_runner_swap),
        ("allow_module_autoload", allow_module_autoload),
        ("allow_supplementary_groups", allow_supplementary_groups),
        ("allow_binfmt_interpreters", allow_binfmt_interpreters),
        ("allow_ext4_fast_commit", allow_ext4_fast_commit),
        ("allow_yama_ptrace_scope", allow_yama_ptrace_scope),
    ]
}

fn classical_hosts(tls: &mut Keys<'_>) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    for (at, host) in tls.texts("classical_hosts") {
        if !canonical_host(host) {
            tls.problem(
                &at,
                "must be a canonical host: lowercase, no port, no wildcard, no final dot, \
                 an IPv6 address without brackets",
            );
        } else if !hosts.insert(host.to_owned()) {
            tls.problem(&at, "is in the list twice");
        }
    }
    hosts
}

/// Whether `host` is a host in the form the HTTP layer hands to a dial:
/// what the CONNECT grammar (ADR-003, item 3) makes of it is itself. The
/// grammar keeps an IPv6 address as written, so its one canonical text is
/// required here.
fn canonical_host(host: &str) -> bool {
    if host.contains(':') {
        return host
            .parse::<Ipv6Addr>()
            .is_ok_and(|ip| ip.to_string() == host);
    }
    let authority = format!("{host}:443");
    matches!(Target::parse_authority(&authority),
        Ok(Target::Authority { host: parsed, .. }) if parsed == host)
}

fn proxy(tls: &mut Keys<'_>) -> Option<(String, u16)> {
    let value = tls.text("proxy")?;
    if let Ok(Target::Authority { host, port }) = Target::parse_authority(value) {
        return Some((host, port));
    }
    tls.problem(
        "proxy",
        "must be host:port, without a scheme, a path or credentials",
    );
    None
}

fn nat64_prefixes(egress: &mut Keys<'_>) -> Vec<String> {
    let mut prefixes: Vec<String> = Vec::new();
    for (at, prefix) in egress.texts("nat64_prefixes") {
        if !canonical_nat64(prefix) {
            egress.problem(
                &at,
                "must be a canonical IPv6 prefix of 32, 40, 48, 56, 64 or 96 bits with no bit \
                 set after them",
            );
        } else if prefixes.iter().any(|p| p == prefix) {
            egress.problem(&at, "is in the list twice");
        } else {
            prefixes.push(prefix.to_owned());
        }
    }
    prefixes
}

/// The rule the egress proxy holds its `--nat64-prefix` to (ADR-006, D4),
/// checked here so that a mistake is refused at load and not at the first
/// prepare.
fn canonical_nat64(text: &str) -> bool {
    let Some((address, length)) = text.split_once('/') else {
        return false;
    };
    let (Ok(address), Ok(length)) = (address.parse::<Ipv6Addr>(), length.parse::<u32>()) else {
        return false;
    };
    NAT64_LENGTHS.contains(&length)
        && u128::from(address) & (u128::MAX >> length) == 0
        && text == format!("{address}/{length}")
}

/// What `work` must be beside a path: short enough for the sockets below
/// it, and without the characters the Linux adapter refuses in its root,
/// which lies below (they separate overlay mount options).
pub(crate) fn work_rule(path: &Path) -> Result<(), &'static str> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > MAX_WORK_BYTES {
        Err("must have at most 73 bytes, also with its symlinks resolved")
    } else if bytes.iter().any(|b| matches!(b, b',' | b':' | b'\\')) {
        Err("must not contain ',', ':' or '\\', also with its symlinks resolved")
    } else {
        Ok(())
    }
}

/// The key of the trust directories' base.
const TRUST_BASE: &str = "trust.base";

/// What lies in `trust.base`, by key and by its path below the base: each
/// root's trust directory (ADR-095, D5), and its `tuf/` and `lock`, the
/// names `boneli-tuf` gives them (ADR-033), which a bind mount may lead
/// elsewhere while the trust directory itself stays apart (ADR-095,
/// amendment of 2026-12-18). Enclosing entries come first.
const TRUST_ENTRIES: [(&str, &str); 6] = [
    ("trust.base/sigstore", "sigstore"),
    ("trust.base/sigstore/tuf", "sigstore/tuf"),
    ("trust.base/sigstore/lock", "sigstore/lock"),
    ("trust.base/github", "github"),
    ("trust.base/github/tuf", "github/tuf"),
    ("trust.base/github/lock", "github/lock"),
];

/// Which directories [`apart`] compares with each other: every pair but
/// two of what lies in `trust.base`, which is there by design and which
/// the refresh checks against each other itself (ADR-095, D3).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    Own,
    Trust,
}

/// `work`, both stores, `trust.base` and [`TRUST_ENTRIES`], each `None`
/// where its key is missing or has a problem.
fn directories(
    work: Option<&Path>,
    store_root: Option<&Path>,
    images_root: Option<&Path>,
    trust_base: Option<&Path>,
) -> Vec<(&'static str, Option<PathBuf>, Group)> {
    let mut dirs = vec![
        ("work", work.map(Path::to_path_buf), Group::Own),
        ("store.root", store_root.map(Path::to_path_buf), Group::Own),
        (
            "images.root",
            images_root.map(Path::to_path_buf),
            Group::Own,
        ),
        (TRUST_BASE, trust_base.map(Path::to_path_buf), Group::Trust),
    ];
    for (key, below) in TRUST_ENTRIES {
        dirs.push((key, trust_base.map(|base| base.join(below)), Group::Trust));
    }
    dirs
}

impl Config {
    /// The loader's policy for a configuration an agent wrote:
    /// `[replica.agent]`, or `LoadPolicy::default()`, which refuses every
    /// one, when the file has none (ADR-112, D2).
    pub fn load_policy(&self) -> LoadPolicy {
        self.replica_agent.clone().unwrap_or_default()
    }

    /// The check of [`apart`] again, on the directories as they are now,
    /// each problem as loading the file gives it, joined by `"; "`: the
    /// refresh runs it before each root, since a bind mount made after the
    /// load is not seen there (ADR-095, amendment of 2026-12-18).
    pub fn directories_apart(&self) -> Result<(), String> {
        let base = self.trust.as_ref().map(|t| t.base.as_path());
        let dirs = directories(
            Some(&self.work),
            Some(&self.store_root),
            Some(&self.images.root),
            base,
        );
        let problems: Vec<String> = apart(&dirs)
            .into_iter()
            .map(|(key, why)| format!("{key} {why}"))
            .collect();
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}

/// The problems of two of `dirs` that are one directory, or of which one
/// lies in another, by the key each problem is said of. `work`, both
/// stores and what lies in `trust.base` lock, sweep or evict in their
/// directory by name: the run store takes the lock `work` has at the same
/// path, the sweep removes what is named like a dead process's directory,
/// the image store evicts what is named like a layer, a refresh removes
/// `.tmp-` files from its `tuf/`, as the run store names its own, and a
/// trust directory's remedy removes its `tuf/`. Which names meet depends on
/// layouts that may change, so no pair is let through.
///
/// Two are compared by their resolved paths and the identity of what
/// exists of them ([`by_identity`]), which a case-folding file system
/// does not fool, and by their places in their file systems
/// ([`places`]), which a bind mount does not hide, also of a directory
/// inside another (ADR-095, D5). One whose place cannot be told is
/// refused. A problem an enclosing entry of `trust.base` already has with
/// a directory is not said again of what lies in it.
fn apart(dirs: &[(&'static str, Option<PathBuf>, Group)]) -> Vec<(&'static str, String)> {
    let mut problems = Vec::new();
    let resolved: Vec<_> = dirs
        .iter()
        .filter_map(|(key, dir, group)| {
            let dir = dir.as_deref()?;
            Some((
                *key,
                resolved_form(dir).unwrap_or(dir.to_path_buf()),
                *group,
            ))
        })
        .collect();
    if resolved.len() < 2 {
        return problems;
    }
    let mounts = Mounts::read();
    let mut seen = Vec::new();
    for (key, dir, group) in resolved {
        let place = mounts
            .as_ref()
            .map_err(String::clone)
            .and_then(|m| m.locate(&dir));
        match place {
            Ok(place) => seen.push((key, dir, group, place)),
            Err(why) => problems.push((
                key,
                format!("cannot be compared with the other directories: {why}"),
            )),
        }
    }
    let holds = |(_, outer, _, outer_place): &(&str, PathBuf, Group, Place),
                 (_, inner, _, inner_place): &(&str, PathBuf, Group, Place)| {
        by_identity(outer, inner) || outer_place.holds(inner_place)
    };
    // The directories each entry of `trust.base` already met: what lies in
    // that entry says nothing new about them.
    let mut met: Vec<(&str, &str)> = Vec::new();
    let encloses = |entry: &str, key: &str| {
        key.strip_prefix(entry)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    for (at, inner) in seen.iter().enumerate() {
        for outer in &seen[..at] {
            if inner.2 == Group::Trust && outer.2 == Group::Trust {
                continue;
            }
            let (key, other) = (inner.0, outer.0);
            if inner.2 == Group::Trust
                && met
                    .iter()
                    .any(|(entry, with)| *with == other && encloses(entry, key))
            {
                continue;
            }
            let (said_of, why) = match (holds(outer, inner), holds(inner, outer)) {
                (false, false) => continue,
                (true, true) => (key, format!("must not be the directory of {other}")),
                (true, false) => (key, format!("must not lie inside {other}")),
                (false, true) => (other, format!("must not lie inside {key}")),
            };
            if inner.2 == Group::Trust {
                met.push((key, other));
            }
            problems.push((
                said_of,
                format!("{why}, also with symlinks resolved and through bind mounts"),
            ));
        }
    }
    problems
}

/// Whether `inner` is `outer` or lies in it, both resolved, told by the
/// identity of `outer`'s deepest existing ancestor among `inner`'s
/// ancestors, so two spellings of one directory on a case-folding file
/// system count as one; where nothing of `outer` exists but `/`, by the
/// paths.
fn by_identity(outer: &Path, inner: &Path) -> bool {
    let id = |dir: &Path| fs::metadata(dir).ok().map(|m| (m.dev(), m.ino()));
    let existing = outer.ancestors().find_map(|dir| Some((dir, id(dir)?)));
    let Some((dir, there)) = existing else {
        return inner.starts_with(outer);
    };
    // What of `outer` is still to be made in `dir`.
    let missing = outer.strip_prefix(dir).unwrap_or(outer);
    inner.ancestors().any(|at| {
        id(at) == Some(there)
            && inner
                .strip_prefix(at)
                .is_ok_and(|rest| rest.starts_with(missing))
    })
}

/// `path` with its longest existing prefix resolved, or `None` where that
/// fails; opening the directory reports why.
fn resolved_form(path: &Path) -> Option<PathBuf> {
    let existing = path.ancestors().find(|a| fs::symlink_metadata(a).is_ok())?;
    let missing = path.strip_prefix(existing).ok()?;
    let resolved = existing.canonicalize().ok()?;
    // `join("")` would add a slash.
    Some(if missing.as_os_str().is_empty() {
        resolved
    } else {
        resolved.join(missing)
    })
}

/// The keys of one table: each is read through it once, and [`Keys::done`]
/// names those nobody read.
pub(crate) struct Keys<'a> {
    /// The table's path, `""` for the top.
    at: String,
    table: Option<&'a Table>,
    /// The table is there and no table: its missing keys say nothing more.
    wrong: bool,
    known: Vec<&'static str>,
    problems: &'a RefCell<Vec<String>>,
    /// The most bytes of an unknown key [`Keys::done`] shows, where the
    /// file may hold text that must not be echoed (ADR-099, D7).
    echo: Option<usize>,
}

impl<'a> Keys<'a> {
    pub(crate) fn new(
        at: String,
        table: Option<&'a Table>,
        problems: &'a RefCell<Vec<String>>,
    ) -> Keys<'a> {
        Keys {
            at,
            table,
            wrong: false,
            known: Vec::new(),
            problems,
            echo: None,
        }
    }

    /// Unknown keys longer than `bytes` are named by their first `bytes`
    /// (at most, on a character boundary) and their length.
    pub(crate) fn echo_at_most(mut self, bytes: usize) -> Keys<'a> {
        self.echo = Some(bytes);
        self
    }

    fn at(&self, key: &str) -> String {
        if self.at.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{key}", self.at)
        }
    }

    pub(crate) fn problem(&self, key: &str, why: &str) {
        let text = format!("{} {why}", self.at(key));
        self.problems.borrow_mut().push(text);
    }

    /// Whether the table has `key`, of whatever type.
    fn has(&self, key: &str) -> bool {
        self.table.is_some_and(|t| t.get(key).is_some())
    }

    pub(crate) fn get(&mut self, key: &'static str) -> Option<&'a Value> {
        self.known.push(key);
        self.table?.get(key)
    }

    /// `value` as `pick` takes it, or a problem that names both types.
    pub(crate) fn typed<T>(
        &self,
        key: &str,
        value: &'a Value,
        want: &str,
        pick: impl Fn(&'a Value) -> Option<T>,
    ) -> Option<T> {
        let picked = pick(value);
        if picked.is_none() {
            let is = match value {
                Value::String(_) => "a string",
                Value::Integer(_) => "an integer",
                Value::Boolean(_) => "a boolean",
                Value::Array(_) => "an array",
                Value::Table(_) => "a table",
            };
            self.problem(key, &format!("must be {want}, it is {is}"));
        }
        picked
    }

    pub(crate) fn section(&mut self, key: &'static str) -> Keys<'a> {
        let value = self.get(key);
        let table = value.and_then(|v| self.typed(key, v, "a table", Value::as_table));
        let mut keys = Keys::new(self.at(key), table, self.problems);
        keys.wrong = self.wrong || (value.is_some() && table.is_none());
        keys.echo = self.echo;
        keys
    }

    /// The tables of the array `key`, each under its place in the file;
    /// empty where the key is not there, `None` where it or an entry of it
    /// has another type.
    fn tables(&mut self, key: &'static str) -> Option<Vec<Keys<'a>>> {
        let Some(value) = self.get(key) else {
            return Some(Vec::new());
        };
        let items = self.typed(key, value, "an array of tables", Value::as_array)?;
        let tables: Vec<_> = items
            .iter()
            .enumerate()
            .filter_map(|(n, item)| {
                let at = format!("{key}[{n}]");
                let table = self.typed(&at, item, "a table", Value::as_table)?;
                let mut keys = Keys::new(self.at(&at), Some(table), self.problems);
                keys.echo = self.echo;
                Some(keys)
            })
            .collect();
        (tables.len() == items.len()).then_some(tables)
    }

    pub(crate) fn required<T>(
        &mut self,
        read: impl FnOnce(&mut Keys<'a>, &'static str) -> Option<T>,
        key: &'static str,
    ) -> Option<T> {
        if self.table.is_none_or(|t| t.get(key).is_none()) && !self.wrong {
            self.problem(key, "is missing");
        }
        read(self, key)
    }

    pub(crate) fn text(&mut self, key: &'static str) -> Option<&'a str> {
        let value = self.get(key)?;
        self.typed(key, value, "a string", Value::as_str)
    }

    /// The array's strings, each with its place for a problem.
    pub(crate) fn texts(&mut self, key: &'static str) -> Vec<(String, &'a str)> {
        let Some(value) = self.get(key) else {
            return Vec::new();
        };
        let Some(items) = self.typed(key, value, "an array of strings", Value::as_array) else {
            return Vec::new();
        };
        items
            .iter()
            .enumerate()
            .filter_map(|(n, item)| {
                let at = format!("{key}[{n}]");
                let text = self.typed(&at, item, "a string", Value::as_str)?;
                Some((at, text))
            })
            .collect()
    }

    /// An integer as written.
    pub(crate) fn integer(&mut self, key: &'static str) -> Option<i64> {
        let value = self.get(key)?;
        self.typed(key, value, "an integer", Value::as_integer)
    }

    fn flag(&mut self, key: &'static str) -> Option<bool> {
        let value = self.get(key)?;
        self.typed(key, value, "a boolean", Value::as_bool)
    }

    /// A number of bytes.
    fn bytes(&mut self, key: &'static str) -> Option<u64> {
        let value = self.get(key)?;
        let number = self.typed(key, value, "an integer", Value::as_integer)?;
        let bytes = u64::try_from(number).ok();
        if bytes.is_none() {
            self.problem(key, "must not be negative");
        }
        bytes
    }

    /// An absolute path in plain form. Nothing is expanded.
    pub(crate) fn path(&mut self, key: &'static str) -> Option<PathBuf> {
        let text = self.text(key)?;
        self.plain_path(key, text)
    }

    /// [`Keys::path`] of the text at `key`.
    fn plain_path(&self, key: &str, text: &str) -> Option<PathBuf> {
        let why = if text.contains('\0') {
            "must not contain a NUL byte"
        } else if !text.starts_with('/') {
            "must be an absolute path ('~' is not expanded)"
        } else if text.split('/').any(|c| matches!(c, "." | "..")) {
            "must not have a '.' or '..' component"
        } else if text.split('/').any(|c| c.len() > NAME_MAX) {
            "must not have a component of more than 255 bytes"
        } else {
            return Some(PathBuf::from(text));
        };
        self.problem(key, why);
        None
    }

    /// Names every key nobody read.
    pub(crate) fn done(self) {
        for (key, _) in self.table.into_iter().flat_map(Table::iter) {
            if !self.known.contains(&key) {
                let bare = !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
                let shown = if let Some(cap) = self.echo.filter(|&cap| key.len() > cap) {
                    let mut end = cap;
                    while !key.is_char_boundary(end) {
                        end -= 1;
                    }
                    format!(
                        "{:?}... ({} bytes)",
                        escaped(&key.as_bytes()[..end]),
                        key.len()
                    )
                } else if bare {
                    key.to_owned()
                } else {
                    format!("{:?}", escaped(key.as_bytes()))
                };
                self.problem(&shown, "is no key this program knows");
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
