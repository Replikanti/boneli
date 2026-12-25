//! The replica configuration format: types, the loader and every rule it
//! checks (ADR-058, D2 to D5).
//!
//! A configuration is TOML in the subset of ADR-011, read with
//! [`boneli_toml::parse`] under [`MAX_CONFIG_BYTES`] and
//! [`MAX_CONFIG_DEPTH`]. Every key is required unless the format marks it
//! optional, an unknown key is an error, and so is a value of another type:
//! nothing is defaulted, trimmed or repaired. Every refusal is
//! `ReplicaError::Config` whose detail starts with the key's path, as in
//! `container[1].digest: ...`. The rules that need a pod (the sizing of the
//! data, the discovery, health) belong to the pod adapter (#13, part 3).
//! A configuration an agent wrote meets the operator's [`LoadPolicy`] on
//! top (ADR-072, D2).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use boneli_app::{
    CatalogueImage, CodeCheck, ContainerName, ExcludedFiles, ImageOrigin, Limits, PodLimits,
    RelativePath, ReplicaConfig, ReplicaError, overlapping_paths,
};
use boneli_http::Target;
use boneli_toml::{Table, Value};

use crate::artifact::{self, ArtifactUrl};
use crate::junit::WORKSPACE_PREFIX;
use crate::placement;
use crate::template::{Placeholder, Template, escape_for_detail};

/// The longest configuration, inclusive: 256 KiB.
pub const MAX_CONFIG_BYTES: usize = 262_144;

/// The deepest nesting a configuration needs, inclusive: the root (1),
/// `tests` (2), the `suite` array (3), one suite (4) and its `environment`
/// or argument array (5).
pub const MAX_CONFIG_DEPTH: usize = 5;

/// Containers in a pod, inclusive.
pub const MAX_CONTAINERS: usize = 8;
/// Services, inclusive.
pub const MAX_SERVICES: usize = 8;
/// Prepare egress entries, inclusive.
pub const MAX_EGRESS: usize = 32;
/// Steps of one phase, inclusive.
pub const MAX_STEPS: usize = 32;
/// Test suites, inclusive.
pub const MAX_SUITES: usize = 16;
/// File-name suffixes of one suite, inclusive.
pub const MAX_SUFFIXES: usize = 16;
/// Bytes of one suffix, inclusive.
pub const MAX_SUFFIX_BYTES: usize = 64;
/// Elements of one argument vector, program included, inclusive.
pub const MAX_ARGS: usize = 64;
/// Bytes of one argument, one environment value or one URL, inclusive.
pub const MAX_ARG_BYTES: usize = 4_096;
/// Variables of one environment, inclusive.
pub const MAX_ENVIRONMENT: usize = 64;
/// Bytes of one variable name, inclusive.
pub const MAX_VARIABLE_BYTES: usize = 255;
/// Explicit seal paths, inclusive.
pub const MAX_SEAL_PATHS: usize = 1_024;
/// The bound of live data copies a pod may hold, inclusive.
pub const MAX_LIVE_COPIES: u64 = 8;
/// The fewest live data copies a replica with data may allow, inclusive:
/// the fix gate's last pod holds three copies, the reproduction test's
/// two runs on base plus the fix (A and A') and the baseline, plus one
/// per excluded file, which [`load`] adds (#17, ADR-065 D7 and D8).
pub const MIN_LIVE_COPIES: u64 = 3;
/// The most test files the exclusions of one architecture may keep out
/// of the baseline, over all suites, inclusive (#17, ADR-065 D8): the fix
/// gate's last pod holds [`MIN_LIVE_COPIES`] copies plus one per file,
/// and [`MAX_LIVE_COPIES`] is 8.
pub const MAX_EXCLUDED_FILES: usize = 5;
/// The most test files one suite's declared part may name, inclusive
/// (ADR-125, D1): about 2.7 times the 188 its first consumer declares.
pub const MAX_BASELINE_FILES: usize = 512;
/// The most bytes the paths of one declared part may hold together,
/// inclusive: 64 KiB, 128 bytes a path at [`MAX_BASELINE_FILES`]. They are
/// arguments of one command, far below the 2 MiB Linux gives an `execve`
/// on its default 8 MiB stack.
pub const MAX_BASELINE_FILES_BYTES: usize = 65_536;
/// The longest wall time of one command or one health wait, inclusive:
/// 4 hours.
pub const MAX_WALL_MS: u64 = 14_400_000;
/// The most output bytes of one command or one report, inclusive:
/// 256 MiB.
pub const MAX_OUTPUT_BYTES: u64 = 268_435_456;
/// The most passing cases a suite may require, inclusive: the reader's
/// bound.
pub const MAX_MIN_PASSED: u64 = 100_000;
/// Bytes of a pinned repository URL, inclusive.
pub const MAX_URL_BYTES: usize = 2_048;
/// Operator artifacts of one configuration, inclusive: 8 times the one the
/// first consumer needs (ADR-070, D5).
pub const MAX_ARTIFACTS: usize = 8;
/// The most bytes of one artifact, and of one architecture's artifacts
/// together, inclusive: 256 MiB, the output bound of one exec, which the
/// read-back after the placement is (ADR-058 D8, ADR-070 D5). The fetch
/// takes any pin, so this bound holds only because the loader checks it
/// before anything is fetched.
pub const MAX_ARTIFACT_BYTES: u64 = 268_435_456;
/// The page the loader charges each artifact in against the Prepare pod's
/// `/tmp`: 64 KiB, the largest Linux page size. tmpfs charges a file whole
/// pages of the host's size, at most this one, and holds at least
/// `tmp_bytes`; directories, names and inodes take no pages. So artifacts
/// whose lengths rounded up to this page sum to at most `tmp_bytes` fit on
/// any host (ADR-070, D5).
const TMPFS_PAGE_BYTES: u64 = 65_536;
/// Redirect hosts of one artifact, inclusive (ADR-070, D5).
pub const MAX_REDIRECT_HOSTS: usize = 4;
/// The prefix of every artifact destination: the Prepare pod's `/tmp`.
pub const ARTIFACT_PREFIX: &str = "/tmp/";

/// The egress port a prepare entry must name: HTTPS.
pub const EGRESS_PORT: u16 = 443;

/// The domains no prepare egress entry may be or lie beneath: GitHub's
/// (decision 3 of #13's STOP 1). A dependency from GitHub could bypass the
/// registry's pins, and the repository's own host must not be reachable
/// while an install runs.
pub const GITHUB_DOMAINS: [&str; 5] = [
    "github.com",
    "githubusercontent.com",
    "github.io",
    "githubassets.com",
    "ghcr.io",
];

/// The environment variables the runner sets itself for the egress proxy,
/// in ASCII upper case: no configuration may set them in any case.
pub const RUNNER_VARIABLES: [&str; 9] = [
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "YARN_HTTPS_PROXY",
    "YARN_HTTP_PROXY",
    "NPM_CONFIG_PROXY",
    "NPM_CONFIG_HTTPS_PROXY",
    "NPM_CONFIG_NOPROXY",
];

/// The names the Claude Code adapter owns in the pod of an agent job, in
/// ASCII upper case and sorted: the names it sets on the claude exec
/// (`HOME` and `TMPDIR` among them), its token's, the proxy variables and
/// the bash names its workload file cannot carry. A copy of
/// `boneli_agent_claude_code::owned_environment_names()`, which this crate
/// cannot depend on (ADR-098, D4); a test of `boneli-acceptance`, which
/// depends on both, requires the two to be equal. `[agent] environment`
/// refuses each in any ASCII case.
pub const AGENT_OWNED_NAMES: [&str; 55] = [
    "ALL_PROXY",
    "BASHOPTS",
    "BASHPID",
    "BASH_ALIASES",
    "BASH_ARGC",
    "BASH_ARGV",
    "BASH_CMDS",
    "BASH_COMMAND",
    "BASH_LINENO",
    "BASH_MONOSECONDS",
    "BASH_SOURCE",
    "BASH_SUBSHELL",
    "BASH_VERSINFO",
    "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR",
    "CLAUDE_CODE_CERT_STORE",
    "CLAUDE_CODE_DISABLE_ARTIFACT",
    "CLAUDE_CODE_DISABLE_ATTACHMENTS",
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY",
    "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS",
    "CLAUDE_CODE_DISABLE_CLAUDE_MDS",
    "CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING",
    "CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "CLAUDE_CODE_DISABLE_WORKFLOWS",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_SHELL",
    "CLAUDE_CODE_TMPDIR",
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_ENV_FILE",
    "DIRSTACK",
    "DISABLE_COMPACT",
    "DISABLE_UPDATES",
    "ENABLE_CLAUDEAI_MCP_SERVERS",
    "EPOCHREALTIME",
    "EPOCHSECONDS",
    "EUID",
    "FUNCNAME",
    "GROUPS",
    "HISTCMD",
    "HOME",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "LINENO",
    "NO_PROXY",
    "PIPESTATUS",
    "POSIXLY_CORRECT",
    "PPID",
    "RANDOM",
    "SECONDS",
    "SHELLOPTS",
    "SHLVL",
    "SRANDOM",
    "TMPDIR",
    "UID",
    "_",
];

/// The prefixes of the Claude Code adapter's names in the agent's pod, in
/// ASCII upper case: a copy of
/// `boneli_agent_claude_code::OWNED_ENVIRONMENT_PREFIXES` (ADR-098, D4).
/// `[agent] environment` refuses a name that begins with one in any ASCII
/// case.
pub const AGENT_OWNED_PREFIXES: [&str; 2] = ["ANTHROPIC_", "CLAUDE_"];

/// The folder of the Claude Code adapter's own files in the agent's pod
/// (its request, its workload file and its commands' `HOME`), a copy of
/// the parent of `boneli_agent_claude_code::REQUEST_PATH` (ADR-098, D4):
/// no folder the scratch reset makes may lie at or beneath it.
pub const AGENT_FILES_DIR: &str = "/tmp/boneli";

/// The architecture a run is on, as the image platform names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Arch {
    /// `amd64` (x86_64).
    Amd64,
    /// `arm64` (aarch64).
    Arm64,
}

impl Arch {
    /// Both, in the order the format's keys name them.
    pub const ALL: [Arch; 2] = [Arch::Amd64, Arch::Arm64];

    /// The suite key of this architecture's exclusion arguments.
    pub fn exclude_key(self) -> &'static str {
        match self {
            Arch::Amd64 => "exclude_amd64",
            Arch::Arm64 => "exclude_arm64",
        }
    }

    /// The suite key of the test files this architecture's exclusion
    /// keeps out of the baseline (#17, ADR-065 D7).
    pub fn excluded_files_key(self) -> &'static str {
        match self {
            Arch::Amd64 => "excluded_files_amd64",
            Arch::Arm64 => "excluded_files_arm64",
        }
    }

    /// The architecture as the platform and an artifact's key name it.
    pub fn key(self) -> &'static str {
        match self {
            Arch::Amd64 => "amd64",
            Arch::Arm64 => "arm64",
        }
    }

    /// Its place in [`Arch::ALL`] and in the format's per-architecture
    /// arrays.
    pub(crate) fn index(self) -> usize {
        match self {
            Arch::Amd64 => 0,
            Arch::Arm64 => 1,
        }
    }
}

/// What an operator allows a configuration it did not write (ADR-058 D3,
/// ADR-072 D2): the egress entries, the images and the most each limit
/// may be. The default is empty and zero, so it refuses every
/// configuration an agent wrote (fail closed). An `Operator`
/// configuration is not held to it, except to the repository of
/// [`LoadPolicy::for_repository`] at adoption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadPolicy {
    agent_egress: Vec<String>,
    images: Vec<CatalogueImage>,
    max_pod: PodLimits,
    max_command: Limits,
    repository: Option<Repository>,
}

impl Default for LoadPolicy {
    fn default() -> LoadPolicy {
        LoadPolicy {
            agent_egress: Vec::new(),
            images: Vec::new(),
            max_pod: PodLimits {
                memory_bytes: 0,
                processes: 0,
                cpu_millis: 0,
                workspace_bytes: 0,
                workspace_inodes: 0,
                tmp_bytes: 0,
                shm_bytes: 0,
            },
            max_command: Limits {
                wall_ms: 0,
                output_bytes: 0,
            },
            repository: None,
        }
    }
}

impl LoadPolicy {
    /// A policy under which an `Agent`-origin configuration may name only
    /// these egress entries and these images, and no limit above
    /// `max_pod`'s and `max_command`'s. Each egress entry is checked as a
    /// configuration's entry is and kept in canonical form; each image by
    /// the rules of a `[[container]]`'s `image` and `digest`, kept as
    /// written, since the loader compares them byte for byte.
    pub fn new(
        agent_egress: &[&str],
        images: &[CatalogueImage],
        max_pod: PodLimits,
        max_command: Limits,
    ) -> Result<LoadPolicy, ReplicaError> {
        let mut entries = Vec::new();
        for (k, entry) in agent_egress.iter().enumerate() {
            let canonical = egress_entry(&format!("policy.agent_egress[{k}]"), entry)?;
            if !entries.contains(&canonical) {
                entries.push(canonical);
            }
        }
        let mut catalogue: Vec<CatalogueImage> = Vec::new();
        for (k, entry) in images.iter().enumerate() {
            image_name(&format!("policy.images[{k}].image"), &entry.image)?;
            image_digest(&format!("policy.images[{k}].digest"), &entry.digest)?;
            if !catalogue.contains(entry) {
                catalogue.push(entry.clone());
            }
        }
        Ok(LoadPolicy {
            agent_egress: entries,
            images: catalogue,
            max_pod,
            max_command,
            repository: None,
        })
    }

    /// This policy for a build of the repository `url` at `commit`
    /// (ADR-112, D4): an `Agent`-origin configuration whose
    /// `[repository]` names another URL or commit is refused at load, any
    /// configuration whose `[repository]` does at adoption, and the
    /// adoption writes this pair as the `[repository]` of the
    /// configuration it gives, so a configuration a build adopted names
    /// the repository and commit the build ran on. A pair the format
    /// cannot write is refused by [`Repository::new`]'s rule, so a build
    /// never adopts a configuration without it.
    pub fn for_repository(self, url: &str, commit: &str) -> Result<LoadPolicy, RepositoryProblem> {
        Ok(LoadPolicy {
            repository: Some(Repository::new(url, commit)?),
            ..self
        })
    }

    /// The repository of [`LoadPolicy::for_repository`], if any.
    pub fn repository(&self) -> Option<&Repository> {
        self.repository.as_ref()
    }

    /// The entries an `Agent`-origin configuration may name.
    pub fn agent_egress(&self) -> &[String] {
        &self.agent_egress
    }

    /// The images an `Agent`-origin configuration may name.
    pub fn images(&self) -> &[CatalogueImage] {
        &self.images
    }

    /// The most each pod limit of an `Agent`-origin configuration may be.
    pub fn max_pod(&self) -> PodLimits {
        self.max_pod
    }

    /// The most a command's wall time and output bound of an
    /// `Agent`-origin configuration may be.
    pub fn max_command(&self) -> Limits {
        self.max_command
    }
}

/// `[repository]`: the commit a shipped configuration was written for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repository {
    /// An `https://` URL.
    pub url: String,
    /// 40 lowercase hexadecimal digits.
    pub commit: String,
}

/// Which half of a pair a `[repository]` cannot hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepositoryProblem {
    /// The URL is not `https://`, visible ASCII, at most 2,048 bytes.
    Url,
    /// The commit is not 40 lowercase hexadecimal digits.
    Commit,
}

impl std::fmt::Display for RepositoryProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RepositoryProblem::Url => {
                "a replica's [repository] holds only an https:// URL of visible ASCII, at most \
                 2,048 bytes"
            }
            RepositoryProblem::Commit => {
                "a replica's [repository] holds only a commit of 40 lowercase hexadecimal digits"
            }
        })
    }
}

impl Repository {
    /// The pair as a `[repository]` holds it, by the rules its parse
    /// applies; the one rule for a build's repository and commit (ADR-112,
    /// D4). The problem names the half, never a value.
    pub fn new(url: &str, commit: &str) -> Result<Repository, RepositoryProblem> {
        if !repository_url(url) {
            return Err(RepositoryProblem::Url);
        }
        if !lower_hex(commit, 40) {
            return Err(RepositoryProblem::Commit);
        }
        Ok(Repository {
            url: String::from(url),
            commit: String::from(commit),
        })
    }
}

/// One `[[container]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Container {
    /// Its name in the pod.
    pub name: ContainerName,
    /// The repository name, without a tag.
    pub image: String,
    /// `sha256:` and 64 lowercase hexadecimal digits.
    pub digest: String,
}

/// A program and its arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Argv {
    /// An absolute path without placeholders: the pod resolves no `PATH`.
    pub program: String,
    /// The arguments.
    pub args: Vec<Template>,
}

/// Variables as written, in file order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Environment(pub Vec<(String, Template)>);

/// `[agent]`: what an agent job's pod gets from the replica (ADR-098,
/// D4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentTable {
    /// The variables the composition root adds to the first container's
    /// image `Env` as the job's base environment, `{database_url}` the
    /// job's own copy. Never a name the agent's adapter owns.
    pub environment: Environment,
}

/// A step of `prepare`, `setup` or `data`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// The container it runs in.
    pub container: ContainerName,
    /// What it runs.
    pub run: Argv,
    /// Its wall time and output.
    pub limits: Limits,
    /// Its variables.
    pub environment: Environment,
}

/// One `[[service]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    /// Its name.
    pub name: String,
    /// The container it runs in.
    pub container: ContainerName,
    /// What runs it: the configuration's own commands, or a database
    /// server the runner starts (ADR-097).
    pub run: ServiceRun,
    /// How long to wait for it to be ready, in milliseconds.
    pub health_ms: u64,
}

/// How a service is started and checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceRun {
    /// The configuration's own commands. A pod that locks its database
    /// server refuses it (ADR-097, D3).
    Command {
        /// What starts it.
        start: Argv,
        /// What says it is ready, by exiting 0.
        health: Argv,
        /// Its variables.
        environment: Environment,
    },
    /// `postgresql = { ... }`: a PostgreSQL server the runner starts from
    /// the image's programs with its own arguments
    /// ([`crate::server_start`], ADR-097 D1 and D2).
    Postgresql(PostgresServer),
}

/// A declared PostgreSQL server (ADR-097, D1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostgresServer {
    /// The directory of the image's `initdb`, `postgres` and `pg_isready`:
    /// absolute, canonical, strictly beneath `/usr/` or `/opt/`.
    pub bin: String,
    /// The server's `max_wal_size`, `<digits>MB` or `<digits>GB`; the
    /// server's default when absent.
    pub max_wal_size: Option<String>,
    /// How TCP connections authenticate.
    pub auth: ServerAuth,
}

/// How a declared server's TCP connections authenticate; local socket
/// connections are trusted either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerAuth {
    /// `trust`, the default: no password.
    Trust,
    /// `scram-sha-256`: the data role's `PGPASSWORD`.
    ScramSha256,
}

/// `[prepare.seal]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    /// Directories to seal, canonical and relative to the workspace.
    pub paths: Vec<RelativePath>,
    /// A directory name whose outermost occurrences are sealed too.
    pub discover: Option<String>,
}

/// Where one architecture's copy of an artifact comes from, and its pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// The `https` URL the runner fetches it from.
    pub url: ArtifactUrl,
    /// Its SHA-256.
    pub sha256: [u8; 32],
    /// Its exact length, 1 to [`MAX_ARTIFACT_BYTES`].
    pub bytes: u64,
}

/// One `[[prepare.artifact]]` (ADR-070, D1): a file the runner fetches,
/// checks against its pins and places into the Prepare pod before the
/// first step. Only the operator declares one (D2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// Its name, unique among the artifacts.
    pub name: String,
    /// Where it is placed: `/tmp/` and a canonical relative path, visible
    /// ASCII.
    pub destination: String,
    /// Its source on amd64 and on arm64, in [`Arch::ALL`] order; at least
    /// one. An architecture without one fetches and places nothing.
    pub sources: [Option<Source>; 2],
    /// The hosts a redirect may lead to besides the URL's own, canonical.
    pub redirect_hosts: Vec<String>,
}

impl Artifact {
    /// The source on `arch`, if the artifact has one there.
    pub fn source_on(&self, arch: Arch) -> Option<&Source> {
        self.sources[arch.index()].as_ref()
    }
}

/// `[prepare]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepare {
    /// The egress allowlist, canonical `host:443`.
    pub egress: Vec<String>,
    /// The port the shim forwards to the egress broker inside the pod.
    pub egress_port: u16,
    /// The operator's artifacts, in file order; empty when the key is
    /// absent.
    pub artifacts: Vec<Artifact>,
    /// The steps, in the first container.
    pub steps: Vec<Step>,
    /// What is sealed.
    pub seal: Seal,
}

/// `[data]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Data {
    /// The container the database runs in.
    pub container: ContainerName,
    /// The variables of the adapter's database commands.
    pub environment: Environment,
    /// The database the adapter connects to for its own statements.
    pub maintenance_database: String,
    /// The database the data steps build, the template's source.
    pub seed_database: String,
    /// The connection URL of a database, with `{database}` for its name.
    pub url: Template,
    /// The bound of live copies, one per run.
    pub max_live_copies: u64,
    /// The steps that build the seed database.
    pub steps: Vec<Step>,
}

/// One `[[tests.suite]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suite {
    /// Its name.
    pub name: String,
    /// File-name suffixes; a single test goes to the first suite in file
    /// order with a suffix its file ends with. No suffix ends with a
    /// suffix of an earlier suite, so every suffix can take a file.
    pub suffixes: Vec<String>,
    /// The command of the baseline; it or the suite's environment carries
    /// `{junit}`. [`Suite::baseline_on`] adds the architecture's
    /// exclusion arguments or the declared part.
    pub baseline: Argv,
    /// Arguments appended to the baseline on amd64 and on arm64, in
    /// [`Arch::ALL`] order: the test runner's own flags that keep tests
    /// out of the run (vitest's `--exclude <glob>`, Node's
    /// `--test-skip-pattern`). Literal, no placeholders; empty when the
    /// key is absent. Only their shape is checked: an argument can also
    /// change what the runner's exit status means, which the loader cannot
    /// tell (ADR-058, D5), and Node ignores `--test-skip-pattern` after a
    /// test file.
    pub exclude: [Vec<Template>; 2],
    /// The test files [`Suite::exclude`] keeps out of the baseline on
    /// amd64 and on arm64, in [`Arch::ALL`] order (#17, ADR-065 D7): set
    /// exactly where that architecture's exclusion is, never empty there,
    /// and each routed to this suite by its suffixes. The operator keeps
    /// them in step with the arguments, which the loader cannot read
    /// (vitest's glob, Node's name pattern). The fix gate runs each file
    /// alone, so a file the baseline leaves out is never taken as covered
    /// by it.
    pub excluded_files: [Vec<RelativePath>; 2],
    /// The declared part (ADR-125, D1): the only test files the baseline
    /// runs, ascending by bytes, each routed to this suite; empty when the
    /// key is absent and the baseline runs the whole suite. The same files
    /// run on the base and with the fix, in every gate. The operator picks
    /// them for what they cover, and the verdict holds the runner to them:
    /// a case of another file, or a listed file with no passed case, is
    /// never green ([`crate::verdict::baseline`]). [`Suite::single`] still
    /// runs any file of the suite.
    pub baseline_files: Vec<RelativePath>,
    /// The command of one test, with `{test_file}` and
    /// `{test_name_pattern}` as whole arguments, each once; it or the
    /// suite's environment carries `{junit}`.
    pub single: Argv,
    /// Its variables.
    pub environment: Environment,
    /// Its wall time and output.
    pub limits: Limits,
    /// The fewest passed cases its baseline report must hold, at least 1.
    pub min_passed: u64,
}

impl Suite {
    /// The baseline command for a run on `arch`: [`Suite::baseline`] with
    /// that architecture's exclusion arguments appended, or with the files
    /// of the declared part, each a whole argument as it is written; a
    /// suite has at most one of the two. A test that does not run is not
    /// judged.
    pub fn baseline_on(&self, arch: Arch) -> Argv {
        let mut argv = self.baseline.clone();
        argv.args.extend(self.exclude[arch.index()].iter().cloned());
        let part = self.baseline_files.iter();
        argv.args.extend(part.map(|f| Template::text(f.as_str())));
        argv
    }
}

/// `[tests]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tests {
    /// The absolute path under `/tmp` every suite writes its report to.
    pub junit: String,
    /// The largest report the adapter reads, in bytes.
    pub report_bytes: u64,
    /// The exit code the test runner uses for failed tests: it tells
    /// "tests failed" from "the runner broke", and is never green.
    pub failure_exit: i32,
    /// `runner_paths`: the workspace files the test runner loads that its
    /// commands do not name (its configuration, setup files, reporters,
    /// what they import, the environment files they read), as declared.
    /// [`Tests::runner_paths`] adds the ones the commands name.
    pub listed_runner_paths: Vec<RelativePath>,
    /// The suites, in order.
    pub suites: Vec<Suite>,
}

impl Tests {
    /// The workspace paths the test runner loads besides the tests
    /// (ADR-065, D2): [`Tests::listed_runner_paths`], then, suite by suite,
    /// the program and every whole literal argument of `baseline` and then
    /// of `single` that lies under `/workspace/`, the prefix removed, when
    /// the rest is a canonical relative path; each path once, at its first
    /// place. `/workspace` alone, an option that holds a path
    /// (`--x=/workspace/a`), an argument with a placeholder and a path that
    /// is not canonical are not taken: the operator lists such files. The
    /// files of a declared part are tests, which a fix may change, and are
    /// not taken either (ADR-125, D1).
    pub fn runner_paths(&self) -> Vec<RelativePath> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let named = self
            .suites
            .iter()
            .flat_map(|suite| [&suite.baseline, &suite.single])
            .flat_map(Argv::workspace_paths);
        push_new(
            &mut out,
            &mut seen,
            self.listed_runner_paths.iter().cloned(),
        );
        push_new(&mut out, &mut seen, named);
        out
    }
}

/// The folders the scratch reset of a `Verify` pod makes again, empty,
/// after it emptied `/tmp` and `/dev/shm` (#299, ADR-086 D2), sorted and
/// each once: the folder of `[tests] junit` when it is not `/tmp` itself,
/// and every `HOME` and `TMPDIR` of a suite's or a code check's
/// environment that holds no placeholder and is an absolute canonical
/// path strictly beneath `/tmp/` or `/dev/shm/` (no empty, `.` or `..`
/// part, no trailing `/`). Any other value makes nothing: the run then
/// meets what it would meet without a folder that setup made.
pub(crate) fn scratch_folders(config: &Config) -> Vec<String> {
    scratch_folder_sources(config)
        .into_iter()
        .map(|(_, path)| path)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Each folder of [`scratch_folders`] with the key that names it
/// (`tests.junit`, `tests.suite[N].environment.HOME`,
/// `checks.<check>.environment.TMPDIR`), in the configuration's order.
fn scratch_folder_sources(config: &Config) -> Vec<(String, String)> {
    let beneath_a_root = |path: &str| {
        ["/tmp/", "/dev/shm/"].iter().any(|root| {
            path.strip_prefix(root)
                .is_some_and(|rest| RelativePath::parse(rest).is_ok())
        })
    };
    let mut out = Vec::new();
    if let Some((parent, _)) = config.tests.junit.rsplit_once('/')
        && beneath_a_root(parent)
    {
        out.push((String::from("tests.junit"), String::from(parent)));
    }
    let environments = config
        .tests
        .suites
        .iter()
        .enumerate()
        .map(|(n, s)| (format!("tests.suite[{n}]"), &s.environment))
        .chain(
            config
                .checks
                .declared()
                .map(|(check, spec)| (format!("checks.{check}"), &spec.environment)),
        );
    for (at, environment) in environments {
        for (name, value) in &environment.0 {
            if name != "HOME" && name != "TMPDIR" {
                continue;
            }
            if let Some(path) = value.literal()
                && beneath_a_root(&path)
            {
                out.push((format!("{at}.environment.{name}"), path));
            }
        }
    }
    out
}

/// Refuses a folder of [`scratch_folders`] at or beneath
/// [`AGENT_FILES_DIR`] (ADR-098, D4): the reset at the end of an agent
/// job's open would make it, and the adapter's first writer, which
/// creates that folder and refuses one that exists, would then fail
/// every agent job on the replica.
fn scratch_beside_agent_files(config: &Config) -> Res<()> {
    let inside = |path: &str| {
        path == AGENT_FILES_DIR
            || path
                .strip_prefix(AGENT_FILES_DIR)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    match scratch_folder_sources(config)
        .into_iter()
        .find(|(_, path)| inside(path))
    {
        Some((at, path)) => Err(refuse(
            &at,
            format!(
                "makes the folder {}, at or beneath {AGENT_FILES_DIR}, which the agent's adapter \
                 creates for its own files in an agent job's pod, so every agent job would fail \
                 (ADR-098, D4)",
                escape_for_detail(&path)
            ),
        )),
        None => Ok(()),
    }
}

/// Appends each of `paths` that `seen` does not hold yet, in order.
fn push_new(
    out: &mut Vec<RelativePath>,
    seen: &mut BTreeSet<String>,
    paths: impl IntoIterator<Item = RelativePath>,
) {
    for path in paths {
        if seen.insert(String::from(path.as_str())) {
            out.push(path);
        }
    }
}

impl Argv {
    /// The paths the command names in the workspace (ADR-065, D2): the
    /// program and every whole literal argument that lies under
    /// `/workspace/`, the prefix removed, when the rest is a canonical
    /// relative path, in order.
    pub fn workspace_paths(&self) -> Vec<RelativePath> {
        std::iter::once(self.program.clone())
            .chain(self.args.iter().filter_map(Template::literal))
            .filter_map(|text| {
                text.strip_prefix(WORKSPACE_PREFIX)
                    .and_then(|rest| RelativePath::parse(rest).ok())
            })
            .collect()
    }
}

impl Tests {
    /// The test files the exclusions keep out of the baseline on `arch`
    /// (#17, ADR-065 D7): for each suite that lists any there, in file
    /// order, its [`Suite::excluded_files`] of that architecture.
    pub fn excluded_files(&self, arch: Arch) -> Vec<ExcludedFiles> {
        self.suites
            .iter()
            .filter(|s| !s.excluded_files[arch.index()].is_empty())
            .map(|s| ExcludedFiles {
                suite: s.name.clone(),
                files: s.excluded_files[arch.index()].clone(),
            })
            .collect()
    }
}

/// One `[checks.lint]` or `[checks.typecheck]` (ADR-075, D1): one command
/// that checks the code, run in a `Verify` pod's first container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeCheckSpec {
    /// What it runs; no placeholder anywhere.
    pub run: Argv,
    /// The exit code the tool uses for findings, 1 to 255; 0 is clean and
    /// any other exit a broken tool.
    pub failure_exit: i32,
    /// Whether it reads what the setup steps write (generated types, built
    /// packages): then it runs right after them and before any data step;
    /// else before any service, setup or data step, on the workspace as
    /// given, so no code of the workspace has run when it reads the tree
    /// (ADR-075, D3).
    pub after_setup: bool,
    /// Its wall time and output.
    pub limits: Limits,
    /// Its variables; no placeholder.
    pub environment: Environment,
    /// The workspace files the tool reads its rules from that its command
    /// does not name (`biome.json`, `tsconfig.json` and what they
    /// extend), as declared; possibly empty.
    pub config_paths: Vec<RelativePath>,
}

/// `[checks]` (ADR-075, D1): the code checks, at least one when the table
/// is there; both `None` when it is not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checks {
    /// `[checks.lint]`.
    pub lint: Option<CodeCheckSpec>,
    /// `[checks.typecheck]`.
    pub typecheck: Option<CodeCheckSpec>,
}

impl Checks {
    /// The declared checks, lint first.
    pub fn declared(&self) -> impl Iterator<Item = (CodeCheck, &CodeCheckSpec)> {
        [
            (CodeCheck::Lint, self.lint.as_ref()),
            (CodeCheck::Typecheck, self.typecheck.as_ref()),
        ]
        .into_iter()
        .filter_map(|(check, spec)| spec.map(|spec| (check, spec)))
    }

    /// The spec of `check`, if it is declared.
    pub fn get(&self, check: CodeCheck) -> Option<&CodeCheckSpec> {
        match check {
            CodeCheck::Lint => self.lint.as_ref(),
            CodeCheck::Typecheck => self.typecheck.as_ref(),
        }
    }
}

/// A configuration that passed every rule of the format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Who wrote it (ADR-032).
    pub origin: ImageOrigin,
    /// Its name.
    pub name: String,
    /// The commit it was written for, if it ships with one.
    pub repository: Option<Repository>,
    /// The containers; the first holds the workspace.
    pub containers: Vec<Container>,
    /// The limits of the `Prepare` pod, which has the first container only.
    pub prepare_limits: PodLimits,
    /// The limits of `Agent` and `Verify` pods, which have every container.
    pub run_limits: PodLimits,
    /// The services.
    pub services: Vec<Service>,
    /// The install.
    pub prepare: Prepare,
    /// The steps every opened pod runs, offline.
    pub setup: Vec<Step>,
    /// The data, if the replica has a database.
    pub data: Option<Data>,
    /// The tests.
    pub tests: Tests,
    /// The variables of an agent job's pod; none when `[agent]` is
    /// absent (ADR-098, D4).
    pub agent: AgentTable,
    /// The code checks; none when `[checks]` is absent.
    pub checks: Checks,
}

impl Config {
    /// The workspace paths the gates protect (ADR-065 D2, ADR-075 D1):
    /// [`Tests::runner_paths`], then, for lint and then for typecheck, the
    /// check's `config_paths` and the paths its command names
    /// ([`Argv::workspace_paths`]); each path once, at its first place.
    pub fn runner_paths(&self) -> Vec<RelativePath> {
        let mut out = self.tests.runner_paths();
        let mut seen: BTreeSet<String> = out.iter().map(|p| String::from(p.as_str())).collect();
        for (_, spec) in self.checks.declared() {
            push_new(&mut out, &mut seen, spec.config_paths.iter().cloned());
            push_new(&mut out, &mut seen, spec.run.workspace_paths());
        }
        out
    }
}

type Res<T> = Result<T, ReplicaError>;

/// A refusal at `at`.
pub(crate) fn refuse(at: &str, why: impl std::fmt::Display) -> ReplicaError {
    ReplicaError::Config {
        detail: format!("{at}: {why}"),
    }
}

/// A table whose keys were checked against a list.
struct Keys<'a> {
    table: &'a Table,
    at: String,
}

impl<'a> Keys<'a> {
    /// The table at `at`, refusing a key outside `allowed`.
    fn new(table: &'a Table, at: &str, allowed: &[&str]) -> Res<Keys<'a>> {
        let keys = Keys {
            table,
            at: String::from(at),
        };
        if let Some(key) = table.keys().find(|k| !allowed.contains(k)) {
            return Err(refuse(
                &keys.path(key),
                "unknown key; every key of the format is listed in ADR-058",
            ));
        }
        Ok(keys)
    }

    fn path(&self, key: &str) -> String {
        let key = escape_for_detail(key);
        if self.at.is_empty() {
            key
        } else {
            format!("{}.{key}", self.at)
        }
    }

    fn optional(&self, key: &str) -> Option<&'a Value> {
        self.table.get(key)
    }

    fn required(&self, key: &str) -> Res<&'a Value> {
        self.table
            .get(key)
            .ok_or_else(|| refuse(&self.path(key), "missing"))
    }

    fn string(&self, key: &str) -> Res<&'a str> {
        as_string(&self.path(key), self.required(key)?)
    }

    fn integer(&self, key: &str, min: u64, max: u64) -> Res<u64> {
        as_integer(&self.path(key), self.required(key)?, min, max)
    }

    fn array(&self, key: &str) -> Res<&'a [Value]> {
        as_array(&self.path(key), self.required(key)?)
    }

    fn table(&self, key: &str) -> Res<&'a Table> {
        as_table(&self.path(key), self.required(key)?)
    }
}

fn as_string<'a>(at: &str, value: &'a Value) -> Res<&'a str> {
    value.as_str().ok_or_else(|| refuse(at, "must be a string"))
}

fn as_integer(at: &str, value: &Value, min: u64, max: u64) -> Res<u64> {
    let n = value
        .as_integer()
        .ok_or_else(|| refuse(at, "must be an integer"))?;
    match u64::try_from(n) {
        Ok(n) if (min..=max).contains(&n) => Ok(n),
        _ => Err(refuse(at, format!("{n} is outside {min} to {max}"))),
    }
}

fn as_array<'a>(at: &str, value: &'a Value) -> Res<&'a [Value]> {
    value
        .as_array()
        .ok_or_else(|| refuse(at, "must be an array"))
}

fn as_table<'a>(at: &str, value: &'a Value) -> Res<&'a Table> {
    value
        .as_table()
        .ok_or_else(|| refuse(at, "must be a table"))
}

fn count(at: &str, n: usize, min: usize, max: usize) -> Res<()> {
    if (min..=max).contains(&n) {
        Ok(())
    } else {
        Err(refuse(
            at,
            format!("{n} entries, the format allows {min} to {max}"),
        ))
    }
}

/// The first name that occurs twice.
fn duplicate<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let mut seen: Vec<&str> = Vec::new();
    for name in names {
        if seen.contains(&name) {
            return Some(name);
        }
        seen.push(name);
    }
    None
}

/// `[a-z0-9-]`, 1 to 63 bytes: the name of the configuration, a service
/// or a suite.
fn plain_name(at: &str, name: &str) -> Res<String> {
    let ok = (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(String::from(name))
    } else {
        Err(refuse(
            at,
            format!(
                "{:?} is not 1 to 63 bytes of a-z, 0-9 and -",
                escape_for_detail(name)
            ),
        ))
    }
}

/// `[a-z_][a-z0-9_]*`, 1 to 63 bytes: a PostgreSQL identifier that needs
/// no quoting and fits `NAMEDATALEN`.
fn database_name(at: &str, name: &str) -> Res<String> {
    let ok = (1..=63).contains(&name.len())
        && name
            .bytes()
            .enumerate()
            .all(|(k, b)| b.is_ascii_lowercase() || b == b'_' || (k > 0 && b.is_ascii_digit()));
    if ok {
        Ok(String::from(name))
    } else {
        Err(refuse(
            at,
            format!(
                "{:?} is not 1 to 63 bytes of [a-z_][a-z0-9_]*",
                escape_for_detail(name)
            ),
        ))
    }
}

fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn container_name(at: &str, value: &Value) -> Res<ContainerName> {
    let text = as_string(at, value)?;
    ContainerName::parse(text).map_err(|problem| refuse(at, problem))
}

/// One egress entry: the proxy's own grammar, a name and not an address,
/// port 443, and not GitHub's. Returned as `host:443`.
pub(crate) fn egress_entry(at: &str, entry: &str) -> Res<String> {
    let (host, port) = match Target::parse_authority(entry) {
        Ok(Target::Authority { host, port }) => (host, port),
        _ => {
            return Err(refuse(
                at,
                format!(
                    "{:?} is not host:port in the egress proxy's grammar (ASCII letters, digits, \
                     - and . only)",
                    escape_for_detail(entry)
                ),
            ));
        }
    };
    if host.contains(':') || host.parse::<Ipv4Addr>().is_ok() {
        return Err(refuse(
            at,
            format!("{host} is an IP address; prepare egress names hosts"),
        ));
    }
    if port != EGRESS_PORT {
        return Err(refuse(
            at,
            format!("{host}:{port} is not on port {EGRESS_PORT}"),
        ));
    }
    if let Some(domain) = GITHUB_DOMAINS
        .iter()
        .find(|d| host == **d || host.ends_with(&format!(".{d}")))
    {
        return Err(refuse(
            at,
            format!("{host} is {domain} or beneath it; prepare never reaches GitHub"),
        ));
    }
    Ok(format!("{host}:{port}"))
}

/// The places a placeholder may stand, by what the string is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// Prepare, setup and service commands and their variables.
    None,
    /// Data steps and their variables.
    Data,
    /// `[data] url`.
    DataUrl,
    /// A suite's baseline command and its variables.
    Baseline,
    /// A suite's single-test command.
    Single,
    /// `[agent] environment`: the variables of an agent job's pod
    /// (ADR-098, D4).
    Agent,
}

impl Place {
    fn allowed(self) -> &'static [Placeholder] {
        match self {
            Place::None => &[],
            Place::Data => &[Placeholder::SeedUrl],
            Place::DataUrl => &[Placeholder::Database],
            Place::Baseline => &[Placeholder::Junit, Placeholder::DatabaseUrl],
            Place::Single => &[
                Placeholder::Junit,
                Placeholder::DatabaseUrl,
                Placeholder::TestFile,
                Placeholder::TestNamePattern,
            ],
            Place::Agent => &[Placeholder::DatabaseUrl],
        }
    }
}

/// A string that is a template: bounded, without NUL, placeholders of its
/// place only.
fn template(at: &str, text: &str, place: Place) -> Res<Template> {
    if text.len() > MAX_ARG_BYTES {
        return Err(refuse(
            at,
            format!("{} bytes, at most {MAX_ARG_BYTES}", text.len()),
        ));
    }
    if text.contains('\0') {
        return Err(refuse(at, "contains NUL"));
    }
    Template::parse(text, place.allowed()).map_err(|why| refuse(at, why))
}

/// An absolute path: `/` and a canonical relative path.
fn absolute(at: &str, text: &str) -> Res<String> {
    match text.strip_prefix('/').map(RelativePath::parse) {
        Some(Ok(_)) => Ok(String::from(text)),
        _ => Err(refuse(
            at,
            format!(
                "{:?} is not an absolute canonical path",
                escape_for_detail(text)
            ),
        )),
    }
}

fn argv(at: &str, value: &Value, place: Place) -> Res<Argv> {
    let items = as_array(at, value)?;
    count(at, items.len(), 1, MAX_ARGS)?;
    let mut args = Vec::new();
    let mut program = String::new();
    for (k, item) in items.iter().enumerate() {
        let at = format!("{at}[{k}]");
        let text = as_string(&at, item)?;
        if k == 0 {
            let t = template(&at, text, Place::None).map_err(|_| {
                refuse(
                    &at,
                    "the program is a literal absolute path, never a placeholder",
                )
            })?;
            let Some(literal) = t.literal() else {
                return Err(refuse(&at, "the program is never a placeholder"));
            };
            program = absolute(&at, &literal)?;
        } else {
            args.push(template(&at, text, place)?);
        }
    }
    Ok(Argv { program, args })
}

fn environment(at: &str, value: &Value, place: Place) -> Res<Environment> {
    let table = as_table(at, value)?;
    count(at, table.len(), 0, MAX_ENVIRONMENT)?;
    let mut vars = Vec::new();
    for (name, value) in table.iter() {
        let at = format!("{at}.{}", escape_for_detail(name));
        let grammar = (1..=MAX_VARIABLE_BYTES).contains(&name.len())
            && name.bytes().enumerate().all(|(k, b)| {
                b.is_ascii_alphabetic() || b == b'_' || (k > 0 && b.is_ascii_digit())
            });
        if !grammar {
            return Err(refuse(
                &at,
                "a variable name is [A-Za-z_][A-Za-z0-9_]*, at most 255 bytes",
            ));
        }
        if RUNNER_VARIABLES
            .iter()
            .any(|r| r.eq_ignore_ascii_case(name))
        {
            return Err(refuse(
                &at,
                "the runner sets the proxy variables itself; a configuration never does",
            ));
        }
        let text = as_string(&at, value)?;
        vars.push((String::from(name), template(&at, text, place)?));
    }
    Ok(Environment(vars))
}

fn limits(k: &Keys<'_>) -> Res<Limits> {
    Ok(Limits {
        wall_ms: k.integer("wall_ms", 1, MAX_WALL_MS)?,
        output_bytes: k.integer("output_bytes", 1, MAX_OUTPUT_BYTES)?,
    })
}

const STEP_KEYS: &[&str] = &["container", "run", "wall_ms", "output_bytes", "environment"];

fn step(at: &str, value: &Value, place: Place, containers: &[Container]) -> Res<Step> {
    let k = Keys::new(as_table(at, value)?, at, STEP_KEYS)?;
    let container = known_container(&k.path("container"), k.required("container")?, containers)?;
    Ok(Step {
        container,
        run: argv(&k.path("run"), k.required("run")?, place)?,
        limits: limits(&k)?,
        environment: environment(&k.path("environment"), k.required("environment")?, place)?,
    })
}

fn steps(
    at: &str,
    value: &Value,
    place: Place,
    containers: &[Container],
    min: usize,
) -> Res<Vec<Step>> {
    let items = as_array(at, value)?;
    count(at, items.len(), min, MAX_STEPS)?;
    items
        .iter()
        .enumerate()
        .map(|(k, item)| step(&format!("{at}[{k}]"), item, place, containers))
        .collect()
}

fn known_container(at: &str, value: &Value, containers: &[Container]) -> Res<ContainerName> {
    let name = container_name(at, value)?;
    if containers.iter().any(|c| c.name == name) {
        Ok(name)
    } else {
        Err(refuse(
            at,
            format!("no container is named {:?}", name.as_str()),
        ))
    }
}

fn container(at: &str, value: &Value) -> Res<Container> {
    let k = Keys::new(as_table(at, value)?, at, &["name", "image", "digest"])?;
    let name = container_name(&k.path("name"), k.required("name")?)?;
    let image = k.string("image")?;
    image_name(&k.path("image"), image)?;
    let digest = k.string("digest")?;
    image_digest(&k.path("digest"), digest)?;
    Ok(Container {
        name,
        image: String::from(image),
        digest: String::from(digest),
    })
}

/// A repository name of 1 to 255 bytes of `a-z`, `0-9`, `.`, `_`, `-`,
/// `/` and a registry port, without a tag.
fn image_name(at: &str, image: &str) -> Res<()> {
    let last = image.rsplit('/').next().unwrap_or_default();
    let image_ok = (1..=255).contains(&image.len())
        && image.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-' | b'/' | b':')
        })
        && !image.split('/').any(str::is_empty)
        && !last.contains(':');
    if !image_ok {
        return Err(refuse(
            at,
            format!(
                "{:?} is not a repository name of 1 to 255 bytes of a-z, 0-9, ., _, -, / and a \
                 registry port, without a tag",
                escape_for_detail(image)
            ),
        ));
    }
    Ok(())
}

/// `sha256:` and 64 lowercase hexadecimal digits.
fn image_digest(at: &str, digest: &str) -> Res<()> {
    if !digest
        .strip_prefix("sha256:")
        .is_some_and(|h| lower_hex(h, 64))
    {
        return Err(refuse(
            at,
            format!(
                "{:?} is not sha256: and 64 lowercase hexadecimal digits",
                escape_for_detail(digest)
            ),
        ));
    }
    Ok(())
}

const LIMIT_KEYS: &[&str] = &[
    "memory_bytes",
    "processes",
    "cpu_millis",
    "workspace_bytes",
    "workspace_inodes",
    "tmp_bytes",
    "shm_bytes",
];

/// One pod's limits, checked with the sandbox's own rule
/// (`PodLimits::check`) and the shim's three extra tasks (ADR-050).
fn pod_limits(at: &str, value: &Value, containers: usize) -> Res<PodLimits> {
    let k = Keys::new(as_table(at, value)?, at, LIMIT_KEYS)?;
    let max = u64::try_from(i64::MAX).unwrap_or(u64::MAX);
    let small = |key: &str| -> Res<u32> {
        let n = k.integer(key, 1, u64::from(u32::MAX))?;
        u32::try_from(n).map_err(|_| refuse(&k.path(key), "too large"))
    };
    let limits = PodLimits {
        memory_bytes: k.integer("memory_bytes", 1, max)?,
        processes: small("processes")?,
        cpu_millis: small("cpu_millis")?,
        workspace_bytes: k.integer("workspace_bytes", 1, max)?,
        workspace_inodes: k.integer("workspace_inodes", 1, max)?,
        tmp_bytes: k.integer("tmp_bytes", 1, max)?,
        shm_bytes: k.integer("shm_bytes", 1, max)?,
    };
    limits
        .check(containers)
        .map_err(|problem| refuse(at, problem))?;
    let needed = u64::try_from(containers)
        .unwrap_or(u64::MAX)
        .saturating_add(3);
    if u64::from(limits.processes) < needed {
        return Err(refuse(
            &k.path("processes"),
            format!(
                "{} is below {needed}: one anchor per container, the shim and two for an exec \
                 while it starts (ADR-050)",
                limits.processes
            ),
        ));
    }
    Ok(limits)
}

fn service(at: &str, value: &Value, containers: &[Container]) -> Res<Service> {
    let k = Keys::new(
        as_table(at, value)?,
        at,
        &[
            "name",
            "container",
            "postgresql",
            "start",
            "health",
            "health_ms",
            "environment",
        ],
    )?;
    let name = plain_name(&k.path("name"), k.string("name")?)?;
    let container = known_container(&k.path("container"), k.required("container")?, containers)?;
    let run = match k.optional("postgresql") {
        Some(v) => {
            if let Some(key) = ["start", "health", "environment"]
                .into_iter()
                .find(|key| k.optional(key).is_some())
            {
                return Err(refuse(
                    at,
                    format!(
                        "a declared server takes no {key}: the runner starts and checks it \
                         (ADR-097, D1)"
                    ),
                ));
            }
            ServiceRun::Postgresql(postgres_server(&k.path("postgresql"), v)?)
        }
        None => ServiceRun::Command {
            start: argv(&k.path("start"), k.required("start")?, Place::None)?,
            health: argv(&k.path("health"), k.required("health")?, Place::None)?,
            environment: match k.optional("environment") {
                Some(v) => environment(&k.path("environment"), v, Place::None)?,
                None => Environment::default(),
            },
        },
    };
    Ok(Service {
        name,
        container,
        run,
        health_ms: k.integer("health_ms", 1, MAX_WALL_MS)?,
    })
}

/// The longest `bin` (ADR-097, D1): `PATH_MAX` (4,096) less the NUL and
/// `/pg_isready` (11 bytes), the longest program path the runner builds
/// from it.
pub const MAX_SERVER_BIN_BYTES: usize = 4_096 - 1 - 11;

/// The most digits of `max_wal_size`: the width of 2,147,483,647, the
/// largest value of the server's `int` setting, so the grammar refuses
/// nothing the server takes and the server checks the range.
pub const MAX_WAL_SIZE_DIGITS: usize = 10;

/// `postgresql = { bin, max_wal_size, auth }` (ADR-097, D1).
fn postgres_server(at: &str, value: &Value) -> Res<PostgresServer> {
    let k = Keys::new(as_table(at, value)?, at, &["bin", "max_wal_size", "auth"])?;
    let bin = k.string("bin")?;
    if !server_bin(bin) {
        return Err(refuse(
            &k.path("bin"),
            format!(
                "an absolute, canonical directory strictly beneath /usr/ or /opt/, the image's \
                 read-only layers, of components [A-Za-z0-9._+-] none . or .., at most \
                 {MAX_SERVER_BIN_BYTES} bytes (ADR-097, D1)"
            ),
        ));
    }
    let max_wal_size = match k.optional("max_wal_size") {
        None => None,
        Some(v) => {
            let size = as_string(&k.path("max_wal_size"), v)?;
            if !wal_size(size) {
                return Err(refuse(
                    &k.path("max_wal_size"),
                    format!(
                        "[1-9][0-9]{{0,{}}} then MB or GB (ADR-097, D1)",
                        MAX_WAL_SIZE_DIGITS - 1
                    ),
                ));
            }
            Some(String::from(size))
        }
    };
    let auth = match k.optional("auth") {
        None => ServerAuth::Trust,
        Some(v) => match as_string(&k.path("auth"), v)? {
            "trust" => ServerAuth::Trust,
            "scram-sha-256" => ServerAuth::ScramSha256,
            _ => {
                return Err(refuse(
                    &k.path("auth"),
                    "trust or scram-sha-256 (ADR-097, D1)",
                ));
            }
        },
    };
    Ok(PostgresServer {
        bin: String::from(bin),
        max_wal_size,
        auth,
    })
}

/// `bin`'s grammar: `/usr/` or `/opt/` and at least one more component,
/// each of `[A-Za-z0-9._+-]`, none empty, `.` or `..`.
fn server_bin(bin: &str) -> bool {
    let Some(rest) = bin.strip_prefix('/') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    bin.len() <= MAX_SERVER_BIN_BYTES
        && parts.len() >= 2
        && matches!(parts[0], "usr" | "opt")
        && parts.iter().all(|p| {
            !p.is_empty()
                && *p != "."
                && *p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        })
}

/// `max_wal_size`'s grammar: `[1-9][0-9]{0,9}(MB|GB)`.
fn wal_size(size: &str) -> bool {
    let Some(digits) = size.strip_suffix("MB").or_else(|| size.strip_suffix("GB")) else {
        return false;
    };
    (1..=MAX_WAL_SIZE_DIGITS).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !digits.starts_with('0')
}

/// The longest role name the server keeps: `NAMEDATALEN` (64) less its
/// NUL. A longer one is cut by the server, and the lock, which reads the
/// name as `CURRENT_USER`, would then name another role.
pub const MAX_ROLE_BYTES: usize = 63;

/// The `[data] environment` keys a locked pod allows (ADR-097, D3): what
/// `boneli-data-postgres` documents for libpq.
pub const LOCKED_DATA_ENVIRONMENT: [&str; 4] = ["PGHOST", "PGPORT", "PGUSER", "PGPASSWORD"];

/// The largest `[limits.run] tmp_bytes` next to a declared server: 9
/// GiB, inclusive (ADR-103). The server keeps its data under `/tmp`
/// (ADR-097, D1), and the least `/tmp` that holds enough multixact
/// member files to start an anti-wraparound worker with autovacuum off
/// is 10,752,909,312 bytes on PostgreSQL 15 to 18 (19 has no such
/// trigger), so below the bound that worker never starts.
pub const MAX_SERVER_TMP_BYTES: u64 = 9_663_676_416;

/// The literal value of `key` in `[data] environment`, if it has one.
fn data_literal(data: &Data, key: &str) -> Option<Option<String>> {
    data.environment
        .0
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.literal())
}

/// The rules of a declared server across sections, for every origin
/// (ADR-097, D1): at most one, in `[data] container`; `[data]
/// environment` names the data role in `PGUSER` as a literal the server
/// keeps whole and the lock does not reserve, and with `scram-sha-256` a
/// literal, non-empty `PGPASSWORD` of visible ASCII, which `initdb` reads
/// as one line; and the run pods' `/tmp`, where it keeps its data, at
/// most [`MAX_SERVER_TMP_BYTES`] (ADR-103).
fn declared_servers(services: &[Service], data: Option<&Data>, run: &PodLimits) -> Res<()> {
    let mut seen = false;
    for (n, service) in services.iter().enumerate() {
        let ServiceRun::Postgresql(server) = &service.run else {
            continue;
        };
        let at = format!("service[{n}].postgresql");
        if seen {
            return Err(refuse(
                &at,
                "a second declared server; the lock closes one (ADR-097, D1)",
            ));
        }
        seen = true;
        let Some(data) = data else {
            return Err(refuse(
                &at,
                "a declared server is the database of [data], which is missing (ADR-097, D1)",
            ));
        };
        if service.container != data.container {
            return Err(refuse(
                &at,
                format!(
                    "a declared server runs in [data] container {:?} (ADR-097, D1)",
                    data.container.as_str()
                ),
            ));
        }
        let role_ok = |r: &str| {
            (1..=MAX_ROLE_BYTES).contains(&r.len())
                && r.bytes().enumerate().all(|(k, b)| {
                    b.is_ascii_lowercase() || b == b'_' || (k > 0 && b.is_ascii_digit())
                })
                && r != crate::server_lock::LOCK_ROLE
                && r != crate::server_lock::RETIRED_SUPERUSER
        };
        match data_literal(data, "PGUSER") {
            Some(Some(role)) if role_ok(&role) => {}
            _ => {
                return Err(refuse(
                    "data.environment.PGUSER",
                    format!(
                        "a declared server needs the data role here as a literal \
                         [a-z_][a-z0-9_]{{0,{}}}, not {} or {} (ADR-097, D1)",
                        MAX_ROLE_BYTES - 1,
                        crate::server_lock::LOCK_ROLE,
                        crate::server_lock::RETIRED_SUPERUSER
                    ),
                ));
            }
        }
        if server.auth == ServerAuth::ScramSha256 {
            match data_literal(data, "PGPASSWORD") {
                Some(Some(p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_graphic()) => {}
                _ => {
                    return Err(refuse(
                        "data.environment.PGPASSWORD",
                        "scram-sha-256 needs the data role's password here as a literal, \
                         non-empty, of visible ASCII (ADR-097, D1)",
                    ));
                }
            }
        }
        if run.tmp_bytes > MAX_SERVER_TMP_BYTES {
            return Err(refuse(
                "limits.run.tmp_bytes",
                format!(
                    "{} is above {MAX_SERVER_TMP_BYTES}: a declared server keeps its data under \
                     /tmp, and that much room holds enough multixact members to start a \
                     vacuum worker with autovacuum off (ADR-103)",
                    run.tmp_bytes
                ),
            ));
        }
    }
    Ok(())
}

fn prepare(
    value: &Value,
    containers: &[Container],
    origin: ImageOrigin,
    policy: &LoadPolicy,
    limits: &PodLimits,
) -> Res<Prepare> {
    let k = Keys::new(
        as_table("prepare", value)?,
        "prepare",
        &["egress", "egress_port", "artifact", "step", "seal"],
    )?;
    // The key alone refuses an agent's configuration, before any entry is
    // read: an artifact is a pinned binary the install trusts and runs,
    // and the loader cannot judge an agent's choice of one (ADR-070, D2).
    let artifact_value = k.optional("artifact");
    if artifact_value.is_some() && origin == ImageOrigin::Agent {
        return Err(refuse(
            &k.path("artifact"),
            "a configuration an agent wrote declares no artifact; only the operator does \
             (ADR-070, D2)",
        ));
    }
    let entries = k.array("egress")?;
    count(&k.path("egress"), entries.len(), 0, MAX_EGRESS)?;
    let mut egress: Vec<String> = Vec::new();
    for (n, entry) in entries.iter().enumerate() {
        let at = format!("prepare.egress[{n}]");
        let canonical = egress_entry(&at, as_string(&at, entry)?)?;
        if egress.contains(&canonical) {
            return Err(refuse(&at, format!("{canonical} is listed twice")));
        }
        if origin == ImageOrigin::Agent && !policy.agent_egress.contains(&canonical) {
            return Err(refuse(
                &at,
                format!(
                    "{canonical} is not on the operator's list for configurations an agent wrote"
                ),
            ));
        }
        egress.push(canonical);
    }
    let port = k.integer("egress_port", 1, u64::from(u16::MAX))?;
    let egress_port =
        u16::try_from(port).map_err(|_| refuse(&k.path("egress_port"), "too large"))?;
    let artifacts = match artifact_value {
        Some(v) => artifacts(&k.path("artifact"), v, limits.tmp_bytes)?,
        None => Vec::new(),
    };
    // An append holds one task more than the loader's minimum for the
    // Prepare pod's one container (ADR-070, D5).
    if !artifacts.is_empty() && limits.processes < placement::PEAK_TASKS {
        return Err(refuse(
            "limits.prepare.processes",
            format!(
                "{} is below {}: placing an artifact holds the anchor, the exec's first stage \
                 until it is reaped, and sh, printf's subshell and base64 at once (ADR-070, D5)",
                limits.processes,
                placement::PEAK_TASKS
            ),
        ));
    }
    let steps = steps(
        &k.path("step"),
        k.required("step")?,
        Place::None,
        containers,
        1,
    )?;
    let first = &containers[0].name;
    if let Some((n, _)) = steps
        .iter()
        .enumerate()
        .find(|(_, s)| s.container != *first)
    {
        return Err(refuse(
            &format!("prepare.step[{n}].container"),
            format!(
                "a Prepare pod has the first container only, {:?}",
                first.as_str()
            ),
        ));
    }
    let seal = seal(k.table("seal")?)?;
    Ok(Prepare {
        egress,
        egress_port,
        artifacts,
        steps,
        seal,
    })
}

const ARTIFACT_KEYS: &[&str] = &["name", "destination", "amd64", "arm64", "redirect_hosts"];

/// `prepare.artifact`: 1 to [`MAX_ARTIFACTS`] entries, unique names,
/// destinations neither equal nor one beneath another, and per
/// architecture a sum of pinned lengths within [`MAX_ARTIFACT_BYTES`] and,
/// each length rounded up to whole 64 KiB pages, within the Prepare pod's
/// `tmp_bytes`, where the destinations lie
/// (ADR-070, D1 and D5). These bounds are what keeps the fetch, which
/// takes any pin, and the read-back within their memory.
fn artifacts(at: &str, value: &Value, tmp_bytes: u64) -> Res<Vec<Artifact>> {
    let items = as_array(at, value)?;
    count(at, items.len(), 1, MAX_ARTIFACTS)?;
    let artifacts = items
        .iter()
        .enumerate()
        .map(|(n, item)| artifact(&format!("{at}[{n}]"), item))
        .collect::<Res<Vec<Artifact>>>()?;
    if let Some(name) = duplicate(artifacts.iter().map(|a| a.name.as_str())) {
        return Err(refuse(at, format!("two artifacts are named {name:?}")));
    }
    let places = artifacts
        .iter()
        .map(|a| {
            let rest = a
                .destination
                .strip_prefix(ARTIFACT_PREFIX)
                .unwrap_or_default();
            RelativePath::parse(rest).map_err(|_| refuse(at, "a destination is not canonical"))
        })
        .collect::<Res<Vec<RelativePath>>>()?;
    if let Some((a, b)) = overlapping_paths(&places) {
        return Err(refuse(
            at,
            format!(
                "the destinations {ARTIFACT_PREFIX}{} and {ARTIFACT_PREFIX}{} are equal or one \
                 lies beneath the other",
                a.as_str(),
                b.as_str()
            ),
        ));
    }
    for arch in Arch::ALL {
        let sum = artifacts
            .iter()
            .filter_map(|a| a.source_on(arch))
            .fold(0u64, |sum, s| sum.saturating_add(s.bytes));
        if sum > MAX_ARTIFACT_BYTES {
            return Err(refuse(
                at,
                format!(
                    "the {} artifacts hold {sum} bytes together, at most {MAX_ARTIFACT_BYTES}",
                    arch.key()
                ),
            ));
        }
        let charged = artifacts
            .iter()
            .filter_map(|a| a.source_on(arch))
            .fold(0u64, |sum, s| {
                let pages = s.bytes.div_ceil(TMPFS_PAGE_BYTES);
                sum.saturating_add(pages.saturating_mul(TMPFS_PAGE_BYTES))
            });
        if charged > tmp_bytes {
            return Err(refuse(
                at,
                format!(
                    "the {} artifacts take {charged} bytes in whole pages of {TMPFS_PAGE_BYTES} \
                     bytes, more than the Prepare pod's /tmp of limits.prepare.tmp_bytes \
                     {tmp_bytes}",
                    arch.key()
                ),
            ));
        }
    }
    Ok(artifacts)
}

fn artifact(at: &str, value: &Value) -> Res<Artifact> {
    let k = Keys::new(as_table(at, value)?, at, ARTIFACT_KEYS)?;
    let name = plain_name(&k.path("name"), k.string("name")?)?;
    let destination = destination(&k.path("destination"), k.string("destination")?)?;
    let mut sources: [Option<Source>; 2] = [None, None];
    for (slot, arch) in sources.iter_mut().zip(Arch::ALL) {
        if let Some(v) = k.optional(arch.key()) {
            *slot = Some(source(&k.path(arch.key()), v)?);
        }
    }
    if sources.iter().all(Option::is_none) {
        return Err(refuse(
            at,
            "no source: an artifact has amd64, arm64 or both",
        ));
    }
    let redirect_hosts = match k.optional("redirect_hosts") {
        Some(v) => redirect_hosts(&k.path("redirect_hosts"), v)?,
        None => Vec::new(),
    };
    Ok(Artifact {
        name,
        destination,
        sources,
        redirect_hosts,
    })
}

/// `/tmp/` and a canonical relative path, in visible ASCII (0x21 to 0x7E),
/// at most [`MAX_ARG_BYTES`]: it reaches the placement's shell only as a
/// positional argument, and it is shown in details as it is.
fn destination(at: &str, text: &str) -> Res<String> {
    let visible = text.bytes().all(|b| (0x21..=0x7e).contains(&b));
    let ok = text.len() <= MAX_ARG_BYTES
        && visible
        && text
            .strip_prefix(ARTIFACT_PREFIX)
            .is_some_and(|rest| RelativePath::parse(rest).is_ok());
    if ok {
        Ok(String::from(text))
    } else {
        Err(refuse(
            at,
            format!(
                "{:?} is not /tmp/ and a canonical relative path of visible ASCII, at most \
                 {MAX_ARG_BYTES} bytes",
                escape_for_detail(text)
            ),
        ))
    }
}

fn source(at: &str, value: &Value) -> Res<Source> {
    let k = Keys::new(as_table(at, value)?, at, &["url", "sha256", "bytes"])?;
    let url = ArtifactUrl::parse(k.string("url")?).map_err(|e| refuse(&k.path("url"), e))?;
    let text = k.string("sha256")?;
    if !lower_hex(text, 64) {
        return Err(refuse(
            &k.path("sha256"),
            "64 lowercase hexadecimal digits, without a prefix",
        ));
    }
    let mut sha256 = [0u8; 32];
    for (byte, pair) in sha256.iter_mut().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).unwrap_or_default();
        *byte = u8::from_str_radix(pair, 16).map_err(|_| refuse(&k.path("sha256"), "not hex"))?;
    }
    Ok(Source {
        url,
        sha256,
        bytes: k.integer("bytes", 1, MAX_ARTIFACT_BYTES)?,
    })
}

/// 1 to [`MAX_REDIRECT_HOSTS`] host names in ADR-003's grammar, without a
/// port and not an IP address, canonical and unique. GitHub's hosts are
/// allowed: the runner follows the redirect, not the sandbox (ADR-070,
/// D3).
fn redirect_hosts(at: &str, value: &Value) -> Res<Vec<String>> {
    let items = as_array(at, value)?;
    count(at, items.len(), 1, MAX_REDIRECT_HOSTS)?;
    let mut hosts: Vec<String> = Vec::new();
    for (n, item) in items.iter().enumerate() {
        let at = format!("{at}[{n}]");
        let text = as_string(&at, item)?;
        if text.contains(':') {
            return Err(refuse(
                &at,
                format!(
                    "{:?} is not a host name without a port",
                    escape_for_detail(text)
                ),
            ));
        }
        let host = artifact::host_name(text)
            .map_err(|why| refuse(&at, format!("{:?} {why}", escape_for_detail(text))))?;
        if hosts.contains(&host) {
            return Err(refuse(&at, format!("{host} is listed twice")));
        }
        hosts.push(host);
    }
    Ok(hosts)
}

fn seal(table: &Table) -> Res<Seal> {
    let k = Keys::new(table, "prepare.seal", &["paths", "discover"])?;
    let items = k.array("paths")?;
    count(&k.path("paths"), items.len(), 0, MAX_SEAL_PATHS)?;
    let mut paths = Vec::new();
    for (n, item) in items.iter().enumerate() {
        let at = format!("prepare.seal.paths[{n}]");
        let text = as_string(&at, item)?;
        let path = RelativePath::parse(text).map_err(|_| {
            refuse(
                &at,
                format!(
                    "{:?} is not a canonical relative path (no leading / or ./, no trailing /, \
                     no . or .. component)",
                    escape_for_detail(text)
                ),
            )
        })?;
        paths.push(path);
    }
    if let Some((a, b)) = overlapping_paths(&paths) {
        return Err(refuse(
            "prepare.seal.paths",
            format!(
                "{:?} and {:?} are equal or one lies beneath the other",
                a.as_str(),
                b.as_str()
            ),
        ));
    }
    let discover = match k.optional("discover") {
        None => None,
        Some(v) => {
            let at = k.path("discover");
            let name = as_string(&at, v)?;
            if RelativePath::parse(name).is_err() || name.contains('/') {
                return Err(refuse(
                    &at,
                    format!("{:?} is not one directory name", escape_for_detail(name)),
                ));
            }
            Some(String::from(name))
        }
    };
    if paths.is_empty() && discover.is_none() {
        return Err(refuse(
            "prepare.seal",
            "nothing to seal: no paths and no discover",
        ));
    }
    Ok(Seal { paths, discover })
}

fn data(value: &Value, containers: &[Container]) -> Res<Data> {
    let k = Keys::new(
        as_table("data", value)?,
        "data",
        &[
            "container",
            "environment",
            "maintenance_database",
            "seed_database",
            "url",
            "max_live_copies",
            "step",
        ],
    )?;
    let container = known_container(&k.path("container"), k.required("container")?, containers)?;
    let maintenance = database_name(
        &k.path("maintenance_database"),
        k.string("maintenance_database")?,
    )?;
    let seed = database_name(&k.path("seed_database"), k.string("seed_database")?)?;
    if seed == maintenance {
        return Err(refuse(
            &k.path("seed_database"),
            "the seed database is not the maintenance database",
        ));
    }
    let url = template(&k.path("url"), k.string("url")?, Place::DataUrl)?;
    if url.slots().next().is_none() {
        return Err(refuse(&k.path("url"), "must contain {database}"));
    }
    Ok(Data {
        container,
        environment: environment(
            &k.path("environment"),
            k.required("environment")?,
            Place::Data,
        )?,
        maintenance_database: maintenance,
        seed_database: seed,
        url,
        max_live_copies: k.integer("max_live_copies", MIN_LIVE_COPIES, MAX_LIVE_COPIES)?,
        steps: steps(
            &k.path("step"),
            k.required("step")?,
            Place::Data,
            containers,
            1,
        )?,
    })
}

fn suite(at: &str, value: &Value) -> Res<Suite> {
    let k = Keys::new(
        as_table(at, value)?,
        at,
        &[
            "name",
            "suffixes",
            "baseline",
            "single",
            "environment",
            "wall_ms",
            "output_bytes",
            "min_passed",
            "exclude_amd64",
            "exclude_arm64",
            "excluded_files_amd64",
            "excluded_files_arm64",
            "baseline_files",
        ],
    )?;
    let name = plain_name(&k.path("name"), k.string("name")?)?;
    let items = k.array("suffixes")?;
    count(&k.path("suffixes"), items.len(), 1, MAX_SUFFIXES)?;
    let mut suffixes: Vec<String> = Vec::new();
    for (n, item) in items.iter().enumerate() {
        let at = format!("{}[{n}]", k.path("suffixes"));
        let text = as_string(&at, item)?;
        let ok = (1..=MAX_SUFFIX_BYTES).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_graphic() && b != b'/');
        if !ok {
            return Err(refuse(
                &at,
                "a suffix is 1 to 64 visible ASCII bytes without /",
            ));
        }
        if suffixes.iter().any(|s| s == text) {
            return Err(refuse(&at, format!("{text:?} is listed twice")));
        }
        suffixes.push(String::from(text));
    }
    let baseline = argv(
        &k.path("baseline"),
        k.required("baseline")?,
        Place::Baseline,
    )?;
    let single = argv(&k.path("single"), k.required("single")?, Place::Single)?;
    // Exclusion arguments are literal and appended to the baseline, so
    // together they stay within one command's bound of arguments.
    let room = MAX_ARGS.saturating_sub(1 + baseline.args.len());
    let mut exclude: [Vec<Template>; 2] = [Vec::new(), Vec::new()];
    for (slot, arch) in exclude.iter_mut().zip(Arch::ALL) {
        let key = arch.exclude_key();
        let Some(value) = k.optional(key) else {
            continue;
        };
        let at = k.path(key);
        let items = as_array(&at, value)?;
        if !(1..=room).contains(&items.len()) {
            return Err(refuse(
                &at,
                format!(
                    "{} arguments, the format allows 1 to {room}: with the baseline's {} \
                     elements at most {MAX_ARGS}",
                    items.len(),
                    baseline.args.len() + 1
                ),
            ));
        }
        for (n, item) in items.iter().enumerate() {
            let at = format!("{at}[{n}]");
            slot.push(template(&at, as_string(&at, item)?, Place::None)?);
        }
    }
    let excluded_files = excluded_files(&k, &exclude)?;
    let baseline_files = baseline_files(&k, &exclude)?;
    for slot in [Placeholder::TestFile, Placeholder::TestNamePattern] {
        let n = single
            .args
            .iter()
            .flat_map(Template::slots)
            .filter(|s| *s == slot)
            .count();
        if n != 1 {
            return Err(refuse(
                &k.path("single"),
                format!("must contain {slot} exactly once, as a whole argument; it has {n}"),
            ));
        }
    }
    let environment = environment(
        &k.path("environment"),
        k.required("environment")?,
        Place::Baseline,
    )?;
    // Every suite reads the one report at `tests.junit`, so a command that
    // is not told where to write it would be judged on whatever an earlier
    // suite or run left there.
    let in_environment = environment
        .0
        .iter()
        .any(|(_, value)| value.slots().any(|s| s == Placeholder::Junit));
    for (key, command) in [("baseline", &baseline), ("single", &single)] {
        let in_args = command
            .args
            .iter()
            .any(|a| a.slots().any(|s| s == Placeholder::Junit));
        if !in_args && !in_environment {
            return Err(refuse(
                &k.path(key),
                "must carry {junit} in an argument or in the suite's environment: the suite is \
                 judged on the report at tests.junit, which it must be told to write",
            ));
        }
    }
    Ok(Suite {
        name,
        suffixes,
        baseline,
        exclude,
        excluded_files,
        baseline_files,
        single,
        environment,
        limits: limits(&k)?,
        min_passed: k.integer("min_passed", 1, MAX_MIN_PASSED)?,
    })
}

/// `excluded_files_amd64` and `excluded_files_arm64` of one suite (#17,
/// ADR-065 D7): each required exactly where the same architecture's
/// `exclude_*` is set, then 1 to [`MAX_EXCLUDED_FILES`] entries, each a
/// canonical relative path by the `RelativePath` rule that does not start
/// with `-` and is listed once. That a file routes to this suite, is not
/// listed by another suite and keeps the architecture within
/// [`MAX_EXCLUDED_FILES`] is checked in [`tests`], once every suite is
/// read.
fn excluded_files(k: &Keys<'_>, exclude: &[Vec<Template>; 2]) -> Res<[Vec<RelativePath>; 2]> {
    let mut out: [Vec<RelativePath>; 2] = [Vec::new(), Vec::new()];
    for (slot, arch) in out.iter_mut().zip(Arch::ALL) {
        let key = arch.excluded_files_key();
        let at = k.path(key);
        let excludes = !exclude[arch.index()].is_empty();
        let Some(value) = k.optional(key) else {
            if excludes {
                return Err(refuse(
                    &at,
                    format!(
                        "missing: {} is set, so the test files it keeps out of the baseline \
                         must be listed",
                        arch.exclude_key()
                    ),
                ));
            }
            continue;
        };
        if !excludes {
            return Err(refuse(
                &at,
                format!(
                    "set while {} is not: only files an exclusion keeps out are listed",
                    arch.exclude_key()
                ),
            ));
        }
        let items = as_array(&at, value)?;
        count(&at, items.len(), 1, MAX_EXCLUDED_FILES)?;
        for (n, item) in items.iter().enumerate() {
            let at = format!("{at}[{n}]");
            let text = as_string(&at, item)?;
            let path = file_argument(&at, text)?;
            if slot.iter().any(|p| p.as_str() == text) {
                return Err(refuse(
                    &at,
                    format!("{:?} is listed twice", escape_for_detail(text)),
                ));
            }
            slot.push(path);
        }
    }
    Ok(out)
}

/// `baseline_files` of one suite (ADR-125, D1): 1 to
/// [`MAX_BASELINE_FILES`] entries of together at most
/// [`MAX_BASELINE_FILES_BYTES`], strictly ascending by bytes, each a
/// canonical relative path by the `RelativePath` rule that does not start
/// with `-`, since each is a whole argument of the baseline. Not beside an
/// exclusion of the same suite on any architecture: what a part leaves out
/// is what it does not name, so one key says what a baseline compares. That
/// a file routes to this suite is checked in [`tests`], once every suite is
/// read.
fn baseline_files(k: &Keys<'_>, exclude: &[Vec<Template>; 2]) -> Res<Vec<RelativePath>> {
    let Some(value) = k.optional("baseline_files") else {
        return Ok(Vec::new());
    };
    let at = k.path("baseline_files");
    if let Some(arch) = Arch::ALL
        .into_iter()
        .find(|a| !exclude[a.index()].is_empty())
    {
        return Err(refuse(
            &at,
            format!(
                "set beside {}: a suite with a declared part excludes nothing, since a file \
                 the part does not name is not run",
                arch.exclude_key()
            ),
        ));
    }
    let items = as_array(&at, value)?;
    count(&at, items.len(), 1, MAX_BASELINE_FILES)?;
    let mut out: Vec<RelativePath> = Vec::with_capacity(items.len());
    let mut bytes = 0;
    for (n, item) in items.iter().enumerate() {
        let at = format!("{at}[{n}]");
        let text = as_string(&at, item)?;
        let path = file_argument(&at, text)?;
        if let Some(before) = out.last().map(RelativePath::as_str)
            && before >= text
        {
            let why = if before == text {
                "is listed twice"
            } else {
                "is not sorted by bytes: it comes before the entry above it"
            };
            return Err(refuse(&at, format!("{:?} {why}", escape_for_detail(text))));
        }
        bytes += text.len();
        out.push(path);
    }
    if bytes > MAX_BASELINE_FILES_BYTES {
        return Err(refuse(
            &at,
            format!(
                "the paths hold {bytes} bytes together, the format allows \
                 {MAX_BASELINE_FILES_BYTES}"
            ),
        ));
    }
    Ok(out)
}

/// A test file that becomes a whole argument of a suite's command: a
/// canonical relative path by the `RelativePath` rule that does not start
/// with `-`, which a runner would read as an option.
fn file_argument(at: &str, text: &str) -> Res<RelativePath> {
    let path = RelativePath::parse(text).map_err(|why| {
        refuse(
            at,
            format!(
                "{:?} is not a canonical relative path ({why:?}): no leading /, no \
                 empty, . or .. component, no backslash, NUL or blank path",
                escape_for_detail(text)
            ),
        )
    })?;
    if text.starts_with('-') {
        return Err(refuse(
            at,
            format!(
                "{:?} starts with -, which a test runner reads as an option",
                escape_for_detail(text)
            ),
        ));
    }
    Ok(path)
}

/// That `file`, listed at `at` by the suite `name`, routes to it: the first
/// suite in file order with a suffix the file ends with is that suite.
fn routes_to(suites: &[Suite], name: &str, file: &RelativePath, at: &str) -> Res<()> {
    let shown = escape_for_detail(file.as_str());
    let route = suites.iter().find(|s| {
        s.suffixes
            .iter()
            .any(|x| file.as_str().ends_with(x.as_str()))
    });
    match route {
        Some(s) if s.name == name => Ok(()),
        Some(s) => Err(refuse(
            at,
            format!(
                "{shown:?} routes to the suite {:?}, not to {name:?}: a file run \
                 alone goes to the first suite with a suffix it ends with",
                s.name
            ),
        )),
        None => Err(refuse(
            at,
            format!("{shown:?} routes to no suite: no suite has a suffix it ends with"),
        )),
    }
}

/// Every file of a declared part routes to the suite that lists it
/// (ADR-125, D1), so a file run alone meets the command the part ran it
/// with, and no two suites list one file.
fn baseline_files_across(suites: &[Suite]) -> Res<()> {
    for (j, suite) in suites.iter().enumerate() {
        for (n, file) in suite.baseline_files.iter().enumerate() {
            let at = format!("tests.suite[{j}].baseline_files[{n}]");
            routes_to(suites, &suite.name, file, &at)?;
        }
    }
    Ok(())
}

/// The rules on excluded files that span suites (#17, ADR-065 D7): on
/// each architecture, every file routes to the suite that lists it (the
/// first suite in file order with a suffix the file ends with), no file
/// is listed by two suites, and all suites together list at most
/// [`MAX_EXCLUDED_FILES`].
fn excluded_files_across(suites: &[Suite]) -> Res<()> {
    for arch in Arch::ALL {
        let key = arch.excluded_files_key();
        let mut seen: Vec<(&str, &str)> = Vec::new();
        for (j, suite) in suites.iter().enumerate() {
            let files = &suite.excluded_files[arch.index()];
            for (n, file) in files.iter().enumerate() {
                let at = format!("tests.suite[{j}].{key}[{n}]");
                let shown = escape_for_detail(file.as_str());
                // Before the route: a file routes to one suite only, so of
                // two suites that list it one fails the route anyway, and
                // this names both.
                if let Some((_, other)) = seen.iter().find(|(f, _)| *f == file.as_str()) {
                    return Err(refuse(
                        &at,
                        format!("{shown:?} is listed by the suite {other:?} too"),
                    ));
                }
                routes_to(suites, &suite.name, file, &at)?;
                seen.push((file.as_str(), suite.name.as_str()));
            }
            if seen.len() > MAX_EXCLUDED_FILES {
                return Err(refuse(
                    &format!("tests.suite[{j}].{key}"),
                    format!(
                        "the suites list {} files for {} up to here, at most \
                         {MAX_EXCLUDED_FILES} over all suites",
                        seen.len(),
                        arch.key()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// With `[data]`, `max_live_copies` covers the fix gate's last pod on
/// every architecture: [`MIN_LIVE_COPIES`] plus one per excluded file
/// (#17, ADR-065 D8).
fn live_copies_cover_excluded_files(data: Option<&Data>, tests: &Tests) -> Res<()> {
    let Some(data) = data else {
        return Ok(());
    };
    for arch in Arch::ALL {
        let files: usize = tests
            .suites
            .iter()
            .map(|s| s.excluded_files[arch.index()].len())
            .sum();
        let needed = u64::try_from(files).map_or(u64::MAX, |n| n.saturating_add(MIN_LIVE_COPIES));
        if data.max_live_copies < needed {
            return Err(refuse(
                "data.max_live_copies",
                format!(
                    "{} is below {needed}: the fix gate's last pod holds {MIN_LIVE_COPIES} \
                     copies plus one per excluded file, and {} excludes {files}",
                    data.max_live_copies,
                    arch.key()
                ),
            ));
        }
    }
    Ok(())
}

fn tests(value: &Value) -> Res<Tests> {
    let k = Keys::new(
        as_table("tests", value)?,
        "tests",
        &[
            "junit",
            "report_bytes",
            "failure_exit",
            "runner_paths",
            "suite",
        ],
    )?;
    let junit = k.string("junit")?;
    if !junit
        .strip_prefix("/tmp/")
        .is_some_and(|rest| RelativePath::parse(rest).is_ok())
    {
        return Err(refuse(
            &k.path("junit"),
            format!(
                "{:?} is not an absolute canonical path under /tmp",
                escape_for_detail(junit)
            ),
        ));
    }
    let report_bytes = k.integer("report_bytes", 1, MAX_OUTPUT_BYTES)?;
    let failure_exit = k.integer("failure_exit", 1, 255)?;
    let failure_exit =
        i32::try_from(failure_exit).map_err(|_| refuse(&k.path("failure_exit"), "too large"))?;
    let listed_runner_paths = runner_paths(&k)?;
    let items = k.array("suite")?;
    count(&k.path("suite"), items.len(), 1, MAX_SUITES)?;
    let suites = items
        .iter()
        .enumerate()
        .map(|(n, item)| suite(&format!("tests.suite[{n}]"), item))
        .collect::<Res<Vec<Suite>>>()?;
    if let Some(name) = duplicate(suites.iter().map(|s| s.name.as_str())) {
        return Err(refuse(
            "tests.suite",
            format!("two suites are named {name:?}"),
        ));
    }
    // A single test goes to the first suite with a suffix its file ends
    // with, so a later suffix that ends with an earlier suite's suffix
    // could never take a file: its tests would run under the earlier
    // suite's command and variables.
    for (j, later) in suites.iter().enumerate() {
        for (n, suffix) in later.suffixes.iter().enumerate() {
            let earlier = suites[..j].iter().find_map(|e| {
                e.suffixes
                    .iter()
                    .find(|x| suffix.ends_with(x.as_str()))
                    .map(|x| (e, x))
            });
            if let Some((e, x)) = earlier {
                return Err(refuse(
                    &format!("tests.suite[{j}].suffixes[{n}]"),
                    format!(
                        "{suffix:?} of suite {:?} ends with {x:?} of the earlier suite {:?}, \
                         which would take every file of it",
                        later.name, e.name
                    ),
                ));
            }
        }
    }
    excluded_files_across(&suites)?;
    baseline_files_across(&suites)?;
    Ok(Tests {
        junit: String::from(junit),
        report_bytes,
        failure_exit,
        listed_runner_paths,
        suites,
    })
}

/// `tests.runner_paths`: required, possibly empty, every entry a
/// canonical relative path by the `RelativePath` rule and listed once. No
/// count bound of its own: the configuration's size bounds it (ADR-065,
/// D2).
fn runner_paths(k: &Keys<'_>) -> Res<Vec<RelativePath>> {
    path_list(k, "runner_paths")
}

/// A list of workspace paths under `key`: required, possibly empty, every
/// entry a canonical relative path by the `RelativePath` rule and listed
/// once (`tests.runner_paths`, ADR-065 D2; a check's `config_paths`,
/// ADR-075 D1).
fn path_list(k: &Keys<'_>, key_name: &str) -> Res<Vec<RelativePath>> {
    let key = k.path(key_name);
    let mut paths: Vec<RelativePath> = Vec::new();
    // A set, not a scan of the list: an agent's configuration may hold
    // 65,536 entries (D2), and a scan would compare each with every one.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (n, item) in k.array(key_name)?.iter().enumerate() {
        let at = format!("{key}[{n}]");
        let text = as_string(&at, item)?;
        let path = RelativePath::parse(text).map_err(|why| {
            refuse(
                &at,
                format!(
                    "{:?} is not a canonical relative path ({why:?}): no leading /, no empty, . \
                     or .. component, no backslash, NUL or blank path",
                    escape_for_detail(text)
                ),
            )
        })?;
        if !seen.insert(String::from(text)) {
            return Err(refuse(
                &at,
                format!("{:?} is listed twice", escape_for_detail(text)),
            ));
        }
        paths.push(path);
    }
    Ok(paths)
}

fn repository(value: &Value) -> Res<Repository> {
    let k = Keys::new(
        as_table("repository", value)?,
        "repository",
        &["url", "commit"],
    )?;
    let url = k.string("url")?;
    if !repository_url(url) {
        return Err(refuse(
            &k.path("url"),
            "an https:// URL of visible ASCII, at most 2,048 bytes",
        ));
    }
    let commit = k.string("commit")?;
    if !lower_hex(commit, 40) {
        return Err(refuse(&k.path("commit"), "40 lowercase hexadecimal digits"));
    }
    Ok(Repository {
        url: String::from(url),
        commit: String::from(commit),
    })
}

/// Whether `url` is a `[repository]` URL: `https://`, visible ASCII, at
/// most [`MAX_URL_BYTES`].
fn repository_url(url: &str) -> bool {
    url.len() <= MAX_URL_BYTES
        && url
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty())
        && url.bytes().all(|b| b.is_ascii_graphic())
}

/// `[repository]` of `config` against the policy's (ADR-112, D4): none,
/// or the same URL and commit. The refusal names neither value.
pub(crate) fn same_repository(config: &Config, policy: &LoadPolicy) -> Res<()> {
    match (&config.repository, &policy.repository) {
        (Some(named), Some(built)) if named != built => Err(refuse(
            "repository",
            "names another repository or commit than the one the build runs on, the request's \
             `repository` and `commit`: name those or leave [repository] out (ADR-112, D4)",
        )),
        _ => Ok(()),
    }
}

/// Every place a placeholder that needs `[data]` stands, as a path.
fn uses_data(tests: &Tests) -> Option<String> {
    let in_argv = |argv: &Argv| {
        argv.args
            .iter()
            .flat_map(Template::slots)
            .any(|s| s == Placeholder::DatabaseUrl)
    };
    tests.suites.iter().enumerate().find_map(|(n, s)| {
        let env = s
            .environment
            .0
            .iter()
            .any(|(_, t)| t.slots().any(|p| p == Placeholder::DatabaseUrl));
        (in_argv(&s.baseline) || in_argv(&s.single) || env).then(|| format!("tests.suite[{n}]"))
    })
}

/// `[agent]` (ADR-098, D4): one key, `environment`, a table bounded as a
/// suite's environment, whose one placeholder is `{database_url}`. Besides
/// the runner's proxy variables, no name the agent's adapter owns
/// ([`AGENT_OWNED_NAMES`], or one beginning with [`AGENT_OWNED_PREFIXES`]),
/// in any ASCII case: the adapter would refuse the pod's environment at
/// every job, so the configuration is refused where it is written.
fn agent_table(value: &Value) -> Res<AgentTable> {
    let k = Keys::new(as_table("agent", value)?, "agent", &["environment"])?;
    let at = k.path("environment");
    let environment = environment(&at, k.required("environment")?, Place::Agent)?;
    for (name, _) in &environment.0 {
        let upper = name.to_ascii_uppercase();
        let owned = AGENT_OWNED_NAMES.contains(&upper.as_str())
            || AGENT_OWNED_PREFIXES.iter().any(|p| upper.starts_with(p));
        if owned {
            return Err(refuse(
                &format!("{at}.{}", escape_for_detail(name)),
                "the agent's adapter sets this variable, or every variable of its prefix, \
                 itself; [agent] environment never does (ADR-098, D4)",
            ));
        }
    }
    Ok(AgentTable { environment })
}

const TOP_KEYS: &[&str] = &[
    "format",
    "name",
    "repository",
    "container",
    "limits",
    "service",
    "prepare",
    "setup",
    "data",
    "tests",
    "agent",
    "checks",
];

/// The keys of one code check, every one required (ADR-075, D1).
const CHECK_KEYS: &[&str] = &[
    "run",
    "failure_exit",
    "after_setup",
    "wall_ms",
    "output_bytes",
    "environment",
    "config_paths",
];

/// `[checks]`: `lint`, `typecheck` or both; a table that declares neither
/// is refused, as an empty `[prepare.seal]` is.
fn checks(value: &Value) -> Res<Checks> {
    let k = Keys::new(as_table("checks", value)?, "checks", &["lint", "typecheck"])?;
    let lint = k
        .optional("lint")
        .map(|v| code_check(&k.path("lint"), v))
        .transpose()?;
    let typecheck = k
        .optional("typecheck")
        .map(|v| code_check(&k.path("typecheck"), v))
        .transpose()?;
    if lint.is_none() && typecheck.is_none() {
        return Err(refuse(
            "checks",
            "declares no check: a [checks] table holds [checks.lint], [checks.typecheck] or both",
        ));
    }
    Ok(Checks { lint, typecheck })
}

/// One code check: its command and variables without placeholders (a
/// check takes no data and writes no report), its failure exit, its
/// limits, when it runs and its configuration paths.
fn code_check(at: &str, value: &Value) -> Res<CodeCheckSpec> {
    let k = Keys::new(as_table(at, value)?, at, CHECK_KEYS)?;
    let run = argv(&k.path("run"), k.required("run")?, Place::None)?;
    let failure_exit = k.integer("failure_exit", 1, 255)?;
    let failure_exit =
        i32::try_from(failure_exit).map_err(|_| refuse(&k.path("failure_exit"), "too large"))?;
    let after_setup = k
        .required("after_setup")?
        .as_bool()
        .ok_or_else(|| refuse(&k.path("after_setup"), "must be true or false"))?;
    let limits = limits(&k)?;
    let environment = environment(
        &k.path("environment"),
        k.required("environment")?,
        Place::None,
    )?;
    let config_paths = path_list(&k, "config_paths")?;
    Ok(CodeCheckSpec {
        run,
        failure_exit,
        after_setup,
        limits,
        environment,
        config_paths,
    })
}

/// Loads a configuration: parses it and checks every rule of the format.
pub fn load(config: &ReplicaConfig, policy: &LoadPolicy) -> Res<Config> {
    let limits = boneli_toml::Limits::new(MAX_CONFIG_BYTES, MAX_CONFIG_DEPTH)
        .map_err(|e| refuse("format", e))?;
    let root = boneli_toml::parse(&config.bytes, &limits).map_err(|e| {
        refuse(
            "format",
            format!(
                "not TOML of the ADR-011 subset within {MAX_CONFIG_BYTES} bytes and depth \
                 {MAX_CONFIG_DEPTH}: {e:?}"
            ),
        )
    })?;
    match root.get("format").map(Value::as_integer) {
        Some(Some(1)) => {}
        Some(_) => return Err(refuse("format", "this loader reads format = 1 only")),
        None => return Err(refuse("format", "missing; the first key is format = 1")),
    }
    let k = Keys::new(&root, "", TOP_KEYS)?;
    let name = plain_name("name", k.string("name")?)?;
    let repository = k.optional("repository").map(repository).transpose()?;
    let items = k.array("container")?;
    count("container", items.len(), 1, MAX_CONTAINERS)?;
    let containers = items
        .iter()
        .enumerate()
        .map(|(n, item)| container(&format!("container[{n}]"), item))
        .collect::<Res<Vec<Container>>>()?;
    if let Some(name) = duplicate(containers.iter().map(|c| c.name.as_str())) {
        return Err(refuse(
            "container",
            format!("two containers are named {name:?}"),
        ));
    }
    let lk = Keys::new(k.table("limits")?, "limits", &["prepare", "run"])?;
    let prepare_limits = pod_limits("limits.prepare", lk.required("prepare")?, 1)?;
    let run_limits = pod_limits("limits.run", lk.required("run")?, containers.len())?;
    let services = match k.optional("service") {
        None => Vec::new(),
        Some(v) => {
            let items = as_array("service", v)?;
            count("service", items.len(), 0, MAX_SERVICES)?;
            items
                .iter()
                .enumerate()
                .map(|(n, item)| service(&format!("service[{n}]"), item, &containers))
                .collect::<Res<Vec<Service>>>()?
        }
    };
    if let Some(name) = duplicate(services.iter().map(|s| s.name.as_str())) {
        return Err(refuse(
            "service",
            format!("two services are named {name:?}"),
        ));
    }
    let prepare = prepare(
        k.required("prepare")?,
        &containers,
        config.origin,
        policy,
        &prepare_limits,
    )?;
    let setup = match k.optional("setup") {
        None => Vec::new(),
        Some(v) => {
            let sk = Keys::new(as_table("setup", v)?, "setup", &["step"])?;
            steps(
                "setup.step",
                sk.required("step")?,
                Place::None,
                &containers,
                1,
            )?
        }
    };
    let data = k
        .optional("data")
        .map(|v| data(v, &containers))
        .transpose()?;
    let tests = tests(k.required("tests")?)?;
    if data.is_none()
        && let Some(at) = uses_data(&tests)
    {
        return Err(refuse(&at, "{database_url} needs a [data] table"));
    }
    let agent = k
        .optional("agent")
        .map(agent_table)
        .transpose()?
        .unwrap_or_default();
    if data.is_none()
        && agent
            .environment
            .0
            .iter()
            .any(|(_, t)| t.slots().any(|p| p == Placeholder::DatabaseUrl))
    {
        return Err(refuse(
            "agent.environment",
            "{database_url} needs a [data] table",
        ));
    }
    let checks = k
        .optional("checks")
        .map(checks)
        .transpose()?
        .unwrap_or_default();
    declared_servers(&services, data.as_ref(), &run_limits)?;
    let loaded = Config {
        origin: config.origin,
        name,
        repository,
        containers,
        prepare_limits,
        run_limits,
        services,
        prepare,
        setup,
        data,
        tests,
        agent,
        checks,
    };
    scratch_beside_agent_files(&loaded)?;
    if loaded.origin == ImageOrigin::Agent {
        agent_rules(&loaded, policy)?;
    }
    // After the agent's rules, so an agent's configuration that excludes
    // is refused at its exclusion first.
    live_copies_cover_excluded_files(loaded.data.as_ref(), &loaded.tests)?;
    Ok(loaded)
}

/// The rules an `Agent`-origin configuration meets beyond the format's
/// (ADR-072, D2), each `Config` at the key that breaks it: every
/// container's image and digest in the operator's catalogue, byte for
/// byte; no exclusion arguments and no declared part (ADR-125, D1); no pod
/// limit above `max_pod`'s; no command's wall time or health wait above
/// `max_command.wall_ms`, a code check's included (ADR-080, D7: `[checks]`
/// loads, and the build's probe decides which checks the adoption keeps); no
/// output or report bound above `max_command.output_bytes`; no
/// `[repository]` other than the policy's, when it has one (ADR-112, D4).
/// The prepare egress and the artifacts are checked where they are read
/// (ADR-058 D3, ADR-070 D2).
fn agent_rules(config: &Config, policy: &LoadPolicy) -> Res<()> {
    let why = "for configurations an agent wrote (ADR-072, D2)";
    same_repository(config, policy)?;
    for (n, c) in config.containers.iter().enumerate() {
        let named = CatalogueImage {
            image: c.image.clone(),
            digest: c.digest.clone(),
        };
        if !policy.images.contains(&named) {
            return Err(refuse(
                &format!("container[{n}]"),
                format!(
                    "{}@{} is not in the operator's catalogue {why}",
                    escape_for_detail(&c.image),
                    escape_for_detail(&c.digest)
                ),
            ));
        }
    }
    for (n, suite) in config.tests.suites.iter().enumerate() {
        // A present key holds at least one argument (the format's rule).
        if let Some(arch) = Arch::ALL
            .into_iter()
            .find(|a| !suite.exclude[a.index()].is_empty())
        {
            return Err(refuse(
                &format!("tests.suite[{n}].{}", arch.exclude_key()),
                format!(
                    "a configuration an agent wrote excludes no test; only the operator does {why}"
                ),
            ));
        }
        if !suite.baseline_files.is_empty() {
            return Err(refuse(
                &format!("tests.suite[{n}].baseline_files"),
                format!(
                    "a configuration an agent wrote declares no part of a suite as its \
                     baseline; only the operator does {why}"
                ),
            ));
        }
    }
    let above = |at: &str, value: u64, max: u64| -> Res<()> {
        if value > max {
            return Err(refuse(
                at,
                format!("{value} is above the operator's maximum {max} {why}"),
            ));
        }
        Ok(())
    };
    let max = policy.max_pod;
    for (pod, limits) in [
        ("prepare", &config.prepare_limits),
        ("run", &config.run_limits),
    ] {
        for (key, value, bound) in [
            ("memory_bytes", limits.memory_bytes, max.memory_bytes),
            (
                "processes",
                u64::from(limits.processes),
                u64::from(max.processes),
            ),
            (
                "cpu_millis",
                u64::from(limits.cpu_millis),
                u64::from(max.cpu_millis),
            ),
            (
                "workspace_bytes",
                limits.workspace_bytes,
                max.workspace_bytes,
            ),
            (
                "workspace_inodes",
                limits.workspace_inodes,
                max.workspace_inodes,
            ),
            ("tmp_bytes", limits.tmp_bytes, max.tmp_bytes),
            ("shm_bytes", limits.shm_bytes, max.shm_bytes),
        ] {
            above(&format!("limits.{pod}.{key}"), value, bound)?;
        }
    }
    let command = policy.max_command;
    let steps = config
        .prepare
        .steps
        .iter()
        .enumerate()
        .map(|(k, s)| (format!("prepare.step[{k}]"), s))
        .chain(
            config
                .setup
                .iter()
                .enumerate()
                .map(|(k, s)| (format!("setup.step[{k}]"), s)),
        )
        .chain(config.data.iter().flat_map(|d| {
            d.steps
                .iter()
                .enumerate()
                .map(|(k, s)| (format!("data.step[{k}]"), s))
        }));
    for (at, step) in steps {
        above(
            &format!("{at}.wall_ms"),
            step.limits.wall_ms,
            command.wall_ms,
        )?;
        above(
            &format!("{at}.output_bytes"),
            step.limits.output_bytes,
            command.output_bytes,
        )?;
    }
    for (n, service) in config.services.iter().enumerate() {
        if matches!(service.run, ServiceRun::Command { .. }) {
            return Err(refuse(
                &format!("service[{n}].start"),
                "a configuration an agent wrote declares its server as postgresql = { bin, \
                 max_wal_size, auth } and starts no service of its own (ADR-097, D4)",
            ));
        }
        above(
            &format!("service[{n}].health_ms"),
            service.health_ms,
            command.wall_ms,
        )?;
    }
    if let Some(data) = &config.data {
        if let Some((key, _)) = data
            .environment
            .0
            .iter()
            .find(|(k, _)| !LOCKED_DATA_ENVIRONMENT.contains(&k.as_str()))
        {
            return Err(refuse(
                &format!("data.environment.{}", escape_for_detail(key)),
                format!(
                    "a configuration an agent wrote sets only {} here (ADR-097, D4)",
                    LOCKED_DATA_ENVIRONMENT.join(", ")
                ),
            ));
        }
        if let Some(at) = steps_in(config, &data.container) {
            return Err(refuse(
                &at,
                "a configuration an agent wrote runs no step in [data] container, which holds \
                 the database server's files (ADR-097, D4)",
            ));
        }
    }
    // An agent's code checks load within the command bounds: the
    // build's probe decides which the adoption keeps (ADR-080, D7).
    for (check, spec) in config.checks.declared() {
        above(
            &format!("checks.{check}.wall_ms"),
            spec.limits.wall_ms,
            command.wall_ms,
        )?;
        above(
            &format!("checks.{check}.output_bytes"),
            spec.limits.output_bytes,
            command.output_bytes,
        )?;
    }
    for (n, suite) in config.tests.suites.iter().enumerate() {
        above(
            &format!("tests.suite[{n}].wall_ms"),
            suite.limits.wall_ms,
            command.wall_ms,
        )?;
        above(
            &format!("tests.suite[{n}].output_bytes"),
            suite.limits.output_bytes,
            command.output_bytes,
        )?;
    }
    above(
        "tests.report_bytes",
        config.tests.report_bytes,
        command.output_bytes,
    )
}

/// The first setup or data step that runs in `container`, by its path.
pub(crate) fn steps_in(config: &Config, container: &ContainerName) -> Option<String> {
    let setup = config
        .setup
        .iter()
        .enumerate()
        .map(|(k, s)| (format!("setup.step[{k}]"), s));
    let data = config.data.iter().flat_map(|d| {
        d.steps
            .iter()
            .enumerate()
            .map(|(k, s)| (format!("data.step[{k}]"), s))
    });
    setup
        .chain(data)
        .find(|(_, s)| &s.container == container)
        .map(|(at, _)| at)
}

#[cfg(test)]
mod shipped {
    use std::path::Path;

    use boneli_app::{ImageOrigin, ReplicaConfig};

    use super::{LoadPolicy, MAX_CONFIG_BYTES, load};

    /// Every configuration shipped in the repository's `replicas/`
    /// directory loads as the operator's, with no network and no pod (#13,
    /// part 4): a change to the format that a shipped file no longer meets
    /// fails here, in every `cargo test`, not first in the weekly pod run.
    #[test]
    fn every_shipped_replica_parses() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas");
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|entry| entry.expect("an entry").file_name())
            .map(|name| name.into_string().expect("a UTF-8 name"))
            .filter(|name| name.ends_with(".toml"))
            .collect();
        names.sort();
        assert!(!names.is_empty(), "no configuration in replicas/");
        for name in &names {
            let bytes = std::fs::read(dir.join(name)).expect("read it");
            assert!(
                bytes.len() <= MAX_CONFIG_BYTES,
                "{name}: {} bytes",
                bytes.len()
            );
            let config = load(
                &ReplicaConfig {
                    bytes,
                    origin: ImageOrigin::Operator,
                },
                &LoadPolicy::default(),
            )
            .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                Some(config.name.as_str()),
                name.strip_suffix(".toml"),
                "a configuration's file is named after it"
            );
            assert!(
                config.repository.is_some(),
                "{name}: a shipped configuration pins its repository and commit"
            );
        }
    }
}
