//! The wiring's rules that need no host: the run's files, the git root,
//! the data adapter's configuration and the binary's pin.

use super::*;

use std::os::unix::fs::PermissionsExt;

use boneli_app::{Ids, ImageOrigin};
use boneli_https::Sha256;
use boneli_memory::{MemoryReplica, Pipeline, ReplicaScript};

use crate::log::tests::Lines;
use crate::work::tests::Scratch;

/// The shipped Documenso replica, the M0 run's.
fn documenso() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas/documenso.toml");
    fs::read(path).expect("replicas/documenso.toml")
}

fn write(scratch: &Scratch, name: &str, bytes: &[u8]) -> PathBuf {
    let path = scratch.path().join(name);
    fs::write(&path, bytes).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}

fn without_repository(text: &str) -> String {
    let start = text.find("[repository]").expect("a [repository] table");
    let end = start + text[start..].find("\n\n").expect("its end");
    format!("{}{}", &text[..start], &text[end..])
}

/// Repository, commit and first container are the replica's own; nothing
/// else names them.
#[test]
fn repo_and_base_come_from_the_replica() {
    let scratch = Scratch::new();
    let path = write(&scratch, "documenso.toml", &documenso());
    let (replica, repo, commit, (first, image)) =
        replica_inputs(&path, "linux/amd64").expect("the replica");
    assert_eq!(replica.origin, ImageOrigin::Operator);
    assert_eq!(repo.as_str(), "https://github.com/documenso/documenso");
    assert_eq!(commit.as_str(), "17e302a100de3316c796c695c25382371cd573c2");
    assert_eq!(first.as_str(), "app");
    assert_eq!(image.name, "library/node");
    assert_eq!(image.platform, "linux/amd64");
    assert_eq!(image.origin, ImageOrigin::Operator);
}

/// The format leaves `[repository]` optional; a run refuses a replica
/// without it, naming the table.
#[test]
fn run_needs_a_repository() {
    let scratch = Scratch::new();
    let text = String::from_utf8(documenso()).expect("UTF-8");
    let path = write(&scratch, "bare.toml", without_repository(&text).as_bytes());
    let Err(refusal) = replica_inputs(&path, "linux/amd64") else {
        panic!("loaded without [repository]");
    };
    assert_eq!(refusal.event, "replica.error");
    assert_eq!(refusal.problems.len(), 1);
    assert!(
        refusal.problems[0].starts_with("[repository] is missing"),
        "{:?}",
        refusal.problems
    );
}

/// Two runs in one process get two git roots in the process's directory,
/// each removed when its guard ends, also when the run left files there.
#[test]
fn git_root_is_per_run() {
    let scratch = Scratch::new();
    let ids = RandomIds::new().expect("ids");
    let (log, _) = Lines::log();
    let roots: Vec<PathBuf> = (0..2)
        .map(|_| git_root(scratch.path(), ids.run_id().as_str()))
        .collect();
    assert_ne!(roots[0], roots[1]);
    for root in &roots {
        assert_eq!(root.parent(), Some(scratch.path()));
        let name = root.file_name().and_then(|n| n.to_str()).expect("a name");
        assert!(name.starts_with("git-run-"), "{name}");
        fs::create_dir_all(root.join("objects/pack")).expect("mkdir");
        fs::write(root.join("objects/pack/x"), b"x").expect("write");
        let guard = GitRoot::new(root.clone(), &log);
        drop(guard);
        assert!(!root.exists(), "{} is left", root.display());
    }
    // A root the adapter never made is no failure.
    let guard = GitRoot::new(scratch.path().join("git-never"), &log);
    assert_eq!(guard.remove(), Ok(()));
}

/// Every data adapter gets no registered dump and no override of ADR-056
/// D8, and the image's `Env` under the configuration's variables.
#[test]
fn data_factory_registers_no_dump() {
    let plan = DataPlan {
        container: ContainerName::parse("db").expect("a name"),
        image: ImageRef {
            name: String::from("library/postgres"),
            digest: format!("sha256:{}", "1".repeat(64)),
            platform: String::from("linux/amd64"),
            origin: ImageOrigin::Operator,
        },
        environment: vec![
            (String::from("PGHOST"), String::from("127.0.0.1")),
            (String::from("LANG"), String::from("C")),
        ],
        maintenance_database: String::from("postgres"),
        prefix: String::from("boneli_c1"),
    };
    let image = [
        String::from("PATH=/usr/lib/postgresql/17/bin:/usr/bin"),
        String::from("LANG=en_US.utf8"),
        String::from("NOEQUALS"),
    ];
    let environment = data_environment(&image, &plan.environment);
    assert_eq!(
        environment,
        [
            (
                String::from("PATH"),
                String::from("/usr/lib/postgresql/17/bin:/usr/bin")
            ),
            (String::from("PGHOST"), String::from("127.0.0.1")),
            (String::from("LANG"), String::from("C")),
        ]
    );
    let config = postgres_config(&plan, environment);
    assert!(config.dumps.is_empty());
    assert!(!config.allow_dump_in_argv);
    assert_eq!(config.prefix, "boneli_c1");
    assert_eq!(config.container.as_str(), "db");
}

/// Documenso's artifact is the runner's fetch: no host of it, and no
/// GitHub host at all, is in the list the prepare's session allows.
#[test]
fn artifact_hosts_never_reach_the_allowlist() {
    let replica = ReplicaConfig {
        bytes: documenso(),
        origin: ImageOrigin::Operator,
    };
    let loaded =
        boneli_replica_toml::load(&replica, &LoadPolicy::default()).expect("documenso loads");
    let artifact = loaded.prepare.artifacts.first().expect("an artifact");
    assert!(!artifact.redirect_hosts.is_empty());
    let script = ReplicaScript {
        egress: loaded.prepare.egress.clone(),
        ..empty_script()
    };
    let memory = MemoryReplica::new(vec![(replica.bytes.clone(), script)]);
    let hosts = egress::prepare_allowlist(&memory, &replica).expect("the list");
    assert!(!hosts.is_empty());
    for host in &hosts {
        let name = host.split(':').next().expect("a name");
        assert!(!artifact.redirect_hosts.iter().any(|h| h == name), "{host}");
        assert!(!name.ends_with("github.com"), "{host}");
        assert!(!name.ends_with("githubusercontent.com"), "{host}");
    }
}

fn empty_script() -> ReplicaScript {
    ReplicaScript {
        egress: Vec::new(),
        min_passed: Vec::new(),
        max_live_copies: 0,
        suites: Vec::new(),
        no_report: Vec::new(),
        runner_paths: Vec::new(),
        excluded: Vec::new(),
        artifacts: false,
        exclusions: false,
        images: Vec::new(),
        pod: boneli_app::PodLimits {
            memory_bytes: 1,
            processes: 1,
            cpu_millis: 1,
            workspace_bytes: 1,
            workspace_inodes: 1,
            tmp_bytes: 1,
            shm_bytes: 1,
        },
        command: Limits {
            wall_ms: 1,
            output_bytes: 1,
        },
        exemptions: Vec::new(),
        prepare_fails: false,
        suffixes: Vec::new(),
        setup_writes: Vec::new(),
        setup_links: Vec::new(),
        baseline_writes: Vec::new(),
        pipeline: Pipeline::default(),
        single_pipeline: None,
        racy: None,
        uncovered: Vec::new(),
        command_suffixes: Vec::new(),
        checks: Vec::new(),
        setup_fails_on: Vec::new(),
        setup_needs: Vec::new(),
        data_fails: false,
        overlapping: false,
        suite_pipelines: Vec::new(),
        scratch: None,
        skipped_nodes: Vec::new(),
    }
}

/// A pin for `bytes`.
fn pin_of(bytes: &[u8]) -> Pin {
    Pin {
        version: "test",
        platform: "linux-x64",
        size: u64::try_from(bytes.len()).expect("a size"),
        sha256: Sha256::digest(bytes),
    }
}

/// The binary is read and checked against the pin once per process: a
/// second seal is refused without a read.
#[test]
fn binary_prepared_once() {
    let scratch = Scratch::new();
    let path = write(&scratch, "claude", b"#!/bin/sh\n");
    let pin = pin_of(b"#!/bin/sh\n");
    let sealed = Cell::new(false);
    assert_eq!(
        binary_bytes(&sealed, &path, &pin).expect("the binary"),
        b"#!/bin/sh\n"
    );
    fs::remove_file(&path).expect("rm");
    let Err(why) = binary_bytes(&sealed, &path, &pin) else {
        panic!("sealed twice");
    };
    assert_eq!(why, "the binary's layer is sealed once per process");
}

/// A file that breaks the pin, by size or by hash, is refused naming the
/// key; the platform's own pin is the production one.
#[test]
fn wrong_binary_is_refused_first() {
    let scratch = Scratch::new();
    let pin = pin_of(b"#!/bin/sh\n");
    for (what, bytes) in [("size", &b"#!/bin/sh\n\n"[..]), ("hash", b"#!/bin/zz\n")] {
        let path = write(&scratch, what, bytes);
        let Err(why) = binary_bytes(&Cell::new(false), &path, &pin) else {
            panic!("{what}: passed");
        };
        assert!(
            why.starts_with("agent.claude_code.binary: "),
            "{what}: {why}"
        );
    }
    let production = Seams::production().expect("a pin for this host");
    assert_eq!(production.pin.version, boneli_agent_claude_code::VERSION);
    assert!(production.git_view.is_none() && production.sandbox_view.is_none());
    assert!(production.sessions_view.is_none());
    assert_eq!(production.transports, Transports::Https);
    assert_eq!(production.git, Path::new(GIT_BINARY));
}

/// `AGENT_EXTRA` is ADR-106 D6's rule on T11's peaks, the larger of each
/// over every job pod on both `oci-acceptance` legs of runs 50419224597,
/// 50434766751, 50477191565 and 50479079427: `memory.peak` × 1.5 rounded
/// up to 64 MiB, 2 × `pids.peak`.
#[test]
fn agent_extra_follows_the_measured_peaks() {
    // Per run, leg and job pod (triage, fix, environment).
    const MEMORY_PEAKS: [u64; 24] = [
        132_702_208,
        139_972_608,
        133_398_528,
        137_781_248,
        144_744_448,
        137_883_648,
        132_300_800,
        139_780_096,
        133_074_944,
        137_162_752,
        146_071_552,
        182_484_992,
        132_288_512,
        140_197_888,
        132_874_240,
        137_719_808,
        179_404_800,
        197_795_840,
        132_452_352,
        140_267_520,
        133_443_584,
        137_052_160,
        174_886_912,
        198_483_968,
    ];
    const PIDS_PEAKS: [u32; 24] = [
        19, 18, 13, 19, 19, 14, 34, 19, 28, 19, 18, 14, 28, 34, 13, 19, 19, 15, 19, 30, 34, 18, 18,
        15,
    ];
    const STEP: u64 = 64 << 20;
    let memory_peak = MEMORY_PEAKS.into_iter().max().expect("peaks");
    let pids_peak = PIDS_PEAKS.into_iter().max().expect("peaks");
    let memory = (memory_peak * 3).div_ceil(2).div_ceil(STEP) * STEP;
    assert_eq!(AGENT_EXTRA.memory_bytes, memory);
    assert_eq!(AGENT_EXTRA.memory_bytes, 335_544_320);
    assert_eq!(AGENT_EXTRA.processes, 2 * pids_peak);
    assert_eq!(AGENT_EXTRA.processes, 68);
}

/// Pods no job opens: `claude_config` only hands them on.
struct NoPods;

impl boneli_agent_claude_code::JobPods for NoPods {
    fn open(
        &self,
        _: boneli_agent_claude_code::JobKind,
        _: boneli_app::WorkspaceBytes,
        _: &[boneli_app::LayerRef],
        _: boneli_app::Broker,
    ) -> Result<boneli_agent_claude_code::JobPod, String> {
        Err(String::from("no pods"))
    }

    fn close(&self, _: &boneli_app::SandboxId) -> Result<(), String> {
        Err(String::from("no pods"))
    }
}

/// Every key of `[agent.claude_code]` the adapter takes reaches its
/// configuration unchanged: the cost cap and the turn bound are what bound
/// a job's charge.
#[test]
fn claude_keys_reach_the_adapter() {
    use boneli_agent_claude_code::{BinaryLayer, JobLimits, Playbook};
    let limits = |n: u64| Limits {
        wall_ms: 600_000 + n,
        output_bytes: (16 << 20) + n,
    };
    let claude = ClaudeCode {
        binary: PathBuf::from("/opt/claude"),
        token_file: PathBuf::from("/run/token"),
        playbooks: PathBuf::from("/etc/playbooks"),
        model: String::from("haiku"),
        max_turns: 10,
        max_job_cost_micro_usd: 250_000,
        proxy_port: 61_234,
        limits: JobLimits {
            triage: limits(0),
            reproduction: limits(1),
            root_cause: limits(2),
            fix: limits(3),
        },
    };
    let one = |id: &str| Playbook {
        id: id.to_owned(),
        version: String::from("1"),
        system: format!("Placeholder system text {id}."),
        task: format!("Placeholder task {id}."),
    };
    let playbooks = Playbooks::new(one("t"), one("r"), one("c"), one("f")).expect("playbooks");
    let token = OauthToken::new("x".repeat(MIN_TOKEN_BYTES)).expect("a token");
    let access = Access::Subscription(token);
    let repo = RepoUrl::new(String::from("https://example.org/app"));
    let binary = BinaryLayer {
        layer: boneli_app::LayerRef::new(String::from("layer-binary")),
        program: String::from(boneli_agent_claude_code::BINARY_PROGRAM),
    };
    let request = boneli_app::TriageRequest {
        ticket: Ticket {
            source: boneli_domain::TicketSource::GitHub,
            key: String::from("acme/app#1"),
            title: String::from("Off by one"),
            body: String::new(),
        },
        base: CommitSha::parse("0123456789abcdef0123456789abcdef01234567").expect("a sha"),
        previous: None,
    };
    let job = AgentJob {
        pods: Rc::new(NoPods),
        binary: &binary,
        egress_socket: "/s/3",
        request: &request,
    };
    let config = claude_config(&claude, &repo, &access, &playbooks, &job);
    assert_eq!(config.max_turns, 10);
    assert_eq!(config.max_job_cost_micro_usd, 250_000);
    assert_eq!(config.model, "haiku");
    assert_eq!(config.proxy_port, 61_234);
    assert_eq!(config.job_limits, claude.limits);
    assert_eq!(config.egress_socket, "/s/3");
    assert_eq!(config.shim_path, SHIM_PATH);
    assert_eq!(config.repo, repo);
    assert_eq!(config.playbooks, playbooks);
    assert_eq!(config.binary, binary);
    assert!(matches!(config.pods, Pods::Provided(_)));
}

/// Exit 0 only when the run held and its summary was stored.
#[test]
fn exit_is_zero_only_for_a_stored_run_that_held() {
    let held = run::Summary {
        run: String::from("run-1"),
        ..run::Summary::default()
    };
    let stored = boneli_domain::EvidenceRef::parse(&"a".repeat(64)).expect("a reference");
    assert_eq!(exit_code(&held, Some(&stored)), EXIT_OK);
    assert_eq!(exit_code(&held, None), EXIT_FAILED);
    let failed = run::Summary {
        cleanup: vec![String::from("releasing the binary's layer: busy")],
        ..held.clone()
    };
    assert_eq!(exit_code(&failed, Some(&stored)), EXIT_FAILED);
}
