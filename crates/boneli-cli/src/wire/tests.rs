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

/// `AGENT_EXTRA` is ADR-102 D6's rule on T11's peaks, the larger of each
/// over every job pod on both `oci-acceptance` legs (run 50419224597):
/// `memory.peak` × 1.5 rounded up to 64 MiB, 2 × `pids.peak`.
#[test]
fn agent_extra_follows_the_measured_peaks() {
    const MEMORY_PEAK: u64 = 144_744_448;
    const PIDS_PEAK: u32 = 19;
    const STEP: u64 = 64 << 20;
    let memory = (MEMORY_PEAK * 3).div_ceil(2).div_ceil(STEP) * STEP;
    assert_eq!(AGENT_EXTRA.memory_bytes, memory);
    assert_eq!(AGENT_EXTRA.memory_bytes, 268_435_456);
    assert_eq!(AGENT_EXTRA.processes, 2 * PIDS_PEAK);
}
