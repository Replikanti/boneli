//! The pod adapter on fake pods (#13, part 3): the `Replica` contract, the
//! command sequence it sends, and the edge cases of what it reads back.

use std::sync::{Arc, Mutex, PoisonError};

use boneli_app::contract;
use boneli_app::{
    Broker, BrokerName, CaseOutcome, ContainerName, ExitStatus, ImageOrigin, Limits, Phase,
    RelativePath, Replica, ReplicaConfig, ReplicaError, ReplicaPodId, Selection, WorkspaceBytes,
};
use boneli_domain::RunId;

use crate::fake::{
    Call, DataLog, FakeData, FakeImages, FakeSandbox, FakeTimer, Knobs, ROOMY_STAT, SHELL, SHIM,
    SMALL_SIZES,
};
use crate::pod::{
    CAT, DataAdapter, DataPlan, EGRESS_BROKER, FIND, HEALTH_INTERVAL_MS, Parts, PartsProblem, RM,
    ReplicaPods,
};
use crate::template::MATCH_ALL;
use crate::{LoadPolicy, readback};

type Pods = ReplicaPods<FakeImages, FakeSandbox, FakeData>;

const PREFIX: &str = "rp";

/// The fixture's configuration before its suites; every command is a fake
/// program of [`crate::fake`].
const HEAD: &str = r#"format = 1
name = "fake"

[[container]]
name = "app"
image = "library/node"
digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

[[container]]
name = "db"
image = "library/postgres"
digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

[limits.prepare]
memory_bytes = 1073741824
processes = 64
cpu_millis = 1000
workspace_bytes = 67108864
workspace_inodes = 10000
tmp_bytes = 67108864
shm_bytes = 67108864

[limits.run]
memory_bytes = 1073741824
processes = 64
cpu_millis = 1000
workspace_bytes = 67108864
workspace_inodes = 10000
tmp_bytes = 67108864
shm_bytes = 67108864

[[service]]
name = "postgres"
container = "db"
start = ["/fake/postgres", "-c", "max_wal_size=128MB"]
health = ["/fake/health"]
health_ms = 1500

[prepare]
egress = ["registry.npmjs.org:443"]
egress_port = 61000

[[prepare.step]]
container = "app"
run = ["/fake/step", "--exit=0", "install"]
wall_ms = 60000
output_bytes = 65536
environment = { HOME = "/tmp/home" }

[[prepare.step]]
container = "app"
run = ["/fake/step", "--exit=0", "engines"]
wall_ms = 60000
output_bytes = 65536
environment = {}

[prepare.seal]
paths = []
discover = "node_modules"

[[setup.step]]
container = "app"
run = ["/fake/step", "--exit=0", "setup-1"]
wall_ms = 60000
output_bytes = 65536
environment = {}

[[setup.step]]
container = "app"
run = ["/fake/step", "--exit=0", "setup-2"]
wall_ms = 60000
output_bytes = 65536
environment = {}

[data]
container = "db"
environment = { PGUSER = "postgres" }
maintenance_database = "postgres"
seed_database = "fake_seed"
url = "postgresql://postgres@127.0.0.1:5432/{database}"
max_live_copies = 2

[[data.step]]
container = "db"
run = ["/fake/step", "--exit=0", "seed", "{seed_url}"]
wall_ms = 60000
output_bytes = 65536
environment = {}

[tests]
junit = "/tmp/junit.xml"
report_bytes = 65536
failure_exit = 1
runner_paths = ["setup/fake.js"]
"#;

/// One suite: its name, suffix, the extra arguments of its baseline and of
/// its single command, its minimum and whether it hands `{junit}` to the
/// runner (a silent suite carries it in its environment only).
fn suite(name: &str, suffix: &str, baseline: &str, single: &str, min: u64, report: bool) -> String {
    let to = if report {
        r#", "--report={junit}""#
    } else {
        ""
    };
    let env = if report {
        r#"{ DATABASE_URL = "{database_url}" }"#
    } else {
        r#"{ DATABASE_URL = "{database_url}", REPORT = "{junit}" }"#
    };
    format!(
        "\n[[tests.suite]]\nname = \"{name}\"\nsuffixes = [\"{suffix}\"]\n\
         baseline = [\"/fake/runner\"{baseline}{to}]\n\
         single = [\"/fake/runner\"{single}, \"--single\", \"{{test_file}}\", \
         \"{{test_name_pattern}}\"{to}]\n\
         wall_ms = 60000\noutput_bytes = 65536\nmin_passed = {min}\nenvironment = {env}\n"
    )
}

/// The suites of the green fixture: `unit` at its minimum of 2 and
/// `integration` at 1. The unit baseline names a workspace file, which
/// is a runner path (ADR-065, D2).
fn green_suites() -> String {
    suite(
        "unit",
        ".test.js",
        r#", "--pass=2", "/workspace/fake.config.js""#,
        "",
        2,
        true,
    ) + &suite(
        "integration",
        ".int.js",
        r#", "--pass=1", "--file=b.int.js""#,
        "",
        1,
        true,
    )
}

fn operator(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Operator,
    }
}

fn with_suites(suites: &str) -> ReplicaConfig {
    operator(&format!("{HEAD}{suites}"))
}

fn green() -> ReplicaConfig {
    with_suites(&green_suites())
}

/// [`green`] with `from` replaced once.
fn edited(from: &str, to: &str) -> ReplicaConfig {
    let text = format!("{HEAD}{}", green_suites());
    assert!(text.contains(from), "{from}");
    operator(&text.replacen(from, to, 1))
}

fn knobs() -> Knobs {
    Knobs {
        discovery: b"./node_modules\0".to_vec(),
        sizes: SMALL_SIZES.to_vec(),
        stat: ROOMY_STAT.to_vec(),
        ..Knobs::default()
    }
}

fn broker(name: &str) -> Broker {
    Broker {
        name: BrokerName::parse(name).expect("a broker name"),
        socket: String::from("/run/user/1000/egress.sock"),
    }
}

fn workspace() -> WorkspaceBytes {
    WorkspaceBytes::new(b"boneli-workspace 1\n".to_vec())
}

struct Rig {
    pods: Pods,
    sandbox: Arc<FakeSandbox>,
    images: Arc<FakeImages>,
    data: Arc<Mutex<DataLog>>,
    plans: Arc<Mutex<Vec<DataPlan>>>,
    timer: Arc<FakeTimer>,
}

impl Rig {
    fn with(knobs: Knobs, images: FakeImages, platform: &str) -> Rig {
        let timer = Arc::new(FakeTimer::default());
        let images = Arc::new(images);
        let sandbox = Arc::new(
            FakeSandbox::new(knobs, Some(Arc::clone(&timer))).with_images(Arc::clone(&images)),
        );
        let data = Arc::new(Mutex::new(DataLog::default()));
        let plans = Arc::new(Mutex::new(Vec::new()));
        let factory = {
            let data = Arc::clone(&data);
            let plans = Arc::clone(&plans);
            Box::new(move |plan: &DataPlan| {
                plans
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(plan.clone());
                Ok(DataAdapter {
                    snapshots: FakeData {
                        prefix: plan.prefix.clone(),
                        log: Arc::clone(&data),
                    },
                    shell: String::from(SHELL),
                    environment: plan.environment.clone(),
                    limits: Limits {
                        wall_ms: 60_000,
                        output_bytes: 1 << 20,
                    },
                })
            })
        };
        let pods = ReplicaPods::new(Parts {
            images: Arc::clone(&images),
            sandbox: Arc::clone(&sandbox),
            data: factory,
            data_prefix: String::from(PREFIX),
            shim_path: String::from(SHIM),
            platform: String::from(platform),
            user: 999,
            policy: LoadPolicy::new(&["registry.npmjs.org:443"]).expect("a policy"),
        })
        .expect("valid parts")
        .with_timer(Box::new(Arc::clone(&timer)));
        Rig {
            pods,
            sandbox,
            images,
            data,
            plans,
            timer,
        }
    }

    fn new() -> Rig {
        Rig::with(knobs(), FakeImages::default(), "linux/amd64")
    }

    fn knobs(change: impl FnOnce(&mut Knobs)) -> Rig {
        let mut k = knobs();
        change(&mut k);
        Rig::with(k, FakeImages::default(), "linux/amd64")
    }

    fn data(&self) -> std::sync::MutexGuard<'_, DataLog> {
        self.data.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn prepare(&self, config: &ReplicaConfig) -> Result<boneli_app::PreparedId, ReplicaError> {
        self.pods
            .prepare(config, &workspace(), Some(broker(EGRESS_BROKER)))
    }

    fn open(&self, config: &ReplicaConfig) -> Result<ReplicaPodId, ReplicaError> {
        let prepared = self.prepare(config).expect("prepare");
        self.pods
            .open(&prepared, Phase::Verify, &workspace(), Vec::new())
    }
}

fn run(name: &str) -> RunId {
    RunId::new(String::from(name))
}

fn single(file: &str, name: &str) -> Selection {
    Selection::Single {
        file: RelativePath::parse(file).expect("a path"),
        name: String::from(name),
    }
}

fn file(file: &str) -> Selection {
    Selection::File {
        file: RelativePath::parse(file).expect("a path"),
    }
}

fn path(text: &str) -> RelativePath {
    RelativePath::parse(text).expect("a path")
}

// --------------------------------------------------------------- contract

struct Probe;

impl contract::replica::Probe<Pods> for Probe {
    fn pods_created(&self, adapter: &Pods) -> Result<u64, String> {
        Ok(adapter.sandbox_port().creates())
    }
}

fn replicas() -> contract::replica::Replicas<Pods> {
    let unit =
        |base: &str, single: &str, min: u64| suite("unit", ".test.js", base, single, min, true);
    let integration = |base: &str, single: &str, min: u64, report: bool| {
        suite(
            "integration",
            ".int.js",
            &format!(r#"{base}, "--file=b.int.js""#),
            single,
            min,
            report,
        )
    };
    contract::replica::Replicas {
        adapter: Rig::new().pods,
        config: green(),
        refused: operator(&format!(
            "{}{}",
            HEAD.replacen("format = 1", "format = 2", 1),
            green_suites()
        )),
        above: with_suites(
            &(unit(r#", "--pass=2""#, "", 3) + &integration(r#", "--pass=1""#, "", 1, true)),
        ),
        egress_hosts: vec![String::from("registry.npmjs.org:443")],
        silent: with_suites(
            &(unit(r#", "--pass=2""#, "", 2)
                + &suite("quiet", ".quiet.js", r#", "--pass=1""#, "", 1, false)),
        ),
        silent_single: single("c.quiet.js", "q"),
        empty_suite: with_suites(
            &(unit(r#", "--pass=2""#, "", 2) + &integration(r#", "--pass=0""#, "", 1, true)),
        ),
        skipped_suite: with_suites(
            &(unit(r#", "--pass=2""#, "", 2)
                + &integration(
                    r#", "--skip=2""#,
                    r#", "--outcome=skip", "--cases=ps""#,
                    1,
                    true,
                )),
        ),
        failing: with_suites(
            &(unit(
                r#", "--exit=1", "--pass=2", "--fail=1""#,
                r#", "--exit=1", "--outcome=fail", "--cases=pf", "--named-for=n.test.js", "--near-for=c.test.js""#,
                2,
            ) + &integration(r#", "--pass=1""#, "", 1, true)),
        ),
        failing_single: single("a.test.js", "f"),
        nonzero_exit: with_suites(
            &(unit(r#", "--exit=1", "--pass=2""#, "", 2)
                + &integration(r#", "--pass=1""#, "", 1, true)),
        ),
        skipped_single: single("b.int.js", "s"),
        min_passed: 3,
        max_live_copies: 2,
        workspace: workspace(),
        egress: Some(broker(EGRESS_BROKER)),
        broker: broker("gateway"),
        empty: single("a.test.js", "absent"),
        failing_file: file("a.test.js"),
        skipped_file: file("b.int.js"),
        empty_file: file("a.test.js"),
        foreign_file: file("c.test.js"),
        file_named: file("n.test.js"),
        runner_paths: vec![path("setup/fake.js"), path("fake.config.js")],
    }
}

/// The adapter on fake pods passes every clause of the `Replica`
/// contract.
#[test]
fn pod_adapter_passes_the_contract() {
    assert_eq!(contract::replica::run(replicas, &Probe), Ok(()));
}

/// The fixture's foreign and file-named selections fail for the reason
/// their clauses name, not for want of a case: the first holds a case of
/// `c.test.jsx`, the second only the runner's case named after the file.
#[test]
fn file_contract_fixtures_are_not_vacuous() {
    let r = replicas();
    let rig = Rig::new();
    let pod = rig.open(&r.failing).expect("open");
    for (selection, why) in [
        (&r.foreign_file, "another file"),
        (&r.file_named, "named after the file"),
    ] {
        let got = rig.pods.test(&pod, &run("r1"), selection);
        assert!(
            matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains(why)),
            "{selection:?}: {got:?}"
        );
    }
}

// ---------------------------------------------------------- the commands

/// Every prepare step runs as `shim --forward egress=<port> -- <program>
/// <args>`, with the runner's proxy variables after the step's own, in the
/// first container of a `Prepare` pod that has the egress broker, between
/// two listings of the discovery; then the seal of what it found, and the
/// destroy.
#[test]
fn prepare_steps_go_through_the_shim() {
    let rig = Rig::new();
    rig.prepare(&green()).expect("prepare");
    let calls = rig.sandbox.calls();
    let Some(Call::Create(spec)) = calls.first() else {
        panic!("{calls:?}");
    };
    assert_eq!(spec.phase, Phase::Prepare);
    assert_eq!(spec.containers.len(), 1);
    assert_eq!(spec.containers[0].name.as_str(), "app");
    assert_eq!(spec.brokers, vec![broker(EGRESS_BROKER)]);
    assert_eq!(spec.user, 999);
    let execs = rig.sandbox.execs();
    for (k, word) in ["install", "engines"].into_iter().enumerate() {
        let c = &execs[k + 1];
        assert_eq!(c.program, SHIM);
        assert_eq!(
            c.args,
            [
                "--forward",
                "egress=61000",
                "--",
                "/fake/step",
                "--exit=0",
                word
            ]
        );
        let proxy = String::from("http://127.0.0.1:61000");
        for name in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "YARN_HTTPS_PROXY",
        ] {
            assert!(
                c.environment.contains(&(String::from(name), proxy.clone())),
                "{name}: {:?}",
                c.environment
            );
        }
    }
    assert_eq!(
        execs[1].environment.first(),
        Some(&(String::from("HOME"), String::from("/tmp/home")))
    );
    for k in [0, 3] {
        assert_eq!(execs[k].program, FIND);
        assert_eq!(
            execs[k].args,
            [
                ".",
                "-name",
                "node_modules",
                "-prune",
                "-type",
                "d",
                "-print0"
            ]
        );
    }
    assert_eq!(execs.len(), 4);
    assert!(
        calls.iter().any(|c| matches!(c, Call::Seal { paths, .. }
            if paths == &[RelativePath::parse("node_modules").expect("path")])),
        "{calls:?}"
    );
    assert!(matches!(calls.last(), Some(Call::Destroy(_))), "{calls:?}");
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.sandbox.live_layers(), 1);
}

/// A configuration without egress takes no broker and runs its steps
/// without the shim; one with egress needs the broker, named `egress`.
/// Each refusal is `Config` and comes before any pod.
#[test]
fn prepare_without_egress_has_no_broker() {
    let offline = edited(r#"egress = ["registry.npmjs.org:443"]"#, "egress = []");
    let rig = Rig::new();
    assert!(matches!(
        rig.pods
            .prepare(&offline, &workspace(), Some(broker(EGRESS_BROKER))),
        Err(ReplicaError::Config { .. })
    ));
    for egress in [None, Some(broker("gateway"))] {
        assert!(matches!(
            rig.pods.prepare(&green(), &workspace(), egress),
            Err(ReplicaError::Config { .. })
        ));
    }
    assert_eq!(rig.sandbox.creates(), 0);
    assert!(rig.images.pulls().is_empty());
    rig.pods
        .prepare(&offline, &workspace(), None)
        .expect("prepare offline");
    let calls = rig.sandbox.calls();
    let Some(Call::Create(spec)) = calls.first() else {
        panic!("{calls:?}");
    };
    assert!(spec.brokers.is_empty());
    let execs = rig.sandbox.execs();
    assert_eq!(execs[0].program, FIND);
    assert_eq!(execs[1].program, "/fake/step");
    assert!(
        execs.iter().all(|c| c.program != SHIM
            && !c
                .environment
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("HTTPS_PROXY"))),
        "{execs:?}"
    );
}

/// A `Verify` pod has no broker and the configuration's every container,
/// with the sealed layer mounted; an `Agent` pod takes the brokers it is
/// given.
#[test]
fn verify_pod_has_no_broker() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    rig.pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new())
        .expect("open verify");
    rig.pods
        .open(
            &prepared,
            Phase::Agent,
            &workspace(),
            vec![broker("gateway")],
        )
        .expect("open agent");
    let specs: Vec<_> = rig
        .sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Create(spec) => Some(spec),
            _ => None,
        })
        .collect();
    assert_eq!(specs.len(), 3);
    for spec in &specs[1..] {
        assert_eq!(spec.containers.len(), 2);
        assert_eq!(spec.dependencies.len(), 1);
        assert_eq!(spec.limits.processes, 64);
    }
    assert_eq!(specs[1].phase, Phase::Verify);
    assert!(specs[1].brokers.is_empty());
    assert_eq!(specs[2].phase, Phase::Agent);
    assert_eq!(specs[2].brokers, vec![broker("gateway")]);
}

/// The setup steps run in order after the services are healthy, and the
/// first that fails ends the open with `Setup`, naming it with the end of
/// its stderr; no step after it runs and the pod is destroyed.
#[test]
fn setup_runs_in_order_and_stops_at_failure() {
    let rig = Rig::new();
    rig.open(&green()).expect("open");
    let words: Vec<String> = rig
        .sandbox
        .execs()
        .iter()
        .filter(|c| c.program == "/fake/step")
        .filter_map(|c| c.args.get(1).cloned())
        .collect();
    assert_eq!(words, ["setup-1", "setup-2", "seed"]);

    let failing = edited(r#""--exit=0", "setup-1""#, r#""--exit=4", "setup-1""#);
    let rig = Rig::new();
    let got = rig.open(&failing);
    assert!(
        matches!(&got, Err(ReplicaError::Setup { detail })
            if detail.contains("setup.step[0]") && detail.contains("Code(4)")
                && detail.contains("step said 4")),
        "{got:?}"
    );
    assert!(
        !rig.sandbox
            .execs()
            .iter()
            .any(|c| c.args.iter().any(|a| a == "setup-2")),
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// `close` removes every run's copy and always destroys the pod: a copy
/// that cannot be removed and a destroy that fails are both reported, and
/// the handle is unknown after it either way.
#[test]
fn close_always_destroys() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    rig.pods.run_data(&pod, &run("r1")).expect("r1");
    rig.pods.run_data(&pod, &run("r2")).expect("r2");
    rig.data().remove_fails = true;
    rig.sandbox.set(|k| k.destroy_fails = true);
    let got = rig.pods.close(&pod);
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail })
            if detail.contains("removing the copy of run \"r1\"")
                && detail.contains("removing the copy of run \"r2\"")
                && detail.contains("destroying the pod")),
        "{got:?}"
    );
    assert_eq!(rig.data().removed, ["rp_c2", "rp_c3"]);
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.pods.close(&pod), Err(ReplicaError::UnknownPod));
}

/// Every pull carries the origin the configuration entered with, the
/// adapter's platform and the configured digest: an operator's file pulls
/// as `Operator`, an agent's as `Agent` (ADR-032).
#[test]
fn config_origin_reaches_every_pull() {
    for origin in [ImageOrigin::Operator, ImageOrigin::Agent] {
        let rig = Rig::new();
        let mut config = green();
        config.origin = origin;
        rig.prepare(&config).expect("prepare");
        let pulls = rig.images.pulls();
        assert_eq!(pulls.len(), 2);
        for p in &pulls {
            assert_eq!(p.origin, origin);
            assert_eq!(p.platform, "linux/amd64");
        }
        assert_eq!(pulls[0].name, "library/node");
        assert_eq!(pulls[1].digest, format!("sha256:{}", "2".repeat(64)));
    }
    let rig = Rig::with(knobs(), FakeImages::failing(), "linux/amd64");
    let got = rig.prepare(&green());
    assert!(matches!(got, Err(ReplicaError::Prepare { .. })), "{got:?}");
    assert_eq!(rig.sandbox.creates(), 0);
}

// ----------------------------------------------------------------- data

/// The data is built in order: the seed database, the data steps with the
/// seed's URL, the snapshot from `database:<seed>`, the seed dropped, the
/// size and free-space reads; the plan the root builds the data adapter
/// from carries the prefix and the rendered environment.
#[test]
fn data_is_built_then_sized() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    let sql: Vec<String> = rig
        .sandbox
        .execs()
        .iter()
        .filter(|c| c.program == SHELL)
        .map(|c| c.args.last().cloned().unwrap_or_default())
        .collect();
    assert_eq!(sql[0], "CREATE DATABASE \"fake_seed\"");
    assert_eq!(sql[1], "DROP DATABASE \"fake_seed\" WITH (FORCE)");
    assert!(
        sql[2].starts_with("SELECT pg_database_size('rp_s1')"),
        "{sql:?}"
    );
    assert_eq!(sql[3], "/tmp/pgdata");
    let seed = rig
        .sandbox
        .execs()
        .into_iter()
        .find(|c| c.args.iter().any(|a| a == "seed"))
        .expect("the seed step");
    assert_eq!(
        seed.args.last().map(String::as_str),
        Some("postgresql://postgres@127.0.0.1:5432/fake_seed")
    );
    assert_eq!(rig.data().loads[0].1, "database:fake_seed");
    let plans = rig.plans.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(plans[0].prefix, PREFIX);
    assert_eq!(plans[0].maintenance_database, "postgres");
    assert_eq!(
        plans[0].environment,
        [(String::from("PGUSER"), String::from("postgres"))]
    );
    drop(plans);
    let data = rig.pods.run_data(&pod, &run("r1")).expect("r1");
    assert_eq!(
        data.database_url.as_deref(),
        Some("postgresql://postgres@127.0.0.1:5432/rp_c2")
    );
}

/// The sizing rule at run time: F = c × S + W opens the pod, one byte less
/// is `Data` and no pod is left.
#[test]
fn sizing_applies_before_any_copy() {
    // S = 7,532,403, W = 134,217,728, c = 2: need 149,282,534.
    let need: u64 = 2 * 7_532_403 + 134_217_728;
    let rig = Rig::knobs(|k| k.stat = format!("{need} 1\n").into_bytes());
    rig.open(&green()).expect("exactly enough");
    let rig = Rig::knobs(|k| k.stat = format!("{} 1\n", need - 1).into_bytes());
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Data { detail }) if detail.contains("need 149282534")),
        "{got:?}"
    );
    assert!(rig.data().copies.is_empty());
    assert_eq!(rig.sandbox.live_pods(), 0);
    for stat in [&b"garbage\n"[..], format!("{} 2\n", u64::MAX).as_bytes()] {
        let rig = Rig::knobs(|k| k.stat = stat.to_vec());
        assert!(matches!(rig.open(&green()), Err(ReplicaError::Data { .. })));
    }
    let rig = Rig::knobs(|k| k.sizes = b"7532403\n".to_vec());
    assert!(matches!(rig.open(&green()), Err(ReplicaError::Data { .. })));
    // A snapshot handle that is no database name is never put into SQL.
    let rig = Rig::new();
    rig.data().snapshot_name = Some(String::from("x'); DROP TABLE t; --"));
    assert!(matches!(rig.open(&green()), Err(ReplicaError::Data { .. })));
    assert!(
        !rig.sandbox
            .execs()
            .iter()
            .any(|c| c.args.iter().any(|a| a.contains("DROP TABLE t")))
    );
}

/// A failing data step is `Data` with the step and the end of its stderr,
/// and no snapshot is loaded; a failing `CREATE DATABASE` likewise.
#[test]
fn failed_seed_leaves_no_snapshot() {
    let failing = edited(r#""--exit=0", "seed""#, r#""--exit=3", "seed""#);
    let rig = Rig::new();
    let got = rig.open(&failing);
    assert!(
        matches!(&got, Err(ReplicaError::Data { detail })
            if detail.contains("data.step[0]") && detail.contains("step said 3")),
        "{got:?}"
    );
    assert!(rig.data().loads.is_empty());
    assert_eq!(rig.sandbox.live_pods(), 0);
    let rig = Rig::knobs(|k| k.create_database_fails = true);
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Data { detail }) if detail.contains("permission denied")),
        "{got:?}"
    );
    assert!(rig.data().loads.is_empty());
    let rig = Rig::new();
    rig.data().load_fails = true;
    assert!(matches!(rig.open(&green()), Err(ReplicaError::Data { .. })));
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// A seed database that starts with the adapter's data prefix and `_` is
/// refused by `check` and by `prepare` before any pod: the data adapter's
/// own databases are `<prefix>_s<n>` and `<prefix>_c<n>`.
#[test]
fn seed_database_outside_the_data_prefix() {
    let rig = Rig::new();
    for seed in ["rp_seed", "rp_s1", "rp_"] {
        let config = edited(
            "seed_database = \"fake_seed\"",
            &format!("seed_database = \"{seed}\""),
        );
        assert!(
            matches!(rig.pods.check(&config), Err(ReplicaError::Config { detail })
                if detail.starts_with("data.seed_database")),
            "{seed}"
        );
        assert!(matches!(
            rig.prepare(&config),
            Err(ReplicaError::Config { .. })
        ));
    }
    for seed in ["rpseed", "r_p", "xrp_seed"] {
        let config = edited(
            "seed_database = \"fake_seed\"",
            &format!("seed_database = \"{seed}\""),
        );
        assert_eq!(rig.pods.check(&config), Ok(()), "{seed}");
    }
    assert_eq!(rig.sandbox.creates(), 0);
}

/// A copy handle that is no database name is removed and never put into a
/// URL.
#[test]
fn copy_name_must_be_a_database_name() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    rig.data().copy_name = Some(String::from("x?sslmode=disable"));
    let got = rig.pods.run_data(&pod, &run("r1"));
    assert!(matches!(got, Err(ReplicaError::Data { .. })), "{got:?}");
    assert_eq!(rig.data().removed, ["x?sslmode=disable"]);
}

// ----------------------------------------------------------------- seal

/// Nothing to seal (the discovery found nothing and no path is configured)
/// is `Prepare`, and the pod is destroyed.
#[test]
fn prepare_without_a_seal_refused() {
    let rig = Rig::knobs(|k| k.discovery = Vec::new());
    let got = rig.prepare(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Prepare { detail }) if detail.contains("nothing to seal")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.sandbox.live_layers(), 0);
}

/// A seal the sandbox refuses (a directory that holds tracked files, which
/// a later pod could not mount over) is `Prepare` with the sandbox's
/// detail, and the pod is destroyed.
#[test]
fn seal_refuses_tracked_directory() {
    let rig = Rig::knobs(|k| {
        k.seal_fails = Some(String::from("node_modules holds a file of the workspace"));
    });
    let got = rig.prepare(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Prepare { detail })
            if detail.contains("holds a file of the workspace")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// The discovery's output is read strictly: a bad name and a count past
/// the bound are `Prepare`; a discovered directory beneath a configured
/// path is an overlap, also `Prepare`; the same path twice is sealed once.
#[test]
fn discovery_results_are_checked() {
    let rig = Rig::knobs(|k| k.discovery = b"./a\nb/node_modules\0".to_vec());
    assert!(matches!(
        rig.prepare(&green()),
        Err(ReplicaError::Prepare { .. })
    ));
    let many: Vec<u8> = (0..1_025)
        .flat_map(|k| format!("./p{k}/node_modules\0").into_bytes())
        .collect();
    let rig = Rig::knobs(|k| k.discovery = many);
    assert!(matches!(
        rig.prepare(&green()),
        Err(ReplicaError::Prepare { .. })
    ));

    let tools = edited("paths = []", r#"paths = ["tools"]"#);
    let rig = Rig::knobs(|k| k.discovery = b"./tools/node_modules\0".to_vec());
    let got = rig.prepare(&tools);
    assert!(
        matches!(&got, Err(ReplicaError::Prepare { detail }) if detail.contains("lies beneath")),
        "{got:?}"
    );
    let same = edited("paths = []", r#"paths = ["node_modules"]"#);
    let rig = Rig::new();
    rig.prepare(&same).expect("prepare");
    assert!(
        rig.sandbox
            .calls()
            .iter()
            .any(|c| matches!(c, Call::Seal { paths, .. }
        if paths == &[RelativePath::parse("node_modules").expect("path")]))
    );
    // `discover` is matched as one name, never as a pattern.
    assert_eq!(readback::find_pattern("node_*"), "node_\\*");
}

// --------------------------------------------------------------- health

/// The health command runs every 500 ms from the first try: healthy on
/// the first try needs no sleep, on the third it opens; never healthy with
/// `health_ms` 1,500 runs the try at 1,500 ms and none after it, and is
/// `Unhealthy` with the count and the last output.
#[test]
fn health_polls_until_deadline() {
    let rig = Rig::new();
    rig.open(&green()).expect("open");
    assert_eq!(rig.sandbox.health_times(), [0]);
    assert_eq!(rig.timer.now(), 0);

    let rig = Rig::knobs(|k| k.health_ok_after = 2);
    rig.open(&green()).expect("open on the third try");
    assert_eq!(rig.sandbox.health_times(), [0, 500, 1000]);

    let rig = Rig::knobs(|k| k.health_ok_after = 100);
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Unhealthy { service, detail })
            if service == "postgres" && detail.starts_with("4 tries")
                && detail.contains("no response")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.health_times(), [0, 500, 1000, 1500]);
    assert_eq!(HEALTH_INTERVAL_MS, 500);
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// A health try that times out is a failed try, not the end of the wait.
#[test]
fn health_timeout_is_a_failed_try() {
    let rig = Rig::knobs(|k| {
        k.health_ok_after = 1;
        k.health_times_out = true;
    });
    rig.open(&green()).expect("healthy on the second try");
    assert_eq!(rig.sandbox.health_times(), [0, 500]);
    let health: Vec<_> = rig
        .sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Exec {
                command, limits, ..
            } if command.program == "/fake/health" => Some(limits),
            _ => None,
        })
        .collect();
    assert_eq!(health[0].wall_ms, 1_500);
}

// ---------------------------------------------------------------- tests

/// Before every suite command the report path is removed and after it the
/// report is read with `cat` in the first container: `rm`, the suite,
/// `cat`, for each suite in order.
#[test]
fn report_is_removed_before_every_suite() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    let before = rig.sandbox.execs().len();
    let report = rig
        .pods
        .test(&pod, &run("r1"), &Selection::Baseline)
        .expect("baseline");
    assert!(report.green, "{report:?}");
    let execs = rig.sandbox.execs();
    let programs: Vec<&str> = execs[before..].iter().map(|c| c.program.as_str()).collect();
    assert_eq!(programs, [RM, "/fake/runner", CAT, RM, "/fake/runner", CAT]);
    for c in &execs[before..] {
        assert_eq!(c.container, ContainerName::parse("app").expect("name"));
    }
    assert_eq!(execs[before].args, ["-f", "--", "/tmp/junit.xml"]);
    assert_eq!(execs[before + 2].args, ["--", "/tmp/junit.xml"]);
    let unit = &execs[before + 1];
    assert_eq!(
        unit.environment,
        [(
            String::from("DATABASE_URL"),
            String::from("postgresql://postgres@127.0.0.1:5432/rp_c2")
        )]
    );
    // An `rm` that fails is never followed by the suite.
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    rig.sandbox.set(|k| k.rm_fails = true);
    let got = rig.pods.test(&pod, &run("r1"), &Selection::Baseline);
    assert!(matches!(got, Err(ReplicaError::Failed { .. })), "{got:?}");
    assert!(
        !rig.sandbox
            .execs()
            .iter()
            .any(|c| c.program == "/fake/runner")
    );
}

/// A report of exactly `report_bytes` is read; one byte more fails `cat`'s
/// exec and is `NoReport` under exit 0, never a cut report.
#[test]
fn report_at_output_limit() {
    let sized = |bytes: u64| {
        with_suites(&suite(
            "unit",
            ".test.js",
            &format!(r#", "--pass=2", "--bytes={bytes}""#),
            "",
            2,
            true,
        ))
    };
    let rig = Rig::new();
    let pod = rig.open(&sized(65_536)).expect("open");
    let report = rig
        .pods
        .test(&pod, &run("r1"), &Selection::Baseline)
        .expect("a report at the bound");
    assert!(report.green, "{report:?}");
    // The read itself is bounded at `report_bytes`, so a larger report
    // never reaches the runner's memory whole.
    let reads: Vec<u64> = rig
        .sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Exec {
                command, limits, ..
            } if command.program == CAT => Some(limits.output_bytes),
            _ => None,
        })
        .collect();
    assert_eq!(reads, [65_536]);
    let rig = Rig::new();
    let pod = rig.open(&sized(65_537)).expect("open");
    let got = rig.pods.test(&pod, &run("r1"), &Selection::Baseline);
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { detail }) if detail.contains("report_bytes 65536")),
        "{got:?}"
    );
}

/// The baseline gets this architecture's exclusion arguments at its end,
/// and the other architecture's never; a single test gets none.
#[test]
fn baseline_takes_this_architectures_exclusions() {
    let config = edited(
        "min_passed = 2\n",
        "min_passed = 2\nexclude_amd64 = [\"--x86-only\"]\nexclude_arm64 = [\"--arm-only\"]\n",
    );
    for (platform, mine, other) in [
        ("linux/amd64", "--x86-only", "--arm-only"),
        ("linux/arm64", "--arm-only", "--x86-only"),
    ] {
        let rig = Rig::with(knobs(), FakeImages::default(), platform);
        let pod = rig.open(&config).expect("open");
        rig.pods
            .test(&pod, &run("r1"), &Selection::Baseline)
            .expect("baseline");
        rig.pods
            .test(&pod, &run("r1"), &single("a.test.js", "x"))
            .expect("single");
        let runners: Vec<_> = rig
            .sandbox
            .execs()
            .into_iter()
            .filter(|c| c.program == "/fake/runner")
            .collect();
        assert_eq!(runners[0].args.last().map(String::as_str), Some(mine));
        assert!(!runners[0].args.iter().any(|a| a == other));
        assert!(!runners[2].args.iter().any(|a| a == mine || a == other));
    }
}

/// A single test runs only the first matching suite's single command with
/// the file, the anchored name pattern and the run's data; a selection
/// that cannot run makes no copy and runs nothing.
#[test]
fn single_test_runs_its_suite() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    let report = rig
        .pods
        .test(&pod, &run("r1"), &single("b.int.js", "a (b) c"))
        .expect("single");
    assert!(report.green, "{report:?}");
    assert_eq!(report.runs[0].suite, "integration");
    let runner = rig
        .sandbox
        .execs()
        .into_iter()
        .find(|c| c.program == "/fake/runner")
        .expect("ran");
    assert_eq!(
        runner.args,
        [
            "--single",
            "b.int.js",
            "^a \\(b\\) c$",
            "--report=/tmp/junit.xml"
        ]
    );
    let before = rig.sandbox.execs().len();
    let got = rig.pods.test(&pod, &run("r9"), &single("a.py", "x"));
    assert!(
        matches!(got, Err(ReplicaError::Selection { .. })),
        "{got:?}"
    );
    let got = rig.pods.test(&pod, &run("r9"), &single("-a.test.js", "x"));
    assert!(
        matches!(got, Err(ReplicaError::Selection { .. })),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.execs().len(), before);
    assert_eq!(rig.data().copies.len(), 1);
}

/// A report of cases that name no file (Node's reporter, ADR-058 D6) is
/// the selected file's only when that file names exactly one path; with a
/// glob character in it the runner may have run other files, so it is
/// `Selection`.
#[test]
fn file_less_cases_need_a_file_without_glob_characters() {
    use crate::config::Tests;
    use crate::verdict::{GLOB_CHARACTERS, SuiteOutput, single as judge};
    let config = crate::load(&green(), &LoadPolicy::default()).expect("load");
    let tests: &Tests = &config.tests;
    let node = |name: &str| {
        format!(
            "<testsuites><testcase name=\"{name}\" time=\"0.1\" classname=\"test\"/></testsuites>"
        )
    };
    let output = |name: &str| SuiteOutput {
        suite: String::from("unit"),
        status: ExitStatus::Code(0),
        report: Some(node(name).into_bytes()),
        refusals: boneli_app::Refusals::none(),
    };
    let file = |f: &str| RelativePath::parse(f).expect("path");
    let got = judge(tests, &file("t/a.test.js"), "ok", output("ok")).expect("judged");
    assert!(got.green);
    assert_eq!(got.runs[0].cases[0].outcome, CaseOutcome::Passed);
    // A path never holds a backslash (`RelativePath` refuses it), so the
    // escape character needs no case of its own here.
    assert!(RelativePath::parse("t/a\\.test.js").is_err());
    for c in GLOB_CHARACTERS.into_iter().filter(|c| *c != '\\') {
        let f = format!("t/a{c}.test.js");
        let got = judge(tests, &file(&f), "ok", output("ok"));
        assert!(
            matches!(got, Err(ReplicaError::Selection { .. })),
            "{f}: {got:?}"
        );
    }
    // The name still has to be exactly the selected one.
    let got = judge(tests, &file("t/a.test.js"), "ok", output("other"));
    assert!(
        matches!(got, Err(ReplicaError::Selection { .. })),
        "{got:?}"
    );
}

/// The parts are checked: the data prefix, the shim path, the platform
/// and the user.
#[test]
fn parts_are_checked() {
    let build = |prefix: &str, shim: &str, platform: &str, user: u32| {
        ReplicaPods::<FakeImages, FakeSandbox, FakeData>::new(Parts {
            images: Arc::new(FakeImages::default()),
            sandbox: Arc::new(FakeSandbox::default()),
            data: Box::new(|_: &DataPlan| Err(String::from("unused"))),
            data_prefix: String::from(prefix),
            shim_path: String::from(shim),
            platform: String::from(platform),
            user,
            policy: LoadPolicy::default(),
        })
        .map(|_| ())
    };
    assert_eq!(build("rp", SHIM, "linux/amd64", 0), Ok(()));
    assert_eq!(build("rp", SHIM, "linux/arm64/v8", 999), Ok(()));
    assert_eq!(build("a234567890123456", SHIM, "linux/amd64", 0), Ok(()));
    for prefix in ["", "1a", "_a", "A", "a-b", "a2345678901234567"] {
        assert_eq!(
            build(prefix, SHIM, "linux/amd64", 0),
            Err(PartsProblem::DataPrefix),
            "{prefix}"
        );
    }
    assert_eq!(
        build("rp", "shim", "linux/amd64", 0),
        Err(PartsProblem::ShimPath)
    );
    assert_eq!(
        build("rp", SHIM, "linux/riscv64", 0),
        Err(PartsProblem::Platform)
    );
    assert_eq!(
        build("rp", SHIM, "linux/amd64", u32::MAX),
        Err(PartsProblem::User)
    );
}

// ------------------------------------------------------- review run 1

/// An image an operator exemption let in ends the `prepare` with `Prepare`
/// before any pod: ADR-032 S5 wants it on a record, and the `Replica`
/// port has nowhere to return one (ADR-058, D9). The images after it are
/// not pulled, and nothing is created or left behind.
#[test]
fn exempted_image_refused_at_prepare() {
    let rig = Rig::new();
    rig.images.exempt("library/node");
    let mut config = green();
    config.origin = ImageOrigin::Agent;
    let got = rig.prepare(&config);
    assert!(
        matches!(&got, Err(ReplicaError::Prepare { detail })
            if detail.contains("library/node@sha256:1111")
                && detail.contains("docker.io/library/")
                && detail.contains("exemption")),
        "{got:?}"
    );
    assert_eq!(rig.images.pulls().len(), 1);
    assert_eq!(rig.sandbox.creates(), 0);
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.sandbox.live_layers(), 0);
}

/// `open` pulls every image again, so an image the store evicted after
/// `prepare` is back before the pod is created; with the store forgetting
/// everything between the two the pod still opens.
#[test]
fn open_pulls_the_images_again() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    assert_eq!(rig.images.pulls().len(), 2);
    rig.images.forget_all();
    let pod = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new())
        .expect("open after an eviction");
    let pulls = rig.images.pulls();
    assert_eq!(pulls.len(), 4);
    assert_eq!(pulls[2..], pulls[..2]);
    rig.pods.close(&pod).expect("close");
    rig.pods.release(&prepared).expect("release");
}

/// A pull at `open` that hands out another root filesystem than at
/// `prepare`, or reports an exemption, is `Failed` before any pod is
/// created, and the prepared entry stays releasable.
#[test]
fn open_refuses_other_images_than_at_prepare() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    let creates = rig.sandbox.creates();
    rig.images.move_images();
    let got = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new());
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail })
            if detail.contains("rootfs:library/node:moved")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.creates(), creates);
    // The refused open gave its use back: the layer is released.
    rig.pods
        .release(&prepared)
        .expect("release after other root filesystems");
    assert_eq!(rig.sandbox.live_layers(), 0);

    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    let creates = rig.sandbox.creates();
    rig.images.exempt("library/postgres");
    let got = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new());
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail }) if detail.contains("exemption")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.creates(), creates);
    rig.pods.release(&prepared).expect("release");
    assert_eq!(rig.sandbox.live_layers(), 0);
}

/// An `open` whose pod cannot be created, and one that fails after the
/// pod exists, both give the layer back: `release` succeeds after them.
#[test]
fn failed_open_leaves_the_layer_releasable() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    rig.sandbox.set(|k| k.create_fails = true);
    let got = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new());
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail }) if detail.contains("creating the pod")),
        "{got:?}"
    );
    rig.pods
        .release(&prepared)
        .expect("release after a failed create");
    assert_eq!(rig.sandbox.live_layers(), 0);

    let rig = Rig::knobs(|k| k.health_ok_after = 100);
    let prepared = rig.prepare(&green()).expect("prepare");
    let got = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new());
    assert!(
        matches!(got, Err(ReplicaError::Unhealthy { .. })),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
    rig.pods
        .release(&prepared)
        .expect("release after a failed open");
    assert_eq!(rig.sandbox.live_layers(), 0);
}

/// A Prepare pod whose destroy fails after the seal gives the layer back:
/// no layer is left.
#[test]
fn failed_prepare_destroy_releases_the_layer() {
    let rig = Rig::knobs(|k| k.destroy_fails = true);
    let got = rig.prepare(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail })
            if detail.contains("destroying the Prepare pod")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.sandbox.live_layers(), 0);
}

/// A health try is bounded by 10 s also when `health_ms` is longer.
#[test]
fn health_try_capped_at_ten_seconds() {
    let rig = Rig::new();
    rig.open(&edited("health_ms = 1500", "health_ms = 30000"))
        .expect("open");
    let walls: Vec<u64> = rig
        .sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Exec {
                command, limits, ..
            } if command.program == "/fake/health" => Some(limits.wall_ms),
            _ => None,
        })
        .collect();
    assert_eq!(walls, [10_000]);
}

/// The sizing rule measures the file system of the data directory the
/// server reports, not `/tmp`: with the data on a small file system and
/// `/tmp` roomy the pod is `Data`, and no pod is left.
#[test]
fn sizing_measures_the_data_directory() {
    let rig = Rig::knobs(|k| {
        k.sizes = b"7532403|134217728|/dev/shm/pgdata\n".to_vec();
        k.stat_at = vec![(String::from("/dev/shm/pgdata"), b"16384 4096\n".to_vec())];
    });
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Data { detail })
            if detail.contains("/dev/shm/pgdata") && detail.contains("need 149282534")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
    let stat = rig
        .sandbox
        .execs()
        .into_iter()
        .find(|c| c.args.get(1).map(String::as_str) == Some(crate::pod::STAT_SCRIPT))
        .expect("the free-space read");
    assert_eq!(stat.args[2..], ["sh", "/dev/shm/pgdata"]);
    // A data directory the reader refuses ends the open before `stat`.
    let rig = Rig::knobs(|k| k.sizes = b"7532403|134217728|pgdata\n".to_vec());
    assert!(matches!(rig.open(&green()), Err(ReplicaError::Data { .. })));
    assert!(
        !rig.sandbox
            .execs()
            .iter()
            .any(|c| c.args.get(1).map(String::as_str) == Some(crate::pod::STAT_SCRIPT))
    );
}

/// The text of the sizing check's script measures the file system of its
/// argument: run on the host with `sh -c` as the adapter runs it in the
/// pod, `/proc` (procfs reports no free blocks) reads 0 free bytes and the
/// crate's own directory, on a file system with room, more. The fake pods
/// key on the constant and the real-pod fixture's data directory shares
/// `/tmp`'s file system, so neither would see a script that ignores `$1`.
#[test]
fn stat_script_measures_its_argument() {
    let free = |path: &str| {
        let out = std::process::Command::new("sh")
            .args(["-c", crate::pod::STAT_SCRIPT, "sh", path])
            .output()
            .expect("run sh");
        assert!(out.status.success(), "{path}: {out:?}");
        readback::free_bytes(&out.stdout).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    assert_eq!(free("/proc"), 0);
    let roomy = free(env!("CARGO_MANIFEST_DIR"));
    assert!(roomy > 0, "{roomy}");
}

/// A directory of the discovered name that the workspace carried before
/// the first prepare step stays workspace content: only what the steps
/// created is sealed.
#[test]
fn discovery_leaves_out_what_the_workspace_carried() {
    let rig = Rig::knobs(|k| {
        k.discovery_before = b"./test/fixtures/node_modules\0".to_vec();
        k.discovery = b"./node_modules\0./test/fixtures/node_modules\0".to_vec();
    });
    rig.prepare(&green()).expect("prepare");
    let seals: Vec<Vec<RelativePath>> = rig
        .sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Seal { paths, .. } => Some(paths),
            _ => None,
        })
        .collect();
    assert_eq!(
        seals,
        [vec![RelativePath::parse("node_modules").expect("path")]]
    );
    // Only carried directories: nothing to seal.
    let rig = Rig::knobs(|k| {
        k.discovery_before = b"./test/fixtures/node_modules\0".to_vec();
        k.discovery = b"./test/fixtures/node_modules\0".to_vec();
    });
    let got = rig.prepare(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Prepare { detail }) if detail.contains("nothing to seal")),
        "{got:?}"
    );
    // The first listing is read as strictly as the second.
    let rig = Rig::knobs(|k| k.discovery_before = b"./a\nb/node_modules\0".to_vec());
    assert!(matches!(
        rig.prepare(&green()),
        Err(ReplicaError::Prepare { .. })
    ));
    assert!(
        !rig.sandbox
            .execs()
            .iter()
            .any(|c| c.program == SHIM || c.program == "/fake/step")
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

// --------------------------------------------------- File (ADR-065, D1)

/// The `File` selection's command and report: the suite's single command
/// with the file and the match-all pattern of a configuration whose
/// single command sets `extra`.
fn file_rig(extra: &str) -> (Rig, ReplicaPodId) {
    let config = with_suites(&suite(
        "unit",
        ".test.js",
        r#", "--pass=2""#,
        extra,
        2,
        true,
    ));
    let rig = Rig::new();
    let pod = rig.open(&config).expect("open");
    (rig, pod)
}

/// A file runs the first matching suite's single command with the file
/// and [`MATCH_ALL`] as one whole argument each, and is green when every
/// case of it passed.
#[test]
fn file_selection_pattern_is_one_argument() {
    let (rig, pod) = file_rig(r#", "--cases=ppp""#);
    let report = rig
        .pods
        .test(&pod, &run("r1"), &file("t/a.test.js"))
        .expect("file");
    assert!(report.green, "{report:?}");
    assert_eq!(report.count(CaseOutcome::Passed), 3);
    assert_eq!(report.runs[0].suite, "unit");
    let runner = rig
        .sandbox
        .execs()
        .into_iter()
        .find(|c| c.program == "/fake/runner")
        .expect("ran");
    assert_eq!(
        runner.args,
        [
            "--cases=ppp",
            "--single",
            "t/a.test.js",
            MATCH_ALL,
            "--report=/tmp/junit.xml"
        ]
    );
    // Cal.diy's command rewrites every ` > ` of the pattern; the
    // match-all pattern holds none, so it reaches vitest as it is.
    let cal = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas/cal-diy.toml"),
    )
    .expect("the shipped configuration");
    let cal = crate::load(&operator(&cal), &LoadPolicy::default()).expect("loads");
    let (suite, values) =
        crate::verdict::file_test(&cal.tests, &path("packages/lib/a.test.ts")).expect("routed");
    assert_eq!(suite.name, "unit");
    let args: Vec<String> = suite
        .single
        .args
        .iter()
        .map(|a| a.render(&values).expect("rendered"))
        .collect();
    assert_eq!(args[3..5], ["packages/lib/a.test.ts", MATCH_ALL]);
    assert!(!MATCH_ALL.contains(" > "));
}

/// A failed or errored case anywhere in the file is no pass, the second
/// as much as the first, and neither is a skipped one.
#[test]
fn file_selection_failed_or_skipped_case_is_not_green() {
    for (cases, exit) in [
        ("pf", 1),
        ("fp", 1),
        ("ppe", 1),
        ("ps", 0),
        ("sp", 0),
        ("s", 0),
    ] {
        let (rig, pod) = file_rig(&format!(r#", "--cases={cases}", "--exit={exit}""#));
        let report = rig
            .pods
            .test(&pod, &run("r1"), &file("t/a.test.js"))
            .unwrap_or_else(|e| panic!("{cases}: {e}"));
        assert!(!report.green, "{cases}: {report:?}");
        assert_eq!(report.runs[0].cases.len(), cases.len(), "{cases}");
    }
    // Every case passed, and the runner still exited non-zero: no pass.
    let (rig, pod) = file_rig(r#", "--cases=pp", "--exit=2""#);
    let report = rig
        .pods
        .test(&pod, &run("r1"), &file("t/a.test.js"))
        .expect("file");
    assert!(!report.green, "{report:?}");
    // The failure code with no failed case: the exit and the report
    // disagree (ADR-058, D7).
    let (rig, pod) = file_rig(r#", "--cases=pp", "--exit=1""#);
    let got = rig.pods.test(&pod, &run("r1"), &file("t/a.test.js"));
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { detail }) if detail.contains("disagree")),
        "{got:?}"
    );
}

/// A report with no case is `Selection`, and so is one with a case of
/// another file: vitest's file filter is a substring match, so
/// `t/a.test.js` also runs `t/a.test.js.orig.test.js`.
#[test]
fn file_selection_needs_cases_of_the_file_only() {
    let (rig, pod) = file_rig("");
    let got = rig.pods.test(&pod, &run("r1"), &file("t/a.test.js"));
    assert!(
        matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains("no case")),
        "{got:?}"
    );
    let (rig, pod) = file_rig(r#", "--cases=p", "--also=t/xa.test.js""#);
    let got = rig.pods.test(&pod, &run("r1"), &file("t/a.test.js"));
    assert!(
        matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains("xa.test.js")),
        "{got:?}"
    );
}

/// A case of another file is `Selection` whatever its outcome, a skipped
/// one too; a case that names no file (Node's reporter) is the file's
/// only when the file holds no glob character (ADR-058, D6).
#[test]
fn file_selection_refuses_other_files_and_globbed_file_less_cases() {
    use crate::verdict::{GLOB_CHARACTERS, SuiteOutput, file as judge};
    let config = crate::load(&green(), &LoadPolicy::default()).expect("load");
    let tests = &config.tests;
    let vitest = |cases: &[(&str, &str, CaseOutcome)], exit: i32| SuiteOutput {
        suite: String::from("unit"),
        status: ExitStatus::Code(exit),
        report: Some(
            crate::junit::write_vitest_shape(
                &cases
                    .iter()
                    .map(|(f, n, o)| boneli_app::TestCase {
                        file: String::from(*f),
                        name: String::from(*n),
                        outcome: *o,
                    })
                    .collect::<Vec<_>>(),
            )
            .into_bytes(),
        ),
        refusals: boneli_app::Refusals::none(),
    };
    let mine = ("t/a.test.js", "x", CaseOutcome::Passed);
    for (other, exit) in [
        (("t/a.test.jsx", "x", CaseOutcome::Passed), 0),
        (("t/a.test.jsx", "x", CaseOutcome::Skipped), 0),
        (("other/t/a.test.js", "x", CaseOutcome::Failed), 1),
        (("T/a.test.js", "x", CaseOutcome::Errored), 1),
    ] {
        let got = judge(tests, &path("t/a.test.js"), vitest(&[mine, other], exit));
        assert!(
            matches!(&got, Err(ReplicaError::Selection { .. })),
            "{other:?}: {got:?}"
        );
    }
    let ok = judge(tests, &path("t/a.test.js"), vitest(&[mine, mine], 0)).expect("judged");
    assert!(ok.green, "{ok:?}");
    let node = SuiteOutput {
        suite: String::from("unit"),
        status: ExitStatus::Code(0),
        report: Some(
            b"<testsuites><testcase name=\"x\" time=\"0.1\" classname=\"test\"/></testsuites>"
                .to_vec(),
        ),
        refusals: boneli_app::Refusals::none(),
    };
    let got = judge(tests, &path("t/a.test.js"), node.clone()).expect("judged");
    assert!(got.green, "{got:?}");
    for c in GLOB_CHARACTERS.into_iter().filter(|c| *c != '\\') {
        let f = format!("t/a{c}.test.js");
        let got = judge(tests, &path(&f), node.clone());
        assert!(
            matches!(&got, Err(ReplicaError::Selection { .. })),
            "{f}: {got:?}"
        );
    }
}

/// A case named after the selected file that did not fail is the
/// runner's own case, no test (ADR-065, D1): Node 22 writes it, passed,
/// with exit 0, for a file that registers no test and for one that calls
/// `process.exit(0)` before its tests report. Such a report is
/// `Selection`, alone or next to passed cases, under the file's name as
/// given or under `/workspace/`. A failed case named after the file (a
/// file that does not load) stays a failed case.
#[test]
fn file_level_case_is_no_pass() {
    use crate::verdict::{SuiteOutput, file as judge};
    let config = crate::load(&green(), &LoadPolicy::default()).expect("load");
    let tests = &config.tests;
    let node = |cases: &str, exit: i32| SuiteOutput {
        suite: String::from("unit"),
        status: ExitStatus::Code(exit),
        report: Some(format!("<testsuites>{cases}</testsuites>").into_bytes()),
        refusals: boneli_app::Refusals::none(),
    };
    // Node 22's report of `process.exit(0)` inside the second of three
    // tests, as written (the first passed case is not reported).
    let exit0 = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<testsuites>\n\t\
                 <testcase name=\"t/exit.test.js\" time=\"0.325813\" classname=\"test\"/>\n\t\
                 <!-- tests 1 -->\n\t<!-- pass 1 -->\n\t<!-- fail 0 -->\n</testsuites>\n";
    let got = judge(
        tests,
        &path("t/exit.test.js"),
        SuiteOutput {
            suite: String::from("unit"),
            status: ExitStatus::Code(0),
            report: Some(exit0.as_bytes().to_vec()),
            refusals: boneli_app::Refusals::none(),
        },
    );
    assert!(
        matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains("named after the file")),
        "{got:?}"
    );
    let own = r#"<testcase name="t/a.test.js" time="0.1" classname="test"/>"#;
    let at = r#"<testcase name="/workspace/t/a.test.js" time="0.1" classname="test"/>"#;
    let test = r#"<testcase name="x" time="0.1" classname="test"/>"#;
    let skipped = r#"<testcase name="t/a.test.js" time="0" classname="test"><skipped/></testcase>"#;
    for cases in [
        own.to_owned(),
        at.to_owned(),
        format!("{test}{own}"),
        format!("{own}{test}"),
        skipped.to_owned(),
    ] {
        let got = judge(tests, &path("t/a.test.js"), node(&cases, 0));
        assert!(
            matches!(&got, Err(ReplicaError::Selection { .. })),
            "{cases}: {got:?}"
        );
    }
    // Node names the file as its working directory sees it (review of
    // #17's part 1, Node 22.22.2): from a subdirectory, from above, or
    // relative to a package. Each is the runner's own case.
    for name in ["../t/a.test.js", "../../p/t/a.test.js", "a.test.js"] {
        let case = format!(r#"<testcase name="{name}" time="0.1" classname="test"/>"#);
        let got = judge(tests, &path("t/a.test.js"), node(&case, 0));
        assert!(
            matches!(&got, Err(ReplicaError::Selection { .. })),
            "{name}: {got:?}"
        );
    }
    // Another file's name is a test name like any other, and so is one
    // that shares the file's tail without a `/` before it.
    for name in ["t/a.test.jsx", "xt/a.test.js", "ba.test.js"] {
        let case = format!(r#"<testcase name="{name}" time="0.1" classname="test"/>"#);
        let got = judge(tests, &path("t/a.test.js"), node(&case, 0)).expect("judged");
        assert!(got.green, "{name}: {got:?}");
    }
    // A file that does not load: one failed case named after it, judged.
    let failed = r#"<testcase name="t/a.test.js" time="1" classname="test"><failure message="test failed"/></testcase>"#;
    let got = judge(tests, &path("t/a.test.js"), node(failed, 1)).expect("judged");
    assert!(!got.green, "{got:?}");
    assert_eq!(got.count(CaseOutcome::Failed), 1, "{got:?}");
    // Through the pod: the fake runner's `n` case.
    let (rig, pod) = file_rig(r#", "--cases=pn""#);
    let got = rig.pods.test(&pod, &run("r1"), &file("t/a.test.js"));
    assert!(
        matches!(&got, Err(ReplicaError::Selection { .. })),
        "{got:?}"
    );
}

/// A test that never reports is beyond one report (ADR-065, D1): Node
/// 22.22.2 and 24.23.0 report a file whose second test calls
/// `process.exit(0)` after an `await` as its first test alone, passed,
/// with exit 0, so `verdict::file` is green. Compared with the base run of
/// the same file through `TestReport::not_passed_from`, the vanished test
/// is found. The reports are the review's, byte for byte.
#[test]
fn async_exit_is_green_alone_and_found_against_the_base() {
    use crate::verdict::{SuiteOutput, file as judge};
    let config = crate::load(&green(), &LoadPolicy::default()).expect("load");
    let tests = &config.tests;
    let out = |xml: &str, exit: i32| SuiteOutput {
        suite: String::from("unit"),
        status: ExitStatus::Code(exit),
        report: Some(xml.as_bytes().to_vec()),
        refusals: boneli_app::Refusals::none(),
    };
    let a = path("t/a.test.js");
    for (base, fix) in [
        (
            r#"<testsuites><testcase name="passes" classname="test"/><testcase name="repro" classname="test"><failure message="x"/></testcase></testsuites>"#,
            r#"<testsuites><testcase name="passes" classname="test"/></testsuites>"#,
        ),
        (
            r#"<testsuites><testcase name="passes" classname="test" file="/workspace/t/a.test.js"/><testcase name="repro" classname="test" file="/workspace/t/a.test.js"><failure message="x"/></testcase></testsuites>"#,
            r#"<testsuites><testcase name="passes" classname="test" file="/workspace/t/a.test.js"/></testsuites>"#,
        ),
    ] {
        let base = judge(tests, &a, out(base, 1)).expect("base judged");
        assert!(!base.green, "{base:?}");
        let fix = judge(tests, &a, out(fix, 0)).expect("fix judged");
        assert!(
            fix.green,
            "one report cannot see the vanished test: {fix:?}"
        );
        let missing = fix.not_passed_from(&base);
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert_eq!(missing[0].1.name, "repro");
    }
}

/// Node's report drops describe titles (review of #17's part 1, Node
/// 22.22.2): `it('handles input')` under the describe blocks `parser` and
/// `writer` is one name twice. On base the second fails; on base plus fix
/// it exits after an `await`, and only the first reports. `verdict::file`
/// is green, and only a count of each name finds the vanished one. The
/// reports are the review's, with the stack's path and the host name
/// replaced.
#[test]
fn a_vanished_duplicate_name_is_found_by_count() {
    use crate::verdict::{SuiteOutput, file as judge};
    let config = crate::load(&green(), &LoadPolicy::default()).expect("load");
    let out = |xml: &str, exit: i32| SuiteOutput {
        suite: String::from("unit"),
        status: ExitStatus::Code(exit),
        report: Some(xml.as_bytes().to_vec()),
        refusals: boneli_app::Refusals::none(),
    };
    let a = path("t/a.test.js");
    let base = judge(&config.tests, &a, out(BASE, 1)).expect("base judged");
    assert!(!base.green, "{base:?}");
    assert_eq!(base.runs[0].cases.len(), 2, "{base:?}");
    let fix = judge(&config.tests, &a, out(FIX, 0)).expect("fix judged");
    assert!(
        fix.green,
        "one report cannot see the vanished test: {fix:?}"
    );
    let missing = fix.not_passed_from(&base);
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert_eq!(missing[0].1.name, "handles input");
    assert_eq!(
        missing[0].1.outcome,
        CaseOutcome::Failed,
        "the second occurrence"
    );
    const BASE: &str = r##"<?xml version="1.0" encoding="utf-8"?>
<testsuites>
	<testsuite name="parser" time="0.003123" disabled="0" errors="0" tests="1" failures="0" skipped="0" hostname="app">
		<testcase name="handles input" time="0.001291" classname="test"/>
	</testsuite>
	<testsuite name="writer" time="0.002507" disabled="0" errors="0" tests="1" failures="1" skipped="0" hostname="app">
		<testcase name="handles input" time="0.002209" classname="test" failure="Expected values to be strictly equal:1 !== 2">
			<failure type="testCodeFailure" message="Expected values to be strictly equal:1 !== 2">
Error [ERR_TEST_FAILURE]: Expected values to be strictly equal:

1 !== 2

    at async Promise.all (index 0) {
  code: 'ERR_TEST_FAILURE',
  failureType: 'testCodeFailure',
  cause: AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:
  
  1 !== 2
  
      at TestContext.&lt;anonymous> (/workspace/t/a.test.js:4:81)
      at async Test.run (node:internal/test_runner/test:1054:7)
      at async Promise.all (index 0)
      at async Suite.run (node:internal/test_runner/test:1442:7)
      at async Test.processPendingSubtests (node:internal/test_runner/test:744:7) {
    generatedMessage: true,
    code: 'ERR_ASSERTION',
    actual: 1,
    expected: 2,
    operator: 'strictEqual',
    diff: 'simple'
  }
}
			</failure>
		</testcase>
	</testsuite>
	<!-- tests 2 -->
	<!-- suites 2 -->
	<!-- pass 1 -->
	<!-- fail 1 -->
	<!-- cancelled 0 -->
	<!-- skipped 0 -->
	<!-- todo 0 -->
	<!-- duration_ms 348.594729 -->
</testsuites>
"##;
    const FIX: &str = r##"<?xml version="1.0" encoding="utf-8"?>
<testsuites>
	<testsuite name="parser" time="0.003131" disabled="0" errors="0" tests="1" failures="0" skipped="0" hostname="app">
		<testcase name="handles input" time="0.001250" classname="test"/>
	</testsuite>
	<!-- tests 1 -->
	<!-- suites 1 -->
	<!-- pass 1 -->
	<!-- fail 0 -->
	<!-- cancelled 0 -->
	<!-- skipped 0 -->
	<!-- todo 0 -->
	<!-- duration_ms 398.231539 -->
</testsuites>
"##;
}

/// A file no suite takes, or one that starts with `-`, is `Selection`
/// before anything runs: no command and no copy of the data.
#[test]
fn file_selection_checked_before_the_copy() {
    let (rig, pod) = file_rig(r#", "--cases=p""#);
    for f in ["t/a.py", "-a.test.js", "t/a.test.js.bak"] {
        let got = rig.pods.test(&pod, &run("r1"), &file(f));
        assert!(
            matches!(got, Err(ReplicaError::Selection { .. })),
            "{f}: {got:?}"
        );
    }
    assert!(
        !rig.sandbox
            .execs()
            .iter()
            .any(|c| c.program == "/fake/runner")
    );
    assert_eq!(rig.data().copies.len(), 0);
}

/// `runner_paths` of a prepared layer: the declared paths, then those its
/// suite commands name; unknown once released.
#[test]
fn runner_paths_of_a_prepared_layer() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    assert_eq!(
        rig.pods.runner_paths(&prepared),
        Ok(vec![path("setup/fake.js"), path("fake.config.js")])
    );
    rig.pods.release(&prepared).expect("release");
    assert_eq!(
        rig.pods.runner_paths(&prepared),
        Err(ReplicaError::UnknownPrepared)
    );
}
