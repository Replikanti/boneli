//! The pod adapter on fake pods (#13, part 3): the `Replica` contract, the
//! command sequence it sends, and the edge cases of what it reads back.

use std::sync::{Arc, Mutex, PoisonError};

use boneli_app::contract;
use boneli_app::{
    Broker, BrokerName, CODE_CHECK_TAIL_BYTES, CaseOutcome, CatalogueImage, CheckCommand,
    CodeCheck, CodeCheckOutcome, CodeCheckRun, ContainerName, ExcludedFiles, ExitStatus,
    FaultOrigin, ImageExemption, ImageOrigin, ImageRef, Limits, Phase, PodLimits, ProbeFile,
    PulledExemption, RelativePath, Replica, ReplicaConfig, ReplicaError, ReplicaPodId, Selection,
    TALLY_BROKER, WorkspaceBytes,
};
use boneli_domain::RunId;

use crate::artifact::ArtifactTimeouts;
use crate::fake::{
    Call, DATA_DIRECTORY_LINE, DataLog, FakeData, FakeImages, FakeSandbox, FakeTimer, Knobs,
    RESET_PLANTED_NAME, ROOMY_STAT, SHELL, SHIM, SMALL_SIZES,
};
use crate::fake_http::{FakeHttp, Reply, Shared};
use crate::pod::{
    AgentExtra, ArtifactFetch, CAT, DataAdapter, DataPlan, EGRESS_BROKER, FIND, HEALTH_INTERVAL_MS,
    NOT_REGULAR, PROBE_APPEND, PROBE_CREATE, PROBE_LOOK, PROBE_LOOK_ABSENT, PROBE_NOT_LEFT,
    PROBE_REMOVE, PROBE_ROOT, PROBE_START, Parts, PartsProblem, READ_REGULAR, RESET_NAME,
    RESET_SCRIPT, RM, ReplicaPods, SMALL_OUTPUT_BYTES, TOOL_WALL_MS,
};
use crate::server_lock::{self, DATA_DIRECTORY, LOCK_SCRIPT};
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
postgresql = { bin = "/usr/lib/postgresql/17/bin", max_wal_size = "128MB" }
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
max_live_copies = 3

[[data.step]]
container = "app"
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

/// [`green`] with the unit suite excluding two files on amd64 and one on
/// arm64, and the live copies that takes (#17, ADR-065 D7 and D8).
fn excluding() -> ReplicaConfig {
    let head = HEAD.replacen("max_live_copies = 3", "max_live_copies = 5", 1);
    operator(&format!(
        "{head}{}",
        green_suites().replacen(
            "min_passed = 2\n",
            "min_passed = 2\n\
             exclude_amd64 = [\"--exclude\", \"x.test.js\", \"--exclude\", \"y.test.js\"]\n\
             excluded_files_amd64 = [\"x.test.js\", \"y.test.js\"]\n\
             exclude_arm64 = [\"--exclude\", \"z.test.js\"]\n\
             excluded_files_arm64 = [\"z.test.js\"]\n",
            1,
        )
    ))
}

/// The files the suite of [`with_part`] can run: the two its part lists
/// and one more.
const PART_SUITE: &str = "part/a.test.js,part/b.test.js,part/c.test.js";

/// [`HEAD`] with one suite whose runner knows the files `all` and whose
/// declared part is `part/a.test.js` and `part/b.test.js` (ADR-125, D1).
fn with_part(all: &str, min: u64) -> ReplicaConfig {
    let text = suite(
        "unit",
        ".test.js",
        &format!(r#", "--all={all}""#),
        r#", "--cases=p""#,
        min,
        true,
    );
    with_suites(&text.replacen(
        "wall_ms = 60000\n",
        "baseline_files = [\"part/a.test.js\", \"part/b.test.js\"]\nwall_ms = 60000\n",
        1,
    ))
}

/// [`green`] with an exclusion argument of its own on each architecture
/// in the unit suite, the file each keeps out, and the live copies that
/// takes (ADR-065, D7 and D8).
fn per_arch_exclusions() -> ReplicaConfig {
    let head = HEAD.replacen("max_live_copies = 3", "max_live_copies = 4", 1);
    operator(&format!(
        "{head}{}",
        green_suites().replacen(
            "min_passed = 2\n",
            "min_passed = 2\nexclude_amd64 = [\"--x86-only\"]\nexclude_arm64 = [\"--arm-only\"]\n\
             excluded_files_amd64 = [\"x86.test.js\"]\nexcluded_files_arm64 = [\"arm.test.js\"]\n",
            1,
        )
    ))
}

/// [`green`] with `from` replaced once.
fn edited(from: &str, to: &str) -> ReplicaConfig {
    let text = format!("{HEAD}{}", green_suites());
    assert!(text.contains(from), "{from}");
    operator(&text.replacen(from, to, 1))
}

/// [`HEAD`]'s declared server (ADR-097, D1).
const DECLARED: &str =
    "postgresql = { bin = \"/usr/lib/postgresql/17/bin\", max_wal_size = \"128MB\" }\n";

/// The same service as the configuration's own commands, which only a
/// plain `Agent` pod opens with (ADR-097, D3).
const FREE_FORM: &str = "start = [\"/fake/postgres\", \"-c\", \"max_wal_size=128MB\"]\n\
health = [\"/fake/health\"]\n";

/// `text` with its declared server as a free-form service.
fn free_form(text: &str) -> String {
    assert!(text.contains(DECLARED), "the fixture's declared server");
    text.replacen(DECLARED, FREE_FORM, 1)
}

/// [`edited`] on [`free_form`]'s text: the service, the data or both
/// moved where a declared server cannot be.
fn edited_free(from: &str, to: &str) -> ReplicaConfig {
    let text = free_form(&format!("{HEAD}{}", green_suites()));
    assert!(text.contains(from), "{from}");
    operator(&text.replacen(from, to, 1))
}

/// A health try: the fake's own, or a declared server's `pg_isready`.
fn is_health(program: &str) -> bool {
    program == "/fake/health" || program.ends_with("/pg_isready")
}

fn knobs() -> Knobs {
    Knobs {
        discovery: b"./node_modules\0".to_vec(),
        sizes: SMALL_SIZES.to_vec(),
        stat: ROOMY_STAT.to_vec(),
        data_directory: DATA_DIRECTORY_LINE.to_vec(),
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
    http: Arc<FakeHttp>,
}

impl Rig {
    fn with(knobs: Knobs, images: FakeImages, platform: &str) -> Rig {
        Rig::fetching(knobs, images, platform, Some(ArtifactTimeouts::default()))
    }

    /// A rig whose adapter fetches artifacts from [`Rig::http`] under
    /// `timeouts`, or fetches none.
    fn fetching(
        knobs: Knobs,
        images: FakeImages,
        platform: &str,
        timeouts: Option<ArtifactTimeouts>,
    ) -> Rig {
        let http = Arc::new(FakeHttp::new());
        let artifacts = timeouts.map(|timeouts| ArtifactFetch {
            dial: Box::new(Shared(Arc::clone(&http))),
            timeouts,
        });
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
            policy: policy(),
            artifacts,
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
            http,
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
        self.report(config).result
    }

    /// The whole report of a `prepare` with the egress broker.
    fn report(&self, config: &ReplicaConfig) -> boneli_app::PrepareReport {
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

/// An image of [`HEAD`], or one at `digit` repeated as its digest.
fn image(name: &str, digit: char) -> CatalogueImage {
    CatalogueImage {
        image: format!("library/{name}"),
        digest: format!("sha256:{}", digit.to_string().repeat(64)),
    }
}

/// The pod limits of [`HEAD`], both pods' alike.
fn head_limits() -> PodLimits {
    PodLimits {
        memory_bytes: 1_073_741_824,
        processes: 64,
        cpu_millis: 1000,
        workspace_bytes: 67_108_864,
        workspace_inodes: 10_000,
        tmp_bytes: 67_108_864,
        shm_bytes: 67_108_864,
    }
}

/// The rig's policy: exactly [`HEAD`]'s images, egress host, pod limits
/// and largest command bounds, so [`green`] passes the agent rules at
/// every maximum (ADR-072, D2).
fn policy() -> LoadPolicy {
    LoadPolicy::new(
        &["registry.npmjs.org:443"],
        &[image("node", '1'), image("postgres", '2')],
        head_limits(),
        Limits {
            wall_ms: 60_000,
            output_bytes: 65_536,
        },
    )
    .expect("a policy")
}

/// [`green`] as an agent wrote it.
fn agent_green() -> ReplicaConfig {
    ReplicaConfig {
        origin: ImageOrigin::Agent,
        ..green()
    }
}

/// What a prepare of [`agent_green`] reports when the store lets
/// `library/node` in through `registry` + `scope`.
fn node_exemption(registry: &str, scope: &str) -> PulledExemption {
    let node = image("node", '1');
    PulledExemption {
        container: ContainerName::parse("app").expect("a name"),
        image: node.image,
        digest: node.digest,
        exemption: ImageExemption {
            registry: String::from(registry),
            scope: String::from(scope),
        },
    }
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
    let images = FakeImages::default();
    images.exempt("library/node");
    contract::replica::Replicas {
        adapter: Rig::with(probe_knobs(), images, "linux/amd64").pods,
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
        with_artifact: with_artifact_entries(&artifact_entry(
            "skia",
            "/tmp/skia.gz",
            Some(("/a/x64.gz", &asset(1000, 1))),
            Some(("/a/arm64.gz", &asset(1000, 2))),
        )),
        agent: agent_green(),
        agent_exemptions: vec![node_exemption("docker.io", "library/")],
        agent_failing: ReplicaConfig {
            origin: ImageOrigin::Agent,
            ..edited(r#""--exit=0", "engines""#, r#""--exit=1", "engines""#)
        },
        outside_catalogue: edited(&image("node", '1').digest, &image("node", '3').digest),
        outside_image: image("node", '3'),
        outside_egress: edited(
            r#"egress = ["registry.npmjs.org:443"]"#,
            r#"egress = ["registry.npmjs.org:443", "example.org:443"]"#,
        ),
        over_pod: edited("processes = 64", "processes = 65"),
        over_command: edited("wall_ms = 60000", "wall_ms = 60001"),
        with_exclusion: excluding(),
        with_part: with_part(PART_SUITE, 2),
        part_files: vec![path("part/a.test.js"), path("part/b.test.js")],
        part_outside: file("part/c.test.js"),
        part_foreign: with_part(&format!("{PART_SUITE},x/part/a.test.js"), 2),
        part_missing: with_part("part/a.test.js,part/c.test.js", 1),
        part_skipped: with_part(&format!(r#"{PART_SUITE}", "--skips=part/b.test.js"#), 1),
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
        file_failure: with_suites(&unit(
            r#", "--pass=2""#,
            r#", "--node", "--outcome=unhandled""#,
            2,
        )),
        file_failure_single: single("u.test.js", "rejects"),
        min_passed: 3,
        max_live_copies: 3,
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
        excluded_files: vec![ExcludedFiles {
            suite: String::from("unit"),
            files: vec![path("x.test.js"), path("y.test.js")],
        }],
        planted_failure: (
            path("boneli-plant.test.js"),
            b"pass boneli plant pass\nfail boneli plant fail\n".to_vec(),
        ),
        with_checks: with_checks(),
        typecheck_failure_exit: 2,
        broken_check: with_check_tables(&check_table("lint", "\"--exit=7\"", 1)),
        with_checks_runner_paths: vec![
            path("setup/fake.js"),
            path("fake.config.js"),
            path("biome.json"),
            path("tsconfig.json"),
        ],
        checks_first: checks_first(),
        checks_first_commands: vec![
            CheckCommand {
                check: CodeCheck::Lint,
                after_setup: false,
                run: vec![String::from("/fake/check"), String::from("--exit=0")],
                config_paths: vec![path("biome.json")],
            },
            CheckCommand {
                check: CodeCheck::Typecheck,
                after_setup: true,
                run: vec![
                    String::from("/fake/check"),
                    String::from("--exit=0"),
                    String::from("/workspace/tsconfig.json"),
                ],
                config_paths: vec![path("biome.json")],
            },
        ],
        agent_checks: with_check_tables(&check_table("lint", "\"--exit=0\"", 1)),
        // One millisecond over the policy's `max_command.wall_ms` of 60 s.
        agent_check_over_command: with_check_tables(
            &check_table("lint", "\"--exit=0\"", 1).replacen(
                "wall_ms = 30000",
                "wall_ms = 60001",
                1,
            ),
        ),
        probe_config: probe_config(),
        lint_plants: probe_files("lint-finding"),
        type_plants: probe_files("type-finding"),
        probe_after_only: probe_after_only(),
        probe_unguarded: probe_config_after(&[], &[]),
        findings_workspace: WorkspaceBytes::new(
            b"boneli-workspace 1\nlint-finding\ntype-finding\n".to_vec(),
        ),
        setup_rewrites: setup_rewrites(),
        rewritten: probe_file("src/gen.ts", "type-finding"),
        removed: probe_file("src/old.ts", "type-finding"),
        kept: probe_file("src/a.ts", "type-finding"),
        absent_lint: absent_file(PROBE_ABSENT, "lint-finding"),
        absent_type: absent_file(PROBE_ABSENT, "type-finding"),
        made: absent_file(PROBE_MADE, "type-finding"),
        probe_naming: probe_naming(0),
        probe_naming_long: probe_naming(CODE_CHECK_TAIL_BYTES + 1),
        named_files: vec![
            probe_file("src/a.ts", "lint-finding"),
            probe_file("src/gen.ts", "lint-finding"),
        ],
        unnamed_file: probe_file("src/old.ts", "lint-finding"),
        checks_before_setup_failing: {
            let head = HEAD.replacen(r#""--exit=0", "setup-1""#, r#""--exit=4", "setup-1""#, 1);
            assert_ne!(head, HEAD, "the fixture has no setup-1 step");
            operator(&format!(
                "{head}{}{}",
                green_suites(),
                check_table_at("lint", "\"--exit=0\"", 1, false)
            ))
        },
        setup_failing: with_head_checks(&HEAD.replacen(
            r#""--exit=0", "setup-1""#,
            r#""--exit=4", "setup-1""#,
            1,
        )),
        data_failing: with_head_checks(&HEAD.replacen(
            r#""--exit=0", "seed""#,
            r#""--exit=3", "seed""#,
            1,
        )),
        open_scratch: open_scratch(),
        stuck_scratch: stuck_scratch(),
        skips: skips(),
        skips_listing: vec![
            boneli_app::SkippedNode {
                path: boneli_app::TreePath::parse(b"skips/e.p").expect("a tree path"),
                kind: boneli_app::SkippedKind::Fifo,
            },
            boneli_app::SkippedNode {
                path: boneli_app::TreePath::parse(b"skips/e").expect("a tree path"),
                kind: boneli_app::SkippedKind::EmptyDirectory,
            },
        ],
    }
}

/// The files the open of [`open_scratch`] writes outside the workspace:
/// setup's, then the data step's, each in `/tmp`, `HOME` and `/dev/shm`.
const SCRATCH_SETUP: [&str; 3] = ["/tmp/setup", "/tmp/home/setup", "/dev/shm/setup"];
const SCRATCH_DATA: [&str; 3] = ["/tmp/data", "/tmp/home/data", "/dev/shm/data"];

/// [`HEAD`] whose open writes outside the workspace (#299, ADR-086): the
/// first setup step makes `HOME` (`/tmp/home`) and writes
/// [`SCRATCH_SETUP`], the data step runs in the first container and
/// writes [`SCRATCH_DATA`]; a lint before setup writes `/tmp/lint-cache`
/// and is clean, a typecheck after setup reports findings (exit 2) when
/// any file is in `/tmp` or `/dev/shm`; and one suite per sub-check of
/// `verify-runs-see-no-open-scratch`, each with `HOME` and failing a case
/// on what it names.
fn open_scratch() -> ReplicaConfig {
    let setup = r#""--exit=0", "setup-1""#;
    let seed = "container = \"app\"\nrun = [\"/fake/step\", \"--exit=0\", \"seed\"";
    assert!(
        HEAD.contains(setup) && HEAD.contains(seed),
        "the fixture's steps"
    );
    let head = HEAD
        .replacen(
            setup,
            &format!(
                r#""--exit=0", "--scratch-dir=/tmp/home", "--scratch={}", "setup-1""#,
                SCRATCH_SETUP.join(",")
            ),
            1,
        )
        .replacen(
            seed,
            &format!(
                "container = \"app\"\nrun = [\"/fake/step\", \"--exit=0\", \"--scratch={}\", \"seed\"",
                SCRATCH_DATA.join(",")
            ),
            1,
        );
    let suites: String = [
        (
            "tmp",
            format!(
                r#", "--fails-on={},{}""#,
                SCRATCH_SETUP[0], SCRATCH_SETUP[1]
            ),
        ),
        ("shm", format!(r#", "--fails-on={}""#, SCRATCH_SETUP[2])),
        (
            "data",
            format!(r#", "--fails-on={}""#, SCRATCH_DATA.join(",")),
        ),
        ("home", String::from(r#", "--needs-dir=/tmp/home""#)),
    ]
    .iter()
    .map(|(name, reads)| {
        suite(
            name,
            &format!(".{name}.js"),
            &format!(r#", "--pass=1"{reads}"#),
            "",
            1,
            true,
        )
        .replacen(
            r#"environment = { DATABASE_URL = "{database_url}" }"#,
            r#"environment = { DATABASE_URL = "{database_url}", HOME = "/tmp/home" }"#,
            1,
        )
    })
    .collect();
    operator(&format!(
        "{head}{suites}{}{}",
        check_table_at(
            "lint",
            "\"--exit=0\", \"--scratch=/tmp/lint-cache\"",
            1,
            false
        ),
        check_table_at(
            "typecheck",
            "\"--exit=0\", \"--scratch-findings=2\"",
            2,
            true
        )
    ))
}

/// [`green`] whose first setup step leaves an entry in `/tmp` that no
/// reset removes (#299, ADR-086).
fn stuck_scratch() -> ReplicaConfig {
    edited(
        r#""--exit=0", "setup-1""#,
        r#""--exit=0", "--stuck-scratch", "setup-1""#,
    )
}

/// [`green`] with a first setup step that leaves an empty directory
/// `skips/e` and a FIFO `skips/e.p` in the workspace, which the export
/// skips and `export_with_skipped` lists (ADR-089).
fn skips() -> ReplicaConfig {
    let head = HEAD.replacen(
        r#""--exit=0", "setup-1""#,
        r#""--exit=0", "--skip=dir:skips/e", "--skip=fifo:skips/e.p", "setup-1""#,
        1,
    );
    assert_ne!(head, HEAD, "the fixture has no setup-1 step");
    operator(&format!("{head}{}", green_suites()))
}

/// [`probe_config_after`] with a first setup step that fails when it sees
/// either finding, or when the file of [`probe_files`] does not hold
/// exactly its base bytes: a build that compiles or lints the tree
/// (ADR-080, D3).
fn probe_config() -> ReplicaConfig {
    probe_config_after(&PROBE_GUARD, &[])
}

/// The first setup step's arguments of [`probe_config`].
const PROBE_GUARD: [&str; 2] = [
    "--fail-when=lint-finding,type-finding",
    "--needs=src/a.ts:export const a = 1;",
];

/// [`probe_config`] with the lint after setup too.
fn probe_after_only() -> ReplicaConfig {
    probe_config_at(&PROBE_GUARD, &[], true)
}

/// [`probe_config_after`] with a setup that writes other bytes into
/// `src/gen.ts` and removes `src/old.ts` (ADR-080, D3), and makes
/// [`PROBE_MADE`] (#314, ADR-091 D1).
fn setup_rewrites() -> ReplicaConfig {
    probe_config_after(
        &["--write=src/gen.ts:generated"],
        &["--remove=src/old.ts", "--write=src/made/new.ts:generated"],
    )
}

/// [`green`] with a lint before setup that exits 1 on a workspace holding
/// `lint-finding`, a typecheck after setup that exits 2 on one holding
/// `type-finding`, and `first` and `second` as arguments of the two setup
/// steps.
fn probe_config_after(first: &[&str], second: &[&str]) -> ReplicaConfig {
    probe_config_at(first, second, false)
}

/// [`probe_config_after`] with the lint after setup when `lint_after`.
fn probe_config_at(first: &[&str], second: &[&str], lint_after: bool) -> ReplicaConfig {
    let with = |head: &str, step: &str, args: &[&str]| {
        let found = format!(r#""--exit=0", "{step}""#);
        assert!(head.contains(&found), "the fixture has no {step} step");
        let args: String = args.iter().map(|a| format!("{a:?}, ")).collect();
        head.replacen(&found, &format!(r#""--exit=0", {args}"{step}""#), 1)
    };
    let head = with(&with(HEAD, "setup-1", first), "setup-2", second);
    operator(&format!(
        "{head}{}{}{}",
        green_suites(),
        check_table_at(
            "lint",
            "\"--exit=0\", \"--when=lint-finding:1\"",
            1,
            lint_after
        ),
        check_table_at(
            "typecheck",
            "\"--exit=0\", \"--when=type-finding:2\"",
            2,
            true
        )
    ))
}

/// The bytes of every file of [`PROBE_PATHS`].
const PROBE_BASE: &str = "export const a = 1;\n";

/// The files the probe's pods find in their workspace.
const PROBE_PATHS: [&str; 4] = ["src/a.ts", "src/gen.ts", "src/link.ts", "src/old.ts"];

/// A file with a check's finding line planted after its base bytes.
fn probe_file(at: &str, line: &str) -> ProbeFile {
    assert!(PROBE_PATHS.contains(&at), "{at}");
    ProbeFile {
        path: path(at),
        base: Some(PROBE_BASE.as_bytes().to_vec()),
        planted: format!("{PROBE_BASE}{line}\n").into_bytes(),
    }
}

fn probe_files(line: &str) -> Vec<ProbeFile> {
    vec![probe_file("src/a.ts", line)]
}

/// A file the probe's workspace lacks, two directories below `src`
/// (#314, ADR-091 D1).
const PROBE_ABSENT: &str = "src/new/deep/added.ts";

/// The file the setup of [`setup_rewrites`] makes.
const PROBE_MADE: &str = "src/made/new.ts";

/// A file the probe's workspace lacks, with a check's finding line as its
/// planted bytes (#314, ADR-091 D1).
fn absent_file(at: &str, line: &str) -> ProbeFile {
    assert!(!PROBE_PATHS.contains(&at), "{at}");
    ProbeFile {
        path: path(at),
        base: None,
        planted: format!("{line}\n").into_bytes(),
    }
}

/// [`probe_config_after`] with no setup arguments whose lint names
/// `src/a.ts` and `src/gen.ts` by their absolute paths when they hold
/// `lint-finding`, then writes `trailing` bytes of other output (#314,
/// ADR-091 D2).
fn probe_naming(trailing: usize) -> ReplicaConfig {
    operator(&format!(
        "{HEAD}{}{}{}",
        green_suites(),
        check_table_at(
            "lint",
            &format!(
                "\"--exit=0\", \"--when=lint-finding:1\", \
                 \"--names=lint-finding@src/a.ts,src/gen.ts\", \"--stdout={trailing}\""
            ),
            1,
            false
        ),
        check_table_at(
            "typecheck",
            "\"--exit=0\", \"--when=type-finding:2\"",
            2,
            true
        )
    ))
}

/// [`knobs`] with [`PROBE_PATHS`] in every pod's workspace.
fn probe_knobs() -> Knobs {
    Knobs {
        workspace_files: PROBE_PATHS
            .iter()
            .map(|p| (format!("/workspace/{p}"), PROBE_BASE.as_bytes().to_vec()))
            .collect(),
        ..knobs()
    }
}

/// A rig on [`probe_knobs`].
fn probe_rig() -> Rig {
    Rig::with(probe_knobs(), FakeImages::default(), "linux/amd64")
}

/// [`with_checks`]'s tables on `head`, which must differ from [`HEAD`].
fn with_head_checks(head: &str) -> ReplicaConfig {
    assert_ne!(head, HEAD, "the edit did not apply");
    operator(&format!("{head}{}{}", green_suites(), checks_tables()))
}

/// One `[checks.<kind>]` of `/fake/check` with `args` and `failure_exit`
/// that runs after open (ADR-075, D1): `biome.json` as its configuration
/// path, and for typecheck `/workspace/tsconfig.json` as an argument.
fn check_table(kind: &str, args: &str, failure_exit: i32) -> String {
    check_table_at(kind, args, failure_exit, true)
}

/// [`check_table`] with `after_setup` as given (ADR-075, D3).
fn check_table_at(kind: &str, args: &str, failure_exit: i32, after_setup: bool) -> String {
    let named = if kind == "typecheck" {
        ", \"/workspace/tsconfig.json\""
    } else {
        ""
    };
    format!(
        "\n[checks.{kind}]\nrun = [\"/fake/check\", {args}{named}]\nfailure_exit = {failure_exit}\n\
         after_setup = {after_setup}\nwall_ms = 30000\noutput_bytes = 16384\nenvironment = {{ TOOL = \"{kind}\" }}\n\
         config_paths = [\"biome.json\"]\n"
    )
}

/// [`green`] with `tables` appended.
fn with_check_tables(tables: &str) -> ReplicaConfig {
    operator(&format!("{HEAD}{}{tables}", green_suites()))
}

/// [`green`] with a clean lint and a typecheck that exits its failure exit
/// 2.
fn with_checks() -> ReplicaConfig {
    with_check_tables(&checks_tables())
}

/// [`with_checks`]'s tables: the lint exits 1 on a workspace holding
/// `lint-finding` (ADR-080, D3).
fn checks_tables() -> String {
    check_table("lint", "\"--exit=0\", \"--when=lint-finding:1\"", 1)
        + &check_table("typecheck", "\"--exit=2\"", 2)
}

/// [`green`] with lint before open and typecheck after it, both exiting 0
/// on the workspace as given, and a second setup step that writes 2 to
/// `/workspace/check-exit`, as the workspace's own code run by setup could
/// rewrite what a check reads (ADR-075, D3).
fn checks_first() -> ReplicaConfig {
    let head = HEAD.replacen(
        "run = [\"/fake/step\", \"--exit=0\", \"setup-2\"]",
        "run = [\"/fake/step\", \"--exit=0\", \"--check-exit=2\", \"setup-2\"]",
        1,
    );
    assert_ne!(head, HEAD, "the fixture has no setup-2 step");
    operator(&format!(
        "{head}{}{}{}",
        green_suites(),
        check_table_at("lint", "\"--exit=0\"", 1, false),
        check_table_at("typecheck", "\"--exit=0\"", 2, true)
    ))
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

/// Only the operator declares a part (ADR-125, D1): `check` and `prepare`
/// refuse the same configuration from an agent, before any image is
/// pulled, and take it from the operator.
#[test]
fn an_agent_config_declares_no_part() {
    let part = edited(
        "min_passed = 2\n",
        "min_passed = 2\nbaseline_files = [\"a.test.js\"]\n",
    );
    let by_agent = ReplicaConfig {
        origin: ImageOrigin::Agent,
        ..part.clone()
    };
    let rig = Rig::with(knobs(), FakeImages::default(), "linux/amd64");
    let pods = &rig.pods;
    assert_eq!(pods.check(&agent_green()), Ok(()));
    assert_eq!(pods.check(&part), Ok(()));
    let checked = pods.check(&by_agent).expect_err("refused by check");
    let prepared = pods
        .prepare(&by_agent, &workspace(), Some(broker(EGRESS_BROKER)))
        .result
        .expect_err("refused by prepare");
    assert_eq!(checked, prepared);
    assert!(
        matches!(&checked, ReplicaError::Config { detail }
            if detail.starts_with("tests.suite[0].baseline_files: ") && detail.contains("agent")),
        "{checked:?}"
    );
    assert!(rig.sandbox.calls().is_empty(), "nothing ran");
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
/// The runner chooses the broker and its name, so each refusal is
/// `Failed` by the host (ADR-087, D1; review run 2 of #317, finding 2)
/// and comes before any pod.
#[test]
fn prepare_without_egress_has_no_broker() {
    let offline = edited(r#"egress = ["registry.npmjs.org:443"]"#, "egress = []");
    let rig = Rig::new();
    let by_the_host = |got: Result<boneli_app::PreparedId, ReplicaError>| {
        assert!(
            matches!(
                &got,
                Err(ReplicaError::Failed {
                    origin: FaultOrigin::Host,
                    ..
                })
            ),
            "{got:?}"
        );
    };
    by_the_host(
        rig.pods
            .prepare(&offline, &workspace(), Some(broker(EGRESS_BROKER)))
            .result,
    );
    for egress in [None, Some(broker("gateway"))] {
        by_the_host(rig.pods.prepare(&green(), &workspace(), egress).result);
    }
    assert_eq!(rig.sandbox.creates(), 0);
    assert!(rig.images.pulls().is_empty());
    rig.pods
        .prepare(&offline, &workspace(), None)
        .result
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
        matches!(&got, Err(ReplicaError::Setup { detail, .. })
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
        matches!(&got, Err(ReplicaError::Failed { detail, origin: FaultOrigin::Host, .. })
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

/// The data is built in order: the server lock, which prints the data
/// directory (ADR-092), the session end and state check after setup
/// (ADR-094), the seed database, the data steps with the seed's URL, the
/// session end and its state check, the snapshot from `database:<seed>`, the seed
/// dropped, the size and free-space reads; the plan the root builds the
/// data adapter from carries the prefix and the rendered environment.
#[test]
fn data_is_built_then_sized() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    let sql: Vec<String> = rig
        .sandbox
        .execs()
        .iter()
        .filter(|c| c.program == SHELL && !is_reset(c))
        .map(|c| c.args.last().cloned().unwrap_or_default())
        .collect();
    assert_eq!(sql[0], DATA_DIRECTORY);
    assert_eq!(sql[1], server_lock::after_setup(DATA_WALL_MS));
    assert_eq!(sql[2], "CREATE DATABASE \"fake_seed\"");
    assert_eq!(sql[3], server_lock::after_data_steps(DATA_WALL_MS));
    assert_eq!(sql[4], "DROP DATABASE \"fake_seed\" WITH (FORCE)");
    assert_eq!(
        sql[5],
        "SELECT pg_database_size('rp_s1'), pg_size_bytes(current_setting('max_wal_size'))"
    );
    assert_eq!(sql[6], "/tmp/pgdata");
    assert_eq!(sql.len(), 7, "{sql:?}");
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

/// The plan carries the image `open` pulled for `[data] container`, with
/// the adapter's platform and the configuration's origin: a configuration
/// whose database runs on another image (Documenso's postgres:15, or an
/// agent's) gets that image's reference, so the root builds the data
/// adapter's `PATH` from it, never from one fixed image (#15, ADR-078
/// D1).
#[test]
fn data_plan_names_the_data_containers_image() {
    let four = format!("sha256:{}", "4".repeat(64));
    let cases = [
        (
            green(),
            "linux/amd64",
            "library/postgres",
            image("postgres", '2').digest,
            Phase::Verify,
        ),
        (
            edited(&image("postgres", '2').digest, &four),
            "linux/arm64",
            "library/postgres",
            four.clone(),
            Phase::Verify,
        ),
        (
            // The data on the node container: the plan follows `[data]
            // container`, not the container named `db` or the last one. Its
            // service then runs outside `[data] container`, which only an
            // `Agent` pod without the tally's broker opens with (ADR-092,
            // D5).
            edited_free("[data]\ncontainer = \"db\"", "[data]\ncontainer = \"app\""),
            "linux/amd64",
            "library/node",
            image("node", '1').digest,
            Phase::Agent,
        ),
        (
            agent_green(),
            "linux/amd64",
            "library/postgres",
            image("postgres", '2').digest,
            Phase::Verify,
        ),
    ];
    for (config, platform, name, digest, phase) in cases {
        let rig = Rig::with(knobs(), FakeImages::default(), platform);
        rig.images.exempt("library/node");
        rig.images.exempt("library/postgres");
        let prepared = rig.prepare(&config).expect("prepare");
        rig.pods
            .open(&prepared, phase, &workspace(), Vec::new())
            .expect("open");
        let plans = rig.plans.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(plans.len(), 1);
        assert_eq!(
            plans[0].image,
            ImageRef {
                name: String::from(name),
                digest,
                platform: String::from(platform),
                origin: config.origin,
            },
            "{config:?}"
        );
        // The pull it names is one `open` made.
        assert!(rig.images.pulls().contains(&plans[0].image));
    }
}

/// The sizing rule at run time: F = c × S + W opens the pod, one byte less
/// is `Data` and no pod is left.
#[test]
fn sizing_applies_before_any_copy() {
    // S = 7,532,403, W = 134,217,728, c = 3: need 156,814,937.
    let need: u64 = 3 * 7_532_403 + 134_217_728;
    let rig = Rig::knobs(|k| k.stat = format!("{need} 1\n").into_bytes());
    rig.open(&green()).expect("exactly enough");
    let rig = Rig::knobs(|k| k.stat = format!("{} 1\n", need - 1).into_bytes());
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Data { detail, .. }) if detail.contains("need 156814937")),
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
        matches!(&got, Err(ReplicaError::Data { detail, .. })
            if detail.contains("data.step[0]") && detail.contains("step said 3")),
        "{got:?}"
    );
    assert!(rig.data().loads.is_empty());
    assert_eq!(rig.sandbox.live_pods(), 0);
    let rig = Rig::knobs(|k| k.create_database_fails = true);
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Data { detail, .. }) if detail.contains("permission denied")),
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
        matches!(&got, Err(ReplicaError::Prepare { detail, .. }) if detail.contains("nothing to seal")),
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
        k.seal_fails = Some((
            String::from("node_modules holds a file of the workspace"),
            FaultOrigin::Workload,
        ));
    });
    let got = rig.prepare(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Prepare { detail, origin: FaultOrigin::Workload, .. })
            if detail.contains("holds a file of the workspace")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// Whose a failure is passes through the adapter unchanged (ADR-087): a
/// seal the sandbox refuses for the host stays the host's, and so does it
/// when the destroy after it fails too (review run 3 of #311, finding 2):
/// the destroy that failed after it is not why `prepare` failed. A seal
/// refused for the workload stays the workload's under a failed destroy.
/// The variant stays too (review run 1 of #317, finding 2): a caller that
/// reads `Prepare` as a clock-bound failure still finds it.
#[test]
fn a_failed_destroy_keeps_the_origin() {
    for origin in [FaultOrigin::Host, FaultOrigin::Workload] {
        for destroy_fails in [false, true] {
            let rig = Rig::knobs(|k| {
                k.seal_fails = Some((
                    String::from("write failed: No space left on device (os error 28)"),
                    origin,
                ));
                k.destroy_fails = destroy_fails;
            });
            let got = rig.prepare(&green());
            let e = got.expect_err("the seal fails");
            assert!(
                matches!(&e, ReplicaError::Prepare { origin: o, .. } if *o == origin),
                "{destroy_fails}: {e:?}"
            );
            let detail = e.to_string();
            assert!(
                detail.contains("No space left")
                    && detail.contains("destroying the pod failed too") == destroy_fails,
                "{origin:?} {destroy_fails}: {e:?}"
            );
        }
    }
}

/// An `open` whose setup step or data step ended at its wall limit is
/// `Setup` or `Data` with the clock mark, the workload's, and stays so
/// when the destroy after it fails too (ADR-087, D3 and D6; review run 1
/// of #317, findings 2 and 4). A step that ended with a code carries no
/// mark.
#[test]
fn a_timed_out_step_keeps_its_variant_and_clock() {
    let cases = [
        (
            r#""--exit=0", "setup-1""#,
            r#""--timeout", "setup-1""#,
            true,
        ),
        (
            r#""--exit=0", "setup-1""#,
            r#""--exit=4", "setup-1""#,
            false,
        ),
        (r#""--exit=0", "seed""#, r#""--timeout", "seed""#, true),
        (r#""--exit=0", "seed""#, r#""--exit=3", "seed""#, false),
    ];
    for (from, to, clock) in cases {
        let setup = from.contains("setup");
        for destroy_fails in [false, true] {
            let rig = Rig::new();
            let config = edited(from, to);
            let prepared = rig.prepare(&config).expect("prepare");
            rig.sandbox.set(|k| k.destroy_fails = destroy_fails);
            let e = rig
                .pods
                .open(&prepared, Phase::Verify, &workspace(), Vec::new())
                .expect_err("the step fails");
            let kept = match &e {
                ReplicaError::Setup {
                    origin, timed_out, ..
                } if setup => (*origin, *timed_out),
                ReplicaError::Data {
                    origin, timed_out, ..
                } if !setup => (*origin, *timed_out),
                other => panic!("{to} {destroy_fails}: {other:?}"),
            };
            assert_eq!(kept, (FaultOrigin::Workload, clock), "{to} {destroy_fails}");
            assert_eq!(e.timed_out(), clock, "{to}");
            assert_eq!(
                e.to_string().contains("destroying the pod failed too"),
                destroy_fails,
                "{to}: {e}"
            );
        }
    }
}

/// Whose a failed pull is (ADR-087, D2): a reference the registry does
/// not have is the configuration's, the workload's; a pull that failed is
/// the host's (QA of #317).
#[test]
fn a_failed_pull_is_judged_by_its_kind() {
    for (broken, origin) in [(false, FaultOrigin::Workload), (true, FaultOrigin::Host)] {
        let rig = Rig::new();
        if broken {
            rig.images.break_on("library/postgres");
        } else {
            rig.images.fail_on("library/postgres");
        }
        let got = rig.prepare(&green());
        assert!(
            matches!(&got, Err(ReplicaError::Prepare { detail, origin: o, .. })
                if *o == origin && detail.contains("library/postgres")),
            "{broken}: {got:?}"
        );
    }
}

/// An export the sandbox refuses keeps the sandbox's origin (ADR-087): a
/// workspace the agent's own commands left unexportable is the
/// workload's, as its seal is (review run 3 of #311, finding 1).
#[test]
fn export_keeps_the_origin() {
    for origin in [FaultOrigin::Host, FaultOrigin::Workload] {
        let rig = Rig::new();
        let pod = rig.open(&green()).expect("open");
        rig.sandbox.set(|k| {
            k.export_fails = Some((
                String::from("\"tmp/locked\" cannot be read (its mode)"),
                origin,
            ));
        });
        let got = rig.pods.export(&pod);
        assert!(
            matches!(&got, Err(ReplicaError::Failed { origin: o, detail, .. })
                if *o == origin && detail.starts_with("exporting the workspace: ")),
            "{origin:?}: {got:?}"
        );
    }
}

/// A Prepare pod the sandbox cannot create is whose the sandbox says
/// (ADR-087); a step that ends badly is pinned by the contract's
/// `prepare-reports-exemptions`.
#[test]
fn create_failures_have_the_sandbox_origin() {
    let rig = Rig::knobs(|k| k.create_fails = true);
    let got = rig.prepare(&green());
    assert_eq!(
        got.as_ref().err().map(ReplicaError::origin),
        Some(FaultOrigin::Host),
        "{got:?}"
    );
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
        matches!(&got, Err(ReplicaError::Prepare { detail, .. }) if detail.contains("lies beneath")),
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
/// `health_ms` 1,500 runs the try at 1,000 ms and none at or after the
/// deadline, and is `Unhealthy` with the count and the last output.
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
            if service == "postgres" && detail.starts_with("3 tries")
                && detail.contains("no response")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.health_times(), [0, 500, 1000]);
    assert_eq!(HEALTH_INTERVAL_MS, 500);
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// The wait never runs past `health_ms` from its first try, so an
/// agent's `health_ms` at `max_command.wall_ms` holds the operator's
/// maximum (ADR-072, D2): each try's wall limit is the time left, and no
/// try starts once none is left. At 700 ms per try the tries start at 0,
/// 700 and 1,400 ms with 1,500, 800 and 100 ms; the last times out at
/// 1,500 ms and the wait ends there.
#[test]
fn health_wait_ends_at_health_ms() {
    let rig = Rig::knobs(|k| {
        k.health_ok_after = 100;
        k.exec_ms = 700;
    });
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Unhealthy { detail, .. })
            if detail.starts_with("3 tries in 1500 ms, health_ms 1500")),
        "{got:?}"
    );
    let walls: Vec<u64> = rig
        .sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Exec {
                command, limits, ..
            } if is_health(&command.program) => Some(limits.wall_ms),
            _ => None,
        })
        .collect();
    assert_eq!(walls, [1_500, 800, 100]);
}

/// A sleep that overruns the deadline leaves no try: with every sleep
/// 1,200 ms long, the wait after the first try ends at 1,700 ms of a
/// `health_ms` of 1,500 and starts no second try.
#[test]
fn health_sleep_past_deadline_starts_no_try() {
    let rig = Rig::knobs(|k| k.health_ok_after = 100);
    rig.timer.oversleep(1_200);
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Unhealthy { detail, .. }) if detail.starts_with("1 tries in 1700 ms")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.health_times(), [0]);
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
            } if is_health(&command.program) => Some(limits),
            _ => None,
        })
        .collect();
    assert_eq!(health[0].wall_ms, 1_500);
}

// ---------------------------------------------------------------- tests

/// Before every suite command the report path is removed and after it the
/// report is read with [`READ_REGULAR`] in the first container: `rm`, the
/// suite, the read, for each suite in order.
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
    let programs: Vec<&str> = execs[before..]
        .iter()
        .map(|c| match c.args.get(1).map(String::as_str) {
            Some(READ_REGULAR) => "read",
            _ => c.program.as_str(),
        })
        .collect();
    assert_eq!(
        programs,
        [RM, "/fake/runner", "read", RM, "/fake/runner", "read"]
    );
    for c in &execs[before..] {
        assert_eq!(c.container, ContainerName::parse("app").expect("name"));
    }
    assert_eq!(execs[before].args, ["-f", "--", "/tmp/junit.xml"]);
    assert_eq!(execs[before + 2].program, SHELL);
    assert_eq!(execs[before + 2].args[3], "/tmp/junit.xml");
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
            } if command.args.get(1).map(String::as_str) == Some(READ_REGULAR) => {
                Some(limits.output_bytes)
            }
            _ => None,
        })
        .collect();
    assert_eq!(reads, [65_536]);
    let rig = Rig::new();
    let pod = rig.open(&sized(65_537)).expect("open");
    let got = rig.pods.test(&pod, &run("r1"), &Selection::Baseline);
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("report_bytes 65536")),
        "{got:?}"
    );
}

/// The baseline gets this architecture's exclusion arguments at its end,
/// and the other architecture's never; a single test gets none.
#[test]
fn baseline_takes_this_architectures_exclusions() {
    let config = per_arch_exclusions();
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

/// The baseline and the suite alone hand the runner exactly the listed
/// files, last and on either architecture; a file or a test alone runs the
/// single command, with no listed file beside it (ADR-125, D1).
#[test]
fn a_part_is_handed_to_the_runner() {
    for platform in ["linux/amd64", "linux/arm64"] {
        let rig = Rig::with(knobs(), FakeImages::default(), platform);
        let pod = rig.open(&with_part(PART_SUITE, 2)).expect("open");
        let selections = [
            Selection::Baseline,
            Selection::Suite {
                suite: String::from("unit"),
            },
            file("part/c.test.js"),
            single("part/c.test.js", "x"),
        ];
        for selection in &selections {
            let report = rig.pods.test(&pod, &run("r1"), selection).expect("a run");
            assert!(report.green, "{selection:?}: {report:?}");
        }
        let args: Vec<Vec<String>> = rig
            .sandbox
            .execs()
            .into_iter()
            .filter(|c| c.program == "/fake/runner")
            .map(|c| c.args)
            .collect();
        assert_eq!(args.len(), selections.len());
        let all = format!("--all={PART_SUITE}");
        let whole = [
            all.as_str(),
            "--report=/tmp/junit.xml",
            "part/a.test.js",
            "part/b.test.js",
        ];
        assert_eq!(args[0], whole);
        assert_eq!(args[1], whole);
        for alone in &args[2..] {
            assert!(
                !alone
                    .iter()
                    .any(|a| a == "part/a.test.js" || a == "part/b.test.js"),
                "{alone:?}"
            );
        }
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

/// Node 22's report of an unhandled error of the selected file under its
/// name filter (ADR-072, D15), on fake pods in Node's layout (no file on
/// any case): the single test of the unhandled case is a report that is
/// not green, its case passed beside a failed case named after the file,
/// and so is the plant file. The same plant under vitest's shape (no file
/// case, exit 1) is `NoReport`.
#[test]
fn single_node_unhandled_shape_is_not_green() {
    let plant = || {
        let config = |single: &str| {
            with_suites(&suite(
                "unit",
                ".test.js",
                r#", "--pass=2""#,
                single,
                2,
                true,
            ))
        };
        move |single: &str| {
            let rig = Rig::new();
            let pod = rig.open(&config(single)).expect("open");
            rig.pods
                .plant(
                    &pod,
                    &[(
                        path("boneli-plant.test.js"),
                        b"unhandled boneli plant unhandled\n".to_vec(),
                    )],
                )
                .expect("planted");
            (rig, pod)
        }
    };
    let (rig, pod) = plant()(r#", "--node""#);
    let selected = single("boneli-plant.test.js", "boneli plant unhandled");
    let report = rig
        .pods
        .test(&pod, &run("r1"), &selected)
        .expect("a report");
    assert!(!report.green, "{report:?}");
    assert_eq!(report.runs[0].status, ExitStatus::Code(1));
    let cases: Vec<(&str, &str, CaseOutcome)> = report.runs[0]
        .cases
        .iter()
        .map(|c| (c.file.as_str(), c.name.as_str(), c.outcome))
        .collect();
    assert_eq!(
        cases,
        [
            ("", "boneli plant unhandled", CaseOutcome::Passed),
            ("", "boneli-plant.test.js", CaseOutcome::Failed),
        ]
    );
    let whole = rig
        .pods
        .test(&pod, &run("r1"), &file("boneli-plant.test.js"))
        .expect("a report");
    assert!(!whole.green, "{whole:?}");
    let (rig, pod) = plant()("");
    let got = rig.pods.test(&pod, &run("r1"), &selected);
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { .. })),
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
            artifacts: None,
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

/// An image an operator exemption let in is reported, not refused
/// (ADR-072, D1): the agent's `prepare` succeeds with the record of the
/// one exempted pull, in configuration order, and the pod opens.
#[test]
fn exempted_image_reported_not_refused() {
    let rig = Rig::new();
    rig.images.exempt("library/node");
    let report = rig.report(&agent_green());
    assert_eq!(report.exemptions, [node_exemption("docker.io", "library/")]);
    let prepared = report.result.expect("prepare");
    assert_eq!(rig.images.pulls().len(), 2);
    let pod = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new())
        .expect("open with the same exemption");
    rig.pods.close(&pod).expect("close");
    rig.pods.release(&prepared).expect("release");
    // The same bytes as the operator's pull with no exemption at all.
    let rig = Rig::new();
    rig.images.exempt("library/node");
    let report = rig.report(&green());
    assert!(report.result.is_ok(), "{report:?}");
    assert!(report.exemptions.is_empty());
}

/// A step that fails after the pulls ends the `prepare` with `Prepare`,
/// and the exemption is in the report all the same: the image ran in the
/// `Prepare` pod. The pod is destroyed and no layer is left.
#[test]
fn exemption_reported_when_a_step_fails() {
    let rig = Rig::new();
    rig.images.exempt("library/node");
    let config = ReplicaConfig {
        origin: ImageOrigin::Agent,
        ..edited(r#""--exit=0", "engines""#, r#""--exit=1", "engines""#)
    };
    let report = rig.report(&config);
    assert!(
        matches!(&report.result, Err(ReplicaError::Prepare { detail, .. }) if detail.contains("prepare.step[1]")),
        "{report:?}"
    );
    assert_eq!(report.exemptions, [node_exemption("docker.io", "library/")]);
    assert_eq!(rig.sandbox.creates(), 1);
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.sandbox.live_layers(), 0);
    // A pull that fails after an exempted one keeps the first record.
    let images = FakeImages::default();
    images.exempt("library/node");
    let rig = Rig::with(knobs(), images, "linux/amd64");
    rig.images.fail_on("library/postgres");
    let report = rig.report(&agent_green());
    assert!(
        matches!(&report.result, Err(ReplicaError::Prepare { detail, .. }) if detail.contains("library/postgres")),
        "{report:?}"
    );
    assert_eq!(report.exemptions, [node_exemption("docker.io", "library/")]);
    assert_eq!(rig.sandbox.creates(), 0);
}

/// An operator's reference the store reports an exemption for breaks the
/// store's contract (ADR-032 S5): the `prepare` fails closed with
/// `Prepare` before any pod, and the report still carries the record.
#[test]
fn operator_pull_with_an_exemption_fails_closed() {
    let rig = Rig::new();
    rig.images.exempt("library/node");
    rig.images.exempt_operator_too();
    let report = rig.report(&green());
    assert!(
        matches!(&report.result, Err(ReplicaError::Prepare { detail, .. })
            if detail.contains("library/node@sha256:1111") && detail.contains("operator")),
        "{report:?}"
    );
    assert_eq!(report.exemptions, [node_exemption("docker.io", "library/")]);
    assert_eq!(rig.sandbox.creates(), 0);
}

/// At `open` the store reports an exact-repository exemption where
/// `prepare` saw the `library/` prefix: `Failed`, no pod, and the layer
/// stays releasable.
#[test]
fn open_refuses_a_changed_exemption() {
    let rig = Rig::new();
    rig.images.exempt("library/node");
    let prepared = rig.prepare(&agent_green()).expect("prepare");
    let creates = rig.sandbox.creates();
    rig.images
        .exempt_as("library/node", "docker.io", "library/node");
    let got = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new());
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail, .. })
            if detail.contains("exemption") && detail.contains("docker.io/library/node\"")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.creates(), creates);
    rig.pods.release(&prepared).expect("release");
    assert_eq!(rig.sandbox.live_layers(), 0);
}

/// At `open` the store no longer reports the exemption `prepare` saw,
/// or reports one `prepare` did not see: `Failed`, no pod.
#[test]
fn open_refuses_a_lost_exemption() {
    let rig = Rig::new();
    rig.images.exempt("library/node");
    let prepared = rig.prepare(&agent_green()).expect("prepare");
    let creates = rig.sandbox.creates();
    rig.images.unexempt("library/node");
    let got = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new());
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail, .. }) if detail.contains("exemption")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.creates(), creates);
    rig.pods.release(&prepared).expect("release");

    let rig = Rig::new();
    let prepared = rig.prepare(&agent_green()).expect("prepare");
    let creates = rig.sandbox.creates();
    rig.images.exempt("library/postgres");
    let got = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new());
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail, .. }) if detail.contains("exemption")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.creates(), creates);
    rig.pods.release(&prepared).expect("release");
    assert_eq!(rig.sandbox.live_layers(), 0);
}

/// Every pod an agent's configuration gets, `Prepare` and opened alike,
/// is created from the root filesystems of the adapter's own pulls of
/// that configuration and nothing else (ADR-032's binding, ADR-072 D1).
#[test]
fn agent_pod_specs_use_only_pulled_rootfs() {
    let rig = Rig::new();
    rig.images.exempt("library/node");
    let prepared = rig.prepare(&agent_green()).expect("prepare");
    let pod = rig
        .pods
        .open(&prepared, Phase::Agent, &workspace(), Vec::new())
        .expect("open");
    let pulled: Vec<String> = rig
        .images
        .pulls()
        .iter()
        .map(|p| format!("rootfs:{}", p.name))
        .collect();
    let specs: Vec<_> = rig
        .sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Create(spec) => Some(spec),
            _ => None,
        })
        .collect();
    assert_eq!(specs.len(), 2);
    let roots = |n: usize| -> Vec<String> {
        specs[n]
            .containers
            .iter()
            .map(|c| String::from(c.rootfs.as_str()))
            .collect()
    };
    assert_eq!(roots(0), ["rootfs:library/node"], "Prepare: first only");
    assert_eq!(roots(1), ["rootfs:library/node", "rootfs:library/postgres"]);
    for root in roots(0).iter().chain(roots(1).iter()) {
        assert!(pulled.contains(root), "{root} was not pulled: {pulled:?}");
    }
    rig.pods.close(&pod).expect("close");
}

/// `agent_policy` is the loader's policy and the adapter's platform.
#[test]
fn agent_policy_is_the_loaders() {
    let rig = Rig::new();
    let policy = rig.pods.agent_policy();
    assert_eq!(policy.platform, "linux/amd64");
    assert_eq!(policy.egress, ["registry.npmjs.org:443"]);
    assert_eq!(policy.images, [image("node", '1'), image("postgres", '2')]);
    assert_eq!(policy.max_pod, head_limits());
    assert_eq!(
        policy.max_command,
        Limits {
            wall_ms: 60_000,
            output_bytes: 65_536
        }
    );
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
/// `prepare` is `Failed` before any pod is created, and the prepared entry
/// stays releasable.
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
        matches!(&got, Err(ReplicaError::Failed { detail, .. })
            if detail.contains("rootfs:library/node:moved")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.creates(), creates);
    // The refused open gave its use back: the layer is released.
    rig.pods
        .release(&prepared)
        .expect("release after other root filesystems");
    assert_eq!(rig.sandbox.live_layers(), 0);

    // An exemption that appears at `open` is
    // `open_refuses_a_lost_exemption`'s.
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
        matches!(&got, Err(ReplicaError::Failed { detail, .. }) if detail.contains("creating the pod")),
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
        matches!(&got, Err(ReplicaError::Failed { detail, .. })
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
            } if is_health(&command.program) => Some(limits.wall_ms),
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
        k.data_directory = b"/dev/shm/pgdata\n".to_vec();
        k.stat_at = vec![(String::from("/dev/shm/pgdata"), b"16384 4096\n".to_vec())];
    });
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Data { detail, .. })
            if detail.contains("/dev/shm/pgdata") && detail.contains("need 156814937")),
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
    // A data directory the reader refuses ends the open before setup,
    // and so before `stat`.
    let rig = Rig::knobs(|k| k.data_directory = b"pgdata\n".to_vec());
    let got = rig.open(&green());
    assert!(
        matches!(
            &got,
            Err(ReplicaError::Data {
                origin: FaultOrigin::Workload,
                timed_out: false,
                ..
            })
        ),
        "{got:?}"
    );
    assert!(!rig.sandbox.execs().iter().any(|c| {
        c.args.get(1).map(String::as_str) == Some(crate::pod::STAT_SCRIPT)
            || c.program == "/fake/step"
    }));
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
        matches!(&got, Err(ReplicaError::Prepare { detail, .. }) if detail.contains("nothing to seal")),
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
        matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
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
                        failures: crate::junit::failures_for(*o),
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

/// `gate_inputs` reads the configuration alone (#403, ADR-116): on each
/// platform it gives what the prepared layer's three readings give, with
/// no pod, no pull and no prepared layer; a configuration `check` refuses
/// is refused the same way.
#[test]
fn gate_inputs_read_the_configuration_alone() {
    for platform in ["linux/amd64", "linux/arm64"] {
        for config in [green(), excluding(), with_checks()] {
            let rig = Rig::with(knobs(), FakeImages::default(), platform);
            let got = rig.pods.gate_inputs(&config).expect("gate_inputs");
            assert_eq!(rig.sandbox.creates(), 0, "{platform}");
            assert!(rig.sandbox.calls().is_empty(), "{platform}");
            assert!(rig.images.pulls().is_empty(), "{platform}");
            assert_eq!(rig.sandbox.live_layers(), 0, "{platform}");
            let prepared = rig.prepare(&config).expect("prepare");
            assert_eq!(
                got,
                boneli_app::GateInputs {
                    runner_paths: rig.pods.runner_paths(&prepared).expect("runner paths"),
                    code_checks: rig.pods.code_checks(&prepared).expect("checks"),
                    excluded_files: rig.pods.excluded_files(&prepared).expect("excluded"),
                },
                "{platform}"
            );
        }
    }
    // Not vacuous: the three configurations differ in what they give.
    let rig = Rig::new();
    let plain = rig.pods.gate_inputs(&green()).expect("plain");
    assert_ne!(
        plain,
        rig.pods.gate_inputs(&excluding()).expect("excluding")
    );
    assert_ne!(plain, rig.pods.gate_inputs(&with_checks()).expect("checks"));
    let broken = ReplicaConfig {
        bytes: b"[replica\n".to_vec(),
        origin: ImageOrigin::Operator,
    };
    assert!(
        matches!(
            rig.pods.gate_inputs(&broken),
            Err(ReplicaError::Config { .. })
        ),
        "{:?}",
        rig.pods.gate_inputs(&broken)
    );
    assert!(matches!(
        rig.pods.check(&broken),
        Err(ReplicaError::Config { .. })
    ));
}

/// `excluded_files` of a prepared layer: the lists of the platform the
/// adapter prepared it for, by suite; none for a configuration that
/// excludes nothing; unknown for a handle never issued and once released
/// (#17, ADR-065 D7). Both are prepared before either is asked.
#[test]
fn excluded_files_of_this_platform() {
    let unit = |files: &[&str]| {
        vec![ExcludedFiles {
            suite: String::from("unit"),
            files: files.iter().map(|f| path(f)).collect(),
        }]
    };
    for (platform, expected) in [
        ("linux/amd64", unit(&["x.test.js", "y.test.js"])),
        ("linux/arm64", unit(&["z.test.js"])),
    ] {
        let rig = Rig::with(knobs(), FakeImages::default(), platform);
        // Both layers before either is asked: an answer from the last
        // prepare instead of the handle fails one of them (review run 1
        // of #270).
        let prepared = rig.prepare(&excluding()).expect("prepare");
        let plain = rig.prepare(&green()).expect("prepare");
        assert_eq!(
            rig.pods.excluded_files(&prepared),
            Ok(expected),
            "{platform}"
        );
        assert_eq!(
            rig.pods.excluded_files(&plain),
            Ok(Vec::new()),
            "{platform}"
        );
        rig.pods.release(&prepared).expect("release");
        assert_eq!(
            rig.pods.excluded_files(&prepared),
            Err(ReplicaError::UnknownPrepared)
        );
        assert_eq!(
            rig.pods
                .excluded_files(&boneli_app::PreparedId::new(String::from("never-issued"))),
            Err(ReplicaError::UnknownPrepared)
        );
    }
}

// ------------------------------------------------ artifacts (ADR-070, D4)

/// The host the fake origin serves artifacts on.
const ASSETS: &str = "assets.example";

/// `len` bytes that differ for every `seed`.
fn asset(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|k| (k as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One `[[prepare.artifact]]` with a source per given architecture, each
/// pinned to the bytes given with its path on [`ASSETS`].
fn artifact_entry(
    name: &str,
    destination: &str,
    amd64: Option<(&str, &[u8])>,
    arm64: Option<(&str, &[u8])>,
) -> String {
    let mut out =
        format!("\n[[prepare.artifact]]\nname = \"{name}\"\ndestination = \"{destination}\"\n");
    for (key, source) in [("amd64", amd64), ("arm64", arm64)] {
        if let Some((path, bytes)) = source {
            out.push_str(&format!(
                "{key} = {{ url = \"https://{ASSETS}{path}\", sha256 = \"{}\", bytes = {} }}\n",
                hex(&boneli_https::Sha256::digest(bytes)),
                bytes.len()
            ));
        }
    }
    out
}

/// The green fixture with `entries` before `[prepare.seal]`.
fn with_artifact_entries(entries: &str) -> ReplicaConfig {
    let head = HEAD.replacen("[prepare.seal]", &format!("{entries}\n[prepare.seal]"), 1);
    operator(&format!("{head}{}", green_suites()))
}

/// The bytes the placement appends carried into the pod, in order, and
/// the wall limit of each.
fn appended(calls: &[Call]) -> (Vec<u8>, Vec<u64>) {
    let mut bytes = Vec::new();
    let mut walls = Vec::new();
    for call in calls {
        if let Call::Exec {
            command, limits, ..
        } = call
            && command.args.get(1).map(String::as_str) == Some(crate::placement::PLACE_APPEND)
        {
            bytes.extend(crate::placement::decode(&command.args[4]).expect("base64"));
            walls.push(limits.wall_ms);
        }
    }
    (bytes, walls)
}

/// What each exec of the calls ran: its program, or the placement line
/// it ran.
fn exec_kinds(calls: &[Call]) -> Vec<String> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Create(_) => Some(String::from("create")),
            Call::Exec { command, .. } => Some(match command.args.get(1).map(String::as_str) {
                Some(crate::placement::PLACE_START) => String::from("place-start"),
                Some(crate::placement::PLACE_APPEND) => String::from("place-append"),
                _ if command.program == SHIM => command.args[3].clone(),
                _ => command.program.clone(),
            }),
            Call::Seal { .. } => Some(String::from("seal")),
            Call::Destroy(_) => Some(String::from("destroy")),
            _ => None,
        })
        .collect()
}

/// A rig that serves `bytes` at `path` of [`ASSETS`].
fn serving(rig: &Rig, path: &str, bytes: &[u8]) {
    rig.http.answer(ASSETS, path, Reply::ok(bytes));
}

fn one_asset_config(len: usize) -> (ReplicaConfig, Vec<u8>) {
    let bytes = asset(len, 7);
    let config = with_artifact_entries(&artifact_entry(
        "skia",
        "/tmp/art/skia.gz",
        Some(("/a/x64.gz", &bytes)),
        None,
    ));
    (config, bytes)
}

#[track_caller]
fn prepare_refused(got: &Result<boneli_app::PreparedId, ReplicaError>, needle: &str) -> String {
    match got {
        Err(ReplicaError::Prepare { detail, .. }) => {
            assert!(detail.contains(needle), "{needle:?} not in {detail:?}");
            detail.clone()
        }
        other => panic!("expected Prepare naming {needle:?}, got {other:?}"),
    }
}

/// The placement comes right after `create`, before the discovery and
/// step 0: the start line, one append per chunk (200,000 bytes: 3), then
/// `cat -- <destination>` with the pinned length as its output limit. The
/// appends carry exactly the fetched bytes, which one plain `GET` got.
#[test]
fn artifacts_are_placed_before_the_first_step() {
    let rig = Rig::new();
    let (config, bytes) = one_asset_config(200_000);
    serving(&rig, "/a/x64.gz", &bytes);
    rig.prepare(&config).expect("prepare");
    let calls = rig.sandbox.calls();
    assert_eq!(
        exec_kinds(&calls),
        [
            "create",
            "place-start",
            "place-append",
            "place-append",
            "place-append",
            CAT,
            FIND,
            "/fake/step",
            "/fake/step",
            FIND,
            "seal",
            "destroy",
        ]
    );
    let (placed, _) = appended(&calls);
    assert_eq!(placed, bytes);
    let cat = calls
        .iter()
        .find_map(|c| match c {
            Call::Exec {
                command, limits, ..
            } if command.program == CAT => Some((command.clone(), *limits)),
            _ => None,
        })
        .expect("the read-back");
    assert_eq!(cat.0.args, ["--", "/tmp/art/skia.gz"]);
    assert_eq!(cat.0.container.as_str(), "app");
    assert_eq!(cat.1.output_bytes, 200_000);
    // No time has passed on the fake clock: the whole placement deadline,
    // 30,000 + 190 ms for 200,000 bytes.
    assert_eq!(cat.1.wall_ms, 30_190);
    let start = calls
        .iter()
        .find_map(|c| match c {
            Call::Exec { command, .. }
                if command.args.get(1).map(String::as_str)
                    == Some(crate::placement::PLACE_START) =>
            {
                Some(command.clone())
            }
            _ => None,
        })
        .expect("the start");
    assert_eq!(start.program, "/bin/sh");
    assert_eq!(start.args[2], "boneli-artifact");
    assert_eq!(start.args[3], "/tmp/art/skia.gz");
    assert!(start.environment.is_empty());
    let seen = rig.http.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        (seen[0].host.as_str(), seen[0].target.as_str()),
        (ASSETS, "/a/x64.gz")
    );
}

/// A placed file that is not the fetched one (a byte changed, the last
/// chunk lost, a byte more) is `Prepare` naming the artifact: the pod is
/// destroyed, and no step runs and nothing is sealed.
#[test]
fn placed_bytes_are_checked_again() {
    for (what, change) in [
        (
            "a changed byte",
            (|k: &mut Knobs| k.place_corrupt_at = Some(150_000)) as fn(&mut Knobs),
        ),
        ("the last chunk lost", |k| k.append_lost_at = Some(2)),
        ("a byte more", |k| k.place_extra_byte = true),
        ("the first byte changed", |k| k.place_corrupt_at = Some(0)),
    ] {
        let rig = Rig::knobs(change);
        let (config, bytes) = one_asset_config(200_000);
        serving(&rig, "/a/x64.gz", &bytes);
        let got = rig.prepare(&config);
        prepare_refused(&got, "prepare.artifact[0] skia (amd64)");
        let kinds = exec_kinds(&rig.sandbox.calls());
        assert!(
            !kinds.iter().any(|k| k == "/fake/step" || k == "seal"),
            "{what}: {kinds:?}"
        );
        assert_eq!(kinds.last().map(String::as_str), Some("destroy"), "{what}");
        assert_eq!(rig.sandbox.live_pods(), 0, "{what}");
        assert_eq!(rig.sandbox.live_layers(), 0, "{what}");
    }
}

/// A start line that fails (a file already there, `mkdir`) or an append
/// that exits non-zero is `Prepare`; the pod is destroyed and no later
/// chunk is sent.
#[test]
fn placement_failures_abandon_the_pod() {
    let rig = Rig::knobs(|k| k.place_start_fails = true);
    let (config, bytes) = one_asset_config(200_000);
    serving(&rig, "/a/x64.gz", &bytes);
    let detail = prepare_refused(
        &rig.prepare(&config),
        "prepare.artifact[0] skia (amd64): the start",
    );
    assert!(detail.contains("File exists"), "{detail}");
    let kinds = exec_kinds(&rig.sandbox.calls());
    assert_eq!(kinds, ["create", "place-start", "destroy"]);
    let rig = Rig::knobs(|k| k.append_fails_at = Some(1));
    serving(&rig, "/a/x64.gz", &bytes);
    prepare_refused(
        &rig.prepare(&config),
        "prepare.artifact[0] skia (amd64): chunk 1",
    );
    let kinds = exec_kinds(&rig.sandbox.calls());
    assert_eq!(
        kinds,
        [
            "create",
            "place-start",
            "place-append",
            "place-append",
            "destroy"
        ]
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// The read-back's wall limit, when it ran.
fn readback_wall(calls: &[Call]) -> Option<u64> {
    calls.iter().find_map(|c| match c {
        Call::Exec {
            command, limits, ..
        } if command.program == CAT => Some(limits.wall_ms),
        _ => None,
    })
}

/// Each line's wall limit, the read-back's included, is the time left of
/// the placement deadline, `connection + bytes / min_rate` from the start
/// (30,000 + 187 ms for 196,602 bytes). The fake ends an exec at its wall
/// limit as a sandbox does, so a line handed less than it needs times out,
/// and a deadline that has passed stops the placement with `Prepare`.
#[test]
fn placement_deadline() {
    let rig = Rig::knobs(|k| k.exec_ms = 7);
    let (config, bytes) = one_asset_config(196_602);
    serving(&rig, "/a/x64.gz", &bytes);
    rig.prepare(&config).expect("prepare");
    let calls = rig.sandbox.calls();
    let start_wall = calls
        .iter()
        .find_map(|c| match c {
            Call::Exec {
                command, limits, ..
            } if command.args.get(1).map(String::as_str) == Some(crate::placement::PLACE_START) => {
                Some(limits.wall_ms)
            }
            _ => None,
        })
        .expect("the start");
    assert_eq!(start_wall, 30_187);
    assert_eq!(appended(&calls).1, [30_180, 30_173]);
    assert_eq!(readback_wall(&calls), Some(30_166));
    // 20 s per exec: the start leaves 10,187 ms for chunk 0, which is
    // ended there; chunk 1 is never sent.
    let rig = Rig::knobs(|k| k.exec_ms = 20_000);
    serving(&rig, "/a/x64.gz", &bytes);
    let detail = prepare_refused(&rig.prepare(&config), "chunk 0: TimedOut");
    assert!(!detail.contains("chunk 1"), "{detail}");
    let calls = rig.sandbox.calls();
    assert_eq!(appended(&calls).1, [10_187]);
    assert_eq!(readback_wall(&calls), None);
    assert_eq!(rig.sandbox.live_pods(), 0);
    // 1 ms left is still a try, with a wall of 1, and an exec of 15,093 ms
    // does not fit it.
    let rig = Rig::knobs(|k| k.exec_ms = 15_093);
    serving(&rig, "/a/x64.gz", &bytes);
    prepare_refused(&rig.prepare(&config), "chunk 1: TimedOut");
    let calls = rig.sandbox.calls();
    assert_eq!(appended(&calls).1, [15_094, 1]);
    assert_eq!(readback_wall(&calls), None);
    // A deadline reached exactly is passed: 197,133 bytes give 30,188 ms,
    // and two execs of 15,094 ms (the second exactly its wall) end on it.
    let bytes = asset(197_133, 7);
    let config = with_artifact_entries(&artifact_entry(
        "skia",
        "/tmp/art/skia.gz",
        Some(("/a/x64.gz", &bytes)),
        None,
    ));
    let rig = Rig::knobs(|k| k.exec_ms = 15_094);
    serving(&rig, "/a/x64.gz", &bytes);
    let detail = prepare_refused(&rig.prepare(&config), "placement deadline of 30188 ms");
    assert!(detail.contains("before chunk 1"), "{detail}");
    assert_eq!(appended(&rig.sandbox.calls()).1, [15_094]);
    // The read-back is bounded by the same deadline. 197,133 bytes are 3
    // chunks, so 4 lines of 7,547 ms end exactly on 30,188 ms and the
    // read-back never runs.
    let rig = Rig::knobs(|k| k.exec_ms = 7_547);
    serving(&rig, "/a/x64.gz", &bytes);
    let detail = prepare_refused(&rig.prepare(&config), "placement deadline of 30188 ms");
    assert!(detail.contains("before the read-back"), "{detail}");
    let calls = rig.sandbox.calls();
    assert_eq!(appended(&calls).1, [22_641, 15_094, 7_547]);
    assert_eq!(readback_wall(&calls), None);
    assert_eq!(rig.sandbox.live_pods(), 0);
    // With 7,546 ms per line, 4 ms are left for the read-back, which is
    // ended there.
    let rig = Rig::knobs(|k| k.exec_ms = 7_546);
    serving(&rig, "/a/x64.gz", &bytes);
    prepare_refused(
        &rig.prepare(&config),
        "reading /tmp/art/skia.gz back: TimedOut",
    );
    let calls = rig.sandbox.calls();
    assert_eq!(appended(&calls).1, [22_642, 15_096, 7_550]);
    assert_eq!(readback_wall(&calls), Some(4));
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// Any fetch failure of the first or the second artifact (another body
/// of the same length, a longer body, a stall past the deadline) is
/// `Prepare` naming that artifact, before any pull or pod: nothing is
/// placed.
#[test]
fn failed_fetch_places_nothing() {
    let a = asset(1_000, 1);
    let b = asset(2_000, 2);
    let config = with_artifact_entries(
        &(artifact_entry("first", "/tmp/a", Some(("/a", &a)), None)
            + &artifact_entry("second", "/tmp/b", Some(("/b", &b)), None)),
    );
    let fast = ArtifactTimeouts::new(
        std::time::Duration::from_millis(200),
        std::time::Duration::from_millis(100),
        1 << 30,
    )
    .expect("timeouts");
    for (what, which, serve_a, serve_b) in [
        (
            "other bytes",
            "prepare.artifact[0] first (amd64)",
            Reply::ok(&asset(1_000, 9)),
            Reply::ok(&b),
        ),
        (
            "too long",
            "prepare.artifact[1] second (amd64)",
            Reply::ok(&a),
            Reply::ok(&asset(2_001, 2)),
        ),
        (
            "a stall",
            "prepare.artifact[1] second (amd64)",
            Reply::ok(&a),
            Reply::Stall {
                delay: std::time::Duration::from_secs(5),
                then: Box::new(Reply::ok(&b)),
            },
        ),
    ] {
        let rig = Rig::fetching(knobs(), FakeImages::default(), "linux/amd64", Some(fast));
        rig.http.answer(ASSETS, "/a", serve_a);
        rig.http.answer(ASSETS, "/b", serve_b);
        let got = rig.prepare(&config);
        prepare_refused(&got, which);
        assert!(rig.images.pulls().is_empty(), "{what}");
        assert_eq!(rig.sandbox.creates(), 0, "{what}");
        assert!(rig.sandbox.calls().is_empty(), "{what}");
    }
}

/// A configuration that declares artifacts needs a runner that fetches
/// them: without one, `check`, `egress` and `prepare` are `Failed` by the
/// host, as only an operator's configuration declares artifacts and the
/// runner was composed without a fetcher (ADR-087, D1; review run 2 of
/// #317, finding 2), and no pod is made. One without artifacts is served
/// as before.
#[test]
fn artifacts_need_the_runners_fetcher() {
    let rig = Rig::fetching(knobs(), FakeImages::default(), "linux/amd64", None);
    let (config, _) = one_asset_config(10);
    for got in [
        rig.pods.check(&config),
        rig.pods.egress(&config).map(|_| ()),
    ] {
        assert!(
            matches!(&got, Err(ReplicaError::Failed { detail, origin: FaultOrigin::Host, .. })
                if detail.contains("fetches no artifacts")),
            "{got:?}"
        );
    }
    let got = rig.prepare(&config);
    assert!(
        matches!(
            got,
            Err(ReplicaError::Failed {
                origin: FaultOrigin::Host,
                ..
            })
        ),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.creates(), 0);
    rig.prepare(&green())
        .expect("no artifacts, no fetcher needed");
}

/// An agent's configuration with an artifact fetches nothing and makes
/// no pod: `check`, `egress` and `prepare` refuse it with `Config`.
#[test]
fn agent_artifact_fetches_nothing() {
    let rig = Rig::new();
    let (mut config, bytes) = one_asset_config(1_000);
    serving(&rig, "/a/x64.gz", &bytes);
    rig.pods.check(&config).expect("the operator's loads");
    config.origin = ImageOrigin::Agent;
    assert!(matches!(
        rig.pods.check(&config),
        Err(ReplicaError::Config { .. })
    ));
    assert!(matches!(
        rig.pods.egress(&config),
        Err(ReplicaError::Config { .. })
    ));
    let got = rig.prepare(&config);
    assert!(
        matches!(&got, Err(ReplicaError::Config { detail }) if detail.starts_with("prepare.artifact: ")),
        "{got:?}"
    );
    assert!(rig.http.dials().is_empty());
    assert!(rig.images.pulls().is_empty());
    assert_eq!(rig.sandbox.creates(), 0);
}

/// Pins the loader refuses never reach the fetch, which takes any pin
/// (review of part 1): a length past `MAX_ARTIFACT_BYTES`, and a sum past
/// the Prepare pod's `tmp_bytes`.
#[test]
fn oversize_pins_never_reach_the_fetch() {
    let rig = Rig::new();
    let pin = hex(&boneli_https::Sha256::digest(b"x"));
    let entry = |bytes: u64| {
        format!(
            "\n[[prepare.artifact]]\nname = \"big\"\ndestination = \"/tmp/big\"\n\
             amd64 = {{ url = \"https://{ASSETS}/big\", sha256 = \"{pin}\", bytes = {bytes} }}\n"
        )
    };
    for bytes in [268_435_457, 67_108_865] {
        let config = with_artifact_entries(&entry(bytes));
        let got = rig.prepare(&config);
        assert!(
            matches!(got, Err(ReplicaError::Config { .. })),
            "{bytes}: {got:?}"
        );
    }
    assert!(rig.http.dials().is_empty());
    assert_eq!(rig.sandbox.creates(), 0);
}

/// With no egress the Prepare pod has no broker, and its artifacts are
/// placed all the same.
#[test]
fn artifacts_without_egress() {
    let rig = Rig::new();
    let bytes = asset(5_000, 3);
    let head = HEAD
        .replacen("egress = [\"registry.npmjs.org:443\"]", "egress = []", 1)
        .replacen(
            "[prepare.seal]",
            &format!(
                "{}\n[prepare.seal]",
                artifact_entry("a", "/tmp/a", Some(("/a", &bytes)), None)
            ),
            1,
        );
    serving(&rig, "/a", &bytes);
    let config = operator(&format!("{head}{}", green_suites()));
    rig.pods
        .prepare(&config, &workspace(), None)
        .result
        .expect("prepare");
    let calls = rig.sandbox.calls();
    let Some(Call::Create(spec)) = calls.first() else {
        panic!("no create first: {calls:?}");
    };
    assert!(spec.brokers.is_empty());
    assert_eq!(appended(&calls).0, bytes);
    assert!(exec_kinds(&calls).iter().all(|k| k != SHIM));
}

/// An architecture without a source fetches and places nothing; with
/// both, each platform fetches its own.
#[test]
fn artifacts_follow_the_platform() {
    let x64 = asset(1_000, 4);
    let arm = asset(1_500, 5);
    let only_amd64 =
        with_artifact_entries(&artifact_entry("a", "/tmp/a", Some(("/x64", &x64)), None));
    let rig = Rig::with(knobs(), FakeImages::default(), "linux/arm64");
    rig.prepare(&only_amd64).expect("prepare on arm64");
    assert!(rig.http.dials().is_empty());
    assert!(
        !exec_kinds(&rig.sandbox.calls())
            .iter()
            .any(|k| k.starts_with("place") || k == CAT)
    );
    let both = with_artifact_entries(&artifact_entry(
        "a",
        "/tmp/a",
        Some(("/x64", &x64)),
        Some(("/arm", &arm)),
    ));
    for (platform, path, bytes) in [("linux/amd64", "/x64", &x64), ("linux/arm64", "/arm", &arm)] {
        let rig = Rig::with(knobs(), FakeImages::default(), platform);
        serving(&rig, "/x64", &x64);
        serving(&rig, "/arm", &arm);
        rig.prepare(&both).expect("prepare");
        let seen: Vec<String> = rig.http.seen().into_iter().map(|s| s.target).collect();
        assert_eq!(seen, [path], "{platform}");
        assert_eq!(&appended(&rig.sandbox.calls()).0, bytes, "{platform}");
    }
}

// ------------------------------------------ the judge's port (#14, ADR-072)

fn suite_selection(name: &str) -> Selection {
    Selection::Suite {
        suite: String::from(name),
    }
}

/// The runner commands the fake ran, in order.
fn runner_execs(rig: &Rig) -> Vec<boneli_app::Command> {
    rig.sandbox
        .execs()
        .into_iter()
        .filter(|c| c.program == "/fake/runner")
        .collect()
}

/// `Unit`, `unit `, `unit` with a zero-width space and the empty name match
/// no suite: `Selection`, before any copy or command.
#[test]
fn suite_selection_exact_name() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    for name in ["Unit", "unit ", " unit", "unit\u{200B}", "", "UNIT"] {
        let got = rig.pods.test(&pod, &run("r1"), &suite_selection(name));
        assert!(
            matches!(&got, Err(ReplicaError::Selection { detail }) if detail.contains("byte for byte")),
            "{name:?}: {got:?}"
        );
    }
    assert!(runner_execs(&rig).is_empty());
    assert!(
        rig.data().copies.is_empty(),
        "no copy for a refused selection"
    );
}

/// A suite runs its own baseline command only, with the run's data, and
/// is judged against its own minimum: one run in the report.
#[test]
fn suite_selection_runs_one_suite() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    let report = rig
        .pods
        .test(&pod, &run("r1"), &suite_selection("integration"))
        .expect("the integration suite");
    assert!(report.green, "{report:?}");
    assert_eq!(report.runs.len(), 1);
    assert_eq!(report.runs[0].suite, "integration");
    let runners = runner_execs(&rig);
    assert_eq!(runners.len(), 1, "{runners:?}");
    assert!(runners[0].args.iter().any(|a| a == "--file=b.int.js"));
    assert!(
        runners[0]
            .environment
            .iter()
            .any(|(k, _)| k == "DATABASE_URL")
    );
    // Its own minimum, not the baseline's sum: 2 passed of unit's 2, and
    // one above is not green.
    let above = rig
        .open(&edited("min_passed = 2\n", "min_passed = 3\n"))
        .expect("open");
    let report = rig
        .pods
        .test(&above, &run("r1"), &suite_selection("unit"))
        .expect("the unit suite");
    assert!(!report.green);
    assert_eq!(report.count(CaseOutcome::Passed), 2);
}

/// A suite that writes no report is `NoReport`; a suite before it is
/// green alone.
#[test]
fn suite_selection_of_a_silent_suite_is_no_report() {
    let config = with_suites(
        &(suite("unit", ".test.js", r#", "--pass=2""#, "", 2, true)
            + &suite("quiet", ".quiet.js", r#", "--pass=1""#, "", 1, false)),
    );
    let rig = Rig::new();
    let pod = rig.open(&config).expect("open");
    let unit = rig.pods.test(&pod, &run("r1"), &suite_selection("unit"));
    assert!(
        matches!(&unit, Ok(r) if r.green && r.runs.len() == 1),
        "{unit:?}"
    );
    let quiet = rig.pods.test(&pod, &run("r1"), &suite_selection("quiet"));
    assert!(
        matches!(quiet, Err(ReplicaError::NoReport { .. })),
        "{quiet:?}"
    );
}

/// On an operator's configuration with exclusions, the suite's command is
/// the baseline's: this platform's exclusion arguments appended.
#[test]
fn suite_selection_appends_exclusions() {
    let config = per_arch_exclusions();
    for (platform, mine, other) in [
        ("linux/amd64", "--x86-only", "--arm-only"),
        ("linux/arm64", "--arm-only", "--x86-only"),
    ] {
        let rig = Rig::with(knobs(), FakeImages::default(), platform);
        let pod = rig.open(&config).expect("open");
        rig.pods
            .test(&pod, &run("r1"), &suite_selection("unit"))
            .expect("unit");
        let runners = runner_execs(&rig);
        assert_eq!(runners.len(), 1);
        assert_eq!(runners[0].args.last().map(String::as_str), Some(mine));
        assert!(!runners[0].args.iter().any(|a| a == other));
    }
}

/// The exec of one planted file.
fn plant_execs(rig: &Rig) -> Vec<boneli_app::Command> {
    rig.sandbox
        .execs()
        .into_iter()
        .filter(|c| c.args.get(1).map(String::as_str) == Some(crate::pod::PLANT_SCRIPT))
        .collect()
}

/// Each file is one exec of the plant writer in the first container:
/// the content in `C`, the path as `$1` under `/workspace/`, no shell word
/// built from either.
#[test]
fn plant_writes_through_one_shell_exec() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    let content = b"pass boneli plant pass\nfail boneli plant fail\n".to_vec();
    rig.pods
        .plant(&pod, &[(path("boneli-plant.test.js"), content.clone())])
        .expect("planted");
    let execs = plant_execs(&rig);
    assert_eq!(execs.len(), 1);
    let exec = &execs[0];
    assert_eq!(exec.program, SHELL);
    assert_eq!(exec.container.as_str(), "app");
    assert_eq!(
        exec.args,
        [
            "-c",
            crate::pod::PLANT_SCRIPT,
            crate::pod::PLANT_NAME,
            "/workspace/boneli-plant.test.js",
        ]
    );
    assert_eq!(
        exec.environment,
        [(
            String::from("C"),
            String::from_utf8(content).expect("UTF-8")
        )]
    );
    // The rule itself is pinned on a real shell
    // (`plant_script_on_a_real_shell`).
    assert!(crate::pod::PLANT_SCRIPT.contains("/bin/ln -- "));
    // The runner collects it: the planted failure is reported.
    let report = rig
        .pods
        .test(&pod, &run("r1"), &file("boneli-plant.test.js"))
        .expect("the planted file");
    assert!(!report.green);
    let outcomes: Vec<(&str, CaseOutcome)> = report.runs[0]
        .cases
        .iter()
        .map(|c| (c.name.as_str(), c.outcome))
        .collect();
    assert_eq!(
        outcomes,
        [
            ("boneli plant pass", CaseOutcome::Passed),
            ("boneli plant fail", CaseOutcome::Failed),
        ]
    );
}

/// An existing path, a missing parent, repository metadata, content of
/// 65,537 bytes and content with NUL are `Failed`; 65,536 bytes are
/// written. A refusal found before any write runs nothing; one found at a
/// write runs nothing after it.
#[test]
fn plant_refusals() {
    let rig = Rig::knobs(|k| {
        k.workspace_files = vec![(String::from("/workspace/t/a.test.js"), Vec::new())];
    });
    let pod = rig.open(&green()).expect("open");
    let ok = |p: &str| (path(p), b"pass x\n".to_vec());
    for (files, written, why) in [
        (vec![ok("t/a.test.js")], 1, "something exists"),
        (vec![ok("t")], 1, "something exists"),
        (vec![ok("u/b.test.js")], 1, "No such file or directory"),
        (vec![ok("t/a.test.js/x")], 1, "Not a directory"),
        (
            vec![ok("t/one.test.js"), ok("t/a.test.js"), ok("t/two.test.js")],
            2,
            "something exists",
        ),
        (
            vec![ok("t/three.test.js"), ok(".git/x")],
            0,
            "repository metadata",
        ),
        (
            vec![ok("t/three.test.js"), ok("a/.git/config")],
            0,
            "repository metadata",
        ),
        (
            vec![(
                path("t/big.test.js"),
                vec![b'a'; boneli_app::MAX_PLANT_BYTES + 1],
            )],
            0,
            "over 65,536",
        ),
        (vec![(path("t/nul.test.js"), b"a\0b".to_vec())], 0, "NUL"),
    ] {
        let before = plant_execs(&rig).len();
        let got = rig.pods.plant(&pod, &files);
        assert!(
            matches!(&got, Err(ReplicaError::Failed { detail, .. }) if detail.contains(why)),
            "{why}: {got:?}"
        );
        assert_eq!(plant_execs(&rig).len() - before, written, "{why}");
    }
    // The file before the refusal stays; the one after was never written.
    assert!(rig.pods.plant(&pod, &[ok("t/one.test.js")]).is_err());
    assert_eq!(rig.pods.plant(&pod, &[ok("t/two.test.js")]), Ok(()));
    assert_eq!(
        rig.pods.plant(
            &pod,
            &[(
                path("t/max.test.js"),
                vec![b'a'; boneli_app::MAX_PLANT_BYTES]
            )]
        ),
        Ok(())
    );
    assert_eq!(
        rig.pods
            .plant(&ReplicaPodId::new(String::from("pod-0")), &[ok("x")]),
        Err(ReplicaError::UnknownPod)
    );
}

/// `export` is the sandbox's export of the pod; after `close` the pod is
/// unknown.
#[test]
fn export_after_close_is_unknown() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    assert_eq!(rig.pods.export(&pod), Ok(workspace().as_bytes().to_vec()));
    rig.pods.close(&pod).expect("close");
    assert_eq!(rig.pods.export(&pod), Err(ReplicaError::UnknownPod));
    assert_eq!(rig.pods.plant(&pod, &[]), Err(ReplicaError::UnknownPod));
}

/// `export_with_skipped` is the sandbox's, passed through as it is: the
/// workspace `export` gives and the listing in its order (ADR-089, D1);
/// after `close` the pod is unknown.
#[test]
fn export_with_skipped_passes_the_listing_through() {
    let rig = Rig::new();
    let listing = vec![
        boneli_app::SkippedNode {
            path: boneli_app::TreePath::parse(b"e.p").expect("a tree path"),
            kind: boneli_app::SkippedKind::Fifo,
        },
        boneli_app::SkippedNode {
            path: boneli_app::TreePath::parse(b"e").expect("a tree path"),
            kind: boneli_app::SkippedKind::EmptyDirectory,
        },
    ];
    let given = listing.clone();
    rig.sandbox.set(move |k| k.skipped = given);
    let pod = rig.open(&green()).expect("open");
    let got = rig
        .pods
        .export_with_skipped(&pod)
        .expect("export_with_skipped");
    assert_eq!(got.workspace, workspace().as_bytes());
    assert_eq!(got.skipped, listing);
    rig.pods.close(&pod).expect("close");
    assert_eq!(
        rig.pods.export_with_skipped(&pod),
        Err(ReplicaError::UnknownPod)
    );
}

/// `suites` and `adopt` read the configuration under the adapter's own
/// rules too: a seed database under the data prefix is `Config`.
#[test]
fn suites_and_adopt_take_the_adapters_rules() {
    let rig = Rig::new();
    let suites = rig.pods.suites(&green()).expect("suites");
    let names: Vec<(&str, u64)> = suites
        .iter()
        .map(|s| (s.name.as_str(), s.min_passed))
        .collect();
    assert_eq!(names, [("unit", 2), ("integration", 1)]);
    assert_eq!(suites[1].suffixes, [".int.js"]);
    let reserved = edited(
        "seed_database = \"fake_seed\"",
        "seed_database = \"rp_seed\"",
    );
    assert!(matches!(
        rig.pods.suites(&reserved),
        Err(ReplicaError::Config { .. })
    ));
    let adoption = boneli_app::Adoption {
        minimums: vec![(String::from("unit"), 2), (String::from("integration"), 1)],
        egress: Vec::new(),
        checks: Vec::new(),
    };
    assert!(matches!(
        rig.pods.adopt(&reserved, &adoption),
        Err(ReplicaError::Config { .. })
    ));
    let adopted = rig.pods.adopt(&green(), &adoption).expect("adopted");
    assert_eq!(rig.pods.egress(&adopted), Ok(Vec::new()));
    // The adopted form prepares without a broker and runs the same baseline.
    let prepared = rig
        .pods
        .prepare(&adopted, &workspace(), None)
        .result
        .expect("prepared without egress");
    let pod = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new())
        .expect("open");
    let report = rig
        .pods
        .test(&pod, &run("r1"), &Selection::Baseline)
        .expect("baseline");
    assert!(report.green);
}

/// One run of [`crate::pod::PLANT_SCRIPT`] on the host's own `/bin/sh`,
/// bounded by `timeout` so that a write that blocks (on a FIFO) fails the
/// test instead of hanging it.
fn plant_on_a_real_shell(path: &std::path::Path, content: &str) -> std::process::Output {
    std::process::Command::new("/usr/bin/timeout")
        .args([
            "10",
            crate::placement::SHELL,
            "-c",
            crate::pod::PLANT_SCRIPT,
        ])
        .arg(crate::pod::PLANT_NAME)
        .arg(path)
        .env_clear()
        .env(crate::pod::PLANT_VARIABLE, content)
        .output()
        .expect("timeout and sh run")
}

/// The plant script writes its content through the one open that creates
/// the temporary file, exclusively (review run 3 of #317, finding 2): with
/// the drawn name taken by a FIFO, as if a pod process had guessed it, the
/// script fails at once instead of waiting on the FIFO until the wall
/// limit, and nothing is planted. `mktemp -u` is replaced by `echo`, so
/// the drawn name is the template itself, where the FIFO sits.
#[test]
fn plant_script_writes_through_one_exclusive_open() {
    let script = crate::pod::PLANT_SCRIPT;
    assert!(script.contains("/bin/mktemp -u "), "{script}");
    assert!(
        script.contains("set -C; printf %s \"$C\" > \"$t\""),
        "{script}"
    );
    assert_eq!(script.matches("\"$t\"").count(), 6, "{script}");
    let dir = std::env::temp_dir().join(format!("boneli-replica-plant-x-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    let fifo = dir.join(".boneli-plant.XXXXXXXXXX");
    let made = std::process::Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    let target = dir.join("planted.test.js");
    let out = std::process::Command::new("/usr/bin/timeout")
        .args([
            "10",
            crate::placement::SHELL,
            "-c",
            &script.replacen("/bin/mktemp -u", "/bin/echo", 1),
        ])
        .arg(crate::pod::PLANT_NAME)
        .arg(&target)
        .env_clear()
        .env(crate::pod::PLANT_VARIABLE, "x\n")
        .output()
        .expect("timeout and sh run");
    let left = std::fs::symlink_metadata(&target).is_ok();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!left, "nothing is planted");
}

/// What is at a path, without following a link: the file type, the
/// target of a link, and the bytes of a regular file.
fn entry_at(
    path: &std::path::Path,
) -> Option<(std::fs::FileType, Option<std::path::PathBuf>, Vec<u8>)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    let target = std::fs::read_link(path).ok();
    let bytes = if meta.file_type().is_file() {
        std::fs::read(path).expect("read")
    } else {
        Vec::new()
    };
    Some((meta.file_type(), target, bytes))
}

/// The plant script on the host's own shell (ADR-072, D4): a fresh path
/// gets exactly the bytes as a private regular file; a regular file, a
/// directory, a FIFO, a link to a device, a dangling link and a link to a
/// file of the workspace at the path, and a missing parent, each fail the
/// exec and leave the path as it was; no temporary file stays behind.
#[test]
fn plant_script_on_a_real_shell() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = std::env::temp_dir().join(format!("boneli-replica-plant-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let scratch = Scratch(dir);
    let at = |name: &str| scratch.0.join(name);
    let content = "pass a $HOME `x` \"q\" 'q' ;\nfail b\n\n";
    let fresh = at("fresh $(true).test.js");
    let out = plant_on_a_real_shell(&fresh, content);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(std::fs::read(&fresh).expect("planted"), content.as_bytes());
    let meta = std::fs::symlink_metadata(&fresh).expect("planted");
    assert!(meta.file_type().is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    std::fs::write(at("tracked.test.js"), b"pass tracked\n").expect("tracked");
    std::fs::write(at("regular.test.js"), b"pass regular\n").expect("regular");
    std::fs::create_dir(at("directory.test.js")).expect("directory");
    let fifo = std::process::Command::new("/usr/bin/mkfifo")
        .arg(at("fifo.test.js"))
        .status()
        .expect("mkfifo runs");
    assert!(fifo.success());
    symlink("/dev/null", at("device.test.js")).expect("link to a device");
    symlink(at("nowhere"), at("dangling.test.js")).expect("dangling link");
    symlink(at("tracked.test.js"), at("tracked-link.test.js")).expect("link to a file");
    for name in [
        "regular.test.js",
        "directory.test.js",
        "fifo.test.js",
        "device.test.js",
        "dangling.test.js",
        "tracked-link.test.js",
        "missing/parent.test.js",
    ] {
        let path = at(name);
        let before = entry_at(&path);
        let started = std::time::Instant::now();
        let out = plant_on_a_real_shell(&path, "fail planted\n");
        // A refusal, not the 10 s bound on a write that blocked.
        assert!(started.elapsed().as_secs() < 5, "{name}: {out:?}");
        assert_eq!(out.status.code(), Some(1), "{name}: {out:?}");
        assert_eq!(entry_at(&path), before, "{name}: the path changed");
    }
    assert_eq!(
        std::fs::read(at("tracked.test.js")).expect("tracked"),
        b"pass tracked\n"
    );
    assert!(
        std::fs::symlink_metadata(at("nowhere")).is_err(),
        "nothing at the link's target"
    );
    let mut names: Vec<String> = std::fs::read_dir(&scratch.0)
        .expect("list")
        .map(|e| e.expect("entry").file_name().into_string().expect("UTF-8"))
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "dangling.test.js",
            "device.test.js",
            "directory.test.js",
            "fifo.test.js",
            "fresh $(true).test.js",
            "regular.test.js",
            "tracked-link.test.js",
            "tracked.test.js",
        ],
        "no temporary file stays"
    );
    assert_eq!(
        std::fs::read_dir(at("directory.test.js"))
            .expect("list")
            .count(),
        0,
        "nothing was linked into the directory"
    );
    // A directory, or a link to one, that appears after the existence
    // check takes `ln`'s link inside it; the check after `ln` still fails
    // the exec. The race is played by the script without its first check.
    let check = "if [ -e \"$1\" ] || [ -L \"$1\" ]; then echo \"$0: something exists at $1\" >&2; exit 1; fi; ";
    assert!(crate::pod::PLANT_SCRIPT.contains(check));
    let raced = crate::pod::PLANT_SCRIPT.replacen(check, "", 1);
    std::fs::create_dir(at("raced")).expect("raced");
    symlink(at("raced"), at("raced-link")).expect("link to a directory");
    for name in ["raced", "raced-link"] {
        let out = std::process::Command::new(crate::placement::SHELL)
            .args(["-c", &raced, crate::pod::PLANT_NAME])
            .arg(at(name))
            .env_clear()
            .env(crate::pod::PLANT_VARIABLE, "fail planted\n")
            .output()
            .expect("sh runs");
        assert_eq!(out.status.code(), Some(1), "{name}: {out:?}");
    }
}

/// The execs of [`crate::pod::PLANT_EMPTY_SCRIPT`] and of
/// [`crate::pod::PLANT_SCRIPT`], in order, by which script and the paths
/// they got.
fn plant_script_execs(rig: &Rig) -> Vec<(bool, Vec<String>)> {
    rig.sandbox
        .execs()
        .into_iter()
        .filter_map(|c| {
            let batch = match c.args.get(1).map(String::as_str) {
                Some(crate::pod::PLANT_EMPTY_SCRIPT) => true,
                Some(crate::pod::PLANT_SCRIPT) => false,
                _ => return None,
            };
            Some((batch, c.args[3..].to_vec()))
        })
        .collect()
}

/// What a path costs a batch (#303, ADR-082 D4): `/workspace/<name>`,
/// its NUL and its `argv` pointer.
fn charge(name: &str) -> usize {
    "/workspace/".len() + name.len() + 1 + crate::pod::PLANT_POINTER_BYTES
}

/// Empty files whose charges ([`charge`]) come to `bytes` in all, at the
/// workspace's root: 220 bytes each but the last.
fn empty_files(tag: &str, bytes: usize) -> Vec<(RelativePath, Vec<u8>)> {
    let mut files = Vec::new();
    let mut left = bytes;
    let mut n = 0;
    while left > 0 {
        let fixed = format!("{tag}{n:05}-");
        let wanted = if left >= 220 + 220 { 220 } else { left };
        let name = format!("{fixed}{}", "x".repeat(wanted - charge(&fixed)));
        assert_eq!(charge(&name), wanted);
        left -= wanted;
        n += 1;
        files.push((path(&name), Vec::new()));
    }
    files
}

/// `count` empty files of 12-character names, so each argument is 24
/// bytes with its NUL and each charge 32.
fn short_files(tag: char, count: usize) -> Vec<(RelativePath, Vec<u8>)> {
    (0..count)
        .map(|n| {
            let name = format!("{tag}{n:011}");
            assert_eq!(charge(&name), 32);
            (path(&name), Vec::new())
        })
        .collect()
}

/// What an exec costs the kernel's argument budget (`bprm_stack_limits`
/// in `fs/exec.c`): the file name it copies, every argument string
/// (`argv[0]` the program) and environment string with its NUL, and a
/// pointer for each.
fn exec_bytes(command: &boneli_app::Command) -> usize {
    let strings = 2 * (command.program.len() + 1)
        + command.args.iter().map(|a| a.len() + 1).sum::<usize>()
        + command
            .environment
            .iter()
            .map(|(k, v)| k.len() + v.len() + 2)
            .sum::<usize>();
    let pointers = 1 + command.args.len() + command.environment.len();
    strings + pointers * crate::pod::PLANT_POINTER_BYTES
}

/// The kernel's argument budget under a stack limit of at most 512 KiB:
/// `ARG_MAX`.
const KERNEL_ARGUMENT_FLOOR: usize = 131_072;

/// Consecutive empty files go in one exec of the batch script while their
/// charges, path, NUL and pointer, fit 98,301 bytes (#303, ADR-082 D4):
/// exactly that many is one exec, one byte more two. A file with content
/// between them keeps its own exec of the plant script, in order. No
/// content goes along.
#[test]
fn plant_writes_empty_files_in_one_exec() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    let fit = empty_files("a", crate::pod::PLANT_BATCH_BYTES);
    rig.pods.plant(&pod, &fit).expect("planted");
    let execs = plant_script_execs(&rig);
    assert_eq!(execs.len(), 1);
    assert!(execs[0].0);
    let want: Vec<String> = fit
        .iter()
        .map(|(p, _)| format!("/workspace/{}", p.as_str()))
        .collect();
    assert_eq!(execs[0].1, want);
    let exec = rig
        .sandbox
        .execs()
        .into_iter()
        .find(|c| c.args.get(1).map(String::as_str) == Some(crate::pod::PLANT_EMPTY_SCRIPT))
        .expect("the batch");
    assert_eq!(exec.program, SHELL);
    assert_eq!(exec.container.as_str(), "app");
    assert_eq!(
        exec.args[..3],
        ["-c", crate::pod::PLANT_EMPTY_SCRIPT, crate::pod::PLANT_NAME]
    );
    assert!(exec.environment.is_empty());
    let over = empty_files("b", crate::pod::PLANT_BATCH_BYTES + 1);
    rig.pods.plant(&pod, &over).expect("planted");
    let execs = plant_script_execs(&rig);
    assert_eq!(execs.len(), 3);
    assert_eq!(execs[1].1.len() + execs[2].1.len(), over.len());
    assert_eq!(execs[2].1.len(), 1);
    // A file with content splits the run and keeps its place.
    let mixed = vec![
        (path("m1"), Vec::new()),
        (path("m2"), Vec::new()),
        (path("m3.test.js"), b"pass m3\n".to_vec()),
        (path("m4"), Vec::new()),
    ];
    rig.pods.plant(&pod, &mixed).expect("planted");
    assert_eq!(
        plant_script_execs(&rig)[3..],
        [
            (
                true,
                vec![String::from("/workspace/m1"), String::from("/workspace/m2")]
            ),
            (false, vec![String::from("/workspace/m3.test.js")]),
            (true, vec![String::from("/workspace/m4")]),
        ]
    );
}

/// Short paths fill a batch with pointers (#303, ADR-082 D4): 4,095
/// arguments of 24 bytes are 98,280 bytes of
/// strings, under 98,301, but their pointers add 32,760 and the exec
/// would pass the kernel's 131,072. Charged 32 each they go in batches of
/// 3,071 (98,272 bytes) and 1,024, and every exec, the script and
/// `argv[0]` counted, stays under the floor; so does a full batch of any
/// paths, since a path's charge is its whole cost.
#[test]
fn plant_batch_fits_the_kernel_floor() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    let files = short_files('s', 4_095);
    rig.pods.plant(&pod, &files).expect("planted");
    let execs = plant_script_execs(&rig);
    let sizes: Vec<usize> = execs.iter().map(|(_, paths)| paths.len()).collect();
    assert_eq!(sizes, [3_071, 1_024]);
    let batches: Vec<boneli_app::Command> = rig
        .sandbox
        .execs()
        .into_iter()
        .filter(|c| c.args.get(1).map(String::as_str) == Some(crate::pod::PLANT_EMPTY_SCRIPT))
        .collect();
    assert_eq!(batches.len(), 2);
    let fixed = exec_bytes(&boneli_app::Command {
        args: batches[0].args[..3].to_vec(),
        ..batches[0].clone()
    });
    // ADR-082 D4 and PLANT_BATCH_BYTES's comment quote it.
    assert_eq!(fixed, 539);
    assert!(fixed + crate::pod::PLANT_BATCH_BYTES <= KERNEL_ARGUMENT_FLOOR);
    for batch in &batches {
        let paths = &batch.args[3..];
        let charged: usize = paths
            .iter()
            .map(|p| p.len() + 1 + crate::pod::PLANT_POINTER_BYTES)
            .sum();
        assert!(charged <= crate::pod::PLANT_BATCH_BYTES, "{charged}");
        assert_eq!(exec_bytes(batch), fixed + charged);
        assert!(exec_bytes(batch) <= KERNEL_ARGUMENT_FLOOR);
    }
}

/// The shell [`crate::pod::PLANT_EMPTY_SCRIPT`] runs in, started by the
/// host's `prlimit` under a stack limit of 256 KiB, so the kernel's
/// argument budget is its floor, 131,072 bytes, with `args` after the
/// program and no environment, as the batch exec has.
fn exec_under_a_small_stack(args: &[String]) -> std::process::Output {
    std::process::Command::new("/usr/bin/prlimit")
        .args(["--stack=262144", crate::placement::SHELL])
        .args(args)
        .env_clear()
        .output()
        .expect("prlimit runs")
}

/// The host's kernel takes each batch the adapter forms of the short
/// paths of [`plant_batch_fits_the_kernel_floor`] under a stack limit of
/// 256 KiB, and refuses (`E2BIG`) one exec of all 4,095, which a batch
/// rule that charged no pointer would form: the shell starts and
/// fails on the missing `/workspace`, or plants there, but never meets
/// `Argument list too long`.
#[test]
fn plant_batch_execs_under_a_small_stack() {
    let rig = Rig::new();
    let pod = rig.open(&green()).expect("open");
    let files = short_files('k', 4_095);
    rig.pods.plant(&pod, &files).expect("planted");
    let batches: Vec<Vec<String>> = rig
        .sandbox
        .execs()
        .into_iter()
        .filter(|c| c.args.get(1).map(String::as_str) == Some(crate::pod::PLANT_EMPTY_SCRIPT))
        .map(|c| c.args)
        .collect();
    assert_eq!(batches.len(), 2);
    let too_long = "Argument list too long";
    let mut whole = batches[0][..3].to_vec();
    whole.extend(batches.iter().flat_map(|b| b[3..].iter().cloned()));
    assert_eq!(whole.len(), 3 + 4_095);
    let out = exec_under_a_small_stack(&whole);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(126), "{err}");
    assert!(err.contains(too_long), "{err}");
    for batch in &batches {
        let out = exec_under_a_small_stack(batch);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains(too_long), "{err}");
        assert!(!matches!(out.status.code(), Some(126 | 127)), "{out:?}");
    }
}

/// The batch stops at the first path that fails (#303, ADR-082 D4): an
/// existing file, a directory or a missing parent there fails the call,
/// naming that path; the paths before it stay planted and none after it
/// is written.
#[test]
fn plant_batch_refusals() {
    let rig = Rig::knobs(|k| {
        k.workspace_files = vec![(String::from("/workspace/t/a.test.js"), Vec::new())];
    });
    let pod = rig.open(&green()).expect("open");
    let empty = |p: &str| (path(p), Vec::new());
    for (k, (bad, why)) in [
        ("t/a.test.js", "something exists at /workspace/t/a.test.js"),
        ("t", "something exists at /workspace/t"),
        ("u/x", "cannot plant /workspace/u/x"),
        ("t/a.test.js/x", "cannot plant /workspace/t/a.test.js/x"),
    ]
    .into_iter()
    .enumerate()
    {
        let before = format!("t/before{k}");
        let after = format!("t/after{k}");
        let got = rig
            .pods
            .plant(&pod, &[empty(&before), empty(bad), empty(&after)]);
        assert!(
            matches!(&got, Err(ReplicaError::Failed { detail, .. }) if detail.contains(why)),
            "{bad}: {got:?}"
        );
        // The one before stays; the one after was never written.
        assert!(rig.pods.plant(&pod, &[empty(&before)]).is_err(), "{bad}");
        assert_eq!(rig.pods.plant(&pod, &[empty(&after)]), Ok(()), "{bad}");
    }
}

/// One run of [`crate::pod::PLANT_EMPTY_SCRIPT`] on the host's own
/// `/bin/sh` over `paths`, bounded by `timeout` as
/// [`plant_on_a_real_shell`] is.
fn plant_batch_on_a_real_shell(script: &str, paths: &[std::path::PathBuf]) -> std::process::Output {
    std::process::Command::new("/usr/bin/timeout")
        .args(["10", crate::placement::SHELL, "-c", script])
        .arg(crate::pod::PLANT_NAME)
        .args(paths)
        .env_clear()
        .output()
        .expect("timeout and sh run")
}

/// The batch script on the host's own shell (#303, ADR-082 D4), path for
/// path what `plant_script_on_a_real_shell` pins for one file: fresh
/// paths (one starting with `-`, one with a space, one with a line break)
/// get private empty regular files; a regular file, a directory, a FIFO, a
/// link to a device, a dangling link, a link to a file of the workspace
/// and a missing parent each fail the exec there, naming the path, with
/// the path as it was, the paths before it planted, none after it written
/// and no temporary file left; a directory, or a link to one, that
/// appears after the check fails it too.
#[test]
fn plant_batch_script_on_a_real_shell() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = std::env::temp_dir().join(format!("boneli-replica-batch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let scratch = Scratch(dir);
    let at = |name: &str| scratch.0.join(name);
    let script = crate::pod::PLANT_EMPTY_SCRIPT;
    let fresh = [
        at("-dash.test.js"),
        at("a space.test.js"),
        at("line\nbreak.test.js"),
        at("$(true)"),
    ];
    let out = plant_batch_on_a_real_shell(script, &fresh);
    assert!(out.status.success(), "{out:?}");
    for path in &fresh {
        let meta = std::fs::symlink_metadata(path).expect("planted");
        assert!(meta.file_type().is_file(), "{path:?}");
        assert_eq!(meta.len(), 0, "{path:?}");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{path:?}");
    }
    std::fs::write(at("tracked.test.js"), b"pass tracked\n").expect("tracked");
    std::fs::write(at("regular.test.js"), b"pass regular\n").expect("regular");
    std::fs::create_dir(at("directory.test.js")).expect("directory");
    let fifo = std::process::Command::new("/usr/bin/mkfifo")
        .arg(at("fifo.test.js"))
        .status()
        .expect("mkfifo runs");
    assert!(fifo.success());
    symlink("/dev/null", at("device.test.js")).expect("link to a device");
    symlink(at("nowhere"), at("dangling.test.js")).expect("dangling link");
    symlink(at("tracked.test.js"), at("tracked-link.test.js")).expect("link to a file");
    for (k, name) in [
        "regular.test.js",
        "directory.test.js",
        "fifo.test.js",
        "device.test.js",
        "dangling.test.js",
        "tracked-link.test.js",
        "missing/parent.test.js",
    ]
    .into_iter()
    .enumerate()
    {
        let path = at(name);
        let (before, after) = (at(&format!("before-{k}")), at(&format!("after-{k}")));
        let entry = entry_at(&path);
        let started = std::time::Instant::now();
        let out =
            plant_batch_on_a_real_shell(script, &[before.clone(), path.clone(), after.clone()]);
        assert!(started.elapsed().as_secs() < 5, "{name}: {out:?}");
        assert_eq!(out.status.code(), Some(1), "{name}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("{}", path.display())),
            "{name}: {stderr}"
        );
        assert_eq!(entry_at(&path), entry, "{name}: the path changed");
        assert!(
            entry_at(&before).is_some_and(|(kind, _, bytes)| kind.is_file() && bytes.is_empty()),
            "{name}"
        );
        assert_eq!(entry_at(&after), None, "{name}: written after the failure");
    }
    assert_eq!(
        std::fs::read(at("tracked.test.js")).expect("tracked"),
        b"pass tracked\n"
    );
    assert!(std::fs::symlink_metadata(at("nowhere")).is_err());
    let left: Vec<String> = std::fs::read_dir(&scratch.0)
        .expect("list")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".boneli-plant."))
        .collect();
    assert!(left.is_empty(), "temporary files stay: {left:?}");
    assert_eq!(
        std::fs::read_dir(at("directory.test.js"))
            .expect("list")
            .count(),
        0,
        "nothing was linked into the directory"
    );
    // The race, played by the script without its first check, as for the
    // one-file script.
    let check = "if [ -e \"$p\" ] || [ -L \"$p\" ]; then echo \"$0: something exists at $p\" >&2; exit 1; fi; ";
    assert!(script.contains(check));
    let raced = script.replacen(check, "", 1);
    std::fs::create_dir(at("raced")).expect("raced");
    symlink(at("raced"), at("raced-link")).expect("link to a directory");
    for name in ["raced", "raced-link"] {
        let out = plant_batch_on_a_real_shell(&raced, &[at(name), at(&format!("{name}-after"))]);
        assert_eq!(out.status.code(), Some(1), "{name}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("is not the planted file"),
            "{name}: {out:?}"
        );
        assert_eq!(entry_at(&at(&format!("{name}-after"))), None, "{name}");
    }
}

// ------------------------------------------------- code checks (ADR-075)

/// The check execs of a rig, with their limits.
fn check_execs(rig: &Rig) -> Vec<(boneli_app::Command, Limits)> {
    rig.sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Exec {
                command, limits, ..
            } if command.program == "/fake/check" => Some((command, limits)),
            _ => None,
        })
        .collect()
}

/// A pod of `config` from `open_checked` and the runs of its checks.
fn checked(rig: &Rig, config: &ReplicaConfig) -> (ReplicaPodId, Vec<CodeCheckRun>) {
    let prepared = rig.prepare(config).expect("prepare");
    rig.pods
        .open_checked(&prepared, &workspace())
        .expect("open_checked")
}

/// The run of one lint of `args` and `failure_exit` on [`green`].
fn lint_run(rig: &Rig, args: &str, failure_exit: i32) -> CodeCheckRun {
    let (_, mut runs) = checked(
        rig,
        &with_check_tables(&check_table("lint", args, failure_exit)),
    );
    assert_eq!(runs.len(), 1, "{runs:?}");
    runs.remove(0)
}

/// Under a failure exit of 2: exit 0 is clean, 2 findings, and any other
/// code, a signal or the wall limit broken.
#[test]
fn code_check_exit_classification() {
    for (args, status, outcome) in [
        ("\"--exit=0\"", ExitStatus::Code(0), CodeCheckOutcome::Clean),
        (
            "\"--exit=2\"",
            ExitStatus::Code(2),
            CodeCheckOutcome::Findings,
        ),
        (
            "\"--exit=1\"",
            ExitStatus::Code(1),
            CodeCheckOutcome::Broken,
        ),
        (
            "\"--exit=255\"",
            ExitStatus::Code(255),
            CodeCheckOutcome::Broken,
        ),
        (
            "\"--signal=9\"",
            ExitStatus::Signal(9),
            CodeCheckOutcome::Broken,
        ),
        (
            "\"--timeout\"",
            ExitStatus::TimedOut,
            CodeCheckOutcome::Broken,
        ),
    ] {
        let rig = Rig::new();
        let got = lint_run(&rig, args, 2);
        assert_eq!(
            (got.check, got.status, got.outcome),
            (CodeCheck::Lint, status, outcome),
            "{args}"
        );
    }
}

/// A check is one exec in the first container with the check's program,
/// arguments, variables and limits, its refusals carried; no report is
/// removed, and `open_checked` gives the runs lint first.
#[test]
fn code_check_runs_as_configured() {
    let rig = Rig::new();
    let (_, runs) = checked(&rig, &with_checks());
    let summary: Vec<_> = runs.iter().map(|r| (r.check, r.outcome)).collect();
    assert_eq!(
        summary,
        [
            (CodeCheck::Lint, CodeCheckOutcome::Clean),
            (CodeCheck::Typecheck, CodeCheckOutcome::Findings)
        ]
    );
    let (command, limits) = check_execs(&rig).pop().expect("a check exec");
    assert_eq!(command.container.as_str(), "app");
    assert_eq!(command.program, "/fake/check");
    assert_eq!(command.args, ["--exit=2", "/workspace/tsconfig.json"]);
    assert_eq!(
        command.environment,
        [(String::from("TOOL"), String::from("typecheck"))]
    );
    assert_eq!(
        limits,
        Limits {
            wall_ms: 30_000,
            output_bytes: 16_384
        }
    );
    assert_eq!(check_execs(&rig).len(), 2);
    let rig = Rig::new();
    let got = lint_run(&rig, "\"--exit=0\", \"--refused\"", 1);
    assert_eq!(got.refusals.entries.len(), 1, "{got:?}");
    assert_eq!(got.refusals.entries[0].syscall, "unshare");
}

/// After both checks the bound of live copies holds as many runs as
/// before, and the next is `Data`.
#[test]
fn code_check_takes_no_copy() {
    let rig = Rig::new();
    let (pod, runs) = checked(&rig, &with_checks());
    assert_eq!(runs.len(), 2);
    for k in 0..3 {
        rig.pods
            .run_data(&pod, &run(&format!("r{k}")))
            .expect("a copy");
    }
    assert!(
        matches!(
            rig.pods.run_data(&pod, &run("r3")),
            Err(ReplicaError::Data { .. })
        ),
        "a fourth copy"
    );
}

/// A configuration without checks runs none in `open_checked`, and
/// plain `open` runs none whatever the configuration declares.
#[test]
fn undeclared_code_check_runs_nothing() {
    let rig = Rig::new();
    let (_, runs) = checked(&rig, &green());
    assert!(runs.is_empty(), "{runs:?}");
    assert!(check_execs(&rig).is_empty());
    rig.open(&with_checks()).expect("open");
    assert!(check_execs(&rig).is_empty());
    let prepared = rig.prepare(&green()).expect("prepare");
    assert_eq!(rig.pods.code_checks(&prepared), Ok(Vec::new()));
    let prepared = rig.prepare(&with_checks()).expect("prepare");
    assert_eq!(
        rig.pods.code_checks(&prepared),
        Ok(vec![CodeCheck::Lint, CodeCheck::Typecheck])
    );
}

/// Output past the check's bound fails the exec: `open_checked` is
/// `Failed` naming the check, for a check before setup and one after it,
/// and the pod is destroyed and the layer not left in use.
#[test]
fn code_check_exec_error_is_failed() {
    for after_setup in [false, true] {
        let rig = Rig::new();
        let config = with_check_tables(&check_table_at(
            "lint",
            "\"--exit=0\", \"--stdout=16385\"",
            1,
            after_setup,
        ));
        let prepared = rig.prepare(&config).expect("prepare");
        let got = rig.pods.open_checked(&prepared, &workspace());
        assert!(
            matches!(&got, Err(ReplicaError::Failed { detail, .. }) if detail.contains("lint check")),
            "{got:?}"
        );
        let calls = rig.sandbox.calls();
        assert!(
            calls.iter().any(|c| matches!(c, Call::Destroy(_))),
            "{calls:?}"
        );
        assert_eq!(
            calls.iter().any(|c| matches!(c, Call::Start { .. })),
            after_setup,
            "{calls:?}"
        );
        assert_eq!(rig.pods.release(&prepared), Ok(()));
    }
}

/// The tail keeps the last 4,096 bytes of stderr then stdout, escaped,
/// `...` in front when it was cut; less is kept whole, nothing is empty.
/// The size is ADR-075 D5's number, pinned here: the expectation below is
/// computed from the constant.
#[test]
fn code_check_tail_is_bounded() {
    assert_eq!(CODE_CHECK_TAIL_BYTES, 4_096);
    let stderr = b"check said 0\n";
    for (bytes, cut) in [
        (10_000, true),
        (CODE_CHECK_TAIL_BYTES - stderr.len(), false),
    ] {
        let rig = Rig::new();
        let got = lint_run(&rig, &format!("\"--exit=0\", \"--stdout={bytes}\""), 1);
        let mut output = stderr.to_vec();
        output.extend((0..bytes).map(|k| b"0123456789"[k % 10]));
        let kept = &output[output.len().saturating_sub(CODE_CHECK_TAIL_BYTES)..];
        let escaped = kept.escape_ascii().to_string();
        let want = if cut {
            format!("...{escaped}")
        } else {
            escaped
        };
        assert_eq!(got.tail, want, "{bytes}");
    }
    let rig = Rig::new();
    let got = lint_run(&rig, "\"--exit=0\", \"--quiet\"", 1);
    assert_eq!(got.tail, "");
}

/// The runner paths of a configuration with checks add each check's
/// configuration paths and the paths its command names.
#[test]
fn code_check_paths_are_runner_paths() {
    let rig = Rig::new();
    let prepared = rig.prepare(&with_checks()).expect("prepare");
    assert_eq!(
        rig.pods.runner_paths(&prepared),
        Ok(vec![
            path("setup/fake.js"),
            path("fake.config.js"),
            path("biome.json"),
            path("tsconfig.json"),
        ])
    );
}

/// `open_checked` runs a check that needs no setup output right after the
/// pod's create, before any service starts and before any setup or data
/// step, and one after setup right after the setup steps and before the
/// data steps (ADR-075, D3): the setup step that rewrites what the checks
/// read comes between them, so the lint is clean and the typecheck reads
/// the rewrite.
#[test]
fn code_checks_run_at_their_time() {
    let rig = Rig::new();
    let (_, runs) = checked(&rig, &checks_first());
    let summary: Vec<_> = runs
        .iter()
        .map(|r| (r.check, r.status, r.outcome))
        .collect();
    assert_eq!(
        summary,
        [
            (
                CodeCheck::Lint,
                ExitStatus::Code(0),
                CodeCheckOutcome::Clean
            ),
            (
                CodeCheck::Typecheck,
                ExitStatus::Code(2),
                CodeCheckOutcome::Findings
            )
        ]
    );
    let order: Vec<String> = rig
        .sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Exec { command, .. } if command.program == "/fake/check" => {
                Some(format!("check {}", command.environment[0].1))
            }
            Call::Exec { command, .. } if command.program == "/fake/step" => {
                command.args.iter().find(|a| !a.starts_with("--")).cloned()
            }
            Call::Start { .. } => Some(String::from("service")),
            _ => None,
        })
        .collect();
    let at = |what: &str| order.iter().position(|o| o == what).expect(what);
    assert!(at("check lint") < at("service"), "{order:?}");
    assert!(at("setup-2") < at("check typecheck"), "{order:?}");
    assert!(at("check typecheck") < at("seed"), "{order:?}");
}

/// A service in the first container, which holds the workspace, outlives
/// the gates' check of what the open wrote (ADR-079, D1): a `Verify` pod
/// of such a configuration is refused before it exists, through `open`
/// and `open_checked`; an `Agent` pod still opens, and the layer stays
/// releasable.
#[test]
fn verify_pod_refuses_a_service_beside_the_workspace() {
    let rig = Rig::new();
    let config = edited_free(
        "name = \"postgres\"\ncontainer = \"db\"",
        "name = \"postgres\"\ncontainer = \"app\"",
    );
    let prepared = rig.prepare(&config).expect("prepare");
    let creates = rig.sandbox.creates();
    let refused = |got: Result<ReplicaPodId, ReplicaError>| {
        assert!(
            matches!(&got, Err(ReplicaError::Config { detail })
                if detail.starts_with("service 0 runs in the container \"app\"")
                    && detail.ends_with("(ADR-079, D1; ADR-086, D1)")),
            "{got:?}"
        );
    };
    refused(
        rig.pods
            .open(&prepared, Phase::Verify, &workspace(), Vec::new()),
    );
    refused(
        rig.pods
            .open_checked(&prepared, &workspace())
            .map(|(pod, _)| pod),
    );
    assert_eq!(rig.sandbox.creates(), creates, "no pod was created");
    let pod = rig
        .pods
        .open(&prepared, Phase::Agent, &workspace(), Vec::new())
        .expect("an Agent pod opens");
    rig.pods.close(&pod).expect("close");
    rig.pods.release(&prepared).expect("release");
    assert_eq!(rig.sandbox.live_layers(), 0);
    // The service in its own container: the Verify pod opens.
    let prepared = rig.prepare(&green()).expect("prepare");
    let pod = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new())
        .expect("a Verify pod opens");
    rig.pods.close(&pod).expect("close");
}

// ------------------------------------------------ check probe (ADR-080)

/// The words of the `/fake/step` execs after the last create, in order.
fn step_words(rig: &Rig) -> Vec<String> {
    let calls = rig.sandbox.calls();
    let last = calls
        .iter()
        .rposition(|c| matches!(c, Call::Create(_)))
        .expect("a create");
    calls[last..]
        .iter()
        .filter_map(|c| match c {
            Call::Exec { command, .. } if command.program == "/fake/step" => {
                command.args.last().cloned()
            }
            _ => None,
        })
        .collect()
}

/// What the last pod ran, in order: the probe's lines and read-backs,
/// services, setup steps and checks.
fn probe_order(rig: &Rig) -> Vec<&'static str> {
    let calls = rig.sandbox.calls();
    let last = calls
        .iter()
        .rposition(|c| matches!(c, Call::Create(_)))
        .expect("a create");
    calls[last..]
        .iter()
        .filter_map(|c| match c {
            Call::Start { .. } => Some("service"),
            Call::Exec { command, .. } => match command.program.as_str() {
                "/fake/step" => Some("step"),
                "/fake/check" => Some("check"),
                _ => match command.args.get(1).map(String::as_str) {
                    Some(READ_REGULAR) => Some("read"),
                    Some(PROBE_START) => Some("write"),
                    Some(PROBE_LOOK) => Some("look"),
                    Some(PROBE_CREATE) => Some("create"),
                    Some(PROBE_REMOVE) => Some("remove"),
                    Some(PROBE_LOOK_ABSENT) => Some("absent"),
                    _ => None,
                },
            },
            _ => None,
        })
        .collect()
}

/// A probe of checks that run after setup runs the services and setup
/// steps, then the checks, and no data step; the pod is destroyed and the
/// layer free.
#[test]
fn probe_checks_stops_after_the_last_check() {
    let rig = Rig::new();
    let prepared = rig.prepare(&checks_first()).expect("prepare");
    let runs = rig
        .pods
        .probe_checks(&prepared, &workspace(), &[])
        .expect("probe_checks")
        .runs;
    let summary: Vec<_> = runs.iter().map(|r| (r.check, r.outcome)).collect();
    assert_eq!(
        summary,
        [
            (CodeCheck::Lint, CodeCheckOutcome::Clean),
            (CodeCheck::Typecheck, CodeCheckOutcome::Findings)
        ]
    );
    assert_eq!(step_words(&rig), ["setup-1", "setup-2"]);
    assert!(rig.data().loads.is_empty(), "no template database");
    assert!(
        rig.sandbox
            .calls()
            .last()
            .is_some_and(|c| matches!(c, Call::Destroy(_))),
        "the pod is destroyed last"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.pods.release(&prepared), Ok(()));
}

/// A probe of checks that all run before setup starts no service and
/// runs no step at all.
#[test]
fn probe_checks_before_setup_runs_no_step() {
    let rig = Rig::new();
    let config = with_check_tables(&check_table_at("lint", "\"--exit=0\"", 1, false));
    let prepared = rig.prepare(&config).expect("prepare");
    let creates = rig.sandbox.creates();
    let runs = rig
        .pods
        .probe_checks(&prepared, &workspace(), &[])
        .expect("probe_checks")
        .runs;
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(rig.sandbox.creates(), creates + 1);
    assert!(step_words(&rig).is_empty());
    assert!(
        !rig.sandbox
            .calls()
            .iter()
            .skip_while(|c| !matches!(c, Call::Create(spec) if spec.phase == Phase::Verify))
            .any(|c| matches!(c, Call::Start { .. })),
        "no service"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// The probe writes the planted bytes before the check before setup,
/// the base bytes before the services and setup, and the planted bytes
/// again before the check after setup, each write read back; setup, which
/// fails on a plant, sees none (ADR-080, D3). With both checks after
/// setup nothing is written before it.
#[test]
fn probe_checks_writes_around_the_checks() {
    probe_writes(
        &probe_config(),
        &[
            "write", "read", "check", "write", "read", "service", "step", "step", "look", "write",
            "read", "check",
        ],
    );
    probe_writes(
        &probe_after_only(),
        &[
            "service", "step", "step", "look", "write", "read", "check", "check",
        ],
    );
}

/// Each check of `config` finds its own plant only, and the pod ran
/// `want_order`.
fn probe_writes(config: &ReplicaConfig, want_order: &[&str]) {
    let rig = probe_rig();
    let prepared = rig.prepare(config).expect("prepare");
    for (line, want) in [
        (
            "lint-finding",
            [CodeCheckOutcome::Findings, CodeCheckOutcome::Clean],
        ),
        (
            "type-finding",
            [CodeCheckOutcome::Clean, CodeCheckOutcome::Findings],
        ),
    ] {
        let probed = rig
            .pods
            .probe_checks(&prepared, &workspace(), &probe_files(line))
            .expect("probe_checks");
        assert_eq!(probed.skipped, []);
        let got: Vec<_> = probed.runs.iter().map(|r| r.outcome).collect();
        assert_eq!(got, want, "{line}");
        assert_eq!(probe_order(&rig), want_order, "{line}");
    }
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.pods.release(&prepared), Ok(()));
}

/// A write whose read-back differs from the bytes is `Failed` naming the
/// file, and no pod is left.
#[test]
fn probe_checks_write_is_read_back() {
    let rig = probe_rig();
    let prepared = rig.prepare(&probe_config()).expect("prepare");
    rig.sandbox.set(|k| k.place_corrupt_at = Some(3));
    let got = rig
        .pods
        .probe_checks(&prepared, &workspace(), &probe_files("lint-finding"));
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail, .. })
            if detail.contains("probe file 0") && detail.contains("not the")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.pods.release(&prepared), Ok(()));
}

/// What setup changed stays as it left it (ADR-080, D3): a file it
/// regenerated, one it appended to, one it made a link and one it removed
/// get no write after setup and are named in the order given, with both
/// runs given; a file it left alone beside them is planted, so the
/// typecheck finds that plant and nothing where all were changed.
#[test]
fn probe_checks_leaves_what_setup_changed() {
    let appended = format!("--write=src/gen.ts:{PROBE_BASE}more");
    for (setup, changed) in [
        ("--write=src/gen.ts:generated", "src/gen.ts"),
        (appended.as_str(), "src/gen.ts"),
        ("--link=src/link.ts", "src/link.ts"),
        ("--remove=src/old.ts", "src/old.ts"),
    ] {
        let rig = probe_rig();
        let config = probe_config_after(&[setup], &[]);
        let prepared = rig.prepare(&config).expect("prepare");
        let kept = probe_file("src/a.ts", "type-finding");
        let gone = probe_file(changed, "type-finding");
        for (files, typecheck, writes_after) in [
            (
                vec![gone.clone(), kept.clone()],
                CodeCheckOutcome::Findings,
                1,
            ),
            (vec![gone.clone()], CodeCheckOutcome::Clean, 0),
        ] {
            let probed = rig
                .pods
                .probe_checks(&prepared, &workspace(), &files)
                .expect("probe_checks");
            assert_eq!(probed.skipped, [path(changed)], "{setup}");
            let got: Vec<_> = probed.runs.iter().map(|r| (r.check, r.outcome)).collect();
            assert_eq!(
                got,
                [
                    (CodeCheck::Lint, CodeCheckOutcome::Clean),
                    (CodeCheck::Typecheck, typecheck)
                ],
                "{setup}"
            );
            let order = probe_order(&rig);
            let setup_done = order.iter().rposition(|w| *w == "step").expect("setup ran");
            let after = &order[setup_done..];
            let count = |word: &str| after.iter().filter(|w| **w == word).count();
            assert_eq!(count("look"), files.len(), "{setup}");
            assert_eq!(count("write"), writes_after, "{setup}");
        }
        assert_eq!(rig.pods.release(&prepared), Ok(()));
    }
    // Every place changed at once.
    let rig = probe_rig();
    let config = probe_config_after(
        &["--write=src/gen.ts:generated", "--link=src/link.ts"],
        &["--remove=src/old.ts"],
    );
    let prepared = rig.prepare(&config).expect("prepare");
    let files = ["src/old.ts", "src/gen.ts", "src/link.ts"].map(|p| probe_file(p, "type-finding"));
    let probed = rig
        .pods
        .probe_checks(&prepared, &workspace(), &files)
        .expect("probe_checks");
    assert_eq!(
        probed.skipped,
        ["src/old.ts", "src/gen.ts", "src/link.ts"].map(path)
    );
    let got: Vec<_> = probed.runs.iter().map(|r| r.outcome).collect();
    assert_eq!(got, [CodeCheckOutcome::Clean, CodeCheckOutcome::Clean]);
}

/// Only a file setup changed is skipped (ADR-080, D3): a look that fails
/// (a missing `head`, or `head`'s own error), a write after setup that
/// fails, and a place that is missing before a check before setup are
/// `Failed` naming the file, and no pod is left. With every check after
/// setup the look is the first to read the place, so a missing one is
/// skipped.
#[test]
fn probe_checks_failure_is_no_skip() {
    type Fault = fn(&mut Knobs);
    let cases: [(&str, Fault); 5] = [
        ("reading what setup left of probe file 0", |k| {
            k.look_exit = Some(127);
        }),
        ("reading what setup left of probe file 0", |k| {
            k.look_exit = Some(1);
        }),
        // Appends 0 and 1 are the writes before the lint and before setup.
        ("writing the planted bytes of probe file 0", |k| {
            k.append_fails_at = Some(2);
        }),
        ("writing the base bytes of probe file 0", |k| {
            k.append_fails_at = Some(1);
        }),
        ("no regular file", |k| k.workspace_files.clear()),
    ];
    for (want, fault) in cases {
        let rig = probe_rig();
        let prepared = rig.prepare(&probe_config()).expect("prepare");
        rig.sandbox.set(fault);
        let got = rig
            .pods
            .probe_checks(&prepared, &workspace(), &probe_files("lint-finding"));
        assert!(
            matches!(&got, Err(ReplicaError::Failed { detail, .. })
                if detail.contains(want) && detail.contains("src/a.ts")),
            "{want}: {got:?}"
        );
        assert_eq!(rig.sandbox.live_pods(), 0);
        assert_eq!(rig.pods.release(&prepared), Ok(()));
    }
    let rig = probe_rig();
    let prepared = rig
        .prepare(&probe_config_at(&[], &[], true))
        .expect("prepare");
    rig.sandbox.set(|k| k.workspace_files.clear());
    let got = rig
        .pods
        .probe_checks(&prepared, &workspace(), &probe_files("type-finding"))
        .expect("the place is skipped");
    assert_eq!(got.skipped, [path("src/a.ts")]);
    let outcomes: Vec<_> = got.runs.iter().map(|r| r.outcome).collect();
    assert_eq!(outcomes, [CodeCheckOutcome::Clean, CodeCheckOutcome::Clean]);
}

/// One run of a probe line on the host's own `/bin/sh`, bounded as
/// [`plant_on_a_real_shell`] is, under a `PATH` the line must not use.
fn probe_line(script: &str, path: &std::path::Path, extra: &[&str]) -> std::process::Output {
    std::process::Command::new("/usr/bin/timeout")
        .args(["10", crate::placement::SHELL, "-c", script])
        .arg(crate::pod::PROBE_NAME)
        .arg(path)
        .args(extra)
        .env_clear()
        .env("PATH", "/nowhere")
        .output()
        .expect("timeout and sh run")
}

/// The probe's two lines on the host's own shell (ADR-080, D3). On a
/// regular file the look gives its first bytes and the start empties it in
/// place, the same inode with the same mode. On a missing file, a link to
/// a regular file, a dangling link, a directory, a FIFO and a file without
/// read or write permission the look ends with [`PROBE_NOT_LEFT`] and
/// prints nothing; on all but the last the start ends with 1; and no line
/// changes what is there.
#[test]
fn probe_lines_on_a_real_shell() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(format!("boneli-replica-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);
    let at = |name: &str| scratch.0.join(name);
    let mode = |path: &std::path::Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };

    let place = at("a $(true) `x` \"q\".ts");
    let base = b"export const a = 1;\n";
    std::fs::write(&place, base).expect("place");
    mode(&place, 0o640);
    let inode = std::fs::metadata(&place).expect("place").ino();
    for (first, want) in [("21", &base[..]), ("20", &base[..]), ("6", &b"export"[..])] {
        let out = probe_line(PROBE_LOOK, &place, &[first]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert_eq!(out.stdout, want);
    }
    let out = probe_line(PROBE_START, &place, &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let meta = std::fs::metadata(&place).expect("place");
    assert_eq!((meta.len(), meta.ino()), (0, inode));
    assert_eq!(meta.permissions().mode() & 0o777, 0o640);

    std::fs::write(at("tracked.ts"), base).expect("tracked");
    symlink(at("tracked.ts"), at("link.ts")).expect("link");
    symlink(at("nowhere"), at("dangling.ts")).expect("dangling link");
    std::fs::create_dir(at("directory.ts")).expect("directory");
    let fifo = std::process::Command::new("/usr/bin/mkfifo")
        .arg(at("fifo.ts"))
        .status()
        .expect("mkfifo runs");
    assert!(fifo.success());
    for name in [
        "missing.ts",
        "link.ts",
        "dangling.ts",
        "directory.ts",
        "fifo.ts",
    ] {
        let path = at(name);
        let before = entry_at(&path);
        let look = probe_line(PROBE_LOOK, &path, &["100"]);
        assert_eq!(look.status.code(), Some(PROBE_NOT_LEFT), "{name}: {look:?}");
        assert!(look.stdout.is_empty(), "{name}: {look:?}");
        let start = probe_line(PROBE_START, &path, &[]);
        assert_eq!(start.status.code(), Some(1), "{name}: {start:?}");
        assert_eq!(entry_at(&path), before, "{name}: the path changed");
    }
    assert_eq!(std::fs::read(at("tracked.ts")).expect("tracked"), base);
    assert!(std::fs::symlink_metadata(at("nowhere")).is_err());
    // Root reads and writes past the mode bits.
    if std::fs::metadata(&scratch.0).expect("scratch").uid() != 0 {
        for bits in [0o444, 0o222] {
            mode(&at("tracked.ts"), bits);
            let look = probe_line(PROBE_LOOK, &at("tracked.ts"), &["100"]);
            assert_eq!(look.status.code(), Some(PROBE_NOT_LEFT), "{bits:o}");
            assert!(look.stdout.is_empty());
        }
        mode(&at("tracked.ts"), 0o644);
        assert_eq!(std::fs::read(at("tracked.ts")).expect("tracked"), base);
    }
}

/// The lines that open a file of the pod's decide on the descriptor of
/// their one open (review run 3 of #317, finding 4), on the host's own
/// shell. [`READ_REGULAR`] reads a regular file whole, ends with 1 where
/// nothing is, and refuses a FIFO at once with [`NOT_REGULAR`], with no
/// writer on it (an open for reading alone would wait for one until the
/// wall limit) and with no second look. The probe's start, append and
/// look, with their look at the path taken out, as if a FIFO came between
/// that look and the open, refuse a FIFO at once too and still write and
/// read a regular file. `timeout` ends a line that waits with 124.
#[test]
fn opened_lines_decide_on_their_descriptor() {
    use std::os::unix::fs::PermissionsExt;
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(format!("boneli-replica-opened-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);
    let at = |name: &str| scratch.0.join(name);
    let fifo = at("fifo");
    let made = std::process::Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(made.success());

    std::fs::write(at("report.xml"), b"<testsuites/>\n").expect("report");
    let out = probe_line(READ_REGULAR, &at("report.xml"), &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(out.stdout, b"<testsuites/>\n");
    let out = probe_line(READ_REGULAR, &at("missing.xml"), &[]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        !at("missing.xml").exists(),
        "nothing is created where nothing was"
    );
    let out = probe_line(READ_REGULAR, &fifo, &[]);
    assert_eq!(out.status.code(), Some(NOT_REGULAR), "{out:?}");
    std::fs::create_dir(at("directory.xml")).expect("directory");
    let out = probe_line(READ_REGULAR, &at("directory.xml"), &[]);
    assert!(
        !matches!(out.status.code(), Some(0 | 124)),
        "a directory is no report: {out:?}"
    );

    let look = "[ -f \"$1\" ] && [ ! -L \"$1\" ] && [ -r \"$1\" ] && [ -w \"$1\" ]";
    let write = "[ -f \"$1\" ] && [ ! -L \"$1\" ]";
    for (script, check, extra, refused) in [
        (PROBE_START, write, &[][..], 1),
        (PROBE_APPEND, write, &["eA=="][..], 1),
        (PROBE_LOOK, look, &["100"][..], PROBE_NOT_LEFT),
    ] {
        assert!(script.contains(check), "{script}");
        let opened = script.replacen(check, "true", 1);
        let out = probe_line(&opened, &fifo, extra);
        assert_eq!(out.status.code(), Some(refused), "{script}: {out:?}");
    }
    let file = at("a.ts");
    std::fs::write(&file, b"base\n").expect("probe file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let line = |script: &str, check: &str, extra: &[&str]| {
        probe_line(&script.replacen(check, "true", 1), &file, extra)
    };
    let out = line(PROBE_LOOK, look, &["100"]);
    assert_eq!(
        (out.status.code(), &out.stdout[..]),
        (Some(0), &b"base\n"[..]),
        "{out:?}"
    );
    let out = line(PROBE_START, write, &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(std::fs::read(&file).expect("read"), b"");
    let out = line(PROBE_APPEND, write, &["eA=="]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let out = line(PROBE_APPEND, write, &["eQ=="]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(std::fs::read(&file).expect("read"), b"xy");
}

/// After their one open the lines use only its descriptor, never the
/// path again (review run 3 of #317, finding 4), on the host's own shell:
/// each runs with a seam after its `exec 3<>` that moves the file away and
/// puts a decoy at the path, as a pod process could between the open and
/// the use. The read and the look still give the opened file's bytes, the
/// start empties it and the append appends to it, and the decoy stays as
/// it was. The seam is the test's copy of the script; the production text
/// is unchanged.
#[test]
fn opened_lines_ignore_a_swap_after_the_open() {
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(format!("boneli-replica-swap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);
    let file = scratch.0.join("a.ts");
    let moved = scratch.0.join("a.ts.old");
    let open = "exec 3<>\"$1\"; ";
    let seam = "/usr/bin/mv -- \"$1\" \"$1.old\"; printf decoy > \"$1\"; ";
    for (script, extra, out, left) in [
        (READ_REGULAR, &[][..], &b"base\n"[..], &b"base\n"[..]),
        (PROBE_LOOK, &["100"][..], &b"base\n"[..], &b"base\n"[..]),
        (PROBE_START, &[][..], &b""[..], &b""[..]),
        (PROBE_APPEND, &["eA=="][..], &b""[..], &b"base\nx"[..]),
    ] {
        assert_eq!(script.matches(open).count(), 1, "{script}");
        let swapped = script.replacen(open, &format!("{open}{seam}"), 1);
        let _ = std::fs::remove_file(&moved);
        std::fs::write(&file, b"base\n").expect("the file");
        let got = probe_line(&swapped, &file, extra);
        assert_eq!(got.status.code(), Some(0), "{script}: {got:?}");
        assert_eq!(got.stdout, out, "{script}");
        assert_eq!(std::fs::read(&moved).expect("moved"), left, "{script}");
        assert_eq!(std::fs::read(&file).expect("decoy"), b"decoy", "{script}");
    }
}

/// A probe whose pod cannot be destroyed is `Failed` naming it, and the
/// layer is not left in use, as `close` leaves it.
#[test]
fn probe_checks_destroy_failure_is_failed() {
    let rig = Rig::new();
    let prepared = rig.prepare(&with_checks()).expect("prepare");
    rig.sandbox.set(|k| k.destroy_fails = true);
    let got = rig.pods.probe_checks(&prepared, &workspace(), &[]);
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail, .. }) if detail.contains("probe's pod")),
        "{got:?}"
    );
    rig.sandbox.set(|k| k.destroy_fails = false);
    assert_eq!(rig.pods.release(&prepared), Ok(()));
}

/// An unknown layer is `UnknownPrepared`, with no pod.
#[test]
fn probe_checks_of_unknown_layer() {
    let rig = Rig::new();
    let creates = rig.sandbox.creates();
    let got = rig.pods.probe_checks(
        &boneli_app::PreparedId::new(String::from("none")),
        &workspace(),
        &[],
    );
    assert_eq!(got, Err(ReplicaError::UnknownPrepared));
    assert_eq!(rig.sandbox.creates(), creates);
}

/// `adopt` keeps the check tables it is told to keep, drops the others,
/// and the result reloads to what `code_checks` reports.
#[test]
fn adopt_keeps_only_kept_checks() {
    let rig = Rig::new();
    let suites = rig.pods.suites(&with_checks()).expect("suites");
    for kept in [
        vec![CodeCheck::Lint],
        vec![CodeCheck::Typecheck],
        Vec::new(),
        vec![CodeCheck::Typecheck, CodeCheck::Lint],
    ] {
        let adoption = boneli_app::Adoption {
            minimums: suites
                .iter()
                .map(|s| (s.name.clone(), s.min_passed))
                .collect(),
            egress: rig.pods.egress(&with_checks()).expect("egress"),
            checks: kept.clone(),
        };
        let adopted = rig.pods.adopt(&with_checks(), &adoption).expect("adopted");
        let text = String::from_utf8(adopted.bytes.clone()).expect("UTF-8");
        assert_eq!(
            text.contains("[checks.lint]"),
            kept.contains(&CodeCheck::Lint)
        );
        assert_eq!(
            text.contains("[checks.typecheck]"),
            kept.contains(&CodeCheck::Typecheck)
        );
        let prepared = rig.prepare(&adopted).expect("prepare");
        let mut want = kept.clone();
        want.sort();
        assert_eq!(rig.pods.code_checks(&prepared), Ok(want));
    }
}

// ------------------------------------------------- scratch reset (#299)

/// Whether `c` is the scratch reset (ADR-086, D1).
fn is_reset(c: &boneli_app::Command) -> bool {
    c.program == SHELL && c.args.get(1).map(String::as_str) == Some(RESET_SCRIPT)
}

/// The reset's arguments with `folders` to make.
fn reset_args(folders: &[&str]) -> Vec<String> {
    [
        "-c",
        RESET_SCRIPT,
        RESET_NAME,
        "/tmp",
        "/dev/shm",
        "/proc/sysvipc",
    ]
    .iter()
    .chain(folders)
    .map(|a| String::from(*a))
    .collect()
}

/// The execs from call `from` on, with their limits.
fn execs_since(rig: &Rig, from: usize) -> Vec<(boneli_app::Command, Limits)> {
    rig.sandbox.calls()[from..]
        .iter()
        .filter_map(|c| match c {
            Call::Exec {
                command, limits, ..
            } => Some((command.clone(), *limits)),
            _ => None,
        })
        .collect()
}

/// A `Verify` open's last exec is the reset, in the first container,
/// with no variable, under the tool limits, making the folders the
/// configuration names; a plain open and `open_checked` alike, each with
/// two resets (ADR-086, D1).
#[test]
fn verify_open_resets_scratch_last() {
    let rig = Rig::new();
    for (config, folders, checked) in [
        (green(), &[][..], false),
        (with_checks(), &[][..], true),
        (open_scratch(), &["/tmp/home"][..], false),
        (open_scratch(), &["/tmp/home"][..], true),
    ] {
        let prepared = rig.prepare(&config).expect("prepare");
        let from = rig.sandbox.calls().len();
        let pod = if checked {
            rig.pods
                .open_checked(&prepared, &workspace())
                .expect("open_checked")
                .0
        } else {
            rig.pods
                .open(&prepared, Phase::Verify, &workspace(), Vec::new())
                .expect("open")
        };
        let execs = execs_since(&rig, from);
        let (last, limits) = execs.last().expect("an exec");
        assert!(is_reset(last), "{last:?}");
        assert_eq!(last.args, reset_args(folders));
        assert_eq!(last.container.as_str(), "app");
        assert!(last.environment.is_empty(), "{:?}", last.environment);
        assert_eq!(
            (limits.wall_ms, limits.output_bytes),
            (TOOL_WALL_MS, SMALL_OUTPUT_BYTES)
        );
        assert_eq!(execs.iter().filter(|(c, _)| is_reset(c)).count(), 2);
        rig.pods.close(&pod).expect("close");
    }
}

/// The first reset comes right after the last setup step and before the
/// first check after setup, and the check before setup comes before it
/// (ADR-086, D1); between the reset and the check after setup the session
/// end and state check after setup (ADR-094, D2).
#[test]
fn reset_precedes_later_checks() {
    let rig = Rig::new();
    let prepared = rig.prepare(&open_scratch()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let (pod, runs) = rig
        .pods
        .open_checked(&prepared, &workspace())
        .expect("open_checked");
    let execs: Vec<_> = execs_since(&rig, from)
        .into_iter()
        .map(|(c, _)| c)
        .collect();
    let at = |what: &dyn Fn(&boneli_app::Command) -> bool| {
        execs.iter().position(what).expect("the exec")
    };
    let lint = at(&|c| c.args.iter().any(|a| a == "--scratch=/tmp/lint-cache"));
    let setup = at(&|c| c.args.last().map(String::as_str) == Some("setup-2"));
    let reset = at(&is_reset);
    let typecheck = at(&|c| c.args.iter().any(|a| a == "--scratch-findings=2"));
    assert!(lint < setup, "{execs:?}");
    assert_eq!(reset, setup + 1, "{execs:?}");
    assert!(is_after_setup(&execs[reset + 1]), "{execs:?}");
    assert_eq!(typecheck, reset + 2, "{execs:?}");
    assert!(
        runs.iter().all(|r| r.outcome == CodeCheckOutcome::Clean),
        "{runs:?}"
    );
    rig.pods.close(&pod).expect("close");
}

/// `probe_checks` resets after setup when a check after setup follows,
/// before the probe's look, and never at its end; with no check after
/// setup it runs no setup and no reset (ADR-086, D1).
#[test]
fn probe_resets_after_setup_only_with_a_later_check() {
    let rig = probe_rig();
    let prepared = rig.prepare(&probe_config()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let got = rig
        .pods
        .probe_checks(&prepared, &workspace(), &probe_files("type-finding"))
        .expect("probe");
    assert_eq!(got.runs.len(), 2);
    let execs: Vec<_> = execs_since(&rig, from)
        .into_iter()
        .map(|(c, _)| c)
        .collect();
    let resets: Vec<usize> = (0..execs.len()).filter(|k| is_reset(&execs[*k])).collect();
    let setup = execs
        .iter()
        .position(|c| c.args.last().map(String::as_str) == Some("setup-2"))
        .expect("setup ran");
    assert_eq!(resets, [setup + 1], "{execs:?}");
    assert!(is_after_setup(&execs[setup + 2]), "{execs:?}");
    assert_eq!(
        execs[setup + 3].args.get(1).map(String::as_str),
        Some(PROBE_LOOK)
    );

    let early = with_check_tables(&check_table_at("lint", "\"--exit=0\"", 1, false));
    let prepared = rig.prepare(&early).expect("prepare");
    let from = rig.sandbox.calls().len();
    rig.pods
        .probe_checks(&prepared, &workspace(), &[])
        .expect("probe");
    let execs = execs_since(&rig, from);
    assert!(!execs.iter().any(|(c, _)| is_reset(c)), "{execs:?}");
    assert!(
        !execs.iter().any(|(c, _)| c.program == "/fake/step"),
        "{execs:?}"
    );
}

/// An `Agent` pod with the tally's broker, the env builder's counted and
/// P1 pods, is reset as a `Verify` pod is: both resets, the last as the
/// open's last exec, so its baseline of [`open_scratch`] is green; and a
/// service in the first container refuses it before it exists, as it
/// refuses a `Verify` pod (ADR-086, D1).
#[test]
fn tally_pods_reset_as_verify_pods() {
    let rig = Rig::new();
    let prepared = rig.prepare(&open_scratch()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let pod = rig
        .pods
        .open(
            &prepared,
            Phase::Agent,
            &workspace(),
            vec![broker(TALLY_BROKER)],
        )
        .expect("open a tally pod");
    let execs = execs_since(&rig, from);
    assert_eq!(execs.iter().filter(|(c, _)| is_reset(c)).count(), 2);
    let (last, _) = execs.last().expect("an exec");
    assert!(is_reset(last), "{last:?}");
    assert_eq!(last.args, reset_args(&["/tmp/home"]));
    let report = rig
        .pods
        .test(&pod, &run("tally"), &Selection::Baseline)
        .expect("baseline");
    assert!(report.green, "{report:?}");
    rig.pods.close(&pod).expect("close");
    // With a service in the first container: refused, no pod created.
    let config = edited_free(
        "name = \"postgres\"\ncontainer = \"db\"",
        "name = \"postgres\"\ncontainer = \"app\"",
    );
    let prepared = rig.prepare(&config).expect("prepare");
    let creates = rig.sandbox.creates();
    let got = rig.pods.open(
        &prepared,
        Phase::Agent,
        &workspace(),
        vec![broker(TALLY_BROKER)],
    );
    assert!(
        matches!(&got, Err(ReplicaError::Config { detail })
            if detail.starts_with("service 0 runs in the container \"app\"")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.creates(), creates, "no pod was created");
    // An `Agent` pod with another broker still opens beside that service.
    let pod = rig
        .pods
        .open(
            &prepared,
            Phase::Agent,
            &workspace(),
            vec![broker("gateway")],
        )
        .expect("an Agent pod without the tally opens");
    rig.pods.close(&pod).expect("close");
}

/// `Prepare` pods and `Agent` pods without the tally's broker are never
/// reset: such an `Agent` pod of [`open_scratch`] keeps what its open
/// wrote, so its baseline is red (ADR-086, D1).
#[test]
fn agent_and_prepare_pods_keep_scratch() {
    let rig = Rig::new();
    let prepared = rig.prepare(&open_scratch()).expect("prepare");
    assert!(!rig.sandbox.execs().iter().any(is_reset));
    let pod = rig
        .pods
        .open(
            &prepared,
            Phase::Agent,
            &workspace(),
            vec![broker("gateway")],
        )
        .expect("open agent");
    assert!(!rig.sandbox.execs().iter().any(is_reset));
    let report = rig
        .pods
        .test(&pod, &run("agent"), &Selection::Baseline)
        .expect("baseline");
    assert!(!report.green, "{report:?}");
    let failed: Vec<&str> = report.runs[0]
        .cases
        .iter()
        .filter(|c| c.outcome == CaseOutcome::Failed)
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(failed, ["reads /tmp/setup", "reads /tmp/home/setup"]);
}

/// A reset that fails ends the open with `Setup` naming when and why,
/// with none of the reset's output, and the pod is destroyed; the layer
/// stays releasable (ADR-086, D3).
#[test]
fn failed_reset_destroys_the_pod() {
    for (exit, why) in [
        (3, "an entry stayed"),
        (4, "a System V IPC object"),
        (5, "a folder could not be made"),
        (6, "a tool is missing"),
        (1, "the reset failed"),
    ] {
        let rig = Rig::knobs(|k| k.reset_exit = Some(exit));
        let prepared = rig.prepare(&green()).expect("prepare");
        let got = rig
            .pods
            .open(&prepared, Phase::Verify, &workspace(), Vec::new());
        // Every end of the script's own is the workload's, unmarked
        // (ADR-087).
        let Err(ReplicaError::Setup {
            detail,
            origin: FaultOrigin::Workload,
            timed_out: false,
        }) = &got
        else {
            panic!("{exit}: {got:?}");
        };
        assert!(
            detail.starts_with("scratch reset after setup: ") && detail.contains(why),
            "{exit}: {detail}"
        );
        assert!(!detail.contains(RESET_PLANTED_NAME), "{exit}: {detail}");
        assert!(matches!(rig.sandbox.calls().last(), Some(Call::Destroy(_))));
        assert_eq!(rig.sandbox.live_pods(), 0);
        rig.pods.release(&prepared).expect("release");
    }
    // A data step that leaves a stuck entry: the first reset passes, the
    // one at the end of the open fails.
    let late = edited(
        r#""--exit=0", "seed""#,
        r#""--exit=0", "--stuck-scratch", "seed""#,
    );
    let rig = Rig::new();
    let got = rig.open(&late);
    let Err(ReplicaError::Setup {
        detail,
        origin: FaultOrigin::Workload,
        timed_out: false,
    }) = &got
    else {
        panic!("{got:?}");
    };
    assert!(
        detail.starts_with("scratch reset at the end of the open: ")
            && detail.contains("an entry stayed"),
        "{detail}"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// A reset that reaches its wall limit or passes its output bound is a
/// `Setup` error under the tool limits, with none of its output
/// (ADR-086, D3). At its wall limit it carries the clock mark and is the
/// host's unless the pod's own CPU limit held the pod back meanwhile, as
/// every command of the adapter's own (ADR-087, D6); the bound the
/// sandbox enforces keeps the sandbox's origin, unmarked.
#[test]
fn reset_timeout_is_a_setup_error() {
    for (floods, throttled, origin, timed_out) in [
        (false, false, FaultOrigin::Host, true),
        (false, true, FaultOrigin::Workload, true),
        (true, false, FaultOrigin::Workload, false),
    ] {
        let rig = Rig::knobs(|k| {
            k.reset_times_out = !floods;
            k.reset_floods = floods;
            k.throttled = throttled;
        });
        let prepared = rig.prepare(&green()).expect("prepare");
        let from = rig.sandbox.calls().len();
        let got = rig
            .pods
            .open(&prepared, Phase::Verify, &workspace(), Vec::new());
        let (o, c, _) = origin_clock(&got);
        assert_eq!((o, c), (origin, timed_out), "{floods} {throttled}: {got:?}");
        let Err(ReplicaError::Setup { detail, .. }) = &got else {
            panic!("{floods}: {got:?}");
        };
        assert!(
            detail.starts_with("scratch reset after setup: "),
            "{detail}"
        );
        assert!(!detail.contains(RESET_PLANTED_NAME), "{detail}");
        let execs = execs_since(&rig, from);
        let (_, limits) = execs.iter().find(|(c, _)| is_reset(c)).expect("a reset");
        assert_eq!(limits.wall_ms, 120_000);
        assert_eq!(limits.output_bytes, 65_536);
        assert_eq!(rig.sandbox.live_pods(), 0);
    }
}

/// Runs [`RESET_SCRIPT`] on the host's shell over `roots` (the stand-ins
/// of `/tmp` and `/dev/shm`), `sysvipc` and `folders`, with no `PATH`:
/// the script sets its own.
fn reset_on_host(
    roots: [&std::path::Path; 2],
    sysvipc: &std::path::Path,
    folders: &[&std::path::Path],
) -> std::process::Output {
    std::process::Command::new("/usr/bin/timeout")
        .args([
            "60",
            crate::placement::SHELL,
            "-c",
            RESET_SCRIPT,
            RESET_NAME,
        ])
        .args(roots)
        .arg(sysvipc)
        .args(folders)
        .env_clear()
        .env("PATH", "/nowhere")
        .output()
        .expect("timeout and sh run")
}

/// A scratch directory of one test, removed on drop with every mode bit
/// given back first.
struct HostScratch(std::path::PathBuf);

impl HostScratch {
    fn new(name: &str) -> HostScratch {
        let dir = std::env::temp_dir().join(format!(
            "boneli-replica-reset-{name}-{}",
            std::process::id()
        ));
        let scratch = HostScratch(dir);
        scratch.clean();
        std::fs::create_dir_all(&scratch.0).expect("scratch");
        scratch
    }

    fn at(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }

    fn dir(&self, name: &str) -> std::path::PathBuf {
        let path = self.at(name);
        std::fs::create_dir_all(&path).expect("dir");
        path
    }

    fn clean(&self) {
        if self.0.exists() {
            let _ = std::process::Command::new("/usr/bin/chmod")
                .args(["-R", "u+rwx"])
                .arg(&self.0)
                .stderr(std::process::Stdio::null())
                .status();
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Drop for HostScratch {
    fn drop(&mut self) {
        self.clean();
    }
}

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// The names in `dir`.
fn names_in(dir: &std::path::Path) -> Vec<std::ffi::OsString> {
    std::fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name())
        .collect()
}

/// Whether the host user is root, who passes every mode bit.
fn host_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(std::env::temp_dir())
        .is_ok_and(|_| std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0))
}

/// Empty roots and no System V lists: exit 0, nothing printed, the roots
/// still empty folders and the named folder made.
#[test]
fn reset_script_on_empty_roots() {
    let s = HostScratch::new("empty");
    let (tmp, shm, ipc) = (s.dir("tmp"), s.dir("shm"), s.at("sysvipc"));
    let home = tmp.join("home");
    let out = reset_on_host([&tmp, &shm], &ipc, &[&home]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    assert_eq!(names_in(&tmp), ["home"]);
    assert!(names_in(&home).is_empty());
    assert!(names_in(&shm).is_empty());
}

/// Every kind of entry, hostile names and modes, a file in the root and
/// one 200 folders deep, in both roots: all removed.
#[test]
fn reset_script_empties_hostile_trees() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    let s = HostScratch::new("hostile");
    let (tmp, shm, ipc) = (s.dir("tmp"), s.dir("shm"), s.at("sysvipc"));
    for root in [&tmp, &shm] {
        std::fs::write(root.join("top"), b"x").expect("top");
        let mut deep = root.join("deep");
        for _ in 0..200 {
            deep = deep.join("d");
        }
        std::fs::create_dir_all(&deep).expect("deep");
        std::fs::write(deep.join("bottom"), b"x").expect("bottom");
        let names: Vec<&[u8]> = vec![
            b".x",
            b"..x",
            b"...",
            b"-rf",
            b"--",
            b"new\nline",
            b"\xff",
            b" ",
            "\u{200B}".as_bytes(),
        ];
        for name in names {
            let path = root.join(std::ffi::OsStr::from_bytes(name));
            std::fs::create_dir(&path).expect("named dir");
            std::fs::write(path.join(std::ffi::OsStr::from_bytes(name)), b"x").expect("named");
        }
        let outer = root.join("outer-0000");
        let inner = outer.join("inner-0000");
        std::fs::create_dir_all(&inner).expect("nested");
        std::fs::write(inner.join("held"), b"x").expect("held");
        set_mode(&inner, 0o000);
        set_mode(&outer, 0o000);
        let wx = root.join("dir-0300");
        std::fs::create_dir(&wx).expect("0300");
        std::fs::write(wx.join("hidden"), b"x").expect("hidden");
        set_mode(&wx, 0o300);
        std::fs::write(root.join("file-0000"), b"x").expect("file");
        set_mode(&root.join("file-0000"), 0o000);
        let fifo = std::process::Command::new("/usr/bin/mkfifo")
            .arg(root.join("fifo"))
            .status()
            .expect("mkfifo runs");
        assert!(fifo.success());
        drop(std::os::unix::net::UnixListener::bind(root.join("socket")).expect("socket"));
        std::fs::hard_link(root.join("top"), root.join("hard")).expect("hard link");
        symlink(root.join("nowhere"), root.join("dangling")).expect("dangling");
        symlink(root.join("loop-b"), root.join("loop-a")).expect("loop a");
        symlink(root.join("loop-a"), root.join("loop-b")).expect("loop b");
    }
    let out = reset_on_host([&tmp, &shm], &ipc, &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    assert!(names_in(&tmp).is_empty(), "{:?}", names_in(&tmp));
    assert!(names_in(&shm).is_empty(), "{:?}", names_in(&shm));
}

/// A link in a root to a folder or a file outside it is removed, and what
/// it led to stays as it was.
#[test]
fn reset_script_keeps_link_targets_outside() {
    use std::os::unix::fs::symlink;
    let s = HostScratch::new("links");
    let (tmp, shm, ipc) = (s.dir("tmp"), s.dir("shm"), s.at("sysvipc"));
    let outside = s.dir("outside");
    std::fs::write(outside.join("kept"), b"kept").expect("kept");
    symlink(&outside, tmp.join("to-dir")).expect("link to dir");
    symlink(outside.join("kept"), shm.join("to-file")).expect("link to file");
    let out = reset_on_host([&tmp, &shm], &ipc, &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(names_in(&tmp).is_empty() && names_in(&shm).is_empty());
    assert_eq!(std::fs::read(outside.join("kept")).expect("kept"), b"kept");
    assert_eq!(names_in(&outside), ["kept"]);
}

/// An entry the script cannot remove (its root made read-only, which the
/// script never changes) ends it with 3, and nothing of the name is
/// printed.
#[test]
fn reset_script_fails_closed_when_an_entry_stays() {
    if host_root() {
        eprintln!("skipped: root removes past the mode bits");
        return;
    }
    let s = HostScratch::new("stays");
    let (tmp, shm, ipc) = (s.dir("tmp"), s.dir("shm"), s.at("sysvipc"));
    std::fs::write(tmp.join(RESET_PLANTED_NAME), b"x").expect("planted");
    set_mode(&tmp, 0o555);
    let out = reset_on_host([&tmp, &shm], &ipc, &[]);
    set_mode(&tmp, 0o755);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let printed = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
    assert!(
        !printed
            .windows(RESET_PLANTED_NAME.len())
            .any(|w| w == RESET_PLANTED_NAME.as_bytes()),
        "{out:?}"
    );
    assert_eq!(names_in(&tmp), [RESET_PLANTED_NAME]);
    // A root that cannot be read cannot be shown empty.
    set_mode(&shm, 0o300);
    let out = reset_on_host([&tmp, &shm], &ipc, &[]);
    set_mode(&shm, 0o755);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
}

/// The System V lists: a header alone passes, with or without its line
/// end, so do missing lists; a second line or a list that cannot be read
/// ends it with 4.
#[test]
fn reset_script_refuses_sysv_objects() {
    let s = HostScratch::new("sysv");
    let (tmp, shm, ipc) = (s.dir("tmp"), s.dir("shm"), s.dir("sysvipc"));
    let header = "       key      shmid perms       size  cpid  lpid nattch\n";
    let run = || reset_on_host([&tmp, &shm], &ipc, &[]);
    assert_eq!(run().status.code(), Some(0), "no list");
    for list in ["shm", "msg", "sem"] {
        std::fs::write(ipc.join(list), header).expect("header");
    }
    assert_eq!(run().status.code(), Some(0), "headers");
    std::fs::write(ipc.join("msg"), header.trim_end()).expect("no line end");
    assert_eq!(
        run().status.code(),
        Some(0),
        "a header without its line end"
    );
    for list in ["shm", "msg", "sem"] {
        std::fs::write(
            ipc.join(list),
            format!("{header}         0          1   600    4096  12  12  0\n"),
        )
        .expect("an object");
        let out = run();
        assert_eq!(out.status.code(), Some(4), "{list}: {out:?}");
        assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
        std::fs::write(ipc.join(list), header).expect("header");
    }
    if !host_root() {
        set_mode(&ipc.join("sem"), 0o000);
        assert_eq!(run().status.code(), Some(4), "an unreadable list");
        set_mode(&ipc.join("sem"), 0o644);
    }
}

/// The folders are made with their parents, mode 0755 under the script's
/// own umask, after the roots were emptied; one that cannot be made ends
/// it with 5.
#[test]
fn reset_script_makes_the_folders() {
    use std::os::unix::fs::PermissionsExt;
    let s = HostScratch::new("folders");
    let (tmp, shm, ipc) = (s.dir("tmp"), s.dir("shm"), s.at("sysvipc"));
    std::fs::write(tmp.join("home"), b"a file where the folder goes").expect("file");
    let (home, deep, shm_home) = (tmp.join("home"), tmp.join("a/b/c"), shm.join("h"));
    let out = reset_on_host([&tmp, &shm], &ipc, &[&home, &deep, &shm_home]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    for dir in [&home, &tmp.join("a"), &tmp.join("a/b"), &deep, &shm_home] {
        let meta = std::fs::metadata(dir).expect("made");
        assert!(meta.is_dir(), "{}", dir.display());
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o755,
            "{}",
            dir.display()
        );
        assert!(names_in(dir).len() <= 1);
    }
    assert!(names_in(&deep).is_empty() && names_in(&home).is_empty());
    let blocker = s.at("blocker");
    std::fs::write(&blocker, b"x").expect("blocker");
    let out = reset_on_host([&tmp, &shm], &ipc, &[&blocker.join("home")]);
    assert_eq!(out.status.code(), Some(5), "{out:?}");
}

/// A file the base lacks (#314, ADR-091 D1) is created for the check
/// before setup, removed before the services and setup, which fail on a
/// plant, and created again for the check after setup, where nothing is
/// at its path: each check finds its own plant only, and nothing is
/// skipped.
#[test]
fn probe_absent_file_created_and_removed_before_setup() {
    let rig = probe_rig();
    let prepared = rig.prepare(&probe_config()).expect("prepare");
    for (line, want) in [
        (
            "lint-finding",
            [CodeCheckOutcome::Findings, CodeCheckOutcome::Clean],
        ),
        (
            "type-finding",
            [CodeCheckOutcome::Clean, CodeCheckOutcome::Findings],
        ),
    ] {
        let probed = rig
            .pods
            .probe_checks(&prepared, &workspace(), &[absent_file(PROBE_ABSENT, line)])
            .expect("probe_checks");
        assert_eq!(probed.skipped, [], "{line}");
        let got: Vec<_> = probed.runs.iter().map(|r| r.outcome).collect();
        assert_eq!(got, want, "{line}");
        assert_eq!(
            probe_order(&rig),
            [
                "create", "read", "check", "remove", "service", "step", "step", "absent", "create",
                "read", "check"
            ],
            "{line}"
        );
    }
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.pods.release(&prepared), Ok(()));
}

/// The write-back removes exactly the directories the create made, deepest
/// first, and never one the base has (#314, ADR-091 D1).
#[test]
fn probe_absent_dirs_removed_deepest_first() {
    let rig = probe_rig();
    let prepared = rig.prepare(&probe_config()).expect("prepare");
    rig.pods
        .probe_checks(
            &prepared,
            &workspace(),
            &[absent_file(PROBE_ABSENT, "lint-finding")],
        )
        .expect("probe_checks");
    let removals: Vec<Vec<String>> = rig
        .sandbox
        .execs()
        .into_iter()
        .filter(|c| c.args.get(1).map(String::as_str) == Some(PROBE_REMOVE))
        .map(|c| c.args[3..].to_vec())
        .collect();
    assert_eq!(
        removals,
        [[
            "/workspace/src/new/deep/added.ts",
            "/workspace/src/new/deep",
            "/workspace/src/new",
        ]]
    );
}

/// Files the base lacks that share a made directory, or lie one in a
/// directory made beneath another's, are written back in reverse creation
/// order (#314, ADR-091 D1): each removal takes its file and exactly the
/// directories its create made, deepest first, after every later file
/// and its directories are gone, so no `rmdir` meets a directory another
/// file of the call still holds. Both runs come, each check finds the
/// plants, and nothing is skipped.
#[test]
fn probe_absent_files_sharing_made_dirs_are_written_back() {
    let rig = probe_rig();
    let prepared = rig.prepare(&probe_config()).expect("prepare");
    // Per case: its name, the two files in creation order, and each
    // removal's arguments: the file, then the directories it made.
    type Case<'a> = (&'a str, [&'a str; 2], Vec<Vec<&'a str>>);
    let cases: [Case; 3] = [
        (
            "shared",
            ["src/new/deep/added.ts", "src/new/deep/other.ts"],
            vec![
                vec!["/workspace/src/new/deep/other.ts"],
                vec![
                    "/workspace/src/new/deep/added.ts",
                    "/workspace/src/new/deep",
                    "/workspace/src/new",
                ],
            ],
        ),
        (
            "nested",
            ["src/new/x.ts", "src/new/deep/y.ts"],
            vec![
                vec!["/workspace/src/new/deep/y.ts", "/workspace/src/new/deep"],
                vec!["/workspace/src/new/x.ts", "/workspace/src/new"],
            ],
        ),
        (
            "nested, deepest given first",
            ["src/new/deep/y.ts", "src/new/x.ts"],
            vec![
                vec!["/workspace/src/new/x.ts"],
                vec![
                    "/workspace/src/new/deep/y.ts",
                    "/workspace/src/new/deep",
                    "/workspace/src/new",
                ],
            ],
        ),
    ];
    for (case, [a, b], want) in cases {
        let before = rig.sandbox.execs().len();
        let probed = rig
            .pods
            .probe_checks(
                &prepared,
                &workspace(),
                &[
                    absent_file(a, "lint-finding"),
                    absent_file(b, "type-finding"),
                ],
            )
            .unwrap_or_else(|e| panic!("{case}: {e:?}"));
        assert_eq!(probed.skipped, [], "{case}");
        let got: Vec<_> = probed.runs.iter().map(|r| r.outcome).collect();
        assert_eq!(
            got,
            [CodeCheckOutcome::Findings, CodeCheckOutcome::Findings],
            "{case}"
        );
        let removals: Vec<Vec<String>> = rig.sandbox.execs()[before..]
            .iter()
            .filter(|c| c.args.get(1).map(String::as_str) == Some(PROBE_REMOVE))
            .map(|c| c.args[3..].to_vec())
            .collect();
        assert_eq!(removals, want, "{case}");
    }
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.pods.release(&prepared), Ok(()));
}

/// A check before setup that writes into a directory made for a file the
/// base lacks leaves it not empty: the write-back fails, the probe is
/// `Failed` naming the file, and no pod is left (#314, ADR-091 D1). What
/// the configuration's check left is the workload's (ADR-087, D6).
#[test]
fn probe_absent_write_back_fails_when_a_dir_is_not_empty() {
    let rig = probe_rig();
    let config = operator(&format!(
        "{HEAD}{}{}{}",
        green_suites(),
        check_table_at(
            "lint",
            "\"--exit=0\", \"--when=lint-finding:1\", \"--write=src/new/cache:x\"",
            1,
            false
        ),
        check_table_at(
            "typecheck",
            "\"--exit=0\", \"--when=type-finding:2\"",
            2,
            true
        )
    ));
    let prepared = rig.prepare(&config).expect("prepare");
    let got = rig.pods.probe_checks(
        &prepared,
        &workspace(),
        &[absent_file(PROBE_ABSENT, "lint-finding")],
    );
    assert!(
        matches!(&got, Err(ReplicaError::Failed {
            detail,
            origin: FaultOrigin::Workload,
            timed_out: false,
        })
            if detail.contains("probe file 0") && detail.contains("the removal")
                && detail.contains("not empty")),
        "{got:?}"
    );
    assert!(
        !step_words(&rig).contains(&String::from("setup-1")),
        "no setup ran"
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
    assert_eq!(rig.pods.release(&prepared), Ok(()));
}

/// The two checks of a pod whose file the base lacks: the lint before
/// setup, the typecheck after it.
fn absent_probe_config() -> ReplicaConfig {
    operator(&format!(
        "{HEAD}{}{}{}",
        green_suites(),
        check_table_at("lint", "\"--exit=0\", \"--when=lint-finding:1\"", 1, false),
        check_table_at(
            "typecheck",
            "\"--exit=0\", \"--when=type-finding:2\"",
            2,
            true
        )
    ))
}

/// The create and the removal of a file the base lacks at their wall
/// limit are judged as the probe's write is (ADR-087, D6; QA of #317 at
/// 2048f648): the host's when the pod's own CPU limit did not hold the pod
/// back, the workload's when it did, both with the clock mark, and no pod
/// is left.
#[test]
fn probe_absent_create_and_removal_keep_the_clock() {
    let config = absent_probe_config();
    for script in [PROBE_CREATE, PROBE_REMOVE] {
        for (throttled, origin) in [(false, FaultOrigin::Host), (true, FaultOrigin::Workload)] {
            let rig = probe_rig();
            let prepared = rig.prepare(&config).expect("prepare");
            rig.sandbox.set(|k| {
                k.times_out = vec![String::from(script)];
                k.throttled = throttled;
            });
            let got = rig.pods.probe_checks(
                &prepared,
                &workspace(),
                &[absent_file(PROBE_ABSENT, "lint-finding")],
            );
            let (o, c, _) = origin_clock(&got);
            assert_eq!((o, c), (origin, true), "{script:?} {throttled}: {got:?}");
            assert_eq!(rig.sandbox.live_pods(), 0);
        }
    }
}

/// How the create of a file the base lacks fails, and whose that is
/// (ADR-087, D6; QA of #317 at 2048f648), each unmarked and with no pod
/// left: a create that ends at once on its own (a folder it may not write)
/// is the workload's, as every other end of the probe's own lines; a list
/// of the path's ancestors in order that is no tail, which only a folder
/// made while the create ran gives, is the workload's; a list the line
/// cannot print is the host's.
#[test]
fn probe_absent_create_failures_have_their_origin() {
    let config = absent_probe_config();
    let race = b"/workspace/src/new\0".to_vec();
    let foreign = b"/workspace/x\0".to_vec();
    for (what, fails, prints, origin, words) in [
        (
            "fails",
            true,
            None,
            FaultOrigin::Workload,
            "Permission denied",
        ),
        (
            "race",
            false,
            Some(race),
            FaultOrigin::Workload,
            "appeared while the create ran",
        ),
        (
            "foreign",
            false,
            Some(foreign),
            FaultOrigin::Host,
            "not the deepest ancestors",
        ),
    ] {
        let rig = probe_rig();
        let prepared = rig.prepare(&config).expect("prepare");
        rig.sandbox.set(|k| {
            k.probe_create_fails = fails;
            k.probe_create_prints = prints;
        });
        let got = rig.pods.probe_checks(
            &prepared,
            &workspace(),
            &[absent_file(PROBE_ABSENT, "lint-finding")],
        );
        let (o, c, detail) = origin_clock(&got);
        assert_eq!((o, c), (origin, false), "{what}: {got:?}");
        assert!(
            detail.contains("the create") && detail.contains(words),
            "{what}: {detail}"
        );
        assert_eq!(rig.sandbox.live_pods(), 0, "{what}");
    }
}

/// Names come from the whole output, not the tail (#314, ADR-091 D2):
/// with twice the tail's bytes after the names, the tail holds neither,
/// and the lint's entry still names both files it named, in the order
/// given; the typecheck's names none, and a file no output names is not
/// named.
#[test]
fn probe_named_from_the_whole_output() {
    let rig = probe_rig();
    let prepared = rig
        .prepare(&probe_naming(2 * CODE_CHECK_TAIL_BYTES))
        .expect("prepare");
    let files = [
        probe_file("src/gen.ts", "lint-finding"),
        probe_file("src/old.ts", "lint-finding"),
        probe_file("src/a.ts", "lint-finding"),
    ];
    let probed = rig
        .pods
        .probe_checks(&prepared, &workspace(), &files)
        .expect("probe_checks");
    let lint = &probed.runs[0];
    assert_eq!(lint.outcome, CodeCheckOutcome::Findings);
    assert!(!lint.tail.contains("src/"), "{}", lint.tail);
    assert_eq!(
        probed.named,
        [
            boneli_app::NamedFiles {
                check: CodeCheck::Lint,
                files: vec![path("src/gen.ts"), path("src/a.ts")],
            },
            boneli_app::NamedFiles {
                check: CodeCheck::Typecheck,
                files: Vec::new(),
            },
        ]
    );
}

/// The probe's three lines for a file the base lacks on the host's own
/// shell (#314, ADR-091 D1): the create makes the missing ancestors, top
/// down, prints each NUL-terminated and creates an empty file; the
/// removal takes the file and those directories, deepest first, and
/// fails on one that is not empty; the look exits 0 where nothing is and
/// [`PROBE_NOT_LEFT`] where setup made something; a link or a file at an
/// ancestor, or anything at the path, fails the create and leaves what is
/// there.
#[test]
fn absent_probe_lines_on_a_real_shell() {
    use std::os::unix::fs::symlink;
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(format!("boneli-replica-absent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("scratch");
    let scratch = Scratch(dir);
    let root = scratch.0.to_str().expect("UTF-8 scratch path");
    let at = |name: &str| scratch.0.join(name);

    let place = at("src/n $(true)/d`x`/a.ts");
    let look = probe_line(PROBE_LOOK_ABSENT, &place, &[root]);
    assert_eq!(look.status.code(), Some(0), "{look:?}");
    let create = probe_line(PROBE_CREATE, &place, &[root]);
    assert_eq!(create.status.code(), Some(0), "{create:?}");
    let made = [
        format!("{root}/src/n $(true)"),
        format!("{root}/src/n $(true)/d`x`"),
    ];
    assert_eq!(
        create.stdout,
        format!("{}\0{}\0", made[0], made[1]).into_bytes()
    );
    assert_eq!(std::fs::read(&place).expect("created"), b"");
    let look = probe_line(PROBE_LOOK_ABSENT, &place, &[root]);
    assert_eq!(look.status.code(), Some(PROBE_NOT_LEFT), "{look:?}");
    // A second create finds the file there.
    let again = probe_line(PROBE_CREATE, &place, &[root]);
    assert_eq!(again.status.code(), Some(1), "{again:?}");
    assert!(again.stdout.is_empty());
    // Not empty: the removal fails at the directory.
    std::fs::write(at("src/n $(true)/d`x`/cache"), b"x").expect("cache");
    let full = probe_line(PROBE_REMOVE, &place, &[&made[1], &made[0]]);
    assert_eq!(full.status.code(), Some(1), "{full:?}");
    std::fs::remove_file(at("src/n $(true)/d`x`/cache")).expect("cache");
    std::fs::write(&place, b"x").expect("place");
    let removed = probe_line(PROBE_REMOVE, &place, &[&made[1], &made[0]]);
    assert_eq!(removed.status.code(), Some(0), "{removed:?}");
    assert!(std::fs::symlink_metadata(at("src/n $(true)")).is_err());
    assert!(at("src").is_dir(), "the base's directory stays");

    // What blocks the create and the look, and stays as it was.
    std::fs::write(at("file"), b"f").expect("file");
    symlink(at("src"), at("link")).expect("link");
    symlink(at("nowhere"), at("dangling")).expect("dangling");
    std::fs::create_dir(at("dir.ts")).expect("dir");
    std::fs::write(at("src/b.ts"), b"b").expect("b");
    for name in [
        "file/a.ts",
        "link/a.ts",
        "dangling/a.ts",
        "dir.ts",
        "src/b.ts",
    ] {
        let path = at(name);
        let before = entry_at(&path);
        let look = probe_line(PROBE_LOOK_ABSENT, &path, &[root]);
        assert_eq!(look.status.code(), Some(PROBE_NOT_LEFT), "{name}: {look:?}");
        let create = probe_line(PROBE_CREATE, &path, &[root]);
        assert_eq!(create.status.code(), Some(1), "{name}: {create:?}");
        assert!(create.stdout.is_empty(), "{name}: {create:?}");
        assert_eq!(entry_at(&path), before, "{name}: the path changed");
    }
    assert!(std::fs::symlink_metadata(at("nowhere")).is_err());
    assert_eq!(std::fs::read(at("src/b.ts")).expect("b"), b"b");
    // A regular file is no directory: the removal of a missing file fails.
    let gone = probe_line(PROBE_REMOVE, &at("src/missing.ts"), &[]);
    assert_eq!(gone.status.code(), Some(1), "{gone:?}");
    // A path outside the root.
    let outside = probe_line(
        PROBE_CREATE,
        std::path::Path::new("/elsewhere/a.ts"),
        &[root],
    );
    assert_eq!(outside.status.code(), Some(1), "{outside:?}");
    assert_eq!(PROBE_ROOT, "/workspace");
}

/// The made directories are the deepest ancestors of the path, top down,
/// each NUL-terminated; anything else fails the probe (#314, ADR-091 D1).
#[test]
fn made_dirs_are_a_tail_of_the_ancestors() {
    let p = path("a/b/c.ts");
    assert_eq!(crate::pod::made_dirs(b"", &p), Ok(Vec::new()));
    assert_eq!(
        crate::pod::made_dirs(b"/workspace/a/b\0", &p),
        Ok(vec![String::from("/workspace/a/b")])
    );
    assert_eq!(
        crate::pod::made_dirs(b"/workspace/a\0/workspace/a/b\0", &p),
        Ok(vec![
            String::from("/workspace/a"),
            String::from("/workspace/a/b")
        ])
    );
    // Output the line cannot print: the host's.
    for bad in [
        &b"/workspace/a/b"[..],
        b"/workspace/a/b\0/workspace/a\0",
        b"/workspace/a\0/workspace/a/b\0/workspace/a/b/c.ts\0",
        b"/workspace/x\0",
        b"\0",
        b"/workspace/a\0/workspace/a\0",
    ] {
        let got = crate::pod::made_dirs(bad, &p);
        assert!(
            matches!(&got, Err((_, FaultOrigin::Host))),
            "{bad:?}: {got:?}"
        );
    }
    let got = crate::pod::made_dirs(b"/workspace/a\0", &path("c.ts"));
    assert!(matches!(&got, Err((_, FaultOrigin::Host))), "{got:?}");
    // Ancestors in order that are no tail: a deeper folder appeared while
    // the create ran, the workload's (QA of #317 at 2048f648).
    let deeper = path("a/b/c/d.ts");
    for raced in [
        &b"/workspace/a\0"[..],
        b"/workspace/a/b\0",
        b"/workspace/a\0/workspace/a/b\0",
        b"/workspace/a\0/workspace/a/b/c\0",
    ] {
        let got = crate::pod::made_dirs(raced, &deeper);
        assert!(
            matches!(&got, Err((_, FaultOrigin::Workload))),
            "{raced:?}: {got:?}"
        );
    }
}

/// The race of QA's recheck of #317 at 2048f648, on the host's own shell:
/// a process of the pod that makes the planted file's own folder between
/// the create's `mkdir` of its parent and its look at that folder. The
/// seam runs that `mkdir` at exactly that point of the real line, as a
/// service of the pod can. The line exits 0 and prints the parent only,
/// which is no tail of the ancestors, and [`made_dirs`] judges it the
/// workload's (ADR-087, D6).
///
/// [`made_dirs`]: crate::pod::made_dirs
#[test]
fn a_folder_made_while_the_create_runs_is_the_workloads() {
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(format!("boneli-replica-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("scratch");
    let scratch = Scratch(dir);
    let root = scratch.0.to_str().expect("UTF-8 scratch path");
    let made = "printf '%s\\0' \"$d\"; fi;";
    assert_eq!(PROBE_CREATE.matches(made).count(), 1, "the seam's point");
    let seamed = PROBE_CREATE.replacen(
        made,
        "printf '%s\\0' \"$d\"; case $d in */src/a) mkdir -- \"$d/b\";; esac; fi;",
        1,
    );
    let place = scratch.0.join("src/a/b/x.ts");
    let out = probe_line(&seamed, &place, &[root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(out.stdout, format!("{root}/src/a\0").into_bytes());
    assert_eq!(std::fs::read(&place).expect("created"), b"");
    let printed = String::from_utf8(out.stdout)
        .expect("UTF-8")
        .replace(root, PROBE_ROOT);
    let got = crate::pod::made_dirs(printed.as_bytes(), &path("src/a/b/x.ts"));
    assert!(
        matches!(&got, Err((why, FaultOrigin::Workload)) if why.contains("appeared")),
        "{got:?}"
    );
    // Without the seam the same line prints both folders it made.
    std::fs::remove_dir_all(scratch.0.join("src/a")).expect("reset");
    let plain = probe_line(PROBE_CREATE, &place, &[root]);
    assert_eq!(plain.status.code(), Some(0), "{plain:?}");
    assert_eq!(
        plain.stdout,
        format!("{root}/src/a\0{root}/src/a/b\0").into_bytes()
    );
}

/// Whose a failure is and whether a clock ended it, with its detail.
fn origin_clock(got: &Result<impl std::fmt::Debug, ReplicaError>) -> (FaultOrigin, bool, String) {
    match got {
        Err(e) => (e.origin(), e.timed_out(), e.to_string()),
        Ok(v) => panic!("expected a failure, got {v:?}"),
    }
}

/// The adapter's own commands on a suite at their wall limit (review runs
/// 2 and 3 of #317): always with the clock mark, the host's only where the
/// pod's own CPU limit did not hold the pod back meanwhile, else the
/// workload's (finding 1), and a timed-out read under an exit the verdict
/// judges is that failure, never a `NoReport`. A report path that is no
/// regular file (a FIFO the suite left) is refused at once by the read
/// itself (finding 4): no report, unmarked. A starved pod, every exec at
/// 200 s, is the host's clock from the first `rm` on.
#[test]
fn suite_tool_timeouts_keep_the_clock() {
    type Fault = fn(&mut Knobs);
    let rm: Fault = |k| k.times_out = vec![String::from(RM)];
    let read: Fault = |k| k.times_out = vec![String::from(READ_REGULAR)];
    let cases: [(Fault, bool, FaultOrigin, bool, bool, &str); 6] = [
        (
            rm,
            false,
            FaultOrigin::Host,
            true,
            false,
            "removing the report path",
        ),
        (
            rm,
            true,
            FaultOrigin::Workload,
            true,
            false,
            "removing the report path",
        ),
        (
            read,
            false,
            FaultOrigin::Host,
            true,
            false,
            "reading the report",
        ),
        (
            read,
            true,
            FaultOrigin::Workload,
            true,
            false,
            "reading the report",
        ),
        (
            |k| k.fifos = vec![String::from("/tmp/junit.xml")],
            false,
            FaultOrigin::Workload,
            false,
            true,
            "unit",
        ),
        (
            |k| k.exec_ms = 200_000,
            false,
            FaultOrigin::Host,
            true,
            false,
            "removing the report path",
        ),
    ];
    for (fault, throttled, origin, clock, no_report, want) in cases {
        let rig = Rig::new();
        let pod = rig.open(&green()).expect("open");
        rig.sandbox.set(fault);
        rig.sandbox.set(|k| k.throttled = throttled);
        let got = rig.pods.test(&pod, &run("r1"), &Selection::Baseline);
        let (o, c, text) = origin_clock(&got);
        assert_eq!((o, c), (origin, clock), "{want} {throttled}: {got:?}");
        assert_eq!(
            matches!(got, Err(ReplicaError::NoReport { .. })),
            no_report,
            "{want}: {text}"
        );
        assert!(text.contains(want), "{want}: {text}");
    }
    // Any other end of `rm` stays the workload's, unmarked.
    let rig = Rig::knobs(|k| k.rm_fails = true);
    let pod = rig.open(&green()).expect("open");
    let got = rig.pods.test(&pod, &run("r1"), &Selection::Baseline);
    let (o, c, _) = origin_clock(&got);
    assert_eq!((o, c), (FaultOrigin::Workload, false), "{got:?}");
}

/// A suite exit the verdict does not judge (a crash, exit 2) stands on
/// its status when the report's read then ends at its wall limit, as it
/// does when the read fails otherwise (review run 3 of #317, finding 3):
/// the run is red, never a port failure.
#[test]
fn an_unjudged_exit_ignores_the_reads_clock() {
    let crashed = with_suites(&suite(
        "unit",
        ".test.js",
        r#", "--pass=2", "--exit=2""#,
        "",
        2,
        true,
    ));
    for throttled in [false, true] {
        let rig = Rig::new();
        let pod = rig.open(&crashed).expect("open");
        let alone = rig
            .pods
            .test(&pod, &run("r1"), &Selection::Baseline)
            .expect("a crash alone is a red run");
        rig.sandbox.set(|k| {
            k.times_out = vec![String::from(READ_REGULAR)];
            k.throttled = throttled;
        });
        let cut = rig
            .pods
            .test(&pod, &run("r1"), &Selection::Baseline)
            .expect("a crash whose report read timed out is a red run");
        assert!(!cut.green, "{cut:?}");
        assert_eq!(cut.runs.len(), 1, "{cut:?}");
        assert_eq!(cut.runs[0].status, ExitStatus::Code(2), "{cut:?}");
        assert_eq!(alone.runs[0].status, cut.runs[0].status);
    }
}

/// The probe's look, writes and read-back and a plant at their wall limit
/// (review runs 2 and 3 of #317): the host's with the clock mark when the
/// pod's CPU limit did not hold the pod back, the workload's with it when
/// it did. A probe path the pod made a FIFO is refused at once by each
/// line itself, unmarked, the workload's (finding 4).
#[test]
fn probe_and_plant_timeouts_keep_the_clock() {
    for script in [PROBE_LOOK, PROBE_START, PROBE_APPEND, READ_REGULAR] {
        for (throttled, origin) in [(false, FaultOrigin::Host), (true, FaultOrigin::Workload)] {
            let rig = probe_rig();
            let prepared = rig.prepare(&probe_config()).expect("prepare");
            rig.sandbox.set(|k| {
                k.times_out = vec![String::from(script)];
                k.throttled = throttled;
            });
            let got = rig
                .pods
                .probe_checks(&prepared, &workspace(), &probe_files("lint-finding"));
            let (o, c, text) = origin_clock(&got);
            assert_eq!((o, c), (origin, true), "{script:?} {throttled}: {got:?}");
            assert!(text.contains("src/a.ts"), "{text}");
            assert_eq!(rig.sandbox.live_pods(), 0);
        }
    }
    // A FIFO at the probe file: no line waits on it.
    let rig = probe_rig();
    let prepared = rig.prepare(&probe_config()).expect("prepare");
    rig.sandbox
        .set(|k| k.fifos = vec![String::from("/workspace/src/a.ts")]);
    let got = rig
        .pods
        .probe_checks(&prepared, &workspace(), &probe_files("lint-finding"));
    if let Err(e) = &got {
        assert_eq!(
            (e.origin(), e.timed_out()),
            (FaultOrigin::Workload, false),
            "{got:?}"
        );
    }
    // The destroy after it failing too keeps both (D3).
    let rig = probe_rig();
    let prepared = rig.prepare(&probe_config()).expect("prepare");
    rig.sandbox.set(|k| {
        k.times_out = vec![String::from(PROBE_LOOK)];
        k.destroy_fails = true;
    });
    let got = rig
        .pods
        .probe_checks(&prepared, &workspace(), &probe_files("lint-finding"));
    let (o, c, text) = origin_clock(&got);
    assert_eq!((o, c), (FaultOrigin::Host, true), "{got:?}");
    assert!(text.contains("failed too"), "{text}");
    for (throttled, origin) in [(false, FaultOrigin::Host), (true, FaultOrigin::Workload)] {
        let rig = Rig::new();
        let pod = rig.open(&green()).expect("open");
        rig.sandbox.set(|k| {
            k.times_out = vec![String::from(crate::pod::PLANT_SCRIPT)];
            k.throttled = throttled;
        });
        let got = rig
            .pods
            .plant(&pod, &[(path("boneli-plant.test.js"), b"x\n".to_vec())]);
        let (o, c, _) = origin_clock(&got);
        assert_eq!((o, c), (origin, true), "{throttled}: {got:?}");
    }
}

/// Prepare's clock (review runs 2 and 3 of #317): a step of the
/// configuration's at its wall limit is the workload's with the mark; the
/// discovery's `find` at its own is the host's with it unless the pod's
/// CPU limit held the pod back, then the workload's; an artifact's
/// placement, before anything of the configuration's runs, the host's
/// with it.
#[test]
fn prepare_timeouts_keep_the_clock() {
    for (program, throttled, origin) in [
        ("/fake/step", false, FaultOrigin::Workload),
        (FIND, false, FaultOrigin::Host),
        (FIND, true, FaultOrigin::Workload),
    ] {
        // The destroy after it failing too keeps both (D3).
        for destroy_fails in [false, true] {
            let rig = Rig::knobs(|k| {
                k.times_out = vec![String::from(program)];
                k.destroy_fails = destroy_fails;
                k.throttled = throttled;
            });
            let got = rig.prepare(&green());
            let (o, c, text) = origin_clock(&got);
            assert_eq!((o, c), (origin, true), "{program} {destroy_fails}: {got:?}");
            assert!(matches!(got, Err(ReplicaError::Prepare { .. })), "{got:?}");
            assert_eq!(
                text.contains("destroying the pod failed too"),
                destroy_fails,
                "{text}"
            );
        }
    }
    let (config, bytes) = one_asset_config(200_000);
    for script in [
        crate::placement::PLACE_START,
        crate::placement::PLACE_APPEND,
    ] {
        let rig = Rig::knobs(|k| k.times_out = vec![String::from(script)]);
        serving(&rig, "/a/x64.gz", &bytes);
        let got = rig.prepare(&config);
        let (o, c, _) = origin_clock(&got);
        assert_eq!((o, c), (FaultOrigin::Host, true), "{script}: {got:?}");
    }
    let rig = Rig::knobs(|k| k.times_out = vec![String::from(CAT)]);
    serving(&rig, "/a/x64.gz", &bytes);
    let got = rig.prepare(&config);
    let (o, c, _) = origin_clock(&got);
    assert_eq!((o, c), (FaultOrigin::Host, true), "read-back: {got:?}");
    // Any other end of a placement stays the host's, unmarked.
    let rig = Rig::knobs(|k| k.place_start_fails = true);
    serving(&rig, "/a/x64.gz", &bytes);
    let got = rig.prepare(&config);
    let (o, c, _) = origin_clock(&got);
    assert_eq!((o, c), (FaultOrigin::Host, false), "{got:?}");
}

// ---------------------------------------------- server lock (ADR-092)

/// The data role and wall limit of the fixture's data adapter.
const DATA_WALL_MS: u64 = 60_000;

/// The server lock (ADR-092, D1).
fn is_lock(c: &boneli_app::Command) -> bool {
    c.program == SHELL && c.args.get(1).map(String::as_str) == Some(LOCK_SCRIPT)
}

/// The session end after the data steps (ADR-092, D4).
fn is_session_end(c: &boneli_app::Command) -> bool {
    c.program == SHELL
        && c.args.get(1).map(String::as_str) == Some(crate::pod::PSQL_SCRIPT)
        && c.args.last().map(String::as_str)
            == Some(server_lock::after_data_steps(DATA_WALL_MS).as_str())
}

/// The session end and state check after setup (ADR-094, D2).
fn is_after_setup(c: &boneli_app::Command) -> bool {
    c.program == SHELL
        && c.args.get(1).map(String::as_str) == Some(crate::pod::PSQL_SCRIPT)
        && c.args.last().map(String::as_str)
            == Some(server_lock::after_setup(DATA_WALL_MS).as_str())
}

/// The read of the data directory in a pod that is not locked (ADR-092,
/// D6).
fn is_directory_read(c: &boneli_app::Command) -> bool {
    c.program == SHELL
        && c.args.get(1).map(String::as_str) == Some(crate::pod::PSQL_SCRIPT)
        && c.args.last().map(String::as_str) == Some(DATA_DIRECTORY)
}

/// How many locks, session ends and directory reads `execs` hold.
fn lock_counts(execs: &[(boneli_app::Command, Limits)]) -> (usize, usize, usize) {
    let count =
        |what: fn(&boneli_app::Command) -> bool| execs.iter().filter(|(c, _)| what(c)).count();
    (
        count(is_lock),
        count(is_session_end),
        count(is_directory_read),
    )
}

/// `text` without the part from `from` up to `to` (not included).
fn cut(text: &str, from: &str, to: &str) -> String {
    let start = text.find(from).expect(from);
    let end = start + text[start..].find(to).expect(to);
    format!("{}{}", &text[..start], &text[end..])
}

/// [`green`]'s text, with the code checks of [`with_checks`] when
/// `checks`, so `probe_checks` opens a pod of it.
fn green_text(checks: bool) -> String {
    let tables = if checks {
        checks_tables()
    } else {
        String::new()
    };
    format!("{HEAD}{}{tables}", green_suites())
}

/// [`green`] with an empty list of data steps.
fn without_data_steps() -> ReplicaConfig {
    let text = cut(&green_text(false), "[[data.step]]", "[tests]");
    operator(&text.replacen(
        "max_live_copies = 3\n",
        "max_live_copies = 3\nstep = []\n",
        1,
    ))
}

/// [`green`] without its service.
fn without_services() -> ReplicaConfig {
    operator(&cut(&green_text(false), "[[service]]", "[prepare]"))
}

/// [`green`] (with code checks when `checks`) without `[data]` and its
/// step, and without the suites' database URL: the service has no
/// `[data]`.
fn without_data(checks: bool) -> ReplicaConfig {
    let text = cut(&free_form(&green_text(checks)), "[data]", "[tests]");
    operator(&text.replace("{ DATABASE_URL = \"{database_url}\" }", "{}"))
}

/// [`green`] (with code checks when `checks`) with its data on the first
/// container: the service runs outside `[data] container`.
fn data_beside_the_service(checks: bool) -> ReplicaConfig {
    let text = free_form(&green_text(checks));
    let from = "[data]\ncontainer = \"db\"";
    assert!(text.contains(from));
    operator(&text.replacen(from, "[data]\ncontainer = \"app\"", 1))
}

/// A second server in `[data] container` beside the database, here on
/// another loopback port: the lock never reaches it (ADR-092, D5).
fn second_service_in_data(checks: bool) -> ReplicaConfig {
    let text = green_text(checks);
    let at = "\n[prepare]\n";
    assert!(text.contains(at));
    operator(&text.replacen(
        at,
        "\n[[service]]\nname = \"second\"\ncontainer = \"db\"\n\
         start = [\"/fake/postgres\", \"-p\", \"5433\"]\nhealth = [\"/fake/health\"]\n\
         health_ms = 1500\n\n[prepare]\n",
        1,
    ))
}

/// The open's order in a `Verify` pod: the services start and are
/// healthy, then the lock, as the data role in the database container
/// with the adapter's environment and limits, before the first setup
/// step and so before any code of the tree; after the data steps the
/// session end, then the seed's drop, the size read and the reset
/// (ADR-092, D1 and D4).
#[test]
fn verify_open_locks_before_setup() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let pod = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new())
        .expect("open");
    let calls = rig.sandbox.calls()[from..].to_vec();
    let at = |what: &dyn Fn(&Call) -> bool| calls.iter().position(what).expect("the call");
    let last = |what: &dyn Fn(&Call) -> bool| calls.iter().rposition(what).expect("the call");
    let exec = |what: fn(&boneli_app::Command) -> bool| move |c: &Call| matches!(c, Call::Exec { command, .. } if what(command));
    let word = |w: &'static str| {
        move |c: &Call| {
            matches!(c, Call::Exec { command, .. }
                if command.args.last().map(String::as_str) == Some(w))
        }
    };
    let start = at(&|c| matches!(c, Call::Start { .. }));
    let health = last(&|c| matches!(c, Call::Exec { command, .. } if is_health(&command.program)));
    let locked = at(&exec(is_lock));
    let setup = at(&word("setup-1"));
    let create = at(&word("CREATE DATABASE \"fake_seed\""));
    let seed = at(
        &|c| matches!(c, Call::Exec { command, .. } if command.args.iter().any(|a| a == "seed")),
    );
    let end = at(&exec(is_session_end));
    let drop = at(&word("DROP DATABASE \"fake_seed\" WITH (FORCE)"));
    let reset = last(&exec(is_reset));
    let order = [start, health, locked, setup, create, seed, end, drop, reset];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?} {calls:?}");
    assert_eq!(locked, health + 1, "{calls:?}");
    assert_eq!(end, seed + 1, "{calls:?}");
    let execs = execs_since(&rig, from);
    assert_eq!(lock_counts(&execs), (1, 1, 0));
    let (locked, limits) = execs.iter().find(|(c, _)| is_lock(c)).expect("the lock");
    assert_eq!(locked.container.as_str(), "db");
    assert_eq!(
        locked.args,
        [
            String::from("-c"),
            String::from(LOCK_SCRIPT),
            String::from("sh"),
            String::from("postgres"),
            server_lock::lock_statement(DATA_WALL_MS),
            String::from(server_lock::AUTOVACUUM_OFF),
            server_lock::autovacuum_stopped(DATA_WALL_MS),
            server_lock::end_sessions(DATA_WALL_MS),
            String::from(server_lock::AUTOVACUUM_READ_BACK),
            String::from(DATA_DIRECTORY),
        ]
    );
    assert_eq!(
        locked.environment,
        [(String::from("PGUSER"), String::from("postgres"))]
    );
    assert_eq!(
        (limits.wall_ms, limits.output_bytes),
        (DATA_WALL_MS, SMALL_OUTPUT_BYTES)
    );
    rig.pods.close(&pod).expect("close");
}

/// The session end runs after the last data step and before the snapshot
/// is taken: when it fails, the open is `Data` naming it, the data step
/// ran, no snapshot was loaded and no pod is left (ADR-092, D4).
#[test]
fn session_end_runs_after_the_data_steps() {
    let rig = Rig::knobs(|k| k.session_end_exit = Some(3));
    let got = rig.open(&green());
    assert!(
        matches!(&got, Err(ReplicaError::Data { detail, origin: FaultOrigin::Workload, timed_out: false })
            if detail.starts_with("ending the sessions and checking the server after the data steps (ADR-092, ADR-094): Code(3)")
                && detail.contains("canceling statement")),
        "{got:?}"
    );
    assert!(rig.data().loads.is_empty(), "no snapshot");
    assert!(
        rig.sandbox
            .execs()
            .iter()
            .any(|c| c.args.iter().any(|a| a == "seed"))
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// `[data]` with no data step cannot reach a pod: the format takes 1 to
/// 32 data steps, so the session end always follows at least one
/// (ADR-092, D4; the plan's "no data steps" case).
#[test]
fn lock_runs_without_data_steps() {
    let rig = Rig::new();
    let got = rig.pods.check(&without_data_steps());
    assert!(
        matches!(&got, Err(ReplicaError::Config { detail })
            if detail == "data.step: 0 entries, the format allows 1 to 32"),
        "{got:?}"
    );
}

/// `[data]` with no service answering: the lock cannot connect, the open
/// is `Data` naming the lock, no setup step ran and no pod is left
/// (ADR-092, D1).
#[test]
fn lock_without_a_server_fails_as_data() {
    let rig = Rig::new();
    let got = rig.open(&without_services());
    assert!(
        matches!(&got, Err(ReplicaError::Data { detail, origin: FaultOrigin::Workload, timed_out: false })
            if detail.starts_with("locking the database superuser out (ADR-092): Code(2)")
                && detail.contains("connection refused")),
        "{got:?}"
    );
    assert!(
        !rig.sandbox
            .execs()
            .iter()
            .any(|c| c.program == "/fake/step")
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

/// A lock that fails (a role of its names already there, or a data role
/// without superuser, each one transaction that commits nothing) ends the
/// open as `Data` with its error escaped and cut, before any setup step;
/// the pod is destroyed and the layer stays releasable (ADR-092, D1).
#[test]
fn lock_failure_abandons_the_pod() {
    for error in [
        "ERROR:  role \"boneli_lock\" already exists",
        "ERROR:  role \"boneli_superuser\" already exists",
        "ERROR:  boneli: the data role is no superuser, so the database server cannot be locked \
         (ADR-092)\x1b[2J",
    ] {
        let rig = Rig::knobs(|k| k.lock_fails = Some((3, String::from(error))));
        let prepared = rig.prepare(&green()).expect("prepare");
        let got = rig
            .pods
            .open(&prepared, Phase::Verify, &workspace(), Vec::new());
        let Err(ReplicaError::Data {
            detail,
            origin: FaultOrigin::Workload,
            timed_out: false,
        }) = &got
        else {
            panic!("{got:?}");
        };
        assert!(
            detail.starts_with("locking the database superuser out (ADR-092): Code(3); stderr: "),
            "{detail}"
        );
        assert!(detail.contains("already exists") || detail.contains("no superuser"));
        assert!(detail.contains(crate::fake::LOCK_PLANTED_NAME), "{detail}");
        assert!(!detail.contains('\x1b'), "{detail:?}");
        assert!(
            !rig.sandbox
                .execs()
                .iter()
                .any(|c| c.program == "/fake/step")
        );
        assert_eq!(rig.sandbox.live_pods(), 0);
        rig.pods.release(&prepared).expect("release");
        assert_eq!(rig.sandbox.live_layers(), 0);
    }
}

/// The data role in a refused lock: the fake prints what the server
/// would, and the statement checks the superuser attribute before it
/// changes any role (ADR-092, D1).
#[test]
fn lock_refuses_a_data_role_without_superuser() {
    let locked = server_lock::lock_statement(DATA_WALL_MS);
    let check = locked
        .find("r.rolsuper) THEN RAISE EXCEPTION 'boneli: the data role is no superuser")
        .expect("the check");
    for change in ["CREATE ROLE", "ALTER ROLE", "SET SESSION AUTHORIZATION"] {
        assert!(check < locked.find(change).expect(change), "{change}");
    }
    let rig = Rig::knobs(|k| {
        k.lock_fails = Some((
            3,
            String::from("ERROR:  boneli: the data role is no superuser"),
        ));
    });
    assert!(matches!(
        rig.open(&green()),
        Err(ReplicaError::Data { detail, origin: FaultOrigin::Workload, timed_out: false }) if detail.contains("no superuser")
    ));
}

/// `probe_checks` locks when it starts the services, that is when a check
/// after setup follows, and never ends the sessions: it runs no data
/// step. With no check after setup it starts no service and locks
/// nothing (ADR-092, D3).
#[test]
fn probe_pod_locks_only_when_services_start() {
    let rig = probe_rig();
    let prepared = rig.prepare(&probe_config()).expect("prepare");
    let from = rig.sandbox.calls().len();
    rig.pods
        .probe_checks(&prepared, &workspace(), &probe_files("type-finding"))
        .expect("probe");
    let execs = execs_since(&rig, from);
    assert_eq!(lock_counts(&execs), (1, 0, 0));
    let locked = execs.iter().position(|(c, _)| is_lock(c)).expect("lock");
    let setup = execs
        .iter()
        .position(|(c, _)| c.program == "/fake/step")
        .expect("setup");
    assert!(locked < setup, "{execs:?}");

    let early = with_check_tables(&check_table_at("lint", "\"--exit=0\"", 1, false));
    let prepared = rig.prepare(&early).expect("prepare");
    let from = rig.sandbox.calls().len();
    rig.pods
        .probe_checks(&prepared, &workspace(), &[])
        .expect("probe");
    assert_eq!(lock_counts(&execs_since(&rig, from)), (0, 0, 0));
    assert!(
        !rig.sandbox.calls()[from..]
            .iter()
            .any(|c| matches!(c, Call::Start { .. }))
    );
}

/// An `Agent` pod without the tally's broker is not locked and ends no
/// session: the debugging agent keeps the superuser (ADR-092, D3).
#[test]
fn agent_pod_keeps_the_superuser() {
    for brokers in [Vec::new(), vec![broker("gateway")]] {
        let rig = Rig::new();
        let prepared = rig.prepare(&green()).expect("prepare");
        let pod = rig
            .pods
            .open(&prepared, Phase::Agent, &workspace(), brokers)
            .expect("open agent");
        assert_eq!(lock_counts(&execs_since(&rig, 0)), (0, 0, 1));
        rig.pods.close(&pod).expect("close");
    }
}

/// An `Agent` pod with the tally's broker is locked as a `Verify` pod is
/// (ADR-092, D3).
#[test]
fn tally_pod_is_locked() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    let pod = rig
        .pods
        .open(
            &prepared,
            Phase::Agent,
            &workspace(),
            vec![broker(TALLY_BROKER)],
        )
        .expect("open a tally pod");
    assert_eq!(lock_counts(&execs_since(&rig, 0)), (1, 1, 0));
    rig.pods.close(&pod).expect("close");
}

/// A service outside `[data] container`, and a service without `[data]`,
/// refuse a `Verify` pod through `open`, `open_checked` and
/// `probe_checks`, and a tally pod, before any pod exists (ADR-092, D5).
#[test]
fn service_outside_data_is_refused_in_verify_pods() {
    for (config, why) in [
        (
            data_beside_the_service(true),
            "service 0 runs in the container \"db\", not in [data] container \"app\"",
        ),
        (
            without_data(true),
            "service 0 runs in a configuration without [data]",
        ),
        (
            second_service_in_data(true),
            "service 1 is a second service, and a pod that is locked allows one",
        ),
    ] {
        let rig = Rig::new();
        let prepared = rig.prepare(&config).expect("prepare");
        let creates = rig.sandbox.creates();
        let refused = |got: Result<ReplicaPodId, ReplicaError>| {
            assert!(
                matches!(&got, Err(ReplicaError::Config { detail })
                    if detail.starts_with(why) && detail.ends_with("(ADR-092, D5)")),
                "{got:?}"
            );
        };
        refused(
            rig.pods
                .open(&prepared, Phase::Verify, &workspace(), Vec::new()),
        );
        refused(
            rig.pods
                .open_checked(&prepared, &workspace())
                .map(|(pod, _)| pod),
        );
        refused(
            rig.pods
                .probe_checks(&prepared, &workspace(), &[])
                .map(|_| ReplicaPodId::new(String::from("none"))),
        );
        refused(rig.pods.open(
            &prepared,
            Phase::Agent,
            &workspace(),
            vec![broker(TALLY_BROKER)],
        ));
        assert_eq!(rig.sandbox.creates(), creates, "no pod was created");
    }
}

/// The configurations [`service_outside_data_is_refused_in_verify_pods`]
/// refuses still open as an `Agent` pod without the tally's broker, which
/// is not locked (ADR-092, D5).
#[test]
fn agent_pod_keeps_services_outside_data() {
    for config in [
        data_beside_the_service(false),
        without_data(false),
        second_service_in_data(false),
    ] {
        let rig = Rig::new();
        let prepared = rig.prepare(&config).expect("prepare");
        let pod = rig
            .pods
            .open(
                &prepared,
                Phase::Agent,
                &workspace(),
                vec![broker("gateway")],
            )
            .expect("an Agent pod opens");
        assert_eq!(lock_counts(&execs_since(&rig, 0)).0, 0);
        rig.pods.close(&pod).expect("close");
        rig.pods.release(&prepared).expect("release");
    }
}

/// A locked pod sizes the data directory the lock printed: no other read
/// of it, and `stat` measures that path (ADR-092, D6).
#[test]
fn sizing_takes_the_directory_from_the_lock() {
    let rig = Rig::knobs(|k| k.data_directory = b"/srv/locked|dir\n".to_vec());
    let pod = rig.open(&green()).expect("open");
    let execs = execs_since(&rig, 0);
    assert_eq!(lock_counts(&execs), (1, 1, 0));
    let stat = execs
        .iter()
        .find(|(c, _)| c.args.get(1).map(String::as_str) == Some(crate::pod::STAT_SCRIPT))
        .expect("the free-space read");
    assert_eq!(stat.0.args[2..], ["sh", "/srv/locked|dir"]);
    rig.pods.close(&pod).expect("close");
}

/// A pod that is not locked reads the data directory as the data role
/// right after the services are healthy and before setup, and sizes that
/// path (ADR-092, D6); a directory the reader refuses ends the open there.
#[test]
fn sizing_reads_the_directory_after_health() {
    let rig = Rig::knobs(|k| k.data_directory = b"/srv/agent\n".to_vec());
    let prepared = rig.prepare(&green()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let pod = rig
        .pods
        .open(&prepared, Phase::Agent, &workspace(), Vec::new())
        .expect("open agent");
    let execs: Vec<_> = execs_since(&rig, from)
        .into_iter()
        .map(|(c, _)| c)
        .collect();
    let read = execs.iter().position(is_directory_read).expect("the read");
    let health = execs
        .iter()
        .rposition(|c| is_health(&c.program))
        .expect("health");
    let setup = execs
        .iter()
        .position(|c| c.program == "/fake/step")
        .expect("setup");
    assert_eq!(read, health + 1, "{execs:?}");
    assert!(read < setup);
    assert_eq!(execs[read].container.as_str(), "db");
    let stat = execs
        .iter()
        .find(|c| c.args.get(1).map(String::as_str) == Some(crate::pod::STAT_SCRIPT))
        .expect("the free-space read");
    assert_eq!(stat.args[2..], ["sh", "/srv/agent"]);
    rig.pods.close(&pod).expect("close");

    let rig = Rig::knobs(|k| k.data_directory = b"relative\n".to_vec());
    let prepared = rig.prepare(&green()).expect("prepare");
    let got = rig
        .pods
        .open(&prepared, Phase::Agent, &workspace(), Vec::new());
    assert!(
        matches!(
            &got,
            Err(ReplicaError::Data {
                origin: FaultOrigin::Workload,
                timed_out: false,
                ..
            })
        ),
        "{got:?}"
    );
    assert!(
        !rig.sandbox
            .execs()
            .iter()
            .any(|c| c.program == "/fake/step")
    );
    assert_eq!(rig.sandbox.live_pods(), 0);
}

// ------------------------------------- the declared server (#330, ADR-097)

/// Every way a pod of [`crate::pod`]'s `empties_scratch` opens, each of
/// which must refuse `config` with a detail that starts with `why`, before
/// any pod exists.
fn refused_by_every_locked_pod(config: &ReplicaConfig, why: &str) {
    let rig = Rig::new();
    let prepared = rig.prepare(config).expect("prepare");
    let creates = rig.sandbox.creates();
    let refused = |got: Result<ReplicaPodId, ReplicaError>| {
        assert!(
            matches!(&got, Err(ReplicaError::Config { detail })
                if detail.starts_with(why) && detail.ends_with("(ADR-097, D3)")),
            "{why}: {got:?}"
        );
    };
    refused(
        rig.pods
            .open(&prepared, Phase::Verify, &workspace(), Vec::new()),
    );
    refused(
        rig.pods
            .open_checked(&prepared, &workspace())
            .map(|(pod, _)| pod),
    );
    refused(
        rig.pods
            .probe_checks(&prepared, &workspace(), &[])
            .map(|_| ReplicaPodId::new(String::from("none"))),
    );
    refused(rig.pods.open(
        &prepared,
        Phase::Agent,
        &workspace(),
        vec![broker(TALLY_BROKER)],
    ));
    assert_eq!(rig.sandbox.creates(), creates, "no pod was created");
}

/// [`green_text`] with code checks, `from` replaced by `to`: a
/// configuration `probe_checks` opens a pod of.
fn edited_checked(from: &str, to: &str) -> ReplicaConfig {
    let text = green_text(true);
    assert!(text.contains(from), "{from}");
    operator(&text.replacen(from, to, 1))
}

/// `config` opens as an `Agent` pod without the tally's broker, which is
/// not locked, and runs no lock.
fn opens_as_a_plain_agent_pod(config: &ReplicaConfig) -> Rig {
    let rig = Rig::new();
    let prepared = rig.prepare(config).expect("prepare");
    let pod = rig
        .pods
        .open(
            &prepared,
            Phase::Agent,
            &workspace(),
            vec![broker("gateway")],
        )
        .expect("an Agent pod opens");
    assert_eq!(lock_counts(&execs_since(&rig, 0)).0, 0);
    rig.pods.close(&pod).expect("close");
    rig.pods.release(&prepared).expect("release");
    rig
}

/// A service the configuration starts with its own command, in `[data]
/// container` and alone, as every shipped configuration had it before
/// ADR-097: refused by a `Verify` pod through `open`, `open_checked` and
/// `probe_checks`, and by a tally pod, with no pod created (ADR-097, D3).
#[test]
fn locked_pods_refuse_a_free_form_service() {
    let config = operator(&free_form(&green_text(true)));
    refused_by_every_locked_pod(
        &config,
        "service 0 is started by a command of the configuration",
    );
}

/// The same configuration still opens as a plain `Agent` pod, which runs
/// the configuration's own start command (ADR-097, D3).
#[test]
fn agent_pod_keeps_a_free_form_service() {
    let rig = opens_as_a_plain_agent_pod(&operator(&free_form(&green_text(false))));
    let starts: Vec<boneli_app::Command> = rig
        .sandbox
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Start { command, .. } => Some(command),
            _ => None,
        })
        .collect();
    assert_eq!(starts.len(), 1, "{starts:?}");
    assert_eq!(starts[0].program, "/fake/postgres");
}

/// A declared server is started by the runner: the data adapter's shell
/// runs the fixed script in `[data] container` with the image's
/// directory, the data role, `trust` and the server's options as
/// arguments and `PGDATA` alone as its environment; its health tries are
/// the image's `pg_isready` on 127.0.0.1:5432; the lock follows the last
/// one (ADR-097, D2).
#[test]
fn declared_server_start_is_the_runners() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let pod = rig
        .pods
        .open(&prepared, Phase::Verify, &workspace(), Vec::new())
        .expect("open");
    let calls = rig.sandbox.calls()[from..].to_vec();
    let starts: Vec<(usize, &boneli_app::Command)> = calls
        .iter()
        .enumerate()
        .filter_map(|(k, c)| match c {
            Call::Start { command, .. } => Some((k, command)),
            _ => None,
        })
        .collect();
    assert_eq!(starts.len(), 1, "{calls:?}");
    let (at, start) = starts[0];
    assert_eq!(start.container.as_str(), "db");
    assert_eq!(start.program, SHELL);
    assert_eq!(
        start.args,
        [
            "-c",
            crate::server_start::SERVER_SCRIPT,
            "boneli-server",
            "/usr/lib/postgresql/17/bin",
            "postgres",
            "trust",
            "",
            "-c",
            "max_wal_size=128MB",
        ]
    );
    assert_eq!(
        start.environment,
        [(String::from("PGDATA"), String::from("/tmp/pgdata"))]
    );
    let health: Vec<usize> = calls
        .iter()
        .enumerate()
        .filter_map(|(k, c)| match c {
            Call::Exec { command, .. } if is_health(&command.program) => {
                assert_eq!(command.container.as_str(), "db");
                assert_eq!(command.program, "/usr/lib/postgresql/17/bin/pg_isready");
                assert_eq!(command.args, ["-h", "127.0.0.1", "-p", "5432"]);
                assert_eq!(command.environment, start.environment);
                Some(k)
            }
            _ => None,
        })
        .collect();
    assert!(!health.is_empty() && health[0] > at, "{calls:?}");
    let locked = calls
        .iter()
        .position(|c| matches!(c, Call::Exec { command, .. } if is_lock(command)))
        .expect("the lock");
    assert_eq!(locked, health[health.len() - 1] + 1, "{calls:?}");
    rig.pods.close(&pod).expect("close");
}

/// With `scram-sha-256` the start carries the data role's password from
/// `[data] environment` as its fourth argument, and nothing else differs
/// (ADR-097, D2).
#[test]
fn declared_server_start_with_a_password() {
    let text = green_text(false)
        .replacen(
            "max_wal_size = \"128MB\" }",
            "max_wal_size = \"128MB\", auth = \"scram-sha-256\" }",
            1,
        )
        .replacen(
            "environment = { PGUSER = \"postgres\" }",
            "environment = { PGUSER = \"postgres\", PGPASSWORD = \"pw-1\" }",
            1,
        );
    let rig = Rig::new();
    rig.open(&operator(&text)).expect("open");
    let start = rig
        .sandbox
        .calls()
        .into_iter()
        .find_map(|c| match c {
            Call::Start { command, .. } => Some(command),
            _ => None,
        })
        .expect("the start");
    assert_eq!(
        &start.args[3..7],
        [
            "/usr/lib/postgresql/17/bin",
            "postgres",
            "scram-sha-256",
            "pw-1"
        ]
    );
}

/// A locked pod allows only `PGHOST`, `PGPORT`, `PGUSER` and `PGPASSWORD`
/// in `[data] environment`, the variables the runner's own commands in
/// the database container run with (ADR-097, D3); a plain `Agent` pod
/// keeps any.
#[test]
fn locked_pod_data_environment_keys() {
    let from = "environment = { PGUSER = \"postgres\" }";
    for key in [
        "PGOPTIONS",
        "LD_PRELOAD",
        "PGDATA",
        "PGSERVICEFILE",
        "pguser",
    ] {
        let config = edited_checked(
            from,
            &format!("environment = {{ PGUSER = \"postgres\", {key} = \"x\" }}"),
        );
        refused_by_every_locked_pod(
            &config,
            &format!("[data] environment sets {key}, and a pod that locks"),
        );
        opens_as_a_plain_agent_pod(&config);
    }
    let allowed = edited(
        from,
        "environment = { PGHOST = \"127.0.0.1\", PGPORT = \"5432\", PGUSER = \"postgres\", \
         PGPASSWORD = \"pw\" }",
    );
    let rig = Rig::new();
    rig.open(&allowed).expect("the four keys open a Verify pod");
}

/// A setup or data step in `[data] container` refuses a locked pod, by
/// its path, with no pod created (ADR-097, D3); a plain `Agent` pod keeps
/// it.
#[test]
fn locked_pod_refuses_steps_in_the_data_container() {
    let data_step = "container = \"app\"\nrun = [\"/fake/step\", \"--exit=0\", \"seed\"";
    let setup_step = "container = \"app\"\nrun = [\"/fake/step\", \"--exit=0\", \"setup-2\"";
    for (from, at) in [(data_step, "data.step[0]"), (setup_step, "setup.step[1]")] {
        let config = edited_checked(from, &from.replacen("\"app\"", "\"db\"", 1));
        refused_by_every_locked_pod(
            &config,
            &format!("{at} is a setup or data step in [data] container \"db\""),
        );
        opens_as_a_plain_agent_pod(&config);
    }
}

/// A configuration with no service and no `[data]`, Twenty's shape,
/// opens a locked pod: nothing is started and nothing is locked.
#[test]
fn locked_pod_without_services_opens() {
    let text = cut(
        &cut(&green_text(false), "[[service]]", "[prepare]"),
        "[data]",
        "[tests]",
    )
    .replace("{ DATABASE_URL = \"{database_url}\" }", "{}");
    let rig = Rig::new();
    rig.open(&operator(&text)).expect("open");
    assert!(
        !rig.sandbox
            .calls()
            .iter()
            .any(|c| matches!(c, Call::Start { .. }))
    );
    assert_eq!(lock_counts(&execs_since(&rig, 0)), (0, 0, 0));
}

// --------------------------------------------- agent job pods (ADR-098)

/// The binary's layer an agent job's pod gets besides the sealed one.
const BINARY_LAYER: &str = "claude-binary";

/// The extra of the tests: 2 GiB and 32 tasks.
const EXTRA: AgentExtra = AgentExtra {
    memory_bytes: 2 << 30,
    processes: 32,
};

/// Opens the agent job's pod of `prepared` with the egress broker, the
/// binary's layer and [`EXTRA`].
fn open_agent(rig: &Rig, prepared: &boneli_app::PreparedId) -> Result<ReplicaPodId, ReplicaError> {
    rig.sandbox.add_layer(BINARY_LAYER);
    rig.pods.open_agent(
        prepared,
        &workspace(),
        vec![broker(EGRESS_BROKER)],
        vec![boneli_app::LayerRef::new(String::from(BINARY_LAYER))],
        EXTRA,
    )
}

/// The spec of the last create.
fn last_spec(rig: &Rig) -> boneli_app::SandboxSpec {
    rig.sandbox
        .calls()
        .into_iter()
        .rev()
        .find_map(|c| match c {
            Call::Create(spec) => Some(spec),
            _ => None,
        })
        .expect("a create")
}

/// An agent job's pod of [`open_scratch`] gets its scratch emptied after
/// setup and once its open is done, as a `Verify` pod's: when
/// `open_agent` returns, the first container's `/tmp` and `/dev/shm` hold
/// only the folder the configuration names, empty, and its runs see
/// none of what the open wrote, so its baseline is green (ADR-098, D2).
#[test]
fn agent_pod_starts_with_empty_scratch() {
    let rig = Rig::new();
    let prepared = rig.prepare(&open_scratch()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let pod = open_agent(&rig, &prepared).expect("open the agent's pod");
    let execs = execs_since(&rig, from);
    assert_eq!(execs.iter().filter(|(c, _)| is_reset(c)).count(), 2);
    let (last, _) = execs.last().expect("an exec");
    assert!(is_reset(last), "{last:?}");
    assert_eq!(last.args, reset_args(&["/tmp/home"]));
    let sandbox = rig.pods.sandbox(&pod).expect("sandbox");
    assert_eq!(
        rig.sandbox.scratch(sandbox.as_str()),
        Some((Vec::new(), vec![String::from("/tmp/home")]))
    );
    let report = rig
        .pods
        .test(&pod, &run("agent"), &Selection::Baseline)
        .expect("baseline");
    assert!(report.green, "{report:?}");
    rig.pods.close(&pod).expect("close");
    // A plain `Agent` pod of the same configuration still keeps them.
    let pod = rig
        .pods
        .open(
            &prepared,
            Phase::Agent,
            &workspace(),
            vec![broker("gateway")],
        )
        .expect("a plain Agent pod");
    let sandbox = rig.pods.sandbox(&pod).expect("sandbox");
    let (entries, _) = rig.sandbox.scratch(sandbox.as_str()).expect("live");
    assert!(entries.iter().any(|e| e == "/tmp/setup"), "{entries:?}");
}

/// An agent job's pod is not locked and ends no session: it keeps the
/// superuser, which a plain `Agent` pod keeps (ADR-092, D3), though it is
/// reset as a `Verify` pod is.
#[test]
fn agent_job_pod_keeps_the_superuser() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let pod = open_agent(&rig, &prepared).expect("open the agent's pod");
    let execs = execs_since(&rig, from);
    assert_eq!(lock_counts(&execs), (0, 0, 1));
    assert_eq!(execs.iter().filter(|(c, _)| is_reset(c)).count(), 2);
    rig.pods.close(&pod).expect("close");
    // A second service in the data container, which a locked pod refuses
    // (ADR-092, D5), leaves an agent job's pod alone: it locks nothing.
    let rig = Rig::new();
    let prepared = rig.prepare(&second_service_in_data(true)).expect("prepare");
    let pod = open_agent(&rig, &prepared).expect("no lock, no D5 rule");
    rig.pods.close(&pod).expect("close");
}

/// A service in the first container refuses an agent job's pod before it
/// exists, as it refuses a `Verify` pod; the layer stays releasable, and
/// a plain `Agent` pod still opens (ADR-098, D2).
#[test]
fn agent_pod_refuses_a_first_container_service() {
    let rig = Rig::new();
    let config = edited_free(
        "name = \"postgres\"\ncontainer = \"db\"",
        "name = \"postgres\"\ncontainer = \"app\"",
    );
    let prepared = rig.prepare(&config).expect("prepare");
    let creates = rig.sandbox.creates();
    let got = open_agent(&rig, &prepared);
    assert!(
        matches!(&got, Err(ReplicaError::Config { detail })
            if detail.starts_with("service 0 runs in the container \"app\"")
                && detail.contains("no agent job's pod (ADR-098, D2)")),
        "{got:?}"
    );
    assert_eq!(rig.sandbox.creates(), creates, "no pod was created");
    let pod = rig
        .pods
        .open(&prepared, Phase::Agent, &workspace(), Vec::new())
        .expect("a plain Agent pod opens");
    rig.pods.close(&pod).expect("close");
    rig.pods.release(&prepared).expect("release");
    assert_eq!(rig.sandbox.live_layers(), 1, "the binary's layer alone");
}

/// The pod's limits are `[limits.run]` plus the extra in memory and
/// tasks, every other field as it is; its layers the sealed one, then the
/// extra ones; its phase `Agent` and its brokers those given. An extra
/// that overflows is the host's failure before any pod, and the layer
/// stays releasable (ADR-098, D3).
#[test]
fn agent_pod_limits_add_the_overhead() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    let pod = rig
        .pods
        .open(&prepared, Phase::Agent, &workspace(), Vec::new())
        .expect("a plain Agent pod");
    let plain = last_spec(&rig);
    rig.pods.close(&pod).expect("close");
    let pod = open_agent(&rig, &prepared).expect("open the agent's pod");
    let spec = last_spec(&rig);
    assert_eq!(spec.phase, Phase::Agent);
    assert_eq!(spec.brokers, [broker(EGRESS_BROKER)]);
    let mut layers = plain.dependencies.clone();
    layers.push(boneli_app::LayerRef::new(String::from(BINARY_LAYER)));
    assert_eq!(spec.dependencies, layers);
    assert_eq!(
        spec.limits,
        PodLimits {
            memory_bytes: plain.limits.memory_bytes + EXTRA.memory_bytes,
            processes: plain.limits.processes + EXTRA.processes,
            ..plain.limits
        }
    );
    rig.pods.close(&pod).expect("close");
    // An extra of 0 gives `[limits.run]` as it is.
    let pod = rig
        .pods
        .open_agent(
            &prepared,
            &workspace(),
            Vec::new(),
            Vec::new(),
            AgentExtra {
                memory_bytes: 0,
                processes: 0,
            },
        )
        .expect("an agent pod without extra");
    assert_eq!(last_spec(&rig).limits, plain.limits);
    assert_eq!(last_spec(&rig).dependencies, plain.dependencies);
    rig.pods.close(&pod).expect("close");
    for (extra, field) in [
        (
            AgentExtra {
                memory_bytes: u64::MAX,
                processes: 1,
            },
            "memory",
        ),
        (
            AgentExtra {
                memory_bytes: 1,
                processes: u32::MAX,
            },
            "processes",
        ),
    ] {
        let creates = rig.sandbox.creates();
        let got = rig
            .pods
            .open_agent(&prepared, &workspace(), Vec::new(), Vec::new(), extra);
        assert!(
            matches!(&got, Err(ReplicaError::Failed { detail, origin: FaultOrigin::Host, .. })
                if detail.contains(field) && detail.contains("overflow")),
            "{got:?}"
        );
        assert_eq!(rig.sandbox.creates(), creates, "no pod was created");
    }
    rig.pods.release(&prepared).expect("release");
}

/// `agent_environment` renders `[agent] environment` with the run's
/// copy, the one `run_data` and the run's tests take; an environment
/// without `{database_url}` makes no copy (ADR-098, D4).
#[test]
fn agent_environment_renders_the_runs_copy() {
    let rig = Rig::new();
    let config = operator(&format!(
        "{HEAD}{}\n[agent]\nenvironment = {{ DATABASE_URL = \"{{database_url}}\", TZ = \"UTC\" }}\n",
        green_suites()
    ));
    let prepared = rig.prepare(&config).expect("prepare");
    let pod = open_agent(&rig, &prepared).expect("open the agent's pod");
    let env = rig
        .pods
        .agent_environment(&pod, &run("a"))
        .expect("the environment");
    let url = rig
        .pods
        .run_data(&pod, &run("a"))
        .expect("run data")
        .database_url
        .expect("a URL");
    assert_eq!(
        env,
        [
            (String::from("DATABASE_URL"), url.clone()),
            (String::from("TZ"), String::from("UTC"))
        ]
    );
    let copies = rig
        .data
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .copies
        .len();
    assert_eq!(copies, 1, "one copy for the run");
    // Another run gets its own copy.
    let other = rig
        .pods
        .agent_environment(&pod, &run("b"))
        .expect("the environment");
    assert_ne!(other[0].1, url);
    rig.pods.close(&pod).expect("close");
    // No `{database_url}`: no copy, and none for a configuration
    // without `[agent]` either.
    for config in [
        operator(&format!(
            "{HEAD}{}\n[agent]\nenvironment = {{ TZ = \"UTC\" }}\n",
            green_suites()
        )),
        green(),
    ] {
        let rig = Rig::new();
        let prepared = rig.prepare(&config).expect("prepare");
        let pod = open_agent(&rig, &prepared).expect("open the agent's pod");
        let env = rig
            .pods
            .agent_environment(&pod, &run("a"))
            .expect("the environment");
        assert!(env.iter().all(|(n, _)| n == "TZ"), "{env:?}");
        let copies = rig
            .data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .copies
            .len();
        assert_eq!(copies, 0, "no copy");
        rig.pods.close(&pod).expect("close");
    }
    assert!(matches!(
        rig.pods
            .agent_environment(&ReplicaPodId::new(String::from("pod-x")), &run("a")),
        Err(ReplicaError::UnknownPod)
    ));
}

/// `[agent] environment` laid over the image's `Env` (ADR-098, D3): a
/// name both set, `PATH` on node, comes once with the `[agent]` value in
/// the image's place, so the agent's adapter, which refuses a name given
/// twice, takes it.
#[test]
fn agent_environment_overlays_the_image() {
    let pair = |n: &str, v: &str| (String::from(n), String::from(v));
    let image = [
        pair(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ),
        pair("NODE_VERSION", "22.0.0"),
        pair("path", "lower"),
    ];
    let agent = vec![
        pair("TZ", "UTC"),
        pair("PATH", "/usr/local/bin:/usr/bin:/bin"),
        pair("NODE_VERSION", "22.1.0"),
        pair("Path", "mixed"),
    ];
    assert_eq!(
        crate::overlay_environment(&image, agent),
        [
            pair("PATH", "/usr/local/bin:/usr/bin:/bin"),
            pair("NODE_VERSION", "22.1.0"),
            pair("path", "lower"),
            pair("TZ", "UTC"),
            pair("Path", "mixed"),
        ],
        "names compare exactly: `Path` is a name of its own"
    );
    assert_eq!(crate::overlay_environment(&image, Vec::new()), image);
    assert_eq!(
        crate::overlay_environment(&[], vec![pair("TZ", "UTC")]),
        [pair("TZ", "UTC")]
    );
}

// ------------------------------- server state outside the template (ADR-094)

/// How many locks, state checks after setup and session ends with their
/// state check after the data steps `execs` hold, in that order.
fn state_counts(execs: &[(boneli_app::Command, Limits)]) -> (usize, usize, usize) {
    let count =
        |what: fn(&boneli_app::Command) -> bool| execs.iter().filter(|(c, _)| what(c)).count();
    (count(is_lock), count(is_after_setup), count(is_session_end))
}

/// A `Verify` pod runs the lock, the state check after setup and the one
/// after the data steps once each, in that order: the check after setup
/// right after the reset that follows setup, as the data role in the
/// database container with the adapter's environment and limits, and
/// before the first check after setup and the seed's creation (#329,
/// ADR-094, D2).
#[test]
fn state_checks_run_once_each_in_verify_pod() {
    let rig = Rig::new();
    let prepared = rig.prepare(&with_checks()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let (pod, _) = rig
        .pods
        .open_checked(&prepared, &workspace())
        .expect("open_checked");
    let execs = execs_since(&rig, from);
    assert_eq!(state_counts(&execs), (1, 1, 1));
    let at = |what: &dyn Fn(&boneli_app::Command) -> bool| {
        execs.iter().position(|(c, _)| what(c)).expect("the exec")
    };
    let lock = at(&is_lock);
    let setup = at(&|c| c.args.last().map(String::as_str) == Some("setup-2"));
    let reset = at(&is_reset);
    let after_setup = at(&is_after_setup);
    let check = at(&|c| c.program == "/fake/check");
    let create =
        at(&|c| c.args.last().map(String::as_str) == Some("CREATE DATABASE \"fake_seed\""));
    let after_data = at(&is_session_end);
    let order = [lock, setup, reset, after_setup, check, create, after_data];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?} {execs:?}");
    assert_eq!(after_setup, reset + 1, "{execs:?}");
    let (command, limits) = &execs[after_setup];
    assert_eq!(command.container.as_str(), "db");
    assert_eq!(
        command.args,
        [
            String::from("-c"),
            String::from(crate::pod::PSQL_SCRIPT),
            String::from("sh"),
            String::from("postgres"),
            server_lock::after_setup(DATA_WALL_MS),
        ]
    );
    assert_eq!(
        command.environment,
        [(String::from("PGUSER"), String::from("postgres"))]
    );
    assert_eq!(
        (limits.wall_ms, limits.output_bytes),
        (DATA_WALL_MS, SMALL_OUTPUT_BYTES)
    );
    rig.pods.close(&pod).expect("close");
}

/// What the server's check prints when it refuses, with bytes no detail
/// may carry raw.
const REFUSED: &str = "ERROR:  boneli: the data role left state on the database server: \
     2 setting(s), 0 database(s), 0 object(s) in other databases, 0 prepared transaction(s), \
     0 database(s) near wraparound (ADR-094)\x1b[2J";

/// A state check after setup that refuses ends the open as `Data` of the
/// workload, its output escaped and cut, before any check after setup
/// and any data step; the pod is destroyed and the layer stays
/// releasable. One its wall limit ends carries the clock mark (#329,
/// ADR-094, D4; ADR-087).
#[test]
fn state_check_failure_after_setup_fails_as_data() {
    for (exit, timed) in [(3, false), (crate::fake::TIMED_OUT, true)] {
        let rig = Rig::knobs(|k| k.after_setup_fails = Some((exit, String::from(REFUSED))));
        let prepared = rig.prepare(&with_checks()).expect("prepare");
        let got = rig.pods.open_checked(&prepared, &workspace());
        let Err(ReplicaError::Data {
            detail,
            origin: FaultOrigin::Workload,
            timed_out,
        }) = &got
        else {
            panic!("{got:?}");
        };
        assert_eq!(*timed_out, timed, "{detail}");
        assert!(
            detail
                .starts_with("ending the sessions and checking the server after setup (ADR-094): "),
            "{detail}"
        );
        if !timed {
            assert!(detail.contains("2 setting(s)"), "{detail}");
            assert!(detail.contains(crate::fake::LOCK_PLANTED_NAME), "{detail}");
        }
        assert!(!detail.contains('\x1b'), "{detail:?}");
        let execs = rig.sandbox.execs();
        assert!(
            !execs.iter().any(|c| c.program == "/fake/check"),
            "no check after setup"
        );
        assert!(
            !execs.iter().any(|c| c.args.iter().any(|a| a == "seed")),
            "no data step"
        );
        assert!(rig.data().loads.is_empty(), "no snapshot");
        assert_eq!(rig.sandbox.live_pods(), 0);
        rig.pods.release(&prepared).expect("release");
        assert_eq!(rig.sandbox.live_layers(), 0);
    }
}

/// A state check after the data steps that refuses ends the open as
/// `Data` of the workload, its output escaped and cut, after the data
/// step and before any snapshot; the pod is destroyed. One its wall limit
/// ends carries the clock mark (#329, ADR-094, D4; ADR-087).
#[test]
fn state_check_failure_after_data_fails_as_data() {
    for (exit, timed) in [(3, false), (crate::fake::TIMED_OUT, true)] {
        let rig = Rig::knobs(|k| k.after_data_check_fails = Some((exit, String::from(REFUSED))));
        let got = rig.open(&green());
        let Err(ReplicaError::Data {
            detail,
            origin: FaultOrigin::Workload,
            timed_out,
        }) = &got
        else {
            panic!("{got:?}");
        };
        assert_eq!(*timed_out, timed, "{detail}");
        assert!(
            detail.starts_with(
                "ending the sessions and checking the server after the data steps (ADR-092, \
                 ADR-094): "
            ),
            "{detail}"
        );
        if !timed {
            assert!(detail.contains("2 setting(s)"), "{detail}");
            assert!(detail.contains(crate::fake::LOCK_PLANTED_NAME), "{detail}");
        }
        assert!(!detail.contains('\x1b'), "{detail:?}");
        assert!(
            rig.sandbox
                .execs()
                .iter()
                .any(|c| c.args.iter().any(|a| a == "seed")),
            "the data step ran"
        );
        assert!(rig.data().loads.is_empty(), "no snapshot");
        assert_eq!(rig.sandbox.live_pods(), 0);
    }
}

/// An `Agent` pod without the tally's broker runs no state check: it is
/// not locked (ADR-092 D3, ADR-094 D3).
#[test]
fn agent_pod_has_no_state_check() {
    for brokers in [Vec::new(), vec![broker("gateway")]] {
        let rig = Rig::new();
        let prepared = rig.prepare(&green()).expect("prepare");
        let pod = rig
            .pods
            .open(&prepared, Phase::Agent, &workspace(), brokers)
            .expect("open agent");
        assert_eq!(state_counts(&execs_since(&rig, 0)), (0, 0, 0));
        rig.pods.close(&pod).expect("close");
    }
}

/// An `Agent` pod with the tally's broker checks the server state as a
/// `Verify` pod does (ADR-094, D3).
#[test]
fn tally_pod_checks_server_state() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    let pod = rig
        .pods
        .open(
            &prepared,
            Phase::Agent,
            &workspace(),
            vec![broker(TALLY_BROKER)],
        )
        .expect("open a tally pod");
    assert_eq!(state_counts(&execs_since(&rig, 0)), (1, 1, 1));
    rig.pods.close(&pod).expect("close");
}

/// An agent job's pod empties its scratch as a `Verify` pod does but keeps
/// the superuser (ADR-098, D2; ADR-092, D3), so it checks no server
/// state: no lock, no check after setup and no session end with its check
/// after the data steps, though its open resets the scratch twice
/// (ADR-094, D3).
#[test]
fn agent_job_pod_checks_no_server_state() {
    let rig = Rig::new();
    let prepared = rig.prepare(&green()).expect("prepare");
    let from = rig.sandbox.calls().len();
    let pod = open_agent(&rig, &prepared).expect("open the agent's pod");
    let execs = execs_since(&rig, from);
    assert_eq!(state_counts(&execs), (0, 0, 0));
    assert!(
        !execs.iter().any(|(c, _)| c
            .args
            .iter()
            .any(|a| a.contains(server_lock::STATE_MESSAGE))),
        "{execs:?}"
    );
    assert_eq!(execs.iter().filter(|(c, _)| is_reset(c)).count(), 2);
    rig.pods.close(&pod).expect("close");
}

/// `probe_checks` checks the state after setup when it starts the
/// services, that is when a check after setup follows, and runs no check
/// after data steps, which it never runs; with no check after setup it
/// starts no service and checks nothing (ADR-094, D3).
#[test]
fn probe_pod_checks_state_only_when_services_start() {
    let rig = probe_rig();
    let prepared = rig.prepare(&probe_config()).expect("prepare");
    let from = rig.sandbox.calls().len();
    rig.pods
        .probe_checks(&prepared, &workspace(), &probe_files("type-finding"))
        .expect("probe");
    let execs = execs_since(&rig, from);
    assert_eq!(state_counts(&execs), (1, 1, 0));
    let checked = execs.iter().position(|(c, _)| is_after_setup(c));
    let typecheck = execs
        .iter()
        .rposition(|(c, _)| c.program == "/fake/check")
        .expect("a check");
    assert!(checked.is_some_and(|at| at < typecheck), "{execs:?}");

    let early = with_check_tables(&check_table_at("lint", "\"--exit=0\"", 1, false));
    let prepared = rig.prepare(&early).expect("prepare");
    let from = rig.sandbox.calls().len();
    rig.pods
        .probe_checks(&prepared, &workspace(), &[])
        .expect("probe");
    assert_eq!(state_counts(&execs_since(&rig, from)), (0, 0, 0));
}

/// A configuration without `[data]` (and so without a service in a
/// `Verify` pod) runs no state check (ADR-094, D3).
#[test]
fn no_state_check_without_data() {
    let text = cut(&green_text(false), "[[service]]", "[prepare]");
    let text = cut(&text, "[data]", "[tests]");
    let config = operator(&text.replace("{ DATABASE_URL = \"{database_url}\" }", "{}"));
    let rig = Rig::new();
    let pod = rig.open(&config).expect("open");
    let execs = execs_since(&rig, 0);
    assert_eq!(state_counts(&execs), (0, 0, 0));
    assert!(
        !execs.iter().any(|(c, _)| c.program == SHELL
            && c.args.get(1).map(String::as_str) == Some(crate::pod::PSQL_SCRIPT)),
        "{execs:?}"
    );
    rig.pods.close(&pod).expect("close");
}
