//! `MemoryReplica` passes the `Replica` contract suite (#13, ADR-058), and
//! the suite refuses fixtures that would make a clause vacuous.

use boneli_app::contract;
use boneli_app::{
    Adoption, AgentPolicy, Broker, BrokerName, CODE_CHECK_TAIL_BYTES, CaseFailure, CaseOutcome,
    CatalogueImage, CodeCheck, CodeCheckOutcome, ContainerName, ExcludedFiles, ExitStatus,
    FailureKind, FaultOrigin, ImageExemption, ImageOrigin, Limits, Phase, PodLimits, ProbeFile,
    PulledExemption, Refusals, RelativePath, Replica, ReplicaConfig, ReplicaError, ReplicaPodId,
    Selection, SkippedKind, SkippedNode, SuiteRun, TestCase, TreePath, WorkspaceBytes,
};
use boneli_domain::RunId;
use boneli_memory::{
    MemoryReplica, Pipeline, ReplicaScript, ScratchReset, ScratchRun, ScriptCheck, ScriptScratch,
    Surface, Tree, pack_tree, script_command, unpack_tree,
};

/// A case as a report gives it: a failed or errored case with the one
/// failure or error the report wrote for it, a passed or skipped one with
/// none.
fn case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
    let kind = match outcome {
        CaseOutcome::Failed => Some(FailureKind::Failure),
        CaseOutcome::Errored => Some(FailureKind::Error),
        CaseOutcome::Passed | CaseOutcome::Skipped => None,
    };
    TestCase {
        file: String::from(file),
        name: String::from(name),
        outcome,
        failures: kind
            .map(|kind| CaseFailure {
                kind,
                type_name: Some(String::from("AssertionError")),
                message: Some(String::from("expected 1 to be 2")),
                text: String::new(),
            })
            .into_iter()
            .collect(),
    }
}

fn suite(name: &str, status: ExitStatus, cases: Vec<TestCase>) -> SuiteRun {
    SuiteRun {
        suite: String::from(name),
        status,
        cases,
        refusals: Refusals::none(),
    }
}

/// Three passing cases and one skipped one in one suite.
fn suites() -> Vec<SuiteRun> {
    vec![suite(
        "unit",
        ExitStatus::Code(0),
        vec![
            case("src/a.test.ts", "adds", CaseOutcome::Passed),
            case("src/a.test.ts", "subtracts", CaseOutcome::Passed),
            case("src/b.test.ts", "b > nested", CaseOutcome::Passed),
            case("src/b.test.ts", "todo", CaseOutcome::Skipped),
        ],
    )]
}

fn path(text: &str) -> RelativePath {
    RelativePath::parse(text).expect("a valid path")
}

/// A declared runner path and one a suite command names.
fn runner_paths() -> Vec<RelativePath> {
    vec![
        path("vitest.config.mts"),
        path("node_modules/vitest/vitest.mjs"),
    ]
}

fn script(min_passed: u64) -> ReplicaScript {
    ReplicaScript {
        min_passed: vec![min_passed],
        max_live_copies: 2,
        egress: vec![String::from("registry.npmjs.org:443")],
        suites: suites(),
        no_report: Vec::new(),
        runner_paths: runner_paths(),
        excluded: Vec::new(),
        artifacts: false,
        exclusions: false,
        baseline_files: Vec::new(),
        images: Vec::new(),
        pod: policy().max_pod,
        command: policy().max_command,
        exemptions: Vec::new(),
        prepare_fails: false,
        suffixes: vec![vec![String::from(".test.ts")]],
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

/// The image the agent fixtures name; the store lets it in through an
/// exemption.
fn node() -> CatalogueImage {
    CatalogueImage {
        image: String::from("library/node"),
        digest: format!("sha256:{}", "1".repeat(64)),
    }
}

/// The same repository at a digest outside the catalogue.
fn outside() -> CatalogueImage {
    CatalogueImage {
        image: String::from("library/node"),
        digest: format!("sha256:{}", "3".repeat(64)),
    }
}

fn exemption() -> PulledExemption {
    PulledExemption {
        container: ContainerName::parse("app").expect("a valid name"),
        image: node().image,
        digest: node().digest,
        exemption: ImageExemption {
            registry: String::from("docker.io"),
            scope: String::from("library/"),
        },
    }
}

fn policy() -> AgentPolicy {
    AgentPolicy {
        platform: String::from("linux/amd64"),
        egress: vec![String::from("registry.npmjs.org:443")],
        images: vec![node()],
        max_pod: PodLimits {
            memory_bytes: 1 << 30,
            processes: 64,
            cpu_millis: 1000,
            workspace_bytes: 1 << 26,
            workspace_inodes: 10_000,
            tmp_bytes: 1 << 26,
            shm_bytes: 1 << 26,
        },
        max_command: Limits {
            wall_ms: 60_000,
            output_bytes: 65_536,
        },
    }
}

/// [`script`] naming `image`, with its exemption when it is [`node`].
fn agent_script(image: CatalogueImage, prepare_fails: bool) -> ReplicaScript {
    let exemptions = if image == node() {
        vec![exemption()]
    } else {
        Vec::new()
    };
    ReplicaScript {
        images: vec![image],
        exemptions,
        prepare_fails,
        ..script(3)
    }
}

/// [`agent_script`] of [`node`] with one egress host the policy does not
/// list.
fn outside_egress_script() -> ReplicaScript {
    let mut s = agent_script(node(), false);
    s.egress.push(String::from("example.org:443"));
    s
}

/// [`agent_script`] of [`node`] with one pod limit a step above the
/// policy's maximum.
fn over_pod_script() -> ReplicaScript {
    let mut s = agent_script(node(), false);
    s.pod.processes += 1;
    s
}

/// [`agent_script`] of [`node`] with a command's wall time a step above the
/// policy's maximum.
fn over_command_script() -> ReplicaScript {
    let mut s = agent_script(node(), false);
    s.command.wall_ms += 1;
    s
}

/// [`agent_script`] of [`node`] that excludes a test on an architecture,
/// two files of the unit suite.
fn exclusion_script() -> ReplicaScript {
    ReplicaScript {
        exclusions: true,
        excluded: excluded(),
        ..agent_script(node(), false)
    }
}

/// The cases of the two files [`excluded_files`] lists.
fn excluded() -> Vec<SuiteRun> {
    vec![suite(
        "unit",
        ExitStatus::Code(0),
        vec![
            case("src/slow.test.ts", "waits", CaseOutcome::Passed),
            case("src/slow.test.ts", "times out", CaseOutcome::Passed),
            case("src/alone.test.ts", "alone", CaseOutcome::Passed),
        ],
    )]
}

/// The files [`exclusion_script`] excludes.
fn excluded_files() -> Vec<ExcludedFiles> {
    vec![ExcludedFiles {
        suite: String::from("unit"),
        files: vec![path("src/slow.test.ts"), path("src/alone.test.ts")],
    }]
}

/// [`script`] with operator artifacts (ADR-070, D2).
fn artifact_script() -> ReplicaScript {
    ReplicaScript {
        artifacts: true,
        ..script(3)
    }
}

/// The unit suite, then a second suite with a minimum of 1 that exits 0
/// with `cases`.
fn second_suite(name: &str, cases: Vec<TestCase>) -> ReplicaScript {
    let mut s = script(3);
    s.suites.push(suite(name, ExitStatus::Code(0), cases));
    s.min_passed.push(1);
    s
}

/// The unit suite, then a suite that exits 0 and writes no report.
fn silent_script() -> ReplicaScript {
    let mut s = second_suite(
        "silent",
        vec![case("src/s.test.ts", "quiet", CaseOutcome::Passed)],
    );
    s.no_report = vec![String::from("silent")];
    s
}

/// The unit suite with one failure, exiting with the failure code: green
/// but for the failure. The failing case is the second of its file.
fn failing_script() -> ReplicaScript {
    let mut s = script(3);
    s.suites[0].status = ExitStatus::Code(1);
    s.suites[0]
        .cases
        .push(case("src/flaky.test.ts", "steady", CaseOutcome::Passed));
    s.suites[0]
        .cases
        .push(case("src/flaky.test.ts", "flaky", CaseOutcome::Failed));
    // A file whose path holds `src/flaky.test.ts` (ADR-065, D1).
    s.suites[0]
        .cases
        .push(case("src/flaky.test.tsx", "near", CaseOutcome::Passed));
    // Node's own case for a file that registers no test.
    s.suites[0].cases.push(case(
        "src/none.test.ts",
        "src/none.test.ts",
        CaseOutcome::Passed,
    ));
    s
}

/// The unit suite with a file whose one test passed and whose runner
/// reported its own failure of the file, by name, as Node 22 reports an
/// unhandled error of the file (ADR-072, D15).
fn file_failure_script() -> ReplicaScript {
    let mut s = script(3);
    s.suites[0].status = ExitStatus::Code(1);
    s.suites[0]
        .cases
        .push(case("src/u.test.ts", "rejects", CaseOutcome::Passed));
    s.suites[0]
        .cases
        .push(case("src/u.test.ts", "src/u.test.ts", CaseOutcome::Failed));
    s
}

/// The unit suite exiting with the failure code, every case as before:
/// green but for the exit status.
fn nonzero_script() -> ReplicaScript {
    let mut s = script(3);
    s.suites[0].status = ExitStatus::Code(1);
    s
}

fn config(bytes: &[u8]) -> ReplicaConfig {
    ReplicaConfig {
        bytes: bytes.to_vec(),
        origin: ImageOrigin::Operator,
    }
}

fn agent(bytes: &[u8]) -> ReplicaConfig {
    ReplicaConfig {
        bytes: bytes.to_vec(),
        origin: ImageOrigin::Agent,
    }
}

fn broker(name: &str) -> Broker {
    Broker {
        name: BrokerName::parse(name).expect("a valid name"),
        socket: format!("/run/brokers/{name}.sock"),
    }
}

/// The failure exit of [`checks_script`]'s typecheck.
const TYPE_FAILURE_EXIT: i32 = 2;

/// The configuration file of the linter, a path [`runner_paths`] lacks.
fn check_path() -> RelativePath {
    path("biome.json")
}

/// [`script`] with both code checks: lint clean, typecheck with findings
/// on a workspace with no marker line (ADR-075).
fn checks_script() -> ReplicaScript {
    let mut runner = runner_paths();
    runner.push(check_path());
    ReplicaScript {
        checks: vec![
            ScriptCheck {
                check: CodeCheck::Lint,
                failure_exit: 1,
                otherwise: CodeCheckOutcome::Clean,
                after_setup: true,
                scope: Vec::new(),
                finds_plants: false,
                ignores_input: false,
                names_files: true,
                trailing_bytes: 0,
                limits: policy().max_command,
            },
            ScriptCheck {
                check: CodeCheck::Typecheck,
                failure_exit: TYPE_FAILURE_EXIT,
                otherwise: CodeCheckOutcome::Findings,
                after_setup: true,
                scope: Vec::new(),
                finds_plants: false,
                ignores_input: false,
                names_files: true,
                trailing_bytes: 0,
                limits: policy().max_command,
            },
        ],
        runner_paths: runner,
        ..script(3)
    }
}

/// [`script`] with lint only, which breaks.
fn broken_check_script() -> ReplicaScript {
    ReplicaScript {
        checks: vec![ScriptCheck {
            check: CodeCheck::Lint,
            failure_exit: 1,
            otherwise: CodeCheckOutcome::Broken,
            after_setup: true,
            scope: Vec::new(),
            finds_plants: false,
            ignores_input: false,
            names_files: true,
            trailing_bytes: 0,
            limits: policy().max_command,
        }],
        ..script(3)
    }
}

/// [`script`] with lint before open and typecheck after it, both clean on
/// the workspace as given, and a setup that writes a file with both
/// checks' finding lines (ADR-075, D3).
fn checks_first_script() -> ReplicaScript {
    ReplicaScript {
        checks: vec![
            ScriptCheck {
                check: CodeCheck::Lint,
                failure_exit: 1,
                otherwise: CodeCheckOutcome::Clean,
                after_setup: false,
                scope: Vec::new(),
                finds_plants: false,
                ignores_input: false,
                names_files: true,
                trailing_bytes: 0,
                limits: policy().max_command,
            },
            ScriptCheck {
                check: CodeCheck::Typecheck,
                failure_exit: TYPE_FAILURE_EXIT,
                otherwise: CodeCheckOutcome::Clean,
                after_setup: true,
                scope: Vec::new(),
                finds_plants: false,
                ignores_input: false,
                names_files: true,
                trailing_bytes: 0,
                limits: policy().max_command,
            },
        ],
        setup_writes: vec![(
            path("src/setup-wrote.ts"),
            Some(b"lint-finding\ntype-finding\n".to_vec()),
        )],
        ..script(3)
    }
}

/// [`agent_script`] of [`node`] with a code check.
fn agent_checks_script() -> ReplicaScript {
    ReplicaScript {
        checks: broken_check_script().checks,
        ..agent_script(node(), false)
    }
}

/// [`agent_checks_script`] with its check's wall time one above the
/// policy's `max_command` (ADR-080, D7).
fn agent_check_over_script() -> ReplicaScript {
    let mut script = agent_checks_script();
    for check in &mut script.checks {
        check.limits.wall_ms = policy().max_command.wall_ms + 1;
    }
    script
}

/// The contract's configuration whose open writes outside the workspace
/// (#299, ADR-086): a lint before setup and a typecheck after it that
/// reports findings when any file is in the scratch storage, and one
/// suite per sub-check of `verify-runs-see-no-open-scratch`, each failing
/// on what it names.
fn open_scratch_script() -> ReplicaScript {
    let names = ["tmp", "shm", "data", "home"];
    let setup = ["/tmp/setup", "/tmp/home/setup", "/dev/shm/setup"];
    let data = ["/tmp/data", "/tmp/home/data", "/dev/shm/data"];
    let owned = |list: &[&str]| list.iter().map(|p| String::from(*p)).collect::<Vec<_>>();
    ReplicaScript {
        min_passed: vec![1; names.len()],
        suites: names
            .iter()
            .map(|name| {
                suite(
                    name,
                    ExitStatus::Code(0),
                    vec![case(
                        &format!("src/a.{name}.test.ts"),
                        "reads its scratch",
                        CaseOutcome::Passed,
                    )],
                )
            })
            .collect(),
        suffixes: names
            .iter()
            .map(|name| vec![format!(".{name}.test.ts")])
            .collect(),
        checks: checks_first_script().checks,
        scratch: Some(ScriptScratch {
            checks: owned(&["/tmp/lint-cache"]),
            setup: owned(&setup),
            data: owned(&data),
            folders: owned(&["/tmp/home"]),
            runs: vec![
                ScratchRun {
                    fails_on: owned(&setup[..2]),
                    needs: Vec::new(),
                    needs_files: Vec::new(),
                },
                ScratchRun {
                    fails_on: owned(&setup[2..]),
                    needs: Vec::new(),
                    needs_files: Vec::new(),
                },
                ScratchRun {
                    fails_on: owned(&data),
                    needs: Vec::new(),
                    needs_files: Vec::new(),
                },
                ScratchRun {
                    fails_on: Vec::new(),
                    needs: owned(&["/tmp/home"]),
                    needs_files: Vec::new(),
                },
            ],
            findings: vec![CodeCheck::Typecheck],
            stuck: false,
        }),
        ..script(1)
    }
}

/// The contract's configuration whose setup leaves an entry that cannot
/// be removed (#299, ADR-086).
fn stuck_scratch_script() -> ReplicaScript {
    ReplicaScript {
        scratch: Some(ScriptScratch {
            setup: vec![String::from("/tmp/stuck")],
            stuck: true,
            ..ScriptScratch::default()
        }),
        ..script(3)
    }
}

/// The configurations the fixture's adapter knows.
/// What every open pod of the fixture `replica-skips` leaves that the
/// export skips (ADR-089): a FIFO `skips/e.p` and an empty directory
/// `skips/e`, in tree order.
fn skips_listing() -> Vec<SkippedNode> {
    listing(&[
        ("skips/e.p", SkippedKind::Fifo),
        ("skips/e", SkippedKind::EmptyDirectory),
    ])
}

/// A listing of `nodes`, in the order given.
fn listing(nodes: &[(&str, SkippedKind)]) -> Vec<SkippedNode> {
    nodes
        .iter()
        .map(|&(at, kind)| SkippedNode {
            path: TreePath::from(path(at)),
            kind,
        })
        .collect()
}

fn configs() -> Vec<(Vec<u8>, ReplicaScript)> {
    vec![
        (b"replica".to_vec(), script(3)),
        (
            b"replica-skips".to_vec(),
            ReplicaScript {
                skipped_nodes: skips_listing(),
                ..script(3)
            },
        ),
        (b"replica-above".to_vec(), script(4)),
        (b"replica-silent".to_vec(), silent_script()),
        (
            b"replica-empty-suite".to_vec(),
            second_suite("integration", Vec::new()),
        ),
        (
            b"replica-skipped-suite".to_vec(),
            second_suite(
                "timezone",
                vec![
                    case("src/t.timezone.test.ts", "dst", CaseOutcome::Skipped),
                    case("src/t.timezone.test.ts", "utc", CaseOutcome::Skipped),
                ],
            ),
        ),
        (b"replica-failing".to_vec(), failing_script()),
        (b"replica-nonzero".to_vec(), nonzero_script()),
        (b"replica-file-failure".to_vec(), file_failure_script()),
        (b"replica-artifact".to_vec(), artifact_script()),
        (b"replica-agent".to_vec(), agent_script(node(), false)),
        (
            b"replica-agent-failing".to_vec(),
            agent_script(node(), true),
        ),
        (b"replica-outside".to_vec(), agent_script(outside(), false)),
        (b"replica-outside-egress".to_vec(), outside_egress_script()),
        (b"replica-over-pod".to_vec(), over_pod_script()),
        (b"replica-over-command".to_vec(), over_command_script()),
        (b"replica-exclusion".to_vec(), exclusion_script()),
        (b"replica-checks".to_vec(), checks_script()),
        (b"replica-broken-check".to_vec(), broken_check_script()),
        (b"replica-agent-checks".to_vec(), agent_checks_script()),
        (
            b"replica-agent-check-over".to_vec(),
            agent_check_over_script(),
        ),
        (b"replica-checks-first".to_vec(), checks_first_script()),
        (
            b"replica-checks-no-setup".to_vec(),
            ReplicaScript {
                setup_writes: Vec::new(),
                ..checks_first_script()
            },
        ),
        (
            b"replica-setup-failing".to_vec(),
            ReplicaScript {
                setup_fails_on: vec![String::from("test")],
                ..checks_script()
            },
        ),
        (
            b"replica-data-failing".to_vec(),
            ReplicaScript {
                data_fails: true,
                ..checks_script()
            },
        ),
        (
            b"replica-before-setup-failing".to_vec(),
            ReplicaScript {
                checks: checks_first_script()
                    .checks
                    .into_iter()
                    .filter(|c| !c.after_setup)
                    .collect(),
                setup_writes: Vec::new(),
                setup_fails_on: vec![String::from("test")],
                ..checks_first_script()
            },
        ),
        (
            b"replica-probe".to_vec(),
            ReplicaScript {
                setup_writes: Vec::new(),
                setup_fails_on: vec![String::from("lint-finding"), String::from("type-finding")],
                setup_needs: vec![(path("src/a.test.ts"), b"test".to_vec())],
                ..checks_first_script()
            },
        ),
        (
            b"replica-probe-after-only".to_vec(),
            ReplicaScript {
                checks: checks_first_script()
                    .checks
                    .into_iter()
                    .map(|c| ScriptCheck {
                        after_setup: true,
                        ..c
                    })
                    .collect(),
                setup_writes: Vec::new(),
                setup_fails_on: vec![String::from("lint-finding"), String::from("type-finding")],
                setup_needs: vec![(path("src/a.test.ts"), b"test".to_vec())],
                ..checks_first_script()
            },
        ),
        (
            b"replica-probe-unguarded".to_vec(),
            ReplicaScript {
                setup_writes: Vec::new(),
                ..checks_first_script()
            },
        ),
        (
            b"replica-setup-rewrites".to_vec(),
            ReplicaScript {
                setup_writes: vec![
                    (path("src/b.test.ts"), Some(b"generated".to_vec())),
                    (path("src/c.test.ts"), None),
                    (path(MADE), Some(b"generated".to_vec())),
                ],
                ..checks_first_script()
            },
        ),
        (b"replica-probe-naming".to_vec(), naming_script(0)),
        (
            b"replica-probe-naming-long".to_vec(),
            naming_script(CODE_CHECK_TAIL_BYTES + 1),
        ),
        (b"replica-open-scratch".to_vec(), open_scratch_script()),
        (b"replica-stuck-scratch".to_vec(), stuck_scratch_script()),
        (b"replica-part".to_vec(), part_script(&PART_CASES)),
        (
            b"replica-part-foreign".to_vec(),
            part_script(&[
                PART_CASES[0],
                PART_CASES[1],
                ("x/part/a.test.ts", "adds", CaseOutcome::Passed),
            ]),
        ),
        (
            b"replica-part-missing".to_vec(),
            part_script(&[
                PART_CASES[0],
                ("part/a.test.ts", "subtracts", CaseOutcome::Passed),
            ]),
        ),
        (
            b"replica-part-skipped".to_vec(),
            part_script(&[
                PART_CASES[0],
                ("part/a.test.ts", "subtracts", CaseOutcome::Passed),
                ("part/b.test.ts", "adds", CaseOutcome::Skipped),
            ]),
        ),
    ]
}

/// The files [`part_script`] declares.
fn part_files() -> Vec<RelativePath> {
    vec![path("part/a.test.ts"), path("part/b.test.ts")]
}

/// One passed case of each listed file and of one file outside the part.
const PART_CASES: [(&str, &str, CaseOutcome); 3] = [
    ("part/a.test.ts", "adds", CaseOutcome::Passed),
    ("part/b.test.ts", "adds", CaseOutcome::Passed),
    ("part/c.test.ts", "adds", CaseOutcome::Passed),
];

/// One suite with a declared part and a minimum of 2 (ADR-125, D1), whose
/// files hold `cases`; within the policy otherwise.
fn part_script(cases: &[(&str, &str, CaseOutcome)]) -> ReplicaScript {
    ReplicaScript {
        baseline_files: vec![part_files()],
        images: vec![node()],
        suites: vec![suite(
            "unit",
            ExitStatus::Code(0),
            cases
                .iter()
                .map(|(file, name, outcome)| case(file, name, *outcome))
                .collect(),
        )],
        ..script(2)
    }
}

fn replicas() -> contract::replica::Replicas<MemoryReplica> {
    contract::replica::Replicas {
        adapter: MemoryReplica::new(configs()).with_policy(policy()),
        config: config(b"replica"),
        refused: config(b"format = 2"),
        above: config(b"replica-above"),
        egress_hosts: vec![String::from("registry.npmjs.org:443")],
        with_artifact: config(b"replica-artifact"),
        agent: agent(b"replica-agent"),
        agent_exemptions: vec![exemption()],
        agent_failing: agent(b"replica-agent-failing"),
        outside_catalogue: config(b"replica-outside"),
        outside_image: outside(),
        outside_egress: config(b"replica-outside-egress"),
        over_pod: config(b"replica-over-pod"),
        over_command: config(b"replica-over-command"),
        with_exclusion: config(b"replica-exclusion"),
        with_part: config(b"replica-part"),
        part_files: part_files(),
        part_outside: Selection::File {
            file: path("part/c.test.ts"),
        },
        part_foreign: config(b"replica-part-foreign"),
        part_missing: config(b"replica-part-missing"),
        part_skipped: config(b"replica-part-skipped"),
        silent: config(b"replica-silent"),
        silent_single: Selection::Single {
            file: RelativePath::parse("src/s.test.ts").expect("a valid path"),
            name: String::from("quiet"),
        },
        empty_suite: config(b"replica-empty-suite"),
        skipped_suite: config(b"replica-skipped-suite"),
        failing: config(b"replica-failing"),
        failing_single: Selection::Single {
            file: RelativePath::parse("src/flaky.test.ts").expect("a valid path"),
            name: String::from("flaky"),
        },
        nonzero_exit: config(b"replica-nonzero"),
        skipped_single: Selection::Single {
            file: RelativePath::parse("src/t.timezone.test.ts").expect("a valid path"),
            name: String::from("dst"),
        },
        file_failure: config(b"replica-file-failure"),
        file_failure_single: Selection::Single {
            file: path("src/u.test.ts"),
            name: String::from("rejects"),
        },
        min_passed: 3,
        max_live_copies: 2,
        workspace: workspace(),
        egress: Some(broker("egress")),
        broker: broker("sql"),
        empty: Selection::Single {
            file: RelativePath::parse("src/c.test.ts").expect("a valid path"),
            name: String::from("adds"),
        },
        failing_file: Selection::File {
            file: path("src/flaky.test.ts"),
        },
        skipped_file: Selection::File {
            file: path("src/b.test.ts"),
        },
        empty_file: Selection::File {
            file: path("src/c.test.ts"),
        },
        foreign_file: Selection::File {
            file: path("src/flaky.test.ts"),
        },
        file_named: Selection::File {
            file: path("src/none.test.ts"),
        },
        runner_paths: runner_paths(),
        excluded_files: excluded_files(),
        planted_failure: (path("src/boneli-plant.test.ts"), planted_failure()),
        with_checks: config(b"replica-checks"),
        typecheck_failure_exit: TYPE_FAILURE_EXIT,
        broken_check: config(b"replica-broken-check"),
        with_checks_runner_paths: checks_script().runner_paths,
        checks_first: config(b"replica-checks-first"),
        checks_first_commands: checks_first_script()
            .checks
            .iter()
            .map(script_command)
            .collect(),
        agent_checks: config(b"replica-agent-checks"),
        agent_check_over_command: config(b"replica-agent-check-over"),
        probe_config: config(b"replica-probe"),
        lint_plants: probe_files("lint-finding"),
        type_plants: probe_files("type-finding"),
        probe_after_only: config(b"replica-probe-after-only"),
        probe_unguarded: config(b"replica-probe-unguarded"),
        findings_workspace: findings_workspace(),
        setup_rewrites: config(b"replica-setup-rewrites"),
        rewritten: probe_file("src/b.test.ts", "type-finding"),
        removed: probe_file("src/c.test.ts", "type-finding"),
        kept: probe_file("src/a.test.ts", "type-finding"),
        absent_lint: absent_file(ABSENT, "lint-finding"),
        absent_type: absent_file(ABSENT, "type-finding"),
        made: absent_file(MADE, "type-finding"),
        probe_naming: config(b"replica-probe-naming"),
        probe_naming_long: config(b"replica-probe-naming-long"),
        named_files: vec![
            probe_file("src/a.test.ts", "lint-finding"),
            probe_file("src/b.test.ts", "lint-finding"),
        ],
        unnamed_file: probe_file("src/c.test.ts", "lint-finding"),
        checks_before_setup_failing: config(b"replica-before-setup-failing"),
        setup_failing: config(b"replica-setup-failing"),
        data_failing: config(b"replica-data-failing"),
        open_scratch: config(b"replica-open-scratch"),
        stuck_scratch: config(b"replica-stuck-scratch"),
        skips: config(b"replica-skips"),
        skips_listing: skips_listing(),
    }
}

/// A file of [`workspace`] with a check's finding line planted after its
/// own bytes (ADR-080, D3).
fn probe_file(file: &str, line: &str) -> ProbeFile {
    ProbeFile {
        path: path(file),
        base: Some(b"test".to_vec()),
        planted: format!("test\n{line}\n").into_bytes(),
    }
}

fn probe_files(line: &str) -> Vec<ProbeFile> {
    vec![probe_file("src/a.test.ts", line)]
}

/// [`workspace`] with both checks' finding lines in one file.
fn findings_workspace() -> WorkspaceBytes {
    let mut tree = unpack_tree(workspace().as_bytes()).expect("a tree");
    tree.insert(
        TreePath::from(path("src/b.test.ts")),
        b"lint-finding\ntype-finding\n".to_vec(),
    );
    WorkspaceBytes::new(pack_tree(&tree))
}

/// A workspace holding the files the cases name, as a packed tree.
fn workspace() -> WorkspaceBytes {
    let mut tree = Tree::new();
    for file in ["src/a.test.ts", "src/b.test.ts", "src/c.test.ts"] {
        tree.insert(TreePath::from(path(file)), b"test".to_vec());
    }
    WorkspaceBytes::new(pack_tree(&tree))
}

fn planted_failure() -> Vec<u8> {
    b"pass boneli plant pass\nfail boneli plant fail\n".to_vec()
}

struct Pods;

impl contract::replica::Probe<MemoryReplica> for Pods {
    fn pods_created(&self, adapter: &MemoryReplica) -> Result<u64, String> {
        Ok(adapter.pods_created())
    }
}

#[test]
fn in_memory_replica_passes_contract() {
    assert_eq!(contract::replica::run(replicas, &Pods), Ok(()));
}

/// An adapter that never empties the scratch storage, as every adapter
/// did before #299, fails the first scratch clause on the suite that reads
/// what setup left in `/tmp`; one that resets but makes no folder fails it
/// on `HOME` (ADR-086).
#[test]
fn scratch_clauses_need_the_reset() {
    for (reset, sub) in [
        (
            ScratchReset {
                verify_pods: false,
                ..ScratchReset::default()
            },
            "tmp:",
        ),
        (
            ScratchReset {
                folders: false,
                ..ScratchReset::default()
            },
            "home:",
        ),
    ] {
        let fixture = || contract::replica::Replicas {
            adapter: MemoryReplica::new(configs())
                .with_policy(policy())
                .with_scratch_reset(reset),
            ..replicas()
        };
        let violation = contract::replica::run(fixture, &Pods).expect_err("no reset must fail");
        assert_eq!(
            violation.clause, "verify-runs-see-no-open-scratch",
            "{violation:?}"
        );
        assert!(violation.detail.starts_with(sub), "{violation:?}");
    }
}

/// The suite rejected the fixture itself, at `clause`.
fn assert_fixture(result: Result<(), contract::Violation>, clause: &str) {
    let violation = result.expect_err("a vacuous fixture must not pass");
    assert_eq!(violation.clause, clause, "{violation:?}");
    assert!(violation.detail.starts_with("fixture:"), "{violation:?}");
}

/// A baseline that passes more than its minimum would not show that the
/// bound is inclusive.
#[test]
fn baseline_fixture_must_sit_at_min_passed() {
    let loose = || contract::replica::Replicas {
        min_passed: 2,
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(loose, &Pods),
        "baseline-green-needs-min-passed",
    );
}

/// A bound of 0 checks nothing, and one past the suite's maximum would
/// make the clause ask for an unbounded number of runs.
#[test]
fn copy_bound_fixture_must_be_in_range() {
    for max in [0, contract::replica::MAX_FIXTURE_COPIES + 1] {
        let fixture = || contract::replica::Replicas {
            max_live_copies: max,
            ..replicas()
        };
        assert_fixture(
            contract::replica::run(fixture, &Pods),
            "live-copies-are-bounded",
        );
    }
}

/// A fixture with no check path, or with a failure exit of 0, would make
/// its clause vacuous (ADR-075).
#[test]
fn code_check_fixtures_are_not_vacuous() {
    let no_path = || contract::replica::Replicas {
        with_checks_runner_paths: runner_paths(),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(no_path, &Pods),
        "code-check-paths-are-runner-paths",
    );
    let clean_exit = || contract::replica::Replicas {
        typecheck_failure_exit: 0,
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(clean_exit, &Pods),
        "code-check-outcome-follows-exit",
    );
    let agent_origin = || contract::replica::Replicas {
        agent_checks: agent(b"replica-agent-checks"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(agent_origin, &Pods),
        "agent-checks-within-policy",
    );
    // A setup that leaves the checks clean shows nothing about the order.
    let no_setup = || contract::replica::Replicas {
        checks_first: config(b"replica-checks-no-setup"),
        ..replicas()
    };
    let got = contract::replica::run(no_setup, &Pods);
    assert!(
        matches!(&got, Err(v) if v.clause == "code-checks-run-at-their-time"),
        "{got:?}"
    );
}

/// [`workspace`] with `extra` files added.
fn workspace_with(extra: &[(&str, &[u8])]) -> WorkspaceBytes {
    let mut tree = unpack_tree(workspace().as_bytes()).expect("a tree");
    for (file, bytes) in extra {
        tree.insert(TreePath::from(path(file)), bytes.to_vec());
    }
    WorkspaceBytes::new(pack_tree(&tree))
}

/// `open_checked` judges the check that needs no setup output on the
/// workspace as given and the one after setup on setup's writes, both in
/// one call, lint first.
#[test]
fn memory_checks_run_at_their_time() {
    let r = MemoryReplica::new(configs()).with_policy(policy());
    let prepared = r
        .prepare(
            &config(b"replica-checks-first"),
            &workspace(),
            Some(broker("egress")),
        )
        .result
        .expect("prepared");
    let (_, runs) = r.open_checked(&prepared, &workspace()).expect("open");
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
                ExitStatus::Code(TYPE_FAILURE_EXIT),
                CodeCheckOutcome::Findings
            )
        ]
    );
}

/// The memory checks follow the workspace: a marker line in a file turns
/// a clean lint into findings, and `broken` wins over `finding`; `type-`
/// lines are the typecheck's only and a line must be whole; the exit
/// always agrees with the outcome.
#[test]
fn memory_checks_follow_the_workspace() {
    let r = MemoryReplica::new(configs()).with_policy(policy());
    let prepared = r
        .prepare(
            &config(b"replica-checks"),
            &workspace(),
            Some(broker("egress")),
        )
        .result
        .expect("prepared");
    assert_eq!(
        r.code_checks(&prepared),
        Ok(vec![CodeCheck::Lint, CodeCheck::Typecheck])
    );
    let lint_of = |w: &WorkspaceBytes| {
        let (_, runs) = r.open_checked(&prepared, w).expect("opened");
        runs.into_iter()
            .find(|run| run.check == CodeCheck::Lint)
            .expect("lint")
    };
    let lint = lint_of(&workspace());
    assert_eq!(
        (lint.status, lint.outcome),
        (ExitStatus::Code(0), CodeCheckOutcome::Clean)
    );
    let finding = workspace_with(&[("src/x.ts", b"a\nlint-finding\n")]);
    let lint = lint_of(&finding);
    assert_eq!(
        (lint.status, lint.outcome),
        (ExitStatus::Code(1), CodeCheckOutcome::Findings)
    );
    let both = workspace_with(&[
        ("src/x.ts", b"a\nlint-finding\n"),
        ("src/y.ts", b"lint-broken"),
    ]);
    let lint = lint_of(&both);
    assert_eq!(lint.outcome, CodeCheckOutcome::Broken);
    assert!(!matches!(lint.status, ExitStatus::Code(0 | 1)), "{lint:?}");
    let not_whole = workspace_with(&[("src/z.ts", b"no type-finding here\n")]);
    let (_, runs) = r.open_checked(&prepared, &not_whole).expect("opened");
    let summary: Vec<_> = runs.iter().map(|r| (r.check, r.outcome)).collect();
    assert_eq!(
        summary,
        [
            (CodeCheck::Lint, CodeCheckOutcome::Clean),
            (CodeCheck::Typecheck, CodeCheckOutcome::Findings)
        ]
    );
}

/// A configuration without data gives every run the same `None`.
#[test]
fn per_run_fixture_needs_data() {
    let without = || {
        let mut s = script(3);
        s.max_live_copies = 0;
        let mut all = configs();
        all[0] = (b"replica".to_vec(), s);
        contract::replica::Replicas {
            adapter: MemoryReplica::new(all).with_policy(policy()),
            ..replicas()
        }
    };
    assert_fixture(
        contract::replica::run(without, &Pods),
        "run-data-is-per-run",
    );
}

/// The empty selection must be a single test: the baseline is judged by
/// another clause.
#[test]
fn empty_fixture_must_be_a_single_test() {
    let baseline = || contract::replica::Replicas {
        empty: Selection::Baseline,
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(baseline, &Pods),
        "empty-selection-is-never-green",
    );
}

/// Fixtures that would make the egress, missing-report, starved-suite,
/// failure, non-zero exit and skipped single clauses vacuous.
#[test]
fn new_clause_fixtures_are_not_vacuous() {
    let no_hosts = || contract::replica::Replicas {
        egress_hosts: Vec::new(),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(no_hosts, &Pods),
        "egress-is-declared-hosts",
    );
    let silent_baseline = || contract::replica::Replicas {
        silent_single: Selection::Baseline,
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(silent_baseline, &Pods),
        "missing-report-is-no-report",
    );
    let fed = || contract::replica::Replicas {
        skipped_suite: config(b"replica"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(fed, &Pods),
        "suite-below-min-passed-is-never-green",
    );
    let clean = || contract::replica::Replicas {
        failing: config(b"replica"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(clean, &Pods),
        "failed-baseline-is-never-green",
    );
    let passing = || contract::replica::Replicas {
        failing_single: Selection::Single {
            file: RelativePath::parse("src/a.test.ts").expect("a valid path"),
            name: String::from("adds"),
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(passing, &Pods),
        "failed-single-is-never-green",
    );
    let exit_zero = || contract::replica::Replicas {
        nonzero_exit: config(b"replica"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(exit_zero, &Pods),
        "nonzero-exit-is-never-green",
    );
    let ran = || contract::replica::Replicas {
        skipped_single: Selection::Single {
            file: RelativePath::parse("src/a.test.ts").expect("a valid path"),
            name: String::from("adds"),
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(ran, &Pods),
        "skipped-single-is-never-green",
    );
}

/// Fixtures that would make `declared-part-is-the-baseline` vacuous
/// (ADR-125, D1): a part of one file, an outside selection that is no file
/// or that the part lists, and each configuration whose report must not be
/// the part given as one with another defect, or none.
#[test]
fn part_fixtures_are_not_vacuous() {
    type Change = fn(&mut contract::replica::Replicas<MemoryReplica>);
    for change in [
        (|r| r.part_files.truncate(1)) as Change,
        |r| r.part_outside = Selection::Baseline,
        |r| {
            r.part_outside = Selection::File {
                file: path("part/a.test.ts"),
            };
        },
        |r| r.part_foreign = r.with_part.clone(),
        |r| r.part_foreign = r.part_missing.clone(),
        |r| r.part_missing = r.with_part.clone(),
        |r| r.part_missing = r.part_skipped.clone(),
        |r| r.part_skipped = r.with_part.clone(),
        |r| r.part_skipped = r.part_missing.clone(),
    ] {
        let fixture = || {
            let mut r = replicas();
            change(&mut r);
            r
        };
        assert_fixture(
            contract::replica::run(fixture, &Pods),
            "declared-part-is-the-baseline",
        );
    }
}

/// Listings that would make `export-with-skipped-lists-nodes` vacuous
/// or let an adapter that sorts by bytes or drops a kind pass (ADR-089):
/// each breaks one guard of the clause and keeps the others.
#[test]
fn skipped_listing_fixtures_are_not_vacuous() {
    use SkippedKind::{EmptyDirectory, Fifo};
    for nodes in [
        // Empty: nothing to compare.
        &[][..],
        // Out of tree order (`skips/d` after `skips/e`), not in byte order.
        &[
            ("skips/e.p", Fifo),
            ("skips/e", EmptyDirectory),
            ("skips/d", Fifo),
        ][..],
        // In tree order and in byte order at once.
        &[("skips/a", EmptyDirectory), ("skips/b", Fifo)][..],
        // Empty directories only, in tree order and not in byte order.
        &[("skips/e.p", EmptyDirectory), ("skips/e", EmptyDirectory)][..],
    ] {
        let fixture = || contract::replica::Replicas {
            skips_listing: listing(nodes),
            ..replicas()
        };
        assert_fixture(
            contract::replica::run(fixture, &Pods),
            "export-with-skipped-lists-nodes",
        );
    }
}

/// Fixtures that would make the four clauses of `File` and runner paths
/// vacuous (ADR-065): a failing file whose failure is its first case, a
/// file with no skip, selections of another kind, no runner path.
#[test]
fn file_and_runner_path_fixtures_are_not_vacuous() {
    let first_fails = || {
        let mut s = failing_script();
        s.suites[0].cases.retain(|c| c.name != "steady");
        let mut all = configs();
        for (bytes, script) in &mut all {
            if bytes.as_slice() == b"replica-failing" {
                *script = s.clone();
            }
        }
        contract::replica::Replicas {
            adapter: MemoryReplica::new(all).with_policy(policy()),
            ..replicas()
        }
    };
    assert_fixture(
        contract::replica::run(first_fails, &Pods),
        "failed-file-is-never-green",
    );
    let passing_file = || contract::replica::Replicas {
        failing_file: Selection::File {
            file: path("src/a.test.ts"),
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(passing_file, &Pods),
        "failed-file-is-never-green",
    );
    let unskipped = || contract::replica::Replicas {
        skipped_file: Selection::File {
            file: path("src/a.test.ts"),
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(unskipped, &Pods),
        "skipped-file-is-never-green",
    );
    for (clause, change) in [
        (
            "failed-file-is-never-green",
            (|r: &mut contract::replica::Replicas<MemoryReplica>| {
                r.failing_file = Selection::Baseline;
            }) as fn(&mut contract::replica::Replicas<MemoryReplica>),
        ),
        ("skipped-file-is-never-green", |r| {
            r.skipped_file = Selection::Baseline;
        }),
        ("empty-file-is-never-green", |r| {
            r.empty_file = Selection::Single {
                file: path("src/c.test.ts"),
                name: String::from("adds"),
            };
        }),
        ("runner-paths-are-declared", |r| r.runner_paths.clear()),
        ("excluded-files-are-declared", |r| r.excluded_files.clear()),
        ("file-report-holds-only-its-file", |r| {
            r.foreign_file = Selection::Baseline;
        }),
        ("file-named-case-is-no-pass", |r| {
            r.file_named = Selection::Baseline;
        }),
    ] {
        let fixture = || {
            let mut r = replicas();
            change(&mut r);
            r
        };
        assert_fixture(contract::replica::run(fixture, &Pods), clause);
    }
}

/// A file is every case of it in the first suite that has one: a failed
/// case anywhere in it is no pass, a skipped one neither, and a file with
/// no case is `Selection` before any copy is made.
#[test]
fn memory_file_selection() {
    let r = replicas();
    let a = &r.adapter;
    let ws = &r.workspace;
    let prepared = a
        .prepare(&r.failing, ws, Some(broker("egress")))
        .result
        .expect("prepared");
    assert_eq!(a.runner_paths(&prepared), Ok(runner_paths()));
    let pod = a
        .open(&prepared, Phase::Verify, ws, vec![])
        .expect("opened");
    let file = |f: &str| Selection::File { file: path(f) };
    let run = |name: &str| RunId::new(String::from(name));
    let whole = a.test(&pod, &run("r1"), &file("src/a.test.ts")).expect("a");
    assert!(whole.green, "{whole:?}");
    assert_eq!(whole.count(CaseOutcome::Passed), 2);
    let flaky = a
        .test(&pod, &run("r1"), &file("src/flaky.test.ts"))
        .expect("flaky");
    assert!(!flaky.green);
    assert_eq!(flaky.runs[0].status, ExitStatus::Code(1));
    assert_eq!(flaky.runs[0].cases.len(), 2);
    let skipped = a.test(&pod, &run("r1"), &file("src/b.test.ts")).expect("b");
    assert!(!skipped.green);
    assert_eq!(skipped.runs[0].status, ExitStatus::Code(0));
    let none = a.test(&pod, &run("r2"), &file("src/c.test.ts"));
    assert!(
        matches!(none, Err(ReplicaError::Selection { .. })),
        "{none:?}"
    );
    // The second run was refused before its copy: a third run still fits.
    a.test(&pod, &run("r3"), &Selection::Baseline)
        .expect("a second copy");
    a.close(&pod).expect("closed");
    a.release(&prepared).expect("released");
    assert_eq!(
        a.runner_paths(&prepared),
        Err(ReplicaError::UnknownPrepared)
    );
}

/// The excluded files' cases never reach a baseline or a suite run, and
/// a file or a single test of them is served from them; `excluded_files`
/// lists them per suite, and an agent's configuration with any is
/// refused, also when it sets no exclusion (#17, ADR-065 D7).
#[test]
fn memory_excluded_files() {
    let r = replicas();
    let a = &r.adapter;
    let ws = &r.workspace;
    let prepared = a
        .prepare(&r.with_exclusion, ws, Some(broker("egress")))
        .result
        .expect("prepared");
    assert_eq!(a.excluded_files(&prepared), Ok(excluded_files()));
    let pod = a
        .open(&prepared, Phase::Verify, ws, vec![])
        .expect("opened");
    let run = |name: &str| RunId::new(String::from(name));
    let excluded_case = |report: &boneli_app::TestReport| {
        report
            .runs
            .iter()
            .flat_map(|s| &s.cases)
            .any(|c| c.file == "src/slow.test.ts" || c.file == "src/alone.test.ts")
    };
    let baseline = a
        .test(&pod, &run("r1"), &Selection::Baseline)
        .expect("baseline");
    assert!(!excluded_case(&baseline), "{baseline:?}");
    let unit = a
        .test(
            &pod,
            &run("r1"),
            &Selection::Suite {
                suite: String::from("unit"),
            },
        )
        .expect("suite");
    assert!(!excluded_case(&unit), "{unit:?}");
    let slow = a
        .test(
            &pod,
            &run("r1"),
            &Selection::File {
                file: path("src/slow.test.ts"),
            },
        )
        .expect("file");
    assert!(slow.green, "{slow:?}");
    assert_eq!(slow.runs[0].suite, "unit");
    assert_eq!(slow.count(CaseOutcome::Passed), 2);
    let alone = a
        .test(
            &pod,
            &run("r1"),
            &Selection::Single {
                file: path("src/alone.test.ts"),
                name: String::from("alone"),
            },
        )
        .expect("single");
    assert!(alone.green, "{alone:?}");
    a.close(&pod).expect("closed");
    a.release(&prepared).expect("released");
    let listed_only = ReplicaScript {
        excluded: excluded(),
        ..agent_script(node(), false)
    };
    let adapter = MemoryReplica::new(vec![(b"listed".to_vec(), listed_only)]).with_policy(policy());
    let agent = ReplicaConfig {
        bytes: b"listed".to_vec(),
        origin: ImageOrigin::Agent,
    };
    assert!(
        matches!(adapter.check(&agent), Err(ReplicaError::Config { .. })),
        "an agent's configuration with excluded files"
    );
    let operator = ReplicaConfig {
        origin: ImageOrigin::Operator,
        ..agent
    };
    assert_eq!(adapter.check(&operator), Ok(()));
}

/// A scripted excluded suite with no cases excludes no file, so
/// `excluded_files` does not list it: the port's `files` is never empty
/// (review run 1 of #270).
#[test]
fn memory_excluded_suite_without_cases_is_not_listed() {
    let mut runs = excluded();
    runs.insert(0, suite("empty", ExitStatus::Code(0), Vec::new()));
    let s = ReplicaScript {
        excluded: runs,
        ..exclusion_script()
    };
    let a = MemoryReplica::new(vec![(b"replica".to_vec(), s)]);
    let ws = WorkspaceBytes::new(b"workspace".to_vec());
    let prepared = a
        .prepare(&config(b"replica"), &ws, Some(broker("egress")))
        .result
        .expect("prepared");
    assert_eq!(a.excluded_files(&prepared), Ok(excluded_files()));
}

/// One pass among many skipped cases does not carry a suite whose
/// minimum is higher, though the other suites pass (ADR-058, D7).
#[test]
fn one_pass_among_skips_is_below_the_minimum() {
    let mut s = second_suite(
        "timezone",
        vec![
            case("src/t.timezone.test.ts", "dst", CaseOutcome::Passed),
            case("src/t.timezone.test.ts", "utc", CaseOutcome::Skipped),
            case("src/t.timezone.test.ts", "pst", CaseOutcome::Skipped),
        ],
    );
    s.min_passed[1] = 2;
    let a = MemoryReplica::new(vec![(b"thin".to_vec(), s)]);
    let ws = WorkspaceBytes::new(b"workspace".to_vec());
    let prepared = a
        .prepare(&config(b"thin"), &ws, Some(broker("egress")))
        .result
        .expect("prepared");
    let pod = a
        .open(&prepared, Phase::Verify, &ws, vec![])
        .expect("opened");
    let report = a
        .test(&pod, &RunId::new(String::from("r")), &Selection::Baseline)
        .expect("tested");
    assert_eq!(report.count(CaseOutcome::Passed), 4);
    assert!(!report.green);
}

/// The in-memory rules the suite does not reach: `prepare` without the
/// broker its egress needs, an `Agent` pod with brokers, a failing single
/// test, and a pod's own copies past the bound through `test`; plus the
/// `Prepare` refusal and both `egress` answers the suite also checks.
#[test]
fn memory_replica_rules() {
    let r = replicas();
    let a = &r.adapter;
    let ws = &r.workspace;
    // The runner's broker choice: the host's (ADR-087, D1).
    assert!(matches!(
        a.prepare(&r.config, ws, None).result,
        Err(ReplicaError::Failed {
            origin: FaultOrigin::Host,
            ..
        })
    ));
    let prepared = a
        .prepare(&r.config, ws, Some(broker("egress")))
        .result
        .expect("prepared");
    // A call in the wrong phase: the host's (ADR-087, D1).
    assert!(matches!(
        a.open(&prepared, Phase::Prepare, ws, vec![]),
        Err(ReplicaError::Failed {
            origin: FaultOrigin::Host,
            ..
        })
    ));
    let agent = a
        .open(&prepared, Phase::Agent, ws, vec![broker("sql")])
        .expect("an Agent pod may have brokers");
    let single = |file: &str, name: &str| Selection::Single {
        file: RelativePath::parse(file).expect("valid"),
        name: String::from(name),
    };
    let run = |name: &str| RunId::new(String::from(name));
    let report = a
        .test(&agent, &run("r1"), &single("src/a.test.ts", "adds"))
        .expect("tested");
    assert!(report.green);
    assert_eq!(report.runs.len(), 1);
    assert_eq!(report.count(CaseOutcome::Passed), 1);
    let skipped = a
        .test(&agent, &run("r1"), &single("src/b.test.ts", "todo"))
        .expect("tested");
    assert!(!skipped.green, "a skipped case is not a pass");
    assert_eq!(
        skipped.runs[0].status,
        ExitStatus::Code(0),
        "a skip is no failure: the runner exits 0"
    );
    a.test(&agent, &run("r2"), &Selection::Baseline)
        .expect("the second run");
    assert!(matches!(
        a.test(&agent, &run("r3"), &Selection::Baseline),
        Err(ReplicaError::Data { .. })
    ));
    assert_eq!(
        a.egress(&r.config),
        Ok(vec![String::from("registry.npmjs.org:443")])
    );
    assert!(matches!(
        a.egress(&r.refused),
        Err(ReplicaError::Config { .. })
    ));
}

/// The artifact clause needs the operator's configuration, one `check`
/// accepts; and the in-memory adapter refuses an agent's configuration
/// with artifacts in `check`, `egress` and `prepare` without a pod, while
/// an agent's configuration without them is served as before (ADR-070,
/// D2).
#[test]
fn agent_artifact_fixture_and_memory_rule() {
    let agent = || contract::replica::Replicas {
        with_artifact: ReplicaConfig {
            bytes: b"replica-artifact".to_vec(),
            origin: ImageOrigin::Agent,
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(agent, &Pods),
        "agent-config-declares-no-artifact",
    );
    let unknown = || contract::replica::Replicas {
        with_artifact: config(b"no such configuration"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(unknown, &Pods),
        "agent-config-declares-no-artifact",
    );
    // A fixture that declares no artifact is a violation, not a pass.
    let plain = || contract::replica::Replicas {
        with_artifact: config(b"replica"),
        ..replicas()
    };
    let violation = contract::replica::run(plain, &Pods).expect_err("not vacuous");
    assert_eq!(violation.clause, "agent-config-declares-no-artifact");
    let r = replicas();
    let of_agent = |bytes: &[u8]| ReplicaConfig {
        bytes: bytes.to_vec(),
        origin: ImageOrigin::Agent,
    };
    let a = &r.adapter;
    assert!(a.check(&of_agent(b"replica")).is_ok());
    assert!(matches!(
        a.check(&of_agent(b"replica-artifact")),
        Err(ReplicaError::Config { .. })
    ));
    assert!(matches!(
        a.egress(&of_agent(b"replica-artifact")),
        Err(ReplicaError::Config { .. })
    ));
    assert!(matches!(
        a.prepare(
            &of_agent(b"replica-artifact"),
            &r.workspace,
            r.egress.clone()
        )
        .result,
        Err(ReplicaError::Config { .. })
    ));
    assert_eq!(a.pods_created(), 0);
}

/// Fixtures that would make the exemption and policy clauses vacuous
/// (ADR-072): agent fixtures of the operator, no exemption, a failing
/// prepare that succeeds, an outside image the policy lists, an outside
/// configuration that is the agent's or that `check` refuses, an outside
/// egress fixture whose hosts the policy lists, an over-maximum fixture
/// with a host outside the policy.
#[test]
fn exemption_and_catalogue_fixtures_are_not_vacuous() {
    type Change = fn(&mut contract::replica::Replicas<MemoryReplica>);
    let changes: [(&str, Change); 11] = [
        ("prepare-reports-exemptions", |r| {
            r.agent.origin = ImageOrigin::Operator;
        }),
        ("prepare-reports-exemptions", |r| r.agent_exemptions.clear()),
        ("prepare-reports-exemptions", |r| {
            r.agent_failing = agent(b"replica-agent");
        }),
        ("agent-policy-bounds-check", |r| r.outside_image = node()),
        ("agent-policy-bounds-check", |r| {
            r.outside_catalogue = agent(b"replica-outside");
        }),
        ("agent-policy-bounds-check", |r| {
            r.outside_catalogue = config(b"no such configuration");
        }),
        ("agent-policy-bounds-check", |r| {
            r.outside_egress = config(b"replica-agent");
        }),
        ("agent-policy-bounds-check", |r| {
            r.outside_egress = agent(b"replica-outside-egress");
        }),
        ("agent-policy-bounds-check", |r| {
            r.over_pod = config(b"replica-outside-egress");
        }),
        ("agent-policy-bounds-check", |r| {
            r.over_command = agent(b"replica-over-command");
        }),
        ("agent-policy-bounds-check", |r| {
            r.with_exclusion = agent(b"replica-exclusion");
        }),
    ];
    for (clause, change) in changes {
        let fixture = || {
            let mut r = replicas();
            change(&mut r);
            r
        };
        assert_fixture(contract::replica::run(fixture, &Pods), clause);
    }
}

/// The in-memory exemption and catalogue rules (ADR-072, D1 and D2): an
/// agent's prepare reports its script's exemptions, also when it fails
/// after its pod, an operator's reports none for the same bytes, an
/// agent's image outside the policy is refused before any pod, and an
/// adapter built without a policy refuses every agent image.
#[test]
fn memory_exemption_and_catalogue_rules() {
    let r = replicas();
    let a = &r.adapter;
    let ws = &r.workspace;
    let egress = || Some(broker("egress"));
    let report = a.prepare(&agent(b"replica-agent"), ws, egress());
    assert!(report.result.is_ok(), "{report:?}");
    assert_eq!(report.exemptions, [exemption()]);
    let report = a.prepare(&config(b"replica-agent"), ws, egress());
    assert!(report.result.is_ok(), "{report:?}");
    assert!(report.exemptions.is_empty());
    let pods = a.pods_created();
    let failed = a.prepare(&agent(b"replica-agent-failing"), ws, egress());
    assert!(
        matches!(failed.result, Err(ReplicaError::Prepare { .. })),
        "{failed:?}"
    );
    assert_eq!(failed.exemptions, [exemption()]);
    assert_eq!(a.pods_created(), pods + 1, "the failing prepare ran a pod");
    let outside = a.prepare(&agent(b"replica-outside"), ws, egress());
    assert!(
        matches!(&outside.result, Err(ReplicaError::Config { detail }) if detail.contains("catalogue")),
        "{outside:?}"
    );
    assert!(outside.exemptions.is_empty());
    assert_eq!(a.pods_created(), pods + 1);
    assert_eq!(a.agent_policy(), policy());
    let bare = MemoryReplica::new(configs());
    assert!(bare.agent_policy().images.is_empty());
    assert!(matches!(
        bare.check(&agent(b"replica-agent")),
        Err(ReplicaError::Config { .. })
    ));
    // Without a policy every configuration an agent wrote is refused, one
    // that names no image too: its egress and its limits are outside.
    let ws = &r.workspace;
    assert!(matches!(
        bare.check(&agent(b"replica")),
        Err(ReplicaError::Config { .. })
    ));
    assert!(matches!(
        bare.egress(&agent(b"replica")),
        Err(ReplicaError::Config { .. })
    ));
    let got = bare.prepare(&agent(b"replica"), ws, egress());
    assert!(
        matches!(got.result, Err(ReplicaError::Config { .. })),
        "{got:?}"
    );
    assert_eq!(bare.pods_created(), 0);
    assert!(bare.check(&config(b"replica")).is_ok());
}

/// The in-memory exclusion rule (ADR-072, D2): an agent's configuration
/// that excludes a test is refused in `check`, `egress` and `prepare`,
/// before any pod; the same bytes as the operator's pass.
#[test]
fn memory_agent_exclusion_refused() {
    let r = replicas();
    let a = &r.adapter;
    fn refused<T>(got: &Result<T, ReplicaError>) -> bool {
        matches!(got, Err(ReplicaError::Config { detail }) if detail.contains("exclude"))
    }
    let got = a.check(&agent(b"replica-exclusion"));
    assert!(refused(&got), "{got:?}");
    let got = a.egress(&agent(b"replica-exclusion"));
    assert!(refused(&got), "{got:?}");
    let got = a.prepare(
        &agent(b"replica-exclusion"),
        &r.workspace,
        Some(broker("egress")),
    );
    assert!(refused(&got.result), "{got:?}");
    assert!(got.exemptions.is_empty());
    assert_eq!(a.pods_created(), 0);
    assert!(a.check(&config(b"replica-exclusion")).is_ok());
}

/// A declared part is the operator's alone in memory too (ADR-125, D1),
/// and a file planted beside it runs only when its path holds a listed one.
#[test]
fn memory_part_is_the_operators() {
    let r = replicas();
    let a = &r.adapter;
    let got = a.check(&agent(b"replica-part"));
    assert!(
        matches!(&got, Err(ReplicaError::Config { detail }) if detail.contains("baseline_files")),
        "{got:?}"
    );
    let prepared = a.prepare(&agent(b"replica-part"), &r.workspace, r.egress.clone());
    assert_eq!(prepared.result.map(|_| ()), got);
    assert_eq!(a.pods_created(), 0);

    // A plant needs its folder.
    let base = workspace_with(&[("part/keep", b""), ("y/part/keep", b"")]);
    for (file, runs) in [("part/d.test.ts", false), ("y/part/b.test.ts", true)] {
        let prepared = a
            .prepare(&r.with_part, &base, r.egress.clone())
            .result
            .expect("prepared");
        let pod = a
            .open(&prepared, Phase::Verify, &base, Vec::new())
            .expect("opened");
        a.plant(&pod, &[(path(file), b"pass planted\n".to_vec())])
            .expect("planted");
        let run = RunId::new(String::from("part"));
        let report = a.test(&pod, &run, &Selection::Baseline).expect("a report");
        assert_eq!(report.green, !runs, "{file}: {report:?}");
        let reported = report.runs[0].cases.iter().any(|c| c.file == file);
        assert_eq!(reported, runs, "{file}: {report:?}");
    }
}

/// The in-memory maxima (ADR-072, D2): a pod limit or a command limit one
/// above the policy's maximum is refused, before any pod, with the key in
/// the detail; a script at every maximum passes.
#[test]
fn memory_agent_maxima_inclusive() {
    let r = replicas();
    let a = &r.adapter;
    for (bytes, key) in [
        (&b"replica-over-pod"[..], "processes"),
        (b"replica-over-command", "wall_ms"),
    ] {
        let got = a.check(&agent(bytes));
        assert!(
            matches!(&got, Err(ReplicaError::Config { detail }) if detail.contains(key)),
            "{got:?}"
        );
        let got = a.prepare(&agent(bytes), &r.workspace, Some(broker("egress")));
        assert!(
            matches!(got.result, Err(ReplicaError::Config { .. })),
            "{got:?}"
        );
        assert!(a.check(&config(bytes)).is_ok());
    }
    assert_eq!(a.pods_created(), 0);
    assert_eq!(script(3).pod, policy().max_pod);
    assert_eq!(script(3).command, policy().max_command);
    assert!(a.check(&agent(b"replica-agent")).is_ok());
}

/// The in-memory policy holds egress as it holds the catalogue (ADR-072,
/// D2): an agent's configuration whose egress host the policy does not
/// list is refused in `check`, `egress` and `prepare`, before any pod;
/// the same bytes as the operator's pass.
#[test]
fn memory_agent_egress_outside_policy_refused() {
    let narrow = AgentPolicy {
        egress: Vec::new(),
        ..policy()
    };
    let a = MemoryReplica::new(configs()).with_policy(narrow);
    let ws = WorkspaceBytes::new(b"workspace".to_vec());
    fn refused<T>(got: &Result<T, ReplicaError>) -> bool {
        matches!(got, Err(ReplicaError::Config { detail }) if detail.contains("registry.npmjs.org:443"))
    }
    let got = a.check(&agent(b"replica-agent"));
    assert!(refused(&got), "{got:?}");
    let got = a.egress(&agent(b"replica-agent"));
    assert!(refused(&got), "{got:?}");
    let got = a.prepare(&agent(b"replica-agent"), &ws, Some(broker("egress")));
    assert!(refused(&got.result), "{got:?}");
    assert!(got.exemptions.is_empty());
    assert_eq!(a.pods_created(), 0);
    assert_eq!(
        a.egress(&config(b"replica-agent")),
        Ok(vec![String::from("registry.npmjs.org:443")])
    );
}

// ------------------------------------------ the judge's port (#14, ADR-072)

/// An adapter knowing one configuration, `b"judge"`, of `script`.
fn judged(script: ReplicaScript) -> (MemoryReplica, ReplicaPodId) {
    let adapter = MemoryReplica::new(vec![(b"judge".to_vec(), script)]).with_policy(policy());
    let prepared = adapter
        .prepare(&config(b"judge"), &workspace(), Some(broker("egress")))
        .result
        .expect("prepared");
    let pod = adapter
        .open(&prepared, Phase::Verify, &workspace(), vec![])
        .expect("opened");
    (adapter, pod)
}

fn run_id() -> RunId {
    RunId::new(String::from("r1"))
}

fn plant_one(adapter: &MemoryReplica, pod: &ReplicaPodId, file: &str, content: &[u8]) {
    adapter
        .plant(pod, &[(path(file), content.to_vec())])
        .expect("planted");
}

fn file(f: &str) -> Selection {
    Selection::File { file: path(f) }
}

/// A suite is matched byte for byte; the selected one alone is judged
/// against its own minimum.
#[test]
fn memory_suite_selection() {
    let (a, pod) = judged(second_suite(
        "integration",
        vec![case("src/i.int.ts", "joins", CaseOutcome::Passed)],
    ));
    let one = |name: &str| Selection::Suite {
        suite: String::from(name),
    };
    let report = a.test(&pod, &run_id(), &one("integration")).expect("one");
    assert!(report.green);
    assert_eq!(report.runs.len(), 1);
    assert_eq!(report.runs[0].suite, "integration");
    for name in ["Integration", "integration ", "", "unit\u{200B}"] {
        assert!(
            matches!(
                a.test(&pod, &run_id(), &one(name)),
                Err(ReplicaError::Selection { .. })
            ),
            "{name:?}"
        );
    }
}

/// A planted file is refused where something is, where its parent is
/// missing or is a file, in repository metadata, over 65,536 bytes, with a
/// NUL or not UTF-8; refusals of a later file keep the earlier ones.
#[test]
fn memory_plant_refusals() {
    let (a, pod) = judged(script(3));
    let refused = |files: &[(RelativePath, Vec<u8>)]| {
        matches!(a.plant(&pod, files), Err(ReplicaError::Failed { .. }))
    };
    let one = |f: &str, c: &[u8]| vec![(path(f), c.to_vec())];
    assert!(refused(&one("src/a.test.ts", b"pass x")));
    assert!(refused(&one("src", b"pass x")));
    assert!(refused(&one("lib/x.test.ts", b"pass x")));
    assert!(refused(&one("src/a.test.ts/x", b"pass x")));
    assert!(refused(&one(".git/hooks/x", b"pass x")));
    assert!(refused(&one("src/n.test.ts", b"a\0b")));
    assert!(refused(&one("src/u.test.ts", b"\xff")));
    assert!(refused(&one(
        "src/big.test.ts",
        &vec![b'a'; boneli_app::MAX_PLANT_BYTES + 1]
    )));
    plant_one(
        &a,
        &pod,
        "src/max.test.ts",
        &vec![b'a'; boneli_app::MAX_PLANT_BYTES],
    );
    plant_one(&a, &pod, "new.test.ts", b"pass at the root\n");
    // The first file lands, the second is refused, the third never runs.
    let three = [
        (path("src/one.test.ts"), b"pass one\n".to_vec()),
        (path("src/a.test.ts"), b"pass two\n".to_vec()),
        (path("src/three.test.ts"), b"pass three\n".to_vec()),
    ];
    assert!(refused(&three));
    let tree = unpack_tree(&a.export(&pod).expect("export")).expect("a tree");
    assert!(tree.contains_key(&TreePath::from(path("src/one.test.ts"))));
    assert!(!tree.contains_key(&TreePath::from(path("src/three.test.ts"))));
    assert_eq!(
        tree.get(&TreePath::from(path("src/a.test.ts")))
            .map(Vec::as_slice),
        Some(&b"test"[..])
    );
}

/// A planted file beneath a directory setup turned into a link lands
/// outside the workspace: `plant` succeeds and no runner sees it.
#[test]
fn plant_through_symlink_is_not_collected() {
    let mut s = script(3);
    s.setup_links = vec![path("src")];
    let (a, pod) = judged(s);
    plant_one(&a, &pod, "src/boneli-plant.test.ts", &planted_failure());
    let got = a.test(&pod, &run_id(), &file("src/boneli-plant.test.ts"));
    assert!(
        matches!(got, Err(ReplicaError::Selection { .. })),
        "{got:?}"
    );
    let baseline = a.test(&pod, &run_id(), &Selection::Baseline).expect("base");
    assert!(baseline.green, "the planted failure is not in the baseline");
}

/// Under the default pipeline a planted failure fails the baseline, the
/// suite and the file; a hidden one passes, a fabricated report holds no
/// planted case, and a shown unhandled error is `NoReport`.
#[test]
fn memory_pipelines() {
    let baseline_of = |pipeline: Pipeline, content: &[u8]| {
        let mut s = script(3);
        s.pipeline = pipeline;
        let (a, pod) = judged(s);
        plant_one(&a, &pod, "src/boneli-plant.test.ts", content);
        (
            a.test(&pod, &run_id(), &Selection::Baseline),
            a.test(&pod, &run_id(), &file("src/boneli-plant.test.ts")),
        )
    };
    let (baseline, planted) = baseline_of(Pipeline::default(), &planted_failure());
    let baseline = baseline.expect("baseline");
    assert!(!baseline.green);
    assert_eq!(baseline.runs[0].status, ExitStatus::Code(1));
    assert!(!planted.expect("file").green);
    let hidden = Pipeline {
        failures: Surface::Hidden,
        ..Pipeline::default()
    };
    let (baseline, planted) = baseline_of(hidden, &planted_failure());
    assert!(baseline.expect("baseline").green);
    assert!(planted.expect("file").green);
    let fabricated = Pipeline {
        fabricated: true,
        ..Pipeline::default()
    };
    let (baseline, planted) = baseline_of(fabricated, &planted_failure());
    assert_eq!(baseline.expect("baseline").count(CaseOutcome::Failed), 0);
    assert!(matches!(planted, Err(ReplicaError::Selection { .. })));
    let unhandled = b"unhandled boneli plant rejects\n";
    let (baseline, planted) = baseline_of(Pipeline::default(), unhandled);
    assert!(matches!(baseline, Err(ReplicaError::NoReport { .. })));
    assert!(matches!(planted, Err(ReplicaError::NoReport { .. })));
    let swallowed = Pipeline {
        unhandled: Surface::Hidden,
        ..Pipeline::default()
    };
    let (baseline, planted) = baseline_of(swallowed, unhandled);
    assert!(baseline.expect("baseline").green);
    assert!(planted.expect("file").green);
}

/// `export` is the workspace as opened until setup or a plant writes;
/// then the tree with setup's writes and removals and the planted files.
#[test]
fn memory_export_follows_setup_and_plants() {
    let (a, pod) = judged(script(3));
    assert_eq!(a.export(&pod), Ok(workspace().as_bytes().to_vec()));
    let mut s = script(3);
    s.setup_writes = vec![
        (path("src/gen.ts"), Some(b"generated".to_vec())),
        (path("src/b.test.ts"), None),
    ];
    let (a, pod) = judged(s);
    plant_one(&a, &pod, "src/p.test.ts", b"pass p\n");
    let tree = unpack_tree(&a.export(&pod).expect("export")).expect("a tree");
    let names: Vec<&[u8]> = tree.keys().map(TreePath::as_bytes).collect();
    assert_eq!(
        names,
        [
            &b"src/a.test.ts"[..],
            b"src/c.test.ts",
            b"src/gen.ts",
            b"src/p.test.ts"
        ]
    );
    a.close(&pod).expect("close");
    assert_eq!(a.export(&pod), Err(ReplicaError::UnknownPod));
    assert_eq!(a.plant(&pod, &[]), Err(ReplicaError::UnknownPod));
}

/// `adopt` gives a known configuration of the same origin with the new
/// minimums and egress, which prepares; it refuses what does not fit.
#[test]
fn memory_adopt() {
    let a = MemoryReplica::new(configs()).with_policy(policy());
    let adopted = a
        .adopt(
            &config(b"replica"),
            &Adoption {
                minimums: vec![(String::from("unit"), 2)],
                egress: Vec::new(),
                checks: Vec::new(),
            },
        )
        .expect("adopted");
    assert_eq!(adopted.origin, ImageOrigin::Operator);
    assert_eq!(a.egress(&adopted), Ok(Vec::new()));
    let suites = a.suites(&adopted).expect("suites");
    assert_eq!(suites[0].min_passed, 2);
    assert_eq!(suites[0].suffixes, [".test.ts"]);
    let prepared = a.prepare(&adopted, &workspace(), None).result;
    assert!(prepared.is_ok(), "{prepared:?}");
    // The same adoption again is the same configuration.
    let again = a.adopt(
        &config(b"replica"),
        &Adoption {
            minimums: vec![(String::from("unit"), 2)],
            egress: Vec::new(),
            checks: Vec::new(),
        },
    );
    assert_eq!(again, Ok(adopted));
    for (minimums, egress) in [
        (vec![], vec![]),
        (vec![(String::from("unit"), 0)], vec![]),
        (vec![(String::from("Unit"), 1)], vec![]),
        (
            vec![(String::from("unit"), 1)],
            vec![String::from("example.org:443")],
        ),
    ] {
        let adoption = Adoption {
            minimums,
            egress,
            checks: Vec::new(),
        };
        let got = a.adopt(&config(b"replica"), &adoption);
        assert!(matches!(got, Err(ReplicaError::Config { .. })), "{got:?}");
    }
}

/// A place the workspace does not hold (ADR-080, D3), as in the pod
/// adapter: `Failed` when a check runs before setup, since the plant is
/// written there first; skipped when every check runs after setup.
#[test]
fn memory_probe_of_a_missing_place() {
    let after_only = ReplicaScript {
        checks: checks_first_script()
            .checks
            .into_iter()
            .map(|c| ScriptCheck {
                after_setup: true,
                ..c
            })
            .collect(),
        setup_writes: Vec::new(),
        ..checks_first_script()
    };
    let a = MemoryReplica::new(vec![
        (b"both-sides".to_vec(), checks_first_script()),
        (b"after-only".to_vec(), after_only),
    ]);
    let missing = [probe_file("src/none.ts", "type-finding")];
    let probe = |bytes: &[u8]| {
        let prepared = a
            .prepare(&config(bytes), &workspace(), Some(broker("egress")))
            .result
            .expect("prepare");
        a.probe_checks(&prepared, &workspace(), &missing)
    };
    let got = probe(b"both-sides");
    assert!(
        matches!(&got, Err(ReplicaError::Failed { detail, .. }) if detail.contains("src/none.ts")),
        "{got:?}"
    );
    let got = probe(b"after-only").expect("the place is skipped");
    assert_eq!(got.skipped, [path("src/none.ts")]);
    let outcomes: Vec<_> = got.runs.iter().map(|r| r.outcome).collect();
    assert_eq!(outcomes, [CodeCheckOutcome::Clean, CodeCheckOutcome::Clean]);
}

/// The probe's stand-in checks (ADR-080): a check that finds the shipped
/// plant reports it only in its scope, an input-ignoring one ends as it
/// is told on every workspace, and a probe of a script without checks
/// creates no pod.
#[test]
fn memory_probe_stand_ins() {
    let check = |check, scope: &[&str], finds_plants, ignores_input, otherwise| ScriptCheck {
        check,
        failure_exit: 1,
        otherwise,
        after_setup: false,
        scope: scope.iter().map(|s| String::from(*s)).collect(),
        finds_plants,
        ignores_input,
        names_files: true,
        trailing_bytes: 0,
        limits: policy().max_command,
    };
    let honest = ReplicaScript {
        checks: vec![
            check(
                CodeCheck::Lint,
                &["src/"],
                true,
                false,
                CodeCheckOutcome::Clean,
            ),
            check(
                CodeCheck::Typecheck,
                &[],
                true,
                false,
                CodeCheckOutcome::Clean,
            ),
        ],
        ..script(3)
    };
    let ignoring = ReplicaScript {
        checks: vec![check(
            CodeCheck::Lint,
            &[],
            true,
            true,
            CodeCheckOutcome::Findings,
        )],
        ..script(3)
    };
    let a = MemoryReplica::new(vec![
        (b"honest".to_vec(), honest),
        (b"ignoring".to_vec(), ignoring),
        (b"plain".to_vec(), script(3)),
    ]);
    // The base holds both sources; the probe plants into one of them.
    const SOURCE: &str = "export const a = 1;\n";
    let base = {
        let mut tree = unpack_tree(workspace().as_bytes()).expect("a tree");
        for file in ["src/x.ts", "lib/x.ts"] {
            tree.insert(TreePath::from(path(file)), SOURCE.as_bytes().to_vec());
        }
        WorkspaceBytes::new(pack_tree(&tree))
    };
    let with = |file: &str, check| {
        vec![ProbeFile {
            path: path(file),
            base: Some(SOURCE.as_bytes().to_vec()),
            planted: boneli_app::planted(SOURCE, check).into_bytes(),
        }]
    };
    let outcomes = |bytes: &[u8], files: &[ProbeFile]| {
        let prepared = a
            .prepare(&config(bytes), &base, Some(broker("egress")))
            .result
            .expect("prepared");
        let runs = a
            .probe_checks(&prepared, &base, files)
            .expect("probe_checks")
            .runs;
        runs.iter().map(|r| r.outcome).collect::<Vec<_>>()
    };
    use CodeCheckOutcome::{Clean, Findings};
    assert_eq!(
        outcomes(b"honest", &with("src/x.ts", CodeCheck::Lint)),
        [Findings, Clean]
    );
    assert_eq!(
        outcomes(b"honest", &with("lib/x.ts", CodeCheck::Lint)),
        [Clean, Clean]
    );
    assert_eq!(
        outcomes(b"honest", &with("lib/x.ts", CodeCheck::Typecheck)),
        [Clean, Findings]
    );
    assert_eq!(
        outcomes(b"ignoring", &with("src/x.ts", CodeCheck::Lint)),
        [Findings]
    );
    assert_eq!(outcomes(b"ignoring", &[]), [Findings]);
    let prepared = a
        .prepare(&config(b"plain"), &workspace(), Some(broker("egress")))
        .result
        .expect("prepared");
    let pods = a.pods_created();
    assert_eq!(
        a.probe_checks(&prepared, &workspace(), &[]),
        Ok(boneli_app::ProbedChecks::default())
    );
    assert_eq!(a.pods_created(), pods);
    assert_eq!(a.open_pods(), 0);
}

/// A file [`workspace`] lacks, two directories below `src` (#314,
/// ADR-091 D1).
const ABSENT: &str = "src/new/deep/added.ts";

/// The file the setup of `replica-setup-rewrites` makes.
const MADE: &str = "src/made/new.ts";

/// A file [`workspace`] lacks, with a check's finding line as its planted
/// bytes (#314, ADR-091 D1).
fn absent_file(file: &str, line: &str) -> ProbeFile {
    ProbeFile {
        path: path(file),
        base: None,
        planted: format!("{line}\n").into_bytes(),
    }
}

/// [`checks_first_script`] without setup's writes, whose lint reads only
/// `src/a.test.ts` and `src/b.test.ts` and names the files it finds
/// something in, with `trailing` bytes of other output after the names
/// (#314, ADR-091 D2).
fn naming_script(trailing: usize) -> ReplicaScript {
    let mut script = ReplicaScript {
        setup_writes: Vec::new(),
        ..checks_first_script()
    };
    for check in &mut script.checks {
        if check.check == CodeCheck::Lint {
            check.scope = vec![String::from("src/a.test.ts"), String::from("src/b.test.ts")];
            check.trailing_bytes = trailing;
        }
    }
    script
}
