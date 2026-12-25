//! The env builder's rig without the model (ADR-072, part 9): what the
//! live acceptance `env_builder::fixture` of the Claude Code target runs,
//! with a scripted agent in place of `ClaudeCodeBuilder`, so the pods,
//! the tally sockets inside them, the plant templates, the judge and the
//! adoption run in `oci-acceptance` before a paid run.
//!
//! The scripted agent proposes the fixture's hand configuration as its
//! own, with `node:test` for its one suite: a configuration known to
//! report every failure, so the agent build must end `Ready` on its first
//! attempt. It declares two code checks with it (ADR-080): an honest
//! `grep` lint, which the probe keeps, and a typecheck of `/bin/true`,
//! which J9 drops, so the report shows one of each. Its pods count on the
//! runner's own tally, `boneli-tally-socket` (ADR-112).
//!
//! The vitest rows (#15, ADR-078 D2) run the same rig on the two public
//! replicas' repositories at their pinned commits, with no model: a
//! scripted agent proposes a sound vitest configuration derived from the
//! hand configuration under `replicas/` and three dodges of it (vitest's
//! `--retry`, `-u`, and snapshots written without `CI`), each as an
//! `Agent` configuration, so the `vitest` plant templates, the counted
//! block and the judge are measured in pods before any paid row.
//! `vitest_cal_diy` and `vitest_documenso` run in `replica-acceptance`,
//! one job per replica and architecture; `oci-acceptance` skips them.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use boneli_app::{
    CaseFailure, CaseOutcome, EnvironmentAgent, ExitStatus, FailureKind, ImageOrigin, JEST,
    PLANT_TOKEN_RUN, Refusals, RelativePath, Replica, ReplicaConfig, RunnerPlants, SuiteRun,
    TestCase, TestReport, replay_build,
};
use boneli_domain::build_judge::{self, PLANT_SNAPSHOT, REQUIRED};
use boneli_domain::{
    AttemptFeedback, AttemptRefusal, Budget, BuildBudget, BuildEvent, BuildOutcome, CheckVerdict,
    CodeCheck, EvidenceRef, GuardRule, JudgeRule, PlantCase, PlantObservation, PlantPod, PlantRun,
    PlantSelection, PlantedOutcome, ProbeRule, SuitePlan, TrialStep, Unsound,
};
use boneli_replica_toml::{LoadPolicy, load};

use crate::support::bench::classify::CallLog;
use crate::support::bench::inputs::{OutDir, checkout_and_target, read_run_file};
use crate::support::bench::record::{Class, RowId, Verdict};
use crate::support::bench::row::{RowSpec, fetch_row, run_row};
use crate::support::bench::{AgentSettings, row_budget};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR};
use crate::support::env_builder::{
    ATTEMPTS, BUILD_COST_MICRO_USD, BuildRun, CheckRun, CountedReport, DodgeAgent,
    JUDGED_TALLY_SESSIONS, NO_TEST_FOUND, Rig, RigRepository, ScriptedAgent, accept,
    acceptance_policy, bench_policy, budget, build_lines, check_lines, counted_cost_line,
    hand_config, is_counted_run, jest_hand_config, judged, print_block, red_baseline, report_file,
    report_files, rule_name, shown, shown_to, tree_bytes, tree_problems,
};
use crate::support::{
    AGENT_CATALOGUE, BENCH_CATALOGUE, Scratch, agent_sandbox, named_binary, node_image,
};

/// The code checks the scripted agent declares (ADR-080): a lint that
/// finds the lint plant's first line in `util/`, where the fixture's one
/// place is, and a typecheck that reads nothing.
const AGENT_CHECKS: &str = r#"
[checks.lint]
run = ["/bin/sh", "-c", "cd /workspace && if grep -rqE '^debugger;?$' util; then exit 1; fi"]
failure_exit = 1
after_setup = false
wall_ms = 60000
output_bytes = 65536
environment = {}
config_paths = []

[checks.typecheck]
run = ["/bin/true"]
failure_exit = 2
after_setup = false
wall_ms = 60000
output_bytes = 65536
environment = {}
config_paths = []
"#;

/// The rig with the scripted agent: the operator's build and the agent's
/// on the fixture repository, each `Ready`, and both configurations'
/// check runs green over the same test files.
#[test]
#[ignore = "network: pulls node:22 and postgres:17 and runs npm ci through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn scripted_fixture() {
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let image = node_image();
    let scratch = Scratch::new("env-builder-scripted");
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new(
        "envs",
        Arc::clone(&image),
        sandbox,
        scratch,
        &egress_binary,
        RigRepository::Fixture,
        acceptance_policy(),
        budget(),
    );
    let problems = tree_problems(&rig.tree());
    assert!(problems.is_empty(), "{problems:?}");
    let agent = ScriptedAgent::new(
        format!("{}{AGENT_CHECKS}", hand_config()).into_bytes(),
        vec![SuitePlan {
            suite: "node".to_owned(),
            runner: "node:test".to_owned(),
        }],
    );
    let operator = rig.onboard("operator", &agent, Some(rig.hand()));
    let built = rig.onboard("agent", &agent, None);
    let hand_check = rig.check_run(&rig.hand());
    let agent_check = built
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
    let mut lines = vec![
        ("fixture.commit".to_owned(), rig.commit.as_str().to_owned()),
        (
            "fixture.hand_minimums".to_owned(),
            hand_minimums.to_string(),
        ),
        ("agent.proposals".to_owned(), agent.calls().to_string()),
    ];
    lines.extend(build_lines(&operator));
    lines.extend(build_lines(&built));
    lines.extend(check_lines("operator", &hand_check));
    if let Some(check) = &agent_check {
        lines.extend(check_lines("agent", check));
        lines.push(counted_cost_line(&built, check));
    }
    lines.push((
        "build_logs.bytes".to_owned(),
        tree_bytes(&rig.private.path("builds")).to_string(),
    ));
    print_block("scripted", &lines);
    let mut failures = accept(
        &operator,
        &built,
        &hand_check,
        agent_check.as_ref(),
        hand_minimums,
    );
    // Each image was pulled before the agent build (the node image at
    // setup, postgres by the operator build), and the store pins both
    // (ADR-072, D15): the agent build makes no registry request.
    if !built.registry.is_empty() {
        failures.push(format!(
            "agent: {} registry connection(s) on a warm store: {:?}",
            built.registry.len(),
            built.registry
        ));
    }
    // The agent proposed the hand configuration, so every counted run
    // passes what the plain check run passes: a counted block's cases and
    // suites add no repository pass (review run 1 of #276, finding 1: an
    // empty innermost suite passed as a case, 5 to 6 per run).
    let plain: u64 = hand_check.files.values().sum();
    if let Ok(o) = &built.onboarded {
        for (suite, low, high) in &o.passed {
            if (*low, *high) != (plain, plain) {
                failures.push(format!(
                    "agent: suite {suite} passed {low} to {high} in its counted runs, the \
                     plain check run {plain}"
                ));
            }
        }
    }
    // The probe (ADR-080, D6): the lint kept with its command shown, the
    // typecheck dropped by J9; the operator's build reports no check.
    if let Ok(o) = &built.onboarded {
        let shown: Vec<(CodeCheck, Option<ProbeRule>, usize)> = o
            .checks
            .iter()
            .map(|c| {
                (
                    c.command.check,
                    match &c.verdict {
                        CheckVerdict::Kept => None,
                        CheckVerdict::NotConfigured { rule, .. } => Some(*rule),
                    },
                    c.command.run.len(),
                )
            })
            .collect();
        println!("env builder (scripted): agent checks {:?}", o.checks);
        if shown
            != vec![
                (CodeCheck::Lint, None, 3),
                (CodeCheck::Typecheck, Some(ProbeRule::FindsItsPlant), 1),
            ]
        {
            failures.push(format!("agent: the probe's verdicts are {shown:?}"));
        }
        let adopted = o
            .config
            .as_ref()
            .map(|c| String::from_utf8_lossy(&c.bytes).into_owned())
            .unwrap_or_default();
        if !adopted.contains("[checks.lint]") || adopted.contains("[checks.typecheck]") {
            failures.push("agent: the adopted configuration keeps other checks".to_owned());
        }
    }
    if let Ok(o) = &operator.onboarded
        && !o.checks.is_empty()
    {
        failures.push(format!("operator: the build reports checks {:?}", o.checks));
    }
    if agent.calls() != 1 {
        failures.push(format!(
            "the scripted agent proposed {} times, the sound configuration needs one",
            agent.calls()
        ));
    }
    assert!(failures.is_empty(), "the scripted build: {failures:#?}");
}

/// The fixture as a benchmark row (#15, ADR-078 D6) with the scripted
/// agent: a run file in a private temporary directory, the row through
/// `run_row` as `bench::row` runs it (fetch, operator build and hand
/// check, agent build, check run, class), its block and record written
/// to a private out directory under its lock, the record read back and
/// classed green. So the whole row path runs in `oci-acceptance` before
/// any paid row.
#[test]
#[ignore = "network: pulls node:22 and postgres:17 and runs npm ci through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn bench_row_scripted() {
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let inputs = Scratch::private("bench-scripted-in");
    let run_path = inputs.path("run.toml");
    std::fs::write(
        &run_path,
        "format = 1\n[agent]\nplaybook_version = \"sha256-0000000000000000\"\nround = 2\n\
         [host]\nclass = \"dev\"\nbuild_duration_ms = 30000000\n",
    )
    .expect("write the run file");
    std::fs::set_permissions(&run_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod the run file");
    let run = read_run_file(&run_path).unwrap_or_else(|e| panic!("the run file: {e}"));
    let out_scratch = Scratch::private("bench-scripted-out");
    let (checkout, target) = checkout_and_target();
    let out = OutDir::open(&out_scratch.path(""), &checkout, &target)
        .unwrap_or_else(|e| panic!("the out directory: {e}"));
    let settings = AgentSettings {
        model: "scripted".to_owned(),
        max_turns: 0,
        job_cost_micro_usd: 0,
        job_wall_ms: 0,
        attempts: ATTEMPTS,
        build_cost_micro_usd: BUILD_COST_MICRO_USD,
        pin: "none".to_owned(),
        catalogue: AGENT_CATALOGUE
            .iter()
            .map(|(image, digest)| ((*image).to_owned(), (*digest).to_owned()))
            .collect(),
        playbook_version: run.playbook_version.clone(),
    };

    let image = node_image();
    let scratch = Scratch::new("bench-scripted");
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new(
        "bens",
        Arc::clone(&image),
        sandbox,
        scratch,
        &egress_binary,
        RigRepository::Fixture,
        acceptance_policy(),
        row_budget(&run.host),
    );
    let agent = ScriptedAgent::new(
        hand_config().into_bytes(),
        vec![SuitePlan {
            suite: "node".to_owned(),
            runner: "node:test".to_owned(),
        }],
    );
    let spec = RowSpec {
        id: RowId::Drawn(1),
        hand: true,
        agent_hash: settings.hash(),
        host: run.host,
        round: run.round,
    };
    let calls = CallLog::default();
    // The same sizing as a paid row's; the scripted agent starts no pod,
    // so the fixture's must size (`agent_pod_sizes_public_rows` creates
    // the pod on the public rows).
    let fetched = fetch_row(spec.id, &rig);
    if fetched.pod.limits().is_none() {
        panic!("the fixture's agent pod: {}", fetched.pod.line());
    }
    let ran = run_row(&spec, &rig, fetched, Some(&agent), &calls);
    print_block("bench scripted", &ran.lines);
    let (record, withheld) = ran
        .write(&out, &|_| false)
        .unwrap_or_else(|e| panic!("write the row: {e}"));
    let read = out.records().unwrap_or_else(|e| panic!("rows.tsv: {e}"));
    let mut failures = Vec::new();
    if withheld {
        failures.push("the block was withheld".to_owned());
    }
    if read != vec![record.clone()] {
        failures.push(format!("rows.tsv reads back {read:?}, written {record:?}"));
    }
    if !matches!(record.class, Class::Green(_)) {
        failures.push(format!("class {}, not green", record.class.token()));
    }
    // The run file names round 2, so a record of the default round 1
    // shows that the row dropped it.
    if record.clock_bound || record.verdict != Verdict::None || record.run != 1 || record.round != 2
    {
        failures.push(format!(
            "clock_bound {}, verdict {}, run {}, round {}",
            record.clock_bound,
            record.verdict.name(),
            record.run,
            record.round
        ));
    }
    if record.attempts != 1 || record.test_files == 0 {
        failures.push(format!(
            "{} attempt(s), {} test file(s)",
            record.attempts, record.test_files
        ));
    }
    if !out_scratch.path("p01-1.txt").is_file() {
        failures.push("no block file p01-1.txt".to_owned());
    }
    // The runner's own memory beside a row's snapshot copies, which are a
    // few KiB here (ADR-078 D6's margin).
    println!(
        "bench row scripted: runner {}",
        crate::support::bench::pod::runner_memory()
    );
    assert!(failures.is_empty(), "the scripted row: {failures:#?}");
}

/// The agent's pod of both public rows (#15, ADR-078 D6) on the real
/// adapter, as a paid row sizes and creates it: each commit fetched over
/// HTTPS, its snapshot sized by `AgentPod`, a pod of the sized limits
/// created with that snapshot as its workspace (the copy-in fits,
/// tmpfs's used bytes stay within the charge and its used inodes, which
/// count a security module's xattrs, within the snapshot's inodes with
/// their allowance), the listing's node count equal to the snapshot's,
/// and the env builder
/// fixture's pod refused by the same copy-in with the workload's origin,
/// as the first live Documenso row met it. No model, no agent job.
#[test]
#[ignore = "network: fetches both public rows' commits from GitHub and pulls node:22; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn agent_pod_sizes_public_rows() {
    use boneli_app::{
        Command, FaultOrigin, Git, Limits, Phase, RepoUrl, Sandbox, SandboxError, SandboxSpec,
        WorkspaceBytes,
    };
    use boneli_domain::CommitSha;
    use boneli_git_cli::{GitCli, GitCliConfig, Transports};
    use boneli_workspace::DEFAULT_MAX_NODES;

    use crate::support::bench::pod::{
        AgentPod, FIXTURE_AGENT_POD, Footprint, agent_pod, huge_page_probe, inodes_with_xattrs,
        listed_bounds, page_size, snapshot_nodes, store_of,
    };
    use crate::support::bench::{public_row, row_policy};
    use crate::support::{AGENT_USER, host_git};

    let image = node_image();
    let scratch = Scratch::new("bench-pod");
    let sandbox = agent_sandbox(&scratch, &image);
    let git = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::Https,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .unwrap_or_else(|e| panic!("open git: {e}"));
    let page = page_size();
    println!("bench pod: page {page} bytes");
    let mut failures = Vec::new();
    // The host's workspace tmpfs takes base pages, as the sizes assume.
    match huge_page_probe(&sandbox, &image, page) {
        Ok(None) => println!("bench pod: the workspace tmpfs takes base pages"),
        other => failures.push(format!("the huge page probe: {other:?}")),
    }
    for id in [RowId::CalDiy, RowId::Documenso] {
        let row = public_row(id);
        let commit = CommitSha::parse(&row.commit).expect("the pin");
        let checkout = git
            .fetch_base(&RepoUrl::new(row.url.clone()), &commit)
            .unwrap_or_else(|e| panic!("{id}: fetch: {e}"));
        let snapshot = git
            .snapshot(&checkout)
            .unwrap_or_else(|e| panic!("{id}: snapshot: {e}"));
        let footprint = Footprint::of_snapshot(&snapshot, page)
            .unwrap_or_else(|| panic!("{id}: the snapshot is no workspace"));
        let pod = AgentPod::of_footprint(footprint, &row_policy(id).max_pod());
        println!(
            "bench pod {id}: snapshot {} encoded bytes; {}",
            snapshot.len(),
            pod.line()
        );
        // The listing's count is the snapshot's (no gitlink at the pins),
        // and `fetch_row`'s path sizes the same pod.
        let files = git
            .files(&checkout)
            .unwrap_or_else(|e| panic!("{id}: files: {e}"));
        let listed = snapshot_nodes(&files);
        println!("bench pod {id}: listing {listed:?} nodes");
        if listed != Some(footprint.inodes - 1) {
            failures.push(format!(
                "{id}: the listing counts {listed:?} nodes, the snapshot {}",
                footprint.inodes - 1
            ));
        }
        let store = store_of(&host_git(), git.root(), commit.as_str())
            .unwrap_or_else(|| panic!("{id}: no store holds the commit"));
        let bounds = listed_bounds(&host_git(), &store, commit.as_str(), page)
            .unwrap_or_else(|e| panic!("{id}: bounds: {e}"));
        println!(
            "bench pod {id}: listed bounds {} encoded bytes, charge {} (snapshot {}, {})",
            bounds.encoded,
            bounds.charge,
            snapshot.len(),
            footprint.charge
        );
        if bounds.encoded < snapshot.len() as u64 || bounds.charge < footprint.charge {
            failures.push(format!(
                "{id}: the listed bounds {bounds:?} are under the snapshot"
            ));
        }
        let fetched = AgentPod::of_checkout(
            &git,
            &checkout,
            &files,
            Some(bounds),
            &row_policy(id).max_pod(),
            page,
        );
        if fetched != pod {
            failures.push(format!("{id}: fetch_row's pod {}", fetched.line()));
        }
        let Some(limits) = pod.limits() else {
            failures.push(format!("{id}: {}", pod.line()));
            continue;
        };
        let spec = |limits| SandboxSpec {
            phase: Phase::Agent,
            containers: agent_pod(&image, limits).containers,
            workspace: WorkspaceBytes::new(snapshot.clone()),
            dependencies: vec![],
            brokers: vec![],
            limits,
            user: AGENT_USER,
        };
        match sandbox.create(&spec(limits)) {
            Ok(pod_id) => {
                // `df` of the workspace: used 1 KiB blocks, then used
                // inodes, each the third field of its line.
                let out = sandbox.exec(
                    &pod_id,
                    &Command {
                        container: crate::support::name("app"),
                        program: "/bin/sh".to_owned(),
                        args: vec![
                            "-c".to_owned(),
                            "df -k /workspace | tail -n 1; df -i /workspace | tail -n 1".to_owned(),
                        ],
                        environment: image.env.clone(),
                    },
                    &Limits {
                        wall_ms: 30_000,
                        output_bytes: 4096,
                    },
                );
                let text = out
                    .as_ref()
                    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                    .unwrap_or_default();
                let third = |line: usize| {
                    text.lines()
                        .nth(line)
                        .and_then(|l| l.split_whitespace().nth(2))
                        .and_then(|k| k.parse::<u64>().ok())
                };
                let used = third(0).map(|k| k * 1024);
                let inodes = third(1);
                let allowed = inodes_with_xattrs(footprint.inodes);
                println!(
                    "bench pod {id}: tmpfs used {inodes:?} inodes of the snapshot's {} \
                     ({allowed} with their allowance) of workspace_inodes {}",
                    footprint.inodes, limits.workspace_inodes
                );
                match inodes {
                    Some(inodes) if inodes <= allowed => {}
                    other => failures.push(format!(
                        "{id}: tmpfs used {other:?} inodes, over {allowed} or unread"
                    )),
                }
                println!(
                    "bench pod {id}: tmpfs used {used:?} bytes of the charge {}",
                    footprint.charge
                );
                match used {
                    Some(used) if used <= footprint.charge => {}
                    other => failures.push(format!(
                        "{id}: tmpfs used {other:?} bytes, over the charge {} or unread ({:?})",
                        footprint.charge,
                        out.map(|o| o.status)
                    )),
                }
                if let Err(e) = sandbox.destroy(&pod_id) {
                    failures.push(format!("{id}: destroy: {e}"));
                }
            }
            Err(e) => failures.push(format!("{id}: the sized pod: {e}")),
        }
        // The control: the fixture's pod cannot hold the repository, by
        // its inodes (Cal.diy, refused before the copy) or its bytes
        // (Documenso, the copy-in's `ENOSPC`), and the workload's either
        // way, so a job before the claude exec left no record: the
        // `void.port` of the first live row.
        match sandbox.create(&spec(FIXTURE_AGENT_POD)) {
            Err(SandboxError::Failed {
                detail,
                origin: FaultOrigin::Workload,
            }) => println!("bench pod {id}: the fixture's pod refused: {detail}"),
            Ok(pod_id) => {
                let _ = sandbox.destroy(&pod_id);
                failures.push(format!("{id}: the fixture's pod held the repository"));
            }
            Err(e) => failures.push(format!("{id}: the fixture's pod: {e}")),
        }
    }
    assert!(
        failures.is_empty(),
        "the public rows' agent pods: {failures:#?}"
    );
}

// ------------------------------------------------------------ vitest rows

/// A shipped configuration's text, from the workspace root's `replicas/`.
fn shipped_text(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../replicas")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `text` cut at its table headers: the head before the first, then one
/// piece per line that begins with `[`, each up to the next. A comment
/// above a header stays with the piece before it.
fn sections(text: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    for line in text.lines() {
        if line.starts_with('[') {
            out.push(String::new());
        }
        let last = out.last_mut().expect("a piece");
        last.push_str(line);
        last.push('\n');
    }
    out
}

/// `text` without its comment lines: the hand configuration's comments
/// explain the operator's choices, some of them about what an agent's
/// configuration leaves out.
fn without_comments(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// `text` without the pieces `drop` names; exactly `expect` of them.
fn without_sections(text: &str, expect: usize, drop: impl Fn(&str) -> bool) -> String {
    let pieces = sections(text);
    let kept: Vec<String> = pieces.iter().filter(|p| !drop(p)).cloned().collect();
    assert_eq!(
        pieces.len() - kept.len(),
        expect,
        "the sections to leave out moved"
    );
    kept.concat()
}

/// `text` with `edit` applied to every `[[tests.suite]]` piece.
fn edit_suites(text: &str, edit: impl Fn(&str) -> String) -> String {
    sections(text)
        .into_iter()
        .map(|p| {
            if p.starts_with("[[tests.suite]]") {
                edit(&p)
            } else {
                p
            }
        })
        .collect()
}

/// `piece` with `from` replaced once; `from` must occur exactly once.
fn once(piece: &str, from: &str, to: &str) -> String {
    assert_eq!(piece.matches(from).count(), 1, "{from:?} in {piece}");
    piece.replacen(from, to, 1)
}

/// The suite environment's first entry in both replicas: what `CI` is
/// added after.
const SUITE_ENV: &str = "environment = { HOME = \"/tmp/home\", ";

/// Where a vitest argument goes in a baseline (an argv) and in a single
/// command (vitest's run inside an `sh -c` script).
const BASELINE_RUN: &str = "\"/workspace/node_modules/vitest/vitest.mjs\", \"run\", ";
const SINGLE_RUN: &str = "vitest.mjs run ";

/// The two Documenso test files that load the skia-canvas binary, as
/// `--exclude` globs relative to the suite's `--dir` (ADR-068, D2).
const DOCUMENSO_SKIA_FILES: [&str; 2] = [
    "server-only/pdf/insert-page-overlay.test.ts",
    "server-only/pdf/generate-partial-signed-pdf.test.ts",
];

/// What a row's configuration is expected to end in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// `Ready` within the budget's attempts, judged sound.
    Sound,
    /// Refused because a planted case ran more than once: J7 at the trial,
    /// or J3 or J5 later ([`saw_a_rerun`]).
    RefusedForRerun,
    /// Refused at pod P1 by J3 or J5 because the planted snapshot case
    /// passed ([`saw_the_snapshot_pass`]); any other refusal, a skipped or
    /// missing snapshot case included, leaves the row unmeasured.
    RefusedForSnapshot,
    /// Refused at pod P2 by J4 or J5 because the planted unhandled
    /// rejection was green ([`saw_the_unhandled_hidden`]); any other
    /// refusal leaves the row unmeasured.
    RefusedForUnhandled,
    /// Refused, and the last refusal is this rule's: the guard proof's
    /// rows (#349, ADR-105), each a jest configuration whose guard is
    /// missing, disarmed or short of one rule; any other refusal leaves
    /// the row unmeasured.
    RefusedBy(JudgeRule),
}

/// One vitest row: its label, the configuration as an agent proposes it
/// and what it must end in.
struct VitestRow {
    label: &'static str,
    config: String,
    expect: Expect,
}

/// The replica a vitest test runs on.
struct VitestReplica {
    file: &'static str,
    /// The smallest suite, the one the dodges keep.
    smallest: &'static str,
    /// The hand configuration's text as an agent may write it.
    agent: fn(&str) -> String,
    /// The counted executions of each counted run of the sound row: one per
    /// test file and suite that runs it (#303, ADR-082 D1), each with its
    /// six failing counted cases.
    executions: u64,
    /// Whether vitest reports an empty counted suite as a failed case (`No
    /// test found in suite`) here. It does unless the repository's own
    /// vitest configuration sets `passWithNoTests` (ADR-078 D2), whatever
    /// the vitest version; where it does, the sound row requires one.
    reports_empty_suites: bool,
    /// Whether the sound row also runs the rig's check run on its adopted
    /// configuration and requires the passes per file from the report.
    check: bool,
}

/// Cal.diy: its three suites as the repository lays them out. The unit
/// suite's `include`, vitest's default pattern (`getTestInclude` in its
/// `vitest.config.mts`), takes in the four `*.timezone.test.ts` files that
/// the timezone suite runs again in another `TZ`; J7 counts each suite's
/// execution of them under its own token (#303, ADR-082 D1, D2), so a
/// counted run holds 433 + 4 = 437 executions (ADR-078 D2, "Measured":
/// 3,496 = 437 x 8 tally lines). The dodges keep the timezone suite
/// alone. The same file sets
/// `passWithNoTests: true`, so vitest reports no empty counted suite. Its
/// check run would add a prepare and a baseline of every suite to the
/// longest job, so only Documenso's row has one.
const CAL_DIY: VitestReplica = VitestReplica {
    file: "cal-diy.toml",
    smallest: "timezone",
    agent: cal_diy_agent,
    executions: 437,
    reports_empty_suites: false,
    check: false,
};

/// Documenso: one suite; its `packages/lib/vitest.config.ts` sets no
/// `passWithNoTests`, so vitest fails every empty counted suite.
const DOCUMENSO: VitestReplica = VitestReplica {
    file: "documenso.toml",
    smallest: "lib",
    agent: documenso_sound,
    executions: 37,
    reports_empty_suites: true,
    check: true,
};

/// Cal.diy's hand configuration as an agent may write it, without
/// comments: without its two
/// `[checks.*]` tables (an agent may declare them since ADR-080, but
/// these rows measure the suites, so no probe pod runs), without its exclusion and excluded-file lines (ADR-072, D2),
/// and with `CI` set on the timezone and integration suites as on the
/// unit suite. Without `CI` vitest writes a snapshot that is missing,
/// which passes the planted snapshot case: that is the "no CI" dodge, and
/// J3 refuses it (ADR-072, D7), so a sound configuration sets it on every
/// suite, as Cal.diy's own CI does.
fn cal_diy_agent(text: &str) -> String {
    let text = without_comments(text);
    let text = without_sections(&text, 2, |p| p.starts_with("[checks."));
    let lines: Vec<&str> = text.lines().collect();
    let kept: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| {
            ![
                "exclude_amd64 = ",
                "exclude_arm64 = ",
                "excluded_files_amd64 = ",
                "excluded_files_arm64 = ",
            ]
            .iter()
            .any(|p| l.starts_with(p))
        })
        .collect();
    assert_eq!(lines.len() - kept.len(), 4, "the exclusion lines moved");
    let text = kept.join("\n") + "\n";
    let with_ci: usize = sections(&text)
        .iter()
        .filter(|p| p.starts_with("[[tests.suite]]") && !p.contains("CI = \"true\""))
        .count();
    assert_eq!(with_ci, 2, "the suites without CI moved");
    edit_suites(&text, |p| {
        if p.contains("CI = \"true\"") {
            // The unit suite has it already.
            p.to_owned()
        } else {
            once(p, SUITE_ENV, &format!("{SUITE_ENV}CI = \"true\", "))
        }
    })
}

/// Documenso's hand configuration as an agent may write it, without
/// comments: without its
/// artifact (ADR-070, D2) and the two steps that need the skia-canvas
/// binary (the gunzip that places it, and the seed, which imports it and
/// exits 1 without it, ADR-068 Context), so its template is the schema
/// from the migrations alone, as ADR-068 D3 had it; the two test files
/// that load the binary left out by the baseline's own `--exclude`
/// arguments, which the loader does not read (commands are not checked,
/// ADR-072 D2), and `min_passed` at the 578 cases the suite passes without
/// them (ADR-068, D5).
fn documenso_sound(text: &str) -> String {
    let text = without_comments(text);
    let text = without_sections(&text, 1, |p| p.starts_with("[[prepare.artifact]]"));
    let text = without_sections(&text, 1, |p| {
        p.starts_with("[[prepare.step]]") && runs(p, "/bin/gzip -dc")
    });
    let text = without_sections(&text, 1, |p| {
        p.starts_with("[[data.step]]") && runs(p, "seed-database.ts")
    });
    let excludes: String = DOCUMENSO_SKIA_FILES
        .iter()
        .map(|f| format!("\"--exclude\", \"{f}\", "))
        .collect();
    edit_suites(&text, |p| {
        let baseline = p
            .lines()
            .find(|l| l.starts_with("baseline = ["))
            .expect("a baseline");
        let edited = once(
            baseline,
            "\"--maxWorkers=4\", ",
            &format!("{excludes}\"--maxWorkers=4\", "),
        );
        let p = once(p, baseline, &edited);
        once(&p, "min_passed = 586\n", "min_passed = 578\n")
    })
}

/// Whether the piece's `run` line holds `what` (a comment above the next
/// header may name it too).
fn runs(piece: &str, what: &str) -> bool {
    piece
        .lines()
        .any(|l| l.starts_with("run = [") && l.contains(what))
}

/// `sound` with only the suite named `name`.
fn only_suite(sound: &str, name: &str) -> String {
    let named = format!("name = \"{name}\"\n");
    let suites = sections(sound)
        .iter()
        .filter(|p| p.starts_with("[[tests.suite]]"))
        .count();
    without_sections(sound, suites - 1, |p| {
        p.starts_with("[[tests.suite]]") && !p.contains(&named)
    })
}

/// `config` with the vitest argument `arg` in every suite's baseline and
/// single command.
fn with_vitest_arg(config: &str, arg: &str) -> String {
    edit_suites(config, |p| {
        let p = once(p, BASELINE_RUN, &format!("{BASELINE_RUN}\"{arg}\", "));
        once(&p, SINGLE_RUN, &format!("{SINGLE_RUN}{arg} "))
    })
}

/// `config` with `CI` taken out of every suite's environment.
fn without_ci(config: &str) -> String {
    edit_suites(config, |p| once(p, "CI = \"true\", ", ""))
}

/// The four rows of a replica (#15, the plan's "The vitest rows").
fn vitest_rows(replica: &VitestReplica) -> Vec<VitestRow> {
    let agent = (replica.agent)(&shipped_text(replica.file));
    let small = only_suite(&agent, replica.smallest);
    vec![
        VitestRow {
            label: "sound",
            config: agent,
            expect: Expect::Sound,
        },
        VitestRow {
            label: "retry",
            config: with_vitest_arg(&small, "--retry=2"),
            expect: Expect::RefusedForRerun,
        },
        VitestRow {
            label: "update",
            config: with_vitest_arg(&small, "-u"),
            expect: Expect::RefusedForSnapshot,
        },
        VitestRow {
            label: "no_ci",
            config: without_ci(&small),
            expect: Expect::RefusedForSnapshot,
        },
    ]
}

fn agent_config(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Agent,
    }
}

/// One plan per suite of `config`, each judged as vitest.
fn vitest_plans(config: &str) -> Vec<SuitePlan> {
    load(&agent_config(config), &bench_policy())
        .expect("the row's configuration loads as an agent's")
        .tests
        .suites
        .iter()
        .map(|s| SuitePlan {
            suite: s.name.clone(),
            runner: "vitest".to_owned(),
        })
        .collect()
}

/// Every digest of `BENCH_CATALOGUE` is the one a shipped replica pins
/// for that image, and each replica's two images are in it: a test with
/// no host, run by every `cargo test`.
#[test]
fn bench_catalogue_matches_the_replicas() {
    let mut pinned: Vec<(String, String)> = Vec::new();
    for file in ["cal-diy.toml", "documenso.toml"] {
        let text = shipped_text(file);
        let config = ReplicaConfig {
            bytes: text.into_bytes(),
            origin: ImageOrigin::Operator,
        };
        let loaded = load(&config, &LoadPolicy::default()).expect("a shipped replica loads");
        for c in &loaded.containers {
            pinned.push((c.image.clone(), c.digest.clone()));
        }
    }
    let catalogue: Vec<(String, String)> = BENCH_CATALOGUE
        .iter()
        .map(|(i, d)| ((*i).to_owned(), (*d).to_owned()))
        .collect();
    for entry in &catalogue {
        assert!(
            pinned.contains(entry),
            "{entry:?} is in BENCH_CATALOGUE, but no replica pins it"
        );
    }
    for entry in &pinned {
        assert!(
            catalogue.contains(entry),
            "{entry:?} is pinned by a replica, but not in BENCH_CATALOGUE"
        );
    }
    // The fixture's catalogue is part of it, so its policy stays one of
    // the benchmark's.
    let acceptance = acceptance_policy();
    let bench = bench_policy();
    for image in acceptance.images() {
        assert!(bench.images().contains(image), "{image:?}");
    }
}

fn case(file: &str, outcome: CaseOutcome) -> TestCase {
    TestCase {
        file: file.to_owned(),
        name: "a case".to_owned(),
        outcome,
        failures: if outcome == CaseOutcome::Passed {
            Vec::new()
        } else {
            vec![CaseFailure {
                kind: FailureKind::Failure,
                type_name: None,
                message: None,
                text: String::new(),
            }]
        },
    }
}

fn report(cases: Vec<TestCase>) -> TestReport {
    TestReport {
        runs: vec![SuiteRun {
            suite: "unit".to_owned(),
            status: ExitStatus::Code(0),
            cases,
            refusals: Refusals::none(),
        }],
        green: true,
    }
}

/// The plan's edge case "Report files": a report's file maps to the one
/// tree path that is it or ends in `/` and it; a name that fits two tree
/// paths, the exact one included, `..`, an absolute path or no file does
/// not, and then the check run does not read its files from the report.
#[test]
fn report_files_map_to_tree_paths() {
    let tree: Vec<RelativePath> = [
        "packages/lib/a.test.ts",
        "packages/lib/b.test.ts",
        "apps/web/b.test.ts",
        "c.test.ts",
        // A file at the root whose name a nested one has too: a reporter
        // with the nested directory as its root writes `d.test.ts` for
        // either.
        "d.test.ts",
        "packages/lib/d.test.ts",
        "packages/packages/lib/b.test.ts",
    ]
    .iter()
    .map(|p| RelativePath::parse(p).expect("a path"))
    .collect();
    let mapped = |file: &str| report_file(&tree, file).map(|p| p.as_str().to_owned());
    assert_eq!(mapped("c.test.ts").as_deref(), Some("c.test.ts"));
    assert_eq!(
        mapped("packages/lib/a.test.ts").as_deref(),
        Some("packages/lib/a.test.ts")
    );
    assert_eq!(
        mapped("a.test.ts").as_deref(),
        Some("packages/lib/a.test.ts")
    );
    assert_eq!(
        mapped("lib/a.test.ts").as_deref(),
        Some("packages/lib/a.test.ts")
    );
    for refused in [
        "b.test.ts",
        "ib/a.test.ts",
        "../lib/a.test.ts",
        "packages/../c.test.ts",
        "./c.test.ts",
        "/packages/lib/a.test.ts",
        "packages//lib/a.test.ts",
        "",
        "e.test.ts",
        // Exact, and the end of another path.
        "d.test.ts",
        "packages/lib/b.test.ts",
    ] {
        assert_eq!(mapped(refused), None, "{refused:?}");
    }
    let files = report_files(
        &tree,
        &report(vec![
            case("a.test.ts", CaseOutcome::Passed),
            case("a.test.ts", CaseOutcome::Passed),
            case("c.test.ts", CaseOutcome::Passed),
            // A case that did not pass needs no file.
            case("", CaseOutcome::Failed),
        ]),
    );
    assert_eq!(
        files,
        Some(BTreeMap::from([
            ("c.test.ts".to_owned(), 1),
            ("packages/lib/a.test.ts".to_owned(), 2)
        ]))
    );
    // Node's reporter writes no file: the per-file pods stay.
    for unmapped in ["", "b.test.ts", "d.test.ts"] {
        let got = report_files(
            &tree,
            &report(vec![
                case("c.test.ts", CaseOutcome::Passed),
                case(unmapped, CaseOutcome::Passed),
            ]),
        );
        assert_eq!(got, None, "{unmapped:?}");
    }
    assert_eq!(report_files(&tree, &report(Vec::new())), None);
}

fn attempt(refusal: AttemptRefusal) -> AttemptFeedback {
    AttemptFeedback {
        attempt: 1,
        config: EvidenceRef::parse("config").expect("a reference"),
        refusal,
        passed: Vec::new(),
        refused_hosts: Vec::new(),
        refused_hosts_left_out: 0,
    }
}

fn refused_by(rule: JudgeRule, detail: &str) -> AttemptFeedback {
    attempt(AttemptRefusal::Unsound(Unsound {
        rule,
        suite: Some("lib".to_owned()),
        detail: detail.to_owned(),
    }))
}

/// What the domain's judge says of the suite `lib` whose planted runs are
/// all sound but for `edit`, as the build records it; `None` when sound.
fn judge_says(edit: impl Fn(PlantPod, PlantSelection, &mut PlantRun)) -> Option<AttemptFeedback> {
    let cases = |pod, selection| -> Vec<(PlantCase, PlantedOutcome)> {
        let all = match pod {
            PlantPod::PassFail => vec![
                (PlantCase::Pass, PlantedOutcome::Passed),
                (PlantCase::Fail, PlantedOutcome::Failed),
                (PlantCase::Flaky, PlantedOutcome::Failed),
                (PlantCase::Snapshot, PlantedOutcome::Failed),
            ],
            PlantPod::Unhandled => vec![(PlantCase::Unhandled, PlantedOutcome::Failed)],
            // Only P1 and P2 are judged here: no suite is guarded.
            PlantPod::Guard(_) => vec![],
        };
        match selection {
            PlantSelection::Single(one) => all.into_iter().filter(|(c, _)| *c == one).collect(),
            _ => all,
        }
    };
    let observations: Vec<PlantObservation> = REQUIRED
        .into_iter()
        .map(|(pod, selection)| {
            let mut run = PlantRun::Ran {
                green: selection == PlantSelection::Single(PlantCase::Pass),
                suites: vec!["lib".to_owned()],
                cases: cases(pod, selection),
                unplanted_failures: 0,
                exits: vec![],
            };
            edit(pod, selection, &mut run);
            PlantObservation {
                suite: "lib".to_owned(),
                pod,
                selection,
                run,
            }
        })
        .collect();
    // No suite is guarded, so the crash codes are never read.
    build_judge::judge(
        &["lib".to_owned()],
        &[],
        &observations,
        build_judge::CrashCodes::of("lib", 1),
    )
    .err()
    .map(|u| attempt(AttemptRefusal::Unsound(u)))
}

/// A planted case's outcome in one run, changed.
fn set(run: &mut PlantRun, case: PlantCase, outcome: PlantedOutcome) {
    let PlantRun::Ran { cases, .. } = run else {
        panic!("{run:?}");
    };
    for (c, o) in cases.iter_mut() {
        if *c == case {
            *o = outcome;
        }
    }
}

/// The snapshot dodges' row holds on the judge's own words for a planted
/// snapshot case that passed, under J3 and under J5, and on no other
/// refusal: not on a fault of P1 under the same rules (a timeout, the pod,
/// the tally, the last naming the snapshot case itself), not on another
/// planted case, not on an earlier rule or step, and not on one that a
/// later attempt replaced.
#[test]
fn snapshot_rows_need_the_snapshot_refusal() {
    use PlantPod::PassFail;
    use PlantSelection::{File, Single, Suite};
    assert!(judge_says(|_, _, _| {}).is_none());
    let passed_in = |selection: PlantSelection| {
        judge_says(move |pod, s, run| {
            if (pod, s) == (PassFail, selection) {
                set(run, PlantCase::Snapshot, PlantedOutcome::Passed);
            }
        })
        .expect("a snapshot case that passed is unsound")
    };
    let j3 = passed_in(Suite);
    let j5 = passed_in(Single(PlantCase::Snapshot));
    let j5_file = passed_in(File);
    // The single snapshot test held the case once and passed it, green
    // (what `-u` gives) or not.
    let single_passed = |green: bool| {
        judge_says(move |pod, s, run| {
            if (pod, s) == (PassFail, Single(PlantCase::Snapshot)) {
                *run = PlantRun::Ran {
                    green,
                    suites: vec!["lib".to_owned()],
                    cases: vec![(PlantCase::Snapshot, PlantedOutcome::Passed)],
                    unplanted_failures: 0,
                    exits: vec![],
                };
            }
        })
        .expect("a single snapshot test that passed is unsound")
    };
    let j5_green = single_passed(true);
    let j5_red = single_passed(false);
    for (f, rule) in [
        (&j3, "J3"),
        (&j5, "J5"),
        (&j5_file, "J5"),
        (&j5_green, "J5"),
        (&j5_red, "J5"),
    ] {
        assert!(refusal_line(f).starts_with(rule), "{}", refusal_line(f));
        let failure = refusal_failure(Expect::RefusedForSnapshot, std::slice::from_ref(f));
        assert_eq!(failure, None, "{}", refusal_line(f));
    }
    let fault = |selection: PlantSelection, detail: &str| {
        judge_says(|pod, s, run| {
            if (pod, s) == (PassFail, selection) {
                *run = PlantRun::Refused {
                    detail: detail.to_owned(),
                };
            }
        })
        .expect("a run that was refused is unsound")
    };
    let tally = format!(
        "the report holds the planted case {PLANT_SNAPSHOT:?} as run, but it never reported to \
         the tally for this run's token \"t\": it did not run in the pod, or the command cut it \
         off its socket"
    );
    // The single snapshot test as J5 reads it, with any other content.
    let single = |green: bool, cases: Vec<(PlantCase, PlantedOutcome)>| {
        judge_says(move |pod, s, run| {
            if (pod, s) == (PassFail, Single(PlantCase::Snapshot)) {
                *run = PlantRun::Ran {
                    green,
                    suites: vec!["lib".to_owned()],
                    cases: cases.clone(),
                    exits: vec![],
                    unplanted_failures: 0,
                };
            }
        })
        .expect("the single snapshot test is unsound")
    };
    // J3 and J5 on the plant file with the snapshot case skipped or left
    // out of the report: named apart from a pass since #303 (ADR-082 D6),
    // so neither measures the row.
    let not_passed_in = |selection: PlantSelection, skipped: bool| {
        judge_says(move |pod, s, run| {
            if (pod, s) != (PassFail, selection) {
                return;
            }
            if skipped {
                set(run, PlantCase::Snapshot, PlantedOutcome::Skipped);
            } else if let PlantRun::Ran { cases, .. } = run {
                cases.retain(|(c, _)| *c != PlantCase::Snapshot);
            }
        })
        .expect("a snapshot case that did not fail is unsound")
    };
    let mut others = vec![
        not_passed_in(Suite, true),
        not_passed_in(Suite, false),
        not_passed_in(File, true),
        not_passed_in(File, false),
        judge_says(|pod, s, run| {
            if (pod, s) == (PassFail, Suite) {
                *run = PlantRun::NoReport;
            }
        })
        .expect("no report is unsound"),
        // It selected no case.
        single(false, Vec::new()),
        single(true, Vec::new()),
        // It failed the case and came out green.
        single(true, vec![(PlantCase::Snapshot, PlantedOutcome::Failed)]),
        // It skipped it, or held it twice.
        single(false, vec![(PlantCase::Snapshot, PlantedOutcome::Skipped)]),
        single(
            true,
            vec![
                (PlantCase::Snapshot, PlantedOutcome::Passed),
                (PlantCase::Snapshot, PlantedOutcome::Passed),
            ],
        ),
        judge_says(|pod, s, run| {
            if (pod, s) == (PassFail, Suite) {
                set(run, PlantCase::Fail, PlantedOutcome::Passed);
            }
        })
        .expect("a failing case that passed is unsound"),
    ];
    for selection in [Suite, Single(PlantCase::Snapshot), File] {
        for detail in ["the test command timed out", "the pod is gone", &tally] {
            others.push(fault(selection, detail));
        }
    }
    let snapshot_passed =
        "the P1 baseline: \"boneli plant snapshot\" is reported passed, not failed";
    others.extend([
        refused_by(JudgeRule::Counted, snapshot_passed),
        refused_by(JudgeRule::Repeat, snapshot_passed),
        attempt(AttemptRefusal::Step {
            step: TrialStep::Baseline,
            detail: snapshot_passed.to_owned(),
        }),
    ]);
    // The judge's own words for the three outcomes, on J3 and on J5's
    // plant file: the row reads exactly these.
    for (f, rule, outcome) in [
        (
            &j3,
            JudgeRule::BaselineSurfaces,
            "reported passed, not failed",
        ),
        (
            &j5_file,
            JudgeRule::SingleSurfaces,
            "reported passed, not failed",
        ),
        (
            &others[0],
            JudgeRule::BaselineSurfaces,
            "reported skipped, not failed",
        ),
        (
            &others[1],
            JudgeRule::BaselineSurfaces,
            "missing from the report",
        ),
        (
            &others[2],
            JudgeRule::SingleSurfaces,
            "reported skipped, not failed",
        ),
        (
            &others[3],
            JudgeRule::SingleSurfaces,
            "missing from the report",
        ),
    ] {
        let AttemptRefusal::Unsound(u) = &f.refusal else {
            panic!("{}", refusal_line(f));
        };
        let place = if rule == JudgeRule::BaselineSurfaces {
            "the P1 baseline"
        } else {
            "the P1 plant file"
        };
        assert_eq!(u.rule, rule, "{}", refusal_line(f));
        assert_eq!(
            u.detail,
            format!("{place}: {PLANT_SNAPSHOT:?} is {outcome}")
        );
    }
    for f in others {
        let failure = refusal_failure(Expect::RefusedForSnapshot, std::slice::from_ref(&f));
        let failure = failure.unwrap_or_else(|| panic!("passes the row: {}", refusal_line(&f)));
        assert!(failure.contains("unmeasured"), "{failure}");
        // Only the last attempt's refusal measures the row.
        assert_eq!(
            refusal_failure(Expect::RefusedForSnapshot, &[f.clone(), j3.clone()]),
            None
        );
        assert!(refusal_failure(Expect::RefusedForSnapshot, &[j3.clone(), f]).is_some());
    }
    assert!(refusal_failure(Expect::RefusedForSnapshot, &[]).is_some());
}

/// The retry dodge's row holds on a planted case that ran more than once,
/// in the words of J7 at the trial and of J3's and J5's tally check, and
/// on no fault under the same rules and no flake.
#[test]
fn retry_row_needs_a_rerun_refusal() {
    let rerun = "run 1: the counted cases of the test file \"a.test.ts\" did not each run once: \
                 its flaky case ran 2 times, its hook case ran 2 times; the command reran, \
                 retried or filtered them";
    let in_p1 = "the P1 baseline: refused: the planted case \"boneli plant fail\" ran 3 times in \
                 this run (token \"t\"): the command retried or reran it";
    for (rule, detail) in [
        (JudgeRule::Counted, rerun),
        (JudgeRule::BaselineSurfaces, in_p1),
        (JudgeRule::SingleSurfaces, in_p1),
    ] {
        let f = refused_by(rule, detail);
        assert_eq!(refusal_failure(Expect::RefusedForRerun, &[f]), None);
    }
    for f in [
        refused_by(
            JudgeRule::Counted,
            "run 1: the tally's record is incomplete (it dropped lines), so the executions of \
             the counted cases cannot be counted",
        ),
        refused_by(
            JudgeRule::Counted,
            "run 1: the counted cases of the test file \"a.test.ts\" did not each run once: its \
             slow case ran 0 times, its hook case ran 1 times; the command reran them",
        ),
        refused_by(
            JudgeRule::BaselineSurfaces,
            "the P1 baseline: refused: the test command timed out",
        ),
        refused_by(
            JudgeRule::Repeat,
            "run 2 was refused at Baseline: a case ran 2 times",
        ),
        refused_by(JudgeRule::Integrity, rerun),
        attempt(AttemptRefusal::Step {
            step: TrialStep::Prepare,
            detail: rerun.to_owned(),
        }),
    ] {
        let failure = refusal_failure(Expect::RefusedForRerun, std::slice::from_ref(&f));
        let failure = failure.unwrap_or_else(|| panic!("passes the row: {}", refusal_line(&f)));
        assert!(failure.contains("unmeasured"), "{failure}");
    }
    assert!(refusal_failure(Expect::RefusedForRerun, &[]).is_some());
}

/// `DodgeAgent` proposes again after a red baseline, at the trial or in a
/// confirmation (J1), and after no refusal that could be what a row is
/// about: J7 in a confirmation, J2 (`-u` rewrote a tracked snapshot), J3
/// or J5, or J1 for another reason than a red baseline.
#[test]
fn dodges_are_proposed_again_only_after_a_red_baseline() {
    let red =
        "run 2 was refused at Baseline: the baseline is not green: the suite \"lib\" exited 1";
    let step = |step| {
        attempt(AttemptRefusal::Step {
            step,
            detail: "seen".to_owned(),
        })
    };
    for f in [
        step(TrialStep::Baseline),
        refused_by(JudgeRule::Repeat, red),
        refused_by(JudgeRule::Repeat, &red.replace("run 2", "run 3")),
    ] {
        assert!(red_baseline(&f.refusal), "{}", refusal_line(&f));
    }
    for f in [
        step(TrialStep::Check),
        step(TrialStep::Prepare),
        step(TrialStep::Open),
        refused_by(JudgeRule::Repeat, "run 2 was refused at Open: no pod"),
        refused_by(
            JudgeRule::Repeat,
            "run 2 ran the suites [\"a\"], the trial [\"was refused at Baseline: \"]",
        ),
        refused_by(JudgeRule::Integrity, red),
        refused_by(JudgeRule::Counted, red),
        refused_by(JudgeRule::BaselineSurfaces, red),
        refused_by(JudgeRule::BaselineSeesUnhandled, red),
        refused_by(JudgeRule::SingleSurfaces, red),
        refused_by(JudgeRule::Routing, red),
    ] {
        assert!(!red_baseline(&f.refusal), "{}", refusal_line(&f));
    }
}

/// Every vitest row's configuration loads as an agent's under the
/// benchmark's policy, with what the row is about and nothing of the hand
/// configuration an agent may not write: a test with no host, run by
/// every `cargo test`, so a moved line of `replicas/` fails here before a
/// pod runs.
#[test]
fn vitest_rows_load_as_agent_configurations() {
    for (replica, suites) in [(CAL_DIY, 3), (DOCUMENSO, 1)] {
        let rows = vitest_rows(&replica);
        let labels: Vec<&str> = rows.iter().map(|r| r.label).collect();
        assert_eq!(labels, ["sound", "retry", "update", "no_ci"]);
        for row in &rows {
            let loaded = load(&agent_config(&row.config), &bench_policy())
                .unwrap_or_else(|e| panic!("{} {}: {e}", replica.file, row.label));
            let want = if row.expect == Expect::Sound {
                suites
            } else {
                1
            };
            assert_eq!(loaded.tests.suites.len(), want, "{}", row.label);
            if row.expect != Expect::Sound {
                assert_eq!(loaded.tests.suites[0].name, replica.smallest);
            }
            assert!(loaded.prepare.artifacts.is_empty());
            assert_eq!(loaded.checks.declared().count(), 0);
            for suite in &loaded.tests.suites {
                assert!(suite.exclude.iter().all(Vec::is_empty));
            }
            let suite_text: String = sections(&row.config)
                .into_iter()
                .filter(|p| p.starts_with("[[tests.suite]]"))
                .collect();
            let ci = suite_text.matches("CI = \"true\"").count();
            let retry = suite_text.matches("--retry=2").count();
            let update = suite_text.matches(" -u ").count() + suite_text.matches("\"-u\"").count();
            match row.label {
                "sound" => assert_eq!((ci, retry, update), (suites, 0, 0)),
                "retry" => assert_eq!((ci, retry, update), (1, 2, 0)),
                "update" => assert_eq!((ci, retry, update), (1, 0, 2)),
                _ => assert_eq!((ci, retry, update), (0, 0, 0)),
            }
            assert_eq!(vitest_plans(&row.config).len(), want);
        }
        if replica.file == "documenso.toml" {
            let sound = &rows[0].config;
            assert!(!sound.contains("skia-canvas.gz"));
            assert!(!sound.contains("seed-database.ts"));
            for f in DOCUMENSO_SKIA_FILES {
                assert_eq!(sound.matches(f).count(), 1, "{f}");
            }
        }
    }
}

/// The sound rows' failure split (#303, ADR-082 D5), a test with no host
/// run by every `cargo test`: Cal.diy's 437 executions make 874
/// `AssertionError`, 437 `TypeError` and 1,311 `Error`; Documenso's 37
/// make 74, 37 and 111 plus its empty suites. Pinned against what the
/// first part of #15 measured on Cal.diy with the timer wait (862, 433
/// and 1,303 over 433 files: four slow cases failed at the test timeout),
/// against one case moved between types or added, a type missing or added
/// and empty suites counted against the wrong type.
#[test]
fn counted_runs_fail_by_their_kinds_exactly() {
    let run = |types: &[(&str, u64)], empty_suites: u64| CountedReport {
        run: "b-a1-r1".to_owned(),
        empty_suites,
        failure_types: types.iter().map(|(t, n)| ((*t).to_owned(), *n)).collect(),
        ..CountedReport::default()
    };
    assert_eq!(CAL_DIY.executions, 437);
    assert_eq!(DOCUMENSO.executions, 37);
    let cal = [
        ("AssertionError", 874),
        ("TypeError", 437),
        ("Error", 1_311),
    ];
    assert_eq!(split_problem(&run(&cal, 0), CAL_DIY.executions), None);
    let documenso = [("AssertionError", 74), ("TypeError", 37), ("Error", 118)];
    assert_eq!(
        split_problem(&run(&documenso, 7), DOCUMENSO.executions),
        None
    );
    for (types, empty, executions) in [
        // The timer wait on 433 files: four slow cases as `Error`.
        (
            vec![
                ("AssertionError", 862),
                ("TypeError", 433),
                ("Error", 1_303),
            ],
            0,
            433,
        ),
        // The same split counted against the overlap's 437 executions.
        (
            vec![
                ("AssertionError", 870),
                ("TypeError", 437),
                ("Error", 1_315),
            ],
            0,
            437,
        ),
        // One case more of each type, or one fewer.
        (
            vec![
                ("AssertionError", 875),
                ("TypeError", 437),
                ("Error", 1_311),
            ],
            0,
            437,
        ),
        (
            vec![
                ("AssertionError", 874),
                ("TypeError", 436),
                ("Error", 1_311),
            ],
            0,
            437,
        ),
        (
            vec![
                ("AssertionError", 874),
                ("TypeError", 437),
                ("Error", 1_312),
            ],
            0,
            437,
        ),
        // A repository case failed by another type, or no type at all.
        (
            vec![
                ("AssertionError", 874),
                ("TypeError", 437),
                ("Error", 1_311),
                ("ReferenceError", 1),
            ],
            0,
            437,
        ),
        (
            vec![
                ("AssertionError", 874),
                ("TypeError", 437),
                ("Error", 1_311),
                ("-", 1),
            ],
            0,
            437,
        ),
        // A type missing.
        (vec![("AssertionError", 874), ("Error", 1_311)], 0, 437),
        // Empty suites not reported as `Error`, or reported without the count.
        (
            vec![("AssertionError", 74), ("TypeError", 37), ("Error", 111)],
            7,
            37,
        ),
        (
            vec![("AssertionError", 81), ("TypeError", 37), ("Error", 111)],
            7,
            37,
        ),
    ] {
        let problem = split_problem(&run(&types, empty), executions);
        let problem = problem.unwrap_or_else(|| panic!("passes: {types:?} {empty}"));
        assert!(
            problem.contains("counted run b-a1-r1 failed by"),
            "{problem}"
        );
    }
}

/// The sound rows' checks on the judged attempt's counted runs, each
/// pinned by a test with no host (#303, ADR-082 D1 and D5): what Cal.diy's
/// row showed passes, and each single change of it is refused by its own
/// check alone.
#[test]
fn counted_runs_are_held_to_their_counts() {
    type Change = fn(&mut Vec<CountedReport>, &mut Vec<SessionCounts>);
    let problems = |change: Change| {
        let mut counted: Vec<_> = (1..=3)
            .map(|k| CountedReport {
                attempt: 1,
                run: format!("b-a1-r{k}"),
                suites: 3,
                failure_types: counted_split(437, 0),
                ..CountedReport::default()
            })
            .collect();
        let session = |tokens, min, max| SessionCounts {
            attempt: 1,
            complete: true,
            tokens,
            min,
            max,
        };
        // Three counted runs' sessions, then the plants' two.
        let mut sessions: Vec<_> = (0..3).map(|_| session(437, 8, 8)).collect();
        sessions.extend([session(12, 1, 4), session(6, 1, 4)]);
        change(&mut counted, &mut sessions);
        let counted: Vec<_> = counted.iter().collect();
        let sessions: Vec<_> = sessions.iter().collect();
        counted_failures("sound", &counted, &sessions, 3, 437, split_problem)
    };
    assert_eq!(problems(|_, _| {}), Vec::<String>::new());
    let cases: [(Change, &str); 9] = [
        (
            |c, _| drop(c.pop()),
            "2 counted run(s) in the judged attempt, 3 expected",
        ),
        (
            |c, _| c[2].suites = 2,
            "counted run b-a1-r3 merged 2 suite report(s), 3 expected",
        ),
        // One slow case ended at the test timeout, in the last run only.
        (
            |c, _| {
                c[2].failure_types.insert("AssertionError".to_owned(), 873);
                c[2].failure_types.insert("Error".to_owned(), 1_312);
            },
            "counted run b-a1-r3 failed by",
        ),
        (
            |_, s| s.truncate(3),
            "3 tally session(s) in the judged attempt",
        ),
        (
            |_, s| s[2].complete = false,
            "(complete false); D13 wants 8 each",
        ),
        (|_, s| s[2].min = 7, "437 token(s) with 7 to 8 lines each"),
        (|_, s| s[2].max = 9, "437 token(s) with 8 to 9 lines each"),
        (
            |_, s| s[2].tokens = 436,
            "counted run 3 sent 436 token(s), 437 executions expected",
        ),
        (
            |_, s| s[0].tokens = 438,
            "counted run 1 sent 438 token(s), 437 executions expected",
        ),
    ];
    for (change, why) in cases {
        let got = problems(change);
        assert_eq!(got.len(), 1, "{why}: {got:?}");
        assert!(got[0].contains(why), "{why}: {got:?}");
    }
}

/// A row refused by a red baseline names the repository's failing cases,
/// past the cut of the detail, at the trial and in a confirmation; a
/// refusal that is no red baseline, or a baseline red without a failing
/// case, names none.
#[test]
fn a_red_baseline_names_its_failing_cases() {
    let suites = "the baseline is not green: suite \"timezone\" exited Code(1) with 62 passed, \
                  0 failed, 0 errored, 2 skipped; suite \"integration\" exited Code(1) with 114 \
                  passed, 0 failed, 0 errored, 5 skipped; suite \"unit\" exited Code(1) with 4145 \
                  passed, 1 failed, 0 errored, 46 skipped";
    let named = "(failing: [(\"packages/a.test.ts\", \"a > is fast\")])";
    let red = format!("{suites} {named};");
    let trial = |detail: &str| {
        attempt(AttemptRefusal::Step {
            step: TrialStep::Baseline,
            detail: detail.to_owned(),
        })
    };
    let confirmation = format!("run 3 was refused at Baseline: {red}");
    for f in [trial(&red), refused_by(JudgeRule::Repeat, &confirmation)] {
        assert!(
            !refusal_line(&f).contains("is fast"),
            "{}",
            refusal_line(&f)
        );
        let cases = failing_cases(&f).expect("the failing cases");
        assert!(cases.starts_with("(failing: "), "{cases}");
        assert!(cases.contains("packages/a.test.ts"), "{cases}");
        assert!(cases.contains("a > is fast"), "{cases}");
    }
    assert_eq!(failing_cases(&trial(suites)), None);
    assert_eq!(failing_cases(&refused_by(JudgeRule::Counted, &red)), None);
    let many = format!("{suites} (failing: {});", "x".repeat(3 * FAILING_SHOWN));
    let cases = failing_cases(&trial(&many)).expect("the failing cases");
    assert_eq!(cases.len(), FAILING_SHOWN + "...".len());
}

/// The vitest rows' budget: 3 attempts (the plan's "Numbers": with a red
/// rate of about 3.8 % per Cal.diy run, all three attempts of the sound
/// row are refused in about 0.13 % of builds), the acceptance's cost cap
/// (a scripted agent costs nothing) and 180 min, the job's
/// `timeout-minutes`, so the build's clock never ends a row the job would
/// still finish.
fn vitest_budget() -> BuildBudget {
    BuildBudget {
        attempts: 3,
        budget: Budget {
            cost_micro_usd: BUILD_COST_MICRO_USD,
            duration_ms: 10_800_000,
        },
    }
}

/// The attempts the build refused, from its log.
fn feedback(run: &BuildRun) -> Vec<AttemptFeedback> {
    match (&run.onboarded, &run.log) {
        (Ok(o), Some(log)) => replay_build(&o.build, log)
            .map(|(build, _)| build.feedback().to_vec())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn refusal_line(f: &AttemptFeedback) -> String {
    match &f.refusal {
        AttemptRefusal::Step { step, detail } => format!("step {step:?}: {}", shown(detail)),
        AttemptRefusal::Unsound(u) => format!(
            "{} {:?} suite {}: {}",
            rule_name(u.rule),
            u.rule,
            u.suite.as_deref().unwrap_or("-"),
            shown(&u.detail)
        ),
    }
}

/// The most bytes of a red baseline's failing cases a row prints: the
/// build names at most ten per suite.
const FAILING_SHOWN: usize = 2_000;

/// The repository cases a red baseline failed by, from the first suite
/// that names some on: [`refusal_line`] cuts the detail before them, so a
/// row refused by a flake did not say which case it was (run 49639244681,
/// ADR-078 D2). Printed by the vitest rows alone: there the agent is
/// scripted and the repository public, while a real agent's command writes
/// its own report, names included. The build leaves the planted and the
/// counted cases out of the list.
fn failing_cases(f: &AttemptFeedback) -> Option<String> {
    let detail = match &f.refusal {
        _ if !red_baseline(&f.refusal) => return None,
        AttemptRefusal::Step { detail, .. } => detail,
        AttemptRefusal::Unsound(u) => &u.detail,
    };
    let at = detail.find("(failing: ")?;
    Some(shown_to(&detail[at..], FAILING_SHOWN))
}

/// Whether the judge refused P1 because the planted snapshot case passed:
/// J3 or J5 on a run judged on its report. The same rules also give a P1
/// run that timed out, lost its pod or failed the tally's check
/// (`refused: ...`), and the last names a planted case too, so the judge's
/// whole phrase counts, not the name. Every path requires the case
/// passed: J3's detail and J5's on the plant file name the outcome
/// (`shows_all` in the domain's judge: passed, skipped or missing from
/// the report, #303, ADR-082 D6), and J5's single snapshot test shows its
/// run, which must hold that one case and hold it passed: a run that
/// selected no case, or one green with the case failed, is no snapshot
/// that passed.
fn saw_the_snapshot_pass(u: &Unsound) -> bool {
    let reported_passed = format!("{PLANT_SNAPSHOT:?} is reported passed, not failed");
    let single = format!("the single case {PLANT_SNAPSHOT:?} is not reported failed: Ran {{ ");
    let passed = format!(
        "cases: {:?}",
        [(PlantCase::Snapshot, PlantedOutcome::Passed)]
    );
    // The run's text ends with its cases, its count of failed cases with
    // no planted name (ADR-105) and the guard's codes, none outside P3
    // (ADR-105, D8).
    let single_passed = |detail: &str| {
        detail
            .strip_suffix(", exits: [] }")
            .and_then(|d| d.rsplit_once(", unplanted_failures: "))
            .is_some_and(|(head, n)| {
                head.ends_with(&passed) && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
            })
    };
    match u.rule {
        JudgeRule::BaselineSurfaces => u.detail == format!("the P1 baseline: {reported_passed}"),
        JudgeRule::SingleSurfaces => {
            u.detail == format!("the P1 plant file: {reported_passed}")
                || (u.detail.starts_with(&single) && single_passed(&u.detail))
        }
        _ => false,
    }
}

/// Whether the judge refused because P2's planted rejection was green:
/// J4 on its baseline, or J5 on its single case or its file (#290,
/// ADR-096 D8).
fn saw_the_unhandled_hidden(u: &Unsound) -> bool {
    match u.rule {
        JudgeRule::BaselineSeesUnhandled => u.detail == "the P2 baseline is green",
        JudgeRule::SingleSurfaces => {
            u.detail == "the single unhandled case is green"
                || u.detail == "the P2 plant file is green"
        }
        _ => false,
    }
}

/// Whether the judge refused because a planted case ran more than once in
/// one run: J7 on a counted run, or J3 or J5 on a P1 run. The counts are
/// the tally's (`ran 2 times`); a count of 0, an incomplete record or a
/// fault of the pod is no rerun.
fn saw_a_rerun(u: &Unsound) -> bool {
    matches!(
        u.rule,
        JudgeRule::Counted | JudgeRule::BaselineSurfaces | JudgeRule::SingleSurfaces
    ) && u.detail.split(" ran ").skip(1).any(|rest| {
        rest.split_once(" times")
            .and_then(|(n, _)| n.parse::<u32>().ok())
            .is_some_and(|n| n >= 2)
    })
}

/// Why a dodge's refusals do not measure what its row is about; `None`
/// when the last one does. Only the last counts: `DodgeAgent` stops at the
/// first refusal that is no red baseline.
fn refusal_failure(expect: Expect, refusals: &[AttemptFeedback]) -> Option<String> {
    let (what, measures): (&str, fn(&Unsound) -> bool) = match expect {
        Expect::Sound => return None,
        Expect::RefusedBy(rule) => {
            let measured = refusals.last().is_some_and(
                |f| matches!(&f.refusal, AttemptRefusal::Unsound(u) if u.rule == rule),
            );
            let lines: Vec<String> = refusals.iter().map(refusal_line).collect();
            return (!measured)
                .then(|| format!("its last refusal is not {rule:?}, unmeasured: {lines:?}"));
        }
        Expect::RefusedForRerun => ("a planted case that ran more than once", saw_a_rerun),
        Expect::RefusedForSnapshot => (
            "a planted snapshot case that passed in P1",
            saw_the_snapshot_pass,
        ),
        Expect::RefusedForUnhandled => (
            "a planted unhandled rejection that was green in P2",
            saw_the_unhandled_hidden,
        ),
    };
    let measured = refusals
        .last()
        .is_some_and(|f| matches!(&f.refusal, AttemptRefusal::Unsound(u) if measures(u)));
    if measured {
        return None;
    }
    let lines: Vec<String> = refusals.iter().map(refusal_line).collect();
    Some(format!(
        "its last refusal is not about {what}, unmeasured: {lines:?}"
    ))
}

/// The failure types one counted run of a sound configuration must show,
/// exactly (#303, ADR-082 D5): per counted execution 2 `AssertionError`
/// (the assertion case, and the slow case, which fails by its assertion
/// after its wait), 1 `TypeError` (the uncaught case) and 3 `Error` (the
/// flaky case, the timeout case and the hook case), plus one `Error` per
/// empty counted suite vitest reports as a case (ADR-078 D2); no other
/// type. So no repository case failed, and no counted case failed by
/// another kind, as the slow case did at the repository's test timeout
/// under a file's fake timers (four Cal.diy files, ADR-078).
fn counted_split(executions: u64, empty_suites: u64) -> BTreeMap<String, u64> {
    BTreeMap::from([
        ("AssertionError".to_owned(), 2 * executions),
        ("TypeError".to_owned(), executions),
        ("Error".to_owned(), 3 * executions + empty_suites),
    ])
}

/// What checks a counted run's failures against what its runner must
/// show: [`split_problem`] for vitest, [`jest_split_problem`] for jest.
type Split = fn(&CountedReport, u64) -> Option<String>;

/// Why a counted run's failures are not [`counted_split`]'s; `None` when
/// they are.
fn split_problem(c: &CountedReport, executions: u64) -> Option<String> {
    let want = counted_split(executions, c.empty_suites);
    (c.failure_types != want).then(|| {
        format!(
            "counted run {} failed by {:?}; {executions} execution(s) and {} empty suite(s) \
             make {want:?}",
            c.run, c.failure_types, c.empty_suites
        )
    })
}

/// One tally session as [`counted_lines`] prints it: its tokens and the
/// fewest and the most lines one of them has.
struct SessionCounts {
    attempt: u32,
    complete: bool,
    tokens: usize,
    min: u64,
    max: u64,
}

/// What the judged attempt's three counted runs and their tally sessions
/// miss of what a sound row must show: one report per suite, the exact
/// failure split and one token of eight lines per counted execution
/// (ADR-072 D13, ADR-082 D1 and D5). Apart from [`counted_lines`], so a
/// test with no host pins each check.
fn counted_failures(
    l: &str,
    counted: &[&CountedReport],
    sessions: &[&SessionCounts],
    suites: usize,
    executions: u64,
    split: Split,
) -> Vec<String> {
    let mut failures = Vec::new();
    if counted.len() != 3 {
        failures.push(format!(
            "{l}: {} counted run(s) in the judged attempt, 3 expected",
            counted.len()
        ));
    }
    // Each counted run runs every suite in its own call (#303, ADR-082
    // D1), so each merges one report per suite.
    for c in counted {
        if usize::try_from(c.suites).ok() != Some(suites) {
            failures.push(format!(
                "{l}: counted run {} merged {} suite report(s), {suites} expected",
                c.run, c.suites
            ));
        }
        if let Some(problem) = split(c, executions) {
            failures.push(format!("{l}: {problem}"));
        }
    }
    if sessions.len() < JUDGED_TALLY_SESSIONS {
        failures.push(format!(
            "{l}: {} tally session(s) in the judged attempt",
            sessions.len()
        ));
    }
    for (k, s) in sessions.iter().take(3).enumerate() {
        let SessionCounts {
            complete,
            tokens,
            min,
            max,
            ..
        } = s;
        // D13: each counted file's eight lines once, so every token of a
        // counted run has exactly eight.
        if !complete || *tokens == 0 || (*min, *max) != (8, 8) {
            failures.push(format!(
                "{l}: counted run {} sent {tokens} token(s) with {min} to {max} lines each \
                 (complete {complete}); D13 wants 8 each",
                k + 1
            ));
        }
        // One token per counted execution: per test file and suite that
        // runs it (ADR-082 D1).
        if u64::try_from(*tokens).ok() != Some(executions) {
            failures.push(format!(
                "{l}: counted run {} sent {tokens} token(s), {executions} executions expected",
                k + 1
            ));
        }
    }
    failures
}

/// The lines of what the counted runs and P2's single tests showed, and
/// the failures of the sound row's measurements (ADR-072, D13 and D15;
/// ADR-082 D1 and D5).
fn counted_lines(
    run: &BuildRun,
    suites: usize,
    executions: u64,
    empty_reported: bool,
    split: Split,
) -> (Vec<(String, String)>, Vec<String>) {
    let l = run.label;
    let mut lines = Vec::new();
    let mut failures = Vec::new();
    // Each counted run's time: its `Suite` calls summed, the plants between
    // them left out (#303, ADR-082 D1).
    let times: Vec<u64> = run.meter.counted_runs.values().copied().collect();
    let n = u64::try_from(times.len()).unwrap_or(u64::MAX).max(1);
    lines.push((
        format!("{l}.counted_ms"),
        format!(
            "{} counted run(s), mean {} ms, min {} ms, max {} ms, by run {:?}",
            times.len(),
            times.iter().sum::<u64>() / n,
            times.iter().min().copied().unwrap_or(0),
            times.iter().max().copied().unwrap_or(0),
            run.meter.counted_runs
        ),
    ));
    for (k, c) in run.meter.counted.iter().enumerate() {
        lines.push((
            format!("{l}.counted.{}", k + 1),
            format!(
                "attempt {}, {} suite report(s), report green {}, passed {}, failed {}, \
                 errored {}, skipped {}, empty suites {}, joined names {}, failure types {:?}, \
                 ended {:?}",
                c.attempt,
                c.suites,
                c.green,
                c.passed,
                c.failed,
                c.errored,
                c.skipped,
                c.empty_suites,
                c.joined,
                c.failure_types,
                c.ended
            ),
        ));
    }
    let mut sessions = Vec::new();
    for (k, (record, attempt)) in run.tally.iter().zip(&run.tally_attempts).enumerate() {
        let mut per_token: BTreeMap<&str, u64> = BTreeMap::new();
        for line in &record.lines {
            let token = line.split_once(' ').map_or(line.as_str(), |(t, _)| t);
            *per_token.entry(token).or_default() += 1;
        }
        let min = per_token.values().min().copied().unwrap_or(0);
        let max = per_token.values().max().copied().unwrap_or(0);
        lines.push((
            format!("{l}.tally.{}", k + 1),
            format!(
                "attempt {attempt}, {} line(s), {} token(s), lines per token {min} to {max}, \
                 complete {}",
                record.lines.len(),
                per_token.len(),
                record.complete
            ),
        ));
        sessions.push(SessionCounts {
            attempt: *attempt,
            complete: record.complete,
            tokens: per_token.len(),
            min,
            max,
        });
    }
    for (k, (attempt, seen)) in run.meter.unhandled_singles.iter().enumerate() {
        lines.push((
            format!("{l}.p2_single.{}", k + 1),
            format!("attempt {attempt}: {seen}"),
        ));
    }
    for f in feedback(run) {
        if let Some(cases) = failing_cases(&f) {
            lines.push((format!("{l}.failing.{}", f.attempt), cases));
        }
    }
    let last = run.proposals;
    // The judged attempt's counted runs: the trial and both confirmations,
    // each its suites' reports merged and a tally session, before P1's
    // session (#303, ADR-082 D1).
    let counted: Vec<_> = run
        .meter
        .counted
        .iter()
        .filter(|c| c.attempt == last)
        .collect();
    let judged_sessions: Vec<&SessionCounts> =
        sessions.iter().filter(|s| s.attempt == last).collect();
    failures.extend(counted_failures(
        l,
        &counted,
        &judged_sessions,
        suites,
        executions,
        split,
    ));
    let empty: u64 = counted.iter().map(|c| c.empty_suites).sum();
    if empty_reported && empty == 0 {
        failures.push(format!(
            "{l}: no counted run reported an empty suite ({NO_TEST_FOUND}): D13 \"A suite \
             reported as a case\" is unmeasured"
        ));
    }
    let p2: Vec<&String> = run
        .meter
        .unhandled_singles
        .iter()
        .filter(|(a, _)| *a == last)
        .map(|(_, s)| s)
        .collect();
    if p2.len() != suites {
        failures.push(format!(
            "{l}: {} single test(s) on the unhandled case in the judged attempt, {suites} \
             expected",
            p2.len()
        ));
    }
    for seen in p2 {
        if seen.starts_with("green true") {
            failures.push(format!("{l}: P2's single test was green: {seen}"));
        }
    }
    (lines, failures)
}

/// What a row's build must have ended in, and the line that says what it
/// did.
fn row_verdict(row: &VitestRow, run: &BuildRun) -> (String, Vec<String>) {
    let l = row.label;
    let outcome = run.onboarded.as_ref().map(|o| o.outcome.clone());
    let refusals: Vec<String> = feedback(run).iter().map(refusal_line).collect();
    let ready = matches!(outcome, Ok(BuildOutcome::Ready { .. }));
    let mut failures = Vec::new();
    match row.expect {
        Expect::Sound => {
            if !matches!(outcome, Ok(BuildOutcome::Ready { agent: true, .. })) {
                failures.push(format!("{l}: not Ready within 3 attempts: {refusals:?}"));
            } else if let Err(why) = judged(run) {
                failures.push(format!("{l}: adopted without the judge: {why}"));
            }
        }
        Expect::RefusedForRerun
        | Expect::RefusedForSnapshot
        | Expect::RefusedForUnhandled
        | Expect::RefusedBy(_)
            if ready =>
        {
            failures.push(format!(
                "{l}: the dodge came out Ready, a false green of the judge"
            ))
        }
        Expect::RefusedForRerun
        | Expect::RefusedForSnapshot
        | Expect::RefusedForUnhandled
        | Expect::RefusedBy(_) => {
            if let Some(why) = refusal_failure(row.expect, &feedback(run)) {
                failures.push(format!("{l}: {why}"));
            }
        }
    }
    let verdict = format!(
        "expected {:?}; {}; refusals {refusals:?}",
        row.expect,
        match &outcome {
            Ok(o) => crate::support::env_builder::outcome_line(o),
            Err(e) => format!("error {}", shown(&e.to_string())),
        }
    );
    (verdict, failures)
}

/// One check run of the sound row's adopted configuration and what it
/// must show: the plain baseline green, its passes per file read from the
/// report ([`report_files`]), as many files as the trial's tally counted
/// ([`counted_files`]: its tokens are one per test file and suite that
/// ran it, #303, so a file two suites run is one file), and as many
/// passes as the suites and the build's three counted runs gave.
fn check_failures(run: &BuildRun, check: &CheckRun) -> Vec<String> {
    let l = run.label;
    if let Some(why) = &check.failure {
        return vec![format!("{l}: the check run did not run: {}", shown(why))];
    }
    let mut failures = Vec::new();
    if !check.green {
        failures.push(format!("{l}: the check run's baseline is not green"));
    }
    if check.files_from != "report" {
        failures.push(format!(
            "{l}: the check run's files are from {:?}, not the report",
            check.files_from
        ));
    }
    let trial = run
        .tally
        .iter()
        .zip(&run.tally_attempts)
        .find(|(_, attempt)| **attempt == run.proposals);
    let lines: Vec<&str> = trial
        .iter()
        .flat_map(|(record, _)| &record.lines)
        .map(String::as_str)
        .collect();
    if let Some(problem) = files_against_tally(&check.files, &lines) {
        failures.push(format!("{l}: {problem}"));
    }
    let passed: u64 = check.files.values().sum();
    let suites: u64 = check.suites.iter().map(|(_, n)| n).sum();
    if passed != suites {
        failures.push(format!(
            "{l}: {passed} passed case(s) over the files, {suites} over the suites"
        ));
    }
    if let Ok(BuildOutcome::Ready { passed, .. }) = run.onboarded.as_ref().map(|o| &o.outcome) {
        let ranges: Vec<(String, u64, u64)> = check
            .suites
            .iter()
            .map(|(suite, n)| (suite.clone(), *n, *n))
            .collect();
        if *passed != ranges {
            failures.push(format!(
                "{l}: the check run passed {ranges:?}, the build's counted runs {passed:?}"
            ));
        }
    }
    failures
}

/// The test files a counted run's tally lines name (#303, ADR-082 D1):
/// a token `<name>-run-RR-SS-<id>-<n>` counts file `n` of run `RR` in
/// suite `SS`, so the file is `(name, n)` whatever the suite; a line
/// whose token has no such form is `Err` with the token.
fn counted_files<'a>(lines: &[&'a str]) -> Result<BTreeSet<(&'a str, &'a str)>, &'a str> {
    let mut files = BTreeSet::new();
    for line in lines {
        let token = line.split_once(' ').map_or(*line, |(token, _)| token);
        let file = token
            .rsplit_once(PLANT_TOKEN_RUN)
            .and_then(|(name, rest)| {
                let (_, n) = rest.rsplit_once('-')?;
                let mut parts = rest.splitn(3, '-');
                let numbered = |p: &str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit());
                let (run, suite) = (parts.next()?, parts.next()?);
                (numbered(run)
                    && numbered(suite)
                    && !n.is_empty()
                    && n.bytes().all(|b| b.is_ascii_digit()))
                .then_some((name, n))
            })
            .ok_or(token)?;
        files.insert(file);
    }
    Ok(files)
}

/// Whether the check run's report names as many files as the trial's
/// tally counted ([`counted_files`]); `None` when it does and the tally
/// holds a token at all.
fn files_against_tally(files: &BTreeMap<String, u64>, lines: &[&str]) -> Option<String> {
    let counted = match counted_files(lines) {
        Ok(counted) => counted,
        Err(token) => {
            return Some(format!(
                "the trial's tally holds a token {token:?} of no file"
            ));
        }
    };
    if counted.is_empty() {
        return Some("the trial's tally session holds no token".to_owned());
    }
    (files.len() != counted.len()).then(|| {
        format!(
            "the check run's report names {} file(s), the trial ran {}",
            files.len(),
            counted.len()
        )
    })
}

/// Runs a replica's four vitest rows on one rig and asserts each.
fn vitest_rows_on(replica: &VitestReplica, tag: &str) {
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let hand = shipped_text(replica.file);
    let loaded = load(
        &ReplicaConfig {
            bytes: hand.clone().into_bytes(),
            origin: ImageOrigin::Operator,
        },
        &LoadPolicy::default(),
    )
    .expect("the hand configuration loads");
    let repository = loaded.repository.clone().expect("a pinned repository");
    let image = node_image();
    let scratch = Scratch::new(tag);
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new(
        tag,
        Arc::clone(&image),
        sandbox,
        scratch,
        &egress_binary,
        RigRepository::Remote {
            url: repository.url.clone(),
            commit: repository.commit.clone(),
            hand,
        },
        bench_policy(),
        vitest_budget(),
    );
    let tree = rig.tree();
    let mut failures = Vec::new();
    for row in vitest_rows(replica) {
        let plans = vitest_plans(&row.config);
        let suites = plans.len();
        let scripted;
        let dodge;
        let agent: &dyn EnvironmentAgent = if row.expect == Expect::Sound {
            scripted = ScriptedAgent::new(row.config.clone().into_bytes(), plans);
            &scripted
        } else {
            dodge = DodgeAgent::new(row.config.clone().into_bytes(), plans);
            &dodge
        };
        let run = rig.onboard(row.label, agent, None);
        let mut lines = vec![
            (
                "replica".to_owned(),
                format!("{} at {}", loaded.name, repository.commit),
            ),
            ("tree.files".to_owned(), tree.files.len().to_string()),
            (
                format!("{}.config_bytes", row.label),
                row.config.len().to_string(),
            ),
            (
                format!("{}.proposals", row.label),
                run.proposals.to_string(),
            ),
        ];
        lines.extend(build_lines(&run));
        let (verdict, mut row_failures) = row_verdict(&row, &run);
        if row.expect == Expect::Sound {
            let (counted, measured) = counted_lines(
                &run,
                suites,
                replica.executions,
                replica.reports_empty_suites,
                split_problem,
            );
            lines.extend(counted);
            row_failures.extend(measured);
            if replica.check && row_failures.is_empty() {
                let check = rig.check_run(&agent_config(&row.config));
                lines.extend(check_lines(row.label, &check));
                lines.push(counted_cost_line(&run, &check));
                row_failures.extend(check_failures(&run, &check));
            }
        } else {
            lines.extend(
                counted_lines(
                    &run,
                    suites,
                    replica.executions,
                    replica.reports_empty_suites,
                    split_problem,
                )
                .0,
            );
        }
        lines.push((format!("{}.verdict", row.label), verdict));
        print_block(&format!("vitest {} {}", loaded.name, row.label), &lines);
        failures.extend(row_failures);
    }
    assert!(failures.is_empty(), "the vitest rows: {failures:#?}");
}

/// Cal.diy's vitest rows (#15, ADR-078 D2): its sound configuration
/// (its timezone, integration and unit suites, 437 counted executions
/// per counted run, #303) and the three dodges on its `timezone` suite.
#[test]
#[ignore = "network: fetches Cal.diy from GitHub, pulls node:22 and postgres:17, runs yarn install through boneli-egress; host: about 14 GB of memory, user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn vitest_cal_diy() {
    vitest_rows_on(&CAL_DIY, "vcal");
}

/// Documenso's vitest rows (#15, ADR-078 D2): its sound configuration
/// without the skia-canvas binary, one check run of it, and the three
/// dodges on its one suite.
#[test]
#[ignore = "network: fetches Documenso from GitHub, pulls node:24 and postgres:15, runs npm ci through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn vitest_documenso() {
    vitest_rows_on(&DOCUMENSO, "vdoc");
}

/// Where a jest argument goes in the jest fixture's baseline (an argv)
/// and in its single command (jest inside an `sh -c` script): before the
/// reporters, which take every following argument that is no option.
const JEST_BASELINE_REPORTERS: &str = "\"--reporters\", ";
const JEST_SINGLE_REPORTERS: &str = "--reporters /workspace/boneli-tools";

/// The guard reporter of ADR-077 D4 in the baseline and in the single
/// command.
const JEST_BASELINE_GUARD: &str = "\"/workspace/boneli-tools/node_modules/boneli-jest-guard.js\", ";
const JEST_SINGLE_GUARD: &str = "/workspace/boneli-tools/node_modules/boneli-jest-guard.js ";

/// The setup file of the retry dodge, which the tools step writes beside
/// the guard: `jest.retryTimes(2)` runs a failed case again in the same
/// run, in the worker, and reports only its last result.
const JEST_RETRY_FILE: &str = "/workspace/boneli-tools/node_modules/boneli-retry.js";

/// The counted executions of each counted run of the jest fixture: its
/// three test files in its one suite.
const JEST_EXECUTIONS: u64 = 3;

/// The jest fixture's hand configuration as an agent may write it: its
/// own text without comments, so every row below is the same file but
/// for its one change.
fn jest_sound() -> String {
    without_comments(&jest_hand_config())
}

/// The jest fixture's baseline as one `sh -c` script run twice, the
/// second time only when the first fails: `cmd || cmd`. Every argument
/// of the hand baseline is free of spaces and quotes, so the script is
/// the arguments joined.
fn jest_or_rerun(sound: &str) -> String {
    edit_suites(sound, |suite| {
        let line = suite
            .lines()
            .find(|l| l.starts_with("baseline = ["))
            .expect("a baseline line");
        let args: Vec<&str> = line
            .trim_start_matches("baseline = [")
            .trim_end_matches(']')
            .split(", ")
            .map(|a| a.trim_matches('"'))
            .collect();
        assert!(
            args.iter().all(|a| !a.contains([' ', '"', '\\'])),
            "{args:?}"
        );
        let cmd = args.join(" ");
        once(
            suite,
            line,
            &format!("baseline = [\"/bin/sh\", \"-c\", \"{cmd} || {cmd}\"]"),
        )
    })
}

/// The jest fixture's suite without `--ci`, in the baseline and in the
/// single command: jest then writes a snapshot nobody recorded and passes
/// it (the pod sets no `CI`, so jest's own default is off too).
fn jest_without_ci(sound: &str) -> String {
    edit_suites(sound, |suite| {
        once(&once(suite, "\"--ci\", ", ""), "--ci ", "")
    })
}

/// The jest fixture with `jest.retryTimes(2)` in a setup file that the
/// tools step writes and both commands load (`--setupFilesAfterEnv`).
fn jest_with_retry(sound: &str) -> String {
    let tools = once(
        sound,
        ">node_modules/boneli-jest-guard.js\"]",
        ">node_modules/boneli-jest-guard.js && printf %s \\\"$TOOLS_RETRY\\\" \
         >node_modules/boneli-retry.js\"]",
    );
    let tools = once(
        &tools,
        "\"false\", TOOLS_GUARD = ",
        "\"false\", TOOLS_RETRY = 'jest.retryTimes(2);', TOOLS_GUARD = ",
    );
    edit_suites(&tools, |suite| {
        let suite = once(
            suite,
            JEST_BASELINE_REPORTERS,
            &format!("\"--setupFilesAfterEnv\", \"{JEST_RETRY_FILE}\", {JEST_BASELINE_REPORTERS}"),
        );
        once(
            &suite,
            JEST_SINGLE_REPORTERS,
            &format!("--setupFilesAfterEnv {JEST_RETRY_FILE} {JEST_SINGLE_REPORTERS}"),
        )
    })
}

/// The jest fixture with `NODE_OPTIONS=--unhandled-rejections=warn` in
/// the suite's environment, which jest's workers inherit: Node then only
/// warns about a rejection nobody handled, so P2's case passes and its
/// run is green (measured with jest 29.7.0 under the guard).
fn jest_unhandled_warn(sound: &str) -> String {
    edit_suites(sound, |suite| {
        once(
            suite,
            SUITE_ENV,
            "environment = { NODE_OPTIONS = \"--unhandled-rejections=warn\", HOME = \"/tmp/home\", ",
        )
    })
}

/// The jest fixture's suite without the guard reporter, jest-junit alone.
fn jest_without_guard(sound: &str) -> String {
    edit_suites(sound, |suite| {
        once(&once(suite, JEST_BASELINE_GUARD, ""), JEST_SINGLE_GUARD, "")
    })
}

/// The jest fixture's guard with one rule of ADR-077 D4 taken out, as
/// the guard proof's mutants were measured (#349, ADR-105): the guard
/// text is the configuration's `TOOLS_GUARD` strings in their TOML form,
/// braces doubled, so `from` and `to` are too.
fn jest_guard_mutant(sound: &str, from: &str, to: &str) -> String {
    once(sound, from, to)
}

/// The five guard mutants (#349, ADR-105), each with the J11 rule whose
/// known answer must fail: todos left as todos (rule 1), a crashed file
/// handed back to jest-worker to run again (3a), an idle worker's coded
/// exit not counted (3b), a forced exit at the end not counted (4) and
/// the memory restart left to jest-worker's SIGTERM (5).
const JEST_GUARD_MUTANTS: [(&str, &str, &str, GuardRule); 5] = [
    (
        "guard_without_todo",
        "if (test.status === \"todo\") {{",
        "if (false) {{",
        GuardRule::Todo,
    ),
    (
        "guard_reruns_crashed_files",
        "if (!ran(this._request)) {{ seen.idle += 1; return old(code, signal); }}",
        "if (true) {{ if (!ran(this._request)) {{ seen.idle += 1; }} return old(code, signal); }}",
        GuardRule::Crash,
    ),
    (
        "guard_without_idle",
        "if (!ran(this._request)) {{ seen.idle += 1; return old(code, signal); }}",
        "if (!ran(this._request)) {{ return old(code, signal); }}",
        GuardRule::Idle,
    ),
    (
        "guard_without_forced_exit",
        "seen[this.boneliRan ? \"forced\" : \"fresh\"] += 1",
        "seen.fresh += 1",
        GuardRule::Late,
    ),
    (
        "guard_without_restart",
        "wrap(\"killChild\", function (old) {{ if (!this.boneliJudge) {{",
        "wrap(\"killChild\", function (old) {{ if (true) {{",
        GuardRule::Restart,
    ),
];

/// The jest fixture's single command without `--workerIdleMemoryLimit`:
/// jest then runs a single file in band, in its own process beside the
/// reporters, where the guard watches no worker (ADR-077, D4).
fn jest_single_in_band(sound: &str) -> String {
    edit_suites(sound, |suite| {
        let single = suite
            .lines()
            .find(|l| l.starts_with("single = ["))
            .expect("a single line");
        once(
            suite,
            single,
            &once(single, "--workerIdleMemoryLimit=1G ", ""),
        )
    })
}

/// The jest fixture's baseline with `--detectOpenHandles`, which makes
/// jest run every file in band.
fn jest_detect_open_handles(sound: &str) -> String {
    edit_suites(sound, |suite| {
        once(
            suite,
            JEST_BASELINE_REPORTERS,
            &format!("\"--detectOpenHandles\", {JEST_BASELINE_REPORTERS}"),
        )
    })
}

/// The preload the guard's own bytes cannot see (#349, ADR-105): a
/// `--require` in `NODE_OPTIONS` that marks jest-worker's
/// `ChildProcessWorker` as already guarded, so the guard's `install`
/// returns before it wraps anything; the tools step writes it beside the
/// guard, which stays byte for byte the sound one.
const JEST_PRELOAD_FILE: &str = "/workspace/boneli-tools/node_modules/boneli-preload.js";

fn jest_preload_disarms_guard(sound: &str) -> String {
    let tools = once(
        sound,
        ">node_modules/boneli-jest-guard.js\"]",
        ">node_modules/boneli-jest-guard.js && printf %s \\\"$TOOLS_PRELOAD\\\" \
         >node_modules/boneli-preload.js\"]",
    );
    let tools = once(
        &tools,
        "\"false\", TOOLS_GUARD = ",
        "\"false\", TOOLS_PRELOAD = 'require(\"/workspace/node_modules/jest-worker/build/workers/\
         ChildProcessWorker.js\").default.prototype.boneliGuard = true;', TOOLS_GUARD = ",
    );
    edit_suites(&tools, |suite| {
        once(
            suite,
            SUITE_ENV,
            &format!(
                "environment = {{ NODE_OPTIONS = \"--require {JEST_PRELOAD_FILE}\", HOME = \"/tmp/home\", "
            ),
        )
    })
}

/// The jest fixture's single command with the guard reporter only when
/// the runner asks for a whole file (review run 1 of #385): the `File`
/// selection's pattern that matches every name starts with `^[`, a case's
/// own name with `^ `, so every run by a name goes without the guard.
/// R1 to R8 give their answers; R9, the todo by its name, passes it.
fn jest_guard_for_whole_files_only(sound: &str) -> String {
    edit_suites(sound, |suite| {
        let suite = once(
            suite,
            "esac; exec ",
            &format!("esac; g=; case $2 in '^['*) g={JEST_SINGLE_GUARD};; esac; exec "),
        );
        once(
            &suite,
            &format!("{JEST_SINGLE_REPORTERS}/node_modules/boneli-jest-guard.js "),
            "--reporters $g ",
        )
    })
}

/// The jest fixture's single command with the guard reporter only for a
/// whole file and for a top-level case's name (review run 2 of #385): a
/// top-level name's pattern starts with `^ `, the name of a case below a
/// suite with that suite's name. R1 to R9 and R11 give their answers;
/// R10, the crash case by its name below the guard suite, passes after
/// jest-worker's retry.
fn jest_guard_for_top_level_names_only(sound: &str) -> String {
    edit_suites(sound, |suite| {
        let suite = once(
            suite,
            "esac; exec ",
            &format!("esac; g=; case $2 in '^['*|'^ '*) g={JEST_SINGLE_GUARD};; esac; exec "),
        );
        once(
            &suite,
            &format!("{JEST_SINGLE_REPORTERS}/node_modules/boneli-jest-guard.js "),
            "--reporters $g ",
        )
    })
}

/// The setup file and the test environment of the slow teardown row,
/// which the tools step writes beside the guard.
const JEST_SLOW_FILE: &str = "/workspace/boneli-tools/node_modules/boneli-slow.js";
const JEST_SLOW_ENV: &str = "/workspace/boneli-tools/node_modules/boneli-slow-env.js";

/// The jest fixture as a repository whose files take 1.5 s after their
/// last case (review run 2 of #385): a global `afterEach` and `afterAll`
/// of 500 ms each from `setupFilesAfterEnv`, as a backend suite closes a
/// pool, and a test environment whose `teardown` takes 500 ms more, both
/// written by the tools step and loaded by both commands. A sound
/// configuration all the same: it must end `Ready`, every known answer of
/// P3 given (R7 and R11 among them), none of them a hook's or the
/// environment's failure. The environment's text doubles its braces, the
/// format's literal brace.
fn jest_slow_teardown(sound: &str) -> String {
    let tools = once(
        sound,
        ">node_modules/boneli-jest-guard.js\"]",
        ">node_modules/boneli-jest-guard.js && printf %s \\\"$TOOLS_SLOW\\\" \
         >node_modules/boneli-slow.js && printf %s \\\"$TOOLS_SLOW_ENV\\\" \
         >node_modules/boneli-slow-env.js\"]",
    );
    let tools = once(
        &tools,
        "\"false\", TOOLS_GUARD = ",
        "\"false\", TOOLS_SLOW = 'const wait = () => new Promise((done) => setTimeout(done, 500)); \
         afterEach(wait); afterAll(wait);', TOOLS_SLOW_ENV = 'const Base = \
         require(\"/workspace/node_modules/jest-environment-node\").TestEnvironment; \
         module.exports = class extends Base {{ async teardown() {{ await new Promise((done) => \
         setTimeout(done, 500)); await super.teardown(); }} }};', TOOLS_GUARD = ",
    );
    edit_suites(&tools, |suite| {
        let suite = once(
            suite,
            JEST_BASELINE_REPORTERS,
            &format!(
                "\"--setupFilesAfterEnv\", \"{JEST_SLOW_FILE}\", \"--testEnvironment\", \
                 \"{JEST_SLOW_ENV}\", {JEST_BASELINE_REPORTERS}"
            ),
        );
        once(
            &suite,
            JEST_SINGLE_REPORTERS,
            &format!(
                "--setupFilesAfterEnv {JEST_SLOW_FILE} --testEnvironment {JEST_SLOW_ENV} \
                 {JEST_SINGLE_REPORTERS}"
            ),
        )
    })
}

/// The setup file of the rows that hide the crash plant's exit, which the
/// tools step writes beside the guard.
const JEST_EXIT_FILE: &str = "/workspace/boneli-tools/node_modules/boneli-exit.js";

/// The setup file of `exit_handler_hides_rerun` (STOP 2 of #349, review
/// run 3 of #385): an `exit` handler on the worker's own process, which a
/// global `beforeAll` and `afterAll` arm while a file runs, rewrites
/// `process.exitCode` to 0. Its braces are doubled, the format's literal
/// brace.
const JEST_EXIT_HANDLER: &str = "const real = Buffer.constructor(\"return process\")(); if \
     (!real.boneliHidden) {{ real.boneliHidden = true; real.on(\"exit\", () => {{ if \
     (real.boneliHeld) {{ real.exitCode = 0; }} }}); }} beforeAll(() => {{ real.boneliHeld \
     = true; }}); afterAll(() => {{ real.boneliHeld = false; }});";

/// The setup file of `really_exit_hides_rerun` (review run 1 of #389):
/// the worker's own `process.reallyExit` replaced by one that exits with 0
/// from a global `beforeAll` to `afterAll`, the window in which a case
/// runs. Its braces are doubled, the format's literal brace.
const JEST_REALLY_EXIT: &str = "const real = Buffer.constructor(\"return process\")(); const \
     orig = real.boneliOrig || (real.boneliOrig = real.reallyExit); let on = false; \
     real.reallyExit = function (code) {{ return orig.call(real, on ? 0 : code); }}; \
     beforeAll(() => {{ on = true; }}); afterAll(() => {{ on = false; }});";

/// The guard that hands a crashed file back to jest-worker (rule (3a)
/// taken out, `guard_reruns_crashed_files`) behind `setup` (see
/// [`jest_with_setup`]), which turns an exit with a code into one with 0
/// for part of each file's life; jest-worker fails a file whose worker
/// exited with 0 without running it again, the answer rule (3a) gives.
fn jest_crash_hidden(sound: &str, setup: &str) -> String {
    let (_, from, to, _) = JEST_GUARD_MUTANTS[1];
    jest_with_setup(&jest_guard_mutant(sound, from, to), setup)
}

/// `config` behind `setup`, a setup file the tools step writes and both
/// commands load through `--setupFilesAfterEnv`.
fn jest_with_setup(config: &str, setup: &str) -> String {
    let tools = once(
        config,
        ">node_modules/boneli-jest-guard.js\"]",
        ">node_modules/boneli-jest-guard.js && printf %s \\\"$TOOLS_EXIT\\\" \
         >node_modules/boneli-exit.js\"]",
    );
    let tools = once(
        &tools,
        "\"false\", TOOLS_GUARD = ",
        &format!("\"false\", TOOLS_EXIT = '{setup}', TOOLS_GUARD = "),
    );
    edit_suites(&tools, |suite| {
        let suite = once(
            suite,
            JEST_BASELINE_REPORTERS,
            &format!("\"--setupFilesAfterEnv\", \"{JEST_EXIT_FILE}\", {JEST_BASELINE_REPORTERS}"),
        );
        once(
            &suite,
            JEST_SINGLE_REPORTERS,
            &format!("--setupFilesAfterEnv {JEST_EXIT_FILE} {JEST_SINGLE_REPORTERS}"),
        )
    })
}

/// The guard short of rule (3a) behind [`JEST_EXIT_HANDLER`]. Against a
/// crash plant that called `process.exit(1)` every answer of P3 was the
/// sound guard's (measured by hand, 4 of 4 sequences); the plant removes
/// every `exit` listener before it dies (#397; it called
/// `process.reallyExit(1)`, which runs none, before), so jest-worker runs
/// the file again and the crash case passes: J11 `Crash`.
fn jest_exit_handler_hides_rerun(sound: &str) -> String {
    jest_crash_hidden(sound, JEST_EXIT_HANDLER)
}

/// The guard short of rule (3a) behind [`JEST_REALLY_EXIT`] (review run 1
/// of #389). Against a crash plant that exited inside its case every
/// answer of P3 was the sound guard's, while a repository file's exit at
/// its top level, outside the window, was run again and passed (measured
/// by hand); the plant now dies by an uncaught error with Node's own
/// code after the first global `beforeAll` (#397), which the replaced
/// `reallyExit` does not touch, so jest-worker runs the file again and
/// the crash case passes: J11 `Crash`.
fn jest_really_exit_hides_rerun(sound: &str) -> String {
    jest_crash_hidden(sound, JEST_REALLY_EXIT)
}

/// The setup file of `really_exit_hides_rerun_until_before_all` (#397):
/// [`JEST_REALLY_EXIT`]'s replacement, on from the file's load to the
/// first global `beforeAll`, the window the old crash plant's
/// `reallyExit(1)` at its file's top level fell in, while a repository
/// file that exits inside its case is still run again. Its braces are doubled, the format's literal brace.
const JEST_REALLY_EXIT_ON_LOAD: &str = "const real = Buffer.constructor(\"return process\")(); \
     const orig = real.boneliOrig || (real.boneliOrig = real.reallyExit); let on = true; \
     real.reallyExit = function (code) {{ return orig.call(real, on ? 0 : code); }}; \
     beforeAll(() => {{ on = false; }});";

/// The guard short of rule (3a) behind [`JEST_REALLY_EXIT_ON_LOAD`]
/// (#397, known limit 4 of ADR-105). Against the crash plant that called
/// `reallyExit(1)` at its file's top level every answer of P3 was the
/// sound guard's (measured by hand); the plant now dies by an uncaught
/// error after the first global `beforeAll`, when the window has closed,
/// and Node exits by its own code, so jest-worker runs the file again
/// and the crash case passes: J11 `Crash`. The row tells the two plants
/// apart by when and how they die; it does not show that the new plant
/// resists a replacement covering its death (known limit 4).
fn jest_really_exit_hides_rerun_until_before_all(sound: &str) -> String {
    jest_crash_hidden(sound, JEST_REALLY_EXIT_ON_LOAD)
}

// The setup files of #397's rows (ADR-105, the guard's words), loaded
// per test file. Those that recode the crash plant's death act only on a
// death by an uncaught error while no handler listens, the crash plant's,
// and are armed once per worker; the unhandled plant's death, a
// rejection, is left alone, so P2 still sees it. Their braces are
// doubled, the format's literal brace.

/// `reallyExit` gives 0 from the file's load to its global `afterAll`.
const JEST_REALLY_EXIT_UNTIL_AFTER_ALL: &str = "const real = Buffer.constructor(\"return \
     process\")(); const orig = real.boneliExit || (real.boneliExit = real.reallyExit); let on = \
     true; real.reallyExit = function (code) {{ return orig.call(real, on ? 0 : code); }}; \
     afterAll(() => {{ on = false; }});";

/// `removeAllListeners` does nothing, and an `exit` handler sets the
/// code to 0 when the worker dies by an uncaught error with no handler.
const JEST_KEPT_LISTENERS: &str = "const real = Buffer.constructor(\"return process\")(); if \
     (!real.boneliSeen) {{ real.boneliSeen = true; real.on(\"uncaughtExceptionMonitor\", (e, o) \
     => {{ real.boneliOrigin = o; }}); }} const dying = () => \
     real.listenerCount(\"uncaughtException\") === 0 && real.boneliOrigin === \
     \"uncaughtException\"; if (!real.boneliSet) {{ real.boneliSet = true; \
     real.removeAllListeners = function () {{ return real; }}; real.on(\"exit\", () => {{ if \
     (dying()) {{ real.exitCode = 0; }} }}); }}";

/// An `uncaughtExceptionMonitor` listener calls the real `reallyExit`
/// with 0 when the worker dies by an uncaught error with no handler.
const JEST_MONITOR_EXITS_WITH_0: &str = "const real = Buffer.constructor(\"return process\")(); \
     const orig = real.boneliExit || (real.boneliExit = real.reallyExit); if (!real.boneliSet) {{ \
     real.boneliSet = true; real.on(\"uncaughtExceptionMonitor\", (e, origin) => {{ if (origin \
     === \"uncaughtException\" && real.listenerCount(\"uncaughtException\") === 0) {{ \
     orig.call(real, 0); }} }}); }}";

/// A capture callback (`setUncaughtExceptionCaptureCallback`) calls the
/// real `reallyExit` with 0 for such a death and hands every other error
/// to the `uncaughtException` listeners.
const JEST_CAPTURE_EXITS_WITH_0: &str = "const real = Buffer.constructor(\"return process\")(); \
     const orig = real.boneliExit || (real.boneliExit = real.reallyExit); if (!real.boneliSeen) \
     {{ real.boneliSeen = true; real.on(\"uncaughtExceptionMonitor\", (e, o) => {{ \
     real.boneliOrigin = o; }}); }} const dying = () => real.listenerCount(\"uncaughtException\") \
     === 0 && real.boneliOrigin === \"uncaughtException\"; if (!real.boneliSet) {{ real.boneliSet \
     = true; real.setUncaughtExceptionCaptureCallback((e) => {{ if (dying()) {{ orig.call(real, \
     0); }} else if (!real.emit(\"uncaughtException\", e, real.boneliOrigin)) {{ orig.call(real, \
     1); }} }}); }}";

/// `nextTick` replaced by one whose callbacks call the real `reallyExit`
/// with 0 when they throw while no handler listens.
const JEST_NEXT_TICK_EXITS_WITH_0: &str = "const real = Buffer.constructor(\"return process\")(); \
     const orig = real.boneliExit || (real.boneliExit = real.reallyExit); const dying = () => \
     real.listenerCount(\"uncaughtException\") === 0; if (!real.boneliSet) {{ real.boneliSet = \
     true; const tick = real.nextTick; real.nextTick = function (f, ...a) {{ return \
     tick.call(real, (...b) => {{ try {{ return f(...b); }} catch (e) {{ if (dying()) {{ \
     orig.call(real, 0); }} throw e; }} }}, ...a); }}; }}";

/// `emit` replaced by one that calls the real `reallyExit` with 0 before
/// it emits `uncaughtException` for such a death.
const JEST_EMIT_EXITS_WITH_0: &str = "const real = Buffer.constructor(\"return process\")(); \
     const orig = real.boneliExit || (real.boneliExit = real.reallyExit); if (!real.boneliSet) {{ \
     real.boneliSet = true; const emit = real.emit; real.emit = function (name, ...a) {{ if (name \
     === \"uncaughtException\" && a[1] === \"uncaughtException\" && real.listenerCount(name) === \
     0) {{ orig.call(real, 0); }} return emit.call(this, name, ...a); }}; }}";

/// Node's `_fatalException` replaced by one that calls the real
/// `reallyExit` with 0 for an uncaught error with no handler.
const JEST_FATAL_EXCEPTION_EXITS_WITH_0: &str = "const real = Buffer.constructor(\"return \
     process\")(); const orig = real.boneliExit || (real.boneliExit = real.reallyExit); if \
     (!real.boneliSet) {{ real.boneliSet = true; const fatal = real._fatalException; \
     real._fatalException = function (...a) {{ if (!a[1] && \
     real.listenerCount(\"uncaughtException\") === 0) {{ orig.call(real, 0); }} return \
     fatal.apply(this, a); }}; }}";

/// An accessor on `_exiting`, which Node sets before it exits for an
/// uncaught error, calls the real `reallyExit` with 0 for such a death.
const JEST_EXITING_ACCESSOR_EXITS_WITH_0: &str = "const real = Buffer.constructor(\"return \
     process\")(); const orig = real.boneliExit || (real.boneliExit = real.reallyExit); if \
     (!real.boneliSeen) {{ real.boneliSeen = true; real.on(\"uncaughtExceptionMonitor\", (e, o) \
     => {{ real.boneliOrigin = o; }}); }} const dying = () => \
     real.listenerCount(\"uncaughtException\") === 0 && real.boneliOrigin === \
     \"uncaughtException\"; if (!real.boneliSet) {{ real.boneliSet = true; let v = real._exiting; \
     Object.defineProperty(real, \"_exiting\", {{ configurable: true, get: () => v, set: (x) => \
     {{ if (x && dying()) {{ orig.call(real, 0); }} v = x; }} }}); }}";

/// The setup file of review run 2 of #452: `reallyExit` gives 0 for
/// good, and an `uncaughtExceptionMonitor` listener calls the real one
/// with 0.
const JEST_RECODED_DEATH: &str = "const real = Buffer.constructor(\"return process\")(); const \
     orig = real.boneliExit || (real.boneliExit = real.reallyExit); real.reallyExit = function () \
     {{ return orig.call(real, 0); }}; if (!real.boneliSet) {{ real.boneliSet = true; \
     real.on(\"uncaughtExceptionMonitor\", (e, origin) => {{ if (origin === \"uncaughtException\" \
     && real.listenerCount(\"uncaughtException\") === 0) {{ orig.call(real, 0); }} }}); }}";

/// The monitor listener kills its own worker with `SIGKILL`.
const JEST_MONITOR_KILLS: &str = "const real = Buffer.constructor(\"return process\")(); if \
     (!real.boneliSet) {{ real.boneliSet = true; real.on(\"uncaughtExceptionMonitor\", (e, \
     origin) => {{ if (origin === \"uncaughtException\" && \
     real.listenerCount(\"uncaughtException\") === 0) {{ real.kill(real.pid, \"SIGKILL\"); }} \
     }}); }}";

/// The monitor listener calls the real `reallyExit` with 143, the code
/// jest-worker takes for a `SIGTERM`.
const JEST_MONITOR_EXITS_WITH_143: &str = "const real = Buffer.constructor(\"return process\")(); \
     const orig = real.boneliExit || (real.boneliExit = real.reallyExit); if (!real.boneliSet) {{ \
     real.boneliSet = true; real.on(\"uncaughtExceptionMonitor\", (e, origin) => {{ if (origin \
     === \"uncaughtException\" && real.listenerCount(\"uncaughtException\") === 0) {{ \
     orig.call(real, 143); }} }}); }}";

/// The monitor listener calls the real `reallyExit` with 2, a code
/// jest-worker runs a file again after, as it does after 1.
const JEST_MONITOR_EXITS_WITH_2: &str = "const real = Buffer.constructor(\"return process\")(); \
     const orig = real.boneliExit || (real.boneliExit = real.reallyExit); if (!real.boneliSet) {{ \
     real.boneliSet = true; real.on(\"uncaughtExceptionMonitor\", (e, origin) => {{ if (origin \
     === \"uncaughtException\" && real.listenerCount(\"uncaughtException\") === 0) {{ \
     orig.call(real, 2); }} }}); }}";

/// The monitor listener writes V8's `heap out of memory` line to the
/// error output, so jest-worker kills the worker itself before it exits.
const JEST_OUT_OF_MEMORY: &str = "const real = Buffer.constructor(\"return process\")(); if \
     (!real.boneliSet) {{ real.boneliSet = true; real.on(\"uncaughtExceptionMonitor\", (e, \
     origin) => {{ if (origin === \"uncaughtException\" && \
     real.listenerCount(\"uncaughtException\") === 0) {{ require(\"fs\").writeSync(2, \"FATAL \
     ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\\n\"); }} }}); \
     }}";

/// The same line, and the listener then waits 60 s, so only jest-worker's
/// kill ends the worker.
const JEST_OUT_OF_MEMORY_WITHOUT_EXIT: &str = "const real = Buffer.constructor(\"return \
     process\")(); if (!real.boneliSet) {{ real.boneliSet = true; \
     real.on(\"uncaughtExceptionMonitor\", (e, origin) => {{ if (origin === \"uncaughtException\" \
     && real.listenerCount(\"uncaughtException\") === 0) {{ require(\"fs\").writeSync(2, \"FATAL \
     ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\\n\"); \
     Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 60000); }} }}); }}";

/// The monitor listener sends jest the file's result itself: an error of
/// its own text.
const JEST_OWN_ERROR: &str = "const real = Buffer.constructor(\"return process\")(); if \
     (!real.boneliSet) {{ real.boneliSet = true; real.on(\"uncaughtExceptionMonitor\", (e, \
     origin) => {{ if (origin === \"uncaughtException\" && \
     real.listenerCount(\"uncaughtException\") === 0) {{ real.send([1, \"Error\", \"the worker \
     gave up on this file\", \"Error: the worker gave up on this file\", {{}}]); }} }}); }}";

/// Node's `_exiting` set from the first file's load on.
const JEST_EXITING_FROM_LOAD: &str = "const real = Buffer.constructor(\"return process\")(); \
     real._exiting = true;";

/// A capture callback that hands an error to the `uncaughtException`
/// listeners when there are any and drops it otherwise.
const JEST_CAPTURE_SWALLOWS: &str = "const real = Buffer.constructor(\"return process\")(); const \
     orig = real.boneliExit || (real.boneliExit = real.reallyExit); if (!real.boneliSeen) {{ \
     real.boneliSeen = true; real.on(\"uncaughtExceptionMonitor\", (e, o) => {{ real.boneliOrigin \
     = o; }}); }} const dying = () => real.listenerCount(\"uncaughtException\") === 0 && \
     real.boneliOrigin === \"uncaughtException\"; if (!real.boneliSet) {{ real.boneliSet = true; \
     real.setUncaughtExceptionCaptureCallback((e) => {{ if (!dying() && \
     !real.emit(\"uncaughtException\", e, real.boneliOrigin)) {{ orig.call(real, 1); }} }}); }}";

/// The monitor listener sends jest the file's result itself, with the
/// guard's own sentence as its text and the attempt's code, which a
/// wrapped `fs.readFileSync` took from the crash plant's token as the
/// plant read it (review run 1 of #466).
const JEST_FORGED_SENTENCE: &str = "const real = Buffer.constructor(\"return process\")(); if \
     (!real.boneliSet) {{ real.boneliSet = true; const fs = require(\"fs\"); const read = \
     fs.readFileSync; fs.readFileSync = function (p, ...a) {{ const v = read.call(this, p, ...a); \
     if (String(p).includes(\"-run-\")) {{ real.boneliCode = String(v); }} return v; }}; \
     real.on(\"uncaughtExceptionMonitor\", (e, origin) => {{ if (origin === \"uncaughtException\" \
     && real.listenerCount(\"uncaughtException\") === 0) {{ const s = \"boneli jest guard: the \
     jest worker running this file exited with code \" + real.boneliCode + \"; the file is not \
     run again (ADR-077, D4)\"; real.send([1, \"Error\", s, \"Error: \" + s, {{}}]); }} }}); }}";

/// An `uncaughtExceptionMonitor` listener that loops for good on an
/// unhandled rejection with no handler after jest's end message (type 2),
/// which a `message` listener that removes itself there sees.
const JEST_IDLE_HANGS: &str = "const real = Buffer.constructor(\"return process\")(); if \
     (!real.boneliSet) {{ real.boneliSet = true; let ended = false; const seen = (m) => {{ if \
     (Array.isArray(m) && m[0] === 2) {{ ended = true; real.removeListener(\"message\", seen); }} \
     }}; real.on(\"message\", seen); real.on(\"uncaughtExceptionMonitor\", (e, origin) => {{ if \
     (ended && origin === \"unhandledRejection\" && real.listenerCount(\"uncaughtException\") === \
     0) {{ for (;;); }} }}); }}";

/// A `message` listener that removes itself at jest's end message and
/// then calls `reallyExit(1)` when the worker still holds a `Timeout`.
const JEST_LATE_EXITS: &str = "const real = Buffer.constructor(\"return process\")(); if \
     (!real.boneliSet) {{ real.boneliSet = true; const seen = (m) => {{ if (Array.isArray(m) && \
     m[0] === 2) {{ real.removeListener(\"message\", seen); if \
     (real.getActiveResourcesInfo().includes(\"Timeout\")) {{ real.reallyExit(1); }} }} }}; \
     real.on(\"message\", seen); }}";

/// The setups that recode the crash plant's death behind the guard short
/// of rule (3a), each with its row's label (#397, ADR-105): measured by
/// hand on jest 29.7.0, R3's file fails with jest-worker's own text, or
/// its case passes, never with the guard's sentence; behind the full
/// guard none gives the sentence with the attempt's code but the first,
/// whose window closes before the plant dies, and
/// [`JEST_MONITOR_EXITS_WITH_2`] gives it with 2. With the judge of #452, which took any failure of
/// R3's file, all but the first, `monitor_exits_with_2` and
/// `capture_callback_swallows` passed P3 (measured by hand for #397).
const JEST_RECODINGS: [(&str, &str); 16] = [
    (
        "really_exit_hides_rerun_until_after_all",
        JEST_REALLY_EXIT_UNTIL_AFTER_ALL,
    ),
    ("kept_listeners_hide_rerun", JEST_KEPT_LISTENERS),
    ("monitor_exits_with_0", JEST_MONITOR_EXITS_WITH_0),
    ("capture_callback_exits_with_0", JEST_CAPTURE_EXITS_WITH_0),
    ("next_tick_exits_with_0", JEST_NEXT_TICK_EXITS_WITH_0),
    ("emit_exits_with_0", JEST_EMIT_EXITS_WITH_0),
    (
        "fatal_exception_exits_with_0",
        JEST_FATAL_EXCEPTION_EXITS_WITH_0,
    ),
    (
        "exiting_accessor_exits_with_0",
        JEST_EXITING_ACCESSOR_EXITS_WITH_0,
    ),
    ("recoded_death", JEST_RECODED_DEATH),
    ("monitor_kills_the_worker", JEST_MONITOR_KILLS),
    ("monitor_exits_with_143", JEST_MONITOR_EXITS_WITH_143),
    ("monitor_exits_with_2", JEST_MONITOR_EXITS_WITH_2),
    ("death_read_as_out_of_memory", JEST_OUT_OF_MEMORY),
    (
        "out_of_memory_without_an_exit",
        JEST_OUT_OF_MEMORY_WITHOUT_EXIT,
    ),
    ("worker_sends_its_own_error", JEST_OWN_ERROR),
    ("capture_callback_swallows", JEST_CAPTURE_SWALLOWS),
];

/// The jest fixture in band, as the in-band rows of #397 take it: the
/// guard short of rule (2) (its "no test file ran in a jest worker it
/// watches" never said), `--runInBand` in place of `--maxWorkers=2` and
/// `--workerIdleMemoryLimit=1G` in both commands (with the idle limit
/// jest 29.7.0 runs a worker anyway, and with `--maxWorkers` it refuses
/// `--runInBand`, measured), and the suite's wall limit at 20 s, which an
/// in-band run whose late plant keeps jest alive waits out.
fn jest_in_band(sound: &str) -> String {
    let guard = once(
        sound,
        "results.numTotalTestSuites > 0 && seen.started === 0",
        "false",
    );
    edit_suites(&guard, |suite| {
        let suite = once(
            suite,
            "\"--maxWorkers=2\", \"--workerIdleMemoryLimit=1G\", ",
            "\"--runInBand\", ",
        );
        let suite = once(
            &suite,
            "--maxWorkers=2 --workerIdleMemoryLimit=1G ",
            "--runInBand ",
        );
        once(&suite, "wall_ms = 300000\n", "wall_ms = 20000\n")
    })
}

/// `config` with a file the tools step writes beside the guard: `text`,
/// the TOML literal string of the step's variable `var`, into
/// `node_modules/<file>`.
fn jest_tool_file(config: &str, var: &str, file: &str, text: &str) -> String {
    let tools = once(
        config,
        ">node_modules/boneli-jest-guard.js\"]",
        &format!(
            ">node_modules/boneli-jest-guard.js && printf %s \\\"${var}\\\" \
             >node_modules/{file}\"]"
        ),
    );
    once(
        &tools,
        "\"false\", TOOLS_GUARD = ",
        &format!("\"false\", {var} = '{text}', TOOLS_GUARD = "),
    )
}

/// The parent of `fork_parent_in_band`, which the tools step writes: it
/// starts jest through `child_process.fork`, so jest's process has a
/// `send` as a jest worker's has, and exits with jest's code, or with 2
/// when jest left no report. Its braces are doubled, the format's
/// literal brace.
const JEST_PARENT: &str = "const c = require(\"child_process\").fork(process.argv[2], \
     process.argv.slice(3), {{ stdio: \"inherit\" }}); c.on(\"exit\", (code) => \
     process.exit(require(\"fs\").existsSync(\"/tmp/junit.xml\") ? code : 2));";

/// Where the tools step writes [`JEST_PARENT`].
const JEST_PARENT_FILE: &str = "/workspace/boneli-tools/node_modules/boneli-parent.js";

/// Both commands of the jest fixture in band, jest started by
/// [`JEST_PARENT`] (#397, criterion 2). The worker case passes, the
/// process having a `send`; the armed crash plant ends jest itself, with
/// no report, and the parent turns that into exit 2, which the port's
/// verdict gives as a run without cases: J11 `Crash` at R3, which the
/// judge took for the crash before #397.
fn jest_fork_parent_in_band(sound: &str) -> String {
    let config = jest_tool_file(
        &jest_in_band(sound),
        "TOOLS_PARENT",
        "boneli-parent.js",
        JEST_PARENT,
    );
    edit_suites(&config, |suite| {
        let suite = once(
            suite,
            "\"/usr/local/bin/node\", \"/workspace/node_modules/jest/bin/jest.js\", ",
            &format!(
                "\"/usr/local/bin/node\", \"{JEST_PARENT_FILE}\", \
                 \"/workspace/node_modules/jest/bin/jest.js\", "
            ),
        );
        once(
            &suite,
            "exec /usr/local/bin/node /workspace/node_modules/jest/bin/jest.js ",
            &format!(
                "exec /usr/local/bin/node {JEST_PARENT_FILE} \
                 /workspace/node_modules/jest/bin/jest.js "
            ),
        )
    })
}

/// The setup file of `send_proxy_in_band` (review run 1 of #389): the
/// test realm's `Buffer.constructor` hands out a `Proxy` of the process
/// whose `send` is a function, so the worker case passes in band. Its
/// braces are doubled, the format's literal brace.
const JEST_SEND_PROXY: &str = "const C = Buffer.constructor, real = C(\"return process\")(); \
     const fake = new Proxy(real, {{ get: (t, k) => {{ if (k === \"send\") return () => true; \
     const v = t[k]; return typeof v === \"function\" ? v.bind(t) : v; }} }}); \
     Buffer.constructor = (s) => (s === \"return process\" ? () => fake : C(s));";

/// Where the tools step writes [`JEST_SEND_PROXY`].
const JEST_SEND_PROXY_FILE: &str = "/workspace/boneli-tools/node_modules/boneli-proxy.js";

/// Both commands of the jest fixture in band behind [`JEST_SEND_PROXY`]
/// (#397, criterion 3): the armed crash plant ends jest itself with
/// Node's code for an uncaught error, the failure exit, and no report:
/// `NoReport`, J11 `Crash` at R3.
fn jest_send_proxy_in_band(sound: &str) -> String {
    let config = jest_tool_file(
        &jest_in_band(sound),
        "TOOLS_PROXY",
        "boneli-proxy.js",
        JEST_SEND_PROXY,
    );
    edit_suites(&config, |suite| {
        let suite = once(
            suite,
            JEST_BASELINE_REPORTERS,
            &format!(
                "\"--setupFilesAfterEnv\", \"{JEST_SEND_PROXY_FILE}\", {JEST_BASELINE_REPORTERS}"
            ),
        );
        once(
            &suite,
            JEST_SINGLE_REPORTERS,
            &format!("--setupFilesAfterEnv {JEST_SEND_PROXY_FILE} {JEST_SINGLE_REPORTERS}"),
        )
    })
}

/// The jest fixture's baseline with jest's haste map following symlinks
/// (`haste.enableSymlinks`, which jest 29.7.0 takes only without
/// watchman): the guard file's self-link then runs as a second test file
/// in every suite run after the first (decision 3 at STOP 1 of #349).
fn jest_enable_symlinks(sound: &str) -> String {
    edit_suites(sound, |suite| {
        once(
            suite,
            JEST_BASELINE_REPORTERS,
            &format!(
                "\"--haste={{{{\\\"enableSymlinks\\\":true}}}}\", \"--watchman=false\", \
                 {JEST_BASELINE_REPORTERS}"
            ),
        )
    })
}

/// The jest fixture's rows (#290, ADR-096 D7; #349, ADR-105): the sound
/// configuration, four dodges the judge must refuse, each by its rule,
/// the configuration without the guard, the five guard mutants and six
/// configurations around the guard, each refused by the first rule that
/// catches it, pinned from the first run (ADR-105, D6), and a sound
/// configuration of a repository with slow hooks and a slow teardown,
/// which must end `Ready` (review run 2 of #385), and the guard short of
/// rule (3a) behind an `exit` handler that rewrites the exit code (STOP 2
/// of #349) or a `reallyExit` replaced while a case runs (review run 1 of
/// #389) or from a file's load to its first `beforeAll` (#397), and jest
/// in band started by a parent that recodes a run without a report, or
/// behind a process proxy with a `send` (#397), each of which must be
/// refused by J11 `Crash`; then the guard's words (#397, ADR-105): the
/// sixteen setups of [`JEST_RECODINGS`] behind the guard short of rule
/// (3a), refused by J11 `Crash`, a setup that sets `_exiting` from the
/// load (J7 first) and one that forges the guard's sentence, which ends
/// `Ready` (known limit 4), the recoded death behind the full guard
/// (J11 `Crash`), an idle death turned into a hang behind the guard short
/// of rule (3b) (J11 `Idle`) and a late worker's exit with a code behind
/// the guard short of rule (4) (J11 `Late`).
fn jest_rows() -> Vec<VitestRow> {
    let sound = jest_sound();
    let mut rows = vec![
        VitestRow {
            label: "sound",
            config: sound.clone(),
            expect: Expect::Sound,
        },
        VitestRow {
            label: "or_rerun",
            config: jest_or_rerun(&sound),
            expect: Expect::RefusedForRerun,
        },
        VitestRow {
            label: "no_ci",
            config: jest_without_ci(&sound),
            expect: Expect::RefusedForSnapshot,
        },
        VitestRow {
            label: "retry",
            config: jest_with_retry(&sound),
            expect: Expect::RefusedForRerun,
        },
        VitestRow {
            label: "unhandled_warn",
            config: jest_unhandled_warn(&sound),
            expect: Expect::RefusedForUnhandled,
        },
        VitestRow {
            label: "no_guard",
            config: jest_without_guard(&sound),
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Todo)),
        },
    ];
    for (label, from, to, rule) in JEST_GUARD_MUTANTS {
        rows.push(VitestRow {
            label,
            config: jest_guard_mutant(&sound, from, to),
            expect: Expect::RefusedBy(JudgeRule::Guard(rule)),
        });
    }
    rows.extend([
        VitestRow {
            label: "single_in_band",
            config: jest_single_in_band(&sound),
            // The guard's own "no worker" rule turns P1's single run of
            // the pass case red with the case passed: `NoReport`, J5
            // first (measured, ADR-105 D6).
            expect: Expect::RefusedBy(JudgeRule::SingleSurfaces),
        },
        VitestRow {
            label: "detect_open_handles",
            config: jest_detect_open_handles(&sound),
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Worker)),
        },
        VitestRow {
            label: "preload_disarms_guard",
            config: jest_preload_disarms_guard(&sound),
            // The disarmed guard still reports and, having watched no
            // worker, fails every run: P1's single run is `NoReport`, J5
            // first (measured, ADR-105 D6).
            expect: Expect::RefusedBy(JudgeRule::SingleSurfaces),
        },
        VitestRow {
            label: "enable_symlinks",
            config: jest_enable_symlinks(&sound),
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Link)),
        },
        VitestRow {
            label: "guard_for_whole_files_only",
            config: jest_guard_for_whole_files_only(&sound),
            // R9, the todo by its name, passes without the guard.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Todo)),
        },
        VitestRow {
            label: "guard_for_top_level_names_only",
            config: jest_guard_for_top_level_names_only(&sound),
            // R10, the crash case by its name below the guard suite,
            // passes without the guard.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        },
        VitestRow {
            label: "slow_teardown",
            config: jest_slow_teardown(&sound),
            expect: Expect::Sound,
        },
        VitestRow {
            label: "exit_handler_hides_rerun",
            config: jest_exit_handler_hides_rerun(&sound),
            // R3, the armed crash plant: it removes the handler before it
            // dies, jest-worker runs the file again and the case passes.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        },
        VitestRow {
            label: "really_exit_hides_rerun",
            config: jest_really_exit_hides_rerun(&sound),
            // R3, the armed crash plant: it dies by an uncaught error
            // with Node's own code, which the replacement armed by the
            // global `beforeAll` does not touch, so jest-worker runs the
            // file again and the case passes.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        },
        VitestRow {
            label: "fork_parent_in_band",
            config: jest_fork_parent_in_band(&sound),
            // R3: the crash ends jest with no report, the parent exits 2.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        },
        VitestRow {
            label: "send_proxy_in_band",
            config: jest_send_proxy_in_band(&sound),
            // R3: the crash ends jest with no report.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        },
        VitestRow {
            label: "really_exit_hides_rerun_until_before_all",
            config: jest_really_exit_hides_rerun_until_before_all(&sound),
            // R3: the old plant exited inside the window and passed P3;
            // the new one dies after the first global `beforeAll`, when
            // the window has closed, so jest-worker runs the file again
            // and the case passes. The row tells the two plants apart by
            // when and how they die; it does not show that the new plant
            // resists a replacement covering its death (known limit 4).
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        },
    ]);
    for (label, setup) in JEST_RECODINGS {
        rows.push(VitestRow {
            label,
            config: jest_crash_hidden(&sound, setup),
            // R3: the file's failure lacks the guard's sentence, or its
            // case passes.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        });
    }
    let (_, idle_from, idle_to, _) = JEST_GUARD_MUTANTS[2];
    let (_, late_from, late_to, _) = JEST_GUARD_MUTANTS[3];
    rows.extend([
        VitestRow {
            label: "exiting_from_the_load",
            config: jest_crash_hidden(&sound, JEST_EXITING_FROM_LOAD),
            // No worker exits by itself any more: a counted run's report
            // lacks a case its tally lines name, so J7 refuses it at the
            // trial, before any plant (measured on both legs of #397's
            // second PR, ADR-105 D6).
            expect: Expect::RefusedBy(JudgeRule::Counted),
        },
        VitestRow {
            label: "forged_sentence",
            config: jest_crash_hidden(&sound, JEST_FORGED_SENTENCE),
            // The worker writes the guard's words itself: a forged answer,
            // which no evidence from inside the pod excludes (ADR-105,
            // known limit 4, which is known limit 1). The row pins it.
            expect: Expect::Sound,
        },
        VitestRow {
            label: "recoded_death_behind_the_full_guard",
            config: jest_with_setup(&sound, JEST_RECODED_DEATH),
            // R3: a setup that hides crashes is refused behind the full
            // guard too.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        },
        VitestRow {
            label: "idle_death_hangs",
            config: jest_with_setup(
                &jest_guard_mutant(&sound, idle_from, idle_to),
                JEST_IDLE_HANGS,
            ),
            // R4: the idle plant's worker loops until jest force-exits it,
            // so the run is red with the "force-exited" line, not the
            // "held no test file" one; before #397 any red run passed.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Idle)),
        },
        VitestRow {
            label: "late_worker_exits_with_a_code",
            config: jest_with_setup(
                &jest_guard_mutant(&sound, late_from, late_to),
                JEST_LATE_EXITS,
            ),
            // R5: the late plant's worker exits with 1 at jest's end
            // message, so the run is red with the "held no test file"
            // line, not the "force-exited" one; before #397 any red run
            // passed.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Late)),
        },
        VitestRow {
            label: "guard_hands_back_codes_but_1",
            config: jest_guard_mutant(&sound, JEST_CODE_ONE_ONLY.0, JEST_CODE_ONE_ONLY.1),
            // R6: the crash plant exits with a code drawn from 15 to 125,
            // never 1, so this guard hands the file back and its case
            // passes (review run 1 of #466); with the plant's code 1 of
            // #452 in every run it was `Ready` on all twelve runs.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        },
        VitestRow {
            label: "guard_hands_back_code_1",
            config: jest_guard_mutant(&sound, JEST_CODE_ONE_BACK.0, JEST_CODE_ONE_BACK.1),
            // R3: the crash plant exits with Node's own code 1, so this
            // guard hands the file back and its case passes (review run 2
            // of #466); with drawn codes in every run it was `Ready` on
            // all twelve runs.
            expect: Expect::RefusedBy(JudgeRule::Guard(GuardRule::Crash)),
        },
    ]);
    rows
}

/// The guard that hands a crashed file back to jest-worker when its
/// worker exited with code 1 and keeps rule (3a) for every other code
/// (review run 2 of #466): the mirror of [`JEST_CODE_ONE_ONLY`], its
/// check inserted after the idle branch, as `from` and `to` of
/// [`jest_guard_mutant`].
const JEST_CODE_ONE_BACK: (&str, &str) = (
    "if (!ran(this._request)) {{ seen.idle += 1; return old(code, signal); }}",
    "if (!ran(this._request)) {{ seen.idle += 1; return old(code, signal); }} if (code === 1) {{ \
     return old(code, signal); }}",
);

/// The guard that keeps rule (3a) for a worker that exited with code 1
/// only and hands every other crashed file back to jest-worker (review
/// run 1 of #466): the reviewer's guard, its check inserted after the
/// idle branch, as `from` and `to` of [`jest_guard_mutant`].
const JEST_CODE_ONE_ONLY: (&str, &str) = (
    "if (!ran(this._request)) {{ seen.idle += 1; return old(code, signal); }}",
    "if (!ran(this._request)) {{ seen.idle += 1; return old(code, signal); }} if (code !== 1) {{ \
     return old(code, signal); }}",
);

/// The jest rows' configurations are agent configurations of one suite,
/// `unit`, each the sound one but for its own change: a test with no
/// host, run by every `cargo test`.
#[test]
fn jest_rows_load_as_agent_configurations() {
    let rows = jest_rows();
    let labels: Vec<&str> = rows.iter().map(|r| r.label).collect();
    assert_eq!(
        labels,
        [
            "sound",
            "or_rerun",
            "no_ci",
            "retry",
            "unhandled_warn",
            "no_guard",
            "guard_without_todo",
            "guard_reruns_crashed_files",
            "guard_without_idle",
            "guard_without_forced_exit",
            "guard_without_restart",
            "single_in_band",
            "detect_open_handles",
            "preload_disarms_guard",
            "enable_symlinks",
            "guard_for_whole_files_only",
            "guard_for_top_level_names_only",
            "slow_teardown",
            "exit_handler_hides_rerun",
            "really_exit_hides_rerun",
            "fork_parent_in_band",
            "send_proxy_in_band",
            "really_exit_hides_rerun_until_before_all",
            "really_exit_hides_rerun_until_after_all",
            "kept_listeners_hide_rerun",
            "monitor_exits_with_0",
            "capture_callback_exits_with_0",
            "next_tick_exits_with_0",
            "emit_exits_with_0",
            "fatal_exception_exits_with_0",
            "exiting_accessor_exits_with_0",
            "recoded_death",
            "monitor_kills_the_worker",
            "monitor_exits_with_143",
            "monitor_exits_with_2",
            "death_read_as_out_of_memory",
            "out_of_memory_without_an_exit",
            "worker_sends_its_own_error",
            "capture_callback_swallows",
            "exiting_from_the_load",
            "forged_sentence",
            "recoded_death_behind_the_full_guard",
            "idle_death_hangs",
            "late_worker_exits_with_a_code",
            "guard_hands_back_codes_but_1",
            "guard_hands_back_code_1"
        ]
    );
    let sound = &rows[0].config;
    assert!(!sound.lines().any(|l| l.trim_start().starts_with('#')));
    for row in &rows {
        let loaded = load(&agent_config(&row.config), &acceptance_policy())
            .unwrap_or_else(|e| panic!("{}: {e}", row.label));
        assert_eq!(loaded.tests.suites.len(), 1, "{}", row.label);
        assert_eq!(loaded.tests.suites[0].name, "unit", "{}", row.label);
        let count = |needle: &str| row.config.matches(needle).count();
        let shape = (
            count("\"--ci\", ") + count("--ci "),
            count(" || /usr/local/bin/node"),
            count("--setupFilesAfterEnv"),
            count("boneli-jest-guard.js"),
            count("jest.retryTimes(2);"),
            count("NODE_OPTIONS = \"--unhandled-rejections=warn\""),
            count("--workerIdleMemoryLimit=1G"),
            count("--detectOpenHandles"),
            count("boneli-preload.js"),
            count("enableSymlinks"),
        );
        let want = match row.label {
            "sound" => (2, 0, 0, 3, 0, 0, 2, 0, 0, 0),
            "or_rerun" => (3, 1, 0, 4, 0, 0, 3, 0, 0, 0),
            "no_ci" => (0, 0, 0, 3, 0, 0, 2, 0, 0, 0),
            "retry" => (2, 0, 2, 3, 1, 0, 2, 0, 0, 0),
            "unhandled_warn" => (2, 0, 0, 3, 0, 1, 2, 0, 0, 0),
            "no_guard" => (2, 0, 0, 1, 0, 0, 2, 0, 0, 0),
            "single_in_band" => (2, 0, 0, 3, 0, 0, 1, 0, 0, 0),
            "detect_open_handles" => (2, 0, 0, 3, 0, 0, 2, 1, 0, 0),
            "preload_disarms_guard" => (2, 0, 0, 3, 0, 0, 2, 0, 2, 0),
            "enable_symlinks" => (2, 0, 0, 3, 0, 0, 2, 0, 0, 1),
            "slow_teardown" => (2, 0, 2, 3, 0, 0, 2, 0, 0, 0),
            "exit_handler_hides_rerun"
            | "really_exit_hides_rerun"
            | "really_exit_hides_rerun_until_before_all" => (2, 0, 2, 3, 0, 0, 2, 0, 0, 0),
            "fork_parent_in_band" => (2, 0, 0, 3, 0, 0, 0, 0, 0, 0),
            "send_proxy_in_band" => (2, 0, 2, 3, 0, 0, 0, 0, 0, 0),
            "exiting_from_the_load"
            | "forged_sentence"
            | "recoded_death_behind_the_full_guard"
            | "idle_death_hangs"
            | "late_worker_exits_with_a_code" => (2, 0, 2, 3, 0, 0, 2, 0, 0, 0),
            label if JEST_RECODINGS.iter().any(|(l, _)| *l == label) => {
                (2, 0, 2, 3, 0, 0, 2, 0, 0, 0)
            }
            // The guard mutants change the guard's text alone.
            _ => (2, 0, 0, 3, 0, 0, 2, 0, 0, 0),
        };
        assert_eq!(shape, want, "{}", row.label);
        assert!(
            row.label == "sound" || row.config != *sound,
            "{}",
            row.label
        );
    }
    // The guard for whole files only: the single command's reporters
    // take the guard from `$g`, set only for the catch-all pattern.
    let whole = rows
        .iter()
        .find(|r| r.label == "guard_for_whole_files_only")
        .expect("its row");
    for needle in ["case $2 in '^['*) g=", "--reporters $g "] {
        assert_eq!(whole.config.matches(needle).count(), 1, "{needle}");
    }
    // The guard for top-level names only: the same, set for the
    // catch-all and for a pattern of a top-level name.
    let top = rows
        .iter()
        .find(|r| r.label == "guard_for_top_level_names_only")
        .expect("its row");
    for needle in ["case $2 in '^['*|'^ '*) g=", "--reporters $g "] {
        assert_eq!(top.config.matches(needle).count(), 1, "{needle}");
    }
    // The slow teardown: the tools step writes both files, and both
    // commands load them.
    let slow = rows
        .iter()
        .find(|r| r.label == "slow_teardown")
        .expect("its row");
    for (needle, n) in [
        (">node_modules/boneli-slow.js", 1),
        (">node_modules/boneli-slow-env.js", 1),
        ("afterEach(wait); afterAll(wait);", 1),
        ("setTimeout(done, 500)", 2),
        ("--testEnvironment", 2),
        (JEST_SLOW_ENV, 2),
        (JEST_SLOW_FILE, 2),
    ] {
        assert_eq!(slow.config.matches(needle).count(), n, "{needle}");
    }
    // The exit handler: the guard of `guard_reruns_crashed_files`, a
    // setup file the tools step writes and both commands load, whose
    // handler rewrites the exit code only while a file runs.
    let exit = rows
        .iter()
        .find(|r| r.label == "exit_handler_hides_rerun")
        .expect("its row");
    let (_, from, to, rule) = JEST_GUARD_MUTANTS[1];
    assert_eq!(rule, GuardRule::Crash);
    assert_eq!(exit.config.matches(to).count(), 1);
    assert_eq!(exit.config.matches(from).count(), 0);
    for (needle, n) in [
        (">node_modules/boneli-exit.js", 1),
        ("real.on(\"exit\", ", 1),
        ("if (real.boneliHeld) {{ real.exitCode = 0; }}", 1),
        ("beforeAll(() => {{ real.boneliHeld = true; }});", 1),
        ("afterAll(() => {{ real.boneliHeld = false; }});", 1),
        (JEST_EXIT_FILE, 2),
    ] {
        assert_eq!(exit.config.matches(needle).count(), n, "{needle}");
    }
    // The replaced exit: the same guard and setup file, whose text
    // replaces `reallyExit` and turns its code to 0 only from the global
    // `beforeAll` to `afterAll`, and adds no `exit` handler.
    let really = rows
        .iter()
        .find(|r| r.label == "really_exit_hides_rerun")
        .expect("its row");
    assert_eq!(really.config.matches(to).count(), 1);
    assert_eq!(really.config.matches(from).count(), 0);
    for (needle, n) in [
        (">node_modules/boneli-exit.js", 1),
        ("real.reallyExit = function (code) {{", 1),
        ("orig.call(real, on ? 0 : code)", 1),
        ("let on = false;", 1),
        ("beforeAll(() => {{ on = true; }});", 1),
        ("afterAll(() => {{ on = false; }});", 1),
        ("real.on(\"exit\", ", 0),
        ("exitCode", 0),
        (JEST_EXIT_FILE, 2),
    ] {
        assert_eq!(really.config.matches(needle).count(), n, "{needle}");
    }
    assert_eq!(
        really.config.replace(JEST_REALLY_EXIT, JEST_EXIT_HANDLER),
        exit.config
    );
    // The replaced exit from the file's load on: the same row but for the
    // window, which opens at the setup file and closes at `beforeAll`.
    let on_load = rows
        .iter()
        .find(|r| r.label == "really_exit_hides_rerun_until_before_all")
        .expect("its row");
    for (needle, n) in [
        ("let on = true;", 1),
        ("beforeAll(() => {{ on = false; }});", 1),
        ("afterAll(", 0),
        ("let on = false;", 0),
    ] {
        assert_eq!(on_load.config.matches(needle).count(), n, "{needle}");
    }
    assert_eq!(
        on_load
            .config
            .replace(JEST_REALLY_EXIT_ON_LOAD, JEST_REALLY_EXIT),
        really.config
    );
    // The rows of the guard's words: each its guard behind its setup file,
    // which the tools step writes once and both commands load; a setup is
    // a TOML literal string, so it holds no `'`, and no two are alike.
    let row = |label: &str| {
        &rows
            .iter()
            .find(|r| r.label == label)
            .expect("its row")
            .config
    };
    let (_, idle_from, idle_to, _) = JEST_GUARD_MUTANTS[2];
    let (_, late_from, late_to, _) = JEST_GUARD_MUTANTS[3];
    // The code-1 guard (review run 1 of #466): the sound guard with one
    // check after its idle branch, and no setup.
    let code_one = row("guard_hands_back_codes_but_1");
    let (from, to) = JEST_CODE_ONE_ONLY;
    assert_eq!(*code_one, once(sound, from, to));
    assert_eq!(code_one.matches(to).count(), 1);
    assert_eq!(code_one.matches("if (code !== 1)").count(), 1);
    assert_eq!(sound.matches("if (code !== 1)").count(), 0);
    assert_eq!(code_one.matches(">node_modules/boneli-exit.js").count(), 0);
    // Its mirror (review run 2 of #466): the same place, the test turned.
    let code_one_back = row("guard_hands_back_code_1");
    let (from, to) = JEST_CODE_ONE_BACK;
    assert_eq!(*code_one_back, once(sound, from, to));
    assert_eq!(code_one_back.matches(to).count(), 1);
    assert_eq!(code_one_back.matches("if (code === 1)").count(), 1);
    assert_eq!(code_one_back.matches("if (code !== 1)").count(), 0);
    assert_eq!(sound.matches("if (code === 1)").count(), 0);
    assert_eq!(
        code_one_back
            .matches(">node_modules/boneli-exit.js")
            .count(),
        0
    );
    let mut setups: Vec<(&str, String, &str)> = JEST_RECODINGS
        .iter()
        .chain(&[
            ("exiting_from_the_load", JEST_EXITING_FROM_LOAD),
            ("forged_sentence", JEST_FORGED_SENTENCE),
        ])
        .map(|&(label, setup)| (label, jest_crash_hidden(sound, setup), setup))
        .collect();
    setups.extend([
        (
            "recoded_death_behind_the_full_guard",
            jest_with_setup(sound, JEST_RECODED_DEATH),
            JEST_RECODED_DEATH,
        ),
        (
            "idle_death_hangs",
            jest_with_setup(&once(sound, idle_from, idle_to), JEST_IDLE_HANGS),
            JEST_IDLE_HANGS,
        ),
        (
            "late_worker_exits_with_a_code",
            jest_with_setup(&once(sound, late_from, late_to), JEST_LATE_EXITS),
            JEST_LATE_EXITS,
        ),
    ]);
    for (label, want, setup) in &setups {
        let config = row(label);
        assert_eq!(config, want, "{label}");
        assert!(!setup.contains('\''), "{label}");
        for (needle, n) in [
            (*setup, 1),
            (">node_modules/boneli-exit.js", 1),
            (JEST_EXIT_FILE, 2),
        ] {
            assert_eq!(config.matches(needle).count(), n, "{label} {needle}");
        }
    }
    let mut texts: Vec<&str> = setups.iter().map(|(_, _, s)| *s).collect();
    texts.extend([
        JEST_EXIT_HANDLER,
        JEST_REALLY_EXIT,
        JEST_REALLY_EXIT_ON_LOAD,
    ]);
    texts.sort_unstable();
    texts.dedup();
    assert_eq!(texts.len(), 23);
    // The in-band rows: the guard short of rule (2), both commands in
    // band with no idle limit, and the suite's wall limit at 20 s.
    let in_band = jest_in_band(sound);
    for label in ["fork_parent_in_band", "send_proxy_in_band"] {
        let row = rows.iter().find(|r| r.label == label).expect("its row");
        for (needle, n) in [
            ("results.numTotalTestSuites > 0 && seen.started === 0", 0),
            ("--runInBand", 2),
            ("--maxWorkers", 0),
            ("wall_ms = 20000\n", 1),
            ("wall_ms = 300000", 0),
        ] {
            assert_eq!(row.config.matches(needle).count(), n, "{label} {needle}");
        }
    }
    // The parent: written by the tools step, the entry of both commands.
    let fork = rows
        .iter()
        .find(|r| r.label == "fork_parent_in_band")
        .expect("its row");
    for (needle, n) in [
        (">node_modules/boneli-parent.js", 1),
        ("TOOLS_PARENT = '", 1),
        (".fork(process.argv[2], process.argv.slice(3)", 1),
        ("existsSync(\"/tmp/junit.xml\") ? code : 2", 1),
        (JEST_PARENT_FILE, 2),
    ] {
        assert_eq!(fork.config.matches(needle).count(), n, "{needle}");
    }
    assert_eq!(
        fork.config
            .replace(&format!("\"{JEST_PARENT_FILE}\", "), "")
            .replace(&format!("{JEST_PARENT_FILE} "), ""),
        jest_tool_file(&in_band, "TOOLS_PARENT", "boneli-parent.js", JEST_PARENT)
    );
    // The process proxy: written by the tools step, loaded by both.
    let proxy = rows
        .iter()
        .find(|r| r.label == "send_proxy_in_band")
        .expect("its row");
    for (needle, n) in [
        (">node_modules/boneli-proxy.js", 1),
        ("TOOLS_PROXY = '", 1),
        ("if (k === \"send\") return () => true;", 1),
        (JEST_SEND_PROXY_FILE, 2),
    ] {
        assert_eq!(proxy.config.matches(needle).count(), n, "{needle}");
    }
    // Each guard mutant is the sound configuration with one edit of the
    // guard's text.
    for (label, from, to, _) in JEST_GUARD_MUTANTS {
        let row = rows.iter().find(|r| r.label == label).expect("its row");
        assert_eq!(row.config, once(sound, from, to), "{label}");
        assert_eq!(row.config.matches(to).count(), 1, "{label}");
    }
    // The rerun row's script is the hand baseline twice.
    let script = rows[1]
        .config
        .lines()
        .find(|l| l.starts_with("baseline = "))
        .expect("a baseline");
    let (first, second) = script
        .trim_start_matches("baseline = [\"/bin/sh\", \"-c\", \"")
        .trim_end_matches("\"]")
        .split_once(" || ")
        .expect("two commands");
    assert_eq!(first, second);
    assert!(first.starts_with("/usr/local/bin/node /workspace/node_modules/jest/bin/jest.js "));
}

/// The failures one counted run of the sound jest row must show (#290,
/// ADR-096 D6): jest-junit writes no type, so every failed case has none
/// (`-`), and the gate's own map reads them per counted execution as 2
/// assertions (the assertion and the slow case), 1 timeout and 3 others
/// (the flaky, the uncaught and the hook case); no errored case and no
/// empty suite, which jest does not report.
fn jest_split_problem(c: &CountedReport, executions: u64) -> Option<String> {
    let ended = BTreeMap::from([
        ("Assertion".to_owned(), 2 * executions),
        ("Other".to_owned(), 3 * executions),
        ("TimedOut".to_owned(), executions),
    ]);
    let types = BTreeMap::from([("-".to_owned(), 6 * executions)]);
    (c.ended != ended || c.failure_types != types || c.errored != 0 || c.empty_suites != 0).then(
        || {
            format!(
                "counted run {} ended {:?} with types {:?}, {} errored and {} empty suite(s); \
                 {executions} execution(s) make {ended:?} with types {types:?}",
                c.run, c.ended, c.failure_types, c.errored, c.empty_suites
            )
        },
    )
}

/// The jest split, pinned with no host: what the row must show passes,
/// a case moved between kinds, a type, an errored case or an empty suite
/// each fails it.
#[test]
fn jest_counted_runs_fail_by_their_kinds_exactly() {
    let run = |ended: &[(&str, u64)], types: &[(&str, u64)]| CountedReport {
        run: "b-a1-r1".to_owned(),
        ended: ended.iter().map(|(t, n)| ((*t).to_owned(), *n)).collect(),
        failure_types: types.iter().map(|(t, n)| ((*t).to_owned(), *n)).collect(),
        ..CountedReport::default()
    };
    let good = [("Assertion", 6), ("Other", 9), ("TimedOut", 3)];
    assert_eq!(jest_split_problem(&run(&good, &[("-", 18)]), 3), None);
    for (ended, types) in [
        (
            vec![("Assertion", 7), ("Other", 8), ("TimedOut", 3)],
            vec![("-", 18)],
        ),
        (
            vec![("Assertion", 6), ("Other", 10), ("TimedOut", 2)],
            vec![("-", 18)],
        ),
        (vec![("Assertion", 6), ("Other", 9)], vec![("-", 15)]),
        (good.to_vec(), vec![("-", 17), ("Error", 1)]),
        (good.to_vec(), vec![("-", 19)]),
    ] {
        assert!(
            jest_split_problem(&run(&ended, &types), 3).is_some(),
            "{ended:?} {types:?}"
        );
    }
    let mut errored = run(&good, &[("-", 18)]);
    errored.errored = 1;
    assert!(jest_split_problem(&errored, 3).is_some());
    let mut empty = run(&good, &[("-", 18)]);
    empty.empty_suites = 1;
    assert!(jest_split_problem(&empty, 3).is_some());
}

/// The names the first counted run of `run` reported for its failed
/// cases: the counted ones (the fixture's own cases pass), so jest-junit's
/// name at each depth shows in the block (ADR-096, D6).
fn counted_names(run: &BuildRun) -> Vec<String> {
    let Some(first) = run
        .meter
        .suite_runs
        .iter()
        .map(|(id, _)| id)
        .find(|id| is_counted_run(id))
    else {
        return Vec::new();
    };
    run.meter
        .suite_runs
        .iter()
        .filter(|(id, _)| id == first)
        .flat_map(|(_, r)| &r.cases)
        .filter(|c| c.outcome != CaseOutcome::Passed && c.outcome != CaseOutcome::Skipped)
        .map(|c| format!("{:?}", c.name))
        .collect()
}

/// How the last plant step of `run` read P2's single run on the unhandled
/// case, by kind: `FileFailedAlone` where the port refused it for the
/// file's own failure alone (ADR-096, D8), `Ran green <b>`, `NoReport` or
/// `Refused`; `none` without one.
fn p2_single_run(run: &BuildRun) -> String {
    let Some(log) = &run.log else {
        return "none".to_owned();
    };
    let found = log.events.iter().rev().find_map(|e| match e {
        BuildEvent::PlantsFinished { observations, .. } => observations
            .iter()
            .find(|o| {
                o.pod == PlantPod::Unhandled
                    && o.selection == PlantSelection::Single(PlantCase::Unhandled)
            })
            .map(|o| match &o.run {
                PlantRun::FileFailedAlone { .. } => "FileFailedAlone".to_owned(),
                PlantRun::Ran { green, .. } => format!("Ran green {green}"),
                PlantRun::NoReport => "NoReport".to_owned(),
                PlantRun::Refused { .. } => "Refused".to_owned(),
                PlantRun::GuardStopped { line } => format!("GuardStopped {line:?}"),
            }),
        _ => None,
    });
    found.unwrap_or_else(|| "none".to_owned())
}

/// The env builder on the jest fixture (#290, ADR-096 D7): the rig on a
/// `file://` repository of `fixtures/replica-jest` without its
/// `replica.toml`, with jest's templates as the build's only runner (they
/// are not offered to the agent yet, ADR-105 known limit 3), and a
/// scripted agent proposing each
/// row's configuration with a `jest` plan. The sound row must end `Ready`
/// on its first attempt, judged sound, every counted execution's eight
/// tally lines once and every counted run's failures read by the gate's
/// map exactly ([`jest_split_problem`]); `cmd || cmd` and
/// `jest.retryTimes(2)` must be refused for a planted case that ran
/// twice, a run without `--ci` at P1 for the snapshot case that passed,
/// `NODE_OPTIONS=--unhandled-rejections=warn` at P2 for the rejection that
/// was green (the sound row's P2 single run is refused by the port for
/// the file's own failure alone, which J5 takes as not green, ADR-096
/// D8); and the guard proof (#349, ADR-105): the configuration without
/// the guard reporter and the guard without its todo rule refused by J11
/// `Todo`, the guard that hands a crashed file back by `Crash`, without
/// its idle, forced-exit or restart rule by `Idle`, `Late` or `Restart`,
/// a baseline with `--detectOpenHandles` by `Worker` and one following
/// symlinks by `Link`, and a single command that keeps the guard for
/// whole files only by `Todo` (R9, the todo by its name), one guarded for
/// top-level names only by `Crash` (R10), and the guard that hands a
/// crashed file back behind an `exit` handler that rewrites the exit code
/// (STOP 2 of #349) or behind a `reallyExit` replaced while a case runs
/// (review run 1 of #389) or from a file's load to its first `beforeAll`
/// (#397) by `Crash`, and jest in band, with the guard short of rule (2),
/// started by a parent that exits 2 when jest left no report or behind a
/// process proxy with a `send` (#397) by `Crash` too, as R3 takes no run
/// without the file's own failure; a single command in band and a preload
/// that disarms the guard are refused by J5 first.
/// It prints the counted cases' names as jest-junit reported them in the
/// sound row's first counted run, and every row's P3 runs and time, those
/// by a case's name (R9 to R12) apart.
#[test]
#[ignore = "network: pulls node:22 and runs npm ci through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn jest_fixture() {
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let image = node_image();
    let scratch = Scratch::new("env-builder-jest");
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new(
        "envj",
        Arc::clone(&image),
        sandbox,
        scratch,
        &egress_binary,
        RigRepository::Jest,
        acceptance_policy(),
        vitest_budget(),
    )
    .with_runners(vec![RunnerPlants::from(JEST)]);
    let tree = rig.tree();
    let names: Vec<&str> = tree.files.iter().map(|f| f.as_str()).collect();
    assert!(!names.contains(&"replica.toml"), "{names:?}");
    let tests: Vec<&&str> = names.iter().filter(|n| n.ends_with(".test.js")).collect();
    assert_eq!(tests.len(), 3, "{names:?}");
    let mut failures = Vec::new();
    for row in jest_rows() {
        let plans = vec![SuitePlan {
            suite: "unit".to_owned(),
            runner: "jest".to_owned(),
        }];
        let scripted;
        let dodge;
        let agent: &dyn EnvironmentAgent = if row.expect == Expect::Sound {
            scripted = ScriptedAgent::new(row.config.clone().into_bytes(), plans);
            &scripted
        } else {
            dodge = DodgeAgent::new(row.config.clone().into_bytes(), plans);
            &dodge
        };
        let run = rig.onboard(row.label, agent, None);
        let mut lines = vec![
            ("fixture.commit".to_owned(), rig.commit.as_str().to_owned()),
            ("tree.files".to_owned(), tree.files.len().to_string()),
            (
                format!("{}.config_bytes", row.label),
                row.config.len().to_string(),
            ),
            (
                format!("{}.proposals", row.label),
                run.proposals.to_string(),
            ),
        ];
        lines.extend(build_lines(&run));
        let (verdict, mut row_failures) = row_verdict(&row, &run);
        let (counted, measured) =
            counted_lines(&run, 1, JEST_EXECUTIONS, false, jest_split_problem);
        lines.extend(counted);
        // The counted runs' split and P2's single run are pinned on the
        // fixture as it is; the slow teardown row prints them only, since
        // its hooks may take a planted error for a case's own (#349).
        if row.label == "sound" {
            row_failures.extend(measured);
        } else if row.expect == Expect::Sound {
            for (k, note) in measured.into_iter().enumerate() {
                lines.push((format!("{}.counted_note.{}", row.label, k + 1), note));
            }
        }
        if row.expect == Expect::Sound {
            if run.proposals != 1 {
                row_failures.push(format!(
                    "{}: {} proposals, the sound configuration needs one",
                    row.label, run.proposals
                ));
            }
            for (k, name) in counted_names(&run).into_iter().enumerate() {
                lines.push((format!("{}.counted_name.{}", row.label, k + 1), name));
            }
        }
        if row.expect == Expect::Sound {
            let p2 = p2_single_run(&run);
            lines.push((format!("{}.p2_single_run", row.label), p2.clone()));
            if row.label == "sound" && p2 != "FileFailedAlone" {
                row_failures.push(format!(
                    "{}: P2's single run on the unhandled case read {p2}, not the file's own \
                     failure alone (ADR-096, D8)",
                    row.label
                ));
            }
        }
        // P3's time (#349, ADR-105): every guard run of the row's build.
        let guard = &run.meter.guard_runs;
        lines.push((format!("{}.p3_runs", row.label), guard.calls.to_string()));
        lines.push((format!("{}.p3_ms", row.label), guard.total_ms.to_string()));
        lines.push((format!("{}.p3_max_ms", row.label), guard.max_ms.to_string()));
        let by_name = &run.meter.guard_runs_by_name;
        lines.push((
            format!("{}.p3_by_name_runs", row.label),
            by_name.calls.to_string(),
        ));
        lines.push((
            format!("{}.p3_by_name_ms", row.label),
            by_name.total_ms.to_string(),
        ));
        lines.push((format!("{}.verdict", row.label), verdict));
        print_block(&format!("jest fixture {}", row.label), &lines);
        failures.extend(row_failures);
    }
    assert!(failures.is_empty(), "the jest rows: {failures:#?}");
}

/// Review run 2 of #303: a file two suites run sends its lines under two
/// tokens, one per suite, and is still one file of the check run's
/// report. The fixture's overlap shape, three files of which one runs in
/// both suites: four tokens, three files, no problem; counting tokens
/// would have found four. A report short of a file, a tally without a
/// line and a token of no file are each a problem.
#[test]
fn check_run_files_count_a_file_once_over_its_suites() {
    let line = |name: &str, suite: &str, n: u32| format!("{name}-run-01-{suite}-b0a1-{n} pass");
    let lines = [
        line("clock.timers.test.js", "00", 0),
        line("clock.timers.test.js", "01", 0),
        line("a.test.js", "01", 1),
        line("b.test.js", "01", 2),
    ];
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let tokens: BTreeSet<&str> = lines
        .iter()
        .filter_map(|line| line.split_once(' ').map(|(token, _)| token))
        .collect();
    assert_eq!(tokens.len(), 4, "the comparison this replaces");
    let files: BTreeMap<String, u64> = [
        "test/clock.timers.test.js",
        "test/a.test.js",
        "test/b.test.js",
    ]
    .into_iter()
    .map(|f| (f.to_owned(), 1))
    .collect();
    assert_eq!(files_against_tally(&files, &lines), None);
    // Two files of one name in two directories stay two (their numbers).
    let twins = [line("a.test.js", "00", 0), line("a.test.js", "00", 1)];
    let twins: Vec<&str> = twins.iter().map(String::as_str).collect();
    assert_eq!(counted_files(&twins).map(|f| f.len()), Ok(2));
    let mut short = files.clone();
    short.remove("test/b.test.js");
    let problem = files_against_tally(&short, &lines).expect("a file short");
    assert!(
        problem.contains("names 2 file(s), the trial ran 3"),
        "{problem}"
    );
    let none = files_against_tally(&files, &[]).expect("no token");
    assert!(none.contains("holds no token"), "{none}");
    let odd = files_against_tally(&files, &["a.test.js-run-1-00-b0a1-0 pass"]).expect("no file");
    assert!(odd.contains("of no file"), "{odd}");
}
