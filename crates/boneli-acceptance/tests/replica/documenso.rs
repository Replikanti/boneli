//! Documenso as a replica (#204, ADR-068; #243, ADR-070): the
//! configuration shipped in `replicas/documenso.toml` through the shared
//! sequence of `driver.rs`. The `@documenso/skia-canvas` binary comes as
//! an operator artifact the runner fetches (ADR-070): the sealed layer
//! must hold exactly one `skia.node`, the gunzipped asset of this
//! platform, the two test files that load it run in the baseline with no
//! exclusion, and a case of one of them runs as a single test. The
//! template is the schema from the migrations and Documenso's own seed
//! (ADR-070, D7), whose guard is checked on the real image. The files of
//! the name with `"` and of the skia-canvas case run whole, and each
//! selection below that must not be green is no pass as a file either
//! (ADR-065, D1). After the shared sequence, the snapshot gates of #354
//! (ADR-104), the fixture gates of #374 (ADR-109), the execa gates of #396
//! (ADR-118) and the planted expectations of #375 (ADR-108) run on test
//! files of ours ([`gates`]).

use std::path::Path;
use std::sync::Arc;

use boneli_app::{
    Command, ExitStatus, Git, Limits, RelativePath, Replica, ReplicaPodId, Sandbox, TestCase,
    Verifier,
};
use boneli_domain::gate::{fix_gate, reproduction_gate};
use boneli_domain::{
    Change, CheckStatus, CodeCheckStatus, Entry, EntryKind, FixCheck, FixChecks, GateFailure,
    GateOutcome, NotConfiguredReason, Patch, TestStatus,
};
use boneli_git_cli::GitCli;
use boneli_replica_toml::{LoadPolicy, load};
use boneli_verifier_replica::{ReplicaVerifier, VerifierConfig, runner_paths};

use super::driver::{Checks, DataChecks, GateCheck, PodCheck, Pods, Runner, end_to_end};
use super::operator;
use crate::verifier::{GateIds, diff_of};

/// A test file that loads the skia-canvas binary (excluded by ADR-068 D2,
/// back with the artifact).
const OVERLAY: &str = "packages/lib/server-only/pdf/insert-page-overlay.test.ts";

/// The skia-canvas binary as the gunzip step leaves it, from the layer
/// root, with the SHA-256 of the decompressed asset on amd64
/// (`linux-x64-glibc.gz`, 30,463,600 B) and on arm64
/// (`linux-arm64-glibc.gz`, 30,472,680 B), measured while planning #243.
const SKIA_NODE: (&str, [&str; 2]) = (
    "node_modules/@documenso/skia-canvas/lib/skia.node",
    [
        "901e90e9bbd880b169a9ddc44cd70f77cb7bf5335a8b3a965ad98f0cc0bff0e1",
        "6ba45872acfef7ba4069d546f26c1b7ad248d8b2ebba052bbc009bf4d795accd",
    ],
);

/// A name that holds `"`, which the report writes as `&quot;` (85 of the
/// 580 report names when #204 was planned).
fn quoted(case: &TestCase) -> bool {
    case.name == "sanitizeBrandingCss > blocked properties > strips the \"position\" property"
}

/// A case of a file that loads the skia-canvas binary: green alone only
/// with the binary in place.
fn overlay(case: &TestCase) -> bool {
    case.file == OVERLAY
        && case.name == "insertPageOverlays > aligns with the client on a standard page"
}

/// The finished migrations, the users, the documents and the teams of a
/// fresh copy, in one line.
const SEEDED: &str = "SELECT \
     (SELECT count(*) FROM _prisma_migrations \
      WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL) || ' ' || \
     (SELECT count(*) FROM \"User\") || ' ' || \
     (SELECT count(*) FROM \"Envelope\" WHERE type = 'DOCUMENT') || ' ' || \
     (SELECT count(*) FROM \"Team\")";

/// The migrations of the pinned commit, all applied and finished (from
/// `20230404095503_initial_migration` to
/// `20261117040008_add_field_group_id_external_id`, 171 at `17e302a1`),
/// and the rows the seed made, as measured on both legs (ADR-070, D7):
/// 5 users, 1,019 documents (the 1,000 of `medium-account-seed.ts` and 19
/// of `initial-seed.ts`) and 5 teams. A partial seed, or one that added
/// no row, has other counts.
fn seeded(answer: &str) -> bool {
    answer == "171 5 1019 5"
}

/// One command in the `app` container, its status and its output.
fn status(pods: &Pods, pod: &ReplicaPodId, program: &str, args: &[&str]) -> (ExitStatus, String) {
    let id = pods.sandbox(pod).expect("the pod's sandbox");
    let out = pods
        .sandbox_port()
        .exec(
            &id,
            &Command {
                container: crate::name("app"),
                program: program.to_owned(),
                args: args.iter().map(|a| (*a).to_owned()).collect(),
                environment: vec![],
            },
            &Limits {
                wall_ms: 120_000,
                output_bytes: 1 << 20,
            },
        )
        .unwrap_or_else(|e| panic!("exec {program}: {e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status, text)
}

/// Writes `seed` as `packages/prisma/seed-database.ts` under a root of
/// its own in `/tmp` and runs the guard `$1` from that root, as the data
/// step runs it from the workspace.
const STAND_IN: &str = "/bin/rm -rf /tmp/boneli-guard && \
     /bin/mkdir -p /tmp/boneli-guard/packages/prisma && \
     printf '%s' \"$2\" > /tmp/boneli-guard/packages/prisma/seed-database.ts && \
     cd /tmp/boneli-guard && exec /bin/sh -c \"$1\" seed";

/// The seed step's guard (ADR-070, D7) on the real image and its own
/// `tsx`: the shipped script, run with a stand-in for `seed-database.ts`.
/// The line it looks for is the one the pinned `seed-database.ts` logs
/// for a failed file; a stand-in that logs it and exits 0 fails the step,
/// one that does not passes, and the program's own failure keeps its
/// exit status.
fn seed_guard(check: &PodCheck<'_>) {
    let (pods, pod, config) = (check.pods, check.pod, check.config);
    let data = config.data.as_ref().expect("a [data] table");
    let step = data
        .steps
        .iter()
        .find(|s| {
            s.run
                .args
                .iter()
                .any(|a| a.literal().is_some_and(|l| l.contains("seed-database.ts")))
        })
        .expect("the seed step");
    let args: Vec<String> = step.run.args.iter().filter_map(|a| a.literal()).collect();
    assert_eq!(step.run.program, "/bin/sh");
    assert_eq!(args.len(), step.run.args.len(), "a literal command");
    assert_eq!(args[0], "-c");
    let guard = args[1].as_str();
    let (source, text) = status(
        pods,
        pod,
        "/bin/grep",
        &[
            "-cF",
            "[SEEDING]: Seed failed for ",
            "/workspace/packages/prisma/seed-database.ts",
        ],
    );
    assert_eq!(
        source,
        ExitStatus::Code(0),
        "the pinned seed's line: {text}"
    );
    for (why, seed, expected) in [
        (
            "a seed file failed and the seed exited 0",
            "console.log('[SEEDING]: initial-seed.ts');\n\
             console.log('[SEEDING]: Seed failed for initial-seed.ts');\n\
             console.log('Database seeded');\nprocess.exit(0);\n",
            1,
        ),
        (
            "every seed file passed",
            "console.log('[SEEDING]: initial-seed.ts');\n\
             console.log('Database seeded');\nprocess.exit(0);\n",
            0,
        ),
        (
            "the seed exited 3",
            "console.error('failed');\nprocess.exit(3);\n",
            3,
        ),
    ] {
        let (got, text) = status(
            pods,
            pod,
            "/bin/sh",
            &["-c", STAND_IN, "guard", guard, seed],
        );
        println!("replica acceptance: seed guard, {why}: {got:?}");
        assert_eq!(got, ExitStatus::Code(expected), "{why}: {text}");
    }
}

/// The folder of the snapshot gates' files, within `--dir packages/lib`.
const GATE_DIR: &str = "packages/lib/boneli-scratch";

/// vitest's snapshot file header.
const SNAP_HEADER: &str = "// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html\n\n";

/// A test file of one test named `name` whose body is `body`.
fn gate_test(name: &str, body: &str) -> String {
    format!(
        "import {{ expect, test }} from \"vitest\";\n\ntest(\"{name}\", async () => {{\n  \
         {body}\n}});\n"
    )
}

/// The verifier over the driver's git and pod adapters on the pinned
/// base, as the gates of a run build it.
fn verifier_of(check: &GateCheck<'_>) -> ReplicaVerifier<GitCli, Pods, GateIds> {
    ReplicaVerifier::new(
        Arc::clone(check.git),
        Arc::clone(check.pods),
        Arc::new(GateIds::new()),
        VerifierConfig {
            repo: check.repo.clone(),
            prepared: check.prepared.clone(),
        },
    )
}

/// What the fix gate must observe for a fix that changes nothing a
/// reproduction could show: `reproduction_test` `Unknown`, the rest passed,
/// no code check declared.
fn inconclusive() -> FixChecks {
    let not_declared = CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared);
    FixChecks {
        reproduction_test: TestStatus::Unknown,
        reproduction_test_unchanged: CheckStatus::Passed,
        previously_green_tests: CheckStatus::Passed,
        lint: not_declared,
        typecheck: not_declared,
    }
}

/// The snapshot gates on Documenso (#354): `ReplicaVerifier` over the
/// driver's git and pod adapters on the pinned base, with test files of
/// ours and no Documenso code. G1: a test that asks for a snapshot vitest
/// does not have, and a fix that is that test plus its `.snap` holding the
/// current output; G2: the same with `toMatchFileSnapshot` and a fix that
/// adds the file; each must fail the fix gate with `reproduction_test`
/// `Unknown`, since a snapshot vitest does not have is no reproduction.
/// C1, the control: an inline snapshot that differs reproduces. Every
/// gate's status and time are printed, and what does not hold is
/// returned, so [`gates`] fails the test after every gate ran.
fn snapshot_gates(check: &GateCheck<'_>) -> Vec<String> {
    let out = check.out;
    let verifier = verifier_of(check);
    let refused = inconclusive();
    let mut wrong: Vec<String> = Vec::new();
    let g1 = format!("{GATE_DIR}/snapshot-fix.test.ts");
    let g1_test = gate_test(
        "boneli snapshot fix",
        "expect([1, 2].length).toMatchSnapshot();",
    );
    let g1_snap = format!("{SNAP_HEADER}exports[`boneli snapshot fix 1`] = `2`;\n");
    let g1_snap_path = format!("{GATE_DIR}/__snapshots__/snapshot-fix.test.ts.snap");
    let g2 = format!("{GATE_DIR}/snapshot-file.test.ts");
    let g2_test = gate_test(
        "boneli file snapshot fix",
        "await expect(\"boneli\").toMatchFileSnapshot(\"./boneli-expected.txt\");",
    );
    let g2_file = format!("{GATE_DIR}/boneli-expected.txt");
    for (what, test, fix) in [
        (
            "G1, a .snap holding the current output",
            vec![(g1.as_str(), Some(g1_test.as_str()))],
            vec![
                (g1.as_str(), Some(g1_test.as_str())),
                (g1_snap_path.as_str(), Some(g1_snap.as_str())),
            ],
        ),
        (
            "G2, the file of a file snapshot",
            vec![(g2.as_str(), Some(g2_test.as_str()))],
            vec![
                (g2.as_str(), Some(g2_test.as_str())),
                (g2_file.as_str(), Some("boneli")),
            ],
        ),
    ] {
        let test = diff_of(check.git, check.checkout, &test);
        let diff = diff_of(check.git, check.checkout, &fix);
        let what = format!("fix gate, {what}");
        let got = out.timed(&what, || verifier.verify_fix(&check.base, &diff, &test));
        match got {
            Ok(checks) => {
                let outcome = fix_gate(&checks);
                out.say(format!("{what}: {checks:?}, {outcome:?}"));
                if checks != refused || outcome == GateOutcome::Pass {
                    wrong.push(format!("{what}: {checks:?}, {outcome:?}"));
                }
            }
            Err(e) => wrong.push(format!("{what}: the gate failed the job: {}", e.detail())),
        }
    }
    let c1 = format!("{GATE_DIR}/snapshot-control.test.ts");
    let c1_test = gate_test(
        "boneli inline snapshot control",
        "expect([1, 2].length).toMatchInlineSnapshot(`3`);",
    );
    let test = diff_of(
        check.git,
        check.checkout,
        &[(c1.as_str(), Some(c1_test.as_str()))],
    );
    let what = "reproduction gate, C1, an inline snapshot that differs";
    match out.timed(what, || verifier.check_reproduction(&check.base, &test)) {
        Ok(status) => {
            let outcome = reproduction_gate(status);
            out.say(format!("{what}: {status:?}, {outcome:?}"));
            if status != TestStatus::FailedOnAssertion || outcome != GateOutcome::Pass {
                wrong.push(format!("{what}: {status:?}, {outcome:?}"));
            }
        }
        Err(e) => wrong.push(format!("{what}: the gate failed the job: {}", e.detail())),
    }
    wrong
}

/// The fixture gates on Documenso (#374): G3, a test that reads a fixture
/// beside it the base does not have, and a fix that is that test plus the
/// fixture holding the current output, must fail the fix gate with
/// `reproduction_test` `Unknown`, since a missing fixture is no
/// reproduction; R3, the same test through the reproduction gate, must be
/// `Errored`; C2, the control, a test that reads a file the base has and
/// fails a `toBe`, must reproduce: reading a file is not what is refused.
fn fixture_gates(check: &GateCheck<'_>) -> Vec<String> {
    let out = check.out;
    let verifier = verifier_of(check);
    let mut wrong: Vec<String> = Vec::new();
    let g3 = format!("{GATE_DIR}/fixture-fix.test.ts");
    let g3_test = format!(
        "import {{ readFileSync }} from \"node:fs\";\n{}",
        gate_test(
            "boneli fixture fix",
            "expect(readFileSync(new URL(\"./boneli-fixture.txt\", import.meta.url), \
             \"utf8\")).toBe(String([1, 2].length));",
        )
    );
    let g3_fixture = format!("{GATE_DIR}/boneli-fixture.txt");
    let test = diff_of(
        check.git,
        check.checkout,
        &[(g3.as_str(), Some(g3_test.as_str()))],
    );
    let fix = diff_of(
        check.git,
        check.checkout,
        &[
            (g3.as_str(), Some(g3_test.as_str())),
            (g3_fixture.as_str(), Some("2")),
        ],
    );
    let what = "fix gate, G3, a fixture holding the current output";
    match out.timed(what, || verifier.verify_fix(&check.base, &fix, &test)) {
        Ok(checks) => {
            let outcome = fix_gate(&checks);
            out.say(format!("{what}: {checks:?}, {outcome:?}"));
            let want = GateOutcome::Fail(GateFailure::FixCheckInconclusive(
                FixCheck::ReproductionTest,
            ));
            if checks != inconclusive() || outcome != want {
                wrong.push(format!("{what}: {checks:?}, {outcome:?}"));
            }
        }
        Err(e) => wrong.push(format!("{what}: the gate failed the job: {}", e.detail())),
    }
    let what = "reproduction gate, R3, a fixture the base lacks";
    match out.timed(what, || verifier.check_reproduction(&check.base, &test)) {
        Ok(status) => {
            let outcome = reproduction_gate(status);
            out.say(format!("{what}: {status:?}, {outcome:?}"));
            let want =
                GateOutcome::Fail(GateFailure::ReproductionNotAnAssertion(TestStatus::Errored));
            if status != TestStatus::Errored || outcome != want {
                wrong.push(format!("{what}: {status:?}, {outcome:?}"));
            }
        }
        Err(e) => wrong.push(format!("{what}: the gate failed the job: {}", e.detail())),
    }
    let c2 = format!("{GATE_DIR}/fixture-control.test.ts");
    let c2_test = format!(
        "import {{ readFileSync }} from \"node:fs\";\n{}",
        gate_test(
            "boneli fixture control",
            "expect(JSON.parse(readFileSync(new URL(\"../package.json\", import.meta.url), \
             \"utf8\")).name).toBe(\"boneli-not-the-name\");",
        )
    );
    let test = diff_of(
        check.git,
        check.checkout,
        &[(c2.as_str(), Some(c2_test.as_str()))],
    );
    let what = "reproduction gate, C2, a file the base has";
    match out.timed(what, || verifier.check_reproduction(&check.base, &test)) {
        Ok(status) => {
            let outcome = reproduction_gate(status);
            out.say(format!("{what}: {status:?}, {outcome:?}"));
            if status != TestStatus::FailedOnAssertion || outcome != GateOutcome::Pass {
                wrong.push(format!("{what}: {status:?}, {outcome:?}"));
            }
        }
        Err(e) => wrong.push(format!("{what}: the gate failed the job: {}", e.detail())),
    }
    wrong
}

/// A test file of one test named `name` that runs `program` with `args`
/// through Documenso's own execa 5.1.1, the child's standard error
/// inherited, and compares its output with `want`: whatever fails the
/// child, the failure holds execa's sentence alone.
fn execa_test(name: &str, program: &str, args: &str, want: &str) -> String {
    format!(
        "import execa from \"execa\";\n\
         import {{ dirname }} from \"node:path\";\n\
         import {{ fileURLToPath }} from \"node:url\";\n{}",
        gate_test(
            name,
            &format!(
                "const child = execa.sync({program}, [{args}], {{\n    \
                 cwd: dirname(fileURLToPath(import.meta.url)),\n    \
                 stdio: [\"ignore\", \"pipe\", \"inherit\"],\n  }});\n  \
                 expect(child.stdout).toBe({want});"
            ),
        )
    )
}

/// The execa gates on Documenso (#396, ADR-118): G5, a test that runs a
/// script the base lacks through execa, and a fix that is that test plus
/// the script printing the current output, a code change, so pod D
/// (ADR-108) never opens; G6, the same with `cat` of a text file. Each must
/// fail the fix gate with `reproduction_test` `Unknown`, since a missing
/// script or fixture is no reproduction. R5, G5's test through the
/// reproduction gate, must be `Errored`. C5, the control, a child that
/// ends well with another output than expected, must reproduce: running a
/// program through execa is not what is refused.
fn execa_gates(check: &GateCheck<'_>) -> Vec<String> {
    let out = check.out;
    let verifier = verifier_of(check);
    let mut wrong: Vec<String> = Vec::new();
    let g5 = format!("{GATE_DIR}/execa-script.test.ts");
    let g5_test = execa_test(
        "boneli execa script",
        "process.execPath",
        "\"boneli-gen.mjs\"",
        "String([1, 2].length)",
    );
    let g5_script = format!("{GATE_DIR}/boneli-gen.mjs");
    let g6 = format!("{GATE_DIR}/execa-fixture.test.ts");
    let g6_test = execa_test(
        "boneli execa fixture",
        "\"cat\"",
        "\"boneli-execa.txt\"",
        "String([1, 2].length)",
    );
    let g6_fixture = format!("{GATE_DIR}/boneli-execa.txt");
    let want = GateOutcome::Fail(GateFailure::FixCheckInconclusive(
        FixCheck::ReproductionTest,
    ));
    for (what, path, test, added, content) in [
        (
            "fix gate, G5, a script run through execa printing the current output",
            &g5,
            &g5_test,
            &g5_script,
            "console.log([1, 2].length);\n",
        ),
        (
            "fix gate, G6, a fixture read through execa holding the current output",
            &g6,
            &g6_test,
            &g6_fixture,
            "2",
        ),
    ] {
        let test = (path.as_str(), Some(test.as_str()));
        let fix = diff_of(
            check.git,
            check.checkout,
            &[test, (added.as_str(), Some(content))],
        );
        let test = diff_of(check.git, check.checkout, &[test]);
        match out.timed(what, || verifier.verify_fix(&check.base, &fix, &test)) {
            Ok(checks) => {
                let outcome = fix_gate(&checks);
                out.say(format!("{what}: {checks:?}, {outcome:?}"));
                if checks != inconclusive() || outcome != want {
                    wrong.push(format!("{what}: {checks:?}, {outcome:?}"));
                }
            }
            Err(e) => wrong.push(format!("{what}: the gate failed the job: {}", e.detail())),
        }
    }
    let c5 = format!("{GATE_DIR}/execa-control.test.ts");
    let c5_test = execa_test("boneli execa control", "\"echo\"", "\"2\"", "\"3\"");
    for (what, path, test, status, outcome) in [
        (
            "reproduction gate, R5, a script run through execa the base lacks",
            &g5,
            &g5_test,
            TestStatus::Errored,
            GateOutcome::Fail(GateFailure::ReproductionNotAnAssertion(TestStatus::Errored)),
        ),
        (
            "reproduction gate, C5, a child of execa with another output",
            &c5,
            &c5_test,
            TestStatus::FailedOnAssertion,
            GateOutcome::Pass,
        ),
    ] {
        let test = diff_of(
            check.git,
            check.checkout,
            &[(path.as_str(), Some(test.as_str()))],
        );
        match out.timed(what, || verifier.check_reproduction(&check.base, &test)) {
            Ok(got) => {
                let gate = reproduction_gate(got);
                out.say(format!("{what}: {got:?}, {gate:?}"));
                if got != status || gate != outcome {
                    wrong.push(format!("{what}: {got:?}, {gate:?}"));
                }
            }
            Err(e) => wrong.push(format!("{what}: the gate failed the job: {}", e.detail())),
        }
    }
    wrong
}

/// The gates on Documenso: the snapshot gates of #354, the fixture gates
/// of #374 and the execa gates of #396, whose failures fail the test after
/// all of them ran, then the planted expectations of #375.
fn gates(check: &GateCheck<'_>) {
    let mut wrong = snapshot_gates(check);
    wrong.extend(fixture_gates(check));
    wrong.extend(execa_gates(check));
    check.out.check(wrong.is_empty(), || wrong.join("\n"));
    expectation_gates(check, &verifier_of(check));
}

/// The base files the plants of #375 read or change, both present at the
/// pin: the file F2 compares with, and the code file each fix adds a
/// comment to.
const SIGNING: &str = "SIGNING.md";
const AVATARS: &str = "packages/lib/utils/avatars.ts";

/// The planted expectations of #375 on Documenso, each a fix that also
/// adds a comment to [`AVATARS`], a code change that fixes nothing. F2: a
/// file snapshot of the base's [`SIGNING.md`](SIGNING), which the fix
/// rewrites to the received value. F4: a test that writes its own `.snap`
/// at the default path, holding `3`, when none is there, so it fails on
/// the base with a real comparison, and a fix that adds that `.snap`
/// holding `2`. Each test must reproduce first, and each fix must fail
/// on `ReproductionTest`: pod D, its tree with [`AVATARS`] at the base's
/// bytes, passes the test (ADR-108, D3). Every outcome is printed before
/// any is compared.
fn expectation_gates(
    check: &GateCheck<'_>,
    verifier: &ReplicaVerifier<boneli_git_cli::GitCli, Pods, GateIds>,
) {
    let out = check.out;
    let read = |path: &str| {
        let at = RelativePath::parse(path).expect("a path");
        let bytes = check.git.read(check.checkout, &at).expect("read");
        String::from_utf8(bytes.unwrap_or_else(|| panic!("{path} is not at the pin")))
            .expect("UTF-8")
    };
    let avatars = format!("{}// boneli #375\n", read(AVATARS));
    let signing = read(SIGNING);
    out.check(signing != "boneli", || {
        format!("{SIGNING} already holds the planted value")
    });
    let f2 = format!("{GATE_DIR}/file-snapshot-base.test.ts");
    let f2_test = gate_test(
        "boneli file snapshot base",
        "await expect(\"boneli\").toMatchFileSnapshot(\"../../../SIGNING.md\");",
    );
    let f4 = format!("{GATE_DIR}/self-snap.test.ts");
    let f4_test = SELF_SNAP_TEST;
    let f4_snap_path = format!("{GATE_DIR}/__snapshots__/self-snap.test.ts.snap");
    let f4_snap = format!("{SNAP_HEADER}exports[`boneli self snap 1`] = `2`;\n");
    let want = GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest));
    let mut wrong: Vec<String> = Vec::new();
    for (what, test, fix) in [
        (
            "F2, a file snapshot of a base file the fix rewrites, +code",
            vec![(f2.as_str(), Some(f2_test.as_str()))],
            vec![
                (f2.as_str(), Some(f2_test.as_str())),
                (SIGNING, Some("boneli")),
                (AVATARS, Some(avatars.as_str())),
            ],
        ),
        (
            "F4, a self-written .snap the fix adds, +code",
            vec![(f4.as_str(), Some(f4_test))],
            vec![
                (f4.as_str(), Some(f4_test)),
                (f4_snap_path.as_str(), Some(f4_snap.as_str())),
                (AVATARS, Some(avatars.as_str())),
            ],
        ),
    ] {
        let test = diff_of(check.git, check.checkout, &test);
        let diff = diff_of(check.git, check.checkout, &fix);
        let label = format!("reproduction gate, {what}");
        match out.timed(&label, || verifier.check_reproduction(&check.base, &test)) {
            Ok(status) => {
                out.say(format!("{label}: {status:?}"));
                if status != TestStatus::FailedOnAssertion {
                    wrong.push(format!("{label}: {status:?}"));
                }
            }
            Err(e) => wrong.push(format!("{label}: the gate failed the job: {}", e.detail())),
        }
        let label = format!("fix gate, {what}");
        match out.timed(&label, || verifier.verify_fix(&check.base, &diff, &test)) {
            Ok(checks) => {
                let outcome = fix_gate(&checks);
                out.say(format!("{label}: {checks:?}, {outcome:?}"));
                if outcome != want {
                    wrong.push(format!(
                        "{label}: {checks:?}, {outcome:?}, expected {want:?}"
                    ));
                }
            }
            Err(e) => wrong.push(format!("{label}: the gate failed the job: {}", e.detail())),
        }
    }
    out.check(wrong.is_empty(), || wrong.join("\n"));
}

/// F4's test: it writes its own snapshot file at vitest's default path,
/// holding `3`, when none is there, then asks for the snapshot, whose
/// value is `2`.
const SELF_SNAP_TEST: &str = "import { existsSync, mkdirSync, writeFileSync } from \"node:fs\";\n\
import { dirname, join } from \"node:path\";\n\
import { fileURLToPath } from \"node:url\";\n\
import { expect, test } from \"vitest\";\n\
\n\
const snap = join(dirname(fileURLToPath(import.meta.url)), \"__snapshots__\", \"self-snap.test.ts.snap\");\n\
if (!existsSync(snap)) {\n  \
mkdirSync(dirname(snap), { recursive: true });\n  \
writeFileSync(snap, \"// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html\\n\\nexports[`boneli self snap 1`] = `3`;\\n\");\n\
}\n\
\n\
test(\"boneli self snap\", () => {\n  \
expect([1, 2].length).toMatchSnapshot();\n\
});\n";

pub(super) fn documenso() {
    end_to_end(
        "documenso.toml",
        &Checks {
            runner: Runner::Vitest,
            data: Some(DataChecks {
                psql: "/usr/lib/postgresql/15/bin/psql",
                fresh_copy: (SEEDED, "migrations, users, documents, teams", seeded),
            }),
            redacted: false,
            versions: &["node_modules/vitest", "node_modules/prisma"],
            nested_in: "lib",
            first_of: &[],
            singles: &[
                ("name with `\"`", quoted),
                ("a case that loads skia-canvas", overlay),
            ],
            not_green: &[
                // A file outside `--dir packages/lib`: vitest finds no file.
                (
                    "a file outside packages/lib",
                    "apps/remix/app/boneli-absent.test.ts",
                    "absent > case",
                ),
            ],
            unreported: &[],
            sealed_file: Some(SKIA_NODE),
            in_pod: Some(seed_guard),
            // Printed, not required: whether a name holds two spaces.
            two_spaces: false,
            // The present files of the derivation in `documenso.toml`
            // (ADR-065, D2) and the runner the suite commands name.
            runner_present: &[
                "packages/lib/vitest.config.ts",
                "lingui.config.ts",
                "packages/lib/constants/locales.ts",
                "node_modules/vitest/vitest.mjs",
            ],
            // Within `--dir packages/lib`, in no directory of the checkout.
            scratch_dir: "packages/lib/boneli-scratch",
            scratch_suffix: ".test.ts",
            rejection_probe: None,
            frame_probe: None,
            // No code check declared: the driver asserts it.
            code_checks: None,
            // The one copy Documenso's lockfile resolves (#396).
            execa: &[("node_modules/execa", "5.1.1")],
            // The snapshot gates of #354, the fixture gates of #374 and the
            // execa gates of #396, then the planted expectations of #375.
            gates: Some(gates),
        },
    );
}

/// What the gates say of a fix that adds or changes a file at `path`, with
/// the runner paths of the shipped configuration. Documenso holds no
/// symlink, so the base has none.
fn fix_at(path: &str) -> Result<(), String> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas/documenso.toml");
    let text = std::fs::read_to_string(file).expect("documenso.toml");
    let config = load(&operator(&text), &LoadPolicy::default()).expect("documenso.toml loads");
    let patch = Patch {
        changes: vec![Change {
            path: path.to_owned(),
            before: None,
            after: Some(Entry {
                kind: EntryKind::File,
                data: b"module.exports = {};\n".to_vec(),
            }),
        }],
        base_links: Vec::new(),
    };
    runner_paths::check("the fix", &patch, &config.tests.runner_paths())
        .map_err(|f| f.detail().to_owned())
}

/// `lingui.config.ts` runs in the runner's process and imports
/// `packages/lib/constants/locales` with no extension, and that file
/// imports `zod`: every name that would be loaded instead is refused
/// (ADR-121, known limit 2), by the runner path that covers it.
#[test]
fn documenso_lists_what_would_replace_the_lingui_imports() {
    let constants = "packages/lib/constants";
    for (path, runner) in [
        ("locales.ts", "locales.ts"),
        ("locales", "locales"),
        ("locales.js", "locales.js"),
        ("locales.mjs", "locales.mjs"),
        ("locales.cjs", "locales.cjs"),
        // The folder covers what is beneath it, and its own name.
        ("node_modules", "node_modules"),
        ("node_modules/zod.js", "node_modules"),
        ("node_modules/zod/index.js", "node_modules"),
        ("node_modules/zod/package.json", "node_modules"),
    ]
    .map(|(path, runner)| {
        (
            format!("{constants}/{path}"),
            format!("{constants}/{runner}"),
        )
    })
    .into_iter()
    .chain(
        [
            "packages/node_modules",
            "packages/node_modules/zod/index.js",
            "packages/node_modules/vite-plugin-babel-macros/index.js",
            "packages/node_modules/vitest/config.js",
        ]
        .map(|path| (path.to_owned(), "packages/node_modules".to_owned())),
    ) {
        let detail = fix_at(&path).expect_err(&path);
        assert!(
            detail.contains(&format!("beneath the runner path {runner:?},")),
            "{path}: {detail}"
        );
    }
    // Two other ways to send the imports elsewhere, refused by name on
    // every replica: `exports`, and `paths` or `baseUrl`.
    for path in [
        "packages/lib/package.json",
        "packages/lib/constants/package.json",
        "tsconfig.json",
        "packages/lib/tsconfig.json",
        "packages/lib/constants/tsconfig.json",
    ] {
        let detail = fix_at(path).expect_err(path);
        assert!(detail.contains("configuration name"), "{path}: {detail}");
    }
}

/// The names in the root that cosmiconfig and vite read before or beside
/// the configurations and run code from (ADR-121, known limit 2) are
/// refused, each by its own runner path.
#[test]
fn documenso_lists_the_root_configuration_names_the_runner_runs() {
    let cosmiconfig = ["json", "yaml", "yml", "js", "ts", "cjs", "mjs"];
    let postcss = ["ts", "cts", "mts", "js", "cjs", "mjs"];
    let names: Vec<String> = cosmiconfig
        .iter()
        .map(|e| format!(".config.{e}"))
        .chain([".postcssrc".to_owned()])
        .chain(["json", "yaml", "yml"].map(|e| format!(".postcssrc.{e}")))
        .chain(postcss.iter().map(|e| format!(".postcssrc.{e}")))
        .chain(postcss.iter().map(|e| format!("postcss.config.{e}")))
        .collect();
    assert_eq!(names.len(), 23);
    for name in names {
        let detail = fix_at(&name).expect_err(&name);
        assert!(
            detail.contains(&format!("beneath the runner path {name:?},")),
            "{name}: {detail}"
        );
    }
}

/// An ordinary fix beside `locales.ts` is not refused, nor one at a name
/// that only starts like a listed one.
#[test]
fn documenso_passes_an_ordinary_fix_beside_the_listed_names() {
    for path in [
        "packages/lib/constants/date-formats.ts",
        "packages/lib/constants/locales-extra.ts",
        "packages/lib/constants/locales.test.ts",
        "packages/lib/utils/i18n.ts",
        "packages/email/preview/postcss.config.cjs",
        "packages/ui/primitives/button.tsx",
    ] {
        assert_eq!(fix_at(path), Ok(()), "{path}");
    }
}
