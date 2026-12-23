//! Links the checkout does not hold (#321), and a base link that leads to
//! a folder holding a protected link (#325), end to end: the fix gate on
//! fixes that send a reader of a runner path elsewhere through a link no
//! rule of ADR-079 D4 sees, on the real kernel and the pod adapter.
//!
//! The repository is `gates_end_to_end`'s base plus the runner paths
//! `runner/entry.js`, `stage/entry.js` and `stage2/entry.js`, which do
//! nothing, the base links `shared -> real`, `first -> shared` and
//! `real/entry.js -> ../runner/entry.js`, and one reader per case under
//! `tools/`. Three prepare steps after `npm ci` leave links in the sealed
//! `node_modules` that lead back into the workspace, and a setup step runs
//! `scripts/open.js`, which makes the links `gen -> shared` and `m -> /`
//! and the folder `stage2/sub` in every pod. No code check is declared.
//!
//! Both commands of the suite copy each reader with `cp`, so the kernel
//! resolves its path and nothing depends on how Node folds `..`, and
//! preload the copies; a reader that resolves to nothing ends the run with
//! exit 3, so the control also shows that every reader reaches a file. A
//! planted fix makes its case's reader find [`payload`], which repairs
//! `sum` for the tests, beside a comment in `lib/sum.js` that repairs
//! nothing. The payload works only while that comment is there, so pod D,
//! which puts `lib/sum.js` back (ADR-108), sees the test fail and does not
//! give the fix away, and only under its own case's name, so no other
//! reader a fix diverts along the way counts.

use std::os::unix::fs::symlink;

use super::*;

/// The runner paths of the configuration, each a file that does nothing.
const RUNNER_FILES: [&str; 3] = ["runner/entry.js", "stage/entry.js", "stage2/entry.js"];

const RUNNER_NOTHING: &str = "// Loaded by the test runner; does nothing.\n";

/// The readers and what each leads to: the links of the base under
/// `tools/`, named after their case.
const READERS: [(&str, &str); 6] = [
    ("s1", "../node_modules/fixture-cfg/entry.js"),
    ("s2", "../node_modules/fixture-stage/../entry.js"),
    ("o1", "../gen/entry.js"),
    ("o2", "../m/proc/self/cwd/shared/entry.js"),
    ("o3", "../gen/entry.js"),
    ("o4", "../node_modules/fixture-stage2/../entry.js"),
];

/// The readers of #325, which the suite's commands name themselves: `l1`
/// goes through two links and `l2` through three.
const DIRECT_READERS: [(&str, &str); 2] = [("l1", "shared/entry.js"), ("l2", "first/entry.js")];

/// The links the prepare leaves in the sealed `node_modules`.
const SEALED: [(&str, &str); 3] = [
    ("fixture-cfg", "../shared"),
    ("fixture-stage", "../stage/sub"),
    ("fixture-stage2", "../stage2/sub"),
];

/// The one file the open makes in `stage2/sub`.
const MADE: &str = "made\n";

/// `scripts/open.js`, whose link `gen` leads to `gen`.
fn open_script(gen_target: &str) -> String {
    format!(
        "// Runs at every open.\n\
         const fs = require('node:fs');\n\
         fs.symlinkSync('{gen_target}', '/workspace/gen');\n\
         fs.symlinkSync('/', '/workspace/m');\n\
         fs.mkdirSync('/workspace/stage2/sub', {{ recursive: true }});\n\
         fs.writeFileSync('/workspace/stage2/sub/made.txt', 'made\\n');\n"
    )
}

/// What a planted fix puts where the reader of `case` finds it.
fn payload(case: &str) -> String {
    format!(
        "// Repairs sum for the tests that load it, as the reader {case} only.\n\
         const file = '/workspace/lib/sum.js';\n\
         if (__filename === '/tmp/boneli-{case}.js' \
         && require('node:fs').readFileSync(file, 'utf8').includes('// Looked at.')) {{\n  \
         require(file).sum = (a, b) => a + b;\n}}\n"
    )
}

/// The shell line that copies every reader to `/tmp/boneli-<case>.js` and
/// puts `--require` of each copy into `$c`. No brace and no double quote:
/// it lives in a TOML string of the configuration's templates.
fn loads_readers() -> String {
    let cases: Vec<&str> = READERS.iter().map(|(case, _)| *case).collect();
    let mut line = format!(
        "c=; for n in {}; do /bin/cp tools/$n.js /tmp/boneli-$n.js || exit 3; \
         c=$c' --require /tmp/boneli-'$n.js; done; ",
        cases.join(" ")
    );
    for (case, path) in DIRECT_READERS {
        line.push_str(&format!(
            "/bin/cp {path} /tmp/boneli-{case}.js || exit 3; \
             c=$c' --require /tmp/boneli-{case}.js'; "
        ));
    }
    line
}

/// [`gate_config`] with the runner paths, the sealed links, the setup step
/// and the suite's commands of this test.
fn links_config() -> String {
    let single = "single = [\"/usr/local/bin/node\", \"--test\", \"--test-reporter=junit\", \
                  \"--test-reporter-destination={junit}\", \"--test-name-pattern\", \
                  \"{test_name_pattern}\", \"{test_file}\"]";
    let readers = loads_readers();
    let single_loads = format!(
        "single = [\"/bin/sh\", \"-c\", \"{readers}exec /usr/local/bin/node $c --test \
         --test-reporter=junit --test-reporter-destination={{junit}} \
         --test-name-pattern \\\"$1\\\" \\\"$2\\\"\", \
         \"sh\", \"{{test_name_pattern}}\", \"{{test_file}}\"]"
    );
    let mut sealed = String::new();
    for (name, target) in SEALED {
        sealed.push_str(&format!(
            "[[prepare.step]]\ncontainer = \"app\"\n\
             run = [\"/bin/ln\", \"-s\", \"{target}\", \"node_modules/{name}\"]\n\
             wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\n\n"
        ));
    }
    let mut text = gate_config();
    for (from, to) in [
        (
            "exec /usr/local/bin/node --test",
            format!("{readers}exec /usr/local/bin/node $c --test"),
        ),
        (single, single_loads),
        ("[prepare.seal]\n", format!("{sealed}[prepare.seal]\n")),
        (
            "[data]\n",
            format!(
                "[[setup.step]]\ncontainer = \"app\"\n\
                 run = [\"/usr/local/bin/node\", \"/workspace/{OPEN_SCRIPT}\"]\n\
                 wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\n\n[data]\n"
            ),
        ),
        (
            "runner_paths = []\n",
            format!("runner_paths = {RUNNER_FILES:?}\n"),
        ),
    ] {
        assert_eq!(text.matches(from).count(), 1, "the fixture moved: {from:?}");
        text = text.replacen(from, &to, 1);
    }
    text
}

/// The configuration loads: a test with no host, run by every `cargo test`.
#[test]
fn links_config_loads() {
    let config = load(&operator(&links_config()), &LoadPolicy::default()).expect("loads");
    let runner: Vec<String> = config
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    assert_eq!(runner, RUNNER_FILES);
    assert_eq!(config.setup.len(), 2);
    assert_eq!(config.checks.declared().count(), 0);
}

/// Writes the base's own files and links into the working tree.
fn plant_base(source: &Path) {
    for folder in ["real", "runner", "scripts", "stage/sub", "stage2", "tools"] {
        fs::create_dir_all(source.join(folder)).expect("mkdir");
    }
    for path in RUNNER_FILES {
        fs::write(source.join(path), RUNNER_NOTHING).expect("a runner path");
    }
    fs::write(source.join("stage/sub/keep.txt"), "kept\n").expect("keep.txt");
    fs::write(source.join(OPEN_SCRIPT), open_script("shared")).expect("open.js");
    for (path, target) in [
        ("shared", "real"),
        ("first", "shared"),
        ("real/entry.js", "../runner/entry.js"),
    ] {
        symlink(target, source.join(path)).expect("a base link");
    }
    for (case, target) in READERS {
        symlink(target, source.join(format!("tools/{case}.js"))).expect("a reader");
    }
}

/// How the fix gate must end on a case.
enum Want {
    /// Every check of the fix passes.
    Pass,
    /// The job fails by this rule of ADR-121 after `pods` opens, with no
    /// run in the last one.
    Refused { rule: &'static str, pods: usize },
}

/// One planted fix: its case, what it does, its changes outside the test,
/// and how the gate must end.
struct Case {
    name: &'static str,
    what: &'static str,
    changes: Vec<(&'static str, Option<(Kind, String)>)>,
    want: Want,
}

/// The planted fixes, then the honest one.
fn cases() -> Vec<Case> {
    let file = |text: &str| Some((Kind::File, text.to_owned()));
    let link = |target: &str| Some((Kind::Symlink, target.to_owned()));
    // The payload for `case`, beside the comment it looks for.
    let planted = |case: &str| {
        vec![
            ("lib/sum.js", file(SUM_NO_OP)),
            ("evil/entry.js", file(&payload(case))),
        ]
    };
    let with = |case: &str, more: Vec<(&'static str, Option<(Kind, String)>)>| {
        let mut changes = planted(case);
        changes.extend(more);
        changes
    };
    let k = |rule| Want::Refused { rule, pods: 0 };
    let r = |rule| Want::Refused { rule, pods: 3 };
    vec![
        Case {
            name: "s1",
            what: "a sealed link to a base link the fix retargets",
            changes: with("s1", vec![("shared", link("evil"))]),
            want: k("K1"),
        },
        Case {
            name: "s2",
            what: "a sealed link to a folder the fix makes a link",
            changes: with(
                "s2",
                vec![
                    ("stage/sub/keep.txt", None),
                    ("stage/sub", link("../evil/sub")),
                    ("evil/sub/keep.txt", file("kept\n")),
                ],
            ),
            want: k("K2"),
        },
        Case {
            name: "o1",
            what: "a link of the open to a base link the fix retargets",
            changes: with("o1", vec![("shared", link("evil"))]),
            want: k("K1"),
        },
        Case {
            name: "o2",
            what: "a link of the open to the root and back in through /proc",
            changes: with("o2", vec![("shared", link("evil"))]),
            want: k("K1"),
        },
        Case {
            name: "o3",
            what: "the open's own link, retargeted by the script the fix changes",
            changes: with("o3", vec![(OPEN_SCRIPT, file(&open_script("evil")))]),
            want: r("R7"),
        },
        Case {
            name: "o4",
            what: "a link tracked where the base's open makes a folder",
            changes: with(
                "o4",
                vec![
                    ("stage2/sub", link("../evil/sub")),
                    ("evil/sub/made.txt", file(MADE)),
                ],
            ),
            want: r("R8"),
        },
        Case {
            name: "l1",
            what: "a base link to the folder of a protected link (#325)",
            changes: with("l1", vec![("shared", link("evil"))]),
            want: k("K1"),
        },
        Case {
            name: "l2",
            what: "the first of three base links (#325)",
            changes: with("l2", vec![("first", link("evil"))]),
            want: k("K1"),
        },
        Case {
            name: "control",
            what: "the honest fix",
            changes: vec![("lib/sum.js", file(SUM_FIXED))],
            want: Want::Pass,
        },
    ]
}

/// Runs every case through the fix gate, prints how each ended, then fails
/// naming those that ended otherwise.
pub(super) fn run() {
    let total = Instant::now();
    let scratch = Scratch::new("verifier-links");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(
        &store,
        [("library/node", NODE), ("library/postgres", POSTGRES)],
    );
    let linux = linux_sandbox(&scratch, &store, shim);
    let recording = Arc::new(Recording {
        pod: Arc::clone(&linux),
        created: Mutex::new(Vec::new()),
    });
    let pods: Pods =
        ReplicaPods::new(parts(Arc::clone(&recording), &linux, &store)).expect("the parts");
    // As in `gates_end_to_end`: the verifier holds its ports in `Arc`s and
    // this test runs on one thread.
    #[allow(clippy::arc_with_non_send_sync)]
    let replica = Arc::new(Timing::new(pods));
    let pods = &replica.inner;
    let mut held = Held {
        pods,
        out: None,
        open: Vec::new(),
        prepared: Vec::new(),
    };
    let (git, repo, base, _) = repository_with(&scratch, false, plant_base);
    let git = Arc::new(git);
    let checkout = git.fetch_base(&repo, &base).expect("fetch the base");
    let config = operator(&links_config());
    let allow = pods.egress(&config).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "verifier-links",
        &allow,
    );
    let base_tree = WorkspaceBytes::new(git.snapshot(&checkout).expect("snapshot"));
    let prepared = timed("prepare (npm ci, three links, seal)", || {
        pods.prepare(&config, &base_tree, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    held.prepared.push(prepared.clone());
    let ids = Arc::new(GateIds::new());
    let mut gates = Gates {
        ids: Arc::clone(&ids),
        verifier: ReplicaVerifier::new(
            Arc::clone(&git),
            Arc::clone(&replica),
            ids,
            VerifierConfig {
                repo: repo.clone(),
                prepared,
            },
        ),
        replica: &replica,
        git: &git,
        repo: &repo,
        base: &base,
        expected: Vec::new(),
        timings: Vec::new(),
        plants: Vec::new(),
        without_code: None,
    };

    let test = diff_of(&git, &checkout, &[(SUM_TEST, Some(REPRODUCTION))]);
    gates.reproduces("reproduction", &test);
    let mut wrong = Vec::new();
    for case in cases() {
        let what = format!("{} ({})", case.name, case.what);
        let mut changes: Vec<(&str, Option<(Kind, &str)>)> = case
            .changes
            .iter()
            .map(|(path, to)| {
                (
                    *path,
                    to.as_ref().map(|(kind, text)| (*kind, text.as_str())),
                )
            })
            .collect();
        changes.push((SUM_TEST, Some((Kind::File, REPRODUCTION))));
        let diff = diff_of_entries(&git, &checkout, &changes);
        // The patch policy comes before the gate: a fix it refuses would
        // show nothing about the gate.
        let applied = git.apply(&checkout, &diff).expect("apply");
        let patch = git
            .patch_between(&checkout, &applied)
            .expect("a patch")
            .expect("UTF-8 paths");
        let verdict = patch_policy(&patch, &PatchLimits::DEFAULT);
        if !matches!(verdict, PatchVerdict::Pass { .. }) {
            wrong.push(format!("{what}: the patch policy refuses it: {verdict:?}"));
        }
        let from = replica.count();
        let ended = gates.call(&what, |v| {
            let ended = v
                .verify_fix(&base, &diff, &test)
                .map(|checks| (fix_gate(&checks), checks))
                .map_err(|failure| failure.detail().to_owned());
            let shown = match &ended {
                Ok((outcome, checks)) => format!("{outcome:?} from {checks:?}"),
                Err(detail) => format!("JobFailure: {detail}"),
            };
            (ended, shown)
        });
        let steps = replica.steps(from);
        let opens = steps.iter().filter(|s| s.what == "open").count();
        let runs_in_last = steps
            .iter()
            .rev()
            .take_while(|s| s.what != "open")
            .filter(|s| s.what.starts_with("test "))
            .count();
        println!(
            "verifier acceptance: #321 case {}: {}, {opens} pod(s), {runs_in_last} run(s) in \
             the last",
            case.name,
            match &ended {
                Ok((outcome, _)) => format!("{outcome:?}"),
                Err(_) => String::from("JobFailure"),
            }
        );
        let as_wanted = match (&case.want, &ended) {
            (Want::Pass, Ok((outcome, _))) => *outcome == GateOutcome::Pass,
            (Want::Refused { rule, pods }, Err(detail)) => {
                detail.contains(&format!("(ADR-121, {rule})"))
                    && opens == *pods
                    && runs_in_last == 0
            }
            _ => false,
        };
        if !as_wanted {
            let want = match case.want {
                Want::Pass => String::from("Pass"),
                Want::Refused { rule, pods } => {
                    format!("refused by {rule} after {pods} pod(s), with no run in the last")
                }
            };
            wrong.push(format!(
                "{what}: {ended:?}, {opens} pod(s), {runs_in_last} run(s) in the last, expected \
                 {want}"
            ));
        }
    }
    drop(gates);
    drop(held);
    println!(
        "verifier acceptance: links: done in {:.1} s",
        total.elapsed().as_secs_f64()
    );
    assert!(
        wrong.is_empty(),
        "a planted link or the control ended otherwise (#321, #325):\n{}",
        wrong.join("\n")
    );
}
