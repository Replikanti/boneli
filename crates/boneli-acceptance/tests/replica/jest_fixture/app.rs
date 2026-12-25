//! A suite whose tests need its running app, inside the jest worker (#292,
//! part 3; ADR-077 D4, ADR-125 D3): the fixture's `app/` folder, whose own
//! configuration starts a server in jest's `globalSetup`, with the suite
//! `fixtures/replica-jest-app.toml` adds. The suite's test environment
//! starts the app once in jest's one worker, and `BONELI_APP_WORKER` tells
//! the guard that the worker holds it.
//!
//! [`worker`] prepares the joined configuration once and runs every case in
//! one offline `Verify` pod. `app/faults.json` says what goes wrong in a
//! run, and the app leaves its starts, its ends and the order of the files
//! under `/tmp`. A case runs through the port where the port's verdict is
//! the point, and by the suite's own command where jest's exit, the
//! guard's words or a changed command are.

use boneli_app::{Command, Sandbox};
use boneli_replica_toml::config::{Config, Suite};
use boneli_replica_toml::template::{Template, Values};

use super::*;

const SUITE: &str = "app";
const FIRST: &str = "app/first.app-spec.js";
const SECOND: &str = "app/second.app-spec.js";
const THIRD: &str = "app/third.app-spec.js";

/// The suite's cases when all is well.
const CASES: [(&str, &str); 4] = [
    (FIRST, " first reaches the app in its own process"),
    (SECOND, "second reaches the app in its own process"),
    (THIRD, "third has a second case"),
    (THIRD, "third reaches the app in its own process"),
];

/// Nothing goes wrong.
const NONE: &str = "{}";

/// The guard's words for a worker force-exited after it ran a file.
const FORCED: &str =
    "boneli jest guard: 1 jest worker(s) force-exited at the end of the run (ADR-077, D4)";

/// The guard's words for a worker that ended with a code after its last
/// file.
const CODE: &str = "boneli jest guard: 1 jest worker(s) exited with a code while it held no \
                    test file (ADR-077, D4)";

/// The variable that says the suite's worker holds an app.
const HOLDS: &str = "BONELI_APP_WORKER";

/// The first line of the environment's text that every configuration with
/// one shares.
const SHARED: &str = "// From here on the text is the same in every configuration that has one.\n";

/// What the environment does after the close, from its first line to the
/// line after its last.
const AFTER_CLOSE: (&str, &str) = (
    "    // This listener held the channel",
    "  };\n  process.on(\"message\", last);\n",
);

fn addition(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The jest fixture's configuration with the suite.
fn app_config() -> String {
    format!(
        "{}\n{}",
        fixture_config(),
        addition("replica-jest-app.toml")
    )
}

fn loaded(text: &str) -> Config {
    load(&operator(text), &LoadPolicy::default()).expect("the configuration loads")
}

fn suite<'a>(config: &'a Config, name: &str) -> &'a Suite {
    let mut suites = config.tests.suites.iter();
    suites
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("no suite {name}"))
}

/// The value a prepare step writes from its variable `name`, which one
/// step has.
fn written(config: &Config, name: &str) -> String {
    let values: Vec<String> = config
        .prepare
        .steps
        .iter()
        .flat_map(|s| &s.environment.0)
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.literal().expect("no placeholder"))
        .collect();
    assert_eq!(values.len(), 1, "{name}");
    values.concat()
}

/// The part of `text` after `mark`, which it holds once.
fn after<'a>(text: &'a str, mark: &str) -> &'a str {
    let parts: Vec<&str> = text.split(mark).collect();
    assert_eq!(parts.len(), 2, "{mark:?}");
    parts[1]
}

/// The environment as #292's measurement ran it: it ended the worker right
/// after the close, so a promise rejected later never was.
fn prototype(environment: &str) -> String {
    let (from, to) = AFTER_CLOSE;
    let rest = after(environment, from);
    let (head, tail) = (environment.split(from).next(), after(rest, to));
    format!(
        "{}    process.exit(0);\n{to}{tail}",
        head.expect("a first part")
    )
}

/// The joined configuration loads, on every `cargo test`: the suite says
/// that its worker holds the app and the unit suite does not, and its
/// commands keep the argument shape of ADR-077 D1 and D4.
#[test]
fn jest_app_config_loads() {
    let config = loaded(&app_config());
    let names: Vec<&str> = config
        .tests
        .suites
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(names, ["unit", SUITE]);
    let says = |name: &str| {
        let mut of = suite(&config, name).environment.0.iter();
        of.find(|(k, _)| k == HOLDS).and_then(|(_, v)| v.literal())
    };
    assert_eq!(says("unit"), None);
    assert_eq!(says(SUITE).as_deref(), Some("1"));
    let app = suite(&config, SUITE);
    let words = |args: &[Template]| -> Vec<String> {
        let literal = args.iter().filter_map(|a| a.literal());
        literal
            .flat_map(|a| a.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
            .collect()
    };
    for args in [words(&app.baseline.args), words(&app.single.args)] {
        let at = args.iter().position(|a| a == "--reporters");
        let listed = &args[at.expect("--reporters") + 1..][..2];
        assert_eq!(
            listed,
            [
                "/workspace/boneli-tools/node_modules/boneli-jest-guard.js",
                "/workspace/boneli-tools/node_modules/jest-junit",
            ]
        );
        for flag in ["--maxWorkers=1", "--workerIdleMemoryLimit=1G"] {
            assert!(args.iter().any(|a| a == flag), "{flag}: {args:?}");
        }
        assert_eq!(in_band_flags(&args), Vec::<String>::new(), "{args:?}");
    }
}

/// Twenty's prototype carries the environment and the order of the files
/// that [`worker`] tests: what differs is the head, which names the app's
/// folder, its two hooks and its globals.
#[test]
fn the_environment_is_one_text() {
    let ours = addition("replica-jest-app.toml");
    let twenty = addition("replica-twenty-integration.toml");
    // The files' own text: Twenty's addition loads only joined to its
    // replica. Both write the braces doubled.
    let part = |text: &str, from: &str| {
        let rest = after(text, from);
        rest.split("'''").next().expect("a first part").to_owned()
    };
    for from in [SHARED, "\nSEQUENCER = '''"] {
        let (a, b) = (part(&ours, from), part(&twenty, from));
        assert!(a.len() > 200, "{a}");
        assert_eq!(a, b, "{from:?}");
    }
    let environment = written(&loaded(&app_config()), "APP");
    let was = prototype(&environment);
    assert!(was.contains("process.exit(0);\n  };\n"), "{was}");
    assert!(!was.contains("WAIT)"), "{was}");
}

/// The pod, the suite and its configuration.
struct App<'a> {
    pods: &'a Pods,
    pod: &'a ReplicaPodId,
    suite: &'a Suite,
    junit: String,
}

/// What the app and the files wrote in a run.
#[derive(Debug)]
struct Seen {
    /// The app's starts.
    boots: usize,
    /// The ends of a process with an app that had nothing left to do.
    by_itself: usize,
    /// The test files' names in the order they ran.
    order: Vec<String>,
}

/// A run of the suite's command outside the port.
struct Ran {
    status: ExitStatus,
    stderr: String,
    cases: Vec<TestCase>,
    seen: Seen,
}

impl Ran {
    fn green(&self, what: &str) {
        let got: Vec<(&str, &str)> = self.passed();
        assert_eq!(self.status, ExitStatus::Code(0), "{what}: {}", self.stderr);
        assert_eq!(got, CASES, "{what}");
        assert_eq!(self.cases.len(), CASES.len(), "{what}: {:?}", self.cases);
    }

    /// Every case passed and the run failed all the same, by the guard's
    /// `words` alone.
    fn red(&self, what: &str, words: &str) {
        assert_eq!(self.status, ExitStatus::Code(1), "{what}: {}", self.stderr);
        assert_eq!(self.passed(), CASES, "{what}");
        let said = self.stderr.lines().filter(|l| *l == words).count();
        assert_eq!(said, 1, "{what}: {words:?} in {}", self.stderr);
    }

    fn passed(&self) -> Vec<(&str, &str)> {
        let passed = self.cases.iter();
        let mut got: Vec<(&str, &str)> = passed
            .filter(|c| c.outcome == CaseOutcome::Passed)
            .map(|c| (c.file.as_str(), c.name.as_str()))
            .collect();
        got.sort_unstable();
        got
    }

    /// How long the slowest worker took to end after jest's end message,
    /// in ms, by the guard's own line.
    fn slowest_end(&self) -> u64 {
        after(&self.stderr, "the slowest exit at the end of the run ")
            .split(' ')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no number: {}", self.stderr))
    }
}

type Change<'a> = &'a dyn Fn(&mut Vec<String>, &mut Vec<(String, String)>);

/// The suite's command as it is.
const AS_IT_IS: Change<'static> = &|_, _| {};

/// `to` in place of the argument `from`, which is there once.
fn argument(args: &mut [String], from: &str, to: &str) {
    let mut found: Vec<&mut String> = args.iter_mut().filter(|a| *a == from).collect();
    assert_eq!(found.len(), 1, "{from}");
    *found[0] = to.to_owned();
}

/// A close far over jest's 500 ms and far under the guard's 10 s, so that
/// neither side of it depends on a fast machine.
const SLOW_CLOSE: &str = r#"{"closeMs": 3000}"#;

/// Another configuration of jest's than the wrapped one.
fn config_at(args: &mut [String], to: &str) {
    let wrapped = "/workspace/boneli-tools/node_modules/boneli-app-config.js";
    argument(args, wrapped, to);
}

impl App<'_> {
    fn sh(&self, script: &str, args: &[&str]) -> String {
        let mut all = vec!["-c", script, "app"];
        all.extend(args);
        exec(self.pods, self.pod, "app", "/bin/sh", &all)
    }

    /// The faults of the next run, and nothing left of the last one's.
    fn faults(&self, faults: &str) {
        self.sh(
            "rm -f /tmp/boneli-app-boots /tmp/boneli-app-ends /tmp/boneli-app-order /tmp/junit.xml \
             && printf %s \"$1\" >/workspace/app/faults.json",
            &[faults],
        );
    }

    fn seen(&self) -> Seen {
        let lines = |name: &str| -> Vec<String> {
            let script = "if [ -e \"$1\" ]; then cat \"$1\"; fi";
            let text = self.sh(script, &[&format!("/tmp/boneli-app-{name}")]);
            text.lines().map(str::to_owned).collect()
        };
        Seen {
            boots: lines("boots").len(),
            by_itself: lines("ends").len(),
            order: lines("order"),
        }
    }

    /// One run through the port.
    fn port(
        &self,
        what: &str,
        faults: &str,
        selection: &Selection,
    ) -> (Result<TestReport, ReplicaError>, Seen) {
        self.faults(faults);
        let got = timed(what, || self.pods.test(self.pod, &run("r1"), selection));
        let seen = self.seen();
        println!(
            "replica acceptance: {what}: {}\n  {seen:?}",
            outcome_text(&got)
        );
        for run in got.iter().flat_map(|r| &r.runs) {
            print_failures(&run.cases);
        }
        (got, seen)
    }

    /// The whole suite through the port.
    fn whole_suite(&self, what: &str, faults: &str) -> (Result<TestReport, ReplicaError>, Seen) {
        let suite = SUITE.to_owned();
        self.port(what, faults, &Selection::Suite { suite })
    }

    /// The suite's baseline command, changed by `change`.
    fn command(&self, what: &str, faults: &str, change: Change<'_>) -> Ran {
        self.faults(faults);
        let values = Values {
            junit: Some(self.junit.clone()),
            ..Values::default()
        };
        let render = |t: &Template| t.render(&values).expect("renders");
        let argv = &self.suite.baseline;
        let mut args: Vec<String> = argv.args.iter().map(render).collect();
        let variables = self.suite.environment.0.iter();
        let mut environment: Vec<(String, String)> =
            variables.map(|(k, v)| (k.clone(), render(v))).collect();
        change(&mut args, &mut environment);
        let id = self.pods.sandbox(self.pod).expect("the pod's sandbox");
        let command = Command {
            container: crate::name("app"),
            program: argv.program.clone(),
            args,
            environment,
        };
        let got = timed(what, || {
            let port = self.pods.sandbox_port();
            port.exec(&id, &command, &self.suite.limits)
        })
        .unwrap_or_else(|e| panic!("{what}: {e}"));
        let stderr = String::from_utf8_lossy(&got.stderr).into_owned();
        let report = report_text(self.pods, self.pod);
        let ran = Ran {
            status: got.status,
            cases: junit::read(report.as_bytes(), 1 << 20)
                .unwrap_or_else(|e| panic!("{what}: {e:?}\n{report}\n{stderr}")),
            seen: self.seen(),
            stderr,
        };
        println!(
            "replica acceptance: {what}: {:?}\n  {:?}",
            ran.status, ran.seen
        );
        for line in ran.stderr.lines().filter(|l| l.starts_with("boneli ")) {
            println!("  {line}");
        }
        print_failures(&ran.cases);
        ran
    }
}

/// Why each case that failed did, which [`outcome_text`] leaves out.
fn print_failures(cases: &[TestCase]) {
    for case in cases {
        for failure in &case.failures {
            println!("  {}: {}", case.file, failure.text);
        }
    }
}

fn boots(seen: &Seen, want: usize, what: &str) {
    assert_eq!(seen.boots, want, "{what}: {seen:?}");
}

/// Edge case: one file and all of them, each with one start of the app, in
/// the worker, which then ends by itself. Also a single test.
fn one_boot_per_worker(app: &App<'_>) {
    let (got, seen) = app.whole_suite("the app's suite", NONE);
    let report = got.unwrap_or_else(|e| panic!("the app's suite: {e}"));
    assert!(report.green, "{}", shown(&report));
    let want: Vec<(String, String, CaseOutcome)> = CASES
        .iter()
        .map(|(f, n)| ((*f).to_owned(), (*n).to_owned(), CaseOutcome::Passed))
        .collect();
    assert_eq!(cases_of(&report), want, "{}", shown(&report));
    boots(&seen, 1, "the app's suite");
    assert_eq!(seen.by_itself, 1, "{seen:?}");
    let (got, seen) = app.port("one file with the app", NONE, &whole(SECOND));
    let report = got.unwrap_or_else(|e| panic!("one file: {e}"));
    assert!(report.green, "{}", shown(&report));
    boots(&seen, 1, "one file");
    app.faults(NONE);
    for (file, name) in [CASES[0], CASES[2]] {
        green_single(app.pods, app.pod, file, name);
    }
}

/// Edge case: an app that does not start fails every file, and the run.
fn a_failed_boot_is_red(app: &App<'_>) {
    let what = "an app that does not start";
    let (got, seen) = app.whole_suite(what, r#"{"boot": true}"#);
    let report = got.unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(!report.green, "{}", shown(&report));
    assert!(
        report.runs.iter().all(|r| r.status == ExitStatus::Code(1)),
        "{}",
        shown(&report)
    );
    let cases = cases_of(&report);
    for file in [FIRST, SECOND, THIRD] {
        assert!(cases.iter().any(|(f, _, _)| f == file), "{file}: {cases:?}");
    }
    assert!(
        cases
            .iter()
            .all(|(_, _, o)| matches!(o, CaseOutcome::Failed | CaseOutcome::Errored)),
        "{cases:?}"
    );
    // The files ran none of their code, and the worker tried once.
    boots(&seen, 1, what);
    assert_eq!(seen.order, Vec::<String>::new());
}

/// Edge case: a server the close leaves open keeps the worker alive. It
/// exits after the environment's wait, later than jest's 500 ms and within
/// the guard's 10 s: green. So is a close that alone takes longer than
/// jest's 500 ms, and that worker ends by itself.
fn an_open_handle_ends_in_grace(app: &App<'_>) {
    let what = "a handle left open";
    let faults = r#"{"keep": true}"#;
    let (got, _) = app.whole_suite(what, faults);
    let report = got.unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(report.green, "{}", shown(&report));
    let ran = app.command(what, faults, AS_IT_IS);
    ran.green(what);
    assert_eq!(ran.seen.by_itself, 0, "{:?}", ran.seen);
    assert!(ran.slowest_end() >= 490, "{}", ran.slowest_end());
    let what = "a slow close";
    let ran = app.command(what, SLOW_CLOSE, AS_IT_IS);
    ran.green(what);
    assert_eq!(ran.seen.by_itself, 1, "{:?}", ran.seen);
    assert!(ran.slowest_end() >= 2_990, "{}", ran.slowest_end());
}

/// Edge case: a worker still there after the 10 s fails the run, whether
/// the close waits for ever or never gives the process back. A close that
/// fails does so at once.
fn an_endless_worker_fails_the_run(app: &App<'_>) {
    for (what, faults) in [
        ("a close that never ends", r#"{"hang": true}"#),
        ("a close that spins", r#"{"spin": true}"#),
    ] {
        let ran = app.command(what, faults, AS_IT_IS);
        ran.red(what, FORCED);
        // Both ends of the time are read from a clock in whole ms.
        assert!(ran.slowest_end() >= 9_990, "{what}: {}", ran.slowest_end());
    }
    let what = "a close that fails";
    let ran = app.command(what, r#"{"close": true}"#, AS_IT_IS);
    ran.red(what, CODE);
    assert!(
        ran.stderr.contains("boneli app: the app did not close"),
        "{}",
        ran.stderr
    );
}

/// Edge case: a promise rejected 200 ms after the close, within the
/// environment's wait, fails the run, also when the close alone took longer
/// than jest's 500 ms. The prototype's environment, which exited right
/// after the close, passes both runs. A rejection due after the wait is
/// not seen: the known limit of a suite that holds an app (ADR-077, D4).
fn a_late_rejection_is_red(app: &App<'_>, environment: &str) {
    let file = |name: &str, text: String| {
        let path = RelativePath::parse(&format!("app/{name}")).expect("a path");
        (path, text.into_bytes())
    };
    let config = "module.exports = async () => ({\n  \
                  ...(await require(\"/workspace/boneli-tools/node_modules/boneli-app-config.js\")()),\n  \
                  testEnvironment: \"/workspace/app/prototype-environment.js\",\n});\n";
    let files = [
        file("prototype-environment.js", prototype(environment)),
        file("prototype.jest.config.js", config.to_owned()),
    ];
    app.pods
        .plant(app.pod, &files)
        .unwrap_or_else(|e| panic!("plant the prototype: {e}"));
    let was: Change<'_> = &|args, _| config_at(args, "/workspace/app/prototype.jest.config.js");
    for (what, faults) in [
        ("a late rejection", r#"{"rejectMs": 200}"#),
        (
            "a late rejection after a slow close",
            r#"{"closeMs": 1500, "rejectMs": 200}"#,
        ),
    ] {
        app.command(&format!("{what}, the prototype"), faults, was)
            .green(what);
        app.command(what, faults, AS_IT_IS).red(what, CODE);
        refused(&app.whole_suite(what, faults).0, what);
    }
    let what = "a rejection due after the wait";
    app.command(what, r#"{"rejectMs": 2000}"#, AS_IT_IS)
        .green(what);
}

/// The suite without its word that the worker holds an app, and with
/// another value for it: the guard does what it does for every other suite
/// (ADR-077, D4). A close longer than jest's 500 ms ends in a forced exit,
/// which fails the run; [`an_open_handle_ends_in_grace`] shows the same
/// close green with the word. The fixture's `unit` suite, which says nothing
/// either, is the one that ends in time and stays green
/// ([`super::end_to_end`]).
fn a_suite_that_says_nothing_is_judged_as_before(app: &App<'_>) {
    let silent: Change<'_> = &|_, environment| environment.retain(|(k, _)| k != HOLDS);
    let zero: Change<'_> = &|_, environment| {
        for (_, v) in environment.iter_mut().filter(|(k, _)| k == HOLDS) {
            *v = "0".to_owned();
        }
    };
    for (word, change) in [("no word", silent), ("another value", zero)] {
        let what = format!("a slow close with {word}");
        let ran = app.command(&what, SLOW_CLOSE, change);
        ran.red(&what, FORCED);
        // The worker did not get the time its close needs.
        assert!(ran.slowest_end() < 2_990, "{what}: {}", ran.slowest_end());
    }
    let what = "a late rejection with no word";
    let ran = app.command(what, r#"{"rejectMs": 200}"#, silent);
    assert_eq!(ran.status, ExitStatus::Code(1), "{what}: {}", ran.stderr);
}

/// Edge case: a file that ends its worker fails and is not run again. The
/// file before it keeps its result and the next one gets a worker with an
/// app of its own.
fn a_crashed_worker_boots_again(app: &App<'_>) {
    let crash = "app/second-crash.app-spec.js";
    let text = "require(\"./seen\")(__filename);\n\n\
                test(\"ends the worker\", () => {\n  app.crash();\n});\n";
    app.pods
        .plant(
            app.pod,
            &[(
                RelativePath::parse(crash).expect("a path"),
                text.as_bytes().to_vec(),
            )],
        )
        .unwrap_or_else(|e| panic!("plant {crash}: {e}"));
    let what = "a file that ends its worker";
    let (got, seen) = app.whole_suite(what, NONE);
    app.sh("rm \"/workspace/$1\"", &[crash]);
    let report = got.unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(!report.green, "{}", shown(&report));
    let (of_it, rest): (Vec<_>, Vec<_>) = cases_of(&report)
        .into_iter()
        .partition(|(f, _, _)| f == crash);
    assert_eq!(
        of_it,
        [
            (crash.to_owned(), crash.to_owned(), CaseOutcome::Failed),
            (crash.to_owned(), crash.to_owned(), CaseOutcome::Errored),
        ]
    );
    assert_eq!(rest.len(), CASES.len(), "{rest:?}");
    assert!(
        rest.iter().all(|(_, _, o)| *o == CaseOutcome::Passed),
        "{rest:?}"
    );
    boots(&seen, 2, what);
    assert_eq!(
        seen.order,
        [
            "first.app-spec.js",
            "second-crash.app-spec.js",
            "second.app-spec.js",
            "third.app-spec.js"
        ]
    );
}

/// Edge case: with a memory limit every worker is over, each file gets a
/// worker and an app of its own, with the same cases, also when a close
/// takes longer than jest's 500 ms. A late rejection behind a restart
/// fails the run.
fn a_memory_restart_boots_again(app: &App<'_>) {
    let low: Change<'_> = &|args, _| argument(args, "--workerIdleMemoryLimit=1G", LOW_LIMIT);
    for (what, faults) in [
        ("restarts for memory", NONE),
        (
            "restarts for memory with a slow close",
            r#"{"closeMs": 1500}"#,
        ),
    ] {
        let ran = app.command(what, faults, low);
        ran.green(what);
        boots(&ran.seen, 3, what);
        assert!(
            ran.stderr
                .contains("boneli jest guard: 2 jest worker(s) restarted for memory"),
            "{what}: {}",
            ran.stderr
        );
    }
    let what = "restarts for memory with late rejections";
    let ran = app.command(what, r#"{"rejectMs": 200}"#, low);
    ran.red(what, &CODE.replacen("1 jest", "3 jest", 1));
}

/// Control: with the repository's own configuration jest starts the app in
/// its own process, and no file finds it in the worker. The order is
/// jest's own there, the largest file first.
fn the_app_global_needs_the_environment(app: &App<'_>) {
    let what = "the repository's own configuration";
    let own: Change<'_> = &|args, _| {
        config_at(args, "/workspace/app/app.jest.config.js");
        argument(
            args,
            "--cacheDirectory=/tmp/jest-cache-app",
            "--cacheDirectory=/tmp/jest-cache-own",
        );
    };
    let ran = app.command(what, NONE, own);
    assert_eq!(ran.status, ExitStatus::Code(1), "{}", ran.stderr);
    assert_eq!(ran.passed(), []);
    assert_eq!(ran.cases.len(), CASES.len(), "{:?}", ran.cases);
    let unknown = |c: &TestCase| {
        let mut failures = c.failures.iter();
        failures.any(|f| f.text.contains("ReferenceError: app is not defined"))
    };
    assert!(ran.cases.iter().all(unknown), "{:?}", ran.cases);
    boots(&ran.seen, 1, what);
    assert_eq!(
        ran.seen.order,
        [
            "third.app-spec.js",
            "second.app-spec.js",
            "first.app-spec.js"
        ]
    );
}

/// Edge case: the files run in the order of their paths, with a cold cache
/// and with a warm one, which holds each file's time.
/// [`the_app_global_needs_the_environment`] shows that jest's own order is
/// another one.
fn the_order_is_fixed(app: &App<'_>) {
    app.sh("rm -rf /tmp/jest-cache-app", &[]);
    for what in ["a cold cache", "a warm cache"] {
        let ran = app.command(what, NONE, AS_IT_IS);
        ran.green(what);
        assert_eq!(
            ran.seen.order,
            [
                "first.app-spec.js",
                "second.app-spec.js",
                "third.app-spec.js"
            ],
            "{what}"
        );
    }
}

pub(in crate::replica) fn worker() {
    let total = Instant::now();
    let scratch = Scratch::new("replica-jest-app");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(&store, [("library/node", NODE)]);
    let sandbox = linux_sandbox(&scratch, &store, shim);
    let pods: Pods =
        ReplicaPods::new(parts(Arc::clone(&sandbox), &sandbox, &store)).expect("the parts");
    let mut held = Held {
        pods: &pods,
        out: None,
        open: Vec::new(),
        prepared: Vec::new(),
    };
    let text = app_config();
    let config = loaded(&text);
    let allow = pods.egress(&operator(&text)).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "replica-jest-app",
        &allow,
    );
    let workspace = workspace_of_dir(&fixture_dir());
    let prepared = timed("prepare (npm ci, the tools steps, seal)", || {
        pods.prepare(&operator(&text), &workspace, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    held.prepared.push(prepared.clone());
    egress_checked(&egress);
    let pod = timed("open", || {
        pods.open(&prepared, Phase::Verify, &workspace, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    held.open.push(pod.clone());
    let app = App {
        pods: &pods,
        pod: &pod,
        suite: suite(&config, SUITE),
        junit: config.tests.junit.clone(),
    };

    one_boot_per_worker(&app);
    the_app_global_needs_the_environment(&app);
    the_order_is_fixed(&app);
    a_failed_boot_is_red(&app);
    an_open_handle_ends_in_grace(&app);
    an_endless_worker_fails_the_run(&app);
    a_late_rejection_is_red(&app, &written(&config, "APP"));
    a_suite_that_says_nothing_is_judged_as_before(&app);
    a_crashed_worker_boots_again(&app);
    a_memory_restart_boots_again(&app);

    drop(held);
    println!(
        "replica acceptance: the app in the jest worker, total {:.1} s",
        total.elapsed().as_secs_f64()
    );
}
