//! The screen and the print rule of `redact.rs` (#205, ADR-077 D7), with
//! no host: made-up paths and names, none of Twenty.

use std::path::Path;

use boneli_app::{
    CaseOutcome, CodeCheck, CodeCheckOutcome, CodeCheckRun, ExitStatus, FaultOrigin, Refusals,
    ReplicaError, SuiteRun, TestCase, TestReport,
};

use super::super::code_checks::{Exec, check_run};
use super::{Marked, Out, is_marked};

const MARKED: &str = "packages/app-server/src/billing/plan.service.spec.ts";
const PLAIN: &str = "packages/app-server/src/util/sum.spec.ts";

fn out_with_mark() -> Out {
    let out = Out::redacted();
    out.marked(|m| m.add_file(MARKED));
    out
}

/// A marked path in each form jest writes it (the report's `file`, an
/// absolute stack frame, a frame relative to the package, inside an
/// adapter's selection detail) is withheld; an unmarked path, and the
/// marked file's own directory, pass. Plain mode passes everything.
#[test]
fn screen_withholds_every_path_form() {
    let out = out_with_mark();
    let selection = ReplicaError::Selection {
        detail: format!("{MARKED}: the case \"x\" is not in the report"),
        failures: Vec::new(),
    };
    for text in [
        MARKED.to_owned(),
        format!("    at Object.<anonymous> (/workspace/{MARKED}:12:7)"),
        "    at run (src/billing/plan.service.spec.ts:3:1)".to_owned(),
        out.error(&selection),
    ] {
        let got = out.screen(&text);
        assert!(got.starts_with("<withheld: "), "{text:?} -> {got:?}");
        assert!(!got.contains("plan.service"), "{got:?}");
    }
    for text in [
        PLAIN.to_owned(),
        "packages/app-server/src/billing/".to_owned(),
        "suite unit: 3 cases".to_owned(),
    ] {
        assert_eq!(out.screen(&text), text);
    }
    let plain = Out::plain();
    assert_eq!(plain.screen(MARKED), MARKED);
}

/// A case name of a marked file, once the report gave it, is withheld
/// without its file too; a short one is not kept, nor one an unmarked
/// file's case has too.
#[test]
fn screen_withholds_marked_case_names() {
    let out = out_with_mark();
    let case = |file: &str, name: &str| TestCase {
        file: file.to_owned(),
        name: name.to_owned(),
        outcome: CaseOutcome::Passed,
        failures: vec![],
    };
    let report = TestReport {
        green: true,
        runs: vec![SuiteRun {
            suite: "unit".to_owned(),
            status: ExitStatus::Code(0),
            cases: vec![
                case(MARKED, "PlanService charges the seat price"),
                case(MARKED, "works"),
                case(MARKED, "the service should be defined"),
                case(PLAIN, "sum adds two numbers"),
                case(PLAIN, "the service should be defined"),
            ],
            refusals: Refusals::none(),
        }],
    };
    out.marked(|m| m.add_names(&report));
    assert_eq!(out.marked(|m| m.names()), Some(1));
    assert!(
        out.screen("not selected: PlanService charges the seat price")
            .starts_with("<withheld: ")
    );
    assert_eq!(out.screen("works fine"), "works fine");
    assert_eq!(
        out.screen("the service should be defined"),
        "the service should be defined"
    );
    assert_eq!(out.screen("sum adds two numbers"), "sum adds two numbers");
}

/// The variants whose detail holds a command's output from a pod where
/// checkout code runs print their kind only, with a marked path in the
/// detail or none; the others go through the screen.
#[test]
fn verify_pod_errors_print_their_kind() {
    let out = out_with_mark();
    for detail in [
        format!("step 3: Code(1); stderr: at {MARKED}:1"),
        "Code(1); stderr: boom".to_owned(),
    ] {
        for (error, kind) in [
            (
                ReplicaError::Setup {
                    detail: detail.clone(),
                    origin: FaultOrigin::Workload,
                    timed_out: false,
                },
                "Setup",
            ),
            (
                ReplicaError::Failed {
                    detail: detail.clone(),
                    origin: FaultOrigin::Workload,
                    timed_out: false,
                },
                "Failed",
            ),
            (
                ReplicaError::Data {
                    detail: detail.clone(),
                    origin: FaultOrigin::Workload,
                    timed_out: false,
                },
                "Data",
            ),
            (
                ReplicaError::Unhealthy {
                    service: "db".to_owned(),
                    detail: detail.clone(),
                },
                "Unhealthy",
            ),
        ] {
            let got = out.error(&error);
            assert!(got.starts_with(kind), "{got}");
            assert!(!got.contains("stderr"), "{got}");
            assert!(!got.contains("boom"), "{got}");
        }
    }
    let refused = ReplicaError::NoReport {
        detail: "suite unit: the report ends early at byte 9".to_owned(),
        origin: FaultOrigin::Workload,
        output: String::new(),
    };
    assert_eq!(out.error(&refused), refused.to_string());
    assert_eq!(
        Out::plain().error(&ReplicaError::Setup {
            detail: "boom".to_owned(),
            origin: FaultOrigin::Workload,
            timed_out: false,
        }),
        "a setup step failed: boom"
    );
}

/// The title of a case of an unmarked file, as a report gives it: the
/// screen knows only marked ones, so it passes every other mode.
const TITLE: &str = "SumService adds the seat price of a lodger";

/// Every variant of an adapter error, its detail holding `detail`.
fn every_error(detail: &str) -> Vec<ReplicaError> {
    let detail = || detail.to_owned();
    let origin = FaultOrigin::Workload;
    let timed_out = false;
    vec![
        ReplicaError::Config { detail: detail() },
        ReplicaError::Prepare {
            detail: detail(),
            origin,
            timed_out,
        },
        ReplicaError::Unhealthy {
            service: detail(),
            detail: detail(),
        },
        ReplicaError::Setup {
            detail: detail(),
            origin,
            timed_out,
        },
        ReplicaError::Data {
            detail: detail(),
            origin,
            timed_out,
        },
        ReplicaError::NoReport {
            detail: detail(),
            origin,
            output: String::new(),
        },
        ReplicaError::Selection {
            detail: detail(),
            failures: Vec::new(),
        },
        ReplicaError::Failed {
            detail: detail(),
            origin,
            timed_out,
        },
    ]
}

/// What `f` fails with.
fn failure(f: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let payload = std::panic::catch_unwind(f).expect_err("it fails");
    payload
        .downcast_ref::<String>()
        .expect("a text of ours")
        .clone()
}

/// A measurement (#292) prints no word of an error, of any variant, whether
/// or not a marked file is in it: a refused selection names the case of an
/// unmarked file, which the redacted mode lets through.
#[test]
fn a_measurement_prints_no_word_of_an_error() {
    let out = Out::measuring();
    let detail = format!("the report holds the case {TITLE:?} in {PLAIN:?}, ECONNREFUSED");
    for error in every_error(&detail) {
        let ((), lines) = out.capture(|| out.say(format!("one file: {}", out.error(&error))));
        let line = lines.join("\n");
        assert!(line.contains(super::kind(&error)), "{line}");
        assert!(line.contains("\"ECONNREFUSED\" x "), "{line}");
        for secret in ["Sum", "seat", "lodger", "sum.spec", "util"] {
            assert!(!line.contains(secret), "{secret:?} in {line:?}");
        }
    }
    let shown = out.detail(&detail);
    assert!(
        !shown.contains("seat") && !shown.contains("sum.spec"),
        "{shown}"
    );
    // The other modes show it, as before.
    assert_eq!(Out::redacted().detail(&detail), detail);
    assert_eq!(Out::plain().detail(&detail), detail);
}

/// The same for what a measurement fails with: the panic's text is in the
/// log too.
#[test]
fn a_measurement_fails_without_a_word_of_an_error() {
    let detail = format!("the report holds the case {TITLE:?} in {PLAIN:?}");
    let mut texts: Vec<String> = every_error(&detail)
        .into_iter()
        .map(|error| {
            failure(move || {
                Out::measuring().must_replica::<()>(Err(error), "one file");
            })
        })
        .collect();
    let plain = detail.clone();
    texts.push(failure(move || {
        Out::measuring().must::<(), String>(Err(plain), "one file");
    }));
    assert_eq!(texts.len(), 9);
    for text in texts {
        assert!(text.contains("one file"), "{text}");
        for secret in ["Sum", "seat", "lodger", "sum.spec", "util"] {
            assert!(!text.contains(secret), "{secret:?} in {text:?}");
        }
    }
}

/// The code of `twenty_integration.rs` before its tests formats no error
/// and takes no output type but the measuring one.
#[test]
fn the_measurement_formats_no_error_itself() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/replica/twenty_integration.rs");
    let text = std::fs::read_to_string(file).expect("read the measurement");
    let code = text.split("#[test]").next().expect("the code");
    assert!(code.contains("Out::measuring()"));
    for word in [
        "{e}",
        "{e:",
        "{error",
        "e.to_string()",
        "Out::plain()",
        "Out::redacted()",
    ] {
        assert!(!code.contains(word), "{word}");
    }
}

/// `codes` names a fixed list with counts and the length, never the text.
#[test]
fn codes_hold_no_text_of_the_output() {
    let got = super::codes("secret name: connect ECONNREFUSED 127.0.0.1\nTypeError: secret");
    assert_eq!(got, "61 B, \"ECONNREFUSED\" x 1, \"TypeError\" x 1");
    assert_eq!(super::codes(""), "0 B");
    let got = super::codes("its standard output passed output_bytes 5; it was killed");
    assert_eq!(got, "56 B, \"standard output passed output_bytes\" x 1");
}

/// `capture` keeps every line, screened, and prints none of them.
#[test]
fn capture_keeps_screened_lines() {
    let out = out_with_mark();
    let ((), lines) = out.capture(|| {
        out.say(format!("file {PLAIN}: 1 failed"));
        out.say(format!("file {MARKED}: 1 failed"));
    });
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains(PLAIN), "{lines:?}");
    assert!(lines[1].contains("<withheld: "), "{lines:?}");
    assert!(!lines[1].contains("plan.service"), "{lines:?}");
}

/// `count_named` counts the distinct marked files a text names, in every
/// form the screen matches: none in an empty text, one for a file named
/// twice, one for its form from the package's directory, none for a
/// shorter path the marked one only extends.
#[test]
fn count_named_counts_distinct_marked_files() {
    let mut marked = Marked::default();
    marked.add_file(MARKED);
    marked.add_file("packages/app-server/src/a/b.tsx");
    assert_eq!(marked.count_named(""), 0);
    assert_eq!(marked.count_named(PLAIN), 0);
    assert_eq!(
        marked.count_named(&format!("{MARKED}:1:1 x\n/workspace/{MARKED}:2:1 y")),
        1
    );
    assert_eq!(
        marked.count_named("src/billing/plan.service.spec.ts:3:1 no-debugger"),
        1
    );
    assert_eq!(marked.count_named("packages/app-server/src/a/b.ts:1:1"), 0);
    assert_eq!(marked.count_named(&format!("{MARKED} and src/a/b.tsx")), 2);
}

/// A check run on a redacted replica prints its figures and two counts,
/// the marked files and the planted files its tail names, and no byte of
/// the tail (ADR-077 D7, R1); in plain mode it prints the line as before
/// and the tail after it.
#[test]
fn redacted_check_run_prints_counts_only() {
    let planted = "packages/app-server/src/boneli-probe-lint.ts";
    let tail = format!(
        "{MARKED}:3:1 no-debugger\n  debugger; // the marked file's own line\n\
         {planted}:1:1 no-debugger\n{PLAIN}:9:9 no-debugger\n"
    );
    let run = CodeCheckRun {
        check: CodeCheck::Lint,
        status: ExitStatus::Code(1),
        outcome: CodeCheckOutcome::Findings,
        tail: tail.clone(),
        refusals: Refusals::none(),
    };
    let exec = Exec {
        millis: 1_500,
        stdout: 120,
        stderr: 7,
        pod_peak: 4_096,
    };
    let out = out_with_mark();
    let ((), lines) = out.capture(|| check_run(&out, "pod P", &run, &exec, &[planted]));
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    for figure in [
        "check lint (pod P)",
        "Code(1)",
        "Findings",
        &format!("tail {} B", tail.len()),
        "1.5 s",
        "stdout 120 B",
        "stderr 7 B",
        "pod memory.peak 4096 B",
        "1 marked file named",
        "1 planted file named",
    ] {
        assert!(line.contains(figure), "{figure:?} in {line:?}");
    }
    for byte_of_the_tail in [
        "no-debugger",
        "debugger;",
        "plan.service",
        "sum.spec",
        planted,
    ] {
        assert!(!line.contains(byte_of_the_tail), "{line:?}");
    }

    let plain = Out::plain();
    let ((), lines) = plain.capture(|| check_run(&plain, "pod P", &run, &exec, &[planted]));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(!lines[0].contains("named"), "{lines:?}");
    assert!(lines[1].ends_with(&tail), "{lines:?}");
}

#[test]
fn the_mark_is_found_in_a_file() {
    assert!(is_marked(b"/* @license Enterprise */\nexport {};\n"));
    assert!(!is_marked(b"/* @license MIT */\n"));
    assert!(Marked::default().len() == 0);
}

/// The ways to print or fail other than `Out`, built from parts so this
/// file does not hold them itself.
fn forbidden() -> Vec<String> {
    let bang = |m: &str| format!("{m}!");
    let mut words: Vec<String> = [
        "println",
        "eprintln",
        "print",
        "eprint",
        "dbg",
        "panic",
        "assert",
        "assert_eq",
        "assert_ne",
        "debug_assert",
        "debug_assert_eq",
        "debug_assert_ne",
        "unreachable",
        "todo",
        "unimplemented",
    ]
    .iter()
    .map(|m| bang(m))
    .collect();
    words.push(format!(".{}(", "expect"));
    words.push(format!(".{}(", "expect_err"));
    words.push(format!(".{}()", "unwrap"));
    words.push(format!(".{}()", "unwrap_err"));
    words.push(format!("::{}(", "unwrap"));
    words.push(format!("::{}(", "expect"));
    words.push(format!("{}()", "stderr"));
    words.push(format!("{}(", "panic_any"));
    words.push(format!("{}(", "resume_unwind"));
    words
}

/// The one use of a forbidden word R5 allows: `Out::fail` raises its
/// screened text with `panic_any` in `redact.rs`.
fn allowed(file: &str, word: &str) -> usize {
    usize::from(file == "redact.rs" && word == format!("{}(", "panic_any"))
}

/// How often `word` occurs in `line` as a word of its own: a word that
/// starts with a letter not right after a letter, a digit or `_`, so
/// `println!` is not taken inside `eprintln!`; a word that starts with
/// `.` or `::` anywhere, as it follows the receiver or the type. Every
/// word is its own entry, so a longer word that contains a shorter one
/// fails both.
fn hits(line: &str, word: &str) -> usize {
    let bounded = word.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
    line.match_indices(word)
        .filter(|(at, _)| {
            let before = line[..*at].chars().next_back();
            !bounded || !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .count()
}

/// R5: `driver.rs`, `twenty.rs`, `redact.rs`, `open_check.rs` (ADR-079's
/// open check, which the driver runs on every replica), `code_checks.rs`
/// (the code checks' pods, #291), `snapshot_shapes.rs` (the snapshot
/// counts every replica prints, #354), `twenty_checks.rs` (Twenty's own
/// evidence of its checks, #291), `twenty_integration.rs` (the
/// measurement of its integration suite, #292), `system_error_shapes.rs` (#374),
/// `execa_shapes.rs` (#396) and `unseen_links.rs` (#321) print and fail
/// only through `Out`, and only `redact.rs` writes to stdout. A word in a
/// comment counts too, so the files spell none of them.
#[test]
fn driver_prints_only_through_out() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/replica");
    for file in [
        "driver.rs",
        "twenty.rs",
        "redact.rs",
        "open_check.rs",
        "code_checks.rs",
        "snapshot_shapes.rs",
        "twenty_checks.rs",
        "twenty_integration.rs",
        "system_error_shapes.rs",
        "execa_shapes.rs",
        "unseen_links.rs",
    ] {
        let text = std::fs::read_to_string(dir.join(file)).expect("read a replica test file");
        for word in forbidden() {
            let found: Vec<usize> = text
                .lines()
                .enumerate()
                .filter(|(_, line)| hits(line, &word) > 0)
                .map(|(n, _)| n + 1)
                .collect();
            assert!(
                found.len() <= allowed(file, &word),
                "{file}: {word} at line(s) {found:?}"
            );
        }
        if file != "redact.rs" {
            assert!(
                !text.contains("stdout()"),
                "{file}: writes to stdout itself"
            );
        }
    }
}

/// The scan's table (F4 of #205's review): each form R5 forbids, written
/// as code would spell it, is a hit for its word, and the near misses
/// that are no such call are not.
#[test]
fn scan_catches_every_form() {
    let words = forbidden();
    let word = |w: &str| {
        words
            .iter()
            .find(|x| x.as_str() == w)
            .unwrap_or_else(|| panic!("{w} is not in the list"))
            .clone()
    };
    let caught = [
        ("    debug_assert_eq!(a, b);", "debug_assert_eq!"),
        ("    debug_assert_ne!(a, b);", "debug_assert_ne!"),
        ("    debug_assert!(a);", "debug_assert!"),
        ("    let x = Option::unwrap(found);", "::unwrap("),
        ("    let x = Result::unwrap(found);", "::unwrap("),
        ("    let x = Result::expect(found, \"why\");", "::expect("),
        ("    let e = got.unwrap_err();", ".unwrap_err()"),
        ("    let e = got.expect_err(\"why\");", ".expect_err("),
        ("    std::panic::panic_any(text);", "panic_any("),
        ("    panic::resume_unwind(payload);", "resume_unwind("),
        ("    let x = got.unwrap();", ".unwrap()"),
        ("    let x = got.expect(\"why\");", ".expect("),
        ("    io::stderr().write_all(b);", "stderr()"),
    ];
    for (line, w) in caught {
        assert_eq!(hits(line, &word(w)), 1, "{w} in {line:?}");
    }
    let missed = [
        ("    let x = got.unwrap_or_else(f);", ".unwrap()"),
        ("    let x = got.unwrap_or_default();", "::unwrap("),
        ("    out.check(a == b, f);", "assert_eq!"),
        ("    my_debug_assert_eq!(a, b);", "debug_assert_eq!"),
    ];
    for (line, w) in missed {
        assert_eq!(hits(line, &word(w)), 0, "{w} in {line:?}");
    }
}
