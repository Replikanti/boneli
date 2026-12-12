//! The screen and the print rule of `redact.rs` (#205, ADR-077 D7), with
//! no host: made-up paths and names, none of Twenty.

use std::path::Path;

use boneli_app::{CaseOutcome, ExitStatus, Refusals, ReplicaError, SuiteRun, TestCase, TestReport};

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
                },
                "Setup",
            ),
            (
                ReplicaError::Failed {
                    detail: detail.clone(),
                },
                "Failed",
            ),
            (
                ReplicaError::Data {
                    detail: detail.clone(),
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
    };
    assert_eq!(out.error(&refused), refused.to_string());
    assert_eq!(
        Out::plain().error(&ReplicaError::Setup {
            detail: "boom".to_owned()
        }),
        "a setup step failed: boom"
    );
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
        "unreachable",
        "todo",
        "unimplemented",
    ]
    .iter()
    .map(|m| bang(m))
    .collect();
    words.push(format!(".{}(", "expect"));
    words.push(format!(".{}()", "unwrap"));
    words.push(format!("{}()", "stderr"));
    words
}

/// R5: `driver.rs`, `twenty.rs` and `redact.rs` print and fail only
/// through `Out`, and only `redact.rs` writes to stdout. A word in a
/// comment counts too, so the files spell none of them.
#[test]
fn driver_prints_only_through_out() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/replica");
    for file in ["driver.rs", "twenty.rs", "redact.rs"] {
        let text = std::fs::read_to_string(dir.join(file)).expect("read a replica test file");
        for word in forbidden() {
            for (n, line) in text.lines().enumerate() {
                // `println!` must not match inside `eprintln!` alone; every
                // word is its own entry, so a plain search suffices, and a
                // longer word that contains a shorter one fails both.
                let hit = line.match_indices(word.as_str()).any(|(at, _)| {
                    let before = line[..at].chars().next_back();
                    !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                });
                assert!(!hit, "{file}:{}: {word} in {line:?}", n + 1);
            }
        }
        if file != "redact.rs" {
            assert!(
                !text.contains("stdout()"),
                "{file}: writes to stdout itself"
            );
        }
    }
}
