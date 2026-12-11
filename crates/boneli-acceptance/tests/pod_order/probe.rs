//! The probe of the pod-order measurement (#285, ADR-076 D1): one test
//! file per replica that measures four host-sensitive timings at module
//! top level, inside `Replica::test`, and reports each as one case whose
//! name carries the value and the threshold it was held to.
//!
//! - `cpu`: 2^24 xorshift32 rounds in plain JavaScript, the result checked
//!   against the value Rust computes for the same rounds;
//! - `timer`: 20 waits of 5 ms on `Atomics.wait`, less the 100 ms asked
//!   for: the wake-up latency;
//! - `read`: every regular file under one directory of the sealed or image
//!   layers, read whole, the byte count checked above 0;
//! - `spawn`: 4 × `spawnSync(process.execPath, ['-e', ''])`.
//!
//! A case is named `pod-order <component> <value> us le <threshold|none>`
//! (ASCII, no ` > `, so the name reaches the report as written) and
//! asserts `value <= threshold`; with no threshold it passes. The
//! thresholds come from `pod-order.thresholds.json` beside the probe
//! file, which the harness plants after each probe pod's `open`.

use boneli_app::{CaseOutcome, TestCase, TestReport};
use boneli_replica_toml::junit::NO_FILE;
use boneli_verifier_replica::outcome::{Ended, failure_ended};

/// The four components, in the order the probe measures them and every
/// table lists them.
pub(crate) const COMPONENTS: [&str; 4] = ["cpu", "timer", "read", "spawn"];

/// The xorshift32 seed of the `cpu` component (Marsaglia's example seed).
const SEED: u32 = 2_463_534_242;

/// The rounds of the `cpu` component: 2^24, about 20-40 ms of JIT-compiled
/// JavaScript, long enough to dwarf the clock's resolution and short next
/// to the run's start-up.
const ROUNDS: u32 = 1 << 24;

/// Where a replica's probe lives and what it reads.
pub(crate) struct Site {
    /// The probe file, from the workspace root.
    pub file: &'static str,
    /// The thresholds file beside it, from the workspace root.
    pub thresholds: &'static str,
    /// The directory whose regular files `read` reads, absolute in the pod.
    pub read_dir: &'static str,
    /// vitest (`import`, `expect`) or Node's runner (`require`, `assert`).
    pub vitest: bool,
}

/// Cal.diy: a file of the `unit` suite (its default `include` takes every
/// directory), reading TypeScript's `lib` from the sealed `node_modules`.
pub(crate) const CAL_DIY: Site = Site {
    file: "packages/boneli-probe/pod-order.test.ts",
    thresholds: "packages/boneli-probe/pod-order.thresholds.json",
    read_dir: "/workspace/node_modules/typescript/lib",
    vitest: true,
};

/// The fixture: a file of its one suite, reading npm from the image's
/// layers.
pub(crate) const FIXTURE: Site = Site {
    file: "test/pod-order.test.js",
    thresholds: "test/pod-order.thresholds.json",
    read_dir: "/usr/local/lib/node_modules/npm",
    vitest: false,
};

/// Marsaglia's xorshift32 (13, 17, 5) for `rounds` rounds: what the
/// probe's loop must end with, as JavaScript's 32-bit shifts compute it.
pub(crate) fn xorshift32(seed: u32, rounds: u32) -> u32 {
    let mut x = seed;
    for _ in 0..rounds {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
    }
    x
}

/// The probe file's source for `site`.
pub(crate) fn source(site: &Site) -> String {
    let expected = xorshift32(SEED, ROUNDS);
    let thresholds = format!("/workspace/{}", site.thresholds);
    let (head, check) = if site.vitest {
        (
            "import { expect, test } from \"vitest\";\n\
             import { readdirSync, readFileSync } from \"node:fs\";\n\
             import { join } from \"node:path\";\n\
             import { spawnSync } from \"node:child_process\";\n",
            "expect(m.value).toBeLessThanOrEqual(m.threshold)",
        )
    } else {
        (
            "const test = require(\"node:test\");\n\
             const assert = require(\"node:assert\");\n\
             const { readdirSync, readFileSync } = require(\"node:fs\");\n\
             const { join } = require(\"node:path\");\n\
             const { spawnSync } = require(\"node:child_process\");\n",
            "assert.ok(m.value <= m.threshold, `${m.value} above ${m.threshold}`)",
        )
    };
    format!(
        "// The pod-order probe (boneli #285, ADR-076 D1). Measures at module top\n\
         // level, then reports each value as a case held to its threshold.\n\
         {head}\n\
         const us = (from) => Number((process.hrtime.bigint() - from) / 1000n);\n\
         const thresholds = JSON.parse(readFileSync(\"{thresholds}\", \"utf8\"));\n\
         const measured = [];\n\
         \n\
         let from = process.hrtime.bigint();\n\
         let x = {SEED};\n\
         for (let i = 0; i < {ROUNDS}; i++) {{\n  \
           x ^= x << 13;\n  \
           x ^= x >>> 17;\n  \
           x ^= x << 5;\n\
         }}\n\
         if (x >>> 0 !== {expected}) throw new Error(`pod-order: xorshift gave ${{x >>> 0}}`);\n\
         measured.push([\"cpu\", us(from)]);\n\
         \n\
         const cell = new Int32Array(new SharedArrayBuffer(4));\n\
         from = process.hrtime.bigint();\n\
         for (let i = 0; i < 20; i++) Atomics.wait(cell, 0, 0, 5);\n\
         measured.push([\"timer\", Math.max(0, us(from) - 100000)]);\n\
         \n\
         from = process.hrtime.bigint();\n\
         let bytes = 0;\n\
         const pending = [\"{read_dir}\"];\n\
         while (pending.length !== 0) {{\n  \
           const dir = pending.pop();\n  \
           for (const e of readdirSync(dir, {{ withFileTypes: true }})) {{\n    \
             const p = join(dir, e.name);\n    \
             if (e.isDirectory()) pending.push(p);\n    \
             else if (e.isFile()) bytes += readFileSync(p).length;\n  \
           }}\n\
         }}\n\
         if (bytes === 0) throw new Error(\"pod-order: read nothing\");\n\
         measured.push([\"read\", us(from)]);\n\
         \n\
         from = process.hrtime.bigint();\n\
         for (let i = 0; i < 4; i++) {{\n  \
           const r = spawnSync(process.execPath, [\"-e\", \"\"]);\n  \
           if (r.status !== 0) throw new Error(`pod-order: spawn gave ${{r.status}}`);\n\
         }}\n\
         measured.push([\"spawn\", us(from)]);\n\
         \n\
         for (const [component, value] of measured) {{\n  \
           const t = thresholds[component];\n  \
           const m = {{ value, threshold: t }};\n  \
           test(`pod-order ${{component}} ${{value}} us le ${{t === null ? \"none\" : t}}`, () => {{\n    \
             if (t !== null) {check};\n  \
           }});\n\
         }}\n",
        read_dir = site.read_dir,
    )
}

/// The thresholds file: one entry per component, `null` for none.
pub(crate) fn thresholds_json(thresholds: &[Option<u64>; 4]) -> String {
    let entries: Vec<String> = COMPONENTS
        .iter()
        .zip(thresholds)
        .map(|(c, t)| match t {
            Some(t) => format!("\"{c}\":{t}"),
            None => format!("\"{c}\":null"),
        })
        .collect();
    format!("{{{}}}\n", entries.join(","))
}

/// One case name, parsed: the component's index, its value in µs and its
/// threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Name {
    pub component: usize,
    pub value: u64,
    pub threshold: Option<u64>,
}

/// A decimal of ASCII digits with no sign and no leading zero but `0`
/// itself, within `u64`.
pub(crate) fn decimal(text: &str) -> Option<u64> {
    let ok = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if ok { text.parse().ok() } else { None }
}

/// `pod-order <component> <value> us le <threshold|none>`, exactly: single
/// ASCII spaces, a known component, plain decimals.
pub(crate) fn parse_name(text: &str) -> Option<Name> {
    let words: Vec<&str> = text.split(' ').collect();
    let [prefix, component, value, unit, le, threshold] = words[..] else {
        return None;
    };
    if prefix != "pod-order" || unit != "us" || le != "le" {
        return None;
    }
    let component = COMPONENTS.iter().position(|c| *c == component)?;
    let value = decimal(value)?;
    let threshold = match threshold {
        "none" => None,
        t => Some(decimal(t)?),
    };
    Some(Name {
        component,
        value,
        threshold,
    })
}

/// How one component's case ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Pass,
    Fail,
}

/// One component of a probe run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Component {
    pub value: u64,
    pub threshold: Option<u64>,
    pub outcome: Outcome,
}

/// A case's outcome: `Passed` is a pass, `Failed` where every failure
/// ended on an assertion is a fail, anything else (a timeout, another
/// error, `Errored`, `Skipped`) is `None`, a void.
pub(crate) fn case_outcome(case: &TestCase) -> Option<Outcome> {
    match case.outcome {
        CaseOutcome::Passed => Some(Outcome::Pass),
        CaseOutcome::Failed
            if !case.failures.is_empty()
                && case
                    .failures
                    .iter()
                    .all(|f| failure_ended(f) == Ended::Assertion) =>
        {
            Some(Outcome::Fail)
        }
        _ => None,
    }
}

/// The four components of one probe run, from its report: exactly the
/// four component cases of `file`, once each, each with an outcome. A
/// case of Node's reporter names no file ([`NO_FILE`], ADR-058 D6); the
/// `File` selection ran `file` alone, so its cases are the probe's. Any
/// other shape is a void, with why.
pub(crate) fn read_report(report: &TestReport, file: &str) -> Result<[Component; 4], String> {
    let cases: Vec<&TestCase> = report.runs.iter().flat_map(|r| r.cases.iter()).collect();
    if cases.len() != 4 {
        return Err(format!("{} case(s), not 4", cases.len()));
    }
    let mut out: [Option<Component>; 4] = [None; 4];
    for case in cases {
        if case.file != file && case.file != NO_FILE {
            return Err(format!("a case of {:?}", case.file));
        }
        let name = parse_name(&case.name).ok_or_else(|| format!("a case named {:?}", case.name))?;
        let outcome = case_outcome(case).ok_or_else(|| {
            format!(
                "{} ended {:?} without an assertion",
                COMPONENTS[name.component], case.outcome
            )
        })?;
        let slot = &mut out[name.component];
        if slot.is_some() {
            return Err(format!("{} twice", COMPONENTS[name.component]));
        }
        *slot = Some(Component {
            value: name.value,
            threshold: name.threshold,
            outcome,
        });
    }
    // Four cases, none twice: every component is there.
    Ok(out.map(|c| c.expect("four distinct components")))
}

#[cfg(test)]
mod tests {
    use boneli_app::{CaseFailure, ExitStatus, FailureKind, Refusals, SuiteRun};

    use super::*;

    const FILE: &str = "test/pod-order.test.js";

    #[test]
    fn probe_name_table() {
        let ok = [
            (
                "pod-order cpu 123456 us le 120000",
                Some((0, 123_456, Some(120_000))),
            ),
            ("pod-order timer 0 us le none", Some((1, 0, None))),
            ("pod-order read 7 us le 0", Some((2, 7, Some(0)))),
            (
                "pod-order spawn 18446744073709551615 us le none",
                Some((3, u64::MAX, None)),
            ),
        ];
        let refused = [
            "pod-order cpu \u{661}23 us le none",
            "pod-order cpu \u{ff11}23 us le none",
            "pod-order\u{a0}cpu 123 us le none",
            "pod-order cpu\u{200b} 123 us le none",
            "pod-order  cpu 123 us le none",
            "pod-order cpu +123 us le none",
            "pod-order cpu -123 us le none",
            "pod-order cpu 0123 us le none",
            "pod-order cpu 123 us le 007",
            "pod-order cpu 18446744073709551616 us le none",
            "pod-order disk 123 us le none",
            "x > pod-order cpu 123 us le none",
            "pod-order cpu 123 us le none ",
            "pod-order cpu 123 ms le none",
            "pod-order cpu 123 us lt none",
            "pod-order cpu 123 us le None",
            "pod-order cpu 123 us le",
            "",
        ];
        for (text, want) in ok {
            let got = parse_name(text).map(|n| (n.component, n.value, n.threshold));
            assert_eq!(got, want, "{text:?}");
        }
        for text in refused {
            assert_eq!(parse_name(text), None, "{text:?}");
        }
    }

    fn case(name: &str, outcome: CaseOutcome, failures: Vec<CaseFailure>) -> TestCase {
        TestCase {
            file: FILE.to_owned(),
            name: name.to_owned(),
            outcome,
            failures,
        }
    }

    fn assertion() -> CaseFailure {
        CaseFailure {
            kind: FailureKind::Failure,
            type_name: Some("AssertionError".to_owned()),
            message: Some("expected 5 to be less than or equal to 4".to_owned()),
            text: String::new(),
        }
    }

    fn failure(type_name: &str, message: &str) -> CaseFailure {
        CaseFailure {
            kind: FailureKind::Failure,
            type_name: Some(type_name.to_owned()),
            message: Some(message.to_owned()),
            text: String::new(),
        }
    }

    #[test]
    fn component_outcome_table() {
        let name = "pod-order cpu 5 us le 4";
        let table = [
            (case(name, CaseOutcome::Passed, vec![]), Some(Outcome::Pass)),
            (
                case(name, CaseOutcome::Failed, vec![assertion()]),
                Some(Outcome::Fail),
            ),
            (
                case(
                    name,
                    CaseOutcome::Failed,
                    vec![failure("Error", "Test timed out in 5000ms.")],
                ),
                None,
            ),
            (
                case(
                    name,
                    CaseOutcome::Failed,
                    vec![failure("TypeError", "x is not a function")],
                ),
                None,
            ),
            (case(name, CaseOutcome::Failed, vec![]), None),
            (
                case(
                    name,
                    CaseOutcome::Errored,
                    vec![CaseFailure {
                        kind: FailureKind::Error,
                        ..assertion()
                    }],
                ),
                None,
            ),
            (case(name, CaseOutcome::Skipped, vec![]), None),
        ];
        for (n, (case, want)) in table.iter().enumerate() {
            assert_eq!(case_outcome(case), *want, "row {n}");
        }
    }

    fn report(cases: Vec<TestCase>) -> TestReport {
        TestReport {
            runs: vec![SuiteRun {
                suite: "node".to_owned(),
                status: ExitStatus::Code(1),
                cases,
                refusals: Refusals::none(),
            }],
            green: false,
        }
    }

    fn four() -> Vec<TestCase> {
        vec![
            case(
                "pod-order cpu 5 us le 4",
                CaseOutcome::Failed,
                vec![assertion()],
            ),
            case("pod-order timer 3 us le 4", CaseOutcome::Passed, vec![]),
            case("pod-order read 9 us le none", CaseOutcome::Passed, vec![]),
            case("pod-order spawn 1 us le 1", CaseOutcome::Passed, vec![]),
        ]
    }

    #[test]
    fn probe_report_shape_table() {
        let got = read_report(&report(four()), FILE).expect("the four components");
        assert_eq!(
            got.map(|c| (c.value, c.threshold, c.outcome)),
            [
                (5, Some(4), Outcome::Fail),
                (3, Some(4), Outcome::Pass),
                (9, None, Outcome::Pass),
                (1, Some(1), Outcome::Pass),
            ]
        );
        let mut missing = four();
        missing.remove(2);
        let mut twice = four();
        twice[2] = case("pod-order cpu 9 us le none", CaseOutcome::Passed, vec![]);
        let mut fifth = four();
        fifth.push(case(FILE, CaseOutcome::Failed, vec![assertion()]));
        let mut other_file = four();
        other_file[1].file = "test/unit.test.js".to_owned();
        // Node's reporter names no file: the selection's file is meant.
        let mut node = four();
        node[0].file = NO_FILE.to_owned();
        assert!(read_report(&report(node), FILE).is_ok());
        let mut skipped = four();
        skipped[3].outcome = CaseOutcome::Skipped;
        let mut renamed = four();
        renamed[0].name = "pod-order cpu 5 us le 4 ".to_owned();
        for (what, cases) in [
            ("a component missing", missing),
            ("a component twice", twice),
            ("a fifth case", fifth),
            ("a case of another file", other_file),
            ("a skipped case", skipped),
            ("a malformed name", renamed),
            ("no case", vec![]),
        ] {
            assert!(read_report(&report(cases), FILE).is_err(), "{what}");
        }
        // Cases split over two suite runs count together.
        let mut split = report(four());
        let moved = split.runs[0].cases.split_off(2);
        split.runs.push(SuiteRun {
            suite: "other".to_owned(),
            status: ExitStatus::Code(0),
            cases: moved,
            refusals: Refusals::none(),
        });
        assert!(read_report(&split, FILE).is_ok());
    }

    #[test]
    fn probe_sources_carry_the_xorshift_result() {
        // The first rounds from Marsaglia's seed, by hand: 723471715 is
        // the published first output of xorshift32 (13, 17, 5).
        assert_eq!(xorshift32(SEED, 1), 723_471_715);
        let expected = xorshift32(SEED, ROUNDS).to_string();
        for site in [&CAL_DIY, &FIXTURE] {
            let text = source(site);
            assert!(
                text.contains(&format!("x >>> 0 !== {expected}")),
                "{}",
                site.file
            );
            assert!(text.contains(site.read_dir));
            assert!(text.contains(&format!("/workspace/{}", site.thresholds)));
            assert!(text.is_ascii());
            assert!(!text.contains(" > "), "no ` > ` a report could split on");
        }
        assert!(source(&CAL_DIY).contains("toBeLessThanOrEqual"));
        assert!(source(&FIXTURE).contains("assert.ok("));
    }

    #[test]
    fn thresholds_file_names_every_component() {
        assert_eq!(
            thresholds_json(&[Some(1), None, Some(30), None]),
            "{\"cpu\":1,\"timer\":null,\"read\":30,\"spawn\":null}\n"
        );
    }
}
