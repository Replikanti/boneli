//! `built.toml`: the build record, written by `write_built` and read
//! strictly (ADR-100, D5).

use std::fmt::Write as _;
use std::num::NonZeroU32;

use boneli_app::{Built, Validation};
use boneli_domain::{
    CheckStatus, CodeCheckFailure, CodeCheckStatus, CommitSha, FixChecks, Misses,
    NotConfiguredReason, Sample, SwitchBasis, TestStatus, UnknownCause,
};
use boneli_toml::{Table, Value};

use crate::case_file::{Refusal, parse, quote};

/// The longest `built.toml`: 8 times the longest record the writer makes
/// (under 2,048 bytes, which a test pins), so a record never nears it and a
/// file grown by hand past it is refused before it is parsed.
pub const MAX_BUILT_TOML: usize = 16_384;

/// The deepest nesting: a code check's inline table in a `[[fix_gate]]`
/// entry, counting the document as 1.
const MAX_DEPTH: usize = 4;

/// A build record as read: the stamp it was built from and the record.
#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    /// `source`, the stamp of the sources the build read.
    pub source: String,
    /// The record.
    pub built: Built,
}

const TESTS: [(TestStatus, &str); 6] = [
    (TestStatus::Passed, "passed"),
    (TestStatus::FailedOnAssertion, "failed-on-assertion"),
    (TestStatus::FailedToBuild, "failed-to-build"),
    (TestStatus::Errored, "errored"),
    (TestStatus::TimedOut, "timed-out"),
    (TestStatus::Unknown, "unknown"),
];

const CHECKS: [(CheckStatus, &str); 4] = [
    (CheckStatus::Passed, "passed"),
    (CheckStatus::Failed, "failed"),
    (CheckStatus::NotConfigured, "not-configured"),
    (CheckStatus::Unknown, "unknown"),
];

const CAUSES: [(UnknownCause, &str); 4] = [
    (UnknownCause::Outcomes, "outcomes"),
    (UnknownCause::ProbeBroken, "probe-broken"),
    (UnknownCause::TooManyDropped, "too-many-dropped"),
    (UnknownCause::DroppedUnplantable, "dropped-unplantable"),
];

const BASES: [(SwitchBasis, &str); 2] =
    [(SwitchBasis::Exit, "exit"), (SwitchBasis::Named, "named")];

fn name_of<T: PartialEq + Copy>(table: &[(T, &'static str)], value: T) -> &'static str {
    table
        .iter()
        .find(|(v, _)| *v == value)
        .map_or("", |(_, n)| n)
}

fn code_check(status: CodeCheckStatus) -> String {
    let fields: Vec<(&str, String)> = match status {
        CodeCheckStatus::Passed { places } => {
            vec![("status", quote("passed")), ("places", places.to_string())]
        }
        CodeCheckStatus::Failed(CodeCheckFailure::Findings) => {
            vec![("status", quote("failed")), ("failure", quote("findings"))]
        }
        CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff { missed, basis }) => vec![
            ("status", quote("failed")),
            ("failure", quote("switched-off")),
            ("missed", missed.to_string()),
            ("basis", quote(name_of(&BASES, basis))),
        ],
        CodeCheckStatus::Unknown(cause) => vec![
            ("status", quote("unknown")),
            ("cause", quote(name_of(&CAUSES, cause))),
        ],
        CodeCheckStatus::NotConfigured(reason) => {
            let mut fields = vec![("status", quote("not-configured"))];
            let (name, counts): (&str, Vec<(&str, NonZeroU32)>) = match reason {
                NotConfiguredReason::NotDeclared => ("not-declared", vec![]),
                NotConfiguredReason::NotProbed => ("not-probed", vec![]),
                NotConfiguredReason::NoPlace => ("no-place", vec![]),
                NotConfiguredReason::Unprobeable { files } => {
                    ("unprobeable", vec![("files", files)])
                }
                NotConfiguredReason::NotRead(m) => (
                    "not-read",
                    vec![("places", m.places()), ("missed", m.missed())],
                ),
                NotConfiguredReason::SetupChangedPlace { places } => {
                    ("setup-changed-place", vec![("places", places)])
                }
                NotConfiguredReason::TooManyPlaces(s) => (
                    "too-many-places",
                    vec![("places", s.places()), ("probed", s.probed())],
                ),
            };
            fields.push(("reason", quote(name)));
            fields.extend(counts.into_iter().map(|(k, n)| (k, n.to_string())));
            fields
        }
    };
    let inner: Vec<String> = fields.iter().map(|(k, v)| format!("{k} = {v}")).collect();
    format!("{{ {} }}", inner.join(", "))
}

/// The record `built` of sources with stamp `source`, as `write_built`
/// writes it.
pub fn render(source: &str, built: &Built) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Written by write_built (ADR-100, D5); never edited by hand."
    );
    let _ = writeln!(out, "format = 1");
    let _ = writeln!(out, "source = {}", quote(source));
    let _ = writeln!(out, "base = {}", quote(built.base.as_str()));
    let _ = writeln!(out, "fixed = {}", quote(built.fixed.as_str()));
    let _ = writeln!(
        out,
        "reproduction = {}",
        quote(name_of(&TESTS, built.validation.reproduction))
    );
    for gate in &built.validation.fix_gates {
        let _ = writeln!(out, "\n[[fix_gate]]");
        let _ = writeln!(
            out,
            "reproduction_test = {}",
            quote(name_of(&TESTS, gate.reproduction_test))
        );
        let _ = writeln!(
            out,
            "reproduction_test_unchanged = {}",
            quote(name_of(&CHECKS, gate.reproduction_test_unchanged))
        );
        let _ = writeln!(
            out,
            "previously_green_tests = {}",
            quote(name_of(&CHECKS, gate.previously_green_tests))
        );
        let _ = writeln!(out, "lint = {}", code_check(gate.lint));
        let _ = writeln!(out, "typecheck = {}", code_check(gate.typecheck));
    }
    out
}

fn refusal(key: impl Into<String>, detail: &str) -> Refusal {
    Refusal {
        key: key.into(),
        detail: String::from(detail),
    }
}

/// A key the format does not know, in document order, named as
/// [`crate::shown`] shows it.
fn known(table: &Table, prefix: &str, allowed: &[&str]) -> Result<(), Refusal> {
    match table.keys().find(|key| !allowed.contains(key)) {
        Some(key) => Err(refusal(
            format!("{prefix}.{}", crate::shown(key.as_bytes())),
            "unknown key",
        )),
        None => Ok(()),
    }
}

fn get<'t>(table: &'t Table, prefix: &str, key: &str) -> Result<&'t Value, Refusal> {
    table
        .get(key)
        .ok_or_else(|| refusal(format!("{prefix}.{key}"), "missing"))
}

fn text<'t>(table: &'t Table, prefix: &str, key: &str) -> Result<&'t str, Refusal> {
    get(table, prefix, key)?
        .as_str()
        .ok_or_else(|| refusal(format!("{prefix}.{key}"), "not a string"))
}

fn named<T: Copy>(
    table: &Table,
    names: &[(T, &'static str)],
    prefix: &str,
    key: &str,
) -> Result<T, Refusal> {
    let name = text(table, prefix, key)?;
    names
        .iter()
        .find(|(_, n)| *n == name)
        .map(|(v, _)| *v)
        .ok_or_else(|| refusal(format!("{prefix}.{key}"), "not a known name"))
}

fn count(table: &Table, prefix: &str, key: &str) -> Result<NonZeroU32, Refusal> {
    get(table, prefix, key)?
        .as_integer()
        .and_then(|n| u32::try_from(n).ok())
        .and_then(NonZeroU32::new)
        .ok_or_else(|| {
            refusal(
                format!("{prefix}.{key}"),
                "not an integer from 1 to 4,294,967,295",
            )
        })
}

fn commit(table: &Table, key: &str) -> Result<CommitSha, Refusal> {
    CommitSha::parse(text(table, "built", key)?)
        .map_err(|_| refusal(format!("built.{key}"), "not a commit id"))
}

fn decode_code_check(table: &Table, prefix: &str) -> Result<CodeCheckStatus, Refusal> {
    let status = text(table, prefix, "status")?;
    let allowed: &[&str] = match status {
        "passed" => &["status", "places"],
        "failed" => &["status", "failure", "missed", "basis"],
        "unknown" => &["status", "cause"],
        "not-configured" => &["status", "reason", "files", "places", "missed", "probed"],
        _ => return Err(refusal(format!("{prefix}.status"), "not a known name")),
    };
    known(table, prefix, allowed)?;
    let decoded = match status {
        "passed" => CodeCheckStatus::Passed {
            places: count(table, prefix, "places")?,
        },
        "failed" => match text(table, prefix, "failure")? {
            "findings" => {
                known(table, prefix, &["status", "failure"])?;
                CodeCheckStatus::Failed(CodeCheckFailure::Findings)
            }
            "switched-off" => CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
                missed: count(table, prefix, "missed")?,
                basis: named(table, &BASES, prefix, "basis")?,
            }),
            _ => return Err(refusal(format!("{prefix}.failure"), "not a known name")),
        },
        "unknown" => CodeCheckStatus::Unknown(named(table, &CAUSES, prefix, "cause")?),
        _ => {
            let reason =
                match text(table, prefix, "reason")? {
                    "not-declared" => {
                        known(table, prefix, &["status", "reason"])?;
                        NotConfiguredReason::NotDeclared
                    }
                    "not-probed" => {
                        known(table, prefix, &["status", "reason"])?;
                        NotConfiguredReason::NotProbed
                    }
                    "no-place" => {
                        known(table, prefix, &["status", "reason"])?;
                        NotConfiguredReason::NoPlace
                    }
                    "unprobeable" => {
                        known(table, prefix, &["status", "reason", "files"])?;
                        NotConfiguredReason::Unprobeable {
                            files: count(table, prefix, "files")?,
                        }
                    }
                    "not-read" => {
                        known(table, prefix, &["status", "reason", "places", "missed"])?;
                        let places = count(table, prefix, "places")?;
                        let missed = count(table, prefix, "missed")?;
                        NotConfiguredReason::NotRead(Misses::new(places, missed).ok_or_else(
                            || refusal(format!("{prefix}.missed"), "more than places"),
                        )?)
                    }
                    "setup-changed-place" => {
                        known(table, prefix, &["status", "reason", "places"])?;
                        NotConfiguredReason::SetupChangedPlace {
                            places: count(table, prefix, "places")?,
                        }
                    }
                    "too-many-places" => {
                        known(table, prefix, &["status", "reason", "places", "probed"])?;
                        let places = count(table, prefix, "places")?;
                        let probed = count(table, prefix, "probed")?;
                        NotConfiguredReason::TooManyPlaces(Sample::new(places, probed).ok_or_else(
                            || refusal(format!("{prefix}.probed"), "not fewer than places"),
                        )?)
                    }
                    _ => return Err(refusal(format!("{prefix}.reason"), "not a known name")),
                };
            CodeCheckStatus::NotConfigured(reason)
        }
    };
    Ok(decoded)
}

fn decode_gate(table: &Table, prefix: &str) -> Result<FixChecks, Refusal> {
    known(
        table,
        prefix,
        &[
            "reproduction_test",
            "reproduction_test_unchanged",
            "previously_green_tests",
            "lint",
            "typecheck",
        ],
    )?;
    let check = |key: &str| -> Result<CodeCheckStatus, Refusal> {
        let name = format!("{prefix}.{key}");
        let inner = get(table, prefix, key)?
            .as_table()
            .ok_or_else(|| refusal(name.clone(), "not a table"))?;
        decode_code_check(inner, &name)
    };
    Ok(FixChecks {
        reproduction_test: named(table, &TESTS, prefix, "reproduction_test")?,
        reproduction_test_unchanged: named(table, &CHECKS, prefix, "reproduction_test_unchanged")?,
        previously_green_tests: named(table, &CHECKS, prefix, "previously_green_tests")?,
        lint: check("lint")?,
        typecheck: check("typecheck")?,
    })
}

/// Reads `built.toml`'s bytes, in this order: the size, the TOML syntax,
/// the top-level keys, `format`, `source`, `base`, `fixed`,
/// `reproduction`, then exactly two `[[fix_gate]]` entries, each with its
/// keys before its values. A refusal names the key as `built.<key>`.
pub fn decode(bytes: &[u8]) -> Result<Record, Refusal> {
    if bytes.len() > MAX_BUILT_TOML {
        return Err(refusal("built.toml", "longer than 16,384 bytes"));
    }
    let doc = parse(bytes, MAX_BUILT_TOML, MAX_DEPTH, "built.toml")?;
    known(
        &doc,
        "built",
        &[
            "format",
            "source",
            "base",
            "fixed",
            "reproduction",
            "fix_gate",
        ],
    )?;
    if get(&doc, "built", "format")?.as_integer() != Some(1) {
        return Err(refusal("built.format", "not 1"));
    }
    let source = String::from(text(&doc, "built", "source")?);
    let base = commit(&doc, "base")?;
    let fixed = commit(&doc, "fixed")?;
    let reproduction = named(&doc, &TESTS, "built", "reproduction")?;
    let gates = get(&doc, "built", "fix_gate")?
        .as_array()
        .ok_or_else(|| refusal("built.fix_gate", "not an array of tables"))?;
    let [first, second] = gates else {
        return Err(refusal("built.fix_gate", "not exactly two entries"));
    };
    let gate = |value: &Value, i: usize| -> Result<FixChecks, Refusal> {
        let prefix = format!("built.fix_gate[{i}]");
        let table = value
            .as_table()
            .ok_or_else(|| refusal(prefix.clone(), "not a table"))?;
        decode_gate(table, &prefix)
    };
    let fix_gates = [gate(first, 0)?, gate(second, 1)?];
    Ok(Record {
        source,
        built: Built {
            base,
            fixed,
            validation: Validation {
                reproduction,
                fix_gates,
            },
        },
    })
}
