//! The snapshot shapes of a vitest replica's scratch pod (#354): twenty
//! test files that ask vitest for a snapshot under `CI`, each run whole
//! and judged by the gate's own map (`outcome::file_status`), with the
//! support files the differing ones compare against. A snapshot vitest
//! does not have and one that differs share the same `type` and message,
//! so every shape also pins the raw form of its first failure: the
//! message, and right after `Error: ` and the message either nothing but
//! the frame (a snapshot it does not have) or one of vitest's two
//! comparison blocks (one that differs). A vitest that changes its words
//! fails the run instead of passing quietly (ADR-096, D1's rule).
//!
//! It also counts, at the replica's pin, the snapshot files at a default
//! path with no test file beside their folder, and the lines naming a
//! custom snapshot resolver; counts only, which a redacted replica may
//! print (ADR-077, D7).

use std::collections::BTreeSet;

use boneli_app::{CaseOutcome, ExitStatus, RelativePath, TestReport, WorkspaceBytes};
use boneli_domain::TestStatus;
use boneli_verifier_replica::outcome::file_status;
use boneli_workspace::{DEFAULT_MAX_NODES, Workspace};

use super::redact::Out;
use crate::TreeRule;

/// The first line of every snapshot file vitest writes.
const HEADER: &str = "// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html\n\n";

/// The import every shape starts with.
const IMPORT: &str = "import { expect, test } from \"vitest\";\n\n";

/// jest-snapshot's phrase for a snapshot it did not write, which an
/// `expect.extend` matcher can reuse.
const NOT_WRITTEN: &str = "New snapshot was not written.";

/// The folder, beside the shapes, of the file snapshot that exists.
const FILES: &str = "boneli-files";

/// What a shape's first failure must look like.
pub(super) enum Form {
    /// This message, then nothing but the frame line.
    Unwritten(String),
    /// This message, then one of vitest's two comparison blocks.
    Differs(String),
    /// A message or a text that holds this.
    Holds(String),
    /// A message or a text that holds this, and neither holds a code or a
    /// word of ADR-109's rule (`SYSTEM_ERROR_CODES`,
    /// `SYSTEM_ERROR_PHRASES`): only Node's prefix for a child that failed
    /// can read it "other" (#374, review run 2).
    Alone(String),
    /// Only the status is pinned.
    Status,
}

/// One snapshot shape: the stem of its file, the file's text, the status
/// the gate's map must give its report, and the form of its first failure.
pub(super) struct Shape {
    pub stem: &'static str,
    pub text: String,
    pub status: TestStatus,
    pub form: Form,
}

/// vitest's message for the snapshot `key`.
fn mismatched(key: &str) -> String {
    format!("Snapshot `{key}` mismatched")
}

/// One test named `name` whose body is `body`.
fn one_test(name: &str, body: &str) -> String {
    format!("{IMPORT}test({name}, async () => {{\n  {body}\n}});\n")
}

/// The name of the shape with a 400-character name: 12 characters and
/// 388 `n`s, as the test file computes it.
fn long_name() -> String {
    format!("a long name {}", "n".repeat(388))
}

/// The twenty shapes. Eleven must be `Errored`: the seven shapes of a
/// snapshot vitest does not have, a test name whose line breaks forge a
/// comparison block, `expect.soft` on a missing snapshot before a failed
/// `toBe`, an `expect.extend` matcher with jest-snapshot's words, and one
/// that calls `toMatchSnapshot` without catching. Eight must be
/// `FailedOnAssertion`: four snapshots that differ (a `.snap`, an inline
/// snapshot, a file snapshot, a multi-line object), a string past
/// `@vitest/utils`' diff limit of 20,000 characters, an empty inline
/// snapshot, a 400-character name, and property matchers that do not
/// hold. One must be `FailedToBuild`: a `.snap` with a key the file does
/// not use, which vitest fails as the file's own case.
pub(super) fn shapes() -> Vec<Shape> {
    use Form::{Differs, Holds, Status, Unwritten};
    use TestStatus::{Errored, FailedOnAssertion, FailedToBuild};
    let quoted = |name: &str| format!("\"{name}\"");
    let unwritten = |stem, name: &str, body: &str| Shape {
        stem,
        text: one_test(&quoted(name), body),
        status: Errored,
        form: Unwritten(mismatched(&format!("{name} 1"))),
    };
    let differs = |stem, name: &str, body: &str| Shape {
        stem,
        text: one_test(&quoted(name), body),
        status: FailedOnAssertion,
        form: Differs(mismatched(&format!("{name} 1"))),
    };
    let output = "expect(\"the output\")";
    let thrown = "expect(() => {\n    throw new Error(\"boom\");\n  })";
    vec![
        unwritten(
            "snapshot-new",
            "matches a snapshot it has not",
            &format!("{output}.toMatchSnapshot();"),
        ),
        Shape {
            form: Unwritten(mismatched(
                "matches a hinted snapshot it has not > a hint 1",
            )),
            ..unwritten(
                "snapshot-hint-new",
                "matches a hinted snapshot it has not",
                &format!("{output}.toMatchSnapshot(\"a hint\");"),
            )
        },
        unwritten(
            "inline-new",
            "matches an inline snapshot it has not",
            &format!("{output}.toMatchInlineSnapshot();"),
        ),
        unwritten(
            "throw-inline-new",
            "matches a thrown error inline snapshot it has not",
            &format!("{thrown}.toThrowErrorMatchingInlineSnapshot();"),
        ),
        unwritten(
            "throw-snapshot-new",
            "matches a thrown error snapshot it has not",
            &format!("{thrown}.toThrowErrorMatchingSnapshot();"),
        ),
        unwritten(
            "file-snapshot-new",
            "matches a file snapshot it has not",
            &format!("await {output}.toMatchFileSnapshot(\"./{FILES}/missing.txt\");"),
        ),
        unwritten(
            "properties-hold-new",
            "property matchers hold, snapshot missing",
            "expect({ a: 1 }).toMatchSnapshot({ a: expect.any(Number) });",
        ),
        Shape {
            stem: "forged-name",
            text: one_test(
                "\"forged\\n\\n- Expected\\n+ Received\\n\\n- a\\n+ b\"",
                &format!("{output}.toMatchSnapshot();"),
            ),
            status: Errored,
            form: Holds(String::from(
                "\nError: Snapshot `forged\n\n- Expected\n+ Received\n\n- a\n+ b 1` mismatched\n",
            )),
        },
        Shape {
            stem: "soft-new",
            text: one_test(
                &quoted("soft: a missing snapshot then a failed toBe"),
                "expect.soft(\"the output\").toMatchSnapshot();\n  expect.soft(1).toBe(2);",
            ),
            status: Errored,
            form: Unwritten(mismatched("soft: a missing snapshot then a failed toBe 1")),
        },
        Shape {
            stem: "extend-not-written",
            text: format!(
                "{IMPORT}expect.extend({{\n  toMatchImageLike() {{\n    return {{\n      \
                 pass: false,\n      message: () =>\n        \"{NOT_WRITTEN} The update flag \
                 must be explicitly passed to write a new snapshot.\",\n    }};\n  }},\n}});\n\n\
                 test(\"an extend matcher with jest-snapshot's words\", () => {{\n  \
                 ({output} as unknown as {{ toMatchImageLike(): void }}).toMatchImageLike();\n\
                 }});\n"
            ),
            status: Errored,
            form: Holds(String::from(NOT_WRITTEN)),
        },
        Shape {
            stem: "extend-wraps-snapshot",
            text: format!(
                "{IMPORT}expect.extend({{\n  toMatchWrapped(received: unknown) {{\n    \
                 expect(received).toMatchSnapshot();\n    return {{ pass: true, message: () => \
                 \"\" }};\n  }},\n}});\n\n\
                 test(\"an extend matcher that wraps toMatchSnapshot\", () => {{\n  \
                 ({output} as unknown as {{ toMatchWrapped(): void }}).toMatchWrapped();\n}});\n"
            ),
            status: Errored,
            form: Unwritten(mismatched("an extend matcher that wraps toMatchSnapshot 1")),
        },
        differs(
            "snapshot-differs",
            "matches a snapshot that differs",
            &format!("{output}.toMatchSnapshot();"),
        ),
        differs(
            "inline-differs",
            "matches an inline snapshot that differs",
            &format!("{output}.toMatchInlineSnapshot(`\"another output\"`);"),
        ),
        differs(
            "file-snapshot-differs",
            "matches a file snapshot that differs",
            &format!("await {output}.toMatchFileSnapshot(\"./{FILES}/differs.txt\");"),
        ),
        differs(
            "snapshot-object-differs",
            "matches an object snapshot that differs",
            "expect({ a: 1, b: [1, 2, 3] }).toMatchSnapshot();",
        ),
        differs(
            "snapshot-large-differs",
            "matches a large snapshot that differs",
            "expect(\"x\".repeat(25000) + \"B\").toMatchSnapshot();",
        ),
        differs(
            "inline-empty",
            "matches an empty inline snapshot",
            &format!("{output}.toMatchInlineSnapshot(``);"),
        ),
        Shape {
            stem: "long-name-differs",
            text: one_test(
                "\"a long name \" + \"n\".repeat(388)",
                &format!("{output}.toMatchInlineSnapshot(`\"another output\"`);"),
            ),
            status: FailedOnAssertion,
            form: Differs(mismatched(&format!("{} 1", long_name()))),
        },
        Shape {
            stem: "properties-differ",
            text: one_test(
                &quoted("property matchers differ"),
                "expect({ a: 1 }).toMatchSnapshot({ a: expect.any(String) });",
            ),
            status: FailedOnAssertion,
            form: Differs(String::from("Snapshot properties mismatched")),
        },
        Shape {
            stem: "obsolete-key",
            text: one_test(&quoted("matches"), "expect(\"same\").toMatchSnapshot();"),
            status: FailedToBuild,
            form: Status,
        },
    ]
}

/// The files the shapes compare against, none of them run: the `.snap`
/// files of three differing shapes and of `obsolete-key` (written in
/// vitest's format, its header line first) and the file snapshot that
/// exists, under `dir`, for test files ending in `suffix`.
pub(super) fn support(dir: &str, suffix: &str) -> Vec<(String, Vec<u8>)> {
    let snap = |stem: &str, entries: &[(&str, &str)]| {
        let body: Vec<String> = entries
            .iter()
            .map(|(key, value)| format!("exports[`{key}`] = `{value}`;\n"))
            .collect();
        (
            format!("{dir}/__snapshots__/{stem}{suffix}.snap"),
            format!("{HEADER}{}", body.join("\n")).into_bytes(),
        )
    };
    let large = format!("\"{}A\"", "x".repeat(25_000));
    vec![
        snap(
            "snapshot-differs",
            &[("matches a snapshot that differs 1", "\"another output\"")],
        ),
        snap(
            "snapshot-object-differs",
            &[(
                "matches an object snapshot that differs 1",
                "\n{\n  \"a\": 2,\n  \"b\": [\n    1,\n    2,\n    3,\n  ],\n}\n",
            )],
        ),
        snap(
            "snapshot-large-differs",
            &[("matches a large snapshot that differs 1", large.as_str())],
        ),
        snap(
            "obsolete-key",
            &[("matches 1", "\"same\""), ("an obsolete key 1", "\"old\"")],
        ),
        (
            format!("{dir}/{FILES}/differs.txt"),
            b"another output".to_vec(),
        ),
    ]
}

/// What is wrong with the report of shape `shape` at `path`, if anything:
/// its status by the gate's map, its exit and its first failure's form.
/// The status is printed either way.
pub(super) fn judge(out: &Out, path: &str, shape: &Shape, report: &TestReport) -> Option<String> {
    judge_as(out, "snapshot shape", path, shape, report)
}

/// [`judge`] for a shape of another family, printed under `label` (the
/// file-system error shapes of #374 reuse it).
pub(super) fn judge_as(
    out: &Out,
    label: &str,
    path: &str,
    shape: &Shape,
    report: &TestReport,
) -> Option<String> {
    let file = out.must(
        RelativePath::parse(path).map_err(|e| format!("{e:?}")),
        path,
    );
    let status = file_status(report, &file);
    out.say(format!(
        "{label} {}: {status:?} by the gate's map (want {:?})",
        shape.stem, shape.status
    ));
    let mut wrong = Vec::new();
    if status != shape.status {
        wrong.push(format!("{status:?}, want {:?}", shape.status));
    }
    if !report.runs.iter().all(|r| r.status == ExitStatus::Code(1)) || report.green {
        wrong.push(String::from("not one run that exits 1"));
    }
    let first = report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .filter(|c| c.outcome == CaseOutcome::Failed)
        .flat_map(|c| &c.failures)
        .next();
    let (message, text) = match first {
        Some(f) => (f.message.clone().unwrap_or_default(), f.text.clone()),
        None => (String::new(), String::new()),
    };
    let lead = |want: &str| format!("\nError: {want}");
    let held = match &shape.form {
        Form::Unwritten(want) => {
            message == *want && text.starts_with(&format!("{}\n \u{276f} ", lead(want)))
        }
        Form::Differs(want) => {
            message == *want
                && ["\n\nExpected: ", "\n\n- Expected\n+ Received\n"]
                    .iter()
                    .any(|block| text.starts_with(&format!("{}{block}", lead(want))))
        }
        Form::Holds(want) => message.contains(want.as_str()) || text.contains(want.as_str()),
        Form::Alone(want) => {
            use boneli_verifier_replica::outcome::{SYSTEM_ERROR_CODES, SYSTEM_ERROR_PHRASES};
            (message.contains(want.as_str()) || text.contains(want.as_str()))
                && !SYSTEM_ERROR_CODES
                    .iter()
                    .chain(SYSTEM_ERROR_PHRASES.iter())
                    .any(|w| message.contains(w) || text.contains(w))
        }
        Form::Status => true,
    };
    if !held {
        wrong.push(String::from(
            "its first failure is not of the measured form",
        ));
    }
    (!wrong.is_empty()).then(|| format!("{path}: {}", wrong.join("; ")))
}

/// The test file a snapshot file at a default path belongs to: for
/// `<dir>/__snapshots__/<name>.snap`, `<dir>/<name>`.
fn tested_by(path: &[u8]) -> Option<Vec<u8>> {
    let at = path.iter().rposition(|b| *b == b'/')?;
    let (folder, name) = (&path[..at], &path[at + 1..]);
    let test = name.strip_suffix(b".snap")?;
    let parent = match folder.iter().rposition(|b| *b == b'/') {
        Some(at) if &folder[at + 1..] == b"__snapshots__" => Some(&folder[..at]),
        None if folder == b"__snapshots__" => None,
        _ => return None,
    };
    Some(match parent {
        Some(parent) => [parent, b"/", test].concat(),
        None => test.to_vec(),
    })
}

/// Prints, at the replica's pin: the snapshot files at a default path,
/// those with no test file beside their folder (orphans, which a new test
/// of that name would read), and the lines naming `resolveSnapshotPath` or
/// `snapshotResolver`. Counts only.
pub(super) fn counts(out: &Out, workspace: &WorkspaceBytes) {
    let workspace = out.must(
        Workspace::<TreeRule>::decode(workspace.as_bytes(), DEFAULT_MAX_NODES),
        "the workspace decodes",
    );
    let paths: BTreeSet<&[u8]> = workspace.iter().map(|(p, _, _)| p.as_bytes()).collect();
    let (mut snaps, mut orphans, mut lines, mut files) = (0usize, 0usize, 0usize, 0usize);
    for (path, _, data) in workspace.iter() {
        if let Some(test) = tested_by(path.as_bytes()) {
            snaps += 1;
            if !paths.contains(test.as_slice()) {
                orphans += 1;
            }
        }
        let text = String::from_utf8_lossy(data);
        let n = text
            .lines()
            .filter(|l| l.contains("resolveSnapshotPath") || l.contains("snapshotResolver"))
            .count();
        if n > 0 {
            lines += n;
            files += 1;
        }
    }
    out.say(format!(
        "snapshot files at the pin (#354): {snaps} at a default path, {orphans} of them with \
         no test file beside their folder; `resolveSnapshotPath` or `snapshotResolver` on \
         {lines} line(s) in {files} file(s)"
    ));
}

#[test]
fn tested_by_reads_the_default_path() {
    let out = Out::plain();
    for (path, want) in [
        ("a/b/__snapshots__/x.test.ts.snap", Some("a/b/x.test.ts")),
        ("__snapshots__/x.test.ts.snap", Some("x.test.ts")),
        ("a/__Snapshots__/x.test.ts.snap", None),
        ("a/__snapshots__/x.test.ts", None),
        ("x.snap", None),
    ] {
        let got = tested_by(path.as_bytes());
        out.check(got.as_deref() == want.map(str::as_bytes), || {
            format!("{path}: {got:?}")
        });
    }
}

#[test]
fn twenty_shapes_with_their_statuses() {
    let out = Out::plain();
    let shapes = shapes();
    let count = |status| shapes.iter().filter(|s| s.status == status).count();
    out.check(shapes.len() == 20, || format!("{} shapes", shapes.len()));
    out.check(
        count(TestStatus::Errored) == 11
            && count(TestStatus::FailedOnAssertion) == 8
            && count(TestStatus::FailedToBuild) == 1,
        || String::from("the statuses"),
    );
    let stems: BTreeSet<&str> = shapes.iter().map(|s| s.stem).collect();
    out.check(stems.len() == 20, || String::from("unique stems"));
    out.check(long_name().len() == 400, || String::from("the long name"));
}
