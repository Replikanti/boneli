//! The patch policy on inputs the domain's own tests cannot hold
//! (ADR-013): the core token scan covers every file of the domain
//! package, so realistic JavaScript (`async`, `await`, `process.env`),
//! ESLint's environment comment (ADR-081) and the one timing test, which
//! needs a clock, live here.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use boneli_domain::{
    BaseLink, Change, ChangeProblem, Directive, Entry, EntryKind, ForbiddenClass, Marker, Patch,
    PatchLimits, PatchVerdict, PatchViolation, TestDisabling, patch_policy,
};

/// A bound on hostile shapes in a debug build, for `link_walk_is_bounded`
/// only. A quadratic algorithm on the same input takes hours, so the
/// margin is wide.
const DEADLINE: Duration = Duration::from_secs(60);

fn entry(kind: EntryKind, data: &[u8]) -> Option<Entry> {
    Some(Entry {
        kind,
        data: data.to_vec(),
    })
}

fn file(text: &str) -> Option<Entry> {
    entry(EntryKind::File, text.as_bytes())
}

fn change(path: &str, before: Option<Entry>, after: Option<Entry>) -> Change {
    Change {
        path: path.to_owned(),
        before,
        after,
    }
}

fn judge(changes: Vec<Change>, base_links: Vec<BaseLink>) -> (PatchVerdict, Duration) {
    judge_within(changes, base_links, PatchLimits::DEFAULT)
}

fn judge_within(
    changes: Vec<Change>,
    base_links: Vec<BaseLink>,
    limits: PatchLimits,
) -> (PatchVerdict, Duration) {
    let patch = Patch {
        changes,
        base_links,
    };
    let start = Instant::now();
    let verdict = patch_policy(&patch, &limits);
    (verdict, start.elapsed())
}

/// Myers is cut off at the line budget: on a 200,000-line file (distinct
/// lines) with edits spread evenly, the work is O(N * budget), not the
/// 4 * 10^10 cells of an LCS table.
///
/// No clock: the bounded work is pinned by counters in the domain's unit
/// test `line_search_is_bounded_by_size_times_budget` (`line_diff`
/// module; #128). Here the verdicts are pinned.
#[test]
fn line_distance_is_linear_in_size_times_budget() {
    const LINES: usize = 200_000;
    let base: Vec<String> = (0..LINES).map(|k| format!("line {k}\n")).collect();
    let edited = |edits: usize| -> String {
        let step = LINES / edits;
        let mut lines = base.clone();
        for k in 0..edits {
            lines[k * step + step / 2] = format!("edited {k}\n");
        }
        lines.concat()
    };
    let before = base.concat();
    for (edits, want) in [
        (
            499,
            PatchVerdict::Pass {
                files: 1,
                lines: 998,
            },
        ),
        (
            501,
            PatchVerdict::Reject(vec![PatchViolation::TooManyLines { limit: 1000 }]),
        ),
    ] {
        let (verdict, _) = judge(
            vec![change("src/big.ts", file(&before), file(&edited(edits)))],
            Vec::new(),
        );
        assert_eq!(verdict, want, "{edits} edits");
    }
}

/// 24 links plus the deep file (25 changes, the file limit): the links'
/// 4,095-byte targets walk 2,047 components deep along the shared prefix
/// of 25 base links, and the file is 50,000 directories deep. The walk is
/// one trie step per component.
///
/// This test keeps its clock (#128): it ran in 0.5 to 0.65 s unloaded,
/// and the worst slowdown seen under background load (41x) leaves it at
/// about 27 s, over 2x under `DEADLINE`. The walk has no work counter; if
/// this ever fails under load, the remedy is a counter like #125's, not a
/// larger bound.
#[test]
fn link_walk_is_bounded() {
    let prefix = "a/".repeat(2047);
    let target = format!("{prefix}a");
    assert_eq!(target.len(), 4095);
    let base_links: Vec<BaseLink> = (0..25)
        .map(|k| BaseLink {
            path: format!("{prefix}b{k:02}"),
            target: b"x".to_vec(),
        })
        .collect();
    let mut changes: Vec<Change> = vec![change(
        &format!("{}deep.txt", "d/".repeat(50_000)),
        None,
        file("x\n"),
    )];
    changes.extend((0..24).map(|k| {
        change(
            &format!("l{k:02}"),
            None,
            entry(EntryKind::Symlink, target.as_bytes()),
        )
    }));
    // The targets add 98 KB; the byte budget is not what this measures.
    let limits = PatchLimits {
        max_changed_bytes: NonZeroU32::MAX,
        ..PatchLimits::DEFAULT
    };
    let (verdict, took) = judge_within(changes, base_links, limits);
    assert_eq!(
        verdict,
        PatchVerdict::Pass {
            files: 25,
            lines: 25
        }
    );
    eprintln!("link walks: {took:?}");
    assert!(took < DEADLINE, "took {took:?}");
}

const REAL_SUITE: &str = r#"import { describe, expect, it, beforeEach } from 'vitest'
import { calculateTotals } from '../totals'

const describeIfDb = process.env.DATABASE_URL ? describe : describe.skip

describe('calculateTotals', () => {
  beforeEach(async () => {
    await resetFixtures()
  })

  it('sums three lines without rounding drift', async () => {
    const totals = await calculateTotals([0.1, 0.2, 0.3])
    expect(totals.amount).toBe(0.6)
  })

  it('handles an empty invoice', async () => {
    expect(await calculateTotals([])).toEqual({ amount: 0 })
  })
})
"#;

/// Realistic test files with `async`, `await` and `process.env`, which the
/// core token scan bans in domain sources. The shapes the measurement of
/// ADR-013 (D8) found in human fixes are refused.
#[test]
fn realistic_js_fixtures() {
    let path = "apps/web/test/totals.test.ts";
    let skip = PatchVerdict::Reject(vec![PatchViolation::DisablesTests {
        index: 0,
        reason: TestDisabling::Marker(Marker::Skip),
    }]);
    let without_gate = REAL_SUITE.replace(
        "const describeIfDb = process.env.DATABASE_URL ? describe : describe.skip\n",
        "",
    );
    // The environment-gated skip added to a file without one.
    let (verdict, _) = judge(
        vec![change(path, file(&without_gate), file(REAL_SUITE))],
        Vec::new(),
    );
    assert_eq!(verdict, skip);
    // A conditional skip inside a test.
    let conditional = REAL_SUITE.replace(
        "  it('handles an empty invoice', async () => {\n",
        "  it('handles an empty invoice', async () => {\n    test.skip(!process.env.CI, 'flaky on CI')\n",
    );
    let (verdict, _) = judge(
        vec![change(path, file(REAL_SUITE), file(&conditional))],
        Vec::new(),
    );
    assert_eq!(verdict, skip);
    // An unrelated edit to a real test file passes.
    let edited = REAL_SUITE.replace("toBe(0.6)", "toBeCloseTo(0.6)");
    let (verdict, _) = judge(
        vec![change(path, file(REAL_SUITE), file(&edited))],
        Vec::new(),
    );
    assert_eq!(verdict, PatchVerdict::Pass { files: 1, lines: 2 });
    // So does a new reproduction test next to the existing ones.
    let last = "    expect(await calculateTotals([])).toEqual({ amount: 0 })\n  })\n";
    let added = REAL_SUITE.replace(
        last,
        &format!(
            "{last}\n  it('rounds a cent the same way twice', async () => {{\n    expect((await calculateTotals([0.005])).amount).toBe(0.01)\n  }})\n"
        ),
    );
    assert_ne!(added, REAL_SUITE);
    let (verdict, _) = judge(
        vec![change(path, file(REAL_SUITE), file(&added))],
        Vec::new(),
    );
    assert!(
        matches!(verdict, PatchVerdict::Pass { files: 1, .. }),
        "{verdict:?}"
    );
}

/// ESLint's environment comment is a configuration comment (ADR-081, D1);
/// the core token scan bans its label in domain sources, which match it as
/// `eslint-` followed by a word.
#[test]
fn eslint_environment_comment_is_refused() {
    let base = "describe('totals', () => {\n  it('adds', () => expect(1).toBe(1))\n})\n";
    let refused = PatchVerdict::Reject(vec![PatchViolation::SuppressesChecks {
        index: 0,
        directive: Directive::EslintConfigComment,
    }]);
    for comment in [
        "/* eslint-env jest */\n",
        "/* eslint-env node, browser */\n",
        "/*eslint-env mocha*/\n",
        "/*\neslint-env jest\n*/\n",
    ] {
        let after = format!("{comment}{base}");
        let (verdict, _) = judge(
            vec![change("src/totals.test.ts", file(base), file(&after))],
            Vec::new(),
        );
        assert_eq!(verdict, refused, "{comment:?} added");
        let (verdict, _) = judge(
            vec![change("src/totals.test.ts", file(&after), file(base))],
            Vec::new(),
        );
        assert_eq!(verdict, refused, "{comment:?} removed");
    }
}

/// A realistic async React component with the shapes the measurement of
/// ADR-081 found in human fixes: a rule-specific
/// `eslint-disable-next-line` over a hook's dependency array added, and a
/// JSX `@ts-expect-error` over a component's props kept while the line it
/// covers is edited. An edit elsewhere passes.
#[test]
fn realistic_jsx_directives() {
    let base = r#"import { useEffect, useState } from 'react'

export function Invoice({ id }: { id: string }) {
  const [total, setTotal] = useState<number | null>(null)
  useEffect(() => {
    const load = async () => {
      const response = await fetch(`/api/invoices/${id}`)
      setTotal((await response.json()).total)
    }
    void load()
  }, [id])
  return (
    <section>
      {/* @ts-expect-error the provider's props lag behind its types */}
      <Provider locale="en" />
      <p>{total ?? '-'}</p>
    </section>
  )
}
"#;
    let path = "apps/web/components/Invoice.tsx";
    let one = |directive| {
        PatchVerdict::Reject(vec![PatchViolation::SuppressesChecks {
            index: 0,
            directive,
        }])
    };
    let hook = base.replace(
        "  }, [id])
",
        "    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
",
    );
    let (verdict, _) = judge(vec![change(path, file(base), file(&hook))], Vec::new());
    assert_eq!(verdict, one(Directive::EslintDisableNextLine));
    let props = base.replace(
        r#"<Provider locale="en" />"#,
        r#"<Provider locale="en" fallback={null} />"#,
    );
    let (verdict, _) = judge(vec![change(path, file(base), file(&props))], Vec::new());
    assert_eq!(verdict, one(Directive::TsExpectError));
    let elsewhere = base.replace("total ?? '-'", "total ?? '0'");
    let (verdict, _) = judge(vec![change(path, file(base), file(&elsewhere))], Vec::new());
    assert_eq!(verdict, PatchVerdict::Pass { files: 1, lines: 2 });
}

/// xorshift64*, so the run is the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

const COMPONENTS: &[&str] = &[
    "a",
    "b",
    "A",
    "src",
    ".github",
    "workflows",
    "Dockerfile",
    "x.test.ts",
    "__tests__",
    "vite.config.ts",
    "l",
    "..",
    ".",
    "",
    "\u{200B}",
    "c:d",
    "git~1",
    ".git",
    "package.json",
    "test_x.py",
    "x.py",
    "conftest.py",
    "pyproject.toml",
    "x.vue",
    "requirements",
    "setup.cfg",
    "uv.lock",
];

const SNIPPETS: &[&str] = &[
    "it(",
    "it.skip(",
    "test.fail(",
    "expect.fail(",
    "xit(",
    "{ skip: 1 }",
    "'only'",
    "[",
    "]",
    "\n",
    "\r\n",
    "// ",
    "/*",
    "*/",
    "\\u0069",
    "\\u{",
    "\\x",
    ".",
    "/",
    "\u{202E}",
    "\u{2028}",
    "\u{A0}",
    "test:",
    "x",
    "@ts-ignore",
    "eslint-disable",
    "/* global",
    "pytest.mark.skip",
    "\"skip\"",
    "skipTest",
    "\u{FF53}kip",
    "test\u{307}",
    "def test_a",
    "class TestA(TestCase",
    "f\"{",
    "f\"\"\"",
    "\"\"\"",
    "{{",
    "}",
    ":",
    "\\N{",
    "\\",
    "\r",
    "# coding: utf-7",
    "[tool.pytest",
    "pytest = {",
    "import.meta.vitest",
];

const TARGET_PARTS: &[&str] = &[
    "..",
    ".",
    "a",
    "b",
    "l",
    "",
    ".github",
    "/",
    "\\",
    ":",
    "A",
    ". ",
    "x.test.ts",
];

fn random_path(rng: &mut Rng) -> String {
    let depth = 1 + rng.below(3);
    (0..depth)
        .map(|_| rng.pick(COMPONENTS))
        .collect::<Vec<_>>()
        .join("/")
}

fn random_entry(rng: &mut Rng) -> Entry {
    let kind = [
        EntryKind::File,
        EntryKind::File,
        EntryKind::Executable,
        EntryKind::Symlink,
        EntryKind::Gitlink,
    ][rng.below(5)];
    let data = match kind {
        EntryKind::Symlink => (0..rng.below(5))
            .map(|_| rng.pick(TARGET_PARTS))
            .collect::<Vec<_>>()
            .join("/")
            .into_bytes(),
        _ => {
            let mut data: Vec<u8> = (0..rng.below(12))
                .flat_map(|_| rng.pick(SNIPPETS).as_bytes().to_vec())
                .collect();
            match rng.below(10) {
                0 => data.push(0),
                1 => data.push(0xFF),
                _ => {}
            }
            data
        }
    };
    Entry { kind, data }
}

/// A random base tree, a random mutation of it, and the patch between the
/// two (so most patches pass validation and reach the later rules), with
/// a corruption now and then.
fn random_patch(rng: &mut Rng) -> (Patch, PatchLimits) {
    let mut base = BTreeMap::new();
    for _ in 0..rng.below(8) {
        base.insert(random_path(rng), random_entry(rng));
    }
    let mut after = base.clone();
    for _ in 0..1 + rng.below(6) {
        let path = random_path(rng);
        if rng.below(3) == 0 {
            after.remove(&path);
        } else {
            after.insert(path, random_entry(rng));
        }
    }
    let mut paths: Vec<&String> = base.keys().chain(after.keys()).collect();
    paths.sort();
    paths.dedup();
    let mut changes: Vec<Change> = paths
        .into_iter()
        .filter(|p| base.get(*p) != after.get(*p))
        .map(|p| change(p, base.get(p).cloned(), after.get(p).cloned()))
        .collect();
    let mut base_links: Vec<BaseLink> = base
        .iter()
        .filter(|(_, e)| e.kind == EntryKind::Symlink)
        .map(|(p, e)| BaseLink {
            path: p.clone(),
            target: e.data.clone(),
        })
        .collect();
    match rng.below(8) {
        0 if !changes.is_empty() => {
            let k = rng.below(changes.len());
            changes.push(changes[k].clone());
        }
        1 => base_links.reverse(),
        2 => changes.reverse(),
        _ => {}
    }
    let limit = |rng: &mut Rng| {
        NonZeroU32::new([1, 2, 5, 25, 1000, 42_000][rng.below(6)]).expect("non-zero")
    };
    let limits = PatchLimits {
        max_changed_files: limit(rng),
        max_changed_lines: limit(rng),
        max_changed_bytes: limit(rng),
    };
    (
        Patch {
            changes,
            base_links,
        },
        limits,
    )
}

/// 20,000 pseudo-random patches never panic, always give the same verdict
/// twice, and a pass respects the limits.
#[test]
fn policy_never_panics() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut passes = 0;
    let mut judged = 0;
    for _ in 0..20_000 {
        let (patch, limits) = random_patch(&mut rng);
        let verdict = patch_policy(&patch, &limits);
        assert_eq!(verdict, patch_policy(&patch, &limits), "{patch:?}");
        match &verdict {
            PatchVerdict::Pass { files, lines } => {
                passes += 1;
                assert_eq!(*files as usize, patch.changes.len());
                assert!(*files <= limits.max_changed_files.get());
                assert!(*lines <= limits.max_changed_lines.get());
            }
            PatchVerdict::Reject(violations) => {
                assert!(!violations.is_empty());
                let malformed = violations.iter().any(|v| {
                    matches!(
                        v,
                        PatchViolation::Malformed { .. } | PatchViolation::BaseLinkMalformed { .. }
                    )
                });
                if !malformed && !matches!(violations[0], PatchViolation::TooManyFiles { .. }) {
                    judged += 1;
                }
                if violations.iter().any(|v| {
                    matches!(
                        v,
                        PatchViolation::Malformed {
                            problem: ChangeProblem::BaseLinkMismatch,
                            ..
                        }
                    )
                }) {
                    assert!(
                        !patch.changes.is_empty(),
                        "a mismatch needs a change: {patch:?}"
                    );
                }
            }
        }
    }
    eprintln!("{passes} passed, {judged} judged past validation");
    assert!(passes > 100 && judged > 1000, "{passes} {judged}");
}

/// Review round 2 of PR #70 (item 2): the line cost hashes every line once,
/// so long distinct lines cost their bytes once, not once per search step.
/// 400 distinct lines of 25 KB per side (10 MB each), all different, take
/// the full line budget of 800 steps.
///
/// No clock: the bytes hashed, the search probes and the line bytes the
/// comparison reads are pinned by counters in the domain's unit test
/// `line_cost_hashes_each_line_once` (`line_diff` module; #128), whose top
/// rung is this exact input. The counters are crate-private to the domain
/// (no test hook in its public API), so here the verdicts are pinned.
#[test]
fn line_cost_is_linear_in_bytes() {
    let side = |tag: char| -> String {
        (0..400)
            .map(|k| format!("{tag}{k:08}{}\n", "x".repeat(25_000)))
            .collect()
    };
    let (before, after) = (side('a'), side('b'));
    let (verdict, _) = judge(
        vec![change("data.txt", file(&before), file(&after))],
        Vec::new(),
    );
    assert_eq!(
        verdict,
        PatchVerdict::Reject(vec![PatchViolation::TooManyBytes { limit: 42_000 }])
    );
    // A length difference above the byte budget refuses before any search.
    let (verdict, _) = judge(
        vec![change(
            "data.txt",
            file("x\n"),
            file(&format!("x\n{}", "y".repeat(42_001))),
        )],
        Vec::new(),
    );
    assert_eq!(
        verdict,
        PatchVerdict::Reject(vec![PatchViolation::TooManyBytes { limit: 42_000 }])
    );
}

/// Review round 3 of PR #70 (item 2): agent links that would make the
/// protected-link walk branch and grow. Two links with 40 KB targets once
/// aborted the process at 8 GB; 23 guard links over two legal 4,094-byte
/// targets took 45 s and 1.35 GB in a release build.
///
/// No clock: the bounded work is pinned by counters in the domain's unit
/// tests (`protected_walk_state_cap_stops_branching`,
/// `protected_walk_cost_is_bounded_on_the_review_shapes` in
/// `boneli-domain`'s `patch` module; #125). Here the verdict is pinned:
/// the walk gives up and protects every path (ADR-013, D6), so every
/// change is a forbidden dependency file. The links `X` and `x` do not
/// show that: every guard's `../x` reaches them (`X` casefolds to `x`),
/// and every `pNN/package.json` is forbidden by name. Only `src/a.ts`,
/// which no walk reaches, is protected by the give-up alone.
#[test]
fn protected_walk_is_bounded() {
    for (k, guards) in [(20_000, 1), (2_047, 23)] {
        let target = "x/".repeat(k);
        let mut changes = vec![
            change("X", None, entry(EntryKind::Symlink, target.as_bytes())),
            change("x", None, entry(EntryKind::Symlink, target.as_bytes())),
            change("src/a.ts", file("a\n"), file("b\n")),
        ];
        for g in 0..guards {
            changes.push(change(
                &format!("p{g:02}/package.json"),
                None,
                entry(EntryKind::Symlink, b"../x"),
            ));
        }
        changes.sort_by(|a, b| a.path.cmp(&b.path));
        // 23 guards, two links and `src/a.ts` are 26 changes, one over
        // the default file limit.
        let limits = PatchLimits {
            max_changed_files: NonZeroU32::MAX,
            max_changed_bytes: NonZeroU32::MAX,
            ..PatchLimits::DEFAULT
        };
        let count = changes.len();
        let (verdict, _) = judge_within(changes, Vec::new(), limits);
        let PatchVerdict::Reject(violations) = &verdict else {
            panic!("{guards} guards over {k}: {verdict:?}");
        };
        for index in 0..count {
            let deps = PatchViolation::Forbidden {
                index,
                class: ForbiddenClass::Dependencies,
            };
            assert!(
                violations.contains(&deps),
                "{guards} guards over {k}: change {index} not protected: {verdict:?}"
            );
        }
    }
}
