//! Cal.diy as a replica (#13, part 4; ADR-058, ADR-057): the configuration
//! shipped in `replicas/cal-diy.toml` through the shared sequence of
//! `driver.rs`, with Cal.diy's own checks; the file of the title with
//! ` > ` also runs whole (ADR-065, D1). Its lint and typecheck run as the
//! fix gate runs them (#233, ADR-075), with a planted finding for each
//! and the guard of `packages/prisma/.env`. The jsdom its fifth prepare
//! step patches is probed in the pod, with a control that still throws
//! (#259, ADR-090).

use boneli_app::{CodeCheck, TestCase};

use super::code_checks::{CodeCheckProbes, FixProbeCases, GapCases, Guard, LintTool};
use super::driver::{Checks, DataChecks, Probe, Runner, end_to_end};
use super::unhandled::FrameProbe;
use super::{fix_at, postcss_names};

/// The file the unit baseline excludes on both legs (ADR-071, D1): its
/// helper leaves `vi.waitFor` unawaited, and a late rejection fails a run
/// whose cases all passed.
const RESCHEDULE: &str = "packages/features/bookings/lib/handleNewBooking/test/reschedule.test.ts";

/// A title that holds ` > ` itself, which the report's join cannot tell
/// from a describe block (ADR-058, D7): the configured command turns every
/// ` > ` into `(?: | > )`, so the case is selected either way. Cal.diy has
/// one at the pinned commit.
fn arrow(case: &TestCase) -> bool {
    case.file == "packages/features/calendars/lib/timezone-conversion.test.ts"
        && case.name.ends_with(" > returns null for hours > 14")
}

/// The planted findings of pod P (#233): an import from `app-store`,
/// which Cal.diy's `biome.json` refuses for `packages/lib/**` with
/// `noRestrictedImports` at level `error`; a type error in `apps/web`
/// (its `--noEmit` run) and one in `packages/trpc/server` (the first of
/// the 9 `tsc` runs, the head of the output).
const PLANTS: [(CodeCheck, &str, &str); 3] = [
    (
        CodeCheck::Lint,
        "packages/lib/boneli-probe-lint.ts",
        "import { boneliProbe } from \"../app-store/boneli-probe\";\n\nexport const probe = boneliProbe;\n",
    ),
    (
        CodeCheck::Typecheck,
        "apps/web/boneli-probe-type.ts",
        "export const boneliProbe: number = \"boneli\";\n",
    ),
    (
        CodeCheck::Typecheck,
        "packages/trpc/server/boneli-probe-trpc.ts",
        "export const boneliProbe: number = \"boneli\";\n",
    ),
];

pub(super) fn cal_diy() {
    end_to_end(
        "cal-diy.toml",
        &Checks {
            runner: Runner::Vitest,
            data: Some(DataChecks {
                psql: "/usr/lib/postgresql/17/bin/psql",
                // The seed program's users (40 at the pinned commit).
                fresh_copy: ("SELECT count(*) FROM users", "users (the seed)", |n| {
                    n != "0"
                }),
            }),
            redacted: false,
            versions: &["node_modules/vitest", "node_modules/prisma"],
            nested_in: "unit",
            first_of: &["integration"],
            singles: &[("title with ` > `", arrow)],
            not_green: &[],
            unreported: &[RESCHEDULE],
            sealed_file: None,
            in_pod: None,
            // A describe title that ends in a space at the pinned commit.
            two_spaces: true,
            // The present files of the derivation in `cal-diy.toml`
            // (ADR-065, D2) and the runner the suite commands name.
            runner_present: &[
                "vitest.config.mts",
                "packages/testing/src/setupVitest.ts",
                "node_modules/vitest/vitest.mjs",
            ],
            // The default `include` takes every directory.
            scratch_dir: "boneli-scratch",
            scratch_suffix: ".test.ts",
            rejection_probe: Some(Probe {
                suite: "unit",
                file: "packages/boneli-probe/unhandled-rejection.test.ts",
            }),
            // The jsdom the fifth prepare step patches (#259, ADR-090).
            frame_probe: Some(FrameProbe {
                jsdom: "node_modules/jsdom",
                version: "22.0.0",
            }),
            code_checks: Some(CodeCheckProbes {
                plants: &PLANTS,
                // The guard step of `cal-diy.toml` (ADR-075, known limit
                // 4), right before `prisma generate`.
                guard: Some(Guard {
                    link: "packages/prisma/.env",
                    target: "../../.env",
                    step: 1,
                }),
                trace: Some("generate"),
                // Setup's first step makes it.
                setup_marker: ".vite-temp",
                // ADR-058 D10, ADR-071: before the checks.
                passed_before: &[("timezone", 62), ("integration", 114), ("unit", 4_128)],
                // The projects of the typecheck's loop in `cal-diy.toml`.
                typecheck_projects: &[
                    "packages/trpc",
                    "apps/web",
                    "packages/app-store",
                    "packages/ui",
                    "packages/coss-ui",
                    "packages/embeds/embed-core",
                    "packages/embeds/embed-react",
                    "packages/embeds/embed-snippet",
                ],
                // The paths of Biome's lint command in `cal-diy.toml`,
                // in its order: the print limit's file goes to the first.
                lint_scope: &[
                    "apps/web",
                    "packages/app-store",
                    "packages/coss-ui/src",
                    "packages/embeds/embed-core/src",
                    "packages/embeds/embed-react/src",
                    "packages/embeds/embed-snippet/src",
                    "packages/features",
                    "packages/lib",
                    "packages/testing",
                    "packages/trpc",
                    "packages/ui",
                ],
                lint_tool: LintTool::Biome,
                // `tsc --build --force` in setup (ADR-080, D3).
                setup_compiled: Some("packages/platform/types/"),
                fix_probe: Some(FixProbeCases {
                    // The first place-rule TypeScript file under each: one
                    // under no lint path and in no typecheck project, one
                    // under both (ADR-084, D7).
                    places: &[
                        ("apps/api/v2/", &[]),
                        (
                            "packages/app-store/",
                            &[CodeCheck::Lint, CodeCheck::Typecheck],
                        ),
                    ],
                    test_file: "packages/boneli-probe/repro.test.ts",
                    gaps: Some(GapCases {
                        unread: "apps/api/v2/",
                        read: "packages/app-store/",
                        added_unread: "apps/api/v2/boneli-added.ts",
                        // More than 20, Biome's default print limit
                        // (ADR-091, A2).
                        many_lint_errors: 25,
                    }),
                }),
                replaced: &[],
                evidence: None,
            }),
            // One copy of each version Cal.diy's lockfile resolves (#396),
            // as the driver's listing on both legs shows them.
            execa: &[
                (
                    "node_modules/jest-changed-files/node_modules/execa",
                    "5.1.1",
                ),
                ("node_modules/clipboardy/node_modules/execa", "8.0.1"),
                ("node_modules/execa", "9.3.0"),
            ],
            gates: None,
            // Every run loads the configuration.
        },
    );
}

/// vite, which vitest starts in the root, runs a PostCSS configuration it
/// finds there (ADR-121, known limit 2). The root has none, so a fix could
/// add one: every name is refused, each by its own runner path.
#[test]
fn cal_diy_lists_the_postcss_names_the_runner_runs() {
    let names = postcss_names();
    assert_eq!(names.len(), 16);
    for name in names {
        let detail = fix_at("cal-diy", &name).expect_err(&name);
        assert!(
            detail.contains(&format!("beneath the runner path {name:?},")),
            "{name}: {detail}"
        );
    }
}

/// An ordinary fix is not refused, nor one at a listed name in a package's
/// folder, where the runner does not look.
#[test]
fn cal_diy_passes_an_ordinary_fix_beside_the_listed_names() {
    for path in [
        "apps/web/postcss.config.mjs",
        "packages/embeds/embed-core/postcss.config.mjs",
        "packages/platform/atoms/postcss.config.js",
        "packages/features/calendars/lib/timezone-conversion.ts",
        "postcss.config.md",
    ] {
        assert_eq!(fix_at("cal-diy", path), Ok(()), "{path}");
    }
}
