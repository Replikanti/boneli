//! Documenso as a replica (#204; ADR-068, ADR-058): the configuration
//! shipped in `replicas/documenso.toml` through the shared sequence of
//! `driver.rs`. The `@documenso/skia-canvas` binary stays out of the
//! replica (ADR-068, D2): the two test files that load it are excluded on
//! both legs, the sealed layer must not hold it, and the template is the
//! schema from the migrations, with no seed (D3). The file of the name
//! with `"` runs whole, and each selection below that must not be green
//! is no pass as a file either (ADR-065, D1).

use boneli_app::TestCase;

use super::driver::{Checks, end_to_end};

/// The excluded file whose case runs as a single test below.
const OVERLAY: &str = "packages/lib/server-only/pdf/insert-page-overlay.test.ts";

/// A name that holds `"`, which the report writes as `&quot;` (85 of the
/// 580 report names when #204 was planned).
fn quoted(case: &TestCase) -> bool {
    case.name == "sanitizeBrandingCss > blocked properties > strips the \"position\" property"
}

/// The migrations of the pinned commit, all applied and finished: from
/// `20230404095503_initial_migration` to
/// `20261117040008_add_field_group_id_external_id`, 171 at `17e302a1`.
fn all_migrations(answer: &str) -> bool {
    answer == "171"
}

pub(super) fn documenso() {
    end_to_end(
        "documenso.toml",
        &Checks {
            psql: "/usr/lib/postgresql/15/bin/psql",
            fresh_copy: (
                "SELECT count(*) FROM _prisma_migrations \
                 WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL",
                "finished migrations",
                all_migrations,
            ),
            nested_in: "lib",
            first_of: &[],
            singles: &[("name with `\"`", quoted)],
            not_green: &[
                // An excluded file runs whole when one of its cases is
                // selected (ADR-058, D5), and fails on the missing binary.
                (
                    "a case of an excluded file",
                    OVERLAY,
                    "insertPageOverlays > aligns with the client on a standard page",
                ),
                // A file outside `--dir packages/lib`: vitest finds no file.
                (
                    "a file outside packages/lib",
                    "apps/remix/app/boneli-absent.test.ts",
                    "absent > case",
                ),
            ],
            unreported: &[
                OVERLAY,
                "packages/lib/server-only/pdf/generate-partial-signed-pdf.test.ts",
            ],
            not_sealed: Some("skia.node"),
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
            rejection_probe: None,
        },
    );
}
