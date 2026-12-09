//! Cal.diy as a replica (#13, part 4; ADR-058, ADR-057): the configuration
//! shipped in `replicas/cal-diy.toml` through the shared sequence of
//! `driver.rs`, with Cal.diy's own checks; the file of the title with
//! ` > ` also runs whole (ADR-065, D1).

use boneli_app::TestCase;

use super::driver::{Checks, Probe, end_to_end};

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

pub(super) fn cal_diy() {
    end_to_end(
        "cal-diy.toml",
        &Checks {
            psql: "/usr/lib/postgresql/17/bin/psql",
            // The seed program's users (40 at the pinned commit).
            fresh_copy: ("SELECT count(*) FROM users", "users (the seed)", |n| {
                n != "0"
            }),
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
            rejection_probe: Some(Probe {
                suite: "unit",
                file: "packages/boneli-probe/unhandled-rejection.test.ts",
            }),
        },
    );
}
