//! Cal.diy as a replica (#13, part 4; ADR-058, ADR-057): the configuration
//! shipped in `replicas/cal-diy.toml` through the shared sequence of
//! `driver.rs`, with Cal.diy's own checks.

use boneli_app::TestCase;

use super::driver::{Checks, end_to_end};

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
            unreported: &[],
            not_sealed: None,
        },
    );
}
