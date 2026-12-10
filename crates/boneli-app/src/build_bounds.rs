//! What a build log keeps of each event (ADR-072, D10).
//!
//! A line of the file build log is at most 8 MiB and 65,536 JSON values
//! (ADR-012, D3). `BuildEnvironment` bounds every list and every text of
//! an event before the build sees it, so no event an agent, a
//! configuration or an adapter can bring about is over either limit, and
//! the replay of a log is the build that wrote it. D10 derives each bound
//! and the largest event they allow; `boneli-store-fs` appends that event
//! in a test.
//!
//! A bound that a sound configuration can reach is the replica format's
//! own (#13, ADR-058): `MAX_SUITES`, the suite name grammar, `MAX_EGRESS`
//! and `MAX_CONTAINERS`. What is over it is refused at the step that sees
//! it, with the first entries kept as evidence. The other bounds cut what
//! no judge rule needs whole: the planted cases past the first duplicate,
//! a planted run's detail, the refused hosts past the first 64.

use alloc::string::String;
use alloc::vec::Vec;

use boneli_domain::{PlantCase, PlantRun, SuitePlan};

use crate::job::cap_text;

/// The most suites a build logs: plans in a proposal and suites in a
/// green run's passed counts. The replica format's `MAX_SUITES`: one plan
/// per suite, so a plant step holds at most 16 × 9 = 144 observations.
pub const MAX_BUILD_SUITES: usize = 16;

/// The longest suite or runner name, in bytes: the format's suite name
/// grammar (1 to 63 bytes of `a-z`, `0-9` and `-`); a request's runner
/// names are held to the same.
pub const MAX_BUILD_NAME_BYTES: usize = 63;

/// The longest name [`cut_name`] gives: 63 bytes of the name at most,
/// then one or two `…` (3 bytes each) until it is longer than
/// [`MAX_BUILD_NAME_BYTES`], so a cut name never equals one within it.
pub const MAX_CUT_NAME_BYTES: usize = MAX_BUILD_NAME_BYTES + 3;

/// The most `(case, outcome)` pairs a planted run keeps: one more than
/// there are planted names (5), so a run with more pairs keeps a doubled
/// name, which J6 refuses as it refuses the whole list.
pub const MAX_PLANTED_PAIRS: usize = PlantCase::ALL.len() + 1;

/// The most suite names a planted run keeps: J6 refuses a run that names
/// more than its own suite, and two names show it.
pub const MAX_PLANT_SUITES: usize = 2;

/// The longest detail of a refused planted run, in bytes: 9 KiB. 144
/// observations of a detail this long, each byte escaped to 6, make a
/// `PlantsFinished` line of 7,980,372 bytes; 10 KiB would make one over
/// 8 MiB.
pub const MAX_PLANT_DETAIL_BYTES: usize = 9_216;

/// The most hosts an egress session may allow, and so the most entries
/// of its connections: the format's `MAX_EGRESS`.
pub const MAX_EGRESS_HOSTS: usize = 32;

/// The most refused hosts an egress summary keeps: twice what a session
/// may allow. The rest are counted, and the session's log holds them.
pub const MAX_REFUSED_HOSTS: usize = 64;

/// The longest host entry, in bytes: a DNS name (253) with `:` and a
/// five-digit port.
pub const MAX_HOST_BYTES: usize = 259;

/// The most exempted pulls a prepare reports: one per container, the
/// format's `MAX_CONTAINERS`.
pub const MAX_EXEMPTIONS: usize = 8;

/// The longest field of an exemption record, in bytes: a registry name
/// with a port (253 + 6); a repository name is at most 255, a digest 71,
/// a container name 63.
pub const MAX_EXEMPTION_FIELD_BYTES: usize = MAX_HOST_BYTES;

/// The longest evidence reference a build logs, in bytes: 1 KiB. The file
/// store issues 71 (`sha256:` and 64 digits); the bound leaves room for a
/// store that issues a longer form and costs at most 6 KiB in a line.
pub const MAX_EVIDENCE_REF_BYTES: usize = 1_024;

/// `name` as a build logs it: unchanged within [`MAX_BUILD_NAME_BYTES`];
/// otherwise its longest prefix of at most 63 bytes that ends on a
/// character boundary, then `…` until it is longer than 63 bytes, at most
/// [`MAX_CUT_NAME_BYTES`].
pub fn cut_name(name: String) -> String {
    if name.len() <= MAX_BUILD_NAME_BYTES {
        return name;
    }
    let mut keep = MAX_BUILD_NAME_BYTES;
    while !name.is_char_boundary(keep) {
        keep -= 1;
    }
    let mut cut = name;
    cut.truncate(keep);
    while cut.len() <= MAX_BUILD_NAME_BYTES {
        cut.push('…');
    }
    cut
}

/// The plans of a proposal as a build logs them: the first
/// [`MAX_BUILD_SUITES`] + 1, so a proposal with more is still seen to
/// have more, each name through [`cut_name`].
pub fn logged_plans(plans: Vec<SuitePlan>) -> Vec<SuitePlan> {
    plans
        .into_iter()
        .take(MAX_BUILD_SUITES + 1)
        .map(|plan| SuitePlan {
            suite: cut_name(plan.suite),
            runner: cut_name(plan.runner),
        })
        .collect()
}

/// Whether a plan is over what [`logged_plans`] keeps whole.
pub fn plan_is_over(plan: &SuitePlan) -> bool {
    plan.suite.len() > MAX_BUILD_NAME_BYTES || plan.runner.len() > MAX_BUILD_NAME_BYTES
}

/// A refused planted run's detail cut to [`MAX_PLANT_DETAIL_BYTES`].
pub fn plant_detail(detail: String) -> String {
    cap_text(detail, MAX_PLANT_DETAIL_BYTES)
}

/// A planted run as a build logs it: a report's first
/// [`MAX_PLANT_SUITES`] suite names through [`cut_name`] and its first
/// [`MAX_PLANTED_PAIRS`] pairs; a refusal's detail through
/// [`plant_detail`]. The judge's verdict is the one on the whole run: a
/// run with more than one suite or more pairs than planted names is one
/// J6 refuses either way, and a cut name never equals the suite's.
pub fn logged_plant_run(run: PlantRun) -> PlantRun {
    match run {
        PlantRun::NoReport => PlantRun::NoReport,
        PlantRun::Refused { detail } => PlantRun::Refused {
            detail: plant_detail(detail),
        },
        PlantRun::Ran {
            green,
            suites,
            mut cases,
        } => {
            cases.truncate(MAX_PLANTED_PAIRS);
            PlantRun::Ran {
                green,
                suites: suites
                    .into_iter()
                    .take(MAX_PLANT_SUITES)
                    .map(cut_name)
                    .collect(),
                cases,
            }
        }
    }
}

/// The refused hosts of an egress record as a build logs them: the first
/// [`MAX_REFUSED_HOSTS`], each cut to [`MAX_HOST_BYTES`], and how many
/// are left out.
pub fn logged_refused(refused: Vec<String>) -> (Vec<String>, u64) {
    let left_out = refused.len().saturating_sub(MAX_REFUSED_HOSTS);
    let kept = refused
        .into_iter()
        .take(MAX_REFUSED_HOSTS)
        .map(|host| cap_text(host, MAX_HOST_BYTES))
        .collect();
    (kept, u64::try_from(left_out).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;
    use boneli_domain::PlantedOutcome;

    fn s(text: &str) -> String {
        String::from(text)
    }

    #[test]
    fn cut_names_are_always_over_the_bound() {
        let at = "a".repeat(MAX_BUILD_NAME_BYTES);
        assert_eq!(cut_name(at.clone()), at);
        for n in [64, 65, 1_000] {
            let cut = cut_name("a".repeat(n));
            assert_eq!(cut, format!("{}…", "a".repeat(63)));
        }
        // Every width of the character that straddles byte 63.
        for (prefix, wide) in [(62, "é"), (61, "€"), (60, "😀"), (63, "😀")] {
            let name = format!("{}{wide}{}", "a".repeat(prefix), "b".repeat(10));
            let cut = cut_name(name);
            assert!(cut.len() > MAX_BUILD_NAME_BYTES, "{cut:?}");
            assert!(cut.len() <= MAX_CUT_NAME_BYTES, "{cut:?}");
            assert!(cut.starts_with(&"a".repeat(prefix)), "{cut:?}");
        }
        // 60 bytes kept, then two marks: 66.
        let cut = cut_name(format!("{}😀", "a".repeat(60)));
        assert_eq!(cut.len(), MAX_CUT_NAME_BYTES);
    }

    #[test]
    fn plans_keep_one_more_than_the_bound() {
        let plans: Vec<SuitePlan> = (0..100)
            .map(|k| SuitePlan {
                suite: format!("s{k}"),
                runner: "r".repeat(70),
            })
            .collect();
        let logged = logged_plans(plans);
        assert_eq!(logged.len(), MAX_BUILD_SUITES + 1);
        assert!(logged.iter().all(plan_is_over));
        assert_eq!(logged[16].suite, "s16");
        let within = vec![SuitePlan {
            suite: s("unit"),
            runner: s("vitest"),
        }];
        assert_eq!(logged_plans(within.clone()), within);
        assert!(!plan_is_over(&within[0]));
    }

    #[test]
    fn planted_runs_are_cut() {
        let cases = vec![(PlantCase::Pass, PlantedOutcome::Skipped); 1_000];
        let suites = vec!["x".repeat(200), s("unit"), s("api")];
        let logged = logged_plant_run(PlantRun::Ran {
            green: false,
            suites,
            cases,
        });
        let PlantRun::Ran { suites, cases, .. } = logged else {
            panic!("ran");
        };
        assert_eq!(cases.len(), MAX_PLANTED_PAIRS);
        assert_eq!(suites, vec![format!("{}…", "x".repeat(63)), s("unit")]);
        let whole = PlantRun::Ran {
            green: true,
            suites: vec![s("unit")],
            cases: vec![
                (PlantCase::Pass, PlantedOutcome::Passed),
                (PlantCase::Fail, PlantedOutcome::Failed),
            ],
        };
        assert_eq!(logged_plant_run(whole.clone()), whole);
        let PlantRun::Refused { detail } = logged_plant_run(PlantRun::Refused {
            detail: "\u{1}".repeat(100_000),
        }) else {
            panic!("refused");
        };
        assert!(detail.len() <= MAX_PLANT_DETAIL_BYTES);
        assert!(
            detail.ends_with(" [truncated, 100000 bytes in all]"),
            "{detail}"
        );
        assert_eq!(logged_plant_run(PlantRun::NoReport), PlantRun::NoReport);
    }

    #[test]
    fn refused_hosts_are_cut_and_counted() {
        let hosts: Vec<String> = (0..100)
            .map(|k| format!("{}{k}:443", "h".repeat(300)))
            .collect();
        let (kept, left_out) = logged_refused(hosts);
        assert_eq!(kept.len(), MAX_REFUSED_HOSTS);
        assert_eq!(left_out, 36);
        assert!(kept.iter().all(|h| h.len() <= MAX_HOST_BYTES));
        let few = vec![s("github.com:443")];
        assert_eq!(logged_refused(few.clone()), (few, 0));
    }
}
