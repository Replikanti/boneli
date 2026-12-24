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

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use boneli_domain::{PlantCase, PlantRun, SuitePlan};

use crate::job::cap_text;

/// The most suites a build logs: plans in a proposal and suites in a
/// green run's passed counts. The replica format's `MAX_SUITES`: one plan
/// per suite, so a plant step holds at most 16 × (9 + 12) = 336
/// observations: nine of P1 and P2 and twelve of P3 per suite (ADR-105).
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
/// there are planted names (11), so a run with more pairs keeps a doubled
/// name, which J6 refuses as it refuses the whole list.
pub const MAX_PLANTED_PAIRS: usize = PlantCase::ALL.len() + 1;

/// The most `(case, code)` entries of the guard's sentence a planted run
/// keeps (ADR-105, D8): a P3 run arms at most two files, and one more
/// entry keeps a doubled or third one, which J11 refuses as it refuses
/// the whole list.
pub const MAX_PLANT_EXITS: usize = 3;

/// The most suite names a planted run keeps: J6 refuses a run that names
/// more than its own suite, and two names show it.
pub const MAX_PLANT_SUITES: usize = 2;

/// The longest detail of a refused planted run, in bytes: 3,584, the
/// largest multiple of 512 that fits (ADR-105). 336 observations of a
/// detail this long, a 63-byte suite name and three codes of the guard's
/// sentence, and 16 guarded suite names of 63 bytes, each byte escaped to
/// 6, make a `PlantsFinished` line of 7,442,922 bytes (7,404,618 before
/// the codes, ADR-105 D7); 4,096 would make one of 8,475,114 (derived), over the 8 MiB line
/// bound (version 3's 9 KiB held for 144 observations, 4 KiB for the 272
/// of the first draft of ADR-105, whose P3 had eight runs, not twelve).
pub const MAX_PLANT_DETAIL_BYTES: usize = 3_584;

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

/// The longest text of a probe observation, in bytes: a run's tail or a
/// refused pod's detail, 4 KiB, the tail an adapter keeps
/// (`CODE_CHECK_TAIL_BYTES`, ADR-075 D5). A `ChecksProbed` line holds
/// at most 4 observations (2 declared checks × pods L and T), so with 8
/// places and 8 skipped paths per pod of at most 1,024 bytes each its
/// worst JSON escape is 49,152 + 98,304 + 4 × (4,096 × 2 + 4,096 × 6) =
/// 278,528 bytes (ADR-080, D8): a tail is printable ASCII, so at most 2
/// bytes a byte, and a detail up to 6, and an observation carries one of
/// the two.
pub const MAX_PROBE_TEXT_BYTES: usize = 4_096;

/// A probe observation's tail or detail cut to [`MAX_PROBE_TEXT_BYTES`]
/// by [`cap_middle`].
pub fn probe_text(text: String) -> String {
    cap_middle(text, MAX_PROBE_TEXT_BYTES)
}

/// A refused planted run's detail cut to [`MAX_PLANT_DETAIL_BYTES`] by
/// [`cap_middle`]: its head (what failed, how it ended) and its end (the
/// last output lines, the refused-calls list) are kept.
pub fn plant_detail(detail: String) -> String {
    cap_middle(detail, MAX_PLANT_DETAIL_BYTES)
}

/// `text` cut to at most `max` bytes in the middle: a longer one keeps
/// its first and its last bytes, about half of the room each, each cut on
/// a UTF-8 character boundary, with the marker
/// ` [cut in the middle, <n> bytes in all] ` between them (at most 56
/// bytes; every caller's `max` is at least 4 KiB). A text within `max` is
/// returned as it is.
pub fn cap_middle(text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let marker = format!(" [cut in the middle, {} bytes in all] ", text.len());
    let room = max.saturating_sub(marker.len());
    let mut head = room / 2;
    while !text.is_char_boundary(head) {
        head -= 1;
    }
    let mut end = text.len() - (room - room / 2);
    while !text.is_char_boundary(end) {
        end += 1;
    }
    let mut cut = String::with_capacity(max);
    cut.push_str(&text[..head]);
    cut.push_str(&marker);
    cut.push_str(&text[end..]);
    cut
}

/// The words `void` puts around the failure and the run it discards.
const VOID_JOIN: &str = "; the run, which gave ";
const VOID_END: &str = ", is discarded";

/// The detail of a planted run that a later close or release voids:
/// `<detail>; the run, which gave <was>, is discarded`, with the failure
/// cut to half of [`MAX_PLANT_DETAIL_BYTES`] and the discarded run's
/// detail to the rest less the words, each by [`cap_middle`]. So the
/// whole is within the bound and neither the words nor either end of a
/// part is ever cut.
pub fn voided_detail(detail: &str, was: &str) -> String {
    let lead = MAX_PLANT_DETAIL_BYTES / 2;
    let rest = MAX_PLANT_DETAIL_BYTES - lead - VOID_JOIN.len() - VOID_END.len();
    format!(
        "{}{VOID_JOIN}{}{VOID_END}",
        cap_middle(String::from(detail), lead),
        cap_middle(String::from(was), rest)
    )
}

/// A planted run as a build logs it: a report's first
/// [`MAX_PLANT_SUITES`] suite names through [`cut_name`] and its first
/// [`MAX_PLANTED_PAIRS`] pairs and [`MAX_PLANT_EXITS`] codes of the guard's
/// sentence; a refusal's detail through
/// [`plant_detail`]. The judge's verdict is the one on the whole run: a
/// run with more than one suite or more pairs than planted names is one
/// J6 refuses either way, and a cut name never equals the suite's.
pub fn logged_plant_run(run: PlantRun) -> PlantRun {
    match run {
        PlantRun::NoReport => PlantRun::NoReport,
        PlantRun::GuardStopped { line } => PlantRun::GuardStopped { line },
        PlantRun::Refused { detail } => PlantRun::Refused {
            detail: plant_detail(detail),
        },
        PlantRun::FileFailedAlone { detail, mut exits } => {
            exits.truncate(MAX_PLANT_EXITS);
            PlantRun::FileFailedAlone {
                detail: plant_detail(detail),
                exits,
            }
        }
        PlantRun::Ran {
            green,
            suites,
            mut cases,
            unplanted_failures,
            mut exits,
        } => {
            cases.truncate(MAX_PLANTED_PAIRS);
            exits.truncate(MAX_PLANT_EXITS);
            PlantRun::Ran {
                unplanted_failures,
                exits,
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
    use alloc::vec;
    use boneli_domain::{GuardLine, PlantedOutcome};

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
            unplanted_failures: 7,
            exits: vec![(PlantCase::Crash, 1); 10],
        });
        let PlantRun::Ran {
            suites,
            cases,
            unplanted_failures,
            exits,
            ..
        } = logged
        else {
            panic!("ran");
        };
        assert_eq!(cases.len(), MAX_PLANTED_PAIRS);
        assert_eq!(exits.len(), MAX_PLANT_EXITS);
        // The count is kept whole: J11 reads it (ADR-105).
        assert_eq!(unplanted_failures, 7);
        assert_eq!(suites, vec![format!("{}…", "x".repeat(63)), s("unit")]);
        let whole = PlantRun::Ran {
            green: true,
            suites: vec![s("unit")],
            cases: vec![
                (PlantCase::Pass, PlantedOutcome::Passed),
                (PlantCase::Fail, PlantedOutcome::Failed),
            ],
            unplanted_failures: u64::MAX,
            exits: vec![
                (PlantCase::Crash, 1),
                (PlantCase::Crash, 2),
                (PlantCase::Idle, 255),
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
            detail.contains(" [cut in the middle, 100000 bytes in all] "),
            "{detail}"
        );
        assert_eq!(logged_plant_run(PlantRun::NoReport), PlantRun::NoReport);
        let stopped = PlantRun::GuardStopped {
            line: GuardLine::ForcedExit,
        };
        assert_eq!(logged_plant_run(stopped.clone()), stopped);
        let PlantRun::FileFailedAlone { exits, .. } = logged_plant_run(PlantRun::FileFailedAlone {
            detail: s("alone"),
            exits: vec![(PlantCase::Crash, 1); 4],
        }) else {
            panic!("alone");
        };
        assert_eq!(exits.len(), MAX_PLANT_EXITS);
    }

    /// Review run 2 of #274, finding 2: a pod adapter error whose output
    /// tail `escape_ascii` grew to 16,384 bytes keeps its head and its end,
    /// so the last output lines and the refused-calls list survive.
    #[test]
    fn plant_details_keep_head_and_end() {
        let head = "the replica failed: copying the database: Code(1); stderr: ";
        let refused = "; refused calls (complete): NewUserNamespace unshare x3;";
        let detail = format!("{head}{}LAST LINE{refused}", "\\xe2".repeat(4_096));
        let cut = plant_detail(detail.clone());
        assert!(cut.len() <= MAX_PLANT_DETAIL_BYTES, "{}", cut.len());
        assert!(cut.starts_with(head), "{cut}");
        assert!(cut.ends_with(&format!("LAST LINE{refused}")), "{cut}");
        assert!(
            cut.contains(&format!("{} bytes in all", detail.len())),
            "{cut}"
        );
        // Wide characters on both cut points stay whole.
        let wide = "€".repeat(10_000);
        let cut = plant_detail(wide);
        assert!(cut.len() <= MAX_PLANT_DETAIL_BYTES);
        assert!(cut.starts_with('€') && cut.ends_with('€'));
        assert_eq!(plant_detail(s("short")), "short");
    }

    /// Review run 2 of #274, finding 2: `void`'s detail caps the failure
    /// and the run it discards each on its own, so its own suffix and both
    /// ends of the discarded run's detail are never cut.
    #[test]
    fn voided_details_keep_every_part() {
        let close = format!(
            "closing the p1 pod failed: {}END OF CLOSE",
            "\u{1}".repeat(1_048_576)
        );
        let was = format!("RUN HEAD{}RUN END", "x".repeat(MAX_PLANT_DETAIL_BYTES));
        let voided = voided_detail(&close, &was);
        assert!(voided.len() <= MAX_PLANT_DETAIL_BYTES, "{}", voided.len());
        assert!(
            voided.starts_with("closing the p1 pod failed: "),
            "{voided}"
        );
        assert!(
            voided.contains("END OF CLOSE; the run, which gave RUN HEAD"),
            "{voided}"
        );
        assert!(voided.ends_with("RUN END, is discarded"), "{voided}");
        assert_eq!(
            voided_detail("busy", "no report"),
            "busy; the run, which gave no report, is discarded"
        );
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
