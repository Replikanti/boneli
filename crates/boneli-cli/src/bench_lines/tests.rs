//! The published lines: every end has a text of its own, two case sets
//! that end alike print alike, and no line holds a value of a case.

use super::*;

use boneli_app::{BranchName, CaseRefusal, FaultOrigin, RigFailure};
use boneli_domain::{CaseId, GateFailure};
use boneli_git_cli::case_repository::RepoRule;

use crate::rigs::Call;

/// Every `Ended`, generated: each named by the one before it in an
/// exhaustive match, so a new variant does not compile until it is here.
fn every_end() -> Vec<Ended> {
    let mut all = Vec::new();
    let mut next = Some(Ended::Built);
    while let Some(end) = next {
        next = match end {
            Ended::Built => Some(Ended::AlreadyBuilt),
            Ended::AlreadyBuilt => Some(Ended::Stale),
            Ended::Stale => Some(Ended::Invalid),
            Ended::Invalid => Some(Ended::Raced),
            Ended::Raced => Some(Ended::Storage),
            Ended::Storage => Some(Ended::Refused("oracle.file")),
            Ended::Refused(_) => Some(Ended::Leak),
            Ended::Leak => Some(Ended::AlreadyPushed),
            Ended::AlreadyPushed => Some(Ended::FixedPushed),
            Ended::FixedPushed => Some(Ended::GitAdapter),
            Ended::GitAdapter => Some(Ended::Git(GitCall::FetchSource)),
            Ended::Git(_) => Some(Ended::Rig(RigCall::Open, Origin::Workload)),
            Ended::Rig(..) => Some(Ended::Verifier(VerifierCall::Reproduction, Side::Author)),
            Ended::Verifier(..) => {
                Some(Ended::Repository(CaseRepoRule::Rule(RepoRule::NotFileUrl)))
            }
            Ended::Repository(rule) => match rule {
                CaseRepoRule::Rule(_) => Some(Ended::Repository(CaseRepoRule::InsideOut)),
                CaseRepoRule::InsideOut => Some(Ended::Repository(CaseRepoRule::Clone)),
                CaseRepoRule::Clone => Some(Ended::Repository(CaseRepoRule::Shallow)),
                CaseRepoRule::Shallow => Some(Ended::Repository(CaseRepoRule::Partial)),
                CaseRepoRule::Partial => Some(Ended::Repository(CaseRepoRule::HistoryUnreadable)),
                CaseRepoRule::HistoryUnreadable => None,
            },
        };
        all.push(end);
    }
    all
}

/// The errors of one case set: each that can name the case, with `id`
/// and `text` in every value it holds.
fn errors(id: &str, text: &str) -> Vec<Result<BuildOutcome, BuildCaseError>> {
    let case = CaseId::parse(id).expect("id");
    let branch =
        |side: &str| BranchName::parse(&format!("boneli/case-{id}-{side}")).expect("branch");
    vec![
        Err(BuildCaseError::Cases(CasesError::Stale(case.clone()))),
        Err(BuildCaseError::Cases(CasesError::UnknownId(case.clone()))),
        Err(BuildCaseError::Cases(CasesError::Invalid {
            case: id.to_owned(),
            key: text.to_owned(),
            detail: text.to_owned(),
        })),
        Err(BuildCaseError::Cases(CasesError::Storage {
            case: id.to_owned(),
            key: text.to_owned(),
            detail: text.to_owned(),
        })),
        Err(BuildCaseError::Cases(CasesError::AlreadyBuilt(
            case.clone(),
        ))),
        Err(BuildCaseError::Cases(CasesError::NotBuilt(case.clone()))),
        Err(BuildCaseError::Cases(CasesError::AlreadyProbed(
            case.clone(),
        ))),
        Err(BuildCaseError::AlreadyPushed {
            base: branch("base"),
        }),
        Err(BuildCaseError::FixedPushed {
            base: branch("base"),
            fixed: branch("fixed"),
        }),
        Err(BuildCaseError::Refused(CaseRefusal::Reproduction(
            GateFailure::ReproductionPassedOnBase,
        ))),
        // `Git`, `Rig` and `Verifier` carry their detail `Withheld`, which
        // no test outside the core can make; `Ended::of` reads only their
        // call, origin and side, which hold no text by type.
    ]
}

/// A rig of a case set: its id and `text` in every field that holds text.
fn rig(id: &str, text: &str, failed: bool) -> RigEntry {
    let call = |what, ms, ok| Call { what, ms, ok };
    RigEntry {
        case: CaseId::parse(id).expect("id"),
        control: false,
        open_ms: 1_234,
        failed: failed.then(|| RigFailure {
            detail: format!("{id} {text}"),
            origin: FaultOrigin::Workload,
        }),
        calls: vec![
            call("reproduction", 2_000, true),
            call("fix gate", 5_000, true),
            call("fix gate", 6_100, false),
        ],
        forge: 0,
        released: Some(!failed),
        close_ms: 99,
    }
}

/// Everything a build prints for a set of cases that ended as `errors`.
fn printed(id: &str, text: &str) -> Vec<String> {
    let results = errors(id, text);
    let of = results.len();
    let mut lines: Vec<BuildLine> = Vec::new();
    let mut ends = Vec::new();
    for (i, result) in results.iter().enumerate() {
        let end = Ended::of(result);
        ends.push(end);
        let entries = [rig(id, text, false), rig(id, text, true)];
        lines.extend(case_lines(i + 1, of, &entries, end, 7_890));
    }
    let mut out: Vec<String> = lines.iter().map(ToString::to_string).collect();
    out.push(counts_line(&ends));
    out
}

/// Each error a test can make ends as its own `Ended`: the cases
/// adapter's four answers and the branch and refusal ends.
#[test]
fn errors_end_by_their_variant() {
    let ends: Vec<Ended> = errors("case-0001", "x").iter().map(Ended::of).collect();
    assert_eq!(
        ends,
        vec![
            Ended::Stale,
            Ended::Invalid,
            Ended::Invalid,
            Ended::Storage,
            Ended::Raced,
            Ended::Storage,
            Ended::Storage,
            Ended::AlreadyPushed,
            Ended::FixedPushed,
            Ended::Refused("oracle.file"),
        ]
    );
}

#[test]
fn build_lines_name_no_case() {
    let one = printed("case-0001", "upstream-acme-ledger");
    let two = printed("case-0002-b", "other-widgets");
    assert_eq!(one, two, "two case sets with equal ends print differently");
    for line in &one {
        for value in ["case-0001", "upstream", "acme", "ledger", "abab", "example"] {
            assert!(!line.contains(value), "a line names {value}: {line}");
        }
    }
    // Every step of a rig gets its line: open, reproduction, two gates,
    // close; a failed open says so.
    let lines = case_lines(2, 5, &[rig("case-0001", "x", true)], Ended::Built, 1);
    let steps: Vec<(Step, LineOutcome)> = lines.iter().map(|l| (l.step, l.outcome)).collect();
    assert_eq!(
        steps,
        vec![
            (Step::Prepare, LineOutcome::Failed),
            (Step::Reproduction, LineOutcome::Ok),
            (Step::FixGate(1), LineOutcome::Ok),
            (Step::FixGate(2), LineOutcome::Failed),
            (Step::Close, LineOutcome::Failed),
            (Step::Build, LineOutcome::Ended(Ended::Built)),
        ]
    );
    let closed = case_lines(1, 1, &[rig("case-0001", "x", false)], Ended::Built, 1);
    assert_eq!(closed[4].to_string(), "case 1 of 1: close: ok, 0.0 s");
    assert_eq!(lines[0].to_string(), "case 2 of 5: prepare: failed, 1.2 s");
    assert_eq!(
        lines[3].to_string(),
        "case 2 of 5: fix gate 2: failed, 6.1 s"
    );
    // Every end has a text of its own, and none of an operator's input.
    let texts: Vec<String> = every_end().iter().map(ToString::to_string).collect();
    for (i, text) in texts.iter().enumerate() {
        assert!(!texts[..i].contains(text), "two ends print {text}");
        assert!(!text.is_empty());
    }
    assert_eq!(
        counts_line(&[Ended::Built, Ended::AlreadyPushed, Ended::Built]),
        "cases 3: built: 2, already pushed (operator): 1"
    );
    assert_eq!(counts_line(&[]), "cases 0");
    // Only built and already built count as done.
    let done: Vec<Ended> = every_end().into_iter().filter(|e| e.done()).collect();
    assert_eq!(done, vec![Ended::Built, Ended::AlreadyBuilt]);
}

/// The closing lines: the counts, what was left and the report's name,
/// equal for two out directories, naming neither.
#[test]
fn end_lines_name_no_directory() {
    let ends = [Ended::Built, Ended::AlreadyPushed, Ended::Built];
    let lines = |path: &str| end_lines(&ends, 0, Some(Path::new(path)));
    let one = lines("/srv/operator-one/out/build-3.txt");
    assert_eq!(one, lines("/home/someone/o/build-3.txt"));
    assert_eq!(
        one,
        [
            "case build: cases 3: built: 2, already pushed (operator): 1",
            "case build: the private report is build-3.txt in the out directory",
        ]
    );
    assert_eq!(
        end_lines(&[Ended::Built], 2, None),
        [
            "case build: cases 1: built: 1",
            "case build: left behind: 2",
        ]
    );
}
