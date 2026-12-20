//! Scoring and the round aggregate of the benchmark (ADR-100, D8 and D9).
//!
//! A case either is excluded from a round ([`Exclusion`]) or is scored
//! ([`CaseScore`]): its run's end and four metrics, each a [`Mark`]. The
//! marks come from three pure rules, [`reproduction_mark`],
//! [`localization`] and [`fix_mark`]; the application makes the calls
//! they need (`RunBench`, #16 part 5). [`RoundAggregate`] counts a round's
//! marks, exclusions and costs, and [`RoundAggregate::render`] is the only
//! text of a round that may be published: it holds no case id, path, SHA
//! or text of a case, only counts and the round's own label, agent and
//! model, each escaped and bounded.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::case::{CaseSet, Category, TruthSpan};
use crate::event::EventKind;
use crate::gate::{
    CitationStatus, FixChecks, GateOutcome, TestStatus, fix_gate, reproduction_gate,
};
use crate::run::Outcome;
use crate::values::Citation;

/// Why a case of a round is not scored (ADR-100, D9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Exclusion {
    /// A source changed since the build record was written.
    Stale,
    /// The case has no build record.
    NotBuilt,
    /// A set-A case whose fix did not land after the model's training
    /// cutoff (on the cutoff day included), or the round names no cutoff.
    BeforeCutoff,
    /// A probe of the round's model hit the case.
    Contaminated,
    /// The calibration round did not score a hit on all four marks of the
    /// case, the case's sources changed since it did, or the round has no
    /// calibration.
    Uncalibrated,
    /// The original fix is over the round's patch limits, or the fix with
    /// the oracle is over their three size limits.
    OverLimits,
    /// The rig failed on the case's side.
    Broken,
    /// The rig failed on the runner's side twice.
    Void,
}

impl Exclusion {
    /// Every exclusion, in the order a case is judged and printed: a case
    /// two of them meet is counted under the earlier one. No case meets
    /// both of the first two (a case without a build record cannot be
    /// stale) or both of the last two (`Void` needs two failures on the
    /// runner's side, and one on the case's side is `Broken`).
    pub const ALL: [Exclusion; 8] = [
        Exclusion::Stale,
        Exclusion::NotBuilt,
        Exclusion::BeforeCutoff,
        Exclusion::Contaminated,
        Exclusion::Uncalibrated,
        Exclusion::OverLimits,
        Exclusion::Broken,
        Exclusion::Void,
    ];

    /// The exclusion's name in the aggregate.
    pub fn name(self) -> &'static str {
        match self {
            Exclusion::Stale => "stale",
            Exclusion::NotBuilt => "not-built",
            Exclusion::BeforeCutoff => "before-cutoff",
            Exclusion::Contaminated => "contaminated",
            Exclusion::Uncalibrated => "uncalibrated",
            Exclusion::OverLimits => "over-limits",
            Exclusion::Broken => "broken",
            Exclusion::Void => "void",
        }
    }
}

/// Why a metric of a scored case could not be judged (ADR-100, D9). Each
/// counts as a miss and is printed with its count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unscorable {
    /// A call the scoring makes failed: the run log, the evidence, the
    /// case repository or the verifier.
    Call,
    /// A patch of the run (its test or its fix) did not apply to the tree
    /// scoring puts it on, for a reason other than [`Unscorable::TestPath`]'s.
    /// The git port's `Failed` does not say whether the patch or the host
    /// is at fault, so neither is named.
    Apply,
    /// The agent's reproduction test cannot be one new file on the fixed
    /// tree: the original fix leaves a file at, above or beneath its path.
    /// Read from paths: the test's on the base and the fix's.
    TestPath,
    /// The agent's fix holds a file at, above or beneath the oracle's path
    /// that is not the run's own reproduction test.
    OraclePath,
}

impl Unscorable {
    /// Every kind, in printing order.
    pub const ALL: [Unscorable; 4] = [
        Unscorable::Call,
        Unscorable::Apply,
        Unscorable::TestPath,
        Unscorable::OraclePath,
    ];

    /// The kind's name in the aggregate.
    pub fn name(self) -> &'static str {
        match self {
            Unscorable::Call => "call",
            Unscorable::Apply => "apply",
            Unscorable::TestPath => "test-path",
            Unscorable::OraclePath => "oracle-path",
        }
    }
}

/// One metric's result for one case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// The case counts for the metric.
    Hit,
    /// It does not.
    Miss,
    /// It could not be judged; counts as a miss.
    Unscorable(Unscorable),
}

impl Mark {
    /// Whether the mark counts for its metric.
    pub fn hit(self) -> bool {
        self == Mark::Hit
    }
}

/// How a scored case's run ended: [`Outcome`] without its texts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunEnd {
    /// A pull request was opened.
    Delivered,
    /// Triage asked questions.
    NeedsInformation,
    /// A gate failed.
    GateFailed,
    /// The budget ran out.
    BudgetExceeded,
    /// A job failed while the run awaited this event.
    JobFailed(EventKind),
    /// An agent's output broke a rule while the run awaited this event.
    InvalidAgentOutput(EventKind),
}

impl RunEnd {
    /// The end of a run with this outcome.
    pub fn of(outcome: &Outcome) -> RunEnd {
        match outcome {
            Outcome::Delivered { .. } => RunEnd::Delivered,
            Outcome::NeedsInformation { .. } => RunEnd::NeedsInformation,
            Outcome::GateFailed(_) => RunEnd::GateFailed,
            Outcome::BudgetExceeded(_) => RunEnd::BudgetExceeded,
            Outcome::JobFailed { awaiting, .. } => RunEnd::JobFailed(*awaiting),
            Outcome::InvalidAgentOutput { awaiting, .. } => RunEnd::InvalidAgentOutput(*awaiting),
        }
    }

    /// Every end, the two with an event kind once per kind.
    pub fn all() -> Vec<RunEnd> {
        let mut all = alloc::vec![
            RunEnd::Delivered,
            RunEnd::NeedsInformation,
            RunEnd::GateFailed,
            RunEnd::BudgetExceeded,
        ];
        all.extend(EventKind::ALL.iter().map(|k| RunEnd::JobFailed(*k)));
        all.extend(
            EventKind::ALL
                .iter()
                .map(|k| RunEnd::InvalidAgentOutput(*k)),
        );
        all
    }

    /// The end's name in the aggregate.
    pub fn name(self) -> String {
        match self {
            RunEnd::Delivered => String::from("delivered"),
            RunEnd::NeedsInformation => String::from("needs-information"),
            RunEnd::GateFailed => String::from("gate-failed"),
            RunEnd::BudgetExceeded => String::from("budget-exceeded"),
            RunEnd::JobFailed(kind) => alloc::format!("job-failed awaiting {kind:?}"),
            RunEnd::InvalidAgentOutput(kind) => {
                alloc::format!("invalid-agent-output awaiting {kind:?}")
            }
        }
    }
}

/// The four metrics of ADR-100, D8.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Metric {
    /// The agent's test passed the reproduction gate on the base and passes
    /// on the fixed tree.
    Reproduction,
    /// A verified citation names a file a truth span names.
    File,
    /// A verified citation's line lies inside a truth span.
    Span,
    /// The run delivered and the agent's fix with the oracle passes the
    /// fix gate.
    Fix,
}

impl Metric {
    /// Every metric, in printing order.
    pub const ALL: [Metric; 4] = [
        Metric::Reproduction,
        Metric::File,
        Metric::Span,
        Metric::Fix,
    ];

    /// The metric's name in the aggregate.
    pub fn name(self) -> &'static str {
        match self {
            Metric::Reproduction => "reproduction",
            Metric::File => "localization-file",
            Metric::Span => "localization-span",
            Metric::Fix => "fix",
        }
    }

    /// This metric's mark in `score`.
    pub fn mark(self, score: &CaseScore) -> Mark {
        match self {
            Metric::Reproduction => score.reproduction,
            Metric::File => score.file,
            Metric::Span => score.span,
            Metric::Fix => score.fix,
        }
    }
}

/// The reproduction metric (ADR-100, D8): a miss when the run never
/// checked its test (`on_base` is `None`) or the reproduction gate failed
/// it; else `on_fixed` is asked, once: a hit when the test passes on the
/// fixed tree, a miss for any other status, and what it gives when it
/// could not be judged.
pub fn reproduction_mark(
    on_base: Option<TestStatus>,
    on_fixed: impl FnOnce() -> Result<TestStatus, Unscorable>,
) -> Mark {
    match on_base.map(reproduction_gate) {
        Some(GateOutcome::Pass) => match on_fixed() {
            Ok(TestStatus::Passed) => Mark::Hit,
            Ok(_) => Mark::Miss,
            Err(why) => Mark::Unscorable(why),
        },
        _ => Mark::Miss,
    }
}

/// The fix metric (ADR-100, D8): a miss when the run did not deliver;
/// else `checks` is asked, once, and the fix gate judges what it gives.
pub fn fix_mark(delivered: bool, checks: impl FnOnce() -> Result<FixChecks, Unscorable>) -> Mark {
    if !delivered {
        return Mark::Miss;
    }
    match checks() {
        Ok(checks) if fix_gate(&checks) == GateOutcome::Pass => Mark::Hit,
        Ok(_) => Mark::Miss,
        Err(why) => Mark::Unscorable(why),
    }
}

/// The localization of one run (ADR-100, D8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Localization {
    /// A verified citation names a truth span's file.
    pub file: Mark,
    /// A verified citation's line lies inside a truth span of its file.
    pub span: Mark,
    /// How many citations were verified.
    pub verified: usize,
}

/// The localization of a run whose root cause cited `citations` and got
/// `results`, one per citation in order, against the case's truth. Only
/// a `Verified` citation counts; a citation without a result (a run that
/// stopped before the check, or fewer results than citations) does not.
/// A citation names a file when its path equals a span's path byte for
/// byte, and lies inside the span when its line is from the span's start
/// to its end, both included; a quote of several lines counts by its
/// first line.
pub fn localization(
    citations: &[Citation],
    results: &[CitationStatus],
    truth: &[TruthSpan],
) -> Localization {
    let verified: Vec<&Citation> = citations
        .iter()
        .zip(results)
        .filter(|(_, status)| **status == CitationStatus::Verified)
        .map(|(citation, _)| citation)
        .collect();
    let names = |c: &Citation, s: &TruthSpan| c.path == s.path();
    let inside =
        |c: &Citation, s: &TruthSpan| names(c, s) && s.start() <= c.line && c.line <= s.end();
    let mark = |hit: bool| if hit { Mark::Hit } else { Mark::Miss };
    Localization {
        file: mark(verified.iter().any(|c| truth.iter().any(|s| names(c, s)))),
        span: mark(verified.iter().any(|c| truth.iter().any(|s| inside(c, s)))),
        verified: verified.len(),
    }
}

/// One scored case: what the aggregate needs of it, and nothing that
/// names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaseScore {
    /// Its set.
    pub set: CaseSet,
    /// Its root cause category.
    pub category: Category,
    /// How its run ended.
    pub end: RunEnd,
    /// The reproduction metric.
    pub reproduction: Mark,
    /// The file part of localization.
    pub file: Mark,
    /// The span part of localization.
    pub span: Mark,
    /// How many of its citations were verified.
    pub verified: usize,
    /// The fix metric.
    pub fix: Mark,
    /// What the run spent, in µUSD.
    pub cost_micro_usd: u64,
    /// How long the run took, in ms.
    pub duration_ms: u64,
}

/// `k` of `n` cases.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rate {
    /// Cases that count.
    pub hits: usize,
    /// Cases scored.
    pub of: usize,
}

/// Nearest-rank statistics of a list of values (ADR-100, D8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spread {
    /// The value at rank ⌈n/2⌉ of the ascending list.
    pub median: u64,
    /// The value at rank ⌈9n/10⌉.
    pub p90: u64,
    /// The sum, saturating at `u64::MAX`.
    pub sum: u64,
}

/// The value at the nearest rank ⌈`num`·n/`den`⌉ (at least 1) of
/// `values` in ascending order; `None` for no values. For the median
/// (1/2) of 2 values that is the lower one; for p90 (9/10) of 10 values
/// the 9th and of 2 values the 2nd.
pub fn nearest_rank(values: &[u64], num: usize, den: usize) -> Option<u64> {
    let mut sorted = Vec::from(values);
    sorted.sort_unstable();
    let n = sorted.len();
    let rank = num
        .saturating_mul(n)
        .div_ceil(den.max(1))
        .clamp(1, n.max(1));
    sorted.get(rank - 1).copied()
}

/// The spread of `values`, `None` for none.
pub fn spread(values: &[u64]) -> Option<Spread> {
    Some(Spread {
        median: nearest_rank(values, 1, 2)?,
        p90: nearest_rank(values, 9, 10)?,
        sum: values.iter().fold(0u64, |a, v| a.saturating_add(*v)),
    })
}

/// What the probe records of one case say for the round's model: `None`
/// when no record names the model, else whether one of them hit.
pub type Probed = Option<bool>;

/// The probe records of one set for the round's model.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Contamination {
    /// Cases of the set read in the round.
    pub cases: usize,
    /// Of those, cases with a record for the model.
    pub probed: usize,
    /// Of those, cases with a hit.
    pub hits: usize,
}

/// The longest label, agent or model name the aggregate prints, in bytes
/// of the original; a longer one is cut there and marked `...`.
pub const MAX_ROUND_NAME: usize = 64;

/// A round's name as the aggregate prints it: at most
/// [`MAX_ROUND_NAME`] bytes of it, each byte of printable ASCII other
/// than `\` as it is and every other byte as `\xHH`, then `...` when it
/// was cut.
pub fn escaped_name(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = String::new();
    for b in &bytes[..bytes.len().min(MAX_ROUND_NAME)] {
        if (0x20..=0x7E).contains(b) && *b != b'\\' {
            out.push(char::from(*b));
        } else {
            // Writing to a String cannot fail.
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    if bytes.len() > MAX_ROUND_NAME {
        out.push_str("...");
    }
    out
}

/// Every set, in printing order.
pub const SETS: [CaseSet; 3] = [CaseSet::A, CaseSet::B, CaseSet::C];

/// Every category, in printing order.
pub const CATEGORIES: [Category; 4] = [
    Category::Code,
    Category::Data,
    Category::Configuration,
    Category::Runtime,
];

/// The rates of one group of cases, one per metric in [`Metric::ALL`]'s
/// order.
pub type Rates = [(Metric, Rate); 4];

fn rates<'s>(scores: impl Iterator<Item = &'s CaseScore> + Clone) -> Rates {
    Metric::ALL.map(|metric| {
        let rate = scores.clone().fold(Rate::default(), |r, s| Rate {
            hits: r.hits + usize::from(metric.mark(s).hit()),
            of: r.of + 1,
        });
        (metric, rate)
    })
}

/// A round's counts (ADR-100, D9). It holds no case id, path, SHA or text
/// of a case: only counts, the round's escaped names and costs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundAggregate {
    /// The round's label, escaped and bounded.
    pub label: String,
    /// The agent's name, escaped and bounded.
    pub agent: String,
    /// The model's name, escaped and bounded.
    pub model: String,
    /// Every exclusion of [`Exclusion::ALL`] with its count.
    pub excluded: [(Exclusion, usize); 8],
    /// The rates over every scored case.
    pub rates: Rates,
    /// The rates per set.
    pub by_set: [(CaseSet, Rates); 3],
    /// The rates per category.
    pub by_category: [(Category, Rates); 4],
    /// Per metric, every unscorable kind with its count.
    pub unscorable: [(Metric, [(Unscorable, usize); 4]); 4],
    /// Every run end that occurred, ascending, with its count.
    pub ends: Vec<(RunEnd, usize)>,
    /// The median number of verified citations per scored run.
    pub verified_median: Option<u64>,
    /// The runs' costs in µUSD.
    pub cost: Option<Spread>,
    /// The runs' durations in ms.
    pub duration: Option<Spread>,
    /// The probe records per set.
    pub contamination: [(CaseSet, Contamination); 3],
}

/// What a round is called, as the aggregate prints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoundNames<'n> {
    /// The operator's label.
    pub label: &'n str,
    /// The agent: a control or the measured one.
    pub agent: &'n str,
    /// The measured model, or the control's name.
    pub model: &'n str,
}

impl RoundAggregate {
    /// The aggregate of a round that scored `scores`, excluded `excluded`
    /// (one entry per excluded case) and read the cases whose probe
    /// records `probed` gives, one entry per case with its set.
    pub fn of(
        names: RoundNames<'_>,
        scores: &[CaseScore],
        excluded: &[Exclusion],
        probed: &[(CaseSet, Probed)],
    ) -> RoundAggregate {
        let count = |e: Exclusion| excluded.iter().filter(|x| **x == e).count();
        let mut ends: Vec<(RunEnd, usize)> = Vec::new();
        for score in scores {
            match ends.iter_mut().find(|(end, _)| *end == score.end) {
                Some((_, n)) => *n += 1,
                None => ends.push((score.end, 1)),
            }
        }
        ends.sort();
        let verified: Vec<u64> = scores
            .iter()
            .map(|s| u64::try_from(s.verified).unwrap_or(u64::MAX))
            .collect();
        let costs: Vec<u64> = scores.iter().map(|s| s.cost_micro_usd).collect();
        let durations: Vec<u64> = scores.iter().map(|s| s.duration_ms).collect();
        RoundAggregate {
            label: escaped_name(names.label),
            agent: escaped_name(names.agent),
            model: escaped_name(names.model),
            excluded: Exclusion::ALL.map(|e| (e, count(e))),
            rates: rates(scores.iter()),
            by_set: SETS.map(|set| (set, rates(scores.iter().filter(move |s| s.set == set)))),
            by_category: CATEGORIES.map(|category| {
                (
                    category,
                    rates(scores.iter().filter(move |s| s.category == category)),
                )
            }),
            unscorable: Metric::ALL.map(|metric| {
                (
                    metric,
                    Unscorable::ALL.map(|kind| {
                        let n = scores
                            .iter()
                            .filter(|s| metric.mark(s) == Mark::Unscorable(kind))
                            .count();
                        (kind, n)
                    }),
                )
            }),
            ends,
            verified_median: nearest_rank(&verified, 1, 2),
            cost: spread(&costs),
            duration: spread(&durations),
            contamination: SETS.map(|set| {
                let mut c = Contamination::default();
                for (_, probe) in probed.iter().filter(|(s, _)| *s == set) {
                    c.cases += 1;
                    if let Some(hit) = probe {
                        c.probed += 1;
                        c.hits += usize::from(*hit);
                    }
                }
                (set, c)
            }),
        }
    }

    /// The round as the one text of it that may be published (ADR-100,
    /// D9): one line per count, in a fixed order, every set, category,
    /// exclusion and unscorable kind printed even at 0, `none` for a
    /// statistic of no runs and `not measured` for a set with no probe
    /// record for the model.
    pub fn render(&self) -> String {
        let mut out = String::new();
        // Writing to a String cannot fail.
        let _ = writeln!(out, "round {}", self.label);
        let _ = writeln!(out, "agent {}", self.agent);
        let _ = writeln!(out, "model {}", self.model);
        let scored = self.rates[0].1.of;
        let excluded: usize = self.excluded.iter().map(|(_, n)| n).sum();
        let _ = writeln!(
            out,
            "cases {} scored {scored} excluded {excluded}",
            scored + excluded
        );
        for (exclusion, n) in &self.excluded {
            let _ = writeln!(out, "excluded {} {n}", exclusion.name());
        }
        let line = |out: &mut String, prefix: &str, rates: &Rates| {
            for (metric, rate) in rates {
                let _ = writeln!(
                    out,
                    "{prefix}{} {} of {}",
                    metric.name(),
                    rate.hits,
                    rate.of
                );
            }
        };
        line(&mut out, "", &self.rates);
        for (set, rates) in &self.by_set {
            line(&mut out, &alloc::format!("set {set:?} "), rates);
        }
        for (category, rates) in &self.by_category {
            line(&mut out, &alloc::format!("category {category:?} "), rates);
        }
        for (metric, kinds) in &self.unscorable {
            for (kind, n) in kinds {
                let _ = writeln!(out, "unscorable {} {} {n}", metric.name(), kind.name());
            }
        }
        for (end, n) in &self.ends {
            let _ = writeln!(out, "end {} {n}", end.name());
        }
        match self.verified_median {
            Some(median) => {
                let _ = writeln!(out, "verified-citations median {median}");
            }
            None => {
                let _ = writeln!(out, "verified-citations none");
            }
        }
        for (name, unit, spread) in [
            ("cost", "micro-usd", self.cost),
            ("duration", "ms", self.duration),
        ] {
            match spread {
                Some(s) => {
                    let _ = writeln!(
                        out,
                        "{name} median {} p90 {} sum {} {unit}",
                        s.median, s.p90, s.sum
                    );
                }
                None => {
                    let _ = writeln!(out, "{name} none");
                }
            }
        }
        for (set, c) in &self.contamination {
            if c.probed == 0 {
                let _ = writeln!(out, "contamination set {set:?} not measured");
            } else {
                let _ = writeln!(
                    out,
                    "contamination set {set:?} {} hit of {} probed of {} cases",
                    c.hits, c.probed, c.cases
                );
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::{CheckStatus, CodeCheckStatus};
    use crate::values::CommitSha;
    use core::num::NonZeroU32;

    const TESTS: [TestStatus; 6] = [
        TestStatus::Passed,
        TestStatus::FailedOnAssertion,
        TestStatus::FailedToBuild,
        TestStatus::Errored,
        TestStatus::TimedOut,
        TestStatus::Unknown,
    ];

    /// Every exclusion, each listed by the one before it in an exhaustive
    /// match, so a new variant does not compile until it is in the chain.
    fn every_exclusion() -> Vec<Exclusion> {
        let mut all = Vec::new();
        let mut next = Some(Exclusion::Stale);
        while let Some(e) = next {
            next = match e {
                Exclusion::Stale => Some(Exclusion::NotBuilt),
                Exclusion::NotBuilt => Some(Exclusion::BeforeCutoff),
                Exclusion::BeforeCutoff => Some(Exclusion::Contaminated),
                Exclusion::Contaminated => Some(Exclusion::Uncalibrated),
                Exclusion::Uncalibrated => Some(Exclusion::OverLimits),
                Exclusion::OverLimits => Some(Exclusion::Broken),
                Exclusion::Broken => Some(Exclusion::Void),
                Exclusion::Void => None,
            };
            all.push(e);
        }
        all
    }

    fn every_unscorable() -> Vec<Unscorable> {
        let mut all = Vec::new();
        let mut next = Some(Unscorable::Call);
        while let Some(u) = next {
            next = match u {
                Unscorable::Call => Some(Unscorable::Apply),
                Unscorable::Apply => Some(Unscorable::TestPath),
                Unscorable::TestPath => Some(Unscorable::OraclePath),
                Unscorable::OraclePath => None,
            };
            all.push(u);
        }
        all
    }

    #[test]
    fn every_variant_is_listed_once() {
        assert_eq!(Vec::from(Exclusion::ALL), every_exclusion());
        assert_eq!(Vec::from(Unscorable::ALL), every_unscorable());
        let names: Vec<&str> = Exclusion::ALL.iter().map(|e| e.name()).collect();
        for (k, name) in names.iter().enumerate() {
            assert!(!names[k + 1..].contains(name), "{name} twice");
        }
        let ends = RunEnd::all();
        assert_eq!(ends.len(), 4 + 2 * EventKind::ALL.len());
        for (k, end) in ends.iter().enumerate() {
            assert!(!ends[k + 1..].contains(end), "{end:?} twice");
            assert!(!ends[k + 1..].iter().any(|e| e.name() == end.name()));
        }
    }

    #[test]
    fn reproduction_truth_table() {
        assert_eq!(reproduction_mark(None, || panic!("asked")), Mark::Miss);
        for base in TESTS {
            for fixed in TESTS {
                let mut asked = 0;
                let mark = reproduction_mark(Some(base), || {
                    asked += 1;
                    Ok(fixed)
                });
                let expected = match (base, fixed) {
                    (TestStatus::FailedOnAssertion, TestStatus::Passed) => Mark::Hit,
                    _ => Mark::Miss,
                };
                assert_eq!(mark, expected, "{base:?} {fixed:?}");
                assert_eq!(asked, usize::from(base == TestStatus::FailedOnAssertion));
            }
        }
        for why in Unscorable::ALL {
            assert_eq!(
                reproduction_mark(Some(TestStatus::FailedOnAssertion), || Err(why)),
                Mark::Unscorable(why)
            );
            assert_eq!(
                reproduction_mark(Some(TestStatus::Passed), || Err(why)),
                Mark::Miss
            );
        }
    }

    fn passing() -> FixChecks {
        let one = NonZeroU32::MIN;
        FixChecks {
            reproduction_test: TestStatus::Passed,
            reproduction_test_unchanged: CheckStatus::Passed,
            previously_green_tests: CheckStatus::Passed,
            lint: CodeCheckStatus::Passed { places: one },
            typecheck: CodeCheckStatus::Passed { places: one },
        }
    }

    #[test]
    fn fix_scoring() {
        assert_eq!(fix_mark(false, || panic!("asked")), Mark::Miss);
        assert_eq!(fix_mark(true, || Ok(passing())), Mark::Hit);
        for status in TESTS {
            let checks = FixChecks {
                reproduction_test: status,
                ..passing()
            };
            let expected = if status == TestStatus::Passed {
                Mark::Hit
            } else {
                Mark::Miss
            };
            assert_eq!(fix_mark(true, || Ok(checks)), expected, "{status:?}");
        }
        let unchanged = FixChecks {
            reproduction_test_unchanged: CheckStatus::Failed,
            ..passing()
        };
        assert_eq!(fix_mark(true, || Ok(unchanged)), Mark::Miss);
        for why in Unscorable::ALL {
            assert_eq!(fix_mark(true, || Err(why)), Mark::Unscorable(why));
        }
    }

    fn sha() -> CommitSha {
        CommitSha::parse("0123456789abcdef0123456789abcdef01234567")
            .unwrap_or_else(|e| panic!("{e:?}"))
    }

    fn cite(path: &str, line: u32) -> Citation {
        Citation {
            path: String::from(path),
            line,
            sha: sha(),
            quote: String::from("x"),
        }
    }

    fn span(path: &str, start: u32, end: u32) -> TruthSpan {
        TruthSpan::new(path, start, end, "label").unwrap_or_else(|e| panic!("{e:?}"))
    }

    #[test]
    fn localization_bounds() {
        let truth = [span("lib/a.js", 10, 12), span("lib/b.js", 3, 3)];
        let v = CitationStatus::Verified;
        // Both ends of a span and one past each.
        for (line, inside) in [(9, false), (10, true), (12, true), (13, false)] {
            let l = localization(&[cite("lib/a.js", line)], &[v], &truth);
            assert_eq!(l.file, Mark::Hit, "{line}");
            assert_eq!(
                l.span,
                if inside { Mark::Hit } else { Mark::Miss },
                "{line}"
            );
            assert_eq!(l.verified, 1);
        }
        // The second span counts, and the second citation.
        let l = localization(&[cite("lib/c.js", 3), cite("lib/b.js", 3)], &[v, v], &truth);
        assert_eq!((l.file, l.span, l.verified), (Mark::Hit, Mark::Hit, 2));
        // A line of one span's range in another span's file is no span hit.
        let l = localization(&[cite("lib/b.js", 11)], &[v], &truth);
        assert_eq!((l.file, l.span), (Mark::Hit, Mark::Miss));
        // Only verified citations count, and one without a result does not.
        for status in [CitationStatus::Mismatch, CitationStatus::Unverifiable] {
            let l = localization(&[cite("lib/a.js", 10)], &[status], &truth);
            assert_eq!((l.file, l.span, l.verified), (Mark::Miss, Mark::Miss, 0));
        }
        let l = localization(&[cite("lib/c.js", 1), cite("lib/a.js", 10)], &[v], &truth);
        assert_eq!((l.file, l.span, l.verified), (Mark::Miss, Mark::Miss, 1));
        // Paths compare byte for byte.
        let l = localization(&[cite("lib/A.js", 10)], &[v], &truth);
        assert_eq!(l.file, Mark::Miss);
        let l = localization(&[], &[], &truth);
        assert_eq!((l.file, l.span, l.verified), (Mark::Miss, Mark::Miss, 0));
    }

    #[test]
    fn nearest_rank() {
        assert_eq!(super::nearest_rank(&[], 1, 2), None);
        assert_eq!(super::nearest_rank(&[7], 1, 2), Some(7));
        assert_eq!(super::nearest_rank(&[7], 9, 10), Some(7));
        assert_eq!(super::nearest_rank(&[9, 3], 1, 2), Some(3));
        assert_eq!(super::nearest_rank(&[9, 3], 9, 10), Some(9));
        let ten: Vec<u64> = (1..=10).rev().collect();
        assert_eq!(super::nearest_rank(&ten, 1, 2), Some(5));
        assert_eq!(super::nearest_rank(&ten, 9, 10), Some(9));
        let eleven: Vec<u64> = (1..=11).collect();
        assert_eq!(super::nearest_rank(&eleven, 1, 2), Some(6));
        assert_eq!(super::nearest_rank(&eleven, 9, 10), Some(10));
        assert_eq!(
            spread(&[u64::MAX, 2]),
            Some(Spread {
                median: 2,
                p90: u64::MAX,
                sum: u64::MAX
            })
        );
        assert_eq!(spread(&[]), None);
        // Ten values, as literals: the 5th and the 9th.
        assert_eq!(
            spread(&[10, 9, 8, 7, 6, 5, 4, 3, 2, 1]),
            Some(Spread {
                median: 5,
                p90: 9,
                sum: 55
            })
        );
    }

    fn score(set: CaseSet, category: Category, hits: bool, cost: u64) -> CaseScore {
        let mark = if hits { Mark::Hit } else { Mark::Miss };
        CaseScore {
            set,
            category,
            end: RunEnd::Delivered,
            reproduction: mark,
            file: mark,
            span: mark,
            verified: usize::from(hits),
            fix: mark,
            cost_micro_usd: cost,
            duration_ms: cost * 2,
        }
    }

    const NAMES: RoundNames<'static> = RoundNames {
        label: "r1",
        agent: "measured",
        model: "m",
    };

    #[test]
    fn empty_and_single_case_rounds() {
        let empty = RoundAggregate::of(NAMES, &[], &[], &[]).render();
        assert!(empty.contains("cases 0 scored 0 excluded 0\n"), "{empty}");
        assert!(empty.contains("reproduction 0 of 0\n"));
        assert!(empty.contains("verified-citations none\n"));
        assert!(empty.contains("cost none\nduration none\n"));
        assert!(empty.contains("contamination set A not measured\n"));
        // Every case excluded.
        let all = RoundAggregate::of(NAMES, &[], &Exclusion::ALL, &[]).render();
        assert!(all.contains("cases 8 scored 0 excluded 8\n"), "{all}");
        for e in Exclusion::ALL {
            assert!(
                all.contains(&alloc::format!("excluded {} 1\n", e.name())),
                "{e:?}"
            );
        }
        let one = RoundAggregate::of(
            NAMES,
            &[score(CaseSet::B, Category::Data, true, 5)],
            &[],
            &[],
        );
        let text = one.render();
        assert!(
            text.contains("cost median 5 p90 5 sum 5 micro-usd\n"),
            "{text}"
        );
        assert!(text.contains("set B fix 1 of 1\n"));
        assert!(text.contains("set A fix 0 of 0\n"));
        assert!(text.contains("category Data reproduction 1 of 1\n"));
        assert!(text.contains("category Code reproduction 0 of 0\n"));
        assert!(text.contains("end delivered 1\n"));
    }

    #[test]
    fn aggregate_counts_by_group() {
        let mut odd = score(CaseSet::C, Category::Runtime, false, 1);
        odd.fix = Mark::Unscorable(Unscorable::OraclePath);
        odd.reproduction = Mark::Unscorable(Unscorable::TestPath);
        odd.end = RunEnd::JobFailed(EventKind::FixWritten);
        let scores = [
            score(CaseSet::A, Category::Code, true, 30),
            score(CaseSet::A, Category::Code, false, 10),
            odd,
        ];
        let probed = [
            (CaseSet::A, Some(true)),
            (CaseSet::A, Some(false)),
            (CaseSet::A, None),
            (CaseSet::B, None),
        ];
        let agg = RoundAggregate::of(NAMES, &scores, &[Exclusion::Void, Exclusion::Void], &probed);
        let text = agg.render();
        for line in [
            "cases 5 scored 3 excluded 2\n",
            "excluded void 2\n",
            "fix 1 of 3\n",
            "set A fix 1 of 2\n",
            "set C fix 0 of 1\n",
            "unscorable fix oracle-path 1\n",
            "unscorable reproduction test-path 1\n",
            "unscorable reproduction call 0\n",
            "unscorable fix apply 0\n",
            "end delivered 2\n",
            "end job-failed awaiting FixWritten 1\n",
            "verified-citations median 0\n",
            "cost median 10 p90 30 sum 41 micro-usd\n",
            "duration median 20 p90 60 sum 82 ms\n",
            "contamination set A 1 hit of 2 probed of 3 cases\n",
            "contamination set B not measured\n",
        ] {
            assert!(text.contains(line), "{line:?} in {text}");
        }
    }

    #[test]
    fn aggregate_render_is_stable() {
        let names = RoundNames {
            label: "a\\b\nc",
            agent: "oracle",
            model: "\u{e9}",
        };
        let agg = RoundAggregate::of(
            names,
            &[score(CaseSet::A, Category::Code, true, 1)],
            &[],
            &[],
        );
        let expected = "round a\\x5cb\\x0ac\nagent oracle\nmodel \\xc3\\xa9\n\
cases 1 scored 1 excluded 0\n\
excluded stale 0\nexcluded not-built 0\nexcluded before-cutoff 0\n\
excluded contaminated 0\nexcluded uncalibrated 0\nexcluded over-limits 0\n\
excluded broken 0\nexcluded void 0\n";
        let text = agg.render();
        assert!(text.starts_with(expected), "{text}");
        assert_eq!(text, agg.clone().render());
        // The name bound: 64 bytes kept, 65 cut and marked.
        // The bound as a number, so a changed constant is seen.
        assert_eq!(MAX_ROUND_NAME, 64);
        let at = "x".repeat(MAX_ROUND_NAME);
        assert_eq!(escaped_name(&at), at);
        let over = "y".repeat(MAX_ROUND_NAME + 1);
        assert_eq!(
            escaped_name(&over),
            alloc::format!("{}...", &over[..MAX_ROUND_NAME])
        );
        // Lines come in one order: exclusions, rates, sets, categories,
        // unscorable, ends, citations, costs, contamination.
        let order = [
            "\nexcluded ",
            "\nreproduction ",
            "\nset A ",
            "\ncategory Code ",
            "\nunscorable ",
            "\nend ",
            "\nverified-citations ",
            "\ncost ",
            "\nduration ",
            "\ncontamination ",
        ];
        for pair in order.windows(2) {
            let first = text.find(pair[0]).unwrap_or(usize::MAX);
            let second = text.find(pair[1]).unwrap_or(0);
            assert!(first < second, "{pair:?}");
        }
    }

    /// Printable ASCII is as it is and every other ASCII byte escaped: both
    /// ends of the range as literals, then every byte.
    #[test]
    fn a_name_prints_printable_ascii_only() {
        for (name, printed) in [
            ("\x1f", "\\x1f"),
            ("\x20", " "),
            ("\x7e", "~"),
            ("\x7f", "\\x7f"),
        ] {
            assert_eq!(escaped_name(name), printed, "{name:?}");
        }
        for b in 0u8..=0x7F {
            let name = String::from(char::from(b));
            let printable = b == b' ' || b.is_ascii_graphic();
            let raw = printable && b != b'\\';
            let expected = if raw {
                name.clone()
            } else {
                alloc::format!("\\x{b:02x}")
            };
            assert_eq!(escaped_name(&name), expected, "{b:#04x}");
        }
    }

    /// The whole render of a round that has every set, category, exclusion,
    /// unscorable kind and run end. The round is generated from the enums'
    /// lists, with counts that differ within each group of lines, so a line
    /// left out, moved or given another line's count changes the text; a
    /// new variant adds a line the text below lacks.
    #[test]
    fn render_of_every_kind_is_pinned_whole() {
        // The k-th run end (from 0) ends k + 1 runs.
        let ends: Vec<RunEnd> = RunEnd::all()
            .iter()
            .enumerate()
            .flat_map(|(k, end)| core::iter::repeat_n(*end, k + 1))
            .collect();
        let mut left = Metric::ALL.map(|m| {
            // Metric m's kind k is unscorable 4m + k + 1 times.
            let m = m as usize;
            Unscorable::ALL.map(|kind| (kind, 4 * m + kind as usize + 1))
        });
        let mut scores = Vec::new();
        // Walked from the last end to the first: the order of the `end`
        // lines is the aggregate's own.
        for (n, end) in ends.iter().rev().enumerate() {
            let mut mark = |metric: Metric| {
                let m = metric as usize;
                if n % [2, 3, 5, 7][m] == 0 {
                    return Mark::Hit;
                }
                match left[m].iter_mut().find(|(_, n)| *n > 0) {
                    Some((kind, n)) => {
                        *n -= 1;
                        Mark::Unscorable(*kind)
                    }
                    None => Mark::Miss,
                }
            };
            let value = u64::try_from(n + 1).unwrap_or_default();
            scores.push(CaseScore {
                set: match n {
                    0..95 => CaseSet::A,
                    95..210 => CaseSet::B,
                    _ => CaseSet::C,
                },
                category: match n % 17 {
                    0..2 => Category::Code,
                    2..5 => Category::Data,
                    5..10 => Category::Configuration,
                    _ => Category::Runtime,
                },
                end: *end,
                reproduction: mark(Metric::Reproduction),
                file: mark(Metric::File),
                span: mark(Metric::Span),
                verified: n / 10,
                fix: mark(Metric::Fix),
                cost_micro_usd: value,
                duration_ms: 10 * value,
            });
        }
        assert!(left.iter().flatten().all(|(_, n)| *n == 0), "{left:?}");
        // The k-th exclusion (from 0) excludes k + 1 cases.
        let excluded: Vec<Exclusion> = every_exclusion()
            .iter()
            .enumerate()
            .flat_map(|(k, e)| core::iter::repeat_n(*e, k + 1))
            .collect();
        let mut probed = Vec::new();
        for (k, set) in SETS.iter().enumerate() {
            // Set k: k + 1 hits, 4 more probed without one, 2 unprobed.
            probed.extend(core::iter::repeat_n((*set, Some(true)), k + 1));
            probed.extend(core::iter::repeat_n((*set, Some(false)), 4));
            probed.extend(core::iter::repeat_n((*set, None), 2));
        }
        let agg = RoundAggregate::of(NAMES, &scores, &excluded, &probed);
        // The counts of one group differ, so no two lines can trade places
        // or counts unseen.
        let distinct = |counts: Vec<usize>| {
            for (k, n) in counts.iter().enumerate() {
                assert!(*n > 0 && !counts[k + 1..].contains(n), "{counts:?}");
            }
        };
        let hits = |rates: &Rates| rates.iter().map(|(_, r)| r.hits).collect::<Vec<_>>();
        distinct(hits(&agg.rates));
        distinct(agg.by_set.iter().flat_map(|(_, r)| hits(r)).collect());
        distinct(agg.by_category.iter().map(|(_, r)| r[0].1.of).collect());
        for (_, rates) in &agg.by_category {
            distinct(hits(rates));
        }
        distinct(agg.excluded.iter().map(|(_, n)| *n).collect());
        distinct(agg.ends.iter().map(|(_, n)| *n).collect());
        assert_eq!(agg.render(), WHOLE_ROUND);
    }

    /// What that round prints, worked out from how it is made, not taken
    /// from the renderer.
    const WHOLE_ROUND: &str = "\
round r1\n\
agent measured\n\
model m\n\
cases 442 scored 406 excluded 36\n\
excluded stale 1\n\
excluded not-built 2\n\
excluded before-cutoff 3\n\
excluded contaminated 4\n\
excluded uncalibrated 5\n\
excluded over-limits 6\n\
excluded broken 7\n\
excluded void 8\n\
reproduction 203 of 406\n\
localization-file 136 of 406\n\
localization-span 82 of 406\n\
fix 58 of 406\n\
set A reproduction 48 of 95\n\
set A localization-file 32 of 95\n\
set A localization-span 19 of 95\n\
set A fix 14 of 95\n\
set B reproduction 57 of 115\n\
set B localization-file 38 of 115\n\
set B localization-span 23 of 115\n\
set B fix 16 of 115\n\
set C reproduction 98 of 196\n\
set C localization-file 66 of 196\n\
set C localization-span 40 of 196\n\
set C fix 28 of 196\n\
category Code reproduction 24 of 48\n\
category Code localization-file 16 of 48\n\
category Code localization-span 10 of 48\n\
category Code fix 8 of 48\n\
category Data reproduction 36 of 72\n\
category Data localization-file 24 of 72\n\
category Data localization-span 14 of 72\n\
category Data fix 10 of 72\n\
category Configuration reproduction 60 of 120\n\
category Configuration localization-file 40 of 120\n\
category Configuration localization-span 24 of 120\n\
category Configuration fix 17 of 120\n\
category Runtime reproduction 83 of 166\n\
category Runtime localization-file 56 of 166\n\
category Runtime localization-span 34 of 166\n\
category Runtime fix 23 of 166\n\
unscorable reproduction call 1\n\
unscorable reproduction apply 2\n\
unscorable reproduction test-path 3\n\
unscorable reproduction oracle-path 4\n\
unscorable localization-file call 5\n\
unscorable localization-file apply 6\n\
unscorable localization-file test-path 7\n\
unscorable localization-file oracle-path 8\n\
unscorable localization-span call 9\n\
unscorable localization-span apply 10\n\
unscorable localization-span test-path 11\n\
unscorable localization-span oracle-path 12\n\
unscorable fix call 13\n\
unscorable fix apply 14\n\
unscorable fix test-path 15\n\
unscorable fix oracle-path 16\n\
end delivered 1\n\
end needs-information 2\n\
end gate-failed 3\n\
end budget-exceeded 4\n\
end job-failed awaiting TicketReceived 5\n\
end job-failed awaiting TriageFinished 6\n\
end job-failed awaiting QuestionsPosted 7\n\
end job-failed awaiting ReproductionWritten 8\n\
end job-failed awaiting ReproductionChecked 9\n\
end job-failed awaiting RootCauseProposed 10\n\
end job-failed awaiting CitationsChecked 11\n\
end job-failed awaiting FixWritten 12\n\
end job-failed awaiting PatchChecked 13\n\
end job-failed awaiting FixVerified 14\n\
end job-failed awaiting PullRequestOpened 15\n\
end job-failed awaiting JobFailed 16\n\
end invalid-agent-output awaiting TicketReceived 17\n\
end invalid-agent-output awaiting TriageFinished 18\n\
end invalid-agent-output awaiting QuestionsPosted 19\n\
end invalid-agent-output awaiting ReproductionWritten 20\n\
end invalid-agent-output awaiting ReproductionChecked 21\n\
end invalid-agent-output awaiting RootCauseProposed 22\n\
end invalid-agent-output awaiting CitationsChecked 23\n\
end invalid-agent-output awaiting FixWritten 24\n\
end invalid-agent-output awaiting PatchChecked 25\n\
end invalid-agent-output awaiting FixVerified 26\n\
end invalid-agent-output awaiting PullRequestOpened 27\n\
end invalid-agent-output awaiting JobFailed 28\n\
verified-citations median 20\n\
cost median 203 p90 366 sum 82621 micro-usd\n\
duration median 2030 p90 3660 sum 826210 ms\n\
contamination set A 1 hit of 5 probed of 7 cases\n\
contamination set B 2 hit of 6 probed of 8 cases\n\
contamination set C 3 hit of 7 probed of 9 cases\n";

    #[test]
    fn aggregate_names_no_case() {
        // The aggregate is made of a score, which names nothing of a case;
        // its Debug and render hold only counts and the round's names.
        let agg = RoundAggregate::of(
            NAMES,
            &[score(CaseSet::A, Category::Code, true, 1)],
            &[],
            &[],
        );
        let debug = alloc::format!("{agg:?}");
        for text in [debug.as_str(), agg.render().as_str()] {
            assert!(!text.contains('/'), "{text}");
            assert!(!text.contains(".js"));
        }
    }

    #[test]
    fn run_end_of_every_outcome() {
        use crate::budget::{Budget, BudgetDimension, Overrun, Usage};
        use crate::gate::GateFailure;
        use crate::run::AgentOutputProblem;
        let overrun = Overrun {
            dimension: BudgetDimension::Cost,
            spent: Usage::default(),
            budget: Budget {
                cost_micro_usd: 1,
                duration_ms: 1,
            },
        };
        for (outcome, end) in [
            (
                Outcome::Delivered {
                    pull_request: String::from("p"),
                    overrun: None,
                },
                RunEnd::Delivered,
            ),
            (
                Outcome::NeedsInformation {
                    comment: String::from("c"),
                },
                RunEnd::NeedsInformation,
            ),
            (
                Outcome::GateFailed(GateFailure::ReproductionInconclusive),
                RunEnd::GateFailed,
            ),
            (Outcome::BudgetExceeded(overrun), RunEnd::BudgetExceeded),
            (
                Outcome::JobFailed {
                    awaiting: EventKind::CitationsChecked,
                    detail: String::from("d"),
                },
                RunEnd::JobFailed(EventKind::CitationsChecked),
            ),
            (
                Outcome::InvalidAgentOutput {
                    awaiting: EventKind::TriageFinished,
                    problem: AgentOutputProblem::NoQuestions,
                },
                RunEnd::InvalidAgentOutput(EventKind::TriageFinished),
            ),
        ] {
            assert_eq!(RunEnd::of(&outcome), end);
        }
    }
}
