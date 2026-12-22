//! The public aggregate of a run (#15, ADR-078 D8): one final record per
//! row by the superseded and host rules, pooled into counts, and the
//! identity guard that withholds the whole block when a line names a
//! drawn row.
//!
//! [`Aggregate`] is built from the list's numbers and the records' enums
//! alone and holds no text of a row, so it cannot name a repository by
//! construction (`aggregate_names_no_repository`); the guard is the
//! second, textual check before anything is printed.

use std::collections::BTreeMap;
use std::fmt;

use super::HostClass;
use super::inputs::{List, ScreenCounts};
use super::record::{BANDS, Class, Record, RowId, Verdict};

/// Why records cannot be pooled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AggregateError {
    /// A record of a row the list does not hold.
    Unlisted { row: RowId },
    /// A drawn row's record under other agent settings than the list
    /// froze: drawn rows run under one version only.
    OtherSettings { row: RowId },
    /// Drawn rows' records on more than one host.
    TwoDrawnHosts,
    /// A third record of one row on one host.
    ThirdRecord { row: RowId },
    /// Two records of one row on one host, the first not void.
    TwoFinal { row: RowId },
    /// A public row clock-bound on another host than the drawn rows', with
    /// no record on theirs.
    ClockBound { row: RowId },
    /// A public row's records on two hosts and no drawn row's host to
    /// choose by.
    PublicHosts { row: RowId },
    /// Listed rows without a final record.
    Missing { rows: usize },
    /// Two records of one row with one run number on one host: a line
    /// copied twice.
    Duplicate { row: RowId },
    /// A record of another round than the list's: a round is pooled from
    /// its own records alone, so an out directory still holding an
    /// earlier round's rows is refused, never mixed in.
    OtherRound { row: RowId, round: u32 },
}

impl fmt::Display for AggregateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AggregateError::Unlisted { row } => {
                write!(f, "a record of {row}, which the list does not hold")
            }
            AggregateError::OtherSettings { row } => write!(
                f,
                "a record of {row} under other agent settings than the list froze"
            ),
            AggregateError::TwoDrawnHosts => f.write_str("the drawn rows ran on two hosts"),
            AggregateError::ThirdRecord { row } => write!(f, "a third record of {row} on one host"),
            AggregateError::TwoFinal { row } => {
                write!(f, "two records of {row} on one host, the first not void")
            }
            AggregateError::ClockBound { row } => write!(
                f,
                "{row} is clock-bound on another host and has no record on the drawn rows' host"
            ),
            AggregateError::PublicHosts { row } => {
                write!(
                    f,
                    "{row} has records on two hosts and no drawn row says which counts"
                )
            }
            AggregateError::Missing { rows } => write!(f, "{rows} listed row(s) have no record"),
            AggregateError::Duplicate { row } => {
                write!(f, "two records of {row} with one run number on one host")
            }
            AggregateError::OtherRound { row, round } => write!(
                f,
                "a record of {row} from round {round}, not the list's: each round is pooled \
                 from its own out directory"
            ),
        }
    }
}

/// The pooled run: numbers and enums only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aggregate {
    /// The harness's agent settings (`AgentSettings::public_lines`).
    settings: Vec<String>,
    /// The list's round: which commitment its published salt answers.
    round: u32,
    /// The earlier rounds' playbook versions, and why this round draws
    /// under one of them, if it does (ADR-078 D9): the operator's one
    /// line, checked by the identity guard like every other line.
    earlier_versions: Vec<String>,
    same_version_because: Option<String>,
    drawn_date: String,
    step: u8,
    exhausted: bool,
    screen: ScreenCounts,
    /// Drawn rows in the list.
    k: usize,
    /// The two public rows' host, class and verdict.
    public: Vec<(RowId, HostClass, Class, Verdict)>,
    drawn_host: Option<HostClass>,
    /// Every row's final class.
    classes: Vec<Class>,
    drawn_green: usize,
    /// Drawn rows whose repository declares no other image, and at least
    /// one (the list's `other_images`).
    other_images: (usize, usize),
    superseded: usize,
    void_reruns: usize,
}

/// One row's final record of its records on one host, taken in the order
/// of their run numbers (never the file's: merged files may hold them in
/// any order): a void record followed by its rerun; at most two.
fn final_of<'r>(
    row: RowId,
    records: &[&'r Record],
    reruns: &mut usize,
) -> Result<Option<&'r Record>, AggregateError> {
    let mut records = records.to_vec();
    records.sort_by_key(|r| r.run);
    match records.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        [first, second] if first.class.is_void() => {
            *reruns += 1;
            Ok(Some(second))
        }
        [_, _] => Err(AggregateError::TwoFinal { row }),
        _ => Err(AggregateError::ThirdRecord { row }),
    }
}

/// Pools `records` for `list`. `frozen` is the agent settings' hash the
/// list freezes; `settings` their public lines.
pub fn aggregate(
    list: &List,
    records: &[Record],
    frozen: &str,
    settings: Vec<String>,
) -> Result<Aggregate, AggregateError> {
    let listed = |row: RowId| row.is_public() || list.row(row).is_some();
    let mut runs: Vec<(RowId, &str, u32)> = Vec::new();
    for r in records {
        if r.round != list.round {
            return Err(AggregateError::OtherRound {
                row: r.row,
                round: r.round,
            });
        }
        let key = (r.row, r.host.as_str(), r.run);
        if runs.contains(&key) {
            return Err(AggregateError::Duplicate { row: r.row });
        }
        runs.push(key);
    }
    let mut superseded = 0;
    let mut kept: Vec<&Record> = Vec::new();
    for record in records {
        if !listed(record.row) {
            return Err(AggregateError::Unlisted { row: record.row });
        }
        if record.agent != frozen {
            if record.row.is_public() {
                superseded += 1;
                continue;
            }
            return Err(AggregateError::OtherSettings { row: record.row });
        }
        kept.push(record);
    }
    let mut drawn_hosts: Vec<(&str, HostClass)> = Vec::new();
    for r in kept.iter().filter(|r| !r.row.is_public()) {
        if !drawn_hosts.iter().any(|(h, _)| *h == r.host) {
            drawn_hosts.push((&r.host, r.host_class));
        }
    }
    if drawn_hosts.len() > 1 {
        return Err(AggregateError::TwoDrawnHosts);
    }
    let drawn_host = drawn_hosts.first().copied();
    let mut reruns = 0;
    let mut finals: BTreeMap<RowId, &Record> = BTreeMap::new();
    let mut ids: Vec<RowId> = vec![RowId::CalDiy, RowId::Documenso];
    ids.extend(list.rows.iter().map(|r| r.id));
    for id in &ids {
        let of_row: Vec<&Record> = kept.iter().copied().filter(|r| r.row == *id).collect();
        let chosen = if id.is_public() {
            let on_drawn: Vec<&Record> = of_row
                .iter()
                .copied()
                .filter(|r| drawn_host.is_some_and(|(h, _)| r.host == h))
                .collect();
            if !on_drawn.is_empty() {
                superseded += of_row.len() - on_drawn.len();
                final_of(*id, &on_drawn, &mut reruns)?
            } else {
                let first_host = of_row.first().map(|r| r.host.as_str());
                if of_row.iter().any(|r| Some(r.host.as_str()) != first_host) {
                    return Err(AggregateError::PublicHosts { row: *id });
                }
                let chosen = final_of(*id, &of_row, &mut reruns)?;
                if drawn_host.is_some() && chosen.is_some_and(|r| r.clock_bound) {
                    return Err(AggregateError::ClockBound { row: *id });
                }
                chosen
            }
        } else {
            final_of(*id, &of_row, &mut reruns)?
        };
        if let Some(record) = chosen {
            finals.insert(*id, record);
        }
    }
    let missing = ids.len() - finals.len();
    if missing > 0 {
        return Err(AggregateError::Missing { rows: missing });
    }
    let public = [RowId::CalDiy, RowId::Documenso]
        .iter()
        .map(|id| {
            let r = finals[id];
            (*id, r.host_class, r.class, r.verdict)
        })
        .collect();
    let classes: Vec<Class> = ids.iter().map(|id| finals[id].class).collect();
    let drawn_green = ids
        .iter()
        .filter(|id| !id.is_public() && matches!(finals[id].class, Class::Green(_)))
        .count();
    Ok(Aggregate {
        settings,
        round: list.round,
        earlier_versions: list.earlier_versions.clone(),
        same_version_because: list.same_version_because.clone(),
        drawn_date: list.drawn.clone(),
        step: list.step,
        exhausted: list.exhausted,
        screen: list.screen,
        k: list.rows.len(),
        public,
        drawn_host: drawn_host.map(|(_, c)| c),
        classes,
        drawn_green,
        other_images: (
            list.rows.iter().filter(|r| r.other_images == 0).count(),
            list.rows.iter().filter(|r| r.other_images > 0).count(),
        ),
        superseded,
        void_reruns: reruns,
    })
}

impl Aggregate {
    /// The rows pooled: 2 + k.
    pub fn rows(&self) -> usize {
        2 + self.k
    }

    pub fn green(&self) -> usize {
        self.classes
            .iter()
            .filter(|c| matches!(c, Class::Green(_)))
            .count()
    }

    /// The headline with its real denominator.
    pub fn headline(&self) -> String {
        if self.k == 0 {
            format!("green: {} of 2", self.green())
        } else {
            format!(
                "green: {} of {} (drawn rows: {} of {})",
                self.green(),
                self.rows(),
                self.drawn_green,
                self.k
            )
        }
    }

    /// Each class group with its count, and each sub-class token with its
    /// count, in a fixed order.
    pub fn class_counts(&self) -> (BTreeMap<&'static str, usize>, BTreeMap<String, usize>) {
        let mut groups: BTreeMap<&'static str, usize> = BTreeMap::new();
        for group in [
            "green",
            "ready-check-red",
            "question",
            "exhausted",
            "agent-job",
            "builder-limit",
            "over-budget",
            "too-large",
            "void",
            "defect",
        ] {
            groups.insert(group, 0);
        }
        let mut tokens: BTreeMap<String, usize> = BTreeMap::new();
        for class in &self.classes {
            *groups.entry(class.group()).or_default() += 1;
            *tokens.entry(class.token()).or_default() += 1;
        }
        (groups, tokens)
    }

    /// The lines of the public block.
    pub fn render(&self) -> Vec<String> {
        let mut lines = self.settings.clone();
        lines.push(format!("draw.round: {}", self.round));
        lines.push(format!(
            "draw.earlier_versions: {}",
            if self.earlier_versions.is_empty() {
                "none".to_owned()
            } else {
                self.earlier_versions.join(", ")
            }
        ));
        if let Some(because) = &self.same_version_because {
            lines.push(format!("draw.same_version_because: {because}"));
        }
        lines.push(format!("draw.date: {}", self.drawn_date));
        lines.push(format!("draw.step: {}", self.step));
        lines.push(format!("draw.exhausted: {}", self.exhausted));
        lines.push(format!("screen.pool: {}", self.screen.pool));
        lines.push(format!("screen.screened: {}", self.screen.screened));
        for (name, n) in self.screen.skips() {
            lines.push(format!("screen.{name}: {n}"));
        }
        lines.push(format!("drawn.other_images.none: {}", self.other_images.0));
        lines.push(format!("drawn.other_images.some: {}", self.other_images.1));
        for (id, host, _, _) in &self.public {
            lines.push(format!("host.{id}: {}", host.name()));
        }
        lines.push(format!(
            "host.drawn: {}",
            self.drawn_host.map_or("none", HostClass::name)
        ));
        lines.push(self.headline());
        for band in BANDS {
            let n = self
                .classes
                .iter()
                .filter(|c| **c == Class::Green(band))
                .count();
            lines.push(format!("band.{}: {n}", band.name()));
        }
        let (groups, tokens) = self.class_counts();
        for (group, n) in groups {
            lines.push(format!("class.{group}: {n}"));
        }
        for (token, n) in tokens {
            lines.push(format!("subclass.{token}: {n}"));
        }
        lines.push(format!("records.superseded: {}", self.superseded));
        lines.push(format!("records.void_reruns: {}", self.void_reruns));
        for (id, _, class, verdict) in &self.public {
            lines.push(format!(
                "row.{id}: {}, 2026-12-09 verdict {}",
                class.token(),
                verdict.name()
            ));
        }
        lines
    }
}

/// What no public line may hold of a drawn row (ADR-078 D8): its URL, its
/// `owner/name` (and the one it was listed under, if renamed), a 7-hex prefix of its commit (every longer prefix holds
/// it) and its id; all matched ASCII case-insensitively.
pub struct Identity {
    needles: Vec<String>,
}

/// The shortest commit prefix the guard catches: git's own short form.
pub const COMMIT_PREFIX: usize = 7;

impl Identity {
    pub fn of(list: &List) -> Identity {
        let mut needles = Vec::new();
        for row in &list.rows {
            needles.push(row.url().to_ascii_lowercase());
            needles.push(format!("{}/{}", row.owner, row.name).to_ascii_lowercase());
            if let Some((owner, name)) = &row.listed {
                needles.push(format!("{owner}/{name}").to_ascii_lowercase());
            }
            needles.push(row.commit[..COMMIT_PREFIX].to_owned());
            needles.push(row.id.to_string());
        }
        Identity { needles }
    }

    /// Whether `line` holds a needle.
    pub fn named_in(&self, line: &str) -> bool {
        let line = line.to_ascii_lowercase();
        self.needles.iter().any(|n| line.contains(n.as_str()))
    }
}

/// The lines, if none holds a drawn row's identity or a secret (`secret`:
/// the token and the playbook's fragments); else how many do, and nothing
/// of them is printed.
pub fn guard(
    lines: Vec<String>,
    identity: &Identity,
    secret: &dyn Fn(&str) -> bool,
) -> Result<Vec<String>, usize> {
    let hits = lines
        .iter()
        .filter(|l| identity.named_in(l) || secret(l))
        .count();
    if hits == 0 { Ok(lines) } else { Err(hits) }
}
