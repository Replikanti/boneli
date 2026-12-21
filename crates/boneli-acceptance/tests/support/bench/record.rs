//! A row's record (#15, ADR-078 D7 and D8): one line of `rows.tsv` per
//! run of a row, holding only numbers, ids, hashes and enum names, with
//! no free-text field. The private block beside it holds the rest.

use std::fmt;

use boneli_domain::{BudgetDimension, GuardRule, JudgeRule, TrialStep};

use super::{DRAWN_ROWS, HostClass};

/// A row of the benchmark: the two public rows and the drawn `p01` to
/// `p18`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RowId {
    CalDiy,
    Documenso,
    /// 1 to [`DRAWN_ROWS`].
    Drawn(u8),
}

impl RowId {
    /// The id exactly as written: `cal-diy`, `documenso` or `p01` to
    /// `p18` (two digits, lowercase `p`).
    pub fn parse(text: &str) -> Option<RowId> {
        match text {
            "cal-diy" => return Some(RowId::CalDiy),
            "documenso" => return Some(RowId::Documenso),
            _ => {}
        }
        let digits = text.strip_prefix('p')?;
        if digits.len() != 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u8 = digits.parse().ok()?;
        (1..=DRAWN_ROWS as u8)
            .contains(&n)
            .then_some(RowId::Drawn(n))
    }

    pub fn is_public(self) -> bool {
        !matches!(self, RowId::Drawn(_))
    }
}

impl fmt::Display for RowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RowId::CalDiy => f.write_str("cal-diy"),
            RowId::Documenso => f.write_str("documenso"),
            RowId::Drawn(n) => write!(f, "p{n:02}"),
        }
    }
}

/// A green row's coverage band (ADR-078 D6): files with a passed case in
/// the check run over the commit's files by the default names of the
/// runners the adopted plans name. For reading only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Band {
    AtLeast90,
    From50To89,
    Under50,
    Unknown,
}

pub const BANDS: [Band; 4] = [
    Band::AtLeast90,
    Band::From50To89,
    Band::Under50,
    Band::Unknown,
];

impl Band {
    pub fn name(self) -> &'static str {
        match self {
            Band::AtLeast90 => "ge90",
            Band::From50To89 => "50-89",
            Band::Under50 => "under50",
            Band::Unknown => "unknown",
        }
    }
}

/// The last refused attempt of an exhausted build: its trial step or its
/// judge rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LastRefusal {
    Step(TrialStep),
    Rule(JudgeRule),
}

pub const STEPS: [TrialStep; 6] = [
    TrialStep::Check,
    TrialStep::Prepare,
    TrialStep::Open,
    TrialStep::Integrity,
    TrialStep::Baseline,
    TrialStep::Planted,
];

pub const RULES: [JudgeRule; 16] = [
    JudgeRule::Repeat,
    JudgeRule::Integrity,
    JudgeRule::BaselineSurfaces,
    JudgeRule::BaselineSeesUnhandled,
    JudgeRule::SingleSurfaces,
    JudgeRule::Routing,
    JudgeRule::Counted,
    // J11, the guard pod's rules (ADR-105).
    JudgeRule::Guard(GuardRule::Control),
    JudgeRule::Guard(GuardRule::Todo),
    JudgeRule::Guard(GuardRule::Worker),
    JudgeRule::Guard(GuardRule::Crawler),
    JudgeRule::Guard(GuardRule::Crash),
    JudgeRule::Guard(GuardRule::Idle),
    JudgeRule::Guard(GuardRule::Late),
    JudgeRule::Guard(GuardRule::Restart),
    JudgeRule::Guard(GuardRule::Link),
];

impl LastRefusal {
    pub fn name(self) -> &'static str {
        match self {
            LastRefusal::Step(TrialStep::Check) => "check",
            LastRefusal::Step(TrialStep::Prepare) => "prepare",
            LastRefusal::Step(TrialStep::Open) => "open",
            LastRefusal::Step(TrialStep::Integrity) => "integrity",
            LastRefusal::Step(TrialStep::Baseline) => "baseline",
            LastRefusal::Step(TrialStep::Planted) => "planted",
            LastRefusal::Rule(JudgeRule::Repeat) => "j1",
            LastRefusal::Rule(JudgeRule::Integrity) => "j2",
            LastRefusal::Rule(JudgeRule::BaselineSurfaces) => "j3",
            LastRefusal::Rule(JudgeRule::BaselineSeesUnhandled) => "j4",
            LastRefusal::Rule(JudgeRule::SingleSurfaces) => "j5",
            LastRefusal::Rule(JudgeRule::Routing) => "j6",
            LastRefusal::Rule(JudgeRule::Counted) => "j7",
            LastRefusal::Rule(JudgeRule::Guard(rule)) => match rule {
                GuardRule::Control => "j11-control",
                GuardRule::Todo => "j11-todo",
                GuardRule::Worker => "j11-worker",
                GuardRule::Crawler => "j11-crawler",
                GuardRule::Crash => "j11-crash",
                GuardRule::Idle => "j11-idle",
                GuardRule::Late => "j11-late",
                GuardRule::Restart => "j11-restart",
                GuardRule::Link => "j11-link",
            },
        }
    }

    /// Every value, in [`STEPS`] then [`RULES`] order.
    pub fn all() -> Vec<LastRefusal> {
        STEPS
            .iter()
            .map(|s| LastRefusal::Step(*s))
            .chain(RULES.iter().map(|r| LastRefusal::Rule(*r)))
            .collect()
    }

    fn parse(text: &str) -> Option<LastRefusal> {
        LastRefusal::all().into_iter().find(|l| l.name() == text)
    }
}

/// How the agent's job failed (ADR-078 D6), by the result's `subtype`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JobEnd {
    /// `error_max_turns`.
    TurnLimit,
    /// `error_max_budget_usd`.
    CostCap,
    /// The claude exec ran into the job's wall limit and was killed.
    Timeout,
    /// A pod `Sandbox` call of the job failed for the workload's reason
    /// (ADR-087): the claude exec's output passed `output_bytes`, the
    /// job's own commands passed a limit of its pod, or a file the job was
    /// to leave is missing.
    Pod,
    Other,
}

pub const JOB_ENDS: [JobEnd; 5] = [
    JobEnd::TurnLimit,
    JobEnd::CostCap,
    JobEnd::Timeout,
    JobEnd::Pod,
    JobEnd::Other,
];

impl JobEnd {
    pub fn name(self) -> &'static str {
        match self {
            JobEnd::TurnLimit => "turn-limit",
            JobEnd::CostCap => "cost-cap",
            JobEnd::Timeout => "timeout",
            JobEnd::Pod => "pod",
            JobEnd::Other => "other",
        }
    }
}

/// Why a row is void (ADR-078 D6): it counts neither as green nor as a
/// failure and runs once more after the other rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VoidKind {
    /// The hand configuration was not `Ready`, or its check run was red.
    Host,
    /// The agent's job reached claude and failed before an answered
    /// turn, inside its wall and output limits: a usage limit or an
    /// outage.
    Api,
    /// A port call failed in its adapter during the build or the check
    /// run, an agent job failed before the claude exec, or the build
    /// ended in an error.
    Port,
    /// The commit could not be fetched.
    Fetch,
}

pub const VOIDS: [VoidKind; 4] = [
    VoidKind::Host,
    VoidKind::Api,
    VoidKind::Port,
    VoidKind::Fetch,
];

impl VoidKind {
    pub fn name(self) -> &'static str {
        match self {
            VoidKind::Host => "host",
            VoidKind::Api => "api",
            VoidKind::Port => "port",
            VoidKind::Fetch => "fetch",
        }
    }
}

/// A row's class (ADR-078 D6): a closed set, one per record, published by
/// count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// `Ready` with origin `Agent`, judged, and its check run green.
    Green(Band),
    /// `Ready`, judged, and its check run not green.
    ReadyCheckRed,
    Question,
    /// Every attempt refused; the last one's step or rule (`None` when the
    /// log could not be replayed) and whether its egress refused a host.
    Exhausted {
        last: Option<LastRefusal>,
        egress_refused: bool,
    },
    AgentJob(JobEnd),
    /// The builder failed the job with no failed adapter call.
    BuilderLimit,
    OverBudget(BudgetDimension),
    /// The commit's snapshot does not fit the agent's pod under the row
    /// policy's pod maxima (`pod::agent_pod_limits`): no build ran.
    TooLarge,
    Void(VoidKind),
    /// A `Ready` whose events do not show the judge: never expected.
    Defect,
}

impl Class {
    /// The class's group, the first part of its token.
    pub fn group(self) -> &'static str {
        match self {
            Class::Green(_) => "green",
            Class::ReadyCheckRed => "ready-check-red",
            Class::Question => "question",
            Class::Exhausted { .. } => "exhausted",
            Class::AgentJob(_) => "agent-job",
            Class::BuilderLimit => "builder-limit",
            Class::OverBudget(_) => "over-budget",
            Class::TooLarge => "too-large",
            Class::Void(_) => "void",
            Class::Defect => "defect",
        }
    }

    /// The token in a record: the group, then its sub-class after dots.
    pub fn token(self) -> String {
        let group = self.group();
        match self {
            Class::Green(band) => format!("{group}.{}", band.name()),
            Class::Exhausted {
                last,
                egress_refused,
            } => format!(
                "{group}.{}{}",
                last.map_or("unknown", LastRefusal::name),
                if egress_refused { ".egress" } else { "" }
            ),
            Class::AgentJob(end) => format!("{group}.{}", end.name()),
            Class::OverBudget(BudgetDimension::Cost) => format!("{group}.cost"),
            Class::OverBudget(BudgetDimension::Duration) => format!("{group}.duration"),
            Class::Void(kind) => format!("{group}.{}", kind.name()),
            Class::ReadyCheckRed
            | Class::Question
            | Class::BuilderLimit
            | Class::TooLarge
            | Class::Defect => group.to_owned(),
        }
    }

    /// The class of a token; `None` for anything [`Class::token`] does not
    /// write.
    pub fn parse(token: &str) -> Option<Class> {
        let (group, sub) = match token.split_once('.') {
            Some((g, s)) => (g, Some(s)),
            None => (token, None),
        };
        let class = match (group, sub) {
            ("green", Some(s)) => Class::Green(BANDS.into_iter().find(|b| b.name() == s)?),
            ("ready-check-red", None) => Class::ReadyCheckRed,
            ("question", None) => Class::Question,
            ("exhausted", Some(s)) => {
                let (last, egress_refused) = match s.strip_suffix(".egress") {
                    Some(l) => (l, true),
                    None => (s, false),
                };
                let last = match last {
                    "unknown" => None,
                    other => Some(LastRefusal::parse(other)?),
                };
                Class::Exhausted {
                    last,
                    egress_refused,
                }
            }
            ("agent-job", Some(s)) => {
                Class::AgentJob(JOB_ENDS.into_iter().find(|e| e.name() == s)?)
            }
            ("builder-limit", None) => Class::BuilderLimit,
            ("over-budget", Some("cost")) => Class::OverBudget(BudgetDimension::Cost),
            ("over-budget", Some("duration")) => Class::OverBudget(BudgetDimension::Duration),
            ("too-large", None) => Class::TooLarge,
            ("void", Some(s)) => Class::Void(VOIDS.into_iter().find(|v| v.name() == s)?),
            ("defect", None) => Class::Defect,
            _ => return None,
        };
        // One spelling per class: what parses must render back the same.
        (class.token() == token).then_some(class)
    }

    pub fn is_void(self) -> bool {
        matches!(self, Class::Void(_))
    }
}

/// A public row's verdict by the rules of 2026-12-09 on #15 (ADR-078 D6);
/// `None` for a drawn row and for a void public row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    None,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::Fail => "fail",
            Verdict::None => "none",
        }
    }

    fn parse(text: &str) -> Option<Verdict> {
        [Verdict::Pass, Verdict::Fail, Verdict::None]
            .into_iter()
            .find(|v| v.name() == text)
    }
}

/// One run of one row (ADR-078 D8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The round of the run (ADR-078 D3, D9), from 1.
    pub round: u32,
    pub row: RowId,
    /// The run's number for this row, from 1.
    pub run: u32,
    /// [`super::AgentSettings::hash`].
    pub agent: String,
    /// [`super::HostSettings::hash`].
    pub host: String,
    pub host_class: HostClass,
    pub class: Class,
    /// Whether a clock may have ended the row (ADR-078 D5).
    pub clock_bound: bool,
    pub verdict: Verdict,
    /// Trials the agent build ran.
    pub attempts: u64,
    /// The agent build's charged cost.
    pub cost_micro_usd: u64,
    /// The agent build's own duration, as its log charges it.
    pub duration_ms: u64,
    /// The row's wall time, fetch to record.
    pub wall_ms: u64,
    /// The commit's files by the runners' default names.
    pub test_files: u64,
    /// Files with a passed case in the check run that are among those the
    /// band counts.
    pub covered_files: u64,
    /// The sum of each suite's lowest pass count of a `Ready` build.
    pub lowest_sum: u64,
}

/// The columns of a record line.
const COLUMNS: usize = 16;

impl Record {
    /// The record as one line of `rows.tsv`, with its newline.
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.round,
            self.row,
            self.run,
            self.agent,
            self.host,
            self.host_class.name(),
            self.class.token(),
            self.clock_bound,
            self.verdict.name(),
            self.attempts,
            self.cost_micro_usd,
            self.duration_ms,
            self.wall_ms,
            self.test_files,
            self.covered_files,
            self.lowest_sum
        )
    }

    /// A line without its newline.
    fn parse(line: &str) -> Result<Record, &'static str> {
        if line.contains('\r') {
            return Err("holds a carriage return");
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != COLUMNS {
            return Err("has the wrong number of columns");
        }
        let hash = |s: &str| {
            (s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .then(|| s.to_owned())
        };
        let number = |s: &str| -> Result<u64, &'static str> {
            if s.is_empty()
                || !s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() > 1 && s.starts_with('0'))
            {
                return Err("has a column that is no number");
            }
            s.parse().map_err(|_| "has a number out of range")
        };
        let record = Record {
            round: u32::try_from(number(cols[0])?).map_err(|_| "has a round out of range")?,
            row: RowId::parse(cols[1]).ok_or("names no row")?,
            run: u32::try_from(number(cols[2])?).map_err(|_| "has a run number out of range")?,
            agent: hash(cols[3]).ok_or("has no agent hash")?,
            host: hash(cols[4]).ok_or("has no host hash")?,
            host_class: HostClass::parse(cols[5]).ok_or("names no host class")?,
            class: Class::parse(cols[6]).ok_or("names no class")?,
            clock_bound: match cols[7] {
                "true" => true,
                "false" => false,
                _ => return Err("has no clock_bound boolean"),
            },
            verdict: Verdict::parse(cols[8]).ok_or("names no verdict")?,
            attempts: number(cols[9])?,
            cost_micro_usd: number(cols[10])?,
            duration_ms: number(cols[11])?,
            wall_ms: number(cols[12])?,
            test_files: number(cols[13])?,
            covered_files: number(cols[14])?,
            lowest_sum: number(cols[15])?,
        };
        if record.round == 0 {
            return Err("has round 0");
        }
        if record.run == 0 {
            return Err("has run number 0");
        }
        Ok(record)
    }
}

/// Why `rows.tsv` was refused: the line (1-based) and the rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordError {
    pub line: usize,
    pub why: &'static str,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {} {}", self.line, self.why)
    }
}

/// Every record of `rows.tsv`. Every line must end in a newline: a last
/// line without one is a torn write and is refused, never guessed.
pub fn parse_records(bytes: &[u8]) -> Result<Vec<Record>, RecordError> {
    let text = std::str::from_utf8(bytes).map_err(|e| RecordError {
        line: 1 + bytes[..e.valid_up_to()]
            .iter()
            .filter(|b| **b == b'\n')
            .count(),
        why: "is not UTF-8",
    })?;
    let mut out = Vec::new();
    let mut rest = text;
    let mut line = 0;
    while !rest.is_empty() {
        line += 1;
        let Some((one, after)) = rest.split_once('\n') else {
            return Err(RecordError {
                line,
                why: "has no newline: a torn write",
            });
        };
        out.push(Record::parse(one).map_err(|why| RecordError { line, why })?);
        rest = after;
    }
    Ok(out)
}
