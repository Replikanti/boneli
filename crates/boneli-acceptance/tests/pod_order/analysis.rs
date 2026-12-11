//! The pod-order measurement's pure side (#285, ADR-076 D3 and D4): the
//! rows the chain writes and their TSV form, the running median that sets
//! each cycle's thresholds, the exact tests and bounds, and the summary
//! that pools a run's shards into one report per cell.
//!
//! Every rule here was fixed before any run (ADR-076): the statistic is an
//! exact one-sided McNemar test of the cycles where Q1 fails and Q2 passes
//! (b) against the reverse (c), Holm's procedure over the four components
//! at α = 0.05 per cell, and a cell is refused when 50 × void cycles >
//! measured cycles. These tests run in every `cargo test`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::probe::{COMPONENTS, Component, Outcome, decimal};

/// The family-wise level of Holm's procedure per cell (ADR-076, D3).
pub(crate) const ALPHA: f64 = 0.05;

/// The one-sided 95 % normal quantile of the Wilson bound.
pub(crate) const Z_95: f64 = 1.6449;

/// A cell is refused when `VOID_CAP` × void cycles > measured cycles: at
/// most 2 % of the cycles may drop out (ADR-076, D3).
pub(crate) const VOID_CAP: u64 = 50;

/// The components the planted control must move. `read` is left out of
/// the rule, not because a burner cannot move it (it did on every
/// control run, ADR-076 D3), but because `read` is there for the page
/// cache, a cause the burner does not plant: a hit there would show the
/// harness sees CPU contention through file reads, not that it sees the
/// cause `read` stands for.
const CONTROL_COMPONENTS: [usize; 3] = [0, 1, 3];

/// The design of ADR-076 D4: measured cycles per Cal.diy cell (in the
/// shards of [`CAL_DIY_SHARDS`]) and per fixture cell (one shard of 480),
/// and the warm-up cycles of every shard.
pub(crate) const CAL_DIY_MEASURED: u64 = 120;
/// See [`CAL_DIY_MEASURED`].
pub(crate) const FIXTURE_MEASURED: u64 = 480;
/// See [`CAL_DIY_MEASURED`].
pub(crate) const DESIGN_WARMUP: u32 = 4;

/// The shard counts of a full Cal.diy cell in `pod-order.yml` with two
/// and with three probe pods (ADR-075, D6): each the smallest of
/// [`SHARD_SPLITS`] whose shard fits the job, by [`shard_split`] at the
/// cycle times of [`CYCLE_TENTHS`].
#[cfg(test)]
pub(crate) const CAL_DIY_SHARDS: [u32; 2] = [5, 6];

/// The minutes per Cal.diy cycle, in tenths, with two and with three
/// probe pods (ADR-075, D6): the slowest shard's 8.1 min per cycle in
/// run 48720801035 (ADR-076, D4) plus the largest time the checks added
/// to an `open` in `replica-acceptance`, 171.4 s on arm64 rounded up to
/// 2.9 min (ADR-075, D5), and 1.1 min more for Q3.
#[cfg(test)]
pub(crate) const CYCLE_TENTHS: [u32; 2] = [110, 121];

/// The shard counts that divide [`CAL_DIY_MEASURED`] into whole shards.
#[cfg(test)]
const SHARD_SPLITS: [u32; 9] = [5, 6, 8, 10, 12, 15, 20, 24, 30];

/// The smallest shard count whose shard, (120 / s + W) cycles of
/// `tenths` / 10 min each plus 20 min of setup, fits the job's 330 min
/// (`timeout-minutes`, under GitHub's 360); `None` when none does.
#[cfg(test)]
pub(crate) fn shard_split(tenths: u32) -> Option<u32> {
    SHARD_SPLITS.into_iter().find(|s| {
        let cycles = CAL_DIY_MEASURED as u32 / s + DESIGN_WARMUP;
        cycles * tenths + 200 <= 3_300
    })
}

/// A pod of the chain: B, or the probe pod Q1, Q2 or Q3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Pod {
    B,
    Q(u8),
}

impl Pod {
    pub(crate) fn name(self) -> String {
        match self {
            Pod::B => "B".to_owned(),
            Pod::Q(k) => format!("Q{k}"),
        }
    }

    fn parse(text: &str) -> Option<Pod> {
        match text {
            "B" => Some(Pod::B),
            "Q1" => Some(Pod::Q(1)),
            "Q2" => Some(Pod::Q(2)),
            "Q3" => Some(Pod::Q(3)),
            _ => None,
        }
    }
}

/// A run of a pod, by the gate's run names (ADR-065 D7, ADR-074).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Run {
    Baseline,
    Excluded(u32),
    File,
    Again,
}

impl Run {
    pub(crate) fn name(self) -> String {
        match self {
            Run::Baseline => "verify-baseline".to_owned(),
            Run::Excluded(i) => format!("verify-excluded-{i}"),
            Run::File => "verify-file".to_owned(),
            Run::Again => "verify-file-again".to_owned(),
        }
    }

    fn parse(text: &str) -> Option<Run> {
        match text {
            "verify-baseline" => Some(Run::Baseline),
            "verify-file" => Some(Run::File),
            "verify-file-again" => Some(Run::Again),
            t => {
                let i = decimal(t.strip_prefix("verify-excluded-")?)?;
                Some(Run::Excluded(u32::try_from(i).ok()?))
            }
        }
    }
}

/// The host signals of a row, by name; `None` where the host has none.
pub(crate) const SIGNALS: [&str; 11] = [
    "dirty_kb",
    "writeback_kb",
    "cached_kb",
    "available_kb",
    "psi_cpu_us",
    "psi_io_us",
    "psi_memory_us",
    "steal",
    "iowait",
    "load1_centi",
    "freq_khz",
];

/// Of [`SIGNALS`], the counters, which the summary reads as the growth from
/// a pod's open to its close; the others are levels at the open.
const COUNTERS: [usize; 5] = [4, 5, 6, 7, 8];

pub(crate) type Signals = [Option<u64>; 11];

/// The host signals from the texts of `/proc/meminfo`, the `some` lines of
/// `/proc/pressure/{cpu,io,memory}`, `/proc/stat`, `/proc/loadavg` and
/// the `scaling_cur_freq` values; whatever is absent or unreadable is
/// `None`.
pub(crate) fn signals_from(
    meminfo: Option<&str>,
    pressure: [Option<&str>; 3],
    stat: Option<&str>,
    loadavg: Option<&str>,
    freqs: &[u64],
) -> Signals {
    let mem = |key: &str| {
        meminfo?
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .and_then(|v| decimal(v.trim().strip_suffix(" kB")?))
    };
    let psi = |text: Option<&str>| {
        text?
            .lines()
            .find(|l| l.starts_with("some "))?
            .split(' ')
            .find_map(|w| decimal(w.strip_prefix("total=")?))
    };
    let cpu: Option<Vec<&str>> = stat
        .and_then(|s| s.lines().next())
        .and_then(|l| l.strip_prefix("cpu "))
        .map(|l| l.split_whitespace().collect());
    let field = |i: usize| cpu.as_ref().and_then(|f| decimal(f.get(i)?));
    // `1.05` as 105: two decimals, as the kernel prints them.
    let load1 = loadavg
        .and_then(|l| l.split(' ').next())
        .and_then(|v| v.split_once('.'))
        .and_then(|(i, f)| {
            let hundredths = (f.len() == 2 && f.bytes().all(|b| b.is_ascii_digit()))
                .then(|| f.parse::<u64>().ok())??;
            Some(decimal(i)? * 100 + hundredths)
        });
    let freq = (!freqs.is_empty()).then(|| freqs.iter().sum::<u64>() / freqs.len() as u64);
    [
        mem("Dirty"),
        mem("Writeback"),
        mem("Cached"),
        mem("MemAvailable"),
        psi(pressure[0]),
        psi(pressure[1]),
        psi(pressure[2]),
        field(7),
        field(4),
        load1,
        freq,
    ]
}

/// One run attempt of the chain: one TSV row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Row {
    /// `<replica>-<arch>`: `cal-diy-x86_64`, `fixture-arm64`, `control-arm64`.
    pub cell: String,
    pub shard: String,
    pub cycle: u32,
    /// Whether the cycle is past the warm-up.
    pub measured: bool,
    pub pod: Pod,
    pub run: Run,
    /// When the run began (or, for a run never started, when that was
    /// known), in ns since the chain began.
    pub started_ns: u64,
    /// Why the run is void; `None` for a run that counts.
    pub void: Option<String>,
    /// The pod's `Git::snapshot`, `open` and this run's `test`, in ms.
    pub snapshot_ms: Option<u64>,
    pub open_ms: Option<u64>,
    pub test_ms: Option<u64>,
    /// Whether a B run's report was green.
    pub green: Option<bool>,
    /// A probe run's four components.
    pub components: Option<[Component; 4]>,
    pub at_open: Signals,
    pub at_close: Signals,
}

/// The TSV header, also the column list.
pub(crate) fn columns() -> Vec<String> {
    let mut out: Vec<String> = [
        "cell",
        "shard",
        "cycle",
        "measured",
        "pod",
        "run",
        "started_ns",
        "status",
        "reason",
        "snapshot_ms",
        "open_ms",
        "test_ms",
        "green",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for c in COMPONENTS {
        for part in ["value", "threshold", "outcome"] {
            out.push(format!("{c}_{part}"));
        }
    }
    for when in ["open", "close"] {
        for s in SIGNALS {
            out.push(format!("{when}_{s}"));
        }
    }
    out
}

/// A void reason as a row keeps it: control characters but tab, line feed
/// and carriage return become spaces, and an empty reason or `-` (the
/// mark of no value) is named.
pub(crate) fn void_reason(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\t' | '\n' | '\r') {
                ' '
            } else {
                c
            }
        })
        .collect();
    if clean.is_empty() || clean == "-" {
        "(no reason given)".to_owned()
    } else {
        clean
    }
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn unescape(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c.is_control() {
            return None;
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            '\\' => '\\',
            't' => '\t',
            'n' => '\n',
            'r' => '\r',
            _ => return None,
        });
    }
    Some(out)
}

fn opt(v: Option<u64>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

/// One row as a TSV line, with its line end.
pub(crate) fn render(row: &Row) -> String {
    let mut f: Vec<String> = vec![
        row.cell.clone(),
        row.shard.clone(),
        row.cycle.to_string(),
        if row.measured { "1" } else { "0" }.to_owned(),
        row.pod.name(),
        row.run.name(),
        row.started_ns.to_string(),
        if row.void.is_some() { "void" } else { "ok" }.to_owned(),
        row.void.as_deref().map_or_else(|| "-".to_owned(), escape),
        opt(row.snapshot_ms),
        opt(row.open_ms),
        opt(row.test_ms),
        match row.green {
            Some(true) => "1",
            Some(false) => "0",
            None => "-",
        }
        .to_owned(),
    ];
    for i in 0..4 {
        match &row.components {
            Some(c) => {
                f.push(c[i].value.to_string());
                f.push(
                    c[i].threshold
                        .map_or_else(|| "none".to_owned(), |t| t.to_string()),
                );
                f.push(
                    match c[i].outcome {
                        Outcome::Pass => "pass",
                        Outcome::Fail => "fail",
                    }
                    .to_owned(),
                );
            }
            None => f.extend(["-", "-", "-"].map(str::to_owned)),
        }
    }
    for s in row.at_open.iter().chain(row.at_close.iter()) {
        f.push(opt(*s));
    }
    let mut line = f.join("\t");
    line.push('\n');
    line
}

/// The header line, with its line end.
pub(crate) fn header() -> String {
    let mut line = columns().join("\t");
    line.push('\n');
    line
}

fn name_ok(text: &str, max: usize, underscore: bool) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || (underscore && b == b'_')
        })
}

/// A shard name: `[a-z0-9-]{1,32}`.
pub(crate) fn shard_ok(text: &str) -> bool {
    name_ok(text, 32, false)
}

/// The rows of one TSV file, each line checked strictly; `label` names
/// the file in every refusal.
pub(crate) fn parse(label: &str, text: &str) -> Result<Vec<Row>, String> {
    if text.starts_with('\u{feff}') {
        return Err(format!("{label}:1: a byte order mark"));
    }
    if let Some(at) = text.find('\r') {
        let line = text[..at].matches('\n').count() + 1;
        return Err(format!("{label}:{line}: a carriage return (CRLF)"));
    }
    let Some(body) = text.strip_suffix('\n') else {
        return Err(format!("{label}: no line end after the last line"));
    };
    let mut lines = body.split('\n');
    if lines.next() != Some(header().trim_end_matches('\n')) {
        return Err(format!("{label}:1: not the header of this harness"));
    }
    let width = columns().len();
    let mut rows = Vec::new();
    for (i, line) in lines.enumerate() {
        let at = i + 2;
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != width {
            return Err(format!(
                "{label}:{at}: {} column(s), not {width}",
                fields.len()
            ));
        }
        rows.push(parse_row(&fields).map_err(|why| format!("{label}:{at}: {why}"))?);
    }
    Ok(rows)
}

fn parse_row(f: &[&str]) -> Result<Row, String> {
    let num = |i: usize| {
        decimal(f[i]).ok_or_else(|| format!("{}: not a decimal: {:?}", columns()[i], f[i]))
    };
    let maybe = |i: usize| -> Result<Option<u64>, String> {
        if f[i] == "-" {
            Ok(None)
        } else {
            num(i).map(Some)
        }
    };
    if !name_ok(f[0], 64, true) {
        return Err(format!("cell: {:?}", f[0]));
    }
    if !shard_ok(f[1]) {
        return Err(format!("shard: {:?}", f[1]));
    }
    let cycle = u32::try_from(num(2)?).map_err(|_| "cycle: above u32".to_owned())?;
    let measured = match f[3] {
        "0" => false,
        "1" => true,
        v => return Err(format!("measured: {v:?}")),
    };
    let pod = Pod::parse(f[4]).ok_or_else(|| format!("pod: {:?}", f[4]))?;
    let run = Run::parse(f[5]).ok_or_else(|| format!("run: {:?}", f[5]))?;
    let started_ns = num(6)?;
    let void = match (f[7], f[8]) {
        ("ok", "-") => None,
        ("void", r) if r != "-" && !r.is_empty() => {
            Some(unescape(r).ok_or_else(|| format!("reason: {r:?}"))?)
        }
        (s, r) => return Err(format!("status {s:?} with reason {r:?}")),
    };
    let green = match f[12] {
        "-" => None,
        "0" => Some(false),
        "1" => Some(true),
        v => return Err(format!("green: {v:?}")),
    };
    let parts = &f[13..25];
    let components = if parts.iter().all(|p| *p == "-") {
        None
    } else {
        let mut out = Vec::new();
        for (c, part) in parts.chunks(3).enumerate() {
            let value = decimal(part[0])
                .ok_or_else(|| format!("{}_value: {:?}", COMPONENTS[c], part[0]))?;
            let threshold = match part[1] {
                "none" => None,
                t => Some(decimal(t).ok_or_else(|| format!("{}_threshold: {t:?}", COMPONENTS[c]))?),
            };
            let outcome = match part[2] {
                "pass" => Outcome::Pass,
                "fail" => Outcome::Fail,
                o => return Err(format!("{}_outcome: {o:?}", COMPONENTS[c])),
            };
            out.push(Component {
                value,
                threshold,
                outcome,
            });
        }
        Some([out[0], out[1], out[2], out[3]])
    };
    let mut signals = [None; 22];
    for (n, s) in signals.iter_mut().enumerate() {
        *s = maybe(25 + n)?;
    }
    let probe = matches!(pod, Pod::Q(_));
    if probe != matches!(run, Run::File | Run::Again) {
        return Err(format!("run {} in pod {}", run.name(), pod.name()));
    }
    let ok = void.is_none();
    if components.is_some() != (probe && ok) {
        return Err("components only on a probe run that counts".to_owned());
    }
    if green.is_some() != (!probe && ok) {
        return Err("green only on a B run that counts".to_owned());
    }
    Ok(Row {
        cell: f[0].to_owned(),
        shard: f[1].to_owned(),
        cycle,
        measured,
        pod,
        run,
        started_ns,
        void,
        snapshot_ms: maybe(9)?,
        open_ms: maybe(10)?,
        test_ms: maybe(11)?,
        green,
        components,
        at_open: signals[..11].try_into().expect("11 signals"),
        at_close: signals[11..].try_into().expect("11 signals"),
    })
}

// ------------------------------------------------------------ thresholds

/// The lower middle value: the ⌈m/2⌉-th smallest of m values.
pub(crate) fn lower_middle(values: &[u64]) -> Option<u64> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted.get(sorted.len().checked_sub(1)? / 2).copied()
}

/// The running median of ADR-076 D1: cycle i ≥ W gets, per component, the
/// lower middle value of the first runs of every probe pod of cycles
/// 0..i−1; the warm-up cycles get none.
pub(crate) struct Thresholds {
    warmup: u32,
    seen: [Vec<u64>; 4],
}

impl Thresholds {
    pub(crate) fn new(warmup: u32) -> Thresholds {
        Thresholds {
            warmup,
            seen: Default::default(),
        }
    }

    /// Cycle `cycle`'s thresholds, from what was recorded before it.
    pub(crate) fn for_cycle(&self, cycle: u32) -> [Option<u64>; 4] {
        if cycle < self.warmup {
            return [None; 4];
        }
        [0, 1, 2, 3].map(|c| lower_middle(&self.seen[c]))
    }

    /// One probe pod's first run that counts.
    pub(crate) fn record(&mut self, components: &[Component; 4]) {
        for (seen, c) in self.seen.iter_mut().zip(components) {
            seen.push(c.value);
        }
    }
}

/// Whether a component's outcome is the one its value and threshold
/// give: a pass at or below the threshold or with none, a fail above it.
pub(crate) fn consistent(c: &Component) -> bool {
    match (c.outcome, c.threshold) {
        (Outcome::Pass, None) => true,
        (Outcome::Pass, Some(t)) => c.value <= t,
        (Outcome::Fail, Some(t)) => c.value > t,
        (Outcome::Fail, None) => false,
    }
}

// ------------------------------------------------------------ statistics

/// P(X ≥ k) for X ~ Bin(n, 1/2), exactly, summed in log space so that
/// 2^−480 stays a positive number.
pub(crate) fn binomial_tail(k: u64, n: u64) -> f64 {
    if k == 0 {
        return 1.0;
    }
    if k > n {
        return 0.0;
    }
    let ln = |v: u64| (v as f64).ln();
    // ln C(n, k), then each next term by the ratio (n − j) / (j + 1).
    let mut term: f64 = (1..=k).map(|i| ln(n - k + i) - ln(i)).sum();
    let mut terms = vec![term];
    for j in k..n {
        term += ln(n - j) - ln(j + 1);
        terms.push(term);
    }
    let max = terms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let sum: f64 = terms.iter().map(|t| (t - max).exp()).sum();
    (max + sum.ln() - n as f64 * std::f64::consts::LN_2)
        .exp()
        .min(1.0)
}

/// The exact one-sided McNemar test: P(X ≥ b), X ~ Bin(b + c, 1/2); 1
/// when no cycle is discordant.
pub(crate) fn mcnemar(b: u64, c: u64) -> f64 {
    binomial_tail(b, b + c)
}

/// Holm's step-down procedure at `alpha` over four p values: the k-th
/// smallest (ties in component order) is rejected while it is at most
/// alpha / (4 − k), inclusive, and testing stops at the first that is not.
pub(crate) fn holm(p: [f64; 4], alpha: f64) -> [bool; 4] {
    let mut order = [0, 1, 2, 3];
    order.sort_by(|a, b| p[*a].total_cmp(&p[*b]).then(a.cmp(b)));
    let mut out = [false; 4];
    for (k, i) in order.iter().enumerate() {
        if p[*i] <= alpha / (4 - k) as f64 {
            out[*i] = true;
        } else {
            break;
        }
    }
    out
}

/// The one-sided upper Wilson bound of a rate of `k` in `n` at `z`.
pub(crate) fn wilson_upper(k: u64, n: u64, z: f64) -> f64 {
    if n == 0 || k >= n {
        return 1.0;
    }
    let (k, n) = (k as f64, n as f64);
    let p = k / n;
    let z2 = z * z;
    let centre = p + z2 / (2.0 * n);
    let spread = z * (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt();
    ((centre + spread) / (1.0 + z2 / n)).min(1.0)
}

/// An exact sign test of pairs (first, second): how many have the first
/// larger, how many the second, how many tie, and the one-sided p of
/// "the first is larger", ties dropped.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Sign {
    pub larger: u64,
    pub smaller: u64,
    pub ties: u64,
    pub p: f64,
}

pub(crate) fn sign_test(pairs: &[(u64, u64)]) -> Sign {
    let larger = pairs.iter().filter(|(a, b)| a > b).count() as u64;
    let smaller = pairs.iter().filter(|(a, b)| a < b).count() as u64;
    let ties = pairs.len() as u64 - larger - smaller;
    Sign {
        larger,
        smaller,
        ties,
        p: binomial_tail(larger, larger + smaller),
    }
}

/// Whether a cell's voids stay within the cap: 50 × voids ≤ measured.
pub(crate) fn void_cap_ok(voids: u64, measured: u64) -> bool {
    VOID_CAP * voids <= measured
}

/// The rows of one shard: per cycle, K probe pods of two runs each, and
/// B's baseline and one run per excluded file.
pub(crate) fn expected_rows(cycles: u64, probes: u64, excluded: u64) -> u64 {
    cycles * (2 * probes + 1 + excluded)
}

// ---------------------------------------------------------- environment

/// A chain's settings, from `BONELI_POD_ORDER_*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    pub cycles: u32,
    pub warmup: u32,
    pub probes: u8,
    pub shard: String,
    pub out: String,
    /// The excluded files the configuration must have, if given.
    pub excluded: Option<u32>,
}

fn count(name: &str, value: Option<String>, default: Option<u32>) -> Result<u32, String> {
    let Some(value) = value else {
        return default.ok_or_else(|| format!("{name} is not set"));
    };
    decimal(&value)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| *v > 0)
        .ok_or_else(|| format!("{name}: {value:?} is no count of 1 or more in ASCII digits"))
}

/// The settings by the lookup `get`; a missing or malformed value names
/// its variable.
pub(crate) fn settings(get: impl Fn(&str) -> Option<String>) -> Result<Settings, String> {
    let cycles = count(
        "BONELI_POD_ORDER_CYCLES",
        get("BONELI_POD_ORDER_CYCLES"),
        None,
    )?;
    let warmup = count(
        "BONELI_POD_ORDER_WARMUP",
        get("BONELI_POD_ORDER_WARMUP"),
        Some(4),
    )?;
    if cycles <= warmup {
        return Err(format!(
            "BONELI_POD_ORDER_CYCLES: {cycles} cycles leave none past BONELI_POD_ORDER_WARMUP \
             {warmup}"
        ));
    }
    let probes = match get("BONELI_POD_ORDER_PROBES").as_deref() {
        None | Some("2") => 2,
        Some("3") => 3,
        Some(v) => return Err(format!("BONELI_POD_ORDER_PROBES: {v:?} is not 2 or 3")),
    };
    let shard = get("BONELI_POD_ORDER_SHARD")
        .ok_or_else(|| "BONELI_POD_ORDER_SHARD is not set".to_owned())?;
    if !shard_ok(&shard) {
        return Err(format!(
            "BONELI_POD_ORDER_SHARD: {shard:?} is not [a-z0-9-]{{1,32}}"
        ));
    }
    let out = get("BONELI_POD_ORDER_OUT")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "BONELI_POD_ORDER_OUT is not set".to_owned())?;
    let excluded = get("BONELI_POD_ORDER_EXCLUDED")
        .map(|v| {
            decimal(&v)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| {
                    format!("BONELI_POD_ORDER_EXCLUDED: {v:?} is no count in ASCII digits")
                })
        })
        .transpose()?;
    Ok(Settings {
        cycles,
        warmup,
        probes,
        shard,
        out,
        excluded,
    })
}

/// One expected shard of a run: `cell/shard=rows`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Expect {
    pub cell: String,
    pub shard: String,
    pub rows: u64,
}

/// `BONELI_POD_ORDER_EXPECT`: entries `cell/shard=rows`, separated by
/// commas or white space, each shard once.
pub(crate) fn parse_expect(text: &str) -> Result<Vec<Expect>, String> {
    let mut out: Vec<Expect> = Vec::new();
    for entry in text.split([',', ' ', '\n', '\t']).filter(|e| !e.is_empty()) {
        let bad = || format!("BONELI_POD_ORDER_EXPECT: {entry:?} is not cell/shard=rows");
        let (key, rows) = entry.split_once('=').ok_or_else(bad)?;
        let (cell, shard) = key.split_once('/').ok_or_else(bad)?;
        let rows = decimal(rows).filter(|r| *r > 0).ok_or_else(bad)?;
        if !name_ok(cell, 64, true) || !shard_ok(shard) {
            return Err(bad());
        }
        if out.iter().any(|e| e.cell == cell && e.shard == shard) {
            return Err(format!("BONELI_POD_ORDER_EXPECT: {cell}/{shard} twice"));
        }
        out.push(Expect {
            cell: cell.to_owned(),
            shard: shard.to_owned(),
            rows,
        });
    }
    if out.is_empty() {
        return Err("BONELI_POD_ORDER_EXPECT lists no shard".to_owned());
    }
    Ok(out)
}

/// What the summary decides: a verdict per cell on the cells a
/// [`Design`] requires, or only the shape of every shard and the control
/// (a smoke run, or a run of some shards again).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Judge {
    Cells(Design),
    Shape,
}

/// The cells a verdict needs (ADR-076, D4): a summary under
/// [`Judge::Cells`] that has other cells, other sizes or other warm-ups
/// fails and gives no verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Design {
    /// The probe pods per cycle of every cell.
    probes: u8,
    /// Every cell of the design with its measured cycles. Empty only in
    /// this module's unit tests, where any cell of any size passes.
    cells: Vec<(String, u64)>,
    /// Every design cell must be present: the decision run (K = 2). The
    /// replication run (K = 3) runs the cells that hit, each at its size.
    all: bool,
    /// The warm-up cycles of every shard.
    warmup: Option<u32>,
}

impl Design {
    /// ADR-076 D4's design with `probes` probe pods per cycle: Cal.diy
    /// and the fixture on both legs, every cell at its size, W = 4; all
    /// four cells with 2 probe pods, the cells that hit with 3.
    pub(crate) fn adr_076(probes: u8) -> Design {
        let mut cells = Vec::new();
        for arch in ["x86_64", "arm64"] {
            cells.push((format!("cal-diy-{arch}"), CAL_DIY_MEASURED));
            cells.push((format!("fixture-{arch}"), FIXTURE_MEASURED));
        }
        Design {
            probes,
            cells,
            all: probes == 2,
            warmup: Some(DESIGN_WARMUP),
        }
    }

    /// Why the run is not this design, if it is not: `cells` are the
    /// cells that are not controls, each with its shards' shapes.
    fn misfits(&self, cells: &[(&Cell, Vec<&Shape>)]) -> Vec<String> {
        let mut out = Vec::new();
        if cells.is_empty() {
            out.push("no cell to judge".to_owned());
        }
        for (cell, shapes) in cells {
            if cell.probes != self.probes {
                out.push(format!(
                    "cell {}: {} probe pods per cycle, the design has {}",
                    cell.name, cell.probes, self.probes
                ));
            }
            if let Some(w) = self.warmup
                && let Some(s) = shapes.iter().find(|s| s.warmup != w)
            {
                out.push(format!(
                    "cell {}: shard {} has {} warm-up cycles, the design {w}",
                    cell.name, s.shard, s.warmup
                ));
            }
            if self.cells.is_empty() {
                continue;
            }
            match self.cells.iter().find(|(name, _)| *name == cell.name) {
                None => out.push(format!("cell {}: not a cell of the design", cell.name)),
                Some((_, size)) if cell.measured != *size => out.push(format!(
                    "cell {}: {} measured cycles, the design {size}",
                    cell.name, cell.measured
                )),
                Some(_) => {}
            }
        }
        if self.all {
            for (name, _) in &self.cells {
                if !cells.iter().any(|(c, _)| &c.name == name) {
                    out.push(format!("cell {name}: missing, the design needs it"));
                }
            }
        }
        out
    }
}

// --------------------------------------------------------------- summary

/// The shape of one shard, once its rows passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Shape {
    cell: String,
    shard: String,
    probes: u8,
    excluded: u32,
    warmup: u32,
    rows: u64,
}

/// Every check of one shard's rows: one cell and shard, no duplicate, the
/// chain's order with time never going back, every cycle of the same
/// pods and runs, the warm-up first, each threshold the running median's
/// and each outcome consistent with its value.
fn check_shard(label: &str, rows: &[Row]) -> Result<Shape, String> {
    let first = rows.first().ok_or_else(|| format!("{label}: no row"))?;
    let key = |r: &Row| (r.cycle, r.pod, r.run);
    let mut seen = BTreeSet::new();
    for r in rows {
        if r.cell != first.cell || r.shard != first.shard {
            return Err(format!(
                "{label}: rows of {}/{} and {}/{}",
                first.cell, first.shard, r.cell, r.shard
            ));
        }
        if !seen.insert(key(r)) {
            return Err(format!(
                "{label}: cycle {} pod {} run {} twice (a duplicate row)",
                r.cycle,
                r.pod.name(),
                r.run.name()
            ));
        }
    }
    for pair in rows.windows(2) {
        if key(&pair[1]) <= key(&pair[0]) || pair[1].started_ns < pair[0].started_ns {
            return Err(format!(
                "{label}: cycle {} pod {} run {} out of order",
                pair[1].cycle,
                pair[1].pod.name(),
                pair[1].run.name()
            ));
        }
    }
    let mut cycles: BTreeMap<u32, Vec<&Row>> = BTreeMap::new();
    for r in rows {
        cycles.entry(r.cycle).or_default().push(r);
    }
    let layout = |rs: &[&Row]| rs.iter().map(|r| (r.pod, r.run)).collect::<Vec<_>>();
    let zero = cycles
        .get(&0)
        .ok_or_else(|| format!("{label}: no cycle 0"))?;
    let want = layout(zero);
    let excluded = want
        .iter()
        .filter(|(_, r)| matches!(r, Run::Excluded(_)))
        .count();
    let probes = want.iter().filter(|(_, r)| *r == Run::File).count();
    let mut expected = vec![(Pod::B, Run::Baseline)];
    expected.extend((0..excluded).map(|i| (Pod::B, Run::Excluded(i as u32))));
    for q in 1..=probes {
        expected.extend([(Pod::Q(q as u8), Run::File), (Pod::Q(q as u8), Run::Again)]);
    }
    if !(2..=3).contains(&probes) || want != expected {
        return Err(format!(
            "{label}: cycle 0 is not B then 2 or 3 probe pods: {want:?}"
        ));
    }
    let mut thresholds: Option<Thresholds> = None;
    let mut warm = true;
    for (n, (cycle, rs)) in cycles.iter().enumerate() {
        if *cycle as usize != n {
            return Err(format!("{label}: cycle {n} is missing"));
        }
        if layout(rs) != want {
            return Err(format!(
                "{label}: cycle {cycle} has other pods or runs than cycle 0"
            ));
        }
        let measured = rs[0].measured;
        if rs.iter().any(|r| r.measured != measured) || (measured && *cycle == 0) {
            return Err(format!("{label}: cycle {cycle} is measured in part"));
        }
        if !measured && !warm {
            return Err(format!(
                "{label}: cycle {cycle} is warm-up after a measured one"
            ));
        }
        if measured && warm {
            warm = false;
            let mut t = Thresholds::new(*cycle);
            // The warm-up cycles' first runs, in order.
            for r in rows
                .iter()
                .filter(|r| r.cycle < *cycle && r.run == Run::File)
            {
                if let Some(c) = &r.components {
                    t.record(c);
                }
            }
            thresholds = Some(t);
        }
        let want_t = thresholds
            .as_ref()
            .map_or([None; 4], |t| t.for_cycle(*cycle));
        for r in rs {
            let Some(c) = &r.components else { continue };
            for (i, comp) in c.iter().enumerate() {
                if comp.threshold != want_t[i] {
                    return Err(format!(
                        "{label}: cycle {cycle} pod {} {}: threshold {:?}, the running median \
                         gives {:?}",
                        r.pod.name(),
                        COMPONENTS[i],
                        comp.threshold,
                        want_t[i]
                    ));
                }
                if !consistent(comp) {
                    return Err(format!(
                        "{label}: cycle {cycle} pod {} run {} {}: {:?} at {} us under {:?} is \
                         inconsistent",
                        r.pod.name(),
                        r.run.name(),
                        COMPONENTS[i],
                        comp.outcome,
                        comp.value,
                        comp.threshold
                    ));
                }
            }
        }
        if let Some(t) = thresholds.as_mut() {
            for r in rs.iter().filter(|r| r.run == Run::File) {
                if let Some(c) = &r.components {
                    t.record(c);
                }
            }
        }
    }
    Ok(Shape {
        cell: first.cell.clone(),
        shard: first.shard.clone(),
        probes: probes as u8,
        excluded: excluded as u32,
        warmup: cycles.values().filter(|rs| !rs[0].measured).count() as u32,
        rows: rows.len() as u64,
    })
}

/// One comparison of two probe positions over a cell's measured cycles
/// that count: b (the first fails, the second passes) and c (the
/// reverse) per component.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Discordant {
    pub b: [u64; 4],
    pub c: [u64; 4],
    pub n: u64,
}

impl Discordant {
    pub(crate) fn p(&self) -> [f64; 4] {
        [0, 1, 2, 3].map(|i| mcnemar(self.b[i], self.c[i]))
    }

    pub(crate) fn reverse_p(&self) -> [f64; 4] {
        [0, 1, 2, 3].map(|i| mcnemar(self.c[i], self.b[i]))
    }

    /// Holm's rejections in the direction b > c.
    pub(crate) fn hits(&self) -> [bool; 4] {
        let rejected = holm(self.p(), ALPHA);
        [0, 1, 2, 3].map(|i| rejected[i] && self.b[i] > self.c[i])
    }

    /// Holm's rejections in the direction c > b, its own family: Q2
    /// against Q3 must show none in either direction (ADR-076, D5).
    pub(crate) fn reverse_hits(&self) -> [bool; 4] {
        let rejected = holm(self.reverse_p(), ALPHA);
        [0, 1, 2, 3].map(|i| rejected[i] && self.c[i] > self.b[i])
    }
}

/// A cell's report.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Cell {
    pub name: String,
    pub probes: u8,
    pub shards: usize,
    /// Measured cycles, void ones included.
    pub measured: u64,
    /// Measured cycles with a void row.
    pub voids: u64,
    /// Void rows by position (B, Q1, Q2, Q3).
    pub void_rows: [u64; 4],
    /// Q1 against Q2, first runs: the decision.
    pub first: Discordant,
    /// Q1 against Q2, second runs.
    pub second: Discordant,
    /// Q2 against Q3, first runs, with three probe pods.
    pub later: Option<Discordant>,
    /// Sign tests, Q1 against Q2 over every cycle that counts (warm-up
    /// included): the four components' first-run values, `open_ms`, and
    /// the first run's `test_ms`.
    pub signs: Vec<(String, Sign)>,
    /// Host signals by position: levels at the open, counters from open
    /// to close, mean over the cycles that count.
    pub host: Vec<(String, [Option<f64>; 4])>,
}

fn pod_index(pod: Pod) -> usize {
    match pod {
        Pod::B => 0,
        Pod::Q(k) => usize::from(k),
    }
}

/// The first row of `pod` in one cycle.
fn first_row<'a>(cycle: &BTreeMap<(Pod, Run), &'a Row>, pod: Pod) -> &'a Row {
    cycle
        .iter()
        .find(|(k, _)| k.0 == pod)
        .map(|(_, r)| *r)
        .expect("every pod has a row")
}

fn analyze(name: &str, probes: u8, shards: &[&[Row]]) -> Cell {
    // Every cycle of every shard, its rows by (pod, run).
    let cycles: Vec<BTreeMap<(Pod, Run), &Row>> = shards
        .iter()
        .flat_map(|rows| {
            let mut by: BTreeMap<u32, BTreeMap<(Pod, Run), &Row>> = BTreeMap::new();
            for r in *rows {
                by.entry(r.cycle).or_default().insert((r.pod, r.run), r);
            }
            by.into_values()
        })
        .collect();
    let mut void_rows = [0; 4];
    for cycle in &cycles {
        for r in cycle.values().filter(|r| r.void.is_some()) {
            void_rows[pod_index(r.pod)] += 1;
        }
    }
    let counts = |c: &&BTreeMap<(Pod, Run), &Row>| c.values().all(|r| r.void.is_none());
    let measured: Vec<&BTreeMap<(Pod, Run), &Row>> = cycles
        .iter()
        .filter(|c| c.values().next().is_some_and(|r| r.measured))
        .collect();
    let voids = measured.iter().filter(|c| !counts(c)).count() as u64;
    let usable: Vec<_> = measured.iter().filter(|c| counts(c)).collect();
    let outcome = |c: &BTreeMap<(Pod, Run), &Row>, q: u8, run: Run, i: usize| {
        c[&(Pod::Q(q), run)]
            .components
            .as_ref()
            .map(|cs| cs[i].outcome)
            .expect("a probe run that counts")
    };
    let discordant = |x: u8, y: u8, run: Run| {
        let mut d = Discordant {
            b: [0; 4],
            c: [0; 4],
            n: usable.len() as u64,
        };
        for cycle in &usable {
            for i in 0..4 {
                match (outcome(cycle, x, run, i), outcome(cycle, y, run, i)) {
                    (Outcome::Fail, Outcome::Pass) => d.b[i] += 1,
                    (Outcome::Pass, Outcome::Fail) => d.c[i] += 1,
                    _ => {}
                }
            }
        }
        d
    };
    let all: Vec<_> = cycles.iter().filter(|c| counts(c)).collect();
    let mut signs = Vec::new();
    for (i, comp) in COMPONENTS.iter().enumerate() {
        let pairs: Vec<(u64, u64)> = all
            .iter()
            .map(|c| {
                let v = |q| {
                    c[&(Pod::Q(q), Run::File)]
                        .components
                        .as_ref()
                        .map_or(0, |cs| cs[i].value)
                };
                (v(1), v(2))
            })
            .collect();
        signs.push(((*comp).to_owned(), sign_test(&pairs)));
    }
    for (what, pick) in [
        ("open_ms", (|r: &Row| r.open_ms) as fn(&Row) -> Option<u64>),
        ("test_ms", |r: &Row| r.test_ms),
    ] {
        let pairs: Vec<(u64, u64)> = all
            .iter()
            .filter_map(|c| {
                Some((
                    pick(c[&(Pod::Q(1), Run::File)])?,
                    pick(c[&(Pod::Q(2), Run::File)])?,
                ))
            })
            .collect();
        signs.push((what.to_owned(), sign_test(&pairs)));
    }
    let mut host = Vec::new();
    for (s, signal) in SIGNALS.iter().enumerate() {
        let counter = COUNTERS.contains(&s);
        let mut means = [None; 4];
        for (slot, pod) in [Pod::B, Pod::Q(1), Pod::Q(2), Pod::Q(3)].iter().enumerate() {
            if *pod != Pod::B && pod_index(*pod) > usize::from(probes) {
                continue;
            }
            let values: Vec<f64> = all
                .iter()
                .filter_map(|c| {
                    let r = first_row(c, *pod);
                    if counter {
                        Some(r.at_close[s]?.checked_sub(r.at_open[s]?)? as f64)
                    } else {
                        r.at_open[s].map(|v| v as f64)
                    }
                })
                .collect();
            if !values.is_empty() {
                means[slot] = Some(values.iter().sum::<f64>() / values.len() as f64);
            }
        }
        let label = if counter {
            format!("{signal} (open to close)")
        } else {
            format!("{signal} (at open)")
        };
        host.push((label, means));
    }
    Cell {
        name: name.to_owned(),
        probes,
        shards: shards.len(),
        measured: measured.len() as u64,
        voids,
        void_rows,
        first: discordant(1, 2, Run::File),
        second: discordant(1, 2, Run::Again),
        later: (probes == 3).then(|| discordant(2, 3, Run::File)),
        signs,
        host,
    }
}

/// One judged cell's verdict: with two probe pods the hits of Q1 against
/// Q2; with three, whether Q1 against Q2 replicates (one-sided p ≤ 0.05,
/// b > c) and whether Q2 and Q3 differ in either direction (ADR-076, D5).
fn verdict_line(cell: &Cell) -> String {
    let named = |set: [bool; 4]| -> Vec<&str> {
        (0..4).filter(|i| set[*i]).map(|i| COMPONENTS[i]).collect()
    };
    let Some(later) = &cell.later else {
        let hits = named(cell.first.hits());
        return if hits.is_empty() {
            "no hit".to_owned()
        } else {
            format!("HIT on {}", hits.join(", "))
        };
    };
    let p = cell.first.p();
    let replicates =
        named([0, 1, 2, 3].map(|i| p[i] <= ALPHA && cell.first.b[i] > cell.first.c[i]));
    let (q2_more, q3_more) = (named(later.hits()), named(later.reverse_hits()));
    format!(
        "Q1 against Q2 at one-sided p <= 0.05 with b > c on {}; Q2 against Q3: {}",
        if replicates.is_empty() {
            "none".to_owned()
        } else {
            replicates.join(", ")
        },
        if q2_more.is_empty() && q3_more.is_empty() {
            "no Holm hit in either direction".to_owned()
        } else {
            format!(
                "they differ (Q2 fails more on [{}], Q3 fails more on [{}])",
                q2_more.join(", "),
                q3_more.join(", ")
            )
        }
    )
}

/// Each shard's discordant counts on the first runs, descriptive: a shard
/// run again leaves a trace in the report (ADR-076, D3).
fn render_shards(out: &mut String, name: &str, probes: u8, parts: &[&(Shape, &[Row])]) {
    let _ = writeln!(
        out,
        "\nQ1 against Q2 by shard, first runs, b/c, descriptive\n\n\
         | shard | measured | void | cpu | timer | read | spawn |\n|---|---|---|---|---|---|---|"
    );
    for (shape, rows) in parts {
        let one = analyze(name, probes, &[rows]);
        let bc: Vec<String> = (0..4)
            .map(|i| format!("{}/{}", one.first.b[i], one.first.c[i]))
            .collect();
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            shape.shard,
            one.measured,
            one.voids,
            bc.join(" | ")
        );
    }
}

/// The summary of a run: every table, and every reason the run fails.
pub(crate) struct Summary {
    pub text: String,
    pub failures: Vec<String>,
    pub cells: Vec<Cell>,
}

/// One comparison's table; `both` judges the direction c > b too, as its
/// own Holm family (Q2 against Q3).
fn table(out: &mut String, title: &str, d: &Discordant, verdict: bool, both: bool) {
    let hits = d.hits();
    let reverse = d.reverse_hits();
    let rejected = holm(d.p(), ALPHA);
    let _ = writeln!(out, "\n{title} ({} cycles that count)\n", d.n);
    let _ = writeln!(
        out,
        "| component | b | c | p (b > c) | p (c > b) | Holm | b/n upper (95 %) | gate bound |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---|---|---|");
    for i in 0..4 {
        let upper = wilson_upper(d.b[i], d.n, Z_95);
        let holm_text = match (verdict, hits[i], rejected[i]) {
            (false, _, _) => "-",
            (true, true, _) if both => "HIT (b > c)",
            (true, true, _) => "HIT",
            (true, false, _) if both && reverse[i] => "HIT (c > b)",
            (true, false, true) => "rejected, b <= c",
            (true, false, false) => "no",
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {:.3e} | {:.3e} | {holm_text} | {upper:.4} | {:.4} |",
            COMPONENTS[i],
            d.b[i],
            d.c[i],
            d.p()[i],
            d.reverse_p()[i],
            upper * upper
        );
    }
}

fn render_cell(out: &mut String, cell: &Cell, verdict: bool) {
    let _ = writeln!(
        out,
        "\n## {}\n\n{} shard(s), {} probe pods per cycle, {} measured cycles, {} void \
         (void rows B/Q1/Q2/Q3: {:?})",
        cell.name, cell.shards, cell.probes, cell.measured, cell.voids, cell.void_rows
    );
    table(
        out,
        "Q1 against Q2, first runs (the decision)",
        &cell.first,
        verdict,
        false,
    );
    table(
        out,
        "Q1 against Q2, second runs (reported)",
        &cell.second,
        false,
        false,
    );
    if let Some(later) = &cell.later {
        table(
            out,
            "Q2 against Q3, first runs (Holm in each direction)",
            later,
            verdict,
            true,
        );
        let _ = writeln!(
            out,
            "\nReplication of Q1 against Q2, one-sided p at 0.05 without Holm: {}",
            COMPONENTS
                .iter()
                .zip(cell.first.p())
                .map(|(c, p)| format!(
                    "{c} {p:.3e}{}",
                    if p <= ALPHA {
                        " (replicates if it hit before)"
                    } else {
                        ""
                    }
                ))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let _ = writeln!(
        out,
        "\nSign tests, Q1 against Q2, every cycle that counts (warm-up included), descriptive\n\n\
         | measure | Q1 larger | Q2 larger | ties | p (Q1 larger) |\n|---|---|---|---|---|"
    );
    for (what, s) in &cell.signs {
        let _ = writeln!(
            out,
            "| {what} | {} | {} | {} | {:.3e} |",
            s.larger, s.smaller, s.ties, s.p
        );
    }
    let _ = writeln!(
        out,
        "\nHost signals by position, mean over the cycles that count, descriptive\n\n\
         | signal | B | Q1 | Q2 | Q3 |\n|---|---|---|---|---|"
    );
    for (what, means) in &cell.host {
        let shown: Vec<String> = means
            .iter()
            .map(|m| m.map_or_else(|| "-".to_owned(), |m| format!("{m:.1}")))
            .collect();
        let _ = writeln!(out, "| {what} | {} |", shown.join(" | "));
    }
}

/// The run's summary: every shard checked and matched against `expect`,
/// shards pooled per cell, every cell's tables, and the failures: a
/// missing, short or malformed shard, a cell with no measured cycle or
/// past the void cap, an inconsistent outcome, and a control that shows
/// no hit (or, under [`Judge::Cells`], a leg without a control).
pub(crate) fn summarize(files: &[(String, Vec<Row>)], expect: &[Expect], judge: &Judge) -> Summary {
    let mut failures = Vec::new();
    let mut shapes: BTreeMap<(String, String), (Shape, &[Row])> = BTreeMap::new();
    for (label, rows) in files {
        match check_shard(label, rows) {
            Ok(shape) => {
                let key = (shape.cell.clone(), shape.shard.clone());
                match shapes.entry(key) {
                    std::collections::btree_map::Entry::Occupied(e) => {
                        let (cell, shard) = e.key();
                        failures.push(format!("{label}: {cell}/{shard} is in two files"));
                    }
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert((shape, rows.as_slice()));
                    }
                }
            }
            Err(why) => failures.push(why),
        }
    }
    for e in expect {
        match shapes.get(&(e.cell.clone(), e.shard.clone())) {
            None => failures.push(format!("{}/{}: the shard is missing", e.cell, e.shard)),
            Some((shape, _)) if shape.rows != e.rows => failures.push(format!(
                "{}/{}: {} rows where {} are expected (a short or long shard)",
                e.cell, e.shard, shape.rows, e.rows
            )),
            Some(_) => {}
        }
    }
    for (cell, shard) in shapes.keys() {
        if !expect.iter().any(|e| &e.cell == cell && &e.shard == shard) {
            failures.push(format!("{cell}/{shard}: a shard nobody expected"));
        }
    }
    let mut by_cell: BTreeMap<&str, Vec<&(Shape, &[Row])>> = BTreeMap::new();
    for v in shapes.values() {
        by_cell.entry(v.0.cell.as_str()).or_default().push(v);
    }
    let mut text = format!(
        "# Pod order (ADR-076)\n\nJudged: {}\n",
        match judge {
            Judge::Cells(_) => "a verdict per cell",
            Judge::Shape => "the shape and the control only, no verdict on a cell",
        }
    );
    let verdict = matches!(judge, Judge::Cells(_));
    let mut cells = Vec::new();
    let mut shapes_of: Vec<Vec<&Shape>> = Vec::new();
    for (name, parts) in &by_cell {
        let (probes, excluded) = (parts[0].0.probes, parts[0].0.excluded);
        if parts
            .iter()
            .any(|p| p.0.probes != probes || p.0.excluded != excluded)
        {
            failures.push(format!("cell {name}: shards of different shapes"));
            continue;
        }
        let rows: Vec<&[Row]> = parts.iter().map(|p| p.1).collect();
        let cell = analyze(name, probes, &rows);
        let control = name.starts_with("control-");
        render_cell(&mut text, &cell, verdict || control);
        render_shards(&mut text, name, probes, parts);
        if cell.measured == 0 {
            failures.push(format!("cell {name}: no measured cycle"));
        } else if !void_cap_ok(cell.voids, cell.measured) {
            failures.push(format!(
                "cell {name}: {} void of {} measured cycles, over the cap of 1 in {VOID_CAP}",
                cell.voids, cell.measured
            ));
        }
        if control && !CONTROL_COMPONENTS.iter().any(|i| cell.first.hits()[*i]) {
            failures.push(format!(
                "cell {name}: the control shows no hit on cpu, timer or spawn; the harness \
                 cannot see a planted cause"
            ));
        }
        cells.push(cell);
        shapes_of.push(parts.iter().map(|p| &p.0).collect());
    }
    if let Judge::Cells(design) = judge {
        let judged: Vec<(&Cell, Vec<&Shape>)> = cells
            .iter()
            .zip(shapes_of)
            .filter(|(c, _)| !c.name.starts_with("control-"))
            .collect();
        for (cell, _) in &judged {
            let arch = cell.name.rsplit('-').next().unwrap_or_default();
            if !cells.iter().any(|c| c.name == format!("control-{arch}")) {
                failures.push(format!("cell {}: no control on its leg", cell.name));
            }
        }
        let misfits = design.misfits(&judged);
        let _ = writeln!(text, "\n## Verdict\n");
        if misfits.is_empty() {
            for (cell, _) in &judged {
                let _ = writeln!(text, "- {}: {}", cell.name, verdict_line(cell));
            }
        } else {
            let _ = writeln!(
                text,
                "None: the run is not the design of ADR-076 D4 (see the failures)."
            );
            failures.extend(misfits);
        }
    }
    if !failures.is_empty() {
        let _ = writeln!(text, "\n## Failures\n");
        for f in &failures {
            let _ = writeln!(text, "- {f}");
        }
    }
    Summary {
        text,
        failures,
        cells,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comp(value: u64, threshold: Option<u64>) -> Component {
        let outcome = match threshold {
            Some(t) if value > t => Outcome::Fail,
            _ => Outcome::Pass,
        };
        Component {
            value,
            threshold,
            outcome,
        }
    }

    /// A shard as the chain writes it: `values(cycle, q, run)` gives a
    /// probe run's four values, and each outcome follows the running
    /// median as the probe would; `void(cycle, pod)` voids a pod.
    fn shard(
        cell: &str,
        name: &str,
        cycles: u32,
        warmup: u32,
        probes: u8,
        values: &dyn Fn(u32, u8, Run) -> [u64; 4],
        void: &dyn Fn(u32, Pod) -> bool,
    ) -> Vec<Row> {
        let mut rows = Vec::new();
        let mut t = Thresholds::new(warmup);
        let mut ns = 0;
        for cycle in 0..cycles {
            let th = t.for_cycle(cycle);
            let mut pods = vec![(Pod::B, vec![Run::Baseline, Run::Excluded(0)])];
            for q in 1..=probes {
                pods.push((Pod::Q(q), vec![Run::File, Run::Again]));
            }
            let mut firsts = Vec::new();
            for (pod, runs) in pods {
                for run in runs {
                    ns += 1;
                    let is_void = void(cycle, pod);
                    let components = match (pod, is_void) {
                        (Pod::Q(q), false) => {
                            let v = values(cycle, q, run);
                            Some([0, 1, 2, 3].map(|i| comp(v[i], th[i])))
                        }
                        _ => None,
                    };
                    if run == Run::File
                        && let Some(c) = components
                    {
                        firsts.push(c);
                    }
                    rows.push(Row {
                        cell: cell.to_owned(),
                        shard: name.to_owned(),
                        cycle,
                        measured: cycle >= warmup,
                        pod,
                        run,
                        started_ns: ns,
                        void: is_void.then(|| "open: refused".to_owned()),
                        snapshot_ms: Some(5),
                        open_ms: Some(1_000 + u64::from(cycle)),
                        test_ms: (!is_void).then_some(300),
                        green: (pod == Pod::B && !is_void).then_some(true),
                        components,
                        at_open: [Some(1); 11],
                        at_close: [Some(2); 11],
                    });
                }
            }
            for c in &firsts {
                t.record(c);
            }
        }
        rows
    }

    fn no_void(_: u32, _: Pod) -> bool {
        false
    }

    /// Q1 slow on every component, Q2 fast: b on every measured cycle.
    fn shifted(_: u32, q: u8, _: Run) -> [u64; 4] {
        if q == 1 { [1_000; 4] } else { [10; 4] }
    }

    /// Q1 fast, Q2 slow: the reverse shift.
    fn reversed(_: u32, q: u8, _: Run) -> [u64; 4] {
        if q == 1 { [10; 4] } else { [1_000; 4] }
    }

    fn flat(_: u32, _: u8, _: Run) -> [u64; 4] {
        [100; 4]
    }

    /// A verdict on any cell of any size with two probe pods.
    fn cells() -> Judge {
        Judge::Cells(Design {
            probes: 2,
            cells: Vec::new(),
            all: false,
            warmup: None,
        })
    }

    fn run_summary(files: Vec<(String, Vec<Row>)>, judge: Judge) -> Summary {
        let expect: Vec<Expect> = files
            .iter()
            .map(|(_, rows)| Expect {
                cell: rows[0].cell.clone(),
                shard: rows[0].shard.clone(),
                rows: rows.len() as u64,
            })
            .collect();
        summarize(&files, &expect, &judge)
    }

    fn control(values: &dyn Fn(u32, u8, Run) -> [u64; 4]) -> (String, Vec<Row>) {
        (
            "control.tsv".to_owned(),
            shard("control-x86_64", "c", 44, 4, 2, values, &no_void),
        )
    }

    #[test]
    fn mcnemar_known_answers() {
        let close = |a: f64, b: f64| ((a - b) / b).abs() < 1e-12;
        assert!(close(mcnemar(10, 0), 1.0 / 1024.0));
        assert!(close(mcnemar(9, 1), 11.0 / 1024.0));
        assert!(close(mcnemar(5, 5), 638.0 / 1024.0));
        let tiny = mcnemar(480, 0);
        assert!(tiny > 0.0 && tiny.is_finite());
        assert!(close(tiny, 2f64.powi(-480)), "{tiny:e}");
        assert!((tiny - 3.2e-145).abs() < 0.05e-145, "{tiny:e}");
    }

    #[test]
    fn no_discordant_cycle_is_no_hit() {
        assert_eq!(mcnemar(0, 0), 1.0);
        let s = run_summary(
            vec![
                (
                    "f.tsv".to_owned(),
                    shard("fixture-x86_64", "f", 10, 4, 2, &flat, &no_void),
                ),
                control(&shifted),
            ],
            cells(),
        );
        assert!(s.failures.is_empty(), "{:?}", s.failures);
        let cell = s
            .cells
            .iter()
            .find(|c| c.name == "fixture-x86_64")
            .expect("the cell");
        assert_eq!((cell.first.b, cell.first.c), ([0; 4], [0; 4]));
        assert_eq!(cell.first.hits(), [false; 4]);
        assert!(s.text.contains("- fixture-x86_64: no hit"), "{}", s.text);
    }

    #[test]
    fn one_cycle_is_counted() {
        // Cycles 0 and 1, warm-up 1: cycle 1 is the one measured cycle.
        let one = shard("fixture-x86_64", "f", 2, 1, 2, &shifted, &no_void);
        let s = run_summary(vec![("f.tsv".to_owned(), one), control(&shifted)], cells());
        let cell = s
            .cells
            .iter()
            .find(|c| c.name == "fixture-x86_64")
            .expect("the cell");
        assert_eq!(cell.measured, 1);
        assert_eq!(cell.first.b, [1; 4]);
        assert_eq!(cell.first.p(), [0.5; 4]);
        assert_eq!(cell.first.reverse_p(), [1.0; 4]);
        assert!(s.failures.is_empty(), "{:?}", s.failures);
    }

    #[test]
    fn reverse_shift_is_reported_not_a_hit() {
        let rows = shard("fixture-x86_64", "f", 44, 4, 2, &reversed, &no_void);
        let s = run_summary(vec![("f.tsv".to_owned(), rows), control(&shifted)], cells());
        let cell = s
            .cells
            .iter()
            .find(|c| c.name == "fixture-x86_64")
            .expect("the cell");
        assert_eq!((cell.first.b, cell.first.c), ([0; 4], [40; 4]));
        assert_eq!(cell.first.hits(), [false; 4]);
        assert!(cell.first.reverse_p()[0] < 1e-10);
        assert!(s.text.contains("- fixture-x86_64: no hit"));
        assert!(s.failures.is_empty(), "{:?}", s.failures);
    }

    #[test]
    fn holm_steps_are_inclusive_and_ordered() {
        assert_eq!(
            holm([0.0125, 1.0, 1.0, 1.0], ALPHA),
            [true, false, false, false]
        );
        assert_eq!(holm([0.0126, 0.0126, 0.0126, 0.0126], ALPHA), [false; 4]);
        // The second step is 0.05 / 3.
        assert_eq!(
            holm([0.001, 0.0166, 1.0, 1.0], ALPHA),
            [true, true, false, false]
        );
        assert_eq!(
            holm([0.001, 0.0167, 1.0, 1.0], ALPHA),
            [true, false, false, false]
        );
        // Equal p values keep the order cpu, timer, read, spawn: all four
        // at 0.0125 reject cpu at the first step, timer at the second
        // (0.0125 <= 0.01667), read at the third and spawn at the fourth.
        assert_eq!(holm([0.0125; 4], ALPHA), [true; 4]);
        // Testing stops at the first that is not rejected, even when a
        // later step's bound would take a larger p.
        assert_eq!(
            holm([0.02, 0.001, 0.04, 0.05], ALPHA),
            [false, true, false, false]
        );
        assert_eq!(
            holm([0.016, 0.001, 0.025, 0.05], ALPHA),
            [true, true, true, true]
        );
    }

    #[test]
    fn wilson_upper_known_answers() {
        let near = |a: f64, b: f64| (a - b).abs() < 5e-5;
        assert!(
            near(wilson_upper(0, 10, Z_95), 0.21294),
            "{}",
            wilson_upper(0, 10, Z_95)
        );
        assert!(
            near(wilson_upper(30, 120, Z_95), 0.32005),
            "{}",
            wilson_upper(30, 120, Z_95)
        );
        assert_eq!(wilson_upper(7, 7, Z_95), 1.0);
        assert_eq!(wilson_upper(0, 0, Z_95), 1.0);
    }

    #[test]
    fn threshold_is_the_lower_middle_value() {
        assert_eq!(lower_middle(&[8, 7, 6, 5, 4, 3, 2, 1]), Some(4));
        assert_eq!(lower_middle(&[3, 1, 2]), Some(2));
        assert_eq!(lower_middle(&[5]), Some(5));
        assert_eq!(lower_middle(&[]), None);
    }

    #[test]
    fn threshold_uses_earlier_cycles_only() {
        let mut t = Thresholds::new(4);
        for cycle in 0..4 {
            assert_eq!(t.for_cycle(cycle), [None; 4], "warm-up cycle {cycle}");
            // Two probe pods per cycle: 2 cycle + 1, 2 cycle + 2.
            for v in [2 * u64::from(cycle) + 1, 2 * u64::from(cycle) + 2] {
                t.record(&[comp(v, None); 4]);
            }
        }
        // Cycle 4 reads the 8 values of cycles 0-3, 1..8: 4.
        assert_eq!(t.for_cycle(4), [Some(4); 4]);
        // A value of cycle 4 itself is recorded only after the cycle: the
        // same threshold for both its probe pods.
        assert_eq!(t.for_cycle(4), [Some(4); 4]);
        t.record(&[comp(100, None); 4]);
        t.record(&[comp(100, None); 4]);
        assert_eq!(t.for_cycle(5), [Some(5); 4]);
    }

    #[test]
    fn value_equal_to_threshold_passes() {
        let c = comp(120, Some(120));
        assert_eq!(c.outcome, Outcome::Pass);
        assert!(consistent(&c));
        assert!(!consistent(&Component {
            outcome: Outcome::Fail,
            ..c
        }));
        assert!(consistent(&comp(121, Some(120))));
    }

    #[test]
    fn warm_up_cycles_have_no_outcome() {
        // Q1 slow only in the warm-up: the measured cycles are flat, so
        // nothing is discordant, but the sign test sees the warm-up.
        let warm = |cycle: u32, q: u8, _: Run| {
            if cycle < 4 && q == 1 {
                [1_000; 4]
            } else {
                [10; 4]
            }
        };
        let rows = shard("fixture-x86_64", "f", 8, 4, 2, &warm, &no_void);
        assert!(rows.iter().filter(|r| !r.measured).all(|r| {
            r.components
                .is_none_or(|c| c.iter().all(|c| c.threshold.is_none()))
        }));
        let s = run_summary(vec![("f.tsv".to_owned(), rows), control(&shifted)], cells());
        let cell = s
            .cells
            .iter()
            .find(|c| c.name == "fixture-x86_64")
            .expect("the cell");
        assert_eq!(cell.measured, 4);
        assert_eq!((cell.first.b, cell.first.c), ([0; 4], [0; 4]));
        assert_eq!(cell.signs[0].1.larger, 4, "the warm-up's values count");
    }

    #[test]
    fn void_cap_arithmetic() {
        assert!(void_cap_ok(2, 120));
        assert!(!void_cap_ok(3, 120));
        assert!(void_cap_ok(9, 480));
        assert!(!void_cap_ok(10, 480));
        assert!(!void_cap_ok(1, 40));
        assert!(void_cap_ok(0, 40));
        // In a summary: 3 void cycles of 40 measured refuse the cell, and
        // a void cycle drops out of both arms.
        let void = |cycle: u32, pod: Pod| matches!((cycle, pod), (10 | 20 | 30, Pod::Q(2)));
        let rows = shard("fixture-x86_64", "f", 44, 4, 2, &shifted, &void);
        let s = run_summary(vec![("f.tsv".to_owned(), rows), control(&shifted)], cells());
        let cell = s
            .cells
            .iter()
            .find(|c| c.name == "fixture-x86_64")
            .expect("the cell");
        assert_eq!((cell.voids, cell.measured, cell.first.n), (3, 40, 37));
        assert_eq!(cell.void_rows, [0, 0, 6, 0]);
        assert!(
            s.failures.iter().any(|f| f.contains("over the cap")),
            "{:?}",
            s.failures
        );
    }

    #[test]
    fn inconsistent_outcome_fails_the_summary() {
        let mut rows = shard("fixture-x86_64", "f", 8, 4, 2, &shifted, &no_void);
        let at = rows
            .iter()
            .position(|r| r.cycle == 5 && r.pod == Pod::Q(2) && r.run == Run::File)
            .expect("the row");
        let c = rows[at].components.as_mut().expect("components");
        assert_eq!(c[1].outcome, Outcome::Pass);
        c[1].outcome = Outcome::Fail;
        let s = run_summary(vec![("f.tsv".to_owned(), rows), control(&shifted)], cells());
        assert!(
            s.failures
                .iter()
                .any(|f| f.contains("inconsistent") && f.contains("timer")),
            "{:?}",
            s.failures
        );
    }

    fn sample() -> Row {
        let mut rows = shard("cal-diy-arm64", "s1", 5, 4, 2, &shifted, &no_void);
        let mut row = rows.swap_remove(26);
        row.at_open[10] = None;
        row.at_close[4] = None;
        row
    }

    #[test]
    fn row_round_trip() {
        let probe = sample();
        assert!(probe.components.is_some() && probe.measured);
        let warm = shard("cal-diy-arm64", "s1", 5, 4, 2, &shifted, &no_void).swap_remove(3);
        assert!(
            warm.components
                .expect("a probe run")
                .iter()
                .all(|c| c.threshold.is_none())
        );
        let void = Row {
            void: Some(void_reason(
                "test: a\ttab\nand a line\\ and \r and \u{7}bell",
            )),
            components: None,
            test_ms: None,
            ..probe.clone()
        };
        assert_eq!(
            void.void.as_deref(),
            Some("test: a\ttab\nand a line\\ and \r and  bell")
        );
        let b = shard("cal-diy-arm64", "s1", 1, 4, 2, &shifted, &no_void).remove(1);
        let mut text = header();
        for r in [&probe, &warm, &void, &b] {
            text.push_str(&render(r));
        }
        let back = parse("t.tsv", &text).expect("parses");
        assert_eq!(back, vec![probe, warm, void, b]);
        assert_eq!(void_reason(""), "(no reason given)");
        assert_eq!(void_reason("-"), "(no reason given)");
    }

    #[test]
    fn malformed_rows_are_refused() {
        let good = render(&sample());
        let fields: Vec<&str> = good.trim_end().split('\t').collect();
        let with_all = |over: &[(usize, &str)]| {
            let mut f = fields.clone();
            for (i, v) in over {
                f[*i] = v;
            }
            format!("{}\n", f.join("\t"))
        };
        let with = |i: usize, v: &str| with_all(&[(i, v)]);
        let cases: Vec<(&str, String, &str)> = vec![
            (
                "wrong column count",
                format!("{}\t-\n", good.trim_end()),
                ":2: 48 column(s)",
            ),
            (
                "a trailing tab",
                format!("{}\t\n", good.trim_end()),
                ":2: 48 column(s)",
            ),
            (
                "a missing column",
                format!("{}\n", fields[..46].join("\t")),
                ":2: 46 column(s)",
            ),
            ("CRLF", good.replace('\n', "\r\n"), ":2: a carriage return"),
            ("non-ASCII digits", with(6, "\u{661}2"), ":2: started_ns"),
            ("full-width digits", with(2, "\u{ff11}"), ":2: cycle"),
            (
                "an overflow",
                with(6, "18446744073709551616"),
                ":2: started_ns",
            ),
            ("a cycle above u32", with(2, "4294967296"), ":2: cycle"),
            ("a leading zero", with(9, "05"), ":2: snapshot_ms"),
            ("an unknown pod", with(4, "Q4"), ":2: pod"),
            ("an unknown outcome", with(15, "maybe"), ":2: cpu_outcome"),
            ("void without a reason", with(7, "void"), ":2: status"),
            (
                "a bad escape",
                with_all(&[(7, "void"), (8, "a\\x")]),
                ":2: reason",
            ),
            (
                "components on a B run",
                with(4, "B"),
                ":2: run verify-file in pod B",
            ),
            ("an empty field", with(9, ""), ":2: snapshot_ms"),
        ];
        for (what, row, want) in cases {
            let text = format!("{}{row}", header());
            let err = parse("t.tsv", &text).expect_err(what);
            assert!(
                err.starts_with("t.tsv") && err.contains(want),
                "{what}: {err}"
            );
        }
        let bom = format!("\u{feff}{}{good}", header());
        assert!(
            parse("t.tsv", &bom)
                .expect_err("a BOM")
                .contains(":1: a byte order mark")
        );
        let cut = format!("{}{}", header(), good.trim_end());
        assert!(
            parse("t.tsv", &cut)
                .expect_err("no line end")
                .contains("no line end")
        );
        let headless = good.clone();
        assert!(
            parse("t.tsv", &headless)
                .expect_err("no header")
                .contains(":1: not the header")
        );
        assert_eq!(parse("t.tsv", &header()).expect("only a header"), vec![]);
    }

    fn shape_failure(rows: Vec<Row>) -> Vec<String> {
        run_summary(vec![("f.tsv".to_owned(), rows), control(&shifted)], cells()).failures
    }

    #[test]
    fn duplicate_row_is_refused() {
        let mut rows = shard("fixture-x86_64", "f", 6, 4, 2, &shifted, &no_void);
        let copy = rows[8].clone();
        rows.insert(9, copy);
        let f = shape_failure(rows);
        assert!(
            f.iter().any(|f| f.contains("twice (a duplicate row)")),
            "{f:?}"
        );
    }

    #[test]
    fn rows_out_of_order_are_refused() {
        // Q1 before its cycle's B.
        let mut rows = shard("fixture-x86_64", "f", 6, 4, 2, &shifted, &no_void);
        rows[12..16].rotate_left(2);
        let f = shape_failure(rows);
        assert!(f.iter().any(|f| f.contains("out of order")), "{f:?}");
        // started_ns going back.
        let mut rows = shard("fixture-x86_64", "f", 6, 4, 2, &shifted, &no_void);
        rows[20].started_ns = 3;
        let f = shape_failure(rows);
        assert!(f.iter().any(|f| f.contains("out of order")), "{f:?}");
    }

    #[test]
    fn expected_rows_arithmetic() {
        assert_eq!(expected_rows(28, 2, 1), 168);
        assert_eq!(expected_rows(484, 2, 1), 2_904);
        assert_eq!(expected_rows(44, 2, 1), 264);
        assert_eq!(expected_rows(3, 2, 1), 18);
        assert_eq!(expected_rows(24, 3, 1), 192);
        assert_eq!(
            shard("fixture-x86_64", "f", 44, 4, 2, &flat, &no_void).len() as u64,
            expected_rows(44, 2, 1)
        );
    }

    #[test]
    fn short_shard_is_refused() {
        let rows = shard("cal-diy-x86_64", "s1", 28, 4, 2, &flat, &no_void);
        let expect = vec![
            Expect {
                cell: "cal-diy-x86_64".to_owned(),
                shard: "s1".to_owned(),
                rows: 168,
            },
            Expect {
                cell: "cal-diy-x86_64".to_owned(),
                shard: "s2".to_owned(),
                rows: 168,
            },
            Expect {
                cell: "control-x86_64".to_owned(),
                shard: "c".to_owned(),
                rows: 264,
            },
        ];
        let short = rows[..162].to_vec();
        let s = summarize(
            &[("s1.tsv".to_owned(), short), control(&shifted)],
            &expect,
            &cells(),
        );
        assert!(
            s.failures.iter().any(|f| f
                == "cal-diy-x86_64/s1: 162 rows where 168 are expected (a short or long shard)"),
            "{:?}",
            s.failures
        );
        assert!(
            s.failures
                .iter()
                .any(|f| f == "cal-diy-x86_64/s2: the shard is missing"),
            "{:?}",
            s.failures
        );
        let s = summarize(
            &[("s1.tsv".to_owned(), rows), control(&shifted)],
            &expect[..1],
            &cells(),
        );
        assert!(
            s.failures
                .iter()
                .any(|f| f.contains("control-x86_64/c: a shard nobody expected")),
            "{:?}",
            s.failures
        );
    }

    #[test]
    fn summary_refuses_an_empty_cell() {
        let mut rows = shard("fixture-x86_64", "f", 4, 4, 2, &flat, &no_void);
        assert!(rows.iter().all(|r| !r.measured));
        let s = run_summary(
            vec![("f.tsv".to_owned(), rows.clone()), control(&shifted)],
            cells(),
        );
        assert!(
            s.failures
                .iter()
                .any(|f| f == "cell fixture-x86_64: no measured cycle"),
            "{:?}",
            s.failures
        );
        rows.clear();
        let s = run_summary(vec![control(&shifted)], Judge::Shape);
        assert!(s.failures.is_empty(), "{:?}", s.failures);
        // A verdict needs a cell to judge.
        let s = run_summary(vec![control(&shifted)], cells());
        assert!(
            s.failures.iter().any(|f| f == "no cell to judge"),
            "{:?}",
            s.failures
        );
        let s = summarize(
            &[("f.tsv".to_owned(), rows), control(&shifted)],
            &parse_expect("fixture-x86_64/f=264 control-x86_64/c=264").expect("parses"),
            &cells(),
        );
        assert!(
            s.failures.iter().any(|f| f == "f.tsv: no row"),
            "{:?}",
            s.failures
        );
        assert!(
            s.failures
                .iter()
                .any(|f| f.contains("fixture-x86_64/f: the shard is missing")),
            "{:?}",
            s.failures
        );
    }

    #[test]
    fn sign_test_drops_ties() {
        let s = sign_test(&[(5, 5), (5, 5), (5, 5)]);
        assert_eq!((s.larger, s.smaller, s.ties, s.p), (0, 0, 3, 1.0));
        let s = sign_test(&[(6, 5), (6, 5), (5, 5), (4, 5)]);
        assert_eq!((s.larger, s.smaller, s.ties), (2, 1, 1));
        assert!((s.p - 0.5).abs() < 1e-12);
        assert_eq!(sign_test(&[]).p, 1.0);
    }

    #[test]
    fn env_parse_table() {
        let base = [
            ("BONELI_POD_ORDER_CYCLES", "12"),
            ("BONELI_POD_ORDER_SHARD", "s-1"),
            ("BONELI_POD_ORDER_OUT", "rows.tsv"),
        ];
        let with = |over: &[(&str, Option<&str>)]| {
            let mut vars: BTreeMap<String, String> = base
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            for (k, v) in over {
                match v {
                    Some(v) => vars.insert((*k).to_owned(), (*v).to_owned()),
                    None => vars.remove(*k),
                };
            }
            settings(|k| vars.get(k).cloned())
        };
        assert_eq!(
            with(&[]),
            Ok(Settings {
                cycles: 12,
                warmup: 4,
                probes: 2,
                shard: "s-1".to_owned(),
                out: "rows.tsv".to_owned(),
                excluded: None,
            })
        );
        let ok = with(&[
            ("BONELI_POD_ORDER_WARMUP", Some("1")),
            ("BONELI_POD_ORDER_PROBES", Some("3")),
            ("BONELI_POD_ORDER_EXCLUDED", Some("0")),
        ])
        .expect("valid");
        assert_eq!((ok.warmup, ok.probes, ok.excluded), (1, 3, Some(0)));
        let refused: [(&str, Option<&str>); 21] = [
            ("BONELI_POD_ORDER_CYCLES", None),
            ("BONELI_POD_ORDER_CYCLES", Some("")),
            ("BONELI_POD_ORDER_CYCLES", Some("0")),
            ("BONELI_POD_ORDER_CYCLES", Some("-1")),
            ("BONELI_POD_ORDER_CYCLES", Some(" 12")),
            ("BONELI_POD_ORDER_CYCLES", Some("12 ")),
            ("BONELI_POD_ORDER_CYCLES", Some("1e3")),
            ("BONELI_POD_ORDER_CYCLES", Some("\u{ff11}\u{ff12}")),
            ("BONELI_POD_ORDER_CYCLES", Some("4")),
            ("BONELI_POD_ORDER_CYCLES", Some("012")),
            ("BONELI_POD_ORDER_WARMUP", Some("0")),
            ("BONELI_POD_ORDER_PROBES", Some("1")),
            ("BONELI_POD_ORDER_PROBES", Some("4")),
            ("BONELI_POD_ORDER_SHARD", Some("s/1")),
            ("BONELI_POD_ORDER_SHARD", Some("S1")),
            ("BONELI_POD_ORDER_SHARD", None),
            (
                "BONELI_POD_ORDER_SHARD",
                Some("a-shard-name-of-thirty-three-byte"),
            ),
            ("BONELI_POD_ORDER_OUT", None),
            ("BONELI_POD_ORDER_EXCLUDED", Some("")),
            ("BONELI_POD_ORDER_EXCLUDED", Some("-1")),
            ("BONELI_POD_ORDER_EXCLUDED", Some("01")),
        ];
        for (name, value) in refused {
            let err = with(&[(name, value)]).expect_err(&format!("{name}={value:?}"));
            assert!(err.starts_with(name), "{name}={value:?}: {err}");
        }
        assert_eq!(
            parse_expect("a-x86_64/s1=168, b/c=2\nz/q=1")
                .expect("parses")
                .len(),
            3
        );
        for bad in [
            "",
            "a/s1",
            "a/s1=0",
            "a=1",
            "A/s1=1",
            "a/s1=1 a/s1=2",
            "a/s 1=1",
        ] {
            assert!(parse_expect(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn control_must_show_a_hit() {
        let s = run_summary(vec![control(&flat)], Judge::Shape);
        assert!(
            s.failures
                .iter()
                .any(|f| f.contains("the harness cannot see a planted cause")),
            "{:?}",
            s.failures
        );
        // A hit on `read` alone is no control: the burner cannot move it.
        let read_only = |_: u32, q: u8, _: Run| {
            if q == 1 {
                [100, 100, 1_000, 100]
            } else {
                [100, 100, 10, 100]
            }
        };
        let s = run_summary(vec![control(&read_only)], Judge::Shape);
        assert!(
            s.failures.iter().any(|f| f.contains("planted cause")),
            "{:?}",
            s.failures
        );
        let s = run_summary(vec![control(&shifted)], Judge::Shape);
        assert!(s.failures.is_empty(), "{:?}", s.failures);
        // A full run needs a control on every leg it measured.
        let rows = shard("fixture-arm64", "f", 10, 4, 2, &flat, &no_void);
        let s = run_summary(
            vec![("f.tsv".to_owned(), rows.clone()), control(&shifted)],
            cells(),
        );
        assert!(
            s.failures
                .iter()
                .any(|f| f == "cell fixture-arm64: no control on its leg"),
            "{:?}",
            s.failures
        );
        let s = run_summary(
            vec![("f.tsv".to_owned(), rows), control(&shifted)],
            Judge::Shape,
        );
        assert!(s.failures.is_empty(), "{:?}", s.failures);
        assert!(!s.text.contains("## Verdict"));
    }

    #[test]
    fn three_probe_pods_compare_q2_with_q3() {
        let later = |_: u32, q: u8, _: Run| match q {
            1 => [1_000; 4],
            _ => [10; 4],
        };
        let rows = shard("cal-diy-x86_64", "s1", 24, 4, 3, &later, &no_void);
        assert_eq!(rows.len() as u64, expected_rows(24, 3, 1));
        let s = run_summary(vec![("s.tsv".to_owned(), rows), control(&shifted)], three());
        assert!(s.failures.is_empty(), "{:?}", s.failures);
        let cell = s.cells.iter().find(|c| c.probes == 3).expect("the cell");
        assert_eq!(cell.first.b, [20; 4]);
        let q3 = cell.later.expect("Q2 against Q3");
        assert_eq!((q3.b, q3.c), ([0; 4], [0; 4]));
        assert!(
            s.text.contains(
                "- cal-diy-x86_64: Q1 against Q2 at one-sided p <= 0.05 with b > c on cpu, \
                 timer, read, spawn; Q2 against Q3: no Holm hit in either direction"
            ),
            "{}",
            s.text
        );
    }

    /// A verdict on any cell of any size with three probe pods.
    fn three() -> Judge {
        Judge::Cells(Design {
            probes: 3,
            cells: Vec::new(),
            all: false,
            warmup: None,
        })
    }

    /// The control of `arch`, shifted.
    fn control_on(arch: &str) -> (String, Vec<Row>) {
        (
            format!("control-{arch}.tsv"),
            shard(
                &format!("control-{arch}"),
                "s1",
                44,
                4,
                2,
                &shifted,
                &no_void,
            ),
        )
    }

    #[test]
    fn q3_failing_more_is_a_hit_in_the_reverse_direction() {
        let d = Discordant {
            b: [0; 4],
            c: [20, 0, 0, 0],
            n: 20,
        };
        assert_eq!(d.hits(), [false; 4]);
        assert_eq!(d.reverse_hits(), [true, false, false, false]);
        let mut text = String::new();
        table(&mut text, "t", &d, true, true);
        assert!(
            text.contains("| cpu | 0 | 20 | 1.000e0 | 9.537e-7 | HIT (c > b) |"),
            "{text}"
        );
        // Q3 slow on cpu only: Q2 passes where Q3 fails, every cycle.
        let q3_slow = |_: u32, q: u8, _: Run| match q {
            3 => [1_000, 10, 10, 10],
            _ => [10; 4],
        };
        let rows = shard("cal-diy-x86_64", "s1", 24, 4, 3, &q3_slow, &no_void);
        let s = run_summary(vec![("s.tsv".to_owned(), rows), control(&shifted)], three());
        assert!(s.failures.is_empty(), "{:?}", s.failures);
        let cell = s.cells.iter().find(|c| c.probes == 3).expect("the cell");
        let q3 = cell.later.expect("Q2 against Q3");
        assert_eq!((q3.b, q3.c), ([0; 4], [20, 0, 0, 0]));
        assert!(
            s.text.contains(
                "Q2 against Q3: they differ (Q2 fails more on [], Q3 fails more on [cpu])"
            ),
            "{}",
            s.text
        );
    }

    /// The cells of ADR-076 D4 as a run would give them, each Cal.diy
    /// cell in `shards` shards of 120 / `shards` measured cycles.
    fn design_files(probes: u8, which: &[&str], shards: u32) -> Vec<(String, Vec<Row>)> {
        let cycles = CAL_DIY_MEASURED as u32 / shards + 4;
        let mut files = Vec::new();
        for arch in ["x86_64", "arm64"] {
            if which.contains(&"cal-diy") {
                for i in 1..=shards {
                    let cell = format!("cal-diy-{arch}");
                    let rows = shard(&cell, &format!("s{i}"), cycles, 4, probes, &flat, &no_void);
                    files.push((format!("{cell}-s{i}.tsv"), rows));
                }
            }
            if which.contains(&"fixture") {
                let cell = format!("fixture-{arch}");
                let rows = shard(&cell, "s1", 484, 4, probes, &flat, &no_void);
                files.push((format!("{cell}.tsv"), rows));
            }
            files.push(control_on(arch));
        }
        files
    }

    #[test]
    fn a_verdict_needs_the_design() {
        let full = run_summary(
            design_files(2, &["cal-diy", "fixture"], 5),
            Judge::Cells(Design::adr_076(2)),
        );
        assert!(full.failures.is_empty(), "{:?}", full.failures);
        for cell in [
            "cal-diy-x86_64",
            "cal-diy-arm64",
            "fixture-x86_64",
            "fixture-arm64",
        ] {
            assert!(
                full.text.contains(&format!("- {cell}: no hit")),
                "{}",
                full.text
            );
        }
        assert!(full.text.contains("| s5 | 24 | 0 | 0/0 |"), "{}", full.text);
        // A dispatch of the fixture cells only gives no verdict.
        let fixture = run_summary(
            design_files(2, &["fixture"], 5),
            Judge::Cells(Design::adr_076(2)),
        );
        assert!(
            fixture
                .failures
                .iter()
                .any(|f| f == "cell cal-diy-x86_64: missing, the design needs it"),
            "{:?}",
            fixture.failures
        );
        assert!(
            !fixture.text.contains("- fixture-x86_64: no hit"),
            "{}",
            fixture.text
        );
        assert!(fixture.text.contains("None: the run is not the design"));
        // A cell short of its size, or of another warm-up.
        let mut files = design_files(2, &["cal-diy", "fixture"], 5);
        let i = files
            .iter()
            .position(|f| f.0 == "fixture-arm64.tsv")
            .expect("fixture");
        files[i].1 = shard("fixture-arm64", "s1", 400, 4, 2, &flat, &no_void);
        let i = files
            .iter()
            .position(|f| f.0 == "cal-diy-x86_64-s2.tsv")
            .expect("s2");
        files[i].1 = shard("cal-diy-x86_64", "s2", 28, 1, 2, &flat, &no_void);
        let s = run_summary(files, Judge::Cells(Design::adr_076(2)));
        for want in [
            "cell fixture-arm64: 396 measured cycles, the design 480",
            "cell cal-diy-x86_64: shard s2 has 1 warm-up cycles, the design 4",
            "cell cal-diy-x86_64: 123 measured cycles, the design 120",
        ] {
            assert!(
                s.failures.iter().any(|f| f == want),
                "{want}: {:?}",
                s.failures
            );
        }
        // The replication run judges the cells it ran, each at its size,
        // with three probe pods.
        let s = run_summary(
            design_files(3, &["cal-diy"], 6),
            Judge::Cells(Design::adr_076(3)),
        );
        assert!(s.failures.is_empty(), "{:?}", s.failures);
        let s = run_summary(
            design_files(2, &["cal-diy"], 5),
            Judge::Cells(Design::adr_076(3)),
        );
        assert!(
            s.failures
                .iter()
                .any(|f| f == "cell cal-diy-arm64: 2 probe pods per cycle, the design has 3"),
            "{:?}",
            s.failures
        );
        // A cell outside the design.
        let mut files = design_files(2, &["cal-diy", "fixture"], 5);
        files.push((
            "documenso.tsv".to_owned(),
            shard("documenso-x86_64", "s1", 28, 4, 2, &flat, &no_void),
        ));
        let s = run_summary(files, Judge::Cells(Design::adr_076(2)));
        assert!(
            s.failures
                .iter()
                .any(|f| f == "cell documenso-x86_64: not a cell of the design"),
            "{:?}",
            s.failures
        );
    }

    /// The shard split of ADR-075 D6: the shipped counts follow the rule at
    /// the measured cycle times, the workflow runs them, and the summary
    /// judges 120 measured cycles in those shards and refuses a split one
    /// cycle short.
    #[test]
    fn a_verdict_takes_the_new_split() {
        // The rule, written out (11.0 min: s = 5 gives 28 x 11.0 + 20 =
        // 328 min; 11.1 min gives 330.8, so s = 6; 12.1 min: s = 5 gives
        // 358.8, s = 6 gives 24 x 12.1 + 20 = 310.4; 12.4 min: s = 6
        // gives 317.6; 13.5 min: s = 6 gives 344, s = 8 gives 19 x 13.5 +
        // 20 = 276.5).
        assert_eq!(shard_split(81), Some(5));
        assert_eq!(shard_split(110), Some(5));
        assert_eq!(shard_split(111), Some(6));
        assert_eq!(shard_split(121), Some(6));
        assert_eq!(shard_split(124), Some(6));
        assert_eq!(shard_split(135), Some(8));
        assert_eq!(shard_split(1_000), None);
        assert_eq!(CYCLE_TENTHS.map(shard_split), CAL_DIY_SHARDS.map(Some));
        // The workflow's full sizes are these splits with W = 4.
        let workflow = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../.github/workflows/pod-order.yml"),
        )
        .expect("pod-order.yml");
        for (i, shards) in CAL_DIY_SHARDS.iter().enumerate() {
            let line = format!(
                "cal_shards={shards} cal_cycles={} cal_warm=4",
                CAL_DIY_MEASURED as u32 / shards + 4
            );
            assert!(workflow.contains(&line), "probes {}: {line}", i + 2);
        }
        for (probes, shards) in [(2, CAL_DIY_SHARDS[0]), (3, CAL_DIY_SHARDS[1])] {
            let files = design_files(probes, &["cal-diy", "fixture"], shards);
            let n = files
                .iter()
                .filter(|f| f.0.starts_with("cal-diy-x86_64-"))
                .count();
            assert_eq!(n as u32, shards);
            let design = Design::adr_076(probes);
            let s = run_summary(files.clone(), Judge::Cells(design.clone()));
            assert!(s.failures.is_empty(), "{:?}", s.failures);
            let last = format!(
                "| s{shards} | {} | 0 | 0/0 |",
                CAL_DIY_MEASURED as u32 / shards
            );
            assert!(s.text.contains(&last), "{last}: {}", s.text);
            // One cycle short in one shard.
            let mut short = files;
            let i = short
                .iter()
                .position(|f| f.0 == format!("cal-diy-arm64-s{shards}.tsv"))
                .expect("the last shard");
            let cycles = CAL_DIY_MEASURED as u32 / shards + 4 - 1;
            short[i].1 = shard(
                "cal-diy-arm64",
                &format!("s{shards}"),
                cycles,
                4,
                probes,
                &flat,
                &no_void,
            );
            let s = run_summary(short, Judge::Cells(design));
            let want = "cell cal-diy-arm64: 119 measured cycles, the design 120";
            assert!(
                s.failures.iter().any(|f| f == want),
                "{want}: {:?}",
                s.failures
            );
        }
    }

    #[test]
    fn absent_host_signals_are_dashes() {
        let none = signals_from(None, [None; 3], None, None, &[]);
        assert_eq!(none, [None; 11]);
        let mut row = sample();
        row.at_open = none;
        let line = render(&row);
        assert!(
            line.trim_end()
                .split('\t')
                .skip(25)
                .take(11)
                .all(|f| f == "-"),
            "{line}"
        );
        let meminfo = "MemTotal: 100 kB\nMemAvailable:   70 kB\nCached:  30 kB\nDirty:     4 kB\n\
                       Writeback:   0 kB\n";
        let cpu = "some avg10=0.00 avg60=0.00 avg300=0.00 total=1234\n\
                   full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        let stat = "cpu  10 1 5 900 7 0 2 3 0 0\ncpu0 10 1 5 900 7 0 2 3 0 0\n";
        let got = signals_from(
            Some(meminfo),
            [Some(cpu), None, Some("garbage")],
            Some(stat),
            Some("1.05 0.50 0.20 1/100 99\n"),
            &[1_000, 3_000],
        );
        assert_eq!(
            got,
            [
                Some(4),
                Some(0),
                Some(30),
                Some(70),
                Some(1_234),
                None,
                None,
                Some(3),
                Some(7),
                Some(105),
                Some(2_000)
            ]
        );
        assert_eq!(
            signals_from(None, [None; 3], None, Some("0.07 0 0"), &[])[9],
            Some(7)
        );
    }
}
