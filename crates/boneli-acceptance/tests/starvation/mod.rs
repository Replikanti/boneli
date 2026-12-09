//! Starvation judgement of the at-size acceptance (#221): an expiry of a
//! product limit in `postgres_data_registered_dump_at_size` is judged by
//! the normalized time of the span the limit covers, n = wall / max(W, 1),
//! where W is how much slower a witness ran over that span than in its
//! calibration.
//!
//! The witness ([`witness`]) is a thread of the test that repeats one
//! unit of the load's own work: it encodes a fixed chunk of
//! [`WITNESS_CHUNK`] bytes into base64 and runs the product's append
//! script with it in a second, small pod, then rests [`WITNESS_REST`]
//! units, so it is busy a fifth of the time at any load. Its reference w0
//! is the mean unit over [`WITNESS_CALIBRATION`] before the load pod
//! starts; W of a span is the mean of the units wholly inside it over w0.
//! Its encode and exec run on the same clock and shared cores as the
//! load's, and they wait on the same threads and kernel paths (the
//! per-exec supervisor thread, the clone stages, namespace setup and
//! teardown), so W holds the frequency drop and the waits a run-delay
//! counter does not see (#221 revision 1 measured counters that left 80 s
//! of a 120.6 s own time unexplained).
//!
//! Why a unit of the load's own work: on one host at one moment different
//! mixes of work slow down very differently. In a planning probe (#221,
//! dev host, 12 CPUs, one scope at 300 %, a synthetic path of encode +
//! thread handoff + process in a pod cgroup at `cpu.max 200000 100000`),
//! generic witnesses read the path's slowdown badly, and only the one with
//! the path's parts tracked it (R = witness factor / path factor):
//!
//! | loops | path F | busy loop | thread handoff | `/bin/true` | same parts |
//! |---|---|---|---|---|---|
//! | 0 | 0.88 | 0.89 (R 1.02) | 1.06 (1.21) | 0.75 (0.86) | 0.84 (0.96) |
//! | 8 | 6.17 | 9.46 (1.53) | 17.24 (2.80) | 9.75 (1.58) | 5.99 (0.97) |
//! | 16 | 24.56 | 7.97 (0.32) | 33.05 (1.35) | 20.58 (0.84) | 19.40 (0.79) |
//! | 24 | 25.00 | 10.60 (0.42) | 30.92 (1.24) | 23.20 (0.93) | 24.53 (0.98) |
//! | 24 | 22.89 | 13.98 (0.61) | 50.27 (2.20) | 33.93 (1.48) | 26.36 (1.15) |
//!
//! The weak spot: the witness measures the host, not the test's path. A
//! wait in the code that does not slow down with the host (a sleep, a
//! lock, I/O) is divided by W as if it had, so a by-hand run on a host
//! starved 2x to 7x passes a wait regression of up to 924 s that an
//! unloaded run fails at 185 s. Unloaded, as on CI, W is about 1 and the
//! clamp makes n the wall time. The other way round, a calibration taken
//! while the host is already busy sets w0 high, so W reads low and n
//! high: such a run fails, as not starvation or with no verdict, and never
//! passes one (a by-hand run with w0 at about 4x its idle value failed
//! `not starvation` at n 355 s). Everything here is pure; [`witness`]
//! runs the thread and reads the host.

pub mod witness;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// The most the acceptance's values are scaled by for a repeat: 5 x the
/// 1 GiB load's 360 s is 1,800 s, the test's one-step ceiling
/// `MAKE_WALL_MS`. An attempt at the cap completes while the path's
/// slowdown times its unloaded transport (175.1 s on the dev host) stays
/// under 1,800 s, up to 10.28x.
pub const CAP: u64 = 5;

/// Attempts before a run gives no verdict: the second concludes under a
/// constant load, the third covers one rise of the load between them.
pub const ATTEMPTS: usize = 3;

/// The repeats' bounds are rounded up to a whole second.
pub const ROUND_MS: u64 = 1_000;

/// The least normalized time a completed transport may have (J3): a
/// quarter of the fastest measured one, 95.0 s on CI x86_64 without other
/// work in the job. Below it the witness overstated the path's slowdown
/// by 4x or more, and J2 would check nothing.
pub const TRANSPORT_FLOOR_MS: u64 = 23_750;

/// The least normalized time a completed restore may have (J3): a quarter
/// of the fastest measured one, 9.3 s on CI x86_64.
pub const RESTORE_FLOOR_MS: u64 = 2_325;

/// The witness's chunk, the load's: 3 x 32,767 bytes, whose base64 of
/// 131,068 characters is one argument under the kernel's 131,072 bytes
/// with its NUL (`boneli-data-postgres`'s transport).
pub const WITNESS_CHUNK: usize = 98_301;

/// The witness rests this many of its last unit's wall time after it, so
/// it is busy 20 % of the time at any load and a load that slows its
/// units does not grow its share. At 20 % the shortest span judged, the
/// copy's create of 2.3 s unloaded, holds about 2.3 s / (5 x 16 ms) = 28
/// units, 2.8x [`WITNESS_MIN_UNITS`].
pub const WITNESS_REST: u32 = 4;

/// The longest rest, so a stalled host still gets a unit every few
/// seconds; it takes effect only past units of 1.25 s, a slowdown above
/// 100x on a 12 ms unit.
pub const WITNESS_REST_MAX: Duration = Duration::from_secs(5);

/// How long the witness calibrates before the load pod starts: about 125
/// to 200 unloaded units, so the mean's standard error is about 4 % at a
/// coefficient of variation of 0.5.
pub const WITNESS_CALIBRATION: Duration = Duration::from_secs(10);

/// The fewest whole units a calibration or a span needs for a factor;
/// with fewer, the witness says nothing about it.
pub const WITNESS_MIN_UNITS: u64 = 10;

fn secs(d: Duration) -> String {
    format!("{:.3} s", d.as_secs_f64())
}

/// Which product limit a failed load or copy expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// The registration's `transfer_ms`; `chunk` is `k` of `after chunk k
    /// of N` or `append chunk k of N`, none for the open and the prepare.
    Transfer { chunk: Option<u64> },
    /// The configured `wall_ms` of an exec.
    Wall,
    /// The statement timeout (`wall_ms / 2`) of a DDL session.
    Statement,
}

/// The DDL steps that run under the statement timeout.
const DDL_STEPS: [&str; 3] = ["create", "make template", "copy"];

/// The detail up to the workload's text: the step, how it ended and the
/// adapter's own problem, without the stderr and the refusals.
fn head(detail: &str) -> &str {
    let end = ["; stderr: ", "; refused calls ("]
        .iter()
        .filter_map(|m| detail.find(m))
        .min()
        .unwrap_or(detail.len());
    &detail[..end]
}

/// Whether `text` holds `prefix` followed by exactly the number `n`, the
/// whole number: no digit right after it.
fn has_number(text: &str, prefix: &str, n: u64) -> bool {
    let n = n.to_string();
    text.match_indices(prefix).any(|(i, _)| {
        let rest = &text[i + prefix.len()..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        digits > 0 && rest[..digits] == *n
    })
}

/// `k` of the first `<prefix><k> of <N>` in `text`.
fn chunk_after(text: &str, prefix: &str) -> Option<u64> {
    text.match_indices(prefix).find_map(|(i, _)| {
        let rest = &text[i + prefix.len()..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let after = &rest[digits..];
        let of = after.strip_prefix(" of ")?;
        (digits > 0 && of.starts_with(|c: char| c.is_ascii_digit()))
            .then(|| rest[..digits].parse().ok())?
    })
}

impl Expiry {
    /// The limit `detail` (of `DataError::Failed`) names as expired under
    /// these values, read only from the text before the workload's stderr,
    /// so a pod cannot fake one. `None` is a failure that is no expiry, or
    /// one whose wording this reader does not know: never inconclusive.
    pub fn classify(detail: &str, transfer_ms: u64, wall_ms: u64) -> Option<Expiry> {
        let head = head(detail);
        if has_number(head, "transfer_ms ", transfer_ms) {
            let chunk =
                chunk_after(head, "after chunk ").or_else(|| chunk_after(head, "append chunk "));
            return Some(Expiry::Transfer { chunk });
        }
        if let Some((step, status)) = head.split_once(": ")
            && status
                .strip_prefix("timed out after ")
                .and_then(|r| r.strip_suffix(" ms"))
                .is_some_and(|n| n == wall_ms.to_string())
            && !step.is_empty()
        {
            return Some(Expiry::Wall);
        }
        let stderr = &detail[head.len()..];
        if DDL_STEPS
            .iter()
            .any(|s| head == format!("{s}: exit code 1"))
            && stderr.starts_with("; stderr: ")
            && stderr.contains("canceling statement due to statement timeout")
        {
            return Some(Expiry::Statement);
        }
        None
    }

    /// Whether the transport expired inside its append loop: at or after
    /// chunk 1. `after chunk 0` is before the loop (the check before the
    /// prepare, which the one before chunk 1's wait shares).
    pub fn in_append_loop(&self) -> bool {
        matches!(self, Expiry::Transfer { chunk: Some(k) } if *k >= 1)
    }

    /// The limit's name in the test's messages.
    pub fn name(&self) -> &'static str {
        match self {
            Expiry::Transfer { .. } => "transfer_ms",
            Expiry::Wall => "wall_ms",
            Expiry::Statement => "statement_timeout",
        }
    }
}

/// One unit of the witness: when it started and ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unit {
    pub start: Instant,
    pub end: Instant,
}

impl Unit {
    fn micros(&self) -> u128 {
        self.end.saturating_duration_since(self.start).as_micros()
    }
}

/// The sum of the microseconds and the count of the units wholly inside
/// `[a, b]`, both ends inclusive.
fn inside(units: &[Unit], a: Instant, b: Instant) -> (u128, u64) {
    units
        .iter()
        .filter(|u| u.start >= a && u.end <= b)
        .fold((0, 0), |(sum, count), u| (sum + u.micros(), count + 1))
}

/// The witness's reference w0: the mean of the units wholly inside the
/// calibration `[from, to]`, in whole microseconds; `None` below
/// [`WITNESS_MIN_UNITS`] units or at a mean of 0.
pub fn reference(units: &[Unit], from: Instant, to: Instant) -> Option<Duration> {
    let (sum, count) = inside(units, from, to);
    if count < WITNESS_MIN_UNITS {
        return None;
    }
    let mean = u64::try_from(sum / u128::from(count)).unwrap_or(u64::MAX);
    (mean > 0).then(|| Duration::from_micros(mean))
}

/// How much slower the witness ran over a span than in its calibration,
/// W = (sum of the span's units / count) / w0, kept as integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Factor {
    sum_micros: u128,
    count: u64,
    w0_micros: u64,
}

impl Factor {
    /// count x w0, never 0: [`factor`] makes a factor only from at least
    /// [`WITNESS_MIN_UNITS`] units and a w0 above 0.
    fn den(&self) -> u128 {
        u128::from(self.count) * u128::from(self.w0_micros)
    }

    /// W as `(numerator, denominator)`, at least 1: a reference taken
    /// while the host was busier than during the span never makes a check
    /// stricter than the wall time.
    fn clamped(&self) -> (u128, u128) {
        if self.sum_micros <= self.den() {
            (1, 1)
        } else {
            (self.sum_micros, self.den())
        }
    }

    /// Whether W is at least [`CAP`].
    pub fn capped(&self) -> bool {
        self.sum_micros >= u128::from(CAP) * self.den()
    }

    /// W as a number, for the messages.
    pub fn value(&self) -> f64 {
        self.sum_micros as f64 / self.den() as f64
    }

    /// The units W was read from.
    pub fn units(&self) -> u64 {
        self.count
    }

    /// The reference w0 W was read against.
    pub fn reference(&self) -> Duration {
        Duration::from_micros(self.w0_micros)
    }
}

/// W of the span `[a, b]`: the units wholly inside it, both ends
/// inclusive, against `w0`; `None` with no calibration or fewer than
/// [`WITNESS_MIN_UNITS`] units.
pub fn factor(units: &[Unit], w0: Option<Duration>, a: Instant, b: Instant) -> Option<Factor> {
    let w0_micros = u64::try_from(w0?.as_micros()).ok().filter(|&w0| w0 > 0)?;
    let (sum_micros, count) = inside(units, a, b);
    (count >= WITNESS_MIN_UNITS).then_some(Factor {
        sum_micros,
        count,
        w0_micros,
    })
}

/// The normalized time n = wall / max(W, 1); the wall time without a
/// factor. Never above the wall time.
pub fn normalized(wall: Duration, f: Option<Factor>) -> Duration {
    let Some(f) = f else {
        return wall;
    };
    let (num, den) = f.clamped();
    let nanos = wall.as_nanos() * den / num;
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// `(wall <s>, witness <W>x over <n> units of <w0> ms)`, the figures of a
/// span in the messages.
pub fn witnessed(wall: Duration, f: Option<Factor>) -> String {
    match f {
        Some(f) => format!(
            "(wall {}, witness {:.2}x over {} units of {:.3} ms)",
            secs(wall),
            f.value(),
            f.units(),
            f.reference().as_secs_f64() * 1e3
        ),
        None => format!("(wall {}, no witness factor)", secs(wall)),
    }
}

/// The rest after a unit of `unit`: [`WITNESS_REST`] units, at most
/// [`WITNESS_REST_MAX`].
pub fn rest(unit: Duration) -> Duration {
    unit.saturating_mul(WITNESS_REST).min(WITNESS_REST_MAX)
}

/// Standard base64 with padding (RFC 4648, section 4), as the load's
/// chunks are encoded: the product's encoder is crate-private.
pub fn encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let b = [
            group[0],
            group.get(1).copied().unwrap_or(0),
            group.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= group.len() {
                out.push(char::from(ALPHABET[(n >> shift & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// J3: a completed span's normalized time `n` must be at least
/// `floor_ms`, a quarter of its fastest measured run; below it the
/// witness overstated the path's slowdown and the run cannot be judged.
pub fn floor(span: &str, n: Duration, f: Option<Factor>, floor_ms: u64) -> Result<(), String> {
    if n >= Duration::from_millis(floor_ms) {
        return Ok(());
    }
    let read = match f {
        Some(f) => format!(
            "the witness read the {span} as {:.2}x slower than its calibration",
            f.value()
        ),
        None => format!("the witness gave no factor for the {span}"),
    };
    Err(format!(
        "{read}, which leaves it {}, under a quarter of its fastest measured run ({}): this run \
         cannot be judged",
        secs(n),
        secs(Duration::from_millis(floor_ms))
    ))
}

/// What a starved attempt's bounds are scaled by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scale {
    /// The witness's factor of the expired span, at most [`CAP`].
    By(Factor),
    /// [`CAP`]: the witness said nothing about the span.
    Cap,
}

impl Scale {
    /// `witness <W>x` or `no witness factor`, for the messages.
    pub fn describe(&self) -> String {
        match self {
            Scale::By(f) => format!("witness {:.2}x", f.value()),
            Scale::Cap => String::from("no witness factor, scaled by the cap"),
        }
    }
}

/// The judgement of an expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgement {
    /// The normalized time was at most 3/4 of the acceptance's value: the
    /// host starved the span, the attempt is inconclusive.
    Starved(Scale),
    /// The code itself ran too long.
    Slow,
}

/// Starved when the normalized time of an expired span of `wall` is at
/// most 3/4 of `acceptance_ms`, inclusive, compared in integers:
/// `wall x den x 4 <= acceptance x 3 x num` with W = num / den clamped
/// to at least 1. Each value is 2x the slowest measured run (ADR-056,
/// D3); above 3/4 the code ran at least 1.54x slower than the slowest
/// unloaded transport (270 / 175.1 s) once the load is divided out. With
/// no factor, starved and scaled by the cap (#168's `NoWitness`): a host
/// that starved the witness says nothing about the code.
pub fn judge(acceptance_ms: u64, wall: Duration, f: Option<Factor>) -> Judgement {
    let Some(f) = f else {
        return Judgement::Starved(Scale::Cap);
    };
    let (num, den) = f.clamped();
    if wall.as_nanos() * den * 4 <= u128::from(acceptance_ms) * 1_000_000 * 3 * num {
        Judgement::Starved(Scale::By(f))
    } else {
        Judgement::Slow
    }
}

/// The acceptance's value scaled by W, at least 1 and at most [`CAP`],
/// rounded up to a multiple of `round_ms`. Exact: `acceptance x sum /
/// (count x w0)` in integers.
pub fn next_bound(acceptance_ms: u64, scale: Scale, round_ms: u64) -> u64 {
    let acceptance = u128::from(acceptance_ms);
    let scaled = match scale {
        Scale::By(f) if !f.capped() => {
            let (num, den) = f.clamped();
            (acceptance * num).div_ceil(den)
        }
        Scale::By(_) | Scale::Cap => acceptance * u128::from(CAP),
    };
    let scaled = u64::try_from(scaled).unwrap_or(u64::MAX);
    scaled.div_ceil(round_ms) * round_ms
}

/// The thread among those in `after` but not in `before` whose `comm`,
/// less exactly one trailing newline, is `boneli-dumpread` byte for byte
/// (`boneli-data-postgres`'s reader thread); `None` unless exactly one.
pub fn reader_thread(
    before: &BTreeSet<i32>,
    after: &BTreeSet<i32>,
    comm: impl Fn(i32) -> Option<String>,
) -> Option<i32> {
    let readers: Vec<i32> = after
        .difference(before)
        .copied()
        .filter(|&tid| {
            comm(tid).is_some_and(|c| c.strip_suffix('\n').unwrap_or(&c) == "boneli-dumpread")
        })
        .collect();
    match readers.as_slice() {
        [tid] => Some(*tid),
        _ => None,
    }
}

/// How one attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It expired a limit while starved.
    Starved,
    /// It expired a limit in its own time.
    Slow,
    /// It ran through.
    Complete,
}

/// What the attempts so far decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Run another attempt.
    Repeat,
    /// The last attempt ran through.
    Pass,
    /// Attempt `n` (from 1) expired a limit in its own time.
    Fail(usize),
    /// [`ATTEMPTS`] starved attempts: the host gave the test nothing to
    /// judge.
    Undecided,
}

/// The verdict of the outcomes so far, in order.
pub fn verdict(outcomes: &[Outcome]) -> Verdict {
    match outcomes.last() {
        None => Verdict::Repeat,
        Some(Outcome::Complete) => Verdict::Pass,
        Some(Outcome::Slow) => Verdict::Fail(outcomes.len()),
        Some(Outcome::Starved) if outcomes.len() >= ATTEMPTS => Verdict::Undecided,
        Some(Outcome::Starved) => Verdict::Repeat,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn us(n: u64) -> Duration {
        Duration::from_micros(n)
    }

    /// `micros` after `base`, or before it when negative.
    fn at(base: Instant, micros: i64) -> Instant {
        if micros >= 0 {
            base + us(micros.unsigned_abs())
        } else {
            base - us(micros.unsigned_abs())
        }
    }

    fn unit(base: Instant, from: i64, to: i64) -> Unit {
        Unit {
            start: at(base, from),
            end: at(base, to),
        }
    }

    /// A factor of exactly `sum / (count x w0)`.
    fn w(sum_micros: u128, count: u64, w0_micros: u64) -> Factor {
        Factor {
            sum_micros,
            count,
            w0_micros,
        }
    }

    /// `n` units of `len` microseconds, 100 ms apart from `first`.
    fn spaced(base: Instant, first: i64, n: i64, len: i64) -> Vec<Unit> {
        (0..n)
            .map(|i| unit(base, first + i * 100_000, first + i * 100_000 + len))
            .collect()
    }

    #[test]
    fn factor_counts_only_whole_units_inside_the_span() {
        // A second later than now, so a microsecond before it exists.
        let base = Instant::now() + Duration::from_secs(1);
        let (a, b) = (base, at(base, 1_000_000));
        let w0 = Some(ms(12));
        // 8 units well inside.
        let middle = spaced(base, 100_000, 8, 12_000);
        // Both ends are inclusive.
        let edges = [unit(base, 0, 12_000), unit(base, 988_000, 1_000_000)];
        // A unit that straddles either end is left out.
        let straddling = [unit(base, -1, 11_999), unit(base, 988_001, 1_000_001)];
        let all: Vec<Unit> = middle
            .iter()
            .chain(&edges)
            .chain(&straddling)
            .copied()
            .collect();
        let f = factor(&all, w0, a, b).expect("10 whole units");
        assert_eq!(f.units(), 10);
        assert_eq!(f.value(), 1.0);
        // Without the two edge units only 8 are whole: no factor.
        let without: Vec<Unit> = middle.iter().chain(&straddling).copied().collect();
        assert_eq!(factor(&without, w0, a, b), None);
    }

    #[test]
    fn factor_needs_ten_units() {
        let base = Instant::now();
        let (a, b) = (base, at(base, 10_000_000));
        let nine = spaced(base, 0, 9, 12_000);
        let ten = spaced(base, 0, 10, 12_000);
        assert_eq!(factor(&nine, Some(ms(12)), a, b), None);
        assert_eq!(
            factor(&ten, Some(ms(12)), a, b).map(|f| f.units()),
            Some(10)
        );
        // No calibration: no factor.
        assert_eq!(factor(&ten, None, a, b), None);
    }

    #[test]
    fn factor_is_the_ratio_of_means() {
        let base = Instant::now();
        let (a, b) = (base, at(base, 10_000_000));
        let mut units = spaced(base, 0, 5, 20_000);
        units.extend(spaced(base, 500_000, 5, 40_000));
        let f = factor(&units, Some(ms(10)), a, b).expect("10 units");
        // 300,000 / (10 x 10,000), exactly.
        assert_eq!(f, w(300_000, 10, 10_000));
        assert_eq!(f.value(), 3.0);
        assert_eq!(normalized(ms(90_000), Some(f)), ms(30_000));
    }

    #[test]
    fn reference_needs_ten_units_in_the_window() {
        let base = Instant::now();
        let (from, to) = (base, at(base, 10_000_000));
        let nine = spaced(base, 0, 9, 12_000);
        assert_eq!(reference(&nine, from, to), None);
        let ten = spaced(base, 0, 10, 12_000);
        assert_eq!(reference(&ten, from, to), Some(ms(12)));
        // The mean: 5 of 10 ms and 5 of 14 ms.
        let mut mixed = spaced(base, 0, 5, 10_000);
        mixed.extend(spaced(base, 500_000, 5, 14_000));
        assert_eq!(reference(&mixed, from, to), Some(ms(12)));
        // Units outside the window do not count.
        let mut outside = nine.clone();
        outside.push(unit(base, 10_000_000, 10_012_000));
        assert_eq!(reference(&outside, from, to), None);
        // Units of 0 µs calibrate nothing, and nothing is divided by 0.
        let zero = spaced(base, 0, 10, 0);
        assert_eq!(reference(&zero, from, to), None);
        assert_eq!(factor(&ten, reference(&zero, from, to), from, to), None);
        // A unit of 0 µs inside a span counts as 0 and lowers W.
        let mut low = spaced(base, 0, 9, 10_000);
        low.push(unit(base, 950_000, 950_000));
        let f = factor(&low, Some(ms(10)), from, to).expect("10 units");
        assert_eq!(f, w(90_000, 10, 10_000));
    }

    #[test]
    fn normalized_time_never_exceeds_the_wall() {
        let wall = ms(100_000);
        assert_eq!(normalized(wall, Some(w(1, 2, 1))), wall);
        assert_eq!(normalized(wall, None), wall);
        assert_eq!(normalized(wall, Some(w(4, 1, 1))), ms(25_000));
        assert_eq!(normalized(wall, Some(w(3, 3, 1))), wall);
    }

    #[test]
    fn starvation_threshold_is_inclusive_at_three_quarters() {
        // W exactly 4/3.
        let f = w(4, 3, 1);
        for (acceptance, wall) in [
            (360_000, 360_000),
            (60_000, 60_000),
            (30_000, 30_000),
            (10_000, 10_000),
        ] {
            assert_eq!(
                judge(acceptance, ms(wall), Some(f)),
                Judgement::Starved(Scale::By(f)),
                "{acceptance}"
            );
            assert_eq!(judge(acceptance, ms(wall + 1), Some(f)), Judgement::Slow);
            // A microsecond over is over.
            assert_eq!(
                judge(acceptance, ms(wall) + us(1), Some(f)),
                Judgement::Slow
            );
        }
        // W 0.9 is clamped to 1.
        let f = w(9, 10, 1);
        assert_eq!(
            judge(360_000, ms(270_000), Some(f)),
            Judgement::Starved(Scale::By(f))
        );
        assert_eq!(judge(360_000, ms(270_001), Some(f)), Judgement::Slow);
        assert_eq!(
            judge(360_000, ms(270_000) + us(1), Some(f)),
            Judgement::Slow
        );
        // No factor: any expiry is starved, scaled by the cap.
        for wall in [ms(0), ms(360_000), ms(1_800_000)] {
            assert_eq!(judge(360_000, wall, None), Judgement::Starved(Scale::Cap));
        }
    }

    #[test]
    fn next_bound_scales_caps_and_rounds() {
        let by = |sum, count, w0| Scale::By(w(sum, count, w0));
        // W 1.805: 649,800 and 108,300, up to the second.
        assert_eq!(next_bound(360_000, by(1_805, 1, 1_000), ROUND_MS), 650_000);
        assert_eq!(next_bound(60_000, by(1_805, 1, 1_000), ROUND_MS), 109_000);
        // W 5.92, capped to 5.
        let capped = by(592, 1, 100);
        assert_eq!(next_bound(360_000, capped, ROUND_MS), 1_800_000);
        assert_eq!(next_bound(60_000, capped, ROUND_MS), 300_000);
        assert_eq!(next_bound(10_000, capped, ROUND_MS), 50_000);
        // W 4/3, the least an expiry can be starved at.
        assert_eq!(next_bound(360_000, by(4, 3, 1), ROUND_MS), 480_000);
        assert_eq!(next_bound(60_000, by(4, 3, 1), ROUND_MS), 80_000);
        // An exact second stays.
        assert_eq!(next_bound(360_000, by(3, 1, 2), ROUND_MS), 540_000);
        assert_eq!(next_bound(60_000, by(3, 1, 2), ROUND_MS), 90_000);
        // Exactly the cap, and far past it.
        assert_eq!(next_bound(360_000, by(5, 1, 1), ROUND_MS), 1_800_000);
        assert_eq!(next_bound(360_000, by(10_000, 1, 1), ROUND_MS), 1_800_000);
        // A factor under 1 never lowers a bound under the acceptance.
        assert_eq!(next_bound(360_000, by(9, 10, 1), ROUND_MS), 360_000);
    }

    #[test]
    fn no_witness_scales_by_the_cap() {
        let judgement = judge(360_000, ms(361_000), None);
        assert_eq!(judgement, Judgement::Starved(Scale::Cap));
        assert_eq!(next_bound(360_000, Scale::Cap, ROUND_MS), 1_800_000);
        assert_eq!(next_bound(60_000, Scale::Cap, ROUND_MS), 300_000);
        assert_eq!(next_bound(10_000, Scale::Cap, ROUND_MS), 50_000);
        // J2 then judges by the wall time.
        assert_eq!(normalized(ms(400_000), None), ms(400_000));
    }

    #[test]
    fn floors_fail_an_overstated_witness() {
        let one = Some(w(1, 1, 1));
        assert!(floor("transport", ms(23_750), one, TRANSPORT_FLOOR_MS).is_ok());
        assert!(floor("restore", ms(2_325), one, RESTORE_FLOOR_MS).is_ok());
        assert!(floor("restore", ms(2_324), one, RESTORE_FLOOR_MS).is_err());
        assert!(floor("transport", ms(23_749), one, TRANSPORT_FLOOR_MS).is_err());
        // A microsecond under is under.
        assert!(floor("restore", ms(2_325) - us(1), one, RESTORE_FLOOR_MS).is_err());
        // A transport of 900 s read 50x slower: 18 s.
        let fifty = Some(w(50, 1, 1));
        let n = normalized(ms(900_000), fifty);
        assert_eq!(n, ms(18_000));
        assert_eq!(
            floor("transport", n, fifty, TRANSPORT_FLOOR_MS),
            Err(String::from(
                "the witness read the transport as 50.00x slower than its calibration, which \
                 leaves it 18.000 s, under a quarter of its fastest measured run (23.750 s): this \
                 run cannot be judged"
            ))
        );
        assert_eq!(
            floor("restore", ms(1_000), None, RESTORE_FLOOR_MS),
            Err(String::from(
                "the witness gave no factor for the restore, which leaves it 1.000 s, under a \
                 quarter of its fastest measured run (2.325 s): this run cannot be judged"
            ))
        );
    }

    #[test]
    fn witnessed_names_the_figures() {
        let f = w(30_000, 10, 1_000);
        assert_eq!(
            witnessed(ms(90_000), Some(f)),
            "(wall 90.000 s, witness 3.00x over 10 units of 1.000 ms)"
        );
        assert_eq!(
            witnessed(ms(90_000), None),
            "(wall 90.000 s, no witness factor)"
        );
    }

    #[test]
    fn encode_matches_rfc4648_vectors() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes()), coded, "{plain}");
        }
        // Every bit pattern of the alphabet's ends.
        assert_eq!(encode(&[0xfb, 0xff, 0xbf]), "+/+/");
        assert_eq!(encode(&[0, 0, 0]), "AAAA");
    }

    #[test]
    fn encode_of_a_chunk_is_one_argument() {
        let chunk: Vec<u8> = (0..WITNESS_CHUNK).map(|i| (i * 7 % 256) as u8).collect();
        let coded = encode(&chunk);
        assert_eq!(coded.len(), 131_068);
        assert!(!coded.contains('='));
        // With its NUL, within the kernel's limit for one argument.
        assert!(coded.len() < 131_072);
    }

    #[test]
    fn rest_is_four_units_up_to_five_seconds() {
        assert_eq!(rest(ms(12)), ms(48));
        assert_eq!(rest(ms(0)), ms(0));
        assert_eq!(rest(ms(1_250)), ms(5_000));
        assert_eq!(rest(ms(1_250) + us(1)), ms(5_000));
        assert_eq!(rest(ms(2_000)), ms(5_000));
        assert_eq!(rest(Duration::MAX), ms(5_000));
    }

    const T: u64 = 360_000;
    const W: u64 = 60_000;

    #[test]
    fn classify_reads_every_transfer_text() {
        let cases = [
            (
                "transfer of \"big\" passed transfer_ms 360000 after chunk 2413 of 10924",
                Some(2413),
            ),
            (
                "append chunk 2414 of 10924: timed out after 3121 ms; the wall time was cut to \
                 what was left of transfer_ms 360000 of the registered dump \"big\"",
                Some(2414),
            ),
            (
                "append chunk 7 of 10924: timed out after 12 ms; the wall time was cut to what \
                 was left of transfer_ms 360000 of the registered dump \"big\"; stderr: x",
                Some(7),
            ),
            (
                "append chunk 9 of 10924: no answer from the host within the 40 ms left of \
                 transfer_ms 360000: a read of the registered dump hangs; the reader is left \
                 behind (ADR-059, D1)",
                Some(9),
            ),
            (
                "prepare: timed out after 5 ms; the wall time was cut to what was left of \
                 transfer_ms 360000 of the registered dump \"big\"",
                None,
            ),
            (
                "open the registered dump \"big\": no answer from the host within transfer_ms \
                 360000: a lookup or a read on the way to the dump hangs; the reader is left \
                 behind (ADR-059, D1)",
                None,
            ),
        ];
        for (detail, chunk) in cases {
            assert_eq!(
                Expiry::classify(detail, T, W),
                Some(Expiry::Transfer { chunk }),
                "{detail}"
            );
        }
    }

    #[test]
    fn classify_reads_wall_and_statement_expiries() {
        for detail in [
            "restore: timed out after 60000 ms",
            "restore: timed out after 60000 ms; stderr: pg_restore: processing data",
            "restore: timed out after 60000 ms; refused calls (complete): x;",
            "append chunk 3 of 10924: timed out after 60000 ms",
        ] {
            assert_eq!(
                Expiry::classify(detail, T, W),
                Some(Expiry::Wall),
                "{detail}"
            );
        }
        let timeout = "; stderr: ERROR:  canceling statement due to statement timeout\\n";
        for step in ["create", "make template", "copy"] {
            let detail = format!("{step}: exit code 1{timeout}");
            assert_eq!(
                Expiry::classify(&detail, T, W),
                Some(Expiry::Statement),
                "{detail}"
            );
        }
        // Outside a DDL step, or another exit code: no expiry.
        for detail in [
            format!("restore: exit code 1{timeout}"),
            format!("version: exit code 1{timeout}"),
            format!("create: exit code 2{timeout}"),
            format!("copy: exit code 3{timeout}"),
            format!("copy: killed by signal 9{timeout}"),
            String::from("create: exit code 1; stderr: ERROR:  out of shared memory"),
            String::from("create: exit code 1"),
        ] {
            assert_eq!(Expiry::classify(&detail, T, W), None, "{detail}");
        }
    }

    #[test]
    fn transfer_token_needs_the_whole_number() {
        for detail in [
            "transfer of \"big\" passed transfer_ms 3600000 after chunk 5 of 10924",
            "transfer of \"big\" passed transfer_ms 36000 after chunk 5 of 10924",
            "restore: timed out after 600000 ms",
            "restore: timed out after 6000 ms",
            "restore: timed out after 60000 ms; the wall time was cut",
            // Look-alike digits are not the bound.
            "transfer of \"big\" passed transfer_ms ３６００００ after chunk 5 of 10924",
            "transfer of \"big\" passed transfer_ms ٣٦٠٠٠٠ after chunk 5 of 10924",
            "restore: timed out after ６００００ ms",
        ] {
            assert_eq!(Expiry::classify(detail, T, W), None, "{detail}");
        }
    }

    #[test]
    fn stderr_cannot_fake_an_expiry() {
        for detail in [
            "restore: exit code 1; stderr: transfer_ms 360000 after chunk 5 of 10924",
            "restore: exit code 1; stderr: x: timed out after 60000 ms",
            "restore: exit code 3; stderr: ; stderr: restore: timed out after 60000 ms",
            "append chunk 1 of 10924: exit code 1; stderr: the wall time was cut to what was \
             left of transfer_ms 360000",
            "restore: exit code 1; refused calls (complete): transfer_ms 360000;",
        ] {
            assert_eq!(Expiry::classify(detail, T, W), None, "{detail}");
        }
    }

    #[test]
    fn other_failures_are_no_expiry() {
        for detail in [
            "",
            "version: exit code 2; stderr: psql: error: connection refused",
            "append chunk 4 of 10924: the file changed under the reader",
            "append chunk 4 of 10924: the reader of the registered dump ended without an \
             answer (ADR-059, D1)",
            "the dump \"big\" is not registered: the operator lists the dumps",
            "restore: killed by signal 9",
        ] {
            assert_eq!(Expiry::classify(detail, T, W), None, "{detail}");
        }
    }

    #[test]
    fn tight_expiry_is_inside_the_append_loop() {
        let t = 10_000;
        let inside = [
            "transfer of \"tight\" passed transfer_ms 10000 after chunk 1 of 10924",
            "transfer of \"tight\" passed transfer_ms 10000 after chunk 10923 of 10924",
            "append chunk 1 of 10924: timed out after 3 ms; the wall time was cut to what was \
             left of transfer_ms 10000 of the registered dump \"tight\"",
            "append chunk 1 of 10924: no answer from the host within the 1 ms left of \
             transfer_ms 10000: a read of the registered dump hangs",
        ];
        for detail in inside {
            let e = Expiry::classify(detail, t, W).expect(detail);
            assert!(e.in_append_loop(), "{detail}");
        }
        let before = [
            "transfer of \"tight\" passed transfer_ms 10000 after chunk 0 of 10924",
            "prepare: timed out after 9 ms; the wall time was cut to what was left of \
             transfer_ms 10000 of the registered dump \"tight\"",
            "open the registered dump \"tight\": no answer from the host within transfer_ms \
             10000: a lookup hangs",
        ];
        for detail in before {
            let e = Expiry::classify(detail, t, W).expect(detail);
            assert!(!e.in_append_loop(), "{detail}");
        }
        assert!(!Expiry::Wall.in_append_loop());
        assert!(!Expiry::Statement.in_append_loop());
    }

    #[test]
    fn reader_thread_needs_exactly_one_new_reader() {
        let comms = |names: &'static [(i32, Option<&'static str>)]| {
            move |tid: i32| {
                names
                    .iter()
                    .find(|(t, _)| *t == tid)
                    .and_then(|(_, n)| n.map(str::to_string))
            }
        };
        let before = BTreeSet::from([1, 2]);
        let after = |new: &[i32]| -> BTreeSet<i32> { before.iter().chain(new).copied().collect() };
        // One new reader, also beside a new thread of another name; an old
        // reader does not count.
        let one = comms(&[
            (1, Some("boneli-dumpread\n")),
            (3, Some("boneli-dumpread\n")),
            (4, Some("boneli-seccomp\n")),
        ]);
        assert_eq!(reader_thread(&before, &after(&[3]), one), Some(3));
        assert_eq!(reader_thread(&before, &after(&[3, 4]), one), Some(3));
        assert_eq!(reader_thread(&before, &after(&[4]), one), None);
        assert_eq!(reader_thread(&before, &after(&[]), one), None);
        // Two new ones: parallel tests.
        let two = comms(&[
            (3, Some("boneli-dumpread\n")),
            (5, Some("boneli-dumpread\n")),
        ]);
        assert_eq!(reader_thread(&before, &after(&[3, 5]), two), None);
        // An unreadable comm is ignored.
        let gone = comms(&[(3, None), (5, Some("boneli-dumpread\n"))]);
        assert_eq!(reader_thread(&before, &after(&[3, 5]), gone), Some(5));
        // Without the newline.
        let bare = comms(&[(3, Some("boneli-dumpread"))]);
        assert_eq!(reader_thread(&before, &after(&[3]), bare), Some(3));
        // Look-alikes are not readers.
        for name in [
            "boneli-dumpread \n",
            "boneli-dumpread\n\n",
            "boneli-dumpreadx\n",
            "boneli-dumprea\n",
            "boneli\u{2010}dumpread\n",
            "boneli-\u{200b}dumpread\n",
        ] {
            let one = move |tid: i32| (tid == 3).then(|| name.to_string());
            assert_eq!(reader_thread(&before, &after(&[3]), one), None, "{name:?}");
        }
    }

    #[test]
    fn three_starved_attempts_give_no_verdict() {
        use Outcome::{Complete, Slow, Starved};
        assert_eq!(verdict(&[]), Verdict::Repeat);
        assert_eq!(verdict(&[Starved]), Verdict::Repeat);
        assert_eq!(verdict(&[Starved, Starved]), Verdict::Repeat);
        assert_eq!(verdict(&[Starved, Starved, Starved]), Verdict::Undecided);
        assert_eq!(verdict(&[Starved, Slow]), Verdict::Fail(2));
        assert_eq!(verdict(&[Slow]), Verdict::Fail(1));
        assert_eq!(verdict(&[Starved, Complete]), Verdict::Pass);
        assert_eq!(verdict(&[Complete]), Verdict::Pass);
        assert_eq!(verdict(&[Starved, Starved, Complete]), Verdict::Pass);
        assert_eq!(verdict(&[Starved, Starved, Slow]), Verdict::Fail(3));
    }
}
