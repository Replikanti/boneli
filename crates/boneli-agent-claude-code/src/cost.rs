//! The job's cost: Claude Code's `total_cost_usd` in micro-USD, the unit of
//! the run's budget (ADR-002, D3; ADR-053, D1).
//!
//! The conversion works on the decimal lexeme, never on a float: half a
//! micro-USD rounds up, so a job is charged at most 0.5 µUSD more than it
//! reported, and never less.

use std::fmt;

use boneli_json::Number;

/// The longest cost lexeme converted, in bytes. Claude Code prints the
/// shortest form of a double (at most 24 bytes); the bound keeps the
/// exponent clamp of [`micro_usd`] exact: with at most 1,024 digits on
/// either side of the point, an exponent beyond ±[`EXPONENT_CLAMP`]
/// saturates or rounds to 0 whether it is clamped or not.
pub const MAX_COST_LEXEME_BYTES: usize = 1_024;

/// The exponent magnitude [`micro_usd`] clamps to; larger exponents are not
/// looped over.
pub const EXPONENT_CLAMP: i64 = 10_000;

/// Why a cost was not converted. The job is then charged its cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CostProblem {
    /// A negative value other than a zero (`-0`, `-0.0`, `-0e5`).
    Negative,
    /// A lexeme over [`MAX_COST_LEXEME_BYTES`].
    TooLong,
}

impl fmt::Display for CostProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CostProblem::Negative => f.write_str("the reported cost is negative"),
            CostProblem::TooLong => write!(
                f,
                "the reported cost is longer than {MAX_COST_LEXEME_BYTES} bytes"
            ),
        }
    }
}

/// `usd` in micro-USD, exact on the lexeme: rounded half up, saturated at
/// `u64::MAX`; exponents beyond ±10,000 are clamped. `0.0000005` is 1,
/// `0.00000049` is 0, `1.5e-6` is 2, `1e400` is `u64::MAX`.
pub fn micro_usd(usd: &Number) -> Result<u64, CostProblem> {
    let lexeme = usd.as_str();
    if lexeme.len() > MAX_COST_LEXEME_BYTES {
        return Err(CostProblem::TooLong);
    }
    let (negative, rest) = match lexeme.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, lexeme),
    };
    let (mantissa, exponent) = match rest.find(['e', 'E']) {
        Some(at) => (&rest[..at], clamped_exponent(&rest[at + 1..])),
        None => (rest, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits: Vec<u8> = whole
        .bytes()
        .chain(fraction.bytes())
        .map(|b| b - b'0')
        .skip_while(|&d| d == 0)
        .collect();
    if digits.is_empty() {
        return Ok(0);
    }
    if negative {
        return Err(CostProblem::Negative);
    }
    // value = digits × 10^(exponent - fraction digits), in USD; × 10^6 for
    // micro-USD. Both terms are bounded: |exponent| <= 10,000 and the
    // fraction is under 1,024 digits.
    let fraction_len = i64::try_from(fraction.len()).unwrap_or(i64::MAX);
    let shift = exponent - fraction_len + 6;
    Ok(scaled(&digits, shift))
}

/// The exponent of `text` (`[+-]?[0-9]+`), clamped to ±[`EXPONENT_CLAMP`]
/// digit by digit, so a long exponent costs its length, not its value.
fn clamped_exponent(text: &str) -> i64 {
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let mut value: i64 = 0;
    for b in digits.bytes() {
        value = (value * 10 + i64::from(b - b'0')).min(EXPONENT_CLAMP);
    }
    if negative { -value } else { value }
}

/// `digits` (no leading zero, at least one digit) × 10^`shift`, rounded
/// half up and saturated at `u64::MAX`.
fn scaled(digits: &[u8], shift: i64) -> u64 {
    if shift >= 0 {
        let mut acc: u64 = 0;
        for &d in digits {
            match acc
                .checked_mul(10)
                .and_then(|a| a.checked_add(u64::from(d)))
            {
                Some(next) => acc = next,
                None => return u64::MAX,
            }
        }
        // The value is at least 1, so 20 more zeros saturate.
        for _ in 0..shift.min(20) {
            match acc.checked_mul(10) {
                Some(next) => acc = next,
                None => return u64::MAX,
            }
        }
        return acc;
    }
    let dropped = usize::try_from(-shift).unwrap_or(usize::MAX);
    if dropped > digits.len() {
        // The first dropped digit is a leading zero: under half.
        return 0;
    }
    let kept = digits.len() - dropped;
    let mut acc: u64 = 0;
    for &d in &digits[..kept] {
        match acc
            .checked_mul(10)
            .and_then(|a| a.checked_add(u64::from(d)))
        {
            Some(next) => acc = next,
            None => return u64::MAX,
        }
    }
    if digits[kept] >= 5 {
        acc = acc.saturating_add(1);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn convert(lexeme: &str) -> Result<u64, CostProblem> {
        micro_usd(&Number::from_lexeme(lexeme).expect("lexeme"))
    }

    #[test]
    fn cost_lexeme_to_micro_usd() {
        for (lexeme, expected) in [
            ("0", Ok(0)),
            ("-0", Ok(0)),
            ("-0.0", Ok(0)),
            ("-0e5", Ok(0)),
            ("0e999999999999", Ok(0)),
            ("0.0000005", Ok(1)),
            ("0.00000049", Ok(0)),
            ("0.0000015", Ok(2)),
            ("1.5e-6", Ok(2)),
            ("1E-6", Ok(1)),
            ("1e-6", Ok(1)),
            ("0.123456789", Ok(123_457)),
            ("0.1234565", Ok(123_457)),
            ("0.1234564999", Ok(123_456)),
            ("3", Ok(3_000_000)),
            ("3e0", Ok(3_000_000)),
            ("3E+2", Ok(300_000_000)),
            ("0.3e1", Ok(3_000_000)),
            ("18446744073709.551615", Ok(u64::MAX)),
            ("18446744073709.551614", Ok(u64::MAX - 1)),
            ("18446744073709.5516145", Ok(u64::MAX)),
            ("18446744073709.5516155", Ok(u64::MAX)),
            ("18446744073710", Ok(u64::MAX)),
            ("1e400", Ok(u64::MAX)),
            ("1e99999999999999999999", Ok(u64::MAX)),
            ("1e-400", Ok(0)),
            ("1e-99999999999999999999", Ok(0)),
            ("5e-7", Ok(1)),
            ("4.9e-7", Ok(0)),
            ("0.0000004999999999999999999", Ok(0)),
            ("-0.000001", Err(CostProblem::Negative)),
            ("-1e-400", Err(CostProblem::Negative)),
            ("-3", Err(CostProblem::Negative)),
        ] {
            assert_eq!(convert(lexeme), expected, "{lexeme}");
        }
        let long = format!("0.{}1", "0".repeat(1_022));
        assert_eq!(long.len(), 1_025);
        assert_eq!(convert(&long), Err(CostProblem::TooLong));
        let at = format!("0.{}1", "0".repeat(1_021));
        assert_eq!(convert(&at), Ok(0));
    }

    #[test]
    fn clamp_is_exact_within_the_lexeme_bound() {
        // At the lexeme bound, the clamp still decides the same: 1,021
        // fraction digits and an exponent of 10,000 saturate, and one of
        // -10,000 rounds to 0.
        let big = format!("0.{}1e10000", "0".repeat(1_015));
        assert!(big.len() <= MAX_COST_LEXEME_BYTES);
        assert_eq!(convert(&big), Ok(u64::MAX));
        let small = format!("{}e-10000", "9".repeat(1_000));
        assert_eq!(convert(&small), Ok(0));
        assert_eq!(
            clamped_exponent("123456789012345678901234567890"),
            EXPONENT_CLAMP
        );
        assert_eq!(
            clamped_exponent("-123456789012345678901234567890"),
            -EXPONENT_CLAMP
        );
        assert_eq!(clamped_exponent("+7"), 7);
    }
}
