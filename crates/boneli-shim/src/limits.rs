//! The descriptor budget (ADR-050, D6): before it binds anything the shim
//! checks that `8 + 130 × N` descriptors fit its soft "Max open files", so
//! the relay never meets `EMFILE` at its cap. The 8 are the three standard
//! descriptors, the `signalfd` and four transient ones (the pipe that
//! reports a failed `execve`, one file being read, one spare); each of the
//! N forwards takes its two listeners (`127.0.0.1` and `[::1]`) and two sockets for each of its
//! [`MAX_CONNECTIONS`]. The usual soft limit of 1,024 admits 7 forwards
//! (918) and refuses 8 (1,048).
//!
//! With `--relay-output` the shim holds [`RELAY`] more (ADR-062, D4): the
//! two socket ends it reads, the two ends the program gets until
//! `Init::spawn` closes them here, and a copy each of its own descriptors
//! 1 and 2, which the relay writes to. 7 forwards then need 924 and pass
//! at 1,024, and 8 need 1,054 and are refused: the same 7/8 boundary.

use std::fmt;

use crate::relay::MAX_CONNECTIONS;

/// What every shim holds whatever its forwards: 3 standard descriptors, the
/// `signalfd` and 4 transient ones.
pub const BASE: u64 = 8;

/// What one forward holds at its cap: its two listeners and two sockets
/// per connection.
pub const PER_FORWARD: u64 = 2 + 2 * MAX_CONNECTIONS as u64;

/// What `--relay-output` adds: two socket ends of the shim, two of the
/// program until it is started, and copies of descriptors 1 and 2.
pub const RELAY: u64 = 6;

/// The descriptors `forwards` forwards need at their cap, with the output
/// relay when `relay`.
pub fn needed(forwards: usize, relay: bool) -> u64 {
    let relay = if relay { RELAY } else { 0 };
    BASE + relay + PER_FORWARD * forwards as u64
}

/// The soft limit on open files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Soft {
    /// At most this many.
    Limited(u64),
    /// No limit.
    Unlimited,
}

/// Why the budget is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetError {
    /// `/proc/self/limits` has no readable "Max open files" line.
    Unreadable(String),
    /// The forwards need more than the soft limit.
    TooMany {
        /// The forwards asked for.
        forwards: usize,
        /// What they need.
        needed: u64,
        /// The soft limit.
        soft: u64,
    },
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BudgetError::Unreadable(why) => {
                write!(f, "the open-file limit cannot be read: {why}")
            }
            BudgetError::TooMany {
                forwards,
                needed,
                soft,
            } => write!(
                f,
                "{forwards} forwards need {needed} descriptors, the soft open-file limit is {soft}"
            ),
        }
    }
}

/// The soft "Max open files" of a `/proc/<pid>/limits` text.
pub fn soft_open_files(limits: &str) -> Result<Soft, BudgetError> {
    let line = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))
        .ok_or_else(|| BudgetError::Unreadable(String::from("no \"Max open files\" line")))?;
    let soft = line
        .split_whitespace()
        .next()
        .ok_or_else(|| BudgetError::Unreadable(String::from("no soft limit")))?;
    if soft == "unlimited" {
        return Ok(Soft::Unlimited);
    }
    if soft.is_empty() || !soft.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BudgetError::Unreadable(format!("soft limit {soft:?}")));
    }
    soft.parse()
        .map(Soft::Limited)
        .map_err(|_| BudgetError::Unreadable(format!("soft limit {soft:?}")))
}

/// Whether `forwards`, with the output relay when `relay`, fit `soft`.
pub fn check(forwards: usize, relay: bool, soft: Soft) -> Result<(), BudgetError> {
    match soft {
        Soft::Unlimited => Ok(()),
        Soft::Limited(soft) if needed(forwards, relay) <= soft => Ok(()),
        Soft::Limited(soft) => Err(BudgetError::TooMany {
            forwards,
            needed: needed(forwards, relay),
            soft,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: &str = "Limit                     Soft Limit           Hard Limit           Units     \n\
Max cpu time              unlimited            unlimited            seconds   \n\
Max open files            1024                 524288               files     \n\
Max locked memory         8388608              8388608              bytes     \n";

    #[test]
    fn budget_arithmetic() {
        assert_eq!(PER_FORWARD, 130);
        assert_eq!(needed(0, false), 8);
        assert_eq!(needed(7, false), 918);
        assert_eq!(needed(8, false), 1048);
        let soft = soft_open_files(LIMITS).expect("readable");
        assert_eq!(soft, Soft::Limited(1024));
        assert_eq!(check(7, false, soft), Ok(()));
        assert_eq!(
            check(8, false, soft),
            Err(BudgetError::TooMany {
                forwards: 8,
                needed: 1048,
                soft: 1024
            })
        );
        // Both bounds inclusive.
        assert_eq!(check(7, false, Soft::Limited(918)), Ok(()));
        assert!(check(7, false, Soft::Limited(917)).is_err());
        assert_eq!(check(0, false, Soft::Limited(8)), Ok(()));
        assert!(check(0, false, Soft::Limited(7)).is_err());
        let unlimited = LIMITS.replace(
            "Max open files            1024 ",
            "Max open files            unlimited ",
        );
        assert_eq!(soft_open_files(&unlimited), Ok(Soft::Unlimited));
        assert_eq!(check(1_000_000, false, Soft::Unlimited), Ok(()));
        for broken in [
            "",
            "Max open files\n",
            "Max open files            -1      1   files\n",
            "Max open files            1e3     1   files\n",
        ] {
            assert!(soft_open_files(broken).is_err(), "{broken:?}");
        }
    }

    #[test]
    fn budget_with_relay() {
        assert_eq!(RELAY, 6);
        assert_eq!(needed(0, true), 14);
        assert_eq!(needed(7, true), 924);
        assert_eq!(needed(8, true), 1054);
        let soft = soft_open_files(LIMITS).expect("readable");
        // The usual limit keeps the 7/8 boundary of the shim without it.
        assert_eq!(check(7, true, soft), Ok(()));
        assert_eq!(
            check(8, true, soft),
            Err(BudgetError::TooMany {
                forwards: 8,
                needed: 1054,
                soft: 1024
            })
        );
        // Inclusive, with and without the relay.
        assert_eq!(check(7, true, Soft::Limited(924)), Ok(()));
        assert!(check(7, true, Soft::Limited(923)).is_err());
        assert_eq!(check(7, false, Soft::Limited(918)), Ok(()));
        assert!(check(7, false, Soft::Limited(917)).is_err());
        assert_eq!(check(0, true, Soft::Limited(14)), Ok(()));
        assert!(check(0, true, Soft::Limited(13)).is_err());
        assert_eq!(check(1_000_000, true, Soft::Unlimited), Ok(()));
    }
}
