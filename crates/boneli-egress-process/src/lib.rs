//! Boneli adapter: the `Egress` port over the `boneli-egress` binary
//! (ADR-006, ADR-072 D8, ADR-093 D8).
//!
//! [`EgressProcess`] starts one proxy process per session, with exactly the
//! session's hosts as its allowlist and a Unix socket of its own. The proxy
//! writes its connection log to standard output and holds no store, since
//! it parses hostile bytes (ADR-006, D8); this adapter drains that stream
//! from a thread and hands the bytes back exactly as they were written.
//!
//! - `open` returns once the proxy wrote its `start` record, which it does
//!   after the bind and the NAT64 discovery (ADR-006, D1).
//! - [`EgressProcess::finish`] ends the session and gives the log with how
//!   the session ended ([`SessionEnd`]), so a caller that keeps every log
//!   as evidence also has the log of a session that failed.
//! - `close`, the port's operation, is `finish` plus the record of the
//!   connections, and an error for every end but the whole one.
#![doc(test(attr(forbid(unsafe_code))))]

mod log;
mod process;

pub use process::{
    EGRESS_BROKER, EgressProcess, EgressProcessConfig, Finished, MAX_LOG_BYTES, MAX_SOCKET_BYTES,
    READY_BOUND, STDERR_TAIL_BYTES, SessionEnd,
};
