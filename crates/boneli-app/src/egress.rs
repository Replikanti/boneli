//! The `Egress` port: a session of the egress proxy for one prepare
//! (ADR-072, D8; ADR-006).
//!
//! `open` starts a session that allows exactly the given hosts and gives
//! the broker a `Prepare` pod connects through; `close` ends it and gives
//! back what it saw: its log, the connections to each allowed host and
//! every host it refused. The builder reports the refused hosts to the
//! agent (R2 of #14) and adopts only the allowed hosts the prepare
//! connected to (ADR-072, D5). The production adapter, which starts
//! `boneli-egress`, is `boneli-egress-process` (ADR-093, D8).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::sandbox::Broker;

/// The adapter's handle to an egress session. Opaque; the adapter issues
/// it and never issues the same handle twice.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EgressSessionId(String);

impl EgressSessionId {
    /// Wraps a handle the adapter issued.
    pub fn new(id: String) -> EgressSessionId {
        EgressSessionId(id)
    }

    /// The handle as issued.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An open session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressSession {
    /// The session's handle.
    pub id: EgressSessionId,
    /// The broker a pod connects through.
    pub broker: Broker,
}

/// What a closed session saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressRecord {
    /// The session's log as the proxy wrote it.
    pub log: Vec<u8>,
    /// Each host the session allowed and the connections made to it, in
    /// the order `open` got them, hosts without a connection included.
    pub connections: Vec<(String, u64)>,
    /// Each host the session refused, once, in the order first refused.
    pub refused: Vec<String>,
}

/// Why the egress proxy did not do what was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EgressError {
    /// `open` got no host: a session that allows nothing is no session,
    /// and a configuration without egress takes no broker.
    NoHosts,
    /// No session with this handle is open: never opened, or closed.
    UnknownSession,
    /// The proxy could not be started, reached or stopped.
    Failed {
        /// What went wrong.
        detail: String,
    },
}

impl fmt::Display for EgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EgressError::NoHosts => f.write_str("an egress session needs at least one host"),
            EgressError::UnknownSession => f.write_str("unknown egress session"),
            EgressError::Failed { detail } => write!(f, "the egress proxy failed: {detail}"),
        }
    }
}

impl core::error::Error for EgressError {}

/// Egress sessions for prepare pods.
pub trait Egress {
    /// Opens a session that allows exactly `hosts` (canonical
    /// `host:port`). No host is [`EgressError::NoHosts`].
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError>;

    /// Ends the session and gives what it saw, only its own. A session
    /// already closed, or never opened, is [`EgressError::UnknownSession`].
    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError>;
}
