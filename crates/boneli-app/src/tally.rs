//! The `Tally` port: the runner's count of the planted cases' executions
//! in a plant pod (ADR-072, D12).
//!
//! `open` starts a session and gives the broker the pod takes; every
//! execution of a planted P1 case connects to the broker's socket and
//! writes one line, `<token> <case>`, before it does anything else.
//! `close` ends the session and gives back every line it received, in
//! the order received. The lines live in the runner, outside the pod, so
//! nothing the configuration does in the pod can take one back: a rerun,
//! a retry or an execution in a copy of the workspace adds lines, and the
//! builder refuses a run in which a case reported more than once (D12).
//! The broker answers nothing and never passes a descriptor (ADR-050,
//! D5). The production adapter belongs to the runner (#32), as the
//! egress proxy's does.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::sandbox::Broker;

/// The most lines a session keeps. A plant pod's runs send at most four
/// lines each, one per P1 case: 4,096 lines hold 6 runs × 4 cases for
/// 170 suites, far above a configuration's suites, so a session that
/// fills it is flooded and its runs are refused.
pub const MAX_TALLY_LINES: usize = 4_096;

/// The longest line a session keeps, without its `\n`: a token of
/// [`crate::environment::plant_token`] (`boneli-plant-run-NN-` and an id) and a case
/// word, with room for an id of 200 bytes.
pub const MAX_TALLY_LINE_BYTES: usize = 256;

/// The broker name a plant pod's tally socket has: inside the pod it is
/// `/run/boneli/tally.sock` ([`crate::sandbox::BrokerName::socket_inside`]), the
/// path the plant templates connect to.
pub const TALLY_BROKER: &str = "tally";

/// The adapter's handle to a tally session. Opaque; the adapter issues it
/// and never issues the same handle twice.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TallySessionId(String);

impl TallySessionId {
    /// Wraps a handle the adapter issued.
    pub fn new(id: String) -> TallySessionId {
        TallySessionId(id)
    }

    /// The handle as issued.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An open session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TallySession {
    /// The session's handle.
    pub id: TallySessionId,
    /// The broker the plant pod takes, named [`TALLY_BROKER`].
    pub broker: Broker,
}

/// What a closed session received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TallyRecord {
    /// Every line, without its `\n`, in the order received. A connection
    /// may carry several lines; bytes after its last `\n` are a line too.
    pub lines: Vec<String>,
    /// `false` when the session dropped anything: a line over
    /// [`MAX_TALLY_LINE_BYTES`], one that is not UTF-8, or any line past
    /// [`MAX_TALLY_LINES`]. A caller that counts must not trust an
    /// incomplete record.
    pub complete: bool,
}

/// Why the tally did not do what was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TallyError {
    /// No session with this handle is open: never opened, or closed.
    UnknownSession,
    /// The tally could not be started, reached or stopped.
    Failed {
        /// What went wrong.
        detail: String,
    },
}

impl fmt::Display for TallyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TallyError::UnknownSession => f.write_str("unknown tally session"),
            TallyError::Failed { detail } => write!(f, "the tally failed: {detail}"),
        }
    }
}

impl core::error::Error for TallyError {}

/// Tally sessions for plant pods.
pub trait Tally {
    /// Opens a session with its own broker socket.
    fn open(&self) -> Result<TallySession, TallyError>;

    /// Ends the session and gives every line it received, only its own,
    /// after every connection made before the call has been read to its
    /// end. A session already closed, or never opened, is
    /// [`TallyError::UnknownSession`].
    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError>;
}
