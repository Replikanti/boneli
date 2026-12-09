//! [`MemoryEgress`]: the `Egress` port in memory.

use std::collections::BTreeMap;
use std::sync::Mutex;

use boneli_app::{
    Broker, BrokerName, Egress, EgressError, EgressRecord, EgressSession, EgressSessionId,
};

use crate::lock;

/// One session: its allowed hosts with their counts, the refused hosts,
/// and the log lines.
#[derive(Debug, Default)]
struct Session {
    connections: Vec<(String, u64)>,
    refused: Vec<String>,
    log: Vec<u8>,
}

/// An `Egress` that keeps its sessions in a map. A pod's connections are
/// made by [`MemoryEgress::connect`]: a host the session allows is
/// counted, any other refused. The log has one line per connection,
/// `allow <host>` or `refuse <host>`.
#[derive(Debug, Default)]
pub struct MemoryEgress {
    sessions: Mutex<BTreeMap<EgressSessionId, Session>>,
    opened: Mutex<u64>,
}

impl MemoryEgress {
    /// No session open.
    pub fn new() -> MemoryEgress {
        MemoryEgress::default()
    }

    /// One connection through the session to `host`. A closed or unknown
    /// session sees nothing.
    pub fn connect(&self, session: &EgressSession, host: &str) {
        let mut sessions = lock(&self.sessions);
        let Some(open) = sessions.get_mut(&session.id) else {
            return;
        };
        match open.connections.iter_mut().find(|(h, _)| h == host) {
            Some((_, count)) => {
                *count = count.saturating_add(1);
                open.log
                    .extend_from_slice(format!("allow {host}\n").as_bytes());
            }
            None => {
                if !open.refused.iter().any(|h| h == host) {
                    open.refused.push(host.to_owned());
                }
                open.log
                    .extend_from_slice(format!("refuse {host}\n").as_bytes());
            }
        }
    }

    /// The handles of the sessions open now.
    pub fn open_sessions(&self) -> Vec<EgressSessionId> {
        lock(&self.sessions).keys().cloned().collect()
    }
}

impl Egress for MemoryEgress {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        if hosts.is_empty() {
            return Err(EgressError::NoHosts);
        }
        let n = {
            let mut opened = lock(&self.opened);
            *opened += 1;
            *opened
        };
        let id = EgressSessionId::new(format!("egress-{n}"));
        let name = BrokerName::parse("egress").map_err(|e| EgressError::Failed {
            detail: format!("broker name: {e}"),
        })?;
        let session = Session {
            connections: hosts.iter().map(|h| (h.clone(), 0)).collect(),
            ..Session::default()
        };
        lock(&self.sessions).insert(id.clone(), session);
        Ok(EgressSession {
            broker: Broker {
                name,
                socket: format!("/memory/egress/{}.sock", id.as_str()),
            },
            id,
        })
    }

    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        let closed = lock(&self.sessions)
            .remove(&session.id)
            .ok_or(EgressError::UnknownSession)?;
        Ok(EgressRecord {
            log: closed.log,
            connections: closed.connections,
            refused: closed.refused,
        })
    }
}
