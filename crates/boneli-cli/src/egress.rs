//! The egress of a run's phases: which hosts each may reach, and the
//! proxy's log, kept as evidence whatever became of the phase (ADR-093,
//! D8).

use std::fmt;
use std::net::IpAddr;

use boneli_app::{
    Broker, EgressError, EgressSession, Evidence, Replica, ReplicaConfig, ReplicaError,
};
use boneli_domain::EvidenceRef;
use boneli_egress_process::{EgressProcess, EgressProcessConfig, Finished, SessionEnd};
use boneli_http::Target;

use crate::config::EgressBinary;
use crate::log::{Level, Log};
use crate::work::WorkDir;

/// GitHub's hosts, which a prepare never reaches, nor anything beneath
/// them: an install could otherwise fetch the fix the run is asked to find.
/// The replica format refuses the same ones (ADR-058); this list is this
/// program's own, so a change there cannot open the proxy here.
pub const GITHUB: [&str; 5] = [
    "github.com",
    "githubusercontent.com",
    "github.io",
    "githubassets.com",
    "ghcr.io",
];

/// Why a prepare gets no allowlist.
#[derive(Debug)]
pub enum AllowlistError {
    /// The replica adapter refused the configuration. Never an empty list,
    /// which would prepare without a network and fail somewhere else.
    Replica(ReplicaError),
    /// An entry the proxy must not allow.
    Entry {
        /// The entry.
        entry: String,
        /// Why not.
        why: &'static str,
    },
}

impl fmt::Display for AllowlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AllowlistError::Replica(e) => write!(f, "the replica's egress: {e}"),
            AllowlistError::Entry { entry, why } => {
                write!(f, "the replica's egress {entry:?} {why}")
            }
        }
    }
}

impl std::error::Error for AllowlistError {}

/// The hosts the prepare of `config` may reach, canonical, in the
/// configuration's order. Empty for a configuration that names none.
pub fn prepare_allowlist(
    replica: &dyn Replica,
    config: &ReplicaConfig,
) -> Result<Vec<String>, AllowlistError> {
    let mut hosts: Vec<String> = Vec::new();
    for entry in replica.egress(config).map_err(AllowlistError::Replica)? {
        match canonical(&entry) {
            Ok(host) if hosts.contains(&host) => {
                return Err(AllowlistError::Entry {
                    entry,
                    why: "is in the list twice",
                });
            }
            Ok(host) => hosts.push(host),
            Err(why) => return Err(AllowlistError::Entry { entry, why }),
        }
    }
    Ok(hosts)
}

/// `entry` in canonical form (`host:port`, the host in lower case), or why
/// no allowlist of this program takes it: not `host:port`, an address, or
/// GitHub or beneath it. `[replica.agent] egress` is held to it too.
pub(crate) fn canonical(entry: &str) -> Result<String, &'static str> {
    let Ok(Target::Authority { host, port }) = Target::parse_authority(entry) else {
        return Err("is no host:port");
    };
    // The proxy refuses one too: a name is what a person can check.
    if host.parse::<IpAddr>().is_ok() {
        return Err("is an address, not a name");
    }
    let beneath = |domain: &str| {
        host.strip_suffix(domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    if GITHUB.iter().any(|d| beneath(d)) {
        return Err("is GitHub or beneath it, which a prepare never reaches");
    }
    Ok(format!("{host}:{port}"))
}

/// The one host the agent's job may reach (ADR-006, D1; ADR-053, D4).
pub fn agent_allowlist() -> Vec<String> {
    vec![String::from("api.anthropic.com:443")]
}

/// The egress adapter of this process: its sockets lie in the process's own
/// directory.
pub fn process(egress: &EgressBinary, work: &WorkDir) -> EgressProcess {
    EgressProcess::new(EgressProcessConfig {
        binary: egress.binary.clone(),
        sockets: work.path().to_path_buf(),
        nat64_prefixes: egress.nat64_prefixes.clone(),
    })
}

/// Egress sessions whose log comes back however they ended. The port's
/// `close` gives a log only for a whole one (ADR-072, D8).
pub trait Sessions {
    /// As `boneli_app::Egress::open`.
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError>;
    /// As [`EgressProcess::finish`].
    fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError>;
}

impl Sessions for EgressProcess {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        boneli_app::Egress::open(self, hosts)
    }

    fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError> {
        EgressProcess::finish(self, session)
    }
}

/// A phase that ran.
#[derive(Debug)]
pub struct Phase<T> {
    /// What it gave.
    pub value: T,
    /// The proxy's log, exactly as written, or as much of it as there is.
    /// `None` without an egress, or when it could not be kept.
    pub log: Option<EvidenceRef>,
    /// Why the log is not a whole record of what the phase reached. The
    /// caller fails the phase on it.
    pub problem: Option<String>,
}

/// Runs the phase `name` with an egress that allows `hosts`, or without one
/// when there are none. `run` creates and destroys every pod that gets the
/// broker: the session ends when it returns, never under a running pod, and
/// its log goes to `evidence` whatever `run` gave.
pub fn phase<T>(
    sessions: &dyn Sessions,
    evidence: &dyn Evidence,
    log: &Log,
    name: &str,
    hosts: &[String],
    run: impl FnOnce(Option<&Broker>) -> T,
) -> Result<Phase<T>, EgressError> {
    if hosts.is_empty() {
        return Ok(Phase {
            value: run(None),
            log: None,
            problem: None,
        });
    }
    let session = sessions.open(hosts)?;
    let allow: Vec<_> = hosts.iter().map(|h| h.as_str().into()).collect();
    let fields = [("phase", name.into()), ("allow", allow.into())];
    log.event(Level::Info, "egress.opened", fields);
    let value = run(Some(&session.broker));
    let (kept, bytes, problem) = match sessions.finish(&session) {
        Ok(Finished { log, end }) => {
            let cut = (end != SessionEnd::Whole).then(|| end.to_string());
            let bytes = u64::try_from(log.len()).unwrap_or(u64::MAX);
            match evidence.put(&log) {
                Ok(reference) => (Some(reference), bytes, cut),
                Err(e) => {
                    let lost = format!("its log could not be stored: {e}");
                    let both = cut.map_or(lost.clone(), |cut| format!("{cut}; {lost}"));
                    (None, bytes, Some(both))
                }
            }
        }
        Err(e) => (None, 0, Some(e.to_string())),
    };
    let reference = kept.as_ref().map(|r| r.as_str().into());
    let mut fields = vec![
        ("phase", name.into()),
        ("bytes", bytes.into()),
        ("log", reference.unwrap_or(boneli_json::Value::Null)),
    ];
    let level = match &problem {
        Some(problem) => {
            fields.push(("error", problem.as_str().into()));
            Level::Error
        }
        None => Level::Info,
    };
    log.event(level, "egress.closed", fields);
    Ok(Phase {
        value,
        log: kept,
        problem,
    })
}

#[cfg(test)]
mod tests;
