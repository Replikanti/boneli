//! The probe side of the host tests: this binary inside a container.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use boneli_app::{ExecResult, ExitStatus};

/// The prefix of a probe's output lines.
const PREFIX: &str = "BONELI_PROBE ";

/// What a probe found, by key.
pub(super) struct Findings(BTreeMap<String, i32>);

impl Findings {
    /// The errno of `key`, `None` for a success.
    pub(super) fn errno(&self, key: &str) -> Option<i32> {
        match self.0.get(key) {
            Some(0) => None,
            Some(errno) => Some(*errno),
            None => panic!("the probe said nothing of {key}: {:?}", self.0),
        }
    }
}

/// The `BONELI_PROBE key=errno` lines of a probe, which must have exited 0.
pub(super) fn findings(out: &ExecResult) -> Findings {
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status, ExitStatus::Code(0), "probe: {text}");
    let mut found = BTreeMap::new();
    for line in text.lines() {
        if let Some((_, rest)) = line.split_once(PREFIX) {
            let (key, errno) = rest.rsplit_once('=').expect("key=errno");
            found.insert(key.to_string(), errno.parse().expect("an errno"));
        }
    }
    Findings(found)
}

/// Runs `action` and prints its findings.
pub(super) fn main(action: &str) {
    assert_eq!(action, "connect", "the one probe action");
    let targets = std::env::var("TARGETS").expect("the targets");
    for target in targets.split(',') {
        let errno = match connect(target) {
            Ok(()) => 0,
            Err(e) => e
                .raw_os_error()
                .unwrap_or_else(|| panic!("{target}: {e}, which is no errno")),
        };
        println!("{PREFIX}{target}={errno}");
    }
}

/// Connects to `tcp/<address>`, `udp/<address>` or `unix/<path>`.
fn connect(target: &str) -> std::io::Result<()> {
    let (kind, at) = target.split_once('/').expect("a kind and a target");
    let address = || -> SocketAddr { at.parse().expect("an address") };
    match kind {
        "tcp" => TcpStream::connect_timeout(&address(), Duration::from_secs(10)).map(|_| ()),
        "udp" => {
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            socket.connect(address())
        }
        "unix" => UnixStream::connect(at).map(|_| ()),
        _ => panic!("unknown kind {kind}"),
    }
}
