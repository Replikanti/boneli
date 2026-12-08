//! The probe: this test binary re-executed inside a pod, for what std can
//! do and a shell cannot (TCP and IPv6 connects with their errno). It
//! prints one `BSHIM <key>=<value>` line per finding.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use boneli_app::ExecResult;

use crate::support::{ACTION_VAR, text};

/// What a probe line starts with.
const MARK: &str = "BSHIM ";

fn say(key: &str, value: impl std::fmt::Display) {
    println!("{MARK}{key}={value}");
}

/// The probe's findings in an exec's output.
pub fn findings(out: &ExecResult) -> BTreeMap<String, String> {
    text(&out.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix(MARK)?.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("the probe needs {name}"))
}

/// The errno of a connect to `addr`, or `ok`.
fn connect(addr: &str) -> String {
    let addr: SocketAddr = addr.parse().expect("an address");
    match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(_) => String::from("ok"),
        Err(e) => e.raw_os_error().map_or(e.to_string(), |n| n.to_string()),
    }
}

/// Sends `request` to `addr`, half-closes and reads to the end; retries a
/// refused connect until [`crate::support::HANG`].
fn round_trip(addr: &str, request: &[u8]) -> String {
    let deadline = Instant::now() + crate::support::HANG;
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return format!("connect failed: {e}"),
        }
    };
    if let Err(e) = s.write_all(request) {
        return format!("write failed: {e}");
    }
    let _ = s.shutdown(Shutdown::Write);
    let mut back = Vec::new();
    match s.read_to_end(&mut back) {
        Ok(_) => String::from_utf8_lossy(&back).into_owned(),
        Err(e) => format!("read failed: {e}"),
    }
}

/// The ports in LISTEN of `/proc/net/tcp` and `/proc/net/tcp6`, sorted.
fn listening() -> String {
    let mut ports = Vec::new();
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.get(3) == Some(&"0A")
                && let Some(port) = fields.get(1).and_then(|a| a.rsplit(':').next())
                && let Ok(port) = u16::from_str_radix(port, 16)
            {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

pub fn main(action: &str) {
    match action {
        // A round trip through PORT.
        "relay" => say(
            "reply",
            round_trip(&format!("127.0.0.1:{}", var("PORT")), b"ping"),
        ),
        // What loopback reaches under the shim (ADR-050, D6).
        "loopback" => {
            let port = var("PORT");
            let dead = var("DEAD");
            let _ = writeln!(std::io::stderr(), "probe: own stderr");
            say("reply", round_trip(&format!("127.0.0.1:{port}"), b"ping"));
            say("unforwarded", connect("127.0.0.1:1999"));
            // The dead broker's client sees the end of the stream at once.
            say("dead", round_trip(&format!("127.0.0.1:{dead}"), b""));
            // A reset: the broker greets, the client closes unread.
            let s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
            let mut one = [0u8; 1];
            let _ = s.peek(&mut one);
            drop(s);
            // `localhost:<port>` tries ::1 first where loopback has it: the
            // shim listens there too, so it reaches the broker as well.
            let lo6 = std::fs::read_to_string("/proc/net/if_inet6")
                .unwrap_or_default()
                .lines()
                .any(|l| l.starts_with("00000000000000000000000000000001 "));
            say("lo6", if lo6 { "yes" } else { "no" });
            if lo6 {
                say("v6", round_trip(&format!("[::1]:{port}"), b"ping6"));
            } else {
                say("v6", connect(&format!("[::1]:{port}")));
            }
            say("listening", listening());
            for target in var("UNREACHABLE").split(',').filter(|t| !t.is_empty()) {
                say(&format!("to {target}"), connect(target));
            }
        }
        // Output from a second thread of the program (ADR-062, D2): its
        // writes carry the program's pid.
        "threads" => {
            say("main", "yes");
            std::thread::spawn(|| say("thread", "yes"))
                .join()
                .expect("the thread");
        }
        other => panic!("unknown probe action {other:?}"),
    }
    let _ = std::io::stdout().flush();
}

/// The probe mode of this binary; a no-op in a normal test run.
#[test]
fn probe_mode() {
    if let Some(action) = std::env::var_os(ACTION_VAR) {
        main(&action.to_string_lossy());
    }
}
