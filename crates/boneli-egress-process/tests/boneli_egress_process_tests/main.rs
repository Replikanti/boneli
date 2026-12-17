//! The adapter on the real `boneli-egress`.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use boneli_app::{EgressSession, contract};
use boneli_egress_process::{EgressProcess, EgressProcessConfig};

/// The variable that names the egress proxy's binary; a relative path is
/// taken from the workspace root.
const EGRESS_VAR: &str = "BONELI_EGRESS_BINARY";

fn egress_binary() -> PathBuf {
    let named = std::env::var_os(EGRESS_VAR)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            panic!("this test needs {EGRESS_VAR} (cargo build --release --locked -p boneli-egress)")
        });
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(named);
    path.canonicalize()
        .unwrap_or_else(|e| panic!("{EGRESS_VAR} {}: {e}", path.display()))
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `Egress` contract suite (ADR-072, D8) on the real proxy: a CONNECT
/// through the session's socket, its answer read to the end of the head.
/// The allowed names are reserved (`.example`) and do not resolve; the
/// proxy logs `allowed` before it resolves, which is what a connection is
/// to this adapter.
#[test]
#[ignore = "network: the boneli-egress binary BONELI_EGRESS_BINARY names resolves ipv4only.arpa"]
fn egress_process_passes_the_contract() {
    let binary = egress_binary();
    let scratch = Scratch(
        std::env::temp_dir()
            .canonicalize()
            .expect("the temp dir")
            .join(format!("bep-contract-{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&scratch.0);
    std::fs::create_dir(&scratch.0).expect("mkdir");
    std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let next = std::cell::Cell::new(0u32);
    let make = || {
        next.set(next.get() + 1);
        let sockets = scratch.0.join(next.get().to_string());
        std::fs::create_dir(&sockets).expect("mkdir");
        EgressProcess::new(EgressProcessConfig {
            binary: binary.clone(),
            sockets,
            nat64_prefixes: vec![String::from("64:ff9b::/96")],
        })
    };
    let connect = |_: &EgressProcess, session: &EgressSession, host: &str| {
        let mut stream = UnixStream::connect(&session.broker.socket).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .expect("a read timeout");
        write!(stream, "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n").expect("write");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => break,
            }
        }
        assert!(
            head.starts_with(b"HTTP/1.1 4") || head.starts_with(b"HTTP/1.1 5"),
            "the proxy answered {:?}",
            String::from_utf8_lossy(&head)
        );
    };
    contract::egress::run(make, connect).unwrap_or_else(|v| panic!("{v:?}"));
}
