//! `TlsDial` against a local rustls server on 127.0.0.1 (ADR-009, D10 and
//! D12; moved here from boneli-oci by ADR-014, D4): the request deadline
//! holds below TLS, and a host outside the ADR-003 grammar is refused
//! before anything is resolved or dialed. The name is resolved by the
//! configuration's resolver under the same deadline (ADR-022). The server
//! and its certificates are this crate's TLS test fixtures.

mod common;

use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use boneli_https::{ConnectOptions, Dial, Error, Resolver, Roots, TlsConfig, TlsDial};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};

const CA: &[u8] = include_bytes!("data/ca.pem");
const LEAF: &[u8] = include_bytes!("data/leaf.pem");
const LEAF_KEY: &[u8] = include_bytes!("data/leaf.key");

/// Bounds every blocking call of the server, so that a bug ends in a
/// failure instead of a hang; far above any local delivery time.
const GUARD: Duration = Duration::from_secs(10);

/// A dial with connect, handshake and io timeouts that never fire before
/// a test's deadline.
fn dial(config: TlsConfig) -> TlsDial {
    TlsDial::new(
        config,
        ConnectOptions::new(GUARD, GUARD, GUARD).expect("options"),
    )
}

/// The test CA as the only root.
fn roots() -> Roots {
    let mut roots = Roots::empty();
    assert_eq!(roots.add_pem(CA).expect("test CA"), 1);
    roots
}

fn config() -> TlsConfig {
    TlsConfig::new(roots()).expect("config")
}

/// A dial whose names resolve through `resolver`.
fn dial_with(resolver: Resolver) -> TlsDial {
    dial(config().with_resolver(resolver))
}

/// The `localhost` leaf, TLS 1.3 and 1.2, no session tickets, so the only
/// record after the handshake is the one the test writes.
fn server_config() -> Arc<ServerConfig> {
    let chain = CertificateDer::pem_slice_iter(LEAF)
        .collect::<Result<Vec<_>, _>>()
        .expect("cert PEM");
    let key = PrivateKeyDer::from_pem_slice(LEAF_KEY).expect("key PEM");
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("server cert");
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

/// Accepts one connection, completes the handshake, then sends one
/// application data record of 16,000 B: one byte every `every` until
/// `deadline`, then the rest at once. Returns how many bytes it sent
/// before the deadline.
fn drip_server(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    every: Duration,
    deadline: Instant,
) -> thread::JoinHandle<io::Result<usize>> {
    thread::spawn(move || {
        let (mut tcp, _) = listener.accept()?;
        tcp.set_read_timeout(Some(GUARD))?;
        tcp.set_write_timeout(Some(GUARD))?;
        let mut conn = ServerConnection::new(config).map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        conn.writer().write_all(&[b'x'; 16_000])?;
        let mut record = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut record)?;
        }
        let mut sent = 0;
        for byte in &record {
            if Instant::now() >= deadline || tcp.write_all(std::slice::from_ref(byte)).is_err() {
                break;
            }
            sent += 1;
            thread::sleep(every.min(deadline.saturating_duration_since(Instant::now())));
        }
        // The client may have left already.
        let _ = tcp.write_all(&record[sent..]);
        Ok(sent)
    })
}

/// A peer that sends one TLS record a byte at a time, each byte well within
/// the io timeout: the read above TLS waits for the whole record, so only
/// the deadline on the socket below TLS ends it. The peer sends the rest
/// of the record once the deadline has passed, so a read that outlived it
/// would return the record. Every read of the socket checks the deadline,
/// and rustls reads at most 4,096 B at a time, so at most one read, begun
/// before the deadline, gets bytes sent after it, and the record needs
/// four; a rustls that read the whole record at once would fail this test.
#[test]
fn tls_read_stops_at_the_deadline() {
    let server_config = server_config();
    common::until_conclusive(|budget| {
        // Built before the deadline is taken: none of it needs the
        // deadline, and on a loaded host it would use it up. Classical:
        // the hybrid key exchange is most of a debug build's handshake,
        // and the deadline code is the same.
        let dial = dial(TlsConfig::classical(roots()).expect("config"));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let config = Arc::clone(&server_config);
        let deadline = Instant::now() + budget;
        let server = drip_server(listener, config, budget / 10, deadline);
        let timed_out = |err: &io::Error| {
            assert!(Instant::now() >= deadline, "before the deadline: {err:?}");
            assert!(
                matches!(
                    err.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ),
                "{err:?}"
            );
        };
        let mut stream = match dial.dial("localhost", port, deadline) {
            Ok(stream) => stream,
            Err(err) => {
                // The handshake used the deadline up. The server is not
                // joined: a dial that never connected leaves it in accept.
                timed_out(&err);
                return false;
            }
        };
        let began = Instant::now() < deadline;
        let mut buf = [0u8; 1024];
        let err = stream
            .read(&mut buf)
            .expect_err("a record completed after the deadline came through");
        timed_out(&err);
        drop(stream);
        // A server error: the client left before its handshake ended.
        let sent = server.join().expect("server thread").unwrap_or(0);
        began && sent > 0
    });
}

/// `until_conclusive` stops at the first conclusive attempt, doubles the
/// budget for each further one, and fails after the sixth.
#[test]
fn until_conclusive_doubles_the_budget_and_gives_up() {
    let millis = |conclusive: usize| {
        let mut seen = Vec::new();
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            common::until_conclusive(|budget| {
                seen.push(budget.as_millis());
                seen.len() == conclusive
            });
        }));
        (
            seen,
            run.map_err(|e| e.downcast::<String>().expect("message")),
        )
    };
    assert!(matches!(millis(1), (seen, Ok(())) if seen == [300]));
    let all = [300, 600, 1_200, 2_400, 4_800, 9_600];
    assert!(matches!(millis(6), (seen, Ok(())) if seen == all));
    let (seen, run) = millis(7);
    assert_eq!(seen, all);
    let message = run.expect_err("no attempt was conclusive");
    assert!(
        message.contains("never began before its deadline") && message.contains("9.6s"),
        "{message}"
    );
}

/// Hosts outside the ADR-003 grammar, among them numeric forms that
/// `getaddrinfo` reads as IPv4 addresses, are refused before any name is
/// resolved or any connection made (ADR-003, item 3).
#[test]
fn invalid_hosts_rejected_before_dialing() {
    let dial = dial(config());
    for host in [
        "l\u{43e}calhost",
        "",
        "[::1]",
        "2130706433",
        "127.1",
        "0x7f000001",
        "0177.0.0.1",
        "10.1",
        "LOCALHOST",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let err = match dial.dial(host, port, Instant::now() + GUARD) {
            Ok(_) => panic!("{host:?}: dialed"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{host:?}: {err:?}");
        assert_eq!(
            listener.accept().err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock),
            "{host:?}: nothing dialed"
        );
    }
    // Port zero is refused the same way.
    let err = match dial.dial("localhost", 0, Instant::now() + GUARD) {
        Ok(_) => panic!("port 0: dialed"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err:?}");
}

/// A name server that receives every query and never answers (ADR-006's
/// measurement): the dial fails with `TimedOut` at the request deadline,
/// not after the resolver's 3.75 s of tries (#81, first criterion), and no
/// query is sent once it returned (second criterion): a lookup left
/// running would send one at 500 ms (`Stalled::call_site_resolver`).
#[test]
fn dial_fails_at_the_deadline_on_a_stalled_resolver() {
    let stalled = common::Stalled::start();
    let dial = dial_with(stalled.call_site_resolver());
    let start = Instant::now();
    let err = match dial.dial(
        "stalled.boneli.test",
        443,
        start + Duration::from_millis(300),
    ) {
        Ok(_) => panic!("dialed"),
        Err(e) => e,
    };
    let elapsed = start.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err:?}");
    assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    // One try: the A and the AAAA query; even counts up to three tries
    // tolerate CI jitter.
    let sent = stalled.take();
    assert!(
        sent.is_multiple_of(2) && (2..=6).contains(&sent),
        "{sent} queries"
    );
    thread::sleep(Duration::from_millis(600));
    assert_eq!(stalled.take(), 0, "a query after the dial returned");
}

/// The address the resolver found is the one dialed: `name.boneli.test`
/// is 127.0.0.1 only through the fake name server, and the test server
/// there presents a leaf for `localhost` and `127.0.0.1`, so the dial
/// reaches it and fails on the certificate's name.
#[test]
fn dial_uses_the_resolvers_address() {
    let names = common::Loopback::start();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = thread::spawn(move || -> io::Result<()> {
        let (mut tcp, _) = listener.accept()?;
        tcp.set_read_timeout(Some(GUARD))?;
        tcp.set_write_timeout(Some(GUARD))?;
        let mut conn = ServerConnection::new(server_config()).map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        Ok(())
    });
    let err =
        match dial_with(names.resolver()).dial("name.boneli.test", port, Instant::now() + GUARD) {
            Ok(_) => panic!("a leaf for another name passed"),
            Err(e) => e,
        };
    let inner = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<Error>())
        .expect("the TLS client's error");
    assert!(
        matches!(
            inner,
            Error::Tls(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. }
            ))
        ),
        "{inner:?}"
    );
    // Only the server on 127.0.0.1 has that leaf, so the handshake ran
    // there; it ends with the client's alert.
    let _ = server.join().expect("server thread");
}
