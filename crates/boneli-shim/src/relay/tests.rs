//! The relay on real sockets: `127.0.0.1` listeners and Unix listeners in
//! a scratch directory, driven by [`Relay::step`] on the test's thread
//! while helper threads play client and broker. What a test asserts is
//! counted by the relay (`accepted`, `peak_buffered`, `wakeups`) or seen
//! at the far end; time only bounds a hang.

use super::*;
use std::io::ErrorKind;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

/// A hang bound: no test here needs more than a fraction of it.
const HANG: Duration = Duration::from_secs(60);

/// One poll's wait in the loops below.
const TICK: Duration = Duration::from_millis(20);

struct Setup {
    dir: PathBuf,
    relay: Relay,
    ports: Vec<u16>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A relay with one forward per broker socket name in `brokers`, each on
/// a free loopback port; the sockets are not created.
fn setup(tag: &str, brokers: &[&str]) -> Setup {
    let dir = crate::test_dir(tag);
    let mut listeners = Vec::new();
    let mut ports = Vec::new();
    for name in brokers {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a loopback port");
        ports.push(listener.local_addr().expect("its address").port());
        listeners.push((vec![listener], dir.join(name)));
    }
    let relay = Relay::new(listeners).expect("a relay");
    Setup { dir, relay, ports }
}

impl Setup {
    fn socket(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn connect(&self, forward: usize) -> TcpStream {
        TcpStream::connect((Ipv4Addr::LOCALHOST, self.ports[forward])).expect("connect")
    }

    /// Steps until `done`, failing after [`HANG`].
    fn until(&mut self, what: &str, mut done: impl FnMut(&Relay) -> bool) {
        let deadline = Instant::now() + HANG;
        while !done(&self.relay) {
            assert!(Instant::now() < deadline, "{what}: not within {HANG:?}");
            self.relay.step(None, Some(TICK)).expect("step");
        }
    }

    /// Steps until `thread` has finished, and returns its result.
    fn join<T>(&mut self, what: &str, thread: JoinHandle<T>) -> T {
        self.until(what, |_| thread.is_finished());
        thread.join().expect("the helper thread")
    }
}

/// A deterministic byte pattern, different per seed.
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|k| (k as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ seed)
        .collect()
}

/// A broker that, for each of `n` connections, reads to the end, then
/// writes `reply` and closes; returns what it read from each.
fn echoing_broker(listener: UnixListener, n: usize, reply: Vec<u8>) -> JoinHandle<Vec<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut got = Vec::new();
        for _ in 0..n {
            let (mut s, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).expect("read the request");
            s.write_all(&reply).expect("write the reply");
            got.push(buf);
        }
        got
    })
}

#[test]
fn round_trip_sizes() {
    for size in [0, 1, 16_383, 16_384, 16_385, 16_777_217] {
        // One direction at a time: the client sends `size` bytes and
        // half-closes, the broker answers with `size` other bytes.
        let mut s = setup("sizes", &["b.sock"]);
        let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
        let request = pattern(size, 1);
        let reply = pattern(size, 2);
        let broker = echoing_broker(listener, 1, reply.clone());
        let mut client = s.connect(0);
        let sent = request.clone();
        let client = std::thread::spawn(move || {
            client.write_all(&sent).expect("send");
            client.shutdown(Shutdown::Write).expect("half-close");
            let mut back = Vec::new();
            client.read_to_end(&mut back).expect("read the reply");
            back
        });
        let back = s.join("the client", client);
        let got = s.join("the broker", broker);
        assert_eq!(got.len(), 1);
        assert!(got[0] == request, "size {size}: the broker got other bytes");
        assert!(back == reply, "size {size}: the client got other bytes");
        s.until("the pair closes", |r| r.connections() == 0);
        assert!(s.relay.peak_buffered() <= BUFFER);

        // Both directions at once: the broker streams while it reads.
        let mut s = setup("both", &["b.sock"]);
        let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
        let up = pattern(size, 3);
        let down = pattern(size, 4);
        let to_send = down.clone();
        let broker = std::thread::spawn(move || {
            let (s, _) = listener.accept().expect("accept");
            let mut writer = s.try_clone().expect("clone");
            let send = std::thread::spawn(move || {
                writer.write_all(&to_send).expect("stream");
                writer.shutdown(Shutdown::Write).expect("half-close");
            });
            let mut got = Vec::new();
            (&s).read_to_end(&mut got).expect("read");
            send.join().expect("the sender");
            got
        });
        let client = s.connect(0);
        let mut writer = client.try_clone().expect("clone");
        let sent = up.clone();
        let send = std::thread::spawn(move || {
            writer.write_all(&sent).expect("send");
            writer.shutdown(Shutdown::Write).expect("half-close");
        });
        let read = std::thread::spawn(move || {
            let mut back = Vec::new();
            (&client).read_to_end(&mut back).expect("read");
            back
        });
        s.join("the client's sender", send);
        let back = s.join("the client's reader", read);
        let got = s.join("the broker", broker);
        assert!(
            got == up,
            "size {size}: both ways, the broker got other bytes"
        );
        assert!(
            back == down,
            "size {size}: both ways, the client got other bytes"
        );
        s.until("the pair closes", |r| r.connections() == 0);
    }
}

#[test]
fn half_close_both_ways() {
    // The client half-closes after its request; the broker answers, then
    // closes.
    let mut s = setup("half-client", &["b.sock"]);
    let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
    let broker = echoing_broker(listener, 1, b"answer".to_vec());
    let mut client = s.connect(0);
    client.write_all(b"request").expect("send");
    client.shutdown(Shutdown::Write).expect("half-close");
    let reader = std::thread::spawn(move || {
        let mut back = Vec::new();
        client.read_to_end(&mut back).expect("read");
        back
    });
    assert_eq!(s.join("the client", reader), b"answer");
    assert_eq!(s.join("the broker", broker), vec![b"request".to_vec()]);
    s.until("the pair closes", |r| r.connections() == 0);

    // The broker half-closes first, after its greeting; the client still
    // sends and gets its bytes through, then closes.
    let mut s = setup("half-broker", &["b.sock"]);
    let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
    let broker = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        s.write_all(b"greeting").expect("greet");
        s.shutdown(Shutdown::Write).expect("half-close");
        let mut got = Vec::new();
        s.read_to_end(&mut got).expect("read");
        got
    });
    let mut client = s.connect(0);
    let reader = std::thread::spawn(move || {
        let mut back = Vec::new();
        client
            .read_to_end(&mut back)
            .expect("read to the broker's end");
        client
            .write_all(b"after")
            .expect("send after the broker's end");
        client.shutdown(Shutdown::Write).expect("half-close");
        back
    });
    assert_eq!(s.join("the client", reader), b"greeting");
    assert_eq!(s.join("the broker", broker), b"after");
    s.until("the pair closes", |r| r.connections() == 0);
}

#[test]
fn cap_holds_the_65th() {
    let mut s = setup("cap", &["b.sock"]);
    let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
    let seen = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let counter = Arc::clone(&seen);
    let stopping = Arc::clone(&stop);
    // A broker that keeps every connection open until its client's end,
    // then closes it.
    let broker = std::thread::spawn(move || {
        listener.set_nonblocking(true).expect("nonblocking");
        let mut open = Vec::new();
        while !stopping.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((s, _)) => {
                    counter.fetch_add(1, Ordering::Relaxed);
                    open.push(std::thread::spawn(move || {
                        let mut sink = Vec::new();
                        let _ = (&s).read_to_end(&mut sink);
                    }));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
        for t in open {
            t.join().expect("a broker connection");
        }
    });
    let mut clients: Vec<TcpStream> = (0..=MAX_CONNECTIONS).map(|_| s.connect(0)).collect();
    s.until("64 connections", |r| r.connections() == MAX_CONNECTIONS);
    s.until("the broker sees 64", |_| {
        seen.load(Ordering::Relaxed) == MAX_CONNECTIONS
    });
    // The 65th waits in the listen backlog: more turns take nothing.
    for _ in 0..20 {
        s.relay.step(None, Some(TICK)).expect("step");
    }
    assert_eq!(s.relay.accepted(), MAX_CONNECTIONS as u64);
    assert_eq!(s.relay.connections(), MAX_CONNECTIONS);
    assert_eq!(seen.load(Ordering::Relaxed), MAX_CONNECTIONS);
    // One closes; the 65th is relayed.
    drop(clients.remove(0));
    s.until("the 65th is accepted", |r| r.accepted() == 65);
    s.until("the broker sees 65", |_| seen.load(Ordering::Relaxed) == 65);
    assert_eq!(s.relay.connections(), MAX_CONNECTIONS);
    drop(clients);
    s.until("every pair closes", |r| r.connections() == 0);
    stop.store(true, Ordering::Relaxed);
    s.join("the broker", broker);
}

#[test]
fn backpressure_is_bounded() {
    let mut s = setup("pressure", &["b.sock"]);
    let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
    let mut client = s.connect(0);
    let writer = std::thread::spawn(move || {
        // Blocks once every buffer on the way is full; ends with an error
        // when the test closes the broker.
        let _ = client.write_all(&pattern(1 << 20, 5));
    });
    s.until("the connection", |r| r.connections() == 1);
    let (broker, _) = listener.accept().expect("accept");
    // The broker reads nothing. The relay fills the Unix socket, then its
    // own buffer, and then stops reading the client.
    s.until("the buffer fills", |r| r.peak_buffered() == BUFFER);
    let mut quiet = 0;
    let deadline = Instant::now() + HANG;
    while quiet < 10 {
        assert!(Instant::now() < deadline, "the relay does not settle");
        let stepped = s.relay.step(None, Some(TICK)).expect("step");
        quiet = if stepped.ready == 0 { quiet + 1 } else { 0 };
    }
    assert_eq!(s.relay.peak_buffered(), BUFFER, "at most 16 KiB held");
    drop(broker);
    s.until("the pair closes", |r| r.connections() == 0);
    s.join("the writer", writer);
}

/// Fills `socket`'s listen backlog with connections; returns them.
fn fill_backlog(socket: &Path) -> Vec<UnixStream> {
    let mut held = Vec::new();
    loop {
        match connect_unix(socket).expect("connect") {
            Some(s) => held.push(s),
            None => return held,
        }
        assert!(held.len() < 1 << 20, "the backlog never filled");
    }
}

#[test]
fn refused_and_busy_brokers() {
    let mut s = setup("bad-brokers", &["refused.sock", "busy.sock", "good.sock"]);
    // A socket file nobody listens on.
    drop(UnixListener::bind(s.socket("refused.sock")).expect("bind"));
    // A listener that never accepts, with a full backlog.
    let busy = UnixListener::bind(s.socket("busy.sock")).expect("bind");
    let held = fill_backlog(&s.socket("busy.sock"));
    let good = UnixListener::bind(s.socket("good.sock")).expect("bind");
    let broker = echoing_broker(good, 1, b"fine".to_vec());
    for forward in [0, 1] {
        let client = s.connect(forward);
        let reader = std::thread::spawn(move || {
            let mut back = Vec::new();
            (&client).read_to_end(&mut back).expect("read");
            back
        });
        assert_eq!(
            s.join("the closed client", reader),
            b"",
            "forward {forward}"
        );
        assert_eq!(s.relay.connections(), 0);
    }
    let mut client = s.connect(2);
    client.write_all(b"ok?").expect("send");
    client.shutdown(Shutdown::Write).expect("half-close");
    let reader = std::thread::spawn(move || {
        let mut back = Vec::new();
        client.read_to_end(&mut back).expect("read");
        back
    });
    assert_eq!(s.join("the good client", reader), b"fine");
    assert_eq!(s.join("the good broker", broker), vec![b"ok?".to_vec()]);
    assert_eq!(s.relay.accepted(), 3);
    drop((busy, held));
}

#[test]
fn resets_and_broken_pipes() {
    // A client reset: it closes with unread bytes in its receive buffer,
    // which makes its kernel send a reset.
    let mut s = setup("reset", &["b.sock"]);
    let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
    let client = s.connect(0);
    s.until("the connection", |r| r.connections() == 1);
    let (mut broker, _) = listener.accept().expect("accept");
    broker
        .write_all(&pattern(4096, 6))
        .expect("send to the client");
    // Steps until the bytes have reached the client's socket.
    let mut peek = [0u8; 1];
    client.set_nonblocking(true).expect("nonblocking");
    s.until("bytes at the client", |_| client.peek(&mut peek).is_ok());
    drop(client);
    s.until("the reset pair closes", |r| r.connections() == 0);
    let mut rest = Vec::new();
    broker
        .read_to_end(&mut rest)
        .expect("the broker sees the end");
    assert!(rest.is_empty());

    // A broker that closes while the shim writes to it.
    let mut s2 = setup("pipe", &["b.sock"]);
    let listener = UnixListener::bind(s2.socket("b.sock")).expect("bind");
    let port = s2.ports[0];
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
    let writer = std::thread::spawn(move || {
        // Ends with an error once the relay closes the client.
        let _ = client.write_all(&pattern(8 << 20, 7));
    });
    s2.until("the connection", |r| r.connections() == 1);
    let (broker, _) = listener.accept().expect("accept");
    s2.until("the shim writes", |r| r.peak_buffered() > 0);
    drop(broker);
    s2.until("the broken pair closes", |r| r.connections() == 0);
    s2.join("the writer", writer);
    // The relay is alive: the next connection is relayed.
    let broker = echoing_broker(listener, 1, b"again".to_vec());
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
    client.shutdown(Shutdown::Write).expect("half-close");
    let reader = std::thread::spawn(move || {
        let mut back = Vec::new();
        client.read_to_end(&mut back).expect("read");
        back
    });
    assert_eq!(s2.join("the next client", reader), b"again");
    s2.join("the broker", broker);
}

#[test]
fn idle_is_quiet() {
    let mut s = setup("idle", &["b.sock"]);
    let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
    let mut client = s.connect(0);
    s.until("the connection", |r| r.connections() == 1);
    let (_broker, _) = listener.accept().expect("accept");
    let before = s.relay.wakeups();
    let stepped = s
        .relay
        .step(None, Some(Duration::from_millis(200)))
        .expect("step");
    assert_eq!(stepped.ready, 0, "nothing is ready on an idle connection");
    assert_eq!(s.relay.wakeups(), before + 1, "one wake-up");
    // Half-closed by the client and waiting for the broker: the ended
    // stream is not polled again, so this is quiet too.
    client.shutdown(Shutdown::Write).expect("half-close");
    s.until("the end is carried over", |r| {
        r.forwards[0].pairs[0].up.shut
    });
    let stepped = s
        .relay
        .step(None, Some(Duration::from_millis(200)))
        .expect("step");
    assert_eq!(stepped.ready, 0, "a half-closed connection is quiet");
    client.write_all(b"").expect("nothing");
}

/// `EMFILE`, the error a process of the exec can cause by lowering the
/// shim's soft limit.
const EMFILE: i32 = 24;

#[test]
fn a_failed_accept_rests_the_listener() {
    let mut s = setup("rest", &["b.sock"]);
    let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
    let _client = s.connect(0);
    s.relay.set_accept_fault(Some(EMFILE));
    // The client stays in the backlog, so the listener stays readable.
    // Resting, the loop wakes about twice per PAUSE (the failed accept,
    // the end of the rest); polling the listener on would wake it on every
    // step, thousands of times in the same stretch.
    let before = s.relay.wakeups();
    let rests = 5;
    let start = Instant::now();
    while start.elapsed() < PAUSE * rests {
        s.relay
            .step(None, Some(Duration::from_secs(10)))
            .expect("step");
    }
    let steps = s.relay.wakeups() - before;
    assert!(
        steps <= 2 * u64::from(rests) + 2,
        "{steps} steps in {:?}",
        PAUSE * rests
    );
    assert_eq!(s.relay.accepted(), 0);
    assert_eq!(s.relay.connections(), 0);
    // Once accept works again, a rest's end takes the client.
    s.relay.set_accept_fault(None);
    s.until("the client is taken", |r| r.connections() == 1);
    let (_broker, _) = listener.accept().expect("the broker sees it");
}

#[test]
fn a_closing_connection_ends_the_rest() {
    let mut s = setup("rearm", &["b.sock"]);
    let listener = UnixListener::bind(s.socket("b.sock")).expect("bind");
    // A rest longer than any test: only a close can end it.
    s.relay.set_pause(HANG * 10);
    let first = s.connect(0);
    s.until("the first connection", |r| r.connections() == 1);
    let (broker, _) = listener.accept().expect("accept the first");
    s.relay.set_accept_fault(Some(EMFILE));
    let _second = s.connect(0);
    s.until("the forward rests", |r| {
        r.forwards[0].paused_until.is_some()
    });
    s.relay.set_accept_fault(None);
    for _ in 0..5 {
        s.relay.step(None, Some(TICK)).expect("step");
    }
    assert_eq!(s.relay.accepted(), 1, "the rest holds while nothing closes");
    // The first connection ends: its descriptors are free, the rest ends
    // with it and the second client is taken on the next turns.
    drop(first);
    drop(broker);
    s.until("the first closes", |r| {
        r.accepted() == 2 || r.connections() == 0
    });
    assert_eq!(s.relay.forwards[0].paused_until, None);
    s.until("the second is taken", |r| r.accepted() == 2);
    let (_broker, _) = listener.accept().expect("the broker sees the second");
}

#[test]
fn both_loopback_addresses_reach_the_broker() {
    let dir = crate::test_dir("dual");
    let socket = dir.join("b.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let mut relay = Relay::bind(&[(0, socket.clone())]).expect("a relay");
    let addresses = relay.listening_on();
    assert_eq!(addresses.len(), 1);
    let ipv6 = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
    // One port on 127.0.0.1 and, where loopback has it, on ::1.
    let port = addresses[0][0].port();
    let want: Vec<std::net::SocketAddr> = if ipv6 {
        vec![
            (Ipv4Addr::LOCALHOST, port).into(),
            (Ipv6Addr::LOCALHOST, port).into(),
        ]
    } else {
        vec![(Ipv4Addr::LOCALHOST, port).into()]
    };
    assert_eq!(addresses[0], want);
    let broker = echoing_broker(listener, want.len(), b"pong".to_vec());
    for address in &want {
        let mut client = TcpStream::connect(address).expect("connect");
        client.write_all(b"ping").expect("send");
        client.shutdown(Shutdown::Write).expect("half-close");
        let deadline = Instant::now() + HANG;
        client.set_nonblocking(true).expect("nonblocking");
        let mut back = Vec::new();
        loop {
            assert!(Instant::now() < deadline, "{address}: no reply");
            relay.step(None, Some(TICK)).expect("step");
            let mut buf = [0u8; 16];
            match client.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => back.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("{address}: {e}"),
            }
        }
        assert_eq!(back, b"pong", "{address}");
    }
    let got = broker.join().expect("the broker");
    assert_eq!(got, vec![b"ping".to_vec(); want.len()]);
    drop(relay);
    // A port taken on ::1 is refused, not shared with the taker.
    if ipv6 {
        let taker = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("bind ::1");
        let port = taker.local_addr().expect("address").port();
        match Relay::bind(&[(port, socket.clone())]) {
            Err(e) => assert!(e.to_string().contains("binding [::1]:"), "{e}"),
            Ok(_) => panic!("a relay on a port taken on ::1"),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
