//! The adapter on real Unix sockets: the port's contract suite, then the
//! edge cases of ADR-112 D1 that the contract leaves to the adapter.

use std::io::{ErrorKind, Read as _, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use boneli_app::{Tally, TallyError, TallySession, contract};
use boneli_sys::init::{
    Events, PollFd, linger, poll, refuse_descriptors, send_out_of_band, send_with_descriptors,
};

use super::serve::{Connection, Hooks, Read, Shared, serve};
use super::{
    CLOSE_MARGIN_MS, MAX_SOCKET_BYTES, MAX_TALLY_CONNECTIONS, MAX_TALLY_LINE_BYTES,
    MAX_TALLY_LINES, MAX_TALLY_SESSION_ACCEPTS, MAX_TALLY_SESSION_BYTES, UnixTally,
    UnixTallyConfig,
};
use boneli_app::TALLY_CLOSE_WAIT_MS;

/// A private socket directory short enough for `sun_path`, removed at the
/// end of the test.
struct SocketDir(PathBuf);

impl SocketDir {
    fn new(tag: &str) -> SocketDir {
        SocketDir::at(&base().join(format!("btt-{tag}-{}-{}", std::process::id(), next())))
    }

    fn at(path: &Path) -> SocketDir {
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir(path).expect("the socket directory");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .expect("chmod the socket directory");
        SocketDir(path.to_path_buf())
    }

    fn tally(&self) -> UnixTally {
        UnixTally::new(self.config())
    }

    /// An adapter that takes passed descriptors, as on a kernel without
    /// `SO_PASSRIGHTS`.
    fn taking_tally(&self) -> UnixTally {
        let hooks = Hooks {
            take_descriptors: true,
            ..Hooks::default()
        };
        UnixTally::with_hooks(self.config(), 1, hooks)
    }

    fn config(&self) -> UnixTallyConfig {
        UnixTallyConfig {
            sockets: self.0.clone(),
        }
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The temporary directory, or `/tmp` where it is too deep for a socket.
fn base() -> PathBuf {
    let dir = std::env::temp_dir();
    if dir.as_os_str().len() > 40 {
        PathBuf::from("/tmp")
    } else {
        dir
    }
}

fn next() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Waits until `done` holds, at most `secs`.
fn wait_until(secs: u64, what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !done() {
        assert!(Instant::now() < deadline, "{what} within {secs} s");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// One connection, returned once the session has accepted it, so the
/// session sees the connections in the order the test makes them.
fn connect(tally: &UnixTally, session: &TallySession) -> UnixStream {
    let before = tally.accepted(session).expect("an open session");
    let stream = UnixStream::connect(&session.broker.socket).expect("connect");
    wait_until(10, "the session accepted", || {
        tally.accepted(session) != Some(before)
    });
    stream
}

/// Whether `stream` has anything to read within `wait`.
fn readable(stream: &UnixStream, wait: Duration) -> bool {
    let mut fds = [PollFd::new(stream.as_fd(), Events::READ)];
    poll(&mut fds, Some(wait)).expect("poll");
    !fds[0].found().is_empty()
}

/// The `Tally` contract suite (ADR-072, D12) on real Unix sockets.
#[test]
fn unix_tally_passes_contract() {
    let dirs = std::cell::RefCell::new(Vec::new());
    let make = || {
        let dir = SocketDir::new("contract");
        let tally = dir.tally();
        dirs.borrow_mut().push(dir);
        tally
    };
    let send = |tally: &UnixTally, session: &TallySession, bytes: &[u8]| {
        let mut stream = connect(tally, session);
        // A connection refused over the cap is closed at once: what it
        // writes then fails, and the clause expects it lost.
        let _ = stream.write_all(bytes);
    };
    let hold = |tally: &UnixTally, session: &TallySession| connect(tally, session);
    contract::tally::run(make, send, hold).unwrap_or_else(|v| panic!("{v:?}"));
}

/// ADR-072 D12 leaves to the adapter that a connection over the cap is
/// closed, not kept: with 64 held, a 65th is accepted and closed at once,
/// so its peer reads the end (or a reset, having written nothing that was
/// read) within 1 s; the record is incomplete, and the 64 lines sent once
/// the held ones end are kept.
#[test]
fn over_cap_connection_is_closed_at_once() {
    let dir = SocketDir::new("cap");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    let held: Vec<UnixStream> = (0..MAX_TALLY_CONNECTIONS)
        .map(|_| connect(&tally, &session))
        .collect();
    let mut over = connect(&tally, &session);
    over.set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let mut buf = [0u8; 16];
    match over.read(&mut buf) {
        Ok(0) => {}
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        other => panic!("the 65th connection was kept: {other:?}"),
    }
    for (k, mut stream) in held.into_iter().enumerate() {
        stream
            .write_all(format!("tok held-{k}\n").as_bytes())
            .expect("a held connection writes");
    }
    let record = tally.close(&session).expect("close");
    assert!(!record.complete, "a refused connection left it whole");
    assert_eq!(record.lines.len(), MAX_TALLY_CONNECTIONS, "{record:?}");
}

/// Lines are kept byte for byte, since the builder compares tokens
/// exactly: an empty line is a line, `\r` stays, and NUL, a zero-width
/// space and a look-alike letter in valid UTF-8 are kept as written.
#[test]
fn lines_are_kept_as_written() {
    let dir = SocketDir::new("asis");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    let mut stream = connect(&tally, &session);
    stream
        .write_all("\ntok a\r\ntok \0 b\ntok \u{200b}c\ntok \u{0430}\n".as_bytes())
        .expect("write");
    drop(stream);
    let record = tally.close(&session).expect("close");
    assert!(record.complete, "{record:?}");
    assert_eq!(
        record.lines,
        ["", "tok a\r", "tok \0 b", "tok \u{200b}c", "tok \u{0430}"]
    );
}

/// An overlong encoding (`C0 80`, a NUL in two bytes) and an encoded
/// surrogate are not UTF-8: each line is dropped and the record is not
/// whole; the line between them is kept.
#[test]
fn overlong_utf8_is_dropped() {
    let dir = SocketDir::new("utf8");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    let mut stream = connect(&tally, &session);
    stream
        .write_all(b"tok \xC0\x80\ntok ok\ntok \xED\xA0\x80\n")
        .expect("write");
    drop(stream);
    let record = tally.close(&session).expect("close");
    assert!(!record.complete, "{record:?}");
    assert_eq!(record.lines, ["tok ok"]);
}

/// An out-of-band byte in the middle of a line is read in line: the line
/// is whole, and the session ends at once instead of waiting out the
/// close wait for a byte no plain read returns. Without
/// `SO_OOBINLINE` the line would miss the byte.
#[test]
fn out_of_band_byte_is_read_in_line() {
    let dir = SocketDir::new("oob");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    let mut stream = connect(&tally, &session);
    stream.write_all(b"tok mid").expect("write");
    send_out_of_band(stream.as_fd(), b'X').expect("send(MSG_OOB)");
    stream.write_all(b"dle\n").expect("write");
    drop(stream);
    let started = Instant::now();
    let record = tally.close(&session).expect("close");
    assert!(
        started.elapsed() < Duration::from_millis(TALLY_CLOSE_WAIT_MS / 2),
        "close waited {:?}",
        started.elapsed()
    );
    assert!(record.complete, "{record:?}");
    assert_eq!(record.lines, ["tok midXdle"]);
}

/// Whether this kernel refuses passed descriptors (`SO_PASSRIGHTS`,
/// Linux 6.16).
fn kernel_refuses() -> bool {
    let (a, _b) = UnixStream::pair().expect("a pair");
    refuse_descriptors(a.as_fd()).expect("SO_PASSRIGHTS")
}

/// A TCP client on loopback with a linger time of an hour and its send
/// queue full towards a peer that never reads: its last close waits for
/// the linger time, as a hostile pod's may (review of #339 PR 1).
fn lingering_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let client = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    linger(client.as_fd(), 3_600).expect("SO_LINGER");
    client.set_nonblocking(true).expect("nonblocking");
    let chunk = [0u8; 65_536];
    let mut full = 0;
    while full < 2 {
        match (&client).write(&chunk) {
            Ok(_) => full = 0,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                full += 1;
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => panic!("filling the lingering socket: {e}"),
        }
    }
    (client, server)
}

/// Where the kernel has `SO_PASSRIGHTS`, a writer that passes a
/// descriptor fails in its own `sendmsg` with `EPERM`, also on a
/// connection the session has not accepted yet (the listener's setting is
/// inherited), and its plain bytes still count. Elsewhere it says so and
/// passes: the reads close what is passed (the tests below).
#[test]
fn passed_descriptors_are_refused() {
    if !kernel_refuses() {
        eprintln!("skipped: this kernel lacks SO_PASSRIGHTS");
        return;
    }
    let dir = SocketDir::new("refuse");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    let (passed, _peer) = UnixStream::pair().expect("a pair");
    let early = UnixStream::connect(&session.broker.socket).expect("connect");
    for stream in [early, connect(&tally, &session)] {
        match send_with_descriptors(stream.as_fd(), b"x", &[passed.as_fd()]) {
            Err(boneli_sys::Error::Sys { errno, .. }) => assert_eq!(errno, libc_eperm()),
            other => panic!("a descriptor reached the session: {other:?}"),
        }
        (&stream).write_all(b"tok plain\n").expect("write");
    }
    let record = tally.close(&session).expect("close");
    assert!(record.complete, "{record:?}");
    assert_eq!(record.lines, ["tok plain", "tok plain"]);
}

/// `EPERM`, without a libc edge for the tests.
fn libc_eperm() -> i32 {
    std::io::Error::from(ErrorKind::PermissionDenied)
        .raw_os_error()
        .unwrap_or(1)
}

/// The review's case on a kernel that takes descriptors: a pod passes a
/// TCP socket that lingers for an hour behind unsent data and, in a
/// second message, its peer, which holds a zero window; then it ends.
/// Before the fix the reader's last close of the first waited out the
/// linger time with the peer still queued behind it, unread, and the
/// session's thread with its listener stayed for the runner's life. The
/// reads now abort each passed socket on close: `close` comes back at
/// once with the record whole, and the thread ends.
#[test]
fn a_lingering_passed_socket_cannot_hold_the_session() {
    let dir = SocketDir::new("linger");
    let tally = dir.taking_tally();
    let live = std::sync::Arc::clone(&tally.live);
    let session = tally.open().expect("open");
    let (client, server) = lingering_pair();
    let stream = connect(&tally, &session);
    (&stream).write_all(b"tok pass\n").expect("write");
    send_with_descriptors(stream.as_fd(), b"x", &[client.as_fd()]).expect("pass the client");
    send_with_descriptors(stream.as_fd(), b"y", &[server.as_fd()]).expect("pass the peer");
    // The pod ends: every descriptor it held is closed.
    drop((client, server, stream));
    let started = Instant::now();
    let record = tally.close(&session).expect("close");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(3), "close took {took:?}");
    assert!(record.complete, "{record:?}");
    assert_eq!(record.lines, ["tok pass", "xy"]);
    wait_until(10, "the session's thread ended", || {
        live.load(Ordering::SeqCst) == 0
    });
}

/// A descriptor passed with a line on a kernel that takes it is closed at
/// once: the only other end of the passed socket reads the end of the
/// stream while the session is still open, and the line is kept.
#[test]
fn passed_descriptor_is_closed() {
    let dir = SocketDir::new("fd");
    let tally = dir.taking_tally();
    let session = tally.open().expect("open");
    let stream = connect(&tally, &session);
    let (passed, mut witness) = UnixStream::pair().expect("a pair");
    send_with_descriptors(stream.as_fd(), b"tok fd\n", &[passed.as_fd()]).expect("sendmsg");
    drop(passed);
    witness
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a read timeout");
    let mut buf = [0u8; 8];
    assert_eq!(
        witness.read(&mut buf).expect("the passed end is closed"),
        0,
        "something was written through the passed descriptor"
    );
    assert_eq!(tally.open_sessions(), 1, "the session is still open");
    drop(stream);
    let record = tally.close(&session).expect("close");
    assert!(record.complete, "{record:?}");
    assert_eq!(record.lines, ["tok fd"]);
}

/// Past [`MAX_TALLY_SESSION_BYTES`] the session stops reading and closes
/// every connection and its listener: the writer's writes fail soon after
/// the cap (not after the 64 MiB it tries), an idle connection reads its
/// end, a new connection is refused, and the record is incomplete.
#[test]
fn flood_past_the_byte_cap_stops_reading() {
    let dir = SocketDir::new("flood");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    let idle = connect(&tally, &session);
    let mut writer = connect(&tally, &session);
    writer
        .set_write_timeout(Some(Duration::from_secs(30)))
        .expect("a write timeout");
    let mut chunk = Vec::with_capacity(65_536);
    while chunk.len() < 65_536 {
        chunk.extend_from_slice(&[b'a'; 255]);
        chunk.push(b'\n');
    }
    let mut written = 0usize;
    let failed = loop {
        if written >= 64 * 1_048_576 {
            break None;
        }
        match writer.write(&chunk) {
            Ok(n) => written += n,
            Err(e) => break Some(e),
        }
    };
    let error = failed.expect("the session kept reading past its cap");
    assert!(
        matches!(
            error.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
        ),
        "{error}"
    );
    assert!(
        written > MAX_TALLY_SESSION_BYTES && written < MAX_TALLY_SESSION_BYTES + 4 * 1_048_576,
        "{written} bytes written"
    );
    assert!(
        readable(&idle, Duration::from_secs(5)),
        "the idle one stays"
    );
    let mut buf = [0u8; 8];
    match (&idle).read(&mut buf) {
        Ok(0) => {}
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        other => panic!("the idle connection: {other:?}"),
    }
    let late = UnixStream::connect(&session.broker.socket);
    assert!(late.is_err(), "the listener still accepts");
    let record = tally.close(&session).expect("close");
    assert!(!record.complete, "a flood left the record whole");
}

/// The largest complete record, 4,096 lines of 256 bytes, 1,052,672 bytes
/// in all, is under the session's cap and complete.
#[test]
fn largest_complete_record_is_complete() {
    let dir = SocketDir::new("largest");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    let mut stream = connect(&tally, &session);
    let mut bytes = Vec::with_capacity(MAX_TALLY_LINES * (MAX_TALLY_LINE_BYTES + 1));
    for _ in 0..MAX_TALLY_LINES {
        bytes.extend_from_slice(&[b'b'; MAX_TALLY_LINE_BYTES]);
        bytes.push(b'\n');
    }
    assert_eq!(bytes.len(), 1_052_672);
    stream.write_all(&bytes).expect("write");
    drop(stream);
    let record = tally.close(&session).expect("close");
    assert!(record.complete, "the largest whole record was cut");
    assert_eq!(record.lines.len(), MAX_TALLY_LINES);
}

/// A reader stuck in its read path (a `cfg(test)` stall, as the last close
/// of a lingering passed socket is) does not hold `close` beyond
/// [`TALLY_CLOSE_WAIT_MS`] and [`CLOSE_MARGIN_MS`]: the record is
/// incomplete, the socket is removed, and the thread ends once released.
#[test]
fn close_is_bounded_when_the_reader_is_stuck() {
    let dir = SocketDir::new("stuck");
    let hooks = Hooks::default();
    hooks.stall.store(true, Ordering::SeqCst);
    let tally = UnixTally::with_hooks(dir.config(), 1, hooks.clone());
    let live = std::sync::Arc::clone(&tally.live);
    let session = tally.open().expect("open");
    let mut stream = connect(&tally, &session);
    stream.write_all(b"tok stuck\n").expect("write");
    let started = Instant::now();
    let record = tally.close(&session).expect("close");
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(TALLY_CLOSE_WAIT_MS + CLOSE_MARGIN_MS + 500),
        "close took {took:?}"
    );
    assert!(!record.complete, "a stuck reader left it whole");
    assert!(!Path::new(&session.broker.socket).exists(), "socket left");
    hooks.stall.store(false, Ordering::SeqCst);
    drop(stream);
    wait_until(20, "the released thread ended", || {
        live.load(Ordering::SeqCst) == 0
    });
}

/// The broker answers nothing (ADR-050, D5): a peer that reads finds
/// nothing while the session is open, and only the end of the stream once
/// the session closed its connection.
#[test]
fn broker_never_writes() {
    let dir = SocketDir::new("silent");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    let mut stream = connect(&tally, &session);
    stream.write_all(b"tok quiet\n").expect("write");
    assert!(
        !readable(&stream, Duration::from_millis(300)),
        "the broker wrote"
    );
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("end the stream");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a read timeout");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read to the end");
    assert!(got.is_empty(), "the broker wrote {} bytes", got.len());
    let record = tally.close(&session).expect("close");
    assert!(record.complete, "{record:?}");
    assert_eq!(record.lines, ["tok quiet"]);
}

/// A socket path holds 107 bytes: in a directory of 97, `t999.sock`
/// (107) binds and `t1000.sock` (108) is refused with nothing bound. One
/// build opens at most 608 sessions (32 attempts × (3 counted pods + 16
/// P1 groups), derived), so three digits suffice there.
#[test]
fn socket_path_over_107_bytes_is_refused() {
    let start = base().join(format!("btt-len-{}-", std::process::id()));
    let mut name = start.into_os_string().into_string().expect("UTF-8");
    assert!(name.len() < 97, "the base is too deep: {name}");
    while name.len() < 97 {
        name.push('p');
    }
    let dir = SocketDir::at(Path::new(&name));
    let tally = UnixTally::with_hooks(dir.config(), 999, Hooks::default());
    let session = tally.open().expect("a path of 107 bytes binds");
    assert_eq!(session.broker.socket.len(), MAX_SOCKET_BYTES);
    match tally.open() {
        Err(TallyError::Failed { detail }) => assert!(detail.contains("108 bytes"), "{detail}"),
        other => panic!("a path of 108 bytes: {other:?}"),
    }
    assert!(
        !dir.0.join("t1000.sock").exists(),
        "a refused session bound"
    );
    tally.close(&session).expect("close");
}

/// What is at a session's path already, a file or a symlink, refuses that
/// session and stays as it was; the next session binds.
#[test]
fn existing_path_is_refused_not_replaced() {
    let dir = SocketDir::new("exists");
    let file = dir.0.join("t1.sock");
    std::fs::write(&file, b"keep").expect("a file");
    let target = dir.0.join("target");
    std::fs::write(&target, b"target").expect("a target");
    let link = dir.0.join("t2.sock");
    std::os::unix::fs::symlink(&target, &link).expect("a symlink");
    let tally = dir.tally();
    assert!(tally.open().is_err(), "a file at the path was replaced");
    assert!(tally.open().is_err(), "a symlink at the path was replaced");
    assert_eq!(std::fs::read(&file).expect("the file"), b"keep");
    assert!(
        std::fs::symlink_metadata(&link)
            .expect("the link")
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read(&target).expect("the target"), b"target");
    assert_eq!(tally.open_sessions(), 0);
    let session = tally.open().expect("the next session binds");
    tally.close(&session).expect("close");
    assert_eq!(std::fs::read(&file).expect("the file"), b"keep");
}

/// Dropping the adapter ends every open session: its threads end and its
/// sockets are removed.
#[test]
fn drop_ends_every_session() {
    let dir = SocketDir::new("drop");
    let tally = dir.tally();
    let live = std::sync::Arc::clone(&tally.live);
    let first = tally.open().expect("open");
    let second = tally.open().expect("open");
    let mut stream = connect(&tally, &first);
    stream.write_all(b"tok dropped\n").expect("write");
    drop(stream);
    assert_eq!(tally.open_sessions(), 2);
    assert_eq!(live.load(Ordering::SeqCst), 2);
    drop(tally);
    assert_eq!(live.load(Ordering::SeqCst), 0, "a thread outlived the drop");
    for session in [&first, &second] {
        assert!(
            !Path::new(&session.broker.socket).exists(),
            "{} left",
            session.broker.socket
        );
    }
}

/// A session accepts at most [`MAX_TALLY_SESSION_ACCEPTS`] connections:
/// a writer that only connects and closes, never writing a byte, gets
/// the 4,161st accepted and closed, then its connections refused, and the
/// record is incomplete, where before the session accepted such
/// connections as long as the pod ran.
#[test]
fn accepts_past_the_session_cap_stop_the_session() {
    let dir = SocketDir::new("accepts");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut made = 0u64;
    while UnixStream::connect(&session.broker.socket).is_ok() {
        made += 1;
        assert!(Instant::now() < deadline, "{made} connections and no end");
    }
    assert!(made > MAX_TALLY_SESSION_ACCEPTS, "refused after {made}");
    assert_eq!(
        tally.accepted(&session),
        Some(MAX_TALLY_SESSION_ACCEPTS + 1)
    );
    let record = tally.close(&session).expect("close");
    assert!(!record.complete, "the accept cap left the record whole");
}

/// The accept cap cuts no complete record: 4,096 lines, each on a
/// connection of its own, the most a complete record needs, are kept
/// whole.
#[test]
fn a_line_per_connection_stays_whole() {
    let dir = SocketDir::new("perline");
    let tally = dir.tally();
    let session = tally.open().expect("open");
    for k in 0..MAX_TALLY_LINES {
        let mut stream = UnixStream::connect(&session.broker.socket).expect("connect");
        stream
            .write_all(format!("tok {k}\n").as_bytes())
            .expect("write");
    }
    let record = tally.close(&session).expect("close");
    assert!(record.complete, "{} lines", record.lines.len());
    assert_eq!(record.lines.len(), MAX_TALLY_LINES);
}

/// QA survivor T5 of #276: a connection whose read fails delivered
/// less than it sent, so the record is not whole. The peer closes with
/// bytes of ours unread, so the read after its line is `ECONNRESET`.
///
/// The kernel resets our end only when the last descriptor of the
/// peer's socket is closed, not when `theirs` is dropped: a child that
/// another test thread forked and that has not reached its `exec` yet
/// holds a copy of every descriptor until `exec` closes it. The test
/// holds such a copy itself (`held`), so the read while it lives finds
/// the line and then nothing, not an end, and the record still whole.
/// Once the copy is closed it waits for the reset with `poll`, as the
/// session does, and the read then ends the connection through its error
/// and marks the record.
#[test]
fn a_failed_read_marks_the_record() {
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    (&ours).write_all(b"unread\n").expect("write to the peer");
    theirs.write_all(b"tok load\n").expect("write a line");
    let held = theirs.try_clone().expect("a copy of the peer");
    drop(theirs);
    let shared = Shared::new();
    let hooks = Hooks::default();
    let mut read = 0;
    let mut connection = Connection::new(ours);
    assert_eq!(connection.read(&mut read, &shared, &hooks), Read::Open);
    assert_eq!(shared.kept().lines, ["tok load"]);
    assert!(shared.kept().complete, "an open peer marked the record");
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "the reset connection never ended");
        if readable(&connection.stream, left) {
            break;
        }
    }
    // Nothing but the reset can wake the poll: the line is read.
    assert_eq!(connection.read(&mut read, &shared, &hooks), Read::Ended);
    let record = shared.take();
    assert_eq!(record.lines, ["tok load"]);
    assert!(!record.complete, "a reset connection left the record whole");
}

/// QA survivor T6 of #276: connections still in the backlog when `close`
/// wakes the loop are accepted and read, not dropped with the listener.
/// The backlog is filled and the wake byte sent before the loop starts,
/// so its first round sees the wake-up.
#[test]
fn the_backlog_at_close_is_read() {
    let dir = SocketDir::new("backlog");
    let path = dir.0.join("t.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    for k in 0..10 {
        let mut writer = UnixStream::connect(&path).expect("connect");
        writer
            .write_all(format!("tok line {k}\n").as_bytes())
            .expect("write");
    }
    let (wake, woken) = UnixStream::pair().expect("a pair");
    (&wake).write_all(b"x").expect("wake");
    let shared = Shared::new();
    serve(listener, woken, &shared, &Hooks::default());
    let record = shared.take();
    assert!(record.complete);
    assert_eq!(record.lines.len(), 10, "{:?}", record.lines);
}
