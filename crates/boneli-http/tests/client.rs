//! The client: response framing, connection reuse and the headers it owns
//! (ADR-003).

mod common;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::thread;
use std::time::Duration;

use boneli_http::{
    Connection, EARLY_INPUT, Error, Headers, IdleCheck, Method, RequestBody, RequestHead, Target,
};
use common::{MemStream, Pieces, limits, pieces, wide};

/// A stream with all input loaded up front cannot tell what arrived after
/// a response, so a connection over it serves one request.
impl IdleCheck for MemStream {
    fn is_idle(&mut self) -> io::Result<Option<bool>> {
        Ok(None)
    }
}

/// A peer that answers each request with the next queued response: the
/// response becomes readable when the client flushes its request.
struct Replies {
    queue: VecDeque<Vec<u8>>,
    current: Pieces,
    output: Rc<RefCell<Vec<u8>>>,
}

impl Read for Replies {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.current.read(buf)
    }
}

impl Write for Replies {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.current.is_empty()
            && let Some(next) = self.queue.pop_front()
        {
            self.current = pieces(&next, 7);
        }
        Ok(())
    }
}

impl IdleCheck for Replies {
    fn is_idle(&mut self) -> io::Result<Option<bool>> {
        Ok(Some(self.current.is_empty()))
    }
}

/// A connection whose peer answers request N with `responses[N]`.
fn replies(responses: &[&[u8]]) -> (Connection<Replies>, Rc<RefCell<Vec<u8>>>) {
    let output = Rc::new(RefCell::new(Vec::new()));
    let stream = Replies {
        queue: responses.iter().map(|r| r.to_vec()).collect(),
        current: pieces(b"", 1),
        output: Rc::clone(&output),
    };
    (
        Connection::new(stream, "example.test", wide()).expect("connection"),
        output,
    )
}

fn get(path: &str) -> RequestHead {
    RequestHead::new(
        Method::new("GET").expect("method"),
        Target::Origin(path.into()),
    )
}

fn with_method(method: &str, path: &str) -> RequestHead {
    RequestHead::new(
        Method::new(method).expect("method"),
        Target::Origin(path.into()),
    )
}

/// A connection whose peer answers with `responses`.
fn connection(
    responses: &[u8],
) -> (
    Connection<MemStream>,
    std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
) {
    connection_with(responses, wide())
}

fn connection_with(
    responses: &[u8],
    limits: boneli_http::Limits,
) -> (
    Connection<MemStream>,
    std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
) {
    let (stream, written) = MemStream::new(responses, 7);
    (
        Connection::new(stream, "example.test", limits).expect("connection"),
        written,
    )
}

/// Sends `head` without a body and reads the whole response body.
fn fetch<S: Read + Write + IdleCheck>(
    conn: &mut Connection<S>,
    head: &RequestHead,
) -> Result<(u16, Vec<u8>), Error> {
    let mut response = conn.request(head, RequestBody::None)?;
    let mut body = Vec::new();
    response.read_to_end(&mut body)?;
    Ok((response.head.status, body))
}

#[test]
fn client_writes_request_and_framing() {
    let ok: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let (mut conn, written) = replies(&[ok, ok, ok]);
    let mut head = get("/p?q=1");
    head.headers.append("X-Test", "1");
    fetch(&mut conn, &head).expect("get");
    assert_eq!(
        &written.borrow()[..],
        b"GET /p?q=1 HTTP/1.1\r\nHost: example.test\r\nX-Test: 1\r\n\r\n"
    );

    written.borrow_mut().clear();
    let post = with_method("POST", "/up");
    conn.request(&post, RequestBody::Bytes(b"abc"))
        .expect("post");
    assert_eq!(
        &written.borrow()[..],
        b"POST /up HTTP/1.1\r\nHost: example.test\r\nContent-Length: 3\r\n\r\nabc"
    );

    written.borrow_mut().clear();
    let mut source: &[u8] = b"hello";
    conn.request(
        &post,
        RequestBody::Reader {
            reader: &mut source,
            length: None,
        },
    )
    .expect("streamed post");
    assert_eq!(
        &written.borrow()[..],
        b"POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    );
}

#[test]
fn head_response_has_no_body() {
    let (mut conn, _) = replies(&[
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
    ]);
    let (status, body) = fetch(&mut conn, &with_method("HEAD", "/")).expect("head");
    assert_eq!((status, body), (200, Vec::new()));
    assert!(conn.is_reusable());
    let (status, body) = fetch(&mut conn, &get("/")).expect("get");
    assert_eq!((status, body), (200, b"hi".to_vec()));
    assert!(conn.is_reusable());
}

#[test]
fn interim_responses_skipped_and_bounded() {
    let (mut conn, _) = connection(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
    );
    assert_eq!(
        fetch(&mut conn, &get("/")).expect("get"),
        (200, b"hi".to_vec())
    );

    for status in ["204 No Content", "304 Not Modified"] {
        let (mut conn, _) = replies(&[
            format!("HTTP/1.1 {status}\r\nContent-Length: 5\r\n\r\n").as_bytes(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        ]);
        assert_eq!(
            fetch(&mut conn, &get("/")).expect("bodyless").1,
            Vec::<u8>::new()
        );
        assert!(conn.is_reusable());
        assert_eq!(
            fetch(&mut conn, &get("/")).expect("next"),
            (200, b"hi".to_vec())
        );
    }

    // 25 + 28 = 53 bytes of heads fit 64.
    let (mut conn, _) = connection_with(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
        limits(64, 8, 10),
    );
    assert_eq!(fetch(&mut conn, &get("/")).expect("fits").0, 204);

    // An endless 1xx stream fails once the heads together pass 64 bytes.
    let endless = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(100);
    let (mut conn, _) = connection_with(&endless, limits(64, 8, 10));
    assert!(matches!(
        fetch(&mut conn, &get("/")),
        Err(Error::HeadTooLarge)
    ));
    assert!(!conn.is_reusable());
}

#[test]
fn switching_protocols_rejected() {
    let (mut conn, _) = connection(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n",
    );
    assert!(matches!(
        fetch(&mut conn, &get("/")),
        Err(Error::Status(101))
    ));
    assert!(!conn.is_reusable());
}

#[test]
fn close_delimited_response() {
    let (mut conn, _) = connection(b"HTTP/1.1 200 OK\r\n\r\nabc");
    assert_eq!(
        fetch(&mut conn, &get("/")).expect("get"),
        (200, b"abc".to_vec())
    );
    assert!(!conn.is_reusable());

    // The body limit holds for close-delimited bodies too.
    let (mut conn, _) = connection_with(b"HTTP/1.1 200 OK\r\n\r\n0123456789a", limits(1024, 8, 10));
    assert!(matches!(
        fetch(&mut conn, &get("/")),
        Err(Error::BodyTooLarge)
    ));
}

#[test]
fn response_version_and_status_checked() {
    let (mut conn, _) = connection(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert!(matches!(
        fetch(&mut conn, &get("/")),
        Err(Error::UnsupportedVersion)
    ));
    for input in [
        &b"HTTP/1.1 099 Low\r\nContent-Length: 0\r\n\r\n"[..],
        b"HTTP/1.1 1000 High\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 20 Short\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    ] {
        let (mut conn, _) = connection(input);
        assert!(
            fetch(&mut conn, &get("/")).is_err(),
            "input {:?}",
            String::from_utf8_lossy(input)
        );
        assert!(!conn.is_reusable());
    }
    let (mut conn, _) = connection(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n");
    assert!(matches!(
        fetch(&mut conn, &get("/")),
        Err(Error::UnsupportedTransferCoding)
    ));
}

#[test]
fn connection_close_token_in_list() {
    let (mut conn, _) = connection(
        b"HTTP/1.1 200 OK\r\nConnection: keep-alive, Close\r\nContent-Length: 0\r\n\r\n",
    );
    fetch(&mut conn, &get("/")).expect("get");
    assert!(!conn.is_reusable());

    let (mut conn, _) =
        connection(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n");
    fetch(&mut conn, &get("/")).expect("get");
    assert!(conn.is_reusable());
}

#[test]
fn partially_read_response_not_reusable() {
    let (mut conn, _) = connection(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    {
        let mut response = conn.request(&get("/"), RequestBody::None).expect("get");
        let mut two = [0u8; 2];
        response.read_exact(&mut two).expect("two bytes");
    }
    assert!(!conn.is_reusable());
    assert!(matches!(
        conn.request(&get("/"), RequestBody::None),
        Err(Error::InvalidInput(_))
    ));

    // A chunked body over the limit after part of it was read: the read
    // fails and the connection is not reused.
    let (mut conn, _) = connection_with(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n0123\r\n7\r\n456789a\r\n0\r\n\r\n",
        limits(1024, 8, 10),
    );
    assert!(matches!(
        fetch(&mut conn, &get("/")),
        Err(Error::BodyTooLarge)
    ));
    assert!(!conn.is_reusable());
}

#[test]
fn client_rejects_numeric_hosts() {
    for host in [
        "0xa9fea9fe",
        "2130706433",
        "127.1",
        "0177.0.0.1",
        "10.1",
        "1.0x1",
        "127.1:80",
        "0x7f000001:8080",
        "a_b",
        "-a.example",
        "a..b",
    ] {
        assert!(
            matches!(
                Connection::new(MemStream::new(b"", 1).0, host, wide()),
                Err(Error::InvalidInput(_))
            ),
            "{host}"
        );
    }
    for host in ["127.0.0.1", "127.0.0.1:80", "a-1.example", "[::1]:80"] {
        Connection::new(MemStream::new(b"", 1).0, host, wide()).expect(host);
    }
}

#[test]
fn client_not_reused_with_buffered_bytes() {
    // An unsolicited second response arrives in the same read as the first:
    // it must not become the answer to the next request.
    let input =
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nEVIL";
    let (stream, written) = MemStream::new(input, 4096);
    let mut conn = Connection::new(stream, "example.test", wide()).expect("connection");
    assert_eq!(fetch(&mut conn, &get("/")).expect("first").0, 200);
    assert!(!conn.is_reusable());
    let sent = written.borrow().len();
    assert!(conn.request(&get("/"), RequestBody::None).is_err());
    assert_eq!(written.borrow().len(), sent, "nothing more written");
}

/// A client over a Unix socket, and the server end the test drives.
fn unix_pair() -> (Connection<UnixStream>, UnixStream) {
    let (client, server) = UnixStream::pair().expect("pair");
    for end in [&client, &server] {
        end.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
    }
    (
        Connection::new(client, "example.test", wide()).expect("connection"),
        server,
    )
}

/// Reads one request head (these requests have no body).
fn read_request(server: &mut UnixStream) -> Vec<u8> {
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        assert_eq!(server.read(&mut byte).expect("read request"), 1);
        got.push(byte[0]);
    }
    got
}

/// Whether bytes are waiting on `server`, without blocking.
fn pending(server: &mut UnixStream) -> bool {
    server.set_nonblocking(true).expect("nonblocking");
    let mut byte = [0u8; 1];
    let read = server.read(&mut byte);
    server.set_nonblocking(false).expect("blocking");
    match read {
        Ok(n) => n > 0,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
        Err(e) => panic!("{e}"),
    }
}

const EMPTY_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

/// One request answered by a peer that reads it first, as a server does.
fn first_exchange(conn: &mut Connection<UnixStream>, server: &UnixStream) {
    let mut peer = server.try_clone().expect("clone");
    let answer = thread::spawn(move || {
        read_request(&mut peer);
        peer.write_all(EMPTY_OK).expect("answer");
    });
    assert_eq!(fetch(conn, &get("/")).expect("first").0, 200);
    answer.join().expect("peer");
}

#[test]
fn client_first_request_refuses_unsolicited_bytes() {
    // A response that is already there before the first request answered
    // no request; it must not become the answer to the first one either.
    let (mut conn, mut server) = unix_pair();
    server
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nEVIL")
        .expect("unsolicited");
    assert!(conn.request(&get("/"), RequestBody::None).is_err());
    assert!(!conn.is_reusable());
    assert!(!pending(&mut server), "the request was not sent");
}

#[test]
fn client_first_request_refuses_closed_peer() {
    let (mut conn, mut server) = unix_pair();
    server
        .shutdown(std::net::Shutdown::Write)
        .expect("peer closes");
    assert!(conn.request(&get("/"), RequestBody::None).is_err());
    assert!(!conn.is_reusable());
    assert!(!pending(&mut server), "the request was not sent");
}

#[test]
fn client_reuses_quiet_unix_connection() {
    let (mut conn, mut server) = unix_pair();
    let peer = thread::spawn(move || {
        for _ in 0..3 {
            read_request(&mut server);
            server.write_all(EMPTY_OK).expect("answer");
        }
        server
    });
    for _ in 0..3 {
        assert_eq!(fetch(&mut conn, &get("/")).expect("fetch").0, 200);
        assert!(conn.is_reusable());
    }
    peer.join().expect("peer");
}

#[test]
fn client_discards_connection_with_unsolicited_bytes() {
    let (mut conn, mut server) = unix_pair();
    first_exchange(&mut conn, &server);
    // The peer sends a response nobody asked for while the connection is
    // idle; the next request must not be answered by it.
    server
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nEVIL")
        .expect("unsolicited");
    assert!(conn.request(&get("/"), RequestBody::None).is_err());
    assert!(!conn.is_reusable());
    assert!(!pending(&mut server), "the request was not sent");
}

#[test]
fn client_discards_connection_after_peer_close() {
    let (mut conn, mut server) = unix_pair();
    first_exchange(&mut conn, &server);
    server
        .shutdown(std::net::Shutdown::Write)
        .expect("peer closes");
    assert!(conn.request(&get("/"), RequestBody::None).is_err());
    assert!(!conn.is_reusable());
    assert!(!pending(&mut server), "the request was not sent");
}

#[test]
fn client_over_memstream_serves_one_request() {
    // A stream that cannot tell whether bytes arrived while idle is never
    // reused.
    let (mut conn, written) = connection(EMPTY_OK);
    fetch(&mut conn, &get("/")).expect("first");
    let sent = written.borrow().len();
    assert!(conn.request(&get("/"), RequestBody::None).is_err());
    assert_eq!(written.borrow().len(), sent);
}

/// `Replies` whose peer can be made to send input while the connection is
/// idle, by setting `noisy`.
struct Noisy {
    replies: Replies,
    noisy: Rc<Cell<bool>>,
}

impl Read for Noisy {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.replies.read(buf)
    }
}

impl Write for Noisy {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.replies.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.replies.flush()
    }
}

impl IdleCheck for Noisy {
    fn is_idle(&mut self) -> io::Result<Option<bool>> {
        if self.noisy.get() {
            return Ok(Some(false));
        }
        self.replies.is_idle()
    }
}

/// A connection over `Noisy`, the handle that makes its peer noisy and
/// everything written to it.
type NoisyParts = (Connection<Noisy>, Rc<Cell<bool>>, Rc<RefCell<Vec<u8>>>);

/// A [`NoisyParts`] whose peer answers request N with `responses[N]`.
fn noisy(responses: &[&[u8]]) -> NoisyParts {
    let output = Rc::new(RefCell::new(Vec::new()));
    let flag = Rc::new(Cell::new(false));
    let stream = Noisy {
        replies: Replies {
            queue: responses.iter().map(|r| r.to_vec()).collect(),
            current: pieces(b"", 1),
            output: Rc::clone(&output),
        },
        noisy: Rc::clone(&flag),
    };
    (
        Connection::new(stream, "example.test", wide()).expect("connection"),
        flag,
        output,
    )
}

/// The one error `request` returns before it writes anything (#220): input
/// or the end of the stream before the request, on a new connection and on
/// a used one. Callers may repeat the request on a new connection because
/// nothing was written, so the test pins the empty output with the
/// predicate, and the text that callers and logs have always seen.
#[test]
fn early_input_error_is_identifiable() {
    let today = "malformed message: bytes or the end of the stream arrived before the request";

    // Before the first request.
    let (mut conn, flag, written) = noisy(&[EMPTY_OK]);
    flag.set(true);
    let err = fetch(&mut conn, &get("/")).expect_err("input before the first request");
    assert!(err.is_early_input(), "{err:?}");
    assert_eq!(err.to_string(), today);
    assert_eq!(err.to_string(), format!("malformed message: {EARLY_INPUT}"));
    assert!(written.borrow().is_empty(), "the request was written");
    assert!(!conn.is_reusable());

    // Before the second request on a used connection.
    let (mut conn, flag, written) = noisy(&[EMPTY_OK, EMPTY_OK]);
    assert_eq!(fetch(&mut conn, &get("/")).expect("first").0, 200);
    let sent = written.borrow().len();
    assert!(sent > 0);
    flag.set(true);
    let err = fetch(&mut conn, &get("/")).expect_err("input while idle");
    assert!(err.is_early_input(), "{err:?}");
    assert_eq!(err.to_string(), today);
    assert_eq!(
        written.borrow().len(),
        sent,
        "the second request was written"
    );

    // The same over a real socket, input and the end of the stream alike.
    let (mut conn, mut server) = unix_pair();
    server.write_all(b"H").expect("unsolicited");
    let err = fetch(&mut conn, &get("/")).expect_err("a byte");
    assert!(err.is_early_input(), "{err:?}");
    assert!(!pending(&mut server), "the request was sent");
    let (mut conn, mut server) = unix_pair();
    server
        .shutdown(std::net::Shutdown::Write)
        .expect("peer closes");
    let err = fetch(&mut conn, &get("/")).expect_err("the end of the stream");
    assert!(err.is_early_input(), "{err:?}");
    assert!(!pending(&mut server), "the request was sent");
}

/// Every other error, the other `Malformed` ones included, is not the early
/// input: they come after the request was written, or are the caller's.
#[test]
fn other_errors_are_not_early_input() {
    // A response head that does not parse: `Malformed`, after the write.
    let (mut conn, written) = connection(b"NOT HTTP AT ALL\r\n\r\n");
    let err = fetch(&mut conn, &get("/")).expect_err("garbage head");
    assert!(matches!(err, Error::Malformed(_)), "{err:?}");
    assert!(!err.is_early_input(), "{err:?}");
    assert!(!written.borrow().is_empty());

    // The stream ends before a response.
    let (mut conn, _) = connection(b"");
    let err = fetch(&mut conn, &get("/")).expect_err("no response");
    assert!(matches!(err, Error::UnexpectedEof), "{err:?}");
    assert!(!err.is_early_input());

    // A stream that cannot tell, on its second request.
    let (mut conn, _) = connection(EMPTY_OK);
    fetch(&mut conn, &get("/")).expect("first");
    let err = fetch(&mut conn, &get("/")).expect_err("second over MemStream");
    assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");
    assert!(!err.is_early_input());

    for err in [
        Error::Malformed("other"),
        Error::Malformed("lost error"),
        Error::Timeout,
        Error::UnexpectedEof,
        Error::Io(io::Error::other(EARLY_INPUT)),
        Error::Status(500),
        Error::InvalidInput(EARLY_INPUT),
        Error::HeadTooLarge,
        Error::BodyTooLarge,
        Error::Io(io::Error::from(io::ErrorKind::ConnectionReset)),
        Error::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset, before the request was written",
        )),
    ] {
        assert!(!err.is_early_input(), "{err:?}");
        assert!(!err.is_reset_before_request(), "{err:?}");
        assert!(!err.may_repeat_on_new_connection(), "{err:?}");
    }
    assert!(Error::Malformed(EARLY_INPUT).is_early_input());
    assert!(Error::Malformed(EARLY_INPUT).may_repeat_on_new_connection());
    assert!(!Error::Malformed(EARLY_INPUT).is_reset_before_request());
}

/// Where a [`Faulty`] stream fails, and with which kind.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// The idle check before a request.
    Idle(io::ErrorKind),
    /// The write of the request.
    Write(io::ErrorKind),
    /// The read of the response.
    Read(io::ErrorKind),
}

/// `Replies` that fail at the armed [`Fault`], once it is armed.
struct Faulty {
    replies: Replies,
    fault: Rc<Cell<Option<Fault>>>,
}

impl Faulty {
    fn error(kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, format!("injected {kind:?}"))
    }
}

impl Read for Faulty {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(Fault::Read(kind)) = self.fault.get() {
            return Err(Faulty::error(kind));
        }
        self.replies.read(buf)
    }
}

impl Write for Faulty {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(Fault::Write(kind)) = self.fault.get() {
            return Err(Faulty::error(kind));
        }
        self.replies.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.replies.flush()
    }
}

impl IdleCheck for Faulty {
    fn is_idle(&mut self) -> io::Result<Option<bool>> {
        if let Some(Fault::Idle(kind)) = self.fault.get() {
            return Err(Faulty::error(kind));
        }
        self.replies.is_idle()
    }
}

/// A connection over `Faulty`, the handle that arms its fault and
/// everything written to it.
type FaultyParts = (
    Connection<Faulty>,
    Rc<Cell<Option<Fault>>>,
    Rc<RefCell<Vec<u8>>>,
);

/// A [`FaultyParts`] whose peer answers request N with `responses[N]`.
fn faulty(responses: &[&[u8]]) -> FaultyParts {
    let output = Rc::new(RefCell::new(Vec::new()));
    let fault = Rc::new(Cell::new(None));
    let stream = Faulty {
        replies: Replies {
            queue: responses.iter().map(|r| r.to_vec()).collect(),
            current: pieces(b"", 1),
            output: Rc::clone(&output),
        },
        fault: Rc::clone(&fault),
    };
    (
        Connection::new(stream, "example.test", wide()).expect("connection"),
        fault,
        output,
    )
}

/// What the text of an I/O error of the idle check ends with.
const BEFORE: &str = ", before the request was written";

/// A Unix pair whose client end the peer resets: the client end writes a
/// byte that nobody reads, then the peer closes, so the client's next
/// read gives `ECONNRESET` and not the end of the stream.
fn reset(conn: &Connection<UnixStream>, server: UnixStream) {
    let mut client = conn.get_ref().try_clone().expect("clone");
    client.write_all(b"x").expect("unread byte");
    drop(server);
}

/// Asserts that `err` is the marked reset of the idle check (#224).
fn assert_reset_before_request(err: &Error, what: &str) {
    let Error::Io(inner) = err else {
        panic!("{what}: {err:?}");
    };
    assert_eq!(inner.kind(), io::ErrorKind::ConnectionReset, "{what}");
    assert!(err.is_reset_before_request(), "{what}: {err:?}");
    assert!(err.may_repeat_on_new_connection(), "{what}: {err:?}");
    assert!(!err.is_early_input(), "{what}: {err:?}");
    assert!(err.to_string().starts_with("I/O error: "), "{what}: {err}");
    assert!(err.to_string().ends_with(BEFORE), "{what}: {err}");
}

/// A reset that the idle check meets is returned before anything is
/// written (#224), on a new and on a used connection, over an injected
/// fault and over a real socket the kernel resets: `Error::Io` with its
/// kind, the text of the OS error followed by the note that the request
/// was not written, and both predicates that let a caller repeat it.
#[test]
fn reset_before_request_is_identifiable() {
    // Before the first request.
    let (mut conn, fault, written) = faulty(&[EMPTY_OK]);
    fault.set(Some(Fault::Idle(io::ErrorKind::ConnectionReset)));
    let err = fetch(&mut conn, &get("/")).expect_err("reset before the first request");
    assert_reset_before_request(&err, "injected, new");
    assert_eq!(
        err.to_string(),
        format!("I/O error: injected ConnectionReset{BEFORE}")
    );
    assert!(written.borrow().is_empty(), "the request was written");
    assert!(!conn.is_reusable());

    // Before the second request on a used connection.
    let (mut conn, fault, written) = faulty(&[EMPTY_OK, EMPTY_OK]);
    assert_eq!(fetch(&mut conn, &get("/")).expect("first").0, 200);
    let sent = written.borrow().len();
    assert!(sent > 0);
    fault.set(Some(Fault::Idle(io::ErrorKind::ConnectionReset)));
    let err = fetch(&mut conn, &get("/")).expect_err("reset while idle");
    assert_reset_before_request(&err, "injected, used");
    assert_eq!(
        written.borrow().len(),
        sent,
        "the second request was written"
    );
    assert!(!conn.is_reusable());

    // A real reset by the kernel, on a new connection.
    let (mut conn, server) = unix_pair();
    reset(&conn, server);
    let err = fetch(&mut conn, &get("/")).expect_err("a kernel reset");
    assert_reset_before_request(&err, "kernel, new");
    let os = io::Error::from_raw_os_error(104).to_string();
    assert_eq!(err.to_string(), format!("I/O error: {os}{BEFORE}"));
    assert!(!conn.is_reusable());

    // And on a used one.
    let (mut conn, server) = unix_pair();
    first_exchange(&mut conn, &server);
    reset(&conn, server);
    let err = fetch(&mut conn, &get("/")).expect_err("a kernel reset while idle");
    assert_reset_before_request(&err, "kernel, used");
    assert!(err.to_string().contains(&os), "{err}");
}

/// A TLS failure reaches the idle check as `InvalidData` (rustls refuses a
/// record): it gets the same note in its text, since it too came before
/// the write, but neither predicate, so no caller repeats it.
#[test]
fn idle_tls_failure_is_marked_not_repeatable() {
    for kind in [
        io::ErrorKind::InvalidData,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::Other,
    ] {
        let (mut conn, fault, written) = faulty(&[EMPTY_OK]);
        fault.set(Some(Fault::Idle(kind)));
        let err = fetch(&mut conn, &get("/")).expect_err("idle check fails");
        let Error::Io(inner) = &err else {
            panic!("{kind:?}: {err:?}");
        };
        assert_eq!(inner.kind(), kind);
        assert_eq!(
            err.to_string(),
            format!("I/O error: injected {kind:?}{BEFORE}")
        );
        assert!(!err.is_reset_before_request(), "{kind:?}");
        assert!(!err.may_repeat_on_new_connection(), "{kind:?}");
        assert!(!err.is_early_input(), "{kind:?}");
        assert!(written.borrow().is_empty(), "{kind:?}");
    }
}

/// A reset while the request is written, or while the response is read,
/// may come after the peer saw the request: it is a plain `Error::Io`,
/// with neither the note nor a predicate.
#[test]
fn reset_after_write_is_not_marked() {
    for fault_at in [
        Fault::Write(io::ErrorKind::ConnectionReset),
        Fault::Read(io::ErrorKind::ConnectionReset),
    ] {
        let (mut conn, fault, written) = faulty(&[EMPTY_OK]);
        fault.set(Some(fault_at));
        let err = fetch(&mut conn, &get("/")).expect_err("reset");
        let Error::Io(inner) = &err else {
            panic!("{fault_at:?}: {err:?}");
        };
        assert_eq!(inner.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(err.to_string(), "I/O error: injected ConnectionReset");
        assert!(!err.is_reset_before_request(), "{fault_at:?}");
        assert!(!err.may_repeat_on_new_connection(), "{fault_at:?}");
        if matches!(fault_at, Fault::Read(_)) {
            assert!(!written.borrow().is_empty(), "the request was written");
        }
    }
}

/// The marked reset crosses `io::Read` and `io::Write` as callers' errors
/// do (`Error` to `io::Error` and back) and stays marked, with the same
/// text. An `io::Error` of the same kind built anywhere else, whatever its
/// text, never becomes one.
#[test]
fn reset_marker_survives_io_round_trip() {
    let (mut conn, fault, _) = faulty(&[EMPTY_OK]);
    fault.set(Some(Fault::Idle(io::ErrorKind::ConnectionReset)));
    let err = fetch(&mut conn, &get("/")).expect_err("reset");
    let text = err.to_string();
    let back = Error::from(io::Error::from(err));
    assert_reset_before_request(&back, "round trip");
    assert_eq!(back.to_string(), text);
    let twice = Error::from(io::Error::from(Error::from(io::Error::from(back))));
    assert_reset_before_request(&twice, "two round trips");

    for io_err in [
        io::Error::from(io::ErrorKind::ConnectionReset),
        io::Error::from_raw_os_error(104),
        io::Error::new(io::ErrorKind::ConnectionReset, format!("reset{BEFORE}")),
    ] {
        let err = Error::from(io_err);
        assert!(matches!(err, Error::Io(_)), "{err:?}");
        assert!(!err.is_reset_before_request(), "{err:?}");
        assert!(!err.may_repeat_on_new_connection(), "{err:?}");
    }
}

/// An idle check that fails with a kind that maps to its own variant
/// (`TimedOut` and `WouldBlock` to `Timeout`, `UnexpectedEof` to
/// `UnexpectedEof`) converts as every `io::Error` does: no note in its
/// text and neither predicate. Nothing was written.
#[test]
fn idle_conversions_are_unchanged() {
    for (kind, text) in [
        (io::ErrorKind::TimedOut, "timed out"),
        (io::ErrorKind::WouldBlock, "timed out"),
        (io::ErrorKind::UnexpectedEof, "unexpected end of stream"),
    ] {
        let (mut conn, fault, written) = faulty(&[EMPTY_OK]);
        fault.set(Some(Fault::Idle(kind)));
        let err = fetch(&mut conn, &get("/")).expect_err("idle check fails");
        match kind {
            io::ErrorKind::UnexpectedEof => {
                assert!(matches!(err, Error::UnexpectedEof), "{kind:?}: {err:?}")
            }
            _ => assert!(matches!(err, Error::Timeout), "{kind:?}: {err:?}"),
        }
        assert_eq!(err.to_string(), text, "{kind:?}");
        assert!(!err.is_reset_before_request(), "{kind:?}");
        assert!(!err.may_repeat_on_new_connection(), "{kind:?}");
        assert!(!err.is_early_input(), "{kind:?}");
        assert!(written.borrow().is_empty(), "{kind:?}");
    }
}

/// The marked reset of one connection's idle check, as an `io::Error`.
fn carried_reset() -> io::Error {
    let (mut conn, fault, _) = faulty(&[EMPTY_OK]);
    fault.set(Some(Fault::Idle(io::ErrorKind::ConnectionReset)));
    let err = fetch(&mut conn, &get("/")).expect_err("reset");
    assert!(err.is_reset_before_request(), "{err:?}");
    io::Error::from(err)
}

/// `e` three `Error::Io` layers deep, each in an `io::Error`, as callers
/// that wrap errors by hand could pass it on.
fn nested3(e: Error) -> io::Error {
    io::Error::other(Error::Io(io::Error::other(Error::Io(io::Error::other(e)))))
}

/// Errors that let a caller repeat a request, carried as `io::Error`s the
/// way a body reader or a stream could hand them back: the marked reset,
/// the early input, the marked reset wrapped once more by hand, and both
/// marks three layers deep.
fn carried() -> Vec<(&'static str, io::Error)> {
    vec![
        ("reset, 3 layers", nested3(Error::Io(carried_reset()))),
        (
            "early input, 3 layers",
            nested3(Error::Malformed(EARLY_INPUT)),
        ),
        ("marked reset", carried_reset()),
        (
            "early input",
            io::Error::from(Error::Malformed(EARLY_INPUT)),
        ),
        (
            "wrapped marked reset",
            io::Error::other(Error::Io(carried_reset())),
        ),
    ]
}

/// Asserts that `err`, which came after the request was written, is not
/// one a caller may repeat.
fn assert_not_repeatable(err: &Error, what: &str) {
    assert!(!err.is_early_input(), "{what}: {err:?}");
    assert!(!err.is_reset_before_request(), "{what}: {err:?}");
    assert!(!err.may_repeat_on_new_connection(), "{what}: {err:?}");
}

/// Asserts that `err`, which came after the request was written, is not
/// one a caller may repeat, also after each of 4 round trips through
/// `io::Error`, each of which peels one layer a caller wrapped; returns it
/// after the last.
fn assert_never_repeatable(mut err: Error, what: &str) -> Error {
    for trip in 0..=4 {
        assert_not_repeatable(&err, &format!("{what}, {trip} round trips"));
        err = Error::from(io::Error::from(err));
    }
    err
}

/// A body reader that fails with the error it was given.
struct Relay(Option<io::Error>);

impl Read for Relay {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self
            .0
            .take()
            .unwrap_or_else(|| io::Error::other("relayed twice")))
    }
}

/// A peer that takes every write, then answers with `answer` and fails
/// the next read with `carried`.
struct Carrier {
    answer: Pieces,
    carried: Option<io::Error>,
    written: Vec<u8>,
}

impl Carrier {
    fn new(answer: &[u8], carried: io::Error) -> Carrier {
        Carrier {
            answer: pieces(answer, 7),
            carried: Some(carried),
            written: Vec::new(),
        }
    }
}

impl Read for Carrier {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.answer.is_empty() {
            return self.answer.read(buf);
        }
        Err(self
            .carried
            .take()
            .unwrap_or_else(|| io::Error::other("carried twice")))
    }
}

impl Write for Carrier {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl IdleCheck for Carrier {
    fn is_idle(&mut self) -> io::Result<Option<bool>> {
        Ok(Some(true))
    }
}

/// Only the idle check makes an error a caller may repeat (#224 review):
/// one that comes out after the request was written never says so, even
/// when it is another connection's marked reset or early input handed
/// back through a body reader, the read of the response head, the read of
/// the response body or a CONNECT. The demoted reset keeps its kind and
/// text; the demoted early input is another `Malformed`.
#[test]
fn carried_marks_are_demoted_after_the_write() {
    // Through a request body reader, after the head was written.
    for (what, err) in carried() {
        let (mut conn, _, written) = faulty(&[EMPTY_OK]);
        let mut relay = Relay(Some(err));
        let head = with_method("PUT", "/upload");
        let err = conn
            .request(
                &head,
                RequestBody::Reader {
                    reader: &mut relay,
                    length: None,
                },
            )
            .err()
            .expect("the body reader fails");
        let sent = String::from_utf8_lossy(&written.borrow()).into_owned();
        assert!(
            sent.starts_with("PUT /upload HTTP/1.1\r\n"),
            "{what}: {sent:?}"
        );
        let back = assert_never_repeatable(err, what);
        if what == "marked reset" {
            let Error::Io(inner) = &back else {
                panic!("{what}: {back:?}");
            };
            assert_eq!(inner.kind(), io::ErrorKind::ConnectionReset);
            assert!(back.to_string().ends_with(BEFORE), "{back}");
        }
        if what == "early input" {
            assert!(matches!(back, Error::Malformed(_)), "{back:?}");
        }
    }

    // Through the read of the response head.
    for (what, err) in carried() {
        let mut conn =
            Connection::new(Carrier::new(b"", err), "example.test", wide()).expect("connection");
        let err = fetch(&mut conn, &get("/")).expect_err("the read fails");
        assert!(!conn.get_ref().written.is_empty(), "{what}");
        assert_never_repeatable(err, &format!("{what}, response head"));
    }

    // Through the read of the response body.
    for (what, err) in carried() {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        let mut conn =
            Connection::new(Carrier::new(answer, err), "example.test", wide()).expect("connection");
        let err = fetch(&mut conn, &get("/")).expect_err("the body read fails");
        assert_never_repeatable(err, &format!("{what}, response body"));
    }

    // Through the body's own reader, `Response::body`.
    for (what, err) in carried() {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        let mut conn =
            Connection::new(Carrier::new(answer, err), "example.test", wide()).expect("connection");
        let mut response = conn
            .request(&get("/"), RequestBody::None)
            .expect("the head");
        let mut body = Vec::new();
        let err = response
            .body()
            .read_to_end(&mut body)
            .expect_err("the body read fails");
        assert_never_repeatable(Error::from(err), &format!("{what}, Response::body"));
    }

    // Through a CONNECT.
    for (what, err) in carried() {
        let err = boneli_http::connect_tunnel(Carrier::new(b"", err), "example.test", 443, &wide())
            .err()
            .expect("the read fails");
        assert_never_repeatable(err, &format!("{what}, CONNECT"));
    }
}

/// A mark three `Error::Io` layers deep, handed back by a body reader
/// after the head was written (review run 2): the error never lets a
/// caller repeat the request, before or after any number of the round
/// trips that peel those layers.
#[test]
fn deeply_carried_marks_are_demoted() {
    for (what, deep) in [
        ("reset, 3 layers", nested3(Error::Io(carried_reset()))),
        (
            "early input, 3 layers",
            nested3(Error::Malformed(EARLY_INPUT)),
        ),
    ] {
        let (mut conn, _, written) = faulty(&[EMPTY_OK]);
        let mut relay = Relay(Some(deep));
        let head = with_method("PUT", "/upload");
        let err = conn
            .request(
                &head,
                RequestBody::Reader {
                    reader: &mut relay,
                    length: None,
                },
            )
            .err()
            .expect("the body reader fails");
        let sent = String::from_utf8_lossy(&written.borrow()).into_owned();
        assert!(
            sent.starts_with("PUT /upload HTTP/1.1\r\n"),
            "{what}: {sent:?}"
        );
        assert_never_repeatable(err, what);
    }
}

/// A read through `Response::body`, the body's own reader, after the
/// response head arrived (review run 2): another request's marked error
/// that the stream hands back there never lets a caller repeat the
/// request.
#[test]
fn body_reader_errors_are_demoted() {
    for (what, err) in carried() {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        let mut conn =
            Connection::new(Carrier::new(answer, err), "example.test", wide()).expect("connection");
        let mut response = conn
            .request(&get("/"), RequestBody::None)
            .expect("the head");
        let mut body = Vec::new();
        let err = response
            .body()
            .read_to_end(&mut body)
            .expect_err("the body read fails");
        assert!(!conn.get_ref().written.is_empty(), "{what}");
        assert_never_repeatable(Error::from(err), what);
    }
}

#[test]
fn client_owns_framing_headers() {
    for name in ["host", "Content-Length", "TRANSFER-ENCODING", "Connection"] {
        let (mut conn, written) = connection(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut head = get("/");
        head.headers.append(name, "1");
        assert!(
            matches!(
                conn.request(&head, RequestBody::None),
                Err(Error::InvalidInput(_))
            ),
            "name {name}"
        );
        assert!(
            written.borrow().is_empty(),
            "name {name}: zero bytes written"
        );
    }

    // CONNECT and non-origin targets go through `connect_tunnel` only.
    let (mut conn, written) = connection(b"");
    let connect = RequestHead::new(
        Method::new("CONNECT").expect("method"),
        Target::Authority {
            host: "example.com".into(),
            port: 443,
        },
    );
    assert!(conn.request(&connect, RequestBody::None).is_err());
    assert!(written.borrow().is_empty());
}

#[test]
fn client_header_injection_rejected() {
    let bad: [(&str, &[u8]); 9] = [
        ("X", b"a\r\nInjected: 1"),
        ("X", b"a\nb"),
        ("X", b"a\rb"),
        ("X", b"a\x00b"),
        ("X", b"a\x7fb"),
        ("Content\u{2011}Length", b"1"),
        ("X Y", b"1"),
        ("X:Y", b"1"),
        ("", b"1"),
    ];
    for (name, value) in bad {
        let (mut conn, written) = connection(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut head = get("/");
        head.headers.append("Accept", "*/*");
        head.headers.append(name, value);
        assert!(
            conn.request(&head, RequestBody::None).is_err(),
            "{name:?}: {value:?}"
        );
        assert!(written.borrow().is_empty(), "{name:?}: zero bytes written");
    }

    // Targets are checked the same way.
    for target in ["/a b", "/a\r\nX: y", "noslash", "/caf\u{e9}"] {
        let (mut conn, written) = connection(b"");
        assert!(
            conn.request(&get(target), RequestBody::None).is_err(),
            "target {target:?}"
        );
        assert!(written.borrow().is_empty());
    }
    assert!(Method::new("GE T").is_err());
    assert!(Connection::new(MemStream::new(b"", 1).0, "a\r\nb", wide()).is_err());

    // An obs-text value byte is allowed; HTAB too.
    let mut headers = Headers::new();
    headers.append("X", &b"a\tb\xffc"[..]);
    let (mut conn, _) = connection(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let mut head = get("/");
    head.headers = headers;
    fetch(&mut conn, &head).expect("valid value");
}

/// A connection to a forward proxy writes the absolute form
/// `http://<Host><path>` on its request line and keeps the origin's
/// `Host`, with and without a port (RFC 9112, 3.2.2; ADR-039, D6).
#[test]
fn via_proxy_request_line_is_absolute_form() {
    let ok: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlist";
    for (host, line) in [
        (
            "crl.example",
            &b"GET http://crl.example/ca.crl?x=1 HTTP/1.1\r\nHost: crl.example\r\n"[..],
        ),
        (
            "crl.example:8080",
            &b"GET http://crl.example:8080/ca.crl?x=1 HTTP/1.1\r\nHost: crl.example:8080\r\n"[..],
        ),
        (
            "[::1]:8080",
            &b"GET http://[::1]:8080/ca.crl?x=1 HTTP/1.1\r\nHost: [::1]:8080\r\n"[..],
        ),
    ] {
        let (stream, written) = MemStream::new(ok, 7);
        let mut conn = Connection::new_via_proxy(stream, host, wide()).expect("connection");
        let mut head = get("/ca.crl?x=1");
        head.headers.append("Proxy-Authorization", "Basic YTpi");
        assert_eq!(
            fetch(&mut conn, &head).expect("get"),
            (200, b"list".to_vec())
        );
        let mut expected = line.to_vec();
        expected.extend_from_slice(b"Proxy-Authorization: Basic YTpi\r\n\r\n");
        assert_eq!(
            String::from_utf8_lossy(&written.borrow()),
            String::from_utf8_lossy(&expected),
            "{host}"
        );
    }
    // The host grammar of `Connection::new` holds.
    for host in ["127.1", "a_b", "u@h", "a..b"] {
        assert!(
            matches!(
                Connection::new_via_proxy(MemStream::new(b"", 1).0, host, wide()),
                Err(Error::InvalidInput(_))
            ),
            "{host}"
        );
    }
}

/// Through a proxy `request()` still takes only origin-form targets and
/// never CONNECT, and the owned fields stay refused; nothing is written.
#[test]
fn via_proxy_refuses_connect_and_non_origin_targets() {
    let authority = Target::Authority {
        host: "origin.example".into(),
        port: 443,
    };
    let mut heads = vec![
        RequestHead::new(Method::new("CONNECT").expect("method"), authority.clone()),
        RequestHead::new(Method::new("GET").expect("method"), authority),
        RequestHead::new(
            Method::new("CONNECT").expect("method"),
            Target::Origin("/".into()),
        ),
        get("http://origin.example/"),
        get("*"),
    ];
    let mut owned = get("/");
    owned.headers.append("Host", "other.example");
    heads.push(owned);
    for head in heads {
        let (stream, written) = MemStream::new(b"HTTP/1.1 200 OK\r\n\r\n", 7);
        let mut conn =
            Connection::new_via_proxy(stream, "origin.example", wide()).expect("connection");
        assert!(
            matches!(
                conn.request(&head, RequestBody::None),
                Err(Error::InvalidInput(_))
            ),
            "{head:?}"
        );
        assert!(
            written.borrow().is_empty(),
            "{head:?}: something was written"
        );
    }
}
