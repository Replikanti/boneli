//! A fake HTTPS origin for the artifact fetch's tests (ADR-070, D3): a
//! `Dial` that answers each connection on its own thread over
//! `UnixStream::pair`, so the client's HTTP framing, its idle check and its
//! deadline wrapper are the real code (modeled on `boneli-tuf`'s
//! `tests/support/server.rs`). It answers each (host, target) with a
//! scripted reply, `404` for one it has none for, and can hand a dial a
//! connection whose peer already sent a byte, already reset, or fail the
//! dial. It records every dial with its deadline and every request head.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use boneli_http::{Headers, RequestHead, ResponseHead, Target};
use boneli_https::{Dial, Stream};

/// How the fake answers one request.
#[derive(Clone, Debug)]
pub(crate) enum Reply {
    /// `status` with these fields and `body`, framed by `Content-Length`.
    Http {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// `200` with these fields and `body` in chunks of at most 3 bytes,
    /// framed by `Transfer-Encoding: chunked`.
    Chunked {
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// These bytes as they are; the stream stays open for `hold`, then
    /// closes.
    Raw { bytes: Vec<u8>, hold: Duration },
    /// Nothing for `delay`, then `then`.
    Stall { delay: Duration, then: Box<Reply> },
    /// `first`, then `then` on the same stream.
    Then { first: Box<Reply>, then: Box<Reply> },
}

impl Reply {
    /// `200` with `body`.
    pub(crate) fn ok(body: &[u8]) -> Reply {
        Reply::http(200, &[], body)
    }

    /// `status` with these fields and `body`.
    pub(crate) fn http(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        Reply::Http {
            status,
            headers: owned(headers),
            body: body.to_vec(),
        }
    }

    /// `status` with this `Location` and no body.
    pub(crate) fn redirect(status: u16, location: &str) -> Reply {
        Reply::http(status, &[("Location", location)], b"")
    }

    /// These bytes, then the end of the stream.
    pub(crate) fn raw(bytes: &[u8]) -> Reply {
        Reply::Raw {
            bytes: bytes.to_vec(),
            hold: Duration::ZERO,
        }
    }
}

fn owned(fields: &[(&str, &str)]) -> Vec<(String, String)> {
    fields
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

/// What a dial does instead of reaching the fake origin.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Act {
    /// The fake origin's own connection.
    Pass,
    /// A connection whose peer has already sent a byte: early input.
    Byte,
    /// A connection the kernel resets: the client end wrote a byte the
    /// peer never read, then the peer closed, so the next read gives
    /// `ECONNRESET`.
    Reset,
    /// The dial fails with `ConnectionRefused`.
    Fail,
}

/// One request as the fake saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seen {
    /// The host the client dialed.
    pub(crate) host: String,
    /// The method.
    pub(crate) method: String,
    /// The origin-form target.
    pub(crate) target: String,
    /// The header fields, in order.
    pub(crate) headers: Vec<(String, String)>,
}

/// One dial as the fake saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Dialed {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) deadline: Instant,
}

/// The fake: replies by (host, target), acts by dial, and the logs.
#[derive(Default)]
pub(crate) struct FakeHttp {
    replies: Arc<Mutex<BTreeMap<(String, String), Reply>>>,
    acts: Mutex<VecDeque<Act>>,
    dials: Mutex<Vec<Dialed>>,
    seen: Arc<Mutex<Vec<Seen>>>,
    peers: Mutex<Vec<UnixStream>>,
}

impl FakeHttp {
    pub(crate) fn new() -> FakeHttp {
        FakeHttp::default()
    }

    /// Answers `GET target` on `host` with `reply`.
    pub(crate) fn answer(&self, host: &str, target: &str, reply: Reply) {
        self.replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((host.to_owned(), target.to_owned()), reply);
    }

    /// The next dials do these, in order; after them every dial passes.
    pub(crate) fn script(&self, acts: &[Act]) {
        self.acts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(acts.iter().copied());
    }

    /// Every dial so far.
    pub(crate) fn dials(&self) -> Vec<Dialed> {
        self.dials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every request head the fake origin read so far.
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A connection whose peer already sent `bytes` and stays open.
    fn early(&self, bytes: &[u8]) -> io::Result<Box<dyn Stream>> {
        let (client, mut peer) = UnixStream::pair()?;
        peer.write_all(bytes)?;
        self.peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(peer);
        Ok(Box::new(client))
    }
}

impl Dial for FakeHttp {
    fn dial(&self, host: &str, port: u16, deadline: Instant) -> io::Result<Box<dyn Stream>> {
        self.dials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Dialed {
                host: host.to_owned(),
                port,
                deadline,
            });
        let act = self
            .acts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or(Act::Pass);
        match act {
            Act::Pass => {}
            Act::Byte => return self.early(b"H"),
            Act::Reset => {
                let (mut client, peer) = UnixStream::pair()?;
                client.write_all(b"x")?;
                drop(peer);
                return Ok(Box::new(client));
            }
            Act::Fail => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "connection refused",
                ));
            }
        }
        let (client, server) = UnixStream::pair()?;
        let host = host.to_owned();
        let seen = Arc::clone(&self.seen);
        let replies = Arc::clone(&self.replies);
        thread::spawn(move || serve(server, &host, &seen, &replies));
        Ok(Box::new(client))
    }
}

type Replies = Mutex<BTreeMap<(String, String), Reply>>;

fn serve(mut stream: UnixStream, host: &str, seen: &Mutex<Vec<Seen>>, replies: &Replies) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    while !bytes.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) if bytes.len() < 1 << 16 => bytes.push(byte[0]),
            _ => return,
        }
    }
    let limits = boneli_http::Limits::new(1 << 16, 256, 1).expect("limits");
    let head = RequestHead::parse(&bytes, &limits).expect("the client sent a valid head");
    let Target::Origin(target) = head.target else {
        panic!("the client sent a non-origin target");
    };
    seen.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(Seen {
            host: host.to_owned(),
            method: head.method.as_str().to_owned(),
            target: target.clone(),
            headers: head
                .headers
                .iter()
                .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(v).into_owned()))
                .collect(),
        });
    let reply = replies
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&(host.to_owned(), target.clone()))
        .cloned()
        .unwrap_or_else(|| Reply::http(404, &[], b"not found"));
    send(&mut stream, reply);
}

fn send(stream: &mut UnixStream, reply: Reply) {
    match reply {
        Reply::Http {
            status,
            headers,
            body,
        } => {
            let mut out = head(status, &headers, "Content-Length", &body.len().to_string());
            out.extend_from_slice(&body);
            let _ = stream.write_all(&out);
        }
        Reply::Chunked { headers, body } => {
            let mut out = head(200, &headers, "Transfer-Encoding", "chunked");
            for chunk in body.chunks(3) {
                out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                out.extend_from_slice(chunk);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            let _ = stream.write_all(&out);
        }
        Reply::Raw { bytes, hold } => {
            let _ = stream.write_all(&bytes);
            thread::sleep(hold);
        }
        Reply::Stall { delay, then } => {
            thread::sleep(delay);
            send(stream, *then);
        }
        Reply::Then { first, then } => {
            send(stream, *first);
            send(stream, *then);
        }
    }
}

/// An encoded head: `status`, `headers`, then the framing field.
fn head(status: u16, headers: &[(String, String)], framing: &str, value: &str) -> Vec<u8> {
    let mut response = ResponseHead::new(status);
    let mut fields = Headers::new();
    for (n, v) in headers {
        fields.append(n.clone(), v.clone());
    }
    fields.append(framing, value);
    response.headers = fields;
    response.encode().expect("encode")
}

/// A [`FakeHttp`] a test keeps while the adapter holds its `Dial`.
pub(crate) struct Shared(pub(crate) Arc<FakeHttp>);

impl Dial for Shared {
    fn dial(&self, host: &str, port: u16, deadline: Instant) -> io::Result<Box<dyn Stream>> {
        self.0.dial(host, port, deadline)
    }
}
