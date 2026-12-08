//! The client: one request at a time over any stream, responses framed per
//! RFC 9112 §6.3, and CONNECT tunnels (ADR-003).
//!
//! It follows no redirects, sends no `Accept-Encoding` and decodes nothing,
//! keeps no cookies and reads no proxy environment variables: the caller
//! decides each of these, for example whether credentials may follow a
//! redirect to another host.

use std::io::{self, Read, Write};

use crate::body::{BodyReader, BodyState, BodyWriter};
use crate::error::{EARLY_INPUT, Error, Result, demote};
use crate::head::{
    Framing, Headers, RequestHead, ResponseHead, Target, authority_host, encode_fields, host_field,
    parse_response, response_framing,
};
use crate::limits::Limits;
use crate::transport::{IdleCheck, Tunnel};
use crate::wire::Wire;

/// Header fields the client writes itself. A caller that sets one gets an
/// error, so that a gateway cannot forward its peer's framing upstream.
const OWNED: [&str; 4] = ["host", "content-length", "transfer-encoding", "connection"];

/// The body of a request.
pub enum RequestBody<'a> {
    /// No body and no framing field.
    None,
    /// These bytes, sent with `Content-Length`.
    Bytes(&'a [u8]),
    /// Bytes from a reader: with `Content-Length` when `length` is known
    /// (the reader must yield exactly that many), chunked otherwise.
    Reader {
        /// The source of the body.
        reader: &'a mut dyn Read,
        /// The exact length, if known.
        length: Option<u64>,
    },
}

/// A client connection that sends one request at a time. It is reused only
/// while the peer stays quiet between responses: bytes beyond a response,
/// or bytes and the end of the stream that arrive before a request,
/// including the first, end it (ADR-003, item 12).
pub struct Connection<S> {
    wire: Wire<S>,
    body: BodyState,
    close: bool,
    /// A request has been sent before.
    used: bool,
    host: String,
    limits: Limits,
    /// The peer is a forward proxy: request lines carry the absolute form.
    via_proxy: bool,
}

impl<S: Read + Write> Connection<S> {
    /// A connection over `stream` whose requests carry `Host: host`. The
    /// host is a name, an IPv4 address or a bracketed IPv6 address, with
    /// an optional port.
    pub fn new(stream: S, host: &str, limits: Limits) -> Result<Connection<S>> {
        Connection::open(stream, host, limits, false)
    }

    /// A connection to a forward proxy over `stream`, for `http` requests
    /// to the origin `host` (the grammar of [`Connection::new`]). Each
    /// request line carries the absolute form `http://<host><target>`
    /// built from the head's origin-form target, and `Host` stays the
    /// origin's (RFC 9112, 3.2.2). The only place the client writes the
    /// absolute form; the server still refuses it (ADR-003, item 3;
    /// ADR-039, D6). `https` goes through a CONNECT tunnel instead
    /// ([`connect_tunnel_with`]).
    pub fn new_via_proxy(stream: S, host: &str, limits: Limits) -> Result<Connection<S>> {
        Connection::open(stream, host, limits, true)
    }

    fn open(stream: S, host: &str, limits: Limits, via_proxy: bool) -> Result<Connection<S>> {
        Ok(Connection {
            wire: Wire::new(stream, None),
            body: BodyState::Done,
            close: false,
            used: false,
            host: host_field(host)?,
            limits,
            via_proxy,
        })
    }

    /// Whether another request may be sent: the last response body was read
    /// to its end, no byte beyond it has been read, and neither side asked
    /// to close. `request` also checks that nothing arrived since
    /// (`IdleCheck`).
    pub fn is_reusable(&self) -> bool {
        self.body == BodyState::Done && !self.close && self.wire.available().is_empty()
    }

    /// The stream, for example to set timeouts.
    pub fn get_ref(&self) -> &S {
        &self.wire.stream
    }
}

impl<S: Read + Write + IdleCheck> Connection<S> {
    /// Sends one request and reads the head of its response. The head must
    /// have an origin-form target and must not set `Host`,
    /// `Content-Length`, `Transfer-Encoding` or `Connection`; CONNECT goes
    /// through `connect_tunnel`. On an invalid head nothing is written.
    ///
    /// Before every request, the first included, the stream must not
    /// report input (`IdleCheck::is_idle`), and on a connection used before
    /// it must report that it is idle; otherwise nothing is written, the
    /// connection is no longer reusable, and the caller opens a new one.
    /// Input or the end of the stream there is the error that
    /// [`Error::is_early_input`] names: the peer never saw the request. An
    /// I/O error of that check is returned as `Error::Io` with its kind and
    /// a note in its text that the request was not written; when it is a
    /// reset, [`Error::is_reset_before_request`] names it. A caller asks
    /// [`Error::may_repeat_on_new_connection`] for either (ADR-063). No
    /// error after the check has either mark, even one that the body
    /// reader or the stream hands back.
    pub fn request(
        &mut self,
        head: &RequestHead,
        body: RequestBody<'_>,
    ) -> Result<Response<'_, S>> {
        if !self.is_reusable() {
            return Err(Error::InvalidInput("connection is not reusable"));
        }
        if !matches!(head.target, Target::Origin(_)) || head.method.is_connect() {
            return Err(Error::InvalidInput(
                "request() takes origin-form targets; use connect_tunnel",
            ));
        }
        if head.headers.has_any(&OWNED) {
            return Err(Error::InvalidInput(
                "the client writes Host and the framing fields",
            ));
        }
        let encoded = head.encode()?;
        // The request line, then our fields, then the caller's.
        let line_end = encoded
            .windows(2)
            .position(|w| w == b"\r\n")
            .map_or(0, |i| i + 2);
        let mut out = encoded[..line_end].to_vec();
        if self.via_proxy {
            // The method is a token, so its end is the line's first space;
            // the origin-form target after it becomes `http://<Host><target>`.
            let method_end = head.method.as_str().len() + 1;
            let absolute = format!("http://{}", self.host);
            out.splice(method_end..method_end, absolute.bytes());
        }
        out.extend_from_slice(format!("Host: {}\r\n", self.host).as_bytes());
        let framing = match &body {
            RequestBody::None => Framing::None,
            RequestBody::Bytes(bytes) => Framing::Length(bytes.len() as u64),
            RequestBody::Reader {
                length: Some(n), ..
            } => Framing::Length(*n),
            RequestBody::Reader { length: None, .. } => Framing::Chunked,
        };
        match framing {
            Framing::None => {}
            Framing::Length(n) => {
                out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes())
            }
            Framing::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        }
        out.extend_from_slice(&encoded[line_end..]);

        // Bytes that arrived before the request answered no request; read
        // as the response they would answer this one. That holds for the
        // first request too: a tunnel's early bytes come from the proxy, not
        // from the origin. A stream that cannot tell serves one request.
        match self.wire.stream.is_idle() {
            Ok(Some(true)) => {}
            Ok(None) if !self.used => {}
            Ok(None) => {
                self.close = true;
                return Err(Error::InvalidInput(
                    "the stream cannot tell whether bytes arrived while it was idle",
                ));
            }
            Ok(Some(false)) => {
                self.close = true;
                return Err(Error::Malformed(EARLY_INPUT));
            }
            Err(e) => {
                self.close = true;
                return Err(Error::before_request(e));
            }
        }

        // From here on a failure leaves the stream in an unknown state, and
        // the peer may have seen the request: no error says otherwise, even
        // one a body reader or the stream hands back (ADR-063, D1).
        self.close = true;
        self.used = true;
        let response = self
            .exchange(head, out, body)
            .map_err(Error::after_request)?;
        Ok(Response {
            head: response,
            body: BodyReader::new(&mut self.wire, &mut self.body, self.limits),
        })
    }

    /// Writes the encoded head `out` and `body`, reads the final response
    /// head and sets the body state from it.
    fn exchange(
        &mut self,
        head: &RequestHead,
        mut out: Vec<u8>,
        body: RequestBody<'_>,
    ) -> Result<ResponseHead> {
        let stream = &mut self.wire.stream;
        match body {
            RequestBody::None => stream.write_all(&out)?,
            RequestBody::Bytes(bytes) => {
                out.extend_from_slice(bytes);
                stream.write_all(&out)?;
            }
            RequestBody::Reader { reader, length } => {
                stream.write_all(&out)?;
                let mut writer = match length {
                    Some(n) => BodyWriter::length(&mut *stream, n),
                    None => BodyWriter::chunked(&mut *stream),
                };
                io::copy(reader, &mut writer)?;
                writer.finish()?;
            }
        }
        stream.flush()?;

        let response = read_final_head(&mut self.wire, &self.limits)?;
        let framing = response_framing(&response.headers)?;
        let bodyless = head.method.is_head() || response.status == 204 || response.status == 304;
        self.body = match framing {
            _ if bodyless => BodyState::Done,
            Framing::None => BodyState::UntilClose { received: 0 },
            Framing::Length(n) if n > self.limits.max_body_bytes() => {
                return Err(Error::BodyTooLarge);
            }
            framing => BodyState::from_framing(framing),
        };
        self.close =
            response.headers.wants_close() || matches!(self.body, BodyState::UntilClose { .. });
        Ok(response)
    }
}

/// A response: its head, and its body to read.
pub struct Response<'a, S> {
    /// The final response head (interim 1xx heads are skipped).
    pub head: ResponseHead,
    body: BodyReader<'a, S>,
}

impl<'a, S: Read> Response<'a, S> {
    /// The body reader.
    pub fn body(&mut self) -> &mut BodyReader<'a, S> {
        &mut self.body
    }
}

impl<S: Read> Read for Response<'_, S> {
    /// The body's bytes. Its errors come after the request was written, so
    /// none carries a mark that lets a caller repeat it (ADR-063, D1).
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.body.read(buf).map_err(demote)
    }
}

/// Reads response heads until a final one. Interim 1xx heads are skipped
/// and count together with the final head against `max_head_bytes`, so an
/// endless 1xx stream fails; `101` is an error, because this client never
/// asks for a protocol switch.
fn read_final_head<S: Read>(wire: &mut Wire<S>, limits: &Limits) -> Result<ResponseHead> {
    let mut budget = limits.max_head_bytes();
    loop {
        let raw = wire.read_head(budget)?.ok_or(Error::UnexpectedEof)?;
        budget -= raw.bytes.len();
        let head = parse_response(&raw.bytes[raw.content..], limits)?;
        match head.status {
            101 => return Err(Error::Status(101)),
            100..=199 => continue,
            _ => return Ok(head),
        }
    }
}

/// Opens a tunnel with `CONNECT host:port`: sends the request, requires a
/// 2xx answer and keeps any bytes that arrived after its head. Any other
/// final status is `Error::Status`. `host` is a name, an IPv4 address or
/// an IPv6 address without brackets.
pub fn connect_tunnel<S: Read + Write>(
    stream: S,
    host: &str,
    port: u16,
    limits: &Limits,
) -> Result<Tunnel<S>> {
    connect_tunnel_with(stream, host, port, &Headers::new(), limits)
}

/// [`connect_tunnel`] with `fields` written after `Host`, in order: how
/// `Proxy-Authorization` reaches a proxy (ADR-039, D8). A field the client
/// writes itself (`Host`, `Content-Length`, `Transfer-Encoding`,
/// `Connection`), a name that is not a token or a control character in a
/// value is `Error::InvalidInput`, and nothing is written.
pub fn connect_tunnel_with<S: Read + Write>(
    mut stream: S,
    host: &str,
    port: u16,
    fields: &Headers,
    limits: &Limits,
) -> Result<Tunnel<S>> {
    if port == 0 {
        return Err(Error::InvalidInput("port is zero"));
    }
    if fields.has_any(&OWNED) {
        return Err(Error::InvalidInput(
            "the client writes Host and the framing fields",
        ));
    }
    let authority = format!("{}:{port}", authority_host(host)?);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
    encode_fields(&mut request, fields)?;
    request.extend_from_slice(b"\r\n");
    // No idle check runs here, so no error may let a caller repeat the
    // CONNECT, even one the stream hands back (ADR-063, D1).
    stream.write_all(&request).map_err(demote)?;
    stream.flush().map_err(demote)?;
    let mut wire = Wire::new(stream, None);
    let head = read_final_head(&mut wire, limits).map_err(Error::after_request)?;
    if !(200..300).contains(&head.status) {
        return Err(Error::Status(head.status));
    }
    let early = wire.take_buffered();
    Ok(Tunnel::new(early, wire.stream))
}
