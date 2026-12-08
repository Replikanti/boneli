//! The one error type of the crate and the status the server answers with.

use std::fmt;
use std::io;

/// Everything that can go wrong while reading, writing or serving HTTP.
#[derive(Debug)]
pub enum Error {
    /// The underlying stream failed.
    Io(io::Error),
    /// The peer sent bytes outside the accepted subset (ADR-003).
    Malformed(&'static str),
    /// A head (or a trailer section) is longer than `Limits::max_head_bytes`.
    HeadTooLarge,
    /// A head (or a trailer section) has more fields than
    /// `Limits::max_headers`.
    TooManyHeaders,
    /// A body is longer than `Limits::max_body_bytes`.
    BodyTooLarge,
    /// A transfer coding other than a single `chunked`.
    UnsupportedTransferCoding,
    /// An HTTP version other than 1.1.
    UnsupportedVersion,
    /// An `Expect` field other than `100-continue`.
    ExpectationFailed,
    /// A read did not complete before its deadline.
    Timeout,
    /// The stream ended inside a head or a body.
    UnexpectedEof,
    /// The caller passed something this crate refuses to send or use: a
    /// zero limit, a header it owns, a byte that would break framing, or a
    /// call in the wrong state. Nothing has been written when it is
    /// returned.
    InvalidInput(&'static str),
    /// The peer answered with a status the operation cannot continue
    /// from, such as a refused CONNECT or `101 Switching Protocols`.
    ///
    /// A handler returns it to have the server answer with that status
    /// (400 to 599, for example `502` or `504` for an upstream failure);
    /// it is the only handler error the server answers (ADR-003, item 11).
    /// A handler that passes on a client error with `?` therefore answers
    /// with the upstream's status.
    Status(u16),
}

/// The detail of the `Error::Malformed` that `Connection::request` returns
/// when the stream shows input or its end before a request (ADR-003, item
/// 12). It is returned before anything is written; see
/// [`Error::is_early_input`].
pub const EARLY_INPUT: &str = "bytes or the end of the stream arrived before the request";

/// The detail an early-input error gets when it comes out of the client
/// after a request was written, handed back by a body reader or a stream
/// (ADR-066, D1): it no longer names an unsent request.
const CARRIED_EARLY_INPUT: &str =
    "an early-input error of another request came back after this request was written";

/// An I/O error of the idle check that `Connection::request` runs before it
/// writes a request (ADR-066, D1). The kind stays the inner error's; the
/// type is private, so only this crate can make one, and
/// [`Error::is_reset_before_request`] tells it from an I/O error of the
/// write or of the response.
#[derive(Debug)]
struct BeforeRequest(io::Error);

impl fmt::Display for BeforeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, before the request was written", self.0)
    }
}

impl std::error::Error for BeforeRequest {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl Error {
    /// An error of the idle check before a request: converted as every
    /// `io::Error` is, and when that gives `Error::Io`, marked as coming
    /// before the request was written, with its kind kept.
    pub(crate) fn before_request(e: io::Error) -> Error {
        match Error::from(e) {
            Error::Io(inner) => Error::Io(io::Error::new(inner.kind(), BeforeRequest(inner))),
            other => other,
        }
    }

    /// This error with neither mark that lets a caller repeat a request:
    /// what the client returns for every error after it began to write a
    /// request (ADR-066, D1). A body reader or a stream could hand back
    /// another request's marked error; once this request's bytes may have
    /// reached the peer, none may say that nothing was written. A marked
    /// I/O error keeps its kind and text, and the early input becomes
    /// another `Malformed` detail.
    pub(crate) fn after_request(self) -> Error {
        match self {
            Error::Io(e) => Error::Io(demote(e)),
            Error::Malformed(detail) if detail == EARLY_INPUT => {
                Error::Malformed(CARRIED_EARLY_INPUT)
            }
            other => other,
        }
    }

    /// Whether this is the error `Connection::request` returns when bytes
    /// or the end of the stream arrived before the request. Nothing of the
    /// request was written when it is returned, so the peer never saw it,
    /// and a caller may make the same request again on a new connection.
    /// An I/O error of the same check is returned before the write too,
    /// and is told by [`Error::is_reset_before_request`] instead. Every
    /// other error, the other `Malformed` ones included, may come after
    /// the request was written, except the caller's own `InvalidInput`,
    /// which a repeat would only return again.
    pub fn is_early_input(&self) -> bool {
        matches!(self, Error::Malformed(detail) if *detail == EARLY_INPUT)
    }

    /// Whether this is a reset (`ConnectionReset`) that the idle check of
    /// `Connection::request` met before the request was written, so the
    /// peer never saw the request (ADR-066, D1). Every I/O error of that
    /// check carries the same mark in its text, but only a reset is this:
    /// a TLS failure there reaches the check as `InvalidData` and must end
    /// the request. An I/O error of the write or of the response read,
    /// a reset included, is not marked and is not this.
    pub fn is_reset_before_request(&self) -> bool {
        matches!(self, Error::Io(e)
            if e.kind() == io::ErrorKind::ConnectionReset
                && e.get_ref().is_some_and(|inner| inner.is::<BeforeRequest>()))
    }

    /// Whether `Connection::request` refused this request before writing
    /// any of it, for a cause that a new connection may not have, so a
    /// caller may make the same request once more on a new connection:
    /// [`Error::is_early_input`] or [`Error::is_reset_before_request`]
    /// (ADR-066). The one place that decides which errors those are.
    ///
    /// Only the idle check before a request makes such an error: every
    /// error the client returns after it began to write a request, or from
    /// a CONNECT or the read of a response body, has neither mark, also
    /// when a body reader or the stream hands back one that had
    /// (ADR-066, D1). An error built outside this crate never
    /// has the reset's mark; the early input's is a public constant, so a
    /// caller that builds `Malformed(EARLY_INPUT)` itself makes one.
    pub fn may_repeat_on_new_connection(&self) -> bool {
        self.is_early_input() || self.is_reset_before_request()
    }

    /// The status the server answers with when its own reading of a request
    /// (head or body) fails with this error, or `None` when it closes
    /// without an answer. A handler's own errors are not mapped this way:
    /// the server answers them only when they are `Error::Status`.
    pub fn status(&self) -> Option<u16> {
        match self {
            Error::Malformed(_) => Some(400),
            Error::Timeout => Some(408),
            Error::BodyTooLarge => Some(413),
            Error::ExpectationFailed => Some(417),
            Error::HeadTooLarge | Error::TooManyHeaders => Some(431),
            Error::UnsupportedTransferCoding => Some(501),
            Error::UnsupportedVersion => Some(505),
            Error::Io(_) | Error::UnexpectedEof | Error::InvalidInput(_) | Error::Status(_) => None,
        }
    }
}

/// `e` without a mark that [`Error::may_repeat_on_new_connection`] reads,
/// in its own payload or in an `Error` it carries, at any depth: every
/// `Error::Io` it carries is demoted too, whether or not that level reads
/// as repeatable, because each `Error` to `io::Error` and back peels one
/// layer and would bring a deeper mark up (review of #224). Any other
/// `io::Error` is returned as it is. See [`Error::after_request`].
pub(crate) fn demote(e: io::Error) -> io::Error {
    let kind = e.kind();
    let Some(inner) = e.get_ref() else {
        return e;
    };
    if inner.is::<BeforeRequest>() {
        return io::Error::new(kind, e.to_string());
    }
    if !inner
        .downcast_ref::<Error>()
        .is_some_and(|ours| matches!(ours, Error::Io(_)) || ours.may_repeat_on_new_connection())
    {
        return e;
    }
    match e.into_inner().map(|inner| inner.downcast::<Error>()) {
        Some(Ok(ours)) => io::Error::new(kind, ours.after_request()),
        // Not reached: the payload was just found to be an `Error`.
        _ => io::Error::new(kind, Error::Malformed("lost error")),
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Malformed(what) => write!(f, "malformed message: {what}"),
            Error::HeadTooLarge => f.write_str("head too large"),
            Error::TooManyHeaders => f.write_str("too many header fields"),
            Error::BodyTooLarge => f.write_str("body too large"),
            Error::UnsupportedTransferCoding => f.write_str("unsupported transfer coding"),
            Error::UnsupportedVersion => f.write_str("unsupported HTTP version"),
            Error::ExpectationFailed => f.write_str("unsupported expectation"),
            Error::Timeout => f.write_str("timed out"),
            Error::UnexpectedEof => f.write_str("unexpected end of stream"),
            Error::InvalidInput(what) => write!(f, "invalid input: {what}"),
            Error::Status(status) => write!(f, "unexpected status {status}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    /// Unwraps an `Error` that crossed `io::Read` or `io::Write`, and maps
    /// timeouts and early ends of the stream to their own variants.
    fn from(e: io::Error) -> Self {
        if e.get_ref().is_some_and(|inner| inner.is::<Error>()) {
            if let Some(inner) = e.into_inner()
                && let Ok(ours) = inner.downcast::<Error>()
            {
                return *ours;
            }
            return Error::Malformed("lost error");
        }
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::Timeout,
            io::ErrorKind::UnexpectedEof => Error::UnexpectedEof,
            _ => Error::Io(e),
        }
    }
}

impl From<Error> for io::Error {
    /// Carries an `Error` through `io::Read` and `io::Write`, with the kind
    /// that matches it, so that `From<io::Error>` can recover it.
    fn from(e: Error) -> Self {
        let kind = match &e {
            Error::Io(_) => None,
            Error::Timeout => Some(io::ErrorKind::TimedOut),
            Error::UnexpectedEof => Some(io::ErrorKind::UnexpectedEof),
            Error::InvalidInput(_) => Some(io::ErrorKind::InvalidInput),
            _ => Some(io::ErrorKind::InvalidData),
        };
        match (e, kind) {
            (Error::Io(inner), _) => inner,
            (other, Some(kind)) => io::Error::new(kind, other),
            (other, None) => io::Error::other(other),
        }
    }
}

/// `Result` with this crate's `Error`.
pub type Result<T> = std::result::Result<T, Error>;
