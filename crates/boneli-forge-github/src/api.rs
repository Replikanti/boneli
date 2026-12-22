//! The REST client (ADR-014, D7, D9 and D10): a closed set of endpoints,
//! one connection per request to `api.github.com:443` through the `Dial`
//! seam, response limits, and the mapping of answers to failures.
//!
//! Two terms are kept apart (ADR-066, D3, amending ADR-014). A *second
//! attempt* is made at the transport level, inside [`Http::send`], and
//! only for a request that was never written: `boneli-http` refused it
//! because the new connection showed input, ended or was reset before the
//! request. It goes to a new connection, under the same deadline, with
//! the same head and body bytes, `POST` included, at most once per send.
//! A *retry* repeats a request GitHub answered. Nothing here retries or
//! follows a redirect; the token cache retries a `401` once
//! ([`crate::InstallationTokens`]) and the forge looks up an ambiguous
//! pull-request creation once ([`crate::GitHubForge`]), and each send of
//! those has its own second attempt.

use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

use boneli_app::{BranchName, JobFailure};
use boneli_domain::CommitSha;
use boneli_http::{Connection, Method, RequestBody, RequestHead, ResponseHead, Target};
use boneli_https::{Dial, Timed};
use boneli_json::Value;

use crate::config::GitHubRepository;
use crate::time::format_rfc3339;

/// The API host. Only github.com is supported (ADR-014, D11).
pub const API_HOST: &str = "api.github.com";

/// The API port.
pub const API_PORT: u16 = 443;

/// The REST API version every request names.
pub const API_VERSION: &str = "2022-11-28";

/// The media type every request accepts.
pub const ACCEPT: &str = "application/vnd.github+json";

/// The `User-Agent` every request sends; GitHub refuses requests without
/// one.
pub const USER_AGENT: &str = "boneli-forge-github";

/// The longest GitHub `message` a failure quotes, in bytes. The longest
/// common message, the secondary rate limit's, is about 170 characters
/// (ADR-014, D9).
pub const MAX_MESSAGE: usize = 256;

/// Every request the adapter can make (ADR-014, D7). GET or POST only:
/// there is no merge, `PATCH`, `PUT` or `DELETE`, so the adapter cannot
/// merge, edit or delete anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// `POST /app/installations/{id}/access_tokens`, with the App's JWT.
    AccessToken {
        /// The installation.
        installation: u64,
    },
    /// `GET /repos/{owner}/{name}`, for `default_branch`.
    Repository,
    /// `POST /repos/{owner}/{name}/pulls`.
    CreatePull,
    /// `GET /repos/{owner}/{name}/pulls?head={owner}:{branch}&state=all&per_page=2`.
    PullsByHead {
        /// The head branch.
        branch: BranchName,
    },
    /// `POST /repos/{owner}/{name}/issues/{number}/comments`.
    IssueComment {
        /// The issue.
        issue: u64,
    },
    /// `GET /repos/{owner}/{name}/compare/refs/heads/{branch}...{head}?per_page=1`:
    /// whether the pull requests' branch contains a commit (ADR-114, D3).
    /// The branch is named in full, so a tag of the same name, which git
    /// would prefer for a bare name, cannot answer for it.
    Compare {
        /// The branch, as [`crate::base_branch_problem`] passed it.
        branch: String,
        /// The commit.
        head: CommitSha,
    },
}

impl Endpoint {
    /// `GET` or `POST`.
    pub fn method(&self) -> &'static str {
        match self {
            Endpoint::Repository | Endpoint::PullsByHead { .. } | Endpoint::Compare { .. } => "GET",
            Endpoint::AccessToken { .. } | Endpoint::CreatePull | Endpoint::IssueComment { .. } => {
                "POST"
            }
        }
    }

    /// The origin-form target for `repository`. Every value in it comes
    /// from a checked type ([`GitHubRepository`], [`BranchName`],
    /// [`CommitSha`], a number), whose characters need no percent-encoding,
    /// except the branch of [`Endpoint::Compare`], which git's rule allows
    /// to hold `#`, `%` or any non-ASCII character and which is therefore
    /// percent-encoded but for its `/`. Its `...` cannot be part of the
    /// branch, which holds no `..`.
    pub fn target(&self, repository: &GitHubRepository) -> String {
        let repo = format!("/repos/{}/{}", repository.owner(), repository.name());
        match self {
            Endpoint::AccessToken { installation } => {
                format!("/app/installations/{installation}/access_tokens")
            }
            Endpoint::Repository => repo,
            Endpoint::CreatePull => format!("{repo}/pulls"),
            Endpoint::PullsByHead { branch } => format!(
                "{repo}/pulls?head={}:{}&state=all&per_page=2",
                repository.owner(),
                branch.as_str()
            ),
            Endpoint::IssueComment { issue } => format!("{repo}/issues/{issue}/comments"),
            Endpoint::Compare { branch, head } => format!(
                "{repo}/compare/refs/heads/{}...{}?per_page=1",
                path_encoded(branch),
                head.as_str()
            ),
        }
    }

    /// What the request is for, as failures name it.
    pub fn what(&self) -> &'static str {
        match self {
            Endpoint::AccessToken { .. } => "the installation token",
            Endpoint::Repository => "the repository",
            Endpoint::CreatePull => "the pull request",
            Endpoint::PullsByHead { .. } => "the pull-request lookup",
            Endpoint::IssueComment { .. } => "the comment",
            Endpoint::Compare { .. } => "the base's comparison with the branch",
        }
    }

    /// The status a success has: `201` for a creation, `200` for a read.
    pub fn expected_status(&self) -> u16 {
        match self.method() {
            "POST" => 201,
            _ => 200,
        }
    }
}

/// The limits of the client (ADR-014, D10). Every limit is inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    body_bytes: usize,
    depth: usize,
    values: usize,
    head_bytes: usize,
    head_fields: usize,
    deadline: Duration,
}

impl Limits {
    /// The limits of ADR-014, D10, from the sizes measured on GitHub's
    /// REST objects: a body of 1,048,576 bytes (two pull requests whose
    /// 65,536-byte bodies GitHub echoes HTML-escaped, 6 bytes per `<`),
    /// depth 16, 4,096 values, a head of 16,384 bytes and 64 fields, and a
    /// 30 s deadline per request (GitHub's 10 s processing cap, plus
    /// connect, TLS and transfer).
    pub const GITHUB: Limits = Limits {
        body_bytes: 1_048_576,
        depth: 16,
        values: 4_096,
        head_bytes: 16_384,
        head_fields: 64,
        deadline: Duration::from_secs(30),
    };

    /// Other limits, for tests; `None` when one is zero or the depth is
    /// above [`boneli_json::MAX_DEPTH`].
    pub fn new(
        body_bytes: usize,
        depth: usize,
        values: usize,
        head_bytes: usize,
        head_fields: usize,
        deadline: Duration,
    ) -> Option<Limits> {
        let ok = body_bytes > 0
            && (1..=boneli_json::MAX_DEPTH).contains(&depth)
            && values > 0
            && head_bytes > 0
            && head_fields > 0
            && !deadline.is_zero();
        ok.then_some(Limits {
            body_bytes,
            depth,
            values,
            head_bytes,
            head_fields,
            deadline,
        })
    }

    /// These limits with another deadline per request; a zero deadline
    /// keeps the old one.
    pub fn with_deadline(self, deadline: Duration) -> Limits {
        if deadline.is_zero() {
            return self;
        }
        Limits { deadline, ..self }
    }

    /// The deadline of one request.
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    fn json(&self) -> Option<boneli_json::Limits> {
        boneli_json::Limits::new(self.body_bytes, self.depth, self.values).ok()
    }
}

/// Why a GitHub operation failed: the status, and the error output (a
/// quoted GitHub `message`, or a transport error). It becomes a
/// [`JobFailure`] with cost 0 (ADR-014, D9). Neither part ever holds a
/// response body, a request header, a token, a JWT or key bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Failure {
    status: String,
    output: String,
}

impl Failure {
    pub(crate) fn new(status: impl Into<String>, output: impl Into<String>) -> Failure {
        Failure {
            status: status.into(),
            output: output.into(),
        }
    }

    /// The status, for example
    /// `the pull request: GitHub answered 422 (request AB12:CD34)`.
    pub fn status(&self) -> &str {
        &self.status
    }

    /// The error output; may be empty.
    pub fn output(&self) -> &str {
        &self.output
    }

    /// The failure as the port reports it: no cost.
    pub fn to_job_failure(&self) -> JobFailure {
        JobFailure::new(&self.output, &self.status, 0)
    }

    /// Both parts with every secret in `secrets` replaced (the final pass
    /// of ADR-014, D9).
    pub(crate) fn redacted(self, secrets: &[String]) -> Failure {
        Failure {
            status: redact(&self.status, secrets),
            output: redact(&self.output, secrets),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.to_job_failure().detail())
    }
}

impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Failure({:?})", self.to_string())
    }
}

/// `text` with each secret, and the part of it after its first space (the
/// credential of `Bearer <credential>`), replaced by `[redacted]`.
pub(crate) fn redact(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_owned();
    for secret in secrets {
        let mut parts = vec![secret.as_str()];
        if let Some((_, rest)) = secret.split_once(' ') {
            parts.push(rest);
        }
        for part in parts {
            if !part.is_empty() {
                out = out.replace(part, "[redacted]");
            }
        }
    }
    out
}

/// One answer: its status, the fields the adapter reads and the body.
pub(crate) struct Reply {
    pub(crate) status: u16,
    request_id: Option<String>,
    rate_limited: bool,
    retry_after: Option<u64>,
    reset: Option<u64>,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    /// The body as JSON within the limits.
    pub(crate) fn json(&self, limits: &Limits) -> Result<Value, String> {
        let json = limits
            .json()
            .ok_or_else(|| "the JSON limits are invalid".to_owned())?;
        boneli_json::parse(&self.body, &json)
            .map_err(|e| format!("the answer is not JSON within the limits: {e}"))
    }

    /// The failure for this answer (ADR-014, D9): the status names what the
    /// request was for, GitHub's status and its request id; the output is
    /// GitHub's `message`, redacted, cut to [`MAX_MESSAGE`] bytes and
    /// quoted.
    pub(crate) fn failure(&self, what: &str, limits: &Limits, secrets: &[String]) -> Failure {
        let mut status = format!("{what}: GitHub answered {}", self.status);
        if let Some(id) = &self.request_id {
            status.push_str(&format!(" (request {id})"));
        }
        if (300..400).contains(&self.status) {
            status.push_str(", a redirect, which the adapter does not follow");
        }
        if self.rate_limited {
            match (self.retry_after, self.reset) {
                (Some(seconds), _) => {
                    status.push_str(&format!(", rate limited, retry after {seconds} s"))
                }
                (None, Some(reset)) => {
                    status.push_str(&format!(", rate limited until {}", format_rfc3339(reset)))
                }
                (None, None) => status.push_str(", rate limited"),
            }
        }
        let message = self
            .json(limits)
            .ok()
            .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
            .map(|m| format!("{:?}", cut(&redact(&m, secrets), MAX_MESSAGE)))
            .unwrap_or_default();
        Failure::new(status, message).redacted(secrets)
    }
}

/// `text` cut to at most `max` bytes at a char boundary.
pub(crate) fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The value of a field that appears exactly once, as text.
fn single<'h>(head: &'h ResponseHead, name: &'h str) -> Option<&'h str> {
    let mut values = head.headers.get_all(name);
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    std::str::from_utf8(value).ok()
}

fn digits(text: Option<&str>, max_len: usize) -> Option<u64> {
    let text = text?;
    let ok = (1..=max_len).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    if ok { text.parse().ok() } else { None }
}

/// `text` with every byte but the unreserved ones of RFC 3986 and `/`
/// percent-encoded.
fn path_encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A positive integer: a JSON number lexeme without fraction, exponent or
/// sign, from 1 to `u64::MAX`. `"42"`, `1.0`, `1e3`, `0` and `-1` are not.
pub(crate) fn positive(value: Option<&Value>) -> Option<u64> {
    value?.as_number()?.as_u64().filter(|n| *n > 0)
}

/// The client: the dial and the limits, shared by the token cache and the
/// forge.
#[derive(Clone)]
pub(crate) struct Http {
    dial: Arc<dyn Dial + Send + Sync>,
    pub(crate) limits: Limits,
}

impl Http {
    pub(crate) fn new(dial: Arc<dyn Dial + Send + Sync>, limits: Limits) -> Http {
        Http { dial, limits }
    }

    /// One request on a new connection. Any answer is `Ok`, whatever its
    /// status; `Err` is a request that got no complete answer within the
    /// limits and the deadline. `authorization` is the whole field value
    /// (`Bearer <jwt or token>`); every detail is redacted of it.
    ///
    /// When `boneli-http` refuses the request before writing it, because
    /// the new connection showed input or its end or was reset
    /// ([`retry_allowed`]), the same head and body are sent once more on
    /// another new connection under the same deadline: a second attempt,
    /// not a retry, since GitHub never received the first (ADR-066, D3).
    /// Every other error ends the request. A second attempt that ends
    /// without a response has [`second_attempt_note`] of the first error
    /// at the end of its error; once it has a response, everything is as
    /// on a first attempt.
    pub(crate) fn send(
        &self,
        endpoint: &Endpoint,
        repository: &GitHubRepository,
        authorization: &str,
        body: Option<&[u8]>,
    ) -> Result<Reply, Failure> {
        let what = endpoint.what();
        let secrets = [authorization.to_owned()];
        let fail = |detail: String| {
            Failure::new(format!("{what}: the request to GitHub failed"), detail).redacted(&secrets)
        };
        let deadline = Instant::now() + self.limits.deadline;
        let http = boneli_http::Limits::new(
            self.limits.head_bytes,
            self.limits.head_fields,
            self.limits.body_bytes as u64,
        )
        .map_err(|e| fail(format!("HTTP limits: {e}")))?;
        // One head for every attempt: the same bytes are sent again.
        let method = Method::new(endpoint.method()).map_err(|e| fail(e.to_string()))?;
        let mut head = RequestHead::new(method, Target::Origin(endpoint.target(repository)));
        head.headers.append("Accept", ACCEPT);
        head.headers.append("X-GitHub-Api-Version", API_VERSION);
        head.headers.append("User-Agent", USER_AGENT);
        head.headers.append("Authorization", authorization);
        if body.is_some() {
            head.headers.append("Content-Type", "application/json");
        }
        let mut attempt = 1;
        // Without the note a second attempt that fails in another way (a
        // refused dial, the deadline) leaves no trace of the first.
        let mut note = "";
        loop {
            let at = |e: &dyn fmt::Display| fail(format!("{e}{note}"));
            let stream = self
                .dial
                .dial(API_HOST, API_PORT, deadline)
                .map_err(|e| at(&e))?;
            let timed = Timed::new(stream, deadline, self.limits.deadline);
            let mut conn = Connection::new(timed, API_HOST, http).map_err(|e| at(&e))?;
            let request_body = match body {
                Some(bytes) => RequestBody::Bytes(bytes),
                None => RequestBody::None,
            };
            match conn.request(&head, request_body) {
                Ok(mut response) => {
                    let answer = response.head.clone();
                    return self.reply(answer, &mut response, &fail);
                }
                Err(e) if retry_allowed(&e, attempt, Instant::now(), deadline) => {
                    note = second_attempt_note(&e);
                    attempt += 1;
                }
                Err(e) => return Err(at(&e)),
            }
        }
    }

    /// The [`Reply`] for the response `answer` with `body`: the body within
    /// the limit and the fields the adapter reads. `fail` makes the failure
    /// of a body that cannot be read or is too long.
    fn reply(
        &self,
        answer: ResponseHead,
        body: &mut dyn Read,
        fail: &dyn Fn(String) -> Failure,
    ) -> Result<Reply, Failure> {
        let cap = self.limits.body_bytes as u64;
        let mut bytes = Vec::new();
        body.take(cap + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| fail(boneli_http::Error::from(e).to_string()))?;
        if bytes.len() as u64 > cap {
            return Err(fail(format!(
                "GitHub answered {} with a body longer than {cap} bytes",
                answer.status
            )));
        }
        let request_id = single(&answer, "x-github-request-id")
            .filter(|id| {
                (1..=64).contains(&id.len())
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':')
            })
            .map(str::to_owned);
        let retry_after = digits(single(&answer, "retry-after"), 10);
        let remaining = single(&answer, "x-ratelimit-remaining");
        let reset = digits(single(&answer, "x-ratelimit-reset"), 20);
        let rate_limited = matches!(answer.status, 403 | 429)
            && (remaining == Some("0") || answer.headers.contains("retry-after"));
        Ok(Reply {
            status: answer.status,
            request_id,
            rate_limited,
            retry_after,
            reset,
            body: bytes,
        })
    }
}

/// The most attempts [`Http::send`] makes for one request: the first and
/// one more (ADR-066, D3).
const MAX_ATTEMPTS: usize = 2;

/// What the error of a second attempt ends with when that attempt ends
/// without a response (ADR-066, D2 and D3), naming why the first attempt
/// was refused, so that a log shows it also when the second attempt
/// failed in another way. `first` is the error that allowed the second
/// attempt.
fn second_attempt_note(first: &boneli_http::Error) -> &'static str {
    if first.is_reset_before_request() {
        " (second attempt; the first connection was reset before the request)"
    } else {
        " (second attempt; the first connection showed input or ended before the request)"
    }
}

/// Whether a request whose attempt number `attempt` (1 for the first)
/// failed with `err` is sent once more on a new connection (ADR-066, D3):
/// only when `boneli-http` refused it before writing it
/// (`Error::may_repeat_on_new_connection`: input or the end of the
/// stream, or a reset, before the request), only while fewer than
/// `MAX_ATTEMPTS` were made, and only while `now` is before the request's
/// `deadline`, which the next attempt keeps. Every method and body
/// qualifies: GitHub never received such a request, so sending it again,
/// `POST` included, is its first delivery.
fn retry_allowed(
    err: &boneli_http::Error,
    attempt: usize,
    now: Instant,
    deadline: Instant,
) -> bool {
    err.may_repeat_on_new_connection() && attempt < MAX_ATTEMPTS && now < deadline
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::{Duration, Instant};

    use boneli_http::{
        Connection, EARLY_INPUT, Error, IdleCheck, Limits, Method, RequestBody, RequestHead, Target,
    };

    use super::{MAX_ATTEMPTS, retry_allowed, second_attempt_note};

    /// The error `boneli-http` returns when the idle check of a new
    /// connection fails with `kind`: marked as before the request.
    fn idle_failure(kind: io::ErrorKind) -> Error {
        struct Failing(io::ErrorKind);
        impl io::Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Ok(0)
            }
        }
        impl io::Write for Failing {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl IdleCheck for Failing {
            fn is_idle(&mut self) -> io::Result<Option<bool>> {
                Err(io::Error::new(self.0, "idle check"))
            }
        }

        let limits = Limits::new(1 << 16, 64, 1).expect("limits");
        let mut conn = Connection::new(Failing(kind), "example.test", limits).expect("connection");
        let head = RequestHead::new(
            Method::new("POST").expect("method"),
            Target::Origin("/".into()),
        );
        conn.request(&head, RequestBody::Bytes(b"{}"))
            .err()
            .expect("the idle check fails")
    }

    /// ADR-066, D3: only a request refused before it was written (early
    /// input, or a reset there), on its first attempt and before its
    /// deadline, is sent once more; the deadline is exclusive. Every other
    /// combination is not: a reset not marked as before the request, and a
    /// TLS failure that the idle check met, included.
    #[test]
    fn retry_rule() {
        assert_eq!(MAX_ATTEMPTS, 2);
        let errors = || {
            [
                ("early", Error::Malformed(EARLY_INPUT)),
                ("reset", idle_failure(io::ErrorKind::ConnectionReset)),
                ("Timeout", Error::Timeout),
                ("UnexpectedEof", Error::UnexpectedEof),
                ("Status", Error::Status(500)),
                ("other Malformed", Error::Malformed("bad status line")),
                ("InvalidInput", Error::InvalidInput(EARLY_INPUT)),
                ("BodyTooLarge", Error::BodyTooLarge),
                (
                    "plain reset",
                    Error::Io(io::Error::from(io::ErrorKind::ConnectionReset)),
                ),
                ("idle TLS", idle_failure(io::ErrorKind::InvalidData)),
            ]
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut allowed = Vec::new();
        for (what, err) in errors() {
            for attempt in [1, 2, 3] {
                for (when, now) in [
                    ("before", deadline - Duration::from_nanos(1)),
                    ("at", deadline),
                    ("after", deadline + Duration::from_nanos(1)),
                ] {
                    if retry_allowed(&err, attempt, now, deadline) {
                        allowed.push(format!("{what} {attempt} {when}"));
                    }
                }
            }
        }
        assert_eq!(allowed, ["early 1 before", "reset 1 before"]);
    }

    /// The note names the first cause: a reset, or early input.
    #[test]
    fn second_attempt_note_names_the_cause() {
        assert_eq!(
            second_attempt_note(&idle_failure(io::ErrorKind::ConnectionReset)),
            " (second attempt; the first connection was reset before the request)"
        );
        assert_eq!(
            second_attempt_note(&Error::Malformed(EARLY_INPUT)),
            " (second attempt; the first connection showed input or ended before the request)"
        );
    }
}
