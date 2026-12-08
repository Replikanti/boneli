//! Operator artifacts of a replica, the fetch (#243, ADR-070, D3): one
//! file the runner fetches over HTTPS, outside the sandbox and its egress
//! allowlist, pinned by its exact length and SHA-256, before any byte of
//! it enters a pod.
//!
//! - [`ArtifactUrl`]: the form a configuration names a source in, an
//!   `https` URL with a host in ADR-003's grammar, a plain path and
//!   nothing else, written in its canonical form.
//! - [`fetch`]: one deadline fixed at the start for every hop; per hop a
//!   new connection through the caller's [`Dial`] and one `GET` with
//!   `Host` only, repeated once on a new connection when `boneli-http`
//!   refused it before writing it (ADR-066, D3); `200` only, or a redirect
//!   to the URL's own host or to a host the configuration lists, at most
//!   [`MAX_REDIRECTS`] times; no content coding; a body of exactly the
//!   pinned length whose SHA-256 is the pin.
//!
//! An error names the host and the path of the request it ends, never a
//! query (a release asset host signs its URLs in one) and never body
//! bytes.

use std::fmt;
use std::io::Read;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use boneli_http::{Connection, Method, RequestBody, RequestHead, ResponseHead, Target};
use boneli_https::{Dial, Sha256, Timed};

use crate::config::MAX_URL_BYTES;

/// The most redirects one fetch follows: 2, the one hop measured for
/// GitHub release assets plus one (ADR-070, D5).
pub const MAX_REDIRECTS: usize = 2;

/// The largest response head: 16,384 bytes, 2.9 times the largest
/// measured, GitHub's 5,738-byte `302` (ADR-070, D5).
pub const MAX_HEAD_BYTES: usize = 16_384;

/// The most header fields in a response head: 64, 2.7 times the 24 of
/// the measured `200` (ADR-070, D5).
pub const MAX_HEADERS: usize = 64;

/// The port every hop dials: HTTPS.
const HTTPS_PORT: u16 = 443;

/// The most attempts one request gets: the first and one more (ADR-066,
/// D3).
const MAX_ATTEMPTS: usize = 2;

/// Where a configuration says an artifact comes from: `https://`, a host
/// in ADR-003's grammar that is a name (no IP address, no port, no
/// userinfo), then a path of `/`-separated segments of
/// `[A-Za-z0-9._~+-]`, none empty, `.` or `..`. No query, no fragment, no
/// percent sign, at most [`MAX_URL_BYTES`]. Written back it is the text it
/// was parsed from: a host in another case or form is refused, not
/// folded. GitHub hosts are allowed here, while `[prepare] egress` refuses
/// them: the runner fetches the file, not the sandbox (ADR-070, D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactUrl {
    host: String,
    path: String,
}

/// Why [`ArtifactUrl::parse`] refused a URL: a fixed sentence, never the
/// text itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidUrl(pub &'static str);

impl fmt::Display for InvalidUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the artifact URL {}", self.0)
    }
}

impl std::error::Error for InvalidUrl {}

impl ArtifactUrl {
    /// Parses the configuration form; see [`ArtifactUrl`].
    pub fn parse(url: &str) -> Result<ArtifactUrl, InvalidUrl> {
        if url.len() > MAX_URL_BYTES {
            return Err(InvalidUrl("is longer than 2,048 bytes"));
        }
        let rest = url
            .strip_prefix("https://")
            .ok_or(InvalidUrl("must start with https://"))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => return Err(InvalidUrl("must have a path")),
        };
        if authority.contains('@') {
            return Err(InvalidUrl("must have no userinfo"));
        }
        if authority.contains(':') {
            return Err(InvalidUrl("must name a host without a port"));
        }
        let host = host_name(authority).map_err(InvalidUrl)?;
        if host != authority {
            return Err(InvalidUrl(
                "must name its host in canonical form (lower case)",
            ));
        }
        for segment in path.split('/').skip(1) {
            let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._~+-".contains(&b);
            if segment.is_empty()
                || segment == "."
                || segment == ".."
                || !segment.bytes().all(allowed)
            {
                return Err(InvalidUrl(
                    "must have path segments of [A-Za-z0-9._~+-] only, none empty, `.` or `..`, \
                     and no query, fragment or percent sign",
                ));
            }
        }
        Ok(ArtifactUrl {
            host,
            path: path.to_owned(),
        })
    }

    /// The host, as the `Dial` takes it.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The path, the request's origin-form target.
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl fmt::Display for ArtifactUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}{}", self.host, self.path)
    }
}

/// `authority` as a host name on port 443 by ADR-003's grammar
/// (`Target::parse_authority`, the egress proxy's own), canonical: lower
/// case. An IP address is refused: a source names a host.
pub(crate) fn host_name(authority: &str) -> Result<String, &'static str> {
    let host = match Target::parse_authority(&format!("{authority}:{HTTPS_PORT}")) {
        Ok(Target::Authority { host, .. }) => host,
        _ => return Err("must name a host the HTTP layer accepts (ADR-003)"),
    };
    if host.contains(':') || host.parse::<Ipv4Addr>().is_ok() {
        return Err("must name a host, not an IP address");
    }
    Ok(host)
}

/// Where a redirect leads, from the server's `Location`: `https://`, a
/// host name in ADR-003's grammar (canonicalized; `:443` may follow, no
/// other port, no IP address, no userinfo), then a path and an optional
/// query of visible ASCII. A relative reference and a fragment are
/// refused. Its length is bounded by the response head's.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Location {
    host: String,
    target: String,
}

impl Location {
    fn parse(value: &[u8]) -> Result<Location, &'static str> {
        if !value.iter().all(|b| (0x21..=0x7e).contains(b)) {
            return Err("the Location holds a byte that is not visible ASCII");
        }
        // Visible ASCII is UTF-8.
        let value = std::str::from_utf8(value).map_err(|_| "the Location is not UTF-8")?;
        let rest = value
            .strip_prefix("https://")
            .ok_or("the Location is not an absolute https URL")?;
        if rest.contains('#') {
            return Err("the Location has a fragment");
        }
        let (authority, target) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => return Err("the Location has no path"),
        };
        if authority.contains('@') {
            return Err("the Location has userinfo");
        }
        let authority = authority.strip_suffix(":443").unwrap_or(authority);
        if authority.contains(':') {
            return Err("the Location names a port other than 443 or an IP address");
        }
        let host =
            host_name(authority).map_err(|_| "the Location's host is not a name of ADR-003")?;
        Ok(Location {
            host,
            target: target.to_owned(),
        })
    }
}

/// The time limits of a fetch (ADR-070, D5). The connect and handshake
/// timeouts belong to the caller's `Dial` (`TlsDial`'s `ConnectOptions`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactTimeouts {
    io: Duration,
    connection: Duration,
    min_rate: u64,
}

/// Why [`ArtifactTimeouts::new`] refused its values: the name of the one
/// that is zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidTimeouts(pub &'static str);

impl fmt::Display for InvalidTimeouts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the artifact timeout {} must not be zero", self.0)
    }
}

impl std::error::Error for InvalidTimeouts {}

impl ArtifactTimeouts {
    /// - `io`: each read and write;
    /// - `connection`: what one hop may spend beside its transfer (the
    ///   name lookup, connect, TLS with its revocation checks, the
    ///   request and the response head);
    /// - `min_rate` (bytes per second): the slowest transfer accepted.
    ///
    /// A zero value is refused.
    pub fn new(
        io: Duration,
        connection: Duration,
        min_rate: u64,
    ) -> Result<ArtifactTimeouts, InvalidTimeouts> {
        if io.is_zero() {
            return Err(InvalidTimeouts("io"));
        }
        if connection.is_zero() {
            return Err(InvalidTimeouts("connection"));
        }
        if min_rate == 0 {
            return Err(InvalidTimeouts("min_rate"));
        }
        Ok(ArtifactTimeouts {
            io,
            connection,
            min_rate,
        })
    }

    /// The one deadline of a fetch of `bytes` that starts at `start`:
    /// `start + connection × (1 + MAX_REDIRECTS) + bytes / min_rate`, so
    /// every hop the fetch may make has its `connection` and the body its
    /// transfer at `min_rate`; time a hop leaves unused goes to the next.
    /// `None` when it does not fit an `Instant`, never a wrap.
    pub fn deadline(&self, start: Instant, bytes: u64) -> Option<Instant> {
        let nanos = u128::from(bytes) * 1_000_000_000 / u128::from(self.min_rate);
        let hops = u32::try_from(1 + MAX_REDIRECTS).ok()?;
        let transfer = Duration::from_nanos(u64::try_from(nanos).ok()?);
        self.connection
            .checked_mul(hops)
            .and_then(|setup| setup.checked_add(transfer))
            .and_then(|total| start.checked_add(total))
    }
}

impl ArtifactTimeouts {
    /// How long the placement of `bytes` into the Prepare pod may take
    /// (ADR-070, D5), in milliseconds: one hop's `connection` for the
    /// exec round trips and the transfer at `min_rate`, as the fetch would
    /// give one hop. Saturates rather than wraps.
    pub fn placement_ms(&self, bytes: u64) -> u64 {
        let transfer = u128::from(bytes) * 1_000 / u128::from(self.min_rate);
        let total = self.connection.as_millis().saturating_add(transfer);
        u64::try_from(total).unwrap_or(u64::MAX)
    }
}

impl Default for ArtifactTimeouts {
    /// `io` 30 s, `connection` 30 s, `min_rate` 1,048,576 B/s (ADR-070,
    /// D5).
    fn default() -> ArtifactTimeouts {
        ArtifactTimeouts {
            io: Duration::from_secs(30),
            connection: Duration::from_secs(30),
            min_rate: 1_048_576,
        }
    }
}

/// One artifact to fetch.
#[derive(Clone, Copy, Debug)]
pub struct Fetch<'a> {
    /// Where it comes from.
    pub url: &'a ArtifactUrl,
    /// The hosts a redirect may lead to besides the URL's own, compared
    /// whole with the canonical (lower-case) host of the `Location`; an
    /// entry in another form matches nothing.
    pub redirect_hosts: &'a [String],
    /// The pinned SHA-256 of the body.
    pub sha256: [u8; 32],
    /// The pinned length of the body.
    pub bytes: u64,
    /// The time limits.
    pub timeouts: ArtifactTimeouts,
}

/// Fetches one artifact and returns its bytes, exactly `request.bytes`
/// long and with `request.sha256` as their SHA-256; see the module.
pub fn fetch(dial: &dyn Dial, request: &Fetch<'_>) -> Result<Vec<u8>, String> {
    fetch_from(dial, request, Instant::now())
}

/// [`fetch`] with its start given, so a test knows the deadline exactly.
fn fetch_from(dial: &dyn Dial, request: &Fetch<'_>, start: Instant) -> Result<Vec<u8>, String> {
    let first = shown(request.url.host(), request.url.path());
    let deadline = request
        .timeouts
        .deadline(start, request.bytes)
        .ok_or_else(|| format!("GET {first}: no deadline for {} bytes", request.bytes))?;
    let limits = boneli_http::Limits::new(MAX_HEAD_BYTES, MAX_HEADERS, u64::MAX)
        .map_err(|e| format!("GET {first}: {e}"))?;
    let mut hop = Location {
        host: request.url.host().to_owned(),
        target: request.url.path().to_owned(),
    };
    let mut redirects = 0;
    loop {
        let url = shown(&hop.host, &hop.target);
        let at = |e: &dyn fmt::Display| format!("GET {url}: {e}");
        let method = Method::new("GET").map_err(|e| at(&e))?;
        let head = RequestHead::new(method, Target::Origin(hop.target.clone()));
        let mut attempt = 1;
        // Without the note a second attempt that fails in another way (a
        // refused dial, the deadline) leaves no trace of the first.
        let mut note = "";
        let next = loop {
            let noted = |e: &dyn fmt::Display| format!("GET {url}: {e}{note}");
            let stream = dial
                .dial(&hop.host, HTTPS_PORT, deadline)
                .map_err(|e| noted(&e))?;
            let timed = Timed::new(stream, deadline, request.timeouts.io);
            let mut conn = Connection::new(timed, &hop.host, limits).map_err(|e| noted(&e))?;
            match conn.request(&head, RequestBody::None) {
                Ok(mut response) => match response.head.status {
                    200 => {
                        check_head(&response.head, request.bytes).map_err(|e| at(&e))?;
                        let body = read_body(&mut response, request.bytes).map_err(|e| at(&e))?;
                        check_hash(&body, &request.sha256).map_err(|e| at(&e))?;
                        return Ok(body);
                    }
                    301 | 302 | 303 | 307 | 308 => {
                        break redirect(&response.head).map_err(|e| at(&e))?;
                    }
                    status => return Err(at(&format_args!("answered {status}"))),
                },
                Err(e) if retry_allowed(&e, attempt, Instant::now(), deadline) => {
                    note = second_attempt_note(&e);
                    attempt += 1;
                }
                Err(e) => return Err(noted(&e)),
            }
        };
        redirects += 1;
        if redirects > MAX_REDIRECTS {
            return Err(at(&format_args!(
                "a redirect past the limit of {MAX_REDIRECTS}"
            )));
        }
        if next.host != request.url.host() && !request.redirect_hosts.contains(&next.host) {
            return Err(at(&format_args!(
                "a redirect to {}, which is neither the URL's host nor a listed redirect host",
                next.host
            )));
        }
        hop = next;
    }
}

/// `https://<host><path>`: `target` up to its query, which is never shown.
fn shown(host: &str, target: &str) -> String {
    let path = target.split('?').next().unwrap_or(target);
    format!("https://{host}{path}")
}

/// Where a redirect leads: exactly one `Location`, parsed.
fn redirect(head: &ResponseHead) -> Result<Location, String> {
    let mut locations = head.headers.get_all("location");
    let (Some(location), None) = (locations.next(), locations.next()) else {
        return Err(format!(
            "answered {} without exactly one Location",
            head.status
        ));
    };
    // The Location is the server's text: never echoed.
    Location::parse(location).map_err(|e| format!("answered {}: {e}", head.status))
}

/// What the error of a second attempt ends with when that attempt ends
/// without a response (ADR-066, D2 and D3), naming why the first attempt
/// was refused. `first` is the error that allowed the second attempt.
fn second_attempt_note(first: &boneli_http::Error) -> &'static str {
    if first.is_reset_before_request() {
        " (second attempt; the first connection was reset before the request)"
    } else {
        " (second attempt; the first connection showed input or ended before the request)"
    }
}

/// Whether a `GET` whose attempt number `attempt` (1 for the first)
/// failed with `err` is made once more on a new connection (ADR-066, D3):
/// only when `boneli-http` refused it before writing it
/// (`Error::may_repeat_on_new_connection`), only while fewer than
/// `MAX_ATTEMPTS` were made, and only while `now` is before the fetch's
/// `deadline`, which the next attempt keeps.
fn retry_allowed(
    err: &boneli_http::Error,
    attempt: usize,
    now: Instant,
    deadline: Instant,
) -> bool {
    err.may_repeat_on_new_connection() && attempt < MAX_ATTEMPTS && now < deadline
}

/// Refuses, before the body is read, a content coding other than
/// `identity` and a `Content-Length` other than the pinned length.
fn check_head(head: &ResponseHead, bytes: u64) -> Result<(), String> {
    for coding in head.headers.get_all("content-encoding") {
        if !coding.eq_ignore_ascii_case(b"identity") {
            return Err("the response has a content coding other than identity".to_owned());
        }
    }
    let Some(length) = head.headers.get("content-length") else {
        return Ok(());
    };
    // boneli-http accepted the field, so it is one decimal number.
    let length = std::str::from_utf8(length)
        .ok()
        .and_then(|l| l.parse::<u64>().ok())
        .ok_or_else(|| "the Content-Length is not a number".to_owned())?;
    if length != bytes {
        return Err(format!(
            "the response declares {length} bytes, not the pinned {bytes}"
        ));
    }
    Ok(())
}

/// Reads exactly the pinned length: that many bytes, then one more read
/// must find the end. The buffer is reserved once at the pin + 1, the most
/// the read can hold, so `read_to_end` never grows it (it would reserve up
/// to twice the pin); a reservation that fails is an error, not an abort.
fn read_body(body: &mut dyn Read, bytes: u64) -> Result<Vec<u8>, String> {
    let room = usize::try_from(bytes)
        .ok()
        .and_then(|b| b.checked_add(1))
        .ok_or_else(|| format!("the pinned {bytes} bytes do not fit in memory"))?;
    let mut out = Vec::new();
    out.try_reserve_exact(room)
        .map_err(|_| format!("the pinned {bytes} bytes do not fit in memory"))?;
    body.take(bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("reading the body failed: {}", boneli_http::Error::from(e)))?;
    let len = out.len() as u64;
    if len > bytes {
        return Err(format!("the body is longer than the pinned {bytes} bytes"));
    }
    if len < bytes {
        return Err(format!("the body has {len} bytes, not the pinned {bytes}"));
    }
    Ok(out)
}

/// Refuses a body whose SHA-256 is not the pin, naming both digests.
fn check_hash(body: &[u8], pinned: &[u8; 32]) -> Result<(), String> {
    let got = Sha256::digest(body);
    if got != *pinned {
        return Err(format!(
            "the body's SHA-256 is {}, not the pinned {}",
            hex(&got),
            hex(pinned)
        ));
    }
    Ok(())
}

/// `bytes` in lower-case hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake_http::{Act, FakeHttp, Reply};

    const ORIGIN: &str = "origin.example";
    const ASSETS: &str = "assets.example";
    const PATH: &str = "/o/r/releases/download/v1/a.gz";
    const BODY: &[u8] = b"artifact";

    /// What every refusal of early input says.
    const EARLY: &str = "bytes or the end of the stream arrived before the request";
    /// The note of a second attempt after early input.
    const EARLY_NOTE: &str =
        " (second attempt; the first connection showed input or ended before the request)";
    /// The note of a second attempt after a reset before the request.
    const RESET_NOTE: &str = " (second attempt; the first connection was reset before the request)";

    fn url() -> ArtifactUrl {
        ArtifactUrl::parse(&format!("https://{ORIGIN}{PATH}")).expect("the test URL")
    }

    fn assets() -> Vec<String> {
        vec![ASSETS.to_owned()]
    }

    /// A fetch of [`BODY`] from [`url`] with these redirect hosts and
    /// timeouts.
    fn run(
        fake: &FakeHttp,
        hosts: &[String],
        timeouts: ArtifactTimeouts,
    ) -> Result<Vec<u8>, String> {
        run_for(fake, hosts, timeouts, BODY)
    }

    /// A fetch pinned to `pinned` (its length and hash).
    fn run_for(
        fake: &FakeHttp,
        hosts: &[String],
        timeouts: ArtifactTimeouts,
        pinned: &[u8],
    ) -> Result<Vec<u8>, String> {
        let url = url();
        fetch(
            fake,
            &Fetch {
                url: &url,
                redirect_hosts: hosts,
                sha256: Sha256::digest(pinned),
                bytes: pinned.len() as u64,
                timeouts,
            },
        )
    }

    fn plain(fake: &FakeHttp) -> Result<Vec<u8>, String> {
        run(fake, &assets(), ArtifactTimeouts::default())
    }

    fn served(reply: Reply) -> FakeHttp {
        let fake = FakeHttp::new();
        fake.answer(ORIGIN, PATH, reply);
        fake
    }

    fn dialed_hosts(fake: &FakeHttp) -> Vec<String> {
        fake.dials().into_iter().map(|d| d.host).collect()
    }

    #[test]
    fn artifact_url_forms() {
        let loads = [
            "https://github.com/o/r/releases/download/v1/a.gz",
            "https://a.example/x",
            "https://a.example/a/b.c/d~e/f+g/h-i/J_9",
        ];
        for text in loads {
            let url = ArtifactUrl::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(url.to_string(), text);
        }
        let parsed = ArtifactUrl::parse(loads[0]).expect("GitHub");
        assert_eq!(parsed.host(), "github.com");
        assert_eq!(parsed.path(), "/o/r/releases/download/v1/a.gz");
        let long = format!("https://a.example/{}", "x".repeat(MAX_URL_BYTES - 18));
        assert_eq!(long.len(), MAX_URL_BYTES);
        ArtifactUrl::parse(&long).expect("2,048 bytes");
        let over = format!("{long}x");
        let refused = [
            "https://GitHub.com/o/r/a.gz",
            "http://a.example/x",
            "HTTPS://a.example/x",
            "https://a.example/x?y=1",
            "https://a.example/x#y",
            "https://a.example/x%2Fy",
            "https://user@a.example/x",
            "https://a.example:443/x",
            "https://a.example:8443/x",
            "https://1.2.3.4/x",
            "https://[::1]/x",
            "https://a.example./x",
            "https://a.example//x",
            "https://a.example/x//y",
            "https://a.example/x/",
            "https://a.example/",
            "https://a.example",
            "https://a.example/../x",
            "https://a.example/./x",
            "https://a.example/x y",
            "https:///x",
            &over,
        ];
        for text in refused {
            assert!(ArtifactUrl::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn artifact_url_round_trip() {
        for text in [
            "https://github.com/documenso/skia-canvas/releases/download/v3.0.8-documenso.3/linux-x64-glibc.gz",
            "https://a.example/x",
        ] {
            let url = ArtifactUrl::parse(text).expect("parsed");
            let again = ArtifactUrl::parse(&url.to_string()).expect("written back");
            assert_eq!(again, url);
            assert_eq!(url.to_string(), text);
        }
    }

    #[test]
    fn location_round_trip() {
        let text = "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sp=r&sv=2018-11-09&sig=abc%2Bdef";
        let location = Location::parse(text.as_bytes()).expect("parsed");
        assert_eq!(location.host, "release-assets.githubusercontent.com");
        assert_eq!(
            format!("https://{}{}", location.host, location.target),
            text
        );
        // The target reaches the server as it was given.
        let fake = served(Reply::redirect(302, text));
        let hosts = vec!["release-assets.githubusercontent.com".to_owned()];
        fake.answer(
            "release-assets.githubusercontent.com",
            &location.target,
            Reply::ok(BODY),
        );
        assert_eq!(
            run(&fake, &hosts, ArtifactTimeouts::default()).expect("fetched"),
            BODY
        );
        assert_eq!(fake.seen()[1].target, location.target);
        // `:443` is accepted and dropped; the host is canonicalized.
        let with_port = Location::parse(b"https://Assets.example:443/x").expect(":443");
        assert_eq!(with_port.host, ASSETS);
        assert_eq!(with_port.target, "/x");
    }

    #[test]
    fn fetch_sends_one_plain_get() {
        let fake = served(Reply::ok(BODY));
        assert_eq!(plain(&fake).expect("fetched"), BODY);
        let dials = fake.dials();
        assert_eq!(dials.len(), 1);
        assert_eq!((dials[0].host.as_str(), dials[0].port), (ORIGIN, 443));
        let seen = fake.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "GET");
        assert_eq!(seen[0].target, PATH);
        assert_eq!(
            seen[0].headers,
            [("Host".to_owned(), ORIGIN.to_owned())],
            "Host only: no credentials, no Accept-Encoding"
        );
    }

    #[test]
    fn fetch_refuses_other_bytes() {
        let mut first = BODY.to_vec();
        first[0] ^= 1;
        let mut last = BODY.to_vec();
        *last.last_mut().expect("a byte") ^= 1;
        for other in [first, last] {
            let fake = served(Reply::ok(&other));
            let err = plain(&fake).expect_err("other bytes");
            let expected = format!(
                "the body's SHA-256 is {}, not the pinned {}",
                hex(&Sha256::digest(&other)),
                hex(&Sha256::digest(BODY))
            );
            assert!(err.ends_with(&expected), "{err}");
        }
    }

    #[test]
    fn fetch_exact_length() {
        assert_eq!(BODY.len(), 8);
        // Bodies framed by their own Content-Length: 7 and 9 are refused
        // by the declared length, 8 is the pin.
        for (body, ok) in [
            (&b"artifac"[..], false),
            (BODY, true),
            (b"artifact!", false),
        ] {
            let fake = served(Reply::ok(body));
            let pinned = if ok { body } else { BODY };
            let result = run_for(&fake, &assets(), ArtifactTimeouts::default(), pinned);
            match ok {
                true => assert_eq!(result.expect("8 bytes"), BODY),
                false => {
                    let err = result.expect_err("not 8 bytes");
                    let declared = format!(
                        "the response declares {} bytes, not the pinned 8",
                        body.len()
                    );
                    assert!(err.ends_with(&declared), "{err}");
                }
            }
        }
        // A declared length other than the pin is refused before the body
        // is read: here the body never comes, and the error is still the
        // declared length's, not the deadline's.
        for declared in [7, 9] {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\n\r\n");
            let fake = served(Reply::Raw {
                bytes: head.into_bytes(),
                hold: Duration::from_secs(5),
            });
            let quick =
                ArtifactTimeouts::new(Duration::from_secs(30), Duration::from_secs(1), 1 << 30)
                    .expect("timeouts");
            let err = run(&fake, &assets(), quick).expect_err("declared");
            assert!(
                err.ends_with(&format!(
                    "the response declares {declared} bytes, not the pinned 8"
                )),
                "{err}"
            );
        }
        // Chunked: 8 bytes pass, 9 are refused by the read, 7 too.
        let chunked = |body: &[u8]| Reply::Chunked {
            headers: Vec::new(),
            body: body.to_vec(),
        };
        assert_eq!(plain(&served(chunked(BODY))).expect("chunked 8"), BODY);
        let err = plain(&served(chunked(b"artifact!"))).expect_err("chunked 9");
        assert!(
            err.ends_with("the body is longer than the pinned 8 bytes"),
            "{err}"
        );
        let err = plain(&served(chunked(b"artifac"))).expect_err("chunked 7");
        assert!(
            err.ends_with("the body has 7 bytes, not the pinned 8"),
            "{err}"
        );
        // Until the end of the stream, with no framing field: likewise.
        let close = |body: &[u8]| {
            let mut bytes = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
            bytes.extend_from_slice(body);
            Reply::raw(&bytes)
        };
        assert_eq!(plain(&served(close(BODY))).expect("until close 8"), BODY);
        let err = plain(&served(close(b"artifact!"))).expect_err("until close 9");
        assert!(
            err.ends_with("the body is longer than the pinned 8 bytes"),
            "{err}"
        );
        let err = plain(&served(close(b"artifac"))).expect_err("until close 7");
        assert!(
            err.ends_with("the body has 7 bytes, not the pinned 8"),
            "{err}"
        );
    }

    #[test]
    fn fetch_status_and_coding() {
        for coding in ["identity", "IDENTITY"] {
            let fake = served(Reply::http(200, &[("Content-Encoding", coding)], BODY));
            assert_eq!(plain(&fake).expect(coding), BODY);
        }
        for coding in ["gzip", "br", "identity, gzip", ""] {
            let fake = served(Reply::http(200, &[("Content-Encoding", coding)], BODY));
            let err = plain(&fake).expect_err(coding);
            assert!(
                err.ends_with("the response has a content coding other than identity"),
                "{coding:?}: {err}"
            );
        }
        let fake = served(Reply::http(
            200,
            &[
                ("Content-Encoding", "identity"),
                ("Content-Encoding", "gzip"),
            ],
            BODY,
        ));
        assert!(plain(&fake).is_err());
        for status in [201, 204, 206, 304, 404, 500] {
            let fake = served(Reply::http(status, &[], BODY));
            let err = plain(&fake).expect_err("not 200");
            assert_eq!(
                err,
                format!("GET https://{ORIGIN}{PATH}: answered {status}")
            );
            assert_eq!(fake.dials().len(), 1, "{status}: no repeat");
        }
    }

    #[test]
    fn fetch_redirects() {
        // Every redirect status, to a listed host or to the URL's own.
        for status in [301, 302, 303, 307, 308] {
            for (host, listed) in [(ASSETS, assets()), (ORIGIN, Vec::new())] {
                let fake = served(Reply::redirect(status, &format!("https://{host}/b?sig=1")));
                fake.answer(host, "/b?sig=1", Reply::ok(BODY));
                let got = run(&fake, &listed, ArtifactTimeouts::default());
                assert_eq!(got.expect("redirected"), BODY, "{status} to {host}");
                assert_eq!(dialed_hosts(&fake), [ORIGIN, host]);
            }
        }
        // Refused, with no dial past the origin.
        let refused = [
            (
                "https://other.example/b",
                "neither the URL's host nor a listed",
            ),
            (
                "https://assets.example.evil.example/b",
                "neither the URL's host nor a listed",
            ),
            (
                "https://evil.example@assets.example/b",
                "the Location has userinfo",
            ),
            ("http://assets.example/b", "not an absolute https URL"),
            ("/b", "not an absolute https URL"),
            ("//assets.example/b", "not an absolute https URL"),
            ("https://1.2.3.4/b", "not a name of ADR-003"),
            ("https://[::1]/b", "a port other than 443 or an IP address"),
            ("https://assets.example:8443/b", "a port other than 443"),
            ("https://assets.example/b#f", "the Location has a fragment"),
            ("https://assets.example", "the Location has no path"),
            ("https://assets.example?x", "the Location has no path"),
            ("https://assets.example/b c", "not visible ASCII"),
        ];
        for (location, why) in refused {
            let fake = served(Reply::redirect(302, location));
            let err = plain(&fake).expect_err(location);
            assert!(err.contains(why), "{location}: {err}");
            assert_eq!(dialed_hosts(&fake), [ORIGIN], "{location}");
        }
        // No Location, or two.
        for fields in [
            &[][..],
            &[
                ("Location", "https://assets.example/b"),
                ("Location", "https://assets.example/b"),
            ][..],
        ] {
            let fake = served(Reply::http(302, fields, b""));
            let err = plain(&fake).expect_err("not one Location");
            assert!(
                err.ends_with("answered 302 without exactly one Location"),
                "{err}"
            );
            assert_eq!(dialed_hosts(&fake), [ORIGIN]);
        }
        // An upper-case host in a Location is the listed host.
        let fake = served(Reply::redirect(302, "https://ASSETS.example/b"));
        fake.answer(ASSETS, "/b", Reply::ok(BODY));
        assert_eq!(plain(&fake).expect("canonical"), BODY);
        // A loop on the URL's own host: two redirects are followed, the
        // third is refused; three requests in all.
        let fake = served(Reply::redirect(302, &format!("https://{ORIGIN}{PATH}")));
        let err = plain(&fake).expect_err("loop");
        assert!(err.ends_with("a redirect past the limit of 2"), "{err}");
        assert_eq!(fake.seen().len(), 3);
        // Two hops to listed hosts and the body: within the limit.
        let fake = served(Reply::redirect(302, "https://assets.example/1"));
        fake.answer(
            ASSETS,
            "/1",
            Reply::redirect(307, "https://assets.example/2"),
        );
        fake.answer(ASSETS, "/2", Reply::ok(BODY));
        assert_eq!(plain(&fake).expect("two hops"), BODY);
        assert_eq!(fake.seen().len(), 3);
    }

    #[test]
    fn fetch_head_bounds() {
        let padded = |pad: usize| {
            let mut head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nX-Pad: {}\r\n\r\n",
                "p".repeat(pad)
            );
            let len = head.len();
            head.push_str("artifact");
            (len, head.into_bytes())
        };
        let (len, bytes) = padded(16_337);
        assert_eq!(len, MAX_HEAD_BYTES);
        assert_eq!(plain(&served(Reply::raw(&bytes))).expect("16,384"), BODY);
        let (len, bytes) = padded(16_338);
        assert_eq!(len, MAX_HEAD_BYTES + 1);
        assert!(plain(&served(Reply::raw(&bytes))).is_err());

        let fields = |n: usize| {
            let mut head = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n".to_owned();
            for i in 1..n {
                head.push_str(&format!("X-F{i}: v\r\n"));
            }
            head.push_str("\r\nartifact");
            head.into_bytes()
        };
        assert_eq!(
            plain(&served(Reply::raw(&fields(MAX_HEADERS)))).expect("64"),
            BODY
        );
        assert!(plain(&served(Reply::raw(&fields(MAX_HEADERS + 1)))).is_err());
    }

    #[test]
    fn timeouts_refuse_zero() {
        let s = Duration::from_secs(1);
        assert_eq!(
            ArtifactTimeouts::new(Duration::ZERO, s, 1),
            Err(InvalidTimeouts("io"))
        );
        assert_eq!(
            ArtifactTimeouts::new(s, Duration::ZERO, 1),
            Err(InvalidTimeouts("connection"))
        );
        assert_eq!(
            ArtifactTimeouts::new(s, s, 0),
            Err(InvalidTimeouts("min_rate"))
        );
        assert_eq!(
            ArtifactTimeouts::new(Duration::from_secs(30), Duration::from_secs(30), 1_048_576),
            Ok(ArtifactTimeouts::default())
        );
    }

    #[test]
    fn deadline_is_fixed_at_the_start() {
        let start = Instant::now();
        let t = ArtifactTimeouts::default();
        assert_eq!(t.deadline(start, 0), Some(start + Duration::from_secs(90)));
        assert_eq!(
            t.deadline(start, 1_048_576),
            Some(start + Duration::from_secs(91))
        );
        // The arm64 asset of ADR-070, D5: 90 s + 12,479,848 / 1,048,576 s,
        // in whole nanoseconds rounded down.
        assert_eq!(
            t.deadline(start, 12_479_848),
            Some(start + Duration::from_secs(90) + Duration::from_nanos(11_901_710_510))
        );
        // A deadline that does not fit is none, not a wrap.
        let slow =
            ArtifactTimeouts::new(Duration::from_secs(1), Duration::from_secs(1), 1).expect("slow");
        assert_eq!(slow.deadline(start, u64::MAX), None);
        let huge = ArtifactTimeouts::new(Duration::from_secs(1), Duration::MAX, 1).expect("huge");
        assert_eq!(huge.deadline(start, 0), None);
        let fake = served(Reply::ok(BODY));
        let url = url();
        let err = fetch_from(
            &fake,
            &Fetch {
                url: &url,
                redirect_hosts: &[],
                sha256: Sha256::digest(BODY),
                bytes: u64::MAX,
                timeouts: slow,
            },
            start,
        )
        .expect_err("no deadline");
        assert!(
            err.ends_with(&format!("no deadline for {} bytes", u64::MAX)),
            "{err}"
        );
        assert!(fake.dials().is_empty());
    }

    #[test]
    fn redirect_keeps_the_deadline() {
        let fake = served(Reply::redirect(302, "https://assets.example/1"));
        fake.answer(
            ASSETS,
            "/1",
            Reply::redirect(302, "https://assets.example/2"),
        );
        fake.answer(ASSETS, "/2", Reply::ok(BODY));
        fake.script(&[Act::Pass, Act::Byte]);
        let url = url();
        let start = Instant::now();
        let timeouts = ArtifactTimeouts::default();
        let got = fetch_from(
            &fake,
            &Fetch {
                url: &url,
                redirect_hosts: &assets(),
                sha256: Sha256::digest(BODY),
                bytes: 8,
                timeouts,
            },
            start,
        );
        assert_eq!(got.expect("fetched"), BODY);
        let expected = timeouts.deadline(start, 8).expect("deadline");
        let dials = fake.dials();
        assert_eq!(dials.len(), 4, "three hops, one repeated");
        for d in dials {
            assert_eq!(d.deadline, expected, "{}", d.host);
        }
    }

    #[test]
    fn fetch_times_out() {
        // The answer comes after the deadline. Only the outcome is
        // asserted: an unenforced deadline gets the body and fails the
        // test instead of hanging it.
        let fake = served(Reply::Stall {
            delay: Duration::from_secs(20),
            then: Box::new(Reply::ok(BODY)),
        });
        let short =
            ArtifactTimeouts::new(Duration::from_secs(30), Duration::from_millis(50), 1 << 40)
                .expect("timeouts");
        assert!(run(&fake, &assets(), short).is_err());
        // The body stalls after its head.
        let fake = served(Reply::Raw {
            bytes: b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nart".to_vec(),
            hold: Duration::from_secs(20),
        });
        assert!(run(&fake, &assets(), short).is_err());
    }

    #[test]
    fn fetch_times_out_between_reads() {
        // Half the body, then nothing for 10 s, then the rest: well inside
        // the fetch's deadline (180 s), far past `io` (100 ms). Only the
        // outcome is asserted: a fetch that does not hold `io` per read
        // gets the whole body and fails the test.
        let fake = served(Reply::Then {
            first: Box::new(Reply::raw(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nart",
            )),
            then: Box::new(Reply::Stall {
                delay: Duration::from_secs(10),
                then: Box::new(Reply::raw(b"ifact")),
            }),
        });
        let per_read =
            ArtifactTimeouts::new(Duration::from_millis(100), Duration::from_secs(60), 1 << 20)
                .expect("timeouts");
        assert!(run(&fake, &assets(), per_read).is_err());
    }

    #[test]
    fn fetch_repeats_once_per_request() {
        // Early input or a reset before the request: a second attempt,
        // which succeeds.
        for act in [Act::Byte, Act::Reset] {
            let fake = served(Reply::ok(BODY));
            fake.script(&[act]);
            assert_eq!(plain(&fake).expect("second attempt"), BODY, "{act:?}");
            assert_eq!(fake.dials().len(), 2);
            assert_eq!(fake.seen().len(), 1);
        }
        // Twice: the second attempt's error with the note; no third.
        for (first, tail) in [
            (Act::Byte, format!("{EARLY}{EARLY_NOTE}")),
            (Act::Reset, format!("{EARLY}{RESET_NOTE}")),
        ] {
            let fake = served(Reply::ok(BODY));
            fake.script(&[first, Act::Byte, Act::Pass]);
            let err = plain(&fake).expect_err("twice");
            assert!(err.ends_with(&tail), "{err}");
            assert_eq!(fake.dials().len(), 2);
            assert!(fake.seen().is_empty());
        }
        // A failed second dial names the first cause.
        let fake = served(Reply::ok(BODY));
        fake.script(&[Act::Byte, Act::Fail]);
        let err = plain(&fake).expect_err("refused");
        assert!(
            err.ends_with(&format!("connection refused{EARLY_NOTE}")),
            "{err}"
        );
        // A failed first dial, and a status, are never repeated.
        let fake = served(Reply::ok(BODY));
        fake.script(&[Act::Fail]);
        let err = plain(&fake).expect_err("refused");
        assert!(err.ends_with("connection refused"), "{err}");
        assert_eq!(fake.dials().len(), 1);
        let fake = served(Reply::http(500, &[], b""));
        assert!(plain(&fake).is_err());
        assert_eq!(fake.dials().len(), 1);
        // Each request of a redirect chain has its own repeat: at most
        // 2 × 3 = 6 dials for one artifact.
        let fake = served(Reply::redirect(302, "https://assets.example/1"));
        fake.answer(
            ASSETS,
            "/1",
            Reply::redirect(302, "https://assets.example/2"),
        );
        fake.answer(ASSETS, "/2", Reply::ok(BODY));
        fake.script(&[
            Act::Byte,
            Act::Pass,
            Act::Byte,
            Act::Pass,
            Act::Byte,
            Act::Pass,
        ]);
        assert_eq!(plain(&fake).expect("six dials"), BODY);
        assert_eq!(fake.dials().len(), 6);
        assert_eq!(fake.seen().len(), 3);
    }

    #[test]
    fn retry_rule() {
        use boneli_http::{EARLY_INPUT, Error};

        assert_eq!(MAX_ATTEMPTS, 2);
        let deadline = Instant::now() + Duration::from_secs(1);
        let early = Error::Malformed(EARLY_INPUT);
        assert!(retry_allowed(
            &early,
            1,
            deadline - Duration::from_nanos(1),
            deadline
        ));
        assert!(!retry_allowed(&early, 1, deadline, deadline));
        assert!(!retry_allowed(
            &early,
            2,
            deadline - Duration::from_secs(1),
            deadline
        ));
        for other in [Error::Timeout, Error::Status(500), Error::UnexpectedEof] {
            assert!(!retry_allowed(
                &other,
                1,
                deadline - Duration::from_secs(1),
                deadline
            ));
        }
    }

    #[test]
    fn fetch_details_hold_no_query() {
        const SECRET: &str = "sig=SECRET";
        let location = format!("https://{ASSETS}/b?{SECRET}");
        let body = b"BODYBYTE";
        let cases: Vec<(FakeHttp, Vec<String>)> = vec![
            // The redirect host answers a status.
            (served(Reply::redirect(302, &location)), assets()),
            // Other bytes behind the signed URL.
            (
                {
                    let fake = served(Reply::redirect(302, &location));
                    fake.answer(ASSETS, &format!("/b?{SECRET}"), Reply::ok(body));
                    fake
                },
                assets(),
            ),
            // A redirect from the signed URL to an unlisted host.
            (
                {
                    let fake = served(Reply::redirect(302, &location));
                    fake.answer(
                        ASSETS,
                        &format!("/b?{SECRET}"),
                        Reply::redirect(302, &format!("https://other.example/c?{SECRET}")),
                    );
                    fake
                },
                assets(),
            ),
            // Early input twice on the signed URL.
            (
                {
                    let fake = served(Reply::redirect(302, &location));
                    fake.script(&[Act::Pass, Act::Byte, Act::Byte]);
                    fake
                },
                assets(),
            ),
        ];
        for (fake, hosts) in cases {
            let err = run(&fake, &hosts, ArtifactTimeouts::default()).expect_err("failed");
            assert!(!err.contains("SECRET"), "{err}");
            assert!(!err.contains('?'), "{err}");
            assert!(!err.contains("BODYBYTE"), "{err}");
            assert!(
                err.starts_with(&format!("GET https://{ASSETS}/b: ")),
                "{err}"
            );
        }
    }
}
