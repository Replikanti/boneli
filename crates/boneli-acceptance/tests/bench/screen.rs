//! The benchmark's screen (#15, ADR-078 D10): the selection rule of D3
//! applied through GitHub's API. It lists each fallback step's pool on the
//! draw date, orders the candidates by their salted hash, screens them in
//! that order with the pure rule of `support::bench::rule` until 18 pass,
//! and writes the private list. `bench::screen` runs it for the draw;
//! `bench::screen_known_answers` runs the same client on the two public
//! rows. The client follows `tests/github.rs`' `Rest`: `TlsDial`, one
//! `boneli-http` connection per call and `boneli-json`.
//!
//! Everything it writes is private and goes to the screen directory (mode
//! 0700, the out directory's rules): `pool-<step>.tsv`, each written once
//! with its query's `total_count`; `screen.tsv`, one line per candidate,
//! appended with `fdatasync` (a torn last line is cut away on resume and
//! that candidate screened again); and `list.toml`, written once. The pool
//! files and `screen.tsv` begin with the draw date, and a directory of
//! another date is refused: the commits are cut by it. Stdout carries
//! counts, positions and criterion names only.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::ops::RangeInclusive;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use boneli_http::{Connection, Method, RequestBody, RequestHead, Target};
use boneli_https::{Dial, Timed, TlsDial};
use boneli_json::{Object, Value};

use crate::support::bench::inputs::{OutDir, github_repository};
use crate::support::bench::record::RowId;
use crate::support::bench::rule::{
    self, Entry, ImageCounts, Judgement, Listing, Lockfile, Runner, Skip, Source, Stage, Verdict,
    Why, license_passes,
};
use crate::support::bench::{DRAWN_ROWS, LAST_STEP, Salt, salted_hash};

/// The files one GraphQL query reads at most (ADR-078 D10): Cal.diy, the
/// largest public row, needs 56.
pub const QUERY_FILES: usize = 100;

/// The bytes one GraphQL query reads at most, by the tree's sizes: Cal.diy
/// needs about 136 KB.
pub const QUERY_BYTES: u64 = 4 << 20;

/// The largest root lockfile the screen reads: the public rows' are 1.5
/// and 1.2 MB.
pub const LOCKFILE_BYTES: u64 = 64 << 20;

/// The lengths a GitHub token's text may have. A classic token is 40
/// characters and a fine-grained one 93, but the Actions token of
/// `oci-acceptance` held more than 255 bytes (its first run, 2026-12-20),
/// so the bound refuses only a file that is plainly something else.
pub const GITHUB_TOKEN_BYTES: RangeInclusive<usize> = 20..=4_096;

/// The search answers at most 1,000 results per query.
pub const SEARCH_RESULTS: u64 = 1_000;

/// Results per search page.
const PAGE: u64 = 100;

/// The pace of each kind of call, in ms: 4,500 REST calls and 4,500
/// GraphQL points per hour of the 5,000 each a token has, and 25 searches
/// per minute of the 30.
const REST_PACE_MS: u64 = 3_600_000 / 4_500;
const SEARCH_PACE_MS: u64 = 60_000 / 25;

/// How many rate-limit waits one call may take before the screen stops:
/// a limit that does not lift after its reset is no limit.
const MAX_WAITS: u32 = 8;

/// How many times the listing reads its slices again before it stops.
const MAX_RELISTS: u32 = 3;

/// The kind of a call, for its pace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    Rest,
    Graphql,
    Search,
}

/// One call to GitHub's API.
#[derive(Clone, Debug)]
pub struct Call {
    pub bucket: Bucket,
    pub method: &'static str,
    /// The path and query.
    pub target: String,
    pub accept: &'static str,
    pub body: Option<Vec<u8>>,
    /// The largest body the answer may have.
    pub max_body: u64,
}

/// An answer: its status, the rate-limit fields, a redirect's target and
/// the body.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    /// `x-ratelimit-remaining`.
    pub remaining: Option<u64>,
    /// `x-ratelimit-reset`, in seconds since the epoch.
    pub reset: Option<u64>,
    /// `retry-after`, in seconds.
    pub retry_after: Option<u64>,
    /// `location`.
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// A call that got no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The connection or the exchange failed.
    Connection,
    /// The answer's body was over the call's `max_body`.
    TooLarge,
}

/// GitHub's API, or a test's fake.
pub trait Api {
    fn call(&self, call: &Call) -> Result<Reply, Failure>;
}

/// The wall clock, or a test's fake.
pub trait Clock {
    /// Milliseconds since the epoch.
    fn now_ms(&self) -> u64;
    fn sleep_ms(&self, ms: u64);
}

/// The system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Why the screen stops without a line for the candidate it was on: an
/// outage is never a skip.
#[derive(Debug)]
pub enum Stop {
    /// A call failed twice, or answered what the screen cannot go on from
    /// (a 401, a 403 that is no rate limit, a 422, a body it cannot read).
    Failed { what: String },
    /// The pool is listed only on the draw date.
    NotTheDrawDate,
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Stop::Failed { what } => write!(f, "the screen stops: {what}"),
            Stop::NotTheDrawDate => f.write_str(
                "the screen stops: a pool is listed only on BONELI_BENCH_DRAW_DATE (UTC)",
            ),
        }
    }
}

fn failed(what: impl Into<String>) -> Stop {
    Stop::Failed { what: what.into() }
}

/// What a sent call came to.
enum Outcome {
    Reply(Reply),
    /// Over the call's body cap: the candidate's bound.
    TooLarge,
}

/// What a call that may be redirected came to.
enum Sent {
    Answered(Outcome),
    /// A 301 and its `location`.
    Moved(Option<String>),
}

/// A candidate's commit, and the owner and name GitHub has now for a
/// repository renamed since it was listed.
struct Taken {
    commit: String,
    renamed: Option<(String, String)>,
}

/// The real API: `api.github.com` over `TlsDial`, one connection per call,
/// with the token as `Bearer`.
pub struct HttpsApi {
    dial: TlsDial,
    authorization: String,
}

impl HttpsApi {
    pub fn new(dial: TlsDial, token: &str) -> HttpsApi {
        HttpsApi {
            dial,
            authorization: format!("Bearer {token}"),
        }
    }
}

impl fmt::Debug for HttpsApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HttpsApi(..)")
    }
}

fn header_u64(head: &boneli_http::ResponseHead, name: &str) -> Option<u64> {
    head.headers
        .get(name)
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.trim().parse().ok())
}

fn too_large(e: &std::io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<boneli_http::Error>())
        .is_some_and(|e| matches!(e, boneli_http::Error::BodyTooLarge))
}

impl Api for HttpsApi {
    fn call(&self, call: &Call) -> Result<Reply, Failure> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let stream = self
            .dial
            .dial("api.github.com", 443, deadline)
            .map_err(|_| Failure::Connection)?;
        let timed = Timed::new(stream, deadline, Duration::from_secs(60));
        let limits = boneli_http::Limits::new(16_384, 128, call.max_body)
            .map_err(|_| Failure::Connection)?;
        let mut conn =
            Connection::new(timed, "api.github.com", limits).map_err(|_| Failure::Connection)?;
        let mut head = RequestHead::new(
            Method::new(call.method).map_err(|_| Failure::Connection)?,
            Target::Origin(call.target.clone()),
        );
        head.headers.append("Accept", call.accept);
        head.headers.append("X-GitHub-Api-Version", "2022-11-28");
        head.headers.append("User-Agent", "boneli-bench-screen");
        head.headers
            .append("Authorization", self.authorization.as_str());
        let body = match &call.body {
            Some(bytes) => {
                head.headers.append("Content-Type", "application/json");
                RequestBody::Bytes(bytes)
            }
            None => RequestBody::None,
        };
        let mut response = conn.request(&head, body).map_err(|e| match e {
            boneli_http::Error::BodyTooLarge => Failure::TooLarge,
            _ => Failure::Connection,
        })?;
        let status = response.head.status;
        let remaining = header_u64(&response.head, "x-ratelimit-remaining");
        let reset = header_u64(&response.head, "x-ratelimit-reset");
        let retry_after = header_u64(&response.head, "retry-after");
        let location = response
            .head
            .headers
            .get("location")
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(str::to_owned);
        let mut bytes = Vec::new();
        response.read_to_end(&mut bytes).map_err(|e| {
            if too_large(&e) {
                Failure::TooLarge
            } else {
                Failure::Connection
            }
        })?;
        Ok(Reply {
            status,
            remaining,
            reset,
            retry_after,
            location,
            body: bytes,
        })
    }
}

/// How the screen reads a status.
enum Status {
    Ok,
    /// The repository's state: gone, empty, blocked (451; a 403 with a
    /// `block` object is counted as one, [`blocked`]).
    State,
    /// GitHub's answer for a renamed repository.
    Moved,
    /// Repeated once on a new connection (ADR-066's rule).
    Repeat,
    /// The screen cannot go on.
    Stop,
}

fn status_kind(status: u16) -> Status {
    match status {
        200..=299 => Status::Ok,
        301 => Status::Moved,
        404 | 409 | 410 | 451 => Status::State,
        500..=599 => Status::Repeat,
        _ => Status::Stop,
    }
}

fn json(bytes: &[u8], max: usize) -> Result<Value, Stop> {
    let limits = boneli_json::Limits::new(max.max(1), 64, 4 << 20).expect("limits");
    boneli_json::parse(bytes, &limits).map_err(|e| failed(format!("an answer is no JSON: {e}")))
}

/// Whether a 403's body says that the repository itself is closed to the
/// screen (ADR-078 D10): GitHub blocks it (a `block` object), or its owner
/// admits only listed IP addresses (a `message` that says so).
fn own_state(body: &[u8]) -> bool {
    json(body, body.len()).is_ok_and(|v| {
        v.get("block").is_some_and(|b| b.as_object().is_some())
            || v.get("message")
                .and_then(Value::as_str)
                .is_some_and(names_ip_allow_list)
    })
}

/// Whether a message is GitHub's refusal by an IP allow list: "Although
/// you appear to have the correct authorization credentials, the `<owner>`
/// organization has an IP allow list enabled, and your IP address is not
/// permitted to access this resource."
fn names_ip_allow_list(message: &str) -> bool {
    message.contains("IP allow list enabled")
        && message.contains("not permitted to access this resource")
}

/// Whether a GraphQL error is the repository's own state: it does not
/// exist (`NOT_FOUND`), or its owner's IP allow list refused the token
/// (`FORBIDDEN` with `extensions.ip_allow_list_failure` true).
fn own_state_error(error: &Value) -> bool {
    match error.get("type").and_then(Value::as_str) {
        Some("NOT_FOUND") => true,
        Some("FORBIDDEN") => {
            error
                .get("extensions")
                .and_then(|x| x.get("ip_allow_list_failure"))
                .and_then(Value::as_bool)
                == Some(true)
        }
        _ => false,
    }
}

fn rate_limited(value: &Value) -> bool {
    value
        .get("errors")
        .and_then(Value::as_array)
        .is_some_and(|errors| {
            errors
                .iter()
                .any(|e| e.get("type").and_then(Value::as_str) == Some("RATE_LIMITED"))
        })
}

/// The screen's client: the API, the clock, the draw date, the pace of
/// each kind of call and the calls of the candidate on hand.
pub struct Screener<'a> {
    api: &'a dyn Api,
    clock: &'a dyn Clock,
    /// The draw date, `YYYY-MM-DD`.
    date: String,
    /// The earliest time of the next call, per bucket.
    next: [u64; 3],
    /// REST calls and GraphQL queries sent for the candidate on hand.
    rest: u64,
    graphql: u64,
}

fn bucket_index(bucket: Bucket) -> usize {
    match bucket {
        Bucket::Rest => 0,
        Bucket::Graphql => 1,
        Bucket::Search => 2,
    }
}

impl<'a> Screener<'a> {
    pub fn new(api: &'a dyn Api, clock: &'a dyn Clock, date: String) -> Screener<'a> {
        Screener {
            api,
            clock,
            date,
            next: [0; 3],
            rest: 0,
            graphql: 0,
        }
    }

    /// Waits until `at` (ms since the epoch).
    fn wait_until(&self, at: u64) {
        let now = self.clock.now_ms();
        if at > now {
            self.clock.sleep_ms(at - now);
        }
    }

    /// One call as [`Screener::send_or_moved`] sends it; a redirect stops
    /// the screen.
    fn send(&mut self, call: &Call) -> Result<Outcome, Stop> {
        match self.send_or_moved(call)? {
            Sent::Answered(outcome) => Ok(outcome),
            Sent::Moved(_) => Err(failed(format!("{} was redirected", call.bucket_name()))),
        }
    }

    /// One call with its pace, rate-limit waits and one repeat of a 5xx
    /// or a failed connection.
    fn send_or_moved(&mut self, call: &Call) -> Result<Sent, Stop> {
        let mut repeated = false;
        let mut waits = 0;
        loop {
            let b = bucket_index(call.bucket);
            self.wait_until(self.next[b]);
            match call.bucket {
                Bucket::Rest => self.rest += 1,
                Bucket::Graphql => self.graphql += 1,
                Bucket::Search => {}
            }
            let pace = match call.bucket {
                Bucket::Rest | Bucket::Graphql => REST_PACE_MS,
                Bucket::Search => SEARCH_PACE_MS,
            };
            self.next[b] = self.clock.now_ms() + pace;
            let mut reply = match self.api.call(call) {
                Ok(reply) => reply,
                Err(Failure::TooLarge) => return Ok(Sent::Answered(Outcome::TooLarge)),
                Err(Failure::Connection) if !repeated => {
                    repeated = true;
                    continue;
                }
                Err(Failure::Connection) => {
                    return Err(failed(format!("{} failed twice", call.bucket_name())));
                }
            };
            if reply.status == 403 && own_state(&reply.body) {
                // The repository's own state, as the 451 of a takedown.
                reply.status = 451;
            }
            let limited_graphql = call.bucket == Bucket::Graphql
                && reply.status == 200
                && json(&reply.body, reply.body.len()).is_ok_and(|v| rate_limited(&v));
            if matches!(reply.status, 403 | 429) || limited_graphql {
                let until = if let Some(seconds) = reply.retry_after {
                    Some(self.clock.now_ms() + seconds * 1_000)
                } else if reply.remaining == Some(0) || limited_graphql {
                    Some(
                        reply
                            .reset
                            .map_or(self.clock.now_ms() + 60_000, |r| r * 1_000 + 1_000),
                    )
                } else {
                    None
                };
                match until {
                    Some(until) if waits < MAX_WAITS => {
                        waits += 1;
                        println!(
                            "bench screen: rate limit on {}, waiting {} s",
                            call.bucket_name(),
                            until.saturating_sub(self.clock.now_ms()) / 1_000
                        );
                        self.wait_until(until);
                        continue;
                    }
                    Some(_) => {
                        return Err(failed(format!(
                            "{} stayed rate-limited after {MAX_WAITS} waits",
                            call.bucket_name()
                        )));
                    }
                    None => {
                        return Err(failed(format!(
                            "{} answered {} without a rate limit",
                            call.bucket_name(),
                            reply.status
                        )));
                    }
                }
            }
            match status_kind(reply.status) {
                Status::Repeat if !repeated => {
                    repeated = true;
                    continue;
                }
                Status::Repeat => {
                    return Err(failed(format!(
                        "{} answered {} twice",
                        call.bucket_name(),
                        reply.status
                    )));
                }
                Status::Stop => {
                    return Err(failed(format!(
                        "{} answered {}",
                        call.bucket_name(),
                        reply.status
                    )));
                }
                Status::Moved => return Ok(Sent::Moved(reply.location)),
                Status::Ok | Status::State => return Ok(Sent::Answered(Outcome::Reply(reply))),
            }
        }
    }

    /// The default branch's last commit at or before 00:00 UTC of the
    /// draw date; `Err(State)` when there is none or the repository is
    /// gone. A repository renamed since the listing answers 301: the same
    /// query goes once to the repository the answer names, and the commit's
    /// own URL gives the new owner and name (ADR-078 D10).
    fn commit(&mut self, item: &PoolItem) -> Result<Result<Taken, Why>, Stop> {
        let query = format!(
            "sha={}&until={}T00:00:00Z&per_page=1",
            encode(&item.default_branch, true),
            self.date
        );
        let call = |path: &str| rest(format!("{path}?{query}"), 1 << 20);
        let listed = format!("/repos/{}/{}/commits", item.owner, item.name);
        let (outcome, moved) = match self.send_or_moved(&call(&listed))? {
            Sent::Answered(outcome) => (outcome, false),
            Sent::Moved(location) => {
                let path = moved_to(location.as_deref(), "/commits").ok_or_else(|| {
                    failed("a renamed repository's redirect names no repository of api.github.com")
                })?;
                (self.send(&call(path))?, true)
            }
        };
        let reply = match outcome {
            Outcome::TooLarge => return Ok(Err(Why::Bound)),
            Outcome::Reply(r) => r,
        };
        if let Status::State = status_kind(reply.status) {
            return Ok(Err(Why::State));
        }
        let value = json(&reply.body, reply.body.len())?;
        let commits = value
            .as_array()
            .ok_or_else(|| failed("the commits answer is no array"))?;
        let Some(first) = commits.first() else {
            return Ok(Err(Why::State));
        };
        let sha = first
            .get("sha")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| failed("the commits answer names no commit"))?;
        let renamed = if moved {
            let name = first
                .get("url")
                .and_then(Value::as_str)
                .and_then(|url| commit_repository(url, sha))
                .ok_or_else(|| failed("a renamed repository's commit names no repository"))?;
            Some(name)
        } else {
            None
        };
        Ok(Ok(Taken {
            commit: sha.to_ascii_lowercase(),
            renamed,
        }))
    }

    /// The owner and name GitHub has now for `owner/name`: the answer of
    /// `/repos/<owner>/<name>`, behind one 301 if it was renamed. `None`
    /// when the repository is gone or blocked; every other failure stops
    /// the screen, naming no repository.
    fn current_name(&mut self, owner: &str, name: &str) -> Result<Option<(String, String)>, Stop> {
        let call = |path: &str| rest(path.to_owned(), 1 << 20);
        let outcome = match self.send_or_moved(&call(&format!("/repos/{owner}/{name}")))? {
            Sent::Answered(outcome) => outcome,
            Sent::Moved(location) => {
                let path = moved_to(location.as_deref(), "").ok_or_else(|| {
                    failed("a renamed repository's redirect names no repository of api.github.com")
                })?;
                self.send(&call(path))?
            }
        };
        let reply = match outcome {
            Outcome::Reply(r) if matches!(r.status, 404 | 410 | 451) => return Ok(None),
            Outcome::Reply(r) if matches!(status_kind(r.status), Status::Ok) => r,
            Outcome::Reply(r) => return Err(failed(format!("a REST call answered {}", r.status))),
            Outcome::TooLarge => return Err(failed("a repository answer is too large")),
        };
        let value = json(&reply.body, reply.body.len())?;
        let owner = value.get("owner").and_then(|o| o.get("login"));
        let name = value.get("name").and_then(Value::as_str);
        let url = owner
            .and_then(Value::as_str)
            .zip(name)
            .map(|(o, n)| format!("https://github.com/{o}/{n}"));
        url.as_deref()
            .and_then(github_repository)
            .map(|(o, n)| Some((o.to_owned(), n.to_owned())))
            .ok_or_else(|| failed("a repository answer names no repository"))
    }

    /// `names` and, for each one GitHub has under another name now, that
    /// name too, so that a repository renamed before the pool was listed
    /// stays excluded (ADR-078 D10). A name that is gone or blocked stays
    /// as given.
    pub fn with_current_names(
        &mut self,
        names: &[(String, String)],
    ) -> Result<Vec<(String, String)>, Stop> {
        let key = |(o, n): &(String, String)| format!("{o}/{n}").to_ascii_lowercase();
        let mut out = names.to_vec();
        for given in names {
            if let Some(now) = self
                .current_name(&given.0, &given.1)?
                .filter(|now| key(now) != key(given))
            {
                out.push(now);
            }
        }
        Ok(out)
    }

    /// The rule's judgement of `item` at `commit`, from `lockfile` on.
    pub fn judge_commit(&mut self, item: &PoolItem, commit: &str) -> Result<Judgement, Stop> {
        let mut source = ApiSource {
            screener: self,
            owner: &item.owner,
            name: &item.name,
            commit,
            sizes: Vec::new(),
        };
        rule::judge(&mut source)
    }

    /// The count of a search slice (one call of one result).
    fn search_count(&mut self, query: &str) -> Result<u64, Stop> {
        let (total, _) = self.search_page(query, 1, 1)?;
        Ok(total)
    }

    /// One page of a search: its `total_count` and its items.
    fn search_page(
        &mut self,
        query: &str,
        per_page: u64,
        page: u64,
    ) -> Result<(u64, Vec<PoolItem>), Stop> {
        let target = format!(
            "/search/repositories?q={}&sort=stars&order=desc&per_page={per_page}&page={page}",
            encode(query, false)
        );
        let call = Call {
            bucket: Bucket::Search,
            method: "GET",
            target,
            accept: "application/vnd.github+json",
            body: None,
            max_body: 16 << 20,
        };
        let mut incomplete_once = false;
        loop {
            let reply = match self.send(&call)? {
                Outcome::Reply(r) if matches!(status_kind(r.status), Status::Ok) => r,
                Outcome::Reply(r) => {
                    return Err(failed(format!("a search answered {}", r.status)));
                }
                Outcome::TooLarge => return Err(failed("a search answer is too large")),
            };
            let value = json(&reply.body, reply.body.len())?;
            if value.get("incomplete_results").and_then(Value::as_bool) == Some(true) {
                if incomplete_once {
                    return Err(failed("a search was incomplete twice"));
                }
                incomplete_once = true;
                continue;
            }
            let total = value
                .get("total_count")
                .and_then(Value::as_number)
                .and_then(|n| n.as_u64())
                .ok_or_else(|| failed("a search answer has no total_count"))?;
            let items = value
                .get("items")
                .and_then(Value::as_array)
                .ok_or_else(|| failed("a search answer has no items"))?
                .iter()
                .map(pool_item)
                .collect::<Result<Vec<_>, _>>()?;
            return Ok((total, items));
        }
    }
}

impl Call {
    fn bucket_name(&self) -> &'static str {
        match self.bucket {
            Bucket::Rest => "a REST call",
            Bucket::Graphql => "a GraphQL query",
            Bucket::Search => "a search",
        }
    }
}

fn rest(target: String, max_body: u64) -> Call {
    Call {
        bucket: Bucket::Rest,
        method: "GET",
        target,
        accept: "application/vnd.github+json",
        body: None,
        max_body,
    }
}

/// The path of a 301's `location` for a call that ends in `tail`, without
/// its query: `https://api.github.com/repositories/<id><tail>`, which
/// GitHub answers, or `https://api.github.com/repos/<owner>/<name><tail>`;
/// `None` for anything else.
fn moved_to<'l>(location: Option<&'l str>, tail: &str) -> Option<&'l str> {
    let path = location?.strip_prefix("https://api.github.com")?;
    let path = path.split('?').next()?;
    let repository = path.strip_suffix(tail)?;
    let by_id = repository
        .strip_prefix("/repositories/")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()));
    let by_name = repository
        .strip_prefix("/repos/")
        .is_some_and(|r| github_repository(&format!("https://github.com/{r}")).is_some());
    (by_id || by_name).then_some(path)
}

/// The owner and name in a commit's API URL,
/// `https://api.github.com/repos/<owner>/<name>/commits/<sha>`.
fn commit_repository(url: &str, sha: &str) -> Option<(String, String)> {
    let repository = url
        .strip_prefix("https://api.github.com/repos/")?
        .strip_suffix(sha)?
        .strip_suffix("/commits/")?;
    let url = format!("https://github.com/{repository}");
    let (owner, name) = github_repository(&url)?;
    Some((owner.to_owned(), name.to_owned()))
}

/// `text` percent-encoded for a query value: unreserved characters kept
/// (and `/` when `slash`), a blank as `+`.
fn encode(text: &str, slash: bool) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            b'/' if slash => out.push('/'),
            b' ' if !slash => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The rule's source over the API: the recursive tree by REST, the files
/// by one GraphQL query, the lockfile as a raw blob.
struct ApiSource<'s, 'a> {
    screener: &'s mut Screener<'a>,
    owner: &'s str,
    name: &'s str,
    commit: &'s str,
    /// Each file's size and blob id, from the tree.
    sizes: Vec<(String, u64, String)>,
}

impl ApiSource<'_, '_> {
    fn size(&self, path: &str) -> Option<(u64, &str)> {
        self.sizes
            .iter()
            .find(|(p, _, _)| p == path)
            .map(|(_, s, id)| (*s, id.as_str()))
    }

    fn files(&mut self, paths: &[String]) -> Result<Result<Vec<Vec<u8>>, Why>, Stop> {
        if paths.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        if paths.len() > QUERY_FILES {
            return Ok(Err(Why::Bound));
        }
        let mut bytes = 0u64;
        for p in paths {
            match self.size(p) {
                Some((s, _)) => bytes += s,
                None => return Ok(Err(Why::State)),
            }
        }
        if bytes > QUERY_BYTES {
            return Ok(Err(Why::Bound));
        }
        let mut declared = String::from("$owner: String!, $name: String!");
        let mut fields = String::new();
        let mut variables = Object::new();
        variables.insert("owner", self.owner);
        variables.insert("name", self.name);
        for (k, p) in paths.iter().enumerate() {
            declared.push_str(&format!(", $e{k}: String!"));
            fields.push_str(&format!(
                " f{k}: object(expression: $e{k}) {{ ... on Blob {{ byteSize isBinary isTruncated text }} }}"
            ));
            variables.insert(format!("e{k}"), format!("{}:{p}", self.commit));
        }
        let query = format!(
            "query({declared}) {{ rateLimit {{ cost }} repository(owner: $owner, name: $name) {{{fields} }} }}"
        );
        let mut body = Object::new();
        body.insert("query", query);
        body.insert("variables", Value::from(variables));
        let call = Call {
            bucket: Bucket::Graphql,
            method: "POST",
            target: "/graphql".to_owned(),
            accept: "application/json",
            body: Some(boneli_json::to_vec(&Value::from(body)).expect("JSON")),
            // Text in JSON may take up to 6 bytes per byte (`\u00XX`).
            max_body: QUERY_BYTES * 6 + (1 << 20),
        };
        let reply = match self.screener.send(&call)? {
            Outcome::TooLarge => return Ok(Err(Why::Bound)),
            Outcome::Reply(r) => r,
        };
        if let Status::State = status_kind(reply.status) {
            return Ok(Err(Why::State));
        }
        let value = json(&reply.body, reply.body.len())?;
        if let Some(errors) = value.get("errors").and_then(Value::as_array) {
            if !errors.is_empty() && errors.iter().all(own_state_error) {
                return Ok(Err(Why::State));
            }
            return Err(failed("a GraphQL query answered errors"));
        }
        if let Some(cost) = value
            .get("data")
            .and_then(|d| d.get("rateLimit"))
            .and_then(|r| r.get("cost"))
            .and_then(Value::as_number)
            .and_then(|n| n.as_u64())
            .filter(|c| *c > 1)
        {
            // A query that cost more points waits for them too.
            let b = bucket_index(Bucket::Graphql);
            self.screener.next[b] += (cost - 1) * REST_PACE_MS;
        }
        let repository = value
            .get("data")
            .and_then(|d| d.get("repository"))
            .ok_or_else(|| failed("a GraphQL answer has no repository"))?;
        if repository.is_null() {
            return Ok(Err(Why::State));
        }
        let mut out = Vec::with_capacity(paths.len());
        for k in 0..paths.len() {
            let blob = match repository.get(&format!("f{k}")) {
                Some(b) if !b.is_null() => b,
                _ => return Ok(Err(Why::State)),
            };
            if blob.get("isTruncated").and_then(Value::as_bool) != Some(false) {
                return Ok(Err(Why::Bound));
            }
            if blob.get("isBinary").and_then(Value::as_bool) != Some(false) {
                // Git gives such a file's bytes, so the rule could read there
                // what the API withholds: the source's bound, not the form.
                return Ok(Err(Why::Bound));
            }
            match blob.get("text").and_then(Value::as_str) {
                Some(text) => out.push(text.as_bytes().to_vec()),
                None => return Ok(Err(Why::Bound)),
            }
        }
        Ok(Ok(out))
    }

    fn lockfile(&mut self, path: &str) -> Result<Result<Vec<Vec<u8>>, Why>, Stop> {
        let Some((size, id)) = self.size(path) else {
            return Ok(Err(Why::State));
        };
        if size > LOCKFILE_BYTES {
            return Ok(Err(Why::Bound));
        }
        let call = Call {
            bucket: Bucket::Rest,
            method: "GET",
            target: format!("/repos/{}/{}/git/blobs/{id}", self.owner, self.name),
            accept: "application/vnd.github.raw+json",
            body: None,
            max_body: LOCKFILE_BYTES,
        };
        match self.screener.send(&call)? {
            Outcome::TooLarge => Ok(Err(Why::Bound)),
            Outcome::Reply(r) => match status_kind(r.status) {
                Status::Ok => Ok(Ok(vec![r.body])),
                _ => Ok(Err(Why::State)),
            },
        }
    }
}

impl Source for ApiSource<'_, '_> {
    type Error = Stop;

    fn listing(&mut self) -> Result<Result<Listing, Why>, Stop> {
        let call = rest(
            format!(
                "/repos/{}/{}/git/trees/{}?recursive=1",
                self.owner, self.name, self.commit
            ),
            32 << 20,
        );
        let reply = match self.screener.send(&call)? {
            Outcome::TooLarge => return Ok(Err(Why::Bound)),
            Outcome::Reply(r) => r,
        };
        if let Status::State = status_kind(reply.status) {
            return Ok(Err(Why::State));
        }
        let limits =
            boneli_json::Limits::new(reply.body.len().max(1), 16, 8 << 20).expect("limits");
        let value = boneli_json::parse(&reply.body, &limits)
            .map_err(|e| failed(format!("a tree answer is no JSON: {e}")))?;
        if value.get("truncated").and_then(Value::as_bool) != Some(false) {
            return Ok(Err(Why::Bound));
        }
        let tree = value
            .get("tree")
            .and_then(Value::as_array)
            .ok_or_else(|| failed("a tree answer has no tree"))?;
        let mut entries = Vec::with_capacity(tree.len());
        for e in tree {
            let path = e.get("path").and_then(Value::as_str);
            let kind = e.get("type").and_then(Value::as_str);
            let mode = e.get("mode").and_then(Value::as_str);
            let (Some(path), Some(kind), Some(mode)) = (path, kind, mode) else {
                return Err(failed("a tree entry lacks its path, type or mode"));
            };
            match kind {
                "tree" => {}
                "blob" => {
                    let entry = Entry::from_mode(path, mode);
                    if entry.file {
                        let size = e
                            .get("size")
                            .and_then(Value::as_number)
                            .and_then(|n| n.as_u64())
                            .ok_or_else(|| failed("a tree blob has no size"))?;
                        let id = e
                            .get("sha")
                            .and_then(Value::as_str)
                            .ok_or_else(|| failed("a tree blob has no id"))?;
                        self.sizes.push((path.to_owned(), size, id.to_owned()));
                    }
                    entries.push(entry);
                }
                _ => entries.push(Entry {
                    path: path.to_owned(),
                    file: false,
                }),
            }
        }
        Ok(Ok(Listing { entries }))
    }

    fn read(&mut self, stage: Stage, paths: &[String]) -> Result<Result<Vec<Vec<u8>>, Why>, Stop> {
        match stage {
            Stage::Files => self.files(paths),
            Stage::Lockfile => match paths {
                [path] => self.lockfile(path),
                _ => Ok(Err(Why::Form)),
            },
        }
    }
}

// ------------------------------------------------------------ the pool

/// A candidate as the search lists it: what `excluded` and `license` read,
/// and the branch the commit is taken from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolItem {
    pub owner: String,
    pub name: String,
    pub default_branch: String,
    /// `license.spdx_id`, absent when the search item has none.
    pub license: Option<String>,
    pub template: bool,
}

impl PoolItem {
    /// The key two candidates are the same by: GitHub's names are ASCII
    /// case-insensitive.
    pub fn key(&self) -> String {
        format!("{}/{}", self.owner, self.name).to_ascii_lowercase()
    }
}

fn pool_item(value: &Value) -> Result<PoolItem, Stop> {
    let owner = value
        .get("owner")
        .and_then(|o| o.get("login"))
        .and_then(Value::as_str);
    let name = value.get("name").and_then(Value::as_str);
    let branch = value.get("default_branch").and_then(Value::as_str);
    let (Some(owner), Some(name), Some(branch)) = (owner, name, branch) else {
        return Err(failed(
            "a search item lacks its owner, name or default branch",
        ));
    };
    if github_repository(&format!("https://github.com/{owner}/{name}")).is_none() {
        return Err(failed(
            "a search item's name is outside GitHub's name rules",
        ));
    }
    if branch.is_empty() || branch.chars().any(char::is_control) {
        return Err(failed(
            "a search item's default branch has a control character",
        ));
    }
    let license = value
        .get("license")
        .and_then(|l| l.get("spdx_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(PoolItem {
        owner: owner.to_owned(),
        name: name.to_owned(),
        default_branch: branch.to_owned(),
        license,
        template: value.get("is_template").and_then(Value::as_bool) == Some(true),
    })
}

/// One step's pool: the query's `total_count` and every candidate, in
/// the order the search gave them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pool {
    pub total: u64,
    pub items: Vec<PoolItem>,
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(date: &str) -> i64 {
    let y: i64 = date[0..4].parse().expect("a date");
    let m: i64 = date[5..7].parse().expect("a date");
    let d: i64 = date[8..10].parse().expect("a date");
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The `YYYY-MM-DD` date of day `z` since 1970-01-01.
fn civil_from_days(z: i64) -> String {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `date` minus `days` days.
pub fn days_before(date: &str, days: i64) -> String {
    civil_from_days(days_from_civil(date) - days)
}

/// The UTC date of `ms` since the epoch.
pub fn date_of_ms(ms: u64) -> String {
    civil_from_days((ms / 86_400_000) as i64)
}

/// The star floor and the push window of each fallback step (ADR-078
/// D3): step 0 500 stars and 90 days, step 1 200 and 90, step 2 200 and
/// 365.
fn step_floor(step: u8) -> (u64, i64) {
    match step {
        0 => (500, 90),
        1 => (200, 90),
        _ => (200, 365),
    }
}

/// The search query of step `step` on the draw date `date`.
pub fn pool_query(step: u8, date: &str) -> String {
    let (stars, days) = step_floor(step);
    format!(
        "language:TypeScript stars:>={stars} pushed:>={} archived:false fork:false",
        days_before(date, days)
    )
}

/// A slice of the pool: a star range (`hi` open when `None`) and a push
/// window of days since the epoch.
#[derive(Clone, Copy, Debug)]
struct Slice {
    lo: u64,
    hi: Option<u64>,
    from: i64,
    to: i64,
    /// Whether the window is the whole step's (`pushed:>=`).
    whole_window: bool,
}

impl Slice {
    fn query(&self) -> String {
        let stars = match self.hi {
            None => format!("stars:>={}", self.lo),
            Some(hi) if hi == self.lo => format!("stars:{hi}"),
            Some(hi) => format!("stars:{}..{hi}", self.lo),
        };
        let pushed = if self.whole_window {
            format!("pushed:>={}", civil_from_days(self.from))
        } else if self.from == self.to {
            format!("pushed:{}", civil_from_days(self.from))
        } else {
            format!(
                "pushed:{}..{}",
                civil_from_days(self.from),
                civil_from_days(self.to)
            )
        };
        format!("language:TypeScript {stars} {pushed} archived:false fork:false")
    }

    /// Two halves: by stars while the range holds more than one value,
    /// then by push date.
    fn split(&self) -> Option<(Slice, Slice)> {
        match self.hi {
            None => Some((
                Slice {
                    hi: Some(self.lo * 2 - 1),
                    ..*self
                },
                Slice {
                    lo: self.lo * 2,
                    ..*self
                },
            )),
            Some(hi) if hi > self.lo => {
                let mid = self.lo + (hi - self.lo) / 2;
                Some((
                    Slice {
                        hi: Some(mid),
                        ..*self
                    },
                    Slice {
                        lo: mid + 1,
                        ..*self
                    },
                ))
            }
            Some(_) if self.to > self.from => {
                let mid = self.from + (self.to - self.from) / 2;
                Some((
                    Slice {
                        to: mid,
                        whole_window: false,
                        ..*self
                    },
                    Slice {
                        from: mid + 1,
                        whole_window: false,
                        ..*self
                    },
                ))
            }
            Some(_) => None,
        }
    }
}

/// Reads a slice whose count is `count`, cutting it while it holds more
/// than the search answers; each leaf is kept with what was read of it.
fn collect(
    s: &mut Screener<'_>,
    slice: Slice,
    count: u64,
    leaves: &mut Vec<(Slice, Vec<PoolItem>)>,
) -> Result<(), Stop> {
    if count > SEARCH_RESULTS {
        let (a, b) = slice.split().ok_or_else(|| {
            failed("a slice of one star count and one push day holds more than 1,000")
        })?;
        for half in [a, b] {
            let n = s.search_count(&half.query())?;
            collect(s, half, n, leaves)?;
        }
        return Ok(());
    }
    let items = read_slice(s, &slice, count)?;
    leaves.push((slice, items));
    Ok(())
}

fn read_slice(s: &mut Screener<'_>, slice: &Slice, count: u64) -> Result<Vec<PoolItem>, Stop> {
    let mut items = Vec::new();
    let pages = count.div_ceil(PAGE);
    for page in 1..=pages {
        let (_, mut got) = s.search_page(&slice.query(), PAGE, page)?;
        items.append(&mut got);
    }
    Ok(items)
}

fn union(leaves: &[(Slice, Vec<PoolItem>)]) -> Vec<PoolItem> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (_, items) in leaves {
        for item in items {
            if seen.insert(item.key()) {
                out.push(item.clone());
            }
        }
    }
    out
}

/// Lists step `step`'s pool through the search: its `total_count` first,
/// then slices of at most 1,000, cut by stars and then by push date. The
/// union must hold `total_count` candidates; while it does not, the
/// whole query's `total_count` is read again, then every slice whose
/// count changed against what was read of it is read again (at most
/// [`MAX_RELISTS`] times), and the union is held against that round's
/// count.
///
/// The count is read again because the pool moves while it is listed (a
/// repository is pushed or crosses the stars floor during the minutes the
/// slices take): slices read after the first count follow the pool, and
/// their union would never equal a count read before the move. A pool is
/// taken only where one reading agrees: the whole count of a round, then
/// every slice's count of the same round, each slice read again where its
/// count moved, and the union equal to that whole count.
pub fn list_pool(s: &mut Screener<'_>, step: u8) -> Result<Pool, Stop> {
    let (stars, days) = step_floor(step);
    let to = days_from_civil(&s.date);
    let whole = Slice {
        lo: stars,
        hi: None,
        from: to - days,
        to,
        whole_window: true,
    };
    debug_assert_eq!(whole.query(), pool_query(step, &s.date));
    let mut total = s.search_count(&whole.query())?;
    let mut leaves = Vec::new();
    collect(s, whole, total, &mut leaves)?;
    for _ in 0..MAX_RELISTS {
        let items = union(&leaves);
        if items.len() as u64 == total {
            return Ok(Pool { total, items });
        }
        total = s.search_count(&whole.query())?;
        for leaf in &mut leaves {
            let n = s.search_count(&leaf.0.query())?;
            let read = union(std::slice::from_ref(leaf)).len() as u64;
            if n != read {
                if n > SEARCH_RESULTS {
                    return Err(failed("a slice grew over 1,000 while the pool was read"));
                }
                leaf.1 = read_slice(s, &leaf.0, n)?;
            }
        }
    }
    let items = union(&leaves);
    if items.len() as u64 == total {
        Ok(Pool { total, items })
    } else {
        Err(failed(format!(
            "the slices hold {} candidates, the query {total}, after {MAX_RELISTS} rereads",
            items.len()
        )))
    }
}

fn io(what: &str, e: std::io::Error) -> Stop {
    failed(format!("{what}: {}", e.kind()))
}

/// The pool file of step `step`.
pub fn pool_file(step: u8) -> String {
    format!("pool-{step}.tsv")
}

/// The header of step `step`'s pool file: the draw date and the query.
fn pool_header(date: &str, step: u8) -> String {
    format!("date\t{date}\nquery\t{}\n", pool_query(step, date))
}

/// Writes step `step`'s `pool`, listed on `date`, to `path` once: a new
/// file of mode 0600, synced, then renamed into place.
pub fn write_pool(path: &Path, date: &str, step: u8, pool: &Pool) -> Result<(), Stop> {
    let mut text = format!("{}total\t{}\n", pool_header(date, step), pool.total);
    for item in &pool.items {
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            item.owner,
            item.name,
            item.default_branch,
            item.license.as_deref().unwrap_or("-"),
            u8::from(item.template)
        ));
    }
    let tmp = path.with_extension("tsv.tmp");
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| io("the pool file", e))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| io("the pool file", e))?;
    fs::rename(&tmp, path).map_err(|e| io("the pool file", e))?;
    if let Some(dir) = path.parent() {
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| io("the screen directory", e))?;
    }
    Ok(())
}

/// Reads step `step`'s pool file back: its draw date must be `date`, its
/// query the step's on that date, and its total its number of lines.
pub fn read_pool(path: &Path, date: &str, step: u8) -> Result<Pool, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("the pool file: {}", e.kind()))?;
    let first = text.lines().next().and_then(|l| l.strip_prefix("date\t"));
    match first {
        Some(written) if written == date => {}
        Some(_) => {
            return Err(
                "the pool file was listed on another date than BONELI_BENCH_DRAW_DATE".to_owned(),
            );
        }
        None => return Err("the pool file names no draw date".to_owned()),
    }
    let body = text
        .strip_prefix(&pool_header(date, step))
        .ok_or("the pool file's query is not its step's")?;
    let mut lines = body.lines();
    let total: u64 = lines
        .next()
        .and_then(|l| l.strip_prefix("total\t"))
        .and_then(|t| t.parse().ok())
        .ok_or("the pool file has no total line")?;
    let mut items = Vec::new();
    for (k, line) in lines.enumerate() {
        let f: Vec<&str> = line.split('\t').collect();
        let bad = || format!("the pool file's line {} is refused", k + 4);
        let [owner, name, branch, license, template] = f[..] else {
            return Err(bad());
        };
        if github_repository(&format!("https://github.com/{owner}/{name}")).is_none() {
            return Err(bad());
        }
        items.push(PoolItem {
            owner: owner.to_owned(),
            name: name.to_owned(),
            default_branch: branch.to_owned(),
            license: (license != "-").then(|| license.to_owned()),
            template: match template {
                "0" => false,
                "1" => true,
                _ => return Err(bad()),
            },
        });
    }
    if items.len() as u64 != total {
        return Err("the pool file's lines are not its total".to_owned());
    }
    Ok(Pool { total, items })
}

// ------------------------------------------------------------ the log

/// One candidate's line of `screen.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScreenLine {
    pub step: u8,
    /// From 1, in the salted order of the step's new candidates.
    pub position: u64,
    /// The repository's owner and name when it was screened.
    pub owner: String,
    pub name: String,
    /// The owner and name the pool lists, when GitHub answered that the
    /// repository was renamed since.
    pub listed: Option<(String, String)>,
    /// The commit the rule read, once taken.
    pub commit: Option<String>,
    pub verdict: Verdict,
    /// Why, for `undetermined`.
    pub why: Option<Why>,
    pub test_files: Option<u64>,
    pub images: Option<ImageCounts>,
    /// REST calls (searches not counted) and GraphQL queries it took.
    pub rest: u64,
    pub graphql: u64,
}

fn verdict_name(v: Verdict) -> &'static str {
    match v {
        Verdict::Pass => "pass",
        Verdict::Skip(s) => s.name(),
    }
}

fn opt<T: fmt::Display>(v: &Option<T>) -> String {
    v.as_ref().map_or_else(|| "-".to_owned(), T::to_string)
}

impl ScreenLine {
    /// The owner and name the pool lists.
    pub fn listed_as(&self) -> (&str, &str) {
        self.listed
            .as_ref()
            .map_or((&self.owner, &self.name), |(o, n)| (o, n))
    }

    /// The line, tab-separated: step, position, owner, name, the listed
    /// `owner/name` of a renamed repository, commit, criterion, why, test
    /// files, official, derived, other database, undetermined lines, other
    /// images, REST calls, GraphQL queries.
    pub fn render(&self) -> String {
        let i = self.images;
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.step,
            self.position,
            self.owner,
            self.name,
            opt(&self.listed.as_ref().map(|(o, n)| format!("{o}/{n}"))),
            opt(&self.commit),
            verdict_name(self.verdict),
            self.why.map_or("-", Why::name),
            opt(&self.test_files),
            opt(&i.map(|i| i.official)),
            opt(&i.map(|i| i.derived)),
            opt(&i.map(|i| i.other_database)),
            opt(&i.map(|i| i.undetermined)),
            opt(&i.map(|i| i.other_images)),
            self.rest,
            self.graphql
        )
    }

    fn parse(line: &str) -> Option<ScreenLine> {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 16 {
            return None;
        }
        let listed = match f[4] {
            "-" => None,
            text => {
                let url = format!("https://github.com/{text}");
                let (o, n) = github_repository(&url)?;
                Some((o.to_owned(), n.to_owned()))
            }
        };
        let num = |s: &str| -> Option<Option<u64>> {
            if s == "-" {
                Some(None)
            } else {
                s.parse().ok().map(Some)
            }
        };
        let verdict = match f[6] {
            "pass" => Verdict::Pass,
            other => Verdict::Skip(Skip::parse(other)?),
        };
        let why = match f[7] {
            "-" => None,
            w => Some(Why::parse(w)?),
        };
        let commit = match f[5] {
            "-" => None,
            c if c.len() == 40
                && c.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                Some(c.to_owned())
            }
            _ => return None,
        };
        let counts = [
            num(f[9])?,
            num(f[10])?,
            num(f[11])?,
            num(f[12])?,
            num(f[13])?,
        ];
        let images = match counts {
            [
                Some(official),
                Some(derived),
                Some(other_database),
                Some(undetermined),
                Some(other_images),
            ] => Some(ImageCounts {
                official,
                derived,
                other_database,
                undetermined,
                other_images,
            }),
            [None, None, None, None, None] => None,
            _ => return None,
        };
        github_repository(&format!("https://github.com/{}/{}", f[2], f[3]))?;
        Some(ScreenLine {
            step: f[0].parse().ok().filter(|s| *s <= LAST_STEP)?,
            position: f[1].parse().ok().filter(|p| *p >= 1)?,
            owner: f[2].to_owned(),
            name: f[3].to_owned(),
            listed,
            commit,
            verdict,
            why,
            test_files: num(f[8])?,
            images,
            rest: f[14].parse().ok()?,
            graphql: f[15].parse().ok()?,
        })
    }
}

/// The first line of `screen.tsv`.
fn log_header(date: &str) -> String {
    format!("date\t{date}\n")
}

/// The lines of the screen log drawn on `date` and the length of its good
/// part. The first line must be that date's header: the commits of a log
/// of another date were cut by that date. A last line without its newline
/// (a torn write) is dropped; any complete line the format refuses is an
/// error naming its number.
pub fn parse_screen_log(bytes: &[u8], date: &str) -> Result<(Vec<ScreenLine>, usize), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "screen.tsv is not UTF-8".to_owned())?;
    let mut lines = Vec::new();
    let mut good = 0;
    for (k, chunk) in text.split_inclusive('\n').enumerate() {
        let Some(line) = chunk.strip_suffix('\n') else {
            break;
        };
        good += chunk.len();
        if k == 0 {
            match line.strip_prefix("date\t") {
                Some(written) if written == date => continue,
                Some(_) => {
                    return Err(
                        "screen.tsv is of another draw date than BONELI_BENCH_DRAW_DATE".to_owned(),
                    );
                }
                None => return Err("screen.tsv names no draw date".to_owned()),
            }
        }
        let parsed = ScreenLine::parse(line)
            .ok_or_else(|| format!("screen.tsv: line {} is refused", k + 1))?;
        lines.push(parsed);
    }
    Ok((lines, good))
}

/// The screen directory: the out directory's rules and lock (`OutDir`),
/// or for a test a plain directory.
pub struct ScreenDir {
    path: PathBuf,
    _lock: Option<OutDir>,
}

/// The screen log in the screen directory.
pub const SCREEN_LOG: &str = "screen.tsv";
/// The list the screen writes.
pub const LIST_FILE: &str = "list.toml";

impl ScreenDir {
    /// The directory under the out directory's rules, its lock held.
    pub fn open(out: OutDir) -> ScreenDir {
        ScreenDir {
            path: out.path().to_path_buf(),
            _lock: Some(out),
        }
    }

    /// A test's directory, without the rules.
    pub fn at(path: &Path) -> ScreenDir {
        ScreenDir {
            path: path.to_path_buf(),
            _lock: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Step `step`'s pool: read back when it was written for this draw
    /// date, else listed, and only on that date.
    pub fn pool(&self, s: &mut Screener<'_>, step: u8) -> Result<Pool, Stop> {
        let path = self.path.join(pool_file(step));
        if path.exists() {
            return read_pool(&path, &s.date, step).map_err(failed);
        }
        if date_of_ms(s.clock.now_ms()) != s.date {
            return Err(Stop::NotTheDrawDate);
        }
        let pool = list_pool(s, step)?;
        write_pool(&path, &s.date, step, &pool)?;
        Ok(pool)
    }

    /// The log of the draw date `date` so far; a torn last line is cut
    /// away, so its candidate is screened again.
    pub fn resume(&self, date: &str) -> Result<Vec<ScreenLine>, Stop> {
        let path = self.path.join(SCREEN_LOG);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io("screen.tsv", e)),
        };
        let (lines, good) = parse_screen_log(&bytes, date).map_err(failed)?;
        if good < bytes.len() {
            let file = OpenOptions::new()
                .write(true)
                .open(&path)
                .map_err(|e| io("screen.tsv", e))?;
            file.set_len(good as u64)
                .and_then(|()| file.sync_data())
                .map_err(|e| io("screen.tsv", e))?;
        }
        Ok(lines)
    }

    /// Appends `line` (mode 0600), after the header of `date` in an empty
    /// log, and syncs it.
    pub fn append(&self, date: &str, line: &ScreenLine) -> Result<(), Stop> {
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(self.path.join(SCREEN_LOG))
            .map_err(|e| io("screen.tsv", e))?;
        let empty = file.metadata().map_err(|e| io("screen.tsv", e))?.len() == 0;
        let mut text = if empty {
            log_header(date)
        } else {
            String::new()
        };
        text.push_str(&line.render());
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_data())
            .map_err(|e| io("screen.tsv", e))
    }
}

/// The screen log of a finished screen directory, its pool files too of
/// the draw date `date`, the log without a torn line and its lines the
/// beginning of the walk over the pools under `salt`.
pub fn finished_log(dir: &Path, date: &str, salt: &Salt) -> Result<Vec<ScreenLine>, String> {
    let pools = (0..=LAST_STEP)
        .map(|step| {
            read_pool(&dir.join(pool_file(step)), date, step)
                .map_err(|e| format!("{}: {e}", pool_file(step)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let log = fs::read(dir.join(SCREEN_LOG)).map_err(|e| format!("screen.tsv: {}", e.kind()))?;
    let (lines, good) = parse_screen_log(&log, date)?;
    if good != log.len() {
        return Err("screen.tsv ends in a torn line".to_owned());
    }
    let (steps, _) = walk_order(salt, &pools);
    follows_walk(&lines, &walk_of(&steps))?;
    Ok(lines)
}

// ------------------------------------------------------------ a candidate

/// Screens one candidate: `excluded` (the public rows, the operator's
/// exclusions and template repositories, each pair lowercase) and
/// `license` from the search fields, with no call; then the commit and the
/// rule. A repository renamed since the listing is judged under its new
/// name, which must be no excluded one; when `candidates` (the keys of
/// the walk's candidates and of its lines) holds that name, the repository
/// is another candidate too and this one is `undetermined` (`state`), so
/// none is drawn twice. The line's step and position are the caller's.
pub fn screen_candidate(
    s: &mut Screener<'_>,
    item: &PoolItem,
    excluded: &[(String, String)],
    public: &[(String, String)],
    candidates: &BTreeSet<String>,
) -> Result<ScreenLine, Stop> {
    s.rest = 0;
    s.graphql = 0;
    let barred = |i: &PoolItem| {
        public
            .iter()
            .chain(excluded)
            .any(|(o, n)| o.eq_ignore_ascii_case(&i.owner) && n.eq_ignore_ascii_case(&i.name))
    };
    let mut line = ScreenLine {
        step: 0,
        position: 0,
        owner: item.owner.clone(),
        name: item.name.clone(),
        listed: None,
        commit: None,
        verdict: Verdict::Pass,
        why: None,
        test_files: None,
        images: None,
        rest: 0,
        graphql: 0,
    };
    let judged = if barred(item) || item.template {
        Judgement::skipped(Skip::Excluded)
    } else if !license_passes(item.license.as_deref()) {
        Judgement::skipped(Skip::License)
    } else {
        match s.commit(item)? {
            Err(why) => Judgement::undetermined(why),
            Ok(Taken { commit, renamed }) => {
                line.commit = Some(commit.clone());
                let mut now = item.clone();
                if let Some((owner, name)) = renamed {
                    (now.owner, now.name) = (owner, name);
                }
                let moved = now.key() != item.key();
                if moved {
                    line.listed = Some((item.owner.clone(), item.name.clone()));
                    line.owner.clone_from(&now.owner);
                    line.name.clone_from(&now.name);
                }
                if moved && barred(&now) {
                    Judgement::skipped(Skip::Excluded)
                } else if moved && candidates.contains(&now.key()) {
                    Judgement::undetermined(Why::State)
                } else {
                    s.judge_commit(&now, &commit)?
                }
            }
        }
    };
    line.verdict = judged.verdict;
    line.why = judged.why;
    line.test_files = judged.test_files;
    line.images = judged.images;
    line.rest = s.rest;
    line.graphql = s.graphql;
    Ok(line)
}

// ------------------------------------------------------------ the list

/// The operator's attested exclusions (`BONELI_BENCH_EXCLUDE`): one
/// `owner/name` per line, by GitHub's name rules, lowercased. A line that
/// is anything else is refused, naming its number only.
pub fn parse_exclusions(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (k, line) in text.lines().enumerate() {
        let refused = || format!("line {} is not owner/name", k + 1);
        let url = format!("https://github.com/{line}");
        let (owner, name) = github_repository(&url).ok_or_else(refused)?;
        out.push((owner.to_ascii_lowercase(), name.to_ascii_lowercase()));
    }
    Ok(out)
}

/// The list's text (ADR-078 D4) from the screen log: the drawn rows are
/// the passes, in the log's order; the step is the last line's, or 2 when
/// exhausted; `pool` is the size of the union of the pools up to that step
/// (`pools[k]` for step k); `screened` is every line.
pub fn render_list(
    salt: &Salt,
    round: u32,
    drawn: &str,
    playbook_version: &str,
    lines: &[ScreenLine],
    pools: &[u64],
    exhausted: bool,
) -> String {
    let step = if exhausted {
        LAST_STEP
    } else {
        lines.last().map_or(0, |l| l.step)
    };
    let count = |skip: Skip| {
        lines
            .iter()
            .filter(|l| l.verdict == Verdict::Skip(skip))
            .count()
    };
    let mut text = format!(
        "format = 1\nround = {round}\nsalt = \"{}\"\ndrawn = \"{drawn}\"\n\
         playbook_version = \"{playbook_version}\"\nstep = {step}\nexhausted = {exhausted}\n\n\
         [screen]\npool = {}\nscreened = {}\n",
        salt.secret_text(),
        pools[usize::from(step)],
        lines.len()
    );
    for skip in rule::SKIPS {
        text.push_str(&format!("{} = {}\n", skip.name(), count(skip)));
    }
    let passes = lines.iter().filter(|l| l.verdict == Verdict::Pass);
    for (k, l) in passes.enumerate() {
        let listed = l
            .listed
            .as_ref()
            .map_or_else(String::new, |(o, n)| format!("listed = \"{o}/{n}\"\n"));
        text.push_str(&format!(
            "\n[[row]]\nid = \"p{:02}\"\nurl = \"https://github.com/{}/{}\"\n{listed}\
             commit = \"{}\"\nstep = {}\nother_images = {}\n",
            k + 1,
            l.owner,
            l.name,
            l.commit.as_deref().unwrap_or(""),
            l.step,
            l.images.map_or(0, |i| i.other_images)
        ));
    }
    text
}

/// The candidates of each step in the order the screen walks them: step
/// k's candidates that no earlier step's pool holds, by ascending salted
/// hash; and the size of the union of the pools up to each step.
pub fn walk_order(salt: &Salt, pools: &[Pool]) -> (Vec<Vec<PoolItem>>, Vec<u64>) {
    let mut seen = BTreeSet::new();
    let mut steps = Vec::new();
    let mut unions = Vec::new();
    for pool in pools {
        let mut new: Vec<PoolItem> = pool
            .items
            .iter()
            .filter(|i| seen.insert(i.key()))
            .cloned()
            .collect();
        new.sort_by_key(|i| salted_hash(salt, &i.owner, &i.name));
        steps.push(new);
        unions.push(seen.len() as u64);
    }
    (steps, unions)
}

/// The candidates of `steps` ([`walk_order`]) one after another, each with
/// its step and its position in it, from 1.
fn walk_of(steps: &[Vec<PoolItem>]) -> Vec<(u8, u64, &PoolItem)> {
    steps
        .iter()
        .enumerate()
        .flat_map(|(k, items)| {
            items
                .iter()
                .enumerate()
                .map(move |(p, i)| (k as u8, p as u64 + 1, i))
        })
        .collect()
}

/// Whether `lines` are the beginning of `walk`: each line at its
/// candidate's step and position, under the name the pool lists.
fn follows_walk(lines: &[ScreenLine], walk: &[(u8, u64, &PoolItem)]) -> Result<(), String> {
    if lines.len() > walk.len() {
        return Err("screen.tsv holds more lines than the walk".to_owned());
    }
    for (line, (step, position, item)) in lines.iter().zip(walk) {
        if (line.step, line.position) != (*step, *position)
            || line.listed_as() != (item.owner.as_str(), item.name.as_str())
        {
            return Err(format!(
                "screen.tsv: the line at step {} position {} is not this walk's candidate",
                line.step, line.position
            ));
        }
    }
    Ok(())
}

/// What a screen run left: whether it drew 18, and the log.
pub struct Drawn {
    pub lines: Vec<ScreenLine>,
    pub exhausted: bool,
    pub unions: Vec<u64>,
}

/// Screens the walk from where the log stands until [`DRAWN_ROWS`] pass or
/// step 2 runs out; every line is appended before the next candidate.
pub fn screen_walk(
    s: &mut Screener<'_>,
    dir: &ScreenDir,
    salt: &Salt,
    pools: &[Pool],
    excluded: &[(String, String)],
    public: &[(String, String)],
) -> Result<Drawn, Stop> {
    let (steps, unions) = walk_order(salt, pools);
    let mut lines = dir.resume(&s.date)?;
    let walk = walk_of(&steps);
    follows_walk(&lines, &walk).map_err(failed)?;
    let line_key = |l: &ScreenLine| format!("{}/{}", l.owner, l.name).to_ascii_lowercase();
    let mut candidates: BTreeSet<String> = walk.iter().map(|(_, _, i)| i.key()).collect();
    candidates.extend(lines.iter().map(line_key));
    let mut passes = lines.iter().filter(|l| l.verdict == Verdict::Pass).count();
    let start = lines.len();
    for (step, position, item) in &walk[start..] {
        if passes == DRAWN_ROWS {
            break;
        }
        let mut line = screen_candidate(s, item, excluded, public, &candidates)?;
        line.step = *step;
        line.position = *position;
        dir.append(&s.date, &line)?;
        candidates.insert(line_key(&line));
        if line.verdict == Verdict::Pass {
            passes += 1;
        }
        println!(
            "bench screen: step {step} position {position}: {} ({} passed)",
            verdict_name(line.verdict),
            passes
        );
        lines.push(line);
    }
    Ok(Drawn {
        exhausted: passes < DRAWN_ROWS,
        lines,
        unions,
    })
}

// ------------------------------------------------------------ preflight

/// Compares a screen line with git's judgement of the same commit: the
/// same verdict and, for a pass, the same test files and image counts.
/// `id` names the row or the sample in the error, never the repository.
pub fn rejudge(id: &str, screened: &ScreenLine, git: &Judgement) -> Result<(), String> {
    if screened.verdict != git.verdict {
        return Err(format!(
            "{id}: the screen said {}, git says {}",
            verdict_name(screened.verdict),
            verdict_name(git.verdict)
        ));
    }
    if screened.verdict == Verdict::Pass {
        if screened.test_files != git.test_files {
            return Err(format!(
                "{id}: the screen counted {} test files, git {}",
                opt(&screened.test_files),
                opt(&git.test_files)
            ));
        }
        if screened.images != git.images {
            return Err(format!(
                "{id}: the image counts differ between the screen and git"
            ));
        }
    }
    Ok(())
}

/// The skip classes preflight samples by git: those decided from the tree
/// and the files. `excluded` and `license` come from the search's fields,
/// which git cannot see, and an `undetermined` of a bound or a state
/// depends on the screen's source.
pub fn sampled(line: &ScreenLine) -> bool {
    match line.verdict {
        Verdict::Pass => false,
        Verdict::Skip(Skip::Excluded | Skip::License | Skip::OtherService) => false,
        Verdict::Skip(Skip::Undetermined) => line.why == Some(Why::Form) && line.commit.is_some(),
        Verdict::Skip(_) => line.commit.is_some(),
    }
}

/// How many skipped candidates of each class preflight re-judges.
pub const SAMPLES_PER_CLASS: usize = 2;

/// How many sampled skips git could not fetch preflight replaces in one
/// run, over all classes: one or two repositories deleted or made private
/// since the screen. A third failed fetch is an outage and fails the run
/// (derived in ADR-078 D10).
pub const MAX_REPLACED: usize = 2;

// ------------------------------------------------------------ known answers

/// What the screen reads of a public row: the repository's fields, the
/// rule's judgement and both runner signals read on their own.
#[derive(Debug)]
pub struct KnownAnswer {
    pub language: Option<String>,
    pub license: Option<String>,
    pub template: bool,
    pub judgement: Judgement,
    pub lockfiles: Vec<Lockfile>,
    /// What the root `package.json`'s scripts run.
    pub script: Result<Option<Runner>, Why>,
    /// Whether the root lockfile names vitest, read even when a script
    /// decides.
    pub lockfile_vitest: Option<bool>,
}

/// The rule over one repository at `commit`, with its fields from
/// `/repos/<owner>/<name>` and both runner signals read explicitly.
pub fn known_answer(
    s: &mut Screener<'_>,
    owner: &str,
    name: &str,
    commit: &str,
) -> Result<KnownAnswer, Stop> {
    let reply = match s.send(&rest(format!("/repos/{owner}/{name}"), 1 << 20))? {
        Outcome::Reply(r) if matches!(status_kind(r.status), Status::Ok) => r,
        _ => return Err(failed("the repository answer is not 200")),
    };
    let repo = json(&reply.body, reply.body.len())?;
    let item = PoolItem {
        owner: owner.to_owned(),
        name: name.to_owned(),
        default_branch: String::new(),
        license: repo
            .get("license")
            .and_then(|l| l.get("spdx_id"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        template: repo.get("is_template").and_then(Value::as_bool) == Some(true),
    };
    let mut source = ApiSource {
        screener: s,
        owner,
        name,
        commit,
        sizes: Vec::new(),
    };
    let judgement = rule::judge(&mut source)?;
    let listing = match source.listing()? {
        Ok(l) => l,
        Err(why) => return Err(failed(format!("the tree is {}", why.name()))),
    };
    let (lockfiles, _) = rule::root_lockfiles(&listing);
    let script = match source.files(&["package.json".to_owned()])? {
        Ok(texts) => rule::script_runner(&texts[0]),
        Err(why) => Err(why),
    };
    let lockfile_vitest = match lockfiles.as_slice() {
        [lock] => match source.lockfile(lock.path())? {
            Ok(bytes) => rule::lockfile_names_vitest(*lock, &bytes[0]),
            Err(_) => None,
        },
        _ => None,
    };
    Ok(KnownAnswer {
        language: repo
            .get("language")
            .and_then(Value::as_str)
            .map(str::to_owned),
        license: item.license,
        template: item.template,
        judgement,
        lockfiles,
        script,
        lockfile_vitest,
    })
}

/// One public row's known answers (ADR-078 D10's table).
pub struct Expected {
    pub row: RowId,
    pub license: &'static str,
    pub lockfile: Lockfile,
    pub test_files: u64,
    /// Workflow files, compose files.
    pub sources: (u64, u64),
    /// Image lines of the official postgres image.
    pub official: u64,
    pub other_images: u64,
    pub script: Option<Runner>,
}

/// Cal.diy and Documenso at their `replicas/*.toml` commits.
pub const KNOWN_ANSWERS: [Expected; 2] = [
    Expected {
        row: RowId::CalDiy,
        license: "MIT",
        lockfile: Lockfile::Yarn,
        test_files: 500,
        sources: (50, 5),
        official: 13,
        other_images: 3,
        script: Some(Runner::Vitest),
    },
    Expected {
        row: RowId::Documenso,
        license: "AGPL-3.0",
        lockfile: Lockfile::Npm,
        test_files: 253,
        sources: (14, 3),
        official: 3,
        other_images: 4,
        script: None,
    },
];

impl Expected {
    /// Every value that differs, by field.
    pub fn check(&self, got: &KnownAnswer) -> Vec<String> {
        let mut out = Vec::new();
        let mut field = |ok: bool, what: &str| {
            if !ok {
                out.push(what.to_owned());
            }
        };
        let j = &got.judgement;
        field(got.language.as_deref() == Some("TypeScript"), "language");
        field(got.license.as_deref() == Some(self.license), "license");
        field(license_passes(got.license.as_deref()), "license passes");
        field(!got.template, "template");
        field(j.verdict == Verdict::Pass, "verdict");
        field(got.lockfiles == [self.lockfile], "lockfile");
        field(j.test_files == Some(self.test_files), "test files");
        field(j.sources == Some(self.sources), "files read");
        let i = j.images.unwrap_or_default();
        field(i.official == self.official, "official postgres");
        field(i.derived == 0, "derived postgres");
        field(i.other_database == 0, "other database");
        field(i.undetermined == 0, "fail-closed forms");
        field(i.other_images == self.other_images, "other images");
        field(got.script == Ok(self.script), "root script");
        field(got.lockfile_vitest == Some(true), "lockfile names vitest");
        out
    }
}
