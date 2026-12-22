//! The second attempt of a request that `boneli-http` refused before
//! writing it (ADR-066, D3): new connection, same deadline, same head and
//! body, at most two attempts per send, `POST` included; nothing else is
//! sent again.

mod support;

use std::io;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use boneli_app::{Forge, ForgeRef, JobFailure};
use boneli_forge_github::Limits;
use support::*;

/// What every refusal of early input says.
const EARLY: &str = "bytes or the end of the stream arrived before the request";
/// The note of a second attempt after early input.
const EARLY_NOTE: &str =
    " (second attempt; the first connection showed input or ended before the request)";
/// The note of a second attempt after a reset before the request.
const RESET_NOTE: &str = " (second attempt; the first connection was reset before the request)";

/// One request as the fake saw it, comparable: method, target, header
/// fields and body, with the run's branch name replaced.
type Request = (String, String, Vec<(String, String)>, Vec<u8>);

fn requests(fake: &Fake, git: Option<&FakeGit>) -> Vec<Request> {
    let branch = git.and_then(|g| g.branches().pop());
    let plain = |text: &str| match &branch {
        Some(b) => text.replace(b.as_str(), "BRANCH"),
        None => text.to_owned(),
    };
    fake.seen()
        .into_iter()
        .map(|s| {
            let body = plain(&String::from_utf8_lossy(&s.body)).into_bytes();
            (s.method, plain(&s.target), s.headers, body)
        })
        .collect()
}

fn is_create(seen: &Seen) -> bool {
    seen.method == "POST" && seen.target == "/repos/octo-org/demo.repo/pulls"
}

fn is_lookup(seen: &Seen) -> bool {
    seen.target
        .starts_with("/repos/octo-org/demo.repo/pulls?head=")
}

fn is_repository(seen: &Seen) -> bool {
    seen.method == "GET" && seen.target == "/repos/octo-org/demo.repo"
}

/// Every `POST` the fake saw, counted by target: each must be there once.
fn posts_once(fake: &Fake) {
    let posts: Vec<String> = fake
        .seen()
        .into_iter()
        .filter(|s| s.method == "POST")
        .map(|s| s.target)
        .collect();
    let mut unique = posts.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(posts.len(), unique.len(), "a POST seen twice: {posts:?}");
}

struct Run {
    result: Result<ForgeRef, JobFailure>,
    fake: Fake,
    dial: Arc<Scripted>,
    git: Arc<FakeGit>,
}

/// Opens the sample pull request through a [`Scripted`] dial over a hub
/// with `override_`, under `limits`.
fn open_via(
    limits: Limits,
    script: impl Fn(usize) -> Act + Send + Sync + 'static,
    override_: impl Fn(&Seen) -> Option<Reply> + Send + Sync + 'static,
) -> Run {
    let clock = FakeClock::at(T0);
    let hub = Hub::new(clock.clone());
    let fake = hub.fake(override_);
    let dial = Scripted::new(&fake, script);
    let git = Arc::new(FakeGit::default());
    let github = forge(tokens_via(dial.clone(), &clock, limits), git.clone());
    let result = github.open_pull_request(&request());
    Run {
        result,
        fake,
        dial,
        git,
    }
}

fn open(script: impl Fn(usize) -> Act + Send + Sync + 'static) -> Run {
    open_via(Limits::GITHUB, script, |_| None)
}

/// Posts one question through a [`Scripted`] dial over the hub.
fn post_via(script: impl Fn(usize) -> Act + Send + Sync + 'static) -> Run {
    let clock = FakeClock::at(T0);
    let hub = Hub::new(clock.clone());
    let fake = hub.fake(|_| None);
    let dial = Scripted::new(&fake, script);
    let git = Arc::new(FakeGit::default());
    let github = forge(
        tokens_via(dial.clone(), &clock, Limits::GITHUB),
        git.clone(),
    );
    let result = github.post_questions(&ticket(KEY), &["Which version?".to_owned()]);
    Run {
        result,
        fake,
        dial,
        git,
    }
}

/// `act` on dial `at`, the fake's own connection on every other.
fn at(at: usize, act: Act) -> impl Fn(usize) -> Act + Send + Sync + 'static {
    move |n| if n == at { act.clone() } else { Act::Pass }
}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused")
}

fn tls() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid peer certificate")
}

fn revoked() -> io::Error {
    io::Error::other("the certificate is revoked")
}

/// Asserts that a send refused before its request at dial `k` (of the
/// sends of a control run) was sent once more: the control's result and
/// requests, one more dial, both dials of that send with the same
/// deadline, the next send with a later one.
fn assert_sent_once_more(run: &Run, control: &Run, k: usize) {
    assert_eq!(
        run.result
            .as_ref()
            .map(ForgeRef::as_str)
            .map_err(|e| e.detail()),
        control
            .result
            .as_ref()
            .map(ForgeRef::as_str)
            .map_err(|e| e.detail()),
        "dial {k}"
    );
    assert_eq!(
        requests(&run.fake, Some(&run.git)),
        requests(&control.fake, Some(&control.git)),
        "dial {k}: the same requests, byte for byte"
    );
    posts_once(&run.fake);
    assert_eq!(run.dial.dials(), control.dial.dials() + 1, "dial {k}");
    assert_eq!(run.fake.exchanges(), control.fake.exchanges(), "dial {k}");
    let deadlines = run.dial.deadlines();
    assert_eq!(deadlines[k], deadlines[k + 1], "dial {k}: one deadline");
    if let Some(next) = deadlines.get(k + 2) {
        assert!(deadlines[k + 1] < *next, "dial {k}: the next send's own");
    }
}

/// AC 1: early input on a new connection, on each send of a pull request
/// (token exchange, repository read, the base's comparison, create) and
/// of a comment (token exchange, comment `POST`), is sent once more and
/// succeeds.
#[test]
fn early_input_on_a_new_connection_is_sent_once_more() {
    let control = open(|_| Act::Pass);
    assert_eq!(control.result.as_ref().expect("opened").as_str(), "pull/1");
    assert_eq!(control.dial.dials(), 4);
    for act in [Act::Byte, Act::Eof] {
        for k in 0..4 {
            let run = open(at(k, act.clone()));
            assert_sent_once_more(&run, &control, k);
        }
    }
    let control = post_via(|_| Act::Pass);
    assert_eq!(
        control.result.as_ref().expect("posted").as_str(),
        "comment/9001"
    );
    assert_eq!(control.dial.dials(), 2);
    for act in [Act::Byte, Act::Eof] {
        for k in 0..2 {
            let run = post_via(at(k, act.clone()));
            assert_sent_once_more(&run, &control, k);
        }
    }
}

/// A whole forged `201` that arrives before the create request is never
/// parsed: the reference is the hub's number.
#[test]
fn early_response_is_never_the_answer() {
    let body = br#"{"id":1,"number":999}"#;
    let mut forged = format!(
        "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    forged.extend_from_slice(body);
    let run = open(at(3, Act::Early(forged)));
    assert_eq!(run.result.expect("opened").as_str(), "pull/1");
    assert_eq!(run.dial.dials(), 5);
    assert_eq!(run.fake.seen().iter().filter(|s| is_create(s)).count(), 1);
}

/// A reset before the request, on each send, is sent once more.
#[test]
fn reset_before_the_request_is_sent_once_more() {
    let control = open(|_| Act::Pass);
    for k in 0..4 {
        let run = open(at(k, Act::Reset));
        assert_sent_once_more(&run, &control, k);
    }
    let control = post_via(|_| Act::Pass);
    for k in 0..2 {
        let run = post_via(at(k, Act::Reset));
        assert_sent_once_more(&run, &control, k);
    }
}

/// Early input on both attempts of one send ends it after two dials, with
/// the note. On the create, the lookup of ADR-014 D9 still runs once and
/// the failure carries both errors.
#[test]
fn early_input_twice_fails_after_two_dials() {
    let twice = |a: usize| {
        move |n| {
            if n == a || n == a + 1 {
                Act::Byte
            } else {
                Act::Pass
            }
        }
    };

    let run = open(twice(1));
    let failure = run.result.expect_err("the repository read fails");
    let detail = failure.detail();
    assert!(detail.starts_with("the repository: "), "{detail}");
    assert!(detail.contains(EARLY), "{detail}");
    assert!(detail.ends_with(EARLY_NOTE), "{detail}");
    assert_eq!(run.dial.dials(), 3);
    assert_eq!(run.fake.seen().len(), 1, "the token exchange only");

    let run = open(twice(3));
    let failure = run.result.expect_err("nothing was created");
    let detail = failure.detail();
    assert!(detail.contains(&format!("{EARLY}{EARLY_NOTE}")), "{detail}");
    assert!(detail.contains("the pull-request lookup"), "{detail}");
    assert_eq!(run.fake.seen().iter().filter(|s| is_create(s)).count(), 0);
    assert_eq!(run.fake.seen().iter().filter(|s| is_lookup(s)).count(), 1);
    assert_eq!(run.dial.dials(), 6);

    // The first request of a run, the token exchange.
    let run = post_via(twice(0));
    let detail = run.result.expect_err("no token").detail().to_owned();
    assert!(detail.starts_with("the installation token: "), "{detail}");
    assert!(detail.ends_with(EARLY_NOTE), "{detail}");
    assert_eq!(run.dial.dials(), 2);
    assert!(run.fake.seen().is_empty());
}

/// A second attempt that fails in another way names the first cause.
#[test]
fn a_failed_second_attempt_names_the_first() {
    for (first, note) in [(Act::Byte, EARLY_NOTE), (Act::Reset, RESET_NOTE)] {
        let run = open(move |n| match n {
            1 => first.clone(),
            2 => Act::Fail(refused),
            _ => Act::Pass,
        });
        let detail = run.result.expect_err("refused").detail().to_owned();
        assert!(
            detail.ends_with(&format!("connection refused{note}")),
            "{detail}"
        );
        assert_eq!(run.dial.dials(), 3);
    }
    // A reset then early input: two attempts, the note names the reset.
    let run = open(|n| match n {
        1 => Act::Reset,
        2 => Act::Byte,
        _ => Act::Pass,
    });
    let detail = run.result.expect_err("refused twice").detail().to_owned();
    assert!(
        detail.ends_with(&format!("{EARLY}{RESET_NOTE}")),
        "{detail}"
    );
    assert_eq!(run.dial.dials(), 3);
}

/// Early input found after the deadline: no second dial, no note.
#[test]
fn second_attempt_past_the_deadline_dials_nothing() {
    let limits = Limits::GITHUB.with_deadline(Duration::from_millis(300));
    let start = Instant::now();
    let run = open_via(
        limits,
        at(1, Act::LateByte(Duration::from_millis(400))),
        |_| None,
    );
    let detail = run.result.expect_err("late").detail().to_owned();
    assert!(detail.contains(EARLY), "{detail}");
    assert!(!detail.contains("second attempt"), "{detail}");
    assert_eq!(run.dial.dials(), 2, "the exchange and one repository dial");
    assert!(start.elapsed() < Duration::from_secs(10));
}

/// Every other failure keeps its error, with no note, and adds no dial: a
/// failed dial (refused, TLS, revoked), any answer, a body over the
/// limit, a head that does not parse, a stall, a TLS failure of the idle
/// check and a reset after the write. A response that comes on a second
/// attempt fails as on a first, letter for letter; an error before it
/// has one carries the note.
#[test]
fn only_unsent_requests_are_sent_once_more() {
    let no_note = |run: &Run| {
        let detail = run
            .result
            .as_ref()
            .map_or_else(|e| e.detail().to_owned(), |r| r.as_str().to_owned());
        assert!(!detail.contains("second attempt"), "{detail}");
        detail
    };

    // Failed dials on the repository read: no request, one dial.
    for (fail, text) in [
        (refused as fn() -> io::Error, "connection refused"),
        (tls, "invalid peer certificate"),
        (revoked, "revoked"),
    ] {
        let run = open(at(1, Act::Fail(fail)));
        let detail = no_note(&run);
        assert!(detail.contains(text), "{detail}");
        assert_eq!(run.dial.dials(), 2);
        assert_eq!(run.fake.seen().len(), 1);
    }

    // A TLS failure of the idle check: no request, one dial.
    let run = open(at(1, Act::IdleError(io::ErrorKind::InvalidData)));
    let detail = no_note(&run);
    assert!(
        detail.contains("before the request was written"),
        "{detail}"
    );
    assert_eq!(run.dial.dials(), 2);
    assert_eq!(run.fake.seen().len(), 1);

    // A reset after the create was written: seen once, the lookup finds it.
    let run = open(at(3, Act::ResetAfterWrite));
    assert_eq!(no_note(&run), "pull/1");
    assert_eq!(run.fake.seen().iter().filter(|s| is_create(s)).count(), 1);
    assert_eq!(run.fake.seen().iter().filter(|s| is_lookup(s)).count(), 1);
    assert_eq!(run.dial.dials(), run.fake.seen().len());

    // Answers and broken responses: as many dials as requests, and a
    // response on a second attempt fails as on a first.
    // Answers and broken responses: as many dials as requests. On a second
    // attempt, an error that `boneli-http` returns before it hands over a
    // response (a declared length over the limit, a head that does not
    // parse) ends with the note; every error after it has a response (an
    // answer, a body over the limit while it is read) is the first
    // attempt's, letter for letter.
    type Override = fn(&Seen) -> Option<Reply>;
    let cases: Vec<(&str, Override, usize, bool)> = vec![
        (
            "422 on create",
            |s| is_create(s).then(|| Reply::json(422, r#"{"message":"Validation Failed"}"#)),
            3,
            false,
        ),
        (
            "500 on create",
            |s| is_create(s).then(|| Reply::json(500, r#"{"message":"Server Error"}"#)),
            3,
            false,
        ),
        (
            "302 on the repository",
            |s| {
                is_repository(s)
                    .then(|| Reply::http(302, &[("Location", "https://evil.example/")], b""))
            },
            1,
            false,
        ),
        (
            "rate limit on create",
            |s| {
                is_create(s).then(|| {
                    Reply::http(
                        403,
                        &[("x-ratelimit-remaining", "0")],
                        br#"{"message":"API rate limit exceeded"}"#,
                    )
                })
            },
            3,
            false,
        ),
        (
            "body over the limit, read",
            |s| {
                is_repository(s).then(|| {
                    let mut bytes = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
                    bytes.extend_from_slice(br#"{"default_branch":"main"}"#);
                    bytes.resize(bytes.len() + 1_048_577, b' ');
                    Reply::Raw(bytes)
                })
            },
            1,
            false,
        ),
        (
            "body over the limit, declared",
            |s| {
                is_repository(s).then(|| {
                    let mut body = br#"{"default_branch":"main"}"#.to_vec();
                    body.resize(1_048_577, b' ');
                    Reply::http(200, &[], &body)
                })
            },
            1,
            true,
        ),
        (
            "head that does not parse",
            |s| is_repository(s).then(|| Reply::Raw(b"HTTP/1.1 2x0 OK\r\n\r\n".to_vec())),
            1,
            true,
        ),
    ];
    for (what, override_, k, noted) in cases {
        let control = open_via(Limits::GITHUB, |_| Act::Pass, override_);
        let detail = no_note(&control);
        assert_eq!(control.dial.dials(), control.fake.seen().len(), "{what}");
        posts_once(&control.fake);
        let run = open_via(Limits::GITHUB, at(k, Act::Byte), override_);
        let got = run
            .result
            .as_ref()
            .map_or_else(|e| e.detail().to_owned(), |r| r.as_str().to_owned());
        if noted {
            assert_eq!(got, format!("{detail}{EARLY_NOTE}"), "{what}");
        } else {
            assert_eq!(got, detail, "{what}: letter for letter");
        }
        assert_eq!(run.dial.dials(), run.fake.seen().len() + 1, "{what}");
        assert_eq!(
            requests(&run.fake, None).len(),
            requests(&control.fake, None).len(),
            "{what}"
        );
        posts_once(&run.fake);
    }

    // A 401: still exactly two exchanges, no extra dial.
    let refused_once = Mutex::new(false);
    let run = open_via(
        Limits::GITHUB,
        |_| Act::Pass,
        move |s| {
            let mut done = refused_once.lock().expect("flag");
            (is_repository(s) && !*done).then(|| {
                *done = true;
                Reply::status(401)
            })
        },
    );
    assert_eq!(no_note(&run), "pull/1");
    assert_eq!(run.fake.exchanges(), 2);
    assert_eq!(run.dial.dials(), run.fake.seen().len());

    // A stall to the deadline: one dial, no second request.
    let limits = Limits::GITHUB.with_deadline(Duration::from_millis(300));
    let run = open_via(
        limits,
        |_| Act::Pass,
        |s| is_repository(s).then_some(Reply::Stall),
    );
    no_note(&run);
    assert_eq!(run.dial.dials(), 2);
    assert_eq!(run.fake.seen().len(), 2);
}

/// Every first attempt refused: each request takes two dials, and a 401
/// costs its own exchange and request, each with its own budget.
#[test]
fn early_input_on_every_request_doubles_the_dials() {
    let every = |n: usize| {
        if n.is_multiple_of(2) {
            Act::Byte
        } else {
            Act::Pass
        }
    };
    let run = open(every);
    assert_eq!(run.result.as_ref().expect("opened").as_str(), "pull/1");
    assert_eq!(run.fake.seen().len(), 4);
    assert_eq!(run.dial.dials(), 8);

    let refused_once = Mutex::new(false);
    let run = open_via(Limits::GITHUB, every, move |s| {
        let mut done = refused_once.lock().expect("flag");
        (is_repository(s) && !*done).then(|| {
            *done = true;
            Reply::status(401)
        })
    });
    assert_eq!(run.result.as_ref().expect("opened").as_str(), "pull/1");
    let shown: Vec<String> = run
        .fake
        .seen()
        .iter()
        .map(|s| format!("{} {}", s.method, s.target))
        .collect();
    assert_eq!(
        shown,
        [
            "POST /app/installations/4242/access_tokens",
            "GET /repos/octo-org/demo.repo",
            "POST /app/installations/4242/access_tokens",
            "GET /repos/octo-org/demo.repo",
            "GET /repos/octo-org/demo.repo/compare/refs/heads/main...0123456789abcdef0123456789abcdef01234567?per_page=1",
            "POST /repos/octo-org/demo.repo/pulls",
        ]
    );
    assert_eq!(run.dial.dials(), 12);
}

/// The honest path: one dial per request.
#[test]
fn no_input_no_extra_dial() {
    let run = open(|_| Act::Pass);
    assert_eq!(run.fake.seen().len(), 4);
    assert_eq!(run.dial.dials(), 4);
    let run = post_via(|_| Act::Pass);
    assert_eq!(run.fake.seen().len(), 2);
    assert_eq!(run.dial.dials(), 2);
}

/// Callers waiting while the exchange's first connection is refused share
/// the one exchange it then makes.
#[test]
fn concurrent_callers_share_a_repeated_exchange() {
    let clock = FakeClock::at(T0);
    let hub = Hub::new(clock.clone());
    let fake = hub.fake(|seen| {
        if seen.is_token_exchange() {
            thread::sleep(Duration::from_millis(200));
        }
        None
    });
    let dial = Scripted::new(&fake, at(0, Act::Byte));
    let tokens = tokens_via(dial.clone(), &clock, Limits::GITHUB);
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let tokens = Arc::clone(&tokens);
            thread::spawn(move || tokens.token().expect("a token").expose().to_owned())
        })
        .collect();
    let all: Vec<String> = handles
        .into_iter()
        .map(|h| h.join().expect("thread"))
        .collect();
    assert!(all.iter().all(|t| *t == hub_token(1)), "{all:?}");
    assert_eq!(fake.exchanges(), 1);
    assert_eq!(dial.dials(), 2);
}
