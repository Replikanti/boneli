# ADR-066: A reset before the request, and one repeat in every client

- Status: accepted (2026-12-08, with part 2 of #224)
- Date: 2026-12-08

Amends ADR-061 (D1 condition 3 and D2): a connection reset that
`boneli-http`'s idle check meets before a request is written becomes
repeatable in `boneli-oci`, under the same rule as the early input.
Amends ADR-014 (the forge module's rule that nothing retries) and ADR-033
item 7 (one `GET` per file): the forge and TUF clients make the same one
repeat (D3), worded in D6.

## Context

Issue #224. ADR-061 gave `boneli-oci` one repeat for a request that
`boneli-http` refused before writing it, because the new connection showed
input or its end. Two other clients send requests through
`Connection::request` on a new TLS connection each and never repeat one:
the forge client (`boneli-forge-github`, `Http::send`) and the TUF client
(`boneli-tuf`, `fetch::get`). No refusal has been observed in either; this
is the same mechanism applied where it has not failed yet. For the forge
it matters most: its calls run at the very end of a run, after the fix
exists, so one refused request there loses the run's result.

ADR-061 D2 left one case open. An I/O error of the idle check itself is
returned before the write too, but reached the caller as a plain
`Error::Io`, the same value a failed write or response read gives after
the request was sent, so no caller could tell the two apart. One such
error was seen: `cgr.dev:443: I/O error: Connection reset by peer (os
error 104)`, attempt 1 of `oci-acceptance` run 46983197019 (`acceptance
(arm64)`). Its message does not say whether it came before the request.

What the code shows:

- `Connection::request` runs the idle check after it has built the
  request and before it marks the connection used or writes a byte. Its
  `Err` arm was the one path out of that check that gave no way to tell
  it from a later error.
- On a TLS stream, `TlsStream::is_idle` maps every rustls failure to
  `InvalidData` (`process_new_packets`); a socket error from `read_tls`
  passes through with its own kind. So a `ConnectionReset` from the idle
  check is a TCP reset of the socket, and a TLS failure there is
  `InvalidData`.
- In the 15 `oci-acceptance` runs after ADR-061's event (2026-12-04 to
  2026-12-07) no attempt was re-run; the one failure was Docker Hub 429s,
  with no reset and no early input in its log (checked while planning
  #224).

## Decision

### D1. The marker in `boneli-http`

`Connection::request` wraps every I/O error of its idle check in a type
private to `boneli-http`, `BeforeRequest`, inside an `io::Error` of the
same kind. Errors that convert to another variant (`Timeout`,
`UnexpectedEof`, an `Error` carried through `io::Error`) convert as
before and are not wrapped. The wrapped error's text is the inner one
followed by `, before the request was written`, so every log of such an
error says where it came from, TLS failures included; its `source()` is
the inner error.

Two predicates on `boneli_http::Error`:

- `is_reset_before_request`: `Error::Io` of kind `ConnectionReset` whose
  inner error is a `BeforeRequest`. Only a reset; a marked `InvalidData`
  (TLS) or any other marked kind is not.
- `may_repeat_on_new_connection`: `is_early_input() ||
  is_reset_before_request()`. The one place that decides which errors a
  client may repeat on a new connection; callers do not combine the two
  themselves.

The marker survives `Error` to `io::Error` and back (the path an error
takes through `io::Read` and `io::Write`), because `From<Error> for
io::Error` hands back the inner `io::Error` unchanged and `From<io::Error>
for Error` keeps an `io::Error` whose payload is not an `Error`. Because
the type is private, no other crate can build a marked error, and an
`io::Error` with the same kind and text built anywhere else is never one.

Only the idle check makes a repeatable error. Because the marks survive
that round trip, a body reader (`RequestBody::Reader`) or a stream could
hand another request's marked reset or early input back to the client
after it began to write this one, and `?` would return it unchanged
(found at review). So every error after the idle check is demoted: from
the point the connection is marked used, every error of
`Connection::request` (the write of the head and body, the read of the
final response head), every error of a body read (in `BodyReader::read`,
which `Response::read` and `Response::body` both go through), and every
error of a CONNECT (which has no idle check) loses both marks. A marked
I/O error keeps its kind and text without the private payload;
`Malformed(EARLY_INPUT)` becomes another `Malformed` detail. An `Error`
carried inside an `io::Error` is demoted the same way, at any depth:
every `Error::Io` layer is demoted whether or not it reads as repeatable
itself, because each `Error` to `io::Error` and back peels one layer and
would bring a deeper mark up. This covers the
early input of ADR-061 too, which had the same gap.

### D2. `boneli-oci`

`retry_allowed`'s condition 3 (ADR-061 D1) becomes
`may_repeat_on_new_connection`. Conditions 1, 2, 4 and 5 are unchanged:
a bodyless `GET`, the first attempt, before the request's deadline. The
note on a second attempt that ends without a response now names the
first cause: after early input the text ADR-061 gave, after a reset `
(second attempt; the first connection was reset before the request)`.
Both causes share the one repeat: a reset then early input, or the other
way round, is still two attempts.

Why a reset there may be repeated, when ADR-061 D2 said no: D2's reasons
were that the reset could not be told from one after the write, that the
same error kind covers TLS failures, and that the one observed reset may
not have come before the request. The marker removes the first: a marked
reset was returned before any byte was written, so the server never saw
the request, which is the same argument as for early input. The second is
handled by the kind: only `ConnectionReset` is repeated, and rustls
failures reach the check as `InvalidData`. The third stays true: whether
the observed reset came before the request is still not known, and the
marker is what will tell it next time.

A reset during the write or the response read is not marked and is not
repeated: the server may have seen the request.

### D3. The forge and TUF clients

Each client keeps its own loop, with `boneli-oci`'s names
(`MAX_ATTEMPTS = 2`, `retry_allowed`, the note) and the same condition:
`may_repeat_on_new_connection`, the first attempt, before the request's
deadline. The second attempt is a new dial under the same deadline with
the same head and body bytes, built once before the first. As in
`boneli-oci`, the note goes on every error of the second attempt that
ends without a response (its dial, its `Connection::new`, its
`request`); once a response is there, a status, a head check or a body
that is too long while it is read fails with the text a first attempt
would give.

- **Forge:** every method of its closed set (`GET`, `POST`; ADR-014 D7)
  and every body, which is a `&[u8]` and sent again whole. So the forge's
  `retry_allowed` has no method or body condition, unlike `boneli-oci`'s,
  which admits only a `GET` without a body (ADR-061 D1). The refusal
  comes before any byte is written, so a repeated `POST` is the first
  send of a request GitHub never received, not a duplicate. A *second
  attempt* (transport, inside `send`, only for a request never written)
  is kept apart from a *retry* (a request GitHub answered): the 401
  refresh (ADR-014 D5) and the ambiguous-creation lookup (D9) are the
  only retries, keep their meaning, and each of their sends has its own
  one-repeat budget.
- **TUF:** the second dial runs inside the fetch's one deadline
  (`setup + size / min_rate`, ADR-033), checked before it dials. It
  counts against no cap: `MAX_ROOT_ROTATIONS` counts verified roots, and
  the head and body caps apply to the one response that is read. The
  server still sees at most one `GET` per file.

`boneli-https` does not change.

### D4. Numbers

- **One repeat, two attempts per request, in every client.** As for early
  input (ADR-061 D4), a reset of a new connection before the request is a
  per-connection event: a second connection has its own TCP handshake
  and its own path through the host's load balancer. Assume (an
  assumption, not measured) independence with probability `q` per
  connection. The one reset in about 200 `oci-acceptance` job runs bounds
  `q` at about `0.005 / N` for `N` connections per job, if that reset came
  before the request at all. One repeat makes a job fail from it with
  probability about `N * q^2`, at most 1 in 40,000 job runs at `N = 1`;
  at about 5,200 job runs a year, under 0.13 expected failures a year. A
  second repeat lowers an unobservable rate and gives a host that resets
  on purpose a third connection per request to charge for. If the reset
  came after the request, this rule never fires and nothing changes.
- **`boneli-oci`: 6 dials per document fetch, 26 per blob fetch,
  unchanged.** The bound comes from the number of requests (3 per
  document fetch, 13 per blob fetch through the longest redirect chain,
  derived in ADR-061 D4) times two attempts. A second cause adds no
  attempt: both causes share `MAX_ATTEMPTS`.
- **Forge:** a call makes at most 4 sends (a token exchange when
  the cache is not fresh, the request, and after a 401 one more exchange
  and the request again), so at most 8 dials. `open_pull_request` makes
  at most 3 calls (the repository read when no base is configured, the
  create, the D9 lookup): at most 12 sends and 24 dials, against 12 today.
  An honest run makes 3 sends and 3 dials. GitHub sees the same requests,
  so rate limits are unaffected; the time stays at most 30 s per send
  (the forge's request deadline, which both attempts share), so at most
  360 s of REST time per `open_pull_request`, as today.
- **TUF:** at most 37 requests per run (33 root probes, as
  `MAX_ROOT_ROTATIONS` is 32 and one more ends the chain, then timestamp,
  snapshot, targets and the target), so at most 74 dials. An honest run
  makes 5 requests and at most 10 dials. The worst-case time is unchanged
  because each fetch's deadline covers both attempts.
- **No delay between attempts.** A reset of one connection needs no time
  to clear before a new one; if the host resets every new connection for
  a while, the second fails at once and the request fails as before. Any
  delay would come out of the same deadline.

### D5. What a hostile or broken host gains

It can reset every new connection before the request and so cost one
more dial, TLS handshake and (cached) revocation check per request,
within the bounds of D4, ending in an error that carries both causes. It
cannot make a client write a request twice: the repeat happens only for
an error returned before the first byte of the request. It cannot make a
TLS failure repeatable: that reaches the check as `InvalidData`. And it
cannot forge the marker: the type is private to `boneli-http`, so no
stream or caller outside it can build one, whatever text its error has.

Bytes a host sends before the request, a whole forged response included
(a `201` with another pull-request number, a `200` with an older signed
timestamp), are never parsed: the idle check sees that input, no
response is read from that connection, and it is dropped.

### D6. The amendments, as worded

Accepted ADRs keep their text (ADR README); these are the rules as they
now read, stated here once.

- **ADR-014, the REST client** (its module rule, "nothing here retries or
  follows a redirect"): a *second attempt* is made at the transport level
  inside `Http::send`, only for a request `boneli-http` refused before
  writing it (`may_repeat_on_new_connection`), on a new connection under
  the same 30 s deadline with the same head and body bytes, `POST`
  included, at most once per send. A *retry* repeats a request GitHub
  answered; the adapter makes only the two of D5 and D9 (the `401`
  refresh and the ambiguous-creation lookup), follows no redirect and
  retries no rate limit or 5xx (#33). D9's failure mapping applies to
  whatever `send` returns after its attempts.
- **ADR-033, item 7** ("one `GET` per file"): one `GET` *seen* per file,
  on at most two connections: a fetch dials a second time only when
  `boneli-http` refused the first `GET` before writing it, inside the
  fetch's one deadline, and the second connection gets the same `GET`.
  Every other rule of item 7 (statuses, coding, caps, the one host) holds
  for the one response that is read.

## Consequences

- A new connection reset before the request no longer fails a pull on its
  own in `boneli-oci`; two in a row on one request still do, with the
  reset's text and the second-attempt note naming the first cause.
- One refused connection no longer loses a run's pull request or comment
  at its very end, or a trust-root refresh; a host that refuses every new
  connection doubles the dials of the forge (at most 24 per
  `open_pull_request`) and of TUF (at most 74 per refresh), within the
  same deadlines (D4).
- Every I/O error of the idle check now says so in its text, in all four
  callers of `Connection::request` (`boneli-oci`, the forge, TUF, and
  `boneli-https`'s revocation fetches, which do not repeat anything).
  The next reset in a log tells whether it came before the request,
  which ADR-061's Context could not.
- Such an error no longer has `raw_os_error()`: the OS error sits inside
  the marker, reachable through `source()`, and its text stays in the
  message. No caller in the workspace reads `raw_os_error()` of a
  `boneli-http` error.
- `boneli-http` gains `Error::is_reset_before_request` and
  `Error::may_repeat_on_new_connection`, additive public surface.
- The forge's safety for `POST` rests on one ordering invariant in
  `boneli-http`: the idle check runs before any write. If a later change
  writes first, a repeated `POST` becomes a real duplicate. The
  `boneli-http` tests assert that nothing was written on both refusals.
- The loop exists in three copies. They share names and test
  sets, and this ADR states the rule once.

## Alternatives considered

- **Leave the reset unrepeated and only mark it.** It would make the next
  reset diagnosable and change no behavior. Rejected: once it can be told
  apart, it is the same case as early input (D2), and leaving it would
  keep a failure mode the marker shows to be safe to repeat.
- **Change nothing (ADR-061 D2 stands).** Rejected: a log could still not
  say where a reset came from.
- **A new `Error` variant for the reset.** Rejected for the reason
  ADR-061 gave for early input: it changes `Error::status()`, `From<Error>
  for io::Error` and every match on `Error::Io`, for no gain over a
  predicate on a private payload.
- **Mark only resets, not every idle-check error.** Rejected: a TLS
  failure there is just as much "before the request", and the text should
  say so in a log; the predicate, not the marker, decides what repeats.
- **A shared send-with-retry helper in `boneli-https`.** Rejected: the
  fake-server tests are needed in each crate anyway, the loop is about 25
  lines, and the helper would add public API to the TLS crate and move
  `boneli-oci`'s loop without changing any behavior.
- **Leave carried marks alone and restrict callers to bodies without a
  reader.** It would keep `boneli-http` unchanged after the write, and
  no caller today repeats a request with a `RequestBody::Reader`.
  Rejected: the predicate would be true for some written requests, and
  every caller would have to know which body forms make it lie; a stream
  can hand back a carried error on the response read for any body (D1).
- **Repeat every `Error::Io`.** Rejected: an I/O error of the write or of
  the response read may come after the server saw the request.

## Verification

- `crates/boneli-http/tests/client.rs`:
  `reset_before_request_is_identifiable` (an injected reset and a real
  kernel reset of a Unix pair, on a new and a used connection: `Io` with
  its kind, both predicates, not early input, nothing written, the OS
  text followed by the note), `idle_tls_failure_is_marked_not_repeatable`
  (`InvalidData` and other kinds carry the note and neither predicate),
  `reset_after_write_is_not_marked`, `reset_marker_survives_io_round_trip`,
  `idle_conversions_are_unchanged` (`TimedOut`, `WouldBlock` and
  `UnexpectedEof` from the idle check stay `Timeout` and `UnexpectedEof`,
  with no note and neither predicate),
  `carried_marks_are_demoted_after_the_write` (another request's marked
  reset, early input and a marked reset wrapped once more, handed back
  through a body reader after the head was written, through the read of
  the response head, the response body and a CONNECT: neither predicate,
  also after each of 4 round trips; the marks also three `Error::Io`
  layers deep), `deeply_carried_marks_are_demoted` (a mark three layers
  deep through a body reader), `body_reader_errors_are_demoted` (a read
  through `Response::body`) and `other_errors_are_not_early_input`,
  extended to the new predicates.
- `crates/boneli-oci/src/registry.rs`: `retry_rule`, where a marked reset
  is allowed under the same conditions as early input and a plain reset
  or a marked TLS failure never is.
- `crates/boneli-oci/tests/registry.rs`:
  `reset_before_the_request_is_retried_once` (API, token and blob host:
  the fetch succeeds, one more dial, the control's request log, both
  dials given the same deadline), `only_a_reset_before_the_request_is_retried`
  (a TLS failure of the idle check and a reset after the write keep one
  dial and no note; the latter reached the fake once),
  `reset_then_early_input_fails_after_two_dials` (both orders, the note
  names the first cause) and `a_failed_second_attempt_names_the_first`,
  extended to a reset.
- `crates/boneli-forge-github/src/api.rs` and
  `crates/boneli-tuf/src/fetch.rs`: `retry_rule`, a table of ten errors
  (early input, a marked reset, `Timeout`, `UnexpectedEof`, a status,
  another `Malformed`, `InvalidInput`, `BodyTooLarge`, a plain reset, a
  marked TLS failure) by attempts 1 to 3 by `now` 1 ns before, at and
  1 ns after the deadline: only the first two, on attempt 1, before the
  deadline.
- `crates/boneli-forge-github/tests/attempts.rs`:
  `early_input_on_a_new_connection_is_sent_once_more` (input and the end
  of the stream on each send of a pull request, the token exchange
  first, and of a comment: the control's result and requests byte for
  byte, `Authorization` and body included, each `POST` once, one more
  dial with the same deadline, no extra exchange),
  `reset_before_the_request_is_sent_once_more`,
  `early_response_is_never_the_answer` (a forged `201` before the
  create), `early_input_twice_fails_after_two_dials` (on the exchange,
  the repository read and the create, where the D9 lookup still runs
  once), `a_failed_second_attempt_names_the_first`,
  `second_attempt_past_the_deadline_dials_nothing`,
  `only_unsent_requests_are_sent_once_more` (failed dials, a TLS failure
  of the idle check, a reset after the create was written, statuses, a
  `401`, broken responses and a stall: no extra dial, each `POST` once;
  a response on a second attempt fails letter for letter as on a first),
  `early_input_on_every_request_doubles_the_dials` (3 requests in 6
  dials, and 5 in 10 with a `401`), `no_input_no_extra_dial` and
  `concurrent_callers_share_a_repeated_exchange`;
  `crates/boneli-forge-github/tests/api.rs`:
  `failure_details_never_carry_secrets`, extended to early input twice
  on every send.
- `crates/boneli-tuf/tests/refresh.rs`:
  `early_input_on_each_fetch_is_sent_once_more` (each of the 5 fetches,
  the root probe that ends in `404` first and the target last: the
  control's outcome, file and requests, 6 dials, the same deadline for
  both dials of the fetch), `reset_before_the_request_is_sent_once_more`,
  `early_response_is_never_the_answer` (a `200` with an older signed
  timestamp before the request), `early_input_twice_fails_after_two_dials`,
  `a_failed_second_attempt_names_the_first`,
  `second_attempt_past_the_deadline_dials_nothing`,
  `only_unsent_requests_are_sent_once_more` (statuses, codings, lengths,
  caps, a trickle and transport failures keep their step and detail
  letter for letter and add no dial) and
  `early_input_on_every_request_doubles_the_dials` (5 requests in 10
  dials, an unchanged run 4 in 8).
- Hand-applied mutants (the PR of part 2 lists each with the tests that
  fail): the deadline check dropped or made inclusive, `attempt <=
  MAX_ATTEMPTS`, `||` made `&&` and the marker taken on any kind in
  `boneli-http`, any `Io` repeated, the note dropped or added to errors
  after the response, the forge's `POST` excluded, and the repeat moved
  above `send` with a fresh token exchange.

## Accept when

Part 2 of #224 merges: the forge and TUF clients make the repeat of D3
with their own fake-server tests, and D3's text is final.
