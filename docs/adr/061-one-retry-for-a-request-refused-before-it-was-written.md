# ADR-061: One retry for a request refused before it was written

- Status: accepted
- Date: 2026-12-04

Amends ADR-009 D11: "no retries beyond the single re-authentication of D9"
gains one exception. A registry request that `boneli-http` refused before
writing it, because its new connection showed input or the end of the
stream, is made once more on another new connection, a `GET` without a
body only, under the same deadline and the same limits. Everything else in
D11 holds.

## Context

Issue #220. The weekly `oci-acceptance` job failed once on arm64, in
attempt 1 of run 47272831744 (2026-12-04, job `acceptance (arm64)`); a
re-run of that job passed. The job log shows the failure:

```
thread 'network::provenance_v02_on_ghcr' (3231) panicked at crates/boneli-oci/tests/boneli_oci_tests.rs:1031:33:
pull ghcr.io/fluxcd/flux-cli: the image pull failed: pkg-containers.githubusercontent.com:443: malformed message: bytes or the end of the stream arrived before the request
```

`pkg-containers.githubusercontent.com` is the host GHCR redirects blob
requests to, so the failed request was a blob `GET` on a redirect hop.

What the code shows:

- The message has one source: `boneli-http`'s `Connection::request`
  returns it when the stream's idle check (`IdleCheck::is_idle`, ADR-003
  item 12) reports input or the end of the stream before a request. It
  returns before anything is written, the first request included.
- On a TLS stream, input is what rustls already holds plus what has
  arrived on the socket, and part of a record counts: rustls cannot tell
  what it is until the rest arrives. `boneli-https` documents that a TLS
  1.3 session ticket that has partly arrived therefore "ends the
  connection, which costs a reconnect and fails closed".
- `boneli-oci` dials a new connection for every request (ADR-009, one
  connection per request, no reuse) and D11 forbade any retry, so the
  reconnect that `boneli-https` expects was made by no caller, and one
  such event failed the whole pull.

**The cause is a hypothesis, not seen.** The log does not name the input.
Every request of `boneli-oci` is the first on its connection, so a
kept-alive connection that the server closed between requests is ruled
out. What fits is input right after the handshake on a new TLS
connection: a session ticket whose record had only partly arrived when
the check ran, or an early close by the host. Which of the two it was is
not known. The close in question is an orderly one, the end of the
stream: a reset gives an I/O error and not this message (D2).

**Observed rate.** In the 100 most recent `oci-acceptance` runs
(2026-11-20 to 2026-12-04, two jobs each, so about 200 job runs), 6
attempts failed and 2 runs were cancelled; the failed-job logs of the 6
were searched for the message, and it appears in exactly one, the
attempt above (checked 2026-12-04). That is a count of events, not a rate per connection: how
many TLS connections a job makes was not counted, and the event cannot be
reproduced offline.

One other of the 6 was a reset: `cgr.dev:443: I/O error: Connection reset
by peer (os error 104)` (attempt 1 of run 46983197019, `acceptance
(arm64)`; checked 2026-12-07). By its form it is an I/O error of
`Connection::request` on a new connection, so of the idle check, of the
write or of the read of the response head; the message does not say
which. This ADR does not cover it (D2). The other 4 were two redirects
to a host that ADR-035 has admitted since, a timeout and a build error.

## Decision

### D1. The rule

`Client::send`, the one place `boneli-oci` makes a request, makes at most
two attempts per request. After a failed attempt it makes the second one
only when all of these hold (`retry_allowed`, a pure function):

1. the method is `GET`;
2. the request has no body;
3. the error is the early-input refusal, told by
   `boneli_http::Error::is_early_input`;
4. it was the first attempt;
5. the request's deadline has not passed.

The second attempt is the whole first one again: a new `Dial::dial` (name
resolution, TCP, TLS with certificate verification and the revocation
checks of ADR-017, ADR-020 and ADR-027), the same URL, and the same
request head built once before the first attempt, so the same `Accept`
and `Authorization` values. If it fails, its error is returned as
`<host>:<port>: <error>`, as today, followed by a note that this was the
second attempt and that the first connection showed input or ended before
the request. The note is there because a second attempt can fail in
another way before it has a response (a refused dial, the deadline, a
failed write of the request or read of the response head): without it
the log would show only that cause, and the
count the Consequences rely on would miss the refusal. Once the second
attempt has a response, the repeat has done its work, and what the
response leads to (a status, a digest mismatch) is reported as on a first
attempt. An error of a first attempt keeps today's text. Any other error
of either attempt is returned at once.

`send` only ever issues a bodyless `GET`. Conditions 1 and 2 bind future
callers: a `HEAD`, a `POST` or a body is never repeated, and the rule is
pinned on the pure function for every combination.

### D2. Why this error and no other

The early-input error is returned before `Connection::request` writes a
byte (it returns before the connection is marked used and before the
first write), so the server never saw the request: no request line, no
`Authorization`. Repeating it is not the repetition of a request the
server may have processed; it is making, for the first time, a request
that was never sent. That holds for any method, and the rule still keeps
to a bodyless `GET` because nothing else needs it.

One other error is returned before the first write too: an I/O error of
the idle check itself, the `Err` arm of the same match. A host that
resets a new connection instead of closing it gives one (`ECONNRESET`),
and so does a record that rustls refuses while the check takes in what
arrived (`InvalidData`). It is deliberately not repeated, for three
reasons. It reaches the caller as `Error::Io`, the value a failed write
or read gives after the request was sent, so telling the two apart needs
a marker that `boneli-http` does not have. It includes TLS failures, and
a TLS failure must end the pull at once. And all that is known of the one
reset the same runs hold (Context) is its message, which does not say
whether it came before the request was written; a rule for it would rest
on a guess. So of the hypothesis's second candidate only the orderly
close is covered: a connection reset before the request fails the pull as
it did before.

Every remaining error may come after the request was written: a status, a
response head that does not parse (the other `Malformed` errors of
`boneli-http`), the end of the stream inside a response, a timeout, an
I/O error of a write or read. Repeating those would repeat a request the
server may have seen, and would hide real faults. (The caller's own
`InvalidInput` comes before the write too, but a repeat would return it
again.) A failed dial (refused,
TLS, revoked)
never reaches `request` and is not repeated either: a revoked or
unverifiable certificate must fail closed at once.

The predicate is a method on `boneli_http::Error` backed by one constant,
`boneli_http::EARLY_INPUT`, which the one construction site uses. A
caller does not match the message text, so rewording the message cannot
silently turn the retry off.

### D3. What a hostile or broken host gains

It can make every new connection show input and so cost the client one
more dial, TLS handshake and revocation check per request (revocation
answers are cached, ADR-017 and ADR-020), ending in the same error as
today. It cannot inject bytes: the input the idle check read is dropped
with its connection and never reaches a response parser, a sink or a
digest; every byte the client uses is still checked against its digest
(ADR-009 D6 and D12). It learns nothing new: the repeated request goes to
the same host and port as the first, with the same `Authorization` value
that host would have received, and whether a host gets one at all is
decided before `send`, by ADR-039 D2.

### D4. Numbers

- **One retry, two attempts.** Under the hypothesis, the event is a race
  on the tail of one connection's handshake, and a second connection has
  its own handshake. Assume (an assumption, not measured) that the event
  is independent between connections with probability `p` per
  connection. The observed count bounds the per-job rate at about 1 in
  200 job runs; with `N` connections per job, `p` is about `0.005 / N`.
  One retry turns a failed request into two failed connections in a row,
  so a job fails from this cause with probability about
  `N * p^2 = 0.000025 / N`, at most 1 in 40,000 job runs even at `N = 1`.
  At the observed cadence of about 100 runs (200 job runs) in two weeks,
  about 5,200 job runs a year, that is under 0.13 expected failures a year:
  below what the job can observe. A second retry would lower an
  unobservable rate further and add a third handshake that a hostile host
  can make the client pay for every request. No retry keeps the observed
  1 in 200. If the independence assumption is wrong (the host sends early
  input on every connection for a while), two failures in a row are what
  such a host produces, and the pull then fails closed and visibly, with
  today's message and the second-attempt note (D1).
- **No delay between attempts.** Under the hypothesis the input belongs
  to the first connection's own handshake; no shared state needs time to
  clear, and a delay would only spend the request's deadline. If the
  cause is instead shared (the host closing new connections for a while),
  the second attempt fails at once and the pull fails as before; a delay
  long enough to ride out such an episode is unknown and would come out
  of the same deadline.
- **Two dials per request; 6 per document fetch, 26 per blob fetch.** A
  document fetch (manifest, tag, referrers) makes at most 3 requests: the
  API's `401`, the token request of D9's one re-authentication, and the
  API again. A blob fetch makes at most 13: those 3, where the third is
  the first redirect, and then 10 more redirect hops, the last of which
  answers with the 11th redirect, which D10 refuses. 13 requests is what
  the 11-redirect chain makes today, counted by the fake registry
  (`early_input_on_every_request_doubles_the_dials`). Each request is
  dialed at most twice, so 26 dials per blob fetch instead of 13, and 6
  per document fetch instead of 3. Each redirect hop is its own request
  with its own two attempts; the redirect limit of D10 counts redirect
  answers, not dials, and is unchanged.
- **The same deadline.** The second attempt runs under the deadline the
  first one had, D12's `setup + size / min_rate` per fetch, checked
  before it dials. A fresh deadline per attempt would let a host that
  shows input on purpose stretch a fetch by a whole deadline per request,
  at least `setup` (30 s, 40 s through a proxy) times 13 requests for a
  blob. With the same one, the worst-case time of a fetch is unchanged.
- **Limits.** D7 and D12 are unchanged. The descriptor, blob and pull
  caps are checked from descriptor sizes before any request, and no body
  byte is read from a refused connection, so a repeat reads nothing a
  first attempt would not have.

## Consequences

- A connection that shows input or ends before the request no longer
  fails a pull on its own; two in a row on one request still do, with
  today's message and the second-attempt note (D1). The note marks every
  request whose second attempt ended without a response, whatever it
  failed with, so the log counts them.
- A new connection that the host resets before the request is not
  repeated (D2) and fails the pull as before, with an I/O error. One
  reset on a new connection was seen in the same runs (Context); whether
  it came before the request is not known. Covering it needs a way to
  tell that error from a later one, which would also make a log say which
  it was, and is a decision of its own. ADR-063 makes that decision: a
  marked reset before the request is repeated under this rule.
- A request refused this way costs one more dial, TLS handshake and
  (cached) revocation check, at most 26 dials per blob fetch, all under
  the fetch's one deadline.
- `boneli-http` gains `EARLY_INPUT` and `Error::is_early_input`, additive
  public surface. The other callers of `Connection::request`
  (`boneli-https`'s revocation fetches, `boneli-forge-github`,
  `boneli-tuf`) are unchanged; each may take the same rule through its own
  decision.
- The idle check itself is unchanged (ADR-003 item 12, `boneli-https`'s
  `TlsStream::is_idle`): a partly arrived session ticket still ends a
  connection, and the cost of that is now one reconnect, as
  `boneli-https` already documented.
- If the event still fails pulls after this change, the input the host
  sends has to be captured to tell the two candidates of the hypothesis
  apart; the log names neither today.

## Alternatives considered

- **Change the idle check** so that a partial record is not input.
  Rejected here: it is ADR-003 item 12 and out of the issue's scope, and
  the rule exists so that bytes before a request are never read as its
  answer; a partial record could be the start of one.
- **Retry every `Malformed` error, or every network error.** Rejected:
  those can come after the request was written, so the server may have
  processed it, and repeating would hide real faults (D2).
- **Keep the connection and read past the input.** Rejected: the input
  could be a response nobody asked for, which is what the idle check
  exists to refuse.
- **A retry in the store, one level above `send`.** Rejected: it would
  repeat D8's bookkeeping and D9's token flow for a transport race, and
  could repeat requests that were written.
- **Match the message text inside `boneli-oci`.** Rejected: it couples two
  crates through prose; rewording the message would silently turn the
  retry off (D2).
- **A new `Error` variant for the early input.** Rejected: it changes
  `Error::status()`, `From<Error> for io::Error` and the `boneli-https`
  tests that match `Malformed(_)`, for no gain over a predicate.
- **A backoff between attempts.** Rejected (D4, no delay).

## Verification

- `crates/boneli-http/tests/client.rs`: `early_input_error_is_identifiable`
  (on a new and on a used connection, with input and with the end of the
  stream, the error is `is_early_input`, its text is unchanged, and
  nothing was written) and `other_errors_are_not_early_input`.
- `crates/boneli-oci/src/registry.rs`: `retry_rule` over methods, bodies,
  errors, attempts and the deadline; only `GET`, no body, early input,
  attempt 1, before the deadline is allowed.
- `crates/boneli-oci/tests/registry.rs`, against the fake registry with a
  dial that counts every connection:
  `early_input_on_a_new_connection_is_retried_once` (input and end of
  stream on the API, token and blob host: the fetch succeeds, the blob is
  checked by digest and is in the file once, one more dial, the request
  log equals the control's, both dials given the same deadline; it fails
  on a client without this rule with the message above),
  `early_input_twice_fails_after_two_dials` (the error ends with the
  second-attempt note), `a_failed_second_attempt_names_the_first` (input,
  then a refused dial: the refused dial's error with the note),
  `retry_keeps_authorization_scoping`,
  `retry_past_the_deadline_dials_nothing` (the first attempt's error has
  no note), `only_early_input_is_retried`
  (refused, TLS and revoked dials, statuses, the second `401`, a refused
  redirect, a head that does not parse, a short body and a digest
  mismatch keep their error and their dials; a failed first dial has no
  note; each of the responses on a second attempt gives the first
  attempt's error, with the note only after the head that does not
  parse) and
  `early_input_on_every_request_doubles_the_dials` (the 13 and 26 of D4).
- `provenance_v02_on_ghcr` is unchanged; the live job is not the
  regression check.
