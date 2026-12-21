# ADR-112: The onboarding command

- Status: proposed
- Date: 2026-12-21

Builds on ADR-072 (the env builder and its `Tally` port, D12), ADR-050
D5 (a broker never passes descriptors and answers nothing) and ADR-062
D5 (c) (a passed socket can hold the reader's last close).

## Context

#339 makes the env builder an operator command, `boneli onboard`. The
builder already runs end to end in `boneli-acceptance` (ADR-072 part 9),
but on two adapters that only tests have: `RecordedEgress`, which #32
replaced with `boneli-egress-process` (ADR-093 D8), and `SocketTally`,
the test adapter of D12's `Tally`. The command needs a production
`Tally`, the operator's rules for what an agent's replica may use, and
the command itself. #339 lands in three PRs: this ADR starts with D1,
the production tally (PR 1); the operator's settings (PR 2) and the
command (PR 3) add their decisions, and PR 3 accepts it.

The tally is the part of the builder that refuses a configuration that
runs tests again: every planted case writes a line to the session's
socket each time it executes, the lines live in the runner, and a case
reported twice refuses the configuration (D12). A record marked
`complete` that missed a line, or a socket a pod can use to keep the
runner busy, would turn into a false `Ready` or a stalled build. The
bytes it reads are written by code the configuration runs, so the
adapter reads hostile input on the runner's side of the pod boundary.

## Decision

### D1. `boneli-tally-socket`, the production tally

A new adapter crate, `boneli-tally-socket`, implements `Tally` as
`UnixTally::new(UnixTallyConfig { sockets })`, with edges to
`boneli-app` and `boneli-sys` only. It replaces `SocketTally` in
`boneli-acceptance`, so the counted pods of `oci-acceptance`
(`scripted_fixture`, `jest_fixture`, the overlap rows) run on it.

1. **Sockets.** Session `n` binds `t<n>.sock` in `sockets`, an existing
   private directory (the runner's process directory, as
   `boneli-egress-process` uses). A path is at most 107 bytes, the size
   of `sun_path` less its terminating NUL; a longer one, and a path where
   something already exists (a file, a socket, a symlink), refuses that
   `open` and is left as it was, never unlinked. The socket is removed at
   `close` and when the adapter is dropped. One build opens at most
   32 attempts × (3 counted pods + 16 P1 groups, `MAX_BUILD_SUITES`) =
   608 sessions (derived from ADR-072 D7/D13, not measured), so three
   digits are enough in a directory of 97 bytes.
2. **One thread per session** runs one `poll` loop over the open
   connections, the listener and a wake-up socket `close` writes to. The
   connections `poll` reported ready are read before the next connection
   is accepted, one per round, so a connection that ended frees its place
   before the next one counts against the cap (as `SocketTally` did).
3. **Reads.** Every accepted connection gets `SO_OOBINLINE`
   (`boneli_sys::init::inline_out_of_band`) and is read only through
   `boneli_sys::init::receive`. An out-of-band byte then arrives in line
   (without it a plain read stops at the mark and the line loses the
   byte), and a descriptor passed with the data is closed at once instead
   of being installed in the runner. A connection whose accept setup or
   read fails marks the record incomplete.
4. **Bounds of D12.** At most `MAX_TALLY_CONNECTIONS` (64) at once; one
   over is accepted, closed at once and marks the record. Lines of up to
   `MAX_TALLY_LINE_BYTES` (256) bytes, valid UTF-8, up to
   `MAX_TALLY_LINES` (4,096); anything else marks the record and is
   dropped, and a line in progress keeps at most 257 bytes. Bytes after
   the last `\n` of a connection are a line. Lines are kept byte for byte
   (an empty line, a `\r`, a NUL or a look-alike character stay), since
   the builder compares tokens exactly.
5. **A byte cap per session, `MAX_TALLY_SESSION_BYTES` = 16,777,216.**
   Past it the session reads nothing more: it closes every connection and
   its listener at once, marks the record and waits for `close`. A
   complete record is at most 4,096 × (256 + 1) = 1,052,672 bytes and the
   contract's largest case 1,048,576 + 8 = 1,048,584, so the cap is about
   15.9 times the largest complete record; any cap at or below 1,052,672
   could cut a complete one. Without a cap a configuration that streams
   at the socket for its whole `wall_ms` keeps one runner core reading.
6. **Close.** `close` wakes the thread. The thread accepts and reads the
   backlog, connections made before `close`, closes the listener and
   reads the open connections until each has ended or
   `TALLY_CLOSE_WAIT_MS` (5,000 ms) has passed; one still open then marks
   the record. `close` waits for the thread at most 5,000 + 1,000 ms
   (`CLOSE_MARGIN_MS`): the margin is for a starved runner to schedule
   the thread's last round, the reason D12 gives for its 5 s. Past it the
   record is the lines read so far, marked incomplete, the thread is left
   to end on its own and the socket is removed. The bound is there because
   the last close of a passed descriptor runs in the reading thread, and
   a passed TCP socket with a linger time holds that close (ADR-062 D5
   (c)); in a pod the hold ends when the pod's processes die, but `close`
   must not depend on that. The thread closes every connection and the
   listener before it reports, so a detached thread holds no socket of
   the pod's beyond its own end.
7. **Never writes.** Nothing writes or sends on an accepted connection
   (ADR-050 D5); a peer that reads gets nothing, then the end of the
   stream.
8. **Tests.** The port's contract suite runs on the adapter in every
   `cargo test` (`unix_tally_passes_contract`), and so do the edge cases
   of this decision, one test each: the 65th connection, lines kept as
   written, an overlong encoding, an out-of-band byte, a passed
   descriptor, the flood past the byte cap, the largest complete record,
   a stuck reader (a `cfg(test)` stall in the read path), a peer that
   reads, the 107-byte path, an existing path and the drop. The two
   unit tests `SocketTally` had (`a_failed_read_marks_the_record`,
   `the_backlog_at_close_is_read`) move with it. The adapter's tests
   send what a hostile pod sends through two safe helpers in
   `boneli_sys::init`, `send_out_of_band` and `send_with_descriptor`,
   behind the existing `test-seam` feature, enabled only from
   dev-dependencies, since no crate but `boneli-sys` holds `unsafe`.

The crate is on the always-review list: it reads pod-written bytes in
the runner, and its `complete` mark is what refuses a configuration that
runs tests again; a missed mark is a false `Ready` (#339 STOP 1).

## Consequences

- A build costs one runner thread per open tally session, and `close`
  bounds how long one outlives its `close` call.
- A session that a hostile pod floods costs at most 16 MiB of reads and
  then nothing; its record is incomplete, so the attempt is refused, as
  any lost line is.
- A thread left behind by a stuck close ends when its last close ends.
  `open_sessions` counts the sessions not yet closed, not such threads.
- The socket path rule ties the session number to the directory's
  length: a runner whose process directory is longer than 97 bytes has
  fewer than 1,000 sessions per adapter, and one at 102 bytes or more none
  past session 9; `open` says so in its error.

## Alternatives considered

- **The adapter as a module of `boneli-cli`.** Every port adapter is a
  `boneli-<port>-<impl>` crate that a root wires; a crate of its own lets
  `boneli-acceptance` and a later `boneli-runner` use it without depending
  on a root, and lets the acceptance run the production adapter.
- **Keep `SocketTally` as it was.** It reads with plain `read`, so an
  out-of-band byte splits a line and a passed descriptor lands in the
  runner's table; it has no byte cap and its `close` waits for its thread
  without a bound.
- **No byte cap, only the line bounds.** The line bounds bound what is
  kept, not what is read; a stream of over-long lines is all dropped and
  still read to the end of the pod's `wall_ms`.
- **A cap at the largest complete record (1,052,672 bytes).** Exactly at
  the edge, a complete record that reached it would be cut by any byte of
  framing a later change adds; the factor 16 costs nothing a pod can use.

## Accept when

- `boneli onboard` (PR 3) builds a configuration end to end on the fake
  Messages API with its counted pods on `UnixTally` in real pods, in
  `oci-acceptance`.
- The decisions PRs 2 and 3 add hold as written.
