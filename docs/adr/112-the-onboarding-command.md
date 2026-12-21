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
   (`boneli_sys::init::inline_out_of_band`), so an out-of-band byte
   arrives in line (without it a plain read stops at the mark and the
   line loses the byte). A connection whose accept setup or read fails
   marks the record incomplete.
4. **Passed descriptors.** A pod can attach descriptors to what it
   writes (`SCM_RIGHTS`), and the last close of one runs in the thread
   that reads it. A TCP socket with `SO_LINGER` on and unsent data to a
   peer that does not read holds that close for its linger time, up to
   `INT_MAX` seconds, and the peer can be queued unread behind it on the
   same connection, so nothing ends the hold, not even the pod's end
   (review run 1 of this PR: the thread, its listener, its connection and
   both TCP sockets were still there 20 s after `close`). So:
   - the listener refuses descriptors before its path is handed out
     (`boneli_sys::init::refuse_descriptors`, `SO_PASSRIGHTS` 0, Linux
     6.16). Every connection inherits it, one still in the backlog
     included, and a writer that passes a descriptor fails in its own
     `sendmsg` with `EPERM` (both measured on Linux 7.3.6). On such a
     kernel no descriptor of the pod's ever reaches the runner, so no
     close of one can hold the thread. The CI legs run 7.0 and the dev
     host 7.3.6;
   - where the kernel lacks the option (6.1 to 6.15), the reads go
     through `boneli_sys::init::receive_closing_passed`: room for 253
     descriptors (`SCM_MAX_FD`, as many as one message carries, so the
     kernel installs them all instead of dropping the ones that find no
     room itself), each set to `SO_LINGER` on with 0 s, which makes a
     lingering socket abort instead of waiting, and closed at once. A
     read whose descriptors did not all fit (`MSG_CTRUNC`) marks the
     record. This closes the review's case. What it cannot reach: a
     descriptor that is itself in flight inside a passed Unix socket,
     which the kernel closes when that socket's last close purges its
     queue (an 8 s linger held such a close for 8.45 s on 7.3.6), or one
     left in a connection's queue when the session closes the connection
     unread (over a cap, or at the end of the close wait). On those
     kernels such a descriptor can still hold the thread past `close`;
     the record is then incomplete, so no false `Ready` comes of it.
     Draining every passed Unix socket before its close (shut it down,
     read it until `EAGAIN`, do the same to what it held) would not close
     this either: Unix sockets nest in flight without a depth limit (nine
     levels measured on 7.3.6) and 253 to a message, so the sockets held
     open while their parents drain have no bound below the process's
     descriptor limit, and at that limit the kernel drops what finds no
     room, closing it in the reading thread again.
5. **Bounds of D12.** At most `MAX_TALLY_CONNECTIONS` (64) at once; one
   over is accepted, closed at once and marks the record. Lines of up to
   `MAX_TALLY_LINE_BYTES` (256) bytes, valid UTF-8, up to
   `MAX_TALLY_LINES` (4,096); anything else marks the record and is
   dropped, and a line in progress keeps at most 257 bytes. Bytes after
   the last `\n` of a connection are a line. Lines are kept byte for byte
   (an empty line, a `\r`, a NUL or a look-alike character stay), since
   the builder compares tokens exactly.
6. **A byte cap per session, `MAX_TALLY_SESSION_BYTES` = 16,777,216.**
   Past it the session reads nothing more: it closes every connection and
   its listener at once, marks the record and waits for `close`. A
   complete record is at most 4,096 × (256 + 1) = 1,052,672 bytes and the
   contract's largest case 1,048,576 + 8 = 1,048,584, so the cap is about
   15.9 times the largest complete record; any cap at or below 1,052,672
   could cut a complete one. Without a cap a configuration that streams
   at the socket for its whole `wall_ms` keeps one runner core reading.
7. **An accept cap per session, `MAX_TALLY_SESSION_ACCEPTS` = 4,160.**
   The byte cap charges no connection that carries no byte: a pod that
   holds 63 idle connections and connects and closes a 64th in a loop
   made about 90,000 connections in 5 s, at about 2.1 s of the session
   thread's CPU, twice the writer's, with the record whole (review run 1,
   measured twice). So past `MAX_TALLY_LINES` + `MAX_TALLY_CONNECTIONS` =
   4,096 + 64 accepted connections, held or closed over the cap, the
   session stops as past its byte cap and the record is incomplete. A
   planted case writes its line on a connection of its own, so a
   complete record needs at most 4,096 connections; the 64 more leave a
   connection with nothing written at each place of the connection
   cap. The session closes its listener before its connections, so a
   writer that sees its connection end finds no listener behind it.
8. **Close.** `close` wakes the thread. The thread accepts and reads the
   backlog, connections made before `close`, closes the listener and
   reads the open connections until each has ended or
   `TALLY_CLOSE_WAIT_MS` (5,000 ms) has passed; one still open then marks
   the record. `close` waits for the thread at most 5,000 + 1,000 ms
   (`CLOSE_MARGIN_MS`): the margin is for a starved runner to schedule
   the thread's last round, the reason D12 gives for its 5 s. Past it the
   record is the lines read so far, marked incomplete, the thread is left
   to end on its own and the socket is removed. What can hold the thread
   that long is a passed descriptor's last close (item 4) or a stall of
   the runner; with descriptors refused only the stall is left. A thread
   left behind keeps its listener and connections until it ends; one
   held by a descriptor of item 4 on a kernel without `SO_PASSRIGHTS`
   can keep them for that descriptor's linger time, past the pod's end.
9. **Never writes.** Nothing writes or sends on an accepted connection
   (ADR-050 D5); a peer that reads gets nothing, then the end of the
   stream.
10. **Tests.** The port's contract suite runs on the adapter in every
   `cargo test` (`unix_tally_passes_contract`), and so do the edge cases
   of this decision, one test each: the 65th connection, lines kept as
   written, an overlong encoding, an out-of-band byte, a passed
   descriptor refused (where the kernel can) and one closed (on a test
   seam that takes descriptors, as an older kernel does), the review's
   lingering TCP socket passed with its peer behind it (`close` comes
   back at once with the record whole and the thread ends), the flood
   past the byte cap, the accept cap (a writer that only connects and
   closes is cut off after 4,161 accepts) and 4,096 lines on a connection
   each (whole), the largest complete record,
   a stuck reader (a `cfg(test)` stall in the read path), a peer that
   reads, the 107-byte path, an existing path and the drop. The two
   unit tests `SocketTally` had (`a_failed_read_marks_the_record`,
   `the_backlog_at_close_is_read`) move with it. The adapter's tests
   send what a hostile pod sends through three safe helpers in
   `boneli_sys::init`, `send_out_of_band`, `send_with_descriptors` and
   `linger`,
   behind the existing `test-seam` feature, enabled only from
   dev-dependencies, since no crate but `boneli-sys` holds `unsafe`.

The crate is on the always-review list: it reads pod-written bytes in
the runner, and its `complete` mark is what refuses a configuration that
runs tests again; a missed mark is a false `Ready` (#339 STOP 1).

## Consequences

- A build costs one runner thread per open tally session, and `close`
  bounds how long one outlives its `close` call.
- A session that a hostile pod floods costs at most 16 MiB of reads or
  4,160 accepts and then nothing; its record is incomplete, so the
  attempt is refused, as any lost line is.
- On a kernel with `SO_PASSRIGHTS` (6.16 and later) no descriptor of a
  pod's reaches the runner through the tally. On 6.1 to 6.15 a
  descriptor nested in a passed Unix socket, or left unread in a
  connection the session closes, can keep the session's thread, its
  listener and connections, and what the descriptor holds (the pod's
  network namespace with a TCP socket) for its linger time, past the
  pod's end, once per hostile session; the record is incomplete.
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
- **Refuse to open a session on a kernel without `SO_PASSRIGHTS`.**
  Sound on every kernel, but onboarding would then need Linux 6.16 where
  the runner's floor is 6.1 (ADR-044); left to the operator at this PR's
  STOP 2.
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
