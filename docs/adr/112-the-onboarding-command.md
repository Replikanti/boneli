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
4. **Passed descriptors, and Linux 6.16.** A pod can attach descriptors
   to what it writes (`SCM_RIGHTS`), and the last close of one runs in
   the thread that reads it. A TCP socket with `SO_LINGER` on and unsent
   data to a peer that does not read holds that close for its linger
   time, up to `INT_MAX` seconds, and the peer can be queued unread
   behind it on the same connection, so nothing ends the hold, not even
   the pod's end (review run 1 of this PR: the thread, its listener, its
   connection and both TCP sockets were still there 20 s after `close`).
   So the session's socket refuses descriptors (`SO_PASSRIGHTS` 0) from
   before its `bind` (`boneli_sys::init::listen_refusing_descriptors`).
   A connection takes the setting the listener has when the connection
   is made, one still in the backlog included, and a writer that passes
   a descriptor then fails in its own `sendmsg` with `EPERM`; a
   connection made before the setting does not take it and passes one
   (review run 3 of this PR found that window between `bind` and the
   setting; all three measured on Linux 7.3.6, the last pinned by a
   boneli-sys test). Set before `bind`, no connection can be made without
   it, so no descriptor of the pod's ever reaches the runner and no close
   of one can hold the thread.

   `SO_PASSRIGHTS` came with Linux 6.16, and **the adapter needs it**:
   `UnixTally::new` refuses with `HostError::NoPassRights` on a kernel
   that answers `ENOPROTOOPT` (checked on a socket pair of its own, so
   the runner learns it before any build), and every `open` that cannot
   set it on its listener is refused with `TallyError::Failed` naming
   `REQUIRED_KERNEL` ("Linux 6.16"), nothing bound at its path and no
   thread started. The reads take no ancillary data
   (`boneli_sys::init::receive_no_control`); a read that carried some all
   the same (`MSG_CTRUNC`; the kernel closed it in this thread) marks the
   record. The CI legs that run the adapter run 7.0 and the dev host
   7.3.6; the 6.1 floor leg (ADR-044) does not run it. On an older
   kernel the tests that need a running adapter say so and pass; the
   refusal test (through a seam) and the read-level tests run anywhere.

   The operator chose the requirement over a read path for 6.1 to 6.15
   (2026-12-21) on the data of review run 2, which measured the one this
   PR first had: room for 253 descriptors (`SCM_MAX_FD`), each set to
   `SO_LINGER` on with 0 s and closed at once. That path holds neither
   bound. A pod that keeps its own copy of the lingering socket waits
   until it reads the reader's `{1, 0}`, sets its own linger time again
   and closes its copy, so the reader's close is the last one and waits:
   6 of 12 sessions held, `close` took 6.000 s, and in one run the
   thread was still live 20 s after `close` (control without the reset:
   0 of 12). No abort set by the reader can be made safe while the pod
   holds a copy. And every one-byte message could carry 253 descriptors
   to install, set and close in the session's thread: 349 µs per message
   against 40 µs for a plain read, the session thread at 1,880 and
   1,860 ms of CPU in 5 s against the writer's 291 and 242 ms, about 8
   times the writer and 16.7 M messages (about 5,800 s of session CPU)
   before the byte cap. Round 1 had already shown a descriptor nested in
   a passed Unix socket holding its close for 8.45 s on an 8 s linger,
   out of reach of any read.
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
   to end on its own and the socket is removed. With descriptors refused
   (item 4) only a stall of the runner can hold the thread that long; a
   thread left behind keeps its listener and connections until it ends.
9. **Never writes.** Nothing writes or sends on an accepted connection
   (ADR-050 D5); a peer that reads gets nothing, then the end of the
   stream.
10. **Tests.** The port's contract suite runs on the adapter in every
   `cargo test` (`unix_tally_passes_contract`), and so do the edge cases
   of this decision, one test each: the 65th connection, lines kept as
   written, an overlong encoding, an out-of-band byte, a passed
   descriptor refused (also on a connection not yet accepted, and in
   boneli-sys on a connection made at once after `bind`, with the other
   order as its control), a kernel
   without `SO_PASSRIGHTS` refused at `new` and at `open` (a seam
   answers as `ENOPROTOOPT` does), a descriptor that arrives all the same
   marking the record (on a socket pair without the setting), the flood
   past the byte cap, the accept cap (a writer that only connects and
   closes is cut off after 4,161 accepts) and 4,096 lines on a
   connection each (whole), the largest complete record, a stuck reader
   (a `cfg(test)` stall in the read path), a peer that reads, the
   107-byte path, an existing path and the drop. The two unit tests
   `SocketTally` had (`a_failed_read_marks_the_record`,
   `the_backlog_at_close_is_read`) move with it. The adapter's tests send
   what a hostile pod sends through two safe helpers in
   `boneli_sys::init`, `send_out_of_band` and `send_with_descriptor`,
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
- Onboarding needs Linux 6.16 (`SO_PASSRIGHTS`), while the sandbox's
  floor stays 6.1 (ADR-044): a runner on 6.1 to 6.15 runs replicas, the
  gates and `boneli run`, and refuses `boneli onboard` before any build,
  with the kernel named. No descriptor of a pod's reaches the runner
  through the tally. `open_sessions` counts the sessions not yet closed,
  not threads left behind by a stalled runner.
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
- **A read path for kernels without `SO_PASSRIGHTS`** (room for 253
  descriptors, each set to abort on close and closed as read). It would
  keep onboarding on the 6.1 floor, but review run 2 measured both
  bounds broken through it: a pod that resets the linger time between
  the reader's setting and its close held 6 of 12 sessions, and passed
  descriptors cost the session thread about 8 times the writer's CPU
  (item 4). Stopping the session at the first passed descriptor would
  bound the cost to one message but not the hold. Draining passed Unix
  sockets before their close does not reach a nested descriptor either:
  they nest in flight without a depth limit (nine levels measured on
  7.3.6), 253 to a message, and at the process's descriptor limit the
  kernel drops what finds no room, closing it in the reading thread.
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
