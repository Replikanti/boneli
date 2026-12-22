# ADR-112: The onboarding command

- Status: accepted (2026-12-22, with PR 3 of #339: `boneli onboard` built
  the fixture project end to end on the fake Messages API, counted pods
  on `UnixTally` in real pods)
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

### D2. The operator's settings: `[replica.agent]` and `[env_builder]`

Two tables of the configuration file (`docs/cli.md`, "The onboarding
policy") hold what ADR-072 left to the operator: what a replica
configuration an agent wrote may name (D2 there, `LoadPolicy`) and what
one build may spend (D7 there, `BuildBudget`, and the environment job's
limits and pod).

1. **No defaults.** Every key of both tables is required and every
   problem is told at once, each by its key, as for `[debug]`
   (ADR-114 D1). The values decide what an agent may pull and reach and
   what a build may cost; a default would be a choice the operator did
   not make. Without `[replica.agent]` the loader's policy is
   `LoadPolicy::default()`, which refuses every configuration an agent
   wrote, as before. `[env_builder]` without `[replica.agent]` is
   refused: its pod must run a listed image (item 5).
2. **One list, two readers.** `[[replica.agent.images]]` (`image`,
   `digest`) is both the loader's catalogue and the image store's agent
   pins (`SignaturePolicy::with_agent_pins`, ADR-072 D15). The pins are
   made from the entries by the store's own reading of a reference
   (`Reference::parse`, then `select` over `images.registries`), so a pin
   matches every pull the loader lets that entry through: the loader
   compares `image` byte for byte, and the store resolves that same string
   to one registry, repository and digest. The store also admits every
   other spelling of that registry, repository and digest
   (`docker.io/library/node`, `registry-1.docker.io/library/node`): the
   same image. Only the loader compares the string byte for byte. An entry whose
   registry `images.registries` does not list is refused at load, and so
   are two entries that are one pin written two ways (`library/node` and
   `docker.io/library/node` at one digest), which would let the loader
   admit two strings for one pin; the same pair twice is refused too.
   One repository at two digests is two pins. The list must not be
   empty: an empty one refuses every configuration and is a mistake.
3. **Each entry by the format's own rules.** `image` and `digest` are
   checked by `LoadPolicy::new` itself, one entry at a time, so a pair
   the format refuses (a tag, upper-case hexadecimal, 63 digits, another
   algorithm) is refused here with its key, never at the first build.
4. **Egress.** Each `egress` entry is held to the CLI's allowlist rule
   (`host:port`, a name and no address, not GitHub or beneath it, the
   egress proxy's own list, ADR-093 D8) and then to the format's (port
   443, ADR-058 D3), and kept in canonical lower case; an entry twice,
   also in another case, is refused. A problem names the entry's index
   and never echoes its value. An empty list is allowed: such an agent's
   prepare reaches no host.
5. **Bounds.** The nine maxima (`[replica.agent.max_pod]`, the seven
   `PodLimits` fields, and `[replica.agent.max_command]`, `wall_ms` and
   `output_bytes`) are from 1 up: a maximum of 0 admits no
   configuration. `[env_builder]`: `attempts` 1 to 32
   (`MAX_BUILD_ATTEMPTS`), `cost_micro_usd` and `duration_ms` from 1;
   `[env_builder.job]`: `model` by the adapter's rule (`valid_model`),
   `max_turns`, `wall_ms` and `output_bytes` from 1, and one job must fit
   the build: `max_job_cost_micro_usd` at most `cost_micro_usd` and
   `wall_ms` at most `duration_ms`, inclusive, or one job alone could
   overrun the build. `[env_builder.pod]`: `image` and `digest` must be
   an entry of `[[replica.agent.images]]` as written, `user` any uid but
   4294967295 (`(uid_t) -1`), and its seven limits from 1 and held to
   `PodLimits::check` for a pod of one container, so a pod the sandbox
   would refuse is refused at load.
6. **Seen before a build.** `boneli check` logs both tables as read
   (events `replica.agent` and `env_builder`), and the start's
   `images.policy` line names the pins and the mode of D3.

### D3. Only pinned agent images are pulled

ADR-072 D15 made a pin a way to serve an admitted reference from kept
documents; it admits nothing. An agent's reference that no pin names
still went to the registry and passed under any `Required` rule or
exemption that covered it: under the default Docker Official Images
exemption (`docker.io` + `library/`, ADR-032) an agent could pull any
official image at any digest, whatever the operator listed.

`SignaturePolicy::with_pinned_agent_images_only()` adds a mode to D15:
in it, an `Agent` reference that is not exactly a pinned registry,
repository and digest is refused by `OciImageStore::pull` before any
request and before the policy's decision, cold or warm, whatever rule
or exemption covers it. A pinned reference is admitted as before, by a
`Required` rule or an exemption (a pin under `Off` is still refused as
the agent's), and an `Operator` reference is not touched. Without the
mode nothing changes. The CLI turns it on whenever the file has
`[replica.agent]`, so the loader and the store refuse the same images
(#339 AC4: `onboard_policy_refuses_an_unlisted_image` builds both from
one file and pulls an unlisted `library/ruby` with no registry
connection).

A pin the policy would refuse to an agent all the same (no `Required`
rule and no exemption covers it, so every build naming it fails at the
first pull) is refused when the policy is built, at the start, naming
its entry.

### D4. `boneli onboard`, its record, the sweep and `ready_config`

`boneli onboard --config <file> --repository <url> --commit <sha>
[--replica <file>]` runs one `OnboardRepo` build (ADR-072) on the real
adapters of `boneli run` (ADR-106) plus `UnixTally` (D1) on the
process directory, with the loader's policy and the store's pins of D2
and D3 (`docs/cli.md`, "The onboarding").

1. **Flags before anything is made.** `--repository` must pass the git
   adapter's https rule (`Transports::Https`), and the pair must be one a
   `[repository]` holds (`Repository::new` of `boneli-replica-toml`, the
   rule its parse applies): the URL visible ASCII of at most 2,048 bytes,
   the commit 40 lower-case hexadecimal digits, so a commit of 64 digits
   is refused here, before anything is paid (review run 2 of PR 3: the
   adoption had dropped a pair it could not write); a problem names the
   flag, never the value (ADR-093 D2). `--root` and `--ticket` belong to other
   commands and are refused.
2. **Two modes.** Without `--replica` the agent builds: the command needs
   `[agent.claude_code]`, its token file, the `environment` playbook
   (ADR-099) and `[env_builder]` with `[replica.agent]`, and refuses the
   start, naming every missing one, before any port opens. With
   `--replica` the operator's file runs unjudged (`Operator` origin, as
   ADR-072 D3 has it); a `[repository]` in it that names another
   repository or commit than the flags is refused, and the agent's
   environment job is wired as a port that fails if the builder ever
   asks it, so no layer is sealed and no API session opened. In both
   modes the loader's policy carries the flags' repository and commit
   (`LoadPolicy::for_repository`): an agent's proposal whose
   `[repository]` names another URL or commit is refused at the check
   (`repository: names another repository or commit than the one the
   build runs on`, naming neither value), so no trial runs on it; the
   adoption refuses any configuration that names another and writes the
   pair as the `[repository]` of the configuration it gives, so a
   `Ready` configuration names the repository and commit the build ran
   on, whatever the agent wrote. The request the agent reads,
   `/tmp/boneli/request.json`, names the pair (`repository`, `commit`),
   so an honest agent copies it or leaves `[repository]` out; the
   refusal tells it the same. `LoadPolicy::for_repository` takes only a
   pair item 1's rule admits.
3. **Order.** Pull the `[env_builder.pod]` image (`Operator` origin), seal
   the pinned claude binary on it (`prepare_binary`, which checks the pin
   first), open the API egress phase `environment` with
   `api.anthropic.com:443` alone, build the agent, run `OnboardRepo`,
   sweep (item 4), end the API session, release the binary's layer,
   remove the git root (`git-<build>`, named by the build id, which is
   drawn first) and store the record (item 5) last, so that it names
   what stayed. The binary's release and the git root's removal are
   tried a second time when the first fails (`onboard.retried`), as the
   sweep tries a second end of what the builder failed to end; only a
   second failure is left, named in `left` and failing the command (the
   fault test fails each first try once;
   `what_the_host_keeps_is_in_the_record` fails both tries).
4. **The sweep.** The builder ends what it opens on every path and says
   what it could not end (`BuildReport::cleanup`). The command does not
   take its word: decorators on the `Replica`, `Egress` and `Tally` ports
   the builder sees keep every pod, prepared layer and session until the
   port ended it, and after `OnboardRepo::run` returns, however it
   returned, each one still held is ended on the undecorated port, pods
   first. One whose end the builder never tried is a builder bug, logged
   `onboard.left_open`; one whose end still fails is named in the
   record's `left` and logged `onboard.cleanup_failed`. Either fails the
   command (exit 1) whatever the outcome, so a `Ready` that left a pod
   behind is not reported as one. `every_fault_leaves_nothing_open`
   plays the agent's and the operator's build on the in-memory adapters
   once per port call (164 plays) with that call failing and requires
   nothing open after each and nothing left to the sweep; it found no
   leak in the builder, so `BuildEnvironment` is unchanged.
5. **The record** (`format` 1, JSON through `boneli-json`) is stored in
   the evidence store of the build log's root after every build that
   returned an outcome: the build id, the outcome with every field
   (`OverBudget` with its dimension, spent and budget), the adopted
   configuration's reference and origin, passes per suite, the adopted
   checks, the builder's cleanup list, what the sweep found the builder
   had left open (`left_open`), what stayed after its second try
   (`left`: a handle the sweep could not end, the binary's layer, the git
   root), the API session's egress log and the budget. Its parser is
   strict (unknown, missing or repeated keys, another `format`, trailing
   bytes refused) and bounded (16 MiB: the largest field, a failure
   detail of 1 MiB, escaped at up to 6 bytes per byte, plus the rest).
   Standard output
   gets one line (`ok` or `failed`, the build, the outcome's kind and the
   record's reference) and the log names stages, kinds, ids and port
   errors; neither ever holds agent text (a question, a failure detail, a
   declared command), which only the record holds. A log line writes
   every character a terminal acts on as a JSON escape, DEL, the C1
   controls and the bidirectional and separator characters included,
   which JSON itself leaves as they are, so a port error that carries a
   workload's or an agent's bytes shows nothing a terminal would act
   on. A build that ended in an error without an outcome stores no
   record; its build log stays.
   Exit 0 only for `Ready` with the record stored and nothing left.
6. **`ready_config` decides, not the record.** The evidence store also
   holds blobs an agent wrote (transcripts, proposals, egress logs),
   addressed only by hash, so a record read from it cannot prove the
   runner wrote it. A later command takes a replica from a build through
   `boneli_app::ready_config(builds, evidence, build)`, which loads the
   build's own log, replays it (`replay_build`), requires `Done(Ready)`
   and gets the configuration by its reference (`FsStore` re-hashes on
   `get`); origin `Agent` only for an agent's `Ready`. A build without
   `Done`, an unknown id, a log that does not replay, another outcome and
   a missing or corrupted configuration are each their own `ReadyError`,
   and a forged record claiming `Ready` next to a failed build changes
   nothing (`ready_config_reads_only_the_log`). The log alone decides, so
   `ready_config` also gives the configuration of a `Ready` build whose
   command exited 1 for something left open or left behind, or whose
   record was lost: the configuration passed, and the operator reads the
   failure from the exit code, the log and the record when there is one.
7. **Tests.** The stages, the sweep, the record and the exit codes run on
   `boneli-memory` in every `cargo test` (`onboard::tests`,
   `onboard::record::tests`, `wire::onboard::tests`); the command end to
   end on the fake Messages API runs in `oci-acceptance`'s CLI step
   (`onboard::onboard_end_to_end_on_the_fake_api`): the fixture project
   without its `replica.toml` and `hidden/` in a scratch `file://`
   repository, the pinned claude in a real pod proposing the fixture's
   hand configuration, the counted pods on `UnixTally`, then `Ready` with
   origin `Agent`, the record and `ready_config` from the store with the
   build's `[repository]` in it, one API session and nothing left in
   `work`, and then a build of one attempt whose proposal names another
   commit, which ends `exhausted` with one refusal at the check and no
   configuration (60 to 95 s together on the dev host).
   `onboard::onboard_live_on_the_fixture` runs the same build on the
   real Messages API with the operator's token file and environment
   playbook (`sonnet`, 40 turns, 3 attempts, a job at most 2 USD and the
   build at most 6 USD, the caps of `[env_builder]`): by hand only, in
   no workflow (the CLI step skips it), and it holds on `Ready` with
   origin `Agent` and the build's `[repository]`.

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
- An operator who writes `[replica.agent]` decides every image an agent
  can run: the Docker Official Images exemption no longer reaches past
  the list for the agent, and a new image takes an edit of the file
  and a new start. The operator's own references are pulled as before.
- A file with `[replica.agent]` makes every listed image a pin, so after
  each image's first pull a build asks the registry nothing (ADR-072
  D15) and a takedown or a wrong digest goes unnoticed while the image
  is in the store, as D15 says.
- The socket path rule ties the session number to the directory's
  length: a runner whose process directory is longer than 97 bytes has
  fewer than 1,000 sessions per adapter, and one at 102 bytes or more none
  past session 9; `open` says so in its error.
- An operator reads a question or a failure from the stored record, not
  from the terminal or the log (D4 item 5); `docs/cli.md` says how.
- A pod, layer or session the builder leaves behind fails the command
  even on `Ready` (D4 item 4), so a builder bug costs a rerun, never a
  leak that the next build inherits.
- `boneli onboard` needs Linux 6.16 in both modes: the operator's build
  counts its pods too (ADR-072 D12), so it also runs on `UnixTally`.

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

- **Defaults for the settings** (for instance the live acceptance's
  values of `docs/env-builder.md`). They fit the first stack and no other
  repository; a build under limits nobody chose would spend what nobody
  agreed to.
- **Two lists, the loader's catalogue and the pins.** Nothing would keep
  them equal: a catalogue pair without a pin only costs requests, but an
  image pinned and not listed, or the other way round, is a silent
  difference between what the loader and the store admit.
- **Pins without the mode.** The loader refuses an unlisted image in an
  agent's configuration, but an agent's pull reaches the store through
  other paths too (a later port, a bug in the loader); the store's
  refusal is the second wall, and it costs nothing a listed image uses.
- **The record as the trust decision.** One read and no replay, but the
  evidence store also holds bytes an agent wrote, addressed by hash
  only, so a record there proves nothing about who wrote it (D4 item 6).
- **Trusting `BuildReport::cleanup` alone.** It is the builder's own
  account; a bug that forgets a pod forgets to report it too. The
  decorators cost one list per port and see every open.

## Accept when

- `boneli onboard` (PR 3) builds a configuration end to end on the fake
  Messages API with its counted pods on `UnixTally` in real pods, in
  `oci-acceptance`.
- The decisions PRs 2 and 3 add hold as written.

## Record

- 2026-12-22, PR 3 of #339: `onboard::onboard_end_to_end_on_the_fake_api`
  on the dev host (x86_64, Linux 7.3.6) ended `Ready` on the first
  attempt with origin `Agent` in 59.6 s, the fixture's suite at 5 of 5
  passed, the record and `ready_config` read back from the store, one
  API session to `api.anthropic.com:443`, one claude exec and nothing
  left in `work`. The same test runs in `oci-acceptance`'s CLI step on
  both architectures.
- 2026-12-22, after review run 1 of PR 3: the same test with the
  build's `[repository]` checked in the adopted configuration ended
  `Ready` in 90.6 s (59.6 s on the first run), and the second build,
  whose proposal named another commit, ended `exhausted` in 3.7 s with one
  refusal at the check, one claude exec and no configuration.
  `onboard::onboard_live_on_the_fixture`, on the real API, is the
  by-hand run of #339's acceptance criterion 5.
- 2026-12-22, #339's acceptance criterion 5, by hand on the dev host
  (x86_64, Linux 7.3.6, Yama 1): `onboard::onboard_live_on_the_fixture`
  on the real API at the PR's head ended `Ready` on the first attempt
  with origin `Agent` and the build's `[repository]`, 0 refused
  attempts, the fixture's suite at 5 of 5 passed, held, 73,596 µUSD for
  223.7 s of build and 448.6 s in all. Three earlier runs did not end
  `Ready`: one stopped at the test's own playbook setup before any
  request, and two ended `question` after two attempts each refused at
  the check (157,450 and 103,038 µUSD), the second naming
  `data.max_live_copies` and `service[0].start`. The private env-builder
  playbook still taught a server started by its own command and two
  live copies, which ADR-097 and the fix gate's minimum of 3 refuse; it
  was brought up to date before the passing run. No playbook text is
  part of this repository.
