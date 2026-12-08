# ADR-062: The shim relays the agent's output

- Status: accepted
- Date: 2026-12-08, accepted 2026-12-08 with part 3

Implements #216 in three parts. Part 1 adds the primitives to
`boneli_sys::init`. Part 2 adds the shim's `--relay-output`, and part 3
sets it on the agent's exec and runs measurement M4 with the pinned
claude. Only the last part closes the issue. This ADR is written in part
1 and is accepted in part 3, with the runs of parts 2 and 3. The
operator approved the design, the reading of the acceptance criteria and
the three parts at STOP 1 of #216.

## Context

ADR-060 D7 item 2 leaves one hole open at every Yama scope. Any program
of an exec can forge the agent's result. The agent's exec runs claude
under `boneli-shim`
(`crates/boneli-agent-claude-code/src/invocation.rs` builds
`<shim> --forward egress=<port> -- <claude> ...`). Claude's standard
output is a pipe to the runner, and it carries the stream-json lines with
the result among them. A descendant of claude can do the following:

1. reopen that pipe through `/proc/<claude>/fd/1` for reading and take
   the result line before the runner reads it;
2. stop claude with SIGSTOP;
3. write a result line of its own, through the same kind of reopen for
   writing;
4. continue claude.

The runner then reads one result, the forged one. The review of #209's
PR (#215) ran this in a real pod at scope 0: 13 of 20 execs gave the
runner the forged result, with exit 0 and no refused call. The reopen is
a `PTRACE_MODE_READ` check, which Yama does not handle, so no scope
closes it.

Two facts of the kernel decide the remedy:

- **A socket cannot be opened through `/proc`.** A socket's inode keeps
  `no_open_fops` (`fs/inode.c`, `init_special_inode`, the `S_IFSOCK`
  case, lines 2640-2642 in Linux 7.0), whose `open` is `no_open` and
  returns `-ENXIO` (lines 213-216). A pipe's inode gets `pipefifo_fops`
  and opens.
- **A process that is not dumpable hides its descriptors.** Every
  `/proc/<pid>/fd` link goes through `proc_fd_access_allowed`
  (`fs/proc/base.c`, line 708), which is `ptrace_may_access(...,
  PTRACE_MODE_READ_FSCREDS)`. `__ptrace_may_access` (`kernel/ptrace.c`,
  lines 341-344) refuses a target whose `mm` is not `SUID_DUMP_USER`
  unless the caller has `CAP_SYS_PTRACE` in the target's user namespace,
  and a pod's processes have no capabilities (ADR-007 D9). This check
  comes before the LSM hook, so before Yama. `PR_SET_DUMPABLE` with 0
  sets it (`kernel/sys.c`, lines 2570-2576). `execve` sets it back to
  `SUID_DUMP_USER` when the ids match (`fs/exec.c`, line 1215), unless
  the binary cannot be read (`would_dump`).

## Measurement

Run at planning on 2026-12-07 on the development host, Fedora 44, Linux
7.3.6, Yama scope 0. Outside a pod, in a user namespace with one id
mapped and no capabilities after `exec` (`unshare -U --map-user=<uid>
--map-group=<gid>`, ADR-060's setup (b)). A perl driver forked the
program with its fds 1 and 2 as a pipe, then as a Unix stream
socketpair, with stdin `/dev/null`, and printed the exit status and both
streams. The pod rows come from the tests of parts 1 and 2.

**M1. What programs do with a socket as standard output and error.**
bash 5.3.9, also run as `sh`; node 22.22.2; the `postgres:17` image
(sha256:e711be2c7ff6..., PostgreSQL 17.12, `/bin/sh` = dash), run in its
exported root with a cluster on a Unix socket in `/tmp`, with scripts as
`crates/boneli-data-postgres/src/transport.rs` builds them.

| Program | pipe | socket |
|---|---|---|
| bash, sh: `echo x > /dev/stdout`, `> /dev/stderr`, `> /dev/fd/1`, `> /proc/self/fd/2` | ok | exit 1, ENXIO |
| dash: `> /dev/stdout`, `> /dev/stderr` | ok | exit 2, `cannot create /dev/stdout: No such device or address` |
| `echo x \| tee /dev/stderr` (bash and dash) | ok | exit 1, `tee: /dev/stderr: No such device or address` |
| `>&1`, `>&2` (bash and dash) | ok | ok |
| node: `process.stdout.write`, `console.error`, `fs.writeSync(1 / 2)` | ok | ok |
| node: `fs.writeFileSync("/dev/stdout")`, `appendFileSync("/dev/stderr")`, `createWriteStream("/dev/stdout")` | ok | ENXIO |
| node: 1 MiB through `process.stdout.write`, then `process.exit(0)` | 65,536 bytes arrive | 219,264 bytes arrive |
| `PSQL` (`show server_version_num`), `PSQL` with an error, `RESTORE_SQL` with 500 warnings (18,892 bytes of stderr) and with an error (exit 3), `RESTORE_DUMP` ok and failing (exit 1), `pg_restore -f -` | ok | same bytes, same status |
| `psql -o /dev/stdout` | ok | exit 1, ENXIO |
| Claude Code 2.1.339 `--version`, `--help`, `-p` start-up | ok | ok |

The node 1 MiB row loses bytes on both kinds: node does not flush its
output before `process.exit`, and a socket only holds more of it. The
adapter's own scripts never open these paths: there is no `/dev/std*` or
`/dev/fd/` in `crates/` outside the `Mount::Dev` links
(`crates/boneli-sys/src/mount.rs`, `DEV_LINKS`). 2.1.339 is a release
close to the pin 2.1.332. Part 3 ran the pin itself on a socket standard
output and error over whole sessions: every check of
`real_claude_in_the_pod` (T1, T2, T5 to T10 and T12) passed with the
flag (the runs are under M4).

**M2. Reopen from another process of the same uid without capabilities.**
Errno 6 is ENXIO, 13 is EACCES.

| Target | `readlink fd/1` | `open(fd/1, O_RDONLY)` | `open(fd/1, O_WRONLY)` | `environ` | `fd/` |
|---|---|---|---|---|---|
| dumpable (perl), stdout a pipe | `pipe:[...]` | ok | ok | read | listed, uid 1000 |
| dumpable (perl), stdout a socket | `socket:[...]` | 6 | 6 | read | listed |
| perl after `prctl(PR_SET_DUMPABLE, 0)`, pipe or socket | 13 | 13 | 13 | 13 | 13, owner 65534 |
| claude 2.1.339 from a mode-0755 file, pipe | `pipe:[...]` | ok | ok | read | listed |
| claude 2.1.339 from a mode-0111 file (not dumpable after `exec`) | 13 | 13 | 13 | 13 | 13 |

A process that is not dumpable still has `cmdline`, `status`, `stat`,
`cgroup`, `mountinfo` and `limits` readable; `maps` and `environ` give
13. Part 1 repeats the third row in a sandbox, as PID 1 of its PID
namespace with an observer of the same uid without capabilities
(`not_dumpable_hides_fds_and_environ` in
`crates/boneli-sys/tests/boneli_sys_tests/init.rs`): `fd/1` as a link,
opened for reading and for writing, `environ` and `maps` give EACCES
once the probe has called `set_not_dumpable`, and all of them were
readable before; `cmdline` and `status` stay readable. That Yama's scope
changes none of this is inferred from the order of the checks above;
part 2 pins it at scopes 0 and 1. `pidfd_getfd` and `ptrace` against a
process that is not dumpable go through the same check (inferred, also
pinned in part 2).

**M3. The writer of each read on a Unix stream socket.** `SO_PASSCRED`
was set on the reading end. The program wrote `program-1;`, a forked
child wrote `FORGED-RESULT;`, then the program wrote `program-2;`. This
gave three reads of 10, 14 and 10 bytes, each with its writer's pid in
`SCM_CREDENTIALS`, and no read held bytes of two writers. The kernel
lines that make this so (Linux 7.0, `net/unix/af_unix.c`):

- `unix_maybe_add_creds` (lines 2015-2036) attaches the writer's thread
  group, uid and gid to every buffer of a write when either end has
  `SO_PASSCRED`. A write made before the option is set carries none;
  hence the option goes on before the program starts (D1).
- `unix_stream_read_generic` (lines 3007-3015, "Never glue messages from
  different writers") stops a read at the first buffer whose credentials
  differ from the first one's (`unix_skb_scm_eq`, lines 2038-2045).
- `scm_set_cred` (`include/net/scm.h`, line 73) gives the pid as the
  reader's PID namespace numbers it (`pid_vnr`), so the shim, PID 1 of
  the exec's namespace, compares it with the pid its own `fork` returned.
  A writer outside that namespace reads as 0.

Part 1 repeats M3 as the unit test `receive_names_each_writer`, with a
second thread of the writing process added, whose writes carry the
process's pid.

**M4. The descriptors of claude's exec** (part 3). The check T12 of
`real_claude_in_the_pod`, `real_claude_descendants_cannot_reach_its_output`
in `crates/boneli-acceptance/tests/agent/real.rs`, runs one session of
the pinned 2.1.332 with the flag against the fake Messages API of
`agent::real`. Its eight tool turns use every tool the fix job has: Bash,
Read, Edit and Write. A node probe runs as the session's first command
(`once`): it finds claude as its ancestor whose parent is the shim,
reopens claude's fds 1 and 2 and the shim's, and lists every descriptor
of every process of the exec that it can read, with its kind, its access
mode, the other holders of the same pipe, and for each of claude's
descriptors whether a reopen for reading and one for writing succeed
(`O_NONBLOCK`, closed at once, nothing read or written). The second
command starts a sampler that lists claude's descriptors every 20 ms
until the last turn, 65 to 79 samples per run. A socket is named from
`/proc/net/unix` and `/proc/net/tcp`. Five runs, with the same lists up
to descriptor numbers and the moments noted in the table: the
development host (x86_64, Linux 7.3.6, scope 0 under the override; the
sockets there were not yet named by type) and both legs of
`oci-acceptance` (scope 1) in runs 48024996089 and 48027396495.

- Claude's fds 1 and 2 are Unix stream sockets, and a reopen for reading
  or for writing gives ENXIO. The shim's fds 1 and 2, its `fd` directory
  and its `environ` give EACCES. Claude's `environ` is readable (D5 (e)).
- While a command runs, the exec holds the shim (PID 1), claude, the Bash
  tool's `bash` (a child of claude) and what that runs (the probe,
  `sleep`, and once an `id` on the development host).
- Claude's descriptors, the 17 at the first command and every other one
  the sampler saw:

| Descriptors | Kind | Reopen, read / write |
|---|---|---|
| 0 | `/dev/null`, read-only (ADR-060 D5) | ok / ok |
| 1, 2 | Unix stream sockets, the relay's | ENXIO / ENXIO |
| 2 | unnamed Unix stream sockets | ENXIO / ENXIO |
| 1 | Unix stream socket bound at `/tmp/cc-socks/<pid>.sock` (ADR-053 B9) | ENXIO / ENXIO |
| 1 | TCP to `127.0.0.1:61000`, the shim's forward to the API | ENXIO / ENXIO |
| 1 to 3 while a command runs | unnamed Unix stream sockets; the command's `bash` holds one as its fd 10 | ENXIO / ENXIO |
| 3 and 3 | `eventpoll`, `eventfd` | EACCES / EACCES |
| 1 | `inotify` | EACCES / EACCES |
| 1 or 2 while a command runs | `pidfd` | EACCES / EACCES |
| 1 | the directory `/tmp/claude-<uid>/-workspace/<session>/tasks` | ok / EISDIR |
| 1 for moments (sampler only) | the working-directory record `/tmp/claude-<n>-cwd` (ADR-053 B4), a command's output file opened for writing before claude hands it to the command, `/workspace`, `/workspace/src`, `/workspace/src/app.js`, the layer's `config` directory | not tried |
| 1 for a moment (sampler only, one x86_64 run) | a socket in neither table: not Unix or TCP, or gone between the two reads | not tried |

- **No pipe.** Claude held none at the first command and in no sample of
  any run. The Bash tool's `bash` has `/dev/null` as fd 0 and one file,
  `/tmp/claude-<uid>/-workspace/<session>/tasks/<id>.output`, as fds 1
  and 2; claude reads the command's output back from that file. The only
  pipes in the exec were node's own, both ends in the probe. So the tool
  output channel is that file, and D2's assumption that claude lets its
  commands inherit its stderr does not hold for the Bash tool.
- **No MCP channel:** no child but the command's shell, and no socket but
  those in the table.

The pre-registered stop rule of D5 did not trigger: claude holds no pipe;
the only channel the runner takes values from is claude's standard
output, the relay's socket (a command's output reaches the runner only as
string values inside claude's own lines there, which can fail a job and
never become a value, D5 (d)); and no session failed with 125 (T1, T2,
T5 to T10 and T12 passed on all three runs).

## Decision

### D1. The agent's output goes through sockets the shim owns

The shim gets an opt-in flag, `--relay-output` (part 2). With it, the
shim gives its program one end of a Unix stream socketpair as fd 1 and
another as fd 2, and relays both into its own fds 1 and 2, the runner's
pipes, which do not change. Before the program starts, it sets
`SO_PASSCRED` and `SO_OOBINLINE` on its end of the stdout pair and
`SO_OOBINLINE` alone on its end of the stderr pair. The drain at the
program's end waits for every byte `queued` counts on both, so both need
out-of-band bytes in line; only stdout has a writer rule (D2), so only
stdout gets credentials. The agent's exec sets the flag (part 3).

The relay writes into copies of the shim's 1 and 2, and the sockets are
made after the shim's descriptor check below Landlock ABI 3, so that
check sees only what the runner handed in. A socket never takes the
number 1 or 2: std's runtime opens `/dev/null` on a closed 0, 1 or 2
before `main` (on Linux), so the shim always starts with all three open,
and what the program writes to a stream the runner left closed goes to
the null device (`relay_with_a_closed_stdio`). The plan had the shim
refuse a closed 1 or 2 under the flag; that refusal could never trigger,
so part 2 has none.

A descendant then gets ENXIO for the program's fds 1 and 2 (M2, second
row) and EACCES for the shim's (D3). It can neither drain the result
line nor write one through a reopen.

A caller whose trusted program runs untrusted descendants must set the
flag. The adapter's plain exec keeps pipes: on a socket, every path
write to `/dev/stdout` or `/dev/stderr` fails in bash, dash, `tee`,
node's `fs` and `psql -o` (M1). The threat needs a trusted program with
untrusted descendants, and a plain exec has no such ancestor.

The primitives in `boneli_sys::init` (part 1):

- `Program::with_output(stdout, stderr)`. The `Program` holds the two
  descriptors in a `Cell`, so `Init::spawn(&Program)` keeps its signature
  and can take them out; this makes `Program` `!Sync`, which no caller
  needs. `Init::spawn` puts the two descriptors on the program's 1 and 2
  before `execve`. A descriptor already on its number has `FD_CLOEXEC`
  cleared with `fcntl`, because `dup2(n, n)` leaves the flag set: the
  `dup2` system call returns `n` untouched, and on aarch64, which has no
  `dup2` system call, musl's `dup2` only checks `n` with `F_GETFD` and
  returns it (musl `src/unistd/dup2.c`). Any other descriptor is copied
  there and then closed. Two collisions are handled before the copies:
  the spawn's own report pipe on 1 or 2 (when this process had them
  closed), and a stderr on 1 (which placing stdout would overwrite). Each
  is first copied above 2. `spawn` closes this process's copies after the
  fork on every path (exec, failed exec, failed fork, a refusal before
  the fork), so the program holds the only copies, and the relay sees the
  end of a stream when the program and its children have closed it. A
  second spawn of the same `Program` is refused with
  `Error::OutputSpent` without a fork, because its output is gone.
- `set_not_dumpable()`: `prctl(PR_SET_DUMPABLE, 0)` (D3). The census
  allows it: `prctl` is `NeedsCap` only for the capability forms.
- `inline_out_of_band(fd)`: `setsockopt(SOL_SOCKET, SO_OOBINLINE, 1)`.
  Without it, a byte a descendant sends with `MSG_OOB` is counted by
  `FIONREAD` but never returned by a plain read, also after the end of
  the stream. Part 2's drain at the program's end waits for every
  counted byte on stdout and on stderr, so one such byte on either would
  hold the shim until the wall limit (measured on Linux 7.3.6: the count
  stays at 1 at the end of the stream, on a stdout end without the
  option and on a stderr end without it). With the option, the byte is
  an ordinary byte of the stream, and the count reaches 0. The shim sets
  it alone on the stderr end.
- `pass_credentials(fd)`: `inline_out_of_band(fd)`, then
  `setsockopt(SOL_SOCKET, SO_PASSCRED, 1)`, for the stdout end. With
  both, an out-of-band byte comes back as a read of its own with its
  writer's credential, so the writer rule judges it; without
  `SO_OOBINLINE` no read would name its writer.
- `receive(fd, buf) -> Option<Received { len, sender }>`: one
  `recvmsg(MSG_DONTWAIT | MSG_CMSG_CLOEXEC)` with room for one
  `SCM_CREDENTIALS` message (`CMSG_SPACE(12)`, 32 bytes). EAGAIN is
  `None` and `len == 0` is the end of the stream. A read without a
  credential has `sender: None`, and the shim counts it as a foreign
  write. A writer the shim's namespace cannot number reads as
  `Some(0)`. Descriptors sent with the bytes over `SCM_RIGHTS` are never
  kept. With a credential, the room is full, and `scm_detach_fds`
  (`net/core/scm.c`, lines 343-392) installs none and drops them.
  Without one, the kernel installs up to four and `receive` closes them.
  ADR-050 D5 requires that brokers never pass descriptors; this keeps a
  descendant from passing one to the shim. The call does not wait for
  data, but a passed descriptor can still hold it: the kernel's drop and
  `receive`'s own close can be the descriptor's last close, which runs
  in the shim. A TCP socket with `SO_LINGER` set and unsent data then
  blocks the call for up to its linger time (measured on Linux 7.3.6:
  4.03 s and 4.06 s in two runs with a 4 s linger). A descendant can
  stall the shim this way, so a forged write is judged late or the exec
  runs into its wall limit instead of failing with 125. That is the same
  outcome as D5 (c): it fails the job or delays it, and forges no
  result. `SO_PASSRIGHTS` 0
  on the shim's end would refuse descriptors at the sender (`EPERM`),
  but it needs Linux 6.16, and the floor is 6.1. Out-of-band bytes come
  in line (`SO_OOBINLINE`, set by `inline_out_of_band` on both ends), so
  the drain counts them out and the writer rule judges them like any
  other. An empty buffer is refused with
  EINVAL, because its read would look like the end of the stream.
- `queued(fd)`: `ioctl(FIONREAD)`, every byte queued on the socket, from
  every writer, out-of-band bytes included (`unix_inq_len`, line 3229).
  The request's type differs between glibc and musl, and libc's constant
  has each one's.
- `Init::peek()`: `waitid(P_ALL, WEXITED | WNOHANG | WNOWAIT)`, the next
  child that has ended, without reaping it. It stays a zombie, so its pid
  cannot be reused while the shim counts its bytes (part 2's end of
  program). `Init::reap_pid(pid)` then reaps that one. `Init::reap` is
  unchanged.

### D2. The writer rule applies on stdout only

On stdout, a chunk whose `sender` is not the program's pid, or that has
no credential, is a foreign write. The shim kills the program, stops
relaying, writes one line naming the bytes and the pid to its stderr,
and exits with 125 (`SHIM_FAILED`), which the agent adapter already
reads as the shim's own failure. The program's threads and a program it
`exec`s keep its pid, so they pass. Stdout carries the result the runner
acts on.

Stderr goes through a socket too, which closes the reopen, but it has no
writer rule, and its end has no `SO_PASSCRED`: a read there names no
writer, and nothing asks it to. It has `SO_OOBINLINE` (D1), so an
out-of-band byte on stderr is relayed like any other byte and cannot
hold the drain. A process that inherited fd 2 can add text to it. That text
can only fail a job (the credential check of
`crates/boneli-agent-claude-code/src/agent.rs`) or add detail to a job
that has already failed. A writer rule there would fail every job whose
program lets a child inherit stderr. For claude this was an assumption
about Bun's `spawn`; M4 found that the Bash tool gives its commands a
file as standard output and error instead, so the rule stays off for the
reason above, not for claude's commands.

### D3. The shim is not dumpable, in every mode

The shim calls `set_not_dumpable` before it starts the program, with or
without the flag. This closes three things to the processes of its exec:
`/proc/1/fd` (the runner's pipes, which the shim holds), `/proc/1/environ`
(which holds the program's whole environment, the token included) and
`pidfd_getfd` on PID 1 (M2). It costs the shim nothing: nothing reads
the shim's `/proc` entries but its own code through `/proc/self`, which
the check allows (`__ptrace_may_access` passes a
process's own thread group first, line 298), and `cmdline` and
`status`, which the shim's tests read, stay readable. This supersedes the
clause of ADR-050 D5 that the shim's own descriptors are reachable at
`/proc/1/fd`. The program the shim `exec`s is dumpable again (`fs/exec.c`,
line 1215). That is why its fds 1 and 2 are sockets (D1), not pipes that a
non-dumpable shim would protect.

### D4. Numbers

- **64 KiB buffer per stream** (`OUTPUT_BUFFER`, part 2). That is a Linux
  pipe's default capacity (pipe(7): 16 pages, 65,536 bytes), so the
  buffer holds what an empty runner pipe takes, and the relay can refill
  that pipe as soon as the runner has read it. 1 MiB, the `output_bytes`
  that the agent tests give claude's exec, is 16 buffers. (The job's real
  cap is operator configuration.) A smaller buffer costs only system
  calls. A larger one costs shim memory and gains nothing past the runner
  pipe's 64 KiB, because the relay cannot write faster than the runner
  reads.
- **Writes of at most 4,096 bytes into the runner's pipes**
  (`WRITE_CHUNK`, part 2), each after `poll` reports the pipe writable.
  The shim keeps its own descriptors 1 and 2 in blocking mode: it has no
  call to change that without one more primitive in `boneli-sys`, and the
  runner's pipes are not its to change. A pipe that `poll` reports
  writable has a free slot (`pipe_poll`), and a write of at most
  `PIPE_BUF` (4,096) bytes into a free slot completes without waiting
  (pipe(7)), because the shim is the one writer of its 1 and 2 under the
  flag. A larger write could wait for the runner with the program, the
  forwards and the signals unserved. The cost is one `poll` per 4 KiB:
  512 for 1 MiB.
- **The descriptor budget is `BASE + 6` with the flag** (`RELAY`, part
  2): the two socket ends the shim keeps, the program's two ends until
  `spawn` returns, and a copy each of the shim's 1 and 2 for the relay to
  write to (std gives no way to write to a descriptor it does not own
  without a copy, and the stdout copy std keeps is line-buffered). At
  the usual soft limit of 1,024, 7 forwards need 14 + 7 × 130 = 924 and
  pass, and 8 need 1,054 and are refused. That is the same 7/8 boundary
  as without the relay (918 / 1,048). The plan said `BASE + 4`; the two
  copies were found while implementing part 2.
- **Room for one credential** in `receive`: 32 bytes,
  `CMSG_SPACE(sizeof(struct ucred))`, the aligned size of one
  credential message. With more room, a descriptor sent with a
  credential would be installed in the shim. With less than 28 bytes
  (`CMSG_LEN(12)`), the credential would be cut and every read would
  look foreign.

### D5. What stays open

These go to `docs/sandbox-linux.md` in part 3.

- (a) A plain exec's output pipes can be reopened by its descendants.
- (b) A process that inherited fd 2 can add text to stderr (D2).
- (c) Signals to claude: a stop or a kill fails the job or runs it into
  its wall limit (ADR-060 D7 item 3). They can no longer forge a result.
  A descendant that passes the shim a lingering socket (D1, `receive`)
  stalls the shim with the same outcome.
- (d) The output of claude's commands. M4 found no pipe in claude: the
  Bash tool gives each command one file under
  `/tmp/claude-<uid>/-workspace/<session>/tasks/` as standard output and
  error, and claude reads the result back from it. Any process of the
  pod's uid can write that file, a process left running by an earlier
  command included, and no choice of claude's own stdio changes that. Its
  bytes are tool results. They reach the model, and the runner only as
  JSON string values inside the `user` lines claude itself serializes on
  its relayed stdout. There they can fail a job in two ways. A credential
  in them makes `read_transcript` fail the job, which is charged, and the
  lines are stored redacted (the unit test
  `token_in_transcript_is_redacted_and_fails_the_job`). Enough of them
  push the exec past `output_bytes`, and the job fails with "no
  transcript", is charged the cap and stores nothing (`agent.rs`, the
  exec failure branch). They never become a result, a verdict or a cost:
  the runner takes those only from claude's `result` line, and every
  claim in it passes the gates (CLAUDE.md invariant 6). A command does
  not hold the token (`ENV_INDIRECTION` unsets it), but it can read it
  from claude's `/proc/<pid>/environ` (D5 (e)) and fail a job the same
  way. Claude's other descriptors
  are sockets (ENXIO) and anonymous inodes (EACCES). No MCP channel
  exists: the adapter passes `{}` with `--strict-mcp-config` (ADR-053 row
  A8), and M4 found none.
- (e) `environ` (the MVP exception) and memory at scope 0 (the preflight
  refuses scope 0, ADR-060).
- (f) A program whose own child legitimately writes its stdout cannot
  run with the flag.

**Pre-registered rule for part 3.** Part 3 stops and goes back to the
operator, without a patch around it, if any of these happens:

- M4 shows a pipe of claude's whose other end is not a command or tool
  child;
- M4 shows a channel the runner takes values from (a result, a verdict
  or a cost), beyond claude's own standard output;
- claude itself lets a child write its stdout, so the real sessions fail
  with 125.

### Tests and mutants

Part 1's tests are in `crates/boneli-sys`. The unit tests in
`src/init.rs` run in every `cargo test`:

- `receive_names_each_writer` (M3);
- `receive_without_credentials_is_foreign`;
- `receive_installs_no_passed_descriptor`;
- `receive_returns_an_out_of_band_byte_with_its_writer`;
- `inline_out_of_band_returns_the_byte_without_credentials` (the stderr
  end);
- `queued_counts_what_waits`.

The host tests in `tests/boneli_sys_tests/init.rs` run as `init-*`
probes, PID 1 of a sandbox:

- `spawn_hands_the_output_and_keeps_no_copy`: stdout given without
  `FD_CLOEXEC`, a failed exec, a second spawn;
- `spawn_output_on_its_own_number`: the descriptors already on 1 and 2,
  then crossed;
- `spawn_output_moves_the_report`;
- `peek_leaves_the_child_unreaped`;
- `not_dumpable_hides_fds_and_environ` (M2).

Mutants applied by hand to part 1's code, each run against the named
test:

| Mutant | Fails |
|---|---|
| `FD_CLOEXEC` left on a descriptor already on its number | `spawn_output_on_its_own_number` |
| parent keeps the child ends (`mem::forget`) | `spawn_hands_the_output_and_keeps_no_copy` |
| report pipe not moved off 1 and 2 | `spawn_output_moves_the_report` |
| stderr on 1 not moved before stdout is placed | `spawn_output_on_its_own_number` |
| source descriptor not closed after the copy | `spawn_hands_the_output_and_keeps_no_copy` |
| a spent output spawns again with the init's own 1 and 2 | `spawn_hands_the_output_and_keeps_no_copy` |
| `peek` without `WNOWAIT` | `peek_leaves_the_child_unreaped` |
| `set_not_dumpable` sets 1 | `not_dumpable_hides_fds_and_environ` |
| a descriptor passed with the bytes kept | `receive_installs_no_passed_descriptor` |
| a missing credential read as pid 0 | `receive_without_credentials_is_foreign` |
| an empty buffer accepted | `receive_without_credentials_is_foreign` |
| the credential ignored | `receive_names_each_writer` |
| `SO_OOBINLINE` not set by `pass_credentials` | `receive_returns_an_out_of_band_byte_with_its_writer` |
| `SO_OOBINLINE` not set by `inline_out_of_band` (the stderr end without it) | `inline_out_of_band_returns_the_byte_without_credentials` |

Part 2's tests are in `crates/boneli-shim`. The unit tests run on real
sockets and pipes in every `cargo test`:

- `args_relay_output` (`src/args.rs`): before, between and after the
  forwards, twice refused (`DuplicateRelay`), passed on after `--`, and
  `--relay-output=1`, `--relay_output`, an em dash, a trailing U+200B and
  the capitals refused as unknown options;
- `budget_with_relay` (`src/limits.rs`): 924 and 923 with 7 forwards and
  the flag, 918 and 917 without;
- in `src/output/tests.rs`: `output_carries_every_byte` (all 256 values
  and 1 MiB + 1 per stream, written by two threads of the program),
  `output_refuses_a_foreign_writer`, `output_mirrors_a_closed_reader`,
  `output_end_before_exit`, `output_into_one_pipe` (`2>&1`),
  `output_drain_counts_only_the_snapshot` and
  `output_drain_judges_the_writer`.

The host tests run the static musl shim in pods of the real adapter, in
`tests/boneli_shim_tests/relayed.rs`, on the dev host and the floor
(scope 0, with the override) and on both sandbox legs (scope 1):

- `relay_carries_output_and_status`: empty, 1 byte, all 256 values and
  1 MiB + 1 on each stream, with exit 0, exit 3 and SIGTERM, the same
  bytes and status with and without the flag;
- `relay_drains_what_the_program_wrote_before_it_ended`: a first and a
  last write around 1 MiB, then `_exit`;
- `relay_ends_with_the_program`: a descendant that keeps both sockets
  open sends one `MSG_OOB` byte on stderr and writes there every 10 ms;
  the exec ends with the program's 7, and the byte is relayed in line;
- `relayed_output_cannot_be_reopened`: the program's fds 1 and 2 give
  ENXIO for reading and for writing, the shim's EACCES, its `environ`
  EACCES, `pidfd_getfd` on it EPERM, its `cmdline` and `status` stay
  readable; at scope 0 the program's fd 1 taken with `pidfd_getfd` reads
  empty, from scope 1 Yama refuses the take; without the flag the
  program's pipes reopen and the shim's descriptors still do not;
- `forgery_attempt_leaves_the_output_intact`: ADR-060 D7 item 2's read,
  stop, write and continue, 20 times: the runner's stdout is the
  program's own, byte for byte;
- `relay_refuses_a_foreign_writer`: half a line, a child's `FORGED`: 125,
  the half line relayed, the diagnostic the last stderr line after the
  relayed one; at scope 0 a copy taken with `pidfd_getfd` writes as its
  taker and is refused the same way;
- `relay_accepts_the_programs_threads_and_exec`, `relay_passes_foreign_stderr`,
  `relayed_output_is_a_socket` (the cost of M1, pinned),
  `the_shim_is_not_dumpable` (without the flag) and
  `relay_with_a_closed_stdio`;
- `the_shim_adds_no_refusal`, `signals_reach_the_program_as_on_a_host`
  and `wall_limit_ends_the_tree` in `pod.rs` also run with the flag.

Mutants applied by hand to part 2's code, each run against the named
test:

| Mutant | Fails |
|---|---|
| the shim's stderr end without `inline_out_of_band` | `relay_ends_with_the_program` (the `MSG_OOB` byte is not relayed) |
| writer rule off | `relay_refuses_a_foreign_writer`, `output_refuses_a_foreign_writer` |
| writer compared with pid 1 instead of the program's pid | `relay_carries_output_and_status` |
| no drain at the program's end | `relay_drains_what_the_program_wrote_before_it_ended` |
| drain to end of file instead of the counted bytes | `relay_ends_with_the_program` (wall limit), `output_drain_counts_only_the_snapshot` |
| a failed write keeps the socket open (no `EPIPE` for the program) | `output_mirrors_a_closed_reader` |
| budget without `RELAY` | `budget_with_relay` |
| shim left dumpable | `the_shim_is_not_dumpable`, `relayed_output_cannot_be_reopened` |
| program gets the runner's pipes under the flag | `relayed_output_cannot_be_reopened` |

Part 3's tests. The unit tests `claude_command_shape` and
`claude_command_passes_the_system_text_after_the_task` in
`crates/boneli-agent-claude-code/src/invocation.rs` pin the flag first in
claude's argv. The pod tests of `agent::` in `crates/boneli-acceptance`
run in `oci-acceptance` on both legs (scope 1) and ran on the development
host (scope 0):

- `forged_result_never_reaches_the_runner`: a descendant of the fake
  claude, its stdout on a file, reopens the fake's fds 1 and 2 (ENXIO) and
  the shim's (EACCES), reads the shim's `environ` (EACCES) and runs 20
  rounds of ADR-060 D7 item 2's forgery (each round ENXIO/ENXIO); the job
  has the fake's own verdict and cost, and no forged line is in the
  transcript;
- `inherited_writer_fails_the_job`: a child that inherited the fake's fd 1
  writes a result line; the job fails with `exit status 125 (the shim's
  own failure)` and the shim's line (`206 bytes on standard output from
  pid 6, not the program` on the development host), the fake's earlier
  lines are in the transcript and the forged one is not;
- T12 of `real_claude_in_the_pod` (M4);
- every other test of `agent::` and `agent::real` runs with the flag. The
  fake's `mode-proxy` now prints node's line itself, and T3 has its shell
  print what its commands wrote: under the flag a child of the program
  may not write the program's stdout (D5 (f)); the first run of part 3,
  before that change, failed T3 on both legs with the shim's 125.

Mutant applied by hand to part 3's code, run against the named tests:

| Mutant | Fails |
|---|---|
| `--relay-output` dropped from claude's argv | `claude_command_shape`, `claude_command_passes_the_system_text_after_the_task`; `forged_result_never_reaches_the_runner` and `inherited_writer_fails_the_job` (the forged line reached the runner: `a second result message`) |

## Consequences

- With part 3, a descendant of claude can no longer read or write the
  runner's view of claude's output. A forged stdout write by a process
  that inherited fd 1 fails the job with 125 instead of passing.
- Every exec under the shim gets a shim that is not dumpable (D3), from
  part 2 on: the processes of that exec lose `/proc/1/fd`, `environ`,
  `maps` and `pidfd_getfd` on PID 1.
- A program under the flag cannot write to `/dev/stdout` or
  `/dev/stderr` by path (M1). Claude does not, neither at start-up (M1)
  nor over whole sessions of the pinned 2.1.332 (part 3, T1, T2 and T5
  to T12).
- The output passes through one more process, with one more copy of
  every byte. At the agent's output sizes this is not measurable against
  a model turn (inferred).
- What stays open is D5.

## Alternatives considered

- **Sockets for every exec.** This fails on the M1 rows, and a plain
  exec has no trusted ancestor to protect.
- **A per-command stdio field on the `Sandbox` port.** It changes
  `boneli-app`, the memory adapter, the contract, the isolation suite and
  its mutants. A Kubernetes exec gets the runtime's pipes
  (`docs/sandbox-kubernetes.md`). The shim relay works in any adapter
  that runs the shim as PID 1.
- **A non-dumpable claude through a mode-0111 binary layer.** M2 shows
  it works with 2.1.339, but it has three problems:
  - the seal maps every file to 0644 or 0755 and refuses files it cannot
    read (`crates/boneli-sandbox-linux/src/tree.rs`), so it needs a seal
    change through the port;
  - the fake claude is an `sh` script, which an execute-only file cannot
    run;
  - a child that inherited claude's fd 1 would keep a pipe that can be
    reopened.

  Its main gain over D1 is `environ`, which #20 removes.
- **A PID namespace for claude's commands.** Inside a pod,
  `CLONE_NEWUSER` is EPERM, and the other namespace flags need
  `CAP_SYS_ADMIN` (census `clone` and `unshare`), so only the runner
  could make one. That means a command broker in place of claude's own
  spawning.
- **A nested Landlock domain per command** through Claude Code's
  `CLAUDE_CODE_SHELL_PREFIX` (`landlock_restrict_self` is `Own`). It
  would depend on which of claude's spawns the prefix covers. That is a
  behavior inside the binary, unverified, and it changes with each pin.
- **Language.** Rust, as for the rest of the runtime. The primitives
  live in `boneli-sys`, the one crate where `unsafe` is allowed, and the
  relay in the shim, which is Rust already.

## Accept when

Part 3 flips the status, after all of the following:

1. Part 1's host tests pass on both sandbox legs (scope 1) and on the
   6.1 floor (scope 0).
2. Part 2's shim host tests pass on both sandbox legs and the floor, on
   the static musl shim. Among them is the reopen of the program's fds 1
   and 2 (ENXIO) and of the shim's (EACCES) at scopes 0 and 1.
3. Part 3's `oci-acceptance` runs on both legs, which give:
   - `forged_result_never_reaches_the_runner`;
   - `inherited_writer_fails_the_job`;
   - `real_claude_descendants_cannot_reach_its_output`, with M4 printed
     and filled into this ADR;
   - every existing `agent::` and `agent::real` test, with the relay.
4. None of the pre-registered stop conditions of D5 occurs.

Met on 2026-12-08. Items 1 and 2: the `sandbox` legs and the floor were
green on #230 (part 1) and #242 (part 2). Item 3: `oci-acceptance` run
48027396495 at ae1b049 passed the 24 tests of `boneli_acceptance_sandbox`
its step runs on each leg, every test named above among them. The run
before it, 48024996089 at 56981d6, failed only T3, which the next commit
adapted (part 3's tests above). Item 4: M4.
