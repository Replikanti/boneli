# ADR-060: Yama's ptrace scope in the host preflight, and the null device as exec input

- Status: proposed
- Date: 2026-12-04

Implements #209. Adds a sixth check with an override to the host preflight
of ADR-042 D9, and replaces, for standard input only, the "Standard
descriptors" rule of ADR-042 D8 (operator decisions at STOP 1 of #209:
the input in this PR, the output a known limit; scopes 2 and 3 pass the
check; the claude build's `PR_SET_PTRACER` goes to a probe in part 3 of
#12). ADR-042 is accepted, and `docs/adr/README.md` lets an accepted ADR
change only its status line or gain a pointer in a known limit, so the
change is a new ADR, as ADR-049 did for the fifth check and ADR-030 for
superseding one part of an accepted ADR.

## Context

Inside a pod, the descendants of a process run with the same uid and,
within one exec, in the same PID namespace as that process (ADR-042 D3).
The seccomp census allows the calls that reach another process's memory or
descriptors by design, for debuggers in the workload: `ptrace`,
`process_vm_readv`, `process_vm_writev`, `kcmp` and `pidfd_getfd` have the
verdict `Own` (`crates/boneli-sys/tests/boneli_sys_tests/census/entries.rs`,
lines 119, 328-330 and 369), and `ptrace`'s reason says "Yama's scope
applies on top". Nothing checked that it does: the preflight read neither
`kernel.yama.ptrace_scope` nor anything else of Yama.

For the Claude Code adapter (ADR-053), the ancestor of every command an
agent runs is the `claude` process. Part 3 of #12 moves everything that
process reads as instructions or configuration onto a read-only layer and
into its argument list, so that the playbook is the only instruction
source of an agent job against code of the repository under debug.
Writing that process's memory is another way to the same place; #12's
plan amendment lists it as row B7.

The exec input of ADR-042 D8 ("Standard descriptors") was a pipe at its
end: "an exec gets pipes, its input one that is at its end, and a service
an ended pipe and the container's own `/dev/null`". ADR-050 D5 says in a
parenthetical that "the adapter hands an exec three pipes", and its rule
below Landlock ABI 3 admits a pipe, a socket or a character device.

## Measurement

Run at planning (2026-12-03, main at 7e32e17) with a perl probe; the pod
test of D6 runs the same calls in every PR. The exec's program forks an
"ancestor", which is not PID 1 of the exec, as claude under the shim is
not. The ancestor holds a 16-byte buffer `AAAA…` and both ends of a pipe,
and reads its own standard input to the end first, as a program does at
start; it then forks a "descendant", which tries each access on it.
Afterwards the ancestor prints its buffer, what came through its pipe and
what one more `read` of its standard input returns. The probe is
`YAMA_PROBE` in `crates/boneli-sandbox-linux/src/host/outcomes.rs`.

Where it ran:

- **(a)** In a real pod of the adapter on the development host (Linux
  7.3.6, `ptrace_scope` 0), through the `Host::new` + `spec()` harness:
  the single-id user namespace, no capabilities, `no_new_privs`, the
  ADR-047 Landlock domain and the seccomp policy.
- **(a′)** The same pod with the exec and service input of D5.
- **(b)** In the floor's pinned Debian 12 guest (generic cloud image
  20261117-2665, Linux 6.1.0-56-amd64), outside a pod, as uid 1000, at
  scopes 0, 1, 2 and 3 in three setups: plain;
  `unshare -U --map-user=1000 --map-group=1000` (one id mapped, no
  capabilities, as in a pod); and `unshare -Ur` (root inside, full
  capabilities in the namespace). Once more after a reboot with `lsm=`
  without yama. The input rows ran in the pod-like setup, once with an
  ended pipe (`true | perl …`) and once with `/dev/null`.

| Descendant → its ancestor, no capabilities | scope 0: pod (a) and guest (b) | no Yama (b) | scope 1 (b) | scope 2 (b) | scope 3 (b) |
|---|---|---|---|---|---|
| `ptrace(PTRACE_ATTACH)` | attached | attached | EPERM | EPERM | EPERM |
| `process_vm_readv` / `process_vm_writev` | read / written | read / written | EPERM | EPERM | EPERM |
| `/proc/<pid>/mem` opened for writing (and for reading) | written | written | EACCES | EACCES | EACCES |
| `pidfd_getfd` | taken | taken | EPERM | EPERM | EPERM |
| ancestor's buffer afterwards | `BBBBCAAAAAAAAAAA` | same | unchanged | unchanged | unchanged |
| `/proc/<pid>/environ` (a marker variable) | read | read | read | read | read |
| `/proc/<pid>/fd/<n>` of the ancestor's pipe, opened for writing | written | written | written | written | written |
| **input an ended pipe:** `/proc/<pid>/fd/0` opened `O_WRONLY` and written; the ancestor, after it had read end of input, reads again | `STDIN-INJECTED` | n/a | `STDIN-INJECTED` | `STDIN-INJECTED` | `STDIN-INJECTED` |
| **input `/dev/null`:** the same reopen and write; the ancestor reads again | end of input (pod (a′) and guest) | n/a | end of input | end of input | end of input |
| `/proc/<pid>/maps`, `cwd` link, `kcmp`, `pidfd_open`, `kill(pid, 0)` | ok | ok | ok | ok | ok |
| `ptrace` of its own child (a workload debugger) | attached | attached | attached | EPERM | EPERM |
| the ATTACH rows with full capabilities in the user namespace (`unshare -Ur`) | allowed | n/a | allowed (bypass) | allowed (bypass) | EPERM |

Findings:

- **The pod adds no barrier of its own.** In the pod (a) every call
  succeeded, the exec exited 0 with no record of a refused call, and the
  ancestor's buffer was rewritten. The census verdicts are `Own`; a
  program and its descendants share one Landlock domain (ADR-050 D5: the
  shim enters its domain before it starts the program) and one PID
  namespace per exec (ADR-042 D3). On a host at scope 0, Yama is the only
  barrier between an agent's command and the claude process.
- **Scope 1 refuses exactly the `PTRACE_MODE_ATTACH` class towards a
  process that is not the caller's descendant.** It holds only without
  `CAP_SYS_PTRACE` in the target's user namespace: with full capabilities
  in the namespace, scopes 1 and 2 were bypassed. ADR-007's privilege drop
  is what makes scope 1 hold in a pod, and the pod test runs with a pod's
  real credentials.
- **Without Yama it is scope 0.** With yama left out of `lsm=` there is no
  `/proc/sys/kernel/yama` at all (ENOENT), and the probe behaved exactly as
  at scope 0.
- **3 cannot be lowered.** At 3, `sysctl -w kernel.yama.ptrace_scope=0`
  gave EINVAL.
- **One global value.** In `unshare -Urpfm --mount-proc` on the
  development host the file reads the host's 0, and writing it gives
  EACCES. Yama keeps a single `ptrace_scope` integer
  (`security/yama/yama_lsm.c`, read from source), so this check needs no
  host-namespace precondition, unlike the module and binfmt checks.
- **The input is a channel at every scope.** Reopening `/proc/<pid>/fd/n`
  is a `PTRACE_MODE_READ` check, which Yama does not handle. An ended pipe
  takes a new writer through that reopen, and its reader gets the bytes
  after it already saw end of input: measured in the pod (a) at scope 0
  and in the guest at 0, 1, 2 and 3.
- **`/dev/null` closes that channel.** The same reopen opens the null
  device, the write vanishes and the reader keeps reading end of input:
  measured in the pod (a′) and in the guest at every scope.
- **The shim does not change these rows.** Its domain grants every
  handled right beneath `/dev` and `/proc`
  (`crates/boneli-shim/src/domain.rs`, read in code), and Landlock does not
  check pipe inodes (`security/landlock/fs.c`, read from source), so both
  reopens pass under it as well.

**The value on each leg**, read from the `kernel/yama/ptrace_scope` line
that `tools/host-features.sh` prints, in ci.yml run 47208138535 and
floor.yml run 47208138847 (both on main 7e32e17, 2026-12-03):

| Leg | Image, kernel | `ptrace_scope` | Check |
|---|---|---|---|
| `sandbox (x86_64)` | ubuntu-26.04 20261129.15.1, 7.0.0-1020-azure | 1 | passes |
| `sandbox (arm64)` | ubuntu-24.04-arm 20261129.199.1, 7.0.0-1020-azure | 1 | passes |
| `floor (6.1)` guest | Debian 12 generic 20261117-2665, 6.1.0-56-amd64 | 0 | refuses |
| development host | Fedora 44, 7.3.6 | 0 | refuses |

The floor guest has no sysctl file that names the key and no yama option
on its command line, so 0 is that image's default. The development host's
0 comes from `/usr/lib/sysctl.d/10-default-yama-scope.conf` (package
`elfutils-default-yama-scope`). ADR-007 already records scope 1 on the
AWS-hosted x86_64 runners.

## Decision

### D1. The preflight refuses a host whose Yama scope is below 1

A sixth check of the host preflight of ADR-042 D9,
`HostGap::YamaPtraceScope` with the id `yama-ptrace-scope`, refuses a host
whose `kernel.yama.ptrace_scope` is 0, a host without Yama, and a value it
cannot read or tell. Its override is
`HostOverrides::allow_yama_ptrace_scope`, off by default and reported by
`LinuxSandbox::overridden` like the other four. The refusal names the
value or the read error, what a program in a pod can then do (attach to
the other processes of its exec, its ancestors included, write their
memory through `ptrace`, `process_vm_writev` or `/proc/<pid>/mem` and take
their descriptors with `pidfd_getfd`), the fix as root
(`sysctl -w kernel.yama.ptrace_scope=1`, and the line
`kernel.yama.ptrace_scope = 1` in a file under `/etc/sysctl.d` whose name
sorts after every other file that sets the key; without Yama, boot with
yama in `lsm=`) and the override. A host that restricts ptrace through
another LSM can set the override, and the override is reported.

Scopes 2 and 3 pass (operator decision 3 at STOP 1): they close
everything scope 1 closes and more, at the cost of debuggers inside a pod
(Consequences).

### D2. Detection

`<proc>/sys/kernel/yama/ptrace_scope`, through `Sources::proc` (never a
literal `/proc`), read whole as UTF-8:

- `NotFound` → "does not exist: Yama is not built into this kernel or not
  enabled (the lsm= boot parameter or CONFIG_LSM must list yama)".
- Any other read error (a directory at the path, EACCES, `InvalidData` for
  bytes that are not UTF-8) → "cannot be read" with the error.
- The text with one trailing newline removed, as the module check reads
  `modules_disabled`: `1`, `2` or `3` pass; `0` → "kernel.yama.ptrace_scope
  is 0"; anything else → "reads <value, Debug-escaped>, not 0, 1, 2 or 3,
  so the scope cannot be told". No trim and no integer parse: neither
  `" 1"` nor `"+1"`, `"01"` or a full-width digit comes from the kernel.

### D3. When it runs

In `preflight::check`, after the binfmt check, so at `LinuxSandbox::new`
and at every `create`. Root can lower the value while the runner lives
(except from 3, D4), and the next `create` then refuses or reports.

### D4. Numbers

- **Threshold 1.** The lowest value at which every ATTACH-class access of
  a descendant to its ancestor failed in the measurement, while a
  debugger's attach to its own child still worked. At 0 the measured
  write into an ancestor's memory in a pod succeeds.
- **Why not require 2 or 3.** 2 refused the own-child attach (no
  `CAP_SYS_PTRACE` in a pod), so a debugger inside a pod fails there; 3
  refuses every attach and cannot be lowered until reboot. Both pass the
  check, so an operator may choose them.
- **Three accepted strings of four.** The kernel holds only 0 to 3
  (`max_scope` 3 in `yama_lsm.c`, read from source); the check refuses
  one value (0) and passes three. Any other content cannot come from the
  kernel and refuses as "cannot be told".
- **Cost.** One read of one small procfs file per check.
  `preflight_matches_this_host`'s 20-run line on the development host
  (debug test build, other builds running on the host, load average 6 to
  9), five runs each, interleaved: medians 45.5, 53.5, 32.6, 29.9 and
  31.6 ms before (main 7e32e17; one more run before them: 39.1 ms), and
  51.1, 52.6, 30.8, 32.1 and 27.8 ms with the check. The middle values
  are 32.6 and 32.1 ms: the difference is far inside the spread between
  runs of the same build, so the check adds no measurable cost here. The
  6.1 ms of ADR-042 D9 is a release build and was not measured again.

### D5. The standard input is the container's `/dev/null`, read-only

Every exec and every service gets the container's own `/dev/null`, opened
read-only through the container's `/dev` descriptor on its read-only mount
(`Container::input`; the same path as `Container::null`, which opens it
for writing for a service's output). A program reads end of input and gets
EBADF for a write to fd 0, as from a pipe's read end. Reason: the measured
channel through an ended pipe at scopes 0 to 3; through the null device the
same reopen and write vanish.

This supersedes, for input only, ADR-042 D8's "an exec gets pipes, its
input one that is at its end, and a service an ended pipe and the
container's own `/dev/null`". It also replaces the sentence of ADR-048's
Context "An exec gets an ended pipe as its stdin (ADR-042 D2)"; an exec's
stdin is now the null device. That ADR's conclusion still holds: the
port has no input stream, so `psql < file` from the host stays
impossible. ADR-048 is accepted and the sentence is in its Context, not
in a known limit, so it is named here and not edited there
(`docs/adr/README.md`). D8's rule that no host file is a `Stdio`
stands: the null device is the container's, on its read-only mount
(ADR-045 D7). ADR-050 D5's parenthetical "the adapter hands an exec three
pipes" no longer holds; its rule below ABI 3 still admits the new input,
a character device.

The runner opens the descriptor outside the sandbox, so neither the
seccomp policy nor a Landlock domain sees the open. The `Sandbox` port,
its contract suite, the in-memory adapter and `boneli-replay-check` have
no notion of standard input.

Rejected:

- **Keeping the pipe.** A measured channel at every scope.
- **An ended socket.** A reopen of it gives ENXIO (measured on the
  development host), but it is a new kind next to the null device the
  services already have, for no gain.
- **The host's `/dev/null`.** ADR-042 D8: an exec moved the host's times
  through it.

### D6. Tests and mutants

Unit tests over fixture trees, in every `cargo test`:
`preflight_yama_scope` (0 refused with the id, the sysctl, the fix and
the override; `1\n`, `2\n`, `3\n` and `1` pass, also through `check`; no
`yama` directory refused with its own text; a directory at the path and
an unreadable file refused as "cannot be read"),
`preflight_yama_scope_malformed` (`""`, `"\n"`, `"4\n"`, `"-1\n"`,
`"+1\n"`, `"01\n"`, `" 1\n"`, `"1 \n"`, `"1\t\n"`, `"1\r\n"`, `"1\n\n"`,
`"0x1\n"`, U+FF11, U+0661 and a zero-width space after `1` cannot be
told, the value escaped in the text; bytes that are not UTF-8 cannot be
read), `preflight_yama_override_is_reported`, and
`preflight_overrides_are_reported` with a fourth gap.

Host tests (`--ignored`, delegated scope):

- `preflight_matches_this_host`: the exact expected set per host, now
  with `yama-ptrace-scope` on the floor and the development host.
- `new_refuses_yama_scope_0` and the Yama step of
  `create_runs_the_preflight` (a value lowered and raised while the
  adapter lives) on a fake procfs; `fake_proc_yama_check_is_host_independent`
  (the fake reads its own file on hosts at 0 and at 1, the lesson of
  #179's review).
- `stdio_reaches_no_host_inode`: fd 0 of an exec and of a service is the
  container's null device (every change EROFS), opened read-only (access
  mode 0 in `fdinfo`), and a write to it is EBADF; fds 1 and 2 of an exec
  stay pipes.
- `ancestor_memory_by_yama_scope`: the probe of the measurement in a pod,
  with the host's scope read by the test. At every scope: exit 0, no
  refused call, `environ` read, the ancestor's pipe written through a
  reopen, and its output pipe read through a reopen: `out-reopen-read`
  returns the `OUT-BY-ANCESTOR` the ancestor wrote, which nobody else
  reads. These pin the known limits of D7 items 1 and 2. ADR-062 closes
  item 2 for the agent's exec, whose output the shim relays through
  sockets; the rows stay and now pin the pipes of a plain exec, which
  ADR-062 D5 (a) leaves open by design. The reopen of fd 0 is
  written but the ancestor's input a
  character device that reads 0 bytes before and end of input after,
  `kill(pid, 0)` and `pidfd_open` ok. At 0 or without Yama: attached,
  read, written, taken, buffer `BBBBCAAAAAAAAAAA`. At 1 to 3: EPERM,
  EACCES for the `mem` opens, buffer unchanged. The own-child attach
  works at 0 and 1 and is EPERM at 2 and 3.

The floor runs every adapter and shim host test in the stock guest at 0,
under the override, so the pod test takes its scope-0 branch on 6.1; the
sandbox legs run its scope-1 branch on 7.0. No CI host has 2 or 3: those
rows are the measurement's, outside a pod.

What the row `out-reopen-read` of D7 item 2 printed, in ci.yml run
47253568549 and floor.yml run 47253566950 (PR head 660691f): on
`sandbox (x86_64)` and `sandbox (arm64)` (7.0.0-1020-azure, scope 1),
`out-reopen-read=OUT-BY-ANCESTOR` next to `ptrace_attach=err:1` and
`buf=AAAAAAAAAAAAAAAA`; in the `floor (6.1)` guest (6.1.0-56-amd64,
scope 0), `out-reopen-read=OUT-BY-ANCESTOR` next to
`ptrace_attach=attached` and `buf=BBBBCAAAAAAAAAAA`; on the development
host (7.3.6, scope 0) the same as the floor. So the read reopen is
measured at scopes 0 and 1 in a pod. At 2 and 3 it is inferred: Yama
does not handle the `PTRACE_MODE_READ` check of the reopen, and the
write reopen of the guest measurement passed at those scopes.

Mutants, applied by hand on the development host (scope 0) and run against
the named tests; all 18 failed them (M4 as two mutants, 2 and 3 apart):

| Mutant | Fails |
|---|---|
| M1 the check removed from `check` | `preflight_yama_scope` (its `0` row); `preflight_matches_this_host` on the development host |
| M2 `"0"` passes | `preflight_yama_scope` |
| M3 `"1"` refused | `preflight_yama_scope`; `preflight_matches_this_host` passes on the development host (scope 0, expected), the sandbox legs at 1 are where it fails |
| M4 `"2"` or `"3"` refused | `preflight_yama_scope`, each of the two applied apart |
| M5 `NotFound` passes | `preflight_yama_scope` |
| M6 other read errors pass | `preflight_yama_scope` (directory), `preflight_yama_scope_malformed` (not UTF-8) |
| M7 `trim()` before the match | `preflight_yama_scope_malformed` |
| M8 `parse::<u32>()` with `>= 1` | `preflight_yama_scope_malformed` |
| M9 the override ignored | `preflight_yama_override_is_reported` |
| M10 the gap under another override | `preflight_overrides_are_reported`, `preflight_yama_override_is_reported` |
| M11 `override_name` returns `None` | `preflight_yama_override_is_reported` |
| M12 a literal `/proc` path | `preflight_yama_scope` (its `1` rows on the development host at 0) |
| M13 the check only in `new` | `create_runs_the_preflight` |
| M14 the id changed | `preflight_yama_scope`; `preflight_matches_this_host` |
| M15 the ended pipe back for an exec | `ancestor_memory_by_yama_scope` (input kind `10000`), `stdio_reaches_no_host_inode` |
| M16 the ended pipe back for a service | `stdio_reaches_no_host_inode` (a service's fd 0 a pipe) |
| M17 the input opened write-only (`Container::null`) | `stdio_reaches_no_host_inode` (access mode 1, the write succeeded) |
| M18 the host's `/dev/null` as input | `stdio_reaches_no_host_inode` (`utime` passed, `chmod` EPERM instead of EROFS) |

### D7. What a scope of 1 leaves open (known limits)

Measured at scope 1 in the guest with no capabilities, unless marked:

1. **`/proc/<pid>/environ`** of an ancestor can be read. For the agent
   that is the token: the documented MVP exception (ARCHITECTURE
   "Isolation", ADR-053's known limit), which the gateway mode of #20
   removes.
2. **Any program of an exec can forge the agent's result, at every Yama
   scope.** Closed for the agent's exec by ADR-062: the shim relays
   claude's output through sockets, which cannot be reopened, and fails
   the exec on a write to claude's stdout by any other process. What
   follows is the hole as this ADR measured it. A descendant
   reopens its ancestor's pipes through `/proc/<pid>/fd/<n>` for reading
   as well as for writing. The reopen is a `PTRACE_MODE_READ` check, which
   Yama does not handle. D5 closes standard input; the output pipes stay
   open. Claude's standard output is a pipe to the runner (`exec_in` in
   `crates/boneli-sandbox-linux/src/pod.rs`) that carries its stream-json
   lines, the result among them. A program the agent runs can open that
   pipe for reading and take claude's result line before the runner reads
   it. It then stops claude with SIGSTOP (item 3), writes a result line of
   its own and continues claude. The runner reads one result, the forged
   one, and claude exits 0. The stream parser's faults for a second result
   and for a line after the result (`LineFault::SecondResult` and
   `AfterResult` in `crates/boneli-agent-claude-code/src/stream.rs`) never
   fire, because the runner never saw the first one. So the parser's rules
   are no boundary here. The forged result's structured output becomes
   the triage verdict and the root cause
   (`crates/boneli-agent-claude-code/src/agent.rs` reads both from it),
   and its cost fields are what the job is charged. Claude's other pipes
   (tool output, MCP stdio) can be read and written the same way. It is
   not a regression: claude's standard output was a pipe before this ADR.
   - **Measured at scope 0, the whole forgery.** The review of the PR for
     #209 ran it in a real pod of the adapter on the development host
     (Linux 7.3.6). A stand-in for claude started a tool that left four
     readers behind, wrote 20 lines and its result, and exited 0. In 13 of
     20 execs the runner got the forged result and not claude's, with exit
     0 and no refused call; in 7 the readers lost the race. Outside a pod,
     with a runner that polls and reads without blocking as `boneli-sys`'s
     `collect` does, 28 of 30 were forged.
   - **Measured at scopes 0 and 1, the primitive.** The every-scope row
     `out-reopen-read` of `ancestor_memory_by_yama_scope` (D6): a
     descendant reopens its ancestor's output pipe for reading and reads
     the bytes the ancestor wrote. It did so at scope 1 on both sandbox
     legs (Linux 7.0) and at scope 0 in the floor guest (6.1) and on the
     development host (D6 quotes the runs).
   - **Inferred, not run:** the read reopen at scopes 2 and 3, and the
     whole forgery at scopes 1 to 3 and on 6.1. The forgery's two steps
     are the read reopen and a stop and continue (item 3). Neither
     involves a check Yama handles.
   - A socket cannot be reopened this way (ENXIO, measured on the
     development host). ADR-062 builds the remedy on it.
3. **Signals to the ancestor**, at every scope. A stop and a continue
   are invisible to the runner, and item 2's forgery uses them. A killed
   claude fails the job or reaches its wall limit.
4. **Reads that give layout or identity, with no write:** `maps`, the
   `cwd` and `root` links, `kcmp`, `pidfd_open`.
5. **`PR_SET_PTRACER`, measured at one probe point: claude had named no
   tracer for the agent's command.** A process that names its own tracer with
   `prctl(PR_SET_PTRACER)` is open to that tracer at scope 1 (Yama's
   documentation); scope 2 would close it. Part 3 of #12 asked for a
   probe in its live run with the real pinned binary on a leg at scope 1:
   an attach to claude's pid from a command it runs, and from a process
   that double-forked away from its tree, must both fail with EPERM
   (operator decision 2:
   https://github.com/Replikanti/boneli/issues/12#issuecomment-7396481257).
   Measured on the pinned 2.1.332 at scope 1, in the live run against the
   real API and in T11 on both `oci-acceptance` legs, at the fix job's
   first Bash command, from that command and from a process reparented
   to the exec's PID 1: both attaches `EPERM`, a control that named its
   tracer attached and one that did not refused; ADR-053, "The live run
   (part 3b)", has the probe and the reasoning. Known limit of the
   measurement: one probe point. A `PR_SET_PTRACER` call claude makes
   later in a session, or one naming a pid that is not an ancestor of the
   probe, is outside it; scope 2 closes both.
6. **Its own descendants,** by design: a debugger in the workload.
7. **A file bound over the sysctl path** by the host's administrator is not
   detected; a bind of `/dev/null` there, as container runtimes mask
   paths, reads empty and refuses.

## Consequences

- Stock Debian 12 (cloud image) and Fedora hosts, whose default is 0, are
  refused until they set the value; the refusal names the fix and
  `docs/sandbox-linux.md` has the steps. The floor guest stays stock and
  expects the refusal; its host tests run under the override.
- At 2 and 3, debuggers inside a pod fail, and so do the three host tests
  that attach to their own children (`a_debugger_works_inside_one_exec`,
  and boneli-sys's `src/anchor.rs` and `src/spawn.rs` tests that read
  their children's `/proc/<pid>/mem` and `/proc/<pid>/syscall`); 3 cannot
  be lowered before a reboot.
- The check does not close D7 item 2, the forgery of the agent's result
  by any program of its exec at every scope. ADR-062 closes it for the
  agent's exec, with the shim's `--relay-output`.
- Every exec and every service now reads its input from the null device.
  Node, perl, `sh` and `wc` were measured to read 0 bytes from it. The
  real pinned claude binary runs on it too: the `agent::real` tests that
  part 3a of #12 added, `real_claude_in_the_pod` (its steps T1, T2 and
  T5 to T10) and `layer_is_read_only_in_the_pod`, run claude in pods of
  this adapter and passed on both legs of `oci-acceptance` at this PR's
  head 321f095 (`boneli_acceptance_sandbox` 22 of 22 on each).

## Alternatives considered

- **Seccomp rows for `ptrace`, `process_vm_*` and `pidfd_getfd`.** They
  would break the workload debuggers the census allows these calls for,
  and they cannot see `/proc/<pid>/mem`, which is an `open` of a path.
- **The runner setting the sysctl itself.** It needs root on a rootless
  runtime.
- **An execute-only claude binary**, whose process would not be dumpable.
  It changes the agent adapter, and a single-file build is expected to
  read its own executable (inferred, not run).
- **A nested Landlock domain or a PID namespace for the agent's
  commands.** Claude would have to make them, and #209 puts this out of
  scope.
- **Refusing scopes 2 and 3.** Against operator decision 3.

## Accept when

The PR's runs show all of the following:

1. `preflight_matches_this_host` refusing exactly `supplementary-groups` on
   both sandbox legs and exactly `yama-ptrace-scope` on the floor.
2. `ancestor_memory_by_yama_scope` passing its scope-1 branch on x86_64
   and arm64 and its scope-0 branch on 6.1. On all three, the input row
   must read end of input and the `out-reopen-read` row the ancestor's
   bytes (D7 item 2).
3. `stdio_reaches_no_host_inode` passing with fd 0 the read-only null
   device for an exec and a service on all three.
4. The shim's host tests passing on the floor (Landlock ABI 2) with the
   new input.
5. The `oci-acceptance` run of the PR passing.
6. `boneli_acceptance_sandbox` with the static shim passing every test it
   runs on both legs of `oci-acceptance` (x86_64 and arm64) at the PR's
   final head: 19 of 19 before #219 added the replica test, 20 of 20 at
   85099d0. The `agent::` tests run the fake claude there with the new input.
   A by-hand run on the development host does not count: it passed 18 of
   19, every `agent::` test included. `postgres_data_registered_dump_at_size`
   failed there twice on its wall bounds. The first run passed
   `transfer_ms` (360 s) after chunk 5,014 of 10,924; the rerun timed out
   at the restore's 60 s. In the rerun the fixture's own `pg_dump`, run
   in its `big-make` pod before the transfer, took 273 s. `heavy.slice`, which the host's
   heavy runs share, had reached its 12 GB memory peak, and other flows'
   builds were running in it. In the review's QA run it was throttled in
   365k of 565k periods. Those bounds are a follow-up of their own, not
   this ADR's.
