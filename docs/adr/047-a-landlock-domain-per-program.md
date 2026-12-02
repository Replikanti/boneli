# ADR-047: A Landlock domain per program: the runner's own binary is never executed

- Status: accepted (2026-12-01, an extra part of #8)
- Date: 2026-12-01

Amends ADR-007 in three points: D4 and D9 gain one step of the child's
sequence, between `no_new_privs` and the seccomp filter, and D10's
statement that Landlock is no `spawn` step no longer holds for this
domain. The rest of D10, the in-process API for the shim (#9), stands.
Closes a gap in ADR-045 D7: a host inode was in reach of a program through
a mount or a descriptor, and also by being executed.

## Context

Until its `execve`, the process that becomes a program is a clone of the
runner (ADR-007 D4, ADR-042 D3). Its `/proc/self/exe` is the runner's
binary, reached through the host's own mount, which is not one of the
container's and not read-only. A program path, a `#!` line or an ELF
interpreter that resolves to it makes that binary the program's
`exe_file`, and the program then reaches the host's file through its own
`/proc/self/exe`. This is the class of CVE-2019-5736.

Found by review run 1 of PR #169, observed on 7.2 as uid 1000: from inside
a pod the host binary's mode changed and it got a `user.*` attribute. With
a root-owned binary both are refused, but 6.1.192 with the BPF LSM let a
`security.*` attribute be set (the skip of ADR-045 D7; 6.11 fixed it). The
cause is in `boneli-sys` and older than part 6 of #8, its first production
path.

## Decision

### D1. The domain

In the sequence every program goes through, `spawn` and the second stage
of `Anchor::exec` alike, the child runs a new step, `ExecDomain` (report
code 37, `exec-domain`), after the last mount, the working directory and
`no_new_privs`, and before the seccomp filter:

1. a ruleset that handles `LANDLOCK_ACCESS_FS_EXECUTE` and
   `LANDLOCK_ACCESS_FS_REFER` (item 0),
2. an `O_PATH` descriptor of `/`, which is the program's new root by then
   (item 1),
3. one rule that allows both rights beneath it (item 2),
4. `landlock_restrict_self` (item 3).

Any failure fails the spawn with `Error::Setup` and the call's item and
errno; nothing is best effort. The step allocates nothing and takes no
lock, as ADR-007 D4 asks; both descriptors are close-on-exec, and the
child only execs or exits after it.

- **After `no_new_privs`**, because without `CAP_SYS_ADMIN` Landlock
  requires it, and the capabilities are gone. **Before the filter**, so
  that ADR-007 D9 stays true: only the listener hand-off and `execve` run
  under the filter before the program. The policy would allow the three
  calls (the census has them as the caller's own).
- **`EXECUTE`** is what refuses the runner's binary: the kernel checks the
  right when it opens the program, the `#!` interpreter and the ELF
  interpreter, and the check walks the file's own mounts, where the host's
  binary never meets the container's root.
- **`REFER`** is handled and allowed because any domain denies a rename or
  a link into another directory that it does not allow (EXDEV, measured
  on both kernels). ABI 2 has it, which the runtime requires already
  (ADR-007 D10, `LANDLOCK_ABI_REQUIRED`); 6.1 reports ABI 2.
- **Nothing else is handled**, so reads, writes, the network and signals
  are as before.

### D2. A domain per program, none on an anchor

An anchor runs no program and never executes anything, so it has none:
domains of programs started from it do not nest, and each takes 1 of the
16 domains a process may have. The workload has 15 left.

### D3. Hosts

No new requirement. `Features::probe` already names a host without
Landlock (`landlock-unavailable`) or with ABI 1 (`landlock-abi`). A
spawn on such a host, or where the calls are refused, fails by itself:
`setup step exec-domain (item 0) failed: ...`.

## Evidence

**The evaluation** (C probes as uid 1000 on 7.2.10 and in the 6.1.192
guest, real overlay, tmpfs and read-only bind after `pivot_root`, no
capabilities, no seccomp filter): the six ways below refused with EACCES,
the container's own programs unchanged, `ptrace` inside one exec
unchanged, cross-directory rename and link EXDEV when `REFER` is not
handled and 0 with it. The step took 16 to 38 µs per program; the same
probe five more times on the dev host under load gave 27 to 45 µs.

**The real runtime, with the filter** (`exec_domain.rs`, on 7.2.10, on
both CI architectures and on the 6.1 leg; `spawn` and `Anchor::exec`, each
on a root that is a bind of one layer, an overlay of two and a bind of a
layer on tmpfs, inside ids 0 and 999):

- `a_program_is_never_the_runners_binary`: `/proc/self/exe`, symlinks to
  it, to `/proc/thread-self/exe` and to `/proc/1/exe`, a `#!` line and an
  ELF interpreter that name it are refused (`exec`, EACCES), and the host
  binary's inode, mode, owner, size, times and attributes are unchanged.
  Controls: the same file kinds that name a program of the container run,
  an interpreter that is absent gives ENOENT, and the binary itself runs
  where it is bound read-only, and gives EROFS for both calls. Without the
  step, 72 of the 72 combinations started the runner's binary on 7.2.10, on
  both CI architectures and on 6.1.192, and on 7.2.10 `chmod` and
  `setxattr` succeeded in the 60 where it ran (as an ELF interpreter it
  crashes, after it was opened).
- `the_containers_own_programs_run`: programs, scripts and the loader from
  the layer, the bind of `/usr`, the tmpfs, the workspace and the writable
  overlay; a memfd by name and by `execveat`; a program that runs itself
  again through its own `/proc/self/exe`; renames and links into another
  directory, a moved program and a moved directory; attach, memory and
  `exe` of a child, and a traced `execve`. The working directory is not
  the root, and the only refused call on the record is `clone3`.
- `further_domains_fit_and_hold`: the probe puts itself into one domain
  fewer than the same probe on the host (so the program is in exactly
  one), and its own domains hold.
- `the_spawn_fails_closed_at_every_call`: with each of the calls refused
  by a filter of the calling thread, the spawn fails with the item and the
  errno; two refused calls at a time show the step after `no_new_privs`
  and before the filter.
- `anchors_have_no_domain_and_the_probe_names_landlock`: with the three
  calls refused a pod's first and later anchor are created, a program in
  either is not, and `Features::probe` names Landlock.

20 mutants were killed on 7.2.10: the step skipped for both, for `spawn` and
for an exec; the rule dropped, on `/usr`, on `/proc` and on the working
directory, without `EXECUTE` and without `REFER`; either right not
handled; each of the four failures ignored; the step after the filter,
before the drop, twice, and on the anchors; the restriction before the
rule.

## Consequences

- A program, a `#!` interpreter or an ELF interpreter that is not beneath
  the container's root is not executed: not the runner's binary, and not a
  host file behind a descriptor either (`fexecve` on one gives EACCES).
  A memfd counts as the container's own. Two cases are not covered: an
  interpreter the host registered with binfmt_misc, and a root of one
  layer (Known limits).
- A domain with any file system right also refuses changes of the mount
  tree. A program has no capability for them (ADR-007 D9), and they give
  EPERM as before. `mount(2)` now gets it from Landlock:
  `security_sb_mount` comes before `may_mount` (`fs/namespace.c:3312` in
  6.1, `:4101` in 7.0; `move_mount`, `umount2` and `pivot_root` check the
  capability first), so the census form of `mount` and the `mount` cases of
  `cgroup_view_stays_read_only` no longer show the missing capability by
  themselves. The other forms of `may_mount` do.
- A program in one container is in another domain than one in the next
  and cannot `ptrace` it. It could not before: their PID namespaces do not
  see each other (ADR-042 D3).
- The spawn costs four more calls, tens of microseconds.

**Known limits.**

- The domain does not stop a process that shares a PID namespace with one
  whose `exe_file` is the runner's from reaching it through
  `/proc/<pid>/exe`: only execution is handled (probe: `chmod` through
  `/proc/1/exe` works inside the domain). No pod shows such a process
  today: an anchor and the first stage of an exec are in other PID
  namespaces, and the second stage is the program itself. An init or a
  shim of a later part must `execve` before it starts a program.
- **binfmt_misc with the flag `F`.** The kernel opens such an interpreter
  when the host's administrator registers it, and runs that host file for
  every program with the registered magic, also in a sandbox (hosts that
  run foreign architectures through `qemu-user` do this).
  *Measured on 7.2.10* (a C probe outside the runtime as uid 1000, a nested
  user namespace, the entry in an instance of the outer one, then the
  calls of D1; the interpreter owned by the runner's user): a file with the
  magic runs the host's interpreter inside the domain, and `chmod`,
  `utimensat` and setting a `user.*` attribute through its
  `/proc/self/exe` succeed; `security.foo` and `security.apparmor` give
  EPERM. In the same run the same host file by descriptor is refused
  (EACCES), and an entry without `F` gives ENOENT, because its path is
  looked up in the root.
  *Measured on 6.1.192* (through the runtime, on the floor guest, the
  entries registered by root in the host's instance, the tests as uid
  1000; `spawn` and `Anchor::exec`, one layer and two, inside ids 0 and
  999): EACCES for an `F` interpreter owned by the runner's user and for
  one owned by root, ENOENT without `F`. With the step removed both `F`
  interpreters run: the runner's own takes `chmod`, times, `user.*` and
  `security.*`, the root-owned one refuses `chmod` (EPERM), times and
  `user.*` (EACCES) and takes `security.foo`, `security.apparmor` and
  `security.selinux` (ADR-045 D7). With the step nothing can be set there.
  *Read, not run:* `load_misc_binary` reopens the registered file with the
  registrar's credentials (`fs/binfmt_misc.c:185` in 6.1, `:252` in 7.0),
  and `hook_file_open` of Landlock takes the domain from the current task
  up to 6.8 and from the file's credentials since 6.9. So from 6.9 on the
  interpreter is expected to run on every kernel, and on 6.9 and 6.10 with
  the BPF LSM `security.*` on a root-owned one is expected to be settable;
  from 6.11 on only an interpreter the runner's user owns can be changed.
  Not run: any kernel between 6.1.192 and 7.2.10, a root-owned interpreter
  on 7.x, and 7.x through
  the runtime (registering in the host's instance takes root there).
  ADR-042 (D9) closes the measured case: the runner refuses a host with an
  enabled `F` entry whose interpreter its user owns or others may write.
- **A root of exactly one layer** is a bind of that directory, so the rule
  names a host inode, and every host file beneath that very directory is
  beneath the rule too, through whichever mount it is reached. The
  runner's own binary there is executed through `/proc/self/exe` (measured
  outside the runtime on 7.2.10). In `spawn` so is every file there that
  the runner holds a descriptor to or beneath, through
  `/proc/self/fd/<n>`: the runner's descriptors are close-on-exec, so they
  are still open when `execve` resolves the path. Measured by the review
  of this PR on 7.2.10 with a descriptor of the layer, on a layer on disk
  and on one on tmpfs: the program ran, and `chmod` and setting an
  attribute through its `/proc/self/exe` succeeded on the host's layer
  file, where the same program by its path gets EROFS. `Anchor::exec`
  closes the runner's descriptors first (ADR-042 D3), so there only
  `/proc/self/exe` is left; #156 is to do the same in the child of `spawn`,
  which narrows this to the same there. A root of several layers is an
  overlay, whose root is an inode of its own: both are refused (measured).
  Nothing in production calls `spawn` with one layer, and a pod's root
  always has at least two, the pod's own on top: a requirement on part 6
  of #8, to be pinned there by a test.

## Alternatives considered

- **A trampoline from a sealed memfd** that the child executes first: code
  per architecture, a second `execve`, and it breaks where
  `vm.memfd_noexec` is 2.
- **The runner re-executing itself from a sealed copy:** every composition
  root and every test executable would have to.
- **Refusing to start where the runner's uid owns the binary:** not
  enough, because the 6.1 result above is with a root-owned binary, and
  every development build is the runner's own.
- **Checking the path before `execve`** (`RESOLVE_NO_MAGICLINKS`,
  `execveat`): the `#!` line and the ELF interpreter are resolved by the
  kernel and escape it.
- **Leaving it to the shim's ruleset (#9):** it covers the agent only, not
  a pod's services, and starts after the `execve` in question.
