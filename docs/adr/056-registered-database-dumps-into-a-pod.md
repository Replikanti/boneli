# ADR-056: Registered database dumps into a pod

- Status: accepted (2026-12-03, with #182)
- Date: 2026-12-03
- Numbered 056 at QA: 054 and 055 are held by #200 (merged) and the open
  PR #202, which came first.

Implements #182: an anonymized PostgreSQL dump the customer prepared
(`docs/ARCHITECTURE.md`, data ladder step 2) reaches the pod's database
without entering the workspace. Extends ADR-048 D2 (a fourth source form)
and D3 (the transport, now also fed from a host file), and ADR-004's
`DataSnapshot` contract under its extension rule (D5). ADR-048 and
ADR-052 stay as they are: ADR-048 is accepted, and its D2 already names
#182 as where delivery is decided.

## Context

ADR-048 reads a `dump:<path>` with `Sandbox::copy_out` from the workspace.
A real dump cannot take that way:

- A dump in the workspace is in `Sandbox::export`, which is what
  `Git::diff` takes (`crates/boneli-app/src/git.rs`, `diff`), so it is in
  the fix's diff and in the patch policy's input (ADR-023, D4). The
  policy's 42,000-byte limit (ADR-013) refuses it: the run fails closed
  and never produces a fix.
- `copy_out` refuses paths under a dependency mount (ADR-042 D5), so a
  dump mounted as a layer cannot be read either; and layers mount only in
  the first container, under `/workspace` (`SandboxSpec::dependencies`),
  while `pg_restore` runs in the database container.
- The `Sandbox` port gives an exec no input (ADR-042 D2), so a file
  reaches a container only as exec arguments, as ADR-048 D3 carries it.

The env-builder agent (#14) proposes the replica's configuration, so any
source text may come from an agent.

## Decision

### D1. A source names a dump the operator registered

The fourth form is `registered:<name>`. `PostgresConfig::dumps` lists the
dumps a source can name, each a `RegisteredDump`: its name, absolute host
path, exact size in bytes, SHA-256, format and `transfer_ms`. The scheme
is exactly `registered`, lower-case ASCII, and the name
`[a-z0-9][a-z0-9._-]{0,62}`, checked byte by byte: no `/`, so a name is
never a path; no upper case, blank or non-ASCII letter, so names that look
alike are equal bytes; at most 63 bytes, the database-name bound of
ADR-048 D2. `PostgresData::new` refuses a malformed registration with its
index (`ConfigProblem::DumpName`, `DuplicateDump`, `DumpPath`,
`DumpBytes`, `DumpDigest`, `TransferMs`): a path that is not absolute,
holds a NUL or ends in `/`; a size of 0 or over 1 GiB (D3); a digest that
is not 64 lower-case hex digits, `sha256sum`'s output; `transfer_ms` 0.
An unknown name fails the load before any exec, and nothing falls back to
`dump:` or to the workspace.

**Names, not paths.** A host path in the source text would let whoever
writes the source read any file the runner's user can read, the GitHub
App key included (ADR-014): an agent proposes the configuration (#14). A
name resolves only to what the operator registered. The registration is
the operator's statement that the dump is anonymized; Boneli cannot check
masking.

**Formats.** `Custom` is a `pg_dump -Fc` archive. `DirectoryTar` is a
`pg_dump -Fd` directory, Greenmask's format (its documentation: pg_dump's
directory format, restorable with `pg_restore`), packed as one tar file
(`tar -cf <file> -C <dump dir> .`): a directory is many files, and the
transport carries one. Decided at #182 STOP 1, against custom only, which
would make every Greenmask user restore and dump again on their side.
Plain SQL is not a registered format: `sql:` covers committed seeds, and
a customer's dump of realistic size is `pg_dump`'s archive formats.

### D2. The transport is ADR-048's, fed from the host file

The runner reads the registered file on its host, one chunk of 98,301
bytes at a time, and carries it into the database container's
`/tmp/boneli-data/<snapshot>` exactly as ADR-048 D3 carries a workspace
file: `prepare`, then one `append` per chunk, a base64 argument each. The
chunk size is ADR-048's for the same reason: Linux caps one argument at
131,072 bytes with its NUL, and 98,301 bytes encode to 131,068
characters. At most one chunk is in the runner's memory.

The host file must pass, before any exec and before a name is issued
(`host_file::open`):

- in the runner's `/proc/self/mountinfo`, no mount at the path or above
  it is a network, FUSE or cluster file system, so the lookup never walks
  a mount that can hang, and the deepest mount covering the path, the one
  the dump sits on, is not a stacking file system either (below);
- the path equals `fs::canonicalize` of it, compared as bytes (no symlink
  at it or above it, no `.` or `..`, no trailing `/`; the shim path's rule
  of ADR-050 D4);
- every directory above the file passes the store roots' ancestor rule
  (`boneli_private_dir::check_ancestor_dirs`, ADR-021 D2, sshd's
  `StrictModes`): owned by root or the runner, not writable by group or
  others unless sticky. Whoever may rename an entry of an ancestor can
  put a directory or a symlink of their own in its place after the
  check, and then the open, the `lstat` and the `fstat` all see their
  file (review run 1, finding 2: a group-writable `/srv/boneli/` let a
  group member stream a runner-only file of the registered size into
  the pod). The rule is ADR-050 D4's for the shim, for the same reason;
- `lstat` shows a regular file owned by root or the runner and not
  writable by group or others (the shim's owner and mode rule): another
  user could rewrite it between two loads, which the digest would catch
  only after the whole transport;
- the open is `openat2` in the file's directory with `RESOLVE_BENEATH |
  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` and
  `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC`
  (`boneli_sys::fs::open_beneath`, `Open::Read`, ADR-042 D5): a symlink
  swapped in after the `lstat` fails the open (ELOOP) instead of being
  followed, even to the very same inode, and a FIFO or a device returns
  at once without reaching a driver's open; a file that is itself a mount
  point is refused (EXDEV);
- `fstat` of the open file shows the same device and inode, a regular
  file, and exactly the registered size;
- `fstatfs` of the open file (`boneli_sys::fs::file_system_type`) is not
  of a refused type.

**Refused file systems** (review run 1, finding 3). `transfer_ms` bounds
only the start of each exec (D3); a host read that never returns blocks
the load with no bound. A read waits without end on a file system served
by something other than a local disk: a server (NFS 0x6969, SMB 0x517B,
CIFS 0xFF534D42, SMB2/3 0xFE534D42, NCP 0x564C, 9p 0x01021997, Ceph
0x00C36400, AFS 0x5346414F and kAFS 0x6B414653, Coda 0x73757245), a
userspace daemon (FUSE 0x65735546, which fuseblk, virtiofs, sshfs,
GlusterFS and every `fuse.<subtype>` report), or a lock manager over the
network (the cluster file systems OCFS2 0x7461636F and GFS2 0x01161970).
A stacking file system (overlayfs 0x794C7630, eCryptfs 0xF15F) reports
its own type and hides its lower one, which may be any of those (ADR-049
D7 needed a probe for exactly that), so it is refused too: a dump has no
reason to sit on one. A stacking file system above the dump's own is
walked through, not refused (review run 2, finding 2): ostree and
composefs hosts (Fedora CoreOS, Silverblue, bootc) mount `/` as an
overlay, and refusing it would refuse every dump on such a host, also
one on the local xfs at `/var`, with no override. A composefs lower is a
local erofs image and an object directory, so a lookup through it waits
on no server. The mountinfo check therefore judges stacking types only
at the deepest point covering the path, every mount listed there (an
overmount refuses if any of them stacks), and network, FUSE and cluster
types at every point on the way. The values are uapi `linux/magic.h` and
`linux/gfs2_ondisk.h`, checked against the dev host's headers; the
mountinfo names are the kernel's file system type names. The `f_type`
of the opened file decides; the mountinfo check comes first only so a
lookup never waits on a hung mount before that. Outside the list a file
system passes, so an out-of-tree network file system without a uapi
magic (Lustre) is not refused; the operator guide asks for a local disk.

**Known limits** (review run 2, findings 3 and 4; follow-up #207):

- the refusal is a denylist: Lustre (0x0BD00BD0), GPFS / Spectrum Scale
  (0x47504653), BeeGFS (0x19830326) and OrangeFS (0x20030528) pass both
  checks, and so does a local file system on a loop device whose backing
  file is on NFS; a read there can wait without end when the server is
  lost (an allowlist of local types would fail closed instead, see
  Rejected below). ADR-059 closes this: every host step runs on a
  reader thread whose answers the load waits for at most `transfer_ms`
  (D1), and the list grows to 27 types (D5);
- a stacking file system above the dump's own is walked through
  unjudged: its layers are not tied to it in mountinfo, and a layer on a
  network mount could make a lookup wait. ADR-059 D1 closes this: the
  lookup runs on the reader thread, so such a wait is bounded;
- the mountinfo is read as UTF-8 (`read_to_string`): a mount point with a
  non-UTF-8 name, which any local user can create through setuid
  `fusermount3`, makes every registered load fail with "the runner's
  mountinfo cannot be judged"; and under `allow_dump_in_argv` the
  unreadable mountinfo yields no mounts, so the mountinfo pre-check is
  skipped and only the `fstatfs` check is left. ADR-059 D3 and D4 close
  this: mountinfo is read as bytes, and the override no longer covers a
  mountinfo that cannot be judged.
Rejected: an allowlist of local types (ext4, xfs, btrfs, ...), which
would refuse every local file system not listed (bcachefs, f2fs, ZFS,
...) and needs a change for each; a timer around the reads, which needs
a second thread per load and still leaves a thread stuck in an
uninterruptible wait.

While streaming, a read that ends early fails the load ("ended after N
bytes"), and after the last chunk one more read must find the end ("grew
past N bytes"). A file of the same size whose bytes changed is caught in
the pod (D4). No new crate, and no edge into `libc`: the adapter takes
two support crates, `boneli-sys` for the two calls above and
`boneli-private-dir` for the ancestor rule (D6).

Decided at #182 STOP 1 against an exec-input extension of the `Sandbox`
port and a read-only bind of the dump (Alternatives).

### D3. Bounds: 1 GiB, `transfer_ms`, the restore under `limits`

- **Bytes: the registered size, exact, at most 1 GiB (1,073,741,824
  bytes, `MAX_DUMP_BYTES`).** The size is checked at the open, at the end
  of the stream and in the pod (`wc -c`). 1 GiB is the size the
  acceptance loads (D7), decided at #182 STOP 1 from the test hosts'
  memory, not from customer data, of which there is none: every copy
  lives in the pod's tmpfs (ADR-042 D4), and at 1 GiB the database
  container's `/tmp` held 2.05 GiB after a load and one copy (measured,
  D7), under 4 GiB during the extraction; GitHub documents 16 GiB for the
  public-repository runners of `oci-acceptance` (not verified here). A 2
  GiB dump would need about twice that, plus a 2 GiB file on the runner's
  disk, and no run of ours has shown it fits; the cap rises when the
  acceptance runs at the new size. Below the cap, the physical bound is
  the container's `tmp_bytes`: a dump that does not fit fails its append
  with ENOSPC (`registered_append_failure_cleans_up`).
- **Time: `transfer_ms` per registration**, for the prepare and every
  append. The clock (`Instant`) starts before the prepare; an exec starts
  only while less than `transfer_ms` has passed, and runs with the
  configured wall time cut to what is left (`min(limits.wall_ms,
  transfer_ms - elapsed)`). A transport step killed at a cut wall time
  names `transfer_ms` in its detail. The restore runs under
  `PostgresConfig::limits`, as every other command; at 1 GiB it is the
  slowest exec (D7).
- **The rule for the values**, applied to the acceptance's: `transfer_ms`
  is 2 x the slowest transport measured, the dev host included, rounded
  up to a whole minute; `limits.wall_ms` likewise over the slowest exec,
  the restore. A bound near the slowest fails loads on a loaded runner
  (ADR-048 measured the dev host 12 to 22 times slower than CI); one far
  above it only delays the failure of a hung transport, which each
  exec's own wall time bounds as well. See D7 for the values.
- **`tmp_bytes`** of the database container must hold, for a
  `DirectoryTar` dump, the tar and its extraction at once (2 x the dump),
  then the restored snapshot, every live copy and the WAL near
  `max_wal_size` (ADR-048 D8's rule); a `Custom` dump needs 1 x the dump
  next to the snapshot during the restore. The operator guide
  (`docs/data-postgres.md`) states it.

### D4. The pod checks size and SHA-256 before the restore

Two scripts are added to ADR-048's fixed set (6 to 8), with `$1` the file,
`$2` the registered size, `$3` the database and `$4` the registered
SHA-256:

- `RESTORE_REGISTERED`: ADR-048's size check, then the digest check, then
  `pg_restore --exit-on-error --no-owner --no-privileges` inside
  ADR-052 D4's 64 KiB tail;
- `RESTORE_REGISTERED_DIRECTORY`: the same two checks, then `mkdir
  "$1.d"`, `tar -x -o -f "$1" -C "$1.d"` (`-o`: the extracting user owns
  the files, in GNU tar and busybox), the tar removed, a tar that fails
  removes `$1.d` and exits 1; then `pg_restore ... --format=directory
  "$1.d"` under the same tail; `$1` and `$1.d` are removed on every path.

The digest check is `sum=$(sha256sum < "$1") && sum=${sum%% *} && [
"$sum" = "$4" ]`, else the file is removed, the script names both digests
and exits 1, and no restore runs; GNU coreutils and busybox both print the
digest first. `REMOVE`, the cleanup after any failure, becomes `rm -rf
"$1" "$1.d"`. The scripts stay POSIX sh in the pod, for ADR-048's reason:
Rust there would need a binary bound into every image.

The check runs in the pod, not on the host, so the adapter has no hash
and no `boneli-https` as a normal dependency (D6). It sees the bytes that
arrived, so it covers a file changed on the host during the transport
(`registered_file_changed_during_transport`) and a chunk lost on the way,
and the operator's digest covers a dump replaced on the host between two
loads. The image's `sha256sum` does the hashing: the image is pinned by
digest (ADR-009), and the load runs before any agent process in that pod
(the verify pod is clean, invariant 6). Cost at 1 GiB: 0.63 to 1.23 s
of `sha256sum` (D7), against the plan's estimate of 1 to 3 s. Decided at
#182 STOP 1, against the size alone, which would miss a same-size change.

The tar is the operator's, checked by its digest; it is extracted inside
the pod as the pod's user, where GNU tar's own rules on member names
apply; nothing reaches the host.

### D5. Never in the workspace

The dump goes from the host file to the database container's `/tmp`; it
never enters `/workspace`. `Sandbox::export` reads only the workspace
(ADR-042 D5), `Git::diff` takes the export, and the patch policy judges
the tree `apply` built from that diff (ADR-023 D4), so the dump is in none
of them. This also holds when the database container is the first one and
holds the workspace: `/tmp` is that container's own tmpfs (ADR-042 D4).

The `DataSnapshot` contract gains `load-leaves-workspace` (7 clauses):
the workspace read before a load must equal, byte for byte, the one read
after the load, after a copy and a change in it, and after the copy's
removal. `Probe` gains `workspace`, which each adapter's own test
implements: `Sandbox::export` for the Postgres adapter's acceptance, the
fake pod's file list for its unit tests, nothing for the in-memory
adapter, which has no sandbox. The mutant `LoadWritesWorkspace` in
`boneli-replay-check` appends its source to the workspace on `load` and
fails the clause (ADR-004, D2).

### D6. No egress

The adapter's normal dependencies are exactly `boneli-domain`,
`boneli-app`, `boneli-sys` and `boneli-private-dir` (the last two for the
host file, D2); none of its shipped source names a socket type or the
HTTP crates, and it calls nothing of the two support crates but
`fs::open_beneath`, `fs::file_system_type` and `check_ancestor_dirs`
(`no_network_path` checks all three); `boneli-https` is a dev-dependency
for the tests' SHA-256 only. The transport has no upload step: the bytes go
from a host file into the pod through exec arguments. The pod has loopback
only (ADR-042 D7): the acceptance reads `/proc/net/dev` in the database
container (only `lo`), `/proc/net/route` (no route), and a connect to
192.0.2.1:443 fails at once (`Network is unreachable`, 3 to 10 ms).

### D7. Acceptance at size and the measurements

`postgres_data_registered_dump_at_size` in `boneli_acceptance_sandbox`,
run by `oci-acceptance` on x86_64 and arm64 (the PR touches
`crates/boneli-data-postgres/**`, ADR-048 D8):

- a one-container pod fills a table with rows of 1,024 random bytes
  (pgcrypto's `gen_random_bytes`), sized from a 20,000-row sample so the
  `pg_dump -Fd -Z 1` directory packed as tar ends just under 1 GiB; the
  table name is a random marker that sits uncompressed in `toc.dat`; zero
  blocks fill the tar to exactly 1,073,741,824 bytes (tar stops at its
  end-of-archive blocks), which is 10,924 chunks (98,301 x 10,923 + 1);
- the tar is copied to the runner's disk in 64 MiB slices through exec
  stdout, its SHA-256 computed there and compared with the pod's, and
  registered as `DirectoryTar`; that pod is destroyed;
- a fresh two-container pod (`tmp_bytes` 4 GiB, `memory_bytes` 9 GiB:
  64 MiB + 2 x (4 GiB + 64 MiB) = 8,791,261,184 bytes fits) loads it: the
  export is equal byte for byte before and after and does not hold the
  marker, the row count and an order-independent checksum of a copy equal
  the source's, and the network checks of D6 pass.

The second contract run of `postgres_data_passes_contract` loads
`registered:small` (a 14,751-byte `pg_dump -Fc`) on a pod whose one
container `db` holds the workspace; `postgres_data_forms_and_sessions`
loads a registered dump into two pods (agent and verify) with equal
rows, an unregistered name runs no exec, and a registration with another
file's digest fails with no database and no file left.

**Measurements.** Dev host: x86_64, Fedora 44, Linux 7.3.6, 31 GiB,
`heavy.slice` at 300 % CPU, load average 2 to 3 (run 1), 4 to 6 (run
2) and 1 to 3 (run 3). CI: the two `oci-acceptance` legs of this PR (run 47071245509,
`ubuntu-latest` and `ubuntu-24.04-arm`, 16 GiB each by `/proc/meminfo`).
All in a test build (unoptimized), as CI runs it. Transport is the
load's time minus its other execs: the prepare, the appends and the
runner's own reads and base64 encoding; MB/s is the dump's bytes over
the appends' time alone. Restore is the whole script: size check, digest
check, extraction and `pg_restore`.

| Host | Transport | Appends (sum) | Append (min / median / max) | MB/s over the appends | Restore | Make template | Copy |
|---|---|---|---|---|---|---|---|
| dev host, run 1 | 162.2 s | 84.4 s | 4.9 / 6.6 / 53.2 ms | 12.73 | 20.0 s | 0.053 s | 2.03 s |
| dev host, run 2 | 145.1 s | 73.8 s | 4.6 / 6.2 / 92.9 ms | 14.55 | 19.1 s | 0.057 s | 2.14 s |
| dev host, run 3, under the values below | 140.3 s | 71.6 s | 5.0 / 6.2 / 90.3 ms | 14.99 | 18.8 s | 0.054 s | 1.86 s |
| CI x86_64 | 74.3 s | 38.0 s | 3.0 / 3.5 / 7.5 ms | 28.25 | 10.8 s | 0.028 s | 1.26 s |
| CI arm64 | 127.9 s | 52.1 s | 4.0 / 4.7 / 7.7 ms | 20.59 | 9.2 s | 0.028 s | 1.17 s |

On the same bytes in the pod:

| Host | `cat` `/tmp` to `/tmp` (the floor of any transport into tmpfs) | `sha256sum` (the digest check) | tar extraction and removal |
|---|---|---|---|
| dev host, run 2 | 0.675 s (run 1: 0.633 s) | 1.227 s | 0.771 s |
| CI x86_64 | 0.551 s | 0.716 s | 0.749 s |
| CI arm64 | 0.485 s | 0.629 s | 0.586 s |

On every host the restored database is 1,032,148,659 bytes
(`pg_database_size`), and `/tmp` of the database container held about
2,148,100 KiB (2.05 GiB) after the load and one copy. The 1 GiB of
appends took 3.5 to 6.6 ms each (median), against ADR-048's 3.1 to
7.1 ms from three appends: its extrapolation of 33.9 to 77.6 s per GiB
for the appends held within 12 % (33.9 against 38.0 s on CI x86_64,
49.2 against 52.1 s on arm64, 77.6 against 84.4 s on the dev host), and
the dev host, at a lower load than ADR-048's runs 1 and 2 (about 10),
stayed far below their 57 to 61 ms. The runner's side, reading
and encoding in a test build, is about as long again as the appends
(36 to 78 s).

**Values.** By D3's rule: `transfer_ms` 360,000 (2 x the dev host's
162.2 s, the slowest transport, is 324.4 s, rounded up to 6 minutes),
2.2 times the dev host's slowest and 2.8 times CI arm64's;
`limits.wall_ms` of the load 60,000 (2 x the restore's 20.0 s on the dev
host, rounded up to 1 minute), 5.6 times CI's slowest restore. The
commands that make the dump keep a hang bound of their own; they are the
test's setup, not the load.

### D8. No registered load where other users can read the arguments

Decided at #182 STOP 2, from review run 1's finding 1.

**The risk.** The transport (D2) puts the dump on the runner's host as
exec arguments: each of the 10,924 appends of a 1 GiB dump is a process
`sh -c '<APPEND>' boneli-data <file> <131,068 base64 characters>` for
3 to 90 ms (D7). A process's arguments are in `/proc/<pid>/cmdline`, mode
0444, and the pod's processes are host processes in the runner's PID
namespace: on a host whose procfs shows every process to every user (the
default, and the dev host and both CI legs), any local user who polls
`/proc/[0-9]*/cmdline`, or just `ps -eo args`, reads the anonymized
customer data chunk by chunk, also when the operator keeps the dump file
at mode 0600 (review run 1 found an argument of a process in a user and
PID namespace from a host-side `grep` on the dev host). ADR-048 D3 never
weighed it: its seeds are repository content, not secret.

**The gate.** A `registered:` load is refused before any exec and before
a name is issued (`check the host for the registered dump ...`) unless
every procfs mount in the runner's `/proc/self/mountinfo` carries a
`hidepid` that hides another user's process: `noaccess` (1),
`invisible` (2) or `ptraceable` (4), by name (Linux 5.8 and newer) or by
number (before). For all three, `has_pid_permissions` (fs/proc/base.c,
read from the source, not run) lets a reader into `/proc/<pid>/` only if
`ptrace_may_access(PTRACE_MODE_READ_FSCREDS)` holds or, for 1 and 2, the
reader is in the mount's `gid=` group; another uid may not trace the
pod's processes (they belong to the runner's uid in a user namespace the
runner owns), so `cmdline` stays closed to it. `noaccess` counts although
it leaves the PID directories visible: their contents, `cmdline`
included, are what it closes. `off` (0), no `hidepid` at all, an unknown
value, no procfs mount, and a mountinfo that cannot be read or parsed
refuse (fail closed). Every procfs mount counts, not only `/proc`: from
5.8 each mount has its own options, and a second mount without `hidepid`
shows the same processes. Which `/proc` is judged: the runner's view. The
runner shares the host's PID and mount namespaces (ADR-042 D9, the
preflight that `LinuxSandbox` runs before every pod); a runner outside
them runs only under a preflight override that `LinuxSandbox::overridden`
reports, and then the host's procfs is not the one this gate reads.

**The mount to use: `hidepid=invisible,gid=<G>`**, where G is a group
only the runner's user holds, as its primary group (review run 2,
finding 1). Plain `hidepid=invisible` passes this gate but breaks every
pod below Linux 6.17: there the mount namespace has no fixed initial
inode, so the sandbox preflight (ADR-042 D9) tells the runner's mount
namespace from the host's by reading `/proc/1/mountinfo`; under
`hidepid` a runner that is not root cannot see `/proc/1`, the read fails,
and the preflight reports `module-autoload` and `binfmt-interpreter`
gaps, so `LinuxSandbox` refuses every pod, with a registered dump or
without. Getting pods back then takes `allow_module_autoload` and
`allow_binfmt_interpreters`, which weaken the sandbox, or
`allow_dump_in_argv`, which undoes this decision. That covers Debian 12
(6.1, the floor), Debian 13 and RHEL 10 (6.12) and Ubuntu 24.04 (6.8,
6.14). With `gid=G` the runner, a member of G, keeps reading `/proc/1`,
and the gate passes because it accepts `gid=`. G must be the runner's
primary group: the same preflight refuses supplementary groups (ADR-042
D9). Every member of G reads every process's arguments, the dump's
chunks included (the list below), so no other user may hold G, as primary
or supplementary group; the gate cannot see who does and does not check
it. From 6.17 the preflight compares fixed inodes and needs no `/proc/1`,
and plain `hidepid=invisible` works as well. `ptraceable` exempts no one through
`gid=` (review run 3), so below 6.17 it breaks every pod as plain
`hidepid=invisible` does; `noaccess,gid=G` works like `invisible,gid=G`. Checked in a user namespace
with a fresh procfs (review run 2): under `hidepid=invisible` the
runner's uid got ENOENT on `/proc/1/mountinfo`; under
`hidepid=invisible,gid=<its primary gid>` it read the file, and another
uid still got ENOENT on `/proc/1/cmdline`.

**What `hidepid` leaves open,** stated, not checked:

- root, and every process with `CAP_SYS_PTRACE`;
- every process of the runner's own uid (same-uid tracing passes the
  read check; Yama restricts attaching, not reading);
- under `noaccess` and `invisible`, the members of the mount's `gid=`
  group (gid 0, root's group, when the option is absent; read from the
  source): they see every process, the dump's chunks included, so the
  group the guide's mount names holds the runner's user alone, and an
  operator who names another group trusts it like root;
- **audit logging of `execve`** (a common CIS/STIG rule, `-S execve`):
  the kernel logs every argument of every exec into the audit trail
  whatever `hidepid` says, so one 1 GiB load writes about 1.43 GB of
  base64 into it (derived, not measured: 10,923 x 131,068 + 4 =
  1,431,655,768 characters, before record headers), and a run, which
  loads at least two pods (agent and verify), about 2.9 GB, into the
  audit log and whatever it ships to. The gate cannot see audit rules
  (reading them needs `CAP_AUDIT_CONTROL`); the operator guide says so.

**The override.** `PostgresConfig::allow_dump_in_argv`, off by default,
lets a refused load through, named like the sandbox's host overrides
(`allow_ext4_fast_commit`, ADR-049). What it let through is reported by
`PostgresData::overridden()` (`Overridden::DumpInArgv`, shown as
`allow_dump_in_argv: <why>`), the last registered load's verdict, for the
composition root (#13) to log next to `LinuxSandbox::overridden()`. The
acceptance sets it: the CI runners mount `/proc` without `hidepid`, and
their test data is not secret.

**The durable fix** is an exec input in the `Sandbox` port (Alternatives;
the trigger in Consequences has fired), so the dump reaches the pod
through a pipe and never through arguments; #13, which wires the adapter
into runs, weighs it. With it, this gate and its override go.

Rejected: loading without a gate and stating the risk only, which puts
customer data in reach of every local user on a default host; refusing
`registered:` until the exec input exists, which blocks #182's use on
hosts that do hide processes; detecting audit rules, which an
unprivileged runner cannot read.

**Tests.** `hidepid_values_decide_the_gate` (every value, a second procfs
mount, no procfs), `registered_load_needs_hidden_processes` (four
refusals with nothing run and no name issued, each let through by the
override and reported, the report cleared by a load on a hidden host,
workspace and database sources not gated), and
`registered_gate_reads_the_real_host`; hand-applied mutants that drop the
gate, ignore or do not report the override, accept `off`, stop after the
first procfs mount or pass a host without procfs each fail one of them.

## Consequences

- A customer's dump reaches the pod without touching the workspace, the
  diff or the patch policy, and is checked byte for byte before the
  restore.
- The operator registers every dump with its size and digest, and
  registers it again (new digest) for every new dump.
- **Throughput.** The transport is one exec per 98,301 bytes, 10,924 per
  GiB: 74 to 162 s per GiB measured (D7), of which the appends are about
  half and the runner's reading and encoding in a test build the rest;
  an in-pod copy of the same bytes takes 0.5 to 0.7 s. A run loads at
  least two pods (agent and verify), each paying it. **Trigger for the
  exec-input lever** (ADR-048's Alternatives): a measured load at the
  operator's size whose transport takes longer than its restore. At 1 GiB
  it does on every host measured (74 s against 10.8 s on CI x86_64, 162 s
  against 20 s on the dev host), so the trigger has fired: #13, which
  wires the adapter into runs, weighs the lever against its cost (about
  three PRs on the always-review list) with D7's table as the input.
- **Host requirements** (D2, D8): a registered dump loads only from a
  local file system, under directories no other user can rename, on a
  host whose procfs hides other users' processes (with `gid=` the
  runner's primary group below Linux 6.17, D8), unless the operator
  sets `allow_dump_in_argv`; on a host that audits `execve`, every load
  writes the dump's base64 into the audit log whatever the gate says.
- **Pod memory.** A `DirectoryTar` dump needs twice its size in `tmp`
  during the extraction, on top of the snapshot, copies and WAL (D3).
- **Per-exec leaks.** 10,924 execs per GiB amplify any leak in the sandbox
  (descriptors, threads, stuck children); the at-size test doubles as a
  soak, and a failure there is a sandbox bug to fix, not a reason to
  loosen the test.
- `oci-acceptance` runs one test more, its longest: about 4.5 minutes on
  the dev host; on this PR's run the whole acceptance job took 5.3
  minutes on x86_64 and 7.2 on arm64, inside its 45-minute timeout.
- Greenmask compatibility rests on its documentation; the tests use
  `pg_dump -Fd` as the stand-in, and no real Greenmask dump is run.

## Alternatives considered

- **An exec-input extension of the `Sandbox` port** (decided at #182 STOP
  1: not now). One exec per dump instead of one per chunk; its floor is
  the in-pod copy, 0.5 to 0.7 s per GiB (D7). It needs a writer
  arm in `boneli-sys`' output loop with a SIGPIPE/EPIPE path, changes the
  port, its contract and both adapters, all on the always-review list,
  about three PRs. The trigger above says when it pays; it also ends
  D8's exposure of the dump in host process arguments.
- **A read-only bind of the dump into the database container.** No
  transport and no tmpfs copy of the tar, and directory dumps natively;
  but a new kind of host bind into a pod, on the security boundary, and a
  change to `SandboxSpec` and its contract.
- **The issue's candidate: a layer sealed in a prepare sandbox.** The
  bytes enter that sandbox as `WorkspaceBytes`, the whole dump in the
  runner's memory and again as runner-charged tmpfs pages (ADR-042 D4,
  "Who pays for the copy-in"), and a layer mounts only in the first
  container under `/workspace`, so `pg_restore` in `db` could not see it
  without changing ADR-042 D2 and D6.
- **A host path in the source text** (D1): any file the runner's user
  can read.
- **Size only, no digest** (D4).
- **Hashing on the host.** The adapter would need `boneli-https` as a
  normal dependency (the one SHA-256 of the repository) and would still
  not see what arrived in the pod.
- **No byte cap, only `tmp_bytes`** (the plan's first proposal): the
  operator decided at STOP 1 to cap at the size the acceptance proves.
- **Another language in the pod.** As ADR-048: the scripts are fixed lines
  of POSIX sh; the adapter around them is Rust.

## Accept when

`oci-acceptance` passes on this PR on x86_64 and arm64 and the table of
measurements holds its numbers.
