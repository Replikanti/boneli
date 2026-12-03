# ADR-054: Registered database dumps into a pod

- Status: proposed
- Date: 2026-12-03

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

The host file must pass, before any exec and before a name is issued:

- the path equals `fs::canonicalize` of it, compared as bytes (no symlink
  at it or above it, no `.` or `..`, no trailing `/`; the shim path's rule
  of ADR-050 D4);
- `lstat` shows a regular file;
- the open is `O_RDONLY | O_NONBLOCK` (0o4000 on x86_64 and aarch64), so a
  FIFO swapped in after the `lstat` returns at once instead of blocking;
- `fstat` of the open file shows the same device and inode, a regular
  file, and exactly the registered size.

While streaming, a read that ends early fails the load ("ended after N
bytes"), and after the last chunk one more read must find the end ("grew
past N bytes"). A file of the same size whose bytes changed is caught in
the pod (D4). No new crate: std only, no `libc`.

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
(the verify pod is clean, invariant 6). Cost at 1 GiB: D7. Decided at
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

The adapter's normal dependencies stay exactly `boneli-domain` and
`boneli-app`, and none of its shipped source names a socket type or the
HTTP crates (`no_network_path`); `boneli-https` is a dev-dependency for
the tests' SHA-256 only. The transport has no upload step: the bytes go
from a host file into the pod through exec arguments. The pod has loopback
only (ADR-042 D7): the acceptance reads `/proc/net/dev` in the database
container (only `lo`), `/proc/net/route` (no route), and a connect to
192.0.2.1:443 fails at once (`Network is unreachable`, 10 ms on the dev
host).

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

**Measurements.** Dev host: x86_64, Fedora 44, Linux 7.3.6, `heavy.slice`
at 300 % CPU, load average 2 to 3, test build (unoptimized, as on CI).
Transport is the load's time minus its other execs: the prepare, the
appends and the runner's own reads and base64 encoding; MB/s is the
dump's bytes over the appends' time alone.

| Host | Transport | Append (min / median / max) | MB/s over the appends | Restore (checks, extraction, pg_restore) | Make template | Copy |
|---|---|---|---|---|---|---|
| dev host | 162.2 s | 4.9 / 6.6 / 53.2 ms | 12.73 | 20.0 s | 0.053 s | 2.03 s |

On the same bytes in the pod, a `cat` from `/tmp` to `/tmp`, the floor
any transport into the pod's tmpfs pays, took 0.633 s on the dev host.
The restored database is 1,032,148,659 bytes (`pg_database_size`), and
`/tmp` of the database container held 2,148,100 KiB after the load and
one copy.

**Values.** `transfer_ms` and the load's `limits.wall_ms` in the
acceptance are set by D3's rule from the table.

## Consequences

- A customer's dump reaches the pod without touching the workspace, the
  diff or the patch policy, and is checked byte for byte before the
  restore.
- The operator registers every dump with its size and digest, and
  registers it again (new digest) for every new dump.
- **Throughput.** The transport is one exec per 98,301 bytes, 10,924 per
  GiB, at about 160 s per GiB on the dev host in a test build, where the
  appends themselves took 84 s and the rest is the runner's reading and
  encoding; an in-pod copy of the same bytes takes under a second. A run
  loads at least two pods (agent and verify), each paying it. **Trigger
  for the exec-input lever** (ADR-048's Alternatives): a measured load at
  the operator's size whose transport takes longer than its restore. At
  1 GiB on the dev host it does (162 s against 20 s), so #13 is where the
  lever is weighed against its cost, with this table as the input.
- **Pod memory.** A `DirectoryTar` dump needs twice its size in `tmp`
  during the extraction, on top of the snapshot, copies and WAL (D3).
- **Per-exec leaks.** 10,924 execs per GiB amplify any leak in the sandbox
  (descriptors, threads, stuck children); the at-size test doubles as a
  soak, and a failure there is a sandbox bug to fix, not a reason to
  loosen the test.
- `oci-acceptance` runs one test more, its longest: about 4.5 minutes on
  the dev host, inside the job's 45-minute timeout.
- Greenmask compatibility rests on its documentation; the tests use
  `pg_dump -Fd` as the stand-in, and no real Greenmask dump is run.

## Alternatives considered

- **An exec-input extension of the `Sandbox` port** (decided at #182 STOP
  1: not now). One exec per dump instead of one per chunk; its floor is
  the in-pod copy, 0.633 s per GiB on the dev host. It needs a writer
  arm in `boneli-sys`' output loop with a SIGPIPE/EPIPE path, changes the
  port, its contract and both adapters, all on the always-review list,
  about three PRs. The trigger above says when it pays.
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
