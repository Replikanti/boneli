# PostgreSQL data in a pod: registering a dump

`boneli-data-postgres` loads a replica's data into the pod's PostgreSQL
(ADR-048). Next to seed files in the repository (`sql:<path>`,
`dump:<path>`) and databases a program filled in the pod
(`database:<name>`), it loads an anonymized dump you prepared on your
side, for example with Greenmask: you register it on the runner's host
under a name, and a source `registered:<name>` loads it (ADR-056). The
dump never enters the workspace, so it is never part of a fix's diff.

Boneli cannot check that a dump is masked. Registering one is your
statement that it is fit to be read by the agent, whose model provider
sees what it reads (`docs/ARCHITECTURE.md`, "Data and the LLM").

## Formats

- **Custom** (`DumpFormat::Custom`): an archive of `pg_dump -Fc`.
- **Directory packed as tar** (`DumpFormat::DirectoryTar`): a directory of
  `pg_dump -Fd`, Greenmask's format, packed into one file from inside the
  dump directory:

  ```sh
  tar -cf /srv/boneli/dumps/shop.tar -C /path/to/greenmask/dump .
  ```

  Remote storage (Greenmask's S3 back-end) is not read: copy the dump to a
  local file first.

## Registering

Each `RegisteredDump` in `PostgresConfig::dumps` has:

| Field | Value |
|---|---|
| `name` | what the source names: `[a-z0-9][a-z0-9._-]{0,62}` |
| `path` | the absolute path of the file, with no symlink at it or above it, no `.` or `..` and no trailing `/`; see where it may sit, below |
| `bytes` | its exact size, `stat -c %s <file>`; at most 1 GiB (1,073,741,824 bytes) |
| `sha256` | its digest as `sha256sum <file>` prints it: 64 lower-case hex digits |
| `format` | `Custom` or `DirectoryTar` |
| `transfer_ms` | the bound on carrying it into the pod, see below |

A new dump is a new registration: its size and digest change. The pod
compares both with what arrived before it restores anything, and a dump
whose bytes differ fails the load with both digests in the detail.

## Where a dump may sit

A load opens the file only if (ADR-056 D2, ADR-059):

- it lies on a local file system, because a lookup or read on a network
  file system can wait on a server or a daemon without end:
  - refused at the dump and on every mount above it, by the type the
    runner's mountinfo shows: NFS, SMB/CIFS, 9p, Ceph, AFS, Coda, FUSE
    (sshfs, virtiofs, GlusterFS, every `fuse.<subtype>` and
    `fuseblk.<subtype>`, ...), OCFS2, GFS2, Lustre, BeeGFS, OrangeFS and
    the shared folders of VirtualBox;
  - refused only where the dump itself sits, by the type of the opened
    file, because their mountinfo names are not known for sure: GPFS,
    ACFS, IBRIX, PanFS, StorNext and the shared folders of VMware and
    Parallels. A lookup through one of them above the dump is not
    refused; the bounded wait below covers its hang;
  - overlayfs, eCryptfs, aufs and shiftfs (the root of an old LXD
    container, ADR-110 D8) are refused where the dump sits, but not above
    it (an overlay at `/` on ostree or composefs hosts is fine for
    a dump on the local file system at `/var`);
- the runner's `/proc/self/mountinfo` can be read and parsed and has a
  mount that covers the dump's path. This holds also under
  `allow_dump_in_argv`, which covers only the `hidepid` check below:
  without the mountinfo the mount check cannot run, so the load is
  refused;
- every directory above it is owned by root or the runner's user and not
  writable by its group or others, unless sticky (`/tmp`), as for the
  shim: whoever could rename one could put another file in the dump's
  place after the check;
- the file itself is owned by root or the runner's user and not writable
  by its group or others.

So keep dumps in a directory such as `/srv/boneli/dumps` (`chmod 700`,
owned by the runner's user) on a local disk, at mode 0600.

**A hang anywhere else is bounded by `transfer_ms`** (ADR-059). The list
above is a fast path; it cannot see a local file system on a loop, NBD,
iSCSI or NVMe-oF device whose storage is on the network, a stacking
mount above the dump whose layer is, or a network file system it does
not name. So every host step of a load (the mount check, the path
checks, the open, each chunk read and the end check) runs on a thread of
its own, `boneli-dumpread`, and the load waits at most `transfer_ms`
for the open and at most what is left of it for each chunk. A load that
gets no answer in time fails with `no answer from the host within ...`.

What a hung read leaves behind: its thread, blocked in the kernel, with
one open file descriptor and at most one chunk (98,301 bytes) of memory,
until the read returns or the runner exits. Until then every later load
of the same registered path is refused at once (`an earlier read of
<path> got no answer within transfer_ms and has not returned`); other
registered dumps and every other source keep loading. To clear it, fix
the mount (the read then returns and the next load of that file works)
or restart the runner. The stuck threads of one runner are at most the
number of distinct registered paths plus the loads in flight when a
file system hung, so the composition root keeps one `PostgresData` for
all registered loads of a process.

## Hiding the dump from other users

The dump travels into the pod as exec arguments, 131,068 base64
characters per process, and a process's arguments are readable in
`/proc/<pid>/cmdline`. On a host whose `/proc` shows every process to
every user, any local user could read the dump while it loads. A load is
therefore refused unless every procfs mount the runner sees hides other
users' processes (ADR-056 D8). Give the runner's user a group of its
own as its primary group (here `boneli`, which no other user may hold,
as primary or supplementary group), and mount `/proc` with it:

```sh
sudo mount -o remount,hidepid=invisible,gid=boneli /proc
```

and, to keep it, `hidepid=invisible,gid=boneli` in the options of
`/proc` in `/etc/fstab` (systemd hosts: a `proc` line there is applied
at boot). `noaccess` counts as well. `ptraceable` passes the dump
check but exempts no one through `gid=`, so below Linux 6.17 it breaks
every pod as plain `hidepid` does (next paragraph); use it only from
6.17. Check with
`grep ' - proc ' /proc/self/mountinfo`: every line needs one of them.

The `gid=` matters below Linux 6.17 (Debian 12 and 13, RHEL 10, Ubuntu
24.04): there the sandbox's host preflight reads `/proc/1/mountinfo` to
tell the runner's mount namespace from the host's, and with plain
`hidepid=invisible` the runner cannot see `/proc/1`. Every pod is then
refused with `module-autoload` and `binfmt-interpreter` gaps, also
without a registered dump (`docs/sandbox-linux.md`). With `gid=` the
runner's primary group the runner still reads it. It must be the primary
group: the preflight refuses supplementary groups. From 6.17 the
preflight needs no `/proc/1`, and plain `hidepid=invisible` works too.

Even then the arguments stay readable to root, to processes of the
runner's own user, and to every member of the group named by `gid=` on
the procfs mount (root's group when it is absent): they see all
processes, so that group must hold the runner's user alone. And if the host audits `execve`
(auditd, a common hardening rule), the kernel writes every argument into
the audit log whatever `hidepid` says: about 1.4 GB of base64 per GiB
loaded, per pod, and a run loads at least two pods. Exclude the runner's
user from that rule or accept that the audit log holds the dump.

To load on a host that does not hide processes, set
`PostgresConfig::allow_dump_in_argv`. The adapter then loads, and
`PostgresData::overridden()` reports what it let through
(`allow_dump_in_argv: ...`) for your log. The override covers this
check only: a mountinfo that cannot be read or parsed, or that has no
mount covering the dump, refuses the load anyway (ADR-059). This is a
stop-gap until the sandbox can pass an input to a command (#13).

## Sizing

- **`transfer_ms`.** The transport is one exec per 98,301 bytes, 10,924 per
  GiB. The measurements of ADR-056 D7 give its time per GiB on the test
  hosts; take 2 x the slowest time you measure on your runner at your
  size, rounded up to a minute. A bound near the measured time fails
  loads on a busy runner; one far above it only delays the failure of a
  hung transport.
- **`limits.wall_ms`** bounds every command, the restore included, which
  is the slowest at size: the same rule over the restore's time.
- **`tmp_bytes`** of the database container (at most 9 GiB in
  `[limits.run]` next to a declared server, ADR-103) must hold, at once:
  - for a directory dump, the tar and its extraction (2 x the dump), then
    for both formats
  - the restored snapshot, a copy per live run, and the WAL near
    `max_wal_size`.

  At 1 GiB of random data the restored database was 1.03 GB and `/tmp`
  held 2.05 GiB after a load and one copy (ADR-056 D7). Real data usually
  compresses, so its database is larger than its dump.
- **`memory_bytes`** of the pod must cover the workspace and every
  container's `tmp_bytes` and `shm_bytes` (`PodLimits::check`).

## The role in gate pods

In every `Verify` pod, and in the env builder's pods with the tally's
broker, the replica's database server is locked before any code of the
tree under verification runs (ADR-092). Right after the services are
healthy, the pod adapter runs one fixed SQL lock as your `[data]` role:

- the role must be the server's superuser at that moment (the runner
  starts PostgreSQL with `initdb -U <PGUSER>`, see below);
- it is renamed to `boneli_superuser` and can no longer log in, and every
  other role is made `NOLOGIN` too;
- a new role with the old name gets `LOGIN CREATEDB` and nothing else,
  with the old password hash when there was one, so `[data] url` and
  your scripts keep working unchanged;
- every client session the open started is ended, after the lock, after
  setup and again after the data steps;
- autovacuum is turned off for the server's life (`ALTER SYSTEM SET
  autovacuum = off`), so no autovacuum worker runs your role's code, an
  index expression for example, after a check (ADR-094, D6); the runs'
  copies have no autovacuum either. On PostgreSQL 15 to 18, past 2^31
  multixact members the server forces a vacuum worker anyway (ADR-094
  known limit 5), and the member files that takes need more than 10 GiB
  of `/tmp`, where the data lives (19 has no such trigger). So a
  configuration with a declared server is refused at load when its
  `[limits.run] tmp_bytes` is above 9 GiB (9,663,676,416 bytes,
  inclusive; ADR-103); `[limits.prepare]` is not bounded, since the
  prepare pod starts no service. The shipped replicas use 1 GiB;
- after setup and after the data steps the role must have left nothing on
  the server outside the seed (ADR-094): no setting of its own (`ALTER
  ROLE ... SET`, also `IN DATABASE`), no database but the seed (none
  after setup), nothing it owns in another database (a large object or
  default privileges in `postgres` or `template1`), no prepared
  transaction and no database at half of either freeze age, at which
  the server would start a vacuum worker even with autovacuum off. The
  seed database's own settings, comment and privileges are allowed.

So in these pods the setup steps, the data steps, the restore and the
test runs use a role without superuser. A dump that needs a superuser to
restore (an extension that is not trusted, `ALTER SYSTEM`, a role it
creates) fails the open as `Data`; restore it without owners and
privileges, as the adapter does (`pg_restore --no-owner
--no-privileges`). A seed, migration or setup step that sets a role or
database default, creates another database, or leaves a large object in
`postgres` or `template1` fails the open as `Data` too, with the counts
of what it left. The names `boneli_lock` and `boneli_superuser` are
reserved, and a configuration of such pods may run one service only,
the database server in the `[data]` container. The debugging agent's own pod keeps the superuser.

The runner starts that server itself (ADR-097): such pods refuse a
service with a `start` command of its own, and the configuration
declares the server instead, in the `[data]` container:

```toml
[[service]]
name = "postgres"
container = "db"
postgresql = { bin = "/usr/lib/postgresql/17/bin", max_wal_size = "128MB" }
health_ms = 120000
```

The runner runs the image's `<bin>/initdb --no-sync -U <PGUSER>
--auth=trust`, then `<bin>/postgres -k /tmp -c listen_addresses=127.0.0.1
-c max_wal_size=<value>` with the data in `/tmp/pgdata` and the port
5432, and waits for `<bin>/pg_isready -h 127.0.0.1 -p 5432`. With `auth =
"scram-sha-256"` TCP logins need the role's password, which `[data]
environment` gives as a literal `PGPASSWORD`. `bin` is a directory
beneath `/usr/` or `/opt/`, `max_wal_size` is optional (`<n>MB` or
`<n>GB`), and `PGUSER` is a literal role name. In these pods `[data]
environment` holds only `PGHOST`, `PGPORT`, `PGUSER` and `PGPASSWORD`,
and no setup or data step runs in the `[data]` container; a seed client
runs in the first container.
