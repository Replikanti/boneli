# PostgreSQL data in a pod: registering a dump

`boneli-data-postgres` loads a replica's data into the pod's PostgreSQL
(ADR-048). Next to seed files in the repository (`sql:<path>`,
`dump:<path>`) and databases a program filled in the pod
(`database:<name>`), it loads an anonymized dump you prepared on your
side, for example with Greenmask: you register it on the runner's host
under a name, and a source `registered:<name>` loads it (ADR-054). The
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
| `path` | the absolute path of the file, with no symlink at it or above it, no `.` or `..` and no trailing `/` |
| `bytes` | its exact size, `stat -c %s <file>`; at most 1 GiB (1,073,741,824 bytes) |
| `sha256` | its digest as `sha256sum <file>` prints it: 64 lower-case hex digits |
| `format` | `Custom` or `DirectoryTar` |
| `transfer_ms` | the bound on carrying it into the pod, see below |

A new dump is a new registration: its size and digest change. The pod
compares both with what arrived before it restores anything, and a dump
whose bytes differ fails the load with both digests in the detail.

Keep dumps in a directory only the runner's user can write: whoever can
replace the file can make every load fail, though not make a different
dump load (the digest).

## Sizing

- **`transfer_ms`.** The transport is one exec per 98,301 bytes, 10,924 per
  GiB. The measurements of ADR-054 D7 give its time per GiB on the test
  hosts; take 2 x the slowest time you measure on your runner at your
  size, rounded up to a minute. A bound near the measured time fails
  loads on a busy runner; one far above it only delays the failure of a
  hung transport.
- **`limits.wall_ms`** bounds every command, the restore included, which
  is the slowest at size: the same rule over the restore's time.
- **`tmp_bytes`** of the database container must hold, at once:
  - for a directory dump, the tar and its extraction (2 x the dump), then
    for both formats
  - the restored snapshot, a copy per live run, and the WAL near
    `max_wal_size`.

  At 1 GiB of random data the restored database was 1.03 GB and `/tmp`
  held 2.05 GiB after a load and one copy (ADR-054 D7). Real data usually
  compresses, so its database is larger than its dump.
- **`memory_bytes`** of the pod must cover the workspace and every
  container's `tmp_bytes` and `shm_bytes` (`PodLimits::check`).
