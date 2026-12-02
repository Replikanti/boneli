# ADR-048: PostgreSQL data snapshots through the sandbox

- Status: accepted (2026-12-02, with the PR for #31: its `oci-acceptance` runs passed on both legs)
- Date: 2026-12-02

Implements #31: `boneli-data-postgres`, the `DataSnapshot` port of ADR-004
on PostgreSQL in a pod of ADR-042. Extends ADR-004's `DataSnapshot`
contract under its extension rule (D7). Adds a second `pull_request`
path to the `oci-acceptance` workflow of ADR-009 (D8); ADR-009's "not on
code PRs" holds for every other path.

## Context

`docs/ARCHITECTURE.md` ("Environment and data") gives every bug a clean
copy of the application's data: `CREATE DATABASE <copy> TEMPLATE
<snapshot>`. The hand-written environments (#13) need it for their seed
data and a copy per bug. The data ladder's first two steps are seed data
from the repository and an anonymized snapshot; the third, slices pulled
by brokers, comes later.

What constrains the adapter:

- **No connection from the host.** The pod has loopback only and no route
  from the host (invariant 5, ADR-042 D7), and #31 says no connection
  outside the pod. A host-side PostgreSQL client would need a route into
  the pod.
- **The `Sandbox` port has no input stream.** An exec gets an ended pipe
  as its stdin (ADR-042 D2), so `psql < file` from the host is not
  possible.
- **Only the first container has the workspace** (ADR-042 D2, D4), and the
  database usually runs in another one.
- **The agent is superuser in its own pod.** Anything the adapter sets up
  in a pod the agent can change.
- **Copies live in memory.** A pod's writable storage is tmpfs (ADR-042
  D4), so every copy is a whole database in the pod's memory.

## Decision

### D1. Every command in the pod, through the `Sandbox` port

`PostgresData<S: Sandbox + ?Sized>` holds an `Arc<S>` and a
`PostgresConfig`:

- `container`: where `psql`, `pg_restore`, `sh`, `base64` and `wc` run,
  normally the PostgreSQL server's container;
- `shell`: an absolute path without NUL, because the sandbox resolves no
  program by `PATH` (`boneli-sys` `spawn`);
- `environment`: the image's `Env` (for `PATH`) and libpq's `PGHOST`,
  `PGPORT`, `PGUSER` and `PGPASSWORD`; names are non-empty without `=` or
  NUL, values without NUL. `PostgresConfig`'s `Debug` prints the names
  only, and a `Command` is never formatted, because it holds the password;
- `maintenance_database`: the database psql connects to for `CREATE`,
  `ALTER` and `DROP DATABASE`, under the name grammar of D2, so that psql
  cannot read it as a connection string (`host=x`);
- `prefix`: `[a-z][a-z0-9_]{0,15}`, the start of every database name the
  adapter makes (D5);
- `limits`: each command's `Limits`.

There are no defaults: the composition root (#13) chooses them, as it does
for every `Sandbox::exec` (ADR-042 D2).

Every command is `<shell> -c <script> boneli-data <arguments>`, the script
one of six fixed texts (`SCRIPTS`: psql, prepare, append, restore SQL,
restore dump, remove). Whatever comes from the source, the workspace or
the adapter's names reaches a script only as a positional argument, never
as script text; a debug assertion in the one function that builds
commands checks the script against the list. psql runs as `psql -X -q -A
-t -v ON_ERROR_STOP=1 --dbname=<name> -c <statement>`: `-X` skips any
`.psqlrc` an agent planted, `ON_ERROR_STOP` makes an error the exit
status, and `--dbname=` keeps a name from being read as an option. The
image must have `sh`, `base64`, `wc`, `psql` and `pg_restore` on its
`PATH`; a missing tool fails the step with the shell's message. The
Debian `postgres:17` image is checked by the acceptance (D8); Alpine
images (busybox) are not run.

### D2. Three source forms

A `SnapshotSource` is a scheme, `:` and a value; the scheme ends at the
first `:` and is exactly `sql`, `dump` or `database`, lower-case ASCII:

- `sql:<path>`: a plain SQL file in the workspace, run by psql;
- `dump:<path>`: a `pg_dump` custom-format archive in the workspace,
  restored by `pg_restore --exit-on-error --no-owner --no-privileges`,
  because the roles of a customer's dump do not exist in the replica;
- `database:<name>`: a database already in the pod, for example one a
  program's own seed command filled, copied as the snapshot's template.

The path follows `RelativePath::parse`, the shared path rule, and is read
with `Sandbox::copy_out`, so a symlink in the workspace is the sandbox's
to refuse (ADR-042 D5). A name is `[A-Za-z0-9_.-]{1,63}`, ASCII: 63 is
PostgreSQL's `NAMEDATALEN` 64 minus its NUL, past which PostgreSQL cuts a
name silently, so two names could meet; without quotes, `=`, `:` and `/`
no name can become a connection string, and every name is written
double-quoted in SQL. Anything else, an upper-case or look-alike scheme
included, is `Failed` before any command runs.

Seed meta-commands (`\connect`, `\!`) run inside the pod with the pod's
rights; a seed that writes into another database leaves the snapshot
without that data.

`dump:` serves only dumps committed to the repository today: a dump an
agent places in the workspace shows up in the diff, where the patch
policy's 42,000-byte limit (ADR-013) refuses it. Delivering a customer's
anonymized snapshot into a pod is #182.

### D3. The transport: base64 chunks in exec arguments

The file is read on the host with `copy_out` and written into the
database container's `/tmp/boneli-data/<snapshot>`: `prepare` (`umask
077`, `mkdir -p`, truncate), then one `append` per chunk (`printf '%s'
"$2" | base64 -d >> "$1"`), then the restore script, which checks the
size from `wc -c` against the size the adapter read, runs the restore,
and removes the file on success and on failure.

**`CHUNK_BYTES = 98,301`.** Linux caps one exec argument at 32 pages,
`MAX_ARG_STRLEN`, 131,072 bytes with its NUL (measured on the dev host: an
argument of 131,071 bytes runs, one of 131,072 gets E2BIG). 4 KiB pages
give the lowest such cap on every target. Base64 of `k` bytes is
`4·⌈k/3⌉` characters, and `4·⌈k/3⌉ ≤ 131,071` gives `k ≤ 98,301`
(32,767 × 3), which encodes to 131,068 characters. At 98,304 bytes the
encoding is 131,072 characters and every full chunk would fail. A multiple
of 3, so only the last chunk carries padding and the chunks decode one by
one. One chunk per exec: the argv and environment of an append are about
132 KB, under the 256 KiB execve limit a 1 MiB stack rlimit gives (the
limit is max(RLIMIT_STACK / 4, 128 KiB)); the dev host's 8 MiB gives
2 MiB. Only a runner with a stack rlimit under 528 KiB (a limit under
132 KiB) would get E2BIG, and that fails the load with the detail.

The size check is what makes a lost or short chunk a failure rather than a
truncated snapshot; busybox's `wc -c` pads its count with blanks, so the
count is read through `$(( ))`. The encoder is the crate's own (RFC 4648
§4, std only); its tests use `boneli-sigstore`'s strict decoder as an
independent oracle.

**Output.** An exec's stdout and stderr count against `output_bytes`, and
an exec that passes it fails (ADR-042 D2), so a valid seed must not fail
by what it prints. Every script sets `client_min_messages=warning` through
`PGOPTIONS` (after the operator's own): a seed's `DROP ... IF EXISTS` and a
`--clean --if-exists` dump print a NOTICE per object. The restores send
query results to `/dev/null` (a plain `pg_dump` makes each large object
with `SELECT lo_create`, `lo_open`, `lowrite` and `lo_close`, one result
line each) and their error output to `<file>.err`, of which only the last
64 KiB pass on, where the error `ON_ERROR_STOP` or `--exit-on-error`
stopped at is; a seed may print a WARNING per row. 64 KiB is far more than
an error with its context needs, and the acceptance's 1 MiB of
`output_bytes` is 16 times it. The version check's psql keeps its stdout:
that is the answer.

### D4. Template and copy

One statement per `-c`, each its own transaction, because `CREATE
DATABASE` and `DROP DATABASE` cannot run in a transaction block:

- load from a file: `CREATE DATABASE "<snap>" TEMPLATE template0`, then
  the restore into it;
- load from a database: `CREATE DATABASE "<snap>" TEMPLATE "<name>"`;
- then `ALTER DATABASE "<snap>" WITH ALLOW_CONNECTIONS false IS_TEMPLATE
  true`: no session can change the snapshot through a connection, and a
  plain `DROP DATABASE` of it fails ("cannot drop a template database");
- copy: `CREATE DATABASE "<copy>" TEMPLATE "<snap>"`;
- remove: `DROP DATABASE IF EXISTS "<copy>" WITH (FORCE)`, which ends the
  copy's sessions first, so an application still connected does not keep
  the copy alive.

Every load reads `SHOW server_version_num` first and requires 130000 or
more: PostgreSQL 13 is the first release with `DROP DATABASE ... WITH
(FORCE)`; `IS_TEMPLATE` and `ALLOW_CONNECTIONS` need 9.5 and several
`-c` 9.6. The output is ASCII digits and at most one line end, as a
`u32`; anything else is `Failed`.

**The server's own bound.** The sandbox's wall time kills psql, not the
backend: a backend notices its client is gone only on socket I/O (unless
`client_connection_check_interval` is set; it is off by default), so a
`CREATE DATABASE` it already has runs on and commits, and under PG 15's
`WAL_LOG` strategy it writes every block of the template to the WAL, so a
large copy can take its time. Every `CREATE`, `ALTER` and `DROP DATABASE`
therefore runs after `SET statement_timeout = <wall_ms / 2>` in the same
session (at least 1 ms, since 0 turns it off; at most `INT_MAX`): a slow
statement fails in the server, rolls back, and psql reports it while it
still runs. The other half of the wall time is for psql's start, its
connection and the error's way back on a starved host. The slowest exec
measured was 0.27 to 0.50 s on CI and 6.0 s on the loaded dev host (D8),
so the acceptance's 60 s is 10 times the latter. Such a session's
`application_name` (libpq's `PGAPPNAME`, replacing one the configuration
sets) is `boneli-data <name>`, so a cleanup can find a backend that a
kill before the server's bound left running (D5).

`CREATE DATABASE ... TEMPLATE` fails while another session is connected
to the template. For `database:` that is the operator's or the
environment's to avoid (the detail names "being accessed by other
users"); for a snapshot it cannot happen, because the snapshot takes no
connections.

### D5. Handles and names

The handle is the database name: `<prefix>_s<n>` for a snapshot,
`<prefix>_c<n>` for a copy, `n` from one `u64` counter per adapter
starting at 1. `u64::MAX` is never issued, and an adapter that has
issued `u64::MAX - 1` fails every later call instead of wrapping onto a
live name. The longest name is 16 + 2 + 20 = 38 bytes, under 63. The run
id names nothing, so a hostile run id cannot reach SQL and `InvalidRunId`
is never returned. Adapters on one pod need distinct prefixes; the
composition root (#13) gives them.

The adapter keeps two maps, snapshot → sandbox and copy → sandbox, under
one `Mutex` that is never held across an exec. `sandbox_of(&copy)` tells
the caller which pod to point the application at.

- `load`: the source, the version, then the form's steps and the `ALTER`;
  only then is the handle recorded. A failure after `prepare` removes the
  file, a failure once the database may exist removes it (the cleanup
  below), and the first failure is returned. Only a database this call
  may have created is removed: a second adapter with the same prefix
  fails at its `CREATE` ("already exists", an answer from the server) and
  never touches the first adapter's snapshot.
- `copy`: a handle this adapter did not issue for a snapshot is
  `UnknownSnapshot` before any exec, so `template1`, another database of
  the pod, a copy's handle or one shaped like the adapter's own that it
  never issued (`k_s99` while `k_s1` is live) cannot be cloned through
  it: the handle is looked up, never parsed for its shape. On
  `SandboxError::UnknownSandbox` the pod is gone and its databases with
  its memory (ADR-042 D4): the snapshot is forgotten and the result is
  `UnknownSnapshot`. Other failures are `Failed`; one that may have
  committed is cleaned up first.
- `remove_copy`: the handle is taken out first, so a second call at the
  same time is `UnknownCopy`; then `DROP`. `UnknownSandbox` is `Ok`,
  because the copy died with its pod. Any other failure puts the handle
  back and is `Failed`, so a retry can still remove it.

**Late kills.** psql's answer settles a step: exit 0, or exit 1, an
error the server reported for a `-c` statement (exit 3 is a `--file`
script's under `ON_ERROR_STOP`; CI shows `create: exit code 1`), after
which it rolled the statement back. A step killed at its wall time or by a signal, one
the sandbox lost, and psql's exit 2 (the connection broke, maybe after
the statement reached the server) may have committed: before this rule a
`copy` killed so left a whole database that no handle reached, one per
retry of the caller, and a `load` killed at its `CREATE` or `ALTER` left
its database, the latter a template that the cleanup's `DROP` could not
remove (found at the PR's review). The cleanup of such a name runs in one
session under the same bound: it ends every backend whose
`application_name` is the name's (`pg_terminate_backend`, then waits until
the server lists none; a `CREATE DATABASE` ended so rolls back), turns a
template back into a plain database (`IS_TEMPLATE false`, only if it is
one), and drops it `WITH (FORCE)`. Without the first step a `DROP` could
run before a `CREATE` still running commits. A cleanup that fails too
adds "the database <name> may remain" and its own detail to the first
failure.

There is no `remove_snapshot`: snapshots die with their pod.

### D6. Failure details

`DataError::Failed { detail }` names the step (`version`, `prepare`,
`append chunk k of n`, `create`, `restore`, `make template`, `copy`,
`remove`, `cleanup`, `copy_out of "<path>"`) and how it ended (`exit code N`,
`killed by signal N`, `timed out after <wall_ms> ms`, or the sandbox's
error). It adds the error output through `escape_ascii`, because the
workload chooses those bytes and they reach terminals and the run log,
and the refused calls' row, syscall and count with whether the record is
complete, so a sandbox refusal can be told from a PostgreSQL error
(ADR-042 D10). The whole is capped by `cap_detail` at 1 MiB (ADR-023 D2:
a detail reaches `DebugTicket`'s event log, whose lines are capped at
8 MiB, and JSON escaping grows a byte up to 6). The detail is never
blank.

### D7. Contract and tests

Two clauses join ADR-004's `DataSnapshot` suite, which now checks, in
order, `distinct-copies`, `unknown-snapshot`, `copies-independent`,
`removed-copy-unknown`, `removed-copy-dropped` and `hostile-run-ids`:

- `unknown-snapshot`: `copy` from `template1`, from the issued handle
  with a byte more, from a copy's handle, and from the issued handle with
  its last number raised by 1 and by 1,000 (never issued in the clause,
  which gets a fresh adapter) is `UnknownSnapshot`. The real adapter
  turns handles into SQL; one that passed an unknown handle through, or
  judged it by its shape, would clone any database of the pod. Mutant
  `CopiesUnknown` (an unknown handle copies the first snapshot) fails it;
  so does an adapter that takes any `<prefix>_s<digits>`, the review's
  mutant.
- `removed-copy-dropped`: copy, change, remove; then the probe's new
  `exists` is false and a new copy does not show the change. Before it, an
  adapter that forgot the handle without `DROP` passed every clause, and
  on tmpfs each such copy stays in the pod's memory. Mutant
  `RemoveForgetsOnly` (tracks removed handles itself, keeps the data)
  fails it. A probe that does not see a live copy is a fixture violation
  of this clause, or it would pass vacuously.

`Probe` gains `exists(adapter, copy)`. The replay check's bijection test
counts 85 clauses and 102 mutant cases (83 and 100 before).

The crate's unit tests run on a fake pod that interprets exactly the
adapter's scripts and statements over databases kept as row lists, with
switches for a failing exec, a failing step, a lost chunk, and two late
kills: one after the server committed, and one whose statements commit
after the next exec unless that exec ended their session, the latest a
backend can commit. They run the contract suite and pin every grammar,
the chunk arithmetic, the version floor, the details and the flows above;
never-issued handles shaped like the adapter's are `UnknownSnapshot` with
no exec. The scripts' output rules run through `sh` with stand-ins for
psql and pg_restore that print 2 MiB of results and 2 MiB of warnings.

### D8. Real PostgreSQL: acceptance and its trigger

`boneli-acceptance`'s pod target, `boneli_acceptance_sandbox`, gets three
tests on the pinned `postgres:17` index, in pods of two containers, `app`
(first, holding the workspace) and `db`, both from that image, as user
999, PostgreSQL started as a service with `-k /tmp -c
listen_addresses=127.0.0.1 -c max_wal_size=128MB`:

- `postgres_data_passes_contract`: the suite with `sql:seed.sql`, a
  250,000-byte file (`CREATE TABLE seed (v text)` and INSERTs, 3 chunks:
  98,301 + 98,301 + 53,398), a fresh adapter per clause with prefixes `k1`
  to `k6`, and a probe that changes and reads rows through psql in `db`.
  Then one more load, five copies and five removals, timed (below).
- `postgres_data_forms_and_sessions`: independent copies for runs `bug-1`
  and `bug-2`; the snapshot refusing a connection and a plain `DROP`;
  `remove_copy` with a session open on the copy; `database:` from a
  database a program seeded, with a session on it failing the load; a
  second adapter with the same prefix; and `pg_dump -Fc` of a copy, read
  raw from exec stdout, loaded as `dump:seed.dump` in a second pod, giving
  the same rows.
- `postgres_data_noise_and_late_kills`: a seed that prints about 3 MB of
  query results, 2,000 `lo_create` results and about 2.4 MB each of
  NOTICEs and WARNINGs (output limit 1 MiB) loads, and one that then
  fails reports its error; a late kill after the server committed a
  copy's `CREATE` or a snapshot's `ALTER`, and one while a copy's session
  still sleeps before its `CREATE` (a service runs it), leave no database
  of the adapter's prefix behind.

The tests share one pull of `postgres:17` (index and manifest) into a
store of their own while they run, 21 Docker Hub requests per
architecture per `oci-acceptance` run in all (19 before).

**Pod limits.** `memory_bytes` 2 GiB, `tmp_bytes` 768 MiB, `shm_bytes`
64 MiB, `workspace_bytes` 64 MiB: 64 + 2 × (768 + 64) = 1,728 MiB fits
2,048 MiB (`PodLimits::check`). The contract run leaves about 28
databases; at about 7.5 MB each (measured below: 9 databases took
70,261,179 bytes, 7.8 MB each) that is about 220 MB, plus WAL held near
`max_wal_size` 128 MB, plus the base data directory, under 512 MiB and
inside 768 MiB. The rule for #13: a database container's `tmp_bytes`
must hold the seed file, (1 + live copies) × the database size and the
WAL, and `max_wal_size` (default 1 GB) bounds the WAL `CREATE DATABASE`
writes.

**Per-command limits.** 120,000 ms wall time, a hang bound, not a target;
1 MiB of output, 8 MiB for the test's own `pg_dump`. The slowest exec of
the contract test (90 execs, the restores of the seed's 6,249 single-row
INSERTs among them) took 0.269 s on CI x86_64 and 0.495 s on arm64, so
the bound is 446 and 242 times it there, and 6.0 s on the loaded dev
host, 20 times. A bound near the slowest step would fail loads on a
loaded runner (the dev host was 12 to 22 times slower than CI); one far
above it only delays the failure of a hung step.

**Trigger.** `oci-acceptance.yml`'s `on.pull_request.paths` gains
`crates/boneli-data-postgres/**`: the adapter has no host test of its
own, so a PR that touches it runs the real PostgreSQL on x86_64 and arm64
before merge. The trigger runs the whole workflow, so a Docker Hub, GHCR
or TUF outage holds such a PR until a re-run is green; the workflow stays
a non-required check and every other code path runs it weekly only. A
change elsewhere that breaks the data tests (the `Sandbox` port, the data
contract, `boneli-sandbox-linux`, `boneli-oci`, the test file itself, a
`Cargo.lock` bump) shows up at the next weekly run, or in the by-hand
run `CLAUDE.md` asks for before a sandbox-adapter or lease change merges.

### Measurements

Dev host (x86_64, Fedora 44, Linux 7.3.6, `heavy.slice` at 300 % CPU,
other sessions' builds and test suites running, load average about 10)
and the two `oci-acceptance` legs of this PR (run 46965291387:
`ubuntu-latest` and `ubuntu-24.04-arm`). MB/s is the seed's bytes over
the appends' time; copy and remove are five each on the 250,000-byte
snapshot. Run 3 is after the review's changes (D4's `SET` and
application name on every `CREATE`, `ALTER` and `DROP DATABASE`); its
slowest exec took 0.763 s. Both legs left 29 databases taking 232,647,443 bytes after the
contract run, and 9 databases taking 70,261,179 bytes after the forms
test. A load of `sql:seed.sql` (250,000 bytes) is 8 execs: version,
prepare, 3 appends, create, restore and alter.

| Host | Load (8 execs) | Append exec, each | Seed MB/s over the appends | Copy (min / median / max) | Remove (min / median / max) |
|---|---|---|---|---|---|
| dev host, run 1 | 6.42 s | 56.8 ms | 1.47 | 0.498 / 0.590 / 0.601 s | 0.393 / 0.411 / 1.017 s |
| dev host, run 2 | 5.00 s | 60.9 ms | 1.37 | 0.495 / 0.586 / 0.609 s | 0.306 / 0.384 / 1.185 s |
| dev host, run 3 (review changes, load average about 3) | 0.833 s | 7.1 ms | 11.67 | 0.083 / 0.093 / 0.132 s | 0.051 / 0.057 / 0.189 s |
| CI x86_64 | 0.235 s | 3.1 ms | 27.21 | 0.029 / 0.029 / 0.033 s | 0.022 / 0.022 / 0.072 s |
| CI arm64 | 0.529 s | 4.5 ms | 18.50 | 0.037 / 0.038 / 0.042 s | 0.028 / 0.028 / 0.090 s |

## Consequences

- The host never connects to a database; the adapter needs nothing but
  the `Sandbox` port and adds no external crate.
- Throughput is bounded by one exec per 98,301 bytes: about 1,067 execs
  per 100 MiB. An append took 3.1 ms on CI x86_64 and 4.5 ms on arm64
  (the planning estimate was 10-15 ms), so 100 MiB would take about 3.3
  to 4.8 s there, and 61-65 s on the loaded dev host at 57-61 ms; these
  are extrapolated from 3 appends, not measured on 100 MiB. If #13's
  snapshots need more, the lever is an exec-stdin extension of the
  `Sandbox` port (rejected below for now).
- **Template tampering.** The agent is superuser in its own pod and can
  undo `ALLOW_CONNECTIONS false` or change the template; the adapter
  cannot hold that boundary. Invariant 6 holds because the verify pod
  loads its own snapshot from the base SHA; nothing from the agent's pod
  is trusted.
- **Pod memory.** Every copy is a whole physical copy on tmpfs, and the
  removal of a copy is part of the contract (D7). The sizing rule above is
  #13's to apply.
- Real PostgreSQL runs before merge on every PR that touches the adapter,
  at the cost of a run of the whole `oci-acceptance` workflow on such PRs.

## Alternatives considered

- **A PostgreSQL client on the host.** Needs a route into the pod, which
  has loopback only (invariant 5); the Rust `postgres` crates sit on
  tokio, which `deny.toml` bans.
- **An exec-stdin extension of the `Sandbox` port.** One exec per file
  instead of one per 98,301 bytes, but it changes the port, its contract
  and both adapters (ADR-042 D2) for a throughput the first stack does not
  need yet; decided at #31 STOP 1. Stays the lever if measurements under
  #13 call for it.
- **Writing the file into the workspace and reading it from `app`.** The
  workspace is only in the first container, while the tools and the server
  are in `db`; it would also put the file into the diff.
- **Names from the run id.** A run id is caller text; turning it into SQL
  needs an escape and a length rule, and the contract's hostile run ids
  show how a lossy mapping hands one run another's copy. A counter needs
  neither.
- **A `remove_snapshot` operation.** Snapshots die with their pod; no
  caller needs one yet.
- **Real-PostgreSQL tests on every PR, or never on PRs.** Every PR would
  hold every code change on Docker Hub; never on PRs would leave the
  adapter's only real check to the weekly run.
- **Another language for the scripts.** They are six fixed lines of POSIX
  shell inside the pod, the only interpreter every PostgreSQL image has;
  the adapter around them is Rust.

## Accept when

`oci-acceptance` passes on this PR on x86_64 and arm64 and the table of
measurements holds its numbers.
