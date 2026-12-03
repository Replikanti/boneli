# ADR-052: PostgreSQL data: database identity by OID and bounded error output

- Status: proposed
- Date: 2026-12-03

Implements #191. Amends ADR-048 D3 (a restore's error output), D4 (the
server floor and the DDL sessions) and D5 (the cleanup after a late
kill). ADR-048 itself is unchanged: it is accepted, and none of these is
one of its known limits.

## Context

The second review run of the PR for #31 found three cases in
`boneli-data-postgres` that ADR-048's tests did not cover. Each lets a
misconfigured or hostile input leak a database or fill the pod's memory,
which the fail-closed design of ADR-048 D5 is meant to prevent.

1. **An existing name under a late kill.** ADR-048 D5 cleans up a name
   whose `CREATE` a kill left unsettled, by name: it ends the sessions
   named after it, makes it a plain database and drops it `WITH (FORCE)`.
   If the name belonged to another database before the call (a second
   adapter with the same prefix, ADR-048 D5's misconfiguration, or a
   database the workload made), the cleanup drops a database the call
   never created: the first adapter's snapshot, under its closed
   template flags.
2. **A setting that renames the session.** The cleanup finds a backend
   that a killed psql left running by `application_name = 'boneli-data
   <name>'`, set through `PGAPPNAME`. libpq applies a service file
   (`PGSERVICE`) before the environment, so a service entry with
   `application_name` renames every session; the cleanup then misses the
   backend, and its `CREATE` commits after the cleanup. The acceptance
   shows it on main: `o_c2` was left behind.
3. **A seed with a warning per row.** The restores write psql's and
   pg_restore's error output to `<seed>.err` on the container's tmpfs and
   pass only its last 64 KiB on. The file itself has no bound, so a seed
   that warns on every row fills pod memory. The unit test measures
   2,097,185 bytes in the seed directory for 2 MiB of warnings.

## Decision

### D1. Each database the adapter creates has an OID the call chose

Every `CREATE DATABASE` carries `OID <o>`, drawn per call; the cleanup
treats only a database with that OID as the call's own.

- **Range: [16,384, 2,147,483,647], 2,147,467,264 values.** PostgreSQL
  lets only pg_upgrade choose an OID under 16,384 (`CREATE DATABASE`,
  PostgreSQL 15 documentation: "only pg_upgrade can specify a value less
  than 16384"); the server refuses it otherwise. The top is 2^31 - 1, so
  every OID is a plain `int4` literal in SQL, with no cast to reason
  about; the 2^31 values above it would add a factor of two to the odds
  below and nothing else. `DbOid::from_random(r)` is `16,384 + r mod
  2,147,467,264`.
- **Source: 64 bits from std's `RandomState`**, as `boneli-oci`'s
  `random_u128` draws its fallback owner ids: std takes the keys from the
  operating system once per thread and changes them for every
  `RandomState`. Not a secret; it keeps calls apart. No new crate.
- **Collisions.** An OID another database already has fails the `CREATE`
  with an answer, exit 1 (`database OID <o> is already in use by database
  "<x>"`): settled, no cleanup, nothing dropped. The only wrong drop left
  needs a database of the same name whose OID equals the draw, 1 in
  2,147,467,264 per such call; a same-prefix adapter's database fails
  that only if both calls drew the same OID.
- **Server floor: PostgreSQL 15 (150000).** 15 is the first release
  with `CREATE DATABASE ... OID`. 13 and 14 are past their end of life
  (2025-11-13 and 2026-11-12, postgresql.org's versioning table, read
  2026-12-03), and 15 is supported until 2027-11-11. A load on an older
  server fails at the version check, and the detail names "PostgreSQL 15
  (150000)".

### D2. A DDL session is named after its name and OID, and checks it

A session that creates, changes or drops a database is named
`boneli-data <name> <o>` (the marker) through `PGAPPNAME`, and runs
`SET statement_timeout`, then a guard, then its one DDL statement under
`ON_ERROR_STOP`.

- **The guard** reads the session's own row of
  `pg_catalog.pg_stat_activity` (`pid = pg_catalog.pg_backend_pid()`, the
  view the cleanup reads) and raises when its `application_name` `IS
  DISTINCT FROM` the whole marker: no prefix, no pattern. The
  error names the listed value and the marker and suggests a service
  file. So a setting that renames the session can no longer hide a
  `CREATE` from the cleanup: such a session stops before its DDL, both
  when psql answers (the call fails with exit 1, settled, no cleanup) and
  when the session runs on after a kill (the cleanup misses it, and the
  guard then stops it). Near misses of the marker (a trailing blank, a
  zero-width space, a Cyrillic letter, the marker without its OID) are
  refused like any other name.
- **The marker cannot be missed.** libpq sends a statement only after the
  server's ReadyForQuery, so a backend that holds a `CREATE` was listed
  before it got the statement, and it stays listed until it exits.
- **61 bytes at most**: 12 for `boneli-data ` + the 38-byte longest name
  (ADR-048 D5) + 1 blank + 10 digits of 2,147,483,647, within 63
  (`NAMEDATALEN` - 1). The server cuts a longer name in
  `pg_stat_activity`, which would fail the whole-string match.
- **Measured settings** (acceptance R3, `postgres:17`): `PGOPTIONS` with
  `-c application_name=operator` loses to the startup packet's
  `application_name`, and with
  `-c track_activities=off` the marker is still listed; loads and copies
  run, and a killed copy leaves nothing.
- Every catalog relation and function in the guard, the cleanup's
  statements and `untemplate` is qualified with `pg_catalog.`, so an
  operator's `search_path` cannot put a same-named relation in front.

### D3. The cleanup removes only the call's own database

One session named `boneli-data`, under the statement timeout:

1. end every backend listed under the call's marker, and wait until the
   server lists none (a `CREATE` ended so rolls back);
2. `identify`: print `absent`, `ours` (the name with OID `<o>`) or
   `other` (the name with another OID);
3. `require_ours`: raise unless the name exists with OID `<o>`;
4. make it a plain database if it is a template;
5. `DROP DATABASE IF EXISTS ... WITH (FORCE)`.

Steps 4 and 5 run only after step 3 saw the call's own database, and
while that database has the name, no other `CREATE` can take it; so
nothing else can be dropped in the gap between two statements. The
adapter reads the answer exactly:

| psql | stdout | Result |
|---|---|---|
| exit 0 | `ours\n` | removed (dropped) |
| exit 1 | `absent\n` | removed (nothing was there) |
| exit 1 | `other\n` | left as it was; the detail says the database "exists and is not the one this call created (another OID)" and names the prefix |
| `UnknownSandbox` | | removed: the pod is gone (ADR-048 D5) |
| anything else | | the cleanup failed: "the database <name> may remain" (ADR-048 D5) |

`remove_copy` keeps its `DROP` by name, now in a guarded session with
the copy's marker: its handle names a database this adapter's settled
`CREATE` made, and another database takes that name only after something
drops ours, which needs a superuser in the pod (ADR-048, "Template
tampering").

### D4. A restore's error output goes through a 64 KiB pipe

The restores pipe their error output into `tail -c 65536` and send their
results to `/dev/null`; no `.err` file is written anywhere, and the seed
file is still removed on success and on failure. POSIX sh has no
`pipefail` (Debian's PostgreSQL images run dash), so the restore's own
status leaves the pipe on descriptor 3, which only the left side holds:

```sh
s=$( { { <restore> 2>&1 >/dev/null 3>&-; echo "$?" >&3; } | tail -c 65536 >&2 3>&-; } 3>&1 ); rm -f "$1"; exit "$s"
```

- **64 KiB** keeps the error `ON_ERROR_STOP` or `--exit-on-error`
  stopped at and its context; the acceptance's failing seed prints about
  2.4 MB of WARNINGs before it and its detail is 66,035 bytes with the
  error in it. The acceptance's 1 MiB of `output_bytes` is 16 times the
  tail, so a seed never fails by what it prints, as ADR-048 D3 decided.
- **`tail`'s memory is constant**: GNU coreutils 9.10 on the dev host
  peaked at 2,064 to 2,248 KB RSS on 1 MiB and on 100 MiB of input
  (`/usr/bin/time -f %M`, four runs on 100 MiB). Debian's PostgreSQL
  images ship GNU coreutils.
- The scripts stay POSIX sh inside the pod, for ADR-048's reason: it is
  the only interpreter every PostgreSQL image has, and Rust there would
  mean shipping a binary into the pod.

The issue proposed the reverse, counting error output against
`output_bytes` so such a seed fails (decided at #191 STOP 1: the pipe).
That would turn a valid noisy seed into a failed load, against ADR-048
D3, and the acceptance's noisy seed would flip from loading to failing.

### D5. Tests

- Fake pod: `existing_name_survives_a_killed_create` (another adapter's
  closed template under a killed load, a workload's database under a
  killed copy, each under a commit, a running session, a wall-time kill,
  exit 2 and a lost exec), `cleanup_ends_only_its_own_creator`,
  `oid_in_use_is_answered`, `overridden_application_name_creates_nothing`
  (a service with five listed names, and a running session under it),
  `cleanup_answer_is_strict`, `longest_marker_fits`, `oid_range_bounds`,
  `guard_statement_is_exact`; the late-kill tests check that the cleanup
  reads the OID of the killed call's `CREATE`. The fake models the OID
  rules of the server, a service file applied before `PGAPPNAME`, and
  psql's output of the statements before a failing one.
- `transport`: `restores_keep_their_output_small` records the seed
  directory's bytes while the stand-in runs (10, the seed; 2,097,185 on
  main), the exit status through the pipe (0, 1, 3, 137 for a SIGKILL)
  and a restore that prints nothing; `scripts_hold_no_error_file`.
- Real PostgreSQL, `postgres_data_misconfiguration` in `oci-acceptance`:
  R1 (case 1) and R2 (case 2) fail on main's adapter (R1: the detail
  lacks the note; R2: `o_c2` remains) and
  pass here; R3 as in D2. Every `CREATE` of the other data tests now
  carries `OID`, which checks the syntax on the real server.

## Consequences

- PostgreSQL 13 and 14 servers are refused. A replica of an application
  still on 14 runs on 15 or later, and 15's changes (for one, `CREATE`
  on `public` is no longer granted to everyone) can make the replica
  differ from production.
- A misconfigured session name fails every load and copy at its guard,
  with a detail that names it, instead of leaking a database under a
  kill.
- Same-prefix adapters still fail each other's `CREATE` with "already
  exists"; distinct prefixes stay the composition root's job (#13).
  What changed is that a killed call of one never drops the other's.
- Each DDL session runs one statement more, and the cleanup two.
- The data acceptance gets a fourth test: one pod start and three waits
  of 6 s.

**Hostile superuser workload.** From 15 on, anyone with `CREATEDB` may
choose an OID of 16,384 or more, so a superuser workload that drops the
call's database can create one with the same name and OID; invariant 6
is the boundary, as in ADR-048 ("Template tampering").

## Alternatives considered

- **Reading the OID back after the `CREATE`** (the issue's suggestion).
  The read-back is lost in exactly the case it is needed for: a kill
  means no answer arrives.
- **A settled existence check before each `CREATE`.** It leaves a race
  with a same-prefix adapter between the check and the `CREATE`, and
  costs an exec per copy.
- **Keeping the floor at 13 with a random per-adapter tag in every
  name**, plus that existence check. It changes every handle, costs one
  more exec per copy, and an informed racer can still create the name
  between the check and the `CREATE` (decided at #191 STOP 1: the OID).
- **Dropping on `absent` too**, in one statement order with a check that
  refuses only another OID. Between that check and the `DROP`, a
  same-prefix adapter's `CREATE` of the name can commit, and the `DROP`
  would remove it; refusing `absent` as well closes that gap at no cost.
- **Selecting the cleanup's sessions by database name and role** instead
  of a marker. A `CREATE` runs from the maintenance database, so the
  name is not in the session's row, and every adapter of a pod uses the
  same role.
- **Error output counted against `output_bytes`** (D4).

## Accept when

`oci-acceptance` passes on this PR on x86_64 and arm64.
