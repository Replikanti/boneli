# ADR-094: The data role leaves nothing on the server outside the template

- Status: accepted
- Date: 2026-12-18

#329, ADR-092 known limit 1. ADR-092 took the superuser away from the
code of the tree under verification in a gate pod. The data role it logs
in as can still leave state on the database server outside the
template: a default of its own (`ALTER ROLE CURRENT_USER SET ...`), a
second database, a large object in `template1`, a prepared transaction.
Such state is SQL, the class #324 left out, and every run of the pod
sees it: a default of the role applies to every later session of the
role, those in the runs' copies included. This ADR refuses it. In every
pod ADR-092 locks, the data role ends every other client session and
checks the server twice: right after setup, and after the data steps in
ADR-092 D4's exec. Anything the role left outside the seed fails the
open as `Data` of the workload, and the gates fail the job. So that no
code of the role runs outside its sessions after a check, ADR-092's lock
also turns autovacuum off for the server's life (D6).

This ADR amends ADR-092 D1 (three commands added to the lock's exec)
and D4 (two statements added to its exec) and supersedes nothing.

## Context

### What the data role can leave

Measured while planning on the two images the replicas pin by digest:
PostgreSQL 17.12 (Cal.diy and the fixture) and 15.20 (Documenso). Each
server was started as the replicas start theirs (`initdb -U postgres
--auth=trust`, `listen_addresses=127.0.0.1`), ADR-092's lock SQL was
applied verbatim, and each statement then ran in its own session as the
locked data role. Both versions gave the same outcome on every row
unless the row says otherwise.

| State | Data role after the lock | Reaches the runs? | This ADR |
|---|---|---|---|
| Own default, `ALTER ROLE CURRENT_USER SET p = v` | allowed for user-settable parameters (`TimeZone`, `search_path`, `application_name`, ...) | yes: every later session of the role, the copies' included (a session in a fresh `TEMPLATE` copy showed the role's `TimeZone`) | refused |
| Own default in one database, `... IN DATABASE d SET` | allowed for `postgres`, `template1`, the seed and its own databases | sessions in `d`: the adapter's psql in `maintenance_database`, any run that connects there | refused |
| Placeholders (`x.y`), `session_preload_libraries`, `session_replication_role`, `log_statement` | refused ("permission denied to set parameter") | no | none needed |
| `local_preload_libraries` | allowed; neither image has `$libdir/plugins`, so every later login of the role fails | fails closed | refused (it is a setting) |
| `ALTER ROLE ALL SET`, another role's defaults, `ALTER DATABASE postgres` / `template1` | refused | no | none needed |
| Settings, comment, ACL, connection limit of the seed database | allowed (it owns the seed) | no: the copy had `datacl` null, `datconnlimit` -1, no comment and no setting row, and `DROP DATABASE` removed the seed's rows | allowed |
| Databases it creates (also `OID n`, `IS_TEMPLATE true`); the seed renamed and another made under its name | allowed (`CREATEDB`) | they live for the pod's life; a run that connects by name, or creates a database from `template1`, sees them | refused |
| The seed dropped and made again (other locale or encoding) | allowed | only through the template | in the template, ADR-092 D7 |
| Large objects, default privileges in `postgres` or `template1` | allowed (no `CREATE` needed) | `template1`'s large object showed up in a database created from it later | refused |
| Schemas, tables, extensions in `postgres` | refused (PostgreSQL 15+ grants no `CREATE` on the database or `public`) | no | none needed |
| Temporary objects | allowed | dropped when their session ends (ADR-092 D4) | allowed |
| Own password | allowed; `VALID UNTIL`, `CONNECTION LIMIT`, attributes and rename refused | no effect under `trust`; under a password method every later login fails | known limit 1 |
| Role membership: `GRANT <data role> TO x`, `GRANT pg_* TO <data role>`, `CREATE ROLE` | refused | no | none needed |
| `COMMENT ON ROLE`, `SECURITY LABEL` | refused (needs `CREATEROLE`; no label provider is loaded) | no | none needed |
| Tablespaces, replication slots and origins, subscriptions, event triggers | refused | no | none needed |
| `GRANT SET ON PARAMETER`, `ALTER SYSTEM`, `pg_stat_reset*` | refused | no | none needed |
| Prepared transactions | refused at `max_prepared_transactions = 0` (every shipped configuration and the fixture, and since ADR-097 every gate pod's server); allowed when a configuration raises it (measured at 2, before ADR-097) | they outlive the session end; one in the seed made the snapshot's `CREATE DATABASE` fail ("being accessed by other users") | refused (kept as a count should a later server option allow them) |
| Sessions, session-level advisory locks | allowed | ended by ADR-092 D4; advisory lock tags are per database | a session end also runs after setup (D2) |
| `NOTIFY` | allowed | no: a session that starts `LISTEN` later got nothing | none needed |
| Cumulative statistics | changed by any activity | no: the copy showed `n_tup_ins` 0 where the seed showed 1,000 | none needed |
| Planner statistics | live in the seed | yes, copied with the template | in the template, ADR-092 D7 |
| OID and XID counters | advanced by any seed | yes | known limit 2 |

### Code of the data role outside its sessions

Review run 1 of this pull request found that the session end and the
check see client sessions only, while the server also runs the data
role's code in an autovacuum worker. A seed that makes an expression
index on a PL/pgSQL function of its own and then marks the function
`VOLATILE` has that function run by autoanalyze as the table's owner,
the data role, in a security-restricted operation, which does not
refuse `ALTER ROLE CURRENT_USER SET`. `replica::server_state` plant S10
does exactly that, with a function that waits until the exec after the
data steps has come and gone and then sets a default of the role's own:
before D6 the pod opened on both legs with the default in place, so
every run of the pod would see it (Measured).

What runs the data role's code without being a session of it, read
from the server's sources for 15 and 17:
- **Autoanalyze** evaluates the expressions and predicates of every
  index of a table it samples, as the table's owner. It runs only while
  `autovacuum` is on: a worker decides to analyze a table only when
  autovacuum is active.
- **Anti-wraparound vacuum** runs even with `autovacuum` off: the
  postmaster starts the launcher for a database whose oldest unfrozen
  transaction or multixact passed its freeze age, or when multixact
  member space passes its safety threshold. Vacuum evaluates no index
  expression of a B-tree, hash, GiST, SP-GiST or GIN index; BRIN
  summarization does, and so does a BRIN `autosummarize` work item that
  such a worker takes on.
- **Deferred triggers, `ON COMMIT` actions and parallel workers** belong
  to a client session: they run before it commits or end with it, and
  the session end waits until every client session is gone. A parallel
  worker attached to a database is waited out by the check (D1).
- **Background workers, logical replication workers, event triggers,
  operator classes and base types** need a superuser or a subscription,
  which the data role is refused (Context table, ADR-092).

### Why no baseline is needed

The lock makes the data role a new role (ADR-092 D1 item 4: the old
role is renamed and a role with its name is created). Measured after the lock on both
versions: the role has no row in `pg_db_role_setting` and no row in
`pg_shdepend` until it creates the seed. So what the role may own is
known without reading another pod: nothing after setup, the seed after
the data steps.

### False refusals on the shipped replicas

None expected. The 595 Cal.diy migrations, its Prisma package and its
seed scripts at the pinned commit contain no `ALTER ROLE`, `ALTER USER`,
`ALTER DATABASE`, `ALTER DEFAULT PRIVILEGES`, `CREATE DATABASE`,
large-object call, `PREPARE TRANSACTION` or role `GRANT` (one hit is a
comment in an operations-only SQL file no step runs); Documenso's 171
migrations and its seed have none. The fixture's data step only creates
a table in the seed. Twenty has no `[data]`. "Measured" confirms it on
both legs.

## Decision

### D1. The rule

The check is one fixed `DO` block run as the data role, which it finds
in `pg_catalog.pg_roles` by `CURRENT_USER`. It counts:
- **settings**: the sum of `cardinality(setconfig)` over the role's rows
  in `pg_db_role_setting`, so every setting counts, not every row, and a
  default in one database counts as one too;
- **databases**: the role's `pg_shdepend` owner rows with `dbid = 0` and
  `classid` `pg_database`;
- **objects in other databases**: the role's `pg_shdepend` rows whose
  `dbid` is not 0 and not one of those databases (a large object or
  default privileges in `postgres` or `template1`);
- **prepared transactions**: the rows of `pg_prepared_xacts`;
- **databases near wraparound**: the rows of `pg_database` whose
  `age(datfrozenxid)` has reached half of `autovacuum_freeze_max_age`
  or whose `mxid_age(datminmxid)` half of
  `autovacuum_multixact_freeze_max_age` (D6).

Before it counts, it waits until no other process is attached to a
database (`datid` set in `pg_stat_activity`, which every role reads of
every process). After the session end only an autovacuum worker, a
parallel worker or a background worker can be, and the wait ends when
each has committed or ended, so what it did is in the counts.

It raises unless settings, objects in other databases, prepared
transactions and databases near wraparound are 0 and databases is the
expected number: 0 after setup, 1 (the seed) after the data steps. The
message is fixed text with the five counts and no name the role chose:
`boneli: the data role left state on the database server: N setting(s),
N database(s), N object(s) in other databases, N prepared
transaction(s), N database(s) near wraparound (ADR-094)`.

What the role owns inside the seed is the seed's and goes into the
template (ADR-092 D7): the seed database's own settings, comment, ACL
and connection limit pass, since none of them reaches a copy.

The exec pins `search_path` to `pg_catalog, pg_temp` before anything
else, and every name in the check is qualified. A role default for
`search_path` is applied at login, so the explicit `SET`s that start
the exec come after it; so does a default `statement_timeout` (measured:
`statement_timeout = 1` as the role's default still let the check run
and refuse). The pin is equivalent in practice, since the role cannot
create an object in the maintenance database (Context), and the unit
test pins the text.

### D2. Where

In `ReplicaPods::open_in`, in this order:
1. services start, then ADR-092's lock, now with autovacuum off (D6);
2. setup, then ADR-086's scratch reset;
3. **new**: one exec of `PSQL_SCRIPT` as the data role in the database
   container, in one query: `SET statement_timeout`, the `search_path`
   pin, ADR-092 D4's session end, the check expecting 0 databases;
4. the checks after setup;
5. the seed's `CREATE DATABASE`, the data steps;
6. ADR-092 D4's exec, now: `SET statement_timeout`, the `search_path`
   pin, the program probe, the session end, the check expecting 1
   database;
7. the snapshot, the seed dropped, sizing, the final scratch reset.

Each check follows its session end in the same query, so no session the
code left can act between them; after the lock no other client can log
in (ADR-092 D2), and with autovacuum off no worker starts after a check
(D6).

The check after setup runs because the checks after setup run before
D4's exec: a setting or a session that setup left would reach them in
pods B and F and in the probe pods. It runs in every locked pod with
`[data]`, not only in those with checks after setup, so a session that
setup left never lives on into the data steps of some pods and not of
others.

### D3. Which pods

Every pod ADR-092 D3 locks: each `Verify` pod and each `Agent` pod with
the tally's broker. `probe_checks` pods run the check after setup when
they start the services, that is when a check after setup follows, and
never the one after the data steps, which they never run. Other `Agent`
pods and pods of a configuration without `[data]` run neither. An agent
job's pod (ADR-098) empties its scratch as a `Verify` pod does but keeps
the superuser (ADR-098 D2, ADR-092 D3), so it runs neither too: what the
job leaves on its server stays in that pod, and the checks follow the
lock (`locks` in `open_pod`), not the scratch reset (`empties`); pinned
by `agent_job_pod_checks_no_server_state`.

### D4. The outcome

A check that raises, cannot connect or ends at its wall limit fails the
open as `ReplicaError::Data` with origin `Workload`, as ADR-092's execs
do; the detail names the step (`ending the sessions and checking the
server after setup (ADR-094)` or `... after the data steps (ADR-092,
ADR-094)`), escaped and cut, and a wall limit sets the clock mark
(ADR-087). The pod is destroyed. The verifier turns the failed open into
a `JobFailure`, as it does for ADR-079's open-time writes, so a fix that
leaves such state fails the job in pod F with no run there.

Rejected alternatives are below; the operator chose to refuse at STOP 1.

### D5. Cost

A locked pod costs one more exec (D2 step 3), D4's exec one more `DO`
block, and the lock's exec three more commands, whose wait lasts until
the autovacuum launcher has exited (D6). The pass line is 1.28 s per pod for all three server execs
together (the lock, the check after setup and the session end with its
check): ADR-092 D8's line, 1 % of the shortest Cal.diy fix gate with
checks (642.3 s, ADR-075 D5) over its 5 pods, kept because this ADR
adds to the same execs and not to another part of the gate. Expected
before measuring: at most ADR-092's largest pod (0.270 s) plus one more
session-end exec (at most 0.136 s on CI), so about 0.41 s (estimate).
"Measured" replaces it.

### D6. Autovacuum off from the lock

ADR-092's lock exec gets three commands after the lock's transaction,
still as the lock's superuser, before its session end:
1. `ALTER SYSTEM SET autovacuum = off`, a command of its own, since
   `ALTER SYSTEM` refuses a transaction block and the lock is one;
2. `pg_reload_conf()`, then a wait until `pg_stat_activity` shows
   neither the autovacuum launcher nor a worker;
3. after the session end, a read-back that fails the lock unless the
   session reads `autovacuum` as `off`.

The postmaster reads the configuration file before it signals its
children, so once the read-back reads `off` the postmaster no longer
starts a launcher but for anti-wraparound, and any launcher signalled
with it exits; the wait ends when the last one and its workers are gone.
A worker already running at the lock runs before setup and the checks,
and the check's wait in D1 covers any that is still attached.

Why this closes the window between a check and the snapshot:
- autoanalyze, the path S10 uses, never runs again in the pod;
- an anti-wraparound worker needs a database past its freeze age; the
  check refuses one past half of it, and after the check no session of
  the data role exists to consume more transactions or multixacts;
- a worker attached at the check is waited out before the counts (D1);
- every other path is a client session's, which the session end ends,
  or needs what the data role is refused (Context).

The one path left is multixact member space (known limit 5).

It applies to the whole server: the runs' copies have no autovacuum
either. A run is minutes long and starts from a fresh copy whose
statistics came with the template, so nothing in it depends on
autovacuum; the shipped replicas stay green with it off (Measured).

## Known limits

1. **The role's own password.** The role can change it and cannot read
   `pg_authid`, so the check cannot see it. Under `trust`, which every
   shipped configuration and the fixture use, the password is unused;
   under a password method every later login fails, so the open fails
   closed (`replica::server_state` S9).
2. **OID and XID counters** advance with any seed. Pods B, T and F
   already differ by their own seeds, and no setting is involved.
3. **In-template state**: planner statistics, locale and whatever the
   seed shapes stay with ADR-092 D7.
4. **What only a superuser or `CREATEROLE` could leave** is not
   counted: the table shows the data role is refused all of it on 15.20
   and 17.12. A configuration that grants more before the lock is #330's.
5. **Multixact member space.** Past 2^31 members the server starts an
   anti-wraparound worker even with autovacuum off, and the data role
   cannot read how much member space is in use. Reaching it needs about
   10.75 GB of member files (2^31 members at 1,636 per 8 KiB page,
   derived from the sources, not measured) on the pod's tmpfs, inside
   the pod's memory limit, and a BRIN index on the role's function for
   the worker to summarize. A configuration whose gate pods may hold
   that much memory has this window open between the check and the
   snapshot. The shipped replicas cannot reach it: the database's data
   lives under `/tmp` of the run pods, which Cal.diy and Documenso cap
   at 1 GiB (`tmp_bytes` in `replicas/cal-diy.toml` and
   `replicas/documenso.toml`), about a tenth of the 10.75 GB, and Twenty
   declares no database server. The format accepts a larger `tmp_bytes`,
   so a bound for every configuration is follow-up #357. Closed by
   ADR-103 (#357): a configuration with a declared server is refused at
   load when its run pods' `tmp_bytes` is above 9 GiB, below the least
   `/tmp` that reaches the threshold on PostgreSQL 15 to 18; 19 has no
   member-space trigger.

## Consequences

- A seed, migration or setup step that sets a role or database default,
  creates a database other than the seed, leaves a large object or
  default privileges in `postgres` or `template1`, or leaves a prepared
  transaction fails the open as `Data`; such a replica cannot run gates.
  The env builder's tally pods judge under the same rule, so such a
  configuration is never adopted. `docs/data-postgres.md` states it.
- A database session that setup leaves open is ended before the checks
  after setup and the data steps. None of the shipped configurations
  opens one in setup.
- The replicas' acceptance driver classifies the new exec as `server
  check` and prints the three server execs of the main pod together.
- A locked pod's server runs with autovacuum off (D6), the runs' copies
  included. A replica whose tests rely on autovacuum (they would wait
  for statistics or a vacuum it starts) fails in gate pods.

## Alternatives considered

1. **Undo** (`RESET ALL`, dropping what the role made): it needs the
   same list plus a read afterwards to confirm it, adds failure modes of
   its own (a busy database, `IS_TEMPLATE`), and silently takes from a
   base the state the agent's own pod still has. ADR-086 empties `/tmp`
   because legitimate tools write there all the time; seeds make no
   such state on the server (Context).
2. **Compare with pod B**: it needs a `Replica` port change with a
   contract clause and mutants, lets the base's own state through
   although it is as far outside the template, and covers neither the
   reproduction gate's single pod nor the tally pods, which have no B.
3. **The check only in pods with checks after setup, or only after the
   data steps**: a setting or session that setup left would reach the
   checks after setup, and a session would outlive setup in some pods
   and not in others (D2).

## Measured

Commits are named as pushed to this pull request; the runs are on it.
The branch has been rebased onto main since, so the same changes carry
other ids on the final branch; each run below names the commit it ran
on.

**Tests without the fix**: commit `3e6a087a` (on `625a8b41`),
`oci-acceptance` run 50176053147, the acceptance target green on both
legs (35 passed each).
- `session_default_from_setup` and `session_default_from_seed` ended
  `Pass` in the fix gate (all three test fields `Passed`), each with 5
  test pods and 3 probe pods: the default the fix set reached every run.
- `replica::server_state` passed with main's expectations: every plant
  of S1 to S5 and S8 opened with its state readable as the data role
  after the open (settings, a second database, a large object in
  `template1`, a prepared transaction), S5's check after setup read the
  planted `application_name`, and S7 and S9 were refused after the data
  steps because no login worked.
- The lock and the session end took 0.098-0.151 s each on x86_64 and
  0.052-0.094 s on arm64, at most 0.288 s and 0.178 s together per pod.
- On arm64 the job's earlier step, `boneli-oci`'s
  `network::signatures_elsewhere`, failed on an HTTP 500 from `cgr.dev`
  for one blob; it touches nothing of this ADR.

**With the fix** (commit `58c77808`, on `5bb1c577`):

`oci-acceptance` run 50183951313, both legs green:
- `session_default_from_setup` fails the job at pod F's open by the
  check after setup (`1 setting(s), 0 database(s), ...`), and
  `session_default_from_seed` by the check after the data steps (`1
  setting(s), 1 database(s), ...`), each with no run in pod F: 118
  `Verify` pods in all.
- `replica::server_state`: S0 and S6 open with the lock, the check after
  setup and the session end with its check once each, and S6's copy
  reads as S0's; S1 (`2 setting(s), 1 database(s)`), S2 (`1 setting(s)`),
  S3 (`2 database(s)`), S4 (`1 object(s) in other databases`) and S8
  (`1 prepared transaction(s)`) are refused after the data steps, S5
  after setup (`1 setting(s), 0 database(s)`) with no check run, S7 and
  S9 after the data steps because no login works.
- `replica::server_lock`: every check as before, and pod 1 ran one check
  after setup.
- The three server execs per pod, in seconds: on x86_64 the lock
  0.102-0.158, the check after setup 0.086-0.123, the session end with
  its check 0.099-0.124, at most 0.386 together; on arm64 0.055-0.090,
  0.055-0.080 and 0.060-0.079, at most 0.239.

`replica-acceptance` run 50183951153: every suite green as before, and
the main pod's one login role is `postgres|f`. The execs, in seconds:

| | Cal.diy x86_64 | Cal.diy arm64 | Documenso x86_64 | Documenso arm64 |
|---|---|---|---|---|
| locked pods (with a check after setup, with a session end) | 12 (11, 4) | 12 (11, 4) | 3 (3, 3) | 3 (3, 3) |
| one lock | 0.101-0.153 | 0.075-0.100 | 0.051-0.075 | 0.038-0.041 |
| one check after setup | 0.099-0.143 | 0.072-0.098 | 0.048-0.072 | 0.034-0.050 |
| one session end with its check | 0.102-0.162 | 0.075-0.103 | 0.050-0.074 | 0.038-0.051 |
| all three, main pod | 0.322 | 0.241 | 0.174 | 0.116 |
| all three, largest pod | 0.450 | 0.297 | 0.221 | 0.139 |

The Cal.diy pod with a lock and no check after setup is pod G, whose
guard setup step refuses it before the check (as required). The largest
pod is 35 % of the 1.28 s pass line (0.450 / 1.28), against ADR-092's
0.270 s for two execs. The env-builder rows of both replicas pass on
both legs, so their counted and P1 pods, which carry the tally's broker,
open with both checks passing.

**Review run 1, S10 without D6.** The plant runs in the fixture's
server with `autovacuum_naptime = 1` and every autovacuum action logged,
and prints the server's log lines for S10 after the open.
- Commit `a1144ea9`, `oci-acceptance` run 50218587869: on x86_64 S10
  opened and the state read `1 0 0|0`, the role's default set after the
  check; on arm64 it opened with `0 0 0|0`. That version of the function
  could match the idle session that created it, so its timing hung on
  the data step's end (that run logged nothing).
- Commit `dd8e3c5c`, run 50220876344, with the log: on arm64 the worker
  ran the function `as postgres` (the data role), saw the exec after the
  data steps 71 ms later, set the default 6 ms after that exec ended,
  and committed the analyze 7 ms later (`automatic analyze of table
  "fixture_seed.public.boneli_av"`); the pod opened with `1 0 0|0`. On
  x86_64 the worker polled every 10 ms, missed the exec's few
  milliseconds and was ended by the snapshot (`terminating autovacuum
  process due to administrator command`).
- Commit `f07b00f7`, run 50222862366, the function as committed (it
  waits for the data role's session in `postgres` to come and go,
  polled every millisecond): S10 opened with `1 0 0|0` on both legs. Log
  on x86_64: worker at 04:18:55.243, exec seen at .301, ended and the
  default set at .304, analyze committed at .311; on arm64 .822, .880,
  .888/.889 and .896. The acceptance target was green on both legs (34
  passed each).

So the security-restricted operation lets the `ALTER ROLE` through, and
the window between the check and the snapshot opens on the fixture's
server (17.12) on both legs. S10 was not run on 15.20; the code paths
named in Context are the same there.

**With D6** (commit `e91ee11c`, on `4fe03101`): `oci-acceptance` run
50224918452, the acceptance target green on both legs (34 passed each).
- S10 is refused by its own data step on both legs (`data.step[1]`, the
  wait's `sqlstate P0001`: no worker took the plant), and pod 1 of
  `replica::server_lock` reads `autovacuum` as `off`.
- Every other plant and both fixes as with the first fix; S1 to S4 and
  S8 name the fifth count (`0 database(s) near wraparound`); 175
  `Verify` pods in all after the rebase onto `4fe03101`.
- The three server execs per pod, in seconds: on x86_64 the lock (now
  with D6's three commands) 0.055-0.098, the check after setup
  0.043-0.096, the session end with its check 0.032-0.080, at most 0.241
  together; on arm64 0.072-0.115, 0.061-0.084 and 0.060-0.098, at most
  0.296. The lock stays within the range the first fix measured without
  D6 (0.055-0.158).

`replica-acceptance` run 50224918491 on the same commit: every row
green, the Cal.diy, Documenso and Twenty suites and both replicas'
env-builder rows on both legs, with autovacuum off in every locked pod;
the main pod's one login role is `postgres|f`. The execs, in seconds
(Cal.diy opens 23 locked pods here, 12 before the rebase onto
`4fe03101`):

| | Cal.diy x86_64 | Cal.diy arm64 | Documenso x86_64 | Documenso arm64 |
|---|---|---|---|---|
| locked pods (with a check after setup, with a session end) | 23 (22, 4) | 23 (22, 4) | 3 (3, 3) | 3 (3, 3) |
| one lock, with D6 | 0.053-0.080 | 0.060-0.100 | 0.081-0.103 | 0.063-0.077 |
| one check after setup | 0.044-0.058 | 0.049-0.083 | 0.067-0.090 | 0.049-0.065 |
| one session end with its check | 0.057-0.076 | 0.056-0.085 | 0.067-0.087 | 0.052-0.067 |
| all three, main pod | 0.174 | 0.178 | 0.248 | 0.177 |
| all three, largest pod | 0.203 | 0.268 | 0.280 | 0.209 |

The largest pod is 22 % of the 1.28 s pass line (0.280 / 1.28). D6's
cost lies within the spread between runs: the locks with D6 are no
slower than those of the first fix (0.038-0.153).

**After ADR-097** (#330 merged while this pull request was open: the
runner starts a gate pod's server from a declared form, with no option
of the configuration's and no step in the database container). Commit
`5bcc0ccb`, on `a66443d5`: `server_state` takes the declared server, so
S8's prepared transaction is refused by PostgreSQL itself (`sqlstate
55000`, `max_prepared_transactions` 0), S9's wire client in the first
container answers SCRAM, and S10 waits up to 72 s for a worker against
the default `autovacuum_naptime` of 60 s; `start_command`'s
`server_settings_match_main` expects the lock's `autovacuum=off
(configuration file)` on top of main's settings. The first push of that
state (`dbd3360b`, run 50244299760) failed only on that line, on both
legs.
- `oci-acceptance` run 50246792386: the acceptance target green on both
  legs (35 passed each); S10 refused by its own data step (`sqlstate
  P0001`) after 74.8 s on x86_64 and 73.5 s on arm64; S9 refused after
  the data steps because the runner's login fails; 175 `Verify` pods.
  The three server execs per pod: x86_64 lock 0.100-0.196, check after
  setup 0.096-0.156, session end with its check 0.087-0.159, at most
  0.452 together; arm64 0.070-0.103, 0.053-0.079, 0.049-0.073, at most
  0.238.
- `replica-acceptance` run 50246792344: every row green on both legs.
  Main pod: Cal.diy 0.178 s (x86_64) and 0.248 s (arm64), Documenso
  0.168 s and 0.125 s; largest locked pod 0.234, 0.332, 0.194 and
  0.165 s, the largest 26 % of the 1.28 s line.

## Accept when

All of the following hold:
- This pull request's tests-only `oci-acceptance` run shows, on x86_64
  and arm64, `session_default_from_setup` and `session_default_from_seed`
  ending `Pass` and every `replica::server_state` plant visible to the
  harness after the open.
- Its `oci-acceptance` runs with the fix show both fixes failing the job
  in pod F with no run there, and every `replica::server_state` plant
  refused with its counts, S0 and S6 opening.
- S10 opens with the default the worker set on at least one leg before
  D6, and is refused by its own data step on both legs with D6, where
  `replica::server_lock`'s pod 1 reads autovacuum off.
- Its `replica-acceptance` runs show, for both shipped replicas and
  their env-builder rows on both legs, every suite green as before (with
  autovacuum off since D6), and the main pod's three server execs at
  most 1.28 s together.

The numbers are then recorded in "Measured" and the status flips to
accepted. If one fails, the change goes back to the operator with the
number.
