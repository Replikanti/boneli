# ADR-092: The database superuser is locked out of gate pods

- Status: accepted
- Date: 2026-12-17

#324, ADR-086 known limit 3. Before a gate's first run in a `Verify` pod,
the open runs code of the tree under verification: the setup steps, the
checks after setup and the data steps (ADR-075, D3); the runs follow.
Until this ADR all of it could log in to the pod's PostgreSQL as its
superuser and make the server start a program that outlives the step and
reaches every run of the pod. This ADR takes the superuser away from that
code. Right after the services are healthy, before any code of the tree
runs, a fixed lock renames the superuser out of the way and makes it
`NOLOGIN`, and the data role logs in under its old name with `LOGIN
CREATEDB` only. After the data steps every client session but the
adapter's own is ended.

## Context

### The channel

Both shipped replicas and the fixture start PostgreSQL with `initdb -U
postgres --auth=trust` on `127.0.0.1:5432`, and `ReplicaPods::open_in`
starts the services before setup. So any process of the pod can log in
as `postgres`, the bootstrap superuser, without a password. PostgreSQL
runs `COPY ... TO PROGRAM` for a role with the privileges of
`pg_execute_server_program`, which a superuser has (`copy.c`). The
program is a child of the backend, in the service's PID namespace, whose
PID 1 is the postmaster, and the postmaster lives until the pod is
destroyed (ADR-086, Context).

Measured on main by this change's first push, which held the tests only
("Measured"): a setup step and a data step of a fix each start a detached
server through `COPY ... TO PROGRAM`. The server serves a preload on
`127.0.0.1:7357` that makes the planted bug's test pass, and both fixes
end `Pass` in the fix gate. A data step that leaves `SELECT
pg_sleep(600)` in a session whose client exited leaves that session
running after the open.

### What the data adapter needs from its role

Read in PostgreSQL 15 and 17 (`dbcommands.c`, `user.c`, PG 17
`procarray.c`), for what `boneli-data-postgres` does (ADR-048, ADR-052):

| Statement | Needs |
|-----------|-------|
| `CREATE DATABASE ... OID n` | `CREATEDB`; n >= 16,384 |
| `TEMPLATE` of a database that is not a template | its owner |
| `ALTER DATABASE ... IS_TEMPLATE / ALLOW_CONNECTIONS` | its owner |
| `DROP ... WITH (FORCE)`, `pg_terminate_backend` of its sessions | its owner, and the right to signal the sessions, which holds because they run as the same role |
| `pg_database_size` | `CONNECT`, which `PUBLIC` has |
| `current_setting('max_wal_size')` | anyone |

So the adapter needs `LOGIN`, `CREATEDB` and ownership of what it makes,
and no superuser or predefined role. `restore` runs `pg_restore
--no-owner --no-privileges` (ADR-056), which needs neither. The one
superuser-only read on the open's path was ReplicaPods' own
`current_setting('data_directory')` (`GUC_SUPERUSER_ONLY`) in the sizing
query (D6). The contract suite and the forms tests of
`boneli-data-postgres` now run as a role with `LOGIN CREATEDB` and no
membership (`tests/sandbox.rs`), and they pass ("Measured").

### What a role without superuser can still start

A role that is no superuser and a member of no role cannot run a
program or write a server file:
- `COPY ... TO/FROM PROGRAM` needs `pg_execute_server_program`, and a
  `COPY` to a file needs `pg_write_server_files`;
- untrusted languages, `dblink` and `postgres_fdw` need a superuser to
  install them, or to use them (`dblink_connect` without a password);
- the trusted extensions of stock PostgreSQL 15 and 17 are vetted for
  this.

This is derived from the privilege checks. It is pinned in a real pod by
`PROBE_NO_PROGRAM` on every locked open and by `replica::server_lock`.
What can still outlive a client in such a role is a session whose
statement runs on (`pg_sleep` in a loop, a long query); D4 ends those.

## Decision

### D1. The lock

Right after the services are healthy, before the first setup step and
before any check after setup, every pod of ADR-086's `empties_scratch`
(D3) with `[data]` runs one exec of `LOCK_SCRIPT` in the `[data]`
container. It runs as the data role, through the data adapter's
environment and limits. Its SQL is fixed text in
`boneli_replica_toml::server_lock`. The only value put into it is a
decimal timeout, and no role name crosses from Rust: the server reads the
data role's name as `CURRENT_USER`. psql sends the lock as one query,
which the server runs as one implicit transaction. In it:

1. Set `statement_timeout` to half the exec's wall limit, within 1 ms and
   `INT_MAX`.
2. Refuse unless `CURRENT_USER` has `rolsuper`, before any role changes.
   Keep the name in the transaction-local setting `boneli.data_role`.
3. `CREATE ROLE boneli_lock SUPERUSER NOLOGIN` and `SET SESSION
   AUTHORIZATION boneli_lock`. PostgreSQL asks only that the
   authenticated user is a superuser. `RenameRole` refuses only the
   session user and the outer user, and both are now `boneli_lock`, so
   the data role can be renamed.
4. Rename the data role to `boneli_superuser` and make every role with
   `rolcanlogin`, except `boneli_lock`, `NOLOGIN`. Then create a role
   with the data role's name: `LOGIN CREATEDB NOSUPERUSER NOCREATEROLE
   NOREPLICATION NOBYPASSRLS INHERIT`. Copy the old role's password hash
   to it when there is one. An MD5 hash is salted with the name, and the
   name stays the same; a SCRAM verifier does not depend on the name.
5. Check the result: exactly one role has `rolcanlogin`, it is the data
   role with these attributes, and it is a member of no role in
   `pg_auth_members`. Anything else raises with fixed text, and the
   transaction commits nothing.

The same psql session then ends every other client session as
`boneli_lock` (D4) and prints the data directory (D6). Any end other than
exit 0 with one valid line fails the open as `Data`, the output escaped
and cut, and the pod is destroyed. Under ADR-087 its origin is that of the
adapter's other psql commands: an exit other than 0 and an output that
is no valid line are `Workload`, because they are the configuration's
server and roles answering (a data role without superuser, a reserved
name already taken, a server that refuses the connection), and one
that ended at the exec's wall limit carries ADR-087 D6's clock mark too;
an exec the sandbox refused
keeps the sandbox error's own origin. The session end after the data
steps (D4) is classified the same way. ADR-094 D6 adds three commands
to this exec, after the lock's transaction: autovacuum off, a reload
with a wait until no autovacuum process is left, and a read-back.

Why rename the superuser rather than log in as a new role: nothing has to
change in a configuration, a playbook, `[data] url` or a test that names
the role (the fixture's `db.test.js` does), and `pg_hba` rules that name
the role keep matching. The cost: the names `boneli_lock` and
`boneli_superuser` are reserved (if one exists, the lock fails), and the
data role must be the superuser when the lock runs.

Why `NOLOGIN` on every role: a second login role that the configuration
made at its start command (a superuser `app`, say) would otherwise stay a
way in. A configuration that names such a role in its URL fails its
first data step as `Data`, and must name the data role instead.

### D2. One login role

After the lock the server has one role that can log in, and it is no
superuser. The setup steps, the checks, the data steps, the runs and the
adapter all use it. `boneli_lock` remains as the session user of the
lock's own psql, which exits with the exec.

### D3. Which pods

The lock runs in the pods of ADR-086's `empties_scratch`: every `Verify`
pod, and every `Agent` pod with the tally's broker (the env builder's
counted and P1 pods, whose runs decide whether a configuration is adopted
for the gates' pods). A probe pod (ADR-080) is locked when it starts its
services, which happens when a check after setup follows; it runs no data
step, so it has no session end. Every other `Agent` pod keeps the
superuser: the debugging agent may need it for diagnosis, and nothing it
does in its own pod reaches a gate. Sharing one rule with the resets
means a configuration the env builder adopts was judged on locked pods.

The agent's pod and the gate's pods therefore differ in one privilege. A
reproduction that depends on superuser behaviour can come out
differently in a gate: a superuser bypasses `FORCE ROW LEVEL SECURITY`,
and `SET session_replication_role` and `ALTER TABLE ... DISABLE TRIGGER
ALL` need one. Such a test, or a fix that relies on one of them, fails in
the gate's pods, so the gate refuses the fix: it fails closed, never open.
This was chosen at STOP 1 (decision 3) over locking every pod with
`[data]` (Alternatives, 4), and it is known limit 6.

### D4. Ending the sessions

After the last data step and before the snapshot is loaded, one exec of
`PSQL_SCRIPT` as the data role runs, in one query:
- `SET statement_timeout`;
- `PROBE_NO_PROGRAM`, which requires `COPY ... TO PROGRAM 'true'` to fail
  with `insufficient_privilege` (42501) and raises on anything else;
- the session end.

The session end looks at `pg_stat_activity` (after
`pg_stat_clear_snapshot()`) until no row with `backend_type = 'client
backend'` other than its own is left. On every look it terminates each
such row with `pg_terminate_backend`, so a session that connects in the
meantime is ended too. Between looks it waits 10 ms, and the statement
timeout bounds the whole wait.

It filters by `backend_type`, never by user. The logical replication
launcher is a background worker without a client, and `pg_stat_activity`
shows it with the bootstrap superuser's id; terminating it as a role
without superuser is an error. The lock's psql runs the same session end
once more, right after the lock commits, as `boneli_lock`, so it ends a
superuser's session that started before the lock. As the data role, the
session end after the data steps sees other roles' rows without a
`backend_type` (measured in `replica::server_lock`), so it ends only the
data role's own sessions. After the lock those are the only client
sessions that can exist.

The format takes 1 to 32 data steps, so a session end always follows at
least one.

### D5. One service, in the `[data]` container

A `Verify` pod and an `Agent` pod with the tally's broker are refused as
`Config`, before the pod exists, in three cases:
- the configuration has more than one `[[service]]`, even when every one
  runs in `[data] container`;
- a `[[service]]` runs in a container other than `[data] container`;
- the configuration has services and no `[data]`.

`Config` is `Workload` under ADR-087: the configuration chose its
services.

The lock closes the one server the data adapter connects to. Any other
server would stay unlocked for the pod's life, and the container it runs
in does not change that: a second trusting PostgreSQL on another loopback
port in the database container would take `COPY ... TO PROGRAM` from the
fix's setup again (review of this PR, run 1). The rule counts services,
not ports or programs, because the adapter cannot tell from a start
command which servers it will run. Cal.diy, Documenso and the fixture
each have one service. The rule holds
for the operator's and the env builder's configurations alike, and the
same configuration still opens as any other `Agent` pod. A future replica
with another service (a cache, a mail catcher) needs its own lock and an
ADR first.

### D6. The data directory

The sizing rule (ADR-048) needs the server's data directory, which only a
superuser may read. A locked pod reads it in the lock, as `boneli_lock`.
Any other pod with `[data]` reads it right after the health checks, as
the data role, before any code of the tree runs. The sizing query keeps
only the size and `max_wal_size`. The reader keeps the old rules: one
line, absolute, at most 4,095 bytes, no control character.

### D7. Relation to ADR-048, ADR-052 and ADR-086

ADR-048 and ADR-052 are unchanged: the adapter's statements need no
superuser (Context). This ADR closes ADR-086 known limit 3 for the two
channels it names: a process the server starts, and a session that
outlives its client. What SQL shapes in the template stays out of scope,
as it was.

### D8. Cost

A locked pod costs two more execs: the lock (with its session end and the
data-directory read) and the session end after the data steps. Any other
pod with `[data]` costs one more read.

The pass line is 1.28 s per pod for both execs together: 1 % of the
shortest Cal.diy fix gate with checks, 642.3 s (ADR-075 D5), spread over
its 5 pods (642.3 × 0.01 / 5 = 1.2846 s). The 1 % is a review trigger,
not a correctness bound; above it, the change goes back to the operator
with the number. The expected cost was 2 psql execs at 0.27-0.50 s each,
the slowest DDL execs on CI per ADR-048. "Measured" replaces that
estimate.

## Known limits

1. **Cluster-level state the open leaves**: the data role's own `ALTER
   ROLE ... SET` defaults, databases it created, and settings a seed
   made. They are SQL, the class #324 leaves out, and they reach every
   run of the pod. See follow-up #329; ADR-094 refuses it.
2. **A configuration's start command** runs as the server's owner before
   the lock and can arm the server: install an untrusted language, grant
   the data role something, start a second server. This is the
   configuration, not the tree under verification. The operator's
   configuration is reviewed, and the env builder's is judged on locked
   pods. See follow-up #330. Closed by ADR-097 (#330): a locked pod's
   server is started by the runner from a declared form.
3. **Runs after the first in a pod**: the workload and the adapter share
   one role, so a run can still drop or alter the template for later runs
   (the class of ADR-065 known limit 2).
4. **Other database servers under `[data]`**: the lock is PostgreSQL's.
   A new data adapter needs its own lock.
5. **A server the configuration extended**: the derivation in Context
   holds for stock PostgreSQL 15 and 17. An image with an extra trusted
   extension or a changed `pg_hba` is the configuration's (known
   limit 2). ADR-097 closes the start command's part; the image stays
   the configuration's.
6. **Superuser behaviour differs between the agent and the gates** (D3):
   a reproduction or fix that needs a superuser (row-level security a
   superuser bypasses, `session_replication_role`, `DISABLE TRIGGER
   ALL`) passes in the agent's pod and fails in the gate's, so the fix
   is refused. This fails closed. Chosen at STOP 1, decision 3.

## Consequences

- Gate pods and tally pods log in to their database with one role that is
  no superuser. A seed or suite that needs a superuser fails its open
  (`Data`) or its runs. The shipped replicas need none ("Measured").
- The names `boneli_lock` and `boneli_superuser` are reserved.
- The database container of such a pod needs `psql`, which it needed
  already.
- A configuration with a service outside the `[data]` container opens only
  as an `Agent` pod without the tally's broker.
- The replicas' acceptance driver takes the data directory from the lock's
  output; it can no longer read it as the data role.

## Alternatives considered

1. **A process census of the service containers** (the issue's second
   candidate): a new `Sandbox` operation that reads a container's cgroup
   from the host and compares it with what the service is expected to
   run. Rejected: PostgreSQL's own set of processes changes all the time
   (autovacuum workers, backends), argv and comm can be forged, and the
   census does not see a session that outlives its client.
2. **Another role in the data steps' and runs' URLs**: rejected, because
   any process of the pod could still log in as the superuser over
   loopback.
3. **A fixed new name for the data role**: rejected at STOP 1, because
   every configuration, playbook and test that names `postgres` would
   change, and `pg_hba` rules that name the role would stop matching.
4. **Lock every pod with `[data]`**: rejected at STOP 1, because the
   debugging agent would lose the superuser it may need for diagnosis,
   and no gate reads its pod.
5. **Give the data role less than `CREATEDB`**: not possible, because the
   adapter creates its databases (Context).

## Measured

**Tests without the fix**: commit `b96fd8a8`, `oci-acceptance` run
49930319008, both legs.
- `service_child_from_setup` and `service_child_from_seed` ended `Pass`
  in the fix gate (all three test fields `Passed`).
- In `replica::server_lock` pod 1 (`Verify`), the plant's server answered
  on `127.0.0.1:7357` from the first container with the preload that
  makes the test pass, and the plant step read `ok` from the server.
- The `pg_sleep(600)` session was still running after the open (1 client
  backend besides the harness's).
- `postgres` was the one login role, with superuser, and no lock exec
  ran.
- The four scratch fixes of ADR-086 failed on the reproduction as before.
- `postgres_data_passes_contract` and `postgres_data_forms_and_sessions`
  passed with the data adapter as a role with `LOGIN CREATEDB` and no
  membership.

**With the fix** (commit `ce82a34e`, after rebasing onto `7a43834e`):

`oci-acceptance` run 49943724897, both legs:
- `service_child_from_setup` and `service_child_from_seed` end
  `Fail(FixCheckFailed(ReproductionTest))`, in 112 `Verify` pods.
- Every check of `replica::server_lock` holds:
  - pod 1:
    - `postgres|f` is the one login role;
    - `boneli_superuser` is "not permitted to log in" over `127.0.0.1`
      and over `/tmp`;
    - `COPY ... TO PROGRAM` fails with 42501;
    - the lock, run again as the data role, raises its own superuser
      check;
    - the port is refused (`ECONNREFUSED`), and the plant step read
      `sqlstate 42501`;
    - no client backend besides the harness's;
    - one lock (0.084 s x86_64, 0.093 s arm64) and one session end
      (0.075 s, 0.072 s);
    - the control server the harness started was read from the first
      container;
  - pod 2: `postgres|t` and no lock;
  - pod 3: `scram-sha-256`, logging in with the password gives
    `postgres|f`, and without it the login is refused.
- The four scratch fixes of ADR-086 fail as before, and the contract and
  forms tests pass as a role without superuser.

`replica-acceptance` run 49943724829 (one job per replica and leg) and
the `pod-order` smoke run 49943724830 are green. Every suite is green as
before, and the main pod's one login role is `postgres|f`. The
env-builder rows of both replicas pass on both legs, so their counted
and P1 pods, which carry the tally's broker, open locked. The execs, in
seconds:

| | Cal.diy x86_64 | Cal.diy arm64 | Documenso x86_64 | Documenso arm64 |
|---|---|---|---|---|
| locked pods (with a session end) | 12 (4) | 12 (4) | 3 (3) | 3 (3) |
| one lock or session end | 0.080-0.136 | 0.075-0.099 | 0.035-0.049 | 0.031-0.053 |
| both, main pod | 0.190 | 0.176 | 0.081 | 0.069 |
| both, largest pod | 0.270 | 0.181 | 0.093 | 0.099 |

The 8 pods per Cal.diy leg without a session end are its code-check and
probe pods, which run no data step. The largest pod is 21 % of the
1.28 s pass line (0.270 / 1.28). Locally (Fedora 44, x86_64),
`replica::server_lock` gave the same outcomes with a lock of 0.077 s and
a session end of 0.069 s. PostgreSQL 15 (Documenso) and 17 (Cal.diy,
the fixture) both take the lock.

## Accept when

All of the following hold:
- This pull request's `oci-acceptance` runs show, on x86_64 and arm64,
  `service_child_from_setup` and `service_child_from_seed` failing on
  `FixCheckFailed(ReproductionTest)`, and `replica::server_lock` with
  every check as required (control included).
- Its `replica-acceptance` runs show, for both shipped replicas and their
  env-builder rows on both legs, every suite green as before, and the
  main pod's lock and session end at most 1.28 s together, with
  `postgres|f` its one login role.

The numbers are then recorded in "Measured" and the status flips to
accepted. If one fails, the change goes back to the operator with the
number.
