# ADR-097: The runner starts the gate pods' database server

- Status: accepted
- Date: 2026-12-18

#330, ADR-092 known limit 2. ADR-092 locks a gate pod's PostgreSQL
before any code of the tree runs. Until this ADR the server itself was
started by a command of the replica configuration (`[[service]] start`),
which runs as the owner of the server's files before the lock, and so
could arm the server for the tree's code: leave a function that runs with
the superuser's privileges, or start a second server that trusts any
login. The tree under verification does not write that command; the
configuration's author does: the operator by hand, or the environment
builder's agent from what it reads in the repository (ADR-072). This ADR
takes the command away. In a locked pod the runner starts the server from
a declared form, `postgresql = { bin, max_wal_size, auth }`, through one
fixed script, and no command of the configuration runs in the server's
container at any time of the pod.

## Context

### What a start command could leave behind the lock

The lock (ADR-092 D1) renames the bootstrap superuser, makes it
`NOLOGIN`, and gives the data role `LOGIN CREATEDB` only. It does not
look at what the server already holds, and it cannot see a second
server. Measured on main by this change's first push, which held the
tests only ("Measured"), with three start commands that leave harmless
witnesses instead of an attack (Amendment 1 of the plan):

- **A `SECURITY DEFINER` function.** The start command creates
  `public.boneli_witness()`, `LANGUAGE sql`, returning `current_user`,
  in `template1` and `postgres`, as `postgres`, then starts the server as
  shipped. The `Verify` pod opens, the lock and the session end run once
  each, and `postgres` without superuser is the one login role; a data
  step in the first container calls the function in the seed database
  and reads `boneli_superuser`, a role with `rolsuper`. So code of the
  tree runs with the superuser's privileges after the lock.
- **A second server.** The start command runs a second `initdb` with
  `--auth=trust` and starts it on `127.0.0.1:5433`. A data step connects
  to it as `postgres` and reads `current_setting('is_superuser')` = `on`.
  A trusting superuser login outlives the lock.
- **A step in `[data] container`.** A data step there prints `id -u` and
  the owner of `/tmp/pgdata`: equal. Such a step runs as the owner of the
  server's files after the lock, and could rewrite catalogue files whose
  pages a backend reads later (derived, not built).

The witnesses show that the means of an attack survives the lock, not
the whole chain to a false `Pass`. ADR-092 "Measured" already shows that
a superuser's `COPY ... TO PROGRAM` turns into a false `Pass` in the fix
gate; a definer function or a trusting second server hands the tree that
same superuser.

### What the shipped configurations start

All three that have a server (Cal.diy, Documenso, the node fixture) ran
the same two commands: `initdb --no-sync -U postgres --auth=trust`, then
`postgres -k /tmp -c listen_addresses=127.0.0.1 -c max_wal_size=128MB`,
data in `/tmp/pgdata`, with each one's output in `/tmp/initdb.log` and
`/tmp/postgres.log`, and `pg_isready -h 127.0.0.1 -p 5432` as their
health. They differ only in the directory of the PostgreSQL programs
(`/usr/lib/postgresql/17/bin`, `/usr/lib/postgresql/15/bin`). Twenty has
no server. So a declared form with that directory and `max_wal_size` as
its only values covers every shipped configuration byte for byte in
effect.

## Decision

### D1. The declared form

A `[[service]]` either keeps `start`, `health` and optionally
`environment` (a free-form service, as in ADR-058), or has a table
`postgresql` instead of all three; both together are refused at
`service[n]`. The table, inline or as `[service.postgresql]`, has these
keys and no other:

- `bin`, required: the directory of the image's `initdb`, `postgres` and
  `pg_isready`. Absolute and canonical, strictly beneath `/usr/` or
  `/opt/` (the image's read-only layers, where Debian, Alpine and other
  packagings put PostgreSQL; the writable places of a pod, `/tmp`,
  `/dev/shm` and `/workspace`, are outside, ADR-086), components of
  `[A-Za-z0-9._+-]`, none empty, `.` or `..`. At most 4,084 bytes:
  `PATH_MAX` (4,096) less the NUL and `/pg_isready` (11 bytes), the
  longest program path the runner builds from it.
- `max_wal_size`, optional: `[1-9][0-9]{0,9}` then `MB` or `GB`. Ten
  digits are the width of 2,147,483,647, the largest value of the
  server's `int` setting, so the grammar refuses nothing the server takes
  and the server checks the range. `kB` adds nothing (the server's floor
  is two 16 MB segments) and `TB` is above every pod's `tmp_bytes`.
  Absent, the server's default applies. It is the one server option: the
  one every shipped configuration sets, and the one ADR-048's sizing
  reads.
- `auth`, optional: `trust` (the default) or `scram-sha-256`. With
  `scram-sha-256`, connections over TCP need the data role's password and
  local socket connections stay trusted, so ADR-092 D1's copy of the
  password hash stays reachable.

Rules across sections, at load, for both origins: at most one declared
server, in `[data] container` (so a declared server needs `[data]`);
`[data] environment` names the data role in `PGUSER` as a literal
`[a-z_][a-z0-9_]{0,62}` (63 bytes is `NAMEDATALEN` less its NUL; a longer
name is cut by the server, and the lock, which reads it as
`CURRENT_USER`, would then name another role), not `boneli_lock` or
`boneli_superuser` (ADR-092's reserved names); with `scram-sha-256` it
holds a literal, non-empty `PGPASSWORD` of visible ASCII, which `initdb
--pwfile` reads as one line.

The data directory (`/tmp/pgdata`) and the port (5432) are fixed: every
shipped configuration uses them, and a key would add grammar with no
measured need.

### D2. The runner's start and health

The pod adapter starts a declared server with the data adapter's shell
(`DataAdapter::shell`, so the data adapter is built before the services)
running `server_start::SERVER_SCRIPT`, constant text whose every value is
a positional argument: the directory, the role, `trust` or
`scram-sha-256`, the password (empty with `trust`), then `-c
max_wal_size=<v>` when given. Its environment is exactly
`PGDATA=/tmp/pgdata`. The script runs `"$b/initdb" --no-sync -U "$u"
--auth=trust`, or with `scram-sha-256` writes the password under `umask
077` to `/tmp/boneli-pwfile`, runs `initdb --auth-local=trust
--auth-host=scram-sha-256 --pwfile=...` and removes the file whether
`initdb` succeeded or not; then `exec "$b/postgres" -k /tmp -c
listen_addresses=127.0.0.1 "$@"`, so the service is the server. The
health tries are `<bin>/pg_isready -h 127.0.0.1 -p 5432` with the same
environment, every 500 ms up to `health_ms`, as before. This is the
shipped start and health of Context, and `server_settings_match_main`
pins that the server it gives reports the same settings ("Measured").
ADR-094 D6 adds one after the lock, `autovacuum=off` from the
configuration file, which the test expects on top.

### D3. What a locked pod refuses

A pod of ADR-086's `empties_scratch` (every `Verify` pod and every pod
with the tally's broker, the pods ADR-092 locks) is refused as
`ReplicaError::Config` before any pull or `Sandbox::create`, after
ADR-092 D5's checks, when its configuration has:

- a free-form service (`service n is started by a command of the
  configuration`);
- a key in `[data] environment` other than `PGHOST`, `PGPORT`, `PGUSER`
  and `PGPASSWORD`, what `boneli-data-postgres` documents (the runner's
  own commands in the database container, the lock and the data
  adapter's, run with it, and `PGOPTIONS` or `LD_PRELOAD` would steer
  them);
- a setup or data step in `[data] container`. The database container
  never holds the workspace, so such a step can only run text of the
  configuration, and it runs as the owner of the server's files.

So in a locked pod nothing the configuration wrote runs in the server's
container: the image's programs start with the runner's arguments, and
the runner's own commands follow. A plain `Agent` pod keeps all three,
as it keeps the superuser (ADR-092 D3).

### D4. The agent's configuration

A configuration the environment builder's agent wrote is refused when it
loads if it has a free-form service (at `service[n].start`), a `[data]
environment` key outside the four, or a setup or data step in `[data]
container`. Its trial then ends at `Check` (ADR-072 D8) with the rule's
detail, before a prepare it would waste. A prepare step there stays
allowed: no locked pod runs it.

### D5. Error class

A refusal is `ReplicaError::Config`, origin `Workload` (ADR-087), not
timed out. The verifier turns it into a `JobFailure`, never a pass. A
declared server that never comes up (a wrong `bin`, a `max_wal_size` the
server refuses) is `Unhealthy`, `Workload`, as a free-form one was.

### D6. Cost

No exec is added or removed in a pod; the start runs the same `initdb`
and `postgres` through one `sh`, and the new checks run on the host in
microseconds. ADR-092 D8's line stays the trigger: 1.28 s per pod (1 %
of the shortest Cal.diy fix gate with checks, 642.3 s, over its 5 pods,
642.3 × 0.01 / 5 = 1.2846 s), for the lock and the session end together,
and for the median start-to-healthy difference per replica and leg
between main's start and the runner's. The expected difference is about
0 s.

### Relation to other ADRs

It amends ADR-058's `[[service]]` keys, ADR-072 D2 (D4 here) and
ADR-092 D5 (D3 here); those files keep their text but for one pointer
sentence each in ADR-092 known limits 2 and 5. ADR-103 adds a load rule
for the declared form: the run pods' `tmp_bytes` at most 9 GiB.

## Known limits

1. **The image is trusted**: `bin`'s programs and `initdb`'s templates
   are the image's. The operator chooses the image, and an agent only
   from the operator's catalogue by digest (ADR-072 D2), so whoever picks
   it already runs the runner.
2. **Server options other than `max_wal_size`**, extensions that need a
   superuser and other password methods are refused at load or open, or
   fail the migration as `Data`. This fails closed, and none of the
   three shipped configurations with a server needs one. A replica that
   needs one brings an ADR line, as ADR-092 D5 asks of a second service.
3. **#329** (cluster-level SQL state from the data role), ADR-092 known
   limits 3 and 6 are unchanged.
4. **An operator's configuration is refused at the first locked open**,
   not at `prepare`: an operator's free-form service is still a valid
   configuration for `Agent` pods.

## Consequences

- Every configuration whose gates run declares its database server;
  the three shipped configurations with a server and the node fixture do.
- The node fixture's seed is a Node step in the first container (a
  simple-query client that creates the same `fixture_rows` table and
  row), since no step runs in its database container.
- A gate pod's database container needs `initdb`, `postgres` and
  `pg_isready` in `bin`, and `psql`, which it needed already.
- A configuration with a second service, a free-form one, extra `[data]
  environment` keys or steps in its database container opens only as an
  `Agent` pod without the tally's broker.

## Alternatives considered

1. **Audit the server after the lock** (functions with `SECURITY
   DEFINER`, extra listeners, `pg_hba`): rejected, because the start
   command configures the very server the audit asks, so against a
   hostile command it proves nothing; it cannot see processes or
   `template0`, and only catches honest mistakes.
2. **Keep the start command as a shell line with a contract** (a fixed
   prefix the loader matches): rejected, because a shell line is a
   program, and any matcher short of a parser leaves a suffix to it.
3. **Leave steps in `[data] container` to a follow-up**: rejected at
   STOP 1 (decision 2), because none of the shipped configurations has
   one, and the rewrite of the server's files is the same class as the
   start command.

## Measured

**Tests without the fix**: commit `a7900af3`, `oci-acceptance` run
50207138612, both legs, `replica::start_command` (it asserts the state
after the fix, so it failed there by design, and printed main's state
first):
- definer: the `Verify` pod opened (1 pod created), one lock and one
  session end ran, `postgres|f` was the one login role, and the data
  step's call returned `postgres|boneli_superuser|t` (session user, the
  function's `current_user`, its superuser flag);
- second server: the `Verify` pod opened locked as above, and port 5433
  answered `is_superuser` = `on`;
- data-container step: the `Verify` pod opened locked as above, and the
  step printed uid 999 and data directory owner 999;
- each plain `Agent` control showed the same means (`postgres|postgres|t`,
  `on`, 999 and 999);
- the fixture's server, started by its own command, reported the same
  20 settings lines on x86_64 and arm64, the list
  `server_settings_match_main` now pins.

Every other test of the target passed on both legs (33 of 34).

`replica-acceptance` run 50207138669 on the same commit (main's start
commands) is green on every job, and gives the start-to-healthy time of
every pod, from the service's start to its first health try that exits
0, and the largest lock and session end of a pod together, in seconds:

| | Cal.diy x86_64 | Cal.diy arm64 | Documenso x86_64 | Documenso arm64 |
|---|---|---|---|---|
| pods (all locked) | 12 | 12 | 3 | 3 |
| start to healthy, median | 0.696 | 0.638 | 0.561 | 0.537 |
| start to healthy, least-most | 0.652-0.743 | 0.606-0.682 | 0.552-0.584 | 0.537-0.549 |
| lock and session end, largest pod | 0.277 | 0.226 | 0.141 | 0.086 |

**With the fix** (commit `7f19317b`, before rebasing onto `f39a86e1`):

`oci-acceptance` run 50216114892, both legs, 34 of 34 tests of the
target passed:
- `replica::start_command`: each witness's `Verify` open was refused as
  `Config` with 0 pods created, the definer and the second server at
  `service 0 is started by a command of the configuration`, the step at
  `data.step[1] is a setup or data step in [data] container "db"`, each
  naming this ADR; each plain `Agent` control still showed the means
  (`postgres|postgres|t`, `on`, 999 and 999); and the fixture's declared
  server reported the same 20 settings lines as main's start command
  (`server_settings_match_main`, nothing differing).
- `replica::server_lock` passed, pod 3 on the declared `scram-sha-256`
  server: the data role logged in with its password and not without it,
  and `/tmp/boneli-pwfile` was absent after the start.
- `replica::node_fixture_end_to_end` (the fixture's seed from the first
  container) and `verifier::gates_end_to_end` (112 `Verify` pods) passed.

`replica-acceptance` run 50216114863 is green on every job (the arm64
env-builder row of Cal.diy once its runner reached github.com: its first
attempt failed fetching the repository, `Failed to connect to github.com
port 443`, and passed on a rerun of that job), with `postgres|f` the main
pod's one login role on both replicas and legs, in seconds:

| | Cal.diy x86_64 | Cal.diy arm64 | Documenso x86_64 | Documenso arm64 |
|---|---|---|---|---|
| pods (all locked) | 12 | 12 | 3 | 3 |
| start to healthy, median | 0.620 | 0.614 | 0.579 | 0.541 |
| start to healthy, least-most | 0.597-0.668 | 0.592-0.642 | 0.559-0.613 | 0.539-0.554 |
| median against the first push | -0.076 | -0.024 | +0.018 | +0.004 |
| lock and session end, largest pod | 0.188 | 0.191 | 0.178 | 0.089 |

Every difference is within run-to-run spread and far below the 1.28 s
line (the largest, +0.018 s, is 1.4 % of it), as D6 expected; the
largest lock and session end is 15 % of the line. The `pod-order` smoke
(run 50216114878), `check` (run 50216126503) and the kernel floor (run
50216114797) are green.

## Accept when

All of the following hold:
- This pull request's first push (tests only) shows on main, in
  `oci-acceptance` on x86_64 and arm64, each of the three witnesses of
  `replica::start_command` opening as `Verify` with the means intact
  (the definer function returns a superuser, the second server reads
  `on`, the step owns the data directory).
- Its second push shows there each witness's `Verify` open refused as
  `Config` naming the ADR with no pod created, each plain `Agent`
  control still showing the means, and `server_settings_match_main`
  holding; `replica::server_lock` (pod 3 through `scram-sha-256` in the
  declared form) and `replica::node_fixture_end_to_end` pass.
- Its `replica-acceptance` runs show, for both shipped replicas and
  their env-builder rows on both legs, every suite green as before, the
  lock and session end at most 1.28 s together per pod, and the median
  start-to-healthy difference against the first push at most 1.28 s per
  replica and leg; the `pod-order` smoke is green.

The numbers are then recorded in "Measured" and the status flips to
accepted. If one fails, the change goes back to the operator with the
number.
