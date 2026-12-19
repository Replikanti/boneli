# ADR-103: The run pods' /tmp is bounded next to a declared server

- Status: accepted
- Date: 2026-12-19

#357, ADR-094 known limit 5. ADR-094 D6 turns autovacuum off in every
locked pod, so no worker runs code of the data role between the state
check and the snapshot. One path stays: once the server holds enough
multixact members, it forces an anti-wraparound worker even with
autovacuum off, and that worker's vacuum summarizes BRIN indexes, which
can call a function the data role owns. The data role cannot read how
much member space is in use, so no check of ours can see it coming.
This ADR makes the state unreachable instead: a configuration that
declares its PostgreSQL server (ADR-097) is refused at load when its run
pods' `/tmp` could hold the member files that path needs. The bound is
9 GiB (9,663,676,416 bytes), inclusive. The path exists on PostgreSQL 15
to 18; 19 has no member-space trigger at all, and its only way to start
a worker with autovacuum off, ID age, is refused by ADR-094's check.

This ADR amends ADR-097 D1 (one load rule added to the declared form)
and supersedes nothing.

## Context

### Where the member files live

The declared server keeps its data directory at `/tmp/pgdata` (ADR-097
D1, fixed), so every member file (`pg_multixact/members`) lies on the
`/tmp` of the `[data]` container: a tmpfs of `tmp_bytes` bytes
(`PodLimits::tmp_bytes`, "the size of each container's `/tmp`"). No step
runs in that container of a locked pod (ADR-097 D3), and the data role
is no superuser (ADR-092), so nothing can move the files elsewhere.
`PodLimits::check` already makes `memory_bytes` cover `workspace_bytes +
n x (tmp_bytes + shm_bytes)`, so bounding `tmp_bytes` bounds the memory
the files can take too.

### How many members force the worker

From the PostgreSQL sources at the tags of the two pinned images,
`REL_15_20` and `REL_17_12`, and at `REL_18_STABLE` and `REL_19_0`
(`src/backend/access/transam/multixact.c`, from 19 on the page layout in
`src/include/access/multixact_internal.h`):

- A member group is 4 members of a 4-byte `TransactionId` plus 4 flag
  bytes (`MULTIXACT_FLAGBYTES_PER_GROUP`), so
  `MULTIXACT_MEMBERGROUP_SIZE` = 20 bytes,
  `MULTIXACT_MEMBERGROUPS_PER_PAGE` = 8192 / 20 = 409 and
  `MULTIXACT_MEMBERS_PER_PAGE` = 409 x 4 = 1,636, in all four versions
  (`BLCKSZ` 8192, PostgreSQL's default block size).
- **15 to 18:** `MaxMultiXactOffset` is `0xFFFFFFFF` (a `uint32`) and
  `MULTIXACT_MEMBER_SAFE_THRESHOLD` = `MaxMultiXactOffset / 2` =
  2,147,483,647. Once `nextOffset - oldestOffset` is above it,
  `GetNewMultiXactId` signals the autovacuum launcher at every member
  segment it crosses, and `MultiXactMemberFreezeThreshold` lowers the
  effective multixact freeze age, so the launcher picks the database as
  one at risk of wraparound and starts a worker, whatever `autovacuum`
  says. The least live span that does it is 2^31 = 2,147,483,648
  members.
- **19 has no member-space trigger.** `MultiXactOffset` is a `uint64`
  (`src/include/c.h`) and never wraps, and 19 removed both member
  branches above: the members branch of `GetNewMultiXactId` and
  `needs_offset_vacuum` in `SetMultiXactIdLimit` (`SetOldestOffset` only
  records the offset). With autovacuum off the postmaster starts a
  launcher only on `PMSIGNAL_START_AUTOVAC_LAUNCHER`, and every sender
  of it in 19 depends on ID age alone: `GetNewMultiXactId` past
  `multiVacLimit` (= oldest `datminmxid` + the multixact freeze age),
  `SetMultiXactIdLimit` on the same limit, and `varsup.c` on XID age.
  `MULTIXACT_MEMBER_LOW_THRESHOLD` (2,000,000,000) only changes which
  database a launcher that already runs picks (`autovacuum.c`,
  `multiForceLimit`). So on 19 a worker needs ID age first, which
  ADR-094's check refuses past half of either freeze age, and no session
  of the data role exists after the check to consume more.

The branch of the same condition taken when the oldest offset is unknown
needs an offsets page missing from disk, which only a hand on the data
directory makes; none exists in a locked pod (above).

### How much `/tmp` that takes

A live span of S members covers at least ceil(S / 1,636) pages of 8,192
bytes. Truncation removes whole segments only, behind the oldest live
member, so the files on disk hold at least the live span, except pages
still in the server's buffers, which are not written yet. The runner
starts the server with the default buffers (ADR-097 D2 sets only
`max_wal_size`): `NUM_MULTIXACTMEMBER_BUFFERS` = 16 in 15
(`src/include/access/multixact.h`), `multixact_member_buffers` = 32 in
17 and 18 (`guc_tables.c`). The slack is the larger, 32 x 8,192 =
262,144 bytes.

| Version | Least span | Pages | Files | Least `/tmp` |
|---|---|---|---|---|
| 15 to 18 | 2,147,483,648 | 1,312,643 | 10,753,171,456 | 10,752,909,312 |
| 19 | no member-space trigger (above) | | | |

ADR-094's "about 10.75 GB" is the first row's files. Everything else in
`/tmp` (the rest of the data directory, the WAL, the snapshot and the
copies) only makes the state harder to reach.

## Decision

### D1. The rule

`boneli-replica-toml`'s loader refuses, as `Config` at
`limits.run.tmp_bytes`, a configuration with a declared server
(`ServiceRun::Postgresql`) whose `[limits.run] tmp_bytes` is above
`MAX_SERVER_TMP_BYTES` = 9,663,676,416 bytes (9 GiB). The value at the
bound loads. The message names the value, the bound, that a declared
server keeps its data under `/tmp`, and this ADR.

### D2. The number

The least `/tmp` that reaches the threshold is 10,752,909,312 bytes, on
15 to 18. 9 GiB is 1,089,232,896 bytes (10.1 %) below it, a round value
an operator reads in a configuration. 10 GiB, the first value proposed,
would sit only 15,491,072 bytes (0.14 %) below it, a margin smaller than
what known limits 2 and 3 leave open: a derivation from the sources,
not a measurement, on default buffers and the default block size. A
value higher than 10,752,909,312 opens the window on 15 to 18; a much
lower one
(the shipped 1 GiB, say) only refuses replicas whose database needs more
`/tmp`, and none of the shipped ones does (Cal.diy and Documenso use
1 GiB in `[limits.run]`, a ninth of the bound; Twenty declares no
server).

### D3. Where and for whom

- **At load**, in `declared_servers`, next to the declared form's other
  rules (ADR-097 D1), before `agent_rules`: one rule for every origin,
  so an agent's configuration meets it ahead of the operator's
  `max_pod`. A declared server always opens locked pods in the gates,
  so a configuration that could never run a gate has no use; one rule
  at load replaces one per phase.
- **`[limits.run]` only.** The prepare pod has one container and starts
  no service (ADR-058), so Cal.diy's 5 GiB `[limits.prepare] tmp_bytes`
  stays.
- **The declared form only.** A free-form service is refused in every
  locked pod already (ADR-097 D3).
- **No bound on `memory_bytes`**, `workspace_bytes` or `shm_bytes`: the
  member files can only live in `/tmp` (Context), so such a bound would
  refuse big-memory replicas for nothing.

### D4. A new major version

The derivation covers PostgreSQL 15 to 18, and 19 has no member-space
trigger (Context); the format does not
restrict the server's major version (`bin` is a path, and
`boneli-data-postgres` refuses only versions below 15, ADR-052). A new
major version reopens this ADR: its `multixact.c` (member group layout,
whether member space can start a launcher with autovacuum off, the
threshold and how it forces a worker) and its default member buffers
are read again and the table above gets a row before a replica on it is
shipped. A trigger that needs less `/tmp` than the bound lowers the
bound in a new ADR.

### Relation to other ADRs

It closes ADR-094 known limit 5 and amends ADR-097 D1; those files keep
their text but for one pointer sentence each, in ADR-094 known limit 5
and ADR-097's "Relation to other ADRs".

## Known limits

1. **Derived, not measured.** No test writes 10 GB of members: a pod of
   that size takes more memory than CI's runners have, and the
   arithmetic test (`member_space_bound_derivation`) pins every
   constant instead.
2. **Default buffers.** The slack assumes the runner's server options
   (ADR-097 D2: `max_wal_size` only). A runner that ever sets
   `multixact_member_buffers` revisits D2; at the 1 GiB maximum
   (`SLRU_MAX_ALLOWED_BUFFERS`) the bound still holds, by 15,753,216 B
   (0.16 %).
3. **`BLCKSZ` 8192.** A server built with another block size changes the
   pages and the slack together; members per byte stay about the same
   (20 bytes per 4 members), so the files for a span barely move, but
   the table assumes the default and was not derived for another size.

## Consequences

- A replica configuration with a declared server and more than 9 GiB of
  `/tmp` per run pod container is refused at load, by the operator's
  check and by the env builder's trial alike; `docs/data-postgres.md`
  and `docs/env-builder.md` state it.
- ADR-094's last known way for code of the data role to run between the
  state check and the snapshot is closed: on PostgreSQL 15 to 18 by this
  bound, on 19 by ADR-094's age check, since 19 has no member-space
  trigger.
- A replica whose database needs more `/tmp` cannot run gates until a
  new derivation (D4) widens the bound.

## Alternatives considered

1. **Check the member space at runtime** (the size of
   `pg_multixact/members` after the data steps): the launcher is
   signalled while the members are written, so the BRIN function would
   already have run before any check of ours.
2. **10 GiB**, the bound first planned: 0.14 % below the 15 to 18
   figure, less margin than known limits 2 and 3 leave (D2).
3. **No bound for a 19 server**: it needs the version at load, which the
   format does not carry, so a new key to keep room no shipped replica
   needs.
4. **Bound `memory_bytes`**: wider than needed (D3).
