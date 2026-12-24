# ADR-125: A suite may declare the files of its baseline

- Status: proposed
- Date: 2026-12-23

#292. A test suite of a replica may be too long to run whole before and
after every fix. Its configuration may then list the files its baseline
runs. The first user is Twenty's integration suite, which needs
PostgreSQL, Redis and ClickHouse. This ADR is `proposed` until the pull
request that ships that suite has measured the fix gate with it ("Accept
when").

Numbers are marked **(m)** measured, with the run, **(d)** derived from
measured ones, or **(a)** assumed. "Run" is a GitHub Actions run of the
temporary workflow of this ADR's pull request; "arm64 / x86_64" are its
two hosted runners, `ubuntu-24.04-arm` and `ubuntu-latest` (4 CPUs, 16 GB
each). Every run measured in the pod type a gate uses, `Verify`, with the
configuration `fixtures/replica-twenty-integration.toml` of
`boneli-acceptance`.

## Context

Twenty has 1,245 integration test files at the commit we pin (m, the
checkout). Upstream runs them in 24 shards, 7,621 s in all (m, upstream
run 48840981624). In the pod its 1,225 files outside Twenty's Enterprise
licence and the 20 inside it took 5,879 s / 5,664 s in jest's worker with a
cold transform cache, over 8 pods per leg (m, runs 51429745587 and
51441523561). One process would need about 93 minutes for one baseline (d:
the files' own 5,527 s and one start), and a fix gate runs two. The suite
boots the whole server against the three databases, so a bug that shows
only with a database cannot be reproduced today.

## Decision

### D1. The declared part

A suite may name the files of its baseline, `baseline_files`. The same
files run before and after a fix and in every gate, so "previously green"
keeps its meaning. A single test and a single file may still be any file
of the suite. Where a result is shown, it says how many of the suite's
files ran. A fix that breaks a test outside the part passes: the operator
accepted that on 2026-12-23, on the condition that the pull request says
so.

**Which files.** A file may be listed when it is outside the Enterprise
licence and was green on both legs in every run, with the same cases in
each. Then the shortest file of every area comes first, the second
shortest of every area next, and so on until the budget is full. A file's
time is the slower leg's with a cold cache, which is what a gate's pod
has. An area is a folder of `test/integration`, and below the `suites` of
`graphql` and `metadata` a folder there; the files that lie loose in those
two are one area per suite. `tests/replica/twenty_part.rs` does it from the
logs, so the same logs give the same part. 8 of the 128 areas have no
eligible file.

**The budget is 300 s of tests per baseline.** It is the smallest round
budget with a file of every area that has an eligible one (d, from the 16
measured shards):

| Budget | Files | Areas |
|---|---|---|
| 150 s | 112 | 112 of 120 |
| **300 s** | **188** | **120 of 120** |
| 600 s | 264 | 120 of 120 |

One shortest file per area takes 211.5 s, so a smaller part than that
leaves areas out. 600 s would add 76 files, no area, and 10 minutes per
gate. The 188 files are in `fixtures/twenty-integration-part.txt`: 298.4 s
by the slower leg.

**It is stable.** 60 baselines of the part in 20 `Verify` pods, 30 per
leg, had no red one: each passed the same 761 cases, skipped 9, and had a
passed case in all 188 files (m, run 51451840397). This matters because a
red baseline blocks a good fix.

**It is stable only with a longer grace at the end of the run.** The
measurement ran with a changed guard: the worker that holds the
application had 10 s to close it and end, where jest force-exits it after
500 ms and the shipped guard then fails the run (ADR-077 D4). In 28 of the
60 baselines jest's 500 ms ran out: 22 of 30 on x86_64 and 6 of 30 on
arm64 (m, run 51451840397, jest's own notice of a forced exit). With the
shipped guard those 28 would be red (d). None needed the 10 s: the slowest
worker ended after 667 ms / 584 ms on x86_64 / arm64 (m). A worker that is
still there after the 10 s fails the run, as today.

**The measured setup lost the check for late rejections.** ADR-077 D4
fails a run whose test leaves a rejection that fires within 500 ms after
the end. Here the test environment closed the application on jest's end
message and then called `process.exit(0)`, so a rejection due after the
close never fired and the run stayed green. The close took 50 to 138 ms (m,
36 ends in runs 51425355819, 51429745587 and 51441523561; the 60 baselines
did not print it). So the 60 green baselines do not show that the part
leaves no such rejection.

**Part 3 of #292 is therefore a precondition for an integration baseline,
not an improvement of it, and it has two halves.** The guard gives the
worker 10 s. And after the close the environment lets the worker end by
itself; if something keeps it alive, it waits 500 ms more, the time
ADR-077 D4 gives a late rejection today, and only then exits. A shorter
wait would check less than the unit suite's. The 10 s are those the guard
already gives a restart for memory. 1 s would not do: the slowest worker
above and the wait make 1.2 s (d). The part has not run with the wait, so
part 4 has to confirm that it stays green with it.

How far 0 red ones in 60 carries depends on what counts as independent (d,
`1 - 0.05^(1/n)`, 95 % confidence; a gate runs two baselines,
`1 - (1 - p)^2`):

| Independent are | n | One baseline is red in less than | One of a gate's two |
|---|---|---|---|
| all baselines | 60 | 4.9 % | 9.5 % |
| the baselines of one leg | 30 | 9.5 % | 18 % |
| the runners, 6 baselines each | 10 | 26 % | 45 % |

The first row assumes 60 independent runs, and they are not: they come
from 10 runners, and what differs between them clusters. The forced exits
above were 6, 6, 4, 0 and 6 per runner on x86_64 and 3, 0, 2, 0 and 1 on
arm64. So this run excludes a baseline that is often red, not one that is
red on one runner in ten.

**Its time.** A whole baseline took 219.8-369.9 s / 254.3-389.9 s, the
start of the servers and the application included. Without that start the
files took 199.1-318.9 s / 242.8-334.2 s (d, the first baseline of each of
the 10 jobs): the budget bounds the measured choice, and a slow runner goes
11 % over it.

**What the part does not see.** The query: the 200 newest runs of
upstream's workflow "CI Server" (`ci-server.yaml`) with the conclusion
`failure`, created up to 2026-12-23 20:00 UTC, of every event and branch
(all are pull requests, from 2026-12-15 on), read on 2026-12-24. A failed
file is a path in a `FAIL` line of the log of a failed job whose name
holds "integration", in the run's last attempt. A run that upstream
repeats later can leave the list.

94 of the 200 had such a job and 84 named a failed file (m). In 13 of the
84 the part holds at least one of them, 15 % (95 % interval 8 to 25 %, d).
That is no better than chance, 188 of 1,245 being 15 %. By number of
failed files: 6 of the 70 runs with one and 7 of the 14 with several. 10
of the 84 name only files that the pinned commit does not have. So a green
part means that the server still boots, migrates and answers in those 120
areas, not that the suite is green, and the sentence in the pull request
is needed.

**Where it applies.** Everything that runs a baseline runs the part:

| Place | Effect |
|---|---|
| Fix gate, the two pods with a baseline | both suites; "previously green" compares the unit cases as today and the part's cases, by the same rules |
| Fix gate, its other pods | no baseline; the open gains the database, and a run of an integration reproduction boots the application |
| The fix's probe pods and the code checks | PostgreSQL starts; no data steps, no Redis, no ClickHouse |
| Reproduction gate | no baseline; the open and the runs cost the same as above |
| Base check of `boneli debug` (ADR-114), case build, bench | one or two baselines each, with the same added time per baseline |
| Environment builder | none: a configuration that an agent wrote may not declare `baseline_files`, because it could shrink its own baseline with it |
| `replica-acceptance.yml` | new matrix entries for the suite |

### D2. Redis and ClickHouse belong to the run, not to the pod

PostgreSQL stays the one declared, locked service (ADR-092). The suite's
own command starts Redis and ClickHouse on a new, empty directory and they
end with it, because every exec is PID 1 of its own PID namespace
(ADR-086). The open's data step starts both the same way, and they end
with that exec too. So no state of these two servers passes from one run to the
next. Other state does, as today: `/tmp` and `/dev/shm` are not emptied
between the runs of a pod (ADR-086 D1), and jest's transform cache lies in
`/tmp`, so a pod's second run has a warm one.

**ADR-092 D5 does not cover them.** It asks for an own lock and an ADR
before a replica gets another service. It counts `[[service]]` entries,
and its reason is that a server the lock does not close "would stay
unlocked for the pod's life", so a fix's setup could use it to reach the
gate's later runs. A server the run starts is no such entry and is gone
when the run ends, and the next run removes its directory and starts on a
new one. It runs in the application's container as the application's user,
so it gives the fix's code no right that the run does not have already.
PostgreSQL stays in its own container and locked. D5 stays in force for a
`[[service]]`: Redis or ClickHouse as one would need the lock.

Measured in a `Verify` pod as uid 999 (m, run 51387711348, green on both
legs), arm64 / x86_64:

| What | Value |
|---|---|
| Both servers up | 122-124 ms / 281-289 ms |
| Redis alone up | 19 ms / 26 ms |
| Unreclaimable memory, both idle | at most 92.9 MB / 91.4 MB |
| The same after one million rows and a merge | 137.5 MB / 187.7 MB |
| Refused system calls | `io_uring_setup` (EPERM) and `clone3` (ENOSYS); both servers run without them |

A second run sees no key, function, database or process of the first. A
taken port, a server that cannot start and one that dies during the run
make the run fail.

### D3. The server under test runs in jest's worker

ADR-077 D4 keeps test files out of the process that writes the report.
Upstream boots its server in that process. Here a test environment of ours
boots it once in jest's single worker, and the results are the same (m,
the whole suite, both legs, runs 51429745587 and 51441523561):

| Way | Files reported | Green | Cases passed / failed / skipped | Time in the files |
|---|---|---|---|---|
| worker, cold cache | 1,228 | 1,195 | 7,794 / 139 / 35 | 5,527 s / 5,339 s |
| worker, warm cache | 1,228 | 1,195 | 7,794 / 139 / 35 | 5,492 s / 5,241 s |
| in band, cold cache | 1,228 | 1,195 | 7,794 / 139 / 35 | 5,638 s / 5,526 s |

The counts are the same on both legs, and each of the 1,225 files outside
the Enterprise licence had the same cases in all six runs. 1,175 of them
are green. The other 50 are the same on both legs: 31 fail, 17 are not
reported (upstream's configuration leaves them out without billing or
belongs to another one) and 2 have no passed case. No file was green on
one leg only.

The application was up after 25.3-46.9 s / 30.9-43.2 s with a cold cache
and 6.5-15.2 s / 7.9-12.3 s with a warm one. Jest's largest heap was
4,351 MB / 4,424 MB.

### D4. All three servers fit the pod

The run pods keep 14 GiB. An unreclaimable peak may reach 10,737,418,240 B
there (ADR-102, the limit over 1.4).

Every row was measured without a unit baseline before it. A gate's pod
runs the unit suite first, whose cache stays in `/tmp`, which is memory,
so its peaks can be higher. That was not measured; the gate's own
measurement ("Accept when") runs both suites in that order.

| What | arm64 | x86_64 | Run |
|---|---|---|---|
| Whole suite in 8 pods, unreclaimable, worst of 24 runs | 8,864,624,640 B | 8,672,702,464 B | 51429745587, 51441523561 |
| The same pods' `memory.peak`, worst of 8 | 8,978,317,312 B | 8,795,271,168 B | the same |
| The part, unreclaimable, worst of 30 runs | 7,450,968,064 B | 7,454,011,392 B | 51451840397 |
| Lint beside idle PostgreSQL 18, worst of 3 | 9,962,508,288 B | 9,174,937,600 B | 51429745587 |
| Typecheck beside it, worst of 3 | 8,500,043,776 B | 8,793,763,840 B | 51429745587 |

So ClickHouse stays, and PostgreSQL may start before the checks as it does
today. Redis and ClickHouse never run beside the lint.

**The run pods' disks were larger than the shipped ones.** The measurement
raised two limits of the run pods:

- `workspace_bytes` from 1 to 2 GiB. After an open, `/workspace` held
  998,532 to 1,006,100 KiB (m, 42 opens in runs 51425355819,
  51429745587, 51441523561 and 51451840397), 95 to 96 % of the shipped
  1 GiB, which leaves a run less than 50 MiB. The pull request that ships
  the suite has to raise it too.
- `tmp_bytes` from 1 to 4 GiB, **assumed**. `/tmp` was read only after an
  open, when it is empty, never during or after a run, so whether the
  shipped 1 GiB would do is not known.

Both are memory, so what the runs wrote there is in the peaks above.

The sealed workspace takes 3,371,130,880 B of the Prepare pod's
4,294,967,296 B, 78 % (m, x86_64, run 51441523561), so that limit stays
too; the plan would have raised it above 90 %.

The runs of one of the 8 shards wrote 4.7 MB to stdout, over the 4 MiB the
first configuration allowed, so the measurement of whole shards takes the
format's largest `output_bytes`. The part writes 1.4 MB (m).

PostgreSQL 18 passes `replica::server_lock` and `replica::server_state`
(run 51441523561) and the data adapter's five tests, the dump of 1 GiB
among them (run 51429745587), on both legs. ADR-092 had vetted 15 and 17.

### D5. ClickHouse needs a longer placement deadline

An artifact is written into the Prepare pod in chunks of 98,301 B, one
exec each, within `30 s + bytes / 1,048,576 B/s` (ADR-070 D4 and D5).
ClickHouse's x86_64 archive has 185,607,757 B: 1,889 chunks (d) and a
deadline of 207.0 s, so an append may take 0.110 s on average (d). On
x86_64 it took longer, and prepare failed.

| Run | Leg | Deadline | Appends | Mean per append | Slowest | Result |
|---|---|---|---|---|---|---|
| 51399115425 | x86_64 | 207.0 s | ClickHouse: 1,733 of 1,889 | 0.119 s (d) | 0.145 s | failed |
| 51399115425 | arm64 | 191.9 s (d) | both artifacts: 1,975 in 131.22 s | 0.066 s | 0.078 s | placed |
| the four later ones | x86_64 | 738.0 s | both: 2,137 in 94.02-270.12 s, 16 pods | 0.044-0.126 s (d) | 0.180 s | placed |
| the four later ones | arm64 | 677.6 s (d) | both: 1,975 in 73.19-146.46 s, 16 pods | 0.037-0.074 s (d) | 0.144 s | placed |

The later runs (51425355819, 51429745587, 51441523561 and 51451840397)
measured with the longer deadline proposed below. At the worst of their
means ClickHouse alone needs 238.8 s on x86_64 (d), so today's 207.0 s
fails on a slow runner and holds on a fast one.

The cost is the exec, not the bytes. The first exec of a placement, which
only makes the folder and an empty file, took 0.115 s in the x86_64 pod
where an append took 0.114 s on average (m, run 51399115425: 226.81 s for
the 1,981 appends of both artifacts). Documenso's appends took 0.024 s on
x86_64 (m, 127 in 3.01 s, run 51361138159). Why an exec costs four times
more in Twenty's Prepare pod was not measured.

Proposal for the pull request that ships Twenty's suite, derived and
assumed as marked, not measured against each other:

- The placement gets its own slowest accepted rate, **262,144 B/s**, apart
  from the fetch's 1,048,576 B/s. ClickHouse then has 738.0 s on x86_64
  (d): 0.391 s per append, 3.1 times the worst mean above and 2.2 times
  the slowest single append seen. 524,288 B/s would give 384.0 s, 1.6
  times the 238.8 s the worst mean needs (d): too little for a shared
  runner. A lower rate only delays the failure of a placement that
  hangs: at most 1,054 s for the 268,435,456 B a
  configuration may hold (d), against 286 s today.
- The fetch keeps its rate. It is bounded by a server's behaviour, not by
  the pod's, and nothing here was near its limit.

An option beside it, not a condition: several chunks per exec. One
argument is bound to 131,072 B, but an exec may carry several. Eight per
exec would be 237 execs instead of 1,889 (d) and about 30 s instead of
239 s at 0.126 s each, if the cost stays with the exec (a). It would save
up to 3.5 minutes per x86_64 prepare, and it would fit today's deadline
too. It changes the placement's shell line and its proofs in ADR-070, and
whether the sandbox carries an exec of about 1 MiB of arguments was not
tried, so it needs its own measurement. The longer deadline does not.

Rejected: a larger `connection` allowance, which would also lengthen every
hop of the fetch; a deadline per chunk, which lets a placement take
1,889 times that long; and giving the file to the pod as a mount, which
changes the sandbox port for the sake of one replica.

### D6. What it costs a fix gate

A gate of a fix whose reproduction is a unit test opens 5 or 6 pods more
slowly and runs the part on two of them. One whose reproduction is an
integration test also runs that file 6 to 8 times.

| Piece | arm64 | x86_64 | Origin |
|---|---|---|---|
| Added to each open: PostgreSQL, the server's build, reset and seed | 43.2-85.6 s | 52.1-91.0 s | (m) sums of the steps of 18 opens per leg |
| One baseline of the part | 219.8-369.9 s | 254.3-389.9 s | (m) run 51451840397 |
| Start of a run before its files, cold cache | 28.8-52.0 s | 34.9-48.6 s | (m) 8 runs per leg |
| **Added, unit reproduction** | 10.9-20.9 min | 12.8-22.1 min | (d) 5-6 opens, 2 baselines |
| **Added, integration reproduction** | 14.1-29.8 min | 16.6-30.6 min | (d) and 6-8 runs of one file of 3-15 s (a) |

Twenty's gate takes 15.0 to 37.7 minutes today (ADR-102), so it would take
about 26 to 60 minutes, and 29 to 68 with an integration reproduction (d).
The plan had derived 17 to 24 and 22 to 38 added minutes from upstream's
times. The lower ends are 35 % and 36 % less than that and the upper ones
7 % and 19 % less: on a fast runner a baseline took 220 to 254 s where the
plan had 350 s, and an open added less than assumed. The real gate is
measured by the pull request that ships the suite.

## Consequences

- A configuration can hold a suite that is too long for a gate, at the
  price that a test outside the part is not compared.
- Every integration run starts two servers and boots the application.
- The guard's longer grace and the 500 ms wait before the worker's exit
  (D1) have to ship before a suite with a part.
- The list belongs to one commit of Twenty. A new pin needs the whole
  suite and the 60 baselines again.
- The placement deadline of every artifact becomes longer: Documenso's
  x86_64 file gets 77.3 s instead of 41.8 s (d). It took 3.1 s (m).

## Alternatives considered

- **Rotating or hashed shards.** Two gates of one fix would run different
  files, and all shards would have to be proven green anyway.
- **The whole suite in every gate.** 3.1 to 3.2 hours more per fix (d).
- **Single tests only, no part.** A fix that breaks the server's database
  behaviour would pass. It stays as the fallback, with five files.
- **The reproduction test's folder as the part.** The agent picks that
  path, so the agent would pick what the gate checks.
- **Naming the files that do not run.** The format allows 5 excluded files
  per architecture; more than 1,000 would be needed.
- **Redis and ClickHouse as services of the pod.** Each needs a lock
  (ADR-092 D5), a wipe before every run, and memory beside the lint.
- **Rust for the helpers in the pod.** The jest configuration, the test
  environment, the order of the files, the reporter and the preload are
  modules that jest or Node.js loads into its own process, so they are
  JavaScript. The wrapper that starts the servers could be a Rust binary.
  It would have to be built and released for both architectures and
  fetched by hash as an artifact, to do what the image's `sh` and `node`
  do from a text that stays readable in the configuration. What runs
  outside the pod, the choice of the files among it, is Rust.

## Record

The measurement ran in the temporary workflow `twenty-integration-measure`
of pull request #450, whose last commit deletes it. The test,
`replica::twenty_integration_measure`, stays and runs by hand.

| Run | What |
|---|---|
| 51387711348 | Redis and ClickHouse in a `Verify` pod |
| 51399115425 | why files failed; the placement's time |
| 51425355819 | a few files, one file and one case, all ways of running |
| 51429745587 | the whole suite, shards 1 to 7 of 8; the lint; the data adapter on PostgreSQL 18 |
| 51441523561 | shard 0; `server_lock` and `server_state` on PostgreSQL 18 |
| 51451840397 | 60 baselines of the part |

The logs of runs 51392217259 and 51405940851 were deleted, because they
held a shortened title of one of Twenty's tests. No number here comes from
them. Since then an error in this measurement prints its kind, its length
and counts of known phrases, and none of its words.

## Accept when

The measurements are done (Record). What is left: the guard's longer grace
and the 500 ms wait before the worker's exit are shipped (D1), and the pull
request that ships the suite has confirmed that the part stays green with
that wait and has measured the fix gate's time and memory on Twenty with
the part.
