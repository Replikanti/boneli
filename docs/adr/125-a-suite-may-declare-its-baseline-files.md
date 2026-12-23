# ADR-125: A suite may declare the files of its baseline

- Status: proposed
- Date: 2026-12-23

#292. A test suite of a replica may be too long to run whole before and
after every fix. Its configuration may then list the files its baseline
runs. The first user is Twenty's integration suite, which needs
PostgreSQL, Redis and ClickHouse. This ADR is `proposed` while its
measurements run; the ones that are still open are listed under
"Accept when".

Numbers are marked **(m)** measured, with the run, **(d)** derived from
measured ones, or **(a)** assumed. "Run" is a GitHub Actions run of the
temporary workflow of this ADR's pull request; "arm64 / x86_64" are its
two hosted runners, `ubuntu-24.04-arm` and `ubuntu-latest`.

## Context

Twenty has 1,245 integration test files at the commit we pin (m, the
checkout). Upstream runs them in 24 shards, 7,621 s in all (m, upstream
run 48840981624). One process would need about 98 minutes for one baseline
(d), and a fix gate runs two. The suite boots the whole server against the
three databases, so a bug that shows only with a database cannot be
reproduced today.

## Decision

### D1. The declared part

A suite may name the files of its baseline, `baseline_files`. The same
files run before and after a fix and in every gate, so "previously green"
keeps its meaning. A single test and a single file may still be any file
of the suite. Where a result is shown, it says how many of the suite's
files ran. A fix that breaks a test outside the part passes: the operator
accepted that on 2026-12-23, on the condition that the pull request says
so.

The part's budget is 300 s of tests per baseline: the smallest round
budget with at least one file of each of the suite's 122 areas (d, from
upstream's published timings: 193 files). 150 s would lose 10 areas; 600 s
would add 57 files and 10 minutes per gate.

### D2. Redis and ClickHouse belong to the run, not to the pod

PostgreSQL stays the one declared, locked service (ADR-092). The suite's
own command starts Redis and ClickHouse on a new, empty directory and they
end with it, because every exec is PID 1 of its own PID namespace
(ADR-086). So no state passes from one run to the next and there is
nothing more to lock.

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
boots it once in jest's single worker. Whether that gives the same cases
as upstream's way is being measured.

### D4. ClickHouse needs a longer placement deadline

An artifact is written into the Prepare pod in chunks of 98,301 B, one
exec each, within `30 s + bytes / 1,048,576 B/s` (ADR-070 D4 and D5).
ClickHouse's x86_64 archive has 185,607,757 B: 1,889 chunks (d) and a
deadline of 207.0 s, so an append may take 0.110 s on average (d). On
x86_64 it took longer, and prepare failed.

| Run | Leg | Deadline | Appends | Mean per append | Slowest | Result |
|---|---|---|---|---|---|---|
| 51399115425 | x86_64 | 207.0 s | ClickHouse: 1,733 of 1,889 | 0.119 s (d) | 0.145 s | failed |
| 51399115425 | arm64 | 191.9 s (d) | both artifacts: 1,975 in 131.22 s | 0.066 s | 0.078 s | placed |

The cost is the exec, not the bytes. The first exec of a placement, which
only makes the folder and an empty file, took 0.115 s in the x86_64 pod
where an append took 0.114 s on average (m, run 51399115425: 226.81 s for
the 1,981 appends of both artifacts). Documenso's appends took 0.024 s on
x86_64 (m, 127 in 3.01 s, run 51361138159). Why an exec costs four times
more in Twenty's Prepare pod was not measured.

Proposal for the pull request that ships Twenty's suite:

- The placement gets its own slowest accepted rate, **262,144 B/s**, apart
  from the fetch's 1,048,576 B/s. ClickHouse then has 738.0 s on x86_64
  (d): 0.391 s per append, 3.3 times the worst mean above and 2.7 times
  the slowest single append seen. 524,288 B/s would give 384.0 s, 1.7
  times the 226 s the worst mean needs (d): too little for a shared
  runner. A lower rate only delays the failure of
  a placement that hangs: at most 1,054 s for the 268,435,456 B a
  configuration may hold (d), against 286 s today.
- The fetch keeps its rate. It is bounded by a server's behaviour, not by
  the pod's, and nothing here was near its limit.

An option beside it, not a condition: several chunks per exec. One
argument is bound to 131,072 B, but an exec may carry several. Eight per
exec would be 237 execs instead of 1,889 (d) and about 28 s instead of
226 s at 0.119 s each, if the cost stays with the exec (a). It would save
about 3.3 minutes per x86_64 prepare, and it would fit today's deadline
too. It changes the placement's shell line and its proofs in ADR-070, and
whether the sandbox carries an exec of about 1 MiB of arguments was not
tried, so it needs its own measurement. The longer deadline does not.

Rejected: a larger `connection` allowance, which would also lengthen every
hop of the fetch; a deadline per chunk, which lets a placement take
1,889 times that long; and giving the file to the pod as a mount, which
changes the sandbox port for the sake of one replica.

## Consequences

- A configuration can hold a suite that is too long for a gate, at the
  price that a test outside the part is not compared.
- Every integration run starts two servers and boots the application.
- The placement deadline of every artifact becomes longer: Documenso's
  x86_64 file gets 77.3 s instead of 41.8 s (d). It took 3.1 s (m).

## Alternatives considered

- **Rotating or hashed shards.** Two gates of one fix would run different
  files, and all shards would have to be proven green anyway.
- **The whole suite in every gate.** 3.4 to 3.5 hours more per fix (d).
- **Single tests only, no part.** A fix that breaks the server's database
  behaviour would pass. It stays as the fallback, with five files.
- **The reproduction test's folder as the part.** The agent picks that
  path, so the agent would pick what the gate checks.
- **Naming the files that do not run.** The format allows 5 excluded files
  per architecture; more than 1,000 would be needed.
- **Redis and ClickHouse as services of the pod.** Each needs a lock, a
  wipe before every run, and memory beside the lint.

## Accept when

- The whole suite ran once in the pod on both legs, so that the files that
  are green there, their times and the pod's memory are known.
- The lint's peak beside the idle PostgreSQL fits the pod.
- The PostgreSQL 18 image passes the server lock's and the data adapter's
  tests; ADR-092 vetted 15 and 17.
- It is known how many of upstream's failed runs the part would have
  caught.
- 60 baselines of the final part are green over both legs. With 0 red ones
  in 60, the chance of a red baseline is below 4.9 % at 95 % confidence
  (d, `1 - 0.05^(1/60)`); 10 would only show 26 %. A red baseline blocks a
  good fix.
- The fix gate's time on Twenty is measured with the part.
