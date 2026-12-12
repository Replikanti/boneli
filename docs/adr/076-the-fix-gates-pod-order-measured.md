# ADR-076: The fix gate's pod order, measured

- Status: accepted
- Date: 2026-12-11

#285. ADR-074 D2 left a known limit: the fix gate opens its pods in a
fixed order, B, T, F, T2, F2, so T and T2 always open right after a pod
that ran the full baseline (B, F), and F and F2 always right after a pod
that ran one test file (T, T2). If a test's outcome depends on host
state the previous pod left behind (writeback after a large run, the page
cache, CPU heat or frequency), the schedule itself makes the pattern
fail, pass, fail, pass, and a fix that changes nothing passes every time.
ADR-074's 6.25 % bound assumes pods are independent, so it does not cover
this. Review run 1 of #283 found it by reasoning; nothing measured it.

This ADR is the measurement's pre-registration: the probe, the chain,
the statistic, the decision rule, the sample size and the remedies are
fixed here before any run. It is accepted with the run's tables, or the
run sends it back (Accept when). The full run found no hit in any cell,
with the control detected on both legs, so the order stays (Record).

## Context

The real intermittent tests of a replica cannot show a shift at any
feasible sample: Cal.diy's are too rare (#259: 1 red baseline in 129;
#248: at most 1 run in about 4,097). A sampled false-pass rate of whole
no-op fix gates was priced out in ADR-074 D5 (about 563 gates per arm and
leg). What the limit needs is narrower: does a pod that ran the full
baseline shift the outcome of a timing-sensitive test in the next pod,
compared with a pod that follows a one-file pod? That can be measured
with a test made to sit at the edge of its own threshold, in pods
opened in the gate's positions.

## Decision

### D1. The probe

One test file per replica, added to the base as an agent's reproduction
test is (`tests/pod_order/probe.rs`): Cal.diy
`packages/boneli-probe/pod-order.test.ts`, routed to the `unit` suite
(its default `include` takes every directory, as the probe of ADR-071
shows), and the fixture's `test/pod-order.test.js`. Both are plain
JavaScript at module top level, so vitest and Node's runner both measure
inside `Replica::test`, in µs from `process.hrtime.bigint()`. Four
components, each a host mechanism a previous pod could leave changed:

- `cpu`: 2^24 rounds of xorshift32 (13, 17, 5) from Marsaglia's seed,
  the result checked against the value Rust computes (a wrong result
  throws, so the run is void, not a fast pass). CPU frequency, heat and
  contention. 2^24 rounds took 51-56 ms in most runs on the dev host
  (x86_64, the smoke run of D4; up to 83 ms): four orders of magnitude above the clock's
  resolution, and short next to a `File` run's start-up (0.6 s on the
  fixture).
- `timer`: 20 × `Atomics.wait` of 5 ms, less the 100 ms asked for: the
  wake-up latency, which a busy or throttled host lengthens. 20 waits
  sum it over enough wake-ups to measure (1.8-4.3 ms on the dev host
  without the control's burner)
  without adding more than 0.1 s to a run.
- `read`: every regular file under one directory of the sealed or image
  layers, read whole, the byte count checked above 0: Cal.diy
  `node_modules/typescript/lib` (sealed), the fixture npm's own
  directory in `node:22` (image). The page cache and writeback a large
  run leaves. 52-84 ms for the fixture's directory on the dev host.
- `spawn`: 4 × `spawnSync(process.execPath, ['-e', ''])`: process
  creation and Node's start-up, which the baseline's hundreds of
  workers exercise. 150-195 ms on the dev host.

Each component is one case named `pod-order <component> <value> us le
<threshold|none>`, ASCII and without ` > `, so the value reaches the
report whether the case passes or fails. The case asserts `value <=
threshold` (`toBeLessThanOrEqual`, `assert.ok`); without a threshold it
passes. The thresholds come from `pod-order.thresholds.json` beside the
probe, which the harness plants with `Replica::plant` right after each
probe pod's `open`. The probe's work is 0.3-0.4 s per run on the dev
host.

A report is read as exactly the four component cases of the probe file,
once each (Node's reporter names no file, ADR-058 D6; the `File`
selection ran the probe alone): `Passed` is a pass, `Failed` where every
failure ended on an assertion (`outcome::failure_ended`, ADR-065 D6) a
fail; anything else, or any other shape, voids the run. A threshold in a
name that is not the one planted voids it too, and a pass above its
threshold or a fail at or below it fails the summary (`inconsistent`).

**The threshold.** Per shard and component, cycle i ≥ W gets the lower
middle value of the first runs of every probe pod of cycles 0..i−1; both
probe pods of a cycle get the same file. With i cycles of two probe pods
behind it, that is the i-th smallest of 2i values, which a new value
from the same distribution falls at or below with probability i/(2i +
1): 4/9 at the first measured cycle with W = 4, and towards 1/2 after.
So each position fails near q = 1/2, where McNemar's test has the most
discordant pairs and ADR-074 D2's bounds peak. W = 4 because the warm-up
costs cycles without an outcome (4 of 28 per Cal.diy shard, 14 %), and
at W = 1 the first threshold would make q = 1/3. Drift over a shard
moves both positions alike, and the comparison is within one cycle. The
warm-up cycles' values count only in the continuous statistics.

### D2. The chain

One live pod at a time, as in the gate; a cycle is:

- **B**: a fresh `Git::snapshot` of the base, `open`, the baseline as
  `verify-baseline`, each excluded file as `verify-excluded-<i>`,
  `close`: pod B of `fix.rs` exactly;
- **Q1, Q2**: a fresh snapshot of the base with the probe, `open`, the
  plant, the probe file twice (`verify-file`, `verify-file-again`),
  `close`: pod T's shape.

Q1's predecessor ran the full baseline last, as T's (B) and T2's (F,
whose last run is its baseline); Q2's predecessor ran one file, as F's
(T) and F2's (T2). Q2 also opens one pod later than Q1, which is the
gate's alignment, so a slow decay counts too. Q1 and Q2 use the same
tree, which is what a no-op fix gives. The primary observation is each
probe pod's first run (the position of R and A); second runs are
reported. Between pods the harness does only the snapshot the gate
takes.

Cal.diy runs as shipped in `replicas/cal-diy.toml` (one excluded file on
both legs, ADR-071); the fixture uses the gate test's configuration (one
excluded file). Both without code checks (#233 part 1, #284): every pod
opens through `Replica::open`. A run of #233 part 2 measures again on
Cal.diy with its checks (a note on #233).

Every run attempt is one TSV row (cell, shard, cycle, pod, run, start,
status and void reason, snapshot, open and test times, the four
components, and host signals at the pod's open and close: Dirty,
Writeback, Cached and MemAvailable from `/proc/meminfo`, the PSI `some`
totals of cpu, io and memory, steal and iowait from `/proc/stat`, load1
and the mean `scaling_cur_freq`, `-` where the host has none). A pod
whose open, plant or test fails with a port error writes a void row for
each run it did not complete, so the rows of a shard are exactly cycles ×
(2K + 1 + n); a failed close panics, because one live pod at a time
could no longer be shown.

### D3. The statistic and the rule

Per cell (replica × leg) and per component, over the measured cycles
that count: b = cycles where Q1 fails and Q2 passes, c = the reverse.
The test is the exact one-sided McNemar test, P(X ≥ b) for X ~ Bin(b +
c, 1/2), in the direction b > c only: only T failing while F passes lets
a no-op fix through, and the reverse (c > b) refuses real fixes more
often, which fails closed and is reported, not acted on. Holm's step-down
procedure runs over the four components at α = 0.05 (bounds 0.0125,
0.01667, 0.025, 0.05, inclusive, ties in component order).

- **Hit**: any component rejected with b > c in any cell.
- **Shift found**: a hit that the K = 3 run (D5) replicates: the same
  component in the same cell, b > c, one-sided p ≤ 0.05.
- **Q2 against Q3** (the K = 3 run): Holm over the four components in
  each direction, each its own family at α = 0.05; "no Holm hit in
  either direction" (D5) means neither family rejects.
- **Descriptive only**: exact sign tests (ties dropped) of Q1 against Q2
  on the components' values and on the harness-side `open_ms` and the
  first run's `test_ms`, the second-run table, the host signals by
  position and the voids by position.

A cycle with a void row drops out of both arms and is counted by
position. A cell is refused when 50 × void cycles > measured cycles: a
void cycle could have been a discordant one, so 2 % of voids moves b/n
by at most 0.02, a fifth of the fixture's detectable δ (D4) and a tenth
of Cal.diy's; more would let a cause that also makes pods fail to open
hide behind its voids. A missing or short shard, an inconsistent
outcome, a threshold that is not the running median's (the summary
recomputes it from the rows) or a malformed row fails the summary.

**The design.** A verdict is given only on D4's design: with K = 2
every one of the four cells (Cal.diy and the fixture, both legs), each
with exactly its measured cycles (120, 480) and every shard with W = 4
warm-up cycles; with K = 3 the cells that hit, each at its size. A
summary with fewer cells, other sizes, another warm-up or a cell outside
the design fails and gives none. A shard is run again only when its
measure job failed or the summary named it missing or short, never a
complete one, so no shard is replaced after its b and c were seen; the
summary prints b and c per shard, and the record lists every run id,
the replaced runs included.

**The control.** `pod_order::fixture_control` runs 44 cycles (4 + 40)
on the fixture with one spinning thread per CPU the process may use from
just before Q1's snapshot until just after its close, a planted host
cause as ADR-074's flag file is a planted pod cause. The summary fails
unless the control shows a Holm hit with b > c on `cpu`, `timer` or
`spawn`. `read` is left out of the rule although the burner moves it
(every control run below hit it, 25/1 on the dev host, 39/0 and 38/0 on
the CI legs): `read` is there for the page cache, a cause the burner
does not plant, and a hit on it shows only that file reads also run on
a contended CPU. Leaving it out keeps the rule as strict or stricter.
With c = 0 that takes b ≥ 7
of 40 (2^−7 = 0.0078 ≤ 0.0125). On the dev host (x86_64, 3 CPUs of its
`heavy.slice`, one run of 44 cycles) the control hit `cpu` (b 23, c 0),
`read` (25, 1) and `spawn` (29, 0), and `timer` went the other way (7,
18, no hit): a busy host keeps its CPUs out of deep idle states, so a
wake-up comes sooner. That run is the harness's check, not evidence for
D5. A silence
from the harness counts only after it has shown it can see a cause; the
control runs in every dispatch, so each run shows it on its own runners.

### D4. The sample size

n = [z_α √ψ + z_β √(ψ − δ²)]² / δ² for McNemar's test, with δ = p_b −
p_c, ψ = p_b + p_c = 0.5 at q = 1/2 and no correlation within a cycle
(correlation lowers ψ and raises the power), z_α = 2.2414 (one-sided
0.0125, Holm's first step) and z_β = 0.8416 (80 % power):

- Cal.diy, δ = 0.20: (1.5849 + 0.8416 × 0.6782)² / 0.04 = 116.2, so
  **120 measured cycles per leg** (power 81.4 % by the approximation,
  79.2 % exact), 5 shards × 28 cycles (4 warm-up + 24);
- the fixture, δ = 0.10: (1.5849 + 0.8416 × 0.7000)² / 0.01 = 472.6, so
  **480 per leg** (power 80.7 % by the approximation, 79.1 % exact), one
  shard of 484.

The exact powers sum, over the number of discordant cycles m ~ Bin(n,
ψ), the chance that b ~ Bin(m, p_b/ψ) reaches the exact test's critical
value at 0.0125; the discrete test is conservative, so they sit below
the approximation. 80 % was the target, not a bound; n stays.

What δ means for the gate: a no-op fix passes one (T, F) pair at p_b =
(ψ + δ)/2, and the gate's two pairs, taken as independent as ADR-074
D2's pod-wide row takes them, at p_b²: 1/16 = 6.25 % at δ = 0, 0.30² =
9.0 % at δ = 0.10 and 0.35² = 12.25 % at δ = 0.20. So Cal.diy detects a
carry-over that doubles ADR-074's bound with about 80 % power, and the
fixture one that raises it by half. The fixture's cycle is about 40
times cheaper, which is why it carries the finer δ; but its pod B runs a
baseline of 0.1-0.3 s (this ADR's pull request's smoke run and the dev
host), so the fixture tests the
order of short pods only, and a carry-over from a heavy baseline (the
page cache, writeback, heat after minutes of work) is Cal.diy's cell to
find. Cal.diy at δ = 0.14 needs
240 cycles, 10 shards per leg; the operator chose 120 at STOP 1.

If nothing is found, the resolution at δ̂ = 0 is δ_U = 1.645 √(0.5/n):
0.106 on Cal.diy and 0.053 on the fixture, gate bounds of about 9.2 % and
7.6 %. These are predictions; the summary prints the one-sided 95 %
Wilson upper bound of b/n per component and its square, and the record
takes those. The replication run's power (one-sided 0.05, n = 120, δ =
0.20) is 93.5 % by the approximation and 92.1 % exact, so finding a
shift has about 0.792 × 0.921 ≈ 0.73 power in all. Up to 4 cells give up to 1 − 0.95⁴ ≈ 18.5 % chance of a spurious
hit, which is why no product change follows a hit that does not
replicate.

**Where.** GitHub-hosted runners (`ubuntu-latest`, `ubuntu-24.04-arm`)
through `pod-order.yml`. The dev host is not evidence: it has no arm64,
Cal.diy needs about 14 GB (its `heavy.slice` holds 12 GB), its 3-CPU pod
took 573-655 s for the unit suite (ADR-058 D10), and other sessions'
load voided #221's loaded runs. It runs the fixture smoke only.

**Time.** From ADR-065 D8 and ADR-074 D4's step times: a Cal.diy B pod
167.85-356.45 s (open 39.2-60.8, baseline 122.1-286.4, excluded file
6.4-8.8, copy 0.05-0.15, close 0.1-0.3), a probe pod 41.8-65.4 s (open +
2 × (File 0.7-1.5 + probe ~0.5 + copy 0.05-0.15) + close), a cycle
251.45-487.25 s (4.2-8.1 min). A shard is 117-227 min plus 10-20 min of
setup, so `timeout-minutes` 330 under GitHub's 360. The fixture: a
cycle 6.5-8.3 s, 484 cycles 52-67 min plus about 10 of setup, so 150;
the control about 15 min, so 60. One full dispatch is about
1,430-2,660 runner-minutes, 2.1-4.1 h of wall-clock (the longest
shard); the repository is public, so the minutes are not billed. A smoke
run (3 cycles, 1 warm-up, per cell, and the full control) costs about
100-140 runner-minutes. The rows record the snapshot times, which
ADR-065 D8 does not time: this ADR's pull request's smoke run took
1.8-1.9 s per snapshot and about 6.1 min per Cal.diy cycle on both
legs, inside the range above.

### D5. Outcomes and remedies

- **No hit, and the control detected**: the record accepts this ADR with
  the tables, run ids and commit, and ADR-074 D2's known-limit bullet
  gets the one sentence the lifecycle allows, pointing here. The order
  stays.
- **A hit**: `pod-order.yml` with `probes` 3 on the hit cells: Q3 opens
  after two one-file pods, as T would after a neutral pod. Cal.diy runs
  6 shards × 24 cycles (4 + 20) per leg, 120 measured again, about +15 %
  of a cell's time.
  - It replicates, and Q2 against Q3 has no Holm hit in either
    direction: **neutral pods** (pre-approved at STOP 1). Pod N opens
    from T's tree right before T, and N2 from T's tree right before T2;
    each runs `File(p)` once as `verify-file-neutral`, no status reads
    that report, a port error is a `JobFailure` naming `pod N` or `pod
    N2`, and each holds 1 copy, so the largest pod is still 3 + n. The
    order becomes B, N, T, F, [N2, T2, F2]: every observing pod opens
    after a pod that ran the test file. Cal.diy pays 40.05-62.75 s per
    neutral pod (ADR-074 D4's later pod): the gate becomes 418.05-843.35
    s without later pods, 498.15-968.85 s with T2 only and 538.2-1,031.6
    s (9.0-17.2 min) with both, +17.5 % / +13.9 % over ADR-074's
    458.1-906.1 s for a gate a real fix passes. A new ADR records it and
    amends ADR-074 D1, D2 and D4; ADR-074's known limit points to it.
  - It replicates, but Q2 and Q3 differ (the effect outlasts one pod):
    the operator decides, with the data, between a discarded baseline
    closing T and T2 (every observing pod then follows a pod whose last
    run was a baseline; Cal.diy +244.2-572.8 s per passing gate) and a
    wait on the host signal the data names.
  - It does not replicate: the operator decides with both runs; the
    recommendation is the no-shift branch, citing both.
- **The control not detected**: the measurement is void; the harness is
  fixed and the run repeated.

The rule does not drift after the data: the record does not change n,
α, W, the components, the threshold rule or the decision rule; if it
must, it says so and measures again.

## Record

**The run.** `pod-order.yml` dispatched on `main` at commit
`6380d74aaab07911eddc9a8a1498fb0207f9d263` (#286) with `size` full and
`probes` 2: run 48720801035, attempt 1, 2026-12-11 05:27-09:18 UTC. All
16 jobs succeeded, so by D3 no shard was run again; there is no other
run id. The two `pod-order` runs on #286's branch (48709531158,
48716501796) were smoke runs and are not evidence. The summary job gave a
verdict per cell on D4's design: Cal.diy 120 measured cycles per leg in
5 shards of 28 (W = 4), the fixture 480 in one shard of 484, the control
40 in one of 44, and every shard had exactly its rows (168, 2,904, 264).
The run took 3 h 51 min of wall-clock and 1,840 runner-minutes, inside
D4's 2.1-4.1 h and 1,430-2,660. The rows (one TSV per shard) and the
summary are the run's artifacts `pod-order-<cell>-<shard>` and
`summary-pod-order`; the tables below are copied from the summary.

**Hosts.** Every shard ran on a fresh GitHub-hosted runner with 4 CPUs.
Cal.diy x86_64: kernel 7.0.0-1020-azure; s1 and s2 on AMD EPYC 9V45, s3
on EPYC 9V74, s4 on EPYC 7763, s5 on Intel Xeon Platinum 8573C. Cal.diy
arm64 and the fixture arm64: 7.0.0-1020-azure, CPU part 0xd49. The
fixture x86_64: 7.0.0-1020-azure, EPYC 9V74. The control x86_64:
7.0.0-1018-aws, Intel Xeon 6975P-C; the control arm64: 7.0.0-1020-azure,
CPU part 0xd84. No host reported `scaling_cur_freq` except the Cal.diy
x86_64 ones.

**Voids.** One measured cycle per Cal.diy leg (arm64 s4 cycle 16, x86_64
s5 cycle 20) and one warm-up cycle per leg (arm64 s4 cycle 1, x86_64 s2
cycle 2) are void, each through its pod B: the `unit` suite exited with
1 while its report held no failed or errored case (ADR-058 D7), so the
excluded file was not run. 4 void B pods of 280; no probe pod was void,
and the fixture and the control had none. 50 × 1 ≤ 120, so both Cal.diy
cells are under the cap; 119 cycles count in each.

**The decision: Q1 against Q2, first runs.** b = cycles where Q1 failed
and Q2 passed, c the reverse; p the exact one-sided McNemar tail in each
direction; Holm over the four components with b > c; the last two
columns as D4 defines them (below).

| cell | component | b | c | p (b > c) | p (c > b) | Holm | b/n upper (95 %) | gate bound |
|---|---|---|---|---|---|---|---|---|
| Cal.diy arm64 (n 119) | cpu | 24 | 31 | 0.860 | 0.209 | no | 0.2685 | 0.0721 |
| | timer | 24 | 30 | 0.830 | 0.248 | no | 0.2685 | 0.0721 |
| | read | 32 | 18 | 0.0325 | 0.984 | no | 0.3404 | 0.1158 |
| | spawn | 25 | 20 | 0.276 | 0.814 | no | 0.2776 | 0.0771 |
| Cal.diy x86_64 (n 119) | cpu | 16 | 23 | 0.900 | 0.168 | no | 0.1941 | 0.0377 |
| | timer | 25 | 29 | 0.752 | 0.342 | no | 0.2776 | 0.0771 |
| | read | 25 | 19 | 0.226 | 0.854 | no | 0.2776 | 0.0771 |
| | spawn | 18 | 28 | 0.948 | 0.0920 | no | 0.2130 | 0.0454 |
| fixture arm64 (n 480) | cpu | 75 | 99 | 0.971 | 0.0405 | no | 0.1854 | 0.0344 |
| | timer | 102 | 130 | 0.972 | 0.0380 | no | 0.2448 | 0.0599 |
| | read | 120 | 97 | 0.0676 | 0.9485 | no | 0.2839 | 0.0806 |
| | spawn | 81 | 83 | 0.593 | 0.469 | no | 0.1987 | 0.0395 |
| fixture x86_64 (n 480) | cpu | 101 | 115 | 0.846 | 0.188 | no | 0.2426 | 0.0589 |
| | timer | 119 | 108 | 0.2535 | 0.787 | no | 0.2817 | 0.0793 |
| | read | 106 | 110 | 0.633 | 0.419 | no | 0.2535 | 0.0643 |
| | spawn | 94 | 89 | 0.384 | 0.671 | no | 0.2273 | 0.0517 |
| control arm64 (n 40) | cpu | 34 | 0 | 5.8e-11 | 1 | HIT | 0.9204 | 0.8471 |
| | timer | 16 | 6 | 0.0262 | 0.9915 | HIT | 0.5298 | 0.2807 |
| | read | 37 | 0 | 7.3e-12 | 1 | HIT | 0.9696 | 0.9402 |
| | spawn | 38 | 0 | 3.6e-12 | 1 | HIT | 0.9833 | 0.9669 |
| control x86_64 (n 40) | cpu | 38 | 0 | 3.6e-12 | 1 | HIT | 0.9833 | 0.9669 |
| | timer | 6 | 20 | 0.999 | 0.0047 | no | 0.2647 | 0.0701 |
| | read | 36 | 0 | 1.5e-11 | 1 | HIT | 0.9543 | 0.9107 |
| | spawn | 35 | 0 | 2.9e-11 | 1 | HIT | 0.9378 | 0.8795 |

The smallest p with b > c in the four measured cells is Cal.diy arm64
`read`, 0.0325, above Holm's first bound 0.0125, so no cell rejects
anything: **no hit**. The control rejected `cpu` and `spawn` on both
legs and `timer` on arm64 (`read` too, outside the rule, as D3
expected), so the harness saw the planted cause on its own runners in
this run. On x86_64 the control's `timer` went the other way (6 against
20), as on the dev host (D3). The rule needed only what it names: no
case outside D5 arose.

**The b/n upper and gate bound columns.** D4 defines them: b/n upper is
the one-sided 95 % Wilson upper bound of p_b, the chance per cycle that
the observing pod after a full-baseline pod fails and the one after a
one-file pod passes; the gate bound is its square, the chance that a
no-op fix passes both (T, F) pairs of ADR-074's gate when the two pairs
are taken as independent, as ADR-074 D2's pod-wide row takes them. Each
is a bound on its own component and cell. With no carry-over and q =
1/2, p_b = 1/4 and the square is ADR-074's 6.25 %; a bound above 6.25 %
is therefore not a measured excess but the part of the data's
uncertainty a sample of this size cannot remove: D4 predicted about
9.2 % for Cal.diy and 7.6 % for the fixture at b = c. What the column
implies is that a carry-over through that component which would raise a
no-op fix's pass rate past the printed figure is excluded at 95 %
(one-sided), and one below it is not. The largest figures are Cal.diy
arm64 `read`, 11.58 % (b 32, c 18, δ = (b − c)/n = 0.118 from the
table), under the 12.25 % that D4's detectable δ = 0.20 gives; Cal.diy
x86_64 7.71 % (`timer`, `read`); the fixture 8.06 % (arm64 `read`) and
7.93 % (x86_64 `timer`). ADR-074's bounds stay as ADR-074 states them;
within these bounds the measurement found no carry-over it can tell
from chance.

**Reverse shifts** (c > b, reported, not acted on, D3): the fixture
arm64's `cpu` (99 against 75, p 0.0405) and `timer` (130 against 102,
p 0.0380), Cal.diy x86_64 `spawn` (28 against 18, p 0.092). These
would refuse real fixes more often, never pass a no-op fix.

**Second runs** (reported, no decision), b/c for cpu, timer, read,
spawn: Cal.diy arm64 30/23, 25/25, 34/19, 22/15; Cal.diy x86_64 20/21,
23/33, 18/17, 20/20; the fixture arm64 90/84, 126/115, 0/0, 78/84; the
fixture x86_64 107/113, 124/111, 1/0, 89/93; the control arm64 33/0,
20/4, 24/0, 40/0; the control x86_64 37/0, 3/20, 40/0, 38/0. A second
run's `read` is faster than a first run's (the fixture arm64: 35.8
against 42.2 ms on average, computed from the rows), and all 960
measured second runs there passed it, hence 0 and 1 discordant cycles
on the fixture.

**Per shard** (first runs, b/c for cpu, timer, read, spawn; D3 has the
summary print them so that every shard's b and c are on the record
before any shard could be run again; none was):

| shard | Cal.diy arm64 | Cal.diy x86_64 |
|---|---|---|
| s1 | 3/3, 6/6, 9/2, 4/2 | 8/3, 6/6, 2/2, 6/5 |
| s2 | 7/8, 8/5, 10/1, 6/6 | 2/3, 2/8, 5/6, 1/7 |
| s3 | 3/7, 1/10, 4/5, 6/3 | 1/7, 7/4, 9/1, 3/4 |
| s4 (arm64 1 void) | 5/6, 5/2, 3/5, 2/4 | 5/4, 5/7, 5/6, 3/8 |
| s5 (x86_64 1 void) | 6/7, 4/7, 6/5, 7/5 | 0/6, 5/4, 4/4, 5/4 |

**Descriptive only** (D3: no decision rests on these). Sign tests of Q1
against Q2 over every cycle that counts, warm-up included (Cal.diy 138,
the fixture 484, the control 44), as Q1 larger / Q2 larger, one-sided p
of Q1 larger:

| measure | Cal.diy arm64 | Cal.diy x86_64 | fixture arm64 | fixture x86_64 |
|---|---|---|---|---|
| cpu | 71/67, 0.40 | 71/67, 0.40 | 242/239, 0.46 | 229/253, 0.87 |
| timer | 59/77, 0.95 | 68/68, 0.53 | 227/250, 0.86 | 246/236, 0.34 |
| read | 95/43, 5.7e-6 | 73/65, 0.28 | 272/212, 0.0036 | 252/232, 0.19 |
| spawn | 82/56, 0.016 | 67/70, 0.63 | 232/252, 0.83 | 262/222, 0.038 |
| open_ms | 90/48, 2.2e-4 | 73/65, 0.28 | 212/205, 0.38 | 222/233, 0.71 |
| test_ms | 73/62, 0.19 | 60/74, 0.90 | 206/234, 0.92 | 238/217, 0.17 |

In the control every measure but `timer` was larger in Q1 in all 44
cycles on both legs. On Cal.diy arm64, Q1's file reads, its process
starts and its pod's open took longer than Q2's more often than chance
gives; the size is small (medians of the first runs, computed from the
rows: `read` 11.43 against 11.30 ms, `spawn` 88.1 against 87.0 ms, open
50.46 against 50.35 s), and at the running median it moved the
outcomes by b 32 against c 18 on `read`, which the rule does not tell
from chance. The fixture arm64 shows the `read` direction too, after a
pod B of 0.1-0.2 s. Q1 opened at a higher load average than Q2 on
Cal.diy (load1 at open, means: arm64 6.38 against 3.42, x86_64 7.12
against 3.97), which is the one-minute average still carrying pod B's
baseline; dirty memory at open was 0.2-0.5 MB in both positions, and
the I/O pressure while open went the other way on the two legs (arm64
6.7 against 1.7 ms of PSI `some`, x86_64 5.3 against 23.2 ms). Pod B's
baseline took 163.6-304.4 s on x86_64 and 173.9-202.5 s on arm64, a
probe pod's file run 1.0-1.8 s, a pod's open 46.7 and 50.5 s on
average.

**The decision (D5).** No hit in any cell, and the control detected on
both legs: this ADR is accepted, ADR-074 D2's known-limit bullet gets
one sentence pointing here, and the order B, T, F, T2, F2 stays. No
replication run is due and no pod is added. The rule was applied as
fixed: n, α, W, the components, the threshold rule and the decision
rule are those of D1-D5.

**What the record does not show.** The claim is scoped as the
Consequences state it, and three limits stay:

- The probe stands in for the tests that flake. It shows that a pod
  after a full baseline does not change the outcome of a test at the
  edge of its threshold in CPU time, timer wake-up, file reads or
  process start-up beyond the bounds above; a carry-over through
  another channel (state inside PostgreSQL, which is per pod, or a
  test's own files) is not measured, and neither are the real
  intermittent tests of Cal.diy, whose rates allow no sample (Context).
- The evidence covers GitHub-hosted x86_64 and arm64 runners of 4 CPUs
  (Azure, one AWS host for the x86_64 control), not customer hosts:
  bare metal with turbo and thermal limits or slower disks may carry
  more from one pod to the next (#32, #33). `pod-order.yml` runs again
  on other runners by dispatch.
- The fixture's pod B runs a baseline of 0.1-0.2 s, so its cells, the
  ones with the finer δ = 0.10, test the order of short pods only. The
  carry-over from a heavy baseline is Cal.diy's cell, which detects δ =
  0.20 with about 80 % power and leaves the bounds above, up to 11.58 %
  on arm64 `read`.

The measurement ran without code checks; #233 part 2 runs it again on
Cal.diy with its checks (D2). That run gave a hit on Cal.diy x86_64
`read` which its D5 replication did not confirm, and the order stays;
the record is in ADR-075 (Record).

## Consequences

- The known limit gets evidence or a remedy chosen by a rule fixed before
  the data, for the four mechanisms the probe senses and the timing of
  the harness's own steps, on both legs. The run gave evidence: no hit,
  the order stays, and ADR-074 D2's known limit points here (Record).
- `pod-order.yml` stays on `main`, dispatch-only plus a smoke run on
  pull requests that touch it, so the measurement runs again after the
  pod schedule changes or #233 part 2 lands (operator, STOP 1). No
  schedule: a weekly run would spend about a runner-day for a question
  that changes only with the code.
- **Negative:** the probe is not the tests that flake. A carry-over it
  does not sense (inside PostgreSQL, which is per pod anyway) goes
  unseen; the claim is scoped to the four components, `open_ms`,
  `test_ms` and the control.
- **Negative:** the evidence covers GitHub-hosted x86_64 and arm64
  runners, not customer hosts (bare metal with turbo and thermal
  limits, slower disks, #32, #33); the workflow can be dispatched again
  on other runners.
- **Negative:** up to 4 h of wall-clock per full dispatch and a job of
  up to 5.5 h per Cal.diy shard, which a timeout or a prepare network
  error can cut; `only` runs one shard again, rows are exact, voids are
  capped and the summary refuses partial data.

## Alternatives considered

- **Cal.diy's real intermittent tests as the measure**: their rates (1
  in 129 baselines, #259; at most 1 in about 4,097 runs, #248) leave no
  feasible sample with power against any δ.
- **Sampling whole no-op fix gates**: about 563 gates per arm and leg
  (ADR-074 D5), and it measures the gate's rate, not the carry-over,
  so a zero would not say which position moved.
- **Swapping to B, T, F, F2, T2 without measuring**: lets a cause that
  changes state twice pass a no-op fix (ADR-074 D2), which the operator
  refused at #283 STOP 2.
- **Neutral pods without measuring**: +80.1-125.5 s on every Cal.diy
  gate a real fix passes, for a cause nobody has shown.
- **One PR that runs the full measurement on its branch**: a review
  finding would force another 2-4 h run; the harness merges first and
  the run is dispatched from `main` (operator, STOP 1).
- **The dev host**: no arm64, too little memory for Cal.diy under its
  slice, and other sessions' load (D4).
- **Python or a shell script for the analysis**: the repository has no
  Python (ADR-015, CI fails a step that calls it), and the analysis is
  exact binomial tails and table rendering that a shell script could
  not test; it is Rust in the test target, beside the harness, and its
  unit tests run in every `cargo test`.

## Accept when

The full dispatch of `pod-order.yml` on `main` (`size` full, `probes`
2) has a green summary with the control detected on both legs, and the
record (#285's second pull request) adds the per-cell tables, the run
ids and the commit, and the decision of D5; a hit adds the K = 3 run's.
