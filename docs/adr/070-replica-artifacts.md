# ADR-070: Replica artifacts: runner-fetched files pinned by SHA-256

- Status: proposed
- Date: 2026-12-08

#243. A replica configuration may declare prebuilt files that the runner
fetches over HTTPS, outside the sandbox and its egress allowlist, checks
against a pinned length and SHA-256, and places into the Prepare pod
before the first prepare step. Only the operator may declare one. Amends
ADR-058 D2 (the format gains `[[prepare.artifact]]`) and D9 (the pod
adapter places artifacts before step 0), and closes the two known limits
of ADR-068 (D2, the excluded skia-canvas files; D3, no seed).

The issue lands in three pull requests. Part 1 ships the fetch (D3) and
its numbers in D5; part 2 the format, the operator-only rule, the
contract clause and the placement (D1, D2, D4); part 3 the Documenso
configuration and the measured rows of D5 and D7.

## Context

Some prepare steps need a native binary that exists only as a prebuilt
download from GitHub release assets. Documenso's
`@documenso/skia-canvas` (3.0.8-documenso.3, the lockfile's only copy at
the commit ADR-068 pins) is one: its own `lib/prebuild.mjs download`
fetches `https://github.com/documenso/skia-canvas/releases/download/v3.0.8-documenso.3/<platform>.gz`,
hashes the `.gz` against the pin in its `package.json`, gunzips it to
`lib/skia.node`, and does nothing when that file already exists. The npm
package refuses to compile it, and prepare refuses every GitHub host
(ADR-058, D3), so neither the sandbox nor a build step can produce it.
ADR-068 therefore excludes the two test files that load it (12 of 590
cases) and seeds nothing, because the seed imports it.

Measured while planning #243 (2026-12-08, dev host, curl):

- `linux-x64-glibc.gz`: 12,395,685 B, SHA-256
  `7c499a27924ce92ff3f695a18657fc99a31538cf6edff788ed51666e3fcdb38e`;
  it decompresses to 30,463,600 B.
- `linux-arm64-glibc.gz`: 12,479,848 B, SHA-256
  `89d25afaef3809cd128c171948eb3db199401d5f35c85f1e48ecdd3f99660aeb`;
  it decompresses to 30,472,680 B.
- For both assets the download, the package's pin and GitHub's asset
  `digest` field agree. The release has no signature asset, and GitHub's
  attestation API answers 404 for the x64 digest.
- One `302` from `github.com` to `release-assets.githubusercontent.com`
  for both assets, over HTTP/1.1 with no `User-Agent`. The `Location` is
  919 B and carries a signed query. The `302` head is 5,738 B with about
  15 fields, the `200` head 838 B with about 24 fields. No
  `Content-Encoding`; the `Content-Length` is exact. The whole fetch took
  1.8 to 4.2 s, so 3.0 to 7.0 MB/s.
- Documenso's `packages/prisma/seed-database.ts` requires every file of
  `seed/` and catches a failure inside a file: it logs
  `[SEEDING]: Seed failed for <file>`, goes on and exits 0.

## Decision

### D1. The format

`[prepare]` gains the optional array of tables `artifact`, singular like
every array of tables of ADR-058, with 1 to `MAX_ARTIFACTS` entries. An
entry has exactly the keys:

- `name`: a plain name, unique among the entries;
- `destination`: `/tmp/` plus a `RelativePath`, visible ASCII, at most
  4,096 B; no two destinations equal or one beneath the other;
- `amd64` and `arm64`, at least one: `{ url, sha256, bytes }`, inline or
  as a sub-table. `url` is an `ArtifactUrl` (below), `sha256` 64
  lower-case hex digits, `bytes` 1 to `MAX_ARTIFACT_BYTES`. An absent
  architecture fetches and places nothing on that architecture;
- `redirect_hosts`, optional: 1 to 4 host names in ADR-003's grammar
  (`Target::parse_authority`, canonical, no port, no IP address), unique.
  GitHub hosts are allowed here.

Per architecture, the sum of its sources' `bytes` is at most
`MAX_ARTIFACT_BYTES`, and each `bytes` rounded up to whole pages of
65,536 B, summed, is at most the Prepare pod's `tmp_bytes` (D5).

An `ArtifactUrl` is `https://`, a host name in ADR-003's grammar with no
port, IP address or userinfo, then a path of `/`-separated segments of
`[A-Za-z0-9._~+-]`, none empty, `.` or `..`; no query, fragment or `%`;
at most 2,048 B; written back, it is the text it was parsed from, so a
host in another case is refused rather than folded. GitHub hosts are
allowed, because the runner fetches the file, not the sandbox (D3).

### D2. Operator only

A configuration whose origin is `Agent` (#14) is refused with `Config`
as soon as `[prepare]` holds the `artifact` key, before its entries are
read, in `check`, `egress` and `prepare`; nothing is fetched and no pod
is created. The `Replica` contract gets the clause
`agent-config-declares-no-artifact`: for the bytes of an operator's
configuration with an artifact that `check` accepts, origin `Agent` is
`Config` with a detail in `check`, `egress` and `prepare`, and that
`prepare` creates no pod. Its mutant serves an `Agent` configuration as
the operator's and fails this clause and no other (ADR-004, D10); the
contract counts 116 clauses and 144 mutant cases over all ports.
`MemoryReplica` models the rule with a flag on its script.

There is no `LoadPolicy` allowance for agents, as there is for egress
entries: an artifact is a pinned binary the install trusts and runs, and
an agent's choice of one cannot be judged by the loader. Should #14 ever
need it, judging that choice is #14's work.

### D3. The fetch

`boneli_replica_toml::artifact::fetch` runs on the runner, through the
composition root's `boneli_https::Dial` (`TlsDial`), before any image
pull or pod:

- One deadline is fixed at the start,
  `start + connection × (1 + MAX_REDIRECTS) + bytes / min_rate`, and kept
  by every hop and every attempt; time a hop leaves unused goes to the
  next. A deadline that does not fit an `Instant` is an error, never a
  wrap.
- Each hop is a new connection on port 443 and one `GET` with `Host`
  only: no credentials, no `Accept-Encoding`, no `User-Agent` (GitHub
  answered both measured fetches without one).
- `200` only. `301`, `302`, `303`, `307` and `308` are followed through
  exactly one `Location`, which must be an absolute `https` URL with a
  host name (`:443` accepted, no other port, no IP address, no userinfo,
  no fragment), and only to the URL's own host or a host on the entry's
  `redirect_hosts`, compared whole after canonicalization; at most
  `MAX_REDIRECTS` times. Every other status is an error.
- Every `Content-Encoding` must be `identity`. A `Content-Length` other
  than `bytes` is refused before the body is read. The body is read with
  one byte to spare and must be exactly `bytes` long, whatever its
  framing; then its SHA-256 must be the pin.
- A request that `boneli-http` refused before writing it
  (`Error::may_repeat_on_new_connection`: input, the end or a reset on
  the new connection) is made once more on another new connection under
  the same deadline. This is ADR-066 D3's rule with its reason, applied
  to a new client: the server never saw the first request, and one
  refused request would otherwise fail a whole prepare. So one artifact
  dials at most 2 × 3 = 6 times.
- An error names the host and the path of the request it ends, never a
  query (GitHub's asset host signs its URLs in one) and never body bytes.

Why the runner may reach GitHub while the sandbox may not: ADR-058 D3
refuses GitHub hosts to prepare for two reasons, an install that could
bypass the lockfile's registry pins, and the repository's own host
reachable while code of the repository runs. Neither applies here: the
file is one the operator pinned by length and SHA-256, it is checked on
the runner before any byte of it enters a pod, and no code of the
repository runs during the fetch. The fetch is not in the egress log;
the configuration's pins are its record.

Why redirects go only to listed hosts: `TlsDial` checks a host's grammar
but does not refuse names that resolve to loopback or private addresses,
so a redirect to any `https` host would let the first server choose
where the runner connects next, with the runner's network position. The
integrity of the file never depends on the list, because the pin holds
whatever host serves it; the list bounds where the runner goes, as
ADR-035 D3 bounds Docker Hub's blob redirects to one exact host. The
operator chose an exact list per artifact at #243 STOP 1.

No new external crate: `boneli-https` (the `Dial`, `Timed`, `Sha256`) and
`boneli-http` are support crates the adapter may use.

### D4. The placement

`ReplicaPods::prepare` fetches every artifact of the platform, in file
order, after the broker checks and before `pull_all`; any failure is
`Prepare` naming `prepare.artifact[k] <name> (<arch>)`, with no pull and
no pod. A runner built without a fetcher (`Parts::artifacts` is `None`)
refuses a configuration that declares artifacts with `Config` in
`check`, `egress` and `prepare`. The loader has bounded every pin and
each architecture's sum before this (D1, D5): the fetch itself takes any
pin, so those bounds are what keeps the runner's memory within D5's.
Right after the Prepare pod is created, and before the first
discovery and step 0, each artifact is written into the first
container's `/tmp` with ADR-048's transport: base64 chunks of
`CHUNK_BYTES` as exec arguments of two fixed shell lines that take only
positional arguments,

- start: `umask 022 && /bin/mkdir -p -- "${1%/*}" && set -C && : > "$1"`
  (with noclobber an existing file fails);
- append: `printf '%s' "$2" | /usr/bin/base64 -d >> "$1"`,

then read back with `cat -- <destination>` (output limit: the pinned
length, so a longer file fails the exec) and hashed again on the runner;
a different length or hash is `Prepare` and the pod is abandoned, with no
step run and nothing sealed. The placement has its own deadline from
the start line on (D5); the wall limit of each line and of the
read-back is the time left of it, and a deadline that has passed stops
the placement before the next line or the read-back. The configuration's
own offline step turns the file into what the install needs, and the
result is sealed with the dependency tree (ADR-058 D9). The first
container must have `/bin/sh`, `/bin/mkdir` and `/usr/bin/base64` when
artifacts are declared; the loader cannot see that, and a missing tool
fails the first placement exec with 127, named in the detail.

A sealed layer or a workspace entry would avoid the image requirement
but costs more; see Alternatives.

### D5. Numbers

| Value | Number | Kind | Where it comes from, and what breaks at another value |
|-------|--------|------|------|
| `MAX_ARTIFACTS` | 8 | chosen | 8 × the one artifact the first consumer needs. More entries only widen what a configuration fetches; fewer could not take a second native binary. |
| `MAX_ARTIFACT_BYTES` | 268,435,456 per artifact and per architecture's sum | derived | The read-back of D4 is one exec output, which ADR-058 D8 caps at 256 MiB, so a larger artifact could not be checked again. The runner holds one architecture's artifacts plus one read-back, at most 512 MiB. It is 21.5 × the largest measured asset (12,479,848 B). |
| Sum within `tmp_bytes` | per architecture: Σ ⌈`bytes` / 65,536⌉ × 65,536 ≤ `tmp_bytes` | derived + measured | The destinations are in the Prepare pod's `/tmp`, a tmpfs of `size=tmp_bytes`; artifacts that do not fit would fail the placement after the fetch. tmpfs charges each file whole pages of the host's page size P and rounds `size=` up to whole pages, so it holds at least `tmp_bytes`; directories, names and inodes take no pages (inodes count against `nr_inodes`, which the pod leaves at its default). Measured on Linux 7.3.6 x86_64 (P = 4,096) with an unprivileged tmpfs (`unshare -rm`): `size=5000` is 8,192 B; 1,667 + 1,667 B fit, a third file of 1,666 B gets ENOSPC; one file of 8,192 B fits and 8,193 B does not; at `size=8192`, 400 directories, or a 6-deep path with 200-character names, still leave room for two 4,096-B files, and a third file of 1 B gets ENOSPC. The loader charges every artifact in pages of 64 KiB, the largest Linux page size (arm64 kernels run 4, 16 or 64 KiB pages, x86_64 4 KiB): for any P ≤ 65,536 that divides it, ⌈b / P⌉ · P ≤ ⌈b / 65,536⌉ · 65,536, so a set within the bound fits on every host. What this costs on a 4 KiB-page host is at most 61,440 B per artifact, 491,520 B for 8 artifacts, against the shipped Prepare limits of 1 GiB (Documenso) and 5 GiB (Cal.diy). An exact byte sum would load the 1,667 / 1,667 / 1,666 set at `tmp_bytes = 5000`, which cannot fit; a 4 KiB rule would load two 4,096-B artifacts at `tmp_bytes = 65536`, which do not fit on a 64 KiB-page host. |
| `MAX_REDIRECTS` | 2 | measured + 1 | GitHub makes one hop for both assets; one more absorbs an added hop on its side. At 1 such a change fails every fetch; each further hop widens where the first server can send the runner. |
| `redirect_hosts` | 1 to 4 per artifact | chosen | 1 needed (`release-assets.githubusercontent.com`). 4 leaves room for a host move with the old and new names side by side; more turns the list into a suffix by other means. An empty list is refused because the key's absence already means "own host only". |
| `MAX_HEAD_BYTES` | 16,384 | measured × 2.9 | The largest measured head, the 5,738-B `302`, which carries the 919-B `Location`. Too small fails a release host whose head grows; larger only lets a hostile server hold more runner memory per hop. |
| `MAX_HEADERS` | 64 | measured × 2.7 | 24 fields in the measured `200`. |
| URL length | 2,048 B | chosen | The format's bound for its one other pinned URL (`MAX_URL_BYTES`, the repository's), so a configuration has one URL length rule; 20.9 × the 98-B asset URL. The `Location` has no own bound: the head bounds it. |
| `connection` | 30 s per hop | derived | What one hop may spend besides its transfer: lookup, connect (`TlsDial`'s 10 s), TLS with its revocation checks inside the request (ADR-017, 020, 027, cut by the request deadline), the request and the response head. As ADR-033 measured for one connection, about 0.1 s of connect and TLS leaves about 29.9 s for a cold leaf revocation fetch, about 29.9 MiB at `min_rate`. With three hops in one deadline, a hop that needs more can use what earlier hops left. Lower risks failing a cold revocation check against a slow responder; higher only delays the failure of a hung server. |
| `min_rate` | 1,048,576 B/s | measured ÷ 2.8 to 6.7 | The measured fetches ran at 3.0 to 7.0 MB/s. Lower lets a stalled transfer hold prepare longer; higher would fail a runner on a slower link. |
| Deadline, arm64 asset | 90 + 11.90 = 101.90 s | derived | 3 × 30 s + 12,479,848 / 1,048,576 s, against 1.8 to 4.2 s measured: 24 to 57 × the measured fetch. |
| `io` | 30 s | chosen | One read or write without progress. Equal to one hop's `connection`, so a single stalled read never outlasts what a hop may spend; 7 × the slowest whole measured fetch. |
| Attempts per request | 2 | ADR-066 D3 | One repeat when the request was never written; at most 6 dials per artifact. |
| `CHUNK_BYTES` | 98,301 | derived | `MAX_ARG_STRLEN` is 131,072 bytes with its NUL; `4·⌈k/3⌉ ≤ 131,071` gives `k ≤ 98,301` (ADR-048, D3). Either measured asset is 127 chunks (98,301 × 126 = 12,385,926 < 12,395,685). At ADR-056 D7's 3.5 to 6.6 ms per append that is 0.44 to 0.84 s; at the 9.8 to 31.9 ms measured in part 2 (below), 1.2 to 4.1 s. |
| Peak tasks of an append | 5 | derived + measured | The anchor of the Prepare pod's one container; the exec's first stage, which lets the second stage go and only then exits, and which the runner reaps after that (ADR-042 D3), so it is still charged to the pod while the line starts (ADR-050 counts it for every exec); and the line's own three, `sh`, the subshell that runs `printf` and `base64`, since a shell forks both sides of a pipeline. One more than the loader's minimum for one container (containers + 3), so a configuration with artifacts is refused below `limits.prepare.processes = 5`. Measured below. At 4 an append fails with `Cannot fork` whenever the first stage is still there when `sh` forks its second child; a line of two tasks (`exec base64` on a here-document) would fit 4, but bash writes a here-document larger than a pipe into a file in `/tmp`, the tmpfs whose fit the row above proves, and dash forks a writer for one over 4,096 B anyway (both from the shells' sources, not measured here). |
| Placement deadline | 30 s + bytes / 1 MiB/s | derived | The fetch's `connection` and `min_rate` for one hop's worth of exec round trips: 41.9 s for the arm64 asset against 0.44 to 4.1 s of appends. Each line and the read-back get what is left, at least 1 ms; with none left the placement stops. Lower fails a loaded runner's placement that would finish; higher only delays the failure of a hung exec, which each line's wall limit bounds anyway. |

Measured in part 2, `replica::artifact_placement` (dev host, x86_64,
`node:22`, a Prepare pod of 4 processes, 2026-12-08): 200,000 bytes in
3 chunks took 24.1 ms for the start line, 9.8, 31.9 and 9.8 ms for the
appends of full and partial chunks and 9.8 ms for the read-back, 85.6 ms
in all. Full-chunk appends in a real pod are slower than ADR-056 D7's
3.5 to 6.6 ms: at 9.8 to 31.9 ms per append, either measured asset's
127 chunks take 1.2 to 4.1 s (inferred), still 10 to 34 times inside its
41.9 s placement deadline. The `oci-acceptance` legs print the same
lines on both architectures.

Measured in part 3 for the peak, after `replica::artifact_placement`
failed 2 of the 5 `oci-acceptance` runs of part 3's PR with
`boneli-artifact: 0: Cannot fork` in its pod of `processes = 4` (run
48192149699, x86_64, chunk 0; run 48201489252, arm64, chunk 1): a real
`node:22` Prepare pod on the dev host (Linux 7.3.6, x86_64, 2026-12-09)
running the start line, three appends (two full chunks and one of
3,398 B) and an `rm` per round, the pod's `pids.current` read before and
after every exec and sampled by a thread in between, under 6 CPU
spinners in a 200 % CPU quota shared with the runner and the pod. Before
and after every exec `pids.current` was 1 (the anchor) in all 6,600
appends measured, so nothing of an earlier exec stays charged. At
`processes = 8`, `pids.peak` was 5 in both loaded runs (900 and 600
appends; 4 in 900 unloaded ones); whenever a sample read 5,
`cgroup.threads` listed only 4 (the anchor, `sh`, the subshell,
`base64`) and the runner's children held the fifth: the exec's first stage, still running or a zombie, in the
pod's cgroup, its pid one below the line's `sh`. At `processes = 4`, 9
of 1,800 appends failed with `Cannot fork` (`pids.events` max 9), 9 of
600 placements of three chunks; unloaded, 1 of 600 appends. At
`processes = 5`, 0 of 1,800 appends failed, `pids.peak` 5 and
`pids.events` max 0: no sixth task.

Measured in part 3, `replica::documenso` on the hosted runners of
`replica-acceptance` (4 CPUs; x86_64 and arm64), 2026-12-09, runs
48190070253, 48192149745 and 48193913753, each value per run in that
order:

| Measured | x86_64 | arm64 |
| --- | --- | --- |
| Fetch, first dial to last byte | 572, 509, 664 ms | 1,019, 649, 844 ms |
| Connections | github.com (5,733-5,738 B), then release-assets.githubusercontent.com (12,396,530-12,396,532 B) | the same hosts (5,734-5,745 B, then 12,480,693-12,480,694 B) |
| Placement appends (127) | 2.90, 1.53, 3.58 s; slowest 27, 13, 56 ms | 2.60, 1.63, 1.71 s; slowest 21, 14, 16 ms |
| Start line, read-back | 14-29 ms, 20-33 ms | 14-21 ms, 18-28 ms |
| gunzip step | 0.2 s | 0.2 s |
| Sealed `skia.node` | 30,463,600 B, SHA-256 `901e90e9…` | 30,472,680 B, SHA-256 `6ba45872…` |

The fetch took 0.51 to 1.02 s, 100 to 200 times inside the arm64
asset's 101.9 s deadline, and the placement at most 3.6 s, 11.7 times
inside its 41.9 s deadline. The redirect went to the one listed host in
every run. The pod's egress records held only registry.npmjs.org and
binaries.prisma.sh (22 connections, none refused) in every run: no
GitHub host.

### D6. Signatures: a known limit

The pin is the only check: no signature or attestation is verified. For
the one artifact needed there is nothing to verify: the release has no
signature asset and GitHub's attestation API answers 404 for its digest
(Context). The pin is the package's own (`prebuild` in its
`package.json`), equal to GitHub's asset digest and to the measured
download. So the pin is only as good as the package's publisher at the
time it was pinned, which is the same trust the lockfile already places
in the package. A future artifact that comes with Sigstore attestations
would need work on ADR-029 and ADR-031 to check them. The operator chose
this at #243 STOP 1, decision 3.

### D7. The seed and its cost per open

Part 3 restores Documenso's own seed (`tsx ./seed-database.ts` after
`prisma migrate deploy`) in the data steps, with a guard that turns
`[SEEDING]: Seed failed for` into a non-zero exit, because the seed
itself exits 0 after a failed file (Context). Every pod `open` runs it
(ADR-048's model), so its time is paid at least twice per run (agent and
verify pods, ADR-056). Stop rule, chosen at #243 STOP 1, decision 4: if
the median data-step time per `open` exceeds 300 s over three runs on
either leg, part 3 stops for the operator with the numbers. 300 s is the
slowest Documenso job of ADR-068 D5 (4 min 30 s) rounded up to whole
minutes; past it the seed alone outweighs today's whole acceptance.

The step runs `seed-database.ts` through the lockfile's `tsx` from the
Prisma package's directory, with both database URLs set to the seed
database, as `prisma db seed` would; the guard keeps the exit status of
a failing program and turns the logged line into exit 1 when the
program exits 0. The acceptance runs the shipped guard on the real
image with three stand-ins for `seed-database.ts` (a logged failed file
with exit 0 must give 1, a clean run 0, exit 3 must stay 3), and checks
that the pinned `seed-database.ts` still logs that line.

Measured in the three runs of D5, per `open` (each run opens two pods):

| Measured | x86_64 | arm64 |
| --- | --- | --- |
| Data steps per `open` (migrations and seed) | 11.5, 11.6; 11.2, 11.2; 9.0, 9.1 s | 15.1, 15.2; 8.8, 8.8; 8.8, 8.8 s |
| Median over the six opens | 11.2 s | 8.8 s |
| Seed alone | 10.4-10.5, 10.3, 8.2 s | 13.8, 8.0, 8.0 s |
| Fresh copy: migrations, users, documents, teams | 171, 5, 1,019, 5 | the same |
| Template (`pg_database_size`) | 137,388,547-137,536,003 B | 137,404,931-137,658,883 B |
| Sizing rule (ADR-048) | 409.0-409.3 MB needed (2 copies and 128 MiB of WAL) of 778.4-778.5 MB free | 409.0-409.5 MB of 778.2-778.5 MB |
| Run pod `memory.peak` | 1.32-1.36 GB | 1.33-1.42 GB |
| Baseline | 590 cases: 586 passed, 4 skipped (`it.skip`) | the same |

The median is 11.2 s on x86_64 and 8.8 s on arm64, 27 and 34 times
below the 300 s stop rule, so the seed stays in every `open` and part 3
did not stop. The dev host took 28.5 and 38.0 s for the seed under its
own load (one run, 2026-12-09). The 1,019 documents are the 1,000 of
`medium-account-seed.ts` and 19 of `initial-seed.ts` (the difference,
not counted apart). The counts are the same on both legs in every run,
so the acceptance requires them exactly: a partial seed that the guard
missed would show as other counts. The passed count is the same on both
legs in every run and is the configuration's `min_passed` (586, the
exact count by ADR-068 D4's rule); no exclusion is left on either leg.
The run pod's peak grew from ADR-068's 0.76-0.79 GB to 1.32-1.42 GB, 3.0
times inside its 4 GiB, and the template takes 409 MB of the database
container's 1 GiB `/tmp` by the sizing rule, so no limit of ADR-068 D4
changes. The seed's wall limit is 600 s, as the other Prisma commands:
43 times the slowest measured seed.

Run 48190070253 ran at the previous commit, which differs only in the
seed's wall limit (1,800,000 ms) and comments.

## Consequences

- The Documenso replica places the skia-canvas binary, runs the two
  formerly excluded test files (586 of 590 cases pass on both legs, the
  other 4 are `it.skip`) and seeds its template in every `open`, at
  8.8 to 15.2 s per `open` on the runners (D7).
- The runner makes network requests outside the egress proxy and its
  log. They go only to hosts the operator named in a configuration
  (the URL's host and its `redirect_hosts`), on port 443, with verified
  TLS and revocation checks, and the bytes are pinned.
- Every `prepare` fetches again: there is no artifact cache. For the one
  artifact needed that is about 12.4 MB, 0.51 to 1.02 s on the runners
  (D5) and 1.8 to 4.2 s from the dev host, per prepare.
- If GitHub moves its asset host, every fetch fails closed and names the
  host until the operator edits `redirect_hosts`.
- A distroless first container cannot take artifacts (D4).
- `fetch` shipped in part 1 with no caller; part 2 made `ReplicaPods::prepare` its caller.

## Alternatives considered

- **Deliver the file as a sealed layer**, as ADR-068 D2 sketched.
  `copy_out` refuses paths under a dependency mount (ADR-042 D5), so the
  re-check would need an exec anyway; it costs two more pod lifecycles
  and a layer release; and a read-only mount protects nothing, because a
  step must copy or decompress the file into the sealed tree in any case.
- **Add the file to the workspace at `create`.** That re-encodes the
  whole checkout (about 152 MB for Documenso), needs collision rules
  against the checkout, the seal paths and `discover`, and a destination
  inside `node_modules` would be wiped by `npm ci` and would turn
  `node_modules` into carried content that is never sealed (ADR-058 D9).
- **A shim mode that writes decoded chunks** (Rust, no image tool).
  Rejected: it widens `boneli-shim`, PID 1 of every exec and on the
  always-review list, with a file-writing command for one feature, while
  the two shell lines are ADR-048's, already reviewed.
- **Gunzip on the runner** (Rust, `miniz_oxide`). Rejected: a new
  external edge into an always-review adapter for one format; the
  configuration's own offline step decompresses with the image's tools.
- **An on-disk artifact cache.** Rejected for now: one artifact of
  12.4 MB per prepare does not pay for a store with its own root rules
  (ADR-021) and eviction.
- **Redirects to any `https` host.** Rejected in D3: the first server
  would choose where the runner connects.
- **Building skia-canvas from source, or an operator-built image** were
  rejected at #204 STOP 1 (ADR-068, D2).

## Accept when

Part 3 is green three times on both legs of `replica-acceptance`, with
the measured rows of D5 and D7 entered. *Met:* runs 48190070253,
48192149745 and 48193913753, green on both legs, numbers in D5 and D7.
*Held, then fixed:* the D5 row "Peak tasks of an append" first said 4
and did not hold on the runners. In `oci-acceptance` on part 3's PR,
`replica::artifact_placement` (a Prepare pod of `processes = 4`, then
the loader's minimum for one container) failed 2 of 5 runs with
`boneli-artifact: 0: Cannot fork`, once on x86_64 at chunk 0 (run
48192149699) and once on arm64 at chunk 1 (run 48201489252). The count
had left out the exec's first stage; the row now says 5, measured, and
the loader refuses a configuration with artifacts below
`limits.prepare.processes = 5` (D5). The ADR stays proposed until
`oci-acceptance` is green on both legs with the new minimum.
