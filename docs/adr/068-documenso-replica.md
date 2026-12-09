# ADR-068: Documenso as the second replica, without the skia-canvas binary

- Status: accepted
- Date: 2026-12-08

#204. Documenso becomes the second shipped replica,
`replicas/documenso.toml`, on the format, port and adapter of ADR-058 as
they stand: nothing in `boneli-replica-toml`, the `Replica` port or the
pod adapter changes. This ADR records what the configuration does where
it differs from Documenso's own setup, why the `@documenso/skia-canvas`
binary stays out of the replica for now, why the template holds the
schema and no seed, and the numbers the configuration carries.

## Context

Documenso (AGPL-3.0, `packages/ee` under the Documenso Commercial
License) is one of the three candidate repositories of ARCHITECTURE
("Environment and data") and the second one after Cal.diy (ADR-058, D10).
#13's plan read it and found one thing the format could not take as is:
`@documenso/skia-canvas`, a native canvas library several `packages/lib`
tests import, fetches its binary only from GitHub releases, and GitHub
hosts are refused while an install runs (#13 STOP 1, decision 3; ADR-058,
D3).

What #204's plan measured and read at commit `17e302a1` (main on
2026-12-06), in a rootless container of the pinned `node:24` image on the
dev host, with the run phase offline and every `node_modules` tree
mounted read-only, as a sealed layer is:

- **Install**: npm 11.19.1 (the `packageManager`) and `npm ci
  --ignore-scripts` install 2,078 packages; all 2,252 resolved URLs of
  the lockfile are on `registry.npmjs.org`. Three `node_modules` roots
  (root, `apps/docs`, `packages/lib`): 153,872 nodes and 1,880,379,042 B
  with the Prisma engines, 15.4 % and 28.1 % of ADR-057's caps.
- **Prisma**: `prisma generate` with network fetches the schema engine
  and the query-engine library from `binaries.prisma.sh`. Offline, with
  read-only trees and `node_modules/.prisma` linked to `../tmp/.prisma`,
  it writes the client through the link and the Kysely and Zod types to
  `packages/prisma/generated/`; both places are ignored by the checkout.
- **Tests**: no test of `packages/lib` reaches a database (the only
  DB-backed tests are Playwright's 213 e2e specs). Run from the
  workspace root with `--config packages/lib/vitest.config.ts --dir
  packages/lib`, the suite has 39 files and 590 report cases, and the
  report's `classname` is the path from the root. Without the binary 2
  files fail on `Cannot find module '../skia.node'`; with it, 581 cases
  pass and 4 are `it.skip`. `--exclude` globs are relative to `--dir`:
  `server-only/pdf/<file>` keeps a file out, `packages/lib/server-only/
  pdf/<file>` keeps nothing out.
- **Data**: `prisma migrate deploy` applies all 171 migrations to
  `postgres:15`. The seed (`tsx seed-database.ts`) imports the binary
  through `analytics-seed.ts` and exits 1 without it.
- **skia-canvas** (read): its npm `install` script fetches only
  `github.com/documenso/skia-canvas/releases/download/...` (redirected to
  `release-assets.githubusercontent.com`), and its `compile` fallback
  throws "Cannot compile from npm version": the tarball holds no
  `Cargo.toml`. Its `package.json` pins each release asset by SHA-256,
  and the lockfile pins the tarball by sha512. The crate behind it,
  `skia-bindings`, downloads prebuilt Skia from GitHub or builds Skia
  from `codeload.github.com` with python3, ninja, gn and a C++ compiler.
- **Reach**: by a static import trace, the binary is reached by 2 of 39
  test files, 8 of 10 seed files, 92 of 642 `packages/lib` source files
  and 301 of 490 `packages/trpc` files.

## Decision

### D1. The configuration

`replicas/documenso.toml` is written by hand from Documenso's files at
the pinned commit (the root `package.json`, the lockfile,
`packages/lib/vitest.config.ts`, the Prisma package). It copies no file
of the repository, holds no `packages/ee` file and no AGPL code.

- **Images**: `node:24` (Documenso's `engines` asks for Node 24) and
  `postgres:15` (the data adapter's floor, ADR-052), by index digest.
  The database image runs as uid 999, the same as `postgres:17`, so the
  pods' user does not change.
- **Prepare**, through `boneli-egress` with `registry.npmjs.org:443` and
  `binaries.prisma.sh:443` only:
  1. npm 11.19.1 into `/tmp/npm` with the image's npm 11.21.3: the
     version `packageManager` names. 11.21.3 would also satisfy
     `engines` (`>= 11.17.0`); the named one is what Documenso's lockfile
     was written with.
  2. `npm ci --ignore-scripts`: no install script runs while the network
     is open, neither a dependency's (skia-canvas's would ask GitHub) nor
     the repository's own `postinstall` and `prepare` (husky).
  3. `patch-package`, the root `postinstall`, by hand: it applies the
     repository's one patch offline.
  4. `node_modules/.prisma -> ../tmp/.prisma`: the Prisma client's
     default output is `node_modules/.prisma/client`, which is read-only
     in a run pod; the link sends it into the workspace's `tmp/`, which
     the checkout's `.gitignore` ignores.
  5. `prisma generate`, which fetches the engines that are then sealed
     with `node_modules`.
- **Seal**: `discover = "node_modules"`, the three roots of the install.
- **Setup**, offline in every run pod: `prisma generate` from the
  checkout's own schema, as Cal.diy's setup does.
- **Suite** `lib`: vitest from the workspace root with `--config
  packages/lib/vitest.config.ts --dir packages/lib`, so the report's
  paths, a single test's file and a diff's paths are all paths from the
  root. `--maxWorkers=4` and `--no-cache` for the reasons of ADR-058 D10.
  `CI=true`: vitest then refuses a stray `.only` and does not write a
  missing snapshot; no file of `packages/lib` reads `CI` or uses
  snapshots. The suite also gets the run's database URL under the names
  the app reads (`NEXT_PRIVATE_DATABASE_URL`,
  `NEXT_PRIVATE_DIRECT_DATABASE_URL`), so a case written against the
  database can reach its copy.
- **Single test**: Cal.diy's command (ADR-058, D10) with the same
  `--config` and `--dir`.

Out of scope, as #204 states: Playwright's e2e specs (they need Chromium),
Gotenberg, Redis, Inbucket and inngest-cli, which serve e2e only.

### D2. The skia-canvas binary stays out; its two test files are excluded

The binary is not in the replica. The two test files that load it,
`packages/lib/server-only/pdf/insert-page-overlay.test.ts` and
`packages/lib/server-only/pdf/generate-partial-signed-pdf.test.ts`, are
excluded on both legs (ADR-058, D5) with `--exclude` globs relative to
`--dir`. They hold 12 of the 590 report cases measured in planning: 8
that run and 4 `it.skip`. The evidence ADR-058 D5 asks for is printed run
by run: `replica::documenso` runs the suite again without its exclusions
after the baseline, and each excluded file on its own (D5 below).
ADR-070 lifts this exclusion: the binary is an operator artifact the
runner fetches, and both files run in the baseline.

The operator chose this at #204 STOP 1, decision 1. Why, against the
alternatives:

- **Building the binary in prepare** cannot work: the npm package refuses
  to compile ("Cannot compile from npm version"), and the sources, Skia
  and Skia's dependencies sit on GitHub hosts that prepare refuses
  (#13 STOP 1, decision 3).
- **An operator-built image that carries the binary** is feasible, since
  the binary is pinned end to end by SHA-256. It costs a workflow with
  `packages: write` that publishes a two-architecture image, rebuilt at
  every `node:24` re-pin; a published image that redistributes the Skia
  and FreeType binaries under their notices; and #14's agent-written
  configurations could not use the route.
- **Runner-fetched artifacts pinned by SHA-256** (a format key with URL,
  digest, size, platform and destination; the runner fetches the file
  through `boneli-https` and hands it to the prepare pod as a sealed
  layer, the way ADR-053 delivers the claude binary, so the pod still
  never reaches GitHub) is the lasting answer, and it is #243. It needs
  an amendment of ADR-058's format and changes an always-review crate, so
  it is an issue of its own; it lifts these exclusions and brings the
  seed back.

The exclusion is checked, not trusted: each glob must keep at least one
file out of the suite's own file list (`vitest list --filesOnly`, which
imports nothing, so a file that cannot load is counted), the excluded
files must be absent from the report, and no sealed layer may hold a
file named `skia.node`. A glob written from the workspace root, which
keeps nothing out, therefore fails the run instead of passing silently.

### D3. The template is the schema from the migrations, with no seed

The data steps run `prisma migrate deploy` and nothing else; every run
gets its own copy of that template (ADR-048). The seed imports the
binary and exits 1 without it (Context), so with D2 it cannot run. A
fresh copy must hold all 171 migrations of the pinned commit, finished
and not rolled back, from `20230404095503_initial_migration` to
`20261117040008_add_field_group_id_external_id`; that proves
`postgres:15` and the migrations, and it gives #16's case data a schema
to load into. Zero users is expected, not an error. The operator chose
this at #204 STOP 1, decision 2; #243 restores the seed and must
measure its time per `open`, because every pod runs it (planning saw it
create 600 of its 1,000 documents in about 14 minutes on a loaded host
and end without finishing). ADR-070 D7 restores the seed, with the binary
in place, and records its time per `open`.

### D4. The numbers

Labels as in ADR-058 D8: **measured** is from the runs of D5,
**derived** follows from a rule or another number, **chosen** is a
judgement with its reason. The format's own bounds (ADR-058 D8) are not
touched: every value below is far inside them (the configuration is
9,237 B of 262,144; 6 prepare steps, 2 setup steps and 1 data step of 32
each; 1 suite with 4 exclusion arguments).

| Value | Setting | Label | Derivation, and what breaks at another value |
| --- | --- | --- | --- |
| Prepare `memory_bytes` | 6 GiB | derived | The larger of 1.4 × the prepare pod's largest measured `memory.peak` (4.04 GB, so 5.65 GB; 1.4 as Cal.diy's margin for an install whose size varies with the registry's tarballs) and the sum the format requires the pod's memory to hold (workspace + `/tmp` + shm = 5.06 GiB), rounded up to a whole GiB. Lower than the sum is refused by the loader; much lower than the peak is an OOM kill of `npm ci`. |
| Prepare `workspace_bytes` | 4 GiB | derived | The tmpfs holds the checkout (152 MB as a workspace) and the install's tree: its file data in whole 4 KiB pages, as tmpfs keeps it, measured on the sealed copy (D5), 2.29 GB on x86_64, so 2.44 GB in all; 4 GiB is 1.76 × that. Smaller than the tree is ENOSPC during `npm ci`; it also caps the sealed bytes (ADR-057: workspace + metadata budget). |
| Prepare `workspace_inodes` | 400,000 | derived | 2.55 × the largest sealed node count (153,876) plus the checkout's 3,232 files, 157,108 in all; a re-pin whose lockfile grows by half still fits. |
| Prepare `tmp_bytes` | 1 GiB | derived | npm's cache under `/tmp` holds the downloaded tarballs, 495-506 MB measured as egress bytes, and npm 11.19.1 itself: about 2 × that. Smaller is ENOSPC in npm's cache. |
| Run `memory_bytes` | 4 GiB | derived | The smallest whole GiB above the memory file systems of two containers (1 GiB workspace + 2 × (1 GiB `/tmp` + 64 MiB shm) = 3.125 GiB, which the loader requires); 5.4-5.6 × the run pod's measured `memory.peak` (0.76-0.79 GB). |
| Run `workspace_bytes`, `workspace_inodes`, `tmp_bytes` | 1 GiB, 100,000, 1 GiB | chosen | The workspace after setup is 176-177 MB exported (the checkout and the generated client, types and Zod schemas), so 1 GiB is 6.05 × the larger (177,496,338 B); the database container's `/tmp` holds PostgreSQL's data directory with the template and at most 2 copies of a schema with no rows. Lowering them saves nothing the memory rule does not already bound. |
| `processes`, `cpu_millis`, shm | 1024, 4000, 64 MiB | chosen | The runners' 4 CPUs; 1024 processes and 64 MiB of shm as Cal.diy's pods ran with, unmeasured here and not near a bound (vitest runs 4 workers). |
| `npm ci` `wall_ms` | 1,800,000 | chosen | 34-45 s on the runners, but 26 minutes in planning on the saturated dev host: the slowest place it has run, with room for a slow registry. A hang is cut after 30 minutes. |
| Other step `wall_ms` | 600,000 (60,000 for `ln`, `mkdir`) | chosen | The slowest Prisma command measured under 5 s, patch-package 0.2 s: hang bounds two orders of magnitude above the runners. |
| `lib` `wall_ms` | 600,000 | chosen | The baseline took 3.9-5.3 s on the runners (D5), a single test under 1 s; a host 100 × slower still finishes, and a hung suite is cut after 10 minutes. |
| `lib` `output_bytes` | 1 MiB | derived | 80 × the largest measured output (13,109 B, the baseline's dot reporter). |
| `report_bytes` | 2 MiB | derived | 15.8 × the largest measured report (132,926 B); at least 10 × as for Cal.diy, so a report with long failure messages still fits. |
| Step `output_bytes` | 8 MiB (`npm ci` 16 MiB) | chosen | The largest measured step output is 24,313 B (`migrate deploy`); a failing install prints one or more lines per package (2,078), so the limits keep a failure's whole text. |
| `min_passed` | 578 | measured | The passed count on both legs in every run (D5); the exact count, not 99 %, by STOP 1, decision 3 (Alternatives). |
| `max_live_copies` | 2 | chosen | A run's copy and the acceptance's second run; the acceptance asserts that a third is refused. |

### D5. Measured on the runners

`replica::documenso` on the hosted runners of the `replica-acceptance`
workflow (4 CPUs, 16 GB; x86_64 `ubuntu-latest`, arm64
`ubuntu-24.04-arm`), 2026-12-08: run 48021085453 at `f8facd5` (the
plan's starting limits), then runs 48030214784 and 48030220072 at
`9638715` (the limits of D4; nothing else of the configuration
changed). Each value is per run in that order, or a range over them,
and the ranges also hold attempt 2 of run 48030220072 (the same commit),
whose counts were the same on both legs.

| Measured | x86_64 | arm64 |
| --- | --- | --- |
| Job wall time (build included) | 3 min 23 s, 3 min 29 s, 3 min 44 s | 4 min 30 s, 3 min 27 s, 3 min 47 s |
| `replica::documenso` total | 159.3, 155.3, 167.2 s | 205.0, 168.1, 170.6 s |
| Prepare (steps and seal) | 60.2, 67.9, 62.8 s | 64.2, 59.0, 61.1 s |
| `npm ci` | 34.3, 45.3, 34.9 s | 42.5, 39.1, 40.6 s |
| Prepare pod `memory.peak` | 4.00-4.04 GB | 3.94-4.02 GB |
| Egress | 22 connections: registry.npmjs.org:443 16, binaries.prisma.sh:443 6; refused 0; 506 MB down | the same counts; refused 0; 495 MB down |
| Sealed (ADR-057) | 153,876 nodes, 1,893,047,258 B; file data in pages 2,291,478,528 B | 153,869 nodes, 1,843,257,344 B; file data in pages 2,241,675,264 B |
| `skia.node` in the sealed layer | none | none |
| Open (PostgreSQL, setup, migrations, template) | 5.9, 7.2, 6.1 s | 6.6, 6.2, 6.4 s |
| Fresh copy: finished migrations | 171 | 171 |
| Baseline `lib` | 4.1, 5.3, 4.1 s | 4.3, 3.9, 4.1 s |
| Cases (of the report) | 578 passed of 578, in 37 files | the same |
| Excluded | each glob keeps out 1 of 39 files; 8 runnable cases (7 and 1 by vitest's static parse) of 586 with the reported ones (1.37 %) | the same |
| Without the exclusions | exit 1: 2 files failed on `Cannot find module '../skia.node'`, 37 passed, 578 cases passed | the same |
| Each excluded file alone | exit 1, the same error, no test collected | the same |
| Run pod `memory.peak` | 0.78-0.79 GB | 0.76-0.78 GB |
| Report | 132,890-132,926 B | 132,897-132,908 B |
| Delegated cgroup `memory.peak` | 8.22 GB | 8.13 GB |
| Data copy per run | 0.1-0.2 s | 0.1 s |
| Single tests | nested, longest name, name with `"`: green; a case of an excluded file: refused (the report holds the file-level failure, not the case); a file outside `packages/lib`: refused (the report holds no case) | the same |

The planning run of the suite without the binary reported 580 cases,
the two failing files as one failed case each; the runs report 578,
because an excluded file is not in the report at all. The excluded
cases are counted by vitest's static parse of each file (7 and 1, both
runnable: the file's 4 `it.skip` cases are not listed), so 8 of 586
with the reported ones, the runnable count planning's `vitest list`
gave. The static parse counts fewer cases in the whole suite (484) than
a run reports; it is printed only to show what each glob keeps out, and
the assertion rests on the file count.

The same counts came in every run on both legs, so the exclusions name
their evidence (D2) and `min_passed` is the passed count measured. In
the same runs `replica::cal_diy`, now on the shared driver, printed
ADR-058 D10's counts on both legs (62, 114 and 4,146 passed; 299,004 and
299,006 sealed nodes; nothing refused).

## Consequences

- Documenso is a green baseline on both legs, but not yet a useful
  replica for every bug: no code path that reaches the skia-canvas binary
  can load in it (301 of 490 tRPC files and 92 of 642 `packages/lib`
  source files by the static trace), so envelope creation and PDF
  rendering cannot be reproduced, and the template has no rows. #243
  closes both.
- **Negative:** 8 runnable cases (and 4 skipped ones) of `packages/lib`
  are not run on either leg until #243 lands; the run prints, every
  time, that they still fail without the binary.
- **Negative:** every Documenso case brings its own rows, since the
  template is empty.
- **Negative:** npm 11.19.1 comes from the registry by name, without a
  lockfile pin: its integrity rests on the registry's sha512, the same
  trust as the 2,078 packages the lockfile pins.
- **Negative:** upstream runs this vitest suite nowhere (its CI builds the
  app and runs Playwright), so a later pin can land on red tests; a
  re-pin is re-measured, and `min_passed` is the exact count so any drop
  shows.
- The acceptance of both replicas shares one driver
  (`tests/replica/driver.rs`), with what differs per replica in a
  `Checks` value, and one workflow job with a replica dimension, so #205
  adds a file and a matrix row.

## Alternatives considered

- **Building the binary in prepare, or an operator-built image.** D2.
- **The seed with the binary in place.** Needs the binary first (#243).
- **`min_passed` at 99 % of the passed count, Cal.diy's rule (ADR-058,
  D10).** It would be 572 of 578 and let 6 cases turn skipped unnoticed.
  No file of the suite skips on its environment at this commit, so the
  count is deterministic and every drop is drift worth a look; the
  operator chose the exact count at #204 STOP 1, decision 3.
- **The image's npm 11.21.3.** It satisfies `engines`; the pinned
  `packageManager` was chosen because it is the version the lockfile was
  written with (D1).
- **Running the suite from `packages/lib`** (as `npm test -w` would).
  The report's paths would then be relative to the package, and a single
  test's file and #17's diff paths, which are paths from the workspace
  root, would not match them.

## Accept when

`replica::documenso` is green on x86_64 and arm64 three times, every
exclusion names its evidence in each of those runs (D2), and the measured
numbers are in D4 and D5 with the configuration's limits derived from
them. *Met:* green on both legs in runs 48021085453, 48030214784 and
48030220072 (attempts 1 and 2), each printing the evidence of both
exclusions (D5); the limits of D4 come from the first run and held in
the others.
