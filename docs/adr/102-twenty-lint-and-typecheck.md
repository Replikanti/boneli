# ADR-102: Twenty's lint and typecheck in the fix gate

- Status: accepted
- Date: 2026-12-19

#291. Twenty's replica (ADR-077) declares no code check, so the fix gate
reports its lint and typecheck as `NotConfigured` (ADR-075 D3) and a fix
that breaks either passes. This ADR declares both as upstream's server
targets run them and records what that takes.

It amends, without editing them, ADR-075 D1 (the configuration names
refused at any depth gain oxlint's, oxfmt's and two of Prettier's, D4)
and ADR-077 D6 (the twenty-oxlint-rules bundle moves from setup to
prepare and is sealed, D3; the run pods get 14 GiB, D5; setup builds
three more workspaces' declarations, D6) and ADR-080 D2 (a plant ends
its statements in `;` unless its file shows a style without them, D9).
Part 1 of #291 (PR #365) made
the code-check acceptance print only through the redacted `Out`
(ADR-077 D7); this part adds the checks.

## Context

Twenty's server is checked upstream by two targets of its own
`project.json` and `nx.json`, which its CI job `server-lint-typecheck`
runs: `lint`, oxlint with type-aware rules and the server's
`.oxlintrc.json`, then `oxfmt --check`, both from the package folder on
`src/` and `test/`; and `typecheck`, tsgo (`@typescript/native-preview`)
on the server's `tsconfig.json`. At the pin
(`ba6719924e59decbf1aac5b7714f9eea66768477`) the lockfile has oxlint
1.53.0, oxfmt 0.72.0, @typescript/native-preview
7.0.0-dev.20260116.1 and oxlint-tsgolint 0.16.0. The server's
`.oxlintrc.json` sets `typeAware`, turns the `correctness` category off,
sets `no-debugger` to `error`, lists 11 `ignorePatterns` and loads the
twenty-oxlint-rules bundle through `jsPlugins`. The server's TypeScript
project has no `include`, so it covers 14,108 files under `src` and
2,296 under `test`.

Three things of the replica as ADR-077 left it stand in the way: the
focused install (ADR-077 D6) leaves out `twenty-front`, the only
workspace that depends on oxlint-tsgolint, which type-aware rules need;
setup built the plugin bundle from the pod's tree, which in pod F is the
fix's; and setup built no declarations but twenty-shared's, which the
typecheck reads for three more workspaces.

Every number below comes from `replica-acceptance` runs on the PR's
branch, on both legs; the dev host never runs `replica::twenty` (its
prepare pod takes 13 GiB). Nothing of Twenty is copied: the ADR names
its settings as facts, the acceptance prints counts and exit codes only,
and every file it plants is its own (ADR-077 D7).

## Decision

### D1. The checks as upstream runs them

`[checks.lint]` is one `sh` script. From `packages/twenty-server` it runs
`oxlint --type-aware --quiet --format=unix -c .oxlintrc.json src test`
into a file under `/tmp`, prints that file with `sed` adding
`packages/twenty-server/` before each line that starts `src/` or `test/`,
then runs `oxfmt -c ../../.oxfmtrc.jsonc --check src/ test/`. Exit 0 of
both is clean; 1 of either, with the other 0 or 1, is findings
(`failure_exit` 1); any other code of oxlint ends the script with that
code before oxfmt starts, and any other code of oxfmt ends it with that
code, so `CodeCheckOutcome::of` reads it as `Broken`. The script holds
no `{` or `}`. `[checks.typecheck]` is one argv: tsgo with
`-p packages/twenty-server/tsconfig.json --noEmit --pretty false
--incremental false` from the root, `failure_exit` 2. Both run after
setup (`after_setup`), since the typecheck reads setup's declarations
(D6).

Why each part:

- **From the package folder.** The plan ran both from the root, so every
  path a tool prints is a workspace path, which ADR-091 D2's
  `output_names` and the probe's pod P match. Measured (run 50376857516,
  x86_64): from the root, oxlint reported 9,079 errors and 238 warnings
  on 16,416 files, from the package 0 errors and 24 warnings on 16,339;
  the configuration's ignore patterns and overrides are relative, so
  only the package folder gives upstream's verdict. oxfmt from the root
  found 1 issue on 14,842 files, from the package none on 14,836.
- **The path prefix.** oxlint's unix format prints one line per
  diagnostic, `src/...:line:column: message [rule]`, the file relative to
  the working folder. `sed` makes it a workspace path, so
  `output_names` names the file and pod P's check sees it. Measured with
  the plants: every finding line starts `packages/twenty-server/`, none
  `src/`, `test/` or `/workspace/`.
- **`--quiet`.** It drops warnings; the base has 24, and a warning never
  sets oxlint's exit. Without it a clean base prints them every run.
- **`-c` on both.** With `-c`, oxlint reads no nested configuration and
  oxfmt neither nested configurations nor a JavaScript configuration
  file in a folder of the tree, so a fix cannot add a file that
  switches a rule off beneath `src` (measured in the switch-off probe:
  none of `.oxlintrc.json`, `.oxlintrc.jsonc`, `oxlint.config.ts`,
  `vite.config.ts`, `.oxlintignore`, `.oxfmtrc.json`, `.oxfmtrc.jsonc`,
  `oxfmt.config.ts`, `.prettierignore` or `.editorconfig` beside a
  planted file changed an outcome; `.eslintignore` and `.gitignore` did,
  and both are refused by name since ADR-075 D1).
- **The exit codes**, measured: oxlint 0 clean, 1 for findings and for a
  broken configuration, and 0 on a path that does not exist (it lints 0
  files); oxfmt 0 clean, 1 for a formatting issue and a broken
  configuration, 2 for a missing path; tsgo 0 clean, 2 for findings and
  for a missing project (TS5058), 1 for a broken project file. So a
  broken oxlint or oxfmt configuration reads as findings and a missing
  tsgo project as findings: `Failed` on a clean base, never `Passed`.
  The script's mapping is pinned on stubs by
  `twenty_check_scripts_map_exit_codes`.
- **`--pretty false --incremental false`.** tsgo accepts both; the
  server's `tsconfig.json` sets `incremental`, and a check writes
  nothing (measured: no file newer than a marker and no `.tsbuildinfo`
  outside `node_modules` after the lint and the typecheck).

oxfmt is part of the lint because upstream's `lint` target runs it
(operator, STOP 1): a fix the agent left unformatted fails
`FixCheckFailed(Lint)` as it would fail the customer's CI. Its ignore
comments (`prettier-ignore`, `oxfmt-ignore`) stay outside the patch
policy's directive rule (ADR-081): Twenty's CI honours them the same way.

### D2. oxlint-tsgolint in a folder of its own

A prepare step makes `boneli-lint` (`mkdir` without `-p`, so a checkout
that ships the folder fails the step), writes a package and an npm
lockfile from `LINT_PACKAGE` and `LINT_LOCK` and runs `npm ci
--ignore-scripts` against the replica's one registry host. The lockfile
pins oxlint-tsgolint 0.16.0, the version Twenty's lockfile resolves, and
its six platform packages with the registry's sha512 integrity; npm
installs the one of the pod's architecture. The lint finds it through
`OXLINT_TSGOLINT_PATH`, which oxlint 1.53.0 reads; without it the lint
exits 1 naming tsgolint (measured), which a clean base turns into a
failure. `boneli-lint` is a configuration path of the lint, so a fix
cannot add one. Rejected: adding `twenty-front` to the focus (#205
measured the whole install above what one pod of a 16 GB runner gets).

### D3. The plugin bundle from the base, sealed

The prepare builds twenty-shared (the bundle inlines three of its
utilities) and then the bundle with upstream's esbuild arguments, and
`[prepare.seal] paths` seals `packages/twenty-oxlint-rules/dist`; setup
no longer builds it. So every fix is judged by the base's rules: pod P
replaces the plugin's source with a module that throws when loaded, and
the lint still reports the plant (`Findings`), never `Broken`. Rejected:
building it in setup with its sources as runner paths, which would
refuse every fix to the three twenty-shared sources it inlines. The
bundle folder is a configuration path of the lint, and
`twenty_runner_paths_cover_setup_inputs` admits that one `dist` among
the runner paths because it is sealed.

### D4. The configuration names

ADR-075 D1's list of names refused at any depth on a replica with a
check gains ten: `.oxlintrc.json`, `.oxlintrc.jsonc`, `oxlint.config.ts`
and `oxlint.config.mts` (oxlint 1.53.0's lookup names, the last from the
shared configuration loader oxfmt 0.72.0 ships), `.oxfmtrc.json`,
`.oxfmtrc.jsonc`, `oxfmt.config.ts`, `oxfmt.config.mts`,
`.prettierignore` (oxfmt reads the one in its working folder) and
`.editorconfig` (oxfmt reads the nearest from its working folder up).
With `-c` only the files the commands name and their working folders'
ignore and editor files take effect, and those are configuration paths
(`packages/twenty-server/.oxlintrc.json`, `.oxfmtrc.jsonc`,
`packages/twenty-server/.prettierignore`); the names cover the same
tools run without `-c`, as a configuration an agent declares may run
them (ADR-080 D5), and the walk of a probe pod. The list is exact
bytes: `.OXLINTRC.json`, `x.oxlintrc.json`, `.oxlintrc.json.bak`,
`.oxlintrc.i18n.json` and look-alikes pass (pinned by
`oxc_config_name_near_misses_pass`). The acceptance calls the verifier's
`check_config_name`, so the two lists cannot drift.

Cost, on the histories of both replicas (non-merge commits whose
subject matches ADR-075 D1's fix pattern, file names without rename
detection): Twenty 5 of 4,427 fix commits since 2022-12-01 (0.11 %),
all of them `.oxlintrc.json`; Cal.diy 0 of 4,986.

**Known limit.** `vite.config.*` is not refused: oxlint reads a
`vite.config.ts` only at the root of its lookup without `-c`, and 37 of
Twenty's fix commits (0.84 %) and 23 of Cal.diy's (0.46 %) change one.
A check an agent declares without `-c` may read one a fix changes; the
per-fix probe (ADR-084) still sees a check that stops reading a file.

### D5. Memory

The lint with type information holds more than the run pods of ADR-077
D6 (10 GiB) gave. `memory.peak` is no measure: it counts page cache and
stood at the limit through the checks at 10 and at 12 GiB alike, and at
10 GiB a single-threaded oxlint was killed by the pod's OOM. The
measure is the largest unreclaimable part of the pod's memory, `anon` +
`shmem` + `kernel` of `memory.stat`, sampled every 50 ms from the
runner's side. With tsgolint's Go runtime unbounded it reached
10.59-10.73 GB on x86_64 and 11.13-11.68 GB on arm64; under
`GOMEMLIMIT=4GiB` 9.08-9.84 GB; under `GOMEMLIMIT=2GiB` 8.81 GB and
9.13 GB, the lint then 1.7 times slower (79.9 s against 46.5 s on
x86_64, 35.5 s against 20.3 s on arm64). tsgo alone held 7.8-8.4 GB.

So (operator, STOP 2) the lint runs with `GOMEMLIMIT=2GiB` and the 1.4
margin of ADR-075 D5 applies to the unreclaimable peak. `checks_memory`
runs each declared check once more in the main pod, samples it and fails
when the peak times 1.4 is over `memory_bytes` or the run adds a `max`,
`oom` or `oom_kill` event. Measured with the final commands in 6 runs
per leg (Record): the lint 8,792,129,536-9,166,753,792 B on x86_64 and
9,658,400,768-9,967,439,872 B on arm64, the typecheck
8,234,860,544-8,757,866,496 B on both, no event in any run.

The first choice, 13 GiB = 13,958,643,712 B, the Prepare pod's, holds a
peak up to 13,958,643,712 / 1.4 = 9,970,459,794 B: 3.0 MB above the
largest arm64 run, where the six arm64 runs spread over 309 MB,
so by review run 1 of PR #379's estimate about one run in seven would
fail `checks_memory` by chance. So (operator, review run 1) the run pods
get 14 GiB = 15,032,385,536 B, which holds a peak up to
15,032,385,536 / 1.4 = 10,737,418,240 B (10 GiB): 769,978,368 B above
the largest of those runs, 2.5 times the spread. The PR's second run in
14 GiB pods (Record) then gave a new arm64 maximum, 9,971,044,352 B,
whose 1.4 times, 13,959,462,092 B, is 818 KB over the 13 GiB pods'
13,958,643,712 B, so it would have failed there; it is 766,373,888 B
(766 MB) under the 14 GiB bound. The limit is a ceiling, not a
reservation: the pods' `memory.current` stayed at or under
10,977,845,248 B in every run, and the hosted runners have 16 GB, so a
pod that grew to the limit would press the host before its own OOM
killed it; `checks_memory` fails first, at 10 GiB unreclaimable.

Rejected: 12 GiB, the plan's pre-approved ceiling (its bound,
9,203,501,348 B, is under the 2GiB measurements' margin); 13 GiB (above);
a margin below 1.4 at 13 GiB, which would loosen ADR-075 D5's rule for
one replica; dropping the
type-aware rules, which would need a configuration of our own derived
from Twenty's.

### D6. The declarations the typecheck reads

On the base after setup tsgo reported 30 TS7016 errors, all in the
server: 14 for twenty-emails, 2 for twenty-client-sdk and 1 for
twenty-sdk, whose `types` exports name `dist` declarations setup did not
build, and 13 for `semver`. Setup now builds the three workspaces'
declarations as their build targets do, tsgo with each target's own
arguments and then tsc-alias, from each package folder (0.3-0.9 s per
step); twenty-sdk's target then bundles its sdk declarations with
rollup, which the server's imports do not need and the focus does not
install. The server depends on semver 7.6.3, and @types/semver, 7.7.1 in
Twenty's lockfile, comes only through `twenty-cli`'s devDependencies,
which the focus leaves out; a prepare step installs that version with
npm from a lockfile with the registry's sha512 integrity (Yarn's
lockfile checksum is of its cache archive, not of the tarball) into a
folder under `/tmp` and copies it into the install's `node_modules/@types`,
where TypeScript looks for it, failing when the install already has it
(operator, STOP 2). It is sealed with the install, and every path
through a `node_modules` folder is refused in a fix already (ADR-075
D1). Rejected: adding `twenty-cli` to the focus, which installs a
workspace and its dependencies the replica does not run for one
declaration package.

With both, the base is clean on both legs: in all 24 pod K and main
pod runs of the Record (12 per leg) the lint and the typecheck exited
0, `Clean`, the lint printing 116 B and the typecheck nothing. The six
steps took 0.1-0.9 s each.

### D7. The limits

Rules fixed before the measurement (plan, STOP 1):

- **`wall_ms`** = 6.2 × the slowest clean run, rounded up to a whole
  minute (6.2 as in ADR-075 D5). In pod K and the main pod the lint took
  48.0-78.3 s and the
  typecheck 25.2-53.6 s in the Record's clean runs, so the lint gets
  6.2 × 78.3 = 485.5 s → 540,000 ms and the typecheck 6.2 × 53.6 =
  332.3 s → 360,000 ms.
- **`output_bytes`** stays 8,388,608 while a clean run prints at most
  1/8 of it, 1,048,576 B: the lint printed 116 B, the typecheck 0 B, so
  it stays. oxlint prints every finding (2,000 in one file of ours,
  239,024 B, the longest line b = 120 B), so a red base's whole output
  fits for N = floor(1,048,576 / 120) = 8,738 findings; past the
  bound the exec fails and the gate fails closed.
- **The job.** If Twenty's slowest job exceeds 90 minutes,
  `timeout-minutes` = 2 × the slowest, rounded up to 10 minutes, at most
  360. Twenty's jobs took 61.8-94.3 minutes on x86_64 and 75.8-77.1 on
  arm64 (the 94.3 the slowest runner, its checks 1.6 times the
  fastest's), so `timeout-minutes` = 2 × 94.3 = 188.6 → 190, for all
  three replicas' jobs, which share it.

### D8. What the acceptance shows

`replica::twenty` runs the gate's checks as ADR-075's acceptance runs
Cal.diy's (pod K and the main pod clean with equal statuses, pod P with
a plant per check, pods L and T of the code-check probe, the per-fix
probe), with Twenty's cases: plants in files of our own (`debugger;` and
a string assigned to a `number`); a per-fix case on three places, one
under the server's `src` that both checks read, one in a folder the
server's ignore patterns name that only the typecheck reads, one under
twenty-shared's `src` that neither reads (the server reads its
declarations), so the lint is `NotRead { places: 3, missed: 2 }` and the
typecheck `NotRead { places: 3, missed: 1 }`. Twenty's own evidence
(`twenty_checks.rs`) then runs in the main pod: `checks_memory` (D5);
each lint layer alone on a file of ours, oxlint's `no-debugger`,
tsgolint's `typescript/no-floating-promises`, the plugin's
`twenty/no-miscased-acronym-in-identifier` (chosen because its spec is a
plain identifier rule a one-line file triggers) and oxfmt on a
mis-indented line, each exiting 1 and naming its rule or file;
`plants_are_formatting_neutral`, `oxfmt --check` exiting 0 with each
plant on the drawn places the lint's oxfmt formats and on every
candidate there with no line ending in `;` (D9), where the plants as
written before D9 must be reported; `checks_write_nothing` with the
lint's trace (every workspace path its Node processes load, read or look
up is sealed or a runner path); and oxlint's print limit, which prints
every one of 2,000 findings in one file. ADR-080 D2's lint plant has
three rules; with `correctness` off only `no-debugger` fires on Twenty.
Every line prints counts and exit codes only.

### D9. The plants' statement style

ADR-080 D2 wrote a plant's statements without `;` in a file with no line
ending in `;`, so a formatter-aware lint would find no style issue in
the other pod. A file can have no such line in a project that ends its
statements in `;`: 44 of the server's 107 `*.enum.ts` files at the pin
are enums alone (review run 1 of PR #379, about 0.27 % of the server's
drawable places; the acceptance counts 73 candidates under the server's
`src` and `test` with no line ending in `;`, Record), and oxfmt, whose
default is `;`, reports the plant there. Pod T's lint then reads a
finding the type plant never meant, and `plants_are_formatting_neutral`
fails.

A plant now ends its statements in `;` when a line of the file does,
and also when no line ends a statement without one: a line whose code
(before a ` //` comment, outside a block comment, not a decorator) ends
in an identifier or number character, `$`, `)`, `]` or a quote. A file
that tells no style that way, an enum or a declaration of braces and
commas alone, an empty file or comments alone, gets `;`, the default of
Prettier, oxfmt and Biome. Where the old rule gave `;` nothing changes;
a file of a project without semicolons tells its style by its imports
and statements. Both plants still take the same style in one file, so
they stay equal in size (ADR-080 D2).

Known limit: a file that tells no style in a project without semicolons
(an enum alone there) now gets `;`, which a formatter-aware lint of
that project reports; the style is the project's, not the file's, and
no replica declares it. Without a lexer, a ` //` inside a string cuts a
line early and a block comment opened mid-line is read as code. Rejected:
a statement style declared by the replica, a format change for a case
the default covers on every replica so far; leaving such files out of
the draw, which would leave a project without semicolons with no
place.

## Record

Measured by `replica-acceptance` dispatches on the PR branch, both legs,
three dispatches at a time on the same commit (two through temporary
branches, deleted after): runs 50413749145, 50413753674 and
50413757351 (the checks' memory and limits, before a test fault in
pod P's planted workspace, since fixed, ended them) and 50421784637,
50421787627 and 50421790860 (green, every figure below). Six runs per
leg; ranges over all of them where a figure ran in both rounds.

| Figure | x86_64 | arm64 |
|---|---|---|
| lint, pod K and main pod (s) | 49.4-78.3 | 48.0-53.7 |
| typecheck, pod K and main pod (s) | 25.2-53.6 | 26.7-34.4 |
| both checks in 12 pods per leg | `Clean`, exit 0 | `Clean`, exit 0 |
| lint's unreclaimable peak (B) | 8,792,129,536-9,166,753,792 | 9,658,400,768-9,967,439,872 |
| typecheck's unreclaimable peak (B) | 8,234,860,544-8,641,658,880 | 8,414,003,200-8,757,866,496 |
| `open_checked`, pod K and main pod (s) | 126.0-203.8 | 139.9-157.0 |
| of which the checks (s) | 78.6-131.9 | 76.3-86.7 |
| probe pods L and T, second round (s) | 119.9-206.1 | 134.9-153.1 |
| per-fix probe pods, second round (s) | 119.5-197.9 | 128.7-158.6 |
| lint layers, each exit 1 naming only its rule | 4 of 4 | 4 of 4 |
| print limit: 2,000 findings | 239,024 B, all | 239,024 B, all |
| files the checks write | 0 | 0 |
| job (min) | 61.8-94.3 | 75.8-77.1 |

Pod P: both checks `Findings` naming the planted file and no marked
file; the plugin source that throws never reached the lint (the trace
executed one workspace path, the sealed bundle). Pods L and T: the lint
reported L and stayed clean on T, the typecheck the other way round
(TS2345 on T). The per-fix case: the lint `NotRead { places: 3,
missed: 2 }`, the typecheck `NotRead { places: 3, missed: 1 }`, in
every run. One of 8 drawn places lay under the server's `src` or
`test` and was read by both checks; oxfmt reported none of the plants.

After review run 1 the PR's own run, 50479938266, ran the 14 GiB pods
and D9's plants on both legs, green: the lint took 63.2-65.6 s on
x86_64 and 49.0-49.4 s on arm64 in pod K and the main pod, the
typecheck 41.6-43.1 s and 30.6 s, both `Clean`; the lint's
unreclaimable peak was 9,145,036,800 B and 9,899,798,528 B (× 1.4 =
12,803,051,520 B and 13,859,717,939 B of 15,032,385,536 B), the
typecheck's 8,290,852,864 B and 8,637,669,376 B, with no event. 206 of
the 40,180 candidates the content skip keeps have no line ending in
`;`, 73 of them under the server's `src` or `test`; with D9 oxfmt
exited 0 on all 73 with each plant, and with the plants as written
before D9 it exited 1 naming all 73, for each plant. The jobs took
83.7 minutes on x86_64 and 77.5 on arm64.

The PR's second run, 50488155942, on the same code, green on both legs:
the lint took 69.5-71.8 s on x86_64 and 51.0-52.6 s on arm64 in pod K
and the main pod, the typecheck 35.1-37.8 s and 31.4-34.9 s, both
`Clean`; the lint's unreclaimable peak was 9,003,696,128 B and
9,971,044,352 B, the largest of every run (× 1.4 = 12,605,174,579 B and
13,959,462,092 B of 15,032,385,536 B), the typecheck's 8,444,022,784 B
and 8,372,637,696 B, with no event; the plant figures as in the first
run (73 files, exit 0 with D9's plants, exit 1 naming all 73 before
it). The jobs took 81.8 minutes on x86_64 and 79.0 on arm64.

## Consequences

- A Twenty fix now passes only with the server's lint, formatting and
  typecheck clean, as upstream's CI requires. Cost per fix (estimate
  from the Record): the checks in pods B and F, 2 × 76.3-131.9 s =
  152.6-263.8 s, and the per-fix probe's pods (ADR-084), one per
  changed file and at most 2 base pods, 119.5-197.9 s each, so a
  one-file fix adds 272.1-857.5 s to ADR-077 D6's 627.8-1,401.8 s,
  15.0 to 37.7 minutes in all.
- A fix the agent left unformatted fails the gate; the agent pod holds
  oxfmt in its sealed `node_modules`, and formatting is the playbook's
  job.
- The lint's evidence for the code-check probe is the union of oxlint
  and oxfmt. With D9's style oxfmt reports no plant on the drawn places
  and on the server's files with no line ending in `;`, which
  `plants_are_formatting_neutral` checks on every run, so a place the
  lint covers is one oxlint read; a plant on a line D9's heuristic
  misreads could still read as an oxfmt finding.
- Ten more names are refused at any depth on every replica that
  declares a check: 0.11 % of Twenty's fix commits and none of
  Cal.diy's.
- The run pods take 14 GiB and the lint runs about 1.7 times slower
  under `GOMEMLIMIT`.
- Every replica's plants take `;` in a file that tells no style (D9);
  Cal.diy's lint reads no formatting, so its probe reads as before.
- Every pod's setup runs six more steps (D6).

## Alternatives considered

- **oxlint only** (no `oxfmt --check`): the gate would pass fixes the
  customer's CI fails. Rejected at STOP 1.
- **Running the tools from the root**: the server's relative ignore
  patterns and overrides then do not apply (9,079 errors on the base).
- **oxlint's default format**: its multi-line diagnostics name the file
  relative to the working folder too, and the unix format gives one
  line per finding (2,000 findings 233,273 B against 484,329 B).
- **The plugin built in setup**, **`twenty-front` in the focus**, **12
  GiB**, **no type-aware rules**, **`twenty-cli` in the focus**: see D2,
  D3, D5 and D6.
