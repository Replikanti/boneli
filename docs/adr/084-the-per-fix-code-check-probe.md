# ADR-084: The per-fix code-check probe

- Status: accepted
- Date: 2026-12-16

#296. Since ADR-075 the fix gate runs the replica's lint and typecheck in
pod B (the base) and pod F (the base with the fix), and a check that is
clean on F is `Passed`. ADR-080's build-time probe shows that a kept
check reacts to its input somewhere in the repository. Neither shows that
the check read the files this fix changes. Two gaps follow:

1. **Partial coverage.** A check may not read a file the fix changes (a
   folder outside its paths, a `tsconfig` that does not include it). The
   gate then reports `passed` for a file nobody checked.
2. **A fix that switches a check off** through a file the check's
   `config_paths` do not list (ADR-075 known limit 3, ADR-080 known limit
   1, T6): an `extends` or plugin chain the operator did not list, any
   module an ESLint flat config imports, or code that changes what the
   tool concludes. The check is then clean on F because it no longer
   reads the fix's code.

Today both are invisible: `fix_gate` passes an optional check that is
`NotConfigured` exactly as one that is `Passed`, so the report claims
more than was checked. This ADR adds a probe per fix: after the gate's
last test pod, the ADR-080 plants are appended to the files the fix
changes, in pods of their own, and a check counts as passed only when it
was clean on F and reported its plant in every changed file that could
carry one. A miss on a file the fix modified is probed once more on the
base when the check is clean there; a check that reads the file there and
not with the fix was switched off by the fix and fails the gate.

The issue lands in two pull requests (#296 STOP 1, decision C). Part 1
(this ADR as `proposed`) adds the types, the run log and the report:
`CodeCheckStatus` replaces `CheckStatus` in `FixChecks::lint` and
`typecheck` (D6), and since nothing probes yet, a check clean on F is
`NotConfigured(NotProbed)`, so main reports no `Passed` code check until
part 2. Part 2 adds the probe (D1 to D5), measures it on Cal.diy and
accepts this ADR with its Record.

It amends, without editing it, ADR-075 D3's table: a clean F is `Passed`
only with the probe of D5, as ADR-052 amended ADR-048. It also amends
ADR-069 D5 and ADR-081 D5 (the run log goes to version 5, D6) and the
`Passed` label of ADR-014 D8's results table (D6).

## Context

What the fix cannot change, and so what a switch-off has to go around:
the runner paths, which hold each check's `config_paths` and the paths
its command names (`runner_paths::check`, ADR-065 D5); the configuration
names refused at any depth (`runner_paths::check_config_names`, ADR-075
D1); and every path a base link toward a runner path enters (ADR-079
D4). On Cal.diy's operator checks the lint reads only `biome.json` (a
refused name) and its 11 command paths, and the typecheck's `extends`
chain and setup's files are in `config_paths`, so only the code-level
route is left there (a global augmentation that loosens `Math.max` hides
the type plant and a real TS2345 alike). An agent-declared check
(ADR-080 D7) has whatever `config_paths` the agent wrote.

`Replica::probe_checks` (ADR-080 D3) already runs the declared checks on
a workspace with planted bytes written only around the check runs, never
before setup, and destroys its pod before it returns; its contract clause
`probe-checks-sees-the-workspace` pins that it reads the workspace it is
given. Given F's snapshot, a switch-off in F's tree is in effect in the
probe pod too.

A failed fix gate ends the run with no other attempt
(`crates/boneli-domain/src/run.rs`, `gate_failed`, `State::done(Outcome::GateFailed(..))`),
so a false failure costs a good fix.

## Decision

### D1. Places and the size rule

A changed path is a place for a check when its entry after the fix is a
regular file (`File` or `Executable`; a mode-only change counts) and it
passes ADR-080 D1's path rules (no declaration extension, no component
starting with `.`, no `node_modules` component, no `.config.` in the file
name, nothing at or beneath a runner path, at most 1,024 B), with two
changes:

- Instead of ADR-080's suite-routing rule only the reproduction test's
  own path is left out. The verifier holds a `PreparedId`, not the
  configuration `Replica::suites` needs; another test file the fix
  changes is a place, and no test runs in a probe pod.
- The extension family is per check: the lint takes TypeScript and
  JavaScript; the typecheck takes TypeScript only when F's tree has a
  TypeScript candidate (ADR-080 D1's family), else both. In such a
  TypeScript-only tree a changed JavaScript file is still no typecheck
  place, but it is unprobeable for the typecheck (below): `tsc` reads it
  under `allowJs` or `checkJs`, so leaving it out without a count would
  let `Passed` hide that it was never probed.

The plant goes into the changed file itself: the fix's bytes with the
plants appended (D2). A sibling file would show that the check reads the
folder, not the file (a per-file exclude such as `**/*.stories.tsx`
passes a sibling), and ADR-080 rejects a new file for the same reason.

**The size rule counts the plants.** A file is a place only while its
planted bytes are below 1,048,576 B (`MAX_PLACE_BYTES`, Biome's
documented default `files.maxSize`, as ADR-080 D1). Biome 2.3.10 skips
a file of `files.maxSize` bytes or more, not only above it: measured at
the review of PR #320, a file of 1,048,575 B was read and one of
1,048,576 B skipped with exit 0, and the same at a configured limit of
2,000 B. A skipped planted file reads as a miss with the fix. ADR-080 D1
keeps its inclusive check on the unplanted bytes, because there a
skipped place costs a blind place and nothing else. With both plants,
LF line ends, `;` and no trailing whitespace the plants add 245 B (the
lint plant 2 + 120 + 1 = 123, the type plant 122 more after the
trailing line end is trimmed), so the largest such place is
1,048,330 B; with CRLF they add 266 B, so 1,048,309 B. The rule is
checked on the planted output itself, never by a constant, so a plant
text that changes cannot move the bound unnoticed. The limit can also
be set lower in the repository's own configuration, which no constant
of ours can follow; D4's padding keeps such a limit from giving a false
`SwitchedOff`, and a fix that grows a file past the tool's own limit
reads `NotRead`.

A changed path whose entry after the fix is a regular file of the check's
extension family, that is not the reproduction test and is not a place,
is *unprobeable*: a path rule refuses it (a declaration extension, a
`.config.` file name, a component starting with `.`, a `node_modules`
component, over 1,024 B), its content does (planted bytes at or over
the bound, fix bytes that are not UTF-8 or hold one of ADR-080 D1's six
suppression tokens), or `RelativePath` does. For the typecheck in a
TypeScript-only tree, a changed regular JavaScript file that is not the
reproduction test is unprobeable too, once, whatever it is for the
lint (it stays a lint place). A runner path cannot occur here: the gate
refuses a fix that changes one, a path above one or one beneath one
before any pod (ADR-065 D5). So `NoPlace` (D5 row 7) means the fix
changed no file of the check's family but the reproduction test, and for
the typecheck no JavaScript file either, and a check is `Passed` only
when every other changed file of its family was a place.

### D2. Plants

ADR-080 D2's plants and its style rules (line end, `;`, byte order mark,
equal size), each check's plant appended to the place, lint first. The
same function builds the plants for the place pods and the base pods, so
both carry the same text by construction.

### D3. Pods and their order

The probe pods open after the gate's last test pod (F2 on a pass), so
ADR-076's measured chain B, T, F, T2, F2 is unchanged and no test runs
after a probe pod. Order: B, T, F, T2, F2, then the place pods in
ascending path-byte order (or the one aggregate pod), then the base pods.

- **One pod per place, at most 4** (decision A). Each pod plants one
  place on a fresh `Git::snapshot` of the fix, so each check's exit code
  says whether it read that file. Above 4 places: one pod with every
  place planted (the aggregate pod), which shows that the check read at
  least one of them and nothing per file. The cap counts the changed
  files that are a place for at least one probed check, each once, since
  a pod plants a file for every check it is a place for. In a tree with
  both languages the lint can have 5 places and the typecheck 3 of them:
  that is 5 files, so both checks take the aggregate pod.
- **Why 4.** (P + 2) × 196.1 s ≤ 1,248.9 s gives P ≤ 4.37, and
  6 × 196.1 s = 1,176.6 s: with at most 2 base pods (D4) the probe at
  most doubles the slowest measured gate with checks on Cal.diy (ADR-075
  D5: 642.3-1,248.9 s; 196.1 s is the slowest measured probe pod with
  both checks and setup, ADR-080's pod L on x86_64 in run 49736303364,
  the Record; before it 191.0 s, run 49338086361, gave P ≤ 4.5). The
  1,248.9 s gate was not re-measured on those slower runners. ADR-013
  D8's merged human fixes change a median of 2 files (p90 12) including
  tests and non-code files, so most fixes stay under the cap. At 5 the
  worst case exceeds the doubling; at 3 more fixes fall to the aggregate
  pod, which claims nothing per file.
- The probe runs only when `reproduction_test`,
  `reproduction_test_unchanged` and `previously_green_tests` are `Passed`
  and at least one check is clean on F: the gate fails at an earlier field
  otherwise, and the pods would cost time for nothing.
- Before any pod, with a declared check, `Replica::check_commands` must
  name exactly the `code_checks` checks, each once (ADR-080 D9's rule),
  else the gate ends with a `JobFailure`; the probe needs each check's
  `after_setup` to read a skip (D5 row 4).

### D4. The base reference

Only a check whose outcome in pod B was `Clean` has a base reference. For
such a check, a missed place whose entry at the base is a regular file
whose base bytes are accepted (D1's content rules) and whose planted base
bytes pass the size rule is planted once more, on a fresh snapshot of the
base, with the same plants its place pod had; all of the check's such
places go into one base pod. **Padding.** When the planted base bytes
are shorter than the same file as planted in its place pod, the last
plant's closing comment is extended by `PLANT_FILL` before its line end
to that size: the plants' text stays the same, the fill stays inside a
comment so the file still parses, and both versions fall on the same
side of any size limit of the check, the default one or one the
repository configures. A file the fix pushed over the limit is then
skipped on the base too and stays `NotRead`; without the padding the
base's smaller file is read and gives a false `SwitchedOff`, which
costs a good fix. `ProbeFile::base` stays the file's real base bytes.
Dropping the base reference for fixes that grow a file instead would
remove the switch-off check from most fixes, since most fixes grow the
files they change. A base whose planted bytes are longer is not cut;
over a limit it is skipped there and the place stays `NotRead`. A plant reported there means the check reads
at least one of them on the base and read none of them with the fix: the
fix's change stopped the check reading it, the check is
`Failed(SwitchedOff { missed })` with `missed` the number of files
planted in that base pod, and the gate ends
`FixCheckFailed(Lint|Typecheck)` (decision B). One exit code per check
cannot say which of the planted files was read, so `missed` claims at
least one of them, never all. The base reference pins the cause on the
fix's own change; without it a fix that moved a file out of a check's
scope and one in a folder the check never read look the same.

For a check whose outcome in pod B was `Findings` or `Broken` (a red or
broken base that F's outcome leaves clean), a miss stays `NotRead` and no
base pod opens for that check: a plant on such a base would be judged
against the base's own findings or broken run, which say nothing about
the plant (known limit 7).

Both checks with the same non-empty set of such places share one base
pod; otherwise each non-empty set gets its own, lint first, and each
pod's run of the other check is ignored. So there are at most 2 base
pods, and only on a miss of a check that was clean in pod B. A base place
the base pod skips (setup changed it) gives no evidence, never
`SwitchedOff`.

The base reference cannot tell the two cases apart for a file the fix
adds (no base file, and `probe_checks` writes only over an existing
regular file, ADR-080 D3; known limit 2) or for a file the fix does not
change (no place; known limit 6).

### D5. The judge

For each declared check, after ADR-075 D3's table:

- F `Findings` on a clean B: `Failed(Findings)`. Any other non-clean F:
  `Unknown(Outcomes)`. No probe.
- F `Clean` and an earlier field not `Passed`: `NotConfigured(NotProbed)`,
  no probe pod.
- F `Clean` and the three earlier fields `Passed`: the first row that
  holds.
  1. The check's base pod, which only a check `Clean` in pod B has (D4),
     reports `Findings` for it: `Failed(SwitchedOff { missed })`, with
     `missed` the files planted there.
  2. Any probe run of the check, in a place pod or in its base pod if it
     has one, is `Broken` after `code_checks::outcome` checks it against
     its exit: `Unknown(ProbeBroken)`.
  3. A place where the check's run was `Clean` (a miss), with no base
     pod or a clean one: `NotConfigured(NotRead { places, missed })`,
     `missed` at most `places`. Both count only places the check's runs
     saw planted, never one row 4 speaks of.
  4. A place the probe skipped because setup changed it, for a check with
     `after_setup = true`: `NotConfigured(SetupChangedPlace { places })`.
     That run saw no plant, so it is neither a hit nor a miss, in a
     place pod and in the aggregate pod alike, and the place never goes
     to a base pod for that check; a check before setup keeps its run.
  5. Above the cap and the aggregate pod `Findings`:
     `NotConfigured(TooManyPlaces { places })`, with `places` the files
     the cap counted (D3), over both checks. An aggregate `Clean` shows
     that the check read none of the places it saw planted, so each of
     those is a miss, and a place setup changed is not (row 4): an honest
     fix of a tracked file that setup writes again would otherwise be
     planted on the base, where setup leaves the file as it is, and read
     there as a false `SwitchedOff`. The misses take the base reference
     as any miss does, and a base pod's `Findings` gives `SwitchedOff`
     with `missed` the places planted there, of which the check reads at
     least one on the base, as for place pods.
  6. An unprobeable changed file (D1), for the typecheck in a
     TypeScript-only tree also a changed JavaScript file:
     `NotConfigured(Unprobeable { files })`.
  7. No place: `NotConfigured(NoPlace)`; the fix changed no file of the
     check's family but the reproduction test, and for the typecheck no
     JavaScript file either (D1).
  8. Otherwise `Passed { places }`: clean, and read every changed file it
     could be probed in.
- Not declared: `NotConfigured(NotDeclared)`.

The order puts the evidence against the fix first (a switch-off is a
fact about the fix whatever else the probe saw), then a run that says
nothing, then the coverage reasons from the most specific to the least.
The probe can only demote a `Passed`, never promote: the B and F
statuses are computed before any probe pod. Every `probe_checks` error
is a `JobFailure` naming the pod, as is a run set that is not one run per
declared check and a `skipped` that is not a subsequence of the given
files; counts convert with `u32::try_from`, and a failure there is a
`JobFailure`, never a wrap.

### D6. Types, run log and report

**Types** (`boneli-domain::gate`): `CodeCheckStatus { Passed { places:
NonZeroU32 }, Failed(CodeCheckFailure), Unknown(UnknownCause),
NotConfigured(NotConfiguredReason) }`, `CodeCheckFailure { Findings,
SwitchedOff { missed } }`, `UnknownCause { Outcomes, ProbeBroken }`,
`NotConfiguredReason { NotDeclared, NotProbed, NoPlace, Unprobeable {
files }, NotRead(Misses), SetupChangedPlace { places },
TooManyPlaces { places } }`, every count `NonZeroU32`. `SwitchedOff`'s
`missed` counts the changed files planted on the base because the check
did not read them with the fix, at least one of which it reads on the
base (D4). `Misses` holds `NotRead`'s `places` and `missed` as one
checked value: `Misses::new` refuses a `missed` above `places`, so no
value with more misses than places can be built, and the in-memory
store, the file store and the report accept the same values (part 2;
the run log's form and version stay as below). It replaces `CheckStatus` in
`FixChecks::lint` and `typecheck`, so a `Passed` without a probe count
cannot be built and every `NotConfigured` carries its reason.
`fix_gate` judges `CodeCheckStatus::check_status()`, so the gate's rule
is unchanged: an optional `NotConfigured` passes, `Failed` is
`FixCheckFailed`, `Unknown` is `FixCheckInconclusive`. The verifier port
keeps returning `FixChecks`; no port signature changes.

**Run log, version 5.** The lint and the typecheck are objects in the
codec's convention for enums with data:
`{"kind":"Passed","places":n}`,
`{"kind":"Failed","failure":{"kind":"Findings"}}`,
`{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":n}}`,
`{"kind":"Unknown","cause":"Outcomes"|"ProbeBroken"}`,
`{"kind":"NotConfigured","reason":{"kind":"NotRead","places":n,"missed":n}}`
(a reason without data is `{"kind":"NotDeclared"}`). The other three
fields keep their names. Decoding is strict as for every other value: an
unknown kind or key, a count of 0 in any field, a count above `u32::MAX`
and a `NotRead` whose `missed` exceeds its `places` are refused. A version 4 log is refused by its version with "a log before
version 5, whose lint and typecheck passes were not probed per fix", as
ADR-069 D5 and ADR-081 D5 did: reading one would record a `Passed` the
gate no longer gives, and no run log exists outside tests (nothing but
the replay gate writes one yet). The deepest new path is event,
`checks`, `lint`, `reason` (or `failure`), depth 4, so `MAX_DEPTH` 6 and
`MAX_VALUES` stay. The build log holds no `FixChecks` and keeps its
version.

**Report.** The pull request's Lint and Typecheck rows show a label per
case and reason, with counts only, never a path (a path is
agent-controlled text in a table cell):

| Status | Label |
|---|---|
| `Passed { places: N }` | `passed (clean; read every changed file it could be probed in: N)` |
| `Failed(Findings)` | `failed (findings with the fix)` |
| `Failed(SwitchedOff { missed: 1 })` | `failed (switched off by the fix: 1 changed file read on the base, not with the fix)` |
| `Failed(SwitchedOff { missed: N })`, N > 1 | `failed (switched off by the fix: at least 1 of N changed files read on the base, not with the fix)` |
| `Unknown(Outcomes)` | `unknown (its outcomes on the base and with the fix decide nothing)` |
| `Unknown(ProbeBroken)` | `unknown (a probe run was broken)` |
| `NotConfigured(NotDeclared)` | `not configured` |
| `NotConfigured(NotProbed)` | `not configured (clean, not probed for this fix)` |
| `NotConfigured(NoPlace)` | `not configured (no changed file is one its probe covers)` |
| `NotConfigured(Unprobeable { files: N })` | `not configured (N changed files could not be probed)` |
| `NotConfigured(NotRead { places: N, missed: M })` | `not configured (did not read M of N changed files probed)` |
| `NotConfigured(SetupChangedPlace { places: N })` | `not configured (setup changed a probed file; N changed files probed)` |
| `NotConfigured(TooManyPlaces { places: N })` | `not configured (N changed files, too many to probe one by one)` |

A count of 1 reads `1 changed file`. A `SwitchedOff` above 1 says `at
least 1 of N`: the base pod's one exit code shows that the check read
some of the N planted files on the base, not which (D4). The `Passed` label claims that the
check was clean on the fix and reported its plant in each of the N
changed files that could carry one, and nothing about the files the fix
does not change (known limit 6); the doc of `CodeCheckStatus::Passed`
says the same.

### D7. The numbers

- **4 places per fix** and **at most 2 base pods**: D3 and D4.
- **Below 1,048,576 B** with the plants: D1.
- **Cost** (estimates before part 2; ADR-080 Record, probe pods with
  both checks and setup on the base 168.9-191.0 s, about 3-6 s less with
  one place instead of 8): 0 to 6 more pods per fix gate, none when the
  fix has no place; 165-191 s on Cal.diy for a one-file fix both checks
  read; 330-382 s for a one-file fix outside a check's scope (place pod
  and base pod); 660-764 s for 4 places all read; at most 990-1,146 s
  for 4 places and 2 base pods. Measured since (the Record): per-fix
  pods 91.3-185.1 s, and the slowest probe pod with both checks and
  setup 196.1 s, so at most 6 × 196.1 s = 1,176.6 s for 4 places and 2
  base pods (estimate from that pod). Part 2 measures, on both
  legs of `replica-acceptance`, one place under `packages/app-store`
  (read by both checks), one under `apps/api/v2` (read by neither) and
  the shared base pod, each pod's wall time printed, and states the
  added cost per gate as k × t_place + b × t_base. The Cal.diy job took
  40.0 min (x86_64) and 35.0 min (arm64) in run 49537128178; three more
  pods add about 8.3-9.6 min (estimate), so its 120 min limit stays,
  raised to twice the slowest measured job (rounded up to 10 min) only
  if a measured job passes 60 min.

### D8. Contamination

Every probe pod starts from a fresh snapshot (F's, or the base's for a
base pod) on a new workspace, and `probe_checks` destroys its pod before
it returns, so no file, cache or `/tmp` content of a probe pod reaches
another pod; the dependency layers are read-only. No test runs after a
probe pod (D3). ADR-079's comparison of what an open wrote does not apply
to probe pods: `probe_checks` hands back no pod and no test runs in one
(known limit 4 says what their open can still do). Caches: Cal.diy's
`tsc --noEmit` runs pass `--incremental false`; its two trpc builds may
read the tracked `packages/trpc/tsconfig.server.build.tsbuildinfo`, the
same bytes in F and in every probe pod, which no fix can change
(`*.tsbuildinfo` is refused at any depth, ADR-075 D1) and which tsc uses
for a file only when the file's hash matches, so a planted file is
checked again. Biome keeps no cache, and `.eslintcache` is refused at any
depth.

## Record

Part 2 (#296, PR #320) built D1 to D5, with one addition in D6:
`NotRead`'s two counts are one checked value, `Misses`, whose
constructor refuses a `missed` above `places` (review of PR #315), so
the in-memory store, the file store and the report accept the same
values; the run log's form and version 5 are unchanged. Its review
added three changes before acceptance: the size rule became strict
(D1, Biome 2.3.10 skips a file at `files.maxSize`), base pods pad the
planted base to the planted fix's size (D4), and a changed JavaScript
file in a TypeScript-only tree counts as unprobeable for the typecheck
(D1, D5 rows 6 and 7).

**Cal.diy, both legs, two measurements each** (`replica::cal_diy`, the
per-fix block of `tests/replica/code_checks.rs`), both on commit
ed0b20d8, before the review's changes; the padding adds no pod and the
two places are TypeScript files under the old and the new size rule
alike, so they need no new measurement. The fix appends a line
comment to `apps/api/v2/jest-e2e.ts` (1,635 B, under no lint path and in
no typecheck project) and to
`packages/app-store/AppDependencyComponent.test.tsx` (5,268 B, under
both), the first place-rule TypeScript file in byte order under each
prefix. Every pod is the wall time of one `probe_checks` call (create,
setup for the after-setup typecheck, both checks, destroy), measured on
the runner:

| Run (event) | Leg | P1, `apps/api/v2` | P2, `packages/app-store` | PB both, the base | Probe in all |
|---|---|---|---|---|---|
| 49736303364 (pull request) | x86_64 | 185.1 s | 178.6 s | 182.4 s | 551.5 s |
| 49736303364 (pull request) | arm64 | 169.5 s | 173.1 s | 178.1 s | 526.4 s |
| 49736373685 (dispatch) | x86_64 | 114.9 s | 114.2 s | 114.5 s | 347.9 s |
| 49736373685 (dispatch) | arm64 | 91.7 s | 91.3 s | 92.0 s | 279.7 s |

In all four the outcomes were the same: P1 `Clean` for both checks (lint
`Code(0)`, typecheck `Code(0)`), P2 `Findings` for both (lint `Code(1)`,
typecheck `Code(2)`), the shared base pod `Clean` for both, no place
skipped; so both checks read `NotRead { places: 2, missed: 1 }`, and the
missed file is outside both checks' scope on the base too, which the
base pod shows. The pull-request run's runners were slower throughout:
ADR-080's pods L and T in the same jobs took 187.9-196.1 s (x86_64) and
167.8-173.4 s (arm64), against 114.7-120.5 s and 93.1-94.1 s in the
dispatch.

**Added cost per fix gate**, k × t_place + b × t_base with k the place
pods (at most 4, or 1 aggregate pod) and b the base pods (at most 2):
t_place 91.3-185.1 s and t_base 92.0-182.4 s measured, so 91.3-185.1 s
for a one-file fix both checks read (k = 1, b = 0), 183.3-367.5 s for a
one-file fix outside a check's scope (k = 1, b = 1, sums of the measured
ranges), 279.7-551.5 s measured for this two-file case (k = 2, b = 1),
and at most 6 × 196.1 = 1,176.6 s for k = 4, b = 2 (an estimate from the
slowest measured probe pod, ADR-080's pod L below). D7's estimates
(165-191 s per pod) held for the per-fix pods and were pessimistic on
the faster runners.

**The bounds.** Every per-fix pod measured (P1, P2, PB both) is under
the 191.0 s D3 first took per pod. Two probe pods are not, both
ADR-080's in the pull-request run's x86_64 job: pod L took 196.1 s and
pod L with a place setup compiles 192.1 s, above the 191.0 s of run
49338086361 (pods T 187.9 s and 189.2 s). D3 now takes the slowest,
196.1 s: (P + 2) × 196.1 s ≤
1,248.9 s gives P ≤ 4.37, so the cap stays 4, as approved ("at most
4"); the 1,248.9 s gate was not re-measured on those slower runners.
The Cal.diy jobs took 51.7 min (x86_64) and 46.1 min (arm64) in the
pull-request run and 33.2 and 27.5 min in the dispatch, all under 60
min, so the 120 min limit stays (D7).

**The fixture** (`verifier::gates_end_to_end` in `oci-acceptance` run
49736303386): 94 pods, 10 of them probe pods, 0.92-1.18 s each on
x86_64 and 1.07-1.44 s on arm64; the three probe fixes end as D5 says
(`NotRead { places: 2, missed: 1 }` for both checks; lint
`Passed { places: 2 }` with typecheck `NotRead { places: 2, missed: 1 }`
after the typecheck's base pod; lint `Failed(SwitchedOff { missed: 1 })`
and the gate `FixCheckFailed(Lint)`).

## Consequences

- A check reported `passed` read every changed file it could be probed
  in, on the fix's own tree; a fix that switches a check off for a file
  it modifies fails the gate with the count in the log, on a base where
  the check is clean.
- A fix gate whose fix passes every earlier field opens 0 to 6 more pods
  (D7).
- Run logs of version 4 are refused (none exists outside tests).
- Between part 1 and part 2, main reported every clean declared check as
  `NotConfigured(NotProbed)`; since part 2 that reason is left for a
  clean check whose fix failed an earlier field. The gate's verdicts
  did not change with part 1: an optional `NotConfigured` passes as
  `Passed` did.
- **Known limits.**
  1. **A fix that turns off some rules and leaves the plant's rules on**
     (lint: `noDebugger`, `noDuplicateCase`, `noEmptyPattern`;
     typecheck: TS2345), through an unlisted file, is not caught; no
     plant covers every rule. Closure: ADR-075 D1's names and
     `config_paths` (ADR-075 known limit 3).
     ADR-091 leaves this as it is (its known limit 4).
  2. **A file the fix adds has no base reference**, so a switch-off that
     hides only added files reads as `NotRead`, never `SwitchedOff`.
     Closure: #314 (gap 1), with the port change that lets
     `probe_checks` create a file the workspace lacks.
     ADR-091 D1 closes it: the base pod creates the added file as a file
     of its plants alone, padded to the planted fix's size.
  3. **Above 4 places no per-file claim is made**, and a narrow
     switch-off hidden behind read decoys reads as `TooManyPlaces`.
     Closure: #314 (gap 2, sampling places above the cap).
     ADR-091 D3 replaces the aggregate pod with 4 places drawn by an id
     made after F2, each in a pod of its own, so a narrowed file among N
     places is caught with probability 4/N.
  4. **Probe pods run the fix's setup without ADR-079's comparison**; a
     setup the fix changes that behaves differently in F and in a probe
     pod can mislead an after-setup check's probe. On Cal.diy no fix can
     change setup's files (ADR-075 known limit 4 (a)).
     ADR-091 leaves this as it is (its known limit 4).
  5. **A check built for the plants** passes (ADR-080 known limit 2).
     ADR-091 leaves this as it is (its known limit 4).
  6. **Files the fix does not change are never probed.** A fix can change
     a function in X and, through a file that is neither a refused name
     nor in the check's `config_paths`, make the typecheck skip an
     unchanged Y that no longer compiles; the plant in X is still
     reported, so the check reads `Passed`. The `Passed` label and D6
     therefore claim only that the check was clean and read every changed
     file it could be probed in. Closure: #314 (gap 3).
     ADR-091 D4 narrows it to the unchanged files it does not probe: the
     files a changed file stopped importing and one importer of a changed
     file take the free pods, and one read on the base and missed with
     the fix fails the gate as `SwitchedOff`.
  7. **A base where the check is already red or broken has no base
     reference** (D4), so a switch-off on it reads as `NotRead`, never
     `SwitchedOff`: a fix that clears the base's finding and also stops
     the check reading a file it changes passes the gate, as every
     `NotConfigured` check does.
     Closure: #314 (gap 4).
     ADR-091 D6 closes it where the check's whole output in the base pod
     names the planted file (`SwitchedOff` with `basis: Named`); a tool
     that prints no path keeps `NotRead` (ADR-091 known limit 1).
- **A false `SwitchedOff` costs a good fix** (Context). Known route: an
  honest fix that makes tsc stop reaching a file outside every project's
  `include` by removing its only import while editing it; rare and
  unmeasured, and the log's `SwitchedOff { missed }` names the cause. A
  second one: a fix that adds a module-level `Math` binding to the file
  it changes hides the type plant there and not on the base; unmeasured.
  Closed by design: a planted file pushed to or past Biome's default
  size limit (D1, strict bound) and a file the fix grows past a limit
  the repository configures, whose base copy the base pod pads to the
  same size and so skips too (D4); the remaining truth is that a fix
  that grows a file past the tool's own limit reads `NotRead`, not
  `Passed`. Also closed:
  plants that differ between the place pod and the base pod (D2), a
  base place the base pod skips or cannot plant (D4), a place setup
  changed with the fix, in the aggregate pod too (D5 row 5), and a base where
  the check already reports findings or breaks, whose base pod would
  report the base's own findings rather than the plant (no base pod
  there, D4).

## Alternatives considered

- **A planted run inside pod F.** No extra pod, one more run per check in
  F (92.1-171.4 s on Cal.diy). The port has no in-pod check run by design
  (ADR-075 D2), and a planted run would leave planted-derived output
  (Cal.diy's `packages/trpc/types/`) in the tree that F's tests and
  ADR-079's comparison see.
- **One aggregate pod for all places.** One pod, 165-191 s. One exit code
  per check cannot show that every changed file was read, so a fix of
  two or more files gets no per-file claim, and partial coverage passes.
- **`NotConfigured` for a switch-off**, as the issue filed it. The gate
  would pass a fix that demonstrably stopped the check reading its own
  change; the base reference makes the cause the fix's, so the operator
  chose `Failed(SwitchedOff)` (decision B).
- **A plant beside the changed file.** Shows the folder is read, not the
  file (D1).
- **Keeping `CheckStatus` and adding the reason elsewhere.** A `Passed`
  without a probe would stay constructible, and the run log and the
  report could disagree with the gate about why a check said nothing.

## Accept when

Part 2 lands the probe as D1 to D5 describe, with the edge cases of #296's
plan pinned by tests (one place read by both checks, the cap at 4 and 5,
partial coverage, a switch-off of a modified file through an unlisted
file ending `Failed(SwitchedOff)`, an unchanged file hidden by the fix
still `Passed` as known limit 6 says, a fix on a red base that clears
the finding and also changes a file the check does not read ending
`NotRead` with the gate passing, as known limit 7 says) and `verifier::gates_end_to_end`
in `oci-acceptance` asserting `Passed { places: 1 }` and the switch-off
case end to end; and the Record holds the per-pod times of the Cal.diy
probe (a place both checks read, a place neither reads, the base pod) on
both legs, two measurements each, with the added cost per gate stated as
k × t_place + b × t_base.
