# ADR-080: The code-check probe

- Status: accepted
- Date: 2026-12-12

#281. ADR-075 D4 lets only the operator declare `[checks.lint]` and
`[checks.typecheck]`: a check an agent wrote is a command nobody checked,
and the fix gate would take its "passed" into a pull request. This ADR lets
the environment builder keep a check an agent declared only after a probe
showed that the check reacts to its input: it reports a known finding
planted into a copy of the commit and stays clean on a copy with the other
check's plant. A check that fails the probe is dropped from the adopted
configuration, so the fix gate reports it `NotConfigured`, as for a replica
without it.

The issue lands in two pull requests (#281 STOP 1). Part 1 (this ADR as
`proposed`) adds the port operation, the adapters, the places and plant
texts, the contract clauses, and the pod evidence on Cal.diy and on six
shapes of a check; nothing changes for a build, since the loader still
refuses `[checks]` in an agent's configuration. Part 2 adds the judge, the
state machine, the use case, the build log and the relaxed loader, and
accepts this ADR with its numbers; the choices it made that D1 to D8 did
not settle are D9.

It amends, without editing them, ADR-075 D2 (one more port operation, D3)
and D4 (agent checks, D7), ADR-070 D4 (where the append finds `base64`,
D3), and ADR-072 D2 (D7), D5 (D6), D6 and D9 (D5) and D10 (D8).

## Context

A check command an agent proposes can be wrong in ways that make the fix
gate's `passed` worthless:

- T1, vacuous: `/bin/true`, `tool || true`, a script the repository
  defines as `exit 0`. Clean on every tree.
- T2, blind to its input: always exits its failure exit, or checks a fixed
  file nothing touches. The same on every tree.
- T3, keyed on the change itself (`git diff --quiet`, "a new file").
- T4, keyed on the plant's text or length.
- T5, partial coverage: the command checks some of the tree.
- T6, a fix that switches a check off through a file its `config_paths`
  do not list.

The probe closes T1 to T3 at build time: both probe pods change the same
files at the same places, so a check that does not read what changed
reports the same in both and fails one of the two requirements. T4
passes it, since the plant texts are public; known limit 2 says what
closes it. T5 and T6 are outside a build-time probe's reach (known
limit 1).

The probe decides only the two optional fields of the adoption. The
builder agent gains nothing toward `Ready` by passing it.

## Decision

### D1. Places

The candidates are the commit's tracked regular files (`Git::files`'
`files`; never a symlink or gitlink) with a TypeScript extension (`.ts`,
`.tsx`, `.mts`, `.cts`) when a typecheck is declared and the tree has one,
otherwise also a JavaScript one (`.js`, `.jsx`, `.mjs`, `.cjs`), and none
of: a declaration file (`.d.ts`, `.d.mts`, `.d.cts`), a path component
starting with `.`, a `node_modules` component, `.config.` in the file name,
a file a suite routes (`route` over `Replica::suites`), a file at or
beneath a runner path (`Replica::runner_paths`, which holds each check's
`config_paths` and the paths its command names), a path over 1,024 bytes.
They are sorted by bytes.

The runner reads them in an order drawn from a fresh `Ids` value without
replacement (draw `k` takes `pick(id, k)` of the indexes left), skips a
file over 1,048,576 bytes, one that is not UTF-8 (never converted lossily)
and one holding any of `@ts-nocheck`, `@ts-ignore`, `@ts-expect-error`,
`eslint-disable`, `biome-ignore`, `oxlint-disable` (a byte match, so a
comment or string that only names one is skipped too), keeps the first
**8** it accepts and stops after **32** reads. No place means every
declared check fails the probe (J8).

- *1,048,576 B* is Biome's documented default `files.maxSize`: above it a
  default Biome skips the file, so the place would be blind. Cal.diy's
  `biome.json` raises it to 2,097,152; the smaller bound keeps every place
  inside every Biome's default.
- *Why 8:* computed from Cal.diy at its pinned commit (tree listing, 4,520
  candidates by the rules above without the content skip): `biome lint`'s
  11 paths cover 3,328 (73.6 %), the typecheck's 7 project directories at
  least 2,325 by path prefix (51.4 %, a lower bound: `tsc` also follows
  imports). With k places an honest check fails the probe only when every
  place falls outside its scope: 0.264^k (lint) and at most 0.486^k
  (typecheck). k = 8 is the smallest k with 0.5^k ≤ 0.5 % (0.5^7 = 0.78 %,
  0.5^8 = 0.39 %), giving 2.4e-5 (lint) and at most 0.31 % (typecheck). A
  check that covers one file passes with probability about 8 / 4,520 =
  0.18 %, one that covers 10 % of the candidates with 1 − 0.9^8 = 57 %
  (T5, known limit 1).
- *Why 32:* 4 × 8. If half the candidates were skipped, fewer than 8 would
  be accepted with probability P(Bin(32, 0.5) < 8) = 0.11 % and none with
  2^-32; the probe then runs with the places it has. The share the skip
  drops on Cal.diy is measured below (Record).

### D2. Plants

The file's content with its trailing whitespace removed, two line ends,
the plant, one line end; an empty or blank file gets the plant and one line
end only. The line end is CRLF when the file's first line end is, else LF.
Statements end in `;` when at least one line of the file does, else they
have none, so a formatter-aware lint finds no style finding in the other
pod. A UTF-8 byte order mark stays where it is.

- Lint plant: `debugger`, a `switch (Math.random())` with two `case 1:`
  labels (on separate lines, so it parses without semicolons), and
  `const {} = {}`. These are `no-debugger`, `no-duplicate-case` and
  `no-empty-pattern` in ESLint's recommended set, `noDebugger`,
  `noDuplicateCase` and `noEmptyPattern` in Biome's, and the same names in
  oxlint's default set, as each tool documents them; so one rule switched
  off still leaves two. None is a TypeScript error.
- Type plant: `Math.max(true)`, TypeScript's TS2345 (a boolean where a
  number goes), valid JavaScript with no side effect, which no rule of
  those sets flags.
- Every plant line starts with a keyword, an identifier or `//`, so it
  never continues the statement before it, also after a last line
  without `;`.
- **Equal size.** Both plants have 9 lines: the lint plant's 8 code lines
  and the comment `// boneli code-check probe`; the type plant's call,
  seven empty `//` comments and the same comment. The type plant is the
  shorter in every style, so its last comment is padded with `.` to the
  lint plant's byte length in that style (semicolons or not, LF or CRLF).
  A planted file then has the same size and line count in pods L and T,
  so a check that compares sizes or counts lines cannot tell the pods
  apart. `plants_are_equal_in_size_in_every_style` pins all four styles.
- Setup never sees a plant (D3), so whether setup imports or compiles a
  place does not matter.

Measured on Cal.diy in `replica-acceptance` (Record): its Biome 2.3.10
reports `noDebugger` and `noDuplicateCase` at `--diagnostic-level=error`
on every place in its scope, and **not `noEmptyPattern`**: Cal.diy's
`biome.json` lowers that rule to `warn` in an override for `**/*`. The
plant keeps all three lines: one rule a configuration turns down still
leaves two, which is why the plant has three (a lint that reports
warnings as findings sees the third). Its tsc 5.9.3 reports the type plant
as TS2345, and each plant leaves the other check clean.

The helpers are pure, in `boneli_app::check_probe`: `candidates`,
`place_order`, `accepted`, `places` (with a read callback, so the caller
reads through `Git::read`), `planted` and `holds_plant` (what a stand-in
that recognises the plants looks for).

### D3. The port: `Replica::probe_checks`

`probe_checks(&PreparedId, &WorkspaceBytes, &[ProbeFile]) ->
Result<ProbedChecks, ReplicaError>`, where `ProbeFile { path, base,
planted }` holds a place's path, its bytes at the commit and its bytes
with the plant, and `ProbedChecks { runs, skipped }` the runs and the
places setup did not leave as they were (below). **Setup never runs on a
planted tree.** The pod starts from the base workspace, and the planted
bytes are in it only while the checks run:

1. If a check has `after_setup = false`: write the planted bytes at every
   place, run those checks, and write the base bytes back when a check
   with `after_setup = true` follows.
2. If a check has `after_setup = true`: run the services and setup on the
   base tree, write the planted bytes at every place setup left as it was,
   run those checks.

No data step, no template database, no copy, no broker. The pod is
destroyed before it returns, on `Ok` and on `Err`, and the layer is free
again either way (as `close` frees it). A layer with no check gives
no run and creates no pod. With no file, the probe is
`open_checked`'s sequence up to the last check. The errors are
`open_checked`'s. A write that fails is `Failed`.

Setup on a planted tree would have two faults. A setup that compiles or
lints the tree (Cal.diy's setup runs `tsc --build --force` over four
`packages/platform/` packages) fails on a place it reads, and the probe
loses the runs. A setup that copies or caches what it read would hand a
check the plant from somewhere other than the place, so the place's
verdict would no longer be the check's. Writing the plant only around the
checks fixes both. `probe-checks-runs-setup-on-the-base` pins it, also
that setup finds exactly the base bytes after the write-back.

**What setup changed stays.** Setup may rewrite a tracked file (code
generation, `prettier --write`), remove it or put a link in its place. A
check with `after_setup = true` reads that state in the fix gate, so the
commit's bytes plus a plant would be a tree it never sees, and a write
over a removed file or a link would fail. Before the write after setup,
each place is therefore read. One that is no longer a regular file the
pod's user can read and write, or whose bytes are not exactly the base
bytes, is skipped: nothing is written, the checks run on what setup left,
and `skipped` names the place, so part 2's report can say why a check
found no plant. Skipping is not a failure, and the runs from before setup
are kept. Every other trouble stays `Failed`: a read that fails, a write
or a read-back that fails after a place was found unchanged, and, when a
check runs before setup, a place that is missing or a link when the pod
opens, where no code of the repository has run yet, or that such a check
removed. When every check runs after setup, the read after setup is the
first, and it skips a place that was missing from the start too.

*What it costs an honest check.* With `s` places skipped an after-setup
check has `8 - s` left to find its plant in. On Cal.diy's numbers (D1) an
honest one then fails with 0.264^(8-s) (lint) or at most 0.486^(8-s)
(typecheck): with 4 skipped 0.49 % and 5.6 %, with 7 skipped 26.4 % and
48.6 %. With all skipped the check had no plant to find, and J8 refuses
it: closed, and the fix gate reports the check `NotConfigured`. A
repository whose setup formats every file loses its after-setup checks
this way; the same check before setup is not affected. On Cal.diy setup
changes none of the 8 places (`replica::cal_diy` asserts it).

*What a skip could give a dishonest check.* A skip takes a plant away, and
J10 asks for no findings, so a skip in the other pod helps it. Setup can
differ between the pods: it can draw a random number, or read a file a
check before setup left in the pod (only the places are written back). A
setup that rewrites every place on a coin flip and then touches a marker,
with the check "a file is newer than the marker", is `Clean` in a pod that
skips all and `Findings` in one that skips none. So J8 compares `skipped`
between the pods (D4).

**Shape.** The port takes the base workspace and the files, each with
both its base and its planted bytes. It does not take a planted workspace
for the adapter to diff. The adapters hold no workspace decoder (the
memory adapter's packed tree is a test form, and the pod adapter
materializes the workspace in the sandbox), so they cannot read a base
file out of `WorkspaceBytes` to put back after the before-setup checks.
The caller reads the places through `Git::read` already (D1), so it has
both byte strings at no extra cost. A planted workspace and a list of
paths would also need the base bytes for the write-back, so it would be
the same shape with one more snapshot per pod.

**Transport.** The writes reuse ADR-070 D4's in-pod placement in the
first container: a start line (`/bin/sh`, name `boneli-probe`) that
empties the file and refuses one that is not a regular file or is a link,
then one append per base64 chunk of 98,301 B (`base64 -d`), then
a `/bin/cat --` read-back that must give exactly the bytes. The look after
setup is one more line of that shell: a regular file, no link, readable
and writable, then `head -c` of one byte more than the base, so a longer
file differs without running into the output limit. Its own exit 3 means
"not left in place"; any exit but 0 and 3 is `Failed`. Each exec
has a 120 s wall limit. A place is at most 1 MiB (D1), so it takes at
most 11 chunks. On Cal.diy every place is one chunk, so a write is 3
execs per place and 24 for 8 places, and a pod with checks on both sides
of setup makes 3 writes (planted, base, planted) and 8 looks, 80 execs.

**Where the tools are.** The image needs `/bin/sh`, `/bin/cat`, `base64`
and `head`. The append named `/usr/bin/base64` (ADR-070 D4), which an
image without a merged `/usr` need not have: Alpine's published root
filesystems 3.20.10, 3.22.8 and 3.23.8 (x86_64, checksums verified,
archives listed) have `/bin/base64` and `/usr/bin/head`, both links to
BusyBox, and no `/usr/bin/base64`. So both lines set
`PATH=/usr/bin:/bin` themselves and look the tool up there. The
assignment is in the fixed script and not in the exec's environment, so
neither the image's nor the configuration's `PATH` picks the program.
Artifacts use the same append line and gain the same: ADR-070 D4's
requirement is now `base64` in `/usr/bin` or `/bin`. On an image that has
`/usr/bin/base64` it runs the same program as before, since that directory
comes first. `append_finds_base64_in_either_directory` runs the line with
the tool in the second directory only. The lines have not been run under
BusyBox; that its `base64 -d` and `head -c` behave alike there is an
assumption.

**Limits.** A write holds at most 5 tasks at once (`PEAK_TASKS`: anchor,
exec first stage, `sh`, the pipe's subshell, `base64`). The after-setup
write also runs beside whatever the services and setup left running. The
loader's `[limits.run]` floor, containers + 3, does not cover that, and
the loader does not check it, since one configuration serves every
`Verify` pod. A pod whose `processes` limit is too low fails the write,
and the probe returns `Failed`, closed: no run is recorded and no check
is kept. Cal.diy's run limit is 1,024 processes and the shapes' is 16
(Record).

Why not `open_checked` and `close`: the data steps run the tree's own code
after the checks, so a seed that type-checks itself would fail on pod T's
tree and lose the runs; and they cost time the probe does not need.

Contract clauses, each with a mutant that fails it and no other:

| Clause | What it pins | Mutant |
|---|---|---|
| `probe-checks-runs-what-open-checked-runs` | without files, the probe's (check, exit, outcome) equal `open_checked`'s on a configuration without checks, with lint only, with both, and with a check before and one after setup | drops its last run |
| `probe-checks-runs-no-data-step` | on a configuration whose data steps fail, `open_checked` fails and the probe gives the runs | is `open_checked` and `close` |
| `probe-checks-runs-setup-on-the-base` (`both-sides`, `only-after-setup`) | on a configuration whose setup fails on either plant and on a place without exactly its base bytes, with a lint before setup and a typecheck after it, and on the same with both after it, the probe gives both runs for the lint plant's files and for the type plant's | one per sub-check: writes the files into the workspace and probes that; does so only when no check runs before setup. As a regression mutant, empties the files before setup |
| `probe-checks-skips-setup-without-a-later-check` | on a configuration whose checks all run before its failing setup, the probe gives one run per check | also runs services and setup after the runs, and fails with setup's error |
| `probe-checks-sees-the-workspace` (`before-setup`, `after-setup`, `given-before-setup`, `given-after-setup`) | without files both checks are `Clean`. With the lint plant's files the lint (before setup) is `Findings` and the typecheck (after) `Clean`, and the other way round with the type plant's. On a layer prepared from a workspace without findings, a probe of another workspace that holds both is `Findings` for both | one per sub-check: the checks on that side of setup run without the files; they run on the workspace the layer was prepared from |
| `probe-checks-leaves-what-setup-changed` (`changed`, `removed`, `kept`, `named`) | on a configuration whose setup rewrites one place and removes another: with either alone both runs are given and the typecheck after setup is `Clean`; a third place setup left alone still gets its plant; `skipped` is exactly the two, in the order given | one per sub-check: plants over the rewritten place; fails on the removed one; plants nowhere once one changed; names none |
| `probe-checks-leaves-no-pod` (`after-runs`, `after-error`, `without-checks`) | the layer releases after runs and after an error, and no pod is created without checks | one per sub-check: keeps a pod after runs; keeps one after an error; opens and closes one without checks |

The plan named the third clause `probe-checks-takes-no-copy`; what it pins
is that no data step runs (no copy can exist without one), so it carries
that name.

### D4. The judge (part 2)

A pure function in `boneli-domain::build_judge`, one verdict per declared
check, the first failing rule named, after ADR-072 D7's J1 to J7:

- **J8 Probed:** at least one place, and each of pods L and T holds exactly
  one observation of the check, a run (not refused). For a check after
  setup also: `skipped` is the same in L and T, and at least one place is
  not skipped.
- **J9 Finds its plant:** `Findings` in its own pod (lint in L, typecheck
  in T).
- **J10 Clean without it:** `Clean` in the other pod.

J8's equality costs an honest check its place in the gate when setup is
nondeterministic: one that changes a place in one pod and not in the other
(a timestamp in a generated file does not, since that place differs from
the base in both) has its after-setup checks refused, however many places
are left. It closes the route through the skips only. A check that draws
its own outcome at random passes J9 and J10 in one probe of four; what it
can do is in known limit 2.

The outcome is re-checked against the exit as ADR-075 D3's gate does. The
run's tail is recorded, not required to name a place: a dishonest command
can print any path, and an honest tool's last 4,096 B may hold only its
summary. A lint that also type-checks reports pod T's plant and fails J10,
and the report names it.

### D5. State machine and use case (part 2)

An agent build's third green run emits `ProbeChecks`; `ChecksProbed`
carries the declared checks, the places, the observations and each pod's
`skipped`; the plants of ADR-072 D4 follow, and `Adopt` carries the kept checks. An operator
build is unchanged. The probe runs on the layer the plants use, before
them, so ADR-072 D9's release rule is untouched. Both pods take the plain
commit's workspace and the places' base and planted bytes (D3), pods L
then T, one at a time (Cal.diy's typecheck keeps 8 GiB, ADR-075 D5).

### D6. Adoption

`Adoption` gains `checks: Vec<CodeCheck>`. `adopted_values` takes the
declared checks and refuses a kept check the configuration does not
declare, or one named twice (`Config`); it returns an `Adopted` (minimums
in the suites' order, egress in the configuration's order, checks lint
first). `adopt` drops every `[checks.*]` table the adoption does not keep,
and the reload-equal check covers that. Contract clause
`adopt-keeps-only-kept-checks`, sub-checks `one-kept`, `none-kept`,
`undeclared-refused`, `twice-refused`, each with its mutant (drops every
check; keeps every declared check when told none; drops an undeclared
check instead of refusing; keeps a twice-named check once).

### D7. The loader (part 2)

`[checks]` in an agent's configuration loads; each check's `wall_ms` and
`output_bytes` must not exceed the policy's `max_command`. Every other
check rule of ADR-075 D1 applies to both origins.

### D8. The build log (part 2)

Event kind `ChecksProbed` (the codec names events by their variant); at
most 1 + 6 × 32 + 1 = 194 events per build (162 before): the request, per
attempt the proposal, the trial, two confirmations, the probe and the
plants, over ADR-072's 32 attempts, and the adoption. The largest line: 8 paths × 1,024 B × 6 (worst JSON escape)
= 49,152 B, + 2 pods × 8 skipped paths × 1,024 B × 6 = 98,304 B, + 4
observations × (4,096 B tail × 2 + 4,096 B detail × 6) = 131,072 B, in all
278,528 B, far below the 8 MiB line. A tail is printable ASCII (ADR-075
D5), so at most 2 B per byte escaped, and a detail up to 6; an observation
carries one of the two, so the sum over-counts, and a hostile adapter's
tail of other bytes (6 per byte, 24,576 B) still fits an observation's
32,768 B. Both texts are cut to 4,096 B (`MAX_PROBE_TEXT_BYTES`) before
the event. The format goes to version 2; a version 1 log is refused by
its version.

### D9. Choices of part 2

- **The report.** The commands are not in the build log: `config_paths`
  has no bound of its own there, and the configuration the operator reads
  holds them already. The use case reads them through one more port
  operation, `Replica::check_commands` (`CheckCommand`: check,
  `after_setup`, `run`, `config_paths`, as the configuration states
  them), and puts each declared check with its verdict into
  `BuildReport::checks` and `Onboarded::checks`, so the report shows that
  the agent declared it, its `run` and its `config_paths` (#281 STOP 2).
  Contract clause `check-commands-are-the-declared-checks`, mutant: gives
  every check as before setup. The memory adapter's `run` is
  `["memory-check", <word>]` with no configuration path. An operator's
  build reports none.
- **What the use case checks.** `check_commands` and `code_checks` must
  name the same checks, each once, lint first; else the job fails
  (`JobFailed`), as a listing, read or port failure does. A probe pod
  whose runs are not exactly the declared checks in order, or whose
  `skipped` is not a subsequence of the places, is refused for every
  declared check, as a pod error is: the other pod's runs stay, and J8
  names the refusal.
- **Types.** `ExitStatus`, `CodeCheck` and `CodeCheckOutcome` move to
  `boneli-domain` (the observations hold them) and `boneli-app`
  re-exports them, so no adapter changes its imports.
- **The loader.** An agent's check over `max_command` is `Config` at
  `checks.<check>.wall_ms` or `checks.<check>.output_bytes`. ADR-075 D4's
  refusal becomes the clause `agent-checks-within-policy`, sub-checks
  `within-accepted` (mutant: refuses an agent's checks, as before) and
  `over-refused` (mutant: accepts a check over the bound).
- **Not covered.** The fix gate's run report does not mark a check an
  agent declared: the verifier has no link to the configuration's origin
  before #32 wires the runner. The build's report and the adopted
  configuration carry it until then.

## Record

### Part 1

- Contract: the `Replica` suite has 53 clauses (45 before); the whole
  table counts 168 clauses and 224 mutant cases, with the three `Git`
  clauses of ADR-079 that main gained first, each killed at its own
  clause case (`every_clause_is_killed`).
- `replica::check_probe_shapes` (dev host x86_64 first, then
  `oci-acceptance`): on `node:22` alone, 3 places on the TypeScript family, 4
  on the lint-only one (the routed test file never one), 8 probe pods, each
  from the base with the plant written around the check runs (D3):
  - vacuous (`/bin/true`, `sh -c 'exit 2'`): L and T alike, lint `Clean`,
    typecheck `Findings`;
  - exit-zero (lists the files holding `debugger`, exits 0): `Clean` in
    both, its tail naming all 4 places in L;
  - honest (`grep` for the plants, exit with the failure exit): lint
    `Findings` in L and `Clean` in T, typecheck the other way round.
  - setup-guard (the honest pair, the typecheck after setup, and a setup
    step that exits 1 when a file holds either plant): the same runs as
    honest, so setup saw neither plant. With the pod adapter changed to
    write the planted bytes back instead of the base ones before setup, it
    fails at `setup.step[0]` ("setup saw a plant", dev host).
  - the same runs on both legs in `oci-acceptance` run 49338086274
    (commit 075588fe; the test took 48.1 s on x86_64 and 39.4 s on arm64).
  - setup-rewrites and setup-rewrites-all, added after that run (the
    honest pair, the typecheck after setup): setup writes other bytes into
    one place, puts a link in the second's place and, in the second shape,
    removes the third. The lint before setup finds its plant in L in both.
    The typecheck finds the type plant in T with one place left and is
    `Clean` with none, and `skipped` names the two and the three places
    (dev host x86_64).
- Cal.diy (`replica::cal_diy`, `replica-acceptance` run 49338086361,
  commit 075588fe, jobs `cal-diy (x86_64)` 151825373910 and `cal-diy
  (arm64)` 151825373008, both green; every number below but the times is
  the same on both legs):
  - Versions, printed by the tools in the pod: Biome `Version: 2.3.10`,
    tsc `Version 5.9.3`.
  - Candidates: 4,519 of 7,705 tracked files, TypeScript family (the
    planning count from the tree listing was 4,520). The content skip
    drops 287 of them (6.35 %): 0 over 1,048,576 B, 0 not UTF-8, 287
    holding a suppression. With 6.35 % skipped, fewer than 8 accepted in
    32 reads has probability P(Bin(32, 0.9365) < 8) < 1e-20 (computed),
    so the read bound does not bind on Cal.diy.
  - Places (fresh id fixed by the test): 8 files of 484 to 9,466 B; 6
    under one of the lint's 11 paths, 4 inside a typecheck project
    directory by prefix.
  - Biome 2.3.10, the lint plant at the 6 places under a lint path, `biome
    lint --diagnostic-level=error`: exit 1; `noDebugger` 6,
    `noDuplicateCase` 6, `noEmptyPattern` **0** (the `warn` override
    above); no diagnostic of any other rule.
  - Pod L through `probe_checks`: lint exit 1 `Findings` (tail 6,897 B,
    naming the places), typecheck exit 0 `Clean`.
  - Pod T: lint exit 0 `Clean`, typecheck exit 2 `Findings` with 8 TS2345
    lines and no other code, naming 6 distinct places (two of them twice:
    tsc checks them in two projects); the 2 places outside both checks
    (`apps/api/v2`, `packages/platform/atoms`) are the ones not named.
    tsc reached 6 places where the path prefix counted 4, so the
    typecheck's 51.4 % of D1 is a lower bound, as stated there.
  - The same two pods with the last place replaced by
    `packages/platform/types/api.ts`, which the setup step `tsc --build
    --force packages/platform/types/tsconfig.json` compiles (its `include`
    is the whole directory): no setup error; lint and typecheck as above,
    with 6 TS2345 lines at 5 places (the replaced place had two of the
    eight lines).
  - Writes (D3), before the look after setup was added, which makes 8
    more: 72 execs per pod (24 start, 24 append, 24 read-back),
    6.37 to 6.66 s per pod on x86_64 and 3.65 to 4.07 s on arm64, 2.2 to
    3.6 % of the pod's time.
  - Times of the pods, by run. They depend on the runner: the same
    typecheck command in the pods without a plant took 106.3 to 107.4 s
    (x86_64) and 92.6 to 94.5 s (arm64) in the first run, 133.7 to 135.7 s
    and 150.5 to 151.8 s in the second, 153.6 to 156.5 s and 151.4 to
    152.7 s in the third.

    | Run (commit) | Setup on | x86_64: L, T, both | arm64: L, T, both |
    |---|---|---|---|
    | 48954962258 (b236819d) | the planted tree | 125.7, 123.1, 248.8 s | 106.9, 102.5, 209.4 s |
    | 48957237862 (2fb0c6dc) | the planted tree | 156.9, 151.5, 308.4 s | 166.5, 167.2, 333.7 s |
    | 49338086361 (075588fe) | the base (D3) | 186.0, 185.0, 371.0 s | 174.9, 168.9, 343.8 s |
    | the same, a place setup compiles | the base (D3) | 191.0, 185.1, 376.1 s | 175.8, 174.8, 350.6 s |
  - No pod cgroup was left after either pod (the test runs alone in its
    job, so the count is exact there).

### Part 2

- Contract: the `Replica` suite has 54 clauses (53 before): the new
  `check-commands-are-the-declared-checks`, and
  `agent-checks-within-policy` with its 2 sub-checks in place of
  `agent-config-declares-no-code-check`. The whole table counts 169
  clauses and 226 mutant cases, each case killed by its own mutant only
  (`mutant_table_covers_every_clause`, `every_clause_is_killed`).
- The judge's tests cover the "Accept when" cases (pod L skipping every
  place and pod T none, and both skipping every place, each refused at
  J8 with observations that pass J9 and J10), a run whose exit
  contradicts its outcome, a refused pod, a missing or doubled run and a
  check declared twice or observed undeclared.
- The use case on the in-memory adapters: an honest lint kept and a
  typecheck that ignores its input dropped by J9, the adoption keeping the
  lint only and the report showing both commands
  (`lint_kept_typecheck_refused_adopts_lint_only`); the next request after
  a probe holds no place, check name or rule
  (`propose_request_carries_no_probe_data`); a tree without a candidate
  is `Ready` with every check refused at J8; a lost pod L refuses its own
  runs and keeps pod T's.
- The build log: the largest `ChecksProbed` the bounds allow (2 checks, 8
  places and 8 skips per pod of 1,024 B, 4 observations of 4,096 B, every
  byte escaped to 6) is a line of 246,351 B on the dev host, within D8's
  278,528 B (`largest_bounded_events_fit`); a log of 194 events appends
  and loads (`most_events_of_a_build_load`).
- `replica::check_probe_shapes` pins each shape's verdicts: vacuous lint
  J9 and typecheck J10, exit-zero J9, honest, setup-guard and
  setup-rewrites both kept, setup-rewrites-all the lint kept and the
  typecheck refused at J8. `scripted_fixture` keeps a `grep` lint and
  drops a `/bin/true` typecheck at J9 (`oci-acceptance` on the PR).

## Consequences

- An agent's lint or typecheck reaches the fix gate only after it found
  its own plant and missed the other's (part 2).
- `Replica` has two more methods, `probe_checks` and `check_commands`,
  so every adapter and wrapper implements them.
- A probe costs two pods per build attempt that reaches it: on Cal.diy
  209.4 to 376.1 s in all over three runs, depending on the runner
  (Record), each below 2 × 222.8 = 445.6 s, two of ADR-075 D5's slowest
  `open_checked`, which also ran the data steps the probe skips.
- **Known limits.**
  1. **Partial coverage (T5) and a fix that switches a check off through
     a file its `config_paths` do not list (T6)** pass a build-time
     probe; ADR-075 known limit 3 is the same gap from the operator's
     side. Closure: the per-fix probe in the fix gate, #296.
     ADR-084 is that probe: it fails a fix that switches a check off for
     a file the fix modifies, up to 4 changed files, on a base where the
     check is clean. The rest is in ADR-084's known limits; #314 takes
     those for files the fix adds, fixes over the cap, files the fix does
     not change and a red or broken base, and the others close as they
     state. ADR-091 takes those four, within its own known limits.
  2. **A check built for the plants (T4)** passes, and one that draws its
     outcome at random does in one probe of four (D4). The plant texts are
     public: they are in this repository. A command that implements
     exactly the plants' rules is a small linter, and it passes. So does
     a command that recognises the text. The probe cannot close this.
     Four things close it together:
     - `Ready` does not depend on the verdicts (D5, ADR-072 D7), so a
       builder agent gains nothing by passing.
     - Nothing of the probe reaches the agent: part 2 pins that the next
       request after a probe holds none of the plant texts, places or
       tails (`propose_request_carries_no_probe_data`).
     - The adopted commands are stored in the configuration the operator
       reads (D6).
     - Until #296 adds the per-fix probe, the fix gate passes a fix the
       same way for `Passed` and for `NotConfigured`, so a check that
       always passes lets no fix through that the gate would refuse
       without it. What it can do is make the report say `Passed` for a
       check that checked nothing.

     Randomized plant variants would not change this. A command that
     matches a pattern over the variants replaces one that matches a
     string, and the variants' generator is public too.
  3. **A place a check reads under another configuration** (a Biome
     `overrides` entry that turns a rule off for one directory, a
     `tsconfig` that excludes a file) is a blind place for that check. It
     can only make the probe fail an honest check, never keep a dishonest
     one; 8 places make an honest check's failure unlikely (D1).

## Alternatives considered

- **`open_checked` and `close` instead of a new operation.** Runs the data
  steps on a planted tree, which can fail and lose the runs, and costs
  their time (D3).
- **A planted workspace, with setup run on it.** This was part 1's first
  form. Setup compiles or lints places on some replicas, and it would see
  the plant (D3).
- **One place.** 26.4 % (lint) and up to 48.6 % (typecheck) of honest
  checks on Cal.diy would fail the probe (D1).
- **A plant in a new file instead of an existing one.** A new file is
  outside a check whose scope is a list of files or a `tsconfig`'s
  `include`, and a check keyed on "a new file" (T3) would pass.
- **Requiring the tail to name a place.** A dishonest command prints any
  path; an honest tool's tail may hold its summary only (D4).

## Accept when

Part 2 lands the judge, the state machine, the use case, the build log
and the loader as D4 to D8 describe, and `scripted_fixture` in
`oci-acceptance` keeps a grep stand-in lint and reports a `/bin/true`
typecheck `NotConfigured` with J9 named. The judge's tests include, each
with observations that pass J9 and J10: pod L skipping every place and pod
T none is refused at J8, and both pods skipping every place is refused at
J8. Part 1's measurements are in the
Record: on both legs Biome 2.3.10 reports two of the lint plant's three
rules at `--diagnostic-level=error` (`noEmptyPattern` is `warn` in
Cal.diy's configuration), tsc 5.9.3 reports the type plant as TS2345 only,
the typecheck stays `Clean` in pod L and the lint in pod T, and the
content skip drops 6.35 % of the candidates.
