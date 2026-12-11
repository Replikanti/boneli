# ADR-075: Lint and typecheck in the fix gate

- Status: proposed
- Date: 2026-12-11

#233. The fix gate of ADR-065 D7 reports `lint` and `typecheck` as
`NotConfigured`: the replica format of ADR-058 has no command for either.
`FixChecks` and `fix_gate` already treat both as optional fields (ADR-002
D2): `NotConfigured` passes, `Failed` is `FixCheckFailed`, `Unknown` is
`FixCheckInconclusive`, and the first field that does not pass, in field
order, is the one the gate names. This ADR gives the format the two
commands, the `Replica` port a way to run them, and the fix gate a rule for
their outcome. No domain type changes.

It amends, without editing them, ADR-058 D2 (two more optional tables in
the format), the bullet of ADR-065 D7 that says lint and typecheck are
`NotConfigured` (they are measured when declared, D3 below), and ADR-072
D2 (one more rule for a configuration an agent wrote, D4 below).

## Context

A fix can pass every test and still break the build: a syntax error in a
file no test loads, a type error in a module the tests mock, an import the
bundler cannot resolve. A human reviewer's CI would catch those; the gate
does not, so a pull request the line opens can be red in the customer's
own CI.

The first replica, Cal.diy at the pinned commit `ae027bb7`, has both tools
(root manifest: `@biomejs/biome` 2.3.10, `typescript` 5.9.3, `turbo`
2.7.1). `yarn lint` is `turbo lint`, `biome lint <scope>` in 11 packages;
`yarn type-check:ci` is `tsc --noEmit` in 7 packages after a `tsc
--project` build of `@calcom/trpc`. Cal.diy's own CI ran both on a PR head
of 2026-11-12 (run 43285494937, 4-CPU `ubuntu-latest`, no turbo cache):
lint 10 s with 0 errors, type-check 2 min 3 s. Its `pr.yml` ended in
`startup_failure` in each of its 40 latest runs (2026-12-05 to 12-10), so
later bases are not checked by its own CI, and a base on which a check
already fails is a case the gate meets.

Both tools say what they found by their exit code: biome and tsc exit 0
when clean and a fixed non-zero code on findings, and anything else
(another code, a signal, a timeout) means the tool itself did not finish.
Neither needs data or a report file; both read only the tree.

They differ in what of the tree they need. `biome lint` reads the source
files and its configuration; Cal.diy's `biome.json` at the pin sets no
`vcs` key, and its `files.includes` already leaves out the generated
`packages/prisma/zod` and `packages/prisma/enums`. It needs nothing a setup
step writes. `tsc --noEmit` in `apps/web` resolves `@calcom/prisma/client`
(the client `prisma generate` writes to `packages/prisma/generated/prisma`,
listed in the root `.gitignore`), the Prisma enums and zod types, and the
`dist` of the four `packages/platform/*` packages the replica's setup builds
with `tsc --build`: it needs the setup steps' output (read from the files
at the pin, not run).

What runs at `open` is not only the operator's: the commands are, the files
they execute come from the pod's tree, which in the fix gate's pod F holds
the fix. In `replicas/cal-diy.toml`, setup runs `prisma generate`, whose
generator `prisma-enum-generator` is `packages/prisma/run-enum-generator.js`
(it loads `enum-generator.ts` with ts-node), and any `generator { provider
= "<command>" }` a fix adds to `schema.prisma` runs as a command; the data
step runs `ts-node scripts/seed.ts`, which imports `@calcom/lib`,
`@calcom/app-store` and `@calcom/prisma` among others, so most of the
repository's code. The workspace is a writable tmpfs. A check that runs
after such code reads a tree that code could have rewritten (review run 1
of the first PR).

## Decision

### D1. The format: `[checks.lint]` and `[checks.typecheck]`

Two optional tables, each one command run in a `Verify` pod's first
container, read as strictly as every other table of ADR-058 D2 (an unknown
key, a missing key or a value of another type is `Config` at the key's
path):

| Key | Rule |
|---|---|
| `run` | the rules of every command (absolute program, 1-64 elements, ≤ 4,096 B each, no NUL), and no placeholder at all |
| `failure_exit` | an integer, 1 to 255: the exit code the tool uses for findings |
| `after_setup` | `true` or `false`: whether the check reads what the setup steps write (D3) |
| `wall_ms`, `output_bytes` | the bounds of every command (D5) |
| `environment` | the rules of every table of variables (≤ 64, no proxy variable), and no placeholder |
| `config_paths` | a list of workspace paths by the `RelativePath` rule, each once, possibly empty |

All seven are required; `after_setup` has no default, so the operator
states for each check whether it needs setup's output. A `[checks]` table that declares neither check is
refused at `checks`, as an empty `[prepare.seal]` is: a table that
declares nothing is a mistake, not a choice. The canonical form (ADR-072
D5's renderer) writes them after the suites, lint first, keys in the
order above.

`run` and `environment` take no placeholder because a check takes no data
copy, writes no report and selects no test (`{database_url}`, `{junit}`,
`{test_file}` and the rest have nothing to stand for). A check that needs
a database is outside this ADR.

**The checks' paths are runner paths.** `Replica::runner_paths` gives the
tests' paths (ADR-065 D2), then, for lint and then for typecheck, the
check's `config_paths` and the paths its command names (the program and
each whole literal argument under `/workspace/`, as ADR-065 D2 derives
them for suites), each path once at its first place. The gates refuse a
diff that changes one of them, a path above one or one beneath one (ADR-065
D5): a fix that edits `biome.json` or `tsconfig.json` could switch off what
the tool finds and so pass its own check. What a tool reads beyond these
(an `extends` chain the operator did not list) is the operator's to list,
as runner paths are (known limit 3).

**Configuration names, at any depth.** A list of paths cannot name a file
the base does not hold, and the tools find configuration by name: Biome 2
takes a nested `biome.json` with `"root": false` for the files beneath it,
ESLint looks up `eslint.config.*` from each file's folder upwards, `tsc`
without `-p` and typescript-eslint's project service take the nearest
`tsconfig.json`, and Biome with `vcs.useIgnoreFile` reads every `.gitignore`
and `.ignore`. So on a replica that declares a check, the fix gate refuses,
before any pod, a change or a base link at one of these names in any
folder, as ADR-065 D2's requirement refuses babel-plugin-macros' names:
`biome.json`, `biome.jsonc`, `.biome.json`, `.biome.jsonc`, `.gitignore`,
`.ignore`, `tsconfig.json`, every `tsconfig.<name>.json`, `jsconfig.json`,
`eslint.config.{js,mjs,cjs,ts,mts,cts}`, `.eslintrc`,
`.eslintrc.{js,cjs,yaml,yml,json}` and `.eslintignore` (from each tool's
documentation of its file lookup; `package.json`, which ESLint 8 reads for
`eslintConfig`, is refused at any depth already), any path through a
`node_modules` folder, where the type checker and Node resolve packages and
`@types` before the sealed dependencies, and the caches a check trusts over
the sources: every name ending in `.tsbuildinfo` (`tsc` with `incremental`
or `composite` takes a file's type information from it when the file's
hash matches, and names it after the configuration or `outFile`, so a
forged one makes `tsc` exit 0 on a type error; review run 2 of the first
PR reproduced that with tsc 5.7.3) and ESLint's `--cache` file
`.eslintcache`. Measured on Cal.diy's history (16,072 non-merge commits
from 2021-03-10 to the pin, 4,986 of them with a subject matching
`(?i)^fix(\(|:|\s)`, file names without rename detection): 31 of the
4,986 (0.62 %) change such a name and 0 a `node_modules` path, a
`.tsbuildinfo` or an `.eslintcache`; `.gitignore` alone is 5 (0.10 %). The
root `.gitignore` at the pin lists `*.tsbuildinfo`, yet two are tracked
there (`packages/app-store/tsconfig.build.tsbuildinfo`,
`packages/trpc/tsconfig.server.build.tsbuildinfo`) and 3 of the 16,072
commits change one, none of them a fix. A replica without checks is not
affected.

### D2. The port: `code_checks` and `open_checked`

`Replica` gains two methods, with no default body: a wrapper that forgot
them would otherwise report no check, which the gate passes as
`NotConfigured`.

- `code_checks(&PreparedId) -> Vec<CodeCheck>`: the checks the prepared
  configuration declares, each once, lint before typecheck; an unknown
  handle is `UnknownPrepared`.
- `open_checked(&PreparedId, &WorkspaceBytes) -> (ReplicaPodId,
  Vec<CodeCheckRun>)`: opens a `Verify` pod with no broker as `open`
  does, and runs every declared check in it at its time (D3), each one
  exec of the check's command in the first container with its arguments,
  variables and limits. It gives one run per declared check, lint before
  typecheck. A check takes no data copy and touches no report. An exec
  that fails (output past its bound) is `Failed` naming the check, and no
  pod stays open.

There is no method that runs a check in a pod already open: the time a
check runs at is the configuration's, not the caller's, so no caller can
run one after the workspace's code.

`CodeCheckRun` carries the check, the `ExitStatus`, the outcome, the
refused calls (ADR-042 D10) and a tail of the output. The outcome comes
from the exit alone (`CodeCheckOutcome::of`):

| Exit | Outcome |
|---|---|
| `Code(0)` | `Clean` |
| `Code(failure_exit)` | `Findings` |
| any other code, any signal, `TimedOut` | `Broken` |

The tool's output is not parsed: reading diagnostics needs a parser for
each tool, the runner-specific reading ADR-065 kept out of the reader
(alternative 1). The tail is the last 4,096 bytes (D5) of the standard
error followed by the standard output, every byte that is not printable
ASCII escaped, `...` in front when cut: hostile text for a log, never
parsed.

Seven contract clauses pin it, each failed by its own mutant in
`boneli-replay-check`: `code-checks-are-declared` (three layers prepared
before any is asked, so an adapter that answers from its last `prepare`
fails), `code-check-paths-are-runner-paths`,
`open-checked-runs-the-declared-checks` (none, lint alone, both),
`code-check-outcome-follows-exit`, `agent-config-declares-no-code-check`,
`code-checks-take-no-copy` (after `live-copies-are-bounded`, so an
unbounded adapter fails that clause first) and
`code-checks-run-at-their-time` (a fixture whose setup rewrites what the
checks read: the check that needs no setup output must be clean on
`Code(0)`, the one after setup must see the rewrite). The contract counts
go from 150 clauses and 194 mutant cases to 157 and 201
(`mutant_table_covers_every_clause`). That a check after setup runs before
the data steps is the pod adapter's own test
(`code_checks_run_at_their_time` in `pod_tests.rs`); the memory adapter
models no data step that writes into the workspace.

### D3. The gate: before the workspace's code, in pod B and in pod F

Before any pod the verifier asks `code_checks`; an error, or a check listed
twice, is a `JobFailure`; with a declared check it applies the name rule of
D1 to the fix's patch. The adapter's order is not trusted: the gate reports
lint, then typecheck. With a declared check, pods B (the base) and F (the
base with the fix) come from `open_checked`, which runs each check at its
time:

- **`after_setup = false`**: right after the pod is created, before any
  service starts and before any setup or data step. No code of the tree
  has run when the check reads it.
- **`after_setup = true`**: right after the setup steps and before the data
  steps. Only setup's commands have run; the data steps (Cal.diy's seed
  program) have not.

Every check has run before any test of its pod; pod T and ADR-074's
later pods T2 and F2 come from `open` and run none (F2 holds F's tree,
which the checks already read in F). A run set that is not one run per declared check, or an
`open_checked` error, is a `JobFailure` naming `open_checked (pod B|F)`,
and every pod the gate got is closed (ADR-065 D7). The pod layout, pods
one after another, and the copies per pod, 1 + n, 2, 3 + n, 1 and 1 for n
excluded files (ADR-065 D8, ADR-074), do not change: a check takes no
copy.

The status of a declared check comes from its outcome on B and on F (option
B of #233 STOP 1):

| B \ F | Clean | Findings | Broken |
|---|---|---|---|
| Clean | `Passed` | `Failed` | `Unknown` |
| Findings | `Passed` | `Unknown` | `Unknown` |
| Broken | `Passed` | `Unknown` | `Unknown` |

- **A clean F passes on its own.** F's exit says whether the base plus the
  fix passes the check; B adds nothing to that. A fix that repairs a red
  base passes.
- **Findings on F fail only on a clean base.** There they are the fix's.
  On a red base they may be the base's, and the gate cannot tell without
  reading diagnostics (alternative 1), so it does not pass and does not
  blame: `Unknown`.
- **A broken tool says nothing**, on either side: `Unknown`.
- **The outcome is checked against the exit** before the table: `Clean`
  needs `Code(0)` and `Findings` a non-zero `Code`; any other pairing counts
  as `Broken`, so an adapter that contradicts itself never passes or fails
  a fix.
- A check the configuration does not declare stays `NotConfigured`.

**Why before the workspace's code.** Every program `open` runs from the
tree, and every test, is code of the tree, in pod F the fix's (Context),
run with the replica's uid on a writable workspace (ADR-065 known limit 2).
A check run after any of it reads a tree that code could have rewritten: a
fix that deletes its broken file, or prepends `// @ts-nocheck`, from a
seed program would come out `Clean`, which passes on any base. A check
that needs nothing setup writes (Cal.diy's lint) therefore runs before all
of it. A check that does (Cal.diy's typecheck) cannot; it runs after setup,
which is the least code that can run before it, and before the data steps,
which are the most (known limit 4 says what stays and how it closes).

### D4. Only the operator declares a check

A configuration an agent wrote (ADR-072 D2) that has a `[checks]` table is
`Config` at `checks`, before any other agent rule, in `check`, `egress`
and `prepare` alike (the pod adapter's `load`, and the memory adapter's
script rules). The loader checks a command's shape, not what it checks:
an agent's `run = ["/bin/true"]` would put "lint: passed" into the pull
request with nothing checked. Judging an agent's checks needs what ADR-072
D7 does for tests, a known finding planted per check that must surface;
that is #281. Until then replicas the environment builder onboards (#14)
run with lint and typecheck `NotConfigured`.

### D5. The numbers

- **`failure_exit` 1 to 255.** An exit status has 8 bits, and 0 is clean;
  any value outside cannot be a tool's findings code. The tool's actual
  code is the operator's to measure (#233 part 2 measures Cal.diy's with a
  planted finding per check).
- **`wall_ms` 1 to 14,400,000, `output_bytes` 1 to 268,435,456.** The bounds
  of every command of ADR-058 D8, for the same reason they bound a step:
  the runner holds an exec's output in memory, so the output bound is per
  command, and 4 h bounds how long one command may hold a pod.
  A check is one such command; a lower maximum would refuse a tsc run of a
  large monorepo that the operator measured, a higher one would let one
  command hold more of the runner's memory than any step may.
- **The tail, 4,096 bytes.** tsc ends with `Found N errors in M files` and
  its per-file table, biome with `Found N errors`: the files the findings
  are in sit at the end. 4,096 B is the tail every other detail of the pod
  adapter carries (ADR-058 D9, `pod::TAIL_BYTES`), so a log line of a check
  is no longer than one of a failed step. Shorter, a per-file table of a
  few dozen files would be cut; longer, the log carries more hostile text
  that nothing reads. It is held per run, never summed.
- **Zero copies, no pod more.** A check needs no database, so it takes no
  copy, and Cal.diy's `max_live_copies` of 4 = F's 3 + n with n = 1 stays
  enough (ADR-065 D8). Running a check before setup or after it moves it
  inside the same `open`, so neither adds a pod.
- **Time.** Each declared check adds one run in B and one in F.
  Measured on Cal.diy in `replica-acceptance` (#233 part 2, 3 attempts
  per leg, two clean runs per attempt: pod K and the main pod): lint
  2.9-5.6 s, typecheck 88.9-168.1 s (x86_64 88.9-91.8 s in its first
  attempt and 144.9-147.8 s in the other two, arm64 161.8-168.1 s), and
  the checks together took 92.1-171.4 s of an `open_checked` of
  127.4-222.8 s (a plain `open` of the same pod 51.8-55.3 s in the last
  attempt). So a fix gate takes 2 × (92.1 to 171.4) s = 3.1 to 5.7 min
  more, on ADR-074 D4's 458.1-906.1 s for a gate a real fix passes:
  642.3 to 1,248.9 s. The estimate this replaces
  (lint 10-20 s, typecheck 120-240 s, from Cal.diy's CI log) bounded
  the measurement.
- **Cal.diy's limits** follow from those runs by rules fixed before the
  measurement: `wall_ms` = 6.2 × the slowest run, rounded up to a whole
  minute (6.2 = 655 s / 106 s, the largest dev-host/runner ratio of
  ADR-058 D10; lower, a slower host times out to `Broken` and an
  inconclusive gate; higher, a hung check only holds its pod longer):
  lint 6.2 × 5.6 s = 34.7 s → 60,000 ms, typecheck 6.2 × 168.1 s =
  1,042.2 s → 1,080,000 ms. `output_bytes` stays 8,388,608, since no
  clean run printed more than 1/8 of it (lint 44 B, typecheck 0 B; a
  planted finding 846 B and 107 B per diagnostic). The run pod's memory
  stays 8 GiB, since the pod's `memory.peak` through the checks
  (3,864,215,552 B at most) stayed under 8,589,934,592 / 1.4 =
  6,135,667,565 B, 1.4 being the smallest headroom of a shipped limit
  (the prepare pod, ADR-058 D10). The findings codes are measured too:
  biome exits 1 for an error-level finding (and for a missing path, so
  a broken biome counts as findings and fails closed), tsc exits 2 for
  findings with and without emit and 1 for a missing project file, so
  Cal.diy's typecheck script maps 2 to `failure_exit` 2 and ends on any
  other code.
- **`verifier::gates_end_to_end`** now opens 60 `Verify` pods (45 before,
  ADR-074): three fix gates more, the fix that adds a file that is no
  valid JavaScript and the two fixes on a red base, each with B, T, F, T2
  and F2, as the reproduction passes on F in all three.

### D6. The pod-order measurement runs pod B as the gate does

ADR-076 measures whether a pod's outcome depends on the pod before it
on chains of the gate's pods. With a declared check, the gate's pod B
comes from `open_checked`, so the chain's pod B does too (the probe
pods stay on `open`: Q1 stands for T and T2, which follow a pod that ran
the checks and a baseline, and Q2 for F2, which runs no check). An
`open_checked` error in B gives the chain's existing void rows; a check
that is not `Clean` in B is printed, not voided, since B's runs are not
in the statistic. The TSV columns stay; B's `open_ms` includes the
checks. A configuration without checks (Documenso, the fixture cells)
opens B as before.

The checks make a cycle longer, so the full size's shard count is set
by a rule, not by hand: the smallest s of {5, 6, 8, 10, 12, 15, 20, 24,
30} (the shard counts that divide 120 measured cycles) with (120 / s +
4) × c + 20 ≤ 330 min, 330 being the job's `timeout-minutes` under
GitHub's 360, 4 the warm-up cycles, 20 the setup. c is the slowest
Cal.diy shard's minutes per cycle in run 48720801035 (8.1, ADR-076 D4)
plus the largest time the checks added to an `open` in D5's runs
(171.4 s, rounded up to 2.9 min): 11.0, so s = 5 (28 × 11.0 + 20 =
328 min); with three probe pods the Q3 pod adds up to 1.1 min, c =
12.1, so s = 6 (5 gives 358.8, 6 gives 24 × 12.1 + 20 = 310.4). These
are the sizes `pod-order.yml` ran before; `tests/pod_order/analysis.rs`
pins the rule, the cycle times and the workflow's sizes. The split
has 2 min to spare: at c = 11.1 the rule gives 6 shards. A run slower
than the measured cycles can hit the timeout; the missing shard then
fails the summary by name (ADR-076), and the shard is run again, so a
slow run is never judged short.

## Consequences

- A fix that breaks the build on a clean base no longer reaches a pull
  request, for every replica whose operator declares the checks.
- The fix gate takes longer by the checks' run time, twice (D5).
- `Replica` has two more methods, so every adapter and wrapper implements
  them; each one that forgets does not compile.
- A fix that adds or changes a tool's configuration file anywhere is
  refused on a replica with checks (D1): 0.62 % of Cal.diy's fix commits.
- `Config::runner_paths` (with the checks') replaces
  `Tests::runner_paths` as the pod adapter's answer.
- **Known limits.**
  1. **A red base gives `Unknown` to every fix that leaves it red**, also
     to one that adds findings of its own. Cal.diy's own PR CI no longer
     starts (Context), so later bases may well be red. The remedy is the
     operator's: drop the check for that replica until the base is clean,
     or move the pin.
  2. **Suppression directives** a fix adds (`@ts-ignore`,
     `@ts-expect-error`, `@ts-nocheck`, `biome-ignore`, `eslint-disable`)
     silence its own finding and pass the check. The directive is in the
     diff a human merges. A patch-policy rule for them needs ADR-013's
     measurement over merged human fixes first; that is #282.
  3. **`config_paths` is as complete as the operator makes it** for files
     a tool reads by a path its configuration names (an `extends` chain,
     a plugin file), as runner paths are (ADR-065 D2). Files a tool finds
     by name are refused at any depth (D1); the name list covers Biome,
     TypeScript and ESLint, the tools of the first replica and the most
     common third, with their default cache names (`*.tsbuildinfo`,
     `.eslintcache`). A cache the base's configuration or the check's
     command moves elsewhere (`tsBuildInfoFile`, `--cache-location`) is a
     path that configuration names, so the operator lists it in
     `config_paths` or the command turns the cache off where the tool
     allows it (ESLint without `--cache`; `tsc --incremental false`, which
     a `composite` project refuses). A replica whose
     check runs another tool needs that tool's names, caches included,
     added to the list, from its documentation, in the pull request that
     declares the check; #233's second part declares Biome and tsc only.
  4. **A check with `after_setup = true` runs after setup's commands**,
     which execute files of the tree, and before the data steps, whose
     seed program imports most of the repository (D3). **Closed by the
     operator's choice (a)**: the operator lists every file setup executes
     or loads as configuration in the check's `config_paths`, so a fix
     that changes one is refused before any pod, and a file that cannot
     be listed is kept by a setup step. On Cal.diy (#233's second PR,
     read from the pinned tree and the published `prisma` 6.16.1,
     `@prisma/config` 6.16.1 and `c12` 3.1.0, and measured in the pod by
     `replica::cal_diy`'s trace):
     - `prisma generate` starts 4 generators. `prisma-enum-generator` is
       the `bin` of `packages/prisma`, `run-enum-generator.js`, which
       loads `enum-generator.ts` through ts-node; that imports only
       `@prisma/generator-helper` and Node built-ins. The other three
       come from the sealed `node_modules`. Listed: `schema.prisma`
       (its `generator` blocks name the commands),
       `run-enum-generator.js`, `enum-generator.ts`.
     - It loads a configuration file through jiti when one exists:
       `prisma.config` and `prisma.config.<ext>` for 12 extensions, and
       the same names under `.config/`. None exists at the pin. Listed:
       the 13 names and the folder `.config`.
     - It loads `.env` files into its own environment without overriding
       a variable already set, and starts every generator with that
       environment, so an `.env` that sets `NODE_OPTIONS` runs code in
       every generator's `node`: `.env` (a runner path already) and the
       first that exists of `packages/prisma/.env`, `prisma/.env` and
       `.env`. Listed: `prisma/.env`.
     - `packages/prisma/.env` is a base symlink to `../../.env`, dangling
       at the pin, so it cannot be a runner path: a runner path at a base
       link refuses every gate (ADR-065, D5). Nothing refused a fix that
       replaces it with a file (#233 STOP 1 of the second part, option
       A): a guard setup step right before `prisma generate` fails the
       open unless the path is still a symlink to `../../.env`, so such a
       fix ends the gate with a `JobFailure`, never `Passed`; it guards
       the data steps' Prisma commands too. Its cost is one exec per pod.
       The general rule, a change at a base link whose target is a
       runner path, refused for every replica, is #288's.
     - The generators look up configuration by name in the working
       folder `/workspace`, read from their sources as Prisma's lookups
       were. `prisma-kysely` 2.2.0 formats its output through
       `prettier.resolveConfig(process.cwd())`, which `require`s a `.js`
       or `.cjs` configuration and loads the `plugins` any configuration
       names, so such a file runs code in setup. `yarn.lock` at the pin
       holds Prettier 2.8.7 and 3.6.2; the trace prints the one the
       generator resolves. Listed, for both versions' search places:
       `package.yaml` and the 18 `.prettierrc` and `prettier.config`
       names (`package.json` is refused at any depth). None exists at
       the pin. `zod-prisma-types` 3.2.4 reads only `package.json`, and
       ts-node in the enum generator only `tsconfig.json`, which is
       refused at any depth (D1).
     - The typecheck's `extends` chain, `packages/tsconfig/base.json`,
       `nextjs.json` and `react-library.json` (known limit 3).

     `replica::cal_diy` checks the list in the pod: it runs `prisma
     generate` again with a `--require` hook in `NODE_OPTIONS` that logs
     to a file every CommonJS module (`Module.prototype.load`) every
     Node process loads (Prisma passes its environment to each
     generator; `NODE_DEBUG=module` would not do, since a generator's
     standard error is Prisma's JSON-RPC channel, which swallows it) and
     with Prisma's env and configuration debug output, and every
     workspace path outside the sealed dependencies it loads or names
     must be a runner path, beneath one, a name the gate
     refuses at any depth (`package.json`, `tsconfig*.json`) or the
     guarded link; and every tracked file written since setup began must
     be a runner path. Measured on both legs: 4 processes, 1,414
     workspace paths, 5 outside `node_modules` (three `package.json`
     files and the enum generator's two files), and 0 of the 1,176 files
     written since setup began tracked. Its exposure probe replaced
     `packages/prisma/.env` by a file that sets `NODE_OPTIONS`, and the
     three generators' processes loaded the probe: the guard closes a
     real path, not a hypothetical one. The trace cannot see an ES
     module loaded through `import()` or `import`, a file read without
     `require`, or a file a tool looks up by name that the base does not
     have; it pins the list against the base, and the lookups by name
     come from the tools' sources (the bullets above). A pin that moves
     a tool to such a lookup is caught by reading its source, not by
     the trace. A pin that adds an
     in-tree import to the enum generator, or a Prisma version with a new
     lookup, fails it there. Measured on Cal.diy's history (the 4,986
     fix commits of D1): 59 (1.18 %) change `schema.prisma`, 1 the enum
     generator's files, 0 the `extends` chain, a Prisma configuration
     name or `packages/prisma/.env`, and 2 `biome.json`; 61 (1.22 %)
     change a check path of Cal.diy, all of them refused. The same
     open-time code runs before every test run of ADR-065 (a seed
     program could rewrite `vitest.config.mts` in the pod), which ADR-065
     known limit 2 does not name; that exposure of the test runs is
     #288.
  5. **An agent's configuration declares no check** (D4) until #281.

## Alternatives considered

1. **Count only new diagnostics** (the fix fails when F reports a finding B
   does not). Rejected: it needs a parser per tool and per output format,
   kept stable across tool versions, the runner-specific reading ADR-065
   kept out of the reader. The exit code is the one interface every tool
   keeps; the price is known limit 1.
2. **Run the checks after the tests in pod F.** Rejected: the fix's test
   code would run first and could rewrite the tree the checks read (D3).
   The first version of this ADR ran them first in the pod but after
   `open`, on the premise that setup and data steps are the operator's
   code; their commands are, the files they run are the tree's (Context).
3. **Option A of #233 STOP 1: B not `Clean` gives `Unknown` whatever F
   gives.** It differs from D3 only for a fix that leaves a red base clean,
   which it would not pass. Rejected: F's exit alone already says the base
   plus the fix is clean, and a check has no reference set to be flaky
   against, the reason ADR-058 D10 and ADR-071 judge red test baselines as
   they do.
4. **Option C: no run on B; findings on F are `Failed`.** Saves about
   2.2-4.3 min per fix gate (estimated), but blames a fix for findings the
   base already had, which fails good fixes on every red base. Rejected.
5. **One `checks` list of free-form commands instead of two named
   tables.** `FixChecks` has exactly the two fields, and a third command
   would have no field to report into; a list would need a mapping that the
   two named tables make explicit.
6. **Checks in their own pod**, opened without services and data. For a
   check that needs no setup output it isolates nothing that running it
   before setup inside B and F does not (D3), and costs a pod create and a
   workspace copy per side. For a check after setup it would leave out
   the data steps, which D3 leaves out already by running the check
   before them. It removes no exposure of known limit 4: setup would run
   in that pod too. Rejected.
7. **Run every check before setup.** Cal.diy's typecheck would fail on the
   missing Prisma client and platform builds (Context), so it would be
   `Broken` on every base and `Unknown` for every fix. Rejected; the
   operator states per check which time it needs (`after_setup`).
8. **Refuse a fix that changes a file setup or data steps execute,
   without the operator listing them.** The runner cannot derive that set:
   the seed program's imports reach most of the repository, so any useful
   rule over them refuses most fixes. Running the checks before the data
   steps (D3) leaves setup's files, which the operator can list (known
   limit 4 (a)).

## Accept when

#233's second part declares lint and typecheck for `replicas/cal-diy.toml`
and `replica-acceptance` measures them on both architectures, 3 attempts
per leg: each check `Clean` twice per pod at the pin with equal status
(determinism), a planted finding per check giving `Findings` with the file
in its tail, the baseline counts unchanged after the checks, and D5's time
estimate replaced by the measured runs, with `wall_ms`, `output_bytes` and
the run pod's memory derived from them (done in that part, D5); and a full
`pod-order` dispatch on `main` with pod B through `open_checked` (D6)
finds no dependence of a pod's outcome on the pod before it, judged by
ADR-076 D3, on either leg. A hit runs ADR-076 D5's replication first; a
remedy it calls for is a new issue. If typecheck does not fit the run
pod's memory or is not clean at the pin, Cal.diy ships lint only and this
ADR records why.
