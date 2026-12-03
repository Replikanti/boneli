# ADR-058: Replica configurations: the `Replica` port, the format and the JUnit reader

- Status: proposed
- Date: 2026-12-03

Part 2 of #13 (replica configurations). A repository becomes a replica
through a configuration file: what to install with network access, what to
seal, which services to start, how to build the data and how to run the
tests. This ADR fixes the port the core sees, the file format and its
rules, the reader for the test reports and the rule that calls a run
green. The pod adapter that implements the port over the `ImageStore`,
`Sandbox` and `DataSnapshot` ports is part 3; the first real configuration
(Cal.diy) and the measured numbers are part 4, which accepts this ADR.

## Context

`docs/ARCHITECTURE.md` ("Environment and data") asks for a replica of the
application with its services and data, built from a repository commit,
in which a bug is reproduced and a fix verified. The pieces exist: images
by digest (ADR-009, ADR-032), pods with services and sealed dependency
layers (ADR-042, ADR-057), the shim and the egress proxy for the one phase
that has network access (ADR-050, ADR-006), and databases with a template
and one copy per run (ADR-048, ADR-052, ADR-056). What is missing is the
description of one repository that ties them together, and something that
reads what the tests say.

Three things decide the shape:

- **Who writes a configuration.** At first the operator, by hand. From
  #14 on, an agent proposes one for a new repository. A configuration is
  then hostile input: it names images, hosts the install may reach,
  commands and limits. The loader must refuse everything it does not
  understand, and the origin (`Operator` or `Agent`, ADR-032) travels with
  the bytes.
- **Who writes a test report.** The code under test, inside the pod. A
  report is hostile input on the host: it can be huge, deep, truncated,
  contradict the exit status or list cases nobody asked for. A report the
  reader cannot read whole is never green.
- **Who needs the replica.** #14's use cases (onboarding) and #17's
  verifier both drive it. Adapters may not depend on adapters and the core
  may not know the format, so the replica is a port in `boneli-app` with an
  adapter that holds the format.

The plan of #13 read three candidate repositories at their default
branches on 2026-12-03 (no code was run). What each needs, and where the
format carries it:

| Need | Cal.diy | Twenty | Documenso | Format |
| --- | --- | --- | --- | --- |
| Containers | node + PostgreSQL (2) | node, PostgreSQL, Redis, ClickHouse (3-4) | node, PostgreSQL, Redis, Inbucket, Gotenberg (up to 5) | `[[container]]`, 1-8 |
| Services | PostgreSQL | PostgreSQL, Redis (+ ClickHouse) | up to 4 | `[[service]]`, 0-8, health command + deadline |
| Install egress | npm registry + `binaries.prisma.sh` | npm registry | npm registry; one binary from GitHub only | `[prepare] egress`, exact `host:443`, never GitHub |
| Steps beyond install | Prisma engine command | nx builds, a JUnit reporter in a tools directory | — | `[[prepare.step]]`, sealed through `[prepare.seal]` |
| Seed by a program | `prisma migrate deploy` + `prisma db seed` | `database:reset` | tsx seed | `[[data.step]]` with `{seed_url}` |
| Per-run data | template + copy (ADR-048) | same | same | `[data] url` with `{database}`, `max_live_copies` |
| Several suites, environment per suite | `timezone`, `integration`, `unit` | `NODE_OPTIONS` | one | `[[tests.suite]]`, 1-16, `environment` |
| Per-architecture flakes | deasync is prebuilt for x64 only | — | — | `quarantine` with `arch` |
| JUnit | vitest's built-in `junit` reporter | an added reporter | vitest | `[tests] junit` path, reader of D6 |

Documenso's GitHub-only binary is a decision for its own issue, not a gap
in the format: the format refuses GitHub in prepare on purpose (D3).

## Decision

### D1. The `Replica` port

`boneli_app::replica` (core, `no_std`):

- `ReplicaConfig { bytes, origin }`: the file as it entered, opaque to the
  core, with the origin of ADR-032.
- `check(&ReplicaConfig)`: every rule of the format, no pod.
- `egress(&ReplicaConfig) -> Result<Vec<String>, ReplicaError>`: the
  prepare allowlist for the composition root's proxy. It returns a
  `Result`, where #13's plan wrote a bare list: a configuration that does
  not load must not look like one with an empty list, which means "no
  broker" (fail closed).
- `prepare(&cfg, &WorkspaceBytes, Option<Broker>) -> PreparedId`: install
  with the egress broker, seal, destroy the pod.
- `open(&PreparedId, Phase, &WorkspaceBytes, Vec<Broker>) -> ReplicaPodId`:
  a pod with the sealed layers, the services healthy, the setup run and
  the data template built. `Phase::Prepare` is refused with `Config` and
  no pod is created (that phase belongs to `prepare`, the one with the
  egress broker), and so is a `Verify` pod with any broker.
- `run_data(&pod, &RunId) -> RunData`: the run's own copy of the data,
  created on its first use and the same on every later one, refused past
  `max_live_copies` live copies.
- `test(&pod, &RunId, &Selection) -> TestReport`: the baseline (every
  suite) or one test by file and full name. A suite command that writes
  no report is `NoReport` under the judged exits (D7), never judged on a
  report an earlier suite or run left at the same path.
- `sandbox(&pod) -> SandboxId`, `close(&pod)`, `release(&PreparedId)`;
  releasing a layer while a pod uses it fails.
- `TestReport { runs: Vec<SuiteRun>, green }`, a `SuiteRun` per suite with
  its exit status, its cases (`file`, `name`, `CaseOutcome::{Passed,
  Failed, Errored, Skipped}`), `quarantined` (how many of its failed or
  errored cases are quarantined on the runner's architecture; 0 for a
  single test) and its sandbox refusals. A green baseline with a run
  whose `quarantined` is above 0 is green only through quarantine, and a
  caller can tell it from a clean one (D5). Mapping `CaseOutcome` to the
  domain's `TestStatus` is #17's job.
- `ReplicaError::{Config, Prepare, Unhealthy, Setup, Data, NoReport,
  Selection, UnknownPrepared, UnknownPod, Failed}`, every detail not
  blank.

`contract::replica` holds 13 clauses, each failed by a mutant in
`boneli-replay-check` (ADR-004): `check-agrees-with-prepare`,
`egress-of-refused-is-config` (an error, never an empty list),
`egress-is-declared-hosts` (exactly the declared hosts),
`run-data-is-per-run`, `live-copies-are-bounded`,
`empty-selection-is-never-green`, `baseline-green-needs-min-passed`,
`missing-report-is-no-report` (a suite that writes no report, after an
earlier suite and an earlier run wrote one at the same path),
`quarantine-is-reported` (a baseline green through quarantine counts
every such case in `quarantined`), `open-refuses-prepare-phase`,
`verify-pod-takes-no-broker`, `closed-pod-is-unknown`,
`release-while-open-fails`. Over all ports the counts go from 94 clauses
and 111 mutant cases to 99 and 116 (`mutant_table_covers_every_clause`).
`MemoryReplica` in `boneli-memory` passes them with scripted reports.

### D2. The adapter crate and the format

A new adapter crate, `boneli-replica-toml`, on `boneli-domain`,
`boneli-app`, `boneli-toml` (ADR-011) and `boneli-http`; no external crate,
so `tools/architecture.toml` and `deny.toml` do not change. It holds the
loader (`config`), the placeholders (`template`), the JUnit reader
(`junit`) and the verdict (`verdict`); part 3 adds the pod adapter.

The format is TOML in the subset of ADR-011, `format = 1` first. Every
key is required unless marked optional, an unknown key is an error, a
value of another type is an error, and nothing is defaulted, trimmed or
repaired. Each refusal is `ReplicaError::Config` whose detail starts with
the key's path (`container[1].digest: ...`). Names must be unique per
kind (containers, services, suites, suffixes of a suite, egress entries in
canonical form, quarantine entries per architecture); TOML itself refuses
a key twice in one table.

- **Top level**: `format`, `name` (`[a-z0-9-]{1,63}`), optional
  `[repository] url, commit` (an `https://` URL; 40 lowercase hex).
- **`[[container]]`**: `name` (the `ContainerName` rule), `image` (a
  repository name without a tag), `digest` (`sha256:` + 64 lowercase hex).
  The first container holds the workspace.
- **`[limits.prepare]`, `[limits.run]`**: every `PodLimits` field, checked
  with `PodLimits::check` for 1 container (prepare) and every container
  (run), plus `processes >= containers + 3` (ADR-050: one anchor per
  container, the shim, and two for an exec while it starts).
- **`[[service]]`** (optional): `name`, `container`, `start`, `health`,
  `health_ms`, optional `environment`.
- **`[prepare]`**: `egress` (D3), `egress_port`, `[[prepare.step]]` (in
  the first container only: a `Prepare` pod has no other), `[prepare.seal]`
  with `paths` (canonical relative, none beneath another) and optional
  `discover` (one directory name). Nothing to seal is refused.
- **`[[setup.step]]`** (optional): run offline in every opened pod.
- **`[data]`** (optional): `container`, `environment`,
  `maintenance_database`, `seed_database` (`[a-z_][a-z0-9_]{0,62}`, an
  identifier that needs no quoting; the two differ), `url` with
  `{database}`, `max_live_copies`, `[[data.step]]`.
- **`[tests]`**: `junit` (an absolute canonical path under `/tmp`),
  `report_bytes`, `failure_exit`, `min_passed`, optional `quarantine`
  entries `{ file, name, reason, arch? }`, and `[[tests.suite]]` with
  `name`, `suffixes`, `baseline`, `single`, `environment`, `wall_ms`,
  `output_bytes`. `report_bytes` is a key of its own because a report is
  read by a second exec (`cat`) whose output limit is the bound of the
  reader; #13's plan named the 32 MiB of the first replica without a key.
- **A step** is `container`, `run`, `wall_ms`, `output_bytes`,
  `environment`: every command carries its own `Limits` (ADR-042 D2, the
  values "chosen by #13").

"Per bug" in the issue is the mechanism only: one database copy per run
id from the template (ADR-048 D5). Data for one bug is case content and
never in this repository.

### D3. Prepare egress

Each entry is parsed with `boneli_http::Target::parse_authority`, the
egress proxy's own grammar (ADR-006 D2), so an entry the loader accepts is
one the proxy reads as the same host and port; it is kept in that
canonical, lower-case form. Then:

- an IP literal is refused: prepare names hosts;
- the port must be 443;
- a name equal to or beneath `github.com`, `githubusercontent.com`,
  `github.io`, `githubassets.com` or `ghcr.io` is refused, matched on
  label boundaries (`notgithub.com` passes, `api.github.com` does not). A
  dependency fetched from GitHub bypasses the registry's integrity pins,
  and the repository's own host must not be reachable while an install
  runs (#13 STOP 1, decision 3);
- for an `Agent`-origin configuration every entry must be on the
  operator's list (`LoadPolicy`), which is checked by the same rules.
  Judging an agent's proposal beyond that is #14's.

Non-ASCII look-alikes, blanks, wildcards, schemes and user parts fail the
grammar before any list is consulted.

### D4. Commands, placeholders and environment

- **Programs** are absolute canonical paths without placeholders: a pod
  resolves no `PATH` (ADR-042), and a placeholder in the program position
  would let a test name choose what runs.
- **Placeholders** are `{name}` in arguments and variable values, `{{` and
  `}}` are literal braces, and a lone brace is an error. Each has its
  places: none in prepare, setup and service commands; `{seed_url}` in
  data steps; `{database}` in `[data] url` (required); `{junit}` and
  `{database_url}` in a suite's commands and variables; `{test_file}` and
  `{test_name_pattern}` in `single` only, each exactly once and as a whole
  argument, so no value an agent chooses is spliced into another option.
  `{database_url}` without `[data]` is refused. A suite's `baseline` and
  its `single` must each carry `{junit}`, in an argument or in a value of
  the suite's `environment`: every suite reads the one report at
  `tests.junit`, and a command that is not told to write there would be
  judged on what an earlier suite or run left (see D7 for the adapter's
  half of that rule).
- **The test name pattern** is `^` + the name + `$` with every one of
  `\^$.|?*+()[]{}` escaped; an empty name or one with NUL, line feed or
  carriage return is refused (`Selection`). A test file that starts with
  `-` is refused, so it is never read as an option.
- **Variables**: names `[A-Za-z_][A-Za-z0-9_]*`, values without NUL. The
  proxy variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`,
  their Yarn and npm forms) belong to the runner, in any case: the prepare
  steps get them from the adapter, and no configuration can point a tool
  past the proxy or at another one.

### D5. Quarantine

A quarantine entry names a case whose failure does not count in the
baseline, with a reason and optionally one architecture. Entries × 50 ≤
`min_passed`: at most 2 % of the required passing cases may be
quarantined, so the list cannot grow into the baseline. An entry for the
current architecture that matches no case of a run whose reports were all
read is stale and refused (`Config`), so the list shrinks when a case is
fixed or renamed. A case enters the list only on evidence (it failed in at
least 1 of 3 runs at the pinned commit, #13's plan); quarantine never
applies to a single test selected by name. Every suite run of a baseline
reports how many of its failed or errored cases the quarantine excused
(`SuiteRun::quarantined`, D1); the limit this leaves is in D7.

### D6. The JUnit reader

The adapter's own reader, `junit::read(bytes, max_bytes)`, with no new
dependency (Alternatives). It reads a subset of XML 1.0 and fails at the
first byte it does not accept; the error names the byte offset. A report
it cannot read whole is an error, never a partial list.

**Accepted**:

- UTF-8 only, an optional byte-order mark, XML 1.0 characters only (raw or
  as references);
- an optional XML declaration first, `version="1.0"`, an optional
  `encoding` of UTF-8 in any case and `standalone`;
- comments, CDATA sections (inside the text elements below only), the five
  predefined entities and decimal and hexadecimal character references;
- one root, `<testsuites>` or `<testsuite>`; suites nest in suites; a
  `<testcase>` stands in a suite or directly in `<testsuites>`;
  `<properties>`/`<property>`, `<system-out>`/`<system-err>`; a
  `<testcase>` holds `<failure>`, `<error>`, `<skipped>`, output and
  properties. Unknown attributes are ignored, except a suite's counts:
- `failures` and `errors` on `<testsuites>` or `<testsuite>`, where the
  element carries either: decimal digits only (at most 20, the digits of
  the largest `u64`), and their sum must not exceed the failed and errored
  cases read beneath that element. A larger sum says the reporter saw a
  failure or an error outside every case the report holds, so the report
  is not whole and is refused; with exit 0 or `failure_exit` that is
  `NoReport` (D7). The two are compared as one sum because a reporter may
  file an errored case under `failures`. A smaller sum hides nothing and
  passes. `tests` is not read: a difference there shows a case missing,
  not a failure, and how the reporters count nested suites in it is not
  measured yet.
- A case's outcome: `<failure>` → Failed, else `<error>` → Errored, else
  `<skipped>` → Skipped, else Passed. Duplicate cases (`test.each`) are
  all kept and all counted.

**Refused**: a document type declaration (so no entity is ever defined or
expanded) and any other declaration; processing instructions other than
the leading declaration; unknown elements (an element that could change a
case's outcome is never skipped); text other than whitespace between
structural elements; an attribute given twice or unquoted; `<` in an
attribute value; `]]>` outside CDATA; `--` in a comment; references other
than the five entities or outside XML's characters (`&#0;`, `&#xD800;`,
`&#x110000;`); a reference longer than 10 bytes; a testcase without a
name, or with neither `file` nor `classname`; anything after the root but
whitespace and comments; and the bounds of D8.

**Layout, not verified yet.** Where a case's file comes from is decided in
one function, `junit::case_file`: the `file` attribute if present, else
`classname`, with one leading `/workspace/` removed; the name is the
`name` attribute as written. This is the assumed shape of vitest's `junit`
reporter and of Node's built-in `junit` reporter, and **neither has been
checked against real output**: part 3 runs Node's in the fixture pod and
part 4 runs vitest on Cal.diy, and each fixes `case_file` from what it
sees. Until then the single-test check of D7 (exactly the requested file
and name) turns a wrong assumption into `Selection`, not a false green.

### D7. The green rule

- **Baseline**: green only when every suite ran in the configured order,
  every report was read whole, every suite exited 0 with at least one
  case and no failed or errored case or exited with `failure_exit` with
  every failed or errored case quarantined on this architecture, and at
  least `min_passed` cases passed over all suites. Skipped cases count as nothing.
  - An exit 0 or `failure_exit` without a readable report is `NoReport`.
  - `failure_exit` with no failed or errored case contradicts the report:
    `NoReport` ("disagree"), never a pass.
  - Any other exit (another code, a signal, the wall limit) is never
    green; its report is read if it can be, for the record.
- **An empty suite**: a suite that exits 0 with no case in its report is
  not green, though the other suites reach `min_passed` on their own.
  `min_passed` is one total over all suites, so without this rule a whole
  suite could stop running without the baseline noticing. (A suite whose
  cases are all skipped is not covered by this rule.)
- **The report path, a rule for the pod adapter of part 3**: before every
  suite command, baseline and single alike, the adapter removes the file
  at `tests.junit` (a file that is not there is no error), and a report
  that is missing after the command is `NoReport` under exit 0 or
  `failure_exit`. A suite is never judged on a report an earlier suite or
  run left. The loader's half is D4's `{junit}` rule; the contract clause
  `missing-report-is-no-report` checks the adapter's half.
- **Single test**: the first suite in file order with a suffix the file
  ends with runs it; no such suite is `Selection`. The loader refuses a
  configuration in which a suffix of a later suite ends with a suffix of
  an earlier one (`.timezone.test.ts` after `.test.ts`), naming both
  suites: the earlier suite would take every file of it, and its tests
  would run under another command and other variables. The longer
  suffix goes first. The report must hold at least one case and only
  cases of exactly that file and name (vitest's file filter is a
  substring match): otherwise `Selection`, never green.
  Green only on exit 0 with every case passed.

The report is only as trustworthy as the code that writes it. For a
baseline that is the unmodified repository at its pinned commit; under
#17 an agent's diff could change the reporter or the test runner's
configuration, and #17's diff rules carry that.

**The limit quarantine leaves.** Under `failure_exit` a run is green when
every failed or errored case in its report is quarantined. A test runner
exits with the same code for an error outside every test case (an
unhandled rejection, an error in a teardown, an uncaught exception). If
the report neither holds that error as a case nor counts it in a suite's
`failures` or `errors` (D6), it is hidden in any run where a quarantined
case also fails; without a quarantined failure the same run is `NoReport`
("disagree"). Whether vitest's and Node's `junit` reporters show such
errors is not known: no real output of either has been read. A caller
can tell such a run by `SuiteRun::quarantined` above 0. Parts 3 and 4
of #13 settle the limit: part 3 measures it with Node's test runner in
the fixture project (an uncaught exception outside any test together with a
quarantined failing test), and part 4 with vitest on Cal.diy (an
unhandled rejection together with a quarantined failing test). Where the
report shows the error, the rules above keep the run from green and the
measurement becomes a test. Where it does not, the rule for that runner
becomes one of two, decided there with the measurement: a second run of
the suite without the quarantined tests, which must exit 0; or
quarantine by exclusion, the quarantined tests left out of the run so
that its exit status is judged without them.

### D8. The numbers

Labels: **derived** follows from a rule or another number; **estimated**
comes from #13's plan, which read the repositories but ran nothing;
**chosen** is a judgement, with the reason. Part 4 measures the first
replica and adjusts what its measurements contradict.

| Bound (inclusive) | Value | Label | Derivation |
| --- | --- | --- | --- |
| Configuration size | 262,144 B | estimated | The test fixture, a complete two-container configuration, is ≈ 2.4 KB (measured); Cal.diy's is estimated at ≈ 6 KB. The largest legal quarantine (2,000 entries, at `min_passed` 100,000) at ≈ 100 B per entry is ≈ 200 KB, so 256 KiB holds it. |
| TOML depth | 5 | derived | root (1) → `tests` (2) → `suite` array (3) → a suite (4) → its `environment` or an argument array (5); the deepest place the format has. |
| Containers | 1-8 | chosen | 1.6 × the largest need read, Documenso's 5; every container costs `tmp_bytes + shm_bytes` of pod memory (ADR-042), so the memory rule bounds it again. |
| Services | 0-8 | chosen | at most one service per container in every repository read; the same 8. |
| Egress entries | 0-32 | chosen | Cal.diy needs 2 (estimated); 32 leaves room for registries with mirrors and artifact hosts without making the list a wildcard. |
| Steps per phase | 1-32 (setup 1-32 if present) | chosen | Cal.diy needs 2 per phase (estimated); 16 × that. Each step also carries its own wall limit. |
| Suites | 1-16 | chosen | Cal.diy has 3; ≈ 5 ×. |
| Suffixes per suite | 1-16, ≤ 64 B, visible ASCII, no `/` | chosen | Cal.diy's `unit` suite has 6, its longest is `.integration-test.ts` (20 B). |
| Arguments | 1-64 elements, ≤ 4,096 B each | chosen | Cal.diy's longest command has 7 elements (its single-test command, #13's plan); 4,096 is `PATH_MAX`, so any one path fits, and it is far under Linux's 128 KiB per-argument limit (`MAX_ARG_STRLEN`). 64 × 4,096 = 256 KiB of arguments plus 256 KiB of environment stays under the 2 MiB that Linux allows at the default 8 MiB stack limit. |
| Environment | ≤ 64 variables; name ≤ 255 B; value ≤ 4,096 B | chosen | Cal.diy's largest table, the install step's, has 4 variables (#13's plan); values hold paths and URLs. |
| Seal paths | ≤ 1,024 | derived | the same bound as part 3's discovery of `discover` directories, so explicit and discovered paths have one limit. |
| `max_live_copies` | 1-8 | chosen | Cal.diy uses 2 (a run's copy and the acceptance's second run); the sizing rule of ADR-048 (F ≥ c × S + W) bounds it again at run time. |
| `wall_ms`, `health_ms` | 1-14,400,000 (4 h) | chosen | 6 × Cal.diy's longest estimated command (the 40-minute unit baseline), and below the 6-hour job limit GitHub documents for its hosted runners (documented, not measured). |
| `output_bytes`, `report_bytes` | 1-268,435,456 (256 MiB) | chosen | 16 × Cal.diy's largest estimated limit (16 MiB install output); the runner holds an exec's output in memory, so the bound is per command. Cal.diy's report limit is 32 MiB (estimated). |
| `failure_exit` | 1-255 | derived | an exit code; 0 is success. |
| `min_passed` | 1-100,000 | derived | the reader's case bound below; 0 would make an empty run green. |
| Cases per report | 100,000 | estimated | ≈ 16 × the ≈ 6,000 cases estimated for Cal.diy. |
| Element depth | 64 | chosen | JUnit nests suites a few levels; the reader is iterative, so the bound only caps its stack of open elements. |
| Attributes per element | 64 | chosen | a testcase carries about 4-6 (estimated: `name`, `classname`, `time`, `file`). |
| Reference length | 10 B | derived | the longest XML character reference body is `#x10FFFF` or `#1114111` (8 B); 10 admits two leading zeros. |
| Suite count digits | ≤ 20 | derived | the digits of the largest `u64` (18,446,744,073,709,551,615); a longer count cannot be compared and is refused. |
| Quarantine | entries × 50 ≤ `min_passed` | chosen | 2 %, #13's plan: with `min_passed` 5,000, 100 entries pass and 101 are refused. |
| Quarantine reason | ≤ 1,024 B, not blank | chosen | a sentence and a link. |
| Repository URL | ≤ 2,048 B | chosen | ample for a repository URL; the bound only keeps the value small. |
| Pod processes | ≥ containers + 3 | derived | ADR-050. |
| Egress port | 443 | derived | #13 STOP 1, decision 3. |

## Consequences

- The core gains a port and a contract; the format lives in one adapter,
  so a second format (or a second adapter over the same format) needs no
  core change.
- A configuration an agent writes cannot reach GitHub, a host off the
  operator's list, an IP address or a port other than 443 during install,
  cannot override the proxy variables, cannot put a placeholder in the
  program position, and cannot ask for a pod the sandbox would refuse.
- A report that is truncated, too large, too deep, malformed, uses a DTD,
  counts more failures and errors than its cases hold or disagrees with
  the exit status never makes a run green; neither does a selection or a
  baseline suite that ran nothing, a selection that ran something else,
  or a suite command that wrote no report.
- **Negative:** the reader refuses XML a looser reader would take (a DTD,
  processing instructions, unknown elements). A test runner whose reporter
  emits those cannot be used until the reader learns them, by a change to
  this ADR.
- **Negative:** the layout of real reports is unverified until parts 3
  and 4 (D6); a wrong guess shows as `Selection` on every single test.
- **Negative:** the bounds marked estimated or chosen may be wrong for a
  repository nobody read yet; each refusal names the key and the bound.
- **Negative:** quarantine needs a human (or #14) to keep the list honest;
  the stale rule removes dead entries, but a new flake fails the baseline
  until someone adds it.
- **Negative:** until parts 3 and 4 measure it, an error outside every
  test case can hide behind a quarantined failure in the same run when
  the report does not count it (D7, "The limit quarantine leaves").
- **Negative:** a configuration that lists suites with a shorter suffix
  first must be reordered; one whose suites share a suffix must be split
  differently.

## Alternatives considered

- **A harness in `boneli-acceptance` with no port.** Rejected: #14 and
  #17 could not reach it, because adapters may not depend on adapters and
  a root is a leaf.
- **An external XML crate (`quick-xml`, `roxmltree`, `xml-rs`).** Each is
  a new external edge (ADR-001) for about 700 lines of reader that the
  adapter needs, and each reads more of XML than a report uses, which the
  adapter would then have to refuse on top. The reader is Rust, std-only and in
  the adapter, so it is fuzzed by its own tests (every prefix, byte
  deletions and changes) and changes with the format.
- **A JSON report instead of JUnit.** vitest and Node have JSON
  reporters, but each has its own schema; JUnit is the one format both
  write without an added package (Cal.diy) and the one an added reporter
  most often targets (Twenty).
- **Parsing the configuration in the core.** Rejected: the core may not
  know a file format (ADR-011 keeps TOML in a support crate) and the
  loader needs `boneli-http`'s grammar.
- **Placeholders anywhere in an argument.** Rejected for the two values a
  caller chooses (`{test_file}`, `{test_name_pattern}`): spliced into a
  larger argument they could change an option's meaning. The values the
  adapter chooses (`{junit}`, `{database_url}`, `{seed_url}`,
  `{database}`) may follow a literal prefix, as `--outputFile.junit=` needs.
- **A wildcard or suffix egress rule (`*.npmjs.org`).** Rejected, as for
  ADR-035's redirect hosts: exact hosts only.

## Accept when

Part 4 of #13 reaches a green Cal.diy baseline in an offline Verify pod on
both legs, and:

1. part 3's fixture (Node's `junit` reporter) and part 4's Cal.diy run
   (vitest's `junit` reporter) confirm or correct `junit::case_file` (D6);
2. the same runs measure whether an error outside every test case shows
   in the report next to a quarantined failure, and the quarantine rule
   is settled as D7 ("The limit quarantine leaves") says;
3. the numbers of D8 that the runs measure (egress hosts, configuration
   size, cases, report size, command times and outputs) are entered with
   their measured values, and a bound the measurement contradicts is
   changed here first.
