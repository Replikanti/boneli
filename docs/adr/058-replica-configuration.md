# ADR-058: Replica configurations: the `Replica` port, the format and the JUnit reader

- Status: accepted
- Date: 2026-12-03

Part 2 of #13 (replica configurations). A repository becomes a replica
through a configuration file: what to install with network access, what to
seal, which services to start, how to build the data and how to run the
tests. This ADR fixes the port the core sees, the file format and its
rules, the reader for the test reports and the rule that calls a run
green. The pod adapter that implements the port over the `ImageStore`,
`Sandbox` and `DataSnapshot` ports is part 3 (D9, added by it with what
its fixture measured in a pod); the first real configuration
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
| Per-architecture failures | deasync is prebuilt for x64 only (estimated; in part 4 no test failed for it on arm64, D10) | — | — | `exclude_amd64`, `exclude_arm64` on a suite (D5) |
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
  Failed, Errored, Skipped}`) and its sandbox refusals. A report with a
  failed or errored case is never green (D7). Mapping `CaseOutcome` to
  the domain's `TestStatus` is #17's job.
- `ReplicaError::{Config, Prepare, Unhealthy, Setup, Data, NoReport,
  Selection, UnknownPrepared, UnknownPod, Failed}`, every detail not
  blank.

`contract::replica` holds 17 clauses, each failed by a mutant in
`boneli-replay-check` (ADR-004): `check-agrees-with-prepare`,
`egress-of-refused-is-config` (an error, never an empty list),
`egress-is-declared-hosts` (exactly the declared hosts),
`run-data-is-per-run`, `live-copies-are-bounded`,
`empty-selection-is-never-green`, `baseline-green-needs-min-passed`,
`suite-below-min-passed-is-never-green` (a suite that exits 0 with no
case, or with only skipped cases, next to suites that pass),
`failed-baseline-is-never-green` (a failed or errored case, whatever
the configuration says), `nonzero-exit-is-never-green` (a baseline
suite that exits non-zero with only passed cases),
`failed-single-is-never-green` (a failed or errored case, whatever the
configuration says), `skipped-single-is-never-green` (a single test
whose case is skipped), `missing-report-is-no-report` (a suite that
writes no report, after an earlier suite and an earlier run wrote one
at the same path), `open-refuses-prepare-phase`,
`verify-pod-takes-no-broker`, `closed-pod-is-unknown`,
`release-while-open-fails`. Over all ports the counts go from 92
clauses and 120 mutant cases to 109 and 137
(`mutant_table_covers_every_clause` prints the totals; the counts before
are the totals less this suite's 17, one mutant case per clause since
no Replica clause has sub-checks). `MemoryReplica` in `boneli-memory`
passes them with scripted reports.

### D2. The adapter crate and the format

A new adapter crate, `boneli-replica-toml`, on `boneli-app`,
`boneli-toml` (ADR-011) and `boneli-http`; no external crate,
so `tools/architecture.toml` and `deny.toml` do not change. It holds the
loader (`config`), the placeholders (`template`), the JUnit reader
(`junit`) and the verdict (`verdict`); part 3 adds the pod adapter
(`pod`, D9) and the strict readers of what it reads back from a pod
(`readback`), with one more member edge, to `boneli-domain` for `RunId`
(adapter to domain, which the crate graph allows without a record).

The format is TOML in the subset of ADR-011, `format = 1` first. Every
key is required unless marked optional, an unknown key is an error, a
value of another type is an error, and nothing is defaulted, trimmed or
repaired. Each refusal is `ReplicaError::Config` whose detail starts with
the key's path (`container[1].digest: ...`). Names must be unique per
kind (containers, services, suites, suffixes of a suite, egress entries in
canonical form); TOML itself refuses a key twice in one table.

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
  `report_bytes`, `failure_exit`, and `[[tests.suite]]` with `name`,
  `suffixes`, `baseline`, optional `exclude_amd64` and `exclude_arm64`
  (D5), `single`, `environment`, `wall_ms`, `output_bytes` and
  `min_passed` (D7). `report_bytes` is a key of its own because a report is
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
  the suite's `environment` (vitest: `--outputFile.junit={junit}` with
  `--reporter=junit`; Node: `--test-reporter-destination={junit}`, also
  read from `NODE_OPTIONS`). This is a lint: it shows that the path is
  handed to the command, not that the command writes a report there. The
  guarantee that no suite is judged on what an earlier suite or run left
  is the adapter's rule in D7 and the clause `missing-report-is-no-report`.
- **The test name pattern** is `^` + the name + `$` with every one of
  `\^$.|?*+()[]{}` escaped; an empty name or one with NUL, line feed or
  carriage return is refused (`Selection`). A test file that starts with
  `-` is refused, so it is never read as an option.
- **Variables**: names `[A-Za-z_][A-Za-z0-9_]*`, values without NUL. The
  proxy variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`,
  their Yarn and npm forms) belong to the runner, in any case: the prepare
  steps get them from the adapter, and no configuration can point a tool
  past the proxy or at another one.

### D5. Exclusion per architecture

A suite may carry `exclude_amd64` and `exclude_arm64`: 1 or more literal
arguments (no placeholders, `{{` and `}}` for braces) that the loader
appends to the suite's `baseline` for a run on that architecture
(`Suite::baseline_on`), within the 64 arguments of one command (D8).
They are the test runner's own flags that keep a test out of the run:
vitest's `--exclude <glob>` (a file glob; checked against the `--help`
text of vitest 3.2.7, and in a run an excluded file was absent from the
report; the same with vitest 4.1.8 on Cal.diy in part 4, D10), Node's `--test-skip-pattern` (a name pattern, listed by `node
--help` of Node 22.22.2). This is how a test that cannot pass on one
architecture (the plan expected one from Cal.diy's deasync, prebuilt for
x64 only; part 4 found none, D10) leaves the
baseline there: it is not run, so nothing about it is judged. A single
test selected by name runs whatever the exclusion says, and a failure of
it is a failure (D7).

The arguments go at the end of the baseline. vitest 3.2.7 reads
`--exclude` there, with and without a file filter before it; Node 22.22.2
ignores `--test-skip-pattern` after a test file or glob (both measured in
review run 3: after `t/a.test.js` the excluded test ran and failed the
run, before it or with no file named it was left out). That fails
closed, the test runs and keeps the baseline red on that architecture,
never green; but it excludes nothing. A Node suite that needs an
exclusion therefore names no files after its options in `baseline`; if
part 3's fixture needs both, the placement is revisited there. It needs
neither: every test of the fixture passes on the architecture it ran on
(D9), so the placement stays as decided.

What an author gives up, compared with the tolerated failures of the
first draft (removed in review, D7 "Why no failure is tolerated"):

- an excluded test is not run and its state is not reported; the report
  need not show what was left out (vitest's `--exclude` leaves the file
  out of it entirely), only the configuration says it;
- nothing notices that an excluded test would pass again (the first
  draft refused a stale entry); the exclusion stays until someone
  removes it;
- the loader checks the shape of a configuration (keys, sizes, counts,
  placeholders), not what a test runner's flags mean. It cannot tell what
  an exclusion keeps out; a suite that keeps out so much that it falls
  below its own `min_passed` (D7) is not green, but that bounds how few
  passes are left, not what an argument does. A command or an exclusion
  argument can change what the exit status means, and then no rule of
  this ADR notices: measured in review run 3, `exclude_arm64 =
  ["--dangerouslyIgnoreUnhandledErrors"]` makes vitest 3.2.7 exit 0 with
  a clean report (both cases passed, `failures="0" errors="0"`) on a run
  with an unhandled rejection, and the baseline is green; without the
  flag the same run exits 1 and is `NoReport`. The same flag in
  `baseline` does the same, so this is no new power for an operator. A
  configuration is therefore trusted as far as its origin: the
  operator's as far as the operator, an agent's no further than what the
  loader checks. Constraining the commands and arguments of an
  `Agent`-origin configuration (for example to the known exclusion forms
  above, or by judging it on a run whose runner flags the operator
  fixed) is a requirement on #14, as judging its egress is (D3); this ADR
  does not do it.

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
  cases read beneath that element, or the report is refused; with exit 0
  or `failure_exit` that is `NoReport` (D7). The two are compared as one
  sum because a reporter may file an errored case under `failures`. A
  smaller sum passes. This is a consistency check of the report against
  itself and nothing more: in review run 2 it caught none of the measured
  failures the reports hide (D7; neither vitest 3.2.7 nor Node 22.22.2
  counts them) and refused none of 12 real reports of the two, nested
  Node suites included. In part 4 it fired once on a real report: vitest
  4.1.8, run with `--no-isolate` and with unhandled errors in the run,
  counted 2 cases of one suite in `failures` and wrote a `<failure>` in
  neither (exit 1, so `NoReport`; the configuration no longer runs
  without isolation, D10). What keeps those failures from a green run is
  the green rule of D7, not this check, and only under the runner's
  default exit semantics: a flag in a command or an exclusion can change
  them, and the loader cannot tell (D5). `tests` is not read: a
  difference there shows a case missing, not a failure, and how the
  reporters count nested suites in it is not measured yet.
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

**Layout.** Where a case's file comes from is decided in one function,
`junit::case_file`: the `file` attribute if present; else no file (the
empty string, `junit::NO_FILE`) for the `classname` `test`; else
`classname`; with one leading `/workspace/` removed. The name is the
`name` attribute as written. vitest's reporter was checked in part 4, on
Cal.diy in a pod of the pinned `node:22` image (vitest 4.1.8, every
report of D10): one `<testsuite>` per file under `<testsuites>`, every
case with the test file relative to the project root in `classname` and
no `file` attribute, the describe blocks and the test's name joined by
` > ` in `name`, `<skipped/>` for a skipped or filtered case. That
confirms `case_file` as it was (the local reports of D7 for vitest 3.2.7
had the same layout). vitest writes a line break of a test's name raw
into the attribute, and XML reads it as a space; such a name in the report
is not the name vitest matches `-t` against, and D4 refuses a line break
in a selected name anyway, so a test whose name has one cannot be run as
a single test (not green, never a pass; 28 of Cal.diy's 4,178 unit cases,
D10). The ` > ` join is not unique either: a title can hold ` > ` itself
(Cal.diy's `returns null for hours > 14`), and the report cannot tell it
from a describe block. A command that turns every ` > ` of the pattern
into a space selects nothing for such a title, and vitest then exits 0
with every case `<skipped/>`, which D7 reads as not green: a test that
passes in the baseline would never be green alone (review run 1 of part
4, measured with vitest 4.1.8). Cal.diy's command turns it into
`(?: | > )` instead, which matches either reading (D10).

Node's built-in reporter was checked in part 3, in a pod of the pinned
`node:22` image (Node 22.23.5) running the fixture's baseline (D9): every
case carries `classname="test"` and no `file` attribute, a case outside
any `describe` stands directly under `<testsuites>`, each `describe` is a
nested `<testsuite>`, the case's `name` is its own name without its
describes', a skipped case holds `<skipped type="skipped"
message="true"/>`, and the run's totals are comments (`<!-- tests 6
-->`). The same layout came from Node 22.22.2 on a host. So the report
does not say which file a case came from, and the rule of `case_file`
above gives none. The single-test check of D7 then takes a case with no
file as the selected file's only when that file names exactly one path:
Node reads its file arguments as glob patterns (measured with 22.22.2:
`t/[x].test.js` ran `t/x.test.js`), so a selected file that holds a glob
character (`* ? [ ] { } ( ) ! + @`, and `\`, which no `RelativePath`
holds) could have run other files, and such a report is `Selection`.
Otherwise the suite's single command named one file and Node ran nothing
else, so every case came from it; the name must still match exactly. One
consequence of Node's layout fails closed: a case name with `"` comes
back escaped twice (`&amp;quot;`), so its single test is `Selection`.
Node also writes an error's text and its diagnostics into XML comments,
and escapes every `--` in them as `&#45;&#45;` (checked with Node
22.23.5, the pinned image's version, and 22.22.2: an error `late -- dash
--- triple ending-` thrown after its test and a diagnostic with `--` and
`----` gave valid comments), so such a report stays readable. The
reader's refusal of `--` in a comment is kept for a reporter that does
not escape; no runner measured here produces one, so that refusal is an
untested fail-closed case (`NoReport` under a judged exit).

### D7. The green rule

- **Baseline**: green only when every suite ran in the configured order,
  every report was read whole, and every suite exited 0 with no failed or
  errored case and at least its own `min_passed` passed cases. Skipped
  cases count as nothing. No failed or errored case is ever tolerated.
  - `failure_exit` only tells "tests failed" from "the test runner
    broke": a suite that exits with it is never green. Its report must be
    read whole (`NoReport` otherwise), and with no failed or errored case
    in it the exit and the report contradict each other: `NoReport`
    ("disagree"), never a pass.
  - An exit 0 without a readable report is `NoReport`.
  - Any other exit (another code, a signal, the wall limit) is never
    green; its report is read if it can be, for the record.
- **A suite below its minimum**: every suite has its own `min_passed`,
  at least 1, and is green only at or above it. A suite with no case,
  with every case skipped, or with one pass among hundreds of skips is
  therefore not green, though the other suites pass. One total over all
  suites (the first draft) would not notice a suite that stopped running:
  vitest 3.2.7 writes every case as `<skipped/>` and exits 0 both for a
  `describe.skipIf` whose variable is missing and for a name filter that
  matches nothing (`-t '^nomatch$'`), measured in review run 2 and again
  for this change; both are ordinary content of a configuration (a
  forgotten variable, a filter in `baseline`). The loader refuses a
  configuration with no suite or a minimum of 0, and `verdict::baseline`
  does not rely on it: a baseline of no suite is never green, and a
  minimum below 1 counts as 1.
- **The report path, a rule for the pod adapter of part 3**: before every
  suite command, baseline and single alike, the adapter removes the file
  at `tests.junit` (a file that is not there is no error), and a report
  that is missing after the command is `NoReport` under exit 0 or
  `failure_exit`. A suite is never judged on a report an earlier suite or
  run left. D4's `{junit}` rule is a lint on top; this rule and the
  contract clause `missing-report-is-no-report` are the guarantee.
- **Single test**: the first suite in file order with a suffix the file
  ends with runs it; no such suite is `Selection`. The loader refuses a
  configuration in which a suffix of a later suite ends with a suffix of
  an earlier one (`.timezone.test.ts` after `.test.ts`), naming both
  suites: the earlier suite would take every file of it, and its tests
  would run under another command and other variables. The longer
  suffix goes first. The selected cases are those of exactly that file
  and name; the report must hold at least one, and every other case in
  it must be skipped (vitest's file filter is a substring match, so a
  case of another file or name that ran is `Selection`, never green).
  Skipped cases of other names are taken because vitest writes every
  case of the selected file that `-t` left out as `<skipped/>` (measured
  with vitest 4.1.8 in part 4, D10); the first rule, only the selected
  file and name, made every vitest single test `Selection`.
  Green only on exit 0 with every selected case passed: a skipped case
  exits 0 and is no pass (clause `skipped-single-is-never-green`).

The report is only as trustworthy as the code that writes it. For a
baseline that is the unmodified repository at its pinned commit; under
#17 an agent's diff could change the reporter or the test runner's
configuration, and #17's diff rules carry that.

**Why no failure is tolerated.** The first draft let a baseline be green
under `failure_exit` when every failed case was on a quarantine list.
Review run 2 of this PR measured, on small test files with Node 22.22.2
(`node --test --test-reporter=junit`) and vitest 3.2.7
(`--reporter=junit`), three failures the report does not show as a
failed case, each next to a failing listed test, each with exit 1:

| Runner | Failure | What the report holds |
| --- | --- | --- |
| Node | a test that throws after its passing subtest | the test as `<testsuite failures="0" errors="0">` with only the passing subtest; the failure only in the comment `<!-- fail 2 -->` |
| Node | an exception thrown by a timer after the tests | only an XML comment; every case passed but the listed one |
| vitest | `Promise.reject` without a handler inside a test | that test as passed; the root counts `failures="1"`, the listed failure |

Under the first draft's rule each was green, and the suite count check of
D6 fired on none of them. The two Node shapes were reproduced for this
change with the same Node version, and the vitest shape with vitest
3.2.7 installed in a scratch directory; the reports matched the review's
description. A runner's exit status cannot tell one failure from two,
and its report did not in any of the three, so tolerating a failed case
can never be made sound from what the adapter sees. The rule is
therefore that no failure is tolerated, and a test that cannot pass on
one architecture is excluded from the run instead (D5). Under this rule
each of the three shapes is not green: exit 1 with a failed case is not
green, and exit 1 without one is `NoReport` ("disagree");
`measured_hidden_failures_are_never_green` holds the three report
shapes, and the contract clause `nonzero-exit-is-never-green` holds an
adapter to it. This rests on the exit status the runner sets by default;
a runner flag in a command or an exclusion can change it (D5).

Part 3 ran both Node shapes in a pod (D9), as the fixture's baseline over
one file with `node --test`, which runs each file in a process of its
own. A test that throws after its passing subtest gave exit 1 and a
report with the passing subtest and no failed case: `NoReport`
("disagree"), as above. An exception after the tests gave exit 1 and,
unlike the in-process run of the table, a failed case named after the
file (`hidden/late.test.js`) next to the passing one: not green. Neither
is green.

### D8. The numbers

Labels: **derived** follows from a rule or another number; **estimated**
comes from #13's plan, which read the repositories but ran nothing;
**chosen** is a judgement, with the reason; **measured** is from part 4's
runs of Cal.diy (D10). Part 4 contradicted none of these bounds; where it
measured a value the plan had estimated, the row says so.

| Bound (inclusive) | Value | Label | Derivation |
| --- | --- | --- | --- |
| Configuration size | 262,144 B | chosen | The test fixture, a complete two-container configuration, is 2,318 B (measured); Cal.diy's is 12,564 B (measured, D10; ≈ 6 KB estimated), so 256 KiB is ≈ 21 × that: room for the longest exclusion lists (D5: 16 suites × 2 architectures × at most 60 arguments = 1,920, ≈ 190 KB at ≈ 100 B a glob) while a hostile file stays small to parse. The first draft sized it for the largest legal quarantine list (2,000 entries of ≈ 100 B), which this replaces. |
| TOML depth | 5 | derived | root (1) → `tests` (2) → `suite` array (3) → a suite (4) → its `environment` or an argument array (5); the deepest place the format has. |
| Containers | 1-8 | chosen | 1.6 × the largest need read, Documenso's 5; every container costs `tmp_bytes + shm_bytes` of pod memory (ADR-042), so the memory rule bounds it again. |
| Services | 0-8 | chosen | at most one service per container in every repository read; the same 8. |
| Egress entries | 0-32 | chosen | Cal.diy needs 2 (measured: its install reached exactly these two, D10); 32 leaves room for registries with mirrors and artifact hosts without making the list a wildcard. |
| Steps per phase | 1-32 (setup 1-32 if present) | chosen | Cal.diy needs 4 prepare, 6 setup and 2 data steps (measured, D10; 2 per phase estimated); 5 × the largest. Each step also carries its own wall limit. |
| Suites | 1-16 | chosen | Cal.diy has 3; ≈ 5 ×. |
| Suffixes per suite | 1-16, ≤ 64 B, visible ASCII, no `/` | chosen | Cal.diy's `unit` suite has 6, its longest is `.integration-test.ts` (20 B). |
| Arguments | 1-64 elements, ≤ 4,096 B each | chosen | Cal.diy's longest command has 8 elements, its baseline (measured, D10; 7 estimated), and its longest argument is the single-test shell script, about 250 B; 4,096 is `PATH_MAX`, so any one path fits, and it is far under Linux's 128 KiB per-argument limit (`MAX_ARG_STRLEN`). 64 × 4,096 = 256 KiB of arguments plus 256 KiB of environment stays under the 2 MiB that Linux allows at the default 8 MiB stack limit. A suite's baseline with an architecture's exclusion arguments appended (D5) is one command and stays within the 64: with a baseline of 4 elements, 1 to 60 exclusion arguments. |
| Environment | ≤ 64 variables; name ≤ 255 B; value ≤ 4,096 B | chosen | Cal.diy's largest table, the install step's, has 11 variables (measured, D10; 4 estimated); values hold paths and URLs. |
| Seal paths | ≤ 1,024 | derived | the same bound as part 3's discovery of `discover` directories, so explicit and discovered paths have one limit. |
| `max_live_copies` | 1-8 | chosen | Cal.diy uses 2 (a run's copy and the acceptance's second run); the sizing rule of ADR-048 (F ≥ c × S + W) bounds it again at run time. |
| `wall_ms`, `health_ms` | 1-14,400,000 (4 h) | chosen | 6 × Cal.diy's longest configured limit (the unit baseline's 40 minutes; measured at most 243 s on the runners and 655 s on the dev host, D10), and below the 6-hour job limit GitHub documents for its hosted runners (documented, not measured). |
| `output_bytes`, `report_bytes` | 1-268,435,456 (256 MiB) | chosen | 16 × Cal.diy's largest configured limit (16 MiB install output; measured at most 1,268,365 B of output, the stderr of a failing unit run on the dev host, D10); the runner holds an exec's output in memory, so the bound is per command. Cal.diy's report limit is 32 MiB, 6.5 × its largest measured report (5,160,736 B, D10). |
| `failure_exit` | 1-255 | derived | an exit code; 0 is success. |
| `min_passed` (per suite) | 1-100,000 | derived | at most the reader's case bound below, since one suite's report must hold that many passed cases; at least 1, because 0 would make a suite with no case or only skipped ones green (D7). Per suite rather than one total: a total lets one suite carry another that ran nothing. |
| Cases per report | 100,000 | chosen | ≈ 24 × Cal.diy's largest report, 4,196 cases (measured, D10; ≈ 6,000 estimated). |
| Element depth | 64 | chosen | JUnit nests suites a few levels; the reader is iterative, so the bound only caps its stack of open elements. |
| Attributes per element | 64 | chosen | a testcase carries about 4-6 (estimated: `name`, `classname`, `time`, `file`). |
| Reference length | 10 B | derived | the longest XML character reference body is `#x10FFFF` or `#1114111` (8 B); 10 admits two leading zeros. |
| Suite count digits | ≤ 20 | derived | the digits of the largest `u64` (18,446,744,073,709,551,615); a longer count cannot be compared and is refused. |
| Repository URL | ≤ 2,048 B | chosen | ample for a repository URL; the bound only keeps the value small. |
| Pod processes | ≥ containers + 3 | derived | ADR-050. |
| Egress port | 443 | derived | #13 STOP 1, decision 3. |

### D9. The pod adapter (part 3)

`ReplicaPods` implements `Replica` over the `ImageStore`, `Sandbox` and
`DataSnapshot` ports, the way `boneli-data-postgres` is built over
`Sandbox` (an adapter takes ports, never another adapter). The
composition root gives it the two ports, a factory that builds one pod's
data adapter (`DataPlan` in: the data container, the rendered
`[data] environment`, the maintenance database and the prefix; out: the
`DataSnapshot` adapter and the shell, environment and limits the replica's
own SQL runs with, so the two reach the server the same way), the data
prefix (`[a-z][a-z0-9_]{0,15}`), the shim's path inside the pod, the
platform and the pod user.

- **The pod user is the root's choice**, not a key of the format: a pod
  has one user (ADR-007, D1), and PostgreSQL's `initdb` refuses 0, so a
  replica with a database runs as the database image's user (999 in
  `postgres:17`). A configuration cannot pick it.
- **prepare**: the loader's refusals first, then the data prefix rule:
  `seed_database` must not start with `<prefix>_`, the names of the data
  adapter's own databases (also in `check`, so the two agree). A
  configuration with egress needs the broker named `egress`, one without
  takes none; any other combination is `Config` before any pod. Every
  image is pulled with the configuration's origin and the root's
  platform, unchanged (ADR-032). A pull that reports an operator
  exemption ends the `prepare` with `Prepare` before any pod: ADR-032 S5
  requires the first use case that pulls an agent's reference to record
  the exemption, and the `Replica` port has nowhere to return one.
  Carrying the exemption through the port is a requirement on the issue
  that first needs exempted images under a replica, #14; until then an
  exempted image cannot be used in a replica, and nothing runs
  unrecorded. The `Prepare` pod holds the first container only; each step
  runs as `<shim> --forward egress=<port> --
  <program> <args>` (ADR-050) with the step's environment followed by the
  runner's proxy variables (`HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`,
  `http_proxy`, `YARN_HTTPS_PROXY`, `YARN_HTTP_PROXY` =
  `http://127.0.0.1:<port>`, `NO_PROXY`/`no_proxy` = loopback; the loader
  refuses a configuration that sets them, D4). A step that does not exit
  0 is `Prepare` with the end of its output. The discovery is `find .
  -name <discover> -prune -type d -print0` (the name escaped, so it never
  acts as a pattern), run once before the first step and once after the
  last; each output is read strictly (NUL-separated, UTF-8, no line
  breaks, a `RelativePath` that ends in the name, at most 1,024 entries,
  D8). Only the directories of the second listing that the first did not
  hold are sealed: dependency layers are what the steps created, and a
  directory the workspace already carried (a repository that commits
  `test/fixtures/node_modules`, for example) stays workspace content,
  which the sandbox would refuse to seal or to mount over. The found
  directories are joined with the explicit paths and sorted; nothing to
  seal and overlapping paths are `Prepare`, and the sandbox's seal caps
  (ADR-057) bound the rest. The limit of the rule: an install that writes
  into a directory the repository already carries is not sealed there, so
  those files are missing in every later pod and the run is red, never
  green; listing that directory in `paths` does not help either, because
  it holds tracked files, which the sandbox does not seal or mount over.
  Every failure destroys the pod.
- **open**: `Verify` takes no broker (contract), `Prepare` is refused.
  Every image is pulled again, the way `prepare` pulled it, before the
  pod is created, and the store must hand out the root filesystems of
  `prepare` (otherwise `Failed`, and no pod is created; a pull that now
  reports an exemption likewise). Nothing keeps an image in the store
  between `prepare` and `open`: other pulls can trim it (ADR-025), and
  the `ImageStore` port offers `pull` and no lease (`OciImageStore`'s
  leases are its own, and an adapter cannot depend on another adapter).
  A pull is what the port has: a warm one makes no request for an
  operator's reference (ADR-009 D8) and one manifest request for an
  agent's (ADR-032 S6, which asks the registry again on purpose), an
  evicted image is fetched again by the digest the configuration pins,
  and the port's contract gives the same root filesystem for the same
  reference. Holding a lease would need a port change for no gain the
  pull does not give; what is left is the moment between this pull and
  the create, which every caller of the port has, and a create that fails
  there is `Failed` and the next `open` pulls again. The pod holds every
  container and the sealed layer, under `[limits.run]`. Services start
  in order; each health command runs every 500 ms from the start of the
  first try, each try bounded by 10 s or `health_ms` if shorter, the last
  at or before `health_ms`; a try that times out is a failed try; with none passing it is
  `Unhealthy` with the count of tries and the end of the last output.
  ADR-072 D2 ends the wait by `health_ms`: no try starts at or after it,
  and each try is bounded by the time left.
  Setup steps run in order and the first failure stops them (`Setup`
  with the step). The data: `CREATE DATABASE "<seed>"` with the data
  shell's `psql`, the data steps with `{seed_url}`, `load` of
  `database:<seed>`, `DROP DATABASE "<seed>" WITH (FORCE)`, then
  ADR-048's sizing rule before any copy: the snapshot's
  `pg_database_size`, `pg_size_bytes(max_wal_size)` and
  `current_setting('data_directory')` from the server in one query (the
  directory read strictly: absolute, at most 4,095 bytes, `PATH_MAX`
  less its NUL, no control characters), the free bytes of the file system
  that holds that directory from `stat -f -- <directory>` (blocks free to
  a user × block size), and free ≥ `max_live_copies` × size +
  `max_wal_size`, inclusive, overflow refused. The data directory, not
  `/tmp`, is measured because the copies and the WAL are written there,
  and nothing in the format ties it to `/tmp`: a server with its data
  under `/dev/shm` would pass a check of `/tmp` and fail a later copy
  with ENOSPC in the middle of a run. Reading the setting needs a role
  that may read it (a superuser, or a member of `pg_read_all_settings`);
  without one the read fails and the open is `Data`. Tablespaces and a
  `pg_wal` moved off the data directory's file system are not measured.
  Any failure is `Data` and destroys the pod. A snapshot or copy handle that is not a
  database name is refused before it reaches SQL or a URL.
- **run_data and test**: a run's copy is made on its first use and kept
  per `RunId`; one past `max_live_copies` is `Data` before any copy. A
  single test's selection is checked before any copy. Every suite
  command runs in the first container after `rm -f -- <junit>` (a failing
  `rm` stops it), and the report is read with `cat -- <junit>` under an
  output limit of `report_bytes`: one byte more fails the read, which is
  `NoReport` under exit 0 or `failure_exit` (D7). A baseline gets this
  platform's exclusion arguments (D5).
- **close** removes every copy and always destroys the pod, reporting
  both failures; **release** refuses while a pod mounts the layer.
- **What an image must have**: `/bin/rm`, `/bin/cat` and, with
  `discover`, `/usr/bin/find` in the first container; the data shell,
  `psql` and `stat` (on the data environment's `PATH`) in the database
  container, and a data role that may read `data_directory`.
  Debian-based images such as `node:22` and `postgres:17` have them.
- Everything read back from a pod (reports, discovery, sizes, output in
  details) is hostile: bounded by the exec's limit, read by `junit` and
  `readback`, escaped and cut to its last 4,096 bytes in details.

**Tests.** On fake pods (`src/fake.rs`, unit tests because the health
wait needs a clock seam that exists only under `cfg(test)`), the adapter
passes all 17 clauses of `contract::replica`, and the edge cases above
have a test each: the shim command and proxy variables, no broker
without egress, a `Verify` pod without one, the origin of every pull,
setup order, a failed seed, the data prefix, the sizing bound at exactly
F and one byte under, health at 0, 500, 1,000 and 1,500 ms and none
after, a report at `report_bytes` and one byte over, the exclusions of
each platform, discovery output and overlaps. Review run 1 added: an
exempted image refused at `prepare` with nothing created, `open` after
the store forgot every image, `open` refusing other root filesystems
or an exemption, a data directory off `/tmp` measured on its own file
system, a directory the workspace carried left out of the seal, a
failed `open` and a failed Prepare-pod destroy leaving no layer behind,
and a health try capped at 10 s under a longer `health_ms`; each was
checked by a hand-applied mutant that the test kills.

**Measured in a pod** (part 3, x86_64 dev host, 2026-12-04): the fixture
project `crates/boneli-acceptance/fixtures/replica-node` (Node's test
runner, the npm package `ms` 2.1.3 by its lockfile, PostgreSQL 17, a seed
step; configuration 3,273 B) ran end to end through the real
`boneli-egress` and the static shim, twice: prepare (`npm ci` through the
egress, discovery, seal) 0.9 s and 2.3 s, with 1 connection to
`registry.npmjs.org:443`, 0 refused and 6,750-6,751 B down; open (PostgreSQL's
`initdb` and start, health, setup, seed, snapshot, sizing) 1.7 s and
2.7 s; two copies 0.2-0.5 s; the baseline (6 cases: 5 passed, 1 skipped;
report about 1.3 KB) 0.3-0.8 s; single tests 0.2-0.7 s each; close 0.2-0.5 s.
The two image pulls before it took 98 s and 165 s, which is Docker
Hub's, not the adapter's. CI runs the same test on x86_64 and arm64.
After review run 1 (the second pull at `open`, the discovery listing
before the steps, the data directory's file system in the sizing rule) a
third run on the same host passed with the same results: prepare 0.8 s
(1 connection, 0 refused, 6,751 B), open 1.6 s, copies 0.1 s, baseline
0.2 s and green, the two hidden shapes not green, pulls 45.3 s and
27.5 s, 81.8 s in all; the fixture's data directory (its `PGDATA`) is
`/tmp/pgdata`.

### D10. The first replica: Cal.diy (part 4)

`replicas/cal-diy.toml` is written by hand from Cal.diy's public
repository at the pinned commit `ae027bb7` (committed 2026-11-13): its CI's
unit and integration jobs, `vitest.config.mts`, the Prisma package and the
seed script. No file of Cal.diy is shipped. `every_shipped_replica_parses`
loads every file under `replicas/` as an operator configuration, and
`replica::cal_diy` runs it end to end in the `replica-acceptance`
workflow on x86_64 (`ubuntu-latest`) and arm64 (`ubuntu-24.04-arm`), 4
CPUs and 16 GB each.

**What it runs, and where it differs from Cal.diy's own CI** (each found
in a run in a pod on the dev host, 2026-12-04):

- **Install**: the committed Yarn 4.12.0 through `node`, `--immutable
  --mode=skip-build` with `YARN_ENABLE_SCRIPTS=false`, so neither the
  dependencies' install scripts nor the repository's own `postinstall`
  (husky and a turbo `post-install` run, which exited 1 in the pod) run
  while the network is open. `YARN_NM_MODE=hardlinks-local` as in Cal.diy's
  CI and `YARN_TASK_POOL_CONCURRENCY=2`: with Yarn's defaults the first
  run filled the workspace tmpfs (ENOSPC) and the second needed more than
  12 GiB. Then a Prisma engine command (`migrate diff`), which fetches the
  engines from `binaries.prisma.sh`, `@prisma/client`'s own install script
  (it writes the stub `node_modules/.prisma/client` the tests import), and
  a symlink `node_modules/.vite-temp -> ../.vite-temp`: Vite writes its
  bundled config there and handles only `EACCES`, so the read-only sealed
  layer's `EROFS` stopped every suite.
- **Setup**, offline in every run pod: the Prisma client
  (`prisma generate`) and `tsc --build` of the four platform packages
  their turbo `post-install` builds, whose `dist` the tests import. Both compile the checkout's own sources,
  so they are setup, not prepare; the export after setup has an empty
  diff against the commit (every output is ignored by its `.gitignore`).
- **Data**: `prisma migrate deploy` and the seed program `prisma db seed`
  runs (`ts-node scripts/seed.ts`), without Yarn; the seed has 40 users.
- **Suites**: timezone (`TZ=America/Los_Angeles`, `VITEST_MODE=timezone`),
  integration (with `{database_url}`) and unit, through `node
  vitest.mjs run`. Isolated, not with the CI's `--no-isolate`: without
  isolation the files that share a worker leak mocks and torn-down DOM
  globals into each other, and which files share one depends on timing
  (459 failed cases and 154 unhandled errors in one run); isolated, the
  unit suite passed 4,146 cases, Cal.diy's own CI count. `--maxWorkers=4`,
  the pod's CPUs rather than the host's, and `--no-cache`, because the
  cache lives in the sealed `node_modules`.
- **Single test**: vitest's `-t` matches the describe blocks and the name
  joined by spaces, its report joins them by ` > `, and a title can hold
  ` > ` itself (D6), so the configured command is a `/bin/sh -c` script
  that turns each ` > ` of the pattern into `(?: | > )` before it runs
  vitest; `{test_file}` and `{test_name_pattern}` stay whole arguments
  (D4). A pattern that so matches a second case of the file runs it, and
  a selected run with a neighbour that ran is `Selection` (D7), so the
  wider pattern fails closed. `replica::cal_diy` runs four single tests:
  the most nested unit case, an integration case, the longest name and
  `returns null for hours > 14`; the run of the commit that made the
  change is named in #13's pull request.

**Exclusions** (D5): none, on either leg. Two files looked like
candidates and are not excluded, because the runs showed they can pass:

- `googlecalendar/lib/__tests__/CalendarService.test.ts` (22 cases)
  asserts, only when `CI` is unset, that native `Date` is more than 5
  times as fast as dayjs. In the full unit run on the arm64 runner the
  ratio measured 3.72 and failed the baseline (run 47301699759,
  2026-12-04). Excluded on arm64 for the next runs, the file passed on
  its own in each, and the whole suite run again without the exclusion
  passed in run 47881533000 attempt 1 (4,146 cases) and failed in
  attempt 2 at 4.29 (2026-12-07): 2 failures in 3 full runs, a
  wall-clock flake under load, not a test that cannot pass on arm64. The unit suite sets
  `CI=true`, as Cal.diy's own CI has it on the same runner class
  (`ubuntu-latest`, where GitHub Actions sets it). At the pinned commit
  `CI` changes four things, on both legs, not only arm64: the speedup
  ratio of `CalendarService.test.ts` (line 317, the only assertion that
  reads `CI`) is not asserted; 15 files of the unit suite take Cal.diy's
  CI timeout of 5 s instead of 20 s (16 in the repository, the sixteenth
  in the integration suite, which does not set `CI`); and vitest's own
  defaults turn stricter, `allowOnly` off (a stray `.only` fails) and
  snapshot update `none` (a missing snapshot fails instead of being
  written). `vitest.config.mts` does not read `CI`, and the single tests
  run under the same suite variables. On the dev host's slower pod (3 CPUs, the unit suite
  in 573-655 s against 106-243 s on a runner) some of those cases took
  5.3-5.6 s, so such a host fails them; the runners are the reference.
- `bookings/.../reschedule.test.ts` (18 cases) failed on the dev host in
  2 of 2 runs (unhandled rejections of unawaited `vi.waitFor` in a pod of
  3 CPUs) and passed in every runner run.

`replica::cal_diy` still runs a suite with exclusions once more without
them after the baseline, and each excluded file on its own, and prints
the outcome: the evidence an exclusion must name, run by run.

**Measured** on the hosted runners (4 CPUs, 16 GB), at commit `a10fe9b`
of this PR, the configuration as shipped but for `min_passed` (then
4,082, now 4,104; every run passed 4,146) and comments, on 2026-12-07:

| Measured (per leg, runs 47897194391 attempts 1-3) | x86_64 | arm64 |
| --- | --- | --- |
| Job wall time (build included) | 9 min 36 s, 9 min 40 s, 11 min 37 s | 8 min 48 s, 9 min 11 s, 6 min 37 s |
| `replica::cal_diy` total | 538.2, 545.4, 622.9 s | 495.6, 510.4, 365.7 s |
| Install (`yarn install`) | 129.2, 129.4, 165.0 s | 115.1, 115.0, 85.1 s |
| Prepare pod `memory.peak` | 9.11-9.18 GB | 8.82-8.94 GB |
| Egress | 3,557 connections: registry.yarnpkg.com:443 3,551, binaries.prisma.sh:443 6; refused 0; 751 MB down | the same counts; refused 0; 742 MB down |
| Sealed (ADR-057) | 299,006 nodes, 3,278,224,334 B | 299,004 nodes, 3,236,137,230 B |
| Baseline timezone / integration / unit | 5.4-6.9 / 13.2-16.6 / 193-243 s | 3.7-6.4 / 7.9-12.6 / 106-180 s |
| Cases passed (of the report) | 62 of 64, 114 of 115, 4,146 of 4,196 | the same |
| Excluded | 0 of 4,375 | 0 of 4,375 |
| Unit pod `memory.peak` | 2.15-2.21 GB | 2.33-2.35 GB |
| Largest report (unit) | 5,160,736 B | 5,160,735 B |
| Delegated cgroup `memory.peak` | 13.65 GB | 13.35-13.50 GB |
| Data copy per run | 0.2 s | 0.2 s |

The same counts came from run 47918322009 attempts 1-3 on `63f7b94`
(the shipped configuration then) and run 47924565681 on `1d17328` (that
commit with main merged in), both legs green, 2026-12-07. The single
command's ` > ` change and the fourth single test came after them; they
change no count above. The earlier runs
(47301699759, 47305022663 attempts 1-2, 47881533000 attempts 1-2;
2026-12-04 to 2026-12-07) printed the same seal and egress
counts on their leg; their case counts differ by their exclusions only.
Every command's limit is at least 3.6 times its slowest measured run (the unit
baseline's 2,400 s against 655 s on the dev host) and
6.6 times its largest output, on the runners and on the dev host.

The vitest layout and the single rule are in D6 and D7. A name with a
line break (28 of the 4,178 unit cases of a dev-host report) cannot be
selected; the test runs one and checks that it is not green.

**Limits** in the configuration, from these numbers: prepare pod 12 GiB of
memory (1.4 × the pod's peak), 6 GiB workspace (1.97 × the 3.28 GB sealed),
1,000,000 workspace inodes (3.3 × the sealed nodes) and 5 GiB of `/tmp`
for Yarn's cache (the format requires the pod's memory to hold its memory
file systems); run pods 8 GiB of memory (3.6-4.0 × the unit pod's
2.15-2.40 GB peak). The command limits stay as configured (above). `min_passed` is 99 % of the
passed count, the same on both legs (62, 114 and 4,146), rounded down:
61, 112 and 4,104.

## Consequences

- The core gains a port and a contract; the format lives in one adapter,
  so a second format (or a second adapter over the same format) needs no
  core change.
- A configuration an agent writes cannot reach GitHub, a host off the
  operator's list, an IP address or a port other than 443 during install,
  cannot override the proxy variables, cannot put a placeholder in the
  program position, and cannot ask for a pod the sandbox would refuse.
- A report that is truncated, too large, too deep, malformed, uses a DTD
  or disagrees with the exit status never makes a run green; neither does
  a failed or errored case, a selection that ran nothing, a baseline
  suite below its own minimum (no case, only skipped ones), a selection
  that ran something else, or a suite command that wrote no report. A
  report whose suite counts more failures and errors than its cases hold
  is refused as inconsistent; that check is not what keeps the measured
  hidden failures out (D6, D7).
- **Negative:** the reader refuses XML a looser reader would take (a DTD,
  processing instructions, unknown elements). A test runner whose reporter
  emits those cannot be used until the reader learns them, by a change to
  this ADR.
- **Negative:** Node's report layout names no file, so a Node single test
  whose file holds a glob character is `Selection` (D6). vitest's names
  the file; a vitest test whose name holds a line break cannot be run as
  a single test, and a configuration whose command maps ` > ` to a space
  cannot run one whose title holds ` > ` (D6). Such tests run by file
  (`Selection::File`, ADR-065 D1).
- **Negative:** the bounds marked estimated or chosen may be wrong for a
  repository nobody read yet; each refusal names the key and the bound.
- **Negative:** no failure is tolerated, so a flaky test fails the
  baseline in every run it fails, until a human (or #14) excludes it.
- **Negative:** an excluded test is not run and not reported; nothing
  notices when it would pass again, and the suite's `min_passed` bounds
  only how few passes are left, not what an argument does (D5).
- **Negative:** the loader cannot judge what a runner's flags mean, and a
  command or an exclusion argument can change what the exit status
  means (measured: vitest's `--dangerouslyIgnoreUnhandledErrors` makes an
  unhandled rejection green). A configuration is trusted as far as its
  origin; constraining an agent's commands and arguments is a
  requirement on #14 (D5). ADR-072 closes it: its loader rules (D2) and
  its judge of what a configuration's commands do (D7).
- **Negative:** a configuration that lists suites with a shorter suffix
  first must be reordered; one whose suites share a suffix must be split
  differently.
- **Negative:** an image an operator exemption lets in cannot be used in
  a replica until #14 carries the exemption through the port (D9).
  ADR-072 D1 carries it through the port and closes it.
- **Negative:** an install that writes into a `discover` directory the
  repository already carries is not sealed there, and no configuration
  can seal it, so such a repository's runs are red, never green (D9).
- **Negative:** every `open` pulls its images again: warm that is no
  request for an operator's configuration and one manifest request per
  image for an agent's (ADR-032 S6), and an image trimmed since `prepare`
  is fetched again, which costs the registry's time (D9). ADR-072 D15
  makes a warm pull of an agent's image that the store pins no request
  either.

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
- **Tolerated failures (quarantine) judged from the exit status and the
  report.** The first draft. Rejected after review run 2 measured three
  failures that both reporters hide next to a tolerated one (D7). A second
  run of the suite without the listed tests, which must exit 0, would
  close those shapes too, but it still needs the runner's exclusion flags
  to leave the tests out, and it runs the suite twice; excluding them
  from the one run is the same mechanism at half the time.
- **Exclusion as a list of test names that the adapter turns into flags.**
  Rejected: each runner spells exclusion differently (a file glob for
  vitest, a name pattern for Node), so the adapter would need a
  per-runner translation the format does not otherwise have; the
  runner's own arguments say exactly what runs.
- **A wildcard or suffix egress rule (`*.npmjs.org`).** Rejected, as for
  ADR-035's redirect hosts: exact hosts only.

## Accept when

Part 4 of #13 reaches a green Cal.diy baseline in an offline Verify pod on
both legs, and:

1. part 3's fixture (Node's `junit` reporter) and part 4's Cal.diy run
   (vitest's `junit` reporter) confirm or correct `junit::case_file` (D6);
   *part 3*: Node's corrected it: no `file` and `classname="test"`, a
   rule of its own in `case_file` and in the single-test check (D6);
   *part 4*: vitest 4.1.8 confirmed it (the file relative to the root in
   `classname`, no `file`) and corrected the single-test check, which
   now takes the skipped cases `-t` leaves in the report (D6, D7);
2. part 3's fixture runs Node's two measured shapes of D7 (a test that
   throws after its passing subtest, an exception after the tests) in a
   pod, and neither is green; part 4 runs the Cal.diy baseline on x86_64
   and arm64, and every exclusion its configuration carries names the
   runs that showed the test cannot pass on that architecture (none if
   none fails); *part 3*: both Node shapes ran in a pod, the first
   `NoReport` ("disagree"), the second not green with a failed case (D7);
   *part 4*: green on x86_64 and arm64 three times each (run
   47897194391, D10), with no
   exclusion on either leg (D10);
3. the numbers of D8 that the runs measure (egress hosts, configuration
   size, cases, report size, command times and outputs) are entered with
   their measured values, and a bound the measurement contradicts is
   changed here first; *part 3*: the fixture's values are in D9 and
   contradict no bound of D8; *part 4*: Cal.diy's are in D8 and D10 and
   contradict none either.
