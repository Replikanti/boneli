# ADR-072: The environment builder: replica configurations an agent writes

- Status: proposed
- Date: 2026-12-09

#14. For a repository the operator has not configured, an agent proposes a
replica configuration (ADR-058), the runner tries it, and the result goes
back to the agent until a proposal is green and passes a judge, the agent
asks a question, or the budget ends. This ADR decides what the runner
lets such a configuration do, how the judge decides that it reports
failures, and how the result is adopted. It amends ADR-058 D9's health
wait (D2); ADR-058 itself is unchanged.

The issue lands in seven pull requests, and each adds its decisions here:

1. `Agent` configurations in the `Replica` port and the loader (D1 to
   D3);
2. the port additions the judge and the adoption need (D4, D5);
3. the domain's build machine, the judge's rules and the new ports (D6
   to D8);
4. the use cases `BuildEnvironment` and `OnboardRepo` (D9);
5. build logs in `boneli-store-fs` (D10);
6. the `EnvironmentAgent` port on Claude Code (D11);
7. the live acceptance on the fixture, the operator guide, and this ADR
   accepted with the measured values.

## Context

Until now every configuration the runner loaded was the operator's.
ADR-058 already separated the two origins where it was cheap: the loader
takes an `ImageOrigin` with the bytes, an `Agent` configuration may name
only the prepare egress entries on the operator's list (ADR-058, D3), and
it declares no artifact (ADR-070, D2). It left three requirements on this
issue:

- **The exemption record.** An agent's image reference that no `Required`
  signature rule covers passes only through an operator exemption, and
  ADR-032 S5 requires the first use case that pulls one to write the
  exemption to its log. The `Replica` port had nowhere to return it, so
  `ReplicaPods::prepare` refused every exempted pull (ADR-058, D9). The
  measured first stack (`node:22`, `postgres:17`) is admitted only by the
  documented `docker.io` + `library/` exemption (ADR-032 S4), so an agent
  could not build a replica of any measured repository.
- **Commands and exclusions.** The loader cannot judge what a runner's
  flags mean. One argument, vitest's `--dangerouslyIgnoreUnhandledErrors`,
  turns a run with an unhandled rejection green (ADR-058, D5), and an
  exclusion keeps a test from running at all.
- **Egress.** An agent's prepare may reach only the operator's hosts
  (ADR-058, D3). How the builder handles a host the install needs and the
  list lacks is a later decision of this ADR (D9).

Two facts bound what the runner can ask of an agent. The agent's pod
reaches only `api.anthropic.com` (ADR-053, D4), so it cannot resolve a tag
to a digest or look a registry up. And ADR-032's preset exemption admits
all 181 repositories of `library/` at any digest ever pushed to them, so
the exemption alone pins nothing the agent did not choose.

## Decision

### D1. The exemption comes back through the port

`Replica::prepare` returns `PrepareReport { exemptions, result }`. Every
pull that reported an exemption is in `exemptions` as `PulledExemption {
container, image, digest, exemption }`, in configuration order, whatever
`result` is: an image ran in the `Prepare` pod once it was pulled, so a
record that only a prepared layer carried would leave a run of an
exempted image unrecorded whenever a step failed. A refusal before the
first pull (the loader, the broker rules, an artifact fetch) reports
none, since nothing was pulled. The caller writes the records to its log
(the build log, D9 and D10), which is ADR-032 S5's requirement.

The pod adapter no longer refuses an exempted pull. Two rules keep the
record honest:

- **Operator references are never exempted.** The `ImageStore` contract
  says so (`exemption-reported`), and a store that reports one anyway
  breaks it: `prepare` keeps the record in its report and ends with
  `Prepare` before any pod, rather than run an operator's image whose
  check it cannot name.
- **`open` sees the same exemptions.** `open` pulls every image again
  (ADR-058, D9) and now requires, per container, exactly the exemption
  `prepare` reported, `None` included. A pull that gains, loses or
  changes one (an exact-repository exemption where `prepare` saw the
  `library/` prefix) is `Failed`, and no pod is created. The operator
  changed the store's policy in between, so the record `prepare` gave
  would no longer describe the pod.

Every pod the adapter creates for a configuration is built from the
`Pulled::rootfs` of its own pulls of that configuration, as ADR-032's
binding requires: no `SandboxSpec` of a replica is built anywhere else.

Three contract clauses, each with a mutant in `boneli-replay-check`:
`prepare-reports-exemptions` (an agent fixture's exemption is reported,
and so it is by a `prepare` that fails at a step after its pulls),
`operator-prepare-reports-none` (the operator's configuration and the
agent fixture's own bytes entered as the operator's report none) and
`agent-policy-bounds-check` (D3, five sub-checks, a mutant each). The
counts go to 120 clauses and 163 mutant cases over all ports (117 and 156
before).

### D2. What the loader holds an agent's configuration to

`LoadPolicy::new(egress, images, max_pod, max_command)`. For an `Agent`
configuration the loader refuses, each as `Config` naming the key:

- a container whose `(image, digest)` pair is not in `images` byte for
  byte (`container[n]`). The catalogue is the operator's digest list;
  registry prefixes, look-alike letters and blanks never match (the
  format's own rules refuse the last two first, at the same container),
  and neither does the right digest under another name or the right name
  at another digest;
- any `exclude_amd64` or `exclude_arm64` key
  (`tests.suite[n].exclude_amd64`, the first architecture first);
- a `[limits.prepare]` or `[limits.run]` field above `max_pod`'s;
- a step's (`prepare`, `setup`, `data`), suite's or service's `wall_ms`
  or `health_ms` above `max_command.wall_ms`;
- an `output_bytes` or `tests.report_bytes` above
  `max_command.output_bytes`.

The maxima are inclusive. `Default` is empty and zero, so a runner that
configures no policy refuses every agent configuration (fail closed). An
`Operator` configuration is not held to any of it. The egress list
(ADR-058, D3) and the artifact refusal (ADR-070, D2) stay where they
were.

`health_ms` bounds a service's whole health wait, for every origin. ADR-058
D9 started the last try at or before `health_ms` and bounded each try by
10 s or `health_ms`, so a wait could run to `health_ms` plus up to
`min(health_ms, 10 s)`, past `max_command.wall_ms`. The wait now starts no
try at or after `health_ms` from the first, also when a sleep overran,
and bounds each try by the time left (still at most 10 s). An operator
configuration loses only the try that started at `health_ms` and the time
a last try ran past it; Cal.diy and Documenso both set 120,000 ms.

Why each rule:

- **Images by catalogue, not by exemption.** The exemption admits a
  repository prefix at any digest (ADR-032 S4), and the agent cannot
  resolve a digest itself (Context). A catalogue the operator keeps puts
  the choice of a digest where the knowledge is: seven images cover the
  three repositories measured so far.
- **No exclusion.** An exclusion keeps a test from running, and nothing
  notices when it would pass again (ADR-058, D5). Both exclusions the
  repository has, Cal.diy's `reschedule.test.ts` (ADR-071) and
  Documenso's two files (ADR-068, replaced by an operator artifact in
  ADR-070), were operator decisions with evidence. An agent's
  configuration runs without them, and the judge (D7) refuses an attempt
  that a flaky test turns red, which is a refusal, never a false green.
- **Limits as maxima.** The pod limits are the runner's resources and the
  command bounds what one run may cost; the agent picks values within
  what the operator gives the runner.

Commands, arguments and variables are not checked here. A runner flag
that changes what a failure does to the exit status is the judge's (D7,
which plants a known failure and requires it to surface through the
configuration's own commands under its own variables). An allowlist of
programs, flags and variables was rejected (below).

### D3. `agent_policy`: one source of truth

`Replica::agent_policy() -> AgentPolicy { platform, egress, images,
max_pod, max_command }` returns what the adapter's loader admits from an
`Agent` configuration. The builder hands exactly this to the agent (D9),
so what the agent is told and what `check` enforces cannot drift apart:
the contract clause `agent-policy-bounds-check` requires that an agent
configuration outside the policy is `Config` in `check`, `egress` and
`prepare`, that this `prepare` pulls nothing and creates no pod, and that
the same bytes pass as the operator's. It does so for each part of the
policy, a sub-check and a fixture each: an image outside `images`, an
egress host outside `egress`, a pod limit above `max_pod`, a command
limit above `max_command`, and an exclusion, which no policy admits. Four
of its five mutants enforce a catalogue with one image more, an egress
list with one host more, no pod maximum and no command maximum than they
report; the fifth never reads an exclusion. `MemoryReplica` holds its
scripts to all of D2 too: a script states its images, egress, largest pod
and command limits and whether it excludes a test, and its default policy
refuses every agent configuration.

`agent_policy` offers no artifact, since an agent declares none (ADR-070,
D2). `[tests] runner_paths` is a required key for every origin already
(ADR-065, D2), so a proposal declares the files its runner loads besides
the tests.

### D4. The judge's port: one suite, planted files, the workspace

The judge (D7) plants a known failure next to a configuration's tests and
requires the configuration's own commands to report it. The `Replica`
port gains what that needs:

- **`Selection::Suite { suite }`** runs one suite's baseline command
  alone, with this platform's exclusion arguments (an operator's
  configuration; an agent's has none, D2), and judges it as a baseline of
  that suite: exit 0, no failed or errored case, at least its own
  `min_passed`, `NoReport` when it wrote no report. The name is matched
  byte for byte, so `Unit`, `unit `, `unit` with a zero-width space and
  the empty name are `Selection` for a suite `unit`, before any copy or
  command. A planted file can then be judged under the very command the
  baseline runs, without the cost of every other suite.
- **`suites(config)`** gives each suite's name, file-name suffixes and
  minimum, in configuration order, under the same rules as `check`: the
  judge picks a suffix to name its file by, and the adoption (D5) needs
  the names.
- **`plant(pod, files)`** writes new files into an open pod's workspace,
  in order, and stops at the first failure. Each of these is `Failed`:
  any entry at the path (a regular file, a directory, a FIFO, a device,
  a symlink, dangling or not), a missing parent directory or one that is
  a file, a path into repository metadata, and content over 65,536
  bytes, holding a NUL or not UTF-8. The checks on the content and the
  path's metadata run before the first write; the others are the
  write's own. `ReplicaPods` writes each file with one exec of
  `PLANT_SCRIPT` under `/bin/sh` in the first container, the content in
  the variable `C` and the path as `$1`, so neither is ever a shell
  word. The script refuses any entry at the path (`[ -e ]` or `[ -L ]`),
  writes the content into a private temporary file that `/bin/mktemp`
  creates beside it (`O_EXCL`, mode 0600), links that file to the path
  with `/bin/ln` (`link(2)` fails on any existing entry, so one that
  appeared after the check fails it too), then requires the path to be
  a regular file that is the temporary one (`-ef`), which a directory or
  a link to one that appeared in between and took the link inside it is
  not, and removes the temporary name on every exit. A kill by the
  exec's wall limit can leave that name, a dot file beside the path that
  no runner collects. The first container therefore needs `/bin/sh`,
  `/bin/mktemp` and `/bin/ln`; a missing one fails the exec, and so the
  plant, with the shell's message in the detail.

  `set -C` alone, the noclobber of ADR-053 D2's writer, was the first
  version and is not enough here: dash, bash and BusyBox's ash refuse
  only an existing regular file under it, so a FIFO or a symlink to a
  device at the path was written to and the exec exited 0 with no
  planted file there (review of part 2). `plant_script_on_a_real_shell`
  runs the script on the host's own `/bin/sh` against each kind of
  entry, and against a directory and a link to one that appear after the
  check; the node fixture's acceptance runs it in `node:22`.
- **`export(pod)`** gives the pod's workspace as `Sandbox::export` does,
  without the dependency layers; after `close` it is `UnknownPod`. The
  judge compares it with the workspace it opened the pod with (D7).

Why 65,536 bytes: the content travels as one environment string, and Linux
refuses an exec whose single argument or environment string is over
`MAX_ARG_STRLEN`, 32 pages of 4 KiB = 131,072 bytes; 64 KiB leaves half of
it for the variable's name and any later growth. The judge's planted
files are short test files of a few cases (PR 3 ships and measures
them). UTF-8 follows from the transport: an environment value of the
port's `Command` is a `String`.

A plant through a directory that setup turned into a symlink lands where
the link points: the write succeeds and no runner collects the file. The
judge sees that as a planted failure that never surfaced, a refusal,
never a false green; `MemoryReplica`'s `setup_links` pins it
(`plant_through_symlink_is_not_collected`).

`MemoryReplica` models the test runner the judge's tests run against: a
planted file is read line by line as `pass <name>`, `fail <name>` or
`unhandled <name>` and routed to the first suite whose suffix it ends
with, and a script's `Pipeline` says whether a failure reaches the
report, whether an unhandled error makes the run `NoReport`, and whether
the report is made up and holds no planted case at all. Those are the
three ways a configuration can hide a failure that D7 measures.

Five contract clauses, each with a mutant: `suite-selection-runs-one-suite`
(the first suite of the silent fixture alone is one green run of it, its
silent last suite is `NoReport`; the mutant runs the whole baseline),
`unknown-suite-is-selection` (the mutant trims, drops zero-width spaces
and folds case), `planted-failure-is-reported` (a planted file with one
failing case makes its `File` selection not green with that case; the
mutant writes nothing), `plant-refuses-existing-path` (a second plant at
the same path and one into `.git/` are `Failed` and the first content
still fails; the mutant swallows the refusal) and
`closed-pod-export-is-unknown` (the mutant exports an empty workspace).

### D5. Adoption: the runner writes the minimums and the egress

The configuration the runner keeps is not the agent's text: the runner
sets every suite's `min_passed` from the confirmation runs (D7) and the
final egress list, and `Replica::adopt(config, &Adoption { minimums,
egress })` writes them. It gives the configuration in canonical form,
with the same origin, and is `Config` for:

- a suite of the configuration with no minimum, a minimum for a name no
  suite has (byte for byte), and a second minimum for one suite;
- a minimum outside 1 to 100,000, the format's own bound on `min_passed`
  (ADR-058, D7);
- an egress entry the configuration does not declare, or one named
  twice; the kept entries are written in the configuration's order, so
  the adoption can only drop hosts, never add one;
- a canonical form over 262,144 bytes, the loader's bound (ADR-058, D8).

The canonical writer, `boneli_replica_toml::render`, writes a loaded
configuration back: one key per line in ADR-058 D2's order, basic
strings with `"`, `\` and every control character (U+0000 to U+001F,
U+007F to U+009F) escaped, the rest of Unicode as it is, templates with
`{{` and `}}` for literal braces, environments and per-architecture
artifact sources as inline tables, and no comments. It covers every key
on main, `[tests] runner_paths` (ADR-065) and `[[prepare.artifact]]`
(ADR-070) included. `adopt` loads the configuration, replaces the two
fields, renders it, loads the result again and requires it to equal the
replaced configuration; any difference or a load failure is `Failed`. So
nothing but the two fields can change, whatever the writer gets wrong:
the writer fails closed.

Every shipped replica and the node fixture round-trip, and the canonical
form is a fixed point (`render_round_trips_every_shipped_replica`, which
prints the sizes): Cal.diy 15,555 bytes as written, 8,616 canonical;
Documenso 14,013 and 7,059; the fixture 3,402 and 2,848. The canonical
form drops comments and blank lines, so it is shorter than a hand file;
an input written without blanks can still be longer once rendered with
the canonical spacing, which the size bound refuses
(`adopt_refuses_oversized_render`).

Three contract clauses, each with a mutant: `adopt-sets-minimums` (each
suite's minimum one more and the egress without its last host are what
`suites` and `egress` of the result give; the mutant keeps the input's
minimums), `adopt-keeps-the-rest` (adopting the operator's and the agent
fixture's configuration with their own values gives the same origin, a
configuration `check` accepts with the same egress, suites, suffixes and
minimums, and a prepared layer with the same runner paths; the mutant
returns an operator's configuration for an agent's) and
`adopt-refuses-partial-minimums` (the mutant gives the input back). With
D4's five the counts go to 128 clauses and 171 mutant cases over all
ports.

## Consequences

- An agent's configuration can name an exempted image; the exemption is
  on the report of every `prepare` that pulled it. The build log record
  lands with the use case (D9).
- The operator keeps a digest catalogue, the egress list and the maxima.
  The default refuses every agent configuration.
- Cal.diy's hand configuration without its two exclusion lines and the
  node fixture's both pass the agent rules as an agent's under the
  acceptance policy (the fixture's and Cal.diy's two images, the union of
  the hand configurations' egress, Cal.diy's largest limits and bounds),
  so the rules leave room for both. The committed `replicas/cal-diy.toml`
  is refused as an agent's, naming its exclusion.
- **Negative:** a change of the store's exemption policy between
  `prepare` and `open` makes every later `open` of that layer fail until
  it is prepared again.
- **Negative:** a repository whose image the catalogue lacks can be
  reproduced only as a question that names the image (D9).
- The judge can run one suite, plant files and read the workspace back
  through the port; the runner, not the agent, writes the minimums and
  the egress of the configuration it keeps.
- **Negative:** the adopted configuration is in canonical form and keeps
  no comment of the agent's text; the build log keeps the agent's
  proposal as it was written (D10).
- **Negative:** D2 constrains no command, argument or variable. Until the
  judge (D7) runs, an agent configuration whose flags hide a failure
  passes the loader; the use case that runs the judge is the only caller
  that wraps agent bytes as `Agent` (D9), and no code does so before it.

## Alternatives considered

- **Keep refusing exempted images (ADR-058, D9).** Rejected: the measured
  first stack is admitted only by the `library/` exemption, so no agent
  configuration of a measured repository could be prepared.
- **Return the exemptions only on success.** Rejected: an image whose
  step later failed still ran; S5 is about the run, not the layer.
- **An allowlist of programs, flags and variables for agent commands.**
  Rejected: Cal.diy's own hand configuration would fail it (its `single`
  is a `/bin/sh -c` script, and its suites set `CI`, `NODE_OPTIONS`, `TZ`
  and `VITEST_MODE`), the flags such a list names differ between the two
  vitest versions ADR-058 measured (3.2.7 and 4.1.8), and a setup step
  can rewrite the runner whatever its flags are. The judge (D7) checks
  what a configuration does instead of what it says.
- **Agent-declared exclusions with evidence.** Rejected for now: the
  evidence is a flake rate over many runs, which the operator gathers
  (ADR-071 measured 1 failure in 41 runner runs); an agent cannot.
- **Resolve tags to digests for the agent.** Rejected: it needs registry
  access on the agent's behalf and still pins whatever the agent chose;
  the operator's catalogue replaces it.

## Accept when

PR 7 of #14 has run the live acceptance on the fixture by hand: the
`Agent` build is `Ready` within 16 attempts, every test file with a
passed case under the hand configuration has one under the agent's, and
the sum of the agent configuration's lowest per-suite pass counts is at
least the hand configuration's sum of minimums, 5. Each later part adds
its decisions here before then.
