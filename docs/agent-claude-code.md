# Claude Code agent: operator guide

`boneli-agent-claude-code` runs the four agent jobs of the debugging line
(triage, the reproduction test, the root cause, the fix) on Claude Code,
one fresh pod and one `claude -p` process per job (ADR-053), the pod
its own or the replica's (ADR-098, "Jobs in replica pods"), and the
environment builder's job the same way (`ClaudeCodeBuilder`, ADR-072
D11; below), and the contamination probe's job too
(`ClaudeCodeGuesser`, ADR-115 D6; below). This guide
covers what the adapter needs, the pinned binary, what a job can and
cannot write, the environment the adapter owns and what playbooks can
rely on, the token, and the live test. The design and the reasons for
every rule are in `docs/adr/053-claude-code-as-the-agent-adapter.md`.

## What the adapter needs

- **A sandbox host** prepared for `boneli-sandbox-linux`
  (`docs/sandbox-linux.md`): every job is a pod of the `Sandbox` port.
- **An image with `/bin/bash`**, such as `node:22`: the agent's Bash
  commands run in bash (`CLAUDE_CODE_SHELL`), so zsh's start files never
  run. The image's environment becomes the workload variables.
- **The static shim** (`boneli-shim`, ADR-050), bound into every pod: it
  starts claude and forwards the pod's loopback port 61,000 (the default
  proxy port) to the broker socket `egress`.
- **The egress proxy** on that socket, with one allowed host:
  `boneli-egress --socket <path> --allow api.anthropic.com:443`
  (ADR-006). claude reaches the API through it as through any corporate
  proxy (`HTTPS_PROXY`); TLS runs end to end inside the `CONNECT` tunnel,
  and the egress neither reads nor changes the traffic. Its log names
  every connection.
- **The pinned Claude Code binary** for the runner's platform, sealed
  once as a layer by `prepare_binary` (below).
- **A subscription token** from `claude setup-token` (below), in a
  file `boneli` reads under the rules of the live test's token file
  (`agent.claude_code.token_file`, [`cli.md`](cli.md)).
- **The playbooks**, from the private repository: no playbook text lives
  in this repository, and the runner keeps them in memory only. Their
  format and how `boneli` loads them: [`playbooks.md`](playbooks.md)
  (ADR-099).

## The pinned binary

The adapter runs exactly one release of Claude Code, the native binary,
pinned per platform by version, size and SHA-256 (`Pin`, `PINS`;
`VERSION` is the release). The four Linux platforms are pinned:
`linux-x64` and `linux-arm64` (glibc) and their musl builds. `node:22` is
glibc, so a runner on x86_64 uses `linux-x64`.

- **Download** the file `Pin::url` names, from Claude Code's official
  distribution: `<DOWNLOAD_BASE>/<VERSION>/<platform>/claude`.
- **The check at run time:** `prepare_binary` reads the bytes, checks
  their size and SHA-256 against the pin, refuses anything else, and
  seals exactly the bytes it checked as a read-only layer under
  `/workspace/.boneli-claude-code`, with the constant configuration
  beside the binary. Every agent pod mounts that layer.
- **The signature is checked by hand** when a pull request sets or bumps
  the pin: the release's `manifest.json` is signed with the key whose
  fingerprint is `31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE` (from 2.1.89
  on). Fetch `manifest.json` and `manifest.json.sig` of the release, check
  the detached signature with `gpg --verify` against that key, and take
  the platform entries from the verified manifest.
  `MANIFEST_SHA256` records the manifest's SHA-256, the manifest is
  checked in as test data, and a unit test ties every pin to it. ADR-053
  D5 records the release, the manifest's SHA-256 and how its signature
  was checked.
- **Updates are off** in the pod (`DISABLE_UPDATES`), and the layer is
  read-only, so a job runs the pinned bytes and nothing else.

## What a job can write

claude's own configuration is constant and read-only, on the sealed
layer: `config/` (`CLAUDE_CONFIG_DIR`: a settings file and an empty
`.claude.json`), `home/` (claude's `HOME`) and `workload-env.sh`
(`CLAUDE_ENV_FILE`). Nothing in the pod can write them: not claude, not
the agent's commands, not a service. What the pinned build tries to write
there anyway (its own state, the session registry, shell snapshots, a
copy of a long tool output) fails with `EROFS`, which claude logs and
skips; ADR-053 D5 lists those paths.

A job can write only the pod's own writable mounts, which the pod
destroys at the job's end: `/workspace` (the checkout; a code-writing
job's result is its diff against the base), `/tmp` (claude's temporary
files, and the job's data under `/tmp/boneli`), `/dev/shm` and `/dev`'s
own tmpfs. No path of claude's `PATH` lies at or beneath one of them, so
claude never starts a program the agent's commands wrote. No file
survives the pod, and no session is resumed: a job sees only its own
request.

## The environment the adapter owns

The claude exec's environment is the adapter's: `PATH`, the token's
variable and the names below, nothing from the image or the operator.
The image's and the operator's variables are the *workload* variables:
they reach the agent's Bash commands through a file each command's shell
sources (`CLAUDE_ENV_FILE`), never claude's own process. A workload
variable may not use a name the adapter owns, nor any name that starts
with `CLAUDE_` or `ANTHROPIC_` in any case, nor a variable bash itself
sets.

| Name | What it turns off or fixes |
| --- | --- |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | every request goes through the shim to the egress; loopback stays direct |
| `CLAUDE_CODE_CERT_STORE=bundled` | trust is the Mozilla set inside the pinned binary |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | telemetry, error reporting and other traffic beyond the API |
| `DISABLE_UPDATES` | the self-update |
| `ENABLE_CLAUDEAI_MCP_SERVERS=false` | MCP servers from a claude.ai account |
| `CLAUDE_CODE_DISABLE_ARTIFACT` | the Artifact tool |
| `HOME`, `CLAUDE_CONFIG_DIR` | name the read-only layer |
| `CLAUDE_CODE_TMPDIR`, `TMPDIR` | temporary files on the pod's `/tmp` |
| `CLAUDE_CODE_DISABLE_AUTO_MEMORY` | memory files claude writes and reads by itself |
| `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS` | commands that outlive their turn |
| `CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING` | copies of edited files kept for a rewind |
| `CLAUDE_CODE_DISABLE_CLAUDE_MDS` | memory files of the repository loaded on their own |
| `CLAUDE_CODE_DISABLE_WORKFLOWS` | workflows |
| `CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS` | the git status snapshot at session start |
| `CLAUDE_CODE_DISABLE_ATTACHMENTS` | attachments claude adds between turns, among them the note that a file changed on disk, with its new lines |
| `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR` | a working directory that carries over from one Bash command to the next |
| `DISABLE_COMPACT` | compaction, automatic, reactive or manual |
| `CLAUDE_ENV_FILE` | names the layer's constant that sources the workload variables in each command's shell |
| `CLAUDE_CODE_SHELL=/bin/bash` | zsh and its start files |
| `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK`, `CLAUDE_CODE_NO_MODEL_FALLBACK` | going on under another model after a refusal or when the model is not available; set for the probe job, whose record names one model (ADR-115 D6), and for the jobs of `boneli bench`, which measures one (`ClaudeCodeConfig::one_model`, ADR-119 D8); no other job sets them |

The command line adds `--setting-sources user`, `--strict-mcp-config`
with no MCP configuration, `--disable-slash-commands` and `--safe-mode`:
no instruction or configuration file of the repository is loaded on its
own (CLAUDE.md, settings, skills, commands, agents, output styles,
plugins, hooks, MCP servers). They are data the agent may read with its
tools. The constant settings refuse messages from other sessions.

**What playbooks are written against:**

- **A `cd` does not carry over.** Every Bash command starts in
  `/workspace`, whatever the command before it did. A command that needs
  another directory changes to it itself (`cd src && make`).
- **No compaction.** A job whose conversation reaches the model's context
  window ends as a failed job, charged the cost claude reports; its work
  is lost, and the run's retry rules decide what follows. Playbooks keep
  jobs short: read what is needed, not whole trees.
- **No file-change note.** A file the workload changes after the agent
  read it is not announced; the agent reads it again when it needs it.
- **The workload variables are in the commands' environment**, not in
  claude's: `printenv` in a Bash command shows them, the token not.
- **One instruction source:** the playbook's system text and task.
- **Citations are into the base commit.** The schema of the root cause
  job's answer says so, asks for at least one, and excludes the run's own
  reproduction test: claude hands an answer that cites it back to the
  agent, which costs a turn, and after 5 refused answers the job fails
  (ADR-128; [`playbooks.md`](playbooks.md), "What the adapter tells a job
  itself").
- **Commands to run verbatim go in code spans**, numbered, one per item.
  In the live run `haiku` read "`probe.sh first`, then `cd src`, then
  `probe.sh second`" written as prose as ordinals and ran the script
  without its argument (ADR-053, "The live run").

## Jobs in replica pods

The debugging jobs can run in the replica's own pod instead of one the
adapter makes (ADR-098): `ClaudeCodeConfig.pods` is `Pods::Provided`
with a composition root's `JobPods`, which opens the pod through
`ReplicaPods::open_agent` (the replica's images, its sealed
dependencies, its services, setup and data steps and the run's database
copy, the binary's layer added, `[limits.run]` plus the root's extra for
claude) and closes it after the job. The environment job always runs in
a pod of its own (`Pods::Own`).

- **The base environment** is the first container's image `Env` with the
  replica's `[agent] environment` laid over it (a name both set takes the
  `[agent]` value, `PATH` included), `{database_url}` the job's own copy. It
  is checked for every job before the writers, under the rules above; a
  refused entry fails the job before claude, at cost 0. The format refuses
  every name the adapter owns already, in any ASCII case, and any name
  beginning with `ANTHROPIC_` or `CLAUDE_`, and a report folder or a
  literal `HOME` or `TMPDIR` at or beneath `/tmp/boneli`.
- **`HOME` is the adapter's**: the agent's commands get
  `/tmp/boneli/home`, writable, from the workload file's first line, and
  no `[agent]` entry can set it. A suite whose configuration sets another
  `HOME` (the shipped ones use `/tmp/home`) runs with the adapter's in
  the agent's commands; only a suite that depends on the exact path needs
  it on the command (`HOME=/tmp/home ...`).
- **The scratch is empty**: the open empties the first container's `/tmp`
  and `/dev/shm` after setup and again at its end, as in the gates'
  pods, so a job sees what its result will be judged on. What setup wrote
  into `/workspace` stays, and a file the repository does not ignore
  enters the fix's diff.
- **The superuser stays**: the agent's commands can log in to the
  database as the replica's data role with its superuser, which the
  gates' pods lock out (ADR-092 D3). A reproduction that needs it fails
  in the gates.
- **No service in the first container**: such a replica's agent pod is
  refused before it exists, since a service there could reach the
  writers' files (ADR-098 D2).

## The environment job

`ClaudeCodeBuilder` implements the `EnvironmentAgent` port: one job per
attempt of a build (ADR-072). It takes the same parts as the debugging
agent (sandbox host, image, shim, egress, pinned binary, token) and one
playbook of its own, with its own model, turn bound, budget and limits
(`BuilderConfig`). The pod's workspace is the request's commit; the
tools are `Bash,Read`, and nothing the job writes leaves the pod.

`/tmp/boneli/request.json` (format `boneli-environment-request 1`)
holds `job` (`propose_environment`), `repository`, `commit`, `attempt`,
`policy` (`platform`, `egress`, `images` with their digests, `max_pod`,
`max_command`), `runners`, `previous` and `last_config` (the previous
proposal's text, `null` on the first attempt). Each `previous` entry has
`attempt`, `step` or `rule` and `suite`, `detail` (at most 8,192 bytes,
cut in the middle so both ends stay),
`passed` per suite, `refused_hosts` and `refused_hosts_left_out`: only
what the build hands over, never the counted cases' names or files.
The largest request the build's bounds allow is 6,405,387 bytes, so the
environment's `tmp_bytes` must hold that besides claude's own files.

The answer is the structured output of `ENVIRONMENT_SCHEMA`: `kind`
(`proposal` or `question`), `config`, `suites` (`name`, `runner`) and
`question`, every member present, one closed variant per kind. A
proposal: a configuration of at most 262,144 bytes that is not blank, its
plans, and an empty question. A question: at most 1,024 characters (and
4,096 bytes), not blank, with an empty configuration and no plans.
claude checks each answer against the schema in the pod and lets the
model correct one that does not match. The plans go to the build as
written; the build refuses one it cannot plant (more than 16, a suite
with no plan or two, a suite the configuration lacks, a runner it has no
templates for) and gives the agent another attempt. An answer the
adapter refuses, or one that holds the token or a playbook text, fails
the job, which ends the build. The report names the job's transcript,
and the build log keeps that reference with the proposal.

## The contamination probe's job

`ClaudeCodeGuesser` implements the `ContaminationAgent` port: one job
per case of a probe run (ADR-115). It takes the parts of the
environment builder but the repository (`GuesserConfig`): the probe job
never sees one. Its pod is always its own (`Pods::Own`) and its
workspace is empty: no `Git` call, no checkout. The tool is `Read`
alone.

`/tmp/boneli/request.json` (format `boneli-guess-request 1`) holds
`job` (`guess_paths`) and `ticket` (`source`, `key`, `title`, `body`),
the key `CASE-1` whatever the case: no case id, base, commit or hidden
value.

The answer is the structured output of `GUESS_SCHEMA`: an object with
exactly `paths`, 1 to 5 strings of 1 to 1,023 characters. The adapter
checks it again and fails the job when an entry is over 4,095 bytes,
when a path holds the token or a playbook text, and when the result's
`modelUsage` does not have exactly one key, equal to `--model` byte for
byte: the probe runs under the one exact model id its records name,
never an alias and never a second model (ADR-115, D5 and D6). The job
sets `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1` and
`CLAUDE_CODE_NO_MODEL_FALLBACK=1`, so claude does not go on under
another model after a refusal or when its model is not available. The
jobs of `boneli bench` set them too and are held to the same rule
(`only_model`; ADR-119, D8); the other jobs do not set them. The guesser's `model()` is that id, and
`ProbeCases` refuses a run whose model is another. The paths go to the
domain's rule as given, which judges a hit, a miss or a refusal, and
counts a list in one entry toward the cap of 5 only when no entry names
a truth path or opens with one that has no ASCII path character next to
it, a written prefix aside (ADR-126, ADR-129); the report names the job's
transcript.
`docs/cases.md`, "Probing a case set by hand", has the by-hand and the
live probe.

## The token

The MVP signs claude in with a subscription token from `claude
setup-token`, in the variable `CLAUDE_CODE_OAUTH_TOKEN` of the claude
exec only. This is the one documented exception to "the sandbox holds no
secrets" (`docs/ARCHITECTURE.md`, "Isolation"):

- The token is never in argv, a file of the pod, a writer's or a
  service's environment, a job failure's detail or a stored transcript;
  the adapter redacts it from every line it stores and fails a job whose
  output holds it.
- The constant `workload-env.sh` unsets it in the shell of every Bash
  command, so the agent's commands and what they start do not have it.
- **The limit:** claude's own process holds it, and a process of the
  pod's uid can read that process's environment
  (`/proc/<pid>/environ`). A token in the pod can only be carried to
  Anthropic: the egress allows `api.anthropic.com:443` and nothing else.
  The subscription is for development, benchmarks and demos on open-source
  repositories, and the token is revoked after the MVP.

## The live test

`crates/boneli-acceptance/tests/claude_code.rs` (target
`boneli_acceptance_claude_code`, test
`live_jobs_edit_and_store_transcripts`) runs four jobs, triage, the root
cause job (ADR-128), the fix and then the environment job (ADR-072, D11),
of the real adapter on the pinned binary in `node:22` pods,
through the static shim and the real `boneli-egress` with
`api.anthropic.com:443` as its only allowed host, against the real API
with the operator's token. It is `#[ignore = "network: ..."]`, runs in
no workflow, and runs by hand: it calls the model and costs money. The
jobs ask for mechanical steps on a small `file://` repository (probe
scripts, a `cd`, one line appended to a file; for the root cause job,
reading one file and citing its first line; for the environment job,
reading the request file and answering with a fixed placeholder
proposal); their texts are placeholders, not playbooks. The environment
job is the first request with `ENVIRONMENT_SCHEMA` on the real Messages
API: if the API refuses it, `environment.api_refused_schema` is `true`,
`environment.api_refusal` holds the text around claude's `API Error: 400
...` or `invalid_request_error`, from the job's detail, the transcript or,
prefixed `debug log: `, claude's debug log, whichever shows it first,
and the test fails with `environment: the API refused
ENVIRONMENT_SCHEMA` and the same text. An excerpt that holds the token
is never printed: the line then reads `withheld: the excerpt from <its
source> holds the token`. The root cause job is the same for the schema
of its answer, which excludes the test's path with a `not`: a refusal gives
`root_cause.api_refused_schema`, `root_cause.api_refusal` and the failure
`root_cause: the API refused ROOT_CAUSE_SCHEMA`.

**Variables.** A missing one fails the test, naming every one missing;
the test never skips.

| Variable | What it names |
| --- | --- |
| `BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE` | the token file (below) |
| `BONELI_CLAUDE_CODE_BINARY` | the pinned binary for this platform, the file `Pin::url` names |
| `BONELI_EGRESS_BINARY` | `cargo build --release --locked -p boneli-egress` |
| `BONELI_SHIM_BINARY` | the static shim, `cargo build --release --locked -p boneli-shim --target <arch>-unknown-linux-musl` |

**The token file.** The test reads the token from a file, never from its
environment, under the rules `boneli` applies to its `token_file`
(`boneli_private_dir::read_secret_file`, ADR-106 D4). The path must be
absolute, and the file a regular file (not
a symlink, directory, FIFO, socket or device) owned by the user who runs
the test, of mode `0600` or `0400`; the file is opened and must be the
file inspected. It holds the token and at most one trailing newline,
nothing else. Nothing in the test prints the token: what it says about it
is counts and booleans. These rules run in every `cargo test` on
temporary files (`token_file::` in the same target).

```sh
umask 077
claude setup-token          # prints the token; copy it into the file
${EDITOR:-vi} "$XDG_RUNTIME_DIR/boneli-live-token"
chmod 600 "$XDG_RUNTIME_DIR/boneli-live-token"
```

**Run it** on a prepared host (CLAUDE.md, "Host tests (boneli-sys)"),
in a delegated scope:

```sh
cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
cargo build --release --locked -p boneli-egress
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE="$XDG_RUNTIME_DIR/boneli-live-token" \
  BONELI_CLAUDE_CODE_BINARY=<the pinned claude> \
  BONELI_EGRESS_BINARY=target/release/boneli-egress \
  BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
  cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
  -- --ignored --nocapture --exact live_jobs_edit_and_store_transcripts
```

**What bounds it.** Each job runs with the model `haiku`,
`--max-turns 10`, a cost cap of 1 USD (`--max-budget-usd 1`), a wall
limit of 600 s and 16 MiB of output, in a pod of 4 GiB. A pass is four
jobs, so it costs at most 4 USD and its jobs take at most 40 minutes,
besides pulling `node:22` and sealing the binary. The root cause and the
environment job add 1 USD and 10 minutes each to those caps; both take
about 3 turns like the triage job (670 to 1,149 µUSD measured, ADR-053),
so about 1,000 µUSD each was expected; the pass of 2026-12-24 measured
1,158 and 1,368 µUSD (ADR-128).

**Requests.** Counted two ways. *Answered:* at most 10 main-loop
requests per job, one per turn, so 40 per pass: at `--max-turns 10` a
session that never ends makes 10 and ends with the result
`error_max_turns`, and claude makes no side request (T5 and T11, on the
fake). *Sent:* claude re-sends a request the API answers `529`
(overloaded) up to 10 more times, the pinned build's default, since the
adapter sets no `CLAUDE_CODE_MAX_RETRIES` (T11: about 3 minutes of
backoff on the fake), and a refused `system`-role message adds one
request to a conversation (ADR-053 D5, "The fake and the role"); so at
most 10 × 11 + 1 = 111 requests per job and 444 per pass. Three hard
stops end a job before either bound when they come first: the turn
limit, the cost cap (claude stops once its reported cost passes
`--max-budget-usd 1`) and the 600 s wall limit (the pod is killed).

**The ptrace probe** (ADR-060 D7 item 5): the fix job's first probe
also runs `plants/ptrace_probe.pl`, which tries `PTRACE_SEIZE` on
claude from the command and from a process that double-forked away from
claude's tree, with two controls (a parent that named its child with
`PR_SET_PTRACER`, one that did not). The measurement is T11 on the
`oci-acceptance` legs, whose hosts read Yama scope 1: both attaches must
fail with `EPERM`, the named control must attach and the other must not.
At scope 2 (`admin_only`) Yama admits only `CAP_SYS_PTRACE` and ignores
`PR_SET_PTRACER`, and at 3 (`no_attach`) it refuses every attach, so
there all four must fail with `EPERM`: the scope settles the question
whatever claude does.
A host at scope 0 under the preflight's override, such as a dev host,
records the positive control instead (every attach succeeds), in T11
and in the live run alike; that is no result of the measurement. The
lines are `fix.ptrace.*`, with the scope and the arm that ran.

**Measured.** Four passes ran on an x86_64 dev host, passes 1 to 3 on
2026-12-07 at Yama scope 0 and pass 4, on the committed test, on
2026-12-08 at scope 1; ADR-053, "The live run (part 3b)", has every
number. In short: passes 3 and 4 passed, the first two failed on the
task's wording only; egress went to `api.anthropic.com:443` only; the
peak input tokens were 4 and 5 permille of the window; the token was in
no transcript, debug log or command; claude's reported cost of all four
passes was 9,663 µUSD. At scope 1, in pass 4 and in T11 on both
`oci-acceptance` legs, both attaches to claude failed with `EPERM` and
only the named control attached: at the fix job's first Bash command,
where the probe runs, claude had named no tracer for the agent's
commands. A call later in a session is outside that one probe point.

**What it prints.** One block between the lines
`==== boneli claude-code measurements (live) begin ====` and
`... end ====`, one `label: value` per line: the egress's hosts,
connections, refusals and bytes; per job (`triage.`, `fix.`) its outcome,
record (status, subtype, turns, cost, refusals, the largest line's value
count), the stored transcript (whether it holds the token or the system
text, the init event's tools and lists, the assistant messages, the
result and `modelUsage`, the peak input tokens against the context
window), the debug log (the `EROFS` paths, the role fallback, the
workload channel's loads) and the probes (the working directory, the
planted variables by digest, the token in a command, the plants, claude's
own environment names), and the job pod's `memory.peak` and `pids.peak`
(`<job>.pod.memory_peak`, `<job>.pod.pids_peak`), read before its
destroy, which size an agent pod's share beyond the replica's
`[limits.run]` (ADR-106, D6). Then it fails naming every assertion that
did not hold.

The same jobs, texts, repository, probes and assertions run on a fake
Messages API with a synthetic token in the sandbox target's check T11
(`agent::real`), so a paid pass first exercises only what needs the real
API: the egress route, the real token and the model.
