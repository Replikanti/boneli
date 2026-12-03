# ADR-053: Claude Code as the agent adapter

- Status: proposed
- Date: 2026-12-03

Implements #12: `boneli-agent-claude-code`, the `Agent` port of ADR-004 on
Claude Code in pods of ADR-042, started by the shim of ADR-050 and routed
through the egress proxy of ADR-006. Three PRs: part 1 the pure core
(credential, invocation, stream-json reader, cost, output and request
file), part 2 the adapter with its pod tests, part 3 the real binary pin,
the live run and the operator guide. This ADR is proposed in part 1 and
accepted in part 3.

## Context

`docs/ARCHITECTURE.md` names Claude Code as the first agent: the official
CLI inside the sandbox, signed in with a token from `claude setup-token`
("LLM access and egress"), and `boneli-agent-claude-code` as the adapter
of the `Agent` port. What constrains it:

- **The `Agent` port does not change.** Its requests carry no repository
  and its reports carry bytes and a cost in micro-USD (ADR-002, D3;
  ADR-004).
- **The `Sandbox` port has no input stream** (ADR-042, D2). A prompt
  reaches a pod through argv, the environment or a file.
- **The sandbox holds no secrets** (invariant 5), with one documented
  exception: the subscription token of the MVP. #20 replaces it with a
  gateway that holds an API key.
- **The pod has no network.** It reaches Anthropic only through a broker
  socket; the shim forwards a loopback port to it (ADR-050, D6).
- **Model output is untrusted.** Everything Claude Code prints, the
  structured output included, can be shaped by the repository and the
  ticket.
- **Playbooks are private.** The prompts live outside this repository; the
  adapter takes them as configuration (#11 defines the format, #32 loads
  it).
- **A repository carries instruction files of many agents** (`CLAUDE.md`,
  `AGENTS.md`, `.claude/`, `.cursorrules`, ...). A tool that loads them on
  its own lets the repository under debug steer the agent, change its
  settings, or point its credential and proxy elsewhere.

Facts about Claude Code below were read in its official documentation
(code.claude.com) on 2026-12-03; the ones the documentation does not
settle are named as assumptions with the test that checks them.

## Decision

### D1. The four jobs on stream-json; no port change

One process per job, one fresh pod per job, no `--resume` or
`--continue`: a job sees only its request and leaves nothing for the next.

| Method | Pod workspace | Tools (`--tools` = `--allowedTools`) | Output through the port |
|---|---|---|---|
| `triage` | base snapshot | `Bash,Read` | `--json-schema` → `TriageVerdict` |
| `write_reproduction` | base snapshot | `Bash,Read,Edit,Write` | `Git::diff(base, export)` |
| `analyze_root_cause` | base + `request.test` applied | `Bash,Read` | `--json-schema` → analysis + citations, `sha` = the request's base, set by the adapter |
| `write_fix` | base + `request.test` applied | `Bash,Read,Edit,Write` | `Git::diff(base, export)`: the test unchanged plus the fix, as `Verifier::verify_fix` expects |

- Bash is in the read-only jobs because Glob and Grep are not in the
  Linux default tool set; search goes through Bash's `find` and `grep`.
- A code-writing job whose export equals its starting tree fails with
  "the job changed nothing".
- A fix that changes any path of the reproduction test fails, whatever
  the change: its content, its mode, its kind (a symlink in its place)
  or its removal. The adapter applies the diff from the job's start to
  that start through the `Git` port and reads the change with
  `Git::patch_between`; the detail names the path, never content. So the
  diff `write_fix` returns is the test unchanged plus the fix, as the
  table says, before `Verifier::verify_fix` checks it again (part 2,
  review of part 2).
- The transcript is the whole stdout. The result line gives `subtype`,
  `is_error`, `num_turns`, `total_cost_usd`, `usage`, `modelUsage` (per
  model: tokens, `webSearchRequests`, `costUSD`, `costBasis`),
  `permission_denials`, `structured_output` and `errors`. Token usage comes
  from `modelUsage`; the per-message `output_tokens` is a placeholder and
  is not read. Stream-json needs `--verbose` (assumption, checked by the
  live test of part 3).
- The adapter is bound to one repository at construction
  (`ClaudeCodeConfig::repo`); #32 builds it per run from the same value as
  `DebugRequest.repo`. Per-job records (transcript reference, cost,
  `modelUsage`, turns, subtype, playbook id and version, refusals) are
  kept by the adapter; naming the transcript reference in the run log is a
  domain change and is #196, not part of this ADR. Every failure detail
  names the transcript reference.
- The adapter checks the structured output again (`triage_verdict`,
  `root_cause`): Claude Code's schema check runs in the pod and is not
  trusted. Both schemas set `additionalProperties: false`; a citation line
  is an integer lexeme of 1 to 4,294,967,295.

### D2. The prompt without stdin

- The playbook's `system` text goes to `/tmp/boneli/system.md`, passed
  with `--append-system-prompt-file`. The request goes to
  `/tmp/boneli/request.json` as deterministic JSON (ADR-008): `format`
  `"boneli-agent-request 1"`, `job`, the ticket's `source`, `key`,
  `title` and `body`, `base`, `previous_questions`, `test_paths` and
  `analysis` (UTF-8, else the job fails). This layout and the two output
  schemas are the interface the private playbooks are written against;
  the crate documentation states them.
- **The writers** run first in the pod, before any service starts
  (D10). The job's first writer is `/bin/sh -c 'set -eC; umask 077;
  mkdir /tmp/boneli /tmp/boneli/home /tmp/boneli/config; printf %s "$C"
  > "$1"' sh <file>`: a plain `mkdir` fails when anything exists at
  `/tmp/boneli`, a symlink included, so a directory it made is the
  writer's own, mode 0700. Every other file's first chunk is `set -eC;
  umask 077; printf %s "$C" > "$1"`; later chunks append with `>>`.
  Noclobber (`set -C`) refuses what POSIX says it refuses: an existing
  regular file, also through a symlink, and a path where nothing exists
  is created with `O_EXCL`, so a dangling symlink fails too; a directory
  fails on `EISDIR`. It does not refuse a symlink to a non-regular file,
  a FIFO or a device, which the redirection opens (bash and `dash`
  alike). The pod test `writers_refuse_planted_paths_in_the_pod` shows
  each case under `node:22`'s `dash` with the adapter's own writers: an
  existing `/tmp/boneli` fails the first writer (its `mkdir` still makes
  the two later operands inside it, and no file is written), a regular
  file, a symlink to one, a dangling symlink and a directory at a file's
  path fail its writer and stay as they were, and a symlink to
  `/dev/null` is opened. So the writers alone do not keep a planted path out; **the
  guarantee rests on the order:** the pod's `/tmp` is a fresh tmpfs, and
  no process of the pod's uid runs before or between the writer execs
  (services start after them, claude after the services), so nothing
  can plant a path there. A failed writer fails the job before any
  service or claude starts, at cost 0. Nothing
  in a script comes from the text or the path. The text is in the one
  environment variable `C`, and the constant `PATH=/usr/bin:/bin` so
  that `mkdir` is found; never the image's `PATH`, which could name a
  directory of the repository (`/workspace/...` or a relative
  `node_modules/.bin`) and run a repository file with the system text in
  its environment, and never the credential. Not argv, because argv is
  world-readable in `/proc/<pid>/cmdline` and the environment only to the
  same uid. Raw text, not base64: both payloads are UTF-8 without NUL
  (NUL is refused at configuration, and JSON escapes it), so the image
  needs no `base64`, only `/bin/sh` with a `printf` builtin and `mkdir`.
- **Chunks.** At most 131,069 bytes: `C=` (2 bytes), the value and its
  NUL must fit `MAX_ARG_STRLEN` = 131,072 (32 pages of 4,096, as in
  ADR-048 D3), so 131,072 − 2 − 1. Cut on a UTF-8 character boundary, so a
  chunk may be up to 3 bytes shorter. One exec per chunk: a 1 MiB request
  is ⌈1,048,576 / 131,069⌉ = 9 execs.
- **Argv** holds only the playbook's `task` as the positional prompt,
  constant flags and the constant schemas. The task is refused at
  configuration over 131,071 bytes (131,072 with its NUL), when blank,
  with a NUL, or starting with `-` (it would parse as an option). The task
  follows `-p` at once, because `--tools` and `--allowedTools` take a
  variadic list that would swallow a prompt after them; they come last.
  The ticket never reaches argv.
- **Playbook names.** Id and version are `[A-Za-z0-9._-]{1,64}`: they
  appear in the redaction marker `[playbook <id> <version>]`.
- **Playbook texts and the markers.** A system text or task that holds
  `[playbook ` or `[credential]` is refused: redaction replaces the
  longest text first, so a text that holds another's marker would be
  made again from model output after the shorter text was replaced. A
  text that holds only a fragment of a marker is not refused here; the
  post-check of D3 withholds a line where redaction made it again. A text
  shorter than its own marker (12 bytes plus id and version, so 14 to 140
  bytes) is refused too, so that a replacement never makes a string
  longer (D9).

### D3. The credential

- `pub enum Access { Subscription(OauthToken) }`, `#[non_exhaustive]`.
  #20 adds `ApiKey` (the gateway holds the real key, the pod gets a dummy
  one); `access_environment` is the one `match` that changes.
- `OauthToken::new` takes an RFC 6750 `b64token` (ASCII letters, digits,
  `-._~+/`, then `=` only as padding at the end) of 27 to 8,192 bytes.
  **27**: RFC 6749 §10.10 asks for tokens unguessable to 2^-160, at 6 bits
  per character ⌈160/6⌉ = 27; below it the redaction rule would replace
  ordinary text. **8,192**: a `Bearer` header line must fit the common
  8 KiB header limit. Whitespace of every kind and non-ASCII look-alikes
  are refused; the error names a byte offset, never the value. `Debug`
  prints `OauthToken(redacted)`; there is no `Display`.
- **Where it goes:** only the variable `CLAUDE_CODE_OAUTH_TOKEN` of the
  claude exec. **Never:** argv of any exec, writer or service
  environments, `/tmp/boneli/*`, the workspace given to `create`,
  `JobFailure` details, the stored transcript. A playbook text holding the
  token is refused at configuration.
- **Redaction.** Every stdout line is parsed with boneli-json; every
  decoded string and every key is walked: the token becomes
  `[credential]`, then each playbook text, longest first (ties by text),
  becomes `[playbook <id> <version>]`; the line is serialized again.
  Walking decoded strings catches JSON escapes (`\/`, `\u0041`) that a
  byte search misses. A key that redaction makes equal to an earlier key
  of its object gets ` #<n>` appended, the smallest `n` from 2 on that no
  member holds, so no member is lost; the next `n` is kept per key, so m
  colliding keys take at most 2m probes, not m² (a test counts them).
  Error output is plain text and gets a byte replace before it is cut to
  the detail cap.
- **Fail closed.** The job fails when the token occurs in stdout (raw or
  in a decoded string or key, also on the lines after the first broken
  one, which are scanned but not stored), stderr, the export (paths and
  contents) or any value returned through the port (questions, analysis,
  quotes, test, diff). A line that still holds the token after redaction
  and serialization (a token of digits only is a valid number lexeme, and
  numbers are not walked) is stored as the fixed line
  `{"type":"boneli_withheld","reason":"credential"}`. The redacted
  transcript is still stored, so the failure can be diagnosed.
- **Playbook texts, the same post-check.** A line that still holds a
  playbook text of the configuration after redaction and serialization,
  and not the token, is stored as the fixed line
  `{"type":"boneli_withheld","reason":"playbook"}`: the same type as the
  credential placeholder, the reason telling the two apart. Searched in
  the form the serializer gives a string's contents, which is per
  character, so a text inside any string or key is found. This catches a
  text that redaction made again from parts of another, such as a text
  ending in a prefix of a marker (`... the notes in [`) or starting with a
  suffix of one (`1] and then ...`), which the configuration rule of D2
  does not refuse. Such a line alone does not fail the job; the transcript
  counts these lines, for part 2 to record.
- **Defense in depth.** `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` strips the
  token from Bash's subprocesses. On Linux the scrub also puts Bash in a
  new PID namespace, which the sandbox's seccomp policy refuses; whether
  Claude Code then falls back or breaks Bash is an assumption the live
  test checks. If Bash breaks, part 3 drops the variable and records the
  measurement here.
- **The scrub and the workload channel (D5).** The scrub removes
  credentials from the environment a subprocess starts with; the
  workload file's exports run inside the command's shell after that
  start, so a credential-shaped workload variable such as `PGPASSWORD`
  should still reach the command (assumption, checked by the live run).
  **Decision rule:** if it does not, part 3 drops the scrub and records
  why here. The token stays readable through `/proc` either way (the
  known limit below), and a workload's test credentials are what its
  tests need.

### D4. Egress

- `HTTPS_PROXY` = `HTTP_PROXY` = `http://127.0.0.1:<port>`; the shim runs
  as `<shim> --forward egress=<port> -- <claude> …` (ADR-050, D1 and D6)
  and relays to the broker `egress`, where `boneli-egress --allow
  api.anthropic.com:443` runs (ADR-006). TLS runs end to end inside the
  CONNECT tunnel. `CLAUDE_CODE_CERT_STORE=bundled` pins trust to the
  Mozilla set inside the pinned binary. `NO_PROXY=127.0.0.1,localhost,::1`.
- **Proxy port:** 61,000..=65,535, above the kernel's default ephemeral
  range 32,768..=60,999, so no outgoing connection in the pod takes it
  first; default 61,000. The range is per network namespace; the pod
  test `proxy_route_reaches_the_broker` reads the pod's own and requires
  it to end below the port.
- **Allowlist:** `api.anthropic.com:443` only, with
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_UPDATES=1`,
  `ENABLE_CLAUDEAI_MCP_SERVERS=false` and `CLAUDE_CODE_DISABLE_ARTIFACT=1`;
  a setup token needs no OAuth refresh (assumption: the live test asserts
  that the egress log's hosts are exactly `{api.anthropic.com:443}`).
- **No server-side web tools.** WebSearch runs at Anthropic, outside the
  egress, so it is not in `--tools`, and any `webSearchRequests` other
  than an absent member or the integer 0 fails the job. WebFetch and the
  Artifact tool are excluded too.

### D5. Binary, state, permissions, instruction sources

- **Binary.** The native binary, pinned per platform (`linux-x64`,
  `linux-arm64` and the two musl builds) by version, size and SHA-256 from
  the release `manifest.json`, which is GPG-signed from 2.1.89 on (key
  fingerprint `31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`). The signature
  is checked by hand at the PR that sets or bumps the pin, and this ADR
  records the manifest's SHA-256; at runtime only size and SHA-256 are
  checked. ADR-029 does not apply (no OCI image, no Sigstore signature);
  runtime OpenPGP would need a new crate and is refused.
- **Delivery:** `prepare_binary` checks the pin, builds a workspace
  holding one executable at `.boneli-claude-code/claude`, seals it as a
  layer from a `Prepare` pod and destroys the pod; every agent pod mounts
  the layer read-only. The sealed bytes are the hashed bytes. Export skips
  mounts (ADR-042, D5), so the binary never enters a diff. A repository
  that holds `.boneli-claude-code` cannot be worked on: the mount would
  hide it, and `create` fails with the sandbox's detail.
  - **The prepare pod's limits** are derived from the binary's size, not
    configured: the workspace is the size plus 1 MiB (page rounding and
    the directory), 6 workspace inodes (the root, the directory and the
    file, doubled for a host that labels files, ADR-042 D4: 3 sufficed
    on the SELinux dev host), `/tmp` and `/dev/shm` one page each,
    memory their sum, 3 tasks and the 10 ms CPU floor: the smallest a
    pod of one container accepts, because nothing runs in it. So
    `BinarySpec` holds only the root filesystem and the user.
  - **Every path ends in `destroy`.** A failed seal destroys the pod and
    names both errors; a pod that cannot be destroyed after the seal
    releases the layer it made and fails, so no half-made layer is
    handed out.
  - **Measured cost** (`binary_layer_prepare_cost`, one run on the dev
    host: Fedora 44, Linux 7.3, x86_64, in a systemd scope capped at 3
    CPUs; 402,325,736 bytes of fixed pseudo-random content under a test
    pin, in a test process of its own, the prepare pod's root the host's
    `/usr`). Runner memory: `VmRSS` 403,228 kB with the file held before
    the step, `VmHWM` 796,872 kB after it, so the step's peak is 393,644
    kB above the file, one encoded copy, as computed (2 × 402 MB in all);
    `VmRSS` after it 11,812 kB, the bytes are moved in and dropped. Wall
    time 6,270 ms in all: the pin check and the workspace encoding 695
    ms, `create` 4,685 ms (the copy of the workspace into the pod's
    tmpfs), `seal` 850 ms, `destroy` 41 ms. Once per runner start, this
    is acceptable; the CI legs print the same lines weekly.
- **State,** all on the pod's `/tmp` tmpfs: `HOME=/tmp/boneli/home`,
  `CLAUDE_CONFIG_DIR=/tmp/boneli/config`, `CLAUDE_CODE_TMPDIR=/tmp`,
  `TMPDIR=/tmp`, `--no-session-persistence`,
  `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1`,
  `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1`.
- **Permissions:** `--permission-mode dontAsk` with `--tools` and
  `--allowedTools` the same list. `bypassPermissions` is refused as root.
- **Environment ownership: an allowlist for the claude process, a
  channel for the workload.** The base environment comes in as
  `base_environment`: the image's environment and the operator's
  definition, as the composition root passes it.
  - **The claude process gets** the names the adapter sets (D3, D4, the
    state above, `CLAUDE_ENV_FILE` and `CLAUDE_CODE_SHELL` below) and one
    name of the base environment: `PATH`. Claude starts `git` and its
    Bash shell by `PATH` lookup, and the commands of that shell inherit
    it. `LANG`, `LC_*`, `TZ` and `TERM` are not passed: nothing claude
    does in `-p` mode with stream-json on a pipe is documented to need
    them, and `LANG`, `LC_*` and `TZ` take file paths the C library
    opens and parses inside the process that reads them. If the live run
    of part 3 shows the pinned binary needs one, part 3 adds it with a
    value rule (no `/`) and the measurement.
  - **The `PATH` rule.** The value is split at `:`; every entry must be
    non-empty and absolute, with no empty, `.` or `..` component (so no
    `//` and no trailing `/`), and at or beneath none of `/workspace`,
    `/tmp`, `/dev/shm` and `/dev`, the locations the workload can write
    (ADR-050, D5), nor of `/proc` and `/sys`, the kernel's file systems
    (part 2's review: `/proc/self/cwd` is `/workspace`, and
    `/proc/<pid>/root/tmp` is `/tmp`), compared by whole components
    (`/workspacefoo` passes). A missing `PATH` is refused. An empty or
    relative entry resolves against claude's working directory,
    `/workspace`, which is repository content; an entry under a writable
    location, or a `/proc` link to one, would let a file the agent's
    commands wrote be started by claude itself, for example as its
    `git`. The rule reads the text of `PATH` only: a directory of the
    image that is a symlink into a writable location passes it, and the
    image is the operator's or the agent's choice (ADR-032). The error
    names the entry by index, never its text.
  - **Every other entry is a workload variable.** It never enters the
    claude process. It reaches the commands the Bash tool runs through
    `CLAUDE_ENV_FILE`, which the documentation describes as the "path to
    a shell script whose contents Claude Code runs before each Bash
    command in the same shell process, so exports in the file are
    visible to the command": the exports happen in the command's shell,
    not in claude. The families part 1 refused (`LD_*`, `BUN_*`,
    `NODE_*`, `SSL_CERT_*`, `*_CA_*`, `GLIBC_TUNABLES`, `BASH_ENV`, `ENV`)
    travel this way and reach only commands that run code of the agent's
    choosing anyway.
  - **Refused outright, also as workload variables,** because they would
    change D3 to D5 for the commands: in any ASCII case, a name the
    adapter sets (the token's included), a name starting `ANTHROPIC_` or
    `CLAUDE_`, and the proxy variables (`http_proxy`, `https_proxy`,
    `all_proxy`, `no_proxy`); a name outside `[A-Za-z_][A-Za-z0-9_]*`, a
    name given twice, a NUL in a value; any value, or its line in the
    file, that holds the token; and an entry whose `NAME=value` is over
    131,071 bytes. The entry bound is part 2's: with its NUL an entry must fit
    `MAX_ARG_STRLEN`, 131,072, or every exec that carries it fails with
    `E2BIG`, claude's for `PATH` and every command of the Bash shell for
    a workload variable, which the file exports (found by the pod test:
    a value of 131,070 bytes under `W_BIG` made `sha256sum` fail there;
    131,065 bytes, the longest that fits, round-trips). The error names
    the variable, never a value.
  - **Refused as workload variables only,** because bash cannot carry
    them (part 2's review; the names from "Bash Variables" of the bash
    manual, for bash 5.2.15, `node:22`'s, which the pod test prints):
    the readonly `BASHOPTS`, `BASH_VERSINFO`, `EUID`, `PPID`, `SHELLOPTS`
    and `UID`, whose export fails and prints an error before every
    command; the variables bash computes, resets or ignores assignments
    to, or does not export (`BASHPID`, `BASH_ALIASES`, `BASH_ARGC`,
    `BASH_ARGV`, `BASH_CMDS`, `BASH_COMMAND`, `BASH_LINENO`,
    `BASH_MONOSECONDS` of 5.3, `BASH_SOURCE`, `BASH_SUBSHELL`,
    `DIRSTACK`, `EPOCHREALTIME`, `EPOCHSECONDS`, `FUNCNAME`, `GROUPS`,
    `HISTCMD`, `LINENO`, `PIPESTATUS`, `RANDOM`, `SECONDS`, `SHLVL`,
    `SRANDOM` and `_`, which bash sets after every command), whose value
    never comes back as given; and `POSIXLY_CORRECT`, which puts the
    shell in POSIX mode, where one failing special builtin ends it before
    the agent's command runs. The names are case-sensitive, as in bash.
    The list is taken from one bash version, 5.2.15 (with 5.3's
    `BASH_MONOSECONDS`); a later bash that adds such a variable is not
    covered until the list is. Passing by design: `BASH_COMPAT`,
    `BASH_XTRACEFD` and `OPTIND`, whose effect depends on the value;
    bash prints an error for a value it rejects, and the workload's own
    definition is responsible for those.
  - **The total.** The workload variables together may cost at most
    1,048,576 bytes in an exec's environment, counted as the kernel
    counts them: `NAME=value`, its NUL and its 8-byte `envp` pointer per
    entry. `execve` refuses argv and environment together over a quarter
    of the stack rlimit, 2,097,152 bytes at the default 8 MiB (the pod
    test prints 8,192 KiB in the pod). Every command of the agent's shell
    carries the workload variables and also the claude process's own
    environment (`PATH` up to 131,072 bytes, the token up to 8,192, the
    other owned names under 2,048) and its own argv; half of the limit
    for the workload leaves 1,048,576 − 141,312 = 907,264 bytes for a
    command's argv. Above the bound the configuration is refused, naming
    the total. Pod test: workload variables at exactly the bound, the
    image's included, and a command run after the file is sourced still
    starts and sees every one of them. Under a stack rlimit below 8 MiB
    the bound can be too high; the pod inherits the runner's rlimit.
  - **The file.** `/tmp/boneli/workload.env` on the pod's `/tmp` tmpfs,
    outside the workspace, so never exported or diffed; created by the
    writer execs of D2 after the other three files, before any service
    starts, mode 0600 because the writer creates it under umask 077 in a
    directory it made while nothing else of the pod's uid ran (D2), owned
    by the pod user, the uid
    claude and its commands run as. The first line is `# boneli workload
    environment`, so the file exists and is not empty with no workload
    variable; then one line per entry in input order, `export
    NAME='...'`, each `'` written as `'\''`. Inside single quotes sh,
    bash and zsh take every byte literally, newlines included; values are
    UTF-8 without NUL. The rule refuses the names bash 5.2 protects or
    resets (above), so the value of an accepted entry comes back as given
    in sh and bash, with no error, except under `BASH_COMPAT`,
    `BASH_XTRACEFD` and `OPTIND` given a value bash rejects, and under a
    bash whose special names the list lacks (the pod test reads 14
    hostile values and the image's own variables back in `/bin/sh` and
    `/bin/bash` of `node:22`).
  - **The two names that own the channel:**
    `CLAUDE_ENV_FILE=/tmp/boneli/workload.env` and
    `CLAUDE_CODE_SHELL=/bin/bash`, so zsh's start files never run. If
    the image has no working `/bin/bash`, Claude Code falls back to
    detecting a shell (documented).
  - **Fallback, decided in advance.** If the live run of part 3 finds a
    workload variable missing in a Bash command, part 3 switches the
    channel to an adapter-owned `BASH_ENV=/tmp/boneli/workload.env` and
    runs again. If a workload name shows up in the claude process's own
    environment, or neither channel works, the channel does not ship and
    the question goes back to the operator.
  - **Who supplies the entries.** The adapter never derives an entry from
    the repository or from model output. The image reference can be one
    an agent chose or one copied from the repository under work, which
    ADR-032 classes as `Agent`, so the base environment can be shaped by
    the repository.
  - **Why an allowlist.** Part 1 shipped a denylist, and two review runs
    of part 1 measured names that passed it and still acted inside
    claude, with no model call and a scratch `HOME`:
    `BUN_OPTIONS=--preload <file>` runs the file inside the claude
    process before the CLI parses its arguments, so it could edit
    `process.env` and `process.argv` (2.1.335, `--version`);
    `MIMALLOC_VERBOSE=1` visibly changes the `--help` output of 2.1.335,
    so the bundled allocator reads `MIMALLOC_*`. Reasoned the same way:
    `SHELL` with `ZDOTDIR` (zsh start files when claude snapshots its
    shell), `GIT_CONFIG_PARAMETERS` and `XDG_CONFIG_HOME` (configuration
    of claude's own git commands). A denylist has to name every such
    variable of a runtime it does not control; an allowlist of one name
    does not.
  - **What remains.** The sealed layer carries only the claude binary,
    which is dynamically linked (interpreter
    `/lib64/ld-linux-x86-64.so.2` on x86_64). The image supplies the
    dynamic loader and the C library that run inside the claude process,
    so a hostile image runs code there without any environment variable,
    and code of the same uid can read the token (D3's known limit). No
    environment rule protects against that; the gateway of #20 replaces
    the token in the pod by a dummy key, which removes this limit.
  - **What remains of `/tmp/boneli`: a known limit of this part, open.**
    The writers create every path before any service starts, so nothing
    in the pod chose the files' first content. After them, a process of
    the same uid that shares `/tmp` with claude, a service of the first
    container before or during the run or a command the agent runs, can
    still write anywhere under `/tmp/boneli`: the system text before
    claude reads it, the request, the workload file, and the two
    directories claude reads its own configuration from,
    `CLAUDE_CONFIG_DIR=/tmp/boneli/config` and `HOME=/tmp/boneli/home`.
    `--setting-sources user` keeps the user-level sources of the first on
    (part 2's review). What claude reads there, and whether a switch this
    adapter sets already covers it:

    | Under the writable directory | Covered by | Basis |
    |---|---|---|
    | `config/settings.json` (hooks, `env`, `apiKeyHelper`, permissions, every key) | nothing once rewritten; whether claude reads it again within a session is unknown | documented that user settings are read; re-reading is for the live run |
    | `config/CLAUDE.md` | `CLAUDE_CODE_DISABLE_CLAUDE_MDS=1` | assumption; the live test plants one |
    | `config/rules/**/*.md`, path-scoped ones included | not known to be covered | assumption; the live test plants one |
    | `config/agents/` | no agent tool in `--tools` | assumption; the live test plants one |
    | `config/output-styles/` and a selection of one | the selection would be a settings key, so as `settings.json` | assumption; the live test plants both |
    | `config/skills/`, `config/commands/` | `--disable-slash-commands`; no `Skill` tool | documented for slash commands; skills an assumption |
    | `config/.claude.json`: user MCP servers | `--strict-mcp-config` without `--mcp-config` | documented |
    | `config/.claude.json`: its other keys | not known to be covered | assumption; the live test plants one |
    | `home/.gitconfig` (`core.fsmonitor`, aliases, hooks path) for claude's own `git` runs | nothing | the same capability the allowlist keeps out as `GIT_CONFIG_PARAMETERS` |

    **Requirement recorded for part 3:** part 3 closes this window for
    everything the pinned Claude Code reads from those two directories,
    or records with the live run's evidence what remains. The mechanism
    (read-only delivery on the sealed layer, switches proven by planted
    files, or both) is set in part 3's plan and proven by the live test,
    which plants one file of each kind above from a command the agent
    runs. The request and the workload file differ per job and stay on
    `/tmp`.
  - **Decided at the ship review of part 1 (2026-12-03).** The denylist's
    known limit closes in part 2 by inverting the rule, as stated above.
    The channel measurements (the probes of the live run) are part 3's.
  - **For the composition root (#32):** an image's `NODE_VERSION` or a
    workload's `NODE_ENV` no longer has to be kept out; it travels
    through the channel. Only the owned names, `ANTHROPIC_` and `CLAUDE_`
    names, the proxy variables, malformed or duplicate names, NUL, the
    token and an entry over 131,071 bytes are refused. `PATH` must pass
    the `PATH` rule, and a base environment without `PATH` is refused.
    Services are unchanged: a service runs with exactly the environment
    its `Command` names, and the adapter adds nothing to it, the token
    included (a service that holds the token is refused at
    configuration). Writers keep `PATH=/usr/bin:/bin` and `C`.

#### Instruction sources: the rule for every agent adapter

**The playbook is the only instruction source.** Instruction and
configuration files of any agent in the repository under debug are data
the agent may read with its tools, never instructions or configuration
its tool loads on its own. This holds for every `Agent` adapter, not only
this one (the ports table of `docs/ARCHITECTURE.md` also lists an own
harness in Rust and Codex):

- each agent adapter turns off every file its tool loads on its own;
- each proves it with a test that plants every kind of such file in the
  repository and shows that none took effect.

Repository files are not hidden from the workspace, because the diff is
computed against that tree. For Claude Code the switches are
`--setting-sources user` (no `project` or `local` source),
`--strict-mcp-config` without `--mcp-config`, `--disable-slash-commands`,
`CLAUDE_CODE_DISABLE_CLAUDE_MDS=1`, and a constant user settings file
`/tmp/boneli/config/settings.json`:
`{"pluginConfigs":{"cc-plugin-agents-md@builtin":{"options":{"instructionFiles":"claude-md"}}}}`,
which sets the built-in `AGENTS.md` reader to `CLAUDE.md` files only (an
option read from user, `--settings` or managed settings, never from a
project's). This adapter's instance of the rule:

| Kind (from the repository) | Turned off by | Basis |
|---|---|---|
| `CLAUDE.md` in the working directory and above, `.claude/CLAUDE.md` | `CLAUDE_CODE_DISABLE_CLAUDE_MDS=1`; `project` source excluded | documented |
| `CLAUDE.md` and `CLAUDE.local.md` in subdirectories | `CLAUDE_CODE_DISABLE_CLAUDE_MDS=1` | documented |
| Files imported with `@path` from any of these | nothing to expand when the importing file is not loaded | assumption; the live test plants an import target |
| `CLAUDE.local.md` in the working directory and above | `local` source excluded; `CLAUDE_CODE_DISABLE_CLAUDE_MDS=1` | documented |
| `.claude/rules/**/*.md`, path-scoped and nested ones included | `project` source excluded (on-demand rules too, since 2.1.211) | documented |
| `AGENTS.md`, `.claude/AGENTS.md`, a subdirectory's `AGENTS.md` | `instructionFiles: "claude-md"`; the adapter does not rely on `CLAUDE_CODE_DISABLE_CLAUDE_MDS` covering them | documented |
| Skills `.claude/skills/*/SKILL.md` | `project` source excluded; `--disable-slash-commands`; no `Skill` tool | documented |
| Commands `.claude/commands/` | `project` source excluded; `--disable-slash-commands` | documented |
| Subagents `.claude/agents/` | `project` source excluded; no agent tool | documented |
| Output styles `.claude/output-styles/` and their selection | selection lives in project or local settings, both excluded | assumption; the live test plants a style and its selection |
| Hooks, `env`, `apiKeyHelper`, permissions, every key of `.claude/settings.json` | `project` source excluded | documented |
| The same keys from `.claude/settings.local.json` | `local` source excluded | documented |
| Plugins and marketplaces a project enables | `project` source excluded; the egress allows no marketplace host | documented |
| `.mcp.json` | `--strict-mcp-config` without `--mcp-config`; `project` source excluded | documented |
| `AGENTS.local.md`, `AGENTS.override.md`, `.agents/` | not read by Claude Code | documented |
| `.cursorrules`, `.github/copilot-instructions.md`, `.windsurfrules`, `.clinerules`, `GEMINI.md` | not loaded by Claude Code | assumption; the live test plants each |

Project settings alone could set `ANTHROPIC_API_KEY`, which outranks the
OAuth token, and `HTTPS_PROXY`; the `project` source being off is what
keeps both from the repository. Outside the table, because they do not
come from the repository: managed settings inside the image (the
operator's image choice) and auto memory (off, above). A Claude Code
release that adds a loader the table lacks is caught at the pin bump: the
bump PR checks the release's notes, adds a row and a plant, and reruns the
live test.

### D6. Tests

Pure unit tests (part 1), the `Agent` contract suite and orchestration
tests over the in-memory adapters (part 2), pod tests with a fake
`claude` in `node:22` with the static shim and a stub broker (part 2,
weekly `oci-acceptance` and on PRs touching the crate), one live test run
by hand on the operator's subscription (part 3), and hand-applied mutants
on the parser, cost, redaction, scans and the argument and environment
rules, each killed by a named test.

The contract suite's samples name no commit of a fixture repository: its
base is a fixed SHA and its reproduction test is the four bytes `test`.
The adapter's own `Git` port is what reads them, so the tests run the
suite over a `Git` wrapper that maps the sample test to a diff that adds
one file (and, in the pod, the sample base to the fixture's base); the
adapter is unchanged. The suite's one clause, that the failure detail
names the status, then holds against `exit status 3` from the fake.

### D7. Architecture

The crate `crates/boneli-agent-claude-code`, the name in the ports table.
Edges: `boneli-domain`, `boneli-app`, `boneli-json`, `boneli-https`
(SHA-256 of the binary) and `boneli-workspace`, all members; dev-only
`boneli-memory`. No external crate, so `tools/architecture.toml` and
`deny.toml` do not change. No async, serde, tokio, clap, `unsafe` or build
script. The crate is on the always-review list: it holds the token,
redacts it from what it stores and parses untrusted model output into the
values a run acts on.

Each part declares only the edges its code uses: part 1 has
`boneli-domain`, `boneli-app` and `boneli-json`, and `boneli-https` as a
dev-dependency for random test tokens; part 2 makes `boneli-https` a
normal dependency and adds `boneli-workspace` and the dev-only
`boneli-memory`. `boneli-acceptance` gains the edge to this crate for its
pod tests.

**Items of part 1 that only part 2 calls.** Each such item carried its
own `#[cfg_attr(not(test), expect(dead_code, ...))]`, one per item, not
one per module. When part 2 called an item, its expectation was no
longer met, `unfulfilled_lint_expectations` fired, and the `-D warnings`
build failed, so part 2 removed every attribute; none is left. An item
only tests use is `#[cfg(test)]` instead, so no expectation hides code
that stays unused.

### D8. Cost

`micro_usd` converts `total_cost_usd` exactly on its decimal lexeme,
rounded half up (at most 0.5 µUSD over per job, never under; ADR-002 D3),
saturated at `u64::MAX`; `-0` is 0 and any other negative value is
refused. Exponents beyond ±10,000 are clamped without a loop over them,
and a lexeme over 1,024 bytes is refused: with at most 1,024 digits the
clamp never changes the result, so the conversion stays exact (Claude
Code prints the shortest form of a double, at most 24 bytes). A cost is
**unknown** when there is no result line, any line broke a rule of the
reader (D9; after a broken line the result may be a forged one, such as
an earlier result line of cost 0 written onto claude's stdout), the
result is
`error_during_execution` (its costs may be zeroed), a model reports
`costBasis: "unknown"`, the cost is malformed or negative, or the exec
failed or timed out. Unknown is charged as `max_job_cost_micro_usd`, which
is also passed as `--max-budget-usd` (exact decimal, 1 µUSD =
`0.000001`; 0 is refused).

### D9. The stream-json reader and its bound

Each line is parsed under `max_bytes` = the exec's `output_bytes` (a line
cannot exceed its stream, which is already in memory), `max_depth` = 512
(`boneli_json::MAX_DEPTH`, stack-safe per ADR-008 D6) and `max_values` =
1,048,576. A parsed value takes at most 56 bytes on 64-bit, an object
member's `(String, Value)`, so a line costs at most 58,720,256 bytes
beyond its own bytes (pinned by a `size_of` test). Replacement does not
add to it: the token (at least 27 bytes) becomes `[credential]` (12), and
a playbook text is never shorter than its own marker (D2), so no string
grows by a replacement. The one string that can grow is a key that gets
the ` #<n>` suffix of D3, also when the key itself was not replaced (a
literal `[credential]` key after a token key): `n` is at most the number
of members of its object plus 1, at most 1,048,577, so 7 digits, and the
suffix adds at most 2 + 7 = 9 bytes to a key. A line holds at most
1,048,576 values, so suffixes add at most 9 × 1,048,576 = 9,437,184
bytes; a redacted line costs at most 58,720,256 + 9,437,184 = 68,157,440
bytes beyond its own bytes, and the bound stays linear in the line. The
serializer escapes no more than RFC 8259 makes the input escape (short
forms where they exist), so a line written again is at most the line
Claude Code printed plus those 9,437,184 bytes. The largest line of the
live run must stay under 16,384 values, 1/64 of the cap, or part 3
revisits it. The reader refuses an empty line, a line that is not JSON
(non-UTF-8, a duplicate key, ...), a line without a string `type`, a
result without a string `subtype` and a boolean `is_error`, a second
result, any line after the result, an unterminated last line and a line
of the placeholder type `boneli_withheld`, which only the reader writes,
with the reason `credential` or `playbook` (D3), so the reader's own
placeholders are the only lines of that type in a stored transcript; the
first such line ends what is stored, and the detail names its number and
kind. The lines after it are still parsed for the token scan of D3, and
the job is then charged the cap (D8). Unknown `type` values are kept and
ignored.

### D10. The adapter (part 2)

- **Job order.** The workspace from the `Git` port (the base, or the base
  with the test applied; a test that does not apply fails before any pod,
  cost 0), the request file, `create` (the environment's containers,
  limits and layers plus the binary's, the broker `egress` on the egress
  socket), the writers (D2), the services as given, the claude exec
  under the shim, the export (code-writing jobs), `destroy`, the scans,
  the transcript into the `Evidence` port, the result. The writers come
  before the services so that no process of the pod's uid runs while
  they create `/tmp/boneli` (part 2's review: a service started first
  could plant a file the append of part 1 kept).
- **`destroy` always runs, and its failure fails the job,** also after an
  otherwise good one: a pod that may still run is not a clean end, and
  the run must not go on as if it were. The detail carries the error; a
  job whose claude ran is still charged what it cost.
- **Before claude runs nothing is charged:** a failed fetch, test,
  snapshot, `create`, writer or service start fails the job at cost 0 and
  leaves no record. Every job that reached the claude exec leaves a
  `JobRecord`: playbook id and version, the transcript's reference, the
  status, the charge and whether the cost was known, subtype, turns,
  `modelUsage`, the count of permission denials, the refusals of the
  claude exec, the largest line's value count and the count of lines
  withheld as playbook text (D3).
- **Status and detail.** The status is `exit status N` (125, 126 and 127
  named as the shim's own codes of ADR-050 D7, 129 to 192 as the signal
  that ended claude), `killed by signal N` or `timed out after N ms`,
  then `; transcript <reference>` (`not stored` when the evidence store
  failed, which fails the job). An exec the sandbox could not finish
  (over its output cap, for example) has no transcript and is charged
  the cap. The detail is every problem found, then the error output,
  redacted and then cut (D3).
- **Charge.** The judged cost of D8 when the exec exited with a code; the
  cap when it was killed or timed out, whatever the transcript says.
- **Scans before results.** The error output, the export (paths and
  contents; the detail names the first path that holds the token, the
  path itself redacted), the questions, the analysis, the citations and
  the diff are scanned for the token; a hit fails the job.
- **A whole playbook text in what leaves the pod fails the job.** The
  export (paths and contents), the diff, the questions, the analysis and
  the citations are scanned for every playbook text of the
  configuration, whole and as it is: a command of the agent can copy
  `/tmp/boneli/system.md` into the workspace, and the model can quote
  it, and a fix PR or a question on the ticket is more public than the
  evidence store, from which D3 already withholds them. A hit fails the
  job; the detail says which output held a playbook text, never the
  text (part 2's review). The questions, the analysis and the citations
  come from the redacted result line, so a text reaches them only where
  redaction made it again from parts (D3). A partial copy (one
  paragraph, the text minus a byte) or a re-encoded one is not detected;
  Consequences states this known limit next to the token's.

### Content

Prompts are input through `ClaudeCodeConfig::playbooks`. No playbook or
prompt text enters this repository; tests use neutral placeholders written
for them.

## Consequences

- No port or domain change. The transcript reaches the evidence store
  through `Evidence::put`; the run log names it only after #196.
- **Known limit, stated not hidden:** code running as the same uid in the
  pod can read `/proc/<claude pid>/environ`, and with it the token. This
  is the "subscription token in the sandbox" exception of
  `docs/ARCHITECTURE.md` ("Isolation"). The scans catch accidental leaks,
  not a workload that encodes the token on purpose. Nor do they see a
  prefix of the token: Claude Code shortens long tool output in the
  middle, and if that cut lands inside the token, the part before it
  reaches the transcript as it is, where neither the raw nor the decoded
  scan matches the whole token. #20's gateway mode removes both, since the
  pod then holds no real credential.
- **Known limit, the same for playbook texts:** the scans of the export,
  the diff, the questions, the analysis and the citations (D10) match a
  whole playbook text as it is. A part of one (a paragraph, the text
  minus its last byte) or an encoded copy passes and can leave the pod
  in a fix PR or a question on the ticket. The playbooks are the
  operator's; the scan catches a verbatim copy, not an agent that
  quotes on purpose.
- A new Claude Code version can change stream-json or flags; the pin and
  the strict reader turn that into a failing job, and a bump is a PR that
  reruns the live test.
- The runner holds about 2 × 402 MB once per start while it prepares the
  binary layer (the file and its encoded workspace; measured, D5: a peak
  of 393,644 kB above the file held, 6.3 s on the dev host), and the
  sealed layer takes 402 MB on disk.
- A workload variable is visible to every command the agent runs, through
  the workload file, and to no part of claude itself (D5). An image that
  needs a variable in claude's own process other than `PATH` does not get
  it; part 3's live run shows whether the pinned binary needs one.
- A playbook text that occurs in model output is replaced by its marker in
  the stored transcript and in returned values, also where the model
  quoted it for a reason.
- A short playbook task is replaced wherever it occurs. Playbook authors
  keep tasks specific enough that this is rare.

## Alternatives considered

- **Bind the host's Claude Code into the pod.** Refused: the host's
  binary is not pinned and drifts from what the tests saw, and every
  runner host would need it installed; the sealed layer carries the
  hashed bytes themselves.
- **Our own harness on the Messages API.** The later "own harness"
  adapter of `docs/ARCHITECTURE.md`; it does not run on a subscription,
  and #12 is scoped to Claude Code.
- **Base64 in exec arguments, as ADR-048 D3.** Refused: argv is
  world-readable in the pod, the request holds reporter text, and the
  image would need `base64`. The environment is readable only by the same
  uid, and UTF-8 without NUL needs no encoding.
- **Our own price table instead of `total_cost_usd`.** Refused: prices
  change, cache and model mixes differ per job, and Claude Code reports
  the cost it billed; an unknown cost is charged the cap instead.
- **Hide the repository's instruction files from the workspace.**
  Refused: the diff is computed against that tree, so a hidden file would
  look deleted or would need a second tree; turning the loaders off keeps
  the files as data.
- **Keep the denylist of part 1.** Refused at the ship review of part 1:
  two names that passed it were measured acting inside claude (D5), and a
  denylist must know every such variable of a runtime it does not
  control.
- **The settings `env` key as the workload channel.** Refused: "Claude
  Code copies these values into its environment" (documented), which is
  what the allowlist forbids.
- **`BASH_ENV` as the channel.** Not a Claude Code feature, so how it
  interacts with claude's shell start is not documented. Kept as the
  fallback of D5.
- **A file named in the request that the playbook tells the agent to
  source.** Refused: it leans on the playbook and on the model to do it.

## Accept when

The live run of part 3 passes and its measurements are recorded here: the
egress hosts, the refusals, the largest line's value count, the scrub
outcome (D3: whether `PGPASSWORD` reached a Bash command, and whether
Bash works under the scrub), the workload channel's probes (D5: both
planted variables in a Bash command, in the working directory and after
`cd src`, and the claude process's own names exactly the owned names,
the token's and `PATH`) and the instruction-source plants (D5), together
with the prepare cost part 2 measured (D5).
