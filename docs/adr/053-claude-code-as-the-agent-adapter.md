# ADR-053: Claude Code as the agent adapter

- Status: accepted
- Date: 2026-12-03

Implements #12: `boneli-agent-claude-code`, the `Agent` port of ADR-004 on
Claude Code in pods of ADR-042, started by the shim of ADR-050 and routed
through the egress proxy of ADR-006. Three PRs: part 1 the pure core
(credential, invocation, stream-json reader, cost, output and request
file), part 2 the adapter with its pod tests, part 3 the real binary pin,
the live run and the operator guide, in two PRs: 3a the read-only
configuration, the pin and the no-model pod tests on it, 3b the live run
and the guide. This ADR is proposed in part 1 and accepted in part 3b.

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
settle are named as assumptions with the test that checks them. Part 3
adds facts read in the pinned binary (2.1.332), marked "read in the
binary", each with the pod test on the pinned binary that checks what it
implies.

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

- The playbook's `system` text goes in argv with
  `--append-system-prompt` (part 3; part 2 wrote it to
  `/tmp/boneli/system.md` for `--append-system-prompt-file`). It is never
  written to a file, in the pod or on the runner's disk, so
  `docs/ARCHITECTURE.md`'s "keeps them in memory only" holds as written.
  The request goes to
  `/tmp/boneli/request.json` as deterministic JSON (ADR-008): `format`
  `"boneli-agent-request 1"`, `job`, the ticket's `source`, `key`,
  `title` and `body`, `base`, `previous_questions`, `test_paths` and
  `analysis` (UTF-8, else the job fails). This layout and the two output
  schemas are the interface the private playbooks are written against;
  the crate documentation states them.
- **The writers** run first in the pod, before any service starts
  (D10). Two files remain from part 3: the request, then the workload
  file (D5). The first writer is `/bin/sh -c 'set -eC; umask 077;
  mkdir /tmp/boneli /tmp/boneli/home; printf %s "$C" > "$1"' sh
  /tmp/boneli/request.json`: a plain `mkdir` fails when anything exists at
  `/tmp/boneli`, a symlink included, so a directory it made is the
  writer's own, mode 0700. The workload file's first chunk is `set -eC;
  umask 077; printf %s "$C" > "$1"`; later chunks append with `>>`.
  Noclobber (`set -C`) refuses what POSIX says it refuses: an existing
  regular file, also through a symlink, and a path where nothing exists
  is created with `O_EXCL`, so a dangling symlink fails too; a directory
  fails on `EISDIR`. It does not refuse a symlink to a non-regular file,
  a FIFO or a device, which the redirection opens (bash and `dash`
  alike). The pod test `writers_refuse_planted_paths_in_the_pod` shows
  each case under `node:22`'s `dash` with the adapter's own writers: an
  existing `/tmp/boneli` fails the first writer (its `mkdir` still makes
  the later operand `home` inside it, and no file is written); so do a
  symlink there to a directory (`home` is made through the link), a
  dangling one (`No such file or directory`), a FIFO and a symlink to
  `/dev/null` (`File exists`, then `Not a directory`: `mkdir` never opens
  them, so nothing blocks). A regular file, a symlink to one, a dangling
  symlink and a directory at the workload file's path fail its writer and
  stay as they were. A symlink to `/dev/null` there is opened, and so is a
  FIFO: the test's own reader, a service the plant starts, gets the
  workload text (without a reader the writer would wait until the exec's
  wall limit). So the writers alone do not keep a planted path out; **the
  guarantee rests on the order:** the pod's `/tmp` is a fresh tmpfs, and
  no process of the pod's uid runs before or between the writer execs
  (services start after them, claude after the services), so nothing
  can plant a path there. A failed writer fails the job before any
  service or claude starts, at cost 0. Nothing
  in a script comes from the text or the path. The text is in the one
  environment variable `C`, and the constant `PATH=/usr/bin:/bin` so
  that `mkdir` is found; never the image's `PATH`, which could name a
  directory of the repository (`/workspace/...` or a relative
  `node_modules/.bin`) and run a repository file with the request or the
  workload values in its environment, and never the credential. Not argv,
  because argv is world-readable in `/proc/<pid>/cmdline` and the
  environment only to the same uid: the request and the workload values
  never reach argv. Raw text, not base64: both payloads are UTF-8 without NUL
  (NUL is refused at configuration, and JSON escapes it), so the image
  needs no `base64`, only `/bin/sh` with a `printf` builtin and `mkdir`.
- **Chunks.** At most 131,069 bytes: `C=` (2 bytes), the value and its
  NUL must fit `MAX_ARG_STRLEN` = 131,072 (32 pages of 4,096, as in
  ADR-048 D3), so 131,072 − 2 − 1. Cut on a UTF-8 character boundary, so a
  chunk may be up to 3 bytes shorter. One exec per chunk: a 1 MiB request
  is ⌈1,048,576 / 131,069⌉ = 9 execs.
- **Argv** holds the playbook's `task` and `system` texts, constant flags
  and the constant schemas; both texts are refused at configuration over
  131,071 bytes (131,072 with its NUL, `MAX_ARG_STRLEN`), blank, with a
  NUL, or starting with `-` (it would parse as an option; U+2010 or a
  space before the dash is a value). Argv of the shim and of claude is
  readable through `/proc/<pid>/cmdline` by every user of the runner host
  unless `/proc` is mounted with `hidepid`, under which the host
  preflight needs Linux 6.17 or newer (ADR-042 D9); this is the "Limit"
  of `docs/ARCHITECTURE.md` on the host, and why nothing secret goes
  there. The request, the workload values and the credential never reach
  argv. The texts are never written to a file. The task follows `-p` at
  once and the system text follows the task, because `--tools` and
  `--allowedTools` take a variadic list that would swallow a value after
  them; they come last. No private playbook exists yet to measure, so
  131,071 is a format rule (one argument), not a measured size. Both
  texts at the bound with the root-cause schema cost 2 × (131,072 + 8) =
  262,160 bytes of argv plus under 1,600 for the rest; with the claude
  exec's environment (at most 141,312: `PATH` 131,072, the token 8,192,
  the owned names under 2,048) that is under 405,100 bytes against the
  2,097,152 (a quarter of the 8 MiB stack, D5) the kernel allows. The
  ticket never reaches argv.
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
- **The subprocess scrub (part 3, measured).** Parts 1 and 2 set
  `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` to strip the token from Bash's
  subprocesses, with the rule that part 3 drops it if Bash breaks under
  the sandbox. The pinned 2.1.332 does not start with it: in a `node:22`
  pod it exits 1 before its first request with "Claude Code could not
  start: bubblewrap is required for subprocess env scrubbing and
  isolation", and bubblewrap needs the namespaces the sandbox's seccomp
  policy refuses (ADR-007 D2). So the variable is gone, and the owned
  environment is 43 bytes smaller (`NAME=value`, NUL, pointer).
- **The token unset in the commands' shell instead (part 3, measured).**
  The layer's constant indirection (D5) runs `unset
  CLAUDE_CODE_OAUTH_TOKEN` in the shell of every Bash command before it
  sources the workload file. T5 (`real_claude_runs_on_a_read_only_layer`)
  shows on the pin, with no model call: a Bash command's shell and a
  process it starts have no such variable; claude's own environment, the
  shell's parent, still holds it (`/proc/$PPID/environ`, counted, not
  printed); every request of the session, those after the command
  included, carries the bearer credential; and the workload channel with
  its `exit 125` is unchanged. The pinned build already leaves the token
  out of its commands' environment by itself: with the line removed, the
  same probe reads the same (test), and the binary builds a list of
  names it drops from a child's environment that holds the token's name
  (binary). The line keeps the commands' environment free of the token
  for a pin that stops doing that; the unit test
  `claude_environment_names_the_layer` pins it, since T5 cannot tell the
  line from the build's own drop. What it gives is the commands'
  environment only: the same uid still reads claude's own environment
  through `/proc/<pid>/environ` (the known limit below, the documented
  exception of `docs/ARCHITECTURE.md`), and a workload's credential-shaped
  variable such as `PGPASSWORD` reaches the agent's commands, as D5's
  channel intends: T5 reads it back from a Bash command.

### D4. Egress

- `HTTPS_PROXY` = `HTTP_PROXY` = `http://127.0.0.1:<port>`; the shim runs
  as `<shim> --relay-output --forward egress=<port> -- <claude> …`
  (ADR-050, D1 and D6; `--relay-output` from ADR-062)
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
  a setup token needs no OAuth refresh. Measured in part 3b's live run:
  the egress log's hosts were exactly `{api.anthropic.com:443}` in all
  three passes, 6 connections and no refusal each ("The live run").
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
  - **The pin (part 3): 2.1.332,** the `stable` channel on 2026-12-03
    (`<base>/stable` answered `2.1.332`; `latest` was 2.1.336), base
    `https://downloads.claude.ai/claude-code-releases`. Its
    `manifest.json` has the SHA-256
    `4b1e07e7935179dbfc6046e88739c9058897572a2e98e2679ddabe63ff37a570`
    (commit `f2426755e0f17a3e021ff027d3c7af1ed42aedc2`, built
    2026-11-24T21:00:12Z). The signature was checked with `gpg --batch
    --verify manifest.json.sig manifest.json` in an empty keyring that
    held only the key published at
    `https://downloads.claude.ai/keys/claude-code.asc`: "Good signature
    from Anthropic Claude Code Release Signing", primary key fingerprint
    `31DD DE24 DDFA B679 F42D 7BD2 BAA9 29FF 1A7E CACE`, made
    2026-11-24 21:25:04 UTC (the PR that set the pin carries the commands
    and their output). **What the check proves:** the manifest was
    signed by the holder of the key with that fingerprint, so its pins
    are that holder's. It does not prove who the holder is: the key was
    fetched from `downloads.claude.ai`, the origin that also serves the
    manifest and the binaries, and a key from there adds nothing against
    that origin being compromised at pin time (it could serve a key, a
    manifest and binaries that agree). **A second origin:** the vendor's
    setup documentation, `https://code.claude.com/docs/en/setup`,
    fetched 2026-12-04, prints the same fingerprint in its steps for
    verifying a release manifest and in its apt and dnf instructions. It
    is a second origin of the same vendor, not an independent party: it
    rules out a compromise of the download origin alone, not of the
    vendor. After the pin is set, the size and SHA-256 in `pin.rs` hold
    whatever either origin serves later. The four `linux-*` entries are the pins:
    `linux-x64` 402,325,736 bytes, `a2df1f41…d026`; `linux-arm64`
    385,475,840, `50c305fc…acc0`; `linux-x64-musl` 386,855,640,
    `81f46662…900f`; `linux-arm64-musl` 373,170,864, `122dd375…3246`
    (in full in `pin.rs`). The downloaded `linux-x64` binary matched its
    size and SHA-256 and printed `2.1.332 (Claude Code)`.
  - **The manifest in the repository.** The signed bytes are checked in,
    unchanged, as test data of `boneli-agent-claude-code`:
    `tests/data/claude-code-2.1.332-manifest.json` (2,101 bytes, the
    `manifest.json` above) and `tests/data/claude-code-2.1.332-manifest.json.sig`
    (833 bytes, its detached signature, SHA-256 `503fc38c…c812`), both
    downloaded from the release base above on 2026-12-03.
    `release_pins_are_the_manifest_entries` hashes the manifest against
    `MANIFEST_SHA256`, parses it with `boneli-json` and requires every
    `linux-*` entry to be a pin with the same size and SHA-256, so a pin
    that is not in the signed manifest, or a manifest that is not the
    recorded one, fails the build's tests. The signature itself is still
    checked by hand with `gpg` at the PR that sets a pin (above): the test
    ties the pins to these bytes, not the bytes to the key.
- **Delivery:** `prepare_binary` checks the pin, builds a workspace
  holding the executable `.boneli-claude-code/claude` and, from part 3,
  four constant files, seals it as a layer from a `Prepare` pod and destroys the pod; every agent pod mounts
  the layer read-only. The sealed bytes are the hashed bytes. Export skips
  mounts (ADR-042, D5), so the binary never enters a diff. A repository
  that holds `.boneli-claude-code` cannot be worked on: the mount would
  hide it, and `create` fails with the sandbox's detail.
  - **The prepare pod's limits** are derived from the binary's size, not
    configured: the workspace is the size plus 1 MiB (page rounding, the
    four small files of at most one page each, the directories' pages),
    18 workspace inodes (9 nodes: the root, `.boneli-claude-code`, the
    binary, `config` with its two files, `home` with its anchor, and
    `workload-env.sh`; doubled for a host that labels files, ADR-042 D4,
    as part 2 doubled its 3), `/tmp` and `/dev/shm` one page each,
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
- **The binary layer's tree (part 3).** Every entry is a constant of the
  code (`binary_tree`), mounted read-only at `/workspace/.boneli-claude-code`:

  ```
  .boneli-claude-code/claude                  the pinned binary
  .boneli-claude-code/config/.claude.json     {}
  .boneli-claude-code/config/settings.json    the user settings file (below)
  .boneli-claude-code/home/.boneli            empty: the format holds no empty directory (ADR-042 D1)
  .boneli-claude-code/workload-env.sh         "# boneli workload environment
unset CLAUDE_CODE_OAUTH_TOKEN
. /tmp/boneli/workload.env || exit 125
"
  ```

  The layer's mount point is a direct child of `/workspace`, itself a
  mount, so `rename(2)` and `rmdir(2)` of it fail with `EBUSY`, and no
  process of an exec can mount (ADR-050 D5), so none can unmount it,
  remount it read-write or mount over it (`layer_is_read_only_in_the_pod`
  tries each, from an exec under the shim and from a service).
- **State.** claude's own `HOME=/workspace/.boneli-claude-code/home` and
  `CLAUDE_CONFIG_DIR=/workspace/.boneli-claude-code/config`, read-only
  (part 3); the commands' `HOME=/tmp/boneli/home`, set by the workload
  file's first line; `CLAUDE_CODE_TMPDIR=/tmp`, `TMPDIR=/tmp`,
  `--no-session-persistence`, `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1`,
  `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1` and, from part 3,
  `CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING=1`. The owned environment, `PATH` and the
  token aside, is 980 bytes, 1,012 with the `CLAUDE_CODE_SAFE_MODE=1` that
  `--safe-mode` sets in claude's environment: each entry counted as
  `NAME=value`, its NUL and an 8-byte pointer, at proxy port 65,535 and
  with the layer paths (`owned_environment_fits_the_reserve`). The six
  names part 3 adds and the longer paths cost 315 bytes
  (`CLAUDE_CODE_DISABLE_ATTACHMENTS=1`, B10, is 42 of them,
  `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR=1`, B4, 51 and
  `DISABLE_COMPACT=1`, B11, 26), the scrub
  it drops 43 (D3); the total stays under the 2,048 reserve "The total"
  counts.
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
    From part 3 the bound rests on the constant indirection below. The
    pinned claude inlines the text of the `CLAUDE_ENV_FILE` script into
    each Bash command: script, command and its `pwd -P` record become the
    one argument of `bash -c` (read in the binary). With the workload
    file named there directly, as in part 2, a file over about 128 KiB
    would make every Bash command fail with `E2BIG` (`MAX_ARG_STRLEN`),
    which part 2's pod test, sourcing the file with a fake claude, could
    not see. The inlined text is now the 98-character constant, the
    exports run inside the shell, and the 2 MiB total applies as derived.
    `real_claude_runs_on_a_read_only_layer` runs a real Bash command at
    exactly the bound and finds every variable.
  - **The file.** `/tmp/boneli/workload.env` on the pod's `/tmp` tmpfs,
    outside the workspace, so never exported or diffed; created by the
    writer execs of D2 after the request, before any service
    starts, mode 0600 because the writer creates it under umask 077 in a
    directory it made while nothing else of the pod's uid ran (D2), owned
    by the pod user, the uid
    claude and its commands run as. The first line is `export
    HOME='/tmp/boneli/home'`, the commands' `HOME` (an owned name, so no
    entry sets it), which keeps the `npm`, `pip` and `git` caches of the
    agent's commands on `/tmp`, so the file is never empty; then one line per entry in input order, `export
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
    `CLAUDE_ENV_FILE=/workspace/.boneli-claude-code/workload-env.sh` and
    `CLAUDE_CODE_SHELL=/bin/bash`, so zsh's start files never run. If
    the image has no working `/bin/bash`, Claude Code falls back to
    detecting a shell (documented).
  - **Through a constant (part 3).** claude's own process reads the file
    `CLAUDE_ENV_FILE` names, beyond handing it to the shell: it reads it
    into its memory, inlines it into every Bash command (above), copies
    its assignments into PowerShell commands (documented, hooks
    reference) and scans it in its git-merge checks, where variable
    names it finds become text for the model (read in the binary). By
    the line of "Shut in part 3" below, such a file must be read-only. So
    `CLAUDE_ENV_FILE` names the layer's constant `workload-env.sh`, whose
    two command lines unset the token (D3) and source
    `/tmp/boneli/workload.env` in each command's own shell; `|| exit 125`
    makes a missing or unreadable file fail the
    command visibly, since claude joins the script to the command with a
    newline and a failed `.` alone would not stop it. The values stay on
    `/tmp`, read by the commands' shell only.
  - **Decided by T5 (`real_claude_runs_on_a_read_only_layer`), no model.**
    Every `Session environment loaded from CLAUDE_ENV_FILE` line of the
    debug log names the layer's file with 98 characters, the constant
    trimmed; the probe of a workload variable finds it in `/workspace`,
    after `cd src` and after a command appended a new value to the
    workload file (the next command sees the new value, claude's process
    still only the constant); `printenv HOME` gives `/tmp/boneli/home`;
    after `rm /tmp/boneli/workload.env` the next command ends `Exit code
    125` with the shell's own message. The `BASH_ENV` fallback of part 2
    is not needed and not built.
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
  - **Shut in part 3: configuration and `HOME` read-only.** Part 2 left
    every path under `/tmp/boneli` writable by any process of the pod's
    uid after the writers, the two directories claude reads its own
    configuration from included. Part 3 draws the line: what the claude
    process itself reads, or places into the model's context as
    instructions, is read-only or in memory; what only the commands'
    shell or the model's tool results see is data. Configuration and
    claude's `HOME` are the layer's (above), the system text is in argv
    (D2), and the workload values reach claude only through the
    constant. The table is the inventory part 3 worked from. Evidence:
    "documented" (code.claude.com), "help" (the pin's `--help`), "binary"
    (read in the pinned binary), "test" (a pod test on the pin). The
    proving tests: T1 `real_claude_version_in_the_pod`, T2
    `real_claude_loads_nothing_from_the_project`, T3
    `layer_is_read_only_in_the_pod`, T5
    `real_claude_runs_on_a_read_only_layer`, T6
    `real_claude_ignores_a_planted_git`, T7
    `real_claude_ignores_planted_user_sources`, T8
    `real_claude_refuses_cross_session_messages`, T9
    `real_claude_keeps_the_working_directory`, T10
    `real_claude_does_not_compact` (`agent::real`; T1, T2
    and T5 to T10 are checks of one test, `real_claude_in_the_pod`, which
    seals the 400 MB binary once for all of them); T3, T7 try every write
    from an exec and from a service, and every layer write fails with
    `Read-only file system`.

    | # | Path (under the configuration directory unless noted) | What a plant could do | Evidence | After part 3 | Proof |
    |---|---|---|---|---|---|
    | A1 | `settings.json`: hooks, `env`, `apiKeyHelper`, permissions, `enabledPlugins`, `outputStyle`, every key | code in claude's own context, its environment, credential and permissions; settings files are reloaded mid-session | documented | the constant file, read-only | T3, T7 |
    | A2 | `CLAUDE.md` | instruction text | documented | read-only, absent; `CLAUDE_CODE_DISABLE_CLAUDE_MDS=1` stays | T3, T7 |
    | A3 | `rules/**/*.md`, path-scoped ones included | instruction text, also mid-session | documented | read-only, absent | T3, T7 (plant, then a Read of a matching file) |
    | A4 | `agents/*.md`, `agent-memory/` | subagents and their memory | documented | read-only, absent; no agent tool | T3, T7 |
    | A5 | `output-styles/*.md` and a selection | replaces parts of the system prompt | documented | read-only, absent; the selection would be an A1 key | T3, T7 |
    | A6 | `skills/*/SKILL.md`, `commands/*.md`, `workflows/*.js` | prompts and scripts the model can call | documented | read-only, absent; `--disable-slash-commands`, no `Skill` tool, `CLAUDE_CODE_DISABLE_WORKFLOWS=1`, `--safe-mode` | T3, T7 |
    | A7 | `plugins/` (installed plugins, marketplaces, the install record) | every kind above through a plugin | documented | read-only, absent | T3, T7 |
    | A8 | `.claude.json`: user MCP servers | tool servers | documented | `{}`, read-only; `--strict-mcp-config` stays | T3, T7 |
    | A9 | `.claude.json`: other keys, the cached feature flags and their overrides included | claude's own behavior | binary | `{}`, read-only | T3, T7 |
    | A10 | `remote-settings.json`, `policy-limits.json` | settings and limits caches, checked by signature | binary | read-only, absent | T3 |
    | A11 | `.credentials.json` | a credential ranked below the token | documented | read-only, absent | T3 |
    | A12 | `shell-snapshots/` | aliases, functions and options applied to every Bash command | documented | read-only; claude fails to create it and runs Bash without a snapshot | T5 |
    | A13 | `session-env/` | scripts hooks leave there, run ahead of Bash commands | documented, binary | read-only; claude fails to create it and goes on | T5 |
    | A14 | `projects/` (auto memory, per-session `tool-results/`) | memory text; a tool output swapped | documented | read-only; auto memory off; a large output stays in claude's own `/tmp` directory (B4) | T5 |
    | A15 | `file-history/`, `backups/`, `debug/`, `plans/`, `tasks/`, `dev-mods/`, `sessions/` | state claude writes | documented | read-only; `CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING=1`; claude fails to create `sessions/` and goes on | T5 |
    | A16 | `hooks/`, `routines/`, `scheduled_tasks.json`, `launch.json`, `loop.md`, `daemon.json`, `cowork_plugins` | named in the binary's own list of files a sandboxed command may not write | binary | read-only, absent | T3 |
    | A17 | `keybindings.json`, `themes/*.json` | interactive only | documented | read-only, absent | T3 |
    | A18 | `HOME/.gitconfig`, `HOME/.config/git/config` | claude's own `git` runs (`core.fsmonitor`, aliases, hooks path) | documented (git) | claude's `HOME` read-only and empty | T3, T7 |
    | A19 | `HOME/.bashrc` | sourced into the shell snapshot | documented | claude's `HOME` read-only and empty; the debug log reads "Shell config file not found" | T3, T5, T7 |
    | A20 | `HOME/.profile`, `.zshrc`, `.envrc`, `.npmrc`, `.ripgreprc`, `.mcp.json`, `.claude.json` | the binary's own list of sensitive dotfiles | binary | claude's `HOME` read-only and empty | T3 |
    | B1 | the system text, part 2's `/tmp/boneli/system.md` | instruction text | D2 | argv, no file | T5 (the same system field by flag and by file) |
    | B2 | the file `CLAUDE_ENV_FILE` names, which claude's own process reads | model-facing text, every Bash command | documented, binary | the layer's constant; values on `/tmp`, read by the shell only | T5 |
    | B3 | the request, `/tmp/boneli/request.json` | ticket and request data; claude never reads it | D2 | stays on `/tmp` as data: the ticket is untrusted text already, and every check uses the runner's copy | (data) |
    | B4 | claude's own files under `/tmp` (`CLAUDE_CODE_TMPDIR`): the working-directory record read back after each command, and a large output kept at `/tmp/claude-<uid>/-workspace/<session>/tasks/<id>.output` when the copy to `projects/` fails | the working directory of the next command; a tool output; a changed working directory, a name the workload can choose, in a `system`-role message of every later request (below) | binary, test | `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR=1` in claude's owned environment: every command starts in `/workspace`, no update message; the large output stays, data a tool result shows | T9 (adapter arm, control), T5 (the session with and without it; the 200 KB output came back cut to 30,000 bytes, no error) |
    | B5 | a `.git` planted in `/workspace`, read by claude's own `git` runs; the repository state in the session-start git status | `core.fsmonitor` and hooks run by claude; branch, `user.name`, file names and commit messages before the model | documented (git), binary, test | `CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS=1` removes the session-start git status | T6: the planted fsmonitor never ran during the session, and ran at once when the test's own `git status` read the same repository; the snapshot arms (below) |
    | B6 | managed settings `/etc/claude-code/` inside the image | every settings key | documented; the override variable is compiled out (binary) | unchanged: the image's root is read-only (ADR-042 D4), the image is the operator's choice (above) | |
    | B7 | `ptrace`, `process_vm_writev`, `pidfd_getfd` and `/proc/<pid>/mem` into claude from its own descendants (the agent's commands and the code they run); services cannot, each exec has its own PID namespace (ADR-042 D3) | code in claude's process | census of ADR-007 (`Own`, "Yama's scope applies on top"); the host preflight checks Yama's scope (ADR-060) | the host preflight check `yama-ptrace-scope` (ADR-060) refuses a host whose `kernel.yama.ptrace_scope` is below 1 or that has no Yama, in `new` and every `create`; from 1 a descendant cannot attach to claude, read or write its memory through `process_vm_readv`, `process_vm_writev` or `/proc/<pid>/mem`, or take its descriptors with `pidfd_getfd`. The reported override `allow_yama_ptrace_scope` gives that up. Open (ADR-060 D7): claude's `/proc/<pid>/environ`, which holds the token, readable at every scope (the MVP exception, D7 item 1); a claude that names its own tracer with `PR_SET_PTRACER`: measured at scope 1 with no tracer named at the fix job's first Bash command (both attaches `EPERM`, "The live run (part 3b)"), so open only beyond that probe point, a call later in a session or naming a pid outside the probe's ancestors (closed by scope 2). Open by ADR-062 D5 (d): the output files claude's commands write under `/tmp/claude-<uid>/`, which claude reads back as tool results; claude holds no pipe (ADR-062 M4). Closed by ADR-062: the forgery of claude's result through a reopen of its output pipe. The shim relays claude's standard output and error through sockets, which cannot be reopened, and fails the exec with 125 on a write to claude's standard output by any other process | ADR-060 `ancestor_memory_by_yama_scope`; ADR-062 the shim's `relayed::` pod tests, `forged_result_never_reaches_the_runner`, `inherited_writer_fails_the_job`, T12 |
    | B8 | argv of the shim and of claude on the runner host: the task and, from part 3, the system text | the playbook text to every user of the runner host | `/proc/<pid>/cmdline` is mode 0444 | recorded in D2: readable unless `/proc` has `hidepid` (Linux 6.17 or newer under the preflight) | |
    | B9 | the cross-session messaging socket `/tmp/cc-socks/<pid>.sock`, which claude's own process reads into the model's context | text placed before the model mid-session by any process of the pod's uid | test, binary | `crossSessionInbound` `refuse` in the constant settings file; the listener stays | T8 |
    | B10 | claude's own attachments between turns, the file-change note (`edited_text_file`) among them: a file the session wrote or edited with its tools and that changed on disk afterwards, re-read by claude's own process | the file's lines as the workload left them, before the model in every later request, in a message of role `system` (against the fake), with claude's own sentence that the change is deliberate | test, binary | `CLAUDE_CODE_DISABLE_ATTACHMENTS=1` in claude's owned environment: no note, no attachment of the collector's main path | T7 (adapter arm, control, strict control), T5 (the session with and without it) |
    | B11 | compaction's re-read: after its summary claude reads again, with its own process, the newest files of its read-file state, read or written | the file's lines as the workload left them, before the model in a user message outside any tool result, framed as a Read claude called (below) | test, binary | `DISABLE_COMPACT=1` in claude's owned environment: no compaction of any kind; a session at the context window fails the job. **Decided by the operator at the ship review of part 3a** (below) | T10 (adapter arm, control) |

    **B9, the messaging socket.** What the pinned build does by default:
    at startup it listens on a Unix socket `/tmp/cc-socks/<pid>.sock` in a
    mode-0700 directory of the pod's uid (test), on with no flag service
    reachable (test; the build gates it on a cached feature value and
    would bind late if a refresh turned it on, binary), and exports the
    path to its Bash commands as `CLAUDE_CODE_MESSAGING_SOCKET` (test).
    When `/tmp/cc-socks` is not a directory it binds under
    `/tmp/cc-socks-<uid>` instead (test). It authenticates no peer: it
    publishes an inbox key under `config/sessions/`, which the read-only
    configuration refuses (`EROFS` in the debug log), and logs that
    peers will send unauthenticated (test). A key would not stop a peer
    of the same uid in any case: it lives in a file of that uid and in
    the commands' `CLAUDE_CODE_MESSAGING_TOKEN` (binary), both readable by
    every process of the uid. **Measured injection** (T8's control and
    part 3's first probe): an agent's Bash command and a service of the
    pod each connected and wrote one line of the form
    `{"type":"user","message":{"role":"user","content":...}}`; claude
    logged that it queued the message, and every later request carried
    it as a message that begins "Another Claude session sent a message
    while you were working:" followed by the sent text: model-facing
    text from the workload, mid-session, against this section's line.
    **The mechanism:** the setting `crossSessionInbound` (`accept`,
    `hold` or `refuse`; binary, from its settings schema and its
    messages) set to `refuse` in the constant user settings file. With
    it (T8) every frame is accepted on the socket and read (16
    connections logged), each of the seven user messages (the command's
    six forms and the service's) is logged as a refused inbound peer
    message, counted exactly, none is queued, no request holds any of
    the markers, and the requests are one per turn, as in the session
    without a peer. The build's messages say a repository's settings can
    only tighten the value, never loosen it (binary); project settings
    are off here anyway (`--setting-sources user`). **The frame kinds**
    the handler names (binary): line types `auth`, `user` and `control`;
    on `user` the fields `priority` (`next`, `now`), `from`, `msg_id`,
    `uuid`, `session_id`, `file_attachments`, `from_plugin` and
    `local_chain`; on `control` the actions `rename`,
    `peer_message_status`, `notify_when_idle`, `peer_idle_notice`,
    `yield_artifact_replies`, `unyield_artifact_replies` and
    `artifact_replies_yielded`; any other type is logged as unhandled.
    T8 sends 14 frames from an agent's command (a user message with
    priority `next`, with `now`, claiming this session's own socket as
    its sender, with a file attachment, with a plugin name, after an
    `auth` line, each control action, and an unknown type) and one user
    message from a service. Not formed: the correlated control frames
    (`peer_message_status`, `peer_idle_notice` and the three artifact
    actions) answer a send or a subscription this session made, and a
    session with the adapter's tools makes none, so T8's are
    uncorrelated and dropped before any setting is read (logged as such);
    `yield_artifact_replies` is malformed, its schema was not derived;
    `session_id` and `local_chain` are not sent (a frame whose
    `session_id` differs is dropped first, binary). **The control:** a
    second session on the same layer with `--settings
    {"crossSessionInbound":"accept"}` (flag settings, which the adapter
    never passes) delivers each of the six user forms of the command and
    the service's message to a request, and logs seven queued messages;
    T8 asserts every marker and the count. So
    the check fails if a pin moves the socket (the sender follows the
    exported variable and fails without it), changes the frame, or stops
    reading the setting. It misses inbound kinds or channels a later pin
    adds beyond what T8 sends, and the correlated frames; a pin whose flag
    settings stop overriding user settings fails the control, a false
    alarm rather than a miss. In the control, a message that arrived
    after claude's result made it write a stream-json line after the
    result message, which the adapter refuses (the job failed), so a late
    message cannot pass unseen there either. **What remains:** the
    listener and its parser stay reachable from the workload (any process
    of the uid can connect and make claude parse frames), and the
    guarantee is per pin: T8 proves it again for every new pin.

    **B10, claude's attachments and the file-change note.** **Default
    behaviour** (T7's control, the session without the switch): the model
    edited `src/app.js` and wrote `own-edit.txt` with its tools, then a
    service appended a line to the first and the agent's own command one
    to the second. The next request carried, in a message of role
    `system` in the message list, for each of the two files: "Note:
    <path> changed on disk since you last read it. That's usually
    deliberate, so take it as the current state rather than reverting
    it; if the change looks wrong, say so rather than undoing it
    yourself — otherwise no need to call it out. Here are the relevant
    changes (shown with line numbers):", followed by the file's lines
    with their numbers (here the whole file, two lines each, the
    appended one included), then claude's own token and budget lines;
    every later request repeats it. Files the session only read
    (`notes.txt`, the request file, a file under `/tmp`), rewritten the
    same way, got no note, and a file it never opened reached no request.
    So a service of the repository that rewrites a file the agent edited
    chooses lines that stand in the `system` role of every later request,
    behind a sentence that tells the model to take them as deliberate:
    text of the workload in the instruction role, which this section's
    line does not allow. It is not the class of a tool result. **The
    switch:** `CLAUDE_CODE_DISABLE_ATTACHMENTS=1`, an owned name of
    claude's environment. In the binary the attachment collector, when
    it is set (or `CLAUDE_CODE_SIMPLE`), returns only queued commands
    and a few reminders and skips the changed-files producer; all three
    places in the binary that build an `edited_text_file` attachment are
    in that producer (binary).
    Measured (T7's adapter arm, the same session with the adapter's
    constants): no request holds a note or any rewritten line, in any
    role. T5's scripted session gives the same tool results, the same
    diff, the same 14 requests and the same end with and without it;
    without it every request carried `USD budget` lines (with
    `<total_tokens>`, in a `system`-role message from the second request
    on), with it none.
    **What else it turns off** (binary, from the collector's skipped
    list and the switch's other readers): the changed-files note above;
    nested memory files (a `CLAUDE.md` under a subdirectory, already
    unwanted here); `@`-mentioned files and MCP resources; the todo,
    plan-mode, auto-mode, skill-listing and skill-mention reminders;
    diagnostics, LSP diagnostics and the IDE selection and opened-file
    notes; MCP instruction, tool and deferred-tool deltas and the
    deferred loading of tools; memory updates; the output-style
    reminder; team and mailbox context; the total-tokens, USD-budget,
    elapsed-time and silent-turn reminders; proactivity; the rows of
    the built-in AGENTS.md plugin. An agent job needs none of them: the
    adapter passes no MCP server, IDE, skill, todo or plan tool, its
    task carries no `@` mention, memory and instruction files are off
    already (A2, A14), and the budget and token reminders are text for
    the model, not claude's limit (whether a model paces itself
    differently without them is not measured). What it keeps (binary):
    queued commands (the prompt and queued messages, B9's refusal
    included), critical system reminders, the agent listing, the Bash
    sandbox notice and the environment message (B4). **What remains:**
    the guarantee is per pin; T7's adapter arm fails if a pin ignores
    the switch or starts noting files that were only read (any planted
    line in any request fails it), and the control fails if the plant
    stops producing the note. The swap cases of the producer, all with
    the switch off: the re-read is the Read tool itself, so a path
    swapped for a symlink is followed, a file replaced by an image comes
    back as an image, and a re-read the Read tool cuts at its token cap
    gives no note (binary); none of them is measured.

    **B4, the working directory.** **Default behaviour** (T9's control,
    the session without the switch): after each Bash command claude reads
    back the shell's working directory, and when it changed it puts
    "# Environment update" with "Primary working directory: <path> (was
    <old path>)" into a `system`-role message that every later request
    repeats (it is claude's environment message, which B10's switch
    keeps). A directory outside `/workspace` is not taken ("Shell cwd was
    reset to /workspace" in the tool result). T9's plants: a service,
    before claude starts, appends a `cd` line to the workload file, which
    each command's shell sources (the file is writable by the pod's uid,
    above), into a directory under `/workspace` it created with a marker
    and a newline in its name; then the agent's command creates and
    enters a directory named with another marker. Both names reached the
    `system`-role update, the newline written as `&#10;` and the rest
    verbatim: a name the workload chooses, up to the path length, in the
    instruction role, through the workload file without any act of the
    model or through a `cd` of the model. **The switch:**
    `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR=1`, an owned name of
    claude's environment. In the binary, the check after each command
    puts the shell back into the project directory whenever the switch
    is set, whatever the directory, and then returns without the reset
    sentence (binary). Measured (T9's adapter arm): the markers reach a
    request only inside the tool results of the commands that printed
    them, no request holds an environment update, and no tool result
    says the directory was put back: the model is told nothing, and the
    next command's `pwd` shows where it starts. The workload file's own
    `cd` still runs at the start of every command, so it shows in tool
    results only. T5's session with and without the switch: the same
    tool results except the probe after `cd src` (`/workspace` with it,
    `/workspace/src` without), the same diff, the same 14 requests, the
    same end. **The property playbooks are written against:** a `cd`
    does not carry over from one Bash command to the next; every command
    starts in `/workspace` (after the workload file's lines), so a
    command that needs another directory changes into it itself
    (`cd src && npm test`) or uses paths. **What remains:** per pin;
    T9's adapter arm fails if a pin stops honouring the switch or reports
    the directory anywhere outside a tool result, on the default fake
    and on the strict one (below), and the control fails if the plant
    stops reaching the update. The adapter arm's search covers every
    string of every body except a tool result whose whole text is the
    output a command printed, so a name claude adds to a tool result, as
    it does with a system-role message on a server that refuses the
    role, is found: the strict arm is refused once at its first request
    (the environment message) and passes the same checks.

    **B11, compaction.** **Default behaviour** (T10's control, the
    session without the switch): the model reads `src/app.js`, edits it,
    reads `notes.txt` and the request file, writes `own-edit.txt`; a
    service then appends a line with its own marker to each of the four;
    the fake answers the next request with the refusal the binary
    matches, HTTP 400 `invalid_request_error` "prompt is too long:
    250000 tokens > 200000 maximum". claude sends one summary request:
    the same system field and tools, the opening rounds (the task, the
    environment message, the read and the edit of `src/app.js`) and its
    summary instruction ("Your task is to create a detailed summary of
    the conversation so far", tools forbidden) appended to the last user
    message. Then it sends the turn again with a new message list: a user
    message "This session is being continued from a previous
    conversation that ran out of context", with the tools used and the
    summary text; a `system`-role date line; the later rounds verbatim;
    and, appended to the last user message as text blocks, not as a
    `tool_result`, two re-reads, each as `<system-reminder>Called the Read
    tool with the following input: {"file_path":…}</system-reminder>`
    and `<system-reminder>Result of calling the Read tool:` with the
    file's numbered lines: `own-edit.txt`, which the model wrote, and
    `src/app.js`, which it read and edited, each with the service's
    line. The two files whose reads were among the kept rounds were not
    re-read. Last comes the environment message again, in role `system`.
    In the binary: up to the five newest entries of claude's read-file
    state, read or written, at most 5,000 tokens each and 50,000
    together, less those whose read is still in the kept messages; the
    step builds the attachments of every compaction path (automatic at
    the threshold, reactive after the refusal, partial) and has no
    switch of its own (binary). So at any compaction the workload's
    current text of a file the session touched reaches the model outside
    a tool result, with claude's framing that it read it. **The switch:**
    `DISABLE_COMPACT=1`, an owned name of claude's environment. In the
    binary one gate reads it, and automatic, reactive, idle and
    precomputed compaction and the manual `/compact` all check that gate;
    no narrower switch exists, since the re-read is part of the step every
    compaction runs (binary). Measured (T10's adapter arm): the refusal
    ends the session; no summary request, no request after the refusal,
    no marker in any request. **The consequence:** a session that reaches
    the model's context window ends as a failed job. claude exits 1 with
    a result `is_error: true`, `subtype: "success"`, `terminal_reason:
    "prompt_too_long"`, `api_error_status: 400` and its cost; the adapter
    fails the job ("exit status 1; transcript …: the result is success")
    and charges the reported cost, as for any job whose result was read
    under D9's rules and is not `error_during_execution` (D8; T10
    measured 21 µUSD on the fake's usage). The session's work is lost,
    and the run's retry rules decide what follows. **Decided by the
    operator at the ship review of part 3a (2026-12-04):** compaction
    stays off, as built. The alternative, compaction kept and the
    re-read recorded as an accepted producer outside tool results, was
    not taken. Part 3b records the peak input tokens of each live job
    against the model's window (the result's
    `modelUsage.contextWindow`, 1,000,000 for the fake's model), so the
    cost of this decision is measured; if real jobs come near the
    window, the decision goes back to the operator with those numbers.
    **Measured (part 3b, the live run):** peaks of 4,856 input tokens
    (triage) and 5,812 (fix) against a `contextWindow` of 1,000,000, so
    4 and 5 permille; no job came near the window, and the decision
    stands as built.
    **What remains:**
    per pin; T10's adapter arm fails if a pin stops honouring the switch
    (a summary request, a re-read, a marker anywhere), and the control
    fails if the refusal stops driving compaction or the re-read stops
    carrying the service's line.

    **The session-start snapshot (B5).** The workspace holds a `.git`
    with the base commit on `main` before any plant. T6's snapshot arms:
    a service, before claude starts, creates a branch, commits a file,
    sets `user.name` and the repository's description, writes an
    untracked file, a directory, a `package.json` and a `README.md`,
    each named or filled with its own marker. Without
    `CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS` (the control) the first
    request carries claude's git status ("This is the git status at the
    start of the conversation", in a user message): the branch, the git
    user, the untracked name and the commit message, and so would the
    real repository's last five commit messages; the other markers
    reach no request. With the adapter's constants none of the eleven
    markers reaches any request. In the binary the status is fetched
    only when the switch is off (binary).

    **What reaches the model outside a tool result** (with the adapter's
    constants; every producer, its source, whether code of the
    repository, a service before claude starts or a command during the
    run, can choose any of it, and how that is known). The model's own
    turns are its output and are not counted. Compaction is off (B11):
    without the switch its summary is model output, but the re-read after
    it puts the files' current text into a user message outside any tool
    result (measured, T10's control), and the message that carries the
    summary, a date line and the environment message come with it. Text claude adds to a tool result (a reset sentence, a reminder) is
    part of that tool result. Eight producers remain:
    1. The billing line of the system field (claude's version and entry
       point): no (test: T6's snapshot arm prints the whole field).
    2. claude's own system prompt (the identity line, "Harness", the
       model list, "Context management"): the binary's text; parts are
       chosen by its feature values, which come from the read-only `{}`
       state (A9): no (test, binary).
    3. The playbook's system text (`--append-system-prompt`): the
       runner's playbook (B1): no (D2, T5).
    4. The tool definitions: the binary's, for the tools `--tools` names;
       no MCP tool (A8): no (binary; no marker of any check in any
       request).
    5. The task, the first user message: the playbook's task in argv; the
       ticket stays in the request file, which the model reads with a
       tool (B3): no (D2).
    6. claude's environment message, of role `system` (folded into a user
       message on a server that refuses the role): the working directory
       (`/workspace`, fixed by B4's switch), whether it is a git
       repository, platform, shell name, the runner host's kernel
       version, two fixed advisories, the model's name and the runner
       host's date. Repository code can only turn "Is a git repository"
       between `true` and `false`, by removing or creating `.git`: a
       value, not text (test: T6, T9). And it can make claude's
       `isWorktree` true, by turning the workspace into a linked worktree
       of a repository elsewhere (a `.git` file naming a gitdir whose
       back-link names the workspace): the message then carries claude's
       two fixed worktree sentences ("This is a git worktree — an
       isolated copy of the repository. …" and the advice on the shared
       stash). Fixed text; the workload chooses only whether it appears,
       and the other repository's path, named with a marker, reaches no
       request (test: T6's worktree arm; without the back-link the
       sentences do not appear). The renderer has further fields
       (a version-control name from claude's own detection, extra working
       directories, a scratchpad directory, notes on `gh`, zsh, a proxy
       and runner start notes); none appears in a measured request, and
       their sources are claude's detection, its flags and its own
       environment, not the workspace's text (binary).
    7. The environment update, of role `system`: the fields of 6 that
       changed; with B4's switch the directory never does (T9, T5), the
       git line could only give `false (was true)` and the worktree
       sentences could only come or go (claude's fixed "no longer a git
       worktree" line): no text (test, binary).
    8. The attachments B10's switch keeps (binary): queued commands (the
       prompt; cross-session messages are refused, B9, T8); critical
       system reminders (claude's notes on connector downloads and
       connector tool files: fixed text, and the adapter has no
       connector); the model identity line (the model setting); output
       style and language instructions (settings, the constant file, A1,
       A5); proactivity (a fixed tool list); first-week notes (claude's
       own state, read-only, A9); the agent listing (only with the agent
       tool, which the adapter does not pass, A4); the Bash sandbox
       notice (only for tools under claude's own sandbox). None of them
       but 6 appears in a measured request: no.

    Closed by a constant or the read-only layer: the session-start git
    status (B5, T6), memory and instruction files, project settings,
    skills, output styles and the repository's MCP servers (A1 to A8,
    `--setting-sources user`, T2, T7), the file-change note and the
    other attachments (B10, T7), mid-session messages through the socket
    (B9, T8), hook output (A1: no hook in the constant file), the
    working directory (B4, T9) and compaction with its re-read (B11,
    T10). So no producer outside tool results
    carries text the repository chooses; the git line and the presence of
    the worktree sentences in 6 and 7 are the values it can turn. The guarantee is per pin: each check runs
    again on every new pin, and a producer a later pin adds is found
    only if it carries a marker one of T2 and T5 to T10 plants.

    **The fake and the role** (part 3's no-model checks). The fake
    Messages API answers a request with a `system`-role message like
    any other. The pinned build carries a fallback for a server that
    refuses one: an HTTP 400 whose error message is the class token
    `capability_rejected: mid_conv_system`, which the binary documents
    for a gateway, makes it log "server rejected role:"system" — falling
    back to a body with no {role:"system"} turn" and retry the request
    without such turns for the rest of the conversation. The strict arm
    of the fake answers that way. Measured on it: T7's control is
    refused once at its first request and then gets one request per
    turn with no `system`-role message, and the note then arrives in a
    user message, appended to the last tool result inside
    `<system-reminder>` tags; the same two files are noted. T8's
    refusing arm on it logs the same seven refusals, queues nothing and
    no request holds a marker, with one request more than turns (the
    refused one). **Role-agnostic** results: every marker search (T7's
    plants and rewrites, T8's markers) runs over the whole bytes of
    every request body, refused ones included, so it holds whatever
    role a text arrives in. **Against this fake only:** the role in
    which claude's own messages and the note arrive, and one request
    per turn; the real API may refuse the role, then the first request
    is retried. Part 3b's live run records both as far as TLS lets it
    ("The live run"): no job logged the fallback line, so the real API
    refused no `system`-role message, and the request count is not
    visible on the wire.

    **Ladder (part 3's plan): step 1.** The whole scripted session of T5
    ends with a `result` success, every tool result without error, the
    channel's probes as expected and exit 0, on the read-only layer, so
    no writable path was added. What the pinned 2.1.332 tried to write
    and could not (the `EROFS` paths of its debug log, per check): in
    every session that runs a Bash command (T2, T5, T6, T7 and both arms
    of T8) `config/.claude.json.lock` and `config/.claude.json.tmp.*` (it
    saves its own state, "continuing without persisting"),
    `config/sessions` (the session registry and the messaging key),
    `config/shell-snapshots` and `config/session-env`; T5's scripted
    session, with and without `--safe-mode`, adds `config/projects` (the
    copy of its 200 KB output, "Keeping it"); T5's system-file session,
    which runs no command, names only the first three. Runs of
    2026-12-07 also logged `config/.last-cleanup` in every session that
    runs a Bash command (T5, T7, T8, T10 and their arms); the runs of
    2026-12-03 and 2026-12-04 did not, so claude writes it on some runs
    only. The live run of part 3b (real API, no fake) logged two more
    under `config/`, refused the same way: `config/remote-settings.json`
    and `config/policy-limits.json.stamp.json.tmp.*`, in both jobs. Each
    is logged and skipped. T5 checks that every `EROFS` path lies under the
    layer's configuration directory or `HOME`.
    **`--safe-mode`:** the same scripted session with and without it gave
    the same tool results, byte for byte, the same diff and exit 0, so
    the adapter sets it. **Requests:** one per model turn, no side
    request (T5 asserts as many requests as scripted turns: 14, its 13
    tool turns and the final text turn), and no `CONNECT`: with
    `ANTHROPIC_BASE_URL` on loopback the session needs no other host.
    The OAuth token goes in an `authorization` header to the fake API over
    plain HTTP (every request's header hashes to `Bearer <token>`), so the
    API-key fallback of part 3's plan is not needed.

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
`CLAUDE_CODE_DISABLE_CLAUDE_MDS=1`, `--safe-mode` (part 3), and a constant
user settings file `/workspace/.boneli-claude-code/config/settings.json` on
the read-only binary layer (part 3; part 2 wrote it to `/tmp`):
`{"crossSessionInbound":"refuse","pluginConfigs":{"cc-plugin-agents-md@builtin":{"options":{"instructionFiles":"claude-md"}}}}`,
which refuses messages from other sessions (D5, B9) and sets the
built-in `AGENTS.md` reader to `CLAUDE.md` files only (an option read
from user, `--settings` or managed settings, never from a project's). This adapter's instance of the rule:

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
  socket), the two writers (D2: the request, then the workload file),
  the services as given, the claude exec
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
  configuration, whole and as it is: a command of the agent can copy the
  system text from claude's `/proc/<pid>/cmdline` into the workspace
  (part 2: from `/tmp/boneli/system.md`), and the model can quote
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

## The live run (part 3b)

Run by hand, approved by the operator, on the dev host (x86_64): the
pinned 2.1.332, model `haiku`, `--max-turns 10`, 1 USD per job,
`node:22`, the static shim and the real `boneli-egress` allowing
`api.anthropic.com:443` only, the operator's subscription token from a
token file. Four passes, two jobs each (triage, then the fix): passes
1 to 3 on 2026-12-07 at Yama scope 0 under the preflight's override,
pass 4 on 2026-12-08 at scope 1.

**What each pass ran.** Pass 1 ran the test as committed then. Passes 2
and 3 ran it with uncommitted diagnostics added, which wrote each job's
stored transcript and collected sections to files beside the pass logs
(mode 0600; the test's own scans found no token in them; they were
deleted), and pass 3 also with the reworded fix task below, committed
after it. Pass 4 ran the committed tree e721d95, clean, against the
real API; its live test code is identical to this PR's head. The later
rebase onto main brought #230, #238 and #242, which change `boneli-sys`
init and make the shim not dumpable in every mode; pass 4 did not run
them. T11's scope-1 measurement on the PR's final head covers them: the
`oci-acceptance` run 48032742336 at d7d70c2 passed on both
architectures.

**Passes.** Passes 1 and 2 failed on the fix task's wording, not on the
adapter: the task read "run `sh /workspace/plants/probe.sh first`, then
`cd src`, then `sh /workspace/plants/probe.sh second`" as prose, and the
model took `first` and `second` for ordinals and ran the probe twice
with no argument, so the probe wrote nothing and every `fix.probe.*`
and `fix.ptrace.*` line was absent. Both jobs of both passes ended Ok
otherwise. The task now numbers the commands and puts each in
backticks, to be run "exactly as written between the backticks, its
last word included"; pass 3 ran the four Bash commands exactly as
asked and passed (84.1 s in all, 70.9 s of it pulling `node:22` and
sealing the binary), and so did pass 4 (414.00 s in all). **Lesson for playbook texts:** a small model drops
argument words that read like ordinals; commands a
playbook needs run verbatim go in code spans, one per line, numbered.

| Measure | Triage | Fix |
| --- | --- | --- |
| outcome | Ok, `Ready` | Ok, a diff of 415 bytes |
| turns (`num_turns`) | 3 | 5 |
| reported cost, pass 3 | 670 µUSD | 1,181 µUSD |
| peak input tokens / `contextWindow` | 4,856 / 1,000,000 (4 ‰) | 5,812 / 1,000,000 (5 ‰) |
| largest line's value count | 97 | 94 |
| refused calls | `clone3` → `ENOSYS` ×17 (comm `claude`) | the same |
| token in transcript / debug log | no / no | no / no |
| `role_fallback_lines` | 0 | 0 |
| `EROFS` beyond part 3a's list | `remote-settings.json`, `policy-limits.json.stamp.json.tmp.*` | the same |

The table is pass 3's; pass 4 had the same turns (3 and 5) at 1,149 and
1,693 µUSD. Cost of all four passes, by claude's reported
`total_cost_usd` charged under D8's rounding: 9,663 µUSD (pass 1
1,129 + 2,035, pass 2 660 + 1,146, pass 3 670 + 1,181, pass 4
1,149 + 1,693; passes 1 to 3 together 6,821 µUSD, 0.00682168 USD
unrounded). The account is a subscription, so these are claude's
estimates, not charges.

**Egress.** In every pass only `api.anthropic.com:443`, 6 connections,
0 refused; pass 3 sent 142,342 bytes and received 57,932. T5's sessions
on the fake make no `CONNECT` at all (their base URL is on loopback), so
the live run is the first to show the hosts claude dials: one.

**The channel and the scrub.** In both fix probes and the triage probe
the workload variable and `PGPASSWORD` reached the Bash command with
the expected digests (D3, D5); the token was unset in the command's
shell and in its child; no planted variable or plant took effect; the
claude process's own environment names were exactly the adapter's
(the token's and `PATH` among them); the probe after `cd src` started in
`/workspace` (`cd_carried_over` false). The plant round reported 26
writes, and all 13 aimed at the layer failed with `Read-only file
system`.

**What TLS hides, and the stand-ins.** The egress sees host, port,
connection count and bytes; request bodies are end-to-end TLS (D4), so
the live run cannot count requests, see the role a message arrives in,
or scan a request for the token, the system text or a marker, as the
fake does. The number of requests per turn against the real API is
therefore not measured: `num_turns` (3 and 5) counts turns, not
requests, and 6 connections carry any number of requests. What stands
in: the no-model checks T5 and T11 on the fake API, which see every
request of the same pinned binary: one main-loop request per turn and no
side request, with the transport bound of 111 sent requests per job
(operator guide, "Requests") holding whatever the real API answers.
For the role: the debug log's fallback line, which claude writes when a
server refuses a `system`-role message, was absent in every job, so the
real API refused none; which role claude's own messages arrived in is
not visible, and the fake's strict arm (T7, T8, T9) shows the results
hold in either. For the scans: the stored transcript and the debug log,
scanned for the token and the system text (absent), and
`markers_in_tool_results` and `markers_loaded` 0.

**The ptrace probe** (ADR-060 D7 item 5). The probe runs once per job,
at the fix job's first Bash command (`probe.sh first`): it attaches
from a child of that command and from a process that double-forked
away from it and was reparented to the exec's PID 1. At scope 1 the probe ran its
`measurement` arm three times with the same seven values: in pass 4
against the real API, and in T11 on the fake API on both
`oci-acceptance` legs (x86_64 and arm64, `real_claude_in_the_pod` ok on
both): `attach_from_command` `EPERM`, `attach_from_reparented` `EPERM`,
`reparented_to` 1, `control_named_tracer` `attached`, `control_unnamed`
`EPERM`. So under scope 1 a command of the agent cannot attach to
claude, whether it runs as claude's descendant or double-forked away and
reparented to the exec's PID 1, the shim; the probe attaches by
`PTRACE_SEIZE`, which passes the same Yama check as `PTRACE_ATTACH`. The
named control shows that Yama honours `PR_SET_PTRACER` in this pod, so
the measurement would see a tracer claude named, and claude had named
none that covers the agent's commands at that point. The unnamed control
shows the refusal is the scope's, and the scope-0 positive control,
where every attach and both controls were `attached`, shows that
neither the seccomp policy, nor Landlock, nor the pod refuses it; of
the live passes only pass 3 recorded it (passes 1 and 2 recorded no
ptrace line, above), and T11 on the dev host recorded it in every
rehearsal. A claude that set itself
non-dumpable would also refuse an attach; the same probe reads
`/proc/<claude>/environ`, which needs the same dumpable check, so that
is not the cause. Scopes 2 and 3 settle the question without claude:
the probe expects all four refused there (arms `admin_only` and
`no_attach`). **Known limit of the measurement:** it is one probe point.
A `PR_SET_PTRACER` call claude made later in a session, after the fix
job's first Bash command, or one naming a pid that is not an ancestor
of the probe (Yama admits the named tracer and its descendants only,
`ptracer_exception_found`), is outside what was measured; so is
behaviour the build would gate on a server-side value it fetched in
another run. Scope 2 closes all of these.

## Consequences

- No port or domain change. The transcript reaches the evidence store
  through `Evidence::put`; the run log names it only after #196. ADR-069
  closes this: every agent result and every `JobFailed` names the
  transcript in the run log.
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
  interacts with claude's shell start is not documented. It was part 2's
  fallback; T5 showed the constant indirection works (D5), so it is not
  built.
- **A per-run layer for the system texts and the workload file** (part
  3's first plan). Refused: it puts playbook text on the runner's disk,
  against `docs/ARCHITECTURE.md` ("keeps them in memory only"), costs one
  prepare per run, and under `CLAUDE_ENV_FILE` the whole workload file
  would still be inlined into one argument (D5, "The total").
- **The workload file itself as a read-only `CLAUDE_ENV_FILE` target**
  (on a layer or not). Refused: the same inlining limit, and the values
  differ per job.
- **Managed settings at `/etc/claude-code/`.** Refused: a layer at an
  absolute path outside the workspace is a `Sandbox` port change; the
  pinned build compiles the `CLAUDE_CODE_MANAGED_SETTINGS_PATH` override
  out (its resolver is an empty stub, read in the binary), and the hidden
  `--managed-settings` flag checks that its source is attested by the
  host. Managed settings inside the image stay the image choice D5
  records.
- **`--restricted`.** Refused: it also confines the file tools and lets
  only a person or a permission handler approve writes to settings, git
  and tool-configuration files; under `dontAsk` that could refuse a
  correct fix to a package manifest or test configuration.
- **`--bare`.** Refused: it does not read the OAuth token.
- **Per-file switches only.** Refused: they cannot cover a loader the
  table lacks, and settings files are reloaded mid-session (documented);
  the read-only layer covers any loader under those directories.
- **Files at `/tmp/cc-socks` and `/tmp/cc-socks-<uid>`, made by a
  writer** (B9). Measured: claude then logs that cross-session messaging
  is off and binds no socket. Refused: a service of the same uid, the
  files' owner in the sticky `/tmp`, can remove them before claude
  starts, and it costs a third writer.
- **`--messaging-socket-path` at a path that cannot be bound** (B9).
  Refused: measured, claude exits 1 when the directory is not mode 0700
  or the bind fails, so it cannot turn the socket off.
- **The shim's Landlock domain without `MAKE_SOCK` beneath `/tmp` for
  the claude exec** (B9). Refused: a `boneli-shim` change, and the agent's
  commands inherit the domain, so they could no longer create Unix
  sockets in `/tmp` either. Not measured.
- **`chmod` or `chattr` on files under `/tmp`.** Refused: the same uid
  can change the mode back, and `chattr +i` needs `CAP_LINUX_IMMUTABLE`.
- **A sealed `memfd` handed in by the shim** for the system text. Kept as
  the option if argv were refused: memory only and not in argv, but a
  `boneli-shim` and `boneli-sys` change and an ADR-050 amendment, and
  whether Landlock lets the reopen through `/proc/self/fd` pass is
  unknown.
- **A file named in the request that the playbook tells the agent to
  source.** Refused: it leans on the playbook and on the model to do it.

## Accept when

The no-model pod tests of part 3a pass in `oci-acceptance` on both
architectures, and their printed lines are read in the CI logs: T5
(`real_claude_runs_on_a_read_only_layer`: ladder step 1, the `EROFS`
paths, the channel's debug lines, the bound and the removed-file case,
`--safe-mode` against none, the system field by flag and by file) and T7
(`real_claude_ignores_planted_user_sources`: every layer plant
`Read-only file system`, no marker in a request), T6's snapshot arms and
T9 (`real_claude_keeps_the_working_directory`: no directory name outside
a tool result, on both fakes, the control's update) and T10
(`real_claude_does_not_compact`: no compaction and no marker, the
control's re-read); the ladder's outcome is
recorded in D5. The live run of part 3b passes and its measurements are
recorded here: the egress hosts next to T5's `CONNECT` hosts, the
refusals, the largest line's value count, the scrub outcome (D3, settled
by T5 without a model; the live run confirms `PGPASSWORD` in a Bash
command), the workload channel's probes (D5: both
planted variables in a Bash command, in the working directory and after
`cd src`, and the claude process's own names exactly the owned names,
the token's and `PATH`) and the instruction-source plants (D5), the role
in which claude's own messages arrive and the number of requests per
turn against the real API (D5, "The fake and the role"), the peak
input tokens of each job against the model's window (D5, B11), together
with the prepare cost part 2 measured (D5).

**Met** (2026-12-08). The part 3a checks passed in `oci-acceptance` on
both architectures before part 3a merged. The live run passed in passes
3 and 4, pass 4 on the committed test ("The live run (part 3b)", D4,
D5). Met directly by the live run against the real API: the egress
hosts (`api.anthropic.com:443` only, where T5 dials none), the refusals,
the largest line's value count, `PGPASSWORD` in a Bash command, the
workload channel's probes in the working directory and after `cd src`,
claude's own environment names, the instruction-source plants, and the
peak input tokens against the window. Met only by stand-ins, because
TLS hides request bodies from the egress: the number of requests per
turn (T5 and T11 on the fake API, one per turn on the same binary) and
the role in which claude's own messages arrive (no role fallback in any
live job's debug log, and the fake's strict arm, on which the results
hold in either role). The prepare cost is part 2's measurement (D5).
