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
- **The writer.** `/bin/sh -c 'umask 077; mkdir -p /tmp/boneli/home
  /tmp/boneli/config; printf %s "$C" >> "$1"' sh <file>`, the text in the
  one environment variable `C`, and the constant `PATH=/usr/bin:/bin` so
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

### D4. Egress

- `HTTPS_PROXY` = `HTTP_PROXY` = `http://127.0.0.1:<port>`; the shim runs
  as `<shim> --forward egress=<port> -- <claude> …` (ADR-050, D1 and D6)
  and relays to the broker `egress`, where `boneli-egress --allow
  api.anthropic.com:443` runs (ADR-006). TLS runs end to end inside the
  CONNECT tunnel. `CLAUDE_CODE_CERT_STORE=bundled` pins trust to the
  Mozilla set inside the pinned binary. `NO_PROXY=127.0.0.1,localhost,::1`.
- **Proxy port:** 61,000..=65,535, above the kernel's default ephemeral
  range 32,768..=60,999, so no outgoing connection in the pod takes it
  first; default 61,000. That the range is per network namespace is an
  assumption the pod tests of part 2 check.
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
  mounts (ADR-042, D5), so the binary never enters a diff. Part 2 measures
  the runner's peak memory and the wall time of this step on a file of the
  real size (402,325,736 bytes for 2.1.332 `linux-x64`) and records them
  here.
- **State,** all on the pod's `/tmp` tmpfs: `HOME=/tmp/boneli/home`,
  `CLAUDE_CONFIG_DIR=/tmp/boneli/config`, `CLAUDE_CODE_TMPDIR=/tmp`,
  `TMPDIR=/tmp`, `--no-session-persistence`,
  `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1`,
  `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1`.
- **Permissions:** `--permission-mode dontAsk` with `--tools` and
  `--allowedTools` the same list. `bypassPermissions` is refused as root.
- **Environment ownership.** The base environment comes in as
  `base_environment` and is refused when it names a variable the adapter
  sets, starts `ANTHROPIC_` or `CLAUDE_`, or is a proxy variable
  (`http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`), each in any
  ASCII case; when it is in one of the runtime families: names starting
  `LD_`, `BUN_`, `NODE_` or `SSL_CERT_`, names containing `_CA_`, and
  `GLIBC_TUNABLES`, `BASH_ENV` and `ENV`, in any ASCII case; when a name
  is outside `[A-Za-z_][A-Za-z0-9_]*` or given twice; or when a value
  holds a NUL. The error names the variable, never a value.
  - **Who supplies the entries.** The adapter itself never derives an
    environment entry from the repository or from model output. The base
    environment is whatever the composition root passes: the image's
    environment and the operator's environment definition. The image
    reference can be one an agent chose or one copied from the
    repository under work, which ADR-032 classes as `Agent`, so the base
    environment can be influenced by the repository.
  - **What the rule refuses.** Exactly the families and names listed
    above; every other name passes, including names that do affect the
    claude process. Measured, with no model call and a scratch `HOME`:
    `BUN_OPTIONS=--preload <file>` runs the file inside the claude
    process before the CLI parses its arguments, so it could edit
    `process.env` and `process.argv` (review run 1 of part 1, the 2.1.335
    binary with `--version`); `MIMALLOC_VERBOSE=1` visibly changes the
    `--help` output of 2.1.335, so the bundled allocator reads
    `MIMALLOC_*`, and no `MIMALLOC_` option was found that undoes a
    switch (review run 2). Reasoned only, and passing the rule: `SHELL`
    with `ZDOTDIR` (zsh start files when claude snapshots its shell),
    `GIT_CONFIG_PARAMETERS` and `XDG_CONFIG_HOME` (git configuration of
    claude's own git commands). The listed families are reasoned too:
    `LD_*` and `GLIBC_TUNABLES` steer the dynamic loader and the C
    library, `NODE_TLS_REJECT_UNAUTHORIZED` turns off certificate checks
    and `NODE_EXTRA_CA_CERTS` adds a trusted authority, `SSL_CERT_*` and
    `*_CA_*` name trust stores, and `BASH_ENV` and `ENV` are read by the
    shells claude's Bash tool starts.
  - **Why that limit adds nothing to the MVP exception.** The sealed
    layer carries only the claude binary, and it is dynamically linked
    (interpreter `/lib64/ld-linux-x86-64.so.2` on x86_64). The image
    supplies the dynamic loader and the C library that run inside the
    claude process, so a hostile image runs code there without any
    environment variable, and code of the same uid can read the token
    (D3's known limit). No rule on environment names can be more than a
    guard against accidents.
  - **Known limit, open until part 2.** Part 2 either replaces the rule
    by an allowlist for the claude process, with a separate channel for
    workload variables, or records here why the denylist stays. The
    decision is taken before part 2 starts; part 1 does not pre-empt it.
  - **For the composition root (#32), under the rule as it stands:** a
    variable of the image such as `NODE_VERSION`, or one a workload needs
    such as `NODE_ENV`, cannot go through the agent's base environment.
    Workload-only variables go into the commands the agent runs or into
    the services' own environments.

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
`boneli-memory`.

**Items of part 1 that only part 2 calls.** Each such item carries its
own `#[cfg_attr(not(test), expect(dead_code, ...))]`, one per item, not
one per module. When part 2 calls an item, its expectation is no longer
met, `unfulfilled_lint_expectations` fires, and the `-D warnings` build
fails, so every attribute is removed by the PR that uses its item. An
item only tests use is `#[cfg(test)]` instead, so no expectation hides
code that stays unused.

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
  scan matches the whole token. #20's gateway mode closes both, since the
  pod then holds no real credential.
- A new Claude Code version can change stream-json or flags; the pin and
  the strict reader turn that into a failing job, and a bump is a PR that
  reruns the live test.
- The runner holds about 2 × 402 MB once per start while it prepares the
  binary layer (the file and its encoded workspace; computed, part 2
  measures it), and the sealed layer takes 402 MB on disk.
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

## Accept when

The live run of part 3 passes and its measurements are recorded here: the
egress hosts, the refusals, the largest line's value count, the scrub
outcome (D3) and the instruction-source plants (D5), together with the
prepare cost part 2 measures (D5).
