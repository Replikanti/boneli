# ADR-099: The playbook format

- Status: accepted (2026-12-18, with the fourth PR of #32, which closes
  #11: the format, the loader and its tests; nothing in it waits for a
  measurement)
- Date: 2026-12-18

#32, part 4 of 7, and #11. A playbook is what one agent job is told, a
system text and a task (ADR-053). This ADR decides how an operator gives
the playbooks to `boneli`: one directory, one TOML file per playbook,
who may write them, what a file holds, how a playbook is versioned and
what of it ever leaves the process's memory. The texts themselves stay
in the private repository; this repository holds the format, the loader
and a neutral example (`docs/playbooks.md`).

## Context

- `boneli-agent-claude-code` takes a `Playbook` (id, version, system text,
  task) per job and checks it with `check_playbook`: names of
  `[A-Za-z0-9._-]{1,64}`, texts that are not blank, hold no NUL and no
  redaction marker, are at most `MAX_TASK_BYTES` (131,071) bytes, do not
  start with `-` and are not shorter than their own marker
  `[playbook <id> <version>]` (ADR-053 D2). A stored transcript holds the
  marker where a text was (ADR-053 D3). Where the playbook comes from was
  left to #11 and #32.
- #11 asks for a stable id, a version that is the hash of the content, a
  stage and an agent role, loaded by the CLI from a local directory, kept
  in memory only, and parsed by our own TOML subset parser (ADR-011).
- The env builder's environment job takes one playbook too
  (`BuilderConfig::playbook`, ADR-072 D11). Its live test reads it from a
  directory of `system.md` and `task.md`, a test input of its own; no
  command runs that job yet (#339).
- The playbook is the agent's one instruction source (ADR-053): whoever
  can change it decides what the agent does in a pod that holds the
  subscription token.

## Decision

### D1. One TOML file per playbook, in one directory, read in Rust

`agent.claude_code.playbooks` of the configuration file names a directory.
Each playbook is one file `<name>.toml` in it, holding its id, its stage,
its agent and both texts; the file name is free. The loader is
`boneli_cli::playbooks`, read through `boneli-toml` (#11's criterion). Why
one file per playbook: the version is the hash of one byte string, the
operator edits and reviews one playbook at a time in the private
repository, and a change to one stage gives no other stage a new version.
Why Rust and in `boneli-cli`: the CLI is the one reader today and a Rust
crate; the rules reuse the configuration file's reader of ADR-093 D4.
`boneli-runner` (#33) takes the playbooks from the control plane, not
from a directory (ARCHITECTURE, "Prompts and playbooks"); should it need
this reader, it moves into a support crate then, as ADR-093 D4 says of
the configuration reader.

### D2. The keys, each exact

One flat table with exactly `format`, `id`, `stage`, `agent`, `system` and
`task`; a missing key, another key or a value of another type is refused,
naming the key and the file.

- `format = 1`. A later format changes the number, so a file written for
  it is refused by name instead of being read under other rules.
- `agent = "claude-code"`, the agent role #11 asks for. It is the only
  agent; another one gets its own value and is never read under Claude
  Code's rules.
- `stage`: `triage`, `reproduction`, `root_cause`, `fix` or `environment`,
  exactly, no case folding or white space. The first four are the jobs of
  the `Agent` port, one each for the domain's run stages `Triage`,
  `Reproduce`, `RootCause` and `Fix`; `environment` is the env builder's
  job, which has no run stage.
- `id`, `system`, `task`: strings; then `check_playbook` for the stage's
  job, so a playbook the adapter would refuse at its first job is refused
  at load.

### D3. The version is the SHA-256 of the file's bytes

64 lower-case hex characters, the most `Playbook::version` takes. Any
change, a comment or white space included, is a new version: the bytes
are what the operator versions and reviews, and no canonical form has to
be defined or kept stable. Two files with the same texts and different
ids or stages get different versions, which is right, since they are
different playbooks.

### D4. Who may write them: the rules of the configuration file

The directory, with its symlinks resolved, is owned by root or the user
`boneli` runs as and not writable by group or others, also when it is
sticky; no directory above it can be changed by anyone else (ADR-024's
ancestor rule). It holds nothing but regular files named `<name>.toml`
(a name of at least one byte before the suffix): no symlink, no
subdirectory, no FIFO, socket or device, no other file. Each file is
owned by one of the two, not writable by group or others, and opened
where it was looked at (`lstat` and `fstat` agree). Why: the playbook is
the agent's instruction source (Context), so anyone who could change a
file, or add one, would decide what the agent does. A symlink in the
directory could lead to a file under other rules; an unexpected entry is
a mistake, and refusing it names it instead of guessing what was meant.

### D5. The bounds

- At most 64 files. Five are the most a directory needs; 64 leaves room
  only for mistakes and bounds one load at 64 × 266,238 bytes, about 17 MB.
  The 65th entry ends the listing before any file is read.
- At most 266,238 bytes per file: two texts of 131,071 bytes, each the
  most one argument of claude's command line carries (ADR-053), plus
  4,096 bytes for the keys, the quotes and the escapes of a few
  characters. A file at the bound loads, one byte more is refused before
  it is parsed; a text over 131,071 bytes is `check_playbook`'s refusal.
- Nesting depth 2: the file is one flat table; an array or a table in it
  is named as the wrong type, anything deeper is no TOML this format
  reads.

### D6. The stages a directory must have

One playbook for each of `triage`, `reproduction`, `root_cause` and `fix`;
`environment` at most once. A missing stage, or one two files give, is
refused, naming the stage and the files. The environment job's playbook
takes the same format so that it needs no second one; this version loads
and checks it and runs nothing with it (the job's command is #339).

### D7. Only the id and the version leave memory

The loaded playbooks live in the process. `Debug` of every type shows id
and version only (as `Playbook`'s does); the log line `playbook.loaded`
has the stage, the id and the version; every refusal names the file and
the rule, never a text; a TOML error gives its kind and position only.
The transcript holds the marker (ADR-053 D3).

### D8. When they are loaded

`boneli check` loads the playbooks when the configuration has
`[agent.claude_code]`, before it touches the store, `work` or the host,
and ends with 2 when they are refused, one `playbooks.error` line per
problem, so the operator's check before a run also covers what the run
will read. `boneli run` (part 5) loads them the same way before its
first pod. The key `agent.claude_code.playbooks` is required in that
table; the table itself is optional in this version, and part 5 adds the
rest of its keys.

## Consequences

- An operator keeps the playbooks as files in a private directory and
  sees each playbook's version in `boneli check`'s log.
- An editor's backup file in the directory, or a playbook made
  group-writable, stops `check` and every run until it is gone; the error
  names it.
- A white-space change is a new version, so two runs with playbooks that
  differ only in formatting are recorded as different playbooks.
- The env builder's live test keeps its own `system.md` and `task.md`
  input; a command that runs the environment job (#339) reads this format.
- Nothing about the texts is checked beyond `check_playbook`: what a
  playbook says is the private repository's matter.

## Alternatives considered

- **A directory per stage with `system.md` and `task.md`**, as the env
  builder's live test reads. The id and the stage would need a third file
  or the directory name, and the version would be a hash over several
  files, which needs its own canonical form. Lost to one file.
- **One file for all stages.** Every change would give every stage a new
  version, and the transcripts of unchanged stages would look changed.
- **A hash of the two texts only.** Needs a defined concatenation, and
  says nothing a hash of the file does not.
- **Following symlinks in the directory**, as a checkout of the private
  repository might use. A link leads to a file whose own owner and
  directory rules the loader would then have to check; the directory may
  itself be a symlink, which is resolved and checked as a whole.
- **JSON or a format of our own.** #11 asks for TOML, `boneli-toml`
  exists, and TOML's literal strings carry a text as written.

## Accept when

Accepted with the PR: the format, the loader and the example are tested
in every `cargo test`, and no part of the decision rests on a
measurement.
