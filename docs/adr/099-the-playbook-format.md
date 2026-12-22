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
  directory of `system.md` and `task.md`, a test input of its own, each
  file under the token file's rules (owned by the test's user, mode 0600
  or 0400); no command runs that job yet (#339).
- A playbook already has a version: `sha256-` and the first 16 hex
  digits of the SHA-256 of its system text, a NUL and its task (ADR-072,
  the live test's playbook; `docs/env-builder.md`). The onboarding
  benchmark freezes that version in its run file and its list and
  refuses a row whose playbook has another (ADR-078, D3 and the run
  file's `playbook_version`; `PlaybookMismatch`).
- The playbook is the agent's one instruction source (ADR-053): whoever
  can change it decides what the agent does in a pod that holds the
  subscription token.

## Decision

### D1. One TOML file per playbook, in one directory, read in Rust

`agent.claude_code.playbooks` of the configuration file names a directory.
Each playbook is one file `<name>.toml` in it, holding its id, its stage,
its agent and both texts; the file name is free. The loader is
`boneli_cli::playbooks`, read through `boneli-toml` (#11's criterion). Why
one file per playbook: the operator edits and reviews one playbook at a
time in the private repository, the id and the stage sit next to the
texts they name, and a change to one stage gives no other stage a new
version.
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

### D3. The version is ADR-078's: the two texts, not the file

`sha256-` and the first 16 lower-case hex digits of the SHA-256 of the
system text, a NUL and the task, 23 characters: the version ADR-072's
live test gives its playbook and ADR-078's benchmark freezes in its run
file and list. One function computes it,
`boneli_agent_claude_code::playbook_version`, which the loader and the
benchmark's playbook directory both call; a test on each side pins the
same texts to the same version (`cli_version_is_the_benchmarks`,
`row_takes_the_version_the_cli_loads`).

Why the texts and not the file's bytes: the texts are what a job is
told, so two files that tell it the same thing are one version whichever
way they quote it, and a playbook the benchmark measured from its
directory and the same playbook loaded by the CLI carry one version, so
a run's records and the benchmark's rows can be joined by it. A hash of
the file would give a comment or the order of the keys a new version,
and the benchmark would refuse the CLI's playbook as another one. The
NUL keeps a byte moved from the end of one text to the start of the
other from leaving the version unchanged (no text holds a NUL,
`check_playbook`). Why 64 bits and not the whole digest: the marker
`[playbook <id> <version>]` holds the version, every text must be at
least as long as its marker (ADR-053 D2), and 64 bits tell an
operator's versions apart; nothing relies on the version for integrity,
which D4's file rules keep. With a 1-byte id the marker is 36 bytes
(10 + 1 + 1 + 23 + 1).

### D4. Who may write them, and who may read them

The directory, with its symlinks resolved, and every file in it follow
one of exactly two layouts, both by owner and mode, and no directory
above it can be changed by anyone else (ADR-024's ancestor rule):

- **(a) Owned by the runner:** owned by the user `boneli` runs as
  (its effective uid), the directory mode 0700 or 0500, each file 0600
  or 0400.
- **(b) Owned by root, read through a group:** owned by uid 0, with a
  group the process is a member of (its effective gid or a
  supplementary group), the directory mode 0750 or 0550, each file 0640
  or 0440.

Modes are exact, and a file takes its directory's layout. Any other
owner, a root-owned entry whose group is not one of the process's, any
other mode and a file of the other layout are refused by name with the
rule they break. The directory is looked at with `lstat` before it is
opened and each file before it is opened, so a layout the process could
not read is refused by the rule and never reaches an open that would
answer a bare `EACCES`. A runner that is root itself has layout (a),
since its uid is 0. The directory holds nothing but regular files named
`<name>.toml` (a name of at least one byte before the suffix): no
symlink, no subdirectory, no FIFO, socket or device, no other file.
Each file is opened where it was looked at (`lstat` and `fstat` agree).
A refusal of the directory starts with "the playbook directory" and
names the directory above it that breaks the ancestor rule, if one
does.

Why the owner and the ancestor rule: the playbook is the agent's
instruction source (Context), so anyone who could change a file, or add
one, would decide what the agent does. A symlink in the directory could
lead to a file under other rules; an unexpected entry is a mistake, and
refusing it names it instead of guessing what was meant.

Why two layouts: in (a) the runner may rewrite its own instructions,
which suits a runner that is its operator. In (b) the files and the
directory are root's: the runner reads them through the group and
cannot write them, so the aim is that a process running as the
runner's user (the runner itself, if it were taken over) cannot
rewrite what the agent is told. Without (b) a runner under a user of
its own could read no root-owned directory at all, and the only layout
left would give it the pen. Every other layout either lets someone
other than root or the runner write, or lets the process not read what
it is meant to, which would fail later and less clearly.

Two gaps keep (b) from that aim in this PR; both are open and closed in
part 5 of #32 (`boneli run`, the first command that uses the
playbooks), not here:

1. **A path the runner can change.** The ancestor rule refuses an
   ancestor others can change, but the runner's own user may own one.
   A (b) directory below an ancestor the runner owns, or reached
   through a symlink the runner owns, can be renamed away by the runner
   and replaced with a tree of its own at 0700/0600, which then loads
   as (a). Part 5 requires, for (b), every ancestor and every component
   of the configured path, symlinks included, to be owned by root and
   writable by neither group nor others.
2. **An access control list.** A POSIX ACL with named entries keeps
   the mode bits at 0750/0640 (the group bits then show the ACL mask)
   while another uid or group reads, or even writes, the texts; the
   modes alone do not see it. Part 5 refuses any playbook directory or
   file that carries an extended ACL (the `system.posix_acl_access` or
   `system.posix_acl_default` attribute).

Until then an operator keeps a (b) directory below root-owned
ancestors only (for example `/etc/boneli/playbooks`) and sets no ACL on
it or its files (`docs/playbooks.md`). Both gaps are closed by ADR-106,
D9.

Why the modes: playbook texts are private (they are the service and
belong to the private repository), so no one outside the owner and, in
(b), the group may read a file or list the directory; others always get
nothing. This is the rule the token file and the env builder's playbook
files already follow (`open_private`: 0600 or 0400), widened by the
group's read in (b) and nothing more: no write bit for anyone but the
owner, no group write on a file. Exact modes, as there: an execute,
set-id or sticky bit on a file has no use, and a set-group-id directory
would hand its group to every file made in it. 0400, 0440, 0500 and
0550 are the read-only forms for a checkout no one edits in place. A
file or directory others could read is refused, not read and warned
about: `boneli check` is where the operator finds it, before any run
uses it.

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
and checks it and runs nothing with it (the job's command is #339; since
ADR-112 D4, `boneli onboard` runs it).

### D7. Only the id and the version leave memory

The loaded playbooks live in the process. `Debug` of every type shows id
and version only (as `Playbook`'s does); the log line `playbook.loaded`
has the stage, the id and the version; every refusal names the file and
the rule, never a text; a TOML error gives its kind and position only.
An unknown key is named by at most its first 16 bytes and its length
(`"<prefix>"... (<n> bytes)`): a key is the one place where a malformed
file can put text the loader echoes, and 16 bytes name an ordinary key
such as `model` or `max_turns` in full. A file name is shown with its
bytes escaped (`\xHH` for a byte that is not UTF-8, a backslash
doubled). The transcript holds the marker (ADR-053 D3).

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
  group-writable or readable by others, stops `check` and every run
  until it is gone or fixed; the error names it. A checkout of the
  private repository under the usual umask (0644 files, 0755
  directories) is refused until the operator runs `chmod` (and, for
  layout (b), `chown`); the examples in `docs/cli.md` and
  `docs/playbooks.md` say so.
- An operator who wants the runner unable to change its own
  instructions installs the playbooks as root with a group of the
  runner's (layout (b)), below root-owned ancestors and without ACLs;
  the runner's user then needs that group. Until part 5 of #32 the
  loader does not enforce those two conditions (D4, the two gaps).
- A comment, the order of the keys or the quoting of a text is no new
  version; a change of a text, white space in it included, is. The id
  and the stage are not part of the version, so two files with the same
  texts under different ids have one version; the marker and the log
  line carry the id next to it.
- The CLI's playbooks and the benchmark's playbook directory share one
  version, so a playbook the benchmark measured is recognised when the
  CLI loads it.
- The env builder's live test keeps its own `system.md` and `task.md`
  input; a command that runs the environment job (#339) reads this format.
- Nothing about the texts is checked beyond `check_playbook`: what a
  playbook says is the private repository's matter.

## Alternatives considered

- **A directory per stage with `system.md` and `task.md`**, as the env
  builder's live test reads. The version would be the same (D3 hashes
  the two texts either way), but the id and the stage would need a third
  file or the directory name, and a stage's playbook would be three
  entries to check and keep in step instead of one. Lost to one file.
- **Runner-owned layouts only.** A runner under a user of its own could
  then read no root-owned directory and would get a bare `EACCES`, and
  the only layout left lets it rewrite the agent's instructions. Lost to
  the two layouts of D4.
- **One file for all stages.** Every change would give every stage a new
  version, and the transcripts of unchanged stages would look changed.
- **The SHA-256 of the file's bytes**, 64 hex characters. Needs no
  concatenation of its own, but gives a comment or a reordering a new
  version, and is not the version ADR-078's benchmark freezes, so one
  playbook would carry two versions, one per reader, and the benchmark
  could not recognise the CLI's. Lost to the version that already
  exists.
- **Owner and writer rules only**, as the configuration file has. The
  configuration file holds no secret; a playbook text is private, and a
  0644 file under the usual umask would let every user of the host read
  it.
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

## Record

- Review run 3 of the PR (2026-12-18): layout (b) is not yet out of the
  runner's reach when the runner owns an ancestor or a symlink on the
  path (rename and replace with an (a) tree), or when a POSIX ACL with
  named entries grants access behind 0750/0640. Neither breaks normal
  operation; both are stated as open in D4 and closed in part 5 of #32
  (root-owned path components for (b), extended ACLs refused). This PR
  changes the documents only.
