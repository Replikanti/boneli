# Playbooks: the format

A playbook is what one agent job is told: a system text, appended to
Claude Code's own system prompt, and a task, the job's one prompt
(ADR-053). This repository defines the format and the loader only
(`boneli-cli`, ADR-099). Playbook texts are the service and live in the
private repository; none is part of this one, and the example below is
no playbook.

## The directory

`boneli` reads the playbooks from the directory that
`agent.claude_code.playbooks` of its configuration names
([`cli.md`](cli.md)). `boneli check` loads them and logs one
`playbook.loaded` line per playbook with its stage, id and version, or
ends with 2 and names every problem.

Only root or the user `boneli` runs as may be able to change what a job
is told, and the texts are private, so no one else may read them:

- the directory, with its symlinks resolved, is owned by one of the two
  with mode 0700 or 0500, and no directory above it can be changed by
  anyone else (the rules of ADR-024);
- it holds nothing but regular files named `<name>.toml`: no symlink, no
  subdirectory, no other file, editors' backup files included;
- each file is owned by one of the two with mode 0600 or 0400;
- at most 64 files, each of at most 266,238 bytes (two texts of 131,071
  bytes and 4,096 for the rest).

It needs one playbook for each of the four stages of the debugging line,
`triage`, `reproduction`, `root_cause` and `fix`, and may have one for
`environment`, the env builder's job (ADR-072 D11), which this version
loads and checks but does not run. A stage that is missing, or that two
files give, is refused. The file names are free; the stage is a key.

A checkout made under the usual umask has 0755 directories and 0644
files, which every user of the host can read; set the modes first:

```sh
chmod 0700 /etc/boneli/playbooks
chmod 0600 /etc/boneli/playbooks/*.toml
```

## A file

TOML, in the subset of ADR-011, one flat table with exactly these keys:

| Key | Value |
|---|---|
| `format` | `1`, the one version of this format |
| `id` | The playbook's stable name: 1 to 64 bytes of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-` |
| `stage` | `triage`, `reproduction`, `root_cause`, `fix` or `environment`, exactly as written here |
| `agent` | `claude-code`, the one agent this version runs |
| `system` | The system text |
| `task` | The task |

A key that is not in the table is refused, and so is a missing one or a
value of another type. Both texts are held to the rules every job holds
them to (`check_playbook`, ADR-053 D2):

- not blank, also not of zero-width characters only, and without a NUL;
- at most 131,071 bytes each, since each is one argument of claude's
  command line;
- not starting with `-`, which would read as an option;
- without `[playbook ` or `[credential]`, the markers the stored
  transcript uses;
- at least as long as the playbook's own marker,
  `[playbook <id> <version>]`, 35 bytes plus the id: redaction replaces
  a text by its marker, which must never make a line longer.

A TOML literal string (`'''...'''`) holds a text as written, without
escapes; its first newline, right after the opening quotes, is not part
of it.

## The version

A playbook's version is `sha256-` and the first 16 lower-case hex digits
of the SHA-256 of its system text, a NUL and its task: the version the
env builder's playbook directory and the onboarding benchmark name a
playbook by (ADR-078, [`env-builder.md`](env-builder.md)), so a playbook
the benchmark measured has the same version when `boneli` loads it. A
change to a text, white space in it included, is a new version; a
comment, the order of the keys or how a text is quoted is not. The id is
not part of it: the log and the marker give the id next to the version. Nothing is stored but the id and the version:
the texts stay in the memory of the process that loaded them, the log and
`boneli check` name a playbook by id and version, and a stored transcript
holds `[playbook <id> <version>]` where a text was (ADR-053 D3).

## The example

Four files with neutral texts: they show the form, not what a playbook
says. Each block's first line, a comment, names its file.

```toml
# file: triage.toml
format = 1
id = "example-triage"
stage = "triage"
agent = "claude-code"
system = '''
This is the example of the playbook format. It shows where the system text
of the triage job goes.
'''
task = '''
Read the request in /tmp/boneli/request.json and the repository in
/workspace, then answer in the structured form the job asks for.
'''
```

```toml
# file: reproduction.toml
format = 1
id = "example-reproduction"
stage = "reproduction"
agent = "claude-code"
system = '''
This is the example of the playbook format. It shows where the system text
of the reproduction job goes.
'''
task = '''
Read the request in /tmp/boneli/request.json and the repository in
/workspace, then write the test the job asks for.
'''
```

```toml
# file: root_cause.toml
format = 1
id = "example-root-cause"
stage = "root_cause"
agent = "claude-code"
system = '''
This is the example of the playbook format. It shows where the system text
of the root cause job goes.
'''
task = '''
Read the request in /tmp/boneli/request.json and the repository in
/workspace, then answer in the structured form the job asks for.
'''
```

```toml
# file: fix.toml
format = 1
id = "example-fix"
stage = "fix"
agent = "claude-code"
system = '''
This is the example of the playbook format. It shows where the system text
of the fix job goes.
'''
task = '''
Read the request in /tmp/boneli/request.json and the repository in
/workspace, then change the repository as the job asks.
'''
```
