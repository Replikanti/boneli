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

Whoever can change a playbook decides what a job is told, and the texts
are private, so the directory and every file in it follow one of two
layouts, and no directory above it can be changed by anyone else (the
rules of ADR-024):

- **owned by the runner**: owned by the user `boneli` runs as, the
  directory with mode 0700 or 0500, each file 0600 or 0400; `boneli`
  can rewrite its own instructions;
- **owned by root, read through a group**: owned by root, with a group
  `boneli`'s process is a member of (its primary group or a
  supplementary one), the directory with mode 0750 or 0550, each file
  0640 or 0440; `boneli` only reads them, and only root changes them as
  long as the conditions below hold.

Others never get a bit, and a file has its directory's layout. Any
other owner, group or mode is refused before `boneli` tries to open the
entry, with the rule it breaks (ADR-099 D4). Besides:

- the directory holds nothing but regular files named `<name>.toml`: no
  symlink, no subdirectory, no other file, editors' backup files
  included;
- at most 64 files, each of at most 266,238 bytes (two texts of 131,071
  bytes and 4,096 for the rest).

It needs one playbook for each of the four stages of the debugging line,
`triage`, `reproduction`, `root_cause` and `fix`, and may have one for
`environment`, the env builder's job (ADR-072 D11), which `boneli
onboard` runs and needs for an agent's build (ADR-112 D4). A stage that is missing, or that two
files give, is refused. The file names are free; the stage is a key.

A checkout made under the usual umask has 0755 directories and 0644
files, which every user of the host can read; set the owner and the
modes first. Owned by root and read through the group `boneli` (the
runner's user a member of it), so the runner cannot write them:

```sh
chown -R root:boneli /etc/boneli/playbooks
chmod 0750 /etc/boneli/playbooks
chmod 0640 /etc/boneli/playbooks/*.toml
```

Keep such a directory below root-owned ancestors only, as
`/etc/boneli` is, and set no ACL on it or its files (`getfacl` shows
none beyond the owner, group and other lines). Both are checked
(ADR-106, D9): for a root-owned directory every directory above it,
every component of its configured path and every symlink on the way,
with each entry its target passes through, must be root's, and every
one that is not a symlink writable by neither group nor others, the
sticky bit no exception; otherwise a directory below one the runner's
user owns, or reached through a symlink that user owns, could be
renamed away and replaced by the runner with a tree of its own, which
would then load as runner-owned. A playbook directory or file that
carries an ACL (`system.posix_acl_access` or
`system.posix_acl_default`, or a network file system's
`system.nfs4_acl` or `system.cifs_acl`) is refused in either layout,
since an ACL can let another user read the texts behind modes 0750 and
0640, and so is one on a network, FUSE, cluster or stacking file system
or a hypervisor's shared folder (the 28 types of
`boneli_sys::fs::NOT_LOCAL_FILE_SYSTEMS`, among them NFS, SMB/CIFS,
FUSE, 9p, Ceph, OrangeFS, GFS2, vboxsf, overlayfs, eCryptfs and
shiftfs), whose server, daemon or lower file system decides who reads it
whatever the mode bits say: keep the playbooks on a local file system.
The type is told by `fstatfs` and by the name the mount has in
`/proc/self/mountinfo`, since shiftfs can show the type of the file system
below it (ADR-110 D8). The first entry that breaks a rule is named.

Or owned by the runner's user, here `boneli`, which may then edit them:

```sh
chown -R boneli:boneli /var/lib/boneli/playbooks
chmod 0700 /var/lib/boneli/playbooks
chmod 0600 /var/lib/boneli/playbooks/*.toml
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
not part of it: the log and the marker give the id next to the
version. Nothing is stored but the id and the version: the texts stay in
the memory of the process that loaded them, the log and `boneli check`
name a playbook by id and version, and a stored transcript holds
`[playbook <id> <version>]` where a text was (ADR-053 D3).

## What the adapter tells a job itself

The root cause job answers with citations, and the Claude Code adapter
states the rule for them in the schema of that answer, so a playbook need
not repeat it:

- A citation names a file as it is at the base commit and quotes it as it
  is there, and there is at least one.
- It is never the reproduction test. The job sees that test in its
  workspace, and `test_paths` in the request names it, but it is not at the
  base commit. A playbook must not ask for a citation of the test.

An answer that cites the test, or nothing, is handed back to the agent in
the same session. That costs a turn of the job, and after 5 refused answers
the job fails. Any other citation that is not on the base, a wrong quote
included, is not handed back: it fails the citation gate, and the run ends
there (ADR-128).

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
