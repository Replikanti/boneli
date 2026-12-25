# The command line: operator guide

`boneli` runs Boneli by hand on one host (`boneli-cli`, ADR-093). This
version has six commands: `check`, which shows whether a configuration
and a host can carry a run, `run`, the M0 run of the agent's triage job on
a replica (ADR-106), `debug`, one ticket end to end on a replica, ending
in a pull request or in triage questions (ADR-114), `onboard`, which
builds a repository's replica configuration (ADR-112), `case build`,
which builds a set of benchmark cases, `bench`, which runs a round of the
benchmark over them (ADR-119), and `trust
refresh`, which keeps the trusted roots of image signatures current
(ADR-095). The reasons behind the rules are in
`docs/adr/093-boneli-cli-and-its-configuration.md`,
`docs/adr/106-the-m0-run.md`, `docs/adr/114-the-debug-command.md`,
`docs/adr/112-the-onboarding-command.md`,
`docs/adr/119-the-case-build-command.md`,
`docs/adr/095-the-trust-refresh-command.md` and
`docs/adr/110-image-policy-configuration.md`.

## Commands

```
boneli check --config <file>
boneli run --config <file> --replica <file> --ticket <file>
boneli debug --config <file> --replica <file> --ticket <file> --base <sha>
             [--previous <run>] [--dry-run]
boneli onboard --config <file> --repository <url> --commit <sha> [--replica <file>]
boneli case build --config <file> --cases <dir> --out <dir> [--case <id>]
boneli bench --config <file> --cases <dir> --round <file> --out <dir> [--dry-run]
boneli trust refresh --config <file> [--root sigstore|github]
boneli --help
```

`check` reads the configuration, checks the root of the run store and the
egress program, removes what dead processes left in `work`, opens the image
store under the image policy, whose public keys and trusted roots it
reads, and builds the selected sandbox adapter, which checks the shim and
the host. It pulls nothing and starts no pod. Where the file configures
them, it loads the playbooks first and logs each one's stage, id and
version, never a text ([`playbooks.md`](playbooks.md), ADR-099). Where
the file has `[forge.github]`, it then reads the GitHub App's key under
the rules of `forge.github.key_file` and parses it, and asks GitHub for
nothing, so a key the debug run would refuse ends `check` with 2 and a
`config.error` naming the key (ADR-114 D1).

It does not open the run store, which one process has at a time, so it can
run while a run is under way. It holds `store.root` to the rules a run
opens it under: a directory of the user `boneli` runs as, without any
permission for group or others, below directories nobody else can change,
which that user can read and write; a missing one passes when a run may
make it there, so the deepest directory above it that exists must let the
user write. A file system mounted read-only is refused too. It does not say
whether the disk has room, or whether what lies in the store can be read
and written.

It is stricter than a run in one case: a store that is there, has been
used, and whose root was set to mode 0500 later. A run still opens it,
since its lock file and its folders `runs/`, `builds/` and `evidence/`
are there already and keep their own modes, but `check` refuses a root
this user cannot write in and ends with 2. That is the safe side: `check`
may refuse a root a run opens, never pass one a run refuses. Give the
root back its mode 0700.

`run` is described in [The run](#the-run) below, `debug` in
[The debug run](#the-debug-run), `onboard` in [The
onboarding](#the-onboarding). `case build` is in
[`cases.md`](cases.md), "Building a case set": it needs `[store]`,
`[images]`, `[sandbox]` and `[egress]` alone, calls no model and touches
no forge. `bench` is in [`bench.md`](bench.md), "Running a round": it needs
the same tables and `[agent.claude_code]` for a round that pays, and
touches no forge either.

`trust refresh` refreshes `trusted_root.json` of each root `[trust]`
configures, below; it needs no cgroup of its own and builds no sandbox.

A value is the argument after its flag, exactly as given; `--config=<file>`
is refused, and so is a flag given twice. `--dry-run`, of `debug` and
`bench`, is the one switch: it takes no value (ADR-114 D8).

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | a check or a run did not hold: a root that `trust refresh` did not refresh, a stage of `run` that failed or a cleanup after it; a `debug` run that did not deliver or ask questions, failed a stage or a cleanup, or whose summary was not stored; a build of `onboard` that did not end `Ready` with its record stored and nothing left; a case of `case build` that is not built, a private report that was not stored or something left behind; a round of `bench` that did not start or is no measurement (`bench.md`) |
| 2 | the command line, the configuration, a file of `run` or `debug`, the forge's repository rule, the App key, `--previous`, a directory or the id of `case build`, a directory or the round file of `bench` or the host was refused, or for `debug` an adapter did not open or the forge's branch does not contain `--base` or GitHub could not be asked (a 5xx, a rate limit, a failed connection during the comparison): nothing was run, and `debug` stored no summary |

## Starting it

The Linux adapter makes the pods' parent out of the program's own cgroup,
so `boneli` must be alone in a delegated one. From a terminal, whose cgroup
holds the whole session, start it in a scope of its own:

```sh
systemd-run --user --scope -q -p Delegate=yes boneli check --config /etc/boneli/boneli.toml
```

Started next to another process it ends with 2 and says so, before it
moves anything. What else the host needs is in
[`sandbox-linux.md`](sandbox-linux.md).

## The configuration file

TOML, in the subset of ADR-011, of at most 1 MiB. It chooses the sandbox
and can switch host checks off, so only root or the user `boneli` runs as
may be able to change it:

- it is a regular file itself, not a symlink, owned by one of the two and
  not writable by group or others;
- no directory above it, with symlinks resolved, can be changed by anyone
  else (the rules of ADR-024).

A key this version does not know is an error, as is a value of the wrong
type; every problem of the file is reported at once. A path is absolute,
has no `.` or `..` component and no component longer than 255 bytes, which
no Linux file system can make or open; `~` and variables are not expanded.

`work`, `store.root`, `images.root` and `trust.base` are four directories
apart: no two are the same, and none lies inside another, also through a
symlink or a bind mount, a bind of a directory inside another included,
and also as two spellings of one directory on a case-folding file system.
The two trust directories, `<trust.base>/sigstore` and
`<trust.base>/github`, each one's `tuf/` and its `lock` are held apart
from `work` and the stores the same way, so a symlink or a bind mount
there cannot lead into them: a refresh removes `.tmp-` files from its
`tuf/`, as a store names its own.
Each is locked and cleaned up by name on its own: a store in `work` could
be removed as a dead process's directory, one at `work` would hold the
lock every start needs, and a trust directory's remedy removes its `tuf/`.
One directory above all four, as in the example, is fine. Besides the
resolved paths, `boneli` compares where each directory lies in its file
system, from its mount's line in `/proc/self/mountinfo`, so a second path
that a bind mount gives a directory does not hide it; a directory whose
mount has no such line, or one `boneli` cannot read, is refused. A line
it cannot read on another mount, such as a network namespace file that
`ip netns add` or a container runtime binds, does not matter. What it cannot see through is a file
system that shows another one's files under a device of its own: an
overlay's merged view of its upper directory, FUSE, or two network mounts
of one export. Do not give `boneli` one directory through two such views.

```toml
work = "/var/lib/boneli/work"

[store]
root = "/var/lib/boneli/store"

[images]
root = "/var/lib/boneli/images"

[sandbox]
adapter = "linux"

[sandbox.linux]
shim = "/usr/lib/boneli/boneli-shim"

[tls]
classical_hosts = []

[egress]
binary = "/usr/lib/boneli/boneli-egress"

[trust]
base = "/var/lib/boneli/trust"

[trust.sigstore]
initial_root = "/etc/boneli/sigstore-16.root.json"
pin = "27aea7e372aa7864065174f0661784fcf8b0e28b1dbfebeada31a0f1fb19167f"

[trust.github]
initial_root = "/etc/boneli/github-3.root.json"
pin = "98cba97be9075bc98b2322de3de85fbd1b70ec7392991dfd2f53d215bede1a8d"

[agent.claude_code]
# Owned by root, read through a group of the runner's, so it cannot
# write them: chown -R root:boneli, the directory chmod 0750 (or 0550),
# each file chmod 0640 (or 0440); below root-owned directories only and
# with no ACL (playbooks.md). Owned by the runner's user instead:
# 0700 (or 0500) and 0600 (or 0400).
playbooks = "/etc/boneli/playbooks"
# The pinned build of docs/agent-claude-code.md; the token file of its
# "The token file", mode 0600 or 0400, owned by the runner's user.
binary = "/usr/lib/boneli/claude"
token_file = "/run/user/1000/boneli/token"
model = "haiku"
max_turns = 30
max_job_cost_micro_usd = 250000

[agent.claude_code.limits.triage]
wall_ms = 600000
output_bytes = 16777216

[agent.claude_code.limits.reproduction]
wall_ms = 1800000
output_bytes = 16777216

[agent.claude_code.limits.root_cause]
wall_ms = 1800000
output_bytes = 16777216

[agent.claude_code.limits.fix]
wall_ms = 1800000
output_bytes = 16777216

[replica]
user = 999
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `work` | path | required | The private directory every process makes its own directory in. At most 73 bytes with its symlinks resolved, and without `,`, `:` and `\`. On a disk, not a tmpfs: sealed dependency layers lie there |
| `store.root` | path | required | The run log and evidence store (ADR-012) |
| `images.root` | path | required | The image store (ADR-009) |
| `images.cache_budget` | bytes | 21488017408 | What a trim keeps the image store at or under (ADR-025) |
| `images.registries` | array of tables | Docker Hub | Every registry an image may come from. This key, `images.default_registry` and `images.signatures` are in [The image policy](#the-image-policy) |
| `sandbox.adapter` | name | `"linux"` | The sandbox adapter (ADR-054). One that is not compiled in, or that refuses the host, ends the program; no other is tried |
| `sandbox.linux.shim` | path | required for `linux` | The static `boneli-shim` ([`sandbox-linux.md`](sandbox-linux.md), "The shim") |
| `sandbox.linux.layer_disk_budget` | bytes | 12884901888 | The most disk one sealed layer may take (ADR-064) |
| `sandbox.linux.total_layer_disk_budget` | bytes | 26843545600 | The most disk all sealed layers of one process may take (ADR-073) |
| `sandbox.linux.overrides.allow_runner_swap` | boolean | `false` | Each override lets the adapter start although one check of the host does not hold. [`sandbox-linux.md`](sandbox-linux.md) says what each one costs |
| `sandbox.linux.overrides.allow_module_autoload` | boolean | `false` | as above |
| `sandbox.linux.overrides.allow_supplementary_groups` | boolean | `false` | as above |
| `sandbox.linux.overrides.allow_binfmt_interpreters` | boolean | `false` | as above |
| `sandbox.linux.overrides.allow_ext4_fast_commit` | boolean | `false` | as above |
| `sandbox.linux.overrides.allow_yama_ptrace_scope` | boolean | `false` | as above |
| `tls.classical_hosts` | array of hosts | `[]` | Hosts dialed without the hybrid post-quantum key exchange (ADR-016), for a server or middlebox that cannot take its larger ClientHello. Exact names: lowercase, no port, no wildcard, an IPv6 address without brackets. A subdomain is a host of its own |
| `tls.proxy` | `host:port` | none | The HTTP proxy every HTTPS connection of `boneli` itself goes through (ADR-039), without credentials. The egress of a pod does not use it |
| `egress.binary` | path | required | The `boneli-egress` program. It is checked at every start, see below |
| `egress.nat64_prefixes` | array of prefixes | `[]` | NAT64 prefixes of the network, such as `"64:ff9b::/96"`, next to those the proxy discovers itself (ADR-006). They only add refusals |
| `trust.base` | path | required in `[trust]` | The base of the trust directories: `<base>/sigstore` and `<base>/github` (ADR-041). Without `[trust]` there is nothing to refresh |
| `trust.sigstore.initial_root` | path | required in `[trust.sigstore]` | The Sigstore root the first refresh starts from, at most 65,536 bytes ([`sigstore-trust.md`](sigstore-trust.md), "The initial root and its pin") |
| `trust.sigstore.pin` | 64 lower-case hex | required in `[trust.sigstore]` | Its SHA-256 |
| `trust.github.initial_root` | path | required in `[trust.github]` | GitHub's root v3, as for Sigstore (ADR-041 D1) |
| `trust.github.pin` | 64 lower-case hex | required in `[trust.github]` | Its SHA-256 |
| `agent.claude_code.playbooks` | path | required in `[agent.claude_code]` | The directory of the playbooks ([`playbooks.md`](playbooks.md)): the ancestor rule of this file holds for it, and the directory and every file in it are either owned by the runner's user (directory 0700 or 0500, files 0600 or 0400) or by root with a group of the runner's (directory 0750 or 0550, files 0640 or 0440), so no one else may write or read them. For the root-owned layout every directory from `/` down to it, through each symlink on the way, must be root's and not writable by its group or others, and neither it nor a playbook may carry an ACL (ADR-106 D9). Without `[agent.claude_code]` none are loaded, and `run` refuses to start |
| `agent.claude_code.binary` | path | required in `[agent.claude_code]` | The pinned Claude Code build of this platform ([`agent-claude-code.md`](agent-claude-code.md)), under this file's owner rule. `run` checks its size and SHA-256 before anything else and refuses any other file |
| `agent.claude_code.token_file` | path | required in `[agent.claude_code]` | The subscription token (ADR-053): absolute, a regular file and no symlink, owned by the runner's user, mode exactly 0600 or 0400, 27 to 8,192 bytes after one trailing newline (ADR-106 D4) |
| `agent.claude_code.model` | text | required in `[agent.claude_code]` | The model claude runs, 1 to 128 bytes of printable ASCII without a space, not starting with `-` |
| `agent.claude_code.max_turns` | integer | required in `[agent.claude_code]` | claude's `--max-turns` for every job, 1 or more |
| `agent.claude_code.max_job_cost_micro_usd` | integer | required in `[agent.claude_code]` | The most one job may cost, in micro-USD, above 0. A job past it fails as the agent's |
| `agent.claude_code.proxy_port` | port | 61000 | The loopback port of the shim's forward to the egress in the agent's pod, 61,000 to 65,535: above the kernel's ephemeral range |
| `agent.claude_code.limits.<job>.wall_ms` | integer | required for each job | The wall time of the claude exec of `<job>` (`triage`, `reproduction`, `root_cause`, `fix`), above 0 |
| `agent.claude_code.limits.<job>.output_bytes` | integer | required for each job | The most bytes of each of its two output streams, above 0 |
| `replica.user` | uid | 999 | The user every process of every replica pod runs as (ADR-058 D9). 0 is refused: PostgreSQL's `initdb` refuses root. 999 is the `postgres` images' user |
| `replica.agent.egress` | array of `host:443` | required in `[replica.agent]` | The hosts a prepare of a replica configuration an agent wrote may reach. This key and the ones below are in [The onboarding policy](#the-onboarding-policy) |
| `replica.agent.images` | array of tables | required in `[replica.agent]` | The images such a configuration may run, and the image store's agent pins |
| `replica.agent.images[].image` | repository | required | As a `[[container]]` writes it, without a tag |
| `replica.agent.images[].digest` | `sha256:<hex>` | required | Its manifest digest |
| `replica.agent.max_pod.<limit>` | integer | required | The largest pod limit such a configuration may ask for, from 1: `memory_bytes`, `processes`, `cpu_millis`, `workspace_bytes`, `workspace_inodes`, `tmp_bytes`, `shm_bytes` |
| `replica.agent.max_command.wall_ms` | integer | required | The largest `wall_ms` (and `health_ms`) of one of its commands, from 1 |
| `replica.agent.max_command.output_bytes` | integer | required | The largest `output_bytes` (and `report_bytes`), from 1 |
| `env_builder.attempts` | integer | required in `[env_builder]` | The most attempts of one build, 1 to 32 |
| `env_builder.cost_micro_usd` | integer | required in `[env_builder]` | The most one build may spend on its jobs, in micro-USD, from 1 |
| `env_builder.duration_ms` | integer | required in `[env_builder]` | The most time one build may take, from 1 |
| `env_builder.job.model` | text | required | The model of the environment job, as `agent.claude_code.model` |
| `env_builder.job.max_turns` | integer | required | claude's `--max-turns` for it, from 1 |
| `env_builder.job.max_job_cost_micro_usd` | integer | required | The most one job may cost, from 1 and at most `env_builder.cost_micro_usd` |
| `env_builder.job.wall_ms` | integer | required | The job's wall time, from 1 and at most `env_builder.duration_ms` |
| `env_builder.job.output_bytes` | integer | required | The most bytes of each of its output streams, from 1 |
| `env_builder.pod.image` | repository | required | The image of the job's own pod: with `env_builder.pod.digest`, one entry of `replica.agent.images` as written |
| `env_builder.pod.digest` | `sha256:<hex>` | required | Its digest |
| `env_builder.pod.user` | uid | required | The user of the job's pod, 0 to 4294967294 |
| `env_builder.pod.<limit>` | integer | required | The job pod's limits, the seven of `replica.agent.max_pod`, from 1, for a pod the sandbox takes |
| `debug.budget.cost_micro_usd` | integer | required in `[debug]` | The most a debug run may spend on its agent jobs, in micro-USD, 1 or more. A run stops at the first job that crosses it, so it may spend one job's `max_job_cost_micro_usd` more (ADR-114 D6) |
| `debug.budget.duration_ms` | integer | required in `[debug]` | The most the run's jobs may take together, in milliseconds, 1 or more. It must fit the four agent jobs' `wall_ms`, their pods' opens and both gates; ADR-114 D6 gives the sum and worked values. No default: only the operator knows the job limits it has to fit |
| `debug.patch.max_changed_files` | integer | 25 | The most paths a fix may change (ADR-013), 1 to 324: a verdict on more files does not fit one line of the run log (ADR-114 D5) |
| `debug.patch.max_changed_lines` | integer | 1000 | The most lines a fix may insert and delete together, 1 to 4294967295 |
| `debug.patch.max_changed_bytes` | integer | 42000 | The most bytes in those lines, 1 to 4294967295 |
| `forge.github.client_id` | text | required in `[forge.github]` | The GitHub App's client id, or its numeric App id ([`forge-github.md`](forge-github.md)) |
| `forge.github.installation_id` | integer | required in `[forge.github]` | The App's installation on the repository's owner, 1 or more |
| `forge.github.key_file` | path | required in `[forge.github]` | The App's private key: absolute, a regular file and no symlink, owned by the runner's user, mode exactly 0600 or 0400 (ADR-106 D4). `check` reads it, and asks GitHub for nothing |
| `forge.github.repository` | `owner/name` | required in `[forge.github]` | The one repository the App's tokens are scoped to and a pull request goes to |
| `forge.github.commit_name` | text | required in `[forge.github]` | The fix commit's author and committer name: 1 to 128 bytes, not blank, no control character, `<` or `>` |
| `forge.github.commit_email` | text | required in `[forge.github]` | Their email: 3 to 254 bytes of visible ASCII with an `@` and no `<` or `>` |
| `forge.github.base_branch` | branch | the repository's default branch | The branch a pull request goes into, under git's branch name rules. Without it the forge reads the default branch, once per run (ADR-014, ADR-114 D3) |

**The two programs**, `egress.binary` and `sandbox.linux.shim`, are checked
at every start by the same rules: the path has no symlink in it, the file
is a regular one, owned by root or the user `boneli` runs as, not writable
by group or others, and executable by that user (through the owner's bit
when it is the owner, else through the others' bit); no directory above it
can be changed by anyone else; and its mount is not `noexec`. Otherwise
`boneli` ends with 2. It does not look again: a file that root or that
user replaces under a running `boneli` is used from the next egress or pod
on, so upgrade the two between runs.

**A host with 64 KiB blocks** (some arm64 kernels) needs both layer
budgets raised: a small file takes a whole block, and the defaults are
derived for 4 KiB ones (ADR-064 D2).

## The image policy

`[images]` says which registries an image may come from and which images
must carry a signature of whom before one of their layers is fetched
(ADR-110). Every pull of `boneli run` is under it: the replica's images,
the one the Claude Code binary is sealed on and the database's. Without
these keys images come from Docker Hub alone and no signature is asked
for, which the shipped replicas need: they run on Docker Official Images,
and those carry none.

```toml
[images]
root = "/var/lib/boneli/images"

[[images.registries]]
name = "docker.io"

[[images.registries]]
name = "ghcr.io"
token_hosts = ["ghcr.io"]
redirect_suffixes = [".githubusercontent.com"]

[images.signatures]
default = "required"
default_trust = "acme-release"

# Docker Official Images are not signed.
[[images.signatures.rules]]
registry = "docker.io"
repository_prefix = "library/"
requirement = "off"

[[images.signatures.rules]]
registry = "ghcr.io"
repository_prefix = "acme/internal/"
requirement = "required"
trust = "acme-internal"

# `cosign sign` in a GitHub workflow of a public repository.
[[images.signatures.trusts]]
name = "acme-release"
root = "sigstore"

[[images.signatures.trusts.identities]]
issuer = "https://token.actions.githubusercontent.com"
uri = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"

# GitHub's own provenance of a private repository, and nothing else:
# `claims` makes the trust count SLSA provenance only.
[[images.signatures.trusts]]
name = "acme-internal"
root = "github"
no_log = true
predicate_types = ["https://slsa.dev/provenance/v1"]

[[images.signatures.trusts.identities]]
issuer = "https://token.actions.githubusercontent.com"
uri_prefix = "https://github.com/acme/internal/"

[images.signatures.trusts.claims]
repository = "https://github.com/acme/internal"

[images.signatures.trusts.certificate_claims]
repository_id = "123456789"
triggers = ["push"]
```

**A trust says who signed; what was signed counts only under `claims`.**
On a trust without `claims`, a plain cosign signature (`cosign sign`, the
`.sig` tag) by one of its identities or keys counts, whatever
`predicate_types` lists: that list only chooses which signed in-toto
statements (bundles) count beside it, and `[]` means plain cosign
signatures alone. So `acme-release` above admits any image its workflow
signed, and says nothing about how the image was built. (Under `no_log`
a keyless plain cosign signature fails anyway, since nothing can time
it, but a bundle of a listed type still counts with whatever its
statement says.) To require
provenance, give the trust a `claims` table, even with one key: then a
plain cosign signature no longer counts, `predicate_types` may list only
the SLSA provenance types, and a statement counts only when it says what
the table asks (ADR-031, ADR-036, ADR-110 D6).

**Prefer `default = "required"`** with `off` rules for what is known to be
unsigned. A rule with a misspelled repository is a valid rule for an image
that does not exist, and its images get the default: with `off` they run
unchecked, with `required` they are refused and you see it.

The most specific rule wins: one repository over any prefix, a longer
prefix over a shorter one, and a prefix over a rule for the whole
registry. A repository is compared as the replica writes it, so `node` is
not `library/node`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `images.default_registry` | name | `"docker.io"` | The registry of an image name without a host. It must be listed |
| `images.registries[].name` | host | required | The host an image name uses, without a port. `docker.io` takes Docker Hub's own value for each key below that it leaves out |
| `images.registries[].api` | host, with a port or without | the name | The host that serves `/v2/`. An image name may use it too, so no two registries share a name or an API host |
| `images.registries[].token_hosts` | array of hosts | `[]` | The hosts a token may be asked of. Many registries issue their own: name the registry itself |
| `images.registries[].redirect_suffixes` | array of suffixes | `[]` | Suffixes, with their leading `.`, of the hosts a layer may be redirected to (port 443) |
| `images.registries[].redirect_hosts` | array of hosts | `[]` | The same as whole host names (ADR-035), for a host whose suffix others share, such as a bucket |
| `images.signatures.default` | `"off"`, `"required"` | required in `[images.signatures]` | What holds for an image no rule covers |
| `images.signatures.default_trust` | name | required with `"required"` | The trust of that default |
| `images.signatures.agent_exemptions` | array of presets | `["docker-official-images"]` | Images an agent may name although no rule requires a signature of them (ADR-032): the one preset is Docker Hub's `library/`, `[]` is none. Nothing `run` does today pulls such an image |
| `images.signatures.rules[].registry` | name | required | The registry, by its `name` |
| `images.signatures.rules[].repository` | repository | the whole registry | One repository |
| `images.signatures.rules[].repository_prefix` | prefix | the whole registry | Every repository below it; it ends in `/`. Not beside `repository` |
| `images.signatures.rules[].requirement` | `"off"`, `"required"` | required | What the rule asks |
| `images.signatures.rules[].trust` | name | required with `"required"` | Whose signature |
| `images.signatures.trusts[].name` | name | required | Letters, digits, `-` and `_`. Every trust is named by a rule or by `default_trust` |
| `images.signatures.trusts[].keys` | array of paths | none | Public key files, one PEM key each, at most 8,192 bytes. A trust has keys, a root, or both |
| `images.signatures.trusts[].root` | `"sigstore"`, `"github"` | none | Keyless signatures under `<trust.base>/<root>/trusted_root.json`, which `boneli trust refresh` keeps current. Needs `[trust]` and an identity |
| `images.signatures.trusts[].predicate_types` | array of types | `["https://sigstore.dev/cosign/sign/v1"]` | The in-toto statements (bundles) that count as a signature. Without `claims`, a plain cosign signature by the trust's signer counts besides them, whatever the list says, and `[]` means plain cosign signatures only; with `claims`, only the provenance types `https://slsa.dev/provenance/v1` and `https://slsa.dev/provenance/v0.2` |
| `images.signatures.trusts[].no_log` | boolean | `false` | Admits bundles without a transparency log entry (ADR-040), under GitHub's root only ([`sigstore-trust.md`](sigstore-trust.md)) |
| `images.signatures.trusts[].identities[].issuer` | text | required | The OIDC issuer, exactly |
| `images.signatures.trusts[].identities[].email` | text | one of three | The signer's email address, exactly |
| `images.signatures.trusts[].identities[].uri` | text | one of three | The signer's URI, exactly: for GitHub Actions the workflow file and its ref |
| `images.signatures.trusts[].identities[].uri_prefix` | prefix | one of three | Every URI below it; it ends in `/` |
| `images.signatures.trusts[].claims.builder_id` | text | none | What an SLSA provenance must say (ADR-031, ADR-036): its builder. A `claims` table, even with one key, is how a trust requires provenance: plain cosign signatures no longer count, and `predicate_types` lists the provenance types and nothing else |
| `images.signatures.trusts[].claims.repository` | text | none | Its source repository, or `repository_prefix` |
| `images.signatures.trusts[].claims.ref` | text | none | Its ref, or `ref_prefix` |
| `images.signatures.trusts[].claims.materials` | array of tables | none | Dependencies it lists, each with `uri`, `algorithm` and `digest` (lower-case hex) |
| `images.signatures.trusts[].certificate_claims.repository` | text | none | What the signing certificate of a GitHub workflow must say (ADR-034): the repository the run belongs to, or `repository_prefix` |
| `images.signatures.trusts[].certificate_claims.ref` | text | none | The run's ref, or `ref_prefix` |
| `images.signatures.trusts[].certificate_claims.repository_id` | digits | none | The repository's numeric ID, which a rename does not change |
| `images.signatures.trusts[].certificate_claims.workflow_path` | path | none | The workflow file, relative to the repository |
| `images.signatures.trusts[].certificate_claims.triggers` | array of events | required in `certificate_claims` | The events that may have started the run, such as `"push"` |
| `images.signatures.trusts[].certificate_claims.statement_agreement` | boolean | `false` | The provenance and the certificate must name the same workflow, repository, commit and ref. Needs `claims` |

The key files and the trusted roots are held to the rules of this file:
owned by root or the user `boneli` runs as, writable by nobody else, no
symlink, below directories nobody else can change. They are read at every
start of `check` and `run`, before anything is made. One that is missing
or does not read ends the program with 2, and so does a rule that cannot
be built; `boneli` never goes on without the check. `trust refresh` does
not read them, so it can make the trusted root the first time.

There is no key for registry credentials yet.

## The onboarding policy

Two tables say what the env builder (`docs/env-builder.md`) may do: what
a replica configuration an agent wrote may name, `[replica.agent]`, and
what one build may spend, `[env_builder]` (ADR-112, D2). Every key of
both is required and none has a default: only the operator knows which
images, hosts and limits fit its repositories. Without `[replica.agent]`
every configuration an agent wrote is refused, and `[env_builder]` needs
it, since its pod runs a listed image.

`[[replica.agent.images]]` is one list for two readers. The loader takes
an agent's `[[container]]` only when its `image` and `digest` are an
entry byte for byte, and the image store pins every entry (ADR-072 D15)
and pulls nothing else for the agent: an agent's reference that is not
exactly a pinned registry, repository and digest is refused before any
request, also where a rule or the Docker Official Images exemption
would admit it (ADR-112, D3). A pinned image still needs a `Required`
rule or an exemption ([The image policy](#the-image-policy)); an entry
nothing covers is refused at the start, naming it. An entry's registry
must be in `images.registries`, and two entries that are one image
written two ways (`library/node` and `docker.io/library/node`) are
refused. Each `egress` entry follows `egress`'s rules (a name, no
address, not GitHub or beneath it) and the format's (port 443). One job
must fit the build: `max_job_cost_micro_usd` at most `cost_micro_usd`,
`wall_ms` at most `duration_ms`.

The values of the env builder's live acceptance (`docs/env-builder.md`,
"The policy" and the live run's budget), for the first stack; the
digests are the ones the acceptance fixture pins, and a configuration of
your own pins its images by the digests you pulled and checked:

```toml
[replica.agent]
egress = ["registry.npmjs.org:443", "registry.yarnpkg.com:443", "binaries.prisma.sh:443"]

[[replica.agent.images]]
image = "library/node"
digest = "sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb"

[[replica.agent.images]]
image = "library/postgres"
digest = "sha256:0d938e975177bef9f1f61f3f9dbcf2e0aa0a139568f66d3415ed8892eb97f6ac"

[replica.agent.max_pod]
memory_bytes = 12884901888      # 12 GiB
processes = 1024
cpu_millis = 4000
workspace_bytes = 6442450944    # 6 GiB
workspace_inodes = 1000000
tmp_bytes = 5368709120          # 5 GiB
shm_bytes = 67108864            # 64 MiB

[replica.agent.max_command]
wall_ms = 2400000
output_bytes = 33554432

[env_builder]
attempts = 16
cost_micro_usd = 32000000       # 32 USD
duration_ms = 30000000

[env_builder.job]
model = "sonnet"
max_turns = 40
max_job_cost_micro_usd = 2000000  # 2 USD
wall_ms = 1800000               # 30 min
output_bytes = 16777216

[env_builder.pod]
image = "library/node"
digest = "sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb"
user = 1000
memory_bytes = 4294967296
processes = 256
cpu_millis = 2000
workspace_bytes = 67108864
workspace_inodes = 10000
tmp_bytes = 268435456
shm_bytes = 67108864
```

`boneli check` logs both tables as read, and every start's
`images.policy` line names the pins.

## The log

Standard error gets one JSON object per line; a command's result goes to
standard output. Every line has `t` (Unix time in milliseconds), `level`
(`info`, `warn`, `error`) and `event`, in this order, then the event's own
members. A path that is no UTF-8 is written with `\xHH` for each byte that
is not, and a backslash in a path as two. A line holds no character a
terminal acts on: besides the C0 controls JSON escapes, DEL, the C1
controls (U+0080 to U+009F), the line and paragraph separators and the
bidirectional marks, embeddings, overrides and isolates (U+061C,
U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) are written as
`\uXXXX`, so a member that holds a workload's or an agent's text reads
back the same and shows nothing a terminal would act on.

| Event | Members | When |
|---|---|---|
| `usage.error` | `error` | The command line is refused |
| `config.error` | `file`, `error` | One per problem of the file |
| `playbook.loaded` | `stage`, `id`, `version` | One per playbook loaded, never a text ([`playbooks.md`](playbooks.md)) |
| `playbooks.error` | `dir`, `error` | One per problem of the playbook directory |
| `sandbox.selected` | `adapter` | Before any work |
| `replica.agent` | `images`, `egress`, the nine `max_*` | `[replica.agent]` as read, by `check` |
| `env_builder` | `attempts`, `cost_micro_usd`, `duration_ms`, `model`, `max_turns`, `max_job_cost_micro_usd`, `job_wall_ms`, `job_output_bytes`, `pod_image`, `pod_user` | `[env_builder]` as read, by `check` |
| `images.policy` | `registries`, `default_registry`, `default` (`off`, `required`), `required_rules`, `off_rules`, `agent_exemptions`, `agent_pins`, `pinned_agent_images_only` | The image policy this start pulls under, its keys and trusted roots read |
| `sandbox.overridden` | `adapter`, `detail` | One per host check that did not hold and an override let through |
| `sandbox.layer_disk` | `at` (`start`, `seal`, `end`), `bytes` (`budget`, `kept`, `sealing`, `removing`) | The disk of the sealed layers (ADR-073) |
| `work.stale_removed` | `path` | A dead process's directory is gone, its pods ended first |
| `work.stale_kept` | `path`, `cause` | It could not be removed; the next start tries again |
| `work.kept` | `path`, `cause` | The process directory of a `case build` or a `bench` stayed at its end, so the command ends with 1; a later start tries again |
| `work.foreign_kept` | `path` | Something in `work` that `boneli` did not make; it is left alone |
| `tls.dial` | `host`, `port`, `key_exchange` (`hybrid`, `classical`) | Before each HTTPS connection of `boneli` itself |
| `egress.opened` | `phase`, `allow` | A pod's egress proxy runs |
| `egress.closed` | `phase`, `bytes`, `log`, and `error` when the log is not whole | It ended; `log` is the reference of its connection log in the evidence store |
| `trust.refreshed` | `root`, `outcome` (`updated`, `unchanged`), `root_version`, `timestamp_version`, `snapshot_version`, `targets_version`, `sha256` | A root's `trusted_root.json` is current |
| `trust.failed` | `root`, `step`, `error` | A root did not refresh; `step` is where (the table in [`sigstore-trust.md`](sigstore-trust.md), "Failures", plus `directories apart`, `identity` and `initial root` below) |
| `start.failed` | `error` | The host, a store or an adapter was refused |
| `previous.error` | `run`, `error` | `debug --previous` names a run it refuses (a dry run's for a live run among them); nothing was made |
| `base.error` | `base`, `error` | The branch `debug`'s pull requests go into does not contain `--base`, or the forge could not tell; nothing was fetched |
| `forge.reference` | `run`, `call` (`pull_request`, `questions`), `reference` | The forge opened a pull request or posted the questions |
| `debug.stage` | `stage` | A stage of `debug` starts |
| `debug.base` | `green`, `passed`, `failed`, `errored`, `skipped`, `problems` | The base check's verdict |
| `debug.outcome` | `outcome` | `DebugTicket` ended the run |
| `debug.failed` | `stage`, `origin`, `error` | A stage of `debug` failed |
| `debug.summary` | `run`, `held`, `outcome`, `summary`, `store` | The summary's reference, or `null` when it was not stored |
| `onboard.stage` | `stage` (`seal`, `build`, `sweep`, `release`, `record`) | A stage of `onboard` starts |
| `onboard.failed` | `stage` (`seal`, `egress`, `agent`, `build`), `error` | `onboard` ended without an outcome; the error is the runner's port error |
| `onboard.record` | `build`, `outcome` (`ready`, `question`, `exhausted`, `failed`, `over_budget`), `record` | The build's outcome and its record's reference, `null` when it could not be stored |
| `onboard.record_lost` | `error` | The record could not be stored |
| `onboard.left_open` | `handle` | The builder never ended a pod, prepared layer or session; the sweep ends it |
| `onboard.swept` | `handle` | The sweep ended it |
| `onboard.cleanup_failed` | `error` | Something could not be ended or removed; it is named in the record's `left` |
| `onboard.retried` | `what` (`binary`, `host`), `error` | The binary's layer or the git directory is tried once more |
| `case.refused` | `error`, and `flag` for a directory | A directory, the case set, a case or its repository was refused before anything ran (`case build`, `bench`) |
| `case.git_failed` | `error` | A case's git directory could not be made |
| `case.report_failed` | `error` | The private report of `case build` was not stored |
| `round.error` | `file`, `error` | One per problem of `bench`'s round file |
| `bench.model_mismatch` | `error` | A job was not answered by the round's model alone, or succeeded and named none; no later job starts |
| `bench.store_failed` | `error` | A round's run store could not be made |
| `bench.scores_failed` | `error` | `scores.txt` could not be written |

## The run

`boneli run` takes three files, each under the rules of the configuration
file (only root or the runner's user may be able to change it): the
configuration, the replica's configuration (the format of ADR-058, at most
262,144 bytes, with a `[repository]` table, which the format leaves
optional and a run needs), and the ticket:

```toml
source = "github"            # github, gitlab, jira or sentry
key = "acme/app#12"          # not blank
title = "The total is off by one"
body = """
Steps to reproduce, as the reporter wrote them.
"""
```

The ticket has these four keys and no other, at most 1 MiB; a key or title
that is blank, invisible characters included, is refused. The body may be
empty. Every file, the playbooks and the token are read and checked before
anything is made; a problem ends the run with 2.

Then, in this order (ADR-106, D1):

1. **seal**: the Claude Code binary is checked against its pin, then
   sealed as a layer on the replica's first image, once per process.
2. **fetch**: the replica's repository at its commit, through `git`
   (`/usr/bin/git`) in a directory `git-<run>` of the process's own,
   removed at the end.
3. **prepare**: the replica is prepared through an egress session that
   allows its `[prepare] egress` list and no GitHub host; an operator
   artifact is fetched by `boneli` itself, pinned by size and SHA-256.
4. **open**, **baseline**: an agent pod of the prepared replica, with the
   agent's egress, runs the baseline, which must be green.
5. **probe**: in that pod's first container, under the shim's forward
   to the egress, as claude's own commands run: the pod's network
   namespace (`readlink /proc/self/ns/net`) must not be the runner's and
   its `/proc/net/dev` must list `lo` and at most the kernel's fallback
   tunnel devices (`tunl0`, `sit0` and the like, which a loaded tunnel
   module adds to every namespace); with no proxy, `curl` to the
   addresses `1.1.1.1` and `[2606:4700:4700::1111]` must fail to connect
   (exit 7; literals, since the pod's `resolv.conf` names no server); one
   through the egress to `example.com` must get the egress's refusal
   (exit 56), and the egress log must hold its `refused` record; one
   through the egress to `api.anthropic.com` must open a tunnel (the
   control). Any other result fails the run. The first container needs
   `/bin/sh`, `readlink` and `/usr/bin/curl`; without them the probe
   fails as the replica's.
6. **job**: the triage job in a pod of its own, through its own egress
   session. A job pod whose open fails after it was made (a database copy
   that fails) is closed at once and fails the run with that failure's
   origin.
7. Every pod is closed, the prepared layer and the binary's are released,
   the git directory is removed, and a summary is stored in the run store
   beside the three egress logs and the job's transcript.

Standard output gets one line: `ok` or `failed`, the run's id, the
summary's reference and the references of the egress logs and the
transcript (`boneli-store-fs` keeps them below `store.root`, ADR-012). The
log names every stage as it starts (`run.stage`), the baseline's counts
(`run.baseline`), the probe's results (`run.probe`), a failure with its
stage and whose it is (`run.failed`: `host` or `workload`; a job that
ended without an origin is `host`, ADR-114 D2) and a
cleanup that failed (`run.cleanup_failed`). The summary is JSON: the
failure, the cleanup problems, the egress logs, the baseline, the probe,
the prepare's image exemptions, the layers' disk before and after the
release, the verdict and per job the transcript, the playbook's id and
version, its status and its charge. It holds no token and no transcript
text.

### The M0 demo by hand

The demo runs triage on the shipped Documenso replica and costs at most
1 USD.

1. A host prepared as [`sandbox-linux.md`](sandbox-linux.md) says, with
   at least 12 GiB of memory available and 50 GB of disk, and
   `kernel.yama.ptrace_scope` 1 (a development host at 0 sets it to 1
   rather than taking the override).
2. `cargo build --release --locked -p boneli-cli -p boneli-egress` and
   `cargo build --release --locked -p boneli-shim --target
   x86_64-unknown-linux-musl`, or the binaries of a release's glibc and
   musl archives ([`release.md`](release.md)); the shim where nobody else
   can replace it.
3. The pinned Claude Code 2.1.332 of the platform, from the address of
   [`agent-claude-code.md`](agent-claude-code.md).
4. The token file of [`agent-claude-code.md`](agent-claude-code.md), "The
   token file", below `$XDG_RUNTIME_DIR`; deleted after the demo.
5. The neutral example playbooks of [`playbooks.md`](playbooks.md) in a
   directory of mode 0700.
6. The configuration above, with triage's limits as shown, as
   `demo.toml`. A run makes one triage job, a single claude exec with no
   retry, capped by `max_job_cost_micro_usd`: at most 250,000 µUSD plus
   what claude charges in the one turn in which it passes the cap, far
   inside the dollar (the three live runs on Documenso charged 8,366 to
   12,355 µUSD, ADR-106). `max_turns` is 30 because the same triage took
   9 turns in one run and 11 in another, and stopped at a limit of 10.
7. `ticket.toml`: the ticket above with `key = "documenso/documenso#1"`
   and a title and body of the operator's choice, owned by the runner's
   user, mode 0600, in a directory only root or that user can change, as
   the configuration file is.
8. `systemd-run --user --scope -q -p Delegate=yes -p MemorySwapMax=0
   boneli check --config demo.toml` ends with 0.
9. In the same kind of scope: `boneli run --config demo.toml --replica
   replicas/documenso.toml --ticket ticket.toml`. Expected: 0, 586
   baseline cases passed, both refusals and the control held, one
   transcript, three egress logs. The run prints no memory or process
   peaks; read `memory.peak` and `pids.peak` of the pods' cgroups, below
   the scope's, while it runs.

## The debug run

`boneli debug` takes the files of `run` and `--base`, the full lower-case
SHA of the commit to debug, which may be any commit that the target
branch contains: `forge.github.base_branch`, else the repository's
default branch. A pull request on any other commit would also carry the
commits between that branch and the base, which no gate judged, so the
forge is asked first and a base off the branch is a `base.error` and
exit 2 (ADR-114 D3); it is asked again right before the pull request is
created. A dry run's memory forge contains every commit, so a dry run
does not check this. The configuration needs `[debug.budget]` and
`[agent.claude_code]`, and `[forge.github]` unless the run is dry. With
`[forge.github]` the replica's `[repository] url` must be exactly
`https://github.com/<owner>/<name>.git` of `forge.github.repository`, byte
for byte, or the run is refused (ADR-114 D4); the refusal names the keys,
not the repository. `--previous <run>` names an earlier run of the same
ticket that ended with triage questions; the new run's triage gets them.
A dry run's id starts with `dry-`, and a live run refuses it as
`--previous`: its questions were never posted (ADR-114 D8). Every file,
the App's key and the previous run are checked before anything is made,
the adapters and the base's place on the branch before any stage; a
problem ends the run with 2 and no summary.

Then, in this order (ADR-114 D2):

1. **seal**, **fetch**, **prepare**: as `run`'s, on the tree at `--base`.
   The git adapter gets the forge's installation token for the forge's
   URL only, minted at the base's comparison before the stages.
2. **base**: the fix gate's pod B alone on the base. A red base (a
   failed case, a baseline under `min_passed`, an excluded file that
   fails, a declared check that finds something, a base link the gate
   refuses) ends the run here, before any agent job, with its problems in
   the summary (ADR-114 D3).
3. **debug**: triage, reproduction, root cause and fix, each in an
   egress session of its own allowing `api.anthropic.com:443` and in job
   pods of its own, under the gates and the budget of `[debug]`, ending
   in a pull request or in triage questions posted on the ticket. The fix
   gate cannot verify every fix: one that changes a symlink of the base or
   replaces a folder by a file or a symlink ends the run as a failed job
   (ADR-121), as one that touches a runner path does.
4. Every job pod is closed, the prepared and the binary's layers are
   released, the git directory is removed and the summary is stored.

`--dry-run` opens its pull request or posts its questions in memory:
nothing is pushed and no token is minted, so it reaches public and
`file://` repositories only (ADR-114 D8).

Standard output gets one line: `ok` or `failed`, the run, the outcome,
each reference the forge returned (`pull_request <ref>`, `questions
<ref>`), the summary's reference and the root of the store that holds it,
so a pull request that exists is named even when the run log or the
summary could not record it. The summary is JSON (ADR-114 D7): the
outcome, the forge's references, a failure with its stage and whose it
is (`host` or `workload`; a job that failed without an origin is `host`), the cleanup, the repository, the base and the replica's
commit, the budget and what was spent, the patch limits, the base check,
the test files a suite with a `baseline_files` list ran of all it has
(`baseline_scope`, absent when no suite has one),
the gates, the declared code checks and who declared them, the egress
logs, each job's record and transcript, the exemptions and the layers'
disk. It holds no token, no transcript text and no ticket text. Exit 0
means the run delivered or asked questions (ADR-114 D9).

### The debug run by hand

A live debug run opens a real pull request, so it runs against a
repository the operator owns and can clean up after.

1. The host, the binaries, the pinned Claude Code build, the token file
   and the playbooks of "The M0 demo by hand", steps 1 to 5. The
   example playbooks of [`playbooks.md`](playbooks.md) are format
   examples; a run that should reach a fix needs the operator's own.
2. The GitHub App, its key and its installation on the repository, as
   [`forge-github.md`](forge-github.md) says, with branch protection on
   the branch pull requests go into.
3. The configuration of "The run" with `[debug.budget]` and
   `[forge.github]` added:

   ```toml
   [debug.budget]
   cost_micro_usd = 1000000
   duration_ms = 7200000

   [forge.github]
   client_id = "Iv23li..."
   installation_id = 12345678
   key_file = "/etc/boneli/app.pem"
   repository = "owner/name"
   commit_name = "<app-slug>[bot]"
   commit_email = "<id>+<app-slug>[bot]@users.noreply.github.com"
   base_branch = "main"
   ```

   With the example's job limits (600,000 ms for triage, 1,800,000 for
   each other job, so 6,000 s) the duration has to hold those 6,000 s,
   four job pods' opens and both gates (ADR-114 D6); 7,200 s leaves
   1,200 s for the opens and the gates, which on the fixture replica took
   at most 71 s together with the four jobs on the fake API (ADR-114
   Record); on Cal.diy or Twenty they need the sum D6 works out. The cost
   bounds the run at the budget plus one job's
   `max_job_cost_micro_usd`, here 1,250,000 µUSD plus claude's one-turn
   overshoot.
4. The replica's configuration with `[repository] url =
   "https://github.com/owner/name.git"`, byte for byte the forge's
   repository, and a ticket with `key = "owner/name#N"` of an open issue
   there, so the pull request carries `Fixes #N` ([`forge-github.md`](forge-github.md),
   "GitHub ticket keys").
5. `boneli check --config debug.toml` ends with 0: it reads the App's
   key, and asks GitHub for nothing.
6. In a scope as in the M0 demo: `boneli debug --config debug.toml
   --replica replica.toml --ticket ticket.toml --base <sha>`, where
   `<sha>` is a full lower-case commit that `base_branch` contains.
   Expected: exit 0 and `ok: run run-<hex> outcome delivered
   pull_request <url> summary sha256:<hex> store <store root>`. Exit 0
   with `outcome needs_information` and `questions <url>` means triage
   asked; answer on the issue and run again with `--previous run-<hex>`.
   Exit 2 refused before any stage and spent nothing; exit 1 names its
   outcome or failure in the summary.
7. The summary is the file `evidence/sha256/<hex>` below the store root
   the line names (ADR-012): its `jobs` give each job's charge and turns,
   its `egress_logs` each job's connections, and its `gates` what the
   pull request was judged on.
8. Review the pull request as any other; close it and delete its
   `boneli/` branch when it was a test.

`--dry-run` runs the same line on the memory forge: without
`[forge.github]` it takes any public or `file://` repository, so the
whole line can be tried before an App exists. Its pull request
reference is `pull-1`, and nothing is pushed or posted.
## The onboarding

```sh
boneli onboard --config <file> --repository <url> --commit <sha> [--replica <file>]
```

builds the replica configuration of one repository at one commit with
the env builder ([`env-builder.md`](env-builder.md), ADR-072), on the
adapters of `run` and the production tally, under the onboarding policy
above (ADR-112, D4). `--repository` is an `https://` address of visible
ASCII, at most 2,048 bytes, and `--commit` 40 lower-case hexadecimal
digits, the pair a `[repository]` holds; a problem names the flag, never
the value. Without `--replica` an agent builds: the file
needs `[agent.claude_code]` with its token file and playbook directory,
whose `environment` playbook ([`playbooks.md`](playbooks.md)) is the
job's instructions, `[replica.agent]` and `[env_builder]`. With
`--replica <file>` the operator's own configuration is judged as the
env builder judges an operator's (no agent, no API session); a
`[repository]` in it must name the same repository and commit. In both
modes a configuration the build adopts names `--repository` and
`--commit` as its `[repository]`, and an agent's proposal whose
`[repository]` names another is refused at the check, so no trial runs
on it; the request the agent reads names both (`repository`, `commit`).
Every missing key or file is named at once and ends the command with 2
before any port opens. It needs Linux 6.16 in both modes
([`sandbox-linux.md`](sandbox-linux.md) for the rest of the host).

Then, in this order: the `[env_builder.pod]` image is pulled and the
Claude Code binary sealed on it (agent only); an egress session that
allows `api.anthropic.com:443` alone opens for the environment job; the
build runs to its outcome (`Ready`, `Question`, `Exhausted`, `Failed`,
`OverBudget`); every pod, prepared layer and egress or tally session the
build still holds is ended; the binary's layer is released and the git
directory `git-<build>` removed, each tried twice; the record is stored
last, so that it names whatever stayed.

Standard output gets one line: `ok` or `failed`, `build <id>`, the
outcome's kind and `record <reference>` (`record not stored` when it
could not be). The exit code is 0 only for `Ready` with the record
stored and nothing left behind; any other outcome, a cleanup that failed
and anything the build left open end it with 1, the record stored all
the same. Neither standard output nor the log holds a question, a
failure's detail or a command the agent declared: they are in the
record, which is JSON in the evidence store,
`<store.root>/evidence/sha256/<hex>` for `record sha256:<hex>`:

| Member | What |
|---|---|
| `format` | 1 |
| `build` | the build's id, as printed |
| `outcome` | `kind` and its fields: `config`, `agent`, `passed`, `checks` for `ready`; `text` for `question`; `attempts` for `exhausted`; `detail` for `failed`; `dimension`, `spent`, `budget` for `over_budget` |
| `config` | `ref` and `origin` (`agent`, `operator`) of the adopted configuration, or `null` |
| `passed` | per suite the lowest and highest passes of the build's runs |
| `checks` | each code check the agent declared, its command and its verdict |
| `cleanup` | what the build could not end, in its own words |
| `left_open` | what the build held at its end without having tried to end it (a builder bug); the command then ended it or named it in `left` |
| `left` | what stayed after a second try: a pod, layer or session the build held, the binary's layer, the git directory |
| `environment_egress` | the reference of the API session's egress log, `null` for an operator's build |
| `budget` | the `[env_builder]` budget the build ran under |

A question or a detail is the agent's text: read it as data, not in a
terminal that interprets escape sequences. `jq -r .outcome.text` prints it
raw; `jq .outcome.text` escapes the C0 controls (U+0000 to U+001F) but
prints the C1 controls (such as U+009B, a terminal's escape introducer)
and the bidirectional overrides (such as U+202E) as they are; only
`jq -a .outcome.text` writes every character outside ASCII as `\uXXXX`.
The record is the
operator's report and decides nothing: a later command that takes a
replica from a build replays the build's own log
(`builds/<SHA-256 of the build id>.log`) and takes the configuration only
from a `Ready` there (`boneli_app::ready_config`), since the evidence
store also holds what an agent wrote. A build that ended without an
outcome (`onboard.failed`) stores no record; its build log stays.

The command holds the run store, as `run` and `debug` do, so one of
them uses a store at a time.

## Refreshing the trusted roots

```sh
boneli trust refresh --config /etc/boneli/boneli.toml
```

refreshes Sigstore's root first and GitHub's second, each configured one
(`[trust.sigstore]`, `[trust.github]`), through TUF from its fixed
repository (`tuf-repo-cdn.sigstore.dev`, `tuf-repo.github.com`) into its
trust directory below `trust.base`. `--root sigstore` or `--root github`
refreshes one; one that the file does not configure ends with 2. A root
that fails does not keep the other from its refresh, and the exit code is
1 when any failed. Standard output gets one line per root:

```text
sigstore: updated: root v16, timestamp v864, snapshot v166, targets v14, trusted_root.json sha256 6494e2...
github: failed at timestamp
```

Run it weekly, and at once when a signature is refused for an unknown log
or CA, or a GitHub bundle with `Timestamp(SigningCertificate)`
([`sigstore-trust.md`](sigstore-trust.md) has why, the requests each run
makes and what each failure means). It dials through `tls.proxy` when
there is one, and with the classical key exchange only for a host in
`tls.classical_hosts`.

Before each root it compares the configured directories again as loading
the file does, so a bind mount made since is seen; a root that fails it
fails at the step `directories apart` and is not refreshed. Then it
checks the two trust directories against each other
by what they are, not by their paths: neither may be the other, nor `tuf/`
of the other or a directory in it, the two `tuf/` may share no entry (one
`tuf/` for both, or one below the other), and the two may not share their
`lock` or have it in the other's `tuf/` (a symlink, a bind mount or a hard
link can make one so, and the other root's remedy, removing `tuf/`, would
then remove this root's state). A `lock` that is a symlink is refused. Such a root fails at the step `identity` and is not
refreshed. A `tuf/` of more than 1,024 entries is no TUF state and fails
the check, and so does a mount inside a `tuf/`, which the remedy would
cross. The check runs again before the second root, so a directory the
first refresh made counts. A mount set up while a refresh runs is not
seen.

The initial root is read fresh for each refresh, at most 65,536 bytes, and
must be a regular file that hashes to its pin; otherwise that root fails
at `initial root`. A FIFO there fails at once, without waiting for a
writer.

## What lies in `work`

Each process has a directory `p-<pid>-<start in Unix ms>` there, with a
lock it holds for its whole life, an `owner` file, the sandbox adapter's
root, the sockets of its egress proxies and the git adapter's directories:
`git-<run>` during a `run` and a `debug`, `git-case-<n>` for the case
being built. It is removed at the end.

A process that was killed leaves it behind, and its pods running. The next
start of any command finds the directory by its free lock, ends the pods
the owner left (those below the cgroup it recorded, and only within the
same boot), then removes it. It does so before it makes a directory of its
own, so a start also works when the dead one filled the disk. A pod that
does not end within 10 s keeps its directory, with a `work.stale_kept`
line; the start goes on. The sweep never crosses a mount: a directory
there that is on another mount than `work` (a bind mount of a store at a
process directory's name, say) is kept with a `work.stale_kept` line and
nothing in it is opened, and a removal that meets a mount below stops
there, with the same line.

Do not put anything else there, and do not remove the directory of a
running process.
