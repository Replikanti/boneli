# ADR-107: The per-fix probe reads the lockfile

- Status: accepted
- Date: 2026-12-19

## Context

ADR-101 lets the per-fix probe scope the gap of an external base: a
configuration that `extends` a bare package name no tracked manifest
holds and that a manifest at or above it declares with a registry range
gets a gap limited to its own folder and its `include`/`files` roots,
because "an install takes it from the registry, the file `tsc` reads is
the registry's copy, and no fix can change it". Its known limit 7 (#382)
says why that is not yet true: the rule reads what the manifests
declare, not what the install did. Four things can still put a folder of
the tree at `node_modules/<name>`:

1. a lockfile that resolves the name to a folder (Yarn `portal:`,
   `link:`, `file:`; npm `link: true`; bun `file:`, `link:`), which a
   frozen install follows whatever range the manifest wrote;
2. Yarn's `packageExtensions` or a plugin in `.yarnrc.yml`, or another
   linker than `node-modules` (Plug'n'Play resolves through `.pnp.cjs`,
   which the probe does not model);
3. an `.npmrc` that names a pnpm hook file (`pnpmfile`,
   `global-pnpmfile`), or bun's `bunfig.toml`;
4. install scripts, prepare steps and the install's environment.

A fix that then edits that folder's file changes what `tsc` reads while
the probe still keeps its gap scoped: a silent `Passed`. The same holds
the other way for a name a workspace manifest holds: the probe reads the
workspace package's file, but a manifest that declares the name with a
range the package's version does not meet makes the install take the
registry's copy, whose options the probe never reads (known limit 7's
second half).

The data at Cal.diy's 300 parents of ADR-091's Record (the 300 most
recent fix commits before the pin `ae027bb7`, at most 25 files each):
the package-name `extends` are `@calcom/tsconfig/*` (the workspace
package `packages/tsconfig`, version `0.0.0`, its 6 declarations all
`workspace:*`) and `expo/tsconfig.base` (`companion/tsconfig.json`, at
122 parents). Every root `yarn.lock` (Yarn berry, `__metadata.version`
8) resolves `@calcom/tsconfig` to `workspace:packages/tsconfig` and holds
no `expo` entry; `companion/bun.lock` (bun text, `lockfileVersion` 1)
holds `expo` as one registry entry. `packages/embeds/embed-core` holds a
binary `bun.lockb` at all 300 parents, is a member of the root
workspace pattern `packages/embeds/*`, holds a `package.json`, and its
configuration extends `@calcom/tsconfig/base.json`. The root
`.yarnrc.yml` sets `nodeLinker: node-modules` and no plugin or package
extension; the root `.npmrc` names no pnpm hook.

The operator decided at STOP 1 of #382: read Yarn berry, bun text and
npm `lockfileVersion` 2 and 3 (decision 1); do not count a bun lockfile
inside a workspace member, after checking with a real bun that bun
never reads it (decision 2); close the held-name half in this change
(decision 3); for install scripts, prepare steps and the install's
environment, record the evidence from the shipped replicas here and
leave the sealed-layer observation to a follow-up (decision 4).

## Decision

For every package-name `extends` the probe now also reads the install's
record, and the manifests and every counted lockfile must say the same
thing. An external name must resolve only to registry copies, at least
one; a held name only to workspace links to a holder's folder, at least
one. Anything else is `ConfigGap::Unreadable`, tree-wide; the fix's own
change to such a file is `ConfigGap::ChangedByFix`. Because both sources
must agree, the rule holds whichever one a frozen install follows, so
known limit 7's open question (does `--immutable` accept a lockfile that
contradicts a range) decides nothing. The code is
`crates/boneli-verifier-replica/src/lockfile.rs` (the readers) and
`Closure::installs` in `tsconfig.rs`.

### D1. The counted lockfiles

For a configuration in folder C: every tracked regular file named
`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
`pnpm-lock.yaml`, `bun.lock` or `bun.lockb` in C or a folder above it,
outside `node_modules`. `tsc` looks up `node_modules/<name>` in C and in
every folder above it and nowhere else, so a lockfile below C or in a
sibling folder creates nothing on that path, and a lockfile inside a
`node_modules` folder belongs to a package, never to an install. Names
are exact bytes: `Yarn.lock` is no lockfile to any manager.

**Except** (decision 2) a `bun.lock` or `bun.lockb` in a folder P that is
a workspace member as bun finds one (Record): P holds a tracked
`package.json`, and the walk up from P's parent stops at the first
tracked manifest that has a `workspaces` key, whatever its value; that
manifest alone decides. P is a member only when that value is an array
of strings (or such an array under `workspaces.packages`), every pattern
in it can be told, one matches P relative to the manifest's folder,
every pattern made of literal segments only names a folder that holds a
tracked regular `package.json`, and every folder the patterns match
that holds a tracked `package.json` has a readable manifest with a
non-empty string `name`. bun then installs P from that workspace root
and never opens P's own lockfile. In every other case bun reads P's
lockfile, so it counts: the nearest key matches nothing (`["other"]`,
`[]`), is an object without `packages` or `null`, a matched folder has
no name, an empty one or one that is no string, or a literal pattern
names a folder that is missing or holds no `package.json` (bun gives the
root up in each), and a manifest on the way up or among the matched
ones that the probe did not read whole counts it too. So does a
`package.json` the tree holds as a link, a gitlink or an uncitable path
on the way up or in a folder the patterns match: bun follows a link and
reads the manifest it leads to, which the probe does not, so it cannot
tell whether bun keeps the root (it does for a named target or one
without the key, and gives it up for an unnamed member or a `workspaces`
key above P). A manifest without the key does not stop the walk, and P's
own key is never looked at, since bun starts above it. A folder without a
`package.json` is harmless only under `*`, which then matches nothing
there. The first version of this rule took any matching manifest above P
and checked no name; review run 1 of PR #387 showed four layouts where
bun reads the lockfile it dropped, and review run 2 four more (a literal
pattern's folder empty or missing, a matched `package.json` that is a
link, a link on the way up).
A pattern is matched only when it is made of literal segments and
whole-segment `*`, which matches exactly one segment not starting with
`.`; any other syntax (`**`, `?`, `[`, `{`, `!`, a `*` inside a segment,
a `\`, an empty, `.` or `..` segment, so a leading `./` or a trailing
`/`) cannot be told, and then P's lockfile counts. A Yarn or npm
lockfile in a member counts: Yarn berry makes a folder with its own
`yarn.lock` a project of its own.

A lockfile or settings name (D4) the base holds as a link, a gitlink or
an uncitable path in C or above is `Unreadable`.

### D2. The formats and their readers

- **Yarn berry** `yarn.lock`, `__metadata.version` 8 only, read as a
  fixed line format, never as general YAML: UTF-8, line feeds only (no
  carriage return, tab or byte order mark), blank and comment lines
  skipped, indentation a multiple of 2 that grows by 2 only after a
  `<key>:` with no value; at indentation 0 only `__metadata:` or a
  double-quoted key with no `\` and nothing after its `:`; every line
  `<key>:` or `<key>: <value>`, plain or double-quoted, a plain scalar
  never starting with a YAML indicator (`[ { ] } | > & * ! % @ \` ? ' " #
  , :`, `-` followed by a blank) and holding no `"`, `\`, ` #` or `: `;
  a duplicate key at indentation 0, or at 2 inside one entry, is refused.
  An entry's key is split into descriptors `<ident>@<range>` (a scoped
  ident runs to its second `@`) as Yarn 4 splits it: at every match of
  `/ *, */g`, so at a comma with any spaces around it or none
  (`Project.setupResolutions`, read in the `yarn-4.12.0.cjs` that
  Cal.diy ships: `f.split(uat)` with `uat=/ *, */g`). A split at `, `
  alone read `foo@npm:^1,my-base@npm:^1.0.0` as one descriptor of `foo`
  and missed a link of `my-base` (review run 1 of PR #387). Yarn stores
  each descriptor by its hash in a map, so a descriptor two keys hold
  resolves to the last entry; the reader refuses a file in which any
  descriptor appears twice, in one key or in two, instead of modelling
  that order. On Cal.diy's 300 parents, whose root lockfiles Yarn wrote,
  it changes no row of the count (Consequences).
  `resolution` (double-quoted) and `linkType` at indentation 2 are read
  and must be ASCII. Yarn classic (`# yarn lockfile v1`) is refused.
- **npm** `package-lock.json` and `npm-shrinkwrap.json`,
  `lockfileVersion` 2 or 3, through `boneli-json` (which refuses a byte
  order mark and a duplicate key): a `packages` key's part after its last
  `node_modules/` component is the name it installs (a key without one is
  a workspace folder); for version 2 also every key of the legacy
  `dependencies` tree npm 6 reads, nested ones included; version 3 with
  that tree is refused.
- **bun text** `bun.lock`, `lockfileVersion` 1: comments and trailing
  commas removed as for a `tsconfig.json`, then `boneli-json`; its
  top-level keys exactly `lockfileVersion`, `workspaces` and `packages`
  (any other, such as `overrides`, `patchedDependencies`,
  `trustedDependencies`, `catalog` or `configVersion`, is refused); a
  `packages` key is an install path whose last package name is the name
  it installs (`a/n` installs `n`), its value an array whose first
  element is `<ident>@<resolution>`.

Unreadable: Yarn classic, `pnpm-lock.yaml`, a counted `bun.lockb`, npm
`lockfileVersion` 1, every other Yarn berry version, a file over
`MAX_LOCKFILE_BYTES` (D5), and anything a reader refuses. Every prefix of
every reader's fixture gives a file or a refusal, never a panic
(`lockfile_readers_take_every_prefix`).

### D3. External and held names

What an entry installs its name as:

- **a registry copy**: Yarn `<name>@npm:<version>` with `linkType: hard`;
  npm a plain `version`, an `https://` `resolved` and an `integrity`,
  not `inBundle`, no `link`, no `name` other than the key's; npm's
  legacy tree a plain `version` with an `https://` `resolved`, not
  `bundled`; bun `["<name>@<version>", <string>, <object>, <string>]`.
  A plain version is ASCII letters, digits, `.`, `-` and `+`, starting
  with a digit (Cal.diy's `55.0.0-canary-20251230-fc48ddc` is one; a
  range, a tag, a path or a URL is none). An alias (`n@npm:other@^1`)
  installs another package and is no registry copy of `n`.
- **a workspace link** to a path: Yarn `<name>@workspace:<path>` with
  `linkType: soft`; npm `link: true` with a `resolved` path; npm's
  legacy tree `version: "file:<path>"`; bun
  `["<name>@workspace:<path>"]`. The path is joined to the lockfile's
  folder and must equal a holder's folder: `.` is the lockfile's own
  folder; an empty or absolute path, one with a `\`, an empty component
  (a doubled or trailing `/`) or a climb above the root names none.
- **anything else**: every other resolution or a missing field.

An external name passes only when every entry for it in every counted
lockfile is a registry copy and there is at least one. A held name
passes only when every entry is a workspace link to one of its holders'
folders and there is at least one: a registry copy of a held name, the
second half of #382, is `Unreadable`. No counted lockfile, or none with
an entry for the name, is `Unreadable`.

A held name must also be declared `workspace:` in every tracked manifest
that declares it (any of the four dependency tables): one plain range
anywhere is `Unreadable`, whatever the lockfile says, and so is a
`package.json` the tree holds as a link, a gitlink or an uncitable path,
anywhere: the probe does not read it, so it may declare one (review run
2 of PR #387). The lockfile check
alone assumes a frozen install. An install without `--immutable`,
`npm ci` or `--frozen-lockfile` resolves a range the lockfile no longer
matches on its own, so a manifest asking `^2.0.0` of a workspace package
at 1.0.0 beside a stale lockfile that holds only the workspace link
takes the registry's copy, which the probe never reads (review run 1 of
PR #387). Checking that the holder's version meets the range was
weighed and not taken: whether a met plain range links the workspace
depends on the manager and its settings (Yarn's
`enableTransparentWorkspaces`, which the `.yarnrc.yml` reader does not
read; npm's own placement of a package whose range the root link may
not meet, not checked here; each manager's prerelease rule), so it
would need a semver reader per manager and more settings.
`workspace:` with a range (the only `workspace:` form the manifest
reader keeps apart, ADR-101) decides by name: Yarn 4.12.0 resolves it
only to the workspace package of that name whose version the range
accepts, else throws `Workspace not found`
(`getWorkspaceByDescriptor` in Cal.diy's `yarn-4.12.0.cjs`; its
`accepts` reads `enableTransparentWorkspaces` for a plain range only),
and bun 1.3.14 and 1.1.45 fail the install (`app failed to resolve`)
on `workspace:^2.0.0` of a package at 1.0.0 (Record). npm was not
checked: what an npm install does with the protocol is known limit 4.
The cost is
nil where it was measured: on Cal.diy's 300 parents no row of the count
changes (Consequences), and at the pin its 6 declarations of
`@calcom/tsconfig` are `workspace:*`. Elsewhere it is not small. Every
repository that declares one of its own workspace packages by a plain
range (`*`, `^1.0.0`), in any of the four tables (`peerDependencies` and
`devDependencies` included) and in any manifest of the tree, a workspace
member or not, gets every fix whose configuration extends that package
inconclusive, however honest the fix: an npm workspace, a Yarn berry
repository with `nodeLinker: node-modules` whose transparent
workspaces link the range (the `"*"` that repositories migrated from Yarn
1 keep), and a bun workspace alike, even when their lockfile holds only
the workspace link. So does any tree that holds a `package.json` as a
link. The rule is deliberate: it trades those fixes for not modelling
each manager's range rule (above).

### D4. Install settings and the fix's change

The settings files in C or above, read once each under `MAX_PLACE_BYTES`
before the lockfiles:

- `.yarnrc.yml`, by a strict top-level reader (a top-level line is a
  comment, blank, or `<key>:` / `<key>: <value>` with a plain ASCII key;
  deeper lines only under a key with no value, and skipped; a value that
  starts with `[` or `{` must close on its line; a duplicate key is
  refused): `Unreadable` when it sets `plugins` or `packageExtensions`,
  or `nodeLinker` to anything but `node-modules` (plain or quoted). Every
  counted `yarn.lock` needs a `.yarnrc.yml` at or above its own folder
  that sets `nodeLinker` (Yarn's default is Plug'n'Play).
- `.npmrc` (INI lines): `Unreadable` when a key, its quotes and a `[]`
  end removed, lowercased and with `_` read as `-`, is `pnpmfile` or
  `global-pnpmfile`.
- `bunfig.toml`: `Unreadable` by its name, never read (bun's install
  settings, not modelled).

`.pnpmfile.cjs` and `pnpm-workspace.yaml` stay tree-wide gaps as in
ADR-101. A fix that adds, changes or removes a lockfile name, a
`.yarnrc.yml`, an `.npmrc` or a `bunfig.toml` in C or above is
`ChangedByFix` (the probe on its own; the patch policy of ADR-013
refuses most of these names before the probe runs, but not
`bunfig.toml`).

### D5. The numbers

Every read shares the probe's one budget, `MAX_IMPORTER_READS` = 3,670
(ADR-091 D5: the time the slowest Cal.diy gate leaves over the slowest
measured read on CI, `r_max` = 19.7 ms). A lockfile is larger than the
files that budget was measured on, so it is charged by its size:

- **`LOCKFILE_BYTES_PER_READ` = 194,460** = `floor(0.0197 s / (t ×
  2.14))`. `t` is the slowest time per byte measured on the dev host in
  `heavy.slice`, 20 runs per file of the two `git` calls
  `GitCli::read` makes (`ls-tree`, then `cat-file --batch`) plus the
  reader: Cal.diy's `companion/bun.lock` (354,529 B) at 16.8 ms, so
  `t` = 47.339 ns/B; Cal.diy's root `yarn.lock` (1,498,966 B) took at
  most 34.9 ms (23.3 ns/B) and Twenty's (1,762,893 B) 45.3 ms (25.7
  ns/B). 2.14 is ADR-091's ratio of `r_max` on CI to the dev-host
  estimate it was planned on (19.7 / 9.2 ms).
- **`lockfile_charge(b)` = `max(1, ceil(b / 194,460))`**: Cal.diy's root
  `yarn.lock` costs 8 reads, `companion/bun.lock` 2, Twenty's root
  `yarn.lock` 10.
- **`MAX_LOCKFILE_BYTES` = 6 MiB (6,291,456 B)**, inclusive: the largest
  whole MiB whose charge is at most 36 reads = `floor(3,670 / 100)`,
  1 % of the budget, so a configuration that counts `k` lockfiles gives
  up at most `k` % of the scan; 6 MiB costs 33, 7 MiB would cost 38. It
  is 3.6 times the largest shipped lockfile (Twenty's). A larger bound
  shrinks the scan and raises `TooManyDropped`; a smaller one makes large
  lockfiles `Unreadable`.

Before a lockfile is read the probe needs `lockfile_charge(MAX_LOCKFILE_BYTES)`
= 33 reads left, else it stops with `TooManyDropped` and reads nothing;
then it charges `lockfile_charge` of the size read, at most those 33.
So no read ever goes past the budget. A settings file costs one read.
Every file of the record is read once per probe and kept by path, so two
configurations under one lockfile charge it once.

### D6. What stays outside (decision 4)

An install script, a prepare step or the install's environment can
still link a folder at `node_modules/<name>` that the lockfile does not
name. The probe does not see them. The shipped replicas that declare
code checks, so the only ones where the probe runs, give none that
does (`replicas/*.toml` at this change):

- Cal.diy installs with `yarn install --immutable --mode=skip-build`
  and `YARN_ENABLE_SCRIPTS=false` (no dependency's script, not the
  repository's `postinstall`). Its other prepare steps run Prisma's
  `migrate diff` (prints SQL), Prisma's client `postinstall.js` (writes
  under `node_modules/.prisma`), link `node_modules/.vite-temp` and patch
  one file of `node_modules/jsdom` (`Window.js`, ADR-090). `.prisma` and
  `.vite-temp` cannot be package names (they start with `.`), and jsdom
  is no `extends` target.
- Twenty installs with `yarn workspaces focus`, `YARN_ENABLE_SCRIPTS=false`
  and `YARN_ENABLE_IMMUTABLE_INSTALLS=true`; its other prepare steps
  install tools into folders of their own (`boneli-tools`, `boneli-lint`,
  `/tmp/boneli-types`), none of them at or above a configuration of the
  tree.
- Documenso (`npm ci --ignore-scripts`, `patch-package`, a link of
  `node_modules/.prisma`) declares no code checks, so the probe never
  runs there.

A replica configuration of an agent or an operator can add such a step;
observing what the install actually linked in the sealed dependency
layer is the follow-up of decision 4.

## Consequences

- **Cost on Cal.diy** (Record): on the 300 commits of ADR-091 and
  ADR-101, 29 inconclusive against 15 on `main`. The 14 new ones all
  change the root `yarn.lock` (2 also `.yarnrc.yml`), so they are
  `ChangedByFix`; each also changes a file of ADR-013's
  `DEPENDENCY_FILES`, so the patch policy refuses all 14 before the
  probe ever runs. On the 285 commits that change none of those files
  the result is unchanged row for row: 15 inconclusive, the same 15, with
  10 or 12 more reads before the scan (the root `yarn.lock` 8, `.npmrc`
  and `.yarnrc.yml` 1 each, `companion/bun.lock` 2 where it exists); the
  most reads before the scan rose from 188 to 200 of 3,670.
- **Twenty** (counts only, ADR-077 D7): its root `yarn.lock` is Yarn
  berry `__metadata.version` 10, which D2 does not read. At the pin none
  of its 76 configuration files extends a package name (all 43 `extends`
  values are relative paths), so the probe reads no lockfile there and
  nothing changes. A Twenty configuration that extends a package name
  would make every gated fix there inconclusive until version 10 is read.
- bun 1.3.14 writes a top-level `configVersion` into `bun.lock`, which D2
  refuses; Cal.diy's `companion/bun.lock` predates it. A repository with
  a newer `bun.lock` gets every gated fix inconclusive once a
  configuration extends a package name.
- A Yarn classic, pnpm, Plug'n'Play or `bunfig.toml` repository, one with
  a Yarn berry version other than 8 or npm `lockfileVersion` 1, or one
  with no lockfile, gets every gated fix inconclusive once a
  configuration extends a package name. Sound, and not measured beyond
  Cal.diy and Twenty.
- **Known limits.**
  1. Install scripts, prepare steps and the install's environment (D6).
  2. The workspace pattern matcher reads only literal segments and
     whole-segment `*`; a member under another pattern keeps its bun
     lockfile counted, which can only make a fix inconclusive (but for
     the exception of limit 3).
  3. The bun member exception models bun's walk as bun 1.3.14 and 1.1.45
     behave on the layouts of the Record; a bun version that walks
     otherwise is not covered. Where the probe errs on the side of
     counting (an unreadable manifest above, which bun skips; a
     `package.json` link whose target is named or has no `workspaces`
     key, which bun follows and keeps the root), a fix can only become
     inconclusive, with one exception QA found: where a member's own
     lockfile is the only record of the extended name, counting it makes
     the name an external base, so the same layout without the link is
     `Unreadable` and with it the scoped gap. A fix cannot add the link
     or the lockfile (`ChangedByFix`), and the layout needs a root
     lockfile without the name's entry, which a frozen install refuses.
  4. A held name declared `workspace:<range>` under npm: npm was not
     checked (D3); a lockfile that holds only the workspace link and a
     frozen `npm ci` keep it sound.

## Alternatives considered

- **Observe what the install linked** in the sealed dependency layer,
  through a new `Replica` method. It would also see install scripts and
  prepare steps, but it is a port change (contract clause, in-memory
  adapter, mutant, pod adapter), and the 300-commit measurement cannot
  evaluate it without a prepared replica per parent. It is the follow-up
  of decision 4.
- **More formats** (Yarn classic, pnpm's YAML with flow mappings,
  `bun.lockb`): two more grammars and a binary format, for repositories
  none of the shipped replicas is (decision 1).
- **A manifest-only rule for held names**: keeps known limit 7's second
  half open.
- **No member exception**: every gated Cal.diy fix inconclusive, since
  embed-core's `bun.lockb` sits above a configuration that extends
  `@calcom/tsconfig` (decision 2).

## Accept when

The operator accepts at STOP 2 of #382 the 300-commit count (29 of 300
against 15 on `main`; 15 of the 285 that change no dependency file, the
same 15) and that Yarn berry `__metadata.version` 10 (Twenty's) and a
`bun.lock` with `configVersion` (bun 1.3.14's) stay unreadable.

Accepted at STOP 2 of #382 (2026-12-20): the count as stated; the
unreadable Yarn berry version 10, `bun.lock` with `configVersion` and
npm `workspace:` (known limit 4) are #391; known limit 1 (install
scripts, prepare steps, the install's environment) is #390.

## Record

- **bun** (decision 2), rootless podman with `--network none`, images
  `oven/bun:1.3` (bun 1.3.14, writes `bun.lock`, digest
  `sha256:e10577f0db68676a7024391c6e5cb4b879ebd17188ab750cf10024a6d700e5c4`)
  and `oven/bun:1.1.45` (writes `bun.lockb`, digest
  `sha256:d6ad4d3280d3e7e92b793a924105d68766d60b1f36709f4cee11bc8737782621`).
  Fixture: a root `package.json` with `workspaces: ["pkgs/*"]`, members
  `pkgs/a` (a `file:` dependency) and `pkgs/b`, `pkgs/a`'s lockfile
  written by an install of its own first. With the member's lockfile at
  mode 000, `bun install` run in `pkgs/a` exits 0 with no `EACCES`,
  writes the root lockfile and leaves the member's file with the same
  inode, time and mode; with it replaced by garbage, `bun install` and
  `bun install --frozen-lockfile` there exit 0 with no parse error and
  leave it unchanged. The control without a workspace root fails with
  `EACCES` and `failed to parse lockfile`. Both versions alike.
  **The walk** (review run 1 of PR #387), same images, `--network none`:
  a root `package.json` with `workspaces: ["pkgs/*", "tools/sub"]`,
  members `pkgs/cfg` and `tools/sub` (a `file:` dependency), garbage
  written to `tools/sub/bun.lock` (1.3.14) or `tools/sub/bun.lockb`
  (1.1.45), `bun install` run in `tools/sub`. bun read the member's file
  (`error: Unexpected GARBAGE` / `InvalidLockfile: failed to parse
  lockfile`, no root lockfile written) when `tools/package.json` had
  `workspaces` `["other"]`, `[]`, `{"nohoist": ["x"]}` or `null`; when
  `tools/sub` had no `name` or `""`; and when another matched member had
  no `name` or a number. It ignored the file (installed from the root,
  root lockfile written) in the control, with `tools/package.json`
  without the key, with `{"packages": [...]}` at the root, with a root
  manifest without `name`, with a folder under `pkgs/*` holding no
  `package.json`, with `tools/sub` holding a `workspaces` key of its own,
  and with a non-object `tools/package.json` (`[]`); with
  `tools/package.json` `workspaces: ["sub"]` it installed from `tools`.
  Two members of one name made both versions fail (`Workspace name ...
  already exists`). Both versions alike in all 17 layouts.
  **Literal patterns and links** (review run 2 of PR #387), same images
  and method: bun read the member's file when a literal pattern of the
  root (`docs`, `vendor/zzz`, `vendor/(x)`, `vendor/+(x)`, `vendor/@x`,
  `vendor/a|b`) named a folder that is missing or holds no
  `package.json` (bun has no extglob: `vendor/+(x)` beside a named
  `vendor/x` fails too), when a `package.json` under `pkgs/*` was a link
  to an unnamed manifest, and when `tools/package.json` was a link to a
  manifest with a `workspaces` key (`["other"]`, and also `["sub"]`). It
  installed from the root when the literal folder held a named manifest,
  under `*` over a missing or empty folder, when the linked member was
  named and when the linked `tools/package.json` had no key.
  **`workspace:` with an unmet range** (D3): a root with workspaces
  `pkgs/cfg` (`@acme/cfg` 1.0.0) and `app` declaring `workspace:^2.0.0`;
  `bun install` exits 1 with `app failed to resolve` and links nothing,
  in both versions.
- **tsc**: `tsc --showConfig` on a fixture whose `app/tsconfig.json`
  extends `my-base/base.json`, with no `app/node_modules` and a root
  `node_modules/my-base` linked to `vendor/my-base`, shows that folder's
  options (its `outDir` resolved from `vendor/my-base`), in TypeScript
  5.7.3 and 6.0.3 (the host's copies, `node:22-slim`, `--network none`;
  5.9.3, ADR-101's version, was not at hand and lies between them).
- **The rule on `main` and here.** The gate tests of #382
  (`tests.rs`) were run on `main`'s code before any of this change: 19
  shapes that must now be `Unknown` silently `Passed` there (six lockfile
  links of an external name, three missing or empty lockfiles, seven
  settings, the held name with a registry copy beside its workspace link,
  two `bun.lockb` controls), and a failing read of a lockfile gave no job
  failure. The 15 shapes that must still pass passed on both.
- **The 300 Cal.diy commits**: ADR-101's harness on `main` reproduces its
  last run byte for byte (15 / 300); with this change see Consequences.
  Peak RSS of the whole run 23 MB. After the fixes of review run 1 of
  PR #387 (the bun walk, the Yarn split, the held-name declarations)
  the harness gives the same 300 rows byte for byte (29 / 300; 15 / 285
  on the commits that change no dependency file), and so it does after
  those of review run 2 (literal patterns, `package.json` links).
- **D5**: as above; a synthetic Yarn berry file of exactly 6 MiB (23,651
  entries) read and parsed in 86.6 to 132.5 ms outside the shared slice,
  peak RSS 22.7 MB. Inside `heavy.slice`, shared with other work at a
  load of 10, the same read took up to 1.09 s and the smallest file was
  still the slowest per byte (546 against 173 ns/B), so `t` from the
  smallest file covers the largest whichever the load.
- **Mutants**, hand-applied, each killed by the named test: no lockfile
  check for an external base (`lockfile_linking_an_external_name_is_unknown`);
  "at least one entry" dropped (`external_base_without_a_lockfile_is_unknown`);
  only the nearest lockfile counted, a lockfile below C counted, the member
  exception for every format, the Plug'n'Play default and `bunfig.toml`
  ignored (`counted_lockfiles_table`); the member's `package.json` check
  dropped (`member_bun_lockfile_table`); `*` across segments or on a dot
  segment (`workspace_pattern_table`); Yarn `linkType` unchecked, an
  alias taken as a registry copy, only the first descriptor split
  (`yarn_berry_entries_table`); a duplicate key accepted
  (`yarn_berry_refusals_table`); npm `link` ignored, the version 2
  legacy tree unread (`npm_lockfile_table`); a bun top-level key
  accepted (`bun_lockfile_table`); the held-name check skipped
  (`held_name_registry_copy_is_unknown`); `plugins`, `packageExtensions`
  ignored (`yarnrc_table`); `pnpmfile` ignored (`npmrc_table`); `>=` for
  `>` at the size bound (`lockfile_size_bound`); no reservation, `<=`
  for `<` at it (`lockfile_reads_share_the_budget`); a lockfile read
  twice (`lockfile_read_once`); the fix's change to install files
  ignored (`install_files_changed_table`). 26 of 26; two survived the
  first round (only the nearest lockfile counted; `bunfig.toml` read
  instead of refused by its name) and the table gained the row and the
  assertion that kill them.
  After review run 1 of PR #387, 7 more, each killed: names of matched
  folders unchecked and the walk going on past a key the probe cannot
  read (`member_bun_lockfile_table`, `bun_walk_from_a_member_table`), an
  empty name taken, an unread manifest on the way up skipped
  (`member_bun_lockfile_table`), the split at `, ` alone
  (`yarn_berry_entries_table`, `yarn_key_split_as_yarn_splits`), a
  repeated descriptor accepted (`yarn_berry_refusals_table`), the plain
  range of a held name accepted (`held_name_declarations_table`,
  `held_name_plain_range_is_unknown`). An untellable pattern among the
  matched folders read as a member is equivalent: it already fails P's
  own match.
  After review run 2 of PR #387, 5 more, each killed: a `package.json`
  link on the way up skipped, a literal pattern's folder unchecked, a
  matched `package.json` link skipped, a literal check that also takes
  `*` patterns (`member_fails_closed_table`; the literal one also
  `bun_member_fails_closed_table`), a `package.json` link ignored by the
  held-name rule (`held_name_beside_a_linked_manifest_is_unknown`). The
  eight layouts of `bun_member_fails_closed_table` (four, with `bun.lock`
  and with `bun.lockb`) and the linked manifest all passed on the PR head
  before that fix.
