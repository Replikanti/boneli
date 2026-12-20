# ADR-101: The per-fix probe reads the module configuration

- Status: accepted
- Date: 2026-12-19

#347. ADR-091 D4 gives every unchanged file a fix stopped importing a
pod of its own, a U pod, so a check that no longer reads that file is
seen. Its known limits 6, 7 and 8 name four ways a dropped import still
goes unseen, and its known limit 4 names one way it stays inconclusive
for good:

1. **Configuration.** The resolution rules read module paths and the
   `package.json` files, not `tsconfig.json`: a `paths` entry, a `baseUrl`
   or a Node `imports` field can send an import to a file its string does
   not name, and an added file can take an import's resolution through
   them.
2. **A dropped target that setup rewrites.** Its U pod's run after setup
   sees no plant, which is no evidence (ADR-091 D6), so the check reads
   `Passed` with the file unseen.
3. **`allowJs`.** In a TypeScript-only tree a dropped `.js` target gets
   the lint's plant only, so a `.ts` file reached only through it can
   leave the typecheck unseen.
4. **A repaired import.** A fix that replaces an import that named no
   file on the base is `Unknown(DroppedUnplantable)` for good.

This ADR amends ADR-091 D4 (what a specifier resolves to, which added
files shadow which, the `allowJs` walk), D5 (the read order inside the
one budget, not the numbers) and D6 (one more judge row). Nothing else
changes: no port, no run-log version, no new status or report label.
Every new fail-closed outcome is the existing
`Unknown(DroppedUnplantable)`, "the fix may hide an unchanged file the
probe cannot plant".

## Context

**Cal.diy at the pinned commit `ae027bb7`** (read for the plan): 34
files by the names the code checks refuse a fix to change
(`tsconfig.json`, `jsconfig.json`, `tsconfig.<name>.json`), 37 with the
`extends` targets in `packages/tsconfig/`; 21,200 B in all, the largest
2,882 B. All 37 parse once comments and trailing commas are removed (35
are strict JSON). 29 use `extends`: 27 to `@calcom/tsconfig/*`, a
workspace package, and 2 relative, none to an external package. 16 set
`baseUrl`, 15 set `paths`; no `paths` entry has several targets, and
none uses `rootDirs`, `moduleSuffixes` or `${configDir}`. Case 1 is not
latent there: `packages/platform/atoms/tsconfig.json` maps
`"@calcom/platform-utils": ["../constants/index.ts"]`, a file that
package's manifest does not name, and `packages/platform/libraries`
maps `@calcom/lib/server/i18n` to its own `i18n.ts`. `allowJs` is set
in `packages/tsconfig/nextjs.json`. None of the 119 `package.json`
files has `imports`; the two names without a scope are
`calcom-monorepo` and `WipeMyCal`.

**One program compiles another package's files.** `apps/web`'s program
compiles `packages/features` files it reaches by import under its own
`"~/*": ["modules/*"]`, while `packages/features/tsconfig.json` maps
`"~/*": ["./*"]`. Which configuration resolves an import depends on the
program, not on the file, so the configuration nearest a file is not the
one that resolves it.

The operator decided at STOP 1 of #347 (2026-12-18), each option as
recommended: (1) the union of every configuration, not the nearest per
file; (2) what the probe does not model fails closed; (3) a dropped
target setup changed is `Unknown`, not `SetupChangedPlace`; (4) the
`allowJs` walk to the TypeScript files behind a `.js` target, each with
a pod of its own; (5) a repaired import stays `Unknown`, and this ADR
states why. At STOP 2 (2026-12-18), on the measured cost of decision 2
(129 of 300 Cal.diy fixes, Consequences), the operator scoped the gap of
an external base to what its configuration compiles, where that
configuration's own closure sets `include` or `files`, and left how the
other gaps are scoped to this ADR (D1, "Gaps").

## Decision

### D1. The module configuration, as a union (case 1)

When the fix drops a specifier or adds a script or a link, the probe
reads, after the `package.json` files and inside the same budget (D4),
every tracked file of the base whose last component is a configuration
name, outside any `node_modules` folder, in ascending path order, and
the closure of their `extends` and `references`. Each file is read once
from the base's checkout and parsed as `tsc` reads it: a byte order
mark skipped, `//` and `/* */` comments outside strings removed (a line
comment ends at a line feed, a carriage return, U+2028 or U+2029), a
`,` before `}` or `]` removed; then `boneli-json` under the size bound of
every probed file (`MAX_PLACE_BYTES`). Every gated fix adds its
reproduction test, a script, so in the gates the configuration is read
for every fix.

- **`extends`** (a string or an array), after every `\` is read as
  `/` (`tsc`'s `normalizeSlashes` comes before its relative test; review
  run 2 of PR #367, finding 1): a path starting with `./` or `../` as
  written, else with `.json` appended (as `tsc` 5.9.3: the written path
  wins when that file exists); a package name, split as `tsc`'s
  `parsePackageName` splits it (the first component, the first two after
  an `@`), through the manifests of exactly that name, which stand for
  the link setup makes, as ADR-091 D4 takes them for imports. A package
  with `exports` is read through `exports` alone (`tsc`'s
  `loadModuleFromExports`; review run 2, finding 2): the key equal to the
  subpath, else every `*` key it matches and every key ending in `/` it
  starts with, the strings under every condition and alternative, each
  target only when it starts with `./`, ends in `.json` and has no `.`,
  `..` or `node_modules` component after that (else `tsc` reads no file
  from it). Without `exports`, for the bare name the file the manifest's
  `tsconfig` field names, then `<folder>/tsconfig.json` (`tsc`'s
  configuration lookup reads that field and falls back to the default, so
  the union holds both; review run 1 of PR #367), and for a subpath
  `<folder>/<rest>`; for each such path `p`, `p` and `p` with its last
  extension replaced by `.json` when its name has a `.`, `p.json`,
  `p/tsconfig.json` (`loadModuleFromFile`, then the folder). A package's
  candidates are a union: every tracked one is read.
  **`references[].path`**: the file when it ends in `.json`, else the
  folder's `tsconfig.json`; each referenced file is read as a
  configuration of its own.
- **What it takes**, for each configuration `tsc` may run (every
  discovered file and every referenced one) over its `extends` chain:
  each `baseUrl`, from the folder of the file that sets it, and each
  `paths` entry, every target taken both from every `baseUrl` of the
  chain and from the folder of the file that declares `paths`. `tsc`
  takes the effective `baseUrl` when one is set and that folder
  otherwise; a child's `baseUrl` re-bases an inherited `paths`, so the
  union holds both. `${configDir}` is the running configuration's
  folder. A `baseUrl` or target that is absolute, has a scheme or a
  drive, or climbs above the root names nothing. Node `imports` (keys
  starting with `#`) are read from the manifests the probe already
  reads.
- **What it adds to `resolve_import`.** For a specifier that is not
  relative and not absolute (`tsc` maps neither), the files at: every
  target of every `paths` key that is the specifier or whose one `*`
  captures a part of it, empty included; `<baseUrl>/<specifier>` for
  every `baseUrl`, so a bare name of one component (`config`) under a
  `baseUrl` names `<baseUrl>/config.ts` and its other candidate names;
  for a `#` specifier, the `imports` targets of every manifest at or
  above the importer's folder (Node takes the nearest; the union holds
  it). `tsc` puts no empty capture into a target: the target keeps its
  `*` as written, so an empty capture gives both spellings. Nothing is
  ever taken away, so no target ADR-091's rules find is lost. A `#`
  specifier the `imports` fields map to a tracked file is named; one that
  maps to none, or that a manifest the probe could not read may map,
  stays unnamed and `Unknown`. A `paths` or `baseUrl` hit adds its files
  but names nothing ADR-091's rules leave unnamed (review run 1 of PR
  #367): the union cannot tell which programs compile the importer, and
  a program whose configuration lacks that entry resolves the specifier
  by the rules, to a file they cannot name, such as one setup generates
  (known limit 3). A specifier the rules name, or call external, stays
  named.
- **Shadowing.** An added file at one target of a `paths` entry, with
  capture `w`, shadows the base files at every other target with `w`
  (either order of precedence, as ADR-091 D4 takes for folder
  siblings), the key with `w` under every `baseUrl`, and the workspace
  package that key names. A fix that adds a script or a link at, at a
  candidate name of, or beneath `<baseUrl>/<n>`, where `n` is the name of
  a manifest without a scope, may take that package's import ahead of
  `node_modules` (`takes_a_bare_package_name`, the unscoped twin of
  ADR-091's `@scope` rule), and its file is named by the manifest's
  entry, not its path: `Unknown(DroppedUnplantable)`.
- **Gaps.** What the probe does not model makes every probed check
  `Unknown(DroppedUnplantable)` on a fix that drops a specifier or adds
  a script (decision 2), wherever in the tree it does so: `rootDirs`
  with two or more folders, `moduleSuffixes` with an entry other than
  `""`, a closure file the fix changes or removes (a fix cannot change a
  discovered configuration, the code-check name rule refuses it, but an
  `extends` target may have any name), a change at an `extends` candidate
  `tsc` looks at (review run 1 of PR #367: for a relative path the
  candidates up to and including the one the base resolves to, both when
  it resolves to none, so an added `base` ahead of a tracked `base.json`
  counts; for a package name every candidate; a folder above one counts
  too, as a link added there leads `tsc` elsewhere), an `extends`
  candidate beneath a folder the base holds as a link (`tsc` follows the
  link to a file the probe does not read and the fix may edit; the probe
  does not follow links), a `tsconfig` field that names nothing of the
  tree, an `extends` the probe cannot resolve to a tracked file as `tsc`
  does (review run 2 of PR #367; only a bare name declared with a
  registry range is an external base, below): an absolute path (the
  checkout is `/workspace` in a pod, so it may name a tracked file), a
  drive or a scheme, `.` and `..` (a relative module to `tsc`, the
  folder's own or the parent's `tsconfig.json`), `#` (a subpath import
  `tsc` resolves through the nearest manifest's `imports`, review run 3
  of PR #367), an empty name, a name with an empty, `.` or `..`
  component, a relative path that names no tracked file, a name a
  manifest holds that gives no tracked candidate, a package step the
  probe does not model exactly (review run 3: a package with
  `typesVersions`, which `tsc` applies to the bare name's lookup too;
  an `exports` target, of a key that matches, that does not start with
  `./`, holds a `.`, `..` or `node_modules` component or does not end in
  `.json`, since `tsc` reads `<stem>.json` for a `.js`, `.ts` or `.d.ts`
  target; a `tsconfig` field or a subpath whose last component has an
  extension other than `.json`, since `tsc` replaces `.js` and `.ts`,
  strips `.d.ts` whole and cuts an unknown one at its last `.` before it
  tries `.json`), a `package.json` at a candidate folder (`tsc` would
  follow its `tsconfig` field), an `exports` key with two `*` or a `*`
  key whose head and tail overlap in the subpath, any package name while
  a tracked `package.json` could not be read (it may hold that name), a
  package name that a tracked file, a link or a path the fix changes
  holds at `node_modules/<name>` in the configuration's folder or above
  it (`tsc` looks there before any link setup makes), a package name an
  install may link to a folder of the tree (review run 3: a manifest
  declares it `file:`, `link:`, `portal:`, as a `workspace:` or `npm:`
  alias, as a git or tarball URL, a path or a value that is no string;
  a key of `overrides`, nested ones included, `resolutions`,
  `pnpm.overrides` or `pnpm.patchedDependencies` names it, that is holds
  it with no package-name character beside it; or the tree holds a
  `pnpm-workspace.yaml` or a `.pnpmfile.cjs`, where pnpm takes overrides
  and rewrite hooks the probe does not read), and an unreadable
  configuration:
  a file missing, over the size bound, not parsable, not an object,
  reached again by a cycle, an option (`include` and `files` among
  them) of the wrong type, a `paths` key or target with two `*`, or a
  configuration name the base holds as a link, a gitlink or an
  uncitable path. The first such gap ends the reading.
- **An external base** (STOP 2; the positive rule of review run 3 of PR
  #367): an `extends` that is a bare package name no tracked manifest
  holds and that a tracked manifest in the configuration's folder or a
  folder above it declares with a registry range, a semver range or a
  dist-tag (only the characters ranges and tags are written in, no `:`,
  `/`, `\` or `@`, no leading `.`, no tarball end), while no manifest
  declares it in another form or `workspace:`, no override key names it,
  every tracked manifest was read, no `node_modules` copy above holds it
  and the tree holds no pnpm workspace file or hook (all of these
  unreadable above). Then an install takes it from the registry, the
  file `tsc` reads is the registry's copy, and no fix can change it; the
  scoping rests on that alone. Every other form is an unreadable
  configuration (review run 2: a missing path and an absolute path were
  external bases before; review run 3: a name declared nowhere at or
  above the configuration, or one an install may link to a folder, was
  external too, so a fix that edited that folder's file passed). Cal.diy's
  `companion/package.json` declares `expo` as `55.0.0-canary-20251230-fc48ddc`,
  an exact registry version, so its gap stays scoped. `tsc` takes `include` and `files` from the child when
  the child sets them, each apart, and every other option from the
  base when the child does not set it; a child's `paths` replaces the
  base's whole, and so does its `baseUrl`. An `extends` array is applied
  in order, so a later entry's `include` or `files` replaces an earlier
  one's, and the child's own value wins over all (an empty list too;
  `applyExtendedConfig`, checked on `tsc` 5.9.3 in review run 1 of PR
  #367). So the base can still give `rootDirs`, `moduleSuffixes`,
  `baseUrl`, `paths` where the child sets none, and the module rules of
  every file the configuration compiles, and it can name what it
  compiles unless a file the probe read gives the configuration its
  `include` or its `files` under that merge: the child itself, or an
  `extends` entry after every external one on its path, by the same rule
  recursively (an entry whose package candidates disagree counts as
  external). The gap is therefore:
  - **tree-wide** where no read file gives the configuration its
    `include` or its `files` (an external base later in an array
    replaces the tracked `include` before it; review run 1 of PR #367,
    finding 4), or where one of the closure's `include` or `files`
    values cannot be bounded (absolute, a scheme or a drive, a `\`,
    which `tsc` reads as `/`, a climb above the root, or a `..` after a
    wildcard, which can lead anywhere);
  - else **scoped**: its scope is the configuration's folder and, for
    every `include` and `files` value of the closure, taken from the
    folder of the file that sets it (`${configDir}` the
    configuration's folder), the components before the first that holds
    `*` or `?`. A file at or beneath a scope may be compiled under
    options the probe did not read. A fix is
    `Unknown(DroppedUnplantable)` when it drops a specifier in a file
    there (the import that configuration resolves), adds a script or a
    link there (a file its options may let take an import's
    resolution), or has a dropped target there, also one the `allowJs`
    walk (D3) reaches (an edge into what it compiles, whose other edges
    the probe cannot resolve). An edit there that drops no specifier and
    adds nothing changes no import of that configuration, so it counts
    for nothing: every import it keeps resolves as on the base under any
    options. A scoped gap does not end the reading, and the
    configuration's own `baseUrl` and `paths` join the union as any
    other's.
  The other gaps stay tree-wide: `rootDirs` reaches folders the
  configuration's scope does not hold (an added file in one may take an
  import in another), `moduleSuffixes` sits in a configuration the
  probe read whole and costs nothing on any measured base, a changed
  closure file is the fix's own choice, and an unreadable file shows no
  `include` to bound it.

### D2. A dropped target setup changed (case 2)

A dropped target's U pod in which setup changed the file makes that
check `Unknown(DroppedUnplantable)` when it runs after setup. It is row
2b of the judge, right after `ProbeBroken`; `SwitchedOff` (row 1) still
comes first. The importer's U pod keeps making no claim (ADR-091 D6).
`SetupChangedPlace` would pass the gate with a label, but the fix
chooses which import it drops, and a file setup rewrites is a property
of the base it can pick at no cost, the argument of ADR-091's review
run 2 for unplantable targets; so the label would be a pass with the
file unseen.

### D3. The `allowJs` walk (case 3)

Where the typecheck is probed and its family is TypeScript alone, a
dropped `.js` (`.jsx`, `.mjs`, `.cjs`) target is read as a conduit, also
when no probed check covers it: its `import_specifiers` resolve over the
base by D1's rules; every result the fix leaves unchanged and keeps is
a dropped target when it has a TypeScript name and is walked the same
way when it has a JavaScript name. Each file is read at most once (the
bytes of a conduit that is a lint target too are reused). An unnamed
specifier in a conduit, or a conduit that is not UTF-8, is
`Unplantable`; more targets than the free slots, or the read bound
reached, is `Over`. Targets keep ascending path order. In a tree where
the typecheck reads JavaScript too, the `.js` target carries the type
plant itself and no walk is needed.

The walk reads a conduit's tracked bytes; setup may rewrite it in a pod,
and then the files the typecheck reaches through it are not the ones the
walk derived (review run 1 of PR #367, finding 6). So every probe pod of
the fix, place and unchanged alike, also gets each conduit the walk read
as a `ProbeFile` whose planted bytes are its own: the adapter writes them
around the check runs as any other and names the conduit in `skipped`
when setup left other bytes there. A conduit so named in any pod makes
the typecheck, when it runs after setup, `Unknown(DroppedUnplantable)`,
row 2b of D2, also for a conduit that reached no file or that no probed
check covers. No port changes: a planted file equal to its base is a
file the contract already writes and compares. The cost is the
adapter's writes and read-backs of each conduit in each pod; none of the
300 measured fixes walks a conduit (Record).

### D4. The budget

The configuration and conduit reads are the same `Git::read` as the
others, of files smaller than the scripts ADR-091 D5 timed (Cal.diy's
largest configuration 2,882 B), so they count in the same
`MAX_IMPORTER_READS` = 3,670 with checked arithmetic, and `r_max` and
the bound need no new derivation. The order inside it is: the
`package.json` files, the configuration files, the dropped targets and
conduits, the importer scan with what is left. A step that would need
more than is left is `Unknown(TooManyDropped)`, with no read past it.
On Cal.diy a fix that adds a script reads 119 manifests and 37 to 40
configuration files before its targets; the most any of the 300
measured fixes read before the scan is 186 (Record), so the scan,
already cut by the bound (4,991 candidates), reads up to 186 fewer.

### D5. A repaired import stays `Unknown` (case 4)

A fix that replaces an import that names no file on the base gives
`Unknown(DroppedUnplantable)`, as ADR-091 has it; the probe cannot tell
whether the old specifier named a file in a pod. Two other sources of
evidence were weighed:

- **The base typecheck's `TS2307` line** (rejected). Cal.diy's typecheck
  runs 9 `tsc` projects in sequence, and the first two write
  `packages/trpc/types/`, which later ones read; a file reached from two
  projects resolves its aliases under each one's `paths`, so one `TS2307`
  line shows the import unresolved in one project, not in all. Output
  would also promote a verdict, where ADR-091 D2 lets output only
  demote. And the 300-commit measurement cannot see it without running
  `tsc` at each parent.
- **A static proof that the specifier names nothing** (not taken here):
  its candidates are finite once the configuration is read, but a pod
  holds more than the tracked tree: files pod B's open added and
  everything beneath a dependency mount. It needs a new `Replica` method
  for the mounts and pod B's `OpenAdded` in the probe, a second change
  of its own.

The cost is 3 of the 300 measured fixes (1.0 %: `7ee01c04`,
`f8abce44`, `7840cc3a`), each repairing an import a refactor broke; one
of them sits in `packages/platform/atoms`, under none of the 9 project
folders, where even a `TS2307` line would say nothing.

## Consequences

- More dropped targets (every target a configuration gives), so more
  U pods and more `TooManyDropped`; the configuration is read on every
  gated fix.
- **The cost depends on the base's configuration** (Record). On the 300
  recent Cal.diy fix commits of ADR-091's Record: 15 inconclusive
  (5.0 %, from 14 on `main`). 122 of the 300 parents hold
  `companion/tsconfig.json` (an Expo app Cal.diy carried from
  2025-12-03 to 2026-02-16), which extends `expo/tsconfig.base`, a file
  of an npm package that no tracked file holds and that
  `companion/package.json` declares with a registry version, and sets
  its own `include`: a gap scoped to `companion/` and its `include` roots. 5 of
  those 122 fixes change files there; 2 add a script there and are
  `Unknown` (both already inconclusive without the gap), 3 edit files
  there and drop no import there and are judged on their evidence. With
  every gap tree-wide, as first built, the count was 129 (43.0 %); with
  any change in the scope counted, 18. The one new inconclusive commit,
  `397bf3cc`, drops `@calcom/lib/server/i18n`, which
  `packages/platform/libraries/tsconfig.json` maps to that package's
  `i18n.ts`; that file holds an `eslint-disable` range, which the place
  rules refuse, so the fix is `Unplantable` where `main` let it pass
  with that file unseen. A repository whose configuration extends a
  package and sets no `include` or `files` of its own (the base may
  supply them), or that holds a broken fixture `tsconfig.json`, still
  makes every gated fix inconclusive. So does one whose package-name
  `extends` takes a step the probe does not model (review run 3 of PR
  #367): a package with `typesVersions`, a subpath or `tsconfig` field
  with an extension other than `.json`, an external name declared only
  in a sibling package (hoisted there by the install), or any package
  name in a pnpm workspace (`pnpm-workspace.yaml`) or under a
  `.pnpmfile.cjs`. None of Cal.diy's 300 parents has one; no pnpm
  repository was measured.
- A configuration the probe models over-approximates what one program
  resolves (the union, decision 1): an honest fix can get a pod for a
  file no program reads through that import, which costs a slot and
  can make it `TooManyDropped`, never a pass.
- **Known limits.**
  1. Every fix on a base with `rootDirs`, a `moduleSuffixes` entry, an
     unreadable configuration, an `extends` through a linked folder, an
     `extends` the probe cannot resolve to a tracked file as `tsc` does
     (review run 2 of PR #367) or by steps it models exactly (review run
     3), or an external `extends` where no read file gives the
     configuration its `include` or `files` is inconclusive (decision
     2), wherever in the tree that configuration sits. On Cal.diy's
     history that is none of the 300 parents.
  2. A scoped gap trusts that the configuration compiles nothing outside
     its scope under the base's options, and that the base adds no
     folder to its module rules. It can: a file outside that a file
     inside imports joins the program and resolves its imports under
     those options, and a base's `rootDirs`, its `paths` where the child
     sets none, its own `files` or `include` written with
     `${configDir}` or climbing out of its package can reach the tree
     beside the scope, so an added file there could take an import of a
     file inside. The probe cannot see either: the base is what it
     cannot read. On Cal.diy (Record) no file of `companion/` imports a
     file outside it or a workspace package at any of the 122 parents,
     and `companion/tsconfig.json` sets its own `baseUrl` and `paths`,
     which replace the base's; whether `expo/tsconfig.base` sets
     `rootDirs` or `files` is not read (an npm file, never fetched).
  3. What ADR-091 known limit 6 names beyond the configuration stays
     (a configuration's hit names none of these, D1):
     a specifier written with an escape, a file loaded by `///
     <reference path>` (4 at Cal.diy's pinned commit, 2 of them to one
     tracked declaration file) or through a link the fix replaces, and
     a tracked file only a generated file imports. Imports of files
     setup generates (`@calcom/prisma/enums`, 430 importers at the pin)
     stay `Unknown` (ADR-091 known limit 4).
  4. The importer scan (`resolve_specifier`) reads no configuration: it
     finds an importer by the specifier's text, as before.
  5. A repaired import stays `Unknown` (D5): 3 of 300.
  6. The `allowJs` walk sees what `import_specifiers` sees: a `require`
     of a computed string names nothing, and the walk reaches through it
     no more than the scan does.
  7. The external-base rule reads what the manifests declare, not what
     the install did (review run 3 of PR #367). A lockfile that resolves
     a registry-declared name to a folder, an `.npmrc` that names another
     pnpm hook file, and Yarn's `packageExtensions` or plugins in
     `.yarnrc.yml` can still link such a name into the tree; the probe
     reads none of them (it has no lockfile or YAML reader; whether a
     frozen install accepts a lockfile that links a name its manifest
     declares with a range was not measured). Likewise a name a workspace
     manifest holds is read from that package even where a manifest
     declares it with a range the package's version does not meet and
     the install takes the registry's copy instead: a fix that edits the
     package's file is still `Unknown` (a closure file), but the options
     of the registry's copy are not read. ADR-107 (#382) closes both: the
     probe reads the counted lockfiles and install settings, and every
     entry for the name must be a registry copy or a workspace link to a
     holder's folder.

## Alternatives considered

- **The nearest configuration per importer** (decision 1): fewer pods,
  but wrong on Cal.diy, where `packages/features` files compile under
  `apps/web`'s `~/*`; the nearest file would name the wrong target.
- **Modelling `rootDirs` and `moduleSuffixes`** (decision 2): more
  resolver code and review surface for options no shipped replica uses.
- **`SetupChangedPlace` for a setup-rewritten dropped target**
  (decision 3): a labelled pass with the file unseen (D2).
- **`Unknown` for every dropped `.js` target in a TypeScript-only tree**
  (decision 4): one predicate, but no verdict where a walk gives one.
- **Evidence for a repaired import** (decision 5): D5.
- **Every gap tree-wide** (decision 2 as first built): 129 of 300 on
  Cal.diy's history, every fix on a base whose configuration extends a
  package; the operator scoped the external base at STOP 2.
- **Any change in the scope counted**: 18 of 300, the 3 more being
  fixes that edit files in `companion/` and drop no import there; such
  an edit changes no resolution of that configuration, so it adds no
  claim the probe cannot back.
- **Scoping `rootDirs`, `moduleSuffixes` and unreadable files too**:
  `rootDirs` joins folders outside any scope, an unreadable file shows
  no scope, and none of the 300 parents has either, so scoping them buys
  nothing measured for an unsound rule.

## Accept when

Accepted at STOP 2 of #347 (2026-12-18): the operator scoped the gap of
an external base, on condition that the 300-commit measurement stays at
or under 17; it gave 15 (Record), and 15 again after review run 3 of PR
#367 narrowed the external base to registry dependencies.

## Record

**`tsc` checks of review run 1 of PR #367** (TypeScript 5.9.3,
`--listFilesOnly` on scratch fixtures, 10 of 10 as now modelled): an
`extends` of `./base` takes `base` over a tracked `base.json` once it
exists; an `extends` through a linked folder is followed, and that
file's `exclude` applies; a package's `tsconfig` field names the file a
bare-name `extends` reads, the default `tsconfig.json` when the field's
file is missing, and the field with `.json` when written without; an
external base after a tracked file in an `extends` array replaces its
`include`, and a tracked file after an external one wins; an extended
`files` applies when the child sets only `include` (known limit 2); an
empty own `include` wins over an extended one.

**`tsc` checks** (TypeScript 5.9.3, Cal.diy's, `--listFiles` and
`--traceResolution` on scratch fixtures, `moduleResolution` `bundler`;
15 of 15 as modelled): a `paths` key that maps a declared workspace
package elsewhere wins over the package; with two targets the second
is taken when the first is absent, the first when present; an inherited
`paths` without `baseUrl` resolves against the declaring file's folder,
and against a child's `baseUrl` when it sets one; `${configDir}` is the
running configuration's folder; a bare name under `baseUrl`; `#` imports
under `bundler`; a workspace package by name, and an added
`<baseUrl>/<unscoped name>.ts` taking its import; an `allowJs` `.js`
reaches a `.ts`, and both leave the program when the import is dropped;
a relative specifier is never mapped, also under a key `*`; an empty
capture matches a key (`@x` under `@x*`) and leaves the target's `*` as
written (`./src/x*` resolves to `src/x*.ts`, not `src/x.ts`), which the
first implementation took as `src/x.ts` and now takes both.

**Honest cost** (AC 4; the 300 most recent non-merge Cal.diy commits
titled as fixes before the pinned commit, at most 25 files each, first
added or changed test file as the reproduction test; harness outside the
tree, as for ADR-091): `main` reproduces 14. This change: 15, the same
15 commits as with the Expo app's configuration left out of the trees;
122 parents carry its external base with its own `include`, a gap
scoped to `companion/`, `companion/.expo/types`,
`companion/expo-env.d.ts` and `companion/nativewind-env.d.ts`; 178 read
their configuration whole (37 to 40 files, 62 `paths` entries and 15
`baseUrl`s at the newest parent). The first build, every gap
tree-wide: 129. No `companion/` file at any of the 122 parents imports
a file outside `companion/` by a relative specifier or names a
workspace package (a scan of every import line of its scripts against
the names of the tracked manifests outside it). None of the 300 drops a `.js` target, so no
fix walks a conduit. The most reads one fix makes before the scan: 186.
After review run 1 of PR #367 (finding 1 to 6 closed, rebased on
`main` at `b6ff742e`): 15, the same 15 commits, every column of the
harness's output equal to the run before; no parent extends through a
link, through a `tsconfig` field or with an external base later in an
array, and no fix adds a file at an `extends` candidate.
Case 2 costs nothing on Cal.diy (derived): its replica acceptance
requires setup to write runner paths only, and a dropped target at a
runner path is refused by the place rules already.

**Tests.** Every case of the plan's edge-case list was written before
the code; 17 of 21 gate-level tests failed on `main`'s code as expected
(a file left unseen, `Passed`, where a pod or `Unknown` was due), 4
passed there and pin behaviour that stays. The scoped gap of STOP 2
added 7 gate-level tests before its code: 4 failed on the first build
(a fix outside the scope `Unknown`, an edit in the scope that drops
nothing `Unknown`, the reading ended at a scoped gap, the walk's control
outside the scope `Unknown`), 3 passed there and pin what stays
(`Unknown` inside a scope, tree-wide without a bounded `include`, the
other gaps tree-wide).

**Review run 1 of PR #367.** Six gate-level tests, one per finding,
were written first and failed on the reviewed head (each a `Pass` where
`Unknown` was due): `added_extends_candidate_is_unknown`,
`extends_through_a_linked_folder_is_unknown`,
`package_tsconfig_field_is_read`,
`external_base_later_in_an_extends_array_is_tree_wide`,
`config_hit_keeps_an_unnamed_rule`, `setup_rewritten_conduit_is_unknown`;
unit tables `extends_candidates_changed_table`,
`extends_through_a_link_table`, `external_base_setter_table`,
`config_hit_keeps_the_rules_unnamed`, `manifest_tsconfig_field` and the
conduit list in `conduit_walk_table`. Mutants, 13 of 13 killed: only
the taken candidate checked (`added_extends_candidate_is_unknown`), the
package union unchecked and the folder above not counted
(`extends_candidates_changed_table`), no link check
(`extends_through_a_linked_folder_is_unknown`), the `tsconfig` field
ignored or not widened without `.json`
(`package_tsconfig_field_is_read`), any closure setter bounding, the
array taken in written order
(`external_base_later_in_an_extends_array_is_tree_wide`), disagreeing
package candidates taken as agreeing (`external_base_setter_table`), a
configuration hit naming (`config_hit_keeps_an_unnamed_rule`), the
conduit rewrite ignored, no watch files, no conduits returned
(`setup_rewritten_conduit_is_unknown`).

**Review run 2 of PR #367.** Both findings are one class: the
candidate code called an `extends` external when it found no tracked
file, so any form it did not model was scoped. Now only a bare package
name outside the tree is external, and every other form it cannot
resolve as `tsc` does is unreadable. `tsc` 5.9.3 checks on scratch
fixtures (`--listFilesOnly`, 16 of 16 as now modelled): a `\` in a
relative `extends` is read as `/`; with `exports`, a wildcard key, a
pattern with a head and a folder key ending in `/` name the file read,
a decoy at the package's own subpath is never read, the first matching
condition wins (`types` before `default`), a target without `.json`
names no file, the bare name reads `exports["."]`; without `exports`, a
`package.json` at the subpath folder redirects through its `tsconfig`
field, the subpath folder's `tsconfig.json` is read, `typesVersions`
redirects; an absolute path names the file; `.` and `..` resolve to the
folder's own and the parent's `tsconfig.json`; a self-name reads its
own `exports`; a name a tracked file holds at `node_modules/<name>` is
read from there. Four gate-level tests were written first:
`backslash_extends_is_relative`, `exports_extends_reads_the_exported_file`,
`workspace_name_without_a_modelled_file_is_unknown`,
`only_a_bare_name_outside_the_tree_is_external`; on the reviewed head
25 of their 29 shapes failed (each a `Pass` where `Unknown` was due, or
the decoy edit `Unknown` where `tsc` reads nothing of it), 4 passed and
pin what stays (both backslash controls without the edit resolve and
pass, the Expo control stays scoped, the bare name's `exports["."]` was
already read). Unit tables `package_name_table`, `export_targets_table`,
`node_modules_copy_table`, `package_extends_table`,
`manifest_config_exports_table`, and rows in `config_gaps_table`.
Mutants, 22 of 22 killed (one more, the `/` test in `package_name`, was
equivalent, as an absolute path has an empty first component, and the
test was removed): no `\` normalisation; a relative path to nothing,
and a held name without a tracked file, external; a drive and `.`/`..`
components taken as names; an unreadable manifest, and a `node_modules`
copy, ignored, and a copy outside the folders above counted; holders by
name prefix; `exports` ignored, read beside the file candidates,
without wildcard or folder keys, with the exact key not winning, with
overlapping keys matched, and with targets kept that do not end in
`.json`; `typesVersions` ignored; a nested `package.json` ignored or not
counted as looked at; no `<path>/tsconfig.json` candidate; mixed
`exports` keys read as conditions. The 300-commit harness on this
round's code: 15 / 300, every column equal to the run before.

**Mutants** (hand-applied, 22 of 22 killed, each by the named test):
no `paths` targets in `resolve_import` (`resolve_import_reads_paths_table`,
`config_paths_target_gets_a_pod`); the first target only
(`config_paths_every_target_gets_a_pod`); no `baseUrl` targets
(`bare_name_under_base_url_gets_a_pod`); `imports` ignored
(`resolve_subpath_imports_table`, `subpath_import_maps_through_imports`);
the gap ignored (`unreadable_config_is_unknown`); `rootDirs` and
`moduleSuffixes` not gaps (`config_gaps_table`,
`root_dirs_and_module_suffixes_are_unknown`); a changed closure file not
checked (`config_changed_or_linked_table`,
`fix_changing_an_extends_target_is_unknown`); a string-blind comment
strip (`strip_jsonc_table`); configuration reads not counted, and `>`
for `>=` at the budget (`config_reads_share_the_budget`,
`config_reads_share_the_bound`); no `takes_a_bare_package_name`
(`bare_package_name_shadow_is_unknown`); no multi-target shadowing
(`shadowed_through_paths_table`, `added_file_shadows_another_paths_target`);
row 2b removed (`judge_precedence_table`,
`dropped_target_setup_changed_is_unknown`); row 2b on the importer too
(`unchanged_setup_changed_is_no_evidence`); no walk
(`allow_js_conduit_reaches_its_typescript_import`); a walk one level
deep (`conduit_walk_table`, `allow_js_conduit_chain_and_cycle`);
conduit reads not counted, and conduits read twice (`conduit_walk_table`,
`allow_js_conduit_reads_share_the_bound`); a `#` specifier with no
match named (`resolve_subpath_imports_table`); an empty capture's
literal `*` dropped (`resolve_import_reads_paths_table`); `${configDir}`
not replaced (`config_closure_table`). For the scoped gap, 16 of 16
killed: made tree-wide (`external_base_with_include_scopes_the_gap`);
no scope kept, `include` roots dropped, the configuration's folder
dropped (`external_base_gap_covers_its_scope`,
`external_base_scopes_table`); no check that the closure bounds what it
compiles, no `..`-after-wildcard check
(`external_base_without_a_bounded_include_is_tree_wide`); no backslash
check, roots of the leaf file only, the external base seen on the leaf
only (`external_base_scopes_table`); a wrong-typed `include` passed over
(`config_gaps_table`); scope by plain prefix, the drop in a scope not
counted, the addition there not counted, any change there counted, a
dropped target there not counted (`scoped_gap_table`,
`external_base_gap_ignores_an_edit_that_drops_nothing_there`); the
walk's check removed (`allow_js_walk_into_a_scoped_gap_is_unknown`).

**Review run 3 of PR #367.** Five `extends` forms that `tsc` 5.9.3
resolves to a tracked file the probe did not read: a `#` subpath import,
a name a manifest declares `file:` (the folder's manifest has another
name), `typesVersions` on the bare name, an `exports` array whose first
target ends in `.js`, and a `tsconfig` field ending in `.d.ts`. The first
two came from calling any name no manifest holds external, the last three
from following `tsc`'s lookup case by case. Instead of a sixth case, the
rule is now positive (D1): the only external base is a bare name a
manifest at or above the configuration declares with a registry range
and nothing redirects, and a package base resolves only through steps the
probe models exactly; every other form is unreadable. Three gate-level
tests were written first: `extends_read_through_an_unmodelled_step_is_unknown`
(the five shapes, each with and without the edit; on the reviewed head
the edited shapes passed), `extends_one_spelling_away_is_read` (the
reviewer's controls, one spelling away and read as `tsc` does: edited
`Unknown`, unedited passing on their evidence; a pin, they passed on the
reviewed head) and `only_a_registry_dependency_is_external` (four
registry forms stay scoped and pass, also when the fix edits the decoy
folder; sixteen other ways of declaring or overriding the name, a pnpm
workspace file and a pnpm hook file are tree-wide `Unknown`; on the reviewed head the first of them, declared
nowhere, passed). Unit tables `registry_range_table`,
`manifest_declarations_and_overrides`, `key_names_table`,
`modelled_table`, and rows in `package_name_table`,
`export_targets_table`, `package_extends_table` and
`extends_candidates_changed_table`; the tables that use an external base
now declare it. `tsc` 5.9.3 checks on scratch fixtures with the links an
install makes (`--showConfig`, every candidate naming itself, 10 of 10
inside the probe's candidates): a `.json` subpath beside `.json.json`,
an extensionless subpath (its `.json`, then its folder's
`tsconfig.json`), a `.json` and an extensionless `tsconfig` field, the
default `tsconfig.json` when the field's file is missing and with no
field, an `exports` array of `.json` targets (the first), conditions
(`types` first), and a registry copy in `node_modules` read over a
tracked folder of the same file name. Mutants, 24 of 24 killed: `#` read
as a name (`package_name_table`, `package_extends_table`); aliased
declarations, override keys, pnpm files, `workspace:` declarations
elsewhere ignored, a declaration anywhere counted, no declaration needed
(`only_a_registry_dependency_is_external`, the `workspace:` one after a
row was added); `typesVersions`, a field's or a subpath's extension, and
unmodelled `exports` targets ignored or filtered
(`extends_read_through_an_unmodelled_step_is_unknown` and the unit
tables); any extension modelled (`modelled_table`); a leading `.`, a
tarball, a `/`, `:` or `@` taken as a range, `workspace:` taken as a
range, a `workspace:` alias taken as a workspace link
(`registry_range_table`, `manifest_declarations_and_overrides`); nested
`overrides` keys, a table that is no object and `pnpm.overrides` dropped
(`manifest_declarations_and_overrides`); override keys matched without a
boundary or the empty key naming nothing (`key_names_table`); the pnpm
hook file not seen; the exact `.json` candidate dropped
(`extends_one_spelling_away_is_read`). The 300-commit harness on this
round's code, rebased on `main` at `d92c9c40`: 15 / 300, every column of
its output equal to the run before; the 122 parents with `companion/`
keep their scoped gap, as `companion/package.json` declares `expo` with
an exact registry version.
