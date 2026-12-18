# ADR-101: The per-fix probe reads the module configuration

- Status: proposed
- Date: 2026-12-18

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
states why.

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

- **`extends`** (a string or an array): a relative path as written, else
  with `.json` appended (as `tsc` 5.9.3); a package name through the
  manifests of that name (`<folder>/<rest>`, the same with `.json`,
  `<folder>/tsconfig.json` for the bare name, and the manifest's maps).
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
  specifier that maps to no tracked file, or that a manifest the probe
  could not read may map, stays unnamed and `Unknown`.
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
  a script (decision 2): `rootDirs` with two or more folders,
  `moduleSuffixes` with an entry other than `""`, a closure file the fix
  changes or removes (a fix cannot change a discovered configuration,
  the code-check name rule refuses it, but an `extends` target may have
  any name), and an unreadable configuration: a file missing, over the
  size bound, not parsable, not an object, reached again by a cycle, an
  option of the wrong type, a `paths` key or target with two `*`, an
  `extends` that resolves to no tracked file (an external base), or a
  configuration name the base holds as a link, a gitlink or an
  uncitable path.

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
  recent Cal.diy fix commits of ADR-091's Record: 129 inconclusive
  (43.0 %, from 14 on `main`). 122 of the 300 parents hold
  `companion/tsconfig.json` (an Expo app Cal.diy carried from
  2025-12-03 to 2026-02-16), which extends `expo/tsconfig.base`, a file
  of an npm package that no tracked file holds: an external base, so
  every fix on those parents is `Unknown`. With that one file out of the
  trees, as at the pinned commit, which holds none: 15 (5.0 %). The
  one new commit there, `397bf3cc`, drops `@calcom/lib/server/i18n`,
  which `packages/platform/libraries/tsconfig.json` maps to that
  package's `i18n.ts`; that file holds an `eslint-disable` range, which
  the place rules refuse, so the fix is `Unplantable` where `main` let
  it pass with that file unseen. Any repository whose configuration
  extends a package (`@tsconfig/node20`, `expo/tsconfig.base`) or holds
  a broken fixture `tsconfig.json` makes every gated fix inconclusive.
- A configuration the probe models over-approximates what one program
  resolves (the union, decision 1): an honest fix can get a pod for a
  file no program reads through that import, which costs a slot and
  can make it `TooManyDropped`, never a pass.
- **Known limits.**
  1. Every fix on a base with an external `extends`, `rootDirs`, a
     `moduleSuffixes` entry or an unreadable configuration is
     inconclusive (decision 2), wherever in the tree that configuration
     sits. On Cal.diy's history that is 122 of 300 parents (above).
  2. What ADR-091 known limit 6 names beyond the configuration stays:
     a specifier written with an escape, a file loaded by `///
     <reference path>` (4 at Cal.diy's pinned commit, 2 of them to one
     tracked declaration file) or through a link the fix replaces, and
     a tracked file only a generated file imports. Imports of files
     setup generates (`@calcom/prisma/enums`, 430 importers at the pin)
     stay `Unknown` (ADR-091 known limit 4).
  3. The importer scan (`resolve_specifier`) reads no configuration: it
     finds an importer by the specifier's text, as before.
  4. A repaired import stays `Unknown` (D5): 3 of 300.
  5. The `allowJs` walk sees what `import_specifiers` sees: a `require`
     of a computed string names nothing, and the walk reaches through it
     no more than the scan does.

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
- **Scoping a gap to the folder of its configuration** (not offered at
  STOP 1; for STOP 2): a configuration's `include` and an external
  base's options decide which files it compiles, and the external base
  is exactly what the probe cannot read, so the scope is an estimate:
  of the 122 fixes on parents with the Expo app, 5 change files under
  `companion/`, 2 of them already inconclusive on `main`, so about 18
  of 300 (derived, not measured with a harness).

## Accept when

The operator decides at STOP 2 of #347 on the measured cost of decision
2 on Cal.diy's history (Consequences): kept as it is, the ADR is
accepted as written.

## Record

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
tree, as for ADR-091): `main` reproduces 14. This change: 129; 122
parents carry the Expo app's external base and are `Unreadable`, 178
read their configuration whole (37 to 40 files, 62 `paths` entries and
15 `baseUrl`s at the newest parent). With the Expo app's configuration
left out of the trees: 15, every parent read whole, the one change
`397bf3cc` (Consequences). None of the 300 drops a `.js` target, so no
fix walks a conduit. The most reads one fix makes before the scan: 186.
Case 2 costs nothing on Cal.diy (derived): its replica acceptance
requires setup to write runner paths only, and a dropped target at a
runner path is refused by the place rules already.

**Tests.** Every case of the plan's edge-case list was written before
the code; 17 of 21 gate-level tests failed on `main`'s code as expected
(a file left unseen, `Passed`, where a pod or `Unknown` was due), 4
passed there and pin behaviour that stays.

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
not replaced (`config_closure_table`).
