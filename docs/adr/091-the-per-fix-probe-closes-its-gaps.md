# ADR-091: The per-fix probe closes its gaps

- Status: accepted
- Date: 2026-12-16

#314. ADR-084's per-fix probe plants a lint and a type finding into each
file a fix changes and requires each probed check to report them on the
fix's tree; a check that read the file on the base and not with the fix
fails the gate as `SwitchedOff`. It leaves four gaps, its known limits 2,
3, 6 and 7:

1. **Added files.** A file the fix adds has no base reference, so a
   switch-off that hides only added files reads as `NotRead`.
2. **Over the cap.** Above `PER_FIX_PLACES` = 4 places one aggregate pod
   plants every place, and one exit code over all of them makes no
   per-file claim: a narrow switch-off behind read decoys reads as
   `TooManyPlaces`.
3. **Unchanged files.** A fix can stop a check reading a file it does not
   change (it drops the last import of it, or a file the fix changes
   narrows what the check reads), and the plants in the changed files
   are still reported, so the check reads `Passed`.
4. **A red or broken base.** Where the check already reports findings or
   breaks on the base, the base pod's exit code says nothing about the
   plant, so a switch-off there reads as `NotRead`.

This ADR closes the four in two pull requests. The first (this ADR as
`proposed`) changes the `Replica` port so a probe can create a file the
workspace lacks (D1) and reports which given files each run's whole
output names (D2), with both adapters, the contract clauses and their
mutants, and the matcher; the gate does not use either yet. The second
makes the gate decisions D3 to D7, measures the numbers of D5 on Cal.diy
on both legs and flips this ADR to `accepted` with its Record.

## Context

The gate's evidence that a check read a file on the base is a base pod's
exit: on a base where the check is clean, the check reports the plant
there (`Findings`) and not with the fix. Each gap is a case where that
evidence is missing:

- for gap 1 because nothing is at the path on the base, and the port's
  `ProbeFile` requires a regular file there (ADR-080, D3);
- for gap 2 because the aggregate pod gives one exit for all places;
- for gap 3 because no pod plants a file the fix does not change;
- for gap 4 because the base's own findings make the exit `Findings`
  with or without the plant.

The operator decided at STOP 1 of #314 (2026-12-16): (A) gap 4's
evidence is that the check's whole output names the planted file, and
Cal.diy's Biome print limit is raised so the lint's names are not
dropped (A2); (B) an unchanged file the fix stopped a check reading fails
the gate as `SwitchedOff`, as a changed one does since ADR-084 (#296's
decision B); (C) the unchanged files probed are the files a changed file
stopped importing plus one importer of a changed file (C1); (D) the rule
that derives the cap and the import scan's bound is approved before it is
measured.

## Decision

### D1. A probe file the base lacks

`ProbeFile::base` becomes `Option<Vec<u8>>`; `None` means nothing is at
the path in the workspace. Before the checks that run before setup the
adapter creates the file with the planted bytes, making every missing
ancestor directory first; a link or a non-directory at an ancestor, or
anything at the path, fails the call. Where a check after setup follows,
the file is removed again, and so are exactly the directories made for
it, deepest first, so setup runs on the base tree; a removal that fails
(a check before setup wrote into such a directory) fails the call, since
setup would otherwise see a tree that is not the base. The removals go
in the reverse of the creates' order: a directory one file's create made
can hold only files created after it and the directories their creates
made, so it is empty when its own removal comes. Two new files in one
new directory, the common shape of a fix that adds a module, are one
call (review run 1 found the creation order failing there). After setup the
file is created again only when nothing is at the path and every
existing ancestor is a directory and no link; otherwise setup made
something there, and the path is named in `skipped` as a file setup
changed is (ADR-080, D3).

The pod adapter does it with three fixed shell lines, as it writes a
probe file today: `PROBE_CREATE` (walks the ancestors below
`/workspace`, `mkdir`s the missing ones and prints each NUL-terminated,
then creates the file under `set -C`), `PROBE_REMOVE` (removes a regular
file that is no link, then `rmdir`s the given directories, and requires
nothing at the path after) and `PROBE_LOOK_ABSENT` (exit 0 when nothing
is at the path and no ancestor is a link or a non-directory, else 3, as
`PROBE_LOOK`'s "not left"). The runner accepts the printed directories
only when they are the deepest ancestors of the path, top down: once one
ancestor is missing every deeper one is, so anything else is no output of
that line and fails the probe. The fix's own bytes are never written on
the base: their imports need not resolve there, and a check that breaks
on them makes the gate inconclusive (`ProbeBroken`). The gate writes a
plant-only file instead (`check_probe::plant_only`): exactly the block
the place pod appends to the fix file, after its byte order mark and in
its line end and `;` style, with none of the fix's own bytes, filled
inside its last comment to the planted fix's size, as ADR-084 D4 pads a
base place, so a size limit skips both or neither. An added file beneath
a path the base holds as a file, a symlink or a gitlink cannot be
created and gets no base pod (`BaseSide::NotPlantable`).

Why the port and not the caller: the caller holds no pod and cannot make
a directory in one; a create through the existing write would need a
regular file at the path, which is the case D1 is about.

### D2. What a run's output names

`ProbedChecks` gains `named: Vec<NamedFiles>`, one entry per run in the
order of `runs` (lint first), each holding the given files whose path
that run's whole standard error or whole standard output names, in the
order given. The adapter computes it before the output is cut to the
4,096-byte tail of ADR-075 D2: on Cal.diy's typecheck that tail holds
about 38 diagnostics of 107 bytes each, so a red base's own diagnostics
can push the planted file's name out of it.

A name counts only in the forms tools use for a file they read,
`boneli_app::output_names(output, path, roots)` (pure, in `check_probe`):
ANSI CSI sequences are removed first; then the path, bare, after `./` or
after one of `roots` (the pod adapter passes `/workspace/`), either

- at a token start (start of the output, after a line end, a blank,
  `(`, `[`, `"` or `'`) and followed by `:` or `(` and a line number of
  at least 1: `tsc` in both modes (`P(12,3)`, `P:12:3`), Biome, oxlint,
  ESLint's unix format and `node`'s syntax errors, also after `file://`
  and a root that starts with `/`, as `node` names an ES module
  (`file:///workspace/P:1`; the second pull request, from review run 2
  of the first); or
- as a whole line, one trailing `\r` ignored, with an indented
  `line:column` line right under it whose line is at least 1: ESLint's
  stylish format.

Line 0 is no location, and a header alone is no name. ESLint reports a
file named on its command line that it did not lint (an ignore
pattern matches it, or no configuration object covers it) as a warning
at `0:0`: under the file's absolute path as a header in the stylish
format (`  0:0  warning  File ignored because of a matching ignore
pattern. ...`) and as `P:0:0: File ignored ...` in the unix format,
measured on ESLint 9.39.4 and eslint-formatter-unix 9.0.1 (review run 1
of the first pull request). Counted, that report would be a name for a
file the check never read, and on a red base a false `SwitchedOff`. The
tools above number lines from 1, so a diagnostic in a file they read is
never lost; ESLint's
compact format (`P: line 1, col 1, ...`) is in neither form and names
nothing.

A longer path that ends with the place's path, more after the path, a
quoted import specifier (`'./x.ts'`) and a mention inside a sentence
never count, so a red base's diagnostic about another file that merely
quotes the place's path is no evidence. Bytes are compared exactly.

The gate uses a name only to demote (second pull request, D6): a missing
name keeps today's `NotRead`, never a pass, and names are read only from
base pods, so a fix cannot forge evidence by printing paths in its own
pods.

### D3. Over the cap: sampled places (second pull request)

Above the cap the aggregate pod goes away. The gate draws one fresh id
from its `Ids` after F2, once per probed gate, orders the places by
`place_order(id, n)` (ADR-080 D1) and gives each of the first `cap` a
pod of its own, probed in path order. One exit over every place adds a
switch-off only when every place is a miss too; sampled pods keep the
per-file claim. With `S` = cap sampled of `N` places, one narrowed file
is caught with probability `S/N`: 4/5 = 80 % at `N` = 5 and 4/8 = 50 %
at the median over-cap Cal.diy fix (`N` = 8). The id exists only after
the fix does, so a fix cannot aim at an unsampled file, but only while
the agent cannot predict the id. The sample, and D4's scan order, are
secret only under an unpredictable `Ids`: the one `Ids` adapter in the
workspace today, `SequentialIds`, gives `run-1`, `run-2`, ..., and the
port asks only for ids never issued before, so with it, or with an id
stream the agent also sees, the agent can compute `place_order` and
`scan_order` and narrow a file they leave out. The composition root
(#32) must therefore wire an `Ids` whose values the agent cannot
predict (review run 1 of this pull request). A sampled run reports `NotConfigured(TooManyPlaces(Sample))`
when nothing else fails, `Sample::new(places, probed)` refusing
`probed >= places`. The cap counts the files that are a place for at
least one probed check, each once, as ADR-084 D3 does; a check none of
whose places the sample drew reads `TooManyPlaces` too.

### D4. Unchanged files: dropped imports and one importer (second pull request)

The pods the places leave free under the cap take unchanged files:
first the dropped targets: the files a changed file stopped importing
(resolved import targets of its base version that its fix version does
not keep, below) and the files a file the fix adds may take an
import's resolution from (below, review run 2 of this pull request),
every one of a probed check's extension family in a pod of its own, in
path order, none sampled; then, while a slot is free, one unchanged
importer of any changed path, found by reading candidates in
`scan_order` with the reads the dropped targets left of
`MAX_IMPORTER_READS`. When the dropped targets are more than the free
slots, or the read bound ends before each is read, no probe pod opens
and every probed check is `Unknown(TooManyDropped)`, which fails the
gate as inconclusive (the operator's decision of 2026-12-17); when the
place rules refuse one (a suppression token in it, more than
`MAX_PLACE_BYTES`, not UTF-8, a declaration file, a dot component,
`.config.` in its name, a runner path, the reproduction test) or it
reads as no regular file, likewise, as `Unknown(DroppedUnplantable)`
(review run 2 of this pull request: such a target used to get no pod
and no count, so the check read `Passed`; a changed file in its place
counts as `Unprobeable`, and a fix can pick a target that is already
unplantable at no cost, as the place rules refuse it on the base).
The same holds for a dropped import of the repository's own that names
no file (below, review run 3). A dropped target of no probed check's
family (a `.css` or `.json` file, a `.js` file under a TypeScript-only typecheck with no lint) is no file
those checks plant and is not read. Review run 1 of this pull request
found why sampling them fails: the fix sets their number, so it can
drop the import of a hidden file together with `k` harmless ones
(an import moved to another changed file, or rewritten to a file that
re-exports the same module) and the hidden one gets a pod with
probability `free / (k + 1)`; with 7 dropped targets and 2 free slots, 5
of 7 hides passed. These pods (U1, ...) start from F's snapshot and plant unchanged
files under ADR-080 D1's path and content rules, never the reproduction
test or a runner path, each for the probed checks of its extension
family. A miss on F goes to the base pods like any miss (decision B); an
unchanged miss never makes a claim of its own. A narrow hide among `m`
importers is caught with probability `1/m`.

Imports are read lexically, on two sides that the fix controls
differently. The base version of a changed file, and an unchanged file
in the importer scan, hold no byte of the fix, so they are read broadly
(`import_specifiers`): the string literal after `from`, `import(`,
`require(` or a bare `import`, outside comments and other strings,
without escapes or substitutions, and every `import(` and `require(`
call anywhere in a template literal (review run 3). A misread there
makes one more dropped target or one more importer candidate, which costs a pod or
makes the probe inconclusive. The fix's version of a changed file is
the fix's own text, and review run 1 of this pull request found that
the broad scan subtracted every target a decoy named there: a
`/'/` regular expression, JSX text or a template nested in a
substitution makes it read `from "./Y"` as an import, so a fix that
dropped the only import of `Y` and made `Y` fail passed with the
typecheck switched off for `Y`, on Cal.diy's alias imports as on
relative ones. So the fix's version is read by `certain_imports`, which
counts only tokens it can read without a parse:

- it reads from the start (after a byte order mark and a `#!` line)
  and stops for good at the first byte where a lexer may disagree with
  JavaScript: a `/` that starts no comment (a regular expression or a
  division), `-->`, a backslash or a byte outside ASCII outside
  literals and comments, a `)`, `]` or `}` with nothing open, a `'` or
  `"` literal not closed on its line or holding a CR, an unclosed
  comment or template, a line comment holding a lone CR or U+2028 or
  U+2029 (JavaScript ends it there), and a `<` in every file but a
  `.ts`, `.mts` or `.cts` one, where `tsc` parses no JSX; templates are
  lexed through, their `${ }` substitutions as code under the same
  rules, at most 16 deep, and nothing inside a template counts;
- before that byte, with no `.` or `#` before the keyword, it takes a
  static import (`import` then a literal, or a clause of words, `,`,
  `{`, `}` and `*` then `from` and a literal) and a re-export (`export`,
  an optional `type`, `*` or `{`, such a clause, `from` and a literal),
  both at bracket depth 0; a dynamic import (`import(` and a literal,
  then `)` or `,`); and, in a JavaScript file only, `require(`, a
  literal and `)`, the one call shape `tsc` loads there and never in
  TypeScript;

**What the fix keeps** (the keep rule, review run 3 of this pull
request). The fix keeps a specifier of the base version only when the
very same string is one `certain_imports` takes in its version, or when
the file the specifier may load is the one file a specifier there may
load, a relative one or another string of the base version (another alias
for the same file may resolve elsewhere for `tsc`). Every other base
specifier is dropped, and every file it may load is a dropped target,
however many there are. Before, a dropped alias that matched two files
dropped neither, and a relative specifier kept every file it matched, so
`./a/index` shortened to `./a`, which loads `a.ts`, hid `a/index.ts`.

**What a base specifier may load** (`resolve_import`, review run 3). An
import the probe could not name used to drop nothing: a package's name
(`@calcom/prisma`, 423 importers), an alias of one part, a path under a
`baseUrl`. Now, over the base's files and its tracked `package.json`
files:

- a relative specifier: the `candidate_names` of the path it joins to,
  and, where that path is a package's folder, of the package's entry;
- a name some tracked `package.json` holds, alone or with a path in it:
  the files at that path in the package's folder and at what its `main`,
  `types`, `typings`, `exports` and `typesVersions` map it to. Only
  those: `@calcom/lib/constants` is `packages/lib/constants.ts`, where
  a match by suffix finds 8 files and would fail every honest fix that
  drops it;
- a Node subpath import, `#x` or `#x/rest`: no answer. Node takes such
  a specifier only from the `imports` field of the importer's own
  `package.json`, so it is always the repository's own, and the probe
  does not read that field: a suffix match would give the pod to a file
  that merely ends alike and leave the one the field maps to unprobed
  (QA of this pull request);
- `~/rest`, `@/rest` and, where no tracked `package.json` declares the
  package as a dependency, `@x/rest`: every file that ends in `rest`, as
  the configuration may map the first part to any folder;
- the rest looks external and costs nothing: a bare name (`react`), a
  scheme, a declared package. A bare path (`src/a`) and a declared
  scoped package with a path in it still drop the files that end in
  them, by two components or more.

A subpath import, and a specifier of the other three kinds that names no
tracked file, has no answer, and the probe is inconclusive as `Unknown(DroppedUnplantable)`:
the configuration maps it somewhere the probe does not see, setup
generates the file, or the import is broken on the base. An unreadable
`package.json` may name any package, so then none counts as declared.
The base's `package.json` files are read only when the fix drops a
specifier, and count against `MAX_IMPORTER_READS` (Cal.diy has 119).

Anything doubtful is a dropped target: a pod, or an inconclusive probe,
never a pass. On Cal.diy at the pinned commit, 17 of 5,077 JavaScript
and TypeScript files hold a target only the broad scan finds (Record).
In the importer scan a specifier
resolves (`resolve_specifier`) when it is relative, joined to the
importer's folder and normalised with nothing above the root, or an
alias `@scope/name/rest`, `~/rest` or `@/rest` matched as a
component-bounded suffix of at least two components; then to the
`candidate_names` of that path: the file itself, the TypeScript and
declaration counterparts of a `.js`, `.jsx`, `.mjs` or `.cjs` name
(`.ts`, `.tsx` or `.d.ts` for `.js`, `.d.mts` for `.mjs`, `.d.cts` for
`.cjs`), the path with one of 11 module extensions (`.ts`, `.tsx`,
`.d.ts`, `.js`, `.jsx`, `.mts`, `.d.mts`, `.cts`, `.d.cts`, `.mjs`,
`.cjs`) and `/index` with one. The declaration names came with review
run 2 of this pull request: `tsc` tries `stem.d.ts` after `stem.ts` and
`stem.tsx` and before `stem.js` and the folder's index, so a target
reached through one was invisible. Bare package names, `node:`,
`file:`, absolute paths and URLs resolve to nothing there. The importer
scan resolves against the changed paths only, so an ambiguous alias still counts as an importer of a
changed file it matches.

**Files an added file shadows** (review run 2 of this pull request). A
file the fix adds can take `tsc`'s resolution away from an unchanged
file with no import line changing: on the base `./y` loads
`lib/y/index.ts`, and an added `lib/y.ts` or `lib/y.d.ts` comes first,
so the typecheck stops reading `lib/y/index.ts` (checked by the
reviewer with `tsc` 5.7.3 and `--listFiles`). `tsconfig*.json` and
`package.json` redirects are refused by the code-check name rule, which
leaves added files as the route. So for each path the fix adds (a file
or a link where the base held no regular file), every base file that is
another candidate name of a module
path the added path is a candidate name of is a dropped target, and so
is every base file an alias of such a path matches by a suffix of at
least two components, as `resolve_specifier` resolves aliases (an added
`apps/web/lib/date.ts` makes `@calcom/lib/date` match two files where
it matched `packages/lib/date.ts` alone). This needs no scan of
unchanged importers, so it reads nothing and costs no part of
`MAX_IMPORTER_READS`: a sibling becomes a target whether or not any
file imports its module path, an over-approximation whose cost the
Record measures. The rule takes the siblings in either order of
precedence, as the order is the resolution mode's (`node10` tries the
folder's TypeScript and declaration names before `stem.js`, `bundler`
tries `stem.js` first, measured with `tsc` 5.9.3, and Cal.diy uses
both). A removal takes no resolution from an unchanged file: the removed
file loses it, and its own base imports are dropped targets already.

A bare package name can be shadowed too: under a `baseUrl` (16 of
Cal.diy's 39 tsconfig files set one) or from a nearer `node_modules`
folder, an added `apps/web/@scope/lib.ts` takes the import `@scope/lib`
from the workspace package's `packages/lib/index.ts` (measured with
`tsc` 5.9.3). Which file a package name loads stands in its
`package.json`, and its folder need not bear its name (16 of Cal.diy's
117 scoped packages), so the hidden file cannot be named from the paths.
A fix that adds a script or a link beneath a folder whose name starts
with `@` therefore makes every probed check `Unknown(DroppedUnplantable)`
with no probe pod (`takes_a_package_name`). None of the 300 measured
fixes and no tracked file of Cal.diy's pinned commit is such a path.

### D5. The numbers

- **The cap.** ADR-084 D3's rule stays: the probe at most doubles the
  slowest measured Cal.diy gate with checks, `T` = 1,248.9 s (ADR-075
  D5), since the probe qualifies the gate's `passed` and should not cost
  more than the gate. `cap = floor(T / t_max) - 2`, where `t_max` is the
  slowest probe pod measured by ADR-080, ADR-084 or the second pull
  request on either leg (196.1 s today) and 2 the number of base pods:
  6 - 2 = 4, for place pods and U pods together. At cap + 1 the
  worst case exceeds the doubling; at cap - 1, 37 instead of 29 of
  Cal.diy's 291 fixes in the ADR-081 corpus fall to sampling (12.7 %
  against 10.0 %). The cap stays 4 unless a measured pod is slower than
  208.2 s (1,248.9 / 6), and becomes 3 then (decision D). The second
  pull request's slowest probe pod took 193.4 s, so `t_max` stays
  196.1 s and the cap stays 4 (Record).
- **The dropped targets.** Every one gets a pod, so they come out of
  the same doubling: with `S` place pods (all places under the cap,
  `cap` above it), `D` dropped targets and the 2 base pods, `(S + D +
  2) × t_max ≤ T` gives `D ≤ cap - S` = `4 - S`: 4 when no changed
  file is a place, 3 with one place, 0 at the cap. A fix over it is
  `Unknown(TooManyDropped)` before any pod opens; the places keep the
  first slots, so dropped imports never shrink the sample of D3. The
  importer pod (decision C1) takes a slot only after them, when `S + D
  < cap`. One more dropped pod than `cap - S` would exceed the doubling
  by `t_max` (196.1 s); one fewer would make every fix with that many
  dropped targets inconclusive. On the 300 most recent non-merge
  Cal.diy commits titled as fixes before the pinned commit (at most 25
  files each), 8 (2.7 %) are over the bound: 5 drop more real imports
  than the free slots (1 to 15 targets that take the place rules; the
  largest drops 15 with 2 places, so it needs 17 pods), and 3 more
  because the fix scan stops before an import the base scan sees.
  Counting every unchanged import target of a changed file instead
  (review option (a)) puts 178 of the 300 over it (Record). With review
  run 2's rules, on the same 300 commits by a second harness (which
  gives 7, not 8, on the earlier head): 9 (3.0 %) are inconclusive. 3
  have a dropped target the place rules refuse, of which 2 are over the
  bound anyway; 3 gain targets from the resolution rules (a `.d.ts`
  target, 1 alias sibling that fits, 10 alias siblings of an added
  `lib/utils.ts`), of which 2 become inconclusive; folder siblings and
  relative imports with several targets add none (Record). With review
  run 3's keep rule, on the same commits and harness: 14 (4.7 %). 2 of
  the 5 new ones drop imports the probe could not name before
  (`@calcom/prisma`, `@calcom/lib/constants`) with no slot left, 3
  replace an import that is broken on the base, which names no file
  (Record).
- **The scan bound.** `MAX_IMPORTER_READS = floor((T - (cap + 2) ×
  t_max) / r_max)`, where `r_max` is the slowest measured `Git::read`:
  the scan gets what the doubling leaves: 1,248.9 - 6 × 196.1 = 72.3 s.
  The slowest measured read took 19.7 ms (Record), so
  `MAX_IMPORTER_READS` = floor(72.3 / 0.0197) = 3,670 (the planning
  estimate, 9.2 ms from the dev host, gave 7,858). Cal.diy has 4,991
  candidates, so a scan on a fix with no unchanged importer of its
  files stops after 3,670 of them; all 4,991 took 7.6 to 16.8 s in the
  measurements, the bound rests on the slowest single read. The bound
  is one budget for every `Git::read` of the unchanged-file step: the
  base's `package.json` files first, then the dropped targets, then the
  scan with what is left, each a read in the same leftover time. More
  `package.json` files than the budget, or a step that would need more
  than is left, is `Unknown(TooManyDropped)`, never a read past it. With leftover time
  near 0 the scan reads nothing and gap 3 rests on the dropped imports
  alone.
- **Biome's print limit (decision A2).** `N = floor((output_bytes / 8) /
  b)`, the 1/8 headroom of ADR-075 D5 for the check's output, where `b`
  is the largest measured bytes per Biome error diagnostic: 555 B (a
  `noDebugger` at a line number of 4 digits, Record), so `N` =
  floor(1,048,576 / 555) = 1,889 (the planning value, 423 B from the
  lint plant's 846 B for 2 diagnostics, gave 2,478). Red-base lint
  evidence then holds while the base's errors + 2 ≤ `N`; Biome's
  default of 20 holds it only up to 18 base errors. Set as
  `--max-diagnostics=1889` in `replicas/cal-diy.toml`; in the pod
  Biome 2.3.10 accepted 1,989 and printed exactly that many of 2,000.
  A diagnostic grows with its path and its line numbers; `N` of them
  fill the whole 8 MiB `output_bytes` only at 8 × 555 B each.

### D6. The judge (amends ADR-084 D5; second pull request)

0. Dropped targets over D5's bound: every probed check
   `Unknown(TooManyDropped)`, with no probe pod (D4); a dropped target
   the place rules refuse, or a dropped import of the repository's own
   that names no file: every probed check `Unknown(DroppedUnplantable)`,
   with no probe pod (D4, review runs 2 and 3).
1. A base pod for a check `Clean` in B with `Findings` gives
   `SwitchedOff { missed, basis: Exit }`. A base pod for a check
   `Findings` or `Broken` in B that names at least one planted file gives
   `SwitchedOff { missed, basis: Named }`, and its exit is not judged.
   A base pod now opens whatever B gave, which amends ADR-084 D4 (no
   base pod on a red or broken base). For a check after setup, a file
   setup changed in the base pod got no plant, so it counts neither as
   seen nor as named.
2. Any place or U pod `Broken`, or a clean-base base pod `Broken`, gives
   `ProbeBroken`.
3. `NotRead` counts changed places only.
4. Then ADR-084's rows 4 to 8 (`SetupChangedPlace`, `TooManyPlaces`,
   `Unprobeable`, `NoPlace`, `Passed`).

A `named` that is not one entry per declared check, or holds a file that
was not given or not in the given order, fails the job naming the pod.

### D7. Run log and report (second pull request)

Run log version 6 (`SwitchedOff` with `basis`, `TooManyPlaces` with
`places` and `probed`, the causes `TooManyDropped` and
`DroppedUnplantable`, decoded strictly;
version 5 refused, as ADR-084 D6 refused 4), and the report labels that
say which evidence failed the fix, how many places were sampled and
that the fix dropped more imports than the probe could plant, or may
hide a file it cannot plant.

### D8. Contracts

Two `Replica` clauses, each sub-check with a mutant that fails it and no
other (ADR-004): `probe-checks-creates-an-absent-file`
(`created-before-setup`, `created-after-setup`, `absent-for-setup`,
`setup-made-it`, `shared-directory`, `nested-directories`) and
`probe-checks-names-what-its-output-names`
(`named`, `unnamed`, `whole-output`, `in-order`). The memory adapter
models both: an absent file is planted only for the checks it is made
for, and a check's synthetic output names each file in its scope that
holds a finding line or its plant, before an optional run of other
bytes that pushes the names out of its tail.

## Consequences

- A probe pod can plant a file the base lacks; setup still never sees a
  planted byte, and a check that writes into a directory made for the
  plant fails the probe rather than leaving setup a tree that is not the
  base.
- Every probe run carries the files its whole output named; only the
  base pods' names count, and only to demote.
- `ProbeFile::base` and `ProbedChecks` change shape; the env builder's
  probe passes `Some(base)` and ignores `named`.
- `ReplicaVerifier::new` takes an `Ids`; one id per probed gate draws the
  sample and the scan order, which are secret only while the agent
  cannot predict that id. `SequentialIds` does not qualify, so the
  composition root (#32) must wire an `Ids` whose values the agent cannot
  predict.
- The probe opens more pods than ADR-084's: the free slots under the cap
  take U pods, and base pods open on a red or broken base too, all
  inside the doubling bound of D5.
- **Known limits** (of the whole ADR, after the second pull request).
  1. A tool that prints no file paths keeps `NotRead` on a red base.
  2. An honest fix that drops the last import of a file no tsc project
     includes fails as `SwitchedOff` (decision B); at most 16 of 291
     Cal.diy fixes (5.5 %) drop any workspace import at all.
  3. Sampling catches a narrowed place with probability `S/N`, not 1;
     dropped targets are never sampled.
  4. An honest fix whose dropped targets are more than D5's bound, one
     of whose dropped targets the place rules refuse, or that drops an
     import of the repository's own that names no tracked file, is
     inconclusive and does not pass: 14 of 300 recent Cal.diy fix
     commits (4.7 %) with review run 3's rules (D4, D5, Record). The
     rate is an average, and some fixes always fail: one that repairs a
     broken import, one that drops an import of a file setup generates
     (`@calcom/prisma/enums`, 430 imports at the pinned commit), and one
     that adds a script with more than 3 siblings by its folder and
     name. Taking each of Cal.diy's 5,028 scripts in turn as the added
     file, 407 (8.1 %) have that many: `api/callback.ts`,
     `lib/constants.ts` and `lib/types.ts` are examples. A repository
     with folders whose names start with `@` (Next.js slots, an `@types`
     folder) fails every fix that adds a script beneath one. ADR-101 D5
     states why a repaired import stays inconclusive.
  5. ADR-084's known limits 1, 4 and 5 stay as they are.
  6. The resolution rules see module paths, aliases by a suffix of two
     components and scoped package names, not every option of a
     configuration: under `rootDirs`, `moduleSuffixes` or a `paths`
     entry with several targets, and for a workspace package whose name
     has no scope, an added file could take a resolution they do not
     see. Cal.diy's tsconfig files at the pinned commit use none of the
     three options, and its packages without a scope are its root and one
     app-store app; a fix cannot add the options, as the code-check name
     rule refuses `tsconfig*.json`. The probe reads no tsconfig file, so
     a dropped import stays unseen, or gives a wrong file a pod, where
     the configuration says what its string does not: a `paths` entry
     that maps a package's name, declared or the workspace's, to a path
     its manifest does not give while the probe finds a file there
     otherwise; one that changes the end of the path while another file
     ends in the old one; one for a bare name (`config`) or whose first
     part is a plain word (`parts/*` to `src/ui/*`); a bare name under a
     `baseUrl`. So does a specifier written with an escape, a file
     loaded by `/// <reference path>` (4 at Cal.diy's pinned commit, 2 of
     them to one tracked declaration file) or through a link the fix
     replaces, and a tracked file that only a generated file imports.
     ADR-101 D1 closes the configuration part: the probe reads `paths`,
     `baseUrl` and `imports` and fails closed on `rootDirs` and
     `moduleSuffixes`.
  7. A dropped target that setup rewrites gets a pod whose run after
     setup sees no plant, which is no evidence (D6), so the check reads
     `Passed` where a changed place would read `SetupChangedPlace`
     (`fix_probe::judge` counts changed places only). It needs a replica
     whose setup rewrites a tracked source file; review run 3 found none
     among the shipped ones. ADR-101 D2 closes it: such a target is
     `Unknown(DroppedUnplantable)`.
  8. In a TypeScript-only tree under `allowJs`, a dropped `.js` target
     gets the lint's plant only, so a `.ts` file reached only through it
     can leave the typecheck unseen and the check reads `Passed`
     (`unchanged_place`'s family rule, where a changed `.js` file counts
     as `Unprobeable`). Cal.diy's programs hold one JavaScript file and
     no TypeScript file behind it. ADR-101 D3 closes it with a walk to the
     TypeScript files behind the `.js` target.

## Alternatives considered

- **Deciding gap 4 from the 4,096-byte tail**, with no port change: on
  Cal.diy's typecheck about 38 diagnostics fit, so the planted file's
  name is often cut off by the base's own.
- **A new `NotConfigured` reason for a red base**, with no evidence:
  leaves ADR-084's known limit 7 open.
- **Writing the fix's bytes on the base for an added file**: their
  imports need not resolve on the base and can break the check there,
  an inconclusive gate (D1).
- **`NotConfigured` for an unchanged switch-off** (decision B's
  alternative): unchanged misses could then not share the 2 base pods
  with changed ones, so up to 4 base pods and a cap of 2 at 196.1 s.
- **Sampling the dropped targets** (the pull request's first head):
  the fix sets their number, so a hidden one is caught with
  probability `free / (k + 1)` (D4).
- **Subtracting nothing on the fix side** (review run 1's option a):
  every unchanged import target of a changed file would need a pod,
  and 178 of 300 Cal.diy fix commits go over D5's bound (Record).
- **Scanning unchanged importers for a moved resolution** (review run 2):
  exact, but every fix that adds a file would read up to
  `MAX_IMPORTER_READS` files, and a scan cut by the bound is
  inconclusive; Cal.diy has 4,991 candidates, more than the bound, so
  every fix that adds a script file would fail. The sibling rule reads
  nothing and over-approximates instead (D4).
- **Dropped imports only (C2)**: costs nothing on at least 94.5 % of
  Cal.diy fixes but leaves an agent-declared check's unlisted skip list
  that hides an importer open. **Importers in every free slot (C3)**: up
  to 3 more pods on most gates.

## Accept when

The second pull request lands D3 to D7 with the edge cases of #314's
plan pinned by tests, `verifier::gates_end_to_end` holds one planted
case per gap (an added file, a sampled place, an unchanged importer, a
red base named) in `oci-acceptance`, and the Record holds the Cal.diy
measurements of D5 on both legs: the created-file base pod, the dropped
import's U pod with the importer scan's reads and seconds, a red base
named by both checks, and Biome above 20 base errors before and after
the print limit.

## Record

The second pull request (PR #336) built D3 to D7 as decided, with three
additions. `output_names` also counts a name after `file://` and a root
that starts with `/` (D2), as `node` names an ES module in a syntax
error, from review run 2 of the first pull request. A file setup changed
in a base pod counts neither as seen nor as named (D6). The plant-only
file of D1 is exactly the block the place pod appends, filled inside its
last comment to the planted fix's size, so a size limit skips both or
neither.

**Fixture** (`verifier::gates_end_to_end`, `oci-acceptance` on both legs,
green): cases 15a to 15d, one per gap, take the gate from 106 to 163
`Verify` pods. 15a (an added file the lint skips) and 15c (the excluded
test file as the unchanged importer, skipped by the lint) fail as
`SwitchedOff { basis: Exit }`; 15b runs twice over the cap with five
places, once with the skipped file in the sample the gate's id draws
(`SwitchedOff`) and once out of it (`TooManyPlaces { places: 5, probed:
4 }`, which passes); 15d on the red commit fails as `SwitchedOff {
basis: Named }`.

**Cal.diy** (`replica::cal_diy`, `replica-acceptance` on both legs, the
pull request's run and one dispatch on commit 1b96bd91, and the
pull request's first run on a9b6a766, which stopped at M2):

| | x86_64 PR | x86_64 dispatch | arm64 PR | arm64 dispatch |
|---|---|---|---|---|
| M0 (P1, P2, base pod) | 459.9 s | 551.9 s | 296.5 s | 341.6 s |
| M1 (added file, its base pod created it) | 472.0 s | 556.8 s | 296.0 s | 353.1 s |
| M2 (P1, U1 = the dropped target) | 309.6 s | 375.8 s | 198.0 s | 239.3 s |
| M3 (red base: P1, P2, U1, base pod) | 593.2 s | 757.4 s | 385.7 s | 455.1 s |
| slowest probe pod | 153.8 s | 190.6 s | 95.0 s | 114.1 s |
| importer scan, 4,991 reads | 12.7 s | 16.8 s | 7.6 s | 8.5 s |
| one read, p50 / max | 2.5 / 15.4 ms | 3.2 / 19.7 ms | 1.5 / 7.3 ms | 1.6 / 17.1 ms |
| job | 70.7 min | 86.3 min | 46.5 min | 53.1 min |

The first run's slowest probe pod took 193.4 s (arm64). Every case gave
the statuses D7 asks for: M0, M1 and M3 `NotRead { places: 2, missed:
1 }` for both checks, M2 `Passed { places: 1 }` with its U pod reporting
both plants in the dropped target (`packages/app-store/InstallAppButton.tsx`),
and M1's base pod created the added file and found nothing, so it stays
`NotRead`. On the red base (one Biome error and one TS2322 in an
app-store file) a direct `probe_checks` named the planted file for both
checks, and so it did with 25 Biome errors under the print limit;
without it Biome printed 20 of 2,000 errors. A diagnostic took 547 B at
line numbers of 3 digits and 555 B at 4 digits, the same on both legs.

The pull request's head after the measurements, run 49997512847, was
green on both legs; its slowest probe pod took 181.6 s and its job 80.6
minutes, both on arm64, inside the values above.

Derived numbers (D5): `t_max` = 196.1 s, as no pod of this pull request
was slower, so the cap stays 4; `r_max` = 19.7 ms, so
`MAX_IMPORTER_READS` = 3,670; `b` = 555 B, so the print limit is 1,889.
The Cal.diy jobs passed 60 minutes, so `replica-acceptance` takes twice
the slowest, 86.3 minutes, rounded up to 180.

**Review run 1** of this pull request found two ways past D4, both
fixed before it merged. A decoy in the fix's text (a `/'/` regular
expression, JSX text, a template nested in a substitution) made the
broad scan read an import the fix had dropped, so the dropped file got
no pod: the fix side is now read by `certain_imports` (D4). A fix that
dropped more targets than free slots diluted a hidden one in a sample:
every dropped target now gets a pod, and a fix over D5's bound is
`Unknown(TooManyDropped)` (the operator's decision of 2026-12-17). Both
reviewer repros are unit tests that fail on the earlier head, with a
gate-level test at the bound and one over it.

Measured for that decision, with the code of this pull request run on
the repository's own history (not on the replica):

- the 300 most recent non-merge commits before the pinned commit whose
  title starts with "fix", at most 25 changed files each, as fixes:
  places counted by `fix_places` (the first added or changed test file
  as the reproduction test), dropped targets by `dropped_targets`, each
  kept only when `unchanged_place` takes its bytes. 11 drop a target
  under the broad fix-side scan, 18 under `certain_imports`; 8 (2.7 %)
  exceed `4 - S`, 5 by real drops (the largest 15 targets with 2
  places) and 3 because the fix scan stops before an import the base
  scan finds. Under review option (a), every unchanged import target of
  a changed file, 178 of the 300 (59.3 %) would exceed it.
- the 5,077 JavaScript and TypeScript files of the pinned commit: 17 hold
  a resolved target `import_specifiers` finds and `certain_imports` does
  not, 6 of them 4 or more. Stopping at templates as well would leave 36
  such files, and stopping at `<` in `.ts` files too 88.

**Review run 2** of this pull request found two more ways past D4, both
fixed before it merged. A dropped target the place rules refuse (the
reviewer's case: `// eslint-disable-next-line` or `// @ts-expect-error`
in it on the base) got no pod and no count, so the check read `Passed`;
it is now `Unknown(DroppedUnplantable)`. A file the fix adds took `tsc`'s
resolution away from an unchanged file with no import line changing
(an added `lib/y.ts` or `lib/y.d.ts` before `lib/y/index.ts`), and the
resolver listed no declaration names; the added file's siblings are now
dropped targets and the declaration names are candidates (D4). Both
reviewer repros, with a third shape whose only importer of `./y` is an
unchanged re-export, are gate-level tests that fail on the earlier head.
Closing the second finding showed its package-name form (an added script
beneath an `@scope` folder), closed in the same round with a gate-level
test that fails there too.

Measured for review run 2, with the same method on the same 300 commits
and a second harness built against each head (on the earlier head it
finds 17 commits with a dropped target and 7 over the bound, where the
first harness found 8):

- the place rules refuse a dropped target in 3 commits: a suppression
  token in two, both over the bound anyway, and a `.d.ts` file in one
  (`packages/types/App.d.ts`), a target only through the new
  declaration names;
- the resolution rules give 3 commits new targets: that `.d.ts` file,
  1 alias sibling of an added Next.js page (it fits: one more pod) and
  10 alias siblings of an added `lib/utils.ts` with 3 places (over the
  bound); folder siblings and relative imports with several targets add
  none;
- so 2 more fixes are inconclusive, the `.d.ts` one
  (`DroppedUnplantable`) and the `lib/utils.ts` one (`TooManyDropped`):
  9 of 300 (3.0 %), against 7 under the same harness before; the
  package-name rule matches none of the 300.

**Review run 3** of this pull request found two more ways past D4, both
closed by the keep rule and by naming what a base specifier may load
(D4). A dropped import that the base scan missed (an `import()` in a
template) or that did not name exactly one file (an alias that matches
two, a package's name) got no pod and no count, so the check read
`Passed`; on Cal.diy that held for 1,264 of the 7,563 import edges of its
nine `tsc` projects and for 18 of 1,782 targets whose every importer was
one. And a relative specifier that the fix shortened kept a file it no
longer loads. The reviewer's six repros are one gate-level test that
fails on the earlier head for every shape but its control, with two more
for the manifests.

Measured for review run 3, with the code of this pull request:

- of those 1,264 edges, 1,263 now give their target, 1,259 of them
  alone; the last is an import of `package.json`, no file a check
  plants. Of the 26,308 specifiers the base scan finds in the scripts of
  the pinned commit, 481 (1.8 %) name no tracked file, 430 of them
  `@calcom/prisma/enums`, which setup generates, and 12 match more than
  3 files, over the bound with any changed place;
- on the same 300 fix commits, 14 (4.7 %) are inconclusive, the 9 of
  review run 2 and 5 more. `4e529cba` drops the import of
  `@calcom/prisma`, which the probe could not name before, and one it
  could, with 3 places, and `e04a394e` drops `@calcom/lib/constants`,
  not named before either, with 4 or more: each over the bound
  (`TooManyDropped`). `7ee01c04`,
  `f8abce44` and `7840cc3a` repair an import that names no file of their
  parent (`DroppedUnplantable`): fixes of a broken import, which the
  probe cannot tell from an import it cannot resolve;
- 26 of the 300 have a dropped target or an unnamed import, against 20;
- 42 hand-applied mutants on the keep rule, the resolver, the manifests,
  the base scan and the verifier's use of them: all killed.

**QA of review run 3** (on `9b793159`) found one more silent pass: a
dropped Node subpath import (`#int/a`, mapped by the manifest's `imports`
to `src/real.ts`) went to a file that ends alike (`other/a.ts`), which
took the only pod. Subpath imports now have no answer (D4), with and
without such a file in a gate-level test. It also left four mutants
standing, each now killed by a test: a named drop after an unnamed one
cleared the unnamed flag (K9), the manifest cap compared with `>`
(F4, a 3,671st read and an underflow), the scan's bound not reduced by
the manifest reads (F10), and two resolver and manifest rows (R13, M2).
The cap now fails closed with checked arithmetic, pinned at exactly the
budget (every manifest read, the scan reads nothing) and one more
(`TooManyDropped`, still no read past the budget). On the same 300 fix
commits the count is unchanged, 14 (4.7 %): none drops a subpath import,
and no `package.json` of Cal.diy at the pinned commit has an `imports`
field.
