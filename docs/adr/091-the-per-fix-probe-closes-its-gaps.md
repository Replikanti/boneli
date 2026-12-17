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
the fix does, so a fix cannot aim at an unsampled file, provided the
composition root wires an `Ids` the agent cannot predict (a requirement
on #32). A sampled run reports `NotConfigured(TooManyPlaces(Sample))`
when nothing else fails, `Sample::new(places, probed)` refusing
`probed >= places`. The cap counts the files that are a place for at
least one probed check, each once, as ADR-084 D3 does; a check none of
whose places the sample drew reads `TooManyPlaces` too.

### D4. Unchanged files: dropped imports and one importer (second pull request)

The pods the places leave free under the cap take unchanged files:
first the files a changed file stopped importing (resolved import
targets of its base version that its fix version lacks, kept only when
exactly one unchanged regular file matches), in `scan_order(id, ...)`;
then, while a slot is free, one unchanged importer of any changed path,
found by reading candidates in `scan_order` up to `MAX_IMPORTER_READS`
reads. These pods (U1, ...) start from F's snapshot and plant unchanged
files under ADR-080 D1's path and content rules, never the reproduction
test or a runner path, each for the probed checks of its extension
family. A miss on F goes to the base pods like any miss (decision B); an
unchanged miss never makes a claim of its own. A narrow hide among `m`
importers is caught with probability `1/m`.

Imports are read lexically (`import_specifiers`): the string literal
after `from`, `import(`, `require(` or a bare `import`, outside comments
and other strings, without escapes or substitutions. A specifier
resolves (`resolve_specifier`) when it is relative, joined to the
importer's folder and normalised with nothing above the root, or an
alias `@scope/name/rest`, `~/rest` or `@/rest` matched as a
component-bounded suffix of at least two components; then as the file
itself, with one of the 8 extensions, as `/index` with one, or as the
TypeScript counterpart of a `.js`, `.jsx`, `.mjs` or `.cjs` name. Bare
package names, `node:`, `file:`, absolute paths and URLs resolve to
nothing. A dropped target is compared after resolution, so a specifier
rewritten to another string for the same file drops nothing. The
importer scan resolves against the changed paths only, so an ambiguous
alias still counts as an importer of a changed file it matches.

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
- **The scan bound.** `MAX_IMPORTER_READS = floor((T - (cap + 2) ×
  t_max) / r_max)`, where `r_max` is the slowest measured `Git::read`:
  the scan gets what the doubling leaves: 1,248.9 - 6 × 196.1 = 72.3 s.
  The slowest measured read took 19.7 ms (Record), so
  `MAX_IMPORTER_READS` = floor(72.3 / 0.0197) = 3,670 (the planning
  estimate, 9.2 ms from the dev host, gave 7,858). Cal.diy has 4,991
  candidates, so a scan on a fix with no unchanged importer of its
  files stops after 3,670 of them; all 4,991 took 7.6 to 16.8 s in the
  measurements, the bound rests on the slowest single read. With
  leftover time near 0 the scan reads nothing and gap 3 rests on the
  dropped imports alone.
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
`places` and `probed`, decoded strictly; version 5 refused, as ADR-084
D6 refused 4), and the report labels that say which evidence failed the
fix and how many places were sampled.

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
  sample and the scan order, so the composition root (#32) must wire one
  whose values the agent cannot predict.
- The probe opens more pods than ADR-084's: the free slots under the cap
  take U pods, and base pods open on a red or broken base too, all
  inside the doubling bound of D5.
- **Known limits** (of the whole ADR, after the second pull request).
  1. A tool that prints no file paths keeps `NotRead` on a red base.
  2. An honest fix that drops the last import of a file no tsc project
     includes fails as `SwitchedOff` (decision B); at most 16 of 291
     Cal.diy fixes (5.5 %) drop any workspace import at all.
  3. Sampling catches a narrowed file with probability `S/N`, not 1.
  4. ADR-084's known limits 1, 4 and 5 stay as they are.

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

Derived numbers (D5): `t_max` = 196.1 s, as no pod of this pull request
was slower, so the cap stays 4; `r_max` = 19.7 ms, so
`MAX_IMPORTER_READS` = 3,670; `b` = 555 B, so the print limit is 1,889.
The Cal.diy jobs passed 60 minutes, so `replica-acceptance` takes twice
the slowest, 86.3 minutes, rounded up to 180.
