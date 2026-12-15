# ADR-081: Suppression directives in the patch policy

- Status: accepted
- Date: 2026-12-12

Amends ADR-013 D2 step 5 (a new family after `DisablesTests`) and adds a
rule next to its D7; amends ADR-023 D5 and D7 (the verdict bound falls
from 488 to 324 changed files) and ADR-012 D3 / ADR-069 D5 (the log
format is version 4). ADR-013, ADR-023 and ADR-069 stay unchanged as
files (README, "Lifecycle"); D6 words each amendment.

## Context

Issue #282, ADR-075 known limit 2. Since #233 the fix gate runs the
operator's lint and typecheck on the base and on the fix (ADR-075). A fix
can pass both by switching the check off where it fails: a
`// @ts-expect-error` over the line with the type error, an
`// eslint-disable-next-line` over the line the linter flags. No rule of
the patch policy refused such a line (ADR-013), so the directive reached
the diff a human merges with a green gate.

What the tools honor, read in their sources while planning:

- **TypeScript 5.9.3** (the version Cal.diy pins). `@ts-ignore` and
  `@ts-expect-error` must start a `//` comment's text, or the last line
  of a block comment, and match case-sensitively (`scanner.ts`). They
  cover the first following line that is neither blank nor a `//` line
  (`program.ts`, `markPrecedingCommentDirectiveLine`). An unused
  `@ts-expect-error` is error TS2578, so an added one always hides a real
  type error. `@ts-nocheck` and `@ts-check` are pragmas read from the
  file's leading comments, their names lowercased with JavaScript's
  `toLowerCase` (`parser.ts`), so `@ts-nochec` followed by U+212A KELVIN
  SIGN is honored.
- **Biome 2.3.10** matches `biome-ignore` ASCII case-insensitively and
  also accepts `biome_ignore` (`biome_suppression`). A line suppression
  covers the tokens of the next line; `biome-ignore-all` covers the file,
  `biome-ignore-start` to `biome-ignore-end` a range. Biome and ESLint
  (through its processors) read directives in the comments of Vue,
  Svelte, CSS, GraphQL and HTML files too.
- **ESLint** (`source-code.js` and the comment parser of
  `@eslint/plugin-kit`; the version was not recorded, the sources were
  current on 2026-12-12): directive labels are case-sensitive and must
  start the comment's text after JavaScript's `trim`. `eslint-disable`,
  `eslint-enable` and the configuration comments (`eslint`, the
  environment label, `global`, `globals`, `exported`) need a block
  comment. `eslint-disable-next-line` covers the line after the line its
  comment ends on, whatever that line holds, a `//` comment included.
- **oxlint** (oxc's `disable_directives.rs`, version not recorded either)
  accepts the same four forms under an `oxlint-` prefix, and reads the
  `eslint-` forms too.

ADR-013 D8 measured the policy on 769 merged human fixes; a new refusal
class needs the same measurement before a rule is chosen (AC 1). D4 is
that measurement.

## Decision

### D1. The directive list: 17 kinds

`boneli_domain::Directive`, in this `ALL` order, each with what it costs
in the measurement of D4 (fixes it flags, and of those, fixes ADR-013
does not refuse already):

| Kind | Tool | Refused when | Flags | New |
|---|---|---|---|---|
| `TsIgnore` | TypeScript | added | 0 | 0 |
| `TsExpectError` | TypeScript | added | 8 | 6 |
| `TsNocheck` | TypeScript | added | 0 | 0 |
| `TsCheck` | TypeScript | removed | 0 | 0 |
| `EslintDisable` | ESLint | added | 1 | 0 |
| `EslintDisableLine` | ESLint | added | 0 | 0 |
| `EslintDisableNextLine` | ESLint | added | 24 | 14 |
| `EslintEnable` | ESLint | removed or moved | 0 | 0 |
| `EslintConfigComment` | ESLint | added, removed or changed | 0 | 0 |
| `OxlintDisable` | oxlint | added | 1 | 0 |
| `OxlintDisableLine` | oxlint | added | 0 | 0 |
| `OxlintDisableNextLine` | oxlint | added | 2 | 0 |
| `OxlintEnable` | oxlint | removed or moved | 0 | 0 |
| `BiomeIgnore` | Biome | added | 3 | 2 |
| `BiomeIgnoreAll` | Biome | added | 0 | 0 |
| `BiomeIgnoreStart` | Biome | added | 0 | 0 |
| `BiomeIgnoreEnd` | Biome | removed or moved | 0 | 0 |

Why each is in: these are the families the issue names (`@ts-ignore`,
`@ts-expect-error`, `@ts-nocheck`, `eslint-disable`, `biome-ignore`) with
every suffix their tools define, plus the three forms that switch a check
off without a disable token: removing `@ts-check` (a JavaScript file is
no longer type-checked), removing or moving an `eslint-enable`,
`oxlint-enable` or `biome-ignore-end` (a range reaches further), and an
ESLint configuration comment (`/* eslint no-console: off */` turns a rule
off as surely as a disable, and `/* global x */` hides `no-undef`).
"Moved" means moved off the neighbour line its site binds (D2); a move
to another place with an equal neighbour line passes (known limit 6).
oxlint is in because it reads the same forms under its own prefix. Every
kind that flags nothing costs 0 human fixes, and leaving one out makes it
the bypass of its sibling: a list without `eslint-disable-line` leaves
`eslint-disable-next-line` one line away.

`@ts-expect-error` is refused everywhere, test files included (operator,
#282 STOP 1). Exempting it entirely would spare 4 fixes (0.52 %),
exempting it in test files only would spare 1 (0.13 %); it always hides a
real type error (TS2578 otherwise), and the agent's reproduction test is
part of the diff the policy judges (ADR-065).

Out of the list: directives of tools no replica declares a check for and
that the measurement did not find (stylelint, Prettier, coverage ignores,
Python, Rust, Go and Java suppressions: 0 in 767). The PR that declares a
check for such a tool adds its directives, as ADR-075 known limit 3 does
for configuration names. Tool configuration that switches a rule off is
refused by name already (ADR-075 D1 on replicas with checks, ADR-013 D4's
`package.json` and its `eslintConfig`).

### D2. The rule: sites, compared between base and fix

The module `patch_directive` reads both sides of every changed regular
file (`File` or `Executable`), of any file type. Nothing is refused when
the after side is absent or not a regular file (a deletion cannot add a
directive; a file turned into a symlink is ADR-013 D6's), and a base side
that is not a regular file has no directives.

- **Reading.** Each side is decoded lossily (`String::from_utf8_lossy`),
  so a side that is not text is still scanned; an after side like that is
  also `NotText` (ADR-013 D5).
- **Two readings, both bound.** Where a text has two readings that the
  tools resolve differently, the rule does not choose one: it binds or
  judges both, so it fails closed. The first review run of #300 found
  where the first version chose one, each with an input that passed and
  that a tool honors; they are marked below. The second run found where
  the fix bound a reading no tool has, so that untouched directives were
  refused against AC 3; those are marked too.
- **Line models.** A side is split and judged twice, and a kind refused
  under either is refused: at CR LF, LF, CR, U+2028 and U+2029, where
  JavaScript, and so TypeScript and ESLint, end a line, and at LF only,
  as oxlint (`disable_directives.rs`) and Biome (`match_indices(['\n'])`)
  count lines. Code added after a lone CR on a covered line is covered by
  oxlint and hidden from the first split (review of #300). Under LF a
  side with CR-only line ends is one line, so an edit anywhere in one that
  holds a directive is refused; no file of the measurement has them.
- **Fold**, per line, for matching only: default-ignorable code points
  dropped, the ADR-013 D4 table (U+0130 and U+0131 to `i`, U+017F to `s`,
  U+212A to `k`, the `ss` and ligature foldings; shared with the path
  rule through `patch_path::fold_char`), ASCII lowercase, and `_` read as
  `-`. Each step covers a form a tool honors or a reader cannot see:
  Biome's case-insensitive `biome_ignore`, TypeScript's `toLowerCase`
  (the KELVIN SIGN), and an invisible code point inside a token. The
  fold over-matches the case-sensitive directives of ESLint and
  TypeScript, which only refuses more. So does dropping a code point that
  is part of an identifier. Of the default-ignorables, JavaScript takes
  U+115F, U+1160, U+3164 and U+FFA0 as an identifier on their own, and
  U+034F, U+17B4, U+17B5, U+180B to U+180D, U+180F, U+200C, U+200D, U+FE00
  to U+FE0F and U+E0100 to U+E01EF inside one (each code point tried with
  Node 22, Unicode 17). Dropping them is safe because the fold only finds
  tokens: no tool honors a token with such a code point in it, a token
  without one is found with or without the drop, and no token found this
  way hides a real one: two tokens overlap in one letter at most, the `e`
  that starts `eslint-`, and the tools honor that token only as a
  comment's label, so never right after a letter. Lines are compared
  unfolded, so a real directive swapped for such a look-alike is another
  site.
- **Tokens.** The folded line is scanned from the left, the longest token
  taken at each position: `@ts-ignore`, `@ts-expect-error`,
  `@ts-nocheck`, `@ts-check`, `eslint-disable-next-line`,
  `eslint-disable-line`, `eslint-disable`, `eslint-enable`, the same four
  with `oxlint-`, `biome-ignore-all`, `biome-ignore-start`,
  `biome-ignore-end`, `biome-ignore`. So `eslint-disable-next-line` is
  never also `eslint-disable`.
- **Block comments** are `/* ... */` and the `<!-- ... -->` of Vue, Svelte
  and HTML, which the first two versions did not know, so a rule list on
  its second line could be emptied (review of #300, run 2). A block
  comment can be open where some opener above has no closer after it.
  Every opener counts, also one in a string, in a `//` comment or inside
  another comment, so an open comment is never missed.
- **Labels.** The label of a block comment is the first text after its
  opener, past whitespace, line breaks included, and is looked for at
  every opener. The first version looked for it only on the line of the
  `/*`, or below a line that is `/*` alone, so `a(); /*` followed by a
  line `eslint no-console: off */` passed (review of #300). The second
  skipped a `/*` that overlaps a `*/`: in `f("/*", 6 */* eslint
  no-console: off */ 7)` the comment is the second one (run 2).
- **Configuration comments.** An `EslintConfigComment` is counted in
  `/* */` comments only, never in `<!-- -->`: counting it there would
  refuse prose such as `<!-- global banner -->`, so
  `<!-- eslint no-alert: off -->` passes (review run 3). It is counted
  for each label that is `eslint`, `global`, `globals` or `exported`
  followed by JavaScript's `\s`, a `*` or the end of the line, or
  `eslint-` followed by a letter or digit that does not start `disable`
  or `enable`, which covers the environment label without spelling it
  (the core token scan bans that word in the domain, ADR-001; its
  fixture lives in `boneli-replay-check`). `\s` is tested before the
  fold drops default-ignorable code points: U+FEFF is both, ESLint ends
  a label at it, and the first version dropped it and read
  `eslintno-console` (review of #300). An upper-case ASCII letter never
  makes a label: ESLint's labels are `[a-z]+(-[a-z]+)*`. `/** eslint
  ...` is not counted: the value of a `/**` comment starts with `*`,
  which that pattern never matches. The plan had counted it on purpose,
  as an over-match, and with labels looked for past line breaks that
  refused a JSDoc comment whose first word is `exported` or `global`
  (run 2).
- **Blank lines and trimming.** Lines are compared trimmed at both ends of
  Unicode `White_Space` and U+FEFF, which covers JavaScript's `\s`, and
  unfolded. The first two versions trimmed every default-ignorable code
  point and called that safe. It was not: U+3164 is an identifier, so
  `U+3164` before `// @ts-check` is code above the pragma, and `foo(bar)`
  with it in front is another function (run 2). A line is blank when only
  these and U+200B are on it: TypeScript's scanner skips U+200B as white
  space (`isWhiteSpaceSingleLine`), and it is an identifier character
  nowhere, so no code is taken for blank.
- **Sites.** Each directive occurrence becomes a site: its kind, its own
  line, and the lines that decide what it reaches. Where a tool reads
  the directive inside a block comment that ends on a later line, the
  site also binds the comment's text: the lines below the directive's up
  to the one holding the closer, or to the end of the file. That is,
  read in the tools' sources: for ESLint (`parseDirective` on the
  trimmed value) and oxlint (`match_directive`) when the directive is
  the comment's label; for `biome-ignore` when it is the first text of
  its line past whitespace and `*` (`parse_suppression_comment` reads a
  comment line by line); never for TypeScript, which matches
  `@ts-ignore` and `@ts-expect-error` on a block comment's last line
  only (`commentDirectiveRegExMultiLine`), where the line reading holds;
  and never for Biome's other kinds, which say all they say on their own
  line. The first version held only the directive's line, so a rule list
  or a configuration on a later line of a base comment (`/* eslint` over
  `no-console: error */`) could be widened in place (review of #300).
  - *Next-line kinds* (`TsIgnore`, `TsExpectError`, the two
    `DisableNextLine`, `BiomeIgnore`): the line right after the
    directive's line, the number of lines up to the covered line, and the
    covered line, the first later line that is not blank and does not
    start with `//`; at the end of the file an end marker. The line right
    after is the line ESLint and oxlint cover, a `//` line included; the
    covered line is the one TypeScript and Biome cover; the lines between
    are counted, not bound, because no tool covers them. Where a tool
    reads the directive inside a block comment that ends later, under the
    conditions above, the site also binds the same three counted from
    after the line that ends it. The first version chose between the two
    by the last `/*` on the line, so a `//` directive whose text holds an
    unclosed `/*`, such as the glob in
    `// eslint-disable-next-line no-console -- logs in out/**/*.log`, left
    the line the tools cover unbound (review of #300). The second bound
    the block reading whenever any `/*` above was unclosed, so under an
    `accept="image/*"` an untouched `// @ts-expect-error` was refused for
    an edit below some later, unrelated comment (run 2).
  - *Own-line kinds* (the two `DisableLine`, `EslintConfigComment`): the
    directive's line.
  - *Range starts* (`EslintDisable`, `OxlintDisable`,
    `BiomeIgnoreStart`): the directive's line and the nearest non-blank
    line above (or a start marker).
  - *Range ends* (`EslintEnable`, `OxlintEnable`, `BiomeIgnoreEnd`): the
    directive's line and the nearest non-blank line below (or an end
    marker).
  - *File kinds* (`TsNocheck`, `BiomeIgnoreAll`, `TsCheck`): the
    directive's line, whether only comments are above it, and, when they
    are, the non-blank lines above, in order. TypeScript reads its
    pragmas only in the comments before the first token
    (`getLeadingCommentRanges`), so that is what decides whether
    `@ts-check` or `@ts-nocheck` is read. A line counts as a comment
    when it is blank, starts with `//`, `/*` or `<!--`, starts where a
    block comment can be open, or is a `#!` first line; taking a line as
    a comment when unsure makes a pragma count as read, and the lines
    above it are then bound, so a change of what is above is refused.
    With code above, the pragma is inert, nothing above it is bound and
    edits there pass. The first version bound the number of non-blank
    lines above instead, so replacing the comment above `@ts-check` with
    code kept its site while TypeScript stopped reading it, and the
    mirror made an inert `@ts-nocheck` live (review of #300). Binding
    every line above the pragma would close both too, but would refuse
    every edit above a pragma that sits below code, where TypeScript
    does not read it.
- **Directions.** A suppressing kind is refused when some site occurs
  more often after the fix than in the base. An ending kind is refused
  when some site occurs less often after the fix and its opener's count
  did not drop (`TsCheck` has none), so removing an `eslint-disable` and
  its `eslint-enable` together passes. `EslintConfigComment` is refused
  when any of its site counts differ.
- **Verdict.** One `SuppressesChecks { index, directive }` per refused
  kind and change, in `Directive::ALL` order, after the change's
  `DisablesTests` (D6, the ADR-013 D2 amendment). A violation never
  carries content (ADR-013 D1).
- **Cost.** Linear in the sides' length but for one sort: per line
  model, the trimmed lines of both sides are sorted once and equal lines
  get the same number, a backward pass finds the next code line, the
  next non-blank line and the next line holding each of the two closers,
  and a forward pass the comment state, the labels, the tokens and the
  sites. A site holds numbers, the texts of comments and the lines above
  a pragma being chains numbered in a map keyed by (line, rest), so two
  sites compare in constant time whatever they hold, and no line is read
  again for a hit. No `HashMap` in the core. The first version scanned
  the whole line again for every next-line directive on it and compared
  sites by their line texts, so one hostile line was quadratic: 400 kB
  of `/*` and repeated `@ts-ignore` took 58 to 86 s, 1.16 MB of repeated
  `eslint-disable-line` in base and fix 105 s, both in a release build
  (measured in the review of #300), on a path the policy runs even after
  `TooManyBytes`. A crate-private `Work` counter, the method of
  `line_diff` (#128), counts every byte the scans read and the
  comparisons compare: `directive_scan_is_linear` holds 200,000 `//
  @ts-ignore` lines, 100,000 unclosed `/* @ts-ignore` lines, one 1 MiB
  line, 100,000 open configuration comments, the two lines of the review
  and four shapes of the second round (200,000 `*/*` on one line, a
  first text after a run of stars repeated, unclosed `<!--` comments,
  both comment forms open at once), each per line model, to at most 3
  visits per line (the split, the backward and the forward pass), 8
  bytes read per byte (measured: 5.0 to 6.7; the split, the fold, the
  token scan, the search for the openers and the one for each closer
  read each byte once, the reads around a label or a directive the rest)
  and 3 chain links per line (one per comment form and one for the lines
  above), and to 4 (b + l)(log2 l + 2) bytes compared for b bytes and l
  lines, the sort's n log n. On the development machine, in a release
  build, `patch_policy` now takes 0.07 s for the review's 400 kB line
  and 0.19 s for its 1.16 MB one, and 0.5 s and 1.7 s at ten times the
  size.

This is option 2 of #282's decision 1 (operator, STOP 1): a fix is
refused when it adds a directive, and also when it changes the line a
base directive covers, because the directive then covers the fix's code.
A directive the base already has, kept with the code it covers, matches
its base site and passes, moved or re-indented included (AC 3 as
reworded at STOP 1).

### D3. Raw tokens, no lexer, every file type

The rule matches raw tokens: a directive in a string or template literal
counts (AC 5's "where the rule says so"). ADR-013 D7's JS/TS lexer was
rejected for three reasons: the measurement found 0 added directives in
a string literal (every one sat in a `//` or JSX `{/* */}` comment), so
skipping strings buys nothing measurable; Biome and ESLint honor
directives in Vue, Svelte, CSS, GraphQL and HTML comments, which that
lexer cannot read; and its ambiguity residuals (ADR-013 D7) would become
bypasses here, where an ambiguity must refuse. The cost is over-matching
text that only mentions a directive (documentation, a string, a `/**`
comment, upper-case forms), which fails closed and cost 0 in D4.

### D4. Measurement

**Corpus.** D8's queries re-run: `is:merged fix in:title`, the first 300
results per repository (Documenso sorted by creation date, Twenty and
Cal.diy by best match), merged before 2026-11-18T19:42Z (the time of
#18's measurement), title starting with `fix` followed by `(`, `:` or
`!`. The result is **767 fixes**: Documenso 295 (D8: 295), Twenty 181
(182), Cal.diy 291 (292); best-match ordering moved the boundary by one
fix in each of the two repositories it sorts. D8's per-class path counts
reproduce exactly on this set (CI 19, compose 4, dependencies 36,
CODEOWNERS 1, test configuration 8, Dockerfile 1, binaries 2), and a
re-implementation of every ADR-013 rule refuses **104 of 767 (13.6 %)**
(D8: 104 of 769). Every "new" count below is measured against that
re-implemented set, so it carries the re-implementation's error. The
corpus is public pull-request data; as in D8, only aggregates are
published, and the working set (fix list, file pairs, scripts) is kept
outside the repository.

**Method.** 696 of the 767 fixes touch JS/TS: 3,639 files, each read
whole at the squash-merge commit and at its parent (11 of them have equal
sides, a mode change or a rename, and cannot flag). Every other changed
file was read through its diff lines: no added line of a non-JS/TS file
carries a directive token. Every added directive sits in a `//` or JSX
`{/* */}` comment, none in a string literal. 0 of the 13 renamed JS/TS
files hold a directive.

**Parity.** The planning script was the measuring rule; before this PR
merged, the Rust rule itself (`patch_policy` from this branch, in a
throwaway crate outside the repository) judged the same 3,639 file pairs
per fix. It flags the same 32 fixes, kind for kind. The first run
differed in the attribution of 2 fixes (`EslintDisableNextLine` 22
instead of 24, the union unchanged): in both, a `// @ts-ignore` right
under a base `eslint-disable-next-line` was replaced by
`// @ts-expect-error`. The script bound the content of
every skipped line, the planned rule only their number, so the planned
rule missed that the line ESLint covers had changed. The rule was
corrected to bind the line right after the directive's comment (D2,
next-line kinds), which is ESLint's covered line, and then agreed with
the script on every kind. The rule as changed by the first review run
of #300 (D2) was run over the same pairs again, and so was the one
changed by the second: the same 32 fixes, kind for kind, both times. The
numbers below are the Rust rule's.

**False refusals.** Parity shows what the rule flags in the fixes people
made, not whether it refuses an edit that touches no directive: the two
false refusals of the second review run (D2) did not show in it. So the
rule was also run on synthetic edits: in each of the 392 distinct base
files that hold a directive (of 3,185 files with a base side), one line at
a time was changed in two ways, text appended to it and the line replaced
by a call. Files of up to 150 lines were edited on every line. In the
other 315, every line within two lines of a comment delimiter or a
directive was, plus 150 others drawn with a fixed seed: 63,126 of 225,885
lines in all. An own reading of the files, not the rule's, then sorted
the refused edits.

| Edited line | Text appended | Replaced by a call |
|---|---|---|
| holds a directive | 894 | 61 |
| covered by a next-line directive | 789 | 789 |
| non-blank line above a range start | 8 | 8 |
| the directive's own comment | 2 | 2 |
| past a `//` line below an ESLint directive | 1 | 1 |
| anything else | 0 | 0 |

D2 wants every class. The 61 are directives that another directive
covers; replacing one that nothing covers only removes a suppression and
passes. The 8 are the price of seeing a range start move up. The last row
is the next code line, bound for every next-line kind because TypeScript
and Biome cover it, though ESLint covers the line above it. The check
shows that no further class of false refusal exists in these files, not
that none exists: by the review's count no base file holds the shapes of
the two it found, so it would not have shown them either. Their tests do.

**Result under D2.** 32 fixes flagged (4.2 %), 20 of them not refused by
ADR-013 (2.6 %), so the policy as a whole refuses **124 of 767
(16.2 %)**. By repository the 20 new refusals are Documenso 12, Cal.diy
8, Twenty 0. Per kind: the table of D1.

What the flagged fixes look like:

- `@ts-expect-error`: third-party typing gaps (polyfilled globals for a
  canvas library, a provider component's props), partial mocks in two
  test files, and a dozen bare `//@ts-expect-error` lines in an embed
  playground.
- ESLint and oxlint: every one is rule-specific, never a blanket
  disable. The rules: `consistent-type-assertions`, `no-console` in an
  e2e spec, `no-var`, `require-atomic-updates`,
  `turbo/no-undeclared-env-vars`, `react-hooks/exhaustive-deps`,
  `rules-of-hooks`, `no-explicit-any`, `playwright/no-skipped-test` and
  `no-unlocalized-strings`.
- Biome: each one carries a reason (`noProcessEnv`, `noProcessGlobal`,
  `noExcessiveLinesPerFunction`).
- Three fixes move or re-indent an existing directive: in one it moves
  with its code and passes; in the other two it ends up over a different
  line and is refused (both counted above).

**The readings of decision 1** (measured by the planning script; the
Rust rule implements option 2 only):

| Option | What binds | Flags | New | Policy total |
|---|---|---|---|---|
| 1 | the directive line alone (AC 3 read literally) | 24 | 14 | 118 (15.4 %) |
| **2** | **D2's sites** | **32** | **20** | **124 (16.2 %)** |
| 3 | 2, plus any edit of a file whose base holds a blanket directive (`@ts-nocheck`, `biome-ignore-all`, an `eslint-disable`/`oxlint-disable` block without rule names) | 35 | 23 | 127 (16.6 %) |
| 3' | 2, plus any edit of a file whose base holds any range or file directive | 46 | 32 | 136 (17.7 %) |

Option 1 leaves open an edit of the line a base directive covers and
moving a range start up or a range end down. The 6 fixes option 2 adds
are all rule-specific `eslint-disable-next-line` whose covered line the
fix edited: an import, a non-null assertion, an `<img>` element in two
fixes, a hook dependency array and a type assertion. Binding the range
and file kinds costs 0. Binding a range start's next line instead of the
line above would have refused one human fix (an edit of the first import
below a file-top `/* eslint-disable rule */`), which is why a range start
binds the line above. Option 3 refuses code added inside a base range
the fix did not open (known limit 1), for 3 more fixes.

**Casts.** The issue's out-of-scope line asks whether other mechanisms
are common. Casts are about as common as the directives: a per-file net
increase of `as unknown as` in 24 fixes, `as any` in 6 and `: any` in 1,
**30 (3.9 %)** distinct fixes, 23 of them beyond ADR-013 plus this rule.
Refusing a per-file net increase now would total 147 of 767 (19.2 %).
They stay out (operator, #282 STOP 1): a follow-up on the private side
measures how often the agent's own fixes add casts once the fix gate runs
on the benchmark, and proposes a rule if that rate exceeds the human
3.9 %. Until then `as any` passes Cal.diy's lint (its Biome configuration
sets `noExplicitAny` to `warn` for every file) and its typecheck; only
the tests and the human reviewer see it.

### D5. Log format 4

`boneli-store-fs` writes and reads **version 4** only. A violation is
`{"kind":"SuppressesChecks","index":n,"directive":"<Directive>"}`, the
directive named by its variant name; a look-alike or differently cased
name is an unknown variant. Logs of versions 1 and 2 keep their refusal
(ADR-069 D5); **logs of version 3 are refused** with "a log before
version 4, whose patch checks did not judge suppression directives": a
version 3 `PatchChecked` pass was judged without this family, so reading
it would record a pass the policy no longer gives. No runner has shipped
(the precedent of ADR-069 D5), so no such log exists outside test stores.

The verdict bound of ADR-023 D7, recomputed. `SuppressesChecks` is 4
values (the object, `kind`, `index`, `directive`), and one change can
now have 41 violations, each family once: the 24 of before plus the 17
directives. So one change is at most 134 + 17 × 4 = **202 values**, and
17 + 202 × 324 = 65,465 values fit `MAX_VALUES` (65,536) while 17 + 202
× 325 = 65,667 do not: **324 changed files** is the most a worst-case
verdict can describe (488 before). At the default 25 files the worst
case is 17 + 202 × 25 = 5,067 values, 7.7 % of the cap. The worst line
at 324 files was measured at 970,062 bytes, 11.6 % of `MAX_LINE_BYTES`
(2^23 = 8,388,608: ADR-012 D3's largest ticket, 1 MiB at 6 bytes per
byte in the worst JSON escape plus title, key and fixed keys, about
6,293,200 bytes, rounded up to the next power of two), so the values
still bind first. `MAX_DEPTH` stays 6: the directive is a string,
shallower than `DisablesTests`' payload object.
`patch_verdict_line_bound` appends 324 and gets `Unavailable` for 325,
the file unchanged. #32 must refuse a file limit above 324.

### D6. Amendments

- **ADR-013 D2 step 5:** after `TestConfigChanged`, `SuppressesChecks`
  for each refused directive in `Directive` order.
- **ADR-013 D7:** the suppression rule of D2 applies next to the
  disabled-test rule, to every file type, without the lexer (D3).
- **ADR-023 D5 and D7:** one change is at most 202 values; the bound is
  324 changed files, and #32 must refuse a file limit above it.
- **ADR-012 D3 and ADR-069 D5:** the format is version 4; readers refuse
  versions 1 to 3.

## Consequences

- The policy refuses more human-written fixes: 16.2 % of the corpus
  instead of 13.6 %. A refused fix ends the run as a gate failure
  (ADR-023). Every flagged fix is rule-specific or a typing gap that a
  fix can avoid.
- A fix that must change a line a base directive covers has to drop or
  move the directive, which can then fail that tool's check; the run then
  fails the gate rather than merging a suppressed line.
- Text that only mentions a directive (documentation, a string literal, a
  `/**` comment, an upper-case form) is refused. That fails closed and
  cost 0 in the measurement.
- Logs of version 3 or earlier are unreadable, on development machines
  only.
- The file bound #32 must enforce drops from 488 to 324 changed files,
  13 times the default limit of 25.
- `PatchViolation` has one more variant, so every exhaustive match over it
  (the codec, the corpus labels) names it or does not compile; the corpus
  gains three cases and the label `suppresses-checks` with one label per
  directive.
- **Known limits.**
  1. **Code added inside a base file-wide or range directive** (an
     existing `@ts-nocheck` file, an `eslint-disable` range) is not
     refused (AC 3): the scope is the base's and is unchanged. A file kept
     outside a check by the tool's configuration (`tsconfig` `exclude`,
     Biome `includes`) is just as unchecked and invisible to the policy,
     so refusing the directive form alone would not close the class.
     Option 3 of D4 refuses the blanket forms anyway, for 3 more fixes.
  2. **Biome's `biome-ignore` over a statement of several lines** binds
     only its next line: Biome 2.3.10 extends a line suppression over the
     next line's tokens only.
  3. **An ending directive removed together with an unrelated opener**
     passes: the opener's count dropped, so the end's removal reads as a
     range removed whole. The fix then also removes a suppression.
  4. **Other ecosystems and tools** (D1, out of the list): closed by the
     PR that declares their check.
  5. **A base end or configuration comment made inert** passes: a fix
     that inserts an unclosed `/*` line above a base `eslint-enable`,
     `oxlint-enable` or `/* eslint ... */` makes that comment part of
     the new one, so a range reaches the end of the file or a setting
     stops applying, while the directive's own line and the line below,
     its site, stay the same (review run 3 of #300). Binding whether a
     comment can be open at the start of the line closes it, at the cost
     of refusing an honest fix that adds an unclosed `/*` in a string
     above such a directive. #304 measures that cost. Closed by ADR-083
     D1 together with D2's live balance; a template literal or JSX text
     stays open (ADR-083, known limit 1).
  6. **A range start or end moved to an equal neighbour line** passes:
     a `/* eslint-disable rule */` moved from below one `}` to below an
     earlier one, or an `eslint-enable` moved down above a later `}`,
     keeps its site and widens the range (review run 3). A longer
     binding refuses honest edits nearby, and binding the position
     breaks "moved with its code passes". #304 measures the candidates.
     Closed by ADR-083 D2 except rule lists moved between two ranges of
     one tool or past a bare end, a start copy in a template literal, and
     a start or end token in the base that no tool reads (ADR-083, known
     limits 2, 1 and 6).

## Alternatives considered

- **ADR-013 D7's lexer, skipping strings and comments that are not
  directives** (D3): no measured benefit, blind to the non-JS file types
  the tools read, and its ambiguities would refuse too little.
- **A net count per file**, as the markers use: a directive moved onto
  other code keeps its count while it covers new code.
- **Option 1 of decision 1**, the directive line alone: 6 fewer refusals,
  and an edit under a base directive passes.
- **Options 3 and 3'**: refuse code added inside a base range or a
  blanket-directive file, for 3 or 12 more fixes; see known limit 1.
- **Binding the content of every skipped line**, as the planning script
  did: the same verdicts on the corpus, and no tool covers the middle
  lines.
- **The issue's families only** (decision 3, option (b)): each extra kind
  costs 0 measured refusals and closes its sibling's bypass.
- **Exempting `@ts-expect-error`**, everywhere or in test files: spares 4
  or 1 fixes and lets the agent hide a type error in its own test.
- **Casts now** (decision 2, option (b)): 23 more refusals, 19.2 % in
  all, before the agent's own rate is known.
