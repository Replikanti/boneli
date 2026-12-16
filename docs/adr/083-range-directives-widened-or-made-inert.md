# ADR-083: Range directives widened or made inert

- Status: accepted
- Date: 2026-12-15

Amends ADR-081 D1 ("moved"), D2 and D4. ADR-081 stays unchanged as a
file but for a pointer sentence in its known limits 5 and 6 (README,
"Lifecycle"); D6 words each amendment.

## Context

Issue #304. ADR-081 refuses a fix that adds a suppression directive or
changes the line a base directive covers: each directive occurrence is a
*site*, its own line plus the lines that decide what it reaches, and a
suppressing site that occurs more often after the fix, or an ending site
that occurs less often, is refused. The last review run of #300 found two
ways a fix can still widen a range directive the base file already holds,
both with a base range and a deliberate edit, both passing `patch_policy`
on #300's head in a release build. ADR-081 records them as known limits 5
and 6.

1. **An end or configuration comment made inert** (finding 12). Base:
   `/* eslint-disable no-console */`, `a()`, `/* eslint-enable
   no-console */`, `b()`. The fix inserts a line `/* note` above the
   `eslint-enable`. That comment runs to the old comment's `*/`, so the
   enable is no longer a comment label and the range reaches the end of
   the file. The enable's own line and the line below are unchanged, so
   its site matches and the fix passes. The same works for
   `oxlint-enable`, `biome-ignore-end` and a base `/* eslint no-console:
   error */`, which stops applying.
2. **A range start or end moved to an equal neighbour line** (finding
   13). A `/* eslint-disable no-console */` below the `}` of one function,
   moved below the `}` of an earlier function, keeps its site (its line and
   the non-blank line above) and now covers more code; an `eslint-enable`
   moved down above a later `}` does the same for the end. ADR-081 D1 says
   a moved end is refused, so this contradicted it.

The issue asks to close both, or to show by measurement that closing
them costs more honest refusals than the bypass is worth. Every number
below was measured while planning (#304's plan comment) on a copy of
`boneli-domain` with each candidate behind a flag, and then once more on
this PR's rule (D3, "Parity").

## Decision

### D1. The live count (finding 12)

Each site of a range start (`EslintDisable`, `OxlintDisable`,
`BiomeIgnoreStart`), a range end (`EslintEnable`, `OxlintEnable`,
`BiomeIgnoreEnd`) and a configuration comment (`EslintConfigComment`)
also records `open`: whether a block comment (`/*` or `<!--`) can be open
at the start of the line that holds the directive's opener. That is
ADR-081 D2's comment state, which the forward pass already computes:
every opener counts, also one in a string, so an open comment is never
missed. For a label on a later line than its `/*`, the state is read at
the opener's line, and the site also binds that line's identity: the
label's own line starts inside that very `/*` on both sides, so its state
says nothing.

A site is *live* when `open` is false. The merge groups sites by their
key, the site without `open`, and counts all sites and the live ones per
key, for the base and for the fix:

- a range start is refused when its count grows or its live count grows
  (made live: a comment around it closed);
- an ending kind is ended when its count drops or its live count drops
  (made inert), and ADR-081's opener exemption (known limit 3) still
  applies, so an end made inert while its start is removed passes here;
  where the base repeats that start, so one copy still opens the range,
  the live balance of D2 refuses it;
- a configuration comment is refused when either count changes: made
  inert it stops applying, made live it starts to.

A start made possibly inert, and an end made live, switch nothing off and
pass. The count is per key, so it alone misses an end made inert next to
an identical live end added at another equal neighbour (review run 1 of
#310); D2's live balance closes that.

Left out, each with its reason:

- **The TypeScript file pragmas** (`@ts-nocheck`, `@ts-check`): ADR-081
  D2 binds the lines above them already, so a `/*` inserted above one
  changes its site.
- **Next-line and own-line suppressing kinds** (`@ts-ignore`,
  `eslint-disable-next-line`, ...). Made live by removing a comment
  around them, they switch a check off, and the same count would refuse
  that (candidate 12C). It costs 136 more refused synthetic edits than
  this rule, in the 6 files whose next-line directive already reads as
  possibly open (D3); 130 of them are an honest `/** */` comment inserted
  between a glob string in code and the directive, whose `*/` closes the
  glob's opener under the raw reading. In all 6 files the directive
  reads open because of a glob string, not a commented-out block. That
  edit is far more common than the bypass, which needs a commented-out
  directive, so it stays open (known limit 5; operator, #304 STOP 1).

### D2. The balance (finding 13)

For each line and each tool, the *balance* is the number of that tool's
range starts minus its range ends above the line, the line's own starts
included. Each tool has two: the *raw* balance counts every range
directive, the *live* balance only the live ones (D1). The tools are
ESLint (`eslint-disable` and `eslint-enable`), oxlint (`eslint-` and
`oxlint-` forms, because oxlint reads both, ADR-081 D1) and Biome
(`biome-ignore-start` and `-end`). Within a line
the range hits are taken in offset order, and the line's value is the
highest the balance reaches on it, so a start and an end on one line
with code between give the line 1 and the next line 0 again.

Each of the two is kept twice, unclamped and clamped, so a tool has four
balances. In the unclamped ones an end with nothing open still counts,
so after `eslint-disable a, b`, `eslint-enable a` and `eslint-enable b`
the balance reads 1, 0, -1, and moving the second end down shows: for
ESLint `b` stays open after the first end, and the balance per tool
cannot see that. In the clamped ones an end adds nothing while the
balance reads 0 or less, as the tool reads an end with nothing open. The
unclamped ones alone let a range start move below its own end, or the
end above its start, to an equal neighbour: every site keeps its line
and neighbour, and the end the move leaves with nothing open counts -1,
so the lines the range now reaches read as before while the range runs
to the end of the file (review run 3 of #310, item 1; on the start moved
below its end, ESLint 9 in the review flagged the call in the base and
nothing in the fix). The
clamped ones read those lines 1. Each pair alone misses what the other
sees (D3), so the rule takes all four: a fix may raise none of them.

A start identical to the last range directive its balance read, itself
a start, adds nothing: that tool already suppresses what it would. Every
other directive updates the last one, so a start after an end counts
again. Each balance keeps its own last directive, so in the live balance
a commented-out copy of a start never absorbs a live start below it.
Without this, code moved between two sections of repeated identical
starts is refused (one Cal.diy view at the pinned head holds nine
identical JSX starts and no end); without the "itself a start", a
repeated start moved past an end to an equal neighbour passes.

The rule compares, per line identity (ADR-081's number for equal trimmed
lines), tool and balance, the fix's balances with the base's, and no
balance may rise. The fix's added copies of that line are set
aside first, its highest values: a line
added inside a base range is ADR-081 known limit 1 and passes. The rest
of the fix's values, highest first, may not exceed the base's, highest
first. A greater value means the fix put a line the base holds under a
range of that tool that did not cover it, so the tool's start kind is
refused: a widened `eslint-` range reports `EslintDisable` and
`OxlintDisable`, because both tools read it, an `oxlint-` range
`OxlintDisable`, a Biome range `BiomeIgnoreStart`. Blank lines, by
ADR-081's `lead` test, have no balance.

Both balances are needed. The raw one alone, as #310 first committed it,
reads an end made inert as an end and a commented-out start as a start:
an end made inert while an identical live end is added at a later equal
neighbour, a live start moved up below an inert copy of itself (the copy
absorbs it in the collapse), a live start traded for an inert one, and a
repeated start removed while the end is made inert all passed (review
run 1 of #310, findings 1, 2 and 4; ESLint 9 reported one console call
more in each base than in its fix). In the live balance each of these
raises the lines the range now reaches. The live one alone would let a
directive that reads open on both sides move freely, since it counts
nowhere; the raw balance still binds it. With the live balance, a fix
that makes a base end inert, or a start live, also names the tool's
start kind next to the kind D1 names.

The fix's ends count only as copies of the base's. Both balances read
raw tokens, so an end token no tool reads (prose in a comment, a string,
JSX text, a template literal) would count as an end, and a fix that
widens a range could add such a line below it to lower the balance again
(review run 2 of #310, finding 1: `// note: eslint-enable is not needed
here` or `const tag = "eslint-enable";` below a start moved up, `//
eslint-enable happens later` left where an end was moved down from, the
token on the note line of an end made inert; on the first two, ESLint 9
in the review flagged a console call in the base and nothing in the
fix). So per end key, the
end's own line and the line below it (D1's key, `open` cleared), the
fix's copies count in the raw balance at most as many times as the base
holds that key, and the copies that count are the last ones in the file;
in the live balance the same with the fix's live copies against the
base's live count. The base's ends all count. An end the fix adds can
only narrow a range, so leaving it out never hides a widening, and a fix
that adds an end sees its balances unchanged and passes. Counting the
last copies gives every line the highest balance any choice of copies
would give, so the choice fails closed. An end whose own line or bound
neighbour the fix changes has a key the base lacks and counts in neither
balance: ADR-081 already refuses that end as removed or moved, and the
balance now also names the start kinds. The rule reads no position, so a
string that holds a whole comment (`"/* eslint-enable */"`), a `//`
comment whose first text is the token but names other rules, a copy of
the end line in a template literal and an exact copy of an end line with
another neighbour all count in neither balance alike. Its cost: an
identical end with the same neighbour added below the base's copy, and a
commented-out copy of a live end made live below it, count in place of
the upper copy, so the lines between rise and the fix is refused though
ESLint reads no change (`identical_end_added_below_its_copy_is_refused`).

A range moved with its code keeps every line's balance (ADR-081 D2's
"moved with its code passes"). A fix that adds a start above base code,
or removes or moves down an end, also raises the balance of the base
lines the range now reaches, so such a fix is now refused as the start
kind too, next to the kind ADR-081 names; one change still names each
kind at most once.

Code moved literally from outside into a base range is refused when
nothing else in the fix shares its text: it is the same act as the start
moved up over it, and a count of identities cannot tell the two apart. A
one-character change makes such code an added line, and so does a copy
of the line left behind in a comment where it was, since the added copy
is set aside from the top, the moved one (known limit 4). The balance
stops plain literal moves only.

### D3. Measurement

**Baseline.** Main at 6f57cab, on the 767 merged human fixes of ADR-081
D4 (ADR-013 D8's corpus): 32 fixes flagged, 20 beyond ADR-013, policy
total 124 of 767 (16.2 %), each kind's column as in ADR-081 D1. ADR-081
D4's two-edit synthetic check (392 files, 63,126 lines) reproduced its
table row for row (2,555 refused edits).

**The denominator.** Of the 767 fixes, 16 (19 changed files) touch a file
whose base holds a range start; none touches one with a range end or a
configuration comment. 18 of the 26 starts in those files sit on lines 1
to 3, and the other 8 are one file's eight identical JSX
`{/* eslint-disable ... */}` lines. So the 767 cannot show either
finding's cost for ends or configuration comments, and the synthetic
check also ran on the three replica repositories at their pinned heads,
51,602 JS/TS files in all: 222 hold a range start (213 of their 236
starts on lines 1 to 3), 3 a range end and 13 a configuration comment
(all `/* global ... */` in Twenty's integration tests). No range or
configuration directive at the heads sits under a comment that may be
open; 4 files hold a next-line or own-line directive that does, and the
767's files 2.

**Inputs.** The issue's inputs and 29 controls, each a small base/fix
pair, judged by each candidate (Y = refused). Should be refused:

| Input | main | 12A | 12B | 12C | span | eq | ctx2 | ctx3 | cover bit | bit + balance | balance, clamped | balance, plain | **balance, collapsed** | **12B + collapsed** |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| issue 12: `eslint-enable` made inert by `/* note` | - | Y | Y | Y | Y | - | - | - | - | - | - | - | - | Y |
| `oxlint-enable` made inert | - | Y | Y | Y | Y | - | - | - | - | - | - | - | - | Y |
| `biome-ignore-end` made inert | - | Y | Y | Y | Y | - | - | - | - | - | - | - | - | Y |
| an end made inert by `<!--` | - | Y | Y | Y | Y | - | - | - | - | - | - | - | - | Y |
| issue 12: `/* eslint no-console: error */` made inert | - | Y | Y | Y | - | - | - | - | - | - | - | - | - | Y |
| configuration label on the line after its `/*`, made inert | - | Y | Y | Y | - | - | - | - | - | - | - | - | - | Y |
| configuration comment made live | - | Y | Y | Y | - | - | - | - | - | - | - | - | - | Y |
| range start made live | - | - | Y | Y | - | - | Y | Y | - | - | - | - | - | Y |
| next-line directive made live | - | - | - | Y | - | - | - | - | - | - | - | - | - | - |
| issue 13: start moved up to an equal neighbour | - | - | - | - | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| issue 13: end moved down to an equal neighbour | - | - | - | - | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| Biome end moved down to an equal neighbour | - | - | - | - | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| second of two split ends moved down | - | - | - | - | Y | Y | Y | Y | - | Y | - | Y | Y | Y |
| starts of two rules swapped | - | - | - | - | Y | Y | Y | Y | - | Y | Y | Y | Y | Y |
| first of two identical starts moved up | - | - | - | - | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| a repeated start moved past an end, equal neighbours | - | - | - | - | Y | Y | Y | Y | Y | Y | - | - | Y | Y |
| code moved from outside into a base range | - | - | - | - | Y | - | Y | Y | Y | Y | Y | Y | Y | Y |
| rule lists swapped between two ranges of one tool | - | - | - | - | - | - | Y | Y | - | - | - | - | - | - |
| an end and the next start of another rule moved up together | - | - | - | - | Y | - | Y | Y | - | - | - | - | - | - |
| an end made inert inside a template literal | - | - | - | - | Y | - | Y | Y | - | - | - | - | - | - |

Should pass (Y = a false refusal):

| Input | main | 12A | 12B | 12C | span | eq | ctx2 | ctx3 | cover bit | bit + balance | balance, clamped | balance, plain | **balance, collapsed** | **12B + collapsed** |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ADR-081 D2: a range moved with its code to equal neighbours | - | - | - | - | - | - | **Y** | **Y** | - | - | - | - | - | - |
| known limit 1: code added inside a base range | - | - | - | - | **Y** | - | - | - | - | - | - | - | - | - |
| known limit 1: code added under a range with no end | - | - | - | - | **Y** | - | - | - | - | - | - | - | - | - |
| known limit 1: a copy of a base line added inside | - | - | - | - | **Y** | - | - | - | - | - | - | - | - | - |
| an inner nested range removed whole | - | - | - | - | - | - | - | - | **Y** | **Y** | - | - | - | - |
| a range removed whole | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| code edited inside a range | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| code moved out of a range | - | - | - | - | **Y** | - | **Y** | **Y** | - | - | - | - | - | - |
| code moved between two ranges with equal text | - | - | - | - | - | - | - | **Y** | - | - | - | - | - | - |
| code moved between sections of repeated identical starts | - | - | - | - | **Y** | - | **Y** | **Y** | - | **Y** | **Y** | **Y** | - | - |
| `"image/*"` above an end, a `*/` between | - | - | - | - | - | - | **Y** | **Y** | - | - | - | - | - | - |
| `"image/*"` below an end | - | - | - | - | - | - | **Y** | **Y** | - | - | - | - | - | - |
| `"image/*"` directly above `/* global x */` | - | **Y** | **Y** | **Y** | - | - | - | - | - | - | - | - | - | **Y** |

The candidates: 12A, the live count on ends and configuration comments,
a label on a later line read at its opener's line (read at the label's
own line it misses that row and measured the same otherwise); 12B, 12A
plus range starts; 12C, every kind but the two TypeScript file pragmas;
span, the line count between a start and its end (a non-blank count
measured the same); eq, the count of lines equal to the bound neighbour
between start and end; ctx2 and ctx3, two or three non-blank neighbours;
cover bit, whether the last range directive of the tool above the line is
a start, compared per line identity as the balance is; balance, clamped:
an end at 0 leaves 0; balance, plain: every start counts; balance,
collapsed: D2.

**The 767 fixes, before and after.**

| Candidate | Flagged | Beyond ADR-013 | Policy total |
|---|---|---|---|
| main | 32 | 20 | 124 (16.2 %) |
| 12A, 12B, 12C | 32 | 20 | 124 |
| span, non-blank span | 39 | 26 | 130 (16.9 %): 6 more Cal.diy fixes that add code under a line-1 start; a seventh is in ADR-013's set |
| eq, ctx2, ctx3, every cover and balance variant | 32 | 20 | 124 |
| **12B + collapsed balance (this ADR)** | **32** | **20** | **124 (16.2 %)**, the same kinds for every fix |

**Synthetic edits.** Seven edits at each sampled line of every base file
that holds a range or configuration directive: E0 text appended, E1 the
line replaced by a call, E2 a call line inserted before it, E3 the line
deleted, E4 `const zz = "image/*"` inserted before it, E5 `/** zz */`
inserted before it, E6 the line moved to the end of the file. Every line
within two lines of a delimiter or directive is sampled, plus 40 others
per file drawn with a fixed seed: ADR-081 D4's sampler with its cap
lowered from 150 to 40 for time. Files over 6,000 lines are left out (4
generated mock-data files at the heads). An added refusal is an edit main
passes and the candidate refuses; an edit main refuses already, for which
the candidate only names more kinds, does not count.

| Files | Edits | main refuses | 12A | 12B | 12C | span | eq | ctx2 | ctx3 | balance, plain | balance, collapsed | **12B + collapsed** |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| the 767's base files: 19 with a range start, 4 with a `{/* Global ...` JSX comment (23) | 12,327 | 1,105 | 0 | 0 | 47 | 5,283 | 4 | 56 | 86 | 109 | 70 | **70** |
| replica heads (232) | 37,128 | 1,776 | not run | 127 | 89 | not run | 4 | not run | 221 | 221 | 179 | **306** |

- 12A refuses a subset of what 12B refuses, so 12B's 0 on the 767's files
  is 12A's too. 12A was not run at the heads, where all 127 of 12B's
  refusals sit above an end or a configuration comment, which 12A covers
  too.
- The 12C column counts refusals beyond 12B in the 6 files whose
  next-line directive already reads open (known limit 5); elsewhere 12C
  equals 12B.
- The two balances differ only in the 7 files with two or more starts of
  one tool (3,787 edits): plain 253, collapsed 172.
- This rule's added refusals on the 767's files are all E6, a line moved
  to the end of the file, all in the one file with eight identical JSX
  starts: lines from above its first start moved below it, into the range.
- At the heads, 179 of its 306 are E6, in 10 files; 138 of them move a
  line from above a range start into the range. The largest shares are
  the Cal.diy signup view with nine identical JSX starts mid-file (70) and
  a Twenty file whose second `oxlint-disable` sits inside a string that
  the raw reading counts (32).
- The other 127 are 12B's cost, all E4: a `"image/*"` line inserted with
  no `*/` between it and a configuration comment (97, Twenty's integration
  tests), an `oxlint-enable` (25, two Twenty scripts) or an
  `eslint-enable` (5, one Cal.diy test). These 16 files took 696 E4 edits,
  so 18 % of them were refused.

**Parity.** The rule as merged, called through `patch_policy` from this
PR's branch in a throwaway crate outside the repository, against main's
rule called the same way, gave the prototype's verdict on all 40 input
pairs of the planning run (the rows above among them), the same 32 fixes
of the 767 with the same kinds for every fix (124 of 767), and the same
synthetic edits refused: on the 767's base files main 1,105 and 70 added,
all E6 in one file; at the heads main 1,776 and 306 added (127 E4, 179
E6) in 26 files; in both, edit for edit the prototype's set.

**Review run 1 of #310.** The rule above, as first committed, had the raw
balance only, and passed four bypasses: an end made inert with an
identical live end added at a later equal neighbour (for `eslint-`,
`oxlint-` and Biome ends, and under CR LF), a live start moved up past a
commented-out copy of itself, a live start traded for an inert one, and
a repeated start removed while the end is made inert. With the live
balance of D2 each is refused, as the tool's start kinds. A copy inside
a template literal still absorbs a live start (known limit 1), and a
line moved into a range with a commented-out copy left where it was
still passes (known limit 4). The live balance changed no verdict of the
40 input pairs (it names the start kinds next to the end or start kind
on the five rows where an end is made inert or a start made live), none
of the 767 (32 flagged, 20 beyond ADR-013, 124 of 767, the same kinds
for every fix), and no synthetic edit: 70 added on the 767's files and
306 at the heads, the same sets as before, 11 of the 306 naming the start
kinds too. So the live balance costs no measured refusal.

**Review run 2 of #310.** Both balances still counted every end token,
and a decoy end added below a widened range passed (seven pairs of the
review, for `eslint-`, `oxlint-` and Biome ends). Three rules were run
on those pairs and on 16 more decoys and controls written for this
round: the review's, counting an end only where its tool reads one (the
label of a block comment, or the first text of a `//` comment); the
count of the base's copies above; and both together.

| Rule | Decoy pairs refused (23) | Honest controls (5) | 40 inputs | 767 | Synthetic added, 767's files / heads |
|---|---|---|---|---|---|
| label position | 14 | pass | the same verdicts | 32, 124, same kinds | 70 / 306, the same sets |
| **count of the base's copies (this ADR)** | **23** | **pass** | **the same verdicts** | **32, 124, same kinds** | **70 / 306, the same sets** |
| both | 23 | pass | the same verdicts | 32, 124, same kinds | 70 / 306, the same sets |

The label rule leaves open a string holding a whole comment
(`"/* eslint-enable */"`, `"// eslint-enable"`), a `//` comment whose
first text is the token, a copy of the end line inside a template
literal, an exact end line with another neighbour, and these next to an
end moved down and to run 1's commented-out start copy. The count rule
and both rules give the same verdict on every pair and every measured
edit, so the simpler one, the count alone, is taken. The honest controls
(an end added inside a range, a range removed whole, an inner range
removed whole, an end made inert or moved with its start removed) pass
under all three; the count rule refuses the cost pair above, the label
rule does not. Against round 1 the count rule changes no verdict of the
40 inputs, the 767 or the synthetic edits; it names the start kinds next
to the end kind on 2 inputs and 39 edits at the heads that main already
refuses, each an end whose own line or bound neighbour the edit changes.
"Every pair" means the pairs of review runs 1 and 2 and this round's 25;
none of them holds an end or start token in the base where no tool
reads one, and the rules differ exactly there (known limit 6).

**Review run 3 of #310.** A start moved below its own end, or an end
moved above its start, passed (item 1, five pairs: `eslint-`, `oxlint-`,
Biome, and below another whole range), and so did code moved down into a
range below an end with nothing open. Three forms were run: the two
unclamped balances (run 2's rule), the two clamped ones alone, and all
four.

| Balances | Item 1 pairs and the code moved down (6) | Issue input 13, split ends | Review run 1's honest h06 | 40 inputs | 767 | Synthetic added, 767's files / heads |
|---|---|---|---|---|---|---|
| unclamped (run 2) | 0 refused | refused | refused | the same verdicts | 32, 124, same kinds | 70 / 306 |
| clamped alone | 6 refused | passes | passes | 1 verdict lost (input 13) | 32, 124, same kinds | 70 / 306, the same sets |
| **all four (this ADR)** | **6 refused** | **refused** | **refused** | **the same verdicts** | **32, 124, same kinds** | **70 / 306, the same sets and kinds** |

No synthetic edit changes its verdict or its kinds under the clamped
balances. A clamped balance differs from the unclamped one only below an
end with nothing open, and no base file of either set holds one (the
heads hold three end tokens, each closing its own start, and the 767's
base files none, known limit 6's scan), so only an edit that moves or
removes one of those directives could show a difference, and none
did.

The clamped pair alone loses issue input 13, the second of split ends of
another rule moved down, which ESLint reads as a widening of `b`; so the
unclamped pair stays (`second_of_split_ends_moved_down_is_refused` pins
it). Its cost stays too: review run 1's h06, a stray end moved down past
code, is refused though nothing covers that code on either side
(Consequences). All four refuse every item 1 pair and pass the honest
controls written for this round (a range removed whole, a range moved
with its code, a base that holds a stray end and gets an edit elsewhere,
code added below it or a range moved below it, an end removed with its
start), and keep every verdict of review runs 1 and 2 and of the decoy
pairs. The review's differential fuzz (random edits of generated
single-tool files, ESLint the oracle) found 20 widenings that pass run
2's rule, all refused by the clamped pair, and 2 added refusals in 2,879
edits ESLint reads as not widening, both real widenings over lines
without a console call; its cases were not kept, so it was not re-run
here. Raw and live agree on every item 1 pair, so two more rows tell the
clamped pair's halves apart: `oxlint-` line directives behind a glob
string all read open, and only the raw clamped balance rises; an inert
copy of the start above the call already holds the raw balances at 1
there in the base, and only the live clamped one rises (ESLint 9.39.4:
the base flags the call, the fix nothing).

### D4. Cost

D1 adds no pass: the comment state exists, and the label queue carries
two more fields, the opener's line and its state. The forward pass
records each range directive with its line, its live state and its key.
After the merge, which gives the base's count and live count of every
end key, the fix's ends are sorted by key once (n log n) and matched to
those counts, and one pass per side over its lines sums the balances.
Then each non-blank line gives, for each tool present on either side,
one tuple `(identity, slot, side, balance)` per balance, so at most 12
per line (3 tools, raw and live, each unclamped and clamped), and a tool
absent on both sides gives none; one sort of the tuples, n log n, groups
them. A crate-private
`Work` counter `balanced` counts one per line of the summing pass, one
per tuple, one per end of the fix and per base key passed, and one per
comparison of either sort. With e ends, at most bytes / 13 (`eslint-enable`,
the shortest end token, has 13 bytes), that is t = 13 lines + e steps
plus two n log n sorts; the tests bound it by 4 t (log2 t + 2) with
t = 13 × the lines of both line models and both sides + their bytes / 13
(`directive_scan_is_linear`, with 40,000 ends of one key on one line,
and `directive_pairs_are_n_log_n` on a start moved up over 200,000
distinct lines, 100,000 unclosed `/*` lines inserted between a start and
its end, 200,000 lines of `}` between alternating starts and ends, and a
start moved up over 100,000 added decoy ends). Measured, the worst of
them, the start moved over 200,000 lines, takes 207 steps per line
against a bound of 1,372 per line there (99 with two balances per tool),
and the 40,000 ends on one line take 160,034 (bound 8,424,072). The
test also requires at least 12 per line on the pairs (measured 44 to
207): an ESLint range gives 8 tuples per line and the summing pass 1
step, so a tuple sort that is not counted fails it. ADR-081's four counters and their
bounds do not change.
Files without range directives pay nothing but the empty tuple list. The
prototype's wall time on six hostile shapes of up to 400,000 lines was
1.1 to 2.4 times main's on a shared, loaded host, with arrays this rule
does not build, so an upper bound.

### D5. No codec change

No new `Directive` kind and no new violation family. `refused` still
returns each kind at most once per change, so the run log stays format
version 4, and ADR-081 D5's verdict bound (324 changed files, at most 202
log values per change) stays. The replay corpus gains two cases,
`suppression-end-made-inert` and `suppression-range-widened`, and the
expected verdict of `suppression-endings-removed` names the three start
kinds too (D2).

### D6. ADR-081 amended

- **D1, "moved":** "'Moved' means moved off the neighbour line its site
  binds (D2), or a move that raises the range's balance on any line
  (ADR-083 D2); a range moved with its code passes."
- **D2:** the sites of range starts, range ends and configuration
  comments also carry the live state of D1 here, and the merge counts live
  sites; after the sites, the balances of D2 here are compared.
- **D4:** 124 of 767 before and after, the same kinds for every fix.

## Consequences

- A fix that makes a base end or configuration comment inert, or a start
  or configuration comment live, is refused, also when it adds an
  identical live end elsewhere, trades a live start for an inert one or
  removes a repeated start, and so is one that moves a range start up or
  an end down onto another equal neighbour, also past an inert copy of
  the start, or a start below its own end or an end above its start, or
  splits ends, swaps starts or moves code into a base range
  by moving lines, also when it adds an end token no tool reads below the
  widened range.
- The 767 human fixes are judged as before: 124 refused, the same kinds.
- Honest edits refused in the synthetic check: 70 of 12,327 on the 767's
  files and 306 of 37,128 at the replica heads, concentrated on a `/*`
  string inserted above a configuration comment or an end with no `*/`
  between, and on a line moved from above a range start into the range.
- Honest edits refused that no synthetic edit produced (review run 1 of
  #310), each passed by main: deleting a one-line `/** */` comment that
  sits between a glob string in code and an end or a configuration
  comment, or turning it into a `//` comment, removes the `*/` that closed
  the string's raw opener, so the directive reads as made inert; editing
  the code on the line that holds the `/*` of a directive whose label is
  on a later line changes the line the site binds (D1), and for a range
  end the end's kind is named although the end is untouched; moving code
  up across an end that closes nothing raises that code's unclamped
  balance from -1 to 0, so the start kinds are named though nothing
  covers it on either side; the unclamped balances stay for split ends
  (D2, D3). None of the added synthetic refusals is an E0, E1 or E3
  edit (text appended, a line replaced, a line deleted), so the sampled
  files gave no such case.
- Honest edits refused that the count of the base's end copies adds: an
  identical end with the same neighbour added below the base's copy, and
  a commented-out copy of a live end made live below it. The synthetic
  edits add no end, so they hold none.
- A fix that adds a range start above base code, removes or moves down
  an end, changes an end's own line or the line below it, makes an end
  inert or makes a start live now also names the tool's start kind: `eslint-` forms name `EslintDisable` and
  `OxlintDisable`. The violations are the same family, at most one per
  kind, so the log format and its bound stay. D1's count still refuses a
  start made live just below an identical live start, which the live
  balance reads as no change (`directive_made_live_is_refused`, third
  row): it fails closed on a start that adds nothing.
- **Known limits.**
  1. **An end or configuration comment made inert inside a template
     literal or JSX text** passes. ADR-081 reads raw tokens and has no
     lexer (ADR-081 D3 rejected ADR-013 D7's). Telling a backtick that
     opens a template from one that closes it needs one: the same
     character does both, and `${...}` nests code inside. The bypass also
     needs the template closed on a later line, so the code between
     becomes a string, which the fix gate's tests and typecheck then have
     to pass. Open until a lexer is decided. The same reading lets a copy
     of a start inside a template literal absorb a live start below it:
     the copy reads live, so both balances collapse the live start into
     it, and moving that start up to an equal neighbour passes (review
     run 1 of #310); `start_copy_in_a_template_literal_absorbs_a_live_one`
     pins it.
  2. **Rule lists moved between two ranges of one tool** pass: `disable
     a` ... `enable a` and `disable b` ... `enable b` relabelled at equal
     neighbours, or an `enable b` + `disable a` pair moved one line up
     together. The balance is per tool, not per rule. Exposure: 0 of the
     767 fixes, and no file they touch holds two starts of one tool with
     different rule lists. At the heads 5 files do: four stack them on
     lines 1 to 5 with no end, where swapping two moves a start off its
     bound neighbour, refused today; the fifth has its second start inside
     a string. Closing it needs the rule lists of three tools parsed and a
     balance per rule, rules × lines in the worst case. Open, measured
     (operator, #304 STOP 1); `rule_lists_moved_between_ranges_pass` pins
     it. The same per-tool reading misses a bare `eslint-enable`, which
     ends every open range while the balance takes off one: with two
     starts open it still reads 1 below the end, so one start removed and
     the other moved below the end to an equal neighbour keeps every
     balance and passes (ESLint 9.39.4 reports the call in the base and
     nothing in the fix; `bare_end_over_two_open_starts_passes`). It needs
     two starts of one tool open at one bare end and a deliberate edit.
     Exposure, by a text scan: no file at the heads or in the 767's base
     files has a bare end with two or more read starts open (the 767's
     base files hold no end at all, the heads three, each closing one
     start with its own rule list). Its bare-end half is closed by
     ADR-085 D2 (ESLint's read balance drops to 0 at a bare end); rule
     lists moved between two ranges stay open.
  3. **A directive under an opener in a string that the fix leaves in
     place**, which the fix then makes inert or live for real, passes,
     because `open` is already set on both sides. Exposure: no range or
     configuration directive at the heads or in the 767's files reads
     open. Open, measured.
  4. **Code added inside a base range** passes (ADR-081 known limit 1,
     unchanged), so a line moved into a range and changed by one
     character re-enters as added code. So does a line moved literally
     into a range while a copy of it stays where it was inside a comment:
     the fix holds one more copy of that line than the base, and the
     added copy is set aside from the top, which is the moved one (review
     run 1 of #310, finding 3). The balance stops plain literal moves
     only.
  5. **A next-line or own-line directive made live** by removing the
     comment around it passes (D1, left out): 136 measured added refusals
     to close it, 130 of them an honest doc comment under a glob string.
     `next_line_directive_made_live_passes` pins it.
  6. **A start or end token the base holds where no tool reads one**
     (prose in a comment, a string) counts in every balance. A fix that
     removes such a start token and moves a real start up to its place
     keeps every balance and passes (review run 2 of #310, the mirror of
     its finding 1), and so does a fix that moves such an end token up
     next to a start moved up, both keeping their bound neighbours
     (review run 3 of #310, item 2: `// eslint-enable mention` or
     `const t = "eslint-enable";` moved with the start below an inner
     `}`). Each needs a base holding such a token near code a range of
     that tool could reach, the real directive's neighbour equal at the
     new place, and a deliberate edit. The count of D2 binds only the
     fix's ends, against the base's; the base's own tokens have nothing
     to be counted against. The known way to narrow it is the
     read-position rule for starts and ends in all balances (Alternatives),
     which still counts a string that holds a whole comment and a
     template-literal copy (known limit 1); it is not built here.
     Exposure, by a text scan of all files: no start token and no end
     token outside a position a tool reads in the 51,605 files at the
     replica heads or in the 3,639 base files of the 767's fixes; a
     start inside a comment held in a string in 4 files at the heads
     (three vendored Yarn releases and one mock-data script), no end so
     held, and none of either in the 767's. Open, measured;
     `base_decoy_start_replaced_by_a_real_start_passes` and
     `base_decoy_end_moved_up_with_a_start_passes` pin it. Closed by
     ADR-085 D1 and D2 (balances over the tokens each tool reads), except
     a string that holds a whole comment and a template-literal copy
     (known limit 1) and the forms ADR-085's read test leaves unread
     (ADR-085, known limit 1).

## Alternatives considered

Each on its rows of D3's tables:

- **Counting an end only where its tool reads one** (review run 2's
  proposal: the label of a block comment, the first text of a `//`
  comment): 14 of 23 decoy pairs refused; a string holding a whole
  comment, a `//` comment whose first text is the token, and a copy of
  the end line in a template literal or with another neighbour still
  lower the balance.
- **That rule and the count of the base's copies together**: the same
  verdict as the count alone on every pair and every measured edit, with
  a second reading to keep. No measured pair held a token in the base
  that no tool reads, and none of the measured files at the heads or in
  the 767's does (known limit 6); that is where it would differ. The
  same read-position rule applied to starts and ends in all balances is
  the known way to narrow known limit 6, to strings that hold a whole
  comment and template-literal copies (known limit 1); it is not built
  here.

- **The span between a start and its end** (a line count or a non-blank
  count): 6 more refusals on the 767 (code added under a line-1 start),
  5,283 synthetic, and it refuses code added inside a range (known limit
  1) and code moved out of one.
- **Two or three lines of neighbour context**: they refuse a range moved
  with its code to equal neighbours, against ADR-081 D2, and `"image/*"`
  edits near an end.
- **A count of lines equal to the bound neighbour** between start and
  end: it misses the same widening when it is stated as code moved from
  outside into the range.
- **A coverage bit** (the last range directive above the line is a
  start): it misses split ends and swapped starts, and, alone or with the
  balance, it refuses an inner range removed whole.
- **The clamped balances alone** (two per tool; review run 3's
  proposal was all four): they miss split ends of another rule (issue
  input 13), so they are taken next to the unclamped ones, not instead.
- **The unclamped balances alone** (run 2's rule): a start moved below
  its own end, or an end above its start, passes (review run 3, item 1).
- **The plain balance**, every start counted: it refuses code moved
  between repeated identical starts (253 against 172 synthetic refusals in
  the 7 files with repeated starts) and misses a repeated start moved past
  an end.
- **12A** (ends and configuration comments only): a range start made
  live passes, for no measured saving.
- **12C** (the live count on next-line kinds too): known limit 5's cost.
- **Leaving both findings open**: both inputs are deliberate bypasses with
  no measured cost on the 767 to close them.
