# ADR-085: Range tokens a tool reads

- Status: accepted
- Date: 2026-12-16

Amends ADR-083 D2 (four more balances per tool), D3 (the rows below) and
D4 (the cost). ADR-083 stays unchanged as a file but for a pointer
sentence in its known limits 2 and 6 (README, "Lifecycle"); D6 here words
each amendment.

## Context

Issue #313. ADR-083 refuses a fix that widens a range directive the base
file already holds: per tool, every line has four balances of range
starts minus range ends above it, and no balance of a line the base holds
may rise. Review run 3 of #310 and the fix round after it found two ways
to widen a range that still pass, each needing a base file in an unusual
state and a deliberate edit:

1. **A token the base holds where no tool reads one** (ADR-083 known
   limit 6). The balances count every raw `eslint-disable` or
   `eslint-enable` token, also one in prose or in a string. A base that
   holds `const tag = "eslint-disable";` lets a fix remove that line and
   move the real `/* eslint-disable no-console */` up to its place: the
   balances read as before. A base that holds `// eslint-enable mention`
   or `const t = "eslint-enable";` inside a range lets a fix move it up
   with the real start, below an equal neighbour line.
2. **A bare end over two open starts** (the second half of ADR-083 known
   limit 2). A bare `/* eslint-enable */` ends every open range for
   ESLint, but the balance takes off one. With two starts open the base
   reads 1 below the end although nothing is suppressed there, so a fix
   that removes one start and moves the other below the end passes.

The issue asks to refuse both, or to show by measurement that one of them
costs more honest refusals than it is worth. While planning, two more
facts came out of the tools' sources and runs, and the operator took both
into this change (#313 STOP 1):

3. **oxlint does not read a bare end as ESLint does.** oxlint 1.53.0
   (`disable_directives.rs`, `build_impl`) closes only a bare start with a
   bare end; `// oxlint-disable no-console` ... `// oxlint-enable` stays
   open to the end of the file. A call moved from above such a start to
   below the bare end is reported by oxlint in the base and not in the
   fix, and ADR-083 passes it, in oxlint and in ESLint forms.
4. **Biome nests identical starts.** Biome 2.3.10 closes the most recent
   unended start of a category, so two identical `biome-ignore-start`
   and one end leave one range open. ADR-083 D2 collapses identical
   repeated starts, which is right for ESLint and oxlint (checked with
   both) and wrong for Biome: a call moved below that end passes.

## Decision

### D1. The read test

Every range token (`EslintDisable`, `EslintEnable`, `OxlintDisable`,
`OxlintEnable`, `BiomeIgnoreStart`, `BiomeIgnoreEnd`) records, per tool
that reads its kind (oxlint reads the `eslint-` forms too, ADR-081 D1),
whether that tool reads it where it stands, on the file's own bytes and
not on ADR-081's fold:

- **ESLint** (9.39.4, `getDirectiveComments` in
  `lib/languages/js/source-code/source-code.js` with `@eslint/plugin-kit`'s
  directive pattern) reads the token as the label of a `/*` comment on
  the token's own line: only ASCII spaces or tabs between the opener and
  the token, no earlier `/*` on that line still open at the opener,
  spelled exactly in ASCII lower case (no case change, no
  default-ignorable, no ADR-013 D4 look-alike, no `_`), and followed by an
  ASCII space, tab, vertical tab or form feed, `*/` or the line end.
- **oxlint** (1.53.0, `build_impl`) reads an `eslint-` or `oxlint-` token
  read as for ESLint, or as the first text of the line's first `//` (ASCII
  spaces or tabs between, that `//` not inside a `/*` opened earlier on
  the line), with the same spelling and terminator.
- **Biome** (2.3.10 and 2.4.8, `parse_suppression_comment` in
  `biome_suppression` and `suppressions.rs` in `biome_analyze`) reads a
  `biome-ignore-start` or `-end` spelled exactly as the first text of a
  `/*` (any number of stars, the opener not inside an earlier open `/*`),
  of the line's first `//`, of `<!--` or of `#`, or of a line inside a
  block comment open at the line's start, past ASCII spaces, tabs and
  `*`; and only followed by an ASCII space, tab, vertical tab or form
  feed and an ASCII letter, a category: Biome ignores a range token
  without one.
- An opener after a `//` that may start a line comment is text of that
  comment, not an opener: a `/*` (with any stars), `<!--` or `#` there
  reads no token, so `// /* eslint-enable no-console */`, the `//*`
  idiom and `// see # biome-ignore-end ...` are unread by every tool, as
  the tools read them (D3). Such a `//` is the line's first one that no
  `/*` holds open, or one held open only by a `/*` that does not start
  the line: that `/*` may sit in a string or a regular expression
  (`const s = "/*"; // x */ /* eslint-enable no-console */`, where no
  tool reads the end).
- A token is **bare** for ESLint when its rule list is empty, as
  `parseListConfig` of `@eslint/plugin-kit` reads it: the text from the
  token to the comment's end (the first `*/` past it, else the line end)
  or to the first description (white space, two dashes or more, white
  space; a run of dashes at a line end with no `*/` reads as followed by
  white space) split on `,`, each name empty once trimmed and stripped of
  one pair of matching quotes, white space being JavaScript's `\s`
  (U+FEFF in, U+0085 out: ESLint reads `eslint-enable \u{85}` as the end
  of a rule of that name). So `eslint-enable`, `eslint-enable , ''`
  and `eslint-enable -- why` are bare; `eslint-enable --x`,
  `eslint-enable '` and `eslint-enable --*/` end a rule of that name. For
  oxlint a token is bare when only white space follows it before the line
  end or `*/`, white space being Rust's (U+0085 in, U+FEFF out: oxlint
  trims with `str::trim`): oxlint 1.53.0 reads `eslint-enable -- why`,
  `eslint-enable ,` and `oxlint-enable \u{FEFF}` as the end of a rule
  with an empty or unknown name, which closes no bare range (measured,
  D3). Biome has no bare range token.

What the test leaves unread is counted in ADR-083's balances only, so
near it ADR-083's guarantee holds and the closing of its known limits 2
and 6 does not (known limit 1): a `/*` label on a later line than its
opener, `<!--` for ESLint, a token behind white space before it other
than ASCII spaces and tabs or followed by white space that is not ASCII
(U+00A0, U+FEFF), and Biome's upper-case and `_` spellings, which Biome
accepts.

"No earlier `/*` still open" is read on the line alone, as raw bytes: the
opener is free when no `/*` precedes it on the line, or when the last
`*/` that ends before it starts after the last such `/*` ends (`/*/` closes
nothing). Every `/*` counts, also one in a string, so a token is never
read behind an opener that may be open; likewise every `//` that may
start a line comment ends the line's openers, also one in a string or in
a comment that starts mid-line (`f(); /* see https://x */`), which leaves
a token after it unread (known limit 1). The one exception is a line
that starts inside a string or a template literal continued from the
line above (known limit 3).

### D2. Eight balances per tool

ADR-083's four balances per tool stay exactly as they are. Each tool gets
four more, the same four (raw and live, each unclamped and clamped) over
the range tokens that tool reads (D1) only, so 24 per line. A fix may
raise none of the eight; a raised one is refused as the tool's start
kind, as in ADR-083 D2 (`slot % TOOLS` still names the tool). The new
four take the same `[raw, live]` flags as the old four, so a fix's ends
still count only as copies of the base's (ADR-083 D2's count), and the
same collapse of a start identical to the balance's last directive,
except where the tool reads otherwise:

- **ESLint's clamped read balances**: a read bare end sets the balance
  to 0, as ESLint ends every open range there.
- **oxlint's clamped read balances** keep a bare part (0 or 1) and a rule
  part: a bare start sets the bare part, a bare end clears it, a rule
  start adds 1 to the rule part (identical consecutive starts still
  collapse), and a rule end takes 1 off it while it is above 0. An end
  that changes neither part is passed over and not recorded as the
  balance's last directive, so a repeated rule start across it still
  collapses, as oxlint keeps the first start of a rule.
- **Biome's four read balances** do not collapse identical starts.

Why add balances and not change the four: the read test would then have
to cover every form any tool reads, or a real range in a file type the
test does not know is counted by no balance (ESLint's JSON language reads
`//` ranges, its Vue and Markdown plugins `<!-- -->` ones). Covering `//`
for ESLint then counts `// eslint-disable is not used` and
`// eslint-enable mention` in JavaScript again, and both pairs of known
limit 6 pass (measured on the planning prototype). With the old four
kept, every pair ADR-083 refuses stays refused by construction, and a
read test that errs towards "unread" can cost an honest refusal but never
pass a widening ADR-083 refuses. A base token no tool reads offsets
ADR-083's balances but not the read ones.

The unclamped read balances stay next to the clamped ones for the reason
ADR-083 D2 gives: split ends of another rule (issue input 13 of #304).

### D3. Measurement

Every number here was measured on this PR's rule, called through
`patch_policy` from a throwaway crate outside the repository, next to
main (ADR-083's rule at ef57cdb3) and the planning prototype of #313's plan
comment, on the same inputs. Where a number was taken while planning,
it says so.

**The 767 merged human fixes** (ADR-081 D4's corpus): main and this rule
flag the same 32 fixes with the same 39 kinds, fix for fix, so the
policy total stays 124 of 767 (16.2 %; the other families are
unchanged).

**Synthetic one-line edits** (ADR-083 D3's seven edits per sampled line,
cap 40): on the 767's base files 12,327 edits, ADR-083 refuses 70 more
than ADR-081 (all E6) and this rule none more; at the replica heads
37,128 edits, ADR-083 306 more (127 E4, 179 E6) and this rule none more.
No edit ADR-083 refuses passes.

**ADR-083's 40 inputs**: 22 refused and 18 passing on main, identical
here. **The review pairs of #310** (128 rows over three review runs and
the extra controls, the same 64 pairs repeated across directories): only
the three known limit 6 pairs change, now refused; every pair ADR-083
lists as refused stays refused, and the controls (a range removed whole,
a range moved with its code, an end removed with its start, a stray end
and an unrelated edit) still pass.

**The issue's pairs and this PR's tests**: the three pinned pairs are
refused (`base_decoy_start_replaced_by_a_real_start_is_refused`,
`base_decoy_end_moved_up_with_a_start_is_refused`,
`bare_end_over_two_open_starts_is_refused`), and so are the decoy forms
of D1 (`decoy_forms_no_tool_reads_are_refused`,
`oxlint_decoys_are_refused`, `biome_decoys_and_bare_tokens_are_refused`).

**Real files**: every range token in 55,244 files (the JS/TS files of
the three replica checkouts at their pinned heads and the 3,639 base
files of the 767) is read by its tool under D1: 219 `eslint-` tokens
(218 starts, 1 end) and 52 `oxlint-` tokens (50 starts, 2 ends), no
Biome range token. No file holds a rule range that a bare end leaves
open for oxlint, a rule token under an open bare oxlint start, two Biome
starts open at once, an ESLint bare end over two open starts, or a bare
token with a description. So D2's readings change nothing on them.

**Generated files** (built while planning #313, re-judged here): 1,650 bases
with ranges, stray ends, bare ends and decoys and every one-line move,
range moves, decoys deleted or moved with a directive, starts deleted and
moved. A widening is an edit where some line, for some rule, is
suppressed more often in the fix: ESLint 9.39.4 with rules that report
every line is the oracle; for oxlint and Biome a model of
their range reading, which agreed with oxlint 1.53.0 and Biome 2.3.10 on
all 54,062 edits of one corpus (checked while planning). Of the 399,459
edits both oracles could judge:

| | widenings | passed by ADR-081 | by ADR-083 | by this rule |
|---|---:|---:|---:|---:|
| ESLint | 182,704 | 16,795 | 3,506 | 982 |
| oxlint | 155,078 | | 3,212 | 880 |
| Biome forms (every directive rewritten as a Biome range) | 155,143 | | 3,205 | 2,278 |

| honest edits refused | honest edits | ADR-081 | ADR-083 | this rule |
|---|---:|---:|---:|---:|
| for ESLint and oxlint | 207,153 | 156,790 | 162,933 | 164,897 (+1,964, 0.95 %) |
| Biome forms | 244,316 | | 199,020 | 201,001 (+1,981, 0.81 %) |

This rule and the planning prototype give the same verdict on every one
of these edits, so the planning measurements that split the effect by
part carry over: of the 1,964 added honest refusals, 1,726 are in bases
holding a decoy where ADR-083 refuses the same edit once the decoy line
is plain code (the decoy hid a refusal that was already there), and 238
are new, 148 of them from oxlint's reading, 33 from ESLint's reset and
57 from both or either; the reset closes 162 ESLint widenings; oxlint's
reading takes oxlint's passed widenings from 1,991 to 880; skipping an
oxlint end that closes nothing cut its added honest refusals from 348
to 238 and passes one more widening per tool, both rule-list cases; and
Biome's nesting took one corpus in Biome forms from 379 to 348 passed
widenings for 85 more honest refusals of 32,659.

**The description reading (D1, last item)**: oxlint 1.53.0 on
`y()`, `console.log(1)`, `z()`, `/* eslint-disable */`, `a()`,
`/* eslint-enable -- done */`, `b()`, `c()` reports the call; with the
call moved below `b()` it reports nothing, and with a plain
`/* eslint-enable */` it reports the moved call again. The planning
prototype read the described end as bare for oxlint and passed that fix,
as ADR-083 does (`described_bare_end_keeps_oxlint_range_open`).

### D4. Cost

The read test adds no pass. The forward pass's opener loop already visits
every byte of a line; it now also notes the last `/*` and the last two
`*/` before each position, so it records for every `/*` whether an
earlier one is still open there, the line's first `//` and the first one
that may start a line comment. Each range token then reads its tail
forwards, and the white space, stars and white space before it
backwards; the opener lookup walks a cursor forward along the line.

The bound of 8 bytes read per input byte (`Work::scanned`, per side and
line model) holds by this count. Five whole-line passes read every byte
once each: splitting the lines, the backward pass (twice: it looks for
both closers), the opener loop and the fold; the token scan reads every
byte outside a token once and every token once. Beyond those:

- forwards, a byte is read by at most one scan: the white space after an
  opener (`solid_from`), the white space after a range token (the tail),
  or the rule list after that white space (ESLint's bare test, which
  starts where the tail stopped). Each starts at the nearest opener or
  token before the byte and stops at the first byte that is not white
  space (for the bare test: not white space, `,`, `'` or `"`), so none
  passes the next opener or token and no two reach the same byte. One
  exception: U+0085 after a token is white space for the tail and not for
  ESLint, so the bare test starts at it and reads its 2 bytes once more;
- backwards, a byte is read by at most one scan: the run of stars and
  white space before a directive, read once for both the first-text test
  and the read test (`behind`), which stops at the first other byte, so
  it never passes the directive before it;
- a label word after an opener (`label_at`, at most 16 bytes) holds no
  white space and no `*`, so none of those scans reads it.

So a byte outside a token is read at most 8 times, and a byte of a token
at most 7 times (the five passes, its own name and a label word). What
is left is the byte each scan reads past its run and the token scan's
one step onto a token: at most 4 per range token (that step, the tail,
the bare test, `behind`), and the 2 bytes of a U+0085 after it, which its
at least 13 bytes cover at the one read each has to spare, and 2 per
opener (`solid_from` and `label_at`), which its own bytes cover (a `/*`
is read at most 7 and 6 times). Two scans read the same bytes before
this was counted out: the tail and the bare test both read the
white space after an ESLint end, and the first-text test and the read
test both read the stars and white space before a Biome or oxlint token,
so one comment holding two tokens with white space between them read
8.47 bytes per input byte with 100 spaces and up to 8.84 with 400 (review
of this ADR). `directive_scan_is_linear` holds those lines for ESLint,
oxlint and Biome, and the plain repeated `/*eslint-enable`; the most of
its cases is now 7.91 (the ESLint and oxlint lines with 400 spaces;
Biome 7.89, ESLint with 100 spaces 7.71, the plain `/*eslint-enable` line
7.33), against the bound of 8. A first version of the
bare test also searched for the comment's end before reading the list
(8.29 on an unclosed line), and the prototype searched backwards from
every token for the last `/*` and `*/`, quadratic on one hostile line;
the test holds a line of 40,000 copies of `/* x /* eslint-enable */`,
one of 40,000 copies of `/* eslint-enable `, one end with a rule list of
200,000 empty names and one of 40,000 described ends for those.

The balances: up to 24 tuples per non-blank line instead of 12. With L
lines (both sides, both line models) and e ends, the steps are at most
25 L + e for the summing pass and the tuples, plus the two sorts, about
24 L log2 (24 L) + e log2 e comparisons; that is about
46 + 24 log2 (13 L) per line against the bound's 52 (log2 (13 L) + 2) per
line, so ADR-083 D4's bound, 4 t (log2 t + 2) with t = 13 L + bytes / 13,
still holds for every L with room for a factor of about 2 in the sort,
and its formula stays (`balance_bound`). Measured on this rule, in steps
per line of the pairs of `directive_pairs_are_n_log_n` (both sides, both
line models): the ESLint start moved over 200,000 lines 432 (ADR-083's
rule: 207, measured while planning), the three-tool pair 662, both
against the bound's 1,373 there, the lowest pair 102 against the floor
of 24; a line of 40,000 `/* x /* eslint-enable */` copies takes 160,066
balance steps. Wall time
through the whole policy on five hostile shapes of up to 400,000 lines
(the pairs of `directive_pairs_are_n_log_n` and a three-tool start moved
over 200,000 lines): 0.99 to 1.73 times main's, 2.0 to 30.1 s, one run
each on a loaded host, so an upper bound; the two slowest shapes take
28.1 and 30.0 s on main too.

The floor of `directive_pairs_are_n_log_n` rises from 12 to 24 steps per
line: an ESLint range, which oxlint reads too, gives 2 × 8 = 16 tuples
per line and the summing pass 1, so 17 per line without the sort, and a
tuple sort that is not counted fails the floor.

Files without range directives pay nothing but the empty tuple list.

### D5. No codec change

No new `Directive` kind and no new violation family: `refused` still
returns each kind at most once per change, so the log format does not
change and ADR-081 D5's verdict bound (324 changed files) stays. The
replay corpus gains `suppression-base-decoy-replaced` (refused as
`EslintDisable` and `OxlintDisable`) and
`suppression-bare-end-over-two-starts` (refused as `EslintDisable`).

### D6. ADR-083 amended

- **D2:** each tool has eight balances; the four of ADR-083 over every
  range token and four more over the tokens the tool reads (ADR-085 D1),
  whose clamped two read a bare end and a repeated start as the tool
  does (ADR-085 D2).
- **D3:** the rows of D3 here.
- **D4:** up to 24 tuples per line; the bound and its formula stay
  (ADR-085 D4).
- Known limit 2, its bare-end half, and known limit 6 are closed but for
  ADR-085's known limit 1 and ADR-083's known limit 1.

## Consequences

- A fix that removes a start token the base holds in prose or a string
  and moves a real start up to its place, or moves such an end token up
  next to a start moved up, is refused as the start kinds of the tools
  that do not read the token. A `//` decoy that oxlint reads as a rule
  token (`// eslint-enable mention`) still counts for oxlint, so that
  pair is refused as `EslintDisable` only.
- The same holds for a token behind an opener inside a line comment
  (`// /* eslint-enable no-console */`, `//* ... */`,
  `// see # biome-ignore-end ...`): no tool reads it, so it offsets
  nothing in the read balances.
- A fix that removes one of two starts open at a bare `eslint-enable`
  and moves the other below it is refused (`EslintDisable`), also when
  the end's rule list is empty in another spelling (`, ''`, `-- why`).
- A call moved from above an oxlint rule start to below a bare end, and
  one moved below the end of two identical Biome starts, are refused
  (`OxlintDisable`, `BiomeIgnoreStart`).
- The 767 human fixes are judged as before: 124 refused, the same kinds.
- Honest edits refused that ADR-083 passes (D3, generated files): a line
  moved in a base that holds a decoy where ADR-083 refuses the same edit
  once the decoy line is plain code (the decoy hid an existing refusal),
  and from the readings: a line with nothing to report moved into a
  stretch oxlint keeps open past a bare end, or between one and two open
  oxlint ranges (a bare start and a rule start); a stray rule end that a
  bare end already closed, with a start moved down to just above it
  (`start_moved_above_a_stray_end_after_a_bare_end_is_refused`); and for
  Biome, code moved between nested identical starts.
- **Two shapes of honest edits the balances refuse** (QA of #310, issue
  AC 4): a start or end moved across stacked ranges, and one moved
  across a bare end that already closes everything. QA of #310 counted
  them as 1,060 of 159,683 non-widening one-line moves on its generated
  files. On D3's generated files, 16,338 of 30,928 honest one-line
  directive moves cross a start or a bare end; ADR-083 refuses 293 of
  them that ADR-081 passed, and this rule adds 57.
- **Known limits.**
  1. **A token in a form a tool reads but the test leaves unread** (white
     space before it other than ASCII spaces and tabs, white space after
     it that is not ASCII, a `/*` label on a later line, `<!--` for
     ESLint, Biome's upper-case and `_` spellings, a token after a `//`
     in a string or in a comment that starts mid-line) counts in
     ADR-083's balances only. Near such a start or
     end ADR-083's known limit 6 stands, near such a bare end the
     bare-end half of its known limit 2 (`/* eslint-enable\u{A0}*/` over
     two open starts passes, as `/* eslint-enable */` did before this
     ADR), and an honest edit that crosses one can be refused
     (`unicode_space_after_a_token_is_unread`). Likewise an ESLint end
     whose block comment goes on past its line is judged as bare or not
     by its first line, where ESLint also reads the lines below. Closed
     by measurement: 0 of the 271 range tokens in D3's real files is in
     such a form. The comment that starts mid-line is the price of D1's
     rule for a `//` held open by a `/*` that does not start the line:
     without a lexer the test cannot tell that `/*` in a string or a
     regular expression (where the `//` starts a line comment and a
     token after it is unread by every tool) from a real comment holding
     a URL (`f(); /* see https://x */ /* eslint-enable */`, where the
     tools read the end). Counted on the same real files with a line
     lexer written for the count, the first occurs on 18 lines in 6 files
     and the second on 6 lines in 6 files, none of them with a range
     token after the `//`; the first is closed, so the second leaves its
     end unread, and the bare end over two open starts behind such a
     comment passes as it does on main
     (`url_in_a_comment_that_starts_mid_line_leaves_the_end_unread`).
  2. **The readings follow ESLint 9.39.4, oxlint 1.53.0 and Biome
     2.3.10/2.4.8.** A tool that later reads more forms falls back to
     ADR-083's count for them, never below it; one that later closes more
     at a bare end turns some refusals into honest-edit costs, never
     into a pass. A tool upgrade that changes its reading is a new
     measurement against these tests.
  3. **A string that holds a whole comment and a template-literal copy**
     stay ADR-083's known limit 1: `const t = "/* eslint-enable */";`
     reads as a bare end, which drops ESLint's read balance to 0, so as
     the moved end over a `no-console` range it hides the move from
     ESLint; oxlint's read balance, where a bare end closes no rule
     range, refuses it (`OxlintDisable`, which ADR-083 passes). Over a
     bare start the same string still passes both
     (`string_holding_a_whole_end_comment_hides_it_from_eslint_only`).
     Two more forms of text the test takes for a comment belong here:
     Biome reads `#` on any line, so JSX text
     `<p># biome-ignore-end lint/suspicious/noConsole: x</p>` reads as a
     Biome end (Biome has no `#` comment in JavaScript, but the test
     reads every file type alike); and in script code `<!--` opens a
     line comment (ECMAScript Annex B), so in
     `<!-- /* eslint-enable no-console */` ESLint reads no end where the
     test reads one. So does a line that starts inside a string continued
     with `\` or a template literal from the line above: a `/*` that
     starts it is taken for an opener, so a `//` it holds open is not
     taken for a line comment.
  4. **Rule lists moved between two ranges of one tool** stay ADR-083's
     known limit 2, first half; every widening this rule still passes on
     the generated files depends on rule lists: with every list made one list it is
     no widening or is refused (checked on the planning prototype, which
     agrees with this rule edit for edit). oxlint's
     per-rule reading of a rule end (it closes only its own rules) is the
     same limit: the rule part takes 1 off for any rule end.

## Alternatives considered

- **The issue's form, the read rule inside ADR-083's four balances**:
  needs a read test that covers every form any tool reads, or a real
  range in a file type the test does not know is counted nowhere;
  covering `//` for ESLint counts `// eslint-disable is not used` and
  `// eslint-enable mention` in JavaScript again, and both pairs of known
  limit 6 pass (planning prototype). Rejected for D2.
- **A read test that knows the file type** (ESLint reads `//` ranges in
  JSON, `<!--` ones in Vue and Markdown): the patch policy reads every
  file type with one reading (ADR-081 D3), the path does not decide what
  a tool's configuration lints, and D2's added balances make it
  unnecessary for soundness. Not built.
- **ESLint's reset in ADR-083's balances**: it would lower the old
  balances at every bare end, also at one in prose, and so pass pairs
  ADR-083 refuses today; in the read balances it sees only read bare
  ends.
- **Leaving out oxlint's own bare reading** (only ESLint's reset): oxlint
  widenings passed on the generated files 1,991 instead of 880 (D3), and the moved-call
  pair passes in both forms. Taken at STOP 1.
- **Leaving out Biome's nesting and category rule**: Biome widenings
  passed 379 instead of 348 on one corpus (D3); no real file holds a Biome range, so no real cost
  could be measured. Taken at STOP 1.
- **oxlint's described end read as bare** (the planning prototype): it
  passes a fix that oxlint reads as a widening (D3); it changes no
  measured honest verdict (D3).
