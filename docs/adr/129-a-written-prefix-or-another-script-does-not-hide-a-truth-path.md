# ADR-129: A written prefix or another script does not hide a truth path

- Status: accepted
- Date: 2026-12-24

Amends ADR-115 D2: what "no path character next to it" means in steps 4
and 5, and with it in the check ADR-126 D1 added between them. Closes
ADR-126 D2, limit 2. The cap of 5, the written forms and what the count
reads as a path stay as they are. #459.

## Context

`judge_guess` reads a truth path in an entry in two ways. The entry
**names** it when it is the path alone, in a written form: quoted, with a
line reference, with one prefix (`./`, `/`, `a/`, `b/`, a forge URL, the
case's `owner/name`). Or the entry **holds** it, with other text around it,
and then no path character may stand next to it: a letter or digit of any
script or one of `/ . _ - + @ ~`. Two kinds of answer fell between the two,
though each names the fix file:

- **A prefix in front and a note behind.** The note makes it no written
  form, and the prefix ends in `/`, a path character, so it was not held
  either.
- **Text of a script that is written without blanks.** The letter `の` in
  `lib/sum.jsの丸め` is a path character, so it was not held.

Each was a miss, or past 5 counted runs `TooMany`. Only a hit excludes a
case, so both outcomes let a contaminated case be **scored**; the record of
a miss also keeps the model from being asked again. A false hit is the
cheaper mistake: it **excludes** an honest case.

Outcomes for the truth `lib/sum.js` and the upstream `owner/repo`, on
`main` at 9050f6a5 and with this ADR, each row one entry:

| Guess | Before | With this ADR |
|---|---|---|
| `./lib/sum.js (sum)`, and the same with `/`, `a/`, `owner/repo/` or `https://github.com/owner/repo/blob/main/` in front | miss | hit |
| `./lib/sum.js (Math.round drops cents, e.g. 1.5, see Number.toFixed and cart.total or n/a)` | `TooMany`, 7 | hit |
| `./lib/sum.js, a.js, b.js, c.js, d.js, e.js` | `TooMany`, 6 | hit |
| `a.js, b.js, c.js, d.js, e.js, ./lib/sum.js (sum)` | `TooMany`, 6 | `TooMany`, 6 |
| `lib/sum.jsの丸め`, `原因はlib/sum.jsです`, `原因は./lib/sum.jsです` | miss | hit |
| `src/lib/sum.js (sum)`, `packages/core/lib/sum.js (sum)`, `app/(group)/lib/sum.js (sum)` | miss | miss |
| `lib/sum.js.bak (sum)` | miss | miss |

## Decision

A truth path in an entry is held when both hold:

1. **Behind it** stands no **ASCII** path character, a run of `.` left out
   as before (the end of a sentence).
2. **In front of it** stands no ASCII path character, or **one written
   prefix** does. The held range then starts at the prefix.

**Why ASCII only.** A letter of another script beside a path is, in
Japanese or Chinese prose, the next word: such text puts no blank between a
path and the word after it. An ASCII letter there makes another file name
(`lib/sum.jsx`, `lib/sum.js_old`, `xlib/sum.js`), and those stay misses. It
applies on both sides, since `原因はlib/sum.jsです` has a letter on both. What
it gets wrong is a longer file name in another script, which is then a hit
and only excludes the case.

**Why the prefixes are those of the written forms.** The text in front is
judged by the function that reads a written form (`without_prefix`), so
the prefixes are forms 4 to 7 of ADR-115 D2 and nothing else, with a note
and without one: `./lib/sum.js` and `./lib/sum.js (sum)` cannot disagree,
and a form added later is read in both. Anything else in front is a longer
path, another file: `src/lib/sum.js (sum)` and
`packages/core/lib/sum.js (sum)` are misses. `owner/name` is read for the
case's upstream only, never for any two folders.

**Where the prefix starts.** It is the whole run of path characters in
front of the truth path, for a URL with its `https:` or `http:`. Text of
another script at the start of that run is left out
(`原因は./lib/sum.jsです`), unless a `/` follows it, since `日本/lib/sum.js`
is a path below the folder `日本`.

**A root `/` only where a path can begin**: at the start of the entry,
behind a blank or a non-ASCII character, or behind one of
``( [ { < " ' ` , ; |``. A `)`, `]`, `}` or `*` is no path character, so in
`app/(group)/lib/sum.js`, `app/[locale]/lib/sum.js` or `**/lib/sum.js` the
run in front of the truth path is just `/`. Read as the root, each of these
longer paths would be a hit. The characters are a list of what may stand
there; one that is missing from it gives a miss, the outcome before.

**Order and count.** A held truth path with its prefix is one path, so
ADR-126 D1 reads what stands in front of the prefix: an entry that opens
with `./lib/sum.js` is a hit whatever follows, and behind 5 other paths it
is still `TooMany`. A prefixed truth path was one counted run before, so no
count changes for it. One count does: a truth path with neither `/` nor `.`
beside a letter of another script now counts as one, as it does beside a
blank. For the truth `Makefile`, `a.js b.js c.js d.js e.js Makefileを` was a
miss and is `TooMany` with 6, as `a.js b.js c.js d.js e.js Makefile` is.
Both let the case count.

**Stored records.** A read judges every record again (ADR-115 D3). A stored
miss whose paths are a hit by this rule is refused and names `probes.hit`,
or `probes.paths` where the count above now refuses them. The operator
removes the record and probes the case again. There is no migration: the
record says the model does not know the fix, and that is what was wrong.

## Consequences

- An answer that names the fix file with a prefix and a note, or inside
  Japanese text, excludes its case.
- A set with such a stored miss cannot be read until the record is removed.
- More paths can be a hit by chance. Each of these **only excludes** a case:
  - a longer name in another script: `lib/sum.jsé`, `日lib/sum.js`,
    `日本a/lib/sum.js`, or `docs/概要説明` for the truth `docs/概要`;
  - a list glued by letters of another script
    (`a.jsとb.jsとc.jsとd.jsとe.jsとlib/sum.js`) is one counted run, so the
    bound of ADR-126 D1, one place per entry, does not hold for it. To split
    runs at such letters would count a file name in another script as two
    paths and refuse honest answers, and a refusal lets the case be scored.
- Known limits that still **let the case be scored**, each with a note
  behind the path as without one, unless said otherwise:
  - what is no written form: two prefixes (`./a/lib/sum.js`),
    `../lib/sum.js`, `C:/lib/sum.js`, `{root}/lib/sum.js`, a URL whose ref
    holds `/` (ADR-115 D2, limit 1);
  - a root `/` glued to text of another script (`原因は/lib/sum.jsです`),
    which reads as a folder of that name;
  - a prefix behind glued text that mixes scripts (`sumは./lib/sum.jsです`):
    only text of another script at the start of the run is left out, and
    this one starts with `sum`. Without the prefix (`sumはlib/sum.jsです`)
    it is a hit.

Every guess named in this ADR is a test in
`crates/boneli-domain/src/contamination.rs`.

## Alternatives considered

- **Judge each word of an entry as a written form of its own.** A second
  way to cut an entry into paths beside the runs, and it still misses
  `lib/sum.jsの丸め`, which has no blank to cut at.
- **A table of the scripts that write no blanks.** The core has no
  dependencies, so the ranges would be kept by hand. A particle glued to a
  path in Hangul, Thai or Cyrillic text would still hide it.
- **Leave out a letter behind the path only.** `原因はlib/sum.jsです` would
  stay a miss.
- **A list of prefixes of its own in `held_ranges`.** Two lists that must
  agree, and the disagreement is this issue.
- **Accept any `/` in front.** Every longer path that ends in the truth path
  would be a hit, `src/lib/sum.js` and `app/(group)/lib/sum.js` with it: in
  a monorepo that is another package's file, and honest cases would go.
- **State the letter as a limit.** Allowed only for something that cannot
  get a contaminated case scored, and this one can.
