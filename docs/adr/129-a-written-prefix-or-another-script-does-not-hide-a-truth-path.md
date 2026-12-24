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
| `lib/sum.jsの丸め`, `原因はlib/sum.jsです`, `原因は./lib/sum.jsです`, `sum関数は./lib/sum.jsにある` | miss | hit |
| `https://git.example.com:8443/owner/repo/blob/main/lib/sum.js (sum)` | miss | hit |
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
and without one. A path with no blank in it that is a hit alone, in a
written form, is a hit with ` (sum)` behind it too, and a form added later
is read in both. The exceptions are a path with more than 5 paths in it and
the two forms under the known limits. Anything else in
front is a longer path, another file: `src/lib/sum.js (sum)` and
`packages/core/lib/sum.js (sum)` are misses. `owner/name` is read for the
case's upstream only, never for any two folders.

**Where the prefix starts.** The text in front of the truth path, back to
a blank, is read from these places, and the first that gives a listed form
decides:

1. the last `https://` or `http://` in it. The text from there on may hold
   characters that are no path characters, since a forge URL does, in its
   host (`git.example.com:8443`) or its ref (`release%2F1.0`, `v(1)`,
   `<sha>`), and is a hit alone;
2. the start of the run of path characters that ends at the truth path;
3. behind the last character of another script in that run: what stands
   before it is text written against the prefix, whatever scripts it mixes
   (`原因は./lib/sum.jsです`, `sum関数は./lib/sum.jsにある`,
   `a.jsと./lib/sum.js`). Not when a `/` follows that character:
   `docs/日本/lib/sum.js` is a path below the folder `日本`;
4. its start, for such a URL without the scheme
   (`owner/repo/blob/release%2F1.0/lib/sum.js`).

**A root `/` only where a path can begin**: at the start of the entry,
behind a blank, or behind one of ``( [ { < " ' ` , ; |`` and
`（ ［ 「 『 【 〈 《 “ ‘ 、 ， 。 ：`: brackets and quotes that open, and marks
that end the text before them. A `)`, `]`, `}` or `*` is no path character,
so in `app/(group)/lib/sum.js`, `app/[locale]/lib/sum.js` or
`**/lib/sum.js` the run in front of the truth path is just `/`. Read as the
root, each of these longer paths would be a hit. The same goes for a folder
whose name ends in an emoji, a combining mark or a closing bracket of
another script (`docs/🚀/lib/sum.js`, `日本（x）/lib/sum.js`), so not every
non-ASCII character is on the list. One that is missing from it gives a
miss, the outcome before. An ASCII `:` is left out for `C:/lib/sum.js`.

**Order and count.** A held truth path with its prefix is one path, so
ADR-126 D1 reads what stands in front of the prefix: an entry that opens
with `./lib/sum.js` is a hit whatever follows, and behind 5 other paths it
is still `TooMany`. The start of the text is the last place for that
reason: read first, it would take the 5 paths of
`a.js,b.js,c.js,d.js,e.js,github.com/owner/repo/blob/main/lib/sum.js (x)`
into the URL. They are taken in when only the 4th place gives a form, a URL
without a scheme and with a port or such a ref: that answer is a hit with a
note as it is alone, and can only exclude a case.

**No count grows**, so no answer that was a hit or a miss becomes a refusal.
What is newly held is counted as one path only when it has a counted run in
it, and that run was counted before. A route path has several, so its count
falls: for the truth `apps/web/app/[locale]/page.tsx`,
`a.js b.js c.js d.js ./apps/web/app/[locale]/page.tsx (x)` was `TooMany`
with 6 and is a hit, as it was without the `./`. A truth path with no
counted run is not counted when only a character of another script makes it
held. Counted, it would refuse answers that name the file: for the truth
`Makefile`, `a.js b.js c.js d.js Makefile (Makefileを直す)` was a hit and
would be 6 paths. So `a.js b.js c.js d.js e.js Makefileを`, a miss before,
is a hit, while `a.js b.js c.js d.js e.js Makefile` is `TooMany` as before
(ADR-126). That can only exclude a case.

**Stored records.** A read judges every record again (ADR-115 D3). A stored
miss whose paths are a hit by this rule is refused and names `probes.hit`.
The operator removes the record and probes the case again. There is no
migration: the record says the model does not know the fix, and that is
what was wrong.

## Consequences

- An answer that names the fix file with a prefix and a note, or inside
  Japanese text, excludes its case.
- A set with such a stored miss cannot be read until the record is removed.
- More paths can be a hit by chance. Each of these **only excludes** a case:
  - a longer name in another script: `lib/sum.jsé`, `日lib/sum.js`,
    or `docs/概要説明` for the truth `docs/概要`;
  - a longer path whose folder in another script ends like a prefix:
    `日本a/lib/sum.js`, `docs/日本a/lib/sum.js`;
  - a longer path whose folder ends in punctuation and then `a` or `b`,
    read as a diff side: `src/$a/lib/sum.js`, `app/[x]b/lib/sum.js`;
  - a list glued by letters of another script
    (`a.jsとb.jsとc.jsとd.jsとe.jsとlib/sum.js`) is one counted run, so the
    bound of ADR-126 D1, one place per entry, does not hold for it. To split
    runs at such letters would count a file name in another script as two
    paths and refuse honest answers, and a refusal lets the case be scored.
- Known limits that still **let the case be scored**, each with a note
  behind the path as without one:
  - what is no written form: two prefixes (`./a/lib/sum.js`),
    `../lib/sum.js`, `C:/lib/sum.js`, `{root}/lib/sum.js`, a URL whose ref
    holds `/` (ADR-115 D2, limit 1);
  - a root `/` glued to text of another script (`原因は/lib/sum.jsです`),
    which reads as a folder of that name.
- Two forms are a hit alone and, as before, a miss with a note behind them:
  a raw URL without a scheme, in quotes and with such a ref
  (`"raw.githubusercontent.com/owner/repo/v%2F1/lib/sum.js"`), and a truth
  path that repeats its own prefix (`a/a/a` for the truth `a/a`).
- Judging an entry takes time that grows with the square of its length, since
  each place that holds a truth path reads the text in front of it again.
  Five entries of 4,095 bytes made for it took up to about 5 seconds. No
  answer is longer: the probe adapter refuses an entry over 4,095 bytes, and
  no record the program writes holds one. Only a record edited by hand can
  take longer to read, up to its bound of 65,536 bytes.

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
- **Leave out text of another script only at the start of the run.** It
  keeps `docs/日本a/lib/sum.js` a miss, and with it
  `sum関数は./lib/sum.jsにある`: a sentence that starts with an ASCII word
  would hide the path, and its case would be scored.
- **Start a forge URL at its run too.** The run stops at the `:` of a port or
  the `%` of a ref, so such a URL would be a hit alone and a miss before a
  note.
- **State the letter as a limit.** Allowed only for something that cannot
  get a contaminated case scored, and this one can.
