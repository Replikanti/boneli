# ADR-126: An entry that opens with a truth path is a hit

- Status: accepted
- Date: 2026-12-23

Amends ADR-115 D2: the order of the checks (one more between steps 3 and
4), and the sentence that the cap is the one exception to "a path that
holds a truth path makes a hit". The cap of 5, the written forms and the
count itself stay as they are. #442.

## Context

`judge_guess` refuses a guess that names more than 5 paths in all
(`TooMany`, ADR-115 D2 step 4), so that a list of files is no chance hit.
The count reads a run of path characters as a path when it holds a `/` or
a `.`. The review of #435 left three gaps in that reading:

1. a name with neither (`Makefile`) is not counted;
2. a word of a note with a dot or a slash (`Math.round`, `e.g.`, `1.5`,
   `and/or`) is counted;
3. a path written with a look-alike of either (U+2024 for `.`, U+2215 for
   `/`) is not counted.

**Which direction does harm.** Only a record with `hit` true excludes a
case from a measured round. A refusal writes no record, so the case
counts, as after a miss. ADR-115 calls gap 2 "a refusal and never a miss",
which is true of the records and does not help the score:

- to count too much can refuse the answer of a model that remembers the
  fix, and then a contaminated case is **scored**;
- to count too little can at worst make a chance hit, and then an honest
  case is **excluded**.

So gap 2 is the one that matters. Measured on `main` at 156f37cc and with
D1, for the truth `lib/sum.js`, each row one entry:

| Guess | Before | With D1 |
|---|---|---|
| `lib/sum.js (Math.round drops cents, e.g. 1.5, see Number.toFixed and cart.total)` | `TooMany`, 6 | hit |
| `lib/sum.js (read/write and/or input/output, TCP/IP, n/a)` | `TooMany`, 6 | hit |
| `lib/sum.js (Node.js, res.json, Vue.js, main.go, x.py)` | `TooMany`, 6 | hit |
| `lib/sum.js, a.js, b.js, c.js, d.js, e.js` | `TooMany`, 6 | hit |
| `a.js, b.js, c.js, d.js, e.js, lib/sum.js` | `TooMany`, 6 | `TooMany`, 6 |
| `In Node.js, Math.round e.g. 1.5 and/or n/a breaks lib/sum.js` | `TooMany`, 7 | `TooMany`, 7 |

The first three are answers that name the fix file and explain it.

## Decision

### D1. The first path of an entry decides before the count

After step 3 of ADR-115 D2 (an entry names a truth path) and before step 4
(the count), a guess is a hit when any entry **opens** with a truth path:
the entry holds one as step 5 reads it (no path character next to it), and
nothing before the first one it holds is a counted run. What follows it
does not matter. Text the count does not read as a path may stand in front
(`The bug is in (lib/sum.js): ...`, `1. lib/sum.js ...`).

**Why the cap still holds.** The cap is there because one truth path among
many guessed paths can be chance. An answer has at most 5 entries (step 2,
which still comes first), and an entry has one first path, so at most 5
of the paths the count reads get a chance through this rule: the number
ADR-115 D2 allows a guess anyway, for the reasons it gives there. A list
that opens with the truth path (row 4) is a hit now. That is accepted: the
paths behind the first add no chance.

**What changes and what does not.** The rule can only turn a `TooMany` of
step 4 into a hit. A guess it applies to holds a truth path, so without
the rule it is a hit by step 5 unless step 4 refuses it first. No miss, no
other hit and no refusal of a path (step 6) changes, so every record
written before keeps its `hit`.

**The bound, exactly.** A truth path that has a counted run in it, as one
with a `/` has, can open an entry only when it holds the entry's first
counted run, so the bound is one place per entry, 5 per answer. A truth
path with no counted run (`Makefile`) is different: names like it are never
counted, so any number of them may stand before the entry's first counted
run, and each has a chance. That was so before for an answer of such names
alone (`Dockerfile LICENSE Gemfile Rakefile Procfile Makefile` is a hit for
the truth `Makefile` on `main`); D1 now also allows counted paths behind
them.

Nor need the held truth path be the file the answer means. A truth path
that is also a word (`build`) opens
`The build uses a.js, b.js, c.js, d.js, e.js, f.js`, and a character that
is no path character can cut a longer path: for the truth `sum.js`,
`src\sum.js, a.js, b.js, c.js, d.js, e.js` opens with it. Both are hits by
D1 and were `TooMany` before (7 and 6). All of this can only exclude a
case, never get one scored.

**The record of such a hit** is a hit on every read while the truth is
unchanged. `recorded_paths` keeps the entry that opens with the truth path
as given, or, when no record can hold it (a blank at its start, a control
character, a `..`), the truth path in its place, which is a hit by step 3.
When the truth is edited and the case built again, a kept list of more than
5 paths is a refusal once no entry names or opens with a truth path, so the
read fails naming `probes.paths`; `lib/sum.js` alone would be a miss and fail
naming `probes.hit`. Neither is counted (ADR-115 D3).

### D2. What stays a limit

1. **A truth path behind more than 5 counted runs** (what is left of gap
   2). More than 5 counted runs in all with the truth path first in no
   entry are still `TooMany`, also when the runs are words of a note (the
   last row above). This **does** let the case be scored. Without the
   repository's tree no rule tells `Node.js` or `and/or` from a path, and
   not to count them would let six real paths pass (Alternatives). The
   answer schema and the playbook ask for one bare path per entry (ADR-115
   D1), where the order inside an entry does not matter.
2. **"First" reads held text only.** A truth path with `./`, `/`, `a/`, a
   URL or `owner/name` in front is read when the entry is that path alone
   (ADR-115 D2, written forms). With more text behind it, the path has a
   path character in front of it and is not held. So
   `./lib/sum.js, a.js, b.js, c.js, d.js, e.js` stays `TooMany`, and
   `./lib/sum.js (sum)` and `./lib/sum.js (Math.round drops cents)` are
   misses, before this ADR and after it (ADR-115 D2, known limit 1). This
   **does** let the case be scored, though the answer names the fix file: a
   refusal writes no record, and the record of a miss excludes nothing and
   keeps the model from being asked again. D1 does not address it.
   ADR-129 closes this limit.
3. **Names without `/` and `.` are not counted** (gap 1). An uncounted name
   never makes a refusal, so it cannot get a contaminated case scored; a
   list of such names can only exclude a case by chance. To count them
   would do harm: `see the Makefile: lib/sum.js`, `lib/b.js`, `lib/c.js`,
   `lib/d.js`, `lib/e.js` (five entries) is a hit, before and after. With
   the name counted (tried as `./Makefile`, which is) it is six paths, the
   truth not first, and a refusal.
4. **Look-alikes of `/` and `.` are not counted** (gap 3). A run with no
   ASCII `/` or `.` is no truth path that has one, so it adds no chance
   hit, and it never makes a refusal. To read `／` (U+FF0F) as `/` would do
   harm: Japanese prose uses it between words, and
   `原因は追加／削除、入力／出力、読込／書込、開始／終了、有効／無効の処理です（lib/sum.js）`
   is a hit, before and after. With an ASCII `/` in its place the same
   text is six paths, the truth not first, and a refusal.

Every guess named in this ADR as a hit, a miss or a refusal is a test in
`crates/boneli-domain/src/contamination.rs`; the two keys of a stale record
are tested in `crates/boneli-cases-toml/src/tests.rs`.

## Consequences

- An answer that names the fix file first, with no path character next to
  the path, and explains it is a hit however long the explanation is, so
  its case no longer counts by way of a refusal. With a prefix in front of
  the path (`./`, `a/`, a URL) it is still a miss or a refusal (limit 2).
- The outcome depends on the order inside an entry: a note that names more
  than 5 dotted words or callers before the fix file is still refused
  (limit 1).
- An answer that opens an entry with a held truth path and lists a
  directory behind it excludes its case; before, it was refused and the
  case counted. The held path can be there by chance, as a word or as the
  end of another path (D1, the bound), so this can cost the round an honest
  case.
- `guess_path_runs` and the count do not change; nothing new is maintained.

## Alternatives considered

- **Do not count dotted words that are no file, by a list of file
  extensions.** The list has to be kept up to date, a path whose extension
  it lacks would get past the cap, and `Node.js`, `res.json` or `and/or`
  before the truth path would still refuse the answer.
- **Count a name without `/` only when it has an extension of a truth
  path.** Six real paths of mixed extensions
  (`a.ts b.ts c.py d.go e.rs lib/sum.js`, a refusal before and after) would
  then pass in any order, the list the cap is there for.
- **Count a list of well-known names (`Makefile`, `Dockerfile`, ...).** It
  can only add refusals (limit 3), and it could not be complete:
  `configure`, `gradlew` or any script is such a name. To count every bare
  word instead refuses ordinary notes, which review run 2 of #360 part 2
  found and ADR-115 D2 fixed.
- **Fold look-alikes of `/` and `.` in the count.** It can only add
  refusals (limit 4).
- **Judge a held truth path anywhere before the count.** One entry could
  then list any number of paths and be a hit, the gap that review run 3 of
  #360 part 1 found and the count closes.
- **Leave gap 2 as a stated limit too.** It is the one gap of the three
  that gets a contaminated case scored, and the first path closes the form
  in which a note stands behind a held path it explains.
