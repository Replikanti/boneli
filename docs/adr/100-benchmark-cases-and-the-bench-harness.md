# ADR-100: Benchmark cases and the bench harness

- Status: proposed
- Date: 2026-12-18

#16, parts 1 and 2 of 6. The benchmark (ARCHITECTURE "Benchmark") runs
the debugger over cases and scores it against a hidden part of each case.
A case is a directory with a visible part (ticket, base commit,
repository, replica configuration) and a hidden part (one new test file
as the oracle, the original fix or the injection of an injected bug, the
localization truth, the canaries the leakage rules check visible text
against). This ADR is written over the six parts: part 1 decides D1, the
guarantee every later part rests on, that the agent's repository holds
nothing from after the base commit; part 2 decides the case model and the
leakage rules over the visible text (D2 to D4). The format and the
`Cases` port (D5), `BuildCase` and its validation (D6, D7), and
`RunBench`, its metrics, rounds and roots (D8 to D11) follow in parts 3
to 6, each in the pull request that implements it.

## Context

ARCHITECTURE lists the leakage through the environment that the benchmark
must close. Its first item: "the repository is rebuilt only from the base
commit and its tree (`git init` and a depth-1 `git fetch` of the base SHA,
ADR-010), with no history, future commits, branches or tags". A case's
repository holds the fix: as a later commit on a branch, behind a tag, a
pull request ref (`refs/pull/<n>/head`), a note, a replace ref, or simply
as the tip of `main`. If any of it reached the agent's `.git`, the agent
could read the fix with `git log --all`, `git show v1` or `git cat-file`,
and a case would measure reading, not debugging.

What is decided or built on `main` already:

- `GitCli` (ADR-010 D6) fetches into a fresh bare store per `fetch_base`,
  `fetch --depth=1 --no-tags --no-write-fetch-head
  --no-recurse-submodules -- <url> <sha>`, with no remote, ref or
  `FETCH_HEAD`. Its `snapshot` is the tree's files plus a generated `.git`
  of exactly `HEAD`, `config`, `index`, `shallow`, `refs/heads/main` (the
  base) and one pack from `pack-objects --revs` of the base commit, so the
  pack holds what the base reaches inside the shallow boundary.
- `MemoryGit`'s snapshot is the tree alone, with no repository metadata.
- No test checked the snapshot's object set against a repository that
  holds a later commit. `snapshot_has_no_remote_hook_or_credential` checks
  the names of the generated entries only, and none of the 26 `Git`
  contract clauses is about history. A pack is compressed, so a search for
  the fix's text in the snapshot's bytes proves nothing about it.

So the guarantee held by construction of one adapter, and nothing bound
another adapter to it or kept a change to `GitCli` from breaking it.

The second item of that list is the ticket: "the issue only as it was
before the fix, without links to pull requests or commits, passed through
an LLM and checked by hand". The LLM pass and the hand check are the
case author's private process. Nothing on `main` holds a case, tells
the part the debugger may see from the part it may not, or checks the
text it sees; a ticket that names the pull request, quotes a line of the
fix or carries a zero-width character only a model reads would reach the
agent unnoticed.

## Decision

### D1. The repository is rebuilt from the base commit only

The mechanism stays ADR-010 D6's: a depth-1 fetch of the base SHA with
`--no-tags` into a fresh store per fetch, and a snapshot whose pack holds
what the base reaches inside the shallow boundary. New is that every `Git`
adapter is bound to it:

- **Contract clause** `snapshot-holds-only-the-base`, the 27th of the
  `Git` suite (ADR-004), with three sub-checks, in this order, each with
  its own mutant in `boneli-replay-check`:
  - `no-later-object`: every commit id the hook reads in the base
    snapshot's repository metadata (the commit objects it holds, the ids
    its refs and its shallow list name, and the target of every tag
    object it holds) is the base;
  - `no-later-bytes`: no text of the fixture's `later_only` occurs in the
    base snapshot's bytes or in the uncompressed content of any object
    the hook reads in it;
  - `same-as-base-only`: what the hook reads in the base snapshot (the
    number of metadata entries, the commits named, the object contents
    and every other metadata entry, compared as sorted lists) equals what
    it reads in the base snapshot fetched from the fixture's `base_only`,
    a second repository that holds the same base commit and nothing after
    it. A tree of the later commit, an object that names its blobs by
    id, or one more ref carries no commit id other than the base and
    need not carry a text of the fix; this sub-check is what refuses it.
    An index entry or index extension (a resolve-undo record, a cache
    tree) that names the later commit's blobs or trees is refused here
    only by a hook whose `files` carries the index in full, as `GitCli`'s
    does; the clause cannot check that (Consequences). The sub-check
    states D1 as a difference: what the hook reads in the base snapshot
    is what it reads from a repository without the later commit, no
    more. It does not compare the names of pack and loose-object files,
    which may differ between two honest fetches of the same objects;
    `GitCli`'s hook refuses a pack not named after its own trailer hash
    and a loose object not stored under its own id.

  The fixture `Repository` gains `later` (a commit the repository holds
  after the base), `later_only` (texts only the later commit holds, each
  at least `MIN_LATER_ONLY` = 32 bytes: the content of a file it adds,
  that file's name, and a text it writes into a base file, so that its
  new blobs, the trees it changes and an index read from its tree each
  hold one), `base_only`, and `snapshots_hold_metadata`, whether the
  adapter's snapshots hold repository metadata at all, which each
  adapter's test pins on a real snapshot (`GitCli`: a generated `.git`;
  `MemoryGit`: none). A shorter text, a word or a number, can
  occur in a snapshot that holds nothing of the later commit (inside a
  base file, or in a pack's compressed bytes) and fail an adapter that is
  right; a 32-byte text written for the fixture does not occur there by
  chance (a given 32-byte string shows up in n random bytes with
  probability below n / 2^256), and it still fits on one line of a
  fixture file. Fixture guards come first, each a `fixture:` violation,
  because without them the clause could not see what it checks: `later`
  is not the base; `base_only` is not the repository and a fetch of
  `later` from it fails; `later_only` is not empty and every text is long
  enough; a hook answer that reports no metadata lists no commit, object
  or entry; the later commit's snapshot with the fixture's `metadata`
  entries planted (through `edit`) is either an error of the hook or an
  answer that reports metadata and differs from the answer without them;
  the hook reports metadata in the later commit's own snapshot exactly
  when `snapshots_hold_metadata` says the snapshots hold it; and if it
  does, every text of `later_only` is in an object it reads there and it
  names the later commit, else every text is in that snapshot's bytes.
  After the three sub-checks, the hook's answer for the base snapshot
  (equal by then to the base-only one) must agree with
  `snapshots_hold_metadata` the same way (last, so a mutant that leaks metadata into an adapter
  declared without it dies at its own sub-check first). So a hook that
  reads nothing, or reads names only, is refused on an adapter whose
  snapshots hold metadata, and an empty answer passes only where the
  adapter's test declares, and pins, that its snapshots hold none. The
  clause cannot count metadata entries itself: the snapshot format is
  the adapter's own, and the core has no reader for it (ADR-001).
- **Hook** `History<G>`: `held(adapter, snapshot) -> Held { metadata,
  commits, contents, files }`. Only an adapter's own test can read its
  snapshot's metadata, as with `Tripwire` and `Remote`, and a hook fails
  on any metadata entry it has no reader for. `GitCli`'s test reads the
  snapshot's `.git` in a scratch bare repository of the test's own git: a
  pack under `objects/pack` is copied without its index and indexed anew
  with `index-pack` (so an index that leaves an object out hides
  nothing), its name must be the hash in its own trailer, as
  `pack-objects` names it, and a given index must be byte for byte the
  one `index-pack` writes under the same name; a loose object is copied
  and must lie at the path of its own id; every object is read with `cat-file
  --batch-all-objects --batch`; `HEAD`, `config`, `shallow`,
  `packed-refs` and refs are kept byte for byte and every run of hex
  digits of the format's length in them counts as a named id; the index
  is kept byte for byte, its extensions included (`GitCli` writes it
  with `read-tree`, without stat data, so two fetches of one commit give
  the same bytes). Any other entry under `.git/` (a pack elsewhere, `.rev`,
  `.bitmap`, `.keep`, `.promisor`, `commit-graph`, `multi-pack-index`,
  `info/alternates`, a hook, a log), an entry that is not a file and
  metadata outside `.git/` are errors. `MemoryGit`'s hook reports nothing
  and fails on a snapshot that holds metadata, which it could not read;
  its snapshot never does. `GitCli`'s base-only source is a bare clone of
  the contract source made before the later commit.
- **Adapter tests on real git**, in both object formats: a source whose
  fix after the base is reachable from `main`, a lightweight and an
  annotated tag, a branch and a pull ref, with a note on the base and a
  replace ref that swaps the base for a commit with the fix's tree. The
  pack must hold exactly the objects `git --no-replace-objects rev-list
  --objects <base>` lists in the source, the store under
  `<root>/stores/<n>` no more, `.git/shallow` and the one ref must name the
  base, no note, replace or tag ref may appear, and the tree is the base's
  own. A second test pushes an unchanged checkout and fetches the pushed
  commit: its snapshot holds that commit and its tree, and names the
  parent only as the `parent` line inside the commit object.

Every case's base is a commit that `BuildCase` (part 4) pushes,
`boneli/case-<id>-base`, with the case's own identity and message, so the
agent's `.git` carries that commit's text, which the leakage rules (part
2) check, and never the source commit's message. The parent's id is
visible in the commit object; it names a commit from before the fix, and
the agent has no network to fetch it (ARCHITECTURE "Isolation").

The case repository is the operator's. A root that runs cases from a
local repository enables `file://` for case repositories only, which the
operator writes, never for a ticket's repository: ADR-010 D5 keeps
`file://` to tests because a URL in a production run comes from a forge.

### D2. Visible and hidden

A case is two types of `boneli-domain` (`case.rs`), so no function can
take the one for the other:

- `Visible`: the case id, its set (`CaseSet`: A, B, C), its root cause
  category (`Category`: code, data, configuration, runtime), the ticket,
  and the name, email and message of the base commit `BuildCase` pushes
  (`CommitText`). Everything the debugger may see.
- `Hidden`: the kind (`CaseKind::Real` with the day the fix landed and
  its commits, or `CaseKind::Injected`), the oracle's path, the truth
  spans, the canaries the author lists, the allowances (D3) and the probe
  records (D8, part 5). Everything it may not see.

The debugger's request is to be built from `&Visible` only (part 5); the
oracle, the fix, the truth and the canaries are to reach only `BuildCase`
and the scorer (parts 4 and 5), and the scorer runs after the run log is
stored. The replica configuration is in neither part: the root reads it
to prepare, and no agent job gets it. In part 2 nothing uses the types
yet.

What the constructors check, each the first rule that fails being the
error:

- `CaseId::parse`: 1 to 64 bytes of `[a-z0-9-]` that start and end with
  `[a-z0-9]`. 64 because the branch `boneli/case-<id>-fixed` that
  `BuildCase` pushes must fit the Git port's branch suffix of 100 bytes
  (`MAX_BRANCH_SUFFIX`, ADR-014 D2): `case-` (5) + 64 + `-fixed` (6) is
  75 bytes, which leaves 25 for a longer suffix later. Part 4 pins that
  sum against the port's constant; the domain cannot read it (ADR-001).
  The id is the ticket's key: `Visible::new` sets the key from it, so the
  debugger never sees the upstream issue number.
- `Date::parse`: exactly `YYYY-MM-DD`, four digits, two, two, a month of
  1 to 12 and a day that month has in the proleptic Gregorian calendar
  (February 29 in a year divisible by 4 and not by 100, or by 400; the
  year 0000 is accepted and is a leap year). Ordered by year, month, day.
  boneli-toml has no date type (ADR-011), so the format (part 3) carries a
  date as this string.
- `Visible::new`: the title is not blank (`is_blank`), at most
  `MAX_TITLE` = 256 bytes, the body at most `MAX_BODY` = 65,536 bytes, an
  empty body passes (D3 has the derivation of both). The bounds count
  bytes; for a text that passes L1 (D3), which is ASCII, a byte is a
  character.
- `TruthSpan::new`: the path passes the citation path rule
  (`path_problem`, ADR-004 D1), `start` is at least 1, `start <= end`,
  both 1-based and inclusive, and the label (`parseDate`, `table users,
  record 7`) is not blank. Whether the file exists at the base, the span
  ends inside it, starts on a line that is not blank and overlaps a line
  the original fix changes, and whether a case has a span at all, needs
  the base tree and is `BuildCase`'s (part 4).
- `Hidden::new`: a real case names at least one fix commit (L7 compares
  the text against them); the oracle's path passes the citation path
  rule; every listed canary is not blank and only printable ASCII
  (`0x20`-`0x7E`): a canary with another byte could never occur in a
  text that passes L1, so it would check nothing. It does not check that
  the spans differ from each other or that the oracle's path is a new
  file (part 4).
- `Probe::new`: the model is not blank, every guessed path passes the
  citation path rule, and the list may be empty (a model that guessed
  nothing).
- `CommitText` checks nothing in the domain: `CommitInfo`'s rules
  (ADR-014 D2) live in `boneli-app`, and
  `BuildCase` applies them before the push (part 4). The leakage rules
  read its three fields.

### D3. Ticket and commit text

The leakage rules (`case_text.rs`) read six texts, `VisibleText`: the
ticket's key, title and body and the base commit's name, email and
message. The key is the case id, which the author chooses, and the agent
reads it like the rest, so it is scanned too (`pr-1234` as an id is a
finding). `findings` gives every finding with its class, the text it is
in, its byte offset there and the bytes it matched, ordered by text, then
by offset; findings at one offset keep the order of the rules.
`leakage` refuses every finding that no allowance acknowledges, and
every allowance that acknowledges no finding, so the list of allowances
cannot go stale. An allowance is a class and an exact text
(`Allowance::new`); it acknowledges every finding of that class whose
matched bytes equal its text, byte for byte. `Allowance::new` refuses a
class that is not allowable (marked hard below) and an empty text.

The rules read bytes. Letters compare in ASCII case only where a rule
says so, nothing is decoded, Markdown and HTML are not parsed (a code
fence, inline code or a link is scanned as prose, since the agent reads
the raw text), and no match spans a line end.

- **L1 `Character`** (hard): any character other than printable ASCII
  (`0x20`-`0x7E`), `\n` and `\t`, one finding per character at its first
  byte. CR is one, so a file with CRLF is refused until it is converted.
  It closes Unicode look-alikes, zero-width and bidi characters, other
  white space and confusable punctuation as a class, without a table of
  confusables the domain would have to carry and keep current; a
  look-alike letter inside `github.com` breaks L3's match, and L1 refuses
  it instead. A non-ASCII character the bug needs is written `U+00EB`
  (decided at STOP 1).
- **L2 `Url`** (hard): `://` anywhere, and `www.` anywhere in ASCII case,
  also inside a word (`awww.` is one). Not L2: a scheme without `//`
  (`mailto:`), a scheme-relative `//host/` (L3 sees a dotted host with
  a `/` right after it).
- **L3 `ForgeHost`** (hard): `github.com`, `gitlab.com`, `bitbucket.org`,
  `codeberg.org` or `gitee.com` anywhere in ASCII case, so also every name
  under one (`docs.github.com`) and every longer name that holds one
  (`github.community`, `a@gitlab.com`), with or without a path.
  **`HostLike`** (allowable): a `/` right after a run of `[A-Za-z0-9.-]`
  that splits at `.` into two or more non-empty parts, unless the run
  overlaps a `ForgeHost` finding; the text is the run with its `/`
  (`lodash.debounce/`, a package path, is the usual honest hit, hence
  allowable). Not L3: a forge name spelled apart (`github[.]com`, `github
  dot com`), another dotted name with no `/` right after it
  (`example.com`, `example.com:8080/x`).
- **L4 `Reference`** (hard): `#` or `!` followed by a digit; `gh-` in
  ASCII case, not preceded by `[A-Za-z0-9_]`, followed by a digit; and
  the words `pr`, `prs`, `pull`, `pulls`, `pull request`, `pull requests`,
  `merge request`, `merge requests`, `mr`, `mrs`, `issue`, `issues`,
  `commit`, `commits`, `fix`, `fixes`, `fixed`, `close`, `closes`,
  `closed`, `resolve`, `resolves`, `resolved` in ASCII case, not preceded
  by `[A-Za-z0-9_]`, followed by any number of spaces, tabs and ASCII
  punctuation and then a digit (the space inside a two-word phrase stands
  for one or more spaces, tabs, `-` or `_`). These are the forms in which
  a tracker links an issue to its fix; the plurals were added to the
  planned list because `issues 3` names an issue as well as `issue 3`
  does. `<owner>/<repo>#12` is refused by its `#12`; `step #1` and a CSS
  colour of digits (`#112233`) are refused too and are written without
  the `#`. Not L4: a line end between the word and the digit (so a
  sentence ending in `fixed.` before a numbered list passes), a word
  outside the list (`bug 12`, `ticket 12`), a word inside another word
  (`hotfix 12`, `my_fix 12`) and a tracker key (`ABC-123`); the author
  lists the case's own keys as canaries (L10).
- **L5 `Encoded`** (allowable): `&#` with the letters and digits after it
  and an optional `;`, `&` with a letter, more letters or digits and `;`,
  and `%` with two hex digits. Entity and percent forms rebuild L2 to L4
  for a model that decodes them; printf's `%2d` is the usual honest hit,
  hence allowable. Not L5: backslash escapes (`\x2f`, `\u002f`), base64
  and any other encoding.
- **L6 `HiddenMarkup`** (hard): `<!--`. The hand check reads the rendered
  issue, where a comment does not show, while the agent reads the raw
  text. Other markup that hides text when rendered (`<details>`) is not
  L6; it shows its text to a reader who opens it.
- **L7 `HexRun`** (allowable) and **`KnownCommit`** (hard): a run of 7 or
  more `[0-9A-Fa-f]`, maximal without regard to word edges (the
  `abc1234` of `0xabc1234` is one), is `KnownCommit` when it holds, in
  ASCII case, the first 7 characters of one of the case's fix commits,
  else `HexRun`. 7 is the length git and GitHub show for a short commit
  id, so a run of 6 (`ff00aa`, a CSS colour) passes. Runs of digits alone
  count, because (10/16)^7 = 3.7 % of 7-character SHA prefixes have no
  letter; a timestamp is a `HexRun` the author acknowledges. A run that
  holds a later part of a fix commit's id but not its first 7 characters
  is a `HexRun`, not `KnownCommit`: git and GitHub abbreviate from the
  start.
- **L8 `FixLine`** (allowable): a canary line (D4) in the text, after the
  text's runs of spaces and tabs are collapsed to one space; byte for byte
  otherwise, so letter case, a space the line has and the text lacks
  (`a + b` against `a+b`) or a line end inside the quote make it no
  match. The text of the finding is the canary line. Allowable because a
  reporter may have quoted code before the fix existed (and an injected
  case's injection is in the base the agent reads); the acknowledgement
  makes that a recorded choice. 16 bytes is an argument, not a
  measurement: the frequent one-statement lines of the first stack stay
  below it (`} else {` 8 bytes, `return null;` 12, `return true;` 12,
  `return false;` 13, `} catch (e) {` 13), and lines that short would
  match any ticket that quotes code.
- **L9 `OraclePath`** (hard) and **`OracleName`** (allowable): the
  oracle's path in ASCII case, and its file name (the last path
  component) in ASCII case where it is not part of an `OraclePath`
  finding. The file is new in the fix, so its name in a ticket is
  knowledge from after the fix; a generic name (`index.test.ts`) can be
  acknowledged. Not L9: the oracle's directories and its name without the
  extension.
- **L10 `Canary`** (hard): a text the author lists, in ASCII case. What
  only the author knows points at the fix (the upstream repository's
  `owner/name`, the fix's title, the tracker's key); the rule cannot know
  those texts, so the format asks for them (part 3's `docs/cases.md` says
  which to list).

Allowable are exactly `HostLike`, `Encoded`, `HexRun`, `FixLine` and
`OracleName`: forms with frequent honest uses whose leak depends on the
case. The hard classes are forms that point at the fix or hide text from
the hand check, which no ticket needs.

**Bounds.** The title is at most 256 bytes and the body at most 65,536.
Derivation: GitHub's REST API, asked while this part was written to
create issues in a private test repository, refused a body of 65,537
characters with `body is too long (maximum is 65536 characters)` and a
title of 70,000 characters with `title is too long (maximum is 256
characters)`. It accepted a title of 257 characters in the same session
(the issue it made was deleted at once), so the title limit GitHub
enforces lies above the 256 its message names; the threshold was not
searched, because every probe below it creates an issue. The rule keeps
the maximum GitHub names: every title within it fits a GitHub issue, and
an author shortens a longer one. A body of exactly 65,536 characters was
not sent for the same reason; the bound is the maximum the refusal
names.

**What the rules do not catch.** A paraphrase of the fix in words, a
quoted fix line shorter than 16 bytes or spelled differently, a hint at
the place of the bug that names no line of the fix, a reference in a
form outside L2 to L4 (`github[.]com`, `bug 12`, a tracker key not
listed), and any encoding outside L5. These are the hand check's,
which stays the author's private process (ARCHITECTURE "Benchmark"); the
mechanical scan is the public floor every case passes, at build (part 4)
and at every read (part 5).

### D4. Canaries

The rules L7 to L10 compare the visible text with values of the hidden
part, so they catch leaks specific to the case and not only the generic
forms of L1 to L6. `Canaries::new(patches, commits, oracle_path,
listed)` builds them:

- Canary lines (L8) from the fix's, the injection's and the oracle's
  `Patch`, with full sides as the Git port gives them (`patch_between`):
  the data of every after side, whatever its entry kind, split at `\n`.
  Each line is normalized: a line that is not UTF-8 is dropped (it holds
  a byte outside ASCII, so no text that passes L1 can hold it), spaces,
  tabs and CR at both ends are trimmed, runs of spaces and tabs inside
  are collapsed to one space, and every character outside ASCII is
  written `U+` with at least four uppercase hex digits, as L1 asks an
  author to write it (`U+00EB`; another spelling, `U+00eb` or `\u00eb`,
  is not matched). A normalized line is a canary line when it is at
  least 16 bytes long and the before side of the same change, normalized
  the same way, does not hold it as a line: a set difference, so a line
  the fix only moves within its file is no canary, and no line diff is
  needed. A path without an after side gives none.
- The fix commits (L7), by their first 7 characters.
- The oracle's path and its file name (L9).
- The listed texts (L10), under the rules of `Hidden::new`.

The lines are kept in an index by their first 16 bytes, so L8 costs one
lookup per byte of text plus a comparison per candidate line; L10
compares every listed text at every byte, which part 3 bounds by the
format's caps (D5).

- Every `Git` adapter now proves on its own fixture that its hook reads
  in the base's snapshot what it reads from a repository without the
  later commit, and nothing of the later commit's commits or texts; a
  change to
  `GitCli`'s fetch or pack that lets the later commit in fails `cargo
  test` (shown on this part's pull request with a fetch without
  `--depth=1`, a fetch with `--tags`, a pack of every ref, and a pack of
  a tag's tree alone, whose text only the decompressed object shows).
  `GitCli`'s tests plant each leak the clause names on a wrapper around
  the adapter and require the sub-check that refuses it: the later
  commit's trees in a pack with an index of its tree (`no-later-bytes`),
  its trees alone and its new blob alone, compressed
  (`no-later-bytes` in a held object), an object the base does not
  reach, an index whose `README` entry names the later blob, an index
  whose resolve-undo record does, and one more ref that names the base
  (each `same-as-base-only`), and a full pack stored as
  `.git/later.pack` and the snapshot's own pack renamed after the later
  commit's id (each the hook's error); and they run the suite with a
  hook that reads nothing, one that checks names only (alone and with a
  full pack of the later commit), one that names no commit and one that
  reads the later snapshot but reports no metadata for the base ones,
  each a `fixture:` violation.
- The guards hold the hook's `metadata`, `commits` and `contents` to the
  snapshot; nothing holds its `files`. Two things are taken on trust: a
  hook that misreports a count of metadata entries, an object or a
  commit that does not come from the snapshot, and the completeness of
  `files`, that it carries every other metadata entry in full (a hook
  that left an entry out, or reduced the index to its entry list, would
  pass the index leaks above without reporting anything untrue). A hook
  that reads nothing or checks names only, and so reports no metadata,
  is a `fixture:` violation on an adapter whose snapshots hold metadata.
  `PackHistory`'s own completeness is pinned by its tests:
  `later_index_entry_differs_from_base_only`,
  `resolve_undo_extension_differs_from_base_only` and
  `extra_ref_to_the_base_differs_from_base_only` (the index with its
  extensions and every ref reach `files`), `unread_metadata_is_an_error`
  and `pack_outside_objects_is_a_violation` (no entry passes unread),
  `renamed_pack_is_a_violation` and `loose_object_lies_at_its_own_id`
  (object file names). The hook is the adapter's own test code, as
  `Tripwire` and `Remote` are.
- The `Git` suite takes a sixth argument, the `History` hook; every caller
  of `contract::git::run` passes one. The suite has 27 clauses; over all
  ports, 184 clauses and 255 mutant cases.
- `GitCli`'s contract source gains a later commit on a branch `later`
  with an annotated tag, which adds a file at the root and appends a line
  to `README`, and a bare clone made before it; `main` stays at the base,
  so the tests that read `main` are unchanged.
- The clause pins the snapshot, which is what the agent gets. The store
  is runner-side and is pinned by the adapter's own tests, not by the
  clause: a store that kept more than the base would be harmless to the
  agent as long as the snapshot does not, but `GitCli`'s tests require
  its store to hold the base alone too.
- Part 2 adds the types and rules of D2 to D4 to `boneli-domain` and
  nothing calls them yet: `BuildCase` (part 4) refuses a case whose
  visible text fails `leakage`, and `RunBench` (part 5) builds the
  debugger's request from `Visible`. Every rule and every check of the two
  modules has a unit test that goes red when that one rule is switched off
  by hand; the pull request of part 2 lists each break with the test that
  failed. Two breaks change nothing observable and are kept as they are:
  taking a deleted path's before side as its after side (the before side
  then excludes every one of its own lines), and ordering findings at one
  offset by class instead of by rule (the rules run in the order of the
  classes).
- A case author whose honest ticket trips a hard class rewrites the
  ticket: there is no way to acknowledge `#112233`, `fixed.` followed on
  the same line by a number, or a forge name. That is the cost of the
  hard classes, accepted because each points at the fix or hides text.

## Alternatives considered

- **Search the snapshot's bytes only.** Works for `MemoryGit`, whose
  snapshot is the tree, but proves nothing for a compressed pack: the
  pack-of-a-tree break above passes a byte search and fails only the
  decompressed check, as `later_blob_in_a_pack_is_found_decompressed`
  pins. Rejected.
- **Let the clause count metadata entries itself.** It would take no
  declaration on trust, but the snapshot is in the adapter's own format,
  and the core may not depend on an adapter's reader (ADR-001).
  Rejected; the adapter's test declares and pins the flag instead.
- **Canaries only, no comparison with a base-only repository.** A canary
  name in every tree the later commit changes would catch its trees, but
  not an object that names its content by id alone, and it binds the
  fixture's shape rather than D1. The comparison needs one more fixture
  repository, which both fixtures make cheaply. Rejected; the canaries
  stay as a second line.
- **Pin the mechanism in `GitCli`'s tests only, no clause.** Would leave
  every other adapter (a future library-based one) free of the guarantee
  the benchmark rests on. Rejected: ports carry their guarantees in their
  contract (ADR-004).
- **Strip the parent id from the pushed base** (a root commit per case).
  The agent would see a repository with no parent at all, unlike a real
  run's base, and `push` commits on the checkout's own base commit
  (ADR-014 D1); the parent's id alone gives nothing without a network.
  Rejected.
- **Scan Unicode on a fold of a fixed list of look-alikes** instead of
  refusing every character outside ASCII (L1). The list would need the
  Unicode confusables table and its updates in a core crate, and every
  character missing from it would pass. Rejected at STOP 1: printable
  ASCII only, a needed character written `U+XXXX`.
- **A line diff for canary lines.** The set difference of normalized
  lines between the two sides of a change gives every line the fix
  writes that its file did not hold, which is what a quote of the fix can
  repeat; a diff would add the lines a fix moves within a file, which the
  agent reads in the base anyway. Rejected.
- **Stop at the first finding.** An author would fix a ticket one finding
  per build. `leakage` returns every finding left and every stale
  allowance at once. Rejected.

## Accept when

Part 6 of #16 runs `case::fixture_end_to_end` green in `oci-acceptance` on
x86_64 and arm64, which asserts among the rest that no built base's
snapshot holds an object of the later commit, and writes its measured
times into the decisions of the later parts.
