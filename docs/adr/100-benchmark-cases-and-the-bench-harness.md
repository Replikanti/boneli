# ADR-100: Benchmark cases and the bench harness

- Status: accepted
- Date: 2026-12-21

#16, parts 1 to 6. The benchmark (ARCHITECTURE "Benchmark") runs
the debugger over cases and scores it against a hidden part of each case.
A case is a directory with a visible part (ticket, base commit,
repository, replica configuration) and a hidden part (one new test file
as the oracle, the original fix or the injection of an injected bug, the
localization truth, the canaries the leakage rules check visible text
against). This ADR is written over the six parts: part 1 decides D1, the
guarantee every later part rests on, that the agent's repository holds
nothing from after the base commit; part 2 decides the case model and the
leakage rules over the visible text (D2 to D4); part 3 decides the format
on disk and the `Cases` port (D5); part 4 decides `BuildCase` and its
validation (D6, D7); part 5 decides `RunBench`, its metrics, rounds and
the aggregate (D8 to D10); part 6 decides the by-hand build of an
operator's case set and the case rigs on real adapters (D11), and runs
the cases end to end.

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
    number of metadata entries, the commits named and the object
    contents, compared as sorted lists) equals what it reads in the base
    snapshot fetched from the fixture's `base_only`, a second repository
    that holds the same base commit and nothing after it, and the two
    snapshots with the entries of the hook's object containers removed
    (through the fixture's `edit`) are equal byte for byte. A tree of the
    later commit, an object that names its blobs by id, or one more ref
    carries no commit id other than the base and need not carry a text of
    the fix; this sub-check is what refuses it. An index entry or index
    extension (a resolve-undo record, a cache tree) that names the later
    commit's blobs or trees is refused here by the clause itself: the
    index lies outside the fixture's object stores, so no hook can name
    it a container (G6), and it is part of the compared rest whatever
    the hook reads of it (#368). This puts a requirement on every
    adapter: each metadata entry outside the containers must be byte for
    byte the same in a snapshot of the base fetched from `repo` and in
    one fetched from `base_only`, so nothing in it may depend on the
    source, the time or the place of the fetch. An adapter that writes
    stat data (ctime, mtime, inode) into its index, records the source
    URL (`remote.origin.url`) in its config, or names a ref, a log or a
    lock after the fetch fails `same-as-base-only` with every hook, and
    must leave such data out of the snapshot; `GitCli` writes its index
    with `read-tree`, without stat data, and no remote at all. The
    sub-check states D1 as a difference: what the hook reads in the base snapshot is what it reads
    from a repository without the later commit, no more. It does not
    compare the names of container entries (pack and loose-object
    files), which may differ between two honest fetches of the same
    objects; `GitCli`'s hook refuses a pack not named after its own
    trailer hash and a loose object not stored under its own id.

  The fixture `Repository` gains `later` (a commit the repository holds
  after the base), `later_only` (texts only the later commit holds, each
  at least `MIN_LATER_ONLY` = 32 bytes: the content of a file it adds,
  that file's name, and a text it writes into a base file, so that its
  new blobs, the trees it changes and an index read from its tree each
  hold one), `base_only`, and `snapshots_hold_metadata`, whether the
  adapter's snapshots hold repository metadata at all, which each
  adapter's test pins on a real snapshot (`GitCli`: a generated `.git`;
  `MemoryGit`: none), and, since #368, `object_stores` (see Hook). A
  shorter text, a word or a number, can
  occur in a snapshot that holds nothing of the later commit (inside a
  base file, or in a pack's compressed bytes) and fail an adapter that is
  right; a 32-byte text written for the fixture does not occur there by
  chance (a given 32-byte string shows up in n random bytes with
  probability below n / 2^256), and it still fits on one line of a
  fixture file. Fixture guards come first, each a `fixture:` violation,
  because without them the clause could not see what it checks: `later`
  is not the base; `base_only` is not the repository and a fetch of
  `later` from it fails; `later_only` is not empty and every text is long
  enough; a hook answer that reports no metadata lists no commit or
  container; the later commit's snapshot with the fixture's `metadata`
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
  commits, containers }`, each `Container { entries, objects }` one or
  more metadata entries that together hold a set of objects and nothing
  but data about those objects (a pack and its index, a loose object
  alone), with the uncompressed content of every object they hold. The
  hook hands no other entry over; the clause compares every entry it
  does not name itself (#368). The fixture declares `object_stores`,
  the metadata directories that hold object containers and nothing else
  (`GitCli`: `.git/objects`; `MemoryGit`: none), each pinned by the
  adapter's own test on a real snapshot (the hook names exactly the
  entries beneath them); a store that is not inside repository metadata,
  or is a `.git` directory itself, is a `fixture:` violation. Six
  container guards, each a `fixture:` violation, hold the answer for
  both base snapshots to the snapshot and the declaration: every
  container has at least one entry and one object, and every entry is
  repository metadata (G1); every removal of an entry changes the
  snapshot's bytes, so an entry the snapshot lacks or one named twice is
  refused (G2); no object content is listed twice, in one container or
  in two (G3); for a container of two or more entries, the hook cannot
  read the snapshot without any one of them (G4: an entry the hook reads
  the container without, such as a loose object counted into a pack's
  container, is not part of it); the containers name no more entries
  than the count (G5a), and the hook reads the snapshot without them as
  the count minus those entries with no container (G5b), which holds
  `edit`'s removals to the count; and every entry lies beneath a
  declared object store (G6). G6 is what keeps the index, the config
  and the refs in the comparison: whatever objects a hook reports for
  the index, it cannot name it a container. G3 alone refuses only the
  rendering whose objects repeat objects of the pack (the blobs a stage
  listing names), not one whose objects are the listing's lines, which
  passed the whole suite with a resolve-undo record of the later commit
  in the index before G6 (review run 1 of #378). Both
  rests start from `edit`'s removal of the absent `missing` path, so the
  two pass through the same encoder. Details quote container, entry and
  object indexes and counts, never paths or bytes (ADR-004, D10). Only an
  adapter's own test can read its snapshot's metadata, as with `Tripwire`
  and `Remote`, and a hook fails on any metadata entry it has no reader
  for. `GitCli`'s test reads the
  snapshot's `.git` in a scratch bare repository of the test's own git: a
  pack under `objects/pack` is copied without its index and indexed anew
  with `index-pack` (so an index that leaves an object out hides
  nothing), its name must be the hash in its own trailer, as
  `pack-objects` names it, a pack must come with its index (`GitCli`
  always writes both, and G4 needs the hook to fail without either), and
  a given index must be byte for byte the one `index-pack` writes under
  the same name; a pack and its index are one container of the objects
  `verify-pack -v` lists; a loose object is copied, must pass `git fsck
  --no-dangling` before any pack is indexed (git reads a loose object up
  to the end of its zlib stream and ignores what follows, so without the
  check a loose file could carry a later commit's pack after its stream
  that no object shows; fsck refuses bytes after the stream and a file
  under another id's path), must lie at the path of its own id and is a
  container alone; `index-pack` likewise refuses bytes after a pack's
  trailer. Not `fsck --strict`, which also refuses honest old objects
  such as a tree with zero-padded modes, which plain fsck accepts with a
  warning (`loose_tree_with_a_zero_padded_mode_reads`). These checks see
  only bytes outside the compressed streams: what a stream carries
  inside, such as the padding bits of empty stored deflate blocks, which
  inflate skips, passes `fsck`, `index-pack --strict` and `cat-file`
  alike (review run 3 of #378), and stays on trust (Consequences);
  every object is read with
  `cat-file --batch-all-objects --batch`; every run of hex digits of the
  format's length in `HEAD`, `config`, `shallow`, `packed-refs` and refs
  counts as a named id; these entries and the index are left to the
  clause's byte comparison (`GitCli` writes the index with `read-tree`,
  without stat data, so two fetches of one commit give the same bytes). Any other entry under `.git/` (a pack elsewhere, `.rev`,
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
visible in the commit object: `push` commits on the checkout's base, so
the base's parent is the source commit. For a real case that commit is
from before the fix; for an injected case it holds the fixed tree, the
injection's undoing. Neither is a leak: the snapshot the agent gets
holds the pushed commit and its tree only and names the parent only as
the `parent` line inside the commit object (the test above), and the
agent has no network to fetch it (ARCHITECTURE "Isolation"), so it sees
an id and no content.

The case repository is the operator's. A root that runs cases from a
local repository enables `file://` for case repositories only, which the
operator writes, never for a ticket's repository: ADR-010 D5 keeps
`file://` to tests because a URL in a production run comes from a forge.

### D2. Visible and hidden

A case is two types of `boneli-domain` (`case.rs`), so no function can
take the one for the other:

- `Visible`: the case id, the ticket, and the name, email and message of
  the base commit `BuildCase` pushes (`CommitText`). Everything the
  debugger may see.
- `Hidden`: the set (`CaseSet`: A, B, C), the root cause category
  (`Category`: code, data, configuration, runtime), the kind
  (`CaseKind::Real` with the day the fix landed and its commits, or
  `CaseKind::Injected`), the oracle's path, the truth spans, the canaries
  the author lists, the allowances (D3) and the probe records (D8).
  Everything it may not see.

The set and the category are hidden because each is part of the answer:
the category names the kind of root cause, and the set tells a fresh real
bug (A) from an injected one (B) and a customer's golden case (C). A
production ticket carries neither, so a run that saw them would measure a
hinted debugger. The debugger's request is built from `&Visible` only
(`debug_request`, whose signature takes no `Hidden`, D9); the hidden
part reaches only `BuildCase`, the control answers and the scoring side
of `RunBench` (D8, D9), which also reports by set, and the scorer runs
after the run log is stored. The replica
configuration is in neither part: the root reads it to prepare, and no
agent job gets it. In part 2 nothing uses the types yet.

A case whose original fix changes only data files cannot be built, real
or injected: ADR-108 D2 fails a fix whose changes outside the oracle are
all files ADR-108 D1 does not count as code, so such a case is refused
at its first fix gate (D6, "Kinds of case"). A bug whose upstream fix
touched only data files is therefore not in the benchmark, and the
`data` category holds only bugs whose fix changes a module.

What the constructors check, each the first rule that fails being the
error:

- `CaseId::parse`: 1 to 64 bytes of `[a-z0-9-]` that start and end with
  `[a-z0-9]`. 64 because the branch `boneli/case-<id>-fixed` that
  `BuildCase` pushes must fit the Git port's branch suffix of 100 bytes
  (`MAX_BRANCH_SUFFIX`, ADR-014 D2): `case-` (5) + 64 + `-fixed` (6) is 75
  bytes, which leaves 25 for a longer suffix later. Part 4 pins that sum
  against the port's constant; the domain cannot read it (ADR-001).
  `Visible::new` sets the ticket's key from the id, so the leakage rules
  read the id and the upstream issue number reaches nobody. The debugger
  does not see the id: `RunBench` gives the request the key `CASE-<n>`,
  the case's position in the round (D9), and no request a scripted agent
  receives and no run log holds the id (`measured_agent_sees_only_visible`
  in `boneli-replay-check`). The id still reaches the root that opens the
  case's rig (`CaseView`) and names the case repository's branches
  (`boneli/case-<id>-base`), and no root of a real rig exists before
  part 6, so the rule stays: nothing checks what an id says beyond L1 to
  L10, so an id must name nothing of the bug, its set, its category or
  its kind: `case-0042`, not an id that names the fault, its file or that
  the bug was injected.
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
  the text against them) and has at least one canary. A real case always
  has its upstream repository's `owner/name`, which the format holds as
  its own key, `[base] upstream` (review run 1 of part 4): required for a
  real case, optional for an injected one, held to the listed canaries'
  rules and to the form `owner/name` (review run 2 of part 4, relaxed in
  part 5): each component of ASCII letters, digits, `-`, `_` and `.` and
  1 to 255 bytes, `NAME_MAX`, since a forge that keeps a repository in a
  directory of its name has none longer; the owner neither starts nor
  ends with `.` (so it is not `.` or `..` either), so a GitLab group or
  a Gitea or Forgejo owner with a `.` inside passes and an owner with one
  at either end, if a forge allows it, is refused, failing closed; and it
  holds none of L3's forge hosts
  (`FORGE_HOSTS`) anywhere, in any ASCII case, as L3 matches them. All
  three places in the owner are refused: as the whole owner or at its
  start (`github.com/acme`, `github.com.example/widgets`) it is a host
  written where the owner goes, at its end (`acme.github.io/widgets`) a
  name under one, and in its middle (`acme.github.com.example/widgets`)
  it cannot be told from either. Nothing is lost by it: L3 refuses a
  ticket that names such an owner whatever the upstream is. The name is
  not `.` or `..` and does not end in `.git` in any ASCII case; no scheme
  or slash at either end. L10 scans for the value as written, so a URL or a `.git` suffix would never
  match a ticket that names `owner/name`; the refusal names
  `base.upstream` with a fixed detail, never the value. A limit of the
  rule: a forge whose paths have more levels (`group/subgroup/name`) is
  named by its last two components, so a ticket that names only the
  group's part of the path is not caught by it. A second limit: a host
  L3 does not list, a self-hosted forge's, written as the owner
  (`git.example.org/widgets`) passes, and then L10 scans for that text,
  so a ticket that names the real `owner/name` is not caught by it; L3
  does not catch such a host either (D3, "What the rules do not catch").
  `docs/cases.md` tells authors to write the owner. Until part 5 the
  owner could not hold a `.` at all, which kept real cases from such
  owners out (review run 3 of part 4). The upstream is given to
  `Hidden::new` as the last of its canaries by
  `CaseText::assemble`, so L10 scans for it whether or not the author
  listed it, and L10 on it is what catches a link to that repository on
  a host L3 does not list. `Hidden` and `Canaries` are unchanged: the
  upstream is one more entry of the list `Hidden` gets, and requiring it
  among `leakage.canaries` instead would leave the author to write it
  twice. An injected case without an upstream may have no canary, and
  then L10 has nothing to check and its texts are scanned by L1 to L9
  alone; the oracle's path passes the
  citation path rule; the oracle's path is only printable ASCII
  (`0x20`-`0x7E`), so no control character, no line end and no character
  outside ASCII: a path that no text passing L1 can hold would leave L9
  nothing to find; no component of the oracle's path starts or ends with a
  space, since L9 matches the path and its file name as written and such a
  space would keep both from matching ordinary text (`test/x.js ` would
  miss `see test/x.js.`); no component holds a run of two or more
  spaces, since L9 would then match only that exact spelling
  (`lib/my  file.js` would miss `see lib/my file.js`), so every path has
  its ordinary spelling with single spaces; this does not make L9 match
  other spellings, and a ticket that writes a run of spaces where the
  path has one still passes (D3, "What the rules do not catch"); the
  oracle is a new file the author names, so none of these three rules
  costs a case;
  then each listed canary in turn is not blank,
  is only printable ASCII (a canary with another byte could never occur in
  a text that passes L1, so it would check nothing) and neither starts nor
  ends with a space (L10 matches the white space between a canary's words,
  not around them, so such a canary is refused rather than matched in a
  way its author did not write). It does not check that the spans differ
  from each other or that the oracle's path is a new file (part 4).
- `Probe::new`: the model is not blank, then every guessed path passes
  the citation path rule, the first that fails being named by its index;
  the list may be empty (a model that guessed nothing).
- `Allowance::new` (D3): the class is allowable, then the text is not
  empty.
- `CommitText` checks nothing in the domain: `CommitInfo`'s rules
  (ADR-014 D2) live in `boneli-app`, and
  `BuildCase` applies them before the push (part 4). The leakage rules
  read its three fields.

### D3. Ticket and commit text

The leakage rules (`case_text.rs`) read six texts, `VisibleText`: the
ticket's key, title and body and the base commit's name, email and
message. The key is the case id, which the author chooses. The debugger
sees `CASE-<n>` in its place (D2, D9), but the id reaches the root that
opens the case's rig, so it is scanned too (`pr-1234` as an id is a
finding). `findings` gives every finding with its class, the text it is
in, its byte offset there and the bytes it matched, ordered by text, then
by offset; findings at one offset keep the order of the rules.
`leakage` refuses every finding that no allowance acknowledges, and
every allowance that acknowledges no finding, so the list of allowances
cannot go stale. An allowance is a class and an exact text
(`Allowance::new`); it acknowledges every finding of that class whose
matched bytes equal its text, byte for byte. `Allowance::new` refuses a
class that is not allowable (marked hard below) and an empty text.

A refusal holds hidden values: the text of a finding (`Finding::text`) is
for L7's `KnownCommit` a run holding a fix commit's short id, for L8 a
line of the fix, the injection or the oracle, for L9 the oracle's path or
file name and for L10 a listed text, and `LeakRefusal` carries such
findings. It is for the case's author only. That `BuildCase` and
`RunBench` show a refusal to the author and never write it to a run log
or a published report is a requirement on parts 4 and 5. `RunBench`
first carries one in `RunBenchError::Leak`, which ends the round: the
refusal is `Withheld`, whose `Debug` prints `Withheld` and nothing else,
the error's `Display` names only the case and that its findings are the
author's, no event is appended for it, and the aggregate holds no text of
a case (D9, D10; `leak_at_read_ends_the_round_for_the_author`).

The rules read bytes. Letters compare in ASCII case only where a rule
says so, nothing is decoded, Markdown and HTML are not parsed (a code
fence, inline code or a link is scanned as prose, since the agent reads
the raw text), and no match spans a line end except L10's.

- **L1 `Character`** (hard): any character other than printable ASCII
  (`0x20`-`0x7E`), `\n` and `\t`, one finding per character at its first
  byte. CR is one, so a file with CRLF is refused until it is converted.
  It closes Unicode look-alikes, zero-width and bidi characters, other
  white space and confusable punctuation as a class, without a table of
  confusables the domain would have to carry and keep current; a
  look-alike letter inside `github.com` breaks L3's match, and L1 refuses
  it instead. A non-ASCII character the bug needs is written `U+00EB`
  (decided at STOP 1).
- **L2 `Url`** (hard): `://` anywhere, its JSON-escaped form `:\/\/`
  anywhere (a URL in a pasted log or API answer,
  `https:\/\/git.example.org\/acme`), and `www.` anywhere in ASCII case,
  also inside a word (`awww.` is one). Not L2: a scheme without `//`
  (`mailto:`), a scheme-relative `//host/` (L3 sees a dotted host with
  a `/` right after it), and `://` with only one of its slashes escaped.
- **L3 `ForgeHost`** (hard): `github.com`, `gitlab.com`, `bitbucket.org`,
  `codeberg.org`, `gitee.com`, `githubusercontent.com`, `github.dev` or
  `github.io` anywhere in ASCII case, so also every name under one
  (`docs.github.com`, `raw.githubusercontent.com`, `acme.github.io`) and
  every longer name that holds one (`github.community`, `a@gitlab.com`),
  with or without a path. The last three are where GitHub serves a
  repository's files by branch or commit, its web editor and its pages,
  so each can name the fix's branch, commit or repository as well as the
  forge's own name.
  **`HostLike`** (allowable): a `/` right after a run of `[A-Za-z0-9.-]`
  that splits at `.` into two or more non-empty parts, unless the run
  overlaps a `ForgeHost` finding; the text is the run with its `/`
  (`lodash.debounce/`, a package path, is the usual honest hit, hence
  allowable). Not L3: a forge name spelled apart (`github[.]com`, `github
  dot com`), another dotted name with no `/` right after it
  (`example.com`, `example.com:8080/x`).
- **L4 `Reference`** (hard): `#` or `!` followed by a digit; `gh-` in
  ASCII case, not preceded by `[A-Za-z0-9_]`, followed by a digit; and the
  words `pr`, `prs`, `pull`, `pulls`, `pull request`, `pull requests`,
  `merge request`, `merge requests`, `mr`, `mrs`, `issue`, `issues`,
  `commit`, `commits`, `fix`, `fixes`, `fixed`, `close`, `closes`,
  `closed`, `resolve`, `resolves`, `resolved` in ASCII case, not preceded
  by `[A-Za-z0-9_]`, followed by any number of spaces, tabs and ASCII
  punctuation and then a digit (the space inside a two-word phrase stands
  for one or more spaces, tabs, `-` or `_`). These are the forms in which
  a tracker links an issue to its fix; the plurals were added to the
  planned list because `issues 3` names an issue as well as `issue 3`
  does. `<owner>/<repo>#12` is refused by its `#12`, and a decimal entity
  (`&#35;`) by its `#35`. The rule refuses each of these forms wherever it
  stands and whatever it means there: in prose, in code, in minified code
  and in pasted data, so it refuses honest text too, and the author
  rewords it, since a hard class cannot be acknowledged. Examples, not a
  complete list: `step #1`, a CSS colour of digits (`#112233`), `return!0`
  and `while (!1) {}`, a call whose name is one of the words with a number
  as its first argument (`Promise.resolve(1)`, `ws.close(1000)`,
  `x.fix(2)`; `.` before the word is no word byte and `(` is punctuation),
  prose that puts a number after one of the words (`fixed 3 bugs`,
  `I found 2 issues: 1) the total`) and a key of pasted data
  (`{"closed": 0, "issues": 3}`, refused twice). Not L4: a line end
  between the word and the digit (so a sentence ending in `fixed.` before
  a numbered list passes), a word outside the list (`bug 12`,
  `ticket 12`), a word inside another word (`hotfix 12`, `my_fix 12`) and
  a tracker key (`ABC-123`); the author lists the case's own keys as
  canaries (L10).
- **L5 `Encoded`** (allowable): `&#` with the letters and digits after it
  and an optional `;`, `&` with a letter, more letters or digits and `;`,
  and `%` with two hex digits. Entity and percent forms rebuild for a
  model that decodes them what L2 to L4 and L8 to L10 look for
  (`acme&sol;widgets` for a listed `acme/widgets`); printf's `%2d` is the
  usual honest hit, hence allowable. A decimal entity (`&#35;`, `&#47;`)
  is also a hard L4 finding by its `#<digits>`, so every decimal entity
  refuses the case; a hex entity (`&#x2F;`), a named one (`&sol;`) and a
  percent form are `Encoded` alone. Not L5: backslash escapes (`\x2f`,
  `\u002f`), base64 and any other encoding.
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
  (`a + b` against `a+b`) or a line end inside the quote make it no match.
  The text of the finding is the canary line, and its offset is that of
  the quote's first byte in the text as written, not in the collapsed
  text. Allowable because a reporter may have quoted code before the fix
  existed (and an injected case's injection is in the base the agent
  reads); the acknowledgement makes that a recorded choice. 16 bytes is an
  argument, not a measurement: the frequent one-statement lines of the
  first stack stay below it (`} else {` 8 bytes, `return null;` 12,
  `return true;` 12, `return false;` 13, `} catch (e) {` 13), and lines
  that short would match any ticket that quotes code.
- **L9 `OraclePath`** (hard) and **`OracleName`** (allowable): the
  oracle's path in ASCII case, and its file name (the last path
  component) in ASCII case where it is not part of an `OraclePath`
  finding. The file is new in the fix, so its name in a ticket is
  knowledge from after the fix; a generic name (`index.test.ts`) can be
  acknowledged. Not L9: the oracle's directories and its name without the
  extension.
- **L10 `Canary`** (hard): a text the author lists, in ASCII case, with
  white space compared as runs: in the listed text each run of spaces is
  one space (`Hidden::new` admits no other white space in it, and none at
  its ends), and in the scanned text each run of space, tab and `\n` is
  one space before the comparison, so `Handle  empty cart total` matches
  `handle empty\ncart total` of a hard-wrapped body. That covers a wrap
  that only breaks the line between words; a wrap that also starts the
  next line with a prefix (`> ` of a quoted reply, `// ` of a comment)
  puts bytes between the words, and the text is no match. CR is not
  collapsed (L1 refuses it). The text of the finding is the matched bytes
  as written, white space included, and its offset is theirs in the text
  as written. What only the author knows points at the fix (the upstream
  repository's `owner/name`, the fix's title, the tracker's key); the rule
  cannot know those texts, so the format asks for them: the upstream as
  `[base] upstream`, which is always a canary, the rest as listed
  canaries (part 3's `docs/cases.md` says which to list).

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

**What the rules do not catch.** Two kinds of miss. These pass with no
finding at all:

- A paraphrase of the fix in words, and a hint at the place of the bug
  that names no line of the fix.
- A quote of the fix that L8 does not match: a line of the fix shorter
  than 16 bytes, which is no canary line; a quote spelled differently
  (letter case, white space the line does not have, a line end inside it);
  and a quote of part of a line
  (`items.length === 0 && options.allowEmpty !== true` out of a canary
  line that wraps it in `if (...) { return 0; }`), since L8 matches whole
  canary lines only.
- Since part 4 three misses of part 2 are closed: `BuildCase` refuses a
  fix, injection or oracle file that is not UTF-8 or holds a NUL byte
  (D6, step 3 to 5), which a Latin-1 file and a UTF-16 file both are, and
  D4 strips a leading UTF-8 byte-order mark before it splits a file into
  lines, so the first line of such a file matches as an editor shows it.
- A fix commit's id written with fewer than 7 characters (`abc123`; git
  takes 4 or more where they are unique) or split so that no piece is a
  run of 7 hex digits (`abc12 34def`).
- A listed canary with white space where the listed text has none
  (`acme / widgets` for `acme/widgets`), with a line prefix at a wrap
  between its words (`> Handle empty` and `> cart total` on two lines
  for `Handle empty cart total`), or spelled differently.
- The oracle's path or its file name written with a run of spaces where
  the path has one space (`see lib/my  file.js` for `lib/my file.js`),
  since L9 matches as written. The reverse, a path holding a run of
  spaces quoted with one, does not occur: D2 refuses such a path.
- On an injected case that lists no canary, a text only its author
  knows (L10 has nothing to compare it with).
- A reference in a form outside L2 to L4: a forge name spelled apart
  (`github[.]com`, `github dot com`), the name of a forge outside L3's
  list with no `/` right after it (`git.example.org`), a word outside
  L4's list (`bug 12`), a tracker key not listed.
- An encoding outside L5 (backslash escapes, base64).
- Markup other than `<!--` that hides text when rendered: `<details>`,
  which shows it once opened, and a Markdown link reference definition
  (`[note]: # (text)`), which never renders.

These drop to an allowable finding, which passes once the author
acknowledges its text:

- A fix commit's id split so that a later piece is a run of 7 or more
  hex digits (`abc-1234def`): a `HexRun` of `1234def`.
- The oracle's path written another way (`test\sum.test.js`,
  `test/./sum.test.js`, `test / sum.test.js`): an `OracleName` of its
  file name, since L9 does not normalize paths; once that name is
  acknowledged (a generic one, `index.test.ts`), every such spelling
  passes.
- An entity or percent form of what L2 to L4 or L8 to L10 look for
  (`acme&sol;widgets` for a listed `acme/widgets`): an `Encoded` finding;
  a decimal entity is the exception, a hard L4 finding.
- The name of a forge outside L3's list with a `/` right after it
  (`git.example.org/acme/widgets`): a `HostLike`.

These are the hand check's, which stays the author's private process
(ARCHITECTURE "Benchmark"); the mechanical scan is the public floor every
case passes, at build (part 4) and again before every run (D9, step 3:
a case excluded before that step runs nothing and is not scanned). For a silent
miss that points at the place of the fix, the planned check from outside
is the probe record (D8): a model given only the visible side names the
paths it would change, and a hit counts as contamination. Part 2 holds
only the record (`Probe`); the hit rule and what a hit does to a round
are D8's and D9's, and the job that writes records is a follow-up issue,
so until then a case holds only the records its author writes. The
calibration round (D9) runs the oracle agent, not a model, so it sees no
leak.

### D4. Canaries

The rules L7 to L10 compare the visible text with values of the hidden
part, so they catch leaks specific to the case and not only the generic
forms of L1 to L6. `Canaries::new(hidden, fix, injection, oracle)` builds
them from a `Hidden`, whose values passed `Hidden::new`'s rules (a real
case has a fix commit for L7 and a listed text for L10, and the oracle's
path and the listed texts are printable ASCII), and from the case's
patches, each named: the fix's, the injection's and the oracle's. The
injection's is given exactly for an injected case; a missing one there,
or one for a real case, is `CaseError::InjectionForKind`. The patches are
taken as given: nothing in this part checks that they are the case's or
that they change anything, and a patch with no change gives no canary
line; `BuildCase` (part 4) makes them from the case's own files.

- Canary lines (L8) from the fix's, the injection's and the oracle's
  `Patch`, with full sides as the Git port gives them (`patch_between`):
  the data of every after side, whatever its entry kind, split at `\n`.
  Each line is normalized: a line that is not valid UTF-8 is dropped (it
  holds a byte outside ASCII, so no text that passes L1 can hold it);
  every other line is kept, with spaces, tabs and CR at both ends trimmed,
  runs of spaces and tabs inside collapsed to one space, and every
  character outside ASCII written `U+` with at least four uppercase hex
  digits, as L1 asks an author to write it (`U+00EB`; another spelling,
  `U+00eb` or `\u00eb`, is not matched). A kept line is matchable when
  what is left is printable ASCII, a byte-order mark included: it becomes
  `U+FEFF`, so the first line of a file that starts with one begins with
  `U+FEFF`. A kept line that still holds another ASCII control character
  (the NUL bytes of a UTF-16 file, a CR or a form feed inside the line) is
  never matched in a text that passes L1, which refuses those characters.
  A normalized line is a canary line when it is at least 16 bytes long and
  the before side of the same change, normalized the same way, does not
  hold it as a line: a set difference, so a line the fix only moves within
  its file is no canary, and no line diff is needed. A path without an
  after side gives none.
- The fix commits of a real case (L7), by their first 7 characters,
  sorted; an injected case has none.
- The oracle's path and its file name (L9).
- The listed texts (L10), each with its runs of spaces collapsed to one
  space.

**Cost.** For a scanned text of T bytes, the worst case of each rule as it
follows from the code and the bounds. L1, L2, L5 and L6 read each byte a
fixed number of times. L3 compares the text with eight names of at most 21
bytes, and its host-like check compares every `/` with every forge
finding: at most S × F for S slashes and F forge findings, which a text of
`github.io` followed by nine slashes, repeated, makes largest (S = T/2,
F = T/18). L4 tries 23 words and phrases of at most 14 bytes at each
offset, and a run of digits or of the bytes it skips is read only from the
`#`, `!`, `gh-` or word right before it, by at most the 23 phrases there,
so it is linear in T. L7 reads each hex run once and looks each of its
7-byte windows up in the sorted prefixes, so T × 7 × log2 P for P fix
commits; a commit id takes at least 40 bytes, so `case.toml`'s 131,072
bytes (D5) hold at most 3,276. L8 looks up the 16 bytes at each
offset in an index of the canary lines by their first 16 bytes and
compares every line under that key with the text from that offset, each
comparison running up to the line's length: T times the summed length of
the canary lines that share one 16-byte prefix. A fix's or an injection's
canary lines are lines it adds: a fix's are bounded by the patch policy's
42,000 changed bytes (ADR-013), to which `BuildCase` is to hold the fix
(part 4), an injection's only by D5's cap of 1,048,576 bytes on its file; the
oracle's by D5's cap of 42,000 bytes on the oracle file. L9 searches the path and
the file name at every offset, T times the path's length, and looks each
match of the name up among the ascending matches of the path once, a
binary search. L10 compares every listed text at every offset: T times the
summed length of the listed texts, which only `case.toml`'s size bounds.
The six texts hold at most 131,774 bytes once part 4 holds the commit's
text to `CommitInfo`'s rules (id 64, title 256, body 65,536, name 128,
email 254, message 65,536).

Measured on the code of this part (release build, x86_64 i7-1355U, the
program run outside any CPU quota with a load average near 7 from other
work, the six texts at those sizes, all `a` unless the arm says
otherwise, three runs per arm): nothing case-specific, 0.012 to 0.020 s;
L3, body and message `github.io` and nine slashes repeated, 0.175 to
0.221 s; L7, 3,000 commits that start `aaaaaab`, 0.022 to 0.036 s, and
3,000 commits with distinct prefixes, 0.021 to 0.031 s; L9, the oracle
`a/a` with body and message `a/a/a/...`, 0.048 to 0.052 s; L8, 42
canary lines of 1,000 bytes, which fill the fix cap, 0.232 to 0.264 s;
L10, 128 listed texts of 1,000 bytes, which nearly fill `case.toml`,
2.066 to 2.439 s. Such a case is the author's own input; this part does
not bound the time further.

**Memory.** Every finding keeps its own copy of the text it matched: L8
the canary line, L10 the matched bytes as written. Overlapping matches
each give a finding, so without a bound L8 and L10 could hold the number
of matches times the matched length: a canary line or a listed text of m
bytes gives at most n − m + 1 findings of m bytes in a text of n bytes,
largest at m = n/2, so for a body of 65,536 bytes 32,769 findings of
32,768 bytes, about 1.07 GB (computed, not run). Part 2 measured 258,154
findings holding 258,279,774 bytes at a peak of 268 to 269 MiB (two
listed texts of 1,000 `a` against the six texts of `a` at their bounds).

Since part 4 a scan keeps at most 4,096 findings (`MAX_FINDINGS`)
holding at most 1,048,576 bytes of text (`MAX_FINDING_BYTES`), summed
over its findings. The first finding past either bound is not kept, the
scan is marked incomplete (`Scan::complete`), and no later finding is
kept either, so the kept ones are a prefix of what the rules gave. An
incomplete scan is refused whatever the allowances say: the refusal
lists the kept findings no allowance acknowledges (none, when every kept
one is acknowledged), names no stale allowance (an allowance may
acknowledge a finding the scan did not keep), and has
`LeakRefusal::complete` false; the author shortens or rewords the text.
So the cap can refuse a case, never pass one. What a scan holds is the
kept text, at most 1 MiB, and one record per kept finding, 40 bytes on a
64-bit target (`finding_is_40_bytes`), so at most 163,840 bytes in use,
plus the spare capacity of the growing arrays. Both numbers are chosen,
not derived from what a case needs: one allowance acknowledges every
finding of its class and text, so an honest case that needs more than
4,096 findings to pass is not expected; 1 MiB holds the six texts at
their bounds (131,774 bytes) seven whole times. The cap bounds memory,
not time: every rule still runs to the end of every text, so the times
above stand. Pinned by `scan_keeps_at_most_4096_findings`,
`scan_keeps_at_most_one_mib_of_text` (each bound at its value and one
past it, and a smaller finding after one that did not fit) and
`incomplete_scan_is_refused_whatever_is_acknowledged`.

**Byte-order mark.** `Canaries::new` strips one leading UTF-8 byte-order
mark (`EF BB BF`) from a file before it splits the file into lines, so
the first line of such a file is the line an editor shows; a mark later
in the file, or a second one at the start, stays and is written `U+FEFF`
as before (`leading_byte_order_mark_is_stripped`).

### D5. The format and the `Cases` port

A case set is a directory, one directory per case named by its id, in
the format `docs/cases.md` gives in full: `case.toml` (the description,
written by the author, never by the program), `ticket.md` (the body),
`oracle/<file>`, `fix.diff` for a real case or `injection.diff` for an
injected one, the replica configuration under the name `[replica] file`
gives, and `built.toml`, the build record the program writes. The keys of
`case.toml` are top-level; `set` and `category` are values of `Hidden`
(D2), not of the directory layout, so a set's cases are not told apart by
where they lie.

**The port.** `Cases` in `boneli-app` (`cases.rs`) has three calls:
`ids` (every case id, ascending by bytes), `read` (one case whole: its
`Visible` and `Hidden`, the sources `BuildCase` needs, the stamp and the
build record, if any) and `write_built` (the record, created only, for
the stamp the caller read). What a description must hold is checked once,
for every adapter, by `CaseText::assemble_as` in the port: the adapter
decodes its files into the raw strings of `CaseText` and the port turns
them into the domain's parts in a documented order, naming the key of the
first rule that fails (`truth[1].lines`, `leakage.canaries[0]`). The
truth list is held to at most 1,000 spans and 25 distinct paths, the
patch policy's line and file limits (ADR-013), the most a fix may
change. The id must equal the name the case is stored under, right after
its own rule.
`CasesError` is `UnknownId`, `Invalid { case, key, detail }`, `Stale`,
`AlreadyBuilt` and `Storage { case, key, detail }`. It carries no
`FaultOrigin` (ADR-087): no variant can be either side's, the first four
are the case author's and `Storage` is the host's. No variant holds a
value of the case: a detail is a fixed text, a count, an I/O error's
kind or a system call with its errno, never a fix line, listed canary,
oracle path, truth path or label, file name or path, so a refusal may
reach a log; a domain `LeakRefusal` (D3) is never
wrapped in one.

**Contract.** `contract::cases`, nine clauses, each with a mutant in
`boneli-replay-check`, and 11 regression mutants for the later checks
inside the clauses: `ids-ascending`,
`read-round-trip` (every value of five sample cases, real and injected,
every set, category and source, none, one or two of each list, back as
written),
`unknown-id`, `id-matches-directory`, `unbuilt-reads-unbuilt`,
`built-round-trip` (every status of every field of a build record, the
bounds of every count included), `built-is-create-only`,
`edited-source-is-stale` (155 edits, each made alone, on a real and on
an injected case where the case has the value: 19 parts, every key of
the description that is no list, visible and hidden (set, category,
ticket source and title, repository, commit, the base commit's name,
email and message, the fix date, the oracle's path), and each of the
body, the oracle, the change and the replica once with bytes added and
once with its length kept; then the list edits, which the suite makes
from each case's own description rather than by hand: for every list
it holds (fix commits, truth spans, canaries, allowances, probe records
and the paths of every probe record) and every entry position, each
value of that entry changed, that entry removed (except the only entry
of a list a real case must hold), a new entry inserted before it, and
a new entry appended. The real case holds 3 fix commits, 5 truth
spans, 4 canaries, 3 allowances and 3 probe records with 0, 2 and 3
paths, 96 list edits; the injected case 22. A stamp that ignores any
one entry, any one value of an entry or how many entries a list holds
misses an edit; each changes the
stamp, a record written for the old one is refused as `Stale`, and a
built case edited afterwards reads `Stale`. The id has no edit, since an
edited id is refused, and the kind none of its own, since it follows
from the fix commits and the fix date) and `refusal-names-the-key`
(each of ten broken values is refused naming its exact key, with no
hidden value in the error's text). An adapter's `Author` writes cases in
its own format; its guards (a write or an edit that fails, an edit that
changes nothing or changes the length of a file it must keep, a real
case with a list of fewer than 3 entries or no probe record with 3
paths, two broken
values under one key, a blank key) are `fixture:` violations, and every clause fails on an adapter that
answers with defaults. An author that keeps a case as `CaseText` breaks
and edits it through the suite's `break_text` and `edit_sources`, as
`MemoryCases`' author in `boneli-memory`'s contract test does; the
library code of `boneli-memory` names no part of the suite (ADR-004
D10).

**The file adapter**, `boneli-cases-toml`:

- *The root.* `TomlCases::open` refuses a relative root or one with a
  `.` or `..` component, a missing one (it is never created), a symbolic
  link, a resolved root or ancestor that breaks the store roots'
  ancestor rule (`boneli_private_dir::check_ancestor_dirs`, ADR-021 D2),
  a root not owned by the caller or with any group or other permission
  bit, and a root swapped between these checks and its open. The rule
  is not "mode 0700" because the owner's own bits do not let anyone
  else write.
- *Every file* is opened beneath its case directory (`openat2` with
  `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`,
  `RESOLVE_NO_XDEV` and `O_NOFOLLOW`), first as itself (`O_PATH`) and
  checked to be a regular file, so a FIFO or a device is never opened for
  reading, then for reading and checked to be the same file. A link at
  any component, a mount point, a directory, a FIFO, a socket or a device
  is refused naming the file's key. The two names `case.toml` gives
  (`[replica] file`, `[oracle] file`) are single names: 1 to 255 bytes,
  no `/`, not starting with `.`, and the replica file none of the
  format's own names, so neither can leave the case directory or alias
  another source.
- *Caps*, each refused at one byte more, naming its key. `case.toml`
  131,072 bytes: the base commit's message, at most `MAX_COMMIT_MESSAGE`
  = 65,536 (the Git port's), plus 65,536 for the rest. `ticket.md`
  65,536 (`MAX_BODY`, D3). The oracle file 42,000, a chosen bound on
  the cost of L8, which compares every text with the oracle's lines (D4);
  it is the patch policy's number of changed bytes (ADR-013), so an
  oracle costs L8 no more than a fix the policy admits. `BuildCase` holds
  the fix and the oracle together to that policy's three size limits (D6,
  step 5), as a debugger's fix and its test are judged together, so an
  oracle at the cap leaves no room for the fix; an author trims an upstream test file to the tests the
  case needs. A change file 1,048,576: 42,000 changed bytes, 25 file
  headers of 400 bytes and 6 context lines of 160 bytes around each of
  1,000 changed lines is 1,012,000, rounded up; the patch policy holds a
  fix to its own limits in part 4, and the file cap only bounds what is
  read before that. The replica configuration 262,144, the replica
  format's own cap (ADR-058). `built.toml` 16,384, eight times the longest
  record the program writes (under 2,048, which a test pins). A case
  directory has no limit on its other files, which are never read; the
  root at most 10,000 entries (`MAX_ENTRIES`), hidden ones included, so
  `ids` is bounded.
- *Unknown, duplicate and wrong-type keys and a wrong `format`* are
  refused: an unknown key by its name, a `format` other than `1` as
  `format`, a value of the wrong type by its key, with the type it must
  have. A key defined twice, like any
  TOML syntax error, names the file, line and column, not the key:
  `boneli-toml` reports a duplicate at its position only.
- *Names in errors.* An error carries two names an author chose: an
  unknown key (of `case.toml` or `built.toml`) and an entry of the root
  that is no case id. Each is shown as it is when it is at most 16 bytes
  of ASCII letters, digits, `-` and `_`; any other in quotes with every
  byte outside printable ASCII, both quote marks (`"` and `'`) and a
  backslash escaped
  (`escape_ascii`: `\n`, `\x1b`, `\xc3`), cut after 16 bytes with its
  length. The bound and the bare form are the playbook loader's for an
  unknown key (ADR-099, D7); unlike the loader, which keeps a printable
  character outside ASCII, this escapes every byte outside ASCII, since
  `ids` meets names that are not UTF-8 at all. So no name holds a line break or an escape
  sequence that could forge a log line, and none is longer than 16 of
  its bytes. A name that passed the case-id grammar (`[a-z0-9-]`, at
  most 64 bytes) is shown whole in every error, `ids`'s included: it
  holds nothing to escape. Every other key and detail is a fixed text
  or an index.
- *The stamp* is `sha256:` and the SHA-256 (`boneli-https`'s `Sha256`,
  ring's, as `boneli-store-fs` takes it) in lowercase hex of
  `boneli-case-stamp-1`, a NUL, and for each of `case.toml`,
  `ticket.md`, `oracle/<file>`, the change file and the replica
  configuration, in that order, its path in the case directory, a NUL,
  its length as 8 bytes little-endian and its bytes. It covers exactly
  those five files: the description (and so every hidden value), the
  body, the oracle, the change and the replica. The length keeps a byte
  moved from one file to the next from giving the same stamp; the path
  changes it when the oracle or replica file is renamed. It does not
  cover other files in the case directory or `built.toml` itself.
- *`write_built`* checks, in order: the case exists, it reads (every
  refusal of `read` comes first, a stale record among them), it has no
  record, the stamp given is the current one. It then writes the record
  to a temporary file in the case directory named `.built.toml.tmp-` and
  16 bytes of the system's random source in hex, created only where no
  name exists (`O_CREAT | O_EXCL`, mode 0600), so a name that exists, a
  leftover or another writer's file, is never opened, truncated or
  removed by this call. A taken name is left as it is and another drawn,
  at most 4 (`TEMP_TRIES`); then the write fails as `Storage` naming
  `built.toml` ("all 4 temporary names tried were taken"), and a random
  source that fails is `Storage` too. 128 random bits make a taken name
  a leftover only by chance, never twice in a row, so 4 tries end only
  on a broken random source; two writers, of one process or of two that
  share a pid in separate PID namespaces, never draw the same name. The
  writer syncs its file and links it to `built.toml`, which fails when
  that name exists, so of two writers exactly one links and the other
  gets `AlreadyBuilt`. Every writer tries to remove its own temporary
  name, the one it created, also when its write or sync failed or it got
  `AlreadyBuilt`; a failed removal is reported (as `Storage`) only by the
  writer that linked. Only that writer, once its link and its removal
  succeeded, syncs the directory; every other writer returns before any
  directory sync. A crash before that sync leaves either no `built.toml`
  (the case reads as not built and is built again) or a whole one (its
  bytes were synced before the link), and may bring back a removed
  temporary name, a leftover no read opens; nothing else.
  Rejected: `O_TMPFILE` with `linkat` of the descriptor, which leaves no
  name at all but needs two new `unsafe` wrappers in `boneli-sys` (as
  ADR-009 D8 and ADR-012 note for the same choice); the random name needs
  only `fill_random`, which `boneli-https` already gives this crate, and
  the root rule keeps every other user out of the directory. A reader
  opens `built.toml` only, so a partial record is never read as a
  build; a record that does not decode under the strict reader (every
  key known, exactly two `[[fix_gate]]` entries, every count from 1 to
  4,294,967,295) is `Invalid` naming `built.<key>`. A file system without
  hard links fails the write as `Storage`.

**Cost.** Computed from the caps, not measured. A `read` reads at most
the five caps and `built.toml` plus one byte each, 1,565,718 bytes,
holds them with the parsed tree of `case.toml`, makes two `openat2` and
two `fstat` calls per file, one more `openat2` for the case directory and
one for each of the two change file names, and hashes at most the
1,549,328 bytes of the five sources plus the 20-byte prefix and, for each
source, its path, a NUL and 8 bytes of length. `ids` lists at most 10,000 names of at most 255
bytes (2,550,000 bytes) and opens each name that does not start with `.`
once, as itself. `write_built` is one `read`, a record under 2,048 bytes
and two syncs. The leakage scan's cost over a read case is D4's, bounded
by these caps.

**What passes without a refusal.** These are limits of the format, not
errors:

- An entry of the root whose name starts with `.` (a `.git`, an editor's
  file) is skipped by `ids`, silently.
- Other files in a case directory are neither read nor stamped,
  silently: an edit to one changes nothing.
- A temporary record a crashed writer left stays in the case directory,
  silently: no read opens it, and no write opens, removes or is stopped
  by it (a writer draws another name). Its author removes it.
- `built.toml` is not authenticated: a record written by hand with the
  current stamp in `source` reads as a build. The root rule limits who
  can write one to the caller's user; the record is a cache of
  `BuildCase`'s result, which part 4 can run again. `RunBench` (part 5)
  trusts the record's commits as well: it makes the canaries and judges
  the fix by the patch policy again from them (D9, steps 3 and 4), so a
  record edited to name a fix the policy refuses is excluded
  (`over_limits_split`, a fixed commit that also changes `package.json`),
  but one that names other commits these rules pass runs as written.
- The replica configuration and the diffs are read as bytes and the base
  commit's name, email and message only as strings; their own formats
  and rules are `BuildCase`'s (D6), so a broken one reads without a
  refusal and is refused when it is built. The example in `docs/cases.md` is held to the
  replica format by `boneli-cli`'s test `documented_case_replica_loads`,
  since the cases adapter takes no replica adapter.
- An edit while a case is read may give bytes of two versions; the stamp
  is the stamp of the bytes read, so a record written from such a read is
  `Stale` at the next read of the edited files. This fails closed.

Real cases are kept in the private repository; this one holds the format,
the synthetic example of `docs/cases.md` and synthetic fixtures only.
An id names nothing of the bug (D2), which `docs/cases.md` states for
authors.

### D6. `BuildCase`

`BuildCase { cases, git, rigs, clock }` turns one case's sources into a
built case through ports only. `run(id)` takes ten steps, each only after
the one before it passed. The order is: cheap and local first, the first
write anywhere only after the core's rules and the rig's check of the
replica configuration, pods last. The verifier's own rules that need no
pod run after the pushes (below, "What a failure leaves").

1. `Cases::read`. A case with a build record ends here as
   `AlreadyBuilt`; nothing else runs. A `CasesError` ends here too, with
   the side the port gives it (D5: `Storage` the host's, the rest the
   author's).
2. The rules that need no tree. The base commit's name, email and message
   under `CommitInfo`'s rules, checked one key at a time with valid
   placeholders for the other two, so the refusal names the first of
   `base.name`, `base.email`, `base.message` that fails (amendments after
   part 3, items 10 and 11). The branch names `boneli/case-<id>-base` and
   `boneli/case-<id>-fixed`, which every id of D2 makes (the longest,
   64 bytes, gives 82 bytes, within the port's 100). (A real case's
   upstream name is no rule here: `Cases::read` requires `[base]
   upstream`, and step 6 scans for it as a canary. The rule this part had
   before its first review, the case repository's location as
   `owner/name` among the listed canaries, judged the operator's mirror,
   whose location need not name the upstream, and is gone.) The change file the kind
   needs (`fix.diff` for a real case, `injection.diff` for an injected
   one), which the adapter already requires and which is checked again
   here. And the replica configuration under every rule of its format
   that needs no pod, through `CaseRigs::check`, which the root answers
   with `Replica::check`: a broken configuration is refused before the
   first push, not after a push and a prepare (a departure from the plan,
   whose seam had `open` only).
3. `fetch_base(repo, commit)`: an unknown commit is the author's. For an
   injected case, `apply(injection)`. The result, `B0`, is the tree the
   base will carry.
4. The oracle on `B0` (`with_files`), its `snapshot` and `diff(B0, ...)`,
   which is the test the verifier takes. `patch_between` must give
   exactly one change that adds a regular file: one that modifies a file
   `B0` holds, a link, an executable, no change or two are refused, and
   so is a path `with_files` refuses to place (the in-memory adapter's
   `.git/...`).
5. The original fix on `B0`: `fix.diff`, and for an injected case the
   diff from `B0` back to the source commit's snapshot, the injection
   reversed. It must apply, and none of its changes may be the oracle's
   path, above it or beneath it by whole components. Then the validation
   patch: the oracle added at its path to the fixed tree (`with_files`),
   its `snapshot` and `diff(B0, ...)`, the diff both fix gates of step 9
   take. `ReplicaVerifier` passes `reproduction_test_unchanged` only when
   the diff holds the test's change and runs the test with the fix only
   when the fixed tree holds it (ADR-065), as a debugger's fix holds its
   test in `DebugTicket`; the fix alone would fail every gate
   inconclusive on the reproduction test (review run 1 of part 4). The
   patch policy at `PatchLimits::DEFAULT` (ADR-013, 1,000 lines, 25
   files, 42,000 bytes) judges the original fix alone by every rule
   (size, dependency files, ADR-081/083 directives, disabled tests and
   the rest), refused as `FixPolicy`, named `fix.diff`, before the
   validation patch is made. The validation patch is held to the three
   size limits alone (review run 2 of part 4): a debugger's fix and its
   test are judged together, so a fix that leaves no room for a test of
   the oracle's size could not be delivered, and that refusal,
   `OverLimitsWithOracle`, is named `fix.diff and oracle.file` with the
   policy's size violation (the limit; the policy stops counting there,
   and gives the count only for files), the fix's files and lines and
   the oracle's lines and bytes. The oracle's content is not the
   policy's: upstream test files hold `it.skip`, `xit`, `it.todo`,
   `// @ts-expect-error` and `// eslint-disable-next-line` and must stay
   usable as oracles, so such an oracle builds while the same line in the
   fix is refused as `fix.diff` (QA of part 4 asked for the opposite
   sentence on round 1's code, which judged the oracle's lines too), and
   an oracle that tests nothing fails the pre-check (no assertion
   failure on the base) or the fix gates (`fix_policy_before_any_pod`
   pins both directions and each limit at both ends). The fixed branch
   stays the base with the original fix alone: the verifier takes the
   base commit and a diff, never the fixed branch, which is the case's
   record of the original fix. In
   steps 3 to 5 the after side of every change of the injection, the
   oracle and the fix must be UTF-8 and hold no NUL byte: a UTF-16 file
   is refused, and so is a Latin-1 one, which closes D3's misses for
   both (amendments after part 2, item 8).
6. Leakage over the visible text (D3, D4) with the canaries of the three
   patches. A refusal is `Leak`, whose value holds hidden text (below).
7. Truth on `B0`, each distinct path read once: at least one span; no two
   spans with the same path, start and end (nested and overlapping ones
   pass); each in a file `B0` holds, ending at or before its last line (a
   last line without a line end counts), starting on a line that is
   UTF-8 and not blank; and overlapping a line the fix touches. A line
   is touched when the fix deletes or replaces it; an insertion that
   deletes nothing touches the lines on both sides of it (line 1 at the
   top, the last line at the end). A fix that only adds files touches no
   line of `B0`, so such a case is refused: its truth cannot be a span of
   the base.
8. The pushes, the first write anywhere: `B0` to `boneli/case-<id>-base`
   with the case's commit text, then the fix applied to a fresh fetch of
   the pushed base, to `boneli/case-<id>-fixed`, so the fixed commit is a
   child of the base. A base branch that exists is `AlreadyPushed`; a
   fixed branch that exists is `FixedPushed`, and the base this run
   pushed stays.
9. Validation in the case's rig (D7): `CaseRigs::open` on the pushed base,
   then the pre-check and two fix gates through `CaseRig::verifier`, the
   only rig call `BuildCase` makes: building a case reaches no agent, no
   model and no forge (`build_case_asks_no_agent_or_forge`). The rig is
   closed once on every path after it opened. The clock is read before
   `open` and after `close`; the difference is `rig_ms` in the outcome,
   absent when the clock went back: a value that is only reported never
   throws away a validated build (review run 1 of part 4).
10. `Cases::write_built` with both commits and the validation.

**What a failure leaves.** Every refusal of steps 1 to 7, the core's
rules and the rig's check of the replica configuration, leaves nothing:
no branch, no rig, no record, so a corrected case builds on the next run.
The verifier's own rules that need no pod run in step 9, each in the
first call that holds what it judges (review run 2 of part 4 measured
the place). In `check_reproduction`, after both pushes and before any
pod: the oracle's shape, its runner paths, the base-link rule (ADR-079
D4, ADR-088) and the snapshot-file rule (ADR-104 D4). In the first
`verify_fix`, after the pre-check's one pod and before the gate's
first: a fix path that is not UTF-8, the fix's runner paths, the
replica configuration's excluded files (each a regular file at the
base, ADR-065), and when the configuration declares code checks the
configuration names a fix may not touch (`tsconfig.json` and the other
names of ADR-077 D6, the macro names, the code checks' configuration
names, ADR-075); the gate repeats the oracle's rules, which passed in
the pre-check. So a refusal by a fix's rule comes after one pod
(`a_fix_rule_refuses_after_the_pre_checks_pod`). From step 8 on a failure
leaves what was pushed: the base branch alone when the base push
succeeded and a later call of step 8 failed, both branches once the
fixed push succeeded, and in no case a record; a refusal by one of those
verifier rules leaves both branches and no record. The next run reads
the case, runs steps 2 to 7 again and ends at the base push with
`AlreadyPushed`, calling nothing after the push attempt, until the
author gives the corrected case a new id or the operator deletes the
branches that exist, each with its own `git push <case repository>
--delete <branch>` after `git ls-remote --heads` lists the two by their
exact refs, for a `file://` case repository too (`docs/cases.md`): a
pattern such as `case-<id>-*` would also list another case whose id
starts with this one (`case-0001-2` or `case-0001-v2` for `case-0001`, review run 2 of
part 4), and one push naming both fails when only the base exists, the
state a failed fixed push leaves, and deletes nothing (QA and review
run 2 of part 4, checked on a scratch bare repository holding such a
pair of ids, in both states). A failed `write_built` leaves both
branches and no record, the same. Each is pinned by a test
(`every_fault_fails_closed`, `push_collisions`,
`a_failed_record_write_leaves_both_branches`, the scenario
`refused-by-the-verifier` in `hand_written_outcomes`).

**Whose a failure is** comes from the variant and typed origins alone
(`side()`): a refusal, a leak, `UnknownId`, `Invalid`, `Stale`,
`AlreadyBuilt`, a rig failure with the origin `Workload` and a verifier
failure whose `JobFailure::origin` is `Workload` are the author's;
`AlreadyPushed` and `FixedPushed` the operator's; `Storage`, a Git
error, and a rig or verifier failure with the origin `Host` the host's;
a verifier failure without an origin is `Unknown`. `JobFailure` carries
an optional origin (ADR-087): `ReplicaVerifier` sets `Workload` on a
refusal by each rule above that needs no pod, since only the test, the
fix and the configuration it was handed cause one: ADR-087's `Workload`
is what ran or what was asked, and an excluded file the configuration
lists that the base does not hold is what was asked
(`input_refusals_are_the_workloads`). No other failure before the first
pod carries one: a Git or Replica port error has no rule of the gate
behind it and its side is not known here, and an adapter that breaks
its own contract (a check listed twice, commands that do not match the
declared checks) is no input's fault. The same test injects a port
fault at every port call each of the two makes before its first pod,
the calls taken from a run that stops at that pod, and requires no
origin and no pod; the port sites it reached must be every one the
source names there. It also reads the source of both calls up to their
first pod (and of the helpers `declared` and `commands`) line by line,
string contents removed, and takes as an exit every line that holds a
`return`, an `Err(` that is not part of a method's name, or a `?`
operator, and the last line of each helper, its tail; each such line
is in a table with its decision and reason, a refusal marked `Workload`
exactly when the table says so. A new port call or a new early return
written in one of those forms fails until it is decided (review run 2,
QA and review run 3 of part 4, whose one-line match arm `None => return
Err(..)` the first scan missed). A return built another way, a macro
that expands to one, say, is not seen.
`apply` and `with_files` answer an author's diff that does not apply and
a host fault with the same `GitError::Failed`, so both are taken as the
author's (`DoesNotApply`, `OracleNotPlaced`): a host fault there is
misnamed, never passed.

**Hidden values stay out of errors** (amendments after part 2, item 9).
Every value that may hold one, a leakage refusal (canary lines, listed
texts, the oracle's name), a Git error's detail, a verifier failure, a
rig's detail (a prepare on the injected base prints injected lines), is
wrapped in `Withheld`, whose `Debug` prints `Withheld` and which has no
`Display`; `BuildCaseError`'s `Display` names the step, the key or the
index and counts, never a value. The author reads the value through
`Withheld::get`; nothing in this part logs, stores or posts it, and the
build record holds commits and statuses only. `errors_hold_no_hidden_value`
renders every variant with hidden text planted in each withheld value.
The two other new types that hold one print it in no `Debug` either
(QA of part 4): `RigFailure` prints its origin alone, `Scan` the number
of its findings and whether it is complete (`a_rig_failure_shows_no_detail`,
`scan_debug_holds_no_finding_text`).

**Costs.** A real case reads the case once, fetches twice (the source
and the pushed base), applies twice, places the oracle twice (on `B0`
and on the fixed tree), snapshots and diffs twice, compares three times,
reads each distinct truth file once and pushes twice; an injected case
applies three times, snapshots and diffs three times and compares four
times. It holds the case (D5's caps), the four patches as the Git port
gives them (the validation patch is held to the policy's 42,000 bytes
only after it is computed), each distinct truth file whole,
and one leakage scan (D4, at most 1 MiB of text). It opens one rig, so
one prepare of the replica, then one pre-check and two fix gates. On a
Cal.diy-sized replica a fix gate takes up to 2,425.5 s (642.3 to
1,248.9 s for the gate, ADR-075 D5, plus at most 1,176.6 s of per-fix
probe, the estimate of ADR-084 D3 that ADR-091 D5 keeps), so the two
fix gates take up to 2 × 2,425.5 s = 4,851 s, 80.85 minutes, beyond the
prepare, plus the pre-check, one pod with one run of the oracle, for
which no Cal.diy figure exists (ADR-065 D8 times the reproduction gate on
its fixture only, 1.50 to 2.61 s); derived, not measured. On the
fixture replica part 6 measured it (`case::fixture_end_to_end`, one
run on the x86_64 dev host on 2026-12-21): the pre-check took 1.4 to
2.0 s and each fix gate 8.8 to 10.7 s; a case built in 20.3 to 23.2 s
with a warm image store and 82.7 s with an empty one, 63.2 s of that
the first prepare with the two image pulls. No step has a deadline of
its own: every pod command is bounded by its configuration's limits.

**Kinds of case.** An injected bug is the same format with
`injection.diff` in place of `fix.diff`. A data bug is written as an
injection into records the tree holds, so the bad record is citable and
its truth is a span of that file. The file must be one that ADR-108 D1
counts as code, a module that holds the records (a seed program the
replica's data steps run, or a module the code loads), not a `.json`,
`.sql`, dump or other data file: the original fix of such a case
reverts the injection, a fix whose changes outside the oracle are all
data fails the fix gate (ADR-108, D2), and so a case whose original fix
changes only data files cannot be built; it is refused at its first fix
gate, after both pushes (D2). Records a data step loads from a data
file (`sql:`, `dump:`, ADR-048) cannot carry an injected data bug. That
is how an author writes such a case; nothing checks that the injection
touches records a data step or the code reads. Part 6 found the rule on
the real adapters: its data case with the record in `data/limits.json`
was refused so, and builds with the record in `data/limits.js`, a
module the code `require`s and no data step loads, so the fixture covers
a data case's format and fix gate, not a record a data step loads.

**What the rules do not catch.** A case whose visible text leaks in a way
D3 lists as a miss; an oracle that tests the fix's form or another bug
(D7); a fix that passes the policy but changes more than the bug needs.
Each lowers what a case measures, none makes a broken case build.

### D7. Validation: what it proves, and where it proves less

A case builds only when, on its base, the oracle fails on an assertion
(`check_reproduction` gives `FailedOnAssertion`; `Passed`,
`FailedToBuild`, `Errored`, `TimedOut` and `Unknown` are each refused by
the reproduction gate), and then the original fix with the oracle (the
validation patch of D6, step 5) passes the fix gate twice (`verify_fix`,
each judged by `fix_gate`: the reproduction test
passes, the test file is unchanged, previously green tests stay green,
and lint and typecheck pass or are not configured). With the replica
verifier (ADR-065, ADR-074) that is: the oracle fails on an assertion in
the pre-check's pod, in pod T on both runs and in pod T2 of each gate,
passes in pod F on both runs and in F2, keeps every previously green case
green, and the code checks pass, all twice; and in step 5 the patch
policy admitted the original fix by every rule and the validation patch
is within its three size limits (D6, step 5); the oracle's own content
is not the policy's. The record keeps the pre-check's status and both
gates' checks.

**Repetition bounds**, for an oracle whose outcome is a coin that fails
with probability f, so a case that should not build:

- A cause shared by a whole pod passes the pre-check and two fix gates
  with probability f × (f²(1−f)²)² = f⁵(1−f)⁴, at most (5/9)⁵(4/9)⁴ ≈
  0.21 % (1 in 484).
- A cause per run passes with f × (f³(1−f)³)² = f⁷(1−f)⁶, at most
  (7/13)⁷(6/13)⁶ ≈ 0.013 % (1 in 7,882).

**Measured** on the fixture replica (`case::fixture_end_to_end`, one run
on the x86_64 dev host on 2026-12-21): the pre-check took 1.4 to 2.0 s
and each fix gate 8.8 to 10.7 s, against up to 2,425.5 s derived for a
fix gate on a Cal.diy-sized replica (D6). On the `oci-acceptance` legs of the part's pull request
(run 50702559199, one run each) the pre-check took 1.1 to 1.3 s on
x86_64 and 1.4 to 1.9 s on arm64, each fix gate 6.4 to 7.2 s and 7.6 to
8.6 s, and a case's build 1.8 to 56.3 s and 2.6 to 85.3 s (the longest
with the first prepare, 40.9 s and 67.4 s).

**Why two fix gates.** One would admit a pod-wide coin at f³(1−f)²,
at most (3/5)³(2/5)² ≈ 3.5 % (1 in 29). A third would lower 0.21 % to
f⁷(1−f)⁶ ≈ 0.013 % for one more fix gate, up to 2,425.5 s on a
Cal.diy-sized replica (D6). Two keep a flaky oracle at about 1 in 500
per case for a build that is run once per case.

**Where it proves less.** An oracle that checks the fix's form instead of
the behavior (an exact new message text) refuses correct fixes worded
otherwise, which then miss Fix, and passes a fix that gives the text
whether or not it fixes the bug. An oracle that tests another bug than the
ticket's cannot be detected mechanically; Fix then scores fixes of that
bug, not of the ticket's. A test that fails
for a reason other than the bug is refused only when that reason is not
an assertion (R and C must fail on an assertion and agree case by case,
ADR-065 D7). A dependency that carried the fix would let the oracle pass
on the base, so validation refuses the case.

### D8. Metrics and scoring

A run is scored by four marks (`boneli_domain::bench`), each `Hit`,
`Miss` or `Unscorable` with its kind, after its run log is stored and
from that log alone (D9, step 7):

- **Reproduction** (`reproduction_mark`): a miss unless the run's
  reproduction gate passed on the base (the run's `ReproductionChecked`
  status, `reproduction_gate`); then the agent's test is checked once on
  the fixed commit (the base with the original fix), a hit when it gives
  `Passed`, a miss for any other status. It is the metric ARCHITECTURE
  names: the test fails on the base and passes with the original fix.
  Known limit: a test can meet that without reproducing the bug. A test
  that asserts a source file's text instead of the behaviour (that a
  file does not read as it reads on the base) fails on the base on an
  assertion and passes on the fixed commit whenever the original fix
  changes that text. It needs text the original fix changes, so the
  agent has already found the place the fix touches; the mark then
  overstates the agent's reproduction, not its localization. This is
  reasoning from the rule, not a run on the real verifier, and the
  verifier cannot refuse such a test. The fix mark is not affected: the
  oracle judges the fix, not the agent's test.
- **Localization** (`localization`): from the run's last
  `RootCauseProposed` citations and `CitationsChecked` results, in
  order. Only a `Verified` citation counts, so a citation without a
  result counts for nothing. `localization-file` is a hit when a counted
  citation's path equals a truth span's path byte for byte;
  `localization-span` when its line is also from the span's start to its
  end, both included. The number of verified citations is kept for the
  aggregate's median. ARCHITECTURE asks for file and function; a span is
  the function's lines or, for a data bug, the record's (D6, "Kinds of
  case").
- **Fix** (`fix_mark`): a miss unless the run delivered; then the agent's
  fix with the oracle added is judged by the fix gate with the oracle as
  the test, once, and `fix_gate` decides: hidden tests pass, previously
  green tests stay green, the code checks pass or are not configured.
  Every fix a run delivers holds the run's own reproduction test (the
  fix gate requires it). When that test sits at the oracle's path, as it
  often will (the oracle is usually the upstream fix's new test beside
  the code), the oracle replaces it: the scoring patch is the agent's
  fix with that one file replaced by the oracle, judged as any other.
  The file counts as the run's test only when it is exactly the change
  the run's stored log gives (its `ReproductionWritten` test, applied to
  the base: one new regular file, same path, same entry); its path is
  taken from the log, never guessed from the diff. The oracle control
  is a case of this rule: its test is the oracle at the oracle's path.

`Unscorable` has four kinds, each named from a typed value alone.
`call`: a scoring call failed (an evidence read, a git call, the
verifier) or the store did not give the run log back, which makes all
four marks unscorable. `apply`: the agent's test did not apply to the
fixed commit or to the base, or its fix did not apply to the base; the
git port's `Failed` covers both a patch that does not apply and a
failure of the host, so the kind names neither (the other variants of
`GitError` name the runner's own commit, checkout or branch and are
`call`). `test-path`: the original fix leaves a file at, above or beneath
the test's path, so the test cannot be one new regular file on the fixed
commit, which the verifier requires of a test, and the check cannot be
made. Git refuses to create a file there (`git apply --cached` answers
`Failed`), so when the test does not apply to the fixed commit scoring
places it on the base, where the run's gate placed it, and compares the
path of the one new file it makes there with every file the original fix
adds or changes, equal, above or beneath by whole components: a collision
is `test-path`, any other `Failed` stays `apply`, and a test that cannot
be placed on the base either, or is no one new file there, keeps the first
failure's `apply`. A git that overwrote files instead would apply the
test where the original fix holds a file at exactly its path, and the
change it made there, no new file, gives `test-path` too; above or
beneath such a file it would land the test as one new file, which is then
checked. The git adapter refuses all three. The kind comes from paths and
the error's variant, never from its text; the lookup costs 2 git calls,
1 more than a test that applies (it replaces the reading of the change on
the fixed commit), and changes no rate, since both kinds are unscorable.
`oracle-path`: the agent's fix changes something at, above or beneath the
oracle's path that is not the run's own test at exactly that path
(another file there, the oracle's own bytes included, or a file above or
beneath it): the oracle added on top would replace the agent's own work
or be refused, so the fix cannot be judged with the oracle. Each kind is
printed per metric (D10) and none is a hit: it counts as a miss in its
rate.

What the replacement of the run's own test guarantees: it never credits
code that the oracle and the gate do not accept, and nothing the agent
wrote at that path reaches the gates. The scoring diff holds the oracle
at that path, byte for byte, so a fix that passes only with its own test
file in place (one that reads it) misses, a wrong fix its own test
accepts misses on the oracle, and a hit needs the oracle to pass on the
agent's code. It does raise a rate against the rule it replaced: such a
fix was `oracle-path` before, a miss whatever its code did, and now gets
the mark the gate gives the fix with the oracle, the same input every
other delivered fix is scored on (scenario `oracle-path-collision`). It
can also score a fix higher than the same fix with its test elsewhere,
where the agent's test stays beside the oracle and may disturb it
(shared state, or two script files that declare one name and fail the
typecheck); that is reasoning, not a run. Either way the mark is the
gate's on the agent's code with the oracle.

Every shape at the oracle's path has one outcome
(`every_shape_at_the_oracle_path_has_one_outcome`):

| What the run wrote there | What becomes of it |
| --- | --- |
| its own test, one new regular file | replaced by the oracle, the fix scored |
| any other file (the oracle's own bytes or a copy of a test that lies elsewhere included), executable or not | `oracle-path` |
| its own test, made executable by the fix | the run's fix gate requires the test unchanged, kind included: not delivered, a miss |
| a symlink or a gitlink of the fix | the run's patch gate refuses a gitlink, and a symlink at a path it knows as a test's (ADR-013): not delivered, a miss; a symlink it lets pass is `oracle-path` |
| a file above or beneath the path, its own test there included | `oracle-path` |
| a test that is no regular file, or a test patch of several files | the verifier refuses it on the base (ADR-065 D4), so the run ends `JobFailed` there: a miss of the reproduction and the fix |

Scoring does not rest on those gates: it reads the logged test and
the fix's change there by the same rule (one new regular file; same path,
kind and bytes), so such a shape would be `test-path` and `oracle-path`
if a gate let it through (unit tests over every `EntryKind`).

**What is never a hit.** A run is scored on what it reached. A job
failure (`RunEnd::JobFailed` with the event the run awaited) or an output
the domain refused ends the run before later events, so the marks those
events would have given are misses; a hit needs the events of a step
that succeeded and a verifier check of what it wrote, and a failure
appends neither, so a failure is never a hit. `JobFailure` carries
an origin only for the verifier's refusals of its inputs (ADR-087), so a
failure on the runner's side (an agent API that is down) and the agent's
own cannot be told apart from the run's end; both count as misses of the
agent, and the aggregate counts every end by kind so a reader sees how
many there were. An `Unscorable` mark counts as a miss the same way. Only
a hit counts for a rate.

**Contamination.** A probe record (`Probe`, D2) names a model, the day it
was probed, the paths the model guessed and whether that was a hit; the
author or the probe job (follow-up) judges the hit. In a measured round
a case is contaminated when a record whose model equals the round's
model byte for byte has `hit` true; records of other models are not
read, and neither are the day and the paths. Per set the aggregate
counts the built cases a measured round read, those with a record of its
model and those with a hit; a set with no record of the model is `not
measured`, and a control round measures none (it runs no model).

**Cutoff.** In a measured round a set-A case counts only when it is real
and its fix landed after the round's cutoff, strictly: on the cutoff day
a model may have seen the fix, so the day itself is excluded. An
injected set-A case has no landing day and a round without a cutoff
cannot tell, so both are excluded (fail closed). Sets B and C are not
held to a cutoff: their fixes are not public before the case.

**Statistics.** Rates are `hits of scored`, per metric, per set and per
category. Medians and p90s of cost, duration and verified citations are
nearest ranks over the scored cases (`nearest_rank`): the value at rank
⌈n/2⌉ and ⌈9n/10⌉ of the ascending list, at least 1, so one case gives
that case's value for both, two give the lower and the higher, and ten
the 5th and the 9th. A nearest rank is a value that occurred, which an
interpolated one is not. Sums saturate at `u64::MAX`. With no scored case
there is no rank and the line says `none` (D10).

### D9. Rounds, controls and exclusions

A round (`Round`) runs one agent (`RoundAgent`) with one model name, one
budget and one set of patch limits over every case id of the set, in
ascending order, each case through the steps of `run_bench.rs`: read,
the measured round's filters, prepare and scan, the patch limits, the
rig, the run, the score. `RunBench { cases, git, rigs, events, evidence,
clock, ids }` takes the ports and nothing else.

**Controls.** Three control agents check the harness, not a model. The
oracle answers with the case's own test (the oracle), one citation of
each truth span's start line as the base holds it, and the original fix
with the oracle; on a sound case and harness it scores a hit on every
mark. The decoy answers like the oracle but with a fix that only appends
a line end to the first truth span's file, so its fix must miss: a decoy
hit would show a gate that passes what it should not. The questions
control asks one question at triage, so every mark must miss and the
run ends `NeedsInformation`. Their answers (`ControlAnswers`) are made
only by `oracle_answers`, `decoy_answers` and `questions_answers`,
which read the hidden part; a measured round opens every rig with
`None`, and `ControlAnswers`'s `Debug` prints only counts.

**Calibration.** An oracle round's report gives a `Calibration`
(`RoundReport::calibration`): every case it scored a hit on all four
marks, each with the stamp it was read with. A measured round counts a
case only when its calibration holds that case at the stamp read now,
so a case that changed since, or one the oracle round did not score a
hit on every mark (a flaky oracle, a case it excluded), is
`Uncalibrated`; a measured round without one counts no case. Before
every measured round the oracle round runs over the same cases on the
same host (decision 8 at STOP 1 of #16), so a case a flaky oracle or a
host the oracle cannot run on loses is out of the measured rate rather
than a miss of the model. The types enforce the cases and their stamps:
a `Calibration` has no public constructor and comes only from
`RoundReport::calibration`, and a `RoundReport` has private fields read
through `aggregate()` and `cases()` and no public constructor, so only
`RunBench::run` makes one and no root can rewrite an oracle round's
results into a calibration of cases it did not score (a doctest pins
that the rewrite does not compile). The host and the order in time are
the root's duty: a `Calibration` names no host and no time, so one value
could serve any number of later measured rounds, on any host; the root
that runs rounds (part 6) runs the oracle round first, on the measured
round's host, and hands its calibration to that one measured round.

**Exclusions**, in the order a case is judged:

1. `Stale`, `NotBuilt` (step 1): a source changed since the build
   record, or the case has none. `Cases::read` checks the stamp; a stale
   case runs nothing. A case without a record cannot be stale.
2. `BeforeCutoff`, `Contaminated`, `Uncalibrated` (step 2, measured
   rounds only), before any git call.
3. `OverLimits` (step 4): the original fix alone fails a rule of the
   round's patch limits (every rule, the dependency files and the
   disabled tests included), or the fix with the oracle exceeds one of
   the three size limits. The split is `BuildCase`'s (D6, step 5): the
   oracle's own content is not the policy's, so an oracle with
   `it.skip(` does not exclude a case.
4. `Broken`, `Void` (step 5): the rig failed to open with origin
   `Workload`; or with origin `Host`, then once more after the last case,
   and again with `Host`. A second failure with `Workload` is `Broken`. A
   rig is opened before any agent job, so these two can never depend on
   what an agent did.

`Exclusion::ALL` lists them in this order, which is also the order they
are printed in, and a case that meets two is counted under the earlier
one: `exclusions_are_judged_in_the_listed_order` makes a case that meets
both for every pair of the list that a case can meet (26 of 28, all but
`Stale` with `NotBuilt` and `Broken` with `Void`).

An excluded case is in no rate. `NotBuilt`, `Stale`, `OverLimits`,
`Broken` and `Void` remove cases for reasons of the case or the runner;
`BeforeCutoff` and `Contaminated` remove cases a model may have seen;
`Uncalibrated` removes cases the harness cannot score fully. Every count
is printed (D10).

**Sides.** Whose a failure is comes from types alone (ADR-087). A rig
failure carries its `FaultOrigin`. `RunBenchError` is sided by variant
(`side`): `Cases` (but `Storage`, the host's), `Leak`, `Unreadable`,
`Truth` and `NotBuilt` are the author's, `Git` and `Run` the host's.
`JobFailure`'s origin is optional and set only on the verifier's input
refusals, so a run's `JobFailed` is not sided: it is a miss (D8).

**The request.** `debug_request(&Visible, key, base, repo, budget,
patch_limits)` makes the debugger's request; it takes no `Hidden`, so
the set and the category cannot reach it. The key is `neutral_key`, the
case's position in the round from 1 (`CASE-1`, `CASE-2`, ...), valid
under the ticket rules and the same for a case on its second try. On the
corpus no request a scripted agent receives holds a case id, the
oracle's path or text, a truth label or a canary
(`measured_agent_sees_only_visible`).

**The scoring inputs.** The verifier's preconditions decide what scoring
hands it. `check_reproduction(fixed, test)` requires one new regular
file; scoring applies the test on the fixed commit first and asks only
when the change is exactly that (else `test-path`, or `apply` when git
refuses the test for anything but a file of the original fix at, above or
beneath its path, D8). `verify_fix(base,
diff, test)` requires the test in the diff, unchanged, and a change
outside it; scoring adds the oracle to the agent's fix (replacing the
run's own test when it sits at the oracle's path, D8) and hands the
oracle's own diff as the test, so the first holds, and a fix that changes
nothing outside the oracle fails the gate, a miss. The test
`run_bench_scoring_inputs_pass_the_real_verifier` in
`boneli-verifier-replica` runs the calls `RunBench` made through
`ReplicaVerifier` in the shapes a run delivers, a fix holding its own
test: with the test at a path of its own (the scoring diff is the test,
the fix and the oracle) and with the test at the oracle's path (the
scoring diff is the fix and the oracle, with no byte of the agent's
test); in both the test passes on the fixed commit and the fix with the
oracle passes the fix gate. A third shape, a file at the oracle's path
that is not the run's test, is `oracle-path` with no gate asked.

**Leakage before every run.** `Cases::read` does not scan the visible
text; `RunBench` scans it again in step 3, against canaries made from the
build record's commits, before any rig opens, so a case whose text was
edited to leak and whose record is current still never runs
(`LeakyBody` in the corpus). A finding ends the round (D3).

**Costs.** Per case that runs: 9 git calls to prepare it, 10 for an
injected case; the oracle's answers 2 more plus one read per distinct
truth file, the decoy's 3 more plus those reads; scoring up to 9 git
calls, 3 evidence reads, 1 run log load and 2 verifier calls (the
reproduction check only after the run's reproduction gate passed, the
fix gate only after the run delivered; 2 of the git calls and 1 of the
reads only when the fix holds a file at the oracle's path, to place the
logged test on the base; 1 more git call when git refuses the test on
the fixed commit, which places it on the base and reads its change there
instead of reading the change on the fixed commit, and then no
reproduction check). A refusal the original fix causes never meets a
test at the oracle's path, since a case whose fix touches the oracle's
path is not built, so a round in normal operation stays within 9; a host
failure of that apply can meet it, and that case takes 10 git calls. On the replica verifier that is
one rig (one prepare of the replica), the run's own pods, and for
scoring at most one more pod and one more fix gate, up to 2,425.5 s on a
Cal.diy-sized replica (D6), derived, not measured. A case retried after
a `Host` failure keeps its preparation and opens a second rig, whose
root prepares the replica again. Measured on the corpus (two cases, in
memory): 154 port calls for a measured round, 166 for an oracle round.
Measured on the fixture replica (`case::fixture_end_to_end`, one run on
the x86_64 dev host on 2026-12-21, warm image store), with the rounds as
review run 1 of part 6 left them: two oracle rounds (two built cases and
an unbuilt one, then the third built case alone) 52.8 and 24.1 s, so
each calibration holds only the cases its round scored; the decoy on one
case 8.1 s; the questions control on one case 0.7 s (its prepare only,
no verifier call); three measured rounds with a scripted agent, one rig
each, 20.3, 2.1 and 16.5 s; one case's rig, from its open to its close,
0.6 to 31.5 s. Before that change (one oracle round over three cases,
one measured round over two) the `oci-acceptance` legs (run
50702559199) took 48.9 s for the oracle round, 6.6, 0.8 and 12.2 s on
x86_64 and 64.1, 10.1, 1.7 and 16.7 s on arm64.

**What a failure leaves behind.** A round ends with an error only on a
read error other than `Stale`, a leakage finding, a git failure while
preparing or answering, an unreadable diff, a truth span the base cannot
quote, or a `DebugTicket` error; a rig opened for that case is closed
first, and run logs already stored stay. A rig is closed exactly once on
every path that opened it (`every_opened_rig_is_closed_once`, over the
1,604 fault scenarios). A case is scored at most once: a retried case has
no result until its second try. Nothing `RunBench` makes is appended to
a run log.

### D10. The aggregate and who runs a round

`RoundAggregate::of` counts the scored and excluded cases, and
`render` is the only text of a round that may be published: the round's
label, agent and model, each at most 64 bytes (`MAX_ROUND_NAME`), every
byte of printable ASCII other than `\` as it is, every other as `\xHH`, `...`
when cut; then counts only: cases, every exclusion, the four rates, the
rates per set and per category, every unscorable kind per metric, the
ends that occurred, the verified citations' median, cost and duration
(median, p90, sum) and contamination per set. It holds no case id, path,
commit id or case text; `aggregate_names_no_case` checks every report of
the corpus and its fault matrix for the corpus's ids, paths, texts and
runs of 7 or more hex digits. `RoundReport::cases()` lists each id with
its result and run id for the operator; it is not published.

In this part a round runs only in test roots: the replay corpus
`boneli_replay_check::bench_app` (10 scenarios and 1,604 fault scenarios
in the two-process replay, one round of each round agent varied at every
port call it makes, `fault_bases` generated from `RoundAgent::ALL`, with `RunBenchError`'s `Display` and
`ControlAnswers`'s `Debug` rendered and listed in
`RENDERED_APP_FMT_IMPLS`),
its tests in `tests/run_bench.rs`, and
`run_bench_scoring_inputs_pass_the_real_verifier`. The real rigs
(`PodCaseRigs`), the root that runs a round on them and the acceptance
case are part 6's (D11).

### D11. The by-hand build of an operator's case set

Building a case needs no model: `BuildCase` calls only the rig's
verifier (D6, `build_case_asks_no_agent_or_forge`). So the operator
builds private cases now, as ADR-078's onboarding rows run: an ignored
test with private inputs named by variables, run by no workflow.
ADR-119 replaces this entry, its variables and its work directory with
the command `boneli case build`.

- **Entry and CI.** `bench::build_cases` in the
  `boneli_acceptance_claude_code` target, which no workflow runs with
  `--ignored` (ADR-078's mechanism, beside `bench::row`), calls
  `support::case::build_cases_with`, which `case::fixture_end_to_end`
  runs in `oci-acceptance` on both legs with its own variables. A
  missing variable fails the test, naming it, before anything is read;
  no workflow sets these, so even a run in CI by mistake reads no case.
- **Inputs.** `BONELI_BENCH_CASES`, the case set: absolute, at most
  4,095 bytes (`PATH_MAX` less its NUL), a directory of mode 0700 owned
  by the user and not a symlink, resolved outside the target directory
  and every working tree of this repository (ADR-078 D8's
  `working_trees`, so no `git add -A` here can stage a case), then D5's
  root rules (`TomlCases::open`, the ancestor rule among them).
  `BONELI_BENCH_WORK`, the work directory: ADR-078 D8's out-directory
  rules, the same length bound, and an exclusive `FileLock` on
  `<work>/lock`, so two builds never share one. Neither directory may
  lie inside the other. `BONELI_BENCH_CASE` (optional): exactly one
  `CaseId`, an id the set lacks refused before any fetch; without it,
  every case in ascending id order. Plus the pod tests'
  `BONELI_SHIM_BINARY`, `BONELI_EGRESS_BINARY` and
  `BONELI_SYS_TEST_CGROUP=self`. A refusal names the variable and the
  rule, never a value (ADR-078 D4); every file read is under D5's caps.
- **Case repositories.** Every case's `[base] repository` must be
  `file:///<absolute path>`, else refused before any fetch, so no case
  touches a forge: a git repository, bare or not, owned by the user,
  not this repository's git directory: neither the case path, a
  directory above it, nor the git and common directories git resolves
  at it (`case_git_dirs`: no inherited `GIT_*`, no user or system
  configuration, the path's parent as ceiling; none resolved is a
  refusal) may be one of the git and common directories `git rev-parse`
  gives from the checkout (`git_dirs`, `GIT_DIR` included) or beneath
  one, compared by device and inode (tested: a plain clone, a linked
  worktree, a bare clone with worktrees, a separate git directory,
  `GIT_DIR`; as case paths a link, a bind mount, a `.git` gitfile and a
  `.git` link, a `commondir`, a moved linked worktree; known limit: what
  lies inside the case's own git directory is not followed, so `refs` or
  `objects` linked into this repository's git directory, as git's
  `contrib/workdir/git-new-workdir` builds them or in a bare-looking
  directory, pass, and a push there writes into this repository; an
  operator has to build such a directory), resolved outside the target directory,
  every working tree, the case set and the work directory. The known
  limit in the parenthesis is closed by ADR-113. The build
  reads each case once (`check_case`): the repository rule judges the
  case `BuildCase` then builds, so a case rewritten between two reads is
  not built from a repository no rule saw. The repository holds the case's `[base] commit`
  reachable from one of its refs (the fetch is by id at depth 1) and no
  branch `boneli/case-<id>-base` or `boneli/case-<id>-fixed`, which
  `BuildCase` checks. The build creates exactly those two branches per
  case that passes every rule of the core, create-only (ADR-014 D1), and
  never moves or deletes a ref. Cases may share a repository.
- **The rigs.** `PodCaseRigs` opens a case's rig from the case's
  replica configuration as an operator configuration: the egress hosts
  it asks for, one session of the real proxy for its prepare
  (`boneli-egress-process` through the `Egress` port), the prepare on the
  base's snapshot, then `ReplicaVerifier` over `GitCli`
  (`Transports::HttpsAndFile`, no credentials), the pod adapter over
  `OciImageStore` (signatures off, as in every acceptance root,
  ADR-032), `LinuxSandbox` with the static shim and `PostgresData`;
  `close` releases the prepared layer. With no control and no measured
  agent the rig's agent is `boneli-memory`'s `MemoryAgent` with an empty
  `AgentScript`, which records each request and fails its job with no
  answer (a build calls none: `case::fixture_end_to_end` requires every
  build rig to end with no request and no forge call), and
  its forge `MemoryForge`.
- **What it writes and prints.** Into the case set only
  `<id>/built.toml` of each built case, through `Cases::write_built`
  (create-only). Into the work directory: `store/`, the image cache kept
  between builds under ADR-025's budget; one run directory
  `run-<pid>/` holding the sandbox root, a copy of the shim and one git
  root per case, the git root removed when its case ends and the
  directory when the run ends, a panic included, the next run removing
  one whose process is gone; and the private report `build-<n>.txt`
  (mode 0600, a new file, `n` one above the highest), which maps each
  case's ordinal to its id and holds each failure's step and text. The
  terminal gets one line per case and step (`case <k> of <n>`, step,
  outcome, seconds) from a type of enums and numbers only (`BuildLine`),
  then the counts per end: no id, path, commit id or text, so these
  lines may be pasted into a public pull request (`build_lines_name_no_case`
  prints two case sets whose ids and texts differ and requires equal
  lines). An error opening the root's adapters or a case's git root
  names each path beneath a named directory or binary as `<VARIABLE>`
  (`root_errors_name_no_path`, `git_open_failure_names_no_path`). On a
  failure the sandbox runtime may also print its own teardown warnings
  (`boneli-sandbox-linux: ...`, `boneli-sys: ...`), which name pod ids,
  paths beneath the work directory and cgroup paths and, by reading,
  no case content, since the runtime is given none; `docs/cases.md`
  says to paste the build's lines only.
  The test fails at the end, after every case ran, when a case ended
  other than built or already built.
- **Repeat runs.** A built case whose sources are unchanged is already
  built and costs one read: no fetch, no pod, so a repeat run builds
  only what is new. A case edited after its build is stale and runs
  nothing; the operator removes its `built.toml` and both branches. A
  case refused by a rule of the core has pushed nothing and builds on
  the next run once corrected. A case refused after the pushes (the
  oracle passes on the base, a fix gate fails, or one of the verifier's
  own rules that need no pod refuses it) keeps its branches and gets no
  `built.toml`; its next run is already pushed (a depth-1 fetch, the
  core's rules and the refused push) and goes no further until the
  branches are deleted (`docs/cases.md`) or the case gets a new id. The
  build never deletes a branch or a `built.toml`. A refusal by the
  verifier's rules that need no pod costs two pushed branches, and for
  the fix's rules one pod; running them before the first push needs an
  entry into the verifier that opens no pod (#403). ADR-116 runs them
  before the first push, so such a case pushes nothing.
- **Nothing left open.** The rig closes on every path (D6), the verifier
  closes its pods (ADR-065), the egress proxy lives for one prepare, a
  case's git root goes when the case ends and the run directory when the
  run ends. A killed test can leave pods, whose anchors outlive a killed
  runner until `cgroup.kill` (ADR-042 D3); the documented command runs
  in a named scope, which `systemctl --user stop boneli-case-build.scope`
  ends, and the next run removes the dead run's directory.
- **Calibration.** A calibration round over the set runs on the same
  wiring; running it on the measured round's host and before that round
  is the operator's duty (D9). It has no by-hand entry yet: it needs a
  private place for per-case scores and the round's event and evidence
  stores.
- **Time.** Measured on the x86_64 dev host on 2026-12-21: the by-hand
  build of a synthetic set of two fixture cases (one real, one
  injected) took 82.9 s with an empty image store, 55.5 s of it the first
  prepare with the two image pulls, and 0.04 s when run again with both
  already built; in `case::fixture_end_to_end` the first pass over five
  cases (three built, one refused at the pre-check, one refused by the
  repository rule before any fetch) took 144.6 s and the two later
  passes 0.2 s each, the whole test 270.3 s. With four cases (no
  repository refusal) and the rounds before review run 1, the
  `oci-acceptance` legs (run 50702559199) took 89.0 s on x86_64 and
  126.8 s on arm64 for the first pass, 0.1 and 0.2 s for the later
  ones, and 158.0 s and 220.7 s for the whole test. A case on a Cal.diy-sized replica takes,
  derived and not measured, its prepare (the install took 85.1 to
  165.0 s, ADR-058, the seal 24.6 s on CI, ADR-064), the pre-check and
  two fix gates of up to 2,425.5 s each (D6), about 82 minutes beyond the
  prepare.

## Consequences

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
- Since #368 the clause compares every metadata entry outside the hook's
  containers itself, so the completeness of a file list is no longer
  taken on trust: there is no list. What is still taken on trust is
  that the fixture's `object_stores` hold object containers and nothing
  else (pinned by the adapter's test on a real snapshot, not by the
  clause), and that the hook reports each container it names truly: that
  the objects it lists are what the container's entries hold, and that
  those entries hold nothing else beyond data about the same objects (a
  pack's index, a name after the pack's own trailer). In particular,
  what a container entry holds inside its compressed streams is taken on
  trust: a pack or a loose object whose deflate stream carries extra
  bytes that inflate skips (the padding bits of empty stored blocks)
  holds the same objects to git, and neither the clause nor `GitCli`'s
  hook sees those bytes. Writing them takes a deliberate encoder, an
  adversarial adapter or a remote whose pack a fetch keeps verbatim; no
  leftover of an earlier fetch produces them, and `GitCli`'s packs come
  from git's own writer and it writes no loose objects. `GitCli`'s hook
  catches only bytes outside the streams: a pack with bytes after its
  trailer fails `index-pack`, an index must be the one `index-pack`
  writes, and a loose object with bytes after its stream fails `git
  fsck` (review runs 2 and 3 of #378). A hook that lists
  the wrong objects for a container inside a store, or that counts into
  a container a store entry holding more and also refuses to read the
  container without that entry, is not caught. Everything else is
  checked: the count against the planted later snapshot and the
  declaration, the commits and objects against the later commit's ids
  and texts, the container shape and place by G1 to G6, and
  every other byte of both base snapshots by the comparison. The suite's
  `edit` is trusted as in every clause; G5b holds its removals to the
  count. A hook that reads nothing or checks names only, and so reports
  no metadata, is a `fixture:` violation on an adapter whose snapshots
  hold metadata. `GitCli`'s tests pin the clause's own comparison with
  hooks that hand the index over in no form or a lossy one:
  `index_skipped_by_the_hook_is_still_compared` (a hook that skips the
  index passes the plain suite, and the stage-0 and resolve-undo plants
  end in `same-as-base-only`), `entry_the_hook_skips_is_still_compared`
  (a skipped `.git/description` and a skipped full later pack at
  `.git/later.pack`), `later_index_entry_differs_from_base_only` and
  `resolve_undo_extension_differs_from_base_only` (the index under
  `PackHistory`, which hands nothing of it over); the guards with
  `index_as_its_stage_listing_is_a_fixture_violation` (G3),
  `index_as_its_stage_lines_is_a_fixture_violation` and
  `index_counted_into_the_pack_is_a_fixture_violation` (G6),
  `loose_object_counted_into_the_pack_is_a_fixture_violation` (G4),
  `index_as_an_empty_container_is_a_fixture_violation` (G1),
  `entry_named_twice_is_a_fixture_violation` (G2),
  `edit_that_removes_more_is_a_fixture_violation` (G5b) and
  `rest_the_hook_cannot_read_is_a_violation`, and `MemoryGit`'s
  `history_container_guards` (G1, G2, G3, G5a and G6 edges, look-alike
  entries and stores that could hold anything included); the declared
  store by `git_cli_snapshots_hold_metadata`; `PackHistory`'s own
  container answer by
  `pack_history_names_the_pack_and_its_index_as_one_container` and
  `pack_without_its_index_is_an_error`, and its readers by
  `unread_metadata_is_an_error` and `pack_outside_objects_is_a_violation`
  (no entry passes unread), `renamed_pack_is_a_violation` and
  `loose_object_lies_at_its_own_id` (object file names), and
  `loose_object_with_trailing_bytes_is_a_violation` (a later commit's
  pack after a loose object's stream, in the base snapshot only, and a
  truncated loose object, both refused) and
  `loose_tree_with_a_zero_padded_mode_reads` (an honest old object is
  not refused). The regression
  mutant `SnapshotIndexNamesLater` (an index naming the later commit,
  which no hook reports) dies at `same-as-base-only`. The hook is the
  adapter's own test code, as `Tripwire` and `Remote` are.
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
  debugger's request from `Visible`. Every rule, bound and check order of
  the two modules was switched off by hand, one at a time, and the pull
  request of part 2 lists each break with the tests that failed. Five
  breaks change nothing observable and are kept as they are: taking a
  deleted path's before side as its after side (the before side then
  excludes every one of its own lines); ordering findings at one offset
  by class as well as by offset (the rules run in the order of the
  classes, and the sort is stable); checking a truth span's reversed
  lines before its zero start (a start of 0 is never after an end, so no
  span fails both); recording another offset for the space that
  stands for a run of white space in L8's and L10's collapsed text (no
  canary line and no listed text starts or ends with a space, so no
  match starts or ends on it); and collapsing a listed text with L8's
  white space (space and tab) instead of L10's (space, tab and `\n`):
  `Hidden::new` admits no tab and no line end in a listed text, so both
  give the same text.
- Part 3 adds the `Cases` port, its contract of nine clauses,
  `MemoryCases` and `boneli-cases-toml`; over all ports, 193 clauses and
  264 mutant cases, plus 78 regression mutants of the port (a count of
  `regression_mutants()`): 11 for the later checks inside the clauses,
  14 stamps that each leave out one part of the sources that is no
  list, other than the oracle and the same-length parts (the clause's
  own mutant and the length stamp below), 23 stamps that each ignore
  one entry of one list and 12 that each ignore one value of every
  entry of one list, both made from the clause's real case for every
  list and position it holds, a stamp of each file's length instead of
  its bytes, a stamp of the visible description alone (review run 1),
  an adapter that shows the stamp of a case's first read, stamps that
  cover only the first 2 or the first 3 entries of each list or only
  how many entries each holds (review run 2), and 12 from QA: oracle and change bytes
  read back as lossy UTF-8, a dropped probe hit, a truth span clipped to
  its first line or below 4,294,967,295, a place count clipped below
  it, `too-many-places` counts clipped below it, an unknown id that reads `Invalid` after a refused
  `write_built`, ids in the order written, and a refusal that echoes a
  truth path, a probe path or a fix line. Nothing calls the
  port yet: `BuildCase` (part 4)
  reads and writes through it. The rules, caps, refusals and check
  orders of the port's description rules, the contract's fixtures and
  guards, the memory adapter and the file adapter were switched off by
  hand, one at a time, and the pull request of part 3 lists each break
  with the tests that failed. The pull request's own 193 breaks (162 on
  the code of the QA round, 17 on that of review run 2, 14 on the
  generated list edits) went 191 red, 2 green. QA's three passes ran
  180, 127 and 102 breaks of its own, each later pass rerunning the
  earlier greens. The 25 findings of the last two
  (B09-B11, C27, K13, N10, N11, N26; ESC2, ESC4, S1-S6, E2-E8,
  ME-blank0-fc, ME-blank1-paths) were rerun here green before their
  pins and red after, except E2-E8, whose hand-written edits the
  generated ones replaced (their two remaining sites, removal and
  insertion at the front, are red). 23 breaks stay green:
  - Equivalent: dropping the presence byte of an absent part from
    `MemoryCase`'s stamp (M06), since a present part's marker byte (1)
    never equals a part's tag letter, so no two cases collide; two
    checks redundant behind the ancestor walk and the same-inode check
    (Q07, Q10); `Denied` read as absent (Q43); a lossy name in `ids`,
    which still fails `CaseId::parse` (Q44); no-ops (M18, MI1);
    E-ReplicaSL, R2, R4 and K13b, which QA judged equivalent (R2 and R4
    weaken a mutant whose other lines still kill it; the `places` bound
    alone still kills K13b).
  - Unreachable: moving the symbolic link case of the case directory's
    open to `Storage` (Q12), since a one-component open with
    `O_DIRECTORY` meets a link as ENOTDIR, never ELOOP, and ENOTDIR is
    refused as `Invalid` with the same key.
  - Untestable here: two `dev` compares that need a second file system
    (Q06, Q09); the two `sync_all` calls of `write_built` (Q28, Q29, a
    crash only); no removal after a failed write or sync (Q35, N07, a
    fault injection only); a `fill_random` error ignored (N09), since
    the test seam replaces the whole name.
  - Obsolete: G5c, G7, H5 and H7 broke the hand-written list edits and
    their guard, which the generated edits replaced.
- Part 4 adds `BuildCase`, the `CaseRigs` seam (no port: no adapter and
  no contract of its own, so the clause and mutant counts above stand)
  and the replay corpus `case_app` with `tests/build_case.rs`: five
  hand-written scenarios and every fault kind at every port call two of
  them make, 197 fault scenarios, rendered in the two-process replay;
  its verifier judges whether the diff holds the test as
  `ReplicaVerifier` does, and `build_case_inputs_pass_the_real_fix_gate`
  in `boneli-verifier-replica` runs what `BuildCase` hands the gates
  through the real verifier. `findings` now returns a `Scan` and
  `leakage` takes it, so the cap of D4 reaches every caller. Every rule,
  bound, key, step order and failure path of `BuildCase`, of the scan's
  cap, of `touched_lines`, of `[base] upstream`, of the verifier's
  `Workload` marks and of the corpus's verifier was switched off by
  hand, one at a time, 157 breaks after the third review and QA of
  part 4 (the author's, the reviews' and QA's); the pull request of part
  4 lists each with the tests that failed. 148 went red, 9 stay green,
  each equivalent, unreachable or no finding: checking `base.message`
  alone (the commit text built after the three single-key checks fails
  on the same message and names the same key), `Canaries::new` with the
  fix and the oracle swapped (it takes the three patches as one set of
  lines), a truth path that `RelativePath` refuses (unreachable:
  `TruthSpan::new` shares its rule), the validation patch's text
  refusals keyed to the oracle (unreachable: its paths and bytes come
  from the fix and the oracle, checked first), `NoListedCanary` keyed
  elsewhere (unreachable: a real case without an upstream is refused
  first), the corpus verifier's `any` for `all` and its unchanged status
  kept (the oracle is one change; the gate fails on the test first), and
  the change-file rule before the branch-name rule or the branch-name
  rule before the commit text, which no id of the grammar reaches. Of the nine orders between a step and the one before it, five
  cannot be broken, since the step takes what the one before it made
  (the rules of step 2 need the case read, the oracle needs `B0`,
  leakage needs the patches, the rig needs the pushed base, the record
  needs the validation); the other four (3 before 2, 5 before 4, 7
  before 6, 8 before 7), the fix gates before the pre-check and the
  orders inside a step that `docs/cases.md` gives (the rig's check
  last in step 2, the oracle's overlap before the policy, the truth
  rules of a span and the spans in their order) were moved and went
  red.
- `Hidden::new` refuses an oracle path with a run of two or more spaces
  inside a component (D2), so every oracle path has its ordinary
  spelling with single spaces. A ticket that writes a run of spaces
  where the path has one still gives no finding (D3).
- A case author whose honest ticket trips a hard class rewords the
  ticket, since a hard finding cannot be acknowledged. Every hard class
  refuses its form wherever it stands (D3), honest uses included; the
  forms most likely in honest text are L4's `#`, `!` and `gh-` followed
  by a digit and its words followed by a number, in prose, code, minified
  code and pasted data alike, a decimal entity, a forge name (also in a
  raw file or pages URL), any URL and a character outside printable
  ASCII. How often honest tickets hit them is not measured. It is
  accepted because each form points at the fix or hides text.

- Part 5 adds `RunBench` and the scoring of D8 to D10. Each rule,
  bound and order of `run_bench.rs`, `bench.rs` and the relaxed
  `upstream_form` was switched off by hand, one at a time (87 breaks:
  the cutoff tie, a round without a cutoff, the probe's model, the
  calibration's stamp and its four marks, the patch-limit split both
  ways, the retry and the void rule, the rig's close, the neutral key,
  the key's replacement, scoring from the stored log, the test-path and
  oracle-path rules, the test-path lookup on the base for a test git
  refuses (left out, only the exact path, any path, by text prefix, the
  fix's removals counted, on the fixed tree instead of the base, by the
  error's text, a failed placement named by its own error, every error
  looked up), the run's own test at the oracle's path (refused
  again, taken from the diff instead of the log, without its path or
  its entry compared, or taken as such above or beneath the path), the span bounds, the verified filter, the
  reproduction and fix marks, the nearest rank, the order of the
  exclusions, the name escape and its bound, the leakage scan before a
  run, a stale case, the oracle's, the decoy's and the questions
  control's answers, the fixed and the oracle inputs of scoring, the
  apply kind of each git error, a public report field, a round agent
  left out of the fault matrix, the error sides, the measured round's
  filters and probe counts in control rounds, the three upstream owner
  rules and the forge host at each place in an owner, and what QA's 73
  breaks left green: the file mark apart from the span mark, every line
  and the order of the aggregate, the printable range of a name at both
  ends, set C and the cutoff, the order of the exclusions, the line and
  the byte limit, the key of a second try, the kinds and the number of
  files of a test and of a file at the oracle's path, several truth spans
  and files, a CRLF truth line, and p90 at ten values). 79 failed at
  least one test, all 87 run again on the last commit. The other eight
  change nothing observable and are kept as they are: taking the first
  instead of the last of each of the five events scoring reads from the
  log (the run state machine waits for each once, so a log holds at most
  one), printing the questions control's fixed question in
  `ControlAnswers`'s `Debug` instead of its count (it is a constant and
  hides nothing), handing that control the oracle's test too (its
  triage asks and the run ends, so no agent job reads it), and placing
  the logged test on the fixed commit instead of the base where the fix
  holds it at the oracle's path (`BuildCase` refuses a fix that touches
  the oracle's path, so both trees hold the same there). The pull
  request's body lists each break with the tests it failed.
- Scoring costs, per case, at most one more pod (the reproduction check
  on the fixed commit) and one more fix gate than the run's own, a fix
  gate taking up to 2,425.5 s on a Cal.diy-sized replica (D6, D9,
  derived).
- Part 6 adds the case rigs on real adapters and the by-hand build of
  D11 to `boneli-acceptance` (`tests/support/case.rs`, `bench::build_cases`
  and its rules' tests in `bench::cases::`), and
  `case::fixture_end_to_end` in the sandbox target: a `file://`
  repository from the node fixture with a later commit, a tag, a branch
  and a note, five synthetic cases (a real one in set A; an injected
  comparison, an injected record, an oracle that passes on the base and
  a copy on a forge's `https://` URL in set B), built three times and
  run by two oracle rounds, the decoy and questions controls and three
  scripted measured rounds on the real verifier and pods. It requires
  that no request an agent got holds a hidden value of its case, at any
  length and as raw bytes, in the part the runner wrote, and that what
  a request hands back of the agent's answers is byte for byte what it
  wrote; that each oracle round's calibration holds the cases it scored
  and a measured round leaves the others out as uncalibrated; that the
  agent's own test at the oracle's path is replaced by the oracle before
  scoring (with the right fix it scores a hit, kept the gate sees its
  test changed); that the repository rule refuses the forge's URL with
  no fetch and runs only on a case not built yet; that every printed
  line, the closing ones included, names no case and no path, and that
  the private report maps each number to its id; that no built base's branch or
  snapshot holds an object only the later commit has, that the case set
  gains only one `built.toml` per built case, and that no pod, prepared
  layer, sealing layer, egress proxy, git root or run directory is left.
  It covers an agent file at the oracle's path that is not the run's
  test (`oracle-path`) and a test git refuses on the fixed commit
  (`test-path`) on a real repository. The amendment after part 3, item
  14, adds `case::files::`, which run themselves in a root of their own
  under `unshare -Urm`: a directory of the same inode number on a second
  tmpfs bound over the case set's root and taken off again while it is
  opened, which only the root's device compare refuses (Q06 now turns a
  test red); a tmpfs over a case's `oracle/` and over a whole case
  directory, each refused as crossing a mount point at the first open;
  and a case set on a full tmpfs, where the record's write fails and
  `write_built` must leave no temporary file (Q35 and a write error
  ignored now turn it red). The read's device compare (Q09) stays green
  when dropped: both of its opens resolve beneath one directory
  descriptor with `RESOLVE_NO_XDEV`, so no second file system can be
  reached. Part 6's own rules, bounds, orders and leftovers were switched
  off by hand one at a time, 47 breaks: 46 failed a test, the one that
  passes is Q09; review run 1 and QA run 1 of the pull request added 28
  more (the repository rule's layouts and identity, the read once, the
  leak scan's raw bytes and echoes, calibration and the oracle's
  replacement, the printed and private lines, the input rules' order and
  resolution), each failing a test, and review run 2 and QA's recheck
  eight more (the git directories resolved at the case path, the scan of
  a triage after questions, the echo compare), each failing a test but
  one that cannot change the outcome (dropping `--git-dir`: a git
  directory outside its common directory, as a `commondir` layout makes
  one, is refused through that common directory, where its branches are
  written); the pull request lists each with the tests that failed.
  The ADR is accepted on both `oci-acceptance` legs of that pull request
  (run 50702559199): `case::fixture_end_to_end` and the three
  `case::files::` tests passed on x86_64 and on arm64.

## Alternatives considered

- **Score from the run in memory.** `DebugTicket` returns the run, so
  scoring could read it without the store. A run the store lost would
  then be scored though no record of it exists. Rejected: scoring loads
  the stored log, and a log the store does not give back is unscorable.
- **The case id as the ticket key** (parts 2 to 4). The key reached the
  agent, so the id had to name nothing; `CASE-<n>` takes the id out of
  every request. Rejected for the request; the id rule stays while the
  root sees the id (D2).
- **Retry a rig at once.** A failure on the runner's side that lasts a
  minute would fail the retry too. Rejected: the retry waits for the
  last case, and a second failure on the runner's side voids the case
  rather than counting a miss.
- **Leave a fix whose test sits at the oracle's path unscorable** (the
  first form of part 5, `oracle-path` for any file there but the
  oracle's own bytes). Every delivered fix holds its test, and an agent
  that puts its test where upstream put the fix's test could never score
  the fix, though the fix with the oracle in that file's place is exactly
  the gate's input. Rejected in review run 1 of the part's pull request:
  the run's own test, as its log gives it, is replaced (D8).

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
- **Keep the hook's file list** (`Held.files`, as first written for
  #16 part 1). Review run 3 of #366 found two honest hooks that passed:
  one with `files` left empty passed the stage-0 and resolve-undo index
  plants, one that handed the index over as its `ls-files --stage`
  listing passed the resolve-undo plant; neither reported anything
  untrue. No generic guard sees a lossy normal form of the index.
  Replaced in #368 by the containers above, so the clause compares the
  rest itself.
- **A flat list of container paths** (the direction #368 first
  sketched): the hook names the paths of its object containers and the
  clause compares the rest. On its own, an honest hook that lists
  `.git/index` among its containers hides the index again with nothing
  untrue reported, the lossy probe above in a new form. Carrying the
  objects in the containers does not close that by itself either: G3
  refuses only an index rendered as the pack's blobs, and the index
  rendered as its listing's lines passed until G6 (review run 1 of
  #378). The declared object stores (G6) are what close it, and they
  would close it for a flat list too. Rejected all the same, because
  the clause needs the objects anyway (`no-later-bytes` and
  `same-as-base-only` compare decompressed content), and tying them to
  the entries that hold them is what lets G3, G4 and G5b check the
  hook's grouping; next to a free list of objects a list of paths gives
  those guards nothing to hold.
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
