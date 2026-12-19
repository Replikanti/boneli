# ADR-100: Benchmark cases and the bench harness

- Status: proposed
- Date: 2026-12-18

#16, part 1 of 6. The benchmark (ARCHITECTURE "Benchmark") runs the
debugger over cases and scores it against a hidden part of each case. A
case is a directory with a visible part (ticket, base commit, repository,
replica configuration) and a hidden part (one new test file as the
oracle, the original fix or the injection of an injected bug, the
localization truth, the canaries the leakage rules check visible text
against). This ADR is written over the six parts: this part decides D1,
the guarantee every later part rests on, that the agent's repository holds
nothing from after the base commit. The case model and the leakage rules
(D2 to D4), the format and the `Cases` port (D5), `BuildCase` and its
validation (D6, D7), and `RunBench`, its metrics, rounds and roots (D8 to
D11) follow in parts 2 to 6, each in the pull request that implements it.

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
  --strict` before any pack is indexed (git reads a loose object up to
  the end of its zlib stream and ignores what follows, so without the
  check a loose file could carry a later commit's pack after its stream
  that no object shows; fsck refuses trailing bytes, a header whose type
  or size disagrees with the content and a file under another id's
  path), must lie at the path of its own id and is a container alone; a
  pack cannot carry such bytes, because `index-pack` refuses junk after
  its trailer; every object is read with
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
visible in the commit object; it names a commit from before the fix, and
the agent has no network to fetch it (ARCHITECTURE "Isolation").

The case repository is the operator's. A root that runs cases from a
local repository enables `file://` for case repositories only, which the
operator writes, never for a ticket's repository: ADR-010 D5 keeps
`file://` to tests because a URL in a production run comes from a forge.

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
  pack's index, a name after the pack's own trailer). `GitCli`'s hook
  holds the second part for what it reads: a pack with bytes after its
  trailer fails `index-pack`, an index must be the one `index-pack`
  writes, and a loose object must pass `git fsck --strict`, which
  refuses bytes after its stream (review run 2 of #378). A hook that lists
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
  truncated loose object, both refused). The regression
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

## Accept when

Part 6 of #16 runs `case::fixture_end_to_end` green in `oci-acceptance` on
x86_64 and arm64, which asserts among the rest that no built base's
snapshot holds an object of the later commit, and writes its measured
times into the decisions of the later parts.
