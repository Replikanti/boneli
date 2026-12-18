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
  `Git` suite (ADR-004), with two sub-checks, each with its own mutant in
  `boneli-replay-check`:
  - `no-later-object`: every commit id the base snapshot's repository
    metadata names (the commit objects it holds, the ids its refs and its
    shallow list name, and the target of every tag object it holds) is
    the base;
  - `no-later-bytes`: the fixture's `later_only`, a text only the later
    commit's tree holds, occurs neither in the snapshot's bytes nor in the
    uncompressed content of any object the snapshot holds.

  The fixture `Repository` gains `later` (a commit the repository holds
  after the base) and `later_only` (at least `MIN_LATER_ONLY` = 32 bytes).
  A shorter text, a word or a number, can occur in a snapshot that holds
  nothing of the later commit (inside a base file, or in a pack's
  compressed bytes) and fail an adapter that is right; a 32-byte text
  written for the fixture does not occur there by chance (a given 32-byte
  string shows up in n random bytes with probability below n / 2^256), and
  it still fits on one line of a fixture file. Fixture guards come first,
  each a `fixture:` violation: `later` is not the base, `later_only` is
  long enough, the later commit's own snapshot holds `later_only` where the
  clause looks, and a hook that names commits in it names the later one;
  otherwise the clause could not see what it checks.
- **Hook** `History<G>`: `held(adapter, snapshot) -> Held { commits,
  contents }`. Only an adapter's own test can read its snapshot's
  metadata, as with `Tripwire` and `Remote`. `GitCli`'s test copies the
  snapshot's packs (without their index) and loose objects into a scratch
  bare repository of the test's own git, indexes each pack anew with
  `index-pack` (so an index that leaves an object out hides nothing),
  lists and reads every object with `cat-file --batch-all-objects
  --batch`, and adds every id that the other metadata (refs, `shallow`,
  any other file but the index) names. `MemoryGit`'s hook reports nothing
  and fails on a snapshot that holds metadata, which it could not read.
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

- Every `Git` adapter now proves on its own fixture that a later commit
  stays out of the base's snapshot; a change to `GitCli`'s fetch or pack
  that lets one in fails `cargo test` (shown on this part's pull request
  with a fetch without `--depth=1`, a fetch with `--tags`, a pack of every
  ref, and a pack of a tag's tree alone, whose text only the decompressed
  object shows).
- The `Git` suite takes a sixth argument, the `History` hook; every caller
  of `contract::git::run` passes one. The suite has 27 clauses; over all
  ports, 184 clauses and 254 mutant cases.
- `GitCli`'s contract source gains a later commit on a branch `later`
  with an annotated tag; `main` stays at the base, so the tests that read
  `main` are unchanged.
- The clause pins the snapshot, which is what the agent gets. The store
  is runner-side and is pinned by the adapter's own tests, not by the
  clause: a store that kept more than the base would be harmless to the
  agent as long as the snapshot does not, but `GitCli`'s tests require
  its store to hold the base alone too.

## Alternatives considered

- **Search the snapshot's bytes only.** Works for `MemoryGit`, whose
  snapshot is the tree, but proves nothing for a compressed pack: the
  pack-of-a-tree break above passes a byte search and fails only the
  decompressed check. Rejected.
- **Pin the mechanism in `GitCli`'s tests only, no clause.** Would leave
  every other adapter (a future library-based one) free of the guarantee
  the benchmark rests on. Rejected: ports carry their guarantees in their
  contract (ADR-004).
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
