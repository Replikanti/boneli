# ADR-088: A base link that leaves the workspace leaves no fix judgeable

- Status: accepted
- Date: 2026-12-16

Amends ADR-079 D4 (the base-link rule). ADR-079 stays unchanged as a
file but for a pointer sentence in its known limit 1 (README,
"Lifecycle").

## Context

Issue #316. The gates refuse a fix that changes a path a base symlink
leads a runner path through (ADR-079 D4, `runner_paths::check` in
`crates/boneli-verifier-replica`). The resolution is lexical. It starts
in the link's folder and, once it leaves the tree, stands in the
container's root, where the pod mounts the tree at `/workspace`. There
the name `workspace` enters the tree again; any other name ended the
resolution, and the link then did one of two things:

- if a component still to resolve was `..` or `workspace`, it may come
  back into the workspace, and every fix on that base was refused;
- otherwise it failed closed: it counted as related to every runner
  path, but only its own path and the paths it entered before that step
  were protected.

**The issue's example is refused already.** `.env -> /proc/self/cwd/cfg`
with the runner path `.env` sits *at* a runner path, so the second rule
of `check` refuses every diff on that base ("symlink 0 of the base is at,
above or beneath the runner path"). It stays a regression test
(`link_back_through_proc_at_a_runner_path_is_refused`).

**The gap is a link elsewhere in the tree.** Base links `a -> x`,
`x/b -> ../y` and `p/q/l -> /proc/self/cwd/a/b`, with the runner path
`y`. In a pod whose reader's working folder is the workspace's root,
`p/q/l` reads `y`. A fix that retargets `a` sends `p/q/l` elsewhere. `a`'s
own target `x` is not related to `y`, and `p/q/l` failed closed with
nothing entered, so `check` returned `Ok(())` on main. The same held with
`/dev/fd/3/a/b` and with `/app/a/b`, standing for a link of the image.
The planted tests of this ADR fail on main for that reason.

**The ways back.** `crates/boneli-sandbox-linux/src/pod.rs`, `mounts()`,
gives every container its own tmpfs `/tmp`, its own procfs `/proc` and a
`Mount::Dev` `/dev`; only the first container gets `/workspace` and the
dependency binds beneath it. `crates/boneli-sys/src/mount.rs`,
`DEV_LINKS`, puts `fd -> /proc/self/fd` and `stdin`, `stdout`,
`stderr -> /proc/self/fd/{0,1,2}` into that `/dev`. Everything else in
the container's root comes from the image's layers, which the checkout
does not hold. So a link that leaves by a name other than `workspace` can
come back through `/proc` (a working folder, a root, a descriptor),
through the `/dev` links into `/proc/self/fd`, through a link the image
holds, or through a link something wrote into `/tmp` or `/dev/shm`. Where
it comes back is unknown: the reader's working folder, an open
descriptor or an image link's target. A change above an unknown point can
be any change, so no refusal narrower than "every diff" is sound without
knowing the pod.

## Decision

### D1. The rule

In `resolve_base_link`, a step in the container's root into any name
other than `workspace`, compared exactly, ends the resolution with
`Unresolved::MayComeBack`, whatever follows; so does a resolution that
ends in the container's root (D2). A target the resolution
cannot follow (not UTF-8, over 4,095 bytes, or past the 40th
substitution; the bounds are ADR-079 D4's, from Linux's `ENAMETOOLONG`
and `ELOOP`) gives `MayComeBack` too when it is absolute. `check` already
turns `MayComeBack` into a refusal of every diff on that base, an empty
one included, so both gates end in a `JobFailure` before any pod. The
detail names the link's index and path and the first runner path, never
a byte of its target. With no runner paths nothing is refused, as
everywhere in ADR-079 D4.

This closes `/proc/self/cwd` and every other `/proc` link, the pod's
`/dev/fd`, `/dev/stdin`, `/dev/stdout` and `/dev/stderr`, the writable
`/tmp` and `/dev/shm`, and every link of the image, without the check
knowing the image or the mounts. The same rule applies wherever the step
happens: at the target's start, after a `..` past the tree's root, after
a re-entry at `/workspace` and in any link of a chain.

### D2. A link into the container's root, and what still fails closed

- **A target that ends in the container's root with nothing pending**
  (`/`, `/..`, `/workspace/..`, `..` at the tree's root, `../../..` from
  `p/q/l`) is `MayComeBack` too. Its target names no way back, but a
  reader does not stop at the link: it reads a path beneath it, and
  beneath a link to `/` every name of the container's root is open,
  `proc` included. With `a -> x`, `x/b -> ../y` and `m -> /` in the base,
  a reader of `m/proc/self/cwd/a/b` whose working folder is the
  workspace's root reads `y`, exactly as a reader of `m/a/b` does under
  `m -> /proc/self/cwd`, which D1 refuses. A fix that replaces `a` by a
  folder holding `a/b`, or retargets `a` to an added `evil/b`, changes
  what it reads; the kernel confirmed both (review run 1 of PR #322).
  The paths the resolution entered before the root are still given to
  the caller, as for every `MayComeBack`.
- **A relative target that cannot be followed and has neither `..` nor
  `workspace` left** still fails closed. Its components are names in the
  tree. Without a `..` such a path leaves the tree only through a base
  link whose own target leaves it: one of its components, such as `m` in
  `l -> m/proc/self/cwd/<bytes that are not UTF-8>` with `m -> /`, or a
  link a component's chain of links reaches. `check` resolves that link
  on its own, and by D1 or by the bullet above it is `MayComeBack` and
  refuses every diff on the base.
  So the link that holds the unfollowable target protects its own path
  and the paths it entered, as ADR-079 D4 has it, and the way out is
  refused through the link it passes. A fix can still add a link at a
  component the unfollowable target never entered (`l -> m/<bytes>` with
  a plain folder `m`, and a fix that turns `m` into a link out of the
  tree), but every path a reader of `l` reaches then ends in the name
  that is not UTF-8. A fix cannot carry such a path (ADR-018 D5), the
  open may not write one (ADR-079 R5), and content under such a name in
  the base is frozen; what is left is bytes written outside the tree
  while the tests run, which is #299's scope (review run 2 of PR #322).

This is the only `FailsClosed` result left; it never leaves the tree by a
name.

### D3. Cost

**Per base, derived.** Before, a base link such as `/usr/lib/x` or `/`
refused only a diff at, above or beneath the link (it enters no path
before it leaves). Now both gates end in a `JobFailure` before any pod on every
base that holds it: no reproduction and no fix can be verified there. The
refusal costs no pod time and 0 µUSD for the verifier. As a yardstick,
Cal.diy's one base link into a runner path was touched by 0 of its 4,986
fix commits (ADR-079 D4); one link out of the tree at its root would
refuse all 4,986.

**Prevalence, measured at planning (2026-12-16).**

- Sample: the top 100 TypeScript and the top 100 JavaScript repositories
  on GitHub by stars, 200 distinct.
- Method: each default branch's tree, read recursively through the
  GitHub API; 197 trees were complete and 3 truncated by the API (their
  counts are lower bounds). Every symlink's target was read and resolved
  by this rule's algorithm: link substitution, `..` past the root standing
  in the container's root, re-entry at `workspace`.
- Result: 50 repositories hold at least one symlink, 398 in all; 347
  targets contain `..`, none is absolute, and all 398 resolve to a path
  in the tree: 0 take another name in the container's root and 0 end in
  it. So 0 of 200 repositories would be refused, by D1 or by D2's first
  case (the measurement's own resolver reports the two apart; recounted
  from its output after review run 1 of PR #322).
- One-sided 95 % upper bounds, from 1 − 0.05^(1/n) with 0 events: 1.49 %
  of repositories (n = 200), 5.82 % of the repositories that hold a
  symlink (n = 50), 0.75 % of links (n = 398).
- Caveats: heads only, while a gate's base is a past commit; the sample is
  ranked by stars.

**The shipped replicas** do not change: none of Cal.diy's 7 base links
leaves the tree (`change_at_an_unrelated_base_link_passes` pins them),
Documenso has none, and Twenty's tree at the commit PR #295 pins has one,
`AGENTS.md -> CLAUDE.md`.

What a higher cost would mean: if a measured share of real bases held
such a link, those repositories could not be verified at all, and the
rejected alternative 1 below becomes worth its size (see its reopen
trigger).

### D4. The acceptance step, and how a new replica is checked

The replica acceptance driver (`tests/replica/driver.rs`, through
`open_check::Judge::base_links`) runs `runner_paths::check` itself on the
replica's base: `Git::patch_between` of the checkout and itself (no
change, every base link) against the replica's runner paths, which must
pass. It prints the number of base links. A new replica whose base holds
a link that leaves the workspace therefore fails its acceptance with the
gate's own detail, before any gate runs on it. For this
`runner_paths::check` and its module are public; the crate-private items
of the module stay crate-private.

## Consequences

- A repository whose base holds a link out of the tree by any name but
  `workspace`, or one that ends in the container's root, cannot be
  verified at that base; the `JobFailure` names the
  link and this ADR. Measured at 0 of 200 repositories (D3).
- The base-link rule no longer depends on the image or the mounts of the
  `Sandbox` adapter: another adapter's `/proc` or `/dev` changes nothing.
- No port, contract clause or crate changes; the in-memory adapters and
  the replay gate are unaffected.
- **Known limits.**
  1. **Links inside sealed dependency folders.** A way back that does
     not pass through the container's root is still unseen: a link in a
     dependency folder the replica seals and binds beneath `/workspace`.
     Cal.diy's prepare step makes `node_modules/.vite-temp ->
     ../.vite-temp` (in `replicas/cal-diy.toml`), and Yarn's
     `nodeLinker: node-modules` with workspaces puts links in
     `node_modules` that point back into `packages/` (Yarn's documented
     behaviour, not read from the sealed tree). A base link whose lexical
     resolution goes through `node_modules/...` is treated as a plain
     path of the tree, so a path a sealed link leads it to is not
     protected. Planned closure: #321, which needs the dependency mount
     points and their links from the `Replica` port. Closed by ADR-121
     without either.
  2. **Links the pod's open adds inside the workspace.** A setup or data
     step may create a link the checkout does not hold, such as `m -> /`;
     a base link `p/q/l -> ../../m/proc/self/cwd/a/b` then comes back
     into the workspace through it, and `check` reads `m` as a plain
     folder. ADR-079 R4 compares added paths by name only, so the gate
     does not see it either. The same holds with no root involved (an
     added `gen -> a` under a base link `cfg -> gen/b`). Present on main
     before this ADR (review run 2 of PR #322, confirmed with real
     symlinks). Planned closure: #321, widened at #316 STOP 2 to every
     link the checkout does not hold. Closed by ADR-121.
  3. **A link leading to a folder that holds a protected link.** Each
     base link is resolved from its own target only (ADR-079 D4), so with
     `a -> x`, `x/b -> ../y`, runner path `y` and a reader of `a/b`, a fix
     at `a` passes. It needs no way out of the tree and is present on main
     before this ADR (review run 1 of PR #322). Planned closure: #325.
     Closed by ADR-121.

## Alternatives considered

1. **The image's links and the pod's mounts through a new `Replica` port
   method**, so the check follows a way back it can see. It keeps an
   ordinary link out of the tree cheap. Rejected on cost: a port method,
   a contract clause and its mutant, adapter code that merges the image's
   layers and a model of the pod's mount table, while its only benefit is
   a lower cost for repositories that hold such a link, measured at 0 of
   200 (D3). It would still have to give up on `/proc` and `/dev`, whose
   targets depend on the reader. Reopen when the first real repository's
   base is refused by this rule: the `JobFailure` names the link.
2. **Only `/proc` and `/dev` as ways back**, image names left to fail
   closed as before. Rejected: an image link can lead anywhere, and the
   verifier does not see the image.
3. **Lexical following outside the tree.** Rejected in ADR-079 D4, and the
   reason holds: a folder of the image may itself be a link (`/var/run`),
   so `x/..` outside the tree need not be the folder above `x`.
4. **Suffix matching on the unknown re-entry point** (protect every path
   that ends like the rest of the target). Rejected: a change above an
   unknown point is any change, so a suffix protects too little.
5. **An exception for the pod's device nodes** (`/dev/null` and the
   like). Not taken: 0 of the 398 measured links target `/dev`, and
   another `Sandbox` adapter's `/dev` is not the verifier's to assume.
6. **An operator allow-list of targets.** Not taken: no measured need, and
   it would be a second place to get the rule wrong.

## Accept when

The planted tests are green and fail on main, and `replica-acceptance` is
green on x86_64 and arm64 with the base-link step `ok` on Cal.diy and
Documenso.

Met: run 49797778585 on the PR's first head, before D2's first case
moved from `FailsClosed` to `MayComeBack`. That move changes no verdict on
either replica, whose links all resolve inside the tree (D3).
