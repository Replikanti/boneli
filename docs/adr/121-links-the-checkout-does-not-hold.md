# ADR-121: A fix may not change what a link the checkout does not hold could be led by

- Status: accepted
- Date: 2026-12-23

Amends ADR-079 D2 (two rules more after a pod's open) and D4 (two rules
more before any pod). ADR-079 stays unchanged as a file.

## Context

Issues #321 and #325. The gates refuse a fix that changes a path a base
symlink leads a runner path through (ADR-079 D4, ADR-088). That check
resolves each base link over the base tree, so it sees only the links the
checkout holds, each from its own target. A lookup in a pod passes other
links too:

- **Links in the sealed dependency folders.** With the base links
  `shared -> real` and `real/entry.js -> ../runner/entry.js`, a sealed
  `node_modules/cfg -> ../shared` and a reader of
  `node_modules/cfg/entry.js`, the runner loads `runner/entry.js`, a
  runner path. A fix that retargets `shared` sends it elsewhere.
- **Links the pod's open adds.** The same through `gen -> shared` made by
  a setup step, or through `m -> /` and `m/proc/self/cwd/shared/entry.js`.
  ADR-079 R4 compares the added paths of a later pod with pod B's by name,
  so it does not see a link whose target changed either.
- **A base link to a folder that holds a protected link** (#325): a reader
  of `shared/entry.js` itself, with no unseen link at all.

`crates/boneli-acceptance/tests/verifier/links.rs` plants these on the real
kernel, eight fixes in all. On main every one of them ended the fix gate
as `Pass`, on x86_64 and arm64, beside the honest fix (run 51204095252 of
the tests alone, before any rule of this ADR).

The issue's own shape for a closure was to list the sealed links through
the `Replica` port and to follow them as base links are followed.

## Decision

The gates do not look for the links the checkout does not hold. They
freeze what such a link could be combined with. The image, the sealed
layers and the kernel's links are the same in every pod of a gate, so a
lookup that ended at a runner path in pod B can end elsewhere in the fix's
pod only if the fix changes a symlink of the base, puts something else
where a folder was, or makes the open leave other links or other folders.

"The base" is the base checkout, "the fix" the fix's patch against it.

### D1. Before any pod: K1 and K2

`runner_paths::check_link_structure`, called for the fix's patch right
after `runner_paths::check`:

- **K1.** A fix with a change at a path that is a symlink of the base is
  refused, whether it retargets, removes or replaces the link.
- **K2.** A fix that puts an entry (file, symlink, gitlink) where the base
  has a folder is refused. The patch alone shows it: a change at `p` has an
  `after` side, and another change beneath `p/` has a `before` side.

Both end in a `JobFailure` before any pod, whose detail names the rule and
the change's index, never the agent's path or a target. With no runner path
they refuse nothing, like the rest of ADR-079 D4. `check_inputs` (ADR-116)
runs the same code, so `BuildCase` refuses such a case before its first
push. The test's own diff needs neither rule: it is one new regular file
(ADR-065 D4).

A symlink at a name the base lacks and a regular file of the base that
becomes a symlink pass both rules; the existing rules judge them.

### D2. After the open of the pods T, F, T2, F2 and D: R7 and R8

`open_writes::judge_open`, after R4 and like it only against pod B's open:

- **R7.** The symlinks the open added are exactly those pod B's open
  added, by path and by target bytes. A new, a missing or a retargeted
  link, or a file in a link's place, fails the job. A generated folder is
  no exemption, although R4 allows any path there: a link in one may be on
  the way of a lookup that starts anywhere.
- **R8.** Where pod B's open made a folder (above a path it added or a node
  the export skips, or an empty folder it left), the pod's checkout has no
  entry, unless this open made that folder too. The exception is for a
  gitlink: git lists it as an entry of the checkout, but the workspace does
  not hold it, so the open can still make its folder. A file or a symlink
  at such a path cannot pass, since the open could not have made the folder
  there.

The details hold the pod, the rule and counts. `Git::changes_between`
reports the added symlinks with their targets (`added_links`) for this;
the two sides it compares hold the kind and the bytes already, so it costs
no further read. The ports `Replica` and `Sandbox` do not change.

Pod B is the reference because it is opened from the base checkout with no
byte from the agent, as for R4. The reproduction gate opens one pod and
has no reference, so R7 and R8 do not apply there; its diff is one new
regular file.

### D3. Why this covers every link nobody listed

**Claim.** Take any path and any folder to start from, and let the lookup
end at a tracked file `t` in pod B. If K1, K2, R7 and R8 pass and the fix
does not change the entry at `t`, the same lookup in a pod with the fix
ends at `t` or fails.

Compare the two lookups step by step. As long as both stand in the same
folder, the next name is one of these:

- a symlink of the base: the same with the fix (K1), and the open does not
  change it (ADR-079 R1);
- a symlink the open made: the same (R7);
- a folder: still a folder, or gone. If the base tracks files beneath it,
  K2 keeps any other entry from its place; if only the open makes it, R8
  does;
- `t` itself, by the condition;
- a file or a link of the image or of a sealed layer, or one of the
  kernel's links: no byte of it is the fix's.

So both take the same step, or the one with the fix finds nothing. `..`
needs no case of its own, since both stand in the same folder when they
take it.

**The condition on `t`** does not weaken the rule for the runner. ADR-079
D4 and ADR-065 D5 refuse any change at, above or beneath a runner path, so
a runner path is never a `t` the fix changed. For any other file at the end
of such a link the gate does what it does for a link it can see: a fix may
edit the file, and it may turn it into a symlink. What the runner loads
through an unseen link must therefore be listed by its real path. D4's
step fails when a base link that passes a sealed folder or a link the open
made ends at a file that is not listed, or at a folder that holds one.

**What is not compared: the code checks.** R7 and R8 judge the state at the
end of the open, and no test run starts before that. A code check with
`after_setup = true` runs earlier, between the setup steps and the data
steps (ADR-075 D3). If a fix can change what setup links, that check can
read a diverted link which a data step then puts back, and R7 finds equal
links. What covers this is ADR-075 known limit 4, not R7: the operator lists
every file setup executes or loads as configuration in the check's
`config_paths`, so a fix that changes one is refused before any pod. A check
with `after_setup = false` runs before any step of the open and meets no
link the open made.

The argument uses no order of resolution, no hop limit and no bound on how
many links are read, and it holds for chains, for loops (they fail in both
pods), for a link to `/` and for `/proc/self/cwd`. A program that folds
`..` itself, as Node's `realpath` does, reads the same targets in both pods
and so asks the kernel for the same paths.

**Checked by enumeration.** The unit test
`unseen_links::lookups_reach_the_same_file_or_nothing` builds 40,000 small
trees with a fixed seed: base, sealed and open-added links with `..`,
loops, links to the root and to the working folder, and a random fix. Every
lookup of a fix the rules pass must end at the same file or nowhere.
The count follows from the rarest rule: the first case that only one rule
stops is the 54th for K1, the 1,555th for K2, the 4,392nd for R7 and the
10,728th for R8, so the test fails when any of the four stops working, and
the rest is room for an edit of the generator. `every_rule_is_needed` leaves
out K1, K2, R7 and R8 in turn and requires a counterexample each time that
the rule left out refuses and no other does, so none of the four follows
from the other three. The trees found one error in the first form of the
claim, which lacked the condition on `t`.

### D4. The acceptance step for a replica

`tests/replica/unseen_links.rs` lists every symlink beneath each dependency
mount of the main pod and follows it over the base's, the sealed and the
open's links. Per mount it prints how many there are, dangle, lead back
into the workspace, and of those lead at, above or beneath a runner path,
to a folder or to nothing. It fails when a base link passes through a mount
or through a link the open made, and ends in the workspace outside every
mount at a tracked file no runner path covers, or at a folder with such a
file beneath it. For a folder every tracked file beneath it has to be
covered, not only one: the link does not show which of them the runner
loads. A link beneath the folder, of the base or of the open, is followed
too, and so on, since the reader may take it: a sealed `nm/cfg -> ../real`
with the base link `real/entry.js -> ../lib/entry.js` needs
`lib/entry.js` covered. The remedy is a runner path for the folder or for
each file, which refuses fixes there; no shipped replica has such a link.
Two opens of the base must add the same links, or every gate on the replica
would fail by R7. On Twenty it prints counts only (ADR-077 D7).

**A limit of the step:** the walk ends where it comes into a mount again. A
sealed link further on is not followed, so what it leads to is not counted.
With the base links `tools/cfg -> ../nm/cfg` and `real/pkg -> ../nm/pkg` and
the sealed links `nm/cfg -> ../real` and
`nm/pkg/entry.js -> ../../lib/entry.js`, `tools/cfg/pkg/entry.js` is
`lib/entry.js`, and the step is green without a runner path for it. The
gates do not depend on the step: K1, K2, R7 and R8 hold for this shape as
for any other, and what is lost is the hint that `lib/entry.js` may have to
be listed. The step names `nm/pkg/entry.js` among the sealed links that lead
back, unless the output is redacted. Going on inside a mount was rejected: a
base link to a whole `node_modules` folder would then need every file of
every workspace package covered, which no list can do without refusing the
fixes themselves. The shipped replicas have no base link through a mount
(below), so for them nothing is missed.

## Cost

**K1**, measured at planning:

- 1 of the 4,986 fix commits of ADR-075's corpus on Cal.diy changes one of
  the 7 symlinks its pin holds (0.02 %; one-sided 95 % upper bound 0.095 %,
  derived). That commit
  changes no code, so the fix gate could not pass it anyway (ADR-108 D2).
- 1 of the 769 merged human pull requests of ADR-013 retargets a link into
  the tree (0.13 %; upper bound 0.62 %, derived).

**K1 and K2 over the history**, measured on 2026-12-23 over the same
corpus (16,072 non-merge commits up to the pin, 4,986 of them fixes; trees
only, no rename detection; workflow run 51207258347, on a branch deleted
since). Here K1 counts every symlink a commit's own parent held, so a link
removed before the pin counts too:

| Rule | All commits | Fix commits | Of 4,986 | One-sided 95 % upper bound |
|---|---|---|---|---|
| K1 | 1 | 1 (`642c3858`, the one above) | 0.02 % | 0.095 % |
| K2 | 1 | 0 | 0 % | 0.060 % |
| K1 or K2 | 2 | 1 | 0.02 % | 0.095 % |
| Empties a folder (known limit 1, not refused) | 463 | 39 | 0.78 % | 1.02 % |

**R7 and R8** cost no pod and no read; the comparison is within the time of
the judgement the acceptance prints. R7 also costs honest fixes: where setup
makes one symlink per package or per module in a generated folder, a fix
that adds or renames one makes the open leave another set of links. R4
passes any path in a generated folder, so such a fix could be verified
before; R7 refuses it (`link_in_a_generated_folder_is_compared` pins this).
The rate is not measured. No shipped replica's base open adds a symlink
(below), so on them it takes a fix that makes setup create its first one.

**The shipped replicas**, measured by D4's step (run 51212575628, the same
counts on x86_64 and arm64), summed over each replica's dependency mounts:

| Replica | Mounts | Sealed symlinks | Dangling | Back into the workspace | Of those at, above or beneath a runner path | Base links | Of those through a mount | Links an open adds |
|---|---|---|---|---|---|---|---|---|
| Cal.diy | 12 | 366 | 0 | 117 (115 to a folder, 2 to a file) | 5 | 7 | 0 | 0 |
| Documenso | 3 | 133 | 0 | 17 (all to a folder) | 1 | 0 | 0 | 0 |
| Twenty | 7 | 221 | 0 | 9 (all to a folder) | 7 | 1 | 0 | 0 |

So no base link of a shipped replica leads through a sealed folder or a link
an open made: AC 1's situation does not occur on them, and no runner path is
missing for it. That no sealed link dangles is no all-clear for known limit
2, which the 115, 17 and 9 links to a folder fall under as well. The opens
add 1,176, 177 and 7,888 paths and no symlink, so R7 compares two empty
lists there today. The 5, 1 and 7 links at a runner path are the ones the
first alternative below would have to follow. The whole check of an open
took 0.48 to 0.62 s on Cal.diy with R7 and R8, against 0.60 to 0.63 s before
them (ADR-089, M1), and D4's step 0.28 to 1.67 s per replica.

**The 1 % line.** The plan stopped the rule and returned it to the operator
if K1 and K2 together refused more than 1 % of the corpus' fix commits. The
number is a choice, not a measurement: ten times K1's upper bound, and well
below the 4.7 % of fix commits the per-fix probe leaves inconclusive
(ADR-091). At a higher rate the gate would give up more honest fixes for
this gap than for its most expensive existing check.

## Consequences

- An honest fix that changes a symlink of the base or replaces a folder by
  a file ends as a `JobFailure` and cannot be verified. The rates are above.
- A replica whose setup leaves links that differ between two opens, such as
  a lock link that holds a process id, fails every fix gate by R7. That is
  fail closed and shows at the replica's acceptance.
- An honest fix that makes setup leave one symlink more, fewer or elsewhere
  ends as a `JobFailure` too, in a generated folder as anywhere (see Cost).
- #325 is closed by K1 with no code of its own: its example retargets a
  base link. Cases `l1` and `l2` (a chain of three) pin it. The narrower
  rule #325 sketched, to follow every base link a base link's target meets,
  is not built.
- ADR-088's refusal of a base whose link leaves the tree stays as it is. K1
  may make a narrower rule possible there; at 0 of 200 repositories nothing
  asks for it.
- **Known limits.**
  1. **A folder the fix empties.** Where an unseen link enters a folder and
     the reader leaves it again by `..`, removing every file in the folder
     makes the lookup fail. That one lookup finds nothing, never content the
     fix chose. The reader may go on, though: one that treats a missing
     preload as fine runs without it, and one that falls back to a second
     path ends at a file the same fix may have edited, which the base never
     loads. **Closed by the operator's list**: ADR-065 D2 asks for the runner's
     configuration and the files that would replace it, and a fallback is
     one, so it is a runner path and D5 refuses the edit. No step checks
     that the list has them. 39 of 4,986 fix commits (0.78 %) empty a folder
     at all.
  2. **A name that is absent on the base.** A fix can add a name the runner
     looks for and does not find on the base; no rule here refuses a new
     file. Two kinds of unseen link lead to such names:
     - one that dangles into the workspace: the fix adds what it leads to;
     - one to a folder: with a sealed `node_modules/cfg -> ../packages/cfg`,
       the runner path `packages/cfg/setup.ts` and a runner that tries
       `setup.mjs` before `setup.ts`, the fix adds
       `packages/cfg/setup.mjs`. Nothing dangles.

     **Closed by the operator's list**, for a name behind a link as for any
     other: absent names the runner tries before the listed one are runner
     paths (ADR-065 D2), by their real path, and D5 refuses a fix that adds
     one. Cal.diy lists `vitest.config.ts` for this reason and Twenty the
     names a resolver finds first (ADR-077 D6). D4 prints how many sealed
     links lead to a folder and to nothing, and names them where the output
     is not redacted, but it cannot know the names a runner tries.

     **Closed on Documenso by 29 more runner paths.** Its list lacked names
     that a fix could add and that the runner's own process then loads
     (older than this ADR). `lingui.config.ts` imports
     `@documenso/lib/constants/locales` with no extension, through the
     sealed link `node_modules/@documenso/lib`, and that file imports `zod`.
     Each row was planted on a copy of the layout, and a trace of the run's
     file lookups gave the names to plant (2026-12-23, run 51273862468, on a
     branch deleted since). The copy had the lockfile's versions of the
     packages that choose the names (`@lingui/conf` 5.9.5, jiti 2.6.1, vitest
     4.1.12, vite 7.3.7 and the macro plugins), but `@lingui/core` 5.9.5
     where the lockfile gives `packages/lib` 5.6.0, and Node 22.24 where the
     replica has Node 24:

     | Added by a fix | What happened | Now refused by |
     |---|---|---|
     | `locales`, `locales.js`, `.mjs`, `.cjs` beside `locales.ts` | loaded instead of it (nine other names were not, run 51242006653) | a runner path each |
     | `zod` in `packages/lib/constants/node_modules` or `packages/node_modules` | loaded instead of the sealed one | the two folders as runner paths, which cover all beneath them |
     | `zod` in `packages/lib/node_modules` | loaded on the copy | nothing needed: the folder is sealed, and its mount covers what the fix adds there |
     | `vite-plugin-babel-macros` in `packages/node_modules` | loaded by `vitest.config.ts`, if it has a `package.json` | the same folder |
     | `.config.` with `json`, `yaml`, `yml`, `js`, `ts`, `cjs`, `mjs` in the root | cosmiconfig 8.3.6 reads its own options there: a script runs, and a data file names another Lingui configuration | a runner path each |
     | `.postcssrc`, its nine extensions and the six of `postcss.config` in the root | vite runs it, or the plugin it names, at every start | a runner path each |
     | `exports` in `packages/lib/package.json` | sends the import to another file | ADR-065 D5's name rule, before this ADR |
     | `paths` and `baseUrl` in five `tsconfig` or `jsconfig` files | no import went elsewhere | not needed |

     The other absent names the trace showed are refused by name
     (babel-plugin-macros' own and `package.json`), listed before (`.env`
     and its three variants) or ran no planted code: `.pnp.*`, `lerna.json`,
     `pnpm-workspace.yaml`, `public`, `.browserslistrc` and `browserslist`.
     The last two can name a package, but only one in a `node_modules`
     folder, and the root one is sealed. One more did run planted code, the
     snapshot file of the test (`__snapshots__/<test>.snap`): vitest
     evaluates it, for a test that takes no snapshot too, but in the worker
     that runs the test and not in the runner's own process (run
     51299529982). A fix's code runs in that worker anyway, so the file is
     no runner path.

     The cost: 0 of Documenso's 1,287 fix commits up to the pin (3,799
     non-merge commits) touch one of the 29 paths, by the method of the
     table above (one-sided 95 % upper bound 0.23 %, derived; the same run).

     **What stays open.** The trace holds for the versions pinned today and
     for one test file with a macro, not for a later base. What the code
     under test loads is not the runner's (ADR-065 D2).

     **Closed on Cal.diy by 16 more runner paths**, the same PostCSS names.
     Its `vitest.config.mts` sets no `css.postcss` and the root holds no
     PostCSS configuration, so a fix could add one (older than this ADR; the
     operator decided on 2026-12-23 to close it here). Each name was planted
     in the root of the real repository at the replica's pin, installed from
     its lockfile as the replica installs it (vitest 4.1.8, vite 6.4.2,
     `yaml` 2.8.3, jiti 2.6.1) in the replica's image (Node 22.23.5), with
     the unit suite's vitest options on one test file (2026-12-23, run 51300396500,
     on a branch deleted since). All 16 ran planted code in the runner's own
     process while the 22 cases stayed green: the twelve scripts themselves,
     the four data files through a plugin they name. The controls did not:
     the seven `.config.*` names in the root, and a PostCSS configuration in
     `packages`, in `packages/features` or beside the test. So those names
     are not listed. In the same run's trace the absent names in the root
     were the 16, the seven listed before and `lerna.json`,
     `pnpm-workspace.yaml`, `public` and `workspace`, and code planted at
     these four did not run (run 51301346222). The packages
     `setupVitest.ts` imports are looked up in absent `node_modules` folders
     too, and ADR-075's name rule refuses a fix there, since Cal.diy has code
     checks.

     The cost: 0 of the 4,986 fix commits of the corpus above touch one of
     the 16 names, and 3 of all 16,072 commits do, each at
     `postcss.config.js` (one-sided 95 % upper bound for a fix 0.060 %,
     derived; run 51299529982). The list was to go back to the operator above
     0.1 %, a line set before the count. The number is a choice: a tenth of
     the 1 % line above, and about as low as this corpus can show, since
     even 0 hits leave a bound of 0.060 %.

     **Twenty needed nothing.** Its list already holds 96 PostCSS names and
     14 `.config.*` names, traced for ADR-077 D6, and the trace of its
     acceptance finds no absent name that is not covered, on x86_64 and
     arm64 (run 51274520145).
  3. **Unchanged.** Links made while the tests run (ADR-065 known limit 2)
     and the contents of generated files (ADR-079 known limit 2).

## Alternatives considered

1. **List the sealed and added links through the `Replica` port and follow
   them as base links.** The issue's shape. It would refuse only the fixes
   that touch a path on such a way. Rejected: it needs a port method, its
   contract clause and mutant, and a walk in the adapter; it cannot run
   before a pod exists, since all three shipped replicas find their sealed
   folders during prepare; it would refuse every change beneath a
   `packages/<x>` folder that holds a runner path and that a workspace link
   leads to, which is where fixes are made; and it still could not follow
   `/proc`. Its benefit is the honest fixes K1 and K2 refuse, at the rates
   above.
2. **Read AC 1 of #321 as "any change to the file the link ends at".**
   Rejected at STOP 1 by the operator: the gate does not do it for a link
   it can see, and a file the runner loads is listed as a runner path.
3. **Only K1 and K2.** The open runs code of the tree, so a fix to a setup
   script changes the links it makes without touching a link of the base
   (cases `o3` and `o4`).
4. **R7 for links outside generated folders only**, as R4 exempts paths
   there. Rejected: a generated folder is where setup steps leave links,
   and a reader reaches them like any other.
5. **R8 without its exception.** Simpler by one set, but a base with a
   submodule whose folder the setup fills would fail every gate.

## Accept when

- The planted cases end as `Pass` on main and as `JobFailure` with the
  rules, on x86_64 and arm64, with the control `Pass` on both. **Met:** runs
  51204095252 (main's rules) and 51212575579 (six cases refused with no pod,
  `o3` and `o4` at pod F's open with no run in it).
- `replica-acceptance` is green on both architectures, with D4's counts in
  this file. **Met:** run 51212575628.
- K1 and K2 together refuse at most 1 % of the corpus' fix commits.
  **Met:** 0.02 %.
