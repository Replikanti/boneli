# ADR-116: The verifier's pod-less rules before a case's first push

- Status: proposed
- Date: 2026-12-22

## Context

`BuildCase` (ADR-100, D6) pushes a case's two branches before the
verifier's own rules that need no pod see the case. Those rules run in
step 9 of ADR-100 D6, inside the first verifier call that holds what
they judge: the oracle's shape, its runner paths, the base-link rule
(ADR-079 D4, ADR-088) and the snapshot-file rule (ADR-104 D4) in the
pre-check; a fix path that is not UTF-8, the fix's runner paths, the
excluded files (ADR-065) and the configuration names a fix may not
touch (ADR-075, ADR-077 D6) in the first fix gate. A case one of them
refuses therefore costs two pushed branches, one prepare of the
replica, and for the fix's rules the pre-check's pod as well; its next
run stops at the base push (`AlreadyPushed`) until the operator deletes
both branches or the author gives the case a new id (ADR-100 D11,
"Repeat runs"). ADR-100 named the missing piece: an entry into the
verifier that opens no pod (#403).

The rules need three values of the replica: its runner paths, its
excluded files and its declared code checks. The `Replica` port gives
them only for a prepared layer (`runner_paths`, `excluded_files`,
`code_checks` take a `PreparedId`), and preparing runs a pod. Both
adapters compute all three from the configuration alone: the pod
adapter from its loaded `Config` (`boneli-replica-toml`, `pod.rs`), the
in-memory adapter from the script the configuration names.

## Decision

### D1. A new step 8 in `BuildCase`

`run(id)` takes eleven steps. The new step 8 comes after truth (step 7)
and before the pushes: `CaseRigs::check_inputs(view, git, B0, test,
fix)`, where `B0` is the checkout the base branch will carry, `test` the
oracle's diff and `fix` the validation patch, exactly the two diffs
step 10 hands the verifier. The old steps 8 to 10 (the pushes,
validation in the rig, `write_built`) are steps 9 to 11.

A failure of step 8 is `BuildCaseError::Verifier { call:
VerifierCall::Inputs, .. }`, so its side comes from the failure's
origin as for every verifier failure (ADR-087): a refusal by a rule is
`Workload`, the author's; a port error carries no origin, `Unknown`; a
`Host` origin is the host's.

**What a failure leaves** (amends ADR-100 D6). Every refusal of steps 1
to 8 leaves nothing: no branch, no rig, no record, so a corrected case
builds on the next run. A case whose branches an earlier build left and
which the rules now refuse ends with the rules' refusal, not
`AlreadyPushed`, since nothing is pushed before them
(`refused-before-the-push-over-branches`). Step 10 still runs every rule
again: a verifier call trusts nothing of an earlier one (ADR-065). A
refusal by a pod-less rule in step 10, after step 8 passed, is reachable
only when the pushed base differs from `B0`, which D4 rules out for every
adapter that passes the `Git` contract; the scenario
`refused-by-the-verifier` keeps that path pinned (both branches stay, the
next run is `AlreadyPushed`).

**Repeat runs** (amends the consequence of ADR-100 D11). A case refused
by the verifier's rules that need no pod has pushed nothing and builds
on the next run once corrected, as a case the core refuses does. Only a
refusal in a pod (the oracle passes on the base, a fix gate fails) keeps
the branches.

### D2. The same rules, the reproduction gate's first

`boneli_verifier_replica::check_inputs(git, replica, config, base, test,
diff)` runs the reproduction gate's pod-less rules on `base` with `test`,
then the fix gate's with `diff` and `test`, each in its gate's order. It
does not copy them: the gates themselves run the same two functions,
`reproduction::rules` and `fix::rules` (with `fix::base_rules`, which the
base check of #338 shares), over a crate-private `RuleInputs`. The gates
read the three values from the prepared layer through the port, each when
a rule first needs it, with the step names they had (`Prepared`);
`check_inputs` from `Replica::gate_inputs(config)` (D3). So a case both
gates refuse is named by the reproduction gate's rule, as the pre-check
comes first in step 10 (`inputs_judge_the_oracle_first`), and the
verdicts agree on every row of the rule table and the pass table: the
same detail and origin as the gate's failure before its first pod, or a
pass where both gates reach a pod (`pod_less_rules_agree_with_the_gates`,
13 refused rows, one per rule and form, and 4 passing ones). A drift
guard in `input_refusals_are_the_workloads` requires every refusal the
source scan marks `Workload` to sit in one of the three shared functions,
so a pod-less rule written inline in a gate's body fails.

The rules judge `B0`, not the source commit: an injected case whose
injection adds the oracle's default snapshot file is refused before any
push, while the same oracle and fix pass on the source commit
(`injected_case_is_judged_on_its_base_tree`, and `case-0006` of
`case::fixture_end_to_end`).

In both gate calls `Git::snapshot` moved after `Git::files` and the
snapshot-file rule, so the rules take no snapshot and a gate refused by
one no longer pays for it. Verdicts on inputs do not change; which fault
surfaces first does (the call-order tests and the scan's fault walk follow
it). This also moves `Replica::check_commands` after the base listing and
the snapshot-file rule in the fix gate, so on a base that holds the
oracle's snapshot file a `check_commands` fault is now reported as the
author's snapshot-file refusal rather than as a fault with no origin. The
TOML adapter's `check_commands` fails only on `UnknownPrepared`, so the
shipped adapter does not reach this order difference.

### D3. The seam and the port operation

`CaseRigs::check_inputs(&self, view, git: &dyn Git, base: &CheckoutId,
test, fix) -> Result<(), JobFailure>` gets `BuildCase`'s own `Git`: `base`
is a checkout of that port, so no handle has to live in a second Git
instance, and a root with no Git of its own still judges
(`check_inputs_uses_the_given_git`). It opens no pod and prepares
nothing. `test` and `fix` are hidden values as in step 10; the root
hands them to the verifier's rules alone, and the failure stays
`Withheld`.

`Replica::gate_inputs(&self, config) -> Result<GateInputs, ReplicaError>`
gives what `runner_paths`, `code_checks` and `excluded_files` give for a
layer this adapter would prepare from `config` on its own platform, read
from the configuration alone: no pod, no pull, no prepared layer. A
configuration `check` refuses is `Config`. It has no default method, so
every implementor answers it. The pod adapter's three prepared-handle
readings and `gate_inputs` call one private function over the loaded
configuration, so the two paths cannot drift; the in-memory adapter's
share their helpers the same way.

**Costs.** One `check_inputs` call makes one `gate_inputs` call and, on
Git, 3 `apply`, 3 `patch_between`, 2 `files` and one `read` per excluded
file, and no `snapshot`, `fetch_base`, `diff` or `push`
(`check_inputs_call_counts`, at 0 and 2 excluded files). So a real case
now applies 2 + 3 = 5 times and compares 3 + 3 = 6 trees, and an
injected case applies 3 + 3 = 6 times and compares 4 + 3 = 7 trees (the
build's own calls of ADR-100 D6, "Costs", plus the rules'); both also
list 2 trees and read each excluded file once (pinned for a real case in
`check_inputs_uses_the_given_git`). None of it opens a pod. Against
that, a case one of these rules refuses no longer costs two pushes, one
prepare and, for the fix's rules, one pre-check pod: on the fixture
replica part 6 of #16 measured the pre-check at 1.4 to 2.0 s and a
first prepare at 63.2 s with an empty image store (ADR-100 D6); on a
Cal.diy-sized replica the prepare alone is minutes. The acceptance build
prints the step as its own line (`inputs`, enums and milliseconds only).

### D4. The `Git` clause `push-keeps-the-tree`

Step 8 judges `B0` and step 10 the pushed base; a verdict on one is the
verdict on the other only if a push keeps the whole tree. The `Git`
contract's `push-reads-back` checks the edited path alone, so a new
clause, the last in the suite, pushes an applied checkout, fetches the
pushed commit and requires `changes_between(snapshot(after),
snapshot(fetched))` to hold no change outside repository metadata:
sub-check `paths` (nothing removed or added) and `entries` (nothing
changed). Its fixture guard requires the base to hold every uncitable
path of the fixture besides the edited file. It runs after every clause
that pins `snapshot` and `changes_between`, which it compares through.
Its mutants push a tree without the uncitable paths (`PushDropsUncitable`)
and with their last byte cut (`PushRewritesUntouched`).

`MemoryGit` cannot hold a symlink or an executable bit (its tree maps a
path to bytes), so the in-memory fixture and the mutants use the
uncitable paths as the entries a push must keep, where the plan named a
symlink and an executable. The real adapter is held to those two kinds
by its own test, `push_keeps_links_and_executables`: a link with its
target bytes, a dangling link and a `0755` file are the base's on the
pushed commit, by `git ls-tree`. `boneli-git-cli` passes the clause
unchanged: it commits the checkout's tree object.

### D5. Contract counts

The `Replica` contract grows from 65 to 67 clauses:
`gate-inputs-are-the-prepared-layers` (on the configuration, the one
with an exclusion and the one with checks, `gate_inputs` equals the
prepared layer's three answers as whole lists, so order and suite
grouping count; sub-checks `runner-paths`, `code-checks`,
`excluded-files`, one mutant each) and `gate-inputs-of-refused-is-config`
(one mutant). The `Git` contract grows from 27 to 28 (D4, two mutants).
The `BuildCase` fault matrix grows from 197 to 203 scenarios (the three
fault kinds of `CheckInputs` on each of its two bases) and the corpus
opens 102 rigs instead of 98: each of `real-built`'s three `CheckInputs`
faults, and the scenario `refused-before-the-push`, lets a second run
build.

## Consequences

- A case the verifier's pod-less rules refuse leaves nothing behind and
  builds on its next run once corrected; the operator deletes no branch
  for it.
- The `Replica` port grows by one read-only operation for a caller the
  debugging line does not have, and every implementor (two adapters,
  the wrappers and fakes of the tests) answers it.
- Every case that builds pays for the rules twice, once in step 8 and
  once in step 10: Git calls only, no pod (D3).
- A refusal in step 10 by a pod-less rule after step 8 passed now means
  the pushed base differs from `B0`; D4 makes that a contract break of
  the Git adapter, and step 10 still refuses such a case (fail closed).
- The gates take their first snapshot after the rules (D2), so a Git
  fault in `files` now surfaces before one in `snapshot`, and in the fix
  gate a `check_commands` fault on a base holding the oracle's snapshot
  file is reported as the author's snapshot-file refusal.
- `RunBench` and `DebugTicket` never call `check_inputs`; the CLI's case
  build (#359) gets the new `CaseRigs` method by a compile error when it
  lands.

## Alternatives considered

- **Open the rig before the push.** Prepare the replica, then run the
  rules through the verifier as today. It costs a prepare pod for every
  case, refused or not, and still runs them in a prepared layer; the
  point of the step is a refusal that costs no pod.
- **Inherent methods instead of a port operation.** The root would read
  the three values through methods of the TOML and in-memory adapters,
  with no contract tying them to the prepared layer's answers. Two
  methods instead of one operation on every implementor, but nothing
  would hold a third adapter to the same values; the clause
  `gate-inputs-are-the-prepared-layers` does (STOP 1, decision 1).
- **Copy the rules into the core.** `BuildCase` would judge with its own
  copy in `boneli-domain`. Two copies that can drift, and the core may not
  depend on the verifier's rule code; the shared functions of D2 and the
  parity test keep one.
- **No Git clause.** Every adapter keeps the tree today, and step 10
  would catch one that does not, after the pushes. The clause makes the
  step-8 verdict the pushed base's verdict by contract, for two mutants
  and one clause (STOP 1, decision 2).
- **Amend ADR-100 in place.** ADR-100 is accepted, and the ADR README
  allows only a status change or a pointer sentence on a known limit; so
  this ADR amends D6 and D11 and ADR-100's `#403` sentence points here
  (STOP 1, decision 3).

## Accept when

`case::fixture_end_to_end` is green on both `oci-acceptance` legs with
`case-0006`: refused as `verifier Inputs failed (Author)` in each pass
with no push, no rig, one fetch and no branch, and the other five cases
ending as before.
