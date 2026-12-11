# ADR-074: The fix gate observes the base again after the fix

- Status: accepted
- Date: 2026-12-11

Amends ADR-065 D7 (the fix gate's `reproduction_test`, known limits 4
and 5) and D8 (the gate's time). ADR-065 is accepted and stays as
written (docs/adr/README, lifecycle); its known limits 4 and 5 each
carry one sentence that points here, and this ADR is the record that
replaces limit 4's bound, states limit 5's and restates D8's Cal.diy
cost with the new runs, as ADR-071 is for ADR-058 D10.

#279. ADR-065's fix gate runs the reproduction test twice on the base
with the test (R and C, in pod T) and twice on the base with the fix (A
and A', in pod F). It left two known limits about repeated runs: a cause
shared by a whole pod (limit 4), and "previously green" resting on one
baseline per side (limit 5).

## Context

**Limit 4.** Runs that share a pod share its `/tmp`, its database
server and the host's state while it runs. A cause that holds over a
whole pod and differs between pods (load on the host while pod T runs, a
clock window that ends between pod T and pod F) makes R and C fail
together and A and A' pass together. For a fix that changes code but
not the bug (a comment, a renamed local), with q the chance a pod is in
the failing state, ADR-065 passes it at q(1 − q), at most 1/4 = 25 % at
q = 1/2 (review run 2 of #17 part 3b). Two runs per pod buy nothing
against such a cause: the pod is the unit that varies, so only another
pod is another observation.

**Limit 5.** `previously_green_tests` compares one baseline on B with one
on F. A fix that makes a previously green case fail with probability p
per run passes the check when F's one run happens to pass: 1 − p.

**What a later observation must be.** The cause that slips past
ADR-065 is one that made T fail and F pass for a reason other than the
fix. Observing the base again after F asks whether T's failure still
holds; observing the fix again after that asks whether F's pass still
holds. Each is one pod open and one run of one file.

## Decision

### D1. Two later pods: T2 and F2

| Pod | Opens when | Runs | Copies |
|---|---|---|---|
| B, T, F | as ADR-065 D7 | unchanged | 1 + n, 2, 3 + n |
| T2, T's tree | `fix_status(R, C, A, A')` is `Passed` | `File(p)` once: R2 (`verify-file-later`) | 1 |
| F2, F's tree | T2 opened and R2 reproduces alike R | `File(p)` once: A2 (`verify-file-later`) | 1 |

- **R2 reproduces alike R** (`outcome::reproduces_alike`) when it maps
  to `FailedOnAssertion` (ADR-065 D6) and agrees with R case by case
  (`outcome::agree`). Otherwise `reproduction_test` is `Unknown` and F2
  does not open.
- **A2 passes alike A** (`outcome::passes_alike`) when it is `Passed`
  against C (`file_status_against`, ADR-065 D1, never alone) and agrees
  with A. Otherwise `Unknown`.
- **`reproduction_test`** is `outcome::later_status`: `Passed` only when
  both hold, else `Unknown`. A status other than `Passed` from
  `fix_status` stays as ADR-065 gives it, with no later pod.
  `fix_status` itself is unchanged and stays ADR-065's two-pod rule.
- **No field short-circuits another** (ADR-065 D7): T2 and F2 depend on
  the reproduction's own runs only, so they open also when
  `reproduction_test_unchanged` or `previously_green_tests` fails, and
  `fix_gate` still names the first failing field in field order.
- **Port errors** as in ADR-065 D7: each is a `JobFailure` naming its
  step and pod (`open (pod T2)`, `test verify-file-later (pod F2)`), a
  `NoReport` and a refused `Selection` included; each pod is closed on
  every path, and a failed close discards its observations.
- **Trees.** T2 and F2 are opened from a second `Git::snapshot` of T's
  and F's checkouts; the workspace codec is deterministic (ADR-010), so
  the bytes are T's and F's (unit test `fix_workspaces_are_the_trees`,
  acceptance step 11), and no snapshot is held across pods.
- **Copies.** T2 and F2 hold one copy each, so the largest pod is still
  F's 3 + n: `MIN_LIVE_COPIES`, `MAX_EXCLUDED_FILES` and every shipped
  `max_live_copies` stay as ADR-065 D8 set them. A fix gate that opens
  both takes 8 + 2n copies in all, 6 + 2n before, one pod live at a time.

### D2. The bound (replaces ADR-065 D7 known limit 4)

The no-op fix of limit 4: the code under test is the same on T and on
F, so a run fails with the same probability q on both.

| Model | ADR-065 (B, T, F) | T2 only | T2 + F2 (this ADR) |
|---|---|---|---|
| Independent runs | (q(1 − q))² ≤ 1/16 = 6.25 % | q³(1 − q)² ≤ 108/3125 ≈ 3.46 % at q = 3/5 | (q(1 − q))³ ≤ 1/64 ≈ 1.56 % at q = 1/2 |
| A cause shared by a pod, pods independent | q(1 − q) ≤ 1/4 = 25 % | q²(1 − q) ≤ 4/27 ≈ 14.8 % at q = 2/3 | (q(1 − q))² ≤ 1/16 = 6.25 % |
| A cause that changes state k times during the gate | passes at k = 1 | needs k ≥ 2 | needs k ≥ 3 |

- **Independent runs.** The fix passes only on R, C, R2 failing and A,
  A', A2 passing: q³(1 − q)³. q(1 − q) is at most 1/4, at q = 1/2.
- **A cause shared by a pod.** Let q be the chance a pod is in the
  failing state. Every run of a T-tree pod failing implies its first
  run fails (probability q), and every run of an F-tree pod passing has
  probability at most 1 − q. With pods independent, the product over T,
  F, T2 and F2 is at most q(1 − q) · q(1 − q) ≤ 1/16, whatever the
  dependence between runs inside one pod. That is the bound ADR-065
  accepted for independent runs, now under any dependence inside a pod.
- **A cause in time.** The only pass of a no-op fix is the pattern fail,
  pass, fail, pass over T, F, T2, F2: three changes of state in step with
  the pod boundaries. A cause that changes state at most twice during the
  gate (a load spike that ends, one that ends and comes back once) never
  passes.
- **Known limit, replacing limit 4.** A cause that changes state three
  times in step with the pods passes a no-op fix
  (`pod_cause_flipping_three_times_passes`), and so do pods that are not
  independent, at the rates above. The order is fixed: T and T2 always
  open right after a pod that ran the full baseline (B, F), F and F2
  right after a pod that ran one file. A test whose outcome depends on
  host state the previous pod left behind can therefore fail in T and
  T2 and pass in F and F2 every time, and a no-op fix then passes
  whatever its rate. Swapping to B, T, F, F2, T2 breaks that alignment
  but lets a cause that changes state twice pass, so the order stays;
  whether the dependence occurs is measured in #285. ADR-076 closes this
  limit by evidence: on Cal.diy and the fixture, on GitHub-hosted x86_64
  and arm64 runners, its probe showed no dependence of a pod's outcome on
  the pod before it by a rule fixed before the run, within the bounds
  and scope its record states, so the order stays.
- **The cost to real fixes.** A real fix whose reproduction is
  intermittent is refused more often: with independent runs it passes
  at q³ instead of q² (q = 0.9: 72.9 % instead of 81 %), under a cause
  shared by a pod at q² instead of q. A deterministic reproduction
  (q = 1) is not affected. The refusal is `Unknown`
  (`FixCheckInconclusive`), so it fails closed, and retrying an
  inconclusive gate is the runner's budget (#32).

### D3. "Previously green" (states ADR-065 D7 known limit 5)

No run is added. A previously green case that the fix makes fail with
probability p per run slips with probability 1 − p: 50 % at p = 1/2,
95 % at p = 0.05 (`previously_green_rests_on_one_fix_baseline` pins
that pod F runs `Baseline` once and no later pod runs it).

- **k baselines on F** would give (1 − p)^k.
- **Repeating only the cases or files whose result changed** gains
  nothing: the miss is exactly the event in which nothing changed. A
  repeat that could turn a seen failure into something else would weaken
  the check: requiring two failures lets 1 − p² slip.
- **A second baseline on B** only adds `Unknown`s from the base's own
  flakes and catches nothing.
- **A second baseline on F**, plus each excluded file again, run in pod
  F only when the first comparison is `Passed`, was priced and not taken
  (#279 STOP 1, decision 2). On Cal.diy (n = 1) it costs 122.1-286.4 s
  (a baseline) + 0.05-0.15 s (its copy) + 6.4-8.8 s (the excluded file)
  = 128.55-295.35 s per such gate; pod F would hold 4 + 2n copies, so
  `MIN_LIVE_COPIES` 3 → 4 and `MAX_EXCLUDED_FILES` 5 → 2 (4 + 2n ≤ 8),
  Cal.diy's `max_live_copies` 4 → 6 and Documenso's 3 → 4. It gains
  p(1 − p), at most 25 points, about p for rare flakes, and would raise
  the refusals of good fixes from base flakes, 1/129 ≈ 0.78 % of Cal.diy
  baselines red (#259), to 1 − (128/129)² ≈ 1.54 %.

### D4. The gate's time (amends ADR-065 D8)

**Cal.diy**, estimated from ADR-065 D8's step times (`open` 39.2-60.8 s,
a `File` run 0.7-1.5 s, a copy 0.05-0.15 s, `close` 0.1-0.3 s):

- a later pod: 39.2 + 0.7 + 0.05 + 0.1 = 40.05 s to 60.8 + 1.5 + 0.15 +
  0.3 = 62.75 s; both: 80.10-125.50 s;
- the fix gate with n = 1: 378.0-780.6 s as before when T2 does not open
  (the reproduction does not pass on F); 418.05-843.35 s when R2 refutes
  the reproduction (T2 only); 458.1-906.1 s, 7.6-15.1 minutes, when the
  fix passes on F and R2 reproduces, so on every gate a real fix passes:
  +21.2 % at the low end (80.1 / 378.0) and +16.1 % at the high end
  (125.5 / 780.6). Two snapshots more, which D8 does not time, as it does
  not time the first three.

**The fixture** (`verifier::gates_end_to_end`). The plan's estimate,
from ADR-065 D8's run 48624450798: a later pod 1.28-1.97 s on x86_64
and 1.33-2.07 s on arm64. Measured:

- by hand on the dev host (x86_64, Linux 7.3, in its `heavy.slice` at a
  CPU quota of 300 %, one run): a later pod (its open, one `File` run
  and its close) 1.93-3.69 s over 13, `open` 1.57-2.87 s over 45, a
  `verify-file-later` run 0.23-0.78 s; the fix gate 6.77-7.96 s with
  three pods (3), 10.39 s with four (1) and 11.99-16.11 s with five (6),
  against 6.73-9.12 s for every fix gate on the same host under ADR-065;
  the whole test 204.4 s, 154.6 s before;
- in `oci-acceptance` run 48679854914 (this ADR's pull request),
  x86_64 / arm64, one run each: a later pod 1.29-1.51 s / 1.36-1.67 s
  over 13, inside the estimate; `open` 0.94-2.08 s / 1.07-1.41 s over
  45, a `verify-file-later` run 0.19-0.31 s / 0.21-0.29 s; the fix gate
  5.00-5.94 s / 5.66-7.06 s with three pods (3), 7.48 s / 8.23 s with
  four (1) and 8.13-12.31 s / 8.37-8.88 s with five (6), against
  5.49-6.53 s / 4.94-7.16 s for every fix gate under ADR-065 (run
  48624450798); the whole test 139.9 s / 157.5 s.

On the fixture the `open` is most of a later pod, as it is of every
pod (ADR-065 D8); on Cal.diy too (39.2-60.8 s of 40.05-62.75 s).

### D5. The evidence

- **Exact enumeration** (unit tests, through the whole `verify` call on
  test doubles): `reproduction_pass_set_by_run` drives all 2⁶ outcomes
  of R, C, A, A', R2 and A2 on a no-op fix; exactly one, (fail, fail,
  pass, pass, fail, pass), passes, so the rate is 1/64 at q = 1/2, 8/729
  at q = 2/3 and at q = 1/3, and 216/15625 at q = 3/5 (integer
  arithmetic), where ADR-065's rule passed (fail, fail, pass, pass) of
  2⁴. `reproduction_pass_set_by_pod` drives all 2⁴ states of T, F, T2
  and F2 with every run of a pod alike; only (fail, pass, fail, pass)
  passes, three changes of state: 1/16 at q = 1/2 and 4/81 at q = 2/3,
  where ADR-065's rule passed (fail, pass) of 2², 1/4 at q = 1/2.
- **The rule's rows**: `later_runs_table` (R2 alike, passed, errored,
  failed on a timeout, other cases, a case counted once more; A2 alike,
  a vanished case, an extra case, exit 1 with every case passed,
  errored, failing alike R), `reproduces_alike_table`,
  `passes_alike_table`, `later_status_table`,
  `later_pods_only_after_a_pass`, `later_pods_run_whatever_other_fields_say`,
  `later_run_errors_fail_the_job` and the extended
  `fix_pod_closed_on_every_path`.
- **Hand-applied mutants**: 13, all killed (the pull request lists each
  with the tests that kill it): T2 never opened; F2 never opened, in two
  forms (`Unknown` always, and T2 alone deciding); F2 opened after a
  refuting R2; later pods after a status other than `Passed`; later pods
  skipped when another field fails; `agree(R, R2)` dropped; `agree(A,
  A2)` dropped; A2 judged alone instead of against C; T2 opened from F's
  tree; T2's close skipped; T2 opened before F; `later_status` returning
  the first status.
- **Real pods** (`verifier::gates_end_to_end`, both `oci-acceptance`
  legs): a test that fails on an assertion while a flag file beside it
  exists, the flag planted through `Replica::plant` right after the
  pod's `create` (so the recorded create-time tree is unchanged), and a
  fix that adds a comment. Step 9: the flag in T only; ADR-065's
  `fix_status` on the recorded R, C, A and A' gives `Passed`, the gate
  gives `FixCheckInconclusive(ReproductionTest)` in pods B, T, F and T2.
  Step 10: the flag in T, T2 and F2; `Passed` before, inconclusive in
  five pods after. The fixes that pass on F (the fix, the edited test,
  the two backstops, the one that breaks only `double`) now open T2 and
  F2; 45 pods in all, each `Verify`, without a broker and from its tree.
  The planted flag stands in for host load or a clock window; the real
  causes are covered by the models the enumerations pin, and a sampled
  false-pass rate in real pods was not measured (#279 STOP 1, decision
  3): ±2 points at 6.25 % needs about 563 gates per arm per leg
  (1.96² × 0.0625 × 0.9375 / 0.02²), and would measure the fixture's
  randomness, not the rule.

## Consequences

- **Positive:** a cause shared by a pod passes a no-op fix at most at
  6.25 % instead of 25 %, the bound ADR-065 accepted for independent
  runs, and a cause that changes state at most twice during the gate
  never does; independent runs go from 6.25 % to 1.56 %.
- **Positive:** no new pod copy, loader bound or port method; the
  largest pod and the shipped configurations are unchanged.
- **Negative:** a fix gate that a real fix passes takes 80.1-125.5 s
  more on Cal.diy (+16-21 %), and the fixture's acceptance opens 19 more
  pods per leg.
- **Negative:** a real fix whose reproduction is intermittent is refused
  as inconclusive more often (q² → q³ with independent runs, q → q²
  under a pod-wide cause). It fails closed.
- **Negative:** known limit 5 stays open as a stated bound: an
  intermittent regression of a previously green case still slips at
  1 − p.
- **Negative:** the cost history of the fix gate now spans ADR-065 D8 and
  D4 here.

## Alternatives considered

- **Pod B from T's tree**, so the base baseline doubles as a third base
  observation at no pod cost. Rejected: the agent's test would then run
  inside the reference baseline, where it could make other cases skip
  on both sides, and a failing reproduction would hide the baseline's
  exit-code signal (Cal.diy's jsdom unhandled error, 1/129 baselines
  red, #259).
- **T2 only.** 40.05-62.75 s cheaper per passing gate on Cal.diy, but
  14.8 % under a pod-wide cause, and a cause that ends between T and F
  and comes back for T2 (two changes) passes. Rejected at #279 STOP 1,
  decision 1.
- **More alternations** (T3, F3, ...): (q(1 − q))^k for k pairs, each
  pair another 80.1-125.5 s on Cal.diy. Rejected: two pairs reach the
  6.25 % accepted for independent runs.
- **A third run in pod F.** Does nothing against a cause shared by the
  pod: it is the same pod.
- **A wait between pods.** Adds time and no evidence: the pod is the
  observation, not the clock.
- **A random pod order.** Makes the gate nondeterministic (CLAUDE.md
  invariant 6).
- **Repeating the cases or files that changed, and a second F baseline**
  (D3).

## Accept when

`verifier::gates_end_to_end` passes on both legs of `oci-acceptance` on
this ADR's pull request with steps 9 and 10 showing ADR-065's rule
`Passed` and the gate inconclusive, 45 pods each, and D4's fixture times
are filled in from that run.

*Met:* `oci-acceptance` run 48679854914 at commit `f7e4bea3`, 2026-12-11,
both legs: steps 9 and 10 print ADR-065's rule `Passed` and end
`FixCheckInconclusive(ReproductionTest)`, 45 pods on each, every one
`Verify`, without a broker and from its tree; D4's times are from that
run. The commit after it changed only this ADR, the changelog and the
pull request text.
