# ADR-048: No bound on the reap after a kill that has no handle to give back

- Status: accepted (2026-12-02, with #178)
- Date: 2026-12-02

Implements the second criterion of #178: "the reap after `SetupTimeout`
has a bound, or the ADR says why it cannot have one". This ADR says why.
Decided by the operator at STOP 1 of #178. Adds a forward sentence to
ADR-007 D4, step 4.

## Context

#165 loaded the dev host at 100 %/16×2: a child slice of `CPUQuota=100%`
inside the 300 % `heavy.slice`, holding 16 scopes of 2 busy loops and the
test's own delegated scope. In run 20 of the floor batch, `spawn` reached
its setup timeout (then 10 s), killed the child through its pidfd and
reaped it. The reap took 338 s, in which the child got 38 ms of CPU, until
the batch's 400 s timeout ended the test (PR #168, "Known limits"). The
same run on main failed the same way. The kill was delivered at once; the
exit was not, because a task that dies still has to run its exit path on
a CPU, and the host's scheduler decides when it gets one.

Every reap after a kill in `crates/boneli-sys/src` (`grep -n "reap("`):

| Where | When | Handle given back |
| --- | --- | --- |
| `spawn.rs`, `launch` | the signal mask cannot be restored after the clone | none, `Err` |
| `spawn.rs`, `await_report` | the setup timeout, a broken report, a failed step | none, `Err` |
| `spawn.rs`, `supervise` | the seccomp listener cannot be received or started | none, `Err` |
| `spawn.rs`, `Child`'s drop | a child dropped without `wait` | none, a drop |
| `anchor.rs`, `kill_and_reap` and `kill_pid` | a failed anchor setup or join, the setup path of `LinuxSandbox` | none, `Err` |
| `anchor.rs`, `Anchor::abandon` | an anchor that failed | none, the anchor is failed |
| `collect.rs`, `Child::kill_within` | `Child::collect` ends a program | the `Child`: `Error::KillTimeout` after `kill_bound` |

`Child::collect` is the one place with a bound (ADR-042 D8): there the
caller still holds the `Child`, so the wait can stop at the bound and
leave the unreaped child to the caller, who decides.

## Decision

A reap after `SIGKILL` that has no handle to give back waits for the
child without a bound. Where a handle exists, the wait stays bounded and
the handle goes back (`Child::collect`, `Error::KillTimeout`, ADR-042 D8).

Returning before the reap leaves one of two things behind:

- a dying process that still holds the sandbox's namespaces and mounts,
  in a cgroup that stays populated, so the caller's `Cgroup::destroy`
  fails after its own 10 s anyway; or
- once it has died, a zombie that only the runner may reap. The runner
  reaps nothing it has no pidfd for, and must not: a `waitpid(-1)` in its
  process would take the anchors' exits (ADR-042, "the runner's second
  child").

Either is a leak per occurrence, and either breaks the contract that
`spawn` states: "in every error case it was reaped". The same holds for
the anchors.

The integration host tests (`tests/boneli_sys_tests`) keep starved setups
off this path instead: since #178 every spawn there takes the harness's
setup timeout (`support::SETUP_TIMEOUT`), the setup bound `LinuxSandbox`
derives from measured setups, 325 s (ADR-042 D8, "Hang bounds"), not 10 s.
Over the measured starvation (38 ms of CPU in 338 s) the most CPU a setup
was measured to use (24 ms, #151) takes 24 × 338 / 38 = 213.5 s, below it.
`concurrent_spawns_from_threads` and the probe behind
`report_survives_closed_stdio` set their own 10 s until the #184 review,
and so did the nine host tests of the seccomp supervisor in
`src/seccomp/notify.rs` (their `start` helper), which test the supervisor,
not the setup; those take the same 325 s from the unit tests'
`test_guard::SETUP_TIMEOUT`. The test
`every_spawn_takes_the_harness_setup_timeout` fails on any setup timeout
in the integration target or in `src/seccomp/notify.rs` that is not one
of those two constants, set as a field or an assignment with nothing else
on the line.

The unit host tests in `src/spawn.rs`, `src/anchor.rs` and `src/host.rs`
keep their bounds on purpose: they are where a setup hang is named within
10 s, and three of them drive the setup timeout itself (200 ms to 1.5 s:
`setup_timeout_kills_hung_child`, `hung_stages_time_out`,
`parent_handlers_never_run_in_the_child`), which a 325 s bound would not
test. So they keep this flake class: under a starvation like #165's, one
of them can reach its timeout, kill the child and wait in this reap until
the job's timeout ends it.

## Consequences

- A host that starves a killed child holds the calling thread for as long
  as it starves it. In the runner that is one worker thread per such
  child; in the host tests the bound is the CI job's timeout (30 min for
  the `sandbox` jobs, 15 min for `floor`) or a batch's own.
- Nothing in the product changes: no new error, no new thread, no change
  to `spawn`'s or an anchor's contract.
- A real setup hang in an integration host test now costs up to 325 s
  before it fails, where it cost 10 s. CI is red either way; the unit tests
  name such a hang in 10 s.
- The unit host tests can still hang in this reap on a host that starves
  them for minutes, as above; their failure then is the job's timeout, with
  no message from the test.

## Alternatives considered

- **A bounded reap that returns `Error::KillTimeout` and hands the child
  to a reaper thread.** It costs a thread per stuck child for as long as
  the child takes, the same wait moved elsewhere. The cgroup stays
  populated meanwhile, so the caller's `destroy` fails after its own 10 s,
  and the pod or test fails all the same, later and with a leaked thread.
- **The child handed back inside the error** (`Err` carrying the pidfd).
  Every caller of `spawn` and of the anchor setup would then have to reap
  it, and could only do so without a bound or by leaking it; the decision
  moves to every call site instead of being made once here.
- **Skipping the reap and leaving the zombie.** A zombie per occurrence for
  the runner's life, and the namespaces and mounts held until the dying
  task runs, so the leak above.
