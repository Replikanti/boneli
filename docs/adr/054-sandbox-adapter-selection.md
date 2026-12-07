# ADR-054: Sandbox adapter selection by runtime configuration

- Status: accepted
- Date: 2026-12-03, accepted 2026-12-07 with part 4 of #49

Implements the adapter-selection criteria of #49: the choice between Cargo
features and runtime configuration for compiled-in `Sandbox` adapters, and
the selection rule the composition roots follow. Decided by the operator
at STOP 1 of #49. The rule's code belongs to the roots: `boneli-runner`
(#33) and `boneli-cli` (#32) implement it, with a test, and neither exists
on `main` yet, so this ADR holds no code.

## Context

The `Sandbox` port has one real adapter, `boneli-sandbox-linux`, our own
runtime (ADR-042). The roots that will run sandboxes, `boneli-runner` and
`boneli-cli`, wire adapters at compile time (ARCHITECTURE, "Code
architecture"). Every crate is `publish = false` and a release publishes
archives only (`docs/release.md`), so an operator who wants pods on
another runtime, Kubernetes for example, cannot get it without changing
this repository. #49 asks how a root chooses among adapters, before a
second adapter exists, so that the first one lands against a rule rather
than writing it.

Facts the decision rests on, each checked on `main`:

- **One archive per target.** A release builds the packages of
  `tools/release-packages` natively for Linux x86_64 and aarch64 and
  publishes one archive per architecture (ADR-019 D3, D5;
  `docs/release.md`). The runner and the CLI join that list when they
  exist (ADR-019 D5).
- **The dependency policy sees every feature.** The architecture checker
  reads `cargo metadata --locked --all-features` and needs a record for
  every edge into an external crate, feature-gated ones included (ADR-001
  D3). A Cargo feature therefore changes what a binary links, not what the
  policy has to approve.
- **No git dependencies in the workspace.** Every declared dependency of a
  member is a path to a member or comes from crates.io (ADR-001 D3,
  "Sources"). An adapter that lives in another repository cannot be wired
  into an in-tree root.
- **`unsafe` only in `boneli-sys`** (ADR-001 D2), which
  `boneli-sandbox-linux` uses for every namespace, mount and cgroup call.
- **The Linux adapter can refuse a host.** `LinuxSandbox::new` runs the
  host preflight (ADR-042 D9) and returns `OpenError::Host` with every
  check that does not hold; it also refuses a root, a swap limit or a shim
  that breaks its rules (`OpenError`).
- **The port is object-safe** (ADR-004 D1), so a root can hold the adapter
  it selected as a `dyn Sandbox` (`&dyn Sandbox` is used in
  `crates/boneli-memory/tests/contract.rs`).
- **The adapter is the isolation boundary.** ARCHITECTURE ("Isolation")
  puts the agent and the replica inside the sandbox, and a fix is verified
  in a clean sandbox ("Debugging line", step 5); whichever adapter runs
  decides whether the pod has a network, a writable host path or a limit.
- **Cargo features exist only as test seams.** `boneli-sys`,
  `boneli-private-dir` and `boneli-workspace` declare a `test-seam` feature
  that only `[dev-dependencies]` enable (ADR-030 D4); no feature selects
  production code.

## Decision

### D1. A root selects one compiled-in adapter by `sandbox.adapter`

A root that runs sandboxes reads the key `sandbox.adapter` of its
configuration (in the TOML subset of ADR-011, `adapter` in the `[sandbox]`
table; the file and its reader are #33's, ADR-039 D3) and constructs the
one adapter it names. The value is a name `[a-z][a-z0-9-]{0,30}`; `linux`
names `boneli-sandbox-linux` today. The root keeps a static table, in its
own code, from name to constructor; the constructor returns the adapter as
a `dyn Sandbox`. The selection happens once, at startup, and holds for the
life of the process: a job never chooses its adapter.

Why configuration: a deployment can change its runtime without a rebuild,
and the one archive per target that ADR-019 ships serves every deployment
(D3 weighs the alternatives).

Why a static table in the root: it is the one list of names the build has,
which D2's error prints and D4 tests, and it is plain code that review
reads. Rejected: **registration from the adapter crates** at link time
(the `inventory` or `linkme` crates, or a constructor in `.init_array`).
It needs a new crate (an ADR under ADR-001 D3) or `unsafe` outside
`boneli-sys` (ADR-001 D2), and the list of adapters a binary holds then
depends on which crates the linker kept, which no reader of the root's
code can see.

Why the root decides and not the job: the adapter is the isolation
boundary (Context). A control plane or a job that could name it could ask
for a weaker one; the operator who writes the runner's configuration is
the one who chooses the boundary on that host.

Where the name pattern comes from:

- **The alphabet** is the one of the adapter's crate name: a name is the
  `<impl>` part of `boneli-sandbox-<impl>` (ARCHITECTURE, "Code
  architecture": adapters are `boneli-<port>-<impl>`), so `linux` for
  `boneli-sandbox-linux`, and the operator, the crate and the CI job use
  one word. Lowercase only, because names compare byte for byte with no
  case folding: `Linux` is not a near miss that might work, it is no name
  at all, and D2's error lists `linux` next to it.
- **A letter first**, so that no name reads as a command-line option
  (`-x`) where a command line takes it as an argument, and none reads as
  a number.
- **At most 31 characters** (1 + 30). The longest runtime the issue
  plans, `firecracker`, has 11; a name that pairs an orchestrator with a
  runtime class, such as `kubernetes-firecracker`, has 22, and 31 leaves
  room for one more qualifier (`kubernetes-kata-firecracker`, 27). The
  crate name stays at 15 + 31 = 46 characters. A bound under 22 would
  force abbreviations an operator has to look up; no bound would let a
  name grow into the startup line of D5 without limit. The value is a
  choice derived from the planned names, not a measurement: an adapter
  that needs a longer name amends it.

### D2. Every failure to select ends the root; no fallback

Each of these ends the root at startup, before it takes any work:

- an unknown name, or a value that is not a name under D1;
- a name of an adapter that is not compiled into this build (an
  operator's own root under D5 that leaves it out, or a configuration
  written for a later release);
- a constructor that fails, for example `LinuxSandbox::new` refusing the
  host in its preflight (ADR-042 D9, `OpenError::Host`).

The error names the key, the value and the names this build has, so the
operator can fix the file without the source. No second adapter is ever
tried.

Why no fallback: the adapter is the isolation boundary. A root that tries
another adapter after the configured one fails runs the workload under an
isolation the operator did not choose, and on exactly the hosts where
something is already wrong: the Linux preflight refuses a host, for
example, where a sandbox could make the kernel load a module by name or
run a binfmt interpreter the runner owns (ADR-042 D9), and a fallback
would hide that
refusal behind a working run. A failure at startup costs one start;
it is loud and the error says what to fix. Rejected: **a fallback
list** in the configuration (`adapter = ["kubernetes", "linux"]`). It
is the same silent downgrade, written down, and a run's evidence would
have to record which entry ran to mean anything.

**An absent key selects `linux`** while it is the only adapter. Why: with
one adapter, a required key is a line every deployment must carry with
one possible value, and its absence cannot select anything the operator
did not expect. The PR that adds a second in-tree adapter decides whether
this default stays, because from then on a default is a choice of
isolation the operator did not make explicitly. Rejected: **the key
required from the start**: no safety gained today, and every
configuration written before a second adapter would carry it for nothing.

### D3. No Cargo features for adapter selection

No Cargo feature decides which adapters a root compiles in: every in-tree
adapter is compiled into every root that runs sandboxes, and D1 selects
among them at startup. Test-seam features (ADR-030 D4) are unrelated and
stay.

Rejected:

- **Features only** (an adapter is in the binary if and only if a feature
  enables it, and the binary has exactly one). A deployment cannot switch
  its runtime without a rebuild, and ADR-019 ships one archive per target.
  So either the archives multiply, one per adapter per target, or the
  release ships one variant and every other variant ships untested: each
  is a binary no release job built and no CI leg ran.
- **Features and configuration** (features choose what is compiled in,
  configuration chooses among them). To test D2 both ways, "compiled in"
  and "not compiled in", every optional adapter adds at least one build of
  each root per target to CI: with the two roots and the two release
  targets, 4 builds per optional adapter, and more for combinations. It
  removes no dependency today, since one adapter exists, and it removes
  none from the policy ever, because the checker reads every feature
  (ADR-001 D3; Context).
- **Dynamic loading** (an adapter as a shared library). Out of scope in
  #49. Rust has no stable ABI, so a loaded adapter must come from the same
  compiler and crate versions, or cross a C ABI, which needs `unsafe`
  outside `boneli-sys` (ADR-001 D2).

**Trigger to revisit.** An adapter that would put a dependency stack into
every root that the ADR-001 policy approves only for that adapter (a
Kubernetes client with its HTTP/2 and protobuf crates, for example), or an
adapter that does not build on every release target. The PR that adds such
an adapter adds a feature for it and amends this decision; until then the
cost of a feature, the CI builds above, buys nothing.

### D4. Compiled in only if both suites pass on every shipped target

An adapter is compiled into a root only if it passes the `Sandbox`
contract suite (`boneli_app::contract::sandbox`, ADR-004, ADR-042 D2) and
the isolation conformance suite of #49 (`boneli_app::contract::isolation`)
in CI, on every target the root ships for: today Linux x86_64 and aarch64
(ADR-019 D3).

Why: under D3 every adapter is in every binary, so an adapter that no CI
leg ran on a target ships untested on it, and an operator selects it with
one line. The contract suite proves the port's behaviour; the isolation
suite proves what the port cannot express (no network, a read-only root,
no host file system, limits, phase separation, no secrets), and an adapter
that passes only the first can give a pod the network (#49). Today the
Linux adapter's host tests run the contract suite on both `sandbox` legs,
x86_64 and arm64 (`.github/workflows/ci.yml`, step "boneli-sandbox-linux
host tests"), and since part 3 of #49 the isolation suite as well
(`linux_sandbox_passes_isolation`), also on the 6.1 floor (`floor.yml`).

### D5. The root names its adapter; out-of-tree adapters

The root writes the selected name at startup, before it takes any work.
Why: under D2's default an absent key selects `linux`, so the
configuration file alone does not show which isolation a process had; the
startup line does, for an operator, a bug report or an audit.

An adapter outside this repository either moves in-tree under D4, or runs
under an operator's own root that depends on this repository's crates by
git (`docs/sandbox-adapters.md` describes how). No third way: no plugin
loading (D3), and no in-tree root can take a git dependency (ADR-001 D3).
The operator's own root is outside this repository's CI, so D4 does not
reach it; the guide says how to run both suites there.

## Consequences

- One tested binary per target serves every adapter; switching is one
  line of configuration and a restart.
- Every root that runs sandboxes links every in-tree adapter, and with
  `boneli-sandbox-linux` the `unsafe` code of `boneli-sys`, also where a
  deployment selects another adapter. Today that is the only adapter, so
  nothing changes; the trigger in D3 bounds how far this grows.
- A host that the Linux preflight refuses gets no runner, not a weaker
  one (D2). That is deliberate.
- A root process has one adapter for its life (D1). Two runtimes on one
  host are two runner processes with two configurations.
- The adapter's own settings (for Linux the fields of
  `LinuxSandboxConfig`: the parent cgroup, the root directory, the image
  source, the host overrides and the shim) and their keys are not decided
  here; they come with the configuration file in #33.
- A second in-tree adapter costs its CI legs on both architectures with
  both suites (D4), and the decision on the default (D2).

## Alternatives considered

Each decision lists its own: registration at link time (D1); a fallback
list and a required key (D2); features only, features with
configuration, and dynamic loading (D3).

## Accept when

The last PR of #49 merges with the isolation suite in `boneli-app`,
`boneli-sandbox-linux` passing it on both `sandbox` legs and on the 6.1
floor, and the adapter guide stating this rule; D4 then holds for the one
adapter there is.
