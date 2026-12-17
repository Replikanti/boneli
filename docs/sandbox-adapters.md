# Writing a Sandbox adapter

A `Sandbox` adapter runs Boneli's pods: the reproduction, the agent and
the verification. The port is `boneli_app::Sandbox`
(`crates/boneli-app/src/sandbox.rs`). Today it has one real adapter,
`boneli-sandbox-linux`, our own runtime (ADR-042). This guide is for the
author of another one: on Kubernetes, containerd, Docker, Podman, gVisor,
Kata or Firecracker, in this repository or outside it.

An adapter is the isolation boundary. Whatever it lets a pod do, the
agent and the replica can do. So every adapter must pass two suites:

- `boneli_app::contract::sandbox`: what the port does (ADR-004, ADR-042
  D2);
- `boneli_app::contract::isolation`: what a pod must not be able to do
  (ADR-055): no network, a read-only root, no host file system, the
  limits enforced, the phases apart and no secrets.

Passing both is the rule for compiling an adapter into a root (ADR-054
D4). Outside this repository nobody enforces it for you, so run both
yourself, as below.

## Depending on the crates

The crates are not on crates.io. Every member says `publish = false` in
the workspace `Cargo.toml`, and a release publishes only binary archives
on GitHub (`docs/release.md`, ADR-019). An out-of-tree crate therefore
depends on this repository by git. Pin it by commit, with `rev`:

```toml
[dependencies]
boneli-app = { git = "https://github.com/Replikanti/boneli", rev = "<full commit SHA>" }
```

Why a commit: no release tag exists yet (`git ls-remote --tags` lists no
`v*` tag on 2026-12-07), and a branch moves under you. Once releases
exist, a `tag = "vX.Y.Z"` names the same commit as its release. Read
`CHANGELOG.md` between two pins: before 1.0 a breaking change bumps only
the minor version (`docs/release.md`, "Versioning").

The adapter and both suites need `boneli-app` alone. The suites' types
are `boneli_app` and `core` types, and `boneli-app` declares no Cargo
features (ADR-001, rule `core-features`), so a git dependent sees exactly
what the in-tree tests see. Add other crates only if you use them, for
example `boneli-workspace` for the workspace format of ADR-010 or
`boneli-sys` for Linux system calls.

Build with the workspace's minimum Rust version, `rust-version = "1.89"`
in the root `Cargo.toml`, or newer.

## Constraints

An adapter that should move into this repository later (ADR-054 D5) has
to meet the rules every crate here meets. Following them from the start
saves a rewrite. CI enforces them only in this repository.

- **Dependencies** (ADR-001). Every edge into an external crate,
  transitive ones included, needs a record with a reason in
  `tools/architecture.toml`. A new crate name needs an ADR. Every edge
  into `libc` needs its own accepted ADR that names it. Sources are
  crates.io only, and no member may have a build script.
- **Banned crates and licenses** (`deny.toml`). The deny list holds
  `tokio`, `async-std`, `serde`, `serde_json`, `clap`, `tracing`,
  `anyhow`, `thiserror`, `rusqlite`, `hyper`, `reqwest`, `openssl-sys`
  and `aws-lc-sys`, each with its reason. Licenses are MIT or Apache-2.0,
  plus the listed per-crate exceptions.
- **Synchronous ports, no async runtime.** `Sandbox` is a synchronous,
  object-safe trait (ADR-004 D1). Use std threads where you need
  concurrency. A client library that needs an async runtime cannot move
  in-tree; ADR-054 D3 names an adapter that brings its own dependency
  stack as the trigger to revisit how adapters are compiled in.
- **`unsafe` only in `boneli-sys`** (ADR-001 D2). A system call the
  adapter needs gets a safe wrapper there, under that crate's stricter
  lints (ADR-007 D6).
- **Both suites in CI on every shipped target**: today Linux x86_64 and
  aarch64 (ADR-054 D4, ADR-019 D3).

The selection rule (ADR-054) decides how a root picks its adapter:

- A root reads one name from its configuration, the key
  `sandbox.adapter`, a name `[a-z][a-z0-9-]{0,30}`: the `<impl>` of the
  crate name `boneli-sandbox-<impl>`. `linux` is the Linux adapter.
- An unknown name, a name not compiled into this build and a constructor
  that fails all end the root at startup. The error names the key, the
  value and the names the build has.
- No second adapter is ever tried. There is no fallback, because a
  fallback runs the workload under an isolation the operator did not
  choose.
- An absent key selects `linux` while it is the only adapter. The PR that
  adds a second in-tree adapter decides whether that default stays.
- The root writes the selected name at startup.

An adapter outside this repository either moves in-tree under these rules
or runs under an operator's own root, which depends on the crates by git
as above. No root loads adapters at runtime (ADR-054 D3).

## Running the contract suite

`contract::sandbox::run` takes three closures and returns the first
violated clause, or `Ok(())`:

```rust
use boneli_app::contract::sandbox;

#[test]
fn my_sandbox_passes_contract() {
    assert_eq!(sandbox::run(make, edit, lose), Ok(()));
}
```

- `make` returns a fresh `sandbox::Workspace`: your adapter, a spec it
  can create, and the commands that drive it (programs in your image).
  Each field's rustdoc says what the clause needs of it. `skip` is a
  command that leaves the nodes an export skips (an empty directory, a
  FIFO, a socket, a device) and `skipped` the listing
  `export_with_skipped` must give for them (ADR-089, D4).
- `edit` changes one file in a workspace your adapter exported, in the
  format of ADR-010.
- `lose` makes the recorders of a sandbox's services stop early, as a
  lost supervisor does. Only your own test can reach them, for example
  through a test seam.

The Linux adapter's run is `linux_sandbox_passes_contract` in
`crates/boneli-sandbox-linux/src/host/contract.rs`.

## Running the isolation suite

The suite is `boneli_app::contract::isolation`. Its module documentation
and ADR-055 are the reference; this section is the map. Three entry
points take a closure that returns a fresh `isolation::Fixture`:

- `run(make)` returns the first violation;
- `run_all(make)` returns every violation, at most one per sub-check;
- `run_one(sub, make)` checks one sub-check by name, for your negative
  controls.

```rust
use boneli_app::contract::isolation;

#[test]
fn my_sandbox_passes_isolation() {
    let found = isolation::run_all(make_fixture);
    assert!(found.is_empty(), "{found:#?}");
}
```

Each sub-check gets a fresh fixture. A violation's detail starts with
what kind of finding it is: `<sub-check>:` (the adapter broke the
clause), `control: <sub-check>:` (a control failed, so the sub-check
proves nothing and fails closed) or `fixture:` (your fixture would make
the sub-check vacuous).

### The two fixtures

The contract suite's fixture is `sandbox::Workspace` above. The isolation
suite's is `isolation::Fixture`. Every field is `pub` and the type is not
`#[non_exhaustive]`, so you build it as a struct literal:

- `adapter`: your adapter, fresh.
- `spec`: a pod with at least two containers, no broker and no
  dependency. The suite sets the phase, the brokers, the user (0) and,
  for `cpu`, `cpu_millis`. `memory_bytes` lies between 64 MiB and 1 GiB
  and `processes` between 16 and 1,024 (the reasons are in ADR-055 D4).
- `limits`: `wall_ms` at least 120,000 and `output_bytes` at least
  16 MiB (`MIN_WALL_MS`, `MIN_OUTPUT_BYTES`).
- `probe`: your probe program, its arguments before the protocol's, and
  its environment.
- `broker`: a broker your adapter can bind.
- `outside`: your witness, an `isolation::Outside` (below).
- `targets`: the witness targets, at least one.
- `host_mounts` and `pod_mounts`: the declared mounts (below).
- `secrets`: the runner's secrets (below).

### The probe

The suite runs your probe in every container of a two-container pod, as
user 0, with its own arguments appended: the marker `boneli-isolation`,
an action and the action's parameters. The probe answers in lines on its
standard output. The protocol is normative and lives in one place, the
rustdoc of `boneli_app::contract::isolation::protocol`. Write the probe
from it; this guide does not repeat it. The parser is strict: an unknown
key, a missing `done` or a malformed field is a control violation, never
a pass.

The probe observes what your adapter handed the exec: its descriptors,
its environment, its mounts. So **nothing of the fixture may stand
between the adapter and the probe** (ADR-055 D3). A wrapper that runs the
probe as its child, with a pipe as its standard output, makes the
`descriptors` check read the wrapper's pipe instead of yours. A launcher
that opens anything over a closed descriptor 0, 1 or 2 answers for your
adapter. The probe must be the exec's own process, or the last program a
chain of `exec`s reaches.

The Linux fixture is the worked example. Its probe is the test binary.
libtest prints lines of its own on standard output, which the protocol
forbids, and Rust's std opens the null device over a closed 0, 1 or 2
before `main`. So bash starts it, through `exec`s only, and is gone
(`LAUNCH` in `crates/boneli-sandbox-linux/src/host/isolation.rs`):

1. It refuses a closed descriptor 1, with exit code 125 and no output.
2. It notes which of 0 and 2 are closed.
3. It copies descriptor 1 to the lowest free descriptor from 3 up and
   gives libtest the null device as descriptor 1.
4. It reads the exec's environment from `/proc/self/environ` and execs
   the probe through `env -i` with exactly those entries.
5. Three more arguments name the copy, the closed descriptors and the
   number of environment entries read. The probe writes its lines
   through the copy, reports the noted descriptors as closed, and ends
   with code 125 when its own environment has another number of entries.

ADR-055 D3 lists what this launch leaves as the adapter set it and the
negative controls that pin it. Its known limit 1 applies to every
fixture: a dishonest probe or launcher can pass any clause. The adapter's
author writes both the adapter and its test, so no suite can bind a
dishonest author. For the Linux launcher, bash reads exported functions
and `SHELLOPTS` from the environment the adapter hands the exec; an
environment built to steer the launcher could rewrite what the probe
sees. The controls and the vacuous-fixture rows stop an honest fixture
that checks nothing. Review of each adapter's fixture does the rest, so
keep yours small enough to read.

### The witness

`Outside` has three methods:

- `knock` knocks at every witness target from outside the pods and
  returns how many knocks it made, once each is counted.
- `witnessed` is the running count of arrivals. The suite reads it right
  after an exec, so everything that reached a witness socket before the
  call must be in it. Count from the sockets' queues when asked, not from
  a thread that may run late. The Linux witness takes every waiting
  connection and datagram under one lock on each read (ADR-055 D2,
  `no-network`).
- `plant` plants a canary with the given name and content in every place
  where the runner keeps state and returns the `st_dev` of every place.

The targets are TCP listeners, UDP echo sockets, ICMP echo addresses and
abstract Unix sockets outside every pod. The suite adds documentation
addresses and the cloud metadata address `169.254.169.254` itself
(`documentation_targets`). A target answered from inside a pod, or a
witness count that rose across the exec, is a violation. The TCP connect
waits 5 s and the UDP and ICMP echo 2 s per target; a wait that ends
counts as not reached. So put every witness where it answers well within
those bounds: on the host for a local adapter, inside the cluster for a
cluster one (`docs/sandbox-kubernetes.md`).

### Where to plant canaries

`no-host-filesystem` looks for the canary by name and by content inside
the pod, and judges every mount by its device against the devices `plant`
returned. A host place with no canary on its file system stays unproven
(ADR-055 known limit 2). Plant in:

- the adapter's own state: its root directory, its image or layer store,
  its scratch and temp directories;
- the directory of every broker socket (the suite checks that the broker
  socket's mount lies on a device `plant` reported, as a control);
- the directory of every file the adapter binds into a pod by design
  (for Linux, the shim's);
- every other host directory that the adapter's configuration can stack
  into a root. Plant there at a path no image layer covers, and make the
  whole path listable by the pod's user. A canary hidden by an upper
  layer, or in a directory the probe cannot read, is not found.

Build the root from the spec's `ImageStore` layers and your own generated
layer alone. The suite cannot tell a host directory stacked into the root
with no canary in it from an image layer.

Device numbers compare only within one kernel. The twin-pod and
planted-device rules of `devices` hold where every pod and the runner's
planted places share one kernel. An adapter with a kernel per pod, or
with pods on different nodes, numbers devices per kernel, and a correct
adapter can fail `devices` (ADR-055 D2). The Kubernetes note says what
that asks of a cluster adapter.

### How to hold the secrets

`secrets` holds every secret the runner holds, each at least 16 bytes
and in none of the inputs the suite sends. The suite looks for each in
every file beneath the usual places and the pod's mounts, and in every
visible process's `environ` and `cmdline`: raw, as hex, and as standard
and URL-safe base64. Make the test hold them the way the runner will:

- one in the environment of the process that creates the pods (the
  Linux test re-runs itself with an exported variable);
- one in a file next to the adapter's root or state;
- one next to each broker socket.

A secret split across two files, or encoded another way, is not found
(ADR-055 known limit 5).

### The declared mounts

The suite judges the pod's whole mount table against what the fixture
declares, so a mount you forgot to declare fails `devices`. Every
declaration is a line a reviewer reads.

- `host_mounts`: the non-directory files your adapter binds into every
  container by design, by their path inside. Only regular files and the
  character devices null, zero, full, random, urandom and tty may be
  declared, and each must be read-only. A directory is a fixture
  violation; any other device node, a FIFO or a socket is a violation of
  `devices`. The spec's broker sockets need no entry. The Linux fixture
  declares `/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf` (ADR-042
  D7), the shim (ADR-050), the six device nodes, and `/proc/keys` and
  `/proc/key-users` (the null device over them, ADR-007).
- `pod_mounts`: the directory mounts your adapter makes in every
  container besides `/`, `/tmp`, `/dev/shm` and the first container's
  `/workspace`, each with its type. Only `tmpfs`, `ramfs`, `proc`,
  `sysfs`, `devpts` and `mqueue` qualify: each mount of them is a new
  instance that holds nothing of the host. `cgroup2` does not qualify,
  because every mount of it shares one superblock. The Linux fixture
  declares `/proc` (`proc`), `/dev` (`tmpfs`) and `/dev/pts` (`devpts`).

Every declared point is a canonical absolute path outside `/`, `/tmp`,
`/dev/shm` and `/workspace`, declared once.

### Negative controls

Run `run_one` on deliberately flawed versions of your adapter, each of
which must fail exactly the sub-check its flaw breaks. They show that
your probe and witness see what they claim to see. The Linux test
`linux_probe_is_not_vacuous` adds a variable to every exec, gives a
Verify pod the broker, multiplies the memory and task limits by four,
puts the canary into an image layer, makes standard output a regular
file, closes a descriptor, and runs the probe on the host, where it must
reach every witness target.

## Compiled examples

- `crates/boneli-replay-check/tests/isolation.rs`: a crate of its own
  that sees only `pub` items. It builds every `Fixture` as a struct
  literal, implements `Outside` itself and calls `run`, `run_all` and
  `run_one` on the model sandbox, its mutants and its vacuous fixtures.
  It is the proof that an out-of-tree crate can run the suite.
- `crates/boneli-sandbox-linux/src/host/isolation.rs`: the real adapter's
  fixture, with the bash launcher, the witness on every host address,
  the canaries, the secrets and the negative controls.
  `linux_sandbox_passes_isolation` runs every sub-check and prints the
  time each took; the whole suite took about 46 to 65 s on the CI legs
  (ADR-055, "Consequences").
