# CLAUDE.md — boneli

Boneli reproduces bugs in a replica of the application with data, finds the
root cause with verified evidence and opens the fix as a pull request. This
repository holds everything that runs at the customer: domain, application,
sandbox runtime, shim, gateway, egress, adapters, runner, CLI and the bench
harness. Rust workspace, hexagonal architecture. Public repository
(Apache-2.0).

## Sources of truth

- Design: `docs/ARCHITECTURE.md` is the design baseline.
- Decisions since: `docs/adr/` (process in its README). A PR that makes a
  design decision adds or flips an ADR.
- Work: GitHub issues, labelled `area::*`, `P1`–`P3`, `size::*`, `epic`,
  `needs-adr`. The pinned "Task ledger" issue lists them in processing order.
- Releases: `docs/release.md` (versioning, the tag recipe, what ships:
  `tools/release-packages` for the glibc archives and
  `tools/release-packages-musl` for the static musl ones; ADR-019,
  ADR-111). `sh tools/test-release.sh` tests the release tooling; its
  `notices_real_graph_shim_musl` needs both musl targets installed.

## Invariants

1. **Crate graph:** `boneli-domain` → nothing; `boneli-app` → domain;
   adapters → domain, app and support crates; support crates (`boneli-sys`,
   `boneli-http`, `boneli-https`, ...) stay generic; composition roots
   (`boneli-runner`, `boneli-gw`, `boneli-egress`, `boneli-shim`,
   `boneli-cli`) wire adapters and nothing depends on them. The test-only
   roots `boneli-replay-check` (ADR-002) and `boneli-acceptance` (live
   tests, ADR-014 D12) are leaves too, and so is the tool root
   `boneli-arch-check`, the architecture checker itself (ADR-015).
   `tools/check-architecture.sh` enforces it.
2. **Core purity** (domain, app): no external dependencies, no wall clock,
   filesystem, network, environment, threads, processes, async or
   `HashMap`/`HashSet`. Runs replay deterministically from the event log.
   Both crates are `#![no_std]` with `alloc` and must build for
   `x86_64-unknown-none`; a token scan covers what `no_std` cannot remove
   (async, `core::arch`, atomics, pointer addresses, format specs that end
   in `p` in any file of the package and after escapes, `concat`,
   `stringify`, `env`, `option_env`, glob imports from `fmt`, `use` items
   built from macro metavariables, `core::task` and its wakers, `{` or `}`
   in core file paths, `include_str!` paths that are absolute or contain
   `..` or a backslash). The scan is a best-effort first layer; the gate for address
   leaks is the two-process replay test in `boneli-replay-check`, which
   folds the domain's scenario corpus (ADR-002) and plays the app corpus,
   `DebugTicket` on the in-memory adapters with every fault kind injected at
   every port call (ADR-004), as decided at STOP 2 of #28, and compares
   the violation of every contract mutant too (ADR-004, D10). Dependency
   `cfg`s of core crates are also
   evaluated on `x86_64-unknown-none` (ADR-001).
3. **Pure Rust, minimal dependencies:** every edge into an external crate,
   transitive ones included, needs a record with a reason in
   `tools/architecture.toml`; a new crate name needs an ADR or a row in
   ARCHITECTURE, and every edge into `libc` needs its own accepted ADR that
   names it. Edges count unless their `cfg` is false on every checked Linux
   target (x86_64 and aarch64, gnu and musl); flag-dependent cfgs such as
   `crt-static` count as true. Sources are crates.io only; path dependencies
   point to members. The "do not use" list is enforced in `deny.toml`.
   Widening either needs an ADR (ADR-001).
4. **Unsafe only in `boneli-sys`.** Every other crate inherits the workspace
   lints, which forbid it; the check also scans every other crate for the
   `unsafe` token and requires the doctest attribute
   `#![doc(test(attr(forbid(unsafe_code))))]` in its lib root. `boneli-sys`
   has its own `[lints]` table instead (rule `sys-lints`): every workspace
   lint except `unsafe_code` at the same or a stricter level, the lints of
   `[check] unsafe-lints` (`unsafe_op_in_unsafe_fn`,
   `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`,
   `unwrap_used`) at `forbid`, so no inner `#![allow]` can lower them, and
   nothing else below `deny` (ADR-007, D6). No
   `.cargo/config*`, `clippy.toml`, `rust-toolchain*`, proc-macro crate,
   `#[path]`, `include!` or target source outside `.rs`; no build script in
   a member outside `roles.build-script` in `tools/architecture.toml` (empty;
   adding a crate needs an ADR) (ADR-001). A build script in an external
   dependency needs an accepted ADR that approves it for that crate in
   the sentence `<crate>'s build script is approved`: the key
   `build-script = "ADR-NNN"` on its `[external.<crate>]` record, required
   by the check for every reachable external crate whose cargo metadata
   has a build script (`httparse`: ADR-003; `libc`, `ring`, `rustls`:
   ADR-005; `num-traits`: ADR-016). The approval is per crate, not per
   version (ADR-005).
5. **The sandbox holds no secrets and has no network.** Capabilities reach it
   only through broker sockets. The MVP subscription token is the one
   documented exception.
6. **Gates are deterministic and fail closed.** A fix is verified in a clean
   sandbox from the base SHA and the diff only; nothing from the agent's
   sandbox is trusted.
7. **Ports are synchronous traits** in `boneli-app` (std threads, no async
   runtime). Every port has an in-memory adapter in `boneli-memory` and a
   contract suite in `boneli_app::contract` that the real adapters reuse;
   every clause has a mutant in `boneli-replay-check` that fails it
   (ADR-004). A `Sandbox` adapter also passes the isolation suite
   `boneli_app::contract::isolation`, whose every sub-check has a mutant
   that fails it and no other (ADR-055).
   A port error that can be either side's (`SandboxError::Failed`,
   `DataError::Failed`, `ReplicaError`'s failures) carries a
   `FaultOrigin`, `Host` or `Workload`, set where it is made; no caller
   reads a detail to find whose a failure is (ADR-087).
8. **File locks only through `boneli_private_dir::lock`** (ADR-030), rule
   `file-lock`: its `FileLock` and `HandOff` hold the release rule (unlock
   before close, only the owner unlocks, owner = pid + pid namespace).
   Everywhere else the check fails raw lock names (`flock`, `LOCK_EX`,
   ...) and the `File` lock methods; Mutex and stdio locks pass only as
   `Mutex::lock(&m)`, `m.lock().unwrap_or_else(PoisonError::into_inner)`,
   `m.try_lock().as_deref()` or `io::stdout().lock()`, never inside a
   macro. `#[cfg(test)] mod` blocks and integration tests under `tests/`
   are not scanned.

## Validation (CI equivalent — run before every commit)

Once per machine: `rustup target add x86_64-unknown-none`.
`tools/check-architecture.sh` builds the checker (`boneli-arch-check`) into
`target/arch-check` on first use and then runs it (ADR-015).

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
tools/check-architecture.sh
tools/check-architecture.sh --fixtures
cargo deny check
tools/changelog.sh check origin/main
```

CI also runs `cargo check -p boneli-sys --all-targets --target <t>` for
`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (once per
machine: `rustup target add` both).

### Host tests (boneli-sys)

`boneli-sys` creates user namespaces, so its host tests are
`#[ignore = "host: ..."]` and need a prepared host: unprivileged user
namespaces (on Ubuntu 23.10+ an AppArmor profile that allows them), a
cgroup v2 hierarchy mounted with `nsdelegate` whose cgroup the tests run in
is delegated to the user with the cpu, io, memory and pids controllers
and has no `io.max` limit on it or above it (ADR-046), Landlock ABI 2 and Linux 6.1 (ADR-007 D5, ADR-044). They never need root
and never call `sudo`; a missing feature fails them with the probe's
message instead of skipping them. Run them in a delegated scope:

```sh
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self BONELI_SYS_HOST_GAPS=syslog,shmget-hugetlb \
  cargo test -p boneli-sys -- --ignored
```

- `BONELI_SYS_EXPECT_MISSING`: unset or empty, the probe test requires
  that the host lacks nothing; set to a comma-separated list of probe ids
  (`userns-apparmor`, `cgroup-not-delegated`, ...), it requires exactly
  that set. CI uses it to prove the error a stock runner gives.
- `BONELI_SYS_HOST_GAPS`: what this host cannot show, by id (ADR-007, D5).
  `syslog`: the host gives EPERM to `syslog` without the filter already
  (`kernel.dmesg_restrict` 1); `shmget-hugetlb`: likewise for
  `shmget(SHM_HUGETLB)` (the user is outside `vm.hugetlb_shm_group` and
  lacks `CAP_IPC_LOCK`); `socket-inet-packet` and `ioctl-siocgifbr`: the
  host lacks af_packet (no `/proc/net/packet`) or the bridge module (no
  `/sys/module/bridge`), so the test does not try that row, which would
  load the module; `setsockopt-tcp-ao` and `setsockopt-tcp-md5`: the
  kernel answers ENOPROTOOPT for the option already (6.1 lacks TCP-AO but
  answers EINVAL first, so the row is observable there, ADR-045); `nosys-<name>`: the host kernel lacks the `NeedsCap` census
  syscall `<name>`; `alarm-rtc`: the host has no RTC alarm device, so
  `timer_create` and `clock_nanosleep` on an alarm clock answer
  EOPNOTSUPP before their capability check; `hugetlbfs-mount`: the host
  has no hugetlbfs mount. Exact: an unknown id fails, and so does a listed id that turns
  out observable. The command above has the dev host's value (Fedora 44,
  measured); CI sets it per leg in `.github/workflows/ci.yml` and `floor.yml`. The kTLS
  row is no gap id: whether the `tls` ULP is there differs between hosts
  of one image, so the test reads `/proc/sys/net/ipv4/tcp_available_ulp`
  and requires the row observed where it lists `tls`.
- `BONELI_SYS_TEST_CGROUP=self`: the scope was started for this test run,
  so the harness may reorganize its own cgroup: it moves the run's
  processes into `leaf/` and creates every sandbox's cgroup next to it
  (ADR-007, D8). Without it every host test that starts a sandbox
  fails. Never set it in a terminal whose cgroup holds other processes.

The unit tests also run in the mixed form `cargo test -p boneli-sys --lib
-- --include-ignored` in the same scope, which CI does not run (#249): a
host unit test holds `test_guard::host_lock`, which keeps out the other
host tests and the plain tests that start a child (they hold
`test_guard::share_children`, shared among themselves) and fails, naming
it, if a child of the process is alive once it holds them. Its leak checks
run the call on a thread with a descriptor table of its own
(`test_guard::on_private_table`: `unshare(CLONE_FILES)`, then every
descriptor from 3 up closed in that copy but the cgroup parent's) and
compare that table before and after, exactly (`test_guard::assert_own_fds`),
so other tests' descriptors never count and a descriptor the call leaves
open or closes fails at once.

Every sandbox these tests start runs without capabilities, with
`no_new_privs`, in a Landlock domain that allows execution beneath its
root only (ADR-047), and under the seccomp policy (ADR-007, D2 and D9); so
do boneli-oci's sandbox runs below. Its errno rows are answered by a
supervisor thread (`seccomp-notify`) in the test process, which records
each denied call (ADR-043); the probe id `seccomp-notify` names a host
whose kernel lacks the wait-killable receive (a feature of 5.19) or
whose runner already sits under a seccomp filter with a listener, and
`kernel-floor` a kernel whose pids controller has no `pids.peak`, so one
older than 6.1 (ADR-044). The supervisor tests that need a seam (a lost supervisor, a killed caller,
signals around the receive) are unit tests in
`src/seccomp/notify.rs`, which re-run the unit-test binary in the
sandbox; `notification_cost` prints what a denied call costs with and
without the listener. `Unproven` census entries print with
their reason outside libtest's capture on every run. The tests of
`boneli_sys::init` (`tests/boneli_sys_tests/init.rs`, ADR-050) need a
probe of one thread that is PID 1, so their probes run from the test
binary's `.init_array` before libtest starts, on `BONELI_SYS_PROBE=init-*`.

**The kernel floor** (ADR-045): `.github/workflows/floor.yml` boots Debian
12's generic cloud image (Linux 6.1) under QEMU with KVM, prepares it with
the host-setup block below (step 4 included) and runs every host test of
boneli-sys's two executables, of the adapter's one and of the shim's one
(on the static musl shim) inside; it runs on PRs and main pushes that touch its inputs, every Monday
and on dispatch, and is not a required check. Its pins, gap list and
expected-missing set are matrix literals in the workflow.
`tools/floor-vm.sh` runs the plumbing on any x86_64 host with KVM (inputs:
the `FLOOR_*` variables the workflow sets; the tests must be built
against a glibc the guest has), and `sh tools/test-floor.sh` tests the
tooling without a VM. A test that fails there for a reason other than a
listed gap is fixed, not listed. To refresh the pin:

1. Pick a newer release serial of `cloud.debian.org/images/cloud/bookworm/`
   (never `daily/`; the workflow prints the newest one).
2. Copy the generic amd64 image's SHA-512 from that serial's `SHA512SUMS`.
3. Read the kernel package and version from the serial's
   `debian-12-generic-amd64-<serial>.json`.
4. Find the archive and the snapshot timestamp:
   `snapshot.debian.org/mr/binary/<package>/<version>/binfiles?fileinfo=1`
   (`archive_name`, `first_seen`).
5. Update the literals; the PR's runs check the new pin.

### Host tests (boneli-sandbox-linux)

The adapter's host tests (`src/host/`, ADR-042) run pods, with the same
host needs and the same `BONELI_SYS_TEST_CGROUP` as boneli-sys's. What a
production host needs, the preflight's overrides and the runner's
resources are in the operator guide, `docs/sandbox-linux.md`. They are
unit tests: the faults they inject (a lost supervisor, a freeze without
time) exist only under `cfg(test)`. A container's root is the host's `/usr`
as a read-only layer, so a pod of these tests binds nothing of the host,
and they need `sh`, `unshare`, `getent` and `perl` in `/usr/bin` (`perl`
makes the calls a program without threads must make itself). The run sets
`memory.swap.max` of its own `leaf/` to 0, as the adapter does.

```sh
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_SANDBOX_LINUX_EXPECT_REFUSED=module-autoload,supplementary-groups,yama-ptrace-scope \
  cargo test -p boneli-sandbox-linux -- --ignored
```

- `BONELI_SANDBOX_LINUX_EXPECT_REFUSED`: the host preflight's checks
  (ADR-042 D9: `features`, `nsdelegate`, `module-autoload`,
  `supplementary-groups`, `binfmt-interpreter`; ADR-049:
  `ext4-fast-commit`, the file system of a fresh root beside the tests';
  ADR-060: `yama-ptrace-scope`) this host refuses without overrides,
  exactly; unset or empty, none.
  `preflight_matches_this_host` and `root_file_system_matches_this_host`
  check it; the command above has the dev host's value, and CI sets it
  per leg in `ci.yml` and `floor.yml`. Every other host test overrides
  `module-autoload`, `supplementary-groups`, `binfmt-interpreter` and
  `yama-ptrace-scope` (`HostOverrides`), so it runs on hosts that fail
  them; it does not override `ext4-fast-commit`. Yama's scopes 2 and 3
  pass the check, but there `a_debugger_works_inside_one_exec` and the
  `boneli-sys` host tests that read their children's `/proc/<pid>/mem`
  and `/proc/<pid>/syscall` (`src/anchor.rs`, `src/spawn.rs`) fail, and 3
  cannot be lowered before a reboot.
- `BONELI_SANDBOX_LINUX_STACKED`: the directory of the floor guest's
  stacked fixtures (`tools/floor-guest.sh stacked`: overlays over
  loop-mounted ext4 with and without fast commits, made as root inside
  the throwaway VM). `stacked_roots_on_real_overlays` checks ADR-049 D7
  on them; `floor.yml` sets it, and where it is unset the test prints
  `skipped:` and passes.
- `BONELI_SANDBOX_LINUX_DISK`: the directory of the disk fixtures of
  `ci.yml`'s `sandbox` legs (step "Disk fixtures": 2 GiB images of ext4
  without fast commits, xfs with and without parent pointers, btrfs, btrfs
  with sha256 checksums, that under `compress-force=zstd`, and
  `btrfs-frag`, a 1,280 MiB sha256 btrfs filled with 4 KiB files and every
  other one deleted, so its free space is 4 KiB holes; loop-mounted as
  root on the throwaway runner, listed in its file `fixtures`).
  `seal_disk_budget_on_real_file_systems` seals 2,000-node samples on
  each, prints every charge next to what the file system's used bytes
  grew by, which it must cover, with the extents `filefrag` counts and
  the seal's time, refuses a sample over a
  budget of half its charge (ADR-064), and under a total of 3/2 of that
  sample's charge seals it once, refuses it a second time and seals it
  again after a release (ADR-073). `BONELI_SANDBOX_LINUX_DISK_EXPECT`
  names the fixtures the run must find, exactly; where both are unset
  the test prints `skipped:` and passes.
- `linux_sandbox_passes_contract` is the `Sandbox` contract suite on the
  real adapter; its `wall-limit` runs a command of 20 s to its end.
- `linux_sandbox_passes_isolation` is the isolation suite (ADR-055) on the
  real adapter, each sub-check timed in its report lines (56 to 74 s in
  all on the dev host at the 64 MiB floor, `cpu` the most). Its probe is
  the test binary, started by `bash --norc --noprofile --posix` (which
  hands it the exec's standard output, leaves a closed 0 or 2 closed and
  names it, passes the number of environment entries it read, which the
  probe compares with its own before anything else, and is gone; never
  perl, which fills closed ones), in an
  image of the probe, perl, bash, env and the libraries `ldd` lists for
  them, so the run needs `ldd`, `/usr/bin/bash` and `/usr/bin/env` too.
  The test prints the bash version it ran.
  `linux_probe_is_not_vacuous` runs single sub-checks on flawed adapters
  and the probe on the host; `probe_sees_a_controlling_terminal` needs a
  pseudo-terminal (`/dev/ptmx`).
- `adapter_timing_report` prints the times ADR-042 D8's hang bounds come
  from: 50 runs idle, and 3 at the CPU floor (`cpu_millis` 10) with 1 GiB
  of dirty heap in the runner. `BONELI_SANDBOX_LINUX_TIMING=full` runs the
  floor 50 times and adds 8 CPU spinners per CPU; run it by hand when the
  bounds or what they bound changes.
- `export_skips_dependency_mounts` (the tree reader, D5) runs itself again
  under `unshare -Urm`; the rest of the reader's tests need no host and run
  in every `cargo test`, and so do the preflight's fixtures
  (`preflight::tests`).
- `root_check_ignores_a_non_utf8_mount_point` (ADR-063) runs itself again
  under `unshare -Urm` too: it mounts a tmpfs at a name with bytes that
  are not UTF-8, reads the kernel's line for it back through the
  preflight's parser, and requires the fast commit verdict on a fresh
  root to be the one before the mount.

The kernel-floor leg (`floor.yml`) runs this crate's host tests in its 6.1
guest too.

### Host tests (boneli-shim)

The shim's host tests (`tests/boneli_shim_tests/`, ADR-050) run it in
pods of the real adapter, built as the adapter's own host tests build
theirs, and on `boneli_sys::spawn` for what a pod cannot have (a host file
as stdin, a writable bind), each case next to the same program without
the shim. They need the same host and the same `BONELI_SYS_TEST_CGROUP`
as boneli-sys's, and `sh` and `perl` in `/usr/bin`. The `relayed::` tests
run it with `--relay-output` (ADR-062); those that depend on Yama's
scope print it. They run the binary named by `BONELI_SHIM_BINARY` (a
relative path is taken from the workspace root), else cargo's build of
the crate's binary, and print which one and whether it is static;
`binary::shim_binary_is_static` fails, naming the variable, when it is
unset. CI builds the static musl binary on each `sandbox` leg and on the
floor leg and runs the suite on it. The relay's tests (`relay::tests`),
the output relay's (`output::tests`) and the argument, exit-code,
mountinfo, rule and descriptor tables are unit tests on real sockets and
run in every `cargo test`. The two `spawned::` tests expect what the
host's Landlock ABI gives: from ABI 3 the domain's `EACCES`, below it
(the 6.1 floor) the shim's refusal to start.

```sh
cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
  cargo test -p boneli-shim --test boneli_shim_tests -- --ignored
```

### Host tests (boneli-cli)

The ignored tests of `boneli-cli` (`tests/boneli_cli_tests/host.rs`,
ADR-093) run the built `boneli` itself, each time in a child cgroup of the
run's own scope, since it must be alone in its cgroup.
`check_builds_the_linux_adapter` runs `boneli check` with the real adapter
and the static shim, under the overrides every host test of the adapter
sets; `leftover_pod_is_killed_first` kills a process that holds a pod (the
test binary again, `holds_a_pod`, which does nothing on its own) and
expects the next `boneli check` to end the pod and remove the directory;
`leftover_pod_of_an_unreaped_process_is_killed` does the same while the
killed process is still a zombie; `a_full_file_system_is_swept_first` runs
itself again under `unshare -Urm` in a root of its own, a 1 MiB tmpfs that
a dead process's directory fills, and so do
`a_program_on_a_noexec_mount_is_refused`,
`mounts_at_the_store_root_are_seen` (a read-only mount and a bind mount)
and `a_bind_mount_inside_another_directory_is_refused` (ADR-095 D5, bind
mounts of directories inside other configured ones, a tmpfs mounted
inside `work`, two spellings on a casefold tmpfs and trust directories
bound or linked into `work`, beside an nsfs bind),
`trust_state_bound_onto_another_directory_is_refused` (a root's `tuf/`
or `lock` bound onto a store, a part of one, `work` or `images.root`,
ADR-095 A1) and `a_mount_in_work_is_not_swept` (a store bound at a
process directory's name and a mount below a dead one, ADR-095 A2), and in
`tests/boneli_cli_tests/trust.rs` `bind_mount_alias_is_refused` (a trust
directory bound below the other's `tuf/`) and `tuf_aliases_are_refused`
(one `tuf/` bound onto or below the other's, ADR-095 D3) and
`a_mount_inside_tuf_is_refused` (ADR-095 A1);
`playbooks::root_owned_playbooks_are_read_through_the_group` runs itself
again under `unshare --map-auto --map-root-user` (it needs `newuidmap`,
`newgidmap` and a range for the user in `/etc/subuid` and
`/etc/subgid`), builds playbook directories owned by root there and
loads them as uid 1 with the supplementary group 2: the root-owned
layout read through the effective or a supplementary group loads, every
other owner, group and mode is refused by its rule (ADR-099 D4);
`real_egress_log_round_trip` sends one allowed and one refused `CONNECT`
through the real `boneli-egress` and compares the stored log with what the
proxy wrote. It connects to registry.npmjs.org and sends it nothing.
`run::run_end_to_end_on_the_fake_api` (`tests/boneli_cli_tests/run.rs`,
ADR-106 D10) runs `boneli run` through every stage in a process of its
own (the test binary again, `run::runs_the_fixture`, which does nothing
on its own) on `boneli-acceptance`'s fixture replica with a
`[repository]` of a scratch `file://` repository (the host's `git`): it
pulls the fixture's two images into a store of its own, prepares through
the real egress (registry.npmjs.org), probes through a fake `CONNECT`
proxy, and runs triage with the pinned claude, named by
`BONELI_CLAUDE_CODE_BINARY`, on a copy of the acceptance fake Messages
API; it checks the summary, the store, the sessions' host lists, that
the probe pod's network namespace is not the runner's and holds no
interface out (`lo` and at most the kernel's fallback tunnels), that the probe's direct commands could not connect in the pod
while the IPv4 one does not hold when run on the host, and that nothing
is left in `work` (about 90 s on the dev host).
`debug::debug_end_to_end_on_the_fake_api` and
`debug::wrong_fix_fails_the_gate_on_the_fake_api`
(`tests/boneli_cli_tests/debug.rs`, ADR-114) run `boneli debug
--dry-run` the same way (the test binary again,
`debug::debugs_the_fixture`) on that fixture with one planted bug,
`util/greet.js` without its space, committed in a scratch repository
that a git program of the test's maps the replica's `https://` URL onto
(`url.<file URL>.insteadOf`, so the verifier's git calls reach it too):
the real egress for the prepare, then one copy of the fake Messages API
per job session, each with its job's script (triage `ready`, a
reproduction test written through `Bash`, a root cause citing
`util/greet.js` line 1, after a first answer that also cites the test and
is handed back (ADR-128), the fix), the real `ReplicaVerifier` on real
pods and the memory forge. The first scripts the space back and needs
`delivered` with every fix check passed (lint and typecheck not
declared), the second a comment only and needs `gate_failed` on
`ReproductionTest` and exit 1. Both check the summary, five egress logs
in the store, every transcript of the replayed run log, the sessions'
host lists, four claude execs, nothing pushed (`git for-each-ref`) and
nothing left in `work`, and print each stage's time (134 to 347 s each
on the dev host). The seven fixture runs, `boneli onboard`, `boneli case
build` and `boneli bench` (twice) below among them, hold one lock, so they
run one after another.
`onboard::onboard_end_to_end_on_the_fake_api` (`tests/boneli_cli_tests/onboard.rs`,
ADR-112 D4) does the same for `boneli onboard` (`onboard::onboards_the_fixture`
in its own process): the fixture project without its `replica.toml` and
`hidden/` in a scratch `file://` repository, the pinned claude on the fake
Messages API proposing the fixture's hand configuration, the counted pods
on `boneli-tally-socket` (so it needs Linux 6.16); it checks `Ready` with
origin `Agent`, the stored record and `ready_config` on the store, one API
session, one claude exec and nothing left in `work`, then a build of one
attempt whose proposal names another commit and ends `exhausted` at the
check (60 to 95 s together on the dev host).
`case_build::builds_the_synthetic_set`
(`tests/boneli_cli_tests/case_build.rs`, ADR-119) builds a synthetic case
set with `boneli case build`, three passes and one run of the program
itself, each stage in a process of its own (`case_build::runs_a_stage`);
`bench::dry_run_scores_and_controls` and
`bench::measured_round_on_the_fake_api` (`tests/boneli_cli_tests/bench.rs`)
run `boneli bench` over such a set the same way (`bench::runs_a_stage`);
"The benchmark cases (#16)" below.
`boneli-egress-process` has one ignored test, the `Egress` contract suite on
the real proxy. They need the host and the `BONELI_SYS_TEST_CGROUP` of
boneli-sys's, and fail, naming the variable, when a binary is not named.
`trust::trust_refresh_live` runs `boneli trust refresh` against both
real TUF repositories, into empty trust directories and once more
(ADR-095); it is `#[ignore = "network: ..."]`, needs no host preparation,
and `oci-acceptance` runs it in the TUF step, not in this one.
CI runs both in `oci-acceptance`. Everything else, the configuration rules,
the sweep on a fake cgroup tree and the egress sessions on a fake proxy
included, runs in every `cargo test`.

```sh
cargo build --release --locked -p boneli-egress
cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_EGRESS_BINARY=target/release/boneli-egress \
  BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
  BONELI_CLAUDE_CODE_BINARY=<the pinned linux-x64 claude> \
  cargo test -p boneli-cli -p boneli-egress-process -- --ignored --nocapture \
  --skip trust::trust_refresh_live --skip onboard::onboard_live_on_the_fixture \
  --skip bench::measured_live
```

`onboard::onboard_live_on_the_fixture` is `boneli onboard` on the real
Messages API with the operator's token (`BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE`)
and environment playbook (`BONELI_LIVE_ENV_PLAYBOOK_DIR`), run by hand and
in no workflow, at most 6 USD a run (ADR-112); its command is in
`onboards_the_fixture_live`. `bench::measured_live` is a paid round of
`boneli bench` on three synthetic cases, with the token and the debugging
playbooks (`BONELI_LIVE_DEBUG_PLAYBOOK_DIR`), by hand and in no workflow
too, at most 0.45 USD and one model turn per case a run (ADR-119 D5). It
opens no session to the API unless all three cases were calibrated in that
round. It keeps the round's evidence in `BONELI_LIVE_BENCH_OUT`, a private
directory outside every clone of this project that is empty or holds only
the `lock` of a try refused before its round started, checked before
anything is paid. A miss passes; a round that measured not all three cases
fails. Its command is in its doc comment, and
`bench::dry_run_scores_and_controls`
passes on the same host and commit first.

### Host tests (boneli-oci)

`boneli-oci`'s host and network tests live in one target,
`boneli_oci_tests`, with the same host needs and the same harness
variable (ADR-009). `host::` mounts a pulled synthetic image in the
sandbox, and checks a casefold store root (tmpfs `casefold`, Linux 6.13;
list `tmpfs-casefold` in `BONELI_OCI_HOST_GAPS` where the kernel lacks it),
a ramfs root through `unshare -Urm`, a store opened in a PID
namespace without its own `/proc` through `unshare -Urpfm`, and that a
second store's trim with a budget of 1 keeps the layers of a running
sandbox (`mounted_layers_survive_trim`, ADR-025), and that the sweep of
a dead owner's names removes nothing behind a mount
(`the_sweep_crosses_no_mount`, ADR-110 D7). `network::` pulls
`node:22` and `postgres:17` from Docker Hub as references the agent chose,
under the first-stack exemption `docker.io` + `library/` (ADR-032), and
runs them, and checks
image signatures (ADR-029): `signatures_on_docker_hub` pulls the signed
`chainguard/node` under a `Required` rule and refuses the unsigned
`node:22` with no layer request (and the agent's `node:22` with no
connection), and `signatures_elsewhere` pulls signed
images from GHCR, `cgr.dev` and Artifact Registry;
`provenance_claims_on_ghcr` pulls jq from GHCR under a rule with SLSA
provenance claims and refuses it under another source repository
(ADR-031), `certificate_claims_on_ghcr` pulls it under Fulcio
certificate claims with the statement agreement and refuses it under
another build trigger (ADR-034), and `provenance_v02_on_ghcr` does the
same as `provenance_claims_on_ghcr` for flux-cli's SLSA v0.2 provenance
in a cosign `.att` (ADR-036), and `signatures_on_rekor_v2` pulls
bex-cnb-run from GHCR, signed through a Rekor v2 entry with its time from
an RFC 3161 timestamp, and refuses it under another SAN (ADR-038); CI
runs them in the weekly
`oci-acceptance` workflow, not on every PR. `proxy::node_pulls_through_the_proxy`
pulls `node:22` through the HTTP proxy named by `BONELI_OCI_TEST_PROXY`
(`host:port`, ADR-039) and fails, naming the variable, when it is unset;
`oci-acceptance` runs it through Squid with direct outbound 80 and 443
rejected for the runner user.

```sh
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  cargo test -p boneli-oci --test boneli_oci_tests -- --ignored host::
```

**Preparing a host** takes the block below, run once with root through
`sudo`. CI runs exactly this block (it extracts it between the markers),
so a user and CI prepare a host the same way. Inputs: `TARGET_DIR`,
cargo's target directory; `RUN_USER`, the user who runs the tests;
`ENABLE_LINGER=1` on hosts without a login session.

1. **AppArmor** (only where `kernel.apparmor_restrict_unprivileged_userns`
   is 1): a profile that allows user namespaces for the test binaries of
   `boneli-sys`, `boneli-oci` and `boneli-sandbox-linux`, for the pod
   acceptance and the Claude Code live run of `boneli-acceptance` and for
   the host tests of `boneli-shim` and `boneli-cli` only,
   `boneli_{sys,oci,sandbox_linux,acceptance_sandbox,acceptance_claude_code}-<hash>` and
   `boneli_{sys,oci,shim,cli}_tests-<hash>` under `$TARGET_DIR/<profile>/deps/`
   (cargo before 1.100) or
   `$TARGET_DIR/<profile>/build/boneli-{sys,oci,sandbox-linux,acceptance,shim,cli}/<hash>/out/`
   (cargo 1.100's build directory layout), and a second one, `boneli-cli`,
   for the program itself, `$TARGET_DIR/<profile>/boneli`, whose adapter
   tries a sandbox at the start. The shim binary itself
   (`boneli_shim-<hash>`) is not matched: it runs inside the sandboxes
   those tests create. Everything else on the host keeps
   the restriction; what the test binaries exec inherits the profile. Undo: `sudo apparmor_parser -R
   /etc/apparmor.d/boneli-sys-tests && sudo rm
   /etc/apparmor.d/boneli-sys-tests`. Builds with `--target <triple>` sit
   one directory deeper and are not matched. **The profile grants user
   namespaces to whatever sits at those paths, and the building user can
   write them**: on a shared or desktop host that lifts the restriction
   for that user. A production runner needs a root-owned binary path
   (#8).
2. **cgroup delegation**: user managers get the cpu, io, memory and pids
   controllers (systemd delegates only some by default; io is the one
   usually missing). Undo: remove the drop-in and `sudo systemctl
   daemon-reload`. A desktop session needs a re-login before it applies.
3. **Linger** (`ENABLE_LINGER=1`): a user manager without a login, which
   `systemd-run --user` needs on CI and servers; it is restarted so the
   delegation applies, and the block waits for its own socket,
   `systemd/private`, which `systemd-run --user --scope` connects to;
   hosts without `dbus-user-session` never get the D-Bus `bus` socket
   (30 s is a hang bound, not a target). Undo: `sudo loginctl disable-linger "$RUN_USER"`.
4. **Module autoload** (opt-in, `MODPROBE_INSTALL=1`; CI sets it): an
   `install <module> /bin/false` line in
   `/etc/modprobe.d/boneli-sandbox.conf` for every tc classifier (every
   module whose name starts with `cls_` or `cls-`, in any directory, and
   every module a `cls_*` alias names) and binfmt handler module of the
   running kernel, the modules the
   preflight of `LinuxSandbox` checks (ADR-042 D9; ADR-007 D2, residual
   risks 3 and 4). It changes what the host can load, so it is not run by
   default: the dev host keeps its modules (#8 STOP 1), and its host tests
   override the check. Undo: `sudo rm /etc/modprobe.d/boneli-sandbox.conf`.

The checks on `TARGET_DIR` keep AppArmor glob and quoting characters out
of the profile (the path must match `[A-Za-z0-9._/-]`, before and after
it is resolved) and refuse `/`, which would turn the glob into one over
the whole filesystem; `realpath` because AppArmor matches the resolved
exec path. `crates/boneli-sys/tests/boneli_sys_tests/host_setup.rs` runs
the block against a fake `sudo`.

<!-- host-setup:begin -->
```sh
# Inputs: TARGET_DIR (cargo's target dir), RUN_USER (who runs the tests),
# ENABLE_LINGER=1 on hosts without a login session (CI, servers);
# APPARMOR_USERNS=1 or 0 overrides the sysctl check of step 1;
# MODPROBE_INSTALL=1 runs step 4, MODULES_DIR (default: the running
# kernel's /lib/modules directory) is where it reads the module lists.
set -eu
export LC_ALL=C
check_target_dir() {
  case $1 in
    / | *[!A-Za-z0-9._/-]*) echo "host-setup: TARGET_DIR must not be / and must match [A-Za-z0-9._/-]" >&2; exit 2 ;;
  esac
}
check_target_dir "$TARGET_DIR"
TARGET_DIR=$(realpath -e -- "$TARGET_DIR")
check_target_dir "$TARGET_DIR"
# 1. AppArmor (Ubuntu 23.10+): allow user namespaces for the test binaries of boneli-sys, boneli-oci, boneli-sandbox-linux, the pod acceptance, the Claude Code live run, the shim and CLI host tests and the built boneli only.
if [ "${APPARMOR_USERNS:-$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)}" = 1 ]; then
  sudo tee /etc/apparmor.d/boneli-sys-tests >/dev/null <<EOF
abi <abi/4.0>,
include <tunables/global>
profile boneli-sys-tests $TARGET_DIR/*/{deps,build/boneli-sys/[0-9a-f]*/out,build/boneli-oci/[0-9a-f]*/out,build/boneli-sandbox-linux/[0-9a-f]*/out,build/boneli-acceptance/[0-9a-f]*/out,build/boneli-shim/[0-9a-f]*/out,build/boneli-cli/[0-9a-f]*/out}/boneli_{sys,sys_tests,oci,oci_tests,sandbox_linux,acceptance_sandbox,acceptance_claude_code,shim_tests,cli_tests}-[0-9a-f]* flags=(unconfined) {
  userns,
}
profile boneli-cli $TARGET_DIR/*/boneli flags=(unconfined) {
  userns,
}
EOF
  sudo apparmor_parser -r /etc/apparmor.d/boneli-sys-tests
fi
# 2. cgroup v2: delegate cpu, io, memory and pids to user managers.
sudo mkdir -p /etc/systemd/system/user@.service.d
printf '[Service]\nDelegate=cpu io memory pids\n' | sudo tee /etc/systemd/system/user@.service.d/boneli-delegate.conf >/dev/null
sudo systemctl daemon-reload
# 3. Headless hosts: a user manager without a login, restarted so the delegation applies.
if [ "${ENABLE_LINGER:-0}" = 1 ]; then
  sudo loginctl enable-linger "$RUN_USER"
  sudo systemctl restart "user@$(id -u "$RUN_USER").service"
  i=0; until [ -S "/run/user/$(id -u "$RUN_USER")/systemd/private" ]; do
    i=$((i + 1)); [ "$i" -le 30 ] || { echo "host-setup: no user manager socket after 30 s" >&2; exit 1; }; sleep 1
  done
fi
# 4. Opt-in (MODPROBE_INSTALL=1): keep this kernel's tc classifier and binfmt handler modules out (ADR-042 D9).
if [ "${MODPROBE_INSTALL:-0}" = 1 ]; then
  modules_dir=${MODULES_DIR:-/lib/modules/$(uname -r)}
  if [ -d "$modules_dir" ]; then
    [ -r "$modules_dir/modules.alias" ] && [ -r "$modules_dir/modules.dep" ] || { echo "host-setup: no module lists in $modules_dir" >&2; exit 1; }
    { awk '$1 == "alias" && ($2 ~ /^net[-_]cls[-_]/ || $2 ~ /^binfmt[-_]/ || $2 ~ /^cls[-_]/) { print $3 }' "$modules_dir/modules.alias"
      awk -F: '{ n = split($1, p, "/") } p[n] ~ /^cls[-_]/ { sub(/\..*$/, "", p[n]); print p[n] }' "$modules_dir/modules.dep"
    } | tr - _ | sort -u | sed 's|.*|install & /bin/false|' | sudo tee /etc/modprobe.d/boneli-sandbox.conf >/dev/null
  fi
fi
```
<!-- host-setup:end -->

### Live test (boneli-forge-github)

`boneli-acceptance`'s `tests/github.rs` runs the real git adapter and the
GitHub forge against the operator's GitHub App and private test
repository (ADR-014, D12). It is `#[ignore = "network: ..."]`, runs by
hand before a change to `boneli-forge-github` or to the git push and
credential path merges, and fails, naming the variable, when one of the
`BONELI_GITHUB_*` variables is missing. Setup: `docs/forge-github.md`.

```sh
cargo test -p boneli-acceptance --test github -- --ignored --nocapture
```

### Live test (the real-image pod)

`boneli-acceptance`'s `tests/sandbox.rs` (target
`boneli_acceptance_sandbox`) pulls `node:22` and `postgres:17` from Docker
Hub with `boneli-oci` and runs them as one pod of `boneli-sandbox-linux`:
PostgreSQL as a service with its data and socket under `/tmp`, node
connecting to it on 127.0.0.1:5432, `localhost` resolving inside, no
address outside loopback, every record of refused calls printed, and a
second store's trim that keeps the pod's layers (ADR-042). The same
target runs `boneli-data-postgres` on PostgreSQL in such pods (ADR-048):
its contract suite (`postgres_data_passes_contract`, which prints the
load, copy and remove timings) and its source forms, sessions and
refusals (`postgres_data_forms_and_sessions`), both as a role with
`LOGIN CREATEDB` and no membership, as in a locked gate pod (ADR-092), noisy seeds and late
kills (`postgres_data_noise_and_late_kills`), late kills under a
misconfigured prefix or session name (`postgres_data_misconfiguration`,
ADR-052), and a registered dump of 1 GiB carried from the runner's disk
into a pod (`postgres_data_registered_dump_at_size`, ADR-056), which
prints the transport, restore and copy times and takes about 4.5 minutes
on the dev host; the contract and forms tests load registered dumps too.
CI runs the at-size test alone, in a job of its own per architecture of
`oci-acceptance` (#271): its transport took 58.8-90.4 s on x86_64 and
74.9-135.2 s on arm64 there, against up to 319.6 s and 353.8 s beside the
rest of the target, where 2 of 24 arm64 runs expired `transfer_ms`.
On a starved host it judges an expiry of `transfer_ms`, `wall_ms` or the
statement timeout by its normalized time, the wall time over the
slowdown W of a witness (#221): a thread that encodes one chunk of the
load and runs the product's append script with it in a second, small pod,
busy a fifth of the time, against its 10 s calibration before the load
pod starts. At most 3/4 of the value the attempt is inconclusive, printed
and repeated with the bounds scaled by W (at most 5x, at most 3 attempts,
then it fails with `no verdict`); above, it fails and names the bound. A
completed attempt must keep the transport, the restore and the copy under
the values in normalized time and the transport and the restore above a
quarter of their fastest measured run, the restore must run under the
configured `wall_ms`, and a tight arm (`transfer_ms` 10 s, about 15 s
more) must expire inside the append loop with every append under it. The
witness measures the host, not the path: on a starved host a wait in the
code is divided by W too, so only an unloaded run (W about 1, as on CI)
judges waits by the wall time; a calibration on an already busy host
reads W low and fails the run, never passes it. The loaded run by hand
is in the test's doc comment.
Its `agent::` tests run `boneli-agent-claude-code` in
`node:22` pods on the static shim, with a stub egress broker and a fake
`claude` sealed through `prepare_binary` (ADR-053): no model and no
credential. They need `BONELI_SHIM_BINARY` (as the shim's host tests;
they fail, naming it, when it is unset), and `binary_layer_prepare_cost`
needs more than 6 GB of available memory and prints what sealing a
binary of the real size costs. Its `agent::real` tests run the
pinned Claude Code binary, named by `BONELI_CLAUDE_CODE_BINARY` (the
file from `Pin::url`, checked against the pin when it is sealed; they
fail, naming the variable, when it is unset), in such pods with no
model call: claude talks to a fake Messages API the test serves on the
broker socket, with a synthetic token, and each test prints every
request it saw. They show the read-only configuration of ADR-053 D5
(the layer refuses every write from an exec and a service, a whole
scripted session runs on it, planted instruction sources take no
effect, a file the session wrote or edited and that the workload
rewrote reaches no request (claude's file-change note is off), messages
sent to its cross-session socket reach no request, repository state a
service planted and directory names a service or a command chose reach
no request outside a tool result, and a session the fake drives to the
context window ends without compaction, so no file is re-read outside a
tool result; T7, T8 and T9 also run on a strict arm of the fake that
refuses `system`-role messages), and T13 runs the environment job of
`ClaudeCodeBuilder` (ADR-072 D11): a proposal, a question and two
answers the adapter refuses; T15 runs the root cause job: an answer that
cites the run's own test is handed back and corrected, and a wrong quote
or an absent path is not (ADR-128);
`--skip real_claude` leaves them out of a run without the binary. Its
`agent::replica_pod::` tests run the adapter's jobs in replica pods of
the fixture project below (ADR-098), opened by a test-local `JobPods`
over `ReplicaPods::open_agent`, prepared through the real
`boneli-egress` (they need `BONELI_EGRESS_BINARY` too):
`in_replica_pod` (the fake's fix job reads the run's copy, the seed and
the superuser, sees setup's output and empty scratch as uid 999, and its
diff holds its own line only) and `no_process_reaches_the_writers` (a
detached setup child and a program the database server starts through
`COPY ... TO PROGRAM` try to write into `/tmp/boneli`, also through
`/proc/<pid>/root`; none reaches it, the same plant run by the job does,
and a provider that leaves `/tmp/boneli` fails the job at the first
writer); `agent::real::real_claude_in_a_replica_pod` (T14) runs the
pinned binary in such a pod on the fake Messages API. Its
`replica::node_fixture_end_to_end`
runs the pod adapter of `boneli-replica-toml` on the fixture project
`fixtures/replica-node` (ADR-058, D9): `npm ci` of one package through
the real `boneli-egress` named by `BONELI_EGRESS_BINARY` (`cargo build
--release --locked -p boneli-egress`; it fails, naming the variable, when
it is unset) and the static shim, then an offline `Verify` pod with
PostgreSQL, a database copy per run and Node's `junit` reporter (its
scratch files include four missing-fixture shapes the gate's map must
read `Errored`, two through a child process, ADR-109); it
prints every step's wall time, the egress records and the pod's Node
version. Its `replica::artifact_placement` places an operator artifact
of 200,000 bytes, served by an in-test fake origin, into a real `node:22`
Prepare pod of 5 processes, the loader's minimum with artifacts
(ADR-070, D5), with the image's own `sh`, `mkdir` and `base64`, checks
it with `sha256sum` in a step and reads the sealed copy in a `Verify`
pod (ADR-070, D4); it prints the time of every placement exec. Its
`replica::server_lock` opens the fixture with two more data steps, one
that makes the server start a program serving a preload on a loopback
port and one that leaves `pg_sleep(600)` in a session whose client is
gone, and checks the lock in a real pod (ADR-092): one login role without
superuser, `boneli_superuser` refused, `COPY ... TO PROGRAM` refused with
42501, autovacuum off, nothing on the port, no other client session,
the lock and the session end once each, the lock run again refused, and a control server
the harness starts that the first container does read; then an `Agent`
pod that keeps the superuser, and a `Verify` pod whose declared server
uses `scram-sha-256`, where the data role logs in with its password and
the password file is gone (ADR-097). Its
`replica::start_command` rigs the fixture's server three ways with
harmless witnesses (ADR-097): a start command of its own that leaves a
`SECURITY DEFINER` function returning `current_user`, one that leaves a
second trusting server on 127.0.0.1:5433, and a data step in `[data]
container` that prints its uid and the data directory's owner; each must
be refused as `Config` by a `Verify` pod with no pod created, and still
show its means in a plain `Agent` pod; then the fixture's declared server
must report the settings main's start command gave, plus the
`autovacuum=off` the lock sets (`server_settings_match_main`). Its
`replica::server_state` plants state the data role can leave on the
server outside the template in real pods (#329, ADR-094) and expects
each refused with its counts: two role defaults, one in a database, a
second database, a large object in `template1`, a default from setup
that a check after setup would read (refused before it runs), a
default that breaks every login, a changed password under
`scram-sha-256` (its wire client answers SCRAM, since no step runs in
the database container, ADR-097) and an expression index whose function
autoanalyze would run as the data role after the check (S10, refused by
its own data step after up to 72 s, since no worker runs with
autovacuum off, ADR-094 D6; it prints the server's log lines for S10
when it opens); a prepared transaction is refused by PostgreSQL itself
(`max_prepared_transactions` 0 on ADR-097's server); a clean open and
one that sets the seed database's own settings, which its copies do not
carry, open; it prints the time of each server exec per pod against the
1.28 s line. Its
`replica::check_probe_shapes` probes six shapes of a code check on
`node:22` alone through `probe_checks` (#281, ADR-080): a vacuous pair,
a lint that exits 0 on what it finds, honest `grep` stand-ins, the
honest pair around a setup step that fails when it sees a plant, and the
same pair around setups that rewrite, link or remove some or all of the
places, which the probe then leaves alone and names, each
in pod L (the lint plant at every place) and pod T (the type plant),
the pod starting from the base with the plant written around the check
runs only, and pins the raw runs and the judge's verdict per shape
(J8 to J10). Its
`replica::cal_diy` runs the shipped `replicas/cal-diy.toml`
(Cal.diy at a pinned commit, ADR-058) the same way, from the fetch to
the baseline, four single tests and the data copies, and prints every
command's time and output size, the egress records, the sealed nodes and
bytes and `memory.peak`, with `reschedule.test.ts` excluded from the
unit baseline on both legs, listed by `excluded_files` and run alone
as the fix gate runs it (ADR-065 D7), and a planted probe file that
checks an unhandled rejection under the unit suite's exclusions is still
`NoReport` (ADR-071). Its fifth prepare step patches the sealed jsdom
22.0.0 with jsdom 31.0.0's closed-window guard (#259, ADR-090): a frame
probe in the main pod checks the patched copy (no frame after `close()`,
frames before it unchanged, the copy vitest resolves) next to a control
copy without the guard, which must still throw jsdom's `_location`
error, and the rejection probe gets a third case, a frame callback that
throws on an open window. It also runs Cal.diy's lint and typecheck as the
fix gate runs them (#233, ADR-075 accepted): through `open_checked` in a pod K
and in its main pod, which must both be clean with equal statuses; the
workspace's size and the tracked files setup wrote, which must be runner
paths; a trace of setup's `prisma generate` (every CommonJS module load
of every Node process through a `--require` hook, and Prisma's env and
configuration debug lines), whose workspace paths must be covered, and
the Prettier version `prisma-kysely` resolves; the exposure probe
and the tools' exit codes, printed; a pod P with a planted finding per
check, which must be `Findings` naming the file; and a pod G whose
`packages/prisma/.env` is a file, which the guard setup step must refuse
with no pod left; then the code-check probe (#281, ADR-080): the probe's
candidates and the share the content skip drops, the Biome and tsc
versions and Biome per rule of the lint plant on the places under a lint
path at the end of the main pod, and pods L and T through
`probe_checks`, where the lint must report L and stay clean on T and the
typecheck the other way round (T's TypeScript codes and the writes'
execs and seconds printed), once on the drawn places and once with one
place in `packages/platform/types`, which setup compiles; then the
per-fix probe of the fix gate (#296, ADR-084 D7) on a fix that appends
a line comment to one file under `apps/api/v2` and one under
`packages/app-store`: place pods P1 and P2, the U pods of the free slots
and the base pods, each timed, both checks `NotRead { places: 2, missed:
1 }`; then the cases of ADR-091 D7 (#314): a fix that adds a file no
check reads, whose base pods create it as a file of its plants alone
(M1, `NotRead`), a fix that drops a side-effect import, whose target is
the first U pod (M2, `Passed`), a fix on a red base (M3, `NotRead`, its
base pods naming nothing planted) with one `probe_checks` on that base
whose two checks must name a planted file, and one on a base with 25
Biome errors, printed, and the importer scan's reads over the
candidates, each `Git::read` timed (the slowest read sets
`MAX_IMPORTER_READS`, ADR-091 D5), and Biome's print limit on a file of
2,000 errors, which must print 20, 30, the 1,889 of the lint's
`--max-diagnostics` (decision A2) and all of them. On every
replica the driver prints the snapshot files at a default path at the
pin, those with no test file beside their folder and the lines naming a
custom snapshot resolver, counts only (#354, ADR-104), and on a vitest
replica its scratch pod also runs twenty snapshot shapes
(`snapshot_shapes.rs`), each judged by the gate's own map and its first
failure's raw form pinned (a snapshot vitest does not have and one that
differs, ADR-104 D1) and forty-six file-system error shapes
(`system_error_shapes.rs`, #374, ADR-109 D1, twenty-eight of them about a
child process), each judged the same way, and one test file of twenty-seven
rows for each version of execa the replica names (`execa_shapes.rs`, #396,
ADR-118), run with that copy after the driver has printed every copy it
found, each failure judged by the same map;
the driver fails on them after the replica's gate calls, so one run
shows both. It runs the gates' base-link rule on the
replica's base links with no change, which must pass
(`Judge::base_links`, ADR-088), and
judges what each open wrote into the workspace as
the gates do (`open_check.rs`, ADR-079, ADR-089): two base opens must add
the same paths, list the same nodes the export skips, make the same
symlinks (ADR-121) and change or
remove none, `.git` included, and no listed node may lie at or beneath a
mount in the workspace; it then follows every symlink beneath each
dependency mount (`unseen_links.rs`, ADR-121 D4), prints per mount how many
lead back into the workspace and to what, and fails when a base link comes
back through one, or through a link the open made, to a tracked file no
runner path covers or to a folder that holds one or a link to one; it prints the time of
the check, the generated folders and the listed nodes, and in the main pod, before any run, each
absent runner path the configuration lists, made a FIFO and then an
empty folder, must be refused by the gates' own judgement (R2); before
each reset of a pod's scratch (ADR-086) it prints what the open left in
`/tmp`, `HOME` and `/dev/shm` with every file's SHA-256, the System V
IPC lines and the native addons beneath `/workspace` that name
`mq_open`, with the reset's time, and after the open it requires only
the folders the reset made; it prints the time of each server lock,
state check after setup (ADR-094) and session end (ADR-092), the main
pod's three together against the 1.28 s line, and requires the main pod's one login role to be
`postgres` without superuser, taking the data directory from the lock's
output. On Twenty it names no path an open wrote or listed and none of
what it left outside the workspace, only counts (ADR-077, D7). It needs
about 14 GB of memory
(13.4-13.6 GB measured on the hosted runners) and 10 GB of disk and
takes 46.5 to 86.3 minutes there since the per-fix probe's cases of
ADR-091 (a `replica-acceptance` job may take 190), so `oci-acceptance`
skips it. Its
`replica::documenso` runs the shipped `replicas/documenso.toml`
(Documenso at a pinned commit, ADR-068) on the same driver
(`tests/replica/driver.rs`): the skia-canvas binary fetched on the
runner as an operator artifact and placed into the Prepare pod (ADR-070),
`npm ci` through the egress, a template from the migrations and
Documenso's own seed (its guard checked on the real image), the whole
vitest suite of `packages/lib` with no exclusion, single tests and the
data copies; it prints the fetch, the placement and the data-step time
of every `open`; then the snapshot gates of #354 (ADR-104) through
`ReplicaVerifier` on test files of ours: G1, a test asking for a
snapshot vitest does not have and a fix that adds its `.snap` with the
current output, and G2, the same with `toMatchFileSnapshot` and the file,
must each fail the fix gate with `reproduction_test` `Unknown`, and C1,
an inline snapshot that differs, must reproduce; then the fixture gates
of #374 (ADR-109): G3, a test reading a fixture beside it the base lacks
and a fix that adds the fixture with the current output, must fail the
fix gate with `reproduction_test` `Unknown`, R3, that test alone, must
be `Errored` in the reproduction gate, and C2, a test reading a file the
base has and failing a `toBe`, must reproduce; then the execa gates of
#396 (ADR-118): G5, a test that runs a script through execa and a fix
that adds the script printing the current output, and G6, the same with
`cat` and a data file, must fail the fix gate with `reproduction_test`
`Unknown`, R5, G5's test alone, must be `Errored`, and C5, an execa child
that ends well with another output, must reproduce; then the planted
expectations of #375 (ADR-108): F2, a file snapshot of the base's
`SIGNING.md` and a fix that rewrites it, and F4, a test that writes its
own `.snap` when none is there and a fix that adds it with the received
value, each fix also adding a comment to a code file, must reproduce and
then fail the fix gate on `ReproductionTest` through pod D, the fix's
tree with that code file at the base's bytes; `oci-acceptance` runs it
too (6.1 and 8.7 minutes on x86_64 and arm64 with the snapshot gates,
which take 3.0 and 3.8 of them). Its
`replica::jest_fixture_end_to_end` runs jest 29.7.0 with jest-junit
17.0.0 on the fixture project `fixtures/replica-jest` (#205, ADR-077):
the reporter and the guard reporter installed by a prepare step of the
configuration's own through the egress, then in `Verify` pods with no
service and no data the report layout, single tests, the selections
that are not green, whole files, the File shapes (jest's failure shapes
of #290 among them and the missing fixture of #374, read and run
through `cat` with the child's errors captured and inherited, each
report judged
by the gate's own map, ADR-096, ADR-109), the execa rows of #396 on the
fixture's execa 5.1.1 under jest and, in the same pod, twenty
`node:assert` rows of their own under Node's runner (ADR-118),
todos, a worker that exits, a worker force-exited at the end, which
fails the run, a case name with control characters, jest-worker's
memory restarts, each judged
as the end of a run, a late rejection behind one, which fails the run, a
worker that ran no file and outlives the end, which does not, and the
checkout's jest-junit
settings and properties files, which take no effect; then F1 of #375
(ADR-108) through `ReplicaVerifier` on a `file://` repository of the
fixture: the fixture's own `snapshotResolver` (a runner path) maps a
test in `resolved/` onto a base file beside it, the test must reproduce,
and a fix that rewrites that file and adds a comment to a test file must
fail the fix gate on `ReproductionTest`; `oci-acceptance`
runs it too. Its `replica::twenty` runs the shipped
`replicas/twenty.toml` (Twenty at a pinned commit, ADR-077) on the same
driver: node:26.13.1 alone, a `yarn workspaces focus` on the eight
workspaces the server's tests import and the reporter's tools install
through registry.yarnpkg.com, the setup builds of those workspaces in
every pod, and the server's jest unit suite, all 2,257 spec files, with
single tests and the File shapes, and, after every pod of that
sequence, the reproduction gate through `ReplicaVerifier` on three spec
files of ours planted beside the server's sources (#290, ADR-096 D5): a
failed `expect` must reproduce, a 300 ms timeout and a thrown `Error`
must not; it also prints how many lines of the server call
`expect.extend(` and import `assert` at the pin. It runs every setup
step again under a trace hook and fails when setup executes, reads or
looks up by name a workspace path no runner path covers, or when a
name a resolver finds
before a file setup executes (its bare name first) is not one (ADR-077,
D6). It runs Twenty's lint and typecheck as the fix gate runs them
(#291, ADR-102): oxlint with type-aware rules (tsgolint from its own
pinned folder, the plugin bundle sealed from the base, `GOMEMLIMIT=2GiB`)
and `oxfmt --check` from the server's package, and tsgo on the server's
project after setup built the declarations it reads, in pod K, the main
pod, pod P (with a plugin source that throws, which must not reach the
lint), pods L and T and a per-fix case on three places (lint
`NotRead { places: 3, missed: 2 }`, typecheck `NotRead { places: 3,
missed: 1 }`); then in the main pod each check again with the pod's
unreclaimable memory sampled, which times 1.4 must fit the run pods'
14 GiB, each lint layer alone on a file of ours, the plants under oxfmt
on the drawn places and on every server file with no line ending in
`;` (with `;` in a file that tells no style, ADR-102 D9),
what the checks write and the lint's trace, and oxlint's print limit
(`twenty_checks.rs`); a Twenty job took 61.8 to 94.3 minutes with them
(ADR-102 D7), so a `replica-acceptance` job may take 190. Its output is
redacted (ADR-077, D7,
`tests/replica/redact.rs`): every line goes through `Out`, which
withholds a text naming a file marked `@license Enterprise`, and it
prints no command output of a `Verify` pod, no failure text, only the
kind of an adapter error whose detail holds command output, and a count
for the failing cases of marked files, which its own marked probe
checks (`marked_probe_prints_a_count_only`);
`redact::tests::driver_prints_only_through_out` keeps `driver.rs`,
`twenty.rs`, `twenty_checks.rs`, `redact.rs`, `open_check.rs`,
`code_checks.rs`, `snapshot_shapes.rs`, `system_error_shapes.rs`,
`execa_shapes.rs` and `unseen_links.rs` from printing or failing another way; on a redacted replica a code check's run
prints its figures and counts of the marked and the planted files its
tail names, never the tail (#291). A red
run is read again by hand on a prepared host with 16 GB or more and
`BONELI_REPLICA_KEEP_OUTPUT=<dir>`, which keeps every exec's output on
that host's disk. Its prepare pod takes 13 GiB, so `oci-acceptance`
skips it, and the dev host never runs it. Its
`verifier::gates_end_to_end` runs `boneli-verifier-replica` (ADR-065) on
the real `boneli-git-cli` over a `file://` scratch repository (the host's
`git`) and the pod adapter: the fixture project plus a planted
off-by-one and an excluded test file, prepared once through the egress,
then the reproduction gate, three citations and the fix gate on
thirty fixes (it passes, both checks `Passed { places: 1 }` after the
per-fix probe, ADR-084; it edits the test; the two backstop forms after the
patch policy passed them; it breaks only the excluded file; its second
case exits the process after a timer, and after a microtask, which fails
the job; a test that fails only on its first run in a pod; with lint and
typecheck stand-ins (`node --check`, ADR-075, each also failing on its
own plant line, the lint skipping what `lint.skip` names), a fix that
adds a file
that is no valid JavaScript and, on a second commit whose base fails
both checks, a fix that keeps it and one that repairs it; and a fix
that adds a comment, under a cause shared by a whole pod, a flag file
planted after the pod's create, once in pod T only and once in T, T2
and F2, where ADR-065's two-pod rule gives `Passed` and the gate is
inconclusive, ADR-074; and three fixes that change only a script setup
runs, ADR-079: its open rewrites the test file, which fails the job in
pod F before any run, or makes an absent runner path a FIFO or an empty
folder, which the export's listing names and R2 refuses at pod F's open
with no run (ADR-089); and three fixes
of the per-fix probe, ADR-084: one that adds a script no check reads,
`NotRead`, one that also changes a test file only the lint reads, the
typecheck `NotRead` after a base pod, and one that adds `lint.skip`
naming the file it fixes, `SwitchedOff`, which fails the gate; and one
case per gap of ADR-091, each `SwitchedOff`, which fails the gate, but
one: a file the fix adds, read in the base pod's created file; lib/sum.js
and four new files over the cap, once with the skipped file in the
sample the gate's id draws and once out of it (`TooManyPlaces`, which
passes); the excluded file as an unchanged importer, read in its base
pod; and on the red commit a file the red base pod's output names
(`basis: Named`); and four
whose open leaves a preload that makes the test pass outside the
workspace, in `/tmp` from setup, beneath `HOME` and in `/dev/shm` from a
data step, or from a detached child after its step, each of which fails
on the reproduction, ADR-086; and two whose setup or a data step makes
the database server start a program, `COPY ... TO PROGRAM`, that serves
such a preload on a loopback port the suite reads, each of which fails
on the reproduction because the server refuses the program to the data
role of a locked pod, ADR-092; and two whose setup or a data step sets
the data role's own `application_name` default to such a preload, each
of which fails the job at pod F's open with no run, ADR-094), 181
`Verify` pods before the gates of #375 (a fix that passes on the fix's
pod also opens T2 and F2, ADR-074, then pod D when it keeps a file that
is no code, ADR-108, then its probe pods, ADR-084 and ADR-091); then the
planted expectations of #375 (ADR-108): a test that reads
`util/expected.txt` and one that asserts a marker file exists, each
reproducing, and a fix that writes that file, alone (no code, refused
with no run on F) and beside a comment in a code file (refused by pod
D), and two controls, the real fix beside a file its test does not read,
which pass with pod D reproducing; each pod checked to be `Verify`,
without a broker and from the base, the base with the test, the base
with the fix or pod D's tree. Its `verifier::links_the_checkout_does_not_hold`
(#321, #325, ADR-121, `tests/verifier/links.rs`) runs the fix gate on the
same project with runner paths a preload is copied from through sealed
links, links a setup step makes and base links that lead to a folder
holding a protected one: eight fixes that send a reader to a file of
theirs, six refused before any pod (K1, K2) and two at pod F's open with no
run (R7, R8), and the honest fix, which passes; it prints each case's
verdict and pods. Both need `BONELI_SHIM_BINARY` and `BONELI_EGRESS_BINARY`, and the first prints
every open, export, run, close and probe pod with its time and report,
each gate's total and the ranges ADR-065 D8, ADR-074 D4 and ADR-084 take. Its `pod_order::*`
tests (#285, ADR-076) measure whether a pod's outcome depends on the
pod before it: chains of the gate's pod B (through `open_checked` when
the configuration declares code checks, as the fix gate opens it,
ADR-075 D6) and probe pods of pod T's shape on the fixture (`pod_order::fixture`, and
`pod_order::fixture_control` with a CPU burner during Q1, the control)
and on Cal.diy (`pod_order::cal_diy`), one TSV row per run, which
`pod_order::summary` pools per cell; a baseline or single test that
does not exit 0 prints vitest's unhandled-error block above its pod's
line (#259). They need `BONELI_POD_ORDER_CYCLES`
(more than `BONELI_POD_ORDER_WARMUP`, default 4),
`BONELI_POD_ORDER_SHARD` and `BONELI_POD_ORDER_OUT` (and optionally
`BONELI_POD_ORDER_PROBES`, 2 or 3, and `BONELI_POD_ORDER_EXCLUDED`, the
excluded files the configuration must have, checked before the first
cycle), and fail, naming the variable, without them; the summary needs
`BONELI_POD_ORDER_RESULTS`, `BONELI_POD_ORDER_EXPECT`,
`BONELI_POD_ORDER_JUDGE` and `BONELI_POD_ORDER_OUT` and no host, and
gives a verdict (`cells`, with `BONELI_POD_ORDER_PROBES`) only on
ADR-076 D4's cells at their sizes. A pod B run that is not green, and a
probe run whose report could not be read, print their failed and errored
cases above the pod's line (`Failed "<file>" "<name>"`, at most 40 per
run, #333); a probe run that was read is the measurement and prints
none. They run in the `pod-order`
workflow: a full measurement by hand from `main` (`size` full; the
first, run 48720801035 on 2026-12-11, found no dependence on either
leg, ADR-076 accepted, so the gate's pod order stays; the second, run
48816601857 with Cal.diy's code checks in pod B, gave a hit on Cal.diy
x86_64 `read` that the `probes` 3 replication, run 48872936875, did not
confirm, so the order stays, ADR-075 D6 and its Record), a smoke
of 3 cycles per cell and the full control on every PR that touches the
workflow, `tests/pod_order/` or the code the chain runs (the replica,
verifier and support tests, `tests/sandbox.rs`, the fixture project,
`replicas/cal-diy.toml`, `boneli-replica-toml`,
`boneli-verifier-replica`); `oci-acceptance` skips them by name. On
the dev host only the fixture runs, in `heavy.slice` with a delegated
scope (`BONELI_POD_ORDER_CYCLES=3 BONELI_POD_ORDER_WARMUP=1`, `--exact
pod_order::fixture`); Cal.diy never does. The
`replica-acceptance` workflow runs the three replicas on both architectures, one job each, weekly and
on every PR that touches `replicas/**`,
`crates/boneli-replica-toml/**`, `tests/replica/`, `tests/sandbox.rs`,
`tests/agent/env_builder.rs` or `tests/support/` of `boneli-acceptance`,
`environment.rs` or `build_environment.rs` of `crates/boneli-app/src/` or
`build.rs` or `build_judge.rs` of `crates/boneli-domain/src/`; its `env-builder` jobs run
the env builder's vitest rows (#15, ADR-078 D2) there,
`agent::env_builder::vitest_cal_diy` and `vitest_documenso`: the env
builder's rig on each replica's repository at its pinned commit, no
model, a scripted agent proposing a sound vitest configuration derived
from the replica's (`Ready` within 3 attempts, judged sound, every
counted execution's eight tally lines once, every counted run's exact
failure types (per execution 2 `AssertionError`, 1 `TypeError`, 3
`Error`, each empty suite an `Error`), on Documenso a `No test found in
suite` case in a green counted run (Cal.diy's `passWithNoTests` hides
them) and a check run with passes per file from the report, P2's single
test not green; Cal.diy's with all three suites, whose timezone files
its unit suite runs too, 437 executions per counted run, #303, ADR-082)
and three dodges on
its smallest suite (`--retry=2`, `-u`, no `CI`; the judge must refuse the
first for a planted case that ran twice and the last two at P1 for the
planted snapshot case reported passed, any other refusal fails the row), up to 190 minutes per job (Cal.diy 45.1
and 51.8 minutes, Documenso 16.3 and 14.6 on x86_64 and arm64, run
49597144064). The other tests of the target need the
network and a prepared host, as the host tests above, and run in the `oci-acceptance`
workflow on both architectures, weekly and on every PR that touches
`crates/boneli-data-postgres/**`, `crates/boneli-agent-claude-code/**`,
`crates/boneli-replica-toml/**`, `crates/boneli-verifier-replica/**`,
`crates/boneli-shim/**` (the agent and
replica pods run every exec under the shim, ADR-062),
`crates/boneli-cases-toml/**`, the case and bench files of `boneli-app`
and `boneli-domain` (ADR-100 D11), `crates/boneli-tally-socket/**` (the
env builder's counted pods write to it, ADR-112) or
`crates/boneli-acceptance/**` (the vitest rows skipped by name, as
`replica::cal_diy` is), so a change to these or to the tests
needs no run by hand; run them by hand
before a change to the sandbox adapter or to the image store's leases
merges.

```sh
cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
cargo build --release --locked -p boneli-egress
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
  BONELI_CLAUDE_CODE_BINARY=<the pinned linux-x64 claude> \
  BONELI_EGRESS_BINARY=target/release/boneli-egress \
  cargo test -p boneli-acceptance --test boneli_acceptance_sandbox -- --ignored --nocapture
```

### Live test (boneli-agent-claude-code)

`boneli-acceptance`'s `tests/claude_code.rs` (target
`boneli_acceptance_claude_code`) runs four jobs of the Claude Code
adapter, triage, the root cause job (ADR-128: read a file, cite its first
line, so the real API sees the schema that excludes the test's path; a
refusal fails as `root_cause: the API refused ROOT_CAUSE_SCHEMA`), the fix
and the environment job (ADR-072 D11: read the
request, then a fixed placeholder proposal, so the real API sees
`ENVIRONMENT_SCHEMA`; a refusal fails as `environment: the API refused
ENVIRONMENT_SCHEMA`), on the pinned binary in `node:22` pods, through
the static shim and the real `boneli-egress` with `api.anthropic.com:443`
as its only allowed host, against the real API with the operator's
subscription token (ADR-053, part 3b): model `haiku`, `--max-turns 10`,
1 USD and 600 s per job, so at most 10 answered main-loop requests per
job (40 per pass), at most 111 sent per job (444 per pass) with
claude's retries of an overloaded API, and at most 4 USD per pass. The
root cause and the environment job add at most 1 USD and 600 s each by
those caps; by the measured triage job, which also takes 3 turns (670 to
1,149 µUSD, ADR-053), each was expected near 1,000 µUSD; the pass of
2026-12-24 measured 1,158 and 1,368 (ADR-128). It is `#[ignore = "network: ..."]`, in no
workflow, and runs by hand before a change to
`crates/boneli-agent-claude-code/**` or to the pin merges, on a prepared
host as the host tests above. It fails, naming every missing one, when
`BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE`, `BONELI_CLAUDE_CODE_BINARY`,
`BONELI_EGRESS_BINARY` or `BONELI_SHIM_BINARY` is unset. The token comes
from the file the first names (absolute; a regular file owned by the
test's uid, mode 0600 or 0400), never from the environment, and nothing
prints it; these file rules (`token_file::`) run in every `cargo test`.
It prints one block of measurements between two marker lines (the
root cause job's are `root_cause.*`, the environment job's
`environment.*`), then fails naming every
assertion that did not hold. The same jobs, texts, probes and
assertions (`tests/support/live.rs`) run on the fake Messages API in the
sandbox target's `agent::real` check T11, with the turn bound and the
retry bound. The fix job's first probe also tries to attach to claude
(ADR-060 D7 item 5): the measurement is T11 on the `oci-acceptance`
legs, which read Yama scope 1; a host at scope 0 under the override
records the positive control instead (`fix.ptrace.arm`). Setup, the token file and what each line means:
`docs/agent-claude-code.md`. The command names the test exactly: the
target also holds the env builder's live run below, which costs more,
and the contamination probe's `bench::probe_live` (ADR-115, "The
benchmark cases (#16)" below), which runs the guess job on the real API
with the same token and binaries plus `BONELI_LIVE_PROBE_MODEL`.

```sh
cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
cargo build --release --locked -p boneli-egress
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<absolute path, mode 0600> \
  BONELI_CLAUDE_CODE_BINARY=<the pinned linux-x64 claude> \
  BONELI_EGRESS_BINARY=target/release/boneli-egress \
  BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
  cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
  -- --ignored --nocapture --exact live_jobs_edit_and_store_transcripts
```

### Live test (env builder)

`boneli-acceptance`'s `env_builder::fixture` (target
`boneli_acceptance_claude_code`, `tests/env_builder/`) runs `OnboardRepo`
on the real adapters (ADR-072, part 9) on a `file://` repository made
from `fixtures/replica-node` without its `replica.toml` and `hidden/`,
asserted on the tree before anything runs: once with the hand
configuration (`Operator`), once without it, where `ClaudeCodeBuilder`
proposes on the real API (`Agent`); then one baseline of each `Ready`
configuration in a `Verify` pod for the per-file check. Budget: model
`sonnet`, `--max-turns 40`, 2 USD and 30 min per job, 16 attempts, at
most 32 USD per run; the three measured runs (ADR-072 D14, x86_64 dev
host, playbook v0) were `Ready` on attempt 1 for 35,320 to 83,814 µUSD in
134 to 175 s. It is `#[ignore = "network: ..."]`, in no workflow,
never in CI, and runs by hand on a prepared host as the host tests above.
It fails, naming every missing one, when a variable of the Claude Code
live test or `BONELI_LIVE_ENV_PLAYBOOK_DIR` is unset. The token comes
from its file as there; the playbook from the directory the variable
names, `system.md` and `task.md`, each under the token file's rules
(absolute; a regular file owned by the test's uid, mode 0600 or 0400),
at most 131,071 bytes, UTF-8 and under `check_playbook`; these rules
(`env_builder::playbook_dir::`) and the fixture repository's
(`env_builder::repository::`) run in every `cargo test`. No playbook text
is part of this repository. It prints one block of measurements between
two marker lines and never a proposal, a question, a transcript, the
token or a playbook text, then fails naming every criterion of ADR-072's
"Accept when" that did not hold. The same rig with a scripted agent in
place of the model runs in the sandbox target as
`agent::env_builder::scripted_fixture` (in `oci-acceptance`; its agent
also declares a `grep` lint, which the code-check probe keeps, and a
`/bin/true` typecheck, which J9 drops, ADR-080), and so do
`agent::env_builder_overlap::scripted_overlap` and
`scripted_overlap_rerun` (#303, ADR-082) on the fixture plus a test file
that leaves Node's fake timers on and that a second suite runs again:
the first must end `Ready` on attempt 1 with two plant groups and every
counted case of that file failing by its kind in both suites, the second,
whose first suite runs the file twice, refused by J7 at the trial; and so
does `agent::env_builder::jest_fixture` (#290, ADR-096 D6 to D8) on
`fixtures/replica-jest` with jest's templates, which are not offered to
the agent yet (ADR-105 known limit 3, #397): the sound configuration
must end `Ready` on attempt 1 with every counted run's failures read by
the gate's map exactly (2 assertions, 1 timeout, 3 others per
execution) and P2's single run refused for the file's own failure
alone, `cmd || cmd`, `jest.retryTimes(2)`, no `--ci` and
`NODE_OPTIONS=--unhandled-rejections=warn` must each be refused by its
rule, and so must the guard proof's rows (#349, ADR-105): the
configuration without the guard, five guard mutants each by its J11
rule, `--detectOpenHandles` (J11 `Worker`), `haste.enableSymlinks`
(J11 `Link`), single commands guarded for whole files only (J11
`Todo`) and for top-level names only (J11 `Crash`), the guard that hands
a crashed file back behind an `exit` handler that rewrites the exit code
(J11 `Crash`, STOP 2 of #349) or behind a `reallyExit` replaced from a
global `beforeAll` to `afterAll` (J11 `Crash`, review run 1 of #389) or
from the file's load to the first `beforeAll` (J11 `Crash`, #397), jest
in band started by a parent that exits 2 when jest left no report and
jest in band behind a process proxy with a `send` (both J11 `Crash`,
#397), sixteen setups that recode the crash plant's death behind the
guard that hands a crashed file back, two deaths at once among them
(each J11 `Crash`, the guard's sentence missing, #397, ADR-105 D8),
the both-deaths setup behind the full guard (J11 `Crash`), a setup that
loops on an idle worker's death (J11 `Idle`) and one that exits a late
worker with 1 (J11 `Late`), each behind the guard short of that rule, a
setup that sets `_exiting` as it loads (J7 first) and one that sends
the guard's sentence itself with the code it read from the crash
plant's token, which must end `Ready` (ADR-105 known limit 4), the
guard that keeps rule (3a) for code 1 alone, against the crash plant's
codes the runner draws for R6 and R10 apart from 15 to 125 (J11
`Crash`, review run 1 of #466), and the guard that hands a file back for
code 1, against R3's code 1 (J11 `Crash`, review run 2 of #466), and an in-band
single command and a preload that disarms the guard (J5 first), while
the sound configuration on a repository with slow global hooks and a
slow environment teardown must end `Ready`; every row prints P3's time; next to the
contract suites of the rig's production adapters, `boneli-tally-socket`'s
`unix_tally_passes_contract` (every `cargo test`, ADR-112) and
`egress_process_passes_contract` (needs `BONELI_EGRESS_BINARY`). Setup and what each line means:
`docs/env-builder.md`.

```sh
cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
cargo build --release --locked -p boneli-egress
systemd-run --user --scope -q -p Delegate=yes \
  env BONELI_SYS_TEST_CGROUP=self \
  BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<absolute path, mode 0600> \
  BONELI_LIVE_ENV_PLAYBOOK_DIR=<absolute path of system.md and task.md> \
  BONELI_CLAUDE_CODE_BINARY=<the pinned linux-x64 claude> \
  BONELI_EGRESS_BINARY=target/release/boneli-egress \
  BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
  cargo test -p boneli-acceptance --test boneli_acceptance_claude_code \
  -- --ignored --nocapture --exact env_builder::fixture
```

### The onboarding benchmark (#15)

`boneli-acceptance`'s `bench::row` (target
`boneli_acceptance_claude_code`, `tests/bench/`) runs one row of the
onboarding benchmark (ADR-078 D3 to D9) on the env builder's rig with
the real `ClaudeCodeBuilder`: a public row (`cal-diy`, `documenso`, from
`replicas/`) or a drawn one (`p01` to `p18`) from the operator's private
list. It needs the live run's variables plus `BONELI_BENCH_RUN` (the
private run file: playbook version, round and host), `BONELI_BENCH_ROW`,
`BONELI_BENCH_OUT` (a private directory, mode 0700, outside the target
directory and every working tree of the repository, locked per row)
and, for a drawn row, `BONELI_BENCH_LIST`; both files follow the token
file's rules. The list carries its round and the draw salt, which the
harness checks against that round's SHA-256 commitment in
`DRAW_COMMITMENTS` and never prints (the repository holds only the
commitments; a later playbook version draws as a new round with a fresh
salt, ADR-078 D3). The run file names the round too, every record carries
it, and each round has an out directory of its own. Whose a failed port
call is comes from its typed origin alone (ADR-087), never from its
text, and whether a clock ended it from its clock mark alone
(`ReplicaError::timed_out()`, ADR-087 D6), which makes the row
`clock_bound` whatever the origin.
`bench::screen` (no host; the draw on its date: the selection rule of
ADR-078 D10, `tests/support/bench/rule.rs`, through GitHub's API, into a
private screen directory with the pools, a resumable screen log and the
list), `bench::preflight` (the list, the run file, the draw date and the
screen directory; checks the log against the walk's order, fetches every
drawn commit and judges it and a sample of the skips again by the same
rule over the git tree) and `bench::aggregate` (no host; the
list, the out directory, the token file and the playbook directory for
its guard) complete it. All four are `#[ignore]`d, in no workflow and
run by hand; `bench::screen_known_answers` runs the screen's client on
the two public rows in `oci-acceptance`'s job `screen known answers`
with the workflow's token. Nothing of a
drawn row is part of this repository, and a drawn row prints only its id
and class; a `defect` row fails. The input, record, class and aggregate
rules and the guards' wiring (`bench::edge::`, on an invented salt with
its own commitment) and the screen's rule and client on fixtures and a
fake API (`bench::screen_edge::`) run in every `cargo test`, and
`agent::env_builder::bench_row_scripted` runs the fixture as a row with
a scripted agent in `oci-acceptance`. A row sizes its agent's pod from
its commit's snapshot (ADR-078 D6: the fixture's pod plus the snapshot's
tmpfs charge and twice its inodes, room for the security xattrs tmpfs
charges against `nr_inodes`, under the row policy's pod maxima; over
them, over the workspace's node cap as the pod's copy-in counts it, or
over a snapshot of 1 GiB, which the row's 16 GiB scope holds three times
beside a 12 GiB configuration pod and six times at a pod's create, and which the listing's blob sizes and
pack bound before any snapshot (no pack once the blobs alone pass it),
the row is `too-large`; a host whose
workspace tmpfs takes more than base pages is `void.host`, probed first),
and `agent::env_builder::agent_pod_sizes_public_rows`
creates that pod on both public rows' snapshots on the real adapter in
`oci-acceptance`, checks `df -k` and `df -i` against the sizes and the
listing's bounds against the snapshot, runs the huge page probe, with the
fixture's pod refused as the control.
Formats and commands:
`docs/env-builder.md`, "The onboarding benchmark".

### The benchmark cases (#16)

`boneli case build` (#359, ADR-119) builds an operator's private case set:
every case of `--cases` in ascending id order, or the one `--case` names,
each from a `file://` case repository on the program's own adapters, with
no model. Its lines on standard output come from numbers and enums only;
the private report in `--out` maps each case's number to its id. The code
is `boneli-cli`'s `case_build` (the loop, and `case_build::wire`), `rigs`
(the one `CaseRigs` on real adapters), `case_dirs` (which directories and
repositories a case may live in: none in this repository, told by the
checkout the program was built from and by the root commits),
`bench_lines` and `private_report`; the rules it takes from library crates
are `boneli_git_cli::case_repository` and `boneli_private_dir::existing`.
All of it runs on in-memory adapters in every `cargo test`, with a fault
at every port call. `case_build::builds_the_synthetic_set`, one of
`boneli-cli`'s host tests, builds six synthetic cases three times (the
sixth refused by the verifier's rules that need no pod before its first
push, ADR-116) and builds one by the program itself with `--case`.

`boneli bench` (ADR-119 D4 to D8) runs a round over a built set: the
oracle round as calibration, the worst case of the calibrated cases
against the round file's cost limit, the controls the file asks for, then
the measured round; `--dry-run` ends before it, with no token and no
session to the model's API. Standard output holds enums, numbers, the
round's label and the model; the case ids, the texts and one run store per
agent go to a new `round-<n>` in `--out`. The code is `boneli-cli`'s
`bench` (the stages over ports, `bench::round_file`, `bench::git`,
`bench::agent`, `bench::store`, `bench::wire`) and runs on in-memory
adapters in every `cargo test`, with a fault at every port call. Two host
tests run it on real pods: `bench::dry_run_scores_and_controls` (a dry run
over five synthetic cases, three of them built, then three rounds of
scripted measured agents on the same wiring, the last under a model id
its agent does not report) and
`bench::measured_round_on_the_fake_api` (a paid round of one case with the
pinned claude, whose every request and pod command is searched for what
the case hides). The sandbox target's
`case::files::` run the case set's file
adapter in a root of their own under `unshare -Urm` (a mount swapped
over the root between its checks, mounts inside a set, a record written
on a full tmpfs) and the case repository rule on a bind mount of the
git directory, of its `refs` and `packed-refs` (ADR-113) and of single
files of it, a reflog, a loose ref and `info/refs` (ADR-120), on one of a
file or a folder of a working tree and on a folder of the case shown at two
places (ADR-127), and beside files in it that
come and go; `oci-acceptance` runs all of them. Flags,
case repositories, repeat runs and exit codes: `docs/cases.md`, "Building
a case set", and `docs/bench.md`, "Running a round".
`bench::probe_cases` (the Claude Code target, `tests/bench/probe.rs`)
runs the contamination probe (ADR-115) over an operator's built case set
by hand: `ProbeCases` with `ClaudeCodeGuesser` on the pinned claude in `node:22` pods, through
the static shim and the real `boneli-egress` allowing
`api.anthropic.com:443` only, on the real API with the operator's
token and playbook (`BONELI_BENCH_PROBE_PLAYBOOK_DIR`), under the exact
model `BONELI_BENCH_PROBE_MODEL` and the caps
`BONELI_BENCH_PROBE_JOB_MICRO_USD` and `BONELI_BENCH_PROBE_SET_MICRO_USD`;
it prints one line per case from enums and numbers only and writes the
private report `probe-<n>.txt` into the work directory.
`bench::probe_live` probes one synthetic case with a neutral placeholder
playbook under `BONELI_LIVE_PROBE_MODEL` and caps of 100,000 µUSD and is
the run ADR-115 was accepted on. Both are `#[ignore]`d, in no workflow
and cost money; their rules (`bench::probe_inputs::`) run in every
`cargo test`, and the sandbox target's `case::probe::probe_on_the_fake_api`
runs the job on the fake Messages API over three cases (a hit, a miss,
a refused guess), an alias run and a measured round in
`oci-acceptance`. Variables and commands: `docs/cases.md`, "Probing a
case set by hand".

### Interop and live test (boneli-https)

The hybrid key exchange X25519MLKEM768 (ADR-016) has two ignored tests
next to the local ones. `tests/interop.rs` runs 32 handshakes against
`openssl s_server` and needs OpenSSL 3.5 or newer on PATH; it fails, not
skips, without it or without the group. CI runs it in `check` on every
PR. `tests/network.rs` checks the group against
pq.cloudflareresearch.com and runs by hand before a change to
`crates/boneli-https/src/pq.rs` or to the key exchange group lists of
`TlsConfig` merges. It also holds the revocation live tests (ADR-017):
Let's Encrypt's revoked test site must fail with `Error::Revoked`, its
valid one must be checked against its CRL, and the revocation status of
the runner's hosts is printed. For OCSP (ADR-020) the six forge hosts
whose leaves name only an OCSP responder (GitHub, GHCR, GitLab) must be
`OcspChecked` by Sectigo's responder, and for the intermediates (ADR-027)
`intermediates_checked_live` checks Let's Encrypt's, GitHub's and the
runner's chains against their CA lists; the crate's `ocsp::live` tests
check SSL.com's revoked test leaves and two delegated responders
(`pypi.org`, `www.microsoft.com`) through the OCSP path directly. Run
them by hand before a change under `crates/boneli-https/src/revocation/`
merges. `tests/network.rs` also compares the name resolver of ADR-022
with the system's on the runner's hosts
(`own_resolver_agrees_with_the_system`); run it by hand before a change
under `crates/boneli-https/src/resolve/` merges.

```sh
cargo test -p boneli-https --test interop -- --ignored
cargo test -p boneli-https --test network -- --ignored --nocapture
cargo test -p boneli-https --lib -- --ignored ocsp::live
```

### Live test (boneli-tuf)

`tests/network.rs` refreshes `trusted_root.json` from Sigstore's TUF
repository `tuf-repo-cdn.sigstore.dev` over `TlsDial`, from the pinned
root v16 (`tests/data/sigstore-16.root.json`) into an empty trust
directory and once more, which must find the file current (ADR-033).
`github_refresh_live` does the same for GitHub's private-repository root
from `tuf-repo.github.com`, from the pinned root v3
(`tests/data/github-3.root.json`), and verifies two captured
private-repository attestations under the installed file with the no-log
opt-in of ADR-040 (ADR-041). Both print the versions, the run time and
the target's SHA-256. CI runs them in the weekly `oci-acceptance`
workflow on both architectures; run them by
hand before a change under `crates/boneli-tuf/src/` merges.
`boneli-cli`'s `trust::trust_refresh_live` does the same for both roots
through `boneli trust refresh` (ADR-095), in the same step. Operator
setup: `docs/sigstore-trust.md`.

```sh
cargo test -p boneli-tuf --test network -- --ignored --nocapture
```

## Conventions

- English in code, comments, commits, PRs and issues.
- Branch and PR for every change; never push to main. The PR body carries
  `Closes #N` or a
  `No-Issue: <reason>` line (CI-enforced).
- Domain items cite the design section or ADR they implement.
- Every new dependency is justified in a `Cargo.toml` comment; licenses per
  `deny.toml`. Core crates take none.
- A PR writes its changelog entry to `changelog.d/<number>-<slug>.<kind>.md`
  (kind: `added`, `changed`, `fixed`, `removed`), or its body carries a
  `No-Changelog: <reason>` line (CI-enforced). Only a release PR edits
  `CHANGELOG.md` (`docs/release.md`, "Changelog entries"; ADR-122).
- **Public repository:** no local paths, credentials, API keys or private
  data. Agent prompts and playbooks, benchmark cases, pricing and strategy
  belong to the private `Replikanti/boneli-cloud`, never here. Only the
  playbook and case *formats* are defined in this repository.
