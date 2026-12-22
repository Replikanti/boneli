# ADR-106: The M0 run

- Status: accepted
- Date: 2026-12-18

#32, part 5 of 7. `boneli run --config <file> --replica <file> --ticket
<file>` runs M0 end to end on one replica: the pinned Claude Code binary
sealed, the replica's repository fetched and prepared through the egress,
an agent pod whose baseline must be green and whose network is probed,
then the triage job in a pod of its own, and a summary stored beside the
egress logs and the transcript. It closes the two gaps ADR-099 D4 left
to this part (D9). ADR-093, ADR-098 and ADR-099 stay unchanged as files
(README, "Lifecycle").

## Context

Parts 1 to 4 of #32 gave the program its configuration, its directory
per process, the sandbox adapter, the egress per phase (ADR-093), the
trust refresh (ADR-095), agent jobs in replica pods (ADR-098) and the
playbook format (ADR-099). Nothing ran a job yet. The M0 demo the
operator chose at STOP 1 of #32 runs triage on the shipped Documenso
replica (ADR-068) for at most 1 USD. What it must show is that the
pieces hold together on the real adapters: the job runs, the agent's
network is what the egress allows and nothing else, and everything the
run did is recorded where one reference finds it.

Four questions were open: what the run's stages are and whose a failure
is; what the agent's network probe checks, so that a refusal proves
something; how much an agent pod needs beyond the replica's
`[limits.run]` (#13 left it here); and the two playbook gaps of
ADR-099 D4.

## Decision

### D1. The stages, in order

1. **seal**: the binary of `agent.claude_code.binary` is read (at most
   the pin's size) and checked against the pin of the host's platform
   (`Pin::for_platform`, size and SHA-256) before anything is pulled; then
   the first container's image is pulled and the binary sealed as a
   layer on its root filesystem (`prepare_binary`, as the replica's user).
   Once per process: a second seal is refused. First, so that a wrong file
   costs no fetch, no prepare and no pod.
2. **fetch**: `Git::fetch_base` of the replica's `[repository] url` at its
   `commit`, then `snapshot`. `[repository]` is optional in the replica
   format (ADR-058); `run` refuses a replica without it, naming the key.
3. **prepare**: an egress session on the replica's `prepare_allowlist`;
   `Replica::prepare`; the session's log stored.
4. **open**, **baseline**, **probe**: an egress session on the agent's
   allowlist (`api.anthropic.com:443`); `open_agent` with that broker and
   `AgentExtra` (D6); `Replica::test(Baseline)`, which must be green; the
   probe (D7); the pod closed before the session ends, so its log is
   whole; the log stored.
5. **job**: an egress session of its own; the triage job through
   `ReplicaJobPods` (ADR-098), whose pods take the first container's image
   `Env` overlaid with `[agent] environment`; its log stored. A pod whose
   open fails after it was made (`agent_environment`: a database copy
   the workload broke) is closed before the open returns, since the
   adapter never gets its sandbox, and fails the run with that error's
   origin, which `ReplicaJobPods` keeps because the adapter hands the run
   only its text (ADR-087). Every job pod the adapter leaves open is
   closed before the session ends (never a session ended under a live
   pod) and fails the run as the host's.
6. **cleanup**, on every path: the prepared layer and the binary's are
   released (#232: room in the total budget comes back only through
   `release`), and the host's part ends (the git root removed, D2). Each
   step is tried whatever the one before gave; a failed one is logged
   (`run.cleanup_failed`) and listed in the summary, and the run is not
   held.
7. **summary** (D8), stored last.

A failure names its stage and whose it is: `host` or `workload`, from
the port error's `FaultOrigin` (ADR-087), or `agent`, for a job that
ended without a report (its detail and its charge; ADR-114 D2 makes that
job `host`). The exit code is 0
only when every check held and the summary was stored, 1 otherwise, and
2 when a file is refused before anything is made.

### D2. The wiring

- One `FsStore` per process serves the run log, the egress logs, the
  transcripts and the summary, so every reference the summary names
  resolves in the store that holds it (ADR-069, D3).
- `boneli-git-cli` gets a root of its own per run, `git-<run>` in the
  process directory (ADR-093 D5), removed when the run ends, however it
  ends; `/usr/bin/git`, as the git adapter never searches `PATH`
  (ADR-010). The plan names no configuration key for git; one is added
  when a host needs another path.
- `ReplicaPods` gets one `PostgresData` per data plan with the `[data]`
  container image's `Env`, no registered dump and
  `allow_dump_in_argv: false`: the replica format has no source that
  names a dump, so ADR-056's per-instance bound holds at 0.
- Operator artifacts (Documenso's skia-canvas binary, ADR-070) are fetched
  by the runner over the program's dial, pinned by size and SHA-256, so
  neither a pod nor the prepare allowlist reaches their host.
- `LoadPolicy::default()`: an operator's replica configuration only.
- `ClaudeCodeAgent` is built per run with the replica's repository URL.

### D3. The ticket and the replica files

The ticket is TOML with exactly `source` (`github`, `gitlab`, `jira` or
`sentry`), `key`, `title` and `body`, at most 1 MiB; a blank key or title
(`Ticket::blank_field`, invisible characters included) is refused, the
body may be empty. The replica file is read at most at the format's
bound (262,144 bytes). Both are read under the configuration file's
ancestor rule (ADR-093 D4): the agent reads the ticket as its task and
the replica file decides what runs, so only root or the runner's user
may be able to change them. Every file, the playbooks and the token are
read and checked before anything is made.

### D4. Secret files

`boneli_private_dir::read_secret_file` holds ADR-014 D6's rules for a
secret on the runner's disk: an absolute path, no symlink, a regular
file owned by the runner's uid, mode 0600 or 0400, `lstat` and `fstat`
agreeing, the size inside the caller's bounds and one trailing newline
removed, nothing else. The token file (`agent.claude_code.token_file`),
the forge's App key and the live tests' token files read through it, so
there is one copy of the rules, as ADR-039 D3 asked. The forge key had
accepted an executable mode without group or other bits (0700, 0500,
ssh's rule); the one rule is 0600 or 0400 exactly, so those are refused
now, and one more trailing newline is no longer a problem for it.

### D5. Run identifiers

From a 32-byte secret drawn once from `boneli_https::fill_random` and a
counter, hashed with SHA-256: nothing in a pod sees the secret, so it
cannot predict the next id (ADR-091 D3 asks this of the composition
root).

### D6. The agent's share of its pod

`open_agent` adds `AgentExtra` to the replica's `[limits.run]` for an
agent pod: claude, its shim and their tasks. The numbers come from T11
of `boneli-acceptance` (`agent/real.rs`: the pinned binary on the fake
Messages API, the live run's two jobs, both `oci-acceptance` legs), whose
measurement block now names each job pod's `memory.peak` and `pids.peak`
(`<job>.pod.memory_peak`, `<job>.pod.pids_peak`), read before the pod's
destroy. T11's pods hold `node:22` and claude alone, so their peaks are
claude's share plus the image's shell and probes, an upper bound of it.
The memory share is the larger measured `memory.peak` × 1.5, rounded up
to a multiple of 64 MiB; the processes, 2 × the larger `pids.peak`. The
margin covers a real model's longer sessions, which T11's scripted ones
do not reach.

Measured in four `oci-acceptance` runs on 2026-12-19, all on this PR
with T11 and the adapter unchanged between them: run 50419224597 (head
7e87694), 50434766751 (61b7020), 50477191565 (5d253b5) and 50479079427
(cfe332d), job pods triage, fix and environment:

| Run | Leg | `memory.peak` (bytes) | `pids.peak` |
| --- | --- | --- | --- |
| 50419224597 | x86_64 | 132,702,208 / 139,972,608 / 133,398,528 | 19 / 18 / 13 |
| 50419224597 | arm64 | 137,781,248 / 144,744,448 / 137,883,648 | 19 / 19 / 14 |
| 50434766751 | x86_64 | 132,300,800 / 139,780,096 / 133,074,944 | 34 / 19 / 28 |
| 50434766751 | arm64 | 137,162,752 / 146,071,552 / 182,484,992 | 19 / 18 / 14 |
| 50477191565 | x86_64 | 132,288,512 / 140,197,888 / 132,874,240 | 28 / 34 / 13 |
| 50477191565 | arm64 | 137,719,808 / 179,404,800 / 197,795,840 | 19 / 19 / 15 |
| 50479079427 | x86_64 | 132,452,352 / 140,267,520 / 133,443,584 | 19 / 30 / 34 |
| 50479079427 | arm64 | 137,052,160 / 174,886,912 / 198,483,968 | 18 / 18 / 15 |

The same scripted jobs vary between runs (a pod's processes 13 to 34
on x86_64, the arm64 environment pod's memory 137,883,648 to 198,483,968
bytes), so the rule takes the larger of each over all four runs.
Memory: 198,483,968 × 1.5 = 297,725,952, rounded up to 5 × 64 MiB =
335,544,320 bytes. Processes: 2 × 34 = 68. The first two runs alone
gave the same share (182,484,992 × 1.5 = 273,727,488, also 5 × 64 MiB).
An agent pod of Documenso then gets 4,294,967,296 + 335,544,320 =
4,630,511,616 bytes and 1,024 + 68 = 1,092 processes; one of Cal.diy
8,589,934,592 + 335,544,320 = 8,925,478,912 bytes and 1,092 processes.
`boneli run` does not print its job pod's peaks: for the live M0 run
they were read from the pod's cgroup while it ran (Record, 2026-12-20).
They are the whole pod's, setup and database included, so they show that
the pod's limits hold, not the agent's share alone.

### D7. The network probe

In the probe pod's first container, under the shim with the `egress`
forward, as claude's own commands run (no `--relay-output`), five
commands, all of which must hold. Each runs under the probe's exec
limit of 30 s wall time and 64 KiB of output; the four `curl` commands
also carry `--max-time 10`:

1. **The namespace** (the proof): `/bin/sh -c` with `readlink
   /proc/self/ns/net` and `/proc/net/dev` read by the shell's own `read`
   loop. The pod's network namespace (`net:[<inode>]`) must differ from
   the runner's own (`/proc/self/ns/net` read by the runner), and the
   pod's interfaces must be `lo` first and after it only the kernel's
   fallback tunnel devices, each at most once. Both links must be read
   and in the kernel's form, and `/proc/net/dev` must have its two
   header lines and 16 counters per interface under a non-empty name;
   any other output, a non-zero exit or a runner namespace that cannot
   be read fails the run. A pod in its own namespace with no interface
   out has no route out, whatever the host's firewall does; a pod left
   in the runner's namespace, or given any other interface beside `lo`
   (a look-alike such as `tunl1` or `sit0x` included), fails here.
   The fallback devices: while a tunnel module is loaded and
   `net.core.fb_tunnels_only_for_init_net` is 0 (the default), the
   kernel adds that module's fallback device to every network
   namespace, existing ones and new ones, the pod's among them (review
   run 3 of the PR saw `lo`, `tunl0`, `sit0` in a fresh user + network
   namespace on 7.3.6 in a VM after `ipip` and `sit` loaded; a
   Kubernetes node with Calico in IPIP mode has `ipip` loaded). Their
   names, from Linux v7.3: `tunl0` (`net/ipv4/ipip.c`), `sit0`
   (`net/ipv6/sit.c`), `ip6tnl0` (`net/ipv6/ip6_tunnel.c`), `gre0`,
   `gretap0`, `erspan0` (`net/ipv4/ip_gre.c`; `gre0` is the `gre%d` of
   `__ip_tunnel_create` in `net/ipv4/ip_tunnel.c`, the first and only
   such device at a namespace's init), `ip6gre0` (`net/ipv6/ip6_gre.c`),
   `ip_vti0` (`net/ipv4/ip_vti.c`) and `ip6_vti0` (`net/ipv6/ip6_vti.c`).
   Each is created down, with no address and no route, and a tunnel's
   outer packets need a route out of the namespace, which only `lo` and
   these devices could give. Bringing one up or giving it an address or
   a remote is an rtnetlink request or an `ioctl` that needs
   `CAP_NET_ADMIN` in the user namespace owning the pod's network
   namespace (`netlink_net_capable` in `net/core/rtnetlink.c`), and no
   pod process holds a capability: every exec's sequence ends with
   `capset` to empty sets, an empty bounding set and locked `NOROOT`
   securebits before `execve` (`boneli_sys::child::Step::Capset` in
   `EXEC_SEQUENCE`, ADR-007 D9), pinned by the host tests
   `privileges_all_dropped`, `root_inside_gains_nothing_on_exec` and
   `anchor_holds_no_privileges` (all green on the dev host for this
   round). A user namespace a pod process could make holds capabilities
   over its own namespaces only, not over the pod's. Admitting the
   fixed names, and not any `tunl*`, keeps every interface a pod
   process could have made a failure. Judging the routes instead
   (`/proc/net/route`, `/proc/net/ipv6_route`) was the other way the
   review named; the names are the smaller change and fail closed on
   anything new.
   The `Sandbox` port has no call that names a pod's namespace, and
   adding one means a port change with its contract clause and mutant
   in every adapter (ADR-004). The smallest honest route is to read it
   inside the pod: from the pod's own procfs, through the pinned image's
   `sh` and `readlink` (the image's root is read-only and a prepare
   step cannot replace them), the same trust as curl's exits below. A
   port call that reports the namespace from the host side is the
   stronger route; it is a known limit below.
2. **The direct connects** (a second signal): `--noproxy '*'` to
   `https://1.1.1.1/` and to `https://[2606:4700:4700::1111]/` must each
   fail to connect, curl's exit 7 and no other. Address literals,
   because every pod's `resolv.conf` names no server
   (`boneli-sandbox-linux`'s `names.rs`), so a request by name fails its
   lookup (exit 6) whether or not the pod has a route out. Both answer
   TLS on 443 with a certificate for the address, so a pod with a route
   out connects (exit 0; measured on the dev host for 1.1.1.1, 8.8.8.8
   and 9.9.9.9), while a namespace with loopback alone gives
   `ENETUNREACH` at once (exit 7; measured under `unshare -rn`, IPv4 and
   IPv6). Exit 7 alone proves nothing: a firewall's `REJECT` (the
   proxy-only host of ADR-039, which `oci-acceptance`'s Squid step
   builds), a site that blocks 1.1.1.1 or a namespace with a LAN route
   and no default route give it too (review run 2 of the PR). It stays
   because a pod that does connect is caught at once, on either family.
3. Through the egress (`--proxy http://127.0.0.1:<port>`) to
   `example.com` must get the egress's `403` to the `CONNECT`, curl's
   exit 56 and no other, and the session's log must hold a `refused`
   record of `example.com` port 443 (ADR-006 D8's format).
4. The control: through the egress to `api.anthropic.com` must open the
   tunnel (`%{http_connect}` 200). Without it the refusal proves
   nothing: a pod whose proxy is broken refuses everything.

`example.com` because it is reserved (RFC 2606) and on no allowlist; the
egress resolves names itself, so the proxied request may name one. The
end-to-end test (D10) requires the namespace check on the real adapter
and runs the IPv4 direct command on the host as well, which has a
network, where it must not hold. A first container without `sh`,
`readlink` or curl (exit 127 or 126) fails the probe as the workload's:
the replica's image must carry them, as the shipped ones' do.

### D8. The summary

JSON, `format` 1: the run id, whether it held, the failure (stage,
origin, detail) or null, the cleanup problems, the three egress logs'
references, the baseline's counts, the probe's results and curl exits,
the prepare's image exemptions (ADR-032), the layers' disk before and
after the release (ADR-073), the triage verdict and, per job record, the
transcript reference, playbook id and version, status and charge (#196
left presenting them to this issue). No token and no transcript text.
Standard output gets one line, `ok:` or `failed:` with the run id and
every reference; the log names every stage as it starts (`run.stage`),
the baseline (`run.baseline`), the probe (`run.probe`), a failure
(`run.failed`) and the summary (`run.summary`).

### D9. The playbook path and ACLs

ADR-099 D4's two gaps are closed in the loader, so `boneli check` and
`boneli run` both apply them:

1. For the root-owned layout, every entry the resolution of the
   configured path looks at, from `/` on (each component, each symlink
   and every entry its target passes through, at most 40 symlinks), must
   be owned by root, and each that is not a symlink writable by neither
   group nor others, the sticky bit no exception. The runner's user can
   then neither rename the directory away nor point the path at a tree
   of its own. The first entry that breaks the rule is named.
2. A playbook directory or file that carries `system.posix_acl_access`
   or `system.posix_acl_default` is refused in either layout: an ACL
   with named entries lets another user read, or write, behind modes
   0750/0640. So is one that carries `system.nfs4_acl` or
   `system.cifs_acl`: NFSv4 and CIFS clients answer the POSIX names with
   `EOPNOTSUPP` and keep their ACLs under these, for every file, so the
   loader cannot tell which uids such an ACL admits
   (`boneli_sys::fs::acl_names`, read on the opened descriptor). And so
   is one on any of the 27 file systems by `fstatfs` type of
   `boneli_sys::fs::NOT_LOCAL_FILE_SYSTEMS`, the one list
   `boneli-data-postgres` refuses a dump on (ADR-056 D2, ADR-059 D5),
   moved to `boneli-sys` so both read the same table: network, FUSE,
   cluster and parallel file systems, hypervisor shared folders and the
   stacking ones (overlayfs, eCryptfs, aufs). There a server, a daemon,
   the hypervisor's host or a hidden lower file system decides who reads
   a file, by rules the mode bits and those names need not show (a FUSE
   daemon without `default_permissions` checks nothing the kernel sees;
   a shared folder's modes and owner come from mount options). The
   stacking types are refused too, unlike a walk through them in the
   Postgres check: the playbook's own file is what is read, and its
   lower file system may be any of the others. Fail closed: a type or an attribute that cannot be read
   is a refusal too. The alternative, the NFSv4 and CIFS names alone,
   would still pass a FUSE or 9p mount whose server refuses nothing.

### D10. The run on a fake API

`boneli-cli`'s host test `run::run_end_to_end_on_the_fake_api` drives
`wire::with` through every stage on the real adapters with no model: the
fixture replica of `boneli-acceptance` (`fixtures/replica-node`) with a
`[repository]` of a scratch git repository, the real `boneli-egress` for
the prepare, a fake `CONNECT` proxy writing egress-format records for
the probe and a copy of the acceptance fake Messages API for the job,
which the pinned claude talks to. It checks the summary, the store, the
three sessions' host lists, one claude exec and nothing left in `work`.
The seams it uses (`wire::Seams`: the pin, the git transports, views of
the git, sandbox and egress ports) exist for it; nothing depends on a
composition root, so only this crate's tests reach them. `oci-acceptance`
runs it in the CLI step.

## Consequences

- The M0 demo is one command on a prepared host (`docs/cli.md`, "The
  M0 demo by hand"). Its cost is bounded by the configuration: `haiku`,
  30 turns, one triage job, which is one claude exec with no retry in
  the run or the adapter, capped at 250,000 µUSD (`--max-budget-usd
  0.25`), so 250,000 µUSD plus what claude charges in the one turn in
  which it passes the cap. The three live runs on Documenso charged
  8,366 to 12,355 µUSD (Record); a live triage of the acceptance's small
  repository charged 660 to 1,149 µUSD (ADR-053).
- A replica's first image must carry `/usr/bin/curl`, or the probe fails.
- The run needs the first container's image twice (the seal and the
  prepare); the second pull is warm.
- A run seals the binary once per process; a second run needs a new
  process. The runner of #33 keeps the layer.
- A forge key file of mode 0700 or 0500, accepted before, is refused;
  `chmod 600` fixes it (`docs/forge-github.md`).

### Known limits

- The probe shows the pod's network at one point, before the job; it
  does not watch the job. The job's egress log records every connection
  it made, and the summary names it.
- The git path is a constant (D2).
- The probe's namespace and interfaces are read inside the pod, through
  the pinned first image's `sh` and `readlink` (D7), not reported by the
  adapter from the host side: the `Sandbox` port has no call for it.

## Alternatives considered

- **The probe in the job's pod.** It would need a step inside the
  adapter's session; the probe pod is the same replica, broker and
  limits, opened by the same call, and it also runs the baseline the
  run needs anyway.
- **A control by a plain HTTP request to the API.** The control must go
  through the same proxy path claude uses (`CONNECT` through the shim's
  forward), or a working control says nothing about it.
- **`AgentExtra` from the #12 live run's pod size (4 GiB, 256
  processes).** That bounds what one job may take in a pod of nothing
  else, not what it does take; measured peaks keep the agent pod close
  to what the replica alone needs.
- **A seal after the prepare.** It would let a wrong binary waste a fetch
  and a prepare; the pin check needs no pod.

## Accept when

The operator's live M0 run on Documenso (`docs/cli.md`, "The M0 demo by
hand") exits 0 within 1 USD: 586 baseline cases passed, both refusals
and the control held, one transcript and three egress logs, with the
stage times, the job pod's peaks, the egress hosts, the charge and the
layers' disk after the release recorded on the PR.

## Record

- 2026-12-20, the operator's live M0 run on Documenso, three times on
  the dev host (x86_64, Yama scope 1, the overrides for module autoload
  and supplementary groups) on the merged #369, `haiku`, the neutral
  example playbooks and an invented ticket; 29,637 µUSD in all. Every
  run: 586 baseline cases passed, probe exits 0, 7, 7, 56, 0, both
  refusals and the control held, three egress logs and one transcript,
  the job's egress `api.anthropic.com:443` alone, no layer kept after
  the release.
  1. `max_turns` 10: the run failed at the job as the agent's, with
     `error_max_turns` (12,355 µUSD).
  2. `max_turns` 30: held, exit 0, 9 turns, 8,916 µUSD, 254 s (seal
     7.5 s, fetch 5.4 s, prepare 96.7 s, open 40.6 s, baseline 25.9 s,
     probe 0.5 s, job and release 77.0 s).
  3. `max_turns` 30 again, with the pods' cgroups read every 50 ms:
     held, exit 0, 11 turns, 8,366 µUSD, 357 s (seal 5.8 s, fetch 5.5 s,
     prepare 90.1 s, open 53.6 s, baseline 41.3 s, probe 0.7 s, job and
     release 160.3 s). The job pod peaked at 1,187,373,056 of
     4,630,511,616 bytes and 89 of 1,092 processes, with no OOM kill.

  Both held verdicts ask for information, as an invented ticket should
  end. The same job took 9 turns once and 11 the next time, so 10 was no
  bound it can rely on; the documented demo takes 30, and the cost cap
  stays the bound on the charge.
- 2026-12-19, review run 1 of the PR: the direct probe's request by
  name failed its lookup (exit 6) in every pod, so it held with or
  without a network; now an address literal and exit 7 alone (D7). A job
  pod whose environment failed was left open, blamed on the host and
  kept the prepared layer from its release; now closed with its
  origin (D1). NFSv4 and CIFS ACLs passed the POSIX-only ACL check; now
  refused with network and FUSE file systems (D9). D6 re-derived from a
  second `oci-acceptance` run (QA).
- 2026-12-19, review run 3: `lo` alone failed every run on a host with
  a tunnel module loaded, whose fallback device the kernel puts into
  the pod's namespace; the nine fallback names of Linux v7.3 are now
  admitted beside `lo`, any other name still fails (D7). D7 states the
  probe's 30 s exec limit.
- 2026-12-19, review run 2: exit 7 also comes from a firewall's reject or
  a namespace with routes but none to the address, so the direct leg
  held in a pod with a network on a proxy-only host; now the proof is
  the pod's own namespace with `lo` alone, and the connects, IPv4 and
  IPv6, are a second signal (D7). The end-to-end test on the dev host:
  namespace apart, interfaces `lo`, exits 0, 7, 7, 56, 35. The playbook
  check refused 13 of the Postgres check's 27 types; now both read one
  list in `boneli-sys` (D9). D6 counts four runs.
- 2026-12-18, the end-to-end host test (D10) on the dev host (x86_64):
  the run held in 89 s (seal 52.0 s, fetch 0.1 s, prepare 30.4 s, open
  2.2 s, baseline 0.4 s, probe 0.3 s, job 3.4 s; the seal and the
  prepare pull into an empty image store); probe exits 6, 56 and 35
  (the control's tunnel was closed by the fake proxy after its `200`);
  after the release no layer kept. On `oci-acceptance` run 50419224597
  it held in 53.4 s (x86_64) and 77.4 s (arm64). Its first run found
  the program's own leak: a process directory left in `work` because
  the replica adapter outlived the directory's drop; fixed before the
  PR.
