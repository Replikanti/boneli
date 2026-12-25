# Boneli: Architecture Proposal

Status: draft, November 2026.

## Summary

Boneli is a SaaS that, for every bug, builds a replica of the application with data, reproduces the bug in it, finds the root cause with verified evidence and opens the fix as a pull request. It is written in pure Rust using a hexagonal architecture.

- **Model:** SaaS. The control plane runs with us, the runner runs with us or inside the customer's network.
- **Isolation:** our own sandbox runtime in Rust, without gVisor or OpenShell. The sandbox has no network and no secrets; the only way out is a set of Unix sockets to brokers.
- **LLM:** Claude only for the MVP. The MVP runs Claude Code on a subscription, for our own development, benchmarks and demos only. Customers run on their own API key through the gateway; provider-agnostic routing comes later.
- **First stack:** TypeScript/Node with Postgres, then Python (Django).
- **Code:** pure Rust with minimal dependencies, a hexagonal architecture enforced by crate boundaries.
- **Benchmark:** our own and resistant to solution leakage. It measures debugging, not model memory.

## System parts

The system has one core and four parts on top of it. The benchmark is only a reporting layer.

| Part | What it does | Where it is used |
| --- | --- | --- |
| Core (runner) | sandbox, gateway, egress, shim, verifier | everywhere |
| Env builder | builds a replica from the repository at a given SHA and gets the baseline green | SaaS onboarding, first step of the case builder |
| Debugger | issue, reproduction, root cause, fix, pull request | the product |
| Case builder | an environment from the env builder, a bug (injected or fresh real) and a hidden oracle | benchmark, golden cases |
| Bench | runs the debugger over cases and computes metrics | development, marketing |

The env builder is the key capability. In the SaaS it decides whether onboarding works without a human, and in the benchmark it produces the cases.

## Isolation

The sandbox holds nothing worth stealing and has no way to carry anything out. It has no git token, no API key, and its only network interface is loopback. The MVP is the one exception: the subscription token lives inside the sandbox (see the next section).

```mermaid
flowchart LR
    subgraph sandbox["Sandbox (pod): no network, no secrets"]
        agent["Agent<br/>Claude Code"]
        replica["Replica<br/>app, Postgres, Redis"]
        shim["boneli-shim<br/>loopback to 2 sockets"]
    end
    subgraph runner["Runner, outside the sandbox"]
        ctl["Run control<br/>git token, snapshot and diff"]
        gw["boneli-gw<br/>key, budget, transcript"]
        egress["boneli-egress<br/>allowlist, prepare phase only"]
    end
    subgraph outside["Outside"]
        forge["GitHub / GitLab<br/>pull requests only, never merge"]
        llm["LLM provider<br/>BYOK, EU region"]
        reg["Registries<br/>npm, PyPI"]
    end
    ctl <--> agent
    ctl --> forge
    shim --> gw --> llm
    shim -.-> egress -.-> reg
```

Target state: during the agent phase the only way out is through the gateway to the LLM. Dashed lines are open only in the prepare phase. In the MVP, instead of the gateway, the agent goes through the egress proxy to `api.anthropic.com` only, using the subscription token. Verification runs in a new sandbox without either socket.

**Our own runtime in Rust** instead of Docker or Podman, directly on top of syscalls:

- user, mount, pid, net, ipc, uts and cgroup namespaces; one id inside the container, root or the image's user, maps to the unprivileged host user (single id mapping, no setuid helpers; ADR-007),
- `pivot_root` into a rootfs assembled from OCI layers, overlay and tmpfs (overlay inside a user namespace works since Linux 5.11),
- cgroups v2 through writes to `/sys/fs/cgroup`: memory, CPU, process count; no block IO limit, and no sandbox under a cgroup that has one, because what a sandbox queues under such a limit holds the host's `fsync` (ADR-046),
- a seccomp-bpf filter assembled in Rust that additionally blocks `io_uring`, `bpf`, `userfaultfd`, `perf_event_open`, `keyctl` and new user namespaces, the kernel log, foreign ABIs, syscalls newer than the reviewed table, socket families other than Unix, IPv4, IPv6 and netlink, netlink protocols other than routing, IP protocols other than TCP, UDP and ICMP, huge pages, the calls through which the workload could make the kernel load a module or a crypto algorithm (ADR-007), and the calls that run a host file system's sync in the caller (ADR-046); a supervisor thread in the runner answers each denied call with the same errno and records it per sandbox, so a refusal shows in the run report instead of passing for the bug under investigation (ADR-043),
- `no_new_privs`, no capabilities (ADR-007), a read-only rootfs; only `/workspace`, `/tmp` and `/dev/shm` are writable, each a tmpfs,
- a Landlock domain on every program: a program, a `#!` line or an ELF interpreter that resolves outside its root is refused, so the runner's own binary is never executed; a host interpreter registered in binfmt_misc with the flag `F` still runs, and a root of one layer is weaker (ADR-047, known limits),
- Landlock as a second layer for the file system, which `boneli-shim` puts itself in before it starts the agent: read and execute beneath the root, every right only beneath the pod's `/tmp`, `/dev`, `/proc` and `/workspace`, after checking that those are the pod's tmpfs and procfs; so a descriptor handed in read-only cannot be reopened writable through `/proc/<pid>/fd`. It handles no network right (the network namespace leaves only loopback to reach) and leaves the workload 14 of Landlock's 16 domains; ABI 2 or newer (it came with Linux 5.19); the runtime needs Linux 6.1 (ADR-044, ADR-050).

**Pod.** The application and its services (Postgres, Redis) share one network namespace, each with its own rootfs. They see each other on `127.0.0.1` and nothing leads outside. A pod is one cgroup, so its memory, process and CPU limits are shared, and one user and network namespace; each container has a process that never execs (an anchor), which holds its namespaces and its image layers, and every command joins it as PID 1 of a namespace of its own (ADR-042).

**Storage.** A container's root is read-only. Everything writable (`/workspace` in the first container, `/tmp` and `/dev/shm` in each) is memory, sized by the spec and gone with the pod; nothing a workload writes reaches the host's disk except a directory of a prepare sandbox sealed into a dependency layer under a disk budget per layer (ADR-064) and a total over the layers kept at once (ADR-073), which later sandboxes mount read-only. No mount of a pod is a writable bind. The workspace crosses the boundary only in the `Git` adapter's format: copied in before any process runs, read back with the pod frozen, beneath its root and without following a link. Until a pod rewrites them, the copied-in pages are the runner's, which therefore must not swap. A sealed layer is on disk before a pod mounts it: the runner syncs it itself, outside every pod's cgroup (ADR-042 D6).

**Fail closed.** After every operation the runner checks the pod: an OOM kill, a stopped statistics keeper, a lost record of refused calls, a dead service or a dead anchor fails it for good, and only `destroy` and the services' records still answer. A command is bounded in wall time and output, and one past a bound is killed, never cut off and returned as whole. The calls the sandbox refused a command or a service come back with it, so the agent can tell a bug of the application from a call the sandbox does not let it make.

**The host is checked before every pod.** The runner refuses a host that lacks what the runtime needs, whose cgroup2 mount has lost `nsdelegate`, where a sandbox could make the kernel load a tc classifier or binfmt handler module, whose runner user has supplementary groups, or that registers a binfmt_misc interpreter with `F` a sandbox could change; the last three have explicit overrides, which are reported (ADR-042 D9, operator guide `docs/sandbox-linux.md`).

**Sockets instead of a network.** Only the brokers' Unix sockets are bind-mounted into the sandbox, and `boneli-shim` exposes them on loopback: PID 1 of the agent's exec, it reaps orphans, forwards signals, exits with the program's status and relays each `127.0.0.1:<port>` and `[::1]:<port>` to its broker's socket in one single-threaded loop (64 connections per forward, 16 KiB per direction). It is a static musl binary, mounted read-only into every container of a pod (ADR-050). It is not dumpable, so the processes of its exec cannot reach its descriptors or its environment through `/proc/1`, and with `--relay-output` it gives its program sockets as standard output and error and relays them to the runner, so no descendant can reopen the program's output, and a write on standard output by any process but the program fails the exec (ADR-062); the agent's exec runs with it. The run's identity is the socket path, not a token that could be stolen.

**Three phases, three sandboxes:**

1. **Prepare:** egress socket with the configuration's allowlist (registries and exact artifact hosts, never GitHub), no LLM. Operator artifacts (prebuilt files a configuration pins by length and SHA-256) are fetched by the runner, not the sandbox, and placed into the pod before the first step (ADR-070). Installs dependencies and builds into its own layer.
2. **Agent:** no network, only the gateway socket (in the MVP, the egress socket with an Anthropic-only allowlist). Dependencies are read-only.
3. **Verify:** a clean sandbox with neither network nor gateway. It gets only the base SHA and the diff.

**Residual risk.** We share the host kernel, so a kernel exploit remains possible. Mitigation: one customer per VM and, from v1, one host for sandboxes and a separate one for the gateway and the git token, so escaping a container does not yield keys. Our own runtime is more work than Podman, and a bug in it is a security bug, so it needs a red-team suite and fuzzing of the seccomp and mount logic. The isolation conformance suite (`contract::isolation`, ADR-055) is the adapter-agnostic part of that red-team suite: it checks from inside a pod what any adapter lets the pod reach. It does not fuzz the seccomp policy or the mount logic, and it does not claim to. ADR-007 D2 names what the filter leaves open (a kernel bug in an allowed syscall, side channels, the tc classifier by name, `binfmt-` by file content before Linux 7.0, kernels the sweeps did not read) and the host mitigation for each, `kernel.modules_disabled=1` after boot among them.

## LLM access and egress

The MVP runs on a subscription; customers run on their own API key. We never pay for API usage ourselves.

**MVP: Claude Code on a subscription**

- The agent is the official Claude Code inside the sandbox, signed in with a token from `claude setup-token`. The adapter, its pin, its read-only configuration and the environment it owns are ADR-053; the debugging jobs run in the replica's own pod, its services, setup, data copy and emptied scratch included, opened by the composition root (ADR-098); the operator guide is `docs/agent-claude-code.md`.
- Outbound traffic only goes through the egress proxy (CONNECT) with an allowlist for `api.anthropic.com`. This is a standard corporate proxy via `HTTPS_PROXY`; we neither read nor modify the traffic.
- `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, so no telemetry leaves.
- Transcript, token usage and cost come from Claude Code's stream-json output.
- The token inside the sandbox is a known MVP exception. It can only be carried to Anthropic, and we revoke it after the MVP.
- For our own development, benchmarks and demos on open-source repositories only. The terms allow subscriptions in Claude Code, not in products offered to other people.
- Subscription limits (usage windows and a weekly cap) limit benchmark parallelism, so runs are scheduled into windows.
- If Anthropic restricts automated use of Claude Code further, we switch to an API key behind the same port.

**From the first customer: gateway and BYOK**

- The gateway holds the customer's key. The agent gets only a loopback address and a dummy key via `ANTHROPIC_BASE_URL`.
- Budget per run and per bug from the `usage` field. When it is exceeded, the gateway closes the socket and the runner kills the sandbox.
- Transcripts addressed by hash, and secret redaction in prompts.
- Routing: Anthropic, then Bedrock or Vertex in an EU region, OpenAI on customer request.

**Switching without touching the domain:** the `Agent` port has two access configurations, `Subscription` and `ApiKey`. Neither the domain nor the use cases know the difference.

**Egress proxy in the prepare phase** allows CONNECT only to the hosts the replica configuration names, without MITM, and logs every connection: package registries (npm, PyPI) and exact artifact hosts that an operator's configuration names on port 443 (Cal.diy's install needs Prisma's engine host); a configuration an agent proposed may name only hosts on the operator's list. No GitHub host (github.com, githubusercontent.com, github.io, githubassets.com, ghcr.io and every name beneath them) is ever on it: the configuration's loader refuses them (#13 STOP 1, ADR-058 D3). The allowlist holds exact `host:port` pairs; a name that is not on it is refused before it is resolved, and a name that resolves to any address that is not globally reachable (loopback, private, link-local and metadata space, among others) is refused too. Every connection goes to a write-ahead log, written before each effect, which the runner stores as evidence of the run (ADR-006).

## Debugging line

The line is a state machine. Every step is a job in a sandbox and every gate is deterministic: when it is not sure, it does not pass.

1. **Intake** from GitHub, GitLab, Jira or Sentry.
2. **Triage.** When information is missing, the line posts a comment with questions instead of guessing.
3. **Reproduction.** The agent writes a test. Gate: on the base SHA it runs and fails on an assertion, not on compilation (ADR-065).
4. **Root cause analysis** as structured output, every citation as `path:line@sha` with the quoted text. Gate: every citation is verified against the base SHA; unverifiable ones are flagged (ADR-065). A citation of the run's own reproduction test, which is not on the base, is already refused at the job's answer, so the agent can correct it (ADR-128).
5. **Fix.** Gate in a clean sandbox: the reproduction test is green, previously green tests stay green, lint and typecheck per configuration (each declared by the operator, or by the environment builder's agent and kept only after a probe showed it reports a planted finding and stays clean without it, ADR-080; run on the base and on the fix before any test, ADR-075, and passed only when a per-fix probe after the test pods shows that the check reports a planted finding in each file the fix changes that can carry one, a check that reads such a file on the base and not with the fix failing the gate, ADR-084), and the reproduction test is unchanged (ADR-065). A fix that changes a symlink of the base or replaces one of its folders is refused before any pod, since a link the checkout does not hold may lead the test runner through it (ADR-121). Each gate pod's runs start on the workspace its open left, judged (ADR-079, ADR-089; the symlinks it made against pod B's, ADR-121), and with empty scratch storage (ADR-086), and its database server, started by the runner from the configuration's declared form with no command of the configuration in its container (ADR-097), is locked before any code of the tree runs: one login role without superuser, no client session left from the open (ADR-092), and nothing that role left on the server outside the seed (ADR-094).
6. **Pull request** with the root cause, reproduction test, before and after results, cost and a link to the transcript. A human always merges.
7. **Golden cases.** A human picks closed bugs as golden cases, and the line is regression-tested against them before every change of model, prompts or configuration. Review comments are only candidates; we do not generate rules from them automatically.

The states, events, commands and terminal outcomes of the run, the budget units and the gate rules are fixed in ADR-002; the patch check between writing the fix and verifying it is added by ADR-023. A run whose verify job crossed the budget still opens the pull request and states the overrun; the forge adapter renders the pull request and that statement, because the body format depends on the forge (ADR-004). The `DebugTicket` use case executes the run's commands one at a time through the ports (ADR-004). A run that ends with triage questions is followed, once the reporter answers, by a new run that names it as `previous`: that run's triage gets the previous run's questions comment and questions, so it does not start from scratch.

**Patch policy** checks diff size (25 files, 1,000 changed lines and 42,000 changed bytes by default), forbidden paths (CI configuration, container builds and compose files, CODEOWNERS, `.gitattributes` and `.gitmodules`, dependency manifests and lockfiles of JavaScript and of Python, the Python ones with `pyproject.toml`, `setup.cfg` and `tox.ini` as whole files, ADR-130, repository metadata), gitlinks, binaries and bidi controls, symlinks that point outside, through another link or to a directory above a forbidden path, edits behind a link that sits at a forbidden path, disabled tests (JS/TS and Python markers, deleted or emptied test files, test runner configuration, `.vue` and `.svelte` files with in-source tests, ADR-124), and suppression directives a fix adds or moves onto its code (`@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `biome-ignore` and their kin, ADR-081, ADR-083, ADR-085). It is a pure domain function over the full before and after entries of every changed path, decided in ADR-013; the dynamic "previously green" check of the fix gate backstops its lexical test rules. It runs after the fix is written and before it is verified, on the change `Git::apply` makes from the base and the stored diff, the same change the forge pushes; a refused patch, or one with a path that is not UTF-8, ends the run as a gate failure, and the limits are run input (ADR-023).

**Customer standards** (a hypothesis to validate in customer interviews):

- **Source:** files in the repository (CONTRIBUTING, ADRs, CLAUDE.md, AGENTS.md, linter configuration) and pages on the web. A broker fetches the web pages at onboarding; the run gets a snapshot with a version hash. Port `Standards`, later adapters for Confluence and Notion.
- **Checkable parts** go to a deterministic gate: lint, forbidden patterns, file structure.
- **Judgment parts** are checked by a second agent in a review step. Every finding cites a specific paragraph of the standard, and the citation is verified the same way as in the root cause analysis. Findings go into the pull request; only the checkable part blocks.
- The pull request states which version of the standards the run used.

**Git.** The runner holds a short-lived token (GitHub App, GitLab project token without merge rights). The sandbox gets a snapshot without remotes, hooks or credential helpers: the files of the base tree plus a generated one-commit `.git` (depth 1, only the base commit and its tree). Only the diff comes back, and the host's git reads it with a cleared environment, command-scope config and an explicit `--git-dir`, so nothing in the workspace, its `.git` included, steers it (ADR-010). The fix reaches the customer's repository as a new `boneli/` branch, committed on the base alone and pushed create-only through the `Git` port with the GitHub App's installation token, which lives only in that git process's environment; the GitHub forge then opens the pull request, ready for review, with the agent's and the reporter's text only in code blocks (ADR-014).

## Environment and data

Inside the sandbox the agent has full control over the replica. It reaches the customer's real systems only through read-only brokers.

**The replica** is built from the repository's development setup (compose, scripts). The env builder proposes it, the runner starts it as a pod, and the baseline must be green. Development configuration replaces external services; workers and cron run as well.

**Data ladder:**

1. **Seed data from the repository** is enough for logic bugs.
2. **An anonymized snapshot** prepared on the customer's side, for Postgres for example with [Greenmask](https://dev.co/databases/open-source/greenmask). The operator registers it on the runner's host by name, size, SHA-256 and format, and the source `registered:<name>` carries it into the database container, never through the workspace, so it is never part of a fix's diff; the pod checks size and digest before the restore. Because the transport puts the dump in host process arguments, a load needs a host whose procfs hides other users' processes (`hidepid`) or an explicit operator override (ADR-056).
3. **A slice for the bug:** a broker pulls the specific records from the customer's database replica, masks them and loads them into the local database.

Every bug gets a clean copy via `CREATE DATABASE <copy> TEMPLATE <snapshot>`, the snapshot a template database that takes no connections; the copy's name comes from the adapter's counter, never from the bug or the run (ADR-048).

**Brokers** (optional, for runners inside the customer's network): SQL against a read-only replica, Sentry, logs. They enforce row limits, timeouts and column masking, and every query goes to the log and into the pull request. Credentials stay in the broker, never in the sandbox.

**Replay:** a request is reconstructed from a Sentry event, trace or access log and sent to the replica as an anonymized user. Asynchronous jobs are started from the console with the payload from the log.

**Browser:** Playwright runs only inside the sandbox, against the replica or against the customer's preview environment, with egress allowed only to its exact host. Never against an environment the line did not create.

**Data and the LLM:** whatever the agent reads goes to the LLM. Non-anonymized data is therefore only processed with the runner inside the customer's network and under the customer's own contract with the provider.

## Benchmark

The benchmark measures debugging, not whether the model remembers the fix or finds it somewhere. With popular repositories this is a real problem: OpenAI stopped reporting SWE-bench Verified in February 2026 because of contamination ([CodeSOTA](https://codesota.com/news/swe-bench-contamination-debate)).

**Leakage through the environment** (ADR-100: D1 for the repository, D2 for what the debugger may see, D3 and D4 for the mechanical scan of the ticket and commit text):

- the repository is rebuilt only from the base commit and its tree (`git init` and a depth-1 `git fetch` of the base SHA, ADR-010), with no history, future commits, branches or tags,
- the issue only as it was before the fix, without links to pull requests or commits, passed through an LLM and checked by hand,
- no egress during the agent phase, and no github.com even during preparation,
- tests from the fix only as a hidden oracle in the verifier,
- item validation: the hidden test fails on the base and passes with the original fix.

**Leakage through model memory:**

- only bugs fixed after the training cutoff of the measured model, with the set topped up monthly, like [SWE-rebench](https://papers.neurips.cc/paper_files/paper/2025/hash/21bec6ace947b1b58967b945c8ac0f10-Abstract-Datasets_and_Benchmarks_Track.html),
- a probe for every item: the model guesses the file and the fix from the issue text alone, without the repository; a hit means the item is dropped (the same diagnostic as [The SWE-Bench Illusion](https://arxiv.org/html/2506.12286v2)),
- less well-known repositories.

**Injected bugs:** a healthy repository, an injected bug and a report written from the application's behavior, not from the diff (the same principle as [SWE-smith](https://arxiv.org/abs/2504.21798v2)). Mainly bugs in the environment: data in the snapshot, configuration, job ordering. Calibrated against real bugs, no reverts of historical fixes.

| Set | Source | Size | Purpose |
| --- | --- | --- | --- |
| A | fresh real bugs after the cutoff from two or three repositories | small, topped up monthly | honest comparison |
| B | injected bugs in code and data | hundreds | strength of the environment |
| C | customers' golden cases, picked by hand from their closed bugs | per customer | regression and onboarding acceptance |

Golden cases go through the same case builder as the other sets. The repository is rebuilt only from the base SHA, so the fix in the customer's history stays invisible.

**Metrics:**

- **Reproduction:** the agent's test fails on the base and passes with the original fix.
- **Localization:** file and function; for data bugs, table and record.
- **Fix:** hidden tests pass, no regressions.
- **Success rate by root cause category:** code, data, configuration, runtime.
- **Cost and time** from the gateway (in the MVP, from Claude Code's output).
- **Contamination score** for set A.

How a round scores and counts these, and what it excludes: ADR-100, D8 to D10, and [bench.md](bench.md). The operator builds the private case set by hand, with no model, on the real pods (ADR-100 D11, [cases.md](cases.md) "Building a case set by hand").

## Code architecture

A hexagonal architecture with an I/O-free domain at its center. The compiler enforces the dependency rule: every layer is its own crate and dependencies point inward only.

```mermaid
flowchart LR
    subgraph driving["Driving adapters"]
        cli["CLI"]
        webhooks["Webhooks"]
        cp["Control plane"]
        bench["Bench runner"]
    end
    subgraph app["boneli-app: use cases and ports"]
        domain["boneli-domain<br/>state machines, gates, policies<br/>no I/O, no dependencies"]
    end
    subgraph driven["Driven adapters"]
        sandbox["boneli-sandbox-linux<br/>on boneli-sys, unsafe"]
        agentad["boneli-agent-claude-code"]
        forge["boneli-forge-github"]
        git["boneli-git-cli"]
        store["boneli-store-fs"]
        oci["boneli-oci"]
        data["boneli-data-postgres"]
        replica["boneli-replica-toml"]
        verifier["boneli-verifier-replica"]
    end
    cli --> app
    webhooks --> app
    cp --> app
    bench --> app
    sandbox --> app
    agentad --> app
    forge --> app
    git --> app
    store --> app
    oci --> app
    data --> app
    replica --> app
    verifier --> app
```

Arrows show the direction of dependencies between crates. The domain and the application know nothing about Linux, the network or formats. All of that lives in adapters, which tests replace with in-memory ones. The gateway, egress proxy and shim (`boneli-gw`, `boneli-egress`, `boneli-shim`) are separate processes behind the security boundary and talk to the runner over Unix sockets.

- **Domain** (`boneli-domain`): types, run and case state machines, policies, gates, budget accounting. Pure functions, no I/O, no dependencies, `#![no_std]` with `alloc` (ADR-001); `unsafe` is forbidden by the workspace lints.
- **Application** (`boneli-app`): use cases and ports as traits. Depends only on the domain; `#![no_std]` with `alloc` like the domain (ADR-001).
- **Adapters** (`boneli-<port>-<impl>`): port implementations, each in its own crate on top of `boneli-app`.
- **Support crates** (`boneli-sys`, `boneli-http`, `boneli-https`, ...): generic plumbing that adapters use, without any knowledge of the domain. `boneli-https` is the only place for TLS. `boneli-private-dir` holds the store-root rules that file-backed adapters share: a private root under ancestors no one else can rename (ADR-021), and `boneli-git-cli` creates its root through it (ADR-024). It opens the private directories an operator makes and names, `boneli_private_dir::existing` (ADR-078 D8). It also holds the one file-lock type of the workspace, `boneli_private_dir::lock`, through which `boneli-store-fs` and `boneli-oci` take their `flock` locks (ADR-030), and the remover of deep trees, `remove_tree`, for the image cache and sealed layers (ADR-042, D6). `boneli-sigstore` verifies Sigstore image signatures offline, cosign simple-signing layers and Sigstore bundles v0.3, against keys or a trusted root with Fulcio identities, SCTs and Rekor promises, on `boneli-https` and `boneli-json` and without an external crate (ADR-029), SLSA v1 provenance claims (ADR-031) and Fulcio certificate claims (ADR-034); under an explicit per-trust opt-in it also accepts keyless bundles with no transparency log entry, timed by RFC 3161 timestamps alone, for a root that lists no log, such as GitHub's private-repository instance (ADR-040). `boneli-tuf` keeps the operator's `trusted_root.json` current from Sigstore's TUF repository, and GitHub's private-repository root from GitHub's TUF repository `tuf-repo.github.com` in a trust directory of its own (ADR-041), with its own canonical form, thresholds over distinct ECDSA P-256 keys and root chain, on `boneli-https`, `boneli-http`, `boneli-json`, `boneli-private-dir` and `boneli-sigstore` and without an external crate: `refresh_trusted_root` fetches through the `Dial` of `boneli-https` and installs the file in a private trust directory only after every TUF step and `TrustedRoot::from_json` passed (ADR-033). `boneli-workspace` holds the workspace format of ADR-010 and the writer that puts a workspace onto the host, shared by `boneli-git-cli` and the sandbox adapter; the adapter passes its path rule in as a type, so the crate names no core type (ADR-042, D1).
- **Composition roots** (binaries `boneli-runner`, `boneli-gw`, `boneli-egress`, `boneli-shim`, `boneli-cli`): wire the adapters together and start a driving adapter. `boneli-cli` (binary `boneli`) reads one configuration file that only root or its own user can write, selects the sandbox adapter by name with no fallback, works in a directory per process and sweeps what a killed one left, its pods first (ADR-093, ADR-054; [guide](cli.md)). The same file holds the registries and the signature policy every pull is under (ADR-110). `boneli run` drives the M0 run on one replica: it seals the pinned Claude Code binary, fetches the replica's repository, prepares the replica through the egress, runs its baseline and a network probe in an agent pod, runs the triage job in a pod of its own and stores a summary beside the egress logs and the transcript in one store (ADR-106).
- **Replay check** (`boneli-replay-check`, test only): a composition root that nothing depends on. It folds the domain's scenario corpus and plays its own app corpus (`DebugTicket` end to end on the in-memory adapters, with every fault kind injected at every port call of every hand-written scenario) in two child processes and in its own and compares the `Debug` output byte for byte, the gate for address leaks from the core (ADR-001, ADR-002, ADR-004).
- **Acceptance** (`boneli-acceptance`, test only): a composition root that nothing depends on, for live tests that wire real adapters against real services: `boneli-git-cli` and `boneli-forge-github` on the operator's private GitHub test repository (ADR-014, D12; `docs/forge-github.md`), `boneli-oci` with `boneli-sandbox-linux` as a real-image pod (ADR-042), and `boneli-data-postgres` on PostgreSQL in such a pod (ADR-048). Its tests are ignored in CI's test run; the pod tests run in the `oci-acceptance` workflow, the forge test by hand.
- **Architecture check** (`boneli-arch-check`, tooling): a root that nothing depends on. It enforces the crate graph, purity, `unsafe` and dependency rules of `tools/architecture.toml` on the workspace it belongs to, and is held to them itself; `tools/check-architecture.sh` builds and runs it, and runs its fixtures (ADR-001, ADR-015).

**Use cases** cover every part on top of one core: `BuildEnvironment`, `OnboardRepo`, `DebugTicket`, `BuildCase`, `RunBench`, `ProbeCases`. `BuildEnvironment` drives the domain's environment build, which judges a configuration an agent wrote by three green baselines, unchanged tracked files and planted known-answer tests (ADR-072). `BuildCase` turns a benchmark case's sources into a built case: the core's rules and the rig's check of the replica configuration first, then the base and fixed branches in the operator's case repository, then a pre-check and two fix gates on the fix with the oracle through the verifier of a rig the composition root opens (`CaseRigs`, which hands out no hidden part), whose own rules that need no pod run there, then the build record (ADR-100, D6 and D7). `RunBench` runs one round of an agent over every built case: it reads each case, excludes the stale, unbuilt, over-limits and, in a measured round, the set-A cases not fixed after the model's cutoff and the contaminated and uncalibrated ones, scans the visible text again, runs `DebugTicket` on a rig with a request made from the visible part alone under the key `CASE-<n>`, and scores the stored run against the hidden part; three control agents (oracle, decoy, questions) check the harness, and the oracle round's calibration decides which cases a measured round counts. Its only publishable text is the round's aggregate of counts (ADR-100, D8 to D10; [bench.md](bench.md)). `ProbeCases` is the contamination probe: for each built, current case it asks a `ContaminationAgent` job, from the ticket alone under the key `CASE-1`, which paths the fix changes, judges the guess against the truth (`judge_guess`) and writes a record of the model through `Cases::write_probe`, outside the stamp and judged again on every read, under a cap per job and per set; a hit of a round's model excludes the case from a measured round (ADR-115).

| Port | MVP adapter | Later |
| --- | --- | --- |
| `Sandbox` | `boneli-sandbox-linux`, our own runtime: pods of containers that share loopback, the pod limits, the workspace copied in at `create` and exported in the `Git` adapter's format, read-only dependency layers sealed only from a prepare sandbox, no broker in a verify sandbox, the calls the sandbox refused a command or a service reported with it (ADR-042) | planned: Kubernetes ([design note](sandbox-kubernetes.md)), containerd, Docker, Podman, gVisor, Kata or Firecracker; each passes `contract::sandbox` and `contract::isolation`, and a root selects one by configuration ([guide](sandbox-adapters.md); ADR-054, ADR-055) |
| `Agent` | `boneli-agent-claude-code` | own harness in Rust, Codex |
| `EnvironmentAgent` | the job that proposes a replica configuration, or asks the operator a question, from the agent policy, the runners with plant templates and every earlier attempt's feedback; a port of its own beside `Agent` (ADR-072, D8); `boneli-agent-claude-code` (#14) | |
| `ContaminationAgent` | the contamination probe's job: from a case's ticket alone, the paths the model guesses its fix changes; a port of its own beside `Agent` (ADR-115, D1); `boneli-agent-claude-code` (#360 part 2) | |
| `Forge` | `boneli-forge-github` | GitLab |
| `Git` | `boneli-git-cli` | native implementation |
| `Verifier` | `boneli-verifier-replica` on `Git` and `Replica`: one new test file run whole, citations against the base tree, the fix gate in three pods (base; base plus test, run twice; base plus fix, run twice), each excluded test file run on its own (ADR-065), and after a pass on the fix two more pods, base plus test and base plus fix again, one run each (ADR-074); what each pod's open wrote into the workspace, the empty folders, FIFOs, sockets and devices its export skips included, is judged before its first run (ADR-079, ADR-089), its symlinks against the base pod's (ADR-121, which also refuses a fix that changes a base symlink or replaces a base folder), and what it left in the first container's `/tmp` and `/dev/shm` is removed after setup and at the end of the open (ADR-086); its database server started by the runner (ADR-097), its database superuser is locked out before setup and every client session is ended after the data steps (ADR-092); then the per-fix code-check probe's pods, one per changed file up to 4 (else one for all) and up to 2 on the base (ADR-084) | |
| `EventStore`, `Evidence` | `boneli-store-fs`, append-only log and content-addressed storage (ADR-012) | Postgres in the control plane |
| `BuildStore` | the append-only log of an environment build, replayed through the domain's `Build` (ADR-072, D8); `boneli-store-fs` (#14) | Postgres in the control plane |
| `Egress` | one session of the egress proxy per prepare: the allowed hosts in, the broker out, and on close its log, the connections per allowed host and every refused host (ADR-072, D8); `boneli-egress-process` starts one `boneli-egress` per session and keeps its log byte for byte, also of a session that failed (ADR-093, D8) | |
| `Tally` | one Unix socket per counted run that the planted cases write a line to on every execution, the lines kept in the runner (ADR-072, D12); `boneli-tally-socket` reads each session on a thread of its own, with out-of-band bytes in line, passed descriptors refused at the socket (`SO_PASSRIGHTS`, so it needs Linux 6.16 and refuses to start on an older kernel), at most 64 connections, 16 MiB and 4,160 accepted connections per session, never writes, and bounds `close` at 6 s (ADR-112, D1) | |
| `ImageStore` | `boneli-oci`, images pinned by digest from allowlisted registries, one directory per layer for the overlay root (ADR-009); layers in use pinned by leases, unused ones evicted least recently used first under a byte budget (ADR-025); signature policy over cosign signatures and Sigstore bundles (ADR-029), SLSA v1 provenance claims (ADR-031) and Fulcio certificate claims (ADR-034), and keyless bundles without a log under a per-trust opt-in (ADR-040); references an agent chose pass only under a `Required` rule or an operator exemption (ADR-032); registry credentials per allowlisted registry and pulls through the customer's HTTP proxy (ADR-039) | a credentials file read by the runner (#33) |
| `DataSnapshot` | `boneli-data-postgres`, psql and pg_restore run in the pod's database container through the `Sandbox` port: sources `sql:<path>` and `dump:<path>` from the workspace, carried in as base64 chunks in exec arguments, `database:<name>` already in the pod, or `registered:<name>`, a dump the operator registered on the runner's host, carried the same way and checked by size and SHA-256 in the pod (ADR-056); a snapshot is a template database without connections, a copy `CREATE DATABASE <copy> TEMPLATE <snapshot>`, removed with `DROP DATABASE ... WITH (FORCE)` (ADR-048) | MySQL |
| `Replica` | `boneli-replica-toml`: a repository as a replica from a configuration file (TOML): install with egress to exact hosts and seal the dependencies, then pods with services (a gate pod's database server only in the declared form, ADR-097), setup and one data copy per run, tests read from their JUnit reports under a strict reader, green only with no failed or errored case and every suite at its own minimum of passed cases; the pod adapter `ReplicaPods` runs it over the `ImageStore`, `Sandbox` and `DataSnapshot` ports (ADR-058, D9); operator artifacts are fetched on the runner pinned by SHA-256 and placed into the Prepare pod before its steps, and a configuration an agent wrote declares none (ADR-070) | |
| `Cases` | `boneli-cases-toml`: a benchmark case set, one directory per case with `case.toml` and the case's files, each read beneath its case directory without following a link and under a cap; a stamp over the five sources; the build record written by the program alone, create-only; the probe records, one per model, a hit replacing a miss, outside the stamp and judged again on every read, as the author's are (ADR-115, D3); a refusal names the case and the key, never a hidden value (ADR-100, D5; the format: [cases.md](cases.md)) | |
| `Standards` | repository files, web pages through a broker | Confluence, Notion |
| `Broker` | | SQL, Sentry, logs |
| `Clock`, `Ids` | system | |

The in-memory adapter of every port lives in one adapter crate, `boneli-memory` (ADR-004); the name breaks the `boneli-<port>-<impl>` pattern because no boundary between the in-memory adapters needs separate crates. Paths that ports take are `RelativePath`s, which follow the citation path rule of the domain through one shared function (ADR-004, D1, D11). The rule is lexical: refusing symlinks that leave a workspace and paths into `.git` is the real adapters' job, each with its own contract clauses (ADR-004, D11; the sandbox's is `copy-out-no-symlink`, ADR-042 D2).

**Driving adapters:** CLI, webhooks, control plane connection, bench runner.

**Functional core, imperative shell.** The domain takes an event and returns a new state and a list of commands. The application executes the commands through ports and feeds the results back to the domain as events. Events go to an append-only log, so every run can be replayed and doubles as an audit trail.

```rust
pub trait Sandbox {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError>;
    fn exec(&self, id: &SandboxId, command: &Command, limits: &Limits) -> Result<ExecResult, SandboxError>;
    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError>;
    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError>;
    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError>;
    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError>;
    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError>;
    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError>;
    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError>;
    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError>;
}

impl Run {
    pub fn handle(self, event: RunEvent) -> Result<(Run, Vec<RunCommand>), DomainError>;
}
```

**Ports are synchronous.** The runner runs on `std` threads, without an async runtime. That is enough for dozens of runs per runner and saves the largest dependency.

**Testing:** every port has an in-memory adapter and a set of contract tests that both the real and the in-memory adapter must pass. The domain and use cases are tested without Linux and without a network. In-memory adapters that need `std` (a `Mutex`, for example) live in adapter crates, because the core crates are `no_std` (ADR-001); contract suites, generic functions over a port, can stay in `boneli-app`. They live in `boneli_app::contract`, return the violated clause instead of panicking, and the replay check proves every clause can fail with one mutant adapter per clause (ADR-004). The `Sandbox` port has a second suite, `contract::isolation`, for what a pod must not be able to do: reach the network, write outside its writable places, see the host file system, exceed its limits, cross phases or read a secret, with a mutant per sub-check (ADR-055).

**Gateway, egress and shim** are separate processes because of the security boundary. The gateway and the egress proxy each have their own small hexagon: a domain (budget, routing, allowlist) and ports (upstream, transcript store). The egress proxy's is the policy module of `boneli-egress` (allowlist, address classes, connect order, log format) plus two crate-local seams, `Upstream` and `LogSink` (ADR-006).

## Pure Rust and dependencies

All code is Rust. Dependencies are guarded by an allowlist of edges in `tools/architecture.toml`: every edge into an external crate in the resolved graph, transitive ones included, needs a record that names its parent, and `tools/check-architecture.sh` fails in CI on any edge without one (ADR-001). An edge counts unless its `cfg` is false on every target we ship (x86_64 and aarch64 Linux, glibc and musl; for the core crates also the no-std build target); conditions that depend on build flags, such as `crt-static`, count as true. Build scripts of workspace members, and with them native `links` (cargo accepts `links` only with a build script), are allowed only for members listed in `roles.build-script` of that file, each with its own ADR; the list is empty. A build script in a dependency needs an accepted ADR that approves it for that crate in the sentence `<crate>'s build script is approved`, recorded as `build-script = "ADR-NNN"` on the crate's record; the check fails on every reachable external crate with a build script and without that key (`httparse`: ADR-003; `libc`, `ring`, `rustls`: ADR-005; `num-traits`: ADR-016). The approval is per crate, not per version, so a changed build script in an update is caught by reviewing `Cargo.lock`, not by the check (ADR-005).

| Crate | Why | Where it may appear |
| --- | --- | --- |
| `libc` | syscall declarations (namespaces, mount, seccomp, Landlock) | `boneli-sys`; inside the TLS stack `getrandom` and `ring` (ADR-005) and `cpufeatures` (ADR-016); every further edge needs its own ADR (ADR-001) |
| `httparse` | HTTP/1.x parsing without further dependencies | `boneli-http` |
| `rustls`, `webpki-roots`, `ring` | TLS to LLM providers, forges and registries; ring's SHA-256 for content addressing (ADR-009); RS256 signatures for GitHub App JWTs and the system random source (ADR-014); SHA-1 for OCSP CertIDs and webpki's verified path for the OCSP check (ADR-020) and for the CRLs of the intermediates (ADR-027); signature verification and code-signing chains for image signatures (ADR-029) | only `boneli-https`| only `boneli-https`, and `rustls` as a dev-dependency of `boneli-oci` for its proxy pull test (ADR-039); their transitive crates (`rustls-webpki`, `rustls-pki-types`, `untrusted`, `subtle`, `zeroize`, `once_cell`, `getrandom`, `cfg-if`, and `cc`, `shlex`, `find-msvc-tools` for ring's build) are listed in ADR-005 |
| `ml-kem` | post-quantum half of the TLS key exchange (ADR-016) | only `boneli-https`; its transitive crates are listed in ADR-016 |
| `miniz_oxide`, `ruzstd` | unpacking OCI image layers; `miniz_oxide` pulls `adler2` (ADR-009) | `boneli-oci` |

**We write ourselves:** an HTTP/1.1 server over a Unix socket and a client over TLS (ADR-003), a JSON parser and serializer without derive (ADR-008), a parser for a TOML subset for configuration (ADR-011), tar reading and gzip framing (ADR-009), Sigstore verification (cosign signatures, bundles, Rekor SETs, SCTs; ADR-029), a TUF client for Sigstore's and GitHub's trusted roots (ADR-033, ADR-041), argument parsing, structured logging, error types, RFC 3339 and ID generation.

**We do not use:** tokio, serde, clap, tracing, anyhow, rusqlite.

**Unsafe** only in `boneli-sys`; everywhere else the workspace lints forbid it, the architecture check scans every other crate for the `unsafe` token, and every other lib root carries `#![doc(test(attr(forbid(unsafe_code))))]`, because the lints do not reach doctests. Every crate root is a `.rs` file inside its package, and no `rust-toolchain` file, cargo config or clippy config is committed, so the scans and CI see the code and tools that actually build (ADR-001).

**JSON without derive** fits the hexagon: the domain does not know JSON, and mapping to DTOs belongs in the adapters.

**Exceptions where pure Rust is not possible:**

- **TLS and content hashing:** there is no production-ready cryptographic backend in pure Rust, and `ring` contains assembly and C. We isolate it in a single support crate, `boneli-https` (ADR-005). `boneli-https` also exports ring's SHA-256 as the runner's one content hash (`boneli_https::Sha256`, ADR-009), and ring's RS256 signatures and random source for GitHub App tokens (`RsaSha256Key`, `fill_random`, ADR-014). ECDSA P-256 signing (`EcdsaP256Key`) exists for the tests of `boneli-tuf`, which sign TUF fixtures with the one scheme production accepts (ADR-033). For image signatures it verifies signatures with ECDSA, Ed25519 and RSA public keys and code-signing certificate chains with their embedded SCTs (`PublicKey`, `verify_code_signing`, ADR-029), with ring's algorithms through webpki. The ML-KEM half of its hybrid post-quantum key exchange X25519MLKEM768 is pure Rust (`ml-kem`, ADR-016); the X25519 half is ring's. It checks server certificates for revocation by CRL and fails closed when a certificate's distribution point yields no list that settles it (ADR-017); a certificate with no distribution point but an OCSP responder is checked by OCSP and fails closed the same way (ADR-020); every intermediate on the verified path is checked against its issuer's CRL and fails closed the same way (ADR-027). It resolves names itself, from `/etc/hosts` and the name servers of `/etc/resolv.conf`, under each request's deadline (ADR-022), so names that only another NSS source knows (mDNS, LDAP, split DNS behind uplink servers) do not resolve. So the runner, and the gateway of #20, need outbound HTTP, direct or through the customer's HTTP proxy (`TlsConfig::with_proxy`, ADR-039), to the CRL hosts and OCSP responders of their endpoints and to the CRL hosts of the intermediates: `ocsp.sectigo.com` and `crl.sectigo.com` for GitHub, GHCR and GitLab, and `x2.c.lencr.org` and `ye.c.lencr.org` for Docker Hub's auth host and blob CDN, and `yr1.c.lencr.org` and `yr.c.lencr.org` for GitHub's TUF repository `tuf-repo.github.com`, which the trust refresh also reaches (ADR-041).
- **Git:** in the MVP we call `git` as an external binary through an adapter. A native implementation (smart HTTP, packfiles) can come later behind the same port.
- **Agent:** Claude Code is a native binary from a pinned release (version, size and SHA-256 per platform), sealed as a read-only layer that every agent pod mounts; it is not part of our code (ADR-053). Our own harness in Rust will come as another adapter.
- **Control plane:** multi-tenant Postgres and many connections. We will choose the async runtime and the Postgres client when we get there.

## Repositories and what stays private

Everything that runs at the customer is open source. Everything that makes up the service, including prompts and benchmark cases, stays private.

| Repository | Visibility | Contents |
| --- | --- | --- |
| `Replikanti/boneli` | public, Apache 2.0 | Cargo workspace: domain, application, ports, sandbox runtime, shim, gateway, egress, adapters, runner binary, CLI, bench harness, playbook format |
| `Replikanti/boneli-cloud` | private | control plane, UI, billing, agent prompts and playbooks, benchmark cases, hosted runner deployment |

- `boneli-cloud` depends on the public crates through a git dependency pinned to a tag, so the domain and ports live in one place.
- **Prompts and playbooks** are not part of the runner. The runner receives them from the control plane with each job and keeps them in memory only. Stored transcripts replace the playbook text with its id and version hash. Before the control plane exists, the CLI loads them from a local checkout of the private repository, in the format of [playbooks.md](playbooks.md) (ADR-099).
- **Benchmark cases** are private, because published cases end up in the training data of future models and contaminate the benchmark. The harness is public; only results are published.
- **Limit:** when the runner runs in the customer's network, the agent has to read the prompts in plain text on the customer's machine. Protection there is contractual: the terms prohibit extracting them.
- **Contributions** to the public repository only under a CLA, to keep the option to relicense.

## First stack: TypeScript/Node and Postgres

The core does not depend on the stack. Only the env builder and case builder adapters do.

- **Tests:** running a single test through jest or vitest with a JUnit reporter.
- **Database:** preparation through Prisma, TypeORM or SQL migrations.
- **Seeds:** the basis of the data replica and of injecting data bugs.
- **Replay:** signing in as a specific user according to the application's auth library.

**Candidate repositories** for the env builder and set A: Cal.diy (the MIT-licensed edition that `calcom/cal.com` now redirects to; the first replica, `replicas/cal-diy.toml`, #13, ADR-058), Twenty, Documenso (the second replica, `replicas/documenso.toml`, #204, ADR-068; its skia-canvas binary is an operator artifact since #243, ADR-070, so its PDF paths load and its template carries Documenso's own seed). For each, verify the license, a compose-based dev setup, tests from the command line and an active issue tracker. n8n only after reading its fair-code license, which restricts commercial use.

**Second stack:** Python (Django) with Postgres, once onboarding on TypeScript works.

## Plan

First one demo of the whole chain, then automation. We do not build a case factory before we know what the debugger can handle.

1. **Core:** `boneli-domain`, `boneli-app`, `boneli-sys`, the sandbox runtime, the shim and the egress proxy. Demo: Claude Code on a subscription in a sandbox on a TypeScript repository with Postgres in the pod; tests pass and `curl` to the outside fails.
2. **Env builder by hand:** environment configuration for three repositories and a green baseline.
3. **Env builder as an agent:** it proposes the configuration itself. Metric: how many of 20 open-source TypeScript repositories reach a green baseline on their own. The builder is ADR-072: the agent proposes within the operator's policy (digest catalogue, egress list, maxima), the runner tries each proposal in pods and a judge plants known-answer tests that must surface through the proposal's own commands, and the runner writes the minimums and the egress of the configuration it adopts. Its live acceptance onboards the node fixture without its configuration (`docs/env-builder.md`); the 20-repository metric is #15's (ADR-078: 3 of 20 green in round 1, 2026-12-23, all three drawn rows).
4. **Five to ten hand-injected bugs**, half in code, half in data.
5. **Debugger v0** through Claude Code and the gates. Demo: an injected data bug; the line finds it and opens a pull request with evidence.
6. **Automated case builder and benchmark**, calibrated against real bugs. The case format, `BuildCase`, `RunBench` are ADR-100 (#16), and the command that builds a case set, `boneli case build`, is ADR-119.
7. **Control plane** and the first hosted runner.

## Sources

- [Agent SDK overview (Claude Code Docs)](https://code.claude.com/docs/en/agent-sdk/overview)
- [Is SWE-bench Verified Contaminated? (CodeSOTA)](https://codesota.com/news/swe-bench-contamination-debate)
- [The SWE-Bench Illusion (arXiv)](https://arxiv.org/html/2506.12286v2)
- [SWE-rebench (NeurIPS 2025)](https://papers.neurips.cc/paper_files/paper/2025/hash/21bec6ace947b1b58967b945c8ac0f10-Abstract-Datasets_and_Benchmarks_Track.html)
- [SWE-smith (arXiv)](https://arxiv.org/abs/2504.21798v2)
- [Greenmask (DEV.co)](https://dev.co/databases/open-source/greenmask)
