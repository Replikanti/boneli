# Security policy

Boneli runs an agent and other people's code in a sandbox and keeps credentials away from them. If you found a way through that, please tell us privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: [Report a vulnerability](https://github.com/Replikanti/boneli/security/advisories/new), also reachable from the Security tab of this repository. Do not open a public issue, pull request or discussion about it.

Name the commit or version, the host (distribution, kernel, architecture) and the steps that reproduce it. Do not include real credentials. If you are not sure that something is a vulnerability, report it this way.

## Covered versions

Until the first release, `main`. After it, the latest release.

## What counts as a vulnerability

The guarantees below come from the [architecture](docs/ARCHITECTURE.md) and the [decision records](docs/adr/). They are about the Linux sandbox adapter (`boneli-sandbox-linux`); the in-memory adapter isolates nothing. A way to break one of them counts.

**The sandbox** ([ARCHITECTURE, "Isolation"](docs/ARCHITECTURE.md#isolation), [ADR-007](docs/adr/007-sandbox-runtime-id-mapping-and-seccomp-policy.md), [ADR-042](docs/adr/042-linux-sandbox-pods.md), [ADR-047](docs/adr/047-a-landlock-domain-per-program.md), [ADR-050](docs/adr/050-the-shim-as-an-exec-init.md)). Code inside it must not be able to:

- gain a capability, make a system call the seccomp policy says it refuses, or run a program the Landlock rules say they refuse;
- write to the host's disk, apart from the dependency layers a prepare sandbox seals under a disk budget ([ADR-064](docs/adr/064-a-disk-budget-for-sealed-layers.md), [ADR-073](docs/adr/073-a-total-disk-budget-for-sealed-layers.md));
- exceed the memory, CPU or process limits of its pod;
- reach a network. It has loopback and the broker sockets of its phase, nothing else, and a verify sandbox has neither an egress nor a gateway socket.

**Egress** ([ARCHITECTURE, "LLM access and egress"](docs/ARCHITECTURE.md#llm-access-and-egress), [ADR-006](docs/adr/006-egress-proxy.md), [ADR-058](docs/adr/058-replica-configuration.md)). The egress proxy must not connect to a host and port outside its allowlist or to an address that is not globally reachable. A GitHub host must never get onto a prepare allowlist.

**Credentials** ([ARCHITECTURE, "Isolation"](docs/ARCHITECTURE.md#isolation), [ADR-014](docs/adr/014-github-forge.md)). The git token, the GitHub App key and an API key never enter the sandbox. The one exception is the subscription token of the MVP, described below.

**The host side** ([ARCHITECTURE, "Isolation"](docs/ARCHITECTURE.md#isolation), [ADR-009](docs/adr/009-oci-image-store.md), [ADR-010](docs/adr/010-git-adapter-over-the-git-binary.md)). A registry archive or a workspace that came back from a sandbox must not make boneli write outside the directories meant for it or run anything on the host.

**Images and TLS** ([ADR-009](docs/adr/009-oci-image-store.md), [ADR-029](docs/adr/029-image-signatures.md), [ADR-110](docs/adr/110-image-policy-configuration.md), [ADR-005](docs/adr/005-tls-exception-rustls-ring.md), [ADR-017](docs/adr/017-certificate-revocation-by-crl.md), [ADR-020](docs/adr/020-certificate-revocation-by-ocsp.md), [ADR-027](docs/adr/027-revocation-of-intermediate-certificates.md)). Boneli must not accept image bytes that do not match the pinned digest, an image without a valid signature where the configuration requires one, or a certificate these records say it refuses. No signature is required unless the configuration says so.

**Gates and pull requests** ([ARCHITECTURE, "Debugging line"](docs/ARCHITECTURE.md#debugging-line), [ADR-013](docs/adr/013-patch-policy.md), [ADR-023](docs/adr/023-patch-policy-in-the-run.md), [ADR-065](docs/adr/065-gates-on-the-replica.md)). A fix is verified in a clean sandbox from the base commit and the diff only. A diff that changes a path the patch policy forbids must not be pushed. Boneli never merges. A gate that passes what these records say it refuses counts, unless the reason is a limit they record.

## What does not count

- A kernel bug in a system call every sandbox must be allowed to make, and side channels through state the kernel shares between sandboxes ([ADR-007](docs/adr/007-sandbox-runtime-id-mapping-and-seccomp-policy.md), D2, "Residual risk"). Report kernel bugs to the Linux kernel. The items of that list about kernel modules are open too, and have host mitigations there.
- What a host check lets through after the operator turned its override on ([operator guide](docs/sandbox-linux.md#the-preflight)).
- The subscription token of the MVP: code in the agent's pod can read it, and the scans catch neither a copy encoded on purpose nor a prefix of it ([ADR-053](docs/adr/053-claude-code-as-the-agent-adapter.md), "Consequences").
- Code under test and the test runner share a user and a process tree, so a fix written to cheat can rewrite its own test report ([ADR-065](docs/adr/065-gates-on-the-replica.md), "Known limits"). A person reviews and merges every pull request.
- Anything that already needs root or the runner's user on the host, or that the operator's own configuration asks for.
- Other known limits recorded in the [decision records](docs/adr/) and the [operator guide](docs/sandbox-linux.md#known-limits).

If a limit reaches further than its text says, report it.

Parts that are planned and not built, such as the LLM gateway and separate hosts for the sandboxes and the keys, carry no guarantee here.

## What to expect

We answer through the same private report. If we publish an advisory, we credit you in it if you want that. Boneli is a small project and promises no response or fix deadline.
