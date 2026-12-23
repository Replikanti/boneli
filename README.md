# Boneli

Reproduce bugs and find root causes with evidence.

Boneli builds a replica of your application with data for every bug, reproduces the bug in it, finds the root cause with verified citations and opens the fix as a pull request. Agents run in an isolated sandbox with no network and no secrets, and every gate is deterministic: a fix only gets through when the reproduction test goes from red to green in a clean environment.

## Status

In development, with no release yet: no version has been tagged. The parts of the runner are on `main` as crates: the run state machine and its gates, the sandbox on our own Linux runtime, the image store with Sigstore verification, the egress proxy, the shim, the run log and evidence store, and the adapters for git, GitHub, Postgres, Claude Code and replica configurations. The first replica, [Cal.diy](replicas/cal-diy.toml), installs through the egress proxy and runs its own test suites offline in a sandbox pod with PostgreSQL, checked weekly on x86_64 and arm64. The command-line program `boneli` wires them into one run ([`docs/cli.md`](docs/cli.md)); the gateway and the long-running runner are still open. Once a version is tagged, its release will hold, for Linux x86_64 and aarch64, an archive with `boneli` and `boneli-egress` (glibc 2.35 or newer) and a static musl archive with the shim `boneli-shim` ([`docs/release.md`](docs/release.md)); until then, build them from source. Start with the [architecture proposal](docs/ARCHITECTURE.md); work is tracked in GitHub issues, and the pinned task ledger issue lists them in processing order.

## Principles

- **Pure Rust** with a minimal, allowlisted set of dependencies.
- **Hexagonal architecture:** an I/O-free domain, ports as traits, every adapter in its own crate.
- **Evidence over claims:** reproduction tests, citations verified against the analyzed commit, and fixes verified in a clean sandbox.
- **The runner is open source**, so you can read exactly what runs in your network.

## Security

Report a vulnerability privately, not in a public issue. [SECURITY.md](SECURITY.md) says how and what counts.

## Name

The Boneli Reflex-Arc Test appears in Philip K. Dick's novel *Do Androids Dream of Electric Sheep?* as an alternative to the Voigt-Kampff test for telling androids from humans. Boneli does the same for fixes: it tells a real one from a fake.

Boneli is part of [Replikanti](https://github.com/Replikanti).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). The license does not grant rights to the Boneli name or logo.
