# ADR-111: The CLI and the static shim ship

- Status: accepted (2026-12-20, after the draft-release rehearsal of
  #32 part 7, run 50690038041)
- Date: 2026-12-20

Amends ADR-019: D3 (musl, rejected there, now ships the shim), D4 (the
notices of a musl archive carry musl's `COPYRIGHT`), D5 (a second package
list and four archives), D6 (the rehearsal runs on a dispatch on any
branch and holds the draft to publish's asset list) and D7 (the timeouts,
measured again).

## Context

The last part of #32 makes its two binaries reach users. ADR-019 D5 says
the CLI joins `tools/release-packages` in the PR that makes it shippable;
`boneli run` works end to end since part 5 (ADR-106), so that is this PR.
The shim (#9) is the other: every container of a pod runs its commands
through `/run/boneli/shim` (ADR-050 D4), so an operator who installs the
CLI needs it too. ADR-050 D8 built it as a static musl binary and left its
packaging to #32: release.yml ships glibc archives only, and the shim's
archive needs a musl entry, musl's licence in its notices and the static
check before it is published (the requirement #9 posted on #32).

A static musl binary links more than the crates `cargo tree` shows and the
standard library ADR-019 D4 covers: the target's self-contained `libc.a`,
the C library itself, and the start files and unwinder next to it. musl is
MIT-licensed, and the MIT licence asks for its copyright and permission
notice "in all copies or substantial portions of the Software". The
toolchain's `COPYRIGHT-library.html`, which D4 ships for the standard
library, names musl only as the origin of some code in the `libm` crate
("Includes portions of musl libc"), not as the C library linked into a
musl binary. So the notices of a musl archive need musl's own `COPYRIGHT`,
and in the version the toolchain was built from.

The release toolchain is `stable` as of the run: the `dtolnay/rust-toolchain`
pin (ADR-019 D6) fixes the action, not the Rust version. A Rust release can
move its musl, and musl's git after 1.2.5 already has a changed
`COPYRIGHT` (OpenEmbedded's licence checksum for its 1.2.6 recipe differs
from the one for 1.2.0 to 1.2.4, measured below), so a vendored file can go
stale without anything in the repository changing.

## Decision

### D1. The CLI ships in the glibc archives

`tools/release-packages` gains `boneli-cli` (binary `boneli`) next to
`boneli-egress`; its comment now names only the runner (#33) as still to
come. The CLI links `boneli-https`, so `ring`'s C code, and ADR-019 D3's
measurement holds for it: a musl build needs a musl C cross compiler the
runners do not have. It is built, tested and noticed exactly like the
egress, in the same archive.

### D2. A second list for static musl binaries

`tools/release-packages-musl` (new) lists the packages a release builds as
static musl binaries, today `boneli-shim`. `tools/release-check.sh` holds
it to the rules of D5 of ADR-019: one crate name per line, at least one,
each a member with a binary target and none of the test or tool roots.
Every mode checks both lists, so a bad musl entry fails `--packages` and a
tag guard as well; `--musl-packages` and `--musl-bins` print the second
list as the first two modes print the first, and a tag requires every
package of both lists at the workspace version.

A second file and not a marker on a line of the first: the format of the
first stays one crate name per line, which is what keeps option look-alikes
out of `cargo -p` (ADR-019 D5), and the workflow passes each list straight
to one build. A package belongs to the musl list only if its graph holds
no C code but `libc`'s, as ADR-050 D8 shows for the shim; anything else
fails the musl build on the runners, before anything is packaged.

### D3. musl's `COPYRIGHT` in the notices, pinned and checked against the toolchain

For a `*-linux-musl` target, `tools/third-party-notices.sh` adds a section
`musl <version>` (licence MIT, repository musl's git) right after the
standard library's, holding `tools/licenses/musl-<version>-COPYRIGHT`
verbatim. The script carries the version (`musl_version=1.2.5`) and the
file's SHA-256 (`musl_sha256=f9bc4423…55af`). It fails closed, writing
nothing, when:

- the file is missing, a symlink or not the pinned bytes;
- the target's `lib/rustlib/<target>/lib/self-contained/libc.a` in the
  toolchain is missing, or its member `version.lo` does not hold exactly
  the pinned version (musl's `src/internal/version.c` compiles the
  `VERSION` string into it; the read takes every printable run of the
  object that is a whole `N.N.N`, so the compiler's own version in the
  object's comment, which is part of a longer run, does not count);
- the target names musl but is not `*-linux-musl` (no rule for it).

A glibc target reads none of it.

**How the version was found.** The release legs install `stable`, which
on the dry run of this PR was Rust 1.100.1 (`rustc -Vv` in the job log,
Record). Rust's own release builders make the self-contained musl of
`x86_64-unknown-linux-musl` in
`src/ci/docker/host-x86_64/dist-x86_64-musl/Dockerfile` and of
`aarch64-unknown-linux-musl` in
`src/ci/docker/host-x86_64/dist-arm-linux-musl/Dockerfile`; both run
`src/ci/docker/scripts/musl-toolchain.sh`, which at the tag `1.100.1`
(commit `20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`) builds musl-cross-make
at `3635262e` with `MUSL_VER=1.2.5`. `src/ci/docker/scripts/musl.sh`, used
for the other musl targets, says `MUSL=musl-1.2.5` too. The build applies
musl-cross-make's patches for CVE-2025-26519 and Rust's for CVE-2026-6042,
CVE-2026-40200 and CVE-2026-107891; they touch `src/locale/iconv.c`,
`src/locale/gb18030utf.h`, `src/stdlib/qsort.c` and `src/regex/regcomp.c`,
not `COPYRIGHT`. The binaries agree: `version.lo` of `libc.a` holds
`1.2.5` for both targets in Rust 1.98.0 on the development host and in
1.100.1 on both dry-run legs, where the notices step checks it.

**Where the file comes from.** `COPYRIGHT` at musl's tag `v1.2.5` (commit
`0784374d561435f7c787a555aeab8ede699ed298`, "release 1.2.5"), read from two
GitHub mirrors of musl's git, `ifduyue/musl` and `kraj/musl`, whose tags
point at that same commit and whose files are byte-identical (SHA-256
`f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af`). The
release tarball on `musl.libc.org` and `git.musl-libc.org` could not be
reached from the development host (connections timed out over IPv4 and
IPv6), so it was not read. Two more checks agree with the mirrors: the file
is unchanged between `v1.2.4` and `v1.2.5`, and its MD5
(`b03f1cc25363d094011f8f4fd8bcfb68`) is the `LIC_FILES_CHKSUM` that
OpenEmbedded's musl recipe recorded from upstream's git for 1.2.0 to 1.2.4.

Why pin the bytes: the file is a licence text the release ships; a stray
edit must not, and a hash is the cheapest proof that the bytes are the ones
checked above. Why check the toolchain: a Rust release that moves to musl
1.2.6 would otherwise ship 1.2.5's `COPYRIGHT` beside 1.2.6's code without
any change here. With the check, that release turns the notices step red
and, before it, the `check` job's `notices_real_graph_shim_musl`, which
runs the notices over the musl list on both musl targets on every PR
(`ci.yml` installs both targets). The fix is the recipe in
`docs/release.md` ("A new musl").

The rest of what a static musl binary links from the toolchain needs no
notice of its own. Checked on the release toolchain, Rust 1.100.1: its
`rust-std` components for both musl targets (downloaded from
`static.rust-lang.org`, SHA-256 checked against their `.sha256` files,
read with `nm`, `strings` and `readelf`, nothing run), its bootstrap
source at the tag `1.100.1` (`src/bootstrap/src/core/build_steps/`
`compile.rs`, which copies the self-contained objects, and `llvm.rs`,
which builds two of them), and the x86_64 shim of the dry run (Record):

- `crt1.o`, `rcrt1.o`, `Scrt1.o`, `crti.o`, `crtn.o` and `libc.a` are
  musl's (`crt1.o` names `../src_musl/crt/crt1.c`), under its
  `COPYRIGHT`.
- `crtbegin.o`, `crtbeginS.o`, `crtend.o` and `crtendS.o` are LLVM
  compiler-rt's `lib/builtins/crtbegin.c` and `crtend.c` (bootstrap's
  `CrtBeginEnd` step). They define `__do_init`, `__do_fini` and
  `__EH_FRAME_LIST__`; GCC's own `crtstuff.c` would define `frame_dummy`,
  which none of them has, and the dry run's shim holds `__do_init`,
  `__do_fini` and `__EH_FRAME_LIST__` and no `frame_dummy`.
- `libunwind.a` is LLVM's libunwind (bootstrap's `Libunwind` step, from
  `src/llvm-project/libunwind`; 21 `__unw_` functions defined on each
  target; 22 `_Unwind_`/`__unw_` symbols in the dry run's shim).

Both LLVM parts are under Apache-2.0 WITH LLVM-exception, whose exception
lifts sections 4(a), 4(b) and 4(d), the notice and licence-copy
conditions, for portions embedded in object form. No object of the link
comes from GCC's sources. The string `GCC: (GNU) 9.4.0` in these objects'
and the shim's `.comment` names the compiler Rust's builders compiled them
with (musl-cross-make's GCC), not code of GCC's: the link line has
`-nostartfiles -nodefaultlibs` and names `rcrt1.o`, `crti.o`,
`crtbeginS.o`, `crtendS.o`, `crtn.o`, `-lunwind` and `-lc`, and no libgcc
(`--print link-args` of the shim's x86_64 musl build, read on the
development host with Rust 1.98.0, whose objects carry the same symbols).
A first version of this paragraph called `crtbegin*.o` and `crtend*.o`
GCC's libgcc; review of the PR found that wrong.

### D4. The musl job

`release.yml` gets a job `build-musl` with the legs
`x86_64-unknown-linux-musl` on `ubuntu-22.04` and
`aarch64-unknown-linux-musl` on `ubuntu-22.04-arm`, the runners of the
glibc legs. Its steps, in order: checkout, the pinned toolchain with the
musl target, tools (`rustc -Vv`, `ar`), the tag guard on tags, `cargo build
--release --locked --target <t>` of the musl list, the static check, the
notices, the package, the upload as `dist-<arch>-musl`. The static check
runs `binary::shim_binary_is_static` (no program interpreter, no
`DT_NEEDED`, the runner's machine; ADR-050 D8) on every binary of the musl
list with `BONELI_SHIM_BINARY` naming it, and asserts the test's own report
(`1 passed`, and the line naming that binary as static), so a test that
did not run fails the step. The archive is
`boneli-<tag>-linux-<arch>-musl.tar.gz` with `LICENSE` and its own
`THIRD-PARTY-NOTICES.txt`.

`tools/test-release.sh` pins the order (`static_check_precedes_packaging`):
in the job the list comes before the build, the build and the binary list
before the static check, the static check and its report check before the
notices, and the notices before the package; no step may
`continue-on-error`, and no step but the tag guard has an `if:`. The case
first proves its detector on a good job and five broken ones.

`publish` and `rehearsal` need both `build` and `build-musl`, and
`publish` requires exactly eight files, the four archives and their
sidecars (`release_workflow_waits_for_musl`), so a tag publishes all of
them or nothing.

Why a separate job and not more steps of `build`: the legs run in
parallel, the musl leg gets its own timeout (D5), and the glibc leg's
`cargo test --workspace` on the same architecture already runs the shim's
other tests; `publish` needs both. Why a separate archive: each notices
file covers exactly the set its binaries link (the musl section, and
crates whose `cfg` differs by target), and a user who needs only the shim
on a sandbox host takes one small file.

### D5. Timeouts

ADR-019 D7's rule, three times the slower leg of the dry run, rounded up
to whole minutes, measured again on the dispatch of this PR (run
50690038041, Record), cold, from the job's start to its end:

- `build`: x86_64 8 min 45 s, aarch64 7 min 30 s, so **27 minutes**. The
  growth is the workspace, not the CLI: `cargo test --workspace --locked`
  alone took 7 min 38 s on x86_64 (10,320 tests passed over both legs),
  already more than ADR-019's 7 minutes, which `main` would have hit on
  its next tag; the release build of the CLI and the egress took 57 s.
- `build-musl`: x86_64 31 s, aarch64 40 s (the PR's own run: 36 and 39 s):
  the shim's graph is `boneli-sys`, `boneli-app` and `libc` (build 11 and
  16 s), and the static check compiles one test target (6 and 9 s). The
  rule gives 2 minutes, which a leg only three times slower than the
  slowest measured one would already reach, and the steps outside the
  build (checkout, the toolchain's install, the crate download) depend on
  the runner and the network, not on our code. The bound is therefore
  **5 minutes**: it costs nothing on a run that ends in time, and it still
  ends a hung leg long before the glibc legs' 27 minutes do.

A too-tight bound costs a re-run before `publish`, as in ADR-019 D7; a
PR that adds a package to either list runs the dry run and gives the new
measurement. `publish` and `rehearsal` keep their 10-minute hang bound;
the rehearsal took 17 s with eight assets.

### D6. The rehearsal on any branch

The rehearsal job runs on a `workflow_dispatch` of any branch, not only of
`main` (`github.ref_type == 'branch'`). ADR-019 D6 added it because a pull
request cannot run `publish`, so the publish path first ran on a real tag;
limited to `main`, a PR that changes what ships could still rehearse only
after it merged. The limit guarded nothing: a dispatch needs write access,
and anyone with write access can push a branch whose workflow asks for
`contents: write` itself. The job is unchanged otherwise: a draft has no
tag until it is published, and the job deletes the draft and fails if the
draft or a tag of its name is left.

It now also holds the downloaded archives to the list `publish` requires,
under the dry run's name `dev-<sha>`, before it compares the draft's
assets with them, so the eight-file rule of D4 runs before any tag does.

## Consequences

- A release publishes four archives: `boneli-<tag>-linux-<arch>.tar.gz`
  with `boneli` and `boneli-egress` (glibc 2.35, ADR-019 D3) and
  `boneli-<tag>-linux-<arch>-musl.tar.gz` with `boneli-shim` (static, no C
  library needed on the host), each with a sidecar.
- A Rust release that moves to another musl turns `check` red on every PR
  until its `COPYRIGHT` is vendored and pinned. That is the intended
  direction, as for a crate without a licence file (ADR-019 D4); the step
  is one file and two lines.
- `tools/third-party-notices.sh` needs `ar` and `sha256sum` for a musl
  target; both come with the runners' images.
- The static check is the shim's test, so a second musl package would be
  checked by a test named for the shim. It reads only the ELF file it is
  given, so the check holds; a rename waits for a second package.
- The reading of the LLVM exception in D3 is ours. If it
  turned out to need a notice, it would go in as a vendored, pinned file
  like musl's.

## Alternatives considered

- **The CLI as a static musl binary too**: `ring` needs a musl C cross
  compiler (ADR-019 D3); the glibc archive costs the CLI nothing.
- **One archive per architecture with both libcs**: one notices file would
  have to cover two linked sets, and the musl section would be wrong for
  the glibc binaries.
- **A pinned Rust toolchain instead of the version check**: the rest of
  CI runs `stable`, a pin would need bumping by hand to stay there, and a
  bump would still need the musl check by a person. The check makes the
  toolchain tell us.
- **Fetching musl's `COPYRIGHT` during the release**: a network
  dependency in the release path and nothing to review before a tag; the
  vendored file is reviewed once per musl version.
- **The toolchain's `COPYRIGHT-library.html` alone**: it names musl only
  for the `libm` portions (Context).
- **Rust for the new checks**: they are a few lines in the existing POSIX
  sh scripts of ADR-019 D2, tested by `tools/test-release.sh`; ADR-019 D4
  already weighed a Rust crate for the notices and kept the shell.

## Record

The dispatch of `release.yml` on this PR's branch at `f1bf7dcb`, run
[50690038041](https://github.com/Replikanti/boneli/actions/runs/50690038041),
2026-12-20, green: both `build` legs, both `build-musl` legs and the
`rehearsal`; `publish` skipped. Afterwards the repository had no release
and no `rehearsal-*` tag.

| Job | Start to end | Steps |
|---|---|---|
| build (x86_64) | 8 min 45 s | test 458 s, build 57 s, notices 1 s, package 1 s |
| build (aarch64) | 7 min 30 s | test 410 s, build 27 s, notices 1 s, package 1 s |
| build (x86_64, musl) | 31 s | build 11 s, static check 6 s, notices 1 s |
| build (aarch64, musl) | 40 s | build 16 s, static check 9 s, notices 1 s |
| rehearsal | 17 s | eight assets listed, downloaded, `sha256sum -c` OK |

- Toolchain on every leg: `rustc 1.100.1 (20ddd0171 2026-11-25)`,
  commit-hash `20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`, LLVM 23.1.5; the
  notices step found musl `1.2.5` in the self-contained `libc.a` of both
  musl targets.

The archives hold one directory `boneli-dev-f1bf7dcb…-linux-<arch>[-musl]/`,
every entry owner 0/0, the binaries 0755 and the rest 0644, each with
`LICENSE` (11,358 B):

| Archive | Binaries (bytes) | `THIRD-PARTY-NOTICES.txt` | Crates |
|---|---|---|---|
| x86_64 | `boneli` 8,547,832, `boneli-egress` 753,248 | 1,866,190 B | 31 |
| aarch64 | `boneli` 7,865,840, `boneli-egress` 763,840 | 1,878,423 B | 32 |
| x86_64-musl | `boneli-shim` 788,176 | 1,547,801 B | 1 (`libc`) and musl 1.2.5 |
| aarch64-musl | `boneli-shim` 801,736 | 1,547,803 B | 1 (`libc`) and musl 1.2.5 |

- The highest glibc symbol version of `boneli` and `boneli-egress` is
  `GLIBC_2.34` on both architectures, under the 2.35 floor of ADR-019 D3.
- The static check reported `1 passed` and named each leg's
  `boneli-shim` static (no program interpreter, no `DT_NEEDED`).
- On the development host (Fedora, Rust 1.98.0): the x86_64 shim built in
  52 s, `binary::shim_binary_is_static` passed on it, and its symbol table
  holds `__libc_start_main` from musl and 22 libunwind symbols (D3).
  `sh tools/test-release.sh`: 43 cases passed. Each new case failed on
  `main`'s scripts before the change (7 of 43 failed there), except
  `gnu_notices_never_carry_it`, which pins what `main` already did. Four
  hand-applied mutants (the hash check removed, the version check
  removed, the musl list unchecked, `continue-on-error` on the static
  check) each failed exactly the case written for it.
