# ADR-045: The host tests on the kernel floor, in a Debian 12 VM

- Status: accepted (2026-11-30, with #144)
- Date: 2026-11-28

Implements #144 on the floor of ADR-044 (Linux 6.1). Closes the "read, not
run" limit of ADR-043 D7 for the floor kernel and runs ADR-007's kernel
rows on a kernel inside the bpfilter row's range (5.19 to 6.7).
Amends ADR-007 D7 in one point: `Dev` binds its device nodes read-only (D7
below).

## Context

Both legs of ci.yml's `sandbox` job run Linux 7.0 (`ubuntu-latest`,
`ubuntu-24.04-arm`) and the dev host runs 7.2. Everything said about the
floor rests on reading kernel source: ADR-007 D2's sweeps, the bpfilter
row, the TCP-MD5 and fs-verity parts of two rows, and the minimum kernel
of ADR-043's notification mechanism. ADR-044 raised the floor to 6.1, the
oldest maintained longterm line, so the leg runs a maintained 6.1 kernel.

A dry run of the whole flow on the image chosen below (2026-11-28, QEMU
10.2.2 with KVM, main at 38711d7) found six differences, F1 to F6. This
ADR records each one with its fix.

**Where the facts come from.** Three kinds, and the text relies on no
other. *Planning run*: that dry run, its measurements not repeated since
(F1's 57 ms, F2's errnos by value, F3's ENOTTY, F6 and everything else
about the cloud flavour, the manifest's package count, the counts of
Debian's patches, pool versions and old serials, `debian/config` lines). *This PR*: the same
tooling on the dev host on 2026-11-28, then the CI runs under
"Numbers". *Read*: kernel source lines, checked at the tags named (stable
tree, 2026-11-30); they say what a kernel would do, not that one ran. No
kernel from 6.2 to 6.18 was run for this ADR by its author; the review of
this PR ran 6.8.0-147 once, named where it is used (F3, D7).

## Decision

### D1. What the leg runs, and the finding rule

`.github/workflows/floor.yml` boots Debian 12's `generic` cloud image under
QEMU with KVM on an `ubuntu-22.04` runner, prepares the guest with the
host-setup block of `CLAUDE.md` as users run it, and runs both boneli-sys
libtest executables (`boneli_sys`, `boneli_sys_tests`) with `--ignored`
inside, in one delegated scope with `BONELI_SYS_TEST_CGROUP=self` and the
leg's gap list. The count of each executable's ignored tests is read on
the runner (`--list --ignored`); the guest's summary line must be
`test result: ok. N passed; 0 failed; 0 ignored;` with that N, so a test
that does not run fails the leg. Before preparation the unprepared guest
must lack exactly `cgroup-not-delegated` (`probe::reports_expected_missing`,
and the summary must say that one test ran: a filter that matches nothing
exits 0), which also runs ADR-044's `kernel-floor` check on the floor kernel.

**The finding rule.** A host test that fails on 6.1 for a reason other
than a listed gap is fixed, not listed: either the runtime is wrong on the
floor and boneli-sys is fixed, or the test pins behaviour of a newer
kernel and it accepts the 6.1 outcome only where a baseline on the same
host shows the cause, citing the 6.1.192 source line. A config gap needs a
gap id with its measured reason. A fix that changes a design decision
goes to the operator first (F4 did, D7).

### D2. The image and its kernel

**The image.** Release serial `20261117-2665` of
`cloud.debian.org/images/cloud/bookworm/`, `debian-12-generic-amd64`:
448,528,384 bytes, SHA-512 `d597a8b4…0cf99ef4ec` from that serial's
`SHA512SUMS` (the copy on `cdimage.debian.org` is byte-identical). Its
kernel is `linux-image-6.1.0-56-amd64` 6.1.192-2, systemd 252.39, glibc
2.36, cloud-init 22.4.2, and no `dbus-user-session` (the serial's
manifest, 324 packages).

**No signature.** Debian publishes `SHA512SUMS` only for cloud images,
with no `.sign` file in any bookworm serial (checked 20230612-1409,
20261112-2660, 20261117-2665 and `latest/`) and no `SHA256SUMS`; its
cloud images page says to fetch image and checksums over TLS, from
DNSSEC-signed names. So the leg does this (operator decision A at #144
STOP 1):

1. The image is pinned by that SHA-512, checked after the fetch and again
   before QEMU starts (`floor-vm.sh fetch`, `boot`).
2. On every run its kernel is checked against Debian's signed archive
   without booting it (`floor-vm.sh verify-kernel`): the committed key
   `tools/floor/debian-security-archive-12.asc`, whose primary
   fingerprint must equal the workflow's `archive-key`
   (`05AB 9034 0C0C 5E79 7F44 A8C8 254C F3B5 AEC0 A8F0`, the Debian
   Security Archive Automatic Signing Key (12/bookworm), as
   ftp-master.debian.org/keys.html lists it, expiring 2031-01-19) →
   `InRelease` of the snapshot (`gpgv`, a `VALIDSIG` by that primary; the
   second signature, by the 11/bullseye key, is `ERRSIG`/`NO_PUBKEY` and
   ignored) → `main/binary-amd64/Packages.xz` by its SHA-256 and size in
   the signed text only → the one stanza of the package and version →
   the `.deb` by its SHA-256 and size → every regular file and symlink
   under `./boot` and `./lib/modules/<release>` of the package byte-equal
   in the image's root partition, read with `debugfs` at
   `start × sectorsize` of the one partition with the architecture's root
   GUID. Measured: 4,029 of 4,029 files equal, 622 extra image files
   (initramfs, `grub/`, depmod's output), 27 s on the dev host. Extra
   files that could be loaded instead are refused: a `vmlinuz*` under
   `/boot`, a `*.ko` or compressed module under the release's directory,
   and any symlink in either (depmod walks a linked directory). The
   pinned image has none. A directory that cannot be listed fails the
   check too; the pinned image has none of those either (run on the dev
   host).
3. The snapshot is `snapshot.debian.org/archive/debian-security/20261116T155657Z`,
   the package's first appearance. It is permanent, while the live
   security pool keeps about 10 kernel versions (6.1.172-1 to 6.1.192-3
   on 2026-11-28) and would drop the pin. Its `InRelease` has an expired
   `Valid-Until`; gpgv does not read that field, and freshness is not the
   point of a pinned snapshot.

Weak spot: the check says which kernel files the image has, not what
boots. These rest on TLS and the pin alone: the boot loader with
`grub.cfg` (which file it boots, under whatever name, and the kernel
command line), the initramfs (generated on the image, with modules of its
own), `modules.dep` and depmod's other output, and the other 323 packages
(systemd, glibc, sshd, cloud-init). Checking those packages would fetch
every `.deb` on every run; the generated files are in none. `uname -r` in
the guest is compared, but a different kernel can report the same string. Rejected: the pin alone, checked against the
archive by hand when it changes (nothing enforces it); a guest built from the signed
archive with `mmdebstrap` (signed end to end, but our image, not
Debian's, and a few hundred lines of tooling); Ubuntu (no 6.1 release);
virtme-ng (a program in the interpreter ADR-015 D10 keeps out, an init
that is not systemd, so `systemd-run --user` has no user manager, and the
runner's userland without 6.1 modules).

**Retention.** On 2026-11-28, 70 release serials were listed, from
`20230531-1397` to `20261117-2665` (71 on 2026-11-30), and a 2023-06-12
image still gave HTTP 200; `daily/` keeps a rolling window. So the leg pins a release
serial. Bookworm is in Debian LTS until 2028-06-30; after that the pin
still works but the line is unmaintained, which is ADR-044's concern.
The refresh procedure is in `CLAUDE.md` ("Host tests (boneli-sys)"); the
workflow prints the newest listed serial on every run.

**`generic`, not `genericcloud`.** Debian's standard kernel flavour with
the larger config (ATM among what only generic has), and finding F6: the cloud flavour lacks
`CONFIG_MEMORY_FAILURE`, so `madvise(MADV_HWPOISON)` gives EINVAL instead
of the census's EPERM, a config difference, not a 6.1 one. Cost: 98 MB
more to fetch, about 7 s more boot, a 70.5 MB kernel package instead of
26.7 MB.

**The kernel.** `/boot/config-6.1.0-56-amd64`: Landlock and the BPF LSM
active (`lockdown,capability,landlock,yama,apparmor,tomoyo,bpf`),
`# CONFIG_BPFILTER is not set` (Debian's `debian/config/config:6940`,
every flavour), `SECCOMP_FILTER`, `USER_NS`, `KEYS`, `TCP_MD5SIG` (6.1
has no TCP-AO), `FS_VERITY`, `FS_ENCRYPTION`, `TLS=m`, `BRIDGE=m`,
`PACKET`, `HUGETLBFS`, `RTC_DRV_CMOS`, `MEMORY_FAILURE`,
`SECURITY_DMESG_RESTRICT` and `BLK_DEV_THROTTLING`. None of Debian's 187
patches touches `kernel/seccomp.c`, `net/bpfilter/`,
`net/ipv4/ip_sockglue.c`, `security/landlock/`, the seccomp or Landlock
uapi headers, `kernel/cgroup/`, `mm/memcontrol.c`, `fs/overlayfs/`,
`fs/namespace.c`, `kernel/kmod.c`, `block/blk-throttle.c` or
`net/ipv4/tcp.c`; one adds `kernel.unprivileged_userns_clone` (default 1,
measured 1).

### D3. The VM

- **Runner `ubuntu-22.04`.** Its glibc 2.35 builds binaries that need at
  most `GLIBC_2.34` (measured, `floor-vm.sh glibc-check` on every run),
  below the guest's 2.36. A static musl build would change the libc next
  to the kernel, and the other legs test glibc builds.
- **QEMU:** `-machine q35,accel=kvm -cpu host -smp 4 -m 8G`, no TCG
  fallback: `/dev/kvm` must be a character device the user can open for
  reading and writing before QEMU starts (`setfacl` for the one user).
  4 vCPUs is the runners' nproc, so the guest has the same CPU-scaled
  `memory.stat` flush threshold (#54). 8 GiB is half of the runner's
  memory (the workflow prints both); the guest sees 8,131,252 kB, and its
  `vm.dirty_ratio` 20 gives about 1.6 GiB, three times the 512 MiB the
  largest io test writes. The disk is a qcow2 overlay of 8 GiB over the pinned
  image, which stays read-only.
- **Seed:** a NoCloud ISO (`genisoimage -volid cidata`): one user,
  `runner`, with a sudoers rule and no supplementary groups (ADR-007 D1;
  `features` checks `id -G`), no package update or upgrade, no password
  login, an ed25519 client key and host key generated per run
  (`ssh_deletekeys`, no generated host keys), the host key pinned with
  `StrictHostKeyChecking=yes`. `bootcmd` masks the apt timers and
  unattended upgrades; `runcmd` loads the matrix's `modules`
  (`bridge,tls`) so `ioctl-siocgifbr` and the kTLS row are observed;
  `features` requires every entry in `/sys/module`, and `tls` in
  `tcp_available_ulp`, because cloud-init drops the result of every
  `runcmd` line but the last and the kTLS row passes unobserved without
  the ULP.
- **Network:** the guest gets no package and no network. Its only route
  in is the SSH forward, `-nic user,...,restrict=on,hostfwd=tcp:127.0.0.1:2222-:22`;
  NoCloud needs none.
- **Ready means idle:** after SSH and `uname -r` equal to the matrix's
  `kernel-release`, `cloud-init status --wait`, `systemctl
  is-system-running --wait` (running or degraded, failed units printed)
  and an empty `systemctl list-jobs`.
- **Copy:** the two executables to the same absolute paths by `tar | ssh`
  (`CARGO_TARGET_TMPDIR` is compiled in; the guest gets `<target>/tmp`,
  owned by `runner`). Every value that crosses SSH matches
  `[A-Za-z0-9._,/-]`, checked before any connection, because ssh joins
  its arguments into one remote shell command.
- **Tooling** is POSIX sh, dash-safe, with an offline suite
  (`tools/test-floor.sh`, the workflow's first step) like ADR-019's. A
  test-only Rust root would still call qemu-img, qemu-system, genisoimage,
  ssh, gpgv, debugfs and tar, would need an ADR and an architecture role,
  and would build on the critical path. The scripts parse only cargo's
  and sfdisk's JSON (`jq`), `readelf -V`, gpgv's status lines and deb822
  text read after its signature or digest checked.

### D4. Gaps, expected-missing set, and the findings fixed

**Gap list** (`host-gaps`, 8 ids, each measured): `syslog`
(`kernel.dmesg_restrict` 1), `shmget-hugetlb` (`vm.hugetlb_shm_group` 0,
no `CAP_IPC_LOCK`) and `nosys-<name>` for the six `NeedsCap` syscalls
after 6.1, by `syscall_64.tbl`: `statmount` and `listmount` (6.8),
`setxattrat` and `removexattrat` (6.13), `open_tree_attr` (6.15),
`file_setattr` (6.17).
6.1's last syscall is 450, as in 5.19. Observable on 6.1:
`hugetlbfs-mount`, `socket-inet-packet`, `ioctl-siocgifbr`,
`setsockopt-tcp-ao`, `setsockopt-tcp-md5`, `alarm-rtc`, the kTLS row and
`bpf`. **Expected missing** before preparation: exactly
`cgroup-not-delegated` (the SSH session's scope is owned by root).

- **F1, the host-setup block.** Debian's cloud images ship no
  `dbus-user-session`, so `/run/user/<uid>/bus` never appears and the
  block failed with `no user bus after 30 s`. The user manager's own
  socket, `systemd/private`, exists (57 ms before `systemctl restart`
  returned), and `systemd-run --user --scope` connects to it. The block
  now waits for that socket (`host-setup: no user manager socket after
  30 s`, 30 tries), pinned by `host_setup::block_waits_for_the_user_manager`.
  On the Ubuntu legs the D-Bus socket is still there when the block
  returns (socket units come before `sockets.target`, which
  `basic.target` waits for); `apparmor_profile_is_narrow` uses it and
  would fail visibly, never pass silently, if it were not.
- **F2, the `bpf` row's form.** The zeroed `BPF_MAP_CREATE` gives EPERM
  on 6.1 without the filter: with `unprivileged_bpf_disabled` set,
  `__sys_bpf` refuses `BPF_MAP_CREATE` and `BPF_PROG_LOAD` at entry for a
  caller without `CAP_BPF` (6.1.192 `kernel/bpf/syscall.c:5056`–`5058`),
  so the row was unobservable. 7.x checks map type 0 first (EINVAL,
  `:1419`, before the EPERM at `:1455`). The form is now
  `BPF_MAP_LOOKUP_ELEM` on map fd `u32::MAX`: EBADF on 6.1.192 and 7.2.10
  (measured). ADR-007 D5's "zeroed `bpf` gives EINVAL" describes the form
  this replaces; the row itself is unchanged.
- **F3, `NS_GET_MNTNS_ID`.** `capability_gated_calls_fail` asserted the
  ioctl that names the host's mount namespace for the `statmount` and
  `listmount` forms. It came with 6.11; 6.1 answers ENOTTY, and the test
  stopped before any census form ran. The pure `mntns_id_outcome` now
  decides from the ioctl and the gap list: an id (6.11 on, census
  values); ENOTTY with both `nosys-` ids listed (6.1 to 6.7, ENOSYS
  before the request is read); ENOTTY with neither (6.8 to 6.10, where
  `struct mnt_id_req` ends at `MNT_ID_REQ_SIZE_VER0` with no
  `mnt_ns_id`, so no request can name another namespace: both forms keep
  their 32-byte request with the marker `u64::MAX` and must give E2BIG
  from `copy_struct_from_user`, `fs/namespace.c:4992` in v6.8, the file
  byte-identical in v6.9 and v6.10; reported as unreachable). One id
  listed without the other, another errno, 0 and the marker are errors.
  No leg runs 6.8 to 6.10 (operator decision C): on every run the unit
  tables (`mntns_id_requirement`, `foreign_mounts_outcome_table`) hold that
  path. The review of this PR ran it once, on Ubuntu 24.04's 6.8.0-147:
  both forms gave E2BIG and the test passed (the review's run, not
  repeated here).
- **smaps_rollup** (found on the branch, 2026-11-30):
  `anchor_releases_runner_memory` failed in 1 of 5 local guest runs with
  `the buffer is not counted: 812 kB`. `show_smaps_rollup` on 6.1 loses a
  mapping when another thread wants the address space during the read: it
  drops the lock, `mas_find` then returns the next mapping, and `continue`
  runs the loop's own `mas_find` past it (6.1.192
  `fs/proc/task_mmu.c:965`–`979`; 7.0 gathers that mapping first). The
  test process has other threads. `smaps` resumes at the address of the
  first mapping not shown (`m_start`, `:141`). With three threads mapping
  and unmapping, readings of a process with 256 MiB of dirty memory fell
  below 256 MiB in 562 of 1,000 (an earlier run: 345) for `smaps_rollup`
  and in 0 of 1,000 for the sum over `smaps`, in the 6.1.192 guest; quiet,
  0 of 300 for both. The anchors tests now sum `smaps`
  (`anonymous_is_summed_over_every_mapping`). They still fail when the
  release keeps the heap: a release that skips mappings of 200 MiB and
  more fails `anchor_releases_runner_memory` on 6.1.192 (three runs of
  three, 262,724 kB kept) and 7.2.10. No production code reads either
  file.
- **F5, TCP-AO.** `setsockopt-tcp-ao` is observable on 6.1: option 38 is
  unknown, and `do_tcp_setsockopt` answers EINVAL for the probe's
  `optlen` 0 before its option switch (`net/ipv4/tcp.c:3637`), which
  differs from the row's ENOPROTOOPT. The fix is the gap list, not code.
- **F6** settles the image choice (D2).

**`n/a` on 6.1** (pass without testing): the Landlock rows above ABI 2
(`truncate_r` 3; `tcp_allowed`, `tcp_denied` 4; `kill_outside`,
`abstract_outside` 6; `unix_outside`, `unix_allowed` 9) and
`apparmor_profile_is_narrow` (no `apparmor_restrict_unprivileged_userns`).
The leg prints every `boneli-sys test:` line.

**Not a difference:** the notification tests (#45), the statistics
keeper (#54), the io throttle tests and the Landlock rows up to ABI 2
pass on 6.1.192.

### D5. bpfilter on the floor

Debian builds 6.1 without bpfilter (`debian/config/config:6940`), and the
bpfilter branches of `ip_setsockopt`/`ip_getsockopt` exist only under
`IS_ENABLED(CONFIG_BPFILTER_UMH)` (`ip_sockglue.c:1457`, `:1812`), so the
row has no kernel path to show here. #144's third criterion is met in its
recorded-fallback form: the row stays shown by the interpreter only
(ADR-007 D2, residual 6), and the leg asserts the absence on every run
(`floor-guest.sh bpfilter-check`): the exact config line, no bpfilter
module in `modules.dep` or `modules.builtin` (by basename up to `.ko`,
compressed or not), `/sys/module/bpfilter` absent before and after, no
`bpfilter` line in `dmesg`, and the unfiltered
`getsockopt(udp, IPPROTO_TCP, 64)` (probe action `bpfilter-call`) giving
EOPNOTSUPP from `do_ip_getsockopt` (`ip_sockglue.c:1560`). A later row
whose kernel has `CONFIG_BPFILTER_UMH` adds the kernel test and the real
positive control; until then the script refuses any `bpfilter` value but
`absent`.

### D6. The notification mechanism on 6.1

`should_sleep_killable` tests `state == SENT` at `v6.1`
(`kernel/seccomp.c:1093`) and `>= SENT` at `v6.1.192`: mainline
`cce436aafc2a` (v6.18) was backported as `26243ef29a9f` in 6.1.156 (6.6
took it between 6.6.110 and 6.6.115, 6.12 between 6.12.50 and 6.12.55).
So the leg runs 7.2's comparison; 6.1.0 to 6.1.155 keep ADR-043's example
difference, where a raced reply restarts the call: counted twice, never
allowed (ADR-043 D4).

### D7. `security.*` attributes under the BPF LSM (F4)

**The kernel.** On 6.1 `security_inode_setxattr` and
`security_inode_removexattr` call the capability checks
(`cap_inode_setxattr`, `cap_inode_removexattr`) only when the LSM hooks
return 1 (6.1.192 `security/security.c:1380`–`1384` and `:1427`–`1429`);
the BPF LSM registers every hook with the default 0
(`include/linux/lsm_hook_defs.h:147`), so with `bpf` in the active list
both checks are skipped. The fix is upstream since 6.11 (`61df7b828204`,
"lsm: fixup the inode xattr capability handling") and not in 6.1.192,
6.6.110 or 6.10 (checked).

**What it lets through**, measured on 6.1.192 as the unprivileged guest
user without a filter (2026-11-30; `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf`):

| Name | Set | Remove |
|---|---|---|
| `security.foo`, `.apparmor`, `.selinux`, `.SMACK64`, `.SMACK64EXEC` | succeeds | succeeds |
| `security.capability` | refused (`cap_convert_nscap`, the census form's EPERM) | not checked: ENODATA where absent |
| `security.ima`, `security.evm`, `trusted.x` | EPERM | EPERM |

Neither the file's mode nor its owner holds it back: the same user set
`security.apparmor` on a root-owned file of mode 0600, on the host,
without Boneli. Inside the sandbox
the leg measures `security.capability` (removal) and `security.apparmor`
(set and removal), for inside ids 0 and 999. On 7.2.10 with SELinux and
the BPF LSM (the dev host) every form and baseline is EPERM; the review
of this PR found none of eight names settable there and on 6.8.0-147
without the BPF LSM. Not run: 6.1 with SELinux or Smack active, whose own
hooks make the capability call (the comment at `:1376`).

**Decided** (operator decision B, STOP 1 of #144, on the removal of
`security.capability`; extended by the operator on 2026-11-30, after the
review found it, to setting and removing other `security.*` names): the
test accepts the kernel's outcome only where the host's own unfiltered
baseline shows the skip. `capability_gated_calls_fail` runs
`caps-xattr-baseline` once on the host, which answers each operation and
name on a fresh file: remove `security.capability`, remove and set
`security.apparmor`. `security.apparmor` stands for the other names: no
module of the floor guest owns a hook for it (AppArmor registers neither
`inode_setxattr` nor `inode_removexattr` in 6.1.192), so the capability
check is the only one, and AppArmor reads the attribute, so it is a label
that can matter. The forms whose `returned_by` is `cap_inode_setxattr` or
`cap_inode_removexattr`, each on a file of its own, go through the pure
`setxattr_outcome` and `removexattr_outcome`: baseline EPERM requires
EPERM; a baseline that shows the skip (a set that succeeds, a removal that
gives ENODATA) requires the same and reports `not capability-checked by
this kernel (BPF LSM before 6.11)`; every other pair fails, above all the
one where the host refuses and the sandbox does not. The skip is accepted
below 6.11 only, by the running kernel's release (`label_outcome`): from
6.11 on EPERM from both is required, so a later kernel that stops checking
fails the test instead of passing as this defect.

**Residual: reach.** From inside the sandbox too, files of *any* owner and
mode in a directory bound writable. Measured on 6.1.192 on 2026-12-01 (a
guest run by hand with a temporary test, not part of the leg, because
making the files takes root): files owned 0:0, 1000:0, 0:1000 and
1000:1000 (the runner), each with modes 0666 and 0600 and an attribute
set by root beforehand, inside ids 0 and 999.

| Mount | Foreign-owned (uid or gid unmapped) | The runner's own |
|---|---|---|
| writable `Mount::Bind` (ext4) | set and remove succeed; root's attribute was gone on the host | succeed |
| writable `Mount::Overlay` (file in the lower directory) | EOVERFLOW from set and remove (`fs/overlayfs/copy_up.c:986`–`988`), the lower file unchanged | succeed, the lower file unchanged |
| `Mount::Tmpfs` | a sandbox has no such file there | succeed |
| read-only `Mount::Bind`, read-only root (two and three layers) | EROFS from all six calls, root's attribute unchanged | EROFS (below; one and two layers) |

The read-only row is a second guest run of the same day, with the same
owners and modes. The calls by path gave these on every file, `fsetxattr`
and `fremovexattr` on every file the sandbox could open (a 0600 file of
another uid it could not; `lremovexattr` was run in the read-only row
only). Nothing else checks:
`xattr_permission` (`fs/xattr.c:88`) refuses only read-only and immutable
targets and inodes with an unmapped id, and leaves `security.*` to the
security modules (`:111`); its `HAS_UNMAPPED_ID` (`:103`,
`include/linux/fs.h:2411`) maps the ids through the *mount's* user
namespace, which for a bind of a host directory is the initial one, where
every id is mapped, not through the caller's. An earlier text of this
section said that only files the runner owns were in reach; it was read
from the source, not run, and it was wrong.

**What a sandbox's mounts are** (read in `mount.rs`, all of it; the last
column says what was run). A host inode is in reach only through a mount
of the first group, or through a descriptor.

| Mount | What it shows | Writable | Run |
|---|---|---|---|
| root, one or more layers | host inodes of the layers | no | EROFS |
| `Bind` | host inodes | as asked | table above |
| `Overlay` | host inodes of `lower`, the sandbox's own files in `upper` | yes | table above |
| `Dev`: `null`, `zero`, `full`, `random`, `urandom`, `tty` | host inodes (devtmpfs) | no, since 2026-12-01 | EROFS |
| `Proc`: `keys`, `key-users` | the host's `/dev/null` | no | EROFS |
| `Cgroup2` | host inodes of the sandbox's cgroup | no | EROFS (`cgroup.procs`) |
| `Dev`: `/dev` itself, `pts`, `shm`; `Tmpfs`; `Proc` | a superblock made in the sandbox's namespaces | `pts`, `shm`, `Tmpfs` and `Proc` | `Tmpfs` only |

**The device nodes were writable** until 2026-12-01: every `Mount::Dev`
bound six host nodes without the read-only flag, so on such a kernel the
residual was in every sandbox, not only behind a writable `Bind` (found by
the review of this PR, which measured it on 6.1.192 outside boneli-sys;
inside the real sandbox the set succeeded on all six with the flag removed
again, on 6.1.192). They are bound read-only now. The kernel asks a mount
for write access only to open a file that is not a device, so their use
is unchanged: `mounts::dev_minimal` opens each one read-only, write-only,
read-write, appending and as a shell redirects, writes to it (ENOSPC from
`full`), reads the first five, maps `zero` shared and writable, and uses
`tty` on a controlling terminal. What changes is what it is for: an update
of a node's attributes or times (`touch /dev/null`) gives EROFS.

**Descriptors.** A `Stdio` descriptor of a host file carries the mount it
was opened through: in a guest run on 6.1.192 `fsetxattr` on an inherited
read-only descriptor of a root-owned file set `security.apparmor` where
that mount was writable and gave EROFS where it was read-only. No
production code passes a host file as `Stdio` today (no code outside
boneli-sys starts a sandbox).

A read-only mount does hold: `mnt_want_write` comes before every other
check (`fs/xattr.c:634`, `:671`, `:890`, `:923`).
`mounts::read_only_mounts_keep_security_labels`, on every leg, requires
EROFS from all six calls through a read-only `Mount::Bind`, on the device
nodes, the masked `/proc` files and the cgroup's `cgroup.procs`, on a
one-layer root and on a root of two layers, for inside ids 0 and 999, and
holds the writable bind, overlay and tmpfs of the same run to the host's
baselines.
A mount that is in fact writable gives 0 or ENODATA on 6.1 and EPERM on
7.2, so it fails on both (shown by mutation: a read-only bind made
writable in the test and in `mount.rs`, a root without its read-only
attribute and device nodes without theirs, each on 6.1.192 and 7.2.10).

**Decided** (operator, 2026-12-01): the wider residual is stated, not
enforced in boneli-sys; `Features::probe` and the syscall policy stay as
they are. `Mount::Bind`'s `writable` says what binding a directory
writable means, and no pod of #8 mounts a writable `Mount::Bind` (a
requirement on #8, to be pinned by a test there). No production code builds
one today, nor a writable `Overlay`, and ADR-042 says every writable file
system of a pod is a tmpfs, which holds only files the sandbox made. That
statement needs the read-only device nodes above: without them a pod's
`/dev` was the exception.

**Residual: what it means.** Two things, not one. A sandboxed process can
take a label *away* from such a file, so a policy keyed on it no longer
applies, and it can *plant* one, which stays on the host's file after the
sandbox and which a security module that trusts the name takes for the
administrator's. Concretely (read, not run): AppArmor matches the
attributes a profile names when a program is executed
(`aa_xattrs_match`, `security/apparmor/domain.c:311`), so a planted value
can choose the profile of a workspace file that is executed, in the
sandbox or on the host; SELinux and Smack labels take effect when a kernel
with that module active sees the file, after a boot into it or a copy
that keeps attributes. A planted `security.capability` would be a
privilege, and is refused (above). Boneli itself is not steered by a
label: the runner's one xattr read is `boneli_sys::user_xattr`, which
refuses every name outside `user.*`, the layer unpacker ignores
attributes in archives, the overlay reads `user.overlay.*`
(`userxattr`), and no code of the runner names a `security.*` attribute
(checked on 2026-11-30). Only the host's security module acts on one.

A host that trusts `security.*` attributes on files in a directory bound
writable, whoever owns them, is not protected; nor is one whose other
local users reach the files. Mitigation there: a kernel from 6.11, or an `lsm=` list
without `bpf`. Rejected: `Features::probe` refusing such hosts (it would
refuse Debian 12, the floor's distribution); the policy denying the
`*xattr` calls outright (seccomp cannot read the attribute name, so
`user.*` attributes would break too: tar, `cp -a`).

### D8. Cadence, cost, not required

PRs and main pushes that touch the leg's inputs (boneli-sys, its
dev-dependency boneli-json, the workspace manifests, `CLAUDE.md`, the
floor tooling and the shared Host features script), every Monday at 05:47
UTC (30 minutes after `oci-acceptance`, so a Debian outage and a Docker
Hub outage show apart) and on dispatch. Not a required check: a Debian or
snapshot outage must not block a PR, and outside the paths it does not
run. Minutes are free in this public repository; the cost is wall-clock.
Measured per run: see the numbers table.

### D9. aarch64

Not feasible on hosted runners. A temporary job of this PR on
`ubuntu-22.04-arm` (Linux 6.8.0-1073-azure, 4 CPUs, run 46466457126)
found no `/dev/kvm`, and its `dmesg` says `kvm [1]: HYP mode not
available`. QEMU's TCG is no substitute: it would slow the time-bounded
tests by a factor nobody measured (`CADENCE_STALL` 3 s, the probe's 10 s
and the test sandboxes' 10 s setup timeouts). The job is removed. Should
arm64 runners get KVM, a row would also need UEFI firmware
(`qemu-efi-aarch64`), its own image pin and its own gap list.

### D10. Tooling language, Host features, the interpreter in the VM

The tooling is sh (D3). The Host features commands of ci.yml's `sandbox`
job moved into `tools/host-features.sh`, which both that job and the
guest run, with one change: the `CONFIG_TLS`/`CONFIG_TCP_AO`/
`CONFIG_TCP_MD5SIG` lines say `absent from config` where the config is
readable and lacks the option (they said `unreadable`, wrong on 6.1).
cloud-init in the guest and the package manager's hooks on the runner
are written in the interpreter ADR-015 D10 keeps out of the repository;
D10 covers the repository's steps, not the VM's OS or the runner's
package manager (operator decision 4 at #144 STOP 1). The workflow hides
the interpreter after the package installs, as ci.yml does, and fails if
a later step calls it.

### Numbers

| Value | Where it comes from |
|---|---|
| SHA-512 `d597a8b4…0cf99ef4ec`, 448,528,384 bytes | `SHA512SUMS` of serial 20261117-2665; fetched and hashed |
| 70 and 71 release serials, 10 kernel versions in the live pool | the `bookworm/` listing on 2026-11-28 and 2026-11-30, the pool listing on 2026-11-28 |
| 4,029 files, 622 extra | `verify-kernel` on the pinned image |
| 27 s for the kernel check | dev host, this PR; 17 to 21 s in CI |
| GLIBC 2.34 / 2.35 / 2.36 | `readelf -V` of the built tests / the runner / the guest |
| 4 vCPUs, 8 GiB, 1.6 GiB dirty limit, 8 GiB disk | D3; the runner has nproc 4 and MemTotal 16,372,436 kB (run 46466457126) |
| 260 SSH tries and 260 s | a hang bound, 10 times the slowest measured boot to SSH: 26 s in the planning run (18 and 19 s on the dev host, 12 s in each CI run). Seconds as well as tries, because a try against a guest that takes the connection and stays silent costs its 5 s connect timeout |
| 30 socket tries | the block's existing hang bound; the block took 0 to 1 s in CI |
| `timeout-minutes` 11 | 3 times the slowest of the three measuring runs, 603 s, rounded up |
| Monday 05:47 UTC | D8 |
| 30 + 104 host tests | `--list --ignored` in the measuring runs (21 + 86 at 38711d7; 33 + 105 after the rebase onto part 4 of #8 and with `read_only_mounts_keep_security_labels`) |
| 8 gap ids | D4 |

**The measuring runs** (run 46466457126, attempts 1 to 3, 2026-11-30, one
commit; seconds, the whole job and its larger steps):

| | 1 | 2 | 3 |
|---|---|---|---|
| job | 178 | 201 | 192 |
| `test-floor.sh` | 5 | 11 | 5 |
| QEMU install | 20 | 29 | 25 |
| image fetch and pin | 18 | 22 | 23 |
| kernel against the archive | 17 | 21 | 20 |
| build | 7 | 7 | 8 |
| seed, boot to idle, copy | 15 | 15 | 15 |
| host tests | 78 | 77 | 75 |
| largest `keeper_cost_report` read average (bound 500 µs) | 57.7 µs | 46.3 µs | 71.3 µs |

So a run costs 3.0 to 3.4 minutes of wall-clock. All three passed 30 + 104
host tests, and no fetch failed in them. How often snapshot.debian.org or
cloud.debian.org fails a fetch, and whether every x86_64 runner has
`/dev/kvm`, three runs cannot say. The runner had QEMU 6.2.0 and e2fsprogs
1.46.5, whose `debugfs` reads `image?offset=N`. On the Ubuntu legs the
`sandbox` runs of the same commit (Linux 7.0.0-1020) passed with the new
socket wait, `apparmor_profile_is_narrow`, `seccomp_rows` and
`capability_gated_calls_fail` among them.

## Consequences

- Every boneli-sys host test runs on Linux 6.1 on every change to its
  inputs and every week; ADR-043 D7's "read, not run" holds only for the
  kernels between the swept tags.
- The leg tests Debian's distribution kernel, not vanilla 6.1: Debian's
  patches are listed in D2, and the image's userland (systemd 252, glibc
  2.36) comes with it.
- Every run depends on cloud.debian.org and snapshot.debian.org; a fetch
  failure fails the run and names the URL.
- `ubuntu-22.04` is on the critical path (as for `release.yml`, ADR-019).
  When it retires, the build moves into an `ubuntu:22.04` container step
  (measured: 19 s) and the VM runs on a newer runner.
- The F4 residual (D7) on hosts with the BPF LSM before 6.11: a sandboxed
  process can set and remove `security.*` labels on files of any owner in a
  directory bound writable. No production code binds one today, and the
  device nodes, the one mount of host inodes that was writable in every
  sandbox, are read-only now; `touch /dev/null` fails in a sandbox with
  EROFS.
- `KNOWN_GAPS` is unchanged; the leg uses existing ids only.

## Alternatives considered

- **virtme-ng** and **Ubuntu**: D2.
- **The pin alone**, **an image built with mmdebstrap**: D2.
- **A Rust harness**: D3.
- **A required check on every PR**: D8.
- **Refusing BPF LSM hosts, or denying the xattr calls**: D7.

## Accept when

Met on the PR: three green `floor.yml` runs with their durations above, and
the arm64 measurement recorded (D9).
