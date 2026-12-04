# ADR-059: Registered dumps: a bounded host read and mountinfo as bytes

- Status: accepted (2026-12-04, with #207)
- Date: 2026-12-03
- Numbered 059 when the PR opened: 058 is held by the open PR #211,
  which came first.
- Accepted on its `Accept when`: both `oci-acceptance` legs of PR #212
  passed with the reader in the loop, and D6 holds their at-size times.

Implements #207. Amends ADR-056 D2 (the host file and the refused file
systems), D3 (what `transfer_ms` bounds) and D8 (what the override
`allow_dump_in_argv` covers). ADR-056 is accepted, so it changes only by
one pointer sentence on each of its three known limits, which this ADR
closes (`docs/adr/README.md`); ADR-052 amends ADR-048 the same way.

## Context

ADR-056 D2 keeps a registered dump's host read off file systems that can
hang, by a denylist checked twice: the runner's `/proc/self/mountinfo`
before the lookup and `fstatfs` of the opened file. Its known limits,
from review runs 2 and 3 of #182, are three gaps:

1. **The denylist misses file systems.** Lustre, GPFS, BeeGFS and
   OrangeFS pass both checks, and so does any local file system on a
   block device whose storage is on the network: `statfs` reports the
   upper file system, so ext4 on `/dev/loop0` backed by a file on NFS
   reports 0xEF53, and the same holds for NBD, iSCSI, RBD and NVMe-oF. A
   server loss there blocks the load without bound: `transfer_ms` bounds
   only when an exec starts (ADR-056 D3), and the reads ran on the
   calling thread.
2. **mountinfo was read as UTF-8.** `read_to_string` fails on a mount
   point that is not UTF-8, which any local user can create through
   setuid `fusermount3`; every registered load then failed. Under
   `allow_dump_in_argv` the same failure yielded no mounts, so the
   mountinfo check was skipped and only `fstatfs` was left: the override
   for the `hidepid` gate silently switched off the mount check.
3. **A stacking mount above the dump is walked unjudged.** Since ADR-056
   review run 2, overlayfs and eCryptfs are judged only where the dump
   sits, so ostree and composefs hosts can load from `/var`. A stacking
   mount higher on the path is walked through, and one of its layers
   could be on a network mount; mountinfo does not tie the layers to the
   mount (ADR-049 D7 needed a mark-file proof for that).

## Decision

### D1. Every host step on a reader thread, waited for with a deadline

Every host-side step of a registered load runs on one thread per load,
`boneli-dumpread` (`host_file::Reader`): the mountinfo check of the
path, the canonical-path, ancestor, owner and mode checks, the open, the
`fstat` and `fstatfs` checks (all of `host_file::open`, unchanged), each
chunk read and the end check. Only the read of the runner's own
`/proc/self/mountinfo` stays on the calling thread: procfs is served by
the kernel and waits on no server or daemon. The load waits for each
answer with a deadline:

- the open: until `transfer_ms` after the load began to open the dump
  (`Instant::checked_add`; on overflow the wait has no bound, which is
  what the operator configured; std's `Instant` keeps 64-bit seconds on
  Linux, so even `u64::MAX` milliseconds, `huge_transfer_ms_does_not_overflow`,
  gives a deadline);
- each chunk: at most what is left of `transfer_ms` on the transport's
  clock, which starts before the prepare (ADR-056 D3). At elapsed ==
  `transfer_ms` the transport fails before the read
  (`transfer passed ... after chunk k of N`, inclusive as before); at
  `transfer_ms - 1` the read still gets its 1 ms. The exec that appends
  the chunk keeps its wall time cut to what is left.

The thread answers the open first and then reads only on request, one
chunk per request, so ADR-056 D2's "at most one chunk is in the runner's
memory" holds. When it reads the last chunk it runs the end check at
once and returns both in one answer: no wait follows the last append,
and a file that grew is still reported after it, as before. Before its
last answer, and when the load is gone (it dropped its channels), the
thread drops the file first and then ends. A timeout, a problem the
thread reports (a refused file, a short read) and a thread that ended
without an answer (a panic) are three distinct results; a panic never
reaches the caller (`reader_panic_fails_the_load`). A thread that cannot
be started fails the load before any exec.

This closes gap 1 for every file system, listed or not, block devices
included, and gap 3: a lookup through a stacking layer on a hung server
is a step of the open, on the reader thread.

**What changed since ADR-056 rejected the timer.** ADR-056 D2 rejected
"a timer around the reads, which needs a second thread per load and
still leaves a thread stuck in an uninterruptible wait". Three things are
new. The gaps above showed that no list closes the hang: a block device
over the network reports a local type. The cost is measured (D6): 11 to
13 µs per chunk and about 80 µs per load in a test build, against 140 to
162 s of transport per GiB. And the stuck thread now has a bound (D2),
so retries cannot pile threads up.

### D2. Earlier readers: the same registered path waits, the rest loads

A thread stuck in the kernel cannot be stopped from user space: no call
ends one thread of a process, and a read in an uninterruptible wait
ignores every signal. So after a timeout the
load abandons its reader and fails, and the thread stays. To keep such
threads from piling up, each load leaves its reader's end marker
(`Ended`, set by the thread's first local when it drops, after the file
is closed) in a list in the adapter: an abandoned reader the moment a
wait for it gets no answer, before its load cleans up in the pod (the
`REMOVE` exec, which runs under the full `limits.wall_ms`); any other
reader that has not ended when its load returns, on every path out of
the load. Each load lists its reader at most once. Every registered load
looks at the entries of its own path first:

- an abandoned reader of the same path that has not ended refuses the
  load at once ("an earlier read of <path> got no answer within
  transfer_ms and has not returned; loads of this file wait until it
  does"), with nothing run in the pod and no name issued;
- any other reader of the same path (one whose load ended normally and
  that is closing its file) is waited for until the load's deadline,
  normally microseconds; one still running then is marked abandoned and
  refuses the load ("an earlier reader of <path> had not ended within
  transfer_ms").

Entries of other paths are not looked at: other registered dumps,
`sql:`, `dump:` and `database:` keep loading (decided at #207 STOP 1).
Ended entries are dropped from the list at every registered load, and
nothing waits while the list is locked: the lock is held for one push
or one pass over the list. On a healthy host the list holds at most the
readers still closing their files, which end in microseconds and are
dropped at the next registered load.

**The key is the registered path, as bytes**, compared without touching
the file system. Two names registered with one path string share it.
Not the name: two names on one path would each get a stuck reader, and
the path costs no more. Not the device and inode: they need a `stat` of
the path on the calling thread, which is the very lookup that can hang,
or a device learned by the earlier reader, which is unknown when that
reader hung in the lookup.

**The bound.** The stuck reader threads of one `PostgresData` are at
most the number of distinct registered path strings plus the registered
loads that were in flight when a file system hung. Each path has at most
one reader that later loads see as stuck, because they refuse instead of
starting another, from the moment the first wait on that path went
unanswered; only loads that had passed this check before that moment
can add one each. A load that starts while the abandoning load still
cleans up is refused (`abandoned_reader_refuses_loads_during_its_cleanup`;
listing the reader only when the load returned let such a load start a
second reader, found at review). The configuration is fixed at `PostgresData::new` and a
source can only name a registered dump (ADR-056 D1), so the operator's
registrations set the bound, not the agent. One file registered under
two path strings (a bind mount, a hard link, a `//` or `/./` spelling,
which fails its canonical-path check but still starts a reader) counts
once per string.

**A requirement on #13** (and on #32, if `boneli-cli` builds the adapter
too): the composition root keeps one `PostgresData` for all registered
loads of a process. The list lives in the instance, and the bound does
not span instances.

**What stays** (accepted by the operator at #207 STOP 1): a reader stuck
in the kernel keeps its thread, one file descriptor, at most one chunk
(98,301 bytes) of heap and its stack (std's default of 2 MiB of address
space, resident only as far as touched) until the read returns or the
runner exits. Fixing the mount ends it; restarting the runner clears it.
The operator guide says so.

### D3. mountinfo as bytes, strict escapes, a covering mount

The runner's mountinfo is read with `std::fs::read`
(`host::read_mountinfo`) and parsed as bytes. Lines end at `\n`, and
only the empty element after the final one is skipped; fields are split
at single blanks; the separator is the first field `-` at index 6 or
later (six fields come before the optional ones), and exactly three
fields follow it. The mount point and the file system type are decoded;
a `\` must start exactly three octal digits of a byte from 1 to 255, as
the kernel's `mangle` and `seq_escape` (fs/proc_namespace.c) print a
blank, a tab, a newline, `\` and `#`; anything else is a parse error,
not passed through. The type is decoded too, because a FUSE subtype may
hold escaped bytes. `fuseblk` has `FS_HAS_SUBTYPE` like `fuse`
(fs/fuse/inode.c), so `fuseblk.<subtype>` is refused by name as
`fuse.<subtype>` is. Details show mount points and types with
`escape_ascii`, so a `0xff`, a newline or an escape sequence stays
visible and inert.

A path that no mount in the mountinfo covers refuses the load ("no mount
in the runner's mountinfo covers the path, so the mount check cannot
judge it"): an empty mountinfo, or one listing only `/proc`, passed every
path before.

### D4. The override covers `hidepid` only

`allow_dump_in_argv` lets a load through only where the `hidepid` gate
of ADR-056 D8 refuses it. A mountinfo that cannot be read or parsed
refuses the load with a detail that says the override does not cover it,
and runs nothing; so does a path no mount covers (D3). Before, the
override turned an unparsable mountinfo into no mounts, and with it the
mount check off. This is a behaviour change for operators who set the
override on a host whose mountinfo did not parse; such a host now needs
its mountinfo fixed, and the acceptance runners' mountinfo parses.

### D5. The refused list as a fast path: 15 to 27 types

With D1 the list no longer has to be complete: a hang outside it is
bounded. It stays as a fast path that fails a load at once, with a
detail naming the file system, before a lookup can hang. Its derivation,
from coreutils' `src/stat.c` (`human_fstype`, commit 7f973c4e of
2026-09-07), which knows 137 `f_type`s and marks 108 local and 29
remote:

- of the 29 remote types, 4 hold no files a dump could be (fusectl,
  nfsd, pipefs, guest_memfd), and VxFS is a local disk file system
  outside its cluster mode: 24 are left;
- 13 of them are refused already (NFS, SMB, CIFS, SMB2/3, NCP, FUSE,
  Ceph, AFS, kAFS, Coda, OCFS2, GFS2, overlayfs): 11 are added, ACFS
  0x61636673, aufs 0x61756673 (stacking, judged where the dump sits, as
  overlayfs), BeeGFS 0x19830326, GPFS 0x47504653, IBRIX 0x013111A8,
  Lustre 0x0BD00BD0, PanFS 0xAAD7AAEA, Parallels `prl_fs` 0x7C7C6673,
  StorNext 0xBEEFDEAD, VirtualBox `vboxsf` 0x786F4256 and VMware
  `vmhgfs` 0xBACBACBC;
- OrangeFS 0x20030528 (`ORANGEFS_SUPER_MAGIC`, fs/orangefs/protocol.h),
  which coreutils lacks, makes 12;
- 9p and eCryptfs stay although coreutils marks them local: 9p waits on
  its server, eCryptfs stacks (ADR-056 D2).

15 + 12 = 27, pinned as literals by `refused_list_is_derived`. A
mountinfo name is listed only where its source was read: `lustre`
(Lustre's llite/super25.c), `beegfs` (the BeeGFS client's
common/Common.h; its magic also in filesystem/FhgfsOpsSuper.h), `pvfs2`
(the kernel's fs/orangefs/orangefs-mod.c, not `orangefs`), `aufs`
(aufs' include/uapi/linux/aufs_type.h) and `vboxsf` (the kernel's
fs/vboxsf/super.c). The others are refused by magic only, after the
open; a lookup through one of them before the open is bounded by D1.

### D6. Measurements

**Cost of the reader**, re-measured on this PR's code (the plan's
estimate was 31 to 40 µs per chunk in a test build). Dev host: x86_64,
Fedora 44, Linux 7.3.6, btrfs, warm page cache, `heavy.slice` at
300 % CPU, load average 1.3 to 2.8. A file of 1 GiB of random bytes
(10,924 chunks) read 5 times directly through `Chunks` and 5 times
through `Reader` (spawn, open, one request per chunk, the last with the
end check), interleaved; per load, 1,000 times an open, `fstat` and
`Chunks::new` directly against the same through `Reader::spawn`,
`wait_open`, the reader dropped and its `Ended` waited for.

| Build | Direct, 1 GiB (min / median / max) | Through the reader | Per chunk (min vs min, median vs median) | Per GiB | Per load (median vs median) |
|---|---|---|---|---|---|
| test (unoptimized, as CI runs it) | 260.6 / 272.5 / 275.1 ms | 384.5 / 414.3 / 436.8 ms | +11.3 / +13.0 µs | +0.12 / +0.14 s | +79.5 µs |
| release | 246.3 / 269.6 / 292.0 ms | 403.0 / 420.0 / 444.9 ms | +14.3 / +13.8 µs | +0.16 / +0.15 s | +71.6 µs |

Per GiB is the per-chunk cost times 10,924. The release build is no
cheaper, which points at the hand-over between two threads per chunk (a
request, a wake-up, an answer) rather than at code; that is an inference,
not profiled. The direct read itself is about 25 µs per chunk (a zeroed
98,301-byte buffer and a copy from the page cache). Against ADR-056 D7's
transport of 140.3 to 162.2 s per GiB on the dev host and 74.3 to
127.9 s on CI, the test build's +0.12 to +0.14 s is 0.08 to 0.19 %; the
run-to-run spread of D7 on one host alone is 16 % (140.3 to 162.2 s), so
no pass/fail threshold is set on it.

**At size.** `postgres_data_registered_dump_at_size` ran on this PR's
`oci-acceptance` legs with the reader in the loop:

| Run | Leg | Transport | Appends (sum) | Rest of the transport | Append median | Restore | Copy |
|---|---|---|---|---|---|---|---|
| ADR-056 D7 | CI x86_64 | 74.3 s | 38.0 s | 36.3 s | 3.5 ms | 10.8 s | 1.26 s |
| ADR-056 D7 | CI arm64 | 127.9 s | 52.1 s | 75.8 s | 4.7 ms | 9.2 s | 1.17 s |
| 4 runs of ADR-056's PR, the same day, no reader | CI x86_64 | 68.9 to 103.7 s | 39.0 to 61.5 s | 28.7 to 42.1 s | 3.5 to 5.5 ms | 10.8 to 12.4 s | 1.00 to 1.37 s |
| the same 4 runs | CI arm64 | 92.6 to 146.3 s | 45.6 to 69.7 s | 47.0 to 76.6 s | 4.1 to 6.3 ms | 8.7 to 9.3 s | 1.04 to 1.24 s |
| this PR, with the reader | CI x86_64 | 101.7 s | 59.3 s | 42.4 s | 5.3 ms | 12.7 s | 1.34 s |
| this PR, with the reader | CI arm64 | 156.3 s | 78.2 s | 78.1 s | 7.1 ms | 9.3 s | 1.27 s |

"Rest of the transport" is the transport minus the appends' exec time:
the host read, the encoding and the per-exec work around the appends,
where the reader's cost would show. On x86_64 this PR's run lies inside
the same day's spread for the transport and 0.3 s above it for the rest
(42.4 against 42.1 s); on arm64 its transport is 10.0 s above the
spread, and of that its appends, which run in the pod and which this ADR
does not change, are 8.5 s above theirs, the rest 1.5 s (78.1 against
76.6 s). The reader's measured cost, 0.15 s per GiB, is below what one
CI run can resolve: the same code moved its transport by 34.8 s
(x86_64) and 53.7 s (arm64) between runs of one day. One run cannot
tell those 1.5 s from runner variance; it shows that the reader adds no
cost of the size of that variance.

### Tests and their time bounds

All are unit tests of `boneli-data-postgres` and run in every
`cargo test`, with no host setup. A hung read or lookup is a read of the
read end of a real kernel pipe (`std::io::pipe`) whose writer the test
holds and drops at its end, so the thread ends.

- A wait that must time out lasts 200 to 300 ms of real time (and 1 ms
  for the `transfer_ms - 1` case), and the test asserts only a lower
  bound and the detail, so CI load can make it slower, never make it
  fail. A hung lookup is bounded by `transfer_ms` itself (250 ms, 200 ms
  in the earlier-reader and alias tests). A hung chunk read is bounded by
  what is left, so those tests run the transport on the fake clock with
  `transfer_ms` 30,000 and execs long enough that 250 ms are left at the
  hung read: the healthy steps before it cost no bound. A first version
  with a real clock and `transfer_ms` 250 failed 15 of 20 loaded runs
  (24 spinners in one 300 % scope) with "passed transfer_ms 250 after
  chunk 1 of 2", the load's own healthy work having used the bound up.
  Each such wait costs its time once: 2 x 250 + 250 + 250 + 300 + 1 +
  200 + 200 + 200 = 1,901 ms for the suite (the hung read at two sizes,
  the hung lookup and end check, the time-left test, the earlier-reader
  and alias tests and the reader's own unit test).
- Waits that must not time out are at least 3 s: the transport-bound
  test, `transfer_deadline_bounds_the_transport`, now runs on a fake
  clock of 3,000 ms per exec with `transfer_ms` 9,000 and 12,000 (ADR-056
  had 10 ms and 30 / 40 ms), because its fake milliseconds now bound
  real waits for the reader; its shortest healthy wait, for chunk 3, is
  3,000 ms, against about 25 µs to read a chunk from the page cache in a
  test build (272.5 ms / 10,924). Every other healthy load has
  `transfer_ms` 60,000 or more.
- Every load runs under a watchdog of 60 s, more than 15 times the
  slowest of these tests on the dev host (3.2 s,
  `back_to_back_registered_loads_do_not_refuse`), so a regression that
  blocks fails the test in a minute instead of hanging the suite.
- `read_waits_only_the_time_left` asserts under 15 s: the code waits
  300 ms, a load that waited the whole `transfer_ms` would take 30 s.
- `reader_reads_only_on_request` waits 300 ms between requests and
  checks the bytes read: a thread that read ahead would have read the
  next chunk (microseconds) by then; one that reads only on request
  cannot fail it.
- `back_to_back_registered_loads_do_not_refuse` closes files 50 ms late
  after loads that failed at chunk 1 of 2, so the next load meets a
  reader that is still closing and must wait for it (60 s deadline).
- `abandoned_reader_refuses_loads_during_its_cleanup` holds the first
  load in its `REMOVE` exec through a hook of the fake pod until the
  second load has returned, so the order is fixed by the test, not by a
  sleep; its hung read waits the 250 ms left on the fake clock.

Hand-applied mutants M1 to M16 of the plan and M17 of the review (the
abandoned reader listed only when its load returns; listed in the PR)
each fail their test. The hang and timing tests (13) ran 20 times with 24 CPU
spinners in one scope at 300 % CPU: 0 of 20 runs failed, after the
first version of two tests had failed 15 of 20 (see the time bounds
above); after the review round, with the cleanup and thread-name tests
(15), 0 of 10 runs failed under the same load.

## Consequences

- A hang on the host side of a registered load ends the load within
  `transfer_ms`, on any file system. The load's detail names the step
  and the time it waited.
- A hung read leaves a thread, a descriptor and up to 98,301 bytes in
  the runner until it returns; later loads of the same path are refused
  meanwhile, other dumps load (D2). The composition root holds one
  adapter per process (requirement on #13, #32).
- A host whose mountinfo cannot be read or parsed, or that shows no
  mount covering the dump, refuses registered loads also under
  `allow_dump_in_argv` (D4).
- A mount point that is not UTF-8 no longer stops registered loads.
  `boneli-sandbox-linux` still reads mountinfo with `read_to_string` at
  every pod creation, so on such a host pods are refused there until
  #210 lands.
- Every registered load starts one thread, about 80 µs in a test build,
  and each chunk costs about 13 µs more (D6).

## Alternatives considered

- **An allowlist of local `f_type`s** (ext4, xfs, btrfs, tmpfs, ...).
  It does not close gap 1 for block devices, because `statfs` reports
  the upper file system, and it refuses every local type it does not
  list: coreutils marks 108 types local (ZFS 0x2FC12FC1, bcachefs
  0xCA451A4E, f2fs, ...), each new one a code change. Rejected at #207
  STOP 1.
- **Detecting the block layer** (a loop device's backing file, NBD,
  iSCSI, RBD, NVMe-oF): the same open-ended denylist one layer down,
  through sysfs, and the bounded wait covers their hangs anyway.
- **Resolving a stacking mount's layers from its options**
  (`lowerdir=`, `upperdir=`, `datadir+=`): ADR-049 D7 needed a mark-file
  proof because the options do not bind the layers, and the bounded wait
  covers a hung layer anyway.
- **A reader process killed with SIGKILL.** A process blocked in an
  uninterruptible read does not die on SIGKILL either; it needs a
  binary or a re-exec, a spawn through `boneli_sys` per load and a pipe
  for the bytes, for the same residue.
- **A fixed bound per read** instead of `transfer_ms`: one more setting,
  and a value tight enough to catch a hang fails slow but healthy disks,
  while one loose enough lets the reads together exceed `transfer_ms`.
- **Read-ahead on the reader thread**, which could overlap the reads and
  the base64 encoding with the appends: not asked for, it breaks D2's one
  chunk in memory of ADR-056, and the exec input of #13 replaces the
  transport.

## Accept when

The `oci-acceptance` legs of this PR pass with the reader in the loop
and the at-size table above holds their transport, restore and copy
times.
