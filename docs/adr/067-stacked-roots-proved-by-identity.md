# ADR-067: Stacked roots proved by identity, not by a list of types

- Status: accepted (2026-12-08, with #198: the floor leg of run
  48020855727 printed `stacked_roots_on_real_overlays: 8 of 8 verdicts as
  expected` on Linux 6.1)
- Date: 2026-12-08
- Numbered 067 when the PR opened: 063 is on main (#238), and the open
  PRs #236, #237 and #239 each name 063 and will take 064 to 066.

Implements #198. Amends ADR-049 D7 steps 3 to 5 (an overlay's upper
directory and an ecryptfs root's lower directory) and closes two of its
D6 known limits: types that can mirror a directory but are not listed in
D7 step 5, and two file systems with one file system id. A plain root is
unchanged: D2 step 2 still passes a root on a device without a mountinfo
line or on a type other than ext2, ext3 or ext4, and the first stacked
bullet of ADR-049 D6 (out-of-tree stacking types as a root) stays open.
Decisions A and B are the operator's at STOP 1 of #198.

## Context

ADR-049 D7 judges a root on overlayfs or ecryptfs by the file system of
its backing directory: the overlay's upper directory, proved by a file
made in the root that must appear there, or the ecryptfs source, proved
by the inode number and the `statfs` file system id of the mount point.
Step 5 then refused a backing directory on a listed stacking, FUSE or
network type, because such a file system mounted over the directory's
path after the stacked mount shows the real directory's files, so the
mark passes while `stat` reports the mirror's device, not the one
`ovl_fsync` reaches. Two gaps were left (ADR-049 D6):

1. **A deny-list.** Any type that can mirror a directory and is not on
   the list passes on its own type: an out-of-tree driver, or an in-tree
   one nobody listed.
2. **A clone with the source's id.** ext4 derives `f_fsid` from the
   superblock UUID (`ext4_statfs`), so an image cloned with its UUID and
   mounted over the source path has the source's id, and its root has
   inode 2 like every ext4 root: both checks pass, and the check reads the
   clone's file system.

**Kernel reading behind D1** (stable trees v6.1.192 and v7.2.10, `fs/`):
`/proc/filesystems` prints `nodev` exactly when a type lacks
`FS_REQUIRES_DEV` (`fs/filesystems.c:249` in 6.1, `:316`/`:344` in 7.2).
The types with it are adfs, affs, befs, bfs, btrfs, cramfs, efs, erofs,
exfat, ext2, ext4, f2fs, fat (msdos, vfat), freevxfs, fuseblk, gfs2, hfs,
hfsplus, hpfs, isofs, jfs, minix, nilfs2, ntfs3, ocfs2, omfs, qnx4, qnx6,
romfs, squashfs, sysv, udf, ufs, xfs and zonefs, plus reiserfs in 6.1 and
the new `ntfs` in 7.2. Each mounts a block device through
`get_tree_bdev`, `mount_bdev` or `sget` (nilfs2 through
`blkdev_get_by_path` and `sget`, `super.c:1309-1331` in 6.1,
`lookup_bdev` and `sget_dev`, `:1215-1219` in 7.2; btrfs through
`sget`/`sget_fc`), so its files and directories are read from and
written to that device, and none opens another directory of the host.
The one exception is **`fuseblk`** (`fs/fuse/inode.c:1943` in 6.1,
`:2028` in 7.2: `FS_REQUIRES_DEV | FS_HAS_SUBTYPE`): it needs a block
device as its source, but a user-space daemon serves its files and can
take them from anywhere. erofs has file-backed mounts
(`get_tree_nodev`, `fs/erofs/super.c`) but serves image bytes and is
always read-only (`SB_RDONLY`, `:605` and `:787` in 7.2), so it cannot
show a file made after the mount. Subtypes: `show_type` appends
`.<subtype>` only for `FS_HAS_SUBTYPE` (`fs/namespace.c:3072` in 6.1,
`:3810` in 7.2), and the only in-tree such types are the two FUSE ones
(`fs/fuse/inode.c:1922,1943`; `:2007,2028`), while `/proc/filesystems`
lists base names only.

**Kernel reading behind D4** (same trees): ecryptfs sets
`inode->i_ino = lower_inode->i_ino` in `ecryptfs_inode_set` for every
inode, directories included (v6.1.192 `fs/ecryptfs/inode.c:44-52`,
v7.2.10 `:54-62`); `ecryptfs_dir_iops` has no `.getattr` (`:1139-1155`
in 6.1, `:1123-` in 7.2), so a directory's `stat` is `generic_fillattr`
of that inode and reports the lower number, and files get
`ecryptfs_getattr`, which does the same (`:1007-1024`). With filename
encryption the lower names are encrypted, so a lower directory is found
by inode number, never by name. `readdir` of a lower directory by its own
path returns the lower file system's `d_ino`. A real ecryptfs mount needs
root and an auth token in the kernel keyring, and `fs_flags = 0`
(`fs/ecryptfs/main.c:640`) rules out a user namespace.

**Measured** on the development host (Linux 7.3.6, rootless
`unshare -Urm`, tmpfs upper), before this ADR: the inode number of a
fresh file made through a real overlay equals the one in the upper
directory for `xino=off`, `on`, `auto` and a lower on the upper's file
system (4 of 4); its `st_dev` never equals the upper's. Listing 200,000
entries with their inode numbers took 0.118 s cached (0.59 µs per
entry). The source agrees for every case: `ovl_map_dev_ino` leaves the
number of a file that exists only in the upper layer unchanged (layer 0
adds no high bits, and the no-xino and overflow paths change only
`st_dev`).

## Decision

### D1. A backing directory passes on its own type only where its files are its own

Replaces the list of ADR-049 D7 step 5. A backing directory (an overlay's
upper, an ecryptfs lower) passes on its type only when that type is known
to keep its files on its own device or in memory:

- `ext2`, `ext3`, `ext4`: ADR-049 D2 steps 3 to 5, as before; no read of
  `/proc/filesystems`.
- `tmpfs`, `ramfs`, `rootfs`: RAM and nothing else (`shmem_fs_type` in
  `mm/shmem.c`, `fs/ramfs/inode.c:288` in 6.1, and `rootfs` at
  `init/do_mounts.c:660-661` in 6.1, `:506-507` in 7.2, which mountinfo
  names `rootfs`); no read. hugetlbfs and devtmpfs are not on the list
  (neither holds such a directory; boneli-sys refuses hugetlbfs as a bind
  source already).
- Any other type: `/proc/filesystems` is read and parsed strictly (every
  line `\t<name>` or `nodev\t<name>`, exactly one tab, a non-empty UTF-8
  name, the text ends with a newline, a name listed twice must agree).
  The type passes only when it is listed without `nodev` and is not
  `fuseblk`. The mountinfo type is matched whole and byte for byte, so a
  dotted FUSE type (`fuse.sshfs`, `fuseblk.ntfs-3g`) or a look-alike
  (Cyrillic `е` in `ext4`) is never a listed name.

Everything else is "cannot be told", each with its own reason, under the
id `ext4-fast-commit` and its override: a list that cannot be read or
parsed, a type it does not list, one it lists `nodev`, `fuseblk`, a FUSE
subtype. The FUSE and network names of ADR-049 D7 step 5 are gone from
the code: every one of them is `nodev`, a FUSE subtype or `fuseblk`.
`aufs` and `shiftfs` declare no `FS_REQUIRES_DEV` either, so as a backing
type they refuse as `nodev`; as a root they keep ADR-049 D7 step 6.

### D2. A backing directory whose device has no mountinfo line

Under D1, ADR-049 D2 step 2's "no line passes" would pass a backing
directory whose type is unknown. Where the backing device has no line
(a btrfs subvolume: the dev host's own layout), the type is that of the
mount holding the directory: its path resolved (`realpath`), the deepest
mount point of all mountinfo lines that holds it component by component
(`/bf` does not hold `/bfx`), and every line at that mount point must name
one type, which D1 then judges. The resolved path must be the directory
itself: its `stat` must give the device and inode number the directory's
gives, else it cannot be told. A device mounted only in another mount
namespace has no line here either, and a path through `/proc/<pid>/root`
resolves into the runner's namespace, where another mount (the host's
btrfs `/`, say) holds that path (found at review of #198). No such line,
lines that disagree, a path that cannot be resolved or looked at, or any
mountinfo line that does not parse (each line could be that mount)
cannot be told. A covering ext2, ext3 or ext4
mount cannot be told either: ext4 names its block device in `st_dev` and
in mountinfo alike, so a directory on a device without a line beneath it
is not on that file system. A mirror mounted in the runner's namespace
cannot hide here: its own device has a line; one from another namespace
is refused by the identity check above. A plain root on a btrfs subvolume keeps passing by D2 step 2.

### D3. The overlay mark compares inode numbers

The mark of ADR-049 D7 step 3 now reports the inode number the root shows
for the file it made (`fstat` of the open file, through the overlay) and
the one the upper directory shows for the regular file of that name, and
refuses where they differ. The mark's name is predictable
(`stack-mark-<pid>-<n>`), so a decoy of that name in a directory bound
over the upper path, on a type D1 passes, would pass the name-only proof;
the decoy existed before the mark, so its number is another one. The
measurement and `ovl_map_dev_ino` above show the numbers are equal for an
honest overlay. Where an overlay reports another number, the root refuses
with both numbers in the text (fail closed, the override); the floor leg
is the gate on 6.1.

### D4. The ecryptfs proof inside the root (decision B)

After ADR-049 D7 step 4's inode and file system id checks, a file made in
the root must appear in the root's own lower directory:

1. The root's path through the mount point of the ecryptfs line with the
   mount root `/`: the mount root of the line the root is reached through,
   then the root's path below that line's mount point (a bind of `/sub` at
   `/bind` reaches `/bind/r` as `sub/r`). Each prefix, by `lstat`, must be
   a directory on the ecryptfs device (else "not a directory": a symlink,
   a file or another mount, named); its inode number is `N_i`. The last
   one must be the root's device and inode, else the path does not reach
   the root now.
2. From the source, at each level the first entry whose `d_ino` is `N_i`
   and whose `lstat` is a directory with that number is the next lower
   directory. Entries with the number that are not such a directory are
   skipped; none found: no level ("no entry carries it", or "only entries
   that are not a directory with that inode carry it"). A directory that
   cannot be listed refuses with its path and the error.
3. A file `stack-mark-<pid>-<n>` (mode 0600, `create_new`) in the root;
   its inode number `M` from the open file. The first entry of the last
   lower directory with `d_ino` `M` that is a regular file with that
   number is its lower file. The file is removed through the root on
   every path, errors included; then that entry must be gone
   (`ENOENT`). No entry: the file did not appear, so the source is not
   this mount's lower directory now (a clone over its path). An entry
   that survives the removal: a static entry with that number, not the
   file's lower file.
4. Every lower directory found in step 2 and the lower file found in
   step 3 must be on the source's device (`st_dev` of the source path,
   the device D1 and ADR-049 D2 judge), else the proof refuses, naming
   the path and both devices. ecryptfs never crosses a mount on its
   lower side (its lower lookups are `lookup_one_len*` within one
   mount), so the root's real lower files are always on the source
   mount's file system. Without this, a clone with the source's
   file system id mounted over the source path, with the real lower
   directory bound inside it, passed: the clone's `readdir` lists the
   hidden directory's `d_ino`, which a clone shares, the bind's `lstat`
   gives the real directory with that number, the mark appears and goes
   there, and the check then judged the clone's counters (found at
   review of #198). A bind of the same file system inside the lower tree
   keeps the files on the judged device and is not refused; no mountinfo
   read is needed for that. A btrfs subvolume inside the lower path has
   its own device and now refuses (the override).
5. Nothing is written outside the root: no file in the mount point or in
   the lower directory, no data, no sync. A runner killed between the
   create and the unlink leaves one empty file in the root, as the overlay
   mark and the probe already can.
6. It runs in every check, at `new` and at each `create`, like the overlay
   mark (ADR-049 D3); `create` still runs no probe.

The source path stays the backing directory whose device and type D1 and
ADR-049 D2 judge.

### D5. Numbers

- **`LOWER_SCAN_LIMIT` = 2^20 = 1,048,576 directory entries per check**,
  across every level and the mark scan. At 0.59 µs per cached entry
  (measured above) that is about 0.62 s in the worst case, paid once per
  check. At 2^16 an honest home directory level of tens of thousands of
  entries would refuse; at 2^24 a degenerate or hostile lower tree could
  stall a `create` for about 10 s. Depth needs no cap of its own: a root
  path has at most 2,047 components (`PATH_MAX` 4,096), each level
  examines at least one entry, so the budget bounds the scan, and each
  level costs 3 system calls besides. The typical cost is a handful of
  small directories, tens of microseconds: the last scan reads the root's
  own lower directory (`pods`, `layers`, the mark).
- **The memory list has 3 entries**, each named with its source above;
  a type joins it, or the rule, only by an ADR amendment that shows its
  source.
- **1 mark per check, 1 lower proof per check**, as ADR-049 D4's mark: one
  exclusive create either appears or not.

### D6. Tests

Unit tests over fixture trees, in every `cargo test` (no root, no mount):
`backing_type_rule_by_filesystems_list` (xfs, btrfs, f2fs, vfat, udf,
squashfs and zonefs pass; nfs, nfs4, 9p, virtiofs, overlay, ecryptfs,
aufs, shiftfs, zfs, ubifs and pvfs2 refuse as `nodev`, an unlisted
`zonefsx` and Cyrillic `ext4` as not listed, `fuseblk` as served by a
daemon, `fuse.sshfs`, `fuseblk.ntfs-3g` and `xfs.x` as FUSE subtypes; each
row asserts its reason and no other row's, passes under the override, and
refuses the same way below ecryptfs), `backing_type_memory_list`,
`filesystems_list_malformed_refuses` (missing, empty, no tab, two tabs,
an empty name, an unknown first field, a non-UTF-8 name, a conflicting
duplicate, no final newline, an empty line),
`ext_types_never_read_filesystems`, `network_types_are_the_kernels`,
`backing_without_mountinfo_line_uses_covering_mount` (20 rows and an
ecryptfs source that resolves onto another directory),
`stacked_overlay_mirror_renumbering_inodes_refuses`,
`stacked_overlay_matching_inode_passes`, `mark_reports_both_inodes`
(real directories), and for D4 on the proof seam
`stacked_ecryptfs_clone_with_same_id_refuses`,
`stacked_ecryptfs_static_entry_refuses`, `stacked_ecryptfs_proved_passes`,
`stacked_ecryptfs_bind_of_subtree_walks_mount_root`,
`stacked_ecryptfs_create_marks_without_probe`,
`stacked_ecryptfs_refusal_reasons` and
`stacked_ecryptfs_writes_only_inside_root`, and on real directories that
stand in for the mount and the lower tree (with a fake `LowerFs` where a
case cannot be built without root) `lower_walk_finds_each_level`,
`lower_walk_clone_has_other_inodes`, `lower_walk_non_directory_match`,
`lower_walk_symlink_component_refused`,
`lower_walk_path_must_reach_the_root`, `lower_walk_wrong_level_is_refused`,
`lower_walk_level_on_another_device_refuses` (the review's clone with the
real lower directory bound inside it), `lower_mark_on_another_device_refuses`,
`lower_mark_proves_and_cleans`, `lower_mark_static_entry_is_still_there`,
`lower_budget_is_total_across_levels`, `lower_budget_boundaries` and
`lower_non_utf8_names`. ADR-049's existing stacked tests keep their rows;
the reasons of the FUSE, network and stacking rows are D1's now.

The floor guest's `stacked` step gets an eighth case, `ovl-mirror`: an
overlay with its upper directory on the image without fast commits, and
then a read-only overlay of that upper directory and an empty one
mounted over the upper directory's path (two lower layers, since an
overlay without an upper layer needs two; `index=off`, since its first
lower is in use as an upper). The mark shows through it with the same
inode number, and its type, `overlay`, is `nodev`: `CannotTell`, the only
real-kernel refusal of D1 (no other `nodev` mirror can be made in the
guest without FUSE tools). The other seven cases are unchanged: their
backing types are ext4 (ADR-049 D2) and tmpfs (D1's memory list).
`floor.yml` looks for `8 of 8 verdicts as expected`.

What the tests cannot prove: a real ecryptfs mount (root, a keyring
token, no user namespace). The walk, the mark, the scan and the unlink
run on real directories; what is read, not run, is ecryptfs reporting
lower inode numbers for directories and files and its lower `readdir`
showing a new entry (Context). If either reading were wrong, every
ecryptfs root would refuse as no level or as a mark that did not appear:
a wrong reading costs availability, not safety. No rootless real-overlay
host test: `boneli-sys` has no mount helper with an upper layer, and
`unsafe` stays there.

Thirty-nine hand-applied mutants, each failing the named test (all 39
killed, none by a build failure). D1: `nodev` read as listed, the
`fuseblk` exception dropped, a dotted type stripped to its base
(`backing_type_rule_by_filesystems_list`); an unreadable
`/proc/filesystems` passing (`filesystems_list_malformed_refuses`);
hugetlbfs added to or rootfs dropped from the memory list
(`backing_type_memory_list`); ext4 judged by `/proc/filesystems` instead
of ADR-049 D2 (`ext_types_never_read_filesystems`). D2: the shallowest
covering mount instead of the deepest, a string prefix instead of a
component prefix, disagreeing lines taken as one, no line passing without
a type, the resolved path not used
(`backing_without_mountinfo_line_uses_covering_mount`). D3: the inode
comparison dropped, compared with itself
(`stacked_overlay_mirror_renumbering_inodes_refuses`); any node of the
mark's name taken as the file (`mark_reports_both_inodes`). D4: the walk
skipped so the mark is looked for in the source, a level matched by the
previous level's number, the mark made in the root's parent, the lower
directory listed before the mark is made (`lower_walk_finds_each_level`);
a non-directory accepted as a level (`lower_walk_non_directory_match`);
the last-prefix check dropped (`lower_walk_path_must_reach_the_root`);
another mount accepted as a component
(`lower_walk_symlink_component_refused`); the subtree's mount root dropped
from the components (`stacked_ecryptfs_bind_of_subtree_walks_mount_root`);
the mark made in the mount point
(`stacked_ecryptfs_writes_only_inside_root`); the post-unlink check
dropped (`lower_mark_static_entry_is_still_there`); a missing mark taken
as proved by the walk (`lower_walk_clone_has_other_inodes`) or as a pass
by the check (`stacked_ecryptfs_clone_with_same_id_refuses`); the budget
+1 and -1 (`lower_budget_boundaries`), reset per level
(`lower_budget_is_total_across_levels`); the mark not removed when the
scan fails (`lower_mark_proves_and_cleans`); the proof skipped after the
first check, and a probe added at `create`
(`stacked_ecryptfs_create_marks_without_probe`); D4 step 4: the level
device check dropped (`lower_walk_level_on_another_device_refuses`), the
lower file device check dropped (`lower_mark_on_another_device_refuses`),
the source's device taken from the ecryptfs mount instead
(`stacked_ecryptfs_proved_passes`); D2's identity check of the resolved
path dropped, compared by device only, by inode only
(`backing_without_mountinfo_line_uses_covering_mount`).

### D7. Known limits

- `FS_REQUIRES_DEV` is the driver's own declaration: an out-of-tree
  driver that declares it while serving files from elsewhere passes. aufs
  and shiftfs declare neither and refuse.
- The rule is about mounts an operator or a tool makes. A root-privileged
  adversary on the host who builds an image on the fly is outside it.
- Honest setups that now refuse (the override, reported): an overlay
  upper or an ecryptfs lower on ZFS (out of tree; its behaviour cannot be
  read in the pinned trees, and overlay on ZFS needs a recent release),
  UBIFS or JFFS2 (raw flash; a host that runs this runner has cgroup v2,
  Landlock, user namespaces and gigabytes of memory, which such a board
  does not), NFS, CIFS, 9p, virtiofs, Ceph and FUSE (refused before as
  well), an ecryptfs whose lower directory the runner cannot list, and
  one with another mount (such as a btrfs subvolume) inside the root's
  lower path, and an upper directory or ecryptfs source given through
  `/proc/<pid>/root` into another mount namespace on a device without a
  line here (D2's identity check).
- A plain root given through `/proc/<pid>/root` on a device without a
  line here still passes by ADR-049 D2 step 2, as before; D2 above is
  about backing directories only.
- An overlay that reports another inode number for a fresh upper file (an
  xino overflow on a 64-bit-inode upper was not measured) refuses.
- The first stacked bullet of ADR-049 D6 stays: a root directly on an
  out-of-tree stacking type passes on its own type (D2 step 2).
- A `stack-mark-<pid>-<n>` left by a killed runner whose pid and counter
  come round again makes `create_new` fail with `EEXIST`: refused, and the
  operator removes the file (as for the overlay mark).
- ecryptfs is still tested on fixtures and stand-in directories only.

## Consequences

- An overlay upper or ecryptfs lower on a type the kernel does not store
  on a device of its own, or that `/proc/filesystems` does not list,
  refuses where it passed before; the error names the type, the reason and
  the override.
- A backing directory on a btrfs subvolume reads every mountinfo line,
  which must all parse.
- An ecryptfs root costs one create, one unlink and a few directory
  listings in every check; at most about 0.62 s in the degenerate case.
- ADR-049 D6's entries on unlisted mirror types and on cloned file system
  ids each get one sentence pointing here (the ADR README allows a
  pointer); #198's "drops both entries" is that.

## Alternatives considered

- **Keep the deny-list and add the inode comparison.** Rejected by the
  operator at STOP 1 of #198: the comparison only catches mirrors that
  renumber inodes; a read-only overlay or a FUSE passthrough keeps them.
- **A mark in the ecryptfs mount point.** Rejected by the operator at
  STOP 1 of #198: nothing is written outside the adapter root.
- **ZFS, UBIFS or JFFS2 on the memory list or the rule.** Rejected: see
  D7, and a type joins only with its source shown.
- **Matching a FUSE type by its base name** (`fuse.sshfs` as `fuse`).
  Rejected: the base names of both FUSE types refuse anyway, and a dotted
  name of a block type (`xfs.x`) is no kernel's.
- **Relaxing the ecryptfs file system id check** now that the mark proves
  the lower directory. Rejected: it is a cheap earlier refusal with its
  own reason, out of #198's scope.

## Accept when

CI's `check` is green and the kernel-floor leg (`floor.yml`) printed
`stacked_roots_on_real_overlays: 8 of 8 verdicts as expected` on Linux
6.1, with `ovl-mirror` refused as `nodev` and the three honest overlays
passing the inode comparison.
