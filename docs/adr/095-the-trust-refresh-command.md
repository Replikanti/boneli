# ADR-095: The trust refresh command

- Status: accepted (2026-12-18: `oci-acceptance` run 50187684735 met
  Accept when on x86_64 and arm64; the fixes of the first review keep it,
  and so do those of the second, the amendment below; see Record)
- Date: 2026-12-18

#32, part 2 of 7. `boneli trust refresh` refreshes the trusted roots of
image signatures through TUF (ADR-033, ADR-041) from the configuration
file of ADR-093. It also closes two gaps the review of part 1 found in
ADR-093 D4. Amends ADR-093 D4 (the rule that keeps the directories
apart, and the path rule); ADR-093 stays unchanged as a file (README,
"Lifecycle": it is accepted and has no known limit these close).

## Context

ADR-041 D4 named the command: `boneli trust refresh [--root
sigstore|github]`, every configured root one after another, each under its
own lock, one failure not skipping the other, a non-zero exit when any
failed. ADR-041 left two aliases to it (known limits): a trust directory
that is, through a mount, a directory *below* the other root's `tuf/`, and
one set up while the other root runs its very first refresh. Only a
program that knows both directories can see either; `boneli-tuf` sees one
at a time.

The review of part 1 found:

1. **A bind mount of a directory inside another is not seen.** ADR-093 D4
   compares the resolved paths and, of what exists, the device and inode.
   `mount --bind /data/work/p-1-1 /mnt/s` with `work = "/data/work"` and
   `store.root = "/mnt/s"` passes: no path is a prefix of the other, and
   the inode of `/mnt/s` is that of `/data/work/p-1-1`, not of `/data/work`.
   The sweep then removes the store as a dead process's directory. The
   planted host test of this ADR fails on main for that reason.
2. **`check` passes a path component over 255 bytes**, which every later
   `open` refuses with `ENAMETOOLONG`, so a run fails on a file `check`
   accepted.
3. **`check` is stricter than a run on one store**: a used store whose
   root was set to 0500 later still opens, since its lock file and folders
   exist, while `check` wants to write in the root.

## Decision

### D1. The keys

```toml
[trust]
base = "/var/lib/boneli/trust"

[trust.sigstore]
initial_root = "/etc/boneli/sigstore-16.root.json"
pin = "27aea7e3...167f"

[trust.github]
initial_root = "/etc/boneli/github-3.root.json"
pin = "98cba97b...1a8d"
```

`base` is required once `[trust]` is there; the trust directories are
`<base>/sigstore` and `<base>/github`, ADR-041 D2's sibling layout, never
chosen per root, so the two can only be made one through a link or a
mount, which D3 checks. A root table needs both keys. The pin is checked
for its form (64 lower-case hex characters) when the file loads, so a
typo is exit 2 with every other problem of the file, not a refresh
failure later; its value is never echoed. The repositories are fixed per
name (`https://tuf-repo-cdn.sigstore.dev`, `https://tuf-repo.github.com`)
and have no key: mirrors stay out (ADR-033), and a key would let the file
point a root at another repository while the pin still looks right.
`trust.base` is one more directory under ADR-093 D4's rule (D5 below), and
so are the two trust directories in it, `<base>/sigstore` and
`<base>/github`, resolved, against `work` and the stores (not against the
base or each other, where D3 rules): a root's remedy removes its `tuf/`,
which must never reach into `work` or a store, also when a symlink or a
bind mount at a trust directory leads there. A trust directory is
reported only where the base itself is not already refused with the same
directory.

### D2. The command

`--root sigstore` or `--root github` refreshes one; without it every
configured root runs, sigstore first. A root the file does not configure,
a file without `[trust]` or with no root in it is exit 2 (a configuration
error, ADR-093 D3), before any request. Each root then:

1. compares the configured directories again as loading the file does
   (D1, D5 and the amendment's A1), then runs D3's identity check;
2. reads the initial root fresh, at most 65,536 bytes (`MAX_ROOT_BYTES`
   of `boneli-tuf`; the file is read with a limit of one byte more, so a
   larger one fails before `InitialRoot::new` without reading it whole).
   It is opened with `O_NONBLOCK` (`boneli_sys::fs::open_read_nonblocking`)
   and refused unless the descriptor is a regular file, so a FIFO at that
   path fails the root at once instead of hanging a cron job;
3. calls `refresh_trusted_root` with the configuration's `KexRouter`
   (ADR-093 D7), so the refresh dials through `tls.proxy` and with the
   classical key exchange only for a listed host, and with `start_secs`
   read once per root.

A failure of one root is logged (`trust.failed` with `root`, `step`,
`error`) and does not skip the other. Standard output gets one line per
root, `<root>: updated|unchanged: root vN, timestamp vN, snapshot vN,
targets vN, trusted_root.json sha256 <hex>` or `<root>: failed at
<step>`, so a cron mail is readable without the log. The exit code is 0
when every root that ran refreshed, 1 (ADR-093's "did not hold") when any
failed. Steps of its own are `directories apart` (A1), `identity` (D3)
and `initial root` (the file or its pin); the rest are `boneli-tuf`'s (`docs/sigstore-trust.md`,
"Failures").

**Deadlines.** Without a proxy the refresh takes `boneli-tuf`'s defaults
(ADR-033: 30 s per I/O, 30 s per connection setup, 1 MiB/s). Through a
proxy the setup bound is `boneli-oci`'s `PROXIED_SETUP_TIMEOUT`, 40 s
(ADR-039 D9: the CONNECT exchange adds one more round trip and the
proxy's own dial before the handshake), with the same I/O bound and rate.

### D3. The identity check of the trust directories

Before each root, freshly each time, so a directory the first refresh
made counts for the second:

- every trust directory that exists is taken by `stat` (symlinks
  followed: what the refresh will open);
- of each one's `tuf/`, by `lstat`, its own identity and that of every
  entry beneath it, files included; symlinks are not followed, since the
  refresh writes through none (ADR-033 item 6), and what is no directory
  is not walked;
- of each one's `lock`, its identity by `lstat`; a `lock` that is a
  symlink is refused, since the refresh opens it with symlinks followed
  and creates the file where a dangling one leads, and never makes one;
- refused when two directories have one identity (`(st_dev, st_ino)`),
  when one's identity is in the other's `tuf/` set, when the two `tuf/`
  sets share an identity (one `tuf/` for both roots, or one below the
  other, through a bind mount; a file of both, through a hard link), and
  when the two locks are one file or one root's lock is in the other's
  `tuf/` set.

Both trust directories are checked, not only the configured ones: an
unconfigured root's directory may hold state from an earlier
configuration, and its `tuf/` is still what that root's remedy removes.
A directory that cannot be read fails the check, never passes it.

**1,024 entries at most in a `tuf/`.** A `tuf/` holds 4 files
(`root.json`, `timestamp.json`, `snapshot.json`, `pin`) and after a crash
at most one `.tmp-<name>` per file (ADR-033), so 8; 1,024 is 128 times
that and keeps the walk short when a trust directory is pointed at a
large tree by mistake. More is no TUF state and fails the check.

This closes ADR-041's known limit on aliases: (1) a bind mount of a
directory below the other's `tuf/` has that directory's identity, which
the walk collects, and so does a `tuf/` bound onto or below the other's
`tuf/` (the review of this PR found that case passing before the sets
were compared with each other); (2) an alias set up during the other
root's first refresh is a directory in the other's `tuf/` as soon as that
`tuf/` exists, and the check runs before each root, so the second root is
refused. A mount made *while* a root refreshes is not seen by that root
(known limit 2).

### D4. Exit codes and logging of a refused configuration

A `--root` the file does not configure is `config.error` naming the key
that is missing (`trust.github is missing`); a `--root` value other than
the two names is a usage error (ADR-093 D2), before the file is read.

### D5. Directories apart through bind mounts (amends ADR-093 D4)

ADR-093 D4 refuses two of `work`, `store.root`, `images.root` (and now
`trust.base` and the trust directories, D1) that are the same or nested,
by resolved path and by device and inode. A bind mount of a directory
*inside* another configured one gives it a second path whose inode is not
the outer directory's, so the inode compare misses it (Context, 1). The
rule now compares each directory's **place** next to the inode compare,
which stays: one holds the other when either says so. The inode compare
is what tells two spellings of one directory on a case-folding file
system apart (`/cf/work` and `/cf/WORK`: the paths and the places keep
the case as given), and a file system of its own mounted inside another
directory (its place is its own root). The place is
the mount it lies on,
from `statx(STATX_MNT_ID)` of its deepest existing ancestor
(`boneli_sys::fs::mount_id`, `AT_SYMLINK_NOFOLLOW`), looked up in
`/proc/self/mountinfo` by that id, gives the file system's device
(field 3) and the directory's path within it: the mount's root (field 4)
joined with the part below the mount point (field 5) and the part that
does not exist yet. One place holds another when the device is the same
and the path is a prefix. A bind mount shows its source's root in field
4, so `/mnt/s` above is `(dev, /work/p-1-1)` under `(dev, /work)`.

- The device of field 3 is per superblock, unlike `st_dev`, which btrfs
  gives per subvolume: two subvolumes of one btrfs share it, and their
  mount roots (`/root`, `/home`) keep their paths apart.
- A directory whose mount has no line (the table changed between `statx`
  and the read, or a chroot whose root's mounts are outside it), whose
  mount's line does not parse, or a path below no mount point is refused:
  "`<key>` cannot be compared with the other directories". The Linux
  adapter refuses a runner in another mount namespace anyway (ADR-042 D9),
  so this costs no supported host anything.
- A line that does not parse fails only the directories on its own mount.
  An nsfs bind (`ip netns add`, a container runtime's network namespace
  file) has `net:[N]` in field 4, which is no path; refusing the whole
  table for it made every configuration on such a host unloadable (the
  review of this PR). A line whose mount id cannot be read could be any
  mount's, so it still fails every place.
- The table is read only when two or more directories are configured.
- `STATX_MNT_ID` is Linux 5.8; the floor is 6.1 (ADR-044). A kernel that
  answers without it is refused as "cannot be compared" (`ENOSYS`).

`mount_id` is a new safe function in `boneli-sys`, next to
`file_system_id` and `file_system_type`; it adds no crate and no libc
item beyond `statx`, which the crate already calls.

### D6. A path component of at most 255 bytes (amends ADR-093 D4)

A configured path with a component longer than 255 bytes (`NAME_MAX`, the
limit of every Linux file system Boneli runs on: ext4, xfs, btrfs, tmpfs)
is an error that names the key: "must not have a component of more than
255 bytes". Bytes, not characters: 128 two-byte characters are 256.

### D7. `check` is stricter on a read-only store root

`check` refuses a store root the user cannot write in, also one a run
still opens because the store's files exist already (Context, 3). That
stays: `check` may refuse what a run opens, never pass what a run refuses.
`docs/cli.md` says so and names the remedy (mode 0700 back).

## Amendment of 2026-12-18 (second review, before merge)

The second review of the PR found two ways a bind mount still let a
store's files be removed. Both are closed here; D1 to D7 stay as they
are, with the additions below.

### A1. Each root's `tuf/` and `lock` are apart too (adds to D1 and D3)

D1 keeps the trust directories apart from `work` and the stores, but not
what lies in them. A bind of a store, a part of one (`<store>/evidence`)
or `work` onto `<base>/sigstore/tuf`, or of a store's file onto
`<base>/<root>/lock`, passed: the trust directory itself was apart. The
refresh then removed `.tmp-` files from that directory, the prefix the run
store names its own temporary files with, and the remedy (remove `tuf/`)
removed the store. A store or `work` that has no lock yet passed the same
way.

- `trust.base/<root>/tuf` and `trust.base/<root>/lock` of both roots are
  keys of the rule of D5, with the trust directories: compared with
  `work`, `store.root` and `images.root` by identity and by place, never
  with each other (D3 does that). A problem the trust directory or
  `trust.base` already has with a directory is not said again of what
  lies in it.
- The refresh runs that rule again before each root (step `directories
  apart`), on the configuration it loaded, so a mount made after the load
  and before the root is seen; D3 follows.
- D3's walk of a `tuf/` refuses an entry on another mount than `tuf/`
  itself ("a mount inside tuf/, which removing tuf/ would cross"): the
  refresh makes no mount there, and the remedy would cross it. A `tuf/`
  that is a file system of its own passes.

### A2. The sweep of `work` does not cross mounts (adds to ADR-093 D5)

D5 refuses a store configured inside `work`, but a store mounted at a name
the sweep takes for a process directory (`mount --bind <store>
<work>/p-999999-1`) is no configured directory: the sweep took the
store's free `lock` for a dead process's, and removed the store. The
Alternatives section below cited exactly this as the reason for D5.

- The sweep compares each process directory's mount (`statx`
  `STATX_MNT_ID`, `AT_SYMLINK_NOFOLLOW`) with the mount of `work` before
  it opens anything in it; one on another mount is kept and logged as
  `work.stale_kept` with the cause "another mount is there, and the sweep
  does not cross mounts".
- The removal asks the same of every directory it enters, the top
  included, through `boneli_private_dir::remove_tree_where`, which calls a
  check of the caller's before it lists a directory; a directory on
  another mount than `work` ends the removal, which is kept and logged as
  before (`work.stale_kept`, cause `remove it: <path>: another mount is
  there, ...`). What was removed before it stays removed: the directory
  is a dead process's own. The same holds when a process removes its own
  directory at its end.
- A mount id, not `st_dev`: a bind mount of a directory of the same file
  system has the same `st_dev`, which is the case the review showed.

`remove_tree` is unchanged for its other callers (the stores, the sealed
layers), which remove trees only they make.

## Consequences

- An operator refreshes both roots with one cron line and reads the
  outcome from one line per root and the exit code.
- `docs/sigstore-trust.md` points at the command instead of the library
  call.
- Every configuration with two or more directories reads the mount table
  once per load; a host without `/proc/self/mountinfo` cannot load one.
- The weekly `oci-acceptance` runs the command against both real
  repositories next to `boneli-tuf`'s own refreshes, with the same
  requests (9 to Sigstore, 15 to GitHub with its root v9 current, one
  more per later root).

### Known limits

1. **File systems that show another's files under a device of their own
   are not seen through.** An overlay's merged view of its upper
   directory, FUSE passthrough and two NFS mounts of one export have
   different devices in mountinfo, so a directory given through one view
   and another through the other count as apart. Telling them apart needs
   each file system's own notion of its backing store (ADR-049, ADR-067
   did it for the sandbox root's upper directory only). An operator who
   configures directories through two views of one tree is outside the
   rule; `docs/cli.md` says so.
2. **A mount made while a root refreshes is not seen by that root.** The
   check runs before each refresh, not during it. Such a mount costs
   availability, never trust: each refresh verifies its own chain from
   its own pin (ADR-041).

## Alternatives considered

- **State the bind-mount gap as a known limit of ADR-093 instead of
  closing it.** The sweep would then remove a store someone mounted into
  `work`; the mountinfo compare costs one read per load. It covers a store
  *configured* inside `work`; one only *mounted* there is A2's.
- **Make every `remove_tree` stop at a mount in this PR.** Not done here,
  and the gap is open: the image store's sweep of a dead owner's `.tmp-`
  trees (`boneli-oci`, `remove_all`, which renames such a tree and removes
  it through `remove_tree`) also removes what a dead process left, and a
  mount below such a tree is crossed. It is on main before this PR and
  needs a mount made by root inside the image store's private root. The same mount check is carried
  to part 6 of #32 (the image policy), where `remove_all` takes
  `remove_tree_where`; the third review of this PR found it. ADR-110 D7
  closes it. The other
  callers (the run store, the sealed layers) remove trees they make
  themselves.
- **Compare by `st_dev` and the path below the mount point.** `st_dev`
  differs per btrfs subvolume and a bind mount's source path is not in
  the stat at all; field 3 and field 4 of mountinfo carry both.
- **A `repository` key per root.** Refused in D1: it would let a file
  point a pinned root at another repository.
- **Check only the configured roots' directories.** An unconfigured
  root's old directory is still removed by that root's remedy; the cost of
  checking it is one `stat`.

## Accept when

Met on 2026-12-18 (`oci-acceptance` run 50187684735, both architectures):

- `bind_mount_alias_is_refused` and
  `a_bind_mount_inside_another_directory_is_refused` pass under
  `unshare -Urm` in `oci-acceptance` on x86_64 and arm64, and
  `trust_refresh_live` refreshes both real roots there (`updated`, then
  `unchanged`).

## Record

- 2026-12-18, dev host (x86_64, Linux 7.3), `trust_refresh_live` by hand:
  sigstore `updated` root v16, timestamp v864, snapshot v166, targets v14;
  github `updated` root v10, timestamp v1046, snapshot v85, targets v11;
  7.2 s with 5 + 12 dials; the second run `unchanged` for both, 3.4 s with
  4 + 4 dials.
- 2026-12-18, the first review of the PR (run 1 of 3) found four holes,
  each closed in the same PR before acceptance stood: a mountinfo line
  that is no path refused the whole table (D5), the inode compare had been
  dropped so case-folding spellings passed (D5), the two `tuf/` and locks
  were not compared with each other (D3), and the trust directories
  themselves were outside the rule (D1). QA added a FIFO initial root (D2).
  The host tests named above gained a row or a test for each, which ran in
  `oci-acceptance` again before merge.
- 2026-12-18, the second review (run 2 of 3) found two more, closed by the
  amendment (A1, A2): a root's `tuf/` bound onto a store, a part of one or
  `work` passed and its `.tmp-` sweep and remedy reached the store, and a
  store bound at a process directory's name inside `work` was emptied by
  the start's sweep. New host tests
  `trust_state_bound_onto_another_directory_is_refused`,
  `a_mount_in_work_is_not_swept` and `a_mount_inside_tuf_is_refused` fail
  on the head before the fix and pass after it; they run in
  `oci-acceptance` with the others.
- 2026-12-18, the third review (run 3 of 3) found no code defect. It
  showed that the Alternatives line on the other `remove_tree` callers
  was false for the image store's `.tmp-` sweep; the line now says the
  gap is open and carried to part 6 of #32. A host test row pins the
  check of a removal's top against `work`'s mount (a mount onto a live
  process's own directory survives its end).
