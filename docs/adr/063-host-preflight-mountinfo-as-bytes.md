# ADR-063: The host preflight reads mountinfo as bytes

- Status: accepted (2026-12-08, with #210)
- Date: 2026-12-08
- Numbered 063 when the PR opened: 062 is held by the open PR #230.

Implements #210. Amends the read form of ADR-049 D2 step 2 and D7 step 5
(the fast commit check reads the root's and the backing directory's
mountinfo lines) and of ADR-042 D9's mount at `/` (the runner's and
init's mountinfo, compared for the module and binfmt checks): the
mountinfo is read and parsed as bytes. ADR-049 D7 step 5's network list
names OrangeFS by the type the kernel registers, `pvfs2`. Both ADRs are
accepted, so they change only by one pointer sentence on ADR-049 D6's
known limit of unlisted mirror types (`docs/adr/README.md`); ADR-059
amends ADR-056 the same way.

## Context

The preflight of `boneli-sandbox-linux` read `/proc/self/mountinfo` and
`/proc/1/mountinfo` with `fs::read_to_string` at three places: the fast
commit check (`fast_commits`, ADR-049) and the host mount namespace check
(`outside_host_mounts`, ADR-042 D9) for both files. A mount point is any
byte string the mounter chose, and the kernel prints bytes above 0x7f
raw. One mount point that is not UTF-8, anywhere on the host, made the
read fail:

- the fast commit check refused the adapter root as "cannot be told",
  at `new` and at every `create`;
- the module autoload and binfmt checks refused with "the runner's
  mountinfo cannot be read" (not the host's mount namespace) under
  `not_the_hosts`.

So no pod could start on such a host without overrides, and the fast
commit override would have switched that check off for a reason that
says nothing about the root. Any local user can make such a mount point
through the setuid `fusermount3` (#207; `fusermount3` is setuid root on
the dev host, permissions checked; a FUSE mount by an unprivileged user
was not run).

What the kernel prints, measured on Linux 7.3.6 under `unshare -Urm`: a
tmpfs at a name holding the bytes `ff 80 20 5c 23 09 0a` shows in
`/proc/self/mountinfo` with `ff 80` raw, `#` raw, and blank, backslash,
tab and newline as `\040 \134 \011 \012`. `mount(8)` accepted the name.
The host test `root_check_ignores_a_non_utf8_mount_point` repeats the
round trip on every kernel it runs on (D5).

Second: ADR-049 D7 step 5 lists `orangefs` among the network file
systems. The kernel registers OrangeFS as `pvfs2`: `fs/orangefs/
orangefs-mod.c`, `static struct file_system_type orangefs_fs_type` with
`.name = "pvfs2"`, line 61 on tag v4.6 (the release that added OrangeFS)
and line 48 on tag v6.1 and on master (checked 2026-12-03 and again
2026-12-08). The file has no `MODULE_ALIAS_FS`, and the dev host's
Fedora module (`orangefs.ko.xz`, 7.3.6) carries the string `pvfs2`. No
kernel registers `orangefs`, so an upper or lower directory on OrangeFS
passed on its own type.

The other production mountinfo readers of the workspace already read
bytes (`boneli-sys`'s cgroup parser and nsdelegate check,
`boneli-data-postgres`, ADR-059 D3) or read the pod's own mount
namespace, whose mount points are the adapter's fixed paths and names of
an ASCII grammar (`boneli-shim`). Two test helpers of `boneli-sys`
(`tests/boneli_sys_tests/mounts.rs` and `support/probe.rs`) still read
the host's file with `read_to_string`; they run only in host tests and
would fail, not pass, on a host with a mount point that is not UTF-8.

## Decision

### D1. Bytes everywhere

Every mountinfo read in `boneli-sandbox-linux` is `fs::read`: the
preflight's three (`read_mountinfo`), and the host tests' and the
isolation probe's. Lines end at `\n` only; unlike `str::lines` a `\r`
before it stays a byte of the last field (the kernel never prints one
unescaped as a line end). Fields are split at single blanks; the
separator is the first field `-` from the fourth field on, as before.

### D2. What must parse: the looked-up devices, and nothing else

The fast commit check parses strictly the lines of the devices it looks
up, the root's and the backing directory's: every field up to the super
options, and every `\` an escape of three octal digits of a byte from 1
to 255. A line of such a device that is cut short or holds another `\`
cannot be told, under the unchanged rules of ADR-049 D2. Every other line
is matched by its third field (the device) only, so neither its bytes
nor its shape can refuse. This was already the rule for ASCII lines; it
is now stated, and it holds for any byte.

The mount namespace check keeps its rule: of the lines with five fields,
the last whose mount point is `/` gives the mount ID and the root field,
compared byte for byte with init's.

Why not a lossy decode or skipping: `String::from_utf8_lossy` maps
different byte paths to one U+FFFD string, so the prefix match that finds
the mount holding a stacked root and the `upperdir=` path of ADR-049 D7
would compare or stat the wrong paths. Skipping the lines that do not
decode turns a root whose device has only such lines into "no line",
which passes (ADR-049 D2 step 2): fail open.

### D3. Type and options as bytes

The type is decoded like the other fields, because a FUSE subtype is the
mounter's string and may hold escaped bytes (as in ADR-059 D3). The super
options stay as printed and are split at `,` and `=` on bytes before
decoding (ADR-049 D7 step 3, unchanged). `fuse.` followed by any bytes is
FUSE. Refusal texts show a type or a mount root with `escape_ascii`, so
an ASCII type prints as before and a byte above 0x7f stays visible as
`\xff`; decoded paths are still shown by `Path::display`.

### D4. `pvfs2`, not `orangefs`

The network list of ADR-049 D7 step 5 names `pvfs2` instead of
`orangefs`, with the citation in the code. An upper or lower directory
on OrangeFS now cannot be told, like one on NFS.

### D5. Tests

Unit tests in `src/preflight/tests.rs`: `mountinfo_lines_decode` (raw
bytes in every field of the asked device, a kept `\r`, non-UTF-8, cut and
malformed lines of other devices ignored), `octal_unescape_round_trips_every_byte`
(every raw byte 1 to 255 outside the escape set),
`mountinfo_type_of_device`, `overlay_upperdir_option`, `root_mount_forms`,
`fast_commit_ignores_non_utf8_lines_elsewhere`,
`fast_commit_judges_a_root_at_a_non_utf8_mount_point`,
`stacked_root_at_a_non_utf8_mount_point`, three rows of
`fast_commit_cannot_tell_refuses`, two `pvfs2` rows of
`stacked_cannot_tell_refuses`, `network_types_are_the_kernels`,
`preflight_non_utf8_mount_point_needs_no_override` and
`preflight_host_mount_namespace`. Host test
`root_check_ignores_a_non_utf8_mount_point`: under `unshare -Urm` it
mounts a tmpfs at a name with the bytes of Context, reads the kernel's
own line back through the parser, and requires the root's verdict to be
the one before the mount; it runs on the dev host, both CI `sandbox`
legs and the 6.1 floor.

No number is introduced or changed.

## Consequences

- A host with mount points that are not UTF-8 passes the preflight as
  one without them; no override is needed for them.
- An adapter root on a mount point that is not UTF-8 is judged by its
  file system like any other.
- An overlay or ecryptfs root whose upper or lower directory is on
  OrangeFS now refuses as "cannot be told", where it passed; the error
  names the override.
- `fuseblk.<subtype>` is still not matched as FUSE here; it is a gap of
  the type list, which #198 covers with the other mirror types.

## Alternatives considered

- **One shared mountinfo parser in `boneli_sys`** for `boneli-sys`,
  `boneli-sandbox-linux`, `boneli-shim` and `boneli-data-postgres`.
  Rejected (operator decision 1 at STOP 1 of #210): the four differ in
  policy on purpose. `boneli-sys` skips malformed lines and keeps unknown
  escapes, `boneli-data-postgres` refuses any malformed line (ADR-059 D3),
  this preflight judges only the looked-up devices and must not refuse
  for other lines, and the shim refuses any malformed line. Only the
  tokenizer and the unescape, about 60 lines, would be shared, at the cost
  of a second PR and a decision on `boneli-sys`'s lenient policy. The
  price is four places to change if the kernel's format changes.
- **Lossy decoding** and **skipping undecodable lines**: see D2.
- **No ADR**, the fix in code only. Rejected (operator decision 2 at
  STOP 1 of #210): ADR-049 is accepted and names `orangefs` in D7 step
  5, which would then stay wrong until #198.
