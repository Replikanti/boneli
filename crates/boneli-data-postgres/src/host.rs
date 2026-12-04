//! What the runner's host must show before a registered dump crosses it
//! (ADR-056, D2 and D8; ADR-059, D3 to D5), read from the runner's
//! `/proc/self/mountinfo` as bytes: every procfs mount hides other users'
//! processes (`hidepid`), because the dump crosses the host as exec
//! arguments; a mount covers the dump's path, so the check has something
//! to judge; and no mount on the way to the dump is a network, FUSE or
//! cluster file system, because a lookup or read there can wait on a
//! server or a daemon without end, nor is the one the dump sits on a
//! stacking file system, which may hide one. The list is a fast path: a
//! hang on a file system it misses is bounded by the reader's deadline
//! (ADR-059, D1). std only.

use std::path::Path;

/// One line of `mountinfo` (`proc_pid_mountinfo(5)`), as far as these
/// checks read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    /// The mount point, its octal escapes decoded, as bytes: the kernel
    /// prints every other byte as it is, `0xff` included.
    pub(crate) point: Vec<u8>,
    /// The file system type, after the ` - ` separator, decoded as the
    /// point is: `proc`, `nfs4`, `fuse.sshfs`, ... (a FUSE subtype may hold
    /// any byte but NUL, `/`, blanks and `#`, which the kernel escapes).
    pub(crate) fs_type: Vec<u8>,
    /// The super block's options, the last field, as printed: where procfs
    /// shows `hidepid`.
    pub(crate) super_options: Vec<u8>,
}

/// The `mountinfo` of the runner, as bytes: a mount point is any byte
/// string the kernel accepts, and `read_to_string` would fail the whole
/// file on one that is not UTF-8 (ADR-059, D3).
pub(crate) fn read_mountinfo(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Decodes the kernel's escapes of a mountinfo field, strictly: `mangle`
/// and `seq_escape` (fs/proc_namespace.c) print a blank, a tab, a newline,
/// `\` and `#` as `\` and three octal digits and nothing else as an
/// escape, so a `\` must start exactly three octal digits of a byte from 1
/// to 255; anything else is not the kernel's output and an error.
pub(crate) fn unescape(field: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(field.len());
    let mut at = 0;
    while let Some(&b) = field.get(at) {
        if b != b'\\' {
            out.push(b);
            at += 1;
            continue;
        }
        let byte = field
            .get(at + 1..at + 4)
            .filter(|d| d.iter().all(|c| (b'0'..=b'7').contains(c)))
            .map(|d| d.iter().fold(0u32, |v, c| v * 8 + u32::from(c - b'0')))
            .and_then(|v| u8::try_from(v).ok())
            .filter(|v| *v != 0)
            .ok_or_else(|| {
                format!(
                    "\"{}\" has a `\\` that is not an octal escape of a byte from 1 to 255",
                    field.escape_ascii()
                )
            })?;
        out.push(byte);
        at += 4;
    }
    Ok(out)
}

/// Every line of `text`, or the first line that is not a mountinfo line.
/// Lines end at `\n`, and only the empty element after the final one is
/// skipped. A line's fields are split at single blanks; the separator is
/// the first field `-` at index 6 or later (six fields come before the
/// optional ones), and exactly three fields follow it, the type not
/// empty. The mount point and the type must decode ([`unescape`]).
pub(crate) fn parse_mountinfo(text: &[u8]) -> Result<Vec<Mount>, String> {
    let mut lines: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let mut mounts = Vec::with_capacity(lines.len());
    for (k, line) in lines.into_iter().enumerate() {
        let bad = |why: &str| format!("line {} of the mountinfo is malformed: {why}", k + 1);
        let fields: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
        let separator = fields
            .iter()
            .skip(6)
            .position(|f| *f == b"-")
            .map(|p| p + 6)
            .ok_or_else(|| bad("no ` - ` after six fields"))?;
        let after = &fields[separator + 1..];
        if after.len() != 3 || after[0].is_empty() {
            return Err(bad("not three fields after ` - `"));
        }
        mounts.push(Mount {
            point: unescape(fields[4]).map_err(|e| bad(&e))?,
            fs_type: unescape(after[0]).map_err(|e| bad(&e))?,
            super_options: after[2].to_vec(),
        });
    }
    Ok(mounts)
}

/// Whether a procfs `hidepid` value keeps another user's
/// `/proc/<pid>/cmdline` closed: `noaccess` (1), `invisible` (2) and
/// `ptraceable` (4) do, for every reader that may not trace the process
/// and is not in the mount's `gid=` group; `off` (0) does not. Linux
/// before 5.8 prints the number, from 5.8 the name (`proc_show_options`).
/// An unknown value does not count: the check fails closed.
fn hidepid_hides(value: &[u8]) -> bool {
    matches!(
        value,
        b"1" | b"2" | b"4" | b"noaccess" | b"invisible" | b"ptraceable"
    )
}

/// Why another local user can read a registered dump's chunks in
/// `/proc/<pid>/cmdline` of the runner's host, if they can: a procfs
/// mount without a `hidepid` that hides them, or no procfs mount at all
/// (nothing to judge). Every procfs mount counts: from Linux 5.8 each one
/// has its own options, and a bind of `/proc` shows the same super block.
pub(crate) fn argv_exposure(mounts: &[Mount]) -> Option<String> {
    let mut seen = false;
    for mount in mounts.iter().filter(|m| m.fs_type == b"proc") {
        seen = true;
        let hidepid = mount
            .super_options
            .split(|b| *b == b',')
            .filter_map(|o| o.strip_prefix(b"hidepid="))
            .next_back();
        let hidden = hidepid.is_some_and(hidepid_hides);
        if !hidden {
            let shown = match hidepid {
                Some(value) => format!("hidepid={}", value.escape_ascii()),
                None => String::from("no hidepid"),
            };
            return Some(format!(
                "the procfs mount at {} has {shown}, so every local user can read the \
                 dump's chunks in /proc/<pid>/cmdline while it is carried",
                mount.point.escape_ascii()
            ));
        }
    }
    (!seen).then(|| String::from("the runner's mountinfo lists no procfs mount"))
}

/// The file systems a registered dump may not be on (ADR-056, D2; ADR-059,
/// D5), by `statfs` `f_type` and by the type names mountinfo shows for
/// them, and whether the type stacks. Network file systems wait on a
/// server, FUSE (with fuseblk, virtiofs, sshfs, glusterfs and every
/// `fuse.<subtype>` and `fuseblk.<subtype>`) on a userspace daemon,
/// cluster and parallel file systems on a lock manager or servers over
/// the network, a hypervisor's shared folders on the host behind it: a
/// lookup through one can wait as well as a read. A stacking file system
/// reports its own type and hides its lower one, which may be any of
/// those, so the dump may not sit on one; a walk through one above the
/// dump's own file system is not refused (an overlay at `/` on ostree and
/// composefs hosts).
///
/// The first 15 come from uapi `linux/magic.h` and `linux/gfs2_ondisk.h`
/// (ADR-056, D2). The 12 added by ADR-059 D5 are the types coreutils'
/// `src/stat.c` marks remote that hold files and are not refused yet
/// (11), and OrangeFS (fs/orangefs/protocol.h), which coreutils lacks. A
/// name is listed only where its source was read: `lustre` (Lustre's
/// llite/super25.c), `beegfs` (the BeeGFS client's common/Common.h, its
/// magic in filesystem/FhgfsOpsSuper.h), `pvfs2` (fs/orangefs/
/// orangefs-mod.c), `aufs` (aufs' include/uapi/linux/aufs_type.h) and
/// `vboxsf` (fs/vboxsf/super.c); the others are refused by magic only.
pub(crate) const REFUSED: [(u64, &[&str], &str, bool); 27] = [
    (0x6969, &["nfs", "nfs4"], "NFS", false),
    (0x517b, &["smbfs"], "SMB", false),
    (0xff53_4d42, &["cifs"], "CIFS", false),
    (0xfe53_4d42, &["smb3"], "SMB2/3", false),
    (0x564c, &["ncpfs"], "NCP", false),
    (0x6573_5546, &["fuse", "fuseblk", "virtiofs"], "FUSE", false),
    (0x0102_1997, &["9p"], "9p", false),
    (0x00c3_6400, &["ceph"], "Ceph", false),
    (0x5346_414f, &["afs"], "AFS", false),
    (0x6b41_4653, &[], "kAFS", false),
    (0x7375_7245, &["coda"], "Coda", false),
    (0x7461_636f, &["ocfs2"], "OCFS2", false),
    (0x0116_1970, &["gfs2", "gfs2meta"], "GFS2", false),
    (
        0x794c_7630,
        &["overlay"],
        "overlayfs, a stacking file system",
        true,
    ),
    (
        0xf15f,
        &["ecryptfs"],
        "eCryptfs, a stacking file system",
        true,
    ),
    (0x6163_6673, &[], "ACFS", false),
    (0x6175_6673, &["aufs"], "aufs, a stacking file system", true),
    (0x1983_0326, &["beegfs"], "BeeGFS", false),
    (0x4750_4653, &[], "GPFS", false),
    (0x0131_11a8, &[], "IBRIX", false),
    (0x0bd0_0bd0, &["lustre"], "Lustre", false),
    (0xaad7_aaea, &[], "PanFS", false),
    (0x7c7c_6673, &[], "Parallels shared folders (prl_fs)", false),
    (0xbeef_dead, &[], "StorNext", false),
    (
        0x786f_4256,
        &["vboxsf"],
        "VirtualBox shared folders (vboxsf)",
        false,
    ),
    (0xbacb_acbc, &[], "VMware shared folders (vmhgfs)", false),
    (0x2003_0528, &["pvfs2"], "OrangeFS", false),
];

/// Which refused file system the `f_type` `magic` is, if any.
pub(crate) fn refused_magic(magic: u64) -> Option<&'static str> {
    REFUSED
        .iter()
        .find(|(m, _, _, _)| *m == magic)
        .map(|(_, _, what, _)| *what)
}

/// Which refused file system the mountinfo type `name` is, if any, and
/// whether it stacks. `fuse` and `fuseblk` both have `FS_HAS_SUBTYPE`
/// (fs/fuse/inode.c), so mountinfo shows either with a `.<subtype>`.
fn refused_name(name: &[u8]) -> Option<(&'static str, bool)> {
    if name.starts_with(b"fuse.") || name.starts_with(b"fuseblk.") {
        return Some(("FUSE", false));
    }
    REFUSED
        .iter()
        .find(|(_, names, _, _)| names.iter().any(|n| n.as_bytes() == name))
        .map(|(_, _, what, stacks)| (*what, *stacks))
}

/// Whether `point` is `path` or a directory above it, on whole
/// components.
fn covers(point: &[u8], path: &[u8]) -> bool {
    if point == b"/" {
        return path.starts_with(b"/");
    }
    path.strip_prefix(point)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

/// A refused mount on the way to `path`, before anything on the way is
/// touched: no mount covering `path` at all (ADR-059, D3: with nothing to
/// judge the check fails closed); a network, FUSE or cluster mount at
/// `path` or anywhere above it, because a lookup through a hung one waits
/// too; a stacking mount only where the dump itself is, the deepest point
/// covering `path` (every mount listed at that point, so an overmount
/// refuses if any of them stacks). The type read from the opened file
/// decides in the end ([`refused_magic`]); this keeps the walk off a mount
/// that can hang and names a stacking one before the open.
pub(crate) fn refused_on_the_way(mounts: &[Mount], path: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let path = path.as_os_str().as_bytes();
    let covering: Vec<&Mount> = mounts.iter().filter(|m| covers(&m.point, path)).collect();
    let Some(deepest) = covering.iter().map(|m| m.point.len()).max() else {
        return Some(String::from(
            "no mount in the runner's mountinfo covers the path, so the mount check cannot \
             judge it (ADR-059, D3)",
        ));
    };
    covering.iter().find_map(|m| {
        let (what, stacks) = refused_name(&m.fs_type)?;
        (!stacks || m.point.len() == deepest).then(|| {
            format!(
                "the mount at {} is {what} ({}), and a dump must be on a local file system",
                m.point.escape_ascii(),
                m.fs_type.escape_ascii()
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mountinfo line with this mount point, type and super options.
    fn line(point: &str, fs_type: &str, options: &str) -> String {
        format!("36 25 0:21 / {point} rw,nosuid shared:1 - {fs_type} {fs_type} {options}\n")
    }

    fn mounts(lines: &[(&str, &str, &str)]) -> Vec<Mount> {
        let text: String = lines.iter().map(|(p, t, o)| line(p, t, o)).collect();
        parse_mountinfo(text.as_bytes()).expect("parses")
    }

    /// The line format (ADR-059, D3): fields at single blanks, the
    /// separator `-` at index 6 or later, exactly three fields after it;
    /// only the empty element after the final `\n` is skipped, so an empty
    /// line in the middle, a lone `\n` and a `-` among the first six
    /// fields are malformed.
    #[test]
    fn mountinfo_lines_parse() {
        let text = b"56 48 0:27 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw,hidepid=invisible\n\
                    60 1 8:1 / /srv/a\\040b rw master:2 shared:3 - ext4 /dev/sda1 rw\n\
                    61 1 0:50 / /mnt/x rw - fuse.sshfs host:/ rw,user_id=1000\n";
        let got = parse_mountinfo(text).expect("parses");
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].point, b"/proc");
        assert_eq!(got[0].fs_type, b"proc");
        assert_eq!(got[0].super_options, b"rw,hidepid=invisible");
        assert_eq!(got[1].point, b"/srv/a b");
        assert_eq!(got[2].fs_type, b"fuse.sshfs");
        // Without the final newline the last line still counts.
        let cut = &text[..text.len() - 1];
        assert_eq!(parse_mountinfo(cut).expect("parses"), got);
        // A `-` in the optional fields' place is the separator; one among
        // the first six is not.
        let dash_root = parse_mountinfo(b"1 0 8:1 - /x rw - ext4 /dev/sda1 rw\n").expect("parses");
        assert_eq!(
            dash_root[0].point, b"/x",
            "a `-` at index 3 is no separator"
        );
        assert_eq!(dash_root[0].fs_type, b"ext4");
        for bad in [
            &b"56 48 0:27 / /proc rw proc proc rw\n"[..],
            b"56 48 0:27 / /proc - proc proc rw\n",
            b"56 48 0:27 / /proc rw - proc proc\n",
            b"56 48 0:27 / /proc rw - proc proc rw x\n",
            b"56 48 0:27 / /proc rw -  proc rw\n",
            b"56 48 0:27 / /proc rw - proc proc rw\n\n1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
            b"\n",
            b"56 48 0:27 / /proc rw - proc proc rw\n\n",
        ] {
            let e = parse_mountinfo(bad).expect_err("malformed");
            assert!(e.contains("of the mountinfo is malformed"), "{e}");
        }
        assert_eq!(parse_mountinfo(b"").expect("empty"), []);
    }

    /// Only the kernel's own escapes decode (ADR-059, D3): `\` and three
    /// octal digits of a byte from 1 to 255. A `\` before anything else, a
    /// cut escape, NUL and a value above 255 are errors, in a mount point
    /// and in a type alike.
    #[test]
    fn mountinfo_escapes_are_strict() {
        assert_eq!(
            unescape(b"a\\134b\\011c\\012d\\040e\\043f").expect("decodes"),
            b"a\\b\tc\nd e#f"
        );
        for bad in [
            &b"\\9xy"[..],
            b"a\\000b",
            b"a\\400b",
            b"a\\04",
            b"a\\",
            b"\\x41",
            b"\\08",
        ] {
            let e = unescape(bad).expect_err("not an escape");
            assert!(e.contains("not an octal escape"), "{e}");
        }
        for bad in [
            line("/srv/a\\9xy", "ext4", "rw"),
            line("/srv/a\\", "ext4", "rw"),
            line("/srv/a", "fuse.x\\000", "rw"),
        ] {
            assert!(parse_mountinfo(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// Every byte from 1 to 255 in a mount point, escaped as the kernel's
    /// `seq_path_root` escapes a mount point (blank, tab, newline and `\`)
    /// and printed raw otherwise, parses back to the same bytes.
    #[test]
    fn mount_point_escape_round_trip() {
        for byte in 1..=255u8 {
            let point = [b'/', b'm', byte, b'z'];
            let mut printed = Vec::new();
            for &b in &point {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\\') {
                    printed.extend_from_slice(format!("\\{b:03o}").as_bytes());
                } else {
                    printed.push(b);
                }
            }
            let mut text = b"36 25 0:21 / ".to_vec();
            text.extend_from_slice(&printed);
            text.extend_from_slice(b" rw shared:1 - ext4 /dev/sda1 rw\n");
            let got = parse_mountinfo(&text).unwrap_or_else(|e| panic!("{byte:#x}: {e}"));
            assert_eq!(got.len(), 1, "{byte:#x}");
            assert_eq!(got[0].point, point, "{byte:#x}");
        }
    }

    /// Raw bytes that are not UTF-8 (ADR-059, D3): a `0xff` in a mount
    /// point, in a FUSE subtype and in the source parse, and the point and
    /// type keep it.
    #[test]
    fn non_utf8_mount_points_parse() {
        let text = b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
                     70 1 0:60 / /srv/\xffdumps rw shared:4 - fuse.\xff src\xff rw,user_id=0\n\
                     71 1 0:61 / /mnt/a\\040\xff rw - nfs4 srv:/\xff rw\n";
        let got = parse_mountinfo(text).expect("parses");
        assert_eq!(got.len(), 3);
        assert_eq!(got[1].point, b"/srv/\xffdumps");
        assert_eq!(got[1].fs_type, b"fuse.\xff");
        assert_eq!(got[2].point, b"/mnt/a \xff");
        let got =
            refused_on_the_way(&got, bytes_path(b"/srv/\xffdumps/shop.tar")).expect("refused");
        assert!(got.contains("is FUSE (fuse.\\xff)"), "{got}");
    }

    /// A path of any bytes.
    fn bytes_path(bytes: &[u8]) -> &Path {
        use std::os::unix::ffi::OsStrExt;
        Path::new(std::ffi::OsStr::from_bytes(bytes))
    }

    /// Which `hidepid` values count (ADR-056, D8): noaccess, invisible and
    /// ptraceable, by name (5.8 and newer) or number (before); off, none,
    /// an unknown value, one with a byte that is not UTF-8 and no procfs
    /// mount at all do not. Every procfs mount must hide; a `gid=` group
    /// is accepted.
    #[test]
    fn hidepid_values_decide_the_gate() {
        for value in ["1", "2", "4", "noaccess", "invisible", "ptraceable"] {
            let m = mounts(&[("/proc", "proc", &format!("rw,hidepid={value}"))]);
            assert_eq!(argv_exposure(&m), None, "{value}");
        }
        let m = mounts(&[("/proc", "proc", "rw,hidepid=invisible,gid=27")]);
        assert_eq!(argv_exposure(&m), None);
        for (options, shown) in [
            ("rw", "no hidepid"),
            ("rw,hidepid=0", "hidepid=0"),
            ("rw,hidepid=off", "hidepid=off"),
            ("rw,hidepid=3", "hidepid=3"),
            ("rw,hidepid=Invisible", "hidepid=Invisible"),
            ("rw,subset=pid", "no hidepid"),
        ] {
            let m = mounts(&[("/proc", "proc", options)]);
            let why = argv_exposure(&m).expect(options);
            assert!(why.contains(&format!("/proc has {shown}")), "{why}");
        }
        for raw in [&b"rw,hidepid=\xff"[..], b"rw,hidepid=invisible\xff"] {
            let mut text = b"56 48 0:27 / /proc rw - proc proc ".to_vec();
            text.extend_from_slice(raw);
            let m = parse_mountinfo(&text).expect("parses");
            let why = argv_exposure(&m).expect("does not hide");
            assert!(
                why.contains("/proc has hidepid=") && why.contains("\\xff"),
                "{why}"
            );
        }
        let m = mounts(&[
            ("/proc", "proc", "rw,hidepid=invisible"),
            ("/", "ext4", "rw"),
            ("/var/lib/x/proc", "proc", "rw"),
        ]);
        let why = argv_exposure(&m).expect("a second procfs without hidepid");
        assert!(why.contains("/var/lib/x/proc has no hidepid"), "{why}");
        let why = argv_exposure(&mounts(&[("/", "ext4", "rw,hidepid=2")])).expect("no procfs");
        assert!(why.contains("no procfs mount"), "{why}");
        assert!(argv_exposure(&[]).is_some());
    }

    /// Every refused type is found by its magic and by each of its names,
    /// `fuse.<subtype>` and `fuseblk.<subtype>` included, an empty subtype
    /// too; local file systems are not.
    #[test]
    fn refused_file_systems() {
        for (magic, names, what, stacks) in REFUSED {
            assert_eq!(refused_magic(magic), Some(what));
            assert_eq!(stacks, what.contains("stacking"), "{what}");
            for name in names {
                assert_eq!(
                    refused_name(name.as_bytes()),
                    Some((what, stacks)),
                    "{name}"
                );
            }
        }
        let distinct: std::collections::BTreeSet<u64> = REFUSED.iter().map(|r| r.0).collect();
        assert_eq!(distinct.len(), REFUSED.len());
        for (name, what, stacks) in [
            (&b"fuse.sshfs"[..], "FUSE", false),
            (b"fuse.", "FUSE", false),
            (b"fuse.\xff", "FUSE", false),
            (b"fuseblk.ntfs", "FUSE", false),
            (b"fuseblk.", "FUSE", false),
            (b"lustre", "Lustre", false),
            (b"beegfs", "BeeGFS", false),
            (b"pvfs2", "OrangeFS", false),
            (b"vboxsf", "VirtualBox shared folders (vboxsf)", false),
            (b"aufs", "aufs, a stacking file system", true),
        ] {
            assert_eq!(
                refused_name(name),
                Some((what, stacks)),
                "{}",
                name.escape_ascii()
            );
        }
        // ext4, xfs, btrfs, tmpfs, f2fs, procfs, ZFS, bcachefs.
        for magic in [
            0xef53,
            0x5846_5342,
            0x9123_683e,
            0x0102_1994,
            0xf2f5_2010,
            0x9fa0,
            0x2fc1_2fc1,
            0xca45_1a4e,
        ] {
            assert_eq!(refused_magic(magic), None, "{magic:#x}");
        }
        for name in [
            "ext4", "xfs", "btrfs", "tmpfs", "fusectl", "nfsd", "proc", "fuse_x", "fuseblkx",
            "orangefs", "zfs",
        ] {
            assert_eq!(refused_name(name.as_bytes()), None, "{name}");
        }
    }

    /// The list is exactly ADR-059 D5's 27 magics: ADR-056's 15 and the 12
    /// it adds, as literals, so dropping or changing one entry fails.
    #[test]
    fn refused_list_is_derived() {
        let got: std::collections::BTreeSet<u64> = REFUSED.iter().map(|r| r.0).collect();
        let adr_056: [u64; 15] = [
            0x6969,
            0x517B,
            0xFF53_4D42,
            0xFE53_4D42,
            0x564C,
            0x6573_5546,
            0x0102_1997,
            0x00C3_6400,
            0x5346_414F,
            0x6B41_4653,
            0x7375_7245,
            0x7461_636F,
            0x0116_1970,
            0x794C_7630,
            0xF15F,
        ];
        // coreutils' remote types not refused before (11), and OrangeFS.
        let adr_058: [u64; 12] = [
            0x6163_6673, // ACFS
            0x6175_6673, // aufs
            0x1983_0326, // BeeGFS
            0x4750_4653, // GPFS
            0x0131_11A8, // IBRIX
            0x0BD0_0BD0, // Lustre
            0xAAD7_AAEA, // PanFS
            0x7C7C_6673, // prl_fs
            0xBEEF_DEAD, // StorNext
            0x786F_4256, // vboxsf
            0xBACB_ACBC, // vmhgfs
            0x2003_0528, // OrangeFS
        ];
        let want: std::collections::BTreeSet<u64> =
            adr_056.iter().chain(adr_058.iter()).copied().collect();
        assert_eq!(want.len(), 27);
        assert_eq!(got, want);
        // aufs stacks, as overlayfs and eCryptfs do; no other new entry.
        let stacking: Vec<u64> = REFUSED.iter().filter(|r| r.3).map(|r| r.0).collect();
        assert_eq!(stacking, [0x794C_7630, 0xF15F, 0x6175_6673]);
    }

    /// A refused mount at the path or above it is found, on whole
    /// components; one beside it or below it is not. With no mount
    /// covering the path, an empty mountinfo or one that lists `/proc`
    /// only, the check cannot judge and refuses (ADR-059, D3).
    #[test]
    fn refused_mounts_on_the_way() {
        let m = mounts(&[
            ("/", "ext4", "rw"),
            ("/srv/dumps", "nfs4", "rw"),
            ("/srv/dumps2", "ext4", "rw"),
            ("/srv/a/b", "fuse.sshfs", "rw"),
            ("/srv/l", "lustre", "rw"),
        ]);
        for (path, refused) in [
            ("/srv/dumps/shop.tar", Some("NFS")),
            ("/srv/dumps", Some("NFS")),
            ("/srv/dumps2/shop.tar", None),
            ("/srv/dumpsx/shop.tar", None),
            ("/srv/a/shop.tar", None),
            ("/srv/a/b/c/shop.tar", Some("FUSE")),
            ("/srv/l/shop.tar", Some("Lustre")),
            ("/home/runner/shop.tar", None),
        ] {
            let got = refused_on_the_way(&m, Path::new(path));
            match refused {
                None => assert_eq!(got, None, "{path}"),
                Some(what) => {
                    let got = got.expect(path);
                    assert!(got.contains(what), "{path}: {got}");
                }
            }
        }
        let root = mounts(&[("/", "nfs", "rw")]);
        assert!(refused_on_the_way(&root, Path::new("/srv/x")).is_some());
        for none in [vec![], mounts(&[("/proc", "proc", "rw")])] {
            let got = refused_on_the_way(&none, Path::new("/srv/x")).expect("nothing covers");
            assert!(
                got.starts_with("no mount in the runner's mountinfo covers"),
                "{got}"
            );
        }
    }

    /// A look-alike of `/` (U+2215) or a zero-width space (U+200B) in a
    /// mount point is no component boundary: such a mount does not cover
    /// `/srv/dumps/x`, and one that does not cover the path is not judged.
    #[test]
    fn lookalike_points_do_not_cover() {
        let m = mounts(&[
            ("/", "ext4", "rw"),
            ("/srv\u{2215}dumps", "nfs4", "rw"),
            ("/srv/dumps\u{200b}", "nfs4", "rw"),
            ("/srv\u{200b}/dumps", "nfs4", "rw"),
        ]);
        assert_eq!(refused_on_the_way(&m, Path::new("/srv/dumps/x")), None);
        let got = refused_on_the_way(&m, Path::new("/srv\u{2215}dumps/x")).expect("covered");
        assert!(got.contains("is NFS"), "{got}");
    }

    /// A mount point with a newline or ESC is shown escaped in a detail,
    /// so it can neither break a log line nor drive a terminal.
    #[test]
    fn mount_points_in_details_are_escaped() {
        let text = b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
                     72 1 0:62 / /srv/a\\012b\x1b[2J rw - nfs4 srv:/ rw\n\
                     73 1 0:5 / /p\\012\x1b rw - proc proc rw\n";
        let m = parse_mountinfo(text).expect("parses");
        let got =
            refused_on_the_way(&m, bytes_path(b"/srv/a\nb\x1b[2J/shop.tar")).expect("refused");
        assert!(
            got.contains("the mount at /srv/a\\nb\\x1b[2J is NFS"),
            "{got}"
        );
        let why = argv_exposure(&m).expect("no hidepid");
        assert!(why.contains("/p\\n\\x1b has no hidepid"), "{why}");
        for text in [got, why] {
            assert!(!text.contains('\n') && !text.contains('\x1b'), "{text}");
        }
    }

    /// A stacking file system (overlayfs, eCryptfs, aufs) is judged only
    /// where the dump itself is, the deepest mount covering its path
    /// (review run 2, finding 2): an overlay at `/` (ostree, composefs)
    /// above a local `/var` passes, an overlay or eCryptfs the dump sits
    /// on is refused, and so is every mount at that deepest point when two
    /// share it. A network or FUSE mount anywhere on the way still
    /// refuses, also above a local one.
    #[test]
    fn stacking_mounts_count_only_where_the_dump_is() {
        let composefs = mounts(&[("/", "overlay", "ro"), ("/var", "xfs", "rw")]);
        for path in ["/var/lib/boneli/dumps/shop.tar", "/var"] {
            assert_eq!(
                refused_on_the_way(&composefs, Path::new(path)),
                None,
                "{path}"
            );
        }
        let got = refused_on_the_way(&composefs, Path::new("/srv/shop.tar")).expect("on /");
        assert!(got.contains("the mount at / is overlayfs"), "{got}");
        let m = mounts(&[
            ("/", "ext4", "rw"),
            ("/home/runner", "ecryptfs", "rw"),
            ("/srv", "overlay", "rw"),
            ("/srv/local", "ext4", "rw"),
            ("/srv/local/top", "overlay", "rw"),
            ("/data", "overlay", "rw"),
            ("/data", "xfs", "rw"),
            ("/au", "aufs", "rw"),
            ("/au/local", "ext4", "rw"),
        ]);
        for (path, refused) in [
            ("/home/runner/shop.tar", Some("eCryptfs")),
            ("/home/other/shop.tar", None),
            ("/srv/shop.tar", Some("overlayfs")),
            ("/srv/local/shop.tar", None),
            ("/srv/local/top/shop.tar", Some("overlayfs")),
            ("/srv/localx/shop.tar", Some("overlayfs")),
            ("/data/shop.tar", Some("overlayfs")),
            ("/au/shop.tar", Some("aufs")),
            ("/au/local/shop.tar", None),
        ] {
            let got = refused_on_the_way(&m, Path::new(path));
            match refused {
                None => assert_eq!(got, None, "{path}"),
                Some(what) => {
                    let got = got.expect(path);
                    assert!(got.contains(what), "{path}: {got}");
                }
            }
        }
        for walk in ["nfs4", "fuse.sshfs", "virtiofs", "ceph", "pvfs2"] {
            let m = mounts(&[
                ("/", "overlay", "ro"),
                ("/var", walk, "rw"),
                ("/var/lib", "xfs", "rw"),
            ]);
            let got = refused_on_the_way(&m, Path::new("/var/lib/shop.tar")).expect(walk);
            assert!(
                got.starts_with("the mount at /var is ") && got.contains(&format!("({walk})")),
                "{walk}: {got}"
            );
        }
    }

    /// `read_mountinfo` keeps the file's bytes as they are: a raw `0xff`
    /// mount point, as the kernel prints one (checked on the dev host: `od`
    /// showed byte 377 raw and the blank as `\040`), reads and parses.
    #[test]
    fn mountinfo_read_keeps_raw_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "boneli-data-postgres-mountinfo-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let file = dir.join("mountinfo");
        let text = b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
                     80 1 0:70 / /media/a\\040\xff rw nosuid - fuse.x src rw\n";
        std::fs::write(&file, text).expect("fixture");
        let read = read_mountinfo(&file).expect("reads");
        assert_eq!(read, text);
        let m = parse_mountinfo(&read).expect("parses");
        assert_eq!(m[1].point, b"/media/a \xff");
        let e = read_mountinfo(&dir.join("absent")).expect_err("missing");
        assert!(e.contains("absent"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
