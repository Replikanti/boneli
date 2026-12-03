//! What the runner's host must show before a registered dump crosses it
//! (ADR-056, D2 and D8), read from the runner's `/proc/self/mountinfo`:
//! every procfs mount hides other users' processes (`hidepid`), because
//! the dump crosses the host as exec arguments; and no mount on the way to
//! the dump is a network or FUSE file system, because a lookup or read
//! there can wait on a server or a daemon without end, nor is the one the
//! dump sits on a stacking file system, which may hide one. std only.

use std::path::Path;

/// One line of `mountinfo` (`proc_pid_mountinfo(5)`), as far as these
/// checks read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    /// The mount point, its octal escapes (`\040`, `\011`, `\012`, `\134`)
    /// decoded, as bytes.
    pub(crate) point: Vec<u8>,
    /// The file system type, after the ` - ` separator: `proc`, `nfs4`,
    /// `fuse.sshfs`, ...
    pub(crate) fs_type: String,
    /// The super block's options, the last field: where procfs shows
    /// `hidepid`.
    pub(crate) super_options: String,
}

/// Decodes the kernel's `\ooo` escapes of a mountinfo field
/// (`seq_escape` of space, tab, newline and backslash); anything else
/// passes as it is.
fn unescape(field: &str) -> Vec<u8> {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\'
            && let Some(digits) = bytes.get(at + 1..at + 4)
            && digits.iter().all(|d| (b'0'..=b'7').contains(d))
            && let Ok(byte) =
                u8::try_from(digits.iter().fold(0u32, |v, d| v * 8 + u32::from(d - b'0')))
        {
            out.push(byte);
            at += 4;
            continue;
        }
        out.push(bytes[at]);
        at += 1;
    }
    out
}

/// Every line of `text`, or the first line that is not a mountinfo line.
/// A line has at least six fields before the ` - ` separator and three
/// after it.
pub(crate) fn parse_mountinfo(text: &str) -> Result<Vec<Mount>, String> {
    let mut mounts = Vec::new();
    for (k, line) in text.lines().enumerate() {
        let bad = || format!("line {} of the mountinfo is malformed", k + 1);
        let (left, right) = line.split_once(" - ").ok_or_else(bad)?;
        let left: Vec<&str> = left.split(' ').collect();
        let right: Vec<&str> = right.split(' ').collect();
        if left.len() < 6 || right.len() != 3 || right[0].is_empty() {
            return Err(bad());
        }
        mounts.push(Mount {
            point: unescape(left[4]),
            fs_type: String::from(right[0]),
            super_options: String::from(right[2]),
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
fn hidepid_hides(value: &str) -> bool {
    matches!(
        value,
        "1" | "2" | "4" | "noaccess" | "invisible" | "ptraceable"
    )
}

/// Why another local user can read a registered dump's chunks in
/// `/proc/<pid>/cmdline` of the runner's host, if they can: a procfs
/// mount without a `hidepid` that hides them, or no procfs mount at all
/// (nothing to judge). Every procfs mount counts: from Linux 5.8 each one
/// has its own options, and a bind of `/proc` shows the same super block.
pub(crate) fn argv_exposure(mounts: &[Mount]) -> Option<String> {
    let mut seen = false;
    for mount in mounts.iter().filter(|m| m.fs_type == "proc") {
        seen = true;
        let hidepid = mount
            .super_options
            .split(',')
            .filter_map(|o| o.strip_prefix("hidepid="))
            .next_back();
        let hidden = hidepid.is_some_and(hidepid_hides);
        if !hidden {
            let shown = match hidepid {
                Some(value) => format!("hidepid={value}"),
                None => String::from("no hidepid"),
            };
            return Some(format!(
                "the procfs mount at {} has {shown}, so every local user can read the \
                 dump's chunks in /proc/<pid>/cmdline while it is carried",
                String::from_utf8_lossy(&mount.point)
            ));
        }
    }
    (!seen).then(|| String::from("the runner's mountinfo lists no procfs mount"))
}

/// The file systems a registered dump may not be on (ADR-056, D2), by
/// `statfs` `f_type` (uapi `linux/magic.h`, `linux/gfs2_ondisk.h`) and by
/// the type names mountinfo shows for them, and whether the type stacks.
/// Network file systems wait on a server, FUSE (with fuseblk, virtiofs,
/// sshfs, glusterfs and every other `fuse.<subtype>`) on a userspace
/// daemon, cluster file systems on a lock manager over the network: a
/// lookup through one can wait as well as a read. A stacking file system
/// reports its own type and hides its lower one, which may be any of
/// those, so the dump may not sit on one; a walk through one above the
/// dump's own file system is not refused (an overlay at `/` on ostree and
/// composefs hosts).
const REFUSED: [(u64, &[&str], &str, bool); 15] = [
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
];

/// Which refused file system the `f_type` `magic` is, if any.
pub(crate) fn refused_magic(magic: u64) -> Option<&'static str> {
    REFUSED
        .iter()
        .find(|(m, _, _, _)| *m == magic)
        .map(|(_, _, what, _)| *what)
}

/// Which refused file system the mountinfo type `name` is, if any, and
/// whether it stacks.
fn refused_name(name: &str) -> Option<(&'static str, bool)> {
    if name.starts_with("fuse.") {
        return Some(("FUSE", false));
    }
    REFUSED
        .iter()
        .find(|(_, names, _, _)| names.contains(&name))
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
/// touched: a network, FUSE or cluster mount at `path` or anywhere above
/// it, because a lookup through a hung one waits too; a stacking mount
/// only where the dump itself is, the deepest point covering `path`
/// (every mount listed at that point, so an overmount refuses if any of
/// them stacks). The type read from the opened file decides in the end
/// ([`refused_magic`]); this keeps the walk off a mount that can hang and
/// names a stacking one before the open.
pub(crate) fn refused_on_the_way(mounts: &[Mount], path: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let path = path.as_os_str().as_bytes();
    let covering: Vec<&Mount> = mounts.iter().filter(|m| covers(&m.point, path)).collect();
    let deepest = covering.iter().map(|m| m.point.len()).max();
    covering.iter().find_map(|m| {
        let (what, stacks) = refused_name(&m.fs_type)?;
        (!stacks || Some(m.point.len()) == deepest).then(|| {
            format!(
                "the mount at {} is {what} ({}), and a dump must be on a local file system",
                String::from_utf8_lossy(&m.point),
                m.fs_type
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
        parse_mountinfo(&text).expect("parses")
    }

    #[test]
    fn mountinfo_lines_parse() {
        let text = "56 48 0:27 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw,hidepid=invisible\n\
                    60 1 8:1 / /srv/a\\040b rw master:2 shared:3 - ext4 /dev/sda1 rw\n\
                    61 1 0:50 / /mnt/x rw - fuse.sshfs host:/ rw,user_id=1000\n";
        let got = parse_mountinfo(text).expect("parses");
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].point, b"/proc");
        assert_eq!(got[0].fs_type, "proc");
        assert_eq!(got[0].super_options, "rw,hidepid=invisible");
        assert_eq!(got[1].point, b"/srv/a b");
        assert_eq!(got[2].fs_type, "fuse.sshfs");
        assert_eq!(unescape("a\\134b\\011c\\012d\\9xy\\"), b"a\\b\tc\nd\\9xy\\");
        for bad in [
            "56 48 0:27 / /proc rw proc proc rw\n",
            "56 48 0:27 / /proc - proc proc rw\n",
            "56 48 0:27 / /proc rw - proc proc\n",
            "56 48 0:27 / /proc rw -  proc rw\n",
        ] {
            assert!(parse_mountinfo(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_mountinfo("").expect("empty"), []);
    }

    /// Which `hidepid` values count (ADR-056, D8): noaccess, invisible and
    /// ptraceable, by name (5.8 and newer) or number (before); off, none,
    /// an unknown value and no procfs mount at all do not. Every procfs
    /// mount must hide; a `gid=` group is accepted.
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
    /// `fuse.<subtype>` included; local file systems are not.
    #[test]
    fn refused_file_systems() {
        for (magic, names, what, stacks) in REFUSED {
            assert_eq!(refused_magic(magic), Some(what));
            assert_eq!(stacks, what.contains("stacking"), "{what}");
            for name in names {
                assert_eq!(refused_name(name), Some((what, stacks)), "{name}");
            }
        }
        let distinct: std::collections::BTreeSet<u64> = REFUSED.iter().map(|r| r.0).collect();
        assert_eq!(distinct.len(), REFUSED.len());
        assert_eq!(refused_name("fuse.sshfs"), Some(("FUSE", false)));
        // ext4, xfs, btrfs, tmpfs, f2fs, procfs.
        for magic in [
            0xef53,
            0x5846_5342,
            0x9123_683e,
            0x0102_1994,
            0xf2f5_2010,
            0x9fa0,
        ] {
            assert_eq!(refused_magic(magic), None, "{magic:#x}");
        }
        for name in ["ext4", "xfs", "btrfs", "tmpfs", "fusectl", "nfsd", "proc"] {
            assert_eq!(refused_name(name), None, "{name}");
        }
    }

    /// A refused mount at the path or above it is found, on whole
    /// components; one beside it or below it is not.
    #[test]
    fn refused_mounts_on_the_way() {
        let m = mounts(&[
            ("/", "ext4", "rw"),
            ("/srv/dumps", "nfs4", "rw"),
            ("/srv/dumps2", "ext4", "rw"),
            ("/srv/a/b", "fuse.sshfs", "rw"),
        ]);
        for (path, refused) in [
            ("/srv/dumps/shop.tar", Some("NFS")),
            ("/srv/dumps", Some("NFS")),
            ("/srv/dumps2/shop.tar", None),
            ("/srv/dumpsx/shop.tar", None),
            ("/srv/a/shop.tar", None),
            ("/srv/a/b/c/shop.tar", Some("FUSE")),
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
    }

    /// A stacking file system (overlayfs, eCryptfs) is judged only where
    /// the dump itself is, the deepest mount covering its path (review run
    /// 2, finding 2): an overlay at `/` (ostree, composefs) above a local
    /// `/var` passes, an overlay or eCryptfs the dump sits on is refused,
    /// and so is every mount at that deepest point when two share it. A
    /// network or FUSE mount anywhere on the way still refuses, also above
    /// a local one.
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
        ]);
        for (path, refused) in [
            ("/home/runner/shop.tar", Some("eCryptfs")),
            ("/home/other/shop.tar", None),
            ("/srv/shop.tar", Some("overlayfs")),
            ("/srv/local/shop.tar", None),
            ("/srv/local/top/shop.tar", Some("overlayfs")),
            ("/srv/localx/shop.tar", Some("overlayfs")),
            ("/data/shop.tar", Some("overlayfs")),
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
        for walk in ["nfs4", "fuse.sshfs", "virtiofs", "ceph"] {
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
}
