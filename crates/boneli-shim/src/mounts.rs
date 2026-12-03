//! The mount precheck of the shim's domain (ADR-050, D5): the domain's
//! write rules name `/tmp`, `/dev`, `/proc` and `/workspace`, so before it
//! builds them the shim reads `/proc/self/mountinfo` and refuses unless
//! those are the pod's own mounts, as the adapter makes them (ADR-042,
//! D4): `/tmp` and `/dev/shm` read-write tmpfs, `/dev` a tmpfs,
//! `/workspace` absent or a read-write tmpfs, each a whole file system
//! (root `/`, not a bind of a directory) of its own device, and `/proc`
//! the procfs of the shim's own PID namespace (`/proc/self` is `1`). Each
//! point is judged by the mount `stat` sees there, the one the rule will
//! tag, not by its place in the list. A writable mount beneath a write
//! rule's directory must be one of those, or the pod's `devpts` at
//! `/dev/pts`. Where the domain cannot refuse `truncate` (Landlock ABI 2),
//! no writable mount may exist anywhere else either, since only the
//! rules' paths would keep it from being emptied.
//!
//! The reader takes the fields of proc(5): the device (`major:minor`) is
//! the third, the root of the mount within its file system the fourth,
//! the mount point the fifth, the last two with spaces, tabs, newlines and
//! backslashes as octal escapes, the mount's own options the sixth, and
//! after the `-` separator the file system type and the super block's
//! options. Of a mount point mounted more than once the last entry is
//! taken for the top one, and `stat` must agree.
//!
//! What it cannot tell apart: a host tmpfs bound whole (root `/`) at one
//! of the points. The adapter binds none (ADR-042 D4), and a process of
//! the exec has no capability to mount one.

use std::fmt;

/// A device number as mountinfo writes it, `major:minor`.
pub type Dev = (u32, u32);

/// One line of mountinfo, the fields the check reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The device of the mount's file system.
    pub dev: Dev,
    /// The directory of that file system the mount shows, unescaped.
    pub root: Vec<u8>,
    /// The mount point, unescaped.
    pub point: Vec<u8>,
    /// The mount's own options (`rw` or `ro` first).
    pub options: String,
    /// The file system type.
    pub fstype: String,
    /// The super block's options.
    pub super_options: String,
}

impl Entry {
    /// Whether both the mount and its super block are read-write.
    fn writable(&self) -> bool {
        let rw = |opts: &str| opts.split(',').any(|o| o == "rw");
        rw(&self.options) && rw(&self.super_options)
    }
}

/// What the shim sees of its own tree besides mountinfo.
pub struct Seen<'a> {
    /// The device `stat` gives for a path, `None` when it cannot.
    pub dev: &'a dyn Fn(&str) -> Option<Dev>,
    /// What `/proc/self` names: the shim's PID in the namespace of the
    /// procfs at `/proc`.
    pub proc_self: Option<String>,
    /// Whether the domain handles `truncate` (Landlock ABI 3 and above).
    pub truncate_handled: bool,
}

/// The major and minor number of a `st_dev`, as the kernel splits it.
pub fn split_dev(dev: u64) -> Dev {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major as u32, minor as u32)
}

/// What the domain may build its rules on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// Whether `/workspace` is a mount point (a read-write tmpfs).
    pub workspace: bool,
}

/// Why the mounts are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountError(pub String);

impl fmt::Display for MountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The bytes of a mountinfo field with its `\ooo` escapes decoded. A
/// backslash not followed by three octal digits stays as it is.
pub fn unescape(field: &str) -> Vec<u8> {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut k = 0;
    while k < bytes.len() {
        let octal = bytes
            .get(k + 1..k + 4)
            .filter(|d| d.iter().all(|b| (b'0'..=b'7').contains(b)))
            .map(|d| d.iter().fold(0u32, |n, b| n * 8 + u32::from(b - b'0')))
            .and_then(|n| u8::try_from(n).ok());
        match (bytes[k], octal) {
            (b'\\', Some(byte)) => {
                out.push(byte);
                k += 4;
            }
            (b, _) => {
                out.push(b);
                k += 1;
            }
        }
    }
    out
}

/// A `major:minor` field.
fn parse_dev(field: &str) -> Option<Dev> {
    let (major, minor) = field.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// The entries of a mountinfo text.
pub fn parse(text: &str) -> Result<Vec<Entry>, MountError> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let fields: Vec<&str> = line.split(' ').collect();
        let bad = || MountError(format!("a mountinfo line the shim cannot read: {line:?}"));
        let dash = fields.iter().position(|f| *f == "-").ok_or_else(bad)?;
        if dash < 6 || fields.len() < dash + 4 {
            return Err(bad());
        }
        out.push(Entry {
            dev: parse_dev(fields[2]).ok_or_else(bad)?,
            root: unescape(fields[3]),
            point: unescape(fields[4]),
            options: fields[5].to_string(),
            fstype: fields[dash + 1].to_string(),
            super_options: fields[dash + 3].to_string(),
        });
    }
    Ok(out)
}

/// The top mount at `point`, if any.
fn top<'a>(entries: &'a [Entry], point: &str) -> Option<&'a Entry> {
    entries.iter().rev().find(|e| e.point == point.as_bytes())
}

/// Whether `point` is `dir` or beneath it.
fn at_or_beneath(point: &[u8], dir: &str) -> bool {
    let dir = dir.as_bytes();
    point == dir || (point.starts_with(dir) && point.get(dir.len()) == Some(&b'/'))
}

/// The directories the domain's write rules name.
const WRITE_DIRS: [&str; 4] = ["/tmp", "/dev", "/proc", "/workspace"];

/// The writable mounts a pod has beneath them: point and type.
const POD_WRITABLE: [(&str, &str); 6] = [
    ("/tmp", "tmpfs"),
    ("/dev", "tmpfs"),
    ("/dev/shm", "tmpfs"),
    ("/workspace", "tmpfs"),
    ("/dev/pts", "devpts"),
    ("/proc", "proc"),
];

/// A refusal.
fn refuse<T>(why: String) -> Result<T, MountError> {
    Err(MountError(why))
}

/// Checks the layout the domain's write rules need.
pub fn check(entries: &[Entry], seen: &Seen<'_>) -> Result<Layout, MountError> {
    let need = |point: &str, fstype: &str, writable: bool| -> Result<&Entry, MountError> {
        let Some(entry) = top(entries, point) else {
            return refuse(format!("{point} is not a mount point"));
        };
        if entry.fstype != fstype {
            return refuse(format!("{point} is a {} mount, not {fstype}", entry.fstype));
        }
        if writable && !entry.writable() {
            return refuse(format!("{point} is not mounted read-write"));
        }
        if entry.root != b"/" {
            return refuse(format!(
                "{point} shows {} of its file system, not a whole {fstype} of its own",
                String::from_utf8_lossy(&entry.root)
            ));
        }
        // The rule tags what a lookup of the path finds: the mount judged
        // must be that one.
        if (seen.dev)(point) != Some(entry.dev) {
            return refuse(format!(
                "{point} is not the mount mountinfo lists on top ({}:{})",
                entry.dev.0, entry.dev.1
            ));
        }
        Ok(entry)
    };
    let mut tmpfs = vec![
        ("/tmp", need("/tmp", "tmpfs", true)?.dev),
        ("/dev", need("/dev", "tmpfs", false)?.dev),
        ("/dev/shm", need("/dev/shm", "tmpfs", true)?.dev),
    ];
    need("/proc", "proc", false)?;
    if seen.proc_self.as_deref() != Some("1") {
        return refuse(format!(
            "/proc is not the procfs of the shim's own PID namespace (/proc/self is {:?})",
            seen.proc_self.as_deref().unwrap_or("unreadable")
        ));
    }
    let workspace = top(entries, "/workspace").is_some();
    if workspace {
        tmpfs.push(("/workspace", need("/workspace", "tmpfs", true)?.dev));
    }
    for (k, (point, dev)) in tmpfs.iter().enumerate() {
        if let Some((other, _)) = tmpfs[..k].iter().find(|(_, d)| d == dev) {
            return refuse(format!("{point} and {other} are one file system"));
        }
    }
    for entry in entries.iter().filter(|e| e.writable()) {
        let point = String::from_utf8_lossy(&entry.point);
        let pods = POD_WRITABLE
            .iter()
            .any(|(p, fstype)| entry.point == p.as_bytes() && entry.fstype == *fstype);
        if pods {
            continue;
        }
        if let Some(dir) = WRITE_DIRS.iter().find(|d| at_or_beneath(&entry.point, d)) {
            return refuse(format!(
                "{point} is a writable {} mount beneath {dir}, which the domain opens for writing",
                entry.fstype
            ));
        }
        if !seen.truncate_handled {
            return refuse(format!(
                "{point} is a writable {} mount outside the pod's memory; below Landlock ABI 3 \
                 the domain cannot refuse truncating its files",
                entry.fstype
            ));
        }
    }
    Ok(Layout { workspace })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What an exec of a pod's first container sees, shortened from a real
    /// one: the anchor's procfs with an exec's own stacked on it, the
    /// masking and device binds read-only.
    const POD: &str = "\
874 873 0:82 / / ro,nosuid,nodev,relatime - overlay overlay ro,lowerdir=/proc/self/fd/1:/proc/self/fd/2,userxattr
875 874 0:104 / /workspace rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=16384k,nr_inodes=1000,mode=700,uid=1000,gid=1000
876 874 0:105 / /tmp rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=16384k,uid=1000,gid=1000
877 874 0:106 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
895 877 0:9 /null /proc/keys ro,nosuid,noexec - devtmpfs devtmpfs rw,size=4096k,mode=755
956 874 0:107 / /dev ro,nosuid,noexec,relatime - tmpfs tmpfs rw,size=64k,mode=755,uid=1000,gid=1000
957 956 0:9 /null /dev/null ro,nosuid,noexec - devtmpfs devtmpfs rw,size=4096k,mode=755
1093 956 0:108 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,mode=620,ptmxmode=666
1094 956 0:110 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=4096k,uid=1000,gid=1000
1096 874 0:39 /pods/1/c0/hosts /etc/hosts ro,nosuid,nodev,relatime - btrfs /dev/mapper/root rw,ssd
1133 874 0:39 /shim /run/boneli/shim ro,nosuid,nodev,relatime - btrfs /dev/mapper/root rw,ssd
1135 877 0:122 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
1140 1135 0:9 /null /proc/keys ro,nosuid,noexec - devtmpfs devtmpfs rw,size=4096k,mode=755
";

    /// The check of `text` as the shim would see it: `stat` agrees with
    /// mountinfo's top entries, `/proc/self` is `1`.
    fn judge(text: &str, truncate_handled: bool) -> Result<Layout, MountError> {
        let entries = parse(text).expect("readable");
        let devs = entries.clone();
        let dev = move |p: &str| top(&devs, p).map(|e| e.dev);
        check(
            &entries,
            &Seen {
                dev: &dev,
                proc_self: Some(String::from("1")),
                truncate_handled,
            },
        )
    }

    fn with(extra: &str) -> Result<Layout, MountError> {
        judge(&format!("{POD}{extra}"), true)
    }

    fn without(point: &str) -> Result<Layout, MountError> {
        let kept: String = POD
            .lines()
            .filter(|l| l.split(' ').nth(4) != Some(point))
            .map(|l| format!("{l}\n"))
            .collect();
        judge(&kept, true)
    }

    fn refused(result: Result<Layout, MountError>, says: &str) {
        match result {
            Err(MountError(why)) => assert!(why.contains(says), "{why:?} lacks {says:?}"),
            Ok(layout) => panic!("accepted {layout:?}, wanted {says:?}"),
        }
    }

    #[test]
    fn checks() {
        assert_eq!(with(""), Ok(Layout { workspace: true }));
        // The same pod where the domain cannot refuse truncate.
        assert_eq!(judge(POD, false), Ok(Layout { workspace: true }));
        // A second container: no workspace.
        assert_eq!(without("/workspace"), Ok(Layout { workspace: false }));
        refused(without("/tmp"), "/tmp is not a mount point");
        refused(without("/dev/shm"), "/dev/shm is not a mount point");
        refused(without("/proc"), "/proc is not a mount point");
        refused(
            with("700 874 0:27 /data /tmp rw,nosuid,nodev - btrfs /dev/sda1 rw,ssd\n"),
            "/tmp is a btrfs mount",
        );
        refused(
            with("701 956 0:71 / /dev/shm ro,nosuid,nodev - tmpfs tmpfs rw,size=4k\n"),
            "/dev/shm is not mounted read-write",
        );
        // A read-only super block counts too.
        refused(
            with("701 956 0:71 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs ro,size=4k\n"),
            "/dev/shm is not mounted read-write",
        );
        refused(
            with("702 874 0:72 / /workspace ro,nosuid,nodev - tmpfs tmpfs rw,size=4k\n"),
            "/workspace is not mounted read-write",
        );
        refused(
            with("703 874 0:27 /x /dev rw,nosuid,nodev - btrfs /dev/sda1 rw\n"),
            "/dev is a btrfs mount",
        );
        refused(
            with("704 874 0:73 / /proc rw - tmpfs tmpfs rw\n"),
            "/proc is a tmpfs mount",
        );
        // The last of a stacked mount point is the top one, both ways.
        refused(
            with("705 876 0:27 /x /tmp rw - btrfs /dev/sda1 rw\n"),
            "/tmp is a btrfs mount",
        );
        assert_eq!(
            with(
                "705 876 0:27 /x /tmp ro - btrfs /dev/sda1 rw\n\
                 706 705 0:74 / /tmp rw,nosuid - tmpfs tmpfs rw\n"
            ),
            Ok(Layout { workspace: true })
        );
        // A writable mount beneath counts even when one covers it.
        refused(
            with(
                "705 876 0:27 /x /tmp rw - btrfs /dev/sda1 rw\n\
                 706 705 0:74 / /tmp rw,nosuid - tmpfs tmpfs rw\n",
            ),
            "/tmp is a writable btrfs mount beneath /tmp",
        );
        // `\040` is a space: "/tmp x" is not /tmp, and "/tmp" in its
        // escaped form is read as the path it names.
        refused(
            judge(
                &POD.replace(" /tmp rw", " /tmp\\040x rw")
                    .replace("/workspace rw", "/workspace\\134 rw"),
                true,
            ),
            "/tmp is not a mount point",
        );
        let spaced =
            parse("1 0 0:1 /r\\040s /a\\040b\\011c\\134 rw - tmpfs tmpfs rw\n").expect("one");
        assert_eq!(spaced[0].point, b"/a b\tc\\".to_vec());
        assert_eq!(spaced[0].root, b"/r s".to_vec());
        assert_eq!(spaced[0].dev, (0, 1));
        assert_eq!(unescape("\\8\\0"), b"\\8\\0".to_vec());
        assert_eq!(unescape("x\\"), b"x\\".to_vec());
        assert!(parse("1 0 0:1 / /tmp rw tmpfs tmpfs rw\n").is_err());
        assert!(parse("1 0 0:1 / /tmp rw - tmpfs\n").is_err());
        assert!(parse("1 0 01 / /tmp rw - tmpfs tmpfs rw\n").is_err());
        assert!(parse("1 0 0:x / /tmp rw - tmpfs tmpfs rw\n").is_err());
    }

    #[test]
    fn only_the_pods_own_mounts() {
        // A host tmpfs bound at /tmp: a directory of it, not a whole one.
        refused(
            with("710 876 0:40 /user/1000 /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=8g\n"),
            "/tmp shows /user/1000 of its file system",
        );
        // /tmp and /dev/shm on one file system.
        refused(
            with("711 956 0:105 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw,size=4k\n"),
            "/dev/shm and /tmp are one file system",
        );
        // A procfs of another PID namespace: /proc/self is not the shim.
        let entries = parse(POD).expect("readable");
        let devs = entries.clone();
        let dev = move |p: &str| top(&devs, p).map(|e| e.dev);
        for proc_self in [Some("4242"), None] {
            refused(
                check(
                    &entries,
                    &Seen {
                        dev: &dev,
                        proc_self: proc_self.map(String::from),
                        truncate_handled: true,
                    },
                ),
                "/proc is not the procfs of the shim's own PID namespace",
            );
        }
        // A mount placed beneath the listed one (MOVE_MOUNT_BENEATH) is
        // listed last but is not on top: stat sees another device.
        for (point, under) in [
            ("/tmp", (0, 200)),
            ("/proc", (0, 201)),
            ("/dev/shm", (0, 202)),
        ] {
            let lying = |p: &str| {
                if p == point {
                    Some(under)
                } else {
                    top(&entries, p).map(|e| e.dev)
                }
            };
            refused(
                check(
                    &entries,
                    &Seen {
                        dev: &lying,
                        proc_self: Some(String::from("1")),
                        truncate_handled: true,
                    },
                ),
                &format!("{point} is not the mount mountinfo lists on top"),
            );
        }
        let gone = |p: &str| {
            if p == "/workspace" {
                None
            } else {
                top(&entries, p).map(|e| e.dev)
            }
        };
        refused(
            check(
                &entries,
                &Seen {
                    dev: &gone,
                    proc_self: Some(String::from("1")),
                    truncate_handled: true,
                },
            ),
            "/workspace is not the mount mountinfo lists on top",
        );
        // A writable bind beneath a write rule's directory, at any ABI.
        refused(
            with("712 876 0:39 /home/u /tmp/x rw,nosuid,nodev - btrfs /dev/sda1 rw\n"),
            "/tmp/x is a writable btrfs mount beneath /tmp",
        );
        refused(
            with("713 956 0:9 /sda /dev/sda rw,nosuid - devtmpfs devtmpfs rw\n"),
            "/dev/sda is a writable devtmpfs mount beneath /dev",
        );
        refused(
            with("714 1135 0:30 / /proc/sys rw,nosuid - sysfs sysfs rw\n"),
            "/proc/sys is a writable sysfs mount beneath /proc",
        );
        // "/tmpx" is not beneath /tmp: only the ABI rule below applies.
        let tmpx = "715 874 0:39 /x /tmpx rw,nosuid,nodev - btrfs /dev/sda1 rw\n";
        assert_eq!(with(tmpx), Ok(Layout { workspace: true }));
        // Read-only binds beneath them are the pod's own masks.
        assert_eq!(
            with("716 956 0:9 /zero /dev/zero ro,nosuid,noexec - devtmpfs devtmpfs rw\n"),
            Ok(Layout { workspace: true })
        );
    }

    #[test]
    fn writable_mounts_without_truncate_rights() {
        // Below ABI 3 a writable mount anywhere outside the pod's memory is
        // refused, since truncate(2) of its files would pass the domain.
        let data = "720 874 0:39 /home/u/data /data rw,nosuid,nodev - btrfs /dev/sda1 rw\n";
        assert_eq!(
            judge(&format!("{POD}{data}"), true),
            Ok(Layout { workspace: true })
        );
        refused(
            judge(&format!("{POD}{data}"), false),
            "/data is a writable btrfs mount outside the pod's memory; below Landlock ABI 3",
        );
        // A read-only one, or one with a read-only super block, is fine.
        for ro in [
            "720 874 0:39 /home/u/data /data ro,nosuid,nodev - btrfs /dev/sda1 rw\n",
            "720 874 0:39 /home/u/data /data rw,nosuid,nodev - btrfs /dev/sda1 ro\n",
        ] {
            assert_eq!(
                judge(&format!("{POD}{ro}"), false),
                Ok(Layout { workspace: true })
            );
        }
        // The root too.
        refused(
            judge(
                &POD.replace("/ / ro,nosuid", "/ / rw,nosuid")
                    .replace("overlay ro,", "overlay rw,"),
                false,
            ),
            "/ is a writable overlay mount",
        );
    }

    #[test]
    fn device_numbers() {
        // makedev(8, 1), makedev(0, 122), makedev(259, 3), makedev(4095, 1048575), makedev(4096, 0),
        // makedev(0, 256)
        assert_eq!(split_dev(0x801), (8, 1));
        assert_eq!(split_dev(122), (0, 122));
        assert_eq!(split_dev(0x10303), (259, 3));
        assert_eq!(split_dev(0xffff_ffff), (4095, 1_048_575));
        assert_eq!(split_dev(0x1000_0000_0000), (4096, 0));
        assert_eq!(split_dev(0x10_0000), (0, 256));
    }
}
