//! The mount precheck of the shim's domain (ADR-050, D5): the domain's
//! write rules name `/tmp`, `/dev`, `/proc` and `/workspace`, so before it
//! builds them the shim reads `/proc/self/mountinfo` and refuses unless
//! `/tmp` and `/dev/shm` are read-write tmpfs mount points, `/dev` a tmpfs,
//! `/proc` a procfs and `/workspace` absent or a read-write tmpfs. A write
//! rule then only names the pod's memory (ADR-042, D4) or its own procfs,
//! never a host directory bound there.
//!
//! The reader takes the fields of proc(5): the mount point is the fifth,
//! with spaces, tabs, newlines and backslashes as octal escapes, the
//! mount's own options the sixth, and after the `-` separator the file
//! system type and the super block's options. Of a mount point mounted
//! more than once the last entry wins: mountinfo lists mounts in the order
//! they were made, and the last one is on top.

use std::fmt;

/// One line of mountinfo, the fields the check reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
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

/// Checks the layout the domain's write rules need.
pub fn check(entries: &[Entry]) -> Result<Layout, MountError> {
    let need = |point: &str, fstype: &str, writable: bool| -> Result<(), MountError> {
        let Some(entry) = top(entries, point) else {
            return Err(MountError(format!("{point} is not a mount point")));
        };
        if entry.fstype != fstype {
            return Err(MountError(format!(
                "{point} is a {} mount, not {fstype}",
                entry.fstype
            )));
        }
        if writable && !entry.writable() {
            return Err(MountError(format!("{point} is not mounted read-write")));
        }
        Ok(())
    };
    need("/tmp", "tmpfs", true)?;
    need("/dev", "tmpfs", false)?;
    need("/dev/shm", "tmpfs", true)?;
    need("/proc", "proc", false)?;
    let workspace = top(entries, "/workspace").is_some();
    if workspace {
        need("/workspace", "tmpfs", true)?;
    }
    Ok(Layout { workspace })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What an exec of a pod's first container sees, shortened.
    const POD: &str = "\
500 499 0:60 / / ro,relatime - overlay overlay ro,lowerdir=/proc/self/fd/9:/proc/self/fd/10,userxattr
501 500 0:61 / /workspace rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=16384k,nr_inodes=1000,mode=700,uid=1000,gid=1000
502 500 0:62 / /tmp rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=16384k,uid=1000,gid=1000
503 500 0:63 / /dev ro,nosuid,nodev,relatime - tmpfs tmpfs rw,size=4k,mode=755,uid=1000,gid=1000
504 503 0:64 / /dev/shm rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=4096k,uid=1000,gid=1000
505 503 0:65 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=666
506 500 0:27 /pods/1/files/hosts /etc/hosts ro,nosuid,nodev,relatime - btrfs /dev/nvme0n1p3 rw,ssd
507 500 0:27 /shim /run/boneli/shim ro,nosuid,nodev,relatime - btrfs /dev/nvme0n1p3 rw,ssd
600 500 0:70 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
";

    fn with(extra: &str) -> Result<Layout, MountError> {
        check(&parse(&format!("{POD}{extra}")).expect("readable"))
    }

    fn without(point: &str) -> Result<Layout, MountError> {
        let kept: String = POD
            .lines()
            .filter(|l| l.split(' ').nth(4) != Some(point))
            .map(|l| format!("{l}\n"))
            .collect();
        check(&parse(&kept).expect("readable"))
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
        // A second container: no workspace.
        assert_eq!(without("/workspace"), Ok(Layout { workspace: false }));
        refused(without("/tmp"), "/tmp is not a mount point");
        refused(without("/dev/shm"), "/dev/shm is not a mount point");
        refused(without("/proc"), "/proc is not a mount point");
        refused(
            with("700 500 0:27 /data /tmp rw,nosuid,nodev - btrfs /dev/nvme0n1p3 rw,ssd\n"),
            "/tmp is a btrfs mount",
        );
        refused(
            with("701 503 0:71 / /dev/shm ro,nosuid,nodev - tmpfs tmpfs rw,size=4k\n"),
            "/dev/shm is not mounted read-write",
        );
        // A read-only super block counts too.
        refused(
            with("701 503 0:71 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs ro,size=4k\n"),
            "/dev/shm is not mounted read-write",
        );
        refused(
            with("702 500 0:72 / /workspace ro,nosuid,nodev - tmpfs tmpfs rw,size=4k\n"),
            "/workspace is not mounted read-write",
        );
        refused(
            with("703 500 0:27 /x /dev rw,nosuid,nodev - btrfs /dev/nvme0n1p3 rw\n"),
            "/dev is a btrfs mount",
        );
        refused(
            with("704 500 0:73 / /proc rw - tmpfs tmpfs rw\n"),
            "/proc is a tmpfs mount",
        );
        // The last of a stacked mount point wins, both ways.
        refused(
            with("705 502 0:27 /x /tmp rw - btrfs /dev/nvme0n1p3 rw\n"),
            "/tmp is a btrfs mount",
        );
        assert_eq!(
            with(
                "705 502 0:27 /x /tmp rw - btrfs /dev/nvme0n1p3 rw\n\
                 706 705 0:74 / /tmp rw,nosuid - tmpfs tmpfs rw\n"
            ),
            Ok(Layout { workspace: true })
        );
        // `\040` is a space: "/tmp x" is not /tmp, and "/tmp" in its
        // escaped form is read as the path it names.
        refused(
            check(
                &parse(
                    &POD.replace(" /tmp rw", " /tmp\\040x rw")
                        .replace("/workspace rw", "/workspace\\134 rw"),
                )
                .expect("readable"),
            ),
            "/tmp is not a mount point",
        );
        let spaced = parse("1 0 0:1 / /a\\040b\\011c\\134 rw - tmpfs tmpfs rw\n").expect("one");
        assert_eq!(spaced[0].point, b"/a b\tc\\".to_vec());
        assert_eq!(unescape("\\8\\0"), b"\\8\\0".to_vec());
        assert_eq!(unescape("x\\"), b"x\\".to_vec());
        assert!(parse("1 0 0:1 / /tmp rw tmpfs tmpfs rw\n").is_err());
        assert!(parse("1 0 0:1 / /tmp rw - tmpfs\n").is_err());
    }
}
