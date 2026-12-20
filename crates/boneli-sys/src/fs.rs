//! Reading a tree that a sandbox wrote, from the runner (ADR-042, D5).
//!
//! The runner holds the git token and reads the workspace a workload has
//! written, so no call here follows anything the workload planted:
//! [`open_beneath`] resolves through `openat2` with `RESOLVE_BENEATH`,
//! `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV`
//! always set, and with `O_NOFOLLOW`, so a path cannot leave the directory
//! it starts from, pass a symlink, a magic link of `/proc` or a mount
//! point, or end on a symlink; [`read_link`] reads a symlink that was
//! opened as itself, without resolving it; [`read_dir`] lists a directory
//! up to a cap. What the entries are is the caller's `fstat`, on the
//! descriptor it opened, never on a name.

use std::ffi::CString;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::raw::c_int;

use crate::error::{Error, Result, errno};
use crate::ffi;

/// What [`open_beneath`] opens the final component as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Open {
    /// `O_PATH`: whatever it is, a symlink, a FIFO, a socket or a device
    /// included, without opening it; for `fstat`, [`read_link`] and as the
    /// base of further calls. Opening a FIFO or a device this way never
    /// blocks and never reaches a driver.
    Path,
    /// `O_RDONLY | O_NONBLOCK`: for reading a regular file. A FIFO opened
    /// so does not wait for a writer; a directory opens too, so the caller
    /// checks with `fstat` what it got.
    Read,
    /// `O_RDONLY | O_DIRECTORY`: for [`read_dir`] and as a base; anything
    /// but a directory fails with ENOTDIR.
    Directory,
}

impl Open {
    /// `openat2` refuses `O_PATH` with any flag but `O_DIRECTORY`,
    /// `O_NOFOLLOW` and `O_CLOEXEC` (EINVAL), so `O_NOCTTY` comes only with
    /// the modes that open the file.
    fn flags(self) -> c_int {
        let base = libc::O_NOFOLLOW | libc::O_CLOEXEC;
        base | match self {
            Open::Path => libc::O_PATH,
            Open::Read => libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY,
            Open::Directory => {
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_NOCTTY
            }
        }
    }
}

/// The resolve flags of every [`open_beneath`]: never above `dir`, through
/// no symlink and no magic link, across no mount point.
const RESOLVE: u64 = libc::RESOLVE_BENEATH
    | libc::RESOLVE_NO_SYMLINKS
    | libc::RESOLVE_NO_MAGICLINKS
    | libc::RESOLVE_NO_XDEV;

/// Why [`open_beneath`] refuses a path before any call.
fn path_problem(path: &[u8]) -> Option<&'static str> {
    if path.is_empty() {
        return Some("is empty");
    }
    if path.first() == Some(&b'/') {
        return Some("is absolute");
    }
    if path.contains(&0) {
        return Some("contains NUL");
    }
    if path
        .split(|b| *b == b'/')
        .any(|c| c.is_empty() || c == b"." || c == b"..")
    {
        return Some("has an empty, `.` or `..` component");
    }
    None
}

/// Opens `path`, relative to the directory `dir`, as `open` says, with
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
/// RESOLVE_NO_XDEV` and `O_NOFOLLOW | O_CLOEXEC` (ADR-042, D5).
///
/// The path is relative, without NUL and without an empty, `.` or `..`
/// component, else [`Error::InvalidBeneathPath`] before any call; so a
/// lookup never walks `..`, the one step for which the kernel answers
/// EAGAIN when a rename or a mount anywhere on the host races it. The
/// kernel's answers come back as [`Error::Sys`] with the call
/// `openat2(beneath)` and its errno: ELOOP for a symlink at any component
/// (with [`Open::Path`], a symlink at the final one is opened as itself;
/// with [`Open::Directory`], it is ENOTDIR there),
/// EXDEV for a mount point at any component, ENOENT, ENOTDIR, EACCES.
pub fn open_beneath(dir: BorrowedFd<'_>, path: &[u8], open: Open) -> Result<OwnedFd> {
    if let Some(reason) = path_problem(path) {
        return Err(Error::InvalidBeneathPath(reason));
    }
    let path = CString::new(path).map_err(|_| Error::InvalidBeneathPath("contains NUL"))?;
    let how = ffi::OpenHow {
        flags: open.flags() as u64,
        mode: 0,
        resolve: RESOLVE,
    };
    loop {
        // SAFETY: path is NUL-terminated and how is a valid open_how of the
        // size passed, both for the call's duration; dir is open.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir.as_raw_fd(),
                path.as_ptr(),
                &how as *const ffi::OpenHow,
                std::mem::size_of::<ffi::OpenHow>(),
            )
        };
        if fd >= 0 {
            // SAFETY: openat2 returned a new descriptor that nothing else
            // owns.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as c_int) });
        }
        if errno() != libc::EINTR {
            return Err(Error::last("openat2(beneath)"));
        }
    }
}

/// What a failed call of this module met, for callers that tell the
/// cases apart without an edge into `libc` of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Met {
    /// ENOENT: nothing at a component.
    Nothing,
    /// ENOTDIR: a component that must be a directory is not one.
    NotADirectory,
    /// ELOOP: a symlink at a component.
    Symlink,
    /// EXDEV: a mount point at a component.
    MountPoint,
    /// EACCES: the mode forbids it.
    Denied,
    /// Anything else, the cap of [`read_dir`] included.
    Other,
}

impl Met {
    /// What `e` met.
    pub fn of(e: &Error) -> Met {
        match e {
            Error::Sys { errno, .. } => match *errno {
                libc::ENOENT => Met::Nothing,
                libc::ENOTDIR => Met::NotADirectory,
                libc::ELOOP => Met::Symlink,
                libc::EXDEV => Met::MountPoint,
                libc::EACCES => Met::Denied,
                _ => Met::Other,
            },
            _ => Met::Other,
        }
    }
}

/// The longest symlink target the kernel stores: `PATH_MAX` (4,096) bytes
/// with the NUL, so 4,095 without.
pub const LINK_MAX: usize = 4095;

/// The target of the symlink `link`, opened as itself ([`Open::Path`]),
/// as raw bytes: `readlinkat(link, "")`, which resolves nothing. Anything
/// but a symlink fails with ENOENT (the kernel's answer), as
/// [`Error::Sys`] with the call `readlinkat`.
pub fn read_link(link: BorrowedFd<'_>) -> Result<Vec<u8>> {
    // One byte more than any target, so a full buffer means a target the
    // kernel cannot hold, which fails instead of being cut.
    let mut buf = vec![0u8; LINK_MAX + 1];
    // SAFETY: the empty name is NUL-terminated; buf is valid writable
    // memory of the length passed; link is open.
    let n = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n < 0 {
        return Err(Error::last("readlinkat"));
    }
    let n = n as usize;
    if n > LINK_MAX {
        return Err(Error::Sys {
            call: "readlinkat",
            errno: libc::ENAMETOOLONG,
        });
    }
    buf.truncate(n);
    Ok(buf)
}

/// The extents of the file `file`, as `FS_IOC_FIEMAP` counts them after
/// writing its data back (`FIEMAP_FLAG_SYNC`): with no room for extents
/// (`fm_extent_count` 0) the kernel only counts. So delayed allocation is
/// placed first and counted as the extents it became, an inline extent is
/// one and a hole none, and a file system that maps physically contiguous
/// extents as one (btrfs) counts them once. `None` when the file system
/// has no FIEMAP (tmpfs: EOPNOTSUPP); any other failure is
/// [`Error::Sys`] with the call `ioctl(FS_IOC_FIEMAP)`.
///
/// It writes the file back and waits for that, so it costs that write-back
/// at the call (ADR-064).
pub fn extent_count(file: BorrowedFd<'_>) -> Result<Option<u64>> {
    let mut map = ffi::FiemapHeader {
        start: 0,
        length: u64::MAX,
        flags: ffi::FIEMAP_FLAG_SYNC,
        ..ffi::FiemapHeader::default()
    };
    // SAFETY: map is a valid, writable struct fiemap whose extent_count of
    // 0 announces no extents after it, alive for the call; file is open.
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            ffi::FS_IOC_FIEMAP as _,
            &mut map as *mut ffi::FiemapHeader,
        )
    };
    if rc < 0 {
        return match errno() {
            libc::EOPNOTSUPP => Ok(None),
            e => Err(Error::Sys {
                call: "ioctl(FS_IOC_FIEMAP)",
                errno: e,
            }),
        };
    }
    Ok(Some(u64::from(map.mapped_extents)))
}

/// Whether the file system still holds data of the file `file` that it has
/// not placed on the device: an extent `FS_IOC_FIEMAP` reports as delayed
/// allocation (`FIEMAP_EXTENT_DELALLOC`). ext4 and btrfs report data that
/// is only in the page cache this way, until it is written back. Asked
/// without `FIEMAP_FLAG_SYNC`, so the question writes nothing back. A file
/// system without FIEMAP (tmpfs: EOPNOTSUPP) fails with [`Error::Sys`] and
/// the call `ioctl(FS_IOC_FIEMAP)`.
///
/// Built for this crate's tests and, through the `test-seam` feature,
/// which only `[dev-dependencies]` enable, for the adapter's host test
/// (ADR-042, D7); it has no production caller.
#[cfg(any(test, feature = "test-seam"))]
pub fn delayed_allocation(file: BorrowedFd<'_>) -> Result<bool> {
    let mut start = 0u64;
    loop {
        let mut map = Box::new(ffi::Fiemap {
            start,
            length: u64::MAX - start,
            extent_count: ffi::FIEMAP_EXTENTS as u32,
            ..ffi::Fiemap::default()
        });
        // SAFETY: map is a valid, writable struct fiemap followed by room
        // for the extent_count extents it announces, alive for the call;
        // file is open.
        let rc = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                ffi::FS_IOC_FIEMAP as _,
                &mut *map as *mut ffi::Fiemap,
            )
        };
        if rc < 0 {
            return Err(Error::last("ioctl(FS_IOC_FIEMAP)"));
        }
        let mapped = (map.mapped_extents as usize).min(ffi::FIEMAP_EXTENTS);
        let extents = &map.extents[..mapped];
        if extents
            .iter()
            .any(|e| e.flags & ffi::FIEMAP_EXTENT_DELALLOC != 0)
        {
            return Ok(true);
        }
        match extents.last() {
            None => return Ok(false),
            Some(e) if e.flags & ffi::FIEMAP_EXTENT_LAST != 0 => return Ok(false),
            Some(e) => {
                let next = e.logical.saturating_add(e.length);
                if next <= start || next == u64::MAX {
                    return Ok(false);
                }
                start = next;
            }
        }
    }
}

/// Bytes read per `getdents64`: room for at least 128 entries of the
/// longest name (255 bytes, 280 bytes a record), so a directory costs one
/// call per 128 entries at worst.
const DENTS_BUF: usize = 36 << 10;

/// The names in the directory `dir` (opened with [`Open::Directory`]), in
/// the order the file system lists them, without `.` and `..`, read with
/// `getdents64` from the start: at most `max`, else [`Error::TooManyEntries`]
/// once one more is seen, before any further read. A name never holds `/`
/// or NUL.
pub fn read_dir(dir: BorrowedFd<'_>, max: usize) -> Result<Vec<Vec<u8>>> {
    // SAFETY: lseek takes plain integers; dir is open.
    if unsafe { libc::lseek(dir.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
        return Err(Error::last("lseek(directory)"));
    }
    let mut names = Vec::new();
    let mut buf = vec![0u8; DENTS_BUF];
    loop {
        // SAFETY: buf is valid writable memory of the length passed; dir
        // is an open directory.
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir.as_raw_fd(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(Error::last("getdents64"));
        }
        if n == 0 {
            return Ok(names);
        }
        let chunk = buf.get(..n as usize).unwrap_or(&[]);
        for name in records(chunk)? {
            if name == b"." || name == b".." {
                continue;
            }
            if names.len() >= max {
                return Err(Error::TooManyEntries { max });
            }
            names.push(name.to_vec());
        }
    }
}

/// The names of the `struct linux_dirent64` records in `chunk`
/// (`include/linux/dirent.h`: `d_ino` u64, `d_off` s64, `d_reclen` u16,
/// `d_type` u8, then the NUL-terminated name), checked against the
/// record's length; a malformed record is EIO.
fn records(chunk: &[u8]) -> Result<Vec<&[u8]>> {
    const NAME_AT: usize = 19;
    let bad = Error::Sys {
        call: "getdents64",
        errno: libc::EIO,
    };
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < chunk.len() {
        let rest = chunk.get(at..).unwrap_or(&[]);
        let Some(len) = rest.get(16..18) else {
            return Err(bad);
        };
        let len = usize::from(u16::from_ne_bytes([len[0], len[1]]));
        let Some(record) = rest.get(..len).filter(|_| len > NAME_AT) else {
            return Err(bad);
        };
        let field = record.get(NAME_AT..).unwrap_or(&[]);
        let Some(end) = field.iter().position(|b| *b == 0) else {
            return Err(bad);
        };
        out.push(&field[..end]);
        at += len;
    }
    Ok(out)
}

/// Whether the mount `path` is on was mounted `noexec`: the `ST_NOEXEC`
/// bit `statvfs` reports from the mount's own flags (the kernel's
/// `statfs` `f_flags`). A file there cannot be
/// executed, and a bind of it keeps the flag, which a user namespace
/// cannot clear (it is locked), so the adapter refuses such a shim before
/// any pod (ADR-050, D4). `statvfs` follows symlinks; the caller passes a
/// resolved path.
pub fn mounted_noexec(path: &std::path::Path) -> Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Nul("a path"))?;
    // SAFETY: an all-zero statvfs is valid storage for statvfs to fill.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c is NUL-terminated and st is valid storage, both alive for
    // the call.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } < 0 {
        return Err(Error::last("statvfs"));
    }
    Ok(st.f_flag & libc::ST_NOEXEC != 0)
}

/// Whether this process may make entries in the directory `dir`: `Ok` when
/// `faccessat` grants its effective ids writing and searching, else why
/// not. The kernel answers, so capabilities, ACLs and a read-only mount
/// (`EROFS`) count, which the mode alone does not show. Makes nothing.
/// Follows symlinks.
pub fn check_dir_writable(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(dir.as_os_str().as_bytes()).map_err(|_| Error::Nul("a path"))?;
    let want = libc::W_OK | libc::X_OK;
    // SAFETY: c is NUL-terminated and alive for the call, which only checks
    // permissions.
    if unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), want, libc::AT_EACCESS) } < 0 {
        return Err(Error::last("faccessat"));
    }
    Ok(())
}

/// The file system id `statfs` reports for the file system `path` is on
/// (`f_fsid`, both halves; 0 where the file system gives none, as a
/// fuse-overlayfs mount did on 7.3). ecryptfs reports its lower file
/// system's (`ecryptfs_statfs` calls the lower `statfs` and replaces the
/// type and the name length), which is how the preflight proves an ecryptfs mount's lower
/// directory (ADR-049, D7). `statfs` follows symlinks.
pub fn file_system_id(path: &std::path::Path) -> Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Nul("a path"))?;
    // SAFETY: an all-zero statfs is valid storage for statfs to fill.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: c is NUL-terminated and st is valid storage, both alive for
    // the call.
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } < 0 {
        return Err(Error::last("statfs"));
    }
    // SAFETY: fsid_t is a repr(C) struct of exactly two c_int, whose field
    // the libc crate keeps private.
    let [low, high] = unsafe { std::mem::transmute::<libc::fsid_t, [c_int; 2]>(st.f_fsid) };
    // The bits of each half, as the kernel stored them.
    Ok(u64::from(low as u32) | (u64::from(high as u32) << 32))
}

/// The type `fstatfs` reports for the file system `file` is on: `f_type`,
/// one of the magic numbers of `include/uapi/linux/magic.h`
/// (`NFS_SUPER_MAGIC` 0x6969, `FUSE_SUPER_MAGIC` 0x65735546, ...). Read
/// from the descriptor, so it is the file system of what was opened,
/// whatever a path names later; the Postgres adapter refuses a registered
/// dump on a network or FUSE file system by it (ADR-056, D2). A stacking
/// file system reports its own type, not its lower one's.
pub fn file_system_type(file: BorrowedFd<'_>) -> Result<u64> {
    // SAFETY: an all-zero statfs is valid storage for fstatfs to fill.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: file is an open descriptor and st is valid storage, both
    // alive for the call.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) } < 0 {
        return Err(Error::last("fstatfs"));
    }
    Ok(st.f_type as u64)
}

/// Opens `path` for reading without waiting: `O_RDONLY | O_NONBLOCK |
/// O_NOCTTY | O_CLOEXEC`, symlinks followed. A FIFO without a writer opens
/// at once instead of blocking, and a terminal does not become the
/// process's controlling one, so the caller can refuse what is not a
/// regular file by the descriptor's `fstat` (ADR-095, D2). On a regular
/// file `O_NONBLOCK` changes nothing.
pub fn open_read_nonblocking(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
}

/// The file systems on which neither the bytes nor who reads them are the
/// host's own (ADR-056, D2; ADR-059, D5; ADR-106, D9), by `statfs`
/// `f_type`, by the type names mountinfo shows for them, with what to call
/// them and whether the type stacks. Network file systems wait on a
/// server, FUSE (with fuseblk, virtiofs, sshfs, glusterfs and every
/// `fuse.<subtype>` and `fuseblk.<subtype>`) on a userspace daemon,
/// cluster and parallel file systems on a lock manager or servers over
/// the network, a hypervisor's shared folders on the host behind it, and
/// each of them decides who reads a file by rules the local mode bits need
/// not show. A stacking file system reports its own type and hides its
/// lower one, which may be any of those. `boneli-data-postgres` refuses a
/// registered dump on one, `boneli-cli` a playbook.
///
/// The first 15 come from uapi `linux/magic.h` and `linux/gfs2_ondisk.h`
/// (ADR-056, D2). The 12 added by ADR-059 D5 are the types coreutils'
/// `src/stat.c` marks remote that hold files and are not refused yet
/// (11), and OrangeFS (fs/orangefs/protocol.h), which coreutils lacks. A
/// name is listed only where its source was read: `lustre` (Lustre's
/// llite/super25.c), `beegfs` (the BeeGFS client's common/Common.h, its
/// magic in filesystem/FhgfsOpsSuper.h), `pvfs2` (fs/orangefs/
/// orangefs-mod.c), `aufs` (aufs' include/uapi/linux/aufs_type.h) and
/// `vboxsf` (fs/vboxsf/super.c); the others are by magic only.
///
/// ADR-110 D8 adds shiftfs, the patch Ubuntu's kernels carried: both from
/// Ubuntu's jammy kernel tree, `SHIFTFS_MAGIC` in its
/// include/uapi/linux/magic.h and the name in its fs/shiftfs.c. Mounted
/// with `passthrough=1` or `3`, as LXD did, it answers `statfs` with its
/// lower file system's type, so there only the name in mountinfo tells.
pub const NOT_LOCAL_FILE_SYSTEMS: [(u64, &[&str], &str, bool); 28] = [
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
    (
        0x6a65_6a62,
        &["shiftfs"],
        "shiftfs, a stacking file system",
        true,
    ),
];

/// The attributes in which Linux file systems show an ACL beyond the mode
/// bits: the POSIX access ACL of a file or directory and the default ACL a
/// directory hands to what is made in it, then the NFSv4 ACL of an NFS
/// file (`fs/nfs/nfs4proc.c`) and the Windows security descriptor of a
/// CIFS/SMB file (`fs/smb/client/xattr.c`), which those clients show under
/// these names while they answer the POSIX ones with `EOPNOTSUPP`.
pub const ACL_NAMES: [&str; 4] = [
    "system.posix_acl_access",
    "system.posix_acl_default",
    "system.nfs4_acl",
    "system.cifs_acl",
];

/// The names of [`ACL_NAMES`] that `file` carries, in that order, read
/// from the descriptor (`fgetxattr` with an empty buffer, which gives the
/// size of a value and copies nothing). A name the file system does not
/// know (`ENOTSUP`) is not carried, and neither is an attribute that is
/// absent (`ENODATA`). Linux stores no POSIX access ACL for a file whose
/// ACL is its mode alone, so a POSIX name here means an entry the mode
/// bits do not show; the NFSv4 and CIFS names are shown for every file of
/// such a mount, so a caller that must know who can read a file refuses
/// one that carries them (ADR-106, D9).
pub fn acl_names(file: BorrowedFd<'_>) -> Result<Vec<&'static str>> {
    let mut found = Vec::new();
    for name in ACL_NAMES {
        let c_name = CString::new(name).map_err(|_| Error::Nul("xattr name"))?;
        // SAFETY: file is an open descriptor and c_name is NUL-terminated,
        // both alive for the call; with a null buffer of size 0
        // fgetxattr writes nothing and returns the value's size.
        let n =
            unsafe { libc::fgetxattr(file.as_raw_fd(), c_name.as_ptr(), std::ptr::null_mut(), 0) };
        if n >= 0 {
            found.push(name);
            continue;
        }
        match Error::last("fgetxattr") {
            Error::Sys { errno, .. }
                if errno == libc::ENODATA
                    || errno == libc::ENOTSUP
                    || errno == libc::EOPNOTSUPP =>
            {
                continue;
            }
            e => return Err(e),
        }
    }
    Ok(found)
}

/// The id of the mount `path` is on: `statx`'s `stx_mnt_id`, the number
/// the first field of `/proc/self/mountinfo` gives the same mount (Linux
/// 5.8; the floor is 6.1). With its line the caller knows the file
/// system and the directory of it that the mount shows, which a path
/// alone does not tell where a bind mount lies (the CLI's directories
/// apart, ADR-095). A symlink at the end is not followed: the caller
/// passes a resolved path. An id is reused once its mount is gone, so it
/// says something only next to a mountinfo read at about the same time.
pub fn mount_id(path: &std::path::Path) -> Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Nul("a path"))?;
    // SAFETY: an all-zero statx is valid storage for statx to fill.
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: c is NUL-terminated and stx is valid storage, both alive for
    // the call.
    let rc = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            c.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_MNT_ID,
            &mut stx,
        )
    };
    if rc < 0 {
        return Err(Error::last("statx"));
    }
    if stx.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(Error::Sys {
            call: "statx(STATX_MNT_ID)",
            errno: libc::ENOSYS,
        });
    }
    Ok(stx.stx_mnt_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
    use std::path::PathBuf;

    /// A fresh directory next to the test binary, on the target
    /// directory's file system, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let exe = std::env::current_exe().expect("current_exe");
            let dir = exe
                .parent()
                .expect("the test binary's directory")
                .join(format!("boneli-sys-fs-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).expect("create the scratch directory");
            Scratch(dir)
        }

        fn fd(&self) -> OwnedFd {
            std::fs::File::open(&self.0)
                .expect("open the scratch")
                .into()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            crate::test_guard::remove_tree(&self.0);
        }
    }

    /// Writes `line` to stderr, which libtest does not capture, so a run
    /// shows it without `--nocapture`.
    fn report(line: &str) {
        use std::io::Write;
        // A failed write to stderr leaves nothing to report to.
        let _ = writeln!(std::io::stderr(), "boneli-sys test: {line}");
    }

    /// Reports that `test` did not run its checks, and why.
    fn skip(test: &str, reason: &str) {
        report(&format!("{test}: skipped: {reason}"));
    }

    /// Why the file system cannot show delayed allocation, from the first
    /// [`delayed_allocation`] answer on a file just written: `None` when it
    /// can (`Ok(true)`); a reason for `Ok(false)` (ext4 with `nodelalloc`,
    /// `data=journal` or `inline_data`, ZFS) and for a file system without
    /// FIEMAP (EOPNOTSUPP from tmpfs and ZFS); any other error is returned
    /// as it is, never a skip. ENOTTY is one of them: it answers an ioctl
    /// number the kernel does not know, so a wrong `FS_IOC_FIEMAP` fails.
    fn fiemap_gap(first: Result<bool>) -> Result<Option<String>> {
        match first {
            Ok(true) => Ok(None),
            Ok(false) => Ok(Some(
                "the file system reports no delayed allocation".to_string(),
            )),
            Err(Error::Sys {
                errno: libc::EOPNOTSUPP,
                ..
            }) => Ok(Some("the file system has no FIEMAP".to_string())),
            Err(e) => Err(e),
        }
    }

    /// A file just written is held as delayed allocation until it is
    /// written back, and is not after `fsync`; several extents are walked.
    /// Runs on the target directory's file system (ext4 on CI, btrfs on the
    /// dev host); where that file system cannot show delayed allocation
    /// (ZFS, tmpfs, ext4 with `nodelalloc`, `data=journal` or
    /// `inline_data`), the first answer says so and the test reports a skip
    /// instead of failing. CI requires the `ran` line (`ci.yml`).
    #[test]
    fn delayed_allocation_follows_the_write_back() {
        use std::io::Write;
        const TEST: &str = "delayed_allocation_follows_the_write_back";
        let s = Scratch::new("fiemap");
        let mut probe = std::fs::File::create(s.0.join("probe")).expect("create");
        probe.write_all(b"x").expect("write");
        if let Some(reason) = fiemap_gap(delayed_allocation(probe.as_fd())).expect("fiemap") {
            skip(TEST, &reason);
            return;
        }
        let empty = std::fs::File::create(s.0.join("empty")).expect("create");
        assert!(!delayed_allocation(empty.as_fd()).expect("fiemap"));
        let mut file = std::fs::File::create(s.0.join("data")).expect("create");
        file.write_all(b"pod name file\n").expect("write");
        assert!(delayed_allocation(file.as_fd()).expect("fiemap"));
        file.sync_all().expect("fsync");
        assert!(!delayed_allocation(file.as_fd()).expect("fiemap"));
        // A written-back start, then data far behind it: more than one
        // extent, the last of them delayed.
        let mut sparse = std::fs::File::create(s.0.join("sparse")).expect("create");
        sparse.write_all(&[1u8; 8192]).expect("write");
        sparse.sync_all().expect("fsync");
        std::io::Seek::seek(&mut sparse, std::io::SeekFrom::Start(64 << 20)).expect("seek");
        sparse.write_all(&[2u8; 8192]).expect("write");
        assert!(delayed_allocation(sparse.as_fd()).expect("fiemap"));
        sparse.sync_all().expect("fsync");
        assert!(!delayed_allocation(sparse.as_fd()).expect("fiemap"));
        report(&format!("{TEST}: ran"));
    }

    /// The table of [`fiemap_gap`]: only a first answer of `false` or a
    /// file system without FIEMAP is a skip; any other error stays an
    /// error, so a real failure never hides as a skip.
    #[test]
    fn fiemap_gap_is_decided_by_the_first_answer() {
        let sys = |errno| {
            Err(Error::Sys {
                call: "ioctl(FS_IOC_FIEMAP)",
                errno,
            })
        };
        assert!(matches!(fiemap_gap(Ok(true)), Ok(None)));
        assert!(matches!(
            fiemap_gap(Ok(false)),
            Ok(Some(r)) if r == "the file system reports no delayed allocation"
        ));
        assert!(matches!(
            fiemap_gap(sys(libc::EOPNOTSUPP)),
            Ok(Some(r)) if r == "the file system has no FIEMAP"
        ));
        for errno in [
            libc::ENOTTY,
            libc::EIO,
            libc::EBADF,
            libc::EFAULT,
            libc::EINVAL,
        ] {
            assert!(
                matches!(
                    fiemap_gap(sys(errno)),
                    Err(Error::Sys { errno: e, .. }) if e == errno
                ),
                "errno {errno}"
            );
        }
        assert!(matches!(
            fiemap_gap(Err(Error::TooManyEntries { max: 1 })),
            Err(Error::TooManyEntries { max: 1 })
        ));
    }

    /// [`extent_count`] writes a file back and counts the extents it
    /// became (ADR-064): none for an empty file, one for 8 KiB just
    /// written, which is no longer held as delayed allocation after the
    /// count, and two for two such ranges with a hole of 64 MiB between
    /// them. Runs on the target directory's file system; where it has no
    /// FIEMAP the answer is `None` and the test reports a skip. CI requires
    /// the `ran` line (`ci.yml`).
    #[test]
    fn extent_count_writes_back_and_counts() {
        use std::io::Write;
        const TEST: &str = "extent_count_writes_back_and_counts";
        let s = Scratch::new("extents");
        let empty = std::fs::File::create(s.0.join("empty")).expect("create");
        match extent_count(empty.as_fd()).expect("fiemap") {
            None => {
                skip(TEST, "the file system has no FIEMAP");
                return;
            }
            Some(n) => assert_eq!(n, 0, "an empty file"),
        }
        let mut file = std::fs::File::create(s.0.join("data")).expect("create");
        file.write_all(&[1u8; 8192]).expect("write");
        assert_eq!(extent_count(file.as_fd()).expect("fiemap"), Some(1));
        assert!(!delayed_allocation(file.as_fd()).expect("fiemap"));
        let mut sparse = std::fs::File::create(s.0.join("sparse")).expect("create");
        sparse.write_all(&[1u8; 8192]).expect("write");
        std::io::Seek::seek(&mut sparse, std::io::SeekFrom::Start(64 << 20)).expect("seek");
        sparse.write_all(&[2u8; 8192]).expect("write");
        assert_eq!(extent_count(sparse.as_fd()).expect("fiemap"), Some(2));
        assert!(!delayed_allocation(sparse.as_fd()).expect("fiemap"));
        report(&format!("{TEST}: ran"));
    }

    /// A file system without FIEMAP (`/dev/shm`, tmpfs on common hosts)
    /// fails with the call and EOPNOTSUPP, which [`fiemap_gap`]
    /// names as a skip and [`extent_count`] answers with `None`. Where
    /// `/dev/shm` is missing or answers FIEMAP, there is nothing to check.
    #[test]
    fn fiemap_gap_names_a_file_system_without_fiemap() {
        let Ok(shm) = std::fs::File::open("/dev/shm") else {
            return;
        };
        if let Ok(None) = extent_count(shm.as_fd()) {
            assert!(delayed_allocation(shm.as_fd()).is_err());
        }
        match delayed_allocation(shm.as_fd()) {
            Ok(_) => {}
            Err(e) => {
                assert!(
                    matches!(
                        e,
                        Error::Sys {
                            call: "ioctl(FS_IOC_FIEMAP)",
                            errno: libc::EOPNOTSUPP,
                        }
                    ),
                    "{e:?}"
                );
                assert!(matches!(fiemap_gap(Err(e)), Ok(Some(_))));
            }
        }
    }

    fn errno_of(r: Result<OwnedFd>) -> i32 {
        match r {
            Err(Error::Sys {
                call: "openat2(beneath)",
                errno,
            }) => errno,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn open_beneath_follows_nothing() {
        let s = Scratch::new("follow");
        std::fs::create_dir(s.0.join("d")).expect("mkdir");
        std::fs::write(s.0.join("d/f"), b"x").expect("write");
        symlink("f", s.0.join("d/rel")).expect("symlink");
        symlink("/etc/hostname", s.0.join("abs")).expect("symlink");
        symlink("d", s.0.join("dirlink")).expect("symlink");
        let root = s.fd();
        let dir = root.as_fd();
        assert!(open_beneath(dir, b"d/f", Open::Read).is_ok());
        assert!(open_beneath(dir, b"d", Open::Directory).is_ok());
        // A symlink at the end, relative or absolute, and at a parent.
        assert_eq!(
            errno_of(open_beneath(dir, b"d/rel", Open::Read)),
            libc::ELOOP
        );
        assert_eq!(errno_of(open_beneath(dir, b"abs", Open::Read)), libc::ELOOP);
        assert_eq!(
            errno_of(open_beneath(dir, b"dirlink/f", Open::Path)),
            libc::ELOOP
        );
        // As a directory, a symlink at the end is ENOTDIR: the kernel
        // checks O_DIRECTORY on the link itself.
        assert_eq!(
            errno_of(open_beneath(dir, b"dirlink", Open::Directory)),
            libc::ENOTDIR
        );
        // As itself with O_PATH, and its target read raw.
        let link = open_beneath(dir, b"abs", Open::Path).expect("the link itself");
        assert_eq!(read_link(link.as_fd()).expect("readlink"), b"/etc/hostname");
        let file = open_beneath(dir, b"d/f", Open::Path).expect("O_PATH");
        match read_link(file.as_fd()) {
            Err(Error::Sys {
                call: "readlinkat",
                errno: libc::ENOENT,
            }) => {}
            other => panic!("a file is no symlink: {other:?}"),
        }
        // Read opens a directory too: what it opened is the caller's fstat.
        assert!(open_beneath(dir, b"d", Open::Read).is_ok());
        assert_eq!(
            errno_of(open_beneath(dir, b"d/f", Open::Directory)),
            libc::ENOTDIR
        );
        assert_eq!(
            errno_of(open_beneath(dir, b"d/f/x", Open::Path)),
            libc::ENOTDIR
        );
        assert_eq!(
            errno_of(open_beneath(dir, b"none", Open::Path)),
            libc::ENOENT
        );
    }

    /// `RESOLVE_BENEATH` and `RESOLVE_NO_MAGICLINKS` change nothing a
    /// test can see while the path check refuses `..` and absolute paths
    /// and `RESOLVE_NO_SYMLINKS` refuses every symlink, magic links
    /// included; they stay as the second layer, pinned here.
    #[test]
    fn every_open_sets_all_four_resolve_flags() {
        assert_eq!(
            RESOLVE,
            libc::RESOLVE_BENEATH
                | libc::RESOLVE_NO_SYMLINKS
                | libc::RESOLVE_NO_MAGICLINKS
                | libc::RESOLVE_NO_XDEV
        );
    }

    #[test]
    fn met_names_the_errno() {
        let sys = |errno| Error::Sys {
            call: "openat2(beneath)",
            errno,
        };
        for (errno, met) in [
            (libc::ENOENT, Met::Nothing),
            (libc::ENOTDIR, Met::NotADirectory),
            (libc::ELOOP, Met::Symlink),
            (libc::EXDEV, Met::MountPoint),
            (libc::EACCES, Met::Denied),
            (libc::EIO, Met::Other),
        ] {
            assert_eq!(Met::of(&sys(errno)), met, "{errno}");
        }
        assert_eq!(Met::of(&Error::TooManyEntries { max: 1 }), Met::Other);
    }

    #[test]
    fn open_beneath_refuses_paths_before_any_call() {
        let s = Scratch::new("paths");
        let root = s.fd();
        for bad in [
            &b""[..],
            b"/etc",
            b"a\0b",
            b"..",
            b"a/../b",
            b"./a",
            b"a//b",
            b"a/",
        ] {
            assert!(
                matches!(
                    open_beneath(root.as_fd(), bad, Open::Path),
                    Err(Error::InvalidBeneathPath(_))
                ),
                "{bad:?}"
            );
        }
    }

    /// A mount point is EXDEV, at the end and in the middle: `/proc` is a
    /// mount of its own on every Linux host.
    #[test]
    fn open_beneath_crosses_no_mount() {
        let root: OwnedFd = std::fs::File::open("/").expect("/").into();
        for path in [&b"proc"[..], b"proc/self"] {
            assert_eq!(
                errno_of(open_beneath(root.as_fd(), path, Open::Path)),
                libc::EXDEV,
                "{path:?}"
            );
        }
    }

    /// A FIFO opens without a writer under both modes that may meet it.
    #[test]
    fn fifo_opens_without_blocking() {
        let s = Scratch::new("fifo");
        crate::make_fifo(&s.0.join("p"), 0o644).expect("mkfifo");
        let root = s.fd();
        assert!(open_beneath(root.as_fd(), b"p", Open::Path).is_ok());
        assert!(open_beneath(root.as_fd(), b"p", Open::Read).is_ok());
    }

    #[test]
    fn unreadable_is_eacces() {
        let s = Scratch::new("mode");
        std::fs::write(s.0.join("f"), b"x").expect("write");
        std::fs::create_dir(s.0.join("d")).expect("mkdir");
        for name in ["f", "d"] {
            std::fs::set_permissions(s.0.join(name), std::fs::Permissions::from_mode(0o000))
                .expect("chmod 0");
        }
        let root = s.fd();
        assert_eq!(
            errno_of(open_beneath(root.as_fd(), b"f", Open::Read)),
            libc::EACCES
        );
        assert_eq!(
            errno_of(open_beneath(root.as_fd(), b"d", Open::Directory)),
            libc::EACCES
        );
    }

    #[test]
    fn read_dir_lists_up_to_its_cap() {
        let s = Scratch::new("dents");
        // Long names, so the 500 entries take several reads.
        let mut want: Vec<Vec<u8>> = (0..500)
            .map(|i| format!("{i:0>250}").into_bytes())
            .collect();
        for name in &want {
            std::fs::write(s.0.join(std::str::from_utf8(name).expect("ascii")), b"")
                .expect("write");
        }
        let dir = open_beneath(s.fd().as_fd(), b".", Open::Directory);
        assert!(dir.is_err(), "`.` is refused");
        let dir: OwnedFd = std::fs::File::open(&s.0).expect("open").into();
        let mut got = read_dir(dir.as_fd(), 500).expect("exactly the cap");
        got.sort();
        want.sort();
        assert_eq!(got, want);
        // Read again from the start, through the same descriptor.
        assert_eq!(read_dir(dir.as_fd(), 500).expect("again").len(), 500);
        assert!(matches!(
            read_dir(dir.as_fd(), 499),
            Err(Error::TooManyEntries { max: 499 })
        ));
        let empty = Scratch::new("empty");
        let fd = empty.fd();
        assert_eq!(
            read_dir(fd.as_fd(), 0).expect("empty"),
            Vec::<Vec<u8>>::new()
        );
    }

    #[test]
    fn malformed_records_are_eio() {
        // A record shorter than its header, one longer than the chunk, one
        // without a NUL in its name.
        let mut ok = vec![0u8; 24];
        ok[16..18].copy_from_slice(&24u16.to_ne_bytes());
        ok[19] = b'a';
        assert_eq!(records(&ok).expect("one record"), vec![&b"a"[..]]);
        for bad in [
            {
                let mut r = ok.clone();
                r[16..18].copy_from_slice(&19u16.to_ne_bytes());
                r
            },
            {
                let mut r = ok.clone();
                r[16..18].copy_from_slice(&25u16.to_ne_bytes());
                r
            },
            {
                let mut r = ok.clone();
                for b in &mut r[19..] {
                    *b = b'a';
                }
                r
            },
            ok[..17].to_vec(),
        ] {
            assert!(
                matches!(
                    records(&bad),
                    Err(Error::Sys {
                        call: "getdents64",
                        errno: libc::EIO
                    })
                ),
                "{bad:?}"
            );
        }
    }

    /// `/proc` is mounted `noexec` on every Linux host; the target
    /// directory, where the tests run from, is not.
    #[test]
    fn noexec_mounts_are_seen() {
        assert!(mounted_noexec(std::path::Path::new("/proc/self/stat")).expect("statvfs /proc"));
        let scratch = Scratch::new("noexec");
        let file = scratch.0.join("file");
        std::fs::write(&file, b"").expect("write");
        assert!(!mounted_noexec(&file).expect("statvfs scratch"));
        assert!(matches!(
            mounted_noexec(&scratch.0.join("missing")),
            Err(Error::Sys {
                call: "statvfs",
                errno: libc::ENOENT
            })
        ));
        assert!(matches!(
            mounted_noexec(std::path::Path::new("/a\0b")),
            Err(Error::Nul(_))
        ));
    }

    /// The mode a directory has for this user decides, unless this user is
    /// root: then, as for the kernel itself, making an entry is the measure.
    #[test]
    fn writable_dirs_are_told() {
        let scratch = Scratch::new("access");
        let dir = scratch.0.join("dir");
        std::fs::create_dir(&dir).expect("mkdir");
        let link = scratch.0.join("link");
        symlink(&dir, &link).expect("symlink");
        // SAFETY: geteuid has no preconditions and cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        for (mode, ok) in [
            (0o700, true),
            (0o300, true),
            (0o500, false),
            (0o600, false),
            (0o000, false),
        ] {
            let chmod = |mode| {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))
                    .expect("chmod");
            };
            chmod(mode);
            let got = check_dir_writable(&dir);
            let through = check_dir_writable(&link);
            let made = std::fs::create_dir(dir.join("new"));
            let _ = std::fs::remove_dir(dir.join("new"));
            chmod(0o700);
            assert_eq!(got.is_ok(), made.is_ok(), "{mode:o}: {got:?}, {made:?}");
            assert_eq!(got.is_ok(), ok || root, "{mode:o}: {got:?}");
            assert_eq!(through.is_ok(), got.is_ok(), "{mode:o}: {through:?}");
            if let Err(e) = got {
                assert!(
                    matches!(
                        e,
                        Error::Sys {
                            call: "faccessat",
                            errno: libc::EACCES
                        }
                    ),
                    "{mode:o}: {e:?}"
                );
            }
        }
        assert!(matches!(
            check_dir_writable(&scratch.0.join("missing")),
            Err(Error::Sys {
                call: "faccessat",
                errno: libc::ENOENT
            })
        ));
        assert!(matches!(
            check_dir_writable(std::path::Path::new("/a\0b")),
            Err(Error::Nul(_))
        ));
    }

    /// One file system, one id, followed through a symlink; procfs has
    /// another; a missing path and a NUL are errors.
    #[test]
    fn file_system_ids_are_read() {
        let scratch = Scratch::new("fsid");
        let dir = scratch.0.join("dir");
        std::fs::create_dir(&dir).expect("mkdir");
        let link = scratch.0.join("link");
        symlink(&dir, &link).expect("symlink");
        let id = file_system_id(&scratch.0).expect("statfs scratch");
        assert_eq!(file_system_id(&dir).expect("statfs dir"), id);
        assert_eq!(file_system_id(&link).expect("statfs link"), id);
        // Before Linux 6.7 `simple_statfs` (proc) reports an id of 0, and so
        // do NFS, FUSE, virtiofs and 9p there, so two different file systems
        // can both read 0; compare only when the scratch id is set.
        let proc_id = file_system_id(std::path::Path::new("/proc/self")).expect("statfs /proc");
        if id != 0 {
            assert_ne!(proc_id, id);
        }
        assert!(matches!(
            file_system_id(&scratch.0.join("missing")),
            Err(Error::Sys {
                call: "statfs",
                errno: libc::ENOENT
            })
        ));
        assert!(matches!(
            file_system_id(std::path::Path::new("/a\0b")),
            Err(Error::Nul(_))
        ));
    }

    /// procfs reads `PROC_SUPER_MAGIC` (0x9fa0), a directory and a file of
    /// one file system read one type, which is not procfs's.
    #[test]
    fn file_system_types_are_read() {
        let proc = std::fs::File::open("/proc/self/stat").expect("open /proc");
        assert_eq!(
            file_system_type(proc.as_fd()).expect("fstatfs /proc"),
            0x9fa0
        );
        let scratch = Scratch::new("fstype");
        let file = scratch.0.join("file");
        std::fs::write(&file, b"x").expect("write");
        let dir = scratch.fd();
        let kind = file_system_type(dir.as_fd()).expect("fstatfs scratch");
        let opened = std::fs::File::open(&file).expect("open file");
        assert_eq!(
            file_system_type(opened.as_fd()).expect("fstatfs file"),
            kind
        );
        assert_ne!(kind, 0x9fa0);
    }

    /// A FIFO without a writer opens at once and says what it is; a
    /// regular file reads as ever.
    #[test]
    fn nonblocking_open_does_not_wait() {
        let s = Scratch::new("nonblocking");
        let fifo = s.0.join("fifo");
        let c = CString::new(fifo.as_os_str().as_encoded_bytes()).expect("no NUL");
        // SAFETY: c is a NUL-terminated path for the call's duration.
        let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo");
        let file = open_read_nonblocking(&fifo).expect("open");
        assert!(file.metadata().expect("fstat").file_type().is_fifo());
        let plain = s.0.join("plain");
        std::fs::write(&plain, b"bytes").expect("write");
        let mut text = Vec::new();
        std::io::Read::read_to_end(&mut open_read_nonblocking(&plain).expect("open"), &mut text)
            .expect("read");
        assert_eq!(text, b"bytes");
    }

    /// The id `statx` gives is the first field of the mountinfo line of the
    /// mount: `/proc` and the root here are mounts of their own, and a
    /// symlink at the end is not followed: one to `/proc` is on the
    /// scratch directory's mount.
    #[test]
    fn mount_ids_match_mountinfo() {
        let text = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        let ids_at = |point: &str| -> Vec<u64> {
            text.lines()
                .filter(|l| l.split(' ').nth(4) == Some(point))
                .map(|l| {
                    l.split(' ')
                        .next()
                        .and_then(|f| f.parse().ok())
                        .expect("an id")
                })
                .collect()
        };
        for point in ["/proc", "/"] {
            let id = mount_id(std::path::Path::new(point)).expect("statx");
            assert!(ids_at(point).contains(&id), "{point}: {id}");
        }
        let proc = mount_id(std::path::Path::new("/proc")).expect("statx");
        let s = Scratch::new("mount-id");
        let link = s.0.join("link");
        symlink("/proc", &link).expect("symlink");
        assert_ne!(mount_id(&link).expect("statx"), proc);
        assert_eq!(
            mount_id(&link).expect("statx"),
            mount_id(&s.0).expect("statx")
        );
        assert_ne!(mount_id(std::path::Path::new("/")).expect("statx"), proc);
        assert!(matches!(
            mount_id(std::path::Path::new("/a\0b")),
            Err(Error::Nul(_))
        ));
        assert!(mount_id(std::path::Path::new("/no-such-boneli-dir")).is_err());
    }
}
