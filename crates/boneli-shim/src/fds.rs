//! The shim's own descriptors where its domain cannot refuse `truncate`
//! (ADR-050, D5; Landlock ABI 2, which Linux 6.1 has). The program gets
//! only the standard three from the shim, but every process of the exec
//! can open the shim's descriptors again through `/proc/1/fd/<n>`, and its
//! own through `/proc/self/fd/<n>`. A regular file or a directory there
//! that lies outside the container's tree matches no rule, so the domain
//! refuses opening it for reading or writing; below ABI 3 it does not
//! refuse `truncate(2)` of it, which would empty a host file handed in
//! read-only. So below ABI 3 the shim refuses to start unless every
//! descriptor it holds before it opens its own is a pipe, a socket or a
//! character device, which `truncate` cannot change. The adapter hands an
//! exec the container's `/dev/null` for input and pipes for output, all
//! of kinds this rule admits, and nothing else (ADR-042, D3; ADR-060, D5).

use std::fmt;
use std::fs::{self, FileType};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};

/// What a descriptor is open on, as far as `truncate` is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A pipe or FIFO.
    Fifo,
    /// A socket.
    Socket,
    /// A character device.
    CharDevice,
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A block device, a symlink or what has no file type.
    Other,
}

impl Kind {
    /// The kind of a file type.
    pub fn of(file_type: FileType) -> Kind {
        if file_type.is_fifo() {
            Kind::Fifo
        } else if file_type.is_socket() {
            Kind::Socket
        } else if file_type.is_char_device() {
            Kind::CharDevice
        } else if file_type.is_file() {
            Kind::File
        } else if file_type.is_dir() {
            Kind::Directory
        } else {
            Kind::Other
        }
    }

    /// Whether `truncate` through a magic link to it changes nothing.
    fn harmless(self) -> bool {
        matches!(self, Kind::Fifo | Kind::Socket | Kind::CharDevice)
    }
}

/// A descriptor the shim refuses to hold below ABI 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdError {
    /// Its number.
    pub fd: i32,
    /// What it is open on.
    pub kind: Kind,
}

impl fmt::Display for FdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            Kind::File => "a regular file",
            Kind::Directory => "a directory",
            _ => "neither a pipe, a socket nor a character device",
        };
        write!(
            f,
            "descriptor {} is {what}; below Landlock ABI 3 the domain cannot refuse truncating \
             a file through /proc/self/fd, so the shim holds pipes, sockets and character \
             devices only",
            self.fd
        )
    }
}

/// Checks `fds`, each a descriptor number and its kind.
pub fn check(fds: &[(i32, Kind)]) -> Result<(), FdError> {
    match fds.iter().find(|(_, kind)| !kind.harmless()) {
        Some(&(fd, kind)) => Err(FdError { fd, kind }),
        None => Ok(()),
    }
}

/// The descriptors this process holds and what each is open on, except
/// `skip` (the shim's own `signalfd`) and the one the listing itself
/// opens on `/proc/self/fd`.
pub fn held(skip: i32) -> io::Result<Vec<(i32, Kind)>> {
    let listing = fs::metadata("/proc/self/fd")?;
    let mut out = Vec::new();
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        if fd == skip {
            continue;
        }
        // `stat` follows the magic link to what the descriptor is open on.
        let target = match fs::metadata(entry.path()) {
            Ok(target) => target,
            // Closed since the listing was read: the listing's own, gone.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if target.is_dir() && (target.dev(), target.ino()) == (listing.dev(), listing.ino()) {
            continue;
        }
        out.push((fd, Kind::of(target.file_type())));
    }
    out.sort_unstable_by_key(|(fd, _)| *fd);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn kinds() {
        assert_eq!(check(&[]), Ok(()));
        assert_eq!(
            check(&[(0, Kind::Fifo), (1, Kind::Socket), (2, Kind::CharDevice)]),
            Ok(())
        );
        for kind in [Kind::File, Kind::Directory, Kind::Other] {
            let got = check(&[(0, Kind::Fifo), (1, kind), (2, Kind::File)]);
            assert_eq!(got, Err(FdError { fd: 1, kind }));
        }
        let message = FdError {
            fd: 0,
            kind: Kind::File,
        }
        .to_string();
        assert!(message.starts_with("descriptor 0 is a regular file; below Landlock ABI 3"));
    }

    #[test]
    fn what_this_process_holds() {
        // Descriptors of every kind, opened here, are seen with their kind;
        // the listing's own descriptor is not.
        let dir = crate::test_dir("fds");
        let file = fs::File::create(dir.join("f")).expect("a file");
        let directory = fs::File::open(&dir).expect("a directory");
        let (pipe, _writer) = io::pipe().expect("a pipe");
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let null = fs::File::open("/dev/null").expect("/dev/null");
        let held = held(-1).expect("the listing");
        let kind = |fd: i32| held.iter().find(|(n, _)| *n == fd).map(|(_, k)| *k);
        assert_eq!(kind(file.as_raw_fd()), Some(Kind::File));
        assert_eq!(kind(directory.as_raw_fd()), Some(Kind::Directory));
        assert_eq!(kind(pipe.as_raw_fd()), Some(Kind::Fifo));
        assert_eq!(kind(socket.as_raw_fd()), Some(Kind::Socket));
        assert_eq!(kind(null.as_raw_fd()), Some(Kind::CharDevice));
        // `skip` leaves one out.
        let skipped = super::held(file.as_raw_fd()).expect("the listing");
        assert!(skipped.iter().all(|(n, _)| *n != file.as_raw_fd()));
        let _ = fs::remove_dir_all(&dir);
    }
}
