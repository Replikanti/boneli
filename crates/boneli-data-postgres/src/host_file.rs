//! A registered dump on the runner's host, opened and read in transport
//! chunks (ADR-056, D2).
//!
//! The file is the operator's, at a path the operator wrote; the rules
//! keep that path from meaning anything else by the time it is read. No
//! mount on the way may be a network or FUSE file system, so the walk
//! never waits on a server, and the one the dump sits on may not stack
//! either. The path must be its own canonical path,
//! so no symlink at it or above it, no `.` or `..` and no trailing `/`;
//! its directories must pass the store roots' ancestor rule (owned by
//! root or the runner, not writable by group or others unless sticky), so
//! no one else can rename a directory or a file into its place after the
//! check; the file must be a regular file owned by root or the runner and
//! not writable by group or others (the shim's rules, ADR-050 D4). It is
//! opened in its directory with `O_NOFOLLOW | O_NONBLOCK`, so a symlink
//! swapped in after the check fails the open and a FIFO returns at once;
//! the open file must be the inode checked, of exactly the registered
//! size, on a file system that is not refused by its `f_type`. At most
//! one chunk is held in memory.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use boneli_sys::fs::{Met, Open};

use crate::config::RegisteredDump;
use crate::host::{Mount, refused_magic, refused_on_the_way};
use crate::transport::CHUNK_BYTES;

/// How many chunks `bytes` bytes take: `⌈bytes / CHUNK_BYTES⌉`.
pub(crate) fn chunk_count(bytes: u64) -> u64 {
    bytes.div_ceil(CHUNK_BYTES as u64)
}

/// Opens the registered file under the rules above; the problem in words
/// otherwise. `mounts` is the runner's mountinfo.
pub(crate) fn open(dump: &RegisteredDump, mounts: &[Mount]) -> Result<Chunks<File>, String> {
    open_with(dump, mounts, file_system_type, || {})
}

/// The `f_type` of the file system `file` is on.
fn file_system_type(file: &File) -> Result<u64, String> {
    boneli_sys::fs::file_system_type(file.as_fd()).map_err(|e| e.to_string())
}

/// Whether a file owned by `owner` with `mode` is refused for the runner
/// `runner`: the shim's rule (ADR-050, D4), so no other user can change
/// the file the operator registered.
fn owner_problem(owner: u32, mode: u32, runner: u32) -> Option<&'static str> {
    if owner != 0 && owner != runner {
        return Some("must be owned by root or the runner's user");
    }
    if mode & 0o022 != 0 {
        return Some("must not be writable by group or others");
    }
    None
}

/// [`open`] with the file-system type read by `fs_type` and `before_open`
/// run between the checks and the open, so a test can stand in for a
/// network file system and swap the path in that window.
pub(crate) fn open_with(
    dump: &RegisteredDump,
    mounts: &[Mount],
    fs_type: impl Fn(&File) -> Result<u64, String>,
    before_open: impl FnOnce(),
) -> Result<Chunks<File>, String> {
    let path = dump.path.as_path();
    let shown = || path.display().to_string();
    if let Some(problem) = refused_on_the_way(mounts, path) {
        return Err(format!("{}: {problem}", shown()));
    }
    let canonical = fs::canonicalize(path).map_err(|e| format!("{}: {e}", shown()))?;
    // Bytes, not `Path`'s equality, which skips `.` components and a
    // trailing `/`.
    if canonical.as_os_str() != path.as_os_str() {
        return Err(format!(
            "{} is not its own canonical path ({}): a symlink, `.`, `..` or a trailing / \
             in it is refused",
            shown(),
            canonical.display()
        ));
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(format!("{} is not a regular file", shown()));
    };
    boneli_private_dir::check_ancestor_dirs(parent).map_err(|e| match e {
        boneli_private_dir::Error::Rule { path: at, reason } => format!(
            "{}: the directory {} breaks the ancestor rule: {reason}",
            shown(),
            at.display()
        ),
        boneli_private_dir::Error::Io { path: at, source } => {
            format!("{}: {}: {source}", shown(), at.display())
        }
    })?;
    let before = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", shown()))?;
    if !before.file_type().is_file() {
        return Err(format!("{} is not a regular file", shown()));
    }
    let runner = fs::metadata(Path::new("/proc/self"))
        .map_err(|e| format!("/proc/self: {e}"))?
        .uid();
    if let Some(reason) = owner_problem(before.uid(), before.mode(), runner) {
        return Err(format!("{} {reason}", shown()));
    }
    before_open();
    let dir = File::open(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    let file = boneli_sys::fs::open_beneath(dir.as_fd(), name.as_bytes(), Open::Read)
        .map(File::from)
        .map_err(|e| match Met::of(&e) {
            Met::Symlink => format!(
                "{} became a symlink after its check, and is not followed",
                shown()
            ),
            _ => format!("{}: {e}", shown()),
        })?;
    let after = file.metadata().map_err(|e| format!("{}: {e}", shown()))?;
    if !after.file_type().is_file() || (after.dev(), after.ino()) != (before.dev(), before.ino()) {
        return Err(format!(
            "{} changed between its check and its open",
            shown()
        ));
    }
    if after.len() != dump.bytes {
        return Err(format!(
            "{} holds {} bytes, registered {}",
            shown(),
            after.len(),
            dump.bytes
        ));
    }
    let magic = fs_type(&file).map_err(|e| format!("{}: {e}", shown()))?;
    if let Some(what) = refused_magic(magic) {
        return Err(format!(
            "{} is on {what} (f_type {magic:#x}), and a dump must be on a local file system",
            shown()
        ));
    }
    Ok(Chunks::new(file, dump.bytes))
}

/// A file read in chunks of [`CHUNK_BYTES`]: every chunk is full but the
/// last, whatever the reads return.
pub(crate) struct Chunks<R> {
    reader: R,
    /// The bytes still to come.
    left: u64,
    /// The registered size.
    total: u64,
}

impl<R: Read> Chunks<R> {
    pub(crate) fn new(reader: R, bytes: u64) -> Chunks<R> {
        Chunks {
            reader,
            left: bytes,
            total: bytes,
        }
    }

    /// The next chunk, `None` after the last. A file that ends early
    /// fails here, with how many bytes it held.
    pub(crate) fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, String> {
        if self.left == 0 {
            return Ok(None);
        }
        let want = usize::try_from(self.left.min(CHUNK_BYTES as u64)).unwrap_or(CHUNK_BYTES);
        let mut chunk = vec![0; want];
        let mut filled = 0;
        while filled < want {
            match self.reader.read(&mut chunk[filled..]) {
                Ok(0) => {
                    let held = self.total - self.left + filled as u64;
                    return Err(format!(
                        "the registered dump ended after {held} bytes, registered {}",
                        self.total
                    ));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("reading the registered dump: {e}")),
            }
        }
        self.left -= want as u64;
        Ok(Some(chunk))
    }

    /// After the last chunk: one more read must find the end, or the file
    /// grew while it was carried.
    pub(crate) fn finish(&mut self) -> Result<(), String> {
        let mut byte = [0u8; 1];
        loop {
            match self.reader.read(&mut byte) {
                Ok(0) => return Ok(()),
                Ok(_) => {
                    return Err(format!(
                        "the registered dump grew past {} bytes",
                        self.total
                    ));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("reading the registered dump: {e}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DumpFormat;
    use crate::transport::{chunks, encode};
    use boneli_sigstore::base64::decode;
    use std::io::Cursor;
    use std::path::{Path, PathBuf};

    fn is_canonical(path: &Path) -> bool {
        fs::canonicalize(path).is_ok_and(|c| c.as_os_str() == path.as_os_str())
    }

    /// A reader that returns at most `step` bytes per call.
    struct Short<R>(R, usize);

    impl<R: Read> Read for Short<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.1);
            self.0.read(&mut buf[..n])
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|k| (k * 31 + k / 7) as u8).collect()
    }

    fn streamed<R: Read>(mut c: Chunks<R>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(chunk) = c.next_chunk().expect("a chunk") {
            out.push(chunk);
        }
        c.finish().expect("the end");
        out
    }

    /// The chunk arithmetic of #182's plan: each streamed chunk equals the
    /// slice chunk of `chunks`, decodes through the strict decoder, and
    /// the decoded chunks joined equal the file. 1 GiB is 10,924 chunks.
    #[test]
    fn streamed_chunks_match_slice_chunks() {
        for (len, count) in [
            (1, 1),
            (98_300, 1),
            (98_301, 1),
            (98_302, 2),
            (196_602, 2),
            (196_603, 3),
        ] {
            let bytes = pattern(len);
            assert_eq!(chunk_count(len as u64), count, "{len}");
            let got = streamed(Chunks::new(Cursor::new(bytes.clone()), len as u64));
            let want: Vec<Vec<u8>> = chunks(&bytes).map(<[u8]>::to_vec).collect();
            assert_eq!(got.len() as u64, count, "{len}");
            assert_eq!(got, want, "{len}");
            let joined: Vec<u8> = got
                .iter()
                .flat_map(|c| decode(encode(c).as_bytes()).expect("decodes"))
                .collect();
            assert_eq!(joined, bytes, "{len}");
        }
        assert_eq!(1_073_741_824, 98_301 * 10_923 + 1);
        assert_eq!(chunk_count(1 << 30), 10_924);
        assert_eq!(encode(&[0xAB]), "qw==");
    }

    /// A reader that returns 1,000 bytes per call still fills every chunk.
    #[test]
    fn short_reads_still_fill_chunks() {
        let bytes = pattern(CHUNK_BYTES * 2 + 5);
        let got = streamed(Chunks::new(
            Short(Cursor::new(bytes.clone()), 1_000),
            bytes.len() as u64,
        ));
        let lengths: Vec<usize> = got.iter().map(Vec::len).collect();
        assert_eq!(lengths, [CHUNK_BYTES, CHUNK_BYTES, 5]);
        assert_eq!(got.concat(), bytes);
    }

    #[test]
    fn a_short_or_long_stream_fails() {
        let bytes = pattern(CHUNK_BYTES + 10);
        let mut short = Chunks::new(Cursor::new(bytes.clone()), bytes.len() as u64 + 1);
        assert!(short.next_chunk().expect("first").is_some());
        let e = short.next_chunk().expect_err("short");
        assert!(
            e.contains("ended after 98311 bytes, registered 98312"),
            "{e}"
        );
        let mut long = Chunks::new(Cursor::new(bytes.clone()), bytes.len() as u64 - 1);
        while long.next_chunk().expect("a chunk").is_some() {}
        let e = long.finish().expect_err("long");
        assert!(e.contains("grew past 98310 bytes"), "{e}");
    }

    /// The canonical path of a fresh scratch directory under the system's
    /// temporary directory.
    pub(crate) fn scratch(tag: &str) -> PathBuf {
        let base = fs::canonicalize(std::env::temp_dir()).expect("temp dir");
        let dir = base.join(format!(
            "boneli-data-postgres-host-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        assert!(is_canonical(&dir));
        dir
    }

    fn dump(path: PathBuf, bytes: u64) -> RegisteredDump {
        RegisteredDump {
            name: String::from("x"),
            path,
            bytes,
            sha256: "0".repeat(64),
            format: DumpFormat::Custom,
            transfer_ms: 1,
        }
    }

    /// The real `f_type` of the file system a test file is on.
    fn real_type(file: &File) -> Result<u64, String> {
        file_system_type(file)
    }

    #[test]
    fn open_reads_a_regular_file() {
        let dir = scratch("open");
        let file = dir.join("dump");
        fs::write(&file, pattern(5)).expect("write");
        let got = streamed(open(&dump(file, 5), &[]).expect("opens"));
        assert_eq!(got, [pattern(5)]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A symlink put in the file's place after the checks, to the very
    /// same inode, is not followed (review run 1, finding 2): without
    /// `O_NOFOLLOW` the inode and size compare would pass it.
    #[test]
    fn final_component_symlink_is_not_followed() {
        let dir = scratch("nofollow");
        let file = dir.join("dump");
        fs::write(&file, pattern(5)).expect("write");
        let swap = || {
            fs::rename(dir.join("dump"), dir.join("real")).expect("rename");
            std::os::unix::fs::symlink("real", dir.join("dump")).expect("symlink");
        };
        let e = open_with(&dump(file.clone(), 5), &[], real_type, swap)
            .err()
            .expect("refused");
        assert!(e.contains("became a symlink after its check"), "{e}");
        // The same swap before the checks fails the canonical path.
        let e = open(&dump(file, 5), &[]).err().expect("refused");
        assert!(e.contains("is not its own canonical path"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A parent directory swapped for a symlink to another directory
    /// holding a file of the same size, after the checks: the open sees
    /// another inode and refuses it (review run 1, finding 2). Only root
    /// or the runner can make that swap, since every directory above the
    /// file must pass the ancestor rule.
    #[test]
    fn parent_swap_is_refused() {
        let dir = scratch("parent");
        fs::create_dir(dir.join("dumps")).expect("dumps");
        fs::create_dir(dir.join("other")).expect("other");
        let file = dir.join("dumps").join("dump");
        fs::write(&file, pattern(5)).expect("write");
        fs::write(dir.join("other").join("dump"), b"other").expect("write");
        let swap = || {
            fs::rename(dir.join("dumps"), dir.join("old")).expect("rename");
            std::os::unix::fs::symlink("other", dir.join("dumps")).expect("symlink");
        };
        let e = open_with(&dump(file, 5), &[], real_type, swap)
            .err()
            .expect("refused");
        assert!(e.contains("changed between its check and its open"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The directories above the file pass the ancestor rule of ADR-050
    /// D4: group- or other-writable ones are refused, naming the deepest,
    /// unless sticky. The file itself must not be writable by group or
    /// others.
    #[test]
    fn ancestors_and_mode_follow_the_shim_rules() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("ancestors");
        fs::create_dir(dir.join("dumps")).expect("dumps");
        let file = dir.join("dumps").join("dump");
        fs::write(&file, pattern(5)).expect("write");
        let chmod = |path: &Path, mode: u32| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod")
        };
        chmod(&file, 0o600);
        for mode in [0o770, 0o707, 0o775] {
            chmod(&dir, mode);
            let e = open(&dump(file.clone(), 5), &[]).err().expect("refused");
            assert!(
                e.contains(&format!(
                    "the directory {} breaks the ancestor rule",
                    dir.display()
                )),
                "{mode:o}: {e}"
            );
        }
        chmod(&dir, 0o1777);
        open(&dump(file.clone(), 5), &[]).expect("a sticky directory passes");
        chmod(&dir, 0o700);
        for mode in [0o620, 0o602, 0o666] {
            chmod(&file, mode);
            let e = open(&dump(file.clone(), 5), &[]).err().expect("refused");
            assert!(
                e.contains("must not be writable by group or others"),
                "{mode:o}: {e}"
            );
        }
        chmod(&file, 0o644);
        open(&dump(file, 5), &[]).expect("0644 passes");
        assert_eq!(owner_problem(0, 0o100644, 1000), None);
        assert_eq!(owner_problem(1000, 0o100600, 1000), None);
        assert_eq!(
            owner_problem(1001, 0o100600, 1000),
            Some("must be owned by root or the runner's user")
        );
        assert_eq!(
            owner_problem(0, 0o100664, 1000),
            Some("must not be writable by group or others")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A dump on a network, FUSE or stacking file system is refused (review
    /// run 1, finding 3): by the opened file's `f_type`, and before any
    /// lookup when the runner's mountinfo already names such a mount on
    /// the way. A type that cannot be read is refused too.
    #[test]
    fn network_file_systems_are_refused() {
        let dir = scratch("network");
        let file = dir.join("dump");
        fs::write(&file, pattern(5)).expect("write");
        for (magic, what) in [
            (0x6969, "NFS"),
            (0xfe53_4d42, "SMB2/3"),
            (0x6573_5546, "FUSE"),
            (0x0102_1997, "9p"),
            (0x00c3_6400, "Ceph"),
        ] {
            let e = open_with(&dump(file.clone(), 5), &[], |_| Ok(magic), || {})
                .err()
                .expect("refused");
            assert!(
                e.contains(&format!("is on {what} (f_type {magic:#x})")),
                "{e}"
            );
        }
        let e = open_with(
            &dump(file.clone(), 5),
            &[],
            |_| Err(String::from("fstatfs failed")),
            || {},
        )
        .err()
        .expect("refused");
        assert!(e.contains("fstatfs failed"), "{e}");
        open_with(&dump(file.clone(), 5), &[], |_| Ok(0xef53), || {}).expect("ext4 passes");
        // Named by mountinfo: refused before the path is looked at, so a
        // missing file still reads as the mount.
        let mounts = [Mount {
            point: dir.as_os_str().as_bytes().to_vec(),
            fs_type: String::from("nfs4"),
            super_options: String::from("rw"),
        }];
        let e = open(&dump(dir.join("absent"), 5), &mounts)
            .err()
            .expect("refused");
        assert!(e.contains("is NFS (nfs4)"), "{e}");
        // An overlay at / (ostree, composefs) above the dump's own local
        // file system does not refuse it (review run 2, finding 2); one the
        // dump sits on does.
        let on = |fs_type: &str| Mount {
            point: dir.as_os_str().as_bytes().to_vec(),
            fs_type: String::from(fs_type),
            super_options: String::from("rw"),
        };
        let root = Mount {
            point: b"/".to_vec(),
            fs_type: String::from("overlay"),
            super_options: String::from("ro"),
        };
        open_with(
            &dump(file.clone(), 5),
            &[root.clone(), on("xfs")],
            |_| Ok(0x5846_5342),
            || {},
        )
        .expect("a local file system below an overlay at / passes");
        let e = open(&dump(dir.join("absent"), 5), &[root, on("overlay")])
            .err()
            .expect("refused");
        assert!(e.contains("is overlayfs, a stacking file system"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }
}
