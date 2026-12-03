//! A registered dump on the runner's host, opened and read in transport
//! chunks (ADR-054, D2). std only: no new crate and no `libc`.
//!
//! The file is the operator's, at a path the operator wrote; the rules
//! keep that path from meaning anything else by the time it is read. The
//! path must be its own canonical path, so no symlink at it or above it,
//! no `.` or `..` and no trailing `/` (the shim's rule, ADR-050 D4); the
//! file must be a regular file before the open and the same inode after
//! it, with exactly the registered size. The open never blocks: a FIFO
//! swapped in between the check and the open returns at once, and the
//! inode compare refuses it. At most one chunk is held in memory.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use crate::config::RegisteredDump;
use crate::transport::CHUNK_BYTES;

/// `O_NONBLOCK`: 0o4000 on x86_64 and on aarch64, the generic value both
/// use (asm-generic/fcntl.h; x86 does not override it), as
/// `boneli-private-dir` hardcodes `O_PATH`. A regular file reads the same
/// with it; a FIFO opened with it returns at once instead of waiting for a
/// writer.
const O_NONBLOCK: i32 = 0o4000;

/// How many chunks `bytes` bytes take: `⌈bytes / CHUNK_BYTES⌉`.
pub(crate) fn chunk_count(bytes: u64) -> u64 {
    bytes.div_ceil(CHUNK_BYTES as u64)
}

/// Opens the registered file under the rules above; the problem in words
/// otherwise.
pub(crate) fn open(dump: &RegisteredDump) -> Result<Chunks<File>, String> {
    let path = dump.path.as_path();
    let shown = || path.display().to_string();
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
    let before = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", shown()))?;
    if !before.file_type().is_file() {
        return Err(format!("{} is not a regular file", shown()));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("{}: {e}", shown()))?;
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

    #[test]
    fn open_reads_a_regular_file() {
        let dir = scratch("open");
        let file = dir.join("dump");
        fs::write(&file, pattern(5)).expect("write");
        let got = streamed(open(&dump(file, 5)).expect("opens"));
        assert_eq!(got, [pattern(5)]);
        let _ = fs::remove_dir_all(&dir);
    }
}
