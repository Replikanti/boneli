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
//!
//! Every one of these steps, and every read, runs on a [`Reader`] thread,
//! and the load waits for each answer with a deadline from the dump's
//! `transfer_ms` (ADR-059, D1): a lookup or a read that hangs on a file
//! system the list misses fails the load instead of blocking it.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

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

    /// Whether every registered byte has been read.
    pub(crate) fn is_read(&self) -> bool {
        self.left == 0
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

/// Whether a reader thread has ended: set by the thread's first local on
/// its drop, after the file is closed, so `done` means the thread no
/// longer touches the host file (ADR-059, D2). Any number of loads can
/// wait on it.
#[derive(Default)]
pub(crate) struct Ended {
    done: Mutex<bool>,
    changed: Condvar,
}

impl Ended {
    pub(crate) fn is_done(&self) -> bool {
        *self.done.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the thread has ended, or until `deadline` (`None`: no
    /// bound); whether it has.
    pub(crate) fn wait(&self, deadline: Option<Instant>) -> bool {
        let mut done = self.done.lock().unwrap_or_else(PoisonError::into_inner);
        while !*done {
            done = match deadline {
                None => self
                    .changed
                    .wait(done)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                        return false;
                    };
                    self.changed
                        .wait_timeout(done, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
        true
    }
}

/// Sets [`Ended`] when it drops: the reader thread's first local, so it
/// drops last, also when the thread panics.
struct EndsOnDrop(Arc<Ended>);

impl Drop for EndsOnDrop {
    fn drop(&mut self) {
        *self.0.done.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.0.changed.notify_all();
    }
}

/// One chunk from the reader; the last one carries the end check
/// ([`Chunks::finish`]), run at once after it was read.
pub(crate) struct Piece {
    pub(crate) bytes: Vec<u8>,
    pub(crate) end: Option<Result<(), String>>,
}

/// Why a wait on the reader gave no chunk.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The reader answered with this problem (a refused file, a short
    /// read, an I/O error).
    Problem(String),
    /// No answer within the wait: the thread is still in a lookup or a
    /// read, and the reader is abandoned.
    NoAnswer,
    /// The thread ended without an answer (it panicked).
    Vanished,
}

/// The thread that does every host-side step of one registered load
/// (ADR-059, D1): the open with its checks, each chunk read and the end
/// check, so a lookup or read that hangs on any file system blocks only
/// it, and the load waits for each answer with a deadline. It reads only
/// on request, so at most one chunk is in the runner's memory (ADR-056,
/// D2). Not generic: it holds only its channels and its [`Ended`].
pub(crate) struct Reader {
    opened: Receiver<Result<(), String>>,
    requests: SyncSender<()>,
    chunks: Receiver<Result<Piece, String>>,
    ended: Arc<Ended>,
    /// Whether one of its waits got no answer in time.
    abandoned: bool,
}

/// The reader thread's name, as `ps -L`, `top -H` and
/// `/proc/<pid>/task/*/comm` show it: Linux keeps 15 bytes of a thread
/// name, so it has at most 15 (ADR-059, D1).
pub(crate) const READER_THREAD: &str = "boneli-dumpread";

impl Reader {
    /// Starts the thread [`READER_THREAD`], which runs `open` first and
    /// answers its result. A thread that cannot start fails the load
    /// before any exec.
    pub(crate) fn spawn<R, F>(open: F) -> Result<Reader, String>
    where
        R: Read + Send + 'static,
        F: FnOnce() -> Result<Chunks<R>, String> + Send + 'static,
    {
        let ended = Arc::new(Ended::default());
        // Capacity 1: the thread's one answer at a time never blocks it,
        // and neither does the load's one request at a time.
        let (opened_tx, opened) = sync_channel(1);
        let (requests, requests_rx) = sync_channel(1);
        let (chunks_tx, chunks) = sync_channel(1);
        let mark = Arc::clone(&ended);
        std::thread::Builder::new()
            .name(String::from(READER_THREAD))
            .spawn(move || {
                let _ended = EndsOnDrop(mark);
                serve(open, &opened_tx, &requests_rx, &chunks_tx);
            })
            .map_err(|e| format!("the reader thread did not start: {e}"))?;
        Ok(Reader {
            opened,
            requests,
            chunks,
            ended,
            abandoned: false,
        })
    }

    /// The open's answer, waited for until `deadline` (`None`: no bound).
    pub(crate) fn wait_open(&mut self, deadline: Option<Instant>) -> Result<(), Failure> {
        let answer = match deadline {
            None => self
                .opened
                .recv()
                .map_err(|_| RecvTimeoutError::Disconnected),
            Some(deadline) => self
                .opened
                .recv_timeout(deadline.saturating_duration_since(Instant::now())),
        };
        self.answered(answer)
    }

    /// The next chunk, waited for at most `wait`.
    pub(crate) fn next_chunk(&mut self, wait: Duration) -> Result<Piece, Failure> {
        if self.requests.try_send(()).is_err() {
            return Err(Failure::Vanished);
        }
        let answer = self.chunks.recv_timeout(wait);
        self.answered(answer)
    }

    fn answered<T>(
        &mut self,
        answer: Result<Result<T, String>, RecvTimeoutError>,
    ) -> Result<T, Failure> {
        match answer {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(problem)) => Err(Failure::Problem(problem)),
            Err(RecvTimeoutError::Timeout) => {
                self.abandoned = true;
                Err(Failure::NoAnswer)
            }
            Err(RecvTimeoutError::Disconnected) => Err(Failure::Vanished),
        }
    }

    /// The thread's end marker, for the loads after this one.
    pub(crate) fn ended(&self) -> Arc<Ended> {
        Arc::clone(&self.ended)
    }

    /// Whether one of its waits timed out.
    pub(crate) fn abandoned(&self) -> bool {
        self.abandoned
    }
}

/// The reader thread's work: the open, then one chunk per request; the
/// last chunk with the end check. Before its last answer, and when the
/// load is gone (a request channel or an answer channel closed), the file
/// is dropped first.
fn serve<R: Read, F: FnOnce() -> Result<Chunks<R>, String>>(
    open: F,
    opened: &SyncSender<Result<(), String>>,
    requests: &Receiver<()>,
    answers: &SyncSender<Result<Piece, String>>,
) {
    let mut chunks = match open() {
        Ok(chunks) => chunks,
        Err(problem) => {
            let _ = opened.send(Err(problem));
            return;
        }
    };
    if opened.send(Ok(())).is_err() {
        return;
    }
    while requests.recv().is_ok() {
        let answer = match chunks.next_chunk() {
            Ok(Some(bytes)) if !chunks.is_read() => {
                if answers.send(Ok(Piece { bytes, end: None })).is_err() {
                    return;
                }
                continue;
            }
            Ok(Some(bytes)) => {
                let end = chunks.finish();
                Ok(Piece {
                    bytes,
                    end: Some(end),
                })
            }
            Ok(None) => Err(String::from("the registered dump has no more bytes")),
            Err(problem) => Err(problem),
        };
        drop(chunks);
        let _ = answers.send(answer);
        return;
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

    /// A mountinfo with a local `/`, which covers every test path
    /// (ADR-059, D3).
    fn root() -> Vec<Mount> {
        vec![Mount {
            point: b"/".to_vec(),
            fs_type: b"ext4".to_vec(),
            super_options: b"rw".to_vec(),
        }]
    }

    /// A reader that counts the bytes it returned.
    struct Counting(Cursor<Vec<u8>>, Arc<std::sync::atomic::AtomicUsize>);

    impl Read for Counting {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
            Ok(n)
        }
    }

    /// The reader thread's name is whole in the kernel's 15 bytes, so the
    /// thread the operator guide names is the one `ps -L` shows.
    #[test]
    fn reader_thread_name_is_kept_whole() {
        assert!(READER_THREAD.len() <= 15, "{READER_THREAD}");
        let (seen, comm) = std::sync::mpsc::channel();
        let mut reader = Reader::spawn(move || {
            let _ = seen.send(std::fs::read_to_string("/proc/thread-self/comm"));
            Ok(Chunks::new(Cursor::new(Vec::new()), 0))
        })
        .expect("spawns");
        let bound = Duration::from_secs(60);
        reader
            .wait_open(Instant::now().checked_add(bound))
            .expect("opens");
        let comm = comm.recv_timeout(bound).expect("answers").expect("comm");
        assert_eq!(comm.trim_end_matches('\n'), READER_THREAD);
    }

    /// The reader thread reads one chunk per request and none ahead
    /// (ADR-056 D2's "at most one chunk in memory", ADR-059 D1): after the
    /// first chunk came, the count stays at one chunk while nothing more
    /// is asked; the last chunk carries the end check, and the thread ends
    /// after it.
    #[test]
    fn reader_reads_only_on_request() {
        let bytes = pattern(CHUNK_BYTES * 2 + 7);
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Counting(Cursor::new(bytes.clone()), Arc::clone(&count));
        let len = bytes.len() as u64;
        let mut reader = Reader::spawn(move || Ok(Chunks::new(counted, len))).expect("spawns");
        let ended = reader.ended();
        let bound = Duration::from_secs(60);
        reader
            .wait_open(Instant::now().checked_add(bound))
            .expect("opens");
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
        let first = reader.next_chunk(bound).expect("chunk 1");
        assert_eq!(first.bytes, bytes[..CHUNK_BYTES]);
        assert!(first.end.is_none());
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            CHUNK_BYTES,
            "read ahead"
        );
        let second = reader.next_chunk(bound).expect("chunk 2");
        assert!(second.end.is_none());
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            CHUNK_BYTES * 2,
            "read ahead"
        );
        let last = reader.next_chunk(bound).expect("chunk 3");
        assert_eq!(last.bytes, bytes[CHUNK_BYTES * 2..]);
        assert_eq!(last.end, Some(Ok(())));
        assert!(ended.wait(Instant::now().checked_add(bound)), "ended");
        assert!(!reader.abandoned());
        assert_eq!(reader.next_chunk(bound).err(), Some(Failure::Vanished));
    }

    /// The thread's answers: an open problem, a timeout that abandons the
    /// reader, a panic that is told apart from both, and a dropped reader
    /// whose thread ends.
    #[test]
    fn reader_failures_are_told_apart() {
        let bound = Duration::from_secs(60);
        let mut refused =
            Reader::spawn(|| Err::<Chunks<Cursor<Vec<u8>>>, _>(String::from("no such file")))
                .expect("spawns");
        assert_eq!(
            refused.wait_open(Instant::now().checked_add(bound)),
            Err(Failure::Problem(String::from("no such file")))
        );
        assert!(!refused.abandoned());

        let (pipe, writer) = std::io::pipe().expect("pipe");
        let mut hung = Reader::spawn(move || Ok(Chunks::new(pipe, 10))).expect("spawns");
        let ended = hung.ended();
        hung.wait_open(Instant::now().checked_add(bound))
            .expect("opens");
        let started = Instant::now();
        assert_eq!(
            hung.next_chunk(Duration::from_millis(200)).err(),
            Some(Failure::NoAnswer)
        );
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert!(hung.abandoned());
        assert!(!ended.is_done());
        drop(hung);
        drop(writer);
        assert!(ended.wait(Instant::now().checked_add(bound)), "ended");

        let mut panicked =
            Reader::spawn(|| -> Result<Chunks<Cursor<Vec<u8>>>, String> { panic!("reader") })
                .expect("spawns");
        assert_eq!(
            panicked.wait_open(Instant::now().checked_add(bound)),
            Err(Failure::Vanished)
        );
        assert!(panicked.ended().wait(Instant::now().checked_add(bound)));

        let (pipe, writer) = std::io::pipe().expect("pipe");
        let mut idle = Reader::spawn(move || Ok(Chunks::new(pipe, 10))).expect("spawns");
        let ended = idle.ended();
        idle.wait_open(None).expect("opens");
        drop(idle);
        assert!(
            ended.wait(Instant::now().checked_add(bound)),
            "a dropped reader ends"
        );
        drop(writer);
    }

    #[test]
    fn open_reads_a_regular_file() {
        let dir = scratch("open");
        let file = dir.join("dump");
        fs::write(&file, pattern(5)).expect("write");
        let got = streamed(open(&dump(file, 5), &root()).expect("opens"));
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
        let e = open_with(&dump(file.clone(), 5), &root(), real_type, swap)
            .err()
            .expect("refused");
        assert!(e.contains("became a symlink after its check"), "{e}");
        // The same swap before the checks fails the canonical path.
        let e = open(&dump(file, 5), &root()).err().expect("refused");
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
        let e = open_with(&dump(file, 5), &root(), real_type, swap)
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
            let e = open(&dump(file.clone(), 5), &root())
                .err()
                .expect("refused");
            assert!(
                e.contains(&format!(
                    "the directory {} breaks the ancestor rule",
                    dir.display()
                )),
                "{mode:o}: {e}"
            );
        }
        chmod(&dir, 0o1777);
        open(&dump(file.clone(), 5), &root()).expect("a sticky directory passes");
        chmod(&dir, 0o700);
        for mode in [0o620, 0o602, 0o666] {
            chmod(&file, mode);
            let e = open(&dump(file.clone(), 5), &root())
                .err()
                .expect("refused");
            assert!(
                e.contains("must not be writable by group or others"),
                "{mode:o}: {e}"
            );
        }
        chmod(&file, 0o644);
        open(&dump(file, 5), &root()).expect("0644 passes");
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
            (0x0bd0_0bd0, "Lustre"),
            (0x4750_4653, "GPFS"),
            (0x2003_0528, "OrangeFS"),
        ] {
            let e = open_with(&dump(file.clone(), 5), &root(), |_| Ok(magic), || {})
                .err()
                .expect("refused");
            assert!(
                e.contains(&format!("is on {what} (f_type {magic:#x})")),
                "{e}"
            );
        }
        let e = open_with(
            &dump(file.clone(), 5),
            &root(),
            |_| Err(String::from("fstatfs failed")),
            || {},
        )
        .err()
        .expect("refused");
        assert!(e.contains("fstatfs failed"), "{e}");
        open_with(&dump(file.clone(), 5), &root(), |_| Ok(0xef53), || {}).expect("ext4 passes");
        // Named by mountinfo: refused before the path is looked at, so a
        // missing file still reads as the mount.
        let mounts = [Mount {
            point: dir.as_os_str().as_bytes().to_vec(),
            fs_type: b"nfs4".to_vec(),
            super_options: b"rw".to_vec(),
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
            fs_type: fs_type.as_bytes().to_vec(),
            super_options: b"rw".to_vec(),
        };
        let root = Mount {
            point: b"/".to_vec(),
            fs_type: b"overlay".to_vec(),
            super_options: b"ro".to_vec(),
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
        // No mount covers the path: nothing to judge, refused (ADR-059, D3).
        let e = open(&dump(file, 5), &[]).err().expect("refused");
        assert!(
            e.contains("no mount in the runner's mountinfo covers"),
            "{e}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
