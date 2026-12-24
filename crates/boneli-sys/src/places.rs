//! Where a directory lies (ADR-095, D5): the file system it is on and its
//! path in that file system, from the line of its mount in
//! `/proc/self/mountinfo`. A bind mount shows a directory of a file system
//! at a second path, and neither resolving the path nor the identity of
//! its ancestors tells where that directory sits in its file system; the
//! mount's line does: the mount root (field 4) is the directory of the
//! file system the mount shows. Two directories whose places share a file
//! system lie one in the other exactly when one path in it starts with the
//! other, however each is reached.
//!
//! The file system is the line's `major:minor`, the device of the super
//! block, which one btrfs file system keeps for all its subvolumes (their
//! `st_dev` differ) and every mount of one file system shares. A stacking
//! or network file system that shows another one's files under its own
//! device (an overlay's merged view of its upper directory, two NFS
//! mounts of one export with other options, FUSE) is not seen through:
//! its places are its own (ADR-095, known limits).

use std::ffi::OsStr;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The mount table this process sees, as far as a place needs it.
#[derive(Debug)]
pub struct Mounts {
    lines: Vec<Line>,
    /// Why a line has no mount id that can be read: such a line could be
    /// any mount's, so while there is one no place is told.
    no_id: Option<String>,
}

/// One line by its mount id, read or why it cannot be.
#[derive(Debug)]
struct Line {
    /// Field 1, the number `statx` gives as `stx_mnt_id`.
    id: u64,
    /// Field 5, unescaped, read apart from the rest: where a mount is says
    /// whom a line that cannot be read concerns ([`Mounts::beneath`]).
    point: Result<PathBuf, String>,
    mount: Result<Mount, String>,
}

#[derive(Debug)]
struct Mount {
    /// Field 3, `major:minor`.
    device: Vec<u8>,
    /// Field 4, unescaped.
    root: PathBuf,
    /// Field 5, unescaped.
    point: PathBuf,
    /// The first field after the separator `-`, as written: the file
    /// system's type name. `None` on a line that ends before it.
    fs_type: Option<Vec<u8>>,
}

/// A directory's file system and its path in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    device: Vec<u8>,
    path: PathBuf,
}

impl Place {
    /// Whether `inner` is this directory or lies in it.
    pub fn holds(&self, inner: &Place) -> bool {
        self.device == inner.device && inner.path.starts_with(&self.path)
    }
}

#[cfg(any(test, feature = "test-seam"))]
thread_local! {
    /// A mount table [`Mounts::read`] gives on this thread instead of this
    /// process's, for the cases no real one shows. Built for this crate's
    /// tests and, through the `test-seam` feature, which only
    /// `[dev-dependencies]` enable, for the tests of its callers (ADR-095,
    /// D5).
    pub static TABLE_OVERRIDE: std::cell::RefCell<Option<Vec<u8>>> =
        const { std::cell::RefCell::new(None) };
}

impl Mounts {
    /// This process's mount table.
    pub fn read() -> Result<Mounts, String> {
        #[cfg(any(test, feature = "test-seam"))]
        if let Some(text) = TABLE_OVERRIDE.with(|t| t.borrow().clone()) {
            return Mounts::parse(&text);
        }
        let file = "/proc/self/mountinfo";
        let text = fs::read(file).map_err(|e| format!("{file}: {e}"))?;
        Mounts::parse(&text).map_err(|e| format!("{file}: {e}"))
    }

    /// A mountinfo text, every line parsed strictly. A line this reader
    /// does not understand fails only the places on its own mount: an nsfs
    /// bind (`ip netns add`, a container runtime) has `net:[N]` as its
    /// root, and says nothing about a directory on another mount.
    pub fn parse(text: &[u8]) -> Result<Mounts, String> {
        let mut lines = Vec::new();
        let mut no_id = None;
        for (n, line) in text.split(|&b| b == b'\n').enumerate() {
            if line.is_empty() {
                continue;
            }
            let bad = |what: &str| format!("line {}: {what}", n + 1);
            let mut fields = line.split(|&b| b == b' ');
            let id = fields
                .next()
                .and_then(|t| std::str::from_utf8(t).ok())
                .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|t| t.parse().ok());
            let Some(id) = id else {
                no_id.get_or_insert_with(|| bad("no mount id that is a number"));
                continue;
            };
            // The fields 2 to 4 stand between the id and the mount point.
            let point = fields.clone().nth(3).ok_or("no mount point".into());
            lines.push(Line {
                id,
                point: point.and_then(absolute).map_err(|what| bad(&what)),
                mount: Mount::parse(fields).map_err(|what| bad(&what)),
            });
        }
        Ok(Mounts { lines, no_id })
    }

    /// The one line of the mount `id`.
    fn mount(&self, id: u64) -> Result<&Mount, String> {
        if let Some(why) = &self.no_id {
            return Err(format!("mountinfo has a line with {why}"));
        }
        let mut lines = self.lines.iter().filter(|m| m.id == id);
        let (Some(line), None) = (lines.next(), lines.next()) else {
            return Err(String::from(
                "its mount has not exactly one line in mountinfo",
            ));
        };
        line.mount
            .as_ref()
            .map_err(|why| format!("its mount's line cannot be read: {why}"))
    }

    /// The place of `existing`, a resolved directory that exists on the
    /// mount `id` (`crate::fs::mount_id`), with `missing`, the names
    /// still to be made below it, appended.
    fn place(&self, existing: &Path, id: u64, missing: &Path) -> Result<Place, String> {
        let mount = self
            .mount(id)
            .map_err(|why| format!("{}: {why}", existing.display()))?;
        // The mount point is where this process sees the mount, so a
        // resolved path on it starts with it.
        let Ok(below) = existing.strip_prefix(&mount.point) else {
            return Err(format!(
                "{}: it does not lie below its mount point {}",
                existing.display(),
                mount.point.display()
            ));
        };
        let mut path = mount.root.clone();
        path.extend(below.components());
        path.extend(missing.components());
        Ok(Place {
            device: mount.device.clone(),
            path,
        })
    }

    /// Every mount at `dir`, a resolved directory, or beneath it: its mount
    /// point, and the place of what it shows (#445). A path beneath `dir`
    /// can lie on one, elsewhere than its name says. A line beneath `dir`
    /// that cannot be read is an error, and so is one that could be there,
    /// its mount point or its id unreadable; any other says nothing here.
    pub fn beneath(&self, dir: &Path) -> Result<Vec<(PathBuf, Place)>, String> {
        if let Some(why) = &self.no_id {
            return Err(format!("mountinfo has a line with {why}"));
        }
        let mut found = Vec::new();
        for line in &self.lines {
            let point = line
                .point
                .as_ref()
                .map_err(|why| format!("a mount's line cannot be read: {why}"))?;
            if !point.starts_with(dir) {
                continue;
            }
            let mount = line
                .mount
                .as_ref()
                .map_err(|why| format!("{}: its line cannot be read: {why}", point.display()))?;
            let place = Place {
                device: mount.device.clone(),
                path: mount.root.clone(),
            };
            found.push((point.clone(), place));
        }
        Ok(found)
    }

    /// The place of `dir`, resolved where it exists: its deepest existing
    /// ancestor (itself, if it is there) is asked for its mount.
    pub fn locate(&self, dir: &Path) -> Result<Place, String> {
        let existing = dir
            .ancestors()
            .find(|a| fs::symlink_metadata(a).is_ok())
            .unwrap_or(Path::new("/"));
        let missing = dir.strip_prefix(existing).unwrap_or(Path::new(""));
        let id = crate::fs::mount_id(existing)
            .map_err(|e| format!("{}: its mount: {e}", existing.display()))?;
        self.place(existing, id, missing)
    }
}

/// The type name, as mountinfo writes it, of the file system the open
/// `file` is on, told by its descriptor's mount (`mnt_id` in its `fdinfo`)
/// and not by a path. A stacking file system can pass its lower one's
/// `statfs` through (shiftfs under LXD did, ADR-110 D8), so the number
/// `fstatfs` gives is not enough to know one.
pub fn mount_type(file: &fs::File) -> Result<Vec<u8>, String> {
    let info = format!("/proc/self/fdinfo/{}", file.as_raw_fd());
    let text = fs::read_to_string(&info).map_err(|e| format!("{info}: {e}"))?;
    let id = text
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|id| id.trim().parse().ok())
        .ok_or_else(|| format!("{info} has no mount id"))?;
    let mounts = Mounts::read()?;
    let name = mounts.mount(id)?.fs_type.clone();
    name.ok_or_else(|| String::from("its mount's line in mountinfo names no file system type"))
}

impl Mount {
    /// Fields 2 to 5 of a line whose id was read, and the type name.
    fn parse<'a>(mut fields: impl Iterator<Item = &'a [u8]>) -> Result<Mount, String> {
        let mut next = |name: &str| fields.next().ok_or_else(|| format!("no {name}"));
        next("parent id")?;
        let device = next("device")?;
        let root = next("mount root")?;
        let point = next("mount point")?;
        let numbers = |t: &[u8]| !t.is_empty() && t.iter().all(u8::is_ascii_digit);
        let well_formed = matches!(device.iter().position(|&b| b == b':'),
            Some(at) if numbers(&device[..at]) && numbers(&device[at + 1..]));
        if !well_formed {
            return Err(String::from("a device that is not major:minor"));
        }
        // Field 6, the options, then any number of optional fields, `-`.
        let fs_type = fields
            .skip(1)
            .skip_while(|f| *f != b"-")
            .nth(1)
            .filter(|t| !t.is_empty())
            .map(<[u8]>::to_vec);
        Ok(Mount {
            device: device.to_vec(),
            root: absolute(root)?,
            point: absolute(point)?,
            fs_type,
        })
    }
}

/// A mountinfo path field as a path, which must be absolute.
fn absolute(field: &[u8]) -> Result<PathBuf, String> {
    let bytes = unescape(field).ok_or("a path with a broken escape")?;
    if bytes.first() != Some(&b'/') {
        return Err(String::from("a path that is not absolute"));
    }
    Ok(PathBuf::from(OsStr::from_bytes(&bytes)))
}

/// A mountinfo path field without the kernel's escapes: `\` and three
/// octal digits for a space, tab, newline or backslash (`mangle` in
/// `fs/proc_namespace.c`). `None` for a backslash without them.
fn unescape(field: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(field.len());
    let mut at = 0;
    while at < field.len() {
        if field[at] != b'\\' {
            out.push(field[at]);
            at += 1;
            continue;
        }
        let digits = field.get(at + 1..at + 4)?;
        if !digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
            return None;
        }
        let value = digits.iter().fold(0u32, |v, d| v * 8 + u32::from(d - b'0'));
        out.push(u8::try_from(value).ok()?);
        at += 4;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &[u8] = b"\
24 1 0:21 / / rw,relatime shared:1 - btrfs /dev/vda rw,subvol=/root
25 24 0:21 /home /home rw shared:2 - btrfs /dev/vda rw,subvol=/home
26 24 0:21 /home/u/data/work/p-1-1 /mnt/s rw shared:3 - btrfs /dev/vda rw
27 24 0:30 / /tmp rw shared:4 - tmpfs tmpfs rw
28 27 0:30 /a\\040b /tmp/c\\134d rw shared:5 - tmpfs tmpfs rw
";

    fn place(device: &str, path: &str) -> Place {
        Place {
            device: device.as_bytes().to_vec(),
            path: PathBuf::from(path),
        }
    }

    #[test]
    fn places_follow_the_mount_root() {
        let mounts = Mounts::parse(TABLE).expect("a table");
        let at = |path: &str, id, missing: &str| {
            mounts
                .place(Path::new(path), id, Path::new(missing))
                .expect("a place")
        };
        assert_eq!(at("/", 24, "w"), place("0:21", "/w"));
        assert_eq!(at("/home/u", 25, ""), place("0:21", "/home/u"));
        assert_eq!(
            at("/mnt/s/x", 26, "y/z"),
            place("0:21", "/home/u/data/work/p-1-1/x/y/z")
        );
        assert_eq!(at("/tmp/c\\d/e", 28, ""), place("0:30", "/a b/e"));
        let work = at("/home/u/data/work", 25, "");
        assert!(work.holds(&at("/mnt/s", 26, "")));
        assert!(work.holds(&work));
        assert!(!at("/mnt/s", 26, "").holds(&work));
        // Another file system, and a name that only starts with another.
        assert!(!at("/tmp", 27, "").holds(&at("/", 24, "tmp")));
        assert!(!at("/home/u/data/wor", 25, "").holds(&work));
    }

    /// A line that is not there, or a path not below its mount point, is
    /// an error, never a guess.
    #[test]
    fn unknown_mounts_are_errors() {
        let mounts = Mounts::parse(TABLE).expect("a table");
        for (path, id) in [("/x", 99), ("/elsewhere", 27)] {
            mounts
                .place(Path::new(path), id, Path::new(""))
                .expect_err(path);
        }
        let twice = [TABLE, b"27 24 0:31 / /tmp rw - tmpfs t rw\n"].concat();
        Mounts::parse(&twice)
            .expect("a table")
            .place(Path::new("/tmp"), 27, Path::new(""))
            .expect_err("two lines of one id");
    }

    /// A line this reader does not understand fails only the directories
    /// on that mount: an nsfs bind (`ip netns add`, a container runtime)
    /// shows `net:[N]` as its root, which no place can be built from, and
    /// it says nothing about a directory on another mount. A line whose id
    /// cannot be read could be any mount's, so it fails every place.
    #[test]
    fn broken_lines_fail_their_own_mount() {
        for line in [
            &b"90 1 01 / / rw - t t rw"[..],
            b"90 1 0: / / rw - t t rw",
            b"90 1 0:1 a / rw - t t rw",
            b"90 1 0:1 / \\04 rw - t t rw",
            b"90 1 0:1 / /\\08a rw - t t rw",
            b"90 1 0:1 / /\\400 rw - t t rw",
            b"90 1 0:1 /",
            b"90 24 0:4 net:[4026533716] /run/netns/x rw shared:9 - nsfs nsfs rw",
        ] {
            let said = String::from_utf8_lossy(line);
            let mounts = Mounts::parse(&[TABLE, line, b"\n"].concat()).expect(&said);
            let why = mounts
                .place(Path::new("/run/netns/x"), 90, Path::new(""))
                .expect_err(&said);
            assert!(why.contains("its mount's line"), "{said}: {why}");
            mounts
                .place(Path::new("/home/u"), 25, Path::new(""))
                .expect(&said);
        }
        for line in [&b"x 1 0:1 / / rw - t t rw"[..], b"-1 1 0:1 / / rw"] {
            let said = String::from_utf8_lossy(line);
            let mounts = Mounts::parse(&[TABLE, line, b"\n"].concat()).expect(&said);
            let why = mounts
                .place(Path::new("/home/u"), 25, Path::new(""))
                .expect_err(&said);
            assert!(why.contains("no mount id"), "{said}: {why}");
        }
        assert_eq!(unescape(b"/a\\011\\012\\134"), Some(b"/a\t\n\\".to_vec()));
    }

    /// The mounts at a directory and beneath it, each where it is mounted
    /// and the place of what it shows (#445): not one whose name only
    /// starts with the directory's. A line that shows no directory (an nsfs
    /// bind) is an error beneath it and says nothing elsewhere; a line
    /// whose mount point or id cannot be read could be anywhere. A root the
    /// kernel marks `//deleted`, its source removed since, stays where it
    /// was.
    #[test]
    fn mounts_beneath_a_directory_are_listed() {
        let beneath = |more: &[u8], dir: &str| {
            Mounts::parse(&[TABLE, more].concat())
                .expect("a table")
                .beneath(Path::new(dir))
        };
        let at =
            |point: &str, device: &str, path: &str| (PathBuf::from(point), place(device, path));
        assert_eq!(
            beneath(b"", "/mnt/s"),
            Ok(vec![at("/mnt/s", "0:21", "/home/u/data/work/p-1-1")])
        );
        assert_eq!(
            beneath(b"", "/tmp"),
            Ok(vec![
                at("/tmp", "0:30", "/"),
                at("/tmp/c\\d", "0:30", "/a b")
            ])
        );
        assert_eq!(beneath(b"", "/tmp/c"), Ok(Vec::new()));
        assert_eq!(beneath(b"", "/mnt/s/x"), Ok(Vec::new()));
        assert_eq!(beneath(b"", "/").map(|all| all.len()), Ok(5));
        let nsfs = b"90 24 0:4 net:[4026533716] /run/netns/x rw - nsfs nsfs rw\n";
        assert_eq!(beneath(nsfs, "/run/netns-2"), Ok(Vec::new()));
        let why = beneath(nsfs, "/run").expect_err("nsfs beneath");
        assert!(why.contains("/run/netns/x"), "{why}");
        for line in [
            &b"90 24 0:4 / /\\08a rw - t t rw\n"[..],
            b"90 24 0:4 / here rw - t t rw\n",
            b"90 24 0:4 /\n",
            b"x 24 0:4 / /elsewhere rw - t t rw\n",
        ] {
            let said = String::from_utf8_lossy(line);
            beneath(line, "/home/u").expect_err(&said);
        }
        // A broken device is one mount's matter, wherever that is told.
        let device = b"90 24 04 / /srv rw - t t rw\n";
        assert_eq!(beneath(device, "/home/u"), Ok(Vec::new()));
        beneath(device, "/srv").expect_err("a broken device beneath");
        let gone =
            beneath(b"90 24 0:30 /src//deleted /opt/x rw - t t rw\n", "/opt").expect("a table");
        assert_eq!(gone.len(), 1);
        assert!(place("0:30", "/src").holds(&gone[0].1));
    }

    /// The type name follows the separator, whatever optional fields stand
    /// before it; a line without one still has a place, but no type.
    #[test]
    fn type_names_follow_the_separator() {
        let table = b"\
30 1 0:40 / /a rw shared:1 master:2 - shiftfs /lower rw,passthrough=3
31 1 0:41 / /b rw - ext4 /dev/vda rw
32 1 0:42 / /c rw shared:3
33 1 0:43 / /d rw -
";
        let mounts = Mounts::parse(table).expect("a table");
        let name = |id| mounts.mount(id).expect("a line").fs_type.clone();
        assert_eq!(name(30).as_deref(), Some(&b"shiftfs"[..]));
        assert_eq!(name(31).as_deref(), Some(&b"ext4"[..]));
        assert_eq!((name(32), name(33)), (None, None));
        for (path, id) in [("/c", 32), ("/d", 33)] {
            mounts
                .place(Path::new(path), id, Path::new(""))
                .expect(path);
        }
    }

    /// The descriptor's own mount is read: `/proc` is a proc, and the type
    /// of a file on it does not depend on the path it was opened by. With
    /// no line for that mount nothing is told.
    #[test]
    fn mount_types_come_from_the_descriptor() {
        for path in ["/proc/self/status", "/proc"] {
            let file = fs::File::open(path).expect(path);
            assert_eq!(mount_type(&file).expect(path), b"proc");
        }
        let file = fs::File::open("/proc/self/status").expect("open");
        TABLE_OVERRIDE.with(|t| *t.borrow_mut() = Some(b"1 0 0:1 / / rw - ext4 d rw\n".to_vec()));
        let got = mount_type(&file);
        TABLE_OVERRIDE.with(|t| *t.borrow_mut() = None);
        assert!(got.expect_err("no line").contains("exactly one line"));
    }

    /// This process's own table locates its own directories.
    #[test]
    fn this_hosts_directories_have_places() {
        let mounts = Mounts::read().expect("this process's table");
        let temp = std::env::temp_dir().canonicalize().expect("the temp dir");
        let here = mounts.locate(&temp).expect("the temp dir's place");
        let below = mounts.locate(&temp.join("no-such/dir")).expect("a place");
        assert!(here.holds(&below));
        assert!(!below.holds(&here));
        mounts.locate(Path::new("/")).expect("the root's place");
    }
}
