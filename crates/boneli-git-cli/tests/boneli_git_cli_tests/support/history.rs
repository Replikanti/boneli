//! What a snapshot's generated `.git` holds, read with the test's own git
//! (ADR-100, D1): every object of its packs and loose objects, with type
//! and uncompressed content, grouped by the entries that hold them (a pack
//! with its index, a loose object alone), and every id its other metadata
//! names. An entry it has no reader for is an error, so nothing it does
//! not understand passes.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use boneli_git_cli::Kind;

use super::{decode, host_git};

/// The repository metadata of one snapshot.
#[derive(Debug, Default)]
pub struct SnapshotGit {
    /// Every object, by id: its type and its uncompressed content.
    pub objects: BTreeMap<String, (String, Vec<u8>)>,
    /// Every object id the metadata outside `objects/` names (refs,
    /// `shallow`, `packed-refs`, ...), each file's ids in order, and the
    /// target of every tag object.
    pub named: Vec<String>,
    /// The paths of the metadata entries outside `.git/objects/`.
    pub files: Vec<String>,
    /// How many repository metadata entries the snapshot holds.
    pub entries: usize,
    /// The object containers: the paths of the entries that hold a set of
    /// objects (a pack's index and the pack, or a loose object alone) and
    /// the ids of those objects.
    pub containers: Vec<(Vec<String>, Vec<String>)>,
}

impl SnapshotGit {
    /// The ids of the commit objects.
    pub fn commits(&self) -> Vec<String> {
        self.objects
            .iter()
            .filter(|(_, (kind, _))| kind == "commit")
            .map(|(id, _)| id.clone())
            .collect()
    }
}

/// Runs the test's own git in `cwd` as `fixture_git` does, with `stdin`
/// fed to it; the output, or what failed, as text.
fn git(cwd: &Path, args: &[&OsStr], stdin: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = Command::new(host_git())
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start git: {e}"))?;
    {
        let mut input = child.stdin.take().ok_or("no stdin for git")?;
        input
            .write_all(stdin)
            .map_err(|e| format!("cannot feed git: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("cannot wait for git: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(format!(
            "git {args:?}: {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim_end()
        ))
    }
}

/// Every maximal run of lower-case hex digits of exactly `len` bytes.
fn hex_ids(data: &[u8], len: usize) -> Vec<String> {
    data.split(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        .filter(|run| run.len() == len)
        .map(|run| String::from_utf8_lossy(run).into_owned())
        .collect()
}

/// Parses `cat-file --batch` output: `<id> <type> <size>\n<content>\n`.
fn batch(mut rest: &[u8]) -> Result<BTreeMap<String, (String, Vec<u8>)>, String> {
    let mut objects = BTreeMap::new();
    while !rest.is_empty() {
        let eol = rest
            .iter()
            .position(|b| *b == b'\n')
            .ok_or("a batch header without its newline")?;
        let header = String::from_utf8_lossy(&rest[..eol]).into_owned();
        let mut fields = header.split(' ');
        let (Some(id), Some(kind), Some(size), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(format!("a malformed batch header {header:?}"));
        };
        let size: usize = size
            .parse()
            .map_err(|e| format!("a batch size {size:?}: {e}"))?;
        let body = &rest[eol + 1..];
        if body.len() < size + 1 || body[size] != b'\n' {
            return Err(format!("object {id} runs past the batch output"));
        }
        objects.insert(id.to_owned(), (kind.to_owned(), body[..size].to_vec()));
        rest = &body[size + 1..];
    }
    Ok(objects)
}

/// Whether `text` is exactly `len` lower-case hex digits.
fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// What a metadata entry is, by its path under `.git/`, for an object
/// format whose ids have `len` hex digits; `None` for an entry this
/// reader has no reader for (a pack outside `objects/pack`, a `.rev`,
/// `.bitmap`, `.keep` or `.promisor` file, `commit-graph`,
/// `multi-pack-index`, `info/alternates`, a hook, a log, any other file).
fn entry_kind(rest: &str, len: usize) -> Option<Entry> {
    if let Some(name) = rest.strip_prefix("objects/pack/pack-") {
        if let Some(id) = name.strip_suffix(".pack") {
            return is_hex(id, len).then_some(Entry::Pack);
        }
        if let Some(id) = name.strip_suffix(".idx") {
            return is_hex(id, len).then_some(Entry::PackIndex);
        }
        return None;
    }
    if let Some(object) = rest.strip_prefix("objects/") {
        let (dir, file) = object.split_once('/')?;
        return (is_hex(dir, 2) && is_hex(file, len - 2)).then_some(Entry::Loose);
    }
    match rest {
        "index" => Some(Entry::Index),
        "HEAD" | "config" | "shallow" | "packed-refs" => Some(Entry::Text),
        _ if rest.starts_with("refs/") => Some(Entry::Text),
        _ => None,
    }
}

/// The kinds of metadata entry this reader reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// A pack under `objects/pack`, indexed anew.
    Pack,
    /// A pack's index, which must be the one `index-pack` writes for it.
    PackIndex,
    /// A loose object.
    Loose,
    /// The index, which the clause compares byte for byte, its
    /// extensions included.
    Index,
    /// A ref, `HEAD`, `config`, `shallow` or `packed-refs`: text whose ids
    /// are every run of hex digits of the format's length.
    Text,
}

/// Reads the `.git` of `snapshot` (the adapter's workspace format) with
/// the test's own git in a fresh bare repository under `scratch`, which
/// it removes again. Packs are copied without their index and indexed
/// anew by `index-pack`, so an index that leaves an object out hides
/// nothing, a pack must be named after the hash in its own trailer and
/// come with its index, and a given index must be the one `index-pack`
/// writes; a pack and its index are one container of the objects
/// `verify-pack` lists. A loose object must pass `git fsck` (no bytes
/// after its stream, no file under another id's path), must lie at the
/// path of its own id and is a container alone. Ids in other metadata
/// are every run of hex digits of the object format's length; the index
/// and the other entries are left to the clause, which compares them byte
/// for byte. Any other metadata entry, one that is not a file, and
/// metadata outside `.git/` are errors.
pub fn read_snapshot_git(scratch: &Path, snapshot: &[u8]) -> Result<SnapshotGit, String> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = scratch.join(format!("history-{n}"));
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let got = read_into(&dir, snapshot);
    let _ = fs::remove_dir_all(&dir);
    got
}

fn read_into(dir: &Path, snapshot: &[u8]) -> Result<SnapshotGit, String> {
    let workspace = decode(snapshot);
    let mut metadata: Vec<(String, Vec<u8>)> = Vec::new();
    for (p, kind, data) in workspace.iter() {
        if !p.is_repository_metadata() {
            continue;
        }
        let path = String::from_utf8_lossy(p.as_bytes()).into_owned();
        if !path.starts_with(".git/") {
            return Err(format!("no reader for nested metadata entry {path:?}"));
        }
        if kind != Kind::File {
            return Err(format!(
                "no reader for metadata entry {path:?} of kind {kind:?}"
            ));
        }
        metadata.push((path, data.to_vec()));
    }
    let sha256 = metadata.iter().any(|(p, data)| {
        p == ".git/config" && {
            let key = b"objectformat = sha256";
            data.windows(key.len()).any(|w| w == key)
        }
    });
    let (format, len) = if sha256 { ("sha256", 64) } else { ("sha1", 40) };
    let repo = dir.join("repo");
    git(
        dir,
        &[
            OsStr::new("init"),
            OsStr::new("-q"),
            OsStr::new("--bare"),
            OsStr::new(&format!("--object-format={format}")),
            repo.as_os_str(),
        ],
        b"",
    )?;
    let objects = repo.join("objects");
    let mut packs: Vec<(PathBuf, &String)> = Vec::new();
    let mut indexes: Vec<(PathBuf, &String, &[u8])> = Vec::new();
    let mut loose: Vec<(String, &String)> = Vec::new();
    let mut found = SnapshotGit {
        entries: metadata.len(),
        ..SnapshotGit::default()
    };
    for (path, data) in &metadata {
        let rest = &path[".git/".len()..];
        let kind = entry_kind(rest, len)
            .ok_or_else(|| format!("no reader for metadata entry {path:?}"))?;
        match kind {
            Entry::Text => {
                found.named.extend(hex_ids(data, len));
                found.files.push(path.clone());
                continue;
            }
            Entry::Index => {
                found.files.push(path.clone());
                continue;
            }
            Entry::PackIndex => {
                let name = &rest["objects/pack/".len()..];
                indexes.push((objects.join("pack").join(name), path, data));
                continue;
            }
            Entry::Pack | Entry::Loose => {}
        }
        let target = objects.join(&rest["objects/".len()..]);
        if kind == Entry::Pack {
            // `pack-objects` names a pack after the hash in its own trailer,
            // so a pack under another name, a commit id say, is refused.
            let id = &rest["objects/pack/pack-".len()..rest.len() - ".pack".len()];
            let trailer = data.len().checked_sub(len / 2).map(|at| &data[at..]);
            let hex: Option<String> =
                trailer.map(|t| t.iter().map(|b| format!("{b:02x}")).collect());
            if hex.as_deref() != Some(id) {
                return Err(format!("a pack not named after its trailer, {path:?}"));
            }
            packs.push((target.clone(), path));
        } else {
            let id = rest["objects/".len()..].replace('/', "");
            loose.push((id, path));
        }
        fs::create_dir_all(target.parent().ok_or("an object path without a parent")?)
            .map_err(|e| format!("cannot create the object directory: {e}"))?;
        fs::write(&target, data).map_err(|e| format!("cannot copy {path}: {e}"))?;
    }
    // Git reads a loose object up to the end of its zlib stream and ignores
    // what follows, so a loose file could carry any bytes past it (a pack
    // of a later commit, say) that no object shows. `fsck` refuses trailing
    // bytes, a file under another id's path and any object it cannot
    // unpack; it runs before the packs are indexed, so it judges the loose
    // objects alone (review run 2 of #378). Not `--strict`, which would
    // also refuse honest old objects such as a tree with zero-padded modes
    // (review run 3). What a file hides inside its stream is not seen
    // (ADR-100, Consequences).
    if !loose.is_empty() {
        git(
            &repo,
            &[
                OsStr::new("fsck"),
                OsStr::new("--no-dangling"),
                OsStr::new("--no-progress"),
            ],
            b"",
        )
        .map_err(|e| format!("a malformed loose object: {e}"))?;
    }
    // `GitCli` writes every pack with its index, and the two are one
    // container, so a pack without one is refused: the clause then sees
    // that the hook cannot read the pack without the index (G4).
    for (pack, path) in &packs {
        if !indexes
            .iter()
            .any(|(index, _, _)| *index == pack.with_extension("idx"))
        {
            return Err(format!("a pack without its index, {path:?}"));
        }
    }
    for (pack, _) in &packs {
        git(&repo, &[OsStr::new("index-pack"), pack.as_os_str()], b"")?;
    }
    for (index, _, given) in &indexes {
        let written = fs::read(index)
            .map_err(|e| format!("a pack index without its pack, {}: {e}", index.display()))?;
        if written != *given {
            return Err(format!(
                "a pack index that is not the one index-pack writes for its pack, {}",
                index.display()
            ));
        }
    }
    let out = git(
        &repo,
        &[
            OsStr::new("cat-file"),
            OsStr::new("--batch-all-objects"),
            OsStr::new("--batch"),
        ],
        b"",
    )?;
    found.objects = batch(&out)?;
    // A pack and its index hold the objects `verify-pack` lists: every line
    // that starts with an id of the format's length.
    for (index, path, _) in &indexes {
        let pack_path = format!("{}.pack", path.trim_end_matches(".idx"));
        let listed = git(
            &repo,
            &[
                OsStr::new("verify-pack"),
                OsStr::new("-v"),
                index.as_os_str(),
            ],
            b"",
        )?;
        let ids: Vec<String> = String::from_utf8_lossy(&listed)
            .lines()
            .filter_map(|line| line.split(' ').next())
            .filter(|id| is_hex(id, len))
            .map(str::to_owned)
            .collect();
        found
            .containers
            .push((vec![(*path).clone(), pack_path], ids));
    }
    // A loose object's path is the hash of its content: one stored under
    // another id is refused.
    for (id, path) in &loose {
        found
            .containers
            .push((vec![(*path).clone()], vec![id.clone()]));
        let (kind, content) = found
            .objects
            .get(id)
            .ok_or_else(|| format!("a loose object git does not list, {id}"))?;
        let hashed = git(
            &repo,
            &[
                // `--literally`: the id only, without the object checks
                // that refuse honest old objects (review run 3 of #378).
                OsStr::new("hash-object"),
                OsStr::new("--literally"),
                OsStr::new("-t"),
                OsStr::new(kind),
                OsStr::new("--stdin"),
            ],
            content,
        )?;
        if String::from_utf8_lossy(&hashed).trim_end() != id {
            return Err(format!("a loose object not stored under its own id, {id}"));
        }
    }
    for (kind, content) in found.objects.values() {
        if kind == "tag" {
            let first = content.split(|b| *b == b'\n').next().unwrap_or_default();
            if let Some(target) = first.strip_prefix(b"object ") {
                found.named.extend(hex_ids(target, len));
            }
        }
    }
    Ok(found)
}
