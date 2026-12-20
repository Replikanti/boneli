//! The benchmark's selection rule as pure functions (#15, ADR-078 D3 and
//! D10): what the screen (`bench::screen`, over GitHub's API) and
//! `bench::preflight` (over the git tree, a second source) both judge a
//! candidate by, from a listing of its tree at the pinned commit and the
//! bytes of a few of its files.
//!
//! - the test files by the runners' default names ([`is_test_file`],
//!   shared with the row's count);
//! - the image lines of every workflow and compose file ([`image_line`],
//!   [`image_class`]) and their judgement ([`Images`]);
//! - the runner signals of the root `package.json`'s scripts
//!   ([`script_runner`]) and of the root lockfile
//!   ([`lockfile_names_vitest`]);
//! - the order the criteria are judged and counted in ([`judge`]).
//!
//! The rule is lexical: there is no YAML reader, and every form it cannot
//! read fails closed as `undetermined`. Each candidate is counted under the
//! first criterion that does not pass; when that criterion cannot be
//! decided, it is counted as `undetermined`, so a skip class only ever
//! holds candidates that passed every criterion before it.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use boneli_app::{PLANT_TEMPLATES, RelativePath, test_name_matches};

/// The most test files a counted run can count (`MAX_COUNTED_FILES`,
/// ADR-072 D13): above it every agent build fails by construction.
pub use boneli_app::build_environment::MAX_COUNTED_FILES;

/// Whether a path is a test file by a runner's default names
/// (`PlantTemplates::tests`, ADR-072 D13), of the runners `runners` names
/// or, when `None`, of every runner with plant templates.
pub fn is_test_file(path: &str, runners: Option<&BTreeSet<String>>) -> bool {
    PLANT_TEMPLATES
        .iter()
        .filter(|t| runners.is_none_or(|r| r.contains(t.runner)))
        .any(|t| {
            t.tests
                .iter()
                .any(|pattern| test_name_matches(pattern, path, t.dot_names))
        })
}

/// The skip classes of the list, in the order a candidate is counted
/// (ADR-078 D3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Skip {
    Excluded,
    License,
    Lockfile,
    TestFiles,
    NoPostgres,
    PostgresImage,
    OtherDatabase,
    /// Never given: "no other service" means no other database engine
    /// (STOP 1 decision 5 on #15).
    OtherService,
    Runner,
    Undetermined,
}

/// Every skip class, in the screen's order.
pub const SKIPS: [Skip; 10] = [
    Skip::Excluded,
    Skip::License,
    Skip::Lockfile,
    Skip::TestFiles,
    Skip::NoPostgres,
    Skip::PostgresImage,
    Skip::OtherDatabase,
    Skip::OtherService,
    Skip::Runner,
    Skip::Undetermined,
];

impl Skip {
    /// The class's name, as the list's `[screen]` keys it.
    pub fn name(self) -> &'static str {
        match self {
            Skip::Excluded => "excluded",
            Skip::License => "license",
            Skip::Lockfile => "lockfile",
            Skip::TestFiles => "test_files",
            Skip::NoPostgres => "no_postgres",
            Skip::PostgresImage => "postgres_image",
            Skip::OtherDatabase => "other_database",
            Skip::OtherService => "other_service",
            Skip::Runner => "runner",
            Skip::Undetermined => "undetermined",
        }
    }

    pub fn parse(text: &str) -> Option<Skip> {
        SKIPS.into_iter().find(|s| s.name() == text)
    }
}

/// Why a candidate is `undetermined`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A form the rule does not read: an image line it cannot decide, a
    /// file it needs that is no regular file, a `package.json` that is no
    /// JSON object of string scripts, a lockfile of a form or version the
    /// rule does not recognise, two root lockfiles.
    Form,
    /// A bound of the source: a truncated tree, a cap on a query or a
    /// lockfile, a truncated or binary blob.
    Bound,
    /// The repository's state: no commit at the cut, a repository gone or
    /// blocked between the listing and its screen.
    State,
}

impl Why {
    pub fn name(self) -> &'static str {
        match self {
            Why::Form => "form",
            Why::Bound => "bound",
            Why::State => "state",
        }
    }

    pub fn parse(text: &str) -> Option<Why> {
        [Why::Form, Why::Bound, Why::State]
            .into_iter()
            .find(|w| w.name() == text)
    }
}

/// What a candidate is: drawn, or counted under one skip class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Skip(Skip),
}

/// The outcome of one criterion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Pass,
    Fail,
    Unknown(Why),
}

/// One entry of a tree listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The path, `/`-separated from the root.
    pub path: String,
    /// A regular or executable file at a citable path (`RelativePath`),
    /// which is what `Git::files` lists as a file; a symlink, a gitlink or
    /// a file at a path the citation rule refuses is not.
    pub file: bool,
}

impl Entry {
    /// An entry by GitHub's tree mode: a file when the mode is a regular
    /// or executable file's and the path is citable, as `Git::files`
    /// lists one.
    pub fn from_mode(path: &str, mode: &str) -> Entry {
        let file = matches!(mode, "100644" | "100755") && RelativePath::parse(path).is_ok();
        Entry {
            path: path.to_owned(),
            file,
        }
    }
}

/// The tree of a candidate at its commit: every file and every other
/// non-directory entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub entries: Vec<Entry>,
}

impl Listing {
    /// The kind of the entry at `path`: `Some(true)` a file,
    /// `Some(false)` another entry, `None` none.
    fn kind(&self, path: &str) -> Option<bool> {
        self.entries.iter().find(|e| e.path == path).map(|e| e.file)
    }
}

/// The root lockfiles the rule knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lockfile {
    Npm,
    Pnpm,
    Yarn,
}

pub const LOCKFILES: [Lockfile; 3] = [Lockfile::Npm, Lockfile::Pnpm, Lockfile::Yarn];

impl Lockfile {
    pub fn path(self) -> &'static str {
        match self {
            Lockfile::Npm => "package-lock.json",
            Lockfile::Pnpm => "pnpm-lock.yaml",
            Lockfile::Yarn => "yarn.lock",
        }
    }
}

/// The root lockfiles that are files, and whether one of the names is
/// another entry (a symlink).
pub fn root_lockfiles(listing: &Listing) -> (Vec<Lockfile>, bool) {
    let mut files = Vec::new();
    let mut odd = false;
    for lock in LOCKFILES {
        match listing.kind(lock.path()) {
            Some(true) => files.push(lock),
            Some(false) => odd = true,
            None => {}
        }
    }
    (files, odd)
}

/// The files the test-file criterion counts: the listing's files by the
/// runners' default names.
pub fn count_test_files(listing: &Listing) -> u64 {
    listing
        .entries
        .iter()
        .filter(|e| e.file && is_test_file(&e.path, None))
        .count() as u64
}

/// Whether `path` is a workflow file: `.github/workflows/<name>.yml` or
/// `.yaml`, directly in that directory, where GitHub reads them.
pub fn is_workflow(path: &str) -> bool {
    path.strip_prefix(".github/workflows/").is_some_and(|name| {
        !name.contains('/')
            && name
                .strip_suffix(".yml")
                .or_else(|| name.strip_suffix(".yaml"))
                .is_some_and(|stem| !stem.is_empty())
    })
}

/// Whether `path` is a compose file: a name `docker-compose*.yml` or
/// `compose*.yml`, also as `.yaml` (so `compose.yml`,
/// `docker-compose.test.yml`, `docker-compose-test.yml`, `compose-dev.yaml`),
/// at any depth outside `node_modules/`. A name the pattern takes that
/// is no compose file only adds lines to read (ADR-078 D10).
pub fn is_compose(path: &str) -> bool {
    let mut components = path.split('/');
    let name = components.next_back().unwrap_or("");
    if components.any(|c| c == "node_modules") {
        return false;
    }
    let Some(stem) = name
        .strip_suffix(".yml")
        .or_else(|| name.strip_suffix(".yaml"))
    else {
        return false;
    };
    stem.starts_with("docker-compose") || stem.starts_with("compose")
}

/// The workflow and compose files of a listing, in its order, and
/// whether one of those names is another entry (a symlink or a gitlink,
/// which the rule cannot read).
pub fn image_sources(listing: &Listing) -> (Vec<String>, bool) {
    let mut paths = Vec::new();
    let mut odd = false;
    for e in &listing.entries {
        if is_workflow(&e.path) || is_compose(&e.path) {
            if e.file {
                paths.push(e.path.clone());
            } else {
                odd = true;
            }
        }
    }
    (paths, odd)
}

/// What one line of a workflow or compose file says about an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// No image line.
    None,
    /// An image line with this reference.
    Image(String),
    /// An image line the rule cannot read: it fails closed.
    Undetermined,
}

/// `line` with its comment removed: from a `#` at the line's start or
/// after a blank, outside quotes. A quote opens at a `'` or `"` outside
/// quotes; inside `"…"` a `\` escapes the next character, and inside
/// `'…'` a doubled `''` closes and reopens.
pub fn strip_comment(line: &str) -> &str {
    #[derive(PartialEq)]
    enum Quote {
        None,
        Single,
        Double,
    }
    let mut quote = Quote::None;
    let mut escaped = false;
    let mut previous_blank = true;
    for (i, c) in line.char_indices() {
        match quote {
            Quote::Double if escaped => escaped = false,
            Quote::Double if c == '\\' => escaped = true,
            Quote::Double if c == '"' => quote = Quote::None,
            Quote::Single if c == '\'' => quote = Quote::None,
            Quote::Double | Quote::Single => {}
            Quote::None => match c {
                '#' if previous_blank => return &line[..i],
                '"' => quote = Quote::Double,
                '\'' => quote = Quote::Single,
                _ => {}
            },
        }
        previous_blank = c == ' ' || c == '\t';
    }
    line
}

fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Whether `line` (its comment removed) holds an `image` key inside a flow
/// mapping: `image`, `"image"` or `'image'` right after a `{` or a `,`
/// outside quotes (blanks between them allowed), then blanks and `:`, as
/// in `db: {image: mysql:8}` or `- { "image": "mongo:7" }`. The rule reads
/// no flow mapping, so such a line fails closed (ADR-078 D10).
fn flow_image_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut previous: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
                previous = Some(c);
            }
            i += 1;
            continue;
        }
        if matches!(previous, Some(b'{' | b',')) {
            let rest = line.get(i..).unwrap_or("");
            let key = ["image", "\"image\"", "'image'"]
                .iter()
                .find_map(|k| rest.strip_prefix(k));
            if key.is_some_and(|after| after.trim_start_matches(is_blank).starts_with(':')) {
                return true;
            }
        }
        // A quote inside a plain scalar (`it's`) opens nothing.
        let opens = previous.is_none_or(|p| matches!(p, b'{' | b'[' | b',' | b':'));
        if opens && (c == b'"' || c == b'\'') {
            quote = Some(c);
        }
        if c != b' ' && c != b'\t' {
            previous = Some(c);
        }
        i += 1;
    }
    false
}

/// Whether `rest` is an explicit `? image` key, whose value is on the next
/// line.
fn explicit_image_key(rest: &str) -> bool {
    rest.strip_prefix('?').is_some_and(|key| {
        key.starts_with(is_blank) && ["image", "\"image\"", "'image'"].contains(&key.trim())
    })
}

/// The line read by the rule: after its comment is removed, a line
/// `<blanks>[- ]...image: <value>` with its value on that line, a plain,
/// `'…'` or `"…"` scalar and nothing after it. An empty value, a value
/// that starts with `&`, `*`, `!`, `|`, `>`, `{` or `[`, a quoted scalar
/// with an escape or a quote inside or anything after it, a plain scalar
/// holding a quote or `: `, a key spelled `"image"`, `'image'` or
/// `image :`, an explicit `? image` key and an `image` key inside a flow
/// mapping are `Undetermined`.
pub fn image_line(line: &str) -> Line {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let line = strip_comment(line).trim_end_matches(is_blank);
    let mut rest = line.trim_start_matches(is_blank);
    while let Some(after) = rest.strip_prefix('-')
        && (after.is_empty() || after.starts_with(is_blank))
    {
        rest = after.trim_start_matches(is_blank);
    }
    let Some(after) = rest.strip_prefix("image:") else {
        let odd_key = ["\"image\":", "'image':"]
            .iter()
            .any(|k| rest.starts_with(k))
            || flow_image_key(rest)
            || explicit_image_key(rest)
            || rest.strip_prefix("image").is_some_and(|r| {
                r.starts_with(is_blank) && r.trim_start_matches(is_blank).starts_with(':')
            });
        return if odd_key {
            Line::Undetermined
        } else {
            Line::None
        };
    };
    if !(after.is_empty() || after.starts_with(is_blank)) {
        // `image:x` is one plain scalar, no key.
        return Line::None;
    }
    let value = after.trim_matches(is_blank);
    let Some(first) = value.chars().next() else {
        return Line::Undetermined;
    };
    let reference = match first {
        '&' | '*' | '!' | '|' | '>' | '{' | '[' => return Line::Undetermined,
        '\'' | '"' => {
            let inner = value
                .strip_prefix(first)
                .and_then(|v| v.strip_suffix(first))
                .filter(|inner| !inner.contains(first) && !inner.contains('\\'));
            match inner {
                Some(inner) if value.len() >= 2 => inner,
                _ => return Line::Undetermined,
            }
        }
        _ => {
            if value.contains(['\'', '"']) || value.contains(": ") {
                return Line::Undetermined;
            }
            value
        }
    };
    if reference.is_empty() {
        Line::Undetermined
    } else {
        Line::Image(reference.to_owned())
    }
}

/// The class of an image reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImageClass {
    /// Docker Hub's official postgres image.
    Official,
    /// Another image whose last path component names PostgreSQL.
    Derived,
    /// Another database engine.
    OtherDatabase,
    /// Any other image, by its repository (Docker Hub's `library/` and
    /// host dropped).
    Other(String),
    /// A reference outside the image grammar: fails closed.
    Undetermined,
}

/// The engines whose image marks another database: a last path
/// component that starts with one of these (ADR-078 D10).
pub const OTHER_DATABASES: [&str; 12] = [
    "mysql",
    "mariadb",
    "percona",
    "azure-sql-edge",
    "mongo",
    "cockroach",
    "clickhouse",
    "cassandra",
    "scylla",
    "couchdb",
    "neo4j",
    "surrealdb",
];

/// The names a derived postgres image's last path component holds.
pub const POSTGRES_NAMES: [&str; 4] = ["postgres", "postgis", "pgvector", "timescale"];

/// A path component of the image grammar: lowercase ASCII letters and
/// digits, separated by one `.`, one or two `_` or any run of `-`.
fn path_component(c: &str) -> bool {
    let b = c.as_bytes();
    let alnum = |x: u8| x.is_ascii_lowercase() || x.is_ascii_digit();
    if b.is_empty() || !alnum(b[0]) || !alnum(b[b.len() - 1]) {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if alnum(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && !alnum(b[i]) {
            i += 1;
        }
        let sep = &c[start..i];
        let ok = sep == "." || sep == "_" || sep == "__" || sep.bytes().all(|x| x == b'-');
        if !ok {
            return false;
        }
    }
    true
}

/// A registry host: lowercase letters, digits, `.` and `-`, with an
/// optional `:<port>`.
fn registry(c: &str) -> bool {
    let (host, port) = match c.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (c, None),
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == b'.' || x == b'-')
        && port.is_none_or(|p| !p.is_empty() && p.bytes().all(|x| x.is_ascii_digit()))
}

/// A tag of the image grammar: `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`.
fn tag(t: &str) -> bool {
    let b = t.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && b.iter()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'_' | b'.' | b'-'))
}

/// The class of an image reference `reference` (ADR-078 D10).
///
/// The reference must be ASCII; a digest is `@sha256:<64 lowercase hex>`;
/// the tag follows the first `:` after which no `/` comes. A repository
/// part that holds `$` (an image picked by a variable) is
/// `Undetermined`; a tag that holds `$` (a variable in the tag only) keeps
/// the repository, and any printable ASCII is taken in it. The repository
/// is `[<registry>/]<path>` in lowercase: a first component with a `.` or
/// a `:` or `localhost` is a registry. Official is Docker Hub's
/// `library/postgres` under any of the hub's names (`postgres`,
/// `library/postgres`, with `docker.io/` or `index.docker.io/` in front);
/// derived is any other with `postgres`, `postgis`, `pgvector` or
/// `timescale` in its last component; another database has a last
/// component that starts with one of [`OTHER_DATABASES`], or `mssql` in
/// its repository.
pub fn image_class(reference: &str) -> ImageClass {
    if !reference.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return ImageClass::Undetermined;
    }
    let (name_tag, digest) = match reference.split_once('@') {
        Some((n, d)) => (n, Some(d)),
        None => (reference, None),
    };
    if let Some(d) = digest {
        let ok = d.strip_prefix("sha256:").is_some_and(|h| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !ok {
            return ImageClass::Undetermined;
        }
    }
    let tag_at = name_tag
        .char_indices()
        .find(|(i, c)| *c == ':' && !name_tag[i + 1..].contains('/'))
        .map(|(i, _)| i);
    let (repository, tag_text) = match tag_at {
        Some(i) => (&name_tag[..i], Some(&name_tag[i + 1..])),
        None => (name_tag, None),
    };
    if repository.contains('$') {
        return ImageClass::Undetermined;
    }
    if let Some(t) = tag_text
        && !(t.contains('$') || tag(t))
    {
        return ImageClass::Undetermined;
    }
    let mut components: Vec<&str> = repository.split('/').collect();
    let host = if components.len() > 1
        && (components[0].contains(['.', ':']) || components[0] == "localhost")
    {
        let host = components.remove(0);
        if !registry(host) {
            return ImageClass::Undetermined;
        }
        Some(host)
    } else {
        None
    };
    if components.is_empty() || !components.iter().all(|c| path_component(c)) {
        return ImageClass::Undetermined;
    }
    let hub = matches!(host, None | Some("docker.io") | Some("index.docker.io"));
    if hub && components.len() == 1 {
        components.insert(0, "library");
    }
    if hub && components == ["library", "postgres"] {
        return ImageClass::Official;
    }
    let last = components[components.len() - 1];
    if POSTGRES_NAMES.iter().any(|n| last.contains(n)) {
        return ImageClass::Derived;
    }
    if OTHER_DATABASES.iter().any(|n| last.starts_with(n)) || repository.contains("mssql") {
        return ImageClass::OtherDatabase;
    }
    let shown = if hub {
        let path = if components[0] == "library" {
            &components[1..]
        } else {
            &components[..]
        };
        path.join("/")
    } else {
        format!("{}/{}", host.unwrap_or(""), components.join("/"))
    };
    ImageClass::Other(shown)
}

/// The image lines of a candidate, by class.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Images {
    pub official: u64,
    pub derived: u64,
    pub other_database: u64,
    pub undetermined: u64,
    /// The distinct repositories of the other images.
    pub others: BTreeSet<String>,
}

impl Images {
    /// Every image line of `texts` (each a whole file, read as UTF-8 with
    /// invalid bytes replaced).
    pub fn scan<T: AsRef<[u8]>>(texts: &[T]) -> Images {
        let mut images = Images::default();
        for text in texts {
            let text = String::from_utf8_lossy(text.as_ref());
            for line in text.split('\n') {
                match image_line(line) {
                    Line::None => {}
                    Line::Undetermined => images.undetermined += 1,
                    Line::Image(reference) => match image_class(&reference) {
                        ImageClass::Official => images.official += 1,
                        ImageClass::Derived => images.derived += 1,
                        ImageClass::OtherDatabase => images.other_database += 1,
                        ImageClass::Other(repository) => {
                            images.others.insert(repository);
                        }
                        ImageClass::Undetermined => images.undetermined += 1,
                    },
                }
            }
        }
        images
    }

    /// The three PostgreSQL criteria, in the screen's order. An
    /// undetermined line leaves a criterion open unless a line already
    /// decides it.
    pub fn checks(&self) -> [(Skip, Check); 3] {
        let open = self.undetermined > 0;
        let decide = |fails: bool, passes: bool| {
            if fails {
                Check::Fail
            } else if passes || !open {
                Check::Pass
            } else {
                Check::Unknown(Why::Form)
            }
        };
        let postgres = self.official + self.derived > 0;
        [
            (
                Skip::NoPostgres,
                if postgres {
                    Check::Pass
                } else if open {
                    Check::Unknown(Why::Form)
                } else {
                    Check::Fail
                },
            ),
            (Skip::PostgresImage, decide(self.derived > 0, false)),
            (Skip::OtherDatabase, decide(self.other_database > 0, false)),
        ]
    }

    /// The counts a judgement carries.
    pub fn counts(&self) -> ImageCounts {
        ImageCounts {
            official: self.official,
            derived: self.derived,
            other_database: self.other_database,
            undetermined: self.undetermined,
            other_images: self.others.len() as u64,
        }
    }
}

/// The counts of a candidate's image lines: what the screen log keeps
/// and preflight compares.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImageCounts {
    pub official: u64,
    pub derived: u64,
    pub other_database: u64,
    pub undetermined: u64,
    /// Distinct repositories of other images.
    pub other_images: u64,
}

/// The two runners with plant templates (ADR-072 D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Runner {
    Vitest,
    NodeTest,
}

/// The runner one script runs: a word `vitest` (or a path ending in
/// `/vitest`) in any of its commands, or a word `node` (or a path ending
/// in `/node`) followed by a word `--test` in one command. Commands are
/// split at `;`, `|`, `&`, `(`, `)` and line breaks, words at blanks, and
/// a word's surrounding quotes are dropped.
pub fn script_runs(script: &str) -> Option<Runner> {
    let mut node_test = false;
    for command in script.split([';', '|', '&', '(', ')', '\n']) {
        let words: Vec<&str> = command
            .split_whitespace()
            .map(|w| w.trim_matches(['\'', '"']))
            .collect();
        let named = |w: &str, name: &str| w == name || w.ends_with(&format!("/{name}"));
        if words.iter().any(|w| named(w, "vitest")) {
            return Some(Runner::Vitest);
        }
        if let Some(at) = words.iter().position(|w| named(w, "node"))
            && words[at + 1..].contains(&"--test")
        {
            node_test = true;
        }
    }
    node_test.then_some(Runner::NodeTest)
}

/// The cap on a root `package.json` the rule parses: the screen's query
/// cap, so both sources read the same files.
pub const PACKAGE_JSON_BYTES: usize = 4 << 20;

/// The runner the root `package.json`'s scripts decide, if any: vitest
/// when a script runs it, else `node:test` when a script runs `node
/// --test`. `Err` when the file is no JSON object, or `scripts` is no
/// object of strings.
pub fn script_runner(package_json: &[u8]) -> Result<Option<Runner>, Why> {
    let limits = boneli_json::Limits::new(PACKAGE_JSON_BYTES, 64, 1 << 20).expect("limits");
    let value = boneli_json::parse(package_json, &limits).map_err(|_| Why::Form)?;
    let top = value.as_object().ok_or(Why::Form)?;
    let Some(scripts) = top.get("scripts") else {
        return Ok(None);
    };
    let scripts = scripts.as_object().ok_or(Why::Form)?;
    let mut found = None;
    for (_, script) in scripts.iter() {
        match script_runs(script.as_str().ok_or(Why::Form)?) {
            Some(Runner::Vitest) => return Ok(Some(Runner::Vitest)),
            Some(Runner::NodeTest) => found = Some(Runner::NodeTest),
            None => {}
        }
    }
    Ok(found)
}

/// Whether a root lockfile installs the `vitest` package: `None` when the
/// rule does not recognise the file as a lockfile of a form it reads
/// (ADR-078 D10), so that neither answer rests on a Git LFS pointer, an
/// empty file or a file laid out otherwise. Only a package entry counts,
/// or a direct dependency of an importer; a `vitest` that another package
/// names under `peerDependencies`, `peerDependenciesMeta`,
/// `optionalDependencies` or `dependencies` never does, since a peer
/// range (`@testing-library/jest-dom` 6: `vitest: '>= 0.32'`) installs
/// nothing.
///
/// - npm (`package-lock.json`, lockfile version 2 or 3): read as JSON,
///   a key of `packages` that is `node_modules/vitest` or ends in
///   `/node_modules/vitest`. Version 1 (whose keys are bare names, so a
///   nested `vitest` cannot be told from a top one), another version and
///   a file that is no such JSON are `None`.
/// - Yarn (1 and berry): an unindented entry key one of whose
///   `, `-separated descriptors, quotes dropped, is the package `vitest`
///   (`vitest@^1.0.0:`, `"vitest@npm:4.1.8":`). Recognised by the line
///   `# yarn lockfile v1` or a `__metadata:` of version 4 to 10.
/// - pnpm: a key indented by 2 under the top-level `packages:` or
///   `snapshots:` that is an entry of `vitest` ([`pnpm_entry_name`]); or a
///   key `vitest` of an importer's `dependencies` or `devDependencies`
///   (under `importers:`, or at the top level). Recognised by a top-level
///   `lockfileVersion` 5, 6 or 9 in every document of the file (pnpm 11
///   writes two).
///
/// Both are read by [`lock_keys`], which refuses another layout than the
/// tools write.
///
/// A scoped name (`@vitest/…`) or a longer one (`vitest-environment-nuxt`)
/// is not vitest.
pub fn lockfile_names_vitest(lock: Lockfile, bytes: &[u8]) -> Option<bool> {
    match lock {
        Lockfile::Npm => npm_names_vitest(bytes),
        Lockfile::Yarn => yarn_names_vitest(&String::from_utf8_lossy(bytes)),
        Lockfile::Pnpm => pnpm_names_vitest(&String::from_utf8_lossy(bytes)),
    }
}

/// Whether a Yarn descriptor (`vitest@^1.0.0`, quotes dropped) is of the
/// package `vitest`.
fn is_vitest_descriptor(descriptor: &str) -> bool {
    descriptor
        .trim()
        .trim_matches(['"', '\''])
        .starts_with("vitest@")
}

/// Whether `text` begins as a version does: digits and a `.`.
fn version_like(text: &str) -> bool {
    text.split_once('.')
        .is_some_and(|(major, _)| !major.is_empty() && major.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `text` is a registry's host as pnpm writes it before a package
/// of another registry than the default one: a name with a `.`, or a name
/// with a port (`localhost:4873`, also written `localhost+4873`).
fn registry_host(text: &str) -> bool {
    let (name, port) = match text.split_once([':', '+']) {
        Some((name, port)) => (name, Some(port)),
        None => (text, None),
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && port.map_or(name.contains('.'), |p| {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
        })
}

/// The package name of a key of pnpm's `packages:` or `snapshots:`, `None`
/// for a scoped one: pnpm 5 `/vitest/0.34.6`, pnpm 6 `/vitest@1.0.0`, both
/// with another registry's host in front of the `/`
/// (`registry.npmmirror.com/vitest@0.34.6`), pnpm 9 `vitest@1.2.3` and
/// `vitest@1.2.3(@types/node@20.1.0)`. Behind a host the name must be
/// followed by a version, since `github.com/<owner>/<repository>/<commit>`
/// is a Git dependency.
fn pnpm_entry_name(key: &str) -> Option<&str> {
    let key = key.trim_matches(['"', '\'']);
    let (entry, hosted) = match key.split_once('/') {
        Some(("", rest)) => (rest, false),
        Some((host, rest)) if registry_host(host) => (rest, true),
        _ => (key, false),
    };
    if entry.starts_with('@') {
        return None;
    }
    let (name, version) = entry.split_once(['@', '/'])?;
    (!hosted || version_like(version)).then_some(name)
}

fn npm_names_vitest(bytes: &[u8]) -> Option<bool> {
    let limits = boneli_json::Limits::new(bytes.len().max(1), 64, bytes.len().max(1)).ok()?;
    let value = boneli_json::parse(bytes, &limits).ok()?;
    let version = value.get("lockfileVersion")?.as_number()?.as_u64()?;
    if !(2..=3).contains(&version) {
        return None;
    }
    let packages = value.get("packages")?.as_object()?;
    Some(
        packages
            .keys()
            .any(|k| k == "node_modules/vitest" || k.ends_with("/node_modules/vitest")),
    )
}

/// A key of a Yarn or pnpm lockfile.
#[derive(Clone, Copy)]
struct LockKey<'t> {
    /// Its indentation in spaces.
    indent: usize,
    /// As written, quotes included; `---` for a document separator.
    key: &'t str,
    /// What follows it on its line.
    value: &'t str,
}

/// The keys of a Yarn or pnpm lockfile, `None` when it is not laid out as
/// the tools write it: every unindented line is a comment, a key or `---`
/// (a Git LFS pointer's and a merge conflict's are not), no line is
/// indented by a tab, and what is beneath a key is indented by 2 more than
/// the key. The text of a block scalar and list items are passed over; a
/// long key may be written `? <key>` with its value behind `: ` on the
/// next line.
fn lock_keys(text: &str) -> Option<Vec<LockKey<'_>>> {
    let mut keys = Vec::new();
    // The indentation of a key without a value on the line before, and of
    // the key whose block scalar is being read.
    let mut opened: Option<usize> = None;
    let mut block: Option<usize> = None;
    for line in text.lines() {
        let line = line.trim_end_matches([' ', '\t', '\r']);
        let mut content = line.trim_start_matches(' ');
        let mut indent = line.len() - content.len();
        if content.is_empty() {
            continue;
        }
        if block.is_some_and(|at| indent > at) {
            continue;
        }
        block = None;
        if content.starts_with('\t') {
            return None;
        }
        if content.starts_with('#') {
            continue;
        }
        if opened
            .take()
            .is_some_and(|at| indent > at && indent != at + 2)
        {
            return None;
        }
        if indent == 0 && content == "---" {
            keys.push(LockKey {
                indent,
                key: content,
                value: "",
            });
            continue;
        }
        if content == "-" || content.starts_with("- ") {
            if indent == 0 {
                return None;
            }
            continue;
        }
        if let Some(key) = content.strip_prefix("? ") {
            keys.push(LockKey {
                indent,
                key: key.trim(),
                value: "",
            });
            continue;
        }
        if content == ":" {
            opened = Some(indent);
            continue;
        }
        if let Some(value) = content.strip_prefix(": ") {
            indent += 2;
            content = value.trim_start();
        }
        let (key, value) = match content.strip_suffix(':') {
            Some(key) => (key, ""),
            None => match content.split_once(": ") {
                Some((key, value)) => (key, value.trim()),
                None if indent == 0 => return None,
                // Yarn 1's `version "1.0.0"`.
                None => continue,
            },
        };
        if value.is_empty() {
            opened = Some(indent);
        } else if value.starts_with(['|', '>']) {
            block = Some(indent);
        }
        keys.push(LockKey { indent, key, value });
    }
    Some(keys)
}

/// The berry lockfile versions read: Yarn 2 wrote 4, Yarn 4.0 8, and the
/// newest seen is 10 (2026-12-20); their entry keys have one form.
const BERRY_VERSIONS: RangeInclusive<u64> = 4..=10;

fn yarn_names_vitest(text: &str) -> Option<bool> {
    let keys = lock_keys(text)?;
    let classic = text.lines().any(|l| l.trim_end() == "# yarn lockfile v1");
    let berry = keys.windows(2).any(|pair| {
        (pair[0].indent, pair[0].key) == (0, "__metadata")
            && (pair[1].indent, pair[1].key) == (2, "version")
            && pair[1]
                .value
                .parse()
                .is_ok_and(|v| BERRY_VERSIONS.contains(&v))
    });
    if !classic && !berry {
        return None;
    }
    Some(
        keys.iter()
            .filter(|k| k.indent == 0)
            .any(|k| k.key.split(", ").any(is_vitest_descriptor)),
    )
}

/// Whether `value` is a pnpm `lockfileVersion` the rule reads: 5, 6 or 9
/// with an optional minor one.
fn pnpm_version(value: &str) -> bool {
    let value = value.trim_matches(['"', '\'']);
    let (major, minor) = value.split_once('.').unwrap_or((value, "0"));
    matches!(major, "5" | "6" | "9")
        && !minor.is_empty()
        && minor.bytes().all(|b| b.is_ascii_digit())
}

fn pnpm_names_vitest(text: &str) -> Option<bool> {
    let keys = lock_keys(text)?;
    let documents: Vec<&[LockKey<'_>]> = keys
        .split(|k| k.indent == 0 && k.key == "---")
        .filter(|d| !d.is_empty())
        .collect();
    let recognised = |d: &&[LockKey<'_>]| {
        d.iter()
            .any(|k| k.indent == 0 && k.key == "lockfileVersion" && pnpm_version(k.value))
    };
    if documents.is_empty() || !documents.iter().all(recognised) {
        return None;
    }
    Some(documents.iter().any(|d| pnpm_document_names_vitest(d)))
}

fn pnpm_document_names_vitest(keys: &[LockKey<'_>]) -> bool {
    // The top-level section, and inside `importers:` the importer's
    // dependency section.
    let mut section = "";
    let mut importer_section = "";
    for LockKey { indent, key, .. } in keys {
        let key_name = key.trim_matches(['"', '\'']);
        let names_vitest = match (indent, section) {
            (0, _) => {
                section = key_name;
                importer_section = "";
                false
            }
            (2, "packages" | "snapshots") => pnpm_entry_name(key) == Some("vitest"),
            (2, "dependencies" | "devDependencies") => key_name == "vitest",
            (2, "importers") => {
                importer_section = "";
                false
            }
            (4, "importers") => {
                importer_section = key_name;
                false
            }
            (6, "importers") => {
                key_name == "vitest"
                    && matches!(importer_section, "dependencies" | "devDependencies")
            }
            _ => false,
        };
        if names_vitest {
            return true;
        }
    }
    false
}

/// The OSI-approved licenses GitHub can report as a search item's
/// `license.spdx_id` (ADR-078 D10): GitHub detects only the 47 licenses
/// of choosealicense.com, and of those these 38 carry `isOsiApproved` in
/// the SPDX license list (release of 2026-11-25). Every other value,
/// `NOASSERTION` and an absent license included, fails `license`.
pub const OSI_LICENSES: [&str; 38] = [
    "0BSD",
    "AFL-3.0",
    "AGPL-3.0",
    "Apache-2.0",
    "Artistic-2.0",
    "BlueOak-1.0.0",
    "BSD-2-Clause-Patent",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CECILL-2.1",
    "CERN-OHL-P-2.0",
    "CERN-OHL-S-2.0",
    "CERN-OHL-W-2.0",
    "ECL-2.0",
    "EPL-1.0",
    "EPL-2.0",
    "EUPL-1.1",
    "EUPL-1.2",
    "GPL-2.0",
    "GPL-3.0",
    "ISC",
    "LGPL-2.1",
    "LGPL-3.0",
    "LPPL-1.3c",
    "MIT-0",
    "MIT",
    "MPL-2.0",
    "MS-PL",
    "MS-RL",
    "MulanPSL-2.0",
    "NCSA",
    "OFL-1.1",
    "OSL-3.0",
    "PostgreSQL",
    "Unlicense",
    "UPL-1.0",
    "Zlib",
];

/// Whether a search item's `license.spdx_id` passes `license`.
pub fn license_passes(spdx_id: Option<&str>) -> bool {
    spdx_id.is_some_and(|id| OSI_LICENSES.contains(&id))
}

/// Which of a candidate's files a read takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Every workflow and compose file and the root `package.json`, in
    /// one read (the screen's one GraphQL query).
    Files,
    /// The root lockfile (the screen's raw blob call).
    Lockfile,
}

/// Where the rule reads a candidate from: the screen's API client or
/// preflight's git checkout. The outer `Err` stops the caller (an outage
/// is never a skip); the inner `Err` makes the candidate `undetermined`.
pub trait Source {
    type Error;

    /// The candidate's tree at its commit.
    fn listing(&mut self) -> Result<Result<Listing, Why>, Self::Error>;

    /// The bytes of `paths`, files of the listing, in that order.
    fn read(
        &mut self,
        stage: Stage,
        paths: &[String],
    ) -> Result<Result<Vec<Vec<u8>>, Why>, Self::Error>;
}

/// What the rule says of one candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgement {
    pub verdict: Verdict,
    /// Why, for `Skip(Undetermined)`.
    pub why: Option<Why>,
    /// The test files, once counted.
    pub test_files: Option<u64>,
    /// The image lines, once read.
    pub images: Option<ImageCounts>,
    /// The workflow and compose files the rule read, once listed.
    pub sources: Option<(u64, u64)>,
}

impl Judgement {
    fn new(verdict: Verdict) -> Judgement {
        Judgement {
            verdict,
            why: None,
            test_files: None,
            images: None,
            sources: None,
        }
    }

    /// A candidate counted as `undetermined` for `why`.
    pub fn undetermined(why: Why) -> Judgement {
        Judgement {
            why: Some(why),
            ..Judgement::new(Verdict::Skip(Skip::Undetermined))
        }
    }

    /// A candidate counted under `skip`, decided before any read.
    pub fn skipped(skip: Skip) -> Judgement {
        Judgement::new(Verdict::Skip(skip))
    }
}

/// Judges a candidate from `lockfile` on (ADR-078 D3, D10), reading from
/// `source` only what the next criterion needs: `lockfile`, `test_files`,
/// the three PostgreSQL criteria and `runner`, in that order. `excluded`
/// and `license` come from the pool's search fields and are the caller's.
/// The first criterion that does not pass counts the candidate; one that
/// cannot be decided counts it as `undetermined`.
pub fn judge<S: Source>(source: &mut S) -> Result<Judgement, S::Error> {
    let listing = match source.listing()? {
        Ok(listing) => listing,
        Err(why) => return Ok(Judgement::undetermined(why)),
    };
    let mut judged = Judgement::new(Verdict::Pass);
    let stop = |mut judged: Judgement, check: Check, skip: Skip| -> Option<Judgement> {
        match check {
            Check::Pass => None,
            Check::Fail => {
                judged.verdict = Verdict::Skip(skip);
                Some(judged)
            }
            Check::Unknown(why) => {
                judged.verdict = Verdict::Skip(Skip::Undetermined);
                judged.why = Some(why);
                Some(judged)
            }
        }
    };
    // lockfile
    let (locks, odd_locks) = root_lockfiles(&listing);
    let lock_check = match (locks.is_empty(), odd_locks) {
        (false, _) => Check::Pass,
        (true, true) => Check::Unknown(Why::Form),
        (true, false) => Check::Fail,
    };
    if let Some(j) = stop(judged.clone(), lock_check, Skip::Lockfile) {
        return Ok(j);
    }
    // test_files
    let tests = count_test_files(&listing);
    judged.test_files = Some(tests);
    let tests_check = if (1..=MAX_COUNTED_FILES as u64).contains(&tests) {
        Check::Pass
    } else {
        Check::Fail
    };
    if let Some(j) = stop(judged.clone(), tests_check, Skip::TestFiles) {
        return Ok(j);
    }
    // no_postgres, postgres_image, other_database
    let (sources, odd_sources) = image_sources(&listing);
    let workflows = sources.iter().filter(|p| is_workflow(p)).count() as u64;
    judged.sources = Some((workflows, sources.len() as u64 - workflows));
    if odd_sources {
        return Ok(stop(judged, Check::Unknown(Why::Form), Skip::NoPostgres).expect("stops"));
    }
    let package = listing.kind("package.json");
    let mut paths = sources.clone();
    if package == Some(true) {
        paths.push("package.json".to_owned());
    }
    let texts = match source.read(Stage::Files, &paths)? {
        Ok(texts) if texts.len() == paths.len() => texts,
        Ok(_) => {
            return Ok(stop(judged, Check::Unknown(Why::Bound), Skip::NoPostgres).expect("stops"));
        }
        Err(why) => return Ok(stop(judged, Check::Unknown(why), Skip::NoPostgres).expect("stops")),
    };
    let images = Images::scan(&texts[..sources.len()]);
    judged.images = Some(images.counts());
    for (skip, check) in images.checks() {
        if let Some(j) = stop(judged.clone(), check, skip) {
            return Ok(j);
        }
    }
    // runner
    let scripts = match package {
        None => Ok(None),
        Some(true) => script_runner(&texts[sources.len()]),
        Some(false) => Err(Why::Form),
    };
    let runner_check = match scripts {
        Err(why) => Check::Unknown(why),
        Ok(Some(_)) => Check::Pass,
        Ok(None) => match (locks.as_slice(), odd_locks) {
            ([lock], false) => match source.read(Stage::Lockfile, &[lock.path().to_owned()])? {
                Ok(bytes) if bytes.len() == 1 => match lockfile_names_vitest(*lock, &bytes[0]) {
                    Some(true) => Check::Pass,
                    Some(false) => Check::Fail,
                    None => Check::Unknown(Why::Form),
                },
                Ok(_) => Check::Unknown(Why::Bound),
                Err(why) => Check::Unknown(why),
            },
            // Two root lockfiles: the call bound reads one, and the rule
            // has no reason to prefer either.
            _ => Check::Unknown(Why::Form),
        },
    };
    if let Some(j) = stop(judged.clone(), runner_check, Skip::Runner) {
        return Ok(j);
    }
    Ok(judged)
}

/// A whole listing for tests and preflight: `files` as files, `others` as
/// other entries.
pub fn listing_of<F: AsRef<str>, O: AsRef<str>>(files: &[F], others: &[O]) -> Listing {
    let mut entries: Vec<Entry> = files
        .iter()
        .map(|p| Entry {
            path: p.as_ref().to_owned(),
            file: true,
        })
        .chain(others.iter().map(|p| Entry {
            path: p.as_ref().to_owned(),
            file: false,
        }))
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Listing { entries }
}

/// The files `paths` from `files`, for an in-memory source.
pub fn read_from(files: &BTreeMap<String, Vec<u8>>, paths: &[String]) -> Result<Vec<Vec<u8>>, Why> {
    paths
        .iter()
        .map(|p| files.get(p).cloned().ok_or(Why::State))
        .collect()
}
