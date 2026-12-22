//! `case.toml`: the description of a case, read strictly (ADR-100, D5).
//!
//! Every table's keys are checked before its values: a key the format does
//! not know is refused, naming it, and so is a missing key and a value of
//! the wrong type. Then the values go to [`CaseText::assemble_as`], which
//! applies the case rules in their documented order. No refusal names a
//! value.

use boneli_app::{AllowText, CaseText, KeyProblem, ProbeText, TruthText};
use boneli_toml::{Limits, Table, Value};

/// The longest `case.toml`: `MAX_COMMIT_MESSAGE` (65,536 bytes), the
/// largest field it carries, plus 65,536 bytes for everything else
/// (ADR-100, D5).
pub const MAX_CASE_TOML: usize = 131_072;

/// The deepest nesting `case.toml` has, counting the document as 1:
/// an entry of `[[leakage.allow]]` is a table in an array in a table in the
/// document, and `probe[i].paths` an array in a table in an array in the
/// document.
const MAX_DEPTH: usize = 4;

/// The file names a case directory reserves; `[replica] file` names none
/// of them. `probes` is the directory of the records the program writes
/// (ADR-115, D3): a replica file of that name would make every read of
/// the case fail at `probes`, so it is refused at `replica.file`.
pub const RESERVED: [&str; 7] = [
    "case.toml",
    "ticket.md",
    "fix.diff",
    "injection.diff",
    "built.toml",
    "oracle",
    "probes",
];

/// What `case.toml` holds: the description, without the body, and the two
/// file names it gives.
#[derive(Debug)]
pub struct CaseFile {
    /// The description; its `body` is empty, `ticket.md` fills it.
    pub text: CaseText,
    /// `[replica] file`: the replica configuration's name in the case
    /// directory.
    pub replica_file: String,
    /// `[oracle] file`: the oracle's name in the case directory's
    /// `oracle/`.
    pub oracle_file: String,
}

fn problem(key: impl Into<String>, detail: &'static str) -> KeyProblem {
    KeyProblem {
        key: key.into(),
        detail,
    }
}

fn join(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        String::from(key)
    } else {
        format!("{prefix}.{key}")
    }
}

/// A key the format does not know, in document order, named as
/// [`crate::shown`] shows it.
fn known(table: &Table, prefix: &str, allowed: &[&str]) -> Result<(), KeyProblem> {
    match table.keys().find(|key| !allowed.contains(key)) {
        Some(key) => Err(problem(
            join(prefix, &crate::shown(key.as_bytes())),
            "unknown key",
        )),
        None => Ok(()),
    }
}

fn get<'t>(table: &'t Table, prefix: &str, key: &str) -> Result<&'t Value, KeyProblem> {
    table
        .get(key)
        .ok_or_else(|| problem(join(prefix, key), "missing"))
}

fn string(value: &Value, key: String) -> Result<String, KeyProblem> {
    value
        .as_str()
        .map(String::from)
        .ok_or_else(|| problem(key, "not a string"))
}

fn text(table: &Table, prefix: &str, key: &str) -> Result<String, KeyProblem> {
    string(get(table, prefix, key)?, join(prefix, key))
}

fn sub_table<'t>(table: &'t Table, prefix: &str, key: &str) -> Result<&'t Table, KeyProblem> {
    get(table, prefix, key)?
        .as_table()
        .ok_or_else(|| problem(join(prefix, key), "not a table"))
}

fn array<'t>(value: &'t Value, key: &str) -> Result<&'t [Value], KeyProblem> {
    value.as_array().ok_or_else(|| problem(key, "not an array"))
}

fn strings(value: &Value, key: &str) -> Result<Vec<String>, KeyProblem> {
    array(value, key)?
        .iter()
        .enumerate()
        .map(|(i, v)| string(v, format!("{key}[{i}]")))
        .collect()
}

/// The entries of an array of tables; an absent key is no entry.
fn tables<'t>(table: &'t Table, prefix: &str, key: &str) -> Result<Vec<&'t Table>, KeyProblem> {
    let Some(value) = table.get(key) else {
        return Ok(Vec::new());
    };
    let name = join(prefix, key);
    array(value, &name)?
        .iter()
        .enumerate()
        .map(|(i, v)| {
            v.as_table()
                .ok_or_else(|| problem(format!("{name}[{i}]"), "not a table"))
        })
        .collect()
}

/// A name of one component in a directory: not empty, not `.` or `..`,
/// at most 255 bytes, without `/` or NUL and not starting with `.`, so it
/// is never a hidden file such as a writer's temporary one.
fn file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\0')
}

fn line_number(value: &Value, key: &str) -> Result<u32, KeyProblem> {
    value
        .as_integer()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| problem(key, "not two integers from 0 to 4,294,967,295"))
}

/// Reads `case.toml`'s bytes, in this order: the size, the TOML syntax,
/// the top-level keys, `format`, then each key's type in this order:
/// `id`, `set`, `category`, `kind`, `[ticket]`, `[base]`, `[replica]`
/// with its file name rule, `[oracle]` with its file name rule,
/// `fix_commits`, `fixed_on`, `[[truth]]`, `[leakage]`, `[[probe]]`; each
/// table's keys before its values. The rules on the values are
/// [`CaseText::assemble_as`]'s, after this.
pub fn decode(bytes: &[u8]) -> Result<CaseFile, Refusal> {
    if bytes.len() > MAX_CASE_TOML {
        return Err(Refusal::of(problem(
            "case.toml",
            "longer than 131,072 bytes",
        )));
    }
    let doc = parse(bytes, MAX_CASE_TOML, MAX_DEPTH, "case.toml")?;
    fields(&doc).map_err(Refusal::of)
}

/// A refusal of a file: the key and what is wrong, without a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The key, or the file.
    pub key: String,
    /// What is wrong.
    pub detail: String,
}

impl Refusal {
    /// The refusal of a rule.
    pub fn of(p: KeyProblem) -> Refusal {
        Refusal {
            key: p.key,
            detail: String::from(p.detail),
        }
    }
}

/// `bytes` as a TOML document under the limits, or the refusal of `file`
/// naming the line and column of the first error.
pub fn parse(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
    file: &str,
) -> Result<Table, Refusal> {
    let limits = Limits::new(max_bytes, max_depth).map_err(|_| Refusal {
        key: String::from(file),
        detail: String::from("the parser refused its limits"),
    })?;
    boneli_toml::parse(bytes, &limits).map_err(|e| Refusal {
        key: String::from(file),
        detail: format!(
            "{} at line {}, column {}",
            kind_text(e.kind()),
            e.line(),
            e.column()
        ),
    })
}

fn fields(doc: &Table) -> Result<CaseFile, KeyProblem> {
    known(
        doc,
        "",
        &[
            "format",
            "id",
            "set",
            "category",
            "kind",
            "ticket",
            "base",
            "replica",
            "oracle",
            "fix_commits",
            "fixed_on",
            "truth",
            "leakage",
            "probe",
        ],
    )?;
    if get(doc, "", "format")?.as_integer() != Some(1) {
        return Err(problem("format", "not 1"));
    }
    let id = text(doc, "", "id")?;
    let set = text(doc, "", "set")?;
    let category = text(doc, "", "category")?;
    let kind = text(doc, "", "kind")?;
    let ticket = sub_table(doc, "", "ticket")?;
    known(ticket, "ticket", &["source", "title"])?;
    let ticket_source = text(ticket, "ticket", "source")?;
    let title = text(ticket, "ticket", "title")?;
    let base = sub_table(doc, "", "base")?;
    known(
        base,
        "base",
        &[
            "repository",
            "upstream",
            "commit",
            "name",
            "email",
            "message",
        ],
    )?;
    let repository = text(base, "base", "repository")?;
    let upstream = match base.get("upstream") {
        Some(value) => Some(string(value, String::from("base.upstream"))?),
        None => None,
    };
    let commit = text(base, "base", "commit")?;
    let name = text(base, "base", "name")?;
    let email = text(base, "base", "email")?;
    let message = text(base, "base", "message")?;
    let replica = sub_table(doc, "", "replica")?;
    known(replica, "replica", &["file"])?;
    let replica_file = text(replica, "replica", "file")?;
    if !file_name(&replica_file) || RESERVED.contains(&replica_file.as_str()) {
        return Err(problem(
            "replica.file",
            "not one file name of the case directory: 1 to 255 bytes without `/`, not starting \
             with `.` and none of the format's own names",
        ));
    }
    let oracle = sub_table(doc, "", "oracle")?;
    known(oracle, "oracle", &["path", "file"])?;
    let oracle_path = text(oracle, "oracle", "path")?;
    let oracle_file = text(oracle, "oracle", "file")?;
    if !file_name(&oracle_file) {
        return Err(problem(
            "oracle.file",
            "not one file name: 1 to 255 bytes without `/`, not starting with `.`",
        ));
    }
    let fix_commits = match doc.get("fix_commits") {
        Some(value) => Some(strings(value, "fix_commits")?),
        None => None,
    };
    let fixed_on = match doc.get("fixed_on") {
        Some(value) => Some(string(value, String::from("fixed_on"))?),
        None => None,
    };
    let mut truth = Vec::new();
    for (i, entry) in tables(doc, "", "truth")?.into_iter().enumerate() {
        let prefix = format!("truth[{i}]");
        known(entry, &prefix, &["path", "lines", "label"])?;
        let path = text(entry, &prefix, "path")?;
        let key = join(&prefix, "lines");
        let lines = array(get(entry, &prefix, "lines")?, &key)?;
        let [start, end] = lines else {
            return Err(problem(key, "not two integers from 0 to 4,294,967,295"));
        };
        let start = line_number(start, &key)?;
        let end = line_number(end, &key)?;
        let label = text(entry, &prefix, "label")?;
        truth.push(TruthText {
            path,
            start,
            end,
            label,
        });
    }
    let (canaries, allow) = match doc.get("leakage") {
        Some(value) => {
            let leakage = value
                .as_table()
                .ok_or_else(|| problem("leakage", "not a table"))?;
            known(leakage, "leakage", &["canaries", "allow"])?;
            let canaries = match leakage.get("canaries") {
                Some(value) => strings(value, "leakage.canaries")?,
                None => Vec::new(),
            };
            let mut allow = Vec::new();
            for (i, entry) in tables(leakage, "leakage", "allow")?.into_iter().enumerate() {
                let prefix = format!("leakage.allow[{i}]");
                known(entry, &prefix, &["class", "text"])?;
                allow.push(AllowText {
                    class: text(entry, &prefix, "class")?,
                    text: text(entry, &prefix, "text")?,
                });
            }
            (canaries, allow)
        }
        None => (Vec::new(), Vec::new()),
    };
    let mut probes = Vec::new();
    for (i, entry) in tables(doc, "", "probe")?.into_iter().enumerate() {
        let prefix = format!("probe[{i}]");
        known(entry, &prefix, &["model", "probed_on", "paths", "hit"])?;
        let model = text(entry, &prefix, "model")?;
        let probed_on = text(entry, &prefix, "probed_on")?;
        let paths = strings(get(entry, &prefix, "paths")?, &join(&prefix, "paths"))?;
        let hit = get(entry, &prefix, "hit")?
            .as_bool()
            .ok_or_else(|| problem(join(&prefix, "hit"), "not a boolean"))?;
        probes.push(ProbeText {
            model,
            probed_on,
            paths,
            hit,
        });
    }
    Ok(CaseFile {
        text: CaseText {
            id,
            set,
            category,
            kind,
            ticket_source,
            title,
            body: String::new(),
            repository,
            upstream,
            commit,
            name,
            email,
            message,
            fix_commits,
            fixed_on,
            oracle_path,
            truth,
            canaries,
            allow,
            probes,
        },
        replica_file,
        oracle_file,
    })
}

/// What a TOML syntax error is, without the input it met.
fn kind_text(kind: boneli_toml::ErrorKind) -> &'static str {
    use boneli_toml::ErrorKind as K;
    match kind {
        K::TooLarge => "not TOML: input too large",
        K::TooDeep => "not TOML: nested deeper than the format",
        K::InvalidLimit => "not TOML: the parser refused its limits",
        K::InvalidUtf8 => "not TOML: not UTF-8",
        K::UnexpectedByte => "not TOML: unexpected byte",
        K::UnexpectedEnd => "not TOML: unexpected end",
        K::ControlCharacter => "not TOML: a control character",
        K::InvalidEscape => "not TOML: an invalid escape",
        K::InvalidInteger => "not TOML: an invalid integer",
        K::IntegerOutOfRange => "not TOML: an integer out of range",
        K::DuplicateKey => "not TOML: a key defined twice",
        K::DuplicateTable => "not TOML: a table defined twice",
        K::NotExtensible => "not TOML: a value extended as a table",
        K::Unsupported(_) => "not TOML of the subset: a float, a date or a non-decimal integer",
    }
}

/// `text` as a TOML basic string: `"` and `\` escaped, every control
/// character as `\n`, `\t`, `\r` or `\uXXXX`.
pub fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `case.toml` for `text` with the two file names, as an author writes
/// it; for the adapter's own tests.
#[cfg(test)]
pub fn render(text: &CaseText, replica_file: &str, oracle_file: &str) -> String {
    use std::fmt::Write as _;
    let list = |items: &[String]| {
        let quoted: Vec<String> = items.iter().map(|s| quote(s)).collect();
        format!("[{}]", quoted.join(", "))
    };
    let mut out = String::new();
    let _ = writeln!(out, "format = 1");
    let _ = writeln!(out, "id = {}", quote(&text.id));
    let _ = writeln!(out, "set = {}", quote(&text.set));
    let _ = writeln!(out, "category = {}", quote(&text.category));
    let _ = writeln!(out, "kind = {}", quote(&text.kind));
    if let Some(commits) = &text.fix_commits {
        let _ = writeln!(out, "fix_commits = {}", list(commits));
    }
    if let Some(day) = &text.fixed_on {
        let _ = writeln!(out, "fixed_on = {}", quote(day));
    }
    let _ = writeln!(out, "\n[ticket]");
    let _ = writeln!(out, "source = {}", quote(&text.ticket_source));
    let _ = writeln!(out, "title = {}", quote(&text.title));
    let _ = writeln!(out, "\n[base]");
    let _ = writeln!(out, "repository = {}", quote(&text.repository));
    if let Some(upstream) = &text.upstream {
        let _ = writeln!(out, "upstream = {}", quote(upstream));
    }
    let _ = writeln!(out, "commit = {}", quote(&text.commit));
    let _ = writeln!(out, "name = {}", quote(&text.name));
    let _ = writeln!(out, "email = {}", quote(&text.email));
    let _ = writeln!(out, "message = {}", quote(&text.message));
    let _ = writeln!(out, "\n[replica]\nfile = {}", quote(replica_file));
    let _ = writeln!(out, "\n[oracle]");
    let _ = writeln!(out, "path = {}", quote(&text.oracle_path));
    let _ = writeln!(out, "file = {}", quote(oracle_file));
    for t in &text.truth {
        let _ = writeln!(out, "\n[[truth]]");
        let _ = writeln!(out, "path = {}", quote(&t.path));
        let _ = writeln!(out, "lines = [{}, {}]", t.start, t.end);
        let _ = writeln!(out, "label = {}", quote(&t.label));
    }
    let _ = writeln!(out, "\n[leakage]");
    let _ = writeln!(out, "canaries = {}", list(&text.canaries));
    for a in &text.allow {
        let _ = writeln!(out, "\n[[leakage.allow]]");
        let _ = writeln!(out, "class = {}", quote(&a.class));
        let _ = writeln!(out, "text = {}", quote(&a.text));
    }
    for p in &text.probes {
        let _ = writeln!(out, "\n[[probe]]");
        let _ = writeln!(out, "model = {}", quote(&p.model));
        let _ = writeln!(out, "probed_on = {}", quote(&p.probed_on));
        let _ = writeln!(out, "paths = {}", list(&p.paths));
        let _ = writeln!(out, "hit = {}", p.hit);
    }
    out
}
