//! `probes/<SHA-256 of the model>.toml`: a probe record the program
//! wrote, written by `write_probe` and read strictly (ADR-115, D3).

use std::fmt::Write as _;

use boneli_app::MAX_PROBE_MODEL_BYTES;
use boneli_domain::{CaseError, Date, MAX_GUESSED_PATH_BYTES, MAX_GUESSED_PATHS, Probe};
use boneli_https::Sha256;
use boneli_toml::{Table, Value};

use crate::case_file::{Refusal, parse, quote};

/// The directory of the records, beneath the case's directory.
pub const PROBE_DIR: &str = "probes";

/// The longest record file. The largest record the rules admit is a
/// model of [`MAX_PROBE_MODEL_BYTES`] (128) bytes and
/// [`MAX_GUESSED_PATHS`] (5) paths of [`MAX_GUESSED_PATH_BYTES`] (4,095)
/// bytes each. Neither holds a control character, so TOML's escaping at
/// most doubles them (`"` and `\`): 5 × (2 × 4,095 + 4) = 40,970 bytes of
/// paths with their quotes and separators, 2 × 128 + 2 = 258 of model, and
/// under 150 of comment, keys and the other values, 41,378 bytes in all,
/// rounded up to the next power of two. A record never nears it, and a file
/// grown past it by hand is refused before it is parsed.
pub const MAX_PROBE_TOML: usize = 65_536;

/// The most records one case holds: one per model it is probed with. A
/// read takes at most 64 × 65,536 = 4,194,304 bytes of records; one more
/// is refused, never cut, since a dropped hit would let a contaminated
/// case count.
pub const MAX_PROBE_RECORDS: usize = 64;

/// The deepest nesting: the `paths` array, counting the document as 1.
const MAX_DEPTH: usize = 2;

/// The keys of a record, exactly.
const KEYS: [&str; 5] = ["format", "model", "probed_on", "paths", "hit"];

/// The file name of `model`'s record: 64 lowercase hex digits of the
/// SHA-256 of its bytes and `.toml`. A model holds any character but a
/// control one, so its own bytes would not make a safe name; the hash does,
/// and one model has one name, which makes one record per model, a miss
/// created only and a hit renamed over a miss.
pub fn file_name(model: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(model.as_bytes());
    let mut name = String::with_capacity(69);
    for byte in hash.finish() {
        let _ = write!(name, "{byte:02x}");
    }
    name.push_str(".toml");
    name
}

/// Whether `name` has the form of a record's file name, whatever model it
/// is of.
pub fn record_form(name: &[u8]) -> bool {
    name.len() == 69
        && name.ends_with(b".toml")
        && name[..64]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// The record `probe` as `write_probe` writes it.
pub fn render(probe: &Probe) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Written by write_probe (ADR-115, D3); never edited by hand."
    );
    let _ = writeln!(out, "format = 1");
    let _ = writeln!(out, "model = {}", quote(probe.model()));
    let _ = writeln!(out, "probed_on = {}", quote(&probe.probed_on().render()));
    let paths: Vec<String> = probe.paths().iter().map(|p| quote(p)).collect();
    let _ = writeln!(out, "paths = [{}]", paths.join(", "));
    let _ = writeln!(out, "hit = {}", probe.hit());
    out
}

fn refusal(key: &str, detail: &str) -> Refusal {
    Refusal {
        key: format!("probes.{key}"),
        detail: String::from(detail),
    }
}

fn get<'t>(doc: &'t Table, key: &str) -> Result<&'t Value, Refusal> {
    doc.get(key).ok_or_else(|| refusal(key, "missing"))
}

fn text<'t>(doc: &'t Table, key: &str) -> Result<&'t str, Refusal> {
    get(doc, key)?
        .as_str()
        .ok_or_else(|| refusal(key, "not a string"))
}

/// Reads a record's bytes, in this order: the size, the TOML syntax, the
/// keys (exactly [`KEYS`], an unknown one named by [`crate::shown`]),
/// `format` 1, `model`, `probed_on` a date, `paths` an array of strings,
/// `hit` a boolean, then the record's own rules (`Probe::new`). A refusal
/// names the key as `probes.<key>`. Whether `hit` is what its paths give
/// is the port's check (`check_probe_record`), against the current truth.
pub fn decode(bytes: &[u8]) -> Result<Probe, Refusal> {
    if bytes.len() > MAX_PROBE_TOML {
        return Err(refusal("toml", "longer than 65,536 bytes"));
    }
    let doc = parse(bytes, MAX_PROBE_TOML, MAX_DEPTH, "probes.toml")?;
    if let Some(key) = doc.keys().find(|key| !KEYS.contains(key)) {
        return Err(Refusal {
            key: format!("probes.{}", crate::shown(key.as_bytes())),
            detail: String::from("unknown key"),
        });
    }
    if get(&doc, "format")?.as_integer() != Some(1) {
        return Err(refusal("format", "not 1"));
    }
    let model = text(&doc, "model")?;
    let probed_on = Date::parse(text(&doc, "probed_on")?)
        .map_err(|_| refusal("probed_on", "not a YYYY-MM-DD date"))?;
    let mut paths = Vec::new();
    for value in get(&doc, "paths")?
        .as_array()
        .ok_or_else(|| refusal("paths", "not an array"))?
    {
        let path = value
            .as_str()
            .ok_or_else(|| refusal("paths", "holds a value that is not a string"))?;
        paths.push(String::from(path));
    }
    let hit = get(&doc, "hit")?
        .as_bool()
        .ok_or_else(|| refusal("hit", "not a boolean"))?;
    Probe::new(model, probed_on, paths, hit).map_err(|e| match e {
        CaseError::ProbePath { .. } => refusal("paths", "fails the citation path rule"),
        _ => refusal("model", "blank"),
    })
}

/// Bounds the record cap's derivation leans on, so a change to either
/// rule fails here first.
const _: () = {
    assert!(MAX_PROBE_MODEL_BYTES == 128);
    assert!(MAX_GUESSED_PATHS == 5);
    assert!(MAX_GUESSED_PATH_BYTES == 4_095);
    assert!(
        MAX_GUESSED_PATHS * (2 * MAX_GUESSED_PATH_BYTES + 4) + 2 * MAX_PROBE_MODEL_BYTES + 2 + 150
            <= MAX_PROBE_TOML
    );
};
