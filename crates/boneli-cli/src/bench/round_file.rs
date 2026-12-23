//! The round file of `boneli bench` (ADR-119, D4): what one benchmark round
//! is, in TOML, read under the configuration file's rules. Every wrong key
//! is named at once, and no value of the file is ever repeated in an error.

use std::cell::RefCell;
use std::path::Path;

use boneli_agent_claude_code::valid_model;
use boneli_app::RoundAgent;
use boneli_domain::bench::MAX_ROUND_NAME;
use boneli_domain::{Budget, Date, PatchLimits};
use boneli_toml::{Limits, MAX_DEPTH};

use crate::config::{Keys, patch_limits, positive, run_budget};

/// The largest round file. Every key at its widest takes 438 bytes; the
/// rest is room for the operator's comments, as in the onboarding
/// benchmark's run file (ADR-119, D4).
pub const MAX_ROUND_FILE_BYTES: usize = 4_096;

/// The most bytes of an unknown key an error repeats.
const SHOWN_KEY: usize = 64;

/// One round, as its file states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundFile {
    /// The round's public name.
    pub label: String,
    /// The model of the measured round.
    pub model: String,
    /// The model's training cutoff, if it has one.
    pub cutoff: Option<Date>,
    /// The controls beside the oracle, in the order they run: the decoy,
    /// then the questions.
    pub controls: Vec<RoundAgent>,
    /// One case's budget.
    pub budget: Budget,
    /// The most the measured round may cost.
    pub max_round_cost_micro_usd: u64,
    /// The size bounds of a fix.
    pub patch_limits: PatchLimits,
    /// The file as it was read, for the round's private directory.
    pub bytes: Vec<u8>,
}

/// Reads and checks the round file at `path`; every problem, at least one,
/// on refusal.
pub fn load(path: &Path) -> Result<RoundFile, Vec<String>> {
    let bytes =
        crate::config::read_operator_file(path, MAX_ROUND_FILE_BYTES).map_err(|e| vec![e])?;
    parse(&bytes)
}

/// The keys of `bytes`.
pub fn parse(bytes: &[u8]) -> Result<RoundFile, Vec<String>> {
    let limits = Limits::new(MAX_ROUND_FILE_BYTES, MAX_DEPTH)
        .map_err(|e| vec![format!("the limits: {e}")])?;
    let table = boneli_toml::parse(bytes, &limits)
        .map_err(|e| vec![format!("it is no TOML this program reads: {e}")])?;
    let problems = RefCell::new(Vec::new());
    let mut keys = Keys::new(String::new(), Some(&table), &problems).echo_at_most(SHOWN_KEY);
    let format = keys.required(Keys::integer, "format");
    if format.is_some_and(|n| n != 1) {
        keys.problem("format", "must be 1");
    }
    let label = keys.required(Keys::text, "label");
    if label.is_some_and(|l| !valid_label(l)) {
        keys.problem(
            "label",
            "must be 1 to 64 bytes of printable ASCII without a backslash, not only spaces",
        );
    }
    let model = keys.required(Keys::text, "model");
    if model.is_some_and(|m| !valid_model(m) || m.len() > MAX_ROUND_NAME || m == "none") {
        keys.problem(
            "model",
            "must be a model id of at most 64 bytes, not \"none\"",
        );
    }
    let cutoff = keys.required(Keys::text, "cutoff").and_then(|text| {
        let cutoff = match text {
            "none" => Some(None),
            date => Date::parse(date).ok().map(Some),
        };
        if cutoff.is_none() {
            keys.problem("cutoff", "must be a date \"YYYY-MM-DD\" or \"none\"");
        }
        cutoff
    });
    let controls = controls(&mut keys);
    let mut budget = keys.section("budget");
    let case = run_budget(&mut budget);
    let max_round_cost_micro_usd = positive(&mut budget, "max_round_cost_micro_usd");
    budget.done();
    let patch_limits = patch_limits(&mut keys);
    keys.done();
    let round = match (
        label,
        model,
        cutoff,
        case,
        max_round_cost_micro_usd,
        patch_limits,
    ) {
        (Some(label), Some(model), Some(cutoff), Some(budget), Some(max), Some(patch_limits)) => {
            Some(RoundFile {
                label: label.to_owned(),
                model: model.to_owned(),
                cutoff,
                controls,
                budget,
                max_round_cost_micro_usd: max,
                patch_limits,
                bytes: bytes.to_vec(),
            })
        }
        _ => None,
    };
    let problems = problems.into_inner();
    match round {
        Some(round) if problems.is_empty() => Ok(round),
        _ => Err(problems),
    }
}

/// What the aggregate prints as it stands: `escaped_name` neither cuts nor
/// escapes it, so the line and the file say the same name.
fn valid_label(label: &str) -> bool {
    label.len() <= MAX_ROUND_NAME
        && label
            .bytes()
            .all(|b| (0x20..=0x7E).contains(&b) && b != b'\\')
        && label.bytes().any(|b| b != b' ')
}

/// The controls named in `controls`, in the order they run.
fn controls(keys: &mut Keys<'_>) -> Vec<RoundAgent> {
    let mut named = Vec::new();
    for (at, text) in keys.texts("controls") {
        let control = [RoundAgent::Decoy, RoundAgent::Questions]
            .into_iter()
            .find(|c| c.name() == text);
        match control {
            // The oracle always runs: a list that names it, or could leave
            // it out, would say otherwise.
            None => keys.problem(&at, "must be \"decoy\" or \"questions\""),
            Some(control) if named.contains(&control) => {
                keys.problem(&at, "names a control for the second time");
            }
            Some(control) => named.push(control),
        }
    }
    named.sort_by_key(|c| c.name());
    named
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A round file's text that is refused by nothing.
    pub(crate) const GOOD: &str = "format = 1\nlabel = \"round one\"\nmodel = \"model-a\"\n\
        cutoff = \"none\"\ncontrols = [\"questions\", \"decoy\"]\n[budget]\n\
        cost_micro_usd = 100000\nduration_ms = 1800000\nmax_round_cost_micro_usd = 450000\n";

    fn with(from: &str, to: &str) -> Result<RoundFile, Vec<String>> {
        assert!(GOOD.contains(from), "{from} is in the good file");
        parse(GOOD.replacen(from, to, 1).as_bytes())
    }

    fn refused(from: &str, to: &str, key: &str) {
        let problems = with(from, to).expect_err(to);
        assert!(
            problems.iter().any(|p| p.contains(key)),
            "{to}: {problems:?} names {key}"
        );
        assert_eq!(problems.len(), 1, "{to}: {problems:?}");
    }

    #[test]
    fn a_good_round_file() {
        let round = parse(GOOD.as_bytes()).expect("good");
        assert_eq!(round.label, "round one");
        assert_eq!(round.model, "model-a");
        assert_eq!(round.cutoff, None);
        assert_eq!(round.controls, [RoundAgent::Decoy, RoundAgent::Questions]);
        assert_eq!(round.budget.cost_micro_usd, 100_000);
        assert_eq!(round.budget.duration_ms, 1_800_000);
        assert_eq!(round.max_round_cost_micro_usd, 450_000);
        assert_eq!(round.patch_limits, PatchLimits::DEFAULT);
        assert_eq!(round.bytes, GOOD.as_bytes());
    }

    #[test]
    fn round_names_at_their_bounds() {
        let label = |n: usize| format!("label = \"{}\"", "a".repeat(n));
        let model = |n: usize| format!("model = \"{}\"", "a".repeat(n));
        for n in [1, 64] {
            assert_eq!(
                with("label = \"round one\"", &label(n)).expect("ok").label,
                "a".repeat(n)
            );
            assert_eq!(
                with("model = \"model-a\"", &model(n)).expect("ok").model,
                "a".repeat(n)
            );
        }
        for n in [0, 65] {
            refused("label = \"round one\"", &label(n), "label");
            refused("model = \"model-a\"", &model(n), "model");
        }
    }

    #[test]
    fn label_is_plain_ascii() {
        for bad in [
            "a\\u200Bb",
            "a\\u00A0b",
            "\\u0430bc",
            "a\\tb",
            "a\\\\b",
            "   ",
            "a\\u007Fb",
            "a\\nb",
        ] {
            refused("round one", bad, "label");
        }
        for good in [" a", "~", "a \\\"b\\\" #1"] {
            let round = with("round one", good).expect(good);
            // What the aggregate prints is the label itself.
            assert_eq!(
                boneli_domain::bench::escaped_name(&round.label),
                round.label
            );
        }
    }

    #[test]
    fn model_forms() {
        for good in ["haiku", "claude-haiku-4-5-20251001", "None"] {
            assert_eq!(with("model-a", good).expect(good).model, good);
        }
        for bad in ["none", "-p", "a b", "a\\nb", "mod\\u00E8le"] {
            refused("model-a", bad, "model");
        }
    }

    #[test]
    fn cutoff_forms() {
        let dated = with("cutoff = \"none\"", "cutoff = \"2026-02-28\"").expect("a date");
        assert_eq!(dated.cutoff, Date::parse("2026-02-28").ok());
        assert!(dated.cutoff.is_some());
        for bad in ["", "2026-02-30", "2026-2-3", "None", " none"] {
            refused("\"none\"", &format!("\"{bad}\""), "cutoff");
        }
        refused("cutoff = \"none\"\n", "", "cutoff");
        refused("\"none\"", "1", "cutoff");
    }

    #[test]
    fn controls_forms() {
        let list = "[\"questions\", \"decoy\"]";
        assert_eq!(with(list, "[]").expect("empty").controls, []);
        let none = with("controls = [\"questions\", \"decoy\"]\n", "").expect("missing");
        assert_eq!(none.controls, []);
        assert_eq!(
            with(list, "[\"questions\"]").expect("one").controls,
            [RoundAgent::Questions]
        );
        refused(list, "[\"oracle\"]", "controls[0]");
        refused(list, "[\"measured\"]", "controls[0]");
        refused(list, "[\"Decoy\"]", "controls[0]");
        refused(list, "[\"decoy\", \"decoy\"]", "controls[1]");
        refused(list, "\"decoy\"", "controls");
        refused(list, "[1]", "controls[0]");
    }

    #[test]
    fn budget_bounds() {
        for (key, line) in [
            ("budget.cost_micro_usd", "cost_micro_usd = 100000"),
            ("budget.duration_ms", "duration_ms = 1800000"),
            (
                "budget.max_round_cost_micro_usd",
                "max_round_cost_micro_usd = 450000",
            ),
        ] {
            let name = line.split(' ').next().expect("a name");
            // `cost_micro_usd` is no key's end but its own line's start.
            let line = format!("\n{line}\n");
            for bad in ["0", "-1", "\"1\""] {
                refused(&line, &format!("\n{name} = {bad}\n"), key);
            }
            refused(&line, "\n", key);
            for good in ["1", "9223372036854775807"] {
                with(&line, &format!("\n{name} = {good}\n")).expect(good);
            }
        }
        let missing = with(
            "[budget]\ncost_micro_usd = 100000\nduration_ms = 1800000\n\
             max_round_cost_micro_usd = 450000\n",
            "",
        )
        .expect_err("no budget");
        assert_eq!(missing.len(), 3, "{missing:?}");
    }

    #[test]
    fn patch_bounds() {
        let patch = |key: &str, n: u64| parse(format!("{GOOD}[patch]\n{key} = {n}\n").as_bytes());
        for (key, max) in [
            ("max_changed_files", 324),
            ("max_changed_lines", 4_294_967_295),
            ("max_changed_bytes", 4_294_967_295),
        ] {
            for n in [1, max] {
                patch(key, n).expect(key);
            }
            for n in [0, max + 1] {
                let problems = patch(key, n).expect_err(key);
                assert_eq!(problems.len(), 1, "{problems:?}");
                assert!(
                    problems[0].contains(&format!("patch.{key}")),
                    "{problems:?}"
                );
            }
        }
        let files = patch("max_changed_files", 3).expect("files");
        assert_eq!(files.patch_limits.max_changed_files.get(), 3);
        assert_eq!(
            files.patch_limits.max_changed_lines,
            PatchLimits::DEFAULT.max_changed_lines
        );
    }

    #[test]
    fn round_file_refusals_name_no_value() {
        const CANARY: &str = "canary-7f3a";
        let texts = [
            GOOD.replace("round one", &format!("{CANARY}\\u200B")),
            GOOD.replace("model-a", &format!("{CANARY} x")),
            GOOD.replace("\"none\"", &format!("\"{CANARY}\"")),
            GOOD.replace("\"decoy\"", &format!("\"{CANARY}\"")),
            GOOD.replace("format = 1", &format!("format = \"{CANARY}\"")),
            GOOD.replace("= 450000", &format!("= \"{CANARY}\"")),
            format!("extra = \"{CANARY}\"\n{GOOD}"),
            format!("{GOOD}extra = \"{CANARY}\"\n"),
            format!("label = \"{CANARY}\"\n{GOOD}"),
            format!("label = {CANARY} {CANARY}\n"),
        ];
        for text in &texts {
            let problems = parse(text.as_bytes()).expect_err(text);
            assert!(!problems.is_empty());
            for problem in &problems {
                assert!(!problem.contains(CANARY), "{problem}");
            }
        }
        // An unknown key is named, a long one by its start only.
        let unknown = parse(format!("{GOOD}extra = 1\n").as_bytes()).expect_err("unknown");
        assert!(unknown[0].contains("budget.extra"), "{unknown:?}");
        let long = format!("{} = 1\n{GOOD}", "k".repeat(300));
        let long = parse(long.as_bytes()).expect_err("unknown");
        assert!(!long[0].contains(&"k".repeat(65)), "{long:?}");
        // Not UTF-8, and a byte order mark.
        assert!(parse(b"format = 1\nlabel = \"\xff\"\n").is_err());
        assert!(parse(format!("\u{feff}{GOOD}").as_bytes()).is_err());
        // Every wrong key at once.
        let all = parse(b"").expect_err("nothing");
        for key in [
            "format",
            "label",
            "model",
            "cutoff",
            "budget.cost_micro_usd",
            "budget.duration_ms",
            "budget.max_round_cost_micro_usd",
        ] {
            assert!(all.iter().any(|p| p.starts_with(key)), "{key}: {all:?}");
        }
        assert_eq!(all.len(), 7, "{all:?}");
        for other in ["0", "2"] {
            refused("format = 1", &format!("format = {other}"), "format");
        }
    }

    #[test]
    fn round_file_size_bound() {
        let padded = |n: usize| {
            let mut text = GOOD.to_owned();
            text.push('#');
            while text.len() < n {
                text.push('x');
            }
            text
        };
        assert!(parse(padded(4_096).as_bytes()).is_ok());
        assert!(parse(padded(4_097).as_bytes()).is_err());
        let scratch = crate::work::tests::Scratch::new();
        let path = scratch.path().join("round.toml");
        std::fs::write(&path, padded(4_096)).expect("write");
        assert!(load(&path).is_ok());
        std::fs::write(&path, padded(4_097)).expect("write");
        assert!(load(&path).is_err());
    }

    /// The widest file of ADR-119 D4's table, and the table's own numbers.
    #[test]
    fn round_file_bounds_match_the_adr() {
        let max = i64::MAX;
        let widest = format!(
            "format = 1\nlabel = \"{}\"\nmodel = \"{}\"\ncutoff = \"2026-12-23\"\n\
             controls = [\"decoy\", \"questions\"]\n[budget]\ncost_micro_usd = {max}\n\
             duration_ms = {max}\nmax_round_cost_micro_usd = {max}\n[patch]\n\
             max_changed_files = 324\nmax_changed_lines = 4294967295\n\
             max_changed_bytes = 4294967295\n",
            "l".repeat(64),
            "m".repeat(64),
        );
        parse(widest.as_bytes()).expect("the widest file is good");
        assert_eq!(widest.len(), 438);
        assert_eq!(MAX_ROUND_FILE_BYTES - widest.len(), 3_658);
        let adr = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/adr/119-the-case-build-command.md"),
        )
        .expect("ADR-119");
        for stated in ["438 B", "3,658 B", "4,096 B"] {
            assert!(adr.contains(stated), "ADR-119 states {stated}");
        }
    }
}
