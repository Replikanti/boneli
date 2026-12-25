//! Placeholders in configuration strings, and the values a single test
//! puts into them (ADR-058, D4).
//!
//! A string of the configuration is a [`Template`]: literal text and
//! placeholders `{name}`, with `{{` and `}}` for literal braces. Any other
//! brace is an error, and so is a placeholder the place does not allow:
//! each place lists its own ([`Template::parse`]). `{test_file}` and
//! `{test_name_pattern}` must each be a whole argument, so the test file
//! can never become part of an option (`--x={test_file}`); the others may
//! stand between literal text, as in `DATABASE_URL={database_url}`.
//! Rendering replaces each placeholder with its value as is: argv elements
//! and environment values reach `execve` without a shell, so nothing needs
//! quoting.

use std::fmt;

/// A placeholder and the value it stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Placeholder {
    /// `{test_file}`: the selected test file, relative to the workspace.
    TestFile,
    /// `{test_name_pattern}`: the anchored, escaped pattern of the selected
    /// case's name ([`name_pattern`]).
    TestNamePattern,
    /// `{junit}`: the path the suite writes its JUnit report to.
    Junit,
    /// `{database_url}`: the run's own copy of the template database.
    DatabaseUrl,
    /// `{seed_url}`: the seed database the data steps build.
    SeedUrl,
    /// `{database}`: a database name, in `[data] url` only.
    Database,
}

impl Placeholder {
    /// Every placeholder, in a fixed order.
    pub const ALL: [Placeholder; 6] = [
        Placeholder::TestFile,
        Placeholder::TestNamePattern,
        Placeholder::Junit,
        Placeholder::DatabaseUrl,
        Placeholder::SeedUrl,
        Placeholder::Database,
    ];

    /// The name between the braces.
    pub fn name(self) -> &'static str {
        match self {
            Placeholder::TestFile => "test_file",
            Placeholder::TestNamePattern => "test_name_pattern",
            Placeholder::Junit => "junit",
            Placeholder::DatabaseUrl => "database_url",
            Placeholder::SeedUrl => "seed_url",
            Placeholder::Database => "database",
        }
    }

    /// Whether it must be a whole argument.
    pub fn whole_only(self) -> bool {
        matches!(self, Placeholder::TestFile | Placeholder::TestNamePattern)
    }
}

impl fmt::Display for Placeholder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{{{}}}", self.name())
    }
}

/// One piece of a template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// Literal text, braces already unescaped.
    Text(String),
    /// A placeholder.
    Slot(Placeholder),
}

/// A configuration string with its placeholders found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pieces: Vec<Piece>,
}

/// The values a rendering puts into the placeholders; a placeholder
/// without a value fails the rendering.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Values {
    /// `{test_file}`.
    pub test_file: Option<String>,
    /// `{test_name_pattern}`.
    pub test_name_pattern: Option<String>,
    /// `{junit}`.
    pub junit: Option<String>,
    /// `{database_url}`.
    pub database_url: Option<String>,
    /// `{seed_url}`.
    pub seed_url: Option<String>,
    /// `{database}`.
    pub database: Option<String>,
}

impl Values {
    fn get(&self, slot: Placeholder) -> Option<&str> {
        match slot {
            Placeholder::TestFile => self.test_file.as_deref(),
            Placeholder::TestNamePattern => self.test_name_pattern.as_deref(),
            Placeholder::Junit => self.junit.as_deref(),
            Placeholder::DatabaseUrl => self.database_url.as_deref(),
            Placeholder::SeedUrl => self.seed_url.as_deref(),
            Placeholder::Database => self.database.as_deref(),
        }
    }
}

impl Template {
    /// A template that renders to `text` as it is, its braces included.
    pub fn text(text: &str) -> Template {
        Template {
            pieces: vec![Piece::Text(String::from(text))],
        }
    }

    /// Parses `text`, allowing only the placeholders in `allowed`. The
    /// error names the problem; the caller adds where it is.
    pub fn parse(text: &str, allowed: &[Placeholder]) -> Result<Template, String> {
        let mut pieces = Vec::new();
        let mut literal = String::new();
        let mut rest = text;
        while let Some(at) = rest.find(['{', '}']) {
            literal.push_str(&rest[..at]);
            let tail = &rest[at..];
            if let Some(after) = tail.strip_prefix("{{") {
                literal.push('{');
                rest = after;
                continue;
            }
            if let Some(after) = tail.strip_prefix("}}") {
                literal.push('}');
                rest = after;
                continue;
            }
            if tail.starts_with('}') {
                return Err(String::from(
                    "a single } that closes no placeholder; write }} for a literal brace",
                ));
            }
            let Some(close) = tail.find('}') else {
                return Err(String::from(
                    "a single { that opens no placeholder; write {{ for a literal brace",
                ));
            };
            let name = &tail[1..close];
            let Some(slot) = Placeholder::ALL.into_iter().find(|p| p.name() == name) else {
                return Err(format!(
                    "unknown placeholder {{{}}}; write {{{{ and }}}} for literal braces",
                    escape_for_detail(name)
                ));
            };
            if !allowed.contains(&slot) {
                return Err(format!("the placeholder {slot} is not allowed here"));
            }
            if !literal.is_empty() {
                pieces.push(Piece::Text(std::mem::take(&mut literal)));
            }
            pieces.push(Piece::Slot(slot));
            rest = &tail[close + 1..];
        }
        literal.push_str(rest);
        if !literal.is_empty() {
            pieces.push(Piece::Text(literal));
        }
        let template = Template { pieces };
        if let Some(slot) = template
            .slots()
            .find(|s| s.whole_only() && template.pieces.len() != 1)
        {
            return Err(format!(
                "the placeholder {slot} must be a whole argument, with nothing before or after it"
            ));
        }
        Ok(template)
    }

    /// The pieces, in order.
    pub fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    /// The placeholders, in order, repeats included.
    pub fn slots(&self) -> impl Iterator<Item = Placeholder> + '_ {
        self.pieces.iter().filter_map(|p| match p {
            Piece::Slot(s) => Some(*s),
            Piece::Text(_) => None,
        })
    }

    /// The text, when the template has no placeholder.
    pub fn literal(&self) -> Option<String> {
        let mut out = String::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(t) => out.push_str(t),
                Piece::Slot(_) => return None,
            }
        }
        Some(out)
    }

    /// The string with every placeholder replaced by its value.
    pub fn render(&self, values: &Values) -> Result<String, String> {
        let mut out = String::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(t) => out.push_str(t),
                Piece::Slot(s) => match values.get(*s) {
                    Some(v) => out.push_str(v),
                    None => return Err(format!("no value for the placeholder {s}")),
                },
            }
        }
        Ok(out)
    }
}

/// A name from the input, quoted and escaped for an error detail, and cut
/// to 64 characters: a detail never carries control characters or a whole
/// hostile value.
pub fn escape_for_detail(text: &str) -> String {
    let mut out: String = text.chars().take(64).flat_map(char::escape_debug).collect();
    if text.chars().nth(64).is_some() {
        out.push_str("...");
    }
    out
}

/// The characters [`name_pattern`] escapes: every metacharacter of a
/// JavaScript regular expression outside a character class.
pub const PATTERN_METACHARACTERS: &str = "\\^$.|?*+()[]{}";

/// The pattern that matches exactly `name`: `^`, the name with every one of
/// [`PATTERN_METACHARACTERS`] escaped by a backslash, and `$`. Other
/// characters, Unicode included, are kept byte for byte. An empty name,
/// and one with NUL, a line feed or a carriage return, is refused: the
/// runner would match it across lines or not at all.
pub fn name_pattern(name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err(String::from("the test name is empty"));
    }
    if name.contains(['\0', '\n', '\r']) {
        return Err(String::from(
            "the test name contains NUL, a line feed or a carriage return",
        ));
    }
    let mut out = String::with_capacity(name.len() + 2);
    out.push('^');
    for c in name.chars() {
        if PATTERN_METACHARACTERS.contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('$');
    Ok(out)
}

/// The pattern a `File` selection hands to `{test_name_pattern}` (#17,
/// ADR-065 D1): it matches every name, one with a line break included, in
/// vitest's `-t` and in Node's `--test-name-pattern`, which both read it
/// as a JavaScript regular expression (`[\s\S]` is any character, line
/// terminators too, where `.` is not). It holds no ` > `, so Cal.diy's
/// command, which rewrites every ` > ` of the pattern, passes it on as it
/// is, and [`name_from_pattern`] reads no name from it, so it is never the
/// pattern of a single test.
pub const MATCH_ALL: &str = "^[\\s\\S]*$";

/// The name a pattern of [`name_pattern`] matches; `None` for anything
/// that function does not produce.
pub fn name_from_pattern(pattern: &str) -> Option<String> {
    let inner = pattern.strip_prefix('^')?.strip_suffix('$')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let next = chars.next()?;
            if !PATTERN_METACHARACTERS.contains(next) {
                return None;
            }
            out.push(next);
        } else if PATTERN_METACHARACTERS.contains(c) {
            return None;
        } else {
            out.push(c);
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[Placeholder] = &Placeholder::ALL;

    #[test]
    fn agent_placeholders_only_whole_arguments() {
        for text in [
            "--x={test_file}",
            "{test_file}x",
            "-t{test_name_pattern}",
            "{test_file}{test_name_pattern}",
            "{{{test_file}",
        ] {
            let got = Template::parse(text, ALL);
            assert!(
                got.as_ref().is_err_and(|e| e.contains("whole argument")),
                "{text:?}: {got:?}"
            );
        }
        let whole = Template::parse("{test_file}", ALL).expect("a whole argument");
        assert_eq!(whole.pieces(), &[Piece::Slot(Placeholder::TestFile)]);
        // The others may stand between literal text.
        for (text, slot) in [
            ("--outputFile.junit={junit}", Placeholder::Junit),
            ("DATABASE_URL={database_url}", Placeholder::DatabaseUrl),
            ("{seed_url}?schema=public", Placeholder::SeedUrl),
            ("postgresql://127.0.0.1/{database}", Placeholder::Database),
        ] {
            let t = Template::parse(text, ALL).expect(text);
            assert_eq!(t.slots().collect::<Vec<_>>(), [slot], "{text:?}");
        }
    }

    #[test]
    fn unknown_placeholder_refused() {
        for text in ["{foo}", "a{}b", "{Junit}", "{ junit}", "{test-file}"] {
            let got = Template::parse(text, ALL);
            assert!(
                got.as_ref()
                    .is_err_and(|e| e.contains("unknown placeholder")),
                "{text:?}: {got:?}"
            );
        }
        for text in ["{", "a{b", "}", "a}b", "{{}", "{junit"] {
            assert!(Template::parse(text, ALL).is_err(), "{text:?}");
        }
    }

    #[test]
    fn placeholder_outside_its_places_refused() {
        let got = Template::parse("{database_url}", &[Placeholder::Junit]);
        assert!(
            got.as_ref().is_err_and(|e| e.contains("not allowed here")),
            "{got:?}"
        );
    }

    #[test]
    fn brace_escape_round_trips() {
        let t = Template::parse("{{x}}", ALL).expect("escaped braces");
        assert_eq!(t.literal().as_deref(), Some("{x}"));
        assert_eq!(t.render(&Values::default()).as_deref(), Ok("{x}"));
        let mixed = Template::parse("{{{junit}}}", ALL).expect("braces around a slot");
        let values = Values {
            junit: Some(String::from("/tmp/r.xml")),
            ..Values::default()
        };
        assert_eq!(mixed.render(&values).as_deref(), Ok("{/tmp/r.xml}"));
        assert_eq!(mixed.literal(), None);
    }

    #[test]
    fn render_needs_every_value() {
        let t = Template::parse("a={junit}", ALL).expect("valid");
        assert!(t.render(&Values::default()).is_err());
        // Values go in as they are: no quoting, no second expansion.
        let values = Values {
            junit: Some(String::from("{database} $(x) ' \"")),
            ..Values::default()
        };
        assert_eq!(t.render(&values).as_deref(), Ok("a={database} $(x) ' \""));
    }

    #[test]
    fn name_pattern_escapes_every_metacharacter() {
        for c in PATTERN_METACHARACTERS.chars() {
            let name = format!("a{c}b");
            assert_eq!(name_pattern(&name), Ok(format!("^a\\{c}b$")), "{c:?}");
        }
        assert_eq!(
            name_pattern("Calendar > handles (UTC+1) [x].*"),
            Ok(String::from(
                "^Calendar > handles \\(UTC\\+1\\) \\[x\\]\\.\\*$"
            ))
        );
        // Characters that are special only inside a class stay as they are.
        assert_eq!(name_pattern("a-b,c"), Ok(String::from("^a-b,c$")));
    }

    #[test]
    fn name_pattern_refuses_blank_nul_newline() {
        for name in ["", "a\0b", "a\nb", "a\rb", "\n"] {
            assert!(name_pattern(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn name_pattern_keeps_unicode() {
        let name = "zjištění ✓ 😀 \u{200b}";
        let pattern = name_pattern(name).expect("valid");
        assert_eq!(&pattern.as_bytes()[1..pattern.len() - 1], name.as_bytes());
    }

    #[test]
    fn name_pattern_round_trips() {
        let names = [
            "a",
            "\\",
            "\\\\",
            "^$",
            "a.b|c?d*e+f(g)h[i]j{k}l",
            "ends with \\",
            "x > y > z",
            "{test_file}",
            "😀\\😀",
        ];
        for name in names {
            let pattern = name_pattern(name).expect("valid");
            assert_eq!(name_from_pattern(&pattern).as_deref(), Some(name));
        }
        // Every pair of the metacharacters and a plain letter.
        let alphabet: Vec<char> = format!("{PATTERN_METACHARACTERS}az").chars().collect();
        for a in &alphabet {
            for b in &alphabet {
                let name = format!("{a}{b}");
                let pattern = name_pattern(&name).expect("valid");
                assert_eq!(name_from_pattern(&pattern), Some(name));
            }
        }
        for not_ours in ["a", "^a", "a$", "^a.b$", "^a\\b$", "^$", "^a\\$"] {
            assert_eq!(name_from_pattern(not_ours), None, "{not_ours:?}");
        }
    }

    /// The match-all pattern is one argument no single test's pattern
    /// equals, and the ` > ` rewrite of a configuration's command leaves
    /// it as it is.
    #[test]
    fn match_all_is_no_single_pattern() {
        assert_eq!(MATCH_ALL, r"^[\s\S]*$");
        assert_eq!(name_from_pattern(MATCH_ALL), None);
        assert!(!MATCH_ALL.contains(" > "));
        assert!(!MATCH_ALL.contains(['\0', '\n', '\r']));
    }

    #[test]
    fn detail_escape_is_bounded() {
        assert_eq!(escape_for_detail("a\nb"), "a\\nb");
        let long = "x".repeat(100);
        assert_eq!(escape_for_detail(&long), format!("{}...", "x".repeat(64)));
    }
}
