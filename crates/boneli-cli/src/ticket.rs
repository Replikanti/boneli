//! The ticket file of `boneli run` (ADR-102, D3): the bug report the run
//! starts from, as an operator writes it. TOML, at most 1 MiB, four keys:
//! `source` (`github`, `gitlab`, `jira` or `sentry`), `key`, `title` and
//! `body`. An unknown key is an error, and so is a blank key or title
//! (`Ticket::blank_field`); the body may be empty. The file is read under
//! the configuration file's rules: only root or the runner's user may be
//! able to change it, since the agent reads it as its task.

use std::cell::RefCell;
use std::path::Path;

use boneli_domain::{Ticket, TicketField, TicketSource};
use boneli_toml::{Limits, MAX_DEPTH};

use crate::config::Keys;

/// The largest ticket file.
pub const MAX_TICKET_BYTES: usize = 1 << 20;

/// The `source` values, in the order the domain lists them.
const SOURCES: [(&str, TicketSource); 4] = [
    ("github", TicketSource::GitHub),
    ("gitlab", TicketSource::GitLab),
    ("jira", TicketSource::Jira),
    ("sentry", TicketSource::Sentry),
];

/// Reads and checks the ticket file at `path`; every problem, at least one,
/// on refusal.
pub fn load(path: &Path) -> Result<Ticket, Vec<String>> {
    let bytes = crate::config::read_operator_file(path, MAX_TICKET_BYTES).map_err(|e| vec![e])?;
    parse(&bytes)
}

/// The keys of `bytes`.
pub fn parse(bytes: &[u8]) -> Result<Ticket, Vec<String>> {
    let limits =
        Limits::new(MAX_TICKET_BYTES, MAX_DEPTH).map_err(|e| vec![format!("the limits: {e}")])?;
    let table = boneli_toml::parse(bytes, &limits)
        .map_err(|e| vec![format!("it is no TOML this program reads: {e}")])?;
    let problems = RefCell::new(Vec::new());
    let mut keys = Keys::new(String::new(), Some(&table), &problems).echo_at_most(64);
    let source = keys.required(Keys::text, "source").and_then(|text| {
        let found = SOURCES.iter().find(|(name, _)| *name == text);
        if found.is_none() {
            keys.problem(
                "source",
                "must be \"github\", \"gitlab\", \"jira\" or \"sentry\"",
            );
        }
        found.map(|(_, source)| *source)
    });
    let key = keys.required(Keys::text, "key").map(str::to_owned);
    let title = keys.required(Keys::text, "title").map(str::to_owned);
    let body = keys.required(Keys::text, "body").map(str::to_owned);
    keys.done();
    let ticket = match (source, key, title, body) {
        (Some(source), Some(key), Some(title), Some(body)) => Some(Ticket {
            source,
            key,
            title,
            body,
        }),
        _ => None,
    };
    if let Some(field) = ticket.as_ref().and_then(Ticket::blank_field) {
        let name = match field {
            TicketField::Key => "key",
            TicketField::Title => "title",
        };
        problems
            .borrow_mut()
            .push(format!("{name} must not be blank"));
    }
    let problems = problems.into_inner();
    match ticket {
        Some(ticket) if problems.is_empty() => Ok(ticket),
        _ => Err(problems),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "source = \"github\"\nkey = \"acme/app#12\"\ntitle = \"The total is off by one\"\nbody = \"\"\"\nSteps.\n\"\"\"\n";

    fn refused(text: &str) -> Vec<String> {
        match parse(text.as_bytes()) {
            Ok(t) => panic!("{text}\nloaded as {t:?}"),
            Err(problems) => {
                assert!(!problems.is_empty());
                problems
            }
        }
    }

    /// The plan's edge case `ticket_file_rules`.
    #[test]
    fn ticket_file_rules() {
        let ticket = parse(GOOD.as_bytes()).expect("a ticket");
        assert_eq!(ticket.source, TicketSource::GitHub);
        assert_eq!(ticket.key, "acme/app#12");
        assert_eq!(ticket.title, "The total is off by one");
        assert_eq!(ticket.body, "Steps.\n");
        for (name, source) in SOURCES {
            let text = GOOD.replace("\"github\"", &format!("\"{name}\""));
            assert_eq!(parse(text.as_bytes()).expect(name).source, source);
        }
        // An empty body passes; a blank key or title does not.
        let empty_body = GOOD.replace("\"\"\"\nSteps.\n\"\"\"", "\"\"");
        assert_eq!(parse(empty_body.as_bytes()).expect("empty body").body, "");
        let blank_key = GOOD.replace("\"acme/app#12\"", "\" \\t\"");
        assert_eq!(refused(&blank_key), ["key must not be blank"]);
        let blank_title = GOOD.replace("\"The total is off by one\"", "\"\"");
        assert_eq!(refused(&blank_title), ["title must not be blank"]);
        let invisible = GOOD.replace("\"The total is off by one\"", "\"\u{200b}\u{feff} \"");
        assert_eq!(refused(&invisible), ["title must not be blank"]);
        // Unknown keys and sources, missing keys and wrong types.
        let unknown = format!("{GOOD}priority = 1\n");
        assert_eq!(refused(&unknown), ["priority is no key this program knows"]);
        let long = format!("{GOOD}{} = 1\n", "x".repeat(200));
        let problem = &refused(&long)[0];
        assert!(
            problem.contains("(200 bytes)") && problem.len() < 150,
            "{problem}"
        );
        let upper = GOOD.replace("\"github\"", "\"GitHub\"");
        assert!(refused(&upper)[0].starts_with("source must be"));
        let lines = [
            ("source", "source = \"github\"\n"),
            ("key", "key = \"acme/app#12\"\n"),
            ("title", "title = \"The total is off by one\"\n"),
            ("body", "body = \"\"\n"),
        ];
        for (key, _) in lines {
            let text: String = lines
                .iter()
                .filter(|(k, _)| *k != key)
                .map(|(_, line)| *line)
                .collect();
            assert!(
                refused(&text).contains(&format!("{key} is missing")),
                "{key}: {text}"
            );
        }
        assert_eq!(
            refused(&GOOD.replace("key = \"acme/app#12\"", "key = 12")),
            ["key must be a string, it is an integer"]
        );
        // The size bound.
        let mut at = GOOD.replace("body = \"\"\"\nSteps.\n\"\"\"\n", "body = '");
        at.push_str(&"b".repeat(MAX_TICKET_BYTES - at.len() - 2));
        at.push_str("'\n");
        assert_eq!(at.len(), MAX_TICKET_BYTES);
        parse(at.as_bytes()).expect("a ticket at the bound");
        let over = at.replace("'\n", "b'\n");
        assert!(refused(&over)[0].starts_with("it is no TOML"));
    }
}
