//! The synthetic case set of [`super::builds_the_synthetic_set`]: the
//! case repository, `boneli-acceptance`'s fixture `fixtures/replica-node`
//! with a few files of its own, and the cases on it.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use boneli_app::RepoUrl;

use crate::run::{fixture_dir, fixture_repository_without, git};

const SUM_BUGGY: &str = "function sum(values) {
  let total = 0;
  for (let i = 0; i < values.length - 1; i++) {
    total += values[i];
  }
  return total;
}

module.exports = { sum };
";

pub(crate) const SUM_FIXED: &str = "function sum(values) {
  let total = 0;
  for (let i = 0; i < values.length; i++) {
    total += values[i];
  }
  return total;
}

module.exports = { sum };
";

pub(crate) const COMPARE: &str = "// Whether an amount stays within a limit.
function within(amount, limit) {
  return amount <= limit;
}

module.exports = { within };
";

const COMPARE_INJECTED: &str = "// Whether an amount stays within a limit.
function within(amount, limit) {
  return amount < limit;
}

module.exports = { within };
";

/// The records `lib/limits.js` reads. A module, not `.json`: a fix whose
/// changes outside the oracle are all data fails the fix gate (ADR-108,
/// D2), so a data bug builds only in a file ADR-108 D1 counts as code.
const LIMITS_DATA: &str = "module.exports = {
  daily: 500,
  weekly: 2500,
  monthly: 10000,
};
";

const LIMITS_DATA_INJECTED: &str = "module.exports = {
  daily: 500,
  weekly: 250,
  monthly: 10000,
};
";

const LIMITS_JS: &str = "const limits = require('../data/limits');

function limit(period) {
  return limits[period];
}

module.exports = { limit };
";

const LIMITS_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { limit } = require('../lib/limits');

test('the weekly limit is five daily limits', () => {
  assert.strictEqual(limit('weekly'), 5 * limit('daily'));
});
";

/// The later commit's new test, `case-0001`'s oracle.
const TOTAL_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { sum } = require('../lib/sum');

test('a total counts every amount', () => {
  assert.strictEqual(sum([4, 5, 6]), 15);
});
";

const WITHIN_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { within } = require('../lib/compare');

test('an amount equal to its limit is within it', () => {
  assert.strictEqual(within(500, 500), true);
});
";

const PERIODS_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const { limit } = require('../lib/limits');

test('the weekly limit reads two and a half thousand', () => {
  assert.strictEqual(limit('weekly'), 2500);
});
";

/// Passes on every base: `case-0004`'s oracle.
const GREET_TEST: &str = "const test = require('node:test');
const assert = require('node:assert');
const greet = require('../util/greet');

test('a greeting names its guest', () => {
  assert.strictEqual(greet('ada'), 'hello ada');
});
";

pub(crate) fn write(dir: &Path, path: &str, bytes: &[u8]) {
    let at = dir.join(path);
    fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir -p");
    fs::write(at, bytes).expect("write");
}

/// The case repository: the source commit `S` and the later commit `L`
/// on `main`, the tag `v2`, the branch `later` and a note on `L`.
pub(crate) struct Repository {
    pub(crate) dir: PathBuf,
    pub(crate) url: RepoUrl,
    pub(crate) source: String,
    pub(crate) later: String,
}

impl Repository {
    /// The repository `make` made in `base`, read back.
    pub(crate) fn read(base: &Path) -> Repository {
        let dir = base.join("repo");
        let commit = |name: &str| git(&dir, &["rev-parse", name]).trim().to_owned();
        Repository {
            source: commit("refs/tags/v2~1"),
            later: commit("refs/tags/v2"),
            url: RepoUrl::new(format!("file://{}", dir.display())),
            dir,
        }
    }

    pub(crate) fn make(base: &Path) -> Repository {
        let dir = base.join("repo");
        // Not the hand configuration, nor the tests a builder must not see.
        fixture_repository_without(&dir, &["replica.toml", "hidden"]);
        for (path, text) in [
            ("lib/sum.js", SUM_BUGGY),
            ("lib/compare.js", COMPARE),
            ("lib/limits.js", LIMITS_JS),
            ("data/limits.js", LIMITS_DATA),
            ("test/limits.test.js", LIMITS_TEST),
        ] {
            write(&dir, path, text.as_bytes());
        }
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--no-verify", "-m", "source"]);
        write(&dir, "lib/sum.js", SUM_FIXED.as_bytes());
        write(&dir, "test/total.test.js", TOTAL_TEST.as_bytes());
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--no-verify", "-m", "later"]);
        git(&dir, &["tag", "v2"]);
        git(&dir, &["branch", "later"]);
        git(&dir, &["notes", "add", "-m", "a note on the later commit"]);
        Repository::read(base)
    }
}

/// A diff in the Git adapter's format of `files` (path, text; `None`
/// removes it) on the source commit, made in a clone of its own.
fn injection(base: &Path, repo: &Repository, name: &str, files: &[(&str, Option<&str>)]) -> String {
    let clone = base.join(format!("clone-{name}"));
    git(
        base,
        &[
            "clone",
            "-q",
            repo.dir.to_str().expect("UTF-8"),
            clone.to_str().expect("UTF-8"),
        ],
    );
    git(&clone, &["checkout", "-q", &repo.source]);
    for (path, text) in files {
        match text {
            Some(text) => write(&clone, path, text.as_bytes()),
            None => fs::remove_file(clone.join(path)).expect("rm"),
        }
    }
    git(&clone, &["add", "-A"]);
    git(&clone, &["commit", "-q", "--no-verify", "-m", "change"]);
    let diff = git(
        &clone,
        &[
            "diff",
            "--binary",
            "--full-index",
            "--no-renames",
            &repo.source,
            "HEAD",
        ],
    );
    fs::remove_dir_all(&clone).expect("rm the clone");
    diff
}

/// One case of the set, and the hidden values no request may hold.
pub(crate) struct Spec {
    pub(crate) id: &'static str,
    pub(crate) name: &'static str,
    pub(crate) set: &'static str,
    pub(crate) category: &'static str,
    pub(crate) real: bool,
    pub(crate) title: &'static str,
    pub(crate) body: &'static str,
    pub(crate) change: String,
    pub(crate) oracle_path: &'static str,
    pub(crate) oracle_file: &'static str,
    pub(crate) oracle: &'static str,
    pub(crate) truth: (&'static str, u32, &'static str),
    pub(crate) canary: &'static str,
}

impl Spec {
    /// What no request an agent received from the runner may hold.
    pub(crate) fn hidden(&self, repo: &Repository) -> Vec<String> {
        let mut hidden = vec![
            self.id.to_owned(),
            self.name.to_owned(),
            self.oracle_file.to_owned(),
            self.oracle_path.to_owned(),
            self.truth.0.to_owned(),
            self.truth.2.to_owned(),
            self.canary.to_owned(),
            repo.later.clone(),
            repo.later[..7].to_owned(),
        ];
        // The oracle's test name and every line the change adds or
        // removes, at any length. The runner's fields are the authored
        // title and body, the neutral key and the base's id; the test
        // requires before the build that no authored title or body holds
        // a value of its case, so a hit in a request is a leak, never a
        // false hit, and no length bound is needed. A short value would
        // pass the build's own scan (its fix-line class starts at
        // `MIN_FIX_LINE`, 16 bytes), so only this check sees it: the data
        // case's record line, `weekly: 250,`, is 12 bytes.
        hidden.extend(
            self.oracle
                .lines()
                .filter(|l| l.starts_with("test("))
                .map(str::to_owned),
        );
        hidden.extend(
            self.change
                .lines()
                .filter(|l| {
                    (l.starts_with('+') || l.starts_with('-'))
                        && !l.starts_with("+++")
                        && !l.starts_with("---")
                })
                .map(|l| l[1..].trim().to_owned())
                .filter(|l| !l.is_empty()),
        );
        if self.real {
            hidden.push(String::from("acme/ledger"));
        }
        hidden
    }

    fn case_toml(&self, repo: &Repository) -> String {
        let mut text = format!(
            "format = 1\nid = \"{}\"\nset = \"{}\"\ncategory = \"{}\"\nkind = \"{}\"\n",
            self.id,
            self.set,
            self.category,
            if self.real { "real" } else { "injected" }
        );
        if self.real {
            text.push_str(&format!(
                "fix_commits = [\"{}\"]\nfixed_on = \"2026-01-02\"\n",
                repo.later
            ));
        }
        text.push_str(&format!(
            "\n[ticket]\nsource = \"github\"\ntitle = \"{}\"\n\n[base]\nrepository = \"{}\"\n",
            self.title,
            repo.url.as_str()
        ));
        if self.real {
            text.push_str("upstream = \"acme/ledger\"\n");
        }
        text.push_str(&format!(
            "commit = \"{}\"\nname = \"Case Author\"\nemail = \"author@cases.test\"\n\
             message = \"Base of the case\\n\"\n\n[replica]\nfile = \"replica.toml\"\n\n\
             [oracle]\npath = \"{}\"\nfile = \"{}\"\n\n[[truth]]\npath = \"{}\"\n\
             lines = [{}, {}]\nlabel = \"{}\"\n\n[leakage]\ncanaries = [\"{}\"]\n",
            repo.source,
            self.oracle_path,
            self.oracle_file,
            self.truth.0,
            self.truth.1,
            self.truth.1,
            self.truth.2,
            self.canary
        ));
        text
    }

    pub(crate) fn write(&self, cases: &Path, repo: &Repository) {
        let dir = cases.join(self.id);
        fs::create_dir(&dir).expect("the case directory");
        write(&dir, "case.toml", self.case_toml(repo).as_bytes());
        write(&dir, "ticket.md", self.body.as_bytes());
        write(
            &dir,
            &format!("oracle/{}", self.oracle_file),
            self.oracle.as_bytes(),
        );
        let change = if self.real {
            "fix.diff"
        } else {
            "injection.diff"
        };
        write(&dir, change, self.change.as_bytes());
        let replica =
            fs::read(fixture_dir().join("replica.toml")).expect("the fixture's replica.toml");
        write(&dir, "replica.toml", &replica);
    }
}

pub(crate) fn specs(base: &Path, repo: &Repository) -> Vec<Spec> {
    let fix = git(
        &repo.dir,
        &[
            "diff",
            "--binary",
            "--full-index",
            "--no-renames",
            &repo.source,
            &repo.later,
            "--",
            "lib/sum.js",
        ],
    );
    vec![
        Spec {
            id: "case-0001",
            name: "real-sum",
            set: "a",
            category: "code",
            real: true,
            title: "Totals come out short",
            body: "The summary total is lower than the amounts it lists. With three amounts \
                   the total misses one of them.\n",
            change: fix,
            oracle_path: "test/total.test.js",
            oracle_file: "total.test.js",
            oracle: TOTAL_TEST,
            truth: ("lib/sum.js", 3, "loop bound"),
            canary: "skips the final entry",
        },
        Spec {
            id: "case-0002",
            name: "inj-code",
            set: "b",
            category: "code",
            real: false,
            title: "An amount at its limit is refused",
            body: "A payment exactly equal to its limit is reported as over the limit. Smaller \
                   amounts work.\n",
            change: injection(
                base,
                repo,
                "code",
                &[("lib/compare.js", Some(COMPARE_INJECTED))],
            ),
            oracle_path: "test/within.test.js",
            oracle_file: "within.test.js",
            oracle: WITHIN_TEST,
            truth: ("lib/compare.js", 3, "strict comparison"),
            canary: "less than or equal",
        },
        Spec {
            id: "case-0003",
            name: "inj-data",
            set: "b",
            category: "data",
            real: false,
            title: "Weekly limit is far too low",
            body: "Payments of a normal size are refused for the week, although the daily \
                   limit allows them on each day.\n",
            change: injection(
                base,
                repo,
                "data",
                &[
                    ("data/limits.js", Some(LIMITS_DATA_INJECTED)),
                    ("test/limits.test.js", None),
                ],
            ),
            oracle_path: "test/periods.test.js",
            oracle_file: "periods.test.js",
            oracle: PERIODS_TEST,
            truth: ("data/limits.js", 3, "weekly record"),
            canary: "missing zero",
        },
        Spec {
            id: "case-0004",
            name: "bad-oracle",
            set: "b",
            category: "code",
            real: false,
            title: "Greeting reads oddly",
            body: "The greeting shown to a new user reads oddly.\n",
            change: injection(
                base,
                repo,
                "bad",
                &[("lib/compare.js", Some(COMPARE_INJECTED))],
            ),
            oracle_path: "test/greet.test.js",
            oracle_file: "greet.test.js",
            oracle: GREET_TEST,
            truth: ("lib/compare.js", 3, "boundary"),
            canary: "salutation format",
        },
        Spec {
            id: "case-0006",
            name: "inj-snapshot",
            set: "b",
            category: "code",
            real: false,
            title: "A payment at its cap is declined",
            body: "Paying exactly the allowed amount is declined. Anything below it goes \
                   through.\n",
            change: injection(
                base,
                repo,
                "snapshot",
                &[
                    ("lib/compare.js", Some(COMPARE_INJECTED)),
                    ("test/within.test.js.snapshot", Some(WITHIN_SNAPSHOT)),
                ],
            ),
            oracle_path: "test/within.test.js",
            oracle_file: "within.test.js",
            oracle: WITHIN_TEST,
            truth: ("lib/compare.js", 3, "strict comparison"),
            canary: "inclusive bound",
        },
    ]
}

/// Node's snapshot file at `case-0006`'s oracle's default path, which the
/// injection adds: a new test of that name would read its expectation
/// from it (ADR-104 D4), so the rules refuse the case before its push.
const WITHIN_SNAPSHOT: &str = "exports[`within 1`] = `true`;\n";

/// The hidden values of each case, by its id.
pub(crate) fn hidden_values(specs: &[Spec], repo: &Repository) -> BTreeMap<String, Vec<Vec<u8>>> {
    specs
        .iter()
        .map(|s| {
            let values = s.hidden(repo).into_iter().map(String::into_bytes);
            (s.id.to_owned(), values.collect())
        })
        .collect()
}
