//! The benchmark's rules on fixtures (#15, ADR-078 D4 to D8), run by every
//! `cargo test`: the run file and the list, the out directory and the row
//! selection, the record codec, the class and its clock, the public rows'
//! verdicts, the aggregate and both guards. Every repository named here
//! is invented.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use std::sync::{Mutex, PoisonError};

use boneli_app::{
    AgentPolicy, BuildEnvironmentError, EnvironmentAgent, EnvironmentProposal, EnvironmentRequest,
    ExitStatus, FaultOrigin, GitError, JobFailure, Limits, PodLimits, ProposalReport, Refusals,
    ReplicaError, SandboxError, SuiteRun, TestReport,
};
use boneli_domain::{
    Budget, BudgetDimension, BuildOutcome, CommitSha, EvidenceRef, JudgeRule, Overrun, Transcript,
    TrialStep, Usage,
};
use boneli_sandbox_linux::tree::{Problem, TreeError};

use boneli_agent_claude_code::Playbook;

use crate::env_builder::Fragments;
use crate::support::bench::aggregate::{AggregateError, Identity, aggregate, guard};
use crate::support::bench::classify::{
    CAL_DIY_LOWEST, CallLog, Calls, DOCUMENSO_PASSED, FailedCall, JobFacts, Port, RecAgent,
    RecJobs, RowFacts, VerdictFacts, band, cal_diy_verdict, classify, clock_bound, covers,
    documenso_verdict, git_is_adapter, names_skia, replica_is_adapter, row_clock_bound,
    suite_timed_out,
};
use crate::support::bench::inputs::{
    At, InputError, LIST_VAR, List, OUT_VAR, OutDir, ROW_VAR, RUN_VAR, VarError, check_playbook,
    github_repository, parse_list, parse_row, parse_run_file, preflight_inputs, read_list,
    read_run_file, row_inputs,
};
use crate::support::bench::record::{
    BANDS, Band, Class, JOB_ENDS, JobEnd, LastRefusal, Record, RowId, VOIDS, Verdict, VoidKind,
    parse_records,
};
use boneli_workspace::{DEFAULT_MAX_NODES, Kind};

use crate::support::bench::pod::{
    AgentPod, COPIES_BESIDE_A_POD, FIXTURE_AGENT_POD, Footprint, INODE_XATTR_ALLOWANCE, Listed,
    Oversized, POLICY_POD_MEMORY, PROBE_FILES, ROW_SCOPE_BYTES, RUNNER_COPIES, RUNNER_MARGIN,
    SNAPSHOT_MAX, TMPFS_INODE_UNIT, agent_mount_points, agent_pod_limits, charges_base_pages,
    copy_in_nodes, inodes_with_xattrs, listed_bounds, listed_bounds_under, listing_workspace,
    nodes_over_cap, pod_nodes, snapshot_ceiling, snapshot_nodes, store_of,
};
use crate::support::bench::row::RowRun;
use crate::support::bench::{
    AgentSettings, DRAW_COMMITMENTS, HostClass, HostSettings, Salt, SaltError, commitment_of,
    public_repositories, row_policy, salted_hash,
};
use crate::support::{Scratch, fixture_git, hex, sha256};

// ------------------------------------------------------------ fixtures

const VERSION: &str = "sha256-0123456789abcdef";
const OTHER_VERSION: &str = "sha256-fedcba9876543210";

/// An invented draw salt; a real one is private until its round's
/// aggregate is published, and only its commitment, in
/// [`DRAW_COMMITMENTS`], is here.
const TEST_SALT: &str = "15e3ab8b7c9f33291ef0281b32e89c2aa0219eaab4f77878e700b59b197ca16e";

/// The invented salt's commitment, as a literal (checked against
/// `commitment_of` in `list_salt_matches_the_commitment`).
const TEST_COMMITMENT: &str = "752c9dd70d082bcfc85411d2f703b63196dc415a5c088b4709952cde513ef87b";

/// The invented rounds: round 1 is the invented salt's.
const TEST_ROUNDS: &[&str] = &[TEST_COMMITMENT];

/// The invented salt's own commitment.
fn commitment() -> String {
    commitment_of(TEST_SALT)
}

fn salt() -> Salt {
    Salt::parse(TEST_SALT, &commitment()).expect("the invented salt")
}

/// The invented public rows the list rules are checked against.
fn public() -> Vec<(String, String)> {
    vec![
        ("public-one".to_owned(), "first".to_owned()),
        ("public-two".to_owned(), "second".to_owned()),
    ]
}

/// An invented candidate of the draw.
#[derive(Clone)]
struct Candidate {
    owner: String,
    name: String,
    commit: String,
    step: u8,
    other_images: u64,
}

/// An invented commit: 40 hex characters of the SHA-256 of `n`, so
/// every 7-character prefix differs.
fn commit_of(n: u64) -> String {
    hex(&sha256(format!("invented-commit-{n}").as_bytes()))[..40].to_owned()
}

/// `n` invented candidates of `step`, in the salted order.
fn candidates(n: usize, step: u8, tag: &str) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = (0..n)
        .map(|k| Candidate {
            owner: format!("{tag}-owner-{k}"),
            name: format!("widget.{k}_x"),
            commit: commit_of(k as u64 + u64::from(step) * 1000),
            step,
            other_images: (k % 3) as u64,
        })
        .collect();
    out.sort_by_key(|c| salted_hash(&salt(), &c.owner, &c.name));
    out
}

/// A list's parts, rendered by [`ListText::text`].
#[derive(Clone)]
struct ListText {
    rows: Vec<Candidate>,
    step: u8,
    exhausted: bool,
    /// `None`: the rows plus the skips.
    screened: Option<u64>,
    /// `None`: `screened` plus 100, or `screened` when exhausted.
    pool: Option<u64>,
    skips: [u64; 10],
    version: String,
    round: u64,
    salt: String,
    /// `None`: one invented version per earlier round, none of them
    /// `version` (up to round 64; none above).
    earlier: Option<Vec<String>>,
    extra_top: String,
}

const SKIP_KEYS: [&str; 10] = [
    "excluded",
    "license",
    "lockfile",
    "test_files",
    "no_postgres",
    "postgres_image",
    "other_database",
    "other_service",
    "runner",
    "undetermined",
];

impl ListText {
    fn full() -> ListText {
        ListText::of(candidates(18, 0, "acme"))
    }

    fn of(rows: Vec<Candidate>) -> ListText {
        ListText {
            rows,
            step: 0,
            exhausted: false,
            screened: None,
            pool: None,
            skips: [2, 1, 0, 0, 5, 0, 0, 0, 0, 0],
            version: VERSION.to_owned(),
            round: 1,
            earlier: None,
            salt: TEST_SALT.to_owned(),
            extra_top: String::new(),
        }
    }

    fn exhausted(rows: Vec<Candidate>) -> ListText {
        let mut list = ListText::of(rows);
        list.step = 2;
        list.exhausted = true;
        list
    }

    fn text(&self) -> String {
        let screened = self
            .screened
            .unwrap_or(self.rows.len() as u64 + self.skips.iter().sum::<u64>());
        let pool = self.pool.unwrap_or(if self.exhausted {
            screened
        } else {
            screened + 100
        });
        let earlier = self.earlier.clone().unwrap_or_else(|| {
            (1..self.round.min(65))
                .map(|k| format!("sha256-{k:016x}"))
                .collect()
        });
        let earlier = if earlier.is_empty() {
            String::new()
        } else {
            let quoted: Vec<String> = earlier.iter().map(|v| format!("\"{v}\"")).collect();
            format!("earlier_versions = [{}]\n", quoted.join(", "))
        };
        let mut t = format!(
            "format = 1\nround = {}\nsalt = \"{}\"\ndrawn = \"2026-12-20\"\nplaybook_version = \"{}\"\n\
             {earlier}step = {}\nexhausted = {}\n{}[screen]\npool = {pool}\nscreened = {screened}\n",
            self.round, self.salt, self.version, self.step, self.exhausted, self.extra_top
        );
        for (key, n) in SKIP_KEYS.iter().zip(self.skips) {
            t.push_str(&format!("{key} = {n}\n"));
        }
        for (k, row) in self.rows.iter().enumerate() {
            t.push_str(&format!(
                "[[row]]\nid = \"p{:02}\"\nurl = \"https://github.com/{}/{}\"\ncommit = \"{}\"\n\
                 step = {}\nother_images = {}\n",
                k + 1,
                row.owner,
                row.name,
                row.commit,
                row.step,
                row.other_images
            ));
        }
        t
    }

    fn parse(&self) -> Result<List, InputError> {
        parse_list(&self.text(), &public(), TEST_ROUNDS)
    }
}

fn run_text(version: &str, class: &str, duration: u64) -> String {
    format!(
        "format = 1\n[agent]\nplaybook_version = \"{version}\"\nround = 1\n[host]\n\
         class = \"{class}\"\nbuild_duration_ms = {duration}\n"
    )
}

/// A private directory with files of chosen modes.
struct Files {
    dir: Scratch,
}

impl Files {
    fn new(tag: &str) -> Files {
        Files {
            dir: Scratch::private(tag),
        }
    }

    fn write(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.dir.path(name);
        fs::write(&path, bytes).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }
}

fn getter(vars: Vec<(&'static str, OsString)>) -> impl Fn(&str) -> Option<OsString> {
    move |name: &str| {
        vars.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
    }
}

// ------------------------------------------------------------ the list

#[test]
fn list_row_count_follows_exhausted() {
    assert!(ListText::full().parse().is_ok());
    for n in [0, 17, 19] {
        let list = ListText::of(candidates(n, 0, "acme"));
        assert!(
            matches!(list.parse(), Err(InputError::RowCount { rows, .. }) if rows == n),
            "{n} rows without exhausted"
        );
    }
    for n in [0, 17] {
        let list = ListText::exhausted(candidates(n, 0, "acme"));
        assert!(list.parse().is_ok(), "{n} rows, exhausted at step 2");
    }
    let list = ListText::exhausted(candidates(18, 0, "acme"));
    assert!(matches!(
        list.parse(),
        Err(InputError::RowCount { rows: 18, .. })
    ));
    for step in [0, 1] {
        let mut list = ListText::exhausted(candidates(5, 0, "acme"));
        list.step = step;
        assert!(
            matches!(
                list.parse(),
                Err(InputError::Field {
                    field: "exhausted",
                    ..
                })
            ),
            "exhausted at step {step}"
        );
    }
}

#[test]
fn list_ids_are_p01_to_p18() {
    let good = ListText::full().text();
    for bad in ["p00", "p19", "P01", "p1", "p\u{200b}01", "p02"] {
        // The first row's id replaced: every one is refused there.
        let text = good.replacen("id = \"p01\"", &format!("id = \"{bad}\""), 1);
        assert!(
            matches!(
                parse_list(&text, &public(), TEST_ROUNDS),
                Err(InputError::Field { field: "id", .. })
            ),
            "{bad:?}"
        );
    }
    for k in 1..=18 {
        assert_eq!(
            RowId::parse(&format!("p{k:02}")),
            Some(RowId::Drawn(k as u8))
        );
    }
}

#[test]
fn list_url_has_one_canonical_form() {
    let base = ListText::full();
    let first = &base.rows[0];
    let canonical = format!("https://github.com/{}/{}", first.owner, first.name);
    let forms = [
        format!("http://github.com/{}/{}", first.owner, first.name),
        format!("{canonical}.git"),
        format!("{canonical}/"),
        format!("https://user@github.com/{}/{}", first.owner, first.name),
        format!("{canonical}/tree/main"),
        format!("https://gitlab.com/{}/{}", first.owner, first.name),
        format!("https://g\u{0456}thub.com/{}/{}", first.owner, first.name),
        format!("https://github.com/{}\u{ff0f}{}", first.owner, first.name),
        format!("https://github.com/{}\u{200b}/{}", first.owner, first.name),
        format!("https://github.com/../{}", first.name),
        format!("https://github.com/{}/..", first.owner),
        format!("https://github.com/{}/.GIT", first.owner),
    ];
    for form in forms {
        let text = base.text().replacen(&canonical, &form, 1);
        assert!(
            matches!(
                parse_list(&text, &public(), TEST_ROUNDS),
                Err(InputError::Field { field: "url", .. })
            ),
            "{form:?}"
        );
    }
    // The grammar's whole alphabet in one URL.
    let mut odd = ListText::full();
    odd.rows[0].owner = "O-w-n".to_owned();
    odd.rows[0].name = "na.me_x".to_owned();
    odd.rows
        .sort_by_key(|c| salted_hash(&salt(), &c.owner, &c.name));
    assert!(odd.parse().is_ok());
}

#[test]
fn list_commit_is_40_lowercase_hex() {
    let base = ListText::full();
    let commit = base.rows[0].commit.clone();
    for bad in [
        commit[..39].to_owned(),
        format!("{commit}0"),
        commit.to_uppercase(),
        format!("{}g", &commit[..39]),
    ] {
        let text = base.text().replacen(&commit, &bad, 1);
        assert!(
            matches!(
                parse_list(&text, &public(), TEST_ROUNDS),
                Err(InputError::Field {
                    field: "commit",
                    ..
                })
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn list_refuses_duplicates_and_public_rows() {
    let mut list = ListText::exhausted(candidates(3, 0, "acme"));
    let mut twin = list.rows[0].clone();
    twin.owner = twin.owner.to_uppercase();
    list.rows.push(twin);
    list.rows
        .sort_by_key(|c| salted_hash(&salt(), &c.owner, &c.name));
    assert!(matches!(
        list.parse(),
        Err(InputError::Field { field: "url", .. })
    ));
    // The invented public rows, and the shipped ones read from
    // `replicas/`, in another ASCII case.
    for (owner, name) in public().into_iter().chain(public_repositories()) {
        let mut list = ListText::exhausted(candidates(3, 0, "acme"));
        list.rows.push(Candidate {
            owner: owner.to_ascii_uppercase(),
            name,
            commit: commit_of(77),
            step: 0,
            other_images: 0,
        });
        list.rows
            .sort_by_key(|c| salted_hash(&salt(), &c.owner, &c.name));
        let mut publics = public();
        publics.extend(public_repositories());
        assert!(
            matches!(
                parse_list(&list.text(), &publics, TEST_ROUNDS),
                Err(InputError::Field { field: "url", .. })
            ),
            "a public row"
        );
    }
}

#[test]
fn list_rows_follow_the_draw_order() {
    let mut swapped = ListText::full();
    swapped.rows.swap(3, 4);
    assert!(matches!(
        swapped.parse(),
        Err(InputError::Field { field: "url", .. })
    ));
    // A step-1 row after every step-0 row, whatever its hash.
    let mut rows = candidates(9, 0, "acme");
    let step1 = candidates(9, 1, "beta");
    let smallest_first = rows[0].clone();
    rows.extend(step1.clone());
    let mut mixed = ListText::of(rows);
    mixed.step = 1;
    assert!(
        step1.iter().any(|c| salted_hash(&salt(), &c.owner, &c.name)
            < salted_hash(&salt(), &smallest_first.owner, &smallest_first.name)
            || salted_hash(&salt(), &c.owner, &c.name)
                < salted_hash(&salt(), &mixed.rows[8].owner, &mixed.rows[8].name)),
        "the fixture has a step-1 row with a smaller hash than a step-0 row"
    );
    assert!(mixed.parse().is_ok());
    // A step-0 row after a step-1 row.
    let mut back = mixed.clone();
    back.rows.swap(8, 9);
    assert!(back.parse().is_err());
    // A row's step above the list's.
    let mut above = mixed.clone();
    above.step = 0;
    assert!(matches!(
        above.parse(),
        Err(InputError::Field { field: "step", .. })
    ));
}

#[test]
fn screen_counts_add_up() {
    let mut list = ListText::full();
    list.skips = [982, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    list.pool = Some(5_000);
    for (screened, ok) in [(1_000, true), (999, false), (1_001, false)] {
        list.screened = Some(screened);
        assert_eq!(list.parse().is_ok(), ok, "screened {screened}");
    }
    list.screened = Some(1_000);
    list.pool = Some(999);
    assert!(matches!(list.parse(), Err(InputError::Screen { .. })));
    let mut dry = ListText::exhausted(candidates(18 - 7, 0, "acme"));
    dry.skips = [989, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for (pool, ok) in [(1_000, true), (1_001, false)] {
        dry.pool = Some(pool);
        assert_eq!(dry.parse().is_ok(), ok, "exhausted, pool {pool}");
    }
    let mut kept = ListText::full();
    kept.skips[7] = 1;
    assert!(matches!(
        kept.parse(),
        Err(InputError::Field {
            field: "other_service",
            ..
        })
    ));
}

#[test]
fn list_header_has_one_form() {
    let mut key = ListText::full();
    key.extra_top = "evidence = \"x\"\n".to_owned();
    assert!(key.parse().is_err());
    for date in [
        "2026-02-30",
        "2026-13-01",
        "26-12-20",
        "2026-12-2x",
        "1900-02-29",
        "2027-02-29",
    ] {
        let text = ListText::full().text().replacen("2026-12-20", date, 1);
        assert!(
            matches!(
                parse_list(&text, &public(), TEST_ROUNDS),
                Err(InputError::Field { field: "drawn", .. })
            ),
            "{date}"
        );
    }
    for leap in ["2028-02-29", "2000-02-29"] {
        let text = ListText::full().text().replacen("2026-12-20", leap, 1);
        assert!(parse_list(&text, &public(), TEST_ROUNDS).is_ok(), "{leap}");
    }
    // The step is 0, 1 or 2; a count is never negative.
    let mut step = ListText::exhausted(candidates(3, 0, "acme"));
    step.step = 3;
    assert!(matches!(
        step.parse(),
        Err(InputError::Field { field: "step", .. })
    ));
    let negative = ListText::full()
        .text()
        .replacen("excluded = 2", "excluded = -2", 1);
    assert_eq!(
        parse_list(&negative, &public(), TEST_ROUNDS),
        Err(InputError::Field {
            at: At::Table("screen"),
            field: "excluded",
            why: "is negative"
        })
    );
}

/// A round is tied to its playbook version (ADR-078 D9): round `n` names
/// the `n - 1` earlier rounds' versions, and a version among them needs
/// a stated reason, which only such a repeat may carry.
#[test]
fn a_round_names_a_new_version_or_states_why_not() {
    let second = "d".repeat(64);
    let rounds = [commitment_of(&second), TEST_COMMITMENT.to_owned()];
    let rounds: Vec<&str> = rounds.iter().map(String::as_str).collect();
    let parse = |l: &ListText| parse_list(&l.text(), &public(), &rounds);
    let field_of = |r: Result<List, InputError>| match r {
        Err(InputError::Field { field, .. }) => field,
        other => panic!("not a field error: {other:?}"),
    };
    // Round 1 names none; round 2 one, other than its own.
    let mut one = ListText::exhausted(Vec::new());
    one.salt = second.clone();
    let parsed = parse(&one).expect("round 1");
    assert!(parsed.earlier_versions.is_empty());
    assert_eq!(parsed.same_version_because, None);
    let mut l = ListText::exhausted(Vec::new());
    l.round = 2;
    let parsed = parse(&l).expect("round 2");
    assert_eq!(parsed.earlier_versions, ["sha256-0000000000000001"]);
    // Round 1 naming one, round 2 none or two: refused.
    one.earlier = Some(vec![OTHER_VERSION.to_owned()]);
    assert_eq!(field_of(parse(&one)), "earlier_versions");
    for earlier in [vec![], vec![OTHER_VERSION.to_owned(); 2]] {
        l.earlier = Some(earlier);
        assert_eq!(field_of(parse(&l)), "earlier_versions");
    }
    l.earlier = Some(vec!["sha256-0123".to_owned()]);
    assert_eq!(field_of(parse(&l)), "earlier_versions");
    // Round 2 under round 1's version: refused without a reason.
    l.earlier = Some(vec![VERSION.to_owned()]);
    assert_eq!(field_of(parse(&l)), "playbook_version");
    l.extra_top = "same_version_because = \"the first draw's pool was cut by an outage\"\n".into();
    let parsed = parse(&l).expect("a stated repeat");
    assert_eq!(
        parsed.same_version_because.as_deref(),
        Some("the first draw's pool was cut by an outage")
    );
    // A reason without a repeat, or one that is no single printable line.
    l.earlier = Some(vec![OTHER_VERSION.to_owned()]);
    assert_eq!(field_of(parse(&l)), "same_version_because");
    l.earlier = Some(vec![VERSION.to_owned()]);
    for bad in [
        "same_version_because = \"\"\n".to_owned(),
        "same_version_because = \"   \"\n".to_owned(),
        "same_version_because = \"a\\nb\"\n".to_owned(),
        "same_version_because = \"caf\u{e9}\"\n".to_owned(),
        format!("same_version_because = \"{}\"\n", "x".repeat(201)),
        "same_version_because = 1\n".to_owned(),
    ] {
        l.extra_top = bad.clone();
        assert_eq!(field_of(parse(&l)), "same_version_because", "{bad}");
    }
    l.extra_top = format!("same_version_because = \"{}\"\n", "x".repeat(200));
    assert!(parse(&l).is_ok());
}

#[test]
fn list_salt_matches_the_commitment() {
    // The harness's commitments: one per round, each 64 lowercase hex
    // characters, none twice, and the invented salt is none's.
    assert!(!DRAW_COMMITMENTS.is_empty());
    for (k, c) in DRAW_COMMITMENTS.iter().enumerate() {
        assert_eq!(c.len(), 64, "round {}", k + 1);
        assert!(
            c.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "round {}",
            k + 1
        );
        assert!(!DRAW_COMMITMENTS[..k].contains(c), "round {}", k + 1);
        assert_eq!(Salt::parse(TEST_SALT, c), Err(SaltError::Commitment));
    }
    let list = ListText::full();
    let salt_refused = || InputError::Field {
        at: At::Top,
        field: "salt",
        why: "does not hash to its round's commitment in DRAW_COMMITMENTS",
    };
    assert_eq!(
        parse_list(&list.text(), &public(), DRAW_COMMITMENTS),
        Err(salt_refused())
    );
    // The commitment is the SHA-256 of the 64 characters, nothing around
    // them, and the literal is it.
    assert_eq!(commitment(), hex(&sha256(TEST_SALT.as_bytes())));
    assert_eq!(commitment(), TEST_COMMITMENT);
    // Each round's salt answers its own round's commitment only: a later
    // round draws with a fresh salt, never a published one (D9).
    let second = "d".repeat(64);
    let rounds = [commitment_of(&second), TEST_COMMITMENT.to_owned()];
    let rounds: Vec<&str> = rounds.iter().map(String::as_str).collect();
    let on = |round: u64, salt: &str| {
        // No rows: their draw order is the invented salt's.
        let mut l = ListText::exhausted(Vec::new());
        l.round = round;
        l.salt = salt.to_owned();
        parse_list(&l.text(), &public(), &rounds).map(|parsed| parsed.round)
    };
    assert_eq!(on(1, &second), Ok(1));
    assert_eq!(on(2, TEST_SALT), Ok(2));
    assert_eq!(on(1, TEST_SALT), Err(salt_refused()));
    assert_eq!(on(2, &second), Err(salt_refused()));
    let no_round = Err(InputError::Field {
        at: At::Top,
        field: "round",
        why: "names no round of DRAW_COMMITMENTS",
    });
    for round in [0, 3, u64::from(u32::MAX) + 2] {
        assert_eq!(on(round, TEST_SALT), no_round, "round {round}");
    }
    let mut negative = ListText::full().text();
    negative = negative.replace("round = 1\n", "round = -1\n");
    assert!(matches!(
        parse_list(&negative, &public(), TEST_ROUNDS),
        Err(InputError::Field {
            field: "round",
            why: "is negative",
            ..
        })
    ));
    let missing = ListText::full().text().replace("round = 1\n", "");
    assert!(matches!(
        parse_list(&missing, &public(), TEST_ROUNDS),
        Err(InputError::Field { field: "round", .. })
    ));
    // Another salt of the right form, and salts of other forms.
    let other = "f".repeat(64);
    let mut wrong = ListText::full();
    wrong.salt = other.clone();
    assert!(matches!(
        wrong.parse(),
        Err(InputError::Field {
            field: "salt",
            why: "does not hash to its round's commitment in DRAW_COMMITMENTS",
            ..
        })
    ));
    assert!(Salt::parse(&other, &commitment_of(&other)).is_ok());
    for bad in [
        TEST_SALT[..63].to_owned(),
        format!("{TEST_SALT}0"),
        TEST_SALT.to_uppercase(),
        format!("{}g", &TEST_SALT[..63]),
        format!(" {}", &TEST_SALT[..63]),
        String::new(),
    ] {
        assert_eq!(
            Salt::parse(&bad, &commitment_of(&bad)),
            Err(SaltError::Form),
            "{bad:?}"
        );
        let mut list = ListText::full();
        list.salt = bad.clone();
        assert!(
            matches!(
                list.parse(),
                Err(InputError::Field {
                    field: "salt",
                    why: "is not 64 lowercase hex characters",
                    ..
                })
            ),
            "{bad:?}"
        );
    }
    // The salt never shows: not in the list's Debug form, nor in a
    // refusal.
    let parsed = ListText::full().parse().expect("list");
    assert_eq!(parsed.salt, salt());
    assert!(!format!("{parsed:?}").contains(&TEST_SALT[..8]));
    let refused = parse_list(&list.text(), &public(), DRAW_COMMITMENTS).expect_err("refused");
    assert!(!format!("{refused} {refused:?}").contains(&TEST_SALT[..8]));
    // The order is by the salted hash of the lowercased text, so a
    // repository's case does not move it.
    assert_eq!(
        salted_hash(&salt(), "Acme-Owner", "Widget.X"),
        salted_hash(&salt(), "acme-owner", "widget.x")
    );
    assert_ne!(
        salted_hash(&salt(), "acme-owner", "widget.x"),
        salted_hash(
            &Salt::parse(&other, &commitment_of(&other)).expect("other"),
            "acme-owner",
            "widget.x"
        )
    );
}

#[test]
fn list_errors_show_no_value() {
    let mut list = ListText::exhausted(candidates(2, 0, "secretowner"));
    list.rows[1].commit = "Z".repeat(40);
    let shown = |e: &InputError| format!("{e} {e:?}");
    let commit_error = list.parse().expect_err("a bad commit");
    let mut errors = vec![commit_error];
    let mut url = ListText::exhausted(candidates(2, 0, "secretowner"));
    url.rows[0].name = "secretname.git".to_owned();
    errors.push(url.parse().expect_err("a .git URL"));
    let mut dup = ListText::exhausted(candidates(2, 0, "secretowner"));
    dup.rows[1] = dup.rows[0].clone();
    errors.push(dup.parse().expect_err("a duplicate"));
    errors.push(
        parse_list(
            "format = 1\nsecretkey = \"secretvalue\"\n",
            &public(),
            TEST_ROUNDS,
        )
        .expect_err("an unknown key"),
    );
    errors.push(
        parse_list(
            "format = 1\nround = 1\nsalt = 1.5\n",
            &public(),
            TEST_ROUNDS,
        )
        .expect_err("a float"),
    );
    for e in &errors {
        let text = shown(e);
        for needle in [
            "secretowner",
            "secretname",
            "ZZZZ",
            "secretkey",
            "secretvalue",
            "1.5",
        ] {
            assert!(!text.contains(needle), "{text} shows {needle}");
        }
    }
}

// ------------------------------------------------------------ the run file

#[test]
fn build_duration_bounds() {
    for (duration, ok) in [
        (29_999_999, false),
        (30_000_000, true),
        (86_400_000, true),
        (86_400_001, false),
    ] {
        assert_eq!(
            parse_run_file(&run_text(VERSION, "dev", duration)).is_ok(),
            ok,
            "{duration}"
        );
    }
}

#[test]
fn run_file_has_one_form() {
    let good = run_text(VERSION, "vm", 40_800_000);
    let run = parse_run_file(&good).expect("the run file");
    assert_eq!(run.host.class, HostClass::Vm);
    assert_eq!(run.playbook_version, VERSION);
    assert_eq!(run.round, 1);
    for bad in [
        good.replace("format = 1", "format = 2"),
        good.replace("\"vm\"", "\"cloud\""),
        good.replace("[host]\nclass = \"vm\"\nbuild_duration_ms = 40800000\n", ""),
        format!("{good}extra = 1\n"),
        good.replace("40800000", "40800000.0"),
        good.replace(VERSION, "sha256-0123456789ABCDEF"),
        good.replace(VERSION, "sha256-0123"),
        good.replace("[agent]", "[agent]\nmodel = \"x\""),
        good.replace("round = 1\n", ""),
        good.replace("round = 1\n", "round = 0\n"),
        good.replace("round = 1\n", "round = -1\n"),
        good.replace("round = 1\n", "round = 4294967296\n"),
        good.replace("round = 1\n", "round = \"1\"\n"),
    ] {
        assert!(parse_run_file(&bad).is_err(), "{bad}");
    }
    let files = Files::new("bench-run-forms");
    let path = files.write("run.toml", good.as_bytes(), 0o600);
    assert!(read_run_file(&path).is_ok());
    assert!(read_run_file(&files.write("ro.toml", good.as_bytes(), 0o400)).is_ok());
    assert!(matches!(
        read_run_file(&files.write("wide.toml", good.as_bytes(), 0o644)),
        Err(InputError::File(_))
    ));
    assert!(read_run_file(Path::new("run.toml")).is_err());
    assert!(read_run_file(Path::new("~/run.toml")).is_err());
    let link = files.dir.path("link.toml");
    symlink(&path, &link).expect("symlink");
    assert!(matches!(read_run_file(&link), Err(InputError::File(_))));
    let mut long = good.clone();
    long.push_str(&"#".repeat(4_096 - long.len()));
    assert!(read_run_file(&files.write("cap.toml", long.as_bytes(), 0o600)).is_ok());
    long.push('#');
    assert!(matches!(
        read_run_file(&files.write("over.toml", long.as_bytes(), 0o600)),
        Err(InputError::TooLarge { cap: 4_096 })
    ));
    assert!(matches!(
        read_run_file(&files.write("bytes.toml", b"format = 1\n# \xff\n", 0o600)),
        Err(InputError::NotUtf8)
    ));
    // The list's cap: 65,536 bytes read, one more refused.
    let mut list = ListText::full().text();
    list.push_str(&"#".repeat(65_536 - list.len()));
    assert!(
        read_list(
            &files.write("list.toml", list.as_bytes(), 0o600),
            &public(),
            TEST_ROUNDS
        )
        .is_ok()
    );
    list.push('#');
    assert!(matches!(
        read_list(
            &files.write("list-over.toml", list.as_bytes(), 0o600),
            &public(),
            TEST_ROUNDS
        ),
        Err(InputError::TooLarge { cap: 65_536 })
    ));
}

// ------------------------------------------------------------ which row

#[test]
fn row_selection_names_one_row() {
    assert_eq!(parse_row(None), Err(InputError::Unset));
    assert_eq!(parse_row(Some(&OsString::new())), Err(InputError::Unset));
    for bad in [
        " cal-diy", "cal-diy ", "Cal-diy", "p19", "p1", "p01\n", "all",
    ] {
        assert_eq!(
            parse_row(Some(&OsString::from(bad))),
            Err(InputError::NoSuchRow),
            "{bad:?}"
        );
    }
    assert_eq!(
        parse_row(Some(&OsString::from("documenso"))),
        Ok(RowId::Documenso)
    );
    // An id the list does not hold.
    let files = Files::new("bench-row-select");
    let run = files.write(
        "run.toml",
        run_text(VERSION, "dev", 40_800_000).as_bytes(),
        0o600,
    );
    let list = files.write(
        "list.toml",
        ListText::exhausted(candidates(3, 0, "acme"))
            .text()
            .as_bytes(),
        0o600,
    );
    let get = getter(vec![
        (RUN_VAR, run.into()),
        (LIST_VAR, list.into()),
        (ROW_VAR, "p05".into()),
    ]);
    let e = row_inputs(&get, &public(), TEST_ROUNDS).expect_err("p05 is not listed");
    assert_eq!(
        e,
        VarError {
            var: ROW_VAR,
            error: InputError::NotListed {
                row: RowId::Drawn(5)
            }
        }
    );
}

#[test]
fn public_rows_need_only_the_run_file() {
    let files = Files::new("bench-public-row");
    let run = files.write(
        "run.toml",
        run_text(VERSION, "dev", 40_800_000).as_bytes(),
        0o600,
    );
    for row in ["cal-diy", "documenso"] {
        let get = getter(vec![(RUN_VAR, run.clone().into()), (ROW_VAR, row.into())]);
        let inputs = row_inputs(&get, &public(), TEST_ROUNDS).expect("a public row");
        assert!(inputs.list.is_none());
        assert_eq!(inputs.run.host.build_duration_ms, 40_800_000);
    }
    let get = getter(vec![(ROW_VAR, "cal-diy".into())]);
    assert_eq!(
        row_inputs(&get, &public(), TEST_ROUNDS)
            .expect_err("no run file")
            .var,
        RUN_VAR
    );
}

#[test]
fn drawn_rows_need_the_list() {
    let files = Files::new("bench-drawn-row");
    let run = files.write(
        "run.toml",
        run_text(VERSION, "dev", 40_800_000).as_bytes(),
        0o600,
    );
    let get = getter(vec![(RUN_VAR, run.into()), (ROW_VAR, "p01".into())]);
    assert_eq!(
        row_inputs(&get, &public(), TEST_ROUNDS).expect_err("no list"),
        VarError {
            var: LIST_VAR,
            error: InputError::NeedsList
        }
    );
}

#[test]
fn list_and_run_file_agree_on_the_playbook() {
    let files = Files::new("bench-agree");
    let run = files.write(
        "run.toml",
        run_text(VERSION, "dev", 40_800_000).as_bytes(),
        0o600,
    );
    let mut other = ListText::full();
    other.version = OTHER_VERSION.to_owned();
    let list = files.write("list.toml", other.text().as_bytes(), 0o600);
    let get = getter(vec![
        (RUN_VAR, run.clone().into()),
        (LIST_VAR, list.clone().into()),
        (ROW_VAR, "p01".into()),
    ]);
    assert!(matches!(
        row_inputs(&get, &public(), TEST_ROUNDS)
            .expect_err("another version")
            .error,
        InputError::PlaybookMismatch { .. }
    ));
    assert!(matches!(
        preflight_inputs(&get, &public(), TEST_ROUNDS)
            .expect_err("another version")
            .error,
        InputError::PlaybookMismatch { .. }
    ));
    let same = files.write("same.toml", ListText::full().text().as_bytes(), 0o600);
    let get = getter(vec![
        (RUN_VAR, run.into()),
        (LIST_VAR, same.into()),
        (ROW_VAR, "p01".into()),
    ]);
    assert!(row_inputs(&get, &public(), TEST_ROUNDS).is_ok());
    assert!(preflight_inputs(&get, &public(), TEST_ROUNDS).is_ok());
    // One version, and the run file names another round than the list.
    let round_two = files.write(
        "round-two.toml",
        run_text(VERSION, "dev", 40_800_000)
            .replace("round = 1\n", "round = 2\n")
            .as_bytes(),
        0o600,
    );
    let same = files.write("same2.toml", ListText::full().text().as_bytes(), 0o600);
    let get = getter(vec![
        (RUN_VAR, round_two.into()),
        (LIST_VAR, same.into()),
        (ROW_VAR, "p01".into()),
    ]);
    for error in [
        row_inputs(&get, &public(), TEST_ROUNDS).expect_err("another round"),
        preflight_inputs(&get, &public(), TEST_ROUNDS).expect_err("another round"),
    ] {
        assert_eq!(
            error,
            VarError {
                var: LIST_VAR,
                error: InputError::RoundMismatch
            }
        );
    }
}

#[test]
fn row_refuses_another_playbook() {
    let run = parse_run_file(&run_text(VERSION, "dev", 40_800_000)).expect("run file");
    assert!(check_playbook(&run, VERSION).is_ok());
    assert!(matches!(
        check_playbook(&run, OTHER_VERSION),
        Err(InputError::PlaybookMismatch { .. })
    ));
}

/// The texts and the version `boneli-cli`'s
/// `playbooks::tests::cli_version_is_the_benchmarks` loads from a playbook
/// file (ADR-099): the same constant on both sides, so a playbook the CLI
/// loads and the benchmark's directory of the same two texts name one
/// version (ADR-078).
const SHARED_SYSTEM: &str = "Placeholder system text that the CLI and the benchmark version \
                             tests share; it only fills the field and is longer than any marker.";
const SHARED_TASK: &str = "Placeholder task text that the CLI and the benchmark version tests \
                           share; it only fills the field and is longer than any marker.";
const SHARED_VERSION: &str = "sha256-5e771dd89e8eff1f";

#[test]
fn row_takes_the_version_the_cli_loads() {
    let scratch = Scratch::new("bench-cli-version");
    let dir = scratch.path("playbook");
    fs::create_dir(&dir).expect("mkdir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    for (name, text) in [("system.md", SHARED_SYSTEM), ("task.md", SHARED_TASK)] {
        fs::write(dir.join(name), text).expect("write");
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let playbook = crate::env_builder::read_playbook_dir(&dir).expect("the playbook");
    assert_eq!(playbook.version, SHARED_VERSION);
    let run = parse_run_file(&run_text(SHARED_VERSION, "dev", 40_800_000)).expect("run file");
    assert!(check_playbook(&run, &playbook.version).is_ok());
    let other = parse_run_file(&run_text(OTHER_VERSION, "dev", 40_800_000)).expect("run file");
    assert!(matches!(
        check_playbook(&other, &playbook.version),
        Err(InputError::PlaybookMismatch { .. })
    ));
}

// ------------------------------------------------------------ the out directory

fn private_dir(base: &Scratch, name: &str, mode: u32) -> PathBuf {
    let dir = base.path(name);
    fs::create_dir(&dir).expect("mkdir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("chmod");
    dir
}

/// Two directories the out directory must lie outside of, here unrelated.
fn elsewhere() -> (Scratch, Scratch) {
    (
        Scratch::private("bench-checkout"),
        Scratch::private("bench-target"),
    )
}

#[test]
fn out_dir_is_private_and_outside_the_checkout() {
    let base = Scratch::private("bench-out");
    let (checkout, target) = elsewhere();
    let (c, t) = (checkout.path(""), target.path(""));
    let good = private_dir(&base, "out", 0o700);
    assert!(OutDir::open(&good, &c, &t).is_ok());
    let rule = |r: Result<OutDir, InputError>| match r {
        Err(InputError::OutDir { why }) => why,
        Err(e) => panic!("another error: {e}"),
        Ok(_) => panic!("accepted"),
    };
    assert_eq!(
        rule(OutDir::open(Path::new("out"), &c, &t)),
        "is not an absolute path"
    );
    let link = base.path("link");
    symlink(&good, &link).expect("symlink");
    assert_eq!(rule(OutDir::open(&link, &c, &t)), "is a symlink");
    let wide = private_dir(&base, "wide", 0o755);
    assert_eq!(rule(OutDir::open(&wide, &c, &t)), "is not of mode 0700");
    let file = base.path("file");
    fs::write(&file, b"").expect("file");
    assert_eq!(rule(OutDir::open(&file, &c, &t)), "is not a directory");
    // Inside the checkout or the target directory, also when named
    // through a symlink to it, or through a symlinked parent.
    let inside = private_dir(&base, "inside", 0o700);
    let alias = checkout.path("alias");
    symlink(base.path(""), &alias).expect("symlink");
    assert_eq!(
        rule(OutDir::open(&inside, &alias, &t)),
        "lies inside a working tree of the repository"
    );
    let parent = base.path("parent-alias");
    symlink(checkout.path(""), &parent).expect("symlink");
    fs::create_dir(checkout.path("out")).expect("mkdir");
    fs::set_permissions(checkout.path("out"), fs::Permissions::from_mode(0o700)).expect("chmod");
    assert_eq!(
        rule(OutDir::open(&parent.join("out"), &c, &t)),
        "lies inside a working tree of the repository"
    );
    assert_eq!(
        rule(OutDir::open(&inside, &c, &base.path(""))),
        "lies inside the target directory"
    );
    // A symlink planted where rows.tsv belongs.
    let planted = private_dir(&base, "planted", 0o700);
    symlink("/dev/null", planted.join("rows.tsv")).expect("symlink");
    let out = OutDir::open(&planted, &c, &t).expect("the directory itself is fine");
    assert!(matches!(
        out.append(&record(RowId::CalDiy, 1, AGENT_A, HOST_D, green())),
        Err(InputError::OutDir { .. })
    ));
}

#[test]
fn two_rows_at_once_are_refused() {
    let base = Scratch::private("bench-lock");
    let (checkout, target) = elsewhere();
    let out = private_dir(&base, "out", 0o700);
    let first = OutDir::open(&out, &checkout.path(""), &target.path("")).expect("first");
    assert!(matches!(
        OutDir::open(&out, &checkout.path(""), &target.path("")),
        Err(InputError::Locked)
    ));
    drop(first);
    assert!(OutDir::open(&out, &checkout.path(""), &target.path("")).is_ok());
}

#[test]
fn a_panicked_row_leaves_no_record() {
    let base = Scratch::private("bench-panic");
    let (checkout, target) = elsewhere();
    let dir = private_dir(&base, "out", 0o700);
    let out = OutDir::open(&dir, &checkout.path(""), &target.path("")).expect("out");
    // A row writes nothing before it is classed: a panic inside it leaves
    // the directory as it was.
    let ran = std::panic::catch_unwind(|| -> RowRun { panic!("a row that panics") });
    assert!(ran.is_err());
    assert_eq!(out.records(), Ok(Vec::new()));
    assert_eq!(out.next_run(RowId::Drawn(1), 1), Ok(1));
    // A run killed between its block and its record: the block stays,
    // without a record, and the next run takes the next number.
    out.write_block(RowId::Drawn(1), 1, &["row.id: p01".to_owned()])
        .expect("block");
    assert_eq!(out.records(), Ok(Vec::new()));
    assert_eq!(out.next_run(RowId::Drawn(1), 1), Ok(2));
    let row = RowRun {
        record: record(RowId::Drawn(1), 0, AGENT_A, HOST_D, green()),
        lines: vec![("row.id".to_owned(), "p01".to_owned())],
        raw: Vec::new(),
    };
    let (written, withheld) = row.write(&out, &|_| false).expect("write");
    assert!(!withheld);
    assert_eq!(written.run, 2);
    assert_eq!(out.records(), Ok(vec![written]));
    // A block that holds a secret is replaced by one line.
    let leaking = RowRun {
        record: record(RowId::Drawn(2), 0, AGENT_A, HOST_D, green()),
        lines: vec![("row.secret".to_owned(), "the-token".to_owned())],
        raw: Vec::new(),
    };
    let (_, withheld) = leaking
        .write(&out, &|t| t.contains("the-token"))
        .expect("write");
    assert!(withheld);
    let block = fs::read_to_string(dir.join("p02-1.txt")).expect("block");
    assert!(!block.contains("the-token"));
}

// ------------------------------------------------------------ the record

const AGENT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const AGENT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HOST_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const HOST_V: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

fn green() -> Class {
    Class::Green(Band::AtLeast90)
}

fn record(row: RowId, run: u32, agent: &str, host: &str, class: Class) -> Record {
    Record {
        round: 1,
        row,
        run,
        agent: agent.to_owned(),
        host: host.to_owned(),
        host_class: if host == HOST_V {
            HostClass::Vm
        } else {
            HostClass::Dev
        },
        class,
        clock_bound: false,
        verdict: Verdict::None,
        attempts: 1,
        cost_micro_usd: 10,
        duration_ms: 20,
        wall_ms: 30,
        test_files: 4,
        covered_files: 4,
        lowest_sum: 7,
    }
}

/// Every class and sub-class.
fn every_class() -> Vec<Class> {
    let mut all: Vec<Class> = BANDS.iter().map(|b| Class::Green(*b)).collect();
    all.extend([
        Class::ReadyCheckRed,
        Class::Question,
        Class::BuilderLimit,
        Class::TooLarge,
        Class::Defect,
    ]);
    for last in LastRefusal::all()
        .into_iter()
        .map(Some)
        .chain(std::iter::once(None))
    {
        for egress_refused in [false, true] {
            all.push(Class::Exhausted {
                last,
                egress_refused,
            });
        }
    }
    all.extend(JOB_ENDS.iter().map(|e| Class::AgentJob(*e)));
    all.extend([
        Class::OverBudget(BudgetDimension::Cost),
        Class::OverBudget(BudgetDimension::Duration),
    ]);
    all.extend(VOIDS.iter().map(|v| Class::Void(*v)));
    all
}

#[test]
fn record_round_trips() {
    let classes = every_class();
    assert_eq!(classes.len(), 4 + 5 + 23 * 2 + 5 + 2 + 4);
    for class in classes {
        assert_eq!(
            Class::parse(&class.token()),
            Some(class),
            "{}",
            class.token()
        );
        for (clock_bound, n) in [(false, 0), (true, u64::MAX)] {
            for row in [
                RowId::CalDiy,
                RowId::Documenso,
                RowId::Drawn(1),
                RowId::Drawn(18),
            ] {
                let r = Record {
                    round: if n == 0 { 1 } else { u32::MAX },
                    run: if n == 0 { 1 } else { u32::MAX },
                    clock_bound,
                    verdict: if clock_bound {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    },
                    attempts: n,
                    cost_micro_usd: n,
                    duration_ms: n,
                    wall_ms: n,
                    test_files: n,
                    covered_files: n,
                    lowest_sum: n,
                    ..record(row, 1, AGENT_A, HOST_V, class)
                };
                assert_eq!(parse_records(r.line().as_bytes()), Ok(vec![r]));
            }
        }
    }
}

#[test]
fn record_parser_refuses_a_torn_line() {
    let good = record(RowId::CalDiy, 1, AGENT_A, HOST_D, green()).line();
    let two = format!("{good}{good}");
    assert_eq!(parse_records(two.as_bytes()).map(|r| r.len()), Ok(2));
    let torn = format!("{good}{}", good.trim_end_matches('\n'));
    let e = parse_records(torn.as_bytes()).expect_err("torn");
    assert_eq!(e.line, 2);
    let cr = good.replace('\n', "\r\n");
    assert_eq!(parse_records(cr.as_bytes()).expect_err("CR").line, 1);
    let short = good.replacen('\t', "", 1);
    assert!(parse_records(short.as_bytes()).is_err());
    let long = good.replace('\n', "\t0\n");
    assert!(parse_records(long.as_bytes()).is_err());
    for (from, to) in [
        ("green.ge90", "green.ninety"),
        ("cal-diy", "p19"),
        ("\tdev\t", "\tcloud\t"),
        ("\tfalse\t", "\tno\t"),
        ("\tnone\t", "\tmaybe\t"),
        ("\t1\t", "\t01\t"),
        ("\t1\t", "\t0\t"),
        ("\t1\t", "\t-1\t"),
        (AGENT_A, &AGENT_A[1..]),
    ] {
        let bad = format!("{good}{}", good.replacen(from, to, 1));
        let e = parse_records(bad.as_bytes()).expect_err(to);
        assert_eq!(e.line, 2, "{from} -> {to}");
    }
    // The round, the first column: a number from 1, nothing else.
    assert!(good.starts_with("1\tcal-diy\t"));
    for round in ["0", "01", "-1", "", "4294967296", "x"] {
        let bad = format!("{good}{round}{}", &good[1..]);
        let e = parse_records(bad.as_bytes()).expect_err(round);
        assert_eq!(e.line, 2, "{round}");
    }
    let two = format!("2{}", &good[1..]);
    assert_eq!(parse_records(two.as_bytes()).expect("round 2")[0].round, 2);
}

// ------------------------------------------------------------ the class

fn ready(agent: bool, passed: u64) -> BuildOutcome {
    BuildOutcome::Ready {
        config: EvidenceRef::parse("config-1").expect("ref"),
        agent,
        passed: vec![("unit".to_owned(), passed, passed)],
        checks: Vec::new(),
    }
}

fn over(dimension: BudgetDimension) -> BuildOutcome {
    BuildOutcome::OverBudget(Overrun {
        dimension,
        spent: Usage {
            cost_micro_usd: 1,
            duration_ms: 1,
        },
        budget: Budget {
            cost_micro_usd: 1,
            duration_ms: 1,
        },
    })
}

fn facts<'a>(build: Option<Result<&'a BuildOutcome, &'a BuildEnvironmentError>>) -> RowFacts<'a> {
    RowFacts {
        huge_pages: false,
        hand: None,
        fetched: true,
        too_large: false,
        build,
        calls: Calls::default(),
        last_job: None,
        attempts: 1,
        max_attempts: 16,
        judged: true,
        last_refusal: None,
        check_green: Some(true),
        check_fault: false,
        band: Band::AtLeast90,
    }
}

fn failed_after(port: Port, adapter: bool) -> Calls {
    Calls {
        last_failed: Some(FailedCall { port, adapter }),
        ..Calls::default()
    }
}

#[test]
fn class_precedence() {
    let ok = ready(true, 3);
    let failed = BuildOutcome::Failed {
        detail: "job failed".to_owned(),
    };
    // A hand build that is not Ready, or a red hand check: void host.
    for hand in [(false, false), (true, false), (false, true)] {
        let f = RowFacts {
            hand: Some(hand),
            ..facts(Some(Ok(&ok)))
        };
        assert_eq!(classify(&f), Class::Void(VoidKind::Host), "{hand:?}");
    }
    assert_eq!(
        classify(&RowFacts {
            hand: Some((true, true)),
            ..facts(Some(Ok(&ok)))
        }),
        green()
    );
    assert_eq!(
        classify(&RowFacts {
            fetched: false,
            ..facts(None)
        }),
        Class::Void(VoidKind::Fetch)
    );
    // Any BuildEnvironmentError, a leaked one included.
    let request = BuildEnvironmentError::Request {
        detail: "x".to_owned(),
    };
    let leaked = BuildEnvironmentError::Leaked {
        error: Box::new(request.clone()),
        cleanup: vec!["pod".to_owned()],
    };
    for e in [&request, &leaked] {
        assert_eq!(classify(&facts(Some(Err(e)))), Class::Void(VoidKind::Port));
    }
    // Failed after an adapter error of each port.
    for port in [
        Port::Replica,
        Port::Git,
        Port::Egress,
        Port::Tally,
        Port::Agent,
    ] {
        let f = RowFacts {
            calls: failed_after(port, true),
            ..facts(Some(Ok(&failed)))
        };
        assert_eq!(classify(&f), Class::Void(VoidKind::Port), "{port:?}");
    }
    // Failed after the agent's job: by its answered turns and subtype.
    let job = |turns: Option<u64>, subtype: Option<&str>| RowFacts {
        calls: failed_after(Port::Agent, false),
        last_job: Some(JobFacts {
            subtype: subtype.map(str::to_owned),
            num_turns: turns,
        }),
        ..facts(Some(Ok(&failed)))
    };
    assert_eq!(classify(&job(None, None)), Class::Void(VoidKind::Api));
    assert_eq!(
        classify(&job(Some(0), Some("error_max_turns"))),
        Class::Void(VoidKind::Api)
    );
    assert_eq!(
        classify(&job(Some(1), Some("error_max_turns"))),
        Class::AgentJob(JobEnd::TurnLimit)
    );
    assert_eq!(
        classify(&job(Some(3), Some("error_max_budget_usd"))),
        Class::AgentJob(JobEnd::CostCap)
    );
    assert_eq!(
        classify(&job(Some(3), Some("error_during_execution"))),
        Class::AgentJob(JobEnd::Other)
    );
    // A job that left no record failed before the claude exec: git, a
    // setup writer or the pod, never the model.
    assert_eq!(
        classify(&RowFacts {
            last_job: None,
            ..job(Some(3), None)
        }),
        Class::Void(VoidKind::Port)
    );
    // A claude exec killed at the job's wall or for its output is the
    // agent's, whatever its record's turns.
    for (flags, end) in [
        ((true, false), JobEnd::Timeout),
        ((false, true), JobEnd::Pod),
        ((true, true), JobEnd::Pod),
    ] {
        for turns in [None, Some(0), Some(7)] {
            let mut f = job(turns, Some("error_max_turns"));
            f.calls.job_timed_out = flags.0;
            f.calls.job_pod_fault = flags.1;
            assert_eq!(classify(&f), Class::AgentJob(end), "{flags:?} {turns:?}");
        }
    }
    // An adapter's failure anywhere in a build that did not end Ready
    // voids it, even when the last failed call was a refusal.
    let question = BuildOutcome::Question {
        text: "which database?".to_owned(),
    };
    let exhausted_16 = BuildOutcome::Exhausted { attempts: 16 };
    let cost = over(BudgetDimension::Cost);
    for outcome in [&failed, &question, &exhausted_16, &cost] {
        let mut f = RowFacts {
            calls: failed_after(Port::Replica, false),
            last_refusal: Some((LastRefusal::Step(TrialStep::Open), false)),
            ..facts(Some(Ok(outcome)))
        };
        f.calls.adapter_fault = true;
        assert_eq!(classify(&f), Class::Void(VoidKind::Port), "{outcome:?}");
    }
    let mut f = job(Some(3), Some("error_max_turns"));
    f.calls.adapter_fault = true;
    assert_eq!(classify(&f), Class::Void(VoidKind::Port));
    // A Ready build is measured even after an attempt an adapter cost it.
    let mut f = facts(Some(Ok(&ok)));
    f.calls.adapter_fault = true;
    assert_eq!(classify(&f), green());
    // An adapter's failure in the check run of a Ready configuration.
    assert_eq!(
        classify(&RowFacts {
            check_fault: true,
            check_green: Some(false),
            ..facts(Some(Ok(&ok)))
        }),
        Class::Void(VoidKind::Port)
    );
    assert_eq!(
        classify(&RowFacts {
            check_fault: true,
            judged: false,
            ..facts(Some(Ok(&ok)))
        }),
        Class::Defect
    );
    // Failed with no failed call, or after a refused (not adapter) one.
    assert_eq!(classify(&facts(Some(Ok(&failed)))), Class::BuilderLimit);
    assert_eq!(
        classify(&RowFacts {
            calls: failed_after(Port::Replica, false),
            ..facts(Some(Ok(&failed)))
        }),
        Class::BuilderLimit
    );
    // Ready without the judge, from an operator, or over the attempts.
    assert_eq!(
        classify(&RowFacts {
            judged: false,
            ..facts(Some(Ok(&ok)))
        }),
        Class::Defect
    );
    assert_eq!(classify(&facts(Some(Ok(&ready(false, 3))))), Class::Defect);
    assert_eq!(
        classify(&RowFacts {
            check_green: Some(false),
            ..facts(Some(Ok(&ok)))
        }),
        Class::ReadyCheckRed
    );
    assert_eq!(
        classify(&RowFacts {
            check_green: None,
            ..facts(Some(Ok(&ok)))
        }),
        Class::ReadyCheckRed
    );
    assert_eq!(
        classify(&facts(Some(Ok(&BuildOutcome::Question {
            text: "which database?".to_owned()
        })))),
        Class::Question
    );
    let exhausted = BuildOutcome::Exhausted { attempts: 16 };
    assert_eq!(
        classify(&RowFacts {
            last_refusal: Some((LastRefusal::Rule(JudgeRule::Counted), true)),
            ..facts(Some(Ok(&exhausted)))
        }),
        Class::Exhausted {
            last: Some(LastRefusal::Rule(JudgeRule::Counted)),
            egress_refused: true
        }
    );
    assert_eq!(
        classify(&facts(Some(Ok(&exhausted)))),
        Class::Exhausted {
            last: None,
            egress_refused: false
        }
    );
}

#[test]
fn attempt_bounds() {
    let ok = ready(true, 3);
    assert_eq!(
        classify(&RowFacts {
            attempts: 16,
            ..facts(Some(Ok(&ok)))
        }),
        green()
    );
    assert_eq!(
        classify(&RowFacts {
            attempts: 17,
            ..facts(Some(Ok(&ok)))
        }),
        Class::Defect
    );
    let exhausted = BuildOutcome::Exhausted { attempts: 16 };
    assert_eq!(
        classify(&RowFacts {
            attempts: 16,
            last_refusal: Some((LastRefusal::Step(TrialStep::Baseline), false)),
            ..facts(Some(Ok(&exhausted)))
        }),
        Class::Exhausted {
            last: Some(LastRefusal::Step(TrialStep::Baseline)),
            egress_refused: false
        }
    );
    let duration = over(BudgetDimension::Duration);
    assert_eq!(
        classify(&RowFacts {
            attempts: 15,
            last_refusal: Some((LastRefusal::Step(TrialStep::Check), false)),
            ..facts(Some(Ok(&duration)))
        }),
        Class::OverBudget(BudgetDimension::Duration)
    );
}

/// The four replica errors that carry the clock mark (ADR-087 D6), with
/// the mark and the origin given, and words that name no clock.
fn replica_errors(origin: FaultOrigin, timed_out: bool) -> [ReplicaError; 4] {
    let detail = || "prepare.step[0]: Code(1)".to_owned();
    [
        ReplicaError::Prepare {
            detail: detail(),
            origin,
            timed_out,
        },
        ReplicaError::Setup {
            detail: detail(),
            origin,
            timed_out,
        },
        ReplicaError::Data {
            detail: detail(),
            origin,
            timed_out,
        },
        ReplicaError::Failed {
            detail: detail(),
            origin,
            timed_out,
        },
    ]
}

fn marked(origin: FaultOrigin) -> [ReplicaError; 4] {
    replica_errors(origin, true)
}

fn unmarked(origin: FaultOrigin) -> [ReplicaError; 4] {
    replica_errors(origin, false)
}

#[test]
fn clock_bound_sources() {
    let none = Calls::default();
    assert!(clock_bound(Some(&over(BudgetDimension::Duration)), &none));
    assert!(!clock_bound(Some(&over(BudgetDimension::Cost)), &none));
    assert!(!clock_bound(
        Some(&BuildOutcome::Exhausted { attempts: 3 }),
        &none
    ));
    assert!(!clock_bound(None, &none));
    // A timed-out agent exec or suite run.
    let log = CallLog::default();
    log.timed_out();
    assert!(clock_bound(None, &log.calls()));
    let run = |status| SuiteRun {
        suite: "unit".to_owned(),
        status,
        cases: Vec::new(),
        refusals: Refusals::none(),
    };
    let report = |status| TestReport {
        runs: vec![run(ExitStatus::Code(0)), run(status)],
        green: false,
    };
    assert!(suite_timed_out(&report(ExitStatus::TimedOut)));
    assert!(!suite_timed_out(&report(ExitStatus::Code(1))));
    // A replica error with its clock mark (ADR-087 D6), of the
    // workload's origin here, and a health check, whose wait always ends
    // at `health_ms`; their text is not read.
    for e in marked(FaultOrigin::Workload)
        .into_iter()
        .chain([ReplicaError::Unhealthy {
            service: "db".to_owned(),
            detail: "x".to_owned(),
        }])
    {
        let log = CallLog::default();
        log.replica_error(&e);
        assert!(clock_bound(None, &log.calls()), "{e:?}");
        assert_eq!(
            log.calls().last_failed,
            Some(FailedCall {
                port: Port::Replica,
                adapter: false
            })
        );
    }
    // The same errors without the mark are no clock: a prepare that
    // failed on its own (an image the configuration pinned that does not
    // exist) no longer is one by its variant.
    for e in unmarked(FaultOrigin::Workload) {
        let log = CallLog::default();
        log.replica_error(&e);
        assert!(!clock_bound(None, &log.calls()), "{e:?}");
    }
    // A refused configuration is no clock, and no adapter's failure.
    let log = CallLog::default();
    log.replica_error(&ReplicaError::Config {
        detail: "x".to_owned(),
    });
    assert!(!clock_bound(None, &log.calls()));
    let log = CallLog::default();
    log.replica_error(&ReplicaError::UnknownPod);
    assert_eq!(
        log.calls().last_failed,
        Some(FailedCall {
            port: Port::Replica,
            adapter: true
        })
    );
}

/// One scripted job of [`ScriptedJobs`]: what it does to the log during
/// the job, whether it reaches the claude exec (leaves a record) and
/// whether it fails.
struct ScriptedJob {
    during: fn(&CallLog),
    record: Option<JobFacts>,
    fails: bool,
}

/// An agent that keeps job records, playing [`ScriptedJob`]s in order.
struct ScriptedJobs<'a> {
    log: &'a CallLog,
    jobs: Mutex<Vec<ScriptedJob>>,
    records: Mutex<Vec<JobFacts>>,
}

impl EnvironmentAgent for ScriptedJobs<'_> {
    fn propose_environment(&self, _: &EnvironmentRequest) -> Result<ProposalReport, JobFailure> {
        let job = self
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(0);
        (job.during)(self.log);
        if let Some(record) = job.record {
            self.records
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(record);
        }
        if job.fails {
            Err(JobFailure::new("job failed", "exit 1", 0))
        } else {
            Ok(ProposalReport {
                proposal: EnvironmentProposal::Question {
                    text: "which database?".to_owned(),
                },
                transcript: Transcript::NotProduced,
                cost_micro_usd: 0,
            })
        }
    }
}

fn request() -> EnvironmentRequest {
    EnvironmentRequest {
        commit: CommitSha::parse(&commit_of(1)).expect("commit"),
        attempt: 1,
        policy: AgentPolicy {
            platform: "linux/amd64".to_owned(),
            egress: Vec::new(),
            images: Vec::new(),
            max_pod: PodLimits {
                memory_bytes: 1 << 30,
                processes: 256,
                cpu_millis: 2_000,
                workspace_bytes: 64 << 20,
                workspace_inodes: 10_000,
                tmp_bytes: 256 << 20,
                shm_bytes: 64 << 20,
            },
            max_command: Limits {
                wall_ms: 600_000,
                output_bytes: 1 << 20,
            },
        },
        runners: Vec::new(),
        previous: Vec::new(),
        last_config: None,
    }
}

/// Plays `jobs` through `RecAgent` around `RecJobs` around the scripted
/// agent, as `bench::row` wraps `ClaudeCodeBuilder`, and returns the log.
fn play(jobs: Vec<ScriptedJob>) -> CallLog {
    let log = CallLog::default();
    let n = jobs.len();
    {
        let agent = ScriptedJobs {
            log: &log,
            jobs: Mutex::new(jobs),
            records: Mutex::new(Vec::new()),
        };
        let records = || {
            agent
                .records
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        };
        let counted = RecJobs {
            inner: &agent,
            log: &log,
            records: &records,
        };
        let outer = RecAgent {
            inner: &counted,
            log: &log,
        };
        for _ in 0..n {
            let _ = outer.propose_environment(&request());
        }
    }
    log
}

fn answered(turns: u64) -> Option<JobFacts> {
    Some(JobFacts {
        subtype: Some("success".to_owned()),
        num_turns: Some(turns),
    })
}

fn nothing(_: &CallLog) {}

#[test]
fn every_job_is_classed_by_its_own_record() {
    let failed = BuildOutcome::Failed {
        detail: "job failed".to_owned(),
    };
    let class_of = |log: &CallLog| {
        classify(&RowFacts {
            calls: log.calls(),
            last_job: log.last_job(),
            ..facts(Some(Ok(&failed)))
        })
    };
    let good = || ScriptedJob {
        during: nothing,
        record: answered(12),
        fails: false,
    };
    // A later job whose fetch fails before claude: never the model, and
    // never the earlier job's record.
    let log = play(vec![
        good(),
        ScriptedJob {
            during: |log| {
                log.git_error(&GitError::Failed {
                    detail: "network".to_owned(),
                })
            },
            record: None,
            fails: true,
        },
    ]);
    assert_eq!(log.last_job(), None);
    assert_eq!(class_of(&log), Class::Void(VoidKind::Port));
    // A setup writer that exits non-zero: no port error, no record.
    let log = play(vec![
        good(),
        ScriptedJob {
            during: nothing,
            record: None,
            fails: true,
        },
    ]);
    assert_eq!(
        log.calls().last_failed,
        Some(FailedCall {
            port: Port::Agent,
            adapter: false
        })
    );
    assert_eq!(class_of(&log), Class::Void(VoidKind::Port));
    // A git refusal during the job is no adapter error and still not the
    // agent's.
    let log = play(vec![ScriptedJob {
        during: |log| log.git_error(&GitError::UnknownCommit),
        record: None,
        fails: true,
    }]);
    assert_eq!(
        log.calls().last_failed,
        Some(FailedCall {
            port: Port::Agent,
            adapter: true
        })
    );
    assert_eq!(class_of(&log), Class::Void(VoidKind::Port));
    // A claude exec killed at the wall after an earlier answered job.
    let log = play(vec![
        good(),
        ScriptedJob {
            during: |log| log.timed_out_job(),
            record: Some(JobFacts::default()),
            fails: true,
        },
    ]);
    assert_eq!(class_of(&log), Class::AgentJob(JobEnd::Timeout));
    assert!(log.calls().timed_out);
    // A claude exec killed for its output: the workload's origin.
    let log = play(vec![ScriptedJob {
        during: |log| {
            log.sandbox_error(&SandboxError::Failed {
                detail: "its standard output passed output_bytes 16777216; it was killed"
                    .to_owned(),
                origin: FaultOrigin::Workload,
            })
        },
        record: Some(JobFacts::default()),
        fails: true,
    }]);
    assert_eq!(class_of(&log), Class::AgentJob(JobEnd::Pod));
    assert!(!log.calls().adapter_fault);
    // A pod error of the host's origin during the job is the adapter's.
    let log = play(vec![ScriptedJob {
        during: |log| {
            log.sandbox_error(&SandboxError::Failed {
                detail: "the pod's cgroup is gone".to_owned(),
                origin: FaultOrigin::Host,
            })
        },
        record: Some(JobFacts::default()),
        fails: true,
    }]);
    assert!(log.calls().adapter_fault);
    assert_eq!(class_of(&log), Class::Void(VoidKind::Port));
    // A job that answered turns and failed: by its own record, not an
    // earlier job's, and its job flags do not carry over.
    let log = play(vec![
        ScriptedJob {
            during: |log| log.timed_out_job(),
            record: Some(JobFacts::default()),
            fails: false,
        },
        ScriptedJob {
            during: nothing,
            record: Some(JobFacts {
                subtype: Some("error_max_turns".to_owned()),
                num_turns: Some(40),
            }),
            fails: true,
        },
    ]);
    assert!(!log.calls().job_timed_out);
    assert_eq!(class_of(&log), Class::AgentJob(JobEnd::TurnLimit));
    // No answered turn inside the limits: the API.
    let log = play(vec![ScriptedJob {
        during: nothing,
        record: Some(JobFacts {
            subtype: None,
            num_turns: Some(0),
        }),
        fails: true,
    }]);
    assert_eq!(class_of(&log), Class::Void(VoidKind::Api));
}

#[test]
fn port_errors_by_kind() {
    assert!(git_is_adapter(&GitError::Failed {
        detail: "x".to_owned()
    }));
    assert!(!git_is_adapter(&GitError::UnknownCommit));
    // A pod error is the agent's job's by its origin alone (ADR-087):
    // the workload's, whatever its words, is the job's own; the host's,
    // whatever its words, the adapter's.
    for (e, own) in [
        (
            SandboxError::Failed {
                detail: "its error output passed output_bytes 5; it was killed".to_owned(),
                origin: FaultOrigin::Workload,
            },
            true,
        ),
        (
            SandboxError::Failed {
                detail: "its error output passed output_bytes 5; it was killed".to_owned(),
                origin: FaultOrigin::Host,
            },
            false,
        ),
        (
            SandboxError::Failed {
                detail: "the pod's cgroup is gone".to_owned(),
                origin: FaultOrigin::Workload,
            },
            true,
        ),
        (SandboxError::UnknownSandbox, false),
        (SandboxError::NotFound, true),
    ] {
        let log = CallLog::default();
        log.sandbox_error(&e);
        assert_eq!(log.calls().job_pod_fault, own, "{e:?}");
        assert_eq!(log.calls().adapter_fault, !own, "{e:?}");
    }
    // A replica adapter error is remembered after a later refusal.
    let log = CallLog::default();
    log.replica_error(&ReplicaError::Failed {
        detail: "creating the pod: the sandbox failed: the pod's cgroup is gone".to_owned(),
        origin: FaultOrigin::Host,
        timed_out: false,
    });
    log.replica_error(&ReplicaError::Config {
        detail: "x".to_owned(),
    });
    assert!(log.calls().adapter_fault);
    assert_eq!(
        log.calls().last_failed,
        Some(FailedCall {
            port: Port::Replica,
            adapter: false
        })
    );
    // The check run's clocks count for the row.
    let none = Calls::default();
    let timed = Calls {
        timed_out: true,
        ..Calls::default()
    };
    let prepare = Calls {
        clock_marked: true,
        ..Calls::default()
    };
    let ok = ready(true, 3);
    assert!(!row_clock_bound(Some(&ok), &none, &none));
    assert!(row_clock_bound(Some(&ok), &none, &timed));
    assert!(row_clock_bound(Some(&ok), &none, &prepare));
    assert!(row_clock_bound(Some(&ok), &timed, &none));
    // The check run's own clock is never the build's duration.
    assert!(!row_clock_bound(
        Some(&over(BudgetDimension::Cost)),
        &none,
        &none
    ));
    assert!(row_clock_bound(
        Some(&over(BudgetDimension::Duration)),
        &none,
        &none
    ));
}

/// A replica error's class is its origin alone (ADR-087, ADR-078 D7): the
/// detail is never read, so host words under the workload's origin count
/// for the agent and the configuration's words under the host's origin
/// void. `UnknownPrepared` and `UnknownPod` are the host's; `Config`,
/// `Unhealthy` and `Selection` the workload's.
#[test]
fn replica_errors_are_told_apart_by_origin() {
    let host_words = "creating the pod: the sandbox failed: the pod's cgroup is gone";
    let own_words = "prepare.step[0]: Code(1); stderr: npm ERR!";
    for origin in [FaultOrigin::Host, FaultOrigin::Workload] {
        let host = origin == FaultOrigin::Host;
        for detail in [host_words, own_words] {
            let detail = detail.to_owned();
            for e in [
                ReplicaError::Prepare {
                    detail: detail.clone(),
                    origin,
                    timed_out: false,
                },
                ReplicaError::Setup {
                    detail: detail.clone(),
                    origin,
                    timed_out: false,
                },
                ReplicaError::Data {
                    detail: detail.clone(),
                    origin,
                    timed_out: false,
                },
                ReplicaError::NoReport {
                    detail: detail.clone(),
                    origin,
                },
                ReplicaError::Failed {
                    detail: detail.clone(),
                    origin,
                    timed_out: false,
                },
            ] {
                assert_eq!(replica_is_adapter(&e), host, "{e:?}");
                let log = CallLog::default();
                log.replica_error(&e);
                assert_eq!(log.calls().adapter_fault, host, "{e:?}");
            }
        }
    }
    assert!(replica_is_adapter(&ReplicaError::UnknownPrepared));
    assert!(replica_is_adapter(&ReplicaError::UnknownPod));
    for e in [
        ReplicaError::Config {
            detail: host_words.to_owned(),
        },
        ReplicaError::Unhealthy {
            service: "db".to_owned(),
            detail: host_words.to_owned(),
        },
        ReplicaError::Selection {
            detail: host_words.to_owned(),
        },
    ] {
        assert!(!replica_is_adapter(&e), "{e:?}");
    }
}

/// Every tree `Problem` as the seal and the export report it, through the
/// Linux sandbox's own conversion, then as the replica adapter carries it:
/// the class follows the problem's origin, one for both reads (ADR-087
/// D2). What the configuration's commands left (a mode-000 directory, a
/// path over 4,096 bytes, more nodes than the cap) is the workload's, so
/// an export the agent's own commands made unreadable counts as its seal
/// does (review run 3 of #311, finding 1); a tree that changed under a
/// frozen pod, a file type the walk does not know (ADR-089), the total, a
/// destroy or the target is the host's.
#[test]
fn tree_problems_follow_their_origin() {
    let problems = [
        Problem::Symlink,
        Problem::MountPoint,
        Problem::Special,
        Problem::UnknownType { mode: 0o170_000 },
        Problem::NotADirectory,
        Problem::Unreadable,
        Problem::Changed,
        Problem::NoEntries,
        Problem::NoPaths,
        Problem::Overlap {
            other: b"b".to_vec(),
        },
        Problem::TooManyNodes { max: 200_000 },
        Problem::TooManyNames { max: 4 },
        Problem::TooManyBytes { max: 6 },
        Problem::PathTooLong { max: 4096 },
        Problem::DiskBudget { max: 12 },
        Problem::TotalDiskBudget {
            max: 25,
            granted: 3,
        },
        Problem::Target,
        Problem::Stopped,
        Problem::Format("x".to_owned()),
        Problem::Io {
            call: "write",
            detail: "No space left on device (os error 28)".to_owned(),
        },
    ];
    for problem in problems {
        let error = TreeError::Refused {
            path: b"tmp/locked".to_vec(),
            problem: problem.clone(),
        }
        .into_sandbox();
        let origin = error.origin();
        assert_eq!(origin, problem.origin(), "{problem:?}");
        let e = ReplicaError::Failed {
            detail: format!("exporting the workspace: {error}"),
            origin,
            timed_out: false,
        };
        assert_eq!(
            replica_is_adapter(&e),
            origin == FaultOrigin::Host,
            "{problem:?}"
        );
    }
    // Finding 1's three trees, read by the export.
    for problem in [
        Problem::Unreadable,
        Problem::PathTooLong { max: 4096 },
        Problem::TooManyNodes { max: 200_000 },
    ] {
        assert_eq!(problem.origin(), FaultOrigin::Workload, "{problem:?}");
    }
}

/// The class of a build whose replica calls failed with `errors`, in
/// order, ending in `outcome`, and of its check run's `check` errors.
fn class_after(errors: &[ReplicaError], outcome: &BuildOutcome, check: &[ReplicaError]) -> Class {
    let log = CallLog::default();
    for e in errors {
        log.replica_error(e);
    }
    let check_log = CallLog::default();
    for e in check {
        check_log.replica_error(e);
    }
    let mut f = facts(Some(Ok(outcome)));
    f.calls = log.calls();
    f.last_refusal = Some((LastRefusal::Step(TrialStep::Prepare), false));
    f.check_fault = check_log.calls().adapter_fault;
    f.check_green = Some(check.is_empty());
    classify(&f)
}

#[test]
fn host_faults_void_and_configuration_ends_count() {
    use FaultOrigin::{Host, Workload};
    let exhausted = BuildOutcome::Exhausted { attempts: 16 };
    let question = BuildOutcome::Question {
        text: "which database?".to_owned(),
    };
    let ok = ready(true, 3);
    let by = |detail: &str, origin| ReplicaError::Failed {
        detail: detail.to_owned(),
        origin,
        timed_out: false,
    };
    let prepare = |detail: &str, origin| ReplicaError::Prepare {
        detail: detail.to_owned(),
        origin,
        timed_out: false,
    };
    let refused = || ReplicaError::Config {
        detail: "x".to_owned(),
    };
    let exhausted_prepare = Class::Exhausted {
        last: Some(LastRefusal::Step(TrialStep::Prepare)),
        egress_refused: false,
    };
    // A: host ENOSPC at the seal, 16 times: void, not the agent's.
    let enospc = "sealing 2 paths: the sandbox failed: \"node_modules/x\" write failed: No \
                  space left on device (os error 28)";
    let seal = vec![prepare(enospc, Host); 16];
    assert_eq!(
        class_after(&seal, &exhausted, &[]),
        Class::Void(VoidKind::Port)
    );
    // The same build when its own steps failed is the agent's.
    let step = vec![prepare("prepare.step[0]: Code(1); stderr: npm ERR!", Workload); 16];
    assert_eq!(class_after(&step, &exhausted, &[]), exhausted_prepare);
    // B: its service exits on attempt 1, then 15 refusals.
    let service = "the health command of \"db\": the sandbox failed: the service \
                   \"postgres\" of container \"db\" ended";
    let mut b = vec![by(service, Workload)];
    b.extend((0..15).map(|_| refused()));
    assert_eq!(class_after(&b, &exhausted, &[]), exhausted_prepare);
    // Its anchor ended with it: the host's.
    let mut b2 = vec![by(service, Host)];
    b2.extend((0..15).map(|_| refused()));
    assert_eq!(
        class_after(&b2, &exhausted, &[]),
        Class::Void(VoidKind::Port)
    );
    // C: its suite over its own output cap or memory, its pod limits:
    // then a question.
    for workload in [
        "running suite \"unit\": the sandbox failed: exec of \"npx\": its standard output \
         passed output_bytes 1048576; it was killed",
        "running suite \"unit\": the sandbox failed: an OOM kill: the pod's memory limit \
         killed 1 processes (0 group kills)",
        "creating the pod: the sandbox failed: the pod limits: no container",
    ] {
        assert_eq!(
            class_after(&[by(workload, Workload)], &question, &[]),
            Class::Question,
            "{workload}"
        );
    }
    let gone = "running suite \"unit\": the sandbox failed: the pod's cgroup is gone";
    assert_eq!(
        class_after(&[by(gone, Host)], &question, &[]),
        Class::Void(VoidKind::Port)
    );
    // D: Ready, then the check run's service crashes: its check is red.
    assert_eq!(
        class_after(&[], &ok, &[by(service, Workload)]),
        Class::ReadyCheckRed
    );
    assert_eq!(
        class_after(&[], &ok, &[by(gone, Host)]),
        Class::Void(VoidKind::Port)
    );
    assert_eq!(
        class_after(&[], &ok, &[prepare(enospc, Host)]),
        Class::Void(VoidKind::Port)
    );
}

/// A replica call that its wall limit ended carries the clock mark and the
/// origin the adapter gives it (ADR-087 D6): the workload's when the pod's
/// own `cpu.max` held the pod back while the command ran
/// (`ExecResult::throttled`), the host's when it did not (the replica
/// adapter's `suite_tool_timeouts_keep_the_clock`,
/// `probe_and_plant_timeouts_keep_the_clock` and
/// `prepare_timeouts_keep_the_clock` pin that rule). The classifier reads
/// both and neither alone: the mark makes the row clock-bound whatever
/// the origin, so the host rule of ADR-078 D5 runs a public row again on
/// the drawn rows' host, and the origin still decides whether the row is
/// charged or void. Without the mark the same failures keep their class
/// and bind no clock.
#[test]
fn a_timed_out_row_goes_to_the_clock_rule() {
    use FaultOrigin::{Host, Workload};
    let exhausted = BuildOutcome::Exhausted { attempts: 16 };
    let ok = ready(true, 3);
    let none = Calls::default();
    let exhausted_prepare = Class::Exhausted {
        last: Some(LastRefusal::Step(TrialStep::Prepare)),
        egress_refused: false,
    };
    // The adapter's rule, as `ExecResult::throttled` reaches the error.
    let origin_of = |throttled: bool| if throttled { Workload } else { Host };
    for throttled in [true, false] {
        let origin = origin_of(throttled);
        for (e, plain) in marked(origin).into_iter().zip(unmarked(origin)) {
            assert!(e.timed_out(), "{e:?}");
            assert_eq!(e.origin(), origin, "{e:?}");
            // In the agent build, 16 times.
            let log = CallLog::default();
            for _ in 0..16 {
                log.replica_error(&e);
            }
            let calls = log.calls();
            assert!(calls.clock_marked, "{e:?}");
            assert!(clock_bound(Some(&exhausted), &calls), "{e:?}");
            assert!(row_clock_bound(Some(&exhausted), &calls, &none), "{e:?}");
            assert_eq!(calls.adapter_fault, !throttled, "{e:?}");
            let class = class_after(&vec![e.clone(); 16], &exhausted, &[]);
            let charged = if throttled {
                exhausted_prepare
            } else {
                Class::Void(VoidKind::Port)
            };
            assert_eq!(class, charged, "{e:?}");
            // In the check run of a `Ready` build.
            let check = CallLog::default();
            check.replica_error(&e);
            assert!(row_clock_bound(Some(&ok), &none, &check.calls()), "{e:?}");
            let red = if throttled {
                Class::ReadyCheckRed
            } else {
                Class::Void(VoidKind::Port)
            };
            assert_eq!(
                class_after(&[], &ok, std::slice::from_ref(&e)),
                red,
                "{e:?}"
            );
            // The same failure without the mark: the same class, no clock.
            let log = CallLog::default();
            for _ in 0..16 {
                log.replica_error(&plain);
            }
            assert!(!log.calls().clock_marked, "{plain:?}");
            assert!(
                !row_clock_bound(Some(&exhausted), &log.calls(), &none),
                "{plain:?}"
            );
            assert_eq!(
                class_after(&vec![plain.clone(); 16], &exhausted, &[]),
                charged
            );
            assert_eq!(class_after(&[], &ok, &[plain]), red);
        }
    }
    // A mark of an earlier call stays after a later failure without one.
    let log = CallLog::default();
    log.replica_error(&marked(Workload)[1]);
    log.replica_error(&ReplicaError::Config {
        detail: "x".to_owned(),
    });
    assert!(log.calls().clock_marked);
}

/// Review run 3 of #311, findings 1 to 3, as the adapters now type them
/// (ADR-087): the adapters' own tests pin the origins (`problem_origins`
/// and `export_keeps_the_origin` for 1, `a_failed_destroy_keeps_the_origin`
/// for 2, `oom_is_unverified_past_ten_keeper_periods` and
/// `hits_of_the_host_make_the_failure_the_hosts` for 3); here the class
/// that follows.
#[test]
fn review_run_3_findings_are_classed_by_origin() {
    use FaultOrigin::{Host, Workload};
    let exhausted = BuildOutcome::Exhausted { attempts: 16 };
    let exhausted_open = Class::Exhausted {
        last: Some(LastRefusal::Step(TrialStep::Prepare)),
        egress_refused: false,
    };
    // 1: a suite left a mode-000 directory; every export fails the same
    // way: the agent's configuration, as its seal would be.
    let export = TreeError::Refused {
        path: b"tmp/locked".to_vec(),
        problem: Problem::Unreadable,
    }
    .into_sandbox();
    let e = ReplicaError::Failed {
        detail: format!("exporting the workspace: {export}"),
        origin: export.origin(),
        timed_out: false,
    };
    assert_eq!(e.origin(), Workload);
    assert_eq!(class_after(&vec![e; 16], &exhausted, &[]), exhausted_open);
    // 2: the host's disk fills at the seal and the destroy fails too: the
    // origin of the seal stays.
    let e = ReplicaError::Prepare {
        detail: "sealing 2 paths: the sandbox failed: \"node_modules/x\" write failed: No \
                 space left on device (os error 28); destroying the pod failed too: the \
                 sandbox failed: the cgroup did not empty"
            .to_owned(),
        origin: Host,
        timed_out: false,
    };
    assert_eq!(
        class_after(&vec![e; 16], &exhausted, &[]),
        Class::Void(VoidKind::Port)
    );
    // 3: an OOM kill the sandbox marks unverified for a keeper gap.
    let e = ReplicaError::Prepare {
        detail: "prepare.step[0]: the sandbox failed: an OOM kill: the pod's memory limit \
                 killed 1 processes (0 group kills); unverified, the statistics keeper had a \
                 gap of 812 ms"
            .to_owned(),
        origin: Host,
        timed_out: false,
    };
    assert_eq!(
        class_after(&vec![e; 16], &exhausted, &[]),
        Class::Void(VoidKind::Port)
    );
}

// ------------------------------------------------------------ verdicts

fn files(entries: &[(&str, u64)]) -> BTreeMap<String, u64> {
    entries.iter().map(|(f, n)| ((*f).to_owned(), *n)).collect()
}

#[test]
fn cal_diy_needs_4277() {
    assert_eq!(CAL_DIY_LOWEST, 61 + 112 + 4_086 + 18);
    let hand = files(&[("a.test.ts", 3)]);
    let agent = files(&[("a.test.ts", 3)]);
    let at = |lowest_sum| VerdictFacts {
        ready: true,
        hand_files: &hand,
        agent_files: Some(&agent),
        lowest_sum,
        question_names_skia: false,
    };
    assert_eq!(cal_diy_verdict(&at(4_276)), Verdict::Fail);
    assert_eq!(cal_diy_verdict(&at(4_277)), Verdict::Pass);
    assert_eq!(
        cal_diy_verdict(&VerdictFacts {
            ready: false,
            ..at(5_000)
        }),
        Verdict::Fail
    );
}

#[test]
fn documenso_needs_586() {
    assert_eq!(DOCUMENSO_PASSED, 586);
    let hand = files(&[("a.test.ts", 3)]);
    let at = |lowest_sum| VerdictFacts {
        ready: true,
        hand_files: &hand,
        agent_files: Some(&hand),
        lowest_sum,
        question_names_skia: false,
    };
    assert_eq!(documenso_verdict(&at(585)), Verdict::Fail);
    assert_eq!(documenso_verdict(&at(586)), Verdict::Pass);
    assert_eq!(
        documenso_verdict(&VerdictFacts {
            ready: false,
            question_names_skia: true,
            ..at(0)
        }),
        Verdict::Pass
    );
}

#[test]
fn documenso_question_needle() {
    assert!(names_skia("needs the skia binary"));
    assert!(names_skia("SKIA-canvas is missing"));
    assert!(!names_skia("\u{0455}kia-canvas"));
    assert!(!names_skia("sk\u{200b}ia-canvas"));
    assert!(!names_skia("a canvas library"));
}

#[test]
fn coverage_against_the_hand_configuration() {
    let hand = files(&[("a.test.ts", 3), ("b.test.ts", 0)]);
    assert!(covers(&hand, Some(&files(&[("a.test.ts", 1)]))));
    assert!(covers(
        &hand,
        Some(&files(&[("a.test.ts", 1), ("c.test.ts", 4)]))
    ));
    assert!(!covers(&hand, Some(&files(&[("a.test.ts", 0)]))));
    assert!(!covers(&hand, Some(&files(&[("c.test.ts", 4)]))));
    assert!(!covers(&hand, None));
}

#[test]
fn coverage_band_bounds() {
    assert_eq!(band(9, 10, true), Band::AtLeast90);
    assert_eq!(band(90, 100, true), Band::AtLeast90);
    assert_eq!(band(89, 100, true), Band::From50To89);
    assert_eq!(band(1, 2, true), Band::From50To89);
    assert_eq!(band(49, 100, true), Band::Under50);
    assert_eq!(band(0, 0, true), Band::Unknown);
    assert_eq!(band(5, 5, false), Band::Unknown);
}

// ------------------------------------------------------------ the aggregate

/// A list of `k` drawn rows (exhausted below 18).
fn list_of(k: usize, tag: &str) -> List {
    let rows = candidates(k, 0, tag);
    let text = if k == 18 {
        ListText::of(rows)
    } else {
        ListText::exhausted(rows)
    };
    text.parse().expect("the fixture list")
}

/// One green record per row of `list`, the public rows on `public_host`,
/// the drawn rows on `drawn_host`.
fn records_for(list: &List, public_host: &str, drawn_host: &str) -> Vec<Record> {
    let mut out = vec![
        record(RowId::CalDiy, 1, AGENT_A, public_host, green()),
        record(RowId::Documenso, 1, AGENT_A, public_host, Class::Question),
    ];
    for row in &list.rows {
        out.push(record(row.id, 1, AGENT_A, drawn_host, green()));
    }
    out
}

fn settings() -> Vec<String> {
    vec!["settings.model: scripted".to_owned()]
}

#[test]
fn aggregate_refuses_another_rounds_record() {
    let list = list_of(3, "acme");
    assert_eq!(list.round, 1);
    let mut records = records_for(&list, HOST_D, HOST_D);
    assert!(aggregate(&list, &records, AGENT_A, settings()).is_ok());
    records[3].round = 2;
    assert_eq!(
        aggregate(&list, &records, AGENT_A, settings()),
        Err(AggregateError::OtherRound {
            row: records[3].row,
            round: 2
        })
    );
}

#[test]
fn aggregate_takes_one_measurement_per_row() {
    let list = list_of(3, "acme");
    let mut records = records_for(&list, HOST_D, HOST_D);
    // A void run of p01, then its rerun.
    records.insert(
        2,
        record(
            RowId::Drawn(1),
            1,
            AGENT_A,
            HOST_D,
            Class::Void(VoidKind::Api),
        ),
    );
    records[3].run = 2;
    let pooled = aggregate(&list, &records, AGENT_A, settings()).expect("void then final");
    assert_eq!(pooled.green(), 4);
    assert!(
        pooled
            .render()
            .contains(&"records.void_reruns: 1".to_owned())
    );
    // Void then void stays void.
    let mut twice = records_for(&list, HOST_D, HOST_D);
    twice[2].class = Class::Void(VoidKind::Port);
    twice.push(record(
        RowId::Drawn(1),
        2,
        AGENT_A,
        HOST_D,
        Class::Void(VoidKind::Port),
    ));
    let pooled = aggregate(&list, &twice, AGENT_A, settings()).expect("void twice");
    assert_eq!(pooled.class_counts().0["void"], 1);
    // A third record, or two non-void ones.
    let mut third = twice.clone();
    third.push(record(RowId::Drawn(1), 3, AGENT_A, HOST_D, green()));
    assert_eq!(
        aggregate(&list, &third, AGENT_A, settings()),
        Err(AggregateError::ThirdRecord {
            row: RowId::Drawn(1)
        })
    );
    let mut two = records_for(&list, HOST_D, HOST_D);
    two.push(record(RowId::Drawn(2), 2, AGENT_A, HOST_D, green()));
    assert_eq!(
        aggregate(&list, &two, AGENT_A, settings()),
        Err(AggregateError::TwoFinal {
            row: RowId::Drawn(2)
        })
    );
    // A record of a row the list does not hold.
    let mut stray = records_for(&list, HOST_D, HOST_D);
    stray.push(record(RowId::Drawn(9), 1, AGENT_A, HOST_D, green()));
    assert_eq!(
        aggregate(&list, &stray, AGENT_A, settings()),
        Err(AggregateError::Unlisted {
            row: RowId::Drawn(9)
        })
    );
}

#[test]
fn aggregate_reads_run_numbers_not_line_order() {
    let list = list_of(3, "acme");
    let base = records_for(&list, HOST_D, HOST_D);
    let p01 = |run, class| record(RowId::Drawn(1), run, AGENT_A, HOST_D, class);
    let without_p01: Vec<Record> = base
        .iter()
        .filter(|r| r.row != RowId::Drawn(1))
        .cloned()
        .collect();
    let with = |extra: Vec<Record>| {
        let mut all = without_p01.clone();
        all.extend(extra);
        all
    };
    // Run 1 green, run 2 void (a remeasured row): refused in either line
    // order (review run 1 of #311, finding 7).
    let void = Class::Void(VoidKind::Port);
    for lines in [
        vec![p01(1, green()), p01(2, void)],
        vec![p01(2, void), p01(1, green())],
    ] {
        assert_eq!(
            aggregate(&list, &with(lines), AGENT_A, settings()),
            Err(AggregateError::TwoFinal {
                row: RowId::Drawn(1)
            })
        );
    }
    // Run 1 void, run 2 its rerun: one result in either order.
    let mut blocks = Vec::new();
    for lines in [
        vec![p01(1, void), p01(2, green())],
        vec![p01(2, green()), p01(1, void)],
    ] {
        let pooled = aggregate(&list, &with(lines), AGENT_A, settings()).expect("rerun");
        assert!(
            pooled
                .render()
                .contains(&"records.void_reruns: 1".to_owned())
        );
        blocks.push(pooled.render());
    }
    assert_eq!(blocks[0], blocks[1]);
    // A line copied twice is refused, so it cannot count as a rerun.
    for twice in [p01(1, void), p01(1, green())] {
        assert_eq!(
            aggregate(
                &list,
                &with(vec![twice.clone(), twice]),
                AGENT_A,
                settings()
            ),
            Err(AggregateError::Duplicate {
                row: RowId::Drawn(1)
            })
        );
    }
    // A superseded public line copied twice, too.
    let mut public = base.clone();
    public.push(record(RowId::CalDiy, 7, AGENT_B, HOST_D, green()));
    public.push(record(RowId::CalDiy, 7, AGENT_B, HOST_D, green()));
    assert_eq!(
        aggregate(&list, &public, AGENT_A, settings()),
        Err(AggregateError::Duplicate { row: RowId::CalDiy })
    );
    // One run number on two hosts is two records (two out directories).
    let mut hosts = base.clone();
    hosts.push(record(RowId::CalDiy, 1, AGENT_A, HOST_V, green()));
    assert!(aggregate(&list, &hosts, AGENT_A, settings()).is_ok());
}

#[test]
fn aggregate_needs_every_row() {
    let list = list_of(3, "acme");
    let mut records = records_for(&list, HOST_D, HOST_D);
    records.remove(3);
    assert_eq!(
        aggregate(&list, &records, AGENT_A, settings()),
        Err(AggregateError::Missing { rows: 1 })
    );
    records.remove(0);
    assert_eq!(
        aggregate(&list, &records, AGENT_A, settings()),
        Err(AggregateError::Missing { rows: 2 })
    );
}

#[test]
fn aggregate_supersedes_older_public_rows() {
    let list = list_of(3, "acme");
    let mut records = vec![
        record(RowId::CalDiy, 1, AGENT_B, HOST_D, Class::ReadyCheckRed),
        record(RowId::Documenso, 1, AGENT_B, HOST_D, Class::ReadyCheckRed),
    ];
    let mut later = records_for(&list, HOST_D, HOST_D);
    for r in later.iter_mut().filter(|r| r.row.is_public()) {
        r.run = 2;
    }
    records.extend(later);
    let pooled = aggregate(&list, &records, AGENT_A, settings()).expect("v1 replaces v0");
    assert!(
        pooled
            .render()
            .contains(&"records.superseded: 2".to_owned())
    );
    assert_eq!(pooled.class_counts().0["ready-check-red"], 0);
}

#[test]
fn aggregate_refuses_mixed_agent_settings() {
    let list = list_of(3, "acme");
    let mut records = records_for(&list, HOST_D, HOST_D);
    records[3].agent = AGENT_B.to_owned();
    assert_eq!(
        aggregate(&list, &records, AGENT_A, settings()),
        Err(AggregateError::OtherSettings {
            row: records[3].row
        })
    );
}

#[test]
fn drawn_rows_share_one_host() {
    let list = list_of(3, "acme");
    let mut records = records_for(&list, HOST_D, HOST_D);
    records[4].host = HOST_V.to_owned();
    assert_eq!(
        aggregate(&list, &records, AGENT_A, settings()),
        Err(AggregateError::TwoDrawnHosts)
    );
}

#[test]
fn host_change_keeps_unbound_public_rows() {
    let list = list_of(3, "acme");
    // Rows 1 and 2 on the dev host, unbound; the drawn rows on a VM.
    let records = records_for(&list, HOST_D, HOST_V);
    let pooled = aggregate(&list, &records, AGENT_A, settings()).expect("kept");
    let lines = pooled.render();
    assert!(lines.contains(&"host.cal-diy: dev".to_owned()));
    assert!(lines.contains(&"host.drawn: vm".to_owned()));
    // Row 1 clock-bound on the dev host, no VM record: refused.
    let mut bound = records.clone();
    bound[0].clock_bound = true;
    assert_eq!(
        aggregate(&list, &bound, AGENT_A, settings()),
        Err(AggregateError::ClockBound { row: RowId::CalDiy })
    );
    // Once it ran on the VM, that record counts and the dev one is
    // superseded.
    bound.push(record(
        RowId::CalDiy,
        2,
        AGENT_A,
        HOST_V,
        Class::ReadyCheckRed,
    ));
    let pooled = aggregate(&list, &bound, AGENT_A, settings()).expect("rerun on the VM");
    let lines = pooled.render();
    assert!(lines.contains(&"host.cal-diy: vm".to_owned()));
    assert!(lines.contains(&"records.superseded: 1".to_owned()));
    assert_eq!(pooled.class_counts().0["ready-check-red"], 1);
    // With no drawn row yet, a public row's records must share a host.
    let none = list_of(0, "acme");
    let mut split = records_for(&none, HOST_D, HOST_D);
    split.push(record(RowId::CalDiy, 2, AGENT_A, HOST_V, green()));
    assert_eq!(
        aggregate(&none, &split, AGENT_A, settings()),
        Err(AggregateError::PublicHosts { row: RowId::CalDiy })
    );
}

/// Every class group prints a line, at 0 too: a round with no too-large
/// row says so, as it does for every other group.
#[test]
fn aggregate_prints_every_group() {
    let list = list_of(18, "acme");
    let records = records_for(&list, HOST_D, HOST_D);
    assert!(records.iter().all(|r| r.class != Class::TooLarge));
    let pooled = aggregate(&list, &records, AGENT_A, settings()).expect("pooled");
    let lines = pooled.render();
    assert!(
        lines.contains(&"class.too-large: 0".to_owned()),
        "{lines:?}"
    );
    for class in every_class() {
        let group = format!("class.{}: ", class.group());
        assert!(lines.iter().any(|l| l.starts_with(&group)), "{group}");
    }
}

#[test]
fn aggregate_counts_add_up() {
    let list = list_of(18, "acme");
    let mut records = records_for(&list, HOST_D, HOST_D);
    let mix = every_class();
    for (k, r) in records.iter_mut().enumerate() {
        r.class = mix[k * 2 % mix.len()];
    }
    let pooled = aggregate(&list, &records, AGENT_A, settings()).expect("pooled");
    let (groups, tokens) = pooled.class_counts();
    assert_eq!(groups.values().sum::<usize>(), 20);
    assert_eq!(tokens.values().sum::<usize>(), 20);
    assert_eq!(groups["green"], pooled.green());
    let headline = pooled.headline();
    let drawn: usize = headline
        .rsplit("drawn rows: ")
        .next()
        .and_then(|t| t.split(' ').next())
        .and_then(|n| n.parse().ok())
        .expect("drawn green");
    assert!(drawn <= 18 && drawn <= pooled.green());
}

#[test]
fn headline_states_the_real_denominator() {
    let full = list_of(18, "acme");
    let pooled = aggregate(
        &full,
        &records_for(&full, HOST_D, HOST_D),
        AGENT_A,
        settings(),
    )
    .expect("full");
    assert_eq!(pooled.headline(), "green: 19 of 20 (drawn rows: 18 of 18)");
    let dry = list_of(11, "acme");
    let pooled = aggregate(
        &dry,
        &records_for(&dry, HOST_D, HOST_D),
        AGENT_A,
        settings(),
    )
    .expect("dry");
    assert_eq!(pooled.headline(), "green: 12 of 13 (drawn rows: 11 of 11)");
    let lines = pooled.render();
    assert!(lines.contains(&"draw.step: 2".to_owned()));
    assert!(lines.contains(&"draw.exhausted: true".to_owned()));
    let empty = list_of(0, "acme");
    let pooled = aggregate(
        &empty,
        &records_for(&empty, HOST_D, HOST_D),
        AGENT_A,
        settings(),
    )
    .expect("none drawn");
    assert_eq!(pooled.headline(), "green: 1 of 2");
}

#[test]
fn aggregate_names_no_repository() {
    // Two draws with equal classes and other repositories and commits
    // render byte-identical blocks: the aggregate holds no text of a row.
    let one = list_of(18, "acme");
    let mut other = list_of(18, "zeta");
    for (k, (a, b)) in one.rows.iter().zip(other.rows.iter_mut()).enumerate() {
        b.other_images = a.other_images;
        b.commit = commit_of(900 + k as u64);
    }
    let render = |list: &List| {
        aggregate(
            list,
            &records_for(list, HOST_D, HOST_D),
            AGENT_A,
            settings(),
        )
        .expect("pooled")
        .render()
    };
    assert_ne!(one.rows[0].owner, other.rows[0].owner);
    assert_ne!(one.rows[0].commit, other.rows[0].commit);
    assert_eq!(render(&one), render(&other));
}

#[test]
fn a_leaking_aggregate_is_withheld() {
    let list = list_of(18, "acme");
    let lines = aggregate(
        &list,
        &records_for(&list, HOST_D, HOST_D),
        AGENT_A,
        settings(),
    )
    .expect("pooled")
    .render();
    let identity = Identity::of(&list);
    let token = "invented-token-for-the-aggregate-guard";
    let playbook = "Read the repository's lockfile before you propose any command to run.";
    let fragments = Fragments::new(token, &[playbook.to_owned()]);
    let secret = |l: &str| fragments.held(l);
    assert_eq!(
        guard(lines.clone(), &identity, &secret),
        Ok(lines.clone()),
        "the plain aggregate passes"
    );
    // Every row's identity, in every form.
    assert_eq!(list.rows.len(), 18);
    for row in &list.rows {
        let seeds = [
            format!("note: {}/{}", row.owner.to_uppercase(), row.name),
            format!("note: {}", row.url()),
            format!("note: https://GitHub.com/{}/{}", row.owner, row.name),
            format!("note: {}", &row.commit[..7]),
            format!("note: {}", row.commit.to_uppercase()),
            format!("note: {} failed", row.id.to_string().to_uppercase()),
        ];
        for seed in seeds {
            let mut seeded = lines.clone();
            seeded.push(seed.clone());
            assert_eq!(guard(seeded, &identity, &secret), Err(1), "{seed}");
        }
        let mut six = lines.clone();
        six.push(format!("note: {}", &row.commit[..6]));
        assert!(guard(six, &identity, &secret).is_ok(), "a 6-hex prefix");
    }
    for seed in [
        format!("note: {token}"),
        format!("note: {}", &playbook[10..42]),
    ] {
        let mut seeded = lines.clone();
        seeded.push(seed.clone());
        assert_eq!(guard(seeded, &identity, &secret), Err(1), "{seed}");
    }
}

#[test]
fn identity_guard_folds_a_mixed_case_list() {
    // A real list names owners and repositories in their own case.
    let mut rows = candidates(18, 0, "acme");
    rows[0].owner = "Acme-Owner-Z".to_owned();
    rows[0].name = "Widget.Z_X".to_owned();
    rows.sort_by_key(|c| salted_hash(&salt(), &c.owner, &c.name));
    let list = ListText::of(rows).parse().expect("list");
    let row = list
        .rows
        .iter()
        .find(|r| r.owner == "Acme-Owner-Z")
        .expect("the row");
    let identity = Identity::of(&list);
    for line in [
        "note acme-owner-z/widget.z_x".to_owned(),
        "note ACME-OWNER-Z/WIDGET.Z_X".to_owned(),
        format!("note {}", row.url()),
        format!("note {}", row.url().to_lowercase()),
    ] {
        assert!(identity.named_in(&line), "{line}");
    }
}

// ------------------------------------------------------------ review run 1 and QA of #311

/// A repository with a linked worktree, made by git: `main/` with its
/// `.git` directory and `linked/wt/` whose `.git` file names the
/// worktree's own directory inside `main/.git`, plus a stale entry of a
/// removed one.
fn repository_with_a_worktree(base: &Scratch) -> (PathBuf, PathBuf) {
    let main = base.path("main");
    let linked = base.path("linked").join("wt");
    fs::create_dir(&main).expect("main");
    fixture_git(&main, &["init", "-q", "."]);
    fixture_git(&main, &["commit", "-q", "--allow-empty", "-m", "base"]);
    fixture_git(&main, &["worktree", "add", "-q", "../linked/wt"]);
    let gone = main.join(".git").join("worktrees").join("gone");
    fs::create_dir_all(&gone).expect("gone");
    fs::write(gone.join("gitdir"), "/nonexistent/gone/.git\n").expect("stale");
    (main, linked)
}

#[test]
fn out_dir_lies_outside_every_working_tree() {
    let base = Scratch::private("bench-trees");
    let (main, linked) = repository_with_a_worktree(&base);
    let (_, target) = elsewhere();
    let t = target.path("");
    let rule = |r: Result<OutDir, InputError>| match r {
        Err(InputError::OutDir { why }) => why,
        Err(e) => panic!("another error: {e}"),
        Ok(_) => panic!("accepted"),
    };
    let dir = |at: &Path| {
        fs::create_dir_all(at).expect("mkdir");
        fs::set_permissions(at, fs::Permissions::from_mode(0o700)).expect("chmod");
        at.to_path_buf()
    };
    let in_main = dir(&main.join("bench-out"));
    let in_linked = dir(&linked.join("bench-out"));
    let outside = dir(&base.path("elsewhere").join("bench-out"));
    let alias = base.path("main-alias");
    symlink(&main, &alias).expect("symlink");
    // The rule holds from a directory beneath a checkout too.
    let beneath = main.join("crates");
    fs::create_dir(&beneath).expect("mkdir");
    for checkout in [&main, &linked, &beneath] {
        for out in [&in_main, &in_linked, &alias.join("bench-out")] {
            assert_eq!(
                rule(OutDir::open(out, checkout, &t)),
                "lies inside a working tree of the repository",
                "{} from {}",
                out.display(),
                checkout.display()
            );
        }
        assert!(OutDir::open(&outside, checkout, &t).is_ok());
    }
    // A .git file that names no git directory, and one that cannot be
    // read, are refused rather than taken as no repository.
    let odd = base.path("odd");
    fs::create_dir(&odd).expect("odd");
    fs::write(odd.join(".git"), "not a gitdir line\n").expect(".git");
    assert!(matches!(
        OutDir::open(&outside, &odd, &t),
        Err(InputError::OutDir { .. })
    ));
    let closed = base.path("closed");
    fs::create_dir(&closed).expect("closed");
    fixture_git(&closed, &["init", "-q", "."]);
    fs::create_dir(closed.join(".git").join("worktrees")).expect("worktrees");
    fs::set_permissions(
        closed.join(".git").join("worktrees"),
        fs::Permissions::from_mode(0o000),
    )
    .expect("chmod");
    let refused = OutDir::open(&outside, &closed, &t);
    fs::set_permissions(
        closed.join(".git").join("worktrees"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("chmod back");
    assert!(matches!(refused, Err(InputError::OutDir { .. })));
    // With such a checkout the directory's own rules still come first; a
    // directory that keeps them all is refused for the checkout.
    let wide = private_dir(&base, "wide", 0o755);
    assert_eq!(rule(OutDir::open(&wide, &odd, &t)), "is not of mode 0700");
    assert!(
        rule(OutDir::open(&outside, &odd, &t)).starts_with("cannot tell the repository's"),
        "the refusal names the checkout"
    );
}

/// A path longer than the kernel resolves is the kernel's own answer, not
/// a rule of the directory.
#[test]
fn an_overlong_out_dir_is_an_invalid_name() {
    let (checkout, target) = elsewhere();
    let open = |bytes: usize| {
        let path = format!("/{}", "a/".repeat(bytes / 2));
        OutDir::open(
            Path::new(&path[..bytes]),
            &checkout.path(""),
            &target.path(""),
        )
        .err()
        .expect("nothing is there")
    };
    assert!(matches!(
        open(4_095),
        InputError::Io(std::io::ErrorKind::NotFound)
    ));
    assert!(matches!(
        open(4_096),
        InputError::Io(std::io::ErrorKind::InvalidFilename)
    ));
}

#[test]
fn out_files_are_private_and_never_overwritten() {
    let base = Scratch::private("bench-files");
    let (checkout, target) = elsewhere();
    let dir = private_dir(&base, "out", 0o700);
    let out = OutDir::open(&dir, &checkout.path(""), &target.path("")).expect("out");
    out.write_block(RowId::Drawn(3), 1, &["row.id: p03".to_owned()])
        .expect("block");
    assert_eq!(
        out.write_block(RowId::Drawn(3), 1, &["row.id: other".to_owned()]),
        Err(InputError::Io(std::io::ErrorKind::AlreadyExists))
    );
    assert_eq!(
        fs::read_to_string(dir.join("p03-1.txt")).expect("block"),
        "row.id: p03\n"
    );
    out.append(&record(RowId::Drawn(3), 1, AGENT_A, HOST_D, green()))
        .expect("append");
    for name in ["p03-1.txt", "rows.tsv", "lock"] {
        let mode = fs::metadata(dir.join(name))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    // rows.tsv that cannot be read is an error, never "no records".
    let other = private_dir(&base, "other", 0o700);
    fs::create_dir(other.join("rows.tsv")).expect("a directory");
    let out = OutDir::open(&other, &checkout.path(""), &target.path("")).expect("out");
    assert!(matches!(out.records(), Err(InputError::Io(_))));
    assert!(matches!(
        out.next_run(RowId::CalDiy, 1),
        Err(InputError::Io(_))
    ));
}

#[test]
fn settings_hashes_cover_every_field() {
    let base = super::bench_settings(VERSION);
    let mut changed: Vec<(&str, AgentSettings)> = Vec::new();
    let mut with = |name, f: fn(&mut AgentSettings)| {
        let mut s = base.clone();
        f(&mut s);
        changed.push((name, s));
    };
    with("model", |s| s.model.push('x'));
    with("max_turns", |s| s.max_turns += 1);
    with("job_cost", |s| s.job_cost_micro_usd += 1);
    with("job_wall", |s| s.job_wall_ms += 1);
    with("attempts", |s| s.attempts += 1);
    with("build_cost", |s| s.build_cost_micro_usd += 1);
    with("pin", |s| s.pin.push('x'));
    with("playbook", |s| {
        s.playbook_version = OTHER_VERSION.to_owned()
    });
    with("catalogue image", |s| s.catalogue[0].0.push('x'));
    with("catalogue digest", |s| s.catalogue[0].1.push('x'));
    with("catalogue entry", |s| {
        s.catalogue.pop();
    });
    assert!(!base.catalogue.is_empty());
    for (name, s) in &changed {
        assert_ne!(s.hash(), base.hash(), "{name}");
    }
    let host = HostSettings {
        class: HostClass::Dev,
        build_duration_ms: 30_000_000,
    };
    for other in [
        HostSettings {
            class: HostClass::Vm,
            ..host
        },
        HostSettings {
            build_duration_ms: 30_000_001,
            ..host
        },
    ] {
        assert_ne!(other.hash(), host.hash(), "{other:?}");
    }
}

#[test]
fn github_repository_grammar() {
    let owner39 = "o".repeat(39);
    let name100 = "n".repeat(100);
    assert_eq!(
        github_repository("https://github.com/a-1/b._-c"),
        Some(("a-1", "b._-c"))
    );
    assert_eq!(
        github_repository(&format!("https://github.com/{owner39}/{name100}")),
        Some((owner39.as_str(), name100.as_str()))
    );
    for url in [
        format!("https://github.com/{owner39}o/name"),
        format!("https://github.com/owner/{name100}n"),
        "https://github.com/owner/name.git".to_owned(),
        "https://github.com/owner/name.GIT".to_owned(),
        "https://github.com/owner/..".to_owned(),
        "https://github.com/owner/.".to_owned(),
        "https://github.com/ownér/name".to_owned(),
        "https://github.com/owner/nämе".to_owned(),
        "https://github.com/own_er/name".to_owned(),
        "https://github.com//name".to_owned(),
        "https://github.com/owner/".to_owned(),
        "https://github.com/owner/name/x".to_owned(),
        "https://github.com/owner".to_owned(),
    ] {
        assert_eq!(github_repository(&url), None, "{url}");
    }
    // One repository twice across fallback steps, in any case.
    let mut rows = candidates(2, 0, "acme");
    for (k, owner) in [rows[0].owner.clone(), rows[0].owner.to_uppercase()]
        .into_iter()
        .enumerate()
    {
        let mut again = rows[0].clone();
        again.owner = owner;
        again.step = 1;
        again.commit = commit_of(500 + k as u64);
        let mut list = rows.clone();
        list.push(again);
        assert!(
            matches!(
                ListText::exhausted(list).parse(),
                Err(InputError::Field {
                    field: "url",
                    why: "names a repository of an earlier row",
                    ..
                })
            ),
            "{k}"
        );
    }
    rows.truncate(1);
}

#[test]
fn row_secret_guard_reads_keys_values_and_raw_texts() {
    let token = "invented-token-for-the-row-guard";
    let row = |lines: Vec<(&str, &str)>, raw: Vec<&str>| RowRun {
        record: record(RowId::Drawn(1), 0, AGENT_A, HOST_D, green()),
        lines: lines
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        raw: raw.into_iter().map(str::to_owned).collect(),
    };
    let secret = |t: &str| t.contains(token);
    let plain = row(vec![("row.id", "p01")], vec!["a detail"]);
    assert!(!plain.leaks(&secret));
    for leaking in [
        row(vec![("row.id", "p01"), (token, "x")], vec![]),
        row(vec![("row.id", token)], vec![]),
        row(vec![("row.id", "p01")], vec!["before", token]),
    ] {
        assert!(leaking.leaks(&secret));
    }
}

#[test]
fn small_rules_hold() {
    // `skia` in ASCII case only: the Kelvin sign lowercases to `k`
    // outside ASCII and does not count.
    assert!(names_skia("needs the SKIA binary"));
    assert!(!names_skia("needs the s\u{212a}ia binary"));
    // A hand file with one passed case counts as covered.
    let hand = files(&[("one.test.ts", 1), ("none.test.ts", 0)]);
    assert!(covers(&hand, Some(&files(&[("one.test.ts", 1)]))));
    assert!(!covers(&hand, Some(&files(&[("none.test.ts", 1)]))));
}

// ------------------------------------------------------------ the wiring of bench::row and bench::aggregate

const PLAYBOOK_TEXT: &str = "Placeholder text for a rule test of the playbook directory, longer than the adapter's playbook marker.";

/// Invented private inputs of `bench::aggregate`: a list of 18 drawn
/// rows (its pool and first commit chosen), a token file, a playbook
/// directory whose texts end in `extra`, and an out directory with one
/// green record per row.
fn aggregate_inputs(
    files: &Files,
    pool: Option<u64>,
    first_commit: Option<&str>,
    extra: &str,
) -> Vec<(&'static str, OsString)> {
    aggregate_inputs_in(files, pool, first_commit, extra, 1, &[1])
}

/// [`aggregate_inputs`] for a list of round `round`, the out directory
/// holding one green record per row for each round of `rows_of`, in that
/// order, each under the settings of the list's playbook version.
fn aggregate_inputs_in(
    files: &Files,
    pool: Option<u64>,
    first_commit: Option<&str>,
    extra: &str,
    round: u64,
    rows_of: &[u32],
) -> Vec<(&'static str, OsString)> {
    let mut rows = candidates(18, 0, "acme");
    if let Some(prefix) = first_commit {
        rows[0].commit = format!("{prefix}{}", &rows[0].commit[prefix.len()..]);
    }
    let mut list = ListText::of(rows);
    list.pool = pool;
    list.round = round;
    let text = format!("{PLAYBOOK_TEXT}{extra}\n");
    let playbook = files.dir.path("playbook");
    fs::create_dir(&playbook).expect("mkdir");
    fs::set_permissions(&playbook, fs::Permissions::from_mode(0o700)).expect("chmod");
    for (name, t) in [("system.md", &text[..]), ("task.md", &text[1..])] {
        fs::write(playbook.join(name), t).expect("write");
        fs::set_permissions(playbook.join(name), fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    list.version = boneli_agent_claude_code::playbook_version(&text, &text[1..]);
    let list_path = files.write("list.toml", list.text().as_bytes(), 0o600);
    let token = files.write(
        "token",
        b"InventedTokenForTheAggregateWiring0123456789\n",
        0o600,
    );
    let out = files.dir.path("out");
    fs::create_dir(&out).expect("mkdir");
    fs::set_permissions(&out, fs::Permissions::from_mode(0o700)).expect("chmod");
    let settings = super::bench_settings(&list.version);
    let host = HostSettings {
        class: HostClass::Dev,
        build_duration_ms: 30_000_000,
    }
    .hash();
    if round == 1 {
        list.parse().expect("list");
    }
    let mut body = String::new();
    let mut ids = vec![RowId::CalDiy, RowId::Documenso];
    ids.extend((1..=18).map(RowId::Drawn));
    for (n, rows_round) in rows_of.iter().enumerate() {
        for id in &ids {
            let r = Record {
                round: *rows_round,
                ..record(*id, n as u32 + 1, &settings.hash(), &host, green())
            };
            body.push_str(&r.line());
        }
    }
    fs::write(out.join("rows.tsv"), body).expect("rows");
    fs::set_permissions(out.join("rows.tsv"), fs::Permissions::from_mode(0o600)).expect("chmod");
    vec![
        (LIST_VAR, list_path.into_os_string()),
        (OUT_VAR, out.into_os_string()),
        (crate::TOKEN_FILE_VAR, token.into_os_string()),
        (
            crate::env_builder::PLAYBOOK_DIR_VAR,
            playbook.into_os_string(),
        ),
    ]
}

#[test]
fn aggregate_block_prints_counts_only() {
    let files = Files::new("bench-agg-plain");
    let get = getter(aggregate_inputs(&files, None, None, ""));
    let lines = super::aggregate_block(&get, TEST_ROUNDS);
    assert!(lines.contains(&"green: 20 of 20 (drawn rows: 18 of 18)".to_owned()));
    let list = ListText::full().parse().expect("list");
    let identity = Identity::of(&list);
    assert!(!lines.iter().any(|l| identity.named_in(l)));
    assert!(lines.contains(&"draw.round: 1".to_owned()));
    // The real commitments refuse the invented salt.
    let refused = std::panic::catch_unwind(|| super::aggregate_block(&get, DRAW_COMMITMENTS));
    assert!(refused.is_err());
}

/// Review run 3 of #311, finding 4: round 2 aggregated over an out
/// directory that still holds round 1's rows. Its p01 to p18 are other
/// repositories than round 1's, so round 1's records must never be
/// pooled as round 2's: under one version (a repeat the list states)
/// they would carry round 2's settings hash and pass every other rule.
#[test]
fn a_round_is_pooled_from_its_own_records() {
    let second = "d".repeat(64);
    let rounds = [commitment_of(&second), TEST_COMMITMENT.to_owned()];
    let rounds: Vec<&str> = rounds.iter().map(String::as_str).collect();
    // Round 2 alone: pooled, with its round and the earlier version.
    let files = Files::new("bench-agg-round2");
    let get = getter(aggregate_inputs_in(&files, None, None, "", 2, &[2]));
    let lines = super::aggregate_block(&get, &rounds);
    assert!(lines.contains(&"draw.round: 2".to_owned()));
    assert!(lines.contains(&"draw.earlier_versions: sha256-0000000000000001".to_owned()));
    assert!(lines.contains(&"green: 20 of 20 (drawn rows: 18 of 18)".to_owned()));
    // Round 1's rows left in the directory, alone, before or after
    // round 2's.
    for (tag, rows_of) in [
        ("old", &[1][..]),
        ("mixed", &[1, 2][..]),
        ("after", &[2, 1][..]),
    ] {
        let files = Files::new(&format!("bench-agg-round2-{tag}"));
        let inputs = aggregate_inputs_in(&files, None, None, "", 2, rows_of);
        let get = getter(inputs.clone());
        let refused =
            std::panic::catch_unwind(|| super::aggregate_block(&get, &rounds)).expect_err(tag);
        let message = refused
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.contains("from round 1, not the list's"),
            "{tag}: {message}"
        );
        // And no row of round 2 runs into that directory.
        let out = inputs
            .iter()
            .find(|(var, _)| *var == OUT_VAR)
            .map(|(_, p)| PathBuf::from(p))
            .expect("out");
        let (checkout, target) = elsewhere();
        let out = OutDir::open(&out, &checkout.path(""), &target.path("")).expect("out");
        assert_eq!(
            out.next_run(RowId::Drawn(1), 2),
            Err(InputError::OtherRound { round: 1 }),
            "{tag}"
        );
        let row = RowRun {
            record: Record {
                round: 2,
                ..record(RowId::Drawn(1), 0, AGENT_A, HOST_D, green())
            },
            lines: vec![("row.id".to_owned(), "p01".to_owned())],
            raw: Vec::new(),
        };
        assert_eq!(
            row.write(&out, &|_| false).map(|(r, _)| r.run),
            Err(InputError::OtherRound { round: 1 }),
            "{tag}"
        );
    }
}

#[test]
#[should_panic(expected = "name a drawn row or hold a secret")]
fn aggregate_block_withholds_a_drawn_commit_prefix() {
    // `screen.pool` prints 1000101, and p01's commit starts with it.
    let files = Files::new("bench-agg-prefix");
    let get = getter(aggregate_inputs(
        &files,
        Some(1_000_101),
        Some("1000101"),
        "",
    ));
    super::aggregate_block(&get, TEST_ROUNDS);
}

#[test]
#[should_panic(expected = "name a drawn row or hold a secret")]
fn aggregate_block_withholds_a_playbook_fragment() {
    let files = Files::new("bench-agg-playbook");
    let get = getter(aggregate_inputs(
        &files,
        None,
        None,
        " settings.build: 16 attempts, 32000000 micro-USD",
    ));
    super::aggregate_block(&get, TEST_ROUNDS);
}

#[test]
fn the_draw_salt_is_a_secret() {
    let playbook = Playbook {
        id: "bench-test".to_owned(),
        version: VERSION.to_owned(),
        system: PLAYBOOK_TEXT.to_owned(),
        task: PLAYBOOK_TEXT[1..].to_owned(),
    };
    let list = ListText::full().parse().expect("list");
    let token = "invented-token-for-the-salt-guard";
    let with = super::secrets(token, &playbook, Some(&list));
    let without = super::secrets(token, &playbook, None);
    for line in [
        format!("note: {TEST_SALT}"),
        format!("note: {}", &TEST_SALT[16..48]),
    ] {
        assert!(with.held(&line), "{line}");
    }
    assert!(!without.held(&format!("note: {TEST_SALT}")));
    assert!(with.held(&format!("note: {token}")));
}

#[test]
fn settle_fails_a_defect_and_a_withheld_block() {
    let base = Scratch::private("bench-settle");
    let (checkout, target) = elsewhere();
    let dir = private_dir(&base, "out", 0o700);
    let out = OutDir::open(&dir, &checkout.path(""), &target.path("")).expect("out");
    let ran = |row: RowId, class: Class, value: &str| RowRun {
        record: record(row, 0, AGENT_A, HOST_D, class),
        lines: vec![("row.note".to_owned(), value.to_owned())],
        raw: Vec::new(),
    };
    let secret = |t: &str| t.contains("the-token");
    // A green public row prints its block; a drawn one never does.
    let settled = super::settle(ran(RowId::CalDiy, green(), "x"), &out, &secret).expect("w");
    assert!(settled.failure.is_none());
    assert_eq!(
        settled.print,
        Some(vec![("row.note".to_owned(), "x".to_owned())])
    );
    let settled = super::settle(ran(RowId::Drawn(1), green(), "x"), &out, &secret).expect("w");
    assert!(settled.failure.is_none());
    assert!(settled.print.is_none());
    // A defect is written, then fails the test.
    let settled =
        super::settle(ran(RowId::Drawn(2), Class::Defect, "x"), &out, &secret).expect("w");
    assert!(
        settled
            .failure
            .as_deref()
            .is_some_and(|f| f.contains("defect"))
    );
    assert_eq!(settled.record.class, Class::Defect);
    assert!(out.records().expect("records").contains(&settled.record));
    // A leaking public block is neither printed nor passed.
    let settled =
        super::settle(ran(RowId::Documenso, green(), "the-token"), &out, &secret).expect("w");
    assert!(settled.print.is_none());
    assert!(
        settled
            .failure
            .as_deref()
            .is_some_and(|f| f.contains("withheld"))
    );
}

// ------------------------------------------------------ the agent's pod

/// Cal.diy at its pin, measured by `agent_pod_sizes_public_rows` on the
/// dev host and both CI legs (4 KiB pages, 2026-12-21): 7,712 files and 7
/// symlinks of 205,812,542 bytes plus the generated `.git`, 338,453,770
/// bytes encoded on CI (the dev host's git: 338,452,864); tmpfs used
/// 359,563,264 bytes in the pod.
const CAL_DIY: Footprint = Footprint {
    charge: 359_591_936,
    inodes: 10_304,
};

/// Documenso at its pin, measured the same way: 3,232 files of 99,415,901
/// bytes plus the generated `.git`, 152,119,430 bytes encoded on CI (the
/// dev host's git: 152,119,418); tmpfs used 159,956,992 bytes in the pod,
/// the charge exactly.
const DOCUMENSO: Footprint = Footprint {
    charge: 159_956_992,
    inodes: 3_845,
};

/// The bug the first live Documenso row met: the env builder fixture's
/// pod holds neither public row, by bytes or by inodes.
#[test]
fn fixture_pod_holds_no_public_row() {
    for f in [CAL_DIY, DOCUMENSO] {
        assert!(
            FIXTURE_AGENT_POD.workspace_bytes < f.charge
                || FIXTURE_AGENT_POD.workspace_inodes < f.inodes,
            "{f:?}"
        );
    }
    const { assert!(FIXTURE_AGENT_POD.workspace_bytes < DOCUMENSO.charge) };
    const { assert!(FIXTURE_AGENT_POD.workspace_inodes < CAL_DIY.inodes) };
}

/// Both public rows size under their own policy: the fixture's room plus
/// the snapshot, a pod `PodLimits::check` passes, everything else the
/// fixture's.
#[test]
fn public_rows_size_under_their_policy() {
    for (id, f, workspace, inodes, memory) in [
        (RowId::CalDiy, CAL_DIY, 426_700_800, 30_608, 4_654_559_232),
        (
            RowId::Documenso,
            DOCUMENSO,
            227_065_856,
            17_690,
            4_454_924_288,
        ),
    ] {
        let limits = agent_pod_limits(f, &row_policy(id).max_pod())
            .unwrap_or_else(|e| panic!("{id}: {e:?}"));
        assert_eq!(limits.workspace_bytes, workspace, "{id}");
        assert_eq!(limits.workspace_inodes, inodes, "{id}");
        assert_eq!(limits.memory_bytes, memory, "{id}");
        assert_eq!(limits.workspace_bytes, (64 << 20) + f.charge, "{id}");
        assert_eq!(limits.workspace_inodes, 10_000 + 2 * f.inodes, "{id}");
        assert_eq!(limits.memory_bytes, (4 << 30) + f.charge, "{id}");
        assert_eq!(
            PodLimits {
                workspace_bytes: FIXTURE_AGENT_POD.workspace_bytes,
                workspace_inodes: FIXTURE_AGENT_POD.workspace_inodes,
                memory_bytes: FIXTURE_AGENT_POD.memory_bytes,
                ..limits
            },
            FIXTURE_AGENT_POD,
            "{id}"
        );
        limits.check(1).unwrap_or_else(|e| panic!("{id}: {e}"));
    }
    // Both policies have one pod maximum, so the ceiling is one number.
    for id in [RowId::CalDiy, RowId::Documenso, RowId::Drawn(1)] {
        let max = row_policy(id).max_pod();
        assert_eq!(max.workspace_bytes, 6_442_450_944, "{id}");
        assert_eq!(max.workspace_inodes, 1_000_000, "{id}");
        assert_eq!(max.memory_bytes, 12_884_901_888, "{id}");
        assert_eq!(max.memory_bytes, POLICY_POD_MEMORY, "{id}");
    }
}

/// The ceiling: a snapshot of exactly [`SNAPSHOT_MAX`] sizes, one byte
/// more is `TooLarge` on `snapshot_bytes`; a policy's workspace bytes,
/// inodes and memory refuse too, naming their field; saturated sums never
/// wrap.
#[test]
fn agent_pod_ceiling() {
    // The row's scope holds a builder pod at the policy's maximum beside
    // the three copies that stay while it runs, and the runner's six
    // copies of a create, each with the margin; the first binds.
    assert_eq!(RUNNER_COPIES, 6);
    assert_eq!(COPIES_BESIDE_A_POD, 3);
    assert_eq!(SNAPSHOT_MAX, 1_073_741_824);
    const {
        assert!(
            POLICY_POD_MEMORY + COPIES_BESIDE_A_POD * SNAPSHOT_MAX + RUNNER_MARGIN
                <= ROW_SCOPE_BYTES
        )
    };
    const { assert!(RUNNER_COPIES * SNAPSHOT_MAX + RUNNER_MARGIN <= ROW_SCOPE_BYTES) };
    assert_eq!(
        POLICY_POD_MEMORY + COPIES_BESIDE_A_POD * SNAPSHOT_MAX + RUNNER_MARGIN,
        ROW_SCOPE_BYTES,
        "the builder pod's bound is the one that binds"
    );
    let max = row_policy(RowId::Drawn(1)).max_pod();
    let at = Footprint {
        charge: SNAPSHOT_MAX,
        inodes: 1,
    };
    let limits = agent_pod_limits(at, &max).expect("at the ceiling");
    assert_eq!(
        limits.workspace_bytes,
        FIXTURE_AGENT_POD.workspace_bytes + SNAPSHOT_MAX
    );
    assert!(limits.workspace_bytes < max.workspace_bytes);
    assert!(limits.memory_bytes <= max.memory_bytes);
    limits.check(1).expect("the largest pod fits itself");
    assert_eq!(
        agent_pod_limits(
            Footprint {
                charge: SNAPSHOT_MAX + 1,
                ..at
            },
            &max
        ),
        Err(Oversized::Snapshot {
            needed: SNAPSHOT_MAX + 1,
            max: SNAPSHOT_MAX
        })
    );
    // A policy whose workspace is below the fixture's plus the snapshot.
    let narrow = PodLimits {
        workspace_bytes: (64 << 20) + 100,
        ..max
    };
    assert_eq!(
        agent_pod_limits(
            Footprint {
                charge: 101,
                inodes: 1
            },
            &narrow
        ),
        Err(Oversized::WorkspaceBytes {
            needed: (64 << 20) + 101,
            max: (64 << 20) + 100
        })
    );
    let inodes = (max.workspace_inodes - FIXTURE_AGENT_POD.workspace_inodes) / 2;
    assert!(agent_pod_limits(Footprint { charge: 0, inodes }, &max).is_ok());
    assert_eq!(
        agent_pod_limits(
            Footprint {
                charge: 0,
                inodes: inodes + 1
            },
            &max
        ),
        Err(Oversized::WorkspaceInodes {
            needed: max.workspace_inodes + 2,
            max: max.workspace_inodes
        })
    );
    // The node cap binds before the inodes: the largest snapshot under it
    // sizes by inodes.
    let capped = DEFAULT_MAX_NODES as u64 + 1;
    assert!(
        agent_pod_limits(
            Footprint {
                charge: 0,
                inodes: capped
            },
            &max
        )
        .is_ok()
    );
    // A policy whose memory is below the fixture's plus the snapshot.
    let tight = PodLimits {
        memory_bytes: (4 << 30) + 100,
        ..max
    };
    assert_eq!(
        agent_pod_limits(
            Footprint {
                charge: 101,
                inodes: 1
            },
            &tight
        ),
        Err(Oversized::Memory {
            needed: (4 << 30) + 101,
            max: (4 << 30) + 100
        })
    );
    let huge = Footprint {
        charge: u64::MAX,
        inodes: u64::MAX,
    };
    assert!(matches!(
        agent_pod_limits(huge, &max),
        Err(Oversized::Snapshot {
            needed: u64::MAX,
            ..
        })
    ));
    assert_eq!(snapshot_ceiling(SNAPSHOT_MAX), Ok(()));
    let listed = Listed {
        encoded: SNAPSHOT_MAX + 1,
        charge: 1,
    };
    assert_eq!(listed.needed(), SNAPSHOT_MAX + 1);
    assert!(snapshot_ceiling(listed.needed()).is_err());
    for pod in [
        AgentPod::of_footprint(huge, &max),
        AgentPod::of_footprint(at, &max),
    ] {
        assert!(!pod.line().is_empty());
    }
    assert!(AgentPod::of_footprint(huge, &max).limits().is_none());
}

/// tmpfs's inode space under SELinux enforcing, as measured on the dev
/// host (Linux 7.3.6): `nr_inodes` × 1,024 bytes, the root 1,024, each
/// labelled inode 1,024 + 92. Pinned on both measurements: 916 files at
/// `nr_inodes=1000` and 119,283 at 130,001, where a pod sized by nodes
/// alone for 120,000 nodes failed its copy-in.
fn selinux_holds(nr_inodes: u64) -> u64 {
    (nr_inodes - 1) * TMPFS_INODE_UNIT / (TMPFS_INODE_UNIT + 92)
}

/// The sized pod holds its snapshot's inodes on a host that labels every
/// inode, and leaves the job at least the room the fixture's pod left it
/// there; up to the node cap, and never over the inode maximum.
#[test]
fn inodes_hold_the_snapshot_under_selinux() {
    assert_eq!(selinux_holds(1000), 916);
    assert_eq!(selinux_holds(130_001), 119_283);
    let fixture = selinux_holds(FIXTURE_AGENT_POD.workspace_inodes);
    let max = row_policy(RowId::Drawn(1)).max_pod();
    for nodes in [1, 3_844, 10_303, 111_300, 120_000, DEFAULT_MAX_NODES as u64] {
        let limits = agent_pod_limits(
            Footprint {
                charge: 0,
                inodes: nodes + 1,
            },
            &max,
        )
        .unwrap_or_else(|e| panic!("{nodes}: {e:?}"));
        let held = selinux_holds(limits.workspace_inodes);
        assert!(held >= nodes + fixture, "{nodes}: {held}");
    }
    assert_eq!(inodes_with_xattrs(0), 0);
    assert_eq!(inodes_with_xattrs(1), 2);
    assert_eq!(inodes_with_xattrs(u64::MAX), u64::MAX);
    const { assert!(INODE_XATTR_ALLOWANCE >= 10 * 92) };
}

/// The snapshot's nodes, counted from the listing as the snapshot counts
/// them, and the cap they are judged by: `TooLarge` with no footprint.
#[test]
fn snapshot_nodes_and_the_cap() {
    use boneli_app::{RelativePath, TreeFiles, TreePath};

    let listed = TreeFiles {
        files: ["a/b/c.ts", "z.ts"]
            .map(|p| RelativePath::parse(p).expect("a path"))
            .to_vec(),
        others: vec![TreePath::parse(b"a/link").expect("a path")],
        links: vec![TreePath::parse(b"a/link").expect("a path")],
    };
    // 3 entries, `a` and `a/b`, and `.git`'s 7 files under 5 directories;
    // the pod's copy-in adds the binary layer's mount point.
    assert_eq!(snapshot_nodes(&listed), Some(3 + 2 + 12));
    assert_eq!(pod_nodes(&listed), Some(3 + 2 + 12 + 1));
    assert_eq!(snapshot_nodes(&TreeFiles::default()), Some(12));
    assert_eq!(nodes_over_cap(&listed), None);
    let cap = DEFAULT_MAX_NODES as u64;
    let top = |n: u64| TreeFiles {
        files: (0..n)
            .map(|k| RelativePath::parse(&format!("f{k:06}")).expect("a path"))
            .collect(),
        ..Default::default()
    };
    // Review run 2: a snapshot of exactly the cap passed the count, and the
    // copy-in refused it for the mount point.
    assert_eq!(snapshot_nodes(&top(cap - 12)), Some(cap));
    assert!(nodes_over_cap(&top(cap - 12)).is_some());
    assert_eq!(nodes_over_cap(&top(cap - 13)), None);
    let over = nodes_over_cap(&top(cap - 12));
    assert_eq!(
        over,
        Some(Oversized::Nodes {
            needed: cap + 1,
            max: cap
        })
    );
    let pod = AgentPod::TooLarge {
        why: over.expect("over"),
        footprint: None,
    };
    assert!(pod.limits().is_none());
    assert_eq!(
        pod.line(),
        format!("too large: no snapshot; nodes {} over {cap}", cap + 1)
    );
}

/// The count is the copy-in's own: `materialize` with the agent pod's
/// mount points as the adapter calls it admits a listing's workspace at
/// exactly [`copy_in_nodes`] and refuses it one below, with or without a
/// tree that already holds the mount point's name.
#[test]
fn pod_nodes_are_the_copy_ins() {
    use boneli_app::{RelativePath, TreeFiles};
    use boneli_workspace::{MaterializeError, Metadata, materialize};

    let scratch = Scratch::new("bench-copy-in");
    let mut n = 0;
    let mut target = || {
        n += 1;
        let dir = scratch.path(&format!("t{n}"));
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        dir
    };
    let plain = TreeFiles {
        files: ["a/b/c.ts", "d/e.ts", "z.ts"]
            .map(|p| RelativePath::parse(p).expect("a path"))
            .to_vec(),
        ..Default::default()
    };
    let workspace = listing_workspace(&plain).expect("a workspace");
    let nodes = copy_in_nodes(&workspace);
    assert_eq!(Some(nodes), pod_nodes(&plain));
    assert_eq!(nodes, snapshot_nodes(&plain).expect("nodes") + 1);
    let mounts = agent_mount_points();
    let cap = usize::try_from(nodes).expect("small");
    assert!(
        materialize(&workspace, &target(), &mounts, cap, Metadata::Carry).is_ok(),
        "at its count"
    );
    assert!(matches!(
        materialize(&workspace, &target(), &mounts, cap - 1, Metadata::Carry),
        Err(MaterializeError::TooManyNodes { .. })
    ));
}

/// The bounds from the listing hold the snapshot's own sizes from above
/// and stay within a few pages of them, on a repository with directories,
/// a symlink, an executable, an empty file and an incompressible blob; the
/// pod sized through them is the snapshot's, and without them no snapshot
/// is taken.
#[test]
fn listed_bounds_cover_the_snapshot() {
    use boneli_app::{Git, RepoUrl};
    use boneli_domain::CommitSha;
    use boneli_git_cli::{GitCli, GitCliConfig, Transports};

    use crate::support::host_git;

    let scratch = Scratch::new("bench-listed");
    let source = scratch.path("repo");
    fs::create_dir(&source).expect("mkdir repo");
    fixture_git(&source, &["init", "-q", "-b", "main", "."]);
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let noise: Vec<u8> = (0..300_000)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed.to_le_bytes()[0]
        })
        .collect();
    for (path, bytes) in [
        ("a/b/c.ts", vec![b'x'; 5000]),
        ("big.bin", noise),
        ("empty", Vec::new()),
        ("run.sh", b"#!/bin/sh\n".to_vec()),
        ("z/y/x/w.txt", b"w\n".to_vec()),
    ] {
        let at = source.join(path);
        fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir -p");
        fs::write(&at, bytes).expect("a file");
    }
    fs::set_permissions(source.join("run.sh"), fs::Permissions::from_mode(0o755)).expect("chmod");
    symlink("b/c.ts", source.join("a/link")).expect("a symlink");
    fixture_git(&source, &["add", "-A"]);
    fixture_git(&source, &["commit", "-q", "--no-verify", "-m", "base"]);
    let sha = fixture_git(&source, &["rev-parse", "HEAD"]);
    let commit = CommitSha::parse(sha.trim()).expect("sha");
    let git = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::HttpsAndFile,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .expect("open git");
    let checkout = git
        .fetch_base(
            &RepoUrl::new(format!("file://{}", source.display())),
            &commit,
        )
        .expect("fetch");
    let store = store_of(&host_git(), git.root(), commit.as_str()).expect("the store");
    let page = 4096;
    let listed = listed_bounds(&host_git(), &store, commit.as_str(), page).expect("bounds");
    let snapshot = git.snapshot(&checkout).expect("snapshot");
    let footprint = Footprint::of_snapshot(&snapshot, page).expect("a footprint");
    let encoded = snapshot.len() as u64;
    assert!(listed.encoded >= encoded, "{listed:?} {encoded}");
    assert!(
        listed.charge >= footprint.charge,
        "{listed:?} {footprint:?}"
    );
    assert!(listed.encoded - encoded <= 4096, "{listed:?} {encoded}");
    assert!(
        listed.charge - footprint.charge <= 3 * page,
        "{listed:?} {footprint:?}"
    );
    let files = git.files(&checkout).expect("files");
    let max = row_policy(RowId::Drawn(1)).max_pod();
    assert_eq!(
        AgentPod::of_checkout(&git, &checkout, &files, Some(listed), &max, page),
        AgentPod::of_footprint(footprint, &max)
    );
    assert_eq!(
        AgentPod::of_checkout(&git, &checkout, &files, None, &max, page),
        AgentPod::Unknown
    );
    let over = Listed {
        encoded: SNAPSHOT_MAX + 1,
        ..listed
    };
    assert_eq!(
        AgentPod::of_checkout(&git, &checkout, &files, Some(over), &max, page),
        AgentPod::TooLarge {
            why: Oversized::Snapshot {
                needed: SNAPSHOT_MAX + 1,
                max: SNAPSHOT_MAX
            },
            footprint: None
        }
    );
    assert_eq!(
        store_of(&host_git(), &scratch.path("nowhere"), commit.as_str()),
        None
    );
}

/// A commit whose listed blobs alone pass the ceiling is judged without a
/// pack: `git pack-objects` never runs for it (review run 3), and runs
/// for one under the ceiling, through a `git` that logs its subcommands.
#[test]
fn listed_bounds_stop_before_the_pack() {
    use boneli_app::{Git, RepoUrl};
    use boneli_domain::CommitSha;
    use boneli_git_cli::{GitCli, GitCliConfig, Transports};

    use crate::support::host_git;

    let scratch = Scratch::new("bench-no-pack");
    let source = scratch.path("repo");
    fs::create_dir(&source).expect("mkdir repo");
    fixture_git(&source, &["init", "-q", "-b", "main", "."]);
    fs::write(source.join("a.txt"), vec![b'a'; 20_000]).expect("a file");
    fs::write(source.join("b.txt"), b"b\n").expect("a file");
    fixture_git(&source, &["add", "-A"]);
    fixture_git(&source, &["commit", "-q", "--no-verify", "-m", "base"]);
    let sha = fixture_git(&source, &["rev-parse", "HEAD"]);
    let commit = CommitSha::parse(sha.trim()).expect("sha");
    let git = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::HttpsAndFile,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .expect("open git");
    git.fetch_base(
        &RepoUrl::new(format!("file://{}", source.display())),
        &commit,
    )
    .expect("fetch");
    let store = store_of(&host_git(), git.root(), commit.as_str()).expect("the store");
    let log = scratch.path("git.log");
    let logging = scratch.path("logging-git");
    fs::write(
        &logging,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            host_git().display()
        ),
    )
    .expect("the logging git");
    fs::set_permissions(&logging, fs::Permissions::from_mode(0o755)).expect("chmod");
    let page = 4096;
    // The listing's sums: two files of 5 and 1 pages.
    let over = listed_bounds_under(&logging, &store, commit.as_str(), page, 5 * page)
        .expect("the listing");
    assert_eq!(over.charge, 6 * page);
    assert!(over.needed() > 5 * page, "{over:?}");
    let calls = fs::read_to_string(&log).expect("the log");
    assert!(calls.contains("ls-tree"), "{calls}");
    assert!(!calls.contains("pack-objects"), "{calls}");
    fs::remove_file(&log).expect("rm the log");
    let under = listed_bounds_under(&logging, &store, commit.as_str(), page, SNAPSHOT_MAX)
        .expect("the bounds");
    assert!(under.charge > over.charge, "{under:?} {over:?}");
    let calls = fs::read_to_string(&log).expect("the log");
    assert!(calls.contains("pack-objects"), "{calls}");
}

/// A host that charges a tmpfs file of one byte more than a base page is
/// the host's: the probe's judgement, at the reviewer's measurement of a
/// `huge=always` tmpfs (6,656 KiB for ten files), and the class it gives
/// before anything else.
#[test]
fn huge_pages_are_the_hosts() {
    assert!(charges_base_pages(PROBE_FILES * 4096, 4096));
    assert!(!charges_base_pages(PROBE_FILES * 4096 + 1, 4096));
    assert!(!charges_base_pages(6_656 * 1024, 4096));
    assert!(charges_base_pages(PROBE_FILES * 65_536, 65_536));
    let pod = AgentPod::HugePages { used: 6_656 * 1024 };
    assert!(pod.limits().is_none());
    assert!(pod.line().starts_with("host: "));
    assert_eq!(
        classify(&RowFacts {
            huge_pages: true,
            fetched: false,
            ..facts(None)
        }),
        Class::Void(VoidKind::Host)
    );
    let ok = ready(true, 3);
    assert_eq!(
        classify(&RowFacts {
            huge_pages: true,
            too_large: true,
            ..facts(Some(Ok(&ok)))
        }),
        Class::Void(VoidKind::Host)
    );
}

/// tmpfs's charge: whole pages per non-empty file, none for an empty one
/// or a directory, one page per symlink, at the page size given.
#[test]
fn footprint_rounds_to_pages() {
    let entries = [
        (Kind::File, 0),
        (Kind::File, 1),
        (Kind::Executable, 4096),
        (Kind::File, 4097),
        (Kind::Symlink, 9),
    ];
    let f = Footprint::of_entries(entries, 7, 4096);
    assert_eq!(f.charge, (1 + 1 + 2 + 1) * 4096);
    assert_eq!(f.inodes, 8);
    let f = Footprint::of_entries(entries, 7, 65_536);
    assert_eq!(f.charge, 4 * 65_536);
    let f = Footprint::of_entries([(Kind::File, u64::MAX), (Kind::File, 1)], 2, 4096);
    assert_eq!(f.charge, u64::MAX);
    assert_eq!(Footprint::of_entries([], u64::MAX, 4096).inodes, u64::MAX);
}

/// A snapshot's footprint counts the directories its paths imply, the
/// root and the generated `.git`'s files like any other.
#[test]
fn footprint_of_a_snapshot() {
    use boneli_app::TreePath;
    use boneli_workspace::Workspace;

    let entries = [
        (".git/HEAD", Kind::File, b"ref: refs/heads/main\n".to_vec()),
        ("a/b/c.ts", Kind::File, vec![b'x'; 5000]),
        ("a/link", Kind::Symlink, b"b/c.ts".to_vec()),
        ("empty", Kind::File, Vec::new()),
    ]
    .map(|(p, k, d)| (TreePath::parse(p.as_bytes()).expect("a path"), k, d));
    let workspace = Workspace::<crate::support::TreeRule>::from_sorted(entries, DEFAULT_MAX_NODES)
        .expect("the entries");
    let f = Footprint::of_snapshot(&workspace.encode(), 4096).expect("a snapshot");
    // `.git`, `a` and `a/b` are implied: 4 entries, 3 directories, root.
    assert_eq!(f.inodes, 4 + 3 + 1);
    assert_eq!(f.charge, (1 + 2 + 1) * 4096);
    assert_eq!(Footprint::of_snapshot(b"not a workspace", 4096), None);
}

/// A too-large row: its class after an unfetched commit and a public
/// row's host void, before anything a build could say; one spelling.
#[test]
fn too_large_class() {
    let ok = ready(true, 3);
    assert_eq!(
        classify(&RowFacts {
            too_large: true,
            ..facts(None)
        }),
        Class::TooLarge
    );
    // No build ran on a too-large row; a build's outcome never outranks it.
    assert_eq!(
        classify(&RowFacts {
            too_large: true,
            ..facts(Some(Ok(&ok)))
        }),
        Class::TooLarge
    );
    assert_eq!(
        classify(&RowFacts {
            too_large: true,
            fetched: false,
            ..facts(None)
        }),
        Class::Void(VoidKind::Fetch)
    );
    assert_eq!(
        classify(&RowFacts {
            too_large: true,
            hand: Some((false, false)),
            ..facts(None)
        }),
        Class::Void(VoidKind::Host)
    );
    assert_eq!(Class::TooLarge.token(), "too-large");
    assert_eq!(Class::parse("too-large"), Some(Class::TooLarge));
    assert_eq!(Class::parse("too-large.bytes"), None);
    assert!(!Class::TooLarge.is_void());
}
