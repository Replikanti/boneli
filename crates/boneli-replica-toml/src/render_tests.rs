//! The canonical writer and the adoption (#14, ADR-072 D5): every shipped
//! configuration and every edge value round-trips, and the adoption
//! replaces exactly its two fields or refuses.

use std::path::Path;

use boneli_app::{
    Adoption, CatalogueImage, CodeCheck, ImageOrigin, Limits, MAX_ADOPTED_CONFIG_BYTES, PodLimits,
    ReplicaConfig, ReplicaError,
};

use crate::config::{
    Config, LoadPolicy, MAX_CONFIG_BYTES, Repository, RepositoryProblem, ServerAuth, ServiceRun,
    load,
};
use crate::render::{adopt, render, suite_infos};
use crate::template::Piece;

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn read(rel: &str) -> String {
    let path = root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn operator(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Operator,
    }
}

fn agent(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Agent,
    }
}

/// `load(render(c)) == c`, and the canonical form is a fixed point.
fn round_trips(config: &Config, policy: &LoadPolicy, what: &str) -> String {
    let text = render(config);
    let again = load(
        &ReplicaConfig {
            bytes: text.as_bytes().to_vec(),
            origin: config.origin,
        },
        policy,
    )
    .unwrap_or_else(|e| panic!("{what}: the canonical form does not load: {e}\n{text}"));
    assert_eq!(&again, config, "{what}: {text}");
    assert_eq!(render(&again), text, "{what}: not a fixed point");
    assert!(
        !text.lines().any(|l| l.trim_start().starts_with('#')),
        "{what}: a comment"
    );
    text
}

/// Every file under `replicas/` and the node fixture: Cal.diy's
/// exclusions and their excluded files (ADR-065 D7), and Documenso's artifact with both architectures' pins and
/// its redirect host (ADR-070) included.
#[test]
fn render_round_trips_every_shipped_replica() {
    let dir = root().join("replicas");
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("an entry").file_name())
        .map(|name| name.into_string().expect("a UTF-8 name"))
        .filter(|name| name.ends_with(".toml"))
        .map(|name| format!("replicas/{name}"))
        .collect();
    files.sort();
    files.push(String::from(
        "crates/boneli-acceptance/fixtures/replica-node/replica.toml",
    ));
    let mut artifacts = 0;
    let mut exclusions = 0;
    let mut excluded_files = 0;
    for rel in &files {
        let config =
            load(&operator(&read(rel)), &LoadPolicy::default()).unwrap_or_else(|e| panic!("{e}"));
        artifacts += config.prepare.artifacts.len();
        exclusions += config
            .tests
            .suites
            .iter()
            .filter(|s| s.exclude.iter().any(|e| !e.is_empty()))
            .count();
        excluded_files += config
            .tests
            .suites
            .iter()
            .flat_map(|s| &s.excluded_files)
            .map(Vec::len)
            .sum::<usize>();
        let text = round_trips(&config, &LoadPolicy::default(), rel);
        assert!(text.len() <= MAX_CONFIG_BYTES, "{rel}");
        println!(
            "{rel}: {} bytes as written, {} in canonical form",
            read(rel).len(),
            text.len()
        );
        // Every runner path is kept, in order (ADR-065, D2).
        assert!(text.contains("runner_paths = ["), "{rel}");
    }
    assert!(files.len() >= 3, "{files:?}");
    assert!(artifacts >= 1, "a shipped artifact is covered");
    assert!(exclusions >= 1, "a shipped exclusion is covered");
    assert!(excluded_files >= 1, "a shipped excluded file is covered");
}

/// A configuration that exercises what the shipped ones do not: inline
/// tables for `limits`, `prepare.seal` and the suite, a service without
/// `environment`, no repository, data or setup, `egress = []`, an
/// artifact on one architecture with redirect hosts, exclusions,
/// `seal.paths` without `discover`, and the edge strings below.
fn edge_text(value: &str, args: &str) -> String {
    format!(
        r#"format = 1
name = "edge"
limits = {{ prepare = {{ memory_bytes = 1073741824, processes = 64, cpu_millis = 1000, workspace_bytes = 67108864, workspace_inodes = 10000, tmp_bytes = 67108864, shm_bytes = 67108864 }}, run = {{ memory_bytes = 1073741824, processes = 64, cpu_millis = 1000, workspace_bytes = 67108864, workspace_inodes = 10000, tmp_bytes = 67108864, shm_bytes = 67108864 }} }}

[[container]]
name = "app"
image = "library/node"
digest = "sha256:{one}"

[[service]]
name = "cache"
container = "app"
start = ["/bin/sleep", "1000"]
health = ["/bin/true"]
health_ms = 1000

[prepare]
egress = []
egress_port = 61000
seal = {{ paths = ["node_modules", "vendor/x"] }}

[[prepare.artifact]]
name = "blob"
destination = "/tmp/a/blob.gz"
arm64 = {{ url = "https://assets.example/a/b.gz", sha256 = "{hex}", bytes = 1000 }}
redirect_hosts = ["cdn.example"]

[[prepare.step]]
container = "app"
run = ["/bin/true"]
wall_ms = 1000
output_bytes = 1000
environment = {{ V = "{value}" }}

[tests]
junit = "/tmp/junit.xml"
report_bytes = 1000
failure_exit = 1
runner_paths = ["a.config.ts"]
suite = [{{ name = "unit", suffixes = [".test.ts", ".spec.ts"], baseline = ["/bin/run", "--report={{junit}}"{args}], exclude_amd64 = ["--exclude", "{{{{x}}}}"], excluded_files_amd64 = ["x.test.ts"], single = ["/bin/run", "{{test_file}}", "{{test_name_pattern}}", "--report={{junit}}"], environment = {{}}, wall_ms = 1000, output_bytes = 1000, min_passed = 1 }}]
"#,
        one = "1".repeat(64),
        hex = "ab".repeat(32),
    )
}

/// Every control character as a TOML escape, then the characters the
/// writer keeps as they are.
fn hostile_escaped() -> (String, String) {
    let mut toml = String::from(r#"q\"b\\"#);
    let mut text = String::from("q\"b\\");
    for c in (1u32..=0x1f).chain([0x7f, 0x85, 0x9f]) {
        toml.push_str(&format!("\\u{c:04X}"));
        text.push(char::from_u32(c).expect("a char"));
    }
    toml.push_str("\t é 🦀 \u{FEFF} \u{200B}");
    text.push_str("\t é 🦀 \u{FEFF} \u{200B}");
    (toml, text)
}

#[test]
fn render_round_trips_edge_values() {
    let (escaped, expected) = hostile_escaped();
    let args = r#", "{{", "}}", "{{junit}}", "a{{b}}c", "{junit}-{{x}}""#;
    let config = load(
        &operator(&edge_text(&escaped, args)),
        &LoadPolicy::default(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    // The input means what the test says it means.
    assert_eq!(
        config.prepare.steps[0].environment.0[0]
            .1
            .literal()
            .as_deref(),
        Some(expected.as_str())
    );
    let suite = &config.tests.suites[0];
    let literal: Vec<Option<String>> = suite.baseline.args.iter().map(|t| t.literal()).collect();
    assert_eq!(
        literal[1..5],
        [
            Some(String::from("{")),
            Some(String::from("}")),
            Some(String::from("{junit}")),
            Some(String::from("a{b}c")),
        ]
    );
    assert!(matches!(
        suite.baseline.args[5].pieces(),
        [Piece::Slot(_), Piece::Text(t)] if t == "-{x}"
    ));
    assert_eq!(suite.exclude[0][1].literal().as_deref(), Some("{x}"));
    assert!(config.prepare.egress.is_empty());
    assert!(matches!(
        &config.services[0].run,
        ServiceRun::Command { environment, .. } if environment.0.is_empty()
    ));
    let text = round_trips(&config, &LoadPolicy::default(), "edge");
    // Controls are escaped, the rest kept.
    assert!(!text.chars().any(|c| c.is_control() && c != '\n'), "{text}");
    for kept in ["é", "🦀", "\u{FEFF}", "\u{200B}"] {
        assert!(text.contains(kept), "{kept:?}");
    }
    assert!(text.contains(r#"environment = {}"#));
    assert!(text.contains("egress = []"));
}

/// A declared server round-trips with `trust` and `scram-sha-256`, with
/// and without `max_wal_size`, next to a free-form service, written inline
/// after `container` and with `auth` only when it is not `trust` (ADR-097,
/// D1).
#[test]
fn render_round_trips_declared_server() {
    let fixture = read("crates/boneli-acceptance/fixtures/replica-node/replica.toml");
    let declared =
        "postgresql = { bin = \"/usr/lib/postgresql/17/bin\", max_wal_size = \"128MB\" }";
    assert!(fixture.contains(declared), "the fixture's declared server");
    let free = "\n[[service]]\nname = \"cache\"\ncontainer = \"app\"\nstart = [\"/bin/sleep\", \"1000\"]\n\
                health = [\"/bin/true\"]\nhealth_ms = 1000\n\n[prepare]\n";
    for (server, password, auth, size) in [
        (declared, "", ServerAuth::Trust, Some("128MB")),
        (
            "postgresql = { bin = \"/opt/pg/bin\" }",
            "",
            ServerAuth::Trust,
            None,
        ),
        (
            "postgresql = { bin = \"/usr/lib/postgresql/17/bin\", auth = \"scram-sha-256\", max_wal_size = \"1GB\" }",
            ", PGPASSWORD = \"pw\"",
            ServerAuth::ScramSha256,
            Some("1GB"),
        ),
        (
            "postgresql = { bin = \"/usr/lib/postgresql/17/bin\", auth = \"trust\" }",
            "",
            ServerAuth::Trust,
            None,
        ),
    ] {
        let text = fixture
            .replacen(declared, server, 1)
            .replacen(
                "PGUSER = \"postgres\" }",
                &format!("PGUSER = \"postgres\"{password} }}"),
                1,
            )
            .replacen("\n[prepare]\n", free, 1);
        let config = load(&operator(&text), &LoadPolicy::default())
            .unwrap_or_else(|e| panic!("{server}: {e}"));
        let ServiceRun::Postgresql(got) = &config.services[0].run else {
            panic!("{server}: not declared");
        };
        assert_eq!(got.auth, auth, "{server}");
        assert_eq!(got.max_wal_size.as_deref(), size, "{server}");
        assert!(matches!(config.services[1].run, ServiceRun::Command { .. }));
        let rendered = round_trips(&config, &LoadPolicy::default(), server);
        let line = rendered
            .lines()
            .find(|l| l.starts_with("postgresql = "))
            .expect("the declared server's line");
        assert_eq!(
            line.contains("auth"),
            auth == ServerAuth::ScramSha256,
            "{line}"
        );
        let at = |key: &str| rendered.find(key).expect(key);
        assert!(at("container = \"db\"") < at("postgresql = "), "{rendered}");
        assert!(at("postgresql = ") < at("health_ms = 120000"), "{rendered}");
    }
}

/// The canonical form keeps the declared part, in its order and with
/// every character its paths hold, and writes no key for a suite without
/// one (ADR-125, D1). `suites` gives the same files.
#[test]
fn baseline_files_round_trip() {
    let policy = LoadPolicy::default();
    let whole = super::tests::agent_valid();
    let config = load(&operator(&whole), &policy).unwrap_or_else(|e| panic!("{e}"));
    let text = round_trips(&config, &policy, "without a part");
    assert!(!text.contains("baseline_files"), "{text}");
    assert!(suite_infos(&config)[0].baseline_files.is_empty());

    let files = [
        "src/\"q\".test.ts",
        "src/a.test.ts",
        "src/{junit}.test.ts",
        "src/{{x}}.test.ts",
        "src/\u{e9}.test.ts",
        "src/\u{200b}.test.ts",
    ];
    let list: Vec<String> = files.iter().map(|f| f.replace('"', "\\\"")).collect();
    let key = format!(
        "baseline_files = [\"{}\"]\nwall_ms = 2400000\n",
        list.join("\", \"")
    );
    let part = whole.replacen("wall_ms = 2400000\n", &key, 1);
    assert_ne!(part, whole);
    let config = load(&operator(&part), &policy).unwrap_or_else(|e| panic!("{e}"));
    let text = round_trips(&config, &policy, "with a part");
    assert_eq!(text.matches("\nbaseline_files = [").count(), 1, "{text}");
    let given: Vec<String> = suite_infos(&config)[0]
        .baseline_files
        .iter()
        .map(|p| String::from(p.as_str()))
        .collect();
    assert_eq!(given, files);
}

/// The node fixture as an agent's configuration under the acceptance
/// policy: the canonical form keeps the origin and loads under the agent
/// rules again.
#[test]
fn render_round_trips_an_agent_configuration() {
    let policy = acceptance_policy();
    let fixture = read("crates/boneli-acceptance/fixtures/replica-node/replica.toml");
    let config = load(&agent(&fixture), &policy).unwrap_or_else(|e| panic!("{e}"));
    round_trips(&config, &policy, "fixture as an agent's");
}

/// The acceptance policy of #14's plan: the fixture's and Cal.diy's two
/// images, the union of the hand configurations' egress and Cal.diy's
/// largest limits.
fn acceptance_policy() -> LoadPolicy {
    LoadPolicy::new(
        &[
            "registry.yarnpkg.com:443",
            "binaries.prisma.sh:443",
            "registry.npmjs.org:443",
        ],
        &[
            CatalogueImage {
                image: String::from("library/node"),
                digest: String::from(
                    "sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb",
                ),
            },
            CatalogueImage {
                image: String::from("library/postgres"),
                digest: String::from(
                    "sha256:0d938e975177bef9f1f61f3f9dbcf2e0aa0a139568f66d3415ed8892eb97f6ac",
                ),
            },
        ],
        PodLimits {
            memory_bytes: 12 << 30,
            processes: 1024,
            cpu_millis: 4000,
            workspace_bytes: 6 << 30,
            workspace_inodes: 1_000_000,
            tmp_bytes: 5 << 30,
            shm_bytes: 64 << 20,
        },
        Limits {
            wall_ms: 2_400_000,
            output_bytes: 33_554_432,
        },
    )
    .expect("a policy")
}

fn minimums(pairs: &[(&str, u64)]) -> Vec<(String, u64)> {
    pairs.iter().map(|(n, m)| (String::from(*n), *m)).collect()
}

fn adoption(pairs: &[(&str, u64)], egress: &[&str]) -> Adoption {
    Adoption {
        minimums: minimums(pairs),
        egress: egress.iter().map(|e| String::from(*e)).collect(),
        checks: Vec::new(),
    }
}

/// Cal.diy's suites get their minimums in the order the adoption names
/// them, and one of its two hosts stays; nothing else changes.
#[test]
fn adopt_sets_minimums_and_egress() {
    let input = operator(&read("replicas/cal-diy.toml"));
    let policy = LoadPolicy::default();
    let before = load(&input, &policy).expect("Cal.diy");
    let got = adopt(
        &input,
        &Adoption {
            checks: vec![CodeCheck::Typecheck, CodeCheck::Lint],
            ..adoption(
                &[("unit", 4104), ("timezone", 61), ("integration", 112)],
                &["binaries.prisma.sh:443"],
            )
        },
        &policy,
    )
    .expect("adopted");
    assert_eq!(got.origin, ImageOrigin::Operator);
    let after = load(&got, &policy).expect("the adopted form loads");
    let mut expected = before.clone();
    expected.tests.suites[0].min_passed = 61;
    expected.tests.suites[1].min_passed = 112;
    expected.tests.suites[2].min_passed = 4104;
    expected.prepare.egress = vec![String::from("binaries.prisma.sh:443")];
    assert_eq!(after, expected);
    assert_eq!(suite_infos(&after).len(), 3);
    // No host kept: the prepare takes no broker.
    let none = adopt(
        &input,
        &adoption(
            &[("unit", 1), ("timezone", 1), ("integration", 100_000)],
            &[],
        ),
        &policy,
    )
    .expect("adopted");
    let none = load(&none, &policy).expect("loads");
    assert!(none.prepare.egress.is_empty());
    // No check kept: both tables are gone (ADR-080, D6).
    assert_eq!(none.checks.declared().count(), 0);
}

/// An agent's configuration stays an agent's and passes the agent rules
/// again (clause `adopt-keeps-the-rest`).
#[test]
fn adopt_keeps_the_agent_origin() {
    let policy = acceptance_policy();
    let input = agent(&read(
        "crates/boneli-acceptance/fixtures/replica-node/replica.toml",
    ));
    let got = adopt(
        &input,
        &adoption(&[("node", 4)], &["registry.npmjs.org:443"]),
        &policy,
    )
    .expect("adopted");
    assert_eq!(got.origin, ImageOrigin::Agent);
    assert_eq!(
        load(&got, &policy).expect("loads").tests.suites[0].min_passed,
        4
    );
    // Without the policy the same bytes are refused as an agent's.
    assert!(matches!(
        load(&got, &LoadPolicy::default()),
        Err(ReplicaError::Config { .. })
    ));
}

fn adopt_refused(pairs: &[(&str, u64)], egress: &[&str], why: &str) {
    let input = operator(&read("replicas/cal-diy.toml"));
    let got = adopt(&input, &adoption(pairs, egress), &LoadPolicy::default());
    assert!(
        matches!(&got, Err(ReplicaError::Config { detail }) if detail.contains(why)),
        "{why}: {got:?}"
    );
}

/// Minimums for 2 of 3 suites, none, an unknown suite or one named twice.
#[test]
fn adopt_refuses_partial_minimums() {
    adopt_refused(
        &[("unit", 4104), ("timezone", 61)],
        &[],
        "\"integration\" has no minimum",
    );
    adopt_refused(&[], &[], "has no minimum");
    adopt_refused(
        &[
            ("unit", 4104),
            ("timezone", 61),
            ("integration", 112),
            ("e2e", 1),
        ],
        &[],
        "no suite is named",
    );
    adopt_refused(
        &[
            ("unit", 4104),
            ("timezone", 61),
            ("integration", 112),
            ("unit", 1),
        ],
        &[],
        "already",
    );
}

/// A minimum of 0 or 100,001, and an egress host the configuration does
/// not declare (the policy's third host, or another case).
#[test]
fn adopt_refuses_bounds() {
    let all = |unit| [("unit", unit), ("timezone", 61), ("integration", 112)];
    adopt_refused(&all(0), &[], "0 is outside 1 to 100000");
    adopt_refused(&all(100_001), &[], "100001 is outside 1 to 100000");
    adopt_refused(
        &all(1),
        &["registry.npmjs.org:443"],
        "not an entry the configuration declares",
    );
    adopt_refused(
        &all(1),
        &["Binaries.prisma.sh:443"],
        "not an entry the configuration declares",
    );
}

/// A configuration `check` refuses is `Config`, before any adoption.
#[test]
fn adopt_of_a_refused_configuration_is_config() {
    let got = adopt(
        &operator("format = 2\n"),
        &adoption(&[], &[]),
        &LoadPolicy::default(),
    );
    assert!(matches!(got, Err(ReplicaError::Config { .. })), "{got:?}");
}

/// An input of exactly 262,144 bytes whose runner paths are written
/// without blanks: the canonical form adds one blank per entry and is
/// longer than the bound, so the adoption is `Config`.
#[test]
fn adopt_refuses_oversized_render() {
    let fixture = read("crates/boneli-acceptance/fixtures/replica-node/replica.toml");
    let marker = "runner_paths = []";
    assert!(fixture.contains(marker));
    let fill = |entries: &str| fixture.replacen(marker, &format!("runner_paths = [{entries}]"), 1);
    // The input without entries, then entries while two bytes of room
    // stay for the comment below.
    let base = fill("").len();
    let mut entries = String::new();
    let mut n = 0u32;
    loop {
        let next = format!("{}\"p{n}\"", if n == 0 { "" } else { "," });
        if base + entries.len() + next.len() + 2 > MAX_ADOPTED_CONFIG_BYTES {
            break;
        }
        entries.push_str(&next);
        n += 1;
    }
    let mut text = fill(&entries);
    // A comment pads the input to the bound exactly; the writer drops it.
    let pad = MAX_ADOPTED_CONFIG_BYTES - text.len();
    assert!(pad >= 2);
    text.push('#');
    text.push_str(&"x".repeat(pad - 2));
    text.push('\n');
    assert_eq!(text.len(), MAX_ADOPTED_CONFIG_BYTES);
    let input = operator(&text);
    let loaded = load(&input, &LoadPolicy::default()).expect("the input loads");
    assert!(render(&loaded).len() > MAX_ADOPTED_CONFIG_BYTES);
    let got = adopt(
        &input,
        &adoption(&[("node", 5)], &["registry.npmjs.org:443"]),
        &LoadPolicy::default(),
    );
    assert!(
        matches!(&got, Err(ReplicaError::Config { detail }) if detail.contains("canonical form")),
        "{got:?}"
    );
}

/// The node fixture with runner paths `p0`, `p1`, ... whose canonical
/// form is exactly `size` bytes: the last path is lengthened by the bytes
/// still missing. Returned as that canonical text.
fn canonical_of_size(size: usize) -> String {
    let fixture = read("crates/boneli-acceptance/fixtures/replica-node/replica.toml");
    let marker = "runner_paths = []";
    assert!(fixture.contains(marker));
    let canonical = |paths: &[String]| {
        let list: Vec<String> = paths.iter().map(|p| format!("\"{p}\"")).collect();
        let text = fixture.replacen(marker, &format!("runner_paths = [{}]", list.join(",")), 1);
        let config = load(&operator(&text), &LoadPolicy::default()).expect("loads");
        render(&config)
    };
    let one = canonical(&[String::from("p0")]).len();
    // Each further entry costs its quoted name and `, ` in canonical form.
    let mut paths = vec![String::from("p0")];
    let mut length = one;
    loop {
        let next = format!("p{}", paths.len());
        if length + next.len() + 4 > size {
            break;
        }
        length += next.len() + 4;
        paths.push(next);
    }
    let last = paths.last_mut().expect("one path");
    last.push_str(&"x".repeat(size - length));
    let text = canonical(&paths);
    assert_eq!(text.len(), size);
    text
}

/// The bound is inclusive (ADR-072, D5): a configuration whose canonical
/// form is exactly 262,144 bytes is adopted, and the same one whose new
/// minimum has one digit more, 262,145 bytes, is `Config`.
#[test]
fn adopt_size_bound_is_inclusive() {
    let text = canonical_of_size(MAX_ADOPTED_CONFIG_BYTES);
    assert!(text.contains("min_passed = 5\n"));
    let input = operator(&text);
    let at = adopt(
        &input,
        &adoption(&[("node", 5)], &["registry.npmjs.org:443"]),
        &LoadPolicy::default(),
    )
    .expect("exactly at the bound");
    assert_eq!(at.bytes.len(), MAX_ADOPTED_CONFIG_BYTES);
    assert_eq!(at.bytes, text.as_bytes());
    let over = adopt(
        &input,
        &adoption(&[("node", 10)], &["registry.npmjs.org:443"]),
        &LoadPolicy::default(),
    );
    assert!(
        matches!(&over, Err(ReplicaError::Config { detail })
            if detail.contains("262145 bytes in canonical form")),
        "{over:?}"
    );
}

/// The reload guard (ADR-072, D5): a writer whose output loads to another
/// configuration, or does not load, makes the adoption `Failed`, never
/// `Ok`. The fault is injected through the test-only seam
/// `render::WRITER_FAULT` into the text `adopt` reloads.
#[test]
fn adopt_fails_closed_on_a_writer_fault() {
    let input = operator(&read(
        "crates/boneli-acceptance/fixtures/replica-node/replica.toml",
    ));
    let values = adoption(&[("node", 5)], &["registry.npmjs.org:443"]);
    let faults: [(crate::render::WriterFault, &str); 3] = [
        // Another field changed: the name.
        (
            |text| text.replacen("name = \"", "name = \"x", 1),
            "loads to another configuration",
        ),
        // The adopted value lost: the old minimum written back.
        (
            |text| text.replacen("min_passed = 5", "min_passed = 4", 1),
            "loads to another configuration",
        ),
        // Not TOML at all.
        (|text| text + "\n= broken\n", "does not load"),
    ];
    for (fault, why) in faults {
        crate::render::WRITER_FAULT.with(|f| f.set(Some(fault)));
        let got = adopt(&input, &values, &LoadPolicy::default());
        crate::render::WRITER_FAULT.with(|f| f.set(None));
        assert!(
            matches!(&got, Err(ReplicaError::Failed { detail, .. }) if detail.contains(why)),
            "{why}: {got:?}"
        );
    }
    assert!(adopt(&input, &values, &LoadPolicy::default()).is_ok());
}

const BUILT_URL: &str = "https://example.org/acme/app";
const BUILT_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// The node fixture as an agent's, with `repository` as its
/// `[repository]` table (none for `None`).
fn fixture_naming(repository: Option<(&str, &str)>) -> ReplicaConfig {
    let text = read("crates/boneli-acceptance/fixtures/replica-node/replica.toml");
    match repository {
        None => agent(&text),
        Some((url, commit)) => agent(&format!(
            "{text}\n[repository]\nurl = \"{url}\"\ncommit = \"{commit}\"\n"
        )),
    }
}

/// A build's policy (ADR-112, D4; review run 1 of #421): the adopted
/// configuration names the repository and commit the build ran on, a
/// configuration that names another is refused (an agent's at load, any
/// at adoption), and the refusal names neither value.
#[test]
fn adopt_writes_the_builds_repository() {
    let policy = acceptance_policy()
        .for_repository(BUILT_URL, BUILT_COMMIT)
        .expect("a pair the format holds");
    let built = Some(Repository {
        url: String::from(BUILT_URL),
        commit: String::from(BUILT_COMMIT),
    });
    let keep = adoption(&[("node", 4)], &["registry.npmjs.org:443"]);
    for named in [None, Some((BUILT_URL, BUILT_COMMIT))] {
        let got = adopt(&fixture_naming(named), &keep, &policy).expect("adopted");
        assert_eq!(got.origin, ImageOrigin::Agent);
        assert_eq!(load(&got, &policy).expect("loads").repository, built);
    }
    let other_commit = "f".repeat(40);
    let refused = [
        ("https://example.org/acme/other", BUILT_COMMIT),
        (BUILT_URL, other_commit.as_str()),
        ("https://example.org/acme/app/", BUILT_COMMIT),
    ];
    for (url, commit) in refused {
        let input = fixture_naming(Some((url, commit)));
        for got in [
            load(&input, &policy).map(|_| ()),
            adopt(&input, &keep, &policy).map(|_| ()),
        ] {
            let Err(ReplicaError::Config { detail }) = got else {
                panic!("{url} {commit}: {got:?}");
            };
            assert!(detail.starts_with("repository: "), "{detail}");
            assert!(!detail.contains("example.org"), "{detail}");
            assert!(
                !detail.contains("ffff") && !detail.contains("0123"),
                "{detail}"
            );
        }
        // Without the build's repository the policy takes any.
        assert!(load(&input, &acceptance_policy()).is_ok(), "{url} {commit}");
    }
    // An operator's configuration is not held to it at load, but its
    // adoption is (`--replica` is checked before, by the command).
    let cal = operator(&read("replicas/cal-diy.toml"));
    let built_here = LoadPolicy::default()
        .for_repository(BUILT_URL, BUILT_COMMIT)
        .expect("a pair the format holds");
    assert!(load(&cal, &built_here).is_ok());
    let cal_keep = adoption(
        &[("unit", 1), ("timezone", 1), ("integration", 1)],
        &["binaries.prisma.sh:443"],
    );
    assert!(matches!(
        adopt(&cal, &cal_keep, &built_here),
        Err(ReplicaError::Config { detail }) if detail.starts_with("repository: ")
    ));
    let cal_policy = LoadPolicy::default()
        .for_repository(
            "https://github.com/calcom/cal.diy",
            "ae027bb70e694e2d2c44569f398d6cbcee0389b1",
        )
        .expect("Cal.diy's pair");
    let got = adopt(&cal, &cal_keep, &cal_policy).expect("the same repository");
    assert_eq!(
        load(&got, &cal_policy).expect("loads").repository,
        load(&cal, &cal_policy).expect("loads").repository
    );
}

/// A pair a `[repository]` cannot hold is no build's (review run 2 of
/// #421): a commit of 64 digits, a URL with a byte outside visible ASCII
/// and one over 2,048 bytes are refused, naming the half and no value, so
/// an adoption never gives a configuration without the build's pair.
#[test]
fn a_pair_the_format_cannot_hold_is_refused() {
    let long_url = format!("https://example.org/{}", "a".repeat(2_048));
    let exact_url = format!("https://example.org/{}", "a".repeat(2_048 - 20));
    assert_eq!(exact_url.len(), 2_048);
    let sixty_four = "a".repeat(64);
    for (url, commit, want) in [
        (BUILT_URL, sixty_four.as_str(), RepositoryProblem::Commit),
        (
            "https://example.org/\u{17e}lu\u{165}",
            BUILT_COMMIT,
            RepositoryProblem::Url,
        ),
        (long_url.as_str(), BUILT_COMMIT, RepositoryProblem::Url),
        (
            "http://example.org/app",
            BUILT_COMMIT,
            RepositoryProblem::Url,
        ),
    ] {
        assert_eq!(
            acceptance_policy().for_repository(url, commit),
            Err(want),
            "{url} {commit}"
        );
        assert_eq!(Repository::new(url, commit), Err(want));
        assert!(!want.to_string().contains("example.org"));
    }
    assert!(Repository::new(&exact_url, BUILT_COMMIT).is_ok());
}
